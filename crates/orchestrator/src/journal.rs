//! Transactional event admission and effect receipts. The host supplies a private SQLite
//! connection. One database is one security domain. Never open an untrusted workflow database.
mod deployment;
mod operations;
mod queue;
mod replay;
mod timeline;
pub use replay::Replay;
pub use timeline::{Activation, Usage};
pub mod deliveries;
mod stage_effects;
pub mod stages;
pub use stage_effects::StageEffects;
pub mod triggers;
use super::{Effect, Event, Origin, Reply, Run, Subscription};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::Value;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("workflow execution policy changed; use the original policy and working directory or a new state directory")]
    ExecutorChanged,
    #[error("workflow is paused")]
    Paused,
    #[error("control is not valid for this run")]
    InvalidControl,
    #[error("workflow history diverged from committed state")]
    Diverged,
    #[error("workflow subscription has changed or was removed")]
    Changed,
    #[error(transparent)]
    Engine(#[from] super::Error),
    #[error(transparent)]
    Storage(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("event identity reused with different content")]
    Conflict,
    #[error("cursor changed or effect already settled")]
    Stale,
    #[error("invalid or oversized event, page or subscription")]
    Invalid,
    #[error("uncertain tool outcome: reconcile the existing effect before proceeding")]
    Uncertain,
    #[error(
        "uncertain stage outcome: inspect timeline --stages and reconcile-stage before resuming"
    )]
    UncertainStage,
}

pub struct Journal {
    db: Connection,
    bound: Option<deployment::Binding>,
    verified: replay::Verified,
    clock: crate::clock::SharedClock,
    changed: std::sync::Arc<tokio::sync::Notify>,
}

/// A claimed tool must be reconciled by its original (run, sequence) after a crash.
/// A worker evaluation is pure and can be repeated until the first result commits.
pub struct Dispatch {
    pub run: i64,
    pub sequence: u64,
    pub effect: Effect,
}

impl Error {
    pub fn is_busy(&self) -> bool {
        matches!(self,Self::Storage(e) if matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)))
    }
}

// Each failed attempt must have rolled back before retrying. Never rerun host work.
fn retry_busy(mut write: impl FnMut() -> Result<(), Error>) -> Result<(), Error> {
    for delay in [25, 100] {
        match write() {
            Err(e) if e.is_busy() => std::thread::sleep(std::time::Duration::from_millis(delay)),
            result => return result,
        }
    }
    write()
}

impl Journal {
    pub fn in_memory() -> Result<Self, Error> {
        Self::new(Connection::open_in_memory()?)
    }

    pub fn new(db: Connection) -> Result<Self, Error> {
        Self::with_clock(db, crate::clock::SystemClock::shared())
    }
    pub fn with_clock(mut db: Connection, clock: crate::clock::SharedClock) -> Result<Self, Error> {
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
        if !queue::installed(&db)? {
            db.execute_batch("
            CREATE TABLE IF NOT EXISTS orch_events (
                id INTEGER PRIMARY KEY, origin TEXT NOT NULL, source TEXT NOT NULL,
                external_id TEXT NOT NULL, topic TEXT NOT NULL, call_id TEXT, body BLOB NOT NULL, UNIQUE(origin,source,external_id));
            CREATE INDEX IF NOT EXISTS orch_signal_lookup ON orch_events(origin,source,topic,id);
            CREATE TABLE IF NOT EXISTS orch_stage_receipts (run TEXT NOT NULL, sequence INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(run,sequence));
            CREATE TABLE IF NOT EXISTS orch_runs (
                id INTEGER PRIMARY KEY, event INTEGER NOT NULL REFERENCES orch_events(id),
                name TEXT NOT NULL, route BLOB NOT NULL, state BLOB NOT NULL, claimed INTEGER NOT NULL DEFAULT 0,
                done INTEGER NOT NULL DEFAULT 0, UNIQUE(event,name));
            CREATE INDEX IF NOT EXISTS orch_ready ON orch_runs(done,claimed,id);

            CREATE TABLE IF NOT EXISTS orch_timers (
                run INTEGER PRIMARY KEY REFERENCES orch_runs(id), due INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS orch_next_timer ON orch_timers(due);
            CREATE TABLE IF NOT EXISTS orch_waits (
                run INTEGER NOT NULL REFERENCES orch_runs(id), origin TEXT NOT NULL,
                source TEXT NOT NULL, topic TEXT NOT NULL, call_id TEXT);
            CREATE INDEX IF NOT EXISTS orch_wait_lookup ON orch_waits(origin,source,topic);
            CREATE TABLE IF NOT EXISTS orch_deliveries (
                run INTEGER NOT NULL REFERENCES orch_runs(id), event INTEGER NOT NULL REFERENCES orch_events(id),
                PRIMARY KEY(run,event));
            CREATE INDEX IF NOT EXISTS orch_delivery_event ON orch_deliveries(event);

            CREATE TABLE IF NOT EXISTS orch_sessions (source TEXT PRIMARY KEY, position INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS orch_cursors (source TEXT PRIMARY KEY, cursor TEXT NOT NULL);")?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if tx.query_row(
                "SELECT pk FROM pragma_table_info('orch_waits') WHERE name='run'",
                [],
                |r| r.get::<_, bool>(0),
            )? {
                tx.execute_batch("ALTER TABLE orch_waits RENAME TO old_waits;
                CREATE TABLE orch_waits(run INTEGER NOT NULL REFERENCES orch_runs(id), origin TEXT NOT NULL, source TEXT NOT NULL, topic TEXT NOT NULL, call_id TEXT);
                INSERT INTO orch_waits SELECT * FROM old_waits;
                DROP TABLE old_waits;
                CREATE INDEX orch_wait_lookup ON orch_waits(origin,source,topic);")?;
            }
            tx.execute_batch("CREATE INDEX IF NOT EXISTS orch_wait_run ON orch_waits(run)")?;
            tx.commit()?;
            deployment::install(&mut db)?;
            replay::install(&mut db)?;
            operations::install(&mut db)?;
            queue::install(&mut db)?;
        }
        Ok(Self {
            bound: None,
            verified: Default::default(),
            db,
            clock,
            changed: Default::default(),
        })
    }

    /// Acknowledge the producer only after this returns. Repeating an event returns
    /// its original runs even if subscriptions subsequently changed.
    pub fn publish(&mut self, event: &Event, routes: &[Subscription]) -> Result<Vec<i64>, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = deployment::check(&tx, self.bound.as_ref(), routes)?;
        let runs = admit(&tx, event, routes, version, self.clock.now_unix_secs())?;
        tx.commit()?;
        self.changed.notify_waiters();
        Ok(runs)
    }

    pub fn session_position(&self, source: &str) -> Result<usize, Error> {
        let position: i64 = self
            .db
            .query_row(
                "SELECT position FROM orch_sessions WHERE source=?1",
                [source],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        usize::try_from(position).map_err(|_| Error::Invalid)
    }

    /// Advance a contiguous session stream. Unsubscribed messages need only a
    /// position, so their payloads are never copied into the workflow database.
    pub fn session_event(
        &mut self,
        event: &Event,
        routes: &[Subscription],
    ) -> Result<Vec<i64>, Error> {
        self.commit_session_event(event, routes, true)
    }

    pub(crate) fn commit_session_event(
        &mut self,
        event: &Event,
        routes: &[Subscription],
        publish: bool,
    ) -> Result<Vec<i64>, Error> {
        let position = event.id.parse::<i64>().map_err(|_| Error::Invalid)?;
        if event.origin != Origin::Internal
            || position <= 0
            || event.id != position.to_string()
            || event.source.trim().is_empty()
        {
            return Err(Error::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = deployment::check(&tx, self.bound.as_ref(), routes)?;
        let last: i64 = tx
            .query_row(
                "SELECT position FROM orch_sessions WHERE source=?1",
                [&event.source],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if last != position - 1 {
            return Err(Error::Stale);
        }
        let ids = if publish
            && (routes.iter().any(|r| {
                r.matches(event)
                    || (r.origin == event.origin
                        && r.source == event.source
                        && r.signals.contains(&event.topic))
            }) || (version > 1 && deployment::listens(&tx, event)?))
        {
            admit(&tx, event, routes, version, self.clock.now_unix_secs())?
        } else {
            Vec::new()
        };
        tx.execute("INSERT INTO orch_sessions VALUES(?1,?2) ON CONFLICT(source) DO UPDATE SET position=excluded.position",params![event.source,position])?;
        tx.commit()?;
        self.changed.notify_waiters();
        Ok(ids)
    }

    pub fn cursor(&self, source: &str) -> Result<Option<String>, Error> {
        Ok(self
            .db
            .query_row(
                "SELECT cursor FROM orch_cursors WHERE source=?1",
                [source],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The page, all matching workflow starts, and the next opaque cursor commit together.
    pub fn poll(
        &mut self,
        source: &str,
        expected: Option<&str>,
        next: &str,
        events: &[Event],
        routes: &[Subscription],
    ) -> Result<Vec<i64>, Error> {
        if source.trim().is_empty()
            || source.len() > 512
            || next.is_empty()
            || next.len() > 4096
            || events.len() > 256
            || events
                .iter()
                .any(|e| e.origin != Origin::Poll || e.source != source)
        {
            return Err(Error::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = deployment::check(&tx, self.bound.as_ref(), routes)?;
        let prior: Option<String> = tx
            .query_row(
                "SELECT cursor FROM orch_cursors WHERE source=?1",
                [source],
                |r| r.get(0),
            )
            .optional()?;
        if prior.as_deref() != expected {
            return Err(Error::Stale);
        }
        let mut runs = Vec::new();
        for event in events {
            runs.extend(admit(
                &tx,
                event,
                routes,
                version,
                self.clock.now_unix_secs(),
            )?);
        }
        tx.execute("INSERT INTO orch_cursors VALUES(?1,?2) ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor",params![source,next])?;
        tx.commit()?;
        self.changed.notify_waiters();
        Ok(runs)
    }

    /// Enumerate runnable and uncertain calls after restart. A wait becomes
    /// runnable when its matching delivery commits.
    pub fn pending(&self, after: i64) -> Result<Vec<(i64, bool)>, Error> {
        self.pending_page(after, false)
    }

    const READY: &str = "done=0 AND paused=0 AND id>?1
             AND (id NOT IN (SELECT run FROM orch_waits) OR id IN (SELECT run FROM orch_timers WHERE due<=?2))
             AND id NOT IN (SELECT run FROM orch_timers WHERE due>?2)
             AND (NOT ?3 OR NOT EXISTS (
                 SELECT 1 FROM orch_events e WHERE e.id=orch_runs.event
                 AND e.origin=?4 AND e.topic GLOB 'before::*'))";

    pub(crate) fn pending_page(
        &self,
        after: i64,
        observers_only: bool,
    ) -> Result<Vec<(i64, bool)>, Error> {
        // A synchronous decision belongs to its owning turn even if the
        // process died before it consumed the decision.
        let mut stmt = self.db.prepare(&format!(
            "SELECT id,claimed FROM orch_runs WHERE {} ORDER BY id LIMIT 256",
            Self::READY
        ))?;
        let rows = stmt.query_map(
            params![
                after,
                self.clock.now_unix_secs(),
                observers_only,
                serde_json::to_string(&Origin::Internal)?
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn changes(&self) -> std::sync::Arc<tokio::sync::Notify> {
        self.changed.clone()
    }

    /// The durable queue is authoritative on restart and on every notification.
    pub fn next(&self) -> Result<crate::schedule::Next<Vec<(i64, bool)>>, Error> {
        self.next_excluding(&HashSet::new())
    }

    pub(crate) fn next_excluding(
        &self,
        running: &HashSet<i64>,
    ) -> Result<crate::schedule::Next<Vec<(i64, bool)>>, Error> {
        use crate::schedule::Next;
        let now = self.clock.now_unix_secs();
        let mut after = 0;
        loop {
            let mut runs = self.pending(after)?;
            let Some(&(last, _)) = runs.last() else { break };
            let full = runs.len() == 256;
            runs.retain(|(id, _)| !running.contains(id));
            if !runs.is_empty() {
                return Ok(Next::Ready(runs));
            }
            if !full {
                break;
            }
            after = last;
        }
        self.next_timer(now)
    }

    fn next_timer<T>(&self, now: i64) -> Result<crate::schedule::Next<T>, Error> {
        use crate::schedule::Next;
        let due: Option<i64> = self.db.query_row(
            "SELECT min(due) FROM orch_timers JOIN orch_runs ON run=id WHERE paused=0 AND due>?1",
            [now],
            |row| row.get(0),
        )?;
        Ok(due.map_or(Next::Signal, Next::At))
    }

    pub fn inspect(&self, id: i64) -> Result<Run, Error> {
        Ok(self.replay(id)?.state)
    }

    /// Fence stale deployments before dispatching the run’s pinned effect.
    pub fn claim_for(&mut self, id: i64, routes: &[Subscription]) -> Result<Dispatch, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut state, claimed) = self.verified.recover(&tx, id)?;
        if claimed {
            return Err(Error::Uncertain);
        }
        if state.paused {
            return Err(Error::Paused);
        }
        let version = deployment::check(&tx, self.bound.as_ref(), routes)?;
        if version == 1 && !active(&tx, id, routes)? {
            return Err(Error::Changed);
        }
        let now = self.clock.now_unix_secs();
        if state.expired(now) {
            expire(&tx, id, &mut state, now)?;
            save(&tx, id, &state)?;
        } else if let Effect::SleepUntil { unix } = state.effect()? {
            if now >= *unix {
                replay::record(
                    &tx,
                    id,
                    state.sequence(),
                    "timer",
                    &serde_json::to_vec(&now)?,
                )?;
                replay::apply(&mut state, Reply::Timer(now))?;
                clear_parking(&tx, id)?;
                save(&tx, id, &state)?;
            }
        }
        if let Effect::Tool { .. } = state.effect()? {
            replay::record(&tx, id, state.sequence(), "claim", &[])?;
            tx.execute("UPDATE orch_runs SET claimed=1 WHERE id=?1", [id])?;
            queue::refresh(&tx, id)?;
        }
        tx.commit()?;
        self.changed.notify_waiters();
        Ok(Dispatch {
            run: id,
            sequence: state.sequence(),
            effect: match state.due() {
                Some(unix) if matches!(state.effect, Effect::SleepUntil { .. }) => {
                    Effect::SleepUntil { unix }
                }
                _ => state.effect,
            },
        })
    }

    /// Reconcile an uncertain tool by supplying a verified outcome here. Never
    /// retry a mutation solely because its reply was lost.
    pub fn settle(&mut self, id: i64, sequence: u64, reply: Reply) -> Result<(), Error> {
        // Retry only the SQLite settlement. A completed tool must never be
        // reissued because another writer held the WAL lock.
        if let Reply::Tool(value) = reply {
            return retry_busy(|| {
                self.commit_reply(id, sequence, Reply::Tool(value.clone()), false)
            });
        }
        self.commit_reply(id, sequence, reply, false)
    }

    pub fn reconcile(&mut self, id: i64, sequence: u64, verified: Value) -> Result<(), Error> {
        self.commit_reply(id, sequence, Reply::Tool(verified), true)
    }

    fn commit_reply(
        &mut self,
        id: i64,
        sequence: u64,
        reply: Reply,
        reconciled: bool,
    ) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut state, claimed) = self.verified.recover(&tx, id)?;
        if state.paused {
            return Err(Error::Paused);
        }
        if state.sequence() != sequence || claimed != matches!(reply, Reply::Tool(_)) {
            return Err(Error::Stale);
        }
        let now_ms = self.clock.now().unix_ms;
        let now = (now_ms / 1000) as i64;
        let (kind, bytes) = match &reply {
            Reply::Tool(value) => {
                let bytes = serde_json::to_vec(value)?;
                if bytes.len() > bee_script::MAX_OUTPUT_BYTES {
                    return Err(if reconciled {
                        Error::Invalid
                    } else {
                        Error::Uncertain
                    });
                }
                (if reconciled { "reconcile" } else { "tool" }, bytes)
            }
            Reply::Workers(responses) if state.recovery.is_some() => {
                ("workers_at", serde_json::to_vec(&(now_ms, responses))?)
            }
            Reply::Worker(response) if state.recovery.is_some() => {
                ("worker_at", serde_json::to_vec(&(now_ms, response))?)
            }
            Reply::Workers(responses) => ("workers", serde_json::to_vec(responses)?),
            Reply::Worker(response) => ("worker", serde_json::to_vec(response)?),
            _ => return Err(Error::Stale),
        };
        if !claimed && state.expired(now) {
            expire(&tx, id, &mut state, now)?;
        } else {
            replay::record(&tx, id, sequence, kind, &bytes)?;
            if !claimed && state.recovery.is_some() {
                replay::evaluation(&mut state, reply, now_ms)?;
            } else {
                replay::apply(&mut state, reply)?;
            }
            if state.expired(now) {
                expire(&tx, id, &mut state, now)?;
            }
        }
        if let Some(unix) = state.due() {
            tx.execute(
                "INSERT INTO orch_timers(run,due) VALUES(?1,?2)",
                params![id, unix],
            )?;
        }
        let waits = state.waits();
        if !waits.is_empty() {
            let origin = serde_json::to_string(&state.origin)?;
            for (topic, call_id) in waits {
                tx.execute(
                    "INSERT INTO orch_waits VALUES(?1,?2,?3,?4,?5)",
                    params![id, origin, state.source, topic, call_id],
                )?;
            }
            // Choose the earliest buffered signal across every parked branch.
            let found: Option<(i64, Vec<u8>)> = tx.query_row(
                "SELECT e.id,e.body FROM orch_events e JOIN orch_waits w
                 ON w.origin=e.origin AND w.source=e.source AND w.topic=e.topic
                 AND (w.call_id IS NULL OR w.call_id=e.call_id)
                 WHERE w.run=?1 AND e.id>coalesce((SELECT max(event) FROM orch_deliveries WHERE run=?1),
                                 (SELECT event FROM orch_runs WHERE id=?1))
                 ORDER BY e.id LIMIT 1",[id],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
            if let Some((key, bytes)) = found {
                deliver(&tx, id, &mut state, key, serde_json::from_slice(&bytes)?)?;
            }
        }
        save(&tx, id, &state)?;
        tx.commit()?;
        self.changed.notify_waiters();
        Ok(())
    }

    pub fn receipt(&self, id: i64, sequence: u64) -> Result<Option<Value>, Error> {
        let bytes: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT body FROM orch_steps WHERE run=?1 AND sequence=?2 AND kind IN ('tool','reconcile')",
                params![id, i64::try_from(sequence).map_err(|_| Error::Invalid)?],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes.map(|b| serde_json::from_slice(&b)).transpose()?)
    }
}

fn admit(
    tx: &Transaction<'_>,
    event: &Event,
    routes: &[Subscription],
    version: u32,
    now: i64,
) -> Result<Vec<i64>, Error> {
    if routes.len() > 256
        || [&event.id, &event.source, &event.topic]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 512)
    {
        return Err(Error::Invalid);
    }
    let bytes = serde_json::to_vec(event)?;
    if bytes.len() > bee_script::MAX_OUTPUT_BYTES {
        return Err(Error::Invalid);
    }
    let origin = serde_json::to_string(&event.origin)?;
    let call_id = event.payload.get("call_id").and_then(Value::as_str);
    let inserted = tx.execute(
        "INSERT INTO orch_events(origin,source,external_id,topic,call_id,body)
        VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(origin,source,external_id) DO NOTHING",
        params![origin, event.source, event.id, event.topic, call_id, bytes],
    )?;
    let (key, stored): (i64, Vec<u8>) = tx.query_row(
        "SELECT id,body FROM orch_events WHERE origin=?1 AND source=?2 AND external_id=?3",
        params![origin, event.source, event.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if inserted == 0 {
        if serde_json::from_slice::<Event>(&stored)? != *event {
            return Err(Error::Conflict);
        }
        let mut stmt = tx.prepare("SELECT id FROM orch_runs WHERE event=?1 UNION SELECT run FROM orch_deliveries WHERE event=?1 ORDER BY id")?;
        let ids = stmt.query_map([key], |r| r.get(0))?;
        return Ok(ids.collect::<Result<_, _>>()?);
    }
    let mut names = HashSet::new();
    let mut ids = Vec::new();
    for route in routes.iter().filter(|r| r.matches(event)) {
        if route.name.trim().is_empty() || route.name.len() > 512 || !names.insert(&route.name) {
            return Err(Error::Invalid);
        }
        let mut run = route.admit_at(event.clone(), now)?;
        run.version = version;
        tx.execute(
            "INSERT INTO orch_runs(event,name,route,state) VALUES(?1,?2,?3,?4)",
            params![
                key,
                route.name,
                serde_json::to_vec(route)?,
                serde_json::to_vec(&run)?
            ],
        )?;
        let id = tx.last_insert_rowid();
        queue::refresh(tx, id)?;
        let runtime = bee_script::psychoscript::RUNTIME_ID;
        if version > 1 {
            replay::record(
                tx,
                id,
                0,
                "versioned",
                &serde_json::to_vec(&(runtime, now, version))?,
            )?;
        } else if route.recovery.is_some() {
            replay::record(tx, id, 0, "start_at", &serde_json::to_vec(&(runtime, now))?)?;
        } else {
            replay::record(tx, id, 0, "start", runtime.as_bytes())?;
        }
        ids.push(id);
    }
    let mut stmt = tx.prepare(
        "SELECT DISTINCT run FROM orch_waits WHERE origin=?1 AND source=?2 AND topic=?3
        AND (call_id IS NULL OR call_id=?4) ORDER BY run",
    )?;
    let waiting = stmt
        .query_map(params![origin, event.source, event.topic, call_id], |row| {
            row.get::<_, i64>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for id in waiting {
        // Unversioned journals only authorize routes still supplied by the caller.
        if version == 1 && !active(tx, id, routes)? {
            continue;
        }
        let (mut state, claimed) = load(tx, id)?;
        replay::verify(tx, id, &state, claimed)?;
        if state.runtime != bee_script::psychoscript::RUNTIME_ID {
            continue;
        }
        if !state.paused && state.expired(now) {
            expire(tx, id, &mut state, now)?;
        } else {
            deliver(tx, id, &mut state, key, event.clone())?;
        }
        save(tx, id, &state)?;
        ids.push(id);
    }
    ids.sort_unstable();
    Ok(ids)
}

fn expire(tx: &Transaction<'_>, id: i64, state: &mut Run, now: i64) -> Result<(), Error> {
    replay::record(
        tx,
        id,
        state.sequence(),
        "timeout",
        &serde_json::to_vec(&now)?,
    )?;
    state.timeout(now)?;
    clear_parking(tx, id)
}

fn clear_parking(tx: &Transaction<'_>, id: i64) -> Result<(), Error> {
    tx.execute("DELETE FROM orch_waits WHERE run=?1", [id])?;
    tx.execute("DELETE FROM orch_timers WHERE run=?1", [id])?;
    Ok(())
}

fn deliver(
    tx: &Transaction<'_>,
    id: i64,
    state: &mut Run,
    key: i64,
    event: Event,
) -> Result<(), Error> {
    replay::record(
        tx,
        id,
        state.sequence(),
        "signal",
        &serde_json::to_vec(&event)?,
    )?;
    replay::apply(state, Reply::Signal(event))?;
    tx.execute(
        "INSERT INTO orch_deliveries VALUES(?1,?2)",
        params![id, key],
    )?;
    clear_parking(tx, id)?;
    Ok(())
}

fn active(db: &Connection, id: i64, routes: &[Subscription]) -> Result<bool, Error> {
    let bytes: Vec<u8> = db.query_row("SELECT route FROM orch_runs WHERE id=?1", [id], |row| {
        row.get(0)
    })?;
    let saved: Subscription = serde_json::from_slice(&bytes)?;
    Ok(routes.contains(&saved))
}

fn load(db: &Connection, id: i64) -> Result<(Run, bool), Error> {
    let (bytes, claimed): (Vec<u8>, bool) = db.query_row(
        "SELECT state,claimed FROM orch_runs WHERE id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((serde_json::from_slice(&bytes)?, claimed))
}
fn save(tx: &Transaction<'_>, id: i64, run: &Run) -> Result<(), Error> {
    let done = matches!(
        run.effect,
        Effect::Failed(_) | Effect::Complete(_) | Effect::Cancelled
    );
    tx.execute(
        "UPDATE orch_runs SET state=?1,claimed=0,done=?2,paused=?4 WHERE id=?3",
        params![serde_json::to_vec(run)?, done, id, run.paused],
    )?;
    queue::refresh(tx, id)
}

/// Trusted transport input. The adapter selects the variant, never the payload.
/// Each variant preserves its own atomic deduplication or cursor rule.
pub enum Delivery {
    Event(Event),
    Committed(Event),
    Page {
        source: String,
        expected: Option<String>,
        next: String,
        events: Vec<Event>,
    },
}
impl Delivery {
    pub fn submission(&self) -> crate::execution::Submission {
        use crate::execution::{Command, Submission};
        match self {
            Self::Event(e) | Self::Committed(e) => {
                let mut input = Submission::new(Command::Publish, &e.source);
                input.request = Some(e.id.clone());
                input
            }
            Self::Page { source, .. } => Submission::new(Command::Poll, source),
        }
    }
}
impl Journal {
    pub fn deliver(
        &mut self,
        delivery: Delivery,
        routes: &[Subscription],
    ) -> Result<Vec<i64>, Error> {
        match delivery {
            Delivery::Event(e) => self.publish(&e, routes),
            Delivery::Committed(e) => self.session_event(&e, routes),
            Delivery::Page {
                source,
                expected,
                next,
                events,
            } => self.poll(&source, expected.as_deref(), &next, &events, routes),
        }
    }
}
