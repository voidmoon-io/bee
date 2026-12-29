//! Reconstruct an execution using only committed inputs. No clock reads, script
//! evaluation, tool calls or notifications are allowed during replay.
use super::{load, Error, Journal};
use crate::{Effect, Event, Reply, Run, Subscription};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::HashSet;

pub(super) fn install(db: &mut Connection) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let old: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='orch_receipts')",
        [],
        |r| r.get(0),
    )?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS orch_steps (
        run INTEGER NOT NULL REFERENCES orch_runs(id), sequence INTEGER NOT NULL,
        kind TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(run,sequence,kind)
    );",
    )?;
    if old {
        // Earlier releases stored tool results and a single mutable continuation.
        // Preserve receipts for lookup, but never invent a missing worker reply.
        tx.execute_batch(
            "INSERT INTO orch_steps SELECT id,0,'import',state FROM orch_runs;
            INSERT INTO orch_steps SELECT run,sequence,'tool',result FROM orch_receipts;
            DROP TABLE orch_receipts;",
        )?;
        let mut stmt = tx.prepare("SELECT id,state FROM orch_runs WHERE claimed=1")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let state: Run = serde_json::from_slice(&row.get::<_, Vec<u8>>(1)?)?;
            record(&tx, row.get(0)?, state.sequence(), "claim", &[])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn record(
    tx: &Transaction<'_>,
    id: i64,
    sequence: u64,
    kind: &str,
    body: &[u8],
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO orch_steps(run,sequence,kind,body) VALUES(?1,?2,?3,?4)",
        params![
            id,
            i64::try_from(sequence).map_err(|_| Error::Invalid)?,
            kind,
            body
        ],
    )?;
    Ok(())
}

pub(super) fn apply(run: &mut Run, reply: Reply) -> Result<(), Error> {
    if let Reply::Timer(now) = &reply {
        if run.expired(*now) {
            return Err(Error::Diverged);
        }
        if run.wake_retry(*now) {
            return Ok(());
        }
    }
    let result = run.advance(run.sequence(), reply);
    accept(run, result)
}

pub(super) fn evaluation(run: &mut Run, reply: Reply, now_ms: u64) -> Result<(), Error> {
    if run.recovery.is_none() || run.expired((now_ms / 1000) as i64) {
        return Err(Error::Diverged);
    }
    let result = run.evaluate_at(reply, now_ms);
    accept(run, result)
}

fn accept(run: &mut Run, result: Result<(), crate::Error>) -> Result<(), Error> {
    if let Err(error) = result {
        if matches!(error, crate::Error::Stale | crate::Error::Runtime) {
            return Err(error.into());
        }
        // Invalid worker proposals are terminal, including on replay.
        run.group = None;
        let detail = match run.recovery.as_ref().and_then(|r| r.failure.as_ref()) {
            Some(reason) => format!("{reason} (compensation failed: {error})"),
            None => error.to_string(),
        };
        run.effect = Effect::Failed(detail);
        run.sequence += 1;
    }
    Ok(())
}

/// A prior release can only be verified from its imported continuation onward.
pub struct Replay {
    /// Worker-reported file revisions from committed file tool receipts only.
    pub files: std::collections::BTreeMap<String, String>,
    pub state: Run,
    pub imported: bool,
    pub claimed: bool,
    pub transitions: u64,
}

pub(super) fn verify(
    db: &Connection,
    id: i64,
    saved: &Run,
    claimed: bool,
) -> Result<Replay, Error> {
    let mut stmt = db
        .prepare("SELECT sequence,kind,body FROM orch_steps WHERE run=?1 ORDER BY sequence,kind")?;
    let mut rows = stmt.query([id])?;
    let seed = rows.next()?.ok_or(Error::Diverged)?;
    if seed.get::<_, i64>(0)? != 0 {
        return Err(Error::Diverged);
    }
    let bytes: Vec<u8> = seed.get(2)?;
    let (mut run, imported) = match seed.get::<_, String>(1)?.as_str() {
        kind @ ("start" | "start_at" | "versioned") => {
            let (runtime, now, version) = if kind == "versioned" {
                serde_json::from_slice::<(String, i64, u32)>(&bytes)?
            } else if kind == "start_at" {
                let (runtime, now) = serde_json::from_slice::<(String, i64)>(&bytes)?;
                (runtime, now, 1)
            } else {
                (String::from_utf8(bytes).map_err(|_| Error::Diverged)?, 0, 1)
            };
            if runtime != bee_script::psychoscript::RUNTIME_ID {
                return Err(crate::Error::Runtime.into());
            }
            let (route,event):(Vec<u8>,Vec<u8>)=db.query_row("SELECT r.route,e.body FROM orch_runs r JOIN orch_events e ON e.id=r.event WHERE r.id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let route = serde_json::from_slice::<Subscription>(&route)?;
            if kind != "versioned" && route.recovery.is_some() != (kind == "start_at") {
                return Err(Error::Diverged);
            }
            let mut run = route.admit_at(serde_json::from_slice::<Event>(&event)?, now)?;
            if kind == "versioned"
                && (version <= 1 || !super::deployment::revision(db, version)?.contains(&route))
            {
                return Err(Error::Diverged);
            }
            run.version = version;
            (run, false)
        }
        "import" => (serde_json::from_slice::<Run>(&bytes)?, true),
        _ => return Err(Error::Diverged),
    };
    let mut files = std::collections::BTreeMap::new();
    let start = run.sequence();
    let mut pending = false;
    while let Some(row) = rows.next()? {
        let seq = u64::try_from(row.get::<_, i64>(0)?).map_err(|_| Error::Diverged)?;
        let kind: String = row.get(1)?;
        if imported && seq > 0 && seq < start && matches!(kind.as_str(), "tool" | "reconcile") {
            continue;
        }
        if seq != run.sequence() {
            return Err(Error::Diverged);
        }
        let body: Vec<u8> = row.get(2)?;
        if run.paused && !matches!(kind.as_str(), "resume" | "cancel" | "signal" | "migrate") {
            return Err(Error::Diverged);
        }
        match (kind.as_str(), pending, run.effect()?) {
            ("pause" | "resume", false, _) if body.is_empty() => {
                super::operations::toggle(&mut run, kind == "pause")?
            }
            ("claim", false, Effect::Tool { .. }) if body.is_empty() => pending = true,
            ("tool" | "reconcile", true, Effect::Tool { call, .. }) => {
                let value: serde_json::Value = serde_json::from_slice(&body)?;
                if value["ok"] == true
                    && matches!(
                        call.name.as_str(),
                        "read_file" | "write_file" | "edit_file" | "edit_batch" | "ensure_line"
                    )
                {
                    let data = &value["data"];
                    let entries = data["files"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_else(|| std::slice::from_ref(data));
                    for entry in entries {
                        if let (Some(path), Some(sha)) =
                            (entry["path"].as_str(), entry["sha256"].as_str())
                        {
                            files.insert(
                                path.strip_prefix("./").unwrap_or(path).to_owned(),
                                sha.to_owned(),
                            );
                        }
                    }
                }
                apply(&mut run, Reply::Tool(value))?;
                pending = false;
            }
            ("migrate", false, _) => {
                super::deployment::migrate(db, id, &mut run, serde_json::from_slice(&body)?)?
            }
            ("timeout", false, _) => run.timeout(serde_json::from_slice(&body)?)?,
            ("workers_at", false, Effect::Parallel { .. }) => {
                let (now_ms, responses) = serde_json::from_slice(&body)?;
                evaluation(&mut run, Reply::Workers(responses), now_ms)?;
            }
            ("worker_at", false, Effect::Evaluate(_)) => {
                let (now_ms, response) = serde_json::from_slice(&body)?;
                evaluation(&mut run, Reply::Worker(response), now_ms)?;
            }
            ("workers", false, Effect::Parallel { .. }) if run.recovery.is_none() => {
                apply(&mut run, Reply::Workers(serde_json::from_slice(&body)?))?
            }
            ("worker", false, Effect::Evaluate(_)) if run.recovery.is_none() => {
                apply(&mut run, Reply::Worker(serde_json::from_slice(&body)?))?
            }
            ("timer", false, Effect::SleepUntil { .. }) => {
                apply(&mut run, Reply::Timer(serde_json::from_slice(&body)?))?
            }
            ("signal", false, Effect::Wait { .. } | Effect::SleepUntil { .. }) => {
                apply(&mut run, Reply::Signal(serde_json::from_slice(&body)?))?
            }
            ("cancel", false, _) if body.is_empty() => {
                run.cancel();
                if run.sequence() == seq {
                    return Err(Error::Diverged);
                }
            }
            _ => return Err(Error::Diverged),
        }
    }
    // The scheduling indexes decide whether a run can be seen by a worker.
    // Validate them too, including the exact signal correlation constraint.
    if super::operations::paused(db, id)? != run.paused {
        return Err(Error::Diverged);
    }
    let done: bool = db.query_row("SELECT done FROM orch_runs WHERE id=?1", [id], |r| r.get(0))?;
    let timer: Option<i64> = db
        .query_row("SELECT due FROM orch_timers WHERE run=?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let mut stmt = db.prepare("SELECT origin,source,topic,call_id FROM orch_waits WHERE run=?1")?;
    let mut waits = stmt
        .query_map([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let origin = serde_json::to_string(&run.origin)?;
    let mut expected: Vec<_> = run
        .waits()
        .into_iter()
        .map(|(topic, call)| (origin.clone(), run.source.clone(), topic, call))
        .collect();
    waits.sort();
    expected.sort();
    let terminal = matches!(
        run.effect()?,
        Effect::Complete(_) | Effect::Cancelled | Effect::Failed(_)
    );
    let due = run.due();
    if done != terminal || timer != due || waits != expected {
        return Err(Error::Diverged);
    }
    if pending != claimed || serde_json::to_vec(&run)? != serde_json::to_vec(saved)? {
        return Err(Error::Diverged);
    }
    Ok(Replay {
        files,
        transitions: run.sequence() - start,
        state: run,
        imported,
        claimed,
    })
}

impl Journal {
    /// Verify the current materialized state in a consistent read transaction.
    pub fn replay(&self, id: i64) -> Result<Replay, Error> {
        let tx = self.db.unchecked_transaction()?;
        let (saved, claimed) = load(&tx, id)?;
        verify(&tx, id, &saved, claimed)
    }
}

#[derive(Default)]
pub(super) struct Verified {
    version: Option<i64>,
    ids: HashSet<i64>,
}
impl Verified {
    // Verify once per open, then invalidate when another connection writes.
    pub(super) fn recover(&mut self, tx: &Transaction<'_>, id: i64) -> Result<(Run, bool), Error> {
        let version = tx.query_row("PRAGMA data_version", [], |r| r.get(0))?;
        if self.version != Some(version) {
            self.version = Some(version);
            self.ids.clear();
        }
        let (state, claimed) = load(tx, id)?;
        if !self.ids.contains(&id) {
            verify(tx, id, &state, claimed)?;
            if self.ids.len() >= 4096 {
                self.ids.clear();
            }
            self.ids.insert(id);
        }
        Ok((state, claimed))
    }
}
