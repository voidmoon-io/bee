//! The highest committed revision owns admission. Old runs retain their exact
//! definitions. Only an explicit checkpoint can transfer control to new code.
use super::{load, replay, save, Error, Journal};
use crate::{Effect, Event, Handoff, Run, Subscription};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub(super) fn install(db: &mut Connection) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS orch_programs(
        version INTEGER PRIMARY KEY CHECK(version>0), body BLOB NOT NULL, migrate_from INTEGER)",
    )?;
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='orch_program')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        tx.execute_batch(
            "INSERT INTO orch_programs(version,body) SELECT 1,body FROM orch_program;
            DROP TABLE orch_program;",
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn latest(db: &Connection) -> Result<Option<u32>, Error> {
    Ok(db.query_row("SELECT max(version) FROM orch_programs", [], |r| r.get(0))?)
}

pub(super) struct Binding {
    version: u32,
    routes: Vec<Subscription>,
}

// Compare the immutable definitions in memory. Only the revision number
// needs to cross SQLite on each admission or effect claim.
pub(super) fn check(
    db: &Connection,
    bound: Option<&Binding>,
    routes: &[Subscription],
) -> Result<u32, Error> {
    match (latest(db)?, bound) {
        (None, None) => Ok(1),
        (Some(version), Some(binding))
            if binding.version == version && binding.routes == routes =>
        {
            Ok(version)
        }
        _ => Err(Error::Changed),
    }
}

pub(super) fn revision(db: &Connection, version: u32) -> Result<Vec<Subscription>, Error> {
    let bytes: Vec<u8> = db.query_row(
        "SELECT body FROM orch_programs WHERE version=?1",
        [version],
        |r| r.get(0),
    )?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn pending(db: &Connection) -> Result<Vec<Subscription>, Error> {
    let mut stmt = db.prepare("SELECT DISTINCT route FROM orch_runs WHERE done=0")?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|row| Ok(serde_json::from_slice(&row?)?)).collect()
}

pub(super) fn listens(db: &Connection, event: &Event) -> Result<bool, Error> {
    Ok(pending(db)?.iter().any(|r| {
        r.origin == event.origin && r.source == event.source && r.signals.contains(&event.topic)
    }))
}

impl Journal {
    /// Producers may only submit external events under the installed version.
    /// Admission checks the revision again inside the write transaction.
    pub fn submit(&mut self, delivery: super::Delivery) -> Result<Vec<i64>, Error> {
        match &delivery {
            super::Delivery::Event(e) if e.origin == crate::Origin::Push => (),
            super::Delivery::Page { .. } => (),
            _ => return Err(Error::Invalid),
        }
        let version = latest(&self.db)?.ok_or(Error::Changed)?;
        let routes = revision(&self.db, version)?;
        if routes.iter().any(|r| r.origin == crate::Origin::Internal) {
            return Err(Error::Invalid);
        }
        let old = self.bound.replace(Binding {
            version,
            routes: routes.clone(),
        });
        let result = self.deliver(delivery, &routes);
        self.bound = old;
        result
    }

    pub fn pending_definitions(&self) -> Result<Vec<Subscription>, Error> {
        pending(&self.db)
    }

    pub fn bind_program(&mut self, routes: &[Subscription], existing: bool) -> Result<(), Error> {
        self.deploy(routes, existing, 1, None)
    }

    pub fn deploy(
        &mut self,
        routes: &[Subscription],
        existing: bool,
        version: u32,
        migrate_from: Option<u32>,
    ) -> Result<(), Error> {
        self.deploy_with_executor(routes, existing, version, migrate_from, None)
    }

    /// A protected journal may never be reopened by an unconfined or
    /// differently configured executor. Pin alongside the first deployment.
    pub fn deploy_with_executor(
        &mut self,
        routes: &[Subscription],
        existing: bool,
        version: u32,
        migrate_from: Option<u32>,
        executor: Option<&str>,
    ) -> Result<(), Error> {
        if version == 0 || migrate_from.is_some_and(|v| v == 0 || v >= version) {
            return Err(Error::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = latest(&tx)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS orch_executor (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), fingerprint TEXT NOT NULL)",
        )?;
        let pinned: Option<String> = tx
            .query_row(
                "SELECT fingerprint FROM orch_executor WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match (pinned.as_deref(), executor) {
            (None, Some(key)) if current.is_none() => {
                tx.execute("INSERT INTO orch_executor VALUES(1,?1)", [key])?;
                tx.execute_batch("CREATE TABLE orch_usage(
                    run INTEGER PRIMARY KEY REFERENCES orch_runs(id), activations INTEGER NOT NULL,
                    elapsed_ms INTEGER NOT NULL, cpu_usec INTEGER NOT NULL, memory_peak INTEGER NOT NULL,
                    pids_peak INTEGER NOT NULL, oom_kills INTEGER NOT NULL, pid_denials INTEGER NOT NULL,
                    timeouts INTEGER NOT NULL)")?;
            }
            (a, b) if a == b => (),
            _ => return Err(Error::ExecutorChanged),
        }
        if executor.is_some() {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS orch_scopes(
                run INTEGER PRIMARY KEY REFERENCES orch_runs(id),
                pid INTEGER NOT NULL, boot TEXT NOT NULL, cgroup INTEGER NOT NULL,
                started INTEGER NOT NULL, accounted INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS orch_lost_usage(
                run INTEGER PRIMARY KEY REFERENCES orch_runs(id), missing INTEGER NOT NULL)",
            )?;
        }
        if current == Some(version) {
            if revision(&tx, version)? != routes {
                return Err(Error::Changed);
            }
            let migration: Option<u32> = tx.query_row(
                "SELECT migrate_from FROM orch_programs WHERE version=?1",
                [version],
                |r| r.get(0),
            )?;
            if migration != migrate_from {
                return Err(Error::Changed);
            }
        } else {
            if (existing && current.is_none())
                || current.is_some_and(|v| v > version)
                || (current.is_some() && migrate_from.is_some() && migrate_from != current)
            {
                return Err(Error::Changed);
            }
            if let Some(previous) = current {
                let old = revision(&tx, previous)?;
                let controllers = |r: &&Subscription| r.topic.starts_with("before::");
                if !old
                    .iter()
                    .filter(controllers)
                    .eq(routes.iter().filter(controllers))
                {
                    return Err(Error::Changed);
                }
            } else if !pending(&tx)?.is_empty() {
                return Err(Error::Changed);
            }
            tx.execute(
                "INSERT INTO orch_programs VALUES(?1,?2,?3)",
                params![version, serde_json::to_vec(routes)?, migrate_from],
            )?;
            if let (Some(from), Some(_)) = (migrate_from, current) {
                let old = revision(&tx, from)?;
                let mut stmt = tx.prepare(
                    "SELECT id,name FROM orch_runs WHERE done=0 AND claimed=0
                     AND (id IN (SELECT run FROM orch_waits) OR id IN (SELECT run FROM orch_timers))
                     ORDER BY id",
                )?;
                let ids = stmt
                    .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                for (id, name) in ids {
                    // An unrelated release must never restart an unchanged script.
                    if old.iter().any(|r| r.name == name && routes.contains(r)) {
                        continue;
                    }
                    let (mut run, claimed) = load(&tx, id)?;
                    if run.version != from || !eligible(&run) {
                        continue;
                    }
                    replay::verify(&tx, id, &run, claimed)?;
                    replay::record(
                        &tx,
                        id,
                        run.sequence(),
                        "migrate",
                        &serde_json::to_vec(&version)?,
                    )?;
                    migrate(&tx, id, &mut run, version)?;
                    save(&tx, id, &run)?;
                }
            }
        }
        tx.commit()?;
        self.bound = Some(Binding {
            version,
            routes: routes.to_vec(),
        });
        Ok(())
    }
}

fn eligible(run: &Run) -> bool {
    run.checkpoint.is_some()
        && run.handoff.is_none()
        && run.group.is_none()
        && run.child_path().next().is_none()
        && !run
            .recovery
            .as_ref()
            .is_some_and(|r| r.failure.is_some() || r.retry.is_some())
        && matches!(run.effect, Effect::Wait { .. } | Effect::SleepUntil { .. })
}

pub(super) fn migrate(db: &Connection, id: i64, run: &mut Run, version: u32) -> Result<(), Error> {
    let from: Option<u32> = db.query_row(
        "SELECT migrate_from FROM orch_programs WHERE version=?1",
        [version],
        |r| r.get(0),
    )?;
    if from != Some(run.version) || version <= run.version || !eligible(run) {
        return Err(Error::Diverged);
    }
    let (name, event): (String, Vec<u8>) = db.query_row(
        "SELECT r.name,e.body FROM orch_runs r JOIN orch_events e ON r.event=e.id WHERE r.id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let find = |v| {
        revision(db, v)?
            .into_iter()
            .find(|r| r.name == name)
            .ok_or(Error::Changed)
    };
    let mut old = find(run.version)?;
    let new = find(version)?;
    if old.workflow.source == new.workflow.source {
        return Err(Error::Changed);
    }
    old.workflow.source.clone_from(&new.workflow.source);
    if old != new {
        return Err(Error::Changed);
    }
    run.handoff = Some(Box::new(Handoff {
        from: run.version,
        event: serde_json::from_slice(&event)?,
        source: new.workflow.source,
    }));
    run.version = version;
    run.sequence += 1;
    Ok(())
}
