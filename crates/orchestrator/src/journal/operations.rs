//! Operator controls and the payload-free, cross-process event cursor.
use super::{clear_parking, replay, save, Error, Journal};
use crate::{Effect, Run, Subscription};
use rusqlite::{params, Connection, TransactionBehavior};
use serde_json::{json, Value};

fn has_pause(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('orch_runs') WHERE name='paused')",
        [],
        |r| r.get(0),
    )
}

pub(super) fn install(db: &mut Connection) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !has_pause(&tx)? {
        tx.execute_batch("ALTER TABLE orch_runs ADD COLUMN paused INTEGER NOT NULL DEFAULT 0")?;
    }
    // Bootstrap older journals once. Triggers share the transaction that
    // publishes each receipt or revision, including rollback on failure.
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='orch_activity')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        tx.execute_batch("CREATE TABLE orch_activity(
            cursor INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
            run INTEGER, sequence INTEGER, version INTEGER, recorded INTEGER);
            CREATE INDEX orch_activity_run ON orch_activity(run,cursor);
            INSERT INTO orch_activity(kind,version) SELECT 'deploy',version FROM orch_programs ORDER BY version;
            INSERT INTO orch_activity(kind,run,sequence) SELECT kind,run,sequence FROM orch_steps ORDER BY rowid;")?;
    }
    tx.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS orch_step_event AFTER INSERT ON orch_steps
        BEGIN INSERT INTO orch_activity(kind,run,sequence,recorded)
        VALUES(NEW.kind,NEW.run,NEW.sequence,unixepoch()); END;
        CREATE TRIGGER IF NOT EXISTS orch_deploy_event AFTER INSERT ON orch_programs
        BEGIN INSERT INTO orch_activity(kind,version,recorded)
        VALUES('deploy',NEW.version,unixepoch()); END;",
    )?;
    tx.commit()?;
    Ok(())
}

pub(super) fn paused(db: &Connection, id: i64) -> Result<bool, Error> {
    // A read-only timeline can still inspect a journal before its first upgrade.
    if !has_pause(db)? {
        return Ok(false);
    }
    Ok(
        db.query_row("SELECT paused FROM orch_runs WHERE id=?1", [id], |r| {
            r.get(0)
        })?,
    )
}

pub(super) fn toggle(run: &mut Run, pause: bool) -> Result<(), Error> {
    if run.paused == pause
        || matches!(
            run.effect,
            Effect::Complete(_) | Effect::Failed(_) | Effect::Cancelled
        )
    {
        return Err(Error::InvalidControl);
    }
    run.paused = pause;
    run.sequence += 1;
    Ok(())
}

enum Control {
    Pause,
    Resume,
    Cancel,
}

impl Journal {
    pub fn pause(&mut self, id: i64) -> Result<(), Error> {
        self.control(id, Control::Pause)
    }
    pub fn resume(&mut self, id: i64) -> Result<(), Error> {
        self.control(id, Control::Resume)
    }
    pub fn cancel(&mut self, id: i64) -> Result<(), Error> {
        self.control(id, Control::Cancel)
    }

    fn control(&mut self, id: i64, command: Control) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut state, claimed) = self.verified.recover(&tx, id)?;
        if claimed {
            return Err(Error::Uncertain);
        }
        let topic: String = tx.query_row(
            "SELECT e.topic FROM orch_events e JOIN orch_runs r ON r.event=e.id WHERE r.id=?1",
            [id],
            |r| r.get(0),
        )?;
        if state.origin == crate::Origin::Internal && topic.starts_with("before::") {
            return Err(Error::InvalidControl);
        }
        let sequence = state.sequence();
        let kind = match command {
            Control::Pause => {
                toggle(&mut state, true)?;
                "pause"
            }
            Control::Resume => {
                toggle(&mut state, false)?;
                "resume"
            }
            Control::Cancel => {
                state.cancel();
                if state.sequence() == sequence {
                    return Err(Error::InvalidControl);
                }
                clear_parking(&tx, id)?;
                "cancel"
            }
        };
        replay::record(&tx, id, sequence, kind, &[])?;
        save(&tx, id, &state)?;
        tx.commit()?;
        self.changed.notify_waiters();
        Ok(())
    }

    /// Each page is an ordered prefix. Continue after the last emitted cursor.
    pub fn events(&self, after: i64, run: Option<i64>) -> Result<Vec<Value>, Error> {
        let mut stmt=self.db.prepare("SELECT cursor,kind,run,sequence,version,recorded
            FROM orch_activity WHERE cursor>?1 AND (?2 IS NULL OR run=?2) ORDER BY cursor LIMIT 256")?;
        let rows = stmt.query_map(params![after, run], |r| {
            let mut v = json!({"cursor":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?});
            for (i, key) in ["run", "sequence", "version", "unix"].iter().enumerate() {
                if let Some(n) = r.get::<_, Option<i64>>(i + 2)? {
                    v[*key] = json!(n);
                }
            }
            Ok(v)
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn deployments(&self, after: u32) -> Result<Vec<Value>, Error> {
        let mut stmt=self.db.prepare("SELECT version,migrate_from,body FROM orch_programs WHERE version>?1 ORDER BY version LIMIT 256")?;
        let mut rows = stmt.query([after])?;
        let mut history = Vec::new();
        while let Some(row) = rows.next()? {
            let routes: Vec<Subscription> = serde_json::from_slice(&row.get::<_, Vec<u8>>(2)?)?;
            history.push(
                json!({"version":row.get::<_,u32>(0)?,"migrate_from":row.get::<_,Option<u32>>(1)?,
                "workflows":routes.iter().map(|r|&r.name).collect::<Vec<_>>()}),
            );
        }
        Ok(history)
    }
}

impl Journal {
    /// Explicit, bounded history retirement. Keep event identities, final results
    /// and tool receipts. Never compact active runs, even when parked or paused.
    pub fn compact(&mut self, through: i64) -> Result<usize, Error> {
        if through <= 0 {
            return Err(Error::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids=tx.prepare("SELECT id FROM orch_runs r WHERE done=1 AND claimed=0 AND id<=?1
            AND EXISTS(SELECT 1 FROM orch_steps WHERE run=r.id AND kind NOT IN ('import','tool','reconcile'))
            ORDER BY id LIMIT 256")?.query_map([through],|r| r.get::<_,i64>(0))?.collect::<Result<Vec<_>,_>>()?;
        for &id in &ids {
            let (state, claimed) = super::load(&tx, id)?;
            replay::verify(&tx, id, &state, claimed)?;
            tx.execute(
                "DELETE FROM orch_steps WHERE run=?1 AND kind NOT IN ('tool','reconcile')",
                [id],
            )?;
            tx.execute("DELETE FROM orch_activity WHERE run=?1", [id])?;
            replay::record(&tx, id, 0, "import", &serde_json::to_vec(&state)?)?;
            replay::verify(&tx, id, &state, claimed)?;
        }
        tx.commit()?;
        Ok(ids.len())
    }
}
