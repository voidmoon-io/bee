//! Derived observer queue. All run transitions update it in the receipt transaction.
use super::{Connection, Error, Journal, Origin, TransactionBehavior};
use crate::schedule::Next;
use rusqlite::{params, OptionalExtension};
use std::collections::HashSet;

pub(super) fn installed(db: &Connection) -> Result<bool, Error> {
    Ok(db.query_row("SELECT count(*)=4 FROM sqlite_master WHERE type='table' AND name IN ('orch_queue','orch_steps','orch_programs','orch_activity')", [], |r| r.get(0))?)
}

const SEEK: &str = "SELECT name FROM orch_queue INDEXED BY orch_queue_ready WHERE due IS NULL AND name>?1 ORDER BY name LIMIT 1";

const PROJECT: &str = "SELECT r.id,r.name,t.due FROM orch_runs r
    JOIN orch_events e ON e.id=r.event LEFT JOIN orch_timers t ON t.run=r.id
    WHERE r.done=0 AND r.paused=0 AND r.claimed=0
    AND NOT(e.origin=?1 AND e.topic GLOB 'before::*')
    AND (t.due IS NOT NULL OR NOT EXISTS (SELECT 1 FROM orch_waits WHERE run=r.id))";

pub(super) fn install(db: &mut Connection) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !installed(&tx)? {
        tx.execute_batch("DROP INDEX IF EXISTS orch_observers;
            CREATE TABLE orch_queue(run INTEGER PRIMARY KEY REFERENCES orch_runs(id), name TEXT NOT NULL,due INTEGER);
            CREATE INDEX orch_queue_ready ON orch_queue(name,run) WHERE due IS NULL;
            CREATE INDEX orch_queue_due ON orch_queue(due) WHERE due IS NOT NULL;")?;
        tx.execute(
            &format!("INSERT INTO orch_queue {PROJECT}"),
            [serde_json::to_string(&Origin::Internal)?],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn refresh(db: &Connection, id: i64) -> Result<(), Error> {
    db.execute("DELETE FROM orch_queue WHERE run=?1", [id])?;
    db.execute(
        &format!("INSERT INTO orch_queue {PROJECT} AND r.id=?2"),
        params![serde_json::to_string(&Origin::Internal)?, id],
    )?;
    Ok(())
}

impl Journal {
    pub fn data_version(&self) -> Result<i64, Error> {
        Ok(self
            .db
            .query_row("PRAGMA data_version", [], |row| row.get(0))?)
    }

    pub(crate) fn next_observer(
        &self,
        after: &str,
        running: &HashSet<i64>,
        full: &[String],
    ) -> Result<Next<(i64, String)>, Error> {
        let now = self.clock.now_unix_secs();
        let deadline = || {
            self.db.query_row(
                "SELECT min(due) FROM orch_queue WHERE due IS NOT NULL",
                [],
                |r| r.get::<_, Option<i64>>(0),
            )
        };
        let mut due = deadline()?;
        if due.is_some_and(|at| at <= now) {
            self.db
                .execute("UPDATE orch_queue SET due=NULL WHERE due<=?1", [now])?;
            due = deadline()?;
        }
        // Seek past each saturated name once, regardless of its backlog.
        let mut seek = self.db.prepare(SEEK)?;
        let mut head=self.db.prepare("SELECT run FROM orch_queue INDEXED BY orch_queue_ready WHERE due IS NULL AND name=?1 AND run>?2 ORDER BY run LIMIT 1")?;
        let mut cursor = after.to_owned();
        let mut wrapped = after.is_empty();
        loop {
            let Some(name) = seek
                .query_row([&cursor], |r| r.get::<_, String>(0))
                .optional()?
            else {
                if wrapped {
                    break;
                }
                cursor.clear();
                wrapped = true;
                continue;
            };
            if wrapped && !after.is_empty() && name.as_str() > after {
                break;
            }
            cursor = name;
            if full.contains(&cursor) {
                continue;
            }
            let mut id = 0;
            while let Some(next) = head
                .query_row(params![cursor, id], |r| r.get(0))
                .optional()?
            {
                if !running.contains(&next) {
                    return Ok(Next::Ready((next, cursor)));
                }
                id = next;
            }
        }
        Ok(due.map_or(Next::Signal, Next::At))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saturated_name_is_skipped_with_an_index_seek() {
        let journal = Journal::in_memory().unwrap();
        journal
            .db
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
            WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id<20000)
            INSERT INTO orch_queue SELECT id,'alpha',NULL FROM n;
            INSERT INTO orch_queue VALUES(20001,'beta',NULL);",
            )
            .unwrap();
        let next = journal
            .next_observer("", &HashSet::new(), &["alpha".into()])
            .unwrap();
        assert!(matches!(next, Next::Ready((20001, _))));
        let mut stmt = journal.db.prepare(SEEK).unwrap();
        assert_eq!(
            stmt.query_row(["alpha"], |r| r.get::<_, String>(0))
                .unwrap(),
            "beta"
        );
        assert!(stmt.get_status(rusqlite::StatementStatus::VmStep) < 100);
    }
}
