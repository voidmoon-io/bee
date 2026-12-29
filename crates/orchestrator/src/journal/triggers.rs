//! The trigger cursor, schedule, claims and receipts share one transactional journal.
use super::{Error, Journal};
use crate::trigger::{TickOutcomeKind, TriggerState};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

/// Stored atomically with the wake claim. The cursor advances only after a terminal receipt.
#[derive(Serialize, Deserialize)]
pub struct WorkflowHandoff {
    pub run: String,
    pub success: TriggerState,
    pub context: Value,
}

/// One append-only audit row recorded for every tick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TickHistoryEntry {
    pub timestamp_unix: i64,
    pub trigger: String,
    pub outcome: TickOutcomeKind,
    pub llm_called: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub probe_calls: usize,
    pub probe_invocations: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_receipts: Vec<String>,
    pub consecutive_failures: u32,
    pub failure_alert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_status: Option<String>,
    /// Workflow run ID when this tick executed a `wake.workflow` target (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_run_id: Option<String>,
    /// Terminal workflow status when this tick executed a `wake.workflow` target (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_status: Option<String>,
}

/// One dead-lettered event persisted when an event-driven trigger fails
/// (`probe_failed` or `wake_failed`) or is rate-limited (`rate_limit`), so the event payload is
/// preserved rather than silently lost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadLetterEntry {
    pub timestamp_unix: i64,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_name: Option<String>,
    /// Why the event was dead-lettered (`"probe_failed"`, `"wake_failed"`, or `"rate_limit"`).
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_payload: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_payload: Option<Value>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickLockInfo {
    /// Process that took the lock.
    pub pid: u32,
    /// When it took the lock (Unix seconds, from the tick's `now`).
    pub taken_unix: i64,
    /// Set just before a wake starts and cleared once its result is recorded. A value found by
    /// the next holder means that wake never concluded: its process was killed or its tick was
    /// aborted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_started_unix: Option<i64>,
}

const MAX_READ: usize = 64 * 1024 * 1024;
const DLQ_BYTES: i64 = 32 * 1024 * 1024;
#[derive(Debug)]
pub struct Tail<T> {
    pub entries: Vec<T>,
    pub truncated: bool,
}
#[derive(Default)]
pub struct Recorded {
    pub dead_lettered: bool,
    pub warnings: Vec<String>,
}

/// Only available inside the one-time import transaction.
pub struct Import<'a>(&'a Connection);
impl Import<'_> {
    pub fn history(&self, row: &TickHistoryEntry) -> Result<(), Error> {
        append(self.0, false, row)
    }
    pub fn dead_letter(&self, row: &DeadLetterEntry) -> Result<(), Error> {
        append(self.0, true, row)
    }
    pub fn stages(&self, source: &Journal, id: &str) -> Result<(), Error> {
        let read = source.db.unchecked_transaction()?;
        if source.stage_history(id)?.is_none() {
            return Ok(());
        }
        let mut stmt = read.prepare(
            "SELECT sequence,body FROM orch_stage_receipts WHERE run=?1 ORDER BY sequence",
        )?;
        let mut rows = stmt.query([id])?;
        while let Some(row) = rows.next()? {
            self.0.execute(
                "INSERT INTO orch_stage_receipts(run,sequence,body) VALUES(?1,?2,?3)",
                params![id, row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?],
            )?;
        }
        if source.has_stage_effects()? {
            super::stage_effects::install(self.0)?;
            let mut effects = read.prepare(
                "SELECT attempt,ordinal,kind,name,call_id,digest,result FROM orch_stage_effects
                 WHERE run=?1 ORDER BY attempt,ordinal",
            )?;
            let mut rows = effects.query([id])?;
            while let Some(row) = rows.next()? {
                self.0.execute(
                    "INSERT INTO orch_stage_effects(run,attempt,ordinal,kind,name,call_id,digest,result)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![id,row.get::<_, i64>(0)?,row.get::<_, i64>(1)?,row.get::<_, String>(2)?,row.get::<_, String>(3)?,row.get::<_, String>(4)?,row.get::<_, Vec<u8>>(5)?,row.get::<_, Option<Vec<u8>>>(6)?],
                )?;
            }
        }
        Ok(())
    }
}

fn append(db: &Connection, dlq: bool, row: &impl Serialize) -> Result<(), Error> {
    let body = serde_json::to_vec(row)?;
    db.execute(
        "INSERT INTO orch_trigger_log(dlq,body) VALUES(?1,?2)",
        params![dlq, body],
    )?;
    if dlq {
        let mut bytes: i64 =
            db.query_row("SELECT dlq_bytes FROM orch_trigger WHERE id=1", [], |r| {
                r.get(0)
            })?;
        bytes += body.len() as i64;
        while bytes > DLQ_BYTES {
            let (id, len): (i64, i64) = db.query_row(
                "SELECT seq,length(body) FROM orch_trigger_log WHERE dlq=1 ORDER BY seq LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if len == bytes {
                break;
            }
            db.execute("DELETE FROM orch_trigger_log WHERE seq=?1", [id])?;
            bytes -= len;
        }
        db.execute("UPDATE orch_trigger SET dlq_bytes=?1 WHERE id=1", [bytes])?;
    } else {
        // Preserve the latest 4096 ticks independently from dead letters.
        db.execute(
            "DELETE FROM orch_trigger_log WHERE dlq=0 AND seq <=
            (SELECT seq FROM orch_trigger_log WHERE dlq=0 ORDER BY seq DESC LIMIT 1 OFFSET 4096)",
            [],
        )?;
    }
    Ok(())
}

fn pending_event(db: &Connection) -> Result<Option<DeadLetterEntry>, Error> {
    let body: Option<Vec<u8>> =
        db.query_row("SELECT pending FROM orch_trigger WHERE id=1", [], |r| {
            r.get(0)
        })?;
    Ok(body.as_deref().map(serde_json::from_slice).transpose()?)
}

/// Cross-journal evidence for a destination that was leased when its watcher exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryReceipt {
    WakeStarted,
    Settled,
}

fn receipt(db: &Connection, token: Option<&str>, stage: DeliveryReceipt) -> Result<(), Error> {
    if let Some(token) = token {
        db.execute(
            "INSERT INTO orch_trigger_delivered(token,settled) VALUES(?1,?2)
            ON CONFLICT(token) DO UPDATE SET settled=max(settled,excluded.settled)",
            params![token, stage == DeliveryReceipt::Settled],
        )?;
    }
    Ok(())
}

impl Journal {
    pub fn install_target_receipts(&self) -> Result<(), Error> {
        self.db.execute_batch(
            "CREATE TABLE IF NOT EXISTS orch_trigger_delivered(
            token TEXT PRIMARY KEY, settled INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS orch_trigger_handoff(
            id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL)",
        )?;
        Ok(())
    }
    pub fn delivery_receipt(&self, token: &str) -> Result<Option<DeliveryReceipt>, Error> {
        Ok(self
            .db
            .query_row(
                "SELECT settled FROM orch_trigger_delivered WHERE token=?1",
                [token],
                |r| {
                    Ok(if r.get::<_, bool>(0)? {
                        DeliveryReceipt::Settled
                    } else {
                        DeliveryReceipt::WakeStarted
                    })
                },
            )
            .optional()?)
    }
    pub fn forget_delivery(&self, token: &str) -> Result<(), Error> {
        self.db
            .execute("DELETE FROM orch_trigger_delivered WHERE token=?1", [token])?;
        Ok(())
    }

    pub fn has_program(&self) -> Result<bool, Error> {
        Ok(self
            .db
            .query_row("SELECT EXISTS(SELECT 1 FROM orch_programs)", [], |r| {
                r.get(0)
            })?)
    }
    pub fn trigger_initialized(&self) -> Result<bool, Error> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='orch_trigger')",
            [],
            |r| r.get(0),
        )?)
    }
    pub fn initialize_trigger(
        &mut self,
        state: &TriggerState,
        owner: TickLockInfo,
        import: impl FnOnce(Import<'_>) -> Result<(), String>,
    ) -> Result<(), String> {
        self.install_target_receipts().map_err(|e| e.to_string())?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute_batch(
            "CREATE TABLE orch_trigger(
                id INTEGER PRIMARY KEY CHECK(id=1),
                state BLOB NOT NULL,
                pid INTEGER NOT NULL,
                taken INTEGER NOT NULL,
                wake INTEGER,
                pending BLOB,
                dlq_bytes INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE orch_trigger_log(
                seq INTEGER PRIMARY KEY,
                dlq INTEGER NOT NULL,
                body BLOB NOT NULL
            );
            CREATE INDEX orch_trigger_tail ON orch_trigger_log(dlq,seq);",
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO orch_trigger(id,state,pid,taken,wake) VALUES(1,?1,?2,?3,?4)",
            params![
                serde_json::to_vec(state).map_err(|e| e.to_string())?,
                owner.pid,
                owner.taken_unix,
                owner.wake_started_unix
            ],
        )
        .map_err(|e| e.to_string())?;
        import(Import(&tx))?;
        tx.commit().map_err(|e| e.to_string())
    }
    pub fn trigger_state(&self) -> Result<TriggerState, Error> {
        let bytes: Vec<u8> =
            self.db
                .query_row("SELECT state FROM orch_trigger WHERE id=1", [], |r| {
                    r.get(0)
                })?;
        Ok(serde_json::from_slice(&bytes)?)
    }
    pub fn trigger_owner(&self) -> Result<TickLockInfo, Error> {
        Ok(self.db.query_row(
            "SELECT pid,taken,wake FROM orch_trigger WHERE id=1",
            [],
            |r| {
                Ok(TickLockInfo {
                    pid: r.get(0)?,
                    taken_unix: r.get(1)?,
                    wake_started_unix: r.get(2)?,
                })
            },
        )?)
    }
    pub fn begin_tick(&self, pid: u32, now: i64) -> Result<(), Error> {
        if self.db.execute(
            "UPDATE orch_trigger SET pid=?1,taken=?2 WHERE id=1",
            params![pid, now],
        )? != 1
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// Setup failures happen before the probe has a report. Never charge a
    /// pending wake twice when a failed commit leaves it for recovery.
    pub fn fail_tick(
        &mut self,
        token: Option<&str>,
        now: i64,
        dead: Option<&DeadLetterEntry>,
    ) -> Result<Option<u32>, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (bytes, wake): (Vec<u8>, Option<i64>) =
            tx.query_row("SELECT state,wake FROM orch_trigger WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if wake.is_some() {
            return Ok(None);
        }
        let mut state: TriggerState = serde_json::from_slice(&bytes)?;
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        state.last_tick_unix = Some(now);
        tx.execute(
            "UPDATE orch_trigger SET state=?1 WHERE id=1",
            [serde_json::to_vec(&state)?],
        )?;
        if let Some(entry) = dead {
            append(&tx, true, entry)?;
        }
        receipt(&tx, token, DeliveryReceipt::Settled)?;
        tx.commit()?;
        Ok(Some(state.consecutive_failures))
    }
    pub fn save_trigger(&self, state: &TriggerState) -> Result<(), Error> {
        if self.db.execute(
            "UPDATE orch_trigger SET state=?1 WHERE id=1",
            [serde_json::to_vec(state)?],
        )? != 1
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn workflow_handoff(&self) -> Result<Option<WorkflowHandoff>, Error> {
        let bytes: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT body FROM orch_trigger_handoff WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes.as_deref().map(serde_json::from_slice).transpose()?)
    }
    pub fn claim_wake(
        &mut self,
        token: Option<&str>,
        state: &TriggerState,
        started: i64,
        pending: Option<&DeadLetterEntry>,
        workflow: Option<&WorkflowHandoff>,
    ) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE orch_trigger SET state=?1,wake=?2,pending=?3 WHERE id=1 AND wake IS NULL",
            params![
                serde_json::to_vec(state)?,
                started,
                pending.map(serde_json::to_vec).transpose()?
            ],
        )? != 1
        {
            return Err(Error::Stale);
        }
        if let Some(w) = workflow {
            tx.execute(
                "INSERT INTO orch_trigger_handoff VALUES(1,?1)",
                [serde_json::to_vec(w)?],
            )?;
        }
        receipt(&tx, token, DeliveryReceipt::WakeStarted)?;
        tx.commit()?;
        Ok(())
    }
    /// History is diagnostic. A failed history insert must not lose a dead letter
    /// or turn a completed external effect into a retry.
    pub fn settle_tick(
        &mut self,
        token: Option<&str>,
        state: &TriggerState,
        row: &TickHistoryEntry,
        dead: Option<&DeadLetterEntry>,
    ) -> Result<Recorded, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let interrupted = if row.outcome == TickOutcomeKind::WakeFailed && dead.is_none() {
            pending_event(&tx)?
        } else {
            None
        };
        let dead = dead.or(interrupted.as_ref());
        tx.execute("DELETE FROM orch_trigger_handoff", [])?;
        if tx.execute(
            "UPDATE orch_trigger SET state=?1,wake=NULL,pending=NULL WHERE id=1",
            [serde_json::to_vec(state)?],
        )? != 1
        {
            return Err(Error::Invalid);
        }
        if let Some(entry) = dead {
            append(&tx, true, entry)?;
        }
        let mut result = Recorded {
            dead_lettered: dead.is_some(),
            warnings: vec![],
        };
        if let Err(error) = append(&tx, false, row) {
            result
                .warnings
                .push(format!("trigger history row not written: {error}"));
        }
        receipt(&tx, token, DeliveryReceipt::Settled)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn trigger_history(&self, row: &TickHistoryEntry) -> Result<(), Error> {
        append(&self.db, false, row)
    }
    pub fn dead_letter(
        &mut self,
        token: Option<&str>,
        entry: &DeadLetterEntry,
    ) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let same_event = matches!(entry.reason.as_str(), "aborted" | "tick_error")
            && pending_event(&tx)?.is_some_and(|p| {
                p.timestamp_unix == entry.timestamp_unix
                    && p.trigger == entry.trigger
                    && p.event_name == entry.event_name
                    && p.event_payload == entry.event_payload
            });
        // A claimed workflow owns its delivery until settle_tick. Check in
        // the same transaction as the append, even on the busy-lease path.
        if matches!(entry.reason.as_str(), "aborted" | "tick_error")
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM orch_trigger_handoff)",
                [],
                |r| r.get::<_, bool>(0),
            )? && match token {
            Some(token) => tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM orch_trigger_delivered WHERE token=?1 AND settled=0)",
                [token],
                |r| r.get(0),
            )?,
            None => same_event,
        } {
            return Err(Error::Stale);
        }
        if same_event {
            tx.execute(
                "UPDATE orch_trigger SET pending=NULL WHERE id=1 AND pid=?1",
                [std::process::id()],
            )?;
        }
        append(&tx, true, entry)?;
        receipt(&tx, token, DeliveryReceipt::Settled)?;
        tx.commit()?;
        Ok(())
    }
    pub fn recent_ticks(&self, limit: usize) -> Result<Tail<TickHistoryEntry>, Error> {
        self.tail(false, limit)
    }
    pub fn recent_dead_letters(&self, limit: usize) -> Result<Tail<DeadLetterEntry>, Error> {
        self.tail(true, limit)
    }
    fn tail<T: DeserializeOwned>(&self, dlq: bool, limit: usize) -> Result<Tail<T>, Error> {
        let mut stmt = self
            .db
            .prepare("SELECT body FROM orch_trigger_log WHERE dlq=?1 ORDER BY seq DESC LIMIT ?2")?;
        let mut rows = stmt.query(params![dlq, i64::try_from(limit).unwrap_or(i64::MAX)])?;
        let mut entries = vec![];
        let mut remaining = MAX_READ;
        let mut truncated = false;
        while let Some(row) = rows.next()? {
            let body = row.get_ref(0)?.as_blob().map_err(|_| Error::Invalid)?;
            if body.len() > remaining {
                truncated = true;
                break;
            }
            remaining -= body.len();
            entries.push(serde_json::from_slice(body)?);
        }
        entries.reverse();
        Ok(Tail { entries, truncated })
    }
}
