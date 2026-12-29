//! Tool and model receipts belong to one admitted stage attempt, including its nested tasks.
use super::{Error, Journal};
use crate::conversation::{ModelError, ToolCall, Turn};
use rusqlite::params;
use std::sync::{Arc, Mutex};

pub(super) fn install(db: &rusqlite::Connection) -> Result<(), Error> {
    db.execute_batch(
            "CREATE TABLE IF NOT EXISTS orch_stage_effects(
            run TEXT NOT NULL, attempt INTEGER NOT NULL, ordinal INTEGER NOT NULL,
            kind TEXT NOT NULL, name TEXT NOT NULL, call_id TEXT NOT NULL, digest BLOB NOT NULL, result BLOB,
            PRIMARY KEY(run,attempt,ordinal),
            FOREIGN KEY(run,attempt) REFERENCES orch_stage_receipts(run,sequence))",
        )?;
    Ok(())
}

#[derive(Clone)]
pub struct StageEffects(Arc<Mutex<Recorder>>);
struct Recorder {
    db: Journal,
    run: String,
    attempt: i64,
    failed: bool,
    closed: bool,
}

impl StageEffects {
    pub fn new(db: Journal, run: String, attempt: i64) -> Result<Self, Error> {
        install(&db.db)?;
        Ok(Self(Arc::new(Mutex::new(Recorder {
            db,
            run,
            attempt,
            failed: false,
            closed: false,
        }))))
    }
    pub fn claim(&self, call: &ToolCall) -> Result<i64, Error> {
        self.begin("tool", &call.name, &call.id, &call.arguments)
    }
    pub(crate) fn model(
        &self,
        name: &str,
        input: &impl serde::Serialize,
    ) -> Result<i64, ModelError> {
        self.begin("model", name, "", input)
            .map_err(|e| ModelError::Request(e.to_string()))
    }
    pub(crate) fn model_result(&self, ordinal: i64, turn: Option<&Turn>) -> Result<(), ModelError> {
        // Preserve provider accounting without copying private reasoning into the journal.
        let result =
            serde_json::json!({"completed":turn.is_some(),"usage":turn.and_then(|t|t.usage)});
        self.settle(ordinal, &result)
            .map_err(|e| ModelError::Request(e.to_string()))
    }
    fn begin(
        &self,
        kind: &str,
        name: &str,
        call_id: &str,
        input: &impl serde::Serialize,
    ) -> Result<i64, Error> {
        use sha2::{Digest, Sha256};
        let mut r = self.0.lock().map_err(|_| Error::Invalid)?;
        if r.failed || r.closed {
            return Err(Error::UncertainStage);
        }
        r.failed = true;
        let digest = Sha256::digest(serde_json::to_vec(input)?);
        let ordinal = r.db.db.query_row(
            "INSERT INTO orch_stage_effects(run,attempt,ordinal,name,call_id,digest,kind)
            SELECT ?1,?2,COALESCE(MAX(ordinal),0)+1,?3,?4,?5,?6 FROM orch_stage_effects
            WHERE run=?1 AND attempt=?2 RETURNING ordinal",
            params![r.run, r.attempt, name, call_id, &digest[..], kind],
            |row| row.get(0),
        )?;
        r.failed = false;
        Ok(ordinal)
    }
    pub fn settle(&self, ordinal: i64, result: &impl serde::Serialize) -> Result<(), Error> {
        let mut r = self.0.lock().map_err(|_| Error::Invalid)?;
        if r.closed {
            return Err(Error::Stale);
        }
        let failed = r.failed;
        r.failed = true;
        let body = serde_json::to_vec(result)?;
        if body.len() > super::stages::MAX_RECEIPT_BYTES {
            return Err(Error::Invalid);
        }
        let updated = r.db.db.execute(
            "UPDATE orch_stage_effects SET result=?4
             WHERE run=?1 AND attempt=?2 AND ordinal=?3 AND result IS NULL",
            params![r.run, r.attempt, ordinal, body],
        )?;
        if updated != 1 {
            return Err(Error::Stale);
        }
        r.failed = failed;
        Ok(())
    }
    pub(crate) fn close(&self) {
        if let Ok(mut recorder) = self.0.lock() {
            recorder.closed = true;
        }
    }
    pub fn finish(&self) -> Result<(), Error> {
        let mut r = self.0.lock().map_err(|_| Error::Invalid)?;
        r.closed = true;
        let pending: bool = r.db.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM orch_stage_effects
             WHERE run=?1 AND attempt=?2 AND result IS NULL)",
            params![r.run, r.attempt],
            |row| row.get(0),
        )?;
        if r.failed || pending {
            return Err(Error::UncertainStage);
        }
        Ok(())
    }
}

impl Journal {
    pub(super) fn has_stage_effects(&self) -> Result<bool, Error> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='orch_stage_effects' AND type='table')",
            [], |row| row.get(0),
        )?)
    }
    pub fn stage_result(
        &self,
        run: &str,
        attempt: i64,
        ordinal: i64,
    ) -> Result<serde_json::Value, Error> {
        let raw: Option<Vec<u8>> = self.db.query_row(
            "SELECT result FROM orch_stage_effects WHERE run=?1 AND attempt=?2 AND ordinal=?3",
            params![run, attempt, ordinal],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_slice(&raw.ok_or(Error::UncertainStage)?)?)
    }
    pub(super) fn stage_effects(&self, run: &str) -> Result<Vec<serde_json::Value>, Error> {
        if !self.has_stage_effects()? {
            return Ok(vec![]);
        }
        let mut stmt = self.db.prepare(
            "SELECT attempt,ordinal,kind,name,result IS NOT NULL FROM orch_stage_effects
             WHERE run=?1 ORDER BY attempt,ordinal",
        )?;
        let rows = stmt.query_map([run], |row| {
            Ok(serde_json::json!({
                "attempt":row.get::<_,i64>(0)?,
                "ordinal":row.get::<_,i64>(1)?,
                "kind":row.get::<_,String>(2)?,
                "name":row.get::<_,String>(3)?,
                "settled":row.get::<_,bool>(4)?,
            }))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
