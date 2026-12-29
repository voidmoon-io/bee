//! Append-only receipts for declarative workflows, seeded once at run creation.
use super::{Error, Journal};
use crate::workflow::{Meter, StageRecord, WorkflowCheckpoint, WorkflowRunStatus};
use bee_core::workflow::{
    check_output_schema, evaluate_transitions, OutputSchema, StageKind, StageSpec, StageStatus,
    TransitionRule,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

#[derive(Serialize, Deserialize)]
pub(super) struct Claim {
    stage: String,
    index: Option<usize>,
    kind: StageKind,
    transitions: Vec<TransitionRule>,
    schema: Option<OutputSchema>,
}

#[derive(Default)]
pub(super) struct Pending {
    claims: BTreeMap<i64, Claim>,
    legacy: bool,
    pub(super) reconciled: Vec<i64>,
}
impl Pending {
    pub(super) fn summary(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        if self.legacy {
            out.push(serde_json::json!({"sequence":0,"legacy":true}));
        }
        for (sequence, c) in &self.claims {
            out.push(serde_json::json!({"sequence":sequence,"stage":c.stage,"index":c.index,"kind":c.kind}));
        }
        out
    }
    fn settle(&mut self, index: Option<usize>, record: &StageRecord) -> Result<(), Error> {
        if self.legacy {
            return Ok(());
        }
        let key = self
            .claims
            .iter()
            .find(|(_, c)| c.stage == record.stage_id && c.index == index && c.kind == record.kind)
            .map(|(k, _)| *k)
            .ok_or(Error::Invalid)?;
        self.claims.remove(&key);
        Ok(())
    }
}
/// A verified outcome, including costs that had not reached the last meter.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedStage {
    pub status: StageStatus,
    pub output: serde_json::Value,
    pub llm_calls: u32,
    pub tool_calls: u32,
    pub duration_ms: u64,
    pub spent_usd: f64,
    pub unpriced_tokens: u64,
}

pub const MAX_RECEIPT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
enum Receipt {
    Started(Box<WorkflowCheckpoint>),
    Installed(Box<WorkflowCheckpoint>),
    Claim(Claim),
    NoEffect(i64),
    Verified {
        claim: i64,
        record: StageRecord,
    },
    Item {
        index: usize,
        record: StageRecord,
    },
    Stage(StageRecord),
    Fold {
        stage_id: String,
        kind: bee_core::workflow::StageKind,
        count: usize,
        duration_ms: u64,
        next_target: String,
    },
    Usage,
    Stopped,
}
#[derive(Serialize, Deserialize)]
struct Entry {
    at: String,
    meter: Meter,
    receipt: Receipt,
}

impl Journal {
    /// The host supplies a precreated private regular file and validates sidecars.
    pub fn open_existing(path: &Path) -> Result<Self, Error> {
        let db = Self::connection(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        Self::new(db)
    }

    /// Inspect a journal without installing schemas or competing for a write lease.
    pub fn open_read_only(path: &Path) -> Result<Self, Error> {
        Ok(Self {
            db: Self::connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?,
            bound: None,
            verified: Default::default(),
            clock: crate::clock::SystemClock::shared(),
            changed: Default::default(),
        })
    }

    fn connection(path: &Path, mode: OpenFlags) -> Result<Connection, Error> {
        let db = Connection::open_with_flags(
            path,
            mode | OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        db.pragma_update(None, "trusted_schema", false)?;
        db.set_limit(
            rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
            (MAX_RECEIPT_BYTES + 4096) as i32,
        )?;
        Ok(db)
    }

    pub fn has_stages(&self, id: &str) -> Result<bool, Error> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM orch_stage_receipts WHERE run=?1)",
            [id],
            |r| r.get(0),
        )?)
    }
    pub fn stage_history(&self, id: &str) -> Result<Option<WorkflowCheckpoint>, Error> {
        Ok(self.replay_stages(id)?.1)
    }

    pub fn reconcile_stage(
        &mut self,
        id: &str,
        sequence: i64,
        verified: Option<VerifiedStage>,
    ) -> Result<(), Error> {
        let (mut log, state) = Stream::open(self, id)?;
        let mut state = state.ok_or(Error::Stale)?;
        if state.status != WorkflowRunStatus::Running {
            return Err(Error::Stale);
        }
        if sequence == 0 && log.pending.legacy && verified.is_none() {
            return log.append(&state, Receipt::NoEffect(0));
        }
        let claim = log.pending.claims.get(&sequence).ok_or(Error::Stale)?;
        let (tools, models) = if log.journal.has_stage_effects()? {
            log.journal.db.query_row(
                "SELECT count(*) FILTER(WHERE kind='tool'),count(*) FILTER(WHERE kind='model')
                 FROM orch_stage_effects WHERE run=?1 AND attempt=?2 AND result IS NOT NULL",
                params![id, sequence],
                |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u32>(1)?)),
            )?
        } else {
            (0, 0)
        };
        let Some(v) = verified else {
            if tools > 0 || models > 0 {
                return Err(Error::InvalidControl);
            }
            return log.append(&state, Receipt::NoEffect(sequence));
        };
        if v.tool_calls < tools
            || v.llm_calls < models
            || !v.spent_usd.is_finite()
            || v.spent_usd < 0.
            || (claim.kind == StageKind::Deterministic && v.llm_calls != 0)
        {
            return Err(Error::Invalid);
        }
        if v.status == StageStatus::Completed {
            if let Some(schema) = &claim.schema {
                check_output_schema(schema, &v.output).map_err(|_| Error::Invalid)?;
            }
        }
        let record = StageRecord {
            stage_id: claim.stage.clone(),
            kind: claim.kind,
            status: v.status,
            next_target: evaluate_transitions(&claim.transitions, v.status, &v.output),
            output: v.output,
            llm_calls: v.llm_calls,
            tool_calls: v.tool_calls,
            duration_ms: v.duration_ms,
            error: None,
            transcript_path: None,
            transcript_paths: vec![],
            exit_gate_unmet: vec![],
        };
        let calls = state.recorded_calls().saturating_add(record.llm_calls);
        let meter = state.meter.as_mut().ok_or(Error::Invalid)?;
        meter.turns_used = meter.turns_used.max(calls);
        meter.spent_usd += v.spent_usd;
        if !meter.spent_usd.is_finite() {
            return Err(Error::Invalid);
        }
        meter.unpriced_tokens = meter.unpriced_tokens.saturating_add(v.unpriced_tokens);
        log.append(
            &state,
            Receipt::Verified {
                claim: sequence,
                record,
            },
        )
    }

    pub(super) fn replay_stages(
        &self,
        id: &str,
    ) -> Result<(i64, Option<WorkflowCheckpoint>, Pending), Error> {
        let mut pending = Pending::default();
        let mut stmt = self.db.prepare(
            "SELECT sequence,body FROM orch_stage_receipts WHERE run=?1 ORDER BY sequence",
        )?;
        let mut rows = stmt.query([id])?;
        let mut current: Option<WorkflowCheckpoint> = None;
        let mut sequence = 0;
        while let Some(row) = rows.next()? {
            sequence += 1;
            if row.get::<_, i64>(0)? != sequence {
                return Err(Error::Invalid);
            }
            let body: Vec<u8> = row.get(1)?;
            if body.len() > MAX_RECEIPT_BYTES {
                return Err(Error::Invalid);
            }
            let Entry { at, meter, receipt } = serde_json::from_slice(&body)?;
            if matches!(receipt, Receipt::Started(_)) {
                pending.legacy = true;
            }
            if let Receipt::Started(seed) | Receipt::Installed(seed) = receipt {
                if sequence != 1 || seed.run_id != id || seed.meter.as_ref() != Some(&meter) {
                    return Err(Error::Invalid);
                }
                current = Some(*seed);
                continue;
            }
            let state = current.as_mut().ok_or(Error::Invalid)?;
            let prior = state.meter.as_ref().ok_or(Error::Invalid)?;
            if state.status != WorkflowRunStatus::Running || !meter.follows(prior) {
                return Err(Error::Invalid);
            }
            match receipt {
                Receipt::Claim(c)
                    if !pending.legacy && state.next_stage.as_ref() == Some(&c.stage) =>
                {
                    if pending
                        .claims
                        .values()
                        .any(|p| p.index == c.index || p.index.is_none() || c.index.is_none())
                        || c.index.is_some_and(|i| {
                            state
                                .foreach_partial
                                .get(&c.stage)
                                .is_some_and(|m| m.contains_key(&i))
                        })
                    {
                        return Err(Error::Invalid);
                    }
                    pending.claims.insert(sequence, c);
                }
                Receipt::Verified { claim, record } => {
                    let c = pending.claims.remove(&claim).ok_or(Error::Invalid)?;
                    if c.stage != record.stage_id
                        || c.kind != record.kind
                        || evaluate_transitions(&c.transitions, record.status, &record.output)
                            != record.next_target
                    {
                        return Err(Error::Invalid);
                    }
                    pending.reconciled.push(claim);
                    if let Some(index) = c.index {
                        state.apply_item(&record.stage_id, index, &record);
                    } else {
                        state.apply_stage(record);
                    }
                }
                Receipt::NoEffect(0) if pending.legacy => pending.legacy = false,
                Receipt::NoEffect(key) if pending.claims.remove(&key).is_some() => {}
                Receipt::Item { index, record }
                    if state.next_stage.as_ref() == Some(&record.stage_id) =>
                {
                    if state
                        .foreach_partial
                        .get(&record.stage_id)
                        .is_some_and(|m| m.contains_key(&index))
                    {
                        return Err(Error::Invalid);
                    }
                    pending.settle(Some(index), &record)?;
                    state.apply_item(&record.stage_id, index, &record);
                }
                Receipt::Stage(record) if state.next_stage.as_ref() == Some(&record.stage_id) => {
                    pending.settle(None, &record)?;
                    state.apply_stage(record)
                }
                Receipt::Fold {
                    stage_id,
                    kind,
                    count,
                    duration_ms,
                    next_target,
                } if pending.claims.is_empty() && state.next_stage.as_ref() == Some(&stage_id) => {
                    let mut record = state
                        .fold_foreach(&stage_id, kind, count, duration_ms)
                        .ok_or(Error::Invalid)?;
                    record.next_target = next_target;
                    state.apply_stage(record);
                }
                Receipt::Usage => {}
                Receipt::Stopped if pending.claims.is_empty() => {
                    state.next_stage = None;
                    state.status = WorkflowRunStatus::Failed;
                }
                _ => return Err(Error::Invalid),
            }
            state.updated_at = at;
            state.meter = Some(meter);
        }
        if current
            .as_ref()
            .is_some_and(|s| s.status != WorkflowRunStatus::Running)
        {
            pending.legacy = false;
        }
        Ok((sequence, current, pending))
    }
}

/// Each append checks the expected sequence inside the write statement.
/// Competing owners cannot settle the same operation twice.
pub(crate) struct Stream<'a> {
    journal: &'a mut Journal,
    sequence: i64,
    pending: Pending,
}
impl<'a> Stream<'a> {
    pub fn open(
        journal: &'a mut Journal,
        id: &str,
    ) -> Result<(Self, Option<WorkflowCheckpoint>), Error> {
        let (sequence, state, pending) = journal.replay_stages(id)?;
        Ok((
            Self {
                journal,
                sequence,
                pending,
            },
            state,
        ))
    }
    pub fn ready(&self) -> Result<(), Error> {
        if self.pending.legacy || !self.pending.claims.is_empty() {
            return Err(Error::UncertainStage);
        }
        Ok(())
    }
    pub fn claim(
        &mut self,
        state: &WorkflowCheckpoint,
        stage: &StageSpec,
        index: Option<usize>,
    ) -> Result<i64, Error> {
        self.append(
            state,
            Receipt::Claim(Claim {
                stage: state.next_stage.clone().ok_or(Error::Invalid)?,
                kind: stage.kind,
                index,
                transitions: stage.transitions.clone(),
                schema: stage.output_schema.clone(),
            }),
        )?;
        Ok(self.sequence)
    }
    fn append(&mut self, state: &WorkflowCheckpoint, receipt: Receipt) -> Result<(), Error> {
        let body = serde_json::to_vec(&Entry {
            at: state.updated_at.clone(),
            meter: state.meter.clone().ok_or(Error::Invalid)?,
            receipt,
        })?;
        if body.len() > MAX_RECEIPT_BYTES {
            return Err(Error::Invalid);
        }
        let next = self.sequence.checked_add(1).ok_or(Error::Invalid)?;
        let changed = self.journal.db.execute(
            "INSERT INTO orch_stage_receipts(run,sequence,body)
             SELECT ?1,?2,?3 WHERE coalesce(
                (SELECT max(sequence) FROM orch_stage_receipts WHERE run=?1),0
             )=?4",
            params![state.run_id, next, body, self.sequence],
        )?;
        if changed != 1 {
            return Err(Error::Stale);
        }
        self.sequence = next;
        Ok(())
    }
    pub fn start(&mut self, state: &WorkflowCheckpoint) -> Result<(), Error> {
        self.append(state, Receipt::Installed(Box::new(state.clone())))
    }
    pub fn item(
        &mut self,
        state: &WorkflowCheckpoint,
        index: usize,
        record: StageRecord,
    ) -> Result<(), Error> {
        self.append(state, Receipt::Item { index, record })
    }
    pub fn stage(&mut self, state: &WorkflowCheckpoint, fanout: bool) -> Result<(), Error> {
        let record = state.stages.last().ok_or(Error::Invalid)?;
        // All outputs are already in item receipts. Keep the join bounded even
        // when the aggregate exceeds the size allowed for a single receipt.
        let receipt = if fanout {
            Receipt::Fold {
                stage_id: record.stage_id.clone(),
                kind: record.kind,
                count: record.output.as_array().ok_or(Error::Invalid)?.len(),
                duration_ms: record.duration_ms,
                next_target: record.next_target.clone(),
            }
        } else {
            Receipt::Stage(record.clone())
        };
        self.append(state, receipt)
    }
    pub fn stop(&mut self, state: &WorkflowCheckpoint) -> Result<(), Error> {
        self.append(
            state,
            if state.next_stage.is_some() {
                Receipt::Usage
            } else {
                Receipt::Stopped
            },
        )
    }
}
