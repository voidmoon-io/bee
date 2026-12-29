//! Stage transitions, fan-out results and durable workflow limits.
use bee_core::workflow::{
    evaluate_transitions, is_terminal, StageKind, StageStatus, WorkflowSpec, TERMINAL_BLOCKED,
    TERMINAL_DONE,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};
use time::OffsetDateTime;

#[cfg(feature = "sqlite")]
pub mod execution;
pub const CHECKPOINT_VERSION: u32 = 2;

/// Overall workflow run status persisted in the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowRunStatus {
    Running,
    Completed,
    Blocked,
    Failed,
}

/// Persisted execution record for one completed stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageRecord {
    pub stage_id: String,
    pub kind: StageKind,
    pub status: StageStatus,
    pub output: Value,
    pub next_target: String,
    pub llm_calls: u32,
    pub tool_calls: u32,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Path to the persisted `EpisodeTranscript` JSON for an `agent` stage (MOON-378).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<PathBuf>,
    /// Per-item transcript paths when a `foreach` agent stage ran multiple items (MOON-378).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transcript_paths: Vec<PathBuf>,
    /// `required_tools` an `agent` stage ended without ever calling successfully: its exit gate
    /// ran out of reminders (MOON-378). A stage with any is `failed`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_gate_unmet: Vec<String>,
}

/// How one `foreach` item ended, kept beside its output in [`WorkflowCheckpoint::foreach_partial`]
/// so a resumed fan-out still knows which of its finished items failed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForeachItemRecord {
    pub status: StageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_gate_unmet: Vec<String>,
    #[serde(default)]
    pub llm_calls: u32,
    #[serde(default)]
    pub tool_calls: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<PathBuf>,
}

impl ForeachItemRecord {
    /// What a checkpoint written before items carried a status means: the item completed.
    pub fn completed() -> Self {
        Self {
            status: StageStatus::Completed,
            error: None,
            exit_gate_unmet: Vec::new(),
            llm_calls: 0,
            tool_calls: 0,
            transcript_path: None,
        }
    }

    pub fn of(record: &StageRecord) -> Self {
        Self {
            status: record.status,
            error: record.error.clone(),
            exit_gate_unmet: record.exit_gate_unmet.clone(),
            llm_calls: record.llm_calls,
            tool_calls: record.tool_calls,
            transcript_path: record.transcript_path.clone(),
        }
    }
}

/// Persisted checkpoint for a single workflow run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkflowCheckpoint {
    pub version: u32,
    pub run_id: String,
    pub workflow_name: String,
    pub status: WorkflowRunStatus,
    /// Next stage to execute on resume (or `None` once terminal).
    pub next_stage: Option<String>,
    /// Stage outputs keyed by stage ID (ordered, deterministic).
    pub outputs: BTreeMap<String, Value>,
    /// Ordered history of completed stage executions.
    pub stages: Vec<StageRecord>,
    /// Partial `foreach` item outputs keyed by `stage_id -> item_index -> Value`, allowing crash
    /// recovery mid-fan-out without re-running completed items.
    #[serde(default)]
    pub foreach_partial: BTreeMap<String, BTreeMap<usize, Value>>,
    /// How each item in `foreach_partial` ended, keyed the same way. An item with an output and
    /// no entry here was checkpointed before this field existed and counts as completed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub foreach_items: BTreeMap<String, BTreeMap<usize, ForeachItemRecord>>,
    pub total_llm_calls: u32,
    pub total_tool_calls: u32,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meter: Option<Meter>,
}

impl WorkflowCheckpoint {
    pub fn new(run_id: String, workflow_name: String, entry: String) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            run_id,
            workflow_name,
            status: WorkflowRunStatus::Running,
            next_stage: Some(entry),
            outputs: BTreeMap::new(),
            stages: Vec::new(),
            foreach_partial: BTreeMap::new(),
            foreach_items: BTreeMap::new(),
            total_llm_calls: 0,
            total_tool_calls: 0,
            updated_at: rfc3339_now(),
            meter: None,
        }
    }

    fn record_stage(&mut self, record: StageRecord, next_stage: Option<String>) {
        self.total_llm_calls = self.total_llm_calls.saturating_add(record.llm_calls);
        self.total_tool_calls = self.total_tool_calls.saturating_add(record.tool_calls);
        self.outputs
            .insert(record.stage_id.clone(), record.output.clone());
        self.foreach_partial.remove(&record.stage_id);
        self.foreach_items.remove(&record.stage_id);
        self.stages.push(record);
        self.next_stage = next_stage;
    }

    /// Checkpoint one finished `foreach` item: its output and how it ended.
    pub fn record_foreach_outcome(&mut self, stage_id: &str, index: usize, item: &StageRecord) {
        self.apply_item(stage_id, index, item);
        self.updated_at = rfc3339_now();
    }

    pub(crate) fn apply_item(&mut self, stage_id: &str, index: usize, item: &StageRecord) {
        self.foreach_items
            .entry(stage_id.to_string())
            .or_default()
            .insert(index, ForeachItemRecord::of(item));
        self.foreach_partial
            .entry(stage_id.to_string())
            .or_default()
            .insert(index, item.output.clone());
    }

    /// The checkpointed items of a `foreach` stage, in index order: output and how each ended.
    pub fn foreach_done(&self, stage_id: &str) -> BTreeMap<usize, (Value, ForeachItemRecord)> {
        let records = self.foreach_items.get(stage_id);
        self.foreach_partial
            .get(stage_id)
            .into_iter()
            .flatten()
            .map(|(idx, output)| {
                let record = records
                    .and_then(|r| r.get(idx))
                    .cloned()
                    .unwrap_or_else(ForeachItemRecord::completed);
                (*idx, (output.clone(), record))
            })
            .collect()
    }
}

fn rfc3339_now() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// What a `foreach` stage's items add up to: the worst status (failed over blocked over
/// completed), the first error behind it, and every item's counts and transcript.
#[derive(Default)]
pub struct ForeachFold {
    /// `None` until an item failed or blocked.
    pub status: Option<StageStatus>,
    pub error: Option<String>,
    pub exit_gate_unmet: Vec<String>,
    pub llm_calls: u32,
    pub tool_calls: u32,
    pub transcripts: BTreeMap<usize, PathBuf>,
}

impl ForeachFold {
    pub fn add(&mut self, idx: usize, item: ForeachItemRecord) {
        self.llm_calls = self.llm_calls.saturating_add(item.llm_calls);
        self.tool_calls = self.tool_calls.saturating_add(item.tool_calls);
        let worse = match item.status {
            StageStatus::Failed => self.status != Some(StageStatus::Failed),
            StageStatus::Blocked => self.status.is_none(),
            _ => false,
        };
        if worse {
            self.status = Some(item.status);
        }
        if matches!(item.status, StageStatus::Failed | StageStatus::Blocked) && self.error.is_none()
        {
            self.error = item.error;
        }
        if let Some(path) = item.transcript_path {
            self.transcripts.insert(idx, path);
        }
        for tool in item.exit_gate_unmet {
            if !self.exit_gate_unmet.contains(&tool) {
                self.exit_gate_unmet.push(tool);
            }
        }
    }
}

/// Usage committed with a stage or a completed fan-out item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Meter {
    pub deadline_ms: u64,
    pub turns_used: u32,
    pub spent_usd: f64,
    pub unpriced_tokens: u64,
    definition: String,
}

impl WorkflowCheckpoint {
    /// Bind the execution to its definition and resolved inputs before dispatching work.
    pub fn start(&mut self, spec: &WorkflowSpec, definition: String, now_ms: u64) {
        self.meter = Some(Meter {
            deadline_ms: now_ms.saturating_add(spec.timeout_secs.saturating_mul(1000)),
            turns_used: 0,
            spent_usd: 0.0,
            unpriced_tokens: 0,
            definition,
        });
    }

    pub fn resume(
        &self,
        run_id: &str,
        spec: &WorkflowSpec,
        definition: &str,
    ) -> Result<&Meter, &'static str> {
        if self.version != CHECKPOINT_VERSION
            || self.run_id != run_id
            || self.workflow_name != spec.name
        {
            return Err("checkpoint version or workflow identity mismatch");
        }
        let meter = self
            .meter
            .as_ref()
            .ok_or("checkpoint predates durable accounting and cannot safely resume")?;
        if meter.definition != definition {
            return Err("workflow definition or inputs changed since checkpoint");
        }
        if !meter.spent_usd.is_finite() || meter.spent_usd < 0.0 {
            return Err("invalid checkpoint spend");
        }
        // Replay the edges before issuing any new work. Never dispatch a completed
        // stage again because a stale cursor points back into the history.
        let mut expected = spec.entry.as_str();
        let mut calls = (0u32, 0u32);
        for record in &self.stages {
            calls.0 = calls.0.saturating_add(record.llm_calls);
            calls.1 = calls.1.saturating_add(record.tool_calls);
            let stage = spec
                .stages
                .get(expected)
                .ok_or("unknown stage in checkpoint")?;
            if record.stage_id != expected
                || stage.kind != record.kind
                || self.outputs.get(expected) != Some(&record.output)
                || evaluate_transitions(&stage.transitions, record.status, &record.output)
                    != record.next_target
            {
                return Err("inconsistent checkpoint history");
            }
            expected = &record.next_target;
        }
        if calls != (self.total_llm_calls, self.total_tool_calls)
            || self.outputs.len() != self.stages.len()
        {
            return Err("inconsistent checkpoint totals or outputs");
        }
        if self.status == WorkflowRunStatus::Running {
            if self.next_stage.as_deref() != Some(expected) || !spec.stages.contains_key(expected) {
                return Err("inconsistent checkpoint cursor");
            }
        } else if self.next_stage.is_some() {
            return Err("terminal checkpoint contains pending work");
        } else if self.status != terminal_status(expected) {
            return Err("inconsistent terminal checkpoint status");
        }
        Ok(meter)
    }

    #[cfg(feature = "sqlite")]
    pub(crate) fn fold_foreach(
        &self,
        id: &str,
        kind: StageKind,
        count: usize,
        duration_ms: u64,
    ) -> Option<StageRecord> {
        if self.foreach_partial.get(id).map_or(0, BTreeMap::len) != count {
            return None;
        }
        // Fold in proposal order on both live completion and replay.
        let mut fold = ForeachFold::default();
        let mut output = Vec::with_capacity(count);
        for (index, (value, item)) in self.foreach_done(id) {
            if index != output.len() {
                return None;
            }
            fold.add(index, item);
            output.push(value);
        }

        let transcript_paths: Vec<_> = fold.transcripts.into_values().collect();
        Some(StageRecord {
            stage_id: id.into(),
            kind,
            status: fold.status.unwrap_or(StageStatus::Completed),
            output: Value::Array(output),
            next_target: String::new(),
            llm_calls: fold.llm_calls,
            tool_calls: fold.tool_calls,
            duration_ms,
            error: fold.error,
            transcript_path: transcript_paths.first().cloned(),
            transcript_paths,
            exit_gate_unmet: fold.exit_gate_unmet,
        })
    }

    #[cfg(feature = "sqlite")]
    pub(crate) fn recorded_calls(&self) -> u32 {
        self.foreach_items
            .values()
            .flat_map(|items| items.values())
            .fold(self.total_llm_calls, |n, item| {
                n.saturating_add(item.llm_calls)
            })
    }

    #[cfg(feature = "sqlite")]
    fn account(&mut self, turns_used: u32, spent_usd: f64, unpriced_tokens: u64) {
        if let Some(meter) = &mut self.meter {
            meter.turns_used = meter.turns_used.max(turns_used);
            meter.spent_usd = meter.spent_usd.max(spent_usd);
            meter.unpriced_tokens = meter.unpriced_tokens.max(unpriced_tokens);
        }
    }

    /// Check global limits before issuing the next stage. Individual fan-out workers
    /// also check their shared budget when they acquire a slot.
    pub fn next_effect(&mut self, expired: bool, over_budget: bool) -> StageEffect {
        let Some(stage) = &self.next_stage else {
            return StageEffect::Done;
        };
        if !expired && !over_budget {
            return StageEffect::Execute(stage.clone());
        }
        self.status = WorkflowRunStatus::Failed;
        self.next_stage = None;
        if expired {
            StageEffect::Deadline
        } else {
            StageEffect::SpendLimit
        }
    }

    /// Accept a receipt only for the stage currently awaiting completion.
    pub fn finish_stage(
        &mut self,
        spec: &WorkflowSpec,
        mut record: StageRecord,
    ) -> Result<(), &'static str> {
        let stage = spec.stages.get(&record.stage_id).ok_or("unknown stage")?;
        if self.status != WorkflowRunStatus::Running
            || self.next_stage.as_ref() != Some(&record.stage_id)
            || stage.kind != record.kind
        {
            return Err("unexpected stage receipt");
        }
        record.next_target =
            evaluate_transitions(&stage.transitions, record.status, &record.output);
        self.apply_stage(record);
        self.updated_at = rfc3339_now();
        Ok(())
    }

    pub(crate) fn apply_stage(&mut self, record: StageRecord) {
        let next = if is_terminal(&record.next_target) {
            self.status = terminal_status(&record.next_target);
            None
        } else {
            Some(record.next_target.clone())
        };
        self.record_stage(record, next);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum StageEffect {
    Execute(String),
    Deadline,
    SpendLimit,
    Done,
}

#[cfg(feature = "sqlite")]
impl Meter {
    pub(crate) fn follows(&self, prior: &Self) -> bool {
        self.definition == prior.definition
            && self.deadline_ms == prior.deadline_ms
            && self.turns_used >= prior.turns_used
            && self.spent_usd >= prior.spent_usd
            && self.unpriced_tokens >= prior.unpriced_tokens
    }
}

// Budget stops fail a run while its next graph edge still names a stage.
fn terminal_status(target: &str) -> WorkflowRunStatus {
    match target {
        TERMINAL_DONE => WorkflowRunStatus::Completed,
        TERMINAL_BLOCKED => WorkflowRunStatus::Blocked,
        _ => WorkflowRunStatus::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_resumed_foreach_fold_keeps_the_worst_status_and_its_first_error() {
        let item = |status, error: Option<&str>, unmet: &[&str]| ForeachItemRecord {
            status,
            error: error.map(str::to_string),
            exit_gate_unmet: unmet.iter().map(|t| t.to_string()).collect(),
            llm_calls: 1,
            tool_calls: 2,
            transcript_path: None,
        };
        let mut fold = ForeachFold::default();
        fold.add(0, item(StageStatus::Completed, None, &[]));
        assert_eq!(fold.status, None);
        fold.add(1, item(StageStatus::Blocked, Some("blocked"), &[]));
        fold.add(2, item(StageStatus::Failed, Some("failed"), &["read_file"]));
        fold.add(3, item(StageStatus::Blocked, Some("later"), &["read_file"]));
        assert_eq!(fold.status, Some(StageStatus::Failed));
        assert_eq!(fold.error.as_deref(), Some("blocked"));
        assert_eq!(fold.exit_gate_unmet, vec!["read_file".to_string()]);
        assert_eq!((fold.llm_calls, fold.tool_calls), (4, 8));
    }
}
