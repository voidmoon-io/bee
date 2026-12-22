//! Durable JSON checkpoint store for multi-stage workflows (MOON-351).
//!
//! Writes an atomic checkpoint after every completed stage (and after completed `foreach` items)
//! so multi-hour workflows resume cleanly at the exact next stage across crashes or restarts.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bee_core::workflow::{StageKind, StageStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use crate::dirfd;
use crate::session::history::validate_session_id;

pub const CHECKPOINT_VERSION: u32 = 1;
/// Upper bound on a single persisted workflow checkpoint file (32 MiB).
pub const MAX_CHECKPOINT_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("invalid workflow run id '{0}': {1}")]
    InvalidRunId(String, String),
    #[error("workflow checkpoint '{0}' not found")]
    NotFound(String),
    #[error("checkpoint I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("checkpoint JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Overall workflow run status persisted in the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowRunStatus {
    Running,
    Completed,
    Blocked,
    Failed,
}

/// One accepted (`!is_error`) `feedback` tool call extracted from an agent stage transcript
/// (MOON-378).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageFeedback {
    pub stage_id: String,
    pub scenario_id: String,
    pub model_id: String,
    pub turn: u32,
    pub call_id: String,
    pub arguments: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<PathBuf>,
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
    /// Accepted (`!is_error`) `feedback` tool calls recorded during this stage (MOON-378).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feedback: Vec<StageFeedback>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feedback: Vec<StageFeedback>,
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
            feedback: Vec::new(),
        }
    }

    pub(crate) fn of(record: &StageRecord) -> Self {
        Self {
            status: record.status,
            error: record.error.clone(),
            exit_gate_unmet: record.exit_gate_unmet.clone(),
            llm_calls: record.llm_calls,
            tool_calls: record.tool_calls,
            transcript_path: record.transcript_path.clone(),
            feedback: record.feedback.clone(),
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
        }
    }

    pub fn record_stage(&mut self, record: StageRecord, next_stage: Option<String>) {
        self.total_llm_calls = self.total_llm_calls.saturating_add(record.llm_calls);
        self.total_tool_calls = self.total_tool_calls.saturating_add(record.tool_calls);
        self.outputs
            .insert(record.stage_id.clone(), record.output.clone());
        self.foreach_partial.remove(&record.stage_id);
        self.foreach_items.remove(&record.stage_id);
        self.stages.push(record);
        self.next_stage = next_stage;
        self.updated_at = rfc3339_now();
    }

    pub fn record_foreach_item(&mut self, stage_id: &str, index: usize, value: Value) {
        self.foreach_partial
            .entry(stage_id.to_string())
            .or_default()
            .insert(index, value);
        self.updated_at = rfc3339_now();
    }

    /// Checkpoint one finished `foreach` item: its output and how it ended.
    pub fn record_foreach_outcome(&mut self, stage_id: &str, index: usize, item: &StageRecord) {
        self.foreach_items
            .entry(stage_id.to_string())
            .or_default()
            .insert(index, ForeachItemRecord::of(item));
        self.record_foreach_item(stage_id, index, item.output.clone());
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

/// Filesystem-backed atomic checkpoint store (`<root>/<run_id>.json`), anchored to an open
/// directory descriptor so symlinked roots/leaves, FIFOs, hardlinks, and predictable temporary
/// filename hijacks are refused.
#[derive(Debug, Clone)]
pub struct WorkflowStore {
    root: PathBuf,
    dir: Arc<File>,
}

impl WorkflowStore {
    pub fn open(root: PathBuf) -> Result<Self, CheckpointError> {
        let dir = dirfd::ensure_dir_path(&root, 0o700)?;
        Ok(Self {
            root,
            dir: Arc::new(dir),
        })
    }

    /// Default checkpoint directory: `$XDG_STATE_HOME/bee/workflows` or
    /// `$HOME/.local/state/bee/workflows`.
    pub fn default_dir() -> Option<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("bee").join("workflows"));
        }
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
        Some(
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("bee")
                .join("workflows"),
        )
    }

    pub fn path_for(&self, run_id: &str) -> Result<PathBuf, CheckpointError> {
        validate_session_id(run_id)
            .map_err(|e| CheckpointError::InvalidRunId(run_id.to_string(), e.to_string()))?;
        Ok(self.root.join(format!("{run_id}.json")))
    }

    fn entry_name(run_id: &str) -> Result<CString, CheckpointError> {
        validate_session_id(run_id)
            .map_err(|e| CheckpointError::InvalidRunId(run_id.to_string(), e.to_string()))?;
        CString::new(format!("{run_id}.json")).map_err(|_| {
            CheckpointError::InvalidRunId(
                run_id.to_string(),
                "run id contains NUL byte".to_string(),
            )
        })
    }

    pub fn load(&self, run_id: &str) -> Result<WorkflowCheckpoint, CheckpointError> {
        let name = Self::entry_name(run_id)?;
        let bytes = match dirfd::read_regular_bounded(&self.dir, &name, MAX_CHECKPOINT_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(CheckpointError::NotFound(run_id.to_string()));
            }
            Err(err) => return Err(CheckpointError::Io(err)),
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save(&self, checkpoint: &WorkflowCheckpoint) -> Result<(), CheckpointError> {
        let name = Self::entry_name(&checkpoint.run_id)?;
        let bytes = serde_json::to_vec_pretty(checkpoint)?;
        dirfd::write_file_atomic(&self.dir, &name, &bytes, 0o600)?;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn rfc3339_now() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn workflow_store_refuses_symlinks_hardlinks_and_predictable_tmp_hijack() {
        let dir = tempfile::tempdir().unwrap();
        let outside_dir = dir.path().join("outside-dir");
        fs::create_dir(&outside_dir).unwrap();
        let outside_secret = dir.path().join("secret.txt");
        fs::write(&outside_secret, "DO_NOT_OVERWRITE").unwrap();

        // 1. Symlinked store root must be refused.
        let root_link = dir.path().join("store-link");
        symlink(&outside_dir, &root_link).unwrap();
        assert!(
            WorkflowStore::open(root_link).is_err(),
            "symlinked checkpoint root must be refused"
        );

        let store_dir = dir.path().join("store");
        let store = WorkflowStore::open(store_dir.clone()).unwrap();
        assert_eq!(
            fs::metadata(&store_dir).unwrap().permissions().mode() & 0o077,
            0,
            "checkpoint store directory must be owner-only (0700)"
        );

        // 2. Pre-planted symlink at predictable tmp name `.run1.json.tmp-<pid>` must NOT be
        //    followed or overwrite the target file.
        let predicted_tmp = store_dir.join(format!(".run1.json.tmp-{}", std::process::id()));
        symlink(&outside_secret, &predicted_tmp).unwrap();
        let cp = WorkflowCheckpoint::new("run1".into(), "wf".into(), "start".into());
        store
            .save(&cp)
            .expect("save should use unique O_EXCL temp name");
        assert_eq!(
            fs::read_to_string(&outside_secret).unwrap(),
            "DO_NOT_OVERWRITE",
            "predictable tmp symlink must not be followed"
        );
        assert_eq!(
            fs::metadata(store_dir.join("run1.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0,
            "checkpoint file must be owner-only (0600)"
        );

        // 3. Symlinked checkpoint file must be refused on both load and save.
        symlink(&outside_secret, store_dir.join("sym-run.json")).unwrap();
        let sym_cp = WorkflowCheckpoint::new("sym-run".into(), "wf".into(), "start".into());
        assert!(
            store.load("sym-run").is_err(),
            "load must refuse symlink checkpoint"
        );
        assert!(
            store.save(&sym_cp).is_err(),
            "save must refuse symlink checkpoint"
        );
        assert_eq!(
            fs::read_to_string(&outside_secret).unwrap(),
            "DO_NOT_OVERWRITE"
        );

        // 4. Dangling symlink must return Io error, not NotFound.
        symlink(
            dir.path().join("nonexistent-target"),
            store_dir.join("dangling.json"),
        )
        .unwrap();
        assert!(
            matches!(store.load("dangling"), Err(CheckpointError::Io(_))),
            "dangling symlink must fail as Io error, not NotFound"
        );

        // 5. Hardlinked checkpoint file must be refused on both load and save.
        fs::hard_link(&outside_secret, store_dir.join("hl-run.json")).unwrap();
        let hl_cp = WorkflowCheckpoint::new("hl-run".into(), "wf".into(), "start".into());
        assert!(
            store.load("hl-run").is_err(),
            "load must refuse hardlinked checkpoint"
        );
        assert!(
            store.save(&hl_cp).is_err(),
            "save must refuse hardlinked checkpoint"
        );
        assert_eq!(
            fs::read_to_string(&outside_secret).unwrap(),
            "DO_NOT_OVERWRITE"
        );
    }
}
