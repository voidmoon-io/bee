//! Reversible runtime harness-state edits with rollback IDs and an append-only audit log
//! (MOON-353).
//!
//! This module manages **candidate** and **active** edits to non-authoritative harness artifacts:
//! - `note` — run/repo operating notes
//! - `skill` — instructions-only skills (ZERO capability grants)
//! - `playbook_draft` — draft workflow/playbook markdown notes
//!
//! ## Constitution invariants
//! 1. **Fail-closed authority boundary**: Protected surfaces (`policy`, `hooks`, `breaker`,
//!    `chrome`, `config`, `sandbox`, `permissions`, `grants`, `credentials`, `mcp`, etc.) and any
//!    path traversal (`..`, `/`, `\`) are rejected before any file is touched.
//! 2. **Zero capability gain from self-written skills**: Any `TargetKind::Skill` payload whose YAML
//!    frontmatter declares `requires`, `tools`, `optional-tools`, `filesystem`, `exec`, `net`,
//!    `network`, `http`, `mcp`, `policy`, `hooks`, `runtime`, `account`, `env`, `command`,
//!    `permissions`, `grants`, `sandbox`, or `kind != "skill"` (e.g., `kind: agent`) is rejected.
//! 3. **Candidate-first isolation**: Agent-authored proposals ALWAYS enter as
//!    [`RevisionStatus::Candidate`] and never overwrite or delete operator-promoted baselines.
//!    Promotion (`Candidate` -> `Active`) is strictly an operator action (`bee harness promote`),
//!    never exposed on the model-facing tool surface.
//! 4. **Reversible append-only audit log**: Every proposal, rollback, and operator promotion is
//!    appended to `ledger.jsonl` under the harness-state root (default `.bee/harness-state`), with
//!    `O_NOFOLLOW` symlink checks and an advisory file lock. Rolling back a revision ID appends a
//!    rollback event and restores the exact prior content (`before_content`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bee_core::safe_text::{safe_block, safe_line};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default harness-state directory relative to the project root.
pub const DEFAULT_DIR: &str = ".bee/harness-state";
/// Maximum artifact payload size in bytes (32 KiB).
pub const MAX_CONTENT_BYTES: usize = 32 * 1024;
/// Maximum trigger/reason text length in bytes.
pub const MAX_TRIGGER_BYTES: usize = 1024;
/// Maximum number of evidence references attached to a single revision.
pub const MAX_EVIDENCE_REFS: usize = 32;
/// Maximum length of an individual evidence reference.
pub const MAX_EVIDENCE_REF_BYTES: usize = 256;
/// Maximum target name length.
pub const MAX_NAME_LEN: usize = 64;

const LEDGER_FILE: &str = "ledger.jsonl";
const VIEW_FILE: &str = "view.json";
const LOCK_FILE: &str = ".lock";
const ARTIFACTS_DIR: &str = "artifacts";

/// Protected/authoritative target names or stems that runtime harness-state edits may NEVER touch.
const FORBIDDEN_TARGET_NAMES: &[&str] = &[
    "policy",
    "policies",
    "hook",
    "hooks",
    "breaker",
    "circuit-breaker",
    "circuit_breaker",
    "chrome",
    "enforcement",
    "enforce",
    "sandbox",
    "config",
    "bee",
    "bee.toml",
    "permissions",
    "permission",
    "grant",
    "grants",
    "credential",
    "credentials",
    "secret",
    "secrets",
    "auth",
    "mcp",
    "ceiling",
    "operator",
    "approval",
    "approvals",
    "ledger",
];

/// YAML frontmatter keys forbidden in agent-authored skills (normalized lowercase, `_` -> `-`).
const FORBIDDEN_SKILL_FRONTMATTER_KEYS: &[&str] = &[
    "requires",
    "tools",
    "optional-tools",
    "filesystem",
    "fs",
    "exec",
    "net",
    "network",
    "http",
    "mcp",
    "policy",
    "hooks",
    "hook",
    "runtime",
    "account",
    "accounts",
    "max-spend-usd",
    "turn-limit",
    "max-task-bytes",
    "isolation",
    "permissions",
    "grants",
    "capabilities",
    "sandbox",
    "env",
    "command",
    "chrome",
    "breaker",
    "approval",
];

/// Non-authoritative harness artifact categories eligible for reversible runtime edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Note,
    Skill,
    PlaybookDraft,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Note => "note",
            TargetKind::Skill => "skill",
            TargetKind::PlaybookDraft => "playbook_draft",
        }
    }

    fn subdir(self) -> &'static str {
        match self {
            TargetKind::Note => "notes",
            TargetKind::Skill => "skills",
            TargetKind::PlaybookDraft => "playbooks",
        }
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "note" | "notes" => Ok(TargetKind::Note),
            "skill" | "skills" => Ok(TargetKind::Skill),
            "playbook_draft" | "playbook-draft" | "playbook" => Ok(TargetKind::PlaybookDraft),
            other => Err(format!(
                "unsupported target_kind '{}' (allowed: note, skill, playbook_draft)",
                safe_line(other)
            )),
        }
    }
}

/// Lifecycle state of a harness-state revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionStatus {
    /// Proposed by the agent (or operator before promotion); isolated from operator baselines.
    Candidate,
    /// Promoted by an operator via `bee harness promote`.
    Active,
    /// Explicitly rolled back, restoring `before_content`.
    RolledBack,
}

impl RevisionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RevisionStatus::Candidate => "candidate",
            RevisionStatus::Active => "active",
            RevisionStatus::RolledBack => "rolled_back",
        }
    }
}

impl fmt::Display for RevisionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RevisionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "candidate" => Ok(RevisionStatus::Candidate),
            "active" => Ok(RevisionStatus::Active),
            "rolled_back" | "rolled-back" => Ok(RevisionStatus::RolledBack),
            other => Err(format!(
                "unknown revision status '{}' (allowed: candidate, active, rolled_back)",
                safe_line(other)
            )),
        }
    }
}

/// Who initiated a ledger event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorKind {
    Agent,
    Operator,
}

impl AuthorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthorKind::Agent => "agent",
            AuthorKind::Operator => "operator",
        }
    }
}

impl fmt::Display for AuthorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by [`HarnessStateStore`] operations. All policy/validation errors fail closed
/// without modifying the ledger or materialized artifacts.
#[derive(Debug, Error)]
pub enum HarnessStateError {
    #[error("validation refused: {0}")]
    Refused(String),
    #[error("revision not found: {0}")]
    NotFound(String),
    #[error("state conflict: {0}")]
    Conflict(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt ledger line {line}: {message}")]
    CorruptLedger { line: usize, message: String },
}

/// Input for proposing a new harness-state edit.
#[derive(Debug, Clone)]
pub struct ProposalInput {
    pub target_kind: TargetKind,
    pub name: String,
    pub content: String,
    pub trigger: String,
    pub evidence_refs: Vec<String>,
    pub author: AuthorKind,
}

/// Immutable snapshot of a proposed revision recorded in `ledger.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    pub id: String,
    pub ts: String,
    pub target_kind: TargetKind,
    pub name: String,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_content: Option<String>,
    pub after_content: String,
    pub diff: String,
    pub author: AuthorKind,
    pub status: RevisionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
}

/// Append-only event written as one JSON line in `ledger.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LedgerEvent {
    Proposed {
        revision: Revision,
    },
    RolledBack {
        id: String,
        target_revision_id: String,
        ts: String,
        reason: String,
        author: AuthorKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restored_content: Option<String>,
        diff: String,
    },
    Promoted {
        id: String,
        target_revision_id: String,
        ts: String,
        by: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
}

/// Folded view of a single revision, reflecting any subsequent rollback or operator promotion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRecord {
    pub id: String,
    pub ts: String,
    pub target_kind: TargetKind,
    pub name: String,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_content: Option<String>,
    pub after_content: String,
    pub diff: String,
    pub author: AuthorKind,
    pub status: RevisionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion_note: Option<String>,
}

/// Current materialized state of one `(target_kind, name)` artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentArtifact {
    pub target_kind: TargetKind,
    pub name: String,
    pub content: String,
    pub revision_id: String,
    pub status: RevisionStatus,
    pub author: AuthorKind,
}

/// Result returned when rolling back a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    pub rollback_event_id: String,
    pub target_revision_id: String,
    pub target_kind: TargetKind,
    pub name: String,
    pub restored_content: Option<String>,
    pub restored_revision_id: Option<String>,
    pub diff: String,
}

/// Complete folded state materialized from `ledger.jsonl`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateView {
    pub revisions: Vec<RevisionRecord>,
    /// Keyed by `<target_kind>:<name>` (e.g. `note:retry-guidance`).
    pub current: BTreeMap<String, CurrentArtifact>,
}

impl StateView {
    /// Look up one revision by ID.
    pub fn find_revision(&self, id: &str) -> Option<&RevisionRecord> {
        self.revisions.iter().find(|r| r.id == id)
    }

    /// Look up the current artifact content for `(target_kind, name)`.
    pub fn current_artifact(&self, kind: TargetKind, name: &str) -> Option<&CurrentArtifact> {
        self.current.get(&artifact_key(kind, name))
    }
}

/// Durable append-only store for reversible runtime harness-state edits.
#[derive(Debug, Clone)]
pub struct HarnessStateStore {
    root: PathBuf,
}

impl HarnessStateStore {
    /// Open or prepare a store rooted at `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { root: dir.into() }
    }

    /// Resolve a store directory, defaulting to `.bee/harness-state` under the current directory.
    pub fn resolve(explicit: Option<&Path>) -> Self {
        match explicit {
            Some(p) => Self::new(p),
            None => Self::new(DEFAULT_DIR),
        }
    }

    /// Root directory holding `ledger.jsonl`, `view.json`, and `artifacts/`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Path to the append-only audit log (`ledger.jsonl`).
    pub fn ledger_path(&self) -> PathBuf {
        self.root.join(LEDGER_FILE)
    }

    /// Path to the materialized JSON view (`view.json`).
    pub fn view_path(&self) -> PathBuf {
        self.root.join(VIEW_FILE)
    }

    /// Path to the materialized artifact file for `(kind, name)`.
    pub fn artifact_path(&self, kind: TargetKind, name: &str) -> PathBuf {
        self.root
            .join(ARTIFACTS_DIR)
            .join(kind.subdir())
            .join(format!("{name}.md"))
    }

    /// Read and fold the entire audit ledger into a [`StateView`]. Returns an empty view if the
    /// ledger does not exist yet.
    pub fn load_view(&self) -> Result<StateView, HarnessStateError> {
        let events = self.read_events()?;
        Ok(fold_events(&events))
    }

    /// Read all raw [`LedgerEvent`] entries in append order.
    pub fn read_events(&self) -> Result<Vec<LedgerEvent>, HarnessStateError> {
        let path = self.ledger_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        reject_symlink(&self.root)?;
        reject_symlink(&path)?;
        let file = open_readonly_nofollow(&path)?;
        let reader = BufReader::new(file);
        let mut events = Vec::new();
        for (idx, line) in reader.lines().enumerate() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: LedgerEvent =
                serde_json::from_str(trimmed).map_err(|e| HarnessStateError::CorruptLedger {
                    line: idx + 1,
                    message: e.to_string(),
                })?;
            events.push(event);
        }
        Ok(events)
    }

    /// Validate and append a new candidate revision.
    ///
    /// Agent proposals ALWAYS enter as [`RevisionStatus::Candidate`] and fail closed if they
    /// target protected surfaces or declare skill capabilities.
    pub fn propose(&self, input: ProposalInput) -> Result<RevisionRecord, HarnessStateError> {
        validate_proposal(&input)?;
        self.ensure_layout()?;
        let _lock = self.acquire_lock()?;

        let events = self.read_events()?;
        let view = fold_events(&events);
        let key = artifact_key(input.target_kind, &input.name);
        let prior = view.current.get(&key);

        // Agent proposals must not silently overwrite an operator-promoted Active baseline in place
        // without the prior content being recorded so rollback restores it cleanly. Still, status
        // ALWAYS enters as Candidate so operator promotion stays distinct from agent proposals.
        let before_content = prior.map(|a| a.content.clone());
        let supersedes = prior.map(|a| a.revision_id.clone());

        if before_content.as_deref() == Some(input.content.as_str()) {
            return Err(HarnessStateError::Conflict(format!(
                "{}:{} already has identical content (revision {})",
                input.target_kind,
                input.name,
                supersedes.as_deref().unwrap_or("none")
            )));
        }

        let seq = events.len() + 1;
        let ts = now_rfc3339();
        let id = make_event_id(
            "rev",
            seq,
            &ts,
            &format!("{}:{}:{}", input.target_kind, input.name, input.content),
        );
        let diff = unified_diff(
            &format!("{}/{}", input.target_kind.subdir(), input.name),
            before_content.as_deref(),
            Some(&input.content),
        );

        let revision = Revision {
            id: id.clone(),
            ts,
            target_kind: input.target_kind,
            name: input.name.clone(),
            trigger: input.trigger.trim().to_string(),
            before_content,
            after_content: input.content,
            diff,
            author: input.author,
            status: RevisionStatus::Candidate,
            evidence_refs: input.evidence_refs,
            supersedes,
        };

        let event = LedgerEvent::Proposed { revision };
        self.append_event(&event)?;

        let mut updated_events = events;
        updated_events.push(event);
        let new_view = fold_events(&updated_events);
        self.materialize(&new_view, input.target_kind, &input.name)?;

        new_view
            .find_revision(&id)
            .cloned()
            .ok_or(HarnessStateError::NotFound(id))
    }

    /// Roll back a revision ID, restoring its exact `before_content` and appending an auditable
    /// `RolledBack` event.
    pub fn rollback(
        &self,
        target_revision_id: &str,
        reason: &str,
        author: AuthorKind,
    ) -> Result<RollbackOutcome, HarnessStateError> {
        let trimmed_id = target_revision_id.trim();
        let trimmed_reason = reason.trim();
        if trimmed_id.is_empty() {
            return Err(HarnessStateError::Refused(
                "revision id must not be empty".into(),
            ));
        }
        if trimmed_reason.is_empty() {
            return Err(HarnessStateError::Refused(
                "rollback reason must not be empty".into(),
            ));
        }
        if trimmed_reason.len() > MAX_TRIGGER_BYTES {
            return Err(HarnessStateError::Refused(format!(
                "rollback reason exceeds {MAX_TRIGGER_BYTES} bytes"
            )));
        }

        self.ensure_layout()?;
        let _lock = self.acquire_lock()?;

        let events = self.read_events()?;
        let view = fold_events(&events);
        let target = view
            .find_revision(trimmed_id)
            .ok_or_else(|| HarnessStateError::NotFound(trimmed_id.to_string()))?
            .clone();

        if target.status == RevisionStatus::RolledBack {
            return Err(HarnessStateError::Conflict(format!(
                "revision '{}' is already rolled back",
                target.id
            )));
        }

        if author == AuthorKind::Agent && target.status == RevisionStatus::Active {
            return Err(HarnessStateError::Refused(format!(
                "agent cannot roll back operator-promoted active revision '{}'; use `bee harness rollback` as an operator",
                target.id
            )));
        }

        let key = artifact_key(target.target_kind, &target.name);
        if let Some(current) = view.current.get(&key) {
            if current.revision_id != target.id {
                return Err(HarnessStateError::Conflict(format!(
                    "cannot roll back '{}' while newer revision '{}' is current for {}; roll back '{}' first",
                    target.id, current.revision_id, key, current.revision_id
                )));
            }
        }

        let seq = events.len() + 1;
        let ts = now_rfc3339();
        let rollback_event_id = make_event_id(
            "rbk",
            seq,
            &ts,
            &format!("{}:{}", target.id, trimmed_reason),
        );
        let diff = unified_diff(
            &format!("{}/{}", target.target_kind.subdir(), target.name),
            Some(&target.after_content),
            target.before_content.as_deref(),
        );

        let event = LedgerEvent::RolledBack {
            id: rollback_event_id.clone(),
            target_revision_id: target.id.clone(),
            ts,
            reason: trimmed_reason.to_string(),
            author,
            restored_content: target.before_content.clone(),
            diff: diff.clone(),
        };
        self.append_event(&event)?;

        let mut updated_events = events;
        updated_events.push(event);
        let new_view = fold_events(&updated_events);
        self.materialize(&new_view, target.target_kind, &target.name)?;

        let restored_revision_id = new_view.current.get(&key).map(|a| a.revision_id.clone());

        Ok(RollbackOutcome {
            rollback_event_id,
            target_revision_id: target.id,
            target_kind: target.target_kind,
            name: target.name,
            restored_content: target.before_content,
            restored_revision_id,
            diff,
        })
    }

    /// Operator-only promotion: transition a `Candidate` revision to `Active`.
    ///
    /// Deliberately NOT exposed on the model-facing `harness_state` tool.
    pub fn promote(
        &self,
        target_revision_id: &str,
        by: &str,
        note: Option<&str>,
    ) -> Result<RevisionRecord, HarnessStateError> {
        let trimmed_id = target_revision_id.trim();
        let trimmed_by = by.trim();
        if trimmed_id.is_empty() {
            return Err(HarnessStateError::Refused(
                "revision id must not be empty".into(),
            ));
        }
        if trimmed_by.is_empty() {
            return Err(HarnessStateError::Refused(
                "operator identity (`by`) must not be empty".into(),
            ));
        }
        if let Some(n) = note {
            if n.len() > MAX_TRIGGER_BYTES {
                return Err(HarnessStateError::Refused(format!(
                    "promotion note exceeds {MAX_TRIGGER_BYTES} bytes"
                )));
            }
        }

        self.ensure_layout()?;
        let _lock = self.acquire_lock()?;

        let events = self.read_events()?;
        let view = fold_events(&events);
        let target = view
            .find_revision(trimmed_id)
            .ok_or_else(|| HarnessStateError::NotFound(trimmed_id.to_string()))?
            .clone();

        match target.status {
            RevisionStatus::RolledBack => {
                return Err(HarnessStateError::Conflict(format!(
                    "cannot promote rolled-back revision '{}'",
                    target.id
                )));
            }
            RevisionStatus::Active => {
                return Err(HarnessStateError::Conflict(format!(
                    "revision '{}' is already active",
                    target.id
                )));
            }
            RevisionStatus::Candidate => {}
        }

        let key = artifact_key(target.target_kind, &target.name);
        if let Some(current) = view.current.get(&key) {
            if current.revision_id != target.id {
                return Err(HarnessStateError::Conflict(format!(
                    "cannot promote superseded revision '{}'; current revision for {} is '{}'",
                    target.id, key, current.revision_id
                )));
            }
        }

        let seq = events.len() + 1;
        let ts = now_rfc3339();
        let event_id = make_event_id("prm", seq, &ts, &format!("{}:{}", target.id, trimmed_by));
        let event = LedgerEvent::Promoted {
            id: event_id,
            target_revision_id: target.id.clone(),
            ts,
            by: trimmed_by.to_string(),
            note: note
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };
        self.append_event(&event)?;

        let mut updated_events = events;
        updated_events.push(event);
        let new_view = fold_events(&updated_events);
        self.materialize(&new_view, target.target_kind, &target.name)?;

        new_view
            .find_revision(&target.id)
            .cloned()
            .ok_or(HarnessStateError::NotFound(target.id))
    }

    fn ensure_layout(&self) -> Result<(), HarnessStateError> {
        if self.root.exists() {
            reject_symlink(&self.root)?;
        }
        fs::create_dir_all(&self.root)?;
        reject_symlink(&self.root)?;
        let artifacts_root = self.root.join(ARTIFACTS_DIR);
        if artifacts_root.exists() {
            reject_symlink(&artifacts_root)?;
        }
        fs::create_dir_all(&artifacts_root)?;
        for kind in [
            TargetKind::Note,
            TargetKind::Skill,
            TargetKind::PlaybookDraft,
        ] {
            let sub = artifacts_root.join(kind.subdir());
            if sub.exists() {
                reject_symlink(&sub)?;
            }
            fs::create_dir_all(&sub)?;
        }
        Ok(())
    }

    fn acquire_lock(&self) -> Result<LockGuard, HarnessStateError> {
        let lock_path = self.root.join(LOCK_FILE);
        reject_symlink(&lock_path)?;
        let file = open_write_nofollow(&lock_path, false)?;
        flock_exclusive(&file)?;
        Ok(LockGuard { _file: file })
    }

    fn append_event(&self, event: &LedgerEvent) -> Result<(), HarnessStateError> {
        let path = self.ledger_path();
        reject_symlink(&path)?;
        let mut line = serde_json::to_string(event)
            .map_err(|e| HarnessStateError::Refused(format!("failed to serialize event: {e}")))?;
        line.push('\n');
        let mut file = open_write_nofollow(&path, true)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    fn materialize(
        &self,
        view: &StateView,
        kind: TargetKind,
        name: &str,
    ) -> Result<(), HarnessStateError> {
        let view_path = self.view_path();
        reject_symlink(&view_path)?;
        let json = serde_json::to_string_pretty(view)
            .map_err(|e| HarnessStateError::Refused(format!("failed to serialize view: {e}")))?;
        write_atomic_nofollow(&view_path, json.as_bytes())?;

        let artifact_path = self.artifact_path(kind, name);
        reject_symlink(&artifact_path)?;
        let key = artifact_key(kind, name);
        match view.current.get(&key) {
            Some(art) => write_atomic_nofollow(&artifact_path, art.content.as_bytes())?,
            None => {
                if artifact_path.exists() {
                    fs::remove_file(&artifact_path)?;
                }
            }
        }
        Ok(())
    }
}

/// Deterministic fold of append-only [`LedgerEvent`]s into [`StateView`].
pub fn fold_events(events: &[LedgerEvent]) -> StateView {
    let mut revisions: Vec<RevisionRecord> = Vec::new();
    let mut index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    // Per `<kind>:<name>` stack of non-rolled-back revision indices so rolling back the tip
    // deterministically restores the exact prior revision metadata and content.
    let mut stacks: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for event in events {
        match event {
            LedgerEvent::Proposed { revision } => {
                let idx = revisions.len();
                let key = artifact_key(revision.target_kind, &revision.name);
                revisions.push(RevisionRecord {
                    id: revision.id.clone(),
                    ts: revision.ts.clone(),
                    target_kind: revision.target_kind,
                    name: revision.name.clone(),
                    trigger: revision.trigger.clone(),
                    before_content: revision.before_content.clone(),
                    after_content: revision.after_content.clone(),
                    diff: revision.diff.clone(),
                    author: revision.author,
                    status: revision.status,
                    evidence_refs: revision.evidence_refs.clone(),
                    supersedes: revision.supersedes.clone(),
                    rolled_back_by: None,
                    rolled_back_reason: None,
                    rolled_back_at: None,
                    promoted_by: None,
                    promoted_at: None,
                    promotion_note: None,
                });
                index_by_id.insert(revision.id.clone(), idx);
                stacks.entry(key).or_default().push(idx);
            }
            LedgerEvent::RolledBack {
                id,
                target_revision_id,
                ts,
                reason,
                ..
            } => {
                if let Some(&idx) = index_by_id.get(target_revision_id) {
                    let rec = &mut revisions[idx];
                    rec.status = RevisionStatus::RolledBack;
                    rec.rolled_back_by = Some(id.clone());
                    rec.rolled_back_reason = Some(reason.clone());
                    rec.rolled_back_at = Some(ts.clone());
                    let key = artifact_key(rec.target_kind, &rec.name);
                    if let Some(stack) = stacks.get_mut(&key) {
                        stack.retain(|&i| i != idx);
                    }
                }
            }
            LedgerEvent::Promoted {
                target_revision_id,
                ts,
                by,
                note,
                ..
            } => {
                if let Some(&idx) = index_by_id.get(target_revision_id) {
                    let rec = &mut revisions[idx];
                    rec.status = RevisionStatus::Active;
                    rec.promoted_by = Some(by.clone());
                    rec.promoted_at = Some(ts.clone());
                    rec.promotion_note = note.clone();
                }
            }
        }
    }

    let mut current = BTreeMap::new();
    for (key, stack) in stacks {
        if let Some(&tip_idx) = stack.last() {
            let rec = &revisions[tip_idx];
            current.insert(
                key,
                CurrentArtifact {
                    target_kind: rec.target_kind,
                    name: rec.name.clone(),
                    content: rec.after_content.clone(),
                    revision_id: rec.id.clone(),
                    status: rec.status,
                    author: rec.author,
                },
            );
        }
    }

    StateView { revisions, current }
}

/// Fail-closed validation for any proposed harness-state edit.
pub fn validate_proposal(input: &ProposalInput) -> Result<(), HarnessStateError> {
    validate_target_name(&input.name)?;

    if input.trigger.trim().is_empty() {
        return Err(HarnessStateError::Refused(
            "trigger/reason must not be empty".into(),
        ));
    }
    if input.trigger.len() > MAX_TRIGGER_BYTES {
        return Err(HarnessStateError::Refused(format!(
            "trigger exceeds maximum length of {MAX_TRIGGER_BYTES} bytes"
        )));
    }
    if input.content.trim().is_empty() {
        return Err(HarnessStateError::Refused(
            "content must not be empty".into(),
        ));
    }
    if input.content.len() > MAX_CONTENT_BYTES {
        return Err(HarnessStateError::Refused(format!(
            "content exceeds maximum size of {MAX_CONTENT_BYTES} bytes"
        )));
    }
    if input.content.contains('\0') {
        return Err(HarnessStateError::Refused(
            "content must not contain NUL bytes".into(),
        ));
    }
    if input.evidence_refs.len() > MAX_EVIDENCE_REFS {
        return Err(HarnessStateError::Refused(format!(
            "too many evidence_refs (max {MAX_EVIDENCE_REFS})"
        )));
    }
    for r in &input.evidence_refs {
        if r.trim().is_empty() || r.len() > MAX_EVIDENCE_REF_BYTES {
            return Err(HarnessStateError::Refused(format!(
                "evidence_ref must be 1..={MAX_EVIDENCE_REF_BYTES} bytes"
            )));
        }
    }

    if input.target_kind == TargetKind::Skill {
        validate_instructions_only_skill(&input.content)?;
    }

    Ok(())
}

/// Validate that a target name is safe, confined, and does not touch protected authority surfaces.
pub fn validate_target_name(name: &str) -> Result<(), HarnessStateError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(HarnessStateError::Refused(format!(
            "target name must be 1..={MAX_NAME_LEN} ASCII characters"
        )));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.starts_with('.') {
        return Err(HarnessStateError::Refused(format!(
            "target name '{}' contains forbidden path characters",
            safe_line(name)
        )));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(HarnessStateError::Refused(
            "target name must not be empty".into(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(HarnessStateError::Refused(format!(
            "target name '{}' must start with an ASCII letter or digit",
            safe_line(name)
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(HarnessStateError::Refused(format!(
            "target name '{}' may contain only ASCII letters, digits, '-', '_', '.'",
            safe_line(name)
        )));
    }

    let lower = name.to_ascii_lowercase();
    let stem = lower
        .split_once('.')
        .map(|(s, _)| s)
        .unwrap_or(lower.as_str());
    for forbidden in FORBIDDEN_TARGET_NAMES {
        if lower == *forbidden
            || stem == *forbidden
            || lower.starts_with(&format!("{forbidden}-"))
            || lower.starts_with(&format!("{forbidden}_"))
            || lower.starts_with(&format!("{forbidden}."))
            || lower.ends_with(&format!("-{forbidden}"))
            || lower.ends_with(&format!("_{forbidden}"))
        {
            return Err(HarnessStateError::Refused(format!(
                "target '{}' is a protected harness authority surface and cannot be edited at runtime",
                safe_line(name)
            )));
        }
    }

    Ok(())
}

/// Enforce Constitution IV & MOON-353: self-written skills are strictly instructions-only and MUST
/// NEVER declare capability requests, tool lists, agent definitions, or runtime configuration.
pub fn validate_instructions_only_skill(content: &str) -> Result<(), HarnessStateError> {
    let trimmed = content.trim_start_matches('\u{feff}');
    let Some(rest) = trimmed
        .strip_prefix("---\n")
        .or_else(|| trimmed.strip_prefix("---\r\n"))
    else {
        // Plain markdown instructions with no YAML frontmatter are allowed (zero capability gain).
        return Ok(());
    };

    let Some((yaml_block, _body)) = split_frontmatter(rest) else {
        return Err(HarnessStateError::Refused(
            "skill frontmatter is missing closing '---' delimiter".into(),
        ));
    };

    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(yaml_block).map_err(|e| {
        HarnessStateError::Refused(format!(
            "skill frontmatter is not valid YAML: {}",
            safe_line(&e.to_string())
        ))
    })?;

    let mapping = value.as_mapping().ok_or_else(|| {
        HarnessStateError::Refused("skill frontmatter must be a YAML mapping".into())
    })?;

    for (k, v) in mapping {
        let Some(key_str) = k.as_str() else {
            return Err(HarnessStateError::Refused(
                "skill frontmatter keys must be strings".into(),
            ));
        };
        let normalized = key_str.trim().to_ascii_lowercase().replace('_', "-");
        if FORBIDDEN_SKILL_FRONTMATTER_KEYS.contains(&normalized.as_str()) {
            return Err(HarnessStateError::Refused(format!(
                "skill frontmatter key '{}' is forbidden: runtime-authored skills are strictly instructions-only and grant zero capabilities",
                safe_line(key_str)
            )));
        }
        if normalized == "kind" {
            let Some(kind_val) = v.as_str() else {
                return Err(HarnessStateError::Refused(
                    "skill frontmatter 'kind' must be 'skill'".into(),
                ));
            };
            if !kind_val.eq_ignore_ascii_case("skill") {
                return Err(HarnessStateError::Refused(format!(
                    "skill frontmatter 'kind: {}' is forbidden: runtime-authored skills cannot define agents or other kinds",
                    safe_line(kind_val)
                )));
            }
        }
    }

    Ok(())
}

fn split_frontmatter(rest: &str) -> Option<(&str, &str)> {
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let stripped = line.trim_end_matches(&['\r', '\n'][..]);
        if stripped == "---" {
            return Some((&rest[..offset], &rest[offset + line.len()..]));
        }
        offset += line.len();
    }
    if rest.trim_end_matches(&['\r', '\n'][..]) == "---" {
        return Some(("", ""));
    }
    None
}

/// Format a sanitized human/model-readable listing of revisions.
pub fn format_list(
    view: &StateView,
    kind_filter: Option<TargetKind>,
    status_filter: Option<RevisionStatus>,
) -> String {
    let mut out = String::from("[bee harness data] Harness-state revisions\n");
    let mut count = 0usize;
    for rec in &view.revisions {
        if kind_filter.is_some_and(|k| rec.target_kind != k) {
            continue;
        }
        if status_filter.is_some_and(|s| rec.status != s) {
            continue;
        }
        count += 1;
        out.push_str(&format!(
            "{}  [{}]  {}:{}  author={}  ts={}\n    trigger: {}\n",
            safe_line(&rec.id),
            rec.status,
            rec.target_kind,
            safe_line(&rec.name),
            rec.author,
            safe_line(&rec.ts),
            safe_line(&rec.trigger),
        ));
        if let Some(by) = &rec.promoted_by {
            out.push_str(&format!("    promoted_by: {}\n", safe_line(by)));
        }
        if let Some(reason) = &rec.rolled_back_reason {
            out.push_str(&format!(
                "    rolled_back: {} ({})\n",
                safe_line(rec.rolled_back_by.as_deref().unwrap_or("")),
                safe_line(reason)
            ));
        }
    }
    if count == 0 {
        out.push_str("(no matching revisions)\n");
    }
    out
}

/// Format a sanitized detailed view of one revision (metadata + diff + content).
pub fn format_revision(rec: &RevisionRecord) -> String {
    let mut out = String::from("[bee harness data] Harness-state revision\n");
    out.push_str(&format!("id: {}\n", safe_line(&rec.id)));
    out.push_str(&format!("status: {}\n", rec.status));
    out.push_str(&format!(
        "target: {}:{}\n",
        rec.target_kind,
        safe_line(&rec.name)
    ));
    out.push_str(&format!("author: {}\n", rec.author));
    out.push_str(&format!("ts: {}\n", safe_line(&rec.ts)));
    out.push_str(&format!("trigger: {}\n", safe_line(&rec.trigger)));
    if let Some(sup) = &rec.supersedes {
        out.push_str(&format!("supersedes: {}\n", safe_line(sup)));
    }
    if !rec.evidence_refs.is_empty() {
        let refs: Vec<String> = rec
            .evidence_refs
            .iter()
            .map(|r| safe_line(r).into_owned())
            .collect();
        out.push_str(&format!("evidence_refs: {}\n", refs.join(", ")));
    }
    if let Some(by) = &rec.promoted_by {
        out.push_str(&format!(
            "promoted_by: {} at {}\n",
            safe_line(by),
            safe_line(rec.promoted_at.as_deref().unwrap_or(""))
        ));
    }
    if let Some(note) = &rec.promotion_note {
        out.push_str(&format!("promotion_note: {}\n", safe_line(note)));
    }
    if let Some(rb_id) = &rec.rolled_back_by {
        out.push_str(&format!(
            "rolled_back_by: {} at {} (reason: {})\n",
            safe_line(rb_id),
            safe_line(rec.rolled_back_at.as_deref().unwrap_or("")),
            safe_line(rec.rolled_back_reason.as_deref().unwrap_or(""))
        ));
    }
    out.push_str("\n--- diff ---\n");
    out.push_str(&safe_block(&rec.diff));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\n--- content ---\n");
    out.push_str(&safe_block(&rec.after_content));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Format a sanitized diff view for one revision.
pub fn format_diff(rec: &RevisionRecord) -> String {
    let mut out = format!(
        "[bee harness data] Diff for {} ({}:{}, status={})\n",
        safe_line(&rec.id),
        rec.target_kind,
        safe_line(&rec.name),
        rec.status
    );
    out.push_str(&safe_block(&rec.diff));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn artifact_key(kind: TargetKind, name: &str) -> String {
    format!("{kind}:{name}")
}

/// Pure-Rust line-level unified diff (LCS-based for clean minimal hunks, falling back to full
/// replacement if line count is very large).
pub fn unified_diff(label: &str, before: Option<&str>, after: Option<&str>) -> String {
    let old_label = if before.is_some() {
        format!("a/{label}")
    } else {
        "/dev/null".to_string()
    };
    let new_label = if after.is_some() {
        format!("b/{label}")
    } else {
        "/dev/null".to_string()
    };

    let old_lines: Vec<&str> = before.map(|s| s.lines().collect()).unwrap_or_default();
    let new_lines: Vec<&str> = after.map(|s| s.lines().collect()).unwrap_or_default();

    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    if old_lines.is_empty() && new_lines.is_empty() {
        return out;
    }

    out.push_str(&format!(
        "@@ -1,{} +1,{} @@\n",
        old_lines.len(),
        new_lines.len()
    ));

    // Bound DP table size so adversarial inputs cannot blow memory or CPU.
    const MAX_LCS_CELLS: usize = 200_000;
    if old_lines.len().saturating_mul(new_lines.len()) <= MAX_LCS_CELLS {
        let m = old_lines.len();
        let n = new_lines.len();
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if old_lines[i] == new_lines[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if old_lines[i] == new_lines[j] {
                out.push(' ');
                out.push_str(old_lines[i]);
                out.push('\n');
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push('-');
                out.push_str(old_lines[i]);
                out.push('\n');
                i += 1;
            } else {
                out.push('+');
                out.push_str(new_lines[j]);
                out.push('\n');
                j += 1;
            }
        }
        while i < m {
            out.push('-');
            out.push_str(old_lines[i]);
            out.push('\n');
            i += 1;
        }
        while j < n {
            out.push('+');
            out.push_str(new_lines[j]);
            out.push('\n');
            j += 1;
        }
    } else {
        for l in old_lines {
            out.push('-');
            out.push_str(l);
            out.push('\n');
        }
        for l in new_lines {
            out.push('+');
            out.push_str(l);
            out.push('\n');
        }
    }

    out
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn make_event_id(prefix: &str, seq: usize, ts: &str, material: &str) -> String {
    // 64-bit FNV-1a hash — deterministic, zero extra deps, paired with monotonic `seq`.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in prefix
        .bytes()
        .chain(seq.to_le_bytes())
        .chain(ts.bytes())
        .chain(material.bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{prefix}-{seq:04}-{:08x}", (hash & 0xffff_ffff) as u32)
}

fn reject_symlink(path: &Path) -> Result<(), HarnessStateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(HarnessStateError::Refused(format!(
            "refusing to follow symlink at '{}'",
            safe_line(&path.display().to_string())
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HarnessStateError::Io(e)),
    }
}

fn open_readonly_nofollow(path: &Path) -> Result<File, HarnessStateError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

fn open_write_nofollow(path: &Path, append: bool) -> Result<File, HarnessStateError> {
    let mut opts = OpenOptions::new();
    opts.create(true);
    if append {
        opts.append(true);
    } else {
        opts.write(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), HarnessStateError> {
    reject_symlink(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("harness"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    reject_symlink(&tmp_path)?;
    {
        let mut f = open_write_nofollow(&tmp_path, false)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

struct LockGuard {
    _file: File,
}

#[cfg(unix)]
fn flock_exclusive(file: &File) -> Result<(), HarnessStateError> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `file` holds a valid open descriptor for the duration of the lock guard.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(HarnessStateError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn flock_exclusive(_file: &File) -> Result<(), HarnessStateError> {
    Ok(())
}
