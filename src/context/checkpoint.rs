//! Typed compaction checkpoints, reference catalogs, and live staleness detection (Phase 2).
//!
//! When `[context] cache_hot_compaction = true`, compaction runs over the live conversation prefix
//! with the same system prompt and tool declarations (including the reserved [`COMPACTION_SUBMIT_TOOL`]
//! schema) so provider prompt caches stay hot. Instead of free-form prose, the model submits a
//! typed [`Checkpoint`] citing handles from a harness-built reference catalog:
//! - Plan milestones (`ms:<id>`), recording observed status & verification state
//! - Active lessons (`lesson:<id>`), recording observed lifecycle state (`alive` / `suspect` / `dead`)
//! - Background jobs (`job:<id>`), recording observed running/exited status
//! - Immutable evidence receipts (`rcpt:<id>`)
//!
//! Handles not present in the harness-supplied catalog are dropped on submission so the model can
//! never fabricate references. On subsequent turns, [`CheckpointChangesContributor`] resolves each
//! cited mutable handle against live session authorities and emits a one-shot `NextRequest` notice
//! only when a cited reference's state has actually changed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::context::compact::CallNote;
use crate::context::contributors::{
    ContextContributor, Contribution, ContributionClass, ContributionLifetime, RequestSnapshot,
};
use crate::plan::SharedPlan;
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::job::JobTable;
use crate::tools::runtime::EffectClass;
use crate::tools::{Tool, ToolResult};

/// Reserved tool name advertised on ordinary turns (when `cache_hot_compaction = true`) and forced
/// during compaction so the tool-schema prompt prefix stays byte-identical.
pub const COMPACTION_SUBMIT_TOOL: &str = "compaction_submit";

/// Current typed checkpoint schema version.
pub const CHECKPOINT_FORMAT: u32 = 1;

/// Priority of `checkpoint-changes` delta notices (ahead of stuck reminders, after date rollover).
pub const PRIORITY_CHECKPOINT_CHANGES: i32 = -200;

/// Bounds matching Autolith's compact continuation envelope.
pub const MAX_INTENT_CHARS: usize = 1_024;
pub const MAX_NEXT_CHARS: usize = 512;
pub const MAX_NOTE_CHARS: usize = 768;
pub const MAX_NOTES: usize = 16;
pub const MAX_REFS_PER_ROW: usize = 8;
pub const MAX_CATALOG_REFS: usize = 64;
const MAX_LABEL_CHARS: usize = 120;

/// Semantic kind of one checkpoint note, rendered in canonical order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointNoteKind {
    Decision,
    Constraint,
    Completed,
    Open,
    Uncertainty,
}

impl CheckpointNoteKind {
    pub fn heading(self) -> &'static str {
        match self {
            Self::Decision => "Decisions",
            Self::Constraint => "Constraints",
            Self::Completed => "Completed",
            Self::Open => "Open",
            Self::Uncertainty => "Uncertain",
        }
    }

    pub const ALL: [Self; 5] = [
        Self::Decision,
        Self::Constraint,
        Self::Completed,
        Self::Open,
        Self::Uncertainty,
    ];
}

/// One typed fact recorded in a [`Checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointNote {
    pub kind: CheckpointNoteKind,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
}

/// Kind of entity a [`CheckpointRef`] points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointRefKind {
    PlanMilestone,
    Lesson,
    Job,
    Receipt,
}

/// One harness-minted catalog reference that a checkpoint may cite.
///
/// Mutable kinds (`PlanMilestone`, `Lesson`, `Job`) carry `observed = Some(state)` at capture time
/// so later turns can detect and report live state transitions. Immutable kinds (`Receipt`) carry
/// `observed = None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointRef {
    pub handle: String,
    pub kind: CheckpointRefKind,
    pub label: String,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
}

/// A validated, typed compaction checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub format: u32,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<CheckpointNote>,
    pub next: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_refs: Vec<String>,
    /// Subset of catalog references actually cited by `notes` or `next_refs`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<CheckpointRef>,
}

impl Checkpoint {
    /// Render this checkpoint into concise, human- and model-readable text suitable for wrapping
    /// inside `SummaryState`'s nonced `<untrusted-data source="bee:summary">` envelope.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if !self.intent.is_empty() {
            out.push_str("Intent: ");
            out.push_str(&self.intent);
            out.push('\n');
        }
        for kind in CheckpointNoteKind::ALL {
            let matching: Vec<&CheckpointNote> =
                self.notes.iter().filter(|n| n.kind == kind).collect();
            if matching.is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(kind.heading());
            out.push_str(":\n");
            for note in matching {
                out.push_str("- ");
                out.push_str(&note.text);
                if !note.refs.is_empty() {
                    out.push_str(" [");
                    out.push_str(&note.refs.join(", "));
                    out.push(']');
                }
                out.push('\n');
            }
        }
        if !self.next.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str("Next: ");
            out.push_str(&self.next);
            if !self.next_refs.is_empty() {
                out.push_str(" [");
                out.push_str(&self.next_refs.join(", "));
                out.push(']');
            }
            out.push('\n');
        }
        if !self.references.is_empty() {
            out.push_str("\nCited references:\n");
            for r in &self.references {
                out.push_str("- ");
                out.push_str(&r.handle);
                out.push_str(": ");
                out.push_str(&r.label);
                if let Some(obs) = &r.observed {
                    out.push_str(" (at checkpoint: ");
                    out.push_str(obs);
                    out.push(')');
                }
                out.push('\n');
            }
        }
        out.trim_end().to_string()
    }
}

/// Live lesson-state lookup callback returning `lesson_id -> (summary_label, state_label)`.
pub type LessonStateLoader = Arc<dyn Fn() -> BTreeMap<String, (String, String)> + Send + Sync>;

/// Live session authorities consulted to build reference catalogs and detect post-checkpoint drift.
#[derive(Clone, Default)]
pub struct CheckpointAuthorities {
    pub plan: Option<SharedPlan>,
    pub jobs: Option<Arc<JobTable>>,
    /// Live lesson state lookup (maps lesson ID -> `(summary_label, state_label)`).
    /// Supplied by a lightweight closure or ledger adapter so staleness checks work cleanly
    /// regardless of feature flags and are trivially unit-testable.
    pub lesson_states: Option<LessonStateLoader>,
}

impl std::fmt::Debug for CheckpointAuthorities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckpointAuthorities")
            .field("has_plan", &self.plan.is_some())
            .field("has_jobs", &self.jobs.is_some())
            .field("has_lessons", &self.lesson_states.is_some())
            .finish()
    }
}

impl CheckpointAuthorities {
    /// Resolve the current state string for `reference`, or `None` if it is immutable (`Receipt`)
    /// or no longer exists.
    pub fn resolve_state(&self, reference: &CheckpointRef) -> Option<String> {
        match reference.kind {
            CheckpointRefKind::PlanMilestone => {
                let plan = self.plan.as_ref()?;
                let guard = plan.lock().unwrap_or_else(|e| e.into_inner());
                let m = guard
                    .milestones
                    .iter()
                    .find(|m| m.id == reference.target_id)?;
                Some(format!("{}, {}", m.status.label(), m.verification.badge()))
            }
            CheckpointRefKind::Lesson => {
                let loader = self.lesson_states.as_ref()?;
                let map = loader();
                map.get(&reference.target_id)
                    .map(|(_, state)| state.clone())
            }
            CheckpointRefKind::Job => {
                let jobs = self.jobs.as_ref()?;
                jobs.status_snapshots()
                    .into_iter()
                    .find(|(id, _)| id == &reference.target_id)
                    .map(|(_, status)| status)
            }
            CheckpointRefKind::Receipt => None,
        }
    }

    /// Build a live snapshot of mutable authority references (plan milestones, lessons, jobs).
    pub fn mutable_references(&self) -> Vec<CheckpointRef> {
        let mut refs = Vec::new();
        if let Some(plan) = &self.plan {
            let guard = plan.lock().unwrap_or_else(|e| e.into_inner());
            for m in &guard.milestones {
                refs.push(CheckpointRef {
                    handle: format!("ms:{}", m.id),
                    kind: CheckpointRefKind::PlanMilestone,
                    label: format!("milestone {:?}", clip_label(&m.title)),
                    target_id: m.id.clone(),
                    observed: Some(format!("{}, {}", m.status.label(), m.verification.badge())),
                });
            }
        }
        if let Some(loader) = &self.lesson_states {
            for (id, (text, state)) in loader() {
                refs.push(CheckpointRef {
                    handle: format!("lesson:{id}"),
                    kind: CheckpointRefKind::Lesson,
                    label: format!("lesson {:?}", clip_label(&text)),
                    target_id: id,
                    observed: Some(state),
                });
            }
        }
        if let Some(jobs) = &self.jobs {
            for (id, status) in jobs.status_snapshots() {
                refs.push(CheckpointRef {
                    handle: format!("job:{id}"),
                    kind: CheckpointRefKind::Job,
                    label: format!("background job {id}"),
                    target_id: id,
                    observed: Some(status),
                });
            }
        }
        refs
    }
}

/// Build the bounded harness reference catalog offered to a cache-hot compaction call.
///
/// Order of precedence (preserving the freshest live state on duplicates):
/// 1. Live mutable authorities (plan milestones, lessons, background jobs)
/// 2. Prior checkpoint references (carried over if not already listed)
/// 3. Evidence receipts from `notes`
pub fn build_reference_catalog(
    authorities: &CheckpointAuthorities,
    prior: Option<&Checkpoint>,
    notes: &HashMap<String, CallNote>,
) -> Vec<CheckpointRef> {
    let mut out: Vec<CheckpointRef> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push = |r: CheckpointRef| {
        if out.len() < MAX_CATALOG_REFS && seen.insert(r.handle.clone()) {
            out.push(r);
        }
    };

    for r in authorities.mutable_references() {
        push(r);
    }
    if let Some(prev) = prior {
        for r in &prev.references {
            let refreshed = CheckpointRef {
                observed: match r.kind {
                    CheckpointRefKind::Receipt => None,
                    _ => authorities.resolve_state(r).or_else(|| r.observed.clone()),
                },
                ..r.clone()
            };
            push(refreshed);
        }
    }

    // Deterministic ordering of receipts by call_id so the catalog prompt is reproducible.
    let mut receipt_notes: Vec<(&String, &CallNote)> =
        notes.iter().filter(|(_, n)| n.receipt.is_some()).collect();
    receipt_notes.sort_by_key(|(a, _)| *a);
    for (_, note) in receipt_notes {
        let Some(rcpt) = &note.receipt else {
            continue;
        };
        push(CheckpointRef {
            handle: format!("rcpt:{rcpt}"),
            kind: CheckpointRefKind::Receipt,
            label: format!(
                "{} ({}, {})",
                note.tool,
                note.stub_outcome(),
                clip_label(&note.args_short)
            ),
            target_id: rcpt.clone(),
            observed: None,
        });
    }

    out
}

/// Render the catalog for inclusion in the tail compaction instructions.
pub fn format_reference_catalog(catalog: &[CheckpointRef]) -> String {
    if catalog.is_empty() {
        return "Reference catalog: (none)\n".to_string();
    }
    let mut out = String::from(
        "Reference catalog (cite ONLY handles listed below in `refs` / `next_refs`; never invent handles):\n",
    );
    for r in catalog {
        out.push_str("- ");
        out.push_str(&r.handle);
        out.push_str(" — ");
        out.push_str(&r.label);
        if let Some(obs) = &r.observed {
            out.push_str(" [state: ");
            out.push_str(obs);
            out.push(']');
        }
        out.push('\n');
    }
    out
}

/// JSON Schema for the reserved [`COMPACTION_SUBMIT_TOOL`] tool.
pub fn compaction_submit_schema() -> ToolSchema {
    ToolSchema {
        name: COMPACTION_SUBMIT_TOOL.into(),
        description: "Submit the structured checkpoint that replaces earlier conversation turns \
            during harness compaction. Call this tool ONLY when bee explicitly instructs you to \
            compact the conversation; never call it during ordinary work."
            .into(),
        parameters: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["intent", "notes", "next", "next_refs"],
            "properties": {
                "intent": {
                    "type": "string",
                    "description": "What the user wants done (concise, at most 1024 chars)."
                },
                "notes": {
                    "type": "array",
                    "description": "Up to 16 typed notes preserving key progress, decisions, constraints, denials, and open uncertainties.",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["kind", "text", "refs"],
                        "properties": {
                            "kind": {
                                "type": "string",
                                "enum": ["decision", "constraint", "completed", "open", "uncertainty"]
                            },
                            "text": {
                                "type": "string",
                                "description": "One concise fact (at most 768 chars)."
                            },
                            "refs": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Handles from the reference catalog supporting this note."
                            }
                        }
                    }
                },
                "next": {
                    "type": "string",
                    "description": "The concrete next step (at most 512 chars)."
                },
                "next_refs": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Handles from the reference catalog relevant to the next step."
                }
            }
        }),
    }
}

/// Reserved built-in tool registered when `[context] cache_hot_compaction = true`.
///
/// Advertising this tool on every ordinary request keeps the provider's tool-schema prefix
/// identical when compaction forces `ToolChoice::tool("compaction_submit")`. If a model calls it
/// outside compaction, it fails closed with an error without mutating session state.
pub struct CompactionSubmitTool;

#[async_trait]
impl Tool for CompactionSubmitTool {
    fn name(&self) -> &'static str {
        COMPACTION_SUBMIT_TOOL
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        compaction_submit_schema()
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolResult::error(
            "[bee] compaction_submit is reserved for harness compaction requests; continue working \
             on the task.",
        )
    }
}

#[derive(Deserialize)]
struct RawSubmission {
    #[serde(default)]
    intent: String,
    #[serde(default)]
    notes: Vec<RawNote>,
    #[serde(default)]
    next: String,
    #[serde(default)]
    next_refs: Vec<String>,
}

#[derive(Deserialize)]
struct RawNote {
    kind: CheckpointNoteKind,
    text: String,
    #[serde(default)]
    refs: Vec<String>,
}

/// Validate and normalize a `compaction_submit` JSON payload against the harness-supplied `catalog`.
///
/// Any handle not present in `catalog` is silently stripped so the model cannot forge receipt,
/// milestone, or lesson IDs. Returns an error if the submission carries no substantive content.
pub fn parse_checkpoint_submission(
    value: &Value,
    catalog: &[CheckpointRef],
) -> Result<Checkpoint, String> {
    let raw: RawSubmission = serde_json::from_value(value.clone())
        .map_err(|e| format!("invalid compaction_submit payload: {e}"))?;

    let catalog_map: HashMap<&str, &CheckpointRef> =
        catalog.iter().map(|r| (r.handle.as_str(), r)).collect();

    let intent = clip_chars(raw.intent.trim(), MAX_INTENT_CHARS);
    let next = clip_chars(raw.next.trim(), MAX_NEXT_CHARS);

    let mut cited_order: Vec<String> = Vec::new();
    let mut cited_seen: HashSet<String> = HashSet::new();
    let mut filter_refs = |raw_refs: Vec<String>| -> Vec<String> {
        let mut kept = Vec::new();
        let mut row_seen = HashSet::new();
        for h in raw_refs {
            let trimmed = h.trim();
            if kept.len() >= MAX_REFS_PER_ROW {
                break;
            }
            if catalog_map.contains_key(trimmed) && row_seen.insert(trimmed.to_string()) {
                kept.push(trimmed.to_string());
                if cited_seen.insert(trimmed.to_string()) {
                    cited_order.push(trimmed.to_string());
                }
            }
        }
        kept
    };

    let mut notes = Vec::new();
    for rn in raw.notes.into_iter().take(MAX_NOTES) {
        let text = clip_chars(rn.text.trim(), MAX_NOTE_CHARS);
        if text.is_empty() {
            continue;
        }
        let refs = filter_refs(rn.refs);
        notes.push(CheckpointNote {
            kind: rn.kind,
            text,
            refs,
        });
    }

    let next_refs = filter_refs(raw.next_refs);

    if intent.is_empty() && notes.is_empty() && next.is_empty() {
        return Err("compaction_submit payload had empty intent, notes, and next".into());
    }

    let references: Vec<CheckpointRef> = cited_order
        .into_iter()
        .filter_map(|h| catalog_map.get(h.as_str()).map(|r| (*r).clone()))
        .collect();

    Ok(Checkpoint {
        format: CHECKPOINT_FORMAT,
        intent,
        notes,
        next,
        next_refs,
        references,
    })
}

/// Shared state tracking the active [`Checkpoint`] and which reference transitions have already
/// been reported to the model.
#[derive(Debug, Default)]
struct StalenessInner {
    active: Option<Checkpoint>,
    last_reported: HashMap<String, Option<String>>,
}

/// Thread-safe handle shared between [`crate::context::ContextManager`] (which installs new
/// checkpoints on compaction) and [`CheckpointChangesContributor`] (which emits one-shot delta
/// notices when cited references drift).
#[derive(Debug, Clone, Default)]
pub struct CheckpointStalenessTracker {
    inner: Arc<Mutex<StalenessInner>>,
}

impl CheckpointStalenessTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a newly committed checkpoint, resetting prior delta-reporting history.
    pub fn set_checkpoint(&self, checkpoint: Option<Checkpoint>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active = checkpoint;
        guard.last_reported.clear();
    }

    /// Clear active checkpoint state (e.g. on `/clear` or conversation reset).
    pub fn clear(&self) {
        self.set_checkpoint(None);
    }

    /// Return a clone of the currently active checkpoint, if any.
    pub fn active(&self) -> Option<Checkpoint> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .clone()
    }

    /// Compare every mutable reference cited by the active checkpoint against `authorities` and
    /// return human-readable delta lines for each handle whose state changed since capture (or
    /// since the last report). Updates `last_reported` so each transition fires once.
    pub fn check_changes(&self, authorities: &CheckpointAuthorities) -> Vec<String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(checkpoint) = guard.active.clone() else {
            return Vec::new();
        };
        let mut changes = Vec::new();
        for r in &checkpoint.references {
            if r.observed.is_none() {
                continue;
            }
            let current = authorities.resolve_state(r);
            let known: Option<&String> = match guard.last_reported.get(&r.handle) {
                Some(prev) => prev.as_ref(),
                None => r.observed.as_ref(),
            };
            if current.as_ref() != known {
                let was = known.map_or("missing", String::as_str);
                let now = match &current {
                    Some(s) => format!("now {s}"),
                    None => "can no longer be found".to_string(),
                };
                changes.push(format!("- {}, {}: was {was}, {now}", r.handle, r.label));
                guard.last_reported.insert(r.handle.clone(), current);
            }
        }
        changes
    }
}

/// Built-in Phase 2 contributor that emits a one-shot `NextRequest` notice whenever a mutable
/// reference cited by the active compaction checkpoint has changed state.
pub struct CheckpointChangesContributor {
    tracker: CheckpointStalenessTracker,
    authorities: Arc<Mutex<CheckpointAuthorities>>,
}

impl CheckpointChangesContributor {
    pub fn new(
        tracker: CheckpointStalenessTracker,
        authorities: Arc<Mutex<CheckpointAuthorities>>,
    ) -> Self {
        Self {
            tracker,
            authorities,
        }
    }
}

impl ContextContributor for CheckpointChangesContributor {
    fn id(&self) -> &str {
        "checkpoint-changes"
    }

    fn contribute(&self, request: &RequestSnapshot) -> Result<Vec<Contribution>, String> {
        if request.is_compaction {
            return Ok(Vec::new());
        }
        let authorities = self
            .authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let changes = self.tracker.check_changes(&authorities);
        if changes.is_empty() {
            return Ok(Vec::new());
        }
        let instruction = format!(
            "[bee] These references cited by your compaction checkpoint changed since it was \
             written; revisit any notes that rely on them:\n{}",
            changes.join("\n")
        );
        Ok(vec![Contribution::new("checkpoint-changes", instruction)
            .with_priority(PRIORITY_CHECKPOINT_CHANGES)
            .with_class(ContributionClass::Mandatory)
            .with_lifetime(ContributionLifetime::NextRequest)
            .with_dedup_key(format!(
                "checkpoint-changes:{}",
                request.turn
            ))])
    }
}

fn clip_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((idx, _)) => s[..idx].to_string(),
        None => s.to_string(),
    }
}

fn clip_label(s: &str) -> String {
    let one_line: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let trimmed = one_line.trim();
    match trimmed.char_indices().nth(MAX_LABEL_CHARS) {
        Some((idx, _)) => format!("{}…", &trimmed[..idx]),
        None => trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Milestone, MilestoneStatus, Plan, VerificationState};

    fn sample_plan() -> SharedPlan {
        Arc::new(Mutex::new(Plan {
            milestones: vec![Milestone {
                id: "m1".into(),
                title: "Verify auth bypass".into(),
                criteria: "repro exits 0".into(),
                verify_cmd: Some("cargo test".into()),
                status: MilestoneStatus::InProgress,
                verification: VerificationState::Unverified,
                blocked_reason: None,
                spend_usd: None,
            }],
            ..Plan::default()
        }))
    }

    #[test]
    fn submission_strips_hallucinated_handles_and_keeps_only_cited_refs() {
        let plan = sample_plan();
        let authorities = CheckpointAuthorities {
            plan: Some(plan),
            jobs: None,
            lesson_states: None,
        };
        let mut notes = HashMap::new();
        notes.insert(
            "call-1".into(),
            CallNote {
                tool: "bash".into(),
                args_short: "ls".into(),
                outcome: crate::context::compact::NoteOutcome::Ok,
                original_bytes: 12,
                denials: vec![],
                receipt: Some("abc123".into()),
                headline: None,
                result_preview: "ok".into(),
            },
        );
        notes.insert(
            "call-2".into(),
            CallNote {
                tool: "read_file".into(),
                args_short: "foo.rs".into(),
                outcome: crate::context::compact::NoteOutcome::Ok,
                original_bytes: 20,
                denials: vec![],
                receipt: Some("unused999".into()),
                headline: None,
                result_preview: "ok".into(),
            },
        );

        let catalog = build_reference_catalog(&authorities, None, &notes);
        assert_eq!(catalog.len(), 3);

        let payload = json!({
            "intent": "Audit login handler",
            "notes": [
                {
                    "kind": "completed",
                    "text": "Confirmed route exists",
                    "refs": ["rcpt:abc123", "rcpt:FABRICATED"]
                },
                {
                    "kind": "open",
                    "text": "Still proving bypass",
                    "refs": ["ms:m1", "ms:nonexistent"]
                }
            ],
            "next": "Run repro check",
            "next_refs": ["ms:m1", "lesson:fake"]
        });

        let cp = parse_checkpoint_submission(&payload, &catalog).unwrap();
        assert_eq!(cp.notes[0].refs, vec!["rcpt:abc123"]);
        assert_eq!(cp.notes[1].refs, vec!["ms:m1"]);
        assert_eq!(cp.next_refs, vec!["ms:m1"]);
        // Only cited refs (abc123 and m1) are retained, never unused999.
        let kept_handles: Vec<&str> = cp.references.iter().map(|r| r.handle.as_str()).collect();
        assert_eq!(kept_handles, vec!["rcpt:abc123", "ms:m1"]);

        let rendered = cp.render();
        assert!(rendered.contains("Intent: Audit login handler"));
        assert!(rendered.contains("Completed:\n- Confirmed route exists [rcpt:abc123]"));
        assert!(rendered.contains("Open:\n- Still proving bypass [ms:m1]"));
        assert!(rendered.contains("Next: Run repro check [ms:m1]"));
        assert!(rendered.contains("at checkpoint: in progress, unverified"));
    }

    #[test]
    fn staleness_tracker_reports_each_transition_exactly_once() {
        let plan = sample_plan();
        let lesson_state = Arc::new(Mutex::new("alive".to_string()));
        let lesson_state_clone = Arc::clone(&lesson_state);
        let authorities = CheckpointAuthorities {
            plan: Some(Arc::clone(&plan)),
            jobs: None,
            lesson_states: Some(Arc::new(move || {
                BTreeMap::from([(
                    "L1".to_string(),
                    (
                        "cookie flag missing".to_string(),
                        lesson_state_clone.lock().unwrap().clone(),
                    ),
                )])
            })),
        };
        let catalog = build_reference_catalog(&authorities, None, &HashMap::new());
        let cp = parse_checkpoint_submission(
            &json!({
                "intent": "test",
                "notes": [{ "kind": "open", "text": "watch m1 and L1", "refs": ["ms:m1", "lesson:L1"] }],
                "next": "continue",
                "next_refs": []
            }),
            &catalog,
        )
        .unwrap();

        let tracker = CheckpointStalenessTracker::new();
        tracker.set_checkpoint(Some(cp));

        // Nothing changed yet.
        assert!(tracker.check_changes(&authorities).is_empty());

        // Mutate milestone status and kill lesson L1.
        {
            let mut p = plan.lock().unwrap();
            p.milestones[0].status = MilestoneStatus::Completed;
            p.milestones[0].verification = VerificationState::Verified {
                command: "cargo test".into(),
                exit_code: 0,
            };
        }
        *lesson_state.lock().unwrap() = "dead".into();

        let first = tracker.check_changes(&authorities);
        assert_eq!(first.len(), 2, "{first:?}");
        assert!(
            first[0].contains("ms:m1")
                && first[0].contains("was in progress, unverified, now completed, verified")
        );
        assert!(first[1].contains("lesson:L1") && first[1].contains("was alive, now dead"));

        // Second check without further mutations is silent.
        assert!(tracker.check_changes(&authorities).is_empty());

        // Another transition fires again.
        plan.lock().unwrap().milestones.clear();
        let removed = tracker.check_changes(&authorities);
        assert_eq!(removed.len(), 1);
        assert!(removed[0].contains("ms:m1") && removed[0].contains("can no longer be found"));
    }
}
