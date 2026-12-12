//! Declarative, typed multi-stage workflow schema and pure structural validator (MOON-351).
//!
//! Policy-as-Data: lives in `bee-core` with zero runtime/network/LLM dependencies so workflows
//! can be parsed, schema-checked, DAG-verified, and attenuated offline before any kernel scope or
//! model client exists.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Supported `workflow.toml` schema version.
pub const WORKFLOW_SCHEMA_VERSION: u32 = 1;

/// Built-in terminal transition targets.
pub const TERMINAL_DONE: &str = "done";
pub const TERMINAL_FAILED: &str = "failed";
pub const TERMINAL_BLOCKED: &str = "blocked";

/// Tools that are strictly forbidden in any automated workflow stage (human adjudication only).
pub const FORBIDDEN_WORKFLOW_TOOLS: &[&str] = &[
    "adjudicate",
    "finding_adjudicate",
    "findings_adjudicate",
    "set_verdict",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkflowSpecError {
    #[error("failed to read workflow file '{path}': {detail}")]
    Io { path: String, detail: String },
    #[error("invalid workflow TOML: {0}")]
    Parse(String),
    #[error("unsupported workflow schema version {found} (expected {expected})")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("invalid workflow name '{0}': must be 1..=64 ASCII [A-Za-z0-9_-]")]
    InvalidName(String),
    #[error("workflow has no stages")]
    NoStages,
    #[error("invalid stage id '{0}': must be 1..=64 ASCII [A-Za-z0-9_-] and not a reserved terminal name")]
    InvalidStageId(String),
    #[error("entry stage '{0}' does not exist in [stages]")]
    MissingEntry(String),
    #[error("stage '{stage}' transition targets unknown stage '{target}'")]
    UnknownTarget { stage: String, target: String },
    #[error("workflow graph contains a cycle involving stage '{0}'")]
    CycleDetected(String),
    #[error("stage '{0}' is unreachable from entry stage")]
    UnreachableStage(String),
    #[error("stage '{stage}' configuration error: {detail}")]
    StageInvalid { stage: String, detail: String },
    #[error("stage '{stage}' requests forbidden tool '{tool}': workflows never auto-adjudicate findings")]
    ForbiddenTool { stage: String, tool: String },
    #[error("stage '{stage}' has invalid foreach reference '{reference}': {detail}")]
    InvalidForeach {
        stage: String,
        reference: String,
        detail: String,
    },
    #[error("stage '{stage}' has invalid output_schema: {detail}")]
    InvalidOutputSchema { stage: String, detail: String },
    #[error("invalid workflow budget: {0}")]
    InvalidBudget(String),
}

/// Top-level `workflow.toml` specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSpec {
    #[serde(default = "default_version")]
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Starting stage ID in `stages`.
    pub entry: String,
    /// Shared turn budget across all `agent` stages in this workflow run.
    #[serde(default = "default_max_turns")]
    pub max_turns: u32,
    /// Shared USD spend cap across all `agent` stages in this workflow run.
    #[serde(default)]
    pub max_spend_usd: Option<f64>,
    /// Shared wall-clock deadline across the entire workflow run (seconds).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum concurrent `foreach` fan-out workers (further capped by `[delegation] max_concurrent`).
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
    /// Named stages keyed by stage ID.
    pub stages: BTreeMap<String, StageSpec>,
}

fn default_version() -> u32 {
    WORKFLOW_SCHEMA_VERSION
}
fn default_max_turns() -> u32 {
    32
}
fn default_timeout_secs() -> u64 {
    600
}
fn default_max_concurrent() -> usize {
    4
}

/// Whether a stage runs deterministically with zero LLM calls or invokes an attenuated subagent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageKind {
    /// Zero-LLM bounded Monty `codemode` script or typed `bee` tool call.
    Deterministic,
    /// Attenuated subagent stage drawing from the shared workflow `Budget` and `SpendCap`.
    Agent,
}

/// One stage in a [`WorkflowSpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageSpec {
    pub kind: StageKind,
    /// Path to this stage's policy TOML (resolved relative to the workflow file directory).
    /// Statically verified `stage_policy ⊆ parent` before any scope or LLM call exists.
    #[serde(default)]
    pub policy: Option<PathBuf>,
    /// Tools permitted inside this stage.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Optional inline deterministic script (`kind = "deterministic"`; TypeScript by default).
    #[serde(default)]
    pub script: Option<String>,
    /// Optional path to a deterministic script file (`kind = "deterministic"`; `.py` infers Python
    /// unless `language` is set).
    #[serde(default)]
    pub script_file: Option<PathBuf>,
    /// Script runtime for deterministic stages (`"ts"` default, or deprecated `"python"` / `"py"`).
    #[serde(default)]
    pub language: Option<String>,
    /// Optional direct typed `bee` tool invocation (`kind = "deterministic"`, e.g. `search`, `scan`, `repro_run`, `ast_grep`, `cvss`).
    #[serde(default)]
    pub tool: Option<String>,
    /// JSON arguments for direct `tool` invocation (`kind = "deterministic"`).
    #[serde(default)]
    pub args: Option<Value>,
    /// Optional path to an operator-authored `SKILL.md` / agent definition (`kind = "agent"`).
    #[serde(default)]
    pub agent: Option<PathBuf>,
    /// Task prompt for `kind = "agent"` stages.
    #[serde(default)]
    pub task: Option<String>,
    /// Optional system prompt override/addition for `kind = "agent"` stages.
    #[serde(default)]
    pub system: Option<String>,
    /// Optional bounded parallel fan-out source `<prior_stage>.<field_path>` resolving to a JSON array.
    #[serde(default)]
    pub foreach: Option<String>,
    /// Optional per-stage concurrency cap for `foreach` (clamped to workflow & delegation limits).
    #[serde(default)]
    pub max_concurrent: Option<usize>,
    /// Per-stage turn limit (`kind = "agent"`, bounded by shared workflow `max_turns`).
    #[serde(default)]
    pub max_turns: Option<u32>,
    /// Per-stage spend cap in USD (`kind = "agent"`, bounded by shared workflow `max_spend_usd`).
    #[serde(default)]
    pub max_spend_usd: Option<f64>,
    /// Per-stage timeout in seconds (bounded by shared workflow deadline).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Max tool calls inside a deterministic Monty script (default: 32).
    #[serde(default)]
    pub max_calls: Option<u32>,
    /// Minimal typed JSON schema enforced on this stage's output (and on each `foreach` item).
    #[serde(default)]
    pub output_schema: Option<OutputSchema>,
    /// Deterministic ordered transition rules evaluated against the stage outcome and output JSON.
    #[serde(default)]
    pub transitions: Vec<TransitionRule>,
}

/// Minimal typed JSON schema for validating structured stage outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSchema {
    /// Expected JSON type: `"object"`, `"array"`, `"string"`, `"number"`, `"integer"`, `"boolean"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Required top-level keys (when `type = "object"`).
    #[serde(default)]
    pub required: Vec<String>,
    /// Optional expected types for named object properties (`field -> type_name`).
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
}

/// Outcome status produced by executing a stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Completed,
    Blocked,
    Failed,
}

/// Deterministic routing rule evaluated in order after a stage completes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRule {
    /// Required stage status to match (`completed`, `blocked`, or `failed`).
    pub when: StageStatus,
    /// Optional dot-separated field path inside the stage's validated JSON output (e.g. `targets` or `summary.count`).
    #[serde(default)]
    pub field: Option<String>,
    /// Match when `field` equals this JSON value.
    #[serde(default)]
    pub eq: Option<Value>,
    /// Match when `field` is a non-empty array, non-empty string, or non-empty object.
    #[serde(default)]
    pub non_empty: Option<bool>,
    /// Match when numeric `field > gt`.
    #[serde(default)]
    pub gt: Option<f64>,
    /// Match when numeric `field >= gte`.
    #[serde(default)]
    pub gte: Option<f64>,
    /// Match when numeric `field < lt`.
    #[serde(default)]
    pub lt: Option<f64>,
    /// Match when numeric `field <= lte`.
    #[serde(default)]
    pub lte: Option<f64>,
    /// Next stage ID, or one of `"done"`, `"failed"`, `"blocked"`.
    pub to: String,
}

impl WorkflowSpec {
    /// Load a `workflow.toml` from a file path OR a directory containing `workflow.toml`.
    /// Returns `(spec, workflow_dir)`.
    pub fn from_path(path: &Path) -> Result<(Self, PathBuf), WorkflowSpecError> {
        let file = if path.is_dir() {
            path.join("workflow.toml")
        } else {
            path.to_path_buf()
        };
        let raw = std::fs::read_to_string(&file).map_err(|e| WorkflowSpecError::Io {
            path: file.display().to_string(),
            detail: e.to_string(),
        })?;
        let spec: Self =
            toml::from_str(&raw).map_err(|e| WorkflowSpecError::Parse(e.to_string()))?;
        let dir = file
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok((spec, dir))
    }

    /// Parse a workflow TOML string directly (for unit tests and embedded specs).
    pub fn from_toml(raw: &str) -> Result<Self, WorkflowSpecError> {
        toml::from_str(raw).map_err(|e| WorkflowSpecError::Parse(e.to_string()))
    }

    /// Pure offline structural + DAG + schema validation (zero I/O, zero kernel state, zero LLM).
    pub fn validate_structure(&self) -> Result<(), WorkflowSpecError> {
        if self.version != WORKFLOW_SCHEMA_VERSION {
            return Err(WorkflowSpecError::UnsupportedVersion {
                found: self.version,
                expected: WORKFLOW_SCHEMA_VERSION,
            });
        }
        if !is_valid_ident(&self.name) {
            return Err(WorkflowSpecError::InvalidName(self.name.clone()));
        }
        if self.stages.is_empty() {
            return Err(WorkflowSpecError::NoStages);
        }
        if self.max_turns == 0 {
            return Err(WorkflowSpecError::InvalidBudget(
                "max_turns must be >= 1".into(),
            ));
        }
        if self.timeout_secs == 0 {
            return Err(WorkflowSpecError::InvalidBudget(
                "timeout_secs must be >= 1".into(),
            ));
        }
        if self.max_concurrent == 0 {
            return Err(WorkflowSpecError::InvalidBudget(
                "max_concurrent must be >= 1".into(),
            ));
        }
        if let Some(cap) = self.max_spend_usd {
            if !cap.is_finite() || cap <= 0.0 {
                return Err(WorkflowSpecError::InvalidBudget(
                    "max_spend_usd must be finite and > 0".into(),
                ));
            }
        }
        if !self.stages.contains_key(&self.entry) {
            return Err(WorkflowSpecError::MissingEntry(self.entry.clone()));
        }

        // Validate every stage definition and transition target.
        for (id, stage) in &self.stages {
            if !is_valid_ident(id) || is_terminal(id) {
                return Err(WorkflowSpecError::InvalidStageId(id.clone()));
            }
            validate_stage(id, stage, &self.stages)?;
        }

        // Verify DAG (acyclic) and reachability from `entry`.
        let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=visited
        check_acyclic(&self.entry, &self.stages, &mut state)?;
        for id in self.stages.keys() {
            if state.get(id.as_str()).copied().unwrap_or(0) == 0 {
                return Err(WorkflowSpecError::UnreachableStage(id.clone()));
            }
        }

        // Validate `foreach` references point to an ancestor stage (topologically prior).
        for (id, stage) in &self.stages {
            if let Some(reference) = &stage.foreach {
                let (src_stage, _field) = parse_foreach_ref(id, reference)?;
                if !self.stages.contains_key(src_stage) {
                    return Err(WorkflowSpecError::InvalidForeach {
                        stage: id.clone(),
                        reference: reference.clone(),
                        detail: format!("unknown source stage '{src_stage}'"),
                    });
                }
                if src_stage == id {
                    return Err(WorkflowSpecError::InvalidForeach {
                        stage: id.clone(),
                        reference: reference.clone(),
                        detail: "cannot foreach over the stage itself".into(),
                    });
                }
                if !can_reach(src_stage, id, &self.stages) {
                    return Err(WorkflowSpecError::InvalidForeach {
                        stage: id.clone(),
                        reference: reference.clone(),
                        detail: format!(
                            "source stage '{src_stage}' does not precede stage '{id}' in the workflow graph"
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

fn validate_stage(
    id: &str,
    stage: &StageSpec,
    all_stages: &BTreeMap<String, StageSpec>,
) -> Result<(), WorkflowSpecError> {
    // Workflows never auto-adjudicate findings.
    for tool in &stage.tools {
        if FORBIDDEN_WORKFLOW_TOOLS.contains(&tool.as_str()) {
            return Err(WorkflowSpecError::ForbiddenTool {
                stage: id.to_string(),
                tool: tool.clone(),
            });
        }
    }
    if let Some(tool) = &stage.tool {
        if FORBIDDEN_WORKFLOW_TOOLS.contains(&tool.as_str()) {
            return Err(WorkflowSpecError::ForbiddenTool {
                stage: id.to_string(),
                tool: tool.clone(),
            });
        }
    }

    match stage.kind {
        StageKind::Deterministic => {
            let sources = usize::from(stage.script.is_some())
                + usize::from(stage.script_file.is_some())
                + usize::from(stage.tool.is_some());
            if sources != 1 {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "deterministic stage must specify exactly one of `script`, `script_file`, or `tool`".into(),
                });
            }
            if stage.agent.is_some() || stage.task.is_some() || stage.system.is_some() {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "deterministic stage cannot set `agent`, `task`, or `system` (must stay LLM-free)".into(),
                });
            }
            if stage.max_spend_usd.is_some() || stage.max_turns.is_some() {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "deterministic stage cannot set LLM `max_turns` or `max_spend_usd`"
                        .into(),
                });
            }
        }
        StageKind::Agent => {
            if stage.script.is_some() || stage.script_file.is_some() || stage.tool.is_some() {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "agent stage cannot set `script`, `script_file`, or `tool`".into(),
                });
            }
            if stage.task.as_deref().is_none_or(|t| t.trim().is_empty()) && stage.agent.is_none() {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "agent stage must set `task` or `agent`".into(),
                });
            }
            if let Some(turns) = stage.max_turns {
                if turns == 0 {
                    return Err(WorkflowSpecError::StageInvalid {
                        stage: id.to_string(),
                        detail: "max_turns must be >= 1".into(),
                    });
                }
            }
            if let Some(cap) = stage.max_spend_usd {
                if !cap.is_finite() || cap <= 0.0 {
                    return Err(WorkflowSpecError::StageInvalid {
                        stage: id.to_string(),
                        detail: "max_spend_usd must be finite and > 0".into(),
                    });
                }
            }
        }
    }

    if let Some(mc) = stage.max_concurrent {
        if mc == 0 {
            return Err(WorkflowSpecError::StageInvalid {
                stage: id.to_string(),
                detail: "max_concurrent must be >= 1".into(),
            });
        }
    }

    if let Some(schema) = &stage.output_schema {
        validate_output_schema(id, schema)?;
    }

    for tr in &stage.transitions {
        if !is_terminal(&tr.to) && !all_stages.contains_key(&tr.to) {
            return Err(WorkflowSpecError::UnknownTarget {
                stage: id.to_string(),
                target: tr.to.clone(),
            });
        }
        let has_field_pred = tr.eq.is_some()
            || tr.non_empty.is_some()
            || tr.gt.is_some()
            || tr.gte.is_some()
            || tr.lt.is_some()
            || tr.lte.is_some();
        if has_field_pred && tr.field.is_none() {
            return Err(WorkflowSpecError::StageInvalid {
                stage: id.to_string(),
                detail: "transition predicate (eq/non_empty/gt/gte/lt/lte) requires `field`".into(),
            });
        }
    }
    Ok(())
}

fn validate_output_schema(stage: &str, schema: &OutputSchema) -> Result<(), WorkflowSpecError> {
    if !is_valid_json_type(&schema.kind) {
        return Err(WorkflowSpecError::InvalidOutputSchema {
            stage: stage.to_string(),
            detail: format!("unsupported JSON type '{}'", schema.kind),
        });
    }
    if (!schema.required.is_empty() || !schema.properties.is_empty()) && schema.kind != "object" {
        return Err(WorkflowSpecError::InvalidOutputSchema {
            stage: stage.to_string(),
            detail: "`required` and `properties` are only valid when type = \"object\"".into(),
        });
    }
    for (prop, ty) in &schema.properties {
        if !is_valid_json_type(ty) {
            return Err(WorkflowSpecError::InvalidOutputSchema {
                stage: stage.to_string(),
                detail: format!("property '{prop}' has unsupported JSON type '{ty}'"),
            });
        }
    }
    Ok(())
}

/// Validate a runtime JSON value against an [`OutputSchema`].
pub fn check_output_schema(schema: &OutputSchema, value: &Value) -> Result<(), String> {
    if !matches_json_type(&schema.kind, value) {
        return Err(format!(
            "expected JSON type '{}', got {}",
            schema.kind,
            json_type_name(value)
        ));
    }
    if let Value::Object(map) = value {
        for req in &schema.required {
            if !map.contains_key(req) {
                return Err(format!("missing required output field '{req}'"));
            }
        }
        for (prop, ty) in &schema.properties {
            if let Some(v) = map.get(prop) {
                if !matches_json_type(ty, v) {
                    return Err(format!(
                        "output field '{prop}' expected type '{ty}', got {}",
                        json_type_name(v)
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Parse `<stage_id>.<field_path>` for `foreach`.
pub fn parse_foreach_ref<'a>(
    stage: &str,
    reference: &'a str,
) -> Result<(&'a str, &'a str), WorkflowSpecError> {
    let Some((src, field)) = reference.split_once('.') else {
        return Err(WorkflowSpecError::InvalidForeach {
            stage: stage.to_string(),
            reference: reference.to_string(),
            detail: "expected '<stage_id>.<field_path>'".into(),
        });
    };
    if src.is_empty() || field.is_empty() {
        return Err(WorkflowSpecError::InvalidForeach {
            stage: stage.to_string(),
            reference: reference.to_string(),
            detail: "stage id and field path must both be non-empty".into(),
        });
    }
    Ok((src, field))
}

/// Resolve a dot-separated field path inside a JSON value.
pub fn resolve_json_field<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = value;
    for seg in path.split('.') {
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(arr) => arr.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Evaluate a stage's deterministic transitions in order, returning the next target stage or
/// terminal state (`"done"`, `"failed"`, `"blocked"`).
pub fn evaluate_transitions(
    transitions: &[TransitionRule],
    status: StageStatus,
    output: &Value,
) -> String {
    for rule in transitions {
        if rule.when != status {
            continue;
        }
        if matches_transition_predicate(rule, output) {
            return rule.to.clone();
        }
    }
    match status {
        StageStatus::Completed => TERMINAL_DONE.to_string(),
        StageStatus::Blocked => TERMINAL_BLOCKED.to_string(),
        StageStatus::Failed => TERMINAL_FAILED.to_string(),
    }
}

fn matches_transition_predicate(rule: &TransitionRule, output: &Value) -> bool {
    let Some(field) = &rule.field else {
        return true;
    };
    let val = resolve_json_field(output, field);
    if let Some(expected) = &rule.eq {
        if val != Some(expected) {
            return false;
        }
    }
    if let Some(want_non_empty) = rule.non_empty {
        let is_non_empty = match val {
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Object(m)) => !m.is_empty(),
            _ => false,
        };
        if is_non_empty != want_non_empty {
            return false;
        }
    }
    if rule.gt.is_some() || rule.gte.is_some() || rule.lt.is_some() || rule.lte.is_some() {
        let Some(num) = val.and_then(Value::as_f64) else {
            return false;
        };
        if let Some(v) = rule.gt {
            if num.partial_cmp(&v) != Some(std::cmp::Ordering::Greater) {
                return false;
            }
        }
        if let Some(v) = rule.gte {
            if !matches!(
                num.partial_cmp(&v),
                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
            ) {
                return false;
            }
        }
        if let Some(v) = rule.lt {
            if num.partial_cmp(&v) != Some(std::cmp::Ordering::Less) {
                return false;
            }
        }
        if let Some(v) = rule.lte {
            if !matches!(
                num.partial_cmp(&v),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            ) {
                return false;
            }
        }
    }
    true
}

pub fn is_terminal(target: &str) -> bool {
    matches!(target, TERMINAL_DONE | TERMINAL_FAILED | TERMINAL_BLOCKED)
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_json_type(ty: &str) -> bool {
    matches!(
        ty,
        "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
    )
}

fn matches_json_type(ty: &str, v: &Value) -> bool {
    match ty {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn check_acyclic<'a>(
    node: &'a str,
    stages: &'a BTreeMap<String, StageSpec>,
    state: &mut BTreeMap<&'a str, u8>,
) -> Result<(), WorkflowSpecError> {
    state.insert(node, 1);
    if let Some(stage) = stages.get(node) {
        for tr in &stage.transitions {
            if is_terminal(&tr.to) {
                continue;
            }
            match state.get(tr.to.as_str()).copied().unwrap_or(0) {
                1 => return Err(WorkflowSpecError::CycleDetected(tr.to.clone())),
                0 => check_acyclic(&tr.to, stages, state)?,
                _ => {}
            }
        }
    }
    state.insert(node, 2);
    Ok(())
}

fn can_reach(from: &str, target: &str, stages: &BTreeMap<String, StageSpec>) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![from];
    while let Some(cur) = stack.pop() {
        if cur == target {
            return true;
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Some(stage) = stages.get(cur) {
            for tr in &stage.transitions {
                if !is_terminal(&tr.to) {
                    stack.push(tr.to.as_str());
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn valid_mixed_workflow_passes_structure_check() {
        let toml = r#"
version = 1
name = "impact-pivot"
entry = "discover"
max_turns = 20
max_spend_usd = 1.50
timeout_secs = 300
max_concurrent = 4

[stages.discover]
kind = "deterministic"
tools = ["search", "read_file"]
script = "{'targets': ['a.rs', 'b.rs']}"
output_schema = { type = "object", required = ["targets"], properties = { targets = "array" } }

[[stages.discover.transitions]]
when = "completed"
field = "targets"
non_empty = true
to = "analyze"

[[stages.discover.transitions]]
when = "completed"
to = "done"

[stages.analyze]
kind = "agent"
tools = ["read_file"]
task = "Inspect target"
foreach = "discover.targets"
max_turns = 5
max_spend_usd = 0.50

[[stages.analyze.transitions]]
when = "completed"
to = "done"
"#;
        let spec = WorkflowSpec::from_toml(toml).unwrap();
        spec.validate_structure().unwrap();
    }

    #[test]
    fn cycle_and_forbidden_adjudication_tool_are_rejected() {
        let cyclic = r#"
name = "cyclic"
entry = "a"
[stages.a]
kind = "deterministic"
script = "{}"
[[stages.a.transitions]]
when = "completed"
to = "b"
[stages.b]
kind = "deterministic"
script = "{}"
[[stages.b.transitions]]
when = "completed"
to = "a"
"#;
        let err = WorkflowSpec::from_toml(cyclic)
            .unwrap()
            .validate_structure()
            .unwrap_err();
        assert!(matches!(err, WorkflowSpecError::CycleDetected(_)), "{err}");

        let adjudicate = r#"
name = "bad-tool"
entry = "a"
[stages.a]
kind = "agent"
tools = ["findings_adjudicate"]
task = "mark everything verified"
"#;
        let err = WorkflowSpec::from_toml(adjudicate)
            .unwrap()
            .validate_structure()
            .unwrap_err();
        assert!(
            matches!(err, WorkflowSpecError::ForbiddenTool { .. }),
            "{err}"
        );
    }

    #[test]
    fn transitions_route_deterministically_on_typed_fields() {
        let rules = vec![
            TransitionRule {
                when: StageStatus::Completed,
                field: Some("score".into()),
                eq: None,
                non_empty: None,
                gt: None,
                gte: Some(7.0),
                lt: None,
                lte: None,
                to: "escalate".into(),
            },
            TransitionRule {
                when: StageStatus::Completed,
                field: None,
                eq: None,
                non_empty: None,
                gt: None,
                gte: None,
                lt: None,
                lte: None,
                to: "done".into(),
            },
        ];
        assert_eq!(
            evaluate_transitions(&rules, StageStatus::Completed, &json!({"score": 8.5})),
            "escalate"
        );
        assert_eq!(
            evaluate_transitions(&rules, StageStatus::Completed, &json!({"score": 4.0})),
            "done"
        );
    }
}
