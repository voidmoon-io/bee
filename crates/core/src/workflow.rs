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

use crate::runtime_config::{ContextConfig, StuckConfig};

/// Supported `workflow.toml` schema version.
pub const WORKFLOW_SCHEMA_VERSION: u32 = 1;

/// Built-in terminal transition targets.
pub const TERMINAL_DONE: &str = "done";
pub const TERMINAL_FAILED: &str = "failed";
pub const TERMINAL_BLOCKED: &str = "blocked";

/// Upper bound on a workflow's or stage's `timeout_secs` (30 days). A workflow file can be
/// repository-supplied, and an unbounded value overflows the runner's `Instant + Duration`.
pub const MAX_TIMEOUT_SECS: u64 = 30 * 24 * 60 * 60;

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
    #[error("stage id '{0}' is reserved: `{{{{{0}.<field>}}}}` in deterministic tool arguments refers to the workflow's {1}, not to a stage; rename the stage")]
    ReservedStageId(String, &'static str),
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
    #[error("invalid workflow input '{name}': {detail}")]
    InvalidInput { name: String, detail: String },
    #[error("invalid workflow budget: {0}")]
    InvalidBudget(String),
}

/// Typed runtime input declaration under `[inputs.<name>]` (MOON-379).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    /// Expected JSON type: `"string"`, `"integer"`, `"number"`, `"boolean"`, `"array"`, `"object"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Whether the caller must provide this input when no `default` is declared.
    #[serde(default)]
    pub required: bool,
    /// Optional default value used when the caller omits this input.
    #[serde(default)]
    pub default: Option<Value>,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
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
    /// Typed runtime input schema (`[inputs.<name>]`, MOON-379).
    #[serde(default)]
    pub inputs: BTreeMap<String, InputSpec>,
    /// Optional workflow-level working directory (MOON-379). Relative paths resolve against
    /// `workflow_dir`. Defaults to caller cwd at runtime when unset. Replaced by `--workdir`.
    /// When the run has a ceiling policy and no `--workdir`, it must resolve inside the workflow
    /// directory, or the run is refused at validation.
    #[serde(default)]
    pub workdir: Option<PathBuf>,
    /// Optional workflow-level MCP configuration TOML (resolved relative to `workflow_dir`, MOON-380).
    #[serde(default)]
    pub mcp_config: Option<PathBuf>,
    /// Workflow-level skill discovery roots (resolved relative to `workflow_dir`, MOON-380).
    #[serde(default)]
    pub skill_roots: Vec<PathBuf>,
    /// Workflow-level default for loading operator/repo `AGENTS.md` guidance (`project_guidance`, MOON-380).
    #[serde(default)]
    pub project_guidance: Option<bool>,
    /// Workflow-level default for offering the `finish` tool in `agent` stages (MOON-380).
    #[serde(default)]
    pub finish: Option<bool>,
    /// Workflow-level `[context]` defaults for `agent` stages (MOON-380).
    #[serde(default)]
    pub context: Option<ContextConfig>,
    /// Workflow-level `[stuck]` defaults for `agent` stages (MOON-380).
    #[serde(default)]
    pub stuck: Option<StuckConfig>,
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

/// Opt-in allowlist for data framed into an agent task. The assigned foreach
/// item remains visible. Omitted fields within the table grant nothing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PromptInputs {
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub trigger: bool,
}

/// One stage in a [`WorkflowSpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageSpec {
    pub kind: StageKind,
    /// Absent retains the original full-context behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_inputs: Option<PromptInputs>,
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
    ///
    /// String values may contain `{{item}}`, `{{input.<name>}}`, `{{trigger.<field>}}` and
    /// `{{<stage>.<field>}}` placeholders. Substitution is a single pass: a substituted value is
    /// never scanned for further placeholders.
    ///
    /// **Warning:** values are inserted verbatim, with no quoting or escaping. A placeholder
    /// inside a shell command (`tool = "bash"`, `args = { command = "... {{trigger.payload.x}}" }`)
    /// is a command injection if the value can be influenced from outside: trigger payloads,
    /// runtime inputs and upstream agent outputs all can. Escaping is the workflow author's job.
    /// Prefer a tool that takes the value as its own argument, or a script stage that reads it
    /// from `inputs` and passes it as data.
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
    /// Tools that must be invoked successfully (`!is_error`) at least once before an `agent` stage
    /// may stop cleanly (MOON-378). Rejected on `kind = "deterministic"`.
    #[serde(default)]
    pub required_tools: Vec<String>,
    /// Optional reminder text appended when an `agent` stage attempts to stop cleanly without
    /// invoking all `required_tools` (MOON-378). Rejected on `kind = "deterministic"`.
    #[serde(default)]
    pub exit_prompt: Option<String>,
    /// Optional stage-level working directory (MOON-379). When the run has `--workdir` or a
    /// ceiling policy, it must resolve (symlinks and `..` included) inside the operator's root:
    /// `--workdir`, else the workflow directory. Otherwise the run is refused at validation.
    #[serde(default)]
    pub workdir: Option<PathBuf>,
    /// Optional provider profile alias resolved from effective configuration's `[providers]` table
    /// (`kind = "agent"` only, MOON-379).
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional model alias resolved from effective configuration's `[providers]` table or matched
    /// with `provider` (`kind = "agent"` only, MOON-379).
    #[serde(default)]
    pub model: Option<String>,
    /// Optional stage-level MCP configuration TOML (overrides workflow-level `mcp_config`, MOON-380).
    #[serde(default)]
    pub mcp_config: Option<PathBuf>,
    /// Optional stage-level skill discovery roots (precede workflow-level `skill_roots`, MOON-380).
    #[serde(default)]
    pub skill_roots: Vec<PathBuf>,
    /// Optional stage-level `project_guidance` override (`kind = "agent"` only, MOON-380).
    #[serde(default)]
    pub project_guidance: Option<bool>,
    /// Optional stage-level `finish` tool override (`kind = "agent"` only, MOON-380).
    #[serde(default)]
    pub finish: Option<bool>,
    /// Optional stage-level `[context]` overrides (`kind = "agent"` only, MOON-380).
    #[serde(default)]
    pub context: Option<ContextConfig>,
    /// Optional stage-level `[stuck]` overrides (`kind = "agent"` only, MOON-380).
    #[serde(default)]
    pub stuck: Option<StuckConfig>,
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
        if self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(WorkflowSpecError::InvalidBudget(format!(
                "timeout_secs must be <= {MAX_TIMEOUT_SECS}"
            )));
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

        // Validate workflow-level `[inputs.<name>]` declarations (MOON-379).
        for (name, input_spec) in &self.inputs {
            if !is_valid_ident(name) {
                return Err(WorkflowSpecError::InvalidInput {
                    name: name.clone(),
                    detail: "input name must be 1..=64 ASCII [A-Za-z0-9_-]".into(),
                });
            }
            if !is_valid_input_type(&input_spec.kind) {
                return Err(WorkflowSpecError::InvalidInput {
                    name: name.clone(),
                    detail: format!(
                        "unsupported input type '{}' (expected string, integer, number, boolean, array, or object)",
                        input_spec.kind
                    ),
                });
            }
            if let Some(def) = &input_spec.default {
                if !matches_json_type(&input_spec.kind, def) {
                    return Err(WorkflowSpecError::InvalidInput {
                        name: name.clone(),
                        detail: format!(
                            "default value has type {}, expected '{}'",
                            json_type_name(def),
                            input_spec.kind
                        ),
                    });
                }
            }
        }

        // Validate workflow-level `[context]` and `[stuck]` settings if set (MOON-380).
        if let Some(ctx) = &self.context {
            let window = ctx.window_tokens.unwrap_or(200_000);
            ctx.resolve(window, 4_096)
                .map_err(|e| WorkflowSpecError::InvalidBudget(e.to_string()))?;
        }
        if let Some(stuck) = &self.stuck {
            stuck
                .resolve()
                .map_err(|e| WorkflowSpecError::InvalidBudget(e.to_string()))?;
        }

        // Validate every stage definition and transition target.
        for (id, stage) in &self.stages {
            if !is_valid_ident(id) || is_terminal(id) {
                return Err(WorkflowSpecError::InvalidStageId(id.clone()));
            }
            if let Some(what) = reserved_template_namespace(id) {
                return Err(WorkflowSpecError::ReservedStageId(id.clone(), what));
            }
            validate_stage(id, stage, self)?;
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

    /// Validate and materialize runtime inputs against `[inputs.<name>]`, applying declared
    /// defaults and rejecting missing required inputs, type mismatches, or undeclared keys.
    pub fn resolve_inputs(
        &self,
        provided: &BTreeMap<String, Value>,
    ) -> Result<BTreeMap<String, Value>, Vec<String>> {
        let mut errors = Vec::new();
        let mut resolved = BTreeMap::new();

        for key in provided.keys() {
            if !self.inputs.contains_key(key) {
                errors.push(format!(
                    "unknown workflow input '{key}' (not declared in [inputs])"
                ));
            }
        }

        for (name, schema) in &self.inputs {
            match provided.get(name) {
                Some(val) => {
                    if !matches_json_type(&schema.kind, val) {
                        errors.push(format!(
                            "workflow input '{name}' expected type '{}', got {}",
                            schema.kind,
                            json_type_name(val)
                        ));
                    } else {
                        resolved.insert(name.clone(), val.clone());
                    }
                }
                None => {
                    if let Some(def) = &schema.default {
                        resolved.insert(name.clone(), def.clone());
                    } else if schema.required {
                        errors.push(format!("missing required workflow input '{name}'"));
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(resolved)
        } else {
            Err(errors)
        }
    }
}

/// Template namespaces that a stage id may not take. `{{input.<name>}}` and `{{trigger.<field>}}`
/// are resolved before the stage lookup, so a stage with either id could never be referenced as
/// `{{<id>.<field>}}`. `item` is not reserved: `{{item}}` has no field part, and `{{item.<field>}}`
/// still resolves to a stage of that name.
pub fn reserved_template_namespace(stage_id: &str) -> Option<&'static str> {
    match stage_id {
        "input" => Some("runtime inputs"),
        "trigger" => Some("trigger payload"),
        _ => None,
    }
}

/// Effective tool surface for an `agent` stage (defaults to `["read_file", "search"]` when
/// `stage.tools` is empty, plus `"finish"` when effective `finish` is enabled).
pub fn effective_agent_tools(spec: &WorkflowSpec, stage: &StageSpec) -> Vec<String> {
    let mut tools = if stage.tools.is_empty() {
        vec!["read_file".to_string(), "search".to_string()]
    } else {
        stage.tools.clone()
    };
    if stage.finish.or(spec.finish).unwrap_or(false) && !tools.iter().any(|t| t == "finish") {
        tools.push("finish".to_string());
    }
    tools
}

/// Parse a CLI `--input key=value` string into a typed JSON value according to `kind`.
pub fn parse_cli_input_value(kind: &str, raw: &str) -> Result<Value, String> {
    match kind {
        "string" => Ok(Value::String(raw.to_string())),
        "integer" => raw
            .trim()
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| format!("expected integer, got '{raw}'")),
        "number" => {
            let n: f64 = raw
                .trim()
                .parse()
                .map_err(|_| format!("expected number, got '{raw}'"))?;
            serde_json::Number::from_f64(n)
                .map(Value::Number)
                .ok_or_else(|| format!("expected finite number, got '{raw}'"))
        }
        "boolean" => match raw.trim() {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(format!("expected boolean ('true' or 'false'), got '{raw}'")),
        },
        "array" | "object" => {
            let val: Value = serde_json::from_str(raw)
                .map_err(|e| format!("expected JSON {kind}, parse error: {e}"))?;
            if !matches_json_type(kind, &val) {
                return Err(format!("expected {kind}, got {}", json_type_name(&val)));
            }
            Ok(val)
        }
        other => Err(format!("unsupported input type '{other}'")),
    }
}

fn validate_stage(
    id: &str,
    stage: &StageSpec,
    spec: &WorkflowSpec,
) -> Result<(), WorkflowSpecError> {
    let all_stages = &spec.stages;
    if let Some(scope) = &stage.prompt_inputs {
        if stage.kind != StageKind::Agent {
            return Err(WorkflowSpecError::StageInvalid {
                stage: id.to_string(),
                detail: "prompt_inputs is only valid for agent stages".into(),
            });
        }
        for key in &scope.inputs {
            if !spec.inputs.contains_key(key) {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: format!("unknown prompt input '{key}'"),
                });
            }
        }
        for key in &scope.outputs {
            if key == id || !all_stages.contains_key(key) || !can_reach(key, id, all_stages) {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: format!("prompt output '{key}' must be upstream"),
                });
            }
        }
    }
    if stage.timeout_secs.is_some_and(|t| t > MAX_TIMEOUT_SECS) {
        return Err(WorkflowSpecError::StageInvalid {
            stage: id.to_string(),
            detail: format!("timeout_secs must be <= {MAX_TIMEOUT_SECS}"),
        });
    }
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
    for tool in &stage.required_tools {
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
            if !stage.required_tools.is_empty() || stage.exit_prompt.is_some() {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "deterministic stage cannot set `required_tools` or `exit_prompt` (agent stages only)".into(),
                });
            }
            if stage.provider.is_some() || stage.model.is_some() {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail:
                        "deterministic stage cannot set `provider` or `model` (must stay LLM-free)"
                            .into(),
                });
            }
            if stage.project_guidance.is_some()
                || stage.finish.is_some()
                || stage.context.is_some()
                || stage.stuck.is_some()
            {
                return Err(WorkflowSpecError::StageInvalid {
                    stage: id.to_string(),
                    detail: "deterministic stage cannot set agent-only `project_guidance`, `finish`, `context`, or `stuck`".into(),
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
            if let Some(p) = &stage.provider {
                if p.trim().is_empty() {
                    return Err(WorkflowSpecError::StageInvalid {
                        stage: id.to_string(),
                        detail: "provider alias must not be empty".into(),
                    });
                }
            }
            if let Some(m) = &stage.model {
                if m.trim().is_empty() {
                    return Err(WorkflowSpecError::StageInvalid {
                        stage: id.to_string(),
                        detail: "model alias must not be empty".into(),
                    });
                }
            }
            if !stage.required_tools.is_empty() {
                let surface = effective_agent_tools(spec, stage);
                for req in &stage.required_tools {
                    if req.trim().is_empty() {
                        return Err(WorkflowSpecError::StageInvalid {
                            stage: id.to_string(),
                            detail: "required_tools entries must not be empty".into(),
                        });
                    }
                    if !surface.iter().any(|t| t == req) {
                        return Err(WorkflowSpecError::StageInvalid {
                            stage: id.to_string(),
                            detail: format!(
                                "required_tools entry '{req}' is not in the stage's effective `tools` surface ({})",
                                surface.join(", ")
                            ),
                        });
                    }
                }
            }
            if let Some(ctx) = &stage.context {
                let merged = spec.context.unwrap_or_default().merge(*ctx);
                let window = merged.window_tokens.unwrap_or(200_000);
                merged
                    .resolve(window, 4_096)
                    .map_err(|e| WorkflowSpecError::StageInvalid {
                        stage: id.to_string(),
                        detail: e.to_string(),
                    })?;
            }
            if let Some(stuck) = &stage.stuck {
                let merged = spec.stuck.unwrap_or_default().merge(*stuck);
                merged
                    .resolve()
                    .map_err(|e| WorkflowSpecError::StageInvalid {
                        stage: id.to_string(),
                        detail: e.to_string(),
                    })?;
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

fn is_valid_input_type(ty: &str) -> bool {
    matches!(
        ty,
        "object" | "array" | "string" | "number" | "integer" | "boolean"
    )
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
    fn prompt_inputs_reject_unknown_names_and_non_upstream_stages() {
        let raw = r#"
version = 1
name = "inputs"
entry = "a"
[stages.a]
kind = "agent"
task = "read"
prompt_inputs = {}
[[stages.a.transitions]]
when = "completed"
to = "b"
[stages.b]
kind = "deterministic"
script = "return {};"
"#;
        let spec = WorkflowSpec::from_toml(raw).unwrap();
        spec.validate_structure().unwrap();
        for scope in [
            r#"{ inputs = ["missing"] }"#,
            r#"{ outputs = ["a"] }"#,
            r#"{ outputs = ["b"] }"#,
            r#"{ outputs = ["missing"] }"#,
        ] {
            let bad = raw.replace("prompt_inputs = {}", &format!("prompt_inputs = {scope}"));
            assert!(WorkflowSpec::from_toml(&bad)
                .unwrap()
                .validate_structure()
                .is_err());
        }
        let mut bad = spec;
        bad.stages.get_mut("b").unwrap().prompt_inputs = Some(Default::default());
        assert!(bad.validate_structure().is_err());
        assert!(WorkflowSpec::from_toml(
            &raw.replace("prompt_inputs = {}", "prompt_inputs = { typo = true }")
        )
        .is_err());
    }

    /// An oversized `timeout_secs` (workflow or stage) is refused before the runner adds it to an
    /// `Instant`, which would panic on overflow.
    #[test]
    fn oversized_timeouts_are_rejected() {
        let raw = r#"
name = "timeouts"
entry = "a"
timeout_secs = 60
[stages.a]
kind = "deterministic"
script = "return {};"
timeout_secs = 30
"#;
        WorkflowSpec::from_toml(raw)
            .unwrap()
            .validate_structure()
            .unwrap();
        let at_cap = raw.replace(
            "timeout_secs = 60",
            &format!("timeout_secs = {MAX_TIMEOUT_SECS}"),
        );
        WorkflowSpec::from_toml(&at_cap)
            .unwrap()
            .validate_structure()
            .unwrap();
        for bad in [
            raw.replace("timeout_secs = 60", "timeout_secs = 9223372036854775807"),
            raw.replace("timeout_secs = 30", "timeout_secs = 9223372036854775807"),
            raw.replace(
                "timeout_secs = 30",
                &format!("timeout_secs = {}", MAX_TIMEOUT_SECS + 1),
            ),
        ] {
            let err = WorkflowSpec::from_toml(&bad)
                .unwrap()
                .validate_structure()
                .unwrap_err();
            assert!(err.to_string().contains("timeout_secs must be <="), "{err}");
        }
    }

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

    #[test]
    fn required_tools_and_exit_prompt_validation_rules() {
        // Valid on agent stage when tool is on effective surface.
        let ok = r#"
name = "exit-gate-ok"
entry = "a"
[stages.a]
kind = "agent"
tools = ["read_file", "feedback"]
required_tools = ["feedback"]
exit_prompt = "Leave concise harness feedback before finishing."
task = "Analyze repo"
"#;
        WorkflowSpec::from_toml(ok)
            .unwrap()
            .validate_structure()
            .unwrap();

        // Rejected on deterministic stage.
        let det_bad = r#"
name = "exit-gate-det"
entry = "a"
[stages.a]
kind = "deterministic"
script = "return {};"
required_tools = ["read_file"]
"#;
        assert!(matches!(
            WorkflowSpec::from_toml(det_bad)
                .unwrap()
                .validate_structure(),
            Err(WorkflowSpecError::StageInvalid { .. })
        ));

        // Rejected when required_tools entry is absent from stage's effective tools surface.
        let missing_surface = r#"
name = "exit-gate-missing"
entry = "a"
[stages.a]
kind = "agent"
tools = ["read_file"]
required_tools = ["feedback"]
task = "Analyze repo"
"#;
        assert!(matches!(
            WorkflowSpec::from_toml(missing_surface)
                .unwrap()
                .validate_structure(),
            Err(WorkflowSpecError::StageInvalid { .. })
        ));

        // Rejected when required_tools contains a forbidden adjudication tool.
        let forbidden = r#"
name = "exit-gate-forbidden"
entry = "a"
[stages.a]
kind = "agent"
tools = ["read_file"]
required_tools = ["findings_adjudicate"]
task = "Analyze repo"
"#;
        assert!(matches!(
            WorkflowSpec::from_toml(forbidden)
                .unwrap()
                .validate_structure(),
            Err(WorkflowSpecError::ForbiddenTool { .. })
        ));
    }

    #[test]
    fn typed_inputs_and_per_stage_routing_and_session_caps_validate() {
        let toml = r#"
name = "typed-inputs-wf"
entry = "step"
workdir = "."
project_guidance = true
finish = true

[context]
compaction = true
soft = 0.55
hard = 0.80

[stuck]
remind_after = 4
stop_after = 7

[inputs.target]
type = "string"
required = true
description = "Target crate"

[inputs.limit]
type = "integer"
default = 5

[inputs.dry_run]
type = "boolean"
default = false

[stages.step]
kind = "agent"
provider = "fast"
model = "claude-haiku-4-5"
tools = ["read_file", "feedback"]
required_tools = ["feedback"]
task = "Inspect target"
"#;
        let spec = WorkflowSpec::from_toml(toml).unwrap();
        spec.validate_structure().unwrap();

        // Missing required input fails.
        let errs = spec.resolve_inputs(&BTreeMap::new()).unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.contains("missing required workflow input 'target'")));

        // Valid input + defaults applied.
        let mut provided = BTreeMap::new();
        provided.insert("target".into(), json!("bee-core"));
        let resolved = spec.resolve_inputs(&provided).unwrap();
        assert_eq!(resolved["target"], json!("bee-core"));
        assert_eq!(resolved["limit"], json!(5));
        assert_eq!(resolved["dry_run"], json!(false));

        // Type mismatch and unknown keys rejected.
        provided.insert("limit".into(), json!("not-an-int"));
        provided.insert("bogus".into(), json!(true));
        let errs = spec.resolve_inputs(&provided).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("expected type 'integer'")));
        assert!(errs
            .iter()
            .any(|e| e.contains("unknown workflow input 'bogus'")));

        // CLI value parsing.
        assert_eq!(parse_cli_input_value("integer", "42").unwrap(), json!(42));
        assert_eq!(
            parse_cli_input_value("boolean", "true").unwrap(),
            json!(true)
        );
        assert_eq!(
            parse_cli_input_value("array", "[1,2]").unwrap(),
            json!([1, 2])
        );
        assert!(parse_cli_input_value("integer", "abc").is_err());

        // Provider/model rejected on deterministic stage.
        let det_route = r#"
name = "det-route"
entry = "a"
[stages.a]
kind = "deterministic"
provider = "fast"
script = "return {};"
"#;
        assert!(matches!(
            WorkflowSpec::from_toml(det_route)
                .unwrap()
                .validate_structure(),
            Err(WorkflowSpecError::StageInvalid { .. })
        ));

        // Invalid default type in [inputs] rejected structurally.
        let bad_def = r#"
name = "bad-def"
entry = "a"
[inputs.count]
type = "integer"
default = "five"
[stages.a]
kind = "deterministic"
script = "return {};"
"#;
        assert!(matches!(
            WorkflowSpec::from_toml(bad_def)
                .unwrap()
                .validate_structure(),
            Err(WorkflowSpecError::InvalidInput { .. })
        ));
    }

    #[test]
    fn stage_ids_shadowed_by_template_namespaces_are_rejected() {
        let wf = |id: &str| {
            format!(
                "version = 1\nname = \"wf\"\nentry = \"{id}\"\n\n[stages.{id}]\nkind = \"agent\"\ntask = \"t\"\n"
            )
        };
        for (id, what) in [("input", "runtime inputs"), ("trigger", "trigger payload")] {
            let err = WorkflowSpec::from_toml(&wf(id))
                .and_then(|s| s.validate_structure().map(|_| s))
                .expect_err("reserved stage id must be rejected");
            assert!(
                matches!(&err, WorkflowSpecError::ReservedStageId(got, _) if got == id),
                "{id}: {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("stage id '{id}' is reserved")),
                "{msg}"
            );
            assert!(msg.contains(&format!("{{{{{id}.<field>}}}}")), "{msg}");
            assert!(msg.contains(what), "{msg}");
        }
        // `item` is not shadowed (`{{item}}` has no field part), and ordinary ids still pass.
        for id in ["item", "inputs", "review"] {
            WorkflowSpec::from_toml(&wf(id))
                .and_then(|s| s.validate_structure().map(|_| s))
                .unwrap_or_else(|e| panic!("stage id '{id}' must stay valid: {e}"));
        }
    }
}
