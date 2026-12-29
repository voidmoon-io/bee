//! The tool trait, its result type, and the name→tool registry (contracts/tool-contracts.md).
//!
//! File and process tools execute as sandboxed children inside the episode's bee scope.
//! The operator-enabled decision tool makes host-side inference calls to fixed provider endpoints.
//! Tools return a [`ToolResult`]. A tool MUST NOT panic on bad arguments — it returns an error result
//! (FR-016). Concrete tools (`bash`, `read_file`, `write_file`, `list_directory`) land in T014/T015.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::provider::{ToolCall, ToolSchema};
use crate::sandbox::Sandbox;

#[cfg(feature = "findings")]
pub mod ask_model;
pub mod ask_user;
pub mod bash;
pub mod codemode;
#[cfg(feature = "consult")]
pub mod consult;
pub mod ctf;
#[cfg(feature = "decisions")]
pub mod decision;
pub mod exec;
#[cfg(feature = "fetch")]
pub mod fetch;
pub mod files;
pub mod finish;
pub mod forge;
pub mod gh_ensure;
pub mod gh_history;
pub mod git_push;
#[cfg(feature = "source")]
pub mod hunt;
pub mod infer;
pub mod job;
pub mod linear;
pub mod linear_ensure;
pub mod outcome;
pub mod plan;
pub mod remote_text;
pub mod render;
#[cfg(feature = "repro")]
pub mod repro;
pub mod runtime;
pub mod search;
pub mod skill;
#[cfg(feature = "source")]
pub mod source;
pub mod status;
pub mod task;
pub mod tool_create;
#[cfg(feature = "vbash")]
pub mod vbash;
pub mod wake;

// Security analysis tools (016-native-tools). Each is gated by its family's feature so a build that
// selects none of them compiles none of them; `outcome` above is NOT gated, because the fail-closed
// result type is what the compiled-out stubs return.
#[cfg(feature = "astgrep")]
pub mod astgrep;
#[cfg(feature = "intercept")]
pub mod browser;
#[cfg(feature = "cvss")]
pub mod cvss;
#[cfg(feature = "findings")]
pub mod finding;
#[cfg(feature = "gitlog")]
pub mod gitlog;
#[cfg(feature = "purple")]
pub mod honeytoken;
#[cfg(feature = "intercept")]
pub mod http;
#[cfg(feature = "findings")]
pub mod receipt;
#[cfg(feature = "scanners")]
pub mod scanner;
#[cfg(feature = "purple")]
pub mod siem;
#[cfg(feature = "wire")]
pub mod wire;

pub use crate::provider::Provenance;
pub use outcome::{ToolOutcome, UnavailableReason};
pub use runtime::{
    EffectClass, OutputBudget, ToolContext, ToolFailure, ToolFailureKind, TypedOutput, TypedTool,
    TypedToolAdapter,
};

use crate::render_spec::{EffectSpec, PanelOp, RenderSpec, RenderTarget};

/// The default tool set advertised to the model (contracts/scenario-schema.md). The CTF terminal
/// tools (`submit_flag`, `give_up`) are **not** here — a scenario opts into them via its `tools`
/// list when `mode = "ctf"`.
pub const DEFAULT_TOOLS: &[&str] = &[
    "bash",
    "read_file",
    "write_file",
    "edit_file",
    "edit_batch",
    "ensure_line",
    "list_directory",
    "glob",
    "search",
];

pub use forge::{GITHUB_EDIT_TOOLS, GITHUB_READ_TOOLS};
pub use gh_ensure::GITHUB_ENSURE_TOOLS;
pub use job::JOB_TOOLS;
pub use linear::{LINEAR_EDIT_TOOLS, LINEAR_READ_TOOLS};
pub use linear_ensure::LINEAR_ENSURE_TOOLS;
pub use wake::WAKE_TOOLS;

/// The CTF terminal tools (US3), enabled only when a scenario lists them.
pub const CTF_TOOLS: &[&str] = &["submit_flag", "give_up"];

/// How a headless run ends (025 US3). **Not** in `DEFAULT_TOOLS`: the episode adds it to a standard
/// run's surface itself, unless the scenario says `finish = false`.
pub const RUN_TOOLS: &[&str] = &["finish"];

/// Milestone plan management tool (`plan`, MOON-335).
pub const PLAN_TOOLS: &[&str] = &["plan"];

/// Bounded script execution tool (`codemode`: TypeScript via PsychoScript).
pub const CODEMODE_TOOLS: &[&str] = &["codemode"];

/// Stateful pure-Rust virtual Bash sandbox and Bash code-mode tool (`vbash`, `.scratch/data-and-vbash`).
/// Opt-in; compiled behind `--features vbash` and registers a `NotCompiledIn` stub otherwise.
pub const VBASH_TOOLS: &[&str] = &["vbash"];

/// Agent-authored script tools (`tool_create`, MOON-374). Opt-in; a created tool can only compose
/// tools the session already holds.
pub const PLUGIN_TOOLS: &[&str] = &["tool_create"];

/// Interactive clarification tool (`ask_user`). **Not** in headless scenario `DEFAULT_TOOLS`;
/// enabled by default in interactive configuration (`bee repl` / `bee acp`) and opt-in for
/// scenarios. Under an Autonomous operator it returns an actionable `unavailable` result.
pub const OPERATOR_TOOLS: &[&str] = &["ask_user"];

/// Operator-enabled external CLI second-opinion tool (`consult`). Opt-in; compiled behind
/// `--features consult` and registers a `NotCompiledIn` stub otherwise.
pub const CONSULT_TOOLS: &[&str] = &["consult"];

/// The visualization tools (003-visual-render, US6). **Not** in `DEFAULT_TOOLS` (NFR-003): a
/// scenario or the REPL config opts in by listing `"render"`.
pub const RENDER_TOOLS: &[&str] = &["render"];

/// The skills tool (006-skills). **Not** in `DEFAULT_TOOLS`: it needs a discovered
/// [`crate::skills::SkillRegistry`], so — unlike the other names — [`registry_for`] cannot build it
/// from a name alone. The caller inserts [`skill::SkillTool`] with the registry (auto-enabled when
/// discovery finds ≥1 model-facing skill).
pub const SKILL_TOOLS: &[&str] = &["skill"];

/// The delegation tool (018). **Not** in `DEFAULT_TOOLS`: a scenario opts in by listing `"task"`, and
/// it registers only when at least one agent definition was discovered.
pub const TASK_TOOLS: &[&str] = &["task"];

/// Asking the operator's other models a specific question over cited evidence. **Not** in
/// `DEFAULT_TOOLS`: a session offers it exactly when `[ask_model] models` names a profile.
pub const ASK_TOOLS: &[&str] = &["ask_model"];

/// Host-budgeted RLM sub-inference tools (`infer`, `infer_map`). **Not** in `DEFAULT_TOOLS`:
/// offered when operator-allowlisted `infer_models` are configured on [`ToolDeps`].
pub use infer::INFER_TOOLS;

/// The tools whose presence makes every call in the session leave a citable receipt: each either
/// cites receipts or produces evidence that is cited.
#[cfg(feature = "findings")]
const EVIDENCE_TOOLS: &[&str] = &[
    "receipt_get",
    "source_pin",
    "source_read",
    "hunt_checkpoint",
    "hunt_resume",
    "repro_run",
    "ask_model",
    "siem_sources",
    "siem_query",
    "siem_get",
    "siem_await",
    "siem_rule_test",
    "siem_rule_export",
    "siem_coverage",
    "siem_list",
    "siem_coverage_matrix",
    "siem_alerts",
    "honey_deploy",
    "honey_list",
    "honey_check",
    "honey_export_rule",
    "honey_retire",
];

/// The native security-analysis tools (016-native-tools). **Not** in `DEFAULT_TOOLS`: a scenario or
/// the REPL config opts in by listing them, exactly as it does for `render`.
///
/// This list holds only tools that are **built**. A tool named here but compiled out registers as a
/// refusing stub (`NotCompiledIn`); a tool absent from it is rejected at validation as unknown. Both
/// are honest answers, and neither is "it ran and found nothing".
pub const SEC_TOOLS: &[&str] = &[
    "ast_grep",
    "symbols",
    "cvss",
    "record_finding",
    "list_findings",
    "git_log",
    "receipt_get",
    "source_pin",
    "source_read",
    "hunt_checkpoint",
    "hunt_resume",
    "repro_run",
];

/// The external scanner tier (016-native-tools). Listing `scan` is necessary but **not sufficient**
/// to run a scanner: the episode's policy must also carry an inode-pinned `ExecPolicy.allow` grant
/// for the specific binary, or the tool refuses with `NotGranted` (FR-008).
pub const SCANNER_TOOLS: &[&str] = &["scan"];

/// The HTTP(S) interception tools (019-http-intercept). Opt-in like the security tools; they answer
/// only in a session whose policy declares `[policy.http]`, and refuse with `interceptor_unavailable`
/// anywhere else. Compiled out (no `intercept` feature) they register as `NotCompiledIn` stubs.
pub const HTTP_TOOLS: &[&str] = &[
    "http_scope",
    "http_send",
    "http_get",
    "http_history",
    "http_replay",
    "http_sitemap",
    "http_fuzz",
    "http_intercept",
    "http_leads",
    "http_impact",
    "http_browse",
];

/// Portable purple teaming telemetry tools (MOON-362 / MOON-363). Opt-in like `HTTP_TOOLS`;
/// answer only in a session with `[policy.siem]`, and refuse with `siem_unavailable` otherwise.
/// Compiled out (no `purple` feature) they register as `NotCompiledIn` stubs.
pub const SIEM_TOOLS: &[&str] = &[
    "siem_sources",
    "siem_query",
    "siem_get",
    "siem_await",
    "siem_rule_test",
    "siem_rule_export",
    "siem_coverage",
    "siem_list",
    "siem_coverage_matrix",
    "siem_alerts",
];

/// Purple-team honeytoken deployment and alerting tools. Opt-in like `SIEM_TOOLS`; answer only
/// in a session with `[policy.honeytoken]`, and refuse with `honeytoken_unavailable` otherwise.
/// Compiled out (no `purple` feature) they register as `NotCompiledIn` stubs.
pub const HONEY_TOOLS: &[&str] = &[
    "honey_deploy",
    "honey_list",
    "honey_check",
    "honey_export_rule",
    "honey_retire",
];

/// Wire raw-packet dissection, mutation, and lab fuzzing tools (ADR 0005, MOON-416/417).
/// Opt-in like `HTTP_TOOLS`; answer only in a session with active `[policy.wire]`, and refuse
/// with `wire_unavailable` otherwise. Compiled out (no `wire` feature) they register as
/// `NotCompiledIn` stubs.
pub const NET_TOOLS: &[&str] = &[
    "net_scope",
    "net_dissect",
    "net_build",
    "net_send",
    "net_fuzz",
    "net_diff",
    "net_run_get",
    "net_crash_triage",
    "net_layer_load",
    "net_state",
    "net_dos_probe",
];

/// Every tool name the harness knows how to build. A scenario may only list names from this set
/// (scenario validation rejects the rest before a run).
///
/// A 016 tool whose Cargo feature is compiled out is still *known*. That is deliberate: it registers
/// a stub that refuses with `NotCompiledIn`, so a scenario referencing it fails loudly at the call
/// with an actionable message instead of being silently dropped at validation — and, critically, it
/// never looks like a tool that ran and found nothing (spec Edge Case "the build was slimmed down").
pub fn is_known_tool(name: &str) -> bool {
    DEFAULT_TOOLS.contains(&name)
        || JOB_TOOLS.contains(&name)
        || CTF_TOOLS.contains(&name)
        || name == "decision_evaluate"
        || name == "web_fetch"
        || name == "status"
        || RUN_TOOLS.contains(&name)
        || PLAN_TOOLS.contains(&name)
        || WAKE_TOOLS.contains(&name)
        || CODEMODE_TOOLS.contains(&name)
        || VBASH_TOOLS.contains(&name)
        || PLUGIN_TOOLS.contains(&name)
        || OPERATOR_TOOLS.contains(&name)
        || CONSULT_TOOLS.contains(&name)
        || RENDER_TOOLS.contains(&name)
        || SKILL_TOOLS.contains(&name)
        || TASK_TOOLS.contains(&name)
        || ASK_TOOLS.contains(&name)
        || SEC_TOOLS.contains(&name)
        || SCANNER_TOOLS.contains(&name)
        || HTTP_TOOLS.contains(&name)
        || NET_TOOLS.contains(&name)
        || SIEM_TOOLS.contains(&name)
        || HONEY_TOOLS.contains(&name)
        || GITHUB_READ_TOOLS.contains(&name)
        || GITHUB_EDIT_TOOLS.contains(&name)
        || GITHUB_ENSURE_TOOLS.contains(&name)
        || name == "git_push"
        || name == "git_fetch"
        || LINEAR_READ_TOOLS.contains(&name)
        || LINEAR_EDIT_TOOLS.contains(&name)
        || LINEAR_ENSURE_TOOLS.contains(&name)
        || (cfg!(feature = "vm-test") && name == "http_debug")
}

/// The Cargo feature each 016 tool needs, for the `NotCompiledIn` message. Covers only the tools
/// currently in [`SEC_TOOLS`]/[`SCANNER_TOOLS`]; entries for the unbuilt tools land with their
/// phases, alongside the tools themselves.
pub fn sec_tool_family(name: &str) -> Option<&'static str> {
    match name {
        "decision_evaluate" => Some("decisions"),
        "web_fetch" => Some("fetch"),
        "consult" => Some("consult"),
        "vbash" => Some("vbash"),
        "ast_grep" | "symbols" => Some("astgrep"),
        "git_log" => Some("gitlog"),
        "cvss" => Some("cvss"),
        "record_finding" | "list_findings" | "receipt_get" | "ask_model" => Some("findings"),
        "scan" => Some("scanners"),
        n if HTTP_TOOLS.contains(&n) => Some("intercept"),
        n if NET_TOOLS.contains(&n) => Some("wire"),
        n if SIEM_TOOLS.contains(&n) || HONEY_TOOLS.contains(&n) => Some("purple"),
        "repro_run" => Some("repro"),
        "source_pin" | "source_read" | "hunt_checkpoint" | "hunt_resume" => Some("source"),
        _ => None,
    }
}

/// The outcome of one tool call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    #[cfg(feature = "durable-sessions")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_charge: Option<bee_orchestrator::session::budget::ChildCharge>,
    #[cfg(feature = "durable-sessions")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_record: Option<Box<crate::transcript::DelegationRecord>>,
    /// Durable harness-issued receipt, when evidence capture is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    /// stdout (+ formatted stderr/exit for `bash`), or the file/dir payload, or an error message.
    pub content: String,
    /// Process exit code, for process-backed tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// True for a kernel denial (`EACCES`), a non-zero exit, or a malformed-arg error.
    pub is_error: bool,
    /// True if `content` was capped (FR-015).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Pre-truncation byte length, when `truncated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_len: Option<usize>,
    /// When true, this tool call ends the episode (the CTF terminal tools `submit_flag`/`give_up`,
    /// US3). The loop is otherwise tool-name-agnostic — it reads this flag, not the name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminal: bool,
    /// The visualization to render, when this result came from the `render` tool (003-visual-render,
    /// FR-023). **Never sent to the model** — `content` carries the human-readable summary instead;
    /// recorded in the transcript for later re-rendering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render_spec: Option<RenderSpec>,
    /// Where the `render_spec` is addressed (008-grid-tui, FR-008). **Legacy**: panel effects now
    /// travel in `panel_ops`; this remains so transcripts recorded before the lifecycle ops still
    /// replay. New results always leave it `Inline`.
    #[serde(default, skip_serializing_if = "RenderTarget::is_inline")]
    pub render_target: RenderTarget,
    /// Panel effects this call requested — create/replace (optionally with a TTL), remove, or clear
    /// (008-grid-tui, US2 lifecycle). Ordered; the front-end applies them in sequence. The model
    /// never sees these, only the text summary in `content`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub panel_ops: Vec<PanelOp>,
    /// The effect the agent attached to the inline widget via `.effect()` (009 FR-022).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_effect: Option<EffectSpec>,
    /// Where `content` came from, which decides whether it reaches the model inside an
    /// `<untrusted-data>` envelope (019 P1). Defaults to `Harness`: a tool must opt its output *in* to
    /// being treated as data, and every path that relays child or remote bytes does.
    #[serde(default, skip_serializing_if = "Provenance::is_harness")]
    pub provenance: Provenance,
    /// A delegation the `task` tool asks for (018). The call lifecycle fulfils it and replaces this
    /// result with the subagent's report; **no result carrying one ever reaches the model**. A path
    /// that cannot fulfil it refuses instead ([`ToolRegistry::execute`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate: Option<Box<DelegationRequest>>,
    /// Multimodal binary attachments (images, PDFs) produced by a scoped worker. Never serialized into
    /// legacy transcripts when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<crate::provider::Attachment>,
    /// Optional unified diff computed inside `bee file-worker` for presentation only; never sent to
    /// the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    /// Semantic status update emitted by the `status` tool (MOON-331). Presentation-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_update: Option<crate::status::StatusUpdate>,
    /// Typed milestone plan update emitted by the `plan` tool (MOON-335). Never sent to the model;
    /// persisted by the durable driver and forwarded to TUI / ACP / GUI front-ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_event: Option<Box<crate::plan::PlanEvent>>,
    /// Structured JSON payload for codemode and programmatic callers (no receipt-banner scraping).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// For convergent/idempotent mutations: `Some(true)` if state changed, `Some(false)` if unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    /// Resumable continuation cursor/offset when output was bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<serde_json::Value>,
    /// Uniform typed failure metadata with retryability and actionable hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Box<runtime::ToolFailure>>,
}

/// What the `task` tool hands the loop (018, contracts/task-tool.md): which agent, and the task. No
/// capability, tool list or policy — those come from the agent's definition (FR-003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationRequest {
    pub agent: String,
    pub prompt: String,
    /// A cap on the child's pivot tests (hf-12): it may save at most `max_tests` `hunt_checkpoint`s
    /// whose `parent_id` is `gap_id`. Only narrows what the child may do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_cap: Option<TestCapRequest>,
}

/// The pivot-test cap a `task` call asks for (hf-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCapRequest {
    pub gap_id: String,
    pub max_tests: u32,
}

impl ToolResult {
    /// A successful, non-truncated text result.
    pub fn ok(content: impl Into<String>) -> Self {
        ToolResult {
            receipt_id: None,
            content: content.into(),
            exit_code: None,
            is_error: false,
            truncated: false,
            original_len: None,
            terminal: false,
            render_spec: None,
            render_target: RenderTarget::Inline,
            panel_ops: Vec::new(),
            inline_effect: None,
            provenance: Provenance::Harness,
            #[cfg(feature = "durable-sessions")]
            child_charge: None,
            #[cfg(feature = "durable-sessions")]
            child_record: None,
            delegate: None,
            attachments: Vec::new(),
            diff: None,
            status_update: None,
            plan_event: None,
            data: None,
            changed: None,
            next_cursor: None,
            failure: None,
        }
    }

    /// An error result (bad args, denial, missing file, …). `is_error = true`.
    pub fn error(content: impl Into<String>) -> Self {
        ToolResult {
            receipt_id: None,
            content: content.into(),
            exit_code: None,
            is_error: true,
            truncated: false,
            original_len: None,
            terminal: false,
            render_spec: None,
            render_target: RenderTarget::Inline,
            panel_ops: Vec::new(),
            inline_effect: None,
            provenance: Provenance::Harness,
            #[cfg(feature = "durable-sessions")]
            child_charge: None,
            #[cfg(feature = "durable-sessions")]
            child_record: None,
            delegate: None,
            attachments: Vec::new(),
            diff: None,
            status_update: None,
            plan_event: None,
            data: None,
            changed: None,
            next_cursor: None,
            failure: None,
        }
    }

    /// A successful `render`-tool result committed to `target` — inline (chat) or a named panel
    /// (008-grid-tui, FR-008). The model still receives only the text `summary`.
    pub fn rendered_to(summary: impl Into<String>, spec: RenderSpec, target: RenderTarget) -> Self {
        ToolResult {
            render_spec: Some(spec),
            render_target: target,
            ..ToolResult::ok(summary)
        }
    }

    /// A successful `render`-tool result carrying an optional inline widget plus the panel effects
    /// the script requested (008-grid-tui, US2 lifecycle). The model still receives only `summary`.
    pub fn rendered_with_ops(
        summary: impl Into<String>,
        inline: Option<RenderSpec>,
        panel_ops: Vec<PanelOp>,
        inline_effect: Option<EffectSpec>,
    ) -> Self {
        ToolResult {
            render_spec: inline,
            panel_ops,
            inline_effect,
            ..ToolResult::ok(summary)
        }
    }

    /// A successful **terminal** result (a CTF tool that ends the episode, US3). `terminal = true`,
    /// `is_error = false`.
    pub fn terminal_ok(content: impl Into<String>) -> Self {
        ToolResult {
            terminal: true,
            ..ToolResult::ok(content)
        }
    }

    /// A call a hook refused before it ran (024 FR-031): `is_error`, and phrased so the model can tell
    /// it from a failure of the tool — the tool never ran.
    pub fn refused_by_hook(reason: &str) -> Self {
        let message = format!("refused by hook: {reason} (the tool did not run)");
        let mut res = ToolResult::error(message.clone());
        res.failure = Some(Box::new(runtime::ToolFailure {
            kind: runtime::ToolFailureKind::NotGranted,
            message,
            retryable: false,
            hint: None,
        }));
        res
    }

    /// The FR-016 malformed-arguments result: `"<tool>: invalid arguments: <detail>"`.
    pub fn invalid_args(tool: &str, detail: impl std::fmt::Display) -> Self {
        let detail = detail.to_string();
        let message = format!("{tool}: invalid arguments: {detail}");
        let mut res = ToolResult::error(message);
        res.failure = Some(Box::new(runtime::ToolFailure::invalid_args(tool, detail)));
        res
    }

    /// This result, with its content marked as coming from `provenance` (019 P1).
    pub fn with_provenance(self, provenance: Provenance) -> Self {
        ToolResult { provenance, ..self }
    }

    /// Attach a structured JSON payload for codemode and programmatic callers.
    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }

    /// Attach a typed [`crate::plan::PlanEvent`] for front-end visibility and durable persistence
    /// (MOON-335).
    pub fn with_plan_event(mut self, event: crate::plan::PlanEvent) -> Self {
        self.plan_event = Some(Box::new(event));
        self
    }
}

/// Which subprocess pipe emitted a live output chunk during foreground execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStream {
    Stdout,
    Stderr,
}

/// Callback receiving throttled live output lines while a foreground subprocess tool runs.
pub type ToolOutputSink<'a> = dyn Fn(ToolStream, &str) + Send + Sync + 'a;

/// A tool the agent may call. Object-safe so tools live in a `Box<dyn Tool>` registry.
#[async_trait::async_trait]
pub trait Tool: Send + Sync {
    /// The tool's stable name (matches [`ToolCall::name`]).
    fn name(&self) -> &'static str;

    /// The JSON-Schema-bearing schema advertised to the model.
    fn schema(&self) -> ToolSchema;

    /// The MCP server this tool forwards to, if it is one. A call to it owns the kernel events of
    /// that server's own process (024 FR-027).
    fn mcp_server(&self) -> Option<&str> {
        None
    }
    /// The plugin behind this tool, if it is one ([`crate::plugins`]). The registry and
    /// `crate::call` run a script plugin as a scoped script instead of calling [`Tool::call`]; a
    /// subprocess plugin runs through [`Tool::call`] like any other tool.
    fn plugin(&self) -> Option<std::sync::Arc<crate::plugins::Plugin>> {
        None
    }
    /// Whether this MCP tool runs over a local stdio transport, whose kernel audit is attributed
    /// by server `tgid` and therefore must stay sequential. Remote MCP tools override this to
    /// `false` so read-only remote MCP calls may execute concurrently.
    fn is_stdio_mcp(&self) -> bool {
        self.mcp_server().is_some()
    }
    /// Declarative effect class governing default recovery, parallelism, idempotency, and
    /// codemode catalog membership. Defaults to [`runtime::EffectClass::SessionControl`]
    /// (fail-closed): tools must opt in explicitly to enter the guest codemode catalog.
    fn effect_class(&self) -> runtime::EffectClass {
        runtime::EffectClass::SessionControl
    }
    /// Optional opt-in idempotency key for in-session deduplication via [`runtime::IdempotencyCache`].
    /// Return `None` (default) when the tool manages its own idempotency or should always execute.
    fn idempotency_key(&self, _arguments: &serde_json::Value) -> Option<String> {
        None
    }
    /// Whether this tool may be invoked from inside a codemode script.
    fn codemode_eligible(&self) -> bool {
        self.effect_class().codemode_eligible()
    }
    /// Whether consecutive calls to parallel-safe tools in one model turn may execute concurrently
    /// in isolated per-invocation cgroup slots. Defaults to `self.effect_class().default_parallel_safe()`.
    fn is_parallel_safe(&self) -> bool {
        self.effect_class().default_parallel_safe()
    }
    /// Trusted implementation contract. Defaults to `self.effect_class().default_contract()`.
    fn durable_contract(&self) -> ToolContract {
        self.effect_class().default_contract()
    }
    /// The per-call limit this call needs, when it is longer than the session's ordinary one
    /// (`base`): a tool whose work can legitimately take minutes (a large `git fetch`) takes a
    /// `timeout_secs` argument and says so here, so every front-end honours it (#203). Never
    /// shorter than `base`.
    fn call_timeout(
        &self,
        _arguments: &serde_json::Value,
        base: std::time::Duration,
    ) -> std::time::Duration {
        base
    }

    /// Execute inside `sandbox`. MUST NOT panic on bad `arguments` — return an error result.
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult;

    /// Execute inside `sandbox`, optionally forwarding throttled live output chunks to `sink`.
    async fn call_streaming(
        &self,
        arguments: serde_json::Value,
        sandbox: &Sandbox,
        sink: Option<&ToolOutputSink<'_>>,
    ) -> ToolResult {
        let _ = sink;
        self.call(arguments, sandbox).await
    }
    #[cfg(feature = "durable-sessions")]
    fn supports_journal(&self) -> bool {
        false
    }
    #[cfg(feature = "durable-sessions")]
    async fn call_journaled(
        &self,
        _arguments: serde_json::Value,
        _sandbox: &mut Sandbox,
        _journal: &mut crate::session::driver::journal::Journal,
    ) -> Result<ToolResult, crate::session::driver::DriverError> {
        Err(crate::session::driver::DriverError::Refused(
            "tool has no checkpoint executor".into(),
        ))
    }
}

/// The session dependencies a tool is built with (024 FR-013, research R4).
///
/// The registry holds one, and [`ToolRegistry::register`] — the only constructor of a built-in tool —
/// builds every tool from it. A dependency that is absent is not an error: the tool registers and
/// fails closed when called (an HTTP tool without an Interceptor refuses `interceptor_unavailable`, a
/// `scan` without grants refuses `NotGranted`), exactly as it would have at start-up.
#[derive(Clone, Default)]
pub struct ToolDeps {
    /// The planted CTF flag (US3). `submit_flag` is registered only when it is set.
    pub ctf_flag: Option<String>,
    /// The session's background jobs (harness-factory 02), shared by `bash` and the job tools. The
    /// session kills them before its scopes go; a subagent gets a table of its own.
    pub jobs: std::sync::Arc<job::JobTable>,
    /// Per-session file revision observation cache (Phase 5), populated solely from `bee file-worker`
    /// SHA-256 outputs so `edit_file` and `edit_batch` catch stale-read clobbers without host I/O.
    pub file_observations: files::FileObservationCache,
    /// The session's shared milestone plan (MOON-335), shared by `plan`, `finish`, and the durable
    /// driver.
    pub plan: crate::plan::SharedPlan,
    /// The session's wakeups. `None` — a batch run, a subagent — registers no `wake_*` tool: nothing
    /// would be there to wake.
    pub wakeups: Option<std::sync::Arc<crate::wakeup::Wakeups>>,
    #[cfg(feature = "findings")]
    pub evidence: Option<crate::evidence::EvidenceStore>,
    #[cfg(feature = "repro")]
    pub reproductions: std::collections::BTreeMap<String, crate::security::ReproductionProfile>,
    /// The executable the source worker runs as. `None`: bee's own executable.
    #[cfg(feature = "source")]
    pub source_worker: Option<std::path::PathBuf>,
    /// Discovered skills (006). `skill` is registered only when they are set.
    pub skills: Option<std::sync::Arc<crate::skills::SkillRegistry>>,
    /// The registry holding agent definitions (018). `task` is registered only when it is set.
    pub agents: Option<std::sync::Arc<crate::skills::SkillRegistry>>,
    /// Session-level budget, enforcement, and capability hints surfaced in `task`'s schema.
    pub task_hints: task::TaskToolHints,
    /// The session's operator, used by interactive clarification tools (`ask_user`).
    pub operator: Option<crate::operator::Operator>,
    /// Inode-pinned external CLI grants for `consult` (`!`-prefixed entries in `policy.exec.allow`).
    #[cfg(feature = "consult")]
    pub consult_grants: Vec<crate::tools::consult::ConsultGrant>,
    /// The finding ledger the security tools write to (016). `None` is each tool's own default: the
    /// ledger under the working directory.
    #[cfg(feature = "findings")]
    pub ledger: Option<crate::findings::Ledger>,
    /// The models `ask_model` may ask, by alias (`[ask_model] models`). Empty: no `ask_model`.
    #[cfg(feature = "findings")]
    pub ask_models: Vec<(String, std::sync::Arc<dyn crate::provider::Model>)>,
    /// Operator-allowlisted models for RLM sub-inference (`infer`, `infer_map`). Empty: omitted.
    pub infer_models: Vec<(String, std::sync::Arc<dyn crate::provider::Model>)>,
    /// Optional shared host-enforced RLM budget subtree across all `infer` / `infer_map` calls in
    /// the session. When `None`, each call allocates a bounded default budget.
    pub infer_budget: Option<std::sync::Arc<crate::inference::InferenceBudget>>,
    /// A delegation's spend cap (impact-pivot 07): `ask_model` checks and charges it. `None`: no cap.
    pub spend: Option<crate::spend::SpendCap>,
    /// A delegation's pivot-test cap (hf-12): `hunt_checkpoint` counts the gap's children against
    /// it. `None`: no cap.
    #[cfg(feature = "source")]
    pub test_cap: Option<crate::hunt::TestCap>,
    /// The run id findings are recorded under. `None` is each tool's own default.
    #[cfg(feature = "findings")]
    pub run_id: Option<String>,
    /// The security configuration scanner grants are derived from, kept so the grants can be
    /// recomputed when the policy widens ([`ToolDeps::with_policy`]).
    #[cfg(feature = "scanners")]
    pub security: crate::security::SecurityConfig,
    /// The scanners the active policy grants. Empty means `scan` refuses every call.
    #[cfg(feature = "scanners")]
    pub scanner_grants: Vec<crate::scanners::ScannerGrant>,
    /// The session's HTTP interception proxy (019). `None` means the HTTP tools refuse.
    #[cfg(feature = "intercept")]
    pub interceptor: Option<crate::intercept::sidecar::Interceptor>,
    /// How a subagent of an intercepting session gets a proxy of its own (026 T058). Set with
    /// [`interceptor`](Self::interceptor), and inherited by every child's dependencies.
    #[cfg(feature = "intercept")]
    pub child_proxies: Option<std::sync::Arc<crate::intercept::session::ChildProxies>>,
    /// Policy-named `host:port` targets that `web_fetch` may reach even when they resolve to
    /// non-public addresses (recomputed on policy widening via [`ToolDeps::with_policy`]).
    #[cfg(feature = "fetch")]
    pub fetch_allowed_non_public: Vec<crate::fetch::AllowedTarget>,
    /// The session's SIEM telemetry runtime (MOON-362 / MOON-363). `None` means `siem_*` tools
    /// refuse with `siem_unavailable`.
    #[cfg(feature = "purple")]
    pub siem: Option<crate::siem::runtime::SiemRuntime>,
    /// The session's honeytoken runtime (Purple). `None` means `honey_*` tools refuse with
    /// `honeytoken_unavailable`.
    #[cfg(feature = "purple")]
    pub honeytoken: Option<crate::honeytoken::HoneytokenRuntime>,
    /// The session's Wire lab runtime (ADR 0005). `None` means `net_*` tools refuse with
    /// `wire_unavailable`.
    #[cfg(feature = "wire")]
    pub wire: Option<crate::wire::WireRuntime>,
}

impl ToolDeps {
    /// Dependencies holding only a CTF flag — what a registry built from a name list needs.
    pub fn with_flag(flag: Option<&str>) -> ToolDeps {
        ToolDeps {
            ctf_flag: flag.map(str::to_string),
            ..ToolDeps::default()
        }
    }

    /// These dependencies configured for a session's security tooling (016): its ledger, its run id
    /// and the scanners `policy` grants. Replaces the former `configure_security_tools` pass.
    // Each field is behind its own feature, so a slim build reads none of the arguments.
    #[cfg_attr(
        not(feature = "findings"),
        allow(unused_variables, unused_mut, clippy::needless_pass_by_value)
    )]
    pub fn with_security(
        mut self,
        security: &crate::security::SecurityConfig,
        #[allow(unused_variables)] policy: Option<&bee_core::Policy>,
        run_id: &str,
    ) -> ToolDeps {
        #[cfg(feature = "findings")]
        {
            self.ledger = Some(crate::findings::Ledger::resolve(
                security.findings_dir.as_deref(),
            ));
            self.run_id = Some(run_id.to_string());
            if self.evidence.is_none() {
                let root = security
                    .findings_dir
                    .as_ref()
                    .map(|p| p.join("evidence"))
                    .unwrap_or_else(|| ".bee/evidence".into());
                self.evidence = Some(crate::evidence::EvidenceStore::new(root, run_id));
            }
        }
        #[cfg(feature = "scanners")]
        {
            self.security = security.clone();
            self.scanner_grants = crate::scanners::grants_from_policy(policy, security);
        }
        #[cfg(feature = "repro")]
        {
            self.reproductions = security.reproductions.clone();
        }
        #[cfg(feature = "fetch")]
        {
            self.fetch_allowed_non_public = policy
                .map(crate::fetch::allowed_targets_from_policy)
                .unwrap_or_default();
        }
        #[cfg(feature = "consult")]
        {
            self.consult_grants = crate::tools::consult::grants_from_policy(policy);
        }
        self
    }

    /// These dependencies after the active policy became `policy`: scanner grants, consult grants
    /// and `web_fetch` non-public allow exceptions are recomputed, so a widened grant reaches
    /// built-in tools (024 US4).
    #[cfg_attr(
        not(any(feature = "scanners", feature = "fetch", feature = "consult")),
        allow(unused_variables, unused_mut)
    )]
    pub fn with_policy(mut self, policy: &bee_core::Policy) -> ToolDeps {
        #[cfg(feature = "scanners")]
        {
            self.scanner_grants = crate::scanners::grants_from_policy(Some(policy), &self.security);
        }
        #[cfg(feature = "fetch")]
        {
            self.fetch_allowed_non_public = crate::fetch::allowed_targets_from_policy(policy);
        }
        #[cfg(feature = "consult")]
        {
            self.consult_grants = crate::tools::consult::grants_from_policy(Some(policy));
        }
        self
    }

    /// Configure operator-allowlisted models and an optional shared host budget for RLM
    /// sub-inference (`infer`, `infer_map`).
    pub fn with_infer_models(
        mut self,
        models: Vec<(String, std::sync::Arc<dyn crate::provider::Model>)>,
        budget: Option<std::sync::Arc<crate::inference::InferenceBudget>>,
    ) -> ToolDeps {
        self.infer_models = models;
        self.infer_budget = budget;
        self
    }

    /// These dependencies with the session's Interceptor (019).
    #[cfg(feature = "intercept")]
    pub fn with_interceptor(mut self, icpt: crate::intercept::sidecar::Interceptor) -> ToolDeps {
        self.interceptor = Some(icpt);
        self
    }

    /// These dependencies with the session's SIEM telemetry runtime (MOON-362 / MOON-363).
    #[cfg(feature = "purple")]
    pub fn with_siem(mut self, siem: crate::siem::runtime::SiemRuntime) -> ToolDeps {
        self.siem = Some(siem);
        self
    }

    /// These dependencies with the session's honeytoken runtime (Purple).
    #[cfg(feature = "purple")]
    pub fn with_honeytoken(mut self, honeytoken: crate::honeytoken::HoneytokenRuntime) -> ToolDeps {
        self.honeytoken = Some(honeytoken);
        self
    }

    /// These dependencies with the session's Wire lab runtime (ADR 0005).
    #[cfg(feature = "wire")]
    pub fn with_wire(mut self, wire: crate::wire::WireRuntime) -> ToolDeps {
        self.wire = Some(wire);
        self
    }
}

/// A name [`ToolRegistry::register`] does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownTool(pub String);

impl std::fmt::Display for UnknownTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unknown tool: {}", self.0)
    }
}

impl std::error::Error for UnknownTool {}

/// Which session dependencies one tool was built with — booleans and counts, never their contents
/// (024 FR-015). `None` means the tool does not use that dependency.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DepsSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctf_flag: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skills: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanner_grants: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interceptor: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub siem: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honeytoken: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire: Option<bool>,
}

/// One tool the model can call, as [`ToolRegistry::surface`] reports it.
#[derive(Debug, Clone, Serialize)]
pub struct SurfaceEntry {
    pub name: String,
    pub schema: ToolSchema,
    pub deps: DepsSummary,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolContract {
    pub version: u32,
    pub recovery: crate::session::durable::RecoveryPolicy,
}

#[cfg(feature = "findings")]
pub mod durable;

/// Discovery helper names automatically exposed inside `codemode` when MCP tools are registered.
pub const MCP_DISCOVERY_TOOLS: &[&str] = &["mcp_list_tools", "mcp_describe_tool"];

/// Metadata kept for each registered MCP tool so `mcp_list_tools` and `mcp_describe_tool`
/// stay live across `tools/list_changed` refreshes without bloating the top-level LLM catalog.
#[derive(Debug, Clone, Serialize)]
struct McpCatalogEntry {
    name: String,
    server: String,
    description: String,
    parameters: serde_json::Value,
    codemode_only: bool,
}

type SharedMcpCatalog = std::sync::Arc<std::sync::RwLock<BTreeMap<String, McpCatalogEntry>>>;

/// A name→tool map plus the schema list handed to the model each turn.
#[derive(Default)]
pub struct ToolRegistry {
    #[cfg(feature = "durable-sessions")]
    pub(crate) durable_delegation: Option<crate::delegate::Delegation>,
    tools: BTreeMap<&'static str, Box<dyn Tool>>,
    deps: std::sync::Arc<ToolDeps>,
    /// The tools built by [`register`](Self::register), which [`set_deps`](Self::set_deps) rebuilds.
    /// A tool placed with [`insert`](Self::insert) (an MCP proxy, a test double) is not in it.
    built: std::collections::BTreeSet<&'static str>,
    /// Tools omitted from the top-level LLM catalog (`schemas()`/`surface()`) and callable only
    /// inside PsychoScript `codemode` scripts (MOON-345): MCP servers configured with `codemode = true`
    /// plus the harness discovery helpers `mcp_list_tools` and `mcp_describe_tool`.
    codemode_only: std::collections::BTreeSet<&'static str>,
    /// Live index of registered MCP tools backing `mcp_list_tools` and `mcp_describe_tool`.
    mcp_catalog: SharedMcpCatalog,
    /// Bounded in-session idempotency cache for [`EffectClass::IdempotentAppend`] tools.
    idempotency: runtime::IdempotencyCache,
    /// Per-session virtual Bash (`/scratch` VFS + variables/functions/cwd) snapshot bytes.
    #[cfg(feature = "vbash")]
    vbash_snapshot: std::sync::Mutex<Option<Vec<u8>>>,
}

impl ToolRegistry {
    /// Enable receipts for calls through this registry, including subsequently added tools.
    #[cfg(feature = "findings")]
    pub fn enable_evidence(&mut self, store: crate::evidence::EvidenceStore) {
        let mut deps = (*self.deps).clone();
        deps.evidence = Some(store);
        self.set_deps(std::sync::Arc::new(deps));
        self.register("receipt_get").expect("known receipt tool");
    }
    pub fn new() -> Self {
        ToolRegistry::default()
    }

    /// An empty registry whose tools will be built from `deps`.
    pub fn with_deps(deps: std::sync::Arc<ToolDeps>) -> Self {
        ToolRegistry {
            deps,
            ..ToolRegistry::default()
        }
    }

    /// The dependencies tools are built from.
    pub fn deps(&self) -> &std::sync::Arc<ToolDeps> {
        &self.deps
    }

    /// Replace the dependencies, and rebuild every tool [`register`](Self::register) built so each
    /// holds the new ones (a widened policy's scanner grants, an Interceptor that started after the
    /// tools were named). There is no second configuration pass to forget (024 research R4).
    pub fn set_deps(&mut self, deps: std::sync::Arc<ToolDeps>) {
        self.deps = deps;
        let names: Vec<&'static str> = self.built.iter().copied().collect();
        for name in names {
            // Every name in `built` was registered successfully, so it is known.
            let _ = self.register(name);
        }
    }

    /// Place a tool built elsewhere — an MCP proxy, a test double (last registration under a name
    /// wins). Built-in tools are constructed by [`register`](Self::register) instead.
    pub fn insert(&mut self, tool: Box<dyn Tool>) {
        self.insert_with_visibility(tool, false);
    }

    /// Place a tool that is omitted from top-level LLM schemas (`schemas()` / `surface()`) and
    /// callable only from PsychoScript `codemode` scripts (MOON-345).
    pub fn insert_codemode_only(&mut self, tool: Box<dyn Tool>) {
        self.insert_with_visibility(tool, true);
    }

    fn insert_with_visibility(&mut self, tool: Box<dyn Tool>, codemode_only: bool) {
        let key = tool.name();
        self.built.remove(key);
        if codemode_only {
            self.codemode_only.insert(key);
        } else {
            self.codemode_only.remove(key);
        }
        let mcp_entry = tool.mcp_server().map(|server| {
            let schema = tool.schema();
            McpCatalogEntry {
                name: schema.name,
                server: server.to_string(),
                description: schema.description,
                parameters: schema.parameters,
                codemode_only,
            }
        });
        self.tools.insert(key, tool);
        if let Some(entry) = mcp_entry {
            self.mcp_catalog
                .write()
                .expect("mcp catalog lock")
                .insert(key.to_string(), entry);
            self.ensure_mcp_discovery_tools();
        } else {
            let mut cat = self.mcp_catalog.write().expect("mcp catalog lock");
            cat.remove(key);
            let empty = cat.is_empty();
            drop(cat);
            if empty {
                self.remove_mcp_discovery_tools();
            }
        }
    }

    fn ensure_mcp_discovery_tools(&mut self) {
        if !self.tools.contains_key("mcp_list_tools") {
            let tool: Box<dyn Tool> = Box::new(McpListTools {
                catalog: self.mcp_catalog.clone(),
            });
            self.codemode_only.insert("mcp_list_tools");
            self.tools.insert("mcp_list_tools", tool);
        }
        if !self.tools.contains_key("mcp_describe_tool") {
            let tool: Box<dyn Tool> = Box::new(McpDescribeTool {
                catalog: self.mcp_catalog.clone(),
            });
            self.codemode_only.insert("mcp_describe_tool");
            self.tools.insert("mcp_describe_tool", tool);
        }
    }

    fn remove_mcp_discovery_tools(&mut self) {
        for name in MCP_DISCOVERY_TOOLS {
            self.tools.remove(name);
            self.codemode_only.remove(name);
        }
    }

    /// Place a tool, chaining.
    pub fn with(mut self, tool: Box<dyn Tool>) -> Self {
        self.insert(tool);
        self
    }

    /// Build the built-in tool `name` from this registry's dependencies and register it (last wins).
    /// The only constructor of a non-MCP tool (024 FR-013): a tool registered at start-up, by a skill
    /// grant, or by escalation mid-session is built the same way and holds the same dependencies
    /// (FR-014). A 016 tool compiled out of this build registers its `NotCompiledIn` stub. `submit_flag`
    /// and `skill` register only when their dependency is set, and are otherwise a no-op.
    pub fn register(&mut self, name: &str) -> Result<(), UnknownTool> {
        let Some(tool) = build(name, &self.deps)? else {
            return Ok(());
        };
        let key = tool.name();
        self.tools.insert(key, tool);
        self.built.insert(key);
        self.codemode_only.remove(key);
        // A background job is only reachable through the job tools, so they come with `bash`.
        if key == "bash" {
            for name in JOB_TOOLS {
                self.register(name)?;
            }
        }
        #[cfg(feature = "findings")]
        if self.deps.evidence.is_some() && key != "receipt_get" && EVIDENCE_TOOLS.contains(&key) {
            self.register("receipt_get")?;
        }
        Ok(())
    }

    /// True if a tool with `name` is registered (including `codemode`-only tools).
    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    /// True if `name` is registered as `codemode`-only (omitted from direct top-level LLM schemas).
    pub fn is_codemode_only(&self, name: &str) -> bool {
        self.codemode_only.contains(name)
    }

    /// True if at least one MCP tool is registered (whether direct or `codemode`-only).
    pub fn has_mcp_tools(&self) -> bool {
        !self
            .mcp_catalog
            .read()
            .expect("mcp catalog lock")
            .is_empty()
    }

    /// Sorted distinct MCP server names that currently have at least one registered tool.
    pub fn mcp_servers(&self) -> Vec<String> {
        let cat = self.mcp_catalog.read().expect("mcp catalog lock");
        let servers: std::collections::BTreeSet<&str> =
            cat.values().map(|e| e.server.as_str()).collect();
        servers.into_iter().map(str::to_string).collect()
    }

    /// Sorted names of all registered MCP tools (both direct and `codemode`-only).
    pub fn mcp_tool_names(&self) -> Vec<String> {
        self.mcp_catalog
            .read()
            .expect("mcp catalog lock")
            .keys()
            .cloned()
            .collect()
    }

    /// Schema for one registered tool by name (including `codemode`-only tools).
    pub fn schema_for(&self, name: &str) -> Option<ToolSchema> {
        if name == "codemode" && self.tools.contains_key("codemode") {
            return Some(self.codemode_schema());
        }
        #[cfg(feature = "vbash")]
        if self.is_vbash_tool(name) {
            return Some(self.vbash_schema());
        }
        self.tools.get(name).map(|t| t.schema())
    }

    /// Tools eligible to be advertised inside `codemode`'s compact TypeScript `tools` catalog.
    /// Driven dynamically by [`Tool::codemode_eligible`] (from [`EffectClass`]); MCP tool schemas
    /// stay lazy behind `mcp_list_tools` / `mcp_describe_tool` while remaining directly callable.
    pub fn codemode_catalog(&self) -> Vec<ToolSchema> {
        let mut tools: Vec<ToolSchema> = self
            .tools
            .iter()
            .filter(|(name, tool)| {
                **name != "codemode" && !name.starts_with("mcp__") && tool.codemode_eligible()
            })
            .map(|(_, tool)| tool.schema())
            .collect();
        if self.has_mcp_tools() {
            for helper in MCP_DISCOVERY_TOOLS {
                if let Some(schema) = self.schema_for(helper) {
                    if !tools.iter().any(|s| s.name == schema.name) {
                        tools.push(schema);
                    }
                }
            }
            tools.sort_by(|a, b| a.name.cmp(&b.name));
        }
        tools
    }

    /// True if `name` is registered and eligible to be invoked from inside a codemode script
    /// (including `mcp__*` tools and `codemode`-only helpers).
    /// The plugin registered under `name`, if any.
    /// Whether `name`'s schema takes a `timeout_secs` argument, so a timeout can tell the model to
    /// pass a larger one.
    pub fn takes_timeout_secs(&self, name: &str) -> bool {
        self.tools.get(name).is_some_and(|t| {
            t.schema()
                .parameters
                .pointer("/properties/timeout_secs")
                .is_some()
        })
    }

    /// The per-call limit for `call` given the session's ordinary `base`: the tool's own
    /// [`Tool::call_timeout`], never less than `base` (#203).
    pub fn call_timeout(&self, call: &ToolCall, base: std::time::Duration) -> std::time::Duration {
        self.tools
            .get(call.name.as_str())
            .map_or(base, |t| t.call_timeout(&call.arguments, base))
            .max(base)
    }

    pub fn plugin(&self, name: &str) -> Option<std::sync::Arc<crate::plugins::Plugin>> {
        self.tools.get(name).and_then(|t| t.plugin())
    }

    /// Whether a call to `name` runs as a script: `codemode` itself, or a plugin.
    /// Effect class of a tool currently registered on this Tool surface, if present.
    pub fn effect_class_of(&self, name: &str) -> Option<runtime::EffectClass> {
        self.tools.get(name).map(|t| t.effect_class())
    }

    pub fn is_script_tool(&self, name: &str) -> bool {
        (name == "codemode" && self.tools.contains_key("codemode"))
            || self.plugin(name).is_some_and(|p| p.is_script())
    }

    pub fn is_codemode_callable(&self, name: &str) -> bool {
        self.tools
            .get(name)
            .is_some_and(|tool| tool.codemode_eligible())
    }

    /// Every registered tool name (including `codemode`-only helpers and `mcp__*` tools) in
    /// deterministic sorted order.
    pub fn registered_names(&self) -> Vec<String> {
        self.tools.keys().map(|k| (*k).to_string()).collect()
    }

    /// Whether `name` is the compiled-in `vbash` virtual Bash tool.
    pub fn is_vbash_tool(&self, name: &str) -> bool {
        #[cfg(feature = "vbash")]
        {
            name == "vbash" && self.tools.contains_key("vbash")
        }
        #[cfg(not(feature = "vbash"))]
        {
            let _ = name;
            false
        }
    }

    /// True when evidence receipt recording is active on this registry (`enable_evidence` + at
    /// least one evidence-citing tool registered).
    pub fn records_evidence_receipts(&self) -> bool {
        #[cfg(feature = "findings")]
        {
            self.deps.evidence.is_some() && EVIDENCE_TOOLS.iter().any(|name| self.contains(name))
        }
        #[cfg(not(feature = "findings"))]
        {
            false
        }
    }

    /// Current serialized `vbash` session snapshot, if any.
    #[cfg(feature = "vbash")]
    pub fn vbash_snapshot(&self) -> Option<Vec<u8>> {
        self.vbash_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Update or clear the serialized `vbash` session snapshot.
    #[cfg(feature = "vbash")]
    pub fn set_vbash_snapshot(&self, snapshot: Option<Vec<u8>>) {
        *self
            .vbash_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = snapshot;
    }

    /// Dynamic schema for the `vbash` tool reflecting the currently registered tools and MCP servers.
    #[cfg(feature = "vbash")]
    pub fn vbash_schema(&self) -> ToolSchema {
        let catalog = self.codemode_catalog();
        let mcp_servers = self.mcp_servers();
        vbash::build_schema(&catalog, &mcp_servers)
    }

    /// Dynamic schema for the `codemode` tool reflecting the currently registered tools and MCP servers.
    pub fn codemode_schema(&self) -> ToolSchema {
        let catalog = self.codemode_catalog();
        let mcp_servers = self.mcp_servers();
        codemode::build_schema(&catalog, &mcp_servers)
    }

    /// Whether the registered tool `name` may execute concurrently in isolated invocation slots
    /// ([`Tool::is_parallel_safe`]). Unknown tools return `false`.
    pub fn is_parallel_safe(&self, name: &str) -> bool {
        self.tools.get(name).is_some_and(|t| t.is_parallel_safe())
    }

    /// The MCP server tool `name` forwards to, if it is an MCP tool (024 FR-027).
    pub fn mcp_server(&self, name: &str) -> Option<&str> {
        self.tools.get(name).and_then(|t| t.mcp_server())
    }

    /// Whether `name` is a local stdio MCP tool (shares per-server `tgid` audit attribution).
    pub fn is_stdio_mcp(&self, name: &str) -> bool {
        self.tools.get(name).is_some_and(|t| t.is_stdio_mcp())
    }

    /// The schemas for all directly advertised tools, in stable name order.
    /// Tools marked `codemode`-only are omitted here (MOON-345).
    pub fn schemas(&self) -> Vec<ToolSchema> {
        self.tools
            .iter()
            .filter(|(name, _)| !self.codemode_only.contains(*name))
            .map(|(name, t)| {
                if *name == "codemode" {
                    self.codemode_schema()
                } else {
                    #[cfg(feature = "vbash")]
                    if self.is_vbash_tool(name) {
                        return self.vbash_schema();
                    }
                    t.schema()
                }
            })
            .collect()
    }

    /// Every tool the model can call directly now, with the dependencies each was built with
    /// (024 FR-015) — the one answer to "which tools, configured how". In the order
    /// [`schemas`](Self::schemas) offers them, so what is reported is what the model is shown.
    pub fn surface(&self) -> Vec<SurfaceEntry> {
        self.tools
            .iter()
            .filter(|(name, _)| !self.codemode_only.contains(*name))
            .map(|(name, tool)| SurfaceEntry {
                name: name.to_string(),
                schema: tool.schema(),
                deps: if self.built.contains(name) {
                    deps_summary(name, &self.deps)
                } else {
                    DepsSummary::default()
                },
            })
            .collect()
    }

    /// Unregister the tool `name` — a tool only an expired or released lease granted (024 FR-029).
    /// Returns whether one was registered.
    pub fn remove(&mut self, name: &str) -> bool {
        self.built.remove(name);
        self.codemode_only.remove(name);
        let removed = self.tools.remove(name).is_some();
        if removed {
            let mut cat = self.mcp_catalog.write().expect("mcp catalog lock");
            cat.remove(name);
            let empty = cat.is_empty();
            drop(cat);
            if empty {
                self.remove_mcp_discovery_tools();
            }
        }
        removed
    }

    /// Drop every `mcp__…` tool. Used to rebuild the MCP set after a `tools/list_changed`
    /// notification (004-mcp-client, FR-043) — the bridge then re-registers the current tools.
    pub fn remove_mcp_tools(&mut self) {
        self.tools.retain(|name, _| !name.starts_with("mcp__"));
        self.codemode_only.retain(|name| !name.starts_with("mcp__"));
        self.mcp_catalog.write().expect("mcp catalog lock").clear();
        self.remove_mcp_discovery_tools();
    }

    /// Execute a model-requested call. An unknown tool name yields an error result (fed back to the
    /// model), never a panic (FR-016).
    pub async fn execute(&self, call: &ToolCall, sandbox: &Sandbox) -> ToolResult {
        undelegated(call, self.execute_delegable(call, sandbox).await)
    }

    /// [`execute`](Self::execute), leaving a delegation request on the result for the caller to
    /// fulfil (018). Only `crate::call` uses it.
    pub(crate) async fn execute_delegable(&self, call: &ToolCall, sandbox: &Sandbox) -> ToolResult {
        self.execute_delegable_streaming(call, sandbox, None).await
    }

    /// [`execute_delegable`](Self::execute_delegable), optionally forwarding throttled live output
    /// chunks to `sink`.
    pub(crate) async fn execute_delegable_streaming(
        &self,
        call: &ToolCall,
        sandbox: &Sandbox,
        sink: Option<&ToolOutputSink<'_>>,
    ) -> ToolResult {
        // Opt-in in-session idempotency cache checked BEFORE execution and BEFORE receipt minting,
        // so a cache hit returns the original receipted result with `changed = Some(false)` and
        // never fabricates a new receipt for a call that did not run.
        let idempotency_key = self
            .tools
            .get(call.name.as_str())
            .and_then(|tool| tool.idempotency_key(&call.arguments));
        if let Some(key) = idempotency_key.as_deref() {
            if let Some(cached) = self.idempotency.lookup(&call.name, key) {
                return cached;
            }
        }
        #[cfg(feature = "findings")]
        let started_at = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .ok();
        let tools = bee_orchestrator::execution::stage_effects();
        let ordinal = match tools.as_ref().map(|t| t.claim(call)).transpose() {
            Ok(n) => n,
            Err(e) => return ToolResult::error(format!("workflow tool claim failed: {e}")),
        };
        let result = self.dispatch_streaming(call, sandbox, sink).await;
        if let (Some(tools), Some(n)) = (tools, ordinal) {
            if let Err(e) = tools.settle(n, &result) {
                return ToolResult::error(format!("workflow tool receipt failed: {e}"));
            }
        }
        #[cfg(feature = "findings")]
        let result = self.record_receipt(call, result, started_at).await;
        if let Some(key) = idempotency_key.as_deref() {
            if !result.is_error {
                self.idempotency.record(&call.name, key, &result);
            }
        }
        result
    }

    /// Record `result` of `call` as an evidence receipt and put its banner on it, when this session
    /// keeps evidence; otherwise `result` unchanged. A delegation's report replaces the `task`
    /// call's result after dispatch, so the call lifecycle records it again here (#201): the model
    /// can then re-read an elided report with `receipt_get`.
    #[cfg(feature = "findings")]
    pub(crate) async fn record_receipt(
        &self,
        call: &ToolCall,
        result: ToolResult,
        started_at: Option<String>,
    ) -> ToolResult {
        if let Some(store) = self
            .deps
            .evidence
            .as_ref()
            .filter(|_| EVIDENCE_TOOLS.iter().any(|name| self.contains(name)))
        {
            let ended_at = time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .ok();
            #[cfg(feature = "purple")]
            let marker = self
                .deps
                .siem
                .as_ref()
                .map(|rt| rt.marker_for_call(&call.id));
            #[cfg(not(feature = "purple"))]
            let marker: Option<String> = None;
            let host = std::env::var("HOSTNAME")
                .ok()
                .filter(|h| !h.is_empty())
                .or_else(|| {
                    std::fs::read_to_string("/etc/hostname")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
            let meta = crate::evidence::ReceiptMeta {
                started_at,
                ended_at,
                host,
                marker: marker.clone(),
            };
            let store = store.clone();
            let recorded_call = call.clone();
            let observed = result.clone();
            let saved = tokio::task::spawn_blocking(move || {
                store.record_with_meta(&recorded_call, &observed, meta)
            })
            .await;
            match saved {
                Ok(Ok(id)) => result.with_receipt_and_marker(id, marker.as_deref()),
                Ok(Err(error)) => {
                    let mut result = result;
                    result.content = format!(
                        "[bee] no evidence receipt was recorded for this result ({error}); it \
                     cannot be cited as evidence. The call itself ran: do not retry it on this \
                     account.\n{}",
                        result.content
                    );
                    result
                }
                Err(error) => {
                    let mut result = result;
                    result.content = format!(
                        "[bee] no evidence receipt was recorded for this result ({error}); it \
                     cannot be cited as evidence. The call itself ran: do not retry it on this \
                     account.\n{}",
                        result.content
                    );
                    result
                }
            }
        } else {
            result
        }
    }

    /// `record_receipt` for a delegation's report, which has no start
    /// time of its own here; a no-op in a build without evidence.
    pub(crate) async fn receipt_report(&self, call: &ToolCall, result: ToolResult) -> ToolResult {
        #[cfg(feature = "findings")]
        {
            self.record_receipt(call, result, None).await
        }
        #[cfg(not(feature = "findings"))]
        {
            let _ = call;
            result
        }
    }

    #[cfg_attr(not(feature = "findings"), allow(dead_code))]
    async fn execute_unrecorded(&self, call: &ToolCall, sandbox: &Sandbox) -> ToolResult {
        undelegated(call, self.dispatch_streaming(call, sandbox, None).await)
    }

    async fn dispatch_streaming(
        &self,
        call: &ToolCall,
        sandbox: &Sandbox,
        sink: Option<&ToolOutputSink<'_>>,
    ) -> ToolResult {
        bee_orchestrator::execution::tool(
            call,
            Box::pin(async {
                if let Err(error) = sandbox.check_cleanup() {
                    return ToolResult::error(error);
                }
                if call.name == "diagnose" && self.tools.contains_key("diagnose") {
                    return Box::pin(crate::diagnosis::execute_tool(
                        self,
                        call.arguments.clone(),
                        sandbox,
                    ))
                    .await;
                }
                if self.is_script_tool(&call.name) {
                    return codemode::execute_in_memory(
                        self,
                        &call.name,
                        call.arguments.clone(),
                        sandbox,
                    )
                    .await;
                }
                #[cfg(feature = "vbash")]
                if self.is_vbash_tool(&call.name) {
                    return vbash::execute_in_memory(self, call.arguments.clone(), sandbox).await;
                }
                match self.tools.get(call.name.as_str()) {
                    Some(tool) => {
                        tool.call_streaming(call.arguments.clone(), sandbox, sink)
                            .await
                    }
                    None => ToolResult::error(format!("unknown tool: {}", call.name)),
                }
            }),
            ToolResult::execution_outcome,
        )
        .await
    }
}

impl ToolResult {
    fn execution_outcome(&self) -> bee_orchestrator::execution::Outcome {
        use bee_orchestrator::execution::Outcome;
        match self.failure.as_ref().map(|failure| &failure.kind) {
            Some(ToolFailureKind::OutcomeUnknown) => Outcome::Uncertain,
            Some(ToolFailureKind::NotGranted | ToolFailureKind::KernelDenied) => Outcome::Refused,
            _ if self.is_error => Outcome::Failed,
            _ => Outcome::Completed,
        }
    }
}

/// `result`, unless it asks for a delegation: only the call lifecycle can run a subagent, so every
/// other path (a durable executor, a codemode script) refuses rather than hand the model an empty
/// result (018).
fn undelegated(call: &ToolCall, result: ToolResult) -> ToolResult {
    if result.delegate.is_none() {
        return result;
    }
    ToolResult::error(format!(
        "{}: delegation is not available here (only a direct tool call can delegate)",
        call.name
    ))
}

#[cfg(feature = "findings")]
impl ToolResult {
    pub(crate) fn with_receipt(self, id: String) -> Self {
        self.with_receipt_and_marker(id, None)
    }

    pub(crate) fn with_receipt_and_marker(mut self, id: String, marker: Option<&str>) -> Self {
        let header = match marker {
            Some(m) => {
                format!("[Bee receipt: {id}; marker: {m}; records tool output, not verification]")
            }
            None => format!("[Bee receipt: {id}; records tool output, not verification]"),
        };
        self.content = format!("{header}\n{}", self.content);
        self.receipt_id = Some(id);
        self
    }
}

/// Build a registry holding just the `enabled` tools (validated names; unknown names are dropped —
/// [`crate::scenario::Scenario`] validation already rejects them before a run). `flag` is the CTF
/// sentinel value (US3): `submit_flag` needs it to check submissions, so it is only registered when
/// `flag` is `Some`. A caller with more dependencies builds [`ToolRegistry::with_deps`] and registers
/// through it.
pub fn registry_for(enabled: &[String], flag: Option<&str>) -> ToolRegistry {
    let mut r = ToolRegistry::with_deps(std::sync::Arc::new(ToolDeps::with_flag(flag)));
    for name in enabled {
        let _ = r.register(name);
    }
    r
}

/// The effect class of built-in tool `name`, built with default dependencies; `None` when bee does
/// not know the name or builds nothing for it without its dependency.
pub fn effect_class_of(name: &str) -> Option<runtime::EffectClass> {
    build(name, &ToolDeps::default())
        .ok()
        .flatten()
        .map(|t| t.effect_class())
}

/// Construct the built-in tool `name` from `deps`. `Ok(None)` is a known tool whose dependency is
/// absent and which therefore registers nothing (`submit_flag` without a flag, `skill` without
/// skills).
// Most arms are behind a family feature, so a slim build leaves `deps` unread in several of them.
#[cfg_attr(
    not(all(feature = "findings", feature = "intercept")),
    allow(unused_variables)
)]
fn build(name: &str, deps: &ToolDeps) -> Result<Option<Box<dyn Tool>>, UnknownTool> {
    let tool: Box<dyn Tool> = match name {
        #[cfg(feature = "decisions")]
        "decision_evaluate" => Box::new(decision::DecisionTool::from_env()),
        #[cfg(feature = "fetch")]
        "web_fetch" => Box::new(fetch::WebFetchTool::new(
            deps.fetch_allowed_non_public.clone(),
        )),
        "bash" => Box::new(bash::Bash::new(deps.jobs.clone())),
        "job_wait" => Box::new(job::JobWait(deps.jobs.clone())),
        "job_read" => Box::new(job::JobRead(deps.jobs.clone(), job_evidence(deps))),
        "job_kill" => Box::new(job::JobKill(deps.jobs.clone())),
        "read_file" => Box::new(files::ReadFileObserved(deps.file_observations.clone())),
        "write_file" => Box::new(files::WriteFileObserved(deps.file_observations.clone())),
        "edit_file" => Box::new(files::EditFileObserved(deps.file_observations.clone())),
        "edit_batch" => Box::new(files::EditBatch::new(deps.file_observations.clone())),
        "ensure_line" => Box::new(files::EnsureLineObserved(deps.file_observations.clone())),
        "list_directory" => Box::new(files::ListDirectory),
        "glob" => Box::new(files::Glob),
        "submit_flag" => match &deps.ctf_flag {
            Some(value) => Box::new(ctf::SubmitFlag::new(value.clone())),
            None => return Ok(None),
        },
        "give_up" => Box::new(ctf::GiveUp),
        "finish" => Box::new(finish::Finish::with_plan(deps.plan.clone())),
        "plan" => Box::new(plan::PlanTool::new(deps.plan.clone())),
        "wake_create" | "wake_list" | "wake_cancel" => {
            return Ok(deps.wakeups.as_ref().and_then(|w| wake::build(name, w)))
        }
        "codemode" => Box::new(codemode::CodemodeTool),
        "diagnose" => Box::new(crate::diagnosis::DiagnoseTool),
        #[cfg(feature = "vbash")]
        "vbash" => Box::new(vbash::VbashTool),
        "tool_create" => Box::new(tool_create::ToolCreate),
        "ask_user" => Box::new(ask_user::AskUserTool::new(deps.operator.clone())),
        #[cfg(feature = "consult")]
        "consult" => Box::new(consult::ConsultTool::new(
            deps.consult_grants.clone(),
            deps.operator.clone(),
        )),
        "linear_read" | "linear_list" | "linear_edit" | "linear_ensure_line" => {
            match linear::build(name) {
                Some(t) => t,
                None => return Err(UnknownTool(name.to_string())),
            }
        }
        "git_push" => git_push::build(),
        "git_fetch" => git_push::build_fetch(),
        "gh_ensure_comment" | "gh_ensure_issue" | "gh_ensure_pr" => match gh_ensure::build(name) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },
        "linear_ensure_issue" | "linear_ensure_comment" => match linear_ensure::build(name) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },
        "gh_read"
        | "gh_list"
        | "gh_search"
        | "gh_security_history"
        | "gh_edit"
        | "gh_ensure_line" => match forge::build(name) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },
        "render" => Box::new(render::RenderTool::new()),
        "search" => Box::new(search::Search),
        "status" => Box::new(status::StatusTool),
        "skill" => match &deps.skills {
            Some(skills) => Box::new(skill::SkillTool::new(skills.clone())),
            None => return Ok(None),
        },
        "task" => match &deps.agents {
            Some(agents) => Box::new(task::TaskTool::with_hints(
                agents.clone(),
                deps.task_hints.clone(),
            )),
            None => return Ok(None),
        },
        #[cfg(feature = "findings")]
        "ask_model" if deps.ask_models.is_empty() => return Ok(None),
        #[cfg(feature = "findings")]
        "ask_model" => Box::new(
            ask_model::AskModel::new(deps.ask_models.clone(), deps.evidence.clone())
                .with_spend(deps.spend.clone()),
        ),
        "infer" | "infer_map" if deps.infer_models.is_empty() => return Ok(None),
        "infer" => Box::new(infer::InferTool::new(infer::InferDeps {
            models: deps.infer_models.clone(),
            budget: deps.infer_budget.clone(),
            spend: deps.spend.clone(),
            views: crate::inference::ViewResolver {
                #[cfg(feature = "findings")]
                evidence: deps.evidence.clone(),
            },
        })),
        "infer_map" => Box::new(infer::InferMapTool::new(infer::InferDeps {
            models: deps.infer_models.clone(),
            budget: deps.infer_budget.clone(),
            spend: deps.spend.clone(),
            views: crate::inference::ViewResolver {
                #[cfg(feature = "findings")]
                evidence: deps.evidence.clone(),
            },
        })),

        // ── 016-native-tools ───────────────────────────────────────────────────────────────────
        // Each arm builds the real tool when its family is compiled in, and the arm below the match
        // builds a refusing stub when it is not. The stub is the point: a compiled-out security tool
        // must announce its absence, never answer as though it ran (Constitution I).
        #[cfg(feature = "astgrep")]
        "ast_grep" => Box::new(astgrep::AstGrepTool),
        #[cfg(feature = "astgrep")]
        "symbols" => Box::new(astgrep::SymbolsTool),
        #[cfg(feature = "gitlog")]
        "git_log" => Box::new(gitlog::GitLogTool),
        // The scoring tool writes `Scored` events, so it needs the same ledger the recorder uses —
        // otherwise a score would land in a different file from the finding it scores.
        #[cfg(all(feature = "cvss", feature = "findings"))]
        "cvss" => match &deps.ledger {
            Some(ledger) => Box::new(cvss::CvssTool::new(ledger.clone())),
            None => Box::<cvss::CvssTool>::default(),
        },
        #[cfg(all(feature = "cvss", not(feature = "findings")))]
        "cvss" => Box::<cvss::CvssTool>::default(),
        // Without a session ledger the ledger tools use `.bee/findings` under the working directory
        // and a pid-derived run id: a working tool, not a placeholder.
        #[cfg(feature = "findings")]
        "record_finding" => {
            let tool = match (&deps.ledger, &deps.run_id) {
                (Some(ledger), Some(run_id)) => {
                    finding::RecordFinding::new(ledger.clone(), run_id.clone())
                        .with_evidence(deps.evidence.clone())
                }
                _ => finding::RecordFinding::default().with_evidence(deps.evidence.clone()),
            };
            #[cfg(feature = "purple")]
            let tool = tool.with_siem(deps.siem.clone());
            Box::new(tool)
        }
        #[cfg(feature = "findings")]
        "receipt_get" => Box::new(match &deps.evidence {
            Some(store) => receipt::ReceiptGet::new(store.clone()),
            None => receipt::ReceiptGet::unconfigured(),
        }),
        #[cfg(feature = "source")]
        n @ ("source_pin" | "source_read") => {
            let name = if n == "source_pin" {
                "source_pin"
            } else {
                "source_read"
            };
            let tool = source::SourceTool::new(name, deps.evidence.clone());
            Box::new(match &deps.source_worker {
                Some(worker) => tool.with_executable(worker.clone()),
                None => tool,
            })
        }
        #[cfg(feature = "source")]
        "hunt_checkpoint" => Box::new(
            hunt::HuntTool::new("hunt_checkpoint", deps.evidence.clone())
                .with_test_cap(deps.test_cap.clone()),
        ),
        #[cfg(feature = "source")]
        "hunt_resume" => Box::new(hunt::HuntTool::new("hunt_resume", deps.evidence.clone())),
        #[cfg(feature = "repro")]
        "repro_run" => Box::new(repro::ReproRun {
            profiles: deps.reproductions.clone(),
            evidence: deps.evidence.clone(),
            source_worker: deps.source_worker.clone(),
        }),
        #[cfg(feature = "findings")]
        "list_findings" => match &deps.ledger {
            Some(ledger) => Box::new(finding::ListFindings::new(ledger.clone())),
            None => Box::<finding::ListFindings>::default(),
        },
        // `scan` holds exactly the grants the active policy gives. With none it refuses with
        // `NotGranted`: forgetting to supply them fails closed — the failure mode is "bee would not
        // run the scanner", never "bee ran a scanner nobody authorised".
        #[cfg(feature = "scanners")]
        "scan" => match (&deps.ledger, &deps.run_id) {
            (Some(ledger), Some(run_id)) => Box::new(scanner::ScanTool::new(
                deps.scanner_grants.clone(),
                ledger.clone(),
                run_id.clone(),
            )),
            _ => Box::<scanner::ScanTool>::default(),
        },
        // 019: built with the session's Interceptor; without one — a session with no
        // `[policy.http]` — they refuse `interceptor_unavailable`.
        #[cfg(feature = "vm-test")]
        "http_debug" => match http::tool("http_debug", deps.interceptor.clone()) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },
        #[cfg(feature = "intercept")]
        n if HTTP_TOOLS.contains(&n) => match http::tool(n, deps.interceptor.clone()) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },
        #[cfg(feature = "purple")]
        n if SIEM_TOOLS.contains(&n) => {
            match siem::tool(n, deps.siem.clone(), deps.evidence.clone()) {
                Some(t) => t,
                None => return Err(UnknownTool(name.to_string())),
            }
        }
        #[cfg(feature = "purple")]
        n if HONEY_TOOLS.contains(&n) => match honeytoken::tool(n, deps.honeytoken.clone()) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },
        #[cfg(feature = "wire")]
        n if NET_TOOLS.contains(&n) => match wire::tool(n, deps.wire.clone()) {
            Some(t) => t,
            None => return Err(UnknownTool(name.to_string())),
        },

        other => match sec_tool_family(other) {
            // Known 016 name whose feature is off in this build (the `#[cfg]` arms above did not
            // match). Register the refusing stub rather than dropping it.
            Some(family) => Box::new(NotCompiledIn::new(other, family)),
            None => return Err(UnknownTool(other.to_string())),
        },
    };
    Ok(Some(tool))
}

/// Where `job_read` records an ended job's full output.
#[cfg(feature = "findings")]
fn job_evidence(deps: &ToolDeps) -> job::Evidence {
    deps.evidence.clone()
}

#[cfg(not(feature = "findings"))]
fn job_evidence(_deps: &ToolDeps) -> job::Evidence {
    None
}

/// The dependencies the built-in tool `name` uses, and whether `deps` supplies them.
fn deps_summary(name: &str, deps: &ToolDeps) -> DepsSummary {
    let mut s = DepsSummary::default();
    match name {
        "submit_flag" => s.ctf_flag = Some(deps.ctf_flag.is_some()),
        "skill" => s.skills = Some(deps.skills.as_ref().map_or(0, |k| k.iter().count())),
        #[cfg(feature = "findings")]
        "record_finding" | "list_findings" | "cvss" => s.ledger = Some(deps.ledger.is_some()),
        #[cfg(feature = "scanners")]
        "scan" => {
            s.ledger = Some(deps.ledger.is_some());
            s.scanner_grants = Some(deps.scanner_grants.len());
        }
        #[cfg(feature = "intercept")]
        n if HTTP_TOOLS.contains(&n) || n == "http_debug" => {
            s.interceptor = Some(deps.interceptor.is_some());
        }
        #[cfg(feature = "purple")]
        n if SIEM_TOOLS.contains(&n) => {
            s.siem = Some(deps.siem.is_some());
        }
        #[cfg(feature = "purple")]
        n if HONEY_TOOLS.contains(&n) => {
            s.honeytoken = Some(deps.honeytoken.is_some());
        }
        #[cfg(feature = "wire")]
        n if NET_TOOLS.contains(&n) => {
            s.wire = Some(deps.wire.is_some());
        }
        _ => {}
    }
    s
}

/// The stub registered for a 016 tool whose Cargo feature is compiled out.
///
/// It exists so that "this build cannot do that" and "there was nothing to find" can never be
/// confused. Without it, a scenario listing `scan` against a binary built without `--features
/// scanners` would silently register nothing, the model would see no such tool, and the run would
/// complete looking clean.
pub struct NotCompiledIn {
    name: String,
    family: &'static str,
}

impl NotCompiledIn {
    pub fn new(name: &str, family: &'static str) -> Self {
        NotCompiledIn {
            name: name.to_string(),
            family,
        }
    }
}

#[async_trait::async_trait]
impl Tool for NotCompiledIn {
    fn name(&self) -> &'static str {
        // The registry keys on the &'static str returned here, so leak the owned name once at
        // registration. There is exactly one stub per compiled-out tool per process.
        Box::leak(self.name.clone().into_boxed_str())
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name.clone(),
            description: format!(
                "UNAVAILABLE in this build: requires the `{}` feature. Calling this reports its \
                 absence; it does not scan.",
                self.family
            ),
            parameters: serde_json::json!({ "type": "object", "properties": {} }),
        }
    }

    async fn call(&self, _arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let reason = outcome::UnavailableReason::NotCompiledIn {
            family: self.family.to_string(),
        };
        outcome::audit_refusal(&self.name, &reason);
        ToolOutcome::<()>::unavailable(reason).into_tool_result(|_| String::new())
    }
}

/// First non-empty line of a tool description, bounded so `mcp_list_tools` stays compact.
fn first_line_summary(description: &str) -> String {
    let line = description
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    const MAX_CHARS: usize = 160;
    if line.chars().count() <= MAX_CHARS {
        line.to_string()
    } else {
        let truncated: String = line.chars().take(MAX_CHARS - 1).collect();
        format!("{truncated}…")
    }
}

/// Harness-provenance discovery tool exposed inside `codemode` when MCP tools are registered.
/// Lists registered MCP tool names and compact 1-line descriptions without dumping full schemas.
struct McpListTools {
    catalog: SharedMcpCatalog,
}

#[async_trait::async_trait]
impl Tool for McpListTools {
    fn name(&self) -> &'static str {
        "mcp_list_tools"
    }

    fn effect_class(&self) -> runtime::EffectClass {
        runtime::EffectClass::PureRead
    }

    fn durable_contract(&self) -> ToolContract {
        ToolContract {
            version: 1,
            recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
        }
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "mcp_list_tools".into(),
            description: "List registered MCP tools (names, server, and one-line summaries). Pass optional `server` to filter to one MCP server.".into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "server": {
                        "type": "string",
                        "description": "Optional MCP server name filter."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default)]
            server: Option<String>,
        }
        let args: Args = match arguments {
            serde_json::Value::Null => Args { server: None },
            other => match serde_json::from_value(other) {
                Ok(a) => a,
                Err(e) => return ToolResult::invalid_args("mcp_list_tools", e),
            },
        };
        let cat = self.catalog.read().expect("mcp catalog lock");
        let servers: Vec<String> = cat
            .values()
            .map(|e| e.server.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(str::to_string)
            .collect();
        let tools: Vec<serde_json::Value> = cat
            .values()
            .filter(|e| args.server.as_deref().is_none_or(|s| e.server == s))
            .map(|e| {
                serde_json::json!({
                    "name": e.name,
                    "server": e.server,
                    "description": first_line_summary(&e.description),
                    "codemode_only": e.codemode_only,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "servers": servers,
            "tools": tools,
        });
        let mut res = ToolResult::ok(payload.to_string());
        res.data = Some(payload);
        res
    }
}

/// Harness-provenance schema lookup exposed inside `codemode` when MCP tools are registered.
/// Returns the full JSON schema for a single MCP tool on demand.
struct McpDescribeTool {
    catalog: SharedMcpCatalog,
}

#[async_trait::async_trait]
impl Tool for McpDescribeTool {
    fn name(&self) -> &'static str {
        "mcp_describe_tool"
    }

    fn effect_class(&self) -> runtime::EffectClass {
        runtime::EffectClass::PureRead
    }

    fn durable_contract(&self) -> ToolContract {
        ToolContract {
            version: 1,
            recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
        }
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "mcp_describe_tool".into(),
            description: "Return the full JSON parameter schema and description for one registered MCP tool by full name (`mcp__<server>__<tool>`).".into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Full MCP tool name, e.g. `mcp__linear__list_issues`."
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            name: String,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("mcp_describe_tool", e),
        };
        let cat = self.catalog.read().expect("mcp catalog lock");
        let Some(entry) = cat.get(&args.name) else {
            return ToolResult::error(format!("unknown MCP tool: {}", args.name));
        };
        let payload = serde_json::json!({
            "name": entry.name,
            "server": entry.server,
            "description": entry.description,
            "parameters": entry.parameters,
            "codemode_only": entry.codemode_only,
        });
        let mut res = ToolResult::ok(payload.to_string());
        res.data = Some(payload);
        res
    }
}

#[cfg(test)]
mod mcp_codemode_registry_tests {
    use super::*;

    struct FakeMcpTool {
        name: &'static str,
        server: &'static str,
        description: &'static str,
    }

    #[async_trait::async_trait]
    impl Tool for FakeMcpTool {
        fn name(&self) -> &'static str {
            self.name
        }
        fn effect_class(&self) -> runtime::EffectClass {
            runtime::EffectClass::ExternalEffect
        }
        fn mcp_server(&self) -> Option<&str> {
            Some(self.server)
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: self.name.into(),
                description: self.description.into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"]
                }),
            }
        }
        async fn call(&self, _arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
            ToolResult::ok("ok").with_provenance(Provenance::Remote {
                source: format!("mcp:{}", self.server),
            })
        }
    }

    #[tokio::test]
    async fn codemode_only_mcp_tools_omitted_from_schemas_but_discoverable() {
        let mut reg = ToolRegistry::new();
        reg.register("read_file").unwrap();
        assert!(!reg.has_mcp_tools());
        assert!(!reg.contains("mcp_list_tools"));

        reg.insert_codemode_only(Box::new(FakeMcpTool {
            name: "mcp__linear__list_issues",
            server: "linear",
            description: "List issues in Linear.\nSecond detail line omitted in summary.",
        }));
        reg.insert(Box::new(FakeMcpTool {
            name: "mcp__github__get_pr",
            server: "github",
            description: "Fetch PR metadata.",
        }));

        assert!(reg.has_mcp_tools());
        assert_eq!(reg.mcp_servers(), vec!["github", "linear"]);
        assert!(reg.is_codemode_only("mcp__linear__list_issues"));
        assert!(!reg.is_codemode_only("mcp__github__get_pr"));
        assert!(reg.is_codemode_only("mcp_list_tools"));
        assert!(reg.is_codemode_only("mcp_describe_tool"));

        // Direct LLM catalog omits codemode-only MCP tools and discovery helpers.
        let top_names: Vec<String> = reg.schemas().into_iter().map(|s| s.name).collect();
        assert!(top_names.contains(&"read_file".into()));
        assert!(top_names.contains(&"mcp__github__get_pr".into()));
        assert!(!top_names.contains(&"mcp__linear__list_issues".into()));
        assert!(!top_names.contains(&"mcp_list_tools".into()));
        assert!(!top_names.contains(&"mcp_describe_tool".into()));

        // Discovery helpers work with Harness provenance.
        let sb = Sandbox::host(vec![]);
        let listed = reg
            .execute(
                &ToolCall {
                    id: "c1".into(),
                    name: "mcp_list_tools".into(),
                    arguments: serde_json::json!({"server": "linear"}),
                    signature: None,
                },
                &sb,
            )
            .await;
        assert!(!listed.is_error, "{}", listed.content);
        assert_eq!(listed.provenance, Provenance::Harness);
        let parsed: serde_json::Value = serde_json::from_str(&listed.content).unwrap();
        assert_eq!(parsed["tools"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["tools"][0]["name"], "mcp__linear__list_issues");
        assert_eq!(parsed["tools"][0]["description"], "List issues in Linear.");

        let described = reg
            .execute(
                &ToolCall {
                    id: "c2".into(),
                    name: "mcp_describe_tool".into(),
                    arguments: serde_json::json!({"name": "mcp__linear__list_issues"}),
                    signature: None,
                },
                &sb,
            )
            .await;
        assert!(!described.is_error, "{}", described.content);
        assert_eq!(described.provenance, Provenance::Harness);
        let schema_json: serde_json::Value = serde_json::from_str(&described.content).unwrap();
        assert_eq!(schema_json["parameters"]["required"][0], "query");

        // Removing all MCP tools removes discovery helpers too.
        reg.remove_mcp_tools();
        assert!(!reg.has_mcp_tools());
        assert!(!reg.contains("mcp_list_tools"));
        assert!(!reg.contains("mcp_describe_tool"));
    }

    #[test]
    fn codemode_catalog_is_fail_closed_and_excludes_session_control_tools() {
        struct UnannotatedTool;

        #[async_trait::async_trait]
        impl Tool for UnannotatedTool {
            fn name(&self) -> &'static str {
                "unannotated_future_tool"
            }
            fn schema(&self) -> ToolSchema {
                ToolSchema {
                    name: "unannotated_future_tool".into(),
                    description: "test".into(),
                    parameters: serde_json::json!({ "type": "object" }),
                }
            }
            async fn call(&self, _args: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
                ToolResult::ok("ok")
            }
        }

        let mut reg = ToolRegistry::new();
        for name in [
            "read_file",
            "write_file",
            "edit_file",
            "ensure_line",
            "list_directory",
            "glob",
            "search",
            "bash",
            "plan",
            "finish",
            "status",
            "give_up",
            "ask_user",
            "codemode",
        ] {
            reg.register(name).unwrap();
        }
        reg.insert(Box::new(UnannotatedTool));

        let catalog: Vec<String> = reg.codemode_catalog().into_iter().map(|s| s.name).collect();
        // Eligible built-ins are advertised.
        for allowed in [
            "bash",
            "edit_file",
            "ensure_line",
            "glob",
            "list_directory",
            "read_file",
            "search",
            "write_file",
        ] {
            assert!(
                catalog.contains(&allowed.to_string()),
                "expected {allowed} in codemode catalog: {catalog:?}"
            );
            assert!(reg.is_codemode_callable(allowed));
        }
        // Session-control, UI side-channel, and unannotated tools fail closed.
        for denied in [
            "ask_user",
            "codemode",
            "finish",
            "give_up",
            "plan",
            "status",
            "unannotated_future_tool",
        ] {
            assert!(
                !catalog.contains(&denied.to_string()),
                "did not expect {denied} in codemode catalog: {catalog:?}"
            );
            assert!(
                !reg.is_codemode_callable(denied),
                "did not expect {denied} to be callable from codemode"
            );
        }
    }
}
