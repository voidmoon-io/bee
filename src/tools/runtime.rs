//! Central tool runtime contract: declarative effect classes, typed input/output adapters,
//! uniform failure taxonomy, context-budgeted output metadata, and clean codemode marshaling.
//!
//! Direct LLM tool calls and codemode guest calls both flow through this contract so every tool
//! gets the same convergence, validation, recovery, and structured-data quality as `read_file`,
//! `edit_file`, and `ensure_line`.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::provider::{Attachment, Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::session::durable::RecoveryPolicy;
use crate::tools::{Tool, ToolContract, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

/// Declarative effect class of a tool.
///
/// Drives three harness decisions from one place instead of per-tool boilerplate:
/// 1. Default [`ToolContract`] / [`RecoveryPolicy`] for crash recovery.
/// 2. Default parallel-safety (`PureRead` tools may execute concurrently in isolated slots).
/// 3. Automatic codemode catalog eligibility (all non-[`EffectClass::SessionControl`] tools
///    enter the guest catalog without maintaining a hardcoded allowlist).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    /// Side-effect-free read/query (`read_file`, `list_directory`, `glob`, `search`, `ast_grep`,
    /// `symbols`, `git_log`, `list_findings`, `receipt_get`, `source_read`, `hunt_resume`, `cvss`,
    /// `siem_sources`, `siem_query`, `siem_get`, `siem_await`, `siem_rule_test`,
    /// `siem_rule_export`, `siem_coverage`).
    PureRead,
    /// Declarative state convergence: repeating the same request is a no-op reporting
    /// `changed: false` (`write_file`, `edit_file`, `ensure_line`).
    ConvergentWrite,
    /// Append/upsert keyed by stable identity: repeats deduplicate cleanly and report
    /// `changed: false` (`record_finding`, `hunt_checkpoint`, `lesson_propose`).
    IdempotentAppend,
    /// Arbitrary external or shell side effects (`bash`, `repro_run`, `scan`, `web_fetch`,
    /// MCP tools). Never replayed on crash unless explicitly journaled.
    ExternalEffect,
    /// Session lifecycle, interactive UI, paid-model, or delegation tools (`finish`, `give_up`,
    /// `submit_flag`, `ask_user`, `task`, `render`, `status`, `skill`, `ask_model`, `consult`,
    /// `decision_evaluate`, `plan`, `codemode`, `job_*`). Default (fail-closed): never exposed
    /// inside the guest codemode catalog.
    #[default]
    SessionControl,
}

impl EffectClass {
    /// Whether this tool may be called from inside a codemode script.
    pub const fn codemode_eligible(self) -> bool {
        !matches!(self, Self::SessionControl)
    }

    /// Whether consecutive calls may safely execute in parallel slots by default.
    pub const fn default_parallel_safe(self) -> bool {
        matches!(self, Self::PureRead)
    }

    /// Default durable recovery contract. Stays conservative (`NeverReplay`, version 1) so
    /// tools opt into `RetrySafe` explicitly via [`Tool::durable_contract`].
    pub const fn default_contract(self) -> ToolContract {
        let _ = self;
        ToolContract {
            version: 1,
            recovery: RecoveryPolicy::NeverReplay,
        }
    }
}

/// Uniform refusal/error classification across all tools (generalizing `tools::outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolFailureKind {
    InvalidArgs,
    PreconditionFailed,
    Ambiguous,
    NotFound,
    NotGranted,
    KernelDenied,
    NotCompiledIn,
    Unavailable,
    Timeout,
    ExecutionFailed,
    /// The call was dispatched but its reply never arrived (timeout, disconnect, cancellation).
    /// Nothing is known about whether the effect happened: not a failure, and never retried
    /// automatically. A durable session records it as an unresolved operation.
    OutcomeUnknown,
}

/// Structured tool refusal/error with retryability and an actionable recovery hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFailure {
    pub kind: ToolFailureKind,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl ToolFailure {
    pub fn invalid_args(tool: &str, detail: impl Into<String>) -> Self {
        Self {
            kind: ToolFailureKind::InvalidArgs,
            message: format!("{tool}: invalid arguments: {}", detail.into()),
            retryable: true,
            hint: Some("Check required parameter names and types in the tool schema.".into()),
        }
    }

    pub fn precondition(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            kind: ToolFailureKind::PreconditionFailed,
            message: message.into(),
            retryable: true,
            hint: Some(hint.into()),
        }
    }

    pub fn ambiguous(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            kind: ToolFailureKind::Ambiguous,
            message: message.into(),
            retryable: true,
            hint: Some(hint.into()),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            kind: ToolFailureKind::NotFound,
            message: message.into(),
            retryable: true,
            hint: None,
        }
    }

    pub fn not_granted(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            kind: ToolFailureKind::NotGranted,
            message: message.into(),
            retryable: false,
            hint,
        }
    }

    pub fn unavailable(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            kind: ToolFailureKind::Unavailable,
            message: message.into(),
            retryable: false,
            hint,
        }
    }

    pub fn execution_failed(message: impl Into<String>, retryable: bool) -> Self {
        Self {
            kind: ToolFailureKind::ExecutionFailed,
            message: message.into(),
            retryable,
            hint: None,
        }
    }

    pub fn outcome_unknown(message: impl Into<String>) -> Self {
        Self {
            kind: ToolFailureKind::OutcomeUnknown,
            message: message.into(),
            retryable: false,
            hint: Some(
                "The call may or may not have taken effect. Check the remote state before \
                 calling again; do not assume it failed."
                    .into(),
            ),
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Render into a [`ToolResult`] carrying both concise model text and the structured failure.
    pub fn into_tool_result(self) -> ToolResult {
        let content = match &self.hint {
            Some(hint) => format!("{} (hint: {hint})", self.message),
            None => self.message.clone(),
        };
        let mut res = ToolResult::error(content);
        res.failure = Some(Box::new(self));
        res
    }
}

/// Whether a tool was invoked directly by the LLM or from inside a codemode script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InvocationMode {
    #[default]
    Direct,
    Codemode,
}

/// Per-call output budget so every tool can cut cleanly on logical boundaries with a cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputBudget {
    pub max_bytes: usize,
}

impl Default for OutputBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_OUTPUT_CAP,
        }
    }
}

impl OutputBudget {
    const HEADROOM: usize = 1024;
    const MIN_BYTES: usize = 2048;

    pub fn new(max_bytes: usize) -> Self {
        let capped = if max_bytes == 0 {
            DEFAULT_OUTPUT_CAP
        } else {
            max_bytes.min(DEFAULT_OUTPUT_CAP)
        };
        Self { max_bytes: capped }
    }

    /// Usable payload budget after reserving headroom for closing notes/metadata.
    pub fn payload_bytes(self) -> usize {
        self.max_bytes
            .saturating_sub(Self::HEADROOM)
            .max(Self::MIN_BYTES)
    }
}

/// Shared execution context passed to [`TypedTool`] implementations.
#[derive(Debug, Clone, Default)]
pub struct ToolContext {
    pub budget: OutputBudget,
    pub mode: InvocationMode,
}

/// Structured output returned by a [`TypedTool`].
#[derive(Debug, Clone)]
pub struct TypedOutput<T> {
    /// Clean typed data payload delivered directly to codemode (no receipt banner or text scraping).
    pub data: T,
    /// Concise model-facing text rendering for direct LLM tool calls.
    pub summary: String,
    /// For convergent/idempotent writes: `Some(true)` if state changed, `Some(false)` if unchanged.
    pub changed: Option<bool>,
    /// Optional continuation cursor/offset when output was bounded.
    pub next_cursor: Option<Value>,
    /// Untrusted provenance tag for `<untrusted-data>` framing.
    pub provenance: Provenance,
    /// Display-only unified diff (never sent to the model).
    pub diff: Option<String>,
    /// Display/multimodal binary attachments.
    pub attachments: Vec<Attachment>,
}

impl<T: Serialize> TypedOutput<T> {
    pub fn ok(data: T, summary: impl Into<String>) -> Self {
        Self {
            data,
            summary: summary.into(),
            changed: None,
            next_cursor: None,
            provenance: Provenance::Harness,
            diff: None,
            attachments: Vec::new(),
        }
    }

    pub fn with_changed(mut self, changed: bool) -> Self {
        self.changed = Some(changed);
        self
    }

    pub fn with_cursor(mut self, cursor: Value) -> Self {
        self.next_cursor = Some(cursor);
        self
    }

    pub fn with_provenance(mut self, provenance: Provenance) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn with_diff(mut self, diff: Option<String>) -> Self {
        self.diff = diff;
        self
    }

    pub fn with_attachments(mut self, attachments: Vec<Attachment>) -> Self {
        self.attachments = attachments;
        self
    }

    pub fn into_tool_result(self) -> ToolResult {
        let mut res = ToolResult::ok(self.summary);
        res.data = serde_json::to_value(&self.data).ok();
        res.changed = self.changed;
        res.next_cursor = self.next_cursor;
        res.provenance = self.provenance;
        res.diff = self.diff;
        res.attachments = self.attachments;
        res
    }
}

/// Ergonomic typed tool trait that compiles into [`Tool`] via [`TypedToolAdapter`].
///
/// Implementing `TypedTool` guarantees:
/// - Strict typed input parsing with consistent [`ToolFailureKind::InvalidArgs`] hints.
/// - Clean structured `data` + `changed` + `next_cursor` for codemode alongside budgeted `summary`
///   text for direct LLM tool calls.
/// - Automatic [`ToolContract`], parallel-safety, and codemode catalog membership from
///   [`TypedTool::effect_class`].
#[async_trait::async_trait]
pub trait TypedTool: Send + Sync {
    type Input: DeserializeOwned + Send;
    type Output: Serialize + Send;

    fn name(&self) -> &'static str;
    fn schema(&self) -> ToolSchema;
    fn effect_class(&self) -> EffectClass;

    /// Optional opt-in idempotency key for in-session deduplication via [`IdempotencyCache`].
    /// Return `None` (default) when the tool manages its own idempotency or should always run.
    fn idempotency_key(&self, _input: &Self::Input) -> Option<String> {
        None
    }

    /// Crash-recovery contract. Defaults to the effect class's conservative default; pure reads
    /// that may simply run again override it with `RetrySafe` (as `read_file` does).
    fn durable_contract(&self) -> ToolContract {
        self.effect_class().default_contract()
    }

    async fn execute(
        &self,
        input: Self::Input,
        ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Self::Output>, ToolFailure>;
}

/// Adapts any [`TypedTool`] into the object-safe [`Tool`] registry trait.
pub struct TypedToolAdapter<T>(pub T);

#[async_trait::async_trait]
impl<T: TypedTool> Tool for TypedToolAdapter<T> {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn schema(&self) -> ToolSchema {
        self.0.schema()
    }

    fn effect_class(&self) -> EffectClass {
        self.0.effect_class()
    }

    fn is_parallel_safe(&self) -> bool {
        self.0.effect_class().default_parallel_safe()
    }

    fn durable_contract(&self) -> ToolContract {
        self.0.durable_contract()
    }

    fn idempotency_key(&self, arguments: &Value) -> Option<String> {
        let input: T::Input = serde_json::from_value(arguments.clone()).ok()?;
        self.0.idempotency_key(&input)
    }

    async fn call(&self, arguments: Value, sandbox: &Sandbox) -> ToolResult {
        let input: T::Input = match serde_json::from_value(arguments) {
            Ok(v) => v,
            Err(e) => {
                return ToolFailure::invalid_args(self.0.name(), e.to_string()).into_tool_result();
            }
        };
        let ctx = ToolContext {
            budget: OutputBudget::new(crate::tools::files::read_budget_for(sandbox)),
            mode: InvocationMode::Direct,
        };
        match self.0.execute(input, &ctx, sandbox).await {
            Ok(out) => out.into_tool_result(),
            Err(fail) => fail.into_tool_result(),
        }
    }
}

/// Strip Bee's leading `[Bee receipt: <id>; ...]\n` (or legacy `[receipt <id>]\n`) banner ONLY
/// when `receipt_id` is present and matches the header line, so real file content starting with
/// `[receipt ` is never eaten.
pub fn strip_receipt_banner<'a>(text: &'a str, receipt_id: Option<&str>) -> &'a str {
    let Some(id) = receipt_id else {
        return text;
    };
    let Some((first_line, rest)) = text.split_once('\n') else {
        return text;
    };
    let matches_bee = first_line
        .strip_prefix("[Bee receipt: ")
        .is_some_and(|s| s.starts_with(id));
    let matches_legacy = first_line
        .strip_prefix("[receipt ")
        .is_some_and(|s| s.starts_with(id));
    if matches_bee || matches_legacy {
        rest
    } else {
        text
    }
}

/// Extract clean structured data from a [`ToolResult`] for codemode consumers.
///
/// Priority:
/// 1. Explicit `result.data` set by a typed/upgraded tool.
/// 2. If the receipt-stripped `content` is itself valid JSON object/array (common across `siem_*`,
///    `list_findings`, `ast_grep`, `cvss`, `git_log`, `hunt_*`), parse and surface it directly.
/// 3. Otherwise `None` (the script still receives `text` cleanly without the receipt banner).
pub fn structured_data_for_codemode(result: &ToolResult) -> Option<Value> {
    if let Some(data) = &result.data {
        return Some(data.clone());
    }
    let clean = strip_receipt_banner(&result.content, result.receipt_id.as_deref()).trim();
    if (clean.starts_with('{') && clean.ends_with('}'))
        || (clean.starts_with('[') && clean.ends_with(']'))
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(clean) {
            return Some(parsed);
        }
    }
    None
}

/// Format a [`ToolResult`] into the clean, typed object delivered to codemode scripts
/// (`tools.<name>(args)` / `call_tool(name, args)`).
///
/// Preserves legacy `content` and `is_error` fields while adding `ok`, receipt-stripped `text`,
/// structured `data`, `changed`, `next_cursor`, and typed `failure`.
pub fn format_codemode_result(result: &ToolResult) -> Value {
    let clean_content = strip_receipt_banner(&result.content, result.receipt_id.as_deref());
    let data = structured_data_for_codemode(result);
    let mut obj = serde_json::Map::new();
    obj.insert("ok".into(), Value::Bool(!result.is_error));
    obj.insert("is_error".into(), Value::Bool(result.is_error));
    obj.insert("content".into(), Value::String(result.content.clone()));
    obj.insert("text".into(), Value::String(clean_content.to_string()));
    if let Some(data) = data {
        obj.insert("data".into(), data);
    }
    if let Some(changed) = result.changed {
        obj.insert("changed".into(), Value::Bool(changed));
    }
    if let Some(cursor) = &result.next_cursor {
        obj.insert("next_cursor".into(), cursor.clone());
    }
    if let Some(code) = result.exit_code {
        obj.insert("exit_code".into(), json!(code));
    }
    if let Some(receipt) = &result.receipt_id {
        obj.insert("receipt_id".into(), Value::String(receipt.clone()));
    }
    if let Some(failure) = &result.failure {
        if let Ok(val) = serde_json::to_value(failure) {
            obj.insert("failure".into(), val);
        }
    }
    if let Ok(prov) = serde_json::to_value(&result.provenance) {
        obj.insert("provenance".into(), prov);
    }
    Value::Object(obj)
}

#[derive(Default)]
struct CacheInner {
    order: VecDeque<(String, String)>,
    entries: HashMap<(String, String), ToolResult>,
}

/// Bounded FIFO in-session idempotency cache for tools that explicitly opt in via
/// [`Tool::idempotency_key`].
///
/// Cache hits return the original recorded result (including its original `receipt_id`, without
/// minting a new evidence receipt) marked `changed = Some(false)`.
#[derive(Default)]
pub struct IdempotencyCache {
    inner: Mutex<CacheInner>,
}

impl IdempotencyCache {
    const MAX_ENTRIES: usize = 256;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, name: &str, key: &str) -> Option<ToolResult> {
        let lookup_key = (name.to_string(), key.to_string());
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.get(&lookup_key).cloned().map(|mut res| {
            res.changed = Some(false);
            res
        })
    }

    pub fn record(&self, name: &str, key: &str, result: &ToolResult) {
        if result.is_error {
            return;
        }
        let cache_key = (name.to_string(), key.to_string());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.entries.contains_key(&cache_key) {
            if guard.entries.len() >= Self::MAX_ENTRIES {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.entries.remove(&oldest);
                }
            }
            guard.order.push_back(cache_key.clone());
        }
        guard.entries.insert(cache_key, result.clone());
    }
}

/// Produce a deterministic canonical JSON string (sorted object keys) for tools implementing
/// [`Tool::idempotency_key`].
pub fn canonical_json_string(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = String::from("{");
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(ks) = serde_json::to_string(k) {
                    out.push_str(&ks);
                }
                out.push(':');
                out.push_str(&canonical_json_string(v));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_string(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn effect_class_derives_parallelism_and_codemode_eligibility_fail_closed() {
        assert_eq!(EffectClass::default(), EffectClass::SessionControl);
        assert!(EffectClass::PureRead.codemode_eligible());
        assert!(EffectClass::PureRead.default_parallel_safe());
        assert!(matches!(
            EffectClass::PureRead.default_contract().recovery,
            RecoveryPolicy::NeverReplay
        ));
        assert!(EffectClass::ConvergentWrite.codemode_eligible());
        assert!(!EffectClass::ConvergentWrite.default_parallel_safe());
        assert!(EffectClass::IdempotentAppend.codemode_eligible());
        assert!(EffectClass::ExternalEffect.codemode_eligible());
        assert!(!EffectClass::SessionControl.codemode_eligible());
    }

    #[test]
    fn format_codemode_result_strips_matching_receipt_banner_only() {
        let mut res = ToolResult::ok(
            "[Bee receipt: sha256:abc; records tool output, not verification]\n{\"matches\": [\"a.rs\"]}",
        );
        res.receipt_id = Some("sha256:abc".into());
        res.changed = Some(false);
        let formatted = format_codemode_result(&res);
        assert_eq!(formatted["ok"], json!(true));
        assert_eq!(formatted["is_error"], json!(false));
        assert_eq!(formatted["changed"], json!(false));
        assert_eq!(formatted["receipt_id"], json!("sha256:abc"));
        assert_eq!(formatted["text"], json!("{\"matches\": [\"a.rs\"]}"));
        assert_eq!(formatted["data"], json!({ "matches": ["a.rs"] }));

        // Without a matching receipt_id, real file content starting with `[receipt ` is preserved.
        let unreceipted = ToolResult::ok("[receipt literal header]\nbody");
        let unreceipted_fmt = format_codemode_result(&unreceipted);
        assert_eq!(
            unreceipted_fmt["text"],
            json!("[receipt literal header]\nbody")
        );
    }

    #[test]
    fn idempotency_cache_deduplicates_by_key_and_preserves_receipt() {
        let cache = IdempotencyCache::new();
        let mut first = ToolResult::ok("recorded f-1");
        first.changed = Some(true);
        first.receipt_id = Some("sha256:orig".into());
        let k1 = canonical_json_string(&json!({ "b": 2, "a": 1 }));
        cache.record("record_finding", &k1, &first);

        let k2 = canonical_json_string(&json!({ "a": 1, "b": 2 }));
        let hit = cache
            .lookup("record_finding", &k2)
            .expect("canonical key order hits cache");
        assert_eq!(hit.content, "recorded f-1");
        assert_eq!(hit.changed, Some(false));
        assert_eq!(hit.receipt_id.as_deref(), Some("sha256:orig"));
    }

    #[test]
    fn tool_failure_carries_structured_kind_and_hint() {
        let res = ToolFailure::ambiguous("old_string matched 3 times", "add surrounding lines")
            .into_tool_result();
        assert!(res.is_error);
        assert!(res.content.contains("old_string matched 3 times"));
        assert!(res.content.contains("hint: add surrounding lines"));
        let formatted = format_codemode_result(&res);
        assert_eq!(formatted["ok"], json!(false));
        assert_eq!(formatted["failure"]["kind"], json!("ambiguous"));
        assert_eq!(formatted["failure"]["retryable"], json!(true));
    }
}
