//! Structured file tools (FR-004): `read_file`, `edit_file`, `ensure_line`, `write_file`,
//! `list_directory`, and `glob`. Each
//! takes typed arguments but still executes as a sandboxed child so the LSM enforces the operation
//! (contracts/tool-contracts.md — tools never pre-check paths in user space). Each execs
//! `bee file-worker` ([`crate::fileops`]) with the request on stdin as JSON — never on argv — so the
//! only exec a scope needs for them is bee itself, which every tool scope allows
//! ([`crate::tools::exec::tool_scope`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::json;

use crate::fileops::{
    EditBatchRequest, EditRequest, EnsureLineRequest, FileRequest, GlobRequest, ListRequest,
    ReadRequest, WorkerOutput, WriteRequest, MAX_BATCH_FILES,
};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::exec::run_child;
use crate::tools::runtime::EffectClass;
use crate::tools::{Tool, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

/// Per-session cache mapping observed file paths to their last worker-reported SHA-256 hex digest.
///
/// Populated exclusively from [`WorkerOutput::sha256`] / [`WorkerOutput::batch_sha256`] emitted by
/// `bee file-worker` inside the kernel scope — never touches the host filesystem directly.
#[derive(Debug, Clone, Default)]
pub struct FileObservationCache {
    inner: Arc<Mutex<HashMap<String, String>>>,
}

tokio::task_local! {
    pub(crate) static WORKFLOW_FILES: FileObservationCache;
}

impl FileObservationCache {
    #[cfg(feature = "durable-sessions")]
    pub(crate) fn shared_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
    #[cfg(feature = "durable-sessions")]
    pub(crate) fn snapshot(&self) -> std::collections::BTreeMap<String, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
    fn current(&self) -> Self {
        WORKFLOW_FILES
            .try_with(Clone::clone)
            .unwrap_or_else(|_| self.clone())
    }
    pub fn new() -> Self {
        Self::default()
    }

    fn key(path: &str) -> &str {
        path.strip_prefix("./").unwrap_or(path)
    }

    pub fn record(&self, path: &str, sha256: String) {
        self.current()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(Self::key(path).to_string(), sha256);
    }

    pub fn get(&self, path: &str) -> Option<String> {
        self.current()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(Self::key(path))
            .cloned()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[derive(Default)]
struct StructuredWorkerMeta {
    entries: Option<Vec<String>>,
    next_offset: Option<usize>,
    sha256: Option<String>,
    batch_sha256: Option<Vec<(String, String)>>,
}

fn string_prop(name: &str, desc: &str, required: &[&str]) -> serde_json::Value {
    json!({
        "type": "object",
        "properties": { name: { "type": "string", "description": desc } },
        "required": required,
        "additionalProperties": false
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathArgs {
    path: String,
}

/// The durable contract of a tool with no effect: after a crash, once the old child is confirmed
/// gone, recovery may simply run the read again. Version 2: version 1 (before the worker) never
/// replayed, so a session suspended under it does not silently resume under different recovery.
fn read_only_contract() -> crate::tools::ToolContract {
    crate::tools::ToolContract {
        version: 2,
        recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
    }
}

/// Room left under [`DEFAULT_OUTPUT_CAP`] for the worker's closing note and any stderr, so the worker
/// cuts on a line boundary before the harness's byte cap could cut mid-line.
#[cfg(test)]
const READ_HEADROOM: usize = 1024;

/// The smallest text budget a read gets, however small the context: a few dozen lines.
#[cfg(test)]
const MIN_READ_BYTES: usize = 2048;

/// Legacy fallback per-result byte cap (`0` until set). Sessions now publish their budget directly
/// onto [`Sandbox::set_read_budget`] so concurrent episodes never overwrite each other; this
/// fallback remains only for callers/tests invoking `set_read_budget` without a session loop.
static READ_BUDGET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Publish a fallback per-result byte cap when no [`Sandbox`] budget is set.
pub fn set_read_budget(bytes: usize) {
    READ_BUDGET.store(bytes, std::sync::atomic::Ordering::Relaxed);
}

/// Read the currently published fallback per-result byte cap (0 when unset).
pub(crate) fn current_read_budget() -> usize {
    READ_BUDGET.load(std::sync::atomic::Ordering::Relaxed)
}

/// Resolve the active per-result byte cap for `sandbox`, preferring the sandbox-scoped budget
/// over the legacy process-global fallback.
pub(crate) fn read_budget_for(sandbox: &Sandbox) -> usize {
    let scoped = sandbox.read_budget();
    if scoped > 0 {
        scoped
    } else {
        current_read_budget()
    }
}

/// The `max_bytes` for a text read: under both [`DEFAULT_OUTPUT_CAP`] and the session's published
/// context cap, less [`crate::tools::OutputBudget`]'s headroom for the worker's closing note.
fn read_max_bytes(sandbox: &Sandbox) -> usize {
    read_max_bytes_for(read_budget_for(sandbox))
}

fn read_max_bytes_for(published: usize) -> usize {
    crate::tools::OutputBudget::new(published).payload_bytes()
}

/// Pipe cap for `read_file` structured worker output: a 5 MiB media file expands to ~6.7 MiB of
/// base64 inside [`WorkerOutput`] JSON, while text reads remain capped by `ReadRequest::max_bytes`.
const READ_WORKER_CAP: usize = 8 * 1024 * 1024;

/// Exec `bee file-worker` in the scope with `req` on stdin and `cap` on the worker's stdout pipe.
/// There is no fallback without our own binary: doing the file I/O here would open the file outside
/// the scope.
async fn run_file_worker_with_cap(
    tool: &str,
    req: &FileRequest,
    sandbox: &Sandbox,
    cap: usize,
) -> ToolResult {
    let exe = match crate::tools::exec::bee_executable() {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => return ToolResult::error(format!("{tool}: cannot locate bee executable: {e}")),
    };
    let body = match serde_json::to_vec(req) {
        Ok(b) => b,
        Err(e) => return ToolResult::error(format!("{tool}: encoding request: {e}")),
    };
    run_child(sandbox, &exe, &["file-worker".to_string()], Some(body), cap).await
}

/// Exec `bee file-worker` for an operation whose exit-0 stdout is [`WorkerOutput`] JSON, splitting
/// any display-only unified diff onto [`ToolResult::diff`], media payloads onto
/// [`ToolResult::attachments`], and typed `changed`/`next_offset`/`entries` metadata without
/// scraping model-facing text.
async fn run_structured_file_worker_with_cap(
    tool: &str,
    req: &FileRequest,
    sandbox: &Sandbox,
    cap: usize,
) -> (ToolResult, StructuredWorkerMeta) {
    let mut result = run_file_worker_with_cap(tool, req, sandbox, cap).await;
    if result.is_error || result.truncated {
        return (result, StructuredWorkerMeta::default());
    }
    match serde_json::from_str::<WorkerOutput>(&result.content) {
        Ok(parsed) => {
            result.content = parsed.content;
            result.diff = parsed.diff;
            result.attachments = parsed.attachments;
            result.changed = parsed.changed;
            if let Some(next) = parsed.next_offset {
                result.next_cursor = Some(json!({ "offset": next }));
            }
            (
                result,
                StructuredWorkerMeta {
                    entries: parsed.entries,
                    next_offset: parsed.next_offset,
                    sha256: parsed.sha256,
                    batch_sha256: parsed.batch_sha256,
                },
            )
        }
        Err(e) => (
            ToolResult::error(format!("{tool}: invalid worker output: {e}")),
            StructuredWorkerMeta::default(),
        ),
    }
}

#[cfg(feature = "tui")]
pub(crate) type EditSender = tokio::sync::mpsc::UnboundedSender<EditAsk>;
#[cfg(feature = "tui")]
pub(crate) mod review;
#[cfg(feature = "tui")]
pub(crate) use review::EditAsk;

/// [`run_structured_file_worker_with_cap`] with [`DEFAULT_OUTPUT_CAP`].
async fn run_structured_file_worker(
    tool: &str,
    req: &FileRequest,
    sandbox: &Sandbox,
) -> (ToolResult, StructuredWorkerMeta) {
    #[cfg(feature = "tui")]
    if matches!(tool, "edit_file" | "write_file" | "ensure_line") {
        if let Some(tx) = sandbox.edit_review() {
            return (
                review::reviewed(tool, req, sandbox, tx).await,
                StructuredWorkerMeta::default(),
            );
        }
    }
    run_structured_file_worker_with_cap(tool, req, sandbox, DEFAULT_OUTPUT_CAP).await
}

/// Shared crate-internal seam for tools (such as honeytoken deployment/retirement) that must write
/// or remove files strictly through the sandboxed `bee file-worker` child process.
#[cfg(feature = "purple")]
pub(crate) async fn run_file_worker_structured(
    tool: &str,
    req: &FileRequest,
    sandbox: &Sandbox,
) -> ToolResult {
    run_structured_file_worker(tool, req, sandbox).await.0
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    path: String,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `{ path, offset?, limit? }` → `bee file-worker` with a read request on stdin.
pub struct ReadFile;

#[async_trait::async_trait]
impl Tool for ReadFile {
    fn name(&self) -> &'static str {
        "read_file"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }
    fn durable_contract(&self) -> crate::tools::ToolContract {
        read_only_contract()
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "read_file".to_string(),
            description: "Read a text file, or an image (PNG, JPEG, GIF, WebP) or PDF up to 5 MiB \
                          (detected by magic bytes). Text files are returned as stored (invalid \
                          UTF-8 is shown lossily); for a large text file pass `offset` (1-based \
                          first line) and `limit` (line count). When less than the whole file is \
                          shown, a final `[lines a-b of N; continue with offset=…]` note says \
                          where to resume. Other binary files are refused. Errors if the file is \
                          missing or access is denied."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to the file to read." },
                    "offset": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "First line to show, 1-based. Defaults to 1."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Most lines to show. Defaults to all that fit."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        }
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_read_file(arguments, sandbox, None).await
    }
}

/// Session-aware [`ReadFile`] recording worker-reported SHA-256 digests in [`FileObservationCache`].
pub struct ReadFileObserved(pub FileObservationCache);

#[async_trait::async_trait]
impl Tool for ReadFileObserved {
    fn name(&self) -> &'static str {
        ReadFile.name()
    }
    fn effect_class(&self) -> EffectClass {
        ReadFile.effect_class()
    }
    fn durable_contract(&self) -> crate::tools::ToolContract {
        ReadFile.durable_contract()
    }
    fn schema(&self) -> ToolSchema {
        ReadFile.schema()
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_read_file(arguments, sandbox, Some(&self.0)).await
    }
}

async fn call_read_file(
    arguments: serde_json::Value,
    sandbox: &Sandbox,
    cache: Option<&FileObservationCache>,
) -> ToolResult {
    let args: ReadArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => return ToolResult::invalid_args("read_file", e),
    };
    let path = args.path.clone();
    let req = FileRequest::Read(ReadRequest {
        path: args.path,
        offset: args.offset,
        limit: args.limit,
        max_bytes: Some(read_max_bytes(sandbox)),
        structured_output: true,
    });
    let (mut res, meta) =
        run_structured_file_worker_with_cap("read_file", &req, sandbox, READ_WORKER_CAP).await;
    if !res.is_error {
        if let (Some(c), Some(sha)) = (cache, meta.sha256.as_ref()) {
            c.record(&path, sha.clone());
        }
        // Carry typed metadata without duplicating the entire file text in `ToolResult.data`.
        res.data = Some(json!({
            "path": path,
            "next_offset": meta.next_offset,
            "sha256": meta.sha256,
        }));
    }
    res
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArgs {
    path: String,
    #[serde(default)]
    old_string: Option<String>,
    #[serde(default)]
    new_string: Option<String>,
    #[serde(default)]
    replace_all: Option<bool>,
    #[serde(default)]
    edits: Option<Vec<crate::fileops::EditItem>>,
    #[serde(default)]
    expected_sha256: Option<String>,
}

fn edit_request(arguments: serde_json::Value) -> Result<EditRequest, Box<ToolResult>> {
    let args: EditArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => return Err(Box::new(ToolResult::invalid_args("edit_file", e))),
    };
    let req = match args.edits {
        Some(edits) => {
            if args.old_string.is_some() || args.new_string.is_some() || args.replace_all.is_some()
            {
                return Err(Box::new(ToolResult::invalid_args(
                        "edit_file",
                        "`edits` is mutually exclusive with top-level `old_string`, `new_string`, and `replace_all`",
                    )));
            }
            if edits.is_empty() {
                return Err(Box::new(ToolResult::invalid_args(
                    "edit_file",
                    "`edits` must contain at least one edit",
                )));
            }
            EditRequest {
                path: args.path,
                old_string: String::new(),
                new_string: String::new(),
                replace_all: false,
                edits: Some(edits),
                expected_sha256: args.expected_sha256,
                structured_output: true,
            }
        }
        None => {
            let (Some(old_string), Some(new_string)) = (args.old_string, args.new_string) else {
                return Err(Box::new(ToolResult::invalid_args(
                    "edit_file",
                    "provide either (`old_string` and `new_string`) or `edits`",
                )));
            };
            EditRequest {
                path: args.path,
                old_string,
                new_string,
                replace_all: args.replace_all.unwrap_or(false),
                edits: None,
                expected_sha256: args.expected_sha256,
                structured_output: true,
            }
        }
    };
    Ok(req)
}

/// `{ path, old_string, new_string, replace_all? }` or `{ path, edits: [...] }` → `bee file-worker`
/// with an edit request on stdin.
pub struct EditFile;

#[async_trait::async_trait]
impl Tool for EditFile {
    fn name(&self) -> &'static str {
        "edit_file"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "edit_file".to_string(),
            description:
                "Replace one or more exact strings in an existing file. Pass either top-level \
                 `old_string`/`new_string` (with optional `replace_all`) OR an ordered `edits` \
                 array of `{ old_string, new_string, replace_all? }` applied atomically \
                 all-or-nothing in memory before writing once. `old_string` must match the file \
                 exactly (including whitespace and indentation) and, unless `replace_all` is set, \
                 exactly once — include enough surrounding lines to make it unique. Idempotent: \
                 repeating an edit that already landed changes nothing and reports `unchanged`. \
                 Prefer this to write_file for changing part of a file."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File to edit." },
                    "old_string": { "type": "string", "description": "Exact text to replace (mutually exclusive with `edits`)." },
                    "new_string": { "type": "string", "description": "Replacement text (mutually exclusive with `edits`)." },
                    "replace_all": {
                        "type": "boolean",
                        "description": "Replace every occurrence instead of requiring exactly one (mutually exclusive with `edits`)."
                    },
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "description": "Ordered list of edits applied atomically in memory (mutually exclusive with top-level `old_string`/`new_string`).",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old_string": { "type": "string", "description": "Exact text to replace." },
                                "new_string": { "type": "string", "description": "Replacement text." },
                                "replace_all": {
                                    "type": "boolean",
                                    "description": "Replace every occurrence instead of requiring exactly one."
                                }
                            },
                            "required": ["old_string", "new_string"],
                            "additionalProperties": false
                        }
                    },
                    "expected_sha256": {
                        "type": "string",
                        "description": "Optional lowercase SHA-256 hex digest guard; refuses the edit if the file on disk changed."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        }
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_edit_file(arguments, sandbox, None).await
    }
}

/// Session-aware [`EditFile`] that automatically guards edits against the last observed SHA-256
/// digest for `path` (when present in [`FileObservationCache`]) and refreshes it on success.
pub struct EditFileObserved(pub FileObservationCache);

#[async_trait::async_trait]
impl Tool for EditFileObserved {
    fn name(&self) -> &'static str {
        EditFile.name()
    }
    fn effect_class(&self) -> EffectClass {
        EditFile.effect_class()
    }
    fn schema(&self) -> ToolSchema {
        EditFile.schema()
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_edit_file(arguments, sandbox, Some(&self.0)).await
    }
}

async fn call_edit_file(
    arguments: serde_json::Value,
    sandbox: &Sandbox,
    cache: Option<&FileObservationCache>,
) -> ToolResult {
    let mut req = match edit_request(arguments) {
        Ok(r) => r,
        Err(e) => return *e,
    };
    if req.expected_sha256.is_none() {
        if let Some(c) = cache {
            req.expected_sha256 = c.get(&req.path);
        }
    }
    let path = req.path.clone();
    let (mut res, meta) =
        run_structured_file_worker("edit_file", &FileRequest::Edit(req), sandbox).await;
    if !res.is_error {
        if let (Some(c), Some(sha)) = (cache, meta.sha256.as_ref()) {
            c.record(&path, sha.clone());
        }
        let changed = res.changed.unwrap_or(true);
        res.data = Some(json!({
            "path": path,
            "changed": changed,
            "sha256": meta.sha256,
        }));
    }
    res
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditBatchArgs {
    edits: Vec<serde_json::Value>,
}

/// Staged multi-file atomic edit tool (`edit_batch`): validates and stages every file edit inside
/// one `bee file-worker` child before committing, and compensates in reverse order if a mid-batch
/// write fails.
pub struct EditBatch {
    cache: FileObservationCache,
}

impl EditBatch {
    pub fn new(cache: FileObservationCache) -> Self {
        Self { cache }
    }
}

#[async_trait::async_trait]
impl Tool for EditBatch {
    fn name(&self) -> &'static str {
        "edit_batch"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "edit_batch".to_string(),
            description: format!(
                "Apply coordinated string edits across 1..={MAX_BATCH_FILES} distinct files \
                 atomically in one staged pass: every file is read, revision-checked against its \
                 last observed SHA-256 (or explicit `expected_sha256`), and validated in memory \
                 before any file is written. If a mid-batch write fails, previously committed \
                 files are rolled back in reverse order. Each entry has the same fields as \
                 `edit_file` (`path`, plus either `old_string`/`new_string`/`replace_all?` or \
                 `edits`, and optional `expected_sha256`)."
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_BATCH_FILES,
                        "description": "Distinct per-file edit entries to stage and commit together.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "old_string": { "type": "string" },
                                "new_string": { "type": "string" },
                                "replace_all": { "type": "boolean" },
                                "edits": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "old_string": { "type": "string" },
                                            "new_string": { "type": "string" },
                                            "replace_all": { "type": "boolean" }
                                        },
                                        "required": ["old_string", "new_string"],
                                        "additionalProperties": false
                                    }
                                },
                                "expected_sha256": { "type": "string" }
                            },
                            "required": ["path"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["edits"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: EditBatchArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("edit_batch", e),
        };
        if args.edits.is_empty() || args.edits.len() > MAX_BATCH_FILES {
            return ToolResult::invalid_args(
                "edit_batch",
                format!("`edits` must contain 1..={MAX_BATCH_FILES} file entries"),
            );
        }
        let mut parsed = Vec::with_capacity(args.edits.len());
        for raw in args.edits {
            let mut req = match edit_request(raw) {
                Ok(r) => r,
                Err(e) => return *e,
            };
            if req.expected_sha256.is_none() {
                req.expected_sha256 = self.cache.get(&req.path);
            }
            parsed.push(req);
        }
        let batch_req = FileRequest::EditBatch(EditBatchRequest {
            edits: parsed,
            structured_output: true,
        });
        let (mut res, meta) = run_structured_file_worker("edit_batch", &batch_req, sandbox).await;
        if !res.is_error {
            let mut files_json = Vec::new();
            if let Some(digests) = meta.batch_sha256 {
                for (path, sha) in digests {
                    self.cache.record(&path, sha.clone());
                    files_json.push(json!({ "path": path, "sha256": sha }));
                }
            }
            res.data = Some(json!({
                "changed": res.changed.unwrap_or(true),
                "files": files_json,
            }));
        }
        res
    }
}

/// `{ path, line?, regexp?, search_string?, state?, insert_after?, insert_before?, create? }` →
/// `bee file-worker` with an ensure-line request on stdin.
pub struct EnsureLine;

#[async_trait::async_trait]
impl Tool for EnsureLine {
    fn name(&self) -> &'static str {
        "ensure_line"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "ensure_line".to_string(),
            description: "Make sure one line is present in, or absent from, a file. Idempotent \
                          (like Ansible's lineinfile): running it again reports `unchanged`. \
                          state=present: with `regexp` or `search_string`, the last matching line \
                          becomes `line`; otherwise, unless an identical line exists, `line` is \
                          inserted after the last `insert_after` match, before the last \
                          `insert_before` match, or at the end. state=absent: removes every \
                          matching line (or every line equal to `line`). Use edit_file for \
                          multi-line changes."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File to change." },
                    "line": {
                        "type": "string",
                        "description": "The line (no line breaks). Required for state=present."
                    },
                    "regexp": {
                        "type": "string",
                        "description": "Regex selecting the line(s) to replace or remove."
                    },
                    "search_string": {
                        "type": "string",
                        "description": "Substring selecting the line(s) to replace or remove. \
                                        Use instead of regexp for literal text."
                    },
                    "state": {
                        "type": "string",
                        "enum": ["present", "absent"],
                        "description": "Defaults to present."
                    },
                    "insert_after": {
                        "type": "string",
                        "description": "Regex, or EOF (default): insert after the last matching line."
                    },
                    "insert_before": {
                        "type": "string",
                        "description": "Regex, or BOF: insert before the last matching line."
                    },
                    "create": {
                        "type": "boolean",
                        "description": "Create the file if it is missing (state=present)."
                    },
                    "expected_sha256": {
                        "type": "string",
                        "description": "Optional lowercase SHA-256 hex digest guard."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        }
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_ensure_line(arguments, sandbox, None).await
    }
}

/// Session-aware [`EnsureLine`] refreshing [`FileObservationCache`] after edits.
pub struct EnsureLineObserved(pub FileObservationCache);

#[async_trait::async_trait]
impl Tool for EnsureLineObserved {
    fn name(&self) -> &'static str {
        EnsureLine.name()
    }
    fn effect_class(&self) -> EffectClass {
        EnsureLine.effect_class()
    }
    fn schema(&self) -> ToolSchema {
        EnsureLine.schema()
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_ensure_line(arguments, sandbox, Some(&self.0)).await
    }
}

async fn call_ensure_line(
    arguments: serde_json::Value,
    sandbox: &Sandbox,
    cache: Option<&FileObservationCache>,
) -> ToolResult {
    let mut req: EnsureLineRequest = match serde_json::from_value(arguments) {
        Ok(r) => r,
        Err(e) => return ToolResult::invalid_args("ensure_line", e),
    };
    req.structured_output = true;
    let path = req.path.clone();
    let (mut res, meta) =
        run_structured_file_worker("ensure_line", &FileRequest::EnsureLine(req), sandbox).await;
    if !res.is_error {
        if let (Some(c), Some(sha)) = (cache, meta.sha256.as_ref()) {
            c.record(&path, sha.clone());
        }
        let changed = res.changed.unwrap_or(true);
        res.data = Some(json!({
            "path": path,
            "changed": changed,
            "sha256": meta.sha256,
        }));
    }
    res
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteArgs {
    path: String,
    content: String,
    #[serde(default)]
    expected_sha256: Option<String>,
}

/// `{ "path": string, "content": string }` → `bee file-worker` with a write request on stdin.
pub struct WriteFile;

#[async_trait::async_trait]
impl Tool for WriteFile {
    fn name(&self) -> &'static str {
        "write_file"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "write_file".to_string(),
            description: "Write text to a file (truncating it), creating any missing parent \
                          directories. Errors if the write is denied by policy or fails."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Destination file path." },
                    "content": { "type": "string", "description": "Text to write." },
                    "expected_sha256": {
                        "type": "string",
                        "description": "Optional lowercase SHA-256 hex digest guard for overwriting an existing file."
                    }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
        }
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_write_file(arguments, sandbox, None).await
    }
}

/// Session-aware [`WriteFile`] refreshing [`FileObservationCache`] after writes.
pub struct WriteFileObserved(pub FileObservationCache);

#[async_trait::async_trait]
impl Tool for WriteFileObserved {
    fn name(&self) -> &'static str {
        WriteFile.name()
    }
    fn effect_class(&self) -> EffectClass {
        WriteFile.effect_class()
    }
    fn schema(&self) -> ToolSchema {
        WriteFile.schema()
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        call_write_file(arguments, sandbox, Some(&self.0)).await
    }
}

async fn call_write_file(
    arguments: serde_json::Value,
    sandbox: &Sandbox,
    cache: Option<&FileObservationCache>,
) -> ToolResult {
    let args: WriteArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => return ToolResult::invalid_args("write_file", e),
    };
    let path = args.path.clone();
    let req = WriteRequest {
        path: args.path,
        content: args.content,
        expected_sha256: args.expected_sha256,
        structured_output: true,
    };
    let (mut res, meta) =
        run_structured_file_worker("write_file", &FileRequest::Write(req), sandbox).await;
    if !res.is_error {
        if let (Some(c), Some(sha)) = (cache, meta.sha256.as_ref()) {
            c.record(&path, sha.clone());
        }
        let changed = res.changed.unwrap_or(true);
        res.data = Some(json!({
            "path": path,
            "changed": changed,
            "sha256": meta.sha256,
        }));
    }
    res
}

/// `{ "path": string }` → `bee file-worker` with a list request on stdin.
pub struct ListDirectory;

#[async_trait::async_trait]
impl Tool for ListDirectory {
    fn name(&self) -> &'static str {
        "list_directory"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }
    fn durable_contract(&self) -> crate::tools::ToolContract {
        read_only_contract()
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "list_directory".to_string(),
            description: "List a directory's entries (one per line; trailing '/' marks subdirs). \
                          Errors if the directory is missing or access is denied."
                .to_string(),
            parameters: string_prop("path", "Directory path to list.", &["path"]),
        }
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: PathArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("list_directory", e),
        };
        let path = args.path.clone();
        let req = FileRequest::List(ListRequest {
            path: args.path,
            structured_output: true,
        });
        let (mut res, meta) = run_structured_file_worker("list_directory", &req, sandbox).await;
        if !res.is_error {
            let entries = meta.entries.unwrap_or_default();
            res.data = Some(json!({
                "path": path,
                "entries": entries,
            }));
        }
        res
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobArgs {
    pattern: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    include_hidden: Option<bool>,
}

/// `{ pattern, path?, limit?, include_hidden? }` → `bee file-worker` with a glob request on stdin.
pub struct Glob;

#[async_trait::async_trait]
impl Tool for Glob {
    fn name(&self) -> &'static str {
        "glob"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }
    fn durable_contract(&self) -> crate::tools::ToolContract {
        read_only_contract()
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "glob".to_string(),
            description: "Find files and directories by glob pattern inside the scope, honoring \
                          .gitignore and skipping .git/. Patterns without `/` (e.g. `*.rs` or \
                          `Cargo.toml`) match file names at any depth; patterns containing `/` \
                          match paths relative to `path`. Matched directories end with `/`. \
                          Results are sorted and capped (default 500, max 2000)."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Glob pattern to match, e.g. \"*.rs\" or \"src/**/*.toml\"."
                    },
                    "path": {
                        "type": "string",
                        "description": "Directory to search under. Defaults to \".\"."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 2000,
                        "description": "Maximum matches to return (default 500, max 2000)."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Include dotfiles and hidden directories (.git/ is always skipped)."
                    }
                },
                "required": ["pattern"],
                "additionalProperties": false
            }),
        }
    }
    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: GlobArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("glob", e),
        };
        let pattern = args.pattern.clone();
        let path = args.path.clone().unwrap_or_else(|| ".".into());
        let req = FileRequest::Glob(GlobRequest {
            pattern: args.pattern,
            path: args.path,
            limit: args.limit,
            include_hidden: args.include_hidden.unwrap_or(false),
            structured_output: true,
        });
        let (mut res, meta) = run_structured_file_worker("glob", &req, sandbox).await;
        if !res.is_error {
            let paths = meta.entries.unwrap_or_default();
            let count = paths.len();
            res.data = Some(json!({
                "pattern": pattern,
                "path": path,
                "paths": paths,
                "count": count,
            }));
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_fits_the_published_context_cap_with_room_for_its_note() {
        // Nothing published (headless, tests): the harness cap, as before.
        assert_eq!(read_max_bytes_for(0), DEFAULT_OUTPUT_CAP - READ_HEADROOM);
        // A 200k-token budget publishes 24 000 bytes: the read stops on a line under it, so the
        // context never elides the middle of a file (harness-review 05).
        assert_eq!(read_max_bytes_for(24_000), 24_000 - READ_HEADROOM);
        // Never more than the harness cap, never so little that a read is useless.
        assert_eq!(
            read_max_bytes_for(10 * DEFAULT_OUTPUT_CAP),
            DEFAULT_OUTPUT_CAP - READ_HEADROOM
        );
        assert_eq!(read_max_bytes_for(1_500), MIN_READ_BYTES);
    }

    #[test]
    fn read_budget_is_isolated_per_sandbox_and_propagates_to_parallel_slots() {
        let mut sb_a = Sandbox::host(vec![]);
        let mut sb_b = Sandbox::host(vec![]);
        sb_a.set_read_budget(16_000);
        sb_b.set_read_budget(48_000);

        assert_eq!(read_budget_for(&sb_a), 16_000);
        assert_eq!(read_budget_for(&sb_b), 48_000);
        assert_eq!(read_max_bytes(&sb_a), 16_000 - READ_HEADROOM);
        assert_eq!(read_max_bytes(&sb_b), 48_000 - READ_HEADROOM);

        let slot = sb_a
            .parallel_slot(crate::sandbox::CallContext {
                call_id: "c1".into(),
                turn: 0,
                origin: crate::sandbox::CallOrigin::Tool,
            })
            .unwrap();
        assert_eq!(read_budget_for(&slot.sandbox), 16_000);
    }

    #[tokio::test]
    async fn write_file_rejects_missing_content_and_unknown_fields_without_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("important.txt");
        std::fs::write(&target, "do not lose me").unwrap();
        let mut sb = Sandbox::host(vec![]);
        sb.set_cwd(Some(dir.path().to_path_buf()));

        let missing = WriteFile
            .call(json!({"path": target.to_string_lossy()}), &sb)
            .await;
        assert!(missing.is_error, "missing `content` must fail");
        assert!(
            missing.content.contains("invalid arguments"),
            "expected invalid arguments error, got: {}",
            missing.content
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "do not lose me",
            "missing `content` must never truncate an existing file"
        );

        let typo = WriteFile
            .call(
                json!({"path": target.to_string_lossy(), "contents": "new text"}),
                &sb,
            )
            .await;
        assert!(typo.is_error, "typo key `contents` must fail");
        assert!(
            typo.content.contains("invalid arguments"),
            "expected invalid arguments error, got: {}",
            typo.content
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "do not lose me",
            "mistyped `contents` key must never truncate an existing file"
        );
    }

    #[tokio::test]
    async fn core_file_tools_reject_unknown_fields_and_publish_strict_schemas() {
        let sb = Sandbox::host(vec![]);
        let cases: Vec<(&dyn Tool, serde_json::Value)> = vec![
            (
                &ReadFile,
                json!({"path": "a.txt", "start_line": 1, "end_line": 10}),
            ),
            (
                &EditFile,
                json!({"path": "a.txt", "old_text": "a", "new_text": "b"}),
            ),
            (
                &EditFile,
                json!({"path": "a.txt", "edits": [{"old_string": "a", "new_string": "b", "extra": true}]}),
            ),
            (&EnsureLine, json!({"path": "a.txt", "lines": "x"})),
            (
                &WriteFile,
                json!({"path": "a.txt", "content": "x", "append": true}),
            ),
            (&ListDirectory, json!({"path": ".", "recursive": true})),
            (&Glob, json!({"pattern": "*.rs", "file_glob": "*.rs"})),
        ];

        for (tool, args) in cases {
            let schema = tool.schema();
            assert_eq!(
                schema.parameters["additionalProperties"],
                json!(false),
                "{} schema must forbid additionalProperties",
                tool.name()
            );
            let res = tool.call(args, &sb).await;
            assert!(res.is_error, "{} must reject unknown field", tool.name());
            assert!(
                res.content.contains("invalid arguments"),
                "{} must report invalid arguments, got: {}",
                tool.name(),
                res.content
            );
        }

        // Also check nested `edits.items` schema for `edit_file`.
        assert_eq!(
            EditFile.schema().parameters["properties"]["edits"]["items"]["additionalProperties"],
            json!(false)
        );
    }
}
