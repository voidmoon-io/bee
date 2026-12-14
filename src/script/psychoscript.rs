//! Bounded TypeScript / JavaScript execution via PsychoScript in a disposable
//! `bee psychoscript-worker` subprocess.
//!
//! Runs with zero ambient host access (`DisabledClock`, `DisabledRandom`, no filesystem/network/env)
//! and enforces CPU-time, heap-byte, value-depth, and output-byte limits. Tool calls cross the
//! boundary as [`psychoscript::DurableFunction`] suspensions whose serialized snapshot bytes plug
//! directly into Bee's codemode resume loop (both in-memory REPL and SQLite durable sessions).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use psychoscript::{
    Clock, CompileOptions, Data, DisabledClock, DisabledRandom, DurableCall, DurableFunction,
    Failure, HostError, HostFunction, HostString, HostValue, Limits, Namespace, ProgramOptions,
    Resolved, RunOutcome, Runtime, Suspender,
};
use serde_json::{json, Value};

use super::{ProposedCall, Request, Response, MAX_BATCH_CALLS, MAX_CHECKPOINT, MAX_SOURCE};

pub const RUNTIME_ID: &str = "psychoscript-0.8.0/bee-ts-1/json-1";

const MAX_FRAME: usize = 24 * 1024 * 1024;
const MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_VALUE_DEPTH: usize = 64;
const WORKER_EXEC_TIMEOUT_MS: u64 = 1_000;
const MAX_DATA_OPS_PER_TURN: usize = 256;

/// Framed PsychoScript checkpoint prefix:
/// `[TS_CHECKPOINT_MAGIC (7B)][mode: u8][expected_count: u8][raw psychoscript bytes]`.
///
/// Unframed legacy checkpoints (without `TS_CHECKPOINT_MAGIC`) remain decodable for
/// backwards-compatible durable session recovery.
const TS_CHECKPOINT_MAGIC: &[u8; 7] = b"BEETS1\0";
const TS_MODE_SINGLE: u8 = 0;
const TS_MODE_IMPLICIT_BATCH: u8 = 1;
const TS_MODE_EXPLICIT_BATCH: u8 = 2;

fn runtime_limits() -> Limits {
    Limits {
        timeout_ms: Some(WORKER_EXEC_TIMEOUT_MS),
        max_heap_bytes: Some(MEMORY_BYTES),
        max_output_bytes: Some(MAX_OUTPUT_BYTES),
        max_value_depth: Some(MAX_VALUE_DEPTH),
        clock: Clock::ThreadCpu,
        ..Limits::default()
    }
}

fn format_diagnostic(diag: &psychoscript::Diagnostic) -> String {
    let mut out = match diag.location {
        Some((line, col)) => format!("line {line}:{col}: {}", diag.message_lossy()),
        None => diag.message_lossy(),
    };
    let suggestions = diag.suggestions_lossy();
    if !suggestions.is_empty() {
        out.push_str(" (hint: ");
        out.push_str(&suggestions.join("; "));
        out.push(')');
    }
    out
}

/// Offline compile-check for a TypeScript / JavaScript codemode script.
/// Validates byte bounds and PsychoScript erasable-TypeScript compilation with zero execution.
pub fn compile_check(source: &str) -> Result<(), String> {
    if source.trim().is_empty() {
        return Err("TypeScript script is empty".into());
    }
    if source.len() > MAX_SOURCE {
        return Err(format!(
            "TypeScript source exceeds {} KiB",
            MAX_SOURCE / 1024
        ));
    }
    let rt = Runtime::make().limits(runtime_limits());
    rt.compile_with(source, &CompileOptions::new().typescript(true))
        .map(|_| ())
        .map_err(|d| format_diagnostic(&d))
}

/// Execute one step (`Start` or `Resume`) inside a disposable sandboxed `bee psychoscript-worker`.
pub async fn execute(request: Request, sandbox: &crate::Sandbox) -> Result<Response, String> {
    let input = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    if input.len() > MAX_FRAME {
        return Err("TypeScript request exceeds byte limit".into());
    }
    let exe = crate::tools::exec::bee_executable()?;
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        crate::tools::exec::run_worker(
            sandbox,
            exe.to_str().ok_or("worker path is not UTF-8")?,
            &[
                "psychoscript-worker".into(),
                "--parent".into(),
                std::process::id().to_string(),
            ],
            input,
            MAX_FRAME,
        ),
    )
    .await
    .map_err(|_| "TypeScript worker deadline exceeded".to_string())?;
    if result.is_error || result.truncated {
        return Err(result.content);
    }
    serde_json::from_str(&result.content)
        .map_err(|e| format!("invalid TypeScript worker response: {e}"))
}

#[derive(Default)]
struct PendingCalls {
    /// Proposed tool calls queued during the current invocation, in order.
    calls: Vec<ProposedCall>,
    /// True when the batch came from an explicit `call_tools([...])` call (so the JS caller
    /// expects a single array result even when `calls.len() == 1`).
    explicit_batch: bool,
    /// Keys of durable calls whose `start()` ran in this process invocation (so `wait()` knows
    /// they must suspend rather than consume a resumed result).
    started_keys: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResumeMode {
    /// Single `Response::Call`: deliver the resumed JSON value verbatim, even if it is an array.
    Single,
    /// Implicit multi-call `Promise.all` (`Response::Batch`): require an array of exact length.
    ImplicitBatch(usize),
    /// Explicit `call_tools([...])` (`Response::Batch`): require an array of exact length.
    ExplicitBatch(usize),
    /// Pre-framing checkpoint without `TS_CHECKPOINT_MAGIC`.
    Legacy,
}

fn encode_ts_checkpoint(mode: ResumeMode, raw: &[u8]) -> Result<Vec<u8>, String> {
    let (tag, count) = match mode {
        ResumeMode::Single => (TS_MODE_SINGLE, 1u8),
        ResumeMode::ImplicitBatch(n) => (
            TS_MODE_IMPLICIT_BATCH,
            u8::try_from(n).map_err(|_| "batch size exceeds checkpoint limit".to_string())?,
        ),
        ResumeMode::ExplicitBatch(n) => (
            TS_MODE_EXPLICIT_BATCH,
            u8::try_from(n).map_err(|_| "batch size exceeds checkpoint limit".to_string())?,
        ),
        ResumeMode::Legacy => return Err("cannot encode legacy checkpoint mode".into()),
    };
    let header_len = TS_CHECKPOINT_MAGIC.len() + 2;
    let total = header_len.saturating_add(raw.len());
    if total > MAX_CHECKPOINT {
        return Err("TypeScript checkpoint exceeds byte limit".into());
    }
    let mut framed = Vec::with_capacity(total);
    framed.extend_from_slice(TS_CHECKPOINT_MAGIC);
    framed.push(tag);
    framed.push(count);
    framed.extend_from_slice(raw);
    Ok(framed)
}

fn decode_ts_checkpoint(snapshot: &[u8]) -> Result<(ResumeMode, &[u8]), String> {
    if snapshot.len() > MAX_CHECKPOINT {
        return Err("TypeScript checkpoint exceeds byte limit".into());
    }
    if !snapshot.starts_with(TS_CHECKPOINT_MAGIC) {
        return Ok((ResumeMode::Legacy, snapshot));
    }
    let header_len = TS_CHECKPOINT_MAGIC.len() + 2;
    if snapshot.len() < header_len {
        return Err("truncated TypeScript checkpoint header".into());
    }
    let tag = snapshot[TS_CHECKPOINT_MAGIC.len()];
    let count = usize::from(snapshot[TS_CHECKPOINT_MAGIC.len() + 1]);
    let mode = match tag {
        TS_MODE_SINGLE => {
            if count != 1 {
                return Err("invalid single-call TypeScript checkpoint count".into());
            }
            ResumeMode::Single
        }
        TS_MODE_IMPLICIT_BATCH => {
            if !(2..=MAX_BATCH_CALLS).contains(&count) {
                return Err("invalid batch TypeScript checkpoint count".into());
            }
            ResumeMode::ImplicitBatch(count)
        }
        TS_MODE_EXPLICIT_BATCH => {
            if !(1..=MAX_BATCH_CALLS).contains(&count) {
                return Err("invalid call_tools TypeScript checkpoint count".into());
            }
            ResumeMode::ExplicitBatch(count)
        }
        _ => return Err("unknown TypeScript checkpoint mode".into()),
    };
    Ok((mode, &snapshot[header_len..]))
}

struct ResumeState {
    mode: ResumeMode,
    /// Result payload delivered by `Request::Resume`.
    raw: Value,
    /// Whether the payload has been consumed by a single-call or explicit-batch waiter.
    consumed: bool,
    /// Indexed results for `Promise.all` / multi-call batches.
    slots: HashMap<usize, Value>,
}

impl ResumeState {
    fn new(result: Value, mode: ResumeMode) -> Result<Self, String> {
        let mut slots = HashMap::new();
        match mode {
            ResumeMode::Single => {}
            ResumeMode::ImplicitBatch(expected) | ResumeMode::ExplicitBatch(expected) => {
                let Value::Array(items) = &result else {
                    return Err("batch resume requires a JSON array of results".into());
                };
                if items.len() != expected {
                    return Err(format!(
                        "batch resume expected {expected} results, got {}",
                        items.len()
                    ));
                }
                if matches!(mode, ResumeMode::ImplicitBatch(_)) {
                    for (idx, item) in items.iter().enumerate() {
                        slots.insert(idx, item.clone());
                    }
                }
            }
            ResumeMode::Legacy => {
                if let Value::Array(items) = &result {
                    for (idx, item) in items.iter().enumerate() {
                        slots.insert(idx, item.clone());
                    }
                }
            }
        }
        Ok(Self {
            mode,
            raw: result,
            consumed: false,
            slots,
        })
    }

    fn take(&mut self, slot: usize, explicit_batch: bool) -> Result<Value, String> {
        match self.mode {
            ResumeMode::Single => {
                if explicit_batch || slot != 0 {
                    return Err(format!(
                        "single-call resume mismatch (slot={slot}, explicit_batch={explicit_batch})"
                    ));
                }
                if self.consumed {
                    return Err("duplicate resume delivery for single tool call".into());
                }
                self.consumed = true;
                Ok(self.raw.clone())
            }
            ResumeMode::ImplicitBatch(_) => {
                if explicit_batch {
                    return Err("batch resume mismatch for call_tools".into());
                }
                self.slots
                    .remove(&slot)
                    .ok_or_else(|| format!("missing resumed tool result for slot {slot}"))
            }
            ResumeMode::ExplicitBatch(_) => {
                if !explicit_batch {
                    return Err(format!(
                        "explicit call_tools resume mismatch for slot {slot}"
                    ));
                }
                if self.consumed {
                    return Err("duplicate resume delivery for call_tools".into());
                }
                self.consumed = true;
                Ok(self.raw.clone())
            }
            ResumeMode::Legacy => {
                if explicit_batch {
                    if self.consumed {
                        return Err("duplicate resume delivery for call_tools".into());
                    }
                    self.consumed = true;
                    return Ok(self.raw.clone());
                }
                if let Some(item) = self.slots.remove(&slot) {
                    return Ok(item);
                }
                if slot == 0 && !self.consumed {
                    self.consumed = true;
                    return Ok(self.raw.clone());
                }
                Err(format!("missing resumed tool result for slot {slot}"))
            }
        }
    }
}

struct WorkerBridge {
    pending: Mutex<PendingCalls>,
    resume: Mutex<Option<ResumeState>>,
    suspender: Mutex<Option<Suspender>>,
    suspend_armed: AtomicBool,
    suspend_error: Mutex<Option<String>>,
    suspend_err_tx: tokio::sync::watch::Sender<Option<String>>,
}

impl WorkerBridge {
    fn new(resume_state: Option<ResumeState>) -> Arc<Self> {
        let (suspend_err_tx, _) = tokio::sync::watch::channel(None);
        Arc::new(Self {
            pending: Mutex::new(PendingCalls::default()),
            resume: Mutex::new(resume_state),
            suspender: Mutex::new(None),
            suspend_armed: AtomicBool::new(false),
            suspend_error: Mutex::new(None),
            suspend_err_tx,
        })
    }

    fn subscribe_suspend_error(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.suspend_err_tx.subscribe()
    }

    fn set_suspender(&self, suspender: Suspender) {
        let mut guard = self.suspender.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(suspender);
    }

    fn arm_suspend(self: &Arc<Self>) {
        if self.suspend_armed.swap(true, Ordering::SeqCst) {
            return;
        }
        let bridge = Arc::clone(self);
        std::thread::spawn(move || {
            let suspender = {
                let guard = bridge.suspender.lock().unwrap_or_else(|e| e.into_inner());
                guard.clone()
            };
            if let Some(s) = suspender {
                if let Err(err) = s.suspend(Some(MAX_CHECKPOINT)) {
                    let msg = err.to_string();
                    {
                        let mut guard = bridge
                            .suspend_error
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        *guard = Some(msg.clone());
                    }
                    // Wake all pending `wait()` futures immediately so the worker fails fast
                    // with the real SuspendError instead of hanging until the 3s timeout.
                    let _ = bridge.suspend_err_tx.send(Some(msg));
                }
            }
        });
    }

    fn queue_single(&self, key: String, name: String, arguments: Value) -> Result<Data, HostValue> {
        if name.is_empty() || name.len() > 256 {
            return Err(HostValue::from(HostError::new(
                "tool name must be a non-empty string (at most 256 bytes)",
            )));
        }
        if !arguments.is_object() {
            return Err(HostValue::from(HostError::new(
                "tool arguments must be a JSON object",
            )));
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.explicit_batch {
            return Err(HostValue::from(HostError::new(
                "cannot mix call_tools([...]) with additional concurrent tool calls in one step",
            )));
        }
        if pending.calls.len() >= MAX_BATCH_CALLS {
            return Err(HostValue::from(HostError::new(format!(
                "at most {MAX_BATCH_CALLS} concurrent tool calls may be queued per step; await \
                 more in chunks of {MAX_BATCH_CALLS}, e.g. `for (let i = 0; i < xs.length; i += \
                 {MAX_BATCH_CALLS}) out.push(...await Promise.all(xs.slice(i, i + \
                 {MAX_BATCH_CALLS}).map(f)))`"
            ))));
        }
        let slot = pending.calls.len();
        pending.calls.push(ProposedCall { name, arguments });
        pending.started_keys.insert(key);
        Ok(Data::from(json!({ "slot": slot, "explicit_batch": false })))
    }

    fn queue_batch(&self, key: String, calls: Vec<ProposedCall>) -> Result<Data, HostValue> {
        if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
            return Err(HostValue::from(HostError::new(format!(
                "call_tools requires between 1 and {MAX_BATCH_CALLS} calls; split a longer list \
                 into chunks of {MAX_BATCH_CALLS} and await each"
            ))));
        }
        if calls
            .iter()
            .any(|c| c.name.is_empty() || c.name.len() > 256 || !c.arguments.is_object())
        {
            return Err(HostValue::from(HostError::new(
                "each call requires a bounded string name and object arguments",
            )));
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.calls.is_empty() {
            return Err(HostValue::from(HostError::new(
                "call_tools cannot be combined with other concurrent tool calls in one step",
            )));
        }
        pending.calls = calls;
        pending.explicit_batch = true;
        pending.started_keys.insert(key);
        Ok(Data::from(json!({ "slot": 0, "explicit_batch": true })))
    }

    fn is_started_this_turn(&self, key: &str) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .started_keys
            .contains(key)
    }

    fn take_resumed(&self, data: &Data) -> Result<HostValue, HostValue> {
        let json = data.to_json();
        let slot = json
            .get("slot")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        let explicit_batch = json
            .get("explicit_batch")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut guard = self.resume.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = guard.as_mut() else {
            return Err(HostValue::from(HostError::new(
                "no resumed tool result available",
            )));
        };
        match state.take(slot, explicit_batch) {
            Ok(val) => Ok(HostValue::from_json(&val)),
            Err(msg) => Err(HostValue::from(HostError::new(msg))),
        }
    }
}

fn make_wait_fn(
    bridge: Arc<WorkerBridge>,
) -> impl Fn(
    Data,
    DurableCall,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = psychoscript::HostResult> + Send>>
       + Send
       + Sync
       + 'static {
    move |data: Data, call: DurableCall| {
        let bridge = Arc::clone(&bridge);
        Box::pin(async move {
            if bridge.is_started_this_turn(&call.key()) {
                // Yield one executor tick so sibling calls inside `Promise.all([...])` finish
                // their synchronous `start()` phase before we suspend the VM.
                let mut err_rx = bridge.subscribe_suspend_error();
                tokio::task::yield_now().await;
                bridge.arm_suspend();
                if err_rx.wait_for(|e| e.is_some()).await.is_ok() {
                    if let Some(msg) = err_rx.borrow().clone() {
                        return Err(HostValue::from(HostError::new(format!(
                            "TypeScript script could not suspend: {msg}"
                        ))));
                    }
                }
                std::future::pending::<psychoscript::HostResult>().await
            } else {
                bridge.take_resumed(&data)
            }
        })
    }
}

fn make_durable_tool_fn(bridge: Arc<WorkerBridge>, fixed_name: Option<String>) -> DurableFunction {
    let start_bridge = Arc::clone(&bridge);
    let wait_fn = make_wait_fn(bridge);
    DurableFunction::new(
        move |args: Vec<HostValue>, call| {
            let bridge = Arc::clone(&start_bridge);
            let fixed_name = fixed_name.clone();
            async move {
                let (name, raw_args) = match fixed_name {
                    Some(name) => {
                        let arg_val = args
                            .first()
                            .map(|v| {
                                v.to_json().ok_or_else(|| {
                                    HostValue::from(HostError::new(
                                        "tool arguments must be JSON-compatible",
                                    ))
                                })
                            })
                            .transpose()?
                            .unwrap_or_else(|| json!({}));
                        (name, arg_val)
                    }
                    None => {
                        if args.is_empty() || args.len() > 2 {
                            return Err(HostValue::from(HostError::new(
                                "call_tool(name, arguments) requires name and optional object arguments",
                            )));
                        }
                        let Some(name) = args.first().and_then(HostValue::as_str) else {
                            return Err(HostValue::from(HostError::new(
                                "call_tool name must be a string",
                            )));
                        };
                        let arg_val = match args.get(1) {
                            Some(v) => v.to_json().ok_or_else(|| {
                                HostValue::from(HostError::new(
                                    "call_tool arguments must be JSON-compatible",
                                ))
                            })?,
                            None => json!({}),
                        };
                        (name.to_string(), arg_val)
                    }
                };
                bridge.queue_single(call.key(), name, raw_args)
            }
        },
        wait_fn,
        |_data, _call| async {},
    )
}

fn make_durable_batch_fn(bridge: Arc<WorkerBridge>) -> DurableFunction {
    let start_bridge = Arc::clone(&bridge);
    let wait_fn = make_wait_fn(bridge);
    DurableFunction::new(
        move |args: Vec<HostValue>, call| {
            let bridge = Arc::clone(&start_bridge);
            async move {
                if args.len() != 1 {
                    return Err(HostValue::from(HostError::new(
                        "call_tools requires one array of { name, arguments } calls",
                    )));
                }
                let raw = args[0].to_json().ok_or_else(|| {
                    HostValue::from(HostError::new(
                        "call_tools argument must be a JSON-compatible array",
                    ))
                })?;
                let calls: Vec<ProposedCall> = serde_json::from_value(raw).map_err(|_| {
                    HostValue::from(HostError::new(
                        "each call_tools entry must have { name: string, arguments: object }",
                    ))
                })?;
                bridge.queue_batch(call.key(), calls)
            }
        },
        wait_fn,
        |_data, _call| async {},
    )
}

fn script_data_limits() -> bee_data::DataLimits {
    bee_data::DataLimits {
        max_input_bytes: MAX_OUTPUT_BYTES,
        max_rows: 10_000,
        max_depth: MAX_VALUE_DEPTH,
        max_nodes: 100_000,
        max_query_bytes: 16 * 1024,
        max_jq_steps: 150_000,
        max_jq_live_contexts: 64,
        max_output_items: 10_000,
        max_output_bytes: MAX_OUTPUT_BYTES,
    }
}

fn host_data_err(prefix: &str, err: bee_data::DataError) -> HostValue {
    let hint = err.hint();
    HostValue::from(HostError::new(format!("{prefix}: {err} (hint: {hint})")))
}

fn parse_lift_options(val: Option<&HostValue>) -> Result<bee_data::LiftOptions, HostValue> {
    let Some(v) = val else {
        return Ok(bee_data::LiftOptions::default());
    };
    let raw = v.to_json().ok_or_else(|| {
        HostValue::from(HostError::new(
            "data.from options must be a JSON-compatible object",
        ))
    })?;
    if raw.is_null() {
        return Ok(bee_data::LiftOptions::default());
    }
    serde_json::from_value(raw)
        .map_err(|e| HostValue::from(HostError::new(format!("data.from invalid options: {e}"))))
}

fn parse_extract_options(val: Option<&HostValue>) -> Result<bee_data::ExtractOptions, HostValue> {
    let Some(v) = val else {
        return Ok(bee_data::ExtractOptions::default());
    };
    let raw = v.to_json().ok_or_else(|| {
        HostValue::from(HostError::new(
            "data.extract options must be a JSON-compatible object",
        ))
    })?;
    if raw.is_null() {
        return Ok(bee_data::ExtractOptions::default());
    }
    serde_json::from_value(raw)
        .map_err(|e| HostValue::from(HostError::new(format!("data.extract invalid options: {e}"))))
}

fn charge_data_op(counter: &AtomicUsize) -> Result<(), HostValue> {
    let used = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if used > MAX_DATA_OPS_PER_TURN {
        return Err(HostValue::from(HostError::new(format!(
            "TypeScript script exceeded {MAX_DATA_OPS_PER_TURN} synchronous data.* calls in one turn"
        ))));
    }
    Ok(())
}

fn parse_query_options(val: Option<&HostValue>) -> Result<bool, HostValue> {
    let Some(v) = val else {
        return Ok(false);
    };
    let raw = v.to_json().ok_or_else(|| {
        HostValue::from(HostError::new(
            "data.query options must be a JSON-compatible object",
        ))
    })?;
    if raw.is_null() {
        return Ok(false);
    }
    let Some(obj) = raw.as_object() else {
        return Err(HostValue::from(HostError::new(
            "data.query options must be an object",
        )));
    };
    super::parse_query_all_option(obj).map_err(|msg| HostValue::from(HostError::new(msg)))
}

fn build_data_namespace() -> Namespace {
    const METHODS: &[&str] = &["describe", "extract", "from", "pipeline", "query", "to"];
    let data_ops = Arc::new(AtomicUsize::new(0));
    Namespace::new(
        |path: &[HostString]| {
            if path.is_empty() {
                Ok(METHODS.iter().copied().map(HostString::from).collect())
            } else {
                Ok(Vec::new())
            }
        },
        move |path: &[HostString]| {
            if path.len() != 1 {
                return Resolved::Missing(Failure::missing(
                    "data.<method>(...) expects a single method name",
                ));
            }
            let method = path[0].to_string_lossy();
            let ops = Arc::clone(&data_ops);
            match method.as_ref() {
                "from" | "parse" | "lift" => {
                    Resolved::Function(HostFunction::new(move |args: Vec<HostValue>, _call| {
                        charge_data_op(&ops)?;
                        if args.len() < 2 || args.len() > 3 {
                            return Err(HostValue::from(HostError::new(
                                "data.from(format, input, options?) requires format and input strings",
                            )));
                        }
                        let Some(fmt_raw) = args[0].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.from format must be a string",
                            )));
                        };
                        let Some(input) = args[1].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.from input must be a string",
                            )));
                        };
                        let fmt = bee_data::LiftFormat::parse(fmt_raw)
                            .map_err(|e| host_data_err("data.from", e))?;
                        let opts = parse_lift_options(args.get(2))?;
                        let val = bee_data::lift(fmt, input, &opts, &script_data_limits())
                            .map_err(|e| host_data_err("data.from", e))?;
                        Ok(HostValue::from_json(&val))
                    }))
                }
                "extract" => {
                    Resolved::Function(HostFunction::new(move |args: Vec<HostValue>, _call| {
                        charge_data_op(&ops)?;
                        if args.len() < 2 || args.len() > 3 {
                            return Err(HostValue::from(HostError::new(
                                "data.extract(pattern, input, options?) requires pattern and input strings",
                            )));
                        }
                        let Some(pattern) = args[0].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.extract pattern must be a string",
                            )));
                        };
                        let Some(input) = args[1].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.extract input must be a string",
                            )));
                        };
                        let opts = parse_extract_options(args.get(2))?;
                        let val = bee_data::extract(pattern, input, &opts, &script_data_limits())
                            .map_err(|e| host_data_err("data.extract", e))?;
                        Ok(HostValue::from_json(&val))
                    }))
                }
                "query" => {
                    Resolved::Function(HostFunction::new(move |args: Vec<HostValue>, _call| {
                        charge_data_op(&ops)?;
                        if args.len() < 2 || args.len() > 3 {
                            return Err(HostValue::from(HostError::new(
                                "data.query(filter, value, options?) requires filter string and value",
                            )));
                        }
                        let Some(expr) = args[0].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.query filter must be a string",
                            )));
                        };
                        let val = args[1].to_json().ok_or_else(|| {
                            HostValue::from(HostError::new(
                                "data.query value must be JSON-compatible",
                            ))
                        })?;
                        let want_all = parse_query_options(args.get(2))?;
                        let limits = script_data_limits();
                        let out = if want_all {
                            Value::Array(
                                bee_data::query_all(expr, &val, &limits)
                                    .map_err(|e| host_data_err("data.query", e))?,
                            )
                        } else {
                            bee_data::query(expr, &val, &limits)
                                .map_err(|e| host_data_err("data.query", e))?
                        };
                        Ok(HostValue::from_json(&out))
                    }))
                }
                "to" => {
                    Resolved::Function(HostFunction::new(move |args: Vec<HostValue>, _call| {
                        charge_data_op(&ops)?;
                        if args.len() != 2 {
                            return Err(HostValue::from(HostError::new(
                                "data.to(format, value) requires format string and value",
                            )));
                        }
                        let Some(fmt_raw) = args[0].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.to format must be a string",
                            )));
                        };
                        let val = args[1].to_json().ok_or_else(|| {
                            HostValue::from(HostError::new(
                                "data.to value must be JSON-compatible",
                            ))
                        })?;
                        let fmt = bee_data::RenderFormat::parse(fmt_raw)
                            .map_err(|e| host_data_err("data.to", e))?;
                        let rendered = bee_data::render(fmt, &val, &script_data_limits())
                            .map_err(|e| host_data_err("data.to", e))?;
                        Ok(HostValue::from(rendered))
                    }))
                }
                "describe" => {
                    Resolved::Function(HostFunction::new(move |args: Vec<HostValue>, _call| {
                        charge_data_op(&ops)?;
                        if args.len() != 1 {
                            return Err(HostValue::from(HostError::new(
                                "data.describe(value) requires one value",
                            )));
                        }
                        let val = args[0].to_json().ok_or_else(|| {
                            HostValue::from(HostError::new(
                                "data.describe value must be JSON-compatible",
                            ))
                        })?;
                        Ok(HostValue::from(bee_data::describe_shape(&val)))
                    }))
                }
                "pipeline" => {
                    Resolved::Function(HostFunction::new(move |args: Vec<HostValue>, _call| {
                        charge_data_op(&ops)?;
                        if args.len() != 2 {
                            return Err(HostValue::from(HostError::new(
                                "data.pipeline(input, spec) requires input string and spec object",
                            )));
                        }
                        let Some(input) = args[0].as_str() else {
                            return Err(HostValue::from(HostError::new(
                                "data.pipeline input must be a string",
                            )));
                        };
                        let raw_spec = args[1].to_json().ok_or_else(|| {
                            HostValue::from(HostError::new(
                                "data.pipeline spec must be a JSON-compatible object",
                            ))
                        })?;
                        let Some(spec_obj) = raw_spec.as_object() else {
                            return Err(HostValue::from(HostError::new(
                                "data.pipeline spec must be an object",
                            )));
                        };
                        let spec = super::parse_pipeline_spec(spec_obj)
                            .map_err(|msg| HostValue::from(HostError::new(msg)))?;
                        let out = bee_data::run_pipeline(input, &spec, &script_data_limits())
                            .map_err(|e| host_data_err("data.pipeline", e))?;
                        Ok(HostValue::from_json(&json!({
                            "value": out.value,
                            "rendered": out.rendered,
                            "shape": out.shape,
                        })))
                    }))
                }
                other => Resolved::Missing(Failure::missing(format!(
                    "unknown method '{other}' on data namespace (expected from, extract, query, to, describe, or pipeline)"
                ))),
            }
        },
    )
}

fn build_runtime(bridge: Arc<WorkerBridge>, tool_names: Vec<String>, visual: bool) -> Runtime {
    let tool_names = Arc::new(tool_names);
    Runtime::make()
        .clock(DisabledClock::new(
            "wall-clock time is disabled in codemode",
        ))
        .random(DisabledRandom::new("randomness is disabled in codemode"))
        .limits(runtime_limits())
        .offload(false)
        .globals(move |_run| {
            let data_ns = build_data_namespace();
            if visual {
                let deny_fn = || {
                    HostFunction::new(|_args: Vec<HostValue>, _call| {
                        Err(HostValue::from(HostError::new(
                            "visual scripts cannot call tools",
                        )))
                    })
                };
                let denied_tools = Namespace::new(
                    |_path: &[HostString]| Ok(Vec::new()),
                    |_path: &[HostString]| {
                        Resolved::Missing(Failure::missing("visual scripts cannot call tools"))
                    },
                );
                return [
                    ("call_tool", HostValue::from(deny_fn())),
                    ("call_tools", HostValue::from(deny_fn())),
                    ("tools", HostValue::from(denied_tools)),
                    ("data", HostValue::from(data_ns)),
                ];
            }
            let call_tool = make_durable_tool_fn(Arc::clone(&bridge), None);
            let call_tools = make_durable_batch_fn(Arc::clone(&bridge));
            let ns_bridge = Arc::clone(&bridge);
            let ns_names = Arc::clone(&tool_names);
            let resolve_names = Arc::clone(&tool_names);
            let tools_ns = Namespace::new(
                move |path: &[HostString]| {
                    if path.is_empty() {
                        Ok(ns_names
                            .iter()
                            .map(|s| HostString::from(s.as_str()))
                            .collect())
                    } else {
                        Ok(Vec::new())
                    }
                },
                move |path: &[HostString]| {
                    if path.len() != 1 {
                        return Resolved::Missing(Failure::missing(
                            "tools.<name>(args) expects a single tool name",
                        ));
                    }
                    let name = path[0].to_string_lossy().into_owned();
                    if matches!(name.as_str(), "then" | "catch" | "finally") {
                        return Resolved::Missing(Failure::missing(format!(
                            "tools is a namespace, not a Promise (cannot access tools.{name})"
                        )));
                    }
                    let allowed = resolve_names.is_empty()
                        || name == "codemode"
                        || resolve_names.iter().any(|n| n == &name)
                        || name.starts_with("mcp__");
                    if !allowed {
                        return Resolved::Missing(Failure::missing(format!(
                            "unknown tool '{name}' in tools namespace"
                        )));
                    }
                    Resolved::Durable(make_durable_tool_fn(Arc::clone(&ns_bridge), Some(name)))
                },
            );
            [
                ("call_tool", HostValue::from(call_tool)),
                ("call_tools", HostValue::from(call_tools)),
                ("tools", HostValue::from(tools_ns)),
                ("data", HostValue::from(data_ns)),
            ]
        })
}

/// Evaluate one PsychoScript `Start` or `Resume` step.
pub fn evaluate(request: Request) -> Result<Response, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| format!("failed to create worker runtime: {e}"))?;
    rt.block_on(evaluate_async(request))
}

async fn evaluate_async(request: Request) -> Result<Response, String> {
    let (bridge, program, is_visual) = match request {
        Request::Start {
            source,
            inputs,
            visual,
            tools,
        } => {
            if source.trim().is_empty() {
                return Err("TypeScript script is empty".into());
            }
            if source.len() > MAX_SOURCE {
                return Err(format!(
                    "TypeScript source exceeds {} KiB",
                    MAX_SOURCE / 1024
                ));
            }
            if !inputs.is_object() {
                return Err("inputs must be a JSON object".into());
            }
            // A visual script gets the builder prelude, then its own source, then the commit that
            // returns the accumulated outcome. Top-level `return` remains legal inside a script, but
            // a visual script is expected to end with render(...) rather than return a value.
            let source = if visual {
                format!(
                    "{}\n{}\nreturn __bee_output;\n",
                    include_str!("visual.ts"),
                    source
                )
            } else {
                source
            };
            let bridge = WorkerBridge::new(None);
            let runtime = build_runtime(Arc::clone(&bridge), tools, visual);
            let options = ProgramOptions::new()
                .typescript(true)
                .bindings([("inputs", Data::from(inputs))]);
            let program = runtime.program(&source, &options);
            (bridge, program, visual)
        }
        Request::Resume {
            snapshot,
            result,
            tools,
        } => {
            let (mode, raw_snapshot) = decode_ts_checkpoint(&snapshot)?;
            let resume_state = ResumeState::new(result, mode)?;
            let bridge = WorkerBridge::new(Some(resume_state));
            let runtime = build_runtime(Arc::clone(&bridge), tools, false);
            let program = runtime
                .resume_bytes(raw_snapshot)
                .map_err(|e| format!("failed to restore TypeScript checkpoint: {e}"))?;
            (bridge, program, false)
        }
    };

    bridge.set_suspender(program.suspender());
    let run_outcome = program
        .run_resumable_async()
        .await
        .map_err(|e| format!("TypeScript execution interrupted: {e}"))?;

    match run_outcome {
        RunOutcome::Done(outcome) => {
            if let Some(err) = bridge
                .suspend_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return Ok(Response::Error {
                    message: format!("TypeScript script could not suspend: {err}"),
                });
            }
            // A script that failed reports its own error, even with calls still queued: the
            // batch-limit error is raised after the calls before it were queued.
            match outcome.json() {
                Ok(value) => {
                    if !bridge
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .calls
                        .is_empty()
                    {
                        return Ok(Response::Error {
                            message: "TypeScript script returned with un-awaited tool call(s); await every tools.* / call_tool call before returning".into(),
                        });
                    }
                    if serde_json::to_vec(&value).map_err(|e| e.to_string())?.len()
                        > MAX_OUTPUT_BYTES
                    {
                        return Err("TypeScript result exceeds 1 MiB".into());
                    }
                    Ok(Response::Complete { value })
                }
                Err(diag) => Ok(Response::Error {
                    message: format_diagnostic(&diag),
                }),
            }
        }
        RunOutcome::Suspended(suspended) => {
            if is_visual {
                return Ok(Response::Error {
                    message: "visual scripts cannot call tools".into(),
                });
            }
            let raw_snapshot = psychoscript::to_bytes(&suspended.state);
            let mut pending = bridge.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.calls.is_empty() {
                return Ok(Response::Error {
                    message: "TypeScript script suspended without proposing a tool call".into(),
                });
            }
            if !pending.explicit_batch && pending.calls.len() == 1 {
                let snapshot = match encode_ts_checkpoint(ResumeMode::Single, &raw_snapshot) {
                    Ok(s) => s,
                    Err(message) => return Ok(Response::Error { message }),
                };
                let call = pending.calls.remove(0);
                Ok(Response::Call {
                    name: call.name,
                    arguments: call.arguments,
                    snapshot,
                })
            } else {
                let mode = if pending.explicit_batch {
                    ResumeMode::ExplicitBatch(pending.calls.len())
                } else {
                    ResumeMode::ImplicitBatch(pending.calls.len())
                };
                let snapshot = match encode_ts_checkpoint(mode, &raw_snapshot) {
                    Ok(s) => s,
                    Err(message) => return Ok(Response::Error { message }),
                };
                let calls = std::mem::take(&mut pending.calls);
                Ok(Response::Batch { calls, snapshot })
            }
        }
    }
}

/// Entry point for the hidden `bee psychoscript-worker --parent <pid>` subprocess.
pub fn worker_main(parent: u32) -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` only sets the calling thread's parent-death signal.
        let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        // SAFETY: `getppid` is a side-effect-free syscall returning the current parent PID.
        let ppid = unsafe { libc::getppid() };
        if rc != 0 || ppid as u32 != parent {
            return std::process::ExitCode::FAILURE;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = parent;

    let response = (|| {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take((MAX_FRAME + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > MAX_FRAME {
            return Err("TypeScript request exceeds byte limit".into());
        }
        evaluate(serde_json::from_slice(&bytes).map_err(|e| e.to_string())?)
    })()
    .unwrap_or_else(|message| Response::Error { message });

    match serde_json::to_vec(&response) {
        Ok(bytes) if bytes.len() <= MAX_FRAME => {
            if std::io::stdout().write_all(&bytes).is_ok() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        _ => std::process::ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pure_typescript_runs_with_erasable_types_and_inputs() {
        let resp = evaluate(Request::Start {
            source: r#"
                interface Item { n: number }
                const base: number = (inputs as { base: number }).base;
                const items: Item[] = [{ n: base }, { n: base + 5 }];
                return items.map((i: Item): number => i.n * 2);
            "#
            .into(),
            inputs: json!({ "base": 10 }),
            visual: false,
            tools: vec![],
        })
        .expect("evaluate succeeds");
        match resp {
            Response::Complete { value } => assert_eq!(value, json!([20, 30])),
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn tools_namespace_single_call_suspends_and_resumes_across_snapshots() {
        let resp1 = evaluate(Request::Start {
            source: r#"
                const first = await tools.read_file({ path: "a.txt" });
                const second = await call_tool("search", { pattern: first.data.needle });
                return { a: first.data.needle, hits: second.data.count };
            "#
            .into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into(), "search".into()],
        })
        .expect("step 1 succeeds");
        let snap1 = match resp1 {
            Response::Call {
                name,
                arguments,
                snapshot,
            } => {
                assert_eq!(name, "read_file");
                assert_eq!(arguments, json!({ "path": "a.txt" }));
                snapshot
            }
            other => panic!("expected Call, got {other:?}"),
        };

        let resp2 = evaluate(Request::Resume {
            snapshot: snap1,
            result: json!({ "ok": true, "data": { "needle": "token" } }),
            tools: vec!["read_file".into(), "search".into()],
        })
        .expect("step 2 succeeds");
        let snap2 = match resp2 {
            Response::Call {
                name,
                arguments,
                snapshot,
            } => {
                assert_eq!(name, "search");
                assert_eq!(arguments, json!({ "pattern": "token" }));
                snapshot
            }
            other => panic!("expected second Call, got {other:?}"),
        };

        let resp3 = evaluate(Request::Resume {
            snapshot: snap2,
            result: json!({ "ok": true, "data": { "count": 7 } }),
            tools: vec!["read_file".into(), "search".into()],
        })
        .expect("step 3 succeeds");
        match resp3 {
            Response::Complete { value } => assert_eq!(value, json!({ "a": "token", "hits": 7 })),
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn promise_all_batches_tool_calls_atomically() {
        let resp1 = evaluate(Request::Start {
            source: r#"
                const [a, b] = await Promise.all([
                    tools.read_file({ path: "a.rs" }),
                    tools.read_file({ path: "b.rs" }),
                ]);
                return [a.content, b.content];
            "#
            .into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("batch start succeeds");
        let snap = match resp1 {
            Response::Batch { calls, snapshot } => {
                assert_eq!(calls.len(), 2);
                assert_eq!(calls[0].name, "read_file");
                assert_eq!(calls[0].arguments, json!({ "path": "a.rs" }));
                assert_eq!(calls[1].name, "read_file");
                assert_eq!(calls[1].arguments, json!({ "path": "b.rs" }));
                snapshot
            }
            other => panic!("expected Batch, got {other:?}"),
        };

        let resp2 = evaluate(Request::Resume {
            snapshot: snap,
            result: json!([
                { "content": "alpha" },
                { "content": "beta" }
            ]),
            tools: vec!["read_file".into()],
        })
        .expect("batch resume succeeds");
        match resp2 {
            Response::Complete { value } => assert_eq!(value, json!(["alpha", "beta"])),
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn explicit_call_tools_returns_ordered_array_even_for_single_entry() {
        let resp1 = evaluate(Request::Start {
            source: r#"
                const results = await call_tools([
                    { name: "glob", arguments: { pattern: "*.rs" } }
                ]);
                return results[0].data;
            "#
            .into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["glob".into()],
        })
        .expect("call_tools start succeeds");
        let snap = match resp1 {
            Response::Batch { calls, snapshot } => {
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].name, "glob");
                snapshot
            }
            other => panic!("expected Batch, got {other:?}"),
        };
        let resp2 = evaluate(Request::Resume {
            snapshot: snap,
            result: json!([{ "data": ["src/main.rs"] }]),
            tools: vec!["glob".into()],
        })
        .expect("call_tools resume succeeds");
        match resp2 {
            Response::Complete { value } => assert_eq!(value, json!(["src/main.rs"])),
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn compile_check_validates_typescript_and_rejects_syntax_errors() {
        assert!(compile_check("const x: number = 42; return x;").is_ok());
        assert!(compile_check("const x: number = ;").is_err());
        assert!(compile_check("   ").is_err());
    }

    #[test]
    fn ambient_host_apis_are_unavailable() {
        let resp = evaluate(Request::Start {
            source: "return typeof fetch === 'undefined' && typeof process === 'undefined';".into(),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        })
        .expect("evaluate succeeds");
        match resp {
            Response::Complete { value } => assert_eq!(value, json!(true)),
            other => panic!("expected Complete(true), got {other:?}"),
        }
    }

    #[test]
    fn object_keys_tools_persists_across_resume_and_rejects_unawaited_or_unknown() {
        let step1 = evaluate(Request::Start {
            source: r#"
                const before = Object.keys(tools);
                await tools.read_file({ path: "a" });
                const after = Object.keys(tools);
                return { before, after };
            "#
            .into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into(), "search".into()],
        })
        .expect("step 1");
        let Response::Call { snapshot, .. } = step1 else {
            panic!("expected Call, got {step1:?}");
        };
        let step2 = evaluate(Request::Resume {
            snapshot,
            result: json!({ "ok": true, "text": "x" }),
            tools: vec!["read_file".into(), "search".into()],
        })
        .expect("step 2");
        match step2 {
            Response::Complete { value } => {
                assert_eq!(
                    value,
                    json!({
                        "before": ["read_file", "search"],
                        "after": ["read_file", "search"]
                    })
                );
            }
            other => panic!("expected Complete, got {other:?}"),
        }

        let unawaited = evaluate(Request::Start {
            source: "tools.read_file({ path: 'a' }); return 1;".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("evaluate");
        assert!(matches!(unawaited, Response::Error { .. }), "{unawaited:?}");

        let unknown = evaluate(Request::Start {
            source: "return await tools.nonexistent({});".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("evaluate");
        assert!(matches!(unknown, Response::Error { .. }), "{unknown:?}");

        let nested = evaluate(Request::Start {
            source: "return await tools.codemode({ source: 'return 1;' });".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("evaluate nested");
        assert!(
            matches!(nested, Response::Call { ref name, .. } if name == "codemode"),
            "expected nested codemode call via tools.codemode, got {nested:?}"
        );
    }

    #[test]
    fn data_namespace_lifts_queries_renders_and_survives_resume() {
        let step1 = evaluate(Request::Start {
            source: r#"
                const methods = Object.keys(data);
                const cargo = data.from("toml", "[package]\nname = 'bee'\n[features]\nvbash = ['jq']\n") as Record<string, unknown>;
                const raw = await tools.read_file({ path: "access.log" });
                const rows = data.extract("{ip} {method} {path} {status:int}", raw.text);
                const top = data.query("map(select(.status >= 400))", rows);
                const md = data.to("md", top);
                const shape = data.describe(rows);
                return { methods, pkg: (cargo.package as { name: string }).name, top, md, shape };
            "#
            .into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("step 1");
        let Response::Call { snapshot, .. } = step1 else {
            panic!("expected Call, got {step1:?}");
        };
        let step2 = evaluate(Request::Resume {
            snapshot,
            result: json!({
                "ok": true,
                "text": "10.0.0.1 GET /ok 200\n10.0.0.2 POST /admin 403\n"
            }),
            tools: vec!["read_file".into()],
        })
        .expect("step 2");
        match step2 {
            Response::Complete { value } => {
                assert_eq!(value["pkg"], "bee");
                assert_eq!(
                    value["methods"],
                    json!(["describe", "extract", "from", "pipeline", "query", "to"])
                );
                assert_eq!(
                    value["top"],
                    json!([{ "ip": "10.0.0.2", "method": "POST", "path": "/admin", "status": 403 }])
                );
                assert!(
                    value["md"].as_str().unwrap_or("").contains("| 10.0.0.2 |"),
                    "unexpected md: {}",
                    value["md"]
                );
                assert_eq!(
                    value["shape"],
                    "array[2] of object{ip, method, path, status}"
                );
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn visual_mode_allows_data_but_blocks_tools_and_call_tool() {
        let ok = evaluate(Request::Start {
            source: r#"
                const rows = data.parse("csv", "k,v\na,1\nb,2\n") as unknown[];
                render(text(String(rows.length)));
            "#
            .into(),
            inputs: json!({}),
            visual: true,
            tools: vec![],
        })
        .expect("visual data");
        assert!(matches!(ok, Response::Complete { .. }), "{ok:?}");

        for forbidden in [
            "await tools.bash({ command: 'id' });",
            "await call_tool('bash', { command: 'id' });",
            "await call_tools([{ name: 'bash', arguments: { command: 'id' } }]);",
        ] {
            let denied = evaluate(Request::Start {
                source: forbidden.into(),
                inputs: json!({}),
                visual: true,
                tools: vec!["bash".into()],
            })
            .expect("visual denied evaluates to Response::Error");
            assert!(
                matches!(denied, Response::Error { ref message } if message.contains("visual scripts cannot call tools")),
                "expected visual denial for `{forbidden}`, got {denied:?}"
            );
        }
    }

    #[test]
    fn single_call_resume_preserves_array_result_and_batch_rejects_mismatch() {
        let step1 = evaluate(Request::Start {
            source: "return await tools.read_file({ path: 'list.json' });".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("single start");
        let Response::Call { snapshot, .. } = step1 else {
            panic!("expected Call, got {step1:?}");
        };
        let step2 = evaluate(Request::Resume {
            snapshot,
            result: json!([10, 20, 30]),
            tools: vec!["read_file".into()],
        })
        .expect("single resume with array");
        assert!(
            matches!(step2, Response::Complete { ref value } if value == &json!([10, 20, 30])),
            "single call resumed with JSON array must preserve entire array, got {step2:?}"
        );

        let batch1 = evaluate(Request::Start {
            source: "return await Promise.all([tools.read_file({ path: 'a' }), tools.read_file({ path: 'b' })]);".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("batch start");
        let Response::Batch { snapshot, .. } = batch1 else {
            panic!("expected Batch, got {batch1:?}");
        };
        let wrong_type = evaluate(Request::Resume {
            snapshot: snapshot.clone(),
            result: json!({ "ok": true }),
            tools: vec!["read_file".into()],
        });
        assert!(wrong_type.is_err(), "non-array batch resume must fail");
        let wrong_len = evaluate(Request::Resume {
            snapshot,
            result: json!([{ "ok": true }]),
            tools: vec!["read_file".into()],
        });
        assert!(wrong_len.is_err(), "wrong-length batch resume must fail");
    }

    #[test]
    fn data_ops_per_turn_cap_and_pipeline_validation_enforced() {
        let runaway = evaluate(Request::Start {
            source: format!(
                "let s = ''; for (let i = 0; i < {}; i++) {{ s = data.describe(i); }} return s;",
                MAX_DATA_OPS_PER_TURN + 5
            ),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        })
        .expect("runaway data loop evaluates");
        assert!(
            matches!(runaway, Response::Error { ref message } if message.contains("synchronous data.* calls")),
            "expected data op cap error, got {runaway:?}"
        );

        let bad_pipeline = evaluate(Request::Start {
            source: "return data.pipeline('a,b\\n1,2\\n', { from: 'csv', unknown_opt: true });"
                .into(),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        })
        .expect("bad pipeline evaluates");
        assert!(
            matches!(bad_pipeline, Response::Error { ref message } if message.contains("unknown option")),
            "expected strict pipeline option rejection, got {bad_pipeline:?}"
        );

        let good_pipeline = evaluate(Request::Start {
            source: r#"
                return data.pipeline("a,b\n\n1,2\n", {
                    parse: "csv",
                    skip_empty: true,
                    path_hint: "items.csv",
                    infer_types: true,
                    to: "md"
                });
            "#
            .into(),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        })
        .expect("good pipeline evaluates");
        assert!(
            matches!(good_pipeline, Response::Complete { ref value } if value["value"] == json!([{ "a": 1, "b": 2 }])),
            "expected complete pipeline with full options, got {good_pipeline:?}"
        );
    }
}
