//! Bounded TypeScript / JavaScript execution via PsychoScript in a disposable
//! `bee psychoscript-worker` subprocess.
//!
//! Runs with zero ambient host access (`DisabledClock`, `DisabledRandom`, no filesystem/network/env)
//! and enforces CPU-time, heap-byte, value-depth, and output-byte limits. Tool calls cross the
//! boundary as [`psychoscript::DurableFunction`] suspensions whose serialized snapshot bytes plug
//! directly into Bee's codemode resume loop (both in-memory REPL and SQLite durable sessions).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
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

struct ResumeState {
    /// Result payload delivered by `Request::Resume`.
    raw: Value,
    /// Whether the payload has been consumed by a single-call or explicit-batch waiter.
    consumed: bool,
    /// Indexed results for `Promise.all` / multi-call batches.
    slots: HashMap<usize, Value>,
}

impl ResumeState {
    fn new(result: Value) -> Self {
        let mut slots = HashMap::new();
        if let Value::Array(items) = &result {
            for (idx, item) in items.iter().enumerate() {
                slots.insert(idx, item.clone());
            }
        }
        Self {
            raw: result,
            consumed: false,
            slots,
        }
    }

    fn take(&mut self, slot: usize, explicit_batch: bool) -> Result<Value, String> {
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

struct WorkerBridge {
    pending: Mutex<PendingCalls>,
    resume: Mutex<Option<ResumeState>>,
    suspender: Mutex<Option<Suspender>>,
    suspend_armed: AtomicBool,
    suspend_error: Mutex<Option<String>>,
    suspend_err_tx: tokio::sync::watch::Sender<Option<String>>,
}

impl WorkerBridge {
    fn new(resume_result: Option<Value>) -> Arc<Self> {
        let (suspend_err_tx, _) = tokio::sync::watch::channel(None);
        Arc::new(Self {
            pending: Mutex::new(PendingCalls::default()),
            resume: Mutex::new(resume_result.map(ResumeState::new)),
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

fn build_data_namespace() -> Namespace {
    const METHODS: &[&str] = &["describe", "extract", "from", "pipeline", "query", "to"];
    Namespace::new(
        |path: &[HostString]| {
            if path.is_empty() {
                Ok(METHODS.iter().copied().map(HostString::from).collect())
            } else {
                Ok(Vec::new())
            }
        },
        |path: &[HostString]| {
            if path.len() != 1 {
                return Resolved::Missing(Failure::missing(
                    "data.<method>(...) expects a single method name",
                ));
            }
            let method = path[0].to_string_lossy();
            match method.as_ref() {
                "from" => Resolved::Function(HostFunction::new(|args: Vec<HostValue>, _call| {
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
                })),
                "extract" => {
                    Resolved::Function(HostFunction::new(|args: Vec<HostValue>, _call| {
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
                "query" => Resolved::Function(HostFunction::new(|args: Vec<HostValue>, _call| {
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
                    let want_all = args
                        .get(2)
                        .and_then(HostValue::to_json)
                        .and_then(|o| o.get("all").and_then(Value::as_bool))
                        .unwrap_or(false);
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
                })),
                "to" => Resolved::Function(HostFunction::new(|args: Vec<HostValue>, _call| {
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
                })),
                "describe" => {
                    Resolved::Function(HostFunction::new(|args: Vec<HostValue>, _call| {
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
                    Resolved::Function(HostFunction::new(|args: Vec<HostValue>, _call| {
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
                        let spec = parse_js_pipeline_spec(&raw_spec)?;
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

fn parse_js_pipeline_spec(raw: &Value) -> Result<bee_data::PipelineSpec, HostValue> {
    let Some(obj) = raw.as_object() else {
        return Err(HostValue::from(HostError::new(
            "data.pipeline spec must be an object",
        )));
    };
    let from = obj
        .get("from")
        .and_then(Value::as_str)
        .map(bee_data::LiftFormat::parse)
        .transpose()
        .map_err(|e| host_data_err("data.pipeline", e))?;
    let to = obj
        .get("to")
        .and_then(Value::as_str)
        .map(bee_data::RenderFormat::parse)
        .transpose()
        .map_err(|e| host_data_err("data.pipeline", e))?;
    let extract = obj
        .get("extract")
        .and_then(Value::as_str)
        .map(str::to_string);
    let query = obj.get("query").and_then(Value::as_str).map(str::to_string);
    let mut lift_options = bee_data::LiftOptions::default();
    if let Some(b) = obj.get("infer_types").and_then(Value::as_bool) {
        lift_options.infer_types = b;
    }
    if let Some(b) = obj.get("has_header").and_then(Value::as_bool) {
        lift_options.has_header = b;
    }
    if let Some(n) = obj.get("skip_lines").and_then(Value::as_u64) {
        lift_options.skip_lines = usize::try_from(n).unwrap_or(0);
    }
    let mut extract_options = bee_data::ExtractOptions::default();
    if obj.get("regex").and_then(Value::as_bool) == Some(true) {
        extract_options.mode = bee_data::ExtractMode::Regex;
    }
    Ok(bee_data::PipelineSpec {
        from,
        lift_options,
        extract,
        extract_options,
        query,
        to,
    })
}

fn build_runtime(bridge: Arc<WorkerBridge>, tool_names: Vec<String>) -> Runtime {
    let tool_names = Arc::new(tool_names);
    Runtime::make()
        .clock(DisabledClock::new(
            "wall-clock time is disabled in codemode",
        ))
        .random(DisabledRandom::new("randomness is disabled in codemode"))
        .limits(runtime_limits())
        .offload(false)
        .globals(move |_run| {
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
            let data_ns = build_data_namespace();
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
    let (bridge, program) = match request {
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
            let runtime = build_runtime(Arc::clone(&bridge), tools);
            let options = ProgramOptions::new()
                .typescript(true)
                .bindings([("inputs", Data::from(inputs))]);
            let program = runtime.program(&source, &options);
            (bridge, program)
        }
        Request::Resume {
            snapshot,
            result,
            tools,
        } => {
            if snapshot.len() > MAX_CHECKPOINT {
                return Err("TypeScript checkpoint exceeds byte limit".into());
            }
            let bridge = WorkerBridge::new(Some(result));
            let runtime = build_runtime(Arc::clone(&bridge), tools);
            let program = runtime
                .resume_bytes(&snapshot)
                .map_err(|e| format!("failed to restore TypeScript checkpoint: {e}"))?;
            (bridge, program)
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
            let snapshot = psychoscript::to_bytes(&suspended.state);
            if snapshot.len() > MAX_CHECKPOINT {
                return Ok(Response::Error {
                    message: "TypeScript checkpoint exceeds byte limit".into(),
                });
            }
            let mut pending = bridge.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.calls.is_empty() {
                return Ok(Response::Error {
                    message: "TypeScript script suspended without proposing a tool call".into(),
                });
            }
            if !pending.explicit_batch && pending.calls.len() == 1 {
                let call = pending.calls.remove(0);
                Ok(Response::Call {
                    name: call.name,
                    arguments: call.arguments,
                    snapshot,
                })
            } else {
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
}
