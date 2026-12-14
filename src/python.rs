//! Bounded Python execution in a disposable `bee python-worker` process.
//!
//! Powered by Monty `1.7.0` with versioned CBOR snapshots (`monty::dump` / `Dump::load`),
//! zero-suspension synchronous `data.*` (`bee-data`) intrinsics, an async `tools.<name>(...)`
//! namespace supporting `await` and `await asyncio.gather(...)` atomic batching, and backwards-
//! compatible synchronous `call_tool(name, args)` / `call_tools([...])` entry points.
use monty::{Dump, MontyRun, RunProgress, Session, SessionRef};
use monty_types::{
    CallArgs, CompileOptions, ExcType, ExtFunctionResult, MontyException, MontyObject, MontyUuid,
    NameLookupResult, ObjectRef, OsPolicy, PrintWriter, ResourceLimits, ResourceTracker,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    io::{Read, Write},
    path::PathBuf,
    time::Duration,
};

pub use crate::script::{
    ProposedCall, Request, Response, MAX_BATCH_CALLS, MAX_CHECKPOINT, MAX_SOURCE,
};

pub use crate::script::PYTHON_RUNTIME_ID as RUNTIME_ID;

const MAX_FRAME: usize = 24 * 1024 * 1024;
const MEMORY: usize = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_VALUE_DEPTH: usize = 32;
const MAX_JSON_NODES: usize = 100_000;
const MAX_DATA_OPS_PER_TURN: usize = 256;
const MAX_LOOKUPS_PER_TURN: usize = 256;

/// Framed checkpoint prefix: `[CHECKPOINT_MAGIC (6B)][meta_len: u32 LE][meta JSON][monty CBOR dump]`.
const CHECKPOINT_MAGIC: &[u8; 6] = b"BEEP1\0";

const DATA_MODULE_ID: MontyUuid = MontyUuid::from_u128(0xBEE0_DA7A_0001);
const TOOLS_CLASS_ID: MontyUuid = MontyUuid::from_u128(0xBEE0_7001_0001);
const TOOLS_INSTANCE_ID: MontyUuid = MontyUuid::from_u128(0xBEE0_7001_0002);
const TOOLS_DENIED_MODULE_ID: MontyUuid = MontyUuid::from_u128(0xBEE0_7001_0003);

const TOOL_FN_PREFIX: &str = "__bee_tool:";
const DATA_FN_PREFIX: &str = "__bee_data_";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointMeta {
    /// Ordered `call_id`s corresponding to the `Response::Call` (len 1) or `Response::Batch`
    /// (len N) awaiting results on `Request::Resume`. Empty when suspended at a synchronous
    /// `call_tool` / `call_tools` `FunctionCall`.
    #[serde(default)]
    awaiting_call_ids: Vec<u32>,
    /// Async tool calls started before suspension that were not yet awaited at this
    /// `ResolveFutures` point, preserved so a subsequent `await` after resume can still
    /// dispatch them.
    #[serde(default)]
    deferred_calls: Vec<(u32, ProposedCall)>,
}

pub fn executable() -> Result<PathBuf, String> {
    crate::tools::exec::bee_executable()
}

fn script_input_names() -> Vec<String> {
    vec![
        "inputs".into(),
        "call_tool".into(),
        "call_tools".into(),
        "tools".into(),
        "data".into(),
        "_bee_sprite".into(),
        "_bee_animation".into(),
    ]
}

/// Offline compile-check for a Monty `codemode` / trigger probe script.
/// Validates byte bounds and Monty Python syntax/compilation with zero execution.
pub fn compile_check(source: &str) -> Result<(), String> {
    if source.trim().is_empty() {
        return Err("Python script is empty".into());
    }
    if source.len() > MAX_SOURCE {
        return Err(format!("Python source exceeds {} KiB", MAX_SOURCE / 1024));
    }
    MontyRun::new(
        source.to_string(),
        "bee.py",
        script_input_names(),
        CompileOptions::default(),
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub async fn execute(request: Request, sandbox: &crate::Sandbox) -> Result<Response, String> {
    let input = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    if input.len() > MAX_FRAME {
        return Err("Python request exceeds byte limit".into());
    }
    let exe = executable()?;
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        crate::tools::exec::run_worker(
            sandbox,
            exe.to_str().ok_or("worker path is not UTF-8")?,
            &[
                "python-worker".into(),
                "--parent".into(),
                std::process::id().to_string(),
            ],
            input,
            MAX_FRAME,
        ),
    )
    .await
    .map_err(|_| "Python worker deadline exceeded".to_string())?;
    if result.is_error || result.truncated {
        return Err(result.content);
    }
    serde_json::from_str(&result.content)
        .map_err(|e| format!("invalid Python worker response: {e}"))
}

fn limits() -> ResourceLimits {
    ResourceLimits {
        max_memory: Some(MEMORY),
        max_feed_duration: Some(Duration::from_secs(1)),
        max_recursion_depth: 64,
        ..ResourceLimits::default()
    }
}

fn python_data_limits() -> bee_data::DataLimits {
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

pub fn from_json(value: Value) -> MontyObject {
    match value {
        Value::Null => MontyObject::none(),
        Value::Bool(v) => MontyObject::bool(v),
        Value::Number(v) => v
            .as_i64()
            .map(MontyObject::int)
            .or_else(|| v.as_u64().map(|v| MontyObject::bigint(v.into())))
            .or_else(|| v.as_f64().map(MontyObject::float))
            .unwrap_or_else(|| MontyObject::string(v.to_string())),
        Value::String(v) => MontyObject::string(v),
        Value::Array(v) => MontyObject::list(v.into_iter().map(from_json)),
        Value::Object(v) => MontyObject::dict(
            v.into_iter()
                .map(|(k, v)| (MontyObject::string(k), from_json(v))),
        ),
    }
}

fn to_json(value: ObjectRef<'_>) -> Result<Value, String> {
    let mut nodes = 0usize;
    to_json_bounded(value, 0, &mut nodes)
}

fn to_json_bounded(value: ObjectRef<'_>, depth: usize, nodes: &mut usize) -> Result<Value, String> {
    if depth > MAX_VALUE_DEPTH {
        return Err(format!("Python result nesting exceeds {MAX_VALUE_DEPTH}"));
    }
    *nodes += 1;
    if *nodes > MAX_JSON_NODES {
        return Err(format!("Python value exceeds {MAX_JSON_NODES} JSON nodes"));
    }
    if value.type_name() == "NoneType" {
        return Ok(Value::Null);
    }
    if let Some(v) = value.as_bool() {
        return Ok(Value::Bool(v));
    }
    if let Some(v) = value.as_int() {
        return Ok(v.into());
    }
    if value.type_name() == "int" {
        return value
            .to_string()
            .parse::<u64>()
            .map(Value::from)
            .map_err(|_| "Python integer exceeds JSON range".into());
    }
    if let Some(v) = value.as_float() {
        return serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or("non-finite result".into());
    }
    if let Some(v) = value.as_str() {
        return Ok(v.into());
    }
    if let Some(v) = value.pairs() {
        return v
            .into_iter()
            .map(|(k, v)| {
                Ok((
                    k.as_str().ok_or("result keys must be strings")?.to_string(),
                    to_json_bounded(v, depth + 1, nodes)?,
                ))
            })
            .collect::<Result<Map<_, _>, String>>()
            .map(Value::Object);
    }
    if matches!(value.type_name(), "list" | "tuple") {
        return value
            .items()
            .ok_or("invalid sequence")?
            .into_iter()
            .map(|v| to_json_bounded(v, depth + 1, nodes))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    Err(format!(
        "unsupported Python result type {}",
        value.type_name()
    ))
}

fn build_data_module() -> MontyObject {
    let methods = [
        ("parse", "__bee_data_parse"),
        ("lift", "__bee_data_parse"),
        ("extract", "__bee_data_extract"),
        ("query", "__bee_data_query"),
        ("to", "__bee_data_to"),
        ("describe", "__bee_data_describe"),
        ("pipeline", "__bee_data_pipeline"),
    ];
    MontyObject::module(
        "data",
        DATA_MODULE_ID,
        methods
            .into_iter()
            .map(|(py_name, host_name)| {
                (
                    MontyObject::string(py_name),
                    MontyObject::function(host_name, None),
                )
            })
            .collect::<Vec<_>>(),
    )
}

fn build_tools_namespace(visual: bool, allowed_tools: &[String]) -> MontyObject {
    if visual {
        return MontyObject::module("tools", TOOLS_DENIED_MODULE_ID, Vec::new());
    }
    let class_type = MontyObject::class_type("ToolsNamespace", TOOLS_CLASS_ID, true, false, []);
    let eager_attrs = allowed_tools
        .iter()
        .filter(|name| is_valid_tool_name(name))
        .map(|name| {
            (
                MontyObject::string(name.as_str()),
                MontyObject::async_function(format!("{TOOL_FN_PREFIX}{name}"), None),
            )
        })
        .collect::<Vec<_>>();
    MontyObject::class_instance(class_type, TOOLS_INSTANCE_ID, eager_attrs)
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.starts_with("__")
}

fn is_tool_allowed(allowed_tools: &[String], name: &str) -> bool {
    if !is_valid_tool_name(name) {
        return false;
    }
    allowed_tools.is_empty()
        || name == "codemode"
        || allowed_tools.iter().any(|n| n == name)
        || name.starts_with("mcp__")
}

fn parse_tool_call_args(args: &CallArgs) -> Result<Value, String> {
    let pos_len = args.args().len();
    if pos_len > 1 {
        return Err(
            "tools.<name>(...) accepts at most one positional dict argument plus optional keyword arguments"
                .into(),
        );
    }
    let mut obj = match args.arg(0) {
        None => Map::new(),
        Some(v) => match to_json(v)? {
            Value::Null => Map::new(),
            Value::Object(map) => map,
            _ => return Err("tools.<name>(...) positional argument must be a dict".into()),
        },
    };
    for (k, v) in args.kwargs() {
        let key = k
            .as_str()
            .ok_or("tools.<name>(...) keyword argument names must be strings")?
            .to_string();
        let val = to_json(v)?;
        obj.insert(key, val);
    }
    Ok(Value::Object(obj))
}

fn collect_options_map<'a>(
    positional_opt: Option<ObjectRef<'a>>,
    kwargs: impl Iterator<Item = (ObjectRef<'a>, ObjectRef<'a>)>,
    fn_label: &str,
) -> Result<Map<String, Value>, String> {
    let mut map = match positional_opt {
        None => Map::new(),
        Some(v) => match to_json(v)? {
            Value::Null => Map::new(),
            Value::Object(m) => m,
            _ => return Err(format!("{fn_label} options must be a dict")),
        },
    };
    for (k, v) in kwargs {
        let key = k
            .as_str()
            .ok_or_else(|| format!("{fn_label} keyword names must be strings"))?
            .to_string();
        map.insert(key, to_json(v)?);
    }
    Ok(map)
}

fn format_data_err(prefix: &str, err: bee_data::DataError) -> String {
    let hint = err.hint();
    format!("{prefix}: {err} (hint: {hint})")
}

fn run_data_builtin(method: &str, args: &CallArgs) -> Result<MontyObject, MontyException> {
    let value_err = |msg: String| MontyException::new(ExcType::ValueError, Some(msg));
    let type_err = |msg: String| MontyException::new(ExcType::TypeError, Some(msg));
    let limits = python_data_limits();

    match method {
        "parse" => {
            let pos = args.args().len();
            if !(2..=3).contains(&pos) {
                return Err(type_err(
                    "data.parse(format, input, options=None, **kwargs) requires format and input strings"
                        .into(),
                ));
            }
            let fmt_raw = args
                .arg(0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.parse format must be a string".into()))?;
            let input = args
                .arg(1)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.parse input must be a string".into()))?;
            let fmt = bee_data::LiftFormat::parse(fmt_raw)
                .map_err(|e| value_err(format_data_err("data.parse", e)))?;
            let opt_map =
                collect_options_map(args.arg(2), args.kwargs(), "data.parse").map_err(type_err)?;
            let opts: bee_data::LiftOptions = if opt_map.is_empty() {
                bee_data::LiftOptions::default()
            } else {
                serde_json::from_value(Value::Object(opt_map))
                    .map_err(|e| value_err(format!("data.parse invalid options: {e}")))?
            };
            let lifted = bee_data::lift(fmt, input, &opts, &limits)
                .map_err(|e| value_err(format_data_err("data.parse", e)))?;
            Ok(from_json(lifted))
        }
        "extract" => {
            let pos = args.args().len();
            if !(2..=3).contains(&pos) {
                return Err(type_err(
                    "data.extract(pattern, input, options=None, **kwargs) requires pattern and input strings"
                        .into(),
                ));
            }
            let pattern = args
                .arg(0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.extract pattern must be a string".into()))?;
            let input = args
                .arg(1)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.extract input must be a string".into()))?;
            let opt_map = collect_options_map(args.arg(2), args.kwargs(), "data.extract")
                .map_err(type_err)?;
            let opts: bee_data::ExtractOptions = if opt_map.is_empty() {
                bee_data::ExtractOptions::default()
            } else {
                serde_json::from_value(Value::Object(opt_map))
                    .map_err(|e| value_err(format!("data.extract invalid options: {e}")))?
            };
            let extracted = bee_data::extract(pattern, input, &opts, &limits)
                .map_err(|e| value_err(format_data_err("data.extract", e)))?;
            Ok(from_json(extracted))
        }
        "query" => {
            let pos = args.args().len();
            if !(2..=3).contains(&pos) {
                return Err(type_err(
                    "data.query(filter, value, options=None, *, all=False) requires filter string and value"
                        .into(),
                ));
            }
            let expr = args
                .arg(0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.query filter must be a string".into()))?;
            let val = args
                .arg(1)
                .ok_or_else(|| type_err("data.query missing value".into()))
                .and_then(|v| to_json(v).map_err(type_err))?;
            let opt_map =
                collect_options_map(args.arg(2), args.kwargs(), "data.query").map_err(type_err)?;
            let want_all = crate::script::parse_query_all_option(&opt_map).map_err(value_err)?;
            let out = if want_all {
                Value::Array(
                    bee_data::query_all(expr, &val, &limits)
                        .map_err(|e| value_err(format_data_err("data.query", e)))?,
                )
            } else {
                bee_data::query(expr, &val, &limits)
                    .map_err(|e| value_err(format_data_err("data.query", e)))?
            };
            Ok(from_json(out))
        }
        "to" => {
            if args.args().len() != 2 || args.kwargs().len() != 0 {
                return Err(type_err(
                    "data.to(format, value) requires format string and value".into(),
                ));
            }
            let fmt_raw = args
                .arg(0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.to format must be a string".into()))?;
            let val = args
                .arg(1)
                .ok_or_else(|| type_err("data.to missing value".into()))
                .and_then(|v| to_json(v).map_err(type_err))?;
            let fmt = bee_data::RenderFormat::parse(fmt_raw)
                .map_err(|e| value_err(format_data_err("data.to", e)))?;
            let rendered = bee_data::render(fmt, &val, &limits)
                .map_err(|e| value_err(format_data_err("data.to", e)))?;
            Ok(MontyObject::string(rendered))
        }
        "describe" => {
            if args.args().len() != 1 || args.kwargs().len() != 0 {
                return Err(type_err("data.describe(value) requires one value".into()));
            }
            let val = args
                .arg(0)
                .ok_or_else(|| type_err("data.describe missing value".into()))
                .and_then(|v| to_json(v).map_err(type_err))?;
            Ok(MontyObject::string(bee_data::describe_shape(&val)))
        }
        "pipeline" => {
            let pos = args.args().len();
            if !(1..=2).contains(&pos) {
                return Err(type_err(
                    "data.pipeline(input, spec=None, **kwargs) requires input string and spec dict or kwargs"
                        .into(),
                ));
            }
            let input = args
                .arg(0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| type_err("data.pipeline input must be a string".into()))?;
            let spec_map = collect_options_map(args.arg(1), args.kwargs(), "data.pipeline")
                .map_err(type_err)?;
            let spec = crate::script::parse_pipeline_spec(&spec_map).map_err(value_err)?;
            let out = bee_data::run_pipeline(input, &spec, &limits)
                .map_err(|e| value_err(format_data_err("data.pipeline", e)))?;
            Ok(from_json(json!({
                "value": out.value,
                "rendered": out.rendered,
                "shape": out.shape,
            })))
        }
        other => Err(MontyException::new(
            ExcType::AttributeError,
            Some(format!("data module has no attribute '{other}'")),
        )),
    }
}

fn verify_restored_tracker(
    tracker: &ResourceTracker,
    ceiling: &ResourceLimits,
) -> Result<(), String> {
    if tracker.execution_clock() != monty_types::ExecutionClock::Wall {
        return Err("Python checkpoint has incompatible execution clock".into());
    }
    if let Some(max_mem) = ceiling.max_memory {
        if !tracker.max_memory().is_some_and(|m| m <= max_mem) {
            return Err("Python checkpoint memory limit exceeds policy ceiling".into());
        }
    }
    if let Some(max_dur) = ceiling.max_feed_duration {
        if !tracker.max_feed_duration().is_some_and(|d| d <= max_dur) {
            return Err("Python checkpoint duration limit exceeds policy ceiling".into());
        }
    }
    if tracker.max_suspensions() > ceiling.max_suspensions {
        return Err("Python checkpoint suspension limit exceeds policy ceiling".into());
    }
    Ok(())
}

fn encode_checkpoint(
    progress: &RunProgress,
    meta: &CheckpointMeta,
) -> Result<Result<Vec<u8>, String>, String> {
    let dump_bytes = match monty::dump("bee.py", None, &[], SessionRef::Running(progress)) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Ok(Err(format!(
                "cannot serialize Python checkpoint across tool call: {err}"
            )));
        }
    };
    let meta_bytes = serde_json::to_vec(meta)
        .map_err(|err| format!("failed to encode checkpoint metadata: {err}"))?;
    let total = CHECKPOINT_MAGIC
        .len()
        .saturating_add(4)
        .saturating_add(meta_bytes.len())
        .saturating_add(dump_bytes.len());
    if total > MAX_CHECKPOINT {
        return Err("Python checkpoint exceeds byte limit".into());
    }
    // Verify the CBOR dump round-trips before any host tool effect runs.
    if let Err(err) = Dump::load(&dump_bytes) {
        return Ok(Err(format!(
            "cannot serialize Python checkpoint across tool call: {err}"
        )));
    }
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| "Python checkpoint metadata exceeds limit".to_string())?;
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(CHECKPOINT_MAGIC);
    frame.extend_from_slice(&meta_len.to_le_bytes());
    frame.extend_from_slice(&meta_bytes);
    frame.extend_from_slice(&dump_bytes);
    Ok(Ok(frame))
}

fn decode_checkpoint(snapshot: &[u8]) -> Result<(CheckpointMeta, RunProgress), String> {
    if snapshot.len() > MAX_CHECKPOINT {
        return Err("Python checkpoint exceeds byte limit".into());
    }
    let header_len = CHECKPOINT_MAGIC.len() + 4;
    if snapshot.len() < header_len || &snapshot[..CHECKPOINT_MAGIC.len()] != CHECKPOINT_MAGIC {
        return Err("invalid Python checkpoint header".into());
    }
    let len_bytes: [u8; 4] = snapshot[CHECKPOINT_MAGIC.len()..header_len]
        .try_into()
        .map_err(|_| "invalid Python checkpoint metadata length".to_string())?;
    let meta_len = u32::from_le_bytes(len_bytes) as usize;
    let meta_end = header_len
        .checked_add(meta_len)
        .ok_or("invalid Python checkpoint metadata bounds")?;
    if meta_end > snapshot.len() {
        return Err("truncated Python checkpoint metadata".into());
    }
    let meta: CheckpointMeta = serde_json::from_slice(&snapshot[header_len..meta_end])
        .map_err(|e| format!("invalid Python checkpoint metadata: {e}"))?;
    if meta.awaiting_call_ids.len() > MAX_BATCH_CALLS
        || meta.deferred_calls.len() > MAX_BATCH_CALLS
        || meta
            .awaiting_call_ids
            .len()
            .saturating_add(meta.deferred_calls.len())
            > MAX_BATCH_CALLS
    {
        return Err("Python checkpoint metadata exceeds batch call limit".into());
    }
    let mut seen_ids = std::collections::HashSet::new();
    for &id in &meta.awaiting_call_ids {
        if !seen_ids.insert(id) {
            return Err("Python checkpoint metadata has duplicate awaiting call ID".into());
        }
    }
    for (id, call) in &meta.deferred_calls {
        if !seen_ids.insert(*id) {
            return Err("Python checkpoint metadata has overlapping deferred call ID".into());
        }
        if !is_valid_tool_name(&call.name) || !call.arguments.is_object() {
            return Err("Python checkpoint metadata has invalid deferred call".into());
        }
    }
    let dump = Dump::load(&snapshot[meta_end..])
        .map_err(|e| format!("cannot deserialize Python checkpoint: {e}"))?;
    match dump.state {
        Session::Running(progress) => Ok((meta, *progress)),
        _ => Err("expected suspended Python execution in checkpoint".into()),
    }
}

fn evaluate(request: Request) -> Result<Response, String> {
    let (mut progress, allowed_tools, mut pending_async) = match request {
        Request::Start {
            source,
            inputs,
            visual,
            tools,
        } => {
            if source.len() > MAX_SOURCE {
                return Err("Python source exceeds 64 KiB".into());
            }
            let source = if visual {
                format!(
                    "{}\n{}\n_bee_output\n",
                    include_str!("python/visual.py"),
                    source
                )
            } else {
                source
            };
            let policy = OsPolicy {
                datetime: monty_types::DateTimeSource::CallHost,
                sleep: monty_types::SleepMode::CallHost,
                random_start: monty_types::RandomStart::CallHost,
                ..OsPolicy::default()
            };
            let runner = MontyRun::new(
                source,
                "bee.py",
                script_input_names(),
                CompileOptions::default(),
            )
            .map_err(|e| e.to_string())?
            .with_os_policy(policy);
            let initial = runner
                .start(
                    vec![
                        from_json(inputs),
                        MontyObject::function(if visual { "denied" } else { "call_tool" }, None),
                        MontyObject::function(if visual { "denied" } else { "call_tools" }, None),
                        build_tools_namespace(visual, &tools),
                        build_data_module(),
                        from_json(
                            serde_json::to_value(crate::viz::bee::sprite())
                                .map_err(|e| e.to_string())?,
                        ),
                        from_json(
                            serde_json::to_value(crate::viz::bee::animation())
                                .map_err(|e| e.to_string())?,
                        ),
                    ],
                    ResourceTracker::new(limits()),
                    PrintWriter::Disabled,
                )
                .map_err(|e| e.to_string())?;
            (initial, tools, Vec::<(u32, ProposedCall)>::new())
        }
        Request::Resume {
            snapshot,
            result,
            tools,
        } => {
            let (meta, suspended) = decode_checkpoint(&snapshot)?;
            let resumed = match suspended {
                RunProgress::FunctionCall(mut call) => {
                    if !meta.awaiting_call_ids.is_empty() || !meta.deferred_calls.is_empty() {
                        return Err(
                            "synchronous Python checkpoint cannot carry async future metadata"
                                .into(),
                        );
                    }
                    if call.object_id.is_some()
                        || !matches!(call.function_name.as_str(), "call_tool" | "call_tools")
                    {
                        return Err("unexpected suspended Python host call in checkpoint".into());
                    }
                    call.tracker_mut().tighten_limits(&limits());
                    call.resume(from_json(result), PrintWriter::Disabled)
                        .map_err(|e| e.to_string())?
                }
                RunProgress::ResolveFutures(waiting) => {
                    verify_restored_tracker(waiting.tracker(), &limits())?;
                    let pending_ids = waiting.pending_call_ids();
                    if meta.awaiting_call_ids.len() != pending_ids.len()
                        || meta
                            .awaiting_call_ids
                            .iter()
                            .any(|id| !pending_ids.contains(id))
                    {
                        return Err(
                            "Python checkpoint awaiting call IDs do not match suspended futures"
                                .into(),
                        );
                    }
                    let results = match meta.awaiting_call_ids.as_slice() {
                        [] => return Err("checkpoint missing awaiting future call IDs".into()),
                        [single] => vec![(*single, ExtFunctionResult::Return(from_json(result)))],
                        many => {
                            let Value::Array(items) = result else {
                                return Err("batch resume requires a JSON array of results".into());
                            };
                            if items.len() != many.len() {
                                return Err(format!(
                                    "batch resume expected {} results, got {}",
                                    many.len(),
                                    items.len()
                                ));
                            }
                            many.iter()
                                .copied()
                                .zip(
                                    items
                                        .into_iter()
                                        .map(|v| ExtFunctionResult::Return(from_json(v))),
                                )
                                .collect()
                        }
                    };
                    waiting
                        .resume(results, PrintWriter::Disabled)
                        .map_err(|e| e.to_string())?
                }
                _ => return Err("expected suspended Python call".into()),
            };
            (resumed, tools, meta.deferred_calls)
        }
    };

    let mut data_ops = 0usize;
    let mut lookups = 0usize;

    loop {
        match progress {
            RunProgress::Complete(value) => {
                if !pending_async.is_empty() {
                    return Ok(Response::Error {
                        message: "Python script completed with unawaited tool call(s); await every \
                                  `tools.<name>(...)` call or pass them to `await asyncio.gather(...)`"
                            .into(),
                    });
                }
                let value = to_json(value.as_ref())?;
                if serde_json::to_vec(&value).map_err(|e| e.to_string())?.len() > MAX_OUTPUT_BYTES {
                    return Err("Python result exceeds 1 MiB".into());
                }
                return Ok(Response::Complete { value });
            }
            RunProgress::NameLookup(lookup) => {
                lookups += 1;
                if lookups > MAX_LOOKUPS_PER_TURN {
                    return Err("Python name lookup limit exceeded".into());
                }
                let answer = if lookup.object_id() == Some(TOOLS_INSTANCE_ID)
                    && is_tool_allowed(&allowed_tools, &lookup.name)
                {
                    NameLookupResult::Value(MontyObject::async_function(
                        format!("{TOOL_FN_PREFIX}{}", lookup.name),
                        None,
                    ))
                } else {
                    NameLookupResult::Undefined
                };
                progress = lookup
                    .resume(answer, PrintWriter::Disabled)
                    .map_err(|e| e.to_string())?;
            }
            RunProgress::FunctionCall(call)
                if call.object_id.is_none() && call.function_name.starts_with(DATA_FN_PREFIX) =>
            {
                data_ops += 1;
                if data_ops > MAX_DATA_OPS_PER_TURN {
                    return Err(format!(
                        "Python script exceeded {MAX_DATA_OPS_PER_TURN} synchronous data.* calls in one turn"
                    ));
                }
                let method = call
                    .function_name
                    .strip_prefix(DATA_FN_PREFIX)
                    .unwrap_or("");
                let outcome = match run_data_builtin(method, &call.args) {
                    Ok(val) => ExtFunctionResult::Return(val),
                    Err(exc) => ExtFunctionResult::Error(exc),
                };
                progress = call
                    .resume(outcome, PrintWriter::Disabled)
                    .map_err(|e| e.to_string())?;
            }
            RunProgress::FunctionCall(call)
                if (call.object_id.is_none() && call.function_name.starts_with(TOOL_FN_PREFIX))
                    || call.object_id == Some(TOOLS_INSTANCE_ID) =>
            {
                let tool_name = if call.object_id == Some(TOOLS_INSTANCE_ID) {
                    call.function_name.clone()
                } else {
                    call.function_name
                        .strip_prefix(TOOL_FN_PREFIX)
                        .unwrap_or("")
                        .to_string()
                };
                if !is_tool_allowed(&allowed_tools, &tool_name) {
                    let exc = MontyException::new(
                        ExcType::AttributeError,
                        Some(format!("unknown tool '{tool_name}' in tools namespace")),
                    );
                    progress = call
                        .resume(ExtFunctionResult::Error(exc), PrintWriter::Disabled)
                        .map_err(|e| e.to_string())?;
                    continue;
                }
                if pending_async.len() >= MAX_BATCH_CALLS {
                    let exc = MontyException::runtime_error(format!(
                        "at most {MAX_BATCH_CALLS} concurrent tool calls may be queued per step; \
                         await them in chunks of {MAX_BATCH_CALLS}, e.g. \
                         `await asyncio.gather(*(tools.<name>(...) for ...))`"
                    ));
                    progress = call
                        .resume(ExtFunctionResult::Error(exc), PrintWriter::Disabled)
                        .map_err(|e| e.to_string())?;
                    continue;
                }
                let arguments = match parse_tool_call_args(&call.args) {
                    Ok(v) => v,
                    Err(msg) => {
                        let exc = MontyException::new(ExcType::TypeError, Some(msg));
                        progress = call
                            .resume(ExtFunctionResult::Error(exc), PrintWriter::Disabled)
                            .map_err(|e| e.to_string())?;
                        continue;
                    }
                };
                pending_async.push((
                    call.call_id,
                    ProposedCall {
                        name: tool_name,
                        arguments,
                    },
                ));
                progress = call
                    .resume_pending(PrintWriter::Disabled)
                    .map_err(|e| e.to_string())?;
            }
            RunProgress::ResolveFutures(waiting) => {
                let wanted_ids = waiting.pending_call_ids();
                let mut calls = Vec::with_capacity(wanted_ids.len());
                let mut awaiting_call_ids = Vec::with_capacity(wanted_ids.len());
                let mut remaining = Vec::new();
                // Preserve script creation order from `pending_async` rather than Monty's
                // internal pending-ID ordering so batches are deterministic across runs.
                for (cid, proposed) in pending_async {
                    if wanted_ids.contains(&cid) {
                        awaiting_call_ids.push(cid);
                        calls.push(proposed);
                    } else {
                        remaining.push((cid, proposed));
                    }
                }
                if let Some(unknown) = wanted_ids.iter().find(|id| !awaiting_call_ids.contains(id))
                {
                    return Err(format!("unknown pending Python future call id {unknown}"));
                }
                if calls.is_empty() {
                    return Err("Python script awaited with no pending tool calls".into());
                }
                if calls.len() > MAX_BATCH_CALLS {
                    return Ok(Response::Error {
                        message: format!(
                            "at most {MAX_BATCH_CALLS} concurrent tool calls may be awaited per step; \
                             split into chunks of {MAX_BATCH_CALLS}"
                        ),
                    });
                }
                let meta = CheckpointMeta {
                    awaiting_call_ids,
                    deferred_calls: remaining,
                };
                let wrapped = RunProgress::ResolveFutures(waiting);
                let snapshot = match encode_checkpoint(&wrapped, &meta)? {
                    Ok(snapshot) => snapshot,
                    Err(message) => return Ok(Response::Error { message }),
                };
                if calls.len() == 1 {
                    let Some(single) = calls.into_iter().next() else {
                        return Err("missing single async call".into());
                    };
                    return Ok(Response::Call {
                        name: single.name,
                        arguments: single.arguments,
                        snapshot,
                    });
                }
                return Ok(Response::Batch { calls, snapshot });
            }
            RunProgress::FunctionCall(ref call)
                if call.object_id.is_none() && call.function_name == "call_tools" =>
            {
                if !pending_async.is_empty() {
                    return Ok(Response::Error {
                        message: "cannot mix call_tools([...]) with unawaited `tools.<name>(...)` calls in one step"
                            .into(),
                    });
                }
                if call.args.args().len() != 1 || call.args.kwargs().len() != 0 {
                    return Err("call_tools requires one list of calls".into());
                }
                let value = to_json(call.args.arg(0).ok_or("missing calls")?)?;
                let calls: Vec<ProposedCall> = serde_json::from_value(value)
                    .map_err(|_| "each call requires only name and arguments".to_string())?;
                if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
                    return Err(format!(
                        "call_tools requires between 1 and {MAX_BATCH_CALLS} calls; split a longer \
                         list into chunks of {MAX_BATCH_CALLS}"
                    ));
                }
                if calls
                    .iter()
                    .any(|c| !is_valid_tool_name(&c.name) || !c.arguments.is_object())
                {
                    return Err("each call requires a bounded name and dict arguments".into());
                }
                let snapshot = match encode_checkpoint(&progress, &CheckpointMeta::default())? {
                    Ok(snapshot) => snapshot,
                    Err(message) => return Ok(Response::Error { message }),
                };
                return Ok(Response::Batch { calls, snapshot });
            }
            RunProgress::FunctionCall(ref call)
                if call.object_id.is_none() && call.function_name == "call_tool" =>
            {
                if !pending_async.is_empty() {
                    return Ok(Response::Error {
                        message: "cannot mix call_tool(...) with unawaited `tools.<name>(...)` calls in one step"
                            .into(),
                    });
                }
                if call.args.args().len() != 2 || call.args.kwargs().len() != 0 {
                    return Err("call_tool requires name and arguments".into());
                }
                let name = call
                    .args
                    .arg(0)
                    .and_then(|v| v.as_str())
                    .ok_or("tool name must be a string")?
                    .to_string();
                if !is_valid_tool_name(&name) {
                    return Err("call_tool requires a valid bounded tool name".into());
                }
                let arguments = to_json(call.args.arg(1).ok_or("missing arguments")?)?;
                if !arguments.is_object() {
                    return Err("tool arguments must be a dict".into());
                }
                let snapshot = match encode_checkpoint(&progress, &CheckpointMeta::default())? {
                    Ok(snapshot) => snapshot,
                    Err(message) => return Ok(Response::Error { message }),
                };
                return Ok(Response::Call {
                    name,
                    arguments,
                    snapshot,
                });
            }
            _ => {
                return Err(
                    "Python host access denied: function or OS capability not found. Call tools via \
                     `await tools.<name>(...)`, `await asyncio.gather(...)`, `call_tool(\"name\", {...})`, \
                     or `call_tools([...])`"
                        .into(),
                );
            }
        }
    }
}

pub fn worker_main(parent: u32) -> std::process::ExitCode {
    // Arm before reading or compiling untrusted input, then close the fork/exec parent-death race.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` only configures the calling thread's parent-death signal.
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
        monty_alloc::set_hard_limit(monty_types::memory_limit_with_headroom(Some(MEMORY), false))
            .map_err(str::to_string)?;
        let mut bytes = Vec::new();
        std::io::stdin()
            .take((MAX_FRAME + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > MAX_FRAME {
            return Err("Python request exceeds byte limit".into());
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
    fn imported_modules_checkpoint_cleanly_across_suspensions() {
        let source = "\
import re
import json
def parse_nums(s):
    return [int(x) for x in re.findall(r'\\d+', s)]
first = call_tool('read_file', {'path': 'a.txt'})
second = call_tool('read_file', {'path': 'b.txt'})
payload = json.loads(second['content'])
{'nums': parse_nums(first['content']), 'tag': payload['tag']}
";
        let Response::Call {
            name,
            arguments,
            snapshot,
        } = evaluate(Request::Start {
            source: source.into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("step 1")
        else {
            panic!("expected first Call");
        };
        assert_eq!(name, "read_file");
        assert_eq!(arguments, json!({"path": "a.txt"}));

        let Response::Call {
            name,
            arguments,
            snapshot,
        } = evaluate(Request::Resume {
            snapshot,
            result: json!({"content": "counts 12 and 34", "is_error": false}),
            tools: vec!["read_file".into()],
        })
        .expect("step 2")
        else {
            panic!("expected second Call");
        };
        assert_eq!(name, "read_file");
        assert_eq!(arguments, json!({"path": "b.txt"}));

        let Response::Complete { value } = evaluate(Request::Resume {
            snapshot,
            result: json!({"content": "{\"tag\": \"ok\"}", "is_error": false}),
            tools: vec!["read_file".into()],
        })
        .expect("step 3") else {
            panic!("expected Complete");
        };
        assert_eq!(value, json!({"nums": [12, 34], "tag": "ok"}));
    }

    #[test]
    fn data_module_lifts_extracts_queries_renders_and_survives_resume() {
        let source = "\
cargo = data.parse('toml', '[package]\\nname = \"bee\"\\n[features]\\nvbash = [\"jq\"]\\n')
raw = await tools.read_file(path='access.log')
rows = data.extract('{ip} {method} {path} {status:int}', raw['text'])
errors = data.query('map(select(.status >= 400))', rows)
md = data.to('md', errors)
shape = data.describe(rows)
piped = data.pipeline('a,b\\n1,2\\n3,4\\n', {'from': 'csv', 'query': 'map(.b) | add'})
{
    'pkg': cargo['package']['name'],
    'errors': errors,
    'md': md,
    'shape': shape,
    'sum': piped['value'],
}
";
        let Response::Call {
            name,
            arguments,
            snapshot,
        } = evaluate(Request::Start {
            source: source.into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("start")
        else {
            panic!("expected Call");
        };
        assert_eq!(name, "read_file");
        assert_eq!(arguments, json!({"path": "access.log"}));

        let Response::Complete { value } = evaluate(Request::Resume {
            snapshot,
            result: json!({
                "ok": true,
                "text": "10.0.0.1 GET /ok 200\n10.0.0.2 POST /admin 403\n10.0.0.3 GET /boom 500\n",
                "content": "",
                "is_error": false
            }),
            tools: vec!["read_file".into()],
        })
        .expect("resume") else {
            panic!("expected Complete");
        };
        assert_eq!(value["pkg"], json!("bee"));
        assert_eq!(value["errors"].as_array().map(Vec::len), Some(2));
        assert!(value["md"].as_str().unwrap_or("").contains("/admin"));
        assert!(value["shape"].as_str().unwrap_or("").contains("array[3]"));
        assert_eq!(value["sum"], json!(6));
    }

    #[test]
    fn tools_namespace_supports_asyncio_gather_dict_or_kwargs_mcp_and_guards() {
        let source = "\
import asyncio
a, b, c = await asyncio.gather(
    tools.read_file(path='a.rs'),
    tools.read_file({'path': 'b.rs'}),
    tools.mcp__linear__list_issues(team='MOON'),
)
[a['content'], b['content'], c['content']]
";
        let Response::Batch { calls, snapshot } = evaluate(Request::Start {
            source: source.into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("gather start") else {
            panic!("expected Batch");
        };
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(calls[0].arguments, json!({"path": "a.rs"}));
        assert_eq!(calls[1].name, "read_file");
        assert_eq!(calls[1].arguments, json!({"path": "b.rs"}));
        assert_eq!(calls[2].name, "mcp__linear__list_issues");
        assert_eq!(calls[2].arguments, json!({"team": "MOON"}));

        let Response::Complete { value } = evaluate(Request::Resume {
            snapshot,
            result: json!([
                {"content": "alpha"},
                {"content": "beta"},
                {"content": "gamma"}
            ]),
            tools: vec!["read_file".into()],
        })
        .expect("gather resume") else {
            panic!("expected Complete");
        };
        assert_eq!(value, json!(["alpha", "beta", "gamma"]));

        // Unawaited tools.<name> fails closed.
        let unawaited = evaluate(Request::Start {
            source: "tools.read_file(path='a.rs')\n1".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("unawaited evaluate");
        assert!(matches!(unawaited, Response::Error { .. }), "{unawaited:?}");

        // Unknown tool in namespace raises AttributeError.
        let unknown = evaluate(Request::Start {
            source: "await tools.nonexistent(x=1)".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        });
        assert!(unknown.is_err(), "{unknown:?}");

        // Exceeding MAX_BATCH_CALLS fails cleanly.
        let too_many = evaluate(Request::Start {
            source:
                "import asyncio\nawait asyncio.gather(*(tools.read_file(n=i) for i in range(5)))"
                    .into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        });
        assert!(too_many.is_err(), "{too_many:?}");

        // Eagerly-started futures awaited sequentially are automatically batched in one round-trip.
        let deferred_src = "\
f1 = tools.read_file(path='first')
f2 = tools.read_file(path='second')
r1 = await f1
r2 = await f2
[r1['content'], r2['content']]
";
        let Response::Batch {
            calls: eager_calls,
            snapshot: s1,
        } = evaluate(Request::Start {
            source: deferred_src.into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("eager batch step 1")
        else {
            panic!("expected Batch for eagerly started futures");
        };
        assert_eq!(eager_calls.len(), 2);
        assert_eq!(eager_calls[0].arguments, json!({"path": "first"}));
        assert_eq!(eager_calls[1].arguments, json!({"path": "second"}));

        let Response::Complete { value } = evaluate(Request::Resume {
            snapshot: s1,
            result: json!([{"content": "ONE"}, {"content": "TWO"}]),
            tools: vec!["read_file".into()],
        })
        .expect("eager batch resume") else {
            panic!("expected Complete");
        };
        assert_eq!(value, json!(["ONE", "TWO"]));
    }

    #[test]
    fn visual_mode_allows_data_but_blocks_tools_namespace() {
        let ok = evaluate(Request::Start {
            source:
                "parsed = data.parse('csv', 'k,v\\na,1\\nb,2\\n')\nrender(text(str(len(parsed))))"
                    .into(),
            inputs: json!({}),
            visual: true,
            tools: vec!["read_file".into()],
        })
        .expect("visual data");
        assert!(matches!(ok, Response::Complete { .. }), "{ok:?}");

        let denied = evaluate(Request::Start {
            source: "await tools.read_file(path='x')".into(),
            inputs: json!({}),
            visual: true,
            tools: vec!["read_file".into()],
        });
        assert!(denied.is_err(), "{denied:?}");
    }

    #[test]
    fn to_json_blocks_shared_reference_dag_blowup() {
        let blowup = evaluate(Request::Start {
            source: "x = [1, 1]\nfor _ in range(25):\n    x = [x, x]\nx".into(),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        });
        let err = blowup.expect_err("exponential DAG blowup must fail cleanly");
        assert!(err.contains("JSON nodes"), "unexpected error: {err}");
    }

    #[test]
    fn call_tool_and_data_options_enforce_strict_validation() {
        for bad_name in ["", "__internal", &"a".repeat(300)] {
            let res = evaluate(Request::Start {
                source: format!("call_tool({bad_name:?}, {{}})"),
                inputs: json!({}),
                visual: false,
                tools: vec![],
            });
            assert!(res.is_err(), "bad tool name `{bad_name}` must fail");
        }

        let bad_query = evaluate(Request::Start {
            source: "data.query('.', {'a': 1}, {'all': 'yes'})".into(),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        });
        assert!(bad_query.is_err(), "non-bool data.query all must fail");

        let bad_pipeline = evaluate(Request::Start {
            source: "data.pipeline('a,b\\n1,2\\n', {'from': 'csv', 'unknown_key': True})".into(),
            inputs: json!({}),
            visual: false,
            tools: vec![],
        });
        assert!(bad_pipeline.is_err(), "unknown data.pipeline key must fail");
    }

    #[test]
    fn checkpoint_resume_validates_metadata_and_tracker_ceiling() {
        let Response::Call { snapshot, .. } = evaluate(Request::Start {
            source: "await tools.read_file(path='a.rs')".into(),
            inputs: json!({}),
            visual: false,
            tools: vec!["read_file".into()],
        })
        .expect("start") else {
            panic!("expected Call");
        };

        // Tamper metadata with mismatched awaiting_call_ids.
        let header_len = CHECKPOINT_MAGIC.len() + 4;
        let orig_meta_len = u32::from_le_bytes(
            snapshot[CHECKPOINT_MAGIC.len()..header_len]
                .try_into()
                .unwrap(),
        ) as usize;
        let dump_bytes = &snapshot[header_len + orig_meta_len..];
        let bad_meta = serde_json::to_vec(&json!({
            "awaiting_call_ids": [9999]
        }))
        .unwrap();
        let mut tampered = Vec::new();
        tampered.extend_from_slice(CHECKPOINT_MAGIC);
        tampered.extend_from_slice(&(bad_meta.len() as u32).to_le_bytes());
        tampered.extend_from_slice(&bad_meta);
        tampered.extend_from_slice(dump_bytes);

        let err = evaluate(Request::Resume {
            snapshot: tampered,
            result: json!({"ok": true}),
            tools: vec!["read_file".into()],
        })
        .expect_err("mismatched awaiting_call_ids must fail");
        assert!(
            err.contains("do not match suspended futures"),
            "unexpected error: {err}"
        );

        // Verify verify_restored_tracker rejects unbounded / looser limits.
        let unbounded = ResourceTracker::new(ResourceLimits::default());
        assert!(verify_restored_tracker(&unbounded, &limits()).is_err());
        let looser_mem = ResourceTracker::new(ResourceLimits {
            max_memory: Some(MEMORY * 2),
            max_feed_duration: Some(Duration::from_secs(1)),
            ..ResourceLimits::default()
        });
        assert!(verify_restored_tracker(&looser_mem, &limits()).is_err());
        let valid = ResourceTracker::new(limits());
        assert!(verify_restored_tracker(&valid, &limits()).is_ok());
    }
}
