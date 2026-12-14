//! Bidirectional stdio RPC bridge and schema-driven CLI builtin adapters for Bash code mode.
//!
//! Connects `bee bashkit-worker` to Bee's **Tool surface** and **Call lifecycle**:
//! - Registers every `EffectClass::codemode_eligible` tool schema as a virtual Bash command with
//!   schema-driven `--key value` coercion, `--json '<obj>'`, `--json -` (heredoc/stdin), local
//!   `--help`, JSON-first `stdout`, `-r` / `--raw` text output, and `--envelope` metadata output.
//! - Registers `bee_call` (dynamic tool dispatch, including `mcp__<server>__<tool>`) and
//!   `bee_batch` (`1..=MAX_BATCH_CALLS` concurrent calls across `Sandbox::parallel_slot`s).
//! - Streams newline-delimited JSON RPC frames over worker stdio while `bashkit` executes in-memory,
//!   letting the harness dispatch every inner call through `call::run_call` or `ToolRegistry`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bashkit::{async_trait, Builtin, BuiltinContext, ExecResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::provider::ToolSchema;
use crate::script::{ProposedCall, MAX_BATCH_CALLS};
use crate::tools::exec::PipedWorker;

use super::{VbashRequest, VbashResponse, MAX_FRAME_BYTES};

/// Envelope sent from the host harness to `bee bashkit-worker` on `stdin` (one JSON line per frame).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostFrame {
    /// Initial frame starting script execution.
    Start {
        request: VbashRequest,
        #[serde(default)]
        tools: Vec<ToolSchema>,
        #[serde(default)]
        mcp_tools: Vec<String>,
    },
    /// Result of the most recent `WorkerFrame::Call` or `WorkerFrame::Batch`.
    Reply { result: Value },
}

/// Envelope emitted by `bee bashkit-worker` on `stdout` (one JSON line per frame).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerFrame {
    /// Script reached a Bee tool builtin and is parked awaiting `HostFrame::Reply`.
    Call { name: String, arguments: Value },
    /// Script invoked `bee_batch` with `1..=MAX_BATCH_CALLS` tool calls.
    Batch { calls: Vec<ProposedCall> },
    /// Script finished (or failed fatally) and captured its post-turn VFS/shell snapshot.
    Complete { response: VbashResponse },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    /// Default: `data` as JSON when present, else `{"ok": true, "text": ...}` JSON.
    JsonData,
    /// `-r` / `--raw`: raw receipt-stripped `text`.
    RawText,
    /// `--envelope`: full codemode `ToolResult` envelope.
    Envelope,
}

pub(crate) enum RpcAction {
    Call { name: String, arguments: Value },
    Batch { calls: Vec<ProposedCall> },
}

pub(crate) struct RpcTicket {
    pub action: RpcAction,
    pub reply_tx: oneshot::Sender<Value>,
}

#[derive(Clone)]
pub(crate) struct RpcBroker {
    tx: mpsc::Sender<RpcTicket>,
}

impl RpcBroker {
    pub(crate) fn new(tx: mpsc::Sender<RpcTicket>) -> Self {
        Self { tx }
    }

    async fn request(&self, action: RpcAction) -> Result<Value, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RpcTicket { action, reply_tx })
            .await
            .map_err(|_| "tool bridge channel closed".to_string())?;
        reply_rx
            .await
            .map_err(|_| "tool bridge reply dropped".to_string())
    }
}

/// Virtual Bash builtin wrapping one registered Bee [`ToolSchema`].
pub(crate) struct ToolBridgeBuiltin {
    schema: Arc<ToolSchema>,
    broker: RpcBroker,
}

impl ToolBridgeBuiltin {
    pub(crate) fn new(schema: ToolSchema, broker: RpcBroker) -> Self {
        Self {
            schema: Arc::new(schema),
            broker,
        }
    }
}

#[async_trait]
impl Builtin for ToolBridgeBuiltin {
    async fn execute(&self, ctx: BuiltinContext<'_>) -> bashkit::Result<ExecResult> {
        let stdin_text = match ctx.stdin {
            Some(s) => Some(
                s.text()
                    .map_err(|_| std::io::Error::other("stdin is not valid UTF-8"))?,
            ),
            None => None,
        };
        let parsed = match parse_tool_cli_args(
            &self.schema.name,
            Some(&self.schema),
            ctx.args,
            stdin_text,
        ) {
            Ok(CliParseOutcome::Help(help)) => return Ok(ExecResult::ok(help)),
            Ok(CliParseOutcome::Invoke { arguments, output }) => (arguments, output),
            Err(msg) => return Ok(ExecResult::err(msg, 2)),
        };

        let reply = match self
            .broker
            .request(RpcAction::Call {
                name: self.schema.name.clone(),
                arguments: parsed.0,
            })
            .await
        {
            Ok(val) => val,
            Err(e) => return Ok(ExecResult::err(format!("{}: {e}\n", self.schema.name), 1)),
        };

        Ok(render_tool_reply(&self.schema.name, &reply, parsed.1))
    }
}

/// `bee_call [-r|--raw|--envelope] <tool_name> [flags...]` — dynamic dispatch for any tool in
/// `Scope` (including `mcp__<server>__<tool>` tools whose schemas are discovered on demand).
pub(crate) struct BeeCallBuiltin {
    schemas: Arc<BTreeMap<String, ToolSchema>>,
    broker: RpcBroker,
}

impl BeeCallBuiltin {
    pub(crate) fn new(schemas: Arc<BTreeMap<String, ToolSchema>>, broker: RpcBroker) -> Self {
        Self { schemas, broker }
    }
}

const BEE_CALL_HELP: &str = "\
Usage: bee_call [-r|--raw|--envelope] <TOOL_NAME> [--key value ... | --json '<obj>' | --json -]

Invoke any Bee or MCP tool available in this session.
  -r, --raw       Print receipt-stripped `.text` directly instead of JSON
      --envelope  Print full ToolResult JSON envelope (`ok`, `data`, `text`, `receipt_id`, ...)
      --json OBJ  Supply tool arguments as a JSON object (use `--json -` to read stdin/heredoc)
";

#[async_trait]
impl Builtin for BeeCallBuiltin {
    async fn execute(&self, ctx: BuiltinContext<'_>) -> bashkit::Result<ExecResult> {
        let mut idx = 0usize;
        let mut pre_output = None;
        while let Some(arg) = ctx.args.get(idx).map(String::as_str) {
            match arg {
                "-h" | "--help" => return Ok(ExecResult::ok(BEE_CALL_HELP.to_string())),
                "-r" | "--raw" => {
                    pre_output = Some(OutputFormat::RawText);
                    idx += 1;
                }
                "--envelope" => {
                    pre_output = Some(OutputFormat::Envelope);
                    idx += 1;
                }
                _ => break,
            }
        }
        let Some(tool_name) = ctx.args.get(idx) else {
            return Ok(ExecResult::err(
                "bee_call: missing tool name (try `bee_call --help`)\n",
                2,
            ));
        };
        let rest = &ctx.args[idx + 1..];
        let stdin_text = match ctx.stdin {
            Some(s) => Some(
                s.text()
                    .map_err(|_| std::io::Error::other("stdin is not valid UTF-8"))?,
            ),
            None => None,
        };
        let schema = self.schemas.get(tool_name.as_str());
        let (arguments, mut output) = match parse_tool_cli_args(tool_name, schema, rest, stdin_text)
        {
            Ok(CliParseOutcome::Help(h)) => return Ok(ExecResult::ok(h)),
            Ok(CliParseOutcome::Invoke { arguments, output }) => (arguments, output),
            Err(msg) => return Ok(ExecResult::err(msg, 2)),
        };
        if let Some(explicit) = pre_output {
            output = explicit;
        }
        let reply = match self
            .broker
            .request(RpcAction::Call {
                name: tool_name.clone(),
                arguments,
            })
            .await
        {
            Ok(val) => val,
            Err(e) => return Ok(ExecResult::err(format!("bee_call ({tool_name}): {e}\n"), 1)),
        };
        Ok(render_tool_reply(tool_name, &reply, output))
    }
}

/// `bee_batch` — execute `1..=MAX_BATCH_CALLS` tool calls atomically (parallel-safe reads overlap
/// across `Sandbox::parallel_slot`s), reading JSONL or a JSON array of `{"name", "arguments"}`
/// from stdin or `$1`.
pub(crate) struct BeeBatchBuiltin {
    broker: RpcBroker,
}

impl BeeBatchBuiltin {
    pub(crate) fn new(broker: RpcBroker) -> Self {
        Self { broker }
    }
}

const BEE_BATCH_HELP: &str = "\
Usage: bee_batch [JSON_ARRAY]
   or: printf '%s\\n' '{\"name\":\"read_file\",\"arguments\":{\"path\":\"a\"}}' ... | bee_batch

Execute 1..=4 Bee tool calls in one batch (parallel-safe reads run concurrently across isolated
sandbox slots). Prints a JSON array of ToolResult envelopes to stdout.
";

#[async_trait]
impl Builtin for BeeBatchBuiltin {
    async fn execute(&self, ctx: BuiltinContext<'_>) -> bashkit::Result<ExecResult> {
        if ctx.args.iter().any(|a| a == "-h" || a == "--help") {
            return Ok(ExecResult::ok(BEE_BATCH_HELP.to_string()));
        }
        let raw = if let Some(first) = ctx.args.first() {
            if first != "-" {
                first.as_str()
            } else {
                let Some(s) = ctx.stdin else {
                    return Ok(ExecResult::err(
                        "bee_batch: expected JSON calls on stdin\n",
                        2,
                    ));
                };
                s.text()
                    .map_err(|_| std::io::Error::other("stdin is not valid UTF-8"))?
            }
        } else {
            let Some(s) = ctx.stdin else {
                return Ok(ExecResult::err(
                    "bee_batch: pass a JSON array or pipe JSONL `{name, arguments}` objects on stdin\n",
                    2,
                ));
            };
            s.text()
                .map_err(|_| std::io::Error::other("stdin is not valid UTF-8"))?
        };

        let calls = match parse_batch_calls(raw) {
            Ok(c) => c,
            Err(msg) => return Ok(ExecResult::err(format!("bee_batch: {msg}\n"), 2)),
        };
        if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
            return Ok(ExecResult::err(
                format!(
                    "bee_batch: batch must contain 1..={MAX_BATCH_CALLS} calls (got {})\n",
                    calls.len()
                ),
                2,
            ));
        }

        let reply = match self.broker.request(RpcAction::Batch { calls }).await {
            Ok(val) => val,
            Err(e) => return Ok(ExecResult::err(format!("bee_batch: {e}\n"), 1)),
        };

        let any_err = reply.as_array().is_some_and(|arr| {
            arr.iter()
                .any(|item| item.get("is_error") == Some(&Value::Bool(true)))
        });
        let mut text = serde_json::to_string_pretty(&reply).unwrap_or_else(|_| "[]".into());
        text.push('\n');
        if any_err {
            Ok(ExecResult {
                stdout: text.into(),
                stderr: "bee_batch: one or more batch tool calls returned an error\n".into(),
                exit_code: 1,
                ..ExecResult::default()
            })
        } else {
            Ok(ExecResult::ok(text))
        }
    }
}

fn parse_batch_calls(raw: &str) -> Result<Vec<ProposedCall>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty batch input".into());
    }
    if trimmed.starts_with('[') {
        return serde_json::from_str::<Vec<ProposedCall>>(trimmed)
            .map_err(|e| format!("invalid batch JSON array: {e}"));
    }
    let mut calls = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let item: ProposedCall = serde_json::from_str(l).map_err(|e| {
            format!(
                "line {}: expected {{\"name\", \"arguments\"}}: {e}",
                idx + 1
            )
        })?;
        calls.push(item);
    }
    Ok(calls)
}

enum CliParseOutcome {
    Help(String),
    Invoke {
        arguments: Value,
        output: OutputFormat,
    },
}

/// Parse CLI flags (`--key val`, `--key=val`, `--flag`, `--no-flag`, `--json`, `-r`/`--raw`,
/// `--envelope`) against an optional JSON Schema into a tool argument object.
fn parse_tool_cli_args(
    tool_name: &str,
    schema: Option<&ToolSchema>,
    args: &[String],
    stdin_text: Option<&str>,
) -> Result<CliParseOutcome, String> {
    let mut output = OutputFormat::JsonData;
    let mut obj = Map::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut end_of_flags = false;
    let mut i = 0usize;

    let props = schema
        .and_then(|s| s.parameters.get("properties"))
        .and_then(Value::as_object);

    while i < args.len() {
        let token = args[i].as_str();
        if !end_of_flags && token == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && (token == "-h" || token == "--help") {
            return Ok(CliParseOutcome::Help(render_tool_help(tool_name, schema)));
        }
        if !end_of_flags && (token == "-r" || token == "--raw") {
            output = OutputFormat::RawText;
            i += 1;
            continue;
        }
        if !end_of_flags && token == "--envelope" {
            output = OutputFormat::Envelope;
            i += 1;
            continue;
        }
        if !end_of_flags && (token == "--json" || token.starts_with("--json=")) {
            let json_src = if token == "--json" {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err(format!(
                        "{tool_name}: --json requires a JSON object or `-`\n"
                    ));
                };
                v.as_str()
            } else {
                &token["--json=".len()..]
            };
            let payload = if json_src == "-" {
                stdin_text.ok_or_else(|| {
                    format!("{tool_name}: `--json -` requires JSON object input on stdin\n")
                })?
            } else {
                json_src
            };
            let parsed: Value = serde_json::from_str(payload)
                .map_err(|e| format!("{tool_name}: invalid --json payload: {e}\n"))?;
            let Some(parsed_map) = parsed.as_object() else {
                return Err(format!(
                    "{tool_name}: --json payload must be a JSON object\n"
                ));
            };
            for (k, v) in parsed_map {
                obj.insert(k.clone(), v.clone());
            }
            i += 1;
            continue;
        }
        if !end_of_flags {
            if let Some(flag_tail) = token.strip_prefix("--") {
                let (raw_key, inline_val) = match flag_tail.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (flag_tail, None),
                };
                if raw_key.is_empty() {
                    return Err(format!("{tool_name}: empty flag name\n"));
                }
                // Handle `--no-<bool_prop>` negation when `<bool_prop>` isn't itself a property name.
                if inline_val.is_none() && resolve_prop_name(raw_key, props).is_none() {
                    if let Some(neg_raw) = raw_key.strip_prefix("no-") {
                        let key = resolve_prop_name(neg_raw, props)
                            .unwrap_or_else(|| neg_raw.replace('-', "_"));
                        obj.insert(key, Value::Bool(false));
                        i += 1;
                        continue;
                    }
                }
                let key =
                    resolve_prop_name(raw_key, props).unwrap_or_else(|| raw_key.replace('-', "_"));
                let prop_schema = props.and_then(|p| p.get(&key));
                let is_bool_prop = prop_schema.is_some_and(schema_accepts_boolean);

                let raw_value = if let Some(v) = inline_val {
                    Some(v)
                } else if is_bool_prop {
                    match args.get(i + 1).map(String::as_str) {
                        Some("true" | "false") => {
                            i += 1;
                            args.get(i).map(String::as_str)
                        }
                        _ => None,
                    }
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        return Err(format!(
                            "{tool_name}: flag `--{raw_key}` requires a value\n"
                        ));
                    };
                    Some(v.as_str())
                };

                let coerced = match raw_value {
                    None => Value::Bool(true),
                    Some(val_str) => coerce_against_schema(tool_name, &key, val_str, prop_schema)?,
                };
                merge_flag_value(&mut obj, key, coerced, prop_schema);
                i += 1;
                continue;
            }
        }
        positional.push(token);
        i += 1;
    }

    if !positional.is_empty() {
        // Convenience: when a tool has a single required string property (e.g. `read_file <path>`,
        // `glob <pattern>`) and that property has not been set via flags yet, bind a single
        // positional argument to it.
        let mut bound_single = false;
        if positional.len() == 1 {
            if let Some(single_key) = single_required_string_prop(schema) {
                if !obj.contains_key(&single_key) {
                    obj.insert(single_key, Value::String(positional[0].to_string()));
                    bound_single = true;
                }
            }
        }
        if !bound_single {
            return Err(format!(
                "{tool_name}: unexpected positional argument '{}' (pass named `--key value` flags or `--json`; try `{tool_name} --help`)\n",
                positional[0]
            ));
        }
    }

    Ok(CliParseOutcome::Invoke {
        arguments: Value::Object(obj),
        output,
    })
}

fn resolve_prop_name(raw_key: &str, props: Option<&Map<String, Value>>) -> Option<String> {
    let props = props?;
    if props.contains_key(raw_key) {
        return Some(raw_key.to_string());
    }
    let snake = raw_key.replace('-', "_");
    if props.contains_key(&snake) {
        return Some(snake);
    }
    None
}

fn single_required_string_prop(schema: Option<&ToolSchema>) -> Option<String> {
    let s = schema?;
    let req = s.parameters.get("required")?.as_array()?;
    if req.len() != 1 {
        return None;
    }
    let key = req[0].as_str()?;
    let prop = s.parameters.get("properties")?.get(key)?;
    if schema_primary_type(prop) == Some("string") {
        Some(key.to_string())
    } else {
        None
    }
}

fn schema_primary_type(prop: &Value) -> Option<&str> {
    if let Some(t) = prop.get("type").and_then(Value::as_str) {
        return Some(t);
    }
    if let Some(arr) = prop.get("type").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if s != "null" {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn schema_accepts_boolean(prop: &Value) -> bool {
    schema_primary_type(prop) == Some("boolean")
}

fn coerce_against_schema(
    tool_name: &str,
    key: &str,
    raw: &str,
    prop_schema: Option<&Value>,
) -> Result<Value, String> {
    let Some(prop) = prop_schema else {
        // Without a schema (e.g. dynamic `bee_call mcp__...`), parse explicit JSON containers and
        // exact booleans/numbers, keeping strings untouched otherwise.
        let trimmed = raw.trim();
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                return Ok(v);
            }
        }
        return Ok(bee_data::infer_scalar(raw));
    };

    match schema_primary_type(prop) {
        Some("string") => Ok(Value::String(raw.to_string())),
        Some("boolean") => match raw.trim() {
            "true" | "1" => Ok(Value::Bool(true)),
            "false" | "0" => Ok(Value::Bool(false)),
            _ => Err(format!(
                "{tool_name}: `--{key}` expects a boolean (`true` or `false`), got '{raw}'\n"
            )),
        },
        Some("integer") => raw
            .trim()
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .map_err(|_| format!("{tool_name}: `--{key}` expects an integer, got '{raw}'\n")),
        Some("number") => {
            let f = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .and_then(serde_json::Number::from_f64)
                .ok_or_else(|| format!("{tool_name}: `--{key}` expects a number, got '{raw}'\n"))?;
            Ok(Value::Number(f))
        }
        Some("array") => {
            let trimmed = raw.trim();
            if trimmed.starts_with('[') {
                serde_json::from_str::<Value>(trimmed)
                    .map_err(|e| format!("{tool_name}: `--{key}` invalid JSON array: {e}\n"))
            } else {
                let item_schema = prop.get("items");
                let item = coerce_against_schema(tool_name, key, raw, item_schema)?;
                Ok(Value::Array(vec![item]))
            }
        }
        Some("object") => serde_json::from_str::<Value>(raw)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| {
                format!("{tool_name}: `--{key}` expects a JSON object string (or pass `--json`)\n")
            }),
        _ => {
            if let Ok(v) = serde_json::from_str::<Value>(raw) {
                Ok(v)
            } else {
                Ok(Value::String(raw.to_string()))
            }
        }
    }
}

fn merge_flag_value(
    obj: &mut Map<String, Value>,
    key: String,
    val: Value,
    prop_schema: Option<&Value>,
) {
    let is_array = prop_schema.and_then(schema_primary_type) == Some("array");
    if is_array {
        if let Some(Value::Array(existing)) = obj.get_mut(&key) {
            if let Value::Array(incoming) = val {
                existing.extend(incoming);
                return;
            }
        }
    }
    obj.insert(key, val);
}

fn render_tool_help(tool_name: &str, schema: Option<&ToolSchema>) -> String {
    let Some(s) = schema else {
        return format!(
            "Usage: {tool_name} [-r|--raw|--envelope] [--key value ... | --json '<obj>' | --json -]\n"
        );
    };
    let mut out = format!("{tool_name} — {}\n\nOptions:\n", s.description);
    out.push_str("  -r, --raw         Emit raw `.text` output instead of JSON\n");
    out.push_str("      --envelope    Emit full ToolResult JSON envelope\n");
    out.push_str("      --json <OBJ>  Pass arguments as JSON object (`--json -` reads stdin)\n");
    if let Some(props) = s.parameters.get("properties").and_then(Value::as_object) {
        let req: std::collections::BTreeSet<&str> = s
            .parameters
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        for k in keys {
            let p = &props[k];
            let ty = schema_primary_type(p).unwrap_or("value");
            let tag = if req.contains(k.as_str()) {
                " (required)"
            } else {
                ""
            };
            let desc = p
                .get("description")
                .and_then(Value::as_str)
                .and_then(|d| d.lines().next())
                .unwrap_or("");
            out.push_str(&format!("      --{k} <{ty}>{tag}  {desc}\n"));
        }
    }
    out
}

fn render_tool_reply(tool_name: &str, reply: &Value, output: OutputFormat) -> ExecResult {
    let is_error = reply
        .get("is_error")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if is_error {
        let msg = reply
            .get("failure")
            .and_then(|f| {
                let m = f.get("message")?.as_str()?;
                match f.get("hint").and_then(Value::as_str) {
                    Some(h) => Some(format!("{m} (hint: {h})")),
                    None => Some(m.to_string()),
                }
            })
            .or_else(|| {
                reply
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("{tool_name}: tool execution failed"));
        let mut stderr = msg;
        if !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        let stdout = if output == OutputFormat::Envelope {
            let mut s = serde_json::to_string(reply).unwrap_or_default();
            s.push('\n');
            s
        } else {
            String::new()
        };
        return ExecResult {
            stdout: stdout.into(),
            stderr: stderr.into(),
            exit_code: 1,
            ..ExecResult::default()
        };
    }

    let mut stdout = match output {
        OutputFormat::RawText => reply
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        OutputFormat::Envelope => serde_json::to_string(reply).unwrap_or_default(),
        OutputFormat::JsonData => match reply.get("data") {
            Some(data) if !data.is_null() => serde_json::to_string(data).unwrap_or_default(),
            _ => {
                let text = reply.get("text").and_then(Value::as_str).unwrap_or("");
                serde_json::to_string(&json!({ "ok": true, "text": text })).unwrap_or_default()
            }
        },
    };
    if !stdout.is_empty() && !stdout.ends_with('\n') {
        stdout.push('\n');
    }
    ExecResult::ok(stdout)
}

pub(crate) async fn read_json_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("worker stdio read failed: {e}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + nl_pos > max_bytes {
                return Err(format!("worker RPC frame exceeds {max_bytes} byte limit"));
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(format!("worker RPC frame exceeds {max_bytes} byte limit"));
        }
        let chunk_len = available.len();
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("invalid UTF-8 in worker RPC frame: {e}"))
}

pub(crate) async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    frame: &T,
) -> Result<(), String> {
    let mut bytes = serde_json::to_vec(frame).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err("worker RPC frame exceeds byte limit".into());
    }
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| format!("worker stdio write failed: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("worker stdio flush failed: {e}"))
}

/// Step yielded by [`VbashDriver::next_step`] to the host harness.
pub enum VbashStep {
    Call { name: String, arguments: Value },
    Batch { calls: Vec<ProposedCall> },
    Complete(VbashResponse),
}

/// Host-side interactive RPC handle driving one `bee bashkit-worker --rpc` execution.
pub struct VbashDriver {
    worker: Option<PipedWorker>,
}

impl VbashDriver {
    pub async fn start(
        mut request: VbashRequest,
        tools: Vec<ToolSchema>,
        mcp_tools: Vec<String>,
        sandbox: &crate::Sandbox,
    ) -> Result<Self, String> {
        let cwd = sandbox.cwd().map(Path::to_path_buf);
        if request.mount_workspace && request.workspace_root.is_none() {
            request.workspace_root = cwd.clone().or_else(|| std::env::current_dir().ok());
        }
        let exe = crate::tools::exec::bee_executable()?;
        let exe_str = exe.to_str().ok_or("worker executable path is not UTF-8")?;
        let mut worker = PipedWorker::spawn(
            sandbox,
            exe_str,
            &[
                "bashkit-worker".into(),
                "--parent".into(),
                std::process::id().to_string(),
                "--rpc".into(),
            ],
            cwd,
        )
        .map_err(|e| format!("failed to spawn bashkit-worker: {e}"))?;

        let start = HostFrame::Start {
            request,
            tools,
            mcp_tools,
        };
        write_json_line(&mut worker.stdin, &start).await?;
        Ok(Self {
            worker: Some(worker),
        })
    }

    pub async fn next_step(&mut self, deadline: Duration) -> Result<VbashStep, String> {
        let Some(worker) = self.worker.as_mut() else {
            return Err("bashkit-worker already finished".into());
        };
        let line_opt = tokio::time::timeout(
            deadline,
            read_json_line(&mut worker.stdout, MAX_FRAME_BYTES),
        )
        .await
        .map_err(|_| "virtual bash worker deadline exceeded".to_string())??;

        let Some(line) = line_opt else {
            return Err("virtual bash worker exited before sending completion frame".into());
        };
        let frame: WorkerFrame = serde_json::from_str(&line)
            .map_err(|e| format!("invalid frame from bashkit-worker: {e}"))?;
        match frame {
            WorkerFrame::Call { name, arguments } => Ok(VbashStep::Call { name, arguments }),
            WorkerFrame::Batch { calls } => Ok(VbashStep::Batch { calls }),
            WorkerFrame::Complete { response } => {
                if let Some(w) = self.worker.take() {
                    let _ = w.finish().await;
                }
                Ok(VbashStep::Complete(response))
            }
        }
    }

    pub async fn send_reply(&mut self, result: Value) -> Result<(), String> {
        let Some(worker) = self.worker.as_mut() else {
            return Err("bashkit-worker is no longer active".into());
        };
        write_json_line(&mut worker.stdin, &HostFrame::Reply { result }).await
    }

    /// Asynchronously kill, reap, and tear down the worker subprocess on timeout, error, or early
    /// termination so `ChildOwner::drop` never blocks the Tokio runtime. Idempotent.
    pub async fn abort(&mut self) {
        if let Some(w) = self.worker.take() {
            let _ = w.finish().await;
        }
    }
}
