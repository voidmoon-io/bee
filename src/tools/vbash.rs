//! First-class virtual Bash sandbox & code-mode tool (`vbash`, `.scratch/data-and-vbash`).
//!
//! Combines:
//! 1. Pure-Rust virtual Bash (`bashkit`, 200+ coreutils + `jq`/`yq`) in a confined
//!    `bee bashkit-worker` child process with zero external `exec.allow` binaries.
//! 2. Persistent in-memory `/scratch` & `/tmp` VFS snapshotted across turns, plus an optional
//!    read-only `/workspace` mount (auto-disabled when session receipt evidence is active so reads
//!    go through receipted `read_file` / `source_read` builtins).
//! 3. `bee-data` structured pipeline builtins (`from`, `extract`, `to`).
//! 4. Direct CLI builtins for every `EffectClass::codemode_eligible` tool on Bee's **Tool surface**
//!    (plus `bee_call` and `bee_batch`), streaming `HostCall`s back through Bee's **Call lifecycle**
//!    and `ToolRegistry` (`MAX_CALLS`, `Scope`, receipts, `IdempotencyCache`, `ParallelSlot`,
//!    untrusted `Provenance` tainting, and reactive escalation).

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::provider::{Provenance, ToolCall, ToolSchema};
use crate::sandbox::Sandbox;
use crate::script::MAX_BATCH_CALLS;
use crate::tools::codemode::{merge_provenance, InMemoryBudget, Scope, MAX_CALLS};
use crate::tools::runtime::{format_codemode_result, EffectClass, ToolFailure};
use crate::tools::{Tool, ToolRegistry, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;
use crate::vbash::bridge::{VbashDriver, VbashStep};
use crate::vbash::{VbashRequest, VbashResponse, MAX_EXEC_TIMEOUT_MS, MAX_SCRIPT_BYTES};

pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
pub const MAX_TIMEOUT_SECS: u64 = MAX_EXEC_TIMEOUT_MS / 1000;

/// Placeholder `Tool` registered under `"vbash"`. Actual execution is routed through
/// [`ToolRegistry`] and [`crate::call::run_call`] so inner tool calls pass through Bee's
/// **Call lifecycle**, hooks, receipts, parallel slots, and escalation.
pub struct VbashTool;

#[async_trait::async_trait]
impl Tool for VbashTool {
    fn name(&self) -> &'static str {
        "vbash"
    }

    fn schema(&self) -> ToolSchema {
        build_schema(&[], &[])
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    fn call_timeout(&self, arguments: &Value, base: Duration) -> Duration {
        let requested = arguments
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS);
        // Outlast the script's own deadline plus worker/IPC teardown slack.
        Duration::from_secs(requested.saturating_add(5)).max(base)
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolFailure::unavailable(
            "vbash must be invoked through ToolRegistry or the call lifecycle",
            None,
        )
        .into_tool_result()
    }
}

/// Build the live `vbash` schema advertised to the model, listing available Bee tool builtins,
/// `from`/`extract`/`to` data lifters, and `bee_batch`.
pub fn build_schema(catalog: &[ToolSchema], mcp_servers: &[String]) -> ToolSchema {
    let mcp_note = if mcp_servers.is_empty() {
        String::new()
    } else {
        format!(
            " MCP servers available (call `mcp__<server>__<tool> --key val` or `bee_call mcp__<server>__<tool> --json '<obj>'`; inspect schemas with `mcp_list_tools` / `mcp_describe_tool`): {}.",
            mcp_servers.join(", ")
        )
    };
    let cli_catalog = render_cli_catalog(catalog);
    ToolSchema {
        name: "vbash".into(),
        description: format!(
            "Run a stateful virtual Bash script (`bashkit`) inside a confined worker with 200+ pure-Rust Unix utilities (`jq`, `yq`, `rg`, `grep`, `awk`, `sed`, `diff`, `find`, `xargs`), persistent `/scratch` and `/tmp` VFS across turns, read-only `/workspace` (when mounted), structured data lifters (`from`, `extract`, `to`), and direct CLI commands for Bee's granted tools. \
Structured data builtins: `from <auto|json|jsonl|yaml|toml|csv|tsv|dotenv|table|logfmt|kv|headers|rg|diff|http|url|jwt|lines> [file]`, `extract [-r] '<pattern>' [file]` (`{{field}}` / `{{field:int|float|bool|json|rest}}`), and `to <md|table|csv|tsv|yaml|toml|dotenv|kv|lines|json|json_pretty|jsonl> [file]`. \
Bee tool builtins emit JSON to stdout by default (pipe straight to `jq` or `to md`), or raw `.text` with `-r` / `--raw` (`read_file -r src/lib.rs | head`); pass multiline or nested arguments safely via `--json - <<'EOF'`. \
Use `bee_batch` (stdin JSONL `{{\"name\",\"arguments\"}}` or JSON array) to run 1–{MAX_BATCH_CALLS} parallel-safe read tools concurrently. At most {MAX_CALLS} inner tool calls per `vbash` invocation.{mcp_note}\n\n```sh\n{cli_catalog}\n```"
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "maxLength": MAX_SCRIPT_BYTES,
                    "description": "POSIX Bash script to execute in the virtual environment."
                },
                "cwd": {
                    "type": "string",
                    "description": "Optional virtual working directory (e.g. `/workspace` or `/scratch`)."
                },
                "timeout_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_TIMEOUT_SECS,
                    "description": format!("Execution deadline in seconds (default {DEFAULT_TIMEOUT_SECS}, max {MAX_TIMEOUT_SECS}).")
                },
                "reset": {
                    "type": "boolean",
                    "description": "Discard prior session `/scratch` VFS and shell variables before running."
                },
                "mount_workspace": {
                    "type": "boolean",
                    "description": "Set to false to disable the read-only `/workspace` mount (cannot enable when session evidence receipts are active)."
                },
                "parse": {
                    "type": "string",
                    "description": "Optional structured lifter applied to script stdout on exit 0 to populate `.data`."
                },
                "extract": {
                    "type": "string",
                    "description": "Optional `{field:type}` template extracting typed records from script stdout on exit 0."
                },
                "query": {
                    "type": "string",
                    "description": "Optional jq filter applied to lifted/extracted script stdout."
                },
                "format": {
                    "type": "string",
                    "description": "Optional output format (`md`, `table`, `csv`, `yaml`, `toml`, `json`, `jsonl`, ...) for projected stdout."
                }
            },
            "required": ["command"],
            "additionalProperties": false
        }),
    }
}

fn render_cli_catalog(tools: &[ToolSchema]) -> String {
    let mut out = String::from(
        "# Built-in structured pipeline commands:\n\
         #   from <fmt> [file] | extract '<tpl>' [file] | jq '<expr>' | to <fmt>\n\
         #   bee_call [-r|--envelope] <tool> [--key val | --json -]\n\
         #   bee_batch <<'EOF' ... EOF  # 1..=4 concurrent calls\n",
    );
    for tool in tools {
        if matches!(
            tool.name.as_str(),
            "from" | "extract" | "to" | "bash" | "vbash"
        ) {
            continue;
        }
        let flags = render_cli_flags(&tool.parameters);
        let summary = tool
            .description
            .lines()
            .next()
            .unwrap_or("")
            .split_once(". ")
            .map(|(h, _)| h)
            .unwrap_or_else(|| tool.description.lines().next().unwrap_or(""))
            .trim();
        let short = if summary.chars().count() > 80 {
            let mut s: String = summary.chars().take(77).collect();
            s.push_str("...");
            s
        } else {
            summary.to_string()
        };
        if flags.is_empty() {
            out.push_str(&format!("{}  # {short}\n", tool.name));
        } else {
            out.push_str(&format!("{} {flags}  # {short}\n", tool.name));
        }
    }
    out.trim_end().to_string()
}

fn render_cli_flags(params: &Value) -> String {
    let Some(props) = params.get("properties").and_then(Value::as_object) else {
        return "[--json '<obj>']".into();
    };
    if props.is_empty() {
        return String::new();
    }
    let required: std::collections::BTreeSet<&str> = params
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut keys: Vec<&String> = props.keys().collect();
    keys.sort();
    let mut parts = Vec::with_capacity(keys.len());
    for k in keys {
        let p = &props[k];
        let ty = p
            .get("type")
            .and_then(|v| {
                v.as_str().or_else(|| {
                    v.as_array()
                        .and_then(|arr| arr.iter().filter_map(Value::as_str).find(|s| *s != "null"))
                })
            })
            .unwrap_or("val");
        if required.contains(k.as_str()) {
            parts.push(format!("--{k} <{ty}>"));
        } else if ty == "boolean" {
            parts.push(format!("[--{k}]"));
        } else {
            parts.push(format!("[--{k} <{ty}>]"));
        }
    }
    parts.join(" ")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVbashArgs {
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    mount_workspace: Option<bool>,
    #[serde(default)]
    parse: Option<String>,
    #[serde(default)]
    extract: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

pub struct ParsedVbashArgs {
    pub request: VbashRequest,
    pub reset: bool,
    pub timeout: Duration,
    pub pipeline: Option<bee_data::PipelineSpec>,
}

pub fn parse_args(
    raw: &Value,
    allow_mount_workspace: bool,
) -> Result<ParsedVbashArgs, ToolFailure> {
    let args: RawVbashArgs = serde_json::from_value(raw.clone())
        .map_err(|e| ToolFailure::invalid_args("vbash", e.to_string()))?;
    if args.command.trim().is_empty() || args.command.len() > MAX_SCRIPT_BYTES {
        return Err(ToolFailure::invalid_args(
            "vbash",
            format!("requires non-empty `command` (at most {MAX_SCRIPT_BYTES} bytes)"),
        ));
    }
    if let Some(ref cwd) = args.cwd {
        if cwd.trim().is_empty() || cwd.contains('\0') {
            return Err(ToolFailure::invalid_args(
                "vbash",
                "`cwd` must be a non-empty path without NUL bytes",
            ));
        }
    }
    let mount_workspace = match args.mount_workspace {
        Some(true) if !allow_mount_workspace => {
            return Err(ToolFailure::not_granted(
                "vbash: cannot mount `/workspace` while session evidence receipts are active",
                Some(
                    "Read workspace files via receipted `read_file` or `source_read` builtins, \
                     or omit `mount_workspace` to run in `/scratch`."
                        .into(),
                ),
            ));
        }
        Some(v) => v,
        None => allow_mount_workspace,
    };
    let secs = args
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let timeout = Duration::from_secs(secs);

    let pipeline = if args.parse.is_some()
        || args.extract.is_some()
        || args.query.is_some()
        || args.format.is_some()
    {
        let limits = bee_data::DataLimits::default();
        let from = args
            .parse
            .as_deref()
            .map(bee_data::LiftFormat::parse)
            .transpose()
            .map_err(|e| ToolFailure::invalid_args("vbash", e.to_string()).with_hint(e.hint()))?;
        let to = args
            .format
            .as_deref()
            .map(bee_data::RenderFormat::parse)
            .transpose()
            .map_err(|e| ToolFailure::invalid_args("vbash", e.to_string()).with_hint(e.hint()))?;
        if let Some(pat) = args.extract.as_deref() {
            bee_data::validate_extract_pattern(pat, &bee_data::ExtractOptions::default(), &limits)
                .map_err(|e| {
                    ToolFailure::invalid_args("vbash", e.to_string()).with_hint(e.hint())
                })?;
        }
        if let Some(q) = args.query.as_deref() {
            bee_data::validate_query(q, &limits).map_err(|e| {
                ToolFailure::invalid_args("vbash", e.to_string()).with_hint(e.hint())
            })?;
        }
        Some(bee_data::PipelineSpec {
            from,
            extract: args.extract,
            query: args.query,
            to,
            ..bee_data::PipelineSpec::default()
        })
    } else {
        None
    };

    let mut request = VbashRequest::new(args.command);
    request.mount_workspace = mount_workspace;
    request.cwd = args.cwd;
    request.timeout_ms = Some(secs * 1000);

    Ok(ParsedVbashArgs {
        request,
        reset: args.reset,
        timeout,
        pipeline,
    })
}

/// Convert a completed [`VbashResponse`] into a [`ToolResult`], saving the updated session
/// snapshot on `registry` and applying any post-script `bee-data` lifting/projection.
pub fn finalize_response(
    registry: &ToolRegistry,
    resp: VbashResponse,
    pipeline: Option<&bee_data::PipelineSpec>,
    taint: Provenance,
) -> ToolResult {
    if let Some(err) = resp.error {
        let mut out =
            ToolFailure::execution_failed(format!("vbash: {err}"), true).into_tool_result();
        out.provenance = taint;
        return out;
    }

    if let Some(snap) = resp.snapshot {
        registry.set_vbash_snapshot(Some(snap));
    }

    let mut stdout_text = resp.stdout;
    let mut structured_data = None;

    if let Some(spec) = pipeline {
        if resp.exit_code == 0 {
            if resp.stdout_truncated {
                let mut out = ToolFailure::execution_failed(
                    "vbash: cannot parse truncated script stdout",
                    true,
                )
                .with_hint("Reduce stdout volume inside the script before applying `parse`, `extract`, or `query`.")
                .into_tool_result();
                out.provenance = taint;
                return out;
            }
            let limits = bee_data::DataLimits {
                max_input_bytes: DEFAULT_OUTPUT_CAP.max(64 * 1024),
                max_output_bytes: DEFAULT_OUTPUT_CAP.max(64 * 1024),
                ..bee_data::DataLimits::default()
            };
            match bee_data::run_pipeline(&stdout_text, spec, &limits) {
                Ok(pipe_out) => {
                    if let Some(rendered) = pipe_out.rendered {
                        stdout_text = rendered;
                    } else if spec.query.is_some() || spec.extract.is_some() {
                        stdout_text = serde_json::to_string_pretty(&pipe_out.value)
                            .unwrap_or_else(|_| stdout_text.clone());
                    }
                    structured_data = Some(pipe_out.value);
                }
                Err(data_err) => {
                    let hint = data_err.hint();
                    let mut out = ToolFailure::execution_failed(format!("vbash: {data_err}"), true)
                        .with_hint(hint)
                        .into_tool_result();
                    out.provenance = taint;
                    return out;
                }
            }
        }
    }

    let mut text = stdout_text;
    if !resp.stderr.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("[stderr]\n");
        text.push_str(&resp.stderr);
    }
    if resp.exit_code != 0 {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("[exit code: {}]", resp.exit_code));
    }

    let mut result = crate::transcript::tool_result_from_output(
        text,
        Some(resp.exit_code),
        resp.exit_code != 0,
        DEFAULT_OUTPUT_CAP,
    );
    if structured_data.is_some() {
        result.data = structured_data;
    }
    if resp.stdout_truncated || resp.stderr_truncated {
        result.truncated = true;
    }
    result.provenance = taint;
    result
}

/// Prepare a [`VbashDriver`] from `arguments` and `registry`'s active snapshot & tool catalog.
pub(crate) async fn start_driver(
    registry: &ToolRegistry,
    arguments: &Value,
    sandbox: &Sandbox,
) -> Result<(VbashDriver, ParsedVbashArgs, Scope, Provenance), ToolFailure> {
    let default_mount = !registry.records_evidence_receipts();
    let mut parsed = parse_args(arguments, default_mount)?;
    if parsed.reset {
        registry.set_vbash_snapshot(None);
    } else {
        parsed.request.snapshot = registry.vbash_snapshot();
    }
    // When `/workspace` is mounted, direct reads inspect repository files inside the worker scope,
    // so the result floor starts at `Provenance::Child`; in pure-scratch mode it starts at
    // `Provenance::Harness` and elevates on any untrusted inner tool call.
    let initial_taint = if parsed.request.mount_workspace {
        Provenance::Child
    } else {
        Provenance::Harness
    };
    let scope = Scope::codemode();
    let catalog = registry.codemode_catalog();
    let mcp_tools = registry.mcp_tool_names();
    let driver = VbashDriver::start(parsed.request.clone(), catalog, mcp_tools, sandbox)
        .await
        .map_err(|msg| ToolFailure::execution_failed(format!("vbash: {msg}"), true))?;
    Ok((driver, parsed, scope, initial_taint))
}

/// Execute `vbash` directly through [`ToolRegistry`] (unit tests and direct registry callers;
/// episode/REPL turns route through [`crate::call::run_call`] for full hook & escalation lifecycle).
pub(crate) fn execute_in_memory<'a>(
    registry: &'a ToolRegistry,
    arguments: Value,
    sandbox: &'a Sandbox,
) -> Pin<Box<dyn Future<Output = ToolResult> + Send + 'a>> {
    Box::pin(async move {
        let (mut driver, parsed, scope, mut taint) =
            match start_driver(registry, &arguments, sandbox).await {
                Ok(quad) => quad,
                Err(fail) => return fail.into_tool_result(),
            };

        let deadline = Instant::now() + parsed.timeout + Duration::from_secs(3);
        let mut budget = InMemoryBudget::new();

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                driver.abort().await;
                let mut out = ToolFailure::execution_failed(
                    format!("vbash timed out after {}s", parsed.timeout.as_secs()),
                    true,
                )
                .into_tool_result();
                out.provenance = taint;
                return out;
            }
            let step = match driver.next_step(remaining).await {
                Ok(s) => s,
                Err(msg) => {
                    driver.abort().await;
                    let mut out = ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                        .into_tool_result();
                    out.provenance = taint;
                    return out;
                }
            };

            match step {
                VbashStep::Complete(resp) => {
                    return finalize_response(registry, resp, parsed.pipeline.as_ref(), taint);
                }
                VbashStep::Call { name, arguments } => {
                    let res = dispatch_vbash_guest_call(
                        registry,
                        &scope,
                        &name,
                        arguments,
                        sandbox,
                        &mut budget,
                        &mut taint,
                    )
                    .await;
                    if let Err(msg) = driver.send_reply(format_codemode_result(&res)).await {
                        driver.abort().await;
                        let mut out = ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                            .into_tool_result();
                        out.provenance = taint;
                        return out;
                    }
                }
                VbashStep::Batch { calls } => {
                    if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
                        let err_res = if budget.calls >= MAX_CALLS {
                            ToolFailure::precondition(
                                format!("vbash inner tool-call budget exhausted (max {MAX_CALLS})"),
                                "Batch fewer tool calls or process data inside `/scratch` with `jq` / `from` / `to`.",
                            )
                            .into_tool_result()
                        } else {
                            budget.calls += 1;
                            ToolFailure::invalid_args(
                                "bee_batch",
                                format!("batch must contain 1..={MAX_BATCH_CALLS} tool calls"),
                            )
                            .into_tool_result()
                        };
                        if let Err(msg) = driver
                            .send_reply(Value::Array(vec![format_codemode_result(&err_res)]))
                            .await
                        {
                            driver.abort().await;
                            let mut out =
                                ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                                    .into_tool_result();
                            out.provenance = taint;
                            return out;
                        }
                        continue;
                    }
                    let results = dispatch_vbash_guest_batch(
                        registry,
                        &scope,
                        &calls,
                        sandbox,
                        &mut budget,
                        &mut taint,
                    )
                    .await;
                    if let Err(msg) = driver.send_reply(Value::Array(results)).await {
                        driver.abort().await;
                        let mut out = ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                            .into_tool_result();
                        out.provenance = taint;
                        return out;
                    }
                }
            }
        }
    })
}

fn is_vbash_allowed(registry: &ToolRegistry, scope: &Scope, name: &str) -> bool {
    name != "vbash" && name != "codemode" && scope.allows(registry, name)
}

fn is_vbash_parallel_eligible(registry: &ToolRegistry, scope: &Scope, name: &str) -> bool {
    is_vbash_allowed(registry, scope, name)
        && !registry.is_script_tool(name)
        && crate::call::can_parallelize_name(registry, name)
}

async fn dispatch_vbash_guest_call(
    registry: &ToolRegistry,
    scope: &Scope,
    name: &str,
    arguments: Value,
    sandbox: &Sandbox,
    budget: &mut InMemoryBudget,
    taint: &mut Provenance,
) -> ToolResult {
    if budget.calls >= MAX_CALLS {
        return ToolFailure::precondition(
            format!("vbash inner tool-call budget exhausted (max {MAX_CALLS})"),
            "Batch fewer tool calls or process data inside `/scratch` with `jq` / `from` / `to`.",
        )
        .into_tool_result();
    }
    budget.calls += 1;

    if !is_vbash_allowed(registry, scope, name) {
        return ToolFailure::not_granted(
            format!("tool '{name}' is not available inside vbash"),
            Some("Inspect the available tool commands in the vbash schema.".into()),
        )
        .into_tool_result();
    }
    let call = ToolCall {
        id: format!("vbash-c{}", budget.calls),
        name: name.to_string(),
        arguments,
        signature: None,
    };
    let res = registry.execute(&call, sandbox).await;
    merge_provenance(taint, &res.provenance);
    res
}

async fn dispatch_vbash_guest_batch(
    registry: &ToolRegistry,
    scope: &Scope,
    calls: &[crate::script::ProposedCall],
    sandbox: &Sandbox,
    budget: &mut InMemoryBudget,
    taint: &mut Provenance,
) -> Vec<Value> {
    let mut results = Vec::with_capacity(calls.len());
    let mut i = 0usize;
    while i < calls.len() {
        let remaining_budget = MAX_CALLS.saturating_sub(budget.calls) as usize;
        let par_run = if remaining_budget >= 2
            && is_vbash_parallel_eligible(registry, scope, &calls[i].name)
        {
            calls[i..]
                .iter()
                .take_while(|p| is_vbash_parallel_eligible(registry, scope, &p.name))
                .count()
                .min(crate::call::MAX_PARALLEL_TOOLS)
                .min(remaining_budget)
        } else {
            0
        };

        if par_run >= 2 {
            enum SlotEntry {
                Done(Box<ToolResult>),
                Admitted {
                    call: ToolCall,
                    slot: crate::sandbox::ParallelSlot,
                },
            }
            let mut entries = Vec::with_capacity(par_run);
            for proposed in &calls[i..i + par_run] {
                budget.calls += 1;
                let call_id = format!("vbash-c{}", budget.calls);
                let call = ToolCall {
                    id: call_id.clone(),
                    name: proposed.name.clone(),
                    arguments: proposed.arguments.clone(),
                    signature: None,
                };
                let ctx = crate::sandbox::CallContext {
                    call_id,
                    turn: 0,
                    origin: crate::sandbox::CallOrigin::Tool,
                };
                match sandbox.parallel_slot(ctx) {
                    Ok(slot) => entries.push(SlotEntry::Admitted { call, slot }),
                    Err(e) => entries.push(SlotEntry::Done(Box::new(ToolResult::error(format!(
                        "{}: {e}",
                        proposed.name
                    ))))),
                }
            }
            let futs: Vec<_> = entries
                .iter()
                .filter_map(|entry| match entry {
                    SlotEntry::Admitted { call, slot } => {
                        Some(registry.execute(call, &slot.sandbox))
                    }
                    SlotEntry::Done(_) => None,
                })
                .collect();
            let par_results = futures_util::future::join_all(futs).await;
            let mut par_iter = par_results.into_iter();
            for entry in &mut entries {
                let res = match entry {
                    SlotEntry::Admitted { slot, .. } => {
                        slot.cleanup();
                        par_iter.next().expect("one result per admitted slot")
                    }
                    SlotEntry::Done(r) => (**r).clone(),
                };
                merge_provenance(taint, &res.provenance);
                results.push(format_codemode_result(&res));
            }
            i += par_run;
            continue;
        }

        let proposed = &calls[i];
        let res = dispatch_vbash_guest_call(
            registry,
            scope,
            &proposed.name,
            proposed.arguments.clone(),
            sandbox,
            budget,
            taint,
        )
        .await;
        results.push(format_codemode_result(&res));
        i += 1;
    }
    results
}
