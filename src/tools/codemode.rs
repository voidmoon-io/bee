//! First-class TypeScript codemode tool (PsychoScript primary, Monty Python deprecated).
//!
//! Shared between regular interactive/headless sessions (`ToolRegistry` in-memory suspend/resume)
//! and durable sessions (`src/session/driver/codemode.rs` SQLite-checkpointed suspend/resume):
//! - Both expose the exact same TypeScript-first schema and compact `.d.ts` `tools` catalog
//!   derived dynamically from [`EffectClass::codemode_eligible`].
//! - Both deliver structured typed tool results (`ok`, `data`, `changed`, `next_cursor`,
//!   `failure`, receipt-stripped `content`) so scripts never scrape receipt banners or prose.
//! - Both enforce identical depth (`MAX_DEPTH`), invocation (`MAX_RUNS`), inner-call (`MAX_CALLS`),
//!   and untrusted provenance propagation bounds.

use std::future::Future;
use std::pin::Pin;

use serde_json::{json, Value};

use crate::provider::{Provenance, ToolCall, ToolSchema};
use crate::sandbox::Sandbox;
use crate::script::{self, Request, Response, ScriptLanguage, MAX_BATCH_CALLS};
use crate::tools::runtime::{format_codemode_result, EffectClass, ToolFailure};
use crate::tools::{Tool, ToolRegistry, ToolResult};

pub const MAX_SOURCE_BYTES: usize = 32 * 1024;
pub const MAX_INPUTS_BYTES: usize = 8 * 1024;
pub const MAX_RUNS: u32 = 64;
pub const MAX_CALLS: u32 = 32;
pub const MAX_DEPTH: usize = 4;

/// Placeholder `Tool` registered under `"codemode"`. Actual execution is routed through
/// [`ToolRegistry`] so inner tool calls share the registry, sandbox, receipts, and idempotency
/// cache without reference cycles, and durable sessions intercept `"codemode"` for SQLite
/// checkpointing.
pub struct CodemodeTool;

#[async_trait::async_trait]
impl Tool for CodemodeTool {
    fn name(&self) -> &'static str {
        "codemode"
    }

    fn schema(&self) -> ToolSchema {
        build_schema(&[], &[])
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolFailure::unavailable(
            "codemode must be invoked through ToolRegistry or the durable driver",
            None,
        )
        .into_tool_result()
    }
}

/// Build the live `codemode` schema advertised to the model, embedding compact TypeScript
/// declarations for every `EffectClass`-eligible tool currently registered in `registry`.
pub fn build_schema(catalog: &[ToolSchema], mcp_servers: &[String]) -> ToolSchema {
    let mcp_note = if mcp_servers.is_empty() {
        String::new()
    } else {
        format!(
            " MCP servers available (call via tools.mcp__<server>__<tool>(args) or call_tool; inspect schemas on demand with tools.mcp_list_tools / tools.mcp_describe_tool): {}.",
            mcp_servers.join(", ")
        )
    };
    let ts_decls = script::render_ts_catalog(catalog);
    ToolSchema {
        name: "codemode".into(),
        description: format!(
            "Run a bounded TypeScript script (PsychoScript, default) to batch, filter, and chain tool calls inside a confined zero-ambient VM (no host I/O, network, clock, or randomness). \
Use `await tools.<name>(args)` or `await call_tool(name, args)` — every call returns a structured `ToolResult` (`{{ ok, text, content, data?, is_error, changed?, next_cursor?, exit_code?, receipt_id?, provenance?, failure? }}`), where `text` has any matching receipt banner stripped, `content` is raw model output, and `data` carries typed structured payloads when available. \
Use `await Promise.all([tools.a(...), tools.b(...)])` or `await call_tools([{{ name, arguments }}, ...])` to admit 1–{MAX_BATCH_CALLS} calls atomically in one step. \
For more, await them in chunks: `const out = []; for (let i = 0; i < paths.length; i += {MAX_BATCH_CALLS}) out.push(...await Promise.all(paths.slice(i, i + {MAX_BATCH_CALLS}).map(path => tools.read_file({{ path }}))));`. \
`return <value>` finishes the script with a JSON-serializable result. Nested `codemode` calls work up to {MAX_DEPTH} levels. \
Shared limits across all levels: at most {MAX_CALLS} inner calls and {MAX_RUNS} VM invocations. \
`language` defaults to `\"ts\"` (`\"typescript\"`/`\"js\"` aliases); pass `language: \"python\"` explicitly for Python scripts (Monty 1.7, opt-in via `--features legacy-python`), which support `await tools.<name>(...)` (dict or kwargs), `await asyncio.gather(...)`, synchronous `data.parse`/`lift`/`extract`/`query`/`to`/`describe`/`pipeline`, and legacy sync `call_tool(\"name\", {{...}})` / `call_tools([...])`.{mcp_note}\n\n```ts\n{ts_decls}\n```"
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "source": {
                    "type": "string",
                    "maxLength": MAX_SOURCE_BYTES,
                    "description": "TypeScript (default) or legacy Python script body. In TypeScript, use top-level `await` and `return <value>`."
                },
                "inputs": {
                    "type": "object",
                    "description": "Optional JSON object bound as `inputs` in the script (at most 8 KiB)."
                },
                "language": {
                    "type": "string",
                    "enum": ["ts", "typescript", "js", "python"],
                    "description": "Script language. Defaults to \"ts\" (TypeScript via PsychoScript). \"python\" is deprecated."
                }
            },
            "required": ["source"],
            "additionalProperties": false
        }),
    }
}

/// Validate and parse `codemode` arguments (`source`, `inputs`, `language`).
pub struct ParsedCodemodeArgs {
    pub source: String,
    pub inputs: Value,
    pub language: ScriptLanguage,
}

pub fn parse_args(args: &Value) -> Result<ParsedCodemodeArgs, ToolFailure> {
    let Some(source) = args
        .get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= MAX_SOURCE_BYTES)
    else {
        return Err(ToolFailure::invalid_args(
            "codemode",
            format!("requires non-empty string `source` (at most {MAX_SOURCE_BYTES} bytes)"),
        ));
    };
    let inputs = args.get("inputs").cloned().unwrap_or_else(|| json!({}));
    if !inputs.is_object() {
        return Err(ToolFailure::invalid_args(
            "codemode",
            "`inputs` must be a JSON object",
        ));
    }
    let inputs_len = serde_json::to_vec(&inputs)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if inputs_len > MAX_INPUTS_BYTES {
        return Err(ToolFailure::invalid_args(
            "codemode",
            format!("`inputs` exceeds {MAX_INPUTS_BYTES} bytes"),
        ));
    }
    let language = ScriptLanguage::parse(args.get("language").and_then(Value::as_str))
        .map_err(|msg| ToolFailure::invalid_args("codemode", msg))?;
    Ok(ParsedCodemodeArgs {
        source: source.to_string(),
        inputs,
        language,
    })
}

/// Shared execution budget across a root `codemode` call and any nested `codemode` calls.
pub(crate) struct InMemoryBudget {
    pub(crate) runs: u32,
    pub(crate) calls: u32,
}

impl InMemoryBudget {
    pub(crate) fn new() -> Self {
        Self { runs: 0, calls: 0 }
    }
}

/// What a running script may call: every codemode-eligible tool for `codemode`, or a plugin's
/// `uses` (minus scripts) for a plugin.
pub(crate) struct Scope {
    pub plugin: Option<std::sync::Arc<crate::plugins::Plugin>>,
}

impl Scope {
    pub(crate) fn codemode() -> Self {
        Self { plugin: None }
    }

    /// The tool names the guest's `tools` namespace declares.
    pub(crate) fn tools(&self, registry: &ToolRegistry) -> Vec<String> {
        match &self.plugin {
            None => registry
                .codemode_catalog()
                .into_iter()
                .map(|s| s.name)
                .collect(),
            Some(p) => p
                .uses
                .iter()
                .filter(|u| self.allows(registry, u))
                .cloned()
                .collect(),
        }
    }

    /// Whether the script may call `name`. A plugin may call only its `uses`, never a script.
    pub(crate) fn allows(&self, registry: &ToolRegistry, name: &str) -> bool {
        match &self.plugin {
            None if name == "codemode" => true,
            None => registry.is_codemode_callable(name),
            Some(p) => {
                p.uses.iter().any(|u| u == name)
                    && registry.is_codemode_callable(name)
                    && !registry.is_script_tool(name)
            }
        }
    }

    /// The provenance a result starts from: a project plugin is never more trusted than `Child`.
    pub(crate) fn floor(&self) -> Provenance {
        self.plugin
            .as_ref()
            .map_or(Provenance::Harness, |p| p.floor())
    }

    /// What to call the script in errors: `codemode` or the plugin's name.
    pub(crate) fn label(&self) -> &str {
        self.plugin.as_ref().map_or("codemode", |p| p.name.as_str())
    }

    pub(crate) fn not_allowed(&self, name: &str) -> ToolFailure {
        match &self.plugin {
            None => ToolFailure::not_granted(
                format!("tool '{name}' is not available inside codemode"),
                Some(
                    "Inspect the `tools` declaration in the codemode schema for available tools."
                        .into(),
                ),
            ),
            Some(p) => ToolFailure::not_granted(
                format!(
                    "plugin `{}` may not call '{name}': it is not in the manifest's `uses`, or this session does not offer it",
                    p.name
                ),
                Some(match p.origin {
                    crate::plugins::Origin::Agent => format!(
                        "Call tool_create again for `{}` with it in `uses` (it must be a tool you \
                         can call from codemode).",
                        p.name
                    ),
                    _ => format!(
                        "Add it to `uses` in {}/tool.toml, and enable it in the session.",
                        p.dir.display()
                    ),
                }),
            ),
        }
    }
}

/// The provenance floor of a call to `name`, before its script starts: a project plugin's errors
/// can quote its manifest, so they are never more trusted than its results.
pub(crate) fn floor_for(registry: &ToolRegistry, name: &str) -> Provenance {
    registry
        .plugin(name)
        .map_or(Provenance::Harness, |p| p.floor())
}

/// The script and scope for a call to `name`: `codemode` parses its arguments; a plugin runs its
/// own script with the arguments as `inputs`, after checking them against its schema.
pub(crate) fn script_start(
    registry: &ToolRegistry,
    name: &str,
    arguments: &Value,
) -> Result<(ParsedCodemodeArgs, Scope), ToolFailure> {
    script_start_for(
        registry.plugin(name).filter(|p| p.is_script()),
        name,
        arguments,
    )
}

/// [`script_start`] for an explicit plugin (`None` is `codemode`): how `tool_create` runs a draft's
/// test inputs without registering it first.
pub(crate) fn script_start_for(
    plugin: Option<std::sync::Arc<crate::plugins::Plugin>>,
    name: &str,
    arguments: &Value,
) -> Result<(ParsedCodemodeArgs, Scope), ToolFailure> {
    let Some(plugin) = plugin else {
        return Ok((parse_args(arguments)?, Scope::codemode()));
    };
    let empty = json!({});
    let arguments = if arguments.is_null() {
        &empty
    } else {
        arguments
    };
    crate::plugins::check(&plugin.parameters, arguments, "arguments")
        .map_err(|m| ToolFailure::invalid_args(name, m))?;
    let size = serde_json::to_vec(arguments).map_or(usize::MAX, |b| b.len());
    if size > MAX_INPUTS_BYTES {
        return Err(ToolFailure::invalid_args(
            name,
            format!("arguments exceed {MAX_INPUTS_BYTES} bytes"),
        ));
    }
    let parsed = ParsedCodemodeArgs {
        source: plugin.source.clone(),
        inputs: arguments.clone(),
        language: ScriptLanguage::TypeScript,
    };
    Ok((
        parsed,
        Scope {
            plugin: Some(plugin),
        },
    ))
}

/// The result of a script that returned `value`. `codemode` reports a status envelope; a plugin
/// reports its value as a tool would, after checking it against any `output_schema`.
pub(crate) fn completed_result(
    language: ScriptLanguage,
    scope: &Scope,
    value: Value,
) -> ToolResult {
    if let Some(p) = &scope.plugin {
        if let Some(schema) = &p.output_schema {
            if let Err(m) = crate::plugins::check(schema, &value, "result") {
                return ToolFailure::execution_failed(
                    format!(
                        "plugin `{}` returned a value its output_schema rejects: {m}",
                        p.name
                    ),
                    false,
                )
                .into_tool_result();
            }
        }
        let text = match &value {
            Value::String(t) => t.clone(),
            other => serde_json::to_string_pretty(other).unwrap_or_default(),
        };
        let mut out = ToolResult::ok(text);
        out.data = Some(value);
        return out;
    }
    let mut payload = json!({
        "status": "completed",
        "language": language.label(),
        "value": value,
    });
    if language.is_deprecated() {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "deprecation_warning".into(),
                Value::String("Python codemode is deprecated; prefer TypeScript (default).".into()),
            );
        }
    }
    let summary = serde_json::to_string(&payload).unwrap_or_default();
    let mut out = ToolResult::ok(summary);
    out.data = Some(value);
    out
}

fn provenance_rank(p: &Provenance) -> u8 {
    match p {
        Provenance::Harness => 0,
        Provenance::Child => 1,
        Provenance::Remote { .. } => 2,
    }
}

pub fn merge_provenance(target: &mut Provenance, incoming: &Provenance) {
    if provenance_rank(incoming) > provenance_rank(target) {
        *target = incoming.clone();
    }
}

/// Execute `codemode` in-memory for non-durable sessions (`bee repl`, `bee run`, `bee acp`).
pub(crate) async fn execute_in_memory(
    registry: &ToolRegistry,
    name: &str,
    arguments: Value,
    sandbox: &Sandbox,
) -> ToolResult {
    let mut budget = InMemoryBudget { runs: 0, calls: 0 };
    let timeout = registry
        .plugin(name)
        .and_then(|p| p.timeout_secs)
        .map(std::time::Duration::from_secs);
    let run = execute_in_memory_level(registry, name, arguments, sandbox, 1, &mut budget);
    match timeout {
        Some(t) => tokio::time::timeout(t, run).await.unwrap_or_else(|_| {
            let mut out = ToolFailure::execution_failed(
                format!("plugin `{name}` timed out after {}s", t.as_secs()),
                true,
            )
            .into_tool_result();
            out.provenance = floor_for(registry, name);
            out
        }),
        None => run.await,
    }
}

fn execute_in_memory_level<'a>(
    registry: &'a ToolRegistry,
    name: &'a str,
    arguments: Value,
    sandbox: &'a Sandbox,
    depth: usize,
    budget: &'a mut InMemoryBudget,
) -> Pin<Box<dyn Future<Output = ToolResult> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DEPTH {
            return ToolFailure::precondition(
                format!("codemode nesting depth exceeded (max {MAX_DEPTH})"),
                "Flatten nested codemode calls into a single script.",
            )
            .into_tool_result();
        }
        let (parsed, scope) = match script_start(registry, name, &arguments) {
            Ok(p) => p,
            Err(fail) => {
                let mut out = fail.into_tool_result();
                out.provenance = floor_for(registry, name);
                return out;
            }
        };
        let mut request = Request::Start {
            source: parsed.source,
            inputs: parsed.inputs,
            visual: false,
            tools: scope.tools(registry),
        };
        let mut taint = scope.floor();

        loop {
            if budget.runs >= MAX_RUNS {
                let mut out = ToolFailure::precondition(
                    format!("codemode VM invocation budget exhausted (max {MAX_RUNS})"),
                    "Batch tool calls with Promise.all or reduce script round-trips.",
                )
                .into_tool_result();
                out.provenance = taint;
                return out;
            }
            budget.runs += 1;

            let response = match script::execute(parsed.language, request, sandbox).await {
                Ok(resp) => resp,
                Err(msg) => {
                    let mut out =
                        ToolFailure::execution_failed(format!("{}: {msg}", scope.label()), true)
                            .into_tool_result();
                    out.provenance = taint;
                    return out;
                }
            };

            match response {
                Response::Complete { value } => {
                    let mut out = completed_result(parsed.language, &scope, value);
                    out.provenance = taint;
                    return out;
                }
                Response::Error { message } => {
                    let mut out = ToolFailure::execution_failed(
                        format!("{}: {message}", scope.label()),
                        true,
                    )
                    .into_tool_result();
                    out.provenance = taint;
                    return out;
                }
                Response::Call {
                    name,
                    arguments,
                    snapshot,
                } => {
                    let res = dispatch_guest_call(
                        registry, &scope, &name, arguments, sandbox, depth, budget, &mut taint,
                    )
                    .await;
                    let tools = scope.tools(registry);
                    request = Request::Resume {
                        snapshot,
                        result: format_codemode_result(&res),
                        tools,
                    };
                }
                Response::Batch { calls, snapshot } => {
                    if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
                        let mut out = ToolFailure::invalid_args(
                            "codemode",
                            format!("batch must contain 1..={MAX_BATCH_CALLS} tool calls"),
                        )
                        .into_tool_result();
                        out.provenance = taint;
                        return out;
                    }
                    let mut results = Vec::with_capacity(calls.len());
                    let mut i = 0usize;
                    while i < calls.len() {
                        let remaining_budget = MAX_CALLS.saturating_sub(budget.calls) as usize;
                        let par_run = if remaining_budget >= 2
                            && is_in_memory_parallel_eligible(registry, &scope, &calls[i].name)
                        {
                            calls[i..]
                                .iter()
                                .take_while(|p| {
                                    is_in_memory_parallel_eligible(registry, &scope, &p.name)
                                })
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
                                let call_id = format!("codemode-d{depth}-c{}", budget.calls);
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
                                    Err(e) => entries.push(SlotEntry::Done(Box::new(
                                        ToolResult::error(format!("{}: {e}", proposed.name)),
                                    ))),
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
                                merge_provenance(&mut taint, &res.provenance);
                                results.push(format_codemode_result(&res));
                            }
                            i += par_run;
                            continue;
                        }

                        let proposed = &calls[i];
                        let res = dispatch_guest_call(
                            registry,
                            &scope,
                            &proposed.name,
                            proposed.arguments.clone(),
                            sandbox,
                            depth,
                            budget,
                            &mut taint,
                        )
                        .await;
                        results.push(format_codemode_result(&res));
                        i += 1;
                    }
                    let tools = scope.tools(registry);
                    request = Request::Resume {
                        snapshot,
                        result: Value::Array(results),
                        tools,
                    };
                }
            }
        }
    })
}

fn is_in_memory_parallel_eligible(registry: &ToolRegistry, scope: &Scope, name: &str) -> bool {
    !registry.is_script_tool(name)
        && scope.allows(registry, name)
        && crate::call::can_parallelize_name(registry, name)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_guest_call(
    registry: &ToolRegistry,
    scope: &Scope,
    name: &str,
    arguments: Value,
    sandbox: &Sandbox,
    depth: usize,
    budget: &mut InMemoryBudget,
    taint: &mut Provenance,
) -> ToolResult {
    if budget.calls >= MAX_CALLS {
        return ToolFailure::precondition(
            format!("codemode inner tool-call budget exhausted (max {MAX_CALLS})"),
            "Narrow the script scope or batch fewer calls.",
        )
        .into_tool_result();
    }
    budget.calls += 1;

    if !scope.allows(registry, name) {
        return scope.not_allowed(name).into_tool_result();
    }
    if registry.is_script_tool(name) {
        // `codemode` or a plugin: the nested script shares this one's budget and depth.
        let run = execute_in_memory_level(registry, name, arguments, sandbox, depth + 1, budget);
        let limit = registry
            .plugin(name)
            .and_then(|p| p.timeout_secs)
            .map(std::time::Duration::from_secs);
        let res = match limit {
            Some(t) => tokio::time::timeout(t, run).await.unwrap_or_else(|_| {
                let mut out = ToolFailure::execution_failed(
                    format!("plugin `{name}` timed out after {}s", t.as_secs()),
                    true,
                )
                .into_tool_result();
                out.provenance = floor_for(registry, name);
                out
            }),
            None => run.await,
        };
        merge_provenance(taint, &res.provenance);
        return res;
    }

    let call = ToolCall {
        id: format!("codemode-d{depth}-c{}", budget.calls),
        name: name.to_string(),
        arguments,
        signature: None,
    };
    let res = registry.execute(&call, sandbox).await;
    merge_provenance(taint, &res.provenance);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::runtime::{ToolContext, TypedOutput, TypedTool, TypedToolAdapter};
    use serde::{Deserialize, Serialize};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EchoInput {
        value: String,
    }

    #[derive(Serialize)]
    struct EchoOutput {
        upper: String,
        calls: usize,
    }

    struct EchoAppendTool {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl TypedTool for EchoAppendTool {
        type Input = EchoInput;
        type Output = EchoOutput;

        fn name(&self) -> &'static str {
            "echo_append"
        }

        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: "echo_append".into(),
                description: "Append an uppercased value idempotently.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": { "value": { "type": "string" } },
                    "required": ["value"]
                }),
            }
        }

        fn effect_class(&self) -> EffectClass {
            EffectClass::IdempotentAppend
        }

        fn idempotency_key(&self, input: &Self::Input) -> Option<String> {
            Some(input.value.clone())
        }

        async fn execute(
            &self,
            input: Self::Input,
            _ctx: &ToolContext,
            _sandbox: &Sandbox,
        ) -> Result<TypedOutput<Self::Output>, ToolFailure> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let upper = input.value.to_uppercase();
            Ok(TypedOutput::ok(
                EchoOutput {
                    upper: upper.clone(),
                    calls: n,
                },
                format!("echoed {upper}"),
            )
            .with_changed(true))
        }
    }

    #[test]
    fn codemode_schema_uses_compact_ts_declarations_and_excludes_session_control() {
        let registry = crate::tools::registry_for(
            &[
                "read_file".into(),
                "search".into(),
                "codemode".into(),
                "finish".into(),
                "ask_user".into(),
            ],
            None,
        );
        let schema = registry
            .schemas()
            .into_iter()
            .find(|s| s.name == "codemode")
            .expect("codemode schema advertised");
        assert!(schema.description.contains("read_file("));
        assert!(schema.description.contains("search("));
        assert!(!schema.description.contains("finish("));
        assert!(!schema.description.contains("ask_user("));
        assert!(!schema.description.contains("codemode("));
    }

    #[tokio::test]
    async fn typed_tool_adapter_deduplicates_idempotent_append_calls() {
        let counter = Arc::new(AtomicUsize::new(0));
        let registry = ToolRegistry::new().with(Box::new(TypedToolAdapter(EchoAppendTool {
            calls: Arc::clone(&counter),
        })));
        let sandbox = Sandbox::host(Vec::new());
        let call = ToolCall {
            id: "c1".into(),
            name: "echo_append".into(),
            arguments: json!({ "value": "hello" }),
            signature: None,
        };
        let first = registry.execute(&call, &sandbox).await;
        assert!(!first.is_error);
        assert_eq!(first.changed, Some(true));
        assert_eq!(first.data, Some(json!({ "upper": "HELLO", "calls": 1 })));

        // Identical repeat hits central IdempotencyCache without re-executing the tool.
        let second = registry.execute(&call, &sandbox).await;
        assert!(!second.is_error);
        assert_eq!(second.changed, Some(false));
        assert_eq!(second.data, Some(json!({ "upper": "HELLO", "calls": 1 })));
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        // Invalid args produce uniform ToolFailure metadata.
        let bad = ToolCall {
            id: "c2".into(),
            name: "echo_append".into(),
            arguments: json!({ "wrong": 1 }),
            signature: None,
        };
        let err = registry.execute(&bad, &sandbox).await;
        assert!(err.is_error);
        let failure = err.failure.expect("typed ToolFailure attached");
        assert_eq!(failure.kind, crate::tools::ToolFailureKind::InvalidArgs);
        assert!(failure.retryable);
    }

    #[test]
    fn parse_args_defaults_to_ts_and_requires_explicit_python_flag() {
        let ts = parse_args(&json!({
            "source": "const r = await tools.read_file({ path: 'a' }); return r.text;"
        }))
        .expect("ts parses");
        assert_eq!(ts.language, ScriptLanguage::TypeScript);
        assert!(!ts.language.is_deprecated());

        // Even Python-looking source defaults to TS unless `language: "python"` is explicit (H2/H3).
        let unflagged = parse_args(&json!({
            "source": "a = call_tool('bash', {'command': 'ls; pwd'})"
        }))
        .expect("defaults to ts");
        assert_eq!(unflagged.language, ScriptLanguage::TypeScript);

        let explicit_py = parse_args(&json!({
            "source": "a = call_tool('read_file', {'path': 'a'})\na['content']",
            "language": "python"
        }))
        .expect("explicit python parses");
        assert_eq!(explicit_py.language, ScriptLanguage::Python);
        assert!(explicit_py.language.is_deprecated());
    }
}
