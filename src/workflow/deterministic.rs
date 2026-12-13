//! Zero-LLM deterministic stage executor for declarative workflows (MOON-351).
//!
//! **Compile-time guarantee:** This module imports NO [`crate::provider::Model`] and constructs
//! NO LLM provider client. Every `kind = "deterministic"` stage runs either a bounded TypeScript
//! script via PsychoScript (or deprecated legacy Monty Python) or a direct typed `bee` tool
//! invocation inside the stage's attenuated [`Sandbox`], validates its JSON output against
//! `output_schema`, and returns a structured [`DeterministicStageResult`].

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use bee_core::workflow::{check_output_schema, resolve_json_field, StageSpec, StageStatus};
use serde_json::{json, Value};
use thiserror::Error;

use crate::hooks::{self, LoopHook, StepEvent};
use crate::provider::ToolCall;
use crate::sandbox::Sandbox;
use crate::script::{self, Request, Response};
use crate::tools::{ToolRegistry, ToolResult};

use super::validate::{load_stage_script, resolve_stage_language};

/// Default maximum tool calls permitted inside a single deterministic Monty stage.
pub const DEFAULT_STAGE_MAX_CALLS: u32 = 32;
/// Default maximum interpreter resume turns for a deterministic Monty stage.
pub const DEFAULT_STAGE_MAX_RUNS: u32 = 64;
/// Default timeout for a deterministic stage if unspecified (seconds).
pub const DEFAULT_STAGE_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Error)]
pub enum DeterministicError {
    #[error("deterministic stage '{stage}' failed: {detail}")]
    Script { stage: String, detail: String },
    #[error("deterministic stage '{stage}' timed out after {secs}s")]
    Timeout { stage: String, secs: u64 },
    #[error("deterministic stage '{stage}' exceeded tool call budget ({limit})")]
    CallBudget { stage: String, limit: u32 },
    #[error("deterministic stage '{stage}' requested disallowed tool '{tool}'")]
    DisallowedTool { stage: String, tool: String },
    #[error("deterministic stage '{stage}' output failed schema check: {detail}")]
    SchemaViolation { stage: String, detail: String },
}

/// Output of one deterministic stage (or one `foreach` item of a deterministic stage).
#[derive(Debug, Clone)]
pub struct DeterministicStageResult {
    pub status: StageStatus,
    pub output: Value,
    pub tool_calls: u32,
    pub duration_ms: u64,
}

/// Execute a `kind = "deterministic"` stage with **zero LLM calls**.
#[allow(clippy::too_many_arguments)]
pub async fn run_deterministic_stage(
    workflow_name: &str,
    stage_id: &str,
    stage: &StageSpec,
    workflow_dir: &Path,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    deadline: Instant,
) -> Result<DeterministicStageResult, DeterministicError> {
    run_deterministic_stage_with_hooks(
        workflow_name,
        stage_id,
        stage,
        workflow_dir,
        prior_outputs,
        workflow_inputs,
        trigger_payload,
        foreach_item,
        registry,
        sandbox,
        &[],
        deadline,
    )
    .await
}

/// Execute a `kind = "deterministic"` stage with **zero LLM calls**, enforcing configured
/// `BeforeToolCall` and `AfterToolResult` lifecycle hooks on every tool invocation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_deterministic_stage_with_hooks(
    workflow_name: &str,
    stage_id: &str,
    stage: &StageSpec,
    workflow_dir: &Path,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
    deadline: Instant,
) -> Result<DeterministicStageResult, DeterministicError> {
    let started = Instant::now();
    let stage_timeout = stage.timeout_secs.unwrap_or(DEFAULT_STAGE_TIMEOUT_SECS);
    let stage_deadline = deadline.min(started + Duration::from_secs(stage_timeout));

    let (status, output, tool_calls) = if let Some(tool_name) = &stage.tool {
        run_direct_tool(
            stage_id,
            tool_name,
            stage.args.as_ref(),
            prior_outputs,
            workflow_inputs,
            trigger_payload,
            foreach_item,
            registry,
            sandbox,
            hooks,
            stage_deadline,
            stage_timeout,
        )
        .await?
    } else {
        let source = load_stage_script(stage, workflow_dir)
            .map_err(|detail| DeterministicError::Script {
                stage: stage_id.to_string(),
                detail,
            })?
            .ok_or_else(|| DeterministicError::Script {
                stage: stage_id.to_string(),
                detail: "deterministic stage missing script/script_file/tool".into(),
            })?;
        let lang = resolve_stage_language(stage).map_err(|detail| DeterministicError::Script {
            stage: stage_id.to_string(),
            detail,
        })?;
        run_script_stage(
            workflow_name,
            stage_id,
            lang,
            &source,
            stage,
            prior_outputs,
            workflow_inputs,
            trigger_payload,
            foreach_item,
            registry,
            sandbox,
            hooks,
            stage_deadline,
            stage_timeout,
        )
        .await?
    };

    if status == StageStatus::Completed {
        if let Some(schema) = &stage.output_schema {
            check_output_schema(schema, &output).map_err(|detail| {
                DeterministicError::SchemaViolation {
                    stage: stage_id.to_string(),
                    detail,
                }
            })?;
        }
    }

    Ok(DeterministicStageResult {
        status,
        output,
        tool_calls,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

async fn execute_tool_with_hooks(
    stage_id: &str,
    call: &ToolCall,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
    deadline: Instant,
    timeout_secs: u64,
) -> Result<ToolResult, DeterministicError> {
    let remaining_or_timeout = || {
        let now = Instant::now();
        if now >= deadline {
            Err(DeterministicError::Timeout {
                stage: stage_id.to_string(),
                secs: timeout_secs,
            })
        } else {
            Ok(deadline.saturating_duration_since(now))
        }
    };

    if !hooks.is_empty() {
        let remaining = remaining_or_timeout()?;
        let before = tokio::time::timeout(
            remaining,
            hooks::dispatch(hooks, &StepEvent::BeforeToolCall(call)),
        )
        .await
        .map_err(|_| DeterministicError::Timeout {
            stage: stage_id.to_string(),
            secs: timeout_secs,
        })?;
        if let Some(reason) = before.terminate {
            return Err(DeterministicError::Script {
                stage: stage_id.to_string(),
                detail: reason,
            });
        }
        if let Some(reason) = before.deny {
            return Ok(ToolResult::refused_by_hook(&reason));
        }
    }

    let remaining = remaining_or_timeout()?;
    let res = tokio::time::timeout(remaining, registry.execute(call, sandbox))
        .await
        .map_err(|_| DeterministicError::Timeout {
            stage: stage_id.to_string(),
            secs: timeout_secs,
        })?;
    sandbox.settle().await;

    if !hooks.is_empty() {
        let audit = sandbox.drain_audit(None);
        let remaining = remaining_or_timeout()?;
        let after = tokio::time::timeout(
            remaining,
            hooks::dispatch(
                hooks,
                &StepEvent::AfterToolResult {
                    call,
                    result: &res,
                    audit: &audit,
                },
            ),
        )
        .await
        .map_err(|_| DeterministicError::Timeout {
            stage: stage_id.to_string(),
            secs: timeout_secs,
        })?;
        if let Some(reason) = after.terminate.or(after.deny) {
            return Err(DeterministicError::Script {
                stage: stage_id.to_string(),
                detail: reason,
            });
        }
    }

    Ok(res)
}

#[allow(clippy::too_many_arguments)]
async fn run_direct_tool(
    stage_id: &str,
    tool_name: &str,
    raw_args: Option<&Value>,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
    deadline: Instant,
    timeout_secs: u64,
) -> Result<(StageStatus, Value, u32), DeterministicError> {
    if !registry.contains(tool_name) {
        return Err(DeterministicError::DisallowedTool {
            stage: stage_id.to_string(),
            tool: tool_name.to_string(),
        });
    }
    let args = raw_args
        .map(|v| {
            interpolate_value(
                v,
                prior_outputs,
                workflow_inputs,
                trigger_payload,
                foreach_item,
            )
        })
        .unwrap_or_else(|| json!({}));
    let call = ToolCall {
        id: format!("workflow:{stage_id}:tool:1"),
        name: tool_name.to_string(),
        arguments: args,
        signature: None,
    };
    let result = execute_tool_with_hooks(
        stage_id,
        &call,
        registry,
        sandbox,
        hooks,
        deadline,
        timeout_secs,
    )
    .await?;

    let parsed = serde_json::from_str::<Value>(&result.content).unwrap_or_else(|_| {
        json!({
            "content": result.content,
            "is_error": result.is_error,
        })
    });
    let status = if result.is_error {
        StageStatus::Failed
    } else {
        StageStatus::Completed
    };
    Ok((status, parsed, 1))
}

#[allow(clippy::too_many_arguments)]
async fn run_script_stage(
    workflow_name: &str,
    stage_id: &str,
    lang: crate::script::ScriptLanguage,
    source: &str,
    stage: &StageSpec,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
    deadline: Instant,
    timeout_secs: u64,
) -> Result<(StageStatus, Value, u32), DeterministicError> {
    let max_calls = stage.max_calls.unwrap_or(DEFAULT_STAGE_MAX_CALLS);
    let allowed: Vec<String> = stage
        .tools
        .iter()
        .filter(|name| registry.contains(name))
        .cloned()
        .collect();
    let inputs = json!({
        "workflow": workflow_name,
        "stage": stage_id,
        "outputs": prior_outputs,
        "workflow_inputs": workflow_inputs,
        "trigger": trigger_payload.cloned().unwrap_or(Value::Null),
        "item": foreach_item.cloned().unwrap_or(Value::Null),
    });

    let mut request = Request::Start {
        source: source.to_string(),
        inputs,
        visual: false,
        tools: allowed.clone(),
    };
    let mut call_count = 0u32;

    for _run in 0..DEFAULT_STAGE_MAX_RUNS {
        let now = Instant::now();
        if now >= deadline {
            return Err(DeterministicError::Timeout {
                stage: stage_id.to_string(),
                secs: timeout_secs,
            });
        }
        let remaining = deadline.saturating_duration_since(now);
        let response = tokio::time::timeout(remaining, script::execute(lang, request, sandbox))
            .await
            .map_err(|_| DeterministicError::Timeout {
                stage: stage_id.to_string(),
                secs: timeout_secs,
            })?
            .map_err(|detail| DeterministicError::Script {
                stage: stage_id.to_string(),
                detail,
            })?;
        sandbox.settle().await;

        match response {
            Response::Complete { value } => {
                let status = value
                    .get("status")
                    .and_then(Value::as_str)
                    .map(|s| match s {
                        "blocked" => StageStatus::Blocked,
                        "failed" => StageStatus::Failed,
                        _ => StageStatus::Completed,
                    })
                    .unwrap_or(StageStatus::Completed);
                return Ok((status, value, call_count));
            }
            Response::Error { message } => {
                return Err(DeterministicError::Script {
                    stage: stage_id.to_string(),
                    detail: message,
                });
            }
            Response::Call {
                name,
                arguments,
                snapshot,
            } => {
                if !allowed.iter().any(|a| a == &name) || !registry.contains(&name) {
                    return Err(DeterministicError::DisallowedTool {
                        stage: stage_id.to_string(),
                        tool: name,
                    });
                }
                call_count += 1;
                if call_count > max_calls {
                    return Err(DeterministicError::CallBudget {
                        stage: stage_id.to_string(),
                        limit: max_calls,
                    });
                }
                let call = ToolCall {
                    id: format!("workflow:{stage_id}:call:{call_count}"),
                    name,
                    arguments,
                    signature: None,
                };
                let res = execute_tool_with_hooks(
                    stage_id,
                    &call,
                    registry,
                    sandbox,
                    hooks,
                    deadline,
                    timeout_secs,
                )
                .await?;
                let result = crate::tools::runtime::format_codemode_result(&res);
                request = Request::Resume {
                    snapshot,
                    result,
                    tools: allowed.clone(),
                };
            }
            Response::Batch { calls, snapshot } => {
                let mut results = Vec::with_capacity(calls.len());
                for proposed in calls {
                    let name = proposed.name;
                    let arguments = proposed.arguments;
                    if !allowed.iter().any(|a| a == &name) || !registry.contains(&name) {
                        return Err(DeterministicError::DisallowedTool {
                            stage: stage_id.to_string(),
                            tool: name,
                        });
                    }
                    call_count += 1;
                    if call_count > max_calls {
                        return Err(DeterministicError::CallBudget {
                            stage: stage_id.to_string(),
                            limit: max_calls,
                        });
                    }
                    let call = ToolCall {
                        id: format!("workflow:{stage_id}:call:{call_count}"),
                        name,
                        arguments,
                        signature: None,
                    };
                    let res = execute_tool_with_hooks(
                        stage_id,
                        &call,
                        registry,
                        sandbox,
                        hooks,
                        deadline,
                        timeout_secs,
                    )
                    .await?;
                    results.push(crate::tools::runtime::format_codemode_result(&res));
                }
                request = Request::Resume {
                    snapshot,
                    result: Value::Array(results),
                    tools: allowed.clone(),
                };
            }
        }
    }

    Err(DeterministicError::CallBudget {
        stage: stage_id.to_string(),
        limit: DEFAULT_STAGE_MAX_RUNS,
    })
}

/// Interpolate `{{item}}`, `{{input.<name>}}`, `{{trigger.<field>}}`, or `{{stage.field}}`
/// placeholders in direct tool arguments.
///
/// Substitution is single-pass: the template is scanned once, left to right, and a substituted
/// value is never scanned again. A `foreach` item, a trigger payload or an upstream stage output
/// that itself contains `{{input.token}}` therefore reaches the tool as that literal text.
fn interpolate_value(
    value: &Value,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
    foreach_item: Option<&Value>,
) -> Value {
    match value {
        Value::String(s) => {
            // A string that is exactly one placeholder keeps the value's JSON type.
            if s == "{{item}}" {
                return foreach_item.cloned().unwrap_or(Value::Null);
            }
            if s == "{{trigger}}" {
                return trigger_payload.cloned().unwrap_or(Value::Null);
            }
            // Only a lone placeholder: `"{{a.x}} {{b.y}}"` also starts with `{{` and ends with
            // `}}`, and must not be read as one key `a.x}} {{b.y`.
            if let Some(inner) = s
                .strip_prefix("{{")
                .and_then(|v| v.strip_suffix("}}"))
                .filter(|inner| !inner.contains("{{") && !inner.contains("}}"))
            {
                let key = inner.trim();
                if let Some(resolved) =
                    resolve_placeholder(key, prior_outputs, workflow_inputs, trigger_payload)
                {
                    return resolved;
                }
            }
            Value::String(interpolate_inline_placeholders(
                s,
                prior_outputs,
                workflow_inputs,
                trigger_payload,
                foreach_item,
            ))
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| {
                    interpolate_value(
                        v,
                        prior_outputs,
                        workflow_inputs,
                        trigger_payload,
                        foreach_item,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        interpolate_value(
                            v,
                            prior_outputs,
                            workflow_inputs,
                            trigger_payload,
                            foreach_item,
                        ),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn value_to_inline_string(v: &Value) -> String {
    match v {
        Value::String(t) => t.clone(),
        other => other.to_string(),
    }
}

fn resolve_placeholder(
    key: &str,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
) -> Option<Value> {
    if key == "trigger" {
        return trigger_payload.cloned();
    }
    if let Some(input_path) = key.strip_prefix("input.") {
        if let Some((name, rest)) = input_path.split_once('.') {
            return workflow_inputs
                .get(name)
                .and_then(|v| resolve_json_field(v, rest))
                .cloned();
        }
        return workflow_inputs.get(input_path).cloned();
    }
    if let Some(trig_path) = key.strip_prefix("trigger.") {
        return trigger_payload
            .and_then(|v| resolve_json_field(v, trig_path))
            .cloned();
    }
    if let Some((stage, field)) = key.split_once('.') {
        if let Some(out) = prior_outputs.get(stage) {
            return resolve_json_field(out, field).cloned();
        }
    }
    None
}

/// Render the placeholders inside a larger string in one left-to-right pass. Each `{{...}}` of the
/// template is resolved against the template text only; what it expands to is appended to the
/// output and never re-scanned. A `{{` with another `{{` before its `}}` is literal text.
fn interpolate_inline_placeholders(
    input: &str,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_payload: Option<&Value>,
    foreach_item: Option<&Value>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(first_open) = rest.find("{{") {
        let Some(close) = rest[first_open + 2..].find("}}") else {
            break;
        };
        let close = first_open + 2 + close;
        // The placeholder is the innermost one: the last `{{` before the closing `}}`. Braces
        // ahead of it are literal text, so `{{{item}}}` is `{`, the item, `}`.
        let open = first_open + rest[first_open..close].rfind("{{").unwrap_or(0);
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let close = close - open - 2;
        let raw_key = &after_open[..close];
        // `{{item}}` is matched exactly, as before; other keys are trimmed.
        let resolved = if raw_key == "item" {
            foreach_item.cloned()
        } else {
            resolve_placeholder(
                raw_key.trim(),
                prior_outputs,
                workflow_inputs,
                trigger_payload,
            )
        };
        match resolved {
            Some(val) => out.push_str(&value_to_inline_string(&val)),
            None => {
                out.push_str("{{");
                out.push_str(raw_key);
                out.push_str("}}");
            }
        }
        rest = &after_open[close + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs() -> BTreeMap<String, Value> {
        BTreeMap::from([("token".to_string(), json!("SECRET"))])
    }

    #[test]
    fn a_foreach_item_containing_a_placeholder_is_not_expanded() {
        // The item is an upstream agent's output: it must reach the tool as literal text, never
        // as the value of the input it names.
        let item = json!("{{input.token}}");
        let args = json!({ "command": "echo {{item}} for {{input.token}}" });
        let out = interpolate_value(&args, &BTreeMap::new(), &inputs(), None, Some(&item));
        assert_eq!(out["command"], "echo {{input.token}} for SECRET");
    }

    #[test]
    fn substituted_values_are_never_rescanned_at_any_site() {
        let prior = BTreeMap::from([(
            "scan".to_string(),
            json!({ "note": "{{input.token}} {{item}} {{trigger.id}}" }),
        )]);
        let trigger = json!({ "id": "{{input.token}}", "body": "{{scan.note}}" });
        let wf_inputs = BTreeMap::from([
            ("token".to_string(), json!("SECRET")),
            ("echo".to_string(), json!("{{trigger.id}} {{item}}")),
        ]);
        let item = json!("ITEM");
        let render = |template: &str| -> String {
            match interpolate_value(
                &json!(template),
                &prior,
                &wf_inputs,
                Some(&trigger),
                Some(&item),
            ) {
                Value::String(s) => s,
                other => panic!("expected a string, got {other}"),
            }
        };
        // Stage output, trigger payload and input values each carry placeholders of the others.
        assert_eq!(
            render("a {{scan.note}} b"),
            "a {{input.token}} {{item}} {{trigger.id}} b"
        );
        assert_eq!(render("a {{trigger.id}} b"), "a {{input.token}} b");
        assert_eq!(render("a {{trigger.body}} b"), "a {{scan.note}} b");
        assert_eq!(render("a {{input.echo}} b"), "a {{trigger.id}} {{item}} b");
        // The template's own placeholders still all resolve, in one pass.
        assert_eq!(
            render("{{item}}/{{input.token}}/{{trigger.id}}"),
            "ITEM/SECRET/{{input.token}}"
        );
        // Unknown placeholders and an unclosed one are left as written.
        assert_eq!(render("x {{nope.field}} {{item"), "x {{nope.field}} {{item");
    }

    #[test]
    fn a_literal_brace_pair_before_a_placeholder_does_not_swallow_it() {
        let item = json!("ITEM");
        let render = |template: &str| {
            interpolate_value(
                &json!(template),
                &BTreeMap::new(),
                &inputs(),
                None,
                Some(&item),
            )
        };
        // The innermost `{{...}}` is the placeholder; the braces around it are literal.
        assert_eq!(render("{{{item}}}"), "{ITEM}");
        assert_eq!(render("a {{ {{item}} }} b"), "a {{ ITEM }} b");
        assert_eq!(render("{{x {{input.token}}"), "{{x SECRET");
        assert_eq!(render("{{{{input.token}}}}"), "{{SECRET}}");
        // Still one pass: an expansion that itself holds a placeholder is not expanded.
        let echo = json!("{{input.token}}");
        let out = interpolate_value(
            &json!("{{{item}}}"),
            &BTreeMap::new(),
            &inputs(),
            None,
            Some(&echo),
        );
        assert_eq!(out, "{{{input.token}}}");
    }

    #[test]
    fn two_placeholders_are_not_read_as_one_whole_string_key() {
        // An upstream output crafted so the text between the outer braces resolves as a path.
        let prior = BTreeMap::from([
            (
                "a".to_string(),
                json!({ "x": "AX", "x}} {{b": { "y": "CRAFTED" } }),
            ),
            ("b".to_string(), json!({ "y": "BY" })),
        ]);
        let out = interpolate_value(
            &json!("{{a.x}} {{b.y}}"),
            &prior,
            &BTreeMap::new(),
            None,
            None,
        );
        assert_eq!(out, "AX BY");
    }

    #[test]
    fn a_whole_string_placeholder_keeps_its_json_type() {
        let item = json!({ "path": "{{input.token}}" });
        let out = interpolate_value(
            &json!({ "it": "{{item}}", "tok": "{{input.token}}" }),
            &BTreeMap::new(),
            &inputs(),
            None,
            Some(&item),
        );
        assert_eq!(out["it"], json!({ "path": "{{input.token}}" }));
        assert_eq!(out["tok"], "SECRET");
    }
}
