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

use crate::provider::ToolCall;
use crate::sandbox::Sandbox;
use crate::script::{self, Request, Response};
use crate::tools::ToolRegistry;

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
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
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
            foreach_item,
            registry,
            sandbox,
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
            foreach_item,
            registry,
            sandbox,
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

#[allow(clippy::too_many_arguments)]
async fn run_direct_tool(
    stage_id: &str,
    tool_name: &str,
    raw_args: Option<&Value>,
    prior_outputs: &BTreeMap<String, Value>,
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    deadline: Instant,
    timeout_secs: u64,
) -> Result<(StageStatus, Value, u32), DeterministicError> {
    if !registry.contains(tool_name) {
        return Err(DeterministicError::DisallowedTool {
            stage: stage_id.to_string(),
            tool: tool_name.to_string(),
        });
    }
    let now = Instant::now();
    if now >= deadline {
        return Err(DeterministicError::Timeout {
            stage: stage_id.to_string(),
            secs: timeout_secs,
        });
    }
    let args = raw_args
        .map(|v| interpolate_value(v, prior_outputs, foreach_item))
        .unwrap_or_else(|| json!({}));
    let call = ToolCall {
        id: format!("workflow:{stage_id}:tool:1"),
        name: tool_name.to_string(),
        arguments: args,
        signature: None,
    };
    let remaining = deadline.saturating_duration_since(now);
    let result = tokio::time::timeout(remaining, registry.execute(&call, sandbox))
        .await
        .map_err(|_| DeterministicError::Timeout {
            stage: stage_id.to_string(),
            secs: timeout_secs,
        })?;
    sandbox.settle().await;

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
    foreach_item: Option<&Value>,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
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
                let remaining = deadline.saturating_duration_since(Instant::now());
                let res = tokio::time::timeout(remaining, registry.execute(&call, sandbox))
                    .await
                    .map_err(|_| DeterministicError::Timeout {
                        stage: stage_id.to_string(),
                        secs: timeout_secs,
                    })?;
                sandbox.settle().await;
                let result = json!({
                    "content": res.content,
                    "is_error": res.is_error,
                });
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
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let res = tokio::time::timeout(remaining, registry.execute(&call, sandbox))
                        .await
                        .map_err(|_| DeterministicError::Timeout {
                            stage: stage_id.to_string(),
                            secs: timeout_secs,
                        })?;
                    sandbox.settle().await;
                    results.push(json!({
                        "content": res.content,
                        "is_error": res.is_error,
                    }));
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

/// Interpolate simple `{{item}}` or `{{stage.field}}` placeholders in direct tool arguments.
fn interpolate_value(
    value: &Value,
    prior_outputs: &BTreeMap<String, Value>,
    foreach_item: Option<&Value>,
) -> Value {
    match value {
        Value::String(s) => {
            if s == "{{item}}" {
                return foreach_item.cloned().unwrap_or(Value::Null);
            }
            if let Some(inner) = s.strip_prefix("{{").and_then(|v| v.strip_suffix("}}")) {
                let key = inner.trim();
                if let Some((stage, field)) = key.split_once('.') {
                    if let Some(out) = prior_outputs.get(stage) {
                        if let Some(resolved) = resolve_json_field(out, field) {
                            return resolved.clone();
                        }
                    }
                }
            }
            let mut rendered = s.clone();
            if let Some(item) = foreach_item {
                let item_str = match item {
                    Value::String(t) => t.clone(),
                    other => other.to_string(),
                };
                rendered = rendered.replace("{{item}}", &item_str);
            }
            Value::String(rendered)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| interpolate_value(v, prior_outputs, foreach_item))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), interpolate_value(v, prior_outputs, foreach_item)))
                .collect(),
        ),
        other => other.clone(),
    }
}
