//! Zero-LLM deterministic `codemode` probe runner (MOON-344).
//!
//! **Compile-time guarantee:** This module imports NO [`crate::provider::Model`] and constructs
//! NO LLM provider client. Every probe tick runs strictly deterministic bounded TypeScript in
//! `bee psychoscript-worker` against read-only
//! and registered MCP tools, returning a structured [`ProbeVerdict`] or an honest [`ProbeError`]
//! instead of silent success on error.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hooks::{self, LoopHook, StepEvent};
use crate::orchestration::{self, Error, Event, Origin, Workflow};
use crate::provider::{Provenance, ToolCall};
use crate::sandbox::Sandbox;
use crate::script::ScriptLanguage;
use crate::tools::{ToolRegistry, ToolResult, MCP_DISCOVERY_TOOLS};

use super::spec::{MAX_VERDICT_JSON_BYTES, PROBE_ALLOWED_TOOLS};

/// Bounds and inputs for one zero-LLM probe execution.
#[derive(Debug, Clone)]
pub struct ProbeRunConfig {
    pub trigger_name: String,
    pub language: ScriptLanguage,
    pub source: String,
    pub state: Value,
    pub event: Option<Value>,
    pub now_unix: i64,
    pub max_calls: u32,
    pub max_runs: u32,
    pub timeout_secs: u64,
}

pub use bee_orchestrator::trigger::ProbeVerdict;

/// Record of one tool call executed by the probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeToolCall {
    pub call_id: String,
    pub name: String,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    pub provenance: Provenance,
}

/// Successful probe execution result (before wake admission).
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub verdict: ProbeVerdict,
    pub calls: Vec<ProbeToolCall>,
    pub invocations: u32,
    pub duration_ms: u64,
    pub audit: Vec<bee_core::AuditEvent>,
}

/// Honest probe failure: never disguised as `wake = false`.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProbeError {
    #[error("probe script failed: {0}")]
    Script(String),
    #[error("probe timed out after {0}s")]
    Timeout(u64),
    #[error("probe exceeded call budget ({0})")]
    CallBudget(u32),
    #[error("probe exceeded interpreter invocation budget ({0})")]
    InvocationBudget(u32),
    #[error("probe requested disallowed or unavailable tool '{0}'")]
    DisallowedTool(String),
    #[error("probe returned invalid verdict: {0}")]
    InvalidVerdict(String),
}

/// Returns true iff `name` is permitted inside a deterministic probe script.
///
/// Built-in tools must be on the read-only [`PROBE_ALLOWED_TOOLS`] list. MCP tools are admitted
/// by registration alone, because nothing here can tell what a server's tool does: the registry
/// holds only the tools each server's `allowed_tools` let through, and trigger validation refuses
/// a `probe.mcp_config` server without that list. So every MCP tool a validated probe can reach
/// is one its operator named.
pub fn is_probe_tool_allowed(name: &str, registry: &ToolRegistry) -> bool {
    if !registry.contains(name) {
        return false;
    }
    PROBE_ALLOWED_TOOLS.contains(&name)
        || MCP_DISCOVERY_TOOLS.contains(&name)
        || registry.mcp_server(name).is_some()
}

/// Execute one deterministic probe script with **strictly zero LLM calls**.
pub async fn run_probe(
    cfg: &ProbeRunConfig,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
) -> Result<ProbeResult, ProbeError> {
    run_probe_with_hooks(cfg, registry, sandbox, &[]).await
}

/// Execute one deterministic probe script with **strictly zero LLM calls**, enforcing configured
/// `BeforeToolCall` and `AfterToolResult` lifecycle hooks on every probe tool invocation.
pub async fn run_probe_with_hooks(
    cfg: &ProbeRunConfig,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
) -> Result<ProbeResult, ProbeError> {
    run_event_probe(cfg, registry, sandbox, hooks, None).await
}

pub(super) async fn run_event_probe(
    cfg: &ProbeRunConfig,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
    topic: Option<&str>,
) -> Result<ProbeResult, ProbeError> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(cfg.timeout_secs);
    let inputs = serde_json::Map::from_iter([
        ("state".into(), cfg.state.clone()),
        ("event".into(), cfg.event.clone().unwrap_or_default()),
        ("trigger".into(), cfg.trigger_name.clone().into()),
        ("now_unix".into(), cfg.now_unix.into()),
    ]);
    let allowed_tools: Vec<String> = registry
        .registered_names()
        .into_iter()
        .filter(|name| is_probe_tool_allowed(name, registry))
        .collect();
    let failure = |e: Error| match e {
        Error::Calls(n) => ProbeError::CallBudget(n),
        Error::Evaluations(n) => ProbeError::InvocationBudget(n),
        Error::Denied(tool) => ProbeError::DisallowedTool(tool),
        e => ProbeError::Script(e.to_string()),
    };
    let pushed = topic.is_some() || cfg.event.is_some();
    let event = Event {
        source: cfg.trigger_name.clone(),
        id: cfg.now_unix.to_string(),
        topic: topic
            .unwrap_or(if pushed {
                "trigger::event"
            } else {
                "trigger::poll"
            })
            .into(),
        origin: if pushed { Origin::Push } else { Origin::Poll },
        payload: cfg.event.clone().unwrap_or_default(),
    };
    let run = Workflow {
        source: cfg.source.clone(),
        tools: allowed_tools,
        max_calls: cfg.max_calls,
        children: Default::default(),
        max_evaluations: cfg.max_runs,
    }
    .start(event, inputs)
    .map_err(&failure)?;
    let mut calls = Vec::new();
    let mut audit = Vec::new();
    let (value, _, invocations) = orchestration::drive(
        run,
        cfg.language,
        sandbox,
        deadline,
        || ProbeError::Timeout(cfg.timeout_secs),
        failure,
        ProbeHost {
            cfg,
            registry,
            hooks,
            deadline,
            calls: &mut calls,
            audit: &mut audit,
        },
    )
    .await?;
    Ok(ProbeResult {
        verdict: parse_verdict(value)?,
        calls,
        invocations,
        duration_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        audit,
    })
}

struct ProbeHost<'a> {
    cfg: &'a ProbeRunConfig,
    registry: &'a ToolRegistry,
    hooks: &'a [Box<dyn LoopHook>],
    deadline: Instant,
    calls: &'a mut Vec<ProbeToolCall>,
    audit: &'a mut Vec<bee_core::AuditEvent>,
}
impl orchestration::Host for ProbeHost<'_> {
    type Failure = ProbeError;
    fn settled(&mut self, sandbox: &mut Sandbox) {
        self.audit.extend(sandbox.drain_audit(None));
    }
    async fn tool(
        &mut self,
        sandbox: &mut Sandbox,
        _ordinal: u32,
        call: crate::script::ProposedCall,
    ) -> Result<Value, Self::Failure> {
        execute_probe_call(
            &call.name,
            call.arguments,
            self.cfg,
            self.deadline,
            self.registry,
            sandbox,
            self.hooks,
            self.calls,
            self.audit,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_probe_call(
    name: &str,
    arguments: Value,
    cfg: &ProbeRunConfig,
    deadline: Instant,
    registry: &ToolRegistry,
    sandbox: &mut Sandbox,
    hooks: &[Box<dyn LoopHook>],
    calls: &mut Vec<ProbeToolCall>,
    audit: &mut Vec<bee_core::AuditEvent>,
) -> Result<Value, ProbeError> {
    if calls.len() as u32 >= cfg.max_calls {
        return Err(ProbeError::CallBudget(cfg.max_calls));
    }
    if !is_probe_tool_allowed(name, registry) {
        return Err(ProbeError::DisallowedTool(name.to_string()));
    }
    let remaining_or_timeout = || {
        let now = Instant::now();
        if now >= deadline {
            Err(ProbeError::Timeout(cfg.timeout_secs))
        } else {
            Ok(deadline.saturating_duration_since(now))
        }
    };
    let call_id = format!("probe:{}:{}", cfg.trigger_name, calls.len() + 1);
    let call = ToolCall {
        id: call_id.clone(),
        name: name.to_string(),
        arguments,
        signature: None,
    };

    if !hooks.is_empty() {
        let remaining = remaining_or_timeout()?;
        let before = tokio::time::timeout(
            remaining,
            hooks::dispatch(hooks, &StepEvent::BeforeToolCall(&call)),
        )
        .await
        .map_err(|_| ProbeError::Timeout(cfg.timeout_secs))?;
        if let Some(reason) = before.terminate {
            return Err(ProbeError::Script(reason));
        }
        if let Some(reason) = before.deny {
            let refused = ToolResult::refused_by_hook(&reason);
            calls.push(ProbeToolCall {
                call_id,
                name: name.to_string(),
                is_error: refused.is_error,
                receipt_id: refused.receipt_id.clone(),
                provenance: refused.provenance.clone(),
            });
            return Ok(crate::tools::runtime::format_codemode_result(&refused));
        }
    }

    let mcp_server = registry.mcp_server(name).map(str::to_string);
    let remaining = remaining_or_timeout()?;
    let tool_result = match tokio::time::timeout(remaining, registry.execute(&call, sandbox)).await
    {
        Ok(res) => res,
        Err(_) => return Err(ProbeError::Timeout(cfg.timeout_secs)),
    };
    sandbox.settle().await;
    let call_audit = sandbox.drain_audit(mcp_server.as_deref());

    if !hooks.is_empty() {
        let remaining = remaining_or_timeout()?;
        let after = tokio::time::timeout(
            remaining,
            hooks::dispatch(
                hooks,
                &StepEvent::AfterToolResult {
                    call: &call,
                    result: &tool_result,
                    audit: &call_audit,
                },
            ),
        )
        .await
        .map_err(|_| ProbeError::Timeout(cfg.timeout_secs))?;
        if let Some(reason) = after.terminate.or(after.deny) {
            audit.extend(call_audit);
            return Err(ProbeError::Script(reason));
        }
    }

    audit.extend(call_audit);
    calls.push(ProbeToolCall {
        call_id,
        name: name.to_string(),
        is_error: tool_result.is_error,
        receipt_id: tool_result.receipt_id.clone(),
        provenance: tool_result.provenance.clone(),
    });
    Ok(crate::tools::runtime::format_codemode_result(&tool_result))
}

/// Strictly parse and validate the probe script's final JSON object into a [`ProbeVerdict`].
pub fn parse_verdict(value: Value) -> Result<ProbeVerdict, ProbeError> {
    if value.is_null() {
        return Err(ProbeError::InvalidVerdict(
            "probe returned null; return an object verdict (e.g. `return { wake: false }` in TypeScript)"
                .into(),
        ));
    }
    let Some(obj) = value.as_object() else {
        return Err(ProbeError::InvalidVerdict(
            "probe must return a dict with boolean key `wake`".into(),
        ));
    };
    // Reject unknown keys so typos like `nextState` or `dedupKey` fail loudly instead of silently
    // losing state or bypassing cooldowns.
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "wake" | "reason" | "dedup_key" | "payload" | "next_state"
        ) {
            return Err(ProbeError::InvalidVerdict(format!(
                "unknown verdict key '{key}' (allowed: wake, reason, dedup_key, payload, next_state)"
            )));
        }
    }
    let wake = obj
        .get("wake")
        .and_then(Value::as_bool)
        .ok_or_else(|| ProbeError::InvalidVerdict("missing boolean key `wake`".into()))?;
    let reason = match obj.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ProbeError::InvalidVerdict(
                "`reason` must be a string or null".into(),
            ))
        }
    };
    let dedup_key = match obj.get("dedup_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 256 => Some(s.clone()),
        Some(Value::String(_)) => {
            return Err(ProbeError::InvalidVerdict(
                "`dedup_key` must be 1..=256 bytes".into(),
            ))
        }
        Some(_) => {
            return Err(ProbeError::InvalidVerdict(
                "`dedup_key` must be a string or null".into(),
            ))
        }
    };
    let payload = match obj.get("payload") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let bytes =
                serde_json::to_vec(v).map_err(|e| ProbeError::InvalidVerdict(e.to_string()))?;
            if bytes.len() > MAX_VERDICT_JSON_BYTES {
                return Err(ProbeError::InvalidVerdict(format!(
                    "`payload` exceeds {MAX_VERDICT_JSON_BYTES} bytes"
                )));
            }
            Some(v.clone())
        }
    };
    let next_state = match obj.get("next_state") {
        None | Some(Value::Null) => None,
        Some(v @ Value::Object(_)) => {
            let bytes =
                serde_json::to_vec(v).map_err(|e| ProbeError::InvalidVerdict(e.to_string()))?;
            if bytes.len() > MAX_VERDICT_JSON_BYTES {
                return Err(ProbeError::InvalidVerdict(format!(
                    "`next_state` exceeds {MAX_VERDICT_JSON_BYTES} bytes"
                )));
            }
            Some(v.clone())
        }
        Some(_) => {
            return Err(ProbeError::InvalidVerdict(
                "`next_state` must be a dict (JSON object) or null".into(),
            ))
        }
    };
    Ok(ProbeVerdict {
        wake,
        reason,
        dedup_key,
        payload,
        next_state,
    })
}
