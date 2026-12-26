//! The model-facing HTTP tools (019-http-intercept, contracts/http-tools.md).
//!
//! Every tool answers from the session's [`Interceptor`] and its store, never from a direct
//! connection: with no proxy (a session without `[policy.http]`, or a dead worker) each refuses with
//! `interceptor_unavailable`, so a tool can never fall back to unscoped egress. Results are bounded,
//! and every slice of target-derived bytes is framed `Remote { source: "http:<id>" }` so it reaches
//! the model inside an untrusted-data envelope (contracts/model-framing.md).
//!
//! The tools themselves — definitions, argument parsing, result shaping — are [`comb::api`], shared
//! with `comb serve`. This module is the one bee adapter: the sandbox's call attribution in, a
//! [`ToolResult`] with the proxy's notices and the result's provenance out.

use serde_json::Value;

use crate::fileops::{FileRequest, ReadRequest};
use crate::intercept::fuzz;
use crate::intercept::ops::{CallCtx, OpError, Refusal};
use crate::intercept::sidecar::Interceptor;
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::runtime::EffectClass;
use crate::tools::{Provenance, Tool, ToolOutcome, ToolResult, UnavailableReason};
use comb::api::{self, CallError, LinesFuture, PayloadFiles, ToolDef};

/// Build the HTTP tool `name` around `icpt` — the session's proxy, or `None`, in which case it refuses
/// `interceptor_unavailable`. Called only by [`crate::tools::ToolRegistry::register`], the one tool
/// constructor (024 FR-013).
pub(crate) fn tool(name: &str, icpt: Option<Interceptor>) -> Option<Box<dyn Tool>> {
    if name == "http_browse" {
        return Some(Box::new(crate::tools::browser::HttpBrowseTool::new(icpt)));
    }
    Some(Box::new(HttpTool {
        def: api::def(name)?,
        icpt,
    }))
}

/// One `http_*` tool: its comb definition and the session's proxy.
struct HttpTool {
    def: ToolDef,
    icpt: Option<Interceptor>,
}

#[async_trait::async_trait]
impl Tool for HttpTool {
    fn name(&self) -> &'static str {
        self.def.name
    }

    fn effect_class(&self) -> EffectClass {
        match self.def.name {
            "http_scope" | "http_get" | "http_history" | "http_sitemap" | "http_impact" => {
                EffectClass::PureRead
            }
            // `http_leads` is not a read: with the default `only_new = true` it marks every lead
            // it returns as listed, so a second call does not return them again. Repeating it, or
            // running two at once, loses leads — which is what `ExternalEffect` (never replayed,
            // never run in parallel) says, and no weaker class does.
            _ => EffectClass::ExternalEffect,
        }
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.def.name.into(),
            description: self.def.description.into(),
            parameters: self.def.parameters.clone(),
        }
    }

    async fn call(&self, args: Value, sandbox: &Sandbox) -> ToolResult {
        let icpt = match live(&self.icpt).await {
            Ok(i) => i,
            Err(r) => return r,
        };
        let files = ScopedFiles { sandbox };
        match api::call(icpt, self.def.name, args, &call_ctx(sandbox), &files).await {
            Ok(reply) => {
                let mut r = ToolResult::ok(with_notices(reply.text, icpt));
                if let Some(source) = reply.source {
                    // Target-derived: reaches the model inside an untrusted-data envelope.
                    r = r.with_provenance(Provenance::Remote { source });
                }
                r.is_error = reply.is_error;
                r
            }
            // A failed op is where the reason is most wanted: the worker may have died under this
            // very call, and what the proxy announced about it must not wait for a success that
            // will never come.
            Err(CallError::Op(e)) => {
                let mut r = op_error(self.def.name, e);
                r.content = with_notices(std::mem::take(&mut r.content), icpt);
                r
            }
            Err(CallError::NotGranted { name }) => {
                ToolOutcome::<()>::unavailable(UnavailableReason::NotGranted { name })
                    .into_tool_result(|_| String::new())
            }
            Err(CallError::UnknownTool(n)) => ToolResult::error(format!("unknown tool `{n}`")),
        }
    }
}

/// The refusal every HTTP tool gives when there is no live proxy.
#[allow(clippy::result_large_err)] // the refusal is the tool's own result
async fn live(icpt: &Option<Interceptor>) -> Result<&Interceptor, ToolResult> {
    match icpt {
        None => Err(unavailable(
            "this session has no [policy.http], so there is no interception proxy",
        )),
        // Not running — and once the proxy has been stopped for the session this is the only
        // answer an HTTP tool ever gives again, so it is the one that has to carry what the
        // proxy announced (which rule could not be restored, that no rule is active any more).
        Some(i) if !i.available().await => {
            let mut r = unavailable(
                "the proxy worker is not running; HTTP tools stay unavailable rather than send \
                 directly",
            );
            r.content = with_notices(std::mem::take(&mut r.content), i);
            Err(r)
        }
        Some(i) => Ok(i),
    }
}

fn unavailable(detail: &str) -> ToolResult {
    ToolOutcome::<()>::unavailable(UnavailableReason::InterceptorUnavailable {
        detail: detail.into(),
    })
    .into_tool_result(|_| String::new())
}

/// `http_fuzz` project payload files, read by `bee file-worker` in the tool scope so the kernel
/// decides whether the file is readable without requiring host `cat` in the exec allowlist — the
/// harness never opens a project file (016 rule).
struct ScopedFiles<'s> {
    sandbox: &'s Sandbox,
}

impl PayloadFiles for ScopedFiles<'_> {
    fn read_lines<'a>(&'a self, path: &'a str) -> LinesFuture<'a> {
        Box::pin(async move {
            let exe = crate::tools::exec::bee_executable()
                .map_err(|e| {
                    CallError::Op(OpError::Failed(format!(
                        "cannot locate bee executable: {e}"
                    )))
                })?
                .to_string_lossy()
                .into_owned();
            let req = FileRequest::Read(ReadRequest {
                path: path.to_string(),
                offset: None,
                limit: None,
                max_bytes: None,
                structured_output: false,
            });
            let body = serde_json::to_vec(&req).map_err(|e| {
                CallError::Op(OpError::Failed(format!(
                    "encoding file-worker request: {e}"
                )))
            })?;
            let r = crate::tools::exec::run_child(
                self.sandbox,
                &exe,
                &["file-worker".to_string()],
                Some(body),
                fuzz::MAX_FILE_BYTES + 1,
            )
            .await;
            let invalid = |e: String| CallError::Op(OpError::Invalid(e));
            match r.exit_code {
                Some(0) if !r.truncated && r.content.len() <= fuzz::MAX_FILE_BYTES => {
                    fuzz::file_lines(&r.content).map_err(invalid)
                }
                Some(0) => Err(invalid(format!(
                    "payload file exceeds {} bytes",
                    fuzz::MAX_FILE_BYTES
                ))),
                // No exit code: the child never ran — `bee` is not in this scope's exec allowlist.
                None | Some(126) | Some(127) => Err(CallError::NotGranted {
                    name: "file-worker".into(),
                }),
                Some(_) => Err(CallError::Op(OpError::Failed(format!(
                    "reading {path} was refused in the tool scope: {}",
                    r.content.lines().last().unwrap_or("")
                )))),
            }
        })
    }
}

/// An op's error as tool `tool`'s result.
fn op_error(tool: &str, e: OpError) -> ToolResult {
    match e {
        OpError::Unavailable(d) => unavailable(&d),
        OpError::Invalid(d) => ToolResult::invalid_args(tool, d),
        OpError::Refused { reason, note } => {
            let reason = match reason {
                Refusal::OutOfScope { host, port, layer } => {
                    UnavailableReason::OutOfScope { host, port, layer }
                }
                Refusal::EgressOnly { host } => UnavailableReason::EgressOnly { host },
                Refusal::LimitExceeded { limit, value } => {
                    UnavailableReason::LimitExceeded { limit, value }
                }
                Refusal::Method { method, host, port } => {
                    UnavailableReason::MethodNotAllowed { method, host, port }
                }
            };
            let mut r = ToolOutcome::<()>::unavailable(reason).into_tool_result(|_| String::new());
            if let Some(n) = note {
                r.content.push('\n');
                r.content.push_str(&n);
            }
            r
        }
        OpError::Failed(d) => ToolOutcome::<()>::failed(d).into_tool_result(|_| String::new()),
    }
}

/// Operator notices (restart, the proxy stopping, eviction) appended to the next result, whether
/// it succeeded or not — never silent.
fn with_notices(mut body: String, icpt: &Interceptor) -> String {
    for n in icpt.take_notices() {
        body.push_str("\n[bee] ");
        body.push_str(&crate::safe_text::safe_line(&n));
    }
    body
}

/// The current call's attribution, from the sandbox's call context. Computed once per call by the
/// adapter: ops never see the sandbox.
pub(crate) fn call_ctx(sandbox: &Sandbox) -> CallCtx {
    match sandbox.call_context() {
        Some(c) => crate::intercept::creds::wire_ctx(c),
        None => CallCtx {
            call_id: "unattributed".into(),
            turn: 0,
            origin: "tool".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::HTTP_TOOLS;

    #[test]
    fn http_tools_classify_read_only_vs_active_and_are_codemode_eligible() {
        for &name in HTTP_TOOLS {
            let t = tool(name, None).expect("every HTTP_TOOLS entry constructs an HttpTool");
            assert!(
                t.effect_class().codemode_eligible(),
                "{name} should be codemode-eligible"
            );
            let expected_read = matches!(
                name,
                "http_scope" | "http_get" | "http_history" | "http_sitemap" | "http_impact"
            );
            assert_eq!(
                t.effect_class(),
                if expected_read {
                    EffectClass::PureRead
                } else {
                    EffectClass::ExternalEffect
                },
                "unexpected EffectClass for {name}"
            );
            assert_eq!(t.is_parallel_safe(), expected_read, "{name}");
        }
    }
}
