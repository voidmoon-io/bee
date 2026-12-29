//! Host capabilities for authenticated webhooks, wall-clock waits and sandboxed effects.
pub use super::subscriptions::{Progress, RuntimeError};
use super::{
    journal::Journal,
    subscriptions::program::Input,
    subscriptions::{EffectHost, Subscriptions},
    Subscription,
};
use crate::{hooks::LoopHook, provider::ToolCall, script, tools::ToolRegistry, Sandbox};
use serde_json::Value;
use std::time::{Duration, Instant};

pub struct Runtime(Subscriptions);
impl std::ops::Deref for Runtime {
    type Target = Subscriptions;
    fn deref(&self) -> &Subscriptions {
        &self.0
    }
}
impl Runtime {
    pub fn new(journal: Journal, routes: Vec<Subscription>) -> Self {
        Self(Subscriptions::new(journal, routes))
    }
    pub fn with_max_running(self, limit: std::num::NonZeroUsize) -> Self {
        Self(self.0.with_max_running(limit))
    }
    pub async fn wait_pending(&self) -> Result<Vec<(i64, bool)>, RuntimeError> {
        self.wait_pending_with(crate::wakeup::timer::sleep_until)
            .await
    }
    /// Admit a verified webhook. The provider delivery id must be stable on retry.
    pub async fn webhook(
        &self,
        delivery_id: String,
        incoming: crate::trigger::IncomingWebhookEvent,
    ) -> Result<Vec<i64>, RuntimeError> {
        self.publish(
            Input {
                topic: incoming.event_name,
                id: delivery_id,
                payload: incoming.payload,
            }
            .push(incoming.source),
        )
        .await
    }
    pub(crate) async fn direct(
        &self,
        point: super::subscriptions::control::Boundary,
        event: super::Event,
        finish_required: bool,
        sandbox: &mut Sandbox,
    ) -> Result<super::subscriptions::control::Directive, RuntimeError> {
        let workspace = sandbox
            .policy_root()
            .or_else(|| sandbox.cwd())
            .map(Into::into);
        self.decide(
            point,
            event,
            finish_required,
            workspace,
            &mut ControllerHost(sandbox),
        )
        .await
    }

    pub async fn run(
        &self,
        id: i64,
        registry: &ToolRegistry,
        sandbox: &mut Sandbox,
        hooks: &[Box<dyn LoopHook>],
        tool_timeout_secs: u64,
    ) -> Result<Progress, RuntimeError> {
        let workspace = sandbox
            .policy_root()
            .or_else(|| sandbox.cwd())
            .map(Into::into);
        let files = crate::tools::files::FileObservationCache::new();
        if registry.contains("edit_file") || registry.contains("edit_batch") {
            for (path, sha) in self.replay(id).await?.files {
                files.record(&path, sha);
            }
        }
        crate::tools::files::WORKFLOW_FILES
            .scope(
                files,
                self.drive(
                    id,
                    workspace,
                    &mut Adapter {
                        registry,
                        sandbox,
                        hooks,
                        tool_timeout_secs,
                        stage: format!("event-{id}"),
                    },
                ),
            )
            .await
    }
}

/// A controller gets only the worker. It cannot borrow the session registry or grants.
struct ControllerHost<'a>(&'a mut Sandbox);

#[async_trait::async_trait]
impl EffectHost for ControllerHost<'_> {
    async fn evaluate(&mut self, request: script::Request) -> Result<script::Response, String> {
        let result = script::execute(script::ScriptLanguage::TypeScript, request, self.0).await;
        self.0.settle().await;
        result
    }
    async fn tool(&mut self, _: &ToolCall) -> Result<Value, String> {
        Err("controllers cannot call tools".into())
    }
}

struct Adapter<'a> {
    registry: &'a ToolRegistry,
    sandbox: &'a mut Sandbox,
    hooks: &'a [Box<dyn LoopHook>],
    tool_timeout_secs: u64,
    stage: String,
}

#[async_trait::async_trait]
impl EffectHost for Adapter<'_> {
    async fn evaluate(&mut self, request: script::Request) -> Result<script::Response, String> {
        ControllerHost(self.sandbox).evaluate(request).await
    }
    async fn parallel(
        &mut self,
        requests: Vec<script::Request>,
        race: bool,
    ) -> Result<Vec<(usize, script::Response)>, String> {
        use futures_util::{stream, StreamExt};
        let sandbox = &*self.sandbox;
        let result = async {
            let mut pending = stream::iter(requests.into_iter().enumerate())
                .map(|(i, req)| async move {
                    (
                        i,
                        script::execute(script::ScriptLanguage::TypeScript, req, sandbox).await,
                    )
                })
                .buffer_unordered(8);
            let mut results = Vec::new();
            while let Some((i, response)) = pending.next().await {
                let response =
                    response.unwrap_or_else(|message| script::Response::Error { message });
                let stop = matches!(response, script::Response::Error { .. })
                    || (race && matches!(response, script::Response::Complete { .. }));
                results.push((i, response));
                if stop {
                    break;
                }
            }
            Ok(results)
        }
        .await;
        self.sandbox.settle().await;
        result
    }
    async fn tool(&mut self, tool: &ToolCall) -> Result<Value, String> {
        if tool.name == "bash"
            && (tool.arguments["background"] == true || !tool.arguments["grace_secs"].is_null())
        {
            return Ok(
                serde_json::json!({"ok":false,"is_error":true,"content":"workflow bash requires foreground execution; omit background and grace_secs"}),
            );
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(self.tool_timeout_secs))
            .unwrap_or_else(Instant::now);
        let result = crate::workflow::deterministic::execute_tool_with_hooks(
            &self.stage,
            tool,
            self.registry,
            self.sandbox,
            self.hooks,
            deadline,
            self.tool_timeout_secs,
        )
        .await
        .map_err(|e| e.to_string())?;
        if result
            .failure
            .as_ref()
            .is_some_and(|failure| failure.kind == crate::tools::ToolFailureKind::OutcomeUnknown)
        {
            return Err(result.content);
        }
        Ok(crate::tools::runtime::format_codemode_result(&result))
    }
}
