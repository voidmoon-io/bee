//! The production interpreter for Bee workflow effects. Only the sandboxed worker
//! evaluates scripts. Tool effects return to the caller's scoped registry and hooks.
use crate::{script, Sandbox};
pub use bee_orchestrator::*;
use serde_json::Value;
use std::time::Instant;

pub(crate) trait Host {
    type Failure;
    fn settled(&mut self, _sandbox: &mut Sandbox) {}
    async fn tool(
        &mut self,
        sandbox: &mut Sandbox,
        ordinal: u32,
        call: script::ProposedCall,
    ) -> Result<Value, Self::Failure>;
}

use effects::{Action, Stop};

struct Scoped<'a, H, T, F> {
    run: &'a mut Run,
    language: script::ScriptLanguage,
    sandbox: &'a mut Sandbox,
    deadline: Instant,
    timeout: T,
    failure: &'a F,
    host: H,
}
impl<E, H: Host<Failure = E>, T: Fn() -> E, F: Fn(Error) -> E> effects::Driver
    for Scoped<'_, H, T, F>
{
    type Error = E;
    async fn next(&mut self, previous: Option<(u64, Reply)>) -> Result<(u64, Effect), E> {
        let Self { run, failure, .. } = self;
        if let Some((sequence, reply)) = previous {
            run.advance(sequence, reply).map_err(*failure)?;
        }
        Ok((run.sequence(), run.effect().map_err(*failure)?.clone()))
    }
    async fn perform(&mut self, _: u64, action: Action) -> Result<Reply, E> {
        let Self {
            language,
            sandbox,
            deadline,
            timeout,
            failure,
            host,
            ..
        } = self;
        Ok(match action {
            Action::Parallel { .. } => {
                return Err(failure(Error::Invalid(
                    "parallel workflows require a subscription",
                )))
            }
            Action::Evaluate(request) => {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or_else(&*timeout)?;
                let result =
                    tokio::time::timeout(remaining, script::execute(*language, request, sandbox))
                        .await;
                sandbox.settle().await;
                host.settled(sandbox);
                Reply::Worker(
                    result
                        .map_err(|_| timeout())?
                        .map_err(|e| failure(Error::Worker(e)))?,
                )
            }
            Action::Tool { ordinal, call } => {
                if Instant::now() >= *deadline {
                    return Err(timeout());
                }
                Reply::Tool(host.tool(sandbox, ordinal, call).await?)
            }
        })
    }
}

pub(crate) async fn drive<E>(
    mut run: Run,
    language: script::ScriptLanguage,
    sandbox: &mut Sandbox,
    deadline: Instant,
    timeout: impl Fn() -> E,
    failure: impl Fn(Error) -> E,
    host: impl Host<Failure = E>,
) -> Result<(Value, u32, u32), E> {
    let stop = effects::drive(&mut Scoped {
        run: &mut run,
        language,
        sandbox,
        deadline,
        timeout,
        failure: &failure,
        host,
    })
    .await?;
    match stop {
        Stop::Complete(value) => Ok((value, run.calls(), run.evaluations())),
        Stop::Failed(message) => Err(failure(Error::Worker(message))),
        Stop::Cancelled => Err(failure(Error::Invalid("cancelled"))),
        Stop::Sleeping(_) | Stop::Waiting { .. } => {
            Err(failure(Error::Invalid("wait requires journal")))
        }
    }
}

pub use bee_orchestrator::conversation::message_event;

mod runtime;
pub use runtime::{Progress, Runtime, RuntimeError};

pub(crate) mod tools;
fn next_tools(
    calls: &[crate::provider::ToolCall],
    next: usize,
    registry: &crate::tools::ToolRegistry,
    delegate_limit: Option<usize>,
) -> Option<dispatch::Segment> {
    use dispatch::Lane;
    dispatch::next_segment(
        calls,
        next,
        crate::call::MAX_PARALLEL_TOOLS,
        delegate_limit.unwrap_or(1),
        |call| {
            if delegate_limit.is_some() && call.name == "task" {
                Lane::Delegate
            } else if crate::call::can_parallelize(registry, call) {
                Lane::Parallel
            } else {
                Lane::Exclusive
            }
        },
    )
}

/// Host state carried across model, tool and transcript effects.
pub(crate) struct TurnFrame {
    pub turn: crate::provider::Turn,
    pub schemas: Vec<crate::provider::ToolSchema>,
    pub turn_start: Instant,
    pub turn_notes: Vec<crate::transcript::HarnessNote>,
    pub turn_delivery_diag: Option<crate::context::DeliveryDiagnostic>,
    pub recorded: Vec<crate::transcript::RecordedCall>,
    pub model_turn: u32,
    pub turn_reasoning: u64,
    #[cfg(feature = "tui")]
    pub reviews: Option<crate::tools::files::review::Queue>,
}
impl engine::Frame for TurnFrame {
    fn assistant(&self) -> &crate::provider::Turn {
        &self.turn
    }
    fn receipt_count(&self) -> usize {
        self.recorded.len()
    }
    fn receipt_id(&self, index: usize) -> Option<&str> {
        self.recorded.get(index).map(|r| r.call.id.as_str())
    }
}

impl TurnFrame {
    pub fn take_transcript(&mut self, index: u32) -> crate::transcript::TranscriptTurn {
        crate::transcript::TranscriptTurn {
            index,
            assistant_text: self.turn.text.take(),
            calls: std::mem::take(&mut self.recorded),
            duration_ms: self.turn_start.elapsed().as_millis() as u64,
            notes: std::mem::take(&mut self.turn_notes),
            context_delivery: self.turn_delivery_diag.take(),
        }
    }
}
