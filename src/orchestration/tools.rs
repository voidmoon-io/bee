//! Interpret one ordered tool segment. Release the policy lock before running children.
use super::{dispatch::Lane, next_tools};
use crate::{
    call::{self, CallOutcome, TimeoutPolicy},
    delegate::Delegator,
    episode::LoopOptions,
    grants::ActivePolicy,
    provider::ToolCall,
    repl::{ReplConfig, ReplOutput},
    sandbox::CallOrigin,
    tools::ToolRegistry,
    Sandbox,
};
use std::time::{Duration, Instant};

pub(crate) enum Surface<'a> {
    Episode {
        options: &'a LoopOptions,
        active: Option<&'a mut ActivePolicy>,
        deadline: Instant,
    },
    Interactive {
        config: &'a ReplConfig,
        output: &'a dyn ReplOutput,
        #[cfg(feature = "tui")]
        reviews: Option<&'a crate::tools::files::review::Queue>,
    },
}
pub(crate) struct Batch {
    pub outcomes: Vec<(usize, CallOutcome)>,
    pub expired: bool,
}
impl<'s> Surface<'s> {
    async fn escalation<'a>(
        &'a mut self,
        turn: u32,
        guard: &'a mut Option<tokio::sync::MutexGuard<'s, ActivePolicy>>,
    ) -> Option<call::Escalation<'a>> {
        let (config, active) = match self {
            Self::Episode {
                options, active, ..
            } => (options.escalation.as_ref()?, active.as_deref_mut()?),
            Self::Interactive { config, .. } => {
                let esc = config.escalation.as_ref()?;
                (&esc.config, &mut **guard.insert(esc.active.lock().await))
            }
        };
        Some(call::Escalation {
            config,
            active,
            lease_turn: turn,
        })
    }

    fn announce(&self, call: &ToolCall) {
        match self {
            Self::Episode { options, .. } => crate::episode::announce(options, call),
            Self::Interactive { output, .. } => output.tool_call(&call.name, &call.arguments),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch(
        mut self,
        calls: &[ToolCall],
        next: usize,
        turn: u32,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        delegator: Option<&Delegator<'_>>,
        breaker: &mut crate::breaker::CircuitBreaker,
    ) -> Option<Batch> {
        let segment = next_tools(
            calls,
            next,
            registry,
            delegator.map(|d| d.config.max_concurrent),
        )?;
        let parallel = segment.lane == Lane::Parallel;
        let mut children = Vec::new();
        let mut outcomes = Vec::new();
        let mut expired = false;
        for at in next..segment.end {
            let tc = &calls[at];
            if matches!(&self,Self::Episode{deadline,..} if Instant::now()>=*deadline) {
                expired = true;
                break;
            }
            let group = &calls[at..if parallel { segment.end } else { at + 1 }];
            for tc in group {
                self.announce(tc)
            }
            #[cfg(feature = "tui")]
            let review = match &self {
                Self::Interactive {
                    reviews: Some(q), ..
                } => Some(q.scope(at, calls, registry)),
                _ => None,
            };
            let (timeout, output) = match &self {
                Self::Episode { deadline, .. } => (TimeoutPolicy::Deadline(*deadline), None),
                Self::Interactive { config, output, .. } => {
                    let timeout = Duration::from_secs(config.tool_timeout_secs);
                    let timeout = if parallel {
                        timeout
                    } else {
                        match tc.name.as_str() {
                            "ask_user" | "consult" => {
                                registry.deps().operator.as_ref().map_or(timeout, |op| {
                                    op.timeout().saturating_add(Duration::from_secs(
                                        if tc.name == "consult" { 305 } else { 5 },
                                    ))
                                })
                            }
                            "task" => {
                                timeout.max(Duration::from_secs(config.delegation_timeout_secs))
                            }
                            "bash" => crate::tools::bash::outer_timeout(&tc.arguments, timeout),
                            _ => timeout,
                        }
                    };
                    (TimeoutPolicy::PerCall(timeout), Some(*output))
                }
            };
            let mut guard = None;
            let escalation = self.escalation(turn, &mut guard).await;
            if parallel {
                let results = call::run_parallel_batch(
                    call::BatchInput {
                        calls: group,
                        turn,
                        origin: CallOrigin::Tool,
                        timeout,
                    },
                    sandbox,
                    registry,
                    escalation,
                )
                .await;
                outcomes.extend((at..).zip(results));
                break;
            }
            let mut proposal = None;
            let sink = |stream: crate::tools::ToolStream, chunk: &str| {
                if let Some(out) = output {
                    out.tool_output(&tc.name, stream, chunk)
                }
            };
            let future = call::run_call_with_sink(
                call::CallInput {
                    call: tc,
                    turn,
                    origin: CallOrigin::Tool,
                    timeout,
                },
                sandbox,
                registry,
                escalation,
                delegator.map(|_| &mut proposal),
                output.map(|_| &sink as &crate::tools::ToolOutputSink<'_>),
            );
            #[cfg(feature = "tui")]
            let result = match review {
                Some(scope) => {
                    crate::tools::files::review::SCOPE
                        .scope(scope, future)
                        .await
                }
                None => future.await,
            };
            #[cfg(not(feature = "tui"))]
            let result = future.await;
            let stop = result.terminated.is_some()
                || result.timed_out
                || (output.is_none() && result.result.terminal)
                || sandbox.check_cleanup().is_err();
            if let Some(child) = proposal {
                children.push((outcomes.len(), at, child));
            }
            outcomes.push((at, result));
            if stop {
                break;
            }
        }
        if let Some(d) = delegator.filter(|_| !children.is_empty()) {
            // No policy lock crosses a child await. Each child sees the snapshot
            // from its own admission and is bounded by its original call deadline.
            let mut work = Vec::with_capacity(children.len());
            for (_, at, child) in &children {
                let run = crate::delegate::run(
                    d,
                    &child.request,
                    crate::delegate::ParentView {
                        policy: child.policy.as_ref(),
                        registry,
                        sandbox,
                        deadline: child.deadline,
                        call_id: &calls[*at].id,
                    },
                );
                work.push(tokio::time::timeout_at(child.deadline.into(), run));
            }
            let joined = bee_orchestrator::children::join(work, d.config.max_concurrent).await;
            for ((slot, at, child), done) in children.into_iter().zip(joined) {
                let outcome = &mut outcomes[slot].1;
                let tc = &calls[at];
                let Ok(done) = done else {
                    outcome.timed_out = true;
                    outcome.result = crate::tools::ToolResult::error("subagent deadline reached");
                    continue;
                };
                outcome.delegation = Some(Box::new(done.record));
                outcome.result = done.result;
                let finish = async {
                    outcome.result = registry.receipt_report(tc, outcome.result.clone()).await;
                    let mut guard = None;
                    let mut esc = self.escalation(turn, &mut guard).await;
                    call::after_tool_result(&mut esc, tc, outcome, sandbox, registry).await;
                };
                if tokio::time::timeout_at(child.deadline.into(), finish)
                    .await
                    .is_err()
                {
                    outcome.timed_out = true;
                }
            }
        }
        if outcomes.len() > 1 {
            breaker.observe_batch(
                &outcomes
                    .iter()
                    .map(|(at, o)| (&calls[*at], o))
                    .collect::<Vec<_>>(),
            );
        }
        Some(Batch { outcomes, expired })
    }
}
