//! Making the checks: the tool calls behind a [`Condition`], between turns
//! and when a wakeup is created.
//!
//! The front-end that owns the session runs them while the session is idle, through the same lifecycle
//! as any call the agent makes ([`crate::call`]): the same scope, grants and hooks. The difference is
//! that nobody is there. A check never asks for consent, so one that meets a refusal fails, and the
//! agent is woken to deal with it.

use crate::wakeup::condition::ConditionTool;
use std::sync::Arc;
use std::time::Duration;

use super::condition::{Condition, Seen};
use super::{timer, Wakeups};
use crate::call::{run_call, CallInput, Escalation, TimeoutPolicy};
use crate::repl::ReplConfig;
use crate::sandbox::{CallOrigin, Sandbox};
use crate::tools::ToolRegistry;

/// Make every check that is due. Dropping it part-way loses nothing: what was not recorded is due again.
/// Returns lines the operator should see.
pub async fn run_checks(
    wakeups: &Arc<Wakeups>,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
) -> Vec<String> {
    let mut problems = Vec::new();
    for check in wakeups.take_checks() {
        let mut job = None;
        let seen = match check.condition.call(&check.state, timer::now_unix()) {
            None => look_at_job(registry, &check.condition, &mut job),
            Some(_) if !registry.contains(check.condition.tool()) => Seen::Failed {
                why: format!("this session has no `{}` tool", check.condition.tool()),
                lasting: true,
            },
            Some(call) => {
                let turn = crate::repl::lock_state(config).model_turns;
                let mut active = match &config.escalation {
                    Some(esc) => Some(esc.active.lock().await),
                    None => None,
                };
                let _nobody = config
                    .escalation
                    .as_ref()
                    .map(|esc| esc.config.operator.unattended());
                let escalation = match (&config.escalation, active.as_mut()) {
                    (Some(esc), Some(active)) => Some(Escalation {
                        config: &esc.config,
                        active,
                        lease_turn: turn,
                    }),
                    _ => None,
                };
                let input = CallInput {
                    call: &call,
                    turn,
                    origin: CallOrigin::Tool,
                    timeout: TimeoutPolicy::PerCall(Duration::from_secs(config.tool_timeout_secs)),
                };
                let outcome = run_call(input, sandbox, registry, escalation).await;
                check.condition.judge(&outcome, check.waited)
            }
        };
        problems.extend(wakeups.record(&check, seen).err());
        if let Some((id, done)) = job {
            wakeups.watch_job(id, done)
        }
    }
    problems
}

/// Close the call that a check dropped part-way left open, so nothing of it lands in the next one.
pub async fn settle(sandbox: &mut Sandbox) {
    if sandbox.call_context().is_none() {
        return;
    }
    if tokio::time::timeout(Duration::from_secs(1), sandbox.end_call())
        .await
        .is_err()
    {
        sandbox.cleanup_failed("call cleanup timed out".into());
    }
    sandbox.drain_audit(None);
    sandbox.drain_sidecar_audit();
}

/// How the job a condition waits for stands. While it runs, bee is told when it ends.
pub(crate) fn look_at_job<'a>(
    registry: &ToolRegistry,
    condition: &'a Condition,
    job: &mut Option<(&'a str, tokio::sync::watch::Receiver<bool>)>,
) -> Seen {
    let Condition::Job { id } = condition else {
        return Seen::Failed {
            why: "not a job".into(),
            lasting: true,
        };
    };
    let jobs = &registry.deps().jobs;
    match (jobs.ended(id), jobs.done(id)) {
        (Ok(None), Ok(done)) => {
            *job = Some((id, done));
            Seen::Waiting {
                seen: "still running".into(),
                state: None,
            }
        }
        (Ok(Some(how)), _) => Seen::Met { seen: how },
        (Err(gone), _) | (_, Err(gone)) => Seen::Failed {
            why: gone,
            lasting: true,
        },
    }
}
