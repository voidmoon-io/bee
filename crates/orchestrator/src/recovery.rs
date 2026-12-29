//! Recovery decisions depend only on the pinned policy and receipted clock samples.
use super::{Effect, Event, Workflow};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicy {
    pub timeout_secs: u32,
    #[serde(default)]
    pub max_retries: u32,
    #[serde(default = "one")]
    pub backoff_secs: u32,
    #[serde(default = "minute")]
    pub max_backoff_secs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensation: Option<Workflow>,
}
fn one() -> u32 {
    1
}
fn minute() -> u32 {
    60
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Recovery {
    policy: RecoveryPolicy,
    event: Event,
    pub deadline: i64,
    pub retries: u32,
    pub retry: Option<Effect>,
    pub failure: Option<String>,
}

#[cfg(feature = "sqlite")]
impl RecoveryPolicy {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.timeout_secs == 0
            || self.max_retries > 16
            || self.backoff_secs == 0
            || self.max_backoff_secs < self.backoff_secs
        {
            return Err("expected positive timeout and backoff, max_backoff_secs >= backoff_secs and at most 16 retries");
        }
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
impl super::Subscription {
    pub(crate) fn admit_at(&self, event: Event, now: i64) -> Result<super::Run, super::Error> {
        let Some(policy) = &self.recovery else {
            return self.begin(event);
        };
        let mut run = self.begin(event.clone())?;
        policy.validate().map_err(super::Error::Invalid)?;
        run.recovery = Some(Box::new(Recovery {
            policy: policy.clone(),
            event,
            deadline: now.saturating_add(policy.timeout_secs.into()),
            retries: 0,
            retry: None,
            failure: None,
        }));
        Ok(run)
    }
}

#[cfg(feature = "sqlite")]
impl super::Run {
    pub(crate) fn expired(&self, now: i64) -> bool {
        self.recovery.as_ref().is_some_and(|r| now >= r.deadline)
            && !matches!(
                self.effect,
                Effect::Failed(_) | Effect::Complete(_) | Effect::Cancelled
            )
    }

    pub(crate) fn due(&self) -> Option<i64> {
        let deadline = self.recovery.as_ref().map(|r| r.deadline);
        match self.effect {
            Effect::SleepUntil { unix } => Some(deadline.map_or(unix, |d| d.min(unix))),
            Effect::Wait { .. } => deadline,
            _ => None,
        }
    }

    pub(crate) fn wake_retry(&mut self, now: i64) -> bool {
        if !matches!(self.effect, Effect::SleepUntil { unix } if now >= unix) {
            return false;
        }
        let Some(effect) = self.recovery.as_mut().and_then(|r| r.retry.take()) else {
            return false;
        };
        self.effect = effect;
        self.sequence += 1;
        true
    }

    pub(crate) fn timeout(&mut self, now: i64) -> Result<(), super::Error> {
        if !self.expired(now) {
            return Err(super::Error::Stale);
        }
        self.sequence += 1;
        self.checkpoint = None;
        self.handoff = None;
        self.pending = None;
        self.group = None;
        self.composition = None;
        self.effect = Effect::Failed("workflow timed out".into());
        self.recover(now)
    }

    // Retry the exact pure request or wave. No previous tool is proposed again.
    pub(crate) fn evaluate_at(
        &mut self,
        reply: super::Reply,
        now_ms: u64,
    ) -> Result<(), super::Error> {
        let now = (now_ms / 1000) as i64;
        let failed = match &reply {
            super::Reply::Worker(bee_script::Response::Error { .. }) => true,
            super::Reply::Workers(results) => results
                .iter()
                .any(|(_, r)| matches!(r, bee_script::Response::Error { .. })),
            _ => false,
        };
        if !failed {
            self.advance(self.sequence, reply)?;
            return self.recover(now);
        }
        let mut draft = self.clone();
        draft.advance(self.sequence, reply)?;
        if matches!(draft.effect, Effect::Failed(_)) {
            if let Some(r) = &mut self.recovery {
                if r.failure.is_none() && r.retries < r.policy.max_retries {
                    r.retries += 1;
                    let delay = crate::schedule::retry::capped_delay(
                        r.retries,
                        r.policy.backoff_secs.into(),
                        r.policy.max_backoff_secs.into(),
                    );
                    r.retry = Some(std::mem::replace(
                        &mut self.effect,
                        Effect::SleepUntil {
                            unix: (now_ms.div_ceil(1000) as i64)
                                .saturating_add(delay as i64)
                                .min(r.deadline),
                        },
                    ));
                    self.sequence += 1;
                    return Ok(());
                }
            }
        }
        *self = draft;
        self.recover(now)
    }

    fn recover(&mut self, now: i64) -> Result<(), super::Error> {
        let Some(r) = &mut self.recovery else {
            return Ok(());
        };
        if let Some(reason) = &r.failure {
            self.effect = match &self.effect {
                Effect::Complete(_) => Effect::Failed(format!("{reason} (compensated)")),
                Effect::Failed(e) => Effect::Failed(format!("{reason} (compensation failed: {e})")),
                _ => return Ok(()),
            };
            return Ok(());
        }
        let Effect::Failed(reason) = &self.effect else {
            return Ok(());
        };
        r.retry = None;
        let Some(workflow) = r.policy.compensation.take() else {
            return Ok(());
        };
        let mut bindings = serde_json::Map::new();
        bindings.insert(
            "failure".into(),
            serde_json::json!({"message":reason,"retries":r.retries}),
        );
        let mut next = workflow.begin(r.event.clone(), bindings, self.signals.clone())?;
        r.failure = Some(reason.clone());
        r.deadline = now.saturating_add(r.policy.timeout_secs.into());
        next.version = self.version;
        next.sequence = self.sequence;
        next.calls = self.calls;
        next.max_calls = next.max_calls.saturating_add(self.calls);
        next.evaluations = next.evaluations.saturating_add(self.evaluations);
        next.max_evaluations = next.max_evaluations.saturating_add(self.evaluations);
        next.recovery = self.recovery.take();
        *self = next;
        Ok(())
    }
}
