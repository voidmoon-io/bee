//! Durable retry admission, quota parking and generation checks.
use crate::session::{cycle::ParkedState, ActivationId, Attempt, Error};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wake {
    pub generation: u64,
    #[serde(with = "crate::session::budget::attempt_json")]
    pub attempt: Attempt,
    pub deadline_ms: u64,
    /// The full delay. A process that has itself waited this long on its monotonic clock may retry
    /// even if the wall clock was set back; journals from before this field wait on the wall clock.
    #[serde(default)]
    pub delay_ms: u64,
    pub ready: bool,
}

#[derive(Debug, Clone)]
pub struct WakeToken {
    pub activation: ActivationId,
    pub wake: Wake,
}

impl Wake {
    /// `waited_ms` is how long this process has waited on its monotonic clock. The wall clock can
    /// jump forward (so it alone could release a retry early) or back (so it alone could withhold
    /// one past the submission deadline); waiting the full delay here settles either case.
    pub fn accepts(
        &self,
        token: &WakeToken,
        activation: ActivationId,
        now_ms: u64,
        wall_ms: u64,
        waited_ms: u64,
    ) -> bool {
        !self.ready
            && token.activation == activation
            && token.wake == *self
            && super::retry_remaining(self.deadline_ms, self.delay_ms, now_ms, wall_ms, waited_ms)
                .is_zero()
    }
    pub fn schedule(
        next: &mut u64,
        attempt: Attempt,
        delay: Duration,
        now: u64,
    ) -> Result<Self, Error> {
        let generation = *next;
        *next = generation.checked_add(1).ok_or(Error::Limit)?;
        let delay_ms = delay.as_millis().try_into().unwrap_or(u64::MAX);
        Ok(Self {
            generation,
            attempt,
            deadline_ms: now.saturating_add(delay_ms),
            delay_ms,
            ready: false,
        })
    }
}

/// Reject a stale or unaccounted retry before authorizing any resumed operation.
pub fn validate(
    wake: Option<&Wake>,
    parked: Option<&ParkedState>,
    next: u64,
    current: Option<crate::session::OperationId>,
    snapshot: &crate::session::Snapshot,
    budget: &crate::session::budget::Budget,
) -> Result<(), Error> {
    use crate::session::{budget::Charge, Phase, WorkKind};
    if parked.is_some() && wake.is_none() {
        return Err(Error::InvalidSnapshot);
    }
    if let Some(wake) = wake {
        let operation = snapshot
            .operation(wake.attempt.operation)
            .ok_or(Error::InvalidSnapshot)?;
        if wake.generation == 0
            || wake.generation >= next
            || current != Some(wake.attempt.operation)
            || wake.attempt.number != operation.attempts
            || operation.spec.kind != WorkKind::Model
            || !budget
                .reservations
                .iter()
                .any(|r| r.attempt == wake.attempt && r.charge == Charge::Unresolved)
            || !match &operation.phase {
                Phase::Recovering { attempt }
                | Phase::Cancelling { attempt, .. }
                | Phase::Unresolved { attempt, .. }
                | Phase::Stopped {
                    attempt: Some(attempt),
                    ..
                } => attempt == &wake.attempt,
                Phase::Ready => wake.ready,
                _ => false,
            }
        {
            return Err(Error::InvalidSnapshot);
        }
    }
    Ok(())
}

/// One-based retries. The caller chooses the time unit and the ceiling.
pub(crate) fn capped_delay(attempt: u32, base: u64, ceiling: u64) -> u64 {
    if attempt == 0 {
        return 0;
    }
    base.saturating_mul(1u64.checked_shl(attempt - 1).unwrap_or(u64::MAX))
        .min(ceiling)
}

/// Retry numbers are one-based. Preserve the durable and interactive ceilings.
pub fn backoff(attempt: u32, max_exponent: u32) -> Duration {
    Duration::from_millis(capped_delay(
        attempt.max(1),
        200,
        200u64 << max_exponent.min(6),
    ))
}

pub enum Action {
    Resume,
    Persist,
    Park(ParkedState),
    Sleep(WakeToken, Duration),
}

/// Borrows the existing journal fields so a transition commits alongside the
/// operation and its budget. No second queue can release an old activation.
pub struct Retry<'a> {
    pub wake: &'a mut Option<Wake>,
    pub parked: &'a mut Option<ParkedState>,
    pub next: &'a mut u64,
}
impl Retry<'_> {
    pub fn clear(&mut self) {
        *self.wake = None;
        *self.parked = None;
    }
    pub fn arm(
        &mut self,
        attempt: Attempt,
        delay: Duration,
        park: Option<ParkedState>,
        now: u64,
    ) -> Result<(), Error> {
        *self.wake = Some(Wake::schedule(self.next, attempt, delay, now)?);
        *self.parked = park;
        Ok(())
    }

    pub fn advance(
        &mut self,
        recovering: Option<&Attempt>,
        activation: ActivationId,
        wait_on_park: bool,
        now: u64,
        wall: u64,
        elapsed: u64,
    ) -> Result<Action, Error> {
        if self.wake.is_none() {
            if let Some(attempt) = recovering {
                *self.wake = Some(Wake::schedule(
                    self.next,
                    attempt.clone(),
                    backoff(attempt.number, 5),
                    now,
                )?);
                return Ok(Action::Persist);
            }
        }
        if let Some(park) = self.parked.as_ref() {
            if now < park.resume_after_ms && !wait_on_park {
                return Ok(Action::Park(park.clone()));
            }
        }
        let Some(wake) = self.wake.as_ref().filter(|w| !w.ready) else {
            return Ok(if self.parked.take().is_some() {
                Action::Persist
            } else {
                Action::Resume
            });
        };
        let remaining = super::retry_remaining(wake.deadline_ms, wake.delay_ms, now, wall, elapsed);
        Ok(Action::Sleep(
            WakeToken {
                activation,
                wake: wake.clone(),
            },
            remaining,
        ))
    }
    pub fn release(
        &mut self,
        token: &WakeToken,
        activation: ActivationId,
        now: u64,
        wall: u64,
        elapsed: u64,
    ) -> bool {
        if let Some(w) = self
            .wake
            .as_mut()
            .filter(|w| w.accepts(token, activation, now, wall, elapsed))
        {
            w.ready = true;
            *self.parked = None;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{OperationId, SessionId};

    #[test]
    fn early_duplicate_and_stale_wakes_cannot_release_retry() {
        let wake = Wake {
            generation: 3,
            attempt: Attempt {
                session: SessionId("wake".into()),
                activation: ActivationId(1),
                operation: OperationId(2),
                number: 1,
            },
            deadline_ms: 100,
            delay_ms: 50,
            ready: false,
        };
        let token = WakeToken {
            activation: ActivationId(2),
            wake: wake.clone(),
        };
        assert!(!wake.accepts(&token, ActivationId(2), 99, 99, 0));
        assert!(!wake.accepts(&token, ActivationId(2), 140, 99, 0));
        assert!(!wake.accepts(&token, ActivationId(2), 99, 140, 0));
        assert!(wake.accepts(&token, ActivationId(2), 100, 100, 0));
        assert!(!wake.accepts(&token, ActivationId(3), 100, 100, 0));
        let mut ready = wake.clone();
        ready.ready = true;
        assert!(!ready.accepts(&token, ActivationId(2), 100, 100, 0));
        let mut next = wake.clone();
        next.generation += 1;
        assert!(!next.accepts(&token, ActivationId(2), 100, 100, 0));
        next = wake;
        next.attempt.number += 1;
        assert!(!next.accepts(&token, ActivationId(2), 100, 100, 0));
    }

    #[test]
    fn a_wall_clock_set_back_does_not_withhold_a_retry_waited_out_here() {
        let wake = Wake {
            generation: 1,
            attempt: Attempt {
                session: SessionId("wake".into()),
                activation: ActivationId(1),
                operation: OperationId(1),
                number: 1,
            },
            deadline_ms: 3_600_100,
            delay_ms: 100,
            ready: false,
        };
        let token = WakeToken {
            activation: ActivationId(1),
            wake: wake.clone(),
        };
        // The wall clock went back an hour after the conservative clock recorded the deadline.
        assert!(!wake.accepts(&token, ActivationId(1), 3_600_100, 100, 99));
        assert!(wake.accepts(&token, ActivationId(1), 3_600_100, 100, 100));
        // A full local wait alone is not enough before the conservative deadline.
        assert!(!wake.accepts(&token, ActivationId(1), 3_600_099, 100, 100));
        // A journal written before `delay_ms` keeps the wall-clock rule.
        let legacy = Wake {
            delay_ms: 0,
            ..wake
        };
        let token = WakeToken {
            activation: ActivationId(1),
            wake: legacy.clone(),
        };
        assert!(!legacy.accepts(&token, ActivationId(1), 3_600_100, 100, u64::MAX));
    }
}
