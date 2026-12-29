//! Durable submission lifecycle. The host supplies executor identities for tool attempts.
use super::OperationId;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub turns: u32,
    pub tool_calls: u32,
    pub timeout_ms: u64,
    pub tool_timeout_ms: u64,
    pub model_attempts: u32,
}

impl Limits {
    /// Effective model-turn allowance after `refills` milestone completions (MOON-335).
    pub fn effective_turns(&self, refills: u32) -> u32 {
        let bonus = self
            .turns
            .saturating_mul(refills.min(crate::plan::MAX_MILESTONE_REFILLS));
        self.turns.saturating_add(bonus)
    }

    /// Effective tool-call allowance after `refills` milestone completions (MOON-335).
    pub fn effective_tool_calls(&self, refills: u32) -> u32 {
        let bonus = self
            .tool_calls
            .saturating_mul(refills.min(crate::plan::MAX_MILESTONE_REFILLS));
        self.tool_calls.saturating_add(bonus)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Input {
    Submission {
        text: String,
        limits: Limits,
        started_ms: u64,
    },
    Steering {
        parent: String,
        text: String,
    },
    Cancel {
        parent: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Step<Executor> {
    Model {
        operation: Option<OperationId>,
        chunks: Vec<String>,
    },
    Tools {
        model_operation: OperationId,
        next: usize,
        operation: Option<OperationId>,
        executor: Option<Executor>,
        executor_activation: Option<String>,
    },
}
impl<Executor> Step<Executor> {
    pub fn operation(&self) -> Option<OperationId> {
        match self {
            Self::Model { operation, .. } | Self::Tools { operation, .. } => *operation,
        }
    }
}
/// Persisted quota-parking state for a durable submission waiting on a long `429 Retry-After`
/// window (MOON-348).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedState {
    pub resume_after_ms: u64,
    pub provider: String,
    pub status: u16,
    pub reason: String,
}

pub const DEFAULT_QUICK_RETRY_MAX_SECS: u64 = 15;
fn default_quick_retry_max_secs() -> u64 {
    DEFAULT_QUICK_RETRY_MAX_SECS
}
/// Durable quota-parking configuration (`[provider.quota_park]`, MOON-348).
/// Strictly user-config only: never allowed in project `.bee/config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaParkConfig {
    /// Maximum pause duration (seconds) eligible for durable quota parking (`0` = disabled).
    #[serde(default)]
    pub max_pause_secs: u64,
    /// Delays up to this many seconds use quick inline retry; longer delays up to `max_pause_secs`
    /// commit a durable `Parked` state instead of burning retries.
    #[serde(default = "default_quick_retry_max_secs")]
    pub quick_retry_max_secs: u64,
}

impl Default for QuotaParkConfig {
    fn default() -> Self {
        Self {
            max_pause_secs: 0,
            quick_retry_max_secs: DEFAULT_QUICK_RETRY_MAX_SECS,
        }
    }
}

impl QuotaParkConfig {
    /// True iff a `429` `Retry-After` delay falls inside the durable parking window
    /// `(quick_retry_max_secs, max_pause_secs]`.
    pub fn should_park(self, retry_after: std::time::Duration) -> bool {
        if self.max_pause_secs == 0 {
            return false;
        }
        let secs = retry_after.as_secs();
        retry_after > std::time::Duration::from_secs(self.quick_retry_max_secs)
            && secs <= self.max_pause_secs
    }
}

impl Limits {
    pub fn valid(&self) -> bool {
        self.turns > 0
            && self.timeout_ms > 0
            && self.tool_timeout_ms > 0
            && (1..=10).contains(&self.model_attempts)
    }
}
impl QuotaParkConfig {
    pub fn retry(
        self,
        provider: &str,
        status: u16,
        retry_after: Option<Duration>,
        attempt: u32,
        now: u64,
        deadline: u64,
    ) -> (Duration, Option<ParkedState>) {
        let delay = retry_after.unwrap_or_else(|| crate::schedule::retry::backoff(attempt, 5));
        let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        let resume_after_ms = now.saturating_add(delay_ms);
        let park = (status == 429
            && retry_after.is_some_and(|d| self.should_park(d))
            && resume_after_ms < deadline)
            .then(|| ParkedState {
                resume_after_ms,
                provider: provider.into(),
                status,
                reason: format!("HTTP {status} Retry-After {delay_ms}ms"),
            });
        (delay, park)
    }
}
impl Input {
    pub fn control_for(&self, active: &str) -> Option<crate::execution::Command> {
        use crate::execution::Command;
        match self {
            Self::Steering { parent, .. } if parent == active => Some(Command::Steer),
            Self::Cancel { parent } if parent == active => Some(Command::Cancel),
            _ => None,
        }
    }
}
