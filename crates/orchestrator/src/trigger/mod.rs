//! Deterministic admission and settlement for polled and pushed triggers.
pub mod cron;
pub mod routes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// High-level classification of one trigger tick outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TickOutcomeKind {
    SkippedSchedule,
    CheckedNoWake,
    Suppressed,
    DryRunWouldWake,
    Woken,
    ProbeFailed,
    WakeFailed,
}

/// Persisted mutable state for a single trigger across ticks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerState {
    /// Persisted JSON object handed to the PsychoScript probe as `inputs["state"]`.
    #[serde(default = "empty_object")]
    pub cursor_state: Value,
    /// Require the same decision journal on future ticks, even after directory loss.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub controlled: bool,
    /// Consecutive probe errors/failures since the last successful probe run.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Last tick timestamp (Unix seconds).
    #[serde(default)]
    pub last_tick_unix: Option<i64>,
    /// Last tick outcome kind.
    #[serde(default)]
    pub last_outcome: Option<TickOutcomeKind>,
    /// Last admitted wake timestamp (Unix seconds).
    #[serde(default)]
    pub last_wake_unix: Option<i64>,
    /// `dedup_key -> last_wake_unix` for cooldown suppression.
    #[serde(default)]
    pub dedup_seen: BTreeMap<String, i64>,
    /// Recent wake timestamps (Unix seconds) for sliding rate-window enforcement.
    #[serde(default)]
    pub wake_timestamps: Vec<i64>,
    /// UTC minute bucket (`unix_timestamp / 60`) of the last scheduled tick that executed.
    /// Prevents cron triggers from double-firing within the same UTC minute unless `--force` is set.
    #[serde(default)]
    pub last_schedule_minute: Option<i64>,
    /// Consecutive wake attempts that started but did not finish successfully. Non-zero means the
    /// probe condition is still pending a retry: it drives retry backoff and keeps `cursor_state`
    /// from advancing while a retry is suppressed. Reset by a successful wake or a no-wake probe.
    #[serde(default)]
    pub consecutive_wake_failures: u32,
}

fn empty_object() -> Value {
    json!({})
}

impl Default for TriggerState {
    fn default() -> Self {
        Self {
            cursor_state: json!({}),
            controlled: false,
            consecutive_failures: 0,
            last_tick_unix: None,
            last_outcome: None,
            last_wake_unix: None,
            dedup_seen: BTreeMap::new(),
            wake_timestamps: Vec::new(),
            last_schedule_minute: None,
            consecutive_wake_failures: 0,
        }
    }
}

impl TriggerState {
    /// A late catch-up may record an earlier fire. Never rewind the minute guard.
    pub fn record_tick(&mut self, now: i64, scheduled_for: Option<i64>) {
        self.last_tick_unix = Some(now);
        if let Some(at) = scheduled_for {
            let minute = at.div_euclid(60);
            self.last_schedule_minute = Some(
                self.last_schedule_minute
                    .map_or(minute, |last| last.max(minute)),
            );
        }
    }

    /// Prune expired dedup keys and out-of-window wake timestamps relative to `now_unix`.
    pub fn prune(&mut self, now_unix: i64, cooldown_secs: u64, rate_window_secs: u64) {
        if cooldown_secs == 0 {
            self.dedup_seen.clear();
        } else {
            let cutoff = now_unix.saturating_sub(cooldown_secs as i64);
            self.dedup_seen.retain(|_, ts| *ts > cutoff);
        }
        let window_cutoff = now_unix.saturating_sub(rate_window_secs as i64);
        self.wake_timestamps.retain(|ts| *ts > window_cutoff);
    }

    /// True if `dedup_key` woke within the last `cooldown_secs`.
    pub fn is_dedup_active(&self, dedup_key: &str, now_unix: i64, cooldown_secs: u64) -> bool {
        if cooldown_secs == 0 {
            return false;
        }
        let cutoff = now_unix.saturating_sub(cooldown_secs as i64);
        self.dedup_seen
            .get(dedup_key)
            .is_some_and(|ts| *ts > cutoff)
    }

    /// Count of wakes inside `[now_unix - rate_window_secs, now_unix]`.
    pub fn wakes_in_window(&self, now_unix: i64, rate_window_secs: u64) -> usize {
        let cutoff = now_unix.saturating_sub(rate_window_secs as i64);
        self.wake_timestamps
            .iter()
            .filter(|ts| **ts > cutoff)
            .count()
    }
}

/// Structured verdict returned by a deterministic probe script.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeVerdict {
    /// Whether the deterministic condition was met and the target agent should be woken.
    pub wake: bool,
    /// Optional short human-readable summary of why the probe decided `wake` or no-wake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional deduplication key for cooldown suppression across ticks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    /// Optional structured payload passed (wrapped in `<untrusted-data>`) to the woken agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    /// Optional updated JSON object persisted as `inputs["state"]` for the next tick.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_state: Option<Value>,
}
/// First retry delay after a failed wake, in seconds.
pub const WAKE_BACKOFF_BASE_SECS: u64 = 60;
/// Upper bound on the retry delay after repeated failed wakes, in seconds.
pub const WAKE_BACKOFF_MAX_SECS: u64 = 3600;

/// Minimum seconds between a failed wake and its retry: 60s, doubling per consecutive failed
/// wake, capped at one hour. Zero when no wake has failed.
pub fn wake_backoff_secs(consecutive_wake_failures: u32) -> u64 {
    crate::schedule::retry::capped_delay(
        consecutive_wake_failures,
        WAKE_BACKOFF_BASE_SECS,
        WAKE_BACKOFF_MAX_SECS,
    )
}

/// Pull every persisted timestamp that lies after `now_unix` back to `now_unix`.
///
/// The backoff, cooldown and rate window all compare `now` with a stored timestamp. After the
/// clock steps backwards those timestamps lie in the future, and each check would hold for the
/// size of the step plus its own window. A future timestamp is treated as "just now" instead.
pub fn clamp_future_timestamps(state: &mut TriggerState, now_unix: i64) {
    if let Some(last) = state.last_wake_unix.as_mut() {
        *last = (*last).min(now_unix);
    }
    for ts in state.wake_timestamps.iter_mut() {
        *ts = (*ts).min(now_unix);
    }
    for ts in state.dedup_seen.values_mut() {
        *ts = (*ts).min(now_unix);
    }
}

pub struct WakeLimits {
    pub cooldown_secs: u64,
    pub rate_window_secs: u64,
    pub max_wakes_per_window: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Idle,
    Suppressed(&'static str),
    Wake,
}

impl TriggerState {
    fn advance(&mut self, verdict: &ProbeVerdict) {
        self.consecutive_failures = 0;
        if let Some(next) = &verdict.next_state {
            self.cursor_state = next.clone();
        }
    }

    pub fn decide(
        &mut self,
        verdict: &ProbeVerdict,
        now: i64,
        pushed: bool,
        force: bool,
        limits: WakeLimits,
    ) -> Decision {
        let retry = self.consecutive_wake_failures > 0;
        if !verdict.wake {
            // Only a fresh poll can establish that a previously failed condition cleared.
            if !pushed || !retry {
                self.consecutive_wake_failures = 0;
                self.advance(verdict);
            }
            self.last_outcome = Some(TickOutcomeKind::CheckedNoWake);
            return Decision::Idle;
        }
        let delay = wake_backoff_secs(self.consecutive_wake_failures) as i64;
        let by = if retry
            && !force
            && self
                .last_wake_unix
                .is_some_and(|t| now < t.saturating_add(delay))
        {
            "backoff"
        } else if verdict
            .dedup_key
            .as_deref()
            .is_some_and(|key| self.is_dedup_active(key, now, limits.cooldown_secs))
        {
            "cooldown"
        } else if self.wakes_in_window(now, limits.rate_window_secs)
            >= limits.max_wakes_per_window as usize
        {
            "rate_limit"
        } else {
            return Decision::Wake;
        };
        self.suppress(verdict, by)
    }

    /// Suppression never consumes a wake slot or clears an unresolved retry.
    pub fn suppress(&mut self, verdict: &ProbeVerdict, by: &'static str) -> Decision {
        if self.consecutive_wake_failures == 0 {
            self.advance(verdict);
        }
        self.last_outcome = Some(TickOutcomeKind::Suppressed);
        Decision::Suppressed(by)
    }

    /// Persist the claim before running the wake. An interrupted attempt counts against limits.
    pub fn claim(&mut self, verdict: &ProbeVerdict, now: i64) {
        if let Some(key) = &verdict.dedup_key {
            self.dedup_seen.insert(key.clone(), now);
        }
        self.wake_timestamps.push(now);
        self.last_wake_unix = Some(now);
        self.consecutive_wake_failures = self.consecutive_wake_failures.saturating_add(1);
    }

    pub fn fail_wake(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_outcome = Some(TickOutcomeKind::WakeFailed);
    }

    pub fn succeed(&mut self, verdict: &ProbeVerdict) {
        self.advance(verdict);
        self.consecutive_wake_failures = 0;
        self.last_outcome = Some(TickOutcomeKind::Woken);
    }
}
