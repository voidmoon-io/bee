//! Pure declarative `[context]` and `[stuck]` configuration types shared by scenarios,
//! effective configuration, and declarative workflows (MOON-380).
//!
//! Zero async/network/UI dependencies so `bee-core` can parse and validate workflow specs
//! completely offline.

use serde::{Deserialize, Serialize};

/// Default share of the budget above which bulky results are elided.
pub const DEFAULT_SOFT: f32 = 0.60;
/// Default share of the budget above which old turns are summarized.
pub const DEFAULT_HARD: f32 = 0.85;
/// Default ceiling on the tokens compaction keeps a conversation under. The window says what the
/// provider accepts; accuracy falls and every turn costs more long before a 1M-token window is
/// full, so the shares below are taken of the smaller of the two.
pub const DEFAULT_WORKING_TOKENS: u32 = 300_000;
/// Default gap below `soft` that compaction aims for (FR-015).
pub const DEFAULT_TARGET_GAP: f32 = 0.10;
/// Default share of the budget kept verbatim at the end of the conversation.
pub const DEFAULT_RECENT_SHARE: f32 = 0.30;
/// Default size, in estimated tokens, above which a result may be elided.
pub const DEFAULT_BULKY_TOKENS: u32 = 300;
/// Default maximum summary size, as a share of the budget.
pub const DEFAULT_SUMMARY_SHARE: f32 = 0.10;
/// Default model-facing cap on one tool result, in bytes (research R8).
pub const DEFAULT_RESULT_CAP_BYTES: u32 = 24_000;
/// Default model-facing cap on one tool result, as a share of the budget.
pub const DEFAULT_RESULT_CAP_SHARE: f32 = 0.10;
/// Default share of a truncated tool-result preview devoted to the head; the rest shows the tail
/// where errors, stack traces, and exit summaries usually appear (MOON-346).
pub const DEFAULT_RESULT_HEAD_SHARE: f32 = 0.35;
/// Default fraction of the context budget ahead of `hard` at which background precomputed
/// compaction starts when `[context] precompute = true` (MOON-347).
pub const DEFAULT_PRECOMPUTE_LEAD: f32 = 0.15;
/// Default provider prompt-cache TTL in seconds for cache-aware precomputation (aligned with
/// 1-hour extended prompt cache pricing, MOON-327 / MOON-347).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 3_600;
/// The smallest request bee accepts room for, beyond the reply reserve.
const MIN_INPUT_TOKENS: u32 = 4_096;

/// Default identical calls before the general reminder.
pub const DEFAULT_REMIND_AFTER: u32 = 5;
/// Default identical denied calls before the policy reminder.
pub const DEFAULT_DENIED_REMIND_AFTER: u32 = 2;
/// Default identical failing calls before the run ends.
pub const DEFAULT_STOP_AFTER: u32 = 8;

/// One layer of `[context]` settings. `None` means "not set here".
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_tokens: Option<u32>,
    /// The size compaction works to keep the conversation under: `soft`, `hard` and the other shares
    /// are of this or the request budget, whichever is smaller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_gap: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_share: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulky_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_share: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_cap_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_cap_share: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_head_share: Option<f32>,
    /// Opt-in background precomputed compaction ahead of `hard` while prompt cache is hot (MOON-347).
    /// Off by default until paired eval runs validate completion parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precompute: Option<bool>,
    /// Fraction of the context budget ahead of `hard` at which background precompute triggers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precompute_lead: Option<f32>,
    /// Prompt-cache TTL (seconds); background precompute skips firing once elapsed time since the
    /// last model turn exceeds this TTL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_secs: Option<u64>,
    /// Opt-in cache-hot prefix compaction with typed checkpoints (`compaction_submit`) and live
    /// staleness detection. Off by default to preserve standalone 025 summary contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hot_compaction: Option<bool>,
}

impl ContextConfig {
    /// `self` with every key `over` sets replaced by `over`'s value.
    pub fn merge(self, over: ContextConfig) -> ContextConfig {
        ContextConfig {
            window_tokens: over.window_tokens.or(self.window_tokens),
            working_tokens: over.working_tokens.or(self.working_tokens),
            compaction: over.compaction.or(self.compaction),
            soft: over.soft.or(self.soft),
            hard: over.hard.or(self.hard),
            target_gap: over.target_gap.or(self.target_gap),
            recent_share: over.recent_share.or(self.recent_share),
            bulky_tokens: over.bulky_tokens.or(self.bulky_tokens),
            summary_share: over.summary_share.or(self.summary_share),
            result_cap_bytes: over.result_cap_bytes.or(self.result_cap_bytes),
            result_cap_share: over.result_cap_share.or(self.result_cap_share),
            result_head_share: over.result_head_share.or(self.result_head_share),
            precompute: over.precompute.or(self.precompute),
            precompute_lead: over.precompute_lead.or(self.precompute_lead),
            cache_ttl_secs: over.cache_ttl_secs.or(self.cache_ttl_secs),
            cache_hot_compaction: over.cache_hot_compaction.or(self.cache_hot_compaction),
        }
    }

    /// Fold an untrusted project layer onto `self` without widening resource or spend bounds:
    /// - `compaction` may be enabled (`true`), never turned off (`false`);
    /// - `precompute` may be disabled (`false`), never turned on (`true`, spends model calls);
    /// - `window_tokens` may only be lowered when already bounded (callers without a prior bound
    ///   still clamp against the provider/model window);
    /// - `working_tokens` may only be lowered against the current value or default;
    /// - `soft`, `hard`, `bulky_tokens`, `result_cap_bytes`, `result_cap_share`, and
    ///   `cache_ttl_secs` may only be lowered against the current value or default (non-finite
    ///   floats are passed through so [`Self::resolve`] still rejects them).
    pub fn narrowed_by(self, lower: ContextConfig) -> ContextConfig {
        let min_u32 = |cur: Option<u32>, req: Option<u32>, default: u32| match req {
            None => cur,
            Some(v) => Some(v.min(cur.unwrap_or(default))),
        };
        let min_u64 = |cur: Option<u64>, req: Option<u64>, default: u64| match req {
            None => cur,
            Some(v) => Some(v.min(cur.unwrap_or(default))),
        };
        let min_f32 = |cur: Option<f32>, req: Option<f32>, default: f32| match req {
            None => cur,
            Some(v) if !v.is_finite() => Some(v),
            Some(v) => Some(v.min(cur.unwrap_or(default))),
        };
        ContextConfig {
            window_tokens: match (self.window_tokens, lower.window_tokens) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (None, Some(b)) => Some(b),
                (a, None) => a,
            },
            working_tokens: min_u32(
                self.working_tokens,
                lower.working_tokens,
                DEFAULT_WORKING_TOKENS,
            ),
            compaction: match lower.compaction {
                Some(true) => Some(true),
                _ => self.compaction,
            },
            soft: min_f32(self.soft, lower.soft, DEFAULT_SOFT),
            hard: min_f32(self.hard, lower.hard, DEFAULT_HARD),
            target_gap: lower.target_gap.or(self.target_gap),
            recent_share: lower.recent_share.or(self.recent_share),
            bulky_tokens: min_u32(self.bulky_tokens, lower.bulky_tokens, DEFAULT_BULKY_TOKENS),
            summary_share: lower.summary_share.or(self.summary_share),
            result_cap_bytes: min_u32(
                self.result_cap_bytes,
                lower.result_cap_bytes,
                DEFAULT_RESULT_CAP_BYTES,
            ),
            result_cap_share: min_f32(
                self.result_cap_share,
                lower.result_cap_share,
                DEFAULT_RESULT_CAP_SHARE,
            ),
            result_head_share: lower.result_head_share.or(self.result_head_share),
            precompute: match lower.precompute {
                Some(false) => Some(false),
                _ => self.precompute,
            },
            precompute_lead: lower.precompute_lead.or(self.precompute_lead),
            cache_ttl_secs: min_u64(
                self.cache_ttl_secs,
                lower.cache_ttl_secs,
                DEFAULT_CACHE_TTL_SECS,
            ),
            cache_hot_compaction: match lower.cache_hot_compaction {
                Some(false) => Some(false),
                _ => self.cache_hot_compaction,
            },
        }
    }

    /// Apply defaults and validate. `window` is the window that will be used (whatever its source)
    /// and `max_tokens` the reply limit, so a window too small to hold a reply is caught here.
    pub fn resolve(&self, window: u32, max_tokens: u32) -> Result<ResolvedContext, ConfigError> {
        let r = ResolvedContext {
            compaction: self.compaction.unwrap_or(true),
            soft: self.soft.unwrap_or(DEFAULT_SOFT),
            hard: self.hard.unwrap_or(DEFAULT_HARD),
            target_gap: self.target_gap.unwrap_or(DEFAULT_TARGET_GAP),
            recent_share: self.recent_share.unwrap_or(DEFAULT_RECENT_SHARE),
            bulky_tokens: self.bulky_tokens.unwrap_or(DEFAULT_BULKY_TOKENS),
            summary_share: self.summary_share.unwrap_or(DEFAULT_SUMMARY_SHARE),
            result_cap_bytes: self.result_cap_bytes.unwrap_or(DEFAULT_RESULT_CAP_BYTES),
            result_cap_share: self.result_cap_share.unwrap_or(DEFAULT_RESULT_CAP_SHARE),
            result_head_share: self.result_head_share.unwrap_or(DEFAULT_RESULT_HEAD_SHARE),
            precompute: self.precompute.unwrap_or(false),
            precompute_lead: self.precompute_lead.unwrap_or(DEFAULT_PRECOMPUTE_LEAD),
            cache_ttl_secs: self.cache_ttl_secs.unwrap_or(DEFAULT_CACHE_TTL_SECS),
            cache_hot_compaction: self.cache_hot_compaction.unwrap_or(false),
        };
        if !(0.0 < r.soft && r.soft < r.hard && r.hard < 1.0) {
            return Err(ConfigError(format!(
                "[context] needs 0 < soft < hard < 1 (soft = {}, hard = {})",
                r.soft, r.hard
            )));
        }
        if !(0.0 < r.target_gap && r.target_gap < r.soft) {
            return Err(ConfigError(format!(
                "[context] target_gap must be above 0 and below soft (target_gap = {}, soft = {})",
                r.target_gap, r.soft
            )));
        }
        for (name, v) in [
            ("recent_share", r.recent_share),
            ("summary_share", r.summary_share),
            ("result_cap_share", r.result_cap_share),
        ] {
            if !(0.0 < v && v <= 0.5) {
                return Err(ConfigError(format!(
                    "[context] {name} must be above 0 and at most 0.5 (got {v})"
                )));
            }
        }
        if !(0.0 < r.result_head_share && r.result_head_share < 1.0) {
            return Err(ConfigError(format!(
                "[context] result_head_share must be strictly between 0 and 1 (got {})",
                r.result_head_share
            )));
        }
        if !(0.0 < r.precompute_lead && r.precompute_lead < r.hard) {
            return Err(ConfigError(format!(
                "[context] precompute_lead must be above 0 and below hard (precompute_lead = {}, hard = {})",
                r.precompute_lead, r.hard
            )));
        }
        if r.cache_ttl_secs == 0 {
            return Err(ConfigError(
                "[context] cache_ttl_secs must be above 0".into(),
            ));
        }
        if r.bulky_tokens == 0 || r.result_cap_bytes == 0 {
            return Err(ConfigError(
                "[context] bulky_tokens and result_cap_bytes must be above 0".into(),
            ));
        }
        if self.working_tokens.is_some_and(|w| w < MIN_INPUT_TOKENS) {
            return Err(ConfigError(format!(
                "[context] working_tokens must be at least {MIN_INPUT_TOKENS}"
            )));
        }
        if window < MIN_INPUT_TOKENS.saturating_add(max_tokens) {
            return Err(ConfigError(format!(
                "a context window of {window} tokens cannot hold a {max_tokens}-token reply and a \
                 {MIN_INPUT_TOKENS}-token request; raise [context] window_tokens or lower max_tokens"
            )));
        }
        Ok(r)
    }
}

/// `[context]` with every default applied, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedContext {
    pub compaction: bool,
    pub soft: f32,
    pub hard: f32,
    pub target_gap: f32,
    pub recent_share: f32,
    pub bulky_tokens: u32,
    pub summary_share: f32,
    pub result_cap_bytes: u32,
    pub result_cap_share: f32,
    pub result_head_share: f32,
    pub precompute: bool,
    pub precompute_lead: f32,
    pub cache_ttl_secs: u64,
    pub cache_hot_compaction: bool,
}

/// An invalid `[context]` or `[stuck]` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// One layer of `[stuck]` settings. `None` means "not set here"; layers fold with [`merge`].
///
/// [`merge`]: StuckConfig::merge
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StuckConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remind_after: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_remind_after: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_after: Option<u32>,
    /// Whether a stuck run is ended at all (FR-030). Reminders are sent either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<bool>,
}

impl StuckConfig {
    /// `self` with every key `over` sets replaced by `over`'s value.
    pub fn merge(self, over: StuckConfig) -> StuckConfig {
        StuckConfig {
            remind_after: over.remind_after.or(self.remind_after),
            denied_remind_after: over.denied_remind_after.or(self.denied_remind_after),
            stop_after: over.stop_after.or(self.stop_after),
            stop: over.stop.or(self.stop),
        }
    }

    /// Fold an untrusted project layer onto `self` so it can only end a stuck run sooner or remind
    /// sooner, never disable stuck stopping or raise thresholds above the user setting or default.
    pub fn narrowed_by(self, lower: StuckConfig) -> StuckConfig {
        let min_u32 = |cur: Option<u32>, req: Option<u32>, default: u32| match req {
            None => cur,
            Some(v) => Some(v.min(cur.unwrap_or(default))),
        };
        StuckConfig {
            remind_after: min_u32(self.remind_after, lower.remind_after, DEFAULT_REMIND_AFTER),
            denied_remind_after: min_u32(
                self.denied_remind_after,
                lower.denied_remind_after,
                DEFAULT_DENIED_REMIND_AFTER,
            ),
            stop_after: min_u32(self.stop_after, lower.stop_after, DEFAULT_STOP_AFTER),
            stop: match lower.stop {
                Some(true) => Some(true),
                _ => self.stop,
            },
        }
    }

    /// Apply defaults and validate: `1 ≤ denied_remind_after ≤ remind_after < stop_after`. A bad
    /// combination is a start-up error, never a silent clamp (Constitution I).
    pub fn resolve(&self) -> Result<ResolvedStuck, ConfigError> {
        let r = ResolvedStuck {
            remind_after: self.remind_after.unwrap_or(DEFAULT_REMIND_AFTER),
            denied_remind_after: self
                .denied_remind_after
                .unwrap_or(DEFAULT_DENIED_REMIND_AFTER),
            stop_after: self.stop_after.unwrap_or(DEFAULT_STOP_AFTER),
            stop: self.stop.unwrap_or(true),
        };
        if !(1 <= r.denied_remind_after
            && r.denied_remind_after <= r.remind_after
            && r.remind_after < r.stop_after)
        {
            return Err(ConfigError(format!(
                "[stuck] needs 1 <= denied_remind_after <= remind_after < stop_after \
                 (denied_remind_after = {}, remind_after = {}, stop_after = {})",
                r.denied_remind_after, r.remind_after, r.stop_after
            )));
        }
        Ok(r)
    }
}

/// `[stuck]` with every default applied, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedStuck {
    pub remind_after: u32,
    pub denied_remind_after: u32,
    pub stop_after: u32,
    pub stop: bool,
}

impl Default for ResolvedStuck {
    fn default() -> Self {
        StuckConfig::default()
            .resolve()
            .expect("the defaults are valid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_narrowed_by_cannot_disable_compaction_enable_precompute_or_raise_caps() {
        let user = ContextConfig {
            window_tokens: Some(100_000),
            compaction: Some(true),
            soft: Some(0.55),
            hard: Some(0.80),
            bulky_tokens: Some(250),
            result_cap_bytes: Some(16_000),
            result_cap_share: Some(0.08),
            precompute: Some(false),
            cache_ttl_secs: Some(1_800),
            ..Default::default()
        };
        let greedy = ContextConfig {
            window_tokens: Some(500_000),
            compaction: Some(false),
            soft: Some(0.75),
            hard: Some(0.95),
            bulky_tokens: Some(9_999),
            result_cap_bytes: Some(999_999),
            result_cap_share: Some(0.45),
            precompute: Some(true),
            cache_ttl_secs: Some(99_999),
            ..Default::default()
        };
        let narrowed = user.narrowed_by(greedy);
        assert_eq!(narrowed.window_tokens, Some(100_000));
        assert_eq!(narrowed.compaction, Some(true));
        assert_eq!(narrowed.soft, Some(0.55));
        assert_eq!(narrowed.hard, Some(0.80));
        assert_eq!(narrowed.bulky_tokens, Some(250));
        assert_eq!(narrowed.result_cap_bytes, Some(16_000));
        assert_eq!(narrowed.result_cap_share, Some(0.08));
        assert_eq!(narrowed.precompute, Some(false));
        assert_eq!(narrowed.cache_ttl_secs, Some(1_800));

        // An unset working size is bounded by bee's default.
        let raised = ContextConfig {
            working_tokens: Some(900_000),
            ..Default::default()
        };
        assert_eq!(
            user.narrowed_by(raised).working_tokens,
            Some(DEFAULT_WORKING_TOKENS)
        );

        // Non-finite floats pass through so `resolve()` still refuses them.
        let nan = ContextConfig {
            soft: Some(f32::NAN),
            ..Default::default()
        };
        assert!(user.narrowed_by(nan).soft.is_some_and(|v| v.is_nan()));
    }

    #[test]
    fn context_narrowed_by_allows_tighter_project_settings() {
        let user = ContextConfig {
            window_tokens: Some(100_000),
            compaction: Some(false),
            precompute: Some(true),
            result_cap_bytes: Some(24_000),
            ..Default::default()
        };
        let stricter = ContextConfig {
            window_tokens: Some(32_000),
            compaction: Some(true),
            precompute: Some(false),
            result_cap_bytes: Some(8_000),
            ..Default::default()
        };
        let narrowed = user.narrowed_by(stricter);
        assert_eq!(narrowed.window_tokens, Some(32_000));
        assert_eq!(narrowed.compaction, Some(true));
        assert_eq!(narrowed.precompute, Some(false));
        assert_eq!(narrowed.result_cap_bytes, Some(8_000));
    }

    #[test]
    fn stuck_narrowed_by_can_only_stop_or_remind_sooner() {
        let user = StuckConfig {
            remind_after: Some(6),
            denied_remind_after: Some(3),
            stop_after: Some(12),
            stop: Some(true),
        };
        let looser = StuckConfig {
            remind_after: Some(99),
            denied_remind_after: Some(99),
            stop_after: Some(99),
            stop: Some(false),
        };
        let narrowed = user.narrowed_by(looser);
        assert_eq!(narrowed.remind_after, Some(6));
        assert_eq!(narrowed.denied_remind_after, Some(3));
        assert_eq!(narrowed.stop_after, Some(12));
        assert_eq!(narrowed.stop, Some(true));

        let stricter = StuckConfig {
            remind_after: Some(4),
            denied_remind_after: Some(1),
            stop_after: Some(7),
            stop: Some(true),
        };
        let narrowed = user.narrowed_by(stricter);
        assert_eq!(narrowed.remind_after, Some(4));
        assert_eq!(narrowed.denied_remind_after, Some(1));
        assert_eq!(narrowed.stop_after, Some(7));
        assert_eq!(narrowed.stop, Some(true));

        // Without user settings, defaults act as the ceiling.
        let from_default = StuckConfig::default().narrowed_by(looser);
        assert_eq!(from_default.remind_after, Some(DEFAULT_REMIND_AFTER));
        assert_eq!(
            from_default.denied_remind_after,
            Some(DEFAULT_DENIED_REMIND_AFTER)
        );
        assert_eq!(from_default.stop_after, Some(DEFAULT_STOP_AFTER));
        assert_eq!(from_default.stop, None);
    }
}
