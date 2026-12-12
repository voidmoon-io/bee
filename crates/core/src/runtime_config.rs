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
}

impl ContextConfig {
    /// `self` with every key `over` sets replaced by `over`'s value.
    pub fn merge(self, over: ContextConfig) -> ContextConfig {
        ContextConfig {
            window_tokens: over.window_tokens.or(self.window_tokens),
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
