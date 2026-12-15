//! The `[context]` table (025 contracts/config.md, data-model.md).
//!
//! Every key is optional, so the same type serves each layer — user config, project config, a
//! scenario, a workflow — and [`ContextConfig::merge`] folds them. [`ContextConfig::resolve`]
//! applies defaults and rejects a nonsensical combination outright: a bad threshold is a start-up
//! error, never a silent clamp (Constitution I).

pub use bee_core::runtime_config::{
    ConfigError, ContextConfig, ResolvedContext, DEFAULT_BULKY_TOKENS, DEFAULT_CACHE_TTL_SECS,
    DEFAULT_HARD, DEFAULT_PRECOMPUTE_LEAD, DEFAULT_RECENT_SHARE, DEFAULT_RESULT_CAP_BYTES,
    DEFAULT_RESULT_CAP_SHARE, DEFAULT_RESULT_HEAD_SHARE, DEFAULT_SOFT, DEFAULT_SUMMARY_SHARE,
    DEFAULT_TARGET_GAP, DEFAULT_WORKING_TOKENS,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(c: ContextConfig) -> Result<ResolvedContext, ConfigError> {
        c.resolve(200_000, 4_096)
    }

    #[test]
    fn defaults_follow_the_data_model() {
        let r = resolve(ContextConfig::default()).unwrap();
        assert!(r.compaction, "compaction defaults to enabled");
        assert_eq!((r.soft, r.hard, r.target_gap), (0.60, 0.85, 0.10));
        assert_eq!(r.result_cap_bytes, 24_000);
    }

    #[test]
    fn soft_at_or_above_hard_is_rejected() {
        let c = ContextConfig {
            soft: Some(0.9),
            hard: Some(0.85),
            ..Default::default()
        };
        assert!(resolve(c).unwrap_err().0.contains("soft < hard"));
    }

    #[test]
    fn a_zero_share_is_rejected() {
        let c = ContextConfig {
            result_cap_share: Some(0.0),
            ..Default::default()
        };
        assert!(resolve(c).unwrap_err().0.contains("result_cap_share"));
    }

    #[test]
    fn a_window_too_small_for_the_reply_is_rejected() {
        let err = ContextConfig::default().resolve(6_000, 4_096).unwrap_err();
        assert!(err.0.contains("cannot hold"), "{err}");
    }

    #[test]
    fn merge_takes_the_upper_layer_where_it_is_set() {
        let user = ContextConfig {
            window_tokens: Some(100_000),
            soft: Some(0.5),
            ..Default::default()
        };
        let scenario = ContextConfig {
            window_tokens: Some(32_000),
            ..Default::default()
        };
        let m = user.merge(scenario);
        assert_eq!(m.window_tokens, Some(32_000));
        assert_eq!(m.soft, Some(0.5));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<ContextConfig>("soft = 0.5\nsofft = 0.6").is_err());
    }

    #[test]
    fn precompute_defaults_off_and_validates_bounds() {
        let r = resolve(ContextConfig::default()).unwrap();
        assert!(!r.precompute, "precompute must default to false");
        assert_eq!(r.precompute_lead, DEFAULT_PRECOMPUTE_LEAD);
        assert_eq!(r.cache_ttl_secs, DEFAULT_CACHE_TTL_SECS);
        assert_eq!(r.result_head_share, DEFAULT_RESULT_HEAD_SHARE);

        let bad_lead = ContextConfig {
            precompute_lead: Some(0.90), // >= hard (0.85)
            ..Default::default()
        };
        assert!(resolve(bad_lead).unwrap_err().0.contains("precompute_lead"));

        let bad_ttl = ContextConfig {
            cache_ttl_secs: Some(0),
            ..Default::default()
        };
        assert!(resolve(bad_ttl).unwrap_err().0.contains("cache_ttl_secs"));

        let bad_head = ContextConfig {
            result_head_share: Some(1.0),
            ..Default::default()
        };
        assert!(resolve(bad_head)
            .unwrap_err()
            .0
            .contains("result_head_share"));
    }
}
