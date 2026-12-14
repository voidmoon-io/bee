//! Per-model pricing, cache multipliers, and cost computation.
//!
//! Rates are provider **list prices per 1M tokens**, current as of [`PRICING_VERSION`]. Records
//! always store raw token counts as the source of truth; cost is derived here and can be recomputed
//! dynamically over historical logs when the table expands, without mutating `events.jsonl`. Models
//! not in the table (local `openai-compat`/Ollama endpoints, the `mock` provider, or anything
//! unrecognized) are **unpriced** — [`cost`] returns `None` rather than guessing.
//!
//! [`Usage`] counts are **exclusive remainders** across providers: `input_tokens` is uncached
//! input, `output_tokens` excludes `reasoning_tokens`, and `cache_read_tokens` /
//! `cache_write_tokens` are additive buckets billed at each model's `cache_read_mult` and
//! `cache_write_mult` multiples of `input`.

use crate::provider::Usage;

/// The date these rates were captured. Stamped on every record for reproducibility.
pub const PRICING_VERSION: &str = "2026-11-29";

/// Per-1M-token rates and prompt-cache multipliers for one model.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rates {
    /// Uncached input USD per 1M tokens.
    pub input: f64,
    /// Output (and reasoning) USD per 1M tokens.
    pub output: f64,
    /// Multiplier on `input` for `cache_read_tokens` (e.g. `0.1` for 90% discount, `0.05` on
    /// Claude 5.5, `0.5` on GPT-4o).
    pub cache_read_mult: f64,
    /// Multiplier on `input` for `cache_write_tokens` (`1.25` for Anthropic 5m TTL, `0.0` for
    /// OpenAI / Gemini implicit caching where writes carry no separate surcharge).
    pub cache_write_mult: f64,
    /// Multiplier on `input` for `cache_write_1h_tokens` (`2.0` for Anthropic 1h TTL, `0.0` for
    /// providers without separate 1-hour cache-write billing).
    pub cache_write_1h_mult: f64,
}

/// Match `base` either exact or followed by `-` / `.` version or date suffixes (e.g.
/// `claude-sonnet-4-5-20250929`, `gpt-4o-2024-11-20`, `gpt-5.4-mini`).
fn matches_prefix(model: &str, base: &str) -> bool {
    model == base
        || model
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('.'))
}

/// Bare model name without any `<provider>/` prefix.
fn bare_model(model_id: &str) -> &str {
    model_id.rsplit('/').next().unwrap_or(model_id).trim()
}

/// Look up rates for `model_id` at `usage` (some models switch tiers on prompt length).
/// The provider prefix, if any, is ignored unless it is `mock/`. `None` ⇒ unpriced.
pub fn rates_for(model_id: &str, usage: &Usage) -> Option<Rates> {
    if model_id.starts_with("mock/") {
        return None;
    }
    let m = bare_model(model_id);
    let prompt_tokens = usage.input_tokens as u64
        + usage.cache_read_tokens as u64
        + usage.total_cache_write_tokens();
    let r = |input, output, cache_read_mult, cache_write_mult| {
        Some(Rates {
            input,
            output,
            cache_read_mult,
            cache_write_mult,
            cache_write_1h_mult: if cache_write_mult > 0.0 { 2.0 } else { 0.0 },
        })
    };

    // --- Anthropic Claude 5 & 4.x (specific prefixes before shorter bases) ---------------------
    if matches_prefix(m, "claude-fable-5-2") {
        return r(10.0, 50.0, 0.025, 1.25);
    }
    if matches_prefix(m, "claude-fable-5") || matches_prefix(m, "claude-mythos-5") {
        return r(10.0, 50.0, 0.1, 1.25);
    }
    if matches_prefix(m, "claude-opus-5-5") || matches_prefix(m, "claude-opus-5") {
        return r(5.0, 25.0, 0.05, 1.25);
    }
    if matches_prefix(m, "claude-sonnet-5-5") {
        return r(3.0, 15.0, 0.05, 1.25);
    }
    if matches_prefix(m, "claude-haiku-5-5") || matches_prefix(m, "claude-haiku-5") {
        return if prompt_tokens > 100_000 {
            r(2.0, 10.0, 0.05, 1.25)
        } else {
            r(1.0, 5.0, 0.05, 1.25)
        };
    }
    if matches_prefix(m, "claude-opus-4-8")
        || matches_prefix(m, "claude-opus-4-7")
        || matches_prefix(m, "claude-opus-4-6")
        || matches_prefix(m, "claude-opus-4-5")
    {
        return r(5.0, 25.0, 0.1, 1.25);
    }
    // Sonnet 5 had an intro rate ($2/$10 through 2026-08-31); list price is used here so cost is
    // never understated.
    if matches_prefix(m, "claude-sonnet-5")
        || matches_prefix(m, "claude-sonnet-4-6")
        || matches_prefix(m, "claude-sonnet-4-5")
        || matches_prefix(m, "claude-sonnet-4")
    {
        return r(3.0, 15.0, 0.1, 1.25);
    }
    if matches_prefix(m, "claude-haiku-4-5") {
        return r(1.0, 5.0, 0.1, 1.25);
    }

    // --- OpenAI (cache_write_mult = 0.0; cached reads billed at OpenAI's model discount) -------
    if matches_prefix(m, "gpt-5") {
        if m.contains("-nano") {
            return r(0.05, 0.40, 0.10, 0.0);
        }
        if m.contains("-mini") {
            return r(0.25, 2.00, 0.10, 0.0);
        }
        if m.contains("-pro") {
            return r(15.0, 120.0, 0.10, 0.0);
        }
        return r(1.25, 10.0, 0.10, 0.0);
    }
    if matches_prefix(m, "gpt-4.1-nano") {
        return r(0.10, 0.40, 0.25, 0.0);
    }
    if matches_prefix(m, "gpt-4.1-mini") {
        return r(0.40, 1.60, 0.25, 0.0);
    }
    if matches_prefix(m, "gpt-4.1") {
        return r(2.00, 8.00, 0.25, 0.0);
    }
    if matches_prefix(m, "gpt-4o-mini") {
        return r(0.15, 0.60, 0.50, 0.0);
    }
    if matches_prefix(m, "gpt-4o") {
        return r(2.50, 10.00, 0.50, 0.0);
    }
    if matches_prefix(m, "o3-mini") {
        return r(1.10, 4.40, 0.50, 0.0);
    }
    if matches_prefix(m, "o3-pro") {
        return r(20.00, 80.00, 0.50, 0.0);
    }
    if matches_prefix(m, "o3") {
        return r(2.00, 8.00, 0.25, 0.0);
    }
    if matches_prefix(m, "o4-mini") {
        return r(1.10, 4.40, 0.25, 0.0);
    }

    // --- Google Gemini 2.5 & 3.x ---------------------------------------------------------------
    if matches_prefix(m, "gemini-2.5-flash-lite") {
        return r(0.10, 0.40, 0.10, 0.0);
    }
    if matches_prefix(m, "gemini-2.5-flash") {
        return r(0.30, 2.50, 0.10, 0.0);
    }
    if matches_prefix(m, "gemini-2.5-pro") {
        return if prompt_tokens > 200_000 {
            r(2.50, 15.00, 0.10, 0.0)
        } else {
            r(1.25, 10.00, 0.10, 0.0)
        };
    }
    if matches_prefix(m, "gemini-3") {
        if m.contains("flash-lite") {
            return r(0.25, 1.50, 0.10, 0.0);
        }
        if m.contains("flash") {
            return r(0.50, 3.00, 0.10, 0.0);
        }
        return r(2.00, 12.00, 0.10, 0.0);
    }

    // --- Fallback to Rig's built-in model catalog for other explicit `<vendor>/<model>` ids ----
    // Bee's hand-maintained table above stays primary (preserving tiered prompt pricing and 1h
    // cache-write rates). Catalog rows with zero input+output pricing are treated as unpriced so
    // free/placeholder catalog entries never fabricate `$0.00` cloud spend.
    let p = crate::provider::limits::catalog_spec(model_id)?.pricing?;
    if p.input <= 0.0 && p.output <= 0.0 {
        return None;
    }
    let cache_read_mult = if p.input > 0.0 {
        p.cache_read.map_or(1.0, |rate| rate / p.input)
    } else {
        0.0
    };
    let cache_write_mult = if p.input > 0.0 {
        p.cache_write.map_or(0.0, |rate| rate / p.input)
    } else {
        0.0
    };
    Some(Rates {
        input: p.input,
        output: p.output,
        cache_read_mult,
        cache_write_mult,
        cache_write_1h_mult: 0.0,
    })
}

/// Base rates for `model_id` (evaluated at standard prompt-size tier). `None` ⇒ unpriced.
pub fn rates(model_id: &str) -> Option<Rates> {
    rates_for(model_id, &Usage::default())
}

/// USD cost of one call's `usage` on `model_id`, or `None` when the model is unpriced.
pub fn cost(model_id: &str, usage: &Usage) -> Option<f64> {
    let r = rates_for(model_id, usage)?;
    let per = |tokens: u32, rate: f64| tokens as f64 * rate / 1_000_000.0;
    Some(
        per(usage.input_tokens, r.input)
            + per(usage.output_tokens, r.output)
            + per(usage.reasoning_tokens, r.output)
            + per(usage.cache_read_tokens, r.input * r.cache_read_mult)
            + per(usage.cache_write_tokens, r.input * r.cache_write_mult)
            + per(usage.cache_write_1h_tokens, r.input * r.cache_write_1h_mult),
    )
}

/// Estimated USD saved on prompt tokens compared with billing `(input + cache_read + cache_write)`
/// at the plain uncached input rate. Can be negative when a call wrote to cache without reading.
/// Note: for models with `cache_write_mult == 0.0`, `cache_write_tokens` is expected to be `0`; if
/// non-zero, writes are treated as uncharged rather than saved.
pub fn cache_savings_usd(model_id: &str, usage: &Usage) -> Option<f64> {
    let r = rates_for(model_id, usage)?;
    let read_saved =
        usage.cache_read_tokens as f64 * r.input * (1.0 - r.cache_read_mult) / 1_000_000.0;
    let write_5m_surcharge = if r.cache_write_mult > 0.0 {
        usage.cache_write_tokens as f64 * r.input * (r.cache_write_mult - 1.0) / 1_000_000.0
    } else {
        0.0
    };
    let write_1h_surcharge = if r.cache_write_1h_mult > 0.0 {
        usage.cache_write_1h_tokens as f64 * r.input * (r.cache_write_1h_mult - 1.0) / 1_000_000.0
    } else {
        0.0
    };
    Some(read_saved - write_5m_surcharge - write_1h_surcharge)
}

/// Whether a model id is priced (in the table). Handy for reports that separate priced vs unpriced.
pub fn is_priced(model_id: &str) -> bool {
    rates(model_id).is_some()
}

/// Whether a record came from a known hosted cloud provider (`anthropic/`, `openai/`, `gemini/`)
/// whose models are expected to have list prices — as opposed to `openai-compat/` or `mock/`.
pub fn is_known_cloud_provider(provider: &str, model_id: &str) -> bool {
    if let Some((prefix, _)) = model_id.split_once('/') {
        matches!(prefix, "anthropic" | "openai" | "gemini")
    } else {
        matches!(provider, "anthropic" | "openai" | "gemini")
    }
}

/// Infer the upstream vendor (`"anthropic"`, `"openai"`, `"gemini"`) for `model_id` when known.
/// Used to attribute `openai-compat/gpt-4o` style records to `credits.openai` without misattributing
/// local `openai-compat/qwen2.5-coder` endpoints.
pub fn model_vendor(model_id: &str) -> Option<&'static str> {
    if let Some((prefix, _)) = model_id.split_once('/') {
        match prefix {
            "anthropic" => return Some("anthropic"),
            "openai" => return Some("openai"),
            "gemini" => return Some("gemini"),
            "mock" => return None,
            _ => {}
        }
    }
    let m = bare_model(model_id);
    if m.starts_with("claude-") {
        Some("anthropic")
    } else if matches_prefix(m, "gpt-5")
        || matches_prefix(m, "gpt-4.1")
        || matches_prefix(m, "gpt-4o")
        || matches_prefix(m, "o3")
        || matches_prefix(m, "o4-mini")
    {
        Some("openai")
    } else if m.starts_with("gemini-") {
        Some("gemini")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(input: u32, output: u32) -> Usage {
        Usage {
            input_tokens: input,
            output_tokens: output,
            ..Default::default()
        }
    }

    #[test]
    fn opus_plain_cost() {
        // 1M input @ $5 + 1M output @ $25 = $30.
        let c = cost("anthropic/claude-opus-4-8", &usage(1_000_000, 1_000_000)).unwrap();
        assert!((c - 30.0).abs() < 1e-9, "{c}");
    }

    #[test]
    fn cache_and_reasoning_are_priced() {
        let u = Usage {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 1_000_000,  // 0.1 × $5 = $0.50
            cache_write_tokens: 1_000_000, // 1.25 × $5 = $6.25
            reasoning_tokens: 1_000_000,   // billed as output: $25,
            cache_write_1h_tokens: 0,
        };
        let c = cost("claude-opus-4-8", &u).unwrap();
        assert!((c - (0.5 + 6.25 + 25.0)).abs() < 1e-9, "{c}");
    }

    #[test]
    fn claude_5_family_and_cache_multipliers() {
        let u_cache = Usage {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 1_000_000,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cache_write_1h_tokens: 0,
        };
        // Opus 5.5: $5/M input, 0.05× cache read = $0.25/M.
        assert!((cost("anthropic/claude-opus-5-5", &u_cache).unwrap() - 0.25).abs() < 1e-9);
        // Sonnet 5.5: $3/M input, 0.05× cache read = $0.15/M (must NOT collide with claude-sonnet-5's 0.1×).
        assert!((cost("anthropic/claude-sonnet-5-5", &u_cache).unwrap() - 0.15).abs() < 1e-9);
        assert!((cost("anthropic/claude-sonnet-5", &u_cache).unwrap() - 0.30).abs() < 1e-9);
        // Fable 5.2: $10/M input, 0.025× cache read = $0.25/M.
        assert!((cost("anthropic/claude-fable-5-2", &u_cache).unwrap() - 0.25).abs() < 1e-9);
    }

    #[test]
    fn haiku_5_5_switches_tier_above_100k_prompt_tokens() {
        let small = usage(100_000, 0);
        let large = usage(100_001, 0);
        assert!((cost("claude-haiku-5-5", &small).unwrap() - 0.10).abs() < 1e-9);
        assert!((cost("claude-haiku-5-5", &large).unwrap() - 0.200002).abs() < 1e-9);
    }

    #[test]
    fn openai_models_price_cached_tokens_once_with_zero_write_mult() {
        let r = rates("openai/gpt-5").unwrap();
        assert_eq!(r.cache_write_mult, 0.0);
        assert!((r.cache_read_mult - 0.10).abs() < 1e-9);

        // 500k uncached + 500k cached on gpt-4o ($2.50/M input, 0.5× cached = $1.25/M):
        // $1.25 + $0.625 = $1.875 (never double-counting cached tokens on top of prompt_tokens).
        let u = Usage {
            input_tokens: 500_000,
            output_tokens: 0,
            cache_read_tokens: 500_000,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cache_write_1h_tokens: 0,
        };
        let c = cost("openai/gpt-4o-2024-11-20", &u).unwrap();
        assert!((c - 1.875).abs() < 1e-9, "{c}");

        // Check mini/nano/o-series specificity.
        assert!(rates("openai/gpt-5-mini").unwrap().input < rates("openai/gpt-5").unwrap().input);
        assert!(
            rates("openai/gpt-4.1-mini").unwrap().input < rates("openai/gpt-4.1").unwrap().input
        );
        assert!(rates("openai/o3-mini").is_some());
        assert!(rates("openai/o4-mini-2025-04-16").is_some());
    }

    #[test]
    fn gemini_and_dated_suffixes_match_cleanly() {
        assert!(is_priced("anthropic/claude-sonnet-4-5-20250929"));
        assert!(is_priced("openai/gpt-4o-2024-11-20"));
        assert!(is_priced("gemini/gemini-2.5-pro-preview-06-05"));
        assert!(is_priced("gemini/gemini-2.5-flash"));
        assert!(is_priced("gemini/gemini-3-pro-preview"));
        assert!(is_priced("gemini/gemini-3.1-flash-lite"));
    }

    #[test]
    fn cache_savings_subtracts_write_premium() {
        let u = Usage {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 1_000_000, // saves 0.9 × $5 = $4.50
            cache_write_tokens: 200_000,  // costs 0.25 × $5 × 0.2 = $0.25 extra
            reasoning_tokens: 0,
            cache_write_1h_tokens: 0,
        };
        let saved = cache_savings_usd("anthropic/claude-opus-4-8", &u).unwrap();
        assert!((saved - 4.25).abs() < 1e-9, "{saved}");
    }

    #[test]
    fn one_hour_cache_writes_are_priced_at_twice_input_separately_from_five_minute_writes() {
        let u = Usage {
            input_tokens: 100_000, // $5 × 0.1 = $0.50
            output_tokens: 0,
            cache_read_tokens: 500_000,     // 0.1 × $5 × 0.5 = $0.25
            cache_write_tokens: 200_000,    // 1.25 × $5 × 0.2 = $1.25
            cache_write_1h_tokens: 300_000, // 2.0 × $5 × 0.3 = $3.00
            reasoning_tokens: 0,
        };
        let c = cost("anthropic/claude-opus-4-8", &u).unwrap();
        assert!((c - 5.0).abs() < 1e-9, "expected $5.00, got {c}");

        // Savings: read saves 0.9×$5×0.5 = $2.25; 5m surcharge = 0.25×$5×0.2 = $0.25;
        // 1h surcharge = 1.0×$5×0.3 = $1.50 => net savings $0.50.
        let saved = cache_savings_usd("anthropic/claude-opus-4-8", &u).unwrap();
        assert!((saved - 0.50).abs() < 1e-9, "expected $0.50, got {saved}");
    }

    #[test]
    fn provider_prefix_is_ignored() {
        assert_eq!(
            cost("anthropic/claude-haiku-4-5", &usage(1_000_000, 0)),
            cost("claude-haiku-4-5", &usage(1_000_000, 0))
        );
    }

    #[test]
    fn local_and_mock_are_unpriced_and_not_flagged_as_cloud() {
        assert_eq!(
            cost("openai-compat/qwen2.5-coder", &usage(1000, 1000)),
            None
        );
        assert_eq!(cost("openai-compat/gpt-oss", &usage(1000, 1000)), None);
        assert_eq!(cost("mock/scripted", &usage(1000, 1000)), None);
        assert!(!is_priced("mock/scripted"));
        assert!(is_priced("claude-sonnet-5"));

        assert!(!is_known_cloud_provider(
            "openai-compat",
            "openai-compat/qwen2.5-coder"
        ));
        assert!(!is_known_cloud_provider("anthropic", "mock/scripted"));
        assert!(is_known_cloud_provider(
            "anthropic",
            "anthropic/claude-future-9"
        ));
        assert!(is_known_cloud_provider("openai", "openai/gpt-future-9"));
        assert!(is_known_cloud_provider("gemini", "gemini/gemini-future-9"));
    }

    #[test]
    fn rig_catalog_fallback_prices_known_vendor_models_and_skips_zero_cost_placeholders() {
        // Known vendor models outside Bee's table resolve via Rig's built-in catalog.
        let mistral = rates("mistral/codestral-latest").expect("mistral catalog pricing");
        assert!(mistral.input > 0.0 && mistral.output > 0.0);
        assert!(
            cost("deepseek/deepseek-flash", &usage(1_000_000, 1_000_000))
                .is_some_and(|usd| usd > 0.0)
        );
        assert!(cost("openrouter/aion-labs/aion-2.0", &usage(1_000_000, 0))
            .is_some_and(|usd| usd > 0.0));
        // Zero-cost placeholder rows stay unpriced.
        assert_eq!(rates("groq/allam-2-7b"), None);
        // Routed OpenRouter models configured via `provider = "openai-compat"` resolve via
        // OpenRouter's catalog (including newer `-MMDD` snapshots), while bare local names stay unpriced.
        assert!(cost(
            "openai-compat/deepseek/deepseek-v4.1-flash-1214",
            &usage(1_000_000, 1_000_000)
        )
        .is_some_and(|usd| usd > 0.0));
        assert!(cost(
            "openai-compat/deepseek/deepseek-v4-pro",
            &usage(1_000_000, 1_000_000)
        )
        .is_some_and(|usd| usd > 0.0));
        assert_eq!(
            cost(
                "openai-compat/deepseek/deepseek-v4.1-flash:free",
                &usage(1_000_000, 1_000_000)
            ),
            None
        );
    }
}
