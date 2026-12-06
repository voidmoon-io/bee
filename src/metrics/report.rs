//! Aggregation over the metrics log: totals, historical re-pricing, cache-health diagnostics,
//! per-model / per-project / per-day rollups, latency and time-to-first-token percentiles, and
//! error rate. Pure functions over a slice of records so they are trivially testable; `bee metrics`
//! renders the result without mutating `events.jsonl`.

use std::collections::BTreeMap;

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use super::{pricing, CallRecord};

/// A per-group rollup (by model, project, or day).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GroupStat {
    pub key: String,
    pub calls: usize,
    pub cost: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// avg / p50 / p95 over a set of samples (ms).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Percentiles {
    pub n: usize,
    pub avg: f64,
    pub p50: u64,
    pub p95: u64,
}

/// Per-model prompt-cache efficiency and estimated savings vs uncached input.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ModelCacheStat {
    pub model_id: String,
    pub calls: usize,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    /// `cache_read / (input + cache_read + cache_write) * 100.0`.
    pub hit_pct: f64,
    /// `cache_write / (input + cache_read + cache_write) * 100.0`.
    pub write_pct: f64,
    /// Estimated USD saved vs billing all prompt tokens as uncached input.
    pub saved_usd: f64,
}

/// A multi-call session whose post-turn-1 cache hit rate fell below 50%.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LowHitSession {
    pub session_id: String,
    pub calls: usize,
    pub post_first_hit_pct: f64,
}

/// Aggregate prompt-caching diagnostics across the log.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CacheHealth {
    /// Overall `cache_read / (input + cache_read + cache_write) * 100.0` (excluding `mock`).
    pub hit_pct: f64,
    /// Overall `cache_write / (input + cache_read + cache_write) * 100.0` (excluding `mock`).
    pub write_pct: f64,
    /// Total estimated USD saved vs uncached input across priced models.
    pub saved_usd: f64,
    pub by_model: Vec<ModelCacheStat>,
    /// Count of multi-call sessions with `<50%` cache hit rate after turn 1.
    pub low_hit_session_count: usize,
    pub low_hit_sessions: Vec<LowHitSession>,
    /// Count of intra-session `>5m` idle gaps followed by a cache re-write (`cache_write_tokens > 0`).
    pub idle_rewrites_over_5m: usize,
    /// Sum of `cache_write_tokens` on calls immediately following a `>5m` intra-session gap.
    pub idle_rewrite_tokens: u64,
}

/// The full aggregation.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub calls: usize,
    pub errors: usize,
    pub total_cost: f64,
    pub priced_calls: usize,
    /// Calls that were logged with `cost_usd: None` and dynamically priced via [`pricing::cost`].
    pub repriced_calls: usize,
    pub unpriced_calls: usize,
    /// Unpriced calls on known cloud providers (`anthropic/`, `openai/`, `gemini/`).
    pub unpriced_cloud_calls: usize,
    /// `(model_id, count)` for unpriced known-cloud-provider calls, sorted by descending count.
    pub unpriced_cloud_models: Vec<(String, usize)>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub by_model: Vec<GroupStat>,
    pub by_project: Vec<GroupStat>,
    pub by_day: Vec<GroupStat>,
    pub latency: Percentiles,
    pub ttft: Percentiles,
    pub cache: CacheHealth,
}

fn percentile(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize(mut samples: Vec<u64>) -> Percentiles {
    if samples.is_empty() {
        return Percentiles::default();
    }
    samples.sort_unstable();
    let n = samples.len();
    let avg = samples.iter().sum::<u64>() as f64 / n as f64;
    Percentiles {
        n,
        avg,
        p50: percentile(&samples, 0.5),
        p95: percentile(&samples, 0.95),
    }
}

/// Collapse a `key → GroupStat` map into a vector sorted by descending cost, then calls.
fn ranked(map: BTreeMap<String, GroupStat>) -> Vec<GroupStat> {
    let mut v: Vec<GroupStat> = map.into_values().collect();
    v.sort_by(|a, b| {
        b.cost
            .partial_cmp(&a.cost)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.calls.cmp(&a.calls))
            .then(a.key.cmp(&b.key))
    });
    v
}

fn is_mock_record(rec: &CallRecord) -> bool {
    rec.provider == "mock" || rec.model_id.starts_with("mock/")
}

fn parse_ts(ts: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(ts, &Rfc3339).ok()
}

fn pct(numer: u64, denom: u64) -> f64 {
    if denom > 0 {
        numer as f64 * 100.0 / denom as f64
    } else {
        0.0
    }
}

/// Aggregate a slice of records into a [`Report`], dynamically re-pricing historical calls whose
/// `cost_usd` was `None` when the model now has a pricing entry.
pub fn aggregate(records: &[CallRecord]) -> Report {
    let mut r = Report::default();
    let mut by_model: BTreeMap<String, GroupStat> = BTreeMap::new();
    let mut by_project: BTreeMap<String, GroupStat> = BTreeMap::new();
    let mut by_day: BTreeMap<String, GroupStat> = BTreeMap::new();
    let mut unpriced_cloud: BTreeMap<String, usize> = BTreeMap::new();
    let mut cache_by_model: BTreeMap<String, ModelCacheStat> = BTreeMap::new();
    type SessionCalls<'a> = Vec<(usize, Option<OffsetDateTime>, &'a CallRecord)>;
    let mut sessions: BTreeMap<String, SessionCalls<'_>> = BTreeMap::new();
    let mut non_mock_in = 0u64;
    let mut non_mock_read = 0u64;
    let mut non_mock_write = 0u64;
    let mut total_saved_usd = 0.0f64;
    let mut latencies = Vec::new();
    let mut ttfts = Vec::new();

    for (idx, rec) in records.iter().enumerate() {
        r.calls += 1;
        if rec.outcome.starts_with("error") {
            r.errors += 1;
        }
        let cost = rec.effective_cost();
        if rec.cost_usd.is_none() && cost.is_some() {
            r.repriced_calls += 1;
        }
        match cost {
            Some(c) => {
                r.total_cost += c;
                r.priced_calls += 1;
            }
            None => {
                r.unpriced_calls += 1;
                if pricing::is_known_cloud_provider(&rec.provider, &rec.model_id) {
                    r.unpriced_cloud_calls += 1;
                    *unpriced_cloud.entry(rec.model_id.clone()).or_insert(0) += 1;
                }
            }
        }
        let rec_cache_write = rec.usage().total_cache_write_tokens();
        r.input_tokens += rec.input_tokens as u64;
        r.output_tokens += rec.output_tokens as u64;
        r.cache_read_tokens += rec.cache_read_tokens as u64;
        r.cache_write_tokens += rec_cache_write;
        r.reasoning_tokens += rec.reasoning_tokens as u64;
        latencies.push(rec.latency_ms);
        if let Some(t) = rec.ttft_ms {
            ttfts.push(t);
        }

        let day = rec.ts.get(0..10).unwrap_or(&rec.ts).to_string();
        let resolved_cost = cost.unwrap_or(0.0);
        for (map, key) in [
            (&mut by_model, rec.model_id.clone()),
            (&mut by_project, rec.project.clone()),
            (&mut by_day, day),
        ] {
            let g = map.entry(key.clone()).or_insert_with(|| GroupStat {
                key,
                ..Default::default()
            });
            g.calls += 1;
            g.cost += resolved_cost;
            g.input_tokens += rec.input_tokens as u64;
            g.output_tokens += rec.output_tokens as u64;
        }

        if !is_mock_record(rec) {
            let saved = pricing::cache_savings_usd(&rec.model_id, &rec.usage()).unwrap_or(0.0);
            total_saved_usd += saved;
            non_mock_in += rec.input_tokens as u64;
            non_mock_read += rec.cache_read_tokens as u64;
            non_mock_write += rec_cache_write;

            let mc = cache_by_model
                .entry(rec.model_id.clone())
                .or_insert_with(|| ModelCacheStat {
                    model_id: rec.model_id.clone(),
                    ..Default::default()
                });
            mc.calls += 1;
            mc.input_tokens += rec.input_tokens as u64;
            mc.cache_read_tokens += rec.cache_read_tokens as u64;
            mc.cache_write_tokens += rec_cache_write;
            mc.saved_usd += saved;

            sessions
                .entry(rec.session_id.clone())
                .or_default()
                .push((idx, parse_ts(&rec.ts), rec));
        }
    }

    let mut unpriced_cloud_models: Vec<(String, usize)> = unpriced_cloud.into_iter().collect();
    unpriced_cloud_models.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    r.unpriced_cloud_models = unpriced_cloud_models;

    let mut model_cache: Vec<ModelCacheStat> = cache_by_model
        .into_values()
        .map(|mut m| {
            let denom = m.input_tokens + m.cache_read_tokens + m.cache_write_tokens;
            m.hit_pct = pct(m.cache_read_tokens, denom);
            m.write_pct = pct(m.cache_write_tokens, denom);
            m
        })
        .collect();
    model_cache.sort_by(|a, b| {
        let b_tok = b.input_tokens + b.cache_read_tokens + b.cache_write_tokens;
        let a_tok = a.input_tokens + a.cache_read_tokens + a.cache_write_tokens;
        b_tok
            .cmp(&a_tok)
            .then(b.calls.cmp(&a.calls))
            .then(a.model_id.cmp(&b.model_id))
    });

    let mut low_hit_sessions = Vec::new();
    let mut idle_rewrites_over_5m = 0usize;
    let mut idle_rewrite_tokens = 0u64;
    let idle_threshold = Duration::minutes(5);

    for (session_id, mut calls) in sessions {
        calls.sort_by(|a, b| match (a.1, b.1) {
            (Some(ta), Some(tb)) => ta.cmp(&tb).then(a.0.cmp(&b.0)),
            _ => a.0.cmp(&b.0),
        });
        if calls.len() >= 2 {
            let mut post_read = 0u64;
            let mut post_total = 0u64;
            for (_, _, c) in &calls[1..] {
                post_read += c.cache_read_tokens as u64;
                post_total += c.input_tokens as u64
                    + c.cache_read_tokens as u64
                    + c.usage().total_cache_write_tokens();
            }
            if post_total > 0 && post_read * 2 < post_total {
                low_hit_sessions.push(LowHitSession {
                    session_id,
                    calls: calls.len(),
                    post_first_hit_pct: pct(post_read, post_total),
                });
            }

            for pair in calls.windows(2) {
                if let (Some(t_prev), Some(t_curr)) = (pair[0].1, pair[1].1) {
                    let writes = pair[1].2.usage().total_cache_write_tokens();
                    if t_curr - t_prev > idle_threshold && writes > 0 {
                        idle_rewrites_over_5m += 1;
                        idle_rewrite_tokens += writes;
                    }
                }
            }
        }
    }
    low_hit_sessions.sort_by(|a, b| {
        a.post_first_hit_pct
            .partial_cmp(&b.post_first_hit_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.calls.cmp(&a.calls))
            .then(a.session_id.cmp(&b.session_id))
    });

    let total_non_mock_prompt = non_mock_in + non_mock_read + non_mock_write;
    r.cache = CacheHealth {
        hit_pct: pct(non_mock_read, total_non_mock_prompt),
        write_pct: pct(non_mock_write, total_non_mock_prompt),
        saved_usd: total_saved_usd,
        by_model: model_cache,
        low_hit_session_count: low_hit_sessions.len(),
        low_hit_sessions,
        idle_rewrites_over_5m,
        idle_rewrite_tokens,
    };

    r.by_model = ranked(by_model);
    r.by_project = ranked(by_project);
    r.by_day = ranked(by_day);
    r.latency = summarize(latencies);
    r.ttft = summarize(ttfts);
    r
}

/// A compact token count: `840`, `12.3k`, `4.1M`.
pub(super) fn human(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Render a report as a plain-text summary.
pub fn render(r: &Report) -> String {
    if r.calls == 0 {
        return "no metrics recorded yet.".to_string();
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{} calls · ${:.4} total cost · {} errors\n",
        r.calls, r.total_cost, r.errors
    ));
    if r.repriced_calls > 0 {
        out.push_str(&format!(
            "  ({} historical call(s) re-priced dynamically at table {})\n",
            r.repriced_calls,
            pricing::PRICING_VERSION
        ));
    }
    if r.unpriced_calls > 0 {
        out.push_str(&format!(
            "  ({} priced, {} unpriced — local/mock endpoints excluded from cost)\n",
            r.priced_calls, r.unpriced_calls
        ));
    }
    if r.unpriced_cloud_calls > 0 {
        let models: Vec<String> = r
            .unpriced_cloud_models
            .iter()
            .map(|(m, n)| format!("{m} ({n})"))
            .collect();
        out.push_str(&format!(
            "  warning: {} unpriced call(s) on known cloud provider: {}\n",
            r.unpriced_cloud_calls,
            models.join(", ")
        ));
    }
    out.push_str(&format!(
        "tokens: {} in · {} out · {} cache-read · {} cache-write · {} reasoning\n",
        human(r.input_tokens),
        human(r.output_tokens),
        human(r.cache_read_tokens),
        human(r.cache_write_tokens),
        human(r.reasoning_tokens),
    ));
    out.push_str(&format!(
        "latency: avg {:.0}ms · p50 {}ms · p95 {}ms",
        r.latency.avg, r.latency.p50, r.latency.p95
    ));
    if r.ttft.n > 0 {
        out.push_str(&format!(
            "   ttft (streaming): avg {:.0}ms · p50 {}ms · p95 {}ms",
            r.ttft.avg, r.ttft.p50, r.ttft.p95
        ));
    }
    out.push('\n');

    if !r.cache.by_model.is_empty() {
        out.push_str("\ncache health:\n");
        out.push_str(&format!(
            "  overall: {:.1}% hit · {:.1}% write · ${:.4} est. saved vs uncached\n",
            r.cache.hit_pct, r.cache.write_pct, r.cache.saved_usd
        ));
        if r.cache.low_hit_session_count == 0 {
            out.push_str("  low-hit sessions (<50% after turn 1): 0\n");
        } else {
            let sample: Vec<String> = r
                .cache
                .low_hit_sessions
                .iter()
                .take(5)
                .map(|s| {
                    format!(
                        "{} ({:.1}% across {} calls)",
                        clip(&s.session_id, 24),
                        s.post_first_hit_pct,
                        s.calls
                    )
                })
                .collect();
            out.push_str(&format!(
                "  low-hit sessions (<50% after turn 1): {} — {}\n",
                r.cache.low_hit_session_count,
                sample.join(", ")
            ));
        }
        out.push_str(&format!(
            "  >5m idle cache re-writes: {} ({} write tokens)\n",
            r.cache.idle_rewrites_over_5m,
            human(r.cache.idle_rewrite_tokens)
        ));
        for m in r.cache.by_model.iter().take(10) {
            out.push_str(&format!(
                "  {:<40} {:>5} calls  {:>5.1}% hit  {:>5.1}% write  ${:>9.4} saved\n",
                clip(&m.model_id, 40),
                m.calls,
                m.hit_pct,
                m.write_pct,
                m.saved_usd,
            ));
        }
    }

    let section = |title: &str, groups: &[GroupStat]| -> String {
        let mut s = format!("\n{title}:\n");
        for g in groups.iter().take(10) {
            s.push_str(&format!(
                "  {:<40} {:>5} calls  ${:>9.4}  {:>7} in / {:>7} out\n",
                clip(&g.key, 40),
                g.calls,
                g.cost,
                human(g.input_tokens),
                human(g.output_tokens),
            ));
        }
        s
    };
    out.push_str(&section("by model", &r.by_model));
    out.push_str(&section("by project", &r.by_project));
    out.push_str(&section("by day", &r.by_day));
    out
}

/// Keep the last `max` chars of a key (paths read better tail-first).
fn clip(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        s.to_string()
    } else {
        let tail: String = s.chars().skip(n - (max - 1)).collect();
        format!("…{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::CallRecord;

    fn rec(
        model: &str,
        cost: Option<f64>,
        latency: u64,
        ttft: Option<u64>,
        outcome: &str,
    ) -> CallRecord {
        CallRecord {
            ts: "2026-07-20T10:00:00Z".to_string(),
            session_id: "s".to_string(),
            kind: "repl".to_string(),
            project: "/proj".to_string(),
            provider: "anthropic".to_string(),
            model_id: model.to_string(),
            input_tokens: 100,
            output_tokens: 50,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            ttft_ms: ttft,
            latency_ms: latency,
            throughput_tok_s: None,
            stop_reason: "end_turn".to_string(),
            outcome: outcome.to_string(),
            cost_usd: cost,
            pricing_version: "test".to_string(),
            cache_write_1h_tokens: 0,
        }
    }

    #[test]
    fn empty_report() {
        let r = aggregate(&[]);
        assert_eq!(r.calls, 0);
        assert!(render(&r).contains("no metrics"));
    }

    #[test]
    fn totals_and_grouping() {
        let records = vec![
            rec(
                "anthropic/claude-opus-4-8",
                Some(0.10),
                1000,
                Some(300),
                "ok",
            ),
            rec(
                "anthropic/claude-opus-4-8",
                Some(0.20),
                2000,
                Some(500),
                "ok",
            ),
            rec("mock/scripted", None, 50, None, "error:auth"),
        ];
        let r = aggregate(&records);
        assert_eq!(r.calls, 3);
        assert_eq!(r.errors, 1);
        assert_eq!(r.priced_calls, 2);
        assert_eq!(r.unpriced_calls, 1);
        assert_eq!(r.unpriced_cloud_calls, 0);
        assert!((r.total_cost - 0.30).abs() < 1e-9);
        // most-expensive model first
        assert_eq!(r.by_model[0].key, "anthropic/claude-opus-4-8");
        assert_eq!(r.by_model[0].calls, 2);
        // ttft only counts the two streaming calls
        assert_eq!(r.ttft.n, 2);
        assert_eq!(r.latency.n, 3);
    }

    #[test]
    fn historical_repricing_and_unpriced_cloud_warning() {
        let mut opus55 = rec("anthropic/claude-opus-5-5", None, 900, None, "ok");
        opus55.input_tokens = 1_000_000;
        opus55.output_tokens = 0;

        let mut unknown_cloud = rec("openai/gpt-99-unlisted", None, 400, None, "ok");
        unknown_cloud.provider = "openai".to_string();

        let mut local = rec("openai-compat/qwen2.5-coder", None, 200, None, "ok");
        local.provider = "openai-compat".to_string();

        let r = aggregate(&[opus55, unknown_cloud, local]);
        assert_eq!(r.priced_calls, 1);
        assert_eq!(r.repriced_calls, 1);
        assert!((r.total_cost - 5.0).abs() < 1e-9, "got {}", r.total_cost);
        assert_eq!(r.unpriced_calls, 2);
        assert_eq!(r.unpriced_cloud_calls, 1);
        assert_eq!(
            r.unpriced_cloud_models,
            vec![("openai/gpt-99-unlisted".to_string(), 1)]
        );
        let text = render(&r);
        assert!(text.contains("warning: 1 unpriced call(s) on known cloud provider"));
        assert!(text.contains("openai/gpt-99-unlisted (1)"));
        assert!(!text.contains("warning: 2"));
    }

    #[test]
    fn cache_health_detects_low_hit_sessions_and_idle_rewrites() {
        // Session "good": turn 1 writes 10k, turn 2 (2m later) reads 10k -> 100% post-turn-1 hit.
        let mut g1 = rec("anthropic/claude-opus-4-8", None, 500, None, "ok");
        g1.session_id = "good".to_string();
        g1.ts = "2026-11-17T10:00:00Z".to_string();
        g1.input_tokens = 100;
        g1.cache_write_tokens = 10_000;

        let mut g2 = rec("anthropic/claude-opus-4-8", None, 500, None, "ok");
        g2.session_id = "good".to_string();
        g2.ts = "2026-11-17T10:02:00Z".to_string();
        g2.input_tokens = 100;
        g2.cache_read_tokens = 10_000;

        // Session "cold": turn 1 writes 10k, turn 2 (6m later, >5m TTL!) re-writes 10k with 0 read
        // -> <50% post-turn-1 hit rate AND 1 idle cache re-write!
        let mut c1 = rec("anthropic/claude-opus-4-8", None, 500, None, "ok");
        c1.session_id = "cold".to_string();
        c1.ts = "2026-11-17T11:00:00Z".to_string();
        c1.input_tokens = 200;
        c1.cache_write_tokens = 10_000;

        let mut c2 = rec("anthropic/claude-opus-4-8", None, 500, None, "ok");
        c2.session_id = "cold".to_string();
        c2.ts = "2026-11-17T11:06:00Z".to_string();
        c2.input_tokens = 200;
        c2.cache_read_tokens = 0;
        c2.cache_write_tokens = 10_200;

        let r = aggregate(&[g1, g2, c1, c2]);
        assert_eq!(r.cache.low_hit_session_count, 1);
        assert_eq!(r.cache.low_hit_sessions[0].session_id, "cold");
        assert!((r.cache.low_hit_sessions[0].post_first_hit_pct - 0.0).abs() < 1e-9);
        assert_eq!(r.cache.idle_rewrites_over_5m, 1);
        assert_eq!(r.cache.idle_rewrite_tokens, 10_200);

        let text = render(&r);
        assert!(text.contains("cache health:"), "{text}");
        assert!(
            text.contains("low-hit sessions (<50% after turn 1): 1"),
            "{text}"
        );
        assert!(text.contains(">5m idle cache re-writes: 1"), "{text}");
    }

    #[test]
    fn percentiles_are_sane() {
        let records: Vec<CallRecord> = (1..=100)
            .map(|i| rec("claude-haiku-4-5", Some(0.001), i, None, "ok"))
            .collect();
        let r = aggregate(&records);
        assert_eq!(r.latency.p50, 51); // round(99*0.5)=50 → sorted[50]=51
        assert_eq!(r.latency.p95, 95); // round(99*0.95)=94 → sorted[94]=95
    }
}
