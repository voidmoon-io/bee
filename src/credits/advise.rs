//! Pure spend-down and burn-rate advisor (issue 04).
//!
//! Credits that expire at period end are wasted if under-spent and disruptive if exhausted early.
//! [`advise`] inspects resolved [`super::ProviderPace`] snapshots plus the operator's configured
//! model IDs and returns actionable, **advise-only** recommendations — bee never switches models or
//! blocks a session on its own.

use serde::{Deserialize, Serialize};

use crate::metrics::pricing;

use super::ProviderPace;

/// Category of pacing recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdviceKind {
    /// Projected unused balance exceeds `max($5, 10% of allotment)`.
    UnderPace,
    /// Current burn rate exhausts remaining credit before `expires`.
    OverPace,
    /// `<= 3` days left in the grant window with remaining credit still unspent.
    ExpiringSoon,
}

/// One pacing recommendation for a provider/grant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advice {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_name: Option<String>,
    pub kind: AdviceKind,
    pub headline: String,
    pub suggestions: Vec<String>,
}

fn provider_label(provider: &str) -> &str {
    match provider {
        "anthropic" => "Anthropic",
        "openai" => "OpenAI",
        "gemini" => "Gemini",
        other => other,
    }
}

fn default_larger_model(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "claude-opus-5-5",
        "openai" => "gpt-5-pro",
        "gemini" => "gemini-2.5-pro",
        _ => "a flagship tier model",
    }
}

fn default_cheaper_model(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "claude-sonnet-5-5 or claude-haiku-5-5",
        "openai" => "gpt-5-mini or gpt-4.1-mini",
        "gemini" => "gemini-2.5-flash",
        _ => "a smaller tier model",
    }
}

/// Configured models belonging to `provider`, paired with their input rate per 1M tokens.
fn models_for_provider<'a>(provider: &str, configured_models: &'a [String]) -> Vec<(&'a str, f64)> {
    let mut out = Vec::new();
    for m in configured_models {
        let belongs = pricing::model_vendor(m) == Some(provider)
            || m.split_once('/')
                .is_some_and(|(prefix, _)| prefix == provider);
        if belongs {
            if let Some(r) = pricing::rates(m) {
                out.push((m.as_str(), r.input));
            }
        }
    }
    out.sort_by(|a, b| {
        a.1.partial_cmp(&b.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.0.cmp(b.0))
    });
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

fn suggest_larger_model(provider: &str, configured_models: &[String]) -> String {
    let candidates = models_for_provider(provider, configured_models);
    if candidates.len() >= 2 {
        if let Some((largest, _)) = candidates.last() {
            return format!("use configured larger model `{largest}` for complex tasks");
        }
    }
    format!(
        "route harder tasks to `{}` on {}",
        default_larger_model(provider),
        provider_label(provider)
    )
}

fn suggest_cheaper_model(provider: &str, configured_models: &[String]) -> String {
    let candidates = models_for_provider(provider, configured_models);
    if candidates.len() >= 2 {
        if let Some((cheapest, _)) = candidates.first() {
            return format!("switch routine turns to configured model `{cheapest}`");
        }
    }
    format!(
        "use a cheaper model ({}) for routine turns",
        default_cheaper_model(provider)
    )
}

/// Compute pure spend-down and pacing advice across all configured providers.
pub fn advise(providers: &[ProviderPace], configured_models: &[String]) -> Vec<Advice> {
    let mut out = Vec::new();

    for p in providers {
        let tight_peer = providers.iter().find(|other| {
            other.provider != p.provider
                && (other.projected_runout_date.is_some()
                    || other.spent_pct > other.elapsed_pct + 10.0)
        });
        let roomy_peer = providers.iter().find(|other| {
            other.provider != p.provider
                && other.remaining_usd > 5.0
                && other.projected_runout_date.is_none()
        });

        for g in &p.grants {
            if g.expired {
                continue;
            }
            let p_label = provider_label(&p.provider);
            let expires_date = &g.window.expires_date;

            // 1. Final days: <= 3 days left with unspent credit.
            if g.days_left > 0.0 && g.days_left <= 3.0 && g.remaining_usd >= 0.01 {
                let mut suggestions = vec![
                    suggest_larger_model(&p.provider, configured_models),
                    "run deferred batch jobs, evaluations, or deep code audits before reset"
                        .to_string(),
                ];
                if let Some(peer) = tight_peer {
                    suggestions.push(format!(
                        "move active sessions from {} to {p_label} before {expires_date}",
                        provider_label(&peer.provider)
                    ));
                }
                out.push(Advice {
                    provider: p.provider.clone(),
                    grant_name: g.name.clone(),
                    kind: AdviceKind::ExpiringSoon,
                    headline: format!(
                        "${:.2} of {p_label} credit expires {expires_date} ({:.1}d left — last chance to spend down)",
                        g.remaining_usd, g.days_left
                    ),
                    suggestions,
                });
            }

            // 2. Under pace: projected unused > max($5, 10% of allotment).
            let under_threshold = 5.0_f64.max(0.10 * g.allotment_usd);
            if g.projected_unused_usd > under_threshold {
                let mut suggestions = vec![
                    suggest_larger_model(&p.provider, configured_models),
                    "queue long autonomous runs, batch episodes, or evaluation suites".to_string(),
                ];
                if let Some(peer) = tight_peer {
                    suggestions.push(format!(
                        "shift work from {} to {p_label} (${:.2} remaining)",
                        provider_label(&peer.provider),
                        g.remaining_usd
                    ));
                }
                out.push(Advice {
                    provider: p.provider.clone(),
                    grant_name: g.name.clone(),
                    kind: AdviceKind::UnderPace,
                    headline: format!(
                        "≈${:.2} of {p_label} credit expires {expires_date} at current pace",
                        g.projected_unused_usd
                    ),
                    suggestions,
                });
            }

            // 3. Over pace: projected to exhaust remaining credit before window end.
            if let Some(runout_date) = &g.projected_runout_date {
                let mut suggestions = vec![suggest_cheaper_model(&p.provider, configured_models)];
                if let Some(peer) = roomy_peer {
                    suggestions.push(format!(
                        "shift workloads to {} (${:.2} remaining)",
                        provider_label(&peer.provider),
                        peer.remaining_usd
                    ));
                }
                out.push(Advice {
                    provider: p.provider.clone(),
                    grant_name: g.name.clone(),
                    kind: AdviceKind::OverPace,
                    headline: format!(
                        "at the current burn (${:.2}/day), {p_label} runs out ~{runout_date} (before {expires_date})",
                        g.burn_rate_per_day
                    ),
                    suggestions,
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credits::{GrantPace, GrantWindow, ProviderPace, SpendSource};

    fn sample_provider(
        provider: &str,
        allotment: f64,
        spent: f64,
        days_left: f64,
        projected_unused: f64,
        runout: Option<&str>,
    ) -> ProviderPace {
        let remaining = (allotment - spent).max(0.0);
        let elapsed_pct = ((30.0 - days_left) / 30.0) * 100.0;
        let spent_pct = (spent / allotment) * 100.0;
        let burn = if 30.0 - days_left > 0.0 {
            spent / (30.0 - days_left)
        } else {
            0.0
        };
        let grant = GrantPace {
            name: Some(format!("{provider} monthly")),
            window: GrantWindow {
                start: "2026-11-01T00:00:00Z".to_string(),
                end: "2026-12-01T00:00:00Z".to_string(),
                granted_date: "2026-11-01".to_string(),
                expires_date: "2026-12-01".to_string(),
            },
            expired: false,
            anchored: false,
            allotment_usd: allotment,
            spent_usd: spent,
            remaining_usd: remaining,
            ideal_spend_usd: allotment * (elapsed_pct / 100.0),
            elapsed_pct,
            spent_pct,
            days_left,
            burn_rate_per_day: burn,
            projected_unused_usd: projected_unused,
            projected_runout_date: runout.map(str::to_string),
        };
        ProviderPace {
            provider: provider.to_string(),
            allotment_usd: allotment,
            spent_usd: spent,
            remaining_usd: remaining,
            ideal_spend_usd: grant.ideal_spend_usd,
            elapsed_pct,
            spent_pct,
            days_left,
            burn_rate_per_day: burn,
            projected_unused_usd: projected_unused,
            projected_runout_date: grant.projected_runout_date.clone(),
            source: SpendSource::Local { note: None },
            unpriced_calls: 0,
            grants: vec![grant],
        }
    }

    #[test]
    fn under_pace_and_over_pace_cross_recommend_between_providers() {
        let anthropic = sample_provider("anthropic", 200.0, 15.0, 15.0, 170.0, None);
        let openai = sample_provider("openai", 100.0, 80.0, 15.0, 0.0, Some("2026-11-20"));
        let models = vec![
            "anthropic/claude-haiku-5-5".to_string(),
            "anthropic/claude-opus-5-5".to_string(),
            "openai/gpt-5-mini".to_string(),
            "openai/gpt-5".to_string(),
        ];

        let out = advise(&[anthropic, openai], &models);
        let under = out
            .iter()
            .find(|a| a.provider == "anthropic" && a.kind == AdviceKind::UnderPace)
            .expect("under-pace advice");
        assert!(under.headline.contains("170.00"), "{}", under.headline);
        assert!(
            under
                .suggestions
                .iter()
                .any(|s| s.contains("claude-opus-5-5")),
            "{:?}",
            under.suggestions
        );
        assert!(
            under.suggestions.iter().any(|s| s.contains("OpenAI")),
            "{:?}",
            under.suggestions
        );

        let over = out
            .iter()
            .find(|a| a.provider == "openai" && a.kind == AdviceKind::OverPace)
            .expect("over-pace advice");
        assert!(over.headline.contains("2026-11-20"), "{}", over.headline);
        assert!(
            over.suggestions.iter().any(|s| s.contains("gpt-5-mini")),
            "{:?}",
            over.suggestions
        );
        assert!(
            over.suggestions.iter().any(|s| s.contains("Anthropic")),
            "{:?}",
            over.suggestions
        );
    }

    #[test]
    fn threshold_ignores_small_projected_unused_within_10_percent_or_5_usd() {
        // $40 allotment -> max($5, $4) = $5 threshold; $4.50 projected unused should NOT fire.
        let on_pace = sample_provider("openai", 40.0, 18.0, 15.0, 4.50, None);
        assert!(advise(&[on_pace], &[]).is_empty());

        // $200 allotment -> max($5, $20) = $20 threshold; $18 projected unused should NOT fire.
        let large_on_pace = sample_provider("anthropic", 200.0, 91.0, 15.0, 18.0, None);
        assert!(advise(&[large_on_pace], &[]).is_empty());
    }

    #[test]
    fn expiring_soon_fires_within_three_days() {
        let final_days = sample_provider("anthropic", 200.0, 196.0, 2.5, 3.0, None);
        let out = advise(&[final_days], &[]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, AdviceKind::ExpiringSoon);
        assert!(out[0].headline.contains("4.00"), "{}", out[0].headline);
    }
}
