//! Multi-provider failover and refusal-aware router (`FailoverModel`, MOON-348).
//!
//! Wraps a primary [`Model`] and operator-configured `[providers.<alias>]` routes. Supports:
//! - transient failover (`429` / `5xx`) with automatic return to primary on subsequent turns;
//! - reactive refusal / content-filter failover (both HTTP 4xx/451 rejections AND mid-stream
//!   `stop_reason: "refusal"` / `content_filter` stops) with category-specific routing
//!   (`category_aliases["cyber"]` -> `refusal_aliases` -> `failover.aliases`);
//! - opt-in pre-flight calibrated refusal-risk scoring (`advisory` or `route`, strictly fail-open
//!   on timeout or missing model bundle);
//! - scrubbed local SQLite turn-outcome telemetry (`TelemetryRecorder`);
//! - cross-provider reasoning signature stripping (`ReasoningBlock.provider` + `ToolCall.signature`);
//! - strict context-window checks (never silently sends an over-budget request to a smaller fallback);
//! - per-route `SpendCap` and `metrics` attribution.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;

use crate::config::{FailoverConfig, PreflightMode, ProviderAuthMode, RefusalRoutingConfig};
use crate::context::budget;
use crate::metrics::Recorder;
use crate::provider::limits;
use crate::provider::{
    extract_stop_details_from_error, Conversation, EventStream, Message, Model, ModelError,
    ReasoningBlock, StopDetails, StopReason, StreamEvent, ToolSchema, Turn, Usage,
};
use crate::spend::SpendCap;
use crate::telemetry::{
    extract_turn_features, RefusalScorer, RiskEstimate, TelemetryRecorder, TurnFeatures,
};

/// Maximum buffered prose bytes while peeking a stream for an immediate mid-stream refusal stop
/// (only used when at least one refusal fallback route is configured). Once a `ToolCall` arrives
/// or prose exceeds this threshold, buffered events flush immediately and live streaming resumes.
const STREAM_REFUSAL_PEEK_BYTES: usize = 512;

/// One route in a [`FailoverModel`] chain (primary or `[providers.<alias>]` fallback).
#[derive(Clone)]
pub struct FailoverRoute {
    pub alias: String,
    pub model: Arc<dyn Model>,
    /// Optional explicit `[provider] context_window`; falls back to `limits::context_window(id)`.
    pub context_window: Option<u32>,
    /// Optional explicit `[provider] max_tokens`; falls back to `budget::DEFAULT_MAX_TOKENS`.
    pub max_tokens: Option<u32>,
    /// Auth channel for local refusal telemetry & classifier features.
    pub auth_mode: ProviderAuthMode,
    /// Optional operator-declared CVP tier (e.g. `"none"`, `"c"`).
    pub cvp_tier: Option<String>,
}

impl FailoverRoute {
    pub fn new(alias: impl Into<String>, model: Arc<dyn Model>) -> Self {
        Self {
            alias: alias.into(),
            model,
            context_window: None,
            max_tokens: None,
            auth_mode: ProviderAuthMode::Unknown,
            cvp_tier: None,
        }
    }

    pub fn with_window(mut self, context_window: Option<u32>, max_tokens: Option<u32>) -> Self {
        self.context_window = context_window;
        self.max_tokens = max_tokens;
        self
    }

    pub fn with_auth(mut self, auth_mode: ProviderAuthMode, cvp_tier: Option<String>) -> Self {
        self.auth_mode = auth_mode;
        self.cvp_tier = cvp_tier;
        self
    }

    /// Provider family prefix before `/` (e.g. `"anthropic"`, `"openai"`, `"gemini"`).
    pub fn provider_family(&self) -> &str {
        provider_family_of(self.model.id())
    }

    /// Input token capacity of this route if its context window is known.
    fn input_capacity(&self) -> Option<u32> {
        let window = self
            .context_window
            .or_else(|| limits::context_window(self.model.id()))?;
        let max_tokens = self.max_tokens.unwrap_or(budget::DEFAULT_MAX_TOKENS);
        let reserve = max_tokens.saturating_add(window / 50);
        Some(window.saturating_sub(reserve))
    }
}

/// Extract provider prefix before `/` (e.g. `"anthropic/claude-opus-4-6"` → `"anthropic"`).
pub fn provider_family_of(model_id: &str) -> &str {
    model_id.split('/').next().unwrap_or(model_id)
}

/// Strip opaque reasoning signatures and redacted payloads belonging to a different provider
/// family before replaying `convo` against `target_provider` (MOON-348).
///
/// Same-provider failover preserves reasoning blocks and signatures intact; cross-provider
/// failover strips foreign `signature`/`redacted` fields (and drops empty redacted-only blocks)
/// plus foreign `ToolCall.signature`s so the target API never rejects foreign cryptographic tags.
pub fn sanitize_conversation_for_provider(
    convo: &Conversation,
    target_provider: &str,
) -> Conversation {
    let mut out = convo.clone();
    for msg in &mut out.messages {
        if let Message::Assistant {
            tool_calls,
            reasoning,
            ..
        } = msg
        {
            let mut foreign_turn = false;
            let mut cleaned = Vec::with_capacity(reasoning.len());
            for block in reasoning.iter() {
                let is_foreign = block
                    .provider
                    .as_deref()
                    .is_some_and(|p| p != target_provider);
                if is_foreign {
                    foreign_turn = true;
                    // Keep plain text reasoning if present, strip foreign opaque signature/redacted.
                    if let Some(text) = &block.text {
                        if !text.is_empty() {
                            cleaned.push(ReasoningBlock {
                                id: None,
                                text: Some(text.clone()),
                                signature: None,
                                redacted: None,
                                provider: None,
                            });
                        }
                    }
                } else {
                    cleaned.push(block.clone());
                }
            }
            *reasoning = cleaned;

            // Gemini thought signatures on ToolCall parts are provider-opaque; strip them when
            // failing over to a non-Gemini provider (or whenever a foreign reasoning block existed).
            if target_provider != "gemini" || foreign_turn {
                for tc in tool_calls.iter_mut() {
                    if tc.signature.is_some() {
                        tc.signature = None;
                    }
                }
            }
        }
    }
    out
}

fn stop_reason_name(stop: &StopReason) -> String {
    match stop {
        StopReason::EndTurn => "end_turn".to_string(),
        StopReason::ToolUse => "tool_use".to_string(),
        StopReason::MaxTokens => "max_tokens".to_string(),
        StopReason::Other(s) => s.clone(),
    }
}

/// Ordered multi-provider failover and refusal-aware router [`Model`] implementation.
pub struct FailoverModel {
    primary: FailoverRoute,
    fallbacks: Vec<FailoverRoute>,
    named_routes: BTreeMap<String, FailoverRoute>,
    config: FailoverConfig,
    routing: RefusalRoutingConfig,
    episode_retries: AtomicU32,
    prior_refusals: AtomicU32,
    spend: Option<SpendCap>,
    metrics: Option<Recorder>,
    telemetry: Option<TelemetryRecorder>,
    scorer: Option<Arc<dyn RefusalScorer>>,
    last_route: Mutex<String>,
    last_advisory: Mutex<Option<String>>,
}

impl FailoverModel {
    pub fn new(
        primary: FailoverRoute,
        fallbacks: Vec<FailoverRoute>,
        config: FailoverConfig,
    ) -> Self {
        let primary_alias = primary.alias.clone();
        let mut named_routes = BTreeMap::new();
        for fb in &fallbacks {
            named_routes.insert(fb.alias.clone(), fb.clone());
        }
        Self {
            primary,
            fallbacks,
            named_routes,
            config,
            routing: RefusalRoutingConfig::default(),
            episode_retries: AtomicU32::new(0),
            prior_refusals: AtomicU32::new(0),
            spend: None,
            metrics: None,
            telemetry: None,
            scorer: None,
            last_route: Mutex::new(primary_alias),
            last_advisory: Mutex::new(None),
        }
    }

    pub fn with_spend(mut self, spend: Option<SpendCap>) -> Self {
        self.spend = spend;
        self
    }

    pub fn with_metrics(mut self, metrics: Option<Recorder>) -> Self {
        self.metrics = metrics;
        self
    }

    pub fn with_routing(
        mut self,
        routing: RefusalRoutingConfig,
        extra_routes: BTreeMap<String, FailoverRoute>,
    ) -> Self {
        self.routing = routing;
        for (alias, route) in extra_routes {
            self.named_routes.insert(alias, route);
        }
        self
    }

    pub fn with_telemetry(mut self, telemetry: Option<TelemetryRecorder>) -> Self {
        self.telemetry = telemetry;
        self
    }

    pub fn with_scorer(mut self, scorer: Option<Arc<dyn RefusalScorer>>) -> Self {
        self.scorer = scorer;
        self
    }

    /// Alias of the route that served the most recent successful turn.
    pub fn last_route_alias(&self) -> String {
        self.last_route
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Latest human-readable routing/risk advisory notice (clears on read).
    pub fn take_last_advisory(&self) -> Option<String> {
        self.last_advisory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Total refusals observed across this session so far.
    pub fn prior_refusals(&self) -> u32 {
        self.prior_refusals.load(Ordering::SeqCst)
    }

    fn estimate_request_tokens(convo: &Conversation, tools: &[ToolSchema]) -> u32 {
        let text_bytes = budget::estimate_bytes(convo, tools);
        let media_tokens = budget::estimate_media_tokens(convo);
        budget::tokens(text_bytes, budget::INITIAL_RATIO).saturating_add(media_tokens)
    }

    fn max_text_chars(&self) -> usize {
        self.telemetry
            .as_ref()
            .map(TelemetryRecorder::max_text_chars)
            .unwrap_or(4000)
    }

    fn has_any_refusal_fallback(&self) -> bool {
        let has_explicit = !self.routing.refusal_aliases.is_empty()
            || self
                .routing
                .category_aliases
                .values()
                .any(|v| !v.is_empty());
        has_explicit || (self.config.on_content_filter && !self.fallbacks.is_empty())
    }

    fn refusal_candidates(
        &self,
        category: Option<&str>,
        tried: &HashSet<String>,
    ) -> Vec<FailoverRoute> {
        let mut out = Vec::new();
        let mut seen: HashSet<String> = tried.clone();
        let mut push_alias = |alias: &str| {
            if seen.insert(alias.to_string()) {
                if let Some(route) = self.named_routes.get(alias) {
                    out.push(route.clone());
                }
            }
        };

        if let Some(cat) = category {
            let key = cat.trim().to_ascii_lowercase();
            if let Some(aliases) = self.routing.category_aliases.get(&key) {
                for a in aliases {
                    push_alias(a);
                }
            }
        }
        for a in &self.routing.refusal_aliases {
            push_alias(a);
        }
        if self.config.on_content_filter {
            for fb in &self.fallbacks {
                if seen.insert(fb.alias.clone()) {
                    out.push(fb.clone());
                }
            }
        }
        out
    }

    fn preflight_candidates(&self) -> Vec<FailoverRoute> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut push_alias = |alias: &str| {
            if alias != self.primary.alias && seen.insert(alias.to_string()) {
                if let Some(route) = self.named_routes.get(alias) {
                    out.push(route.clone());
                }
            }
        };

        if !self.routing.preflight_aliases.is_empty() {
            for a in &self.routing.preflight_aliases {
                push_alias(a);
            }
        } else if let Some(cyber) = self.routing.category_aliases.get("cyber") {
            for a in cyber {
                push_alias(a);
            }
        } else if !self.routing.refusal_aliases.is_empty() {
            for a in &self.routing.refusal_aliases {
                push_alias(a);
            }
        } else {
            for fb in &self.fallbacks {
                push_alias(&fb.alias);
            }
        }
        out
    }

    async fn score_preflight(&self, features: &TurnFeatures) -> Option<RiskEstimate> {
        if self.routing.preflight_mode == PreflightMode::Off {
            return None;
        }
        let scorer = self.scorer.as_ref()?.clone();
        let feats_owned = features.clone();
        let timeout = Duration::from_millis(self.routing.scorer_timeout_ms);
        let handle = tokio::task::spawn_blocking(move || scorer.score(&feats_owned));
        match tokio::time::timeout(timeout, handle).await {
            Ok(Ok(Ok(est))) => Some(est),
            _ => None, // Strictly fail-open on timeout, panic, or scorer error.
        }
    }

    /// Build the initial ordered route queue for a turn (primary first, or pre-routed fallback
    /// ahead of primary when pre-flight scoring triggers `PreflightMode::Route`).
    async fn plan_initial_routes(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        est_tokens: u32,
    ) -> (
        Vec<(FailoverRoute, bool, &'static str)>,
        TurnFeatures,
        Option<RiskEstimate>,
    ) {
        let primary_features = extract_turn_features(
            convo,
            tools,
            self.primary.model.id(),
            self.primary.auth_mode,
            self.primary.cvp_tier.as_deref(),
            self.prior_refusals(),
            self.max_text_chars(),
        );
        let risk = self.score_preflight(&primary_features).await;
        let mut queue: Vec<(FailoverRoute, bool, &'static str)> = Vec::new();
        let mut added = HashSet::new();

        if let Some(ref est) = risk {
            let above_threshold = est.prob >= self.routing.preflight_threshold;
            let sufficient_support = est.support >= self.routing.preflight_min_support;
            if self.routing.preflight_mode == PreflightMode::Route
                && above_threshold
                && sufficient_support
            {
                let mut rerouted_to: Option<String> = None;
                for route in self.preflight_candidates() {
                    if let Some(cap) = route.input_capacity() {
                        if est_tokens > cap {
                            continue;
                        }
                    }
                    if rerouted_to.is_none() {
                        rerouted_to = Some(route.alias.clone());
                    }
                    if added.insert(route.alias.clone()) {
                        queue.push((route, true, "preflight_route"));
                    }
                }
                if let Some(target) = rerouted_to {
                    *self.last_advisory.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("{} -> pre-routing to {target}", est.format_badge()));
                }
            } else if above_threshold {
                *self.last_advisory.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(est.format_badge());
            }
        }

        if added.insert(self.primary.alias.clone()) {
            queue.push((self.primary.clone(), false, "primary"));
        }
        for fb in &self.fallbacks {
            if added.insert(fb.alias.clone()) {
                queue.push((fb.clone(), true, "transient_failover"));
            }
        }

        (queue, primary_features, risk)
    }

    fn record_attempt(
        &self,
        route: &FailoverRoute,
        usage: Option<&Usage>,
        latency_ms: u64,
        stop_reason: &str,
        outcome: &str,
        is_fallback: bool,
    ) {
        if is_fallback {
            if let (Some(cap), Some(u)) = (&self.spend, usage) {
                cap.record(route.model.id(), u);
            }
        }
        if let Some(rec) = &self.metrics {
            if is_fallback || outcome != "ok" {
                rec.record(
                    route.model.id(),
                    usage.copied().unwrap_or_default(),
                    latency_ms,
                    None,
                    stop_reason,
                    outcome,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_telemetry(
        &self,
        route: &FailoverRoute,
        is_fallback: bool,
        base_features: &TurnFeatures,
        usage: Option<&Usage>,
        latency_ms: u64,
        stop_reason: &str,
        stop_details: Option<&StopDetails>,
        outcome: &str,
        risk: Option<&RiskEstimate>,
        routing_action: &str,
    ) {
        let Some(tel) = &self.telemetry else {
            return;
        };
        let mut feats = base_features.clone();
        if route.model.id() != base_features.model_id {
            feats.provider = route.provider_family().to_ascii_lowercase();
            feats.model_id = route.model.id().to_string();
            feats.model_family = crate::telemetry::features::model_family_of(route.model.id());
            feats.auth_mode = route.auth_mode.as_str().to_string();
            feats.cvp_tier = route.cvp_tier.clone().unwrap_or_else(|| "none".to_string());
        }
        tel.record_turn(
            &route.alias,
            is_fallback,
            &feats,
            usage,
            latency_ms,
            stop_reason,
            stop_details,
            outcome,
            risk,
            routing_action,
        );
    }

    fn consume_episode_retry(&self) -> bool {
        if self.config.max_episode_retries == 0 {
            self.episode_retries.fetch_add(1, Ordering::SeqCst);
            return true;
        }
        let prev = self.episode_retries.fetch_add(1, Ordering::SeqCst);
        if prev < self.config.max_episode_retries {
            true
        } else {
            self.episode_retries.fetch_sub(1, Ordering::SeqCst);
            false
        }
    }

    fn quick_delay(attempt: u32, retry_after: Option<Duration>) -> Duration {
        retry_after.unwrap_or_else(|| Duration::from_millis(200 * 2u64.pow(attempt.min(4))))
    }

    /// Whether the provider asked for a wait longer than the quick-retry ceiling
    /// (`quick_retry_max_secs`). The wait is the provider's to ask for (`Retry-After`, or a delay
    /// named in an error body), so on any status a long one is never slept inline: the request
    /// moves to the next route, or the error goes back to the caller with the wait in it. Only a
    /// wait within the ceiling reaches [`Self::quick_delay`].
    fn long_wait(retry_after: Option<Duration>, quick_cap: Duration) -> bool {
        retry_after.is_some_and(|d| d > quick_cap)
    }

    fn check_window(
        route: &FailoverRoute,
        is_fallback: bool,
        est_tokens: u32,
        skipped_for_window: &mut Vec<String>,
    ) -> bool {
        if !is_fallback {
            return true;
        }
        if let Some(capacity) = route.input_capacity() {
            if est_tokens > capacity {
                skipped_for_window.push(format!(
                    "{} ({}: capacity {} < estimated {} tokens)",
                    route.alias,
                    route.model.id(),
                    capacity,
                    est_tokens
                ));
                return false;
            }
        }
        true
    }
}

#[async_trait::async_trait]
impl Model for FailoverModel {
    fn id(&self) -> &str {
        self.primary.model.id()
    }

    fn take_advisory(&self) -> Option<String> {
        self.take_last_advisory()
    }

    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.complete_with_choice(convo, tools, None).await
    }

    async fn complete_with_choice(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        choice: Option<&super::ToolChoice>,
    ) -> Result<Turn, ModelError> {
        let est_tokens = Self::estimate_request_tokens(convo, tools);
        let (mut queue, base_features, risk) =
            self.plan_initial_routes(convo, tools, est_tokens).await;
        let mut tried: HashSet<String> = HashSet::new();
        let mut last_error: Option<ModelError> = None;
        let mut skipped_for_window: Vec<String> = Vec::new();
        let quick_cap = Duration::from_secs(self.config.quick_retry_max_secs);

        let mut cursor = 0usize;
        while cursor < queue.len() {
            let (route, is_fallback, routing_action) = queue[cursor].clone();
            cursor += 1;

            if !tried.insert(route.alias.clone()) {
                continue;
            }
            if !Self::check_window(&route, is_fallback, est_tokens, &mut skipped_for_window) {
                continue;
            }
            let effective_convo = if is_fallback {
                sanitize_conversation_for_provider(convo, route.provider_family())
            } else {
                convo.clone()
            };

            let max_attempts = self.config.max_retries_per_provider;
            for attempt in 0..=max_attempts {
                let started = Instant::now();
                match route
                    .model
                    .complete_with_choice(&effective_convo, tools, choice)
                    .await
                {
                    Ok(turn) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        if turn.is_refusal() && turn.tool_calls.is_empty() {
                            self.prior_refusals.fetch_add(1, Ordering::SeqCst);
                            let category = turn.refusal_category();
                            let candidates = self.refusal_candidates(category.as_deref(), &tried);
                            let can_failover = !candidates.is_empty();
                            self.record_attempt(
                                &route,
                                turn.usage.as_ref(),
                                latency_ms,
                                "failover_content_filter",
                                "error",
                                is_fallback,
                            );
                            self.record_telemetry(
                                &route,
                                is_fallback,
                                &base_features,
                                turn.usage.as_ref(),
                                latency_ms,
                                &stop_reason_name(&turn.stop),
                                turn.stop_details.as_ref(),
                                "refusal",
                                risk.as_ref(),
                                if can_failover {
                                    "reactive_failover"
                                } else {
                                    "refused_terminal"
                                },
                            );
                            if can_failover && self.consume_episode_retry() {
                                // Splice category/refusal routes immediately ahead of remaining queue.
                                let tail = queue.split_off(cursor);
                                for cand in candidates {
                                    queue.push((cand, true, "reactive_failover"));
                                }
                                queue.extend(tail);
                                break;
                            }
                            return Ok(turn);
                        }

                        *self.last_route.lock().unwrap_or_else(|e| e.into_inner()) =
                            route.alias.clone();
                        self.record_attempt(
                            &route,
                            turn.usage.as_ref(),
                            latency_ms,
                            if is_fallback { "failover_ok" } else { "ok" },
                            "ok",
                            is_fallback,
                        );
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            turn.usage.as_ref(),
                            latency_ms,
                            &stop_reason_name(&turn.stop),
                            turn.stop_details.as_ref(),
                            "ok",
                            risk.as_ref(),
                            routing_action,
                        );
                        return Ok(turn);
                    }
                    Err(ModelError::ContentFilter(msg)) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.prior_refusals.fetch_add(1, Ordering::SeqCst);
                        let details = extract_stop_details_from_error(&msg, None);
                        let category = details.normalized_category();
                        let candidates = self.refusal_candidates(category.as_deref(), &tried);
                        let can_failover = !candidates.is_empty();
                        self.record_attempt(
                            &route,
                            None,
                            latency_ms,
                            "failover_content_filter",
                            "error",
                            is_fallback,
                        );
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            None,
                            latency_ms,
                            "content_filter",
                            Some(&details),
                            "content_filter_http",
                            risk.as_ref(),
                            if can_failover {
                                "reactive_failover"
                            } else {
                                "refused_terminal"
                            },
                        );
                        let err = ModelError::ContentFilter(msg);
                        if !can_failover || !self.consume_episode_retry() {
                            return Err(err);
                        }
                        last_error = Some(err);
                        let tail = queue.split_off(cursor);
                        for cand in candidates {
                            queue.push((cand, true, "reactive_failover"));
                        }
                        queue.extend(tail);
                        break;
                    }
                    Err(ModelError::Transient {
                        status,
                        retry_after,
                    }) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_attempt(
                            &route,
                            None,
                            latency_ms,
                            "failover_transient",
                            "error",
                            is_fallback,
                        );
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            None,
                            latency_ms,
                            "transient",
                            Some(&StopDetails {
                                http_status: Some(status),
                                ..Default::default()
                            }),
                            "transient",
                            risk.as_ref(),
                            routing_action,
                        );
                        let transient_err = ModelError::Transient {
                            status,
                            retry_after,
                        };
                        let long_wait = Self::long_wait(retry_after, quick_cap);
                        if long_wait || attempt == max_attempts {
                            if cursor >= queue.len() {
                                last_error = Some(transient_err);
                                break;
                            }
                            if !self.consume_episode_retry() {
                                return Err(transient_err);
                            }
                            last_error = Some(transient_err);
                            break;
                        }
                        if !self.consume_episode_retry() {
                            return Err(transient_err);
                        }
                        last_error = Some(transient_err);
                        tokio::time::sleep(Self::quick_delay(attempt, retry_after)).await;
                    }
                    Err(err) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            None,
                            latency_ms,
                            "error",
                            None,
                            "error",
                            risk.as_ref(),
                            routing_action,
                        );
                        return Err(err);
                    }
                }
            }
        }

        if !skipped_for_window.is_empty() && last_error.is_some() {
            let total_fallbacks = self.fallbacks.len().max(skipped_for_window.len());
            if skipped_for_window.len() == total_fallbacks {
                return Err(ModelError::ContextOverflow(format!(
                    "primary failed transiently and no fallback fits the request: {}",
                    skipped_for_window.join("; ")
                )));
            }
        }

        Err(last_error.unwrap_or(ModelError::Transient {
            status: 503,
            retry_after: None,
        }))
    }

    async fn stream(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<EventStream, ModelError> {
        self.stream_with_choice(convo, tools, None).await
    }

    async fn stream_with_choice(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        choice: Option<&super::ToolChoice>,
    ) -> Result<EventStream, ModelError> {
        let est_tokens = Self::estimate_request_tokens(convo, tools);
        let (mut queue, base_features, risk) =
            self.plan_initial_routes(convo, tools, est_tokens).await;
        let mut tried: HashSet<String> = HashSet::new();
        let mut last_error: Option<ModelError> = None;
        let mut skipped_for_window: Vec<String> = Vec::new();
        let quick_cap = Duration::from_secs(self.config.quick_retry_max_secs);
        let peek_refusals = self.has_any_refusal_fallback();

        let mut cursor = 0usize;
        while cursor < queue.len() {
            let (route, is_fallback, routing_action) = queue[cursor].clone();
            cursor += 1;

            if !tried.insert(route.alias.clone()) {
                continue;
            }
            if !Self::check_window(&route, is_fallback, est_tokens, &mut skipped_for_window) {
                continue;
            }
            let effective_convo = if is_fallback {
                sanitize_conversation_for_provider(convo, route.provider_family())
            } else {
                convo.clone()
            };

            let max_attempts = self.config.max_retries_per_provider;
            for attempt in 0..=max_attempts {
                let started = Instant::now();
                match route
                    .model
                    .stream_with_choice(&effective_convo, tools, choice)
                    .await
                {
                    Ok(mut inner_stream) => {
                        // When refusal fallbacks exist, peek early events until either a ToolCall
                        // arrives, prose exceeds STREAM_REFUSAL_PEEK_BYTES, or Done(turn) arrives.
                        // If Done(turn) is a mid-stream refusal with zero tool calls (e.g.
                        // Anthropic HTTP 200 SSE `stop_reason: "refusal"`), transparently fail
                        // over to the category-matched route before emitting anything to the UI!
                        let mut buffered: Vec<Result<StreamEvent, ModelError>> = Vec::new();
                        let mut refused_turn: Option<Turn> = None;
                        let mut stream_err: Option<ModelError> = None;

                        if peek_refusals {
                            let mut text_bytes = 0usize;
                            while let Some(item) = inner_stream.next().await {
                                match item {
                                    Ok(StreamEvent::Done(turn)) => {
                                        if turn.is_refusal() && turn.tool_calls.is_empty() {
                                            refused_turn = Some(turn);
                                        } else {
                                            buffered.push(Ok(StreamEvent::Done(turn)));
                                        }
                                        break;
                                    }
                                    Ok(ev @ StreamEvent::ToolCall(_)) => {
                                        buffered.push(Ok(ev));
                                        break;
                                    }
                                    Ok(StreamEvent::TextDelta(t)) => {
                                        text_bytes += t.len();
                                        buffered.push(Ok(StreamEvent::TextDelta(t)));
                                        if text_bytes >= STREAM_REFUSAL_PEEK_BYTES {
                                            break;
                                        }
                                    }
                                    Ok(ev) => buffered.push(Ok(ev)),
                                    Err(err) => {
                                        stream_err = Some(err);
                                        break;
                                    }
                                }
                            }
                        }

                        if let Some(turn) = refused_turn {
                            let latency_ms = started.elapsed().as_millis() as u64;
                            self.prior_refusals.fetch_add(1, Ordering::SeqCst);
                            let category = turn.refusal_category();
                            let candidates = self.refusal_candidates(category.as_deref(), &tried);
                            let can_failover = !candidates.is_empty();
                            self.record_attempt(
                                &route,
                                turn.usage.as_ref(),
                                latency_ms,
                                "failover_content_filter",
                                "error",
                                is_fallback,
                            );
                            self.record_telemetry(
                                &route,
                                is_fallback,
                                &base_features,
                                turn.usage.as_ref(),
                                latency_ms,
                                &stop_reason_name(&turn.stop),
                                turn.stop_details.as_ref(),
                                "refusal",
                                risk.as_ref(),
                                if can_failover {
                                    "reactive_failover"
                                } else {
                                    "refused_terminal"
                                },
                            );
                            if can_failover && self.consume_episode_retry() {
                                let tail = queue.split_off(cursor);
                                for cand in candidates {
                                    queue.push((cand, true, "reactive_failover"));
                                }
                                queue.extend(tail);
                                break;
                            }
                            // No fallback left (or retry budget hit): replay the refusal turn cleanly.
                            *self.last_route.lock().unwrap_or_else(|e| e.into_inner()) =
                                route.alias.clone();
                            buffered.push(Ok(StreamEvent::Done(turn)));
                            return Ok(Box::pin(futures_util::stream::iter(buffered)));
                        }

                        if let Some(ModelError::ContentFilter(msg)) = stream_err {
                            let latency_ms = started.elapsed().as_millis() as u64;
                            self.prior_refusals.fetch_add(1, Ordering::SeqCst);
                            let details = extract_stop_details_from_error(&msg, None);
                            let category = details.normalized_category();
                            let candidates = self.refusal_candidates(category.as_deref(), &tried);
                            let can_failover = !candidates.is_empty();
                            self.record_attempt(
                                &route,
                                None,
                                latency_ms,
                                "failover_content_filter",
                                "error",
                                is_fallback,
                            );
                            self.record_telemetry(
                                &route,
                                is_fallback,
                                &base_features,
                                None,
                                latency_ms,
                                "content_filter",
                                Some(&details),
                                "content_filter_http",
                                risk.as_ref(),
                                if can_failover {
                                    "reactive_failover"
                                } else {
                                    "refused_terminal"
                                },
                            );
                            let err = ModelError::ContentFilter(msg);
                            if !can_failover || !self.consume_episode_retry() {
                                return Err(err);
                            }
                            last_error = Some(err);
                            let tail = queue.split_off(cursor);
                            for cand in candidates {
                                queue.push((cand, true, "reactive_failover"));
                            }
                            queue.extend(tail);
                            break;
                        } else if let Some(err) = stream_err {
                            return Err(err);
                        }

                        *self.last_route.lock().unwrap_or_else(|e| e.into_inner()) =
                            route.alias.clone();

                        // Wrap committed stream so `Done(turn)` records local SQLite telemetry
                        // and fallback spend/metrics cleanly.
                        let tel = self.telemetry.clone();
                        let spend = self.spend.clone();
                        let metrics = self.metrics.clone();
                        let route_cloned = route.clone();
                        let feats_cloned = base_features.clone();
                        let risk_cloned = risk.clone();
                        let wrapped: EventStream = Box::pin(async_stream::stream! {
                            let mut saw_done = false;
                            for item in buffered {
                                if let Ok(StreamEvent::Done(ref turn)) = item {
                                    saw_done = true;
                                    let latency_ms = started.elapsed().as_millis() as u64;
                                    if is_fallback {
                                        if let (Some(cap), Some(u)) = (&spend, turn.usage.as_ref()) {
                                            cap.record(route_cloned.model.id(), u);
                                        }
                                        if let Some(rec) = &metrics {
                                            rec.record(
                                                route_cloned.model.id(),
                                                turn.usage.unwrap_or_default(),
                                                latency_ms,
                                                None,
                                                "failover_ok",
                                                "ok",
                                            );
                                        }
                                    }
                                    if let Some(ref t) = tel {
                                        let mut f = feats_cloned.clone();
                                        if route_cloned.model.id() != feats_cloned.model_id {
                                            f.provider = route_cloned.provider_family().to_ascii_lowercase();
                                            f.model_id = route_cloned.model.id().to_string();
                                            f.model_family = crate::telemetry::features::model_family_of(route_cloned.model.id());
                                            f.auth_mode = route_cloned.auth_mode.as_str().to_string();
                                            f.cvp_tier = route_cloned.cvp_tier.clone().unwrap_or_else(|| "none".to_string());
                                        }
                                        t.record_turn(
                                            &route_cloned.alias,
                                            is_fallback,
                                            &f,
                                            turn.usage.as_ref(),
                                            latency_ms,
                                            &stop_reason_name(&turn.stop),
                                            turn.stop_details.as_ref(),
                                            if turn.is_refusal() { "refusal" } else { "ok" },
                                            risk_cloned.as_ref(),
                                            routing_action,
                                        );
                                    }
                                }
                                yield item;
                            }
                            if saw_done {
                                return;
                            }
                            while let Some(item) = inner_stream.next().await {
                                if let Ok(StreamEvent::Done(ref turn)) = item {
                                    let latency_ms = started.elapsed().as_millis() as u64;
                                    if is_fallback {
                                        if let (Some(cap), Some(u)) = (&spend, turn.usage.as_ref()) {
                                            cap.record(route_cloned.model.id(), u);
                                        }
                                        if let Some(rec) = &metrics {
                                            rec.record(
                                                route_cloned.model.id(),
                                                turn.usage.unwrap_or_default(),
                                                latency_ms,
                                                None,
                                                "failover_ok",
                                                "ok",
                                            );
                                        }
                                    }
                                    if let Some(ref t) = tel {
                                        let mut f = feats_cloned.clone();
                                        if route_cloned.model.id() != feats_cloned.model_id {
                                            f.provider = route_cloned.provider_family().to_ascii_lowercase();
                                            f.model_id = route_cloned.model.id().to_string();
                                            f.model_family = crate::telemetry::features::model_family_of(route_cloned.model.id());
                                            f.auth_mode = route_cloned.auth_mode.as_str().to_string();
                                            f.cvp_tier = route_cloned.cvp_tier.clone().unwrap_or_else(|| "none".to_string());
                                        }
                                        t.record_turn(
                                            &route_cloned.alias,
                                            is_fallback,
                                            &f,
                                            turn.usage.as_ref(),
                                            latency_ms,
                                            &stop_reason_name(&turn.stop),
                                            turn.stop_details.as_ref(),
                                            if turn.is_refusal() { "refusal" } else { "ok" },
                                            risk_cloned.as_ref(),
                                            routing_action,
                                        );
                                    }
                                }
                                yield item;
                            }
                        });
                        return Ok(wrapped);
                    }
                    Err(ModelError::ContentFilter(msg)) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.prior_refusals.fetch_add(1, Ordering::SeqCst);
                        let details = extract_stop_details_from_error(&msg, None);
                        let category = details.normalized_category();
                        let candidates = self.refusal_candidates(category.as_deref(), &tried);
                        let can_failover = !candidates.is_empty();
                        self.record_attempt(
                            &route,
                            None,
                            latency_ms,
                            "failover_content_filter",
                            "error",
                            is_fallback,
                        );
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            None,
                            latency_ms,
                            "content_filter",
                            Some(&details),
                            "content_filter_http",
                            risk.as_ref(),
                            if can_failover {
                                "reactive_failover"
                            } else {
                                "refused_terminal"
                            },
                        );
                        let err = ModelError::ContentFilter(msg);
                        if !can_failover || !self.consume_episode_retry() {
                            return Err(err);
                        }
                        last_error = Some(err);
                        let tail = queue.split_off(cursor);
                        for cand in candidates {
                            queue.push((cand, true, "reactive_failover"));
                        }
                        queue.extend(tail);
                        break;
                    }
                    Err(ModelError::Transient {
                        status,
                        retry_after,
                    }) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_attempt(
                            &route,
                            None,
                            latency_ms,
                            "failover_transient",
                            "error",
                            is_fallback,
                        );
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            None,
                            latency_ms,
                            "transient",
                            Some(&StopDetails {
                                http_status: Some(status),
                                ..Default::default()
                            }),
                            "transient",
                            risk.as_ref(),
                            routing_action,
                        );
                        let transient_err = ModelError::Transient {
                            status,
                            retry_after,
                        };
                        let long_wait = Self::long_wait(retry_after, quick_cap);
                        if long_wait || attempt == max_attempts {
                            if cursor >= queue.len() {
                                last_error = Some(transient_err);
                                break;
                            }
                            if !self.consume_episode_retry() {
                                return Err(transient_err);
                            }
                            last_error = Some(transient_err);
                            break;
                        }
                        if !self.consume_episode_retry() {
                            return Err(transient_err);
                        }
                        last_error = Some(transient_err);
                        tokio::time::sleep(Self::quick_delay(attempt, retry_after)).await;
                    }
                    Err(err) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_telemetry(
                            &route,
                            is_fallback,
                            &base_features,
                            None,
                            latency_ms,
                            "error",
                            None,
                            "error",
                            risk.as_ref(),
                            routing_action,
                        );
                        return Err(err);
                    }
                }
            }
        }

        if !skipped_for_window.is_empty() && last_error.is_some() {
            let total_fallbacks = self.fallbacks.len().max(skipped_for_window.len());
            if skipped_for_window.len() == total_fallbacks {
                return Err(ModelError::ContextOverflow(format!(
                    "primary failed transiently and no fallback fits the request: {}",
                    skipped_for_window.join("; ")
                )));
            }
        }

        Err(last_error.unwrap_or(ModelError::Transient {
            status: 503,
            retry_after: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A route that answers from a script, then with a default turn.
    struct Scripted {
        id: String,
        outcomes: Mutex<VecDeque<Result<Turn, ModelError>>>,
        calls: AtomicU32,
    }

    impl Scripted {
        fn route(
            alias: &str,
            outcomes: Vec<Result<Turn, ModelError>>,
        ) -> (Arc<Self>, FailoverRoute) {
            let model = Arc::new(Scripted {
                id: format!("test/{alias}"),
                outcomes: Mutex::new(outcomes.into()),
                calls: AtomicU32::new(0),
            });
            let route =
                FailoverRoute::new(alias, model.clone()).with_window(Some(200_000), Some(4_096));
            (model, route)
        }

        fn calls(&self) -> u32 {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl Model for Scripted {
        fn id(&self) -> &str {
            &self.id
        }

        async fn complete(
            &self,
            _convo: &Conversation,
            _tools: &[ToolSchema],
        ) -> Result<Turn, ModelError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(Turn::text(format!("default from {}", self.id))))
        }
    }

    fn wait(status: u16, secs: u64) -> Result<Turn, ModelError> {
        Err(ModelError::Transient {
            status,
            retry_after: Some(Duration::from_secs(secs)),
        })
    }

    fn config(aliases: &[&str]) -> FailoverConfig {
        FailoverConfig {
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
            max_retries_per_provider: 3,
            max_episode_retries: 0,
            quick_retry_max_secs: 10,
            ..FailoverConfig::default()
        }
    }

    fn convo() -> Conversation {
        Conversation {
            system: "sys".into(),
            messages: vec![Message::User {
                text: "hi".into(),
                attachments: Vec::new(),
            }],
        }
    }

    /// The wait a provider asks for is its own to name, on any status. One over the quick-retry
    /// ceiling is never slept inline: the request moves to the next route at once.
    #[tokio::test(start_paused = true)]
    async fn a_long_retry_after_on_any_status_fails_over_without_sleeping() {
        for status in [429, 500, 503, 529] {
            let (primary, primary_route) =
                Scripted::route("primary", vec![wait(status, 99_999_999)]);
            let (backup, backup_route) =
                Scripted::route("backup", vec![Ok(Turn::text("backup ok"))]);
            let failover =
                FailoverModel::new(primary_route, vec![backup_route], config(&["backup"]));
            let start = tokio::time::Instant::now();
            let turn = failover.complete(&convo(), &[]).await.unwrap();
            assert_eq!(turn.text.as_deref(), Some("backup ok"), "status {status}");
            assert_eq!((primary.calls(), backup.calls()), (1, 1), "status {status}");
            assert_eq!(
                start.elapsed(),
                Duration::ZERO,
                "status {status}: nothing slept"
            );

            // The streaming path takes the same decision.
            let (primary, primary_route) =
                Scripted::route("primary", vec![wait(status, 99_999_999)]);
            let (backup, backup_route) =
                Scripted::route("backup", vec![Ok(Turn::text("backup ok"))]);
            let failover =
                FailoverModel::new(primary_route, vec![backup_route], config(&["backup"]));
            let start = tokio::time::Instant::now();
            assert!(
                failover.stream(&convo(), &[]).await.is_ok(),
                "status {status}"
            );
            assert_eq!((primary.calls(), backup.calls()), (1, 1), "status {status}");
            assert_eq!(
                start.elapsed(),
                Duration::ZERO,
                "status {status}: nothing slept"
            );
        }
    }

    /// With no route left, the error goes back to the caller with the wait in it, unslept.
    #[tokio::test(start_paused = true)]
    async fn a_long_retry_after_with_no_route_left_is_returned_not_slept() {
        let (primary, primary_route) = Scripted::route("primary", vec![wait(503, 99_999_999)]);
        let failover = FailoverModel::new(primary_route, Vec::new(), config(&[]));
        let start = tokio::time::Instant::now();
        let err = failover.complete(&convo(), &[]).await.unwrap_err();
        assert!(
            matches!(
                err,
                ModelError::Transient { status: 503, retry_after: Some(d) }
                    if d == Duration::from_secs(99_999_999)
            ),
            "{err:?}"
        );
        assert_eq!(primary.calls(), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// A wait within the ceiling is still slept, and the same route retried.
    #[tokio::test(start_paused = true)]
    async fn a_retry_after_within_the_ceiling_is_slept_and_retried() {
        let (primary, primary_route) =
            Scripted::route("primary", vec![wait(503, 10), Ok(Turn::text("primary ok"))]);
        let (backup, backup_route) = Scripted::route("backup", Vec::new());
        let failover = FailoverModel::new(primary_route, vec![backup_route], config(&["backup"]));
        let start = tokio::time::Instant::now();
        let turn = failover.complete(&convo(), &[]).await.unwrap();
        assert_eq!(turn.text.as_deref(), Some("primary ok"));
        assert_eq!((primary.calls(), backup.calls()), (2, 0));
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }
}
