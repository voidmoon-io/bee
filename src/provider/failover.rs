//! Multi-provider failover decorator (`FailoverModel`, MOON-348).
//!
//! Wraps a primary [`Model`] and an ordered list of operator-configured `[providers.<alias>]`
//! fallback routes. On transient failures (`429` / `5xx`), transparently fails over across routes
//! while enforcing:
//! - automatic return to the primary route on subsequent turns;
//! - cross-provider reasoning signature stripping (`ReasoningBlock.provider` + `ToolCall.signature`);
//! - strict context-window checks (never silently sends an over-budget request to a smaller fallback);
//! - per-route `SpendCap` and `metrics` attribution.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::FailoverConfig;
use crate::context::budget;
use crate::metrics::Recorder;
use crate::provider::limits;
use crate::provider::{
    Conversation, EventStream, Message, Model, ModelError, ReasoningBlock, ToolSchema, Turn, Usage,
};
use crate::spend::SpendCap;

/// One route in a [`FailoverModel`] chain (primary or `[providers.<alias>]` fallback).
#[derive(Clone)]
pub struct FailoverRoute {
    pub alias: String,
    pub model: Arc<dyn Model>,
    /// Optional explicit `[provider] context_window`; falls back to `limits::context_window(id)`.
    pub context_window: Option<u32>,
    /// Optional explicit `[provider] max_tokens`; falls back to `budget::DEFAULT_MAX_TOKENS`.
    pub max_tokens: Option<u32>,
}

impl FailoverRoute {
    pub fn new(alias: impl Into<String>, model: Arc<dyn Model>) -> Self {
        Self {
            alias: alias.into(),
            model,
            context_window: None,
            max_tokens: None,
        }
    }

    pub fn with_window(mut self, context_window: Option<u32>, max_tokens: Option<u32>) -> Self {
        self.context_window = context_window;
        self.max_tokens = max_tokens;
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

/// Ordered multi-provider failover [`Model`] implementation.
pub struct FailoverModel {
    primary: FailoverRoute,
    fallbacks: Vec<FailoverRoute>,
    config: FailoverConfig,
    episode_retries: AtomicU32,
    spend: Option<SpendCap>,
    metrics: Option<Recorder>,
    last_route: Mutex<String>,
}

impl FailoverModel {
    pub fn new(
        primary: FailoverRoute,
        fallbacks: Vec<FailoverRoute>,
        config: FailoverConfig,
    ) -> Self {
        let primary_alias = primary.alias.clone();
        Self {
            primary,
            fallbacks,
            config,
            episode_retries: AtomicU32::new(0),
            spend: None,
            metrics: None,
            last_route: Mutex::new(primary_alias),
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

    /// Alias of the route that served the most recent successful turn.
    pub fn last_route_alias(&self) -> String {
        self.last_route
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Total transient retries/failover attempts consumed across the episode so far.
    pub fn episode_retries(&self) -> u32 {
        self.episode_retries.load(Ordering::SeqCst)
    }

    fn routes(&self) -> impl Iterator<Item = (usize, &FailoverRoute)> {
        std::iter::once(&self.primary)
            .chain(self.fallbacks.iter())
            .enumerate()
    }

    fn estimate_request_tokens(convo: &Conversation, tools: &[ToolSchema]) -> u32 {
        let text_bytes = budget::estimate_bytes(convo, tools);
        let media_tokens = budget::estimate_media_tokens(convo);
        budget::tokens(text_bytes, budget::INITIAL_RATIO).saturating_add(media_tokens)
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
}

#[async_trait::async_trait]
impl Model for FailoverModel {
    fn id(&self) -> &str {
        self.primary.model.id()
    }

    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        let est_tokens = Self::estimate_request_tokens(convo, tools);
        let mut last_error: Option<ModelError> = None;
        let mut skipped_for_window: Vec<String> = Vec::new();
        let quick_cap = Duration::from_secs(self.config.quick_retry_max_secs);

        for (route_idx, route) in self.routes() {
            let is_fallback = route_idx > 0;
            if is_fallback {
                if let Some(capacity) = route.input_capacity() {
                    if est_tokens > capacity {
                        skipped_for_window.push(format!(
                            "{} ({}: capacity {} < estimated {} tokens)",
                            route.alias,
                            route.model.id(),
                            capacity,
                            est_tokens
                        ));
                        continue;
                    }
                }
            }
            let effective_convo = if is_fallback {
                sanitize_conversation_for_provider(convo, route.provider_family())
            } else {
                convo.clone()
            };

            let max_attempts = self.config.max_retries_per_provider;
            for attempt in 0..=max_attempts {
                let started = Instant::now();
                match route.model.complete(&effective_convo, tools).await {
                    Ok(turn) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        let has_more_routes =
                            !self.fallbacks.is_empty() && route_idx < self.fallbacks.len();
                        if self.config.on_content_filter
                            && has_more_routes
                            && turn.stop.is_refusal()
                            && turn.tool_calls.is_empty()
                        {
                            self.record_attempt(
                                route,
                                turn.usage.as_ref(),
                                latency_ms,
                                "failover_content_filter",
                                "error",
                                is_fallback,
                            );
                            if !self.consume_episode_retry() {
                                return Ok(turn);
                            }
                            break;
                        }
                        *self.last_route.lock().unwrap_or_else(|e| e.into_inner()) =
                            route.alias.clone();
                        self.record_attempt(
                            route,
                            turn.usage.as_ref(),
                            latency_ms,
                            if is_fallback { "failover_ok" } else { "ok" },
                            "ok",
                            is_fallback,
                        );
                        return Ok(turn);
                    }
                    Err(ModelError::ContentFilter(msg)) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_attempt(
                            route,
                            None,
                            latency_ms,
                            "failover_content_filter",
                            "error",
                            is_fallback,
                        );
                        let err = ModelError::ContentFilter(msg);
                        let has_more_routes =
                            !self.fallbacks.is_empty() && route_idx < self.fallbacks.len();
                        if !self.config.on_content_filter || !has_more_routes {
                            return Err(err);
                        }
                        last_error = Some(err);
                        if !self.consume_episode_retry() {
                            return Err(last_error.take().unwrap());
                        }
                        break;
                    }
                    Err(ModelError::Transient {
                        status,
                        retry_after,
                    }) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_attempt(
                            route,
                            None,
                            latency_ms,
                            "failover_transient",
                            "error",
                            is_fallback,
                        );
                        last_error = Some(ModelError::Transient {
                            status,
                            retry_after,
                        });
                        // Long 429 Retry-After (> quick_retry_max_secs): fail over immediately to
                        // the next route instead of sleeping inline.
                        let long_quota_wait =
                            status == 429 && retry_after.is_some_and(|d| d > quick_cap);
                        if long_quota_wait || attempt == max_attempts {
                            // Advance to the next route in the chain if any remain.
                            if self.fallbacks.is_empty() || route_idx == self.fallbacks.len() {
                                break;
                            }
                            if !self.consume_episode_retry() {
                                return Err(last_error.take().unwrap());
                            }
                            break;
                        }
                        if !self.consume_episode_retry() {
                            return Err(last_error.take().unwrap());
                        }
                        tokio::time::sleep(Self::quick_delay(attempt, retry_after)).await;
                    }
                    Err(err) => {
                        // Permanent error (Auth, Request, Decode, ContextOverflow): do not mask.
                        return Err(err);
                    }
                }
            }
        }

        if !skipped_for_window.is_empty() && last_error.is_some() {
            // Primary failed and every remaining fallback was skipped for insufficient
            // context window — surface ContextOverflow honestly rather than sending over-budget.
            if skipped_for_window.len() == self.fallbacks.len() {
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
        let est_tokens = Self::estimate_request_tokens(convo, tools);
        let mut last_error: Option<ModelError> = None;
        let mut skipped_for_window: Vec<String> = Vec::new();
        let quick_cap = Duration::from_secs(self.config.quick_retry_max_secs);

        for (route_idx, route) in self.routes() {
            let is_fallback = route_idx > 0;
            if is_fallback {
                if let Some(capacity) = route.input_capacity() {
                    if est_tokens > capacity {
                        skipped_for_window.push(format!(
                            "{} ({}: capacity {} < estimated {} tokens)",
                            route.alias,
                            route.model.id(),
                            capacity,
                            est_tokens
                        ));
                        continue;
                    }
                }
            }
            let effective_convo = if is_fallback {
                sanitize_conversation_for_provider(convo, route.provider_family())
            } else {
                convo.clone()
            };

            let max_attempts = self.config.max_retries_per_provider;
            for attempt in 0..=max_attempts {
                let started = Instant::now();
                match route.model.stream(&effective_convo, tools).await {
                    Ok(stream) => {
                        *self.last_route.lock().unwrap_or_else(|e| e.into_inner()) =
                            route.alias.clone();
                        return Ok(stream);
                    }
                    Err(ModelError::ContentFilter(msg)) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_attempt(
                            route,
                            None,
                            latency_ms,
                            "failover_content_filter",
                            "error",
                            is_fallback,
                        );
                        let err = ModelError::ContentFilter(msg);
                        let has_more_routes =
                            !self.fallbacks.is_empty() && route_idx < self.fallbacks.len();
                        if !self.config.on_content_filter || !has_more_routes {
                            return Err(err);
                        }
                        last_error = Some(err);
                        if !self.consume_episode_retry() {
                            return Err(last_error.take().unwrap());
                        }
                        break;
                    }
                    Err(ModelError::Transient {
                        status,
                        retry_after,
                    }) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        self.record_attempt(
                            route,
                            None,
                            latency_ms,
                            "failover_transient",
                            "error",
                            is_fallback,
                        );
                        last_error = Some(ModelError::Transient {
                            status,
                            retry_after,
                        });
                        let long_quota_wait =
                            status == 429 && retry_after.is_some_and(|d| d > quick_cap);
                        if long_quota_wait || attempt == max_attempts {
                            if self.fallbacks.is_empty() || route_idx == self.fallbacks.len() {
                                break;
                            }
                            if !self.consume_episode_retry() {
                                return Err(last_error.take().unwrap());
                            }
                            break;
                        }
                        if !self.consume_episode_retry() {
                            return Err(last_error.take().unwrap());
                        }
                        tokio::time::sleep(Self::quick_delay(attempt, retry_after)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        if !skipped_for_window.is_empty()
            && last_error.is_some()
            && skipped_for_window.len() == self.fallbacks.len()
        {
            return Err(ModelError::ContextOverflow(format!(
                "primary failed transiently and no fallback fits the request: {}",
                skipped_for_window.join("; ")
            )));
        }

        Err(last_error.unwrap_or(ModelError::Transient {
            status: 503,
            retry_after: None,
        }))
    }
}
