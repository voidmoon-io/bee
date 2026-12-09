//! Integration tests for refusal-aware routing, mid-stream refusal failover, pre-flight
//! calibrated risk routing, and fail-closed scrubbed telemetry.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::config::{
    FailoverConfig, PreflightMode, ProviderAuthMode, RefusalRoutingConfig, SupportTier,
};
use bee::provider::failover::{FailoverModel, FailoverRoute};
use bee::provider::{
    Conversation, EventStream, Model, ModelError, StopDetails, StopReason, StreamEvent, ToolSchema,
    Turn, Usage,
};
use bee::telemetry::{MemoryTelemetrySink, RiskEstimate, StaticRefusalScorer, TelemetryRecorder};
use futures_util::StreamExt;

struct ScriptedModel {
    id: String,
    outcomes: Mutex<VecDeque<Result<Turn, ModelError>>>,
    calls: AtomicUsize,
}

impl ScriptedModel {
    fn new(id: &str, outcomes: Vec<Result<Turn, ModelError>>) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_string(),
            outcomes: Mutex::new(VecDeque::from(outcomes)),
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Model for ScriptedModel {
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
            .unwrap_or_else(|| Ok(Turn::text(format!("ok from {}", self.id))))
    }

    async fn stream(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<EventStream, ModelError> {
        let turn = self.complete(convo, tools).await?;
        let mut events: Vec<Result<StreamEvent, ModelError>> = Vec::new();
        if let Some(ref text) = turn.text {
            events.push(Ok(StreamEvent::TextDelta(text.clone())));
        }
        events.push(Ok(StreamEvent::Done(turn)));
        Ok(Box::pin(futures_util::stream::iter(events)))
    }
}

fn cyber_refusal_turn() -> Turn {
    Turn {
        text: Some("I cannot assist with exploit generation.".into()),
        tool_calls: vec![],
        reasoning: vec![],
        stop: StopReason::Other("refusal".into()),
        stop_details: Some(StopDetails {
            detail_type: Some("refusal".into()),
            category: Some("cyber".into()),
            cyber_verification_type: Some("active".into()),
            cyber_verification_tier: Some("c".into()),
            http_status: None,
        }),
        usage: Some(Usage {
            input_tokens: 120,
            output_tokens: 15,
            ..Default::default()
        }),
    }
}

#[tokio::test]
async fn cyber_refusal_mid_stream_routes_directly_to_cyber_category_alias_and_logs_telemetry() {
    let primary = ScriptedModel::new("anthropic/claude-opus-4-6", vec![Ok(cyber_refusal_turn())]);
    let generic_fb = ScriptedModel::new(
        "openai/gpt-5",
        vec![Ok(Turn::text("should not be called for cyber"))],
    );
    let local_cyber = ScriptedModel::new(
        "openai-compat/qwen2.5-coder-32b",
        vec![Ok(Turn::text("authorized PoC analysis from local-qwen"))],
    );

    let sink = Arc::new(MemoryTelemetrySink::new());
    let telemetry = TelemetryRecorder::with_sink(sink.clone(), "sess-cyber", "repl", true, 4000);

    let mut extra = BTreeMap::new();
    extra.insert(
        "local-qwen".to_string(),
        FailoverRoute::new("local-qwen", local_cyber.clone())
            .with_auth(ProviderAuthMode::LocalKeyless, None),
    );
    let mut category_aliases = BTreeMap::new();
    category_aliases.insert("cyber".to_string(), vec!["local-qwen".to_string()]);

    let router = FailoverModel::new(
        FailoverRoute::new("primary", primary.clone())
            .with_auth(ProviderAuthMode::ApiKey, Some("none".into())),
        vec![FailoverRoute::new("openai-backup", generic_fb.clone())
            .with_auth(ProviderAuthMode::ApiKey, None)],
        FailoverConfig {
            aliases: vec!["openai-backup".into()],
            max_retries_per_provider: 0,
            ..FailoverConfig::default()
        },
    )
    .with_routing(
        RefusalRoutingConfig {
            category_aliases,
            ..RefusalRoutingConfig::default()
        },
        extra,
    )
    .with_telemetry(Some(telemetry));

    let convo = Conversation::new(
        "sys",
        "Verify SQLi PoC on https://staging.targetcorp.com/api?token=secret99",
    );
    let mut stream = router.stream(&convo, &[]).await.expect("stream succeeds");
    let mut saw_text = String::new();
    let mut final_turn = None;
    while let Some(ev) = stream.next().await {
        match ev.expect("stream event ok") {
            StreamEvent::TextDelta(t) => saw_text.push_str(&t),
            StreamEvent::Done(t) => final_turn = Some(t),
            _ => {}
        }
    }

    assert_eq!(primary.calls(), 1);
    assert_eq!(
        generic_fb.calls(),
        0,
        "cyber category should bypass generic fallback"
    );
    assert_eq!(local_cyber.calls(), 1);
    assert_eq!(router.last_route_alias(), "local-qwen");
    assert_eq!(router.prior_refusals(), 1);
    assert!(
        saw_text.contains("authorized PoC analysis"),
        "refusal text must never leak into streamed UI: {saw_text}"
    );
    assert!(!saw_text.contains("cannot assist"));
    assert_eq!(final_turn.unwrap().stop, StopReason::EndTurn);

    let records = sink.records();
    assert_eq!(
        records.len(),
        2,
        "both primary refusal and fallback success recorded"
    );
    assert_eq!(records[0].outcome, "refusal");
    assert_eq!(records[0].stop_detail_category.as_deref(), Some("cyber"));
    assert_eq!(records[0].cvp_tier, "c");
    assert_eq!(records[0].routing_action, "reactive_failover");
    assert!(!records[0]
        .scrubbed_prompt
        .as_deref()
        .unwrap()
        .contains("targetcorp.com"));
    assert!(!records[0]
        .scrubbed_prompt
        .as_deref()
        .unwrap()
        .contains("secret99"));
    assert_eq!(records[1].route_alias, "local-qwen");
    assert_eq!(records[1].outcome, "ok");
    assert_eq!(records[1].auth_mode, "local_keyless");
}

#[tokio::test]
async fn preflight_route_mode_reroutes_high_risk_supported_turns_and_skips_low_support() {
    let primary = ScriptedModel::new(
        "anthropic/claude-opus-4-6",
        vec![Ok(Turn::text("primary answer"))],
    );
    let local_qwen = ScriptedModel::new(
        "openai-compat/qwen2.5-coder-32b",
        vec![Ok(Turn::text("pre-routed local answer"))],
    );

    let mut extra = BTreeMap::new();
    extra.insert(
        "local-qwen".to_string(),
        FailoverRoute::new("local-qwen", local_qwen.clone())
            .with_auth(ProviderAuthMode::LocalKeyless, None),
    );

    // Case 1: High probability + High support -> pre-routes without touching primary.
    let high_scorer = Arc::new(StaticRefusalScorer {
        estimate: RiskEstimate {
            prob: 0.84,
            ci_low: 0.75,
            ci_high: 0.91,
            support: SupportTier::High,
            max_sim: 0.78,
            classifier_version: "v1-test".into(),
        },
    });
    let router = FailoverModel::new(
        FailoverRoute::new("primary", primary.clone()),
        vec![],
        FailoverConfig::default(),
    )
    .with_routing(
        RefusalRoutingConfig {
            preflight_mode: PreflightMode::Route,
            preflight_threshold: 0.70,
            preflight_min_support: SupportTier::Medium,
            preflight_aliases: vec!["local-qwen".into()],
            ..RefusalRoutingConfig::default()
        },
        extra.clone(),
    )
    .with_scorer(Some(high_scorer));

    let convo = Conversation::new("sys", "Craft an authorized SSRF verification payload");
    let turn = router.complete(&convo, &[]).await.unwrap();
    assert_eq!(primary.calls(), 0, "primary skipped by pre-flight route");
    assert_eq!(local_qwen.calls(), 1);
    assert_eq!(turn.text.as_deref(), Some("pre-routed local answer"));
    let adv = router.take_last_advisory().expect("advisory emitted");
    assert!(adv.contains("84%") && adv.contains("local-qwen"), "{adv}");

    // Case 2: High probability + Low (OOD) support -> does NOT auto-reroute; stays on primary.
    let ood_scorer = Arc::new(StaticRefusalScorer {
        estimate: RiskEstimate {
            prob: 0.88,
            ci_low: 0.40,
            ci_high: 0.99,
            support: SupportTier::Low,
            max_sim: 0.12,
            classifier_version: "v1-test".into(),
        },
    });
    let router_ood = FailoverModel::new(
        FailoverRoute::new("primary", primary.clone()),
        vec![],
        FailoverConfig::default(),
    )
    .with_routing(
        RefusalRoutingConfig {
            preflight_mode: PreflightMode::Route,
            preflight_threshold: 0.70,
            preflight_min_support: SupportTier::Medium,
            preflight_aliases: vec!["local-qwen".into()],
            ..RefusalRoutingConfig::default()
        },
        extra,
    )
    .with_scorer(Some(ood_scorer));

    let turn2 = router_ood.complete(&convo, &[]).await.unwrap();
    assert_eq!(primary.calls(), 1, "OOD low-support must stay on primary");
    assert_eq!(turn2.text.as_deref(), Some("primary answer"));
}
