//! Provider failover during a streamed turn.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::config::{FailoverConfig, RefusalRoutingConfig};
use bee::provider::failover::{FailoverModel, FailoverRoute};
use bee::provider::{
    Conversation, EventStream, Model, ModelError, StopDetails, StopReason, StreamEvent, ToolSchema,
    Turn, Usage,
};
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
async fn cyber_refusal_mid_stream_routes_directly_to_cyber_category_alias() {
    let primary = ScriptedModel::new("anthropic/claude-opus-4-6", vec![Ok(cyber_refusal_turn())]);
    let generic_fb = ScriptedModel::new(
        "openai/gpt-5",
        vec![Ok(Turn::text("should not be called for cyber"))],
    );
    let local_cyber = ScriptedModel::new(
        "openai-compat/qwen2.5-coder-32b",
        vec![Ok(Turn::text("authorized PoC analysis from local-qwen"))],
    );

    let mut extra = BTreeMap::new();
    extra.insert(
        "local-qwen".to_string(),
        FailoverRoute::new("local-qwen", local_cyber.clone()),
    );
    let mut category_aliases = BTreeMap::new();
    category_aliases.insert("cyber".to_string(), vec!["local-qwen".to_string()]);

    let router = FailoverModel::new(
        FailoverRoute::new("primary", primary.clone()),
        vec![FailoverRoute::new("openai-backup", generic_fb.clone())],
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
    );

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
    assert!(
        saw_text.contains("authorized PoC analysis"),
        "refusal text must never leak into streamed UI: {saw_text}"
    );
    assert!(!saw_text.contains("cannot assist"));
    assert_eq!(final_turn.unwrap().stop, StopReason::EndTurn);
}
