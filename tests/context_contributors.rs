//! End-to-end integration tests for the request-local context contributor pipeline (Phase 1).
//!
//! Verifies cache-safe suffixing, Preamble stability, single-invocation prepared delivery,
//! advisory budget eviction, payload-free transcript diagnostics, midnight date rollover, and
//! context-budget accounting across both `episode::run_loop` and `repl::run_exchange`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::context::{
    ContextConfig, ContextContributor, ContextInputs, Contribution, ContributionClass,
    ContributionLifetime, ContributorRegistry, RequestSnapshot,
};
use bee::episode::{run_loop, LoopOptions};
use bee::provider::{Conversation, Message, Model, ModelError, ToolCall, ToolSchema, Turn};
use bee::repl::{run_exchange, ReplConfig, ReplOutput, SteeringQueue};
use bee::sandbox::Sandbox;
use bee::scenario::{Scenario, ScoringMode};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::transcript::{EpisodeStatus, HarnessNote, NoteKind};

struct RecordingModel {
    turns: Mutex<Vec<Turn>>,
    seen: Arc<Mutex<Vec<Conversation>>>,
}

impl RecordingModel {
    fn new(turns: Vec<Turn>) -> (Self, Arc<Mutex<Vec<Conversation>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                turns: Mutex::new(turns),
                seen: Arc::clone(&seen),
            },
            seen,
        )
    }
}

#[async_trait]
impl Model for RecordingModel {
    fn id(&self) -> &str {
        "mock/contributors"
    }

    async fn complete(
        &self,
        convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.seen.lock().unwrap().push(convo.clone());
        let mut q = self.turns.lock().unwrap();
        if q.is_empty() {
            Ok(Turn::text("done"))
        } else {
            Ok(q.remove(0))
        }
    }
}

struct EchoTool;

#[async_trait]
impl Tool for EchoTool {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "echo".into(),
            description: "echo".into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "v": { "type": "string" } },
                "required": ["v"],
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        ToolResult::ok(format!("echoed: {arguments}"))
    }
}

struct QuietOut;
impl ReplOutput for QuietOut {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &serde_json::Value) {}
    fn tool_result(&self, _result: &ToolResult, _audit: &[bee_core::AuditEvent]) {}
    fn error(&self, _msg: &str) {}
    fn info(&self, _msg: &str) {}
}

fn test_scenario(system_prompt: &str) -> Scenario {
    Scenario {
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: false,
        id: "contributors-test".into(),
        policy_path: "/dev/null".into(),
        system_prompt: system_prompt.into(),
        task: "run two echo calls".into(),
        turn_limit: 8,
        timeout_secs: 30,
        tools: vec!["echo".into()],
        mode: ScoringMode::Standard,
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
    }
}

struct TurnTrackingContributor {
    invocations: Arc<AtomicUsize>,
}

impl ContextContributor for TurnTrackingContributor {
    fn id(&self) -> &str {
        "turn-tracker"
    }

    fn contribute(&self, request: &RequestSnapshot) -> Result<Vec<Contribution>, String> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let mut out = vec![Contribution::new("stable-hint", "STABLE_GUIDANCE_BLOCK")
            .with_priority(-50)
            .with_class(ContributionClass::Mandatory)
            .with_lifetime(ContributionLifetime::WhileRelevant)];
        if request.turn == 1 {
            out.push(
                Contribution::new("turn1-only", "ONE_SHOT_TURN_1_NOTICE")
                    .with_priority(10)
                    .with_class(ContributionClass::Advice)
                    .with_lifetime(ContributionLifetime::NextRequest),
            );
        }
        Ok(out)
    }
}

#[tokio::test]
async fn episode_ephemeral_contributions_do_not_mutate_preamble_or_durable_prefix() {
    let static_prompt = "STATIC BASE SYSTEM PROMPT";
    let invocations = Arc::new(AtomicUsize::new(0));
    let mut contributors = ContributorRegistry::with_defaults();
    contributors.register(Arc::new(TurnTrackingContributor {
        invocations: Arc::clone(&invocations),
    }));

    let (model, seen) = RecordingModel::new(vec![
        Turn::calls(vec![ToolCall {
            id: "c0".into(),
            name: "echo".into(),
            arguments: serde_json::json!({"v": "one"}),
            signature: None,
        }]),
        Turn::calls(vec![ToolCall {
            id: "c1".into(),
            name: "echo".into(),
            arguments: serde_json::json!({"v": "two"}),
            signature: None,
        }]),
        Turn::text("all done"),
    ]);

    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(EchoTool));
    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        contributors,
        ..LoopOptions::default()
    };

    let transcript = run_loop(
        &model,
        &test_scenario(static_prompt),
        &mut reg,
        &mut sandbox,
        &opts,
    )
    .await;

    assert_eq!(transcript.status, EpisodeStatus::Completed);
    assert_eq!(transcript.turns.len(), 3);
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        3,
        "contributor must run exactly once per model turn"
    );

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 3);

    // Preamble never mutates across turns.
    for req in reqs.iter() {
        assert_eq!(req.system, static_prompt);
    }

    // Turn 1 sees: [User(task), Assistant(c0), ToolResult(c0), User(stable), User(one-shot)].
    assert_eq!(reqs[1].messages.len(), 5);
    match &reqs[1].messages[3] {
        Message::User { text, .. } => {
            assert!(text.contains("STABLE_GUIDANCE_BLOCK"));
            assert!(!text.contains("ONE_SHOT_TURN_1_NOTICE"));
        }
        other => panic!("expected stable suffix User message, got {other:?}"),
    }
    match &reqs[1].messages[4] {
        Message::User { text, .. } => {
            assert!(text.contains("ONE_SHOT_TURN_1_NOTICE"));
            assert!(!text.contains("STABLE_GUIDANCE_BLOCK"));
        }
        other => panic!("expected ephemeral tail User message, got {other:?}"),
    }

    // Turn 2: durable prefix [0..3] matches Turn 1 exactly, and the turn-1 one-shot notice is gone!
    assert_eq!(reqs[2].messages.len(), 6); // task + (c0, r0) + (c1, r1) + stable suffix
    assert_eq!(
        serde_json::to_string(&reqs[1].messages[..3]).unwrap(),
        serde_json::to_string(&reqs[2].messages[..3]).unwrap(),
        "durable conversation prefix must remain byte-identical for prompt caching"
    );
    let all_turn2_text = serde_json::to_string(&reqs[2].messages).unwrap();
    assert!(
        !all_turn2_text.contains("ONE_SHOT_TURN_1_NOTICE"),
        "one-shot NextRequest contribution must not leak into durable history"
    );
    assert!(all_turn2_text.contains("STABLE_GUIDANCE_BLOCK"));

    // Payload-free diagnostics recorded on TranscriptTurn.
    let diag1 = transcript.turns[1]
        .context_delivery
        .as_ref()
        .expect("turn 1 should carry delivery diagnostics");
    let diag1_ids: Vec<&str> = diag1.selected.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(diag1_ids, vec!["stable-hint", "turn1-only"]);
    let diag_json = serde_json::to_string(diag1).unwrap();
    assert!(
        !diag_json.contains("ONE_SHOT_TURN_1_NOTICE")
            && !diag_json.contains("STABLE_GUIDANCE_BLOCK"),
        "delivery diagnostics must remain payload-free: {diag_json}"
    );
}

#[tokio::test]
async fn repl_ephemeral_notes_and_date_rollover_stay_cache_safe_and_clean() {
    let static_prompt = "REPL STATIC SYSTEM";
    let (model, seen) = RecordingModel::new(vec![
        Turn::calls(vec![ToolCall {
            id: "r0".into(),
            name: "echo".into(),
            arguments: serde_json::json!({"v": "hi"}),
            signature: None,
        }]),
        Turn::text("finished"),
    ]);

    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(EchoTool));
    let mut sandbox = Sandbox::host(Vec::new());
    let steering = SteeringQueue::default();
    let out = QuietOut;

    let cfg = ReplConfig {
        system_prompt: static_prompt.into(),
        ..ReplConfig::default()
    };
    {
        let mut st = cfg.state.lock().unwrap();
        // Simulate session started yesterday so DateRolloverContributor fires.
        st.started_date = "2020-01-01".into();
        st.pending.push(HarnessNote::new(
            NoteKind::StuckGeneral,
            "[bee] avoid repeating the same call",
        ));
    }

    let mut convo = Conversation {
        system: static_prompt.into(),
        messages: Vec::new(),
    };

    let summary = run_exchange(
        "please run echo",
        &model,
        &mut convo,
        &mut reg,
        &mut sandbox,
        &cfg,
        &out,
        &steering,
        None,
    )
    .await;

    assert_eq!(convo.system, static_prompt);
    // Durable conversation holds only: User("please run echo"), Assistant(r0), ToolResult(r0), Assistant("finished").
    assert_eq!(
        convo.messages.len(),
        4,
        "ephemeral notices must not pollute durable REPL conversation: {:?}",
        convo.messages
    );
    let durable_json = serde_json::to_string(&convo.messages).unwrap();
    assert!(!durable_json.contains("avoid repeating the same call"));
    assert!(!durable_json.contains("2020-01-01"));

    // Turn 0 sent both stable date-change block and one-shot stuck reminder; turn 1 dropped the stuck reminder.
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].messages.len(), 3); // user prompt + date-change + stuck reminder
    let req0_stable = serde_json::to_string(&reqs[0].messages[1]).unwrap();
    let req0_tail = serde_json::to_string(&reqs[0].messages[2]).unwrap();
    assert!(req0_stable.contains("2020-01-01"));
    assert!(req0_tail.contains("avoid repeating the same call"));

    let req1_all = serde_json::to_string(&reqs[1].messages).unwrap();
    assert!(req1_all.contains("2020-01-01"));
    assert!(!req1_all.contains("avoid repeating the same call"));

    // Transcript parity preserved on turn 0.
    assert!(summary.turns[0]
        .notes
        .iter()
        .any(|n| n.kind == NoteKind::StuckGeneral));
    let diag0 = summary.turns[0]
        .context_delivery
        .as_ref()
        .expect("turn 0 diagnostics");
    let ids: Vec<&str> = diag0.selected.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, vec!["date-change", "stuck-general"]);
}

struct BudgetTestContributor;

impl ContextContributor for BudgetTestContributor {
    fn id(&self) -> &str {
        "budget-test"
    }

    fn contribute(&self, _request: &RequestSnapshot) -> Result<Vec<Contribution>, String> {
        Ok(vec![
            Contribution::new("must-keep", format!("MANDATORY {}", "m".repeat(300)))
                .with_priority(1)
                .with_class(ContributionClass::Mandatory),
            Contribution::new("small-advice", "SMALL_ADVICE")
                .with_priority(2)
                .with_class(ContributionClass::Advice),
            Contribution::new("huge-advice", format!("DROPPED {}", "z".repeat(1200)))
                .with_priority(3)
                .with_class(ContributionClass::Advice),
        ])
    }
}

#[tokio::test]
async fn advisory_budget_evicts_low_priority_advice_without_dropping_mandatory() {
    let mut contributors = ContributorRegistry::with_defaults().with_advice_budget(30);
    contributors.register(Arc::new(BudgetTestContributor));

    let (model, seen) = RecordingModel::new(vec![Turn::text("ok")]);
    let mut reg = ToolRegistry::new();
    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        contributors,
        ..LoopOptions::default()
    };

    let transcript = run_loop(
        &model,
        &test_scenario("STATIC"),
        &mut reg,
        &mut sandbox,
        &opts,
    )
    .await;

    let req0 = serde_json::to_string(&seen.lock().unwrap()[0].messages).unwrap();
    assert!(req0.contains("MANDATORY"));
    assert!(req0.contains("SMALL_ADVICE"));
    assert!(!req0.contains("DROPPED"));

    let diag = transcript.turns[0]
        .context_delivery
        .as_ref()
        .expect("diagnostics");
    assert_eq!(
        diag.selected
            .iter()
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        vec!["must-keep", "small-advice"]
    );
    assert_eq!(
        diag.omitted
            .iter()
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        vec!["huge-advice"]
    );
}

struct OversizeMandatoryContributor;

impl ContextContributor for OversizeMandatoryContributor {
    fn id(&self) -> &str {
        "oversize"
    }

    fn contribute(&self, _request: &RequestSnapshot) -> Result<Vec<Contribution>, String> {
        Ok(vec![Contribution::new(
            "huge-mandatory",
            "A".repeat(40_000),
        )
        .with_class(ContributionClass::Mandatory)])
    }
}

#[tokio::test]
async fn suffix_bytes_count_against_context_budget() {
    let mut contributors = ContributorRegistry::with_defaults();
    contributors.register(Arc::new(OversizeMandatoryContributor));

    let (model, seen) = RecordingModel::new(vec![Turn::text("should not be reached")]);
    let mut reg = ToolRegistry::new();
    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        contributors,
        context: ContextInputs {
            config: ContextConfig {
                window_tokens: Some(5_000),
                compaction: Some(false),
                ..Default::default()
            },
            provider_window: Some(5_000),
            max_tokens: Some(256),
        },
        ..LoopOptions::default()
    };

    let transcript = run_loop(
        &model,
        &test_scenario("STATIC"),
        &mut reg,
        &mut sandbox,
        &opts,
    )
    .await;

    assert!(
        matches!(transcript.status, EpisodeStatus::ContextExhausted { .. }),
        "oversize mandatory suffix must trip context budget, got {:?}",
        transcript.status
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "over-budget request must never be dispatched to the model"
    );
}
