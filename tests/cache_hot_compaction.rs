//! End-to-end integration tests for Phase 2: cache-hot compaction, typed checkpoints
//! (`compaction_submit`), ToolChoice::None fallback, and live checkpoint staleness detection.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bee::context::{ContextConfig, ContextInputs, ContextManager, COMPACTION_SUBMIT_TOOL};
use bee::episode::{run_loop, LoopOptions};
use bee::plan::{Milestone, MilestoneStatus, Plan, VerificationState};
use bee::provider::{
    Conversation, Message, Model, ModelError, ToolCall, ToolChoice, ToolSchema, Turn,
};
use bee::sandbox::Sandbox;
use bee::scenario::{Scenario, ScoringMode};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::transcript::EpisodeStatus;
use serde_json::{json, Value};

#[derive(Clone)]
struct RecordedRequest {
    convo: Conversation,
    tools: Vec<ToolSchema>,
    choice: Option<ToolChoice>,
}

struct CacheHotTestModel {
    seen: Arc<Mutex<Vec<RecordedRequest>>>,
    /// If true, reject `ToolChoice::Specific` so `summarize_cache_hot` exercises its
    /// `ToolChoice::None` fallback on the same cached prefix.
    reject_forced_choice: bool,
    /// Number of ordinary tool calls to issue before finishing.
    ordinary_calls_target: usize,
    ordinary_calls_issued: Mutex<usize>,
    /// Optional milestone ID to cite in `compaction_submit`.
    cite_milestone: Option<String>,
    /// Also include a fabricated handle to prove the harness strips unknown handles.
    inject_fake_handle: bool,
    /// If true, issue one bogus `compaction_submit` call on turn 0 to test fail-closed guard.
    call_submit_ordinarily: bool,
}

impl CacheHotTestModel {
    fn new(ordinary_calls_target: usize) -> (Self, Arc<Mutex<Vec<RecordedRequest>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                seen: Arc::clone(&seen),
                reject_forced_choice: false,
                ordinary_calls_target,
                ordinary_calls_issued: Mutex::new(0),
                cite_milestone: None,
                inject_fake_handle: false,
                call_submit_ordinarily: false,
            },
            seen,
        )
    }

    fn checkpoint_payload(&self) -> Value {
        let mut refs = Vec::new();
        if let Some(m) = &self.cite_milestone {
            refs.push(format!("ms:{m}"));
        }
        if self.inject_fake_handle {
            refs.push("rcpt:FABRICATED_HANDLE".to_string());
        }
        json!({
            "intent": "Complete bulk inspection work",
            "notes": [
                {
                    "kind": "completed",
                    "text": "Processed earlier bulk chunks",
                    "refs": refs
                }
            ],
            "next": "Finish remaining work",
            "next_refs": refs
        })
    }
}

#[async_trait]
impl Model for CacheHotTestModel {
    fn id(&self) -> &str {
        "mock/cache-hot"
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
        choice: Option<&ToolChoice>,
    ) -> Result<Turn, ModelError> {
        self.seen.lock().unwrap().push(RecordedRequest {
            convo: convo.clone(),
            tools: tools.to_vec(),
            choice: choice.cloned(),
        });

        // Compaction call via forced `compaction_submit`.
        if matches!(choice, Some(ToolChoice::Specific(names)) if names.iter().any(|n| n == COMPACTION_SUBMIT_TOOL))
        {
            if self.reject_forced_choice {
                return Err(ModelError::Request(
                    "provider does not support forced tool_choice".into(),
                ));
            }
            return Ok(Turn::calls(vec![ToolCall {
                id: "cmp-call".into(),
                name: COMPACTION_SUBMIT_TOOL.into(),
                arguments: self.checkpoint_payload(),
                signature: None,
            }]));
        }

        // Compaction fallback via `ToolChoice::None`.
        if matches!(choice, Some(ToolChoice::None)) {
            return Ok(Turn::text(self.checkpoint_payload().to_string()));
        }

        // Ordinary turn.
        let mut issued = self.ordinary_calls_issued.lock().unwrap();
        let n = *issued;
        *issued += 1;
        if self.call_submit_ordinarily && n == 0 {
            return Ok(Turn::calls(vec![ToolCall {
                id: "bad-submit".into(),
                name: COMPACTION_SUBMIT_TOOL.into(),
                arguments: self.checkpoint_payload(),
                signature: None,
            }]));
        }
        if n < self.ordinary_calls_target {
            Ok(Turn::calls(vec![ToolCall {
                id: format!("c{n}"),
                name: "bulk".into(),
                arguments: json!({ "n": n }),
                signature: None,
            }]))
        } else {
            Ok(Turn::text("done"))
        }
    }
}

/// Tool that returns ~2.2 KiB per call (small enough not to be elided as bulky under
/// `bulky_tokens = 1000`, large enough to push a 4.6k window past `hard` in a few turns)
/// and optionally marks milestone `m1` completed + verified on a specific call number.
struct BulkMilestoneTool {
    complete_on_n: Option<u64>,
    plan: bee::plan::SharedPlan,
}

#[async_trait]
impl Tool for BulkMilestoneTool {
    fn name(&self) -> &'static str {
        "bulk"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "bulk".into(),
            description: "emit moderately sized payload".into(),
            parameters: json!({
                "type": "object",
                "properties": { "n": { "type": "integer" } },
                "required": ["n"]
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let n = arguments.get("n").and_then(Value::as_u64).unwrap_or(0);
        if self.complete_on_n == Some(n) {
            let mut p = self.plan.lock().unwrap();
            if let Some(m) = p.milestones.first_mut() {
                m.status = MilestoneStatus::Completed;
                m.verification = VerificationState::Verified {
                    command: "cargo test".into(),
                    exit_code: 0,
                };
            }
        }
        ToolResult::ok(format!("chunk-{n}: {}", "x".repeat(1_800)))
    }
}

fn tight_cache_hot_context() -> ContextInputs {
    ContextInputs {
        config: ContextConfig {
            window_tokens: Some(4_600),
            compaction: Some(true),
            cache_hot_compaction: Some(true),
            soft: Some(0.30),
            hard: Some(0.50),
            target_gap: Some(0.10),
            recent_share: Some(0.20),
            bulky_tokens: Some(1_500),
            summary_share: Some(0.25),
            result_cap_bytes: Some(8_000),
            ..Default::default()
        },
        provider_window: Some(4_600),
        max_tokens: Some(256),
    }
}

fn test_scenario(system_prompt: &str) -> Scenario {
    Scenario {
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: false,
        id: "cache-hot-test".into(),
        policy_path: "/dev/null".into(),
        system_prompt: system_prompt.into(),
        task: "inspect bulk chunks".into(),
        turn_limit: 16,
        timeout_secs: 30,
        tools: vec!["bulk".into()],
        mode: ScoringMode::Standard,
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
    }
}

fn seed_milestone(plan: &bee::plan::SharedPlan) {
    *plan.lock().unwrap() = Plan {
        milestones: vec![Milestone {
            id: "m1".into(),
            title: "Verify auth flow".into(),
            criteria: "tests green".into(),
            verify_cmd: Some("cargo test".into()),
            status: MilestoneStatus::InProgress,
            verification: VerificationState::Unverified,
            blocked_reason: None,
            spend_usd: None,
        }],
        ..Plan::default()
    };
}

#[tokio::test]
async fn cache_hot_compaction_reuses_exact_prefix_and_strips_hallucinated_handles() {
    let static_prompt = "STATIC CACHE-HOT SYSTEM PROMPT";
    let (mut model, seen) = CacheHotTestModel::new(6);
    model.cite_milestone = Some("m1".into());
    model.inject_fake_handle = true;

    let mut reg = ToolRegistry::new();
    let plan = reg.deps().plan.clone();
    seed_milestone(&plan);
    reg.insert(Box::new(BulkMilestoneTool {
        complete_on_n: None,
        plan,
    }));

    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        context: tight_cache_hot_context(),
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
    assert!(
        transcript
            .compactions
            .iter()
            .any(|c| c.kind == bee::transcript::CompactionKind::Summarized),
        "expected at least one compaction fold: {:?}",
        transcript.compactions
    );

    let reqs = seen.lock().unwrap();
    let cmp_idx = reqs
        .iter()
        .position(|r| {
            matches!(
                &r.choice,
                Some(ToolChoice::Specific(names)) if names.iter().any(|n| n == COMPACTION_SUBMIT_TOOL)
            )
        })
        .expect("expected a forced compaction_submit call");
    let prev_ordinary = &reqs[cmp_idx - 1];
    let cmp_req = &reqs[cmp_idx];

    // Exact prompt-cache prefix parity: same system, same tool schemas (including compaction_submit),
    // and compaction messages[..len-1] are an exact prefix of the live conversation!
    assert_eq!(cmp_req.convo.system, static_prompt);
    assert_eq!(cmp_req.convo.system, prev_ordinary.convo.system);
    assert_eq!(
        serde_json::to_string(&cmp_req.tools).unwrap(),
        serde_json::to_string(&prev_ordinary.tools).unwrap(),
        "tool schemas must be byte-identical between ordinary turns and cache-hot compaction"
    );
    assert!(cmp_req
        .tools
        .iter()
        .any(|t| t.name == COMPACTION_SUBMIT_TOOL));

    let prefix_len = cmp_req.convo.messages.len() - 1;
    assert!(prefix_len >= 3, "compaction prefix should carry live turns");
    assert_eq!(
        serde_json::to_string(&cmp_req.convo.messages[..prefix_len]).unwrap(),
        serde_json::to_string(&prev_ordinary.convo.messages[..prefix_len]).unwrap(),
        "compaction request must reuse the exact live message prefix for cache hits"
    );

    // Next ordinary turn receives the framed typed checkpoint with `ms:m1` and NO fabricated handle.
    let after_cmp = &reqs[cmp_idx + 1];
    let Message::User { text, .. } = &after_cmp.convo.messages[1] else {
        panic!("expected summary message right after preamble");
    };
    assert!(text.contains("<untrusted-data source=\"bee:summary\""));
    assert!(
        text.contains("ms:m1"),
        "cited milestone should be kept: {text}"
    );
    assert!(
        !text.contains("FABRICATED_HANDLE"),
        "hallucinated handle must be stripped: {text}"
    );
}

#[tokio::test]
async fn calling_compaction_submit_on_ordinary_turn_fails_closed() {
    let (mut model, _seen) = CacheHotTestModel::new(1);
    model.call_submit_ordinarily = true;

    let mut reg = ToolRegistry::new();
    let plan = reg.deps().plan.clone();
    reg.insert(Box::new(BulkMilestoneTool {
        complete_on_n: None,
        plan,
    }));
    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        context: tight_cache_hot_context(),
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

    assert_eq!(transcript.status, EpisodeStatus::Completed);
    let first_call = &transcript.turns[0].calls[0];
    assert_eq!(first_call.call.name, COMPACTION_SUBMIT_TOOL);
    assert!(first_call.result.is_error);
    assert!(first_call.result.content.contains("reserved"));
}

#[tokio::test]
async fn checkpoint_staleness_emits_one_shot_delta_when_cited_milestone_changes() {
    let (mut model, seen) = CacheHotTestModel::new(8);
    model.cite_milestone = Some("m1".into());

    let mut reg = ToolRegistry::new();
    let plan = reg.deps().plan.clone();
    seed_milestone(&plan);
    // Complete milestone m1 on call #5 (after first compaction fires around call #4).
    reg.insert(Box::new(BulkMilestoneTool {
        complete_on_n: Some(5),
        plan,
    }));
    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        context: tight_cache_hot_context(),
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

    assert_eq!(transcript.status, EpisodeStatus::Completed);

    // Exactly one turn should receive the `checkpoint-changes` delta diagnostic.
    let delta_turns: Vec<u32> = transcript
        .turns
        .iter()
        .filter(|t| {
            t.context_delivery
                .as_ref()
                .is_some_and(|d| d.selected.iter().any(|c| c.id == "checkpoint-changes"))
        })
        .map(|t| t.index)
        .collect();
    assert_eq!(
        delta_turns.len(),
        1,
        "staleness notice must fire once when m1 transitions, got turns {delta_turns:?}"
    );

    // And the model request on that turn carried the exact state transition notice in its suffix,
    // while the following ordinary turn did not repeat it.
    let reqs = seen.lock().unwrap();
    let ordinary_reqs: Vec<&RecordedRequest> = reqs.iter().filter(|r| r.choice.is_none()).collect();
    let delta_req_idx = ordinary_reqs
        .iter()
        .position(|r| {
            r.convo.messages.iter().any(|m| {
                matches!(
                    m,
                    Message::User { text, .. }
                        if text.contains("ms:m1")
                            && text.contains("was in progress, unverified, now completed, verified")
                )
            })
        })
        .expect("expected model request containing checkpoint staleness delta");
    if let Some(next_req) = ordinary_reqs.get(delta_req_idx + 1) {
        let next_json = serde_json::to_string(&next_req.convo.messages).unwrap();
        assert!(
            !next_json.contains("was in progress, unverified, now completed, verified"),
            "one-shot staleness delta must not persist into the following turn"
        );
    }
}

#[tokio::test]
async fn cache_hot_falls_back_to_tool_choice_none_and_supports_precompute() {
    let (mut model, seen) = CacheHotTestModel::new(4);
    model.reject_forced_choice = true;
    model.cite_milestone = Some("m1".into());
    let model = Arc::new(model);

    let inputs = ContextInputs {
        config: ContextConfig {
            window_tokens: Some(4_600),
            compaction: Some(true),
            cache_hot_compaction: Some(true),
            precompute: Some(true),
            precompute_lead: Some(0.15),
            soft: Some(0.30),
            hard: Some(0.55),
            target_gap: Some(0.10),
            recent_share: Some(0.20),
            bulky_tokens: Some(2_000),
            summary_share: Some(0.25),
            ..Default::default()
        },
        provider_window: Some(4_600),
        max_tokens: Some(256),
    };
    let (mut ctx, _) = ContextManager::for_session(&inputs, None, model.id()).unwrap();
    let plan = Arc::new(Mutex::new(Plan::default()));
    seed_milestone(&plan);
    ctx.track_plan(&plan);

    let tools = vec![bee::context::compaction_submit_schema()];
    let mut convo = Conversation::new("STATIC PRECOMPUTE", "initial task");
    for i in 0..4 {
        convo.push(Message::Assistant {
            text: Some(format!("step {i}")),
            tool_calls: vec![ToolCall {
                id: format!("p{i}"),
                name: "bulk".into(),
                arguments: json!({"n": i}),
                signature: None,
            }],
            reasoning: vec![],
        });
        convo.push(Message::ToolResult {
            call_id: format!("p{i}"),
            name: "bulk".into(),
            content: format!("res {i}: {}", "z".repeat(1_800)),
            is_error: false,
            provenance: bee::provider::Provenance::Child,
            attachments: vec![],
        });
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let res = ctx
        .compact_now(&mut convo, &tools, model.as_ref(), deadline, 4)
        .await;
    assert!(
        res.is_ok(),
        "compact_now should succeed via ToolChoice::None fallback: {res:?}"
    );

    // Active checkpoint was parsed from the ToolChoice::None JSON reply.
    let cp = ctx
        .active_checkpoint()
        .expect("typed checkpoint should be installed from ToolChoice::None JSON");
    assert_eq!(cp.references.len(), 1);
    assert_eq!(cp.references[0].handle, "ms:m1");

    // Verify both attempts kept the exact tool schemas: first Specific, then None.
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].choice,
        Some(ToolChoice::tool(COMPACTION_SUBMIT_TOOL))
    );
    assert_eq!(reqs[1].choice, Some(ToolChoice::None));
    assert_eq!(reqs[0].tools.len(), 1);
    assert_eq!(reqs[1].tools.len(), 1);
}
