//! Cache-safe living lessons `[harness-digest]` tests across episodes, REPL, compaction, and
//! durable `--resume` (MOON-352).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::context::{ContextConfig, ContextInputs};
use bee::episode::{run_loop, LoopOptions};
use bee::provider::{Conversation, Message, Model, ModelError, ToolCall, ToolSchema, Turn};
use bee::repl::{run_exchange, ExchangeOutcome, ReplConfig, ReplOutput, SteeringQueue};
use bee::sandbox::Sandbox;
use bee::scenario::Scenario;
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::transcript::{HarnessNote, NoteKind};
use bee_core::AuditEvent;
use serde_json::{json, Value};

const SAMPLE_DIGEST: &str = "[harness-digest] [bee harness data] Lessons about this repository \
    from earlier episodes.\n- lesson L-1 (recipe, proven 2026-12-06 on abcdef1): run cargo check first";

#[cfg(feature = "durable-sessions")]
const UPDATED_DIGEST: &str = "[harness-digest] [bee harness data] Lessons about this repository \
    from earlier episodes.\n- lesson L-2 (fact, proven 2026-12-06 on 1234567): use --features repro";

/// Model double that records every `Conversation` it receives and yields scripted `Turn`s (or a
/// `ModelError::Request` when scripted `None` is reached).
struct RecordingModel {
    seen: Arc<Mutex<Vec<Conversation>>>,
    turns: Mutex<std::collections::VecDeque<Option<Turn>>>,
}

impl RecordingModel {
    fn new(turns: Vec<Option<Turn>>) -> (Self, Arc<Mutex<Vec<Conversation>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                seen: seen.clone(),
                turns: Mutex::new(turns.into()),
            },
            seen,
        )
    }
}

#[async_trait]
impl Model for RecordingModel {
    fn id(&self) -> &str {
        "mock/recording"
    }

    async fn complete(
        &self,
        convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.seen.lock().unwrap().push(convo.clone());
        match self.turns.lock().unwrap().pop_front() {
            Some(Some(t)) => Ok(t),
            Some(None) => Err(ModelError::Request("simulated crash".into())),
            None => Ok(Turn::text("done")),
        }
    }
}

/// Tool returning bulky deterministic text to trigger context compaction.
struct BulkTool;

#[async_trait]
impl Tool for BulkTool {
    fn name(&self) -> &'static str {
        "bulk"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "bulk".into(),
            description: "Return bulky text.".into(),
            parameters: json!({
                "type": "object",
                "properties": { "n": { "type": "integer" } }
            }),
        }
    }
    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let n = arguments["n"].as_u64().unwrap_or(0);
        ToolResult::ok(format!("chunk-{n}: {}", "x".repeat(4200)))
    }
}

#[derive(Default)]
struct QuietOut {
    infos: Mutex<Vec<String>>,
}

impl ReplOutput for QuietOut {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &Value) {}
    fn tool_result(&self, _result: &ToolResult, _audit: &[AuditEvent]) {}
    fn error(&self, _msg: &str) {}
    fn info(&self, msg: &str) {
        self.infos.lock().unwrap().push(msg.to_string());
    }
    fn footer(&self, _msg: &str) {}
}

fn call(id: &str, n: u64) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "bulk".into(),
        arguments: json!({ "n": n }),
        signature: None,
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
        id: "lessons-digest".into(),
        policy_path: "/dev/null".into(),
        system_prompt: system_prompt.into(),
        task: "inspect repo".into(),
        turn_limit: 12,
        timeout_secs: 30,
        tools: vec!["bulk".into()],
        mode: Default::default(),
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
    }
}

fn tight_context() -> ContextInputs {
    ContextInputs {
        config: ContextConfig {
            window_tokens: Some(4_600),
            soft: Some(0.30),
            hard: Some(0.50),
            recent_share: Some(0.20),
            result_cap_bytes: Some(8_000),
            ..Default::default()
        },
        provider_window: Some(4_600),
        max_tokens: Some(256),
    }
}

#[tokio::test]
async fn static_system_prompt_is_byte_identical_with_or_without_lessons() {
    let static_prompt = "STATIC BASE SYSTEM PROMPT v1 — DO NOT MUTATE";

    // Episode without lessons vs episode with lessons.
    let (m0, seen0) = RecordingModel::new(vec![Some(Turn::text("ok"))]);
    let (m1, seen1) = RecordingModel::new(vec![Some(Turn::text("ok"))]);
    let mut reg0 = ToolRegistry::new();
    let mut reg1 = ToolRegistry::new();
    let mut sb0 = Sandbox::host(Vec::new());
    let mut sb1 = Sandbox::host(Vec::new());

    let _ = run_loop(
        &m0,
        &test_scenario(static_prompt),
        &mut reg0,
        &mut sb0,
        &LoopOptions::default(),
    )
    .await;
    let opts1 = LoopOptions {
        notes: vec![HarnessNote::new(NoteKind::Lessons, SAMPLE_DIGEST)],
        ..LoopOptions::default()
    };
    let _ = run_loop(
        &m1,
        &test_scenario(static_prompt),
        &mut reg1,
        &mut sb1,
        &opts1,
    )
    .await;

    let c0 = &seen0.lock().unwrap()[0];
    let c1 = &seen1.lock().unwrap()[0];
    assert_eq!(
        c0.system, c1.system,
        "system prompt must stay byte-identical when lessons are injected"
    );
    assert_eq!(c1.system, static_prompt);
    assert!(c1.messages.iter().any(|m| matches!(
        m,
        Message::User { text, .. } if text == SAMPLE_DIGEST
    )));
}

#[tokio::test]
async fn repl_injects_lessons_at_start_after_clear_and_after_compaction() {
    let static_prompt = "REPL STATIC SYSTEM PROMPT";
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(BulkTool));
    let mut sb = Sandbox::host(Vec::new());
    let steering = SteeringQueue::default();
    let out = QuietOut::default();

    let cfg = ReplConfig {
        system_prompt: static_prompt.into(),
        context: tight_context(),
        lessons_digest: Some(SAMPLE_DIGEST.into()),
        ..ReplConfig::default()
    };
    let mut convo = Conversation {
        system: static_prompt.into(),
        messages: Vec::new(),
    };

    // Exchange 1: triggers bulky tool calls -> structural compaction -> re-injects digest!
    let (model, seen) = RecordingModel::new(vec![
        Some(Turn::calls(vec![call("c1", 1)])),
        Some(Turn::calls(vec![call("c2", 2)])),
        Some(Turn::calls(vec![call("c3", 3)])),
        Some(Turn::calls(vec![call("c4", 4)])),
        Some(Turn::text("finished compaction test")),
    ]);
    let res = run_exchange(
        "do bulky work",
        &model,
        &mut convo,
        &mut reg,
        &mut sb,
        &cfg,
        &out,
        &steering,
        None,
    )
    .await;
    assert!(matches!(res.outcome, ExchangeOutcome::Responded));

    {
        let calls = seen.lock().unwrap();
        for c in calls.iter() {
            assert_eq!(
                c.system, static_prompt,
                "REPL system prompt must remain byte-identical across turns and compactions"
            );
        }
        // First call received the framed digest, and the final call after compaction STILL has it!
        assert!(calls.first().unwrap().messages.iter().any(|m| matches!(
            m,
            Message::User { text, .. } if text == SAMPLE_DIGEST
        )));
        assert!(calls.last().unwrap().messages.iter().any(|m| matches!(
            m,
            Message::User { text, .. } if text == SAMPLE_DIGEST
        )));
    }

    // Simulate `/clear`: conversation messages emptied -> next exchange re-injects digest cleanly!
    convo.messages.clear();
    cfg.state.lock().unwrap().reset();
    let (model2, seen2) = RecordingModel::new(vec![Some(Turn::text("fresh after clear"))]);
    let res2 = run_exchange(
        "after clear",
        &model2,
        &mut convo,
        &mut reg,
        &mut sb,
        &cfg,
        &out,
        &steering,
        None,
    )
    .await;
    assert!(matches!(res2.outcome, ExchangeOutcome::Responded));
    let after_clear = &seen2.lock().unwrap()[0];
    assert_eq!(after_clear.system, static_prompt);
    assert!(after_clear.messages.iter().any(|m| matches!(
        m,
        Message::User { text, .. } if text == SAMPLE_DIGEST
    )));
}

#[tokio::test]
async fn episode_reinjects_lessons_digest_after_structural_compaction() {
    let static_prompt = "EPISODE STATIC PROMPT";
    let (model, seen) = RecordingModel::new(vec![
        Some(Turn::calls(vec![call("c1", 1)])),
        Some(Turn::calls(vec![call("c2", 2)])),
        Some(Turn::calls(vec![call("c3", 3)])),
        Some(Turn::calls(vec![call("c4", 4)])),
        Some(Turn::text("done")),
    ]);
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(BulkTool));
    let mut sb = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        context: tight_context(),
        notes: vec![HarnessNote::new(NoteKind::Lessons, SAMPLE_DIGEST)],
        ..LoopOptions::default()
    };

    let transcript = run_loop(
        &model,
        &test_scenario(static_prompt),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;

    assert!(
        !transcript.compactions.is_empty(),
        "expected compaction to fire"
    );
    let calls = seen.lock().unwrap();
    for c in calls.iter() {
        assert_eq!(c.system, static_prompt);
    }
    assert!(calls.last().unwrap().messages.iter().any(|m| matches!(
        m,
        Message::User { text, .. } if text == SAMPLE_DIGEST
    )));
    drop(calls);
}

#[cfg(feature = "durable-sessions")]
#[tokio::test]
async fn durable_session_preserves_cache_stable_system_and_refreshes_lessons_on_resume() {
    use bee::provider::StopReason;
    use bee::session::driver::{DriverError, Limits, Session};
    use bee::session::durable::SessionId;

    let root = std::env::temp_dir().join(format!(
        "bee-moon352-durable-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let req_id = "req-lessons-resume";
    let static_prompt = "DURABLE STATIC PROMPT";
    let limits = Limits {
        turns: 6,
        tool_calls: 16,
        timeout_ms: 30_000,
        tool_timeout_ms: 10_000,
        model_attempts: 2,
    };

    // Run 1: inject SAMPLE_DIGEST, execute 1 tool call, then simulate crash on turn 2.
    {
        let session = Session::open(
            root.join("session"),
            SessionId("moon-352".into()),
            "moon-352-compat".into(),
            None,
        )
        .await
        .unwrap();
        session.set_lessons_digest(Some(SAMPLE_DIGEST.into())).await;
        let mut reg = ToolRegistry::new();
        reg.insert(Box::new(BulkTool));
        reg.enable_evidence(session.evidence());
        let mut sb = Sandbox::host(Vec::new());
        let out = QuietOut::default();

        let (model, seen) = RecordingModel::new(vec![
            Some(Turn {
                text: None,
                tool_calls: vec![call("c1", 1)],
                reasoning: Vec::new(),
                stop: StopReason::ToolUse,
                stop_details: None,
                usage: None,
            }),
            None, // Simulated crash on turn 2!
        ]);

        let err = session
            .run(
                req_id,
                Some("start durable work"),
                static_prompt,
                limits.clone(),
                &model,
                &mut reg,
                &mut sb,
                &out,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DriverError::Provider(_)), "{err:?}");

        let first_call = &seen.lock().unwrap()[0];
        assert_eq!(first_call.system, static_prompt);
        assert!(first_call.messages.iter().any(|m| matches!(
            m,
            Message::User { text, .. } if text == SAMPLE_DIGEST
        )));
    }

    // Run 2 (`--resume`): ledger updated on HEAD -> UPDATED_DIGEST; static system prompt stays
    // byte-identical so durable compatibility fingerprint passes cleanly!
    {
        let session = Session::open(
            root.join("session"),
            SessionId("moon-352".into()),
            "moon-352-compat".into(),
            Some(req_id.into()),
        )
        .await
        .unwrap();
        session
            .set_lessons_digest(Some(UPDATED_DIGEST.into()))
            .await;
        let mut reg = ToolRegistry::new();
        reg.insert(Box::new(BulkTool));
        reg.enable_evidence(session.evidence());
        let mut sb = Sandbox::host(Vec::new());
        let out = QuietOut::default();

        // Turn 2 finishes the in-flight retried op, then calls a tool so Turn 3 starts fresh with
        // operation == None and receives UPDATED_DIGEST cleanly!
        let (model, seen) = RecordingModel::new(vec![
            Some(Turn::calls(vec![call("c2", 2)])),
            Some(Turn::text("resumed and finished")),
        ]);

        let (report, _convo) = session
            .run(
                req_id,
                None,
                static_prompt,
                limits,
                &model,
                &mut reg,
                &mut sb,
                &out,
                None,
            )
            .await
            .unwrap();
        assert_eq!(report.status, bee::transcript::EpisodeStatus::Completed);

        let calls = seen.lock().unwrap();
        for c in calls.iter() {
            assert_eq!(c.system, static_prompt);
        }
        assert!(
            calls.last().unwrap().messages.iter().any(|m| matches!(
                m,
                Message::User { text, .. } if text == UPDATED_DIGEST
            )),
            "expected updated lessons digest on fresh resumed turn"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}
