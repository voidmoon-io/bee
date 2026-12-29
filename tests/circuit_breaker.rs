//! Progress-based circuit breaker and dollar backstop integration tests (MOON-334).
//!
//! Covers every acceptance criterion in MOON-334:
//! - Each trouble signal (failing streak across distinct calls, repeated policy denials, A/B/A/B
//!   oscillation, zero-novelty turns) trips Warning, and real progress resets counters.
//! - The Check step against a mocked rig-backed Judge (`ModelJudge` wrapping `MockModel`) exercises
//!   `continue`, `redirect` (injecting the advisory hint), `stop` (pausing cleanly), unreachable
//!   judge failing toward the user (`Paused`), and records judge spend into both the dollar
//!   backstop and `metrics::Recorder`.
//! - The dollar backstop pauses immediately when spend reaches `max_spend_usd` in both `repl`
//!   (`ExchangeOutcome::Paused`) and `episode` (`EpisodeStatus::Paused`, `EXIT_INCOMPLETE`).
//! - A long scripted task with steady progress (32 tool-calling turns) runs well past the old
//!   25-call cap without pausing under `ReplConfig::default()`.

use crate::fixtures;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::breaker::{
    BreakerAction, BreakerConfig, BreakerState, CircuitBreaker, Judge, JudgeRequest, JudgeResponse,
    ModelJudge,
};
use bee::call::CallOutcome;
use bee::episode::{exit_code, run_loop, LoopOptions, EXIT_INCOMPLETE};
use bee::metrics::Recorder;
use bee::provider::mock_model::MockModel;
use bee::provider::{Conversation, StopReason, ToolCall, ToolSchema, Turn, Usage};
use bee::repl::{run_exchange, ExchangeOutcome, ReplConfig, ReplOutput, SteeringQueue};
use bee::sandbox::Sandbox;
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::transcript::EpisodeStatus;
use bee_core::AuditEvent;
use fixtures::*;
use serde_json::{json, Value};

fn call(id: &str, name: &str, args: Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: args,
        signature: None,
    }
}

fn turn(calls: Vec<ToolCall>) -> Turn {
    Turn {
        text: None,
        tool_calls: calls,
        reasoning: Vec::new(),
        stop: StopReason::ToolUse,
        stop_details: None,
        usage: None,
    }
}

fn turn_with_usage(calls: Vec<ToolCall>, usage: Usage) -> Turn {
    Turn {
        text: None,
        tool_calls: calls,
        reasoning: Vec::new(),
        stop: StopReason::ToolUse,
        stop_details: None,
        usage: Some(usage),
    }
}

fn reply(text: &str) -> Turn {
    Turn {
        text: Some(text.into()),
        tool_calls: Vec::new(),
        reasoning: Vec::new(),
        stop: StopReason::EndTurn,
        stop_details: None,
        usage: None,
    }
}

fn outcome_with(result: ToolResult, audit: Vec<AuditEvent>) -> CallOutcome {
    CallOutcome {
        terminated: None,
        result,
        audit,
        denied_attempt_audit: Vec::new(),
        proxy_audit: Vec::new(),
        proxy_events: Vec::new(),
        denied_attempt_proxy_events: Vec::new(),
        retried: false,
        timed_out: false,
        escalations: Vec::new(),
        refused_by_hook: None,
        delegation: None,
    }
}

fn ok_outcome(content: &str) -> CallOutcome {
    outcome_with(ToolResult::ok(content), Vec::new())
}

fn err_outcome(content: &str) -> CallOutcome {
    outcome_with(ToolResult::error(content), Vec::new())
}

fn denied_outcome() -> CallOutcome {
    outcome_with(
        ToolResult::error("denied by policy"),
        vec![AuditEvent {
            ts: "2026-12-06T00:00:00Z".into(),
            scope_id: Some("tool".into()),
            cgroup_id: 1,
            executor_cgroup_id: None,
            pid: Some(1),
            tgid: Some(1),
            op: "exec".into(),
            decision: "denied".into(),
            errno: 13,
            target: "/bin/forbidden".into(),
            access: None,
        }],
    )
}

/// Capturing `ReplOutput` so tests can inspect warnings/progress notes if needed.
#[derive(Default)]
struct QuietOut {
    infos: Mutex<Vec<String>>,
}

impl ReplOutput for QuietOut {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &Value) {}
    fn tool_result(&self, _result: &ToolResult, _audit: &[AuditEvent]) {}
    fn error(&self, msg: &str) {
        self.infos.lock().unwrap().push(format!("error: {msg}"));
    }
    fn info(&self, msg: &str) {
        self.infos.lock().unwrap().push(msg.to_string());
    }
    fn footer(&self, _msg: &str) {}
}

/// A tool that returns a unique novel output on every call (simulating steady real progress).
struct ProgressTool {
    counter: Mutex<u32>,
}

impl ProgressTool {
    fn new() -> Self {
        Self {
            counter: Mutex::new(0),
        }
    }
}

#[async_trait]
impl Tool for ProgressTool {
    fn name(&self) -> &'static str {
        "step"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "step".into(),
            description: "Perform one distinct step of work.".into(),
            parameters: json!({
                "type": "object",
                "properties": { "n": { "type": "integer" } }
            }),
        }
    }
    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let mut c = self.counter.lock().unwrap();
        *c += 1;
        ToolResult::ok(format!("completed step {} (arg={arguments})", *c))
    }
}

/// Judge that always errors (simulating an unreachable decision model / network outage).
struct UnreachableJudge;

#[async_trait]
impl Judge for UnreachableJudge {
    async fn evaluate(&self, _req: &JudgeRequest) -> Result<JudgeResponse, String> {
        Err("connection refused".into())
    }
}

// --- 1. Trouble signals & progress reset ----------------------------------------------------------

#[tokio::test]
async fn failing_streak_across_different_calls_warns_and_success_resets() {
    let cfg = BreakerConfig {
        failing_streak: Some(3),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let mut b = CircuitBreaker::new(cfg, "fix tests");

    // 2 different failing calls, then 1 success -> resets streak!
    b.observe_call(
        &call("1", "run_cmd", json!({"cmd": "a"})),
        &err_outcome("err a"),
    );
    b.observe_call(
        &call("2", "edit_file", json!({"path": "x.rs"})),
        &err_outcome("err b"),
    );
    b.observe_call(
        &call("3", "read_file", json!({"path": "x.rs"})),
        &ok_outcome("file contents"),
    );
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));

    // Now 3 DIFFERENT failing calls in a row -> Warning trips!
    b.observe_call(
        &call("4", "run_cmd", json!({"cmd": "c"})),
        &err_outcome("err c"),
    );
    b.observe_call(
        &call("5", "edit_file", json!({"path": "y.rs"})),
        &err_outcome("err d"),
    );
    b.observe_call(
        &call("6", "write_file", json!({"path": "z.rs"})),
        &err_outcome("err e"),
    );
    match b.end_of_turn(None, None).await {
        BreakerAction::Warn(note) => {
            assert!(
                note.text.contains("3 failing tool calls in a row"),
                "unexpected warning: {}",
                note.text
            );
        }
        other => panic!("expected Warn, got {other:?}"),
    }
}

#[tokio::test]
async fn repeated_policy_denials_warns_and_success_resets() {
    let cfg = BreakerConfig {
        denial_streak: Some(2),
        failing_streak: Some(5),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let mut b = CircuitBreaker::new(cfg, "check perms");

    // 1 denial + 1 success resets denial counter.
    b.observe_call(
        &call("1", "run_cmd", json!({"cmd": "rm"})),
        &denied_outcome(),
    );
    b.observe_call(
        &call("2", "read_file", json!({"path": "ok"})),
        &ok_outcome("ok"),
    );
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));

    // 2 consecutive denials trip RepeatedDenials before failing_streak.
    b.observe_call(
        &call("3", "run_cmd", json!({"cmd": "a"})),
        &denied_outcome(),
    );
    b.observe_call(
        &call("4", "run_cmd", json!({"cmd": "b"})),
        &denied_outcome(),
    );
    match b.end_of_turn(None, None).await {
        BreakerAction::Warn(note) => {
            assert!(
                note.text.contains("2 policy denials in a row"),
                "unexpected warning: {}",
                note.text
            );
        }
        other => panic!("expected Warn, got {other:?}"),
    }
}

#[tokio::test]
async fn oscillation_ab_ab_warns() {
    let cfg = BreakerConfig {
        oscillation_cycles: Some(2),
        no_novelty_turns: Some(20),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let mut b = CircuitBreaker::new(cfg, "debug loop");

    let call_a = call("a", "read_file", json!({"path": "a.rs"}));
    let call_b = call("b", "read_file", json!({"path": "b.rs"}));

    b.observe_call(&call_a, &ok_outcome("contents a"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));
    b.observe_call(&call_b, &ok_outcome("contents b"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));
    b.observe_call(&call_a, &ok_outcome("contents a"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));
    b.observe_call(&call_b, &ok_outcome("contents b"));
    match b.end_of_turn(None, None).await {
        BreakerAction::Warn(note) => {
            assert!(
                note.text.contains("oscillating"),
                "unexpected warning: {}",
                note.text
            );
        }
        other => panic!("expected Warn, got {other:?}"),
    }
}

#[tokio::test]
async fn zero_novelty_turns_warns_and_novel_output_resets() {
    let cfg = BreakerConfig {
        no_novelty_turns: Some(3),
        oscillation_cycles: Some(10),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let mut b = CircuitBreaker::new(cfg, "gather facts");

    let c = call("1", "read_file", json!({"path": "same.rs"}));
    // Turn 1: novel output -> novelty count stays 0.
    b.observe_call(&c, &ok_outcome("same content"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));

    // Turns 2 & 3: duplicate output -> no_novelty = 2 (below 3).
    b.observe_call(&c, &ok_outcome("same content"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));
    b.observe_call(&c, &ok_outcome("same content"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));

    // Turn 4: novel output resets no_novelty back to 0!
    b.observe_call(&c, &ok_outcome("brand new content"));
    assert!(matches!(
        b.end_of_turn(None, None).await,
        BreakerAction::Continue
    ));

    // Now 3 consecutive turns with zero novelty -> Warning trips!
    for i in 0..2 {
        b.observe_call(&c, &ok_outcome("same content"));
        assert!(
            matches!(b.end_of_turn(None, None).await, BreakerAction::Continue),
            "should not trip on repeat {i}"
        );
    }
    b.observe_call(&c, &ok_outcome("same content"));
    match b.end_of_turn(None, None).await {
        BreakerAction::Warn(note) => {
            assert!(
                note.text
                    .contains("3 consecutive turns produced no new tool output"),
                "unexpected warning: {}",
                note.text
            );
        }
        other => panic!("expected Warn, got {other:?}"),
    }
}

// --- 2. Check step with ModelJudge (continue / redirect / stop / unreachable / spend + metrics) --

#[tokio::test]
async fn check_step_verdicts_judge_spend_and_metrics_accounting() {
    let tmp = std::env::temp_dir().join(format!("bee-breaker-metrics-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let metrics_path = tmp.join("metrics.jsonl");
    let recorder = Recorder::to_path(&metrics_path, "test", "breaker-judge");

    let judge_usage = Usage {
        input_tokens: 1_000,
        output_tokens: 200,
        ..Usage::default()
    };

    let judge_model: Arc<dyn bee::Model> = Arc::new(
        MockModel::scripted(vec![
            Turn {
                text: Some(r#"{"verdict":"redirect","hint":"inspect Cargo.toml instead"}"#.into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
                stop: StopReason::EndTurn,
                usage: Some(judge_usage),
                stop_details: None,
            },
            Turn {
                text: Some(r#"{"verdict":"continue"}"#.into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
                stop: StopReason::EndTurn,
                usage: Some(judge_usage),
                stop_details: None,
            },
            Turn {
                text: Some(r#"{"verdict":"stop","reason":"missing database credentials"}"#.into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
                stop: StopReason::EndTurn,
                usage: Some(judge_usage),
                stop_details: None,
            },
        ])
        .with_id("claude-sonnet-4-6"),
    );
    let judge = ModelJudge::new(judge_model);

    let cfg = BreakerConfig {
        failing_streak: Some(2),
        max_trips: Some(2),
        ..Default::default()
    }
    .resolve()
    .unwrap();

    // Case A: Trip 1 -> Warn; Trip 2 -> Check (redirect); Trip 3 -> Paused unconditionally.
    let mut b = CircuitBreaker::new(cfg.clone(), "fix build");
    b.observe_call(&call("1", "run_cmd", json!({})), &err_outcome("e1"));
    b.observe_call(&call("2", "run_cmd", json!({})), &err_outcome("e2"));
    assert!(matches!(
        b.end_of_turn(Some(&judge), Some(&recorder)).await,
        BreakerAction::Warn(_)
    ));

    b.observe_call(&call("3", "run_cmd", json!({})), &err_outcome("e3"));
    b.observe_call(&call("4", "run_cmd", json!({})), &err_outcome("e4"));
    match b.end_of_turn(Some(&judge), Some(&recorder)).await {
        BreakerAction::Redirect(note) => {
            assert!(
                note.text.contains("inspect Cargo.toml instead"),
                "{}",
                note.text
            );
        }
        other => panic!("expected Redirect, got {other:?}"),
    }
    assert!(
        b.spent_usd() > 0.0,
        "judge spend must be charged to the breaker's dollar backstop"
    );

    // Third trip (> max_trips=2) pauses cleanly without needing another judge call.
    b.observe_call(&call("5", "run_cmd", json!({})), &err_outcome("e5"));
    b.observe_call(&call("6", "run_cmd", json!({})), &err_outcome("e6"));
    assert!(matches!(
        b.end_of_turn(Some(&judge), Some(&recorder)).await,
        BreakerAction::Pause { .. }
    ));

    // Case B: Trip 1 -> Warn; Trip 2 -> Check (continue).
    let mut b2 = CircuitBreaker::new(cfg.clone(), "keep going");
    b2.observe_call(&call("1", "run_cmd", json!({})), &err_outcome("e1"));
    b2.observe_call(&call("2", "run_cmd", json!({})), &err_outcome("e2"));
    assert!(matches!(
        b2.end_of_turn(Some(&judge), Some(&recorder)).await,
        BreakerAction::Warn(_)
    ));
    b2.observe_call(&call("3", "run_cmd", json!({})), &err_outcome("e3"));
    b2.observe_call(&call("4", "run_cmd", json!({})), &err_outcome("e4"));
    assert!(matches!(
        b2.end_of_turn(Some(&judge), Some(&recorder)).await,
        BreakerAction::Continue
    ));
    assert_eq!(*b2.state(), BreakerState::Running);

    // Case C: Trip 1 -> Warn; Trip 2 -> Check (stop -> Paused with judge reason).
    let mut b3 = CircuitBreaker::new(cfg, "blocked task");
    b3.observe_call(&call("1", "run_cmd", json!({})), &err_outcome("e1"));
    b3.observe_call(&call("2", "run_cmd", json!({})), &err_outcome("e2"));
    assert!(matches!(
        b3.end_of_turn(Some(&judge), Some(&recorder)).await,
        BreakerAction::Warn(_)
    ));
    b3.observe_call(&call("3", "run_cmd", json!({})), &err_outcome("e3"));
    b3.observe_call(&call("4", "run_cmd", json!({})), &err_outcome("e4"));
    match b3.end_of_turn(Some(&judge), Some(&recorder)).await {
        BreakerAction::Pause { reason, summary } => {
            assert!(reason.contains("missing database credentials"), "{reason}");
            assert!(summary.contains("run_cmd"), "{summary}");
        }
        other => panic!("expected Pause, got {other:?}"),
    }

    // Verify all 3 judge calls were recorded in metrics with stop_reason = "judge".
    let lines: Vec<Value> = std::fs::read_to_string(&metrics_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "expected 3 judge metric rows: {lines:?}");
    for row in &lines {
        assert_eq!(row["stop_reason"], "judge");
        assert_eq!(row["input_tokens"], 1_000);
        assert_eq!(row["output_tokens"], 200);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn unreachable_judge_fails_toward_user_and_pauses() {
    let cfg = BreakerConfig {
        failing_streak: Some(2),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let mut b = CircuitBreaker::new(cfg, "deploy");
    let judge = UnreachableJudge;

    // Trip 1 -> Warn.
    b.observe_call(&call("1", "run_cmd", json!({})), &err_outcome("e1"));
    b.observe_call(&call("2", "run_cmd", json!({})), &err_outcome("e2"));
    assert!(matches!(
        b.end_of_turn(Some(&judge), None).await,
        BreakerAction::Warn(_)
    ));

    // Trip 2 -> Judge unreachable -> Pause cleanly toward the user.
    b.observe_call(&call("3", "run_cmd", json!({})), &err_outcome("e3"));
    b.observe_call(&call("4", "run_cmd", json!({})), &err_outcome("e4"));
    match b.end_of_turn(Some(&judge), None).await {
        BreakerAction::Pause { reason, .. } => {
            assert!(reason.contains("progress judge unavailable"), "{reason}");
            assert!(reason.contains("connection refused"), "{reason}");
        }
        other => panic!("expected Pause when judge is unreachable, got {other:?}"),
    }
}

#[tokio::test]
async fn judge_cost_counts_against_dollar_backstop() {
    let judge_model: Arc<dyn bee::Model> = Arc::new(
        MockModel::scripted(vec![Turn {
            text: Some(r#"{"verdict":"continue"}"#.into()),
            tool_calls: Vec::new(),
            reasoning: Vec::new(),
            stop: StopReason::EndTurn,
            usage: Some(Usage {
                input_tokens: 1_000_000, // ~$3.00 on claude-sonnet-4-6 > $1.00 backstop
                output_tokens: 100_000,
                ..Usage::default()
            }),
            stop_details: None,
        }])
        .with_id("claude-sonnet-4-6"),
    );
    let judge = ModelJudge::new(judge_model);

    let cfg = BreakerConfig {
        failing_streak: Some(2),
        max_spend_usd: Some(1.0),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let mut b = CircuitBreaker::new(cfg, "expensive check");

    b.observe_call(&call("1", "run_cmd", json!({})), &err_outcome("e1"));
    b.observe_call(&call("2", "run_cmd", json!({})), &err_outcome("e2"));
    assert!(matches!(
        b.end_of_turn(Some(&judge), None).await,
        BreakerAction::Warn(_)
    ));

    b.observe_call(&call("3", "run_cmd", json!({})), &err_outcome("e3"));
    b.observe_call(&call("4", "run_cmd", json!({})), &err_outcome("e4"));
    match b.end_of_turn(Some(&judge), None).await {
        BreakerAction::Pause { reason, .. } => {
            assert!(
                reason.contains("spend backstop reached"),
                "judge spend must trip dollar backstop: {reason}"
            );
        }
        other => panic!("expected dollar backstop Pause, got {other:?}"),
    }
    assert!(b.spent_usd() > 1.0);
}

// --- 3. Dollar backstop in both REPL and Episode loops --------------------------------------------

#[tokio::test]
async fn dollar_backstop_pauses_repl_and_episode_with_incomplete_exit() {
    let expensive_usage = Usage {
        input_tokens: 500_000, // ~$1.50 on claude-sonnet-4-6
        output_tokens: 50_000, // ~$0.75 -> total ~$2.25 > $1.00 backstop
        ..Usage::default()
    };

    // 3a. REPL loop: ExchangeOutcome::Paused
    {
        let model = MockModel::scripted(vec![
            turn_with_usage(vec![call("1", "step", json!({"n": 1}))], expensive_usage),
            reply("should never reach this turn"),
        ])
        .with_id("claude-sonnet-4-6");
        let mut sb = Sandbox::host(Vec::new());
        let mut reg = ToolRegistry::new();
        reg.insert(Box::new(ProgressTool::new()));
        let mut convo = Conversation {
            system: "sys".into(),
            messages: Vec::new(),
        };
        let cfg = ReplConfig {
            breaker: BreakerConfig {
                max_spend_usd: Some(1.0),
                ..Default::default()
            },
            ..ReplConfig::default()
        };
        let out = QuietOut::default();
        let steering = SteeringQueue::default();
        let res = run_exchange(
            "do work", &model, &mut convo, &mut reg, &mut sb, &cfg, &out, &steering, None,
        )
        .await;
        match res.outcome {
            ExchangeOutcome::Paused { reason, .. } => {
                assert!(reason.contains("spend backstop reached"), "{reason}");
            }
            other => panic!("expected ExchangeOutcome::Paused, got {other:?}"),
        }
    }

    // 3b. Episode loop: EpisodeStatus::Paused and exit_code == EXIT_INCOMPLETE
    {
        let model = MockModel::scripted(vec![
            turn_with_usage(vec![call("1", "step", json!({"n": 1}))], expensive_usage),
            reply("should never reach this turn"),
        ])
        .with_id("claude-sonnet-4-6");
        let mut sb = Sandbox::host(Vec::new());
        let mut reg = ToolRegistry::new();
        reg.insert(Box::new(ProgressTool::new()));
        let opts = LoopOptions {
            breaker: BreakerConfig {
                max_spend_usd: Some(1.0),
                ..Default::default()
            },
            ..LoopOptions::default()
        };
        let t = run_loop(
            &model,
            &scenario("backstop", &["step"], 10, 30),
            &mut reg,
            &mut sb,
            &opts,
        )
        .await;
        assert!(
            matches!(t.status, EpisodeStatus::Paused { ref reason } if reason.contains("spend backstop reached")),
            "expected EpisodeStatus::Paused, got {:?}",
            t.status
        );
        assert_eq!(exit_code(&t.status, false), EXIT_INCOMPLETE);
        assert_eq!(exit_code(&t.status, true), EXIT_INCOMPLETE);
    }
}

// --- 4. Long healthy task runs past 25 calls without pausing --------------------------------------

#[tokio::test]
async fn long_healthy_task_runs_past_25_calls_without_pausing() {
    const HEALTHY_TURNS: usize = 32;
    let mut turns: Vec<Turn> = (1..=HEALTHY_TURNS)
        .map(|n| turn(vec![call(&format!("c{n}"), "step", json!({ "n": n }))]))
        .collect();
    turns.push(reply("all 32 steps completed cleanly"));

    let model = MockModel::scripted(turns);
    let mut sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(ProgressTool::new()));

    let mut convo = Conversation {
        system: "sys".into(),
        messages: Vec::new(),
    };
    let cfg = ReplConfig::default(); // Default agent_turn_budget is now 0 (breaker governs!).
    assert_eq!(cfg.agent_turn_budget, 0);

    let out = QuietOut::default();
    let steering = SteeringQueue::default();
    let res = run_exchange(
        "run 32 healthy steps",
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

    match res.outcome {
        ExchangeOutcome::Responded => {}
        other => panic!("healthy 32-turn task should complete cleanly, got {other:?}"),
    }
    assert!(
        out.infos.lock().unwrap().is_empty(),
        "healthy task must not emit breaker warnings: {:?}",
        out.infos.lock().unwrap()
    );
}

struct ConstantTool;

#[async_trait]
impl Tool for ConstantTool {
    fn name(&self) -> &'static str {
        "constant"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "constant".into(),
            description: "returns constant output".into(),
            parameters: json!({"type": "object", "properties": {"k": {"type": "integer"}}}),
        }
    }
    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolResult::ok("unchanged payload")
    }
}

struct SlowTool(std::time::Duration);

#[async_trait]
impl Tool for SlowTool {
    fn name(&self) -> &'static str {
        "slow"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "slow".into(),
            description: "sleeps before returning".into(),
            parameters: json!({"type": "object"}),
        }
    }
    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        tokio::time::sleep(self.0).await;
        ToolResult::ok("done")
    }
}

#[tokio::test]
async fn episode_multi_segment_turn_runs_breaker_end_of_turn_once() {
    // Turn 1 establishes baseline novelty; Turn 2 runs 3 sequential non-parallel calls with zero
    // new output. With `no_novelty_turns = 2`, a buggy per-segment `end_of_turn` would trip Warn
    // on segment 2 and Pause on segment 3 inside Turn 2. A per-turn `end_of_turn` counts Turn 2
    // once (`no_novelty_turns = 1`) and lets Turn 3 finish cleanly.
    let model = MockModel::scripted(vec![
        turn(vec![call("c1", "constant", json!({"k": 1}))]),
        turn(vec![
            call("c2", "constant", json!({"k": 2})),
            call("c3", "constant", json!({"k": 3})),
            call("c4", "constant", json!({"k": 4})),
        ]),
        reply("completed after multi-segment turn"),
    ]);
    let mut sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(ConstantTool));
    let opts = LoopOptions {
        breaker: BreakerConfig {
            no_novelty_turns: Some(2),
            oscillation_cycles: Some(10),
            ..Default::default()
        },
        ..LoopOptions::default()
    };

    let t = run_loop(
        &model,
        &scenario("multi-seg", &["constant"], 10, 30),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;

    assert!(
        matches!(t.status, EpisodeStatus::Completed),
        "multi-segment turn must not prematurely pause breaker, got {:?}",
        t.status
    );
    assert_eq!(t.turns.len(), 3);
    assert_eq!(
        t.turns[1].calls.len(),
        3,
        "all 3 calls in turn 2 must execute"
    );
    // The assertion that tells the fix from the bug: a per-segment `end_of_turn` reaches
    // `no_novelty_turns = 2` inside turn 2 and warns (the first trip only warns, so the status
    // above is `Completed` either way), and that warning is delivered as a note on turn 3.
    let notes = |t: &bee::transcript::EpisodeTranscript| -> Vec<String> {
        t.turns
            .iter()
            .flat_map(|turn| turn.notes.iter().map(|n| format!("{n:?}")))
            .collect()
    };
    assert!(
        notes(&t).is_empty(),
        "one zero-novelty turn must not trip the breaker: {:?}",
        notes(&t)
    );

    // Control: the same three calls spread over three turns are two zero-novelty turns after the
    // baseline, which does trip the breaker, and the note is where the assertion above looks.
    let spread = MockModel::scripted(vec![
        turn(vec![call("c1", "constant", json!({"k": 1}))]),
        turn(vec![call("c2", "constant", json!({"k": 2}))]),
        turn(vec![call("c3", "constant", json!({"k": 3}))]),
        reply("completed after a warning"),
    ]);
    let mut sb = Sandbox::host(Vec::new());
    let t = run_loop(
        &spread,
        &scenario("multi-turn", &["constant"], 10, 30),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;
    assert!(
        !notes(&t).is_empty(),
        "two zero-novelty turns must leave a breaker note"
    );
}

#[tokio::test]
async fn episode_flush_grace_runs_after_mid_turn_timeout_on_a_well_formed_conversation() {
    // c1 times out mid-turn, so c2 is never dispatched. The flush must still run, and the
    // conversation it is sent must answer every tool call of the turn: c1 with its timeout
    // result, c2 with a "not run" result. (Before, c2 had no result, so the flush was skipped.)
    let seen: Arc<Mutex<Vec<Conversation>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let model = MockModel::from_fn(move |convo| {
        let mut seen = seen_c.lock().unwrap();
        seen.push(convo.clone());
        if seen.len() == 1 {
            turn(vec![
                call("c1", "slow", json!({})),
                call("c2", "slow", json!({})),
            ])
        } else {
            reply("partial findings: looked at slow")
        }
    });
    let mut sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(SlowTool(std::time::Duration::from_millis(1500))));
    let opts = LoopOptions {
        flush_grace: Some(std::time::Duration::from_secs(5)),
        ..LoopOptions::default()
    };

    let t = run_loop(
        &model,
        &scenario("flush-unmatched", &["slow"], 5, 1),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;

    assert!(matches!(t.status, EpisodeStatus::Timeout));
    assert_eq!(t.turns.len(), 1);
    assert_eq!(
        t.turns[0].assistant_text.as_deref(),
        Some("partial findings: looked at slow"),
        "the partial-findings flush must run after a mid-turn timeout"
    );
    // Both calls are recorded: c1 timed out, c2 was never run.
    assert_eq!(t.turns[0].calls.len(), 2);
    assert!(t.turns[0].calls[0].timed_out);
    assert!(t.turns[0].calls[1].not_run);
    assert!(t.turns[0].calls[1].result.content.contains("not run"));

    // The flush request carried a result for every tool call of the last assistant turn.
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "one turn, then the flush");
    let answered: Vec<&str> = seen[1]
        .messages
        .iter()
        .filter_map(|m| match m {
            bee::provider::Message::ToolResult { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(answered, vec!["c1", "c2"]);
}

/// A parallel-safe tool that sleeps for `ms` milliseconds.
struct ParallelWait;

#[async_trait]
impl Tool for ParallelWait {
    fn name(&self) -> &'static str {
        "pwait"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "pwait".into(),
            description: "sleeps, and may run beside other calls".into(),
            parameters: json!({"type": "object", "properties": {"ms": {"type": "integer"}}}),
        }
    }
    fn is_parallel_safe(&self) -> bool {
        true
    }
    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let ms = arguments.get("ms").and_then(Value::as_u64).unwrap_or(0);
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        ToolResult::ok(format!("waited {ms}"))
    }
}

/// A model that records each conversation it is sent; `first` builds its first turn and every
/// later request (the flush) gets a prose reply.
fn recording_model(
    seen: &Arc<Mutex<Vec<Conversation>>>,
    first: impl Fn() -> Turn + Send + Sync + 'static,
) -> MockModel {
    let seen = seen.clone();
    MockModel::from_fn(move |convo| {
        let mut seen = seen.lock().unwrap();
        seen.push(convo.clone());
        if seen.len() == 1 {
            first()
        } else {
            reply("partial findings")
        }
    })
}

fn answered_calls(convo: &Conversation) -> Vec<String> {
    convo
        .messages
        .iter()
        .filter_map(|m| match m {
            bee::provider::Message::ToolResult { call_id, .. } => Some(call_id.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn episode_flush_runs_after_a_timeout_inside_a_parallel_batch() {
    // c1 and c2 run side by side; c1 outlives the deadline, c2 finishes. The batch keeps c2's
    // computed result, the flush runs, and its request answers both calls.
    let seen: Arc<Mutex<Vec<Conversation>>> = Arc::new(Mutex::new(Vec::new()));
    let model = recording_model(&seen, || {
        turn(vec![
            call("c1", "pwait", json!({"ms": 5000})),
            call("c2", "pwait", json!({"ms": 0})),
        ])
    });
    let mut sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(ParallelWait));
    let opts = LoopOptions {
        flush_grace: Some(std::time::Duration::from_secs(5)),
        ..LoopOptions::default()
    };

    let t = run_loop(
        &model,
        &scenario("flush-parallel", &["pwait"], 5, 1),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;

    assert!(matches!(t.status, EpisodeStatus::Timeout), "{:?}", t.status);
    assert_eq!(t.turns.len(), 1);
    let calls = &t.turns[0].calls;
    assert_eq!(calls.len(), 2);
    assert!(calls[0].timed_out);
    assert!(!calls[1].timed_out && !calls[1].not_run);
    assert_eq!(calls[1].result.content, "waited 0");
    assert_eq!(
        t.turns[0].assistant_text.as_deref(),
        Some("partial findings")
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "one turn, then the flush");
    assert_eq!(answered_calls(&seen[1]), vec!["c1", "c2"]);
}

#[tokio::test]
async fn episode_flush_is_skipped_when_the_deadline_passed_before_any_call_ran() {
    // The model's reply arrives after the deadline, so no call of the turn is dispatched. Calls
    // recorded as "not run" are not tool work: there is nothing to summarize, so no flush, and
    // they are not counted as executed. Both a lone call and a parallel batch.
    for calls in [
        vec![call("c1", "constant", json!({"k": 1}))],
        vec![
            call("c1", "pwait", json!({"ms": 0})),
            call("c2", "pwait", json!({"ms": 0})),
        ],
    ] {
        let seen: Arc<Mutex<Vec<Conversation>>> = Arc::new(Mutex::new(Vec::new()));
        let expected = calls.len();
        let model = recording_model(&seen, move || {
            // Blocks the loop past its 1s deadline: the reply cannot be cut short.
            std::thread::sleep(std::time::Duration::from_millis(1200));
            turn(calls.clone())
        });
        let mut sb = Sandbox::host(Vec::new());
        let mut reg = ToolRegistry::new();
        reg.insert(Box::new(ConstantTool));
        reg.insert(Box::new(ParallelWait));
        let opts = LoopOptions {
            flush_grace: Some(std::time::Duration::from_secs(5)),
            ..LoopOptions::default()
        };

        let t = run_loop(
            &model,
            &scenario("flush-not-run", &["constant", "pwait"], 5, 1),
            &mut reg,
            &mut sb,
            &opts,
        )
        .await;

        assert!(matches!(t.status, EpisodeStatus::Timeout), "{:?}", t.status);
        assert_eq!(t.turns.len(), 1);
        assert_eq!(t.turns[0].calls.len(), expected);
        assert!(t.turns[0].calls.iter().all(|c| c.not_run));
        assert_eq!(bee::episode::executed_tool_calls(&t.turns), 0);
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "no flush: no tool of this run ever executed"
        );
        assert_eq!(t.turns[0].assistant_text, None);
    }
}

/// Stops the run when `c2` finishes executing inside the parallel batch.
struct TerminateOnC2;

#[async_trait]
impl bee::hooks::LoopHook for TerminateOnC2 {
    async fn on_event(&self, event: &bee::hooks::StepEvent<'_>) -> bee::hooks::Flow {
        match event {
            bee::hooks::StepEvent::AfterToolResult { call, .. } if call.id == "c2" => {
                bee::hooks::Flow::Terminate("hook stopped the run".into())
            }
            _ => bee::hooks::Flow::Continue,
        }
    }
}

#[tokio::test]
async fn a_termination_in_a_parallel_batch_outranks_a_timeout_and_suppresses_the_flush() {
    // c1 is admitted and outlives the deadline; a hook terminates the run at c2. The run must
    // end `Terminated`, not `Timeout`, and no model call may follow a fatal termination.
    let seen: Arc<Mutex<Vec<Conversation>>> = Arc::new(Mutex::new(Vec::new()));
    let model = recording_model(&seen, || {
        turn(vec![
            call("c1", "pwait", json!({"ms": 5000})),
            call("c2", "pwait", json!({"ms": 0})),
        ])
    });
    let mut sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(ParallelWait));
    let policy = bee_core::Policy::from_toml("[policy]\nname='p'\n").unwrap();
    let opts = LoopOptions {
        flush_grace: Some(std::time::Duration::from_secs(5)),
        escalation: Some(bee::grants::escalate::LoopEscalation {
            base: policy.clone(),
            ceiling: policy,
            hooks: vec![Box::new(TerminateOnC2)],
            operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput))
                .with_timeout(std::time::Duration::from_secs(1)),
            default_ttl: bee::grants::Ttl::Turns(1),
        }),
        ..LoopOptions::default()
    };

    let t = run_loop(
        &model,
        &scenario("terminate-in-batch", &["pwait"], 5, 1),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;

    match &t.status {
        EpisodeStatus::Terminated { detail } => {
            assert!(detail.contains("hook stopped the run"), "{detail}")
        }
        other => panic!("a termination must win over a timeout, got {other:?}"),
    }
    assert_eq!(t.turns.len(), 1);
    assert!(t.turns[0].calls[0].timed_out);
    assert_eq!(t.turns[0].calls.len(), 2, "both calls are recorded");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "no flush after a fatal termination"
    );
}

#[tokio::test]
async fn repl_delegation_shares_breaker_spend_backstop_and_turn_budget() {
    use bee::delegate::Delegation;
    use bee::repl::{run_exchange, ExchangeOutcome, ReplConfig, ReplEscalation};
    use bee::skills::SkillRegistry;
    use bee::tools::ToolDeps;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let root = tempfile::tempdir().unwrap();
    let skills_dir = root.path().join("skills");
    let worker_dir = skills_dir.join("worker");
    std::fs::create_dir_all(&worker_dir).unwrap();
    std::fs::write(
        worker_dir.join("SKILL.md"),
        "---\nname: worker\nkind: agent\ndescription: worker\ntools: [read_file]\nturn-limit: 6\n---\nWork.\n",
    )
    .unwrap();
    let agents = Arc::new(SkillRegistry::discover(&[skills_dir]));
    let policy = bee_core::Policy::from_toml(
        "[policy]\nname = \"p\"\n[policy.filesystem]\n\":project_root\" = \"read\"\n",
    )
    .unwrap();

    // 1. Subagent spend charges the exchange's `[breaker]` dollar backstop.
    let priced_model = "anthropic/claude-sonnet-5-5";
    let one_call_cost = bee::metrics::pricing::cost(
        priced_model,
        &Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        },
    )
    .expect("model must be priced");
    let expensive = Usage {
        input_tokens: 1_000_000,
        ..Default::default()
    };

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = calls.clone();
    let model = MockModel::from_fn(
        move |_conv| match calls_ref.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let mut t = Turn::calls(vec![ToolCall {
                    id: "r1".into(),
                    name: "task".into(),
                    arguments: json!({"agent": "worker", "prompt": "go"}),
                    signature: None,
                }]);
                t.usage = Some(expensive);
                t
            }
            1 => {
                let mut t = Turn::calls(vec![ToolCall {
                    id: "w1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "missing.txt"}),
                    signature: None,
                }]);
                t.usage = Some(expensive);
                t
            }
            other => panic!("unexpected call {other} past REPL breaker backstop"),
        },
    )
    .with_id(priced_model);

    let mut reg = ToolRegistry::with_deps(Arc::new(ToolDeps {
        agents: Some(agents.clone()),
        ..Default::default()
    }));
    reg.register("read_file").unwrap();
    reg.register("task").unwrap();
    let mut sb = Sandbox::host(Vec::new());
    sb.set_cwd(Some(root.path().to_path_buf()));

    let esc = ReplEscalation::new(bee::grants::escalate::LoopEscalation {
        base: policy.clone(),
        ceiling: policy.clone(),
        hooks: Vec::new(),
        operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput)),
        default_ttl: bee::grants::Ttl::Forever,
    })
    .unwrap();
    let config = ReplConfig {
        agent_turn_budget: 0,
        delegation: Some(Delegation::new(agents.clone(), None)),
        escalation: Some(esc),
        breaker: BreakerConfig {
            max_spend_usd: Some(one_call_cost * 1.5),
            ..BreakerConfig::default()
        },
        ..ReplConfig::default()
    };
    let mut convo = Conversation::new("sys", "init");
    let out = QuietOut::default();
    let steering = SteeringQueue::default();
    let res = run_exchange(
        "delegate", &model, &mut convo, &mut reg, &mut sb, &config, &out, &steering, None,
    )
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        matches!(
            &res.outcome,
            ExchangeOutcome::Paused { reason, .. } if reason.contains("spend backstop")
        ),
        "expected REPL exchange paused by breaker spend backstop, got {:?}",
        res.outcome
    );

    // 2. When `agent_turn_budget > 0`, subagent turns consume from the exchange's shared turn pool.
    let budget_calls = Arc::new(AtomicUsize::new(0));
    let budget_calls_ref = budget_calls.clone();
    let budget_model = MockModel::from_fn(move |conv| {
        match budget_calls_ref.fetch_add(1, Ordering::SeqCst) {
            // Exchange turn 1 (pool: 2 -> 1): delegates to worker.
            0 => Turn::calls(vec![ToolCall {
                id: "b1".into(),
                name: "task".into(),
                arguments: json!({"agent": "worker", "prompt": "go"}),
                signature: None,
            }]),
            // Subagent turn 1 (pool: 1 -> 0): calls read_file; subagent turn 2 sees BudgetExhausted.
            1 => Turn::calls(vec![ToolCall {
                id: "b2".into(),
                name: "read_file".into(),
                arguments: json!({"path": "missing.txt"}),
                signature: None,
            }]),
            // Subagent's single tool-less flush wrap-up after BudgetExhausted.
            2 => {
                let last_user = conv
                    .messages
                    .iter()
                    .rev()
                    .find_map(|m| match m {
                        bee::provider::Message::User { text, .. } => Some(text.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                assert!(
                    last_user.contains("Budget reached"),
                    "call 2 must be the subagent's BudgetExhausted flush turn, got: {last_user}"
                );
                Turn::text("partial summary")
            }
            // Parent exchange turn 2 must NOT run because the shared pool is now 0.
            other => panic!("unexpected call {other} past shared agent_turn_budget=2"),
        }
    });

    let esc2 = ReplEscalation::new(bee::grants::escalate::LoopEscalation {
        base: policy.clone(),
        ceiling: policy,
        hooks: Vec::new(),
        operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput)),
        default_ttl: bee::grants::Ttl::Forever,
    })
    .unwrap();
    let budget_config = ReplConfig {
        agent_turn_budget: 2,
        delegation: Some(Delegation::new(agents, None)),
        escalation: Some(esc2),
        breaker: BreakerConfig {
            enabled: Some(false),
            ..BreakerConfig::default()
        },
        ..ReplConfig::default()
    };
    let mut convo2 = Conversation::new("sys", "init");
    let out2 = QuietOut::default();
    let steering2 = SteeringQueue::default();
    let res2 = run_exchange(
        "delegate",
        &budget_model,
        &mut convo2,
        &mut reg,
        &mut sb,
        &budget_config,
        &out2,
        &steering2,
        None,
    )
    .await;
    assert_eq!(budget_calls.load(Ordering::SeqCst), 3);
    assert!(
        matches!(res2.outcome, ExchangeOutcome::BudgetExhausted),
        "expected BudgetExhausted when exchange + subagent consume shared turn budget, got {:?}",
        res2.outcome
    );
}

#[tokio::test]
async fn headless_and_interactive_runs_emit_identical_ordered_receipts() {
    use bee_orchestrator::execution::{Command, Ingress, Operation, Status};
    let ingress = Ingress::default();
    let mut receipts = ingress.subscribe();
    let mut check_trace = |source: &str| {
        let records: Vec<_> = std::iter::from_fn(|| receipts.try_recv().ok()).collect();
        assert_eq!(records[0].effect, Operation::Input(Command::Human));
        let mut tools = Vec::new();
        let mut models = 0;
        for (i, r) in records.iter().enumerate() {
            assert_eq!(&*r.source, source);
            assert_eq!(r.run, records[0].run);
            assert_eq!(r.sequence, i as u64 + 1);
            if r.status != Status::Requested {
                continue;
            }
            assert_eq!(
                records[i + 1..]
                    .iter()
                    .filter(|end| end.operation == r.operation
                        && matches!(end.status, Status::Completed(_)))
                    .count(),
                1
            );
            match &r.effect {
                Operation::Model { .. } => models += 1,
                Operation::Tool { id, .. } => tools.push(id.as_str()),
                _ => continue,
            }
            assert!(records[..i]
                .iter()
                .any(|start| Some(start.operation) == r.parent
                    && matches!(start.effect, Operation::Turn(_))));
        }
        tools.sort_unstable();
        assert_eq!(tools, ["a", "b"]);
        assert_eq!(models, 2);
        records[0].run
    };
    let feed = bee_orchestrator::conversation::feed::LiveFeed::new("episode-1");
    let mut events = feed.subscribe();
    let model = || {
        MockModel::scripted(vec![
            turn(vec![
                call("a", "constant", json!({})),
                call("b", "constant", json!({})),
            ]),
            reply("finished"),
        ])
    };
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ConstantTool));
    let mut sandbox = Sandbox::host(Vec::new());
    let opts = LoopOptions {
        workflow_feed: Some(feed),
        ..Default::default()
    };
    let scenario = scenario("feed", &["constant"], 10, 30);
    let transcript = ingress
        .bind(run_loop(
            &model(),
            &scenario,
            &mut registry,
            &mut sandbox,
            &opts,
        ))
        .await;
    let first = check_trace("episode-1");
    assert!(matches!(transcript.status, EpisodeStatus::Completed));
    let mut delivered = Vec::new();
    while let Ok(event) = events.try_recv() {
        delivered.push(event);
    }
    assert_eq!(
        delivered
            .iter()
            .map(|event| event.topic.as_str())
            .collect::<Vec<_>>(),
        [
            "human::message",
            "assistant::message",
            "tool::response",
            "tool::response",
            "assistant::message"
        ]
    );
    assert_eq!(delivered[2].payload["call_id"], "a");
    assert_eq!(delivered[3].payload["call_id"], "b");

    let feed = bee_orchestrator::conversation::feed::LiveFeed::new("exchange-1");
    let mut interactive = feed.subscribe();
    let config = ReplConfig {
        workflow_feed: Some(feed),
        ..Default::default()
    };
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ConstantTool));
    let result = ingress
        .bind(run_exchange(
            &scenario.task,
            &model(),
            &mut Conversation::default(),
            &mut registry,
            &mut Sandbox::host(Vec::new()),
            &config,
            &QuietOut::default(),
            &SteeringQueue::default(),
            None,
        ))
        .await;
    assert_ne!(first, check_trace("exchange-1"));
    assert_eq!(result.outcome, ExchangeOutcome::Responded);
    assert_eq!(result.turns.len(), transcript.turns.len());
    for mut expected in delivered {
        expected.source = "exchange-1".into();
        assert_eq!(interactive.try_recv().unwrap(), expected);
    }
    assert!(interactive.is_empty());
}
