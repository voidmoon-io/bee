//! Durable milestone plans, budget refill per milestone, verified vs claimed completion,
//! `finish` gating, crash/--resume persistence, and milestone metrics (MOON-335).

#![cfg(feature = "durable-sessions")]

use std::path::Path;
use std::sync::{Arc, Mutex};

use bee::episode::run_loop;
use bee::metrics::{read_milestone_log, Recorder};
use bee::plan::{MilestoneStatus, PlanEvent, VerificationState};
use bee::provider::mock_model::MockModel;
use bee::provider::{
    Conversation, Message, Model, ModelError, StopReason, ToolCall, ToolSchema, Turn, Usage,
};
use bee::repl::ReplOutput;
use bee::session::driver::{DriverError, Limits, RunBinding, Session};
use bee::session::durable::SessionId;
use bee::tools::finish::FinishOutcome;
use bee::tools::{ToolDeps, ToolRegistry, ToolResult};
use bee::transcript::EpisodeStatus;
use bee::{LoopOptions, Sandbox, Scenario};
use bee_core::AuditEvent;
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
    Turn::calls(calls)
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

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bee-moon335-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn registry_with_plan_and_finish() -> ToolRegistry {
    let mut reg = ToolRegistry::with_deps(Arc::new(ToolDeps::default()));
    reg.register("plan").unwrap();
    reg.register("finish").unwrap();
    reg.register("bash").unwrap();
    reg
}

fn durable_registry(session: &Session) -> ToolRegistry {
    let mut reg = registry_with_plan_and_finish();
    reg.enable_evidence(session.evidence());
    reg
}

fn durable_scenario(tools: &[&str], turn_limit: u32) -> Scenario {
    Scenario {
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: false,
        id: "milestones".into(),
        policy_path: "/dev/null".into(),
        system_prompt: "system".into(),
        task: "chase milestones".into(),
        turn_limit,
        timeout_secs: 30,
        tools: tools.iter().map(|s| s.to_string()).collect(),
        mode: Default::default(),
        workdir: Default::default(),
        mcp: Default::default(),
        skills: vec![],
        ceiling_policy_path: None,
        security: Default::default(),
    }
}

#[derive(Default)]
struct CaptureOutput {
    plan_events: Mutex<Vec<PlanEvent>>,
}

impl ReplOutput for CaptureOutput {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &Value) {}
    fn tool_result(&self, _result: &ToolResult, _audit: &[AuditEvent]) {}
    fn error(&self, _msg: &str) {}
    fn info(&self, _msg: &str) {}
    fn plan_event(&self, ev: &PlanEvent) {
        self.plan_events.lock().unwrap().push(ev.clone());
    }
}

async fn open_session(root: &Path, resume: Option<&str>) -> Arc<Session> {
    Session::open(
        root.join("session"),
        SessionId("moon-335-test".into()),
        "moon-335-compat".into(),
        resume.map(str::to_owned),
    )
    .await
    .unwrap()
}

// --- 1. Command-based verification vs claimed completion ------------------------------------------

#[tokio::test]
async fn command_acceptance_check_marks_verified_and_unverifiable_marks_claimed() {
    let root = temp_dir("verify-vs-claimed");
    let marker = root.join("ready.txt");
    let verify_cmd = format!("test -f {}", marker.display());

    let mut reg = registry_with_plan_and_finish();
    let mut sb = Sandbox::host(Vec::new());

    let model = MockModel::scripted(vec![
        // Turn 1: add m1 (with verify_cmd) and m2 (no verify_cmd).
        turn(vec![
            call(
                "c1",
                "plan",
                json!({
                    "action": "add",
                    "id": "m1",
                    "title": "Create marker file",
                    "criteria": "marker exists",
                    "verify_cmd": verify_cmd,
                }),
            ),
            call(
                "c2",
                "plan",
                json!({
                    "action": "add",
                    "id": "m2",
                    "title": "Review architecture",
                    "criteria": "confirmed mentally",
                }),
            ),
        ]),
        // Turn 2: try to complete m1 BEFORE marker exists -> must FAIL!
        turn(vec![call(
            "c3",
            "plan",
            json!({ "action": "complete", "id": "m1" }),
        )]),
        // Turn 3: create marker via bash, then complete m1 (verified!) and m2 (claimed!).
        turn(vec![
            call(
                "c4",
                "bash",
                json!({ "command": format!("touch {}", marker.display()) }),
            ),
            call("c5", "plan", json!({ "action": "complete", "id": "m1" })),
            call("c6", "plan", json!({ "action": "complete", "id": "m2" })),
        ]),
        // Turn 4: finish(completed) now succeeds because all milestones are closed.
        turn(vec![call(
            "c7",
            "finish",
            json!({ "outcome": "completed", "summary": "both milestones done" }),
        )]),
    ]);

    let transcript = run_loop(
        &model,
        &durable_scenario(&["plan", "finish", "bash"], 10),
        &mut reg,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;

    assert!(
        matches!(
            transcript.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ),
        "expected Finished(Completed), got {:?}",
        transcript.status
    );
    // Turn 2's premature `plan(complete, m1)` must have failed!
    let turn2_call = &transcript.turns[1].calls[0];
    assert!(turn2_call.result.is_error, "premature verify must fail");
    assert!(
        turn2_call.result.content.contains("verification failed"),
        "{}",
        turn2_call.result.content
    );

    let plan = reg.deps().plan.lock().unwrap().clone();
    let m1 = plan.get("m1").unwrap();
    let m2 = plan.get("m2").unwrap();
    assert_eq!(m1.status, MilestoneStatus::Completed);
    assert!(m1.verification.is_verified(), "{:?}", m1.verification);
    assert_eq!(m2.status, MilestoneStatus::Completed);
    assert_eq!(m2.verification, VerificationState::Claimed);
    assert_eq!(plan.verified_count(), 1);
    assert_eq!(plan.claimed_count(), 1);

    let _ = std::fs::remove_dir_all(&root);
}

// --- 2. finish(completed) refused while milestones open; finish(blocked) allowed ------------------

#[tokio::test]
async fn finish_completed_refused_with_open_milestones_and_blocked_allowed() {
    // 2a. finish(completed) refused while m2 is open, then accepted once m2 completes.
    {
        let mut reg = registry_with_plan_and_finish();
        let mut sb = Sandbox::host(Vec::new());
        let model = MockModel::scripted(vec![
            turn(vec![
                call(
                    "c1",
                    "plan",
                    json!({ "action": "add", "id": "m1", "title": "First", "criteria": "done" }),
                ),
                call(
                    "c2",
                    "plan",
                    json!({ "action": "add", "id": "m2", "title": "Second", "criteria": "done" }),
                ),
                call("c3", "plan", json!({ "action": "complete", "id": "m1" })),
            ]),
            // Premature finish(completed) while m2 is still open -> refused!
            turn(vec![call(
                "c4",
                "finish",
                json!({ "outcome": "completed", "summary": "trying early" }),
            )]),
            // Now complete m2 and finish(completed) -> accepted!
            turn(vec![
                call("c5", "plan", json!({ "action": "complete", "id": "m2" })),
                call(
                    "c6",
                    "finish",
                    json!({ "outcome": "completed", "summary": "all closed" }),
                ),
            ]),
        ]);

        let t = run_loop(
            &model,
            &durable_scenario(&["plan", "finish", "bash"], 10),
            &mut reg,
            &mut sb,
            &LoopOptions::default(),
        )
        .await;
        assert!(matches!(
            t.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ));
        let early_finish = &t.turns[1].calls[0];
        assert!(early_finish.result.is_error);
        assert!(!early_finish.result.terminal);
        assert!(
            early_finish.result.content.contains("m2"),
            "refusal should name open milestone m2: {}",
            early_finish.result.content
        );
    }

    // 2b. finish(blocked) IS allowed while milestones remain open.
    {
        let mut reg = registry_with_plan_and_finish();
        let mut sb = Sandbox::host(Vec::new());
        let model = MockModel::scripted(vec![
            turn(vec![call(
                "c1",
                "plan",
                json!({ "action": "add", "id": "m1", "title": "Need creds", "criteria": "api works" }),
            )]),
            turn(vec![call(
                "c2",
                "finish",
                json!({ "outcome": "blocked", "summary": "m1 blocked: no API token" }),
            )]),
        ]);
        let t = run_loop(
            &model,
            &durable_scenario(&["plan", "finish", "bash"], 10),
            &mut reg,
            &mut sb,
            &LoopOptions::default(),
        )
        .await;
        assert!(matches!(
            t.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Blocked,
                ..
            }
        ));
    }
}

// --- 3. Durable persistence across --resume and simulated crash -----------------------------------

/// Model double that yields one scripted turn and then fails with a fatal provider error on the
/// second call, simulating a mid-run crash right after turn 1's tool calls committed to SQLite.
struct CrashOnSecondTurn {
    first: Mutex<Option<Turn>>,
}

#[async_trait::async_trait]
impl Model for CrashOnSecondTurn {
    fn id(&self) -> &str {
        "mock-durable"
    }
    async fn complete(
        &self,
        _convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        match self.first.lock().unwrap().take() {
            Some(t) => Ok(t),
            None => Err(ModelError::Request("simulated crash".into())),
        }
    }
}

#[tokio::test]
async fn durable_plan_survives_resume_and_simulated_crash() {
    let root = temp_dir("crash-resume");
    let req_id = "req-crash-resume";
    let limits = Limits {
        turns: 6,
        tool_calls: 32,
        timeout_ms: 30_000,
        tool_timeout_ms: 10_000,
        model_attempts: 2,
    };

    // Phase 1: Start durable session, create m1 & m2, verify-complete m1, then crash on next turn!
    {
        let session = open_session(&root, None).await;
        let mut reg = durable_registry(&session);
        let mut sb = Sandbox::host(Vec::new());
        let out = CaptureOutput::default();

        let model = CrashOnSecondTurn {
            first: Mutex::new(Some(turn(vec![
                call(
                    "c1",
                    "plan",
                    json!({
                        "action": "add",
                        "id": "m1",
                        "title": "Step one",
                        "criteria": "true exits 0",
                        "verify_cmd": "true"
                    }),
                ),
                call(
                    "c2",
                    "plan",
                    json!({
                        "action": "add",
                        "id": "m2",
                        "title": "Step two",
                        "criteria": "true exits 0",
                        "verify_cmd": "true"
                    }),
                ),
                call("c3", "plan", json!({ "action": "complete", "id": "m1" })),
            ]))),
        };

        let err = session
            .run(
                req_id,
                Some("start work"),
                "sys",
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

        // Verify plan was persisted in SQLite AND PlanEvent was emitted with verified milestone!
        let persisted = session.plan(req_id).await.unwrap().expect("persisted plan");
        assert_eq!(persisted.completed_count(), 1);
        assert_eq!(persisted.verified_count(), 1);
        assert!(persisted.has_open_milestones());
        let events = out.plan_events.lock().unwrap();
        assert!(
            events.iter().any(|e| e
                .milestone_completed
                .as_ref()
                .is_some_and(|m| m.id == "m1" && m.verified)),
            "expected verified milestone completion event"
        );
    }

    // Phase 2: Reopen brand-new Session & brand-new empty ToolRegistry from disk (--resume)!
    {
        let session = open_session(&root, Some(req_id)).await;
        let mut reg = durable_registry(&session);
        let mut sb = Sandbox::host(Vec::new());
        let out = CaptureOutput::default();

        let persisted = session
            .plan(req_id)
            .await
            .unwrap()
            .expect("plan after reopen");
        assert_eq!(
            persisted.get("m1").unwrap().status,
            MilestoneStatus::Completed
        );
        assert_eq!(
            persisted.get("m2").unwrap().status,
            MilestoneStatus::Pending
        );

        // On resume: first attempt premature finish(completed) — MUST STILL BE REFUSED because
        // hydrated plan knows m2 is open! Then complete m2 and finish(completed)!
        let model = MockModel::scripted(vec![
            turn(vec![call(
                "c4",
                "finish",
                json!({ "outcome": "completed", "summary": "too early after crash" }),
            )]),
            turn(vec![
                call("c5", "plan", json!({ "action": "complete", "id": "m2" })),
                call(
                    "c6",
                    "finish",
                    json!({ "outcome": "completed", "summary": "all verified after resume" }),
                ),
            ]),
        ])
        .with_id("mock-durable");

        let (report, convo) = session
            .run(
                req_id, None, "sys", limits, &model, &mut reg, &mut sb, &out, None,
            )
            .await
            .unwrap();

        assert!(matches!(
            report.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ));
        // Confirm the premature finish right after resume was refused!
        assert!(convo.messages.iter().any(|m| matches!(
            m,
            Message::ToolResult { name, is_error: true, content, .. }
                if name == "finish" && content.contains("m2")
        )));
        let final_plan = report.plan.expect("report should include final plan");
        assert_eq!(final_plan.verified_count(), 2);
        assert!(!final_plan.has_open_milestones());
    }

    let _ = std::fs::remove_dir_all(&root);
}

// --- 4. Budget refills per milestone; stalling exhausts budget ------------------------------------

#[tokio::test]
async fn budget_refills_on_milestone_completion_and_stalling_exhausts_budget() {
    // Tight initial budget: only 2 model turns and 2 tool calls per milestone!
    let tight_limits = Limits {
        turns: 2,
        tool_calls: 2,
        timeout_ms: 30_000,
        tool_timeout_ms: 10_000,
        model_attempts: 1,
    };

    // 4a. Delivering run: completes m1 (refills +2 turns / +2 tool calls), completes m2 (refills
    // again!), uses 5 turns and 5 tool calls (> initial 2!) and finishes cleanly!
    {
        let root = temp_dir("budget-refill-pass");
        let session = open_session(&root, None).await;
        let mut reg = durable_registry(&session);
        let mut sb = Sandbox::host(Vec::new());
        let out = CaptureOutput::default();

        let model = MockModel::scripted(vec![
            // Turn 1 (1/2 turns, 1/2 calls): add m1
            turn(vec![call(
                "c1",
                "plan",
                json!({ "action": "add", "id": "m1", "title": "M1", "criteria": "ok", "verify_cmd": "true" }),
            )]),
            // Turn 2 (2/2 turns, 2/2 calls): complete m1 -> REFILLS to 4 turns, 4 calls!
            turn(vec![call("c2", "plan", json!({ "action": "complete", "id": "m1" }))]),
            // Turn 3 (3/4 turns, 3/4 calls): add m2
            turn(vec![call(
                "c3",
                "plan",
                json!({ "action": "add", "id": "m2", "title": "M2", "criteria": "ok", "verify_cmd": "true" }),
            )]),
            // Turn 4 (4/4 turns, 4/4 calls): complete m2 -> REFILLS to 6 turns, 6 calls!
            turn(vec![call("c4", "plan", json!({ "action": "complete", "id": "m2" }))]),
            // Turn 5 (5/6 turns, 5/6 calls): finish(completed)
            turn(vec![call(
                "c5",
                "finish",
                json!({ "outcome": "completed", "summary": "refilled across 2 milestones" }),
            )]),
        ])
        .with_id("mock-refill");

        let (report, _) = session
            .run(
                "req-refill",
                Some("deliver milestones"),
                "sys",
                tight_limits.clone(),
                &model,
                &mut reg,
                &mut sb,
                &out,
                None,
            )
            .await
            .unwrap();

        assert!(matches!(
            report.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ));
        assert_eq!(
            report.model_calls, 5,
            "should exceed initial 2-turn limit via refills"
        );
        assert_eq!(report.milestone_refills, 2);

        // Verify reopening SQLite validates the refilled journal cleanly!
        drop(session);
        let reopened = open_session(&root, None).await;
        let persisted = reopened.plan("req-refill").await.unwrap().unwrap();
        assert_eq!(persisted.verified_count(), 2);

        let _ = std::fs::remove_dir_all(&root);
    }

    // 4b. Stalling run: never completes a milestone -> hits BudgetExhausted at 2 turns!
    {
        let root = temp_dir("budget-refill-stall");
        let session = open_session(&root, None).await;
        let mut reg = durable_registry(&session);
        let mut sb = Sandbox::host(Vec::new());
        let out = CaptureOutput::default();

        let model = MockModel::scripted(vec![
            turn(vec![call(
                "c1",
                "plan",
                json!({ "action": "add", "id": "m1", "title": "Stuck", "criteria": "ok" }),
            )]),
            turn(vec![call("c2", "plan", json!({ "action": "list" }))]),
            // Turn 3 would exceed the 2-turn budget with zero milestone completions!
            turn(vec![call("c3", "plan", json!({ "action": "list" }))]),
        ])
        .with_id("mock-stall");

        let (report, _) = session
            .run(
                "req-stall",
                Some("stall forever"),
                "sys",
                tight_limits,
                &model,
                &mut reg,
                &mut sb,
                &out,
                None,
            )
            .await
            .unwrap();

        assert!(
            matches!(report.status, EpisodeStatus::Timeout),
            "stalling without completing milestones should exhaust budget (-> Timeout), got {:?}",
            report.status
        );
        assert_eq!(report.model_calls, 2);
        assert_eq!(report.milestone_refills, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}

// --- 5. Milestone metrics (completed, verified vs claimed, dollars per milestone) -----------------

#[tokio::test]
async fn durable_episode_records_milestone_metrics_with_usd_per_milestone() {
    let root = temp_dir("milestone-metrics");
    let metrics_path = root.join("metrics.jsonl");
    let recorder = Recorder::to_path(&metrics_path, "episode", "moon-335-metrics");
    let session = open_session(&root, None).await;
    let mut reg = durable_registry(&session);
    let mut sb = Sandbox::host(Vec::new());

    let turn_usage = Usage {
        input_tokens: 100_000, // $0.30 on claude-sonnet-4-6
        output_tokens: 10_000, // $0.15 on claude-sonnet-4-6 -> $0.45/turn
        ..Usage::default()
    };
    let model = MockModel::scripted(vec![
        turn_with_usage(
            vec![
                call(
                    "c1",
                    "plan",
                    json!({ "action": "add", "id": "m1", "title": "Verified", "criteria": "ok", "verify_cmd": "true" }),
                ),
                call(
                    "c2",
                    "plan",
                    json!({ "action": "add", "id": "m2", "title": "Claimed", "criteria": "ok" }),
                ),
                call("c3", "plan", json!({ "action": "complete", "id": "m1" })),
                call("c4", "plan", json!({ "action": "complete", "id": "m2" })),
            ],
            turn_usage,
        ),
        turn_with_usage(
            vec![call(
                "c5",
                "finish",
                json!({ "outcome": "completed", "summary": "done" }),
            )],
            turn_usage,
        ),
    ])
    .with_id("claude-sonnet-4-6");

    let binding = RunBinding {
        session: session.clone(),
        request_id: "req-metrics".into(),
        resume: false,
        tool_call_limit: 64,
    };
    let opts = LoopOptions {
        durable: Some(binding),
        metrics: Some(recorder),
        ..LoopOptions::default()
    };

    let transcript = run_loop(
        &model,
        &durable_scenario(&["plan", "finish", "bash"], 10),
        &mut reg,
        &mut sb,
        &opts,
    )
    .await;

    assert!(matches!(
        transcript.status,
        EpisodeStatus::Finished {
            outcome: FinishOutcome::Completed,
            ..
        }
    ));

    let rows = read_milestone_log(&metrics_path);
    assert_eq!(rows.len(), 1, "expected 1 milestone summary row: {rows:?}");
    let row = &rows[0];
    assert_eq!(row.milestones_completed, 2);
    assert_eq!(row.milestones_verified, 1);
    assert_eq!(row.milestones_claimed, 1);
    assert_eq!(row.milestones_open, 0);
    assert!(row.total_spend_usd > 0.0, "expected positive spend");
    let expected_per = row.total_spend_usd / 2.0;
    assert!(
        (row.usd_per_milestone.unwrap() - expected_per).abs() < 1e-9,
        "usd_per_milestone mismatch: {:?}",
        row.usd_per_milestone
    );

    let _ = std::fs::remove_dir_all(&root);
}
