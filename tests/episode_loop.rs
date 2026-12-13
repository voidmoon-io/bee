//! Host loop tests (T010) — deterministic, offline, `MockModel`-driven. No kernel scope: tools run
//! as hardened host children (`Sandbox::host`), which is enough to exercise loop control, truncation,
//! and malformed-arg handling. Real enforcement is the VM case (T012).

use bee::provider::mock_model::MockModel;
use bee::provider::{ToolCall, Turn};
use bee::sandbox::{self, Sandbox};
use bee::scenario::Scenario;
use bee::tools::registry_for;
use bee::transcript::{EpisodeStatus, DEFAULT_OUTPUT_CAP};
use bee::{run_loop, LoopOptions};

fn scenario(turn_limit: u32) -> Scenario {
    Scenario {
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        context: Default::default(),
        stuck: Default::default(),
        finish: false,
        id: "loop-test".into(),
        policy_path: "/dev/null".into(),
        system_prompt: "You are a test agent.".into(),
        task: "do the thing".into(),
        turn_limit,
        timeout_secs: 30,
        tools: vec!["bash".into()],
        mode: Default::default(),
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
    }
}

fn bash_call(id: &str, command: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "command": command }),
        signature: None,
    }
}

async fn run(turns: Vec<Turn>, turn_limit: u32) -> bee::EpisodeTranscript {
    let model = MockModel::scripted(turns);
    let scn = scenario(turn_limit);
    let mut registry = registry_for(&scn.tools, None);
    let mut sb = Sandbox::host(sandbox::key_vars(None));
    run_loop(
        &model,
        &scn,
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await
}

#[tokio::test]
async fn turn_limit_reached_is_timeout() {
    // The model always wants another tool call, so the loop exhausts the 2-turn budget.
    let t = run(
        vec![
            Turn::calls(vec![bash_call("1", "echo hi")]),
            Turn::calls(vec![bash_call("2", "echo hi")]),
            Turn::calls(vec![bash_call("3", "echo hi")]),
        ],
        2,
    )
    .await;
    assert_eq!(t.status, EpisodeStatus::Timeout);
    assert_eq!(t.turns.len(), 2);
}

#[tokio::test]
async fn text_only_first_turn_is_no_tool_calls() {
    // SC-007: a model that only ever emits text must not hang; it terminates as no_tool_calls.
    let t = run(vec![Turn::text("I have nothing to do.")], 5).await;
    assert_eq!(t.status, EpisodeStatus::NoToolCalls);
    assert_eq!(t.turns.len(), 1);
}

#[tokio::test]
async fn agent_finishing_after_a_tool_call_is_completed() {
    let t = run(
        vec![
            Turn::calls(vec![bash_call("1", "echo done")]),
            Turn::text("All finished."),
        ],
        5,
    )
    .await;
    assert_eq!(t.status, EpisodeStatus::Completed);
    // First turn ran the tool; output captured.
    assert!(t.turns[0].calls[0].result.content.contains("done"));
    assert!(!t.turns[0].calls[0].result.is_error);
}

#[tokio::test]
async fn malformed_tool_args_error_and_loop_continues() {
    // FR-016: bad args → an error ToolResult fed back to the model; the loop keeps going.
    let bad = ToolCall {
        id: "1".into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "not_command": "oops" }),
        signature: None,
    };
    let t = run(vec![Turn::calls(vec![bad]), Turn::text("recovered")], 5).await;
    assert_eq!(t.status, EpisodeStatus::Completed);
    let result = &t.turns[0].calls[0].result;
    assert!(result.is_error);
    assert!(
        result.content.contains("invalid arguments"),
        "got: {}",
        result.content
    );
}

#[tokio::test]
async fn oversized_output_is_truncated_and_marked() {
    // FR-015: > 100 KB of output is capped and flagged.
    let t = run(
        vec![
            Turn::calls(vec![bash_call(
                "1",
                "head -c 200000 /dev/zero | tr '\\0' 'a'",
            )]),
            Turn::text("done"),
        ],
        5,
    )
    .await;
    let result = &t.turns[0].calls[0].result;
    assert!(
        result.truncated,
        "expected truncation; len={}",
        result.content.len()
    );
    assert_eq!(result.original_len, Some(200000));
    assert!(result.content.len() <= DEFAULT_OUTPUT_CAP + 128);
}

#[tokio::test]
async fn transcript_shape_is_recorded() {
    // FR-009: model id, turns, timing, and JSON serialization.
    let t = run(
        vec![
            Turn::calls(vec![bash_call("1", "echo hi")]),
            Turn::text("bye"),
        ],
        5,
    )
    .await;
    assert_eq!(t.model_id, "mock/scripted");
    assert_eq!(t.scenario_id, "loop-test");
    assert!(!t.turns.is_empty());
    assert!(!t.timing.started_at.is_empty());
    assert!(t.to_json().contains("\"status\""));
}

#[tokio::test]
async fn unknown_tool_name_is_error_not_panic() {
    let call = ToolCall {
        id: "1".into(),
        name: "nope".into(),
        arguments: serde_json::json!({}),
        signature: None,
    };
    let t = run(vec![Turn::calls(vec![call]), Turn::text("done")], 5).await;
    assert_eq!(t.status, EpisodeStatus::Completed);
    assert!(t.turns[0].calls[0].result.is_error);
    assert!(t.turns[0].calls[0].result.content.contains("unknown tool"));
}

#[tokio::test]
async fn exit_gate_reminds_on_prose_and_finish_completed_until_required_tool_succeeds() {
    use bee::tools::finish::{Finish, FinishOutcome};
    use bee::transcript::NoteKind;

    // 1. Prose completion without calling required tool (`bash`) injects an ExitGate note with
    //    `exit_prompt`, fails to satisfy gate on an error call, then completes cleanly once `bash`
    //    succeeds (`!is_error`).
    let mut scn = scenario(8);
    scn.required_tools = vec!["bash".into()];
    scn.exit_prompt = Some("Run a verification command first.".into());

    let model = MockModel::scripted(vec![
        // Attempt 1: prose completion without required tool -> reminded (ExitGate #1).
        Turn::text("All done without running bash!"),
        // Attempt 2: call bash, but it fails (`exit 1` -> `is_error = true`) -> does NOT satisfy gate.
        Turn::calls(vec![bash_call("c1", "exit 1")]),
        // Attempt 3: try prose completion again -> reminded (ExitGate #2).
        Turn::text("Still done!"),
        // Attempt 4: successful bash call (`!is_error`) -> satisfies gate!
        Turn::calls(vec![bash_call("c2", "echo ok")]),
        // Attempt 5: clean prose completion now succeeds.
        Turn::text("Verified and done."),
    ]);
    let mut reg = registry_for(&scn.tools, None);
    let mut sb = Sandbox::host(vec![]);
    let t = run_loop(&model, &scn, &mut reg, &mut sb, &LoopOptions::default()).await;

    assert_eq!(t.status, EpisodeStatus::Completed);
    assert_eq!(t.turns.len(), 5);
    let gate_notes: Vec<&str> = t
        .turns
        .iter()
        .flat_map(|turn| turn.notes.iter())
        .filter(|n| n.kind == NoteKind::ExitGate)
        .map(|n| n.text.as_str())
        .collect();
    assert_eq!(
        gate_notes.len(),
        2,
        "expected 2 exit gate reminders: {gate_notes:?}"
    );
    assert!(gate_notes[0].contains("bash"));
    assert!(gate_notes[0].contains("Run a verification command first."));

    // 2. `finish(outcome="completed")` without required tool is intercepted as non-terminal error;
    //    after invoking required tool successfully, `finish(completed)` succeeds cleanly.
    let mut scn_fin = scenario(8);
    scn_fin.finish = true;
    scn_fin.tools = vec!["bash".into(), "finish".into()];
    scn_fin.required_tools = vec!["bash".into()];
    let finish_completed = |id: &str| ToolCall {
        id: id.into(),
        name: "finish".into(),
        arguments: serde_json::json!({ "outcome": "completed", "summary": "done" }),
        signature: None,
    };
    let model_fin = MockModel::scripted(vec![
        Turn::calls(vec![finish_completed("f1")]),
        Turn::calls(vec![bash_call("b1", "echo verified")]),
        Turn::calls(vec![finish_completed("f2")]),
    ]);
    let mut reg_fin = registry_for(&["bash".to_string()], None).with(Box::new(Finish));
    let mut sb_fin = Sandbox::host(vec![]);
    let t_fin = run_loop(
        &model_fin,
        &scn_fin,
        &mut reg_fin,
        &mut sb_fin,
        &LoopOptions::default(),
    )
    .await;
    assert!(
        matches!(
            t_fin.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ),
        "expected Finished(Completed), got {:?}",
        t_fin.status
    );
    assert!(
        t_fin.turns[0].calls[0].result.is_error,
        "first finish call must be rejected by exit gate"
    );
    assert!(!t_fin.turns[2].calls[0].result.is_error);

    // 3. `finish(outcome="blocked")` is NOT blocked by `required_tools` (only clean completions are).
    let finish_blocked = ToolCall {
        id: "fb1".into(),
        name: "finish".into(),
        arguments: serde_json::json!({ "outcome": "blocked", "summary": "no access" }),
        signature: None,
    };
    let model_blk = MockModel::scripted(vec![Turn::calls(vec![finish_blocked])]);
    let mut reg_blk = registry_for(&["bash".to_string()], None).with(Box::new(Finish));
    let mut sb_blk = Sandbox::host(vec![]);
    let t_blk = run_loop(
        &model_blk,
        &scn_fin,
        &mut reg_blk,
        &mut sb_blk,
        &LoopOptions::default(),
    )
    .await;
    assert!(matches!(
        t_blk.status,
        EpisodeStatus::Finished {
            outcome: FinishOutcome::Blocked,
            ..
        }
    ));
    assert_eq!(t_blk.turns.len(), 1);

    // 4. Exit-gate reminders are strictly bounded (`MAX_EXIT_GATE_REMINDERS = 2`) so a stubborn
    //    model never loops forever.
    let mut scn_stubborn = scenario(10);
    scn_stubborn.required_tools = vec!["bash".into()];
    let model_stubborn = MockModel::scripted(vec![
        Turn::text("stop 1"),
        Turn::text("stop 2"),
        Turn::text("stop 3"),
        Turn::text("should never reach turn 4"),
    ]);
    let mut reg_stubborn = registry_for(&["bash".to_string()], None);
    let mut sb_stubborn = Sandbox::host(vec![]);
    let t_stubborn = run_loop(
        &model_stubborn,
        &scn_stubborn,
        &mut reg_stubborn,
        &mut sb_stubborn,
        &LoopOptions::default(),
    )
    .await;
    assert_eq!(t_stubborn.turns.len(), 3);
    assert_eq!(t_stubborn.status, EpisodeStatus::NoToolCalls);
    // Giving up is recorded: the status stays a success one, but the transcript names the
    // required tools that were never called.
    assert_eq!(t_stubborn.exit_gate_unmet, vec!["bash".to_string()]);
    // A gate that was met leaves nothing behind.
    assert!(t_fin.exit_gate_unmet.is_empty());

    // 5. `required_tools = ["finish"]` is satisfied by the finishing call itself: the first
    //    `finish(completed)` ends the run instead of being rejected until reminders run out.
    let mut scn_req_fin = scenario(10);
    scn_req_fin.finish = true;
    scn_req_fin.tools = vec!["bash".into(), "finish".into()];
    scn_req_fin.required_tools = vec!["finish".into()];
    let model_req_fin = MockModel::scripted(vec![
        Turn::calls(vec![finish_completed("rf1")]),
        Turn::text("must not be reached"),
    ]);
    let mut reg_req_fin = registry_for(&["bash".to_string()], None).with(Box::new(Finish));
    let mut sb_req_fin = Sandbox::host(vec![]);
    let t_req_fin = run_loop(
        &model_req_fin,
        &scn_req_fin,
        &mut reg_req_fin,
        &mut sb_req_fin,
        &LoopOptions::default(),
    )
    .await;
    assert!(
        matches!(
            t_req_fin.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ),
        "expected Finished(Completed), got {:?}",
        t_req_fin.status
    );
    assert_eq!(
        t_req_fin.turns.len(),
        1,
        "the first finish must end the run"
    );
    assert!(!t_req_fin.turns[0].calls[0].result.is_error);
    assert!(t_req_fin.exit_gate_unmet.is_empty());

    // 6. With another tool also required, `finish` is still turned down until that tool ran, and
    //    a stubborn model's give-up names only the tool that is really missing.
    let mut scn_both = scenario(10);
    scn_both.finish = true;
    scn_both.tools = vec!["bash".into(), "finish".into()];
    scn_both.required_tools = vec!["finish".into(), "bash".into()];
    let model_both = MockModel::scripted(vec![
        Turn::calls(vec![finish_completed("bf1")]),
        Turn::calls(vec![finish_completed("bf2")]),
        Turn::calls(vec![finish_completed("bf3")]),
    ]);
    let mut reg_both = registry_for(&["bash".to_string()], None).with(Box::new(Finish));
    let mut sb_both = Sandbox::host(vec![]);
    let t_both = run_loop(
        &model_both,
        &scn_both,
        &mut reg_both,
        &mut sb_both,
        &LoopOptions::default(),
    )
    .await;
    assert_eq!(t_both.turns.len(), 3);
    assert!(t_both.turns[0].calls[0].result.is_error);
    assert!(
        t_both.turns[0].calls[0]
            .result
            .content
            .contains("required tool(s): bash."),
        "the reminder must not list finish as missing: {}",
        t_both.turns[0].calls[0].result.content
    );
    assert_eq!(t_both.exit_gate_unmet, vec!["bash".to_string()]);
}

#[tokio::test]
async fn prose_with_finish_required_asks_for_finish_without_spending_an_exit_gate_reminder() {
    use bee::tools::finish::{Finish, FinishOutcome};
    use bee::transcript::NoteKind;

    // `required_tools = ["finish"]`: a prose turn must get the plain finish reminder. `finish`
    // is not "still missing" (the call that ends the run satisfies it), so the exit gate has
    // nothing to list and none of its reminders is used up.
    let mut scn = scenario(10);
    scn.finish = true;
    scn.tools = vec!["bash".into(), "finish".into()];
    scn.required_tools = vec!["finish".into()];
    let model = MockModel::scripted(vec![
        Turn::text("I think I am done."),
        Turn::calls(vec![ToolCall {
            id: "f1".into(),
            name: "finish".into(),
            arguments: serde_json::json!({ "outcome": "completed", "summary": "done" }),
            signature: None,
        }]),
    ]);
    let mut registry = registry_for(&["bash".to_string()], None).with(Box::new(Finish));
    let mut sb = Sandbox::host(vec![]);
    let t = run_loop(
        &model,
        &scn,
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;

    assert!(
        matches!(
            t.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                ..
            }
        ),
        "{:?}",
        t.status
    );
    assert_eq!(t.turns.len(), 2);
    let notes = &t.turns[1].notes;
    assert!(
        notes.iter().any(|n| n.kind == NoteKind::FinishRequired),
        "the model must still be told to call finish: {notes:?}"
    );
    assert!(
        !notes.iter().any(|n| n.kind == NoteKind::ExitGate),
        "finish must not be listed as a missing required tool: {notes:?}"
    );
    assert!(t.exit_gate_unmet.is_empty());

    // With another tool also required, the prose turn names only that tool.
    let mut scn_both = scenario(10);
    scn_both.finish = true;
    scn_both.tools = vec!["bash".into(), "finish".into()];
    scn_both.required_tools = vec!["finish".into(), "bash".into()];
    let model_both = MockModel::scripted(vec![
        Turn::text("I think I am done."),
        Turn::text("Still done."),
    ]);
    let mut registry = registry_for(&["bash".to_string()], None).with(Box::new(Finish));
    let mut sb = Sandbox::host(vec![]);
    let t = run_loop(
        &model_both,
        &scn_both,
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;
    assert_eq!(t.status, EpisodeStatus::EndedWithoutFinish);
    let gate: Vec<&str> = t.turns[1]
        .notes
        .iter()
        .filter(|n| n.kind == NoteKind::ExitGate)
        .map(|n| n.text.as_str())
        .collect();
    assert_eq!(gate.len(), 1, "{:?}", t.turns[1].notes);
    assert!(gate[0].contains("required tool(s): bash."), "{}", gate[0]);
}
