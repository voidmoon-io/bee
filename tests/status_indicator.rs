//! Integration tests for MOON-331: semantic status indicator, `status` tool, mascot moods,
//! milestone rate limiting, motion switch, and bee-derived denial precedence.

#![cfg(feature = "tui")]

use std::time::{Duration, Instant};

use bee::status::{StatusSource, StatusState, StatusUpdate};
use bee::tools::{registry_for, ToolResult};
use bee::tui::app::{update, App};
use bee::tui::effects::Chrome;
use bee::tui::events::{SessionEvent, SessionSink};
use bee::tui::message::Message;
use bee::viz::bee::Mood;
use bee::Sandbox;
use bee_core::AuditEvent;
use serde_json::json;

#[test]
fn routine_tool_result_emits_no_chrome_flash_and_terminal_keeps_verdict_flash() {
    let mut app = App::new(120, 40);
    update(&mut app, Message::ExchangeStarted);

    // Routine non-terminal tool result: zero chrome cues (no whole-chat flash).
    update(
        &mut app,
        Message::session(SessionEvent::ToolCall {
            name: "read_file".into(),
            arguments: json!({"path": "README.md"}),
        }),
    );
    update(
        &mut app,
        Message::session(SessionEvent::ToolResult {
            result: Box::new(ToolResult::ok("file contents")),
            audit: vec![],
        }),
    );
    assert!(
        app.chrome_cues.is_empty(),
        "routine tool results must not flash chat; got {:?}",
        app.chrome_cues
    );

    // Terminal episode pass keeps its bee-derived flash.
    let mut term_ok = ToolResult::ok("done");
    term_ok.terminal = true;
    update(
        &mut app,
        Message::session(SessionEvent::ToolResult {
            result: Box::new(term_ok),
            audit: vec![],
        }),
    );
    assert!(app.chrome_cues.contains(&Chrome::EpisodePass));
    assert_eq!(
        app.status_indicator.as_ref().map(|s| (s.source, s.state)),
        Some((StatusSource::Bee, StatusState::Milestone))
    );
}

#[test]
fn each_status_state_maps_to_chrome_and_mascot_with_milestone_rate_limit() {
    let mut app = App::new(120, 40);
    let t0 = Instant::now();

    // Working: mascot Working, no flash.
    app.apply_status_at(StatusUpdate::agent(StatusState::Working, "compiling"), t0);
    assert_eq!(app.mascot_mood, Mood::Working);
    assert!(app.chrome_cues.is_empty());
    assert_eq!(
        app.status_indicator.as_ref().unwrap().footer_text(),
        "claim:working · compiling"
    );

    // Info: badge only, no flash.
    app.apply_status_at(StatusUpdate::agent(StatusState::Info, "reading logs"), t0);
    assert!(app.chrome_cues.is_empty());

    // Success: footer StatusSuccess pulse.
    app.apply_status_at(StatusUpdate::agent(StatusState::Success, "lints clean"), t0);
    assert_eq!(app.chrome_cues, vec![Chrome::StatusSuccess]);
    app.chrome_cues.clear();

    // Warning: Concerned mood + footer StatusWarning pulse.
    app.apply_status_at(StatusUpdate::agent(StatusState::Warning, "flaky test"), t0);
    assert_eq!(app.mascot_mood, Mood::Concerned);
    assert_eq!(app.chrome_cues, vec![Chrome::StatusWarning]);
    app.chrome_cues.clear();

    // Error: Concerned mood + footer StatusError pulse.
    app.apply_status_at(StatusUpdate::agent(StatusState::Error, "build failed"), t0);
    assert_eq!(app.mascot_mood, Mood::Concerned);
    assert_eq!(app.chrome_cues, vec![Chrome::StatusError]);
    app.chrome_cues.clear();

    // Milestone #1: celebrates with Mood::Finished + Chrome::MilestoneCelebrate.
    app.apply_status_at(
        StatusUpdate::agent(StatusState::Milestone, "all tests pass"),
        t0,
    );
    assert_eq!(app.mascot_mood, Mood::Finished);
    assert_eq!(app.chrome_cues, vec![Chrome::MilestoneCelebrate]);
    app.chrome_cues.clear();

    // Milestone #2 within 10s cooldown: updates static badge ONLY, no repeat celebration!
    app.apply_status_at(
        StatusUpdate::agent(StatusState::Milestone, "second claim"),
        t0 + Duration::from_secs(3),
    );
    assert!(
        app.chrome_cues.is_empty(),
        "milestone within 10s cooldown must not replay celebration"
    );
    assert_eq!(
        app.status_indicator.as_ref().unwrap().footer_text(),
        "claim:milestone · second claim"
    );

    // Milestone #3 after 10s cooldown: celebrates again.
    app.apply_status_at(
        StatusUpdate::agent(StatusState::Milestone, "release ready"),
        t0 + Duration::from_secs(11),
    );
    assert_eq!(app.chrome_cues, vec![Chrome::MilestoneCelebrate]);
}

#[test]
fn motion_switch_silences_flashes_while_static_badge_still_updates() {
    let mut app = App::new(120, 40);
    app.visual.animations = false;

    app.apply_status_at(
        StatusUpdate::agent(StatusState::Milestone, "done quietly"),
        Instant::now(),
    );
    assert!(
        app.chrome_cues.is_empty(),
        "animations=false must silence chrome cues"
    );
    assert_eq!(
        app.status_indicator.as_ref().unwrap().footer_text(),
        "claim:milestone · done quietly"
    );
}

#[test]
fn kernel_denial_stands_out_and_overrides_agent_success_claim() {
    let mut app = App::new(120, 40);
    update(&mut app, Message::ExchangeStarted);

    // Agent claims success first.
    update(
        &mut app,
        Message::session(SessionEvent::Status(StatusUpdate::agent(
            StatusState::Success,
            "everything succeeded",
        ))),
    );
    assert_eq!(
        app.status_indicator.as_ref().unwrap().source,
        StatusSource::Agent
    );

    // Kernel denial arrives on a tool result (even if exit code was 0 / !is_error).
    let denial = AuditEvent {
        ts: "2026-12-06T00:00:00Z".into(),
        scope_id: None,
        cgroup_id: 1,
        executor_cgroup_id: None,
        pid: Some(100),
        tgid: Some(100),
        op: "file_open".into(),
        decision: "denied".into(),
        errno: 13,
        target: "/etc/shadow".into(),
        access: Some("read".into()),
    };
    update(
        &mut app,
        Message::session(SessionEvent::ToolResult {
            result: Box::new(ToolResult::ok("partial output")),
            audit: vec![denial],
        }),
    );

    let active = app.status_indicator.as_ref().expect("bee error badge");
    assert_eq!(active.source, StatusSource::Bee);
    assert_eq!(active.state, StatusState::Error);
    assert_eq!(app.mascot_mood, Mood::Concerned);

    // A subsequent agent `success` claim in the SAME exchange cannot overwrite the bee denial!
    update(
        &mut app,
        Message::session(SessionEvent::Status(StatusUpdate::agent(
            StatusState::Success,
            "fixed it",
        ))),
    );
    let still_bee = app.status_indicator.as_ref().unwrap();
    assert_eq!(still_bee.source, StatusSource::Bee);
    assert_eq!(still_bee.state, StatusState::Error);

    // Starting a new exchange resets the bee error lock.
    update(&mut app, Message::ExchangeStarted);
    update(
        &mut app,
        Message::session(SessionEvent::Status(StatusUpdate::agent(
            StatusState::Info,
            "starting next step",
        ))),
    );
    assert_eq!(
        app.status_indicator.as_ref().unwrap().state,
        StatusState::Info
    );
}

#[tokio::test]
async fn status_tool_validates_sanitizes_and_emits_typed_session_event() {
    let reg = registry_for(&["status".into()], None);
    let sb = Sandbox::host(vec![]);

    let ok = reg
        .execute(
            &bee::provider::ToolCall {
                id: "s1".into(),
                name: "status".into(),
                arguments: json!({"state": "milestone", "label": "tests\npassed\x1b[32m!"}),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(!ok.is_error, "{}", ok.content);
    let update_ev = ok.status_update.expect("status_update attached");
    assert_eq!(update_ev.state, StatusState::Milestone);
    assert_eq!(update_ev.source, StatusSource::Agent);
    assert!(!update_ev.label.contains('\x1b'));
    assert!(!update_ev.label.contains('\n'));

    // SessionSink forwards ReplOutput::status_update as typed SessionEvent::Status.
    let (sink, mut rx) = SessionSink::new();
    bee::repl::ReplOutput::status_update(&sink, &update_ev);
    let received = rx.try_recv().unwrap();
    assert!(matches!(received, SessionEvent::Status(ref u) if u == &update_ev));

    // Invalid state is rejected cleanly.
    let bad = reg
        .execute(
            &bee::provider::ToolCall {
                id: "s2".into(),
                name: "status".into(),
                arguments: json!({"state": "rainbow", "label": "party"}),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(bad.is_error);
    assert!(bad.status_update.is_none());
}
