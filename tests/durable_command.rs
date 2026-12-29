use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn sigint_persists_cancellation_and_cleans_up_the_native_child() {
    if cfg!(feature = "enforce") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let provider = root.path().join("provider.toml");
    let config = serde_json::json!({"provider": {"provider":"mock", "script":[
        {"tool":"bash", "args":{"command":"printf '%s' \"$$\" > child-pid; sleep 30"}}
    ]}});
    std::fs::write(&provider, toml::to_string(&config).unwrap()).unwrap();
    let state = root.path().join("session");
    let mut child = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args([
            "run",
            "--host",
            "--task",
            "wait",
            "--tools",
            "bash",
            "--provider",
        ])
        .arg(&provider)
        .arg("--session-dir")
        .arg(&state)
        .args(["--session-id", "cancel", "--request-id", "request"])
        .current_dir(root.path())
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(root.path().join("child-pid")) {
            if let Ok(pid) = text.parse::<u32>() {
                break pid;
            }
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "tool did not start: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert!(Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("CLI did not finish cancellation");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let report: bee::EpisodeTranscript = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)));
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    let mut store = bee::session::durable::store::Store::open(
        &state,
        bee::session::durable::SessionId("cancel".into()),
    )
    .unwrap();
    let inputs = store.submissions(0, 100).unwrap();
    assert!(inputs.iter().any(|input| input.input["kind"] == "Cancel"));
}

fn run(root: &Path, args: &[&str], input: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(args)
        .current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .env("XDG_STATE_HOME", root.join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
#[test]
fn a_repeated_headless_request_replays_and_keeps_the_same_receipt() {
    // Resuming a durable request in `bee repl` is the TUI's (`tui::tests`); it needs a terminal.
    if cfg!(feature = "enforce") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let provider = root.path().join("provider.toml");
    let provider_config = serde_json::json!({"provider": {"provider":"mock", "script":[
        {"tool":"bash", "args":{"command":"printf effect >> count"}},
        {"text":"finished"}
    ]}});
    std::fs::write(&provider, toml::to_string(&provider_config).unwrap()).unwrap();
    let state = root.path().join("session");
    let provider = provider.to_str().unwrap();
    let state = state.to_str().unwrap();
    let args = [
        "run",
        "--host",
        "--task",
        "investigate",
        "--system",
        "system",
        "--tools",
        "bash",
        "--provider",
        provider,
        "--session-dir",
        state,
        "--session-id",
        "fixture",
        "--request-id",
        "request",
    ];
    let first = run(root.path(), &args, "");
    assert!(
        first.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&first.stderr),
        String::from_utf8_lossy(&first.stdout)
    );
    let transcript: bee::EpisodeTranscript = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(transcript.status, bee::EpisodeStatus::Completed);
    let second = run(root.path(), &args, "");
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let repeated: bee::EpisodeTranscript = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(
        serde_json::to_value(&transcript.turns).unwrap(),
        serde_json::to_value(repeated.turns).unwrap()
    );
    assert_eq!(std::fs::read(root.path().join("count")).unwrap(), b"effect");
}

#[test]
fn explicit_tool_budget_is_reported_and_cannot_be_increased_by_replay() {
    if cfg!(feature = "enforce") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let provider = root.path().join("provider.toml");
    let config = serde_json::json!({"provider": {"provider":"mock", "script":[
        {"tool":"bash", "args":{"command":"printf effect > count"}}
    ]}});
    std::fs::write(&provider, toml::to_string(&config).unwrap()).unwrap();
    let state = root.path().join("session");
    let mut args = vec![
        "run",
        "--host",
        "--task",
        "task",
        "--tools",
        "bash",
        "--provider",
        provider.to_str().unwrap(),
        "--session-dir",
        state.to_str().unwrap(),
        "--session-id",
        "budget",
        "--request-id",
        "request",
        "--tool-call-limit",
        "0",
    ];
    for limit in ["0", "50"] {
        *args.last_mut().unwrap() = limit;
        let output = run(root.path(), &args, "");
        let report: bee::EpisodeTranscript = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
        assert_eq!(report.status, bee::EpisodeStatus::Timeout);
        let budget = report.durable_budget.unwrap();
        assert_eq!(budget.charged(bee::session::durable::WorkKind::Model), 1);
        assert_eq!(budget.charged(bee::session::durable::WorkKind::Tool), 0);
        assert!(!root.path().join("count").exists());
    }
}

#[test]
fn program_observes_committed_tools_and_replays_without_redelivery() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let provider = serde_json::json!({"provider":{"provider":"mock","script":[
        {"tool":"bash","args":{"command":"printf model >> count"}},{"text":"done"}
    ]}});
    std::fs::write(
        root.join("provider.toml"),
        toml::to_string(&provider).unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.join("program.toml"),
        include_str!("../crates/orchestrator/examples/session.toml"),
    )
    .unwrap();
    let state = root.join("session");
    let run_once = |args: &[&str]| {
        let mut all = vec![
            "run",
            "--host",
            "--tools",
            "bash",
            "--provider",
            "provider.toml",
            "--session-dir",
            state.to_str().unwrap(),
            "--session-id",
            "fixture",
            "--workflows",
            "program.toml",
        ];
        all.extend_from_slice(args);
        run(root, &all, "")
    };
    for args in [
        &["--task", "observe", "--request-id", "first"][..],
        &["--resume", "first"][..],
    ] {
        let output = run_once(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(root.join("count")).unwrap(), b"modelobserver");
    }
    let path = state.join(".session-events/journal.sqlite3");
    let db = bee_orchestrator::journal::Journal::open_read_only(&path).unwrap();
    assert_eq!(db.session_position("fixture").unwrap(), 4);
    assert_eq!(db.timeline(1).unwrap()["status"], "completed");
    assert_eq!(db.timeline(2).unwrap()["tool_calls"], 0);
    drop(db);
    let output = run(
        root,
        &["workflow", "result", path.to_str().unwrap(), "1"],
        "",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        "bash"
    );
    // Fail admission after the second assistant message is durable but before
    // the matching tool response reaches the workflow database.
    let fault = rusqlite::Connection::open(&path).unwrap();
    fault
        .execute_batch(
            "CREATE TRIGGER interrupt_delivery BEFORE UPDATE ON orch_sessions
        WHEN NEW.position=7 BEGIN SELECT RAISE(ABORT,'delivery interrupted'); END;",
        )
        .unwrap();
    let interrupted = run_once(&["--task", "again", "--request-id", "second"]);
    assert!(!interrupted.status.success());
    assert_eq!(
        std::fs::read(root.join("count")).unwrap(),
        b"modelobservermodel"
    );
    fault
        .execute_batch("DROP TRIGGER interrupt_delivery")
        .unwrap();
    drop(fault);
    for _ in 0..2 {
        let resumed = run_once(&["--resume", "second"]);
        assert!(
            resumed.status.success(),
            "{}",
            String::from_utf8_lossy(&resumed.stderr)
        );
        assert_eq!(
            std::fs::read(root.join("count")).unwrap(),
            b"modelobservermodelobserver"
        );
    }
    std::fs::rename(&path, root.join("lost")).unwrap();
    assert!(!run_once(&["--resume", "first"]).status.success());
    assert!(!path.exists());
    assert_eq!(
        std::fs::read(root.join("count")).unwrap(),
        b"modelobservermodelobserver"
    );
}

const CONTROLLERS: &str = include_str!("../crates/orchestrator/examples/control.toml");

fn controlled(
    root: &Path,
    program: &str,
    script: serde_json::Value,
    args: &[&str],
) -> bee::EpisodeTranscript {
    let provider = serde_json::json!({"provider":{"provider":"mock","script":script}});
    std::fs::write(
        root.join("provider.toml"),
        toml::to_string(&provider).unwrap(),
    )
    .unwrap();
    std::fs::write(root.join("control.toml"), program).unwrap();
    let state = root.join("session");
    let mut all = vec![
        "run",
        "--host",
        "--tools",
        "bash",
        "--provider",
        "provider.toml",
        "--session-dir",
        state.to_str().unwrap(),
        "--session-id",
        "control",
        "--workflows",
        "control.toml",
    ];
    all.extend_from_slice(args);
    let output = run(root, &all, "");
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)))
}

#[test]
fn controllers_gate_effects_before_charging_and_survive_replay() {
    use bee::session::durable::WorkKind;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let invoke = |args: &[&str]| {
        controlled(
            root,
            CONTROLLERS,
            serde_json::json!([{"tool":"bash","args":{"command":"printf bad >> forbidden"}},{"text":"done"}]),
            args,
        )
    };
    for args in [
        &["--task", "/status", "--request-id", "local"][..],
        &["--resume", "local"],
    ] {
        let report = invoke(args);
        assert_eq!(
            report.turns[0].assistant_text.as_deref(),
            Some("Workflow ready")
        );
        assert_eq!(report.durable_budget.unwrap().charged(WorkKind::Model), 0);
    }
    // Lose the decision receipt after the model committed its tool proposal.
    // Recovery must reuse both the model result and the existing controller run.
    let db =
        rusqlite::Connection::open(root.join("session/.session-events/journal.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_decision BEFORE UPDATE ON orch_runs
        WHEN OLD.id=3 BEGIN SELECT RAISE(ABORT,'failed decision commit'); END;",
    )
    .unwrap();
    let interrupted = invoke(&["--task", "try", "--request-id", "denied"]);
    assert!(
        matches!(interrupted.status, bee::EpisodeStatus::InfraError { .. }),
        "{:?}",
        interrupted.status
    );
    assert!(!root.join("forbidden").exists());
    db.execute_batch("DROP TRIGGER fail_decision").unwrap();
    drop(db);
    for _ in 0..2 {
        let args = &["--resume", "denied"];
        let report = invoke(args);
        assert!(
            matches!(&report.status,bee::EpisodeStatus::Terminated{detail} if detail=="Shell calls disabled"),
            "{:?}",
            report.status
        );
        assert!(report.turns[0].calls[0].not_run);
        let budget = report.durable_budget.unwrap();
        assert_eq!(budget.charged(WorkKind::Model), 1);
        assert_eq!(budget.charged(WorkKind::Tool), 0);
        assert!(!root.join("forbidden").exists());
    }
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("session/.session-events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(db.timeline(3).unwrap()["workflow"], "shell-policy");
    assert!(db.timeline(4).is_err());
}

#[test]
fn controllers_steer_reply_through_another_charged_turn() {
    let dir = tempfile::tempdir().unwrap();
    let program = format!(
        r#"{CONTROLLERS}
[[on]]
name="only-human"
origin="internal"
source="control"
topic="human::message"
[on.workflow]
tools=[]
max_calls=0
max_evaluations=1
source='return inputs.envelope.payload.text;'
[[on]]
name="only-note"
origin="internal"
source="control"
topic="workflow::note"
[on.workflow]
tools=[]
max_calls=0
max_evaluations=1
source='return inputs.envelope.payload.kind;'
"#
    );
    for args in [
        &["--task", "write", "--request-id", "draft"][..],
        &["--resume", "draft"],
    ] {
        let report = controlled(
            dir.path(),
            &program,
            serde_json::json!([{"text":"draft"},{"text":"final"}]),
            args,
        );
        assert_eq!(report.turns.len(), 2, "{:?}", report.status);
        assert_eq!(
            report.turns[1].notes[0].kind,
            bee::transcript::NoteKind::Workflow
        );
        assert_eq!(report.turns[1].assistant_text.as_deref(), Some("final"));
        assert_eq!(
            report
                .durable_budget
                .unwrap()
                .charged(bee::session::durable::WorkKind::Model),
            2
        );
    }
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &dir.path().join("session/.session-events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(db.timeline(5).unwrap()["workflow"], "only-human");
    assert_eq!(db.timeline(6).unwrap()["workflow"], "only-note");
    assert!(db.timeline(7).is_err());
}

#[test]
fn controllers_fail_closed_on_unauthorized_actions() {
    for script in [
        "return {action:'continue',tools:['bash']};",
        "return {action:'steer',text:'again'};",
        "return await tools.bash({command:'touch forbidden'});",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let program = format!("[[before]]\nname='guard'\neffect='model'\nscript=\"{script}\"\n");
        let report = controlled(
            dir.path(),
            &program,
            serde_json::json!([{"text":"forbidden"}]),
            &["--task", "test", "--request-id", "invalid"],
        );
        assert!(
            matches!(report.status, bee::EpisodeStatus::Terminated { .. }),
            "{:?}",
            report.status
        );
        assert!(report.turns.is_empty());
        assert!(!dir.path().join("forbidden").exists());
    }
}

#[test]
fn versioned_session_keeps_a_retired_observer_until_its_signal_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let provider = serde_json::json!({"provider":{"provider":"mock","script":[{"text":"done"}]}});
    std::fs::write(
        root.join("provider.toml"),
        toml::to_string(&provider).unwrap(),
    )
    .unwrap();
    let state = root.join("session");
    let submit = |version: u32, task: &str| {
        let (topic, signals, source) = if version == 1 {
            (
                "assistant::message",
                r#"["human::message"]"#,
                r#"await tools.wait_for_event({topic:"human::message"}); return 1;"#,
            )
        } else {
            ("assistant::message", "[]", "return 2;")
        };
        std::fs::write(
            root.join("program.toml"),
            format!(
                r#"
version={version}
[[on]]
name="observe"
origin="internal"
source="fixture"
topic="{topic}"
signals={signals}
[on.workflow]
source='{source}'
tools=[]
max_calls=1
max_evaluations=2
"#
            ),
        )
        .unwrap();
        run(
            root,
            &[
                "run",
                "--host",
                "--tools",
                "bash",
                "--provider",
                "provider.toml",
                "--session-dir",
                state.to_str().unwrap(),
                "--session-id",
                "fixture",
                "--workflows",
                "program.toml",
                "--task",
                task,
                "--request-id",
                task,
            ],
            "",
        )
    };
    for (version, task) in [(1, "first"), (2, "second")] {
        let out = submit(version, task);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let db = bee_orchestrator::journal::Journal::open_read_only(
            &state.join(".session-events/journal.sqlite3"),
        )
        .unwrap();
        if version == 1 {
            assert_eq!(db.timeline(1).unwrap()["status"], "waiting");
        } else {
            assert_eq!(db.timeline(1).unwrap()["status"], "completed");
            assert_eq!(db.inspect(1).unwrap().version(), 1);
            assert_eq!(db.timeline(2).unwrap()["version"], 2);
        }
    }
    assert!(!submit(1, "third").status.success());
}
