//! Native delegation through the durable driver. Only the model is scripted.
use bee::delegate::Delegation;
use bee::provider::{mock_model::MockModel, ToolCall, Turn};
use bee::session::driver::{Observer, RunBinding, Session};
use bee::session::durable::{Commit, Phase, SessionId, WorkKind};
use bee::tools::{ToolDeps, ToolRegistry};
use bee::{EpisodeStatus, EpisodeTranscript, LoopOptions, Sandbox, Scenario, SkillRegistry};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command, sync::Arc};

struct CrashAfterShell;
impl Observer for CrashAfterShell {
    fn committed(&self, commit: &Commit) {
        if commit
            .snapshot
            .operations()
            .values()
            .any(|op| op.spec.name == "bash" && matches!(op.phase, Phase::Completed { .. }))
        {
            std::process::exit(77);
        }
    }
}

fn call(name: &str, arguments: Value) -> Turn {
    Turn::calls(vec![ToolCall {
        id: name.into(),
        name: name.into(),
        arguments,
        signature: None,
    }])
}

async fn run(
    root: &Path,
    resume: bool,
    turns: u32,
    controlled: bool,
    observer: Option<Arc<dyn Observer>>,
) -> EpisodeTranscript {
    let skills = root.join("skills");
    for (name, tools) in [("outer", "[task, bash]"), ("inner", "[bash]")] {
        let dir = skills.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), format!(
            "---\nname: {name}\nkind: agent\ndescription: {name}\ntools: {tools}\nturn-limit: 4\n---\nGo.\n"
        )).unwrap();
    }
    let agents = Arc::new(SkillRegistry::discover(&[skills]));
    let mut delegation = Delegation::new(agents.clone(), None).with_unscoped_host(true);
    delegation.max_depth = 2;
    let mut registry = ToolRegistry::with_deps(Arc::new(ToolDeps {
        agents: Some(agents),
        ..Default::default()
    }));
    registry.register("task").unwrap();
    registry.register("bash").unwrap();
    let clock: Option<bee::session::driver::Clock> = root.join("expired").exists().then(|| {
        Arc::new(|| bee::session::driver::now_ms() + 60_000) as bee::session::driver::Clock
    });
    let session = Session::open_with_clock(
        root.join("journal"),
        SessionId("nested".into()),
        "test".into(),
        None,
        observer,
        clock,
    )
    .await
    .unwrap();
    if controlled {
        session
            .install_program(
                toml::from_str(include_str!("../crates/orchestrator/examples/control.toml"))
                    .unwrap(),
            )
            .await
            .unwrap();
    }
    session.bind_tools(&mut registry);
    let options = LoopOptions {
        delegation: Some(delegation),
        durable: Some(RunBinding {
            session,
            request_id: "request".into(),
            resume,
            tool_call_limit: 5,
        }),
        ..Default::default()
    };
    let scenario: Scenario = serde_json::from_value(json!({
        "id":"nested","policy_path":"/dev/null","system_prompt":"system","task":"delegate",
        "tools":["task","bash"],"finish":false,"turn_limit":turns,"timeout_secs":30
    }))
    .unwrap();
    let mut sandbox = Sandbox::host(vec![]);
    sandbox.set_cwd(Some(root.to_owned()));
    let mut script = Vec::new();
    if !resume {
        script.extend([
            call("task", json!({"agent":"outer","prompt":"delegate further"})),
            call("task", json!({"agent":"inner","prompt":"write once"})),
            call("bash", json!({"command":"printf effect >> count"})),
        ]);
    }
    // A stopped inner agent never consumes a model reply to finish.
    if !controlled {
        script.push(call(
            "finish",
            json!({"outcome":"completed","summary":"inner done"}),
        ));
    }
    script.extend([
        call(
            "finish",
            json!({"outcome":"completed","summary":"outer done"}),
        ),
        Turn::text("parent done"),
    ]);
    for turn in &mut script {
        turn.usage = Some(bee::provider::Usage {
            input_tokens: 10,
            ..Default::default()
        });
    }
    bee::run_loop(
        &MockModel::scripted(script),
        &scenario,
        &mut registry,
        &mut sandbox,
        &options,
    )
    .await
}

#[tokio::test]
async fn nested_effect_and_charges_survive_process_death_and_replay() {
    const ROOT: &str = "BEE_NESTED_CRASH_ROOT";
    if let Some(root) = std::env::var_os(ROOT) {
        let report = run(
            Path::new(&root),
            false,
            6,
            false,
            Some(Arc::new(CrashAfterShell)),
        )
        .await;
        panic!("missed crash boundary: {report:?}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "durable_delegation::nested_effect_and_charges_survive_process_death_and_replay",
            "--nocapture",
        ])
        .env(ROOT, root)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(77));
    assert_eq!(fs::read(root.join("count")).unwrap(), b"effect");
    // A missing child must not be mistaken for a new delegation. Use the
    // read-only timeline to locate it, as an operator would after a crash.
    let journal = root.join("journal");
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["workflow", "timeline", "--session"])
        .arg(journal.join("session.sqlite3"))
        .arg("nested")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let timeline: Value = serde_json::from_slice(&output.stdout).unwrap();
    let child_id = timeline["steps"][1]["child_session"].as_str().unwrap();
    let child = journal.join(format!("child-{child_id}"));
    let saved = root.join("saved-child");
    fs::rename(&child, &saved).unwrap();
    let refused = run(root, true, 6, false, None).await;
    assert!(!matches!(refused.status, EpisodeStatus::Completed));
    assert!(!child.exists());
    assert_eq!(fs::read(root.join("count")).unwrap(), b"effect");
    fs::rename(saved, child).unwrap();
    let recovered = run(root, true, 6, false, None).await;
    assert!(
        matches!(recovered.status, EpisodeStatus::Completed),
        "{recovered:?}"
    );
    let task = &recovered.turns[0].calls[0].result;
    assert!(
        !task.is_error && task.content.contains("outer done"),
        "{task:?}"
    );
    assert_eq!(
        recovered.turns[1].assistant_text.as_deref(),
        Some("parent done")
    );
    let budget = recovered.durable_budget.as_ref().unwrap();
    assert_eq!(budget.charged(WorkKind::Model), 6);
    assert_eq!(budget.charged(WorkKind::Tool), 5);
    assert_eq!(budget.known_usage().unwrap().unwrap().input_tokens, 60);
    assert_eq!(budget.unresolved(), 0);
    let replay = run(root, true, 6, false, None).await;
    assert_eq!(replay.durable_budget, recovered.durable_budget);
    assert_eq!(
        serde_json::to_value(replay.turns).unwrap(),
        serde_json::to_value(recovered.turns).unwrap()
    );
    assert_eq!(fs::read(root.join("count")).unwrap(), b"effect");
}

#[tokio::test]
async fn grandchild_cannot_spend_exhausted_parent_turns() {
    let tmp = tempfile::tempdir().unwrap();
    let report = run(tmp.path(), false, 2, false, None).await;
    assert!(
        matches!(report.status, EpisodeStatus::Timeout),
        "{report:?}"
    );
    let budget = report.durable_budget.unwrap();
    assert_eq!(budget.charged(WorkKind::Model), 2);
    assert_eq!(budget.charged(WorkKind::Tool), 2);
    assert!(!tmp.path().join("count").exists());
}

#[tokio::test]
async fn controller_reaches_grandchild_and_blocks_its_shell() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    for resume in [false, true] {
        let report = run(root, resume, 6, true, None).await;
        assert!(!root.join("count").exists(), "{report:?}");
        let budget = report.durable_budget.as_ref().unwrap();
        assert_eq!(budget.charged(WorkKind::Tool), 3, "{report:?}");
    }
    let child = |path: &Path| {
        fs::read_dir(path)
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().starts_with("child-"))
            .unwrap()
            .path()
    };
    let inner = child(&child(&root.join("journal")));
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &inner.join(".session-events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(db.timeline(2).unwrap()["workflow"], "shell-policy");
}

#[tokio::test]
async fn committed_child_report_survives_parent_expiry_before_worker_seal() {
    struct CrashAfterReport;
    impl Observer for CrashAfterReport {
        fn committed(&self, commit: &Commit) {
            if commit
                .snapshot
                .driver()
                .is_some_and(|v| v["finished"]["child"].to_string().contains("outer done"))
            {
                std::process::exit(78);
            }
        }
    }
    const ROOT: &str = "BEE_TEST_CRASH_AFTER_REPORT";
    if let Some(root) = std::env::var_os(ROOT) {
        let report = run(
            Path::new(&root),
            false,
            6,
            false,
            Some(Arc::new(CrashAfterReport)),
        )
        .await;
        panic!("missed child completion: {report:?}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "durable_delegation::committed_child_report_survives_parent_expiry_before_worker_seal",
            "--nocapture",
        ])
        .env(ROOT, root)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(78));
    fs::write(root.join("expired"), "").unwrap();
    let report = run(root, true, 6, false, None).await;
    assert!(
        report
            .turns
            .iter()
            .flat_map(|t| &t.calls)
            .any(|c| c.result.content.contains("outer done")),
        "{report:?}"
    );
    assert_eq!(fs::read(root.join("count")).unwrap(), b"effect");
    assert_eq!(report.durable_budget.unwrap().charged(WorkKind::Model), 5);
}
