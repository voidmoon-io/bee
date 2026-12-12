//! harness-factory 04 — the lesson writer after an episode, and injection into the next one.
//!
//! Offline: a `MockModel` plays both the episode's agent and the lesson writer, against a fixture
//! repository whose probe fires on one commit and is fixed on a later one. Host sandbox.
//!
//! Run with `cargo test --test lesson_injection --features repro`.

#![cfg(feature = "repro")]

use std::path::{Path, PathBuf};
use std::process::Command;

use bee::episode::{run_episode_with, EpisodeOptions};
use bee::lessons::{self, Ledger, State, WRITER_INSTRUCTIONS, WRITER_TOOLS};
use bee::provider::mock_model::MockModel;
use bee::provider::{Message, ToolCall, Turn};
use bee::scenario::Scenario;
use bee::security::{LessonsConfig, ReproductionProfile, SecurityConfig};
use bee::transcript::{EpisodeTranscript, NoteKind};
use serde_json::json;

const VULNERABLE: &str =
    "read -r value\nif [ \"$value\" = positive ]; then printf SIGNAL; fi\nexit 0\n";
const FIXED: &str = "read -r value\nexit 0\n";

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().into()
}

fn commit(repo: &Path, file: &str, body: &str) -> String {
    std::fs::write(repo.join(file), body).unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "--quiet", "-m", "fixture"]);
    git(repo, &["rev-parse", "HEAD"])
}

fn call(name: &str, arguments: serde_json::Value) -> Turn {
    Turn::calls(vec![ToolCall {
        id: format!("{name}-1"),
        name: name.into(),
        arguments,
        signature: None,
    }])
}

/// The receipt id bee put at the top of the last tool result.
fn last_receipt(messages: &[Message]) -> String {
    let content = messages
        .iter()
        .rev()
        .find_map(|m| match m {
            Message::ToolResult { content, .. } => Some(content.clone()),
            _ => None,
        })
        .expect("a tool result");
    let start = content.find("[Bee receipt: ").expect("a receipt") + "[Bee receipt: ".len();
    content[start..].split(';').next().unwrap().to_string()
}

fn results(messages: &[Message]) -> usize {
    messages
        .iter()
        .filter(|m| matches!(m, Message::ToolResult { .. }))
        .count()
}

/// The agent pins the repository, runs the experiment, and stops. As the lesson writer it
/// proposes one lesson citing the first report it was given, then finishes.
fn agent(repo: PathBuf, head: String) -> MockModel {
    MockModel::from_fn(move |convo| {
        if convo.system == WRITER_INSTRUCTIONS {
            if results(&convo.messages) > 0 {
                return call(
                    "finish",
                    json!({"outcome":"completed","summary":"proposed one lesson"}),
                );
            }
            let Message::User { text, .. } = &convo.messages[0] else {
                panic!("the writer's task comes first")
            };
            let report = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("- "))
                .expect("a report id")
                .to_string();
            return call(
                "lesson_propose",
                json!({"kind":"fact","text":"target.sh prints SIGNAL for the input `positive`","check":report}),
            );
        }
        match results(&convo.messages) {
            0 => call(
                "source_pin",
                json!({"repository": repo.display().to_string(), "commit": head}),
            ),
            1 => call(
                "repro_run",
                json!({"profile":"fixture","input":"positive\n","control_input":"control\n",
                       "stdout_contains":"SIGNAL","repetitions":2,
                       "snapshot": last_receipt(&convo.messages)}),
            ),
            _ => Turn::text("done"),
        }
    })
}

fn scenario(findings: &Path) -> Scenario {
    Scenario {
        id: "lessons-ep".into(),
        policy_path: "/dev/null".into(),
        system_prompt: "You are a test agent.".into(),
        task: "investigate target.sh".into(),
        turn_limit: 6,
        timeout_secs: 60,
        tools: vec!["source_pin".into(), "repro_run".into()],
        mode: Default::default(),
        finish: false,
        workdir: Default::default(),
        mcp: Default::default(),
        skills: vec![],
        ceiling_policy_path: None,
        security: SecurityConfig {
            findings_dir: Some(findings.to_path_buf()),
            reproductions: [(
                "fixture".to_string(),
                ReproductionProfile {
                    program: "/bin/sh".into(),
                    args: vec!["target.sh".into()],
                    timeout_secs: 2,
                    max_repetitions: 3,
                },
            )]
            .into(),
            ..Default::default()
        },
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
    }
}

async fn episode(
    model: &MockModel,
    findings: &Path,
    repo: &Path,
    lessons: LessonsConfig,
) -> EpisodeTranscript {
    let lessons = LessonsConfig {
        repository: Some(repo.to_path_buf()),
        ..lessons
    };
    run_episode_with(
        model,
        &scenario(findings),
        None,
        None,
        EpisodeOptions {
            lessons,
            source_worker: Some(env!("CARGO_BIN_EXE_bee").into()),
            ..Default::default()
        },
    )
    .await
}

fn lessons_note(t: &EpisodeTranscript) -> Option<String> {
    t.turns
        .first()?
        .notes
        .iter()
        .find(|n| n.kind == NoteKind::Lessons)
        .map(|n| n.text.clone())
}

#[tokio::test]
async fn a_lesson_admitted_in_one_episode_is_injected_into_the_next_until_its_recheck_fails() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "--quiet"]);
    let head = commit(repo.path(), "target.sh", VULNERABLE);
    let state = tempfile::tempdir().unwrap();
    let findings = state.path().join("findings");
    let ledger = Ledger::resolve(Some(&findings));
    let quiet = || MockModel::scripted(vec![Turn::text("done")]);

    // Episode 1 runs the experiment; the writer after it admits a lesson from the report.
    let t1 = episode(
        &agent(repo.path().to_path_buf(), head.clone()),
        &findings,
        repo.path(),
        LessonsConfig {
            write: Some(true),
            ..Default::default()
        },
    )
    .await;
    assert!(
        t1.turns
            .iter()
            .flat_map(|t| &t.calls)
            .any(|c| c.call.name == "repro_run" && !c.result.is_error),
        "{t1:#?}"
    );
    assert!(lessons_note(&t1).is_none(), "nothing to inject yet");
    let writer = t1
        .lessons
        .as_ref()
        .and_then(|l| l.writer.as_ref())
        .expect("the writer ran");
    assert_eq!(writer.transcript.scenario_id, "lesson-writer");
    assert_eq!(writer.reports.len(), 1);
    assert_eq!(writer.admitted.len(), 1, "{:#?}", writer.transcript);
    for call in writer.transcript.turns.iter().flat_map(|t| &t.calls) {
        assert!(["lesson_propose", "finish"].contains(&call.call.name.as_str()));
    }
    let id = writer.admitted[0].clone();
    assert_eq!(ledger.fold().unwrap().get(&id).unwrap().state, State::Alive);

    // Episode 2, same repository and commit: injected before the first turn, no recheck needed.
    let t2 = episode(&quiet(), &findings, repo.path(), LessonsConfig::default()).await;
    let note = lessons_note(&t2).expect("lessons injected");
    assert!(note.contains(&format!("lesson {id}")), "{note}");
    assert!(note.contains("proven"), "{note}");
    assert!(note.contains("harness data"), "{note}");
    let rec = t2.lessons.as_ref().unwrap();
    assert!(rec.injected[0].verified && !rec.injected[0].rechecked);
    assert!(rec.writer.is_none(), "the writer is off by default");

    // Episode 3, a new commit but no rechecks allowed: injected, marked unverified.
    commit(repo.path(), "README", "notes\n");
    let t3 = episode(
        &quiet(),
        &findings,
        repo.path(),
        LessonsConfig {
            recheck_max: Some(0),
            ..Default::default()
        },
    )
    .await;
    let note = lessons_note(&t3).expect("lessons injected");
    assert!(note.contains("unverified since"), "{note}");

    // Episode 4, after the fix: the recheck no longer fires, so the lesson dies and is not shown.
    commit(repo.path(), "target.sh", FIXED);
    let t4 = episode(&quiet(), &findings, repo.path(), LessonsConfig::default()).await;
    assert!(
        lessons_note(&t4).is_none(),
        "a dead lesson is never injected"
    );
    let rec = t4.lessons.as_ref().unwrap();
    assert!(rec.injected.is_empty());
    assert_eq!(rec.died.len(), 1);
    assert_eq!(rec.died[0].id, id);
    assert!(matches!(
        ledger.fold().unwrap().get(&id).unwrap().state,
        State::Dead { .. }
    ));

    // And stays out of every later episode, with nothing left to recheck.
    let t5 = episode(&quiet(), &findings, repo.path(), LessonsConfig::default()).await;
    assert!(lessons_note(&t5).is_none());
}

#[test]
fn the_writer_scenario_has_no_skills_and_no_transcript() {
    let reports = vec!["sha256:aa".to_string()];
    let checkpoints = vec!["sha256:bb".to_string()];
    let s = lessons::writer_scenario(
        &reports,
        &checkpoints,
        &lessons::resolve(&Default::default()),
    );
    assert!(s.skills.is_empty(), "no skills");
    assert_eq!(
        s.system_prompt, WRITER_INSTRUCTIONS,
        "its own instructions, not the agent's"
    );
    let mut expected: Vec<String> = WRITER_TOOLS.iter().map(|t| t.to_string()).collect();
    expected.push("finish".into());
    assert_eq!(s.tools, expected);
    // No tool that could read the transcript or the workspace.
    for t in &s.tools {
        assert!(
            ["receipt_get", "lesson_propose", "finish"].contains(&t.as_str()),
            "{t}"
        );
    }
    // Its task is the receipt ids, and nothing else.
    assert_eq!(
        s.task,
        "Reproduction reports:\n  - sha256:aa\nCheckpoints:\n  - sha256:bb"
    );
    assert!(s.ceiling_policy_path.is_none());
    assert!(!s.mcp.enabled);
}
