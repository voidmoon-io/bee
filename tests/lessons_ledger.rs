//! harness-factory 03 — the lessons ledger: admitted by code, killed by code.
//!
//! Every check here runs a real reproduction against a fixture repository with two commits: one
//! where the probe fires the signal on the positive input, and a later "fixed" one where it no
//! longer does. The model's part is only ever text and receipt ids.
//!
//! Run with `cargo test --test lessons_ledger --features repro`.

use std::path::Path;
use std::process::Command;

use bee::evidence::EvidenceStore;
use bee::lessons::{self, Kind, Ledger, LessonEvent, Proposal, Scope, State};
use bee::provider::ToolCall;
use bee::reproduction::Decision;
use bee::source::{query, Request, SourcePin};
use bee::tools::{lesson::LessonTool, registry_for, repro::ReproRun, ToolResult};
use bee::Sandbox;
use serde_json::{json, Value};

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

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: "fixture".into(),
        name: name.into(),
        arguments,
        signature: None,
    }
}

struct Fixture {
    repo: tempfile::TempDir,
    _state: tempfile::TempDir,
    store: EvidenceStore,
    ledger: Ledger,
    registry: bee::ToolRegistry,
}

impl Fixture {
    fn new() -> Self {
        let repo = tempfile::tempdir().unwrap();
        git(repo.path(), &["init", "--quiet"]);
        let state = tempfile::tempdir().unwrap();
        let store = EvidenceStore::new(state.path().join("evidence"), "lessons-fixture");
        let ledger = Ledger::at(state.path().join("lessons"));
        let profiles: std::collections::BTreeMap<_, _> = [(
            "fixture".to_string(),
            bee::security::ReproductionProfile {
                program: "/bin/sh".into(),
                args: vec!["target.sh".into()],
                timeout_secs: 2,
                max_repetitions: 3,
            },
        )]
        .into();
        let worker = std::path::PathBuf::from(env!("CARGO_BIN_EXE_bee"));
        let mut registry = registry_for(&["repro_run".into()], None);
        registry.enable_evidence(store.clone());
        registry.insert(Box::new(ReproRun {
            profiles: profiles.clone(),
            evidence: Some(store.clone()),
            source_worker: Some(worker.clone()),
        }));
        for name in ["lesson_propose", "lesson_recheck", "lesson_contradict"] {
            registry.insert(Box::new(LessonTool::new(
                name,
                Some(ledger.clone()),
                Some(store.clone()),
                profiles.clone(),
                Some(worker.clone()),
            )));
        }
        Fixture {
            repo,
            _state: state,
            store,
            ledger,
            registry,
        }
    }

    /// Commit `source` as `target.sh` and return a `source_pin` receipt for it.
    fn commit(&self, source: &str) -> String {
        std::fs::write(self.repo.path().join("target.sh"), source).unwrap();
        git(self.repo.path(), &["add", "."]);
        git(self.repo.path(), &["commit", "--quiet", "-m", "fixture"]);
        let pin: SourcePin = serde_json::from_value(
            query(Request::Pin {
                repository: self.repo.path().display().to_string(),
                commit: git(self.repo.path(), &["rev-parse", "HEAD"]),
            })
            .unwrap(),
        )
        .unwrap();
        self.store
            .record(
                &call("source_pin", json!({})),
                &ToolResult::ok(serde_json::to_string(&pin).unwrap()),
            )
            .unwrap()
    }

    async fn run(&self, name: &str, arguments: Value) -> ToolResult {
        self.registry
            .execute(&call(name, arguments), &Sandbox::host(vec![]))
            .await
    }

    /// Run the fixture plan on `snapshot` and return the repro_run receipt id.
    async fn repro(&self, snapshot: &str, control_input: &str) -> String {
        let result = self
            .run(
                "repro_run",
                json!({"profile":"fixture","input":"positive\n","control_input":control_input,
                       "stdout_contains":"SIGNAL","repetitions":2,"snapshot":snapshot}),
            )
            .await;
        assert!(!result.is_error, "{}", result.content);
        result.receipt_id.unwrap()
    }

    async fn propose(&self, kind: &str, check: &str) -> ToolResult {
        self.run(
            "lesson_propose",
            json!({"kind": kind, "text": "target.sh echoes SIGNAL for the input `positive`", "check": check}),
        )
        .await
    }

    fn only(&self) -> lessons::Lesson {
        let view = self.ledger.fold().unwrap();
        assert_eq!(view.lessons.len(), 1, "{view:?}");
        view.lessons[0].clone()
    }
}

#[tokio::test]
async fn a_proposal_citing_a_report_whose_control_fired_is_refused() {
    let f = Fixture::new();
    let snapshot = f.commit(VULNERABLE);
    // `read -r` strips the trailing blank, so the control reads `positive` and fires too.
    let check = f.repro(&snapshot, "positive \n").await;
    let result = f.propose("fact", &check).await;
    assert!(result.is_error, "{}", result.content);
    assert!(
        result.content.contains("not-reproduced") || result.content.contains("control"),
        "{}",
        result.content
    );
    assert!(
        f.ledger.fold().unwrap().lessons.is_empty(),
        "nothing was written"
    );
    // Nor can a `tried` lesson lean on an experiment whose control fired.
    let result = f.propose("tried", &check).await;
    assert!(result.is_error);
    assert!(
        result.content.contains("control fired"),
        "{}",
        result.content
    );
}

#[tokio::test]
async fn a_proposal_citing_a_clean_report_is_admitted() {
    let f = Fixture::new();
    let snapshot = f.commit(VULNERABLE);
    let check = f.repro(&snapshot, "control\n").await;
    let result = f.propose("fact", &check).await;
    assert!(!result.is_error, "{}", result.content);
    let lesson = f.only();
    assert_eq!(lesson.state, State::Alive);
    assert_eq!(lesson.kind, Kind::Fact);
    assert_eq!(lesson.check, check);
    assert_eq!(lesson.expected, Decision::Reproduced);
    assert_eq!(
        lesson.scope.repository,
        std::fs::canonicalize(f.repo.path())
            .unwrap()
            .display()
            .to_string()
    );
    assert_eq!(
        lesson.last_proven_commit,
        git(f.repo.path(), &["rev-parse", "HEAD"])
    );
    // A `tried` lesson may not cite a report that reproduced.
    assert!(f.propose("tried", &check).await.is_error);
    // Proposing it again names the same lesson; the first admission stands.
    assert!(!f.propose("fact", &check).await.is_error);
    assert_eq!(f.ledger.fold().unwrap().lessons.len(), 1);
}

#[tokio::test]
async fn proposals_without_a_receipt_or_a_snapshot_are_refused() {
    let f = Fixture::new();
    let missing = format!("sha256:{}", "0".repeat(64));
    assert!(f.propose("fact", &missing).await.is_error);
    // A report on unpinned source names no target to scope the lesson to.
    let result = f
        .run(
            "repro_run",
            json!({"profile":"fixture","input":"positive\n","control_input":"control\n",
                   "stdout_contains":"SIGNAL","repetitions":2}),
        )
        .await;
    let result = f.propose("fact", &result.receipt_id.unwrap()).await;
    assert!(result.is_error);
    assert!(result.content.contains("snapshot"), "{}", result.content);
    assert!(f.ledger.fold().unwrap().lessons.is_empty());
}

#[tokio::test]
async fn a_recheck_whose_positive_no_longer_fires_kills_the_lesson() {
    let f = Fixture::new();
    let snapshot = f.commit(VULNERABLE);
    let check = f.repro(&snapshot, "control\n").await;
    assert!(!f.propose("fact", &check).await.is_error);
    let id = f.only().id;

    // Same commit: the check gives its decision again.
    let result = f.run("lesson_recheck", json!({"id": id})).await;
    assert!(!result.is_error, "{}", result.content);
    assert!(result.content.contains("alive"), "{}", result.content);
    assert_eq!(f.only().state, State::Alive);

    // The bug is fixed on the next commit; HEAD now names it.
    f.commit(FIXED);
    let result = f.run("lesson_recheck", json!({"id": id})).await;
    assert!(!result.is_error, "{}", result.content);
    let lesson = f.only();
    let State::Dead {
        reason, receipt_id, ..
    } = &lesson.state
    else {
        panic!("expected dead, got {:?}", lesson.state);
    };
    assert!(reason.contains("not-reproduced"), "{reason}");
    // The killing recheck is itself a receipt: a repro_run on the fixed commit.
    let receipt = f.store.get(receipt_id.as_ref().unwrap()).unwrap();
    assert_eq!(receipt.tool, "repro_run");
    // Dead stays dead, and is never rechecked back to life.
    assert!(f.run("lesson_recheck", json!({"id": id})).await.is_error);
    assert!(f
        .ledger
        .fold()
        .unwrap()
        .living(&lesson.scope.repository)
        .is_empty());
}

#[tokio::test]
async fn a_tried_lesson_cites_a_failed_approach_and_dies_when_it_starts_working() {
    let f = Fixture::new();
    let snapshot = f.commit(FIXED);
    let check = f.repro(&snapshot, "control\n").await;
    let result = f.propose("tried", &check).await;
    assert!(!result.is_error, "{}", result.content);
    assert_eq!(f.only().expected, Decision::NotReproduced);
    // A `fact` may not cite the failed experiment.
    assert!(f.propose("fact", &check).await.is_error);

    f.commit(VULNERABLE);
    let id = f.only().id;
    f.run("lesson_recheck", json!({"id": id})).await;
    assert!(matches!(f.only().state, State::Dead { .. }));
}

#[tokio::test]
async fn a_contradiction_alone_never_kills_a_lesson() {
    let f = Fixture::new();
    let snapshot = f.commit(VULNERABLE);
    let check = f.repro(&snapshot, "control\n").await;
    assert!(!f.propose("fact", &check).await.is_error);
    let id = f.only().id;

    // The library half: contradicting marks suspect, however many times, and never dead.
    for _ in 0..3 {
        let lesson = lessons::contradict(&f.ledger, &f.store, &id, &snapshot).unwrap();
        assert!(
            matches!(lesson.state, State::Suspect { .. }),
            "{:?}",
            lesson.state
        );
    }
    // A receipt that does not exist is not a contradiction.
    let missing = format!("sha256:{}", "1".repeat(64));
    assert!(lessons::contradict(&f.ledger, &f.store, &id, &missing).is_err());

    // The tool half: the contradiction is followed by a recheck, which decides. The check still
    // holds on this commit, so the lesson is alive again.
    let result = f
        .run(
            "lesson_contradict",
            json!({"id": id, "receipt_id": snapshot}),
        )
        .await;
    assert!(!result.is_error, "{}", result.content);
    assert!(
        result.content.contains("marked suspect"),
        "{}",
        result.content
    );
    assert_eq!(f.only().state, State::Alive);

    // When the recheck cannot run, the lesson stays suspect: still not dead.
    let unrunnable = LessonTool::new(
        "lesson_contradict",
        Some(f.ledger.clone()),
        Some(f.store.clone()),
        Default::default(),
        Some(env!("CARGO_BIN_EXE_bee").into()),
    );
    let result = bee::tools::Tool::call(
        &unrunnable,
        json!({"id": id, "receipt_id": snapshot}),
        &Sandbox::host(vec![]),
    )
    .await;
    assert!(
        result.content.contains("inconclusive"),
        "{}",
        result.content
    );
    assert!(matches!(f.only().state, State::Suspect { .. }));
}

#[test]
fn no_lesson_tool_takes_a_state() {
    let f = Fixture::new();
    for schema in f.registry.schemas() {
        if !schema.name.starts_with("lesson_") {
            continue;
        }
        let props = schema.parameters["properties"].as_object().unwrap();
        assert!(
            !props.contains_key("state"),
            "{} takes a state",
            schema.name
        );
        assert_eq!(schema.parameters["additionalProperties"], json!(false));
    }
    // An argument that tries anyway is refused, not ignored.
    let err = serde_json::from_value::<Proposal>(
        json!({"kind":"fact","text":"t","check":"c","state":"alive"}),
    );
    assert!(err.is_err());
}

fn admitted(n: usize) -> LessonEvent {
    LessonEvent::Admitted {
        id: format!("{n:016x}"),
        scope: Scope {
            repository: "/repo".into(),
        },
        kind: Kind::Fact,
        text: format!("lesson {n}"),
        check: format!("sha256:{n:064x}"),
        expected: Decision::Reproduced,
        commit: "c".repeat(40),
        dependencies: Vec::new(),
        at: time::OffsetDateTime::UNIX_EPOCH,
    }
}

#[test]
fn folding_twice_gives_the_same_view_and_the_log_is_the_state() {
    let tmp = tempfile::tempdir().unwrap();
    let led = Ledger::at(tmp.path().join("lessons"));
    for n in 0..5 {
        led.append(&admitted(n)).unwrap();
    }
    led.append(&LessonEvent::Contradicted {
        id: format!("{:016x}", 1),
        receipt_id: "sha256:r".into(),
        at: time::OffsetDateTime::UNIX_EPOCH,
    })
    .unwrap();
    led.append(&LessonEvent::Killed {
        id: format!("{:016x}", 2),
        reason: "r".into(),
        receipt_id: None,
        at: time::OffsetDateTime::UNIX_EPOCH,
    })
    .unwrap();
    let once = serde_json::to_value(led.fold().unwrap()).unwrap();
    let twice = serde_json::to_value(led.fold().unwrap()).unwrap();
    assert_eq!(once, twice);
    // The published view is the same fold.
    let published: Value =
        serde_json::from_slice(&std::fs::read(led.view_path()).unwrap()).unwrap();
    assert_eq!(published, once);

    // Copying the log and folding it elsewhere gives the same view: the file is the state.
    let copy = tempfile::tempdir().unwrap();
    let copied = Ledger::at(copy.path().join("lessons"));
    copied.ensure_dir().unwrap();
    std::fs::copy(led.log_path(), copied.log_path()).unwrap();
    assert_eq!(serde_json::to_value(copied.fold().unwrap()).unwrap(), once);
}

#[test]
fn concurrent_writers_lose_no_events() {
    let tmp = tempfile::tempdir().unwrap();
    let led = Ledger::at(tmp.path().join("lessons"));
    led.ensure_dir().unwrap();
    const WRITERS: usize = 8;
    const EACH: usize = 25;
    std::thread::scope(|scope| {
        for w in 0..WRITERS {
            let led = &led;
            scope.spawn(move || {
                for i in 0..EACH {
                    led.append(&admitted(w * EACH + i)).expect("append");
                }
            });
        }
    });
    let raw = std::fs::read_to_string(led.log_path()).unwrap();
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), WRITERS * EACH, "no event may be lost");
    for (n, line) in lines.iter().enumerate() {
        serde_json::from_str::<LessonEvent>(line)
            .unwrap_or_else(|e| panic!("line {n} did not survive intact: {e}\n{line}"));
    }
    let view = led.fold().unwrap();
    assert_eq!(view.lessons.len(), WRITERS * EACH);
    assert_eq!(view.skipped, 0);
}

#[test]
fn an_unreadable_event_is_counted_not_fatal() {
    let tmp = tempfile::tempdir().unwrap();
    let led = Ledger::at(tmp.path().join("lessons"));
    led.append(&admitted(0)).unwrap();
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(led.log_path())
        .unwrap();
    writeln!(f, r#"{{"event":"resurrected","id":"0000000000000000"}}"#).unwrap();
    writeln!(
        f,
        r#"{{"event":"killed","id":"nope","reason":"r","at":"1970-01-01T00:00:00Z"}}"#
    )
    .unwrap();
    drop(f);
    let view = led.fold().unwrap();
    assert_eq!(view.lessons.len(), 1);
    assert_eq!(view.lessons[0].state, State::Alive);
    assert_eq!(view.skipped, 2);
}
