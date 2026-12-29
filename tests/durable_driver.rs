use bee::provider::mock_model::MockModel;
use bee::provider::{Conversation, Message, Model, ToolCall, ToolSchema, Turn};
use bee::repl::{ExchangeOutcome, ReplConfig, ReplOutput};
use bee::session::driver::{DriverError, Limits, RunBinding, Session};
use bee::session::durable::{Commit, Phase, SessionId, Snapshot, WorkKind};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::{LoopOptions, Sandbox};
use serde_json::json;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn limits() -> Limits {
    Limits {
        turns: 5,
        tool_calls: 1024,
        timeout_ms: 30_000,
        tool_timeout_ms: 10_000,
        model_attempts: 2,
    }
}
async fn session(root: &Path, resume: Option<&str>) -> Arc<Session> {
    Session::open(
        root.join("session"),
        SessionId("driver-fixture".into()),
        "test-config".into(),
        resume.map(str::to_owned),
    )
    .await
    .unwrap()
}
fn snapshot(root: &Path) -> Snapshot {
    let db = rusqlite::Connection::open_with_flags(
        root.join("session/session.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let bytes: Vec<u8> = db
        .query_row("SELECT snapshot FROM session WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
fn scenario() -> bee::Scenario {
    bee::Scenario {
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: false,
        id: "fixture".into(),
        policy_path: "/dev/null".into(),
        system_prompt: "system".into(),
        task: "investigate".into(),
        turn_limit: 5,
        timeout_secs: 30,
        tools: vec!["mutation".into()],
        mode: Default::default(),
        workdir: Default::default(),
        mcp: Default::default(),
        skills: vec![],
        ceiling_policy_path: None,
        security: Default::default(),
    }
}
fn model() -> MockModel {
    MockModel::from_fn(|convo| {
        if convo
            .messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("finished")
        } else {
            Turn::calls(vec![ToolCall {
                id: "call".into(),
                name: "mutation".into(),
                arguments: json!({}),
                signature: None,
            }])
        }
    })
    .with_id("fixture-model")
}
struct Mutation(PathBuf);
#[async_trait::async_trait]
impl Tool for Mutation {
    fn name(&self) -> &'static str {
        "mutation"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "mutation".into(),
            description: "fixture".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
        if std::env::var("BEE_DRIVER_CRASH_MODE").as_deref() == Ok("after-launch") {
            pause();
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.0.join("effects"))
            .unwrap();
        f.write_all(b"effect\n").unwrap();
        f.sync_all().unwrap();
        if std::env::var("BEE_DRIVER_CRASH_MODE").is_ok_and(|m| m.starts_with("after-effect")) {
            pause();
        }
        ToolResult::ok("exact observation")
    }
}
fn registry(root: &Path, session: &Session) -> ToolRegistry {
    let mut registry = ToolRegistry::new().with(Box::new(Mutation(root.into())));
    registry.enable_evidence(session.evidence());
    registry
}
#[derive(Default)]
struct Output {
    root: Option<PathBuf>,
    text: Mutex<String>,
    results: Mutex<Vec<ToolResult>>,
    steer: Option<Arc<Session>>,
}
impl ReplOutput for Output {
    fn assistant_delta(&self, text: &str) {
        if let Some(root) = &self.root {
            let snap = snapshot(root);
            let serialized = snap.driver().unwrap().to_string();
            assert!(
                serialized.contains(text),
                "displayed uncommitted text: {text}"
            );
        }
        self.text.lock().unwrap().push_str(text);
        if let Some(session) = &self.steer {
            if text == "first" {
                session.steer("steering arrived".into()).unwrap();
            }
        }
        if std::env::var("BEE_DRIVER_CRASH_MODE").as_deref() == Ok("stream") {
            pause();
        }
    }
    fn assistant_end(&self) {}
    fn busy_start(&self) {
        if std::env::var("BEE_DRIVER_CRASH_MODE").as_deref() == Ok("before-provider-budget") {
            pause();
        }
    }
    fn tool_call(&self, _: &str, _: &serde_json::Value) {}
    fn tool_result(&self, result: &ToolResult, _: &[bee_core::AuditEvent]) {
        self.results.lock().unwrap().push(result.clone());
        if std::env::var("BEE_DRIVER_CRASH_MODE").as_deref() == Ok("after-result") {
            pause();
        }
    }
    fn error(&self, text: &str) {
        self.text.lock().unwrap().push_str(text);
    }
    fn info(&self, text: &str) {
        if std::env::var("BEE_DRIVER_CRASH_MODE").is_ok_and(|s| s.starts_with("backoff"))
            && text.starts_with("provider retry delayed")
        {
            pause();
        }
    }
}

#[tokio::test]
async fn submissions_are_idempotent_and_both_entrypoints_use_the_same_result() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), Some("request")).await;
    let mut registry = registry(root.path(), &session);
    let model = model();
    let options = LoopOptions {
        durable: Some(RunBinding {
            session: session.clone(),
            request_id: "request".into(),
            resume: false,
            tool_call_limit: 1024,
        }),
        ..Default::default()
    };
    let first = bee::run_loop(
        &model,
        &scenario(),
        &mut registry,
        &mut Sandbox::host(vec![]),
        &options,
    )
    .await;
    assert!(
        matches!(first.status, bee::EpisodeStatus::Completed),
        "{:?}",
        first.status
    );
    let config = ReplConfig {
        durable: Some(session.clone()),
        system_prompt: "system".into(),
        ..Default::default()
    };
    let output = Output::default();
    let mut conversation = Conversation::default();
    let result = bee::repl::run_exchange(
        "",
        &model,
        &mut conversation,
        &mut registry,
        &mut Sandbox::host(vec![]),
        &config,
        &output,
        &Default::default(),
        None,
    )
    .await;
    assert_eq!(result.outcome, ExchangeOutcome::Responded);
    assert_eq!(
        serde_json::to_value(&result.turns).unwrap(),
        serde_json::to_value(&first.turns).unwrap()
    );
    assert!(conversation.messages.iter().any(|m| matches!(m, Message::ToolResult { content, .. } if content.contains("exact observation"))));
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\n"
    );
    assert!(session
        .run(
            "request",
            Some("different"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &output,
            None
        )
        .await
        .is_err());
}

#[tokio::test]
async fn preloaded_steering_reaches_even_an_immediate_response() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let model = MockModel::from_fn(|conversation| {
        assert!(conversation.messages.iter().any(|message| {
            matches!(message, Message::User { text, .. } if text == "queued steering")
        }));
        Turn::text("done")
    });
    let steering = Arc::new(Mutex::new(std::collections::VecDeque::from([
        "queued steering".into(),
    ])));
    let result = bee::repl::run_exchange(
        "task",
        &model,
        &mut Conversation::default(),
        &mut registry,
        &mut Sandbox::host(vec![]),
        &ReplConfig {
            durable: Some(session),
            ..Default::default()
        },
        &Output::default(),
        &steering,
        None,
    )
    .await;
    assert_eq!(result.outcome, ExchangeOutcome::Responded);
    assert!(steering.lock().unwrap().is_empty());
}

struct DoneOnlyModel(usize);
#[async_trait::async_trait]
impl Model for DoneOnlyModel {
    fn id(&self) -> &str {
        "done-only"
    }
    async fn complete(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<Turn, bee::provider::ModelError> {
        Ok(Turn::text("x".repeat(self.0)))
    }
    async fn stream(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<bee::provider::EventStream, bee::provider::ModelError> {
        Ok(Box::pin(futures_util::stream::iter([Ok(
            bee::provider::StreamEvent::Done(Turn::text("x".repeat(self.0))),
        )])))
    }
}

/// Streams its reply one byte per delta, as a token-at-a-time provider does.
struct TokenModel(usize);
#[async_trait::async_trait]
impl Model for TokenModel {
    fn id(&self) -> &str {
        "tokens"
    }
    async fn complete(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<Turn, bee::provider::ModelError> {
        Ok(Turn::text("x".repeat(self.0)))
    }
    async fn stream(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<bee::provider::EventStream, bee::provider::ModelError> {
        let deltas = (0..self.0).map(|_| Ok(bee::provider::StreamEvent::TextDelta("x".into())));
        let done = Ok(bee::provider::StreamEvent::Done(Turn::text(
            "x".repeat(self.0),
        )));
        Ok(Box::pin(futures_util::stream::iter(
            deltas.chain(std::iter::once(done)),
        )))
    }
}

/// A terminal tool that steers its own session while running, as a user typing mid-call would.
struct SteeredEnding(Arc<Session>);
#[async_trait::async_trait]
impl Tool for SteeredEnding {
    fn name(&self) -> &'static str {
        "ending"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "ending".into(),
            description: "fixture".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
        self.0.steer("late steering".into()).unwrap();
        // Let the driver admit the steering while this call is still running.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        ToolResult::terminal_ok("ended")
    }
}

#[tokio::test]
async fn steering_left_unread_by_a_terminal_tool_is_reported() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = ToolRegistry::new().with(Box::new(SteeredEnding(session.clone())));
    registry.enable_evidence(session.evidence());
    let model = MockModel::from_fn(|_| {
        Turn::calls(vec![ToolCall {
            id: "end".into(),
            name: "ending".into(),
            arguments: json!({}),
            signature: None,
        }])
    })
    .with_id("fixture-model");
    let output = Output::default();
    let (report, conversation) = session
        .run(
            "terminal",
            Some("task"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &output,
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.status, bee::EpisodeStatus::Completed);
    assert!(!conversation
        .messages
        .iter()
        .any(|m| matches!(m, Message::User { text, .. } if text == "late steering")));
    let text = output.text.lock().unwrap();
    assert!(text.contains("ended before using it"), "{text}");
}

#[tokio::test]
async fn token_deltas_coalesce_into_bounded_commits() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let output = Output {
        root: Some(root.path().into()),
        ..Default::default()
    };
    let (report, _) = session
        .run(
            "tokens",
            Some("task"),
            "system",
            limits(),
            &TokenModel(10_000),
            &mut registry,
            &mut Sandbox::host(vec![]),
            &output,
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.status, bee::EpisodeStatus::NoToolCalls);
    assert_eq!(output.text.lock().unwrap().len(), 10_000);
    // 10,000 deltas are three 4 KiB chunks, not 10,000 checkpoints.
    assert!(snapshot(root.path()).revision() < 32);
    // A completed result is stored once, in its entry, and restored into the phase on load.
    let db = rusqlite::Connection::open(root.path().join("session/session.sqlite3")).unwrap();
    let bytes: Vec<u8> = db
        .query_row("SELECT snapshot FROM session WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let completed: Vec<_> = raw["operations"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|op| op["phase"].get("Completed"))
        .collect();
    assert!(!completed.is_empty());
    assert!(completed.iter().all(|phase| phase.get("result").is_none()));
    drop(db);
    drop(registry);
    drop(session);
    let reopened = self::session(root.path(), None).await;
    let mut registry = self::registry(root.path(), &reopened);
    let (replayed, _) = reopened
        .run(
            "tokens",
            None,
            "system",
            limits(),
            &TokenModel(10_000),
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&replayed.turns).unwrap(),
        serde_json::to_value(&report.turns).unwrap()
    );
}

#[tokio::test]
async fn complete_only_provider_text_uses_the_same_durable_stream_bounds() {
    for size in [5000, 1024 * 1024 + 1] {
        let root = tempfile::tempdir().unwrap();
        let session = session(root.path(), None).await;
        let mut registry = registry(root.path(), &session);
        let output = Output {
            root: Some(root.path().into()),
            ..Default::default()
        };
        let result = session
            .run(
                "done-only",
                Some("task"),
                "system",
                limits(),
                &DoneOnlyModel(size),
                &mut registry,
                &mut Sandbox::host(vec![]),
                &output,
                None,
            )
            .await;
        if size > 1024 * 1024 {
            let (report, _) = result.unwrap();
            assert!(
                matches!(&report.status, bee::EpisodeStatus::Terminated { detail } if detail.contains("limit")),
                "{:?}",
                report.status
            );
            assert!(output.text.lock().unwrap().is_empty());
            // The terminated submission no longer blocks the session.
            let (next, _) = session
                .run(
                    "after-limit",
                    Some("task"),
                    "system",
                    limits(),
                    &DoneOnlyModel(10),
                    &mut registry,
                    &mut Sandbox::host(vec![]),
                    &output,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(next.status, bee::EpisodeStatus::NoToolCalls);
        } else {
            assert_eq!(result.unwrap().0.status, bee::EpisodeStatus::NoToolCalls);
            assert_eq!(output.text.lock().unwrap().len(), size);
        }
    }
}

#[tokio::test]
async fn stream_chunks_and_steering_are_committed_before_acknowledgement_or_use() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let output = Output {
        root: Some(root.path().into()),
        steer: Some(session.clone()),
        ..Default::default()
    };
    let model = MockModel::from_fn(|c| {
        if c.messages
            .iter()
            .any(|m| matches!(m, Message::User { text, .. } if text == "steering arrived"))
        {
            Turn::text("second")
        } else {
            Turn::text("first")
        }
    });
    let (report, conversation) = session
        .run(
            "stream",
            Some("input"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &output,
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.model_calls, 2);
    assert_eq!(output.text.lock().unwrap().as_str(), "firstsecond");
    assert!(conversation
        .messages
        .iter()
        .any(|m| matches!(m, Message::User { text, .. } if text == "steering arrived")));
    let db = rusqlite::Connection::open(root.path().join("session/session.sqlite3")).unwrap();
    let count: u32 = db
        .query_row("SELECT count(*) FROM submissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn missing_evidence_and_changed_configuration_block_reopen_without_execution() {
    let root = tempfile::tempdir().unwrap();
    let running = session(root.path(), None).await;
    let mut registry = registry(root.path(), &running);
    let (report, _) = running
        .run(
            "request",
            Some("input"),
            "system",
            limits(),
            &model(),
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    let id = report.turns[0].calls[0].result.receipt_id.as_ref().unwrap();
    std::fs::remove_file(
        root.path()
            .join("session/evidence")
            .join(format!("{}.json", &id[7..])),
    )
    .unwrap();
    assert!(running
        .run(
            "request",
            None,
            "system",
            limits(),
            &model(),
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None
        )
        .await
        .is_err());
    drop(running);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let changed = Session::open(
        root.path().join("session"),
        SessionId("driver-fixture".into()),
        "changed".into(),
        None,
    )
    .await;
    assert!(
        matches!(&changed, Err(DriverError::Incompatible)),
        "{:?}",
        changed.err()
    );
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\n"
    );
}

fn pause() {
    println!("BEE_DRIVER_READY");
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn child(root: &Path, mode: &str) -> Child {
    let mut process = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "durable_driver::crash_child",
            "--nocapture",
        ])
        .env("BEE_DRIVER_CRASH_ROOT", root)
        .env("BEE_DRIVER_CRASH_MODE", mode)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = process.stdout.take().unwrap();
    let child = Child(process);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if line.is_ok_and(|s| s == "BEE_DRIVER_READY") {
                let _ = tx.send(());
                break;
            }
        }
    });
    rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap();
    child
}
struct MutationBoundary(String);

impl MutationBoundary {
    fn check(&self, commit: &Commit, committed: bool) {
        for op in commit.snapshot.operations().values() {
            if op.spec.name == "mutation"
                && matches!(
                    (self.0.as_str(), committed, &op.phase),
                    ("before-intent", false, Phase::Running { .. })
                        | ("after-intent", true, Phase::Running { .. })
                        | ("before-publication", true, Phase::Publishing { .. })
                        | ("after-publication", false, Phase::Completed { .. })
                        | ("after-transcript", true, Phase::Completed { .. })
                )
            {
                pause();
            }
        }
    }
}
impl bee::session::driver::Observer for MutationBoundary {
    fn before_commit(&self, commit: &Commit) {
        self.check(commit, false);
    }
    fn committed(&self, commit: &Commit) {
        self.check(commit, true);
    }
}

#[tokio::test]
#[ignore = "SIGKILL fixture called explicitly by parent test"]
async fn crash_child() {
    let root = PathBuf::from(std::env::var_os("BEE_DRIVER_CRASH_ROOT").unwrap());
    let mode = std::env::var("BEE_DRIVER_CRASH_MODE").unwrap();
    let session = Session::open_observed(
        root.join("session"),
        SessionId("driver-fixture".into()),
        "test-config".into(),
        None,
        Some(Arc::new(MutationBoundary(mode.clone()))),
    )
    .await
    .unwrap();
    let mut registry = registry(&root, &session);
    let mut limits = limits();
    if mode == "backoff-expired" || mode == "after-effect-deadline" {
        limits.timeout_ms = 1500;
    }
    if mode == "before-provider-budget" {
        limits.turns = 1;
    }
    let model: Box<dyn Model> = if mode.starts_with("backoff") {
        Box::new(BackoffModel)
    } else if mode == "stream" {
        Box::new(MockModel::from_fn(|_| Turn::text("partial stream")).with_id("fixture-model"))
    } else {
        Box::new(model())
    };
    session
        .run(
            "request",
            Some("investigate"),
            "system",
            limits,
            model.as_ref(),
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output {
                root: Some(root),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    panic!("fixture missed pause");
}
fn kill_at(root: &Path, mode: &str) -> Snapshot {
    use std::os::unix::process::ExitStatusExt;
    let mut child = child(root, mode);
    child.0.kill().unwrap();
    assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    snapshot(root)
}

async fn resume_mutation(
    root: &Path,
) -> Result<(bee::session::driver::Report, Conversation), DriverError> {
    let running = session(root, None).await;
    running
        .run(
            "request",
            None,
            "system",
            limits(),
            &model(),
            &mut registry(root, &running),
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
}

#[tokio::test]
async fn sigkill_mutation_intent_gates_dispatch_and_reserves_the_attempt_atomically() {
    use bee::session::driver::{Budget, Charge};
    for mode in ["before-intent", "after-intent", "after-launch"] {
        let root = tempfile::tempdir().unwrap();
        let effects = root.path().join("effects");
        let saved = kill_at(root.path(), mode);
        let op = saved
            .operations()
            .values()
            .find(|op| op.spec.name == "mutation")
            .unwrap();
        let budget: Budget =
            serde_json::from_value(saved.driver().unwrap()["active"]["budget"].clone()).unwrap();
        assert!(!effects.exists(), "{mode}");
        assert!(saved.entries().iter().all(|e| e.result.receipt.is_none()));
        if mode == "before-intent" {
            assert_eq!(op.phase, Phase::Ready);
            assert_eq!(budget.charged(WorkKind::Tool), 0);
            let (report, _) = resume_mutation(root.path()).await.unwrap();
            assert_eq!(report.budget.charged(WorkKind::Tool), 1);
            assert_eq!(report.budget.unresolved(), 0);
            assert_eq!(std::fs::read(effects).unwrap(), b"effect\n");
        } else {
            let Phase::Running { attempt } = &op.phase else {
                panic!("{mode}: {:?}", op.phase)
            };
            assert_eq!(budget.charged(WorkKind::Tool), 1);
            let reservation = budget
                .reservations
                .iter()
                .find(|r| r.kind == WorkKind::Tool)
                .unwrap();
            assert_eq!(&reservation.attempt, attempt);
            assert_eq!(reservation.charge, Charge::Reserved);
            // Even when the fixture knows no effect occurred, the recovered driver cannot.
            assert!(
                matches!(resume_mutation(root.path()).await, Err(DriverError::Unresolved(id)) if id == attempt.operation.0)
            );
            assert!(!effects.exists(), "{mode}");
            let after = snapshot(root.path());
            assert!(after.entries().iter().all(|e| e.result.receipt.is_none()));
            assert!(matches!(
                after.operation(attempt.operation).unwrap().phase,
                Phase::Unresolved { .. }
            ));
        }
    }
}

#[tokio::test]
async fn sigkill_mutation_publication_reuses_one_receipt_charge_and_transcript_entry() {
    for mode in [
        "before-publication",
        "after-publication",
        "after-transcript",
    ] {
        let root = tempfile::tempdir().unwrap();
        let saved = kill_at(root.path(), mode);
        let op = saved
            .operations()
            .values()
            .find(|op| op.spec.name == "mutation")
            .unwrap();
        let (attempt, result) = match &op.phase {
            Phase::Publishing { attempt, result } if mode != "after-transcript" => {
                assert!(saved.entries().iter().all(|e| e.attempt != *attempt));
                (attempt, result)
            }
            Phase::Completed { attempt, .. } if mode == "after-transcript" => {
                let entry = saved
                    .entries()
                    .iter()
                    .find(|e| e.attempt == *attempt)
                    .unwrap();
                (attempt, &entry.result)
            }
            other => panic!("{mode}: {other:?}"),
        };
        let receipt = result.receipt.as_ref().unwrap();
        let path = root
            .path()
            .join("session/evidence")
            .join(format!("{}.json", &receipt.id[7..]));
        assert_eq!(path.exists(), mode != "before-publication");
        let (report, conversation) = resume_mutation(root.path()).await.unwrap();
        assert_eq!(report.budget.charged(WorkKind::Tool), 1);
        assert_eq!(report.budget.unresolved(), 0);
        assert_eq!(report.turns[0].calls.len(), 1);
        assert_eq!(
            serde_json::to_value(&report.turns[0].calls[0].result).unwrap(),
            result.output
        );
        assert_eq!(
            conversation
                .messages
                .iter()
                .filter(|m| matches!(m, Message::ToolResult { call_id, .. } if call_id == "call"))
                .count(),
            1
        );
        let after = snapshot(root.path());
        let entries: Vec<_> = after
            .entries()
            .iter()
            .filter(|e| e.result.receipt.is_some())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(&entries[0].attempt, attempt);
        assert_eq!(&entries[0].result, result);
        assert_eq!(std::fs::read_to_string(path).unwrap(), receipt.bytes);
        assert_eq!(
            std::fs::read(root.path().join("effects")).unwrap(),
            b"effect\n"
        );
    }
}

#[tokio::test]
async fn sigkill_result_recovers_into_repl_without_repeating_the_effect() {
    let root = tempfile::tempdir().unwrap();
    let before = kill_at(root.path(), "after-result");
    let original = before
        .entries()
        .iter()
        .find(|e| e.result.receipt.is_some())
        .unwrap()
        .result
        .clone();
    let session = session(root.path(), None).await;
    assert_eq!(session.resume_request(), Some("request"));
    let mut registry = registry(root.path(), &session);
    let config = ReplConfig {
        durable: Some(session),
        system_prompt: "system".into(),
        ..Default::default()
    };
    let output = Output::default();
    let mut conversation = Conversation::default();
    let result = bee::repl::run_exchange(
        "",
        &model(),
        &mut conversation,
        &mut registry,
        &mut Sandbox::host(vec![]),
        &config,
        &output,
        &Default::default(),
        None,
    )
    .await;
    assert_eq!(
        result.outcome,
        ExchangeOutcome::Responded,
        "{}",
        output.text.lock().unwrap()
    );
    assert_eq!(
        serde_json::to_value(&result.turns[0].calls[0].result).unwrap(),
        original.output
    );
    let after = snapshot(root.path());
    assert_eq!(
        after
            .entries()
            .iter()
            .find(|e| e.result.receipt.is_some())
            .unwrap()
            .result,
        original
    );
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\n"
    );
}
#[tokio::test]
async fn sigkill_unknown_effect_stays_unresolved_and_partial_stream_never_dispatches() {
    for mode in ["after-effect", "stream"] {
        let root = tempfile::tempdir().unwrap();
        let saved = kill_at(root.path(), mode);
        if mode == "stream" {
            // The child pauses after presenting text, so that text was committed before the kill.
            let step = &saved.driver().unwrap()["active"]["step"];
            assert!(step.to_string().contains("partial"), "{step}");
        }
        let resumed = resume_mutation(root.path()).await;
        if mode == "after-effect" {
            assert!(matches!(resumed, Err(DriverError::Unresolved(_))));
        } else {
            assert!(resumed.is_ok(), "{resumed:?}");
        }
        assert_eq!(
            std::fs::read(root.path().join("effects")).unwrap(),
            b"effect\n"
        );
    }
}

#[tokio::test]
async fn a_deadline_passing_over_an_unknown_effect_keeps_it_unresolved() {
    use bee::session::durable::{Phase, UnresolvedReason};
    let root = tempfile::tempdir().unwrap();
    kill_at(root.path(), "after-effect-deadline");
    // Host mode cannot prove the old executor stopped, so cleanup may still be pending; either
    // way the phase must keep saying the outcome is unknown.
    let unresolved = |root: &Path| {
        let snap = snapshot(root);
        snap.operations()
            .values()
            .find_map(|op| match &op.phase {
                Phase::Unresolved { reason, .. } => Some((*reason, op.spec.deadline_ms)),
                Phase::Cancelling {
                    unresolved: Some(reason),
                    ..
                } => Some((*reason, op.spec.deadline_ms)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{:?}", snap.operations()))
    };
    for _ in 0..2 {
        assert!(matches!(
            resume_mutation(root.path()).await,
            Err(DriverError::Unresolved(_))
        ));
        let (reason, deadline) = unresolved(root.path());
        assert_eq!(reason, UnresolvedReason::UnknownOutcome);
        // Past the deadline, expiry neither turns it into a stop nor reruns the effect.
        wait_past_wall_deadline(deadline).await;
    }
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\n"
    );
}

struct CancelProbe(PathBuf);
struct CleanupProbe(PathBuf);
impl Drop for CleanupProbe {
    fn drop(&mut self) {
        let snap = snapshot(&self.0);
        let persisted = snap
            .operations()
            .values()
            .any(|op| matches!(op.phase, bee::session::durable::Phase::Cancelling { .. }));
        std::fs::write(
            self.0.join("cleanup"),
            if persisted {
                "committed-cancel"
            } else {
                "missing-cancel"
            },
        )
        .unwrap();
    }
}
#[async_trait::async_trait]
impl Tool for CancelProbe {
    fn name(&self) -> &'static str {
        "cancel_probe"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "cancellation fixture".into(),
            parameters: json!({}),
        }
    }
    async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
        let _cleanup = CleanupProbe(self.0.clone());
        std::fs::write(self.0.join("started"), "started").unwrap();
        std::future::pending().await
    }
}
async fn wait_file(path: &Path) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn cancellation_intent_is_durable_before_the_tool_future_is_dropped() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = ToolRegistry::new().with(Box::new(CancelProbe(root.path().into())));
    registry.enable_evidence(session.evidence());
    let model = MockModel::from_fn(|_| {
        Turn::calls(vec![ToolCall {
            id: "call".into(),
            name: "cancel_probe".into(),
            arguments: json!({}),
            signature: None,
        }])
    });
    let cancelling = session.clone();
    let path = root.path().join("started");
    let cancel = tokio::spawn(async move {
        wait_file(&path).await;
        cancelling.cancel().unwrap();
    });
    let (report, conversation) = session
        .run(
            "cancel",
            Some("task"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    cancel.await.unwrap();
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    assert_eq!(
        std::fs::read_to_string(root.path().join("cleanup")).unwrap(),
        "committed-cancel"
    );
    assert!(snapshot(root.path())
        .operations()
        .values()
        .any(|op| matches!(op.phase, bee::session::durable::Phase::Stopped { .. })));
    assert!(matches!(
        conversation.messages.last(),
        Some(Message::ToolResult { is_error: true, .. })
    ));
}

#[tokio::test]
async fn cancellation_cleans_up_a_native_tool_child() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = bee::tools::registry_for(&["bash".into()], None);
    registry.enable_evidence(session.evidence());
    let pid_file = root.path().join("child-pid");
    let command = format!("printf '%s' \"$$\" > '{}'; sleep 30", pid_file.display());
    let model = MockModel::from_fn(move |_| {
        Turn::calls(vec![ToolCall {
            id: "child".into(),
            name: "bash".into(),
            arguments: json!({"command":command}),
            signature: None,
        }])
    });
    let cancelling = session.clone();
    let path = pid_file.clone();
    let cancel = tokio::spawn(async move {
        wait_file(&path).await;
        cancelling.cancel().unwrap();
    });
    let (report, _) = session
        .run(
            "cancel-child",
            Some("task"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    cancel.await.unwrap();
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    let pid: u32 = std::fs::read_to_string(pid_file).unwrap().parse().unwrap();
    assert!(
        !PathBuf::from(format!("/proc/{pid}")).exists(),
        "tool leader survived cancellation"
    );
}

struct SlowModel(std::sync::atomic::AtomicU32);
#[async_trait::async_trait]
impl Model for SlowModel {
    fn id(&self) -> &str {
        "slow"
    }
    async fn complete(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<Turn, bee::provider::ModelError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        Ok(Turn::text("too late"))
    }
}
#[tokio::test]
async fn deadlines_and_spent_model_calls_do_not_reset_on_reopen() {
    let root = tempfile::tempdir().unwrap();
    let running = session(root.path(), None).await;
    let mut registry = registry(root.path(), &running);
    let model = SlowModel(std::sync::atomic::AtomicU32::new(0));
    let mut budget = limits();
    budget.timeout_ms = 2000;
    let (report, _) = running
        .run(
            "deadline",
            Some("task"),
            "system",
            budget,
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.status, bee::EpisodeStatus::Timeout);
    drop(running);
    let reopened = session(root.path(), Some("deadline")).await;
    let (replayed, _) = reopened
        .run(
            "deadline",
            None,
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(report).unwrap(),
        serde_json::to_value(replayed).unwrap()
    );
    assert_eq!(model.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

struct TransientModel(std::sync::atomic::AtomicU32);

struct BackoffModel;

async fn wait_past_wall_deadline(deadline: u64) {
    let watchdog = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while bee::session::driver::now_ms() <= deadline {
        assert!(
            std::time::Instant::now() < watchdog,
            "wall deadline did not advance"
        );
        // A timer notification alone does not establish the persisted wall-clock condition.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}
#[async_trait::async_trait]
impl Model for BackoffModel {
    fn id(&self) -> &str {
        "fixture-model"
    }
    async fn complete(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<Turn, bee::provider::ModelError> {
        Err(bee::provider::ModelError::Transient {
            status: 429,
            retry_after: Some(std::time::Duration::from_secs(2)),
        })
    }
}

#[tokio::test]
async fn sigkill_preserves_retry_deadlines_and_settles_each_charge_once() {
    use bee::session::driver::Charge;
    for already_due in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut child = child(root.path(), "backoff");
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let saved = snapshot(root.path());
        let wake = saved.driver().unwrap()["active"]["wake"].clone();
        let deadline = wake["deadline_ms"].as_u64().unwrap();
        if already_due {
            wait_past_wall_deadline(deadline).await;
        }
        let reopened = session(root.path(), None).await;
        assert_eq!(
            snapshot(root.path()).driver().unwrap()["active"]["wake"],
            wake
        );
        let mut registry = registry(root.path(), &reopened);
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count = calls.clone();
        let model = MockModel::from_fn(move |_| {
            assert!(
                bee::session::driver::now_ms() >= deadline,
                "retry launched before persisted deadline {deadline}, wall {}",
                bee::session::driver::now_ms()
            );
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut turn = Turn::text("settled");
            turn.usage = Some(bee::provider::Usage {
                input_tokens: 17,
                output_tokens: 3,
                ..Default::default()
            });
            turn
        })
        .with_id("fixture-model");
        let started = std::time::Instant::now();
        let (report, _) = reopened
            .run(
                "request",
                None,
                "system",
                limits(),
                &model,
                &mut registry,
                &mut Sandbox::host(vec![]),
                &Output::default(),
                None,
            )
            .await
            .unwrap();
        if already_due {
            assert!(
                started.elapsed() < std::time::Duration::from_millis(1500),
                "restart reset an expired retry delay: {:?}, deadline {deadline}, now {}",
                started.elapsed(),
                bee::session::driver::now_ms()
            );
        }
        assert_eq!(report.model_calls, 2);
        assert_eq!(report.budget.reservations[0].charge, Charge::Unresolved);
        assert!(matches!(
            report.budget.reservations[1].charge,
            Charge::Settled { .. }
        ));
        assert_eq!(report.budget.unreported_model_usage(), 1);
        assert_eq!(report.usage.unwrap().input_tokens, 17);
        let (replay, _) = reopened
            .run(
                "request",
                None,
                "system",
                limits(),
                &model,
                &mut registry,
                &mut Sandbox::host(vec![]),
                &Output::default(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(replay.budget, report.budget);
        assert_eq!(replay.usage, report.usage);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn expired_or_cancelled_retry_wakes_do_not_dispatch_new_work() {
    for expire in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut child = child(
            root.path(),
            if expire { "backoff-expired" } else { "backoff" },
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        if expire {
            let saved = snapshot(root.path());
            let deadline = saved.driver().unwrap()["active"]["deadline_ms"]
                .as_u64()
                .unwrap();
            wait_past_wall_deadline(deadline).await;
        }
        let reopened = session(root.path(), None).await;
        let reopened = if expire {
            // Activation itself can expire work. Another crash must preserve that cleanup state.
            drop(reopened);
            session(root.path(), None).await
        } else {
            reopened
        };
        let cancelling = reopened.clone();
        let cancel = tokio::spawn(async move {
            if !expire {
                for _ in 0..1000 {
                    if cancelling.cancel().is_ok() {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                panic!("submission never accepted cancellation");
            }
        });
        let mut registry = registry(root.path(), &reopened);
        let model = MockModel::from_fn(|_| panic!("stopped retry dispatched a provider call"))
            .with_id("fixture-model");
        let (report, _) = reopened
            .run(
                "request",
                None,
                "system",
                limits(),
                &model,
                &mut registry,
                &mut Sandbox::host(vec![]),
                &Output::default(),
                None,
            )
            .await
            .unwrap();
        cancel.await.unwrap();
        if expire {
            assert_eq!(report.status, bee::EpisodeStatus::Timeout);
        } else {
            assert!(matches!(
                report.status,
                bee::EpisodeStatus::Terminated { .. }
            ));
        }
        assert_eq!(report.model_calls, 1);
        assert_eq!(report.budget.unresolved(), 1);
    }
}

#[tokio::test]
async fn sigkill_after_reservation_cannot_refund_even_an_unlaunched_call() {
    let root = tempfile::tempdir().unwrap();
    let mut child = child(root.path(), "before-provider-budget");
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let saved = snapshot(root.path());
    assert_eq!(
        saved.driver().unwrap()["active"]["budget"]["reservations"][0]["charge"],
        "Reserved"
    );
    let reopened = session(root.path(), None).await;
    let mut registry = registry(root.path(), &reopened);
    let model = MockModel::from_fn(|_| panic!("reopen refunded a committed charge"))
        .with_id("fixture-model");
    let (report, _) = reopened
        .run(
            "request",
            None,
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.status, bee::EpisodeStatus::Timeout);
    assert_eq!(report.model_calls, 1);
    assert_eq!(report.budget.unresolved(), 1);
    assert_eq!(report.usage, None);
}

#[tokio::test]
async fn exhausted_model_and_tool_budgets_never_dispatch_or_reset_on_replay() {
    for model_budget in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let running = session(root.path(), None).await;
        let mut registry = registry(root.path(), &running);
        let mut budget_limits = limits();
        let provider: Box<dyn Model> = if model_budget {
            budget_limits.turns = 1;
            Box::new(BackoffModel)
        } else {
            budget_limits.tool_calls = 0;
            Box::new(model())
        };
        let (report, _) = running
            .run(
                "budget",
                Some("task"),
                "system",
                budget_limits,
                provider.as_ref(),
                &mut registry,
                &mut Sandbox::host(vec![]),
                &Output::default(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(report.status, bee::EpisodeStatus::Timeout);
        assert_eq!(report.model_calls, 1);
        assert_eq!(
            report.budget.charged(bee::session::durable::WorkKind::Tool),
            0
        );
        assert!(!root.path().join("effects").exists());
        drop(running);
        let reopened = session(root.path(), None).await;
        let (replayed, _) = reopened
            .run(
                "budget",
                None,
                "system",
                limits(),
                provider.as_ref(),
                &mut registry,
                &mut Sandbox::host(vec![]),
                &Output::default(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(replayed.budget, report.budget);
        assert_eq!(replayed.status, report.status);
    }
}

#[async_trait::async_trait]
impl Model for TransientModel {
    fn id(&self) -> &str {
        "transient"
    }
    async fn complete(
        &self,
        _: &Conversation,
        _: &[ToolSchema],
    ) -> Result<Turn, bee::provider::ModelError> {
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            Err(bee::provider::ModelError::Transient {
                status: 429,
                retry_after: Some(std::time::Duration::from_millis(1)),
            })
        } else {
            Ok(Turn::text("recovered"))
        }
    }
}
#[tokio::test]
async fn transient_provider_retries_keep_the_operation_and_consume_another_attempt() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let model = TransientModel(std::sync::atomic::AtomicU32::new(0));
    let (report, _) = session
        .run(
            "retry",
            Some("input"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.model_calls, 2);
    let snapshot = snapshot(root.path());
    assert_eq!(snapshot.operations().len(), 1);
    assert_eq!(snapshot.operations().values().next().unwrap().attempts, 2);
}

struct BreakStorage {
    root: PathBuf,
    delivered: std::sync::atomic::AtomicU32,
}
impl ReplOutput for BreakStorage {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &serde_json::Value) {
        std::fs::rename(self.root.join("session"), self.root.join("moved-session")).unwrap();
    }
    fn tool_result(&self, _: &ToolResult, _: &[bee_core::AuditEvent]) {
        self.delivered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn error(&self, _: &str) {}
    fn info(&self, _: &str) {}
}
#[tokio::test]
async fn a_storage_failure_after_execution_releases_no_result_and_requires_reconciliation() {
    let root = tempfile::tempdir().unwrap();
    let running = session(root.path(), None).await;
    let mut registry = registry(root.path(), &running);
    let output = BreakStorage {
        root: root.path().into(),
        delivered: std::sync::atomic::AtomicU32::new(0),
    };
    let result = running
        .run(
            "failure",
            Some("input"),
            "system",
            limits(),
            &model(),
            &mut registry,
            &mut Sandbox::host(vec![]),
            &output,
            None,
        )
        .await;
    assert!(result.is_err());
    let budget = running.budget("failure").await.unwrap().unwrap();
    assert_eq!(budget.charged(bee::session::durable::WorkKind::Tool), 1);
    assert_eq!(budget.unresolved(), 1);
    assert_eq!(
        output.delivered.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    std::fs::rename(
        root.path().join("moved-session"),
        root.path().join("session"),
    )
    .unwrap();
    drop(running);
    let recovered = session(root.path(), None).await;
    assert!(matches!(
        recovered
            .run(
                "failure",
                None,
                "system",
                limits(),
                &model(),
                &mut registry,
                &mut Sandbox::host(vec![]),
                &Output::default(),
                None
            )
            .await,
        Err(DriverError::Unresolved(_))
    ));
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\n"
    );
}

struct GrantTemporaryTool;
#[async_trait::async_trait]
impl bee::hooks::LoopHook for GrantTemporaryTool {
    async fn on_event(&self, event: &bee::hooks::StepEvent<'_>) -> bee::hooks::Flow {
        if matches!(event, bee::hooks::StepEvent::BeforeToolCall(_)) {
            bee::hooks::Flow::Escalate(bee::grants::GrantDelta {
                tools: vec!["give_up".into()],
                ..Default::default()
            })
        } else {
            bee::hooks::Flow::Continue
        }
    }
}
#[tokio::test]
async fn durable_submission_releases_granted_tools_before_reusing_the_sandbox() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let base = bee_core::Policy::from_toml("[policy]\nname='leases'\n").unwrap();
    let hooks = bee::grants::escalate::LoopEscalation {
        base: base.clone(),
        ceiling: base,
        hooks: vec![Box::new(GrantTemporaryTool)],
        operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput)),
        default_ttl: bee::grants::Ttl::Forever,
    };
    let model = MockModel::from_fn(|c| {
        if c.messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("done")
        } else {
            Turn::calls(vec![ToolCall {
                id: "call".into(),
                name: "mutation".into(),
                arguments: json!({}),
                signature: None,
            }])
        }
    });
    let mut sandbox = Sandbox::host(vec![]);
    let (report, _) = session
        .run(
            "one",
            Some("work"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut sandbox,
            &Output::default(),
            Some(&hooks),
        )
        .await
        .unwrap();
    assert_eq!(report.status, bee::EpisodeStatus::Completed);
    assert!(hooks
        .operator
        .log()
        .iter()
        .any(|d| d.reason == bee::operator::Reason::Granted));
    assert!(
        !registry.contains("give_up"),
        "submission leaked a granted tool into the retained sandbox"
    );
    session
        .run(
            "two",
            Some("continue"),
            "system",
            limits(),
            &model,
            &mut registry,
            &mut sandbox,
            &Output::default(),
            Some(&hooks),
        )
        .await
        .unwrap();
}
#[tokio::test]
async fn shared_driver_refuses_call_scoped_services_before_admitting_work() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let mut sandbox = Sandbox::host(vec![]);
    sandbox.set_env_provider(Box::new(|_| bee::sandbox::EnvOverlay::new(vec![]).unwrap()));
    let result = session
        .run(
            "request",
            Some("work"),
            "system",
            limits(),
            &model(),
            &mut registry,
            &mut sandbox,
            &Output::default(),
            None,
        )
        .await;
    assert!(matches!(result, Err(DriverError::Refused(_))));
    assert!(!root.path().join("effects").exists());
    assert!(session.budget("request").await.unwrap().is_none());
}

#[tokio::test]
async fn library_entrypoints_refuse_unsupported_settings_before_admitting_work() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(root.path(), &session);
    let mut sandbox = Sandbox::host(vec![]);
    let mut scenario = scenario();
    scenario.stuck.stop = Some(false);
    let options = LoopOptions {
        durable: Some(RunBinding {
            session: session.clone(),
            request_id: "request".into(),
            resume: false,
            tool_call_limit: 10,
        }),
        ..Default::default()
    };
    let report = bee::run_loop(&model(), &scenario, &mut registry, &mut sandbox, &options).await;
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::InfraError { .. }
    ));
    assert!(session.budget("request").await.unwrap().is_none());
    let config = ReplConfig {
        durable: Some(session.clone()),
        stuck: bee::stuck::ResolvedStuck {
            stop: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let result = bee::repl::run_exchange(
        "work",
        &model(),
        &mut Conversation::new("system", ""),
        &mut registry,
        &mut sandbox,
        &config,
        &Output::default(),
        &Default::default(),
        None,
    )
    .await;
    assert!(
        matches!(result.outcome, ExchangeOutcome::Terminated(ref detail) if detail.contains("context/stuck"))
    );
    assert!(!root.path().join("effects").exists());
}

/// One tool call per submission: call while the newest message is the user's, then answer.
fn per_request_model() -> MockModel {
    MockModel::from_fn(|convo| {
        if matches!(convo.messages.last(), Some(Message::User { .. })) {
            Turn::calls(vec![ToolCall {
                id: "call".into(),
                name: "mutation".into(),
                arguments: json!({}),
                signature: None,
            }])
        } else {
            Turn::text("finished")
        }
    })
    .with_id("fixture-model")
}

#[tokio::test]
async fn pruning_retires_old_submissions_and_survives_reopen() {
    prune_fixture(30).await;
}

#[tokio::test]
#[ignore = "slow (~40 s in debug builds): over a thousand synchronous commits"]
async fn pruning_lets_a_session_run_past_its_operation_bound() {
    let snap = prune_fixture(bee::session::durable::MAX_OPERATIONS / 3 + 10).await;
    let allocated = snap.driver().unwrap()["next_operation"].as_u64().unwrap();
    assert!(
        allocated > bee::session::durable::MAX_OPERATIONS as u64 + 1,
        "{allocated}"
    );
}

/// Runs `submissions` one-tool submissions, pruning aggressively; returns the final snapshot.
async fn prune_fixture(submissions: usize) -> Snapshot {
    use bee::session::driver::Retention;
    // Over a thousand synchronous commits: use memory-backed storage when the host has it.
    let root = tempfile::tempdir_in("/dev/shm")
        .or_else(|_| tempfile::tempdir())
        .unwrap();
    let mut running = session(root.path(), None).await;
    let retention = Retention {
        trigger: 12,
        keep: 3,
        journal_bytes: 16 * 1024 * 1024,
        ..Retention::default()
    };
    running.set_retention(retention).await.unwrap();
    let run = |session: Arc<Session>, request: String, text: &'static str| {
        let mut registry = registry(root.path(), &session);
        async move {
            session
                .run(
                    &request,
                    Some(text),
                    "system",
                    limits(),
                    &per_request_model(),
                    &mut registry,
                    &mut Sandbox::host(vec![]),
                    &Output::default(),
                    None,
                )
                .await
        }
    };
    // Each submission is a tool call between two provider calls: three operations.
    for i in 0..submissions {
        let (report, _) = run(running.clone(), format!("r{i}"), "investigate")
            .await
            .unwrap();
        assert!(
            matches!(report.status, bee::EpisodeStatus::Completed),
            "{i}: {:?}",
            report.status
        );
        if i == submissions / 2 {
            // Reopen midway: the pruned snapshot and its tombstones load and keep working.
            drop(running);
            running = session(root.path(), None).await;
            running.set_retention(retention).await.unwrap();
        }
    }
    let snap = snapshot(root.path());
    assert!(snap.operations().len() < retention.trigger + 6);
    assert!(snap.horizon().0 > 3 * (submissions as u64 - 2 * retention.trigger as u64));
    assert!(snap.entries().last().unwrap().sequence >= submissions as u64);
    // Every tool ran exactly once and every receipt file is still on disk.
    let effects = std::fs::read_to_string(root.path().join("effects")).unwrap();
    assert_eq!(effects.lines().count(), submissions);
    let receipts = std::fs::read_dir(root.path().join("session/evidence"))
        .unwrap()
        .count();
    assert!(receipts >= submissions, "{receipts}");
    // A pruned request is refused, never rerun, whatever text it carries.
    for text in ["investigate", "changed"] {
        let pruned = run(running.clone(), "r0".into(), text).await;
        assert!(
            matches!(
                pruned,
                Err(DriverError::Store(
                    bee::session::durable::store::StoreError::Retired
                ))
            ),
            "{pruned:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(root.path().join("effects"))
            .unwrap()
            .lines()
            .count(),
        submissions
    );
    // A recent request still replays its saved report.
    let last = format!("r{}", submissions - 1);
    let (replayed, _) = run(running.clone(), last, "investigate").await.unwrap();
    assert!(matches!(replayed.status, bee::EpisodeStatus::Completed));
    drop(running);
    let reopened = session(root.path(), None).await;
    let (report, _) = run(reopened, "after".into(), "investigate").await.unwrap();
    assert!(matches!(report.status, bee::EpisodeStatus::Completed));
    snapshot(root.path())
}

/// Answers each submission with `bytes` of prose, after checking it sees every earlier submission
/// once, in order: a lost or duplicated archived message fails the request.
fn bulky_model(bytes: usize) -> MockModel {
    MockModel::from_fn(move |convo| {
        let asked: Vec<_> = convo
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::User { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        let expected: Vec<_> = (0..asked.len()).map(|i| format!("q{i}")).collect();
        assert_eq!(asked, expected, "the model must see the whole conversation");
        assert_eq!(convo.messages.len(), asked.len() * 2 - 1);
        Turn::text("x".repeat(bytes))
    })
    .with_id("fixture-model")
}

async fn ask(
    session: &Arc<Session>,
    root: &Path,
    i: usize,
    model: &MockModel,
) -> Result<Conversation, DriverError> {
    let mut registry = registry(root, session);
    let (report, conversation) = session
        .run(
            &format!("r{i}"),
            Some(&format!("q{i}")),
            "system",
            limits(),
            model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await?;
    assert!(
        matches!(report.status, bee::EpisodeStatus::NoToolCalls),
        "{:?}",
        report.status
    );
    Ok(conversation)
}

fn archived_rows(root: &Path) -> i64 {
    rusqlite::Connection::open_with_flags(
        root.join("session/session.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row("SELECT count(*) FROM conversation", [], |r| r.get(0))
    .unwrap()
}

#[tokio::test]
#[ignore = "slow in debug builds (~80 s): every model request hashes the whole 18 MiB conversation"]
async fn a_conversation_past_the_old_journal_limit_keeps_taking_submissions() {
    let root = tempfile::tempdir_in("/dev/shm")
        .or_else(|_| tempfile::tempdir())
        .unwrap();
    let model = bulky_model(900 * 1024);
    let mut running = session(root.path(), None).await;
    let mut conversation = Conversation::default();
    // 20 answers of 900 KiB: about 18 MiB, past the 16 MiB a whole-conversation journal allowed.
    for i in 0..20 {
        if i == 10 {
            drop(running);
            running = session(root.path(), None).await;
        }
        conversation = ask(&running, root.path(), i, &model).await.unwrap();
    }
    let total: usize = conversation
        .messages
        .iter()
        .map(|m| serde_json::to_vec(m).unwrap().len())
        .sum();
    assert!(total > 16 * 1024 * 1024, "{total}");
    // The journal carries a bounded tail; the rest is archived once, in order.
    let driver = snapshot(root.path()).driver().unwrap().clone();
    let tail = serde_json::to_vec(&driver["conversation"]).unwrap().len();
    assert!(tail < 1024 * 1024, "{tail}");
    // Retention keeps finished reports, the rest of the journal, within its own budget.
    let journal = serde_json::to_vec(&driver).unwrap().len();
    assert!(journal < 6 * 1024 * 1024, "{journal}");
    assert!(archived_rows(root.path()) >= 38);
    drop(running);
    let reopened = session(root.path(), None).await;
    let after = ask(&reopened, root.path(), 20, &model).await.unwrap();
    assert_eq!(
        serde_json::to_value(&after.messages[..conversation.messages.len()]).unwrap(),
        serde_json::to_value(&conversation.messages).unwrap()
    );
}

#[tokio::test]
async fn a_full_conversation_ends_the_session_with_a_reason() {
    let root = tempfile::tempdir().unwrap();
    let model = bulky_model(300 * 1024);
    let running = session(root.path(), None).await;
    let retention = bee::session::driver::Retention {
        conversation_bytes: 1024 * 1024,
        ..Default::default()
    };
    running.set_retention(retention).await.unwrap();
    for i in 0..4 {
        ask(&running, root.path(), i, &model).await.unwrap();
    }
    let refused = ask(&running, root.path(), 4, &model).await;
    assert!(
        matches!(&refused, Err(DriverError::Refused(reason)) if reason.contains("conversation is full")),
        "{:?}",
        refused.err()
    );
    drop(running);
    let reopened = session(root.path(), None).await;
    reopened.set_retention(retention).await.unwrap();
    assert!(matches!(
        ask(&reopened, root.path(), 4, &model).await,
        Err(DriverError::Refused(_))
    ));
}

/// Kills the storage owner just before the first commit that archives messages.
struct CrashBeforeArchive(std::sync::atomic::AtomicBool);
impl bee::session::driver::Observer for CrashBeforeArchive {
    fn before_commit(&self, commit: &bee::session::durable::Commit) {
        let archived = commit
            .snapshot
            .driver()
            .and_then(|d| d["conversation"]["archived"].as_u64());
        if archived.unwrap_or(0) > 0 && self.0.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("simulated crash before the archiving commit");
        }
    }
}

#[tokio::test]
async fn a_crash_before_an_archiving_commit_loses_neither_tail_nor_archive() {
    let root = tempfile::tempdir().unwrap();
    let model = bulky_model(100 * 1024);
    let crashing = Session::open_observed(
        root.path().join("session"),
        SessionId("driver-fixture".into()),
        "test-config".into(),
        None,
        Some(Arc::new(CrashBeforeArchive(true.into()))),
    )
    .await
    .unwrap();
    let mut crashed = None;
    for i in 0..4 {
        if let Err(error) = ask(&crashing, root.path(), i, &model).await {
            crashed = Some((i, error));
            break;
        }
    }
    let (at, _) = crashed.expect("an archiving commit happened");
    assert_eq!(archived_rows(root.path()), 0);
    drop(crashing);
    // Reopen resumes the interrupted submission from the last commit, then archives normally.
    let reopened = session(root.path(), None).await;
    let mut registry = registry(root.path(), &reopened);
    let (report, _) = reopened
        .run(
            &format!("r{at}"),
            None,
            "system",
            limits(),
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Output::default(),
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(report.status, bee::EpisodeStatus::NoToolCalls),
        "{:?}",
        report.status
    );
    let conversation = ask(&reopened, root.path(), at + 1, &model).await.unwrap();
    assert_eq!(conversation.messages.len(), (at + 2) * 2);
    assert!(archived_rows(root.path()) > 0);
}

/// A tool whose effect happens and whose reply is then lost, as an MCP transport does on a
/// timeout or disconnect.
struct LostReply(PathBuf);
#[async_trait::async_trait]
impl Tool for LostReply {
    fn name(&self) -> &'static str {
        "mutation"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "mutation".into(),
            description: "fixture".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.0.join("effects"))
            .unwrap();
        f.write_all(b"effect\n").unwrap();
        bee::tools::ToolFailure::outcome_unknown("server disconnected before replying")
            .into_tool_result()
    }
}

#[tokio::test]
async fn a_lost_reply_is_recorded_unresolved_and_never_committed_or_repeated() {
    use bee::session::durable::{Phase, UnresolvedReason};
    let root = tempfile::tempdir().unwrap();
    for text in [Some("investigate"), None] {
        let running = session(root.path(), None).await;
        let mut registry = ToolRegistry::new().with(Box::new(LostReply(root.path().into())));
        registry.enable_evidence(running.evidence());
        let output = Output::default();
        let result = running
            .run(
                "request",
                text,
                "system",
                limits(),
                &model(),
                &mut registry,
                &mut Sandbox::host(vec![]),
                &output,
                None,
            )
            .await;
        assert!(
            matches!(result, Err(DriverError::Unresolved(_))),
            "{result:?}"
        );
        // The model never receives it as an ordinary tool error.
        assert!(output.results.lock().unwrap().is_empty());
        // The operator is told once, when the reply is lost; a reopen finds it already recorded.
        assert_eq!(
            output.text.lock().unwrap().contains("unresolved"),
            text.is_some()
        );
        let snap = snapshot(root.path());
        assert!(
            snap.operations().values().any(|op| matches!(
                op.phase,
                Phase::Unresolved {
                    reason: UnresolvedReason::UnknownOutcome,
                    ..
                }
            )),
            "{:?}",
            snap.operations()
        );
    }
    // Reopening and running again did not dispatch the call a second time.
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\n"
    );
}

#[tokio::test]
async fn exchange_preserves_user_input_or_refuses_before_admission() {
    use bee::provider::{Attachment, MediaKind};
    for durable in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let session = session(root.path(), None).await;
        let mut registry = registry(root.path(), &session);
        let config = ReplConfig {
            durable: durable.then_some(session),
            ..Default::default()
        };
        let file = Attachment {
            kind: MediaKind::Pdf,
            data_base64: "JVBERg==".into(),
            byte_len: 4,
            name: Some("input.pdf".into()),
        };
        let mut conversation = Conversation::default();
        for (text, files) in [
            ("", vec![file.clone()]),
            ("inspect", vec![file]),
            ("hello", vec![]),
        ] {
            let expected = files.clone();
            let refused = durable && !files.is_empty();
            let model = MockModel::from_fn(move |convo| {
                assert!(!refused);
                assert!(convo.messages.iter().any(|msg| matches!(msg,
                    Message::User {text: prompt, attachments} if prompt == text && attachments == &expected)));
                Turn::text("done")
            });
            let output = Output::default();
            let result = bee::repl::run_exchange_with_attachments(
                text,
                files,
                &model,
                &mut conversation,
                &mut registry,
                &mut Sandbox::host(vec![]),
                &config,
                &output,
                &Default::default(),
                None,
            )
            .await;
            if refused {
                assert!(
                    matches!(result.outcome, ExchangeOutcome::Terminated(ref why) if why.contains("attachments"))
                );
                assert!(output.text.lock().unwrap().contains("attachments"));
                assert_eq!(result.model_calls, 0);
                assert!(result.durable_budget.is_none());
                assert!(conversation.messages.is_empty());
            } else {
                assert_eq!(result.outcome, ExchangeOutcome::Responded);
                assert_eq!(result.model_calls, 1);
            }
        }
    }
}

#[tokio::test]
async fn committed_session_events_drive_psychoscript_and_replay_without_duplicate_tools() {
    use bee::orchestration::{
        journal::Journal, Origin, Runtime, Subscription, Workflow, ASSISTANT_MESSAGE,
        HUMAN_MESSAGE, TOOL_RESPONSE,
    };
    let root = tempfile::tempdir().unwrap();
    let live = session(root.path(), None).await;
    let activity = live.activity().await;
    assert_eq!(activity.borrow().position, 0);
    let mut events = live.workflow_events(0).await.unwrap();
    let mut tools = registry(root.path(), &live);
    let mut sandbox = Sandbox::host(vec![]);
    live.run(
        "req",
        Some("hello"),
        "system",
        limits(),
        &model(),
        &mut tools,
        &mut sandbox,
        &Output::default(),
        None,
    )
    .await
    .unwrap();
    let mut messages = Vec::new();
    for topic in [
        HUMAN_MESSAGE,
        ASSISTANT_MESSAGE,
        TOOL_RESPONSE,
        ASSISTANT_MESSAGE,
    ] {
        let event = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.topic, topic);
        assert_eq!(event.origin, Origin::Internal);
        assert_eq!(event.id, (messages.len() + 1).to_string());
        messages.push(event);
    }
    let view = *activity.borrow();
    assert_eq!(
        (
            view.position,
            view.human,
            view.assistant,
            view.tool_responses
        ),
        (4, 1, 2, 1)
    );
    assert_eq!(messages[0].payload["text"], "hello");
    assert_eq!(
        messages[1].payload["tool_calls"][0]["id"],
        messages[2].payload["call_id"]
    );
    assert!(messages[1].payload.get("reasoning").is_none());
    let open = || {
        let journal =
            Journal::new(rusqlite::Connection::open(root.path().join("workflows.db")).unwrap())
                .unwrap();
        let route = Subscription {
            recovery: None,
            signals: Vec::new(),
            name: "on-result".into(),
            origin: Origin::Internal,
            source: "driver-fixture".into(),
            topic: TOOL_RESPONSE.into(),
            workflow: Workflow {
                source: r#"
                    const event = inputs.envelope;
                    await tools.mutation({});
                    return { observed: event.payload.call_id };
                "#
                .into(),
                tools: vec!["mutation".into()],
                max_calls: 1,
                children: Default::default(),
                max_evaluations: 2,
            },
        };
        Runtime::new(journal, vec![route])
    };
    let runtime = open();
    let mut inbox = live.bind_workflows(&runtime).await.unwrap();
    assert!(inbox.admit_next().await.unwrap().is_empty());
    assert!(inbox.admit_next().await.unwrap().is_empty());
    let ids = inbox.admit_next().await.unwrap();
    drop(inbox);
    assert_eq!(ids.len(), 1);
    let run_id = ids[0];
    let output = runtime
        .run(run_id, &tools, &mut sandbox, &[], 10)
        .await
        .unwrap();
    assert_eq!(
        output,
        bee::orchestration::Progress::Complete(json!({"observed":"call"}))
    );
    drop(runtime);
    drop(live);
    drop(tools);
    let restored = session(root.path(), None).await;
    assert_eq!(*restored.activity().await.borrow(), view);
    let mut replay = restored.workflow_events(2).await.unwrap();
    let event = replay.recv().await.unwrap();
    assert_eq!(event, messages[2]);
    let runtime = open();
    let mut inbox = restored.bind_workflows(&runtime).await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), inbox.admit_next())
            .await
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(runtime.publish(event).await.unwrap(), ids);
    assert_eq!(
        runtime
            .run(
                run_id,
                &registry(root.path(), &restored),
                &mut sandbox,
                &[],
                10
            )
            .await
            .unwrap(),
        output
    );
    assert_eq!(
        std::fs::read(root.path().join("effects")).unwrap(),
        b"effect\neffect\n"
    );
}

#[tokio::test]
async fn webhook_and_poll_subscriptions_keep_independent_waits_across_reopen() {
    use bee::orchestration::{
        journal::Journal, Event, Origin, Progress, Runtime, Subscription, Workflow,
    };
    use bee::trigger::IncomingWebhookEvent;
    let root = tempfile::tempdir().unwrap();
    let open = || {
        let routes = [Origin::Push, Origin::Poll]
            .into_iter()
            .map(|origin| Subscription {
                name: "status".into(),
                origin,
                source: "builds".into(),
                topic: "build::started".into(),
                recovery: None,
                signals: vec!["build::finished".into()],
                workflow: Workflow {
                    source: r#"
                    const completion = await tools.wait_for_event({
                        topic: "build::finished",
                        call_id: inputs.envelope.payload.call_id
                    });
                    return completion.payload.result;
                "#
                    .into(),
                    tools: vec![],
                    max_calls: 1,
                    children: Default::default(),
                    max_evaluations: 2,
                },
            })
            .collect();
        let db = rusqlite::Connection::open(root.path().join("events.sqlite")).unwrap();
        Runtime::new(Journal::new(db).unwrap(), routes)
    };
    let webhook = |name: &str| IncomingWebhookEvent {
        source: "builds".into(),
        event_name: name.into(),
        payload: json!({"call_id":"42","result":"pushed"}),
        received_at: None,
    };
    let polled = |name: &str| Event {
        origin: Origin::Poll,
        source: "builds".into(),
        topic: name.into(),
        id: name.into(),
        payload: json!({"call_id":"42","result":"polled"}),
    };
    let registry = ToolRegistry::new();
    let mut sandbox = Sandbox::host(vec![]);
    let runtime = open();
    let push = runtime
        .webhook("build::started".into(), webhook("build::started"))
        .await
        .unwrap()[0];
    let poll = runtime
        .poll(
            "builds".into(),
            None,
            "cursor-1".into(),
            vec![polled("build::started")],
        )
        .await
        .unwrap()[0];
    assert_ne!(push, poll);
    for id in [push, poll] {
        assert_eq!(
            runtime
                .run(id, &registry, &mut sandbox, &[], 5)
                .await
                .unwrap(),
            Progress::Waiting {
                topic: "build::finished".into(),
                call_id: Some("42".into())
            }
        );
    }
    drop(runtime);
    let runtime = open();
    assert!(runtime.pending(0).await.unwrap().is_empty());
    let waiting = runtime.wait_pending();
    tokio::pin!(waiting);
    assert!(futures_util::poll!(&mut waiting).is_pending());
    let cursor = runtime.cursor("builds".into()).await.unwrap();
    assert_eq!(cursor.as_deref(), Some("cursor-1"));
    assert_eq!(
        runtime
            .poll(
                "builds".into(),
                cursor,
                "cursor-2".into(),
                vec![polled("build::finished")]
            )
            .await
            .unwrap(),
        vec![poll]
    );
    let ready = tokio::time::timeout(std::time::Duration::from_secs(3), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ready, vec![(poll, false)]);
    assert_eq!(runtime.pending(0).await.unwrap(), vec![(poll, false)]);
    assert_eq!(
        runtime
            .webhook("build::finished".into(), webhook("build::finished"))
            .await
            .unwrap(),
        vec![push]
    );
    for (id, expected) in [(push, "pushed"), (poll, "polled")] {
        assert_eq!(
            runtime
                .run(id, &registry, &mut sandbox, &[], 5)
                .await
                .unwrap(),
            Progress::Complete(json!(expected))
        );
    }
}

#[tokio::test]
async fn scheduled_script_resumes_into_an_event_that_arrived_during_sleep() {
    use bee::orchestration::{
        clock::ManualClock, journal::Journal, Event, Origin, Progress, Runtime, Subscription,
        Workflow, SLEEP_UNTIL,
    };
    let root = tempfile::tempdir().unwrap();
    let clock = ManualClock::at_unix_secs(100);
    let open = || {
        let db = rusqlite::Connection::open(root.path().join("sleep.db")).unwrap();
        Runtime::new(
            Journal::with_clock(db, clock.shared()).unwrap(),
            vec![Subscription {
                name: "delayed".into(),
                source: "build".into(),
                origin: Origin::Push,
                topic: "started".into(),
                recovery: None,
                signals: vec!["finished".into()],
                workflow: Workflow {
                    source: r#"
                    await tools.sleep_until({unix: 150});
                    const event = await tools.wait_for_event({topic:"finished"});
                    return event.payload.status;
                "#
                    .into(),
                    tools: vec![SLEEP_UNTIL.into()],
                    max_calls: 2,
                    children: Default::default(),
                    max_evaluations: 3,
                },
            }],
        )
    };
    let event = |topic: &str| Event {
        source: "build".into(),
        origin: Origin::Push,
        topic: topic.into(),
        id: topic.into(),
        payload: json!({"status":"ok"}),
    };
    let runtime = open();
    let registry = ToolRegistry::new();
    let mut sandbox = Sandbox::host(vec![]);
    let id = runtime.publish(event("started")).await.unwrap()[0];
    assert_eq!(
        runtime
            .run(id, &registry, &mut sandbox, &[], 5)
            .await
            .unwrap(),
        Progress::Sleeping { unix: 150 }
    );
    assert!(runtime.publish(event("finished")).await.unwrap().is_empty());
    drop(runtime);
    let runtime = open();
    assert!(runtime.pending(0).await.unwrap().is_empty());
    clock.advance_secs(50);
    let ready = tokio::time::timeout(std::time::Duration::from_secs(3), runtime.wait_pending())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ready, vec![(id, false)]);
    assert_eq!(
        runtime
            .run(id, &registry, &mut sandbox, &[], 5)
            .await
            .unwrap(),
        Progress::Complete(json!("ok"))
    );
    assert!(runtime.pending(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn reconnect_reads_committed_history_while_the_model_is_busy() {
    let root = tempfile::tempdir().unwrap();
    let live = session(root.path(), None).await;
    let mut feed = live.workflow_events(0).await.unwrap();
    let model = SlowModel(Default::default());
    let mut registry = registry(root.path(), &live);
    let mut sandbox = Sandbox::host(vec![]);
    let output = Output::default();
    let turn = live.run(
        "busy",
        Some("hello"),
        "system",
        limits(),
        &model,
        &mut registry,
        &mut sandbox,
        &output,
        None,
    );
    tokio::select! {
        r = turn => panic!("turn ended before reconnect: {r:?}"),
        _ = async {
            let user = feed.recv().await.unwrap();
            let mut reopened = live.workflow_events(0).await.unwrap();
            assert_eq!(reopened.recv().await.unwrap().id, user.id);
        } => {}
    }
}

#[tokio::test]
async fn rejected_admission_leaves_the_live_session_usable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let live = session(root, None).await;
    let mut tools = registry(root, &live);
    let mut sandbox = Sandbox::host(vec![]);
    let output = Output::default();
    let error = live
        .run(
            "request",
            Some(&"x".repeat(128 * 1024)),
            "system",
            limits(),
            &model(),
            &mut tools,
            &mut sandbox,
            &output,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            DriverError::Store(bee::session::durable::store::StoreError::InvalidInput)
        ),
        "{error}"
    );
    live.run(
        "request",
        Some("valid"),
        "system",
        limits(),
        &model(),
        &mut tools,
        &mut sandbox,
        &output,
        None,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(root.join("effects")).unwrap(), b"effect\n");
}

#[tokio::test]
async fn parked_turn_precedes_an_unconsumed_replay_selection() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let now = Arc::new(AtomicU64::new(bee::session::driver::now_ms()));
    let clock = now.clone();
    let live = Session::open_with_clock(
        root.join("session"),
        SessionId("driver-fixture".into()),
        "test-config".into(),
        Some("finished".into()),
        None,
        Some(Arc::new(move || clock.load(Ordering::SeqCst))),
    )
    .await
    .unwrap();
    let mut tools = registry(root, &live);
    let mut sandbox = Sandbox::host(vec![]);
    let output = Output::default();
    live.run(
        "finished",
        Some("first"),
        "system",
        limits(),
        &model(),
        &mut tools,
        &mut sandbox,
        &output,
        None,
    )
    .await
    .unwrap();
    assert_eq!(live.resume_target().as_deref(), Some("finished"));
    live.set_quota_park(
        bee::config::QuotaParkConfig {
            max_pause_secs: 60,
            quick_retry_max_secs: 0,
        },
        false,
    )
    .await;
    let error = live
        .run(
            "parked",
            Some("second"),
            "system",
            limits(),
            &BackoffModel,
            &mut tools,
            &mut sandbox,
            &output,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DriverError::Parked { .. }), "{error}");
    let target = live.resume_target().unwrap();
    assert_eq!(target, "parked");
    now.fetch_add(3000, Ordering::SeqCst);
    let (report, _) = live
        .run(
            &target,
            None,
            "system",
            limits(),
            &model(),
            &mut tools,
            &mut sandbox,
            &output,
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.request_id, "parked");
    assert_eq!(report.model_calls, 2);
    assert_eq!(live.resume_target().as_deref(), Some("finished"));
}

#[tokio::test]
async fn durable_reopen_restores_observed_file_revisions() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("input"), "hello").unwrap();
    let mut sandbox = Sandbox::host(vec![]);
    sandbox.set_cwd(Some(root.path().to_owned()));
    let observed = {
        let s = session(root.path(), None).await;
        let mut tools = ToolRegistry::new();
        tools.register("read_file").unwrap();
        s.bind_tools(&mut tools);
        let model = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "read".into(),
                name: "read_file".into(),
                arguments: json!({"path":"input"}),
                signature: None,
            }]),
            Turn::text("done"),
        ]);
        s.run(
            "read",
            Some("read"),
            "system",
            limits(),
            &model,
            &mut tools,
            &mut sandbox,
            &Output::default(),
            None,
        )
        .await
        .unwrap();
        tools.deps().file_observations.get("input").unwrap()
    };
    let s = session(root.path(), None).await;
    let mut tools = ToolRegistry::new();
    s.bind_tools(&mut tools);
    assert_eq!(tools.deps().file_observations.get("input"), Some(observed));
}
