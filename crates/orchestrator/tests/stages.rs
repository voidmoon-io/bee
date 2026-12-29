#![cfg(feature = "sqlite")]

use bee_core::workflow::{StageStatus, WorkflowSpec};
use bee_orchestrator::{
    conversation::Usage,
    journal::Journal,
    spend::Pricing,
    workflow::{
        execution::{run, Host, Invocation, Program, WorkflowRunError},
        StageRecord,
    },
};
use rusqlite::Connection;
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
struct Catalog;
impl Pricing for Catalog {
    fn cost(_: &str, _: &Usage) -> Option<f64> {
        None
    }
}

#[derive(Clone, Default)]
struct Worker(Arc<Mutex<Vec<Option<usize>>>>);

#[async_trait::async_trait]
impl Host for Worker {
    type Pricing = Catalog;
    async fn execute(&self, op: Invocation<'_, Catalog>) -> Result<StageRecord, WorkflowRunError> {
        self.0.lock().unwrap().push(op.index);
        if op.index == Some(1) && self.0.lock().unwrap().len() == 3 {
            std::future::pending::<()>().await;
        }
        Ok(StageRecord {
            stage_id: op.stage_id.to_owned(),
            kind: op.stage.kind,
            status: StageStatus::Completed,
            output: op
                .item
                .cloned()
                .unwrap_or(json!({"targets":["first","second"]})),
            next_target: String::new(),
            llm_calls: u32::from(op.item.is_some()),
            tool_calls: 0,
            duration_ms: 0,
            error: None,
            transcript_path: None,
            transcript_paths: vec![],
            exit_gate_unmet: vec![],
        })
    }
}

fn program() -> Program {
    with_limits(10, 1)
}

fn with_limits(turns: u32, concurrency: usize) -> Program {
    let spec = WorkflowSpec::from_toml(
        r#"
version=1
name="recovery"
entry="discover"
timeout_secs=60
max_turns=10
[stages.discover]
kind="deterministic"
tool="search"
[[stages.discover.transitions]]
when="completed"
to="analyze"
[stages.analyze]
kind="agent"
task="Analyze."
timeout_secs=5
foreach="discover.targets"
max_concurrent=4
"#,
    )
    .unwrap();
    let mut spec = spec;
    spec.max_turns = turns;
    Program::compile(&spec, Default::default(), None, concurrency).unwrap()
}

#[tokio::test(start_paused = true)]
async fn cancellation_preserves_committed_items_and_replay_refuses_a_gap() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("journal.db");
    let open = || Journal::new(Connection::open(&path).unwrap()).unwrap();
    let worker = Worker::default();
    let execute = |resume, mut db: Journal| {
        let worker = worker.clone();
        async move { run(program(), worker, "run".into(), resume, Some(&mut db)).await }
    };
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(1), execute(false, open()))
            .await
            .is_err()
    );
    assert_eq!(*worker.0.lock().unwrap(), [None, Some(0), Some(1)]);
    let reader = Journal::open_read_only(&path).unwrap();
    assert!(reader.stage_timeline("missing").unwrap().is_none());
    let partial = reader.stage_timeline("run").unwrap().unwrap();
    assert_eq!(partial["status"], "running");
    assert_eq!(partial["next"], "analyze");
    assert_eq!(
        partial["partial"],
        json!([{"stage":"analyze","indices":[0]}])
    );
    assert!(!partial.to_string().contains("first"));
    assert!(execute(false, open()).await.is_err());
    assert!(matches!(
        execute(true, open()).await,
        Err(WorkflowRunError::Journal(
            bee_orchestrator::journal::Error::UncertainStage
        ))
    ));
    let claim = partial["uncertain"][0]["sequence"].as_i64().unwrap();
    assert_eq!(partial["uncertain"][0]["index"], 1);
    assert!(open().reconcile_stage("run", claim - 1, None).is_err());
    open().reconcile_stage("run", claim, None).unwrap();
    assert!(open().reconcile_stage("run", claim, None).is_err());
    let report = execute(true, open()).await.unwrap();
    assert_eq!(report.outputs["analyze"], json!(["first", "second"]));
    assert_eq!(report.turns_remaining, 8);
    assert_eq!(execute(true, open()).await.unwrap().stages, report.stages);
    let timeline = reader.stage_timeline("run").unwrap().unwrap();
    assert_eq!(timeline["status"], "completed");
    assert_eq!(timeline["llm_calls"], 2);
    assert_eq!(timeline["partial"], json!([]));
    let steps = timeline["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2);
    for (sequence, stage) in ["discover", "analyze"].iter().enumerate() {
        assert_eq!(steps[sequence]["sequence"], sequence);
        assert_eq!(steps[sequence]["stage"], *stage);
        assert_eq!(steps[sequence]["status"], "completed");
    }
    assert!(!timeline.to_string().contains("first"));
    assert!(!timeline.to_string().contains("second"));
    Connection::open(&path)
        .unwrap()
        .execute("DELETE FROM orch_stage_receipts WHERE sequence=3", [])
        .unwrap();
    assert!(matches!(
        reader.stage_timeline("run"),
        Err(bee_orchestrator::journal::Error::Invalid)
    ));
    assert!(matches!(
        execute(true, open()).await,
        Err(WorkflowRunError::Journal(_))
    ));
    assert_eq!(*worker.0.lock().unwrap(), [None, Some(0), Some(1), Some(1)]);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_agent_cannot_outlive_its_deadline() {
    let worker = Worker::default();
    let result = run(program(), worker, "run".into(), false, None).await;
    assert!(matches!(result, Err(WorkflowRunError::DeadlineExceeded)));
}

#[derive(Clone)]
struct CrashHost(std::path::PathBuf);
impl CrashHost {
    fn boundary(&self, name: &str) {
        if std::env::var("BEE_STAGE_TEST_POINT").as_deref() == Ok(name) {
            std::fs::write(self.0.join("paused"), name).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(30));
            panic!("parent did not stop the child");
        }
    }
}
fn single_write() -> Program {
    let spec = WorkflowSpec::from_toml(
        r#"
version=1
name="once"
entry="write"
timeout_secs=120
[stages.write]
kind="deterministic"
tool="bash"
args={command="true"}
"#,
    )
    .unwrap();
    Program::compile(&spec, Default::default(), None, 1).unwrap()
}

#[async_trait::async_trait]
impl Host for CrashHost {
    type Pricing = Catalog;
    async fn execute(&self, op: Invocation<'_, Catalog>) -> Result<StageRecord, WorkflowRunError> {
        use bee_orchestrator::{conversation::ToolCall, journal::StageEffects};
        use std::io::Write;
        self.boundary("stage-claim");
        let db = Journal::open_existing(&self.0.join("journal")).unwrap();
        let effects = StageEffects::new(db, op.run_id.into(), op.attempt.unwrap())?;
        let n = effects.claim(&ToolCall {
            id: "write".into(),
            name: "bash".into(),
            arguments: json!({}),
            signature: None,
        })?;
        self.boundary("effect-claim");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.0.join("count"))
            .unwrap();
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
        self.boundary("write");
        effects.settle(n, &json!("written"))?;
        self.boundary("tool-receipt");
        effects.finish()?;
        let mut result = Worker::default().execute(op).await?;
        result.tool_calls = 1;
        result.output = json!("written");
        Ok(result)
    }
}

#[tokio::test]
#[ignore = "subprocess fixture invoked by stage crash tests"]
async fn stage_crash_child() {
    let Ok(dir) = std::env::var("BEE_STAGE_TEST_DIR") else {
        return;
    };
    let host = CrashHost(dir.into());
    let mut db = Journal::new(Connection::open(host.0.join("journal")).unwrap()).unwrap();
    run(
        single_write(),
        host.clone(),
        "once".into(),
        false,
        Some(&mut db),
    )
    .await
    .unwrap();
    host.boundary("stage-receipt");
}

#[tokio::test]
async fn kill_at_each_stage_boundary_then_restore_and_resume_once() {
    use bee_orchestrator::journal::{stages::VerifiedStage, Error};
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    for point in [
        "stage-claim",
        "effect-claim",
        "write",
        "tool-receipt",
        "stage-receipt",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "stage_crash_child", "--ignored"])
            .env("BEE_STAGE_TEST_DIR", root)
            .env("BEE_STAGE_TEST_POINT", point)
            .spawn()
            .unwrap();
        let started = Instant::now();
        while !root.join("paused").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "child exited at {point}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "timeout at {point}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let backup = root.join("restored");
        Connection::open(root.join("journal"))
            .unwrap()
            .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
            .unwrap();
        let mut db = Journal::open_existing(&backup).unwrap();
        let t = db.stage_timeline("once").unwrap().unwrap();
        let host = CrashHost(root.to_owned());
        if point != "stage-receipt" {
            let result = run(
                single_write(),
                host.clone(),
                "once".into(),
                true,
                Some(&mut db),
            )
            .await;
            assert!(matches!(
                result,
                Err(WorkflowRunError::Journal(Error::UncertainStage))
            ));
            let claim = t["uncertain"][0]["sequence"].as_i64().unwrap();
            if point == "tool-receipt" {
                assert_eq!(db.stage_result("once", claim, 1).unwrap(), json!("written"));
                assert!(matches!(
                    db.reconcile_stage("once", claim, None),
                    Err(Error::InvalidControl)
                ));
            }
            let verified = root.join("count").exists().then(|| VerifiedStage {
                status: StageStatus::Completed,
                output: json!("written"),
                llm_calls: 0,
                tool_calls: 1,
                duration_ms: 1,
                spent_usd: 0.,
                unpriced_tokens: 0,
            });
            db.reconcile_stage("once", claim, verified).unwrap();
        }
        drop(db);
        std::fs::rename(&backup, root.join("journal")).unwrap();
        for _ in 0..2 {
            let mut db = Journal::open_existing(&root.join("journal")).unwrap();
            let report = run(
                single_write(),
                host.clone(),
                "once".into(),
                true,
                Some(&mut db),
            )
            .await
            .unwrap();
            assert_eq!(report.total_tool_calls, 1);
            assert_eq!(report.outputs["write"], json!("written"));
        }
        assert_eq!(std::fs::read(root.join("count")).unwrap(), b"x", "{point}");
    }
}

#[tokio::test]
async fn exhausted_fanout_never_claims_an_unadmitted_item() {
    let mut db = Journal::in_memory().unwrap();
    let worker = Worker::default();
    let result = run(
        with_limits(1, 4),
        worker.clone(),
        "limited".into(),
        false,
        Some(&mut db),
    )
    .await;
    assert!(
        matches!(result, Err(WorkflowRunError::TurnBudgetExhausted)),
        "{result:?}"
    );
    assert_eq!(*worker.0.lock().unwrap(), [None, Some(0)]);
    let history = db.stage_timeline("limited").unwrap().unwrap();
    assert_eq!(history["uncertain"], json!([]));
}
