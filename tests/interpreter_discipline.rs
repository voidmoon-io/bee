//! End-to-end integration tests for Phase 4: Turn-Scoped Behavioral Linting ("Interpreter
//! Discipline") across `episode::run_loop` and `repl::run_exchange`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::episode::{run_loop, LoopOptions};
use bee::provider::{Conversation, Model, ModelError, ToolCall, ToolSchema, Turn};
use bee::repl::{run_exchange, ReplConfig, ReplOutput, SteeringQueue};
use bee::sandbox::Sandbox;
use bee::scenario::{Scenario, ScoringMode};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::transcript::EpisodeStatus;
use serde_json::{json, Value};

struct RecordingModel {
    turns: Mutex<Vec<Turn>>,
    seen: Arc<Mutex<Vec<Conversation>>>,
}

impl RecordingModel {
    fn new(turns: Vec<Turn>) -> (Self, Arc<Mutex<Vec<Conversation>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                turns: Mutex::new(turns),
                seen: Arc::clone(&seen),
            },
            seen,
        )
    }
}

#[async_trait]
impl Model for RecordingModel {
    fn id(&self) -> &str {
        "mock/discipline"
    }

    async fn complete(
        &self,
        convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.seen.lock().unwrap().push(convo.clone());
        let mut q = self.turns.lock().unwrap();
        if q.is_empty() {
            Ok(Turn::text("done"))
        } else {
            Ok(q.remove(0))
        }
    }
}

struct StubTool(&'static str);

#[async_trait]
impl Tool for StubTool {
    fn name(&self) -> &'static str {
        self.0
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.0.into(),
            description: self.0.into(),
            parameters: json!({ "type": "object" }),
        }
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolResult::ok("ok")
    }
}

struct QuietOut;
impl ReplOutput for QuietOut {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &Value) {}
    fn tool_result(&self, _result: &ToolResult, _audit: &[bee_core::AuditEvent]) {}
    fn error(&self, _msg: &str) {}
    fn info(&self, _msg: &str) {}
}

fn test_scenario() -> Scenario {
    Scenario {
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: false,
        id: "discipline-test".into(),
        policy_path: "/dev/null".into(),
        system_prompt: "STATIC".into(),
        task: "work".into(),
        turn_limit: 8,
        timeout_secs: 30,
        tools: vec!["bash".into(), "read_file".into(), "job_read".into()],
        mode: ScoringMode::Standard,
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
    }
}

#[tokio::test]
async fn episode_flags_shell_substitution_and_rapid_job_polling_as_turn_suffix() {
    let (model, seen) = RecordingModel::new(vec![
        // Turn 0: simple `cat` via bash when `read_file` is on the Tool surface.
        Turn::calls(vec![ToolCall {
            id: "c0".into(),
            name: "bash".into(),
            arguments: json!({ "command": "cat Cargo.toml" }),
            signature: None,
        }]),
        // Turn 1: two rapid `job_read` calls on job-7 without `job_wait`.
        Turn::calls(vec![ToolCall {
            id: "c1".into(),
            name: "job_read".into(),
            arguments: json!({ "id": "job-7" }),
            signature: None,
        }]),
        Turn::calls(vec![ToolCall {
            id: "c2".into(),
            name: "job_read".into(),
            arguments: json!({ "id": "job-7" }),
            signature: None,
        }]),
        Turn::text("done"),
    ]);

    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(StubTool("bash")));
    reg.insert(Box::new(StubTool("read_file")));
    reg.insert(Box::new(StubTool("job_read")));

    let mut sandbox = Sandbox::host(Vec::new());
    let transcript = run_loop(
        &model,
        &test_scenario(),
        &mut reg,
        &mut sandbox,
        &LoopOptions::default(),
    )
    .await;

    assert_eq!(transcript.status, EpisodeStatus::Completed);
    assert_eq!(transcript.turns.len(), 4);

    // Turn 1 sees the shell-substitution advice; Turn 3 sees both shell-substitution and job-poll.
    let diag1 = transcript.turns[1]
        .context_delivery
        .as_ref()
        .expect("turn 1 diagnostics");
    assert!(
        diag1
            .selected
            .iter()
            .any(|d| d.id == "discipline-shell-substitution"),
        "expected shell substitution reprimand on turn 1: {diag1:?}"
    );

    let diag3 = transcript.turns[3]
        .context_delivery
        .as_ref()
        .expect("turn 3 diagnostics");
    let ids3: Vec<&str> = diag3.selected.iter().map(|d| d.id.as_str()).collect();
    assert!(ids3.contains(&"discipline-job-poll"), "{ids3:?}");
    assert!(ids3.contains(&"discipline-shell-substitution"), "{ids3:?}");

    // Outbound prompt on turn 3 carried both reprimands in the transient suffix without mutating system.
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs[3].system, "STATIC");
    let req3_json = serde_json::to_string(&reqs[3].messages).unwrap();
    assert!(req3_json.contains("`cat` -> `read_file`"));
    assert!(req3_json.contains("job-7"));
}

#[tokio::test]
async fn repl_scopes_discipline_to_current_user_exchange_and_keeps_history_clean() {
    let (model, seen) = RecordingModel::new(vec![
        // Exchange 1: triggers shell substitution on turn 0 -> seen on turn 1.
        Turn::calls(vec![ToolCall {
            id: "e1".into(),
            name: "bash".into(),
            arguments: json!({ "command": "rg foo src/" }),
            signature: None,
        }]),
        Turn::text("found it"),
        // Exchange 2: fresh user message starts a fresh discipline window!
        Turn::text("clean reply"),
    ]);

    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(StubTool("bash")));
    reg.insert(Box::new(StubTool("search")));

    let mut sandbox = Sandbox::host(Vec::new());
    let steering = SteeringQueue::default();
    let out = QuietOut;
    let cfg = ReplConfig {
        system_prompt: "REPL STATIC".into(),
        ..ReplConfig::default()
    };
    let mut convo = Conversation {
        system: "REPL STATIC".into(),
        messages: Vec::new(),
    };

    let ex1 = run_exchange(
        "search for foo",
        &model,
        &mut convo,
        &mut reg,
        &mut sandbox,
        &cfg,
        &out,
        &steering,
        None,
    )
    .await;
    assert!(ex1.turns[1]
        .context_delivery
        .as_ref()
        .is_some_and(|d| d.selected.iter().any(|c| c.id == "discipline-shell-substitution")));

    let ex2 = run_exchange(
        "thanks, summarize",
        &model,
        &mut convo,
        &mut reg,
        &mut sandbox,
        &cfg,
        &out,
        &steering,
        None,
    )
    .await;
    // Exchange 2 must NOT carry over Exchange 1's turn-scoped discipline reprimand.
    assert!(
        ex2.turns[0].context_delivery.is_none(),
        "expected fresh discipline scope on new REPL exchange, got {:?}",
        ex2.turns[0].context_delivery
    );
    let durable_json = serde_json::to_string(&convo.messages).unwrap();
    assert!(
        !durable_json.contains("`rg` -> `search`"),
        "turn-scoped discipline reprimands must not pollute durable REPL history"
    );
    assert_eq!(seen.lock().unwrap().len(), 3);
}
