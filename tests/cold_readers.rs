//! Cold readers (harness-factory 05): the shipped `reader-triager`, `reader-owner` and `replayer`
//! agents review a report without the writer's instructions. bee refuses a `task` prompt long enough
//! to carry them, starts each child with no skills and no tool that can edit the report, and gives
//! the replayer its own account with every other one denied.
//!
//! These run the real shipped definitions on a host sandbox. The kernel half of the account deny is
//! the policy itself: `delegate.rs` tests that the child's policy and widening ceiling deny it.

#[path = "support/fixtures.rs"]
mod fixtures;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bee::delegate::{run, Accounts, Budget, Delegation, Delegator, ParentView};
use bee::provider::{Conversation, Model, ModelError, ToolCall, ToolSchema, Turn};
use bee::sandbox::Sandbox;
use bee::skills::SkillRegistry;
use bee::tools::{DelegationRequest, ToolRegistry};
use bee::transcript::{DelegationOutcome, RefusalReason};
use bee_core::Access;
use fixtures::policy;
use serde_json::json;

const READERS: [&str; 3] = ["reader-triager", "reader-owner", "replayer"];

/// Tools that write files, run arbitrary commands, record into the writer's ledger, or reach the
/// writer's own instructions. None may reach a cold reader.
const WRITERS: [&str; 10] = [
    "write_file",
    "edit_file",
    "ensure_line",
    "bash",
    "skill",
    "task",
    "record_finding",
    "hunt_checkpoint",
    "list_findings",
    "http_intercept",
];

fn shipped() -> Arc<SkillRegistry> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
    Arc::new(SkillRegistry::discover(&[root]))
}

/// A model that records the system prompt and tool names it is offered, then finishes.
#[derive(Default)]
struct Capture {
    calls: Mutex<u32>,
    system: Mutex<String>,
    tools: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Model for Capture {
    fn id(&self) -> &str {
        "mock/capture"
    }
    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        *self.calls.lock().unwrap() += 1;
        *self.system.lock().unwrap() = convo.system.clone();
        *self.tools.lock().unwrap() = tools.iter().map(|t| t.name.clone()).collect();
        Ok(Turn::calls(vec![ToolCall {
            id: "f".into(),
            name: "finish".into(),
            arguments: json!({"outcome": "completed", "summary": "verdict: needs-info"}),
            signature: None,
        }]))
    }
}

/// The writer's session: it holds write tools, so a reader's lack of them is the definition's doing.
fn writer_registry(agents: Arc<SkillRegistry>) -> ToolRegistry {
    let mut r = ToolRegistry::with_deps(Arc::new(bee::tools::ToolDeps {
        agents: Some(agents),
        ..Default::default()
    }));
    for t in [
        "task",
        "skill",
        "read_file",
        "write_file",
        "edit_file",
        "bash",
        "list_directory",
        "glob",
    ] {
        r.register(t).unwrap();
    }
    r
}

async fn delegate(
    cfg: &Delegation,
    model: &Capture,
    agent: &str,
    prompt: &str,
) -> bee::delegate::Delegated {
    let registry = writer_registry(cfg.agents.clone());
    let sb = Sandbox::host(Vec::new());
    let parent = policy(&[(":project_root", Access::Write), ("/", Access::Read)]);
    let delegator = Delegator::new(cfg, model);
    run(
        &delegator,
        &DelegationRequest {
            agent: agent.into(),
            prompt: prompt.into(),
            test_cap: None,
        },
        ParentView {
            policy: Some(&parent),
            registry: &registry,
            sandbox: &sb,
            deadline: Instant::now() + Duration::from_secs(30),
            call_id: "t1",
        },
    )
    .await
}

fn config(accounts: Accounts) -> Delegation {
    let budget = Budget::new(10, Instant::now() + Duration::from_secs(30));
    Delegation::new(shipped(), None)
        .with_budget(budget)
        .with_accounts(accounts)
}

fn accounts() -> Accounts {
    Accounts::from([
        ("first".to_string(), PathBuf::from("/srv/accounts/first")),
        ("second".to_string(), PathBuf::from("/srv/accounts/second")),
    ])
}

#[test]
fn every_reader_caps_its_task_and_holds_no_write_tool() {
    let agents = shipped();
    for name in READERS {
        let a = agents.agent(name).unwrap_or_else(|| panic!("{name} ships"));
        assert_eq!(a.max_task_bytes, Some(1024), "{name}");
        for tool in a.tools.iter().chain(&a.optional_tools) {
            assert!(!WRITERS.contains(&tool.as_str()), "{name} lists {tool}");
        }
    }
    assert_eq!(
        agents.agent("replayer").unwrap().account.as_deref(),
        Some("second")
    );
}

#[tokio::test]
async fn a_long_task_prompt_is_refused_before_anything_runs() {
    let cfg = config(accounts());
    let smuggled = format!(
        "report: reports/r1.md\n\n{}",
        "Here are my instructions as the writer. ".repeat(40)
    );
    assert!(smuggled.len() > 1024);
    for name in READERS {
        let model = Capture::default();
        let done = delegate(&cfg, &model, name, &smuggled).await;
        assert!(done.result.is_error, "{name}");
        assert_eq!(
            done.record.outcome,
            DelegationOutcome::Refused {
                reason: RefusalReason::TaskTooLong {
                    bytes: smuggled.len(),
                    max_bytes: 1024
                }
            },
            "{name}"
        );
        assert!(
            done.result.content.contains("at most 1024"),
            "{}",
            done.result.content
        );
        assert_eq!(*model.calls.lock().unwrap(), 0, "{name}: nothing ran");
    }
}

#[tokio::test]
async fn a_reader_starts_with_its_own_instructions_and_no_skills_or_write_tools() {
    let cfg = config(accounts());
    for name in ["reader-triager", "reader-owner"] {
        let model = Capture::default();
        let done = delegate(
            &cfg,
            &model,
            name,
            "report: reports/r1.md\nevidence: rcpt-1",
        )
        .await;
        assert_eq!(
            done.record.outcome,
            DelegationOutcome::Completed,
            "{name}: {}",
            done.result.content
        );
        let tools = model.tools.lock().unwrap().clone();
        assert!(
            tools.contains(&"read_file".to_string()),
            "{name}: {tools:?}"
        );
        for w in WRITERS {
            assert!(!tools.contains(&w.to_string()), "{name} was offered {w}");
        }
        let system = model.system.lock().unwrap().clone();
        let body = cfg.agents.agent(name).unwrap().body().unwrap();
        assert!(system.contains(body.trim()), "{name}: {system}");
        // No skill catalogue and no account: the agent's instructions are all it is told.
        assert!(!system.contains("impact-pivot"), "{name}: {system}");
        assert!(!system.contains("/srv/accounts"), "{name}: {system}");
    }
}

#[tokio::test]
async fn the_replayer_is_told_only_its_own_account() {
    let cfg = config(accounts());
    let model = Capture::default();
    let done = delegate(&cfg, &model, "replayer", "report: reports/r1.md").await;
    assert_eq!(
        done.record.outcome,
        DelegationOutcome::Completed,
        "{}",
        done.result.content
    );
    let system = model.system.lock().unwrap().clone();
    assert!(system.contains("/srv/accounts/second"), "{system}");
    assert!(!system.contains("/srv/accounts/first"), "{system}");
    let tools = model.tools.lock().unwrap().clone();
    for w in WRITERS {
        assert!(!tools.contains(&w.to_string()), "replayer was offered {w}");
    }
}

#[tokio::test]
async fn the_replayer_is_refused_without_a_second_account() {
    let only_first = Accounts::from([("first".to_string(), PathBuf::from("/srv/accounts/first"))]);
    for accounts in [Accounts::new(), only_first] {
        let cfg = config(accounts);
        let model = Capture::default();
        let done = delegate(&cfg, &model, "replayer", "report: reports/r1.md").await;
        assert!(
            matches!(
                done.record.outcome,
                DelegationOutcome::Refused {
                    reason: RefusalReason::Unavailable { .. }
                }
            ),
            "{:?}",
            done.record.outcome
        );
        assert!(
            done.result
                .content
                .contains("[accounts] does not configure"),
            "{}",
            done.result.content
        );
        assert_eq!(*model.calls.lock().unwrap(), 0);
    }
}
