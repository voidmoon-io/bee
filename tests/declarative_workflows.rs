//! Integration tests for MOON-351: declarative typed multi-stage workflows (`bee workflow`),
//! offline static validation & attenuation, zero-LLM deterministic stages, bounded parallel
//! `foreach` fan-out, untrusted handoff framing, shared `Budget` / `SpendCap`, and checkpoint
//! resume across simulated crash.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bee::provider::{ToolSchema, Usage};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::workflow::{
    run_workflow, validate_workflow_file, AgentStageExecutor, AgentStageInput, AgentStageOutput,
    StageStatus, ValidateOptions, WorkflowRunError, WorkflowRunOptions, WorkflowRunStatus,
    WorkflowSpec, WorkflowStore,
};
use bee::Sandbox;
use serde_json::json;

struct ListTargetsTool {
    calls: Arc<AtomicUsize>,
    targets: Vec<String>,
}

#[async_trait]
impl Tool for ListTargetsTool {
    fn name(&self) -> &'static str {
        "search"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "search".into(),
            description: "Deterministic target discovery stub".into(),
            parameters: json!({"type": "object"}),
        }
    }

    async fn call(&self, _args: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        ToolResult::ok(json!({ "targets": self.targets }).to_string())
    }
}

struct RecordingAgentExecutor {
    calls: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    seen_inputs: Mutex<Vec<AgentStageInput>>,
    spend_on_call: bool,
}

impl RecordingAgentExecutor {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            seen_inputs: Mutex::new(Vec::new()),
            spend_on_call: false,
        })
    }

    fn with_heavy_spend() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            seen_inputs: Mutex::new(Vec::new()),
            spend_on_call: true,
        })
    }
}

#[async_trait]
impl AgentStageExecutor for RecordingAgentExecutor {
    async fn run_agent_stage(&self, input: AgentStageInput) -> Result<AgentStageOutput, String> {
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_inputs.lock().unwrap().push(input.clone());

        // Simulate bounded concurrent work so peak concurrency is observable.
        tokio::time::sleep(Duration::from_millis(35)).await;

        assert!(
            input.shared_budget.take_turn(),
            "shared workflow turn budget unexpectedly empty"
        );

        let usage = if self.spend_on_call {
            let u = Usage {
                input_tokens: 500_000,
                output_tokens: 200_000,
                ..Default::default()
            };
            if let Some(cap) = &input.spend_cap {
                cap.record("anthropic/claude-opus-4-6", &u);
            }
            Some(u)
        } else {
            None
        };

        self.in_flight.fetch_sub(1, Ordering::SeqCst);

        let output = if input.stage_id == "analyze" {
            // Extract ONLY the assigned foreach item section (not the full upstream discover array!).
            let item_section = input
                .framed_task
                .split("workflow:foreach_item")
                .nth(1)
                .unwrap_or("");
            let target = if item_section.contains("auth.rs") {
                "auth.rs"
            } else if item_section.contains("billing.rs") {
                "billing.rs"
            } else if item_section.contains("crypto.rs") {
                "crypto.rs"
            } else {
                panic!("foreach_item missing expected target: {item_section}");
            };
            json!({ "target": target, "risk": "high" })
        } else {
            json!({ "verdict": "propose_finding", "count": 3 })
        };

        Ok(AgentStageOutput {
            status: StageStatus::Completed,
            output,
            llm_calls: 1,
            tool_calls: 0,
            usage,
            duration_ms: 35,
            error: None,
        })
    }
}

#[test]
fn validate_catches_attenuation_violation_monty_error_and_forbidden_tools_offline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Parent policy: read-only under /tmp/wf-scope.
    let parent_path = root.join("parent.toml");
    fs::write(
        &parent_path,
        "[policy]\nname = \"parent\"\nmode = \"enforce\"\n[policy.filesystem]\n\"/tmp/wf-scope\" = \"read\"\n",
    )
    .unwrap();

    // Attenuated child policy (valid subset of parent).
    let child_ok_path = root.join("child_ok.toml");
    fs::write(
        &child_ok_path,
        "[policy]\nname = \"child-ok\"\nmode = \"enforce\"\n[policy.filesystem]\n\"/tmp/wf-scope\" = \"read\"\n",
    )
    .unwrap();

    // Over-broad child policy (requests write outside parent's read-only grant!).
    let child_bad_path = root.join("child_bad.toml");
    fs::write(
        &child_bad_path,
        "[policy]\nname = \"child-bad\"\nmode = \"enforce\"\n[policy.filesystem]\n\"/tmp/wf-scope\" = \"write\"\n",
    )
    .unwrap();

    // 1. Over-broad stage policy is refused statically up front.
    let bad_wf = root.join("bad_atten.toml");
    fs::write(
        &bad_wf,
        r#"
version = 1
name = "bad-atten"
entry = "step1"

[stages.step1]
kind = "deterministic"
policy = "child_bad.toml"
tool = "search"
"#,
    )
    .unwrap();
    let errs = validate_workflow_file(
        &bad_wf,
        Some(&parent_path),
        &ValidateOptions {
            skip_policy_compile: true,
        },
    )
    .unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("step1") && e.contains("violates parent ceiling")),
        "expected attenuation error, got {errs:?}"
    );

    // 2. Valid attenuated stage policy + valid TypeScript script passes offline validation.
    let ok_wf = root.join("ok.toml");
    fs::write(
        &ok_wf,
        r#"
version = 1
name = "ok-wf"
entry = "step1"

[stages.step1]
kind = "deterministic"
policy = "child_ok.toml"
tools = ["search"]
script = "return { targets: ['a.rs'] };"
"#,
    )
    .unwrap();
    let (_spec, _dir, report) = validate_workflow_file(
        &ok_wf,
        Some(&parent_path),
        &ValidateOptions {
            skip_policy_compile: true,
        },
    )
    .unwrap();
    assert!(report.attenuated_against_parent);
    assert_eq!(report.deterministic_stages, vec!["step1".to_string()]);

    // 3. Invalid TypeScript syntax is caught offline before any execution.
    let bad_ts = root.join("bad_ts.toml");
    fs::write(
        &bad_ts,
        r#"
version = 1
name = "bad-ts"
entry = "step1"

[stages.step1]
kind = "deterministic"
script = "function broken("
"#,
    )
    .unwrap();
    let errs = validate_workflow_file(
        &bad_ts,
        None,
        &ValidateOptions {
            skip_policy_compile: true,
        },
    )
    .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("ts script compile error")),
        "expected TypeScript compile error, got {errs:?}"
    );

    // 4. Legacy `language = "python"` stages compile-check via Monty when the build has it.
    let py_wf = root.join("legacy_py.toml");
    fs::write(
        &py_wf,
        r#"
version = 1
name = "legacy-py"
entry = "step1"

[stages.step1]
kind = "deterministic"
language = "python"
script = "{'targets': ['a.rs']}"
"#,
    )
    .unwrap();
    let legacy = validate_workflow_file(
        &py_wf,
        None,
        &ValidateOptions {
            skip_policy_compile: true,
        },
    );
    if cfg!(feature = "legacy-python") {
        legacy.expect("explicit legacy python workflow validates");
    } else {
        // Without the Monty runtime a Python stage is refused offline, naming the feature.
        let errs = legacy.unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("legacy-python")),
            "expected the missing-runtime refusal, got {errs:?}"
        );
    }
}

#[tokio::test]
async fn mixed_deterministic_foreach_agent_workflow_frames_handoffs_and_resumes_after_crash() {
    let dir = tempfile::tempdir().unwrap();
    let cp_store = WorkflowStore::open(dir.path().join("checkpoints")).unwrap();

    let toml = r#"
version = 1
name = "impact-pivot-test"
entry = "discover"
max_turns = 10
max_spend_usd = 5.0
timeout_secs = 60
max_concurrent = 4

[stages.discover]
kind = "deterministic"
tool = "search"
output_schema = { type = "object", required = ["targets"], properties = { targets = "array" } }

[[stages.discover.transitions]]
when = "completed"
field = "targets"
non_empty = true
to = "analyze"

[[stages.discover.transitions]]
when = "completed"
to = "done"

[stages.analyze]
kind = "agent"
tools = ["read_file"]
task = "Analyze each candidate target."
foreach = "discover.targets"
max_concurrent = 2
max_turns = 2
output_schema = { type = "object", required = ["target", "risk"] }

[[stages.analyze.transitions]]
when = "completed"
to = "summarize"

[stages.summarize]
kind = "agent"
tools = ["read_file"]
task = "Synthesize candidate analyses into a finding proposal."
max_turns = 2
output_schema = { type = "object", required = ["verdict", "count"] }

[[stages.summarize.transitions]]
when = "completed"
to = "done"
"#;

    let spec = WorkflowSpec::from_toml(toml).unwrap();
    let discover_calls = Arc::new(AtomicUsize::new(0));
    let reg = Arc::new(ToolRegistry::new().with(Box::new(ListTargetsTool {
        calls: discover_calls.clone(),
        targets: vec!["auth.rs".into(), "billing.rs".into(), "crypto.rs".into()],
    })));
    let agent = RecordingAgentExecutor::new();

    // Part A: Run until after `discover` (simulating a crash after stage 1 checkpoint commit).
    let run1 = run_workflow(
        &spec,
        &WorkflowRunOptions {
            workflow_dir: dir.path().to_path_buf(),
            validate_opts: ValidateOptions {
                skip_policy_compile: true,
            },
            checkpoint_store: Some(cp_store.clone()),
            run_id: Some("wf-crash-1".into()),
            resume: false,
            delegation_max_concurrent: 4,
            agent_executor: Some(agent.clone()),
            deterministic_registry: Some(reg.clone()),
            stop_after_stage: Some("discover".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(run1.status, WorkflowRunStatus::Running);
    assert_eq!(
        run1.total_llm_calls, 0,
        "deterministic stage must make 0 LLM calls"
    );
    assert_eq!(discover_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.calls.load(Ordering::SeqCst), 0);

    // Part B: Resume from persisted checkpoint — `discover` is NOT re-run; `analyze` fans out
    // with concurrency <= 2, frames untrusted handoffs, then `summarize` completes.
    let run2 = run_workflow(
        &spec,
        &WorkflowRunOptions {
            workflow_dir: dir.path().to_path_buf(),
            validate_opts: ValidateOptions {
                skip_policy_compile: true,
            },
            checkpoint_store: Some(cp_store),
            run_id: Some("wf-crash-1".into()),
            resume: true,
            delegation_max_concurrent: 4,
            agent_executor: Some(agent.clone()),
            deterministic_registry: Some(reg),
            stop_after_stage: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert!(run2.resumed_from_checkpoint);
    assert_eq!(run2.status, WorkflowRunStatus::Completed);
    assert_eq!(
        discover_calls.load(Ordering::SeqCst),
        1,
        "discover must not be re-executed on resume"
    );
    // 3 foreach items + 1 summarize stage = 4 agent calls.
    assert_eq!(agent.calls.load(Ordering::SeqCst), 4);
    assert_eq!(run2.total_llm_calls, 4);
    assert_eq!(
        run2.turns_remaining, 6,
        "shared Budget decremented atomically"
    );
    assert!(
        agent.max_in_flight.load(Ordering::SeqCst) <= 2,
        "foreach concurrency must be bounded to <= 2"
    );

    // Verify deterministic ordered array output from foreach stage.
    let analyze_arr = run2.outputs["analyze"].as_array().unwrap();
    assert_eq!(analyze_arr.len(), 3);
    assert_eq!(analyze_arr[0]["target"], "auth.rs");
    assert_eq!(analyze_arr[1]["target"], "billing.rs");
    assert_eq!(analyze_arr[2]["target"], "crypto.rs");
    assert_eq!(run2.outputs["summarize"]["verdict"], "propose_finding");

    // Verify downstream agent stages received untrusted-data framed handoffs!
    let inputs = agent.seen_inputs.lock().unwrap();
    let summarize_in = inputs
        .iter()
        .find(|i| i.stage_id == "summarize")
        .expect("summarize input recorded");
    assert!(
        summarize_in
            .framed_task
            .contains("<untrusted-data source=\"workflow:discover\""),
        "{}",
        summarize_in.framed_task
    );
    assert!(
        summarize_in
            .framed_task
            .contains("<untrusted-data source=\"workflow:analyze\""),
        "{}",
        summarize_in.framed_task
    );
}

#[tokio::test]
async fn deterministic_only_workflow_needs_no_model_and_spend_cap_blocks_overspend() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Deterministic-only workflow runs with `agent_executor: None` (zero LLM client).
    let det_toml = r#"
version = 1
name = "det-only"
entry = "probe"

[stages.probe]
kind = "deterministic"
tool = "search"
"#;
    let det_spec = WorkflowSpec::from_toml(det_toml).unwrap();
    let reg = Arc::new(ToolRegistry::new().with(Box::new(ListTargetsTool {
        calls: Arc::new(AtomicUsize::new(0)),
        targets: vec!["only.rs".into()],
    })));
    let report = run_workflow(
        &det_spec,
        &WorkflowRunOptions {
            workflow_dir: dir.path().to_path_buf(),
            validate_opts: ValidateOptions {
                skip_policy_compile: true,
            },
            agent_executor: None,
            deterministic_registry: Some(reg),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(report.status, WorkflowRunStatus::Completed);
    assert_eq!(report.total_llm_calls, 0);

    // 2. Shared SpendCap blocks stage 2 once stage 1 exhausts the workflow spend cap.
    let spend_toml = r#"
version = 1
name = "spend-bounded"
entry = "s1"
max_spend_usd = 0.01

[stages.s1]
kind = "agent"
task = "stage 1"
[[stages.s1.transitions]]
when = "completed"
to = "s2"

[stages.s2]
kind = "agent"
task = "stage 2"
"#;
    let spend_spec = WorkflowSpec::from_toml(spend_toml).unwrap();
    let heavy_agent = RecordingAgentExecutor::with_heavy_spend();
    let err = run_workflow(
        &spend_spec,
        &WorkflowRunOptions {
            workflow_dir: dir.path().to_path_buf(),
            validate_opts: ValidateOptions {
                skip_policy_compile: true,
            },
            agent_executor: Some(heavy_agent.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, WorkflowRunError::SpendCapReached { .. }),
        "expected SpendCapReached, got {err:?}"
    );
    assert_eq!(
        heavy_agent.calls.load(Ordering::SeqCst),
        1,
        "stage 2 must not start once shared SpendCap is exceeded"
    );
}

#[tokio::test]
async fn typescript_deterministic_workflow_stage_calls_tools_and_validates_schema() {
    let dir = tempfile::tempdir().unwrap();
    let cp_store = WorkflowStore::open(dir.path().join("checkpoints")).unwrap();

    let toml = r#"
version = 1
name = "ts-det-wf"
entry = "discover"
max_turns = 4
timeout_secs = 30

[stages.discover]
kind = "deterministic"
tools = ["search"]
script = """
const [a, b] = await Promise.all([
  tools.search({ query: "auth" }),
  tools.search({ query: "crypto" }),
]);
const parsed = JSON.parse(String(a.content));
return {
  targets: parsed.targets,
  count: parsed.targets.length,
  second_ok: !b.is_error,
};
"""
output_schema = { type = "object", required = ["targets", "count", "second_ok"], properties = { targets = "array", count = "integer", second_ok = "boolean" } }

[[stages.discover.transitions]]
when = "completed"
to = "done"
"#;

    let spec = WorkflowSpec::from_toml(toml).unwrap();
    let search_calls = Arc::new(AtomicUsize::new(0));
    let reg = Arc::new(ToolRegistry::new().with(Box::new(ListTargetsTool {
        calls: search_calls.clone(),
        targets: vec!["auth.rs".into(), "crypto.rs".into()],
    })));
    let agent = RecordingAgentExecutor::new();

    let report = run_workflow(
        &spec,
        &WorkflowRunOptions {
            workflow_dir: dir.path().to_path_buf(),
            validate_opts: ValidateOptions {
                skip_policy_compile: true,
            },
            checkpoint_store: Some(cp_store),
            agent_executor: Some(agent.clone()),
            deterministic_registry: Some(reg),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(report.status, WorkflowRunStatus::Completed);
    assert_eq!(search_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        agent.calls.load(Ordering::SeqCst),
        0,
        "strictly zero LLM calls"
    );
    let out = &report.outputs["discover"];
    assert_eq!(out["count"], 2);
    assert_eq!(out["second_ok"], true);
}
