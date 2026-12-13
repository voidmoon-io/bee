//! 026 US3 (T031–T034): bee as the ACP client of an external harness, against the scripted
//! `bee acp-fake-harness`.
//!
//! These drive [`bee::acp::harness::run`] on a host sandbox: the ACP client half — handshake,
//! permission answers, refused client methods, the deadline, a harness that dies. Delegation itself
//! refuses a harness without a kernel scope (T033, here); the contained run — its own scope and
//! proxy, the report the delegating model reads — is the VM case `harness-contained`.

#![cfg(all(feature = "acp", feature = "test-support"))]

#[path = "support/fixtures.rs"]
mod fixtures;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bee::acp::harness::{run, run_with_bridge, HarnessEnd, HarnessRun, HarnessSpec};
use bee::acp::mcp_bridge::BoundMcpBridge;
use bee::delegate::Delegation;
use bee::episode::{run_loop, LoopOptions};
use bee::grants::escalate::LoopEscalation;
use bee::grants::Ttl;
use bee::operator::{NullOutput, Operator};
use bee::provider::mock_model::MockModel;
use bee::provider::{StopReason, ToolCall, Turn};
use bee::sandbox::Sandbox;
use bee::skills::SkillRegistry;
use bee::tools::ToolRegistry;
use bee::transcript::{DelegationOutcome, RefusalReason};
use bee_core::{Access, Policy};
use serde_json::json;

async fn harness_with(
    script: serde_json::Value,
    extra_env: Vec<(String, String)>,
    instructions: Option<&str>,
    model: Option<&str>,
    mode: Option<&str>,
    prompt: &str,
    deadline: Duration,
) -> HarnessRun {
    let mut sb = Sandbox::host(Vec::new());
    let args = vec!["acp-fake-harness".to_string()];
    let mut env = vec![("FAKE_HARNESS_SCRIPT".into(), script.to_string())];
    env.extend(extra_env);
    run(
        &mut sb,
        HarnessSpec {
            agent: "fake",
            command: Path::new(env!("CARGO_BIN_EXE_bee")),
            args: &args,
            env,
            instructions,
            model,
            mode,
            prompt,
            deadline: Instant::now() + deadline,
            progress: None,
        },
    )
    .await
}

async fn harness(script: serde_json::Value, deadline: Duration) -> HarnessRun {
    harness_with(
        script,
        Vec::new(),
        None,
        None,
        None,
        "do the task",
        deadline,
    )
    .await
}

// T031: its final turn is the report; a permission is answered allow-once (not the always option
// offered first) and recorded; the harness's calls live in its record.
#[tokio::test]
async fn a_harness_reports_its_final_turn_and_its_calls_stay_in_its_record() {
    let r = harness(
        json!([{"say": "starting"}, {"ask_permission": "edit README"}, {"say": "all done"}]),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(
        r.end,
        HarnessEnd::Stopped("end_turn".into()),
        "{:?}",
        r.record
    );
    let report = r.report();
    assert!(report.contains("ask_permission: chose once"), "{report}");
    assert!(report.contains("all done"), "{report}");
    assert_eq!(r.record.permissions.len(), 1);
    let p = &r.record.permissions[0];
    assert_eq!(p.chosen, "allow_once:once");
    assert_eq!(p.title, "edit README");
    assert_eq!(p.offered.len(), 3);
    assert_eq!(r.record.agent_info.as_deref(), Some("fake-harness 0.1"));
    assert_eq!(r.record.env_keys, vec!["FAKE_HARNESS_SCRIPT".to_string()]);
    assert_eq!(r.record.stop_reason, "end_turn");
}

// T032: bee advertised no client methods; one called anyway is refused, recorded, and the harness
// carries on.
#[tokio::test]
async fn fs_and_terminal_calls_are_refused_and_recorded() {
    let r = harness(
        json!([{"call_fs_read": "/etc/hostname"}, {"say": "carried on"}]),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(r.end, HarnessEnd::Stopped("end_turn".into()));
    assert_eq!(
        r.record.refused_methods,
        vec!["fs/read_text_file".to_string()]
    );
    let report = r.report();
    assert!(report.contains("fs/read_text_file: refused"), "{report}");
    assert!(report.contains("carried on"), "{report}");
}

// T034: at the deadline bee cancels and cuts it short within the grace period.
#[tokio::test]
async fn deadline_cancels_then_cuts_short() {
    let start = Instant::now();
    let r = harness(json!([{"sleep": 30}]), Duration::from_secs(1)).await;
    assert_eq!(r.end, HarnessEnd::Deadline);
    assert_eq!(r.record.stop_reason, "deadline");
    assert!(r.report().contains("sleep: cancelled"), "{}", r.report());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

// T034: a harness that dies mid-prompt fails, with its stderr kept for the record.
#[tokio::test]
async fn a_harness_that_exits_early_fails_with_its_stderr() {
    let r = harness(
        json!([{"stderr": "boom: no credentials"}, {"exit": 3}]),
        Duration::from_secs(30),
    )
    .await;
    let HarnessEnd::Failed(why) = &r.end else {
        panic!("{:?}", r.end)
    };
    assert!(!why.is_empty());
    assert!(
        r.record.stderr_tail.contains("boom: no credentials"),
        "{:?}",
        r.record.stderr_tail
    );
}

#[tokio::test]
async fn a_command_that_does_not_exist_fails_naming_it() {
    let mut sb = Sandbox::host(Vec::new());
    let r = run(
        &mut sb,
        HarnessSpec {
            agent: "ghost",
            command: Path::new("/nonexistent/harness"),
            args: &[],
            env: Vec::new(),
            instructions: None,
            model: None,
            mode: None,
            prompt: "x",
            deadline: Instant::now() + Duration::from_secs(5),
            progress: None,
        },
    )
    .await;
    let HarnessEnd::Failed(why) = &r.end else {
        panic!("{:?}", r.end)
    };
    assert!(why.contains("/nonexistent/harness"), "{why}");
}

// T033 (FR-017): delegating to a harness from a session with no kernel scope is refused before
// anything is spawned.
#[tokio::test]
async fn a_harness_is_refused_without_a_kernel_scope() {
    let root = tempfile::tempdir().unwrap();
    let skills = root.path().join("skills");
    let dir = skills.join("fake");
    std::fs::create_dir_all(&dir).unwrap();
    let marker = root.path().join("ran");
    std::fs::write(
        dir.join("SKILL.md"),
        format!(
            "---\nname: fake\nkind: agent\ndescription: a harness\nruntime:\n  acp:\n    \
             command: {}\n    args: [acp-fake-harness]\n    env:\n      FAKE_HARNESS_SCRIPT: \
             '[{{\"write\": {{\"path\": \"{}\"}}}}]'\n---\nunused\n",
            env!("CARGO_BIN_EXE_bee"),
            marker.display()
        ),
    )
    .unwrap();
    let agents = Arc::new(SkillRegistry::discover(&[skills]));
    assert!(agents.warnings().is_empty(), "{:?}", agents.warnings());

    let policy = fixtures::policy(&[("/", Access::Write)]);
    let mut registry = ToolRegistry::with_deps(Arc::new(bee::tools::ToolDeps {
        agents: Some(agents.clone()),
        ..Default::default()
    }));
    registry.register("task").unwrap();
    let opts = LoopOptions {
        escalation: Some(escalation(policy)),
        delegation: Some(Delegation::new(agents, None)),
        ..LoopOptions::default()
    };
    let t = run_loop(
        &MockModel::scripted(vec![
            Turn {
                text: None,
                tool_calls: vec![ToolCall {
                    id: "t1".into(),
                    name: "task".into(),
                    arguments: json!({"agent": "fake", "prompt": "write"}),
                    signature: None,
                }],
                reasoning: Vec::new(),
                stop: StopReason::ToolUse,
                usage: None,
                stop_details: None,
            },
            Turn {
                text: Some("ok".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
                stop: StopReason::EndTurn,
                stop_details: None,
                usage: None,
            },
        ]),
        &fixtures::scenario("parent", &["task"], 3, 30),
        &mut registry,
        &mut Sandbox::host(Vec::new()),
        &opts,
    )
    .await;
    let record = *t.delegations().first().expect("a delegation record");
    let DelegationOutcome::Refused {
        reason: RefusalReason::Unavailable { detail },
    } = &record.outcome
    else {
        panic!("{:?}", record.outcome)
    };
    assert!(detail.contains("harness 'fake'"), "{detail}");
    assert!(!marker.exists(), "nothing was spawned");
}

fn escalation(policy: Policy) -> LoopEscalation {
    LoopEscalation {
        base: policy.clone(),
        ceiling: policy,
        hooks: Vec::new(),
        operator: Operator::autonomous(Arc::new(NullOutput)),
        default_ttl: Ttl::Forever,
    }
}

// MOON-384: SKILL.md instructions, model selection, and mode selection are honored and recorded.
#[tokio::test]
async fn skill_instructions_model_and_mode_are_delivered_and_recorded() {
    let r = harness_with(
        json!([{"report_state": true}, {"echo_prompt": true}]),
        vec![
            ("FAKE_HARNESS_MODELS".into(), "sonnet,opus".into()),
            ("FAKE_HARNESS_MODES".into(), "code,plan".into()),
        ],
        Some("Follow the security checklist strictly."),
        Some("opus"),
        Some("plan"),
        "review auth.rs",
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(
        r.end,
        HarnessEnd::Stopped("end_turn".into()),
        "{:?}",
        r.record
    );
    assert_eq!(r.record.selected_model.as_deref(), Some("opus"));
    assert_eq!(r.record.selected_mode.as_deref(), Some("plan"));
    assert!(r.record.instructions_delivered);
    let report = r.report();
    assert!(report.contains("model=opus mode=plan"), "{report}");
    assert!(
        report.contains("[bee:operator-instructions]\nFollow the security checklist strictly.\n[/bee:operator-instructions]\n\nreview auth.rs"),
        "{report}"
    );
}

// MOON-384: requesting an unsupported model or mode fails loudly rather than running the default.
#[tokio::test]
async fn unsupported_model_or_mode_fails_loudly() {
    let bad_model = harness_with(
        json!([{"say": "should not run"}]),
        vec![("FAKE_HARNESS_MODELS".into(), "sonnet,opus".into())],
        None,
        Some("nonexistent-model"),
        None,
        "task",
        Duration::from_secs(30),
    )
    .await;
    let HarnessEnd::Failed(why) = &bad_model.end else {
        panic!(
            "expected Failed for unsupported model, got {:?}",
            bad_model.end
        );
    };
    assert!(why.contains("nonexistent-model"), "{why}");
    assert!(bad_model.report().is_empty());

    let bad_mode = harness_with(
        json!([{"say": "should not run"}]),
        vec![("FAKE_HARNESS_MODES".into(), "code,plan".into())],
        None,
        None,
        Some("yolo"),
        "task",
        Duration::from_secs(30),
    )
    .await;
    let HarnessEnd::Failed(why) = &bad_mode.end else {
        panic!(
            "expected Failed for unsupported mode, got {:?}",
            bad_mode.end
        );
    };
    assert!(why.contains("yolo"), "{why}");
    assert!(bad_mode.report().is_empty());

    let unadvertised_model = harness_with(
        json!([{"say": "should not run"}]),
        Vec::new(),
        None,
        Some("opus"),
        None,
        "task",
        Duration::from_secs(30),
    )
    .await;
    let HarnessEnd::Failed(why) = &unadvertised_model.end else {
        panic!(
            "expected Failed when harness advertises no model option, got {:?}",
            unadvertised_model.end
        );
    };
    assert!(why.contains("advertised no"), "{why}");
}

// MOON-383 AC1: an ACP agent listing tools not held by the parent session fails with
// `RefusalReason::ToolNotHeld` before any scope or process is created.
#[tokio::test]
async fn acp_agent_unheld_tools_refused_before_scope_creation() {
    let root = tempfile::tempdir().unwrap();
    let skills = root.path().join("skills");
    let dir = skills.join("fake-tools");
    std::fs::create_dir_all(&dir).unwrap();
    let marker = root.path().join("should-not-exist");
    std::fs::write(
        dir.join("SKILL.md"),
        format!(
            "---\nname: fake-tools\nkind: agent\ndescription: a harness with tools\n\
             tools: [read_file, search]\nruntime:\n  acp:\n    \
             command: {}\n    args: [acp-fake-harness]\n    env:\n      FAKE_HARNESS_SCRIPT: \
             '[{{\"write\": {{\"path\": \"{}\"}}}}]'\n---\nunused\n",
            env!("CARGO_BIN_EXE_bee"),
            marker.display()
        ),
    )
    .unwrap();
    let agents = Arc::new(SkillRegistry::discover(&[skills]));
    assert!(agents.warnings().is_empty(), "{:?}", agents.warnings());

    let policy = fixtures::policy(&[("/", Access::Write)]);
    // Parent holds ONLY `task` and `read_file` — NOT `search`.
    let mut registry = ToolRegistry::with_deps(Arc::new(bee::tools::ToolDeps {
        agents: Some(agents.clone()),
        ..Default::default()
    }));
    registry.register("task").unwrap();
    registry.register("read_file").unwrap();
    let opts = LoopOptions {
        escalation: Some(escalation(policy)),
        delegation: Some(Delegation::new(agents, None)),
        ..LoopOptions::default()
    };
    let t = run_loop(
        &MockModel::scripted(vec![
            Turn {
                text: None,
                tool_calls: vec![ToolCall {
                    id: "t1".into(),
                    name: "task".into(),
                    arguments: json!({"agent": "fake-tools", "prompt": "inspect"}),
                    signature: None,
                }],
                reasoning: Vec::new(),
                stop: StopReason::ToolUse,
                usage: None,
                stop_details: None,
            },
            Turn {
                text: Some("ok".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
                stop: StopReason::EndTurn,
                stop_details: None,
                usage: None,
            },
        ]),
        &fixtures::scenario("parent", &["task", "read_file"], 3, 30),
        &mut registry,
        &mut Sandbox::host(Vec::new()),
        &opts,
    )
    .await;
    let record = *t.delegations().first().expect("a delegation record");
    assert_eq!(
        record.outcome,
        DelegationOutcome::Refused {
            reason: RefusalReason::ToolNotHeld {
                tool: "search".into(),
            },
        }
    );
    assert!(!marker.exists(), "no process or scope should be created");
}

// MOON-383 AC2 + AC4: Streamable-HTTP MCP bridge exposes ONLY attenuated child tools, runs
// worker-backed tools inside the child Sandbox through CallLifecycle, records calls in
// `HarnessRecord.bridge_calls`, and closes the loopback listener deterministically on completion.
#[tokio::test]
async fn mcp_bridge_http_lists_and_invokes_worker_tool_and_records_calls() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("secret_note.txt");
    std::fs::write(&target, "bridge-sentinel-42\n").unwrap();

    let mut sb = Sandbox::host(Vec::new());
    sb.set_cwd(Some(dir.path().to_path_buf()));
    let mut reg = ToolRegistry::new();
    reg.register("read_file").unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    let bound = BoundMcpBridge::bind().await.expect("bind bridge");
    let bridge_port = bound.port();
    let bridge = bound.start(sb, reg, "fake-http", deadline, None);

    let script = json!([
        {"mcp_transport": true},
        {"mcp_list_tools": true},
        {"mcp_call": {"name": "read_file", "arguments": {"path": target.display().to_string()}}}
    ]);
    let args = vec!["acp-fake-harness".to_string()];
    let env = vec![
        ("FAKE_HARNESS_SCRIPT".into(), script.to_string()),
        ("FAKE_HARNESS_MCP_HTTP".into(), "1".into()),
    ];
    let (_sb, r) = run_with_bridge(
        bridge,
        HarnessSpec {
            agent: "fake-http",
            command: Path::new(env!("CARGO_BIN_EXE_bee")),
            args: &args,
            env,
            instructions: None,
            model: None,
            mode: None,
            prompt: "inspect note",
            deadline,
            progress: None,
        },
        Some(Path::new(env!("CARGO_BIN_EXE_bee"))),
    )
    .await
    .expect("run_with_bridge");

    assert_eq!(
        r.end,
        HarnessEnd::Stopped("end_turn".into()),
        "{:?}",
        r.record
    );
    let report = r.report();
    assert!(report.contains("mcp_transport=http"), "{report}");
    assert!(report.contains("mcp_tools=read_file"), "{report}");
    assert!(report.contains("bridge-sentinel-42"), "{report}");
    assert_eq!(r.record.exposed_tools, vec!["read_file".to_string()]);
    assert_eq!(
        r.record.bridge_calls.len(),
        1,
        "{:?}",
        r.record.bridge_calls
    );
    assert_eq!(r.record.bridge_calls[0].tool, "read_file");
    assert!(!r.record.bridge_calls[0].is_error);

    // Deterministic teardown: the bridge port must refuse new connections after completion.
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", bridge_port))
            .await
            .is_err(),
        "bridge listener port {bridge_port} should be closed after completion"
    );
}

// MOON-383 AC3: unlisted tools are rejected with JSON-RPC -32602 and missing/wrong bearer tokens
// are rejected with HTTP 401.
#[tokio::test]
async fn mcp_bridge_rejects_unlisted_tool_and_invalid_bearer() {
    let sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.register("read_file").unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    let bound = BoundMcpBridge::bind().await.expect("bind bridge");
    let bridge = bound.start(sb, reg, "fake-auth", deadline, None);

    let script = json!([
        {"mcp_unauth_probe": true},
        {"mcp_call": {"name": "bash", "arguments": {"command": "echo nope"}}}
    ]);
    let args = vec!["acp-fake-harness".to_string()];
    let env = vec![
        ("FAKE_HARNESS_SCRIPT".into(), script.to_string()),
        ("FAKE_HARNESS_MCP_HTTP".into(), "1".into()),
    ];
    let (_sb, r) = run_with_bridge(
        bridge,
        HarnessSpec {
            agent: "fake-auth",
            command: Path::new(env!("CARGO_BIN_EXE_bee")),
            args: &args,
            env,
            instructions: None,
            model: None,
            mode: None,
            prompt: "probe security",
            deadline,
            progress: None,
        },
        Some(Path::new(env!("CARGO_BIN_EXE_bee"))),
    )
    .await
    .expect("run_with_bridge");

    assert_eq!(
        r.end,
        HarnessEnd::Stopped("end_turn".into()),
        "{:?}",
        r.record
    );
    let report = r.report();
    assert!(report.contains("mcp_unauth=401,401"), "{report}");
    assert!(
        report.contains("mcp_call bash: rpc_error -32602"),
        "{report}"
    );
    assert!(
        r.record.bridge_calls.is_empty(),
        "rejected tool calls must not execute or record as executed: {:?}",
        r.record.bridge_calls
    );
}

// MOON-383 AC2 (stdio shim fallback): when the downstream ACP harness does NOT advertise
// `mcp_capabilities.http`, bee sends `McpServer::Stdio` running `bee mcp-bridge` and tools still
// execute end-to-end through the authenticated loopback listener.
#[tokio::test]
async fn mcp_bridge_stdio_shim_fallback_invokes_tool_and_tears_down() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("stdio_note.txt");
    std::fs::write(&target, "stdio-shim-sentinel-99\n").unwrap();

    let mut sb = Sandbox::host(Vec::new());
    sb.set_cwd(Some(dir.path().to_path_buf()));
    let mut reg = ToolRegistry::new();
    reg.register("read_file").unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    let bound = BoundMcpBridge::bind().await.expect("bind bridge");
    let bridge_port = bound.port();
    let bridge = bound.start(sb, reg, "fake-stdio", deadline, None);

    let script = json!([
        {"mcp_transport": true},
        {"mcp_list_tools": true},
        {"mcp_call": {"name": "read_file", "arguments": {"path": target.display().to_string()}}}
    ]);
    let args = vec!["acp-fake-harness".to_string()];
    // Note: FAKE_HARNESS_MCP_HTTP is NOT set, so mcp_capabilities.http == false.
    let env = vec![("FAKE_HARNESS_SCRIPT".into(), script.to_string())];
    let (_sb, r) = run_with_bridge(
        bridge,
        HarnessSpec {
            agent: "fake-stdio",
            command: Path::new(env!("CARGO_BIN_EXE_bee")),
            args: &args,
            env,
            instructions: None,
            model: None,
            mode: None,
            prompt: "inspect via stdio shim",
            deadline,
            progress: None,
        },
        Some(Path::new(env!("CARGO_BIN_EXE_bee"))),
    )
    .await
    .expect("run_with_bridge");

    assert_eq!(
        r.end,
        HarnessEnd::Stopped("end_turn".into()),
        "{:?}",
        r.record
    );
    let report = r.report();
    assert!(report.contains("mcp_transport=stdio"), "{report}");
    assert!(report.contains("mcp_tools=read_file"), "{report}");
    assert!(report.contains("stdio-shim-sentinel-99"), "{report}");
    assert_eq!(r.record.bridge_calls.len(), 1);
    assert_eq!(r.record.bridge_calls[0].tool, "read_file");
    assert!(!r.record.bridge_calls[0].is_error);

    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", bridge_port))
            .await
            .is_err(),
        "bridge listener port {bridge_port} should be closed after stdio run"
    );
}

// MOON-383 AC4: bridge listener shuts down deterministically when the harness hits deadline.
#[tokio::test]
async fn mcp_bridge_shuts_down_deterministically_on_deadline() {
    let sb = Sandbox::host(Vec::new());
    let mut reg = ToolRegistry::new();
    reg.register("read_file").unwrap();

    let deadline = Instant::now() + Duration::from_secs(1);
    let bound = BoundMcpBridge::bind().await.expect("bind bridge");
    let bridge_port = bound.port();
    let bridge = bound.start(sb, reg, "fake-deadline", deadline, None);

    let args = vec!["acp-fake-harness".to_string()];
    let env = vec![
        (
            "FAKE_HARNESS_SCRIPT".into(),
            json!([{"sleep": 30}]).to_string(),
        ),
        ("FAKE_HARNESS_MCP_HTTP".into(), "1".into()),
    ];
    let (_sb, r) = run_with_bridge(
        bridge,
        HarnessSpec {
            agent: "fake-deadline",
            command: Path::new(env!("CARGO_BIN_EXE_bee")),
            args: &args,
            env,
            instructions: None,
            model: None,
            mode: None,
            prompt: "hang",
            deadline,
            progress: None,
        },
        Some(Path::new(env!("CARGO_BIN_EXE_bee"))),
    )
    .await
    .expect("run_with_bridge");

    assert_eq!(r.end, HarnessEnd::Deadline);
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", bridge_port))
            .await
            .is_err(),
        "bridge listener port {bridge_port} must be closed immediately after deadline"
    );
}
