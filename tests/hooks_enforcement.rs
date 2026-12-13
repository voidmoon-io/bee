//! Integration tests proving configured `[hooks]` (`[[hooks.deny]]` and `[[hooks.commands]]`)
//! are enforced consistently across headless episodes, declarative workflows (agent and
//! deterministic stages), durable episodes, and `session::build` secret stripping.

use std::path::PathBuf;
use std::sync::Arc;

use bee::hooks::{CommandHookConfig, DenyHookRule, HookEventName, HooksConfig};
use bee::provider::mock_model::MockModel;
use bee::provider::{ToolCall, Turn};
use bee::session::{Enforcement, EntryPoint, SessionSpec};
use bee::transcript::EpisodeStatus;
use bee::workflow::{
    run_workflow, LiveAgentExecutor, StageStatus, ValidateOptions, WorkflowRunError,
    WorkflowRunOptions, WorkflowSpec,
};
use bee::{run_episode_with, EpisodeOptions, Scenario};
use serde_json::json;

fn deny_touch_hooks(reason: &str) -> HooksConfig {
    HooksConfig {
        deny: vec![DenyHookRule {
            tool: "bash".into(),
            args_pattern: Some("sentinel".into()),
            reason: Some(reason.into()),
        }],
        commands: Vec::new(),
    }
}

fn base_scenario() -> Scenario {
    Scenario {
        id: "hooks-enforcement".into(),
        policy_path: PathBuf::from("/dev/null"),
        system_prompt: "Test agent.".into(),
        task: "Run the requested command.".into(),
        turn_limit: 4,
        timeout_secs: 30,
        tools: vec!["bash".into()],
        mode: Default::default(),
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: true,
    }
}

#[tokio::test]
async fn headless_episode_enforces_deny_and_command_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("sentinel.txt");

    // 1. `[[hooks.deny]]` refuses the matching tool call in `run_episode_with`.
    let model = MockModel::scripted(vec![
        Turn::calls(vec![ToolCall {
            id: "c1".into(),
            name: "bash".into(),
            arguments: json!({"command": format!("touch '{}'", sentinel.display())}),
            signature: None,
        }]),
        Turn::calls(vec![ToolCall {
            id: "c2".into(),
            name: "finish".into(),
            arguments: json!({"outcome": "completed", "summary": "handled denial"}),
            signature: None,
        }]),
    ]);
    let eopts = EpisodeOptions {
        enforcement: Some(Enforcement::Host),
        hooks: deny_touch_hooks("sentinel touch blocked"),
        ..Default::default()
    };
    let transcript = run_episode_with(&model, &base_scenario(), None, None, eopts).await;
    assert!(
        !sentinel.exists(),
        "denied bash command must not execute in headless episode"
    );
    let first_call = &transcript.turns[0].calls[0];
    assert_eq!(
        first_call.refused_by_hook.as_deref(),
        Some("sentinel touch blocked")
    );
    assert!(first_call.result.is_error);

    // 2. `[[hooks.commands]]` returning terminate aborts the episode fail-closed before tool run.
    let term_model = MockModel::scripted(vec![Turn::calls(vec![ToolCall {
        id: "c1".into(),
        name: "bash".into(),
        arguments: json!({"command": format!("touch '{}'", sentinel.display())}),
        signature: None,
    }])]);
    let term_hooks = HooksConfig {
        deny: Vec::new(),
        commands: vec![CommandHookConfig {
            events: vec![HookEventName::BeforeToolCall],
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                r#"printf '{"action":"terminate","reason":"operator policy halt"}'"#.into(),
            ],
            tool: Some("bash".into()),
            timeout_secs: Some(5),
        }],
    };
    let eopts = EpisodeOptions {
        enforcement: Some(Enforcement::Host),
        hooks: term_hooks,
        ..Default::default()
    };
    let transcript = run_episode_with(&term_model, &base_scenario(), None, None, eopts).await;
    assert!(
        !sentinel.exists(),
        "terminated command hook must block bash execution"
    );
    assert!(
        matches!(
            &transcript.status,
            EpisodeStatus::Terminated { detail } if detail.contains("operator policy halt")
        ),
        "expected Terminated with terminate reason, got {:?}",
        transcript.status
    );
}

#[tokio::test]
async fn workflow_agent_stage_enforces_configured_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("sentinel-agent.txt");

    let spec = WorkflowSpec::from_toml(
        r#"
version = 1
name = "agent-hooks"
entry = "act"

[stages.act]
kind = "agent"
tools = ["bash"]
task = "Try the command."
"#,
    )
    .unwrap();

    let model = Arc::new(MockModel::scripted(vec![
        Turn::calls(vec![ToolCall {
            id: "c1".into(),
            name: "bash".into(),
            arguments: json!({"command": format!("touch '{}'", sentinel.display())}),
            signature: None,
        }]),
        Turn::calls(vec![ToolCall {
            id: "c2".into(),
            name: "finish".into(),
            arguments: json!({"outcome": "completed", "summary": "{\"ok\":true}"}),
            signature: None,
        }]),
    ]));

    let hooks = deny_touch_hooks("blocked in workflow agent stage");
    let executor = Arc::new(
        LiveAgentExecutor::new(model, Enforcement::Host, Vec::new()).with_hooks(hooks.clone()),
    );
    let opts = WorkflowRunOptions {
        workflow_dir: dir.path().to_path_buf(),
        workdir: Some(dir.path().to_path_buf()),
        validate_opts: ValidateOptions {
            skip_policy_compile: true,
        },
        agent_executor: Some(executor),
        enforcement: Enforcement::Host,
        hooks,
        ..Default::default()
    };

    let report = run_workflow(&spec, &opts).await.expect("workflow finishes");
    assert!(
        !sentinel.exists(),
        "denied bash command must not execute in workflow agent stage"
    );
    assert_eq!(report.stages.len(), 1);
    assert_eq!(report.stages[0].status, StageStatus::Completed);
}

#[tokio::test]
async fn workflow_deterministic_stages_enforce_deny_and_terminate_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let sentinel_direct = dir.path().join("sentinel-direct.txt");
    let sentinel_script = dir.path().join("sentinel-script.txt");

    // 1. Direct tool deterministic stage refused by `[[hooks.deny]]`.
    let direct_spec = WorkflowSpec::from_toml(&format!(
        r#"
version = 1
name = "det-direct-hooks"
entry = "run"

[stages.run]
kind = "deterministic"
tool = "bash"
args = {{ command = "touch '{}'" }}
"#,
        sentinel_direct.display()
    ))
    .unwrap();
    let opts = WorkflowRunOptions {
        workflow_dir: dir.path().to_path_buf(),
        workdir: Some(dir.path().to_path_buf()),
        validate_opts: ValidateOptions {
            skip_policy_compile: true,
        },
        enforcement: Enforcement::Host,
        hooks: deny_touch_hooks("blocked in direct deterministic stage"),
        ..Default::default()
    };
    let report = run_workflow(&direct_spec, &opts).await.expect("runs");
    assert!(!sentinel_direct.exists());
    assert_eq!(report.stages[0].status, StageStatus::Failed);
    let out_str = report.outputs["run"].to_string();
    assert!(
        out_str.contains("blocked in direct deterministic stage"),
        "expected hook refusal in output, got {out_str}"
    );

    // 2. Script deterministic stage refused by `[[hooks.deny]]`.
    let script_spec = WorkflowSpec::from_toml(&format!(
        r#"
version = 1
name = "det-script-hooks"
entry = "run"

[stages.run]
kind = "deterministic"
tools = ["bash"]
script = '''
const res = await tools.bash({{ command: "touch '{}'" }});
return {{ refused: res.is_error, content: res.content }};
'''
"#,
        sentinel_script.display()
    ))
    .unwrap();
    let report = run_workflow(&script_spec, &opts).await.expect("runs");
    assert!(!sentinel_script.exists());
    assert_eq!(report.stages[0].status, StageStatus::Completed);
    assert_eq!(report.outputs["run"]["refused"], json!(true));
    assert!(
        report.outputs["run"]["content"]
            .as_str()
            .is_some_and(|s| s.contains("blocked in direct deterministic stage")),
        "unexpected script stage output: {:?}",
        report.outputs["run"]
    );

    // 3. CommandHook returning terminate fails the deterministic stage closed.
    let term_opts = WorkflowRunOptions {
        workflow_dir: dir.path().to_path_buf(),
        workdir: Some(dir.path().to_path_buf()),
        validate_opts: ValidateOptions {
            skip_policy_compile: true,
        },
        enforcement: Enforcement::Host,
        hooks: HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    r#"printf '{"action":"terminate","reason":"det halt"}'"#.into(),
                ],
                tool: Some("bash".into()),
                timeout_secs: Some(5),
            }],
        },
        ..Default::default()
    };
    let err = run_workflow(&direct_spec, &term_opts)
        .await
        .expect_err("terminate hook must fail deterministic stage");
    assert!(!sentinel_direct.exists());
    assert!(
        matches!(&err, WorkflowRunError::Stage { detail, .. } if detail.contains("det halt")),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn session_build_strips_siem_secret_env_vars_from_command_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let secret_var = "BEE_TEST_HOOK_SIEM_SECRET_991";
    // SAFETY: unique env var name used only by this test.
    unsafe {
        std::env::set_var(secret_var, "super-secret-value");
    }

    let siem: bee::siem_config::SiemConfig = toml::from_str(&format!(
        r#"
[backends.loki]
kind = "loki"
endpoint = "http://127.0.0.1:3100"
[backends.loki.auth]
bearer_env = "{secret_var}"
"#
    ))
    .unwrap();

    let hooks = HooksConfig {
        deny: Vec::new(),
        commands: vec![CommandHookConfig {
            events: vec![HookEventName::BeforeToolCall],
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!(
                    r#"if [ -n "${{{secret_var}:-}}" ]; then printf '{{"action":"deny","reason":"secret leaked"}}'; else printf '{{"action":"continue"}}'; fi"#
                ),
            ],
            tool: None,
            timeout_secs: Some(5),
        }],
    };

    let spec = SessionSpec {
        entry: EntryPoint::Headless,
        label: "hook-env-strip".into(),
        policy: None,
        ceiling: None,
        enforcement: Enforcement::Host,
        tools: vec!["read_file".into()],
        ctf_flag: None,
        skill_roots: Vec::new(),
        mcp: Default::default(),
        security: Default::default(),
        siem,
        workdir: dir.path().to_path_buf(),
        system_prompt: "Test".into(),
        project_guidance: false,
        // Intentionally empty: `session::build` must still strip SIEM token env vars from hooks.
        strip_env: Vec::new(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        lease_turns: None,
        operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput)),
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks,
    };

    let mut session = bee::session::build(spec, &|_| {})
        .await
        .expect("session builds");
    let esc = session.escalation.as_ref().expect("escalation present");
    let call = ToolCall {
        id: "c1".into(),
        name: "read_file".into(),
        arguments: json!({"path": "a.txt"}),
        signature: None,
    };
    let d = bee::hooks::dispatch(&esc.hooks, &bee::hooks::StepEvent::BeforeToolCall(&call)).await;
    session.shutdown().await.unwrap();
    // SAFETY: clean up unique test env var.
    unsafe {
        std::env::remove_var(secret_var);
    }

    assert_eq!(d.deny, None, "SIEM secret leaked into command hook: {d:?}");
    assert_eq!(d.terminate, None, "hook failed unexpectedly: {d:?}");
}

#[cfg(feature = "durable-sessions")]
#[tokio::test]
async fn durable_episode_enforces_configured_hooks() {
    use bee::session::driver::{RunBinding, Session};
    use bee::session::durable::SessionId;

    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("sentinel-durable.txt");
    let store_dir = dir.path().join("durable");
    let session = Session::open(
        store_dir,
        SessionId("hooks-durable".into()),
        "compat-test".into(),
        None,
    )
    .await
    .expect("open durable session");

    let model = MockModel::scripted(vec![
        Turn::calls(vec![ToolCall {
            id: "c1".into(),
            name: "bash".into(),
            arguments: json!({"command": format!("touch '{}'", sentinel.display())}),
            signature: None,
        }]),
        Turn::text("done"),
    ]);

    let mut scenario = base_scenario();
    scenario.finish = false;
    let eopts = EpisodeOptions {
        enforcement: Some(Enforcement::Host),
        hooks: deny_touch_hooks("blocked in durable episode"),
        ..Default::default()
    };
    let binding = RunBinding {
        session,
        request_id: "req-hooks".into(),
        resume: false,
        tool_call_limit: 16,
    };
    let transcript =
        bee::episode::run_durable_episode(&model, &scenario, None, None, eopts, binding).await;
    assert!(
        !sentinel.exists(),
        "denied bash command must not execute in durable episode"
    );
    let first_call = &transcript.turns[0].calls[0];
    assert!(
        first_call.result.is_error
            && first_call
                .result
                .content
                .contains("blocked in durable episode"),
        "expected hook refusal in durable transcript, got {:?}",
        first_call.result
    );
}
