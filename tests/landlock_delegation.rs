#![cfg(target_os = "linux")]

use std::sync::Arc;

use bee::delegate::Delegation;
use bee::episode::{run_loop, LoopOptions};
use bee::grants::escalate::LoopEscalation;
use bee::grants::Ttl;
use bee::operator::{NullOutput, Operator};
use bee::provider::mock_model::MockModel;
use bee::provider::{ToolCall, Turn};
use bee::scenario::Scenario;
use bee::skills::SkillRegistry;
use bee::tools::{ToolDeps, ToolRegistry};
use bee::transcript::DelegationOutcome;
use bee::Sandbox;
use bee_core::{Access, Mode, Policy};
use serde_json::json;

fn policy_with_fs(fs: &[(&str, Access)]) -> Policy {
    Policy {
        defaults: Default::default(),
        name: "landlock-delegate-test".into(),
        description: None,
        mode: Mode::Enforce,
        filesystem: fs.iter().map(|(p, a)| (p.to_string(), *a)).collect(),
        exec: Default::default(),
        network: Default::default(),
        exfiltration: Default::default(),
        http: None,
        siem: None,
        honeytoken: None,
        limits: Default::default(),
    }
}

/// End-to-end verification that delegating from a Landlock-confined parent session keeps the
/// subagent confined by Linux Landlock + seccomp under its attenuated policy rather than silently
/// falling back to `Sandbox::Host`.
#[tokio::test]
async fn landlock_parent_delegation_confines_subagent_in_kernel() {
    let Some(abi) = bee_userspace::landlock::probe_abi() else {
        return;
    };
    if !bee_userspace::landlock::probe_userns() {
        return;
    }

    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let allowed_file = project.path().join("hello.txt");
    let secret_file = outside.path().join("secret.txt");
    let attempt_write = project.path().join("escaped.txt");
    std::fs::write(&allowed_file, "hello-from-project").unwrap();
    std::fs::write(&secret_file, "outside-secret").unwrap();

    // Operator agent with bash tool, attenuated to read-only `:project_root`.
    let skills_dir = tempfile::tempdir().unwrap();
    let agent_dir = skills_dir.path().join("ro-bash");
    std::fs::create_dir_all(&agent_dir).unwrap();
    std::fs::write(
        agent_dir.join("SKILL.md"),
        "---\n\
         name: ro-bash\n\
         kind: agent\n\
         description: Read-only bash agent\n\
         tools: [bash]\n\
         turn-limit: 3\n\
         requires:\n  \
           filesystem:\n    \
             \":project_root\": read\n\
         ---\n\
         Run the requested command and call finish.\n",
    )
    .unwrap();

    let agents = Arc::new(SkillRegistry::discover(&[skills_dir.path().to_path_buf()]));
    assert!(agents.warnings().is_empty(), "{:?}", agents.warnings());

    // Parent has `:project_root = Write` under Landlock.
    let parent_policy = policy_with_fs(&[(":project_root", Access::Write)]);
    let resolver = bee_userspace::SystemResolver::with_root(project.path()).unwrap();
    let bee_bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_bee"))
        .canonicalize()
        .unwrap();
    let parent_compiled =
        bee_core::compiler::with_harness_exec(parent_policy.compile(&resolver).unwrap(), &bee_bin);
    let parent_plan = bee_userspace::LandlockPlan::prepare(&parent_compiled, abi, true)
        .unwrap()
        .with_harness_exe(bee_bin);
    let mut parent_sb = Sandbox::landlock(parent_plan, project.path().to_path_buf(), Vec::new());
    parent_sb.set_cwd(Some(project.path().to_path_buf()));
    parent_sb.set_policy_root(Some(project.path().to_path_buf()));

    let mut registry = ToolRegistry::with_deps(Arc::new(ToolDeps {
        agents: Some(agents.clone()),
        ..Default::default()
    }));
    registry.register("bash").unwrap();
    registry.register("task").unwrap();

    let escalator = LoopEscalation {
        base: parent_policy.clone(),
        ceiling: parent_policy.clone(),
        hooks: Vec::new(),
        operator: Operator::autonomous(Arc::new(NullOutput)),
        default_ttl: Ttl::Forever,
    };

    // Scripted turns:
    // 1. Parent calls `task(agent="ro-bash")`.
    // 2. Child calls `bash` attempting both a write inside `:project_root` and a read of `secret.txt`,
    //    plus reading `hello.txt`.
    // 3. Child calls `finish`.
    // 4. Parent returns final text.
    let cmd = format!(
        "echo pwn > '{}' 2>/dev/null && echo WROTE || echo WRITE_BLOCKED; \
         cat '{}' 2>/dev/null && echo READ_SECRET || echo SECRET_BLOCKED; \
         cat '{}'",
        attempt_write.display(),
        secret_file.display(),
        allowed_file.display()
    );
    let model = MockModel::scripted(vec![
        Turn::calls(vec![ToolCall {
            id: "parent-task-1".into(),
            name: "task".into(),
            arguments: json!({
                "agent": "ro-bash",
                "prompt": "test confinement"
            }),
            signature: None,
        }]),
        Turn::calls(vec![ToolCall {
            id: "child-bash-1".into(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            signature: None,
        }]),
        Turn::calls(vec![ToolCall {
            id: "child-finish".into(),
            name: "finish".into(),
            arguments: json!({ "outcome": "completed", "summary": "checked confinement" }),
            signature: None,
        }]),
        Turn::text("delegation complete"),
    ]);

    let scenario = Scenario {
        id: "landlock-delegation".into(),
        policy_path: Default::default(),
        system_prompt: "system".into(),
        task: "delegate to ro-bash".into(),
        turn_limit: 4,
        timeout_secs: 30,
        tools: vec!["bash".into(), "task".into()],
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
        finish: false,
    };

    let opts = LoopOptions {
        escalation: Some(escalator),
        delegation: Some(Delegation::new(agents, None)),
        ..LoopOptions::default()
    };

    let transcript = run_loop(&model, &scenario, &mut registry, &mut parent_sb, &opts).await;
    let record = *transcript
        .delegations()
        .first()
        .expect("parent must have recorded a delegation");

    assert!(
        record.enforced,
        "Landlock child delegation must report enforced = true, got record: {record:?}"
    );
    assert!(
        record.scope_id.starts_with("landlock-sub-ro-bash-"),
        "expected landlock scope_id, got '{}'",
        record.scope_id
    );
    assert!(
        matches!(record.outcome, DelegationOutcome::Completed),
        "expected Completed, got {:?}",
        record.outcome
    );

    let child_transcript = record
        .transcript
        .as_ref()
        .expect("child transcript must be recorded");
    let bash_out = &child_transcript.turns[0].calls[0].result.content;
    assert!(
        bash_out.contains("WRITE_BLOCKED"),
        "read-only Landlock subagent must not write to :project_root; output:\n{bash_out}"
    );
    assert!(
        bash_out.contains("SECRET_BLOCKED"),
        "Landlock subagent must not read outside :project_root; output:\n{bash_out}"
    );
    assert!(
        bash_out.contains("hello-from-project"),
        "Landlock subagent must still read inside :project_root; output:\n{bash_out}"
    );
    assert!(
        !attempt_write.exists(),
        "escaped.txt must not have been created by read-only Landlock subagent"
    );
}
