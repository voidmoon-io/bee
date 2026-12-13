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
use bee::tools::{Tool, ToolDeps, ToolRegistry};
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

/// Regression test: `bash({ command, cwd })` must apply `cwd` AFTER Landlock mount masks
/// (`EmptyTmpfs` deny carve-outs and `ReadOnlyBind` read-only carve-outs) and `landlock_restrict_self`
/// are active — never via pre-`pre_exec` `Command::current_dir`, which previously pinned the child
/// inside the unmasked underlying directory.
#[tokio::test]
async fn landlock_bash_cwd_cannot_bypass_deny_or_readonly_mount_masks() {
    let Some(abi) = bee_userspace::landlock::probe_abi() else {
        return;
    };
    if !bee_userspace::landlock::probe_userns() {
        return;
    }

    let project = tempfile::tempdir().unwrap();
    let secrets = project.path().join("secrets");
    let readonly = project.path().join("readonly");
    let writable = project.path().join("writable");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::create_dir_all(&readonly).unwrap();
    std::fs::create_dir_all(&writable).unwrap();
    std::fs::write(secrets.join("secret.key"), "TOP_SECRET_VALUE").unwrap();
    std::fs::write(readonly.join("protected.txt"), "ORIGINAL_CONTENT").unwrap();

    let policy = policy_with_fs(&[
        (":project_root", Access::Write),
        (":project_root/secrets", Access::Deny),
        (":project_root/readonly", Access::Read),
    ]);
    let resolver = bee_userspace::SystemResolver::with_root(project.path()).unwrap();
    let compiled = policy.compile(&resolver).unwrap();
    let plan = bee_userspace::LandlockPlan::prepare(&compiled, abi, true).unwrap();
    let mut sb = Sandbox::landlock(plan, project.path().to_path_buf(), Vec::new());
    sb.set_cwd(Some(project.path().to_path_buf()));
    sb.set_policy_root(Some(project.path().to_path_buf()));

    let jobs = Arc::new(bee::tools::job::JobTable::default());
    let bash = bee::tools::bash::Bash::new(jobs.clone());

    // 1. Deny carve-out (`EmptyTmpfs`, mode=000): `bash(cwd="secrets")` must NOT read `secret.key`.
    let deny_res = bash
        .call(
            json!({ "command": "cat secret.key", "cwd": "secrets" }),
            &sb,
        )
        .await;
    assert!(
        deny_res.is_error,
        "bash(cwd='secrets') must fail under EmptyTmpfs deny carve-out; got: {}",
        deny_res.content
    );
    assert!(
        !deny_res.content.contains("TOP_SECRET_VALUE"),
        "bash(cwd='secrets') leaked denied secret: {}",
        deny_res.content
    );

    // 2. Background job with `cwd="secrets"` must also never read the denied secret (either
    //    failing to spawn or failing inside the EmptyTmpfs overmount with no secret visible).
    let bg_res = bash
        .call(
            json!({ "command": "cat secret.key", "cwd": "secrets", "background": true }),
            &sb,
        )
        .await;
    if !bg_res.is_error {
        let id = bg_res
            .content
            .split_whitespace()
            .find(|tok| tok.starts_with("job-"))
            .expect("background job id")
            .trim_end_matches('.');
        let wait_tool = bee::tools::job::JobWait(jobs.clone());
        let waited = wait_tool
            .call(json!({ "id": id, "timeout_secs": 10 }), &sb)
            .await;
        assert!(
            waited.is_error && !waited.content.contains("TOP_SECRET_VALUE"),
            "background bash(cwd='secrets') must fail without leaking secret; got: {}",
            waited.content
        );
    }

    // 3. Read-only carve-out (`ReadOnlyBind`): writing in `cwd="readonly"` must fail, reading must succeed.
    let ro_write = bash
        .call(
            json!({ "command": "echo PWNED > protected.txt", "cwd": "readonly" }),
            &sb,
        )
        .await;
    assert!(
        ro_write.is_error,
        "bash(cwd='readonly') must not write into ReadOnlyBind carve-out; got: {}",
        ro_write.content
    );
    assert_eq!(
        std::fs::read_to_string(readonly.join("protected.txt")).unwrap(),
        "ORIGINAL_CONTENT"
    );

    let ro_read = bash
        .call(
            json!({ "command": "cat protected.txt", "cwd": "readonly" }),
            &sb,
        )
        .await;
    assert!(
        !ro_read.is_error && ro_read.content.contains("ORIGINAL_CONTENT"),
        "reading inside ReadOnlyBind carve-out must still work; got: {}",
        ro_read.content
    );

    // 4. Ordinary writable subdirectory `cwd` still works as expected.
    let ok_write = bash
        .call(
            json!({ "command": "echo OK > note.txt && cat note.txt", "cwd": "writable" }),
            &sb,
        )
        .await;
    assert!(
        !ok_write.is_error && ok_write.content.contains("OK"),
        "writing inside allowed writable subdir must succeed; got: {}",
        ok_write.content
    );
    assert_eq!(
        std::fs::read_to_string(writable.join("note.txt"))
            .unwrap()
            .trim(),
        "OK"
    );
}

/// Regression test: in `run_parallel_batch`, all `BeforeToolCall` hooks (including `Flow::Deescalate`
/// lease revocations that reload the sandbox) must finish BEFORE `parallel_slot` snapshots
/// value-cloned Landlock plans, so an earlier call in the batch never runs with revoked permissions.
#[tokio::test]
async fn parallel_batch_landlock_slot_reflects_later_call_deescalation() {
    use bee::call::{run_parallel_batch, BatchInput, Escalation, TimeoutPolicy};
    use bee::grants::{ActivePolicy, GrantDelta, GrantId, GrantOrigin};
    use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
    use bee::provider::ToolSchema;
    use bee::sandbox::CallOrigin;
    use bee::tools::ToolResult;
    use std::time::Duration;

    let Some(abi) = bee_userspace::landlock::probe_abi() else {
        return;
    };
    if !bee_userspace::landlock::probe_userns() {
        return;
    }

    let project = tempfile::tempdir().unwrap();
    let secret = project.path().join("vault.txt");
    std::fs::write(&secret, "REVOKED_SECRET").unwrap();

    // Base policy denies `vault.txt`; ceiling allows reading it; we hold a live lease for it.
    let base = policy_with_fs(&[
        (":project_root", Access::Read),
        (":project_root/vault.txt", Access::Deny),
    ]);
    let ceiling = policy_with_fs(&[(":project_root", Access::Read)]);
    let mut active = ActivePolicy::new(base.clone(), ceiling.clone()).unwrap();
    let mut delta = GrantDelta::default();
    delta
        .filesystem
        .insert(":project_root/vault.txt".into(), Access::Read);
    let lease_id = active
        .try_apply(GrantOrigin::Explicit, delta, Ttl::Forever, 0)
        .unwrap();

    let resolver = bee_userspace::SystemResolver::with_root(project.path()).unwrap();
    let compiled = active.active().compile(&resolver).unwrap();
    let plan = bee_userspace::LandlockPlan::prepare(&compiled, abi, true).unwrap();
    let mut sb = Sandbox::landlock(plan, project.path().to_path_buf(), Vec::new());
    sb.set_cwd(Some(project.path().to_path_buf()));
    sb.set_policy_root(Some(project.path().to_path_buf()));

    struct ParReadVault(std::path::PathBuf);
    #[async_trait::async_trait]
    impl Tool for ParReadVault {
        fn name(&self) -> &'static str {
            "par_vault"
        }
        fn is_parallel_safe(&self) -> bool {
            true
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: "par_vault".into(),
                description: "read vault in child".into(),
                parameters: json!({"type": "object"}),
            }
        }
        async fn call(&self, args: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
            if args.get("noop").and_then(|v| v.as_bool()).unwrap_or(false) {
                return ToolResult::ok("noop");
            }
            bee::tools::exec::run_child(
                sandbox,
                "sh",
                &["-c".into(), format!("cat '{}'", self.0.display())],
                None,
                4096,
            )
            .await
        }
    }

    struct RevokeOnSecond {
        lease_id: GrantId,
    }
    #[async_trait::async_trait]
    impl LoopHook for RevokeOnSecond {
        fn observes(&self, kind: StepEventKind) -> bool {
            kind == StepEventKind::BeforeToolCall
        }
        async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
            match ev {
                StepEvent::BeforeToolCall(c) if c.id == "c1" => {
                    Flow::Deescalate(self.lease_id.clone())
                }
                _ => Flow::Continue,
            }
        }
    }

    let config = LoopEscalation {
        base,
        ceiling,
        hooks: vec![Box::new(RevokeOnSecond { lease_id })],
        operator: Operator::autonomous(Arc::new(NullOutput)),
        default_ttl: Ttl::Forever,
    };

    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ParReadVault(secret)));

    let calls = vec![
        ToolCall {
            id: "c0".into(),
            name: "par_vault".into(),
            arguments: json!({}),
            signature: None,
        },
        ToolCall {
            id: "c1".into(),
            name: "par_vault".into(),
            arguments: json!({"noop": true}),
            signature: None,
        },
    ];

    let outcomes = run_parallel_batch(
        BatchInput {
            calls: &calls,
            turn: 0,
            origin: CallOrigin::Tool,
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(10)),
        },
        &mut sb,
        &mut registry,
        Some(Escalation {
            config: &config,
            active: &mut active,
            lease_turn: 0,
        }),
    )
    .await;

    assert_eq!(outcomes.len(), 2);
    assert!(
        outcomes[0].result.is_error && !outcomes[0].result.content.contains("REVOKED_SECRET"),
        "c0 must see the Landlock plan reloaded after c1's Deescalate hook, not a stale wider clone; got: {}",
        outcomes[0].result.content
    );
    assert_eq!(outcomes[1].result.content, "noop");
}
