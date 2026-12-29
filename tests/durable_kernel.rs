#![cfg(all(feature = "durable-sessions", feature = "enforce"))]
#[cfg(all(feature = "acp", feature = "tui", target_os = "linux"))]
#[path = "cross_client.rs"]
mod kernel_recovery_clients;

use bee::provider::mock_model::MockModel;
use bee::provider::{Message, ToolCall, ToolSchema, Turn};
use bee::session::driver::{Limits, Session};
use bee::session::durable::{RecoveryPolicy, SessionId};
use bee::tools::{Tool, ToolContract, ToolRegistry, ToolResult};
use bee::Sandbox;
use serde_json::json;
use std::path::{Path, PathBuf};

fn sandbox() -> Sandbox {
    use bee_userspace::{EnforcementPlan, ScopeMode, SystemResolver};
    let policy = bee_core::Policy::from_toml("[policy]\nname='durable-kernel'\n").unwrap();
    let plan = EnforcementPlan::prepare(
        &policy.compile(&SystemResolver::current()).unwrap(),
        ScopeMode::Enforce,
    )
    .unwrap();
    let supervisor =
        bee::supervisor::Supervisor::start().expect("BPF-LSM kernel and root required");
    let id = format!("durable-{}", std::process::id());
    let scope = supervisor.create_scope(&id, &id, None, &plan).unwrap();
    Sandbox::enforced(scope, vec![])
}
struct RetryRead(PathBuf);
#[async_trait::async_trait]
impl Tool for RetryRead {
    fn name(&self) -> &'static str {
        "retry_read"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "trusted retry fixture".into(),
            parameters: json!({"type":"object"}),
        }
    }
    fn durable_contract(&self) -> ToolContract {
        ToolContract {
            version: 1,
            recovery: if self.0.join("never").exists() {
                RecoveryPolicy::NeverReplay
            } else {
                RecoveryPolicy::RetrySafe { max_attempts: 2 }
            },
        }
    }
    async fn call(&self, _: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        if self.0.join("ready").exists() {
            let old_scope = std::fs::read_to_string(self.0.join("scope")).unwrap();
            let events =
                std::fs::read_to_string(Path::new(&old_scope).join("cgroup.events")).unwrap();
            assert!(
                events.lines().any(|line| line == "populated 0"),
                "replacement ran while old executor was populated"
            );
            if !self.0.join("hold-replacement").exists() {
                std::fs::write(self.0.join("resumed"), "old scope was empty").unwrap();
                return ToolResult::ok("reconciled read");
            }
        }
        let suffix = if self.0.join("ready").exists() {
            "2"
        } else {
            ""
        };
        if let Sandbox::Enforced(scope) = sandbox {
            std::fs::write(
                self.0.join(format!("scope{suffix}")),
                scope.scope.path.to_str().unwrap(),
            )
            .unwrap();
        }
        let script = format!(
            "setsid sh -c 'echo $$ > {0}/pid{suffix}; touch {0}/ready{suffix}; while :; do sleep 1; done' & wait",
            self.0.display()
        );
        bee::tools::exec::run_child(sandbox, "/bin/sh", &["-c".into(), script], None, 4096).await
    }
}
struct Output;
impl bee::repl::ReplOutput for Output {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &serde_json::Value) {}
    fn tool_result(&self, _: &ToolResult, _: &[bee_core::AuditEvent]) {}
    fn error(&self, _: &str) {}
    fn info(&self, _: &str) {}
}
fn model() -> MockModel {
    MockModel::from_fn(|c| {
        if c.messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("finished")
        } else {
            Turn::calls(vec![ToolCall {
                id: "call".into(),
                name: "retry_read".into(),
                arguments: json!({}),
                signature: None,
            }])
        }
    })
}
async fn run(root: &Path) -> bee::session::driver::Report {
    run_with(root, None).await
}
async fn run_with(
    root: &Path,
    hooks: Option<&bee::grants::escalate::LoopEscalation>,
) -> bee::session::driver::Report {
    try_run_with(root, hooks).await.unwrap()
}
async fn try_run_with(
    root: &Path,
    hooks: Option<&bee::grants::escalate::LoopEscalation>,
) -> Result<bee::session::driver::Report, bee::session::driver::DriverError> {
    let base = bee_core::Policy::from_toml("[policy]\nname='durable-kernel'\n").unwrap();
    let baseline = bee::grants::escalate::LoopEscalation {
        ceiling: base.clone(),
        base,
        hooks: vec![],
        operator: bee::operator::Operator::autonomous(std::sync::Arc::new(
            bee::operator::NullOutput,
        )),
        default_ttl: bee::grants::Ttl::Forever,
    };
    let hooks = Some(hooks.unwrap_or(&baseline));
    let session = Session::open(
        root.join("session"),
        SessionId("kernel".into()),
        "kernel-fixture".into(),
        None,
    )
    .await
    .unwrap();
    let mut registry = ToolRegistry::new().with(Box::new(RetryRead(root.into())));
    registry.enable_evidence(session.evidence());
    let mut sandbox = sandbox();
    // Attaching the kernel hooks precedes the session and its execution deadlines.
    std::fs::write(root.join(format!("attached-{}", std::process::id())), []).unwrap();
    let result = session
        .run(
            "request",
            Some("read"),
            "system",
            Limits {
                turns: 4,
                tool_calls: 3,
                model_attempts: 2,
                timeout_ms: 240_000,
                tool_timeout_ms: if root.join("short-tool").exists() {
                    5_000
                } else {
                    240_000
                },
            },
            &model(),
            &mut registry,
            &mut sandbox,
            &Output,
            hooks,
        )
        .await;
    sandbox.teardown().unwrap();
    result.map(|(report, _)| report)
}
#[tokio::test]
#[ignore = "subprocess fixture for the enforced recovery test"]
async fn kernel_child() {
    run(Path::new(&std::env::var("BEE_KERNEL_ROOT").unwrap())).await;
    panic!("expected SIGKILL");
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel; run in the VM"]
async fn kernel_recovery_stops_detached_descendants_before_replacement() {
    // SAFETY: `geteuid` is a side-effect-free syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0);
    assert!(std::fs::read_to_string("/sys/kernel/security/lsm")
        .unwrap()
        .split(',')
        .any(|s| s.trim() == "bpf"));
    let root = tempfile::tempdir().unwrap();
    let old_scope = kill_executor(root.path(), "ready").await;
    let report = run(root.path()).await;
    assert_eq!(report.status, bee::EpisodeStatus::Completed);
    assert_eq!(
        report.budget.charged(bee::session::durable::WorkKind::Tool),
        2
    );
    assert_eq!(report.budget.unresolved(), 1);
    assert!(root.path().join("resumed").exists());
    assert!(std::fs::read_to_string(old_scope.join("cgroup.events"))
        .unwrap()
        .contains("populated 0"));
    // The crashed scope has no owner left to remove its empty hierarchy.
    remove(&old_scope);
}

fn remove(path: &Path) {
    for entry in std::fs::read_dir(path).unwrap().flatten() {
        if entry.file_type().unwrap().is_dir() {
            remove(&entry.path());
        }
    }
    std::fs::remove_dir(path).unwrap();
}

async fn kill_executor(root: &Path, marker: &str) -> PathBuf {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "kernel_child", "--nocapture"])
        .env("BEE_KERNEL_ROOT", root)
        .spawn()
        .unwrap();
    let attached = root.join(format!("attached-{}", child.id()));
    for (path, seconds) in [(attached, 90), (root.join(marker), 25)] {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
        while !path.exists() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("executor exited with {status} before {}", path.display());
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("timed out waiting for {}", path.display());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let name = if marker == "ready2" {
        "scope2"
    } else {
        "scope"
    };
    let scope = PathBuf::from(std::fs::read_to_string(root.join(name)).unwrap());
    assert!(std::fs::read_to_string(scope.join("cgroup.events"))
        .unwrap()
        .contains("populated 1"));
    scope
}
struct DenyReplacement;
#[async_trait::async_trait]
impl bee::hooks::LoopHook for DenyReplacement {
    async fn on_event(&self, event: &bee::hooks::StepEvent<'_>) -> bee::hooks::Flow {
        if matches!(event, bee::hooks::StepEvent::BeforeToolCall(_)) {
            bee::hooks::Flow::Deny("current authorization refuses replacement".into())
        } else {
            bee::hooks::Flow::Continue
        }
    }
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel; run in the VM"]
async fn kernel_recovery_rechecks_authorization_after_reconciliation() {
    let root = tempfile::tempdir().unwrap();
    let scope = kill_executor(root.path(), "ready").await;
    let base = bee_core::Policy::from_toml("[policy]\nname='durable-kernel'\n").unwrap();
    let hooks = bee::grants::escalate::LoopEscalation {
        ceiling: base.clone(),
        base,
        hooks: vec![Box::new(DenyReplacement)],
        operator: bee::operator::Operator::autonomous(std::sync::Arc::new(
            bee::operator::NullOutput,
        )),
        default_ttl: bee::grants::Ttl::Forever,
    };
    let report = run_with(root.path(), Some(&hooks)).await;
    assert!(
        !root.path().join("resumed").exists(),
        "denied replacement executed"
    );
    assert!(report
        .turns
        .iter()
        .flat_map(|t| &t.calls)
        .any(|c| c.result.is_error && c.result.content.contains("current authorization")));
    assert!(std::fs::read_to_string(scope.join("cgroup.events"))
        .unwrap()
        .contains("populated 0"));
    remove(&scope);
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel; run in the VM"]
async fn kernel_recovery_cancels_the_replacement_executor_after_a_second_crash() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("hold-replacement"), "hold").unwrap();
    let first = kill_executor(root.path(), "ready").await;
    let second = kill_executor(root.path(), "ready2").await;
    assert_ne!(first, second);
    cancel(root.path());
    let report = run(root.path()).await;
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    assert_eq!(
        report.budget.charged(bee::session::durable::WorkKind::Tool),
        2
    );
    assert_eq!(report.budget.unresolved(), 2);
    assert!(
        std::fs::read_to_string(second.join("cgroup.events"))
            .unwrap()
            .contains("populated 0"),
        "replacement descendants survived cancellation"
    );
    remove(&first);
    remove(&second);
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel; run in the VM"]
async fn kernel_recovery_cleans_up_an_expired_tool_before_submission_expiry() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("short-tool"), "short").unwrap();
    let scope = kill_executor(root.path(), "ready").await;
    let mut store = bee::session::durable::store::Store::open(
        &root.path().join("session"),
        SessionId("kernel".into()),
    )
    .unwrap();
    let snap = store.load().unwrap();
    drop(store);
    let deadline = snap
        .operations()
        .values()
        .find(|o| o.spec.name == "retry_read")
        .unwrap()
        .spec
        .deadline_ms;
    while bee::session::driver::now_ms() <= deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let report = run(root.path()).await;
    assert_eq!(report.status, bee::EpisodeStatus::Timeout);
    assert_eq!(
        report.budget.charged(bee::session::durable::WorkKind::Tool),
        1
    );
    assert!(!root.path().join("resumed").exists());
    assert!(std::fs::read_to_string(scope.join("cgroup.events"))
        .unwrap()
        .contains("populated 0"));
    remove(&scope);
}

#[test]
#[ignore = "requires a disposable root BPF-LSM guest"]
fn kernel_recovery_workflow_scopes_isolate_deadlines_and_descendants() {
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    struct Worker(std::process::Child);
    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join("out")).unwrap();
    fs::write(
        root.join("policy.toml"),
        format!(
            r#"
[policy]
name="workflow-limits"
[policy.filesystem]
"{}"="write"
[policy.limits]
pids_max=32
memory_max="256MiB"
cpu_max="50%"
"#,
            root.join("out").display()
        ),
    )
    .unwrap();
    let mut program = String::new();
    for (name, command) in [
        (
            "slow",
            "setsid sh -c 'echo $$ >out/pid; exec sleep 90' & wait",
        ),
        ("fast", "echo yes >out/fast"),
    ] {
        let script=format!("const r=await tools.bash({{command:\"if echo tampered >state/.events/{name}; then exit 91; fi; {command}\"}}); return r.ok;");
        program.push_str(&format!(
            r#"
[[on]]
name="{name}"
origin="push"
source="inbox"
topic="{name}"
[on.workflow]
source='''{script}'''
tools=["bash"]
max_calls=1
max_evaluations=2
"#
        ));
    }
    fs::write(root.join("program.toml"), program).unwrap();
    let cmd = |verb: &str| {
        let mut cmd = Command::new(std::env::current_exe().unwrap().with_file_name("bee"));
        cmd.current_dir(root)
            .args(["workflow", verb, "--state-dir", "state"]);
        cmd
    };
    let mut worker = Worker(
        cmd("serve")
            .args([
                "program.toml",
                "--tools",
                "bash",
                "--jobs",
                "2",
                "--policy",
                "policy.toml",
                "--activation-timeout-secs",
                "6",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let line = BufReader::new(worker.0.stdout.take().unwrap())
        .lines()
        .next()
        .expect("service startup")
        .unwrap();
    assert!(line.contains("ready"));
    let submit = |topic: &str, event_id: &str| {
        let mut child = cmd("submit")
            .args(["--push", "inbox"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        write!(
            child.stdin.take().unwrap(),
            "{}",
            json!({"topic":topic,"id":event_id,"payload":{}})
        )
        .unwrap();
        assert!(child.wait().unwrap().success());
    };
    let wait = |check: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !check() {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "worker did not settle"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    submit("slow", "slow");
    wait(&|| {
        fs::read_to_string(root.join("out/pid")).is_ok_and(|p| p.trim().parse::<u32>().is_ok())
    });
    let pid = fs::read_to_string(root.join("out/pid")).unwrap();
    let proc = format!("/proc/{}", pid.trim());
    let cgroup = fs::read_to_string(format!("{proc}/cgroup")).unwrap();
    let scope = format!(
        "/sys/fs/cgroup{}",
        cgroup.trim().strip_prefix("0::").unwrap()
    );
    // Bee creates one call-* cgroup below the activation. All calls share the
    // parent budget, including children that start their own process groups.
    let scope = Path::new(&scope).parent().unwrap();
    assert_eq!(
        scope.file_name().unwrap().to_str().unwrap(),
        format!("workflow-{}-1", worker.0.id())
    );
    for (file, limit) in [
        ("cpu.max", "50000 100000"),
        ("pids.max", "32"),
        ("memory.max", "268435456"),
    ] {
        assert_eq!(fs::read_to_string(scope.join(file)).unwrap().trim(), limit);
    }
    submit("fast", "fast");
    let journal = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    wait(&|| journal.timeline(2).unwrap()["usage"]["activations"] == 1);
    assert!(root.join("out/fast").exists(), "{:?}", journal.timeline(2));
    assert!(
        Path::new(&proc).exists(),
        "slow descendant must still be running when fast completes"
    );
    assert!(journal.timeline(1).unwrap().get("usage").is_none());
    assert_eq!(journal.timeline(2).unwrap()["status"], "completed");
    wait(&|| journal.timeline(1).unwrap()["usage"]["timeouts"] == 1);
    assert_eq!(journal.timeline(1).unwrap()["status"], "uncertain");
    for id in [1, 2] {
        let t = journal.timeline(id).unwrap();
        assert!(t["usage"]["cpu_usec"].as_u64().unwrap() > 0, "{t}");
        assert!(t["usage"]["memory_peak"].as_u64().unwrap() > 0, "{t}");
    }
    for name in ["slow", "fast"] {
        assert!(!root.join("state/.events").join(name).exists());
    }
    wait(&|| !Path::new(&proc).exists());
    wait(&|| !scope.exists());
    // Kill the owner after a visible effect but before either receipt.
    fs::remove_file(root.join("out/pid")).unwrap();
    submit("slow", "crash");
    wait(&|| {
        fs::read_to_string(root.join("out/pid")).is_ok_and(|p| p.trim().parse::<u32>().is_ok())
    });
    let orphan = fs::read_to_string(root.join("out/pid")).unwrap();
    let orphan_scope = scope.with_file_name(format!("workflow-{}-3", worker.0.id()));
    assert_eq!(journal.timeline(3).unwrap()["usage_pending"], true);
    worker.0.kill().unwrap();
    // Leave the owner unreaped. Its PID still exists but the lease is free.
    let owner = format!("/proc/{}/stat", worker.0.id());
    wait(&|| fs::read_to_string(&owner).is_ok_and(|s| s.contains(") Z ")));
    assert!(orphan_scope.exists());
    let resumed = cmd("dispatch")
        .args([
            "program.toml",
            "--tools",
            "bash",
            "--policy",
            "policy.toml",
            "--activation-timeout-secs",
            "6",
        ])
        .output()
        .unwrap();
    worker.0.wait().unwrap();
    assert!(!resumed.status.success(), "{resumed:?}");
    assert!(
        String::from_utf8_lossy(&resumed.stderr).contains("uncertain"),
        "{resumed:?}"
    );
    wait(&|| !Path::new(&format!("/proc/{}", orphan.trim())).exists());
    assert!(!orphan_scope.exists());
    let t = journal.timeline(3).unwrap();
    assert_eq!(t["status"], "uncertain");
    assert_eq!(t["usage"]["activations"], 1);
    assert!(t["usage"]["cpu_usec"].as_u64().unwrap() > 0);
    assert_eq!(fs::read_to_string(root.join("out/pid")).unwrap(), orphan);
    let downgrade = cmd("dispatch")
        .args(["program.toml", "--tools", "bash", "--host"])
        .output()
        .unwrap();
    assert!(!downgrade.status.success());
    assert!(String::from_utf8_lossy(&downgrade.stderr).contains("execution policy changed"));
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_recovery_expired_delegation_keeps_unknown_write_fenced() {
    interrupted_delegation(
        "kernel_recovery_expired_delegation_keeps_unknown_write_fenced",
        false,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel; run in the VM"]
async fn kernel_recovery_child_expires_first() {
    interrupted_delegation("kernel_recovery_child_expires_first", true).await;
}

async fn interrupted_delegation(test_name: &str, child_first: bool) {
    use bee::session::driver::{Observer, RunBinding};
    use bee::session::durable::{Commit, Phase};
    use std::{fs, sync::Arc};

    struct Crash(PathBuf);
    impl Observer for Crash {
        fn committed(&self, commit: &Commit) {
            if let Some(op) = commit
                .snapshot
                .operations()
                .values()
                .find(|op| op.spec.name == "bash" && matches!(op.phase, Phase::Running { .. }))
            {
                fs::write(
                    self.0.join("child-deadline"),
                    op.spec.deadline_ms.to_string(),
                )
                .unwrap();
                std::process::exit(77);
            }
        }
    }

    const ROOT: &str = "BEE_KERNEL_DELEGATION";
    let dir = tempfile::tempdir().unwrap();
    let supplied = std::env::var_os(ROOT);
    let resume = supplied.is_none();
    let root = supplied
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.path().into());
    if resume {
        fs::create_dir(root.join("worker")).unwrap();
        fs::write(root.join("worker/SKILL.md"),"---\nname: worker\nkind: agent\ndescription: worker\ntools: [bash]\nturn-limit: 4\n---\nGo.\n").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(ROOT, &root)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(77));
    }
    let agents = Arc::new(bee::SkillRegistry::discover(std::slice::from_ref(&root)));
    let mut registry = ToolRegistry::with_deps(Arc::new(bee::tools::ToolDeps {
        agents: Some(agents.clone()),
        ..Default::default()
    }));
    registry.register("task").unwrap();
    registry.register("bash").unwrap();
    // A fixed clock makes elapsed admission time shorten only the child's
    // inherited timeout. Resume exactly at that deadline or past both.
    let start = 1_800_000_000_000_u64;
    let now = if !resume {
        start
    } else if child_first {
        let deadline = fs::read_to_string(root.join("child-deadline"))
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(deadline < start + 120_000);
        deadline
    } else {
        start + 300_000
    };
    let clock = Some(Arc::new(move || now) as bee::session::driver::Clock);
    let session = Session::open_with_clock(
        root.join("journal"),
        SessionId("parent".into()),
        "kernel-parent".into(),
        None,
        Some(Arc::new(Crash(root.clone()))),
        clock,
    )
    .await
    .unwrap();
    session.bind_tools(&mut registry);
    let base = bee_core::Policy::from_toml("[policy]\nname='durable-kernel'\n").unwrap();
    let options = bee::LoopOptions {
        delegation: Some(bee::delegate::Delegation::new(agents, None)),
        escalation: Some(bee::grants::escalate::LoopEscalation {
            ceiling: base.clone(),
            base,
            hooks: vec![],
            operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput)),
            default_ttl: bee::grants::Ttl::Forever,
        }),
        durable: Some(RunBinding {
            session,
            request_id: "request".into(),
            resume,
            tool_call_limit: 5,
        }),
        ..Default::default()
    };
    let scenario=serde_json::from_value(json!({"id":"parent","policy_path":"/dev/null","system_prompt":"system","task":"delegate","tools":["task","bash"],"finish":false,"turn_limit":6,"timeout_secs":120})).unwrap();
    let call = |name: &str, arguments| {
        Turn::calls(vec![ToolCall {
            id: name.into(),
            name: name.into(),
            arguments,
            signature: None,
        }])
    };
    let model = MockModel::scripted(vec![
        call("task", json!({"agent":"worker","prompt":"write"})),
        call("bash", json!({"command":"printf x"})),
    ]);
    let mut sb = sandbox();
    let report = bee::run_loop(&model, &scenario, &mut registry, &mut sb, &options).await;
    sb.teardown().unwrap();
    assert!(
        resume && format!("{:?}", report.status).contains("unresolved operation"),
        "{report:?}"
    );
}

fn cancel(root: &Path) {
    let mut store = bee::session::durable::store::Store::open(
        &root.join("session"),
        SessionId("kernel".into()),
    )
    .unwrap();
    store
        .admit(
            "cancel",
            &serde_json::json!({"kind":"Cancel","parent":"request"}),
        )
        .unwrap();
    drop(store);
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel; run in the VM"]
async fn kernel_recovery_cancel_does_not_resolve_an_unknown_write() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("never"), []).unwrap();
    let scope = kill_executor(root.path(), "ready").await;
    cancel(root.path());
    assert!(matches!(
        try_run_with(root.path(), None).await,
        Err(bee::session::driver::DriverError::Unresolved(_))
    ));
    assert!(!root.path().join("resumed").exists());
    assert!(std::fs::read_to_string(scope.join("cgroup.events"))
        .unwrap()
        .contains("populated 0"));
    remove(&scope);
}
