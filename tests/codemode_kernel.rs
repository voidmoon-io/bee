#![cfg(all(feature = "durable-sessions", feature = "enforce",))]
//! Real BPF-LSM tests. The VM runner supplies a sibling `bee` binary above this harness's deps/.
use bee::provider::{mock_model::MockModel, Message, ToolCall, Turn};
use bee::session::driver::{DriverError, Limits, Observer, Report, Session};
use bee::session::durable::{Commit, Phase, SessionId, WorkKind};
use bee::tools::{Tool, ToolRegistry};
use bee::Sandbox;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn substrate() {
    // SAFETY: `geteuid` is a side-effect-free syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0, "root required");
    assert!(
        std::fs::read_to_string("/sys/kernel/security/lsm")
            .unwrap()
            .split(',')
            .any(|s| s.trim() == "bpf"),
        "active BPF LSM required"
    );
}
fn policy(root: &Path, worker: bool, sh: bool) -> bee_core::Policy {
    // `worker` allows the bee binary: the TypeScript worker and the `file-worker` behind every file
    // tool, which need nothing else (`kernel_codemode_file_tools_need_no_exec_rule`). `sh` comes with `cat`
    // for the shell commands the `bash` cases run.
    let mut allow = vec!["sleep".to_string()];
    if sh {
        allow.push("cat".into());
        // Unpinned exec rules match the executed file's path; `sh` is a symlink (e.g. to dash).
        allow.push(
            std::fs::canonicalize(bee_userspace::spawn::resolve_in_path("sh").unwrap())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
    }
    if worker {
        allow.push(
            bee::tools::exec::bee_executable()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
    }
    bee_core::Policy::from_toml(&format!("[policy]\nname='codemode-kernel'\nmode='enforce'\n[policy.exec]\nallow={}\n[policy.filesystem]\n{}='deny'\n",json!(allow),json!(root.join("denied").to_string_lossy()))).unwrap()
}
fn sandbox(root: &Path, worker: bool, sh: bool) -> Sandbox {
    sandbox_with_policy(policy(root, worker, sh))
}
fn sandbox_with_policy(policy: bee_core::Policy) -> Sandbox {
    sandbox_with_compiled(
        policy
            .compile(&bee_userspace::SystemResolver::current())
            .unwrap(),
    )
}
fn sandbox_with_compiled(compiled: bee_core::CompiledPolicy) -> Sandbox {
    use bee_userspace::{EnforcementPlan, ScopeMode};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    substrate();
    let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
    let supervisor = bee::supervisor::Supervisor::start().unwrap();
    let id = format!(
        "codemode-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let scope = supervisor.create_scope(&id, &id, None, &plan).unwrap();
    Sandbox::enforced(scope, vec![])
}
fn scope(sandbox: &Sandbox) -> PathBuf {
    let Sandbox::Enforced(e) = sandbox else {
        panic!("enforced scope required")
    };
    e.scope.path.clone()
}
fn processes(path: &Path) -> Vec<i32> {
    fn collect(path: &Path) -> std::io::Result<Vec<i32>> {
        let mut out = std::fs::read_to_string(path.join("cgroup.procs"))?
            .lines()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let child = entry.path();
            // An invocation can exit and remove its cgroup between listing
            // the parent and reading the child's processes.
            match entry.file_type().and_then(|ty| {
                if ty.is_dir() {
                    collect(&child)
                } else {
                    Ok(Vec::new())
                }
            }) {
                Ok(pids) => out.extend(pids),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !child.try_exists()? => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
    collect(path).unwrap()
}
fn named_process(path: &Path, name: &str) -> Option<i32> {
    processes(path).into_iter().find(|pid| {
        std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|s| {
            s.split(|b| *b == 0).any(|arg| arg == name.as_bytes())
                || s.split(|b| *b == 0).next().is_some_and(|arg| {
                    Path::new(std::str::from_utf8(arg).unwrap_or(""))
                        .file_name()
                        .is_some_and(|file| file == name)
                })
        })
    })
}
// Seeing argv only proves exec succeeded. Wait until the worker has read
// its request and is sleeping in openat on the unpaired fixture FIFO.
fn blocked_file_worker(path: &Path) -> bool {
    named_process(path, "file-worker").is_some_and(|pid| {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .is_ok_and(|s| s.lines().any(|line| line.starts_with("State:\tS")))
            && std::fs::read_to_string(format!("/proc/{pid}/syscall"))
                .ok()
                .and_then(|s| s.split_whitespace().next()?.parse::<libc::c_long>().ok())
                == Some(libc::SYS_openat)
    })
}

fn empty(path: &Path) {
    assert!(
        std::fs::read_to_string(path.join("cgroup.events"))
            .unwrap()
            .lines()
            .any(|s| s == "populated 0"),
        "populated scope: {}",
        path.display()
    );
    assert!(processes(path).is_empty());
}
fn removed_invocations(path: &Path) {
    empty(path);
    assert!(
        std::fs::read_dir(path)
            .unwrap()
            .flatten()
            .all(|e| !e.file_type().unwrap().is_dir()),
        "invocation cgroup leaked"
    );
}
fn remove_empty(path: &Path) {
    empty(path);
    for entry in std::fs::read_dir(path).unwrap().flatten() {
        if entry.file_type().unwrap().is_dir() {
            remove_empty(&entry.path());
        }
    }
    std::fs::remove_dir(path).unwrap();
}
fn prepare(root: &Path) {
    std::fs::write(root.join("allowed"), "BEFORE").unwrap();
    std::fs::create_dir(root.join("denied")).unwrap();
    std::fs::write(root.join("denied/secret"), "NEVER-LEAK").unwrap();
    let fifo = std::ffi::CString::new(root.join("fifo").to_str().unwrap()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path inside the test tempdir.
    let mkfifo_rc = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
    assert_eq!(mkfifo_rc, 0);
}
fn source(root: &Path, mode: &str) -> String {
    let allowed = json!(root.join("allowed").to_str().unwrap());
    match mode {
        "write" | "write-lost" | "write-blocked" => {
            let first = if mode == "write-blocked" { root.join("fifo") } else { root.join("allowed") };
            let content = if mode == "write-lost" { "LOST" } else { "WRITTEN" };
            format!("const a = await call_tool('write_file', {{'path': {}, 'content': {}}});\nreturn await call_tool('write_file', {{'path': {}, 'content': a.content}});", json!(first), json!(content), json!(root.join("second")))
        },
        "cpu"=>"while (true) {}".into(),
        // A never-replay call blocked on the FIFO (write-open waits for a reader), so recovery
        // after a kill must report it unresolved rather than run it again.
        "blocked"=>format!("await call_tool('write_file', {{'path': {}, 'content': 'x'}});\nreturn await call_tool('read_file', {{'path': {allowed}}});",json!(root.join("fifo").to_str().unwrap())),
        // The same, but a read: retry-safe, so recovery runs it again.
        "blocked-read"=>format!("const a = await call_tool('read_file', {{'path': {}}});\nconst b = await call_tool('read_file', {{'path': {allowed}}});\nreturn [a.content, b.content];",json!(root.join("fifo").to_str().unwrap())),
        "batch"=>format!("const r = await call_tools([{{'name': 'read_file', 'arguments': {{'path': {allowed}}}}}, {{'name': 'write_file', 'arguments': {{'path': {}, 'content': 'x'}}}}]);\nreturn r.map(x => x.content);", json!(root.join("fifo"))),
        "two-sh"=>"const a = await call_tool('bash', {'command': 'true'});\nconst b = await call_tool('bash', {'command': 'true'});\nreturn [a.is_error, b.is_error];".into(),
        "two"=>format!("const a = await call_tool('read_file', {{'path': {allowed}}});\nconst b = await call_tool('read_file', {{'path': {allowed}}});\nreturn [a.content, b.content];"),
        _=>panic!("unknown fixture"),
    }
}
fn model(source: &str) -> MockModel {
    let source = source.to_string();
    MockModel::from_fn(move |c| {
        if c.messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("done")
        } else {
            Turn::calls(vec![ToolCall {
                id: "outer".into(),
                name: "codemode".into(),
                arguments: json!({"source": source}),
                signature: None,
            }])
        }
    })
    .with_id("kernel-codemode")
}
#[derive(Default)]
struct Output;
impl bee::repl::ReplOutput for Output {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &serde_json::Value) {}
    fn tool_result(&self, _: &bee::ToolResult, _: &[bee_core::AuditEvent]) {}
    fn error(&self, _: &str) {}
    fn info(&self, _: &str) {}
}
fn limits() -> Limits {
    Limits {
        turns: 4,
        tool_calls: 10,
        timeout_ms: 60_000,
        tool_timeout_ms: 30_000,
        model_attempts: 2,
    }
}
async fn session(root: &Path, observer: Option<Arc<dyn Observer>>) -> Arc<Session> {
    Session::open_observed(
        root.join("session"),
        SessionId("kernel-codemode".into()),
        "kernel-fixture".into(),
        None,
        observer,
    )
    .await
    .unwrap()
}
fn registry(session: &Session) -> ToolRegistry {
    let mut r = bee::tools::registry_for(
        &["read_file".into(), "list_directory".into(), "bash".into()],
        None,
    );
    r.insert(Box::new(WriteFixture));
    r.enable_evidence(session.evidence());
    r
}
async fn run(root: &Path, code: &str, sandbox: &mut Sandbox) -> Report {
    let session = session(root, None).await;
    // Recovery tests invoke the driver twice on one test thread. Keep its large future off the stack.
    Box::pin(session.run(
        "request",
        Some("go"),
        "system",
        limits(),
        &model(code),
        &mut registry(&session),
        sandbox,
        &Output,
        None,
    ))
    .await
    .unwrap()
    .0
}
fn denied(audit: &[bee_core::AuditEvent], operation: &str) -> bool {
    audit
        .iter()
        .any(|e| e.decision == "denied" && e.op == operation)
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_file_policy() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let code=format!("const a = await call_tool('read_file', {{'path': {}}});\nconst b = await call_tool('read_file', {{'path': {}}});\nconst c = await call_tool('list_directory', {{'path': {}}});\nreturn [b.is_error, a.content.includes('BEFORE'), c.content.includes('allowed')];",json!(root.path().join("allowed").to_str().unwrap()),json!(root.path().join("denied/secret").to_str().unwrap()),json!(root.path().to_str().unwrap()));
    let report = run(root.path(), &code, &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 4, "{calls:?}");
    assert!(!calls[0].result.is_error);
    assert!(calls[1].result.is_error);
    assert!(!calls[2].result.is_error);
    assert!(denied(&calls[1].audit, "file_open"), "{:?}", calls[1].audit);
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains("NEVER-LEAK"));
    assert!(calls[..3]
        .iter()
        .all(|c| c.parent_call_id.as_deref() == Some("outer") && c.result.receipt_id.is_some()));
    let value: serde_json::Value = serde_json::from_str(&calls[3].result.content).unwrap();
    assert_eq!(value["value"], json!([true, true, true]));
    removed_invocations(&path);
    sb.teardown().unwrap();
}

/// A tool scope whose exec allowlist names neither bee nor any coreutil still runs every file tool
/// — from a codemode script, whose TypeScript worker is bee too — because every tool scope is compiled
/// through `tool_scope`. The filesystem rules still decide: the denied read is refused by the LSM.
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_file_tools_need_no_exec_rule() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let policy = bee_core::Policy::from_toml(&format!("[policy]\nname='file-tools'\nmode='enforce'\n[policy.exec]\nallow=['sleep']\n[policy.filesystem]\n{}='deny'\n",json!(root.path().join("denied").to_string_lossy()))).unwrap();
    let compiled = policy
        .compile(&bee_userspace::SystemResolver::current())
        .unwrap();
    let mut sb = sandbox_with_compiled(bee::tools::exec::tool_scope(compiled).unwrap());
    let path = scope(&sb);
    let allowed = json!(root.path().join("allowed"));
    let secret = json!(root.path().join("denied/secret"));
    let code = format!("const e = await call_tool('edit_file', {{'path': {allowed}, 'old_string': 'BEFORE', 'new_string': 'AFTER'}});\nconst r = await call_tool('read_file', {{'path': {allowed}}});\nconst w = await call_tool('write_file', {{'path': {}, 'content': 'x'}});\nconst l = await call_tool('list_directory', {{'path': {}}});\nconst d = await call_tool('read_file', {{'path': {secret}}});\nconst s1 = await call_tool('ensure_line', {{'path': {allowed}, 'line': 'tail'}});\nconst s2 = await call_tool('ensure_line', {{'path': {allowed}, 'line': 'tail'}});\nconst x = await call_tool('ensure_line', {{'path': {secret}, 'line': 'x'}});\nreturn [e.is_error, r.content.includes('AFTER'), w.is_error, l.content.includes('new'), d.is_error, s1.content.includes('changed'), s2.content.includes('unchanged'), x.is_error];", json!(root.path().join("new")), json!(root.path()));
    let session = session(root.path(), None).await;
    let mut registry = bee::tools::registry_for(
        &bee::tools::DEFAULT_TOOLS
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        None,
    );
    registry.enable_evidence(session.evidence());
    let report = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &model(&code),
            &mut registry,
            &mut sb,
            &Output,
            None,
        )
        .await
        .unwrap()
        .0;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 9, "{calls:?}");
    for i in [4, 7] {
        assert!(denied(&calls[i].audit, "file_open"), "{:?}", calls[i].audit);
    }
    assert!(
        calls[..8].iter().all(|c| !denied(&c.audit, "exec")),
        "{calls:?}"
    );
    let value: serde_json::Value = serde_json::from_str(&calls[8].result.content).unwrap();
    assert_eq!(
        value["value"],
        json!([false, true, false, true, true, true, true, true])
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join("allowed")).unwrap(),
        "AFTER\ntail\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join("denied/secret")).unwrap(),
        "NEVER-LEAK"
    );
    removed_invocations(&path);
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_worker_exec_denied() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), false, true);
    let path = scope(&sb);
    let report = run(root.path(), "return 42;", &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 1);
    assert!(calls[0].result.is_error, "{:?}", calls[0]);
    assert!(
        denied(&calls[0].audit, "exec"),
        "worker denial missing from its durable result: {:?}",
        calls[0].audit
    );
    assert_eq!(report.budget.charged(WorkKind::Tool), 1);
    let replay = run(root.path(), "return 42;", &mut sb).await;
    assert_eq!(replay.turns[0].calls[0].audit, calls[0].audit);
    removed_invocations(&path);
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_inner_exec_denied() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, false);
    let path = scope(&sb);
    let report = run(root.path(), &source(root.path(), "two-sh"), &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 3, "{calls:?}");
    for call in &calls[..2] {
        assert!(call.result.is_error);
        assert!(denied(&call.audit, "exec"), "{:?}", call.audit);
    }
    assert!(
        !calls[2].result.is_error,
        "TypeScript should receive committed error results"
    );
    removed_invocations(&path);
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_worker_timeout() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let session = session(root.path(), None).await;
    let mut r = registry(&session);
    let m = model("while (true) {}");
    let bounded = Limits {
        tool_timeout_ms: 500,
        ..limits()
    };
    let future = session.run(
        "request",
        Some("go"),
        "system",
        bounded,
        &m,
        &mut r,
        &mut sb,
        &Output,
        None,
    );
    tokio::pin!(future);
    let mut observed = false;
    let (report, _) = loop {
        tokio::select! { result=&mut future=>break result.unwrap(), _=tokio::time::sleep(Duration::from_millis(5))=>{observed |= named_process(&path,"psychoscript-worker").is_some();} }
    };
    assert!(observed, "never observed worker inside the enforced scope");
    assert_eq!(report.status, bee::EpisodeStatus::Timeout);
    removed_invocations(&path);
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_cancel_child() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let sibling = sandbox(root.path(), true, true);
    let sibling_path = scope(&sibling);
    let mut command =
        tokio::process::Command::from(sibling.tool_command("sleep", &["30".into()]).unwrap());
    command.kill_on_drop(true);
    let mut sibling_child = command.spawn().unwrap();
    let session = session(root.path(), None).await;
    let mut r = registry(&session);
    let m = model(&source(root.path(), "blocked"));
    let future = session.run(
        "request",
        Some("go"),
        "system",
        limits(),
        &m,
        &mut r,
        &mut sb,
        &Output,
        None,
    );
    tokio::pin!(future);
    let mut cancelled = false;
    let started = Instant::now();
    let (report, _) = loop {
        tokio::select! { result=&mut future=>break result.unwrap(), _=tokio::time::sleep(Duration::from_millis(5))=>{
            assert!(started.elapsed()<Duration::from_secs(10),"the blocked worker did not start");
            if !cancelled && named_process(&path,"file-worker").is_some() { session.cancel().unwrap();cancelled=true; }
        } }
    };
    assert!(cancelled);
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    assert_eq!(report.budget.charged(WorkKind::Tool), 2);
    removed_invocations(&path);
    assert!(
        sibling_child.try_wait().unwrap().is_none(),
        "cancellation killed a sibling"
    );
    assert!(!processes(&sibling_path).is_empty());
    sibling.teardown().unwrap();
    sibling_child.wait().await.unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_memory_cleanup() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let report = run(root.path(), "const chunks = []; for (let i = 0; i < 128; i++) chunks.push('x'.repeat(1000000) + i); return chunks.length;", &mut sb).await;
    let result = &report.turns[0].calls.last().unwrap().result;
    assert!(result.is_error);
    assert!(
        result.content.to_lowercase().contains("memory"),
        "{}",
        result.content
    );
    removed_invocations(&path);
    sb.teardown().unwrap();
}

struct Pause(PathBuf);
impl Observer for Pause {
    fn committed(&self, commit: &Commit) {
        if commit.snapshot.operations().values().any(|o| {
            matches!(o.spec.name.as_str(), "read_file" | "write_file")
                && (matches!(o.phase, Phase::Completed { .. })
                    || (std::env::var("BEE_CODEMODE_MODE").as_deref() == Ok("batch")
                        && matches!(o.phase, Phase::Publishing { .. })))
        }) {
            std::fs::write(self.0.join("ready"), "committed").unwrap();
            loop {
                std::thread::park();
            }
        }
    }
}
#[tokio::test]
#[ignore = "subprocess fixture, not a standalone gate"]
async fn subprocess_fixture() {
    let root = PathBuf::from(std::env::var("BEE_CODEMODE_ROOT").unwrap());
    let mode = std::env::var("BEE_CODEMODE_MODE").unwrap();
    let mut sb = sandbox(&root, true, true);
    std::fs::write(root.join("scope"), scope(&sb).to_str().unwrap()).unwrap();
    let observer = if matches!(mode.as_str(), "two" | "write" | "batch") {
        Some(Arc::new(Pause(root.clone())) as Arc<dyn Observer>)
    } else {
        None
    };
    let session = session(&root, observer).await;
    session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &model(&source(&root, &mode)),
            &mut registry(&session),
            &mut sb,
            &Output,
            None,
        )
        .await
        .unwrap();
    panic!("fixture expected to be killed");
}
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn start(root: &Path, mode: &str) -> (Child, PathBuf) {
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "subprocess_fixture", "--nocapture"])
            .env("BEE_CODEMODE_ROOT", root)
            .env("BEE_CODEMODE_MODE", mode)
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "fixture exited early"
        );
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "fixture did not attach the enforcement scope"
        );
        if let Ok(path) = std::fs::read_to_string(root.join("scope")) {
            if !path.is_empty() {
                return (child, PathBuf::from(path));
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
async fn wait_for(mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "fixture timed out"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_committed_recovery() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let (mut child, old) = start(root.path(), "two").await;
    wait_for(|| root.path().join("ready").exists()).await;
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    empty(&old);
    std::fs::write(root.path().join("allowed"), "AFTER").unwrap();
    let mut sb = sandbox(root.path(), true, true);
    let report = run(root.path(), &source(root.path(), "two"), &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 3);
    assert!(calls[0].result.content.ends_with("BEFORE"));
    assert!(calls[1].result.content.ends_with("AFTER"));
    assert_eq!(report.budget.charged(WorkKind::Tool), 3);
    assert_eq!(report.budget.unresolved(), 0);
    removed_invocations(&scope(&sb));
    sb.teardown().unwrap();
    remove_empty(&old);
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_parent_death() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let (mut child, old) = start(root.path(), "cpu").await;
    let mut pid = None;
    wait_for(|| {
        pid = named_process(&old, "psychoscript-worker");
        pid.is_some()
    })
    .await;
    let pid = pid.unwrap();
    // SAFETY: `pid` is a live worker subprocess owned by this test scope.
    let kill_rc = unsafe { libc::kill(pid, libc::SIGSTOP) };
    assert_eq!(kill_rc, 0);
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    wait_for(|| processes(&old).is_empty()).await;
    empty(&old);
    let mut sb = sandbox(root.path(), true, true);
    let report = run(root.path(), &source(root.path(), "cpu"), &mut sb).await;
    assert_eq!(report.budget.charged(WorkKind::Tool), 1);
    let result = &report.turns[0].calls.last().unwrap().result;
    assert!(result.is_error);
    let body: serde_json::Value = serde_json::from_str(&result.content).unwrap();
    assert_eq!(body["worker_invocations"], 2);
    assert!(body["worker_time_charge_ms"].as_u64().unwrap() >= 4000);
    removed_invocations(&scope(&sb));
    sb.teardown().unwrap();
    remove_empty(&old);
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_unknown_child() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let (mut child, old) = start(root.path(), "blocked").await;
    wait_for(|| blocked_file_worker(&old)).await;
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(
        !processes(&old).is_empty(),
        "the blocked worker did not survive the parent"
    );
    let mut sb = sandbox(root.path(), true, true);
    let session = session(root.path(), None).await;
    let result = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &model(&source(root.path(), "blocked")),
            &mut registry(&session),
            &mut sb,
            &Output,
            None,
        )
        .await;
    assert!(
        matches!(result, Err(DriverError::Unresolved(_))),
        "{result:?}"
    );
    empty(&old);
    removed_invocations(&scope(&sb));
    assert_eq!(
        session
            .budget("request")
            .await
            .unwrap()
            .unwrap()
            .charged(WorkKind::Tool),
        2
    );
    sb.teardown().unwrap();
    remove_empty(&old);
}

/// A read is retry-safe: after the supervisor is killed mid-read, recovery confirms the old worker
/// is gone and runs the read again, and the script completes instead of stopping unresolved.
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_read_retried_after_kill() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let (mut child, old) = start(root.path(), "blocked-read").await;
    wait_for(|| blocked_file_worker(&old)).await;
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    // The retry must not block: the FIFO becomes an ordinary file.
    std::fs::remove_file(root.path().join("fifo")).unwrap();
    std::fs::write(root.path().join("fifo"), "RETRIED").unwrap();
    let mut sb = sandbox(root.path(), true, true);
    let session = session(root.path(), None).await;
    let mut registry = registry(&session);
    let (report, _) = session
        .run(
            "request",
            None,
            "system",
            limits(),
            &model(&source(root.path(), "blocked-read")),
            &mut registry,
            &mut sb,
            &Output,
            None,
        )
        .await
        .unwrap();
    empty(&old);
    let calls = &report.turns[0].calls;
    let last: serde_json::Value =
        serde_json::from_str(&calls.last().unwrap().result.content).unwrap();
    let value = last["value"].as_array().expect("script completed");
    assert!(value[0].as_str().unwrap().ends_with("RETRIED"), "{value:?}");
    assert!(value[1].as_str().unwrap().ends_with("BEFORE"), "{value:?}");
    removed_invocations(&scope(&sb));
    sb.teardown().unwrap();
    remove_empty(&old);
}

// Hold the real write result to exercise loss before completion is committed.
struct WriteFixture;
#[async_trait::async_trait]
impl Tool for WriteFixture {
    fn name(&self) -> &'static str {
        "write_file"
    }
    fn effect_class(&self) -> bee::tools::EffectClass {
        bee::tools::EffectClass::ConvergentWrite
    }
    // The only concurrent write in this fixture targets a dedicated FIFO, disjoint from the
    // sibling read. Explicitly opt in here so the recovery test kills an in-flight sibling.
    fn is_parallel_safe(&self) -> bool {
        true
    }
    fn schema(&self) -> bee::provider::ToolSchema {
        let mut schema = bee::tools::files::WriteFile.schema();
        schema.name = self.name().into();
        schema
    }
    fn durable_contract(&self) -> bee::tools::ToolContract {
        bee::tools::files::WriteFile.durable_contract()
    }
    async fn call(&self, args: serde_json::Value, sandbox: &Sandbox) -> bee::ToolResult {
        let result = bee::tools::files::WriteFile
            .call(args.clone(), sandbox)
            .await;
        if args["content"] == "LOST" && !result.is_error {
            std::future::pending::<()>().await;
        }
        result
    }
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_write_policy() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let code = format!("const a = await call_tool('write_file', {{'path': {}, 'content': 'UPDATED'}});\nconst b = await call_tool('write_file', {{'path': {}, 'content': 'FORBIDDEN'}});\nthrow new Error('division by zero');", json!(root.path().join("allowed")), json!(root.path().join("denied/secret")));
    let report = run(root.path(), &code, &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 3);
    assert!(!calls[0].result.is_error);
    assert!(calls[1].result.is_error);
    assert!(calls[2].result.is_error);
    assert!(denied(&calls[1].audit, "file_open"));
    assert!(calls[..2]
        .iter()
        .all(|c| c.result.receipt_id.is_some() && c.parent_call_id.as_deref() == Some("outer")));
    assert_eq!(
        std::fs::read_to_string(root.path().join("allowed")).unwrap(),
        "UPDATED"
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join("denied/secret")).unwrap(),
        "NEVER-LEAK"
    );
    removed_invocations(&scope(&sb));
    sb.teardown().unwrap();
}
#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_write_recovery() {
    for mode in ["write", "write-lost", "write-blocked"] {
        let root = tempfile::tempdir().unwrap();
        prepare(root.path());
        let (mut child, old) = start(root.path(), mode).await;
        wait_for(|| match mode {
            "write" => root.path().join("ready").exists(),
            "write-lost" => {
                std::fs::read_to_string(root.path().join("allowed")).is_ok_and(|s| s == "LOST")
            }
            _ => blocked_file_worker(&old),
        })
        .await;
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(!root.path().join("second").exists());
        std::fs::write(root.path().join("allowed"), "AFTER CRASH").unwrap();
        let mut sb = sandbox(root.path(), true, true);
        let session = session(root.path(), None).await;
        let result = session
            .run(
                "request",
                None,
                "system",
                limits(),
                &model(&source(root.path(), mode)),
                &mut registry(&session),
                &mut sb,
                &Output,
                None,
            )
            .await;
        if mode == "write" {
            let (report, _) = result.unwrap();
            assert_eq!(report.budget.charged(WorkKind::Tool), 3);
            assert!(report.turns[0].calls[..2]
                .iter()
                .all(|c| c.result.receipt_id.is_some()));
            assert!(std::fs::read_to_string(root.path().join("second"))
                .unwrap()
                .contains("wrote 7 bytes"));
        } else {
            assert!(
                matches!(result, Err(DriverError::Unresolved(_))),
                "{result:?}"
            );
            assert!(!root.path().join("second").exists());
            assert_eq!(
                session
                    .budget("request")
                    .await
                    .unwrap()
                    .unwrap()
                    .charged(WorkKind::Tool),
                2
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.path().join("allowed")).unwrap(),
            "AFTER CRASH"
        );
        empty(&old);
        removed_invocations(&scope(&sb));
        sb.teardown().unwrap();
        remove_empty(&old);
    }
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_cancel_write() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let sibling = sandbox(root.path(), true, true);
    let sibling_path = scope(&sibling);
    let mut command =
        tokio::process::Command::from(sibling.tool_command("sleep", &["30".into()]).unwrap());
    command.kill_on_drop(true);
    let mut sibling_child = command.spawn().unwrap();
    let session = session(root.path(), None).await;
    let mut r = registry(&session);
    let m = model(&source(root.path(), "write-blocked"));
    let future = session.run(
        "request",
        Some("go"),
        "system",
        limits(),
        &m,
        &mut r,
        &mut sb,
        &Output,
        None,
    );
    tokio::pin!(future);
    let mut cancelled = false;
    let started = Instant::now();
    let (report, _) = loop {
        tokio::select! { result=&mut future=>break result.unwrap(), _=tokio::time::sleep(Duration::from_millis(5))=>{
            assert!(started.elapsed()<Duration::from_secs(10),"tee did not start");
            if !cancelled && named_process(&path,"file-worker").is_some() { session.cancel().unwrap();cancelled=true; }
        } }
    };
    assert!(cancelled);
    assert!(!root.path().join("second").exists());
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    assert_eq!(report.budget.charged(WorkKind::Tool), 2);
    removed_invocations(&path);
    assert!(
        sibling_child.try_wait().unwrap().is_none(),
        "cancellation killed a sibling"
    );
    assert!(!processes(&sibling_path).is_empty());
    sibling.teardown().unwrap();
    sibling_child.wait().await.unwrap();
}

fn ids(report: &Report) -> Vec<(String, Option<String>)> {
    report.turns[0]
        .calls
        .iter()
        .map(|c| (c.call.id.clone(), c.parent_call_id.clone()))
        .collect()
}
fn owned(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    pairs
        .iter()
        .map(|(id, parent)| (id.to_string(), parent.map(str::to_string)))
        .collect()
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_shell_policy() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let allowed = root.path().join("allowed");
    let secret = root.path().join("denied/secret");
    let shell = root.path().join("shell");
    let code = format!(
        "const a = await call_tool('bash', {{'command': {}}});\nconst b = await call_tool('bash', {{'command': {}}});\nreturn [a.is_error, b.is_error];",
        json!(format!("cat '{}' && printf S > '{}'", allowed.display(), shell.display())),
        json!(format!("cat '{}'", secret.display())),
    );
    let report = run(root.path(), &code, &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert!(!calls[0].result.is_error, "{:?}", calls[0].result);
    assert!(calls[0].result.content.contains("BEFORE"));
    assert!(
        !denied(&calls[0].audit, "file_open"),
        "{:?}",
        calls[0].audit
    );
    assert!(denied(&calls[1].audit, "file_open"), "{:?}", calls[1].audit);
    assert_eq!(std::fs::read_to_string(&shell).unwrap(), "S");
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains("NEVER-LEAK"));
    assert!(calls[..2]
        .iter()
        .all(|c| c.result.receipt_id.is_some() && c.parent_call_id.as_deref() == Some("outer")));
    // Reopen replays the completed session without repeating the shell effect.
    std::fs::write(&shell, "").unwrap();
    let replay = run(root.path(), &code, &mut sb).await;
    assert_eq!(replay.turns[0].calls.len(), 3);
    assert_eq!(std::fs::read_to_string(&shell).unwrap(), "");
    removed_invocations(&path);
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_batch_attribution() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let code = format!(
        "const r = await call_tools([{{'name': 'read_file', 'arguments': {{'path': {a}}}}}, {{'name': 'read_file', 'arguments': {{'path': {s}}}}}, {{'name': 'read_file', 'arguments': {{'path': {a}}}}}]);\nreturn r.map(x => x.is_error);",
        a = json!(root.path().join("allowed")),
        s = json!(root.path().join("denied/secret")),
    );
    let report = run(root.path(), &code, &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(
        ids(&report),
        owned(&[
            ("outer/1", Some("outer")),
            ("outer/2", Some("outer")),
            ("outer/3", Some("outer")),
            ("outer", None),
        ])
    );
    // Each kernel decision belongs to exactly the call that caused it.
    assert!(
        !denied(&calls[0].audit, "file_open"),
        "{:?}",
        calls[0].audit
    );
    assert!(denied(&calls[1].audit, "file_open"), "{:?}", calls[1].audit);
    assert!(
        !denied(&calls[2].audit, "file_open"),
        "{:?}",
        calls[2].audit
    );
    assert!(
        !denied(&calls[3].audit, "file_open"),
        "{:?}",
        calls[3].audit
    );
    let value: serde_json::Value = serde_json::from_str(&calls[3].result.content).unwrap();
    assert_eq!(value["value"], json!([false, true, false]));
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains("NEVER-LEAK"));
    assert_eq!(report.budget.charged(WorkKind::Tool), 4);
    removed_invocations(&path);
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_nested_effects() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let inner = format!(
        "const w = await call_tool('write_file', {{'path': {}, 'content': 'NESTED'}});\nconst d = await call_tool('read_file', {{'path': {}}});\nreturn [w.is_error, d.is_error];",
        json!(root.path().join("allowed")),
        json!(root.path().join("denied/secret")),
    );
    let code = format!(
        "const n = await call_tool('codemode', {{'source': {}}});\nconst r = await call_tool('read_file', {{'path': {}}});\nreturn [n.is_error, r.content];",
        json!(inner),
        json!(root.path().join("allowed")),
    );
    let report = run(root.path(), &code, &mut sb).await;
    let calls = &report.turns[0].calls;
    assert_eq!(
        ids(&report),
        owned(&[
            ("outer/1/1", Some("outer/1")),
            ("outer/1/2", Some("outer/1")),
            ("outer/1", Some("outer")),
            ("outer/2", Some("outer")),
            ("outer", None),
        ])
    );
    assert!(!calls[0].result.is_error);
    assert!(denied(&calls[1].audit, "file_open"), "{:?}", calls[1].audit);
    assert!(
        !denied(&calls[3].audit, "file_open"),
        "{:?}",
        calls[3].audit
    );
    assert!(calls[3].result.content.ends_with("NESTED"));
    assert_eq!(report.budget.charged(WorkKind::Tool), 5);
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains("NEVER-LEAK"));
    removed_invocations(&path);
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_nested_cancel() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let inner = format!(
        "return await call_tools([{{'name': 'read_file', 'arguments': {{'path': {}}}}}, {{'name': 'read_file', 'arguments': {{'path': {}}}}}]);",
        json!(root.path().join("fifo")),
        json!(root.path().join("allowed")),
    );
    let code = format!(
        "await call_tool('codemode', {{'source': {}}});\nreturn await call_tool('write_file', {{'path': {}, 'content': 'NEXT'}});",
        json!(inner),
        json!(root.path().join("second")),
    );
    let session = session(root.path(), None).await;
    let mut r = registry(&session);
    let m = model(&code);
    let report = {
        let future = session.run(
            "request",
            Some("go"),
            "system",
            limits(),
            &m,
            &mut r,
            &mut sb,
            &Output,
            None,
        );
        tokio::pin!(future);
        let mut cancelled = false;
        let started = Instant::now();
        let (report, _) = loop {
            tokio::select! { result=&mut future=>break result.unwrap(), _=tokio::time::sleep(Duration::from_millis(5))=>{
                assert!(started.elapsed()<Duration::from_secs(10),"the blocked worker did not start");
                if !cancelled && named_process(&path,"file-worker").is_some() { session.cancel().unwrap();cancelled=true; }
            } }
        };
        assert!(cancelled);
        report
    };
    assert!(matches!(
        report.status,
        bee::EpisodeStatus::Terminated { .. }
    ));
    // Both leaves are admitted before dispatch; the next parent call never runs.
    assert_eq!(report.budget.charged(WorkKind::Tool), 4);
    assert!(!root.path().join("second").exists());
    assert_eq!(
        ids(&report),
        owned(&[
            ("outer/1/1", Some("outer/1")),
            ("outer/1/2", Some("outer/1")),
            ("outer/1", Some("outer")),
            ("outer", None),
        ])
    );
    assert!(report.turns[0].calls.iter().all(|c| c.result.is_error));
    removed_invocations(&path);
    drop(r);
    drop(session);
    // Reopen validates the stopped tree.
    let reopened = session_reopen(root.path()).await;
    drop(reopened);
    sb.teardown().unwrap();
}
async fn session_reopen(root: &Path) -> Arc<Session> {
    session(root, None).await
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_batch_kill_recovery() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let (mut child, old) = start(root.path(), "batch").await;
    wait_for(|| root.path().join("ready").exists()).await;
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(
        named_process(&old, "file-worker").is_some(),
        "running sibling must survive until recovery"
    );
    std::fs::write(root.path().join("allowed"), "AFTER").unwrap();
    let mut sb = sandbox(root.path(), true, true);
    let session = session(root.path(), None).await;
    let mut registry = registry(&session);
    let result = session
        .run(
            "request",
            None,
            "system",
            limits(),
            &model(&source(root.path(), "batch")),
            &mut registry,
            &mut sb,
            &Output,
            None,
        )
        .await;
    assert!(
        matches!(result, Err(DriverError::Unresolved(_))),
        "{result:?}"
    );
    let report = session
        .partial_report("request", &registry)
        .await
        .unwrap()
        .unwrap();
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 1);
    assert!(calls[0].result.content.ends_with("BEFORE"));
    assert_eq!(report.budget.charged(WorkKind::Tool), 3);
    // Every old executor was reconciled, including the committed sibling's slot.
    removed_invocations(&old);
    removed_invocations(&scope(&sb));
    sb.teardown().unwrap();
    remove_empty(&old);
}

struct BarrierRead {
    barrier: tokio::sync::Barrier,
    order: Arc<std::sync::Mutex<Vec<u64>>>,
}
#[async_trait::async_trait]
impl Tool for BarrierRead {
    fn name(&self) -> &'static str {
        "read_file"
    }
    fn effect_class(&self) -> bee::tools::EffectClass {
        bee::tools::EffectClass::PureRead
    }
    fn schema(&self) -> bee::provider::ToolSchema {
        bee::tools::files::ReadFile.schema()
    }
    async fn call(&self, args: serde_json::Value, sandbox: &Sandbox) -> bee::ToolResult {
        if tokio::time::timeout(Duration::from_secs(3), self.barrier.wait())
            .await
            .is_err()
        {
            return bee::ToolResult::error("batch did not overlap");
        }
        let n = if args["path"].as_str().unwrap().ends_with("/allowed") {
            1
        } else {
            2
        };
        if n == 1 {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let result = bee::tools::files::ReadFile.call(args, sandbox).await;
        self.order.lock().unwrap().push(n);
        result
    }
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_overlap_barrier() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let session = session(root.path(), None).await;
    let mut registry = registry(&session);
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    registry.insert(Box::new(BarrierRead {
        barrier: tokio::sync::Barrier::new(2),
        order: order.clone(),
    }));
    let code = format!(
        "return await call_tools([{{'name': 'read_file', 'arguments': {{'path': {}}}}}, {{'name': 'read_file', 'arguments': {{'path': {}}}}}]);",
        json!(root.path().join("allowed")), json!(root.path().join("denied/secret")));
    let (report, _) = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &model(&code),
            &mut registry,
            &mut sb,
            &Output,
            None,
        )
        .await
        .unwrap();
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 3);
    assert!(calls[0].result.content.ends_with("BEFORE"));
    assert!(calls[1].result.is_error);
    assert!(calls[0].audit.is_empty());
    assert!(denied(&calls[1].audit, "file_open"));
    assert!(calls[1]
        .audit
        .iter()
        .all(|e| e.executor_cgroup_id.is_some_and(|id| id != e.cgroup_id)));
    assert!(calls[2].audit.is_empty());
    assert_eq!(*order.lock().unwrap(), [2, 1]);
    assert_eq!(calls[0].call.id, "outer/1");
    assert_eq!(calls[1].call.id, "outer/2");
    removed_invocations(&scope(&sb));
    sb.teardown().unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_overlap_cancel() {
    overlap_stop(false).await;
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_overlap_deadline() {
    overlap_stop(true).await;
}

async fn overlap_stop(deadline: bool) {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let mut sb = sandbox(root.path(), true, true);
    let path = scope(&sb);
    let sibling = sandbox(root.path(), true, true);
    let mut command =
        tokio::process::Command::from(sibling.tool_command("sleep", &["30".into()]).unwrap());
    command.kill_on_drop(true);
    let mut sibling_child = command.spawn().unwrap();
    let session = session(root.path(), None).await;
    let mut registry = registry(&session);
    let calls = vec![json!({"name":"read_file", "arguments":{"path":root.path().join("fifo")}}); 4];
    let model = model(&format!("return await call_tools({});", json!(calls)));
    let mut limits = limits();
    if deadline {
        limits.tool_timeout_ms = 2_000;
    }
    let future = session.run(
        "request",
        Some("go"),
        "system",
        limits,
        &model,
        &mut registry,
        &mut sb,
        &Output,
        None,
    );
    tokio::pin!(future);
    let mut cancelled = false;
    let started = Instant::now();
    let (report, _) = loop {
        tokio::select! {
            result = &mut future => break result.unwrap(),
            _ = tokio::time::sleep(Duration::from_millis(5)) => {
                assert!(started.elapsed() < Duration::from_secs(10), "four slots never ran together");
                if !cancelled && processes(&path).len() == 4 {
                    assert_eq!(std::fs::read_dir(&path).unwrap().flatten()
                        .filter(|e| e.file_type().unwrap().is_dir()).count(), 4);
                    if !deadline { session.cancel().unwrap(); }
                    cancelled = true;
                }
            }
        }
    };
    assert!(cancelled);
    if deadline {
        assert_eq!(report.status, bee::EpisodeStatus::Timeout);
    } else {
        assert!(matches!(
            report.status,
            bee::EpisodeStatus::Terminated { .. }
        ));
    }
    assert_eq!(report.budget.charged(WorkKind::Tool), 5);
    removed_invocations(&path);
    assert!(sibling_child.try_wait().unwrap().is_none());
    sibling.teardown().unwrap();
    sibling_child.wait().await.unwrap();
}

#[tokio::test]
#[ignore = "requires root and BPF-LSM kernel"]
async fn kernel_codemode_symlink_exec_warning() {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let shell = bee_userspace::spawn::resolve_in_path("sh").unwrap();
    let target = shell.canonicalize().unwrap();
    assert_ne!(shell, target, "VM fixture requires a symlinked sh");
    let mut policy = policy(root.path(), true, false);
    policy
        .exec
        .allow
        .retain(|entry| entry != &target.display().to_string());
    policy.exec.allow.push(shell.display().to_string());
    let compiled = policy
        .compile(&bee_userspace::SystemResolver::current())
        .unwrap();
    assert!(bee_userspace::resolve::exec_path_warnings(&compiled)
        .iter()
        .any(|warning| warning.contains(&target.display().to_string())));
    let mut sb = sandbox_with_policy(policy);
    let path = scope(&sb);
    let report = run(
        root.path(),
        "return await call_tool('bash', {'command': 'printf SYMLINK-SHOULD-DENY'});",
        &mut sb,
    )
    .await;
    let call = &report.turns[0].calls[0];
    assert!(call.result.is_error, "{:?}", call.result);
    assert!(denied(&call.audit, "exec"), "{:?}", call.audit);
    removed_invocations(&path);
    sb.teardown().unwrap();
}
