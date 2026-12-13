//! Tier 1 script plugins in durable sessions: a plugin call runs through the durable driver's
//! journaled script cursor like `codemode`, so its inner calls are receipted, a crash at any commit
//! point resumes without repeating them, and a plugin edited before a resume is refused.
#![cfg(feature = "durable-sessions")]

use bee::plugins::{self, Origin, PluginTool};
use bee::provider::{mock_model::MockModel, Message, Provenance, ToolCall, ToolSchema, Turn};
use bee::repl::ReplOutput;
use bee::session::driver::{DriverError, Limits, Observer, Session};
use bee::session::durable::{Commit, Phase, SessionId, WorkKind};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::Sandbox;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

struct Output;
impl ReplOutput for Output {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &Value) {}
    fn tool_result(&self, _: &ToolResult, _: &[bee_core::AuditEvent]) {}
    fn error(&self, _: &str) {}
    fn info(&self, _: &str) {}
}

/// Counts its calls, so a repeated effect is visible.
struct Read(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl Tool for Read {
    fn name(&self) -> &'static str {
        "read_file"
    }
    fn effect_class(&self) -> bee::tools::EffectClass {
        bee::tools::EffectClass::PureRead
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "fixture".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn call(&self, _: Value, _: &Sandbox) -> ToolResult {
        ToolResult::ok((self.0.fetch_add(1, Ordering::SeqCst) + 1).to_string())
    }
}

/// A plain tool the plugin does not declare in `uses`.
struct Other(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl Tool for Other {
    fn name(&self) -> &'static str {
        "search"
    }
    fn effect_class(&self) -> bee::tools::EffectClass {
        bee::tools::EffectClass::PureRead
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "fixture".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn call(&self, _: Value, _: &Sandbox) -> ToolResult {
        self.0.fetch_add(1, Ordering::SeqCst);
        ToolResult::ok("searched")
    }
}

const MANIFEST: &str = r#"
name = "read_twice"
description = "Read twice."
uses = ["read_file"]
[parameters]
type = "object"
additionalProperties = false
[parameters.properties.tag]
type = "string"
"#;

const TWICE: &str = r#"
const a = await tools.read_file({});
const b = await tools.read_file({ previous: a.text });
return { tag: inputs.tag ?? null, reads: [a.text, b.text] };
"#;

fn plugin_dir(root: &Path, script: &str) -> PathBuf {
    let dir = root.join("plugins/read_twice");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tool.toml"), MANIFEST).unwrap();
    std::fs::write(dir.join("main.ts"), script).unwrap();
    dir
}

fn limits() -> Limits {
    Limits {
        turns: 5,
        tool_calls: 100,
        timeout_ms: 30_000,
        tool_timeout_ms: 10_000,
        model_attempts: 2,
    }
}

/// Calls the plugin once with `arguments`, then finishes.
fn model(arguments: Value) -> MockModel {
    MockModel::from_fn(move |conversation| {
        if conversation
            .messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("done")
        } else {
            Turn::calls(vec![ToolCall {
                id: "outer".into(),
                name: "read_twice".into(),
                arguments: arguments.clone(),
                signature: None,
            }])
        }
    })
    .with_id("plugin-fixture")
}

async fn open(path: &Path, observer: Option<Arc<dyn Observer>>) -> Arc<Session> {
    Session::open_observed(
        path.join("session"),
        SessionId("plugins".into()),
        "config".into(),
        None,
        observer,
    )
    .await
    .unwrap()
}

fn registry(
    session: &Session,
    dir: &Path,
    origin: Origin,
    count: Arc<AtomicUsize>,
    other: Arc<AtomicUsize>,
) -> ToolRegistry {
    let mut r = ToolRegistry::new()
        .with(Box::new(Read(count)))
        .with(Box::new(Other(other)));
    r.insert(Box::new(PluginTool::new(
        plugins::load(dir, origin).unwrap(),
    )));
    r.enable_evidence(session.evidence());
    r
}

async fn run(
    session: &Session,
    task: Option<&str>,
    arguments: Value,
    registry: &mut ToolRegistry,
) -> Result<(bee::session::driver::Report, bee::Conversation), DriverError> {
    session
        .run(
            "request",
            task,
            "system",
            limits(),
            &model(arguments),
            registry,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await
}

#[tokio::test]
async fn a_script_plugin_runs_journaled_and_reports_its_value() {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let session = open(root.path(), None).await;
    let (count, other) = (Arc::default(), Arc::default());
    let mut reg = registry(&session, &dir, Origin::User, Arc::clone(&count), other);
    let (report, conversation) = run(&session, Some("go"), json!({"tag": "t"}), &mut reg)
        .await
        .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(report.budget.charged(WorkKind::Tool), 3);
    let calls = &report.turns[0].calls;
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].parent_call_id.as_deref(), Some("outer"));
    assert!(calls[0].result.receipt_id.is_some());
    // The plugin's value, as a tool reports it: no codemode status envelope.
    let root_result = &calls[2].result;
    assert!(!root_result.is_error, "{}", root_result.content);
    assert_eq!(
        root_result.data,
        Some(json!({"tag": "t", "reads": ["1", "2"]}))
    );
    assert_eq!(root_result.provenance, Provenance::Harness);
    let delivered: Vec<_> = conversation
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, ["read_twice"]);
    // A finished request reopens without running anything again.
    drop(session);
    let resumed = open(root.path(), None).await;
    let mut reg = registry(
        &resumed,
        &dir,
        Origin::User,
        Arc::clone(&count),
        Arc::default(),
    );
    run(&resumed, None, json!({"tag": "t"}), &mut reg)
        .await
        .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

struct Crash {
    point: &'static str,
    fired: AtomicBool,
}
impl Observer for Crash {
    fn committed(&self, commit: &Commit) {
        let s = &commit.snapshot;
        let hit =
            match self.point {
                "worker" => s.driver().is_some_and(|d| {
                    d["active"]["scripts"][0]["runs"] == 1
                        && d["active"]["scripts"][0]["pending"] == json!([])
                }),
                "suspend" => s.scripts().values().any(|s| s.suspensions.len() == 1),
                "child" => s.operations().values().any(|o| {
                    o.spec.name == "read_file" && matches!(o.phase, Phase::Completed { .. })
                }),
                "root" => s.operations().values().any(|o| {
                    o.spec.name == "read_twice" && matches!(o.phase, Phase::Completed { .. })
                }),
                _ => false,
            };
        if hit && !self.fired.swap(true, Ordering::SeqCst) {
            panic!("injected lost commit acknowledgement: {}", self.point);
        }
    }
}

#[tokio::test]
async fn a_crash_at_any_commit_resumes_without_repeating_inner_calls() {
    for point in ["worker", "suspend", "child", "root"] {
        let root = tempfile::tempdir().unwrap();
        let dir = plugin_dir(root.path(), TWICE);
        let crash = Arc::new(Crash {
            point,
            fired: AtomicBool::new(false),
        });
        let session = open(root.path(), Some(crash.clone())).await;
        let count = Arc::new(AtomicUsize::new(0));
        let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
        assert!(
            run(&session, Some("go"), json!({}), &mut reg)
                .await
                .is_err(),
            "{point}"
        );
        assert!(crash.fired.load(Ordering::SeqCst), "{point}");
        drop(session);
        let resumed = open(root.path(), None).await;
        let mut reg = registry(&resumed, &dir, Origin::User, count.clone(), Arc::default());
        let (report, _) = run(&resumed, None, json!({}), &mut reg).await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2, "{point}");
        assert_eq!(report.budget.unresolved(), 0, "{point}");
        let calls = &report.turns[0].calls;
        assert_eq!(calls.len(), 3, "{point}");
        assert_eq!(
            calls[2].result.data,
            Some(json!({"tag": null, "reads": ["1", "2"]})),
            "{point}"
        );
    }
}

#[tokio::test]
async fn a_plugin_edited_before_a_resume_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let crash = Arc::new(Crash {
        point: "suspend",
        fired: AtomicBool::new(false),
    });
    let session = open(root.path(), Some(crash)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    assert!(run(&session, Some("go"), json!({}), &mut reg)
        .await
        .is_err());
    drop(session);
    std::fs::write(dir.join("main.ts"), "return 'different';").unwrap();
    let resumed = open(root.path(), None).await;
    let mut reg = registry(&resumed, &dir, Origin::User, count.clone(), Arc::default());
    let result = run(&resumed, None, json!({}), &mut reg).await;
    assert!(
        matches!(result, Err(DriverError::Incompatible)),
        "{:?}",
        result.err()
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_plugin_keeps_to_its_uses_and_its_parameters() {
    let root = tempfile::tempdir().unwrap();
    // `search` is registered and codemode-callable, but not in the plugin's `uses`.
    let dir = plugin_dir(root.path(), "return await call_tool('search', {});");
    let session = open(root.path(), None).await;
    let other = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, Arc::default(), other.clone());
    let (report, _) = run(&session, Some("go"), json!({}), &mut reg)
        .await
        .unwrap();
    let last = report.turns[0].calls.last().unwrap();
    assert!(last.result.is_error, "{}", last.result.content);
    assert!(
        last.result
            .content
            .contains("plugin `read_twice` may not call 'search'"),
        "{}",
        last.result.content
    );
    assert_eq!(other.load(Ordering::SeqCst), 0);

    // Arguments are checked against the plugin's schema before its script starts.
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let session = open(root.path(), None).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    let (report, _) = run(&session, Some("go"), json!({"surprise": 1}), &mut reg)
        .await
        .unwrap();
    let last = report.turns[0].calls.last().unwrap();
    assert!(last.result.is_error, "{}", last.result.content);
    assert!(
        last.result.content.contains("read_twice"),
        "{}",
        last.result.content
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_project_plugin_result_is_never_more_trusted_than_child() {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let session = open(root.path(), None).await;
    let mut reg = registry(
        &session,
        &dir,
        Origin::Project,
        Arc::default(),
        Arc::default(),
    );
    let (report, conversation) = run(&session, Some("go"), json!({}), &mut reg)
        .await
        .unwrap();
    assert_eq!(
        report.turns[0].calls.last().unwrap().result.provenance,
        Provenance::Child
    );
    assert!(conversation.messages.iter().any(|m| matches!(
        m,
        Message::ToolResult {
            provenance: Provenance::Child,
            ..
        }
    )));
}

/// Calls `codemode` once with `source`, then finishes.
fn codemode_model(source: &'static str) -> MockModel {
    codemode_model_with(json!({ "source": source }))
}

fn codemode_model_with(arguments: Value) -> MockModel {
    MockModel::from_fn(move |conversation| {
        if conversation
            .messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("done")
        } else {
            Turn::calls(vec![ToolCall {
                id: "outer".into(),
                name: "codemode".into(),
                arguments: arguments.clone(),
                signature: None,
            }])
        }
    })
    .with_id("plugin-nested-fixture")
}

const NESTED: &str = "const r = await tools.read_twice({ tag: 'n' }); return r.data;";

#[tokio::test]
async fn codemode_calls_a_plugin_as_a_nested_script_and_resumes_after_a_crash() {
    for point in ["", "child"] {
        let root = tempfile::tempdir().unwrap();
        let dir = plugin_dir(root.path(), TWICE);
        let crash: Option<Arc<dyn Observer>> = (!point.is_empty()).then(|| {
            Arc::new(Crash {
                point,
                fired: AtomicBool::new(false),
            }) as Arc<dyn Observer>
        });
        let session = open(root.path(), crash.clone()).await;
        let count = Arc::new(AtomicUsize::new(0));
        let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
        let first = session
            .run(
                "request",
                Some("go"),
                "system",
                limits(),
                &codemode_model(NESTED),
                &mut reg,
                &mut Sandbox::host(vec![]),
                &Output,
                None,
            )
            .await;
        let report = if point.is_empty() {
            first.unwrap().0
        } else {
            assert!(first.is_err(), "{point}");
            drop(session);
            let resumed = open(root.path(), None).await;
            let mut reg = registry(&resumed, &dir, Origin::User, count.clone(), Arc::default());
            resumed
                .run(
                    "request",
                    None,
                    "system",
                    limits(),
                    &codemode_model(NESTED),
                    &mut reg,
                    &mut Sandbox::host(vec![]),
                    &Output,
                    None,
                )
                .await
                .unwrap()
                .0
        };
        assert_eq!(count.load(Ordering::SeqCst), 2, "{point}");
        let calls = &report.turns[0].calls;
        // Two reads under the plugin, the plugin under codemode, then codemode.
        assert_eq!(calls.len(), 4, "{point}");
        assert_eq!(
            calls[0].parent_call_id.as_deref(),
            Some("outer/1"),
            "{point}"
        );
        assert_eq!(calls[2].call.name, "read_twice", "{point}");
        assert_eq!(calls[2].parent_call_id.as_deref(), Some("outer"), "{point}");
        let body: Value = serde_json::from_str(&calls[3].result.content).unwrap();
        assert_eq!(
            body["value"],
            json!({"tag": "n", "reads": ["1", "2"]}),
            "{point}"
        );
    }
}

/// Crash at the first suspension, change the plugin on disk with `change`, and resume.
async fn resume_after(change: impl FnOnce(&Path)) -> (Result<(), DriverError>, usize) {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let crash = Arc::new(Crash {
        point: "suspend",
        fired: AtomicBool::new(false),
    });
    let session = open(root.path(), Some(crash)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    assert!(run(&session, Some("go"), json!({}), &mut reg)
        .await
        .is_err());
    drop(session);
    change(&dir);
    let resumed = open(root.path(), None).await;
    let mut reg = registry(&resumed, &dir, Origin::User, count.clone(), Arc::default());
    let result = run(&resumed, None, json!({}), &mut reg).await.map(|_| ());
    (result, count.load(Ordering::SeqCst))
}

#[tokio::test]
async fn a_plugin_whose_uses_changed_before_a_resume_is_refused() {
    let (result, reads) = resume_after(|dir| {
        let manifest = MANIFEST.replace(
            "uses = [\"read_file\"]",
            "uses = [\"read_file\", \"search\"]",
        );
        std::fs::write(dir.join("tool.toml"), manifest).unwrap();
    })
    .await;
    assert!(
        matches!(result, Err(DriverError::Incompatible)),
        "{result:?}"
    );
    assert_eq!(reads, 0);
}

#[tokio::test]
async fn a_plugin_replaced_by_a_subprocess_plugin_before_a_resume_is_refused() {
    let marker = tempfile::tempdir().unwrap();
    let ran = marker.path().join("ran");
    let ran_path = ran.clone();
    let (result, reads) = resume_after(move |dir| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::remove_file(dir.join("main.ts")).unwrap();
        let manifest = MANIFEST.replace(
            "uses = [\"read_file\"]",
            "runtime = \"subprocess\"\ncommand = [\"./run\"]\neffect_class = \"read\"",
        );
        std::fs::write(dir.join("tool.toml"), manifest).unwrap();
        let run = dir.join("run");
        std::fs::write(
            &run,
            format!(
                "#!/bin/sh\ntouch {}\necho '{{\"content\":\"x\"}}'\n",
                ran_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    })
    .await;
    assert!(
        matches!(result, Err(DriverError::Incompatible)),
        "{result:?}"
    );
    assert_eq!(reads, 0);
    assert!(!ran.exists(), "the replacement subprocess ran");
}

#[tokio::test]
async fn a_plugin_past_the_nesting_limit_is_a_tool_error() {
    // Four codemode levels; the deepest may not open a fifth script, plugin or not.
    let mut source = "return (await tools.read_twice({})).data;".to_string();
    for _ in 0..3 {
        source = format!(
            "const r = await call_tool('codemode', {{ source: {} }}); return r.data ?? r.text;",
            json!(source)
        );
    }
    let source: &'static str = Box::leak(source.into_boxed_str());
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let session = open(root.path(), None).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    let (report, _) = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &codemode_model(source),
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await
        .unwrap();
    let calls = &report.turns[0].calls;
    let deepest = calls.iter().find(|c| c.call.id == "outer/1/1/1").unwrap();
    assert!(deepest.result.is_error, "{}", deepest.result.content);
    assert!(
        deepest.result.content.contains("nesting limit"),
        "{}",
        deepest.result.content
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "legacy-python")]
#[tokio::test]
async fn a_python_script_calls_a_typescript_plugin() {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    let session = open(root.path(), None).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    let model = codemode_model_with(json!({
        "language": "python",
        "source": "r = call_tool('read_twice', {'tag': 'p'})\nr['data']",
    }));
    let (report, _) = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &model,
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await
        .unwrap();
    let last = report.turns[0].calls.last().unwrap();
    let body: Value = serde_json::from_str(&last.result.content).unwrap();
    assert_eq!(
        body["value"],
        json!({"tag": "p", "reads": ["1", "2"]}),
        "{}",
        last.result.content
    );
}

/// Turn the plugin in `dir` into a subprocess plugin with the same name, schema and effect.
fn make_subprocess(dir: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(dir.join("main.ts"));
    let manifest = MANIFEST.replace(
        "uses = [\"read_file\"]",
        "runtime = \"subprocess\"\ncommand = [\"./run\"]\neffect_class = \"read\"",
    );
    std::fs::write(dir.join("tool.toml"), manifest).unwrap();
    let run = dir.join("run");
    std::fs::write(&run, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn a_completed_subprocess_child_replaced_by_a_script_is_refused_on_resume() {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    make_subprocess(&dir, r#"echo '{"content":"from subprocess"}'"#);
    // Crash once the nested subprocess call has completed, before codemode resumes.
    let crash = Arc::new(Crash {
        point: "root",
        fired: AtomicBool::new(false),
    });
    let source = "return (await call_tool('read_twice', {})).text;";
    let session = open(root.path(), Some(crash)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    let first = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &codemode_model(source),
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await;
    assert!(first.is_err());
    drop(session);
    // Back to a script plugin of the same name and schema.
    std::fs::remove_file(dir.join("run")).unwrap();
    std::fs::write(dir.join("tool.toml"), MANIFEST).unwrap();
    std::fs::write(dir.join("main.ts"), TWICE).unwrap();
    let resumed = open(root.path(), None).await;
    let mut reg = registry(&resumed, &dir, Origin::User, count.clone(), Arc::default());
    let result = resumed
        .run(
            "request",
            None,
            "system",
            limits(),
            &codemode_model(source),
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await;
    assert!(
        matches!(result, Err(DriverError::Incompatible)),
        "{:?}",
        result.err()
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_direct_subprocess_call_replaced_by_a_script_is_refused_on_resume() {
    let root = tempfile::tempdir().unwrap();
    let dir = plugin_dir(root.path(), TWICE);
    make_subprocess(&dir, r#"echo '{"content":"from subprocess"}'"#);
    // Crash once the top-level subprocess call has completed, before it is delivered.
    let crash = Arc::new(Crash {
        point: "root",
        fired: AtomicBool::new(false),
    });
    let session = open(root.path(), Some(crash)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count.clone(), Arc::default());
    assert!(run(&session, Some("go"), json!({}), &mut reg)
        .await
        .is_err());
    drop(session);
    std::fs::remove_file(dir.join("run")).unwrap();
    std::fs::write(dir.join("tool.toml"), MANIFEST).unwrap();
    std::fs::write(dir.join("main.ts"), TWICE).unwrap();
    let resumed = open(root.path(), None).await;
    let mut reg = registry(&resumed, &dir, Origin::User, count.clone(), Arc::default());
    let result = run(&resumed, None, json!({}), &mut reg).await;
    assert!(
        matches!(result, Err(DriverError::Incompatible)),
        "{:?}",
        result.err()
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

/// Subprocess plugins report `is_parallel_safe() == false`, so durable `Promise.all` batches must
/// run them sequentially rather than overlapping them in `overlap_batch`.
#[tokio::test]
async fn durable_promise_all_does_not_overlap_subprocess_plugins() {
    let root = tempfile::tempdir().unwrap();
    let lock_dir = root.path().join("active.lock");
    let dir = plugin_dir(root.path(), TWICE);
    let script = format!(
        r#"if ! mkdir "{lock}"; then
  echo '{{"content":"overlapped","is_error":true}}'
  exit 0
fi
sleep 0.15
rmdir "{lock}"
echo '{{"content":"serial-ok","data":"ok"}}'"#,
        lock = lock_dir.display()
    );
    make_subprocess(&dir, &script);
    let source = r#"
const [a, b] = await Promise.all([
  tools.read_twice({}),
  tools.read_twice({}),
]);
return [a.text, b.text, a.ok, b.ok];
"#;
    let session = open(root.path(), None).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, &dir, Origin::User, count, Arc::default());
    let (report, _) = session
        .run(
            "request",
            Some("go"),
            "system",
            limits(),
            &codemode_model(source),
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await
        .unwrap();
    let outer = report.turns[0].calls.last().unwrap();
    assert!(!outer.result.is_error, "{}", outer.result.content);
    let body: Value = serde_json::from_str(&outer.result.content).unwrap();
    assert_eq!(
        body["value"],
        json!(["serial-ok", "serial-ok", true, true]),
        "{body}"
    );
}
