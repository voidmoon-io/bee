mod recovery;

use bee::provider::{mock_model::MockModel, Message, ToolCall, ToolSchema, Turn};
use bee::repl::ReplOutput;
use bee::session::driver::{Limits, Observer, Session};
use bee::session::durable::SessionId;
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::Sandbox;
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Default)]
struct Output;
impl ReplOutput for Output {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &serde_json::Value) {}
    fn tool_result(&self, _: &ToolResult, _: &[bee_core::AuditEvent]) {}
    fn error(&self, _: &str) {}
    fn info(&self, _: &str) {}
}
// A trusted fixture under an allowed name makes repeated effects observable.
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
    async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
        ToolResult::ok((self.0.fetch_add(1, Ordering::SeqCst) + 1).to_string())
    }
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
fn ts_model(source: &str) -> MockModel {
    let source = source.to_string();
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
                arguments: json!({"source": source}),
                signature: None,
            }])
        }
    })
    .with_id("codemode-ts-fixture")
}
async fn open(path: &std::path::Path, observer: Option<Arc<dyn Observer>>) -> Arc<Session> {
    Session::open_observed(
        path.join("session"),
        SessionId("code".into()),
        "config".into(),
        None,
        observer,
    )
    .await
    .unwrap()
}
fn registry(session: &Session, count: Arc<AtomicUsize>) -> ToolRegistry {
    let mut r = ToolRegistry::new().with(Box::new(Read(count)));
    r.enable_evidence(session.evidence());
    r
}

#[tokio::test]
async fn typescript_codemode_runs_tools_namespace_and_promise_all_durably() {
    let root = tempfile::tempdir().unwrap();
    let a_path = root.path().join("a.txt");
    let b_path = root.path().join("b.txt");
    std::fs::write(&a_path, "alpha-line\n").unwrap();
    std::fs::write(&b_path, "beta-line\n").unwrap();

    let source = format!(
        r#"
        interface Summary {{ first: string; firstPath: string; pair: string[]; }}
        const first = await tools.read_file({{ path: {} }});
        const [a, b] = await Promise.all([
            tools.read_file({{ path: {} }}),
            tools.read_file({{ path: {} }}),
        ]);
        const out: Summary = {{
            first: first.text.trim(),
            firstPath: first.data.path,
            pair: [a.text.trim(), b.text.trim()],
        }};
        return out;
        "#,
        json!(a_path),
        json!(a_path),
        json!(b_path),
    );
    let session = open(root.path(), None).await;
    let mut reg = bee::tools::registry_for(&["read_file".into()], None);
    reg.enable_evidence(session.evidence());
    let (report, _) = session
        .run(
            "ts-durable",
            Some("go"),
            "system",
            limits(),
            &ts_model(&source),
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(report.status, bee::EpisodeStatus::Completed));
    let outer = report.turns[0].calls.last().unwrap();
    assert!(!outer.result.is_error, "{}", outer.result.content);
    let body: serde_json::Value = serde_json::from_str(&outer.result.content).unwrap();
    assert_eq!(
        body["value"],
        json!({
            "first": "alpha-line",
            "firstPath": a_path,
            "pair": ["alpha-line", "beta-line"],
        })
    );
    assert_eq!(body["language"], json!("ts"));
    // 3 inner read_file calls + 1 outer codemode call, all with receipts on the inner reads.
    assert_eq!(report.turns[0].calls.len(), 4);
    assert!(report.turns[0].calls[..3]
        .iter()
        .all(|c| c.result.receipt_id.is_some()));
}

#[tokio::test]
async fn typescript_codemode_works_in_memory_with_structured_file_and_search_data() {
    let root = tempfile::tempdir().unwrap();
    // Filename intentionally contains "unchanged" (H4) and `[slug]` dir (H4) + literal cursor text!
    let file_path = root.path().join("unchanged.rs");
    let bracket_dir = root.path().join("[slug]");
    std::fs::create_dir_all(&bracket_dir).unwrap();
    let bracket_file = bracket_dir.join("page.tsx");
    std::fs::write(&bracket_file, "continue with offset=99\n").unwrap();

    let source = format!(
        r#"
        const w = await tools.write_file({{ path: {}, content: "fn hello() {{}}\nfn world() {{}}\n" }});
        const w2 = await tools.write_file({{ path: {}, content: "fn hello() {{}}\nfn world() {{}}\n" }});
        const e1 = await tools.edit_file({{ path: {}, old_string: "fn hello()", new_string: "fn hi()" }});
        const e2 = await tools.edit_file({{ path: {}, old_string: "fn hello()", new_string: "fn hi()" }});
        const r = await tools.read_file({{ path: {} }});
        const g = await tools.glob({{ pattern: "*.tsx", path: {} }});
        const s = await tools.search({{ pattern: "fn hi", path: {} }});
        return {{
            wrote_first: w.changed,
            wrote_repeat: w2.changed,
            edited_first: e1.changed,
            edited_repeat: e2.changed,
            read_next_offset: r.data.next_offset,
            glob_paths: g.data.paths,
            hits: s.data.count,
            first_line: s.data.matches[0].line,
        }};
        "#,
        json!(file_path),
        json!(file_path),
        json!(file_path),
        json!(file_path),
        json!(bracket_file),
        json!(root.path()),
        json!(root.path()),
    );
    let registry = bee::tools::registry_for(
        &[
            "write_file".into(),
            "edit_file".into(),
            "read_file".into(),
            "glob".into(),
            "search".into(),
            "codemode".into(),
        ],
        None,
    );
    let sandbox = Sandbox::host(vec![]);
    let call = ToolCall {
        id: "in-mem-ts".into(),
        name: "codemode".into(),
        arguments: json!({ "source": source }),
        signature: None,
    };
    let result = registry.execute(&call, &sandbox).await;
    assert!(!result.is_error, "{}", result.content);
    assert_eq!(
        result.data,
        Some(json!({
            "wrote_first": true,
            "wrote_repeat": false,
            "edited_first": true,
            "edited_repeat": false,
            "read_next_offset": null,
            "glob_paths": [bracket_file],
            "hits": 1,
            "first_line": 1,
        }))
    );
}

#[tokio::test]
async fn in_memory_codemode_enforces_before_tool_call_deny_hooks() {
    use bee::call::{run_call, CallInput, Escalation, TimeoutPolicy};
    use bee::grants::escalate::LoopEscalation;
    use bee::grants::{ActivePolicy, Ttl};
    use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
    use bee::operator::{NullOutput, Operator};
    use bee::sandbox::CallOrigin;
    use std::time::Duration;

    struct DenyBash;
    #[async_trait::async_trait]
    impl LoopHook for DenyBash {
        fn observes(&self, kind: StepEventKind) -> bool {
            kind == StepEventKind::BeforeToolCall
        }
        async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
            match ev {
                StepEvent::BeforeToolCall(c) if c.name == "bash" => {
                    Flow::Deny("bash blocked by hook".into())
                }
                _ => Flow::Continue,
            }
        }
    }

    let policy: bee_core::Policy =
        toml::from_str("name = \"hook-test\"\nmode = \"observe\"\n").unwrap();
    let loop_esc = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy.clone(),
        hooks: vec![Box::new(DenyBash)],
        default_ttl: Ttl::Forever,
    };
    let mut active = ActivePolicy::new(policy.clone(), policy).unwrap();
    let mut sandbox = Sandbox::host(vec![]);
    let mut reg = bee::tools::registry_for(&["bash".into(), "codemode".into()], None);

    let call = ToolCall {
        id: "cm-hook".into(),
        name: "codemode".into(),
        arguments: json!({
            "source": "const r = await tools.bash({ command: 'echo should-not-run' }); return { ok: r.ok, kind: r.failure?.kind, text: r.text };"
        }),
        signature: None,
    };
    let outcome = run_call(
        CallInput {
            call: &call,
            turn: 0,
            origin: CallOrigin::Tool,
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(15)),
        },
        &mut sandbox,
        &mut reg,
        Some(Escalation {
            config: &loop_esc,
            active: &mut active,
            lease_turn: 0,
        }),
    )
    .await;
    assert!(!outcome.result.is_error, "{}", outcome.result.content);
    let data = outcome.result.data.expect("structured TS return value");
    assert_eq!(data["ok"], json!(false));
    assert_eq!(data["kind"], json!("not_granted"));
    assert!(
        data["text"]
            .as_str()
            .unwrap_or("")
            .contains("refused by hook: bash blocked by hook"),
        "{data:?}"
    );
}

#[tokio::test]
async fn durable_codemode_enforces_before_and_after_hooks() {
    use bee::grants::escalate::LoopEscalation;
    use bee::grants::Ttl;
    use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
    use bee::operator::{NullOutput, Operator};
    use std::sync::Mutex;

    struct ScriptHook {
        deny_codemode: bool,
        terminate_after_codemode: bool,
        before: Arc<Mutex<Vec<String>>>,
        after: Arc<Mutex<Vec<String>>>,
    }
    #[async_trait::async_trait]
    impl LoopHook for ScriptHook {
        fn observes(&self, kind: StepEventKind) -> bool {
            matches!(
                kind,
                StepEventKind::BeforeToolCall | StepEventKind::AfterToolResult
            )
        }
        async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
            match ev {
                StepEvent::BeforeToolCall(c) => {
                    self.before.lock().unwrap().push(c.name.clone());
                    if self.deny_codemode && c.name == "codemode" {
                        Flow::Deny("codemode blocked by durable hook".into())
                    } else {
                        Flow::Continue
                    }
                }
                StepEvent::AfterToolResult { call, .. } => {
                    self.after.lock().unwrap().push(call.name.clone());
                    if self.terminate_after_codemode && call.name == "codemode" {
                        Flow::Terminate("stop after durable codemode".into())
                    } else {
                        Flow::Continue
                    }
                }
                _ => Flow::Continue,
            }
        }
    }

    let ts_model = |source: &str| {
        MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "outer".into(),
                name: "codemode".into(),
                arguments: json!({ "source": source }),
                signature: None,
            }]),
            Turn::text("done"),
        ])
    };

    let policy: bee_core::Policy =
        toml::from_str("name = \"durable-hook\"\nmode = \"observe\"\n").unwrap();

    // 1. BeforeToolCall Deny blocks durable codemode before running any script VM or inner tools.
    let dir1 = tempfile::tempdir().unwrap();
    let count1 = Arc::new(AtomicUsize::new(0));
    let before1 = Arc::new(Mutex::new(Vec::new()));
    let after1 = Arc::new(Mutex::new(Vec::new()));
    let esc1 = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy.clone(),
        hooks: vec![Box::new(ScriptHook {
            deny_codemode: true,
            terminate_after_codemode: false,
            before: before1.clone(),
            after: after1.clone(),
        })],
        default_ttl: Ttl::Forever,
    };
    let session1 = open(dir1.path(), None).await;
    let mut reg1 = registry(&session1, count1.clone());
    let (report1, _) = session1
        .run(
            "req-deny",
            Some("go"),
            "system",
            limits(),
            &ts_model("const a = await tools.read_file({ path: 'k' }); return a;"),
            &mut reg1,
            &mut Sandbox::host(vec![]),
            &Output,
            Some(&esc1),
        )
        .await
        .unwrap();
    assert_eq!(
        count1.load(Ordering::SeqCst),
        0,
        "denied durable codemode must never execute inner tools"
    );
    assert_eq!(*before1.lock().unwrap(), vec!["codemode".to_string()]);
    assert!(
        after1.lock().unwrap().is_empty(),
        "BeforeToolCall-refused durable codemode must not invoke AfterToolResult"
    );
    assert!(
        report1.turns[0].calls[0]
            .result
            .content
            .contains("refused by hook: codemode blocked by durable hook"),
        "{:?}",
        report1.turns[0].calls[0].result
    );

    // 2. Allowed durable codemode invokes both BeforeToolCall and AfterToolResult;
    //    AfterToolResult Terminate stops the durable session cleanly.
    let dir2 = tempfile::tempdir().unwrap();
    let count2 = Arc::new(AtomicUsize::new(0));
    let before2 = Arc::new(Mutex::new(Vec::new()));
    let after2 = Arc::new(Mutex::new(Vec::new()));
    let esc2 = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy,
        hooks: vec![Box::new(ScriptHook {
            deny_codemode: false,
            terminate_after_codemode: true,
            before: before2.clone(),
            after: after2.clone(),
        })],
        default_ttl: Ttl::Forever,
    };
    let session2 = open(dir2.path(), None).await;
    let mut reg2 = registry(&session2, count2.clone());
    let (report2, _) = session2
        .run(
            "req-after",
            Some("go"),
            "system",
            limits(),
            &ts_model("return { ok: true };"),
            &mut reg2,
            &mut Sandbox::host(vec![]),
            &Output,
            Some(&esc2),
        )
        .await
        .unwrap();
    assert_eq!(
        report2.status,
        bee::transcript::EpisodeStatus::Terminated {
            detail: "stop after durable codemode".into(),
        }
    );
    assert_eq!(*before2.lock().unwrap(), vec!["codemode".to_string()]);
    assert_eq!(*after2.lock().unwrap(), vec!["codemode".to_string()]);
}

#[tokio::test]
async fn durable_overlap_batch_aborts_before_authorization_on_before_stopped() {
    use bee::grants::escalate::LoopEscalation;
    use bee::grants::Ttl;
    use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
    use bee::operator::{NullOutput, Operator};

    struct StopSecondRead;
    #[async_trait::async_trait]
    impl LoopHook for StopSecondRead {
        fn observes(&self, kind: StepEventKind) -> bool {
            kind == StepEventKind::BeforeToolCall
        }
        async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
            match ev {
                StepEvent::BeforeToolCall(c)
                    if c.name == "read_file"
                        && c.arguments.get("path").and_then(|v| v.as_str()) == Some("b") =>
                {
                    Flow::Terminate("stop overlap batch".into())
                }
                _ => Flow::Continue,
            }
        }
    }

    let policy: bee_core::Policy =
        toml::from_str("name = \"overlap-hook\"\nmode = \"observe\"\n").unwrap();
    let esc = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy,
        hooks: vec![Box::new(StopSecondRead)],
        default_ttl: Ttl::Forever,
    };
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let session = open(dir.path(), None).await;
    let mut reg = registry(&session, count.clone());
    let script = "const [a, b] = await Promise.all([tools.read_file({ path: 'a' }), tools.read_file({ path: 'b' })]); return { a, b };";
    let ts_model = MockModel::scripted(vec![
        Turn::calls(vec![ToolCall {
            id: "outer".into(),
            name: "codemode".into(),
            arguments: json!({ "source": script }),
            signature: None,
        }]),
        Turn::text("done"),
    ]);
    let (report, _) = session
        .run(
            "req-overlap",
            Some("go"),
            "system",
            limits(),
            &ts_model,
            &mut reg,
            &mut Sandbox::host(vec![]),
            &Output,
            Some(&esc),
        )
        .await
        .unwrap();
    assert_eq!(
        report.status,
        bee::transcript::EpisodeStatus::Terminated {
            detail: "stop overlap batch".into(),
        }
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "earlier leaf in overlap batch must not execute when a later leaf stops in BeforeToolCall"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn durable_session_rejects_sandbox_backend_change_on_resume() {
    use bee::grants::escalate::LoopEscalation;
    use bee::grants::Ttl;
    use bee::operator::{NullOutput, Operator};

    let Some(abi) = bee_userspace::landlock::probe_abi() else {
        return;
    };
    if !bee_userspace::landlock::probe_userns() {
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let policy = bee_core::Policy::from_toml(
        "[policy]\nname = \"durable-backend\"\nmode = \"enforce\"\n[policy.filesystem]\n\":project_root\" = \"read\"\n",
    )
    .unwrap();
    let resolver = bee_userspace::SystemResolver::with_root(project.path()).unwrap();
    let compiled = policy.compile(&resolver).unwrap();
    let plan = bee_userspace::LandlockPlan::prepare(&compiled, abi, true).unwrap();
    let mut ll_sb = Sandbox::landlock(plan, project.path().to_path_buf(), Vec::new());
    ll_sb.set_cwd(Some(project.path().to_path_buf()));
    ll_sb.set_policy_root(Some(project.path().to_path_buf()));

    let esc = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy,
        hooks: Vec::new(),
        default_ttl: Ttl::Forever,
    };

    let session = open(root.path(), None).await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut reg = registry(&session, count.clone());
    let done = MockModel::scripted(vec![Turn::text("done")]);
    session
        .run(
            "req-backend",
            Some("go"),
            "system",
            limits(),
            &done,
            &mut reg,
            &mut ll_sb,
            &Output,
            Some(&esc),
        )
        .await
        .unwrap();
    drop(session);

    // Attempting to reopen/replay the same Landlock durable request under Host must fail closed.
    let resumed = open(root.path(), None).await;
    let mut reg2 = registry(&resumed, count);
    let err = resumed
        .run(
            "req-backend",
            None,
            "system",
            limits(),
            &done,
            &mut reg2,
            &mut Sandbox::host(vec![]),
            &Output,
            Some(&esc),
        )
        .await;
    assert!(
        matches!(err, Err(bee::session::driver::DriverError::Incompatible)),
        "resuming a Landlock durable session under Host must fail with Incompatible, got: {err:?}"
    );
}
