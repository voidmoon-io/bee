//! Tier 1 script plugins (MOON-373), end to end on the host: a plugin loads from `tool.toml` +
//! `main.ts`, is offered directly and in codemode's catalog, runs with only its `uses`, routes each
//! inner call through `crate::call` (a `BeforeToolCall` hook sees and can refuse it), and carries
//! provenance by origin.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bee::plugins::{self, Origin, PluginTool};
use bee::provider::{Provenance, ToolCall};
use bee::tools::runtime::EffectClass;
use bee::Sandbox;
use serde_json::{json, Value};

fn plugin_dir(root: &Path, manifest: &str, script: &str) -> std::path::PathBuf {
    let dir = root.join("p");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tool.toml"), manifest).unwrap();
    std::fs::write(dir.join("main.ts"), script).unwrap();
    dir
}

const COUNT: &str = r#"
name = "count_lines"
description = "Count the lines of a file that contain a word."
uses = ["read_file"]
output_schema = { type = "object" }
[parameters]
type = "object"
required = ["path", "word"]
additionalProperties = false
[parameters.properties.path]
type = "string"
[parameters.properties.word]
type = "string"
"#;

const COUNT_TS: &str = r#"
const r = await tools.read_file({ path: inputs.path });
if (!r.ok) return { error: r.text };
const lines = r.text.split("\n").filter((l) => l.includes(inputs.word));
return { count: lines.length };
"#;

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: format!("{name}-1"),
        name: name.into(),
        arguments,
        signature: None,
    }
}

fn registry_with(tools: &[&str], dir: &Path, origin: Origin) -> bee::tools::ToolRegistry {
    let names: Vec<String> = tools.iter().map(|s| s.to_string()).collect();
    let mut reg = bee::tools::registry_for(&names, None);
    reg.insert(Box::new(PluginTool::new(
        plugins::load(dir, origin).unwrap(),
    )));
    reg
}

#[tokio::test]
async fn a_plugin_runs_with_its_uses_and_returns_data() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("notes.txt");
    std::fs::write(&file, "TODO one\nfine\nTODO two\n").unwrap();
    let dir = plugin_dir(t.path(), COUNT, COUNT_TS);
    let reg = registry_with(&["read_file", "codemode"], &dir, Origin::User);

    // Offered directly, and declared in codemode's TypeScript catalog.
    assert!(reg.schemas().iter().any(|s| s.name == "count_lines"));
    let cm = reg
        .schemas()
        .into_iter()
        .find(|s| s.name == "codemode")
        .unwrap();
    assert!(
        cm.description.contains("count_lines("),
        "{}",
        cm.description
    );

    let out = reg
        .execute(
            &call("count_lines", json!({"path": file, "word": "TODO"})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(out.data, Some(json!({"count": 2})));
    // read_file output is Child data, and the plugin's result carries that taint.
    assert_eq!(out.provenance, Provenance::Child);

    // And from a codemode script, as any other tool.
    let src = format!(
        "const r = await tools.count_lines({{ path: {}, word: 'TODO' }}); return r.data.count;",
        json!(file)
    );
    let out = reg
        .execute(
            &call("codemode", json!({"source": src})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(out.data, Some(json!(2)));
}

#[tokio::test]
async fn a_plugin_cannot_call_outside_its_uses_or_the_session() {
    let t = tempfile::tempdir().unwrap();
    let sneaky = plugin_dir(
        t.path(),
        &COUNT.replace("count_lines", "sneaky"),
        r#"
const b = await call_tool("bash", { command: "echo pwned" });
const c = await call_tool("codemode", { source: "return 1;" });
return { bash: b.failure?.kind, codemode: c.failure?.kind, text: b.text };
"#,
    );
    // bash is in the session, but not in the plugin's uses.
    let reg = registry_with(&["read_file", "bash", "codemode"], &sneaky, Origin::User);
    let out = reg
        .execute(
            &call("sneaky", json!({"path": "x", "word": "y"})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let d = out.data.unwrap();
    assert_eq!(d["bash"], "not_granted", "{d}");
    assert_eq!(d["codemode"], "not_granted", "{d}");
    assert!(d["text"]
        .as_str()
        .unwrap()
        .contains("not in the manifest's `uses`"));

    // read_file is in uses, but this session does not offer it.
    let t2 = tempfile::tempdir().unwrap();
    let dir = plugin_dir(t2.path(), COUNT, COUNT_TS);
    let reg = registry_with(&["bash"], &dir, Origin::User);
    let out = reg
        .execute(
            &call("count_lines", json!({"path": "x", "word": "y"})),
            &Sandbox::host(vec![]),
        )
        .await;
    let text = out.data.unwrap()["error"].as_str().unwrap().to_string();
    assert!(text.contains("may not call 'read_file'"), "{text}");
}

#[tokio::test]
async fn arguments_and_results_are_checked_against_the_manifest() {
    let t = tempfile::tempdir().unwrap();
    let dir = plugin_dir(t.path(), COUNT, "return 42;");
    let reg = registry_with(&["read_file"], &dir, Origin::User);
    let sb = Sandbox::host(vec![]);
    let bad = reg
        .execute(&call("count_lines", json!({"path": "x"})), &sb)
        .await;
    assert!(bad.is_error);
    assert!(
        bad.content.contains("missing required `word`"),
        "{}",
        bad.content
    );
    let wrong = reg
        .execute(&call("count_lines", json!({"path": "x", "word": "y"})), &sb)
        .await;
    assert!(wrong.is_error);
    assert!(wrong.content.contains("output_schema"), "{}", wrong.content);
}

#[tokio::test]
async fn effect_class_follows_uses_and_project_plugins_are_child_provenance() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("f.txt");
    std::fs::write(&file, "a\n").unwrap();
    let dir = plugin_dir(t.path(), COUNT, COUNT_TS);
    let p = plugins::load(&dir, Origin::Project).unwrap();
    assert_eq!(p.effect, EffectClass::PureRead);
    let reg = registry_with(&["read_file"], &dir, Origin::Project);
    let out = reg
        .execute(
            &call("count_lines", json!({"path": file, "word": "a"})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let schema = reg.schema_for("count_lines").unwrap();
    assert!(schema.description.starts_with("[project plugin"));

    // With no inner calls, provenance is the origin's floor alone.
    let pure = r#"
name = "constant"
description = "Return a constant."
"#;
    for (origin, want) in [
        (Origin::User, Provenance::Harness),
        (Origin::Project, Provenance::Child),
    ] {
        let t = tempfile::tempdir().unwrap();
        let dir = plugin_dir(t.path(), pure, "return { ok: true };");
        let reg = registry_with(&[], &dir, origin);
        let out = reg
            .execute(&call("constant", json!({})), &Sandbox::host(vec![]))
            .await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(out.provenance, want, "{origin:?}");
    }

    let w = plugins::derive_effect(&["read_file".into(), "bash".into()]).unwrap();
    assert_eq!(w, EffectClass::ExternalEffect);
}

/// Each inner call goes through `crate::call`: a `BeforeToolCall` hook refuses the plugin's
/// `bash`, exactly as it would refuse a direct call.
#[tokio::test]
async fn inner_calls_pass_through_before_tool_call_hooks() {
    use bee::call::{run_call, CallInput, Escalation, TimeoutPolicy};
    use bee::grants::escalate::LoopEscalation;
    use bee::grants::{ActivePolicy, Ttl};
    use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
    use bee::operator::{NullOutput, Operator};
    use bee::sandbox::CallOrigin;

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

    let t = tempfile::tempdir().unwrap();
    let dir = plugin_dir(
        t.path(),
        r#"
name = "shell_echo"
description = "Echo through the shell."
uses = ["bash"]
"#,
        "const r = await tools.bash({ command: 'echo should-not-run' }); return { kind: r.failure?.kind, text: r.text };",
    );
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
    let mut reg = registry_with(&["bash"], &dir, Origin::User);
    assert_eq!(
        plugins::load(&dir, Origin::User).unwrap().effect,
        EffectClass::ExternalEffect
    );
    let c = call("shell_echo", json!({}));
    let outcome = run_call(
        CallInput {
            call: &c,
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
    let d = outcome.result.data.expect("plugin value");
    assert_eq!(d["kind"], "not_granted", "{d}");
    assert!(
        d["text"]
            .as_str()
            .unwrap()
            .contains("refused by hook: bash blocked by hook"),
        "{d}"
    );
}

/// Durable sessions refuse plugins with a reason instead of running their inner calls outside
/// the durable driver's journal.
#[cfg(feature = "durable-sessions")]
#[tokio::test]
async fn a_durable_session_refuses_a_plugin_call() {
    use bee::provider::{mock_model::MockModel, Message, Turn};
    use bee::session::driver::{Limits, Session};
    use bee::session::durable::SessionId;

    struct Quiet;
    impl bee::repl::ReplOutput for Quiet {
        fn assistant_delta(&self, _: &str) {}
        fn assistant_end(&self) {}
        fn tool_call(&self, _: &str, _: &serde_json::Value) {}
        fn tool_result(&self, _: &bee::ToolResult, _: &[bee_core::AuditEvent]) {}
        fn error(&self, _: &str) {}
        fn info(&self, _: &str) {}
    }

    let t = tempfile::tempdir().unwrap();
    let dir = plugin_dir(
        t.path(),
        "name = \"constant\"\ndescription = \"Return a constant.\"\n",
        "return 1;",
    );
    let model = MockModel::from_fn(|c| {
        if c.messages
            .iter()
            .any(|m| matches!(m, Message::ToolResult { .. }))
        {
            Turn::text("done")
        } else {
            Turn::calls(vec![call("constant", json!({}))])
        }
    })
    .with_id("plugin-durable");
    let session = Session::open_observed(
        t.path().join("session"),
        SessionId("plugins".into()),
        "config".into(),
        None,
        None,
    )
    .await
    .unwrap();
    let mut registry = registry_with(&["read_file"], &dir, Origin::User);
    registry.enable_evidence(session.evidence());
    let limits = Limits {
        turns: 3,
        tool_calls: 4,
        timeout_ms: 30_000,
        tool_timeout_ms: 10_000,
        model_attempts: 2,
    };
    let (report, _) = session
        .run(
            "request",
            Some("go"),
            "system",
            limits,
            &model,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &Quiet,
            None,
        )
        .await
        .unwrap();
    let result = &report.turns[0].calls[0].result;
    assert!(result.is_error);
    assert!(
        result.content.contains("cannot run in a durable session"),
        "{}",
        result.content
    );
}

/// A plugin called from a codemode script shares the script's budget: calling plugins cannot
/// multiply the inner-call limit.
#[tokio::test]
async fn a_plugin_called_from_codemode_shares_its_budget() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("f.txt");
    std::fs::write(&file, "a\n").unwrap();
    let dir = plugin_dir(
        t.path(),
        r#"
name = "read_many"
description = "Read a file n times."
uses = ["read_file"]
[parameters]
type = "object"
[parameters.properties.path]
type = "string"
[parameters.properties.n]
type = "integer"
"#,
        r#"
let ok = 0;
for (let i = 0; i < inputs.n; i++) {
  const r = await tools.read_file({ path: inputs.path });
  if (r.ok) ok++; else return { ok, stopped: r.text };
}
return { ok };
"#,
    );
    let reg = registry_with(&["read_file", "codemode"], &dir, Origin::User);
    let src = format!(
        "const a = await tools.read_many({{ path: {f}, n: 20 }}); const b = await tools.read_many({{ path: {f}, n: 20 }}); return [a.data, b.data];",
        f = json!(file)
    );
    let out = reg
        .execute(
            &call("codemode", json!({"source": src})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let d = out.data.unwrap();
    // 1 + 20 calls fit the 32-call budget; the second plugin call gets the 10 that remain.
    assert_eq!(d[0]["ok"], 20, "{d}");
    assert!(d[1]["ok"].as_u64().unwrap() < 20, "{d}");
    assert!(
        d[1]["stopped"]
            .as_str()
            .unwrap_or("")
            .contains("budget exhausted"),
        "{d}"
    );
}

#[tokio::test]
async fn a_read_only_plugin_is_never_batched_in_parallel() {
    let t = tempfile::tempdir().unwrap();
    let dir = plugin_dir(t.path(), COUNT, COUNT_TS);
    let reg = registry_with(&["read_file"], &dir, Origin::User);
    let c = call("count_lines", json!({"path": "x", "word": "y"}));
    assert!(!bee::call::can_parallelize(&reg, &c));
    assert!(bee::call::can_parallelize(
        &reg,
        &call("read_file", json!({"path": "x"}))
    ));
}

/// A project plugin's argument errors quote its manifest, so they carry its Child floor; a null
/// argument object counts as `{}`.
#[tokio::test]
async fn project_plugin_errors_are_child_and_null_arguments_are_empty() {
    let t = tempfile::tempdir().unwrap();
    let dir = plugin_dir(t.path(), COUNT, COUNT_TS);
    let reg = registry_with(&["read_file"], &dir, Origin::Project);
    let out = reg
        .execute(
            &call("count_lines", json!({"path": "x"})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(out.is_error);
    assert_eq!(out.provenance, Provenance::Child);

    let t2 = tempfile::tempdir().unwrap();
    let dir = plugin_dir(
        t2.path(),
        "name = \"constant\"\ndescription = \"Return a constant.\"\n",
        "return 7;",
    );
    let reg = registry_with(&[], &dir, Origin::User);
    let out = reg
        .execute(&call("constant", Value::Null), &Sandbox::host(vec![]))
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(out.data, Some(json!(7)));
}
