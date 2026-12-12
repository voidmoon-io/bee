//! `tool_create` (MOON-374), end to end through `crate::call`: a created tool is callable directly
//! and from codemode for the rest of the session, its inner calls still pass `BeforeToolCall`
//! hooks, a failing test input leaves the registry as it was, and a candidate is written for the
//! operator without being registered.

use std::sync::Arc;
use std::time::Duration;

use bee::call::{run_call, CallInput, CallOutcome, Escalation, TimeoutPolicy};
use bee::grants::escalate::LoopEscalation;
use bee::grants::{ActivePolicy, Ttl};
use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
use bee::operator::{NullOutput, Operator};
use bee::provider::{Provenance, ToolCall};
use bee::sandbox::CallOrigin;
use bee::tools::ToolRegistry;
use bee::Sandbox;
use serde_json::{json, Value};

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: format!("{name}-1"),
        name: name.into(),
        arguments,
        signature: None,
    }
}

fn registry(tools: &[&str]) -> ToolRegistry {
    let names: Vec<String> = tools.iter().map(|s| s.to_string()).collect();
    bee::tools::registry_for(&names, None)
}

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

fn escalation() -> (LoopEscalation, ActivePolicy) {
    let policy: bee_core::Policy =
        toml::from_str("name = \"tool-create\"\nmode = \"observe\"\n").unwrap();
    let esc = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy.clone(),
        hooks: vec![Box::new(DenyBash)],
        default_ttl: Ttl::Forever,
    };
    let active = ActivePolicy::new(policy.clone(), policy).unwrap();
    (esc, active)
}

async fn run(reg: &mut ToolRegistry, c: &ToolCall) -> CallOutcome {
    let (esc, mut active) = escalation();
    run_call(
        CallInput {
            call: c,
            turn: 0,
            origin: CallOrigin::Tool,
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(20)),
        },
        &mut Sandbox::host(vec![]),
        reg,
        Some(Escalation {
            config: &esc,
            active: &mut active,
            lease_turn: 0,
        }),
    )
    .await
}

const FIRST_LINE: &str = r#"
const r = await tools.read_file({ path: inputs.path });
if (!r.ok) throw new Error(r.text);
return r.text.split("\n")[0];
"#;

fn first_line(path: &std::path::Path, extra: Value) -> Value {
    let mut a = json!({
        "name": "first_line",
        "description": "The first line of a file.",
        "source": FIRST_LINE,
        "uses": ["read_file"],
        "parameters": {
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {"path": {"type": "string"}}
        },
        "test_inputs": [{"path": path}]
    });
    for (k, v) in extra.as_object().unwrap() {
        a[k] = v.clone();
    }
    a
}

#[tokio::test]
async fn a_session_tool_is_callable_directly_and_from_codemode() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("a.txt");
    std::fs::write(&file, "alpha\nbeta\n").unwrap();
    let mut reg = registry(&["read_file", "codemode", "tool_create"]);

    let out = run(&mut reg, &call("tool_create", first_line(&file, json!({})))).await;
    assert!(!out.result.is_error, "{}", out.result.content);
    assert!(
        out.result.content.contains("test 1: alpha"),
        "{}",
        out.result.content
    );
    // The test read a file: the result carries that taint.
    assert_eq!(out.result.provenance, Provenance::Child);

    // Offered to the model, and in codemode's catalog.
    assert!(reg.schemas().iter().any(|s| s.name == "first_line"
        && s.description
            .starts_with("[written this session with tool_create]")));
    let cm = reg
        .schemas()
        .into_iter()
        .find(|s| s.name == "codemode")
        .unwrap();
    assert!(cm.description.contains("first_line("), "{}", cm.description);

    let out = run(&mut reg, &call("first_line", json!({"path": file}))).await;
    assert!(!out.result.is_error, "{}", out.result.content);
    assert_eq!(out.result.content, "alpha");
    assert_eq!(out.result.provenance, Provenance::Child);

    let src = format!(
        "const r = await tools.first_line({{ path: {} }}); return r.text.toUpperCase();",
        json!(file)
    );
    let out = run(&mut reg, &call("codemode", json!({"source": src}))).await;
    assert!(!out.result.is_error, "{}", out.result.content);
    assert_eq!(
        out.result.data,
        Some(json!("ALPHA")),
        "{}",
        out.result.content
    );

    // Redefining a tool this session created replaces it.
    let redefined = first_line(
        &file,
        json!({"source": "const r = await tools.read_file({ path: inputs.path }); return r.text.split('\\n')[1];"}),
    );
    let out = run(&mut reg, &call("tool_create", redefined)).await;
    assert!(!out.result.is_error, "{}", out.result.content);
    let out = run(&mut reg, &call("first_line", json!({"path": file}))).await;
    assert_eq!(out.result.content, "beta");
}

#[tokio::test]
async fn inner_calls_of_a_created_tool_pass_before_tool_call_hooks() {
    let mut reg = registry(&["bash", "tool_create"]);
    let args = json!({
        "name": "shell_echo",
        "description": "Echo through the shell.",
        "uses": ["bash"],
        "source": "const r = await tools.bash({ command: 'echo should-not-run' }); return r.text;",
        "test_inputs": [{}]
    });
    let out = run(&mut reg, &call("tool_create", args)).await;
    assert!(!out.result.is_error, "{}", out.result.content);
    assert!(
        out.result
            .content
            .contains("refused by hook: bash blocked by hook"),
        "{}",
        out.result.content
    );
    assert!(!out.result.content.contains("should-not-run\n"));
    let out = run(&mut reg, &call("shell_echo", json!({}))).await;
    assert!(
        out.result.content.contains("refused by hook"),
        "{}",
        out.result.content
    );
}

#[tokio::test]
async fn a_failing_test_input_leaves_the_registry_as_it_was() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("a.txt");
    std::fs::write(&file, "alpha\n").unwrap();
    let missing = t.path().join("missing.txt");
    let mut reg = registry(&["read_file", "tool_create"]);

    let out = run(
        &mut reg,
        &call("tool_create", first_line(&missing, json!({}))),
    )
    .await;
    assert!(out.result.is_error);
    assert!(
        out.result.content.contains("test 1"),
        "{}",
        out.result.content
    );
    assert!(out.result.content.contains("Nothing was created"));
    assert!(!reg.contains("first_line"));

    // A working definition, then a broken redefinition: the working one stays.
    let out = run(&mut reg, &call("tool_create", first_line(&file, json!({})))).await;
    assert!(!out.result.is_error, "{}", out.result.content);
    let out = run(
        &mut reg,
        &call("tool_create", first_line(&missing, json!({}))),
    )
    .await;
    assert!(out.result.is_error);
    let out = run(&mut reg, &call("first_line", json!({"path": file}))).await;
    assert_eq!(out.result.content, "alpha");

    // An argument the parameters refuse fails the test too.
    let out = run(
        &mut reg,
        &call(
            "tool_create",
            first_line(
                &file,
                json!({"name": "other", "test_inputs": [{"nope": 1}]}),
            ),
        ),
    )
    .await;
    assert!(out.result.is_error);
    assert!(!reg.contains("other"));
}

#[tokio::test]
async fn refusals_name_the_problem() {
    let mut reg = registry(&["read_file", "bash", "codemode", "tool_create"]);
    for (args, want) in [
        (json!({"name": "read_file"}), "built-in"),
        (json!({"uses": ["write_file"]}), "does not offer"),
        (json!({"uses": ["codemode"]}), "codemode"),
        (json!({"source": "return (;"}), "compile"),
        (json!({"name": "candidates"}), "must be"),
    ] {
        let out = run(
            &mut reg,
            &call(
                "tool_create",
                first_line(std::path::Path::new("/x"), args.clone()),
            ),
        )
        .await;
        assert!(out.result.is_error, "{args}");
        assert!(
            out.result.content.contains(want),
            "{args}: {}",
            out.result.content
        );
    }
    // Outside the session call path (the plain registry, a durable session) it refuses.
    let out = reg
        .execute(
            &call(
                "tool_create",
                first_line(std::path::Path::new("/x"), json!({})),
            ),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(out.is_error);
    assert!(out.content.contains("live session"), "{}", out.content);
    // And codemode cannot reach it: it is session control.
    let out = run(
        &mut reg,
        &call("codemode", json!({"source": "const r = await call_tool('tool_create', {}); return r.failure?.kind;"})),
    )
    .await;
    assert_eq!(
        out.result.data,
        Some(json!("not_granted")),
        "{}",
        out.result.content
    );
}

#[tokio::test]
async fn a_candidate_is_written_for_the_operator_and_not_registered() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("a.txt");
    std::fs::write(&file, "alpha\n").unwrap();
    let config = t.path().join("config");
    // The only test in this binary that reads the plugin directory.
    std::env::set_var("XDG_CONFIG_HOME", &config);
    let mut reg = registry(&["read_file", "tool_create"]);

    let out = run(
        &mut reg,
        &call(
            "tool_create",
            first_line(&file, json!({"scope": "candidate"})),
        ),
    )
    .await;
    assert!(!out.result.is_error, "{}", out.result.content);
    assert!(out.result.content.contains("bee plugin promote first_line"));
    assert!(!reg.contains("first_line"));

    let root = config.join("bee/plugins");
    let pending = bee::plugins::candidates::list(&root);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].fixture, [json!({"path": file})]);
    // Not active until promoted.
    assert!(bee::plugins::discover(None).0.is_empty());
    bee::plugins::candidates::promote(&root, "first_line", None, false).unwrap();
    let (active, problems) = bee::plugins::discover(None);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].origin, bee::plugins::Origin::User);
    assert_eq!(active[0].source, FIRST_LINE);
}
