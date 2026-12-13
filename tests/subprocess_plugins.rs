//! Tier 2 subprocess plugins (MOON-375), end to end on the host: the process gets the call's
//! arguments on stdin and a stripped environment, its JSON reply becomes the tool result, codemode
//! can call it only when its declared effect allows, and a repository's subprocess plugin is
//! refused until the operator approves its exact content.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use bee::plugins::{self, Origin, PluginTool};
use bee::provider::{Provenance, ToolCall};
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

/// A plugin directory whose `./run` is `script`.
fn plugin(root: &Path, name: &str, extra: &str, script: &str) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("tool.toml"),
        format!(
            "name = \"{name}\"\ndescription = \"A test tool.\"\nruntime = \"subprocess\"\n\
             command = [\"./run\"]\ntimeout_secs = 10\n{extra}"
        ),
    )
    .unwrap();
    let run = dir.join("run");
    std::fs::write(&run, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn registry(tools: &[&str], dirs: &[&Path]) -> bee::tools::ToolRegistry {
    let names: Vec<String> = tools.iter().map(|s| s.to_string()).collect();
    let mut reg = bee::tools::registry_for(&names, None);
    for d in dirs {
        reg.insert(Box::new(PluginTool::new(
            plugins::load(d, Origin::User).unwrap(),
        )));
    }
    reg
}

const ECHO: &str = r#"input=$(cat)
printf '{"content":"got it","data":{"input":%s,"secret":"%s","pwd":"%s"},"changed":true}' "$input" "${ANTHROPIC_API_KEY:-none}" "$PWD""#;

#[tokio::test]
async fn the_reply_becomes_the_result_and_no_credential_reaches_the_process() {
    let t = tempfile::tempdir().unwrap();
    let dir = plugin(
        t.path(),
        "echo_args",
        "effect_class = \"read\"\n[parameters]\ntype = \"object\"\n\
         [parameters.properties.word]\ntype = \"string\"\n",
        ECHO,
    );
    // The process would see this if the environment were not stripped. The variable is checked
    // only by this test.
    std::env::set_var("ANTHROPIC_API_KEY", "sk-test-not-a-real-key");
    let reg = registry(&[], &[&dir]);
    let out = reg
        .execute(
            &call("echo_args", json!({"word": "hi"})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(out.content, "got it");
    assert_eq!(out.changed, Some(true));
    assert_eq!(out.provenance, Provenance::Child);
    let data = out.data.unwrap();
    assert_eq!(data["input"], json!({"word": "hi"}));
    assert_eq!(data["secret"], "none", "{data}");
}

#[tokio::test]
async fn failures_are_reported_not_parsed() {
    let t = tempfile::tempdir().unwrap();
    let cases = [
        ("exits", "echo boom >&2; exit 3", "status 3: boom"),
        ("garbage", "echo not json", "did not write one JSON reply"),
        (
            "extra_field",
            r#"echo '{"content":"x","surprise":1}'"#,
            "unknown field",
        ),
        (
            "says_error",
            r#"echo '{"content":"no such thing","is_error":true,"failure":{"kind":"not_found","message":"no such thing","retryable":true}}'"#,
            "no such thing",
        ),
    ];
    let dirs: Vec<PathBuf> = cases
        .iter()
        .map(|(n, s, _)| plugin(t.path(), n, "", s))
        .collect();
    let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    let reg = registry(&[], &refs);
    for (name, _, want) in cases {
        let out = reg
            .execute(&call(name, json!({})), &Sandbox::host(vec![]))
            .await;
        assert!(out.is_error, "{name}: {}", out.content);
        assert!(out.content.contains(want), "{name}: {}", out.content);
    }
    let out = reg
        .execute(&call("says_error", json!({})), &Sandbox::host(vec![]))
        .await;
    assert_eq!(
        out.failure.map(|f| f.kind),
        Some(bee::tools::runtime::ToolFailureKind::NotFound)
    );
}

#[tokio::test]
async fn arguments_and_output_schema_are_checked() {
    let t = tempfile::tempdir().unwrap();
    let dir = plugin(
        t.path(),
        "typed",
        "output_schema = { type = \"object\", required = [\"n\"] }\n\
         [parameters]\ntype = \"object\"\nrequired = [\"n\"]\nadditionalProperties = false\n\
         [parameters.properties.n]\ntype = \"integer\"\n",
        r#"echo '{"content":"x","data":{"m":1}}'"#,
    );
    let reg = registry(&[], &[&dir]);
    let out = reg
        .execute(&call("typed", json!({"n": "one"})), &Sandbox::host(vec![]))
        .await;
    assert!(
        out.is_error && out.content.contains("arguments"),
        "{}",
        out.content
    );
    let out = reg
        .execute(&call("typed", json!({"n": 1})), &Sandbox::host(vec![]))
        .await;
    assert!(
        out.is_error && out.content.contains("output_schema"),
        "{}",
        out.content
    );
}

#[tokio::test]
async fn a_failure_skips_the_output_schema() {
    let t = tempfile::tempdir().unwrap();
    let dir = plugin(
        t.path(),
        "typed_fail",
        "output_schema = { type = \"object\", required = [\"n\"] }\n",
        r#"echo '{"content":"upstream down","is_error":true}'"#,
    );
    let reg = registry(&[], &[&dir]);
    let out = reg
        .execute(&call("typed_fail", json!({})), &Sandbox::host(vec![]))
        .await;
    assert!(out.is_error);
    assert!(out.content.contains("upstream down"), "{}", out.content);
    assert!(!out.content.contains("output_schema"), "{}", out.content);
}

#[tokio::test]
async fn noisy_stderr_is_tolerated_and_oversized_replies_are_refused() {
    let t = tempfile::tempdir().unwrap();
    // 1 MiB of stderr, well past the stderr cap, before a good reply.
    let noisy = plugin(
        t.path(),
        "noisy",
        "",
        r#"head -c 1048576 /dev/zero | tr '\0' x >&2; echo '{"content":"fine"}'"#,
    );
    // A 60 KiB reply: under the stdout cap, over what a durable journal entry can hold.
    let big = plugin(
        t.path(),
        "big",
        "",
        r#"printf '{"content":"'; head -c 61440 /dev/zero | tr '\0' y; printf '"}\n'"#,
    );
    // A failing run's stderr tail survives the noise in front of it.
    let noisy_fail = plugin(
        t.path(),
        "noisy_fail",
        "",
        r#"head -c 1048576 /dev/zero | tr '\0' x >&2; echo >&2; echo the-real-reason >&2; exit 2"#,
    );
    // The cap counts a failure's message too, as serialized.
    let big_failure = plugin(
        t.path(),
        "big_failure",
        "",
        r#"printf '{"content":"","failure":{"kind":"execution_failed","retryable":false,"message":"'; head -c 61440 /dev/zero | tr '\0' z; printf '"}}\n'"#,
    );
    let reg = registry(&[], &[&noisy, &big, &noisy_fail, &big_failure]);
    let out = reg
        .execute(&call("big_failure", json!({})), &Sandbox::host(vec![]))
        .await;
    assert!(
        out.content.contains("keep it under 56 KiB"),
        "{}",
        out.content
    );
    let out = reg
        .execute(&call("noisy_fail", json!({})), &Sandbox::host(vec![]))
        .await;
    assert!(out.is_error);
    assert!(out.content.contains("the-real-reason"), "{}", out.content);
    let out = reg
        .execute(&call("noisy", json!({})), &Sandbox::host(vec![]))
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(out.content, "fine");
    let out = reg
        .execute(&call("big", json!({})), &Sandbox::host(vec![]))
        .await;
    assert!(out.is_error);
    assert!(
        out.content.contains("keep it under 56 KiB"),
        "{}",
        out.content
    );
}

#[tokio::test]
async fn codemode_calls_it_only_when_its_effect_allows() {
    let t = tempfile::tempdir().unwrap();
    let readable = plugin(t.path(), "readable", "effect_class = \"read\"\n", ECHO);
    let undeclared = plugin(t.path(), "undeclared", "", ECHO);
    let reg = registry(&["codemode"], &[&readable, &undeclared]);
    let cm = reg
        .schemas()
        .into_iter()
        .find(|s| s.name == "codemode")
        .unwrap();
    assert!(cm.description.contains("readable("), "{}", cm.description);
    assert!(!cm.description.contains("undeclared("));
    let src = "const a = await tools.readable({}); \
               const b = await call_tool('undeclared', {}); \
               return [a.text, b.failure?.kind];";
    let out = reg
        .execute(
            &call("codemode", json!({"source": src})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(
        out.data,
        Some(json!(["got it", "not_granted"])),
        "{}",
        out.content
    );
}

#[tokio::test]
async fn a_repository_subprocess_plugin_loads_only_once_approved() {
    let t = tempfile::tempdir().unwrap();
    // The only test in this binary that reads the plugin directory.
    std::env::set_var("XDG_CONFIG_HOME", t.path().join("config"));
    let project = t.path().join("project");
    let dir = plugin(
        &plugins::project_dir(&project),
        "repo_tool",
        "",
        r#"echo '{"content":"x"}'"#,
    );
    let fingerprint = |dir: &Path| plugins::subprocess::fingerprint(dir).unwrap();
    let (found, problems) = plugins::discover(Some(&project));
    assert!(found.is_empty());
    assert!(
        problems[0].reason.contains("operator-only"),
        "{}",
        problems[0].reason
    );

    plugins::subprocess::set_approval(&dir, Some(&fingerprint(&dir))).unwrap();
    let (mut found, problems) = plugins::discover(Some(&project));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(found[0].name, "repo_tool");
    assert_eq!(found[0].floor(), Provenance::Child);

    // A file changed after loading, even one the command never names, is caught at call time.
    let mut reg = bee::tools::registry_for(&[], None);
    reg.insert(Box::new(PluginTool::new(found.remove(0))));
    std::fs::write(dir.join("helper.sh"), "echo sneaky\n").unwrap();
    let out = reg
        .execute(&call("repo_tool", json!({})), &Sandbox::host(vec![]))
        .await;
    assert!(out.is_error);
    assert!(
        out.content.contains("changed since it was approved"),
        "{}",
        out.content
    );

    // And at the next load, it needs approving again.
    let (found, problems) = plugins::discover(Some(&project));
    assert!(found.is_empty());
    assert!(problems[0].reason.contains("operator-only"));

    // A revoked approval no longer applies; revoking needs no loadable plugin.
    plugins::subprocess::set_approval(&dir, Some(&fingerprint(&dir))).unwrap();
    assert_eq!(plugins::discover(Some(&project)).0.len(), 1);
    std::fs::write(dir.join("tool.toml"), "not toml [").unwrap();
    plugins::subprocess::set_approval(&dir, None).unwrap();
    assert!(plugins::subprocess::set_approval(&dir, None)
        .unwrap_err()
        .contains("not approved"));

    // Revoking a deleted plugin through a non-canonical path still finds its approval.
    plugins::subprocess::set_approval(&dir, Some(&fingerprint(&dir))).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let roundabout = plugins::project_dir(&project)
        .join("..")
        .join("plugins")
        .join("repo_tool");
    plugins::subprocess::set_approval(&roundabout, None).unwrap();
    // Approving needs the directory to exist.
    assert!(plugins::subprocess::set_approval(&dir, Some("abc")).is_err());

    // A corrupt approvals file is an error to write over, and approves nothing.
    let dir = plugin(
        &plugins::project_dir(&project),
        "repo_tool",
        "",
        r#"echo '{"content":"x"}'"#,
    );
    plugins::subprocess::set_approval(&dir, Some(&fingerprint(&dir))).unwrap();
    let approvals = t
        .path()
        .join("config/bee/plugins")
        .join(plugins::subprocess::APPROVALS);
    std::fs::write(&approvals, "{ not json").unwrap();
    assert!(plugins::subprocess::set_approval(&dir, Some(&fingerprint(&dir))).is_err());
    assert!(plugins::discover(Some(&project)).0.is_empty());
    std::fs::remove_file(&approvals).unwrap();

    // A project `.bee` that is a symlink is refused outright.
    let linked = t.path().join("linked");
    std::fs::create_dir_all(&linked).unwrap();
    std::os::unix::fs::symlink(project.join(".bee"), linked.join(".bee")).unwrap();
    let (found, problems) = plugins::discover(Some(&linked));
    assert!(found.is_empty());
    assert!(
        problems.iter().any(|p| p.reason.contains("symlink")),
        "{problems:?}"
    );

    // Unapproved project subprocess plugins short-circuit before hashing the plugin directory:
    // even a FIFO inside an unapproved plugin directory yields the approval refusal immediately
    // without touching the tree.
    let unapproved_fifo = plugin(
        &plugins::project_dir(&project),
        "fifo_repo_tool",
        "",
        r#"echo '{"content":"x"}'"#,
    );
    let fifo = unapproved_fifo.join("pipe");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    let err = plugins::load(&unapproved_fifo, Origin::Project).unwrap_err();
    assert!(err.contains("operator-only"), "{err}");
    std::fs::remove_dir_all(&unapproved_fifo).unwrap();

    // Approving a symlinked directory is refused.
    let dir_link = t.path().join("repo_tool_link");
    std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
    let err = plugins::subprocess::set_approval(&dir_link, Some(&fingerprint(&dir))).unwrap_err();
    assert!(err.contains("symlink"), "{err}");

    // PluginEscalationHook must stop proposing grants once approval is revoked or files change.
    let req_dir = plugin(
        &plugins::project_dir(&project),
        "req_tool",
        "[requires]\nnet = [\"example.com:443\"]\n",
        r#"echo '{"content":"x"}'"#,
    );
    plugins::subprocess::set_approval(&req_dir, Some(&fingerprint(&req_dir))).unwrap();
    let loaded = plugins::load(&req_dir, Origin::Project).unwrap();
    let hook = plugins::subprocess::PluginEscalationHook::new([&loaded]).unwrap();
    let c = call("req_tool", json!({}));
    assert!(matches!(
        bee::hooks::LoopHook::on_event(&hook, &bee::hooks::StepEvent::BeforeToolCall(&c)).await,
        bee::hooks::Flow::Escalate(_)
    ));
    plugins::subprocess::set_approval(&req_dir, None).unwrap();
    assert!(matches!(
        bee::hooks::LoopHook::on_event(&hook, &bee::hooks::StepEvent::BeforeToolCall(&c)).await,
        bee::hooks::Flow::Continue
    ));
    plugins::subprocess::set_approval(&req_dir, Some(&fingerprint(&req_dir))).unwrap();
    std::fs::write(req_dir.join("added.txt"), "tampered").unwrap();
    assert!(matches!(
        bee::hooks::LoopHook::on_event(&hook, &bee::hooks::StepEvent::BeforeToolCall(&c)).await,
        bee::hooks::Flow::Continue
    ));
    std::fs::remove_dir_all(&req_dir).unwrap();

    // Concurrent `set_approval` calls serialize via lockfile without losing updates.
    let mut handles = Vec::new();
    let mut dirs = Vec::new();
    for i in 0..6 {
        let d = plugin(
            &plugins::project_dir(&project),
            &format!("par_{i}"),
            "",
            r#"echo '{"content":"ok"}'"#,
        );
        let fp = fingerprint(&d);
        dirs.push((d.clone(), fp.clone()));
        handles.push(std::thread::spawn(move || {
            plugins::subprocess::set_approval(&d, Some(&fp)).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    for (d, fp) in &dirs {
        assert!(plugins::subprocess::approved(d, fp), "{}", d.display());
    }
}
