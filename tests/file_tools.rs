//! End-to-end for the file tools (`read_file`, `edit_file`, `ensure_line`, `write_file`,
//! `list_directory`, `glob`): the hidden `bee file-worker` subcommand run directly,
//! so the stdin-JSON contract, exit codes and the in-place write are exercised exactly as the tools
//! invoke them; then the tools themselves through a host sandbox and through codemode.

use std::io::Write;
use std::process::{Command, Stdio};

fn temp_file(tag: &str, content: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("bee-edit-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("f.txt");
    std::fs::write(&path, content).unwrap();
    path
}

fn edit(mut req: serde_json::Value) -> (i32, String, String) {
    req["op"] = "edit".into();
    worker(req)
}

fn worker(req: serde_json::Value) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("file-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bee edit-worker");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(req.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_unique_match_is_edited_in_place() {
    let p = temp_file("unique", b"fn a() {}\nfn b() {}\n");
    let (code, out, err) = edit(serde_json::json!({
        "path": p, "old_string": "fn b() {}", "new_string": "fn b() { todo!() }"
    }));
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("1 replacement"), "{out}");
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        "fn a() {}\nfn b() { todo!() }\n"
    );
}

#[test]
fn an_ambiguous_match_is_refused_and_the_file_is_untouched() {
    let p = temp_file("ambiguous", b"x\nx\n");
    let (code, _, err) = edit(serde_json::json!({"path": p, "old_string": "x", "new_string": "y"}));
    assert_eq!(code, 1);
    assert!(err.contains("matches 2 times"), "{err}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "x\nx\n");
}

#[test]
fn replace_all_edits_every_match() {
    let p = temp_file("all", b"x\nx\n");
    let (code, out, _) = edit(serde_json::json!({
        "path": p, "old_string": "x", "new_string": "y", "replace_all": true
    }));
    assert_eq!(code, 0);
    assert!(out.contains("2 replacements"), "{out}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "y\ny\n");
}

#[test]
fn a_missing_file_is_an_error_not_a_creation() {
    let p = std::env::temp_dir().join(format!("bee-edit-{}-missing/none", std::process::id()));
    let (code, _, err) = edit(serde_json::json!({"path": p, "old_string": "a", "new_string": "b"}));
    assert_eq!(code, 2, "{err}");
    assert!(!p.exists());
}

#[test]
fn a_non_utf8_file_is_refused_unchanged() {
    let bytes = b"ok \xff\xfe bytes";
    let p = temp_file("binary", bytes);
    let (code, _, err) =
        edit(serde_json::json!({"path": p, "old_string": "ok", "new_string": "no"}));
    assert_eq!(code, 2);
    assert!(err.contains("UTF-8"), "{err}");
    assert_eq!(std::fs::read(&p).unwrap(), bytes);
}

#[test]
fn malformed_request_is_rejected() {
    for req in [
        serde_json::json!({"op": "edit", "path": "x"}),
        serde_json::json!({"path": "x"}),
        serde_json::json!({"op": "delete", "path": "x"}),
    ] {
        let (code, _, err) = worker(req);
        assert_eq!(code, 2);
        assert!(err.contains("invalid request"), "{err}");
    }
}

#[test]
fn the_worker_reads_a_line_range() {
    let p = temp_file("read", b"one\ntwo\nthree\n");
    let (code, out, err) =
        worker(serde_json::json!({"op": "read", "path": p, "offset": 2, "limit": 1}));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "two\n[lines 2-2 of 3; continue with offset=3]\n");
    let (code, _, err) = worker(serde_json::json!({"op": "read", "path": p, "offset": 9}));
    assert_eq!(code, 1);
    assert!(err.contains("past the end"), "{err}");
    let (code, _, err) =
        worker(serde_json::json!({"op": "read", "path": p.with_file_name("none")}));
    assert_eq!(code, 2);
    assert!(err.contains("No such file"), "{err}");
}

#[test]
fn a_repeated_edit_reports_unchanged() {
    let p = temp_file("repeat", b"call(foo);\n");
    let req = serde_json::json!({"path": p, "old_string": "foo", "new_string": "foo(bar)"});
    let (code, out, err) = edit(req.clone());
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("edited "), "{out}");
    let (code, out, err) = edit(req);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("unchanged "), "{out}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "call(foo(bar));\n");
}

#[test]
fn ensure_line_converges_through_the_worker() {
    let p = temp_file("ensure", b"Port 22\n");
    let dir = p.parent().unwrap();
    let req = serde_json::json!({"op": "ensure_line", "path": p, "line": "Port 2222", "regexp": "^Port "});
    let (code, out, err) = worker(req.clone());
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("changed ") && out.contains("replaced line 1"),
        "{out}"
    );
    let (code, out, _) = worker(req);
    assert_eq!(code, 0);
    assert!(out.starts_with("unchanged "), "{out}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "Port 2222\n");

    let fresh = dir.join("fresh.conf");
    let create =
        serde_json::json!({"op": "ensure_line", "path": fresh, "line": "on", "create": true});
    let (code, out, err) = worker(create);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("created the file"), "{out}");
    assert_eq!(std::fs::read_to_string(&fresh).unwrap(), "on\n");

    let missing = dir.join("missing.conf");
    let (code, _, err) =
        worker(serde_json::json!({"op": "ensure_line", "path": missing, "line": "on"}));
    assert_eq!(code, 2, "no create: a missing file is an error");
    assert!(err.contains("No such file"), "{err}");
    let (code, out, _) = worker(
        serde_json::json!({"op": "ensure_line", "path": missing, "line": "on", "state": "absent"}),
    );
    assert_eq!(code, 0);
    assert!(out.starts_with("unchanged "), "{out}");
    assert!(!missing.exists());

    let (code, _, err) =
        worker(serde_json::json!({"op": "ensure_line", "path": p, "line": "x", "regexp": "("}));
    assert_eq!(code, 1);
    assert!(err.contains("not a valid regex"), "{err}");
}

#[test]
fn the_worker_writes_and_lists() {
    let p = temp_file("write", b"old contents that are longer\n");
    let (code, out, err) =
        worker(serde_json::json!({"op": "write", "path": p, "content": "new\n"}));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("wrote 4 bytes"), "{out}");
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        "new\n",
        "truncated, not overlaid"
    );
    let dir = p.parent().unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join(".hidden"), "").unwrap();
    let created = dir.join("created.txt");
    let (code, _, err) = worker(serde_json::json!({"op": "write", "path": created, "content": ""}));
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = worker(serde_json::json!({"op": "list", "path": dir}));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, ".hidden\ncreated.txt\nf.txt\nsub/\n");
    let (code, _, err) = worker(serde_json::json!({"op": "list", "path": dir.join("absent")}));
    assert_eq!(code, 2);
    assert!(err.contains("No such file"), "{err}");
}

fn host() -> bee::Sandbox {
    bee::Sandbox::host(vec![])
}

#[tokio::test]
async fn the_tools_run_the_worker_through_the_sandbox() {
    let p = temp_file("tools", b"alpha\nbeta\ngamma\n");
    let registry = bee::tools::registry_for(&["read_file".into(), "edit_file".into()], None);
    let sb = host();
    let edit = registry
        .execute(
            &bee::provider::ToolCall {
                id: "e".into(),
                name: "edit_file".into(),
                arguments: serde_json::json!({"path": p, "old_string": "beta", "new_string": "BETA"}),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(!edit.is_error, "{}", edit.content);
    assert_eq!(
        edit.content,
        format!("edited {}: 1 replacement\n", p.display())
    );
    assert_eq!(edit.provenance, bee::provider::Provenance::Child);
    let edit_diff = edit.diff.as_deref().expect("edit_file populates diff");
    assert!(edit_diff.contains("-beta\n+BETA"), "{edit_diff}");

    let repeat = registry
        .execute(
            &bee::provider::ToolCall {
                id: "e2".into(),
                name: "edit_file".into(),
                arguments: serde_json::json!({"path": p, "old_string": "beta", "new_string": "BETA"}),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(!repeat.is_error && repeat.content.starts_with("unchanged "));
    assert_eq!(repeat.diff, None);

    let read = registry
        .execute(
            &bee::provider::ToolCall {
                id: "r".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({"path": p, "offset": 2, "limit": 1}),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(!read.is_error, "{}", read.content);
    assert!(
        read.content.starts_with("BETA\n[lines 2-2 of 3"),
        "{}",
        read.content
    );
    let refused = registry
        .execute(
            &bee::provider::ToolCall {
                id: "x".into(),
                name: "edit_file".into(),
                arguments: serde_json::json!({"path": p, "old_string": "nope", "new_string": "x"}),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(
        refused.is_error && refused.content.contains("not found"),
        "{}",
        refused.content
    );
}

#[tokio::test]
async fn edit_file_supports_atomic_multi_edit_batch_and_rejects_conflicting_args() {
    let p = temp_file("multi-edit", b"one\ntwo\nthree\n");
    let registry = bee::tools::registry_for(&["edit_file".into()], None);
    let sb = host();

    // Mutually exclusive top-level old_string + edits fails validation.
    let conflict = registry
        .execute(
            &bee::provider::ToolCall {
                id: "m0".into(),
                name: "edit_file".into(),
                arguments: serde_json::json!({
                    "path": p,
                    "old_string": "one",
                    "new_string": "ONE",
                    "edits": [{ "old_string": "two", "new_string": "TWO" }]
                }),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(conflict.is_error);
    assert!(
        conflict.content.contains("mutually exclusive"),
        "{}",
        conflict.content
    );

    // Atomic all-or-nothing: a failing second edit leaves the file unchanged on disk.
    let partial_fail = registry
        .execute(
            &bee::provider::ToolCall {
                id: "m1".into(),
                name: "edit_file".into(),
                arguments: serde_json::json!({
                    "path": p,
                    "edits": [
                        { "old_string": "one", "new_string": "ONE" },
                        { "old_string": "missing", "new_string": "MISSING" }
                    ]
                }),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(partial_fail.is_error);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "one\ntwo\nthree\n");

    // Valid batch applies all edits atomically and emits one unified diff.
    let ok = registry
        .execute(
            &bee::provider::ToolCall {
                id: "m2".into(),
                name: "edit_file".into(),
                arguments: serde_json::json!({
                    "path": p,
                    "edits": [
                        { "old_string": "one", "new_string": "ONE" },
                        { "old_string": "three", "new_string": "THREE" }
                    ]
                }),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(!ok.is_error, "{}", ok.content);
    let diff = ok.diff.as_deref().expect("single unified diff");
    assert!(diff.contains("-one\n+ONE"), "{diff}");
    assert!(diff.contains("-three\n+THREE"), "{diff}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "ONE\ntwo\nTHREE\n");
}

#[tokio::test]
async fn write_and_list_run_the_worker_too() {
    let p = temp_file("tools-wl", b"");
    let dir = p.parent().unwrap().to_path_buf();
    let registry = bee::tools::registry_for(&["write_file".into(), "list_directory".into()], None);
    let sb = host();
    let call = |name: &str, arguments: serde_json::Value| bee::provider::ToolCall {
        id: name.into(),
        name: name.into(),
        arguments,
        signature: None,
    };
    let n_path = dir.join("n.txt");
    let wrote = registry
        .execute(
            &call(
                "write_file",
                serde_json::json!({"path": &n_path, "content": "hi"}),
            ),
            &sb,
        )
        .await;
    assert!(!wrote.is_error, "{}", wrote.content);
    assert_eq!(
        wrote.content,
        format!("wrote 2 bytes to {}\n", n_path.display())
    );
    assert_eq!(wrote.provenance, bee::provider::Provenance::Child);
    assert!(
        wrote.diff.as_deref().is_some_and(|d| d.contains("+hi")),
        "{:?}",
        wrote.diff
    );

    let overwrote = registry
        .execute(
            &call(
                "write_file",
                serde_json::json!({"path": &n_path, "content": "hello\n"}),
            ),
            &sb,
        )
        .await;
    assert!(!overwrote.is_error, "{}", overwrote.content);
    assert_eq!(
        overwrote.content,
        format!("wrote 6 bytes to {}\n", n_path.display())
    );
    let ow_diff = overwrote.diff.as_deref().expect("overwrite populates diff");
    assert!(ow_diff.contains("-hi\n+hello"), "{ow_diff}");

    let listed = registry
        .execute(
            &call("list_directory", serde_json::json!({"path": dir})),
            &sb,
        )
        .await;
    assert!(!listed.is_error, "{}", listed.content);
    assert!(
        listed.content.starts_with("f.txt\nn.txt\n"),
        "{}",
        listed.content
    );
}

#[tokio::test]
async fn glob_runs_the_worker_through_the_sandbox() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join(".gitignore"), "ignored.rs\n").unwrap();
    std::fs::write(root.join("lib.rs"), "").unwrap();
    std::fs::write(root.join("ignored.rs"), "").unwrap();
    std::fs::write(root.join(".env"), "SECRET=1\n").unwrap();
    std::fs::create_dir_all(root.join("src/tools")).unwrap();
    std::fs::write(root.join("src/tools/files.rs"), "").unwrap();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/config"), "").unwrap();

    let registry = bee::tools::registry_for(&["glob".into()], None);
    let sb = host();
    let call = |arguments: serde_json::Value| bee::provider::ToolCall {
        id: "g".into(),
        name: "glob".into(),
        arguments,
        signature: None,
    };

    let rs = registry
        .execute(
            &call(serde_json::json!({"pattern": "*.rs", "path": root})),
            &sb,
        )
        .await;
    assert!(!rs.is_error, "{}", rs.content);
    let matched: Vec<_> = rs.content.lines().collect();
    assert_eq!(matched.len(), 2, "{}", rs.content);
    assert!(matched[0].ends_with("/lib.rs"), "{matched:?}");
    assert!(matched[1].ends_with("/src/tools/files.rs"), "{matched:?}");

    let hidden = registry
        .execute(
            &call(serde_json::json!({"pattern": "*", "path": root, "include_hidden": true})),
            &sb,
        )
        .await;
    assert!(!hidden.is_error, "{}", hidden.content);
    assert!(hidden.content.contains(".env"), "{}", hidden.content);
    assert!(hidden.content.contains(".gitignore"), "{}", hidden.content);
    assert!(
        !hidden.content.contains("/.git/") && !hidden.content.contains(".git/config"),
        "{}",
        hidden.content
    );
    assert!(
        hidden.content.lines().any(|l| l.ends_with("/src/")),
        "{}",
        hidden.content
    );

    let none = registry
        .execute(
            &call(serde_json::json!({"pattern": "*.toml", "path": root})),
            &sb,
        )
        .await;
    assert!(!none.is_error && none.content == "no files matched\n");

    let bad_glob = registry
        .execute(
            &call(serde_json::json!({"pattern": "[unclosed", "path": root})),
            &sb,
        )
        .await;
    assert!(
        bad_glob.is_error && bad_glob.exit_code == Some(1),
        "{bad_glob:?}"
    );

    let missing_root = registry
        .execute(
            &call(serde_json::json!({"pattern": "*.rs", "path": root.join("missing")})),
            &sb,
        )
        .await;
    assert!(
        missing_root.is_error && missing_root.exit_code == Some(2),
        "{missing_root:?}"
    );
}

#[test]
fn the_file_tools_are_default_and_registered() {
    let all: Vec<String> = bee::tools::DEFAULT_TOOLS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let registry = bee::tools::registry_for(&all, None);
    for name in [
        "read_file",
        "edit_file",
        "ensure_line",
        "write_file",
        "list_directory",
        "glob",
    ] {
        assert!(bee::tools::DEFAULT_TOOLS.contains(&name));
        assert!(bee::tools::is_known_tool(name));
        assert!(registry.contains(name));
    }
    for ro in ["read_file", "list_directory", "glob", "search"] {
        assert!(
            registry.is_parallel_safe(ro),
            "{ro} should be parallel-safe"
        );
    }
    for rw in ["edit_file", "write_file", "ensure_line", "bash", "unknown"] {
        assert!(
            !registry.is_parallel_safe(rw),
            "{rw} must not be parallel-safe"
        );
    }
}

/// Codemode reaches every file tool through the guest catalog: a Python script edits, reads a range,
/// writes and lists, with each inner call dispatched by the driver under the outer codemode call.
#[cfg(feature = "durable-sessions")]
mod codemode {
    use bee::provider::{mock_model::MockModel, Message, ToolCall, Turn};
    use bee::session::driver::{Limits, Session};
    use bee::session::durable::SessionId;
    use serde_json::json;

    struct Quiet;
    impl bee::repl::ReplOutput for Quiet {
        fn assistant_delta(&self, _: &str) {}
        fn assistant_end(&self) {}
        fn tool_call(&self, _: &str, _: &serde_json::Value) {}
        fn tool_result(&self, _: &bee::ToolResult, _: &[bee_core::AuditEvent]) {}
        fn error(&self, _: &str) {}
        fn info(&self, _: &str) {}
    }

    fn model(source: String, language: Option<&'static str>) -> MockModel {
        MockModel::from_fn(move |c| {
            if c.messages
                .iter()
                .any(|m| matches!(m, Message::ToolResult { .. }))
            {
                Turn::text("done")
            } else {
                let arguments = match language {
                    Some(lang) => json!({ "source": source, "language": lang }),
                    None => json!({ "source": source }),
                };
                Turn::calls(vec![ToolCall {
                    id: "outer".into(),
                    name: "codemode".into(),
                    arguments,
                    signature: None,
                }])
            }
        })
        .with_id("file-tools-codemode")
    }

    #[tokio::test]
    async fn a_script_uses_every_file_tool() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("f.txt");
        std::fs::write(&path, "alpha\nbeta\ngamma\n").unwrap();
        let p = json!(path);
        let n = json!(root.path().join("n.txt"));
        let d = json!(root.path());
        let source = format!(
            "e = call_tool('edit_file', {{'path': {p}, 'old_string': 'beta', 'new_string': 'BETA'}})\n\
             r = call_tool('read_file', {{'path': {p}, 'offset': 2, 'limit': 1}})\n\
             m = call_tool('edit_file', {{'path': {p}, 'old_string': 'nope', 'new_string': 'x'}})\n\
             w = call_tool('write_file', {{'path': {n}, 'content': 'new'}})\n\
             l = call_tool('list_directory', {{'path': {d}}})\n\
             s1 = call_tool('ensure_line', {{'path': {n}, 'line': 'tail', 'insert_after': 'EOF'}})\n\
             s2 = call_tool('ensure_line', {{'path': {n}, 'line': 'tail', 'insert_after': 'EOF'}})\n\
             [e['is_error'], r['is_error'], 'BETA' in r['content'], 'alpha' in r['content'], \
             '[lines 2-2 of 3; continue with offset=3]' in r['content'], m['is_error'], \
             w['is_error'], 'n.txt' in l['content'], \
             'changed' in s1['content'], 'unchanged' in s2['content']]"
        );
        let session = Session::open_observed(
            root.path().join("session"),
            SessionId("file-tools".into()),
            "config".into(),
            None,
            None,
        )
        .await
        .unwrap();
        let mut registry = bee::tools::registry_for(
            &bee::tools::DEFAULT_TOOLS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            None,
        );
        registry.enable_evidence(session.evidence());
        let limits = Limits {
            turns: 4,
            tool_calls: 10,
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
                &model(source, Some("python")),
                &mut registry,
                &mut bee::Sandbox::host(vec![]),
                &Quiet,
                None,
            )
            .await
            .unwrap();
        let calls = &report.turns[0].calls;
        let names: Vec<_> = calls.iter().map(|c| c.call.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "edit_file",
                "read_file",
                "edit_file",
                "write_file",
                "list_directory",
                "ensure_line",
                "ensure_line",
                "codemode"
            ]
        );
        assert!(calls[..7]
            .iter()
            .all(|c| c.parent_call_id.as_deref() == Some("outer")));
        let value: serde_json::Value = serde_json::from_str(&calls[7].result.content).unwrap();
        assert_eq!(
            value["value"],
            json!([false, false, true, false, true, true, false, true, true, true]),
            "{value}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "alpha\nBETA\ngamma\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("n.txt")).unwrap(),
            "new\ntail\n"
        );
    }

    #[tokio::test]
    async fn a_typescript_script_uses_every_file_tool_with_structured_results() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("f.txt");
        std::fs::write(&path, "alpha\nbeta\ngamma\n").unwrap();
        let p = json!(path);
        let n = json!(root.path().join("n.txt"));
        let d = json!(root.path());
        let source = format!(
            r#"// exercise every file tool in TypeScript
const e = await tools.edit_file({{ path: {p}, old_string: "beta", new_string: "BETA" }});
const r = await tools.read_file({{ path: {p}, offset: 2, limit: 1 }});
const m = await tools.edit_file({{ path: {p}, old_string: "nope", new_string: "x" }});
const w = await tools.write_file({{ path: {n}, content: "new" }});
const l = await tools.list_directory({{ path: {d} }});
const s1 = await tools.ensure_line({{ path: {n}, line: "tail", insert_after: "EOF" }});
const s2 = await tools.ensure_line({{ path: {n}, line: "tail", insert_after: "EOF" }});
return [
  e.ok && e.changed === true,
  r.ok && r.text.includes("BETA") && !r.text.includes("alpha") && r.data.next_offset === 3,
  m.is_error,
  w.ok && w.changed === true,
  l.ok && l.data.entries.includes("n.txt"),
  s1.ok && s1.changed === true,
  s2.ok && s2.changed === false,
];
"#
        );
        let session = Session::open_observed(
            root.path().join("session"),
            SessionId("file-tools-ts".into()),
            "config".into(),
            None,
            None,
        )
        .await
        .unwrap();
        let mut registry = bee::tools::registry_for(
            &bee::tools::DEFAULT_TOOLS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            None,
        );
        registry.enable_evidence(session.evidence());
        let limits = Limits {
            turns: 4,
            tool_calls: 10,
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
                &model(source, None),
                &mut registry,
                &mut bee::Sandbox::host(vec![]),
                &Quiet,
                None,
            )
            .await
            .unwrap();
        let calls = &report.turns[0].calls;
        let names: Vec<_> = calls.iter().map(|c| c.call.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "edit_file",
                "read_file",
                "edit_file",
                "write_file",
                "list_directory",
                "ensure_line",
                "ensure_line",
                "codemode"
            ]
        );
        assert!(calls[..7]
            .iter()
            .all(|c| c.parent_call_id.as_deref() == Some("outer")));
        let value: serde_json::Value = serde_json::from_str(&calls[7].result.content).unwrap();
        assert_eq!(
            value["value"],
            json!([true, true, true, true, true, true, true]),
            "{value}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "alpha\nBETA\ngamma\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("n.txt")).unwrap(),
            "new\ntail\n"
        );
    }
}

/// Review follow-up: an edit must not need anything beside the file. A scope that grants only the
/// file (a reactive grant is exactly that) denies and audits a sibling temp file, so the edit goes
/// through the file's own inode. A directory that refuses new entries stands in for that scope.
#[cfg(unix)]
#[test]
fn an_edit_needs_no_create_right_in_the_directory_and_keeps_the_inode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let p = temp_file("no-sibling", b"alpha\nbeta\n");
    let dir = p.parent().unwrap().to_path_buf();
    let link = dir.join("hard-link.txt");
    std::fs::hard_link(&p, &link).unwrap();
    let inode = std::fs::metadata(&p).unwrap().ino();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let (code, out, err) = edit(serde_json::json!({
        "path": p, "old_string": "beta", "new_string": "gamma"
    }));
    let (line_code, _, line_err) = worker(serde_json::json!({
        "op": "ensure_line", "path": p, "line": "delta"
    }));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("1 replacement"), "{out}");
    assert_eq!(line_code, 0, "stderr: {line_err}");
    assert_eq!(std::fs::metadata(&p).unwrap().ino(), inode);
    assert_eq!(
        std::fs::read_to_string(&link).unwrap(),
        "alpha\ngamma\ndelta\n",
        "a hard link still names the edited file"
    );
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["f.txt", "hard-link.txt"], "no temp file left");
}

/// Review follow-up: the test above cannot tell an in-place write from a temp file and rename that
/// was refused and fell back, because its directory refuses new entries either way. Here the
/// directory allows them, so a rename would succeed: it would change the inode, leave the hard
/// link on the old content, and move the directory's mtime when the sibling came and went.
#[cfg(unix)]
#[test]
fn an_edit_in_a_writable_directory_keeps_the_inode_and_never_touches_the_directory() {
    use std::os::unix::fs::MetadataExt;
    let p = temp_file("writable-dir", b"alpha\nbeta\n");
    let dir = p.parent().unwrap().to_path_buf();
    let link = dir.join("hard-link.txt");
    std::fs::hard_link(&p, &link).unwrap();
    let inode = std::fs::metadata(&p).unwrap().ino();
    let dir_stamp = || {
        let m = std::fs::metadata(&dir).unwrap();
        (m.mtime(), m.mtime_nsec())
    };
    let before = dir_stamp();
    // Step past the granularity of the filesystem clock, so a change cannot reuse the stamp.
    std::thread::sleep(std::time::Duration::from_millis(50));

    let (code, out, err) = edit(serde_json::json!({
        "path": p, "old_string": "beta", "new_string": "gamma"
    }));
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("1 replacement"), "{out}");
    let (code, _, err) = worker(serde_json::json!({
        "op": "ensure_line", "path": p, "line": "delta"
    }));
    assert_eq!(code, 0, "stderr: {err}");

    assert_eq!(
        dir_stamp(),
        before,
        "no entry was created, renamed or removed beside the file at any point"
    );
    assert_eq!(std::fs::metadata(&p).unwrap().ino(), inode);
    assert_eq!(
        std::fs::read_to_string(&link).unwrap(),
        "alpha\ngamma\ndelta\n",
        "a hard link still names the edited file"
    );
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["f.txt", "hard-link.txt"], "no temp file left");
}

/// Review follow-up: a file the caller cannot open for writing is refused, not replaced through
/// the directory's write permission.
#[cfg(unix)]
#[test]
fn a_read_only_file_in_a_writable_directory_is_refused_unchanged() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let p = temp_file("read-only", b"alpha\nbeta\n");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444)).unwrap();
    if std::fs::OpenOptions::new().write(true).open(&p).is_ok() {
        return; // root ignores the mode bits; nothing to assert.
    }
    let inode = std::fs::metadata(&p).unwrap().ino();

    let (code, _, err) = edit(serde_json::json!({
        "path": p, "old_string": "beta", "new_string": "gamma"
    }));
    assert_eq!(code, 2, "stderr: {err}");
    assert!(err.contains("writing"), "{err}");
    let (line_code, _, line_err) = worker(serde_json::json!({
        "op": "ensure_line", "path": p, "line": "delta"
    }));
    assert_ne!(line_code, 0, "ensure_line must be refused too: {line_err}");
    assert!(line_err.contains("writing"), "{line_err}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "alpha\nbeta\n");
    let meta = std::fs::metadata(&p).unwrap();
    assert_eq!(meta.ino(), inode);
    assert_eq!(meta.permissions().mode() & 0o777, 0o444);
}
