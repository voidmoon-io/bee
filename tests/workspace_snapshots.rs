//! Integration tests for MOON-350: isolated shadow workspace snapshots, `/diff`, and 3-phase
//! `/undo` / `/redo` / commit in `bee repl`.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::provider::mock_model::MockModel;
use bee::provider::{Conversation, Model, ToolCall, ToolSchema, Turn};
use bee::repl::{
    apply_diff, apply_redo, apply_undo, run_exchange, ReplConfig, ReplOutput, SteeringQueue,
};
use bee::snapshot::{SnapshotError, SnapshotStore};
use bee::tools::{Tool, ToolRegistry, ToolResult};
use bee::Sandbox;
use serde_json::json;

struct QuietOutput;
impl ReplOutput for QuietOutput {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &serde_json::Value) {}
    fn tool_result(&self, _: &ToolResult, _: &[bee_core::AuditEvent]) {}
    fn error(&self, _: &str) {}
    fn info(&self, _: &str) {}
}

struct WriteWorkspaceFile {
    root: PathBuf,
}

#[async_trait]
impl Tool for WriteWorkspaceFile {
    fn name(&self) -> &'static str {
        "write_ws"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "write_ws".into(),
            description: "Write a file relative to the test workspace".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"]
            }),
        }
    }

    async fn call(&self, args: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let rel = args["path"].as_str().unwrap();
        let content = args["content"].as_str().unwrap();
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        ToolResult::ok(format!("wrote {rel}"))
    }
}

#[tokio::test]
async fn repl_snapshots_diff_staged_undo_redo_commit_and_never_touch_git() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();

    // Seed workspace with a fake .git directory, .gitignore, and initial file.
    fs::create_dir_all(ws.join(".git/refs/heads")).unwrap();
    fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(ws.join(".git/index"), b"FAKE-GIT-INDEX-BYTES").unwrap();
    fs::write(ws.join(".git/refs/heads/main"), "deadbeef\n").unwrap();
    fs::write(ws.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(ws.join("app.txt"), "line1\nline2\n").unwrap();

    let git_head_before = fs::read(ws.join(".git/HEAD")).unwrap();
    let git_index_before = fs::read(ws.join(".git/index")).unwrap();
    let git_ref_before = fs::read(ws.join(".git/refs/heads/main")).unwrap();

    let store = SnapshotStore::open(ws.clone(), "repl-snap-test-1".into()).unwrap();
    let snap_arc = Arc::new(Mutex::new(store));

    let mut registry = ToolRegistry::new().with(Box::new(WriteWorkspaceFile { root: ws.clone() }));
    let mut sb = Sandbox::host(vec![]);
    let steering: SteeringQueue = Arc::new(Mutex::new(VecDeque::new()));
    let config = ReplConfig {
        snapshots: Some(snap_arc.clone()),
        ..ReplConfig::default()
    };

    let mut convo = Conversation {
        system: "sys".into(),
        messages: Vec::new(),
    };
    let mut exchange_starts = Vec::new();
    let mut message_log = Vec::new();
    let mut last_user: Option<String>;

    // Turn 1: modify app.txt and create an ignored.log file.
    let m1 = MockModel::scripted(vec![
        Turn::calls(vec![
            ToolCall {
                id: "c1".into(),
                name: "write_ws".into(),
                arguments: json!({"path": "app.txt", "content": "line1\nline2-edited\n"}),
                signature: None,
            },
            ToolCall {
                id: "c2".into(),
                name: "write_ws".into(),
                arguments: json!({"path": "ignored.log", "content": "runtime log\n"}),
                signature: None,
            },
        ]),
        Turn::text("updated app.txt"),
    ]);
    exchange_starts.push(convo.messages.len());
    message_log.push("edit app".into());
    last_user = Some("edit app".into());
    run_exchange(
        "edit app",
        &m1,
        &mut convo,
        &mut registry,
        &mut sb,
        &config,
        &QuietOutput,
        &steering,
        None,
    )
    .await;
    assert_eq!(last_user.as_deref(), Some("edit app"));
    assert_eq!(
        fs::read_to_string(ws.join("app.txt")).unwrap(),
        "line1\nline2-edited\n"
    );

    // Turn 2: create extra.txt and further edit app.txt.
    let m2 = MockModel::scripted(vec![
        Turn::calls(vec![
            ToolCall {
                id: "c3".into(),
                name: "write_ws".into(),
                arguments: json!({"path": "extra.txt", "content": "brand new\n"}),
                signature: None,
            },
            ToolCall {
                id: "c4".into(),
                name: "write_ws".into(),
                arguments: json!({"path": "app.txt", "content": "line1\nline2-v2\n"}),
                signature: None,
            },
        ]),
        Turn::text("added extra.txt"),
    ]);
    exchange_starts.push(convo.messages.len());
    message_log.push("add extra".into());
    last_user = Some("add extra".into());
    run_exchange(
        "add extra",
        &m2,
        &mut convo,
        &mut registry,
        &mut sb,
        &config,
        &QuietOutput,
        &steering,
        None,
    )
    .await;
    let convo_len_after_t2 = convo.messages.len();
    assert!(ws.join("extra.txt").exists());

    // /diff 1 shows turn 1 edit and does NOT include gitignored ignored.log.
    let (diff1, is_err) = apply_diff(Some("1"), &config);
    assert!(!is_err, "{diff1}");
    assert!(diff1.contains("--- a/app.txt"), "{diff1}");
    assert!(diff1.contains("-line2"), "{diff1}");
    assert!(diff1.contains("+line2-edited"), "{diff1}");
    assert!(
        !diff1.contains("ignored.log"),
        "gitignore must be honored: {diff1}"
    );

    // /diff (latest = turn 2) shows both app.txt and extra.txt.
    let (diff2, is_err) = apply_diff(None, &config);
    assert!(!is_err, "{diff2}");
    assert!(diff2.contains("+++ b/extra.txt"), "{diff2}");
    assert!(diff2.contains("+line2-v2"), "{diff2}");

    // Phase 1: /undo stages undo to before turn 2.
    let (undo_msg, is_err) = apply_undo(
        &mut convo,
        &mut exchange_starts,
        &mut message_log,
        &mut last_user,
        m2.id(),
        &registry,
        &config,
        None,
    );
    assert!(!is_err, "{undo_msg}");
    assert!(
        undo_msg.contains("staged undo to before turn 2"),
        "{undo_msg}"
    );
    assert_eq!(last_user.as_deref(), Some("add extra"));
    assert_eq!(
        fs::read_to_string(ws.join("app.txt")).unwrap(),
        "line1\nline2-edited\n"
    );
    assert!(
        !ws.join("extra.txt").exists(),
        "extra.txt must be removed on undo"
    );
    // Gitignored file is untouched.
    assert_eq!(
        fs::read_to_string(ws.join("ignored.log")).unwrap(),
        "runtime log\n"
    );
    // Conversation is still intact while staged so /redo can cancel cleanly.
    assert_eq!(convo.messages.len(), convo_len_after_t2);

    // Phase 2: /redo cancels staged undo and restores turn 2 files.
    let (redo_msg, is_err) = apply_redo(&config);
    assert!(!is_err, "{redo_msg}");
    assert_eq!(
        fs::read_to_string(ws.join("app.txt")).unwrap(),
        "line1\nline2-v2\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join("extra.txt")).unwrap(),
        "brand new\n"
    );

    // Stage undo all the way back to before turn 1.
    let (undo1_msg, is_err) = apply_undo(
        &mut convo,
        &mut exchange_starts,
        &mut message_log,
        &mut last_user,
        m2.id(),
        &registry,
        &config,
        Some("1"),
    );
    assert!(!is_err, "{undo1_msg}");
    assert_eq!(
        fs::read_to_string(ws.join("app.txt")).unwrap(),
        "line1\nline2\n"
    );
    assert!(!ws.join("extra.txt").exists());

    // Phase 3: sending the next user prompt commits the staged undo, truncating conversation to
    // before turn 1 (0 messages) before pushing the new prompt.
    let m3 = MockModel::scripted(vec![Turn::text("fresh start")]);
    run_exchange(
        "try fresh approach",
        &m3,
        &mut convo,
        &mut registry,
        &mut sb,
        &config,
        &QuietOutput,
        &steering,
        None,
    )
    .await;
    // Conversation now has ONLY the fresh exchange (User + Assistant = 2 messages).
    assert_eq!(convo.messages.len(), 2);
    // Snapshot log truncated old turns and recorded the new turn as turn 1.
    {
        let guard = snap_arc.lock().unwrap();
        assert!(guard.staged_undo().is_none());
        assert_eq!(guard.turns().len(), 1);
        assert_eq!(guard.turns()[0].turn, 1);
    }

    // .git/ is strictly untouched!
    assert_eq!(fs::read(ws.join(".git/HEAD")).unwrap(), git_head_before);
    assert_eq!(fs::read(ws.join(".git/index")).unwrap(), git_index_before);
    assert_eq!(
        fs::read(ws.join(".git/refs/heads/main")).unwrap(),
        git_ref_before
    );
    assert!(ws
        .join(".bee/snapshots/repl-snap-test-1/session.json")
        .exists());
}

#[test]
fn restore_refuses_symlink_escape_and_protects_findings_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::create_dir_all(ws.join(".bee/findings")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(ws.join("sub/target.txt"), "original\n").unwrap();
    fs::write(
        ws.join(".bee/findings/ledger.jsonl"),
        "{\"verdict\":\"human_confirmed\"}\n",
    )
    .unwrap();
    fs::write(outside.join("secret.txt"), "DO-NOT-TOUCH\n").unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-sec".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    // .bee/findings/ must NOT be captured into the tree.
    assert!(!pre.files.contains_key(".bee/findings/ledger.jsonl"));

    // Modify workspace file and append a human verdict to findings ledger.
    fs::write(ws.join("sub/target.txt"), "mutated\n").unwrap();
    fs::write(
        ws.join(".bee/findings/ledger.jsonl"),
        "{\"verdict\":\"human_confirmed\"}\n{\"verdict\":\"human_second\"}\n",
    )
    .unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    // Replace sub/target.txt with a symlink pointing outside the workspace!
    #[cfg(unix)]
    {
        fs::remove_file(ws.join("sub/target.txt")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), ws.join("sub/target.txt")).unwrap();
        let err = store.stage_undo(Some(1)).unwrap_err();
        assert!(
            matches!(err, SnapshotError::SymlinkEscape(_)),
            "expected SymlinkEscape, got {err:?}"
        );
        // Secret file outside workspace must NEVER be overwritten!
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt")).unwrap(),
            "DO-NOT-TOUCH\n"
        );
        // Remove the malicious symlink and restore cleanly to verify findings ledger stays untouched.
        fs::remove_file(ws.join("sub/target.txt")).unwrap();
    }

    let (_staged, _diff) = store.stage_undo(Some(1)).unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("sub/target.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join(".bee/findings/ledger.jsonl")).unwrap(),
        "{\"verdict\":\"human_confirmed\"}\n{\"verdict\":\"human_second\"}\n"
    );
}

#[test]
fn large_files_above_cap_are_skipped_and_never_deleted_on_undo() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::write(ws.join("small.txt"), "v1\n").unwrap();

    let mut store = SnapshotStore::open_with_limit(ws.clone(), "snap-cap".into(), 128).unwrap();
    let pre = store.capture_tree().unwrap();
    fs::write(ws.join("small.txt"), "v2\n").unwrap();
    let big_payload = vec![b'A'; 512];
    fs::write(ws.join("big.bin"), &big_payload).unwrap();
    let post = store.capture_tree().unwrap();
    assert!(post.skipped_large.contains("big.bin"));
    assert!(!post.files.contains_key("big.bin"));

    store.record_turn(0, &pre, &post).unwrap();
    store.stage_undo(Some(1)).unwrap();
    assert_eq!(fs::read_to_string(ws.join("small.txt")).unwrap(), "v1\n");
    // Skipped large file must NEVER be deleted or overwritten by undo.
    assert_eq!(fs::read(ws.join("big.bin")).unwrap(), big_payload);
}
