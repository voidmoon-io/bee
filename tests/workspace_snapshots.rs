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

#[test]
fn undo_keeps_preexisting_files_that_a_turn_unignored() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(ws.join(".gitignore"), "local.env\ncache/\n").unwrap();
    fs::write(ws.join("local.env"), "SECRET=1\n").unwrap();
    fs::create_dir_all(ws.join("cache/deep")).unwrap();
    fs::write(ws.join("cache/deep/state.db"), "db\n").unwrap();
    fs::write(ws.join("app.txt"), "v1\n").unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-unignore".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    assert!(!pre.files.contains_key("local.env"));
    assert!(pre.not_captured.contains("local.env"), "{pre:?}");
    // An ignored directory is one entry; the capture never lists what is inside it.
    assert!(pre.not_captured.contains("cache"), "{pre:?}");
    assert!(!pre.not_captured.iter().any(|p| p.starts_with("cache/")));

    // The turn un-ignores both, edits a captured file, and creates a file of its own.
    fs::write(ws.join(".gitignore"), "").unwrap();
    fs::write(ws.join("app.txt"), "v2\n").unwrap();
    fs::write(ws.join("created.txt"), "new\n").unwrap();
    let post = store.capture_tree().unwrap();
    assert!(post.files.contains_key("local.env"));
    assert!(post.files.contains_key("cache/deep/state.db"));
    store.record_turn(0, &pre, &post).unwrap();

    let (_staged, diff) = store.stage_undo(Some(1)).unwrap();
    assert_eq!(
        fs::read_to_string(ws.join(".gitignore")).unwrap(),
        "local.env\ncache/\n"
    );
    assert_eq!(fs::read_to_string(ws.join("app.txt")).unwrap(), "v1\n");
    assert!(
        !ws.join("created.txt").exists(),
        "a file the turn created is still removed"
    );
    // Present before the turn but invisible to its pre-capture: undo must not delete them.
    assert_eq!(
        fs::read_to_string(ws.join("local.env")).unwrap(),
        "SECRET=1\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join("cache/deep/state.db")).unwrap(),
        "db\n"
    );
    // The diff reports what undo did: it removed created.txt and left the two survivors alone.
    assert!(diff.contains("--- a/created.txt"), "{diff}");
    assert!(!diff.contains("a/local.env"), "{diff}");
    assert!(!diff.contains("state.db"), "{diff}");

    store.redo().unwrap();
    assert_eq!(fs::read_to_string(ws.join(".gitignore")).unwrap(), "");
    assert_eq!(fs::read_to_string(ws.join("app.txt")).unwrap(), "v2\n");
    assert_eq!(fs::read_to_string(ws.join("created.txt")).unwrap(), "new\n");
    assert_eq!(
        fs::read_to_string(ws.join("local.env")).unwrap(),
        "SECRET=1\n"
    );
}

#[cfg(unix)]
#[test]
fn undo_keeps_file_that_was_unreadable_at_pre_capture() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::write(ws.join("app.txt"), "v1\n").unwrap();
    fs::write(ws.join("locked.txt"), "keep me\n").unwrap();
    fs::set_permissions(ws.join("locked.txt"), fs::Permissions::from_mode(0o000)).unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-unreadable".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    // Root reads through the mode bits and captures the file; either way undo must keep it.
    assert!(
        pre.files.contains_key("locked.txt") || pre.not_captured.contains("locked.txt"),
        "{pre:?}"
    );

    fs::set_permissions(ws.join("locked.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(ws.join("app.txt"), "v2\n").unwrap();
    let post = store.capture_tree().unwrap();
    assert!(post.files.contains_key("locked.txt"));
    store.record_turn(0, &pre, &post).unwrap();

    store.stage_undo(Some(1)).unwrap();
    assert_eq!(fs::read_to_string(ws.join("app.txt")).unwrap(), "v1\n");
    assert!(ws.join("locked.txt").exists(), "undo deleted locked.txt");
}

#[cfg(unix)]
#[test]
fn predictable_temp_file_symlink_cannot_overwrite_or_chmod_external_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(ws.join("sub/target.txt"), "original\n").unwrap();
    let secret = outside.join("secret.txt");
    fs::write(&secret, "DO-NOT-TOUCH\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-tmp-sym".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    fs::write(ws.join("sub/target.txt"), "mutated\n").unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    // Plant the old predictable temp-file symlink targeting an external secret file.
    let pid = std::process::id();
    let trap = ws.join(format!("sub/.target.txt.bee-snap-{pid}"));
    std::os::unix::fs::symlink(&secret, &trap).unwrap();

    store.stage_undo(Some(1)).unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("sub/target.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(fs::read_to_string(&secret).unwrap(), "DO-NOT-TOUCH\n");
    assert_eq!(
        fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn symlinked_blob_in_store_is_refused_on_diff_and_undo() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(ws.join("app.txt"), "v1\n").unwrap();
    let secret = outside.join("shadow.txt");
    fs::write(&secret, "TOP-SECRET-DATA\n").unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-blob-sym".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    let blob_hash = pre.files["app.txt"].sha256.clone();

    fs::write(ws.join("app.txt"), "v2\n").unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    // Replace stored blob with a symlink to an external secret file.
    let blob_path = ws
        .join(".bee/snapshots/snap-blob-sym/objects")
        .join(&blob_hash[..2])
        .join(&blob_hash);
    fs::remove_file(&blob_path).unwrap();
    std::os::unix::fs::symlink(&secret, &blob_path).unwrap();

    let diff_err = store.diff_turn(Some(1)).unwrap_err();
    assert!(
        matches!(diff_err, SnapshotError::SymlinkEscape(_)),
        "expected SymlinkEscape on diff_turn, got {diff_err:?}"
    );
    let undo_err = store.stage_undo(Some(1)).unwrap_err();
    assert!(
        matches!(undo_err, SnapshotError::SymlinkEscape(_)),
        "expected SymlinkEscape on stage_undo, got {undo_err:?}"
    );
    // Workspace file must NOT have been overwritten with external secret contents.
    assert_eq!(fs::read_to_string(ws.join("app.txt")).unwrap(), "v2\n");
}

#[test]
fn tampered_blob_digest_aborts_restore_before_mutating_other_files() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::write(ws.join("a.txt"), "a-v1\n").unwrap();
    fs::write(ws.join("b.txt"), "b-v1\n").unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-corrupt".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    let b_hash = pre.files["b.txt"].sha256.clone();

    fs::write(ws.join("a.txt"), "a-v2\n").unwrap();
    fs::write(ws.join("b.txt"), "b-v2\n").unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    // Tamper with b.txt's stored blob (same byte length, wrong SHA-256).
    let blob_path = ws
        .join(".bee/snapshots/snap-corrupt/objects")
        .join(&b_hash[..2])
        .join(&b_hash);
    fs::write(&blob_path, "XXXX\n").unwrap();

    let diff_err = store.diff_turn(Some(1)).unwrap_err();
    assert!(
        matches!(diff_err, SnapshotError::CorruptObject(_, _)),
        "expected CorruptObject on diff_turn, got {diff_err:?}"
    );
    let undo_err = store.stage_undo(Some(1)).unwrap_err();
    assert!(
        matches!(undo_err, SnapshotError::CorruptObject(_, _)),
        "expected CorruptObject on stage_undo, got {undo_err:?}"
    );
    // Pre-flight verification must prevent half-applied restores: a.txt stays at v2.
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "a-v2\n");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "b-v2\n");
}

#[test]
fn tampered_manifest_tree_id_traversal_and_tree_digest_mismatch_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::write(ws.join("app.txt"), "v1\n").unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-tree".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    fs::write(ws.join("app.txt"), "v2\n").unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    // 1. Tamper with stored tree JSON so its content no longer matches its content-addressed id.
    let tree_path = ws
        .join(".bee/snapshots/snap-tree/trees")
        .join(format!("{}.json", pre.id));
    let mut tree_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&tree_path).unwrap()).unwrap();
    tree_json["files"]["app.txt"]["mode"] = json!(0o777);
    fs::write(&tree_path, serde_json::to_vec(&tree_json).unwrap()).unwrap();

    let err = store.stage_undo(Some(1)).unwrap_err();
    assert!(
        matches!(err, SnapshotError::CorruptObject(_, _)),
        "expected CorruptObject on tampered tree, got {err:?}"
    );

    // 2. Tamper with session.json to inject a `../` path traversal in `pre_tree`.
    let manifest_path = ws.join(".bee/snapshots/snap-tree/session.json");
    let mut manifest_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest_json["turns"][0]["pre_tree"] = json!("../../../../etc/passwd");
    fs::write(&manifest_path, serde_json::to_vec(&manifest_json).unwrap()).unwrap();

    let err = SnapshotStore::open(ws.clone(), "snap-tree".into()).unwrap_err();
    assert!(
        matches!(err, SnapshotError::CorruptObject(_, _)),
        "expected CorruptObject on traversal tree id in manifest, got {err:?}"
    );
}

#[cfg(unix)]
#[test]
fn store_open_and_capture_refuse_symlinked_store_dirs_and_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. Symlinked `.bee/snapshots` must be refused on open without creating outside directories.
    fs::create_dir_all(ws.join(".bee")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join(".bee/snapshots")).unwrap();
    let err = SnapshotStore::open(ws.clone(), "snap-dir-sym".into()).unwrap_err();
    assert!(
        matches!(err, SnapshotError::SymlinkEscape(_)),
        "expected SymlinkEscape for symlinked .bee/snapshots, got {err:?}"
    );
    assert!(!outside.join("snap-dir-sym").exists());

    // 2. Pre-planted symlink at target blob path must be refused during capture_tree.
    fs::remove_file(ws.join(".bee/snapshots")).unwrap();
    let payload = b"hello-world\n";
    let digest = bee::snapshot::sha256_hex(payload);
    fs::write(ws.join("hello.txt"), payload).unwrap();
    let secret = outside.join("do-not-clobber.txt");
    fs::write(&secret, "KEEP-ME\n").unwrap();

    let store = SnapshotStore::open(ws.clone(), "snap-preplant".into()).unwrap();
    let bucket_dir = ws
        .join(".bee/snapshots/snap-preplant/objects")
        .join(&digest[..2]);
    fs::create_dir_all(&bucket_dir).unwrap();
    std::os::unix::fs::symlink(&secret, bucket_dir.join(&digest)).unwrap();

    let err = store.capture_tree().unwrap_err();
    assert!(
        matches!(err, SnapshotError::SymlinkEscape(_)),
        "expected SymlinkEscape on pre-planted blob symlink, got {err:?}"
    );
    assert_eq!(fs::read_to_string(&secret).unwrap(), "KEEP-ME\n");
}

#[cfg(unix)]
#[test]
fn undo_deletion_refuses_symlinked_parent_directory() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("victim.txt"), "MUST-SURVIVE\n").unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-del-sym".into()).unwrap();
    let pre = store.capture_tree().unwrap();

    fs::create_dir_all(ws.join("nested/dir")).unwrap();
    fs::write(ws.join("nested/dir/victim.txt"), "created\n").unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    // Replace `nested/dir` with a symlink pointing outside the workspace before `/undo`.
    fs::remove_dir_all(ws.join("nested/dir")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("nested/dir")).unwrap();

    let err = store.stage_undo(Some(1)).unwrap_err();
    assert!(
        matches!(err, SnapshotError::SymlinkEscape(_)),
        "expected SymlinkEscape when deleting under symlinked parent, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(outside.join("victim.txt")).unwrap(),
        "MUST-SURVIVE\n"
    );
}

#[cfg(unix)]
#[test]
fn nested_git_readonly_modes_and_concurrent_captures_are_safe() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::create_dir_all(ws.join("vendor/subrepo/.git")).unwrap();
    fs::write(
        ws.join("vendor/subrepo/.git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join(".bee/siem")).unwrap();
    fs::write(ws.join(".bee/siem/obs.sqlite"), "siem-db").unwrap();

    let ro = ws.join("readonly.txt");
    fs::write(&ro, "readonly-v1\n").unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o444)).unwrap();

    let mut store = SnapshotStore::open(ws.clone(), "snap-conc".into()).unwrap();
    let pre = store.capture_tree().unwrap();
    assert!(!pre.files.contains_key("vendor/subrepo/.git/HEAD"));
    assert!(!pre.files.contains_key(".bee/siem/obs.sqlite"));
    assert_eq!(pre.files["readonly.txt"].mode, 0o444);

    // Concurrent CaptureHandle::capture_tree calls must never collide on temp files.
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let h = store.capture_handle();
            std::thread::spawn(move || h.capture_tree().unwrap().id)
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), pre.id);
    }

    // Mutate readonly file and nested .git/HEAD, then undo.
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&ro, "readonly-v2\n").unwrap();
    fs::write(ws.join("vendor/subrepo/.git/HEAD"), "ref: refs/heads/dev\n").unwrap();
    let post = store.capture_tree().unwrap();
    store.record_turn(0, &pre, &post).unwrap();

    store.stage_undo(Some(1)).unwrap();
    assert_eq!(fs::read_to_string(&ro).unwrap(), "readonly-v1\n");
    assert_eq!(
        fs::metadata(&ro).unwrap().permissions().mode() & 0o777,
        0o444
    );
    // Nested .git/HEAD must remain untouched by undo.
    assert_eq!(
        fs::read_to_string(ws.join("vendor/subrepo/.git/HEAD")).unwrap(),
        "ref: refs/heads/dev\n"
    );
}

#[cfg(unix)]
#[test]
fn capture_tree_skips_fifo_without_blocking() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().to_path_buf();
    fs::write(ws.join("normal.txt"), "hello\n").unwrap();

    let fifo_path = ws.join("trap.fifo");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_fifo` is a valid NUL-terminated path for creating a test FIFO.
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let store = SnapshotStore::open(ws, "snap-fifo".into()).unwrap();
    let tree = store.capture_tree().unwrap();
    assert!(tree.files.contains_key("normal.txt"));
    assert!(!tree.files.contains_key("trap.fifo"));
}
