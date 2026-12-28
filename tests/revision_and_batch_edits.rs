//! End-to-end integration tests for Phase 5: revision-gated file edits (`FileObservationCache`
//! + in-worker SHA-256 guards) and staged multi-file atomic `edit_batch` with reverse rollback.

use std::sync::Arc;

use bee::fileops::sha256_hex;
use bee::provider::ToolCall;
use bee::sandbox::Sandbox;
use bee::tools::{ToolDeps, ToolRegistry};
use serde_json::{json, Value};

fn registry() -> ToolRegistry {
    let mut reg = ToolRegistry::with_deps(Arc::new(ToolDeps::default()));
    for name in [
        "read_file",
        "edit_file",
        "edit_batch",
        "write_file",
        "ensure_line",
    ] {
        reg.register(name).unwrap();
    }
    reg
}

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: format!("tc-{name}"),
        name: name.into(),
        arguments,
        signature: None,
    }
}

#[tokio::test]
async fn read_file_records_sha256_and_edit_file_rejects_stale_external_modification() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("target.txt");
    let initial = "line1: keep\nline2: target_token\n";
    std::fs::write(&path, initial).unwrap();
    let path_str = path.to_str().unwrap();

    let reg = registry();
    let sandbox = Sandbox::host(Vec::new());

    // 1. Read observes the initial SHA-256 digest in ToolDeps::file_observations.
    let read_res = reg
        .execute(&call("read_file", json!({ "path": path_str })), &sandbox)
        .await;
    assert!(!read_res.is_error, "{}", read_res.content);
    let expected_sha = sha256_hex(initial.as_bytes());
    assert_eq!(
        read_res.data.as_ref().unwrap()["sha256"],
        Value::String(expected_sha.clone())
    );

    // 2. External modification alters line 1 while leaving `target_token` intact.
    let modified = "line1: EXTERNAL_CHANGE\nline2: target_token\n";
    std::fs::write(&path, modified).unwrap();

    // 3. `edit_file` automatically attaches the last observed digest and refuses the stale edit!
    let stale = reg
        .execute(
            &call(
                "edit_file",
                json!({
                    "path": path_str,
                    "old_string": "target_token",
                    "new_string": "updated_token"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(stale.is_error, "stale edit must be rejected");
    assert!(
        stale.content.contains("stale revision"),
        "expected stale revision message, got: {}",
        stale.content
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        modified,
        "stale edit must not touch disk"
    );

    // 4. Re-reading refreshes the observed digest; consecutive edits succeed smoothly.
    let reread = reg
        .execute(&call("read_file", json!({ "path": path_str })), &sandbox)
        .await;
    assert!(!reread.is_error);

    let edit1 = reg
        .execute(
            &call(
                "edit_file",
                json!({
                    "path": path_str,
                    "old_string": "target_token",
                    "new_string": "updated_token"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!edit1.is_error, "{}", edit1.content);

    // Second edit immediately after first edit succeeds because observation cache refreshed!
    let edit2 = reg
        .execute(
            &call(
                "edit_file",
                json!({
                    "path": path_str,
                    "old_string": "updated_token",
                    "new_string": "final_token"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!edit2.is_error, "{}", edit2.content);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "line1: EXTERNAL_CHANGE\nline2: final_token\n"
    );
}

#[tokio::test]
async fn write_file_and_ensure_line_enforce_explicit_expected_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guarded.txt");
    std::fs::write(&path, "alpha\n").unwrap();
    let path_str = path.to_str().unwrap();

    let reg = registry();
    let sandbox = Sandbox::host(Vec::new());

    let bad_write = reg
        .execute(
            &call(
                "write_file",
                json!({
                    "path": path_str,
                    "content": "beta\n",
                    "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(bad_write.is_error);
    assert!(bad_write.content.contains("stale revision"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "alpha\n");

    let good_sha = sha256_hex(b"alpha\n");
    let good_ensure = reg
        .execute(
            &call(
                "ensure_line",
                json!({
                    "path": path_str,
                    "line": "gamma",
                    "expected_sha256": good_sha
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!good_ensure.is_error, "{}", good_ensure.content);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "alpha\ngamma\n");
}

#[tokio::test]
async fn edit_batch_stages_all_or_nothing_and_refreshes_observations() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    let c = dir.path().join("c.txt");
    std::fs::write(&a, "a = 1\n").unwrap();
    std::fs::write(&b, "b = 1\n").unwrap();
    std::fs::write(&c, "c = 1\n").unwrap();

    let reg = registry();
    let sandbox = Sandbox::host(Vec::new());

    for p in [&a, &b, &c] {
        let r = reg
            .execute(
                &call("read_file", json!({ "path": p.to_str().unwrap() })),
                &sandbox,
            )
            .await;
        assert!(!r.is_error);
    }

    // Batch with invalid `old_string` in `b.txt`: ZERO files may be modified on disk.
    let bad = reg
        .execute(
            &call(
                "edit_batch",
                json!({
                    "edits": [
                        { "path": a.to_str().unwrap(), "old_string": "a = 1", "new_string": "a = 2" },
                        { "path": b.to_str().unwrap(), "old_string": "MISSING", "new_string": "b = 2" },
                        { "path": c.to_str().unwrap(), "old_string": "c = 1", "new_string": "c = 2" }
                    ]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(bad.is_error);
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "a = 1\n");
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "b = 1\n");
    assert_eq!(std::fs::read_to_string(&c).unwrap(), "c = 1\n");

    // Valid batch commits all 3 files and updates observation cache for each file.
    let ok = reg
        .execute(
            &call(
                "edit_batch",
                json!({
                    "edits": [
                        { "path": a.to_str().unwrap(), "old_string": "a = 1", "new_string": "a = 2" },
                        { "path": b.to_str().unwrap(), "old_string": "b = 1", "new_string": "b = 2" },
                        { "path": c.to_str().unwrap(), "old_string": "c = 1", "new_string": "c = 2" }
                    ]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!ok.is_error, "{}", ok.content);
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "a = 2\n");
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "b = 2\n");
    assert_eq!(std::fs::read_to_string(&c).unwrap(), "c = 2\n");
    assert_eq!(
        ok.data.as_ref().unwrap()["files"].as_array().unwrap().len(),
        3
    );

    // Follow-up single edit on `a.txt` succeeds without re-reading (cache refreshed!).
    let follow = reg
        .execute(
            &call(
                "edit_file",
                json!({
                    "path": a.to_str().unwrap(),
                    "old_string": "a = 2",
                    "new_string": "a = 3"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!follow.is_error, "{}", follow.content);
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "a = 3\n");
}

#[cfg(unix)]
#[tokio::test]
async fn edit_batch_rolls_back_in_reverse_order_on_mid_batch_write_failure() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    let c = dir.path().join("c.txt");
    std::fs::write(&a, "a = orig\n").unwrap();
    std::fs::write(&b, "b = orig\n").unwrap();
    std::fs::write(&c, "c = orig\n").unwrap();

    // Make `b.txt` read-only (0444): staging succeeds (readable), commit writes `a.txt` then
    // fails with EACCES on `b.txt`, triggering reverse rollback of `a.txt`!
    std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o444)).unwrap();

    let reg = registry();
    let sandbox = Sandbox::host(Vec::new());
    let res = reg
        .execute(
            &call(
                "edit_batch",
                json!({
                    "edits": [
                        { "path": a.to_str().unwrap(), "old_string": "orig", "new_string": "new" },
                        { "path": b.to_str().unwrap(), "old_string": "orig", "new_string": "new" },
                        { "path": c.to_str().unwrap(), "old_string": "orig", "new_string": "new" }
                    ]
                }),
            ),
            &sandbox,
        )
        .await;

    // Restore permissions before assertions so tempdir always cleans up cleanly.
    let _ = std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o644));

    // Skip assertion only when running as root (uid 0 bypasses 0444 write checks).
    // SAFETY: `geteuid` takes no pointers and is always safe to call.
    if unsafe { libc::geteuid() } != 0 {
        assert!(res.is_error, "expected EACCES failure on read-only b.txt");
        assert!(
            res.content
                .contains("rolled back 1 previously committed file(s)"),
            "expected rollback confirmation, got: {}",
            res.content
        );
        assert_eq!(
            std::fs::read_to_string(&a).unwrap(),
            "a = orig\n",
            "a.txt must be rolled back byte-for-byte after b.txt write failure"
        );
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "b = orig\n");
        assert_eq!(std::fs::read_to_string(&c).unwrap(), "c = orig\n");
    }
}
