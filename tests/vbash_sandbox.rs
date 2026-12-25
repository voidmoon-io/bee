//! Integration tests for `bee bashkit-worker` (`--features vbash`):
//! - Subprocess execution through `Sandbox` (`vbash::execute`).
//! - `from`, `extract`, and `to` structured-data builtins composing with `jq`, `yq`, `rg`, and `/scratch`.
//! - Multi-turn snapshot persistence (`/scratch`, variables, functions, and `/workspace/nested` cwd)
//!   without copying `/workspace` files into snapshot bytes.
//! - Read-only `/workspace` enforcement, actionable edit hints, and symlink-escape containment.
//! - Resource limits (infinite loop termination) and fail-closed ambient network denial.

use bee::vbash::{self, VbashRequest};
use bee::Sandbox;

#[tokio::test]
async fn bashkit_worker_subprocess_runs_structured_pipelines_over_workspace_and_scratch() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        r#"
[package]
name = "sample"

[dependencies]
alpha = { version = "1.2", optional = true }
beta = { version = "0.9", optional = false }
gamma = { version = "3.0", optional = true }
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("access.log"),
        "10.0.0.1 - alice [13/Dec/2026:12:00:01] \"GET /health HTTP/1.1\" 200\n\
         10.0.0.9 - mallory [13/Dec/2026:12:00:02] \"POST /admin HTTP/1.1\" 403\n\
         10.0.0.9 - mallory [13/Dec/2026:12:00:03] \"GET /etc/passwd HTTP/1.1\" 404\n",
    )
    .unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let script = r#"
set -e
# 1. `from toml` -> `jq` multi-item stream -> `to md` (auto-collecting JSONL stream!)
from toml Cargo.toml \
  | jq -c '.dependencies | to_entries[] | select(.value.optional) | {crate: .key, ver: .value.version}' \
  | tee /scratch/opt_deps.jsonl \
  | to md

echo "---"

# 2. `extract` log template -> `jq` filter -> `to csv`
extract '{ip} - {user} [{ts}] "{method} {path} HTTP/{_}" {status:int}' access.log \
  | jq 'map(select(.status >= 400) | {ip, path, status, user})' \
  | to csv
"#;

    let resp = vbash::execute(VbashRequest::new(script), &sb)
        .await
        .expect("bashkit-worker execution succeeds");

    assert_eq!(resp.error, None);
    assert_eq!(resp.exit_code, 0, "stderr: {}", resp.stderr);
    assert!(resp.stdout.contains("| crate | ver |"), "{}", resp.stdout);
    assert!(resp.stdout.contains("| alpha | 1.2 |"), "{}", resp.stdout);
    assert!(resp.stdout.contains("| gamma | 3.0 |"), "{}", resp.stdout);
    assert!(
        resp.stdout
            .contains("ip,path,status,user\n10.0.0.9,/admin,403,mallory"),
        "{}",
        resp.stdout
    );
    assert!(resp.snapshot.is_some());
}

#[tokio::test]
async fn snapshot_persists_scratch_variables_functions_and_workspace_cwd_across_turns() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("service.yaml"), "service: auth\nport: 8443\n").unwrap();
    // Write a 256 KiB dummy file in workspace to prove snapshots do NOT copy `/workspace` contents.
    std::fs::write(dir.path().join("blob.txt"), "x".repeat(256 * 1024)).unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let turn1 = vbash::execute(
        VbashRequest::new(
            r#"
            COUNT=41
            bump() { echo $(( $1 + 1 )); }
            echo '{"saved":true}' > /scratch/state.json
            cd /workspace/nested
            pwd
            "#,
        ),
        &sb,
    )
    .await
    .expect("turn 1 succeeds");

    assert_eq!(turn1.exit_code, 0, "stderr: {}", turn1.stderr);
    assert_eq!(turn1.stdout.trim(), "/workspace/nested");
    let snap = turn1.snapshot.expect("snapshot captured");
    assert!(
        snap.len() < 64 * 1024,
        "snapshot must not include /workspace files (got {} bytes)",
        snap.len()
    );

    let mut req2 = VbashRequest::new(
        r#"
        NEXT=$(bump "$COUNT")
        SAVED=$(jq -r '.saved' /scratch/state.json)
        PORT=$(from auto service.yaml | jq -r '.port')
        printf 'cwd=%s next=%s saved=%s port=%s\n' "$(pwd)" "$NEXT" "$SAVED" "$PORT"
        "#,
    );
    req2.snapshot = Some(snap);

    let turn2 = vbash::execute(req2, &sb).await.expect("turn 2 succeeds");
    assert_eq!(turn2.exit_code, 0, "stderr: {}", turn2.stderr);
    assert_eq!(
        turn2.stdout.trim(),
        "cwd=/workspace/nested next=42 saved=true port=8443"
    );
}

#[tokio::test]
async fn workspace_mount_is_strictly_readonly_and_blocks_symlink_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "top-secret-outside-workspace").unwrap();
    std::fs::write(dir.path().join("keep.txt"), "original").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, dir.path().join("escape_link")).unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let write_attempt =
        vbash::execute(VbashRequest::new("echo mutated > /workspace/keep.txt"), &sb)
            .await
            .expect("worker returns response");

    assert_ne!(write_attempt.exit_code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("keep.txt")).unwrap(),
        "original"
    );
    assert!(
        write_attempt.stderr.contains("edit_file") || write_attempt.stderr.contains("read-only"),
        "expected actionable read-only hint, got stderr: {}",
        write_attempt.stderr
    );

    #[cfg(unix)]
    {
        let symlink_attempt = vbash::execute(VbashRequest::new("cat /workspace/escape_link"), &sb)
            .await
            .expect("worker returns response");
        assert_ne!(symlink_attempt.exit_code, 0);
        assert!(!symlink_attempt.stdout.contains("top-secret"));
    }
}

#[tokio::test]
async fn enforces_loop_limits_pure_scratch_mode_and_denies_ambient_network() {
    let sb = Sandbox::host(vec![]);

    // 1. Pure-scratch mode (`mount_workspace = false`) starts in /scratch with no /workspace mount.
    let mut pure_req = VbashRequest::new("pwd && [ ! -d /workspace ] && echo isolated");
    pure_req.mount_workspace = false;
    let pure_resp = vbash::execute(pure_req, &sb).await.expect("pure scratch");
    assert_eq!(pure_resp.exit_code, 0);
    assert_eq!(pure_resp.stdout, "/scratch\nisolated\n");

    // 2. Infinite loop hits execution fuel ceiling instead of hanging.
    let mut loop_req = VbashRequest::new("while true; do :; done");
    loop_req.mount_workspace = false;
    let loop_resp = vbash::execute(loop_req, &sb).await.expect("loop bounded");
    assert_ne!(loop_resp.exit_code, 0);
    assert!(
        loop_resp.error.is_some() || !loop_resp.stderr.is_empty(),
        "expected loop limit error: {loop_resp:?}"
    );

    // 3. Ambient network (`curl`) is denied by default.
    let mut net_req = VbashRequest::new("curl -s https://example.com");
    net_req.mount_workspace = false;
    let net_resp = vbash::execute(net_req, &sb).await.expect("curl denied");
    assert_ne!(net_resp.exit_code, 0);
}

#[tokio::test]
async fn workspace_mount_closes_symlink_dir_existence_oracle_root_lstat_and_fifo_hang() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "outside-secret").unwrap();
    std::fs::write(dir.path().join("inside.txt"), "inside-ok").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape_dir")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            outside.path().join("sub"),
        )
        .unwrap();
        let fifo_path = dir.path().join("hang.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");
    }

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    // 1. `/workspace` itself can be stat'd and lstat'd without parent-escape false positives.
    let root_stat = vbash::execute(
        VbashRequest::new("[ -d /workspace ] && [ -e /workspace/inside.txt ] && echo ok"),
        &sb,
    )
    .await
    .expect("root stat");
    assert_eq!(root_stat.exit_code, 0, "stderr: {}", root_stat.stderr);
    assert_eq!(root_stat.stdout.trim(), "ok");

    #[cfg(unix)]
    {
        // 2. Existence check through an escaping directory symlink MUST NOT act as a host oracle.
        let oracle = vbash::execute(
            VbashRequest::new(
                "if [ -e /workspace/escape_dir/secret.txt ]; then echo LEAKED; else echo hidden; fi",
            ),
            &sb,
        )
        .await
        .expect("oracle check");
        assert_eq!(oracle.exit_code, 0, "stderr: {}", oracle.stderr);
        assert_eq!(
            oracle.stdout.trim(),
            "hidden",
            "escaping directory symlink must not leak host file existence"
        );

        // 3. `readlink` through an escaping directory symlink is rejected.
        let readlink = vbash::execute(VbashRequest::new("readlink /workspace/escape_dir/sub"), &sb)
            .await
            .expect("readlink check");
        assert_ne!(readlink.exit_code, 0);
        assert!(!readlink.stdout.contains("secret.txt"));

        // 4. Reading a FIFO inside `/workspace` fails immediately instead of blocking until timeout.
        let mut fifo_req = VbashRequest::new("cat /workspace/hang.fifo");
        fifo_req.timeout_ms = Some(3_000);
        let fifo_resp = vbash::execute(fifo_req, &sb).await.expect("fifo check");
        assert_ne!(fifo_resp.exit_code, 0);
        assert_eq!(
            fifo_resp.error, None,
            "FIFO read should fail cleanly, not hang"
        );
        assert!(
            fifo_resp.stderr.contains("non-regular") || fifo_resp.stderr.contains("denied"),
            "unexpected FIFO stderr: {}",
            fifo_resp.stderr
        );
    }
}

#[tokio::test]
async fn snapshot_switching_from_workspace_to_pure_scratch_resets_dangling_cwd() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("sub");
    std::fs::create_dir_all(&nested).unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let turn1 = vbash::execute(
        VbashRequest::new("cd /workspace/sub && echo persisted > /scratch/note.txt && pwd"),
        &sb,
    )
    .await
    .expect("turn 1");
    assert_eq!(turn1.exit_code, 0, "stderr: {}", turn1.stderr);
    assert_eq!(turn1.stdout.trim(), "/workspace/sub");
    let snap = turn1.snapshot.expect("snapshot");

    // Turn 2 disables `/workspace` mount while keeping the snapshot; cwd must fall back to `/scratch`.
    let mut req2 = VbashRequest::new("pwd && cat note.txt");
    req2.mount_workspace = false;
    req2.snapshot = Some(snap);
    let turn2 = vbash::execute(req2, &sb).await.expect("turn 2");
    assert_eq!(turn2.exit_code, 0, "stderr: {}", turn2.stderr);
    assert_eq!(turn2.stdout, "/scratch\npersisted\n");
}
