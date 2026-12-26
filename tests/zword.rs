//! End-to-end CLI tests for `bee zword` (`setup`, `status`, `policy`) and `policies/zword.toml`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn bee_cmd(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap()
}

fn make_fake_binary(dir: &Path, name: &str, version: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\necho '{version}'\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[test]
fn zword_setup_status_and_policy_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_mcp = make_fake_binary(&bin_dir, "zword-mcp", "zword-mcp 0.2.6");
    let fake_cli = make_fake_binary(&bin_dir, "zword", "zword 0.2.6");
    let store = tmp.path().join("store");
    let samples = tmp.path().join("samples");
    let mcp_config = tmp.path().join("mcp.toml");
    let policy_out = tmp.path().join("policy-zword.toml");

    // 1. Dry-run writes nothing.
    let dry = bee_cmd(
        tmp.path(),
        &[
            "zword",
            "setup",
            "--binary",
            fake_mcp.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
            "--import-root",
            samples.to_str().unwrap(),
            "--mcp-config",
            mcp_config.to_str().unwrap(),
            "--policy-out",
            policy_out.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(!mcp_config.exists());
    assert!(!policy_out.exists());
    assert!(!store.exists());

    // 2. Real setup creates private store, import root, valid MCP config, and valid policy.
    let setup = bee_cmd(
        tmp.path(),
        &[
            "zword",
            "setup",
            "--binary",
            fake_mcp.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
            "--import-root",
            samples.to_str().unwrap(),
            "--mcp-config",
            mcp_config.to_str().unwrap(),
            "--policy-out",
            policy_out.to_str().unwrap(),
            "--read-project",
        ],
    );
    assert!(
        setup.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );
    assert!(store.is_dir());
    assert!(samples.is_dir());
    assert!(mcp_config.is_file());
    assert!(policy_out.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "store dir must be owner-only (0700)");
    }

    let parsed_mcp = bee::McpPolicy::from_path(&mcp_config).unwrap();
    assert!(parsed_mcp.enabled);
    assert_eq!(parsed_mcp.servers.len(), 1);
    let srv = &parsed_mcp.servers[0];
    assert_eq!(srv.name, "zword");
    assert_eq!(srv.tool_timeout_secs, Some(120));
    assert!(srv.args.contains(&"--no-local-session".to_string()));
    assert!(srv.args.contains(&"--tools".to_string()));
    assert!(srv.args.contains(&"compact".to_string()));

    // 3. Generated policy passes `bee validate --policy`.
    let validate = bee_cmd(
        tmp.path(),
        &["validate", "--policy", policy_out.to_str().unwrap()],
    );
    assert!(
        validate.status.success(),
        "generated policy failed validation:\n{}\n{}",
        String::from_utf8_lossy(&validate.stdout),
        String::from_utf8_lossy(&validate.stderr)
    );

    // 4. `bee zword status --json` reports the configured server, binary version, and inode pin.
    let status = bee_cmd(
        tmp.path(),
        &[
            "zword",
            "status",
            "--mcp-config",
            mcp_config.to_str().unwrap(),
            "--cli-binary",
            fake_cli.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let v: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(v["zword_mcp"]["found"], true);
    assert_eq!(v["zword_mcp"]["version"], "zword-mcp 0.2.6");
    assert_eq!(v["zword_cli"]["found"], true);
    assert_eq!(v["zword_cli"]["version"], "zword 0.2.6");
    assert_eq!(v["configured"]["server_name"], "zword");
    assert_eq!(v["configured"]["transport"], "stdio");
    assert_eq!(v["configured"]["tools_catalog"], "compact");
    assert_eq!(v["configured"]["tool_timeout_secs"], 120);
    assert_eq!(v["configured"]["store_exists"], true);

    // 5. `bee zword policy --include-cli` emits a valid policy pinning both binaries.
    let pol_out = bee_cmd(
        tmp.path(),
        &[
            "zword",
            "policy",
            "--mcp-config",
            mcp_config.to_str().unwrap(),
            "--cli-binary",
            fake_cli.to_str().unwrap(),
            "--include-cli",
        ],
    );
    assert!(
        pol_out.status.success(),
        "policy failed: {}",
        String::from_utf8_lossy(&pol_out.stderr)
    );
    let pol_text = String::from_utf8_lossy(&pol_out.stdout);
    let pol = bee_core::Policy::from_toml(&pol_text).unwrap();
    assert!(pol.network.allow.is_empty());
    assert_eq!(pol.exec.allow.len(), 2);
    assert!(pol.exec.allow.iter().all(|e| e.starts_with('!')));
}

#[test]
fn zword_setup_http_mode_configures_loopback_domain_and_token_env() {
    let tmp = tempfile::tempdir().unwrap();
    let mcp_config = tmp.path().join("mcp.toml");

    let out = bee_cmd(
        tmp.path(),
        &[
            "zword",
            "setup",
            "--http",
            "http://127.0.0.1:8765/mcp",
            "--token-env",
            "ZWORD_MCP_HTTP_TOKEN",
            "--codemode",
            "--mcp-config",
            mcp_config.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "http setup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pol = bee::McpPolicy::from_path(&mcp_config).unwrap();
    assert!(pol.enabled);
    assert!(pol.allow_url("http://127.0.0.1:8765/mcp").is_ok());
    assert!(pol.allow_url("https://evil.example/mcp").is_err());
    assert_eq!(pol.servers.len(), 1);
    assert!(pol.servers[0].codemode);
    assert_eq!(
        pol.servers[0].token_env.as_deref(),
        Some("ZWORD_MCP_HTTP_TOKEN")
    );
}

#[test]
fn shipped_zword_starter_policy_parses_cleanly() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/zword.toml");
    let text = fs::read_to_string(&path).unwrap();
    let pol = bee_core::Policy::from_toml(&text).unwrap();
    assert_eq!(pol.name, "zword");
    assert!(pol.network.allow.is_empty());
    assert_eq!(pol.exec.allow, vec!["zword-mcp"]);
}
