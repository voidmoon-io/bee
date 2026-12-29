//! US8 integration tests for the stdio MCP path (004-mcp-client, T013–T015, T020).
//!
//! These drive a **real** stdio MCP server (`@modelcontextprotocol/server-filesystem`) so they
//! require Node + that package on PATH; they are `#[ignore]` by default and run explicitly:
//!   MCP_FS_BIN=$(which mcp-server-filesystem) \
//!     cargo test --features mcp --test mcp_stdio -- --ignored --nocapture
//!
//! The kernel-denial assertion (SC-020) additionally needs `--features enforce,mcp` on a BPF-LSM VM.

use bee::mcp::config::{McpServerConfig, McpTransport};
use bee::mcp::McpBridge;
use bee::sandbox::Sandbox;
use bee::tools::ToolRegistry;
use bee::McpPolicy;

fn fs_bin() -> String {
    std::env::var("MCP_FS_BIN").unwrap_or_else(|_| "mcp-server-filesystem".into())
}

fn fs_server(root: &str, denied: Option<Vec<String>>) -> McpServerConfig {
    McpServerConfig {
        name: "fs".into(),
        transport: McpTransport::Stdio,
        command: Some(fs_bin()),
        args: vec![root.to_string()],
        env: Default::default(),
        url: None,
        token_env: None,
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: denied,
        codemode: false,
        tool_timeout_secs: None,
    }
}

fn policy(server: McpServerConfig) -> McpPolicy {
    McpPolicy {
        enabled: true,
        servers: vec![server],
        ..Default::default()
    }
}

fn workspace(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("bee-mcp-smoke-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
#[ignore = "needs Node + @modelcontextprotocol/server-filesystem on PATH (MCP_FS_BIN)"]
async fn connect_lists_and_calls() {
    let dir = workspace("list");
    std::fs::write(dir.join("hello.txt"), "hi from mcp").unwrap();

    let sandbox = Sandbox::host(vec![]);
    let bridge = McpBridge::connect(
        policy(fs_server(&dir.display().to_string(), None)),
        &sandbox,
    )
    .await;

    // Surface the server's status/tools so a connection failure is legible.
    for (name, srv) in bridge.servers() {
        eprintln!(
            "server {name}: {} ({} tools)",
            srv.status().label(),
            srv.tool_count()
        );
    }

    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    let names: Vec<String> = reg.schemas().into_iter().map(|s| s.name).collect();
    eprintln!("REGISTERED MCP TOOLS: {names:?}");

    assert!(
        names.iter().any(|n| n.starts_with("mcp__fs__")),
        "expected mcp__fs__* tools; got {names:?}"
    );
    assert!(names.iter().any(|n| n == "mcp__fs__read_text_file"));
    bridge.teardown();
}

/// T015: a real MCP tool call round-trips through the proxy and returns the file content.
#[tokio::test]
#[ignore = "needs Node + @modelcontextprotocol/server-filesystem on PATH (MCP_FS_BIN)"]
async fn call_read_returns_content() {
    let dir = workspace("read");
    let file = dir.join("hello.txt");
    std::fs::write(&file, "hi from mcp").unwrap();

    let sandbox = Sandbox::host(vec![]);
    let bridge = McpBridge::connect(
        policy(fs_server(&dir.display().to_string(), None)),
        &sandbox,
    )
    .await;
    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);

    let call = bee::ToolCall {
        id: "c1".into(),
        name: "mcp__fs__read_text_file".into(),
        arguments: serde_json::json!({ "path": file.display().to_string() }),
        signature: None,
    };
    let result = reg.execute(&call, &sandbox).await;
    eprintln!(
        "read result: is_error={} content={:?}",
        result.is_error, result.content
    );
    assert!(!result.is_error, "read failed: {}", result.content);
    assert!(
        result.content.contains("hi from mcp"),
        "unexpected content: {}",
        result.content
    );
    bridge.teardown();
}

/// T031 / FR-043: a `tools/list_changed` notification re-fetches the tool list and the loop's
/// refresh hook surfaces the new tool. Uses the notifying fixture server (grows `alpha` → `alpha`+
/// `beta`), driving the exact refresh the agent loop runs each turn.
#[tokio::test]
#[ignore = "needs Node (tests/fixtures/notify_server.mjs)"]
async fn tools_list_changed_refreshes_registry() {
    use std::time::Duration;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/notify_server.mjs"
    );
    let cfg = McpServerConfig {
        name: "nf".into(),
        transport: McpTransport::Stdio,
        command: Some("node".into()),
        args: vec![script.into()],
        env: Default::default(),
        url: None,
        token_env: None,
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: false,
        tool_timeout_secs: None,
    };
    let sandbox = Sandbox::host(vec![]);
    let bridge = McpBridge::connect(policy(cfg), &sandbox).await;

    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    let names0: Vec<String> = reg.schemas().into_iter().map(|s| s.name).collect();
    assert!(
        names0.iter().any(|n| n == "mcp__nf__alpha"),
        "initial set: {names0:?}"
    );
    assert!(
        !names0.iter().any(|n| n == "mcp__nf__beta"),
        "beta should not be present yet"
    );

    // The loop's per-turn refresh: poll for the notification, then re-register (as run_loop does).
    let mut refreshed = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if bridge.take_dirty() {
            reg.remove_mcp_tools();
            bridge.register_into(&mut reg);
            refreshed = true;
            break;
        }
    }
    assert!(refreshed, "no tools/list_changed observed within budget");

    let names1: Vec<String> = reg.schemas().into_iter().map(|s| s.name).collect();
    assert!(
        names1.iter().any(|n| n == "mcp__nf__beta"),
        "beta should appear after refresh: {names1:?}"
    );
    bridge.teardown();
}

/// T014: `denied_tools` removes a tool from the model-facing schema (FR-039).
#[tokio::test]
#[ignore = "needs Node + @modelcontextprotocol/server-filesystem on PATH (MCP_FS_BIN)"]
async fn denied_tools_are_hidden() {
    let dir = workspace("deny");
    let sandbox = Sandbox::host(vec![]);
    let server = fs_server(&dir.display().to_string(), Some(vec!["write_file".into()]));
    let bridge = McpBridge::connect(policy(server), &sandbox).await;
    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    let names: Vec<String> = reg.schemas().into_iter().map(|s| s.name).collect();

    assert!(
        names.iter().any(|n| n == "mcp__fs__read_text_file"),
        "read tool should remain"
    );
    assert!(
        !names.iter().any(|n| n == "mcp__fs__write_file"),
        "denied write_file must not appear: {names:?}"
    );
    bridge.teardown();
}

// ── 019-http-intercept T042: an MCP stdio server is its own attributed caller ────────────────────
//
// Runs on the host tier (advisory proxy, no Node needed): the "server" is a shell that records its
// environment and makes one request through the proxy, then exits. It never completes an MCP
// handshake — the assertions are about what it was spawned with and how its traffic was recorded.
#[cfg(all(feature = "intercept", feature = "test-support"))]
use crate::harness;
#[cfg(all(feature = "intercept", feature = "test-support"))]
use crate::vuln_target;

#[cfg(all(feature = "intercept", feature = "test-support"))]
mod http_attribution {
    use super::*;

    #[tokio::test]
    async fn an_mcp_server_gets_an_mcp_credential_and_its_traffic_is_attributed() {
        let (http, _, _fx) = vuln_target::start_with(false);
        let s = harness::Session::start(
            harness::scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
            &[],
            &[],
        )
        .await;
        let out = s.dir.path().join("mcp-env.txt");
        let script = format!(
            "env | grep -i _proxy > {out}; curl -sS -o /dev/null http://127.0.0.1:{port}/search?q=mcp; exit 0",
            out = out.display(),
            port = http.port()
        );
        let server = McpServerConfig {
            tool_timeout_secs: None,
            name: "probe".into(),
            transport: McpTransport::Stdio,
            command: Some("sh".into()),
            args: vec!["-c".into(), script],
            env: Default::default(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
        };
        // The handshake fails (the shell is no MCP server); the bridge reports that and moves on.
        let _bridge = McpBridge::connect(policy(server), &s.session.sandbox).await;

        let env = std::fs::read_to_string(&out).expect("the server ran");
        let line = env
            .lines()
            .find(|l| l.starts_with("HTTP_PROXY="))
            .unwrap_or_else(|| panic!("{env}"));
        assert!(line.starts_with("HTTP_PROXY=http://mcp%3Aprobe:"), "{line}");

        let mut attributed = 0;
        for _ in 0..100 {
            attributed = s.icpt.with_store(|st| {
                st.conn()
                    .query_row(
                        "SELECT COUNT(*) FROM exchanges WHERE call_id = 'mcp:probe'",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap()
            });
            if attributed > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            attributed, 1,
            "the server's request is recorded under mcp:probe"
        );
    }
}

/// 024 FR-027: the builder hands each connected stdio server's own process to the sandbox, so its
/// kernel events can be told from a tool call's. Host tier: the fixture server needs only Node.
#[tokio::test]
async fn the_builder_registers_each_servers_process_with_the_sandbox() {
    use bee::operator::{NullOutput, Operator};
    use bee::session::{build, Enforcement, EntryPoint, SessionSpec};

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/notify_server.mjs"
    );
    let cfg = McpServerConfig {
        name: "nf".into(),
        transport: McpTransport::Stdio,
        command: Some("node".into()),
        args: vec![script.into()],
        env: Default::default(),
        url: None,
        token_env: None,
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: false,
        tool_timeout_secs: None,
    };
    let spec = SessionSpec {
        entry: EntryPoint::Headless,
        label: "mcp-wiring".into(),
        policy: None,
        ceiling: None,
        enforcement: Enforcement::Host,
        tools: Vec::new(),
        ctf_flag: None,
        skill_roots: Vec::new(),
        mcp: policy(cfg),
        security: Default::default(),
        workdir: std::env::temp_dir(),
        system_prompt: "test".into(),
        project_guidance: false,
        strip_env: Vec::new(),
        siem: Default::default(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        lease_turns: None,
        operator: Operator::autonomous(std::sync::Arc::new(NullOutput)),
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks: Default::default(),
    };
    let mut session = build(spec, &|_| {}).await.expect("builds");
    let bridge = session.mcp.clone().expect("an MCP bridge");
    let tgids = bridge.server_tgids();
    let registered = session.sandbox.mcp_servers();
    session.shutdown().await.unwrap();

    assert_eq!(
        tgids.len(),
        1,
        "the fixture connects (needs `node` on PATH)"
    );
    assert_eq!(tgids[0].0, "nf");
    assert_eq!(
        registered, tgids,
        "the builder registers what the bridge reports"
    );
}

/// Offline POSIX `/bin/sh` stdio MCP server advertising `resources`: verifies resource listing,
/// resource reading, `Provenance::Remote` untrusted framing, and `server_tgids` without Node.
#[tokio::test]
async fn stdio_server_with_resources_lists_and_reads_resources() {
    let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"id":'*)
      rest=${line#*'"id":'}
      rest=${rest#' '}
      id=${rest%%[!0-9]*}
      ;;
    *) continue ;;
  esac
  case "$line" in
    *'"method":"initialize"'*|*'"method": "initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"sh-mcp","version":"1.0.0"}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*|*'"method": "tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_ok","description":"ok","inputSchema":{"type":"object","properties":{}}}]}}\n' "$id"
      ;;
    *'"method":"resources/list"'*|*'"method": "resources/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"uri":"memo://hello","name":"Hello Memo","description":"Greeting","mimeType":"text/plain"}]}}\n' "$id"
      ;;
    *'"method":"resources/read"'*|*'"method": "resources/read"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"memo://hello","mimeType":"text/plain","text":"resource payload from stdio"}]}}\n' "$id"
      ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      ;;
  esac
done
"#;
    let cfg = McpServerConfig {
        name: "docs".into(),
        transport: McpTransport::Stdio,
        command: Some("sh".into()),
        args: vec!["-c".into(), script.into()],
        env: Default::default(),
        url: None,
        token_env: None,
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: false,
        tool_timeout_secs: None,
    };
    let mut sandbox = Sandbox::host(vec![]);
    let bridge = McpBridge::connect(policy(cfg), &sandbox).await;
    let tgids = bridge.server_tgids();
    assert_eq!(tgids.len(), 1);
    assert_eq!(tgids[0].0, "docs");
    sandbox.set_mcp_servers(tgids.clone());
    assert_eq!(sandbox.mcp_servers(), tgids);

    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    let names: Vec<String> = reg.schemas().into_iter().map(|s| s.name).collect();
    assert!(
        names.contains(&"mcp__docs__echo_ok".to_string()),
        "{names:?}"
    );
    assert!(
        names.contains(&"mcp__docs__list_resources".to_string()),
        "{names:?}"
    );
    assert!(
        names.contains(&"mcp__docs__read_resource".to_string()),
        "{names:?}"
    );

    let list_res = reg
        .execute(
            &bee::ToolCall {
                id: "r1".into(),
                name: "mcp__docs__list_resources".into(),
                arguments: serde_json::json!({}),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!list_res.is_error, "{}", list_res.content);
    assert!(list_res.content.contains("memo://hello"));
    assert_eq!(
        list_res.provenance,
        bee::tools::Provenance::Remote {
            source: "mcp:docs".into()
        }
    );

    let read_res = reg
        .execute(
            &bee::ToolCall {
                id: "r2".into(),
                name: "mcp__docs__read_resource".into(),
                arguments: serde_json::json!({ "uri": "memo://hello" }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!read_res.is_error, "{}", read_res.content);
    assert_eq!(read_res.content, "resource payload from stdio");
    assert_eq!(
        read_res.provenance,
        bee::tools::Provenance::Remote {
            source: "mcp:docs".into()
        }
    );

    bridge.teardown();
}
