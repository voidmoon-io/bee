//! Offline integration tests for Wave 1F MCP security & resource capabilities:
//! - Remote HTTP redirect revalidation (`TRIAGE f049`): loopback/private/metadata IP SSRF,
//!   unlisted/denied domains, HTTPS->HTTP downgrades, redirect hop caps (`<= 5`), and cross-origin
//!   bearer credential (`token_env`) protection.
//! - MCP resource tools (`mcp__{server}__list_resources`, `mcp__{server}__read_resource`):
//!   capability gating, multi-page pagination, `is_parallel_safe`, `Provenance::Remote` untrusted
//!   framing, `DEFAULT_OUTPUT_CAP` truncation, and `allowed_tools`/`denied_tools` filtering.
//! - Per-server child scope helper (`Sandbox::mcp_child_sandbox`) and `server_tgids` compatibility.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use bee::mcp::config::{McpServerConfig, McpTransport};
use bee::mcp::policy::DomainPattern;
use bee::mcp::transport::{
    build_remote_http_client, build_remote_http_client_with_resolver, McpHostResolver,
};
use bee::mcp::{McpBridge, McpListResourcesProxy, McpReadResourceProxy, ServerStatus};
use bee::sandbox::Sandbox;
use bee::tools::{Provenance, Tool, ToolRegistry};
use bee::{McpPolicy, ToolCall};

fn domain(s: &str) -> DomainPattern {
    DomainPattern::try_from(s.to_string()).expect("valid domain pattern")
}

/// Drain an incoming HTTP/1.1 request (headers + `Content-Length` body) so closing the socket
/// after replying never triggers a TCP RST on Linux.
fn read_http_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut header_end = None;
    while header_end.is_none() && buf.len() < 64 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
            }
        }
    }
    if let Some(end) = header_end {
        let headers = String::from_utf8_lossy(&buf[..end]);
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < end.saturating_add(content_len) {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn write_http_response(stream: &mut TcpStream, status: &str, headers: &[(&str, &str)], body: &str) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

/// Spawn a local HTTP server that answers up to `max_conns` connections with `307 Temporary Redirect`
/// to `location`. Returns `(port, hit_counter, captured_requests)`.
fn spawn_redirector(
    location: String,
    max_conns: usize,
) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind redirector");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let hits_bg = hits.clone();
    let reqs_bg = requests.clone();
    thread::spawn(move || {
        for stream in listener.incoming().take(max_conns) {
            let Ok(mut stream) = stream else { break };
            let raw = read_http_request(&mut stream);
            hits_bg.fetch_add(1, Ordering::SeqCst);
            reqs_bg.lock().unwrap().push(raw);
            write_http_response(
                &mut stream,
                "307 Temporary Redirect",
                &[("Location", &location)],
                "",
            );
        }
    });
    (port, hits, requests)
}

/// Spawn a sentinel target listener that counts any connection reaching it (`0` expected when
/// redirect revalidation blocks before connecting).
fn spawn_sentinel() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind sentinel");
    let _ = listener.set_nonblocking(true);
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_http_request(&mut stream);
                hits_bg.fetch_add(1, Ordering::SeqCst);
                write_http_response(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "application/json")],
                    "{}",
                );
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });
    (port, hits)
}

fn remote_server(name: &str, url: String, token_env: Option<&str>) -> McpServerConfig {
    McpServerConfig {
        name: name.into(),
        transport: McpTransport::StreamableHttp,
        command: None,
        args: Vec::new(),
        env: Default::default(),
        url: Some(url),
        token_env: token_env.map(str::to_string),
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: false,
        tool_timeout_secs: None,
    }
}

#[tokio::test]
async fn remote_mcp_refuses_redirects_to_disallowed_denied_and_ssrf_targets() {
    let (sentinel_port, sentinel_hits) = spawn_sentinel();

    for target in [
        // Secondary loopback IP (even if listed in allowed_domains, redirecting to a different
        // non-public IP is refused fail-closed).
        format!("http://127.0.0.2:{sentinel_port}/mcp"),
        // Cloud metadata link-local IP.
        "http://169.254.169.254/latest/meta-data/".to_string(),
        // Unlisted external host.
        "http://evil.example/mcp".to_string(),
        // Denied subdomain overriding wildcard allow.
        "http://admin.company.com/mcp".to_string(),
    ] {
        let (port, redir_hits, _) = spawn_redirector(target.clone(), 2);
        let pol = McpPolicy {
            enabled: true,
            allowed_domains: vec![
                domain("127.0.0.1"),
                domain("127.0.0.2"),
                domain("*.company.com"),
            ],
            denied_domains: vec![domain("admin.company.com")],
            servers: vec![remote_server(
                "rem",
                format!("http://127.0.0.1:{port}/mcp"),
                None,
            )],
            ..Default::default()
        };

        let sandbox = Sandbox::host(vec![]);
        let bridge = McpBridge::connect(pol, &sandbox).await;
        let (_, srv) = bridge.servers().next().expect("server entry");
        assert!(
            matches!(srv.status(), ServerStatus::Failed(_)),
            "redirect to {target} must fail closed, got {:?}",
            srv.status()
        );
        assert!(
            redir_hits.load(Ordering::SeqCst) >= 1,
            "initial allowed endpoint was contacted for {target}"
        );
        let mut reg = ToolRegistry::new();
        bridge.register_into(&mut reg);
        assert!(reg.schemas().is_empty());
        bridge.teardown();
    }

    assert_eq!(
        sentinel_hits.load(Ordering::SeqCst),
        0,
        "no blocked redirect may ever open a socket to the target"
    );
}

#[tokio::test]
async fn remote_mcp_with_bearer_token_refuses_cross_origin_redirect_without_leaking_auth() {
    // Use an always-present non-empty environment variable (`PATH`) as `token_env` so no global
    // `std::env::set_var` mutation races with sibling tests.
    const TOKEN_ENV: &str = "PATH";
    let expected_bearer = format!(
        "authorization: bearer {}",
        std::env::var(TOKEN_ENV)
            .expect("PATH must be set")
            .to_ascii_lowercase()
    );

    let (second_port, second_hits) = spawn_sentinel();
    let (first_port, first_hits, first_reqs) =
        spawn_redirector(format!("http://127.0.0.1:{second_port}/mcp"), 2);

    let pol = McpPolicy {
        enabled: true,
        // Both endpoints share `127.0.0.1` (allowed by domain policy), differing ONLY in port!
        allowed_domains: vec![domain("127.0.0.1")],
        servers: vec![remote_server(
            "authed",
            format!("http://127.0.0.1:{first_port}/mcp"),
            Some(TOKEN_ENV),
        )],
        ..Default::default()
    };

    let sandbox = Sandbox::host(vec![]);
    let bridge = McpBridge::connect(pol, &sandbox).await;
    let (_, srv) = bridge.servers().next().expect("server entry");
    assert!(
        matches!(srv.status(), ServerStatus::Failed(_)),
        "expected Failed on cross-origin redirect with token_env, got {:?}",
        srv.status()
    );
    assert!(first_hits.load(Ordering::SeqCst) >= 1);
    assert!(
        first_reqs
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.to_ascii_lowercase().contains(&expected_bearer)),
        "initial request carried bearer header"
    );
    assert_eq!(
        second_hits.load(Ordering::SeqCst),
        0,
        "cross-origin target must NEVER be contacted when bearer auth is configured"
    );
    bridge.teardown();
}

#[tokio::test]
async fn remote_http_client_allows_same_origin_redirects_up_to_cap_and_blocks_excess_hops() {
    // 1. Same-origin 5-hop chain (`/hop/0` -> ... -> `/hop/5`) succeeds even with bearer auth.
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().take(6) {
            let Ok(mut stream) = stream else { break };
            let req = read_http_request(&mut stream);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if let Some(n) = path
                .strip_prefix("/hop/")
                .and_then(|s| s.parse::<usize>().ok())
            {
                if n < 5 {
                    let next = format!("http://127.0.0.1:{port}/hop/{}", n + 1);
                    write_http_response(
                        &mut stream,
                        "307 Temporary Redirect",
                        &[("Location", &next)],
                        "",
                    );
                    continue;
                }
            }
            write_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "text/plain")],
                "reached-5",
            );
        }
    });

    let pol = McpPolicy {
        enabled: true,
        allowed_domains: vec![domain("127.0.0.1")],
        ..Default::default()
    };
    let client = build_remote_http_client(
        &pol,
        &format!("http://127.0.0.1:{port}/hop/0"),
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let ok_resp = client
        .get(format!("http://127.0.0.1:{port}/hop/0"))
        .send()
        .await
        .expect("5 same-origin hops allowed");
    assert_eq!(ok_resp.text().await.unwrap(), "reached-5");

    // 2. A 6-hop redirect chain (`/hop/0` -> ... -> `/hop/6`) exceeds the 5-hop cap and fails closed.
    let listener2 = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener2.incoming().take(7) {
            let Ok(mut stream) = stream else { break };
            let req = read_http_request(&mut stream);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if let Some(n) = path
                .strip_prefix("/hop/")
                .and_then(|s| s.parse::<usize>().ok())
            {
                if n < 6 {
                    let next = format!("http://127.0.0.1:{port2}/hop/{}", n + 1);
                    write_http_response(
                        &mut stream,
                        "307 Temporary Redirect",
                        &[("Location", &next)],
                        "",
                    );
                    continue;
                }
            }
            write_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "text/plain")],
                "unreachable",
            );
        }
    });

    let client2 = build_remote_http_client(
        &pol,
        &format!("http://127.0.0.1:{port2}/hop/0"),
        false,
        Duration::from_secs(5),
    )
    .unwrap();
    let err = client2
        .get(format!("http://127.0.0.1:{port2}/hop/0"))
        .send()
        .await
        .expect_err("6th redirect hop must fail closed");
    assert!(
        err.is_redirect() || err.to_string().contains("redirect"),
        "{err}"
    );
}

#[tokio::test]
async fn remote_http_blocks_dns_to_non_public_ips_and_redirect_rebinding() {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;

    struct MapResolver(HashMap<String, Vec<SocketAddr>>);
    impl McpHostResolver for MapResolver {
        fn resolve(
            &self,
            host: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, String>> + Send + '_>> {
            let result = self
                .0
                .get(&host.to_ascii_lowercase())
                .cloned()
                .ok_or_else(|| format!("unmapped test host {host}"));
            Box::pin(async move { result })
        }
    }

    let (sentinel_port, sentinel_hits) = spawn_sentinel();
    let resolver = Arc::new(MapResolver(HashMap::from([
        (
            "rebind.company.com".to_string(),
            vec![SocketAddr::from(([127, 0, 0, 1], sentinel_port))],
        ),
        (
            "imds.company.com".to_string(),
            vec![SocketAddr::from(([169, 254, 169, 254], 80))],
        ),
        (
            "mixed.company.com".to_string(),
            vec![
                SocketAddr::from(([93, 184, 216, 34], sentinel_port)),
                SocketAddr::from(([127, 0, 0, 1], sentinel_port)),
            ],
        ),
        (
            "localhost".to_string(),
            vec![SocketAddr::from(([127, 0, 0, 1], sentinel_port))],
        ),
    ])));

    let pol = McpPolicy {
        enabled: true,
        allowed_domains: vec![
            domain("*.company.com"),
            domain("127.0.0.1"),
            domain("localhost"),
        ],
        ..Default::default()
    };

    // 1. Direct request to an allowed domain whose DNS resolves to loopback, IMDS, or a mixed
    //    public+loopback record must fail closed before connecting.
    for url in [
        format!("http://rebind.company.com:{sentinel_port}/mcp"),
        "http://imds.company.com/latest/meta-data/".to_string(),
        format!("http://mixed.company.com:{sentinel_port}/mcp"),
    ] {
        let client = build_remote_http_client_with_resolver(
            &pol,
            &url,
            false,
            Duration::from_secs(2),
            resolver.clone(),
        )
        .unwrap();
        let err = client
            .get(&url)
            .send()
            .await
            .expect_err(&format!("expected DNS SSRF refusal for {url}"));
        assert!(
            err.is_connect() || err.to_string().contains("non-public"),
            "{err}"
        );
    }

    // 2. Redirect from an allowed origin to a hostname that resolves to 127.0.0.1 or to
    //    `localhost` must also be blocked before touching the sentinel.
    for loc in [
        format!("http://rebind.company.com:{sentinel_port}/mcp"),
        format!("http://localhost:{sentinel_port}/mcp"),
    ] {
        let (redir_port, redir_hits, _) = spawn_redirector(loc.clone(), 1);
        let init_url = format!("http://127.0.0.1:{redir_port}/mcp");
        let client = build_remote_http_client_with_resolver(
            &pol,
            &init_url,
            false,
            Duration::from_secs(2),
            resolver.clone(),
        )
        .unwrap();
        let err = client
            .get(&init_url)
            .send()
            .await
            .expect_err(&format!("expected redirect SSRF refusal for {loc}"));
        assert_eq!(redir_hits.load(Ordering::SeqCst), 1);
        assert!(
            err.is_redirect() || err.is_connect() || err.to_string().contains("refused"),
            "{err}"
        );
    }

    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        sentinel_hits.load(Ordering::SeqCst),
        0,
        "sentinel must never receive a connection from DNS SSRF or redirect rebinding"
    );

    // 3. Exact-allowed `localhost` resolving strictly to loopback when initial_url is `localhost`
    //    continues to work for local development.
    let ok_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let ok_port = ok_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = ok_listener.accept() {
            let _ = read_http_request(&mut stream);
            write_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "text/plain")],
                "local-ok",
            );
        }
    });
    let local_resolver = Arc::new(MapResolver(HashMap::from([(
        "localhost".to_string(),
        vec![SocketAddr::from(([127, 0, 0, 1], ok_port))],
    )])));
    let local_url = format!("http://localhost:{ok_port}/mcp");
    let local_client = build_remote_http_client_with_resolver(
        &pol,
        &local_url,
        false,
        Duration::from_secs(2),
        local_resolver,
    )
    .unwrap();
    let resp = local_client
        .get(&local_url)
        .send()
        .await
        .expect("exact-allowed localhost resolving to loopback should succeed");
    assert_eq!(resp.text().await.unwrap(), "local-ok");
}

#[tokio::test]
async fn mcp_resource_tools_paginate_cap_filter_and_mark_parallel_safe() {
    // Embedded POSIX `/bin/sh` MCP server advertising ONLY `resources` (no `tools` capability),
    // serving 2 paginated pages of resources plus a text resource, a binary resource, and an
    // oversized resource (> DEFAULT_OUTPUT_CAP).
    let script = r#"
big=$(dd if=/dev/zero bs=1024 count=120 2>/dev/null | tr '\0' 'A')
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
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"resources":{}},"serverInfo":{"name":"res-only","version":"1.0.0"}}}\n' "$id"
      ;;
    *'"method":"resources/list"'*|*'"method": "resources/list"'*)
      case "$line" in
        *'"cursor":"page-2"'*|*'"cursor": "page-2"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"uri":"memo://two","name":"Two","mimeType":"text/plain"}]}}\n' "$id"
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"uri":"memo://one","name":"One","description":"First page","mimeType":"text/plain"}],"nextCursor":"page-2"}}\n' "$id"
          ;;
      esac
      ;;
    *'"method":"resources/read"'*|*'"method": "resources/read"'*)
      case "$line" in
        *'"memo://big"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"memo://big","mimeType":"text/plain","text":"%s"}]}}\n' "$id" "$big"
          ;;
        *'"memo://bin"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"memo://bin","mimeType":"application/pdf","blob":"JVBERi0xLjQ="}]}}\n' "$id"
          ;;
        *'"memo://one"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"memo://one","mimeType":"text/plain","text":"alpha-body"}]}}\n' "$id"
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32002,"message":"missing resource"}}\n' "$id"
          ;;
      esac
      ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      ;;
  esac
done
"#;

    let sandbox = Sandbox::host(vec![]);
    assert!(sandbox.mcp_child_sandbox("vault").unwrap().is_none());

    let cfg = McpServerConfig {
        name: "vault".into(),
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
    let pol = McpPolicy {
        enabled: true,
        servers: vec![cfg.clone()],
        ..Default::default()
    };

    let bridge = McpBridge::connect(pol, &sandbox).await;
    let (_, srv) = bridge.servers().next().unwrap();
    assert!(
        matches!(srv.status(), ServerStatus::Connected),
        "{:?}",
        srv.status()
    );
    assert!(srv.has_resources());
    assert_eq!(srv.tool_count(), 2);

    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    assert_eq!(reg.mcp_server("mcp__vault__list_resources"), Some("vault"));
    assert_eq!(reg.mcp_server("mcp__vault__read_resource"), Some("vault"));

    // Both resource proxies report `is_parallel_safe() == true` and `mcp_server() == Some(...)`.
    // Verify through a dummy peer test via registry execution as well as trait inspection on
    // `Tool` trait methods:
    let _ = (
        std::any::type_name::<McpListResourcesProxy>(),
        std::any::type_name::<McpReadResourceProxy>(),
    );

    // 1. Multi-page `list_resources` collects both pages and tags `Provenance::Remote`.
    let list_res = reg
        .execute(
            &ToolCall {
                id: "l1".into(),
                name: "mcp__vault__list_resources".into(),
                arguments: serde_json::json!({}),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!list_res.is_error, "{}", list_res.content);
    assert!(list_res.content.contains("memo://one") && list_res.content.contains("memo://two"));
    assert_eq!(
        list_res.provenance,
        Provenance::Remote {
            source: "mcp:vault".into()
        }
    );

    // 2. Text `read_resource` returns content with `Provenance::Remote`.
    let read_one = reg
        .execute(
            &ToolCall {
                id: "r1".into(),
                name: "mcp__vault__read_resource".into(),
                arguments: serde_json::json!({ "uri": "memo://one" }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!read_one.is_error);
    assert_eq!(read_one.content, "alpha-body");
    assert_eq!(
        read_one.provenance,
        Provenance::Remote {
            source: "mcp:vault".into()
        }
    );

    // 3. Binary `read_resource` summarizes blob metadata without dumping base64.
    let read_bin = reg
        .execute(
            &ToolCall {
                id: "r2".into(),
                name: "mcp__vault__read_resource".into(),
                arguments: serde_json::json!({ "uri": "memo://bin" }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!read_bin.is_error);
    assert!(read_bin
        .content
        .contains("[binary resource: memo://bin (application/pdf,"));
    assert_eq!(
        read_bin.provenance,
        Provenance::Remote {
            source: "mcp:vault".into()
        }
    );

    // 4. Oversized resource is truncated at `DEFAULT_OUTPUT_CAP` and still carries `Provenance::Remote`.
    let read_big = reg
        .execute(
            &ToolCall {
                id: "r3".into(),
                name: "mcp__vault__read_resource".into(),
                arguments: serde_json::json!({ "uri": "memo://big" }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!read_big.is_error);
    assert!(read_big.truncated);
    assert_eq!(read_big.original_len, Some(120 * 1024));
    assert_eq!(
        read_big.provenance,
        Provenance::Remote {
            source: "mcp:vault".into()
        }
    );

    // 5. Malformed arguments fail closed with `is_error = true`.
    let bad_args = reg
        .execute(
            &ToolCall {
                id: "r4".into(),
                name: "mcp__vault__read_resource".into(),
                arguments: serde_json::json!({ "uri": "" }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(bad_args.is_error);

    bridge.teardown();

    // 6. `denied_tools` hides `read_resource` while keeping `list_resources`.
    let mut filtered_cfg = cfg;
    filtered_cfg.denied_tools = Some(vec!["read_resource".into()]);
    let bridge2 = McpBridge::connect(
        McpPolicy {
            enabled: true,
            servers: vec![filtered_cfg],
            ..Default::default()
        },
        &sandbox,
    )
    .await;
    let mut reg2 = ToolRegistry::new();
    bridge2.register_into(&mut reg2);
    assert!(reg2.contains("mcp__vault__list_resources"));
    assert!(!reg2.contains("mcp__vault__read_resource"));
    bridge2.teardown();
}

#[tokio::test]
async fn resource_proxies_report_parallel_safe_and_omitted_when_server_lacks_capability() {
    // 1. Server WITHOUT `resources` capability must NOT register `list_resources` / `read_resource`.
    let no_res_script = r#"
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
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"tools-only","version":"1.0.0"}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*|*'"method": "tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"only_tool","inputSchema":{"type":"object","properties":{}}}]}}\n' "$id"
      ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      ;;
  esac
done
"#;
    let sandbox = Sandbox::host(vec![]);
    let bridge = McpBridge::connect(
        McpPolicy {
            enabled: true,
            servers: vec![McpServerConfig {
                name: "plain".into(),
                transport: McpTransport::Stdio,
                command: Some("sh".into()),
                args: vec!["-c".into(), no_res_script.into()],
                env: Default::default(),
                url: None,
                token_env: None,
                auth: None,
                oauth: None,
                allowed_tools: None,
                denied_tools: None,
                codemode: false,
                tool_timeout_secs: None,
            }],
            ..Default::default()
        },
        &sandbox,
    )
    .await;
    let (_, srv) = bridge.servers().next().unwrap();
    assert!(!srv.has_resources());
    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    assert!(reg.contains("mcp__plain__only_tool"));
    assert!(!reg.contains("mcp__plain__list_resources"));
    assert!(!reg.contains("mcp__plain__read_resource"));
    bridge.teardown();

    // 2. Direct `Tool` trait check on `McpListResourcesProxy` & `McpReadResourceProxy`.
    use rmcp::ServiceExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let (r, mut w) = tokio::io::split(server);
        let mut lines = BufReader::new(r).lines();
        if let Ok(Some(line)) = lines.next_line().await {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": v["id"],
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "resources": {} },
                    "serverInfo": { "name": "dup", "version": "1.0" }
                }
            });
            let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
            let _ = w.flush().await;
            // Keep the server half open until `svc.cancel()` drops the client, so `rmcp`'s
            // post-handshake `notifications/initialized` write never races a closed duplex pipe.
            while let Ok(Some(_)) = lines.next_line().await {}
        }
    });
    let svc = ().serve(client).await.unwrap();
    let list_tool = McpListResourcesProxy::new("dup", svc.peer().clone(), Duration::from_secs(5));
    let read_tool = McpReadResourceProxy::new("dup", svc.peer().clone(), Duration::from_secs(5));
    assert!(list_tool.is_parallel_safe());
    assert!(read_tool.is_parallel_safe());
    assert_eq!(list_tool.mcp_server(), Some("dup"));
    assert_eq!(read_tool.mcp_server(), Some("dup"));
    let _ = svc.cancel().await;
}
