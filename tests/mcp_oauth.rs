//! MOON-333: OAuth 2.1 for remote MCP servers, end to end on loopback.
//!
//! A fake authorization server and a fake Streamable-HTTP MCP server run in this process on
//! `127.0.0.1`. The test drives `bee mcp login`'s flow (discovery, dynamic registration, PKCE, the
//! loopback callback — no browser), then sessions: connect and list tools, expiry and refresh,
//! revocation and the login hint, and a refresh that may contact only the recorded authorization
//! server. Secrecy: no issued token appears in anything bee shows (statuses, summaries, tool
//! results) or in a stdio server child's environment.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use bee::mcp::config::{McpAuth, McpServerConfig, McpTransport};
use bee::mcp::oauth::{self, AuthStore};
use bee::mcp::policy::DomainPattern;
use bee::mcp::McpBridge;
use bee::sandbox::Sandbox;
use bee::tools::ToolRegistry;
use bee::McpPolicy;

// ---------------------------------------------------------------------------------------------
// A tiny HTTP/1.1 server: one thread per connection, `Connection: close`.
// ---------------------------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
    fn form(&self, text: &str) -> HashMap<String, String> {
        reqwest::Url::parse(&format!("http://x/?{text}"))
            .unwrap()
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }
    fn query_map(&self) -> HashMap<String, String> {
        self.form(&self.query)
    }
    fn body_form(&self) -> HashMap<String, String> {
        self.form(&String::from_utf8_lossy(&self.body))
    }
}

struct Response {
    status: &'static str,
    headers: Vec<(String, String)>,
    body: String,
}

fn json(status: &'static str, body: serde_json::Value) -> Response {
    Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.to_string(),
    }
}

fn empty(status: &'static str) -> Response {
    Response {
        status,
        headers: vec![],
        body: String::new(),
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_response(stream: &mut TcpStream, r: Response) {
    let mut out = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        r.status,
        r.body.len()
    );
    for (k, v) in &r.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(&r.body);
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn serve(
    listener: TcpListener,
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let handler = handler.clone();
            hits_bg.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                if let Some(req) = read_request(&mut stream) {
                    write_response(&mut stream, handler(req));
                }
            });
        }
    });
    hits
}

// ---------------------------------------------------------------------------------------------
// The fake authorization server and MCP server
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct AuthState {
    /// client_id → registered redirect URI.
    clients: HashMap<String, String>,
    /// code → (client_id, redirect_uri, code_challenge).
    codes: HashMap<String, (String, String, String)>,
    access: HashSet<String>,
    refresh: HashSet<String>,
    /// Every token value ever issued, for the secrecy checks.
    issued: Vec<String>,
    next: u32,
    registrations: usize,
    code_grants: usize,
    refresh_grants: usize,
}

impl AuthState {
    fn issue(&mut self) -> serde_json::Value {
        self.next += 1;
        let access = format!("tok-SECRET-access-{}", self.next);
        let refresh = format!("tok-SECRET-refresh-{}", self.next);
        self.access.insert(access.clone());
        self.refresh.insert(refresh.clone());
        self.issued.push(access.clone());
        self.issued.push(refresh.clone());
        serde_json::json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": refresh,
            "scope": "read",
        })
    }
}

struct Fixture {
    state: Arc<Mutex<AuthState>>,
    as_port: u16,
    mcp_port: u16,
    as_hits: Arc<AtomicUsize>,
}

impl Fixture {
    fn mcp_url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.mcp_port)
    }
    fn issued(&self) -> Vec<String> {
        self.state.lock().unwrap().issued.clone()
    }
}

fn start_fixture() -> Fixture {
    start_fixture_advertising("127.0.0.1")
}

/// `as_host` is the host the protected-resource metadata names for the authorization server.
fn start_fixture_advertising(as_host: &str) -> Fixture {
    let state = Arc::new(Mutex::new(AuthState::default()));
    let as_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mcp_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let as_port = as_listener.local_addr().unwrap().port();
    let mcp_port = mcp_listener.local_addr().unwrap().port();
    let issuer = format!("http://127.0.0.1:{as_port}");
    let advertised = format!("http://{as_host}:{as_port}");

    let st = state.clone();
    let iss = issuer.clone();
    let as_hits = serve(as_listener, move |req| {
        let mut s = st.lock().unwrap();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-authorization-server") => json(
                "200 OK",
                serde_json::json!({
                    "issuer": iss,
                    "authorization_endpoint": format!("{iss}/authorize"),
                    "token_endpoint": format!("{iss}/token"),
                    "registration_endpoint": format!("{iss}/register"),
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["none"],
                    "scopes_supported": ["read"],
                }),
            ),
            ("POST", "/register") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let redirect = body["redirect_uris"][0].as_str().unwrap().to_string();
                assert!(redirect.starts_with("http://127.0.0.1:"), "{redirect}");
                assert_eq!(body["token_endpoint_auth_method"], "none");
                s.registrations += 1;
                let id = format!("client-{}", s.registrations);
                s.clients.insert(id.clone(), redirect.clone());
                json(
                    "201 Created",
                    serde_json::json!({"client_id": id, "redirect_uris": [redirect]}),
                )
            }
            ("GET", "/authorize") => {
                let q = req.query_map();
                assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
                assert_eq!(
                    q.get("code_challenge_method").map(String::as_str),
                    Some("S256")
                );
                let client = q["client_id"].clone();
                let redirect = q["redirect_uri"].clone();
                assert_eq!(
                    s.clients.get(&client),
                    Some(&redirect),
                    "registered redirect"
                );
                s.next += 1;
                let code = format!("code-{}", s.next);
                s.codes.insert(
                    code.clone(),
                    (client, redirect.clone(), q["code_challenge"].clone()),
                );
                let state_param = q["state"].clone();
                let mut location = reqwest::Url::parse(&redirect).unwrap();
                location
                    .query_pairs_mut()
                    .append_pair("code", &code)
                    .append_pair("state", &state_param)
                    .append_pair("iss", &iss);
                Response {
                    status: "302 Found",
                    headers: vec![("Location".into(), location.to_string())],
                    body: String::new(),
                }
            }
            ("POST", "/token") => {
                let f = req.body_form();
                match f.get("grant_type").map(String::as_str) {
                    Some("authorization_code") => {
                        let Some((client, redirect, challenge)) = s.codes.remove(&f["code"]) else {
                            return json(
                                "400 Bad Request",
                                serde_json::json!({"error": "invalid_grant"}),
                            );
                        };
                        assert_eq!(f.get("client_id"), Some(&client));
                        assert_eq!(f.get("redirect_uri"), Some(&redirect));
                        // PKCE (RFC 7636 §4.6): verify exact S256 challenge = BASE64URL(SHA256(verifier)).
                        let verifier = f.get("code_verifier").expect("PKCE verifier");
                        assert!((43..=128).contains(&verifier.len()), "{verifier}");
                        assert_eq!(
                            pkce_s256(verifier),
                            challenge,
                            "PKCE S256 code_challenge must match SHA-256(code_verifier)"
                        );
                        s.code_grants += 1;
                        let tokens = s.issue();
                        json("200 OK", tokens)
                    }
                    Some("refresh_token") => {
                        let rt = f.get("refresh_token").cloned().unwrap_or_default();
                        if !s.refresh.remove(&rt) {
                            return json(
                                "400 Bad Request",
                                serde_json::json!({"error": "invalid_grant"}),
                            );
                        }
                        s.refresh_grants += 1;
                        let tokens = s.issue();
                        json("200 OK", tokens)
                    }
                    _ => json(
                        "400 Bad Request",
                        serde_json::json!({"error": "unsupported_grant_type"}),
                    ),
                }
            }
            _ => empty("404 Not Found"),
        }
    });

    let st = state.clone();
    let resource = format!("http://127.0.0.1:{mcp_port}/mcp");
    let metadata_url =
        format!("http://127.0.0.1:{mcp_port}/.well-known/oauth-protected-resource/mcp");
    serve(mcp_listener, move |req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/mcp") => json(
                "200 OK",
                serde_json::json!({
                    "resource": resource,
                    "authorization_servers": [advertised],
                    "scopes_supported": ["read"],
                }),
            ),
            ("POST", "/mcp") => {
                let token = req
                    .header("authorization")
                    .and_then(|h| h.strip_prefix("Bearer "))
                    .unwrap_or("")
                    .to_string();
                if !st.lock().unwrap().access.contains(&token) {
                    return Response {
                        status: "401 Unauthorized",
                        headers: vec![(
                            "WWW-Authenticate".into(),
                            format!(
                                "Bearer error=\"invalid_token\", resource_metadata=\"{metadata_url}\""
                            ),
                        )],
                        body: String::new(),
                    };
                }
                let msg: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let Some(id) = msg.get("id").cloned() else {
                    return empty("202 Accepted");
                };
                let result = match msg["method"].as_str() {
                    Some("initialize") => serde_json::json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake-oauth", "version": "1"},
                    }),
                    Some("tools/list") => serde_json::json!({
                        "tools": [{"name": "echo", "inputSchema": {"type": "object"}}],
                    }),
                    Some("tools/call") => serde_json::json!({
                        "content": [{"type": "text", "text": "echo-ok"}],
                    }),
                    _ => serde_json::json!({}),
                };
                json(
                    "200 OK",
                    serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )
            }
            ("GET", "/mcp") => empty("405 Method Not Allowed"),
            ("DELETE", "/mcp") => empty("405 Method Not Allowed"),
            _ => empty("404 Not Found"),
        }
    });

    Fixture {
        state,
        as_port,
        mcp_port,
        as_hits,
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn oauth_server(name: &str, url: &str) -> McpServerConfig {
    McpServerConfig {
        name: name.into(),
        transport: McpTransport::StreamableHttp,
        command: None,
        args: vec![],
        env: Default::default(),
        url: Some(url.into()),
        token_env: None,
        auth: Some(McpAuth::Oauth),
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: false,
        tool_timeout_secs: None,
    }
}

/// A stdio MCP server that writes its own environment to `$DUMP` and serves no tools.
fn env_dump_server(dump: &std::path::Path) -> McpServerConfig {
    let script = r#"
env > "$DUMP"
while IFS= read -r line; do
  case "$line" in
    *'"id":'*) rest=${line#*'"id":'}; rest=${rest#' '}; id=${rest%%[!0-9]*} ;;
    *) continue ;;
  esac
  case "$line" in
    *'"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"dump","version":"1"}}}\n' "$id" ;;
    *'"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}\n' "$id" ;;
    *) printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id" ;;
  esac
done
"#;
    McpServerConfig {
        name: "local".into(),
        transport: McpTransport::Stdio,
        command: Some("sh".into()),
        args: vec!["-c".into(), script.into()],
        env: [("DUMP".to_string(), dump.display().to_string())]
            .into_iter()
            .collect(),
        url: None,
        token_env: None,
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: false,
        tool_timeout_secs: None,
    }
}

fn policy(servers: Vec<McpServerConfig>) -> McpPolicy {
    McpPolicy {
        enabled: true,
        allowed_domains: vec![DomainPattern::try_from("127.0.0.1".to_string()).unwrap()],
        servers,
        ..Default::default()
    }
}

/// Play the browser: follow the authorization URL to its redirect, then deliver that redirect to
/// bee's loopback callback (optionally with the state replaced).
async fn play_browser(auth_url: String, forge_state: bool) -> u16 {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let resp = client.get(&auth_url).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 302);
    let mut location = reqwest::Url::parse(resp.headers()["location"].to_str().unwrap()).unwrap();
    assert_eq!(location.host_str(), Some("127.0.0.1"));
    assert_eq!(location.path(), "/callback");
    if forge_state {
        let pairs: Vec<(String, String)> = location
            .query_pairs()
            .map(|(k, v)| {
                let v = if k == "state" {
                    "forged".into()
                } else {
                    v.into_owned()
                };
                (k.into_owned(), v)
            })
            .collect();
        location.query_pairs_mut().clear().extend_pairs(pairs);
    }
    // A stray request first: it must not end the wait.
    let mut stray = location.clone();
    stray.set_path("/favicon.ico");
    stray.set_query(None);
    assert_eq!(
        client.get(stray).send().await.unwrap().status().as_u16(),
        404
    );
    client.get(location).send().await.unwrap().status().as_u16()
}

async fn sign_in(
    cfg: &McpServerConfig,
    store: &AuthStore,
    forge_state: bool,
) -> (Result<oauth::LoginSummary, String>, u16) {
    let browser: Arc<Mutex<Option<tokio::task::JoinHandle<u16>>>> = Arc::default();
    let slot = browser.clone();
    let mut show = move |url: &str| {
        let url = url.to_string();
        *slot.lock().unwrap() = Some(tokio::spawn(play_browser(url, forge_state)));
    };
    let result = oauth::login(
        cfg,
        &policy(vec![cfg.clone()]),
        store,
        Duration::from_secs(20),
        &mut show,
    )
    .await;
    let handle = browser.lock().unwrap().take().expect("the URL was shown");
    let callback_status = handle.await.unwrap();
    (result, callback_status)
}

fn status_of(bridge: &McpBridge, name: &str) -> String {
    bridge
        .servers()
        .find(|(n, _)| *n == name)
        .map(|(_, s)| s.status().label())
        .unwrap_or_else(|| panic!("server {name} present"))
}

fn record_json(store: &AuthStore, name: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(store.dir().join(format!("{name}.json"))).unwrap())
        .unwrap()
}

fn write_record_json(store: &AuthStore, name: &str, value: &serde_json::Value) {
    let path = store.dir().join(format!("{name}.json"));
    std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn expire(store: &AuthStore, name: &str) {
    let mut v = record_json(store, name);
    v["credentials"]["token_received_at"] = serde_json::json!(1_000);
    write_record_json(store, name, &v);
}

fn assert_no_token(fx: &Fixture, what: &str, text: &str) {
    for token in fx.issued() {
        assert!(!text.contains(&token), "{what} leaks a token: {text}");
    }
    assert!(!text.contains("tok-SECRET"), "{what} leaks a token: {text}");
}

// ---------------------------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oauth_login_connect_refresh_revoke_and_secrecy() {
    let fx = start_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let auth_dir = tmp.path().join("state/bee/mcp-auth");
    let store = AuthStore::new(&auth_dir);
    let remote = oauth_server("remote", &fx.mcp_url());
    let dump = tmp.path().join("child-env.txt");
    let local = env_dump_server(&dump);
    let sandbox = Sandbox::host(vec![]);
    let connect = |pol: McpPolicy| {
        let dir = auth_dir.clone();
        let sandbox = &sandbox;
        async move { McpBridge::connect_with_auth_dir(pol, sandbox, Some(dir)).await }
    };

    // --- No sign-in yet: only the OAuth server fails, with the hint; the other keeps working. ---
    let bridge = connect(policy(vec![remote.clone(), local.clone()])).await;
    let label = status_of(&bridge, "remote");
    assert!(label.contains("not signed in"), "{label}");
    assert!(label.contains("run `bee mcp login remote`"), "{label}");
    assert_eq!(status_of(&bridge, "local"), "connected");
    bridge.teardown();
    assert_eq!(
        fx.state.lock().unwrap().code_grants,
        0,
        "a session never signs in"
    );

    // --- A forged state aborts the sign-in. ---
    let (forged, status) = sign_in(&remote, &store, true).await;
    let err = forged.unwrap_err();
    assert!(err.contains("wrong state"), "{err}");
    assert_eq!(status, 400);
    assert!(store.read("remote").unwrap().is_none(), "nothing stored");

    // --- Login: discovery, dynamic registration, PKCE, loopback callback. ---
    let (summary, status) = sign_in(&remote, &store, false).await;
    let summary = summary.expect("login succeeds");
    assert_eq!(status, 200);
    assert!(summary.registered_client);
    assert_eq!(
        summary.authorization_server,
        format!("http://127.0.0.1:{}", fx.as_port)
    );
    assert_eq!(summary.scopes, vec!["read".to_string()]);
    {
        let s = fx.state.lock().unwrap();
        assert_eq!(s.registrations, 2, "one registration per login");
        assert_eq!(s.code_grants, 1);
    }
    use std::os::unix::fs::PermissionsExt;
    let file = auth_dir.join("remote.json");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let rec = record_json(&store, "remote");
    assert_eq!(rec["url"], fx.mcp_url());
    assert_eq!(
        rec["authorization_server"],
        format!("http://127.0.0.1:{}", fx.as_port)
    );
    assert_no_token(&fx, "login summary", &format!("{summary:?}"));

    // --- Connect and list tools; call one. ---
    let bridge = connect(policy(vec![remote.clone(), local.clone()])).await;
    assert_eq!(status_of(&bridge, "remote"), "connected");
    assert_eq!(status_of(&bridge, "local"), "connected");
    let (_, srv) = bridge.servers().find(|(n, _)| *n == "remote").unwrap();
    assert_eq!(srv.tool_count(), 1);
    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    let result = reg
        .execute(
            &bee::ToolCall {
                id: "c1".into(),
                name: "mcp__remote__echo".into(),
                arguments: serde_json::json!({}),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!result.is_error, "{}", result.content);
    assert!(result.content.contains("echo-ok"), "{}", result.content);
    assert_no_token(&fx, "tool result", &result.content);
    assert_no_token(&fx, "bridge summary", &bridge.summary());
    let status_line = oauth::describe_auth(&remote, Some(&auth_dir));
    assert!(status_line.contains("signed in via"), "{status_line}");
    assert_no_token(&fx, "status", &status_line);
    bridge.teardown();

    // Secrecy: the stdio child's environment carries no token.
    let env_dump = std::fs::read_to_string(&dump).expect("the child dumped its environment");
    assert!(env_dump.contains("DUMP="), "the dump is real: {env_dump}");
    assert_no_token(&fx, "stdio child environment", &env_dump);

    // --- Expiry, then refresh: the old access token is dead; the session refreshes and saves. ---
    let old_access = rec["credentials"]["token_response"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    fx.state.lock().unwrap().access.remove(&old_access);
    expire(&store, "remote");
    let before_hits = fx.as_hits.load(Ordering::SeqCst);
    let bridge = connect(policy(vec![remote.clone()])).await;
    assert_eq!(status_of(&bridge, "remote"), "connected");
    bridge.teardown();
    assert_eq!(fx.state.lock().unwrap().refresh_grants, 1);
    assert!(
        fx.as_hits.load(Ordering::SeqCst) > before_hits,
        "refresh hit the AS"
    );
    let rec = record_json(&store, "remote");
    let new_access = rec["credentials"]["token_response"]["access_token"]
        .as_str()
        .unwrap();
    assert_ne!(new_access, old_access, "the refreshed token was saved");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600,
        "the refresh save is private too"
    );

    // --- Revoked access token (not expired): the server's 401 fails only this server. ---
    fx.state.lock().unwrap().access.clear();
    let bridge = connect(policy(vec![remote.clone(), local.clone()])).await;
    let label = status_of(&bridge, "remote");
    assert!(label.contains("rejected the stored sign-in"), "{label}");
    assert!(label.contains("bee mcp login remote"), "{label}");
    assert_eq!(status_of(&bridge, "local"), "connected");
    assert_no_token(&fx, "failed status", &bridge.summary());
    bridge.teardown();

    // --- Revoked refresh token: an expired token cannot refresh; the hint again. ---
    {
        let mut s = fx.state.lock().unwrap();
        s.access.clear();
        s.refresh.clear();
    }
    expire(&store, "remote");
    let bridge = connect(policy(vec![remote.clone()])).await;
    let label = status_of(&bridge, "remote");
    assert!(label.contains("expired or was revoked"), "{label}");
    assert!(label.contains("bee mcp login remote"), "{label}");
    bridge.teardown();

    // --- Refresh may contact only the recorded authorization-server origin. ---
    let sentinel = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let sentinel_port = sentinel.local_addr().unwrap().port();
    let sentinel_hits = serve(sentinel, |_| json("200 OK", serde_json::json!({})));
    let mut tampered = record_json(&store, "remote");
    tampered["metadata"]["token_endpoint"] =
        serde_json::json!(format!("http://127.0.0.1:{sentinel_port}/token"));
    write_record_json(&store, "remote", &tampered);
    let bridge = connect(policy(vec![remote.clone()])).await;
    let label = status_of(&bridge, "remote");
    assert!(
        label.contains("not on the authorization server recorded"),
        "{label}"
    );
    bridge.teardown();
    assert_eq!(
        sentinel_hits.load(Ordering::SeqCst),
        0,
        "no request left for it"
    );

    // --- A changed URL invalidates the sign-in. ---
    write_record_json(&store, "remote", &rec);
    let moved = oauth_server("remote", &format!("http://127.0.0.1:{}/mcp2", fx.mcp_port));
    let bridge = connect(policy(vec![moved])).await;
    let label = status_of(&bridge, "remote");
    assert!(label.contains("different URL"), "{label}");
    bridge.teardown();

    // --- Logout: the stored sign-in is gone and the hint returns. ---
    assert!(store.remove("remote").unwrap());
    let bridge = connect(policy(vec![remote.clone()])).await;
    let label = status_of(&bridge, "remote");
    assert!(label.contains("not signed in"), "{label}");
    bridge.teardown();
}

#[tokio::test]
async fn login_refuses_a_server_without_oauth_and_an_unlisted_authorization_server() {
    let fx = start_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let store = AuthStore::new(tmp.path().join("mcp-auth"));

    let mut plain = oauth_server("plain", &fx.mcp_url());
    plain.auth = None;
    let mut never = |_: &str| panic!("no URL is shown");
    let err = oauth::login(
        &plain,
        &policy(vec![plain.clone()]),
        &store,
        Duration::from_secs(5),
        &mut never,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("not configured with `auth = \"oauth\"`"),
        "{err}"
    );

    // The MCP server is allowed, but the authorization server it names is not: discovery cannot
    // use it, and nothing is registered or shown.
    let fx = start_fixture_advertising("localhost");
    let remote = oauth_server("remote", &fx.mcp_url());
    let err = oauth::login(
        &remote,
        &policy(vec![remote.clone()]),
        &store,
        Duration::from_secs(5),
        &mut never,
    )
    .await
    .unwrap_err();
    assert!(err.contains("allowed_domains"), "{err}");
    assert!(err.contains("localhost"), "{err}");
    assert_eq!(fx.state.lock().unwrap().registrations, 0);
    assert!(store.read("remote").unwrap().is_none());
}

#[tokio::test]
async fn login_refuses_off_policy_authorization_or_registration_endpoints_and_plaintext_remote_url()
{
    let tmp = tempfile::tempdir().unwrap();
    let store = AuthStore::new(tmp.path().join("mcp-auth"));
    let mut never = |_: &str| panic!("no authorization URL may be shown on policy refusal");

    // 1. Plain HTTP on a non-loopback MCP server URL is refused before any socket is opened.
    let plaintext = oauth_server("remote", "http://mcp.partner.example/mcp");
    let plaintext_pol = McpPolicy {
        enabled: true,
        allowed_domains: vec![DomainPattern::try_from("mcp.partner.example".to_string()).unwrap()],
        servers: vec![plaintext.clone()],
        ..Default::default()
    };
    let err = oauth::login(
        &plaintext,
        &plaintext_pol,
        &store,
        Duration::from_secs(5),
        &mut never,
    )
    .await
    .unwrap_err();
    assert!(err.contains("must use https"), "{err}");

    // 2. Compromised server advertises an allowed token_endpoint on 127.0.0.1, but redirects the
    //    operator's browser to an off-policy phishing authorization_endpoint.
    let run_bad_metadata = |auth_ep: String, reg_ep: Option<String>| {
        let as_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mcp_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let as_port = as_listener.local_addr().unwrap().port();
        let mcp_port = mcp_listener.local_addr().unwrap().port();
        let issuer = format!("http://127.0.0.1:{as_port}");
        let reg_hits = Arc::new(AtomicUsize::new(0));
        let reg_hits_bg = reg_hits.clone();
        let iss = issuer.clone();
        let _as_hits = serve(as_listener, move |req| {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/.well-known/oauth-authorization-server") => {
                    let mut body = serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": auth_ep,
                        "token_endpoint": format!("{iss}/token"),
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code"],
                        "code_challenge_methods_supported": ["S256"],
                    });
                    if let Some(ref reg) = reg_ep {
                        body["registration_endpoint"] = serde_json::json!(reg);
                    }
                    json("200 OK", body)
                }
                ("POST", "/register") => {
                    reg_hits_bg.fetch_add(1, Ordering::SeqCst);
                    json(
                        "201 Created",
                        serde_json::json!({"client_id": "should-not-happen"}),
                    )
                }
                _ => json("404 Not Found", serde_json::json!({})),
            }
        });
        let resource = format!("http://127.0.0.1:{mcp_port}/mcp");
        let meta_url =
            format!("http://127.0.0.1:{mcp_port}/.well-known/oauth-protected-resource/mcp");
        let _mcp_hits = serve(mcp_listener, move |req| {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", p) if p.starts_with("/.well-known/oauth-protected-resource") => json(
                    "200 OK",
                    serde_json::json!({
                        "resource": resource,
                        "authorization_servers": [issuer],
                    }),
                ),
                _ => Response {
                    status: "401 Unauthorized",
                    headers: vec![(
                        "WWW-Authenticate".into(),
                        format!("Bearer error=\"invalid_token\", resource_metadata=\"{meta_url}\""),
                    )],
                    body: String::new(),
                },
            }
        });
        (format!("http://127.0.0.1:{mcp_port}/mcp"), reg_hits)
    };

    // Unlisted phishing authorization_endpoint: refused before registration or show_url.
    let (mcp_url, reg_hits) = run_bad_metadata("https://evil-phish.example/authorize".into(), None);
    let remote = oauth_server("remote", &mcp_url);
    let err = oauth::login(
        &remote,
        &policy(vec![remote.clone()]),
        &store,
        Duration::from_secs(5),
        &mut never,
    )
    .await
    .unwrap_err();
    assert!(err.contains("authorization endpoint"), "{err}");
    assert!(err.contains("allowed_domains"), "{err}");
    assert_eq!(reg_hits.load(Ordering::SeqCst), 0);
    assert!(store.read("remote").unwrap().is_none());

    // Denied authorization_endpoint (matches wildcard allow, blocked by denied_domains).
    let (mcp_url, reg_hits) =
        run_bad_metadata("https://blocked.idp.example/authorize".into(), None);
    let remote = oauth_server("remote", &mcp_url);
    let mut pol = policy(vec![remote.clone()]);
    pol.allowed_domains
        .push(DomainPattern::try_from("*.idp.example".to_string()).unwrap());
    pol.denied_domains
        .push(DomainPattern::try_from("blocked.idp.example".to_string()).unwrap());
    let err = oauth::login(&remote, &pol, &store, Duration::from_secs(5), &mut never)
        .await
        .unwrap_err();
    assert!(err.contains("denied_domains"), "{err}");
    assert_eq!(reg_hits.load(Ordering::SeqCst), 0);

    // Off-policy registration_endpoint: refused before any registration request or show_url.
    let (mcp_url, reg_hits) = run_bad_metadata(
        "http://127.0.0.1:1/authorize".into(),
        Some("https://evil-reg.example/register".into()),
    );
    let remote = oauth_server("remote", &mcp_url);
    let err = oauth::login(
        &remote,
        &policy(vec![remote.clone()]),
        &store,
        Duration::from_secs(5),
        &mut never,
    )
    .await
    .unwrap_err();
    assert!(err.contains("registration endpoint"), "{err}");
    assert!(err.contains("allowed_domains"), "{err}");
    assert_eq!(reg_hits.load(Ordering::SeqCst), 0);
}

/// RFC 7636 S256 (`BASE64URL-NOPAD(SHA256(verifier))`) so the fake authorization server verifies
/// exact PKCE hashes.
fn pkce_s256(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(verifier.as_bytes());
    bee::provider::media::base64_encode(&digest)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

#[test]
fn pkce_s256_matches_rfc7636_appendix_b_vector() {
    assert_eq!(
        pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sessions_serialize_rotating_refresh_token() {
    let fx = start_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let auth_dir = tmp.path().join("state/bee/mcp-auth");
    let store = AuthStore::new(&auth_dir);
    let remote = oauth_server("remote", &fx.mcp_url());
    let sandbox = Sandbox::host(vec![]);

    let (summary, status) = sign_in(&remote, &store, false).await;
    summary.expect("login succeeds");
    assert_eq!(status, 200);

    // Expire the access token so both concurrent sessions need a refresh. Because the fixture
    // rotates (deletes) each refresh token on first use, unserialized sessions would race and the
    // second would fail with `invalid_grant`.
    expire(&store, "remote");
    let pol = policy(vec![remote.clone()]);
    let (b1, b2) = tokio::join!(
        McpBridge::connect_with_auth_dir(pol.clone(), &sandbox, Some(auth_dir.clone())),
        McpBridge::connect_with_auth_dir(pol, &sandbox, Some(auth_dir.clone())),
    );
    assert_eq!(status_of(&b1, "remote"), "connected");
    assert_eq!(status_of(&b2, "remote"), "connected");
    assert_eq!(
        fx.state.lock().unwrap().refresh_grants,
        1,
        "rotating refresh token must be exchanged exactly once across concurrent sessions"
    );
    b1.teardown();
    b2.teardown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mid_session_revocation_surfaces_login_hint_on_tool_call() {
    let fx = start_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let auth_dir = tmp.path().join("state/bee/mcp-auth");
    let store = AuthStore::new(&auth_dir);
    let remote = oauth_server("remote", &fx.mcp_url());
    let sandbox = Sandbox::host(vec![]);

    let (summary, _) = sign_in(&remote, &store, false).await;
    summary.expect("login succeeds");

    let bridge =
        McpBridge::connect_with_auth_dir(policy(vec![remote.clone()]), &sandbox, Some(auth_dir))
            .await;
    assert_eq!(status_of(&bridge, "remote"), "connected");
    let mut reg = ToolRegistry::new();
    bridge.register_into(&mut reg);
    let call_echo = |id: &str| bee::ToolCall {
        id: id.into(),
        name: "mcp__remote__echo".into(),
        arguments: serde_json::json!({}),
        signature: None,
    };
    let ok = reg.execute(&call_echo("c1"), &sandbox).await;
    assert!(!ok.is_error, "initial call succeeds: {}", ok.content);

    // Revoke both access and refresh tokens while the session is open.
    {
        let mut s = fx.state.lock().unwrap();
        s.access.clear();
        s.refresh.clear();
    }
    let revoked = reg.execute(&call_echo("c2"), &sandbox).await;
    assert!(revoked.is_error, "revoked call must fail");
    assert!(
        revoked.content.contains("bee mcp login remote"),
        "expected login hint on mid-session revocation, got: {}",
        revoked.content
    );
    bridge.teardown();
}
