//! Per-delegation scoped MCP tool bridge for outward ACP harnesses (MOON-383).
//!
//! Exposes a child ACP harness's attenuated [`ToolRegistry`] over a per-delegation authenticated
//! loopback Streamable-HTTP MCP server (`http://127.0.0.1:<ephemeral>/mcp`) with an optional
//! `bee mcp-bridge` stdio shim for ACP v1 adapters that only accept `McpServer::Stdio`.
//!
//! Security invariants:
//! - Uses 0 extra filesystem rules and 0 extra exec rules (eBPF budget preserved).
//! - Authenticates every request with a per-delegation 256-bit CSPRNG bearer token verified in
//!   constant time; missing or wrong tokens fail closed with HTTP `401`.
//! - Rejects any tool not present in the child's attenuated [`ToolRegistry`] before dispatch.
//! - Executes every admitted tool through [`crate::call::run_call_with`] against the child's own
//!   [`Sandbox`] (so worker-backed tools run inside the child kernel scope, never unconfined in
//!   `bee`) and attributes calls to [`CallOrigin::Harness`].
//! - Tears down the listener and any active connection tasks deterministically on completion,
//!   cancellation, deadline, or drop.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_client_protocol::v1::schema::{
    EnvVariable, HttpHeader, McpServer, McpServerHttp, McpServerStdio,
};
use bee_core::AuditEvent;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinSet;

use crate::call::{run_call_with, CallInput, TimeoutPolicy};
use crate::provider::ToolCall;
use crate::proxy_event::ProxyEvent;
use crate::sandbox::{CallContext, CallOrigin, Sandbox};
use crate::tools::ToolRegistry;
use crate::transcript::{truncate, HarnessBridgeCall};

use super::harness::Progress;

/// Environment variable carrying the loopback MCP bridge URL into `bee mcp-bridge`.
pub const BRIDGE_URL_ENV: &str = "BEE_MCP_BRIDGE_URL";
/// Environment variable carrying the per-delegation bearer token into `bee mcp-bridge`.
pub const BRIDGE_TOKEN_ENV: &str = "BEE_MCP_BRIDGE_TOKEN";
/// Server name advertised to the ACP harness in `session/new`.
pub const BRIDGE_SERVER_NAME: &str = "bee";
/// Default MCP protocol version advertised on `initialize` if the client sends none.
const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
/// Maximum HTTP request body accepted by the bridge listener (4 MiB).
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Cap on recorded arguments / output previews in [`HarnessBridgeCall`].
const PREVIEW_CAP: usize = 2048;
/// Grace period for in-flight HTTP connections during bridge shutdown before aborting them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Tools whose functionality overlaps with a foreign coding harness's native shell/file tools.
pub const COLLIDING_HARNESS_TOOLS: &[&str] = &[
    "bash",
    "read_file",
    "write_file",
    "edit_file",
    "ensure_line",
    "list_directory",
    "glob",
    "search",
];

/// Summary of every bridge tool call, kernel audit event, and proxy event observed while the
/// bridge was live.
#[derive(Debug, Default)]
pub struct BridgeSummary {
    pub calls: Vec<HarnessBridgeCall>,
    pub audit: Vec<AuditEvent>,
    pub proxy_events: Vec<ProxyEvent>,
}

/// Shared execution state behind the bridge's `tools/list` and `tools/call` handlers.
struct BridgeRuntime {
    sandbox: Sandbox,
    registry: ToolRegistry,
}

struct BridgeState {
    agent: String,
    token_digest: [u8; 32],
    deadline: Instant,
    progress: Option<Progress>,
    seq: AtomicU32,
    runtime: Arc<AsyncMutex<BridgeRuntime>>,
    summary: Mutex<BridgeSummary>,
}

/// A bound loopback MCP bridge socket waiting for its child [`Sandbox`] and [`ToolRegistry`].
///
/// Binding before creating the child kernel scope lets the caller admit `127.0.0.1:<port>` into
/// the child scope's initial compiled network policy (`with_extra_loopback`) with zero reloads.
pub struct BoundMcpBridge {
    listener: TcpListener,
    port: u16,
    token: String,
}

impl BoundMcpBridge {
    /// Bind an ephemeral loopback listener (`127.0.0.1:0`) and mint a fresh 256-bit bearer token.
    pub async fn bind() -> Result<Self, String> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .map_err(|e| format!("mcp bridge bind failed: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("mcp bridge local_addr failed: {e}"))?
            .port();
        let token = generate_bearer_token()?;
        Ok(Self {
            listener,
            port,
            token,
        })
    }

    /// The ephemeral `127.0.0.1` port this bridge listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The Streamable-HTTP endpoint URL (`http://127.0.0.1:<port>/mcp`).
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    /// Start serving MCP requests against `sandbox` and `registry`.
    pub fn start(
        self,
        sandbox: Sandbox,
        registry: ToolRegistry,
        agent: impl Into<String>,
        deadline: Instant,
        progress: Option<Progress>,
    ) -> McpBridgeHandle {
        let url = self.url();
        let port = self.port;
        let token = self.token;
        let exposed_tools = registry.registered_names();
        let token_digest = sha256_bytes(token.as_bytes());
        let runtime = Arc::new(AsyncMutex::new(BridgeRuntime { sandbox, registry }));
        let state = Arc::new(BridgeState {
            agent: agent.into(),
            token_digest,
            deadline,
            progress,
            seq: AtomicU32::new(1),
            runtime: runtime.clone(),
            summary: Mutex::new(BridgeSummary::default()),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(accept_loop(self.listener, state.clone(), shutdown_rx));
        McpBridgeHandle {
            port,
            url,
            token,
            exposed_tools,
            runtime,
            state,
            shutdown_tx,
            task: Some(task),
        }
    }
}

/// Handle to a running per-delegation MCP tool bridge.
///
/// Dropping the handle immediately signals shutdown and aborts the accept task so the loopback
/// port cannot leak across cancellations.
pub struct McpBridgeHandle {
    port: u16,
    url: String,
    token: String,
    exposed_tools: Vec<String>,
    runtime: Arc<AsyncMutex<BridgeRuntime>>,
    state: Arc<BridgeState>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl McpBridgeHandle {
    /// The loopback port the bridge listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The Streamable-HTTP endpoint URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The tool names exposed by this bridge (in stable order).
    pub fn exposed_tools(&self) -> &[String] {
        &self.exposed_tools
    }

    /// Build the ACP [`McpServer`] descriptor for `session/new`.
    ///
    /// Uses `McpServer::Http` when the downstream harness advertises `mcp_capabilities.http ==
    /// true`; otherwise falls back to `McpServer::Stdio` running `bee mcp-bridge` (passing the
    /// bearer token only via environment variable, never argv) when `bee_exe` is available.
    pub fn mcp_server(&self, supports_http: bool, bee_exe: Option<&Path>) -> McpServer {
        if supports_http || bee_exe.is_none() {
            self.http_server()
        } else if let Some(exe) = bee_exe {
            self.stdio_server(exe)
        } else {
            self.http_server()
        }
    }

    /// Build an authenticated `McpServer::Http` descriptor pointing at this bridge.
    pub fn http_server(&self) -> McpServer {
        McpServer::Http(
            McpServerHttp::new(BRIDGE_SERVER_NAME, self.url.clone()).headers(vec![
                HttpHeader::new("Authorization", format!("Bearer {}", self.token)),
            ]),
        )
    }

    /// Build a `McpServer::Stdio` descriptor running the thin `bee mcp-bridge` shim.
    pub fn stdio_server(&self, bee_exe: &Path) -> McpServer {
        McpServer::Stdio(
            McpServerStdio::new(BRIDGE_SERVER_NAME, bee_exe.to_path_buf())
                .args(vec!["mcp-bridge".to_string()])
                .env(vec![
                    EnvVariable::new(BRIDGE_URL_ENV, self.url.clone()),
                    EnvVariable::new(BRIDGE_TOKEN_ENV, self.token.clone()),
                ]),
        )
    }

    /// Run a closure with shared immutable access to the child [`Sandbox`] (e.g., to build the
    /// harness spawn `Command` or read `cwd`).
    pub async fn with_sandbox<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Sandbox) -> R,
    {
        let rt = self.runtime.lock().await;
        f(&rt.sandbox)
    }

    /// Register a long-lived side call (e.g., the harness's proxy credential) on the child
    /// [`Sandbox`] while the bridge holds it.
    pub async fn begin_side_call(&self, call: &CallContext) {
        let rt = self.runtime.lock().await;
        rt.sandbox.begin_side_call(call).await;
    }

    /// Deterministically stop the bridge listener, abort any lingering connection handlers, and
    /// return the child [`Sandbox`] together with the recorded [`BridgeSummary`].
    pub async fn shutdown(mut self) -> Result<(Sandbox, BridgeSummary), String> {
        let _ = self.shutdown_tx.send(true);
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(SHUTDOWN_GRACE, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        let summary =
            std::mem::take(&mut *self.state.summary.lock().unwrap_or_else(|e| e.into_inner()));
        // Drop our extra `Arc` reference in `self.state`? `self.state` also holds a clone of
        // `self.runtime`, so drop `self` fields in order by cloning `runtime` out first.
        let runtime = self.runtime.clone();
        // Drop `self` (which drops `self.state`, the only other Arc holder once `task` exited).
        drop(self);
        let rt = Arc::try_unwrap(runtime)
            .map_err(|_| "mcp bridge shutdown: runtime handle still referenced".to_string())?
            .into_inner();
        Ok((rt.sandbox, summary))
    }
}

impl Drop for McpBridgeHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<BridgeState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let io = TokioIo::new(stream);
                        let st = state.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        conns.spawn(async move {
                            let svc = service_fn(move |req| {
                                let st = st.clone();
                                async move { Ok::<_, std::convert::Infallible>(handle_http(req, st).await) }
                            });
                            let conn = http1::Builder::new().serve_connection(io, svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = &mut conn => {}
                                _ = conn_shutdown.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_millis(500), conn).await;
                                }
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        }
        while conns.try_join_next().is_some() {}
    }
    drop(listener);
    // Drain active connections briefly, then abort anything still open so shutdown is bounded.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !conns.is_empty() {
        match tokio::time::timeout_at(deadline, conns.join_next()).await {
            Ok(Some(_)) => {}
            _ => {
                conns.abort_all();
                while conns.join_next().await.is_some() {}
                break;
            }
        }
    }
}

async fn handle_http(
    req: Request<hyper::body::Incoming>,
    state: Arc<BridgeState>,
) -> Response<Full<Bytes>> {
    if req.uri().path() != "/mcp" {
        return json_response(StatusCode::NOT_FOUND, &json!({"error": "not found"}));
    }
    // Authenticate BEFORE inspecting body or method-specific behavior.
    if !verify_bearer(req.headers().get(AUTHORIZATION), &state.token_digest) {
        return json_response(StatusCode::UNAUTHORIZED, &json!({"error": "unauthorized"}));
    }
    match *req.method() {
        Method::DELETE => {
            return empty_response(StatusCode::NO_CONTENT);
        }
        Method::POST => {}
        _ => {
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({"error": "method not allowed"}),
            );
        }
    }

    let body = match Limited::new(req.into_body(), MAX_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &jsonrpc_error(Value::Null, -32600, "request body exceeds maximum size"),
            );
        }
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(Value::Null, -32700, &format!("parse error: {e}")),
            );
        }
    };
    let Some(obj) = msg.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &jsonrpc_error(Value::Null, -32600, "invalid JSON-RPC request object"),
        );
    };
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    obj.get("id").cloned().unwrap_or(Value::Null),
                    -32600,
                    "missing method",
                ),
            );
        }
    };
    let id = obj.get("id").cloned();
    // JSON-RPC notifications have no `id`: acknowledge with 202 Accepted and no body.
    if id.is_none() || method.starts_with("notifications/") {
        return empty_response(StatusCode::ACCEPTED);
    }
    let id = id.unwrap_or(Value::Null);
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            jsonrpc_result(
                id,
                json!({
                    "protocolVersion": requested,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "bee-mcp-bridge",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => jsonrpc_result(id, json!({})),
        "tools/list" => {
            let rt = state.runtime.lock().await;
            let tools: Vec<Value> = rt
                .registry
                .schemas()
                .into_iter()
                .map(|s| {
                    json!({
                        "name": s.name,
                        "description": s.description,
                        "inputSchema": s.parameters,
                    })
                })
                .collect();
            jsonrpc_result(id, json!({ "tools": tools }))
        }
        "tools/call" => handle_tool_call(id, params, &state).await,
        other => jsonrpc_error(id, -32601, &format!("method not found: {other}")),
    };
    json_response(StatusCode::OK, &resp)
}

async fn handle_tool_call(id: Value, params: Value, state: &Arc<BridgeState>) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "tools/call requires string params.name");
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return jsonrpc_error(id, -32602, "tools/call params.arguments must be an object");
    }
    if Instant::now() >= state.deadline {
        return jsonrpc_error(id, -32000, "delegation deadline reached");
    }

    let seq = state.seq.fetch_add(1, Ordering::Relaxed);
    let tool_call = ToolCall {
        id: format!("mcp-bridge-{seq}"),
        name: name.to_string(),
        arguments: arguments.clone(),
        signature: None,
    };

    let started = Instant::now();
    let outcome = {
        let mut rt = state.runtime.lock().await;
        if !rt.registry.contains(name) || rt.registry.is_codemode_only(name) {
            return jsonrpc_error(
                id,
                -32602,
                &format!("tool '{name}' is not exposed to this harness"),
            );
        }
        let BridgeRuntime { sandbox, registry } = &mut *rt;
        run_call_with(
            CallInput {
                call: &tool_call,
                turn: seq,
                origin: CallOrigin::Harness(state.agent.clone()),
                timeout: TimeoutPolicy::Deadline(state.deadline),
            },
            sandbox,
            registry,
            None,
            None,
        )
        .await
    };
    let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let denials = outcome.tool_denials();
    let (args_preview, _, _) = truncate(arguments.to_string(), PREVIEW_CAP);
    let (out_preview, _, _) = truncate(outcome.result.content.clone(), PREVIEW_CAP);

    if let Some(p) = &state.progress {
        let suffix = if outcome.result.is_error {
            format!(" ({duration_ms}ms, error)")
        } else {
            format!(" ({duration_ms}ms)")
        };
        p(&format!(
            "mcp: {}{suffix}",
            crate::safe_text::safe_line(name)
        ));
    }

    {
        let mut summary = state.summary.lock().unwrap_or_else(|e| e.into_inner());
        summary.calls.push(HarnessBridgeCall {
            tool: name.to_string(),
            arguments: args_preview,
            duration_ms,
            is_error: outcome.result.is_error,
            kernel_denials: denials,
            output_preview: (!out_preview.is_empty()).then_some(out_preview),
        });
        summary.audit.extend(outcome.audit);
        summary.audit.extend(outcome.proxy_audit);
        summary.proxy_events.extend(outcome.proxy_events);
    }

    jsonrpc_result(
        id,
        json!({
            "content": [{
                "type": "text",
                "text": outcome.result.content,
            }],
            "isError": outcome.result.is_error,
        }),
    )
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn json_response(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn verify_bearer(header: Option<&hyper::header::HeaderValue>, expected_digest: &[u8; 32]) -> bool {
    let Some(raw) = header.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    if token.is_empty() {
        return false;
    }
    let presented = sha256_bytes(token.as_bytes());
    constant_time_eq_32(&presented, expected_digest)
}

fn generate_bearer_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    fill_random_bytes(&mut bytes)?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn fill_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let mut offset = 0;
        while offset < buf.len() {
            // SAFETY: `buf[offset..]` is a valid writable slice of length `buf.len() - offset`.
            let ret = unsafe {
                libc::getrandom(buf[offset..].as_mut_ptr().cast(), buf.len() - offset, 0)
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("CSPRNG getrandom failed: {err}"));
            }
            offset += ret as usize;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Read as _;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
        f.read_exact(buf)
            .map_err(|e| format!("failed to read /dev/urandom: {e}"))
    }
}

/// Validate that a stdio-shim bridge URL targets `127.0.0.1:<port>/mcp` strictly so the shim can
/// never be pointed at an external or non-loopback endpoint.
pub fn validate_loopback_bridge_url(url: &str) -> Result<(), String> {
    let rest = url.strip_prefix("http://127.0.0.1:").ok_or_else(|| {
        format!("invalid mcp bridge URL (must be http://127.0.0.1:<port>/mcp): {url}")
    })?;
    let (port_str, path) = rest
        .split_once('/')
        .ok_or_else(|| format!("invalid mcp bridge URL (missing path): {url}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid mcp bridge port in URL: {url}"))?;
    if port == 0 || path != "mcp" {
        return Err(format!("invalid mcp bridge URL: {url}"));
    }
    Ok(())
}

/// Entry point for the hidden `bee mcp-bridge` stdio-to-loopback shim subcommand.
///
/// Reads newline-delimited JSON-RPC frames on stdin, forwards each to the authenticated loopback
/// MCP bridge (`BEE_MCP_BRIDGE_URL` + `BEE_MCP_BRIDGE_TOKEN`) with `.no_proxy()`, and writes each
/// JSON response back to stdout.
pub fn run_stdio_shim() -> ExitCode {
    let Ok(url) = std::env::var(BRIDGE_URL_ENV) else {
        eprintln!("bee mcp-bridge: missing {BRIDGE_URL_ENV}");
        return ExitCode::from(2);
    };
    if let Err(e) = validate_loopback_bridge_url(&url) {
        eprintln!("bee mcp-bridge: {e}");
        return ExitCode::from(2);
    }
    let Ok(token) = std::env::var(BRIDGE_TOKEN_ENV) else {
        eprintln!("bee mcp-bridge: missing {BRIDGE_TOKEN_ENV}");
        return ExitCode::from(2);
    };
    if token.is_empty() {
        eprintln!("bee mcp-bridge: empty {BRIDGE_TOKEN_ENV}");
        return ExitCode::from(2);
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("bee mcp-bridge: failed to start runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(stdio_shim_loop(&url, &token)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bee mcp-bridge: {e}");
            ExitCode::from(1)
        }
    }
}

async fn stdio_shim_loop(url: &str, token: &str) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| format!("http client build: {e}"))?;
    let auth_header = format!("Bearer {token}");
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = stdin
        .next_line()
        .await
        .map_err(|e| format!("stdin read: {e}"))?
    {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match client
            .post(url)
            .header("Authorization", &auth_header)
            .header("Content-Type", "application/json")
            .body(trimmed.to_string())
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => {
                // Bridge shut down or closed the port — exit cleanly.
                break;
            }
        };
        if resp.status() == reqwest::StatusCode::ACCEPTED
            || resp.status() == reqwest::StatusCode::NO_CONTENT
        {
            continue;
        }
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("bridge response read: {e}"))?;
        if !status.is_success() && text.trim().is_empty() {
            return Err(format!("bridge returned HTTP {status}"));
        }
        let single_line = text.trim();
        if !single_line.is_empty() {
            stdout
                .write_all(single_line.as_bytes())
                .await
                .map_err(|e| format!("stdout write: {e}"))?;
            stdout
                .write_all(b"\n")
                .await
                .map_err(|e| format!("stdout write: {e}"))?;
            stdout
                .flush()
                .await
                .map_err(|e| format!("stdout flush: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bridge_url_validation_is_strict() {
        assert!(validate_loopback_bridge_url("http://127.0.0.1:43210/mcp").is_ok());
        assert!(validate_loopback_bridge_url("http://127.0.0.1:0/mcp").is_err());
        assert!(validate_loopback_bridge_url("http://127.0.0.1:43210/other").is_err());
        assert!(validate_loopback_bridge_url("https://127.0.0.1:43210/mcp").is_err());
        assert!(validate_loopback_bridge_url("http://evil.example:43210/mcp").is_err());
        assert!(validate_loopback_bridge_url("http://127.0.0.1:43210@evil.example/mcp").is_err());
    }

    #[test]
    fn bearer_verification_rejects_missing_wrong_and_accepts_exact() {
        let token = generate_bearer_token().expect("token");
        assert_eq!(token.len(), 64);
        let digest = sha256_bytes(token.as_bytes());
        let ok = hyper::header::HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
        let wrong = hyper::header::HeaderValue::from_static("Bearer deadbeef");
        let empty = hyper::header::HeaderValue::from_static("Bearer ");
        let basic = hyper::header::HeaderValue::from_static("Basic abc");
        assert!(verify_bearer(Some(&ok), &digest));
        assert!(!verify_bearer(Some(&wrong), &digest));
        assert!(!verify_bearer(Some(&empty), &digest));
        assert!(!verify_bearer(Some(&basic), &digest));
        assert!(!verify_bearer(None, &digest));
    }
}
