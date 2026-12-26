//! `McpBridge` — owns the connected MCP servers for one episode/REPL session and registers their
//! tools into the shared [`ToolRegistry`] (004-mcp-client).
//!
//! The bridge holds each server's `rmcp` [`RunningService`] (which owns the stdio child + background
//! task); dropping the bridge kills the children (kill-on-drop). `McpToolProxy`s in the registry
//! hold only a cheap [`Peer`] clone, so a late call after teardown returns a disconnected error
//! (FR-042).
//!
//! ## `tools/list_changed` (FR-043)
//! Each connected server is served with a `NotifyHandler` whose `on_tool_list_changed` re-fetches
//! the tool list and updates a shared cache, then sets the bridge-wide **dirty** flag. The agent
//! loop calls [`McpBridge::take_dirty`] each turn and, when set, re-registers the current tools so
//! the change reaches the model on its next turn.
//!
//! ## Attribution (024 FR-027)
//! A stdio server runs in the session's tool scope for its whole lifetime. Its own process's kernel
//! events are told apart by `tgid`, recorded at spawn and exposed by [`McpBridge::server_tgids`]. A
//! call made to the server keeps them in its audit, so its denials are fed back and can escalate;
//! otherwise the session records them under the server, never in an unrelated open call's audit.
//! Limits, until MCP servers run in their own scope (018-subagent-scopes):
//! - **processes a server spawns are not attributed**: their events stay in the tool scope's stream,
//!   and land in whichever call is open;
//! - the `tgid` is the pid in bee's own PID namespace. Inside a separate one (bee in a container) it
//!   does not match the kernel's, and server events fall back to the open call;
//! - a server that exits keeps its `tgid` entry, so a process that later reuses the pid is filed
//!   under the server.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::handler::client::ClientHandler;
use rmcp::model::Tool as RmcpTool;
use rmcp::service::{NotificationContext, Peer, RoleClient, RunningService};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClient, StreamableHttpClientTransportConfig,
};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::ServiceExt;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::ToolRegistry;

use super::config::{McpServerConfig, McpTransport};
use super::policy::McpPolicy;
use super::proxy::{
    disambiguate_mcp_tool_name, is_read_only_annotation, tool_schema, McpListResourcesProxy,
    McpReadResourceProxy, McpToolProxy,
};
use super::transport::{build_remote_http_client, spawn_stdio_with_stderr, StderrTail};

/// Stdio spawn + `initialize` handshake budget (NFR-005).
const STDIO_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Remote TCP + TLS + `initialize` handshake budget (NFR-005).
const REMOTE_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

/// One discovered MCP tool after filtering: bare name, namespaced schema, and whether its
/// [`rmcp::model::ToolAnnotations`] mark it read-only and non-destructive.
#[derive(Clone)]
struct DiscoveredTool {
    bare_name: String,
    schema: ToolSchema,
    read_only: bool,
}

/// A server's current tools. Shared between the server's [`NotifyHandler`] (which refreshes it on
/// `tools/list_changed`) and the bridge (which reads it to (re-)register proxies).
type SharedTools = Arc<Mutex<Vec<DiscoveredTool>>>;

/// Apply `allowed_tools`/`denied_tools` (FR-039), namespace/sanitize surviving schemas (FR-036),
/// and disambiguate any colliding sanitized names within this server.
fn filter_tools(cfg: &McpServerConfig, tools: &[RmcpTool]) -> Vec<DiscoveredTool> {
    let mut used_names = HashSet::new();
    tools
        .iter()
        .filter(|t| cfg.tool_allowed(&t.name))
        .map(|t| {
            let mut schema = tool_schema(&cfg.name, t);
            schema.name = disambiguate_mcp_tool_name(&schema.name, &mut used_names);
            DiscoveredTool {
                bare_name: t.name.to_string(),
                schema,
                read_only: is_read_only_annotation(t.annotations.as_ref()),
            }
        })
        .collect()
}

/// Whether the synthetic `list_resources` and `read_resource` tools should be exposed for `cfg`,
/// respecting `allowed_tools`/`denied_tools` and avoiding shadowing an explicit tool of the same
/// bare name.
fn resource_tools_enabled(
    cfg: &McpServerConfig,
    has_resources: bool,
    tools: &[DiscoveredTool],
) -> (bool, bool) {
    if !has_resources {
        return (false, false);
    }
    let list_ok = cfg.tool_allowed("list_resources")
        && !tools.iter().any(|t| t.bare_name == "list_resources");
    let read_ok =
        cfg.tool_allowed("read_resource") && !tools.iter().any(|t| t.bare_name == "read_resource");
    (list_ok, read_ok)
}

/// The `rmcp` client handler for one server. On a `tools/list_changed` notification it re-fetches the
/// tool list, re-filters/namespaces it into the shared cache, and flags the bridge dirty (FR-043).
struct NotifyHandler {
    cfg: McpServerConfig,
    tools: SharedTools,
    dirty: Arc<AtomicBool>,
    refreshing: tokio::sync::Mutex<()>,
}

impl ClientHandler for NotifyHandler {
    async fn on_tool_list_changed(&self, context: NotificationContext<RoleClient>) {
        let Ok(_refresh) = self.refreshing.try_lock() else {
            return;
        };
        let deadline = tokio::time::Instant::now() + STDIO_STARTUP_TIMEOUT;
        match discover_tools(&context.peer, deadline).await {
            Ok(tools) => {
                *self.tools.lock().expect("mcp tools lock") = filter_tools(&self.cfg, &tools);
                self.dirty.store(true, Ordering::SeqCst);
            }
            Err(error) => {
                // Retain the last known good tool list on transient refresh failure instead of
                // wiping all tools for this server.
                eprintln!(
                    "MCP tool refresh failed for {} (retaining last known good tool list): {error}",
                    self.cfg.name
                );
            }
        }
    }
}

// Bounds apply to discovery after transport decoding; rmcp's HTTP response decoder has its own
// allocation behavior and this does not claim a wire-level memory limit.
const DISCOVERY_PAGES: usize = 32;
const DISCOVERY_TOOLS: usize = 1024;
const DISCOVERY_BYTES: usize = 4 * 1024 * 1024;

struct DiscoveryBudget(usize);

impl std::io::Write for DiscoveryBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("MCP discovery byte budget exceeded"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn discover_tools(
    peer: &Peer<RoleClient>,
    deadline: tokio::time::Instant,
) -> Result<Vec<RmcpTool>, String> {
    let mut cursor = None;
    let mut cursors = std::collections::BTreeSet::new();
    let mut tools = Vec::new();
    let mut budget = DiscoveryBudget(DISCOVERY_BYTES);
    for _ in 0..DISCOVERY_PAGES {
        let params = cursor
            .take()
            .map(|cursor| rmcp::model::PaginatedRequestParams::default().with_cursor(Some(cursor)));
        let page = tokio::time::timeout_at(deadline, peer.list_tools(params))
            .await
            .map_err(|_| "MCP discovery deadline exceeded".to_string())?
            .map_err(|e| e.to_string())?;
        if tools.len().saturating_add(page.tools.len()) > DISCOVERY_TOOLS {
            return Err("MCP discovery tool count exceeded".into());
        }
        for tool in &page.tools {
            serde_json::to_writer(&mut budget, tool).map_err(|e| e.to_string())?;
        }
        tools.extend(page.tools);
        match page.next_cursor {
            None => return Ok(tools),
            Some(next) => {
                if next.len() > 4096 {
                    return Err("MCP discovery cursor exceeds byte budget".into());
                }
                if !cursors.insert(next.clone()) {
                    return Err("MCP discovery repeated a cursor".into());
                }
                cursor = Some(next);
            }
        }
    }
    Err("MCP discovery page count exceeded".into())
}

/// Lifecycle state of a configured MCP server.
#[derive(Debug, Clone)]
pub enum ServerStatus {
    /// Connected and its (filtered) tools registered.
    Connected,
    /// Was connected; the child crashed or the peer died (FR-042).
    Disconnected,
    /// Never became usable (spawn/initialize failed or timed out); carries the reason.
    Failed(String),
}

impl ServerStatus {
    pub fn label(&self) -> String {
        match self {
            ServerStatus::Connected => "connected".into(),
            ServerStatus::Disconnected => "disconnected".into(),
            ServerStatus::Failed(why) => format!("failed: {why}"),
        }
    }
}

/// The live `rmcp` handle for a connected server. Held for its RAII kill-on-drop; the `peer` is
/// cloned into each tool proxy.
struct ServerHandle {
    /// Owns the child + background task (+ the [`NotifyHandler`]). Held, not read — dropping it tears
    /// the connection down.
    #[allow(dead_code)]
    service: RunningService<RoleClient, NotifyHandler>,
    peer: Peer<RoleClient>,
}

/// One configured server and whatever we learned when connecting.
pub struct ConnectedServer {
    config: McpServerConfig,
    /// The server's current (filtered, namespaced) tools — refreshed on `tools/list_changed`.
    tools: SharedTools,
    /// Whether the server advertised the `resources` capability during `initialize`.
    has_resources: bool,
    status: ServerStatus,
    /// Dropped BEFORE `child_sandbox` (Rust drops fields in declaration order) so `rmcp` closes
    /// stdio and reaps the direct child before the cgroup scope is killed and removed.
    handle: Option<ServerHandle>,
    /// Dedicated per-server child scope sandbox (`enforce` builds; `None` in host/remote modes).
    child_sandbox: Option<Sandbox>,
    /// The stdio child's `tgid`, for attributing its kernel events in host mode (FR-027). `None`
    /// for a remote server or one that never connected.
    tgid: Option<u32>,
    /// Bounded stderr tail captured from a stdio child process for crash/disconnect diagnostics.
    stderr: Option<StderrTail>,
}

impl ConnectedServer {
    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }
    pub fn status(&self) -> &ServerStatus {
        &self.status
    }
    pub fn has_resources(&self) -> bool {
        self.has_resources
    }
    pub fn child_sandbox(&self) -> Option<&Sandbox> {
        self.child_sandbox.as_ref()
    }
    pub fn tool_count(&self) -> usize {
        let tools = self.tools.lock().expect("mcp tools lock");
        let (list_ok, read_ok) = resource_tools_enabled(&self.config, self.has_resources, &tools);
        tools.len() + usize::from(list_ok) + usize::from(read_ok)
    }
}

/// Manages the connected MCP servers for an episode/REPL session.
pub struct McpBridge {
    policy: McpPolicy,
    servers: BTreeMap<String, ConnectedServer>,
    /// Set by any server's [`NotifyHandler`] on `tools/list_changed`; the loop consumes it via
    /// [`McpBridge::take_dirty`] to re-register tools for the next turn (FR-043).
    dirty: Arc<AtomicBool>,
}

impl McpBridge {
    /// A disabled bridge (no servers). Used when `[mcp]` is absent or `enabled = false`.
    pub fn disabled() -> Self {
        McpBridge {
            policy: McpPolicy::default(),
            servers: BTreeMap::new(),
            dirty: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Connect the configured servers under `policy`, spawning stdio children in `sandbox`.
    ///
    /// Never fails the episode: a server that cannot connect is recorded as [`ServerStatus::Failed`]
    /// and simply contributes no tools (Constitution I, fail-closed capability absence).
    pub async fn connect(policy: McpPolicy, sandbox: &Sandbox) -> Self {
        Self::connect_with_auth_dir(policy, sandbox, super::oauth::default_auth_dir()).await
    }

    /// [`McpBridge::connect`], reading `auth = "oauth"` sign-ins from `auth_dir` instead of bee's
    /// state directory. Only loads stored credentials: a session never starts a sign-in.
    pub async fn connect_with_auth_dir(
        policy: McpPolicy,
        sandbox: &Sandbox,
        auth_dir: Option<PathBuf>,
    ) -> Self {
        let dirty = Arc::new(AtomicBool::new(false));
        let mut servers = BTreeMap::new();
        if policy.enabled {
            let max = policy.max_servers as usize;
            for cfg in policy.servers.iter().take(max) {
                let server = match cfg.transport {
                    McpTransport::Stdio => connect_stdio(cfg, sandbox, dirty.clone()).await,
                    McpTransport::Sse | McpTransport::StreamableHttp => {
                        connect_remote(cfg, &policy, auth_dir.as_deref(), dirty.clone()).await
                    }
                };
                servers.insert(cfg.name.clone(), server);
            }
        }
        McpBridge {
            policy,
            servers,
            dirty,
        }
    }

    /// Consume the dirty flag: returns `true` (and resets it) if a `tools/list_changed` notification
    /// arrived since the last call. The loop uses this to decide whether to re-register tools.
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::SeqCst)
    }

    /// Register one [`McpToolProxy`] per surviving tool of each connected server into `registry`
    /// (FR-036/FR-039), plus `mcp__{server}__list_resources` and `mcp__{server}__read_resource`
    /// when the server advertises the `resources` capability.
    pub fn register_into(&self, registry: &mut ToolRegistry) {
        for (name, srv) in &self.servers {
            if !matches!(srv.status, ServerStatus::Connected) {
                continue;
            }
            let Some(handle) = &srv.handle else { continue };
            let timeout = srv.config.effective_tool_timeout(&self.policy);
            let tools = srv.tools.lock().expect("mcp tools lock").clone();
            let (list_ok, read_ok) = resource_tools_enabled(&srv.config, srv.has_resources, &tools);
            let codemode = srv.config.codemode;
            let remote = !matches!(srv.config.transport, McpTransport::Stdio);
            let insert_proxy = |registry: &mut ToolRegistry, proxy: Box<dyn crate::tools::Tool>| {
                if codemode {
                    registry.insert_codemode_only(proxy);
                } else {
                    registry.insert(proxy);
                }
            };
            for tool in tools {
                let proxy = McpToolProxy::new(
                    name,
                    tool.bare_name,
                    tool.schema,
                    handle.peer.clone(),
                    timeout,
                )
                .with_read_only(tool.read_only)
                .with_remote(remote)
                .with_stderr(srv.stderr.clone());
                insert_proxy(registry, Box::new(proxy));
            }
            if list_ok {
                let proxy = McpListResourcesProxy::new(name, handle.peer.clone(), timeout)
                    .with_remote(remote)
                    .with_stderr(srv.stderr.clone());
                insert_proxy(registry, Box::new(proxy));
            }
            if read_ok {
                let proxy = McpReadResourceProxy::new(name, handle.peer.clone(), timeout)
                    .with_remote(remote)
                    .with_stderr(srv.stderr.clone());
                insert_proxy(registry, Box::new(proxy));
            }
        }
    }

    /// The connected servers, for the `/mcp` REPL command and status reporting (US10).
    pub fn servers(&self) -> impl Iterator<Item = (&str, &ConnectedServer)> {
        self.servers.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Each connected stdio server's own process, as `(name, tgid)` (FR-027). The session hands these
    /// to its sandbox so the server's kernel events are recorded under it.
    pub fn server_tgids(&self) -> Vec<(String, u32)> {
        self.servers
            .iter()
            .filter(|(_, s)| matches!(s.status, ServerStatus::Connected))
            .filter_map(|(name, s)| Some((name.clone(), s.tgid?)))
            .collect()
    }

    /// The policy this bridge was built from (exposes the domain allowlist for `/mcp`).
    pub fn policy(&self) -> &McpPolicy {
        &self.policy
    }

    /// A human-readable multi-line summary for the REPL `/mcp` command (US10): each server's
    /// transport, status, and tool count, plus the domain allow/deny lists.
    pub fn summary(&self) -> String {
        if !self.policy.enabled {
            return "MCP: disabled".to_string();
        }
        let mut out = format!("MCP: {} server(s)", self.servers.len());
        for (name, srv) in &self.servers {
            let transport = match srv.config.transport {
                McpTransport::Stdio => "stdio",
                McpTransport::Sse => "sse",
                McpTransport::StreamableHttp => "streamable_http",
            };
            let mode = if srv.config.codemode {
                " [codemode]"
            } else {
                ""
            };
            out.push_str(&format!(
                "\n  {name} [{transport}]{mode} — {} ({} tools)",
                srv.status.label(),
                srv.tool_count()
            ));
        }
        let join = |ps: &[super::policy::DomainPattern]| {
            ps.iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "\n  allowed_domains: [{}]",
            join(&self.policy.allowed_domains)
        ));
        out.push_str(&format!(
            "\n  denied_domains: [{}]",
            join(&self.policy.denied_domains)
        ));
        out
    }

    /// Tear down: drop every server handle, killing stdio children and tearing down any per-server
    /// child scopes (`cgroup.kill`). Consumes the bridge.
    pub fn teardown(mut self) {
        for (_, mut srv) in std::mem::take(&mut self.servers) {
            drop(srv.handle.take());
            if let Some(sb) = srv.child_sandbox.take() {
                let _ = sb.teardown();
            }
        }
    }
}

fn failed_server(cfg: &McpServerConfig, why: String) -> ConnectedServer {
    ConnectedServer {
        config: cfg.clone(),
        tools: Arc::new(Mutex::new(Vec::new())),
        has_resources: false,
        status: ServerStatus::Failed(why),
        handle: None,
        child_sandbox: None,
        tgid: None,
        stderr: None,
    }
}

/// After the `initialize` handshake, inspect peer capabilities, fetch + filter the server's tools
/// into `shared`, and build the connected record. Shared by the stdio and remote paths.
async fn finalize_connection(
    cfg: &McpServerConfig,
    running: RunningService<RoleClient, NotifyHandler>,
    shared: SharedTools,
    deadline: tokio::time::Instant,
) -> ConnectedServer {
    let (has_tools, has_resources) = match running.peer().peer_info() {
        Some(info) => (
            info.capabilities.tools.is_some(),
            info.capabilities.resources.is_some(),
        ),
        None => (true, false),
    };
    let tools = if has_tools || !has_resources {
        match discover_tools(running.peer(), deadline).await {
            Ok(t) => t,
            Err(e) => return failed_server(cfg, format!("list_tools failed: {e}")),
        }
    } else {
        Vec::new()
    };
    *shared.lock().expect("mcp tools lock") = filter_tools(cfg, &tools);
    let peer = running.peer().clone();
    ConnectedServer {
        config: cfg.clone(),
        tools: shared,
        has_resources,
        status: ServerStatus::Connected,
        handle: Some(ServerHandle {
            service: running,
            peer,
        }),
        child_sandbox: None,
        tgid: None,
        stderr: None,
    }
}

/// Build the `NotifyHandler` + shared cache for a server about to connect.
fn handler_for(cfg: &McpServerConfig, dirty: Arc<AtomicBool>) -> (NotifyHandler, SharedTools) {
    let shared: SharedTools = Arc::new(Mutex::new(Vec::new()));
    let handler = NotifyHandler {
        cfg: cfg.clone(),
        tools: shared.clone(),
        dirty,
        refreshing: tokio::sync::Mutex::new(()),
    };
    (handler, shared)
}

/// Connect one stdio MCP server: spawn it sandboxed (in a dedicated per-server sibling scope under
/// `enforce`), run the `initialize` handshake under the startup budget, then finalize. Never
/// panics — any failure yields a [`ServerStatus::Failed`] server with no tools (fail-closed,
/// Constitution I).
async fn connect_stdio(
    cfg: &McpServerConfig,
    sandbox: &Sandbox,
    dirty: Arc<AtomicBool>,
) -> ConnectedServer {
    let deadline = tokio::time::Instant::now() + STDIO_STARTUP_TIMEOUT;
    // Under interception the server gets its own proxy credential for its lifetime, issued (and
    // acknowledged) before it can make a request (019 T042). A no-op without `[policy.http]`.
    if tokio::time::timeout_at(
        deadline,
        sandbox.begin_side_call(&super::transport::mcp_call(&cfg.name)),
    )
    .await
    .is_err()
    {
        return failed_server(cfg, "MCP credential setup deadline exceeded".into());
    }
    let child_sandbox = match sandbox.mcp_child_sandbox(&cfg.name) {
        Ok(sb) => sb,
        Err(e) => return failed_server(cfg, format!("mcp scope setup failed: {e}")),
    };
    let exec_sandbox = child_sandbox.as_ref().unwrap_or(sandbox);
    let (transport, tgid, stderr) = match spawn_stdio_with_stderr(exec_sandbox, cfg) {
        Ok(t) => t,
        Err(e) => return failed_server(cfg, e),
    };
    let (handler, shared) = handler_for(cfg, dirty);
    let running = match tokio::time::timeout_at(deadline, handler.serve(transport)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let suffix = stderr
                .format_suffix_settled(Duration::from_millis(50))
                .await;
            return failed_server(cfg, format!("initialize failed: {e}{suffix}"));
        }
        Err(_) => {
            let suffix = stderr
                .format_suffix_settled(Duration::from_millis(50))
                .await;
            return failed_server(
                cfg,
                format!(
                    "initialize timed out (>{}s){suffix}",
                    STDIO_STARTUP_TIMEOUT.as_secs()
                ),
            );
        }
    };
    let mut server = finalize_connection(cfg, running, shared, deadline).await;
    match &mut server.status {
        ServerStatus::Connected => {
            server.tgid = tgid;
            server.child_sandbox = child_sandbox;
            server.stderr = Some(stderr);
        }
        ServerStatus::Failed(why) => {
            let suffix = stderr
                .format_suffix_settled(Duration::from_millis(50))
                .await;
            if !suffix.is_empty() {
                why.push_str(&suffix);
            }
        }
        ServerStatus::Disconnected => {}
    }
    server
}

/// Connect one remote MCP server over Streamable HTTP. The domain gate is checked **first** — a
/// refused domain yields a `Failed` server with **no transport opened** (SC-021), and every HTTP
/// redirect hop is re-validated against `policy` (`TRIAGE f049`). The `token_env` value (if any)
/// becomes the `Authorization: Bearer` header (FR-041); it is never logged. An `auth = "oauth"`
/// server wraps the same hardened client in rmcp's `AuthClient` over its stored sign-in
/// (MOON-333); without a usable sign-in it fails alone, with the `bee mcp login` hint.
async fn connect_remote(
    cfg: &McpServerConfig,
    policy: &McpPolicy,
    auth_dir: Option<&Path>,
    dirty: Arc<AtomicBool>,
) -> ConnectedServer {
    let url = match cfg.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) => u,
        None => return failed_server(cfg, "remote transport requires `url`".into()),
    };

    let token_env_name = cfg
        .token_env
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    // Either kind of credential makes a cross-origin redirect a leak, so both refuse one.
    let has_credentials = token_env_name.is_some() || cfg.uses_oauth();

    // Deny-by-default domain gate + hardened redirect-revalidating HTTP client BEFORE any socket
    // is opened (Constitution I, SC-021, TRIAGE f049).
    let client =
        match build_remote_http_client(policy, url, has_credentials, REMOTE_STARTUP_TIMEOUT) {
            Ok(c) => c,
            Err(reason) => return failed_server(cfg, reason),
        };

    // `transport = "sse"` is a deprecated alias for the Streamable-HTTP client (research R2); both
    // land here. (No logger to warn through; the deprecation is documented in the config contract.)
    let mut config = StreamableHttpClientTransportConfig::with_uri(url.to_string());
    let deadline = tokio::time::Instant::now() + REMOTE_STARTUP_TIMEOUT;

    if cfg.uses_oauth() {
        let authorized = match tokio::time::timeout_at(
            deadline,
            super::oauth::session_client(cfg, policy, auth_dir, client),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(reason)) => return failed_server(cfg, reason),
            Err(_) => {
                return failed_server(
                    cfg,
                    format!(
                        "OAuth token check timed out (>{}s)",
                        REMOTE_STARTUP_TIMEOUT.as_secs()
                    ),
                )
            }
        };
        return serve_remote(cfg, authorized, config, dirty, deadline, true).await;
    }

    if let Some(name) = token_env_name {
        // rmcp applies this via `bearer_auth`, i.e. it prepends "Bearer " — pass the raw token.
        if let Ok(token) = std::env::var(name) {
            if !token.is_empty() {
                config = config.auth_header(token);
            }
        }
    }
    serve_remote(cfg, client, config, dirty, deadline, false).await
}

/// Run the `initialize` handshake over a Streamable-HTTP client and finalize the connection. For an
/// OAuth server, a handshake the server rejects as unauthorized (a revoked token) fails with the
/// login hint.
async fn serve_remote<C: StreamableHttpClient>(
    cfg: &McpServerConfig,
    client: C,
    config: StreamableHttpClientTransportConfig,
    dirty: Arc<AtomicBool>,
    deadline: tokio::time::Instant,
    oauth: bool,
) -> ConnectedServer {
    let transport = StreamableHttpClientTransport::with_client(client, config);
    let (handler, shared) = handler_for(cfg, dirty);
    let running = match tokio::time::timeout_at(deadline, handler.serve(transport)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) if oauth && super::oauth::is_auth_failure(&e) => {
            return failed_server(
                cfg,
                format!(
                    "the server rejected the stored sign-in — {}",
                    super::oauth::login_hint(&cfg.name)
                ),
            )
        }
        Ok(Err(e)) => return failed_server(cfg, format!("initialize failed: {e}")),
        Err(_) => {
            return failed_server(
                cfg,
                format!(
                    "initialize timed out (>{}s)",
                    REMOTE_STARTUP_TIMEOUT.as_secs()
                ),
            )
        }
    };
    finalize_connection(cfg, running, shared, deadline).await
}

/// The bridge's tools change when a server sends `tools/list_changed`; turn start refreshes them
/// through [`crate::turn::RefreshHook`] (004 FR-043, 024 FR-030).
impl crate::turn::ToolRefresh for McpBridge {
    fn take_dirty(&self) -> bool {
        McpBridge::take_dirty(self)
    }

    fn reregister(&self, registry: &mut ToolRegistry) {
        registry.remove_mcp_tools();
        self.register_into(registry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn discovery_fixture(mode: &'static str) -> RunningService<RoleClient, ()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                let Some(id) = request.get("id") else {
                    continue;
                };
                let result = if request["method"] == "initialize" {
                    serde_json::json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}})
                } else if mode == "stall" {
                    continue;
                } else if mode == "repeat" {
                    serde_json::json!({"tools": [], "nextCursor": "same"})
                } else if mode == "oversize" {
                    let tool =
                        serde_json::json!({"name": "tool", "inputSchema": {"type": "object"}});
                    serde_json::json!({"tools": vec![tool; DISCOVERY_TOOLS + 1]})
                } else {
                    serde_json::json!({"tools": []})
                };
                let response = serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result});
                if write
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        ().serve(client).await.unwrap()
    }

    #[tokio::test]
    async fn discovery_limits_apply_after_a_successful_handshake() {
        for (mode, expected) in [
            ("stall", "deadline"),
            ("repeat", "cursor"),
            ("oversize", "count"),
        ] {
            let service = discovery_fixture(mode).await;
            let error = discover_tools(
                service.peer(),
                tokio::time::Instant::now() + Duration::from_millis(100),
            )
            .await
            .unwrap_err();
            assert!(error.contains(expected), "{mode}: {error}");
            service.cancel().await.unwrap();
        }
        let service = discovery_fixture("empty").await;
        assert!(discover_tools(
            service.peer(),
            tokio::time::Instant::now() + Duration::from_secs(1)
        )
        .await
        .unwrap()
        .is_empty());
        service.cancel().await.unwrap();
    }

    #[test]
    fn disabled_bridge_registers_nothing() {
        let bridge = McpBridge::disabled();
        let mut registry = ToolRegistry::new();
        bridge.register_into(&mut registry);
        assert!(registry.schemas().is_empty());
        assert!(!bridge.take_dirty());
    }

    #[tokio::test]
    async fn connect_disabled_policy_is_empty() {
        let bridge = McpBridge::connect(McpPolicy::default(), &Sandbox::host(vec![])).await;
        assert_eq!(bridge.servers().count(), 0);
    }

    #[tokio::test]
    async fn resource_capable_peer_exposes_parallel_safe_remote_provenance_tools() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let Some(id) = req.get("id") else { continue };
                let result = match req["method"].as_str().unwrap_or("") {
                    "initialize" => serde_json::json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": { "resources": {} },
                        "serverInfo": { "name": "res-fixture", "version": "1.0" }
                    }),
                    "resources/list" => serde_json::json!({
                        "resources": [
                            { "uri": "memo://doc", "name": "Doc", "mimeType": "text/plain" }
                        ]
                    }),
                    "resources/read" => serde_json::json!({
                        "contents": [
                            { "uri": "memo://doc", "mimeType": "text/plain", "text": "untrusted memo body" }
                        ]
                    }),
                    _ => serde_json::json!({}),
                };
                let resp = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result });
                if write
                    .write_all(format!("{resp}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let cfg = McpServerConfig {
            name: "kb".into(),
            transport: McpTransport::Stdio,
            command: Some("true".into()),
            args: vec![],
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
        let (handler, shared) = handler_for(&cfg, Arc::new(AtomicBool::new(false)));
        let running = handler.serve(client).await.unwrap();
        let connected = finalize_connection(
            &cfg,
            running,
            shared,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert!(connected.has_resources());
        assert_eq!(connected.tool_count(), 2);

        let mut servers = BTreeMap::new();
        servers.insert("kb".into(), connected);
        let bridge = McpBridge {
            policy: McpPolicy {
                enabled: true,
                ..Default::default()
            },
            servers,
            dirty: Arc::new(AtomicBool::new(false)),
        };

        let mut reg = ToolRegistry::new();
        bridge.register_into(&mut reg);
        assert_eq!(reg.mcp_server("mcp__kb__list_resources"), Some("kb"));
        assert_eq!(reg.mcp_server("mcp__kb__read_resource"), Some("kb"));

        let sandbox = Sandbox::host(vec![]);
        let list_res = reg
            .execute(
                &crate::provider::ToolCall {
                    id: "c1".into(),
                    name: "mcp__kb__list_resources".into(),
                    arguments: serde_json::json!({}),
                    signature: None,
                },
                &sandbox,
            )
            .await;
        assert!(!list_res.is_error, "{}", list_res.content);
        assert!(list_res.content.contains("memo://doc"));
        assert_eq!(
            list_res.provenance,
            crate::provider::Provenance::Remote {
                source: "mcp:kb".into()
            }
        );

        let read_res = reg
            .execute(
                &crate::provider::ToolCall {
                    id: "c2".into(),
                    name: "mcp__kb__read_resource".into(),
                    arguments: serde_json::json!({ "uri": "memo://doc" }),
                    signature: None,
                },
                &sandbox,
            )
            .await;
        assert!(!read_res.is_error, "{}", read_res.content);
        assert_eq!(read_res.content, "untrusted memo body");
        assert_eq!(
            read_res.provenance,
            crate::provider::Provenance::Remote {
                source: "mcp:kb".into()
            }
        );

        reg.remove_mcp_tools();
        assert!(reg.schemas().is_empty());

        // When `codemode = true`, tools are omitted from top-level schemas, annotated in
        // `summary()`, and discoverable via `mcp_list_tools` / `mcp_describe_tool`.
        let mut cm_bridge = bridge;
        cm_bridge.servers.get_mut("kb").unwrap().config.codemode = true;
        cm_bridge.register_into(&mut reg);
        assert!(reg.schemas().is_empty());
        assert!(reg.contains("mcp__kb__list_resources"));
        assert!(reg.is_codemode_only("mcp__kb__list_resources"));
        assert!(reg.contains("mcp_list_tools"));
        assert!(reg.contains("mcp_describe_tool"));
        assert!(cm_bridge.summary().contains("[codemode]"));
        cm_bridge.teardown();
    }

    #[tokio::test]
    async fn on_tool_list_changed_retains_last_known_good_tools_on_transient_failure() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (client, server) = tokio::io::duplex(8192);
        let refresh_failed = Arc::new(tokio::sync::Notify::new());
        let refresh_failed_srv = refresh_failed.clone();

        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            let mut list_calls = 0usize;
            while let Ok(Some(line)) = lines.next_line().await {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let Some(id) = req.get("id") else { continue };
                let resp = match req["method"].as_str().unwrap_or("") {
                    "initialize" => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": { "listChanged": true } },
                            "serverInfo": { "name": "flaky", "version": "1.0" }
                        }
                    }),
                    "tools/list" => {
                        list_calls += 1;
                        if list_calls == 1 {
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "tools": [{
                                        "name": "alpha",
                                        "inputSchema": { "type": "object" },
                                        "annotations": { "readOnlyHint": true }
                                    }]
                                }
                            })
                        } else {
                            refresh_failed_srv.notify_one();
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32603, "message": "transient backend error" }
                            })
                        }
                    }
                    _ => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                };
                if write
                    .write_all(format!("{resp}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = write.flush().await;
                if req["method"] == "tools/list" && list_calls == 1 {
                    let notif = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed"
                    });
                    let _ = write.write_all(format!("{notif}\n").as_bytes()).await;
                    let _ = write.flush().await;
                }
            }
        });

        let cfg = McpServerConfig {
            name: "flaky".into(),
            transport: McpTransport::StreamableHttp,
            command: None,
            args: vec![],
            env: Default::default(),
            url: Some("https://example.invalid/mcp".into()),
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };
        let dirty = Arc::new(AtomicBool::new(false));
        let (handler, shared) = handler_for(&cfg, dirty.clone());
        let running = handler.serve(client).await.unwrap();
        let connected = finalize_connection(
            &cfg,
            running,
            shared.clone(),
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert_eq!(connected.tool_count(), 1);

        // Wait for the server to answer the refresh request with an error, then let the handler finish.
        tokio::time::timeout(Duration::from_secs(2), refresh_failed.notified())
            .await
            .expect("refresh should be attempted");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let kept = shared.lock().expect("mcp tools lock").clone();
        assert_eq!(
            kept.len(),
            1,
            "transient refresh failure must keep last known good tools"
        );
        assert_eq!(kept[0].bare_name, "alpha");
        assert!(
            kept[0].read_only,
            "readOnlyHint annotation must be preserved"
        );
        assert!(
            !dirty.load(Ordering::SeqCst),
            "failed refresh should not mark bridge dirty"
        );
        drop(connected);
    }

    #[tokio::test]
    async fn connect_stdio_includes_stderr_tail_on_startup_failure() {
        let policy = McpPolicy {
            enabled: true,
            servers: vec![McpServerConfig {
                name: "broken".into(),
                transport: McpTransport::Stdio,
                command: Some("sh".into()),
                args: vec![
                    "-c".into(),
                    "echo 'fatal mcp boot error' >&2; exit 1".into(),
                ],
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
        };
        let bridge = McpBridge::connect(policy, &Sandbox::host(vec![])).await;
        let (_, srv) = bridge.servers().next().expect("server recorded");
        match srv.status() {
            ServerStatus::Failed(why) => {
                assert!(
                    why.contains("fatal mcp boot error"),
                    "expected stderr tail in startup error, got: {why}"
                );
            }
            other => panic!("expected Failed status, got {other:?}"),
        }
        bridge.teardown();
    }

    #[test]
    fn filter_tools_disambiguates_duplicate_names_within_provider_length_cap() {
        let cfg = McpServerConfig {
            name: "srv".into(),
            transport: McpTransport::Stdio,
            command: Some("true".into()),
            args: vec![],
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
        let t1 = RmcpTool::new("dup", "first", serde_json::Map::new());
        let t2 = RmcpTool::new("dup", "second", serde_json::Map::new());
        let out = filter_tools(&cfg, &[t1, t2]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].schema.name, "mcp__srv__dup");
        assert_eq!(out[1].schema.name, "mcp__srv__dup_2");
        assert_eq!(out[0].bare_name, "dup");
        assert_eq!(out[1].bare_name, "dup");
        assert!(crate::mcp::proxy::is_valid_provider_tool_name(
            &out[1].schema.name
        ));
    }
}
