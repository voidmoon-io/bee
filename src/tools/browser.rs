//! `http_browse` — scoped headless Chromium/Chrome tool for client-side XSS, SPA, and DOM
//! testing, routed exclusively through the session's [`Interceptor`] proxy.
//!
//! ## Security invariants
//! - **Fail-closed on missing proxy:** refuses with [`UnavailableReason::InterceptorUnavailable`]
//!   unless `[policy.http]` is active and `bee proxy-worker` is running.
//! - **Pre-flight scope check:** only `http://` and `https://` URLs targeting an in-scope host in
//!   `[policy.http] targets` are admitted (never `file://`, `chrome://`, `javascript:`, or
//!   egress-only hosts).
//! - **100% proxy-routed:** Chromium is launched with `--proxy-server=http://127.0.0.1:<port>`
//!   and `--proxy-bypass-list=<-loopback>` so every navigation, subresource, redirect, and XHR/fetch
//!   passes through `bee proxy-worker` (enforced by `[policy.http]` and recorded in `.bee/http/`).
//! - **Per-call proxy auth only:** CDP `Fetch.authRequired` supplies the call's active proxy
//!   credential strictly when `authChallenge.source == "Proxy"`, never to target origin servers.
//! - **No TCP debug port:** drives CDP over `--remote-debugging-pipe` (fds 3/4) with an ephemeral
//!   `--user-data-dir` deleted on exit, spawned through [`Sandbox::tool_command`].
//! - **Untrusted framing:** every reply carries [`Provenance::Remote`] so rendered DOM, text,
//!   console logs, JS dialogs, and `eval` results reach the model inside `<untrusted-data>`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bee_core::compiler::{HttpScope, ScopeEntry};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::intercept::sidecar::Interceptor;
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::http::call_ctx;
use crate::tools::runtime::EffectClass;
use crate::tools::{Provenance, Tool, ToolOutcome, ToolResult, UnavailableReason};

const DEFAULT_WAIT_MS: u64 = 500;
const MAX_WAIT_MS: u64 = 10_000;
const DEFAULT_TIMEOUT_SECS: u64 = 15;
const MAX_TIMEOUT_SECS: u64 = 45;
const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_DOM_BYTES: usize = 32 * 1024;
const MAX_EVAL_BYTES: usize = 16 * 1024;
const MAX_CONSOLE_ENTRIES: usize = 50;
const MAX_DIALOG_ENTRIES: usize = 20;
const MAX_EXCEPTION_ENTRIES: usize = 20;
const MAX_COOKIES: usize = 32;
const MAX_HEADERS: usize = 32;

const BROWSER_CANDIDATES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
];

#[derive(Debug, Deserialize)]
struct BrowseArgs {
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    cookies: Vec<CookieArg>,
    #[serde(default)]
    eval: Option<String>,
    #[serde(default)]
    include_dom: bool,
    #[serde(default = "default_wait_ms")]
    wait_ms: u64,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
struct CookieArg {
    name: String,
    value: String,
    #[serde(default)]
    path: Option<String>,
}

fn default_wait_ms() -> u64 {
    DEFAULT_WAIT_MS
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

#[derive(Debug, Serialize)]
struct DialogEvent {
    #[serde(rename = "type")]
    kind: String,
    message: String,
    url: String,
}

#[derive(Debug, Serialize)]
struct ConsoleEvent {
    level: String,
    text: String,
}

#[derive(Debug, Serialize)]
struct BrowseOutput {
    requested_url: String,
    final_url: String,
    title: String,
    load_fired: bool,
    dialogs: Vec<DialogEvent>,
    console: Vec<ConsoleEvent>,
    exceptions: Vec<String>,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dom: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eval_result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eval_error: Option<String>,
}

/// Scoped headless Chromium/Chrome tool driven over CDP (`--remote-debugging-pipe`).
pub struct HttpBrowseTool {
    icpt: Option<Interceptor>,
}

impl HttpBrowseTool {
    pub fn new(icpt: Option<Interceptor>) -> Self {
        Self { icpt }
    }
}

#[async_trait::async_trait]
impl Tool for HttpBrowseTool {
    fn name(&self) -> &'static str {
        "http_browse"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "http_browse".into(),
            description: "Render an in-scope HTTP(S) URL in a scoped headless Chromium/Chrome \
                          browser routed through Bee's interception proxy. Executes client-side \
                          JavaScript, automatically captures and dismisses alert/confirm/prompt \
                          dialogs, collects console output and uncaught exceptions, returns \
                          rendered text (and optional DOM), and can evaluate a JS expression. \
                          Every network request the page triggers is enforced by [policy.http] \
                          and recorded in the exchange store."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "In-scope http:// or https:// URL to open."
                    },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional extra HTTP request headers."
                    },
                    "cookies": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "value": { "type": "string" },
                                "path": { "type": "string" }
                            },
                            "required": ["name", "value"]
                        },
                        "description": "Optional cookies to set for the target origin before navigating."
                    },
                    "eval": {
                        "type": "string",
                        "description": "Optional JavaScript expression to evaluate after load (supports top-level await)."
                    },
                    "include_dom": {
                        "type": "boolean",
                        "description": "Include truncated document.documentElement.outerHTML (up to 32 KiB). Default false."
                    },
                    "wait_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 10000,
                        "description": "Milliseconds to wait after page load for async scripts/dialogs (default 500, max 10000)."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 45,
                        "description": "Overall navigation + evaluation deadline in seconds (default 15, max 45)."
                    }
                },
                "required": ["url"]
            }),
        }
    }

    async fn call(&self, args: Value, sandbox: &Sandbox) -> ToolResult {
        let icpt = match &self.icpt {
            None => {
                return unavailable(
                    "this session has no [policy.http], so there is no interception proxy",
                );
            }
            Some(i) if !i.available().await => {
                return unavailable(
                    "the proxy worker is not running; http_browse stays unavailable rather than \
                     connecting directly",
                );
            }
            Some(i) => i.clone(),
        };

        let parsed: BrowseArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("http_browse", e.to_string()),
        };

        if parsed.headers.len() > MAX_HEADERS {
            return ToolResult::invalid_args(
                "http_browse",
                format!("at most {MAX_HEADERS} custom headers are allowed"),
            );
        }
        if parsed.cookies.len() > MAX_COOKIES {
            return ToolResult::invalid_args(
                "http_browse",
                format!("at most {MAX_COOKIES} cookies are allowed"),
            );
        }

        let target = match validate_target_url(&parsed.url, &icpt.http_scope()) {
            Ok(t) => t,
            Err(res) => return res,
        };

        let browser_bin = match resolve_browser_binary() {
            Ok(p) => p,
            Err(reason) => {
                return ToolOutcome::<()>::unavailable(reason).into_tool_result(|_| String::new());
            }
        };

        let ctx = call_ctx(sandbox);
        let proxy_port = icpt.port();
        let proxy_auth = icpt
            .token_for(&ctx.call_id)
            .map(|token| (ctx.call_id.clone(), token));
        let wait = Duration::from_millis(parsed.wait_ms.min(MAX_WAIT_MS));
        let timeout = Duration::from_secs(parsed.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));

        let profile_dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => {
                return ToolOutcome::<()>::failed(format!(
                    "failed to create ephemeral browser profile directory: {e}"
                ))
                .into_tool_result(|_| String::new());
            }
        };

        let mut chrome_args = vec![
            "--headless=new".to_string(),
            "--disable-gpu".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-extensions".to_string(),
            "--disable-background-networking".to_string(),
            "--disable-sync".to_string(),
            "--disable-component-update".to_string(),
            "--disable-dev-shm-usage".to_string(),
            "--mute-audio".to_string(),
            "--remote-debugging-pipe".to_string(),
            format!("--user-data-dir={}", profile_dir.path().display()),
            format!("--proxy-server=http://127.0.0.1:{proxy_port}"),
            "--proxy-bypass-list=<-loopback>".to_string(),
        ];
        if icpt.ca_cert_pem().is_some() {
            chrome_args.push("--ignore-certificate-errors".to_string());
        }
        chrome_args.push("about:blank".to_string());

        let cmd = match sandbox.tool_command(&browser_bin.to_string_lossy(), &chrome_args) {
            Ok(c) => c,
            Err(e) => {
                return ToolOutcome::<()>::failed(format!(
                    "failed to prepare sandboxed browser command: {e}"
                ))
                .into_tool_result(|_| String::new());
            }
        };

        let host_label = target.host.clone();
        let run_result = tokio::task::spawn_blocking(move || {
            let _keep_profile = profile_dir;
            run_cdp_session(cmd, target.url, parsed, proxy_auth, wait, timeout)
        })
        .await;

        let outcome = match run_result {
            Ok(Ok(out)) => out,
            Ok(Err(err)) => {
                return ToolOutcome::<()>::failed(err).into_tool_result(|_| String::new());
            }
            Err(join_err) => {
                return ToolOutcome::<()>::failed(format!(
                    "browser worker task aborted: {join_err}"
                ))
                .into_tool_result(|_| String::new());
            }
        };

        let json_text = match serde_json::to_string_pretty(&outcome) {
            Ok(s) => s,
            Err(e) => {
                return ToolOutcome::<()>::failed(format!("failed to encode browser output: {e}"))
                    .into_tool_result(|_| String::new());
            }
        };

        let mut text = json_text;
        for n in icpt.take_notices() {
            text.push_str("\n[bee] ");
            text.push_str(&crate::safe_text::safe_line(&n));
        }

        ToolResult::ok(text).with_provenance(Provenance::Remote {
            source: format!("http_browse:{host_label}"),
        })
    }
}

fn unavailable(detail: &str) -> ToolResult {
    ToolOutcome::<()>::unavailable(UnavailableReason::InterceptorUnavailable {
        detail: detail.into(),
    })
    .into_tool_result(|_| String::new())
}

#[derive(Debug)]
struct ValidatedTarget {
    url: String,
    host: String,
}

#[allow(clippy::result_large_err)]
fn validate_target_url(raw: &str, scope: &HttpScope) -> Result<ValidatedTarget, ToolResult> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| ToolResult::invalid_args("http_browse", format!("invalid url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ToolResult::invalid_args(
            "http_browse",
            format!(
                "only http:// and https:// URLs are allowed, got {:?}://",
                parsed.scheme()
            ),
        ));
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| ToolResult::invalid_args("http_browse", "URL is missing a host"))?;
    let host = bee_core::pattern::normalize_host(
        host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw),
    );
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ToolResult::invalid_args("http_browse", "URL is missing a port"))?;

    let matches_entry = |entry: &ScopeEntry| {
        entry.port == port && bee_core::pattern::normalize_host(&entry.host) == host
    };

    if scope.targets.iter().any(matches_entry) {
        return Ok(ValidatedTarget {
            url: parsed.to_string(),
            host,
        });
    }
    if scope.egress.iter().any(matches_entry) {
        return Err(
            ToolOutcome::<()>::unavailable(UnavailableReason::EgressOnly { host })
                .into_tool_result(|_| String::new()),
        );
    }
    Err(
        ToolOutcome::<()>::unavailable(UnavailableReason::OutOfScope {
            host,
            port,
            layer: "http_browse".into(),
        })
        .into_tool_result(|_| String::new()),
    )
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_browser_binary() -> Result<PathBuf, UnavailableReason> {
    if let Some(explicit) = std::env::var_os("BEE_BROWSER_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(explicit);
        if is_executable_file(&path) {
            return Ok(path);
        }
        return Err(UnavailableReason::BinaryMissing { path });
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for candidate in BROWSER_CANDIDATES {
                let p = dir.join(candidate);
                if is_executable_file(&p) {
                    return Ok(p);
                }
            }
        }
    }
    Err(UnavailableReason::BinaryMissing {
        path: PathBuf::from("google-chrome / chromium (or set BEE_BROWSER_BIN)"),
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n... [truncated, {} bytes total]", &s[..end], s.len())
}

#[cfg(unix)]
fn run_cdp_session(
    cmd: std::process::Command,
    url: String,
    args: BrowseArgs,
    proxy_auth: Option<(String, String)>,
    wait: Duration,
    timeout: Duration,
) -> Result<BrowseOutput, String> {
    let mut cdp = CdpPipe::spawn(cmd)?;
    let deadline = Instant::now() + timeout;
    let res = drive_cdp(&mut cdp, &url, &args, proxy_auth.as_ref(), wait, deadline);
    cdp.shutdown();
    res
}

#[cfg(not(unix))]
fn run_cdp_session(
    _cmd: std::process::Command,
    _url: String,
    _args: BrowseArgs,
    _proxy_auth: Option<(String, String)>,
    _wait: Duration,
    _timeout: Duration,
) -> Result<BrowseOutput, String> {
    Err("http_browse --remote-debugging-pipe is currently supported on Unix hosts only".into())
}

#[cfg(unix)]
struct CdpPipe {
    child: Child,
    writer: Option<std::fs::File>,
    rx: mpsc::Receiver<Value>,
    next_id: u64,
}

#[cfg(unix)]
fn bind_cdp_pipe_fds(child_in_fd: libc::c_int, child_out_fd: libc::c_int) -> std::io::Result<()> {
    let mut src_in = child_in_fd;
    let mut src_out = child_out_fd;

    if src_in == 3 || src_in == 4 {
        // SAFETY: `src_in` is a valid open pipe fd inherited by the forked child.
        let moved = unsafe { libc::fcntl(src_in, libc::F_DUPFD_CLOEXEC, 5) };
        if moved < 0 {
            return Err(std::io::Error::last_os_error());
        }
        src_in = moved;
    }
    if src_out == 3 || src_out == 4 {
        // SAFETY: `src_out` is a valid open pipe fd inherited by the forked child.
        let moved = unsafe { libc::fcntl(src_out, libc::F_DUPFD_CLOEXEC, 5) };
        if moved < 0 {
            return Err(std::io::Error::last_os_error());
        }
        src_out = moved;
    }

    // SAFETY: `src_in` is valid and not fd 3/4; `dup2` clears FD_CLOEXEC on fd 3.
    if unsafe { libc::dup2(src_in, 3) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `src_out` is valid and not fd 3/4; `dup2` clears FD_CLOEXEC on fd 4.
    if unsafe { libc::dup2(src_out, 4) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if src_in > 4 {
        // SAFETY: `src_in` is an extra duplicate fd `> 4` no longer needed after `dup2`.
        unsafe { libc::close(src_in) };
    }
    if src_out > 4 {
        // SAFETY: `src_out` is an extra duplicate fd `> 4` no longer needed after `dup2`.
        unsafe { libc::close(src_out) };
    }
    Ok(())
}

#[cfg(unix)]
impl CdpPipe {
    fn spawn(mut cmd: std::process::Command) -> Result<Self, String> {
        use std::os::unix::io::FromRawFd;
        use std::os::unix::process::CommandExt;

        let mut to_child = [-1 as libc::c_int; 2];
        // SAFETY: `to_child` is a valid 2-element stack array of `c_int`.
        if unsafe { libc::pipe(to_child.as_mut_ptr()) } != 0 {
            return Err(format!(
                "pipe(to_child) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut from_child = [-1 as libc::c_int; 2];
        // SAFETY: `from_child` is a valid 2-element stack array of `c_int`.
        if unsafe { libc::pipe(from_child.as_mut_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: closing newly opened valid pipe fds.
            unsafe { libc::close(to_child[0]) };
            // SAFETY: closing newly opened valid pipe fds.
            unsafe { libc::close(to_child[1]) };
            return Err(format!("pipe(from_child) failed: {err}"));
        }

        let child_in_fd = to_child[0];
        let parent_out_fd = to_child[1];
        let parent_in_fd = from_child[0];
        let child_out_fd = from_child[1];

        // Mark parent ends close-on-exec so Chrome never inherits them.
        // SAFETY: `parent_out_fd` is a valid open fd.
        unsafe { libc::fcntl(parent_out_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        // SAFETY: `parent_in_fd` is a valid open fd.
        unsafe { libc::fcntl(parent_in_fd, libc::F_SETFD, libc::FD_CLOEXEC) };

        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: `bind_cdp_pipe_fds` calls only async-signal-safe POSIX fd syscalls (`fcntl`,
        // `dup2`, `close`) in the forked child before exec to wire Chrome's CDP pipe to fds 3 and 4.
        unsafe {
            cmd.pre_exec(move || bind_cdp_pipe_fds(child_in_fd, child_out_fd));
        }

        let spawn_res = cmd.spawn();
        // Close child ends in parent regardless of spawn result.
        // SAFETY: closing child-side pipe fd in parent.
        unsafe { libc::close(child_in_fd) };
        // SAFETY: closing child-side pipe fd in parent.
        unsafe { libc::close(child_out_fd) };

        let child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                // SAFETY: closing parent pipe fd on spawn failure.
                unsafe { libc::close(parent_out_fd) };
                // SAFETY: closing parent pipe fd on spawn failure.
                unsafe { libc::close(parent_in_fd) };
                return Err(format!("failed to launch browser: {e}"));
            }
        };

        // SAFETY: `parent_out_fd` is exclusively owned by this `File`.
        let writer = unsafe { std::fs::File::from_raw_fd(parent_out_fd) };
        // SAFETY: `parent_in_fd` is exclusively owned by this `File`.
        let reader_file = unsafe { std::fs::File::from_raw_fd(parent_in_fd) };

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(reader_file);
            let mut buf = Vec::with_capacity(4096);
            loop {
                buf.clear();
                match reader.read_until(0u8, &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if buf.last() == Some(&0u8) {
                            buf.pop();
                        }
                        if buf.is_empty() {
                            continue;
                        }
                        if let Ok(val) = serde_json::from_slice::<Value>(&buf) {
                            if tx.send(val).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            child,
            writer: Some(writer),
            rx,
            next_id: 1,
        })
    }

    fn send(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<u64, String> {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let encoded = serde_json::to_vec(&msg).map_err(|e| format!("CDP encode error: {e}"))?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| "CDP pipe already closed".to_string())?;
        writer
            .write_all(&encoded)
            .and_then(|()| writer.write_all(&[0u8]))
            .and_then(|()| writer.flush())
            .map_err(|e| format!("CDP write error: {e}"))?;
        Ok(id)
    }

    fn recv_until(&self, deadline: Instant) -> Option<Value> {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        self.rx.recv_timeout(deadline - now).ok()
    }

    fn shutdown(&mut self) {
        // Closing fd 3 lets Chrome exit cleanly; follow up with kill + wait so no process leaks.
        let _ = self.writer.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
struct SessionState {
    session_id: Option<String>,
    load_fired: bool,
    dialogs: Vec<DialogEvent>,
    console: Vec<ConsoleEvent>,
    exceptions: Vec<String>,
}

#[cfg(unix)]
fn handle_cdp_event(
    cdp: &mut CdpPipe,
    msg: &Value,
    state: &mut SessionState,
    proxy_auth: Option<&(String, String)>,
) {
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return;
    };
    let params = msg.get("params").unwrap_or(&Value::Null);
    let sid = msg
        .get("sessionId")
        .and_then(Value::as_str)
        .or(state.session_id.as_deref());

    match method {
        "Page.loadEventFired" => {
            state.load_fired = true;
        }
        "Page.javascriptDialogOpening" => {
            if state.dialogs.len() < MAX_DIALOG_ENTRIES {
                state.dialogs.push(DialogEvent {
                    kind: params
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    message: truncate_utf8(
                        params.get("message").and_then(Value::as_str).unwrap_or(""),
                        1024,
                    ),
                    url: params
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
            let _ = cdp.send(
                "Page.handleJavaScriptDialog",
                json!({ "accept": true }),
                sid,
            );
        }
        "Fetch.authRequired" => {
            if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                let source = params
                    .get("authChallenge")
                    .and_then(|c| c.get("source"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let auth_resp = if source == "Proxy" {
                    if let Some((user, pass)) = proxy_auth {
                        json!({
                            "response": "ProvideCredentials",
                            "username": user,
                            "password": pass,
                        })
                    } else {
                        json!({ "response": "CancelAuth" })
                    }
                } else {
                    json!({ "response": "Default" })
                };
                let _ = cdp.send(
                    "Fetch.continueWithAuth",
                    json!({
                        "requestId": req_id,
                        "authChallengeResponse": auth_resp,
                    }),
                    sid,
                );
            }
        }
        "Fetch.requestPaused" => {
            if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                let _ = cdp.send("Fetch.continueRequest", json!({ "requestId": req_id }), sid);
            }
        }
        "Runtime.consoleAPICalled" => {
            if state.console.len() < MAX_CONSOLE_ENTRIES {
                let level = params
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("log")
                    .to_string();
                let parts: Vec<String> = params
                    .get("args")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|a| {
                        if let Some(s) = a.get("value").and_then(Value::as_str) {
                            s.to_string()
                        } else if let Some(v) = a.get("value") {
                            v.to_string()
                        } else if let Some(d) = a.get("description").and_then(Value::as_str) {
                            d.to_string()
                        } else {
                            a.get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string()
                        }
                    })
                    .collect();
                state.console.push(ConsoleEvent {
                    level,
                    text: truncate_utf8(&parts.join(" "), 1024),
                });
            }
        }
        "Runtime.exceptionThrown" if state.exceptions.len() < MAX_EXCEPTION_ENTRIES => {
            let details = params.get("exceptionDetails");
            let text = details
                .and_then(|d| {
                    d.get("exception")
                        .and_then(|e| e.get("description"))
                        .and_then(Value::as_str)
                        .or_else(|| d.get("text").and_then(Value::as_str))
                })
                .unwrap_or("uncaught exception");
            state.exceptions.push(truncate_utf8(text, 1024));
        }
        _ => {}
    }
}

#[cfg(unix)]
fn call_cdp(
    cdp: &mut CdpPipe,
    method: &str,
    params: Value,
    state: &mut SessionState,
    proxy_auth: Option<&(String, String)>,
    deadline: Instant,
) -> Result<Value, String> {
    let sid = state.session_id.clone();
    let id = cdp.send(method, params, sid.as_deref())?;
    loop {
        let Some(msg) = cdp.recv_until(deadline) else {
            return Err(format!("CDP call `{method}` timed out"));
        };
        if msg.get("id").and_then(Value::as_u64) == Some(id) {
            if let Some(err) = msg.get("error") {
                return Err(format!("CDP `{method}` failed: {err}"));
            }
            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
        handle_cdp_event(cdp, &msg, state, proxy_auth);
    }
}

#[cfg(unix)]
fn eval_js(
    cdp: &mut CdpPipe,
    expression: &str,
    state: &mut SessionState,
    proxy_auth: Option<&(String, String)>,
    deadline: Instant,
) -> Result<Result<Value, String>, String> {
    let res = call_cdp(
        cdp,
        "Runtime.evaluate",
        json!({
            "expression": expression,
            "awaitPromise": true,
            "returnByValue": true,
        }),
        state,
        proxy_auth,
        deadline,
    )?;
    if let Some(ex) = res.get("exceptionDetails") {
        let msg = ex
            .get("exception")
            .and_then(|e| e.get("description"))
            .and_then(Value::as_str)
            .or_else(|| ex.get("text").and_then(Value::as_str))
            .unwrap_or("JS evaluation threw an exception");
        return Ok(Err(truncate_utf8(msg, 2048)));
    }
    let val = res
        .get("result")
        .and_then(|r| r.get("value"))
        .cloned()
        .unwrap_or(Value::Null);
    Ok(Ok(val))
}

#[cfg(unix)]
fn drive_cdp(
    cdp: &mut CdpPipe,
    url: &str,
    args: &BrowseArgs,
    proxy_auth: Option<&(String, String)>,
    wait: Duration,
    deadline: Instant,
) -> Result<BrowseOutput, String> {
    let mut state = SessionState {
        session_id: None,
        load_fired: false,
        dialogs: Vec::new(),
        console: Vec::new(),
        exceptions: Vec::new(),
    };

    // Create a clean tab target and attach a flattened session.
    let created = call_cdp(
        cdp,
        "Target.createTarget",
        json!({ "url": "about:blank" }),
        &mut state,
        proxy_auth,
        deadline,
    )?;
    let target_id = created
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
        .to_string();

    let attached = call_cdp(
        cdp,
        "Target.attachToTarget",
        json!({ "targetId": target_id, "flatten": true }),
        &mut state,
        proxy_auth,
        deadline,
    )?;
    let session_id = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| "CDP Target.attachToTarget returned no sessionId".to_string())?
        .to_string();
    state.session_id = Some(session_id);

    call_cdp(
        cdp,
        "Page.enable",
        json!({}),
        &mut state,
        proxy_auth,
        deadline,
    )?;
    call_cdp(
        cdp,
        "Runtime.enable",
        json!({}),
        &mut state,
        proxy_auth,
        deadline,
    )?;
    call_cdp(
        cdp,
        "Network.enable",
        json!({}),
        &mut state,
        proxy_auth,
        deadline,
    )?;
    if proxy_auth.is_some() {
        call_cdp(
            cdp,
            "Fetch.enable",
            json!({ "handleAuthRequests": true }),
            &mut state,
            proxy_auth,
            deadline,
        )?;
    }

    if !args.headers.is_empty() {
        call_cdp(
            cdp,
            "Network.setExtraHTTPHeaders",
            json!({ "headers": args.headers }),
            &mut state,
            proxy_auth,
            deadline,
        )?;
    }
    for cookie in &args.cookies {
        let mut params = json!({
            "name": cookie.name,
            "value": cookie.value,
            "url": url,
        });
        if let Some(p) = &cookie.path {
            params["path"] = Value::String(p.clone());
        }
        call_cdp(
            cdp,
            "Network.setCookie",
            params,
            &mut state,
            proxy_auth,
            deadline,
        )?;
    }

    let nav = call_cdp(
        cdp,
        "Page.navigate",
        json!({ "url": url }),
        &mut state,
        proxy_auth,
        deadline,
    )?;
    if let Some(err_text) = nav.get("errorText").and_then(Value::as_str) {
        return Err(format!("navigation failed: {err_text}"));
    }

    // Pump events until Page.loadEventFired (or deadline).
    while !state.load_fired && Instant::now() < deadline {
        if let Some(msg) = cdp.recv_until(deadline) {
            handle_cdp_event(cdp, &msg, &mut state, proxy_auth);
        } else {
            break;
        }
    }

    // Allow async scripts/timers/dialogs to settle for `wait`.
    let settle_until = (Instant::now() + wait).min(deadline);
    while Instant::now() < settle_until {
        if let Some(msg) = cdp.recv_until(settle_until) {
            handle_cdp_event(cdp, &msg, &mut state, proxy_auth);
        } else {
            break;
        }
    }

    let (eval_result, eval_error) = if let Some(expr) = &args.eval {
        match eval_js(cdp, expr, &mut state, proxy_auth, deadline) {
            Ok(Ok(val)) => {
                let encoded = val.to_string();
                let bounded = if encoded.len() > MAX_EVAL_BYTES {
                    Value::String(truncate_utf8(&encoded, MAX_EVAL_BYTES))
                } else {
                    val
                };
                (Some(bounded), None)
            }
            Ok(Err(err)) => (None, Some(err)),
            Err(err) => (None, Some(err)),
        }
    } else {
        (None, None)
    };

    // Pump any dialogs or console events emitted by `eval`.
    let post_eval = (Instant::now() + Duration::from_millis(100)).min(deadline);
    while Instant::now() < post_eval {
        if let Some(msg) = cdp.recv_until(post_eval) {
            handle_cdp_event(cdp, &msg, &mut state, proxy_auth);
        } else {
            break;
        }
    }

    let snapshot_expr = if args.include_dom {
        "({ url: String(location.href || ''), title: String(document.title || ''), \
          text: String((document.body && document.body.innerText) || ''), \
          dom: String((document.documentElement && document.documentElement.outerHTML) || '') })"
    } else {
        "({ url: String(location.href || ''), title: String(document.title || ''), \
          text: String((document.body && document.body.innerText) || '') })"
    };

    let snap = eval_js(cdp, snapshot_expr, &mut state, proxy_auth, deadline)
        .ok()
        .and_then(Result::ok)
        .unwrap_or(Value::Null);

    let final_url = snap
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(url)
        .to_string();
    let title = snap
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let text = truncate_utf8(
        snap.get("text").and_then(Value::as_str).unwrap_or(""),
        MAX_TEXT_BYTES,
    );
    let dom = args.include_dom.then(|| {
        truncate_utf8(
            snap.get("dom").and_then(Value::as_str).unwrap_or(""),
            MAX_DOM_BYTES,
        )
    });

    Ok(BrowseOutput {
        requested_url: url.to_string(),
        final_url,
        title,
        load_fired: state.load_fired,
        dialogs: state.dialogs,
        console: state.console,
        exceptions: state.exceptions,
        text,
        dom,
        eval_result,
        eval_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::compiler::{Role, ScopeEntry};
    use bee_core::HttpLimits;

    fn test_scope() -> HttpScope {
        HttpScope {
            targets: vec![ScopeEntry {
                host: "127.0.0.1".into(),
                port: 8080,
                resolved: vec!["127.0.0.1".parse().unwrap()],
                role: Role::Target,
                enforced_by: Vec::new(),
            }],
            egress: vec![ScopeEntry {
                host: "cdn.example.test".into(),
                port: 443,
                resolved: Vec::new(),
                role: Role::Egress,
                enforced_by: Vec::new(),
            }],
            inspect: Vec::new(),
            insecure_upstream: Vec::new(),
            methods: bee_core::policy::default_http_methods(),
            limits: HttpLimits::default(),
        }
    }

    #[test]
    fn target_url_validation_allows_in_scope_and_refuses_others() {
        let scope = test_scope();

        let ok = validate_target_url("http://127.0.0.1:8080/page?name=1", &scope).unwrap();
        assert_eq!(ok.host, "127.0.0.1");

        // Disallowed schemes are rejected as invalid args.
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "chrome://version",
        ] {
            let err = validate_target_url(bad, &scope).unwrap_err();
            assert!(err.is_error, "{bad}");
            assert!(err.content.contains("only http://"), "{}", err.content);
        }

        // Egress-only host is refused as EgressOnly.
        let egress = validate_target_url("https://cdn.example.test/app.js", &scope).unwrap_err();
        assert!(egress.is_error);
        assert!(egress.content.contains("egress"), "{}", egress.content);

        // Out-of-scope host or port is refused as OutOfScope.
        let oos = validate_target_url("http://127.0.0.1:9999/", &scope).unwrap_err();
        assert!(oos.is_error);
        assert!(oos.content.contains("outside"), "{}", oos.content);
    }

    #[tokio::test]
    async fn tool_refuses_when_interceptor_is_absent() {
        let t = HttpBrowseTool::new(None);
        let res = t
            .call(
                json!({ "url": "http://127.0.0.1:8080/" }),
                &Sandbox::host(vec![]),
            )
            .await;
        assert!(res.is_error);
        assert!(res.content.contains("no [policy.http]"), "{}", res.content);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires headless Chrome/Chromium on PATH"]
    fn headless_chrome_renders_page_captures_alert_console_and_eval() {
        use std::io::Read;
        use std::net::TcpListener;

        let Ok(browser) = resolve_browser_binary() else {
            eprintln!("skipping headless chrome test: no chrome/chromium on PATH");
            return;
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let html = "<!doctype html><html><head><title>XSS Probe</title></head><body>\
                    <h1>Rendered OK</h1>\
                    <script>console.log('hello-console'); alert('XSS'); window.__probe = 42;</script>\
                    </body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        std::thread::spawn(move || {
            for stream in listener.incoming().take(4).flatten() {
                let mut s = stream;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });

        let profile = tempfile::tempdir().unwrap();
        let mut cmd = std::process::Command::new(&browser);
        cmd.args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-dev-shm-usage",
            "--mute-audio",
            "--remote-debugging-pipe",
            &format!("--user-data-dir={}", profile.path().display()),
            "about:blank",
        ]);

        let args = BrowseArgs {
            url: format!("http://127.0.0.1:{port}/"),
            headers: BTreeMap::new(),
            cookies: Vec::new(),
            eval: Some("window.__probe + 1".into()),
            include_dom: true,
            wait_ms: 250,
            timeout_secs: 20,
        };
        let out = run_cdp_session(
            cmd,
            args.url.clone(),
            args,
            None,
            Duration::from_millis(250),
            Duration::from_secs(20),
        )
        .expect("CDP session should succeed");

        assert!(out.load_fired);
        assert_eq!(out.title, "XSS Probe");
        assert!(out.text.contains("Rendered OK"), "text: {}", out.text);
        assert!(
            out.dialogs
                .iter()
                .any(|d| d.kind == "alert" && d.message == "XSS"),
            "expected alert('XSS') dialog, got {:?}",
            out.dialogs
        );
        assert!(
            out.console.iter().any(|c| c.text.contains("hello-console")),
            "expected console log, got {:?}",
            out.console
        );
        assert_eq!(out.eval_result, Some(json!(43)));
        assert!(out
            .dom
            .as_deref()
            .unwrap_or("")
            .contains("<h1>Rendered OK</h1>"));
    }
}
