//! Sandboxed stdio transport for MCP servers (004-mcp-client, T017).
//!
//! The child is built with [`Sandbox::tool_command`] — the same path as `bash` and the file tools —
//! so it joins the episode's scope cgroup, is env-stripped, and is hardened. The resulting
//! `std::process::Command` (which carries the cgroup-join `pre_exec` closure) is converted to a
//! `tokio::process::Command` and handed to rmcp's [`TokioChildProcess`].
//!
//! The R3 spike (`episode::mcp_cgroup_spike`) proves the cgroup-join survives rmcp's `process-wrap`
//! wrapper (Constitution III); source analysis shows a wrapper-less `CommandWrap` preserves the
//! inner command's `pre_exec` (research R3/§3.2).

use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::transport::TokioChildProcess;
use tokio::io::AsyncReadExt;

use crate::sandbox::Sandbox;

use super::config::McpServerConfig;
use super::policy::McpPolicy;

/// Maximum bytes of recent stdio MCP server `stderr` retained for error diagnostics.
pub const STDERR_TAIL_BYTES: usize = 4096;

/// Bounded, thread-safe tail ring capturing a stdio MCP server's `stderr` in a background task.
#[derive(Clone)]
pub struct StderrTail {
    inner: Arc<Mutex<VecDeque<u8>>>,
    max_bytes: usize,
    closed: tokio::sync::watch::Receiver<bool>,
}

impl StderrTail {
    /// Create a new bounded tail buffer and its EOF completion sender.
    pub fn new(max_bytes: usize) -> (Self, tokio::sync::watch::Sender<bool>) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        (
            Self {
                inner: Arc::new(Mutex::new(VecDeque::with_capacity(max_bytes.min(4096)))),
                max_bytes,
                closed: rx,
            },
            tx,
        )
    }

    /// Append `chunk`, dropping oldest bytes if the ring exceeds `max_bytes`.
    pub fn push(&self, chunk: &[u8]) {
        if self.max_bytes == 0 || chunk.is_empty() {
            return;
        }
        let mut buf = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if chunk.len() >= self.max_bytes {
            buf.clear();
            buf.extend(&chunk[chunk.len() - self.max_bytes..]);
            return;
        }
        buf.extend(chunk);
        let excess = buf.len().saturating_sub(self.max_bytes);
        if excess > 0 {
            buf.drain(..excess);
        }
    }

    /// Return the current captured stderr tail as UTF-8 text (skipping any leading continuation
    /// bytes left behind by ring wraparound).
    pub fn snapshot(&self) -> String {
        let buf = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if buf.is_empty() {
            return String::new();
        }
        let (a, b) = buf.as_slices();
        let mut bytes = Vec::with_capacity(a.len() + b.len());
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        let skip = bytes
            .iter()
            .take_while(|&&byte| byte & 0xC0 == 0x80)
            .count();
        String::from_utf8_lossy(&bytes[skip..]).trim().to_string()
    }

    /// Wait briefly (up to `wait`) for the stderr reader task to reach EOF (e.g. after a child
    /// crash/exit) before snapshotting the captured tail.
    pub async fn snapshot_settled(&self, wait: Duration) -> String {
        if !*self.closed.borrow() {
            let mut rx = self.closed.clone();
            let _ = tokio::time::timeout(wait, rx.wait_for(|&done| done)).await;
        }
        self.snapshot()
    }

    /// Format a diagnostic suffix (`" (stderr: ...)"`) when stderr captured non-empty output,
    /// waiting up to `wait` for EOF first.
    pub async fn format_suffix_settled(&self, wait: Duration) -> String {
        let text = self.snapshot_settled(wait).await;
        if text.is_empty() {
            String::new()
        } else {
            format!(" (stderr: {text})")
        }
    }
}

/// Build a hardened [`reqwest::Client`] for a remote MCP server (`TRIAGE f049`).
///
/// Validates `initial_url` against `policy` **before** opening any socket, disables ambient proxy
/// environment variables, bounds TCP/TLS connection setup to `connect_timeout`, and installs a
/// custom redirect policy via [`reqwest::redirect::Policy::custom`] that:
/// - caps redirect hops (`<= 5`) and aborts redirect loops;
/// - re-validates every redirect target URL against `policy` (`allow_host`) and refuses
///   loopback/private/link-local/metadata IP SSRF targets and HTTPS-to-HTTP downgrades;
/// - when `has_bearer_auth` (`token_env` or `auth = "oauth"`) is set, refuses any cross-origin redirect
///   (`scheme`, `host`, or `port` differs from `initial_url`).
pub fn build_remote_http_client(
    policy: &McpPolicy,
    initial_url: &str,
    has_bearer_auth: bool,
    connect_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let initial = policy.validate_remote_url(initial_url)?;
    let policy_clone = policy.clone();
    let redirect = reqwest::redirect::Policy::custom(move |attempt| {
        match policy_clone.validate_redirect(
            &initial,
            attempt.previous(),
            attempt.url(),
            has_bearer_auth,
        ) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    });
    reqwest::Client::builder()
        .redirect(redirect)
        .no_proxy()
        .connect_timeout(connect_timeout)
        .build()
        .map_err(|e| format!("failed to build MCP HTTP client: {e}"))
}

/// The call context an MCP stdio server runs under: `mcp:<name>` for its lifetime.
pub fn mcp_call(name: &str) -> crate::sandbox::CallContext {
    crate::sandbox::CallContext {
        call_id: format!("mcp:{name}"),
        turn: 0,
        origin: crate::sandbox::CallOrigin::Mcp(name.to_string()),
    }
}

/// Spawn a stdio MCP server as a sandboxed child and wrap it as an rmcp child-process transport.
///
/// `stderr` is piped into a bounded background tail buffer ([`StderrTail`]) so stdout stays clean
/// for JSON-RPC framing while recent stderr diagnostics are preserved on spawn/crash/disconnect.
/// Returns the transport ready to hand to `().serve(...)`, the child's `tgid` (024 FR-027,
/// research R8), and the [`StderrTail`] handle.
pub fn spawn_stdio_with_stderr(
    sandbox: &Sandbox,
    config: &McpServerConfig,
) -> Result<(TokioChildProcess, Option<u32>, StderrTail), String> {
    let command = config
        .command
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            format!(
                "mcp server '{}': stdio transport requires `command`",
                config.name
            )
        })?;

    // Same spawn path as built-in tools: cgroup join (under enforce) + env strip + hardening. The
    // server is its own long-lived caller, `mcp:<name>`, so under interception its traffic carries
    // that attribution rather than whichever tool call happened to be running (019 T042).
    let std_cmd = sandbox
        .tool_command_as(&mcp_call(&config.name), command, &config.args)
        .map_err(|e| format!("mcp server '{}': {e}", config.name))?;

    let mut cmd = tokio::process::Command::from(std_cmd);
    for (k, v) in &config.env {
        cmd.env(k, v);
    }
    cmd.kill_on_drop(true);

    // Pipe stderr into a bounded background tail buffer so JSON-RPC stdout framing is undisturbed
    // while startup/crash/disconnect diagnostics preserve recent stderr output.
    TokioChildProcess::builder(cmd)
        .stderr(Stdio::piped())
        .spawn()
        .map(|(proc, stderr_opt)| {
            let tgid = proc.id();
            let (tail, closed_tx) = StderrTail::new(STDERR_TAIL_BYTES);
            if let Some(mut stderr) = stderr_opt {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let reader_tail = tail.clone();
                    handle.spawn(async move {
                        let mut chunk = [0u8; 1024];
                        loop {
                            match stderr.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => reader_tail.push(&chunk[..n]),
                            }
                        }
                        let _ = closed_tx.send(true);
                    });
                } else {
                    let _ = closed_tx.send(true);
                }
            } else {
                let _ = closed_tx.send(true);
            }
            (proc, tgid, tail)
        })
        .map_err(|e| format!("mcp server '{}': spawn {command}: {e}", config.name))
}

/// [`spawn_stdio_with_stderr`], discarding the returned [`StderrTail`] handle while still draining
/// child stderr in the background.
pub fn spawn_stdio(
    sandbox: &Sandbox,
    config: &McpServerConfig,
) -> Result<(TokioChildProcess, Option<u32>), String> {
    let (proc, tgid, _stderr) = spawn_stdio_with_stderr(sandbox, config)?;
    Ok((proc, tgid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_tail_keeps_most_recent_bytes_and_skips_split_utf8() {
        let (tail, tx) = StderrTail::new(8);
        tail.push(b"abcdef");
        assert_eq!(tail.snapshot(), "abcdef");
        tail.push(b"123456");
        // Ring holds last 8 bytes: "ef123456"
        assert_eq!(tail.snapshot(), "ef123456");
        // Push a chunk larger than max_bytes containing a multi-byte char split at the front.
        tail.push("zzzzéok".as_bytes());
        let snap = tail.snapshot();
        assert!(snap.ends_with("ok"), "unexpected tail: {snap:?}");
        assert!(snap.len() <= 8);
        let _ = tx.send(true);
    }
}
