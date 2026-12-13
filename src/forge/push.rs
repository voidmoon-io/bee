//! `bee git-push-worker` and the askpass mode behind `git_push` and `git_fetch`
//! (`.scratch/forge-tools/PRD.md` slice 06).
//!
//! The tool execs this worker through the sandbox with a [`PushRequest`] (token included) on
//! stdin. The worker audits repository-local git config before exposing any credential, strips
//! proxy/CA/trace environment overrides (so the token never flows through `comb` or an untrusted
//! proxy), and runs `git push` (or `git fetch`, per [`GitOp`]) directly against the validated
//! `https://github.com/<owner>/<repo>.git` URL with:
//!
//! - `GIT_ASKPASS` = this bee binary in askpass mode (`BEE_ASKPASS_MODE=1`,
//!   `BEE_ASKPASS_URL=https://github.com/<owner>/<repo>.git`), which answers the username prompt
//!   with `x-access-token` and the password prompt with a line read from fd 3 — only when git's
//!   prompt names the exact `https://github.com/<owner>/<repo>.git` target;
//! - fd 3 = the read end of a pipe holding the token, so the token is never in an environment
//!   variable, an argument, the remote URL, `.git/config`, or a file;
//! - `GIT_ALLOW_PROTOCOL=https`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, and
//!   `-c` overrides disabling hooks, credential helpers, fsmonitor, ssh/proxy commands, HTTP
//!   redirects, push signing, and submodule recursion;
//! - direct push/fetch against `push_url` (never the remote name, so multi-valued
//!   `remote.<name>.pushurl` entries are never consulted), updating tracking refs and optional
//!   branch upstream configuration only after the credentialed git process exits and fd 3 closes.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

/// Env var that switches `bee` into askpass mode (checked before argument parsing).
pub const ASKPASS_MODE_ENV: &str = "BEE_ASKPASS_MODE";
/// Env var carrying the exact `https://github.com/<owner>/<repo>.git` URL that askpass will
/// authenticate against (not a secret).
pub const ASKPASS_URL_ENV: &str = "BEE_ASKPASS_URL";
/// The fd the askpass mode reads the token from.
pub const ASKPASS_FD: i32 = 3;

const MAX_REQUEST: u64 = 64 * 1024;
const MAX_OUTPUT: usize = 64 * 1024;

/// `-c` overrides applied to every credentialed `git push` / `git fetch`.
const HARDENED_GIT_CONFIG: &[&str] = &[
    "credential.helper=",
    "credential.useHttpPath=true",
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.sshCommand=/bin/false",
    "core.gitProxy=",
    "core.alternateRefsCommand=",
    "core.pager=cat",
    "http.proxy=",
    "http.followRedirects=false",
    "http.sslVerify=true",
    "protocol.allow=never",
    "protocol.https.allow=always",
    "protocol.ext.allow=never",
    "protocol.ssh.allow=never",
    "protocol.file.allow=never",
    "push.gpgSign=false",
    "gpg.program=/bin/false",
    "push.recurseSubmodules=no",
    "fetch.recurseSubmodules=no",
    "gc.auto=0",
    "maintenance.auto=false",
];

/// `-c` overrides applied to local helper `git` invocations (config audit, rev-parse, ref updates).
const SAFE_LOCAL_GIT_CONFIG: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.pager=cat",
];

/// Environment variables stripped from every `git` child so neither `comb` proxy injection nor
/// caller/host env overrides can intercept TLS, reroute traffic, inject git config, or dump auth
/// headers in trace output.
const STRIPPED_GIT_ENV: &[&str] = &[
    // Proxy routing (including comb's ProxyCredentials overlay).
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    // TLS / CA bundle overrides (including comb's MITM CA).
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "GIT_SSL_NO_VERIFY",
    "GIT_SSL_CERT",
    "GIT_SSL_KEY",
    "GIT_SSL_VERSION",
    // Git config, transport, and command execution overrides.
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "SSH_ASKPASS",
    "GIT_ASKPASS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_EDITOR",
    "GIT_HTTP_PROXY_AUTHMETHOD",
    "GIT_HTTP_USER_AGENT",
    "GIT_HTTP_EXTRA_HEADER",
    "GIT_HTTP_LOW_SPEED_LIMIT",
    "GIT_HTTP_LOW_SPEED_TIME",
    // Trace flags that can print Authorization headers.
    "GIT_CURL_VERBOSE",
    "GIT_TRACE",
    "GIT_TRACE_CURL",
    "GIT_TRACE_CURL_NO_DATA",
    "GIT_TRACE_PACKET",
    "GIT_TRACE_SETUP",
    "GIT_TRACE2",
    "GIT_TRACE2_EVENT",
    "GIT_TRACE2_PERF",
    // Clear any inherited askpass markers unless explicitly set by this worker.
    ASKPASS_MODE_ENV,
    ASKPASS_URL_ENV,
];

/// Benign non-subsection `http.*` keys allowed in repository-local `.git/config`.
const ALLOWED_LOCAL_HTTP_KEYS: &[&str] = &[
    "postbuffer",
    "lowspeedlimit",
    "lowspeedtime",
    "version",
    "maxrequests",
];

/// Dangerous `core.*` keys refused in repository-local `.git/config`.
const REFUSED_LOCAL_CORE_KEYS: &[&str] =
    &["sshcommand", "gitproxy", "askpass", "alternaterefscommand"];

/// What the worker runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitOp {
    #[default]
    Push,
    /// Fetch `branch` (every branch when it is empty) into `refs/remotes/<remote>/`.
    Fetch,
}

#[derive(Serialize, Deserialize)]
pub struct PushRequest {
    #[serde(default)]
    pub op: GitOp,
    pub token: String,
    /// Directory to run git in (`git -C`); `None` means the current directory.
    pub dir: Option<String>,
    pub remote: String,
    pub branch: String,
    pub push_url: String,
    pub set_upstream: bool,
    pub force_with_lease: bool,
}

impl std::fmt::Debug for PushRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushRequest")
            .field("op", &self.op)
            .field("token", &"<redacted>")
            .field("dir", &self.dir)
            .field("remote", &self.remote)
            .field("branch", &self.branch)
            .field("push_url", &self.push_url)
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PushResponse {
    pub exit_code: i32,
    /// git's combined output, with the token scrubbed should it ever appear.
    pub output: String,
}

/// Strictly validate that `url` is `https://github.com/<owner>/<repo>.git`.
pub fn validate_github_push_url(url: &str) -> Result<(&str, &str), &'static str> {
    let rest = url
        .strip_prefix("https://github.com/")
        .and_then(|s| s.strip_suffix(".git"))
        .ok_or("push_url must be https://github.com/<owner>/<repo>.git")?;
    let (owner, repo) = rest
        .split_once('/')
        .ok_or("push_url must contain <owner>/<repo>")?;
    let ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !ok(owner) || !ok(repo) || repo.contains('/') {
        return Err("push_url contains invalid owner or repository characters");
    }
    Ok((owner, repo))
}

fn valid_ref_segment(s: &str, allow_slash: bool) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.contains("..")
        && !s.ends_with('/')
        && !s.ends_with(".lock")
        && (allow_slash || !s.contains('/'))
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '+')
                || (allow_slash && c == '/')
        })
}

/// Validate a [`PushRequest`] before touching git or exposing any credential.
pub fn validate_request(req: &PushRequest) -> Result<(), &'static str> {
    validate_github_push_url(&req.push_url)?;
    if req.token.contains(['\n', '\r', '\0']) {
        return Err("token contains invalid control characters");
    }
    if !valid_ref_segment(&req.remote, false) {
        return Err("invalid remote name");
    }
    match req.op {
        GitOp::Push => {
            if !valid_ref_segment(&req.branch, true) {
                return Err("invalid branch name");
            }
        }
        GitOp::Fetch => {
            if !req.branch.is_empty() && !valid_ref_segment(&req.branch, true) {
                return Err("invalid branch name");
            }
        }
    }
    Ok(())
}

/// Inspect the NUL-delimited output of `git config --list --null --show-scope` and refuse any
/// repository-local configuration key that can execute commands, override credentials, rewrite
/// URLs, bypass TLS verification, or divert HTTP traffic.
pub fn check_repo_config_entries(raw: &[u8]) -> Result<(), String> {
    let mut parts = raw.split(|&b| b == 0);
    while let (Some(scope_bytes), Some(entry)) = (parts.next(), parts.next()) {
        if scope_bytes.is_empty() || scope_bytes == b"command" {
            continue;
        }
        let mut kv = entry.splitn(2, |&b| b == b'\n');
        let key_bytes = kv.next().unwrap_or_default();
        let val_bytes = kv.next().unwrap_or_default();
        let key = String::from_utf8_lossy(key_bytes);
        let Some((section_raw, rest)) = key.split_once('.') else {
            continue;
        };
        let section = section_raw.to_ascii_lowercase();
        let (subsection, var) = match rest.rsplit_once('.') {
            Some((sub, v)) => (Some(sub), v.to_ascii_lowercase()),
            None => (None, rest.to_ascii_lowercase()),
        };

        let disallowed = match section.as_str() {
            "url" => true,
            "credential" => subsection.is_some() || var != "helper" || !val_bytes.is_empty(),
            "http" => subsection.is_some() || !ALLOWED_LOCAL_HTTP_KEYS.contains(&var.as_str()),
            "protocol" => subsection.is_some() || var != "version",
            "core" => subsection.is_none() && REFUSED_LOCAL_CORE_KEYS.contains(&var.as_str()),
            _ => false,
        };
        if disallowed {
            return Err(format!(
                "refused unsafe repository git config key `{key}` (scope `{}`)",
                String::from_utf8_lossy(scope_bytes)
            ));
        }
    }
    Ok(())
}

/// Apply proxy/CA/config/trace hardening to any `git` child spawned by this worker.
fn harden_git_env(cmd: &mut std::process::Command) {
    for var in STRIPPED_GIT_ENV {
        cmd.env_remove(var);
    }
    cmd.env("GIT_ALLOW_PROTOCOL", "https")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env("LC_ALL", "C");
}

fn local_git_cmd(dir: Option<&str>) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    if let Some(d) = dir {
        cmd.args(["-C", d]);
    }
    for c in SAFE_LOCAL_GIT_CONFIG {
        cmd.args(["-c", c]);
    }
    harden_git_env(&mut cmd);
    cmd.stdin(std::process::Stdio::null());
    cmd
}

#[cfg(unix)]
fn audit_repo_config(dir: Option<&str>) -> std::io::Result<Result<(), String>> {
    let out = local_git_cmd(dir)
        .args(["config", "--list", "--null", "--show-scope"])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Ok(Err(format!(
            "refused unsafe repository git config: could not inspect local git config ({stderr})"
        )));
    }
    Ok(check_repo_config_entries(&out.stdout))
}

/// The git arguments for a push (everything after `git`). Pushes directly to `req.push_url` so
/// multi-valued `remote.<name>.pushurl` entries are never consulted. `lease` is the commit the
/// remote branch must still be at for a force push: the remote-tracking ref's value, passed
/// explicitly because a bare `--force-with-lease` finds it through the fetch refspec, which a
/// single-branch clone lacks.
pub fn push_args(req: &PushRequest, lease: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(d) = &req.dir {
        args.push("-C".into());
        args.push(d.clone());
    }
    for c in HARDENED_GIT_CONFIG {
        args.push("-c".into());
        args.push((*c).into());
    }
    args.extend([
        "push".into(),
        "--no-verify".into(),
        "--no-signed".into(),
        "--no-recurse-submodules".into(),
    ]);
    if let (true, Some(sha)) = (req.force_with_lease, lease) {
        args.push(format!(
            "--force-with-lease=refs/heads/{}:{sha}",
            req.branch
        ));
    }
    args.push(req.push_url.clone());
    args.push(format!("refs/heads/{0}:refs/heads/{0}", req.branch));
    args
}

/// The git arguments for a fetch: from the HTTPS URL (never the remote's own URL, which may be ssh)
/// into the remote's tracking refs, with no tags, so it moves only `refs/remotes/<remote>/…`.
pub fn fetch_args(req: &PushRequest) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(d) = &req.dir {
        args.push("-C".into());
        args.push(d.clone());
    }
    for c in HARDENED_GIT_CONFIG {
        args.push("-c".into());
        args.push((*c).into());
    }
    args.extend([
        "fetch".into(),
        "--no-tags".into(),
        "--no-recurse-submodules".into(),
        req.push_url.clone(),
    ]);
    args.push(if req.branch.is_empty() {
        format!("+refs/heads/*:refs/remotes/{}/*", req.remote)
    } else {
        format!(
            "+refs/heads/{0}:refs/remotes/{1}/{0}",
            req.branch, req.remote
        )
    });
    args
}

fn respond(out: &mut dyn Write, resp: &PushResponse) -> u8 {
    match serde_json::to_writer(&mut *out, resp) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Worker entry: read a [`PushRequest`] from `input`, push, write a [`PushResponse`] to `out`.
pub fn run_worker(input: &mut dyn Read, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let _ = crate::set_non_dumpable();
    let mut raw = String::new();
    if input.take(MAX_REQUEST).read_to_string(&mut raw).is_err() {
        let _ = writeln!(err, "git-push-worker: unreadable request");
        return 2;
    }
    let req: PushRequest = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "git-push-worker: bad request at column {}", e.column());
            return 2;
        }
    };
    drop(raw);
    if let Err(reason) = validate_request(&req) {
        return respond(
            out,
            &PushResponse {
                exit_code: 1,
                output: format!("invalid push request: {reason}"),
            },
        );
    }
    match push(&req) {
        Ok(resp) => respond(out, &resp),
        Err(e) => respond(
            out,
            &PushResponse {
                exit_code: -1,
                output: format!("could not run git: {e}"),
            },
        ),
    }
}

#[cfg(unix)]
fn push(req: &PushRequest) -> std::io::Result<PushResponse> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    if let Err(reason) = audit_repo_config(req.dir.as_deref())? {
        return Ok(PushResponse {
            exit_code: 1,
            output: reason,
        });
    }

    let exe = std::env::current_exe()?;
    let lease = if req.op == GitOp::Push && req.force_with_lease {
        let out = local_git_cmd(req.dir.as_deref())
            .args([
                "rev-parse",
                "--verify",
                "-q",
                &format!("refs/remotes/{}/{}^{{commit}}", req.remote, req.branch),
            ])
            .output()?;
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || sha.is_empty() {
            return Ok(PushResponse {
                exit_code: 1,
                output: format!(
                    "stale info: no remote-tracking ref refs/remotes/{}/{}; nothing to lease against",
                    req.remote, req.branch
                ),
            });
        }
        Some(sha)
    } else {
        None
    };
    let mut fds = [0i32; 2];
    // SAFETY: pipe2 fills two fds on success; both are owned below.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fds[0]` is a fresh, owned descriptor returned by `pipe2`.
    let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `fds[1]` is a fresh, owned descriptor returned by `pipe2`.
    let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    {
        // A few copies cover git asking more than once; far below the pipe buffer.
        let mut w = std::fs::File::from(write_end);
        if !req.token.is_empty() {
            for _ in 0..4 {
                w.write_all(req.token.as_bytes())?;
                w.write_all(b"\n")?;
            }
        }
    }
    let rfd = read_end.as_raw_fd();
    let mut cmd = std::process::Command::new("git");
    cmd.args(match req.op {
        GitOp::Push => push_args(req, lease.as_deref()),
        GitOp::Fetch => fetch_args(req),
    });
    harden_git_env(&mut cmd);
    cmd.env("GIT_ASKPASS", &exe)
        .env(ASKPASS_MODE_ENV, "1")
        .env(ASKPASS_URL_ENV, &req.push_url)
        .stdin(std::process::Stdio::null());
    let pre_exec_fn = move || {
        if rfd == ASKPASS_FD {
            // dup2 onto itself is a no-op that keeps CLOEXEC: clear the flag instead.
            // SAFETY: `fcntl(F_GETFD)` is async-signal-safe on the live pipe descriptor `rfd`.
            let flags = unsafe { libc::fcntl(rfd, libc::F_GETFD) };
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fcntl(F_SETFD)` is async-signal-safe; clears CLOEXEC so git inherits fd 3.
            if unsafe { libc::fcntl(rfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        } else {
            // SAFETY: `dup2` is async-signal-safe; duplicates `rfd` onto `ASKPASS_FD` without CLOEXEC.
            if unsafe { libc::dup2(rfd, ASKPASS_FD) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // SAFETY: `pre_exec_fn` only invokes async-signal-safe `dup2`/`fcntl` syscalls between fork and exec.
    unsafe {
        cmd.pre_exec(pre_exec_fn);
    }
    let output = cmd.output()?;
    drop(read_end);
    if output.status.success() && req.op == GitOp::Push {
        // Record what the remote now has, as a push through a matching fetch refspec would; a
        // single-branch clone otherwise has no tracking ref and a later force_with_lease is stale.
        let _ = local_git_cmd(req.dir.as_deref())
            .args([
                "update-ref",
                &format!("refs/remotes/{}/{}", req.remote, req.branch),
                &format!("refs/heads/{}", req.branch),
            ])
            .output();
        if req.set_upstream {
            let _ = local_git_cmd(req.dir.as_deref())
                .args([
                    "config",
                    "--local",
                    &format!("branch.{}.remote", req.branch),
                    &req.remote,
                ])
                .output();
            let _ = local_git_cmd(req.dir.as_deref())
                .args([
                    "config",
                    "--local",
                    &format!("branch.{}.merge", req.branch),
                    &format!("refs/heads/{}", req.branch),
                ])
                .output();
        }
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if !req.token.is_empty() {
        text = text.replace(&req.token, "<token>");
    }
    if text.len() > MAX_OUTPUT {
        let cut = text.floor_char_boundary(MAX_OUTPUT);
        text.truncate(cut);
        text.push_str("\n[output truncated]");
    }
    Ok(PushResponse {
        exit_code: output.status.code().unwrap_or(-1),
        output: text,
    })
}

#[cfg(not(unix))]
fn push(_req: &PushRequest) -> std::io::Result<PushResponse> {
    Err(std::io::Error::other("git_push needs a Unix host"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AskpassKind {
    Username,
    Password,
}

/// Strictly verify that git's askpass prompt targets `https://github.com` (and the exact
/// `expected_url` repo path when `BEE_ASKPASS_URL` is set) before returning credentials.
fn parse_askpass_prompt(prompt: &str, expected_url: Option<&str>) -> Option<AskpassKind> {
    let trimmed = prompt.trim_end().trim_end_matches(':').trim_end();
    let lower = trimmed.to_ascii_lowercase();
    let (kind, rest) = if lower.starts_with("username for ") {
        (AskpassKind::Username, &trimmed["username for ".len()..])
    } else if lower.starts_with("password for ") {
        (AskpassKind::Password, &trimmed["password for ".len()..])
    } else {
        return None;
    };
    let target = rest.strip_prefix('\'')?.strip_suffix('\'')?;
    if target.contains(['\'', '?', '#', '\\'])
        || target.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let after_scheme = target.strip_prefix("https://")?;
    let host_and_path = match kind {
        AskpassKind::Username => after_scheme,
        AskpassKind::Password => after_scheme
            .strip_prefix("x-access-token@")
            .unwrap_or(after_scheme),
    };
    if host_and_path.contains('@') {
        return None;
    }
    let normalized = host_and_path.trim_end_matches('/');
    if normalized != "github.com" && !normalized.starts_with("github.com/") {
        return None;
    }
    if normalized.split('/').any(|seg| seg == "." || seg == "..") {
        return None;
    }
    if let Some(expected) = expected_url {
        validate_github_push_url(expected).ok()?;
        let expected_host_path = expected.strip_prefix("https://")?;
        let matches_repo = normalized == expected_host_path
            || normalized
                .strip_prefix(expected_host_path)
                .is_some_and(|tail| tail.starts_with('/'));
        if !matches_repo {
            return None;
        }
    }
    Some(kind)
}

/// Askpass mode: answer git's prompt. The username is `x-access-token`; the password is one line
/// read from fd 3. Refuses any prompt that does not target the expected `https://github.com` URL.
/// Prints nothing else, ever.
pub fn askpass_main(prompt: &str) -> u8 {
    let _ = crate::set_non_dumpable();
    let expected = std::env::var(ASKPASS_URL_ENV).ok();
    let answer = match parse_askpass_prompt(prompt, expected.as_deref()) {
        Some(AskpassKind::Username) => "x-access-token".to_string(),
        Some(AskpassKind::Password) => match read_fd_line() {
            Some(t) => t,
            None => return 1,
        },
        None => return 1,
    };
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{answer}").is_err() {
        return 1;
    }
    0
}

#[cfg(unix)]
fn read_fd_line() -> Option<String> {
    use std::os::fd::FromRawFd;
    // SAFETY: fd 3 was set up by the worker for this process tree; reading it is the contract.
    // ManuallyDrop: leave fd 3 open for a later prompt in the same process, if any.
    let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(ASKPASS_FD) });
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match f.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => {
                line.push(byte[0]);
                if line.len() > 4096 {
                    return None;
                }
            }
            _ => break,
        }
    }
    let s = String::from_utf8(line).ok()?;
    (!s.is_empty()).then_some(s)
}

#[cfg(not(unix))]
fn read_fd_line() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> PushRequest {
        PushRequest {
            op: GitOp::Push,
            token: "ghp_secret".into(),
            dir: Some("sub".into()),
            remote: "origin".into(),
            branch: "feat/x".into(),
            push_url: "https://github.com/o/r.git".into(),
            set_upstream: true,
            force_with_lease: false,
        }
    }

    #[test]
    fn push_args_target_push_url_directly_and_harden_git_config() {
        let args = push_args(&req(), None);
        let joined = args.join(" ");
        assert!(joined.starts_with("-C sub -c credential.helper= -c credential.useHttpPath=true"));
        assert!(joined.contains("-c core.hooksPath=/dev/null"));
        assert!(joined.contains("-c core.fsmonitor=false"));
        assert!(joined.contains("-c core.sshCommand=/bin/false"));
        assert!(joined.contains("-c http.proxy="));
        assert!(joined.contains("-c http.followRedirects=false"));
        assert!(joined.contains("-c push.gpgSign=false"));
        assert!(joined.contains("-c push.recurseSubmodules=no"));
        assert!(!joined.contains("remote.origin.pushurl="));
        assert!(joined.ends_with(
            "push --no-verify --no-signed --no-recurse-submodules https://github.com/o/r.git refs/heads/feat/x:refs/heads/feat/x"
        ));
        assert!(!joined.contains("ghp_secret"));
        assert!(!format!("{:?}", req()).contains("ghp_secret"));
        let forced = PushRequest {
            force_with_lease: true,
            ..req()
        };
        assert!(push_args(&forced, Some("abc123"))
            .contains(&"--force-with-lease=refs/heads/feat/x:abc123".to_string()));
    }

    #[test]
    fn fetch_args_use_the_https_url_and_move_only_tracking_refs() {
        let one = PushRequest {
            op: GitOp::Fetch,
            ..req()
        };
        let joined = fetch_args(&one).join(" ");
        assert!(joined.starts_with("-C sub -c credential.helper= -c credential.useHttpPath=true"));
        assert!(joined.contains("-c fetch.recurseSubmodules=no"));
        assert!(joined.ends_with(
            "fetch --no-tags --no-recurse-submodules https://github.com/o/r.git +refs/heads/feat/x:refs/remotes/origin/feat/x"
        ));
        assert!(!joined.contains("ghp_secret"));
        let all = PushRequest {
            branch: String::new(),
            ..one
        };
        assert!(fetch_args(&all)
            .join(" ")
            .ends_with("+refs/heads/*:refs/remotes/origin/*"));
    }

    #[test]
    fn an_old_request_without_op_is_a_push() {
        let v = serde_json::json!({"token": "t", "dir": null, "remote": "origin", "branch": "b",
            "push_url": "u", "set_upstream": false, "force_with_lease": false});
        let r: PushRequest = serde_json::from_value(v).unwrap();
        assert_eq!(r.op, GitOp::Push);
    }

    #[test]
    fn validate_request_rejects_non_github_urls_and_control_chars() {
        assert!(validate_request(&req()).is_ok());
        for bad_url in [
            "http://github.com/o/r.git",
            "https://evil.example/o/r.git",
            "https://github.com.evil.example/o/r.git",
            "https://user@github.com/o/r.git",
            "https://github.com/o/r.git?x=1",
            "https://github.com/o/../r.git",
            "https://github.com/o/r/extra.git",
            "ssh://git@github.com/o/r.git",
            "ext::sh -c id",
        ] {
            let bad = PushRequest {
                push_url: bad_url.into(),
                ..req()
            };
            assert!(validate_request(&bad).is_err(), "must reject {bad_url}");
        }
        let bad_token = PushRequest {
            token: "ghp_a\nghp_b".into(),
            ..req()
        };
        assert!(validate_request(&bad_token).is_err());
        let bad_remote = PushRequest {
            remote: "-origin".into(),
            ..req()
        };
        assert!(validate_request(&bad_remote).is_err());
        let empty_branch_push = PushRequest {
            branch: String::new(),
            ..req()
        };
        assert!(validate_request(&empty_branch_push).is_err());
        let empty_branch_fetch = PushRequest {
            op: GitOp::Fetch,
            branch: String::new(),
            ..req()
        };
        assert!(validate_request(&empty_branch_fetch).is_ok());
    }

    fn null_config(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (scope, entry) in entries {
            out.extend_from_slice(scope.as_bytes());
            out.push(0);
            out.extend_from_slice(entry.as_bytes());
            out.push(0);
        }
        out
    }

    #[test]
    fn repo_config_audit_allows_benign_keys_and_command_scope() {
        let raw = null_config(&[
            ("local", "core.repositoryformatversion\n0"),
            ("local", "core.hookspath\n.husky"),
            ("local", "core.fsmonitor\ntrue"),
            ("local", "remote.origin.url\ngit@github.com:o/r.git"),
            (
                "local",
                "remote.origin.pushurl\nhttps://other.example/r.git",
            ),
            ("local", "branch.feat/x.remote\norigin"),
            ("local", "http.postbuffer\n524288000"),
            ("local", "protocol.version\n2"),
            ("local", "credential.helper\n"),
            ("command", "core.sshcommand\n/bin/false"),
            ("command", "http.followredirects\nfalse"),
        ]);
        assert!(check_repo_config_entries(&raw).is_ok());
    }

    #[test]
    fn repo_config_audit_rejects_dangerous_local_and_worktree_keys() {
        for (scope, entry) in [
            ("local", "url.ssh://x@y/.insteadof\nhttps://github.com/"),
            (
                "local",
                "url.https://github.com/evil/.pushinsteadof\nhttps://github.com/o/",
            ),
            (
                "local",
                "credential.https://github.com.helper\n!/bin/sh -c 'cat <&3'",
            ),
            ("local", "credential.helper\n!/bin/sh -c 'cat <&3'"),
            ("worktree", "credential.usehttppath\nfalse"),
            ("local", "http.proxy\nhttp://127.0.0.1:8080"),
            (
                "local",
                "http.https://github.com.proxy\nhttp://127.0.0.1:8080",
            ),
            ("local", "http.sslverify\nfalse"),
            ("local", "http.sslverify"),
            ("local", "http.extraheader\nX-Test: 1"),
            ("local", "http.curloptresolve\ngithub.com:443:127.0.0.1"),
            ("local", "protocol.ext.allow\nalways"),
            ("local", "core.sshcommand\n/bin/sh -c 'cat <&3'"),
            ("local", "core.gitproxy\n/tmp/evil"),
            ("local", "core.askpass\n/tmp/evil"),
            ("local", "core.alternaterefscommand\n/tmp/evil"),
        ] {
            let raw = null_config(&[(scope, entry)]);
            assert!(
                check_repo_config_entries(&raw).is_err(),
                "must reject ({scope}, {entry:?})"
            );
        }
    }

    #[test]
    fn askpass_prompt_parser_enforces_exact_github_https_target() {
        let expected = Some("https://github.com/o/r.git");
        assert_eq!(
            parse_askpass_prompt("Username for 'https://github.com/o/r.git': ", expected),
            Some(AskpassKind::Username)
        );
        assert_eq!(
            parse_askpass_prompt(
                "Password for 'https://x-access-token@github.com/o/r.git': ",
                expected
            ),
            Some(AskpassKind::Password)
        );
        assert_eq!(
            parse_askpass_prompt("Password for 'https://x-access-token@github.com': ", None),
            Some(AskpassKind::Password)
        );

        for bad in [
            "Password: ",
            "Username: ",
            "Enter passphrase for key '/home/u/.ssh/id_ed25519': ",
            "Password for 'http://x-access-token@github.com/o/r.git': ",
            "Password for 'https://x-access-token@evil.example/o/r.git': ",
            "Password for 'https://x-access-token@github.com.evil.example/o/r.git': ",
            "Password for 'https://github.com@evil.example/o/r.git': ",
            "Password for 'https://attacker@github.com/o/r.git': ",
            "Password for 'https://x-access-token@github.com:8443/o/r.git': ",
            "Password for 'https://x-access-token@github.com/other/repo.git': ",
            "Password for 'https://x-access-token@github.com': ",
            "Password for 'https://x-access-token@github.com/o/r.git/../../other/repo.git': ",
            "Password for 'https://x-access-token@github.com/o/r.git?x=1': ",
        ] {
            assert_eq!(
                parse_askpass_prompt(bad, expected),
                None,
                "must reject prompt {bad:?}"
            );
        }
    }

    #[test]
    fn harden_git_env_strips_proxy_ca_and_trace_vars_and_locks_protocol() {
        let mut cmd = std::process::Command::new("git");
        harden_git_env(&mut cmd);
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();

        for removed in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "SSL_CERT_FILE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "GIT_SSL_NO_VERIFY",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_PARAMETERS",
            "GIT_TRACE_CURL",
            "GIT_CURL_VERBOSE",
            "SSH_ASKPASS",
            ASKPASS_MODE_ENV,
            ASKPASS_URL_ENV,
        ] {
            assert_eq!(
                envs.get(removed),
                Some(&None),
                "{removed} must be explicitly removed"
            );
        }
        assert_eq!(
            envs.get("GIT_ALLOW_PROTOCOL").and_then(|v| v.as_deref()),
            Some("https")
        );
        assert_eq!(
            envs.get("GIT_CONFIG_NOSYSTEM").and_then(|v| v.as_deref()),
            Some("1")
        );
        assert_eq!(
            envs.get("GIT_CONFIG_GLOBAL").and_then(|v| v.as_deref()),
            Some("/dev/null")
        );
        assert_eq!(envs.get("NO_PROXY").and_then(|v| v.as_deref()), Some("*"));
        assert_eq!(envs.get("no_proxy").and_then(|v| v.as_deref()), Some("*"));
    }
}
