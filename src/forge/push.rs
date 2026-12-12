//! `bee git-push-worker` and the askpass mode behind `git_push` and `git_fetch`
//! (`.scratch/forge-tools/PRD.md` slice 06).
//!
//! The tool execs this worker through the sandbox with a [`PushRequest`] (token included) on
//! stdin. The worker runs `git push` (or `git fetch`, per [`GitOp`]) with:
//!
//! - `GIT_ASKPASS` = this bee binary in askpass mode (`BEE_ASKPASS_MODE=1`), which answers the
//!   username prompt with `x-access-token` and the password prompt with a line read from fd 3;
//! - fd 3 = the read end of a pipe holding the token, so the token is never in an environment
//!   variable, an argument, the remote URL, `.git/config`, or a file;
//! - `credential.helper=` (no helper can store the token) and `core.hooksPath=/dev/null` (no repo
//!   hook runs while fd 3 is open);
//! - `remote.<name>.pushurl` = `https://github.com/<owner>/<repo>.git`, so an ssh remote pushes
//!   over HTTPS with the token while tracking refs and `-u` still use the remote's name. A fetch
//!   names the HTTPS URL directly, with a refspec into `refs/remotes/<name>/`.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

/// Env var that switches `bee` into askpass mode (checked before argument parsing).
pub const ASKPASS_MODE_ENV: &str = "BEE_ASKPASS_MODE";
/// The fd the askpass mode reads the token from.
pub const ASKPASS_FD: i32 = 3;

const MAX_REQUEST: u64 = 64 * 1024;
const MAX_OUTPUT: usize = 64 * 1024;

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

/// The git arguments for a push (everything after `git`). `lease` is the commit the remote branch
/// must still be at for a force push: the remote-tracking ref's value, passed explicitly because a
/// bare `--force-with-lease` finds it through the fetch refspec, which a single-branch clone lacks.
pub fn push_args(req: &PushRequest, lease: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(d) = &req.dir {
        args.push("-C".into());
        args.push(d.clone());
    }
    for c in [
        "credential.helper=".to_string(),
        "core.hooksPath=/dev/null".to_string(),
        format!("remote.{}.pushurl={}", req.remote, req.push_url),
    ] {
        args.push("-c".into());
        args.push(c);
    }
    args.push("push".into());
    if req.set_upstream {
        args.push("--set-upstream".into());
    }
    if let (true, Some(sha)) = (req.force_with_lease, lease) {
        args.push(format!(
            "--force-with-lease=refs/heads/{}:{sha}",
            req.branch
        ));
    }
    args.push(req.remote.clone());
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
    for c in ["credential.helper=", "core.hooksPath=/dev/null"] {
        args.push("-c".into());
        args.push(c.into());
    }
    args.extend(["fetch".into(), "--no-tags".into(), req.push_url.clone()]);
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

    let exe = std::env::current_exe()?;
    let lease = if req.op == GitOp::Push && req.force_with_lease {
        let mut q = std::process::Command::new("git");
        if let Some(d) = &req.dir {
            q.args(["-C", d]);
        }
        let out = q
            .args([
                "rev-parse",
                "--verify",
                "-q",
                &format!("refs/remotes/{}/{}^{{commit}}", req.remote, req.branch),
            ])
            .stdin(std::process::Stdio::null())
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
    // SAFETY: fresh fds from pipe2, owned exactly once.
    let (read_end, write_end) =
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    {
        // A few copies cover git asking more than once; far below the pipe buffer.
        let mut w = std::fs::File::from(write_end);
        for _ in 0..4 {
            w.write_all(req.token.as_bytes())?;
            w.write_all(b"\n")?;
        }
    }
    let rfd = read_end.as_raw_fd();
    let mut cmd = std::process::Command::new("git");
    cmd.args(match req.op {
        GitOp::Push => push_args(req, lease.as_deref()),
        GitOp::Fetch => fetch_args(req),
    })
    .env("GIT_ASKPASS", &exe)
    .env(ASKPASS_MODE_ENV, "1")
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("LC_ALL", "C")
    .env_remove("SSH_ASKPASS")
    .stdin(std::process::Stdio::null());
    // SAFETY: dup2 and fcntl are async-signal-safe. fd 3 ends up without CLOEXEC, so git and its
    // https helper (which runs askpass) inherit it.
    unsafe {
        cmd.pre_exec(move || {
            if rfd == ASKPASS_FD {
                // dup2 onto itself is a no-op that keeps CLOEXEC: clear the flag instead.
                let flags = libc::fcntl(rfd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(rfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(rfd, ASKPASS_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = cmd.output()?;
    drop(read_end);
    if output.status.success() && req.op == GitOp::Push {
        // Record what the remote now has, as a push through a matching fetch refspec would; a
        // single-branch clone otherwise has no tracking ref and a later force_with_lease is stale.
        let mut upd = std::process::Command::new("git");
        if let Some(d) = &req.dir {
            upd.args(["-C", d]);
        }
        let _ = upd
            .args([
                "update-ref",
                &format!("refs/remotes/{}/{}", req.remote, req.branch),
                &format!("refs/heads/{}", req.branch),
            ])
            .stdin(std::process::Stdio::null())
            .output();
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if !req.token.is_empty() {
        text = text.replace(&req.token, "<token>");
    }
    if text.len() > MAX_OUTPUT {
        let mut cut = MAX_OUTPUT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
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

/// Askpass mode: answer git's prompt. The username is `x-access-token`; the password is one line
/// read from fd 3. Prints nothing else, ever.
pub fn askpass_main(prompt: &str) -> u8 {
    let lower = prompt.to_ascii_lowercase();
    let answer = if lower.starts_with("username") {
        "x-access-token".to_string()
    } else if lower.starts_with("password") {
        match read_fd_line() {
            Some(t) => t,
            None => return 1,
        }
    } else {
        return 1;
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
    fn push_args_disable_helpers_and_hooks_and_never_carry_the_token() {
        let args = push_args(&req(), None);
        let joined = args.join(" ");
        assert!(joined.starts_with("-C sub -c credential.helper= -c core.hooksPath=/dev/null"));
        assert!(joined.contains("remote.origin.pushurl=https://github.com/o/r.git"));
        assert!(joined.ends_with("push --set-upstream origin refs/heads/feat/x:refs/heads/feat/x"));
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
        assert!(joined.starts_with("-C sub -c credential.helper= -c core.hooksPath=/dev/null"));
        assert!(joined.ends_with(
            "fetch --no-tags https://github.com/o/r.git +refs/heads/feat/x:refs/remotes/origin/feat/x"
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
}
