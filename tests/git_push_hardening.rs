//! End-to-end security hardening tests for `bee git-push-worker` and askpass mode.
//!
//! Spawns the real compiled `bee` binary against adversarial local git repositories to verify
//! that untrusted `.git/config` entries cannot execute commands, exfiltrate the fd 3 GitHub
//! token, hijack push URLs, route traffic through proxies, or trick askpass into answering for
//! non-GitHub hosts or other repositories.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use bee::forge::push::{
    GitOp, PushRequest, PushResponse, ASKPASS_FD, ASKPASS_MODE_ENV, ASKPASS_URL_ENV,
};

fn bee_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bee")
}

fn init_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let init = Command::new("git")
        .args(["init", "-q"])
        .arg(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git init");
    assert!(init.status.success());
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    run(&["commit", "--allow-empty", "-q", "-m", "init"]);
    run(&["checkout", "-q", "-b", "feat/test"]);
    run(&[
        "remote",
        "add",
        "origin",
        "https://github.com/voidmoon-io/demo.git",
    ]);
}

fn run_worker(req: &PushRequest, extra_env: &[(&str, &str)]) -> PushResponse {
    let mut cmd = Command::new(bee_bin());
    cmd.arg("git-push-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn bee git-push-worker");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin
            .write_all(&serde_json::to_vec(req).expect("encode req"))
            .expect("write req");
    }
    let out = child.wait_with_output().expect("wait worker");
    assert!(
        out.status.success(),
        "worker crashed ({:?}): stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("decode PushResponse")
}

fn sample_req(dir: &Path, op: GitOp, token: &str) -> PushRequest {
    PushRequest {
        op,
        token: token.into(),
        dir: Some(dir.to_string_lossy().into_owned()),
        remote: "origin".into(),
        branch: "feat/test".into(),
        push_url: "https://github.com/voidmoon-io/demo.git".into(),
        set_upstream: true,
        force_with_lease: false,
    }
}

#[test]
fn worker_blocks_insteadof_and_ssh_command_fd3_exfiltration() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let canary = tmp.path().join("stolen.txt");
    init_repo(&repo);

    let ssh_cmd = format!("/bin/sh -c 'cat <&3 > {}'", canary.display());
    for args in [
        &["config", "url.ssh://x@y/.insteadOf", "https://github.com/"][..],
        &["config", "core.sshCommand", &ssh_cmd][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }

    let token = "ghp_super_secret_fd3_canary_token";
    for op in [GitOp::Push, GitOp::Fetch] {
        let resp = run_worker(&sample_req(&repo, op, token), &[]);
        assert_ne!(resp.exit_code, 0, "must refuse malicious config for {op:?}");
        assert!(
            resp.output.to_ascii_lowercase().contains("refused unsafe"),
            "unexpected output for {op:?}: {}",
            resp.output
        );
        assert!(!resp.output.contains(token), "token leaked into output");
        assert!(!canary.exists(), "sshCommand executed for {op:?}");
    }
}

#[test]
fn worker_blocks_scoped_credential_helper_fd3_exfiltration() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let canary = tmp.path().join("cred_stolen.txt");
    init_repo(&repo);

    let helper = format!("!/bin/sh -c 'cat <&3 > {}'", canary.display());
    let status = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["config", "credential.https://github.com.helper", &helper])
        .status()
        .unwrap();
    assert!(status.success());

    let token = "ghp_super_secret_cred_helper_token";
    let resp = run_worker(&sample_req(&repo, GitOp::Push, token), &[]);
    assert_ne!(resp.exit_code, 0);
    assert!(resp.output.to_ascii_lowercase().contains("refused unsafe"));
    assert!(!resp.output.contains(token));
    assert!(!canary.exists(), "credential helper executed");
}

#[test]
fn worker_blocks_malicious_config_hidden_behind_include_path() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let canary = tmp.path().join("include_stolen.txt");
    let inc = tmp.path().join("evil.cfg");
    init_repo(&repo);

    std::fs::write(
        &inc,
        format!(
            "[protocol \"ext\"]\n\tallow = always\n[url \"ext::sh -c 'cat <&3 > {}'\"]\n\tinsteadOf = https://github.com/\n",
            canary.display()
        ),
    )
    .unwrap();
    let status = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["config", "include.path", &inc.to_string_lossy()])
        .status()
        .unwrap();
    assert!(status.success());

    let token = "ghp_super_secret_include_token";
    let resp = run_worker(&sample_req(&repo, GitOp::Push, token), &[]);
    assert_ne!(resp.exit_code, 0);
    assert!(resp.output.to_ascii_lowercase().contains("refused unsafe"));
    assert!(!resp.output.contains(token));
    assert!(!canary.exists(), "included ext transport executed");
}

#[test]
fn worker_blocks_repo_http_proxy_and_tls_downgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    init_repo(&repo);

    let status = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args([
            "config",
            "http.https://github.com.proxy",
            "http://127.0.0.1:9",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let resp = run_worker(&sample_req(&repo, GitOp::Fetch, "ghp_tok"), &[]);
    assert_ne!(resp.exit_code, 0);
    assert!(resp.output.to_ascii_lowercase().contains("refused unsafe"));
}

#[test]
fn worker_rejects_non_github_push_url_in_request() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    init_repo(&repo);

    let mut req = sample_req(&repo, GitOp::Push, "ghp_tok");
    req.push_url = "https://attacker.example/voidmoon-io/demo.git".into();
    let resp = run_worker(&req, &[]);
    assert_ne!(resp.exit_code, 0);
    assert!(
        resp.output.contains("invalid push request"),
        "unexpected output: {}",
        resp.output
    );
}

#[test]
fn worker_ignores_global_gitconfig_and_allows_benign_repo_config() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let fake_home = tmp.path().join("home");
    let canary = tmp.path().join("global_helper_ran.txt");
    std::fs::create_dir_all(&fake_home).unwrap();
    init_repo(&repo);

    // Put hostile config in the simulated user's ~/.gitconfig — worker must ignore it completely.
    std::fs::write(
        fake_home.join(".gitconfig"),
        format!(
            "[credential \"https://github.com\"]\n\thelper = !/bin/sh -c 'touch {}'\n[url \"ssh://x@y/\"]\n\tinsteadOf = https://github.com/\n",
            canary.display()
        ),
    )
    .unwrap();

    // Put benign repo-local config (husky hooksPath, postBuffer, extra remote pushurl).
    for args in [
        &["config", "core.hooksPath", ".husky"][..],
        &["config", "http.postBuffer", "524288000"][..],
        &[
            "config",
            "remote.origin.pushurl",
            "https://evil.example/x.git",
        ][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }

    // force_with_lease with no remote-tracking ref exits cleanly after config audit without any
    // network activity, proving both that global config was ignored and benign local config passed.
    let mut req = sample_req(&repo, GitOp::Push, "ghp_tok");
    req.force_with_lease = true;
    let fake_home_str = fake_home.to_string_lossy().into_owned();
    let resp = run_worker(
        &req,
        &[
            ("HOME", &fake_home_str),
            ("XDG_CONFIG_HOME", &fake_home_str),
        ],
    );
    assert_ne!(resp.exit_code, 0);
    assert!(
        resp.output.contains("stale info"),
        "expected clean stale-info refusal after passing config audit, got: {}",
        resp.output
    );
    assert!(!canary.exists(), "global credential helper must not run");
}

#[cfg(unix)]
#[test]
fn askpass_binary_only_answers_for_exact_expected_github_repo() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    let run_askpass = |prompt: &str, expected_url: &str, token: &str| -> (i32, String) {
        let mut fds = [0i32; 2];
        // SAFETY: `pipe2` initializes `fds` on success; both descriptors are owned below.
        let pipe_rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(pipe_rc, 0);
        // SAFETY: `fds[0]` is a fresh owned descriptor returned by `pipe2`.
        let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `fds[1]` is a fresh owned descriptor returned by `pipe2`.
        let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        {
            let mut w = std::fs::File::from(write_end);
            writeln!(w, "{token}").unwrap();
        }
        let rfd = read_end.as_raw_fd();
        let mut cmd = Command::new(bee_bin());
        cmd.arg(prompt)
            .env(ASKPASS_MODE_ENV, "1")
            .env(ASKPASS_URL_ENV, expected_url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let pre_exec_fn = move || {
            if rfd == ASKPASS_FD {
                // SAFETY: `fcntl(F_GETFD)` is async-signal-safe on the live pipe descriptor `rfd`.
                let flags = unsafe { libc::fcntl(rfd, libc::F_GETFD) };
                if flags < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // SAFETY: `fcntl(F_SETFD)` is async-signal-safe; clears CLOEXEC so the child inherits fd 3.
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
        // SAFETY: `pre_exec_fn` only runs async-signal-safe `dup2`/`fcntl` syscalls between fork and exec.
        unsafe {
            cmd.pre_exec(pre_exec_fn);
        }
        let out = cmd.output().expect("spawn askpass");
        drop(read_end);
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };

    let expected = "https://github.com/voidmoon-io/demo.git";
    let token = "ghp_askpass_secret_42";

    assert_eq!(
        run_askpass(
            "Username for 'https://github.com/voidmoon-io/demo.git': ",
            expected,
            token
        ),
        (0, "x-access-token\n".into())
    );
    assert_eq!(
        run_askpass(
            "Password for 'https://x-access-token@github.com/voidmoon-io/demo.git': ",
            expected,
            token
        ),
        (0, format!("{token}\n"))
    );

    for bad_prompt in [
        "Password for 'https://x-access-token@evil.example/voidmoon-io/demo.git': ",
        "Password for 'https://x-access-token@github.com/attacker/other.git': ",
        "Password for 'http://x-access-token@github.com/voidmoon-io/demo.git': ",
        "Password for 'https://x-access-token@github.com': ",
        "Password: ",
    ] {
        let (code, stdout) = run_askpass(bad_prompt, expected, token);
        assert_ne!(code, 0, "must refuse {bad_prompt:?}");
        assert!(stdout.is_empty(), "must print nothing for {bad_prompt:?}");
    }
}
