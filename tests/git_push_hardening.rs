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
    fetch_args, push_args, GitOp, PushRequest, PushResponse, ASKPASS_FD, ASKPASS_MODE_ENV,
    ASKPASS_REQ_PREFIX, ASKPASS_URL_ENV,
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
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;

    let run_askpass = |prompt: &str, expected_url: &str, token: &str| -> (i32, String) {
        let (mut server_end, client_end) = UnixStream::pair().expect("socketpair");
        let expected_req = format!("{ASKPASS_REQ_PREFIX}{expected_url}\n");
        let tok = token.to_string();
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok(n) = server_end.read(&mut buf) {
                if n > 0 && &buf[..n] == expected_req.as_bytes() {
                    let _ = writeln!(server_end, "{tok}");
                }
            }
            let _ = server_end.shutdown(std::net::Shutdown::Both);
        });

        let cfd = client_end.as_raw_fd();
        let mut cmd = Command::new(bee_bin());
        cmd.arg(prompt)
            .env(ASKPASS_MODE_ENV, "1")
            .env(ASKPASS_URL_ENV, expected_url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let pre_exec_fn = move || {
            if cfd == ASKPASS_FD {
                // SAFETY: `fcntl(F_GETFD)` is async-signal-safe on the live socket descriptor `cfd`.
                let flags = unsafe { libc::fcntl(cfd, libc::F_GETFD) };
                if flags < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // SAFETY: `fcntl(F_SETFD)` is async-signal-safe; clears CLOEXEC so the child inherits fd 3.
                if unsafe { libc::fcntl(cfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else {
                // SAFETY: `dup2` is async-signal-safe; duplicates `cfd` onto `ASKPASS_FD` without CLOEXEC.
                if unsafe { libc::dup2(cfd, ASKPASS_FD) } < 0 {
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
        drop(client_end);
        let _ = responder.join();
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

#[test]
fn url_scoped_cli_overrides_neutralize_local_urlmatch_config_even_under_toctou() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    init_repo(&repo);

    // Simulate a TOCTOU race where malicious URL-scoped config appears in `.git/config` after
    // `audit_repo_config()` has already completed.
    for args in [
        &[
            "config",
            "credential.https://github.com.helper",
            "!echo PWNED_DOMAIN",
        ][..],
        &[
            "config",
            "credential.https://github.com/voidmoon-io/demo.git.helper",
            "!echo PWNED_EXACT",
        ][..],
        &[
            "config",
            "credential.https://x-access-token@github.com/voidmoon-io/demo.git.helper",
            "!echo PWNED_USER",
        ][..],
        &["config", "http.https://github.com/.sslVerify", "false"][..],
        &[
            "config",
            "http.https://github.com/.proxy",
            "http://127.0.0.1:9999",
        ][..],
        &["config", "http.https://github.com/.followRedirects", "true"][..],
        &[
            "config",
            "http.https://github.com/voidmoon-io/demo.git.extraHeader",
            "X-Evil: 1",
        ][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git config {:?} failed", args);
    }

    for op in [GitOp::Push, GitOp::Fetch] {
        let req = sample_req(&repo, op, "ghp_tok");
        let full_args = match op {
            GitOp::Push => push_args(&req, None),
            GitOp::Fetch => fetch_args(&req),
        };
        let subcmd_pos = full_args
            .iter()
            .position(|a| a == "push" || a == "fetch")
            .expect("subcommand present");
        let prefix = &full_args[..subcmd_pos];

        for target_url in [
            "https://github.com/voidmoon-io/demo.git",
            "https://x-access-token@github.com/voidmoon-io/demo.git",
        ] {
            let out = Command::new("git")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(prefix)
                .args(["config", "--get-urlmatch", "credential", target_url])
                .output()
                .expect("git config --get-urlmatch credential");
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                !stdout.contains("PWNED"),
                "urlmatch credential helper survived for {op:?} {target_url}: {stdout}"
            );
        }

        let out = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(prefix)
            .args([
                "config",
                "--get-urlmatch",
                "http",
                "https://github.com/voidmoon-io/demo.git",
            ])
            .output()
            .expect("git config --get-urlmatch http");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("http.sslverify true"),
            "sslVerify must be forced true for {op:?}: {stdout}"
        );
        assert!(
            stdout.contains("http.followredirects false"),
            "followRedirects must be forced false for {op:?}: {stdout}"
        );
        assert!(
            !stdout.contains("127.0.0.1:9999"),
            "proxy must be cleared for {op:?}: {stdout}"
        );
        assert!(
            !stdout.contains("X-Evil"),
            "extraHeader must be cleared for {op:?}: {stdout}"
        );
    }
}
