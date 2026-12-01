#![cfg(feature = "tui")]
//! T031 — a terminal that cannot host the TUI is refused, never given a fallback (008-grid-tui, US3;
//! MOON-336).
//!
//! The inline REPL is gone, so there is nothing to fall back to: `bee repl` on a pipe, a dumb or a
//! too-small terminal exits with the reason and the commands that do work there. This pins the
//! decision through the public `tui::frontend::check`, which takes every input explicitly, and the
//! binary's exit through a piped run, which is what CI has.

use std::path::Path;
use std::process::{Command, Stdio};

use bee::tui::frontend::{check, HARD_FLOOR};

/// A capable terminal, so each test varies exactly one input.
const CAPABLE: (u16, u16) = (200, 60);

#[test]
fn a_capable_terminal_runs_the_tui() {
    assert_eq!(check(true, true, Some("xterm-256color"), CAPABLE), Ok(()));
    assert_eq!(check(true, true, Some("xterm"), HARD_FLOOR), Ok(()));
}

#[test]
fn piped_stdin_or_stdout_is_refused() {
    for (stdin, stdout, reason) in [
        (false, true, "stdin is not a terminal"),
        (true, false, "stdout is not a terminal"),
        (false, false, "stdin and stdout are not terminals"),
    ] {
        let message = check(stdin, stdout, Some("xterm"), CAPABLE)
            .expect_err("a pipe cannot host the TUI")
            .to_string();
        assert!(message.contains(reason), "{message}");
    }
}

#[test]
fn term_dumb_is_refused() {
    let message = check(true, true, Some("dumb"), CAPABLE)
        .unwrap_err()
        .to_string();
    assert!(message.contains("TERM=dumb"), "{message}");
}

#[test]
fn below_the_hard_floor_is_refused_and_names_both_sizes() {
    let message = check(true, true, Some("xterm"), (30, 8))
        .unwrap_err()
        .to_string();
    assert!(message.contains("30×8"), "actual size: {message}");
    assert!(message.contains("40×10"), "required minimum: {message}");
}

#[test]
fn no_color_does_not_refuse() {
    // NO_COLOR degrades the TUI to monochrome (FR-014); it is deliberately not an input.
    assert_eq!(check(true, true, Some("xterm"), CAPABLE), Ok(()));
}

fn bee_repl(args: &[&str], dir: &Path) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("repl")
        .args(args)
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HOME", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bee");
    drop(child.stdin.take());
    child.wait_with_output().expect("wait for bee")
}

#[test]
fn a_piped_repl_exits_non_zero_and_points_at_run_and_acp() {
    if cfg!(feature = "enforce") {
        // Host mode needs a BPF-LSM kernel there; test/vm/matrix.sh covers it.
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.toml");
    std::fs::write(
        &provider,
        "[provider]\nprovider = \"mock\"\n\n[[provider.script]]\ntext = \"hi\"\n",
    )
    .unwrap();
    // `--host` settles enforcement, so the session gets as far as the terminal check on any build.
    let out = bee_repl(
        &[
            "--provider",
            provider.to_str().unwrap(),
            "--host",
            "--no-bee",
        ],
        dir.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a pipe is refused: {stderr}");
    assert!(
        stderr.contains("stdin and stdout are not terminals"),
        "{stderr}"
    );
    assert!(stderr.contains("bee run"), "{stderr}");
    assert!(stderr.contains("bee acp"), "{stderr}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("bee repl\n  model:"),
        "no session starts"
    );
}

#[test]
fn no_tui_is_an_error_that_names_the_replacements() {
    let dir = tempfile::tempdir().unwrap();
    let out = bee_repl(&["--no-tui"], dir.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("inline REPL was removed"), "{stderr}");
    assert!(stderr.contains("bee run"), "{stderr}");
    assert!(stderr.contains("bee acp"), "{stderr}");
}

#[test]
fn tui_is_still_accepted_as_a_no_op() {
    // `--tui` used to ask for the full-screen UI; it is now the only one, so the flag changes
    // nothing — the session is refused on a pipe for the pipe, not for the flag.
    let dir = tempfile::tempdir().unwrap();
    let out = bee_repl(&["--tui"], dir.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(!stderr.contains("unexpected argument"), "{stderr}");
}
