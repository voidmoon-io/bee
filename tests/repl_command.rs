//! `bee repl` — the interactive session's observable contract (consolidation issues 04 and 06).
//!
//! These began as parity tests against `bee-repl`, which issue 06 retired. What survives is what
//! the parity was protecting.
//!
//! An interactive session needs a terminal: `bee repl` runs only the full-screen TUI, and a pipe is
//! refused (`tests/tui_fallback.rs`). What these assert is the part checked before the terminal is —
//! the refusals of bad flags and configuration, which a script sees on a pipe like anyone else. The
//! `mock` provider keeps every case offline.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, body).unwrap();
    path
}

fn mock_provider(dir: &Path, name: &str, reply: &str) -> PathBuf {
    write(
        dir,
        name,
        &format!("[provider]\nprovider = \"mock\"\n\n[[provider.script]]\ntext = \"{reply}\"\n"),
    )
}

/// Run a command with `input` on stdin, closing it so the session ends.
///
/// The child runs in an empty directory with `XDG_CONFIG_HOME` and `HOME` pointed at it, so it
/// discovers **no** user or project configuration. Without that, these assertions depend on the
/// developer's own `~/.config/bee/config.toml`: a provider there silently completes a session these
/// tests mean to leave incomplete, and a policy there contradicts `--host` outright. What the
/// session resolves from flags is the whole subject here, so the ambient layers have to be absent.
fn run_with_stdin(bin: &Path, args: &[&str], input: &str) -> Output {
    let empty = tempfile::tempdir().unwrap();
    let mut child = Command::new(bin)
        .args(args)
        .current_dir(empty.path())
        .env("XDG_CONFIG_HOME", empty.path())
        .env("XDG_STATE_HOME", empty.path().join("state"))
        .env("HOME", empty.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

fn bee_repl(args: &[&str], input: &str) -> Output {
    let mut a = vec!["repl"];
    a.extend_from_slice(args);
    run_with_stdin(Path::new(env!("CARGO_BIN_EXE_bee")), &a, input)
}

#[test]
fn a_missing_provider_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.toml");
    let out = bee_repl(&["--provider", missing.to_str().unwrap(), "--no-bee"], "");
    assert_eq!(out.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nope.toml"));
}

#[test]
fn no_provider_at_all_reports_what_is_missing() {
    // The resolver's contribution: `bee-repl` required `--provider` as a clap argument and said so
    // in usage. `bee repl` can take it from configuration, so its absence is a *completeness*
    // failure that names the places it could come from.
    //
    // `--host` is not incidental. Enforcement is resolved before configuration completeness, so
    // without it a non-`enforce` build refuses the unenforced session first and this assertion
    // never reaches the resolver — and an `enforce` build reports the *policy* as the missing
    // piece. Settling enforcement is what lets the completeness failure be about the provider.
    // This case exits at configuration and never starts a session, so no kernel is involved on
    // either kind of build.
    let out = bee_repl(&["--no-bee", "--host"], "");
    assert_eq!(out.status.code(), Some(64));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("incomplete configuration"), "{stderr}");
    assert!(stderr.contains("--provider"), "{stderr}");
}

#[test]
fn mcp_configuration_without_the_feature_is_refused() {
    if cfg!(feature = "mcp") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let provider = mock_provider(dir.path(), "p.toml", "hi");
    let mcp = write(dir.path(), "mcp.toml", "[mcp]\nservers = []\n");

    let out = bee_repl(
        &[
            "--provider",
            provider.to_str().unwrap(),
            "--no-bee",
            "--host",
            "--mcp-config",
            mcp.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(out.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--features mcp"));
}
