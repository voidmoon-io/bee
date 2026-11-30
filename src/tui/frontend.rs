//! Whether this terminal can host `bee repl` (008-grid-tui; MOON-336).
//!
//! The full-screen TUI is the only interactive front-end. A terminal that cannot host it — stdin or
//! stdout not a terminal, `TERM=dumb`, a window below the hard floor at start — is refused with a
//! reason and the commands that do work there, never silently given something else. [`check`] is the
//! whole decision, kept **pure** (every input passed in, nothing read from the environment) so the
//! matrix is unit testable without a terminal.

/// The hard floor below which a full-screen UI has nowhere to draw (contracts/modes-and-cli.md).
pub const HARD_FLOOR: (u16, u16) = (40, 10);

/// Why this terminal cannot host the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; {}", self.0, crate::repl::ALTERNATIVES)
    }
}

/// Decide whether the TUI can run.
///
/// * `stdin_is_tty` / `stdout_is_tty` — false when piped or redirected.
/// * `term` — the `TERM` environment value.
/// * `size` — the terminal's `(cols, rows)`.
///
/// `NO_COLOR` is deliberately **not** an input: it degrades the TUI to monochrome (FR-014).
pub fn check(
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    term: Option<&str>,
    size: (u16, u16),
) -> Result<(), Unsupported> {
    let refuse = |why: String| Err(Unsupported(format!("bee repl needs a terminal: {why}")));
    match (stdin_is_tty, stdout_is_tty) {
        (false, false) => return refuse("stdin and stdout are not terminals".into()),
        (false, true) => return refuse("stdin is not a terminal".into()),
        (true, false) => return refuse("stdout is not a terminal".into()),
        (true, true) => {}
    }
    if term.is_some_and(|t| t.eq_ignore_ascii_case("dumb")) {
        return refuse("TERM=dumb cannot drive a full-screen UI".into());
    }
    let (cols, rows) = size;
    if cols < HARD_FLOOR.0 || rows < HARD_FLOOR.1 {
        return refuse(format!(
            "the window is {cols}×{rows}, below the {}×{} minimum",
            HARD_FLOOR.0, HARD_FLOOR.1
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capable_terminal_runs() {
        assert_eq!(check(true, true, Some("xterm-256color"), (120, 40)), Ok(()));
        // A missing TERM is not treated as dumb.
        assert_eq!(check(true, true, None, (100, 30)), Ok(()));
        // The floor is inclusive.
        assert_eq!(check(true, true, Some("xterm"), HARD_FLOOR), Ok(()));
    }

    #[test]
    fn every_refusal_names_its_reason_and_the_alternatives() {
        for (refusal, reason) in [
            (check(false, true, Some("xterm"), (200, 60)), "stdin"),
            (check(true, false, Some("xterm"), (200, 60)), "stdout"),
            (
                check(false, false, Some("xterm"), (200, 60)),
                "stdin and stdout",
            ),
            (check(true, true, Some("DUMB"), (200, 60)), "TERM=dumb"),
            (check(true, true, Some("xterm"), (30, 8)), "30×8"),
        ] {
            let message = refusal.expect_err(reason).to_string();
            assert!(message.contains(reason), "{message}");
            assert!(message.contains("bee run"), "{message}");
            assert!(message.contains("bee acp"), "{message}");
        }
    }
}
