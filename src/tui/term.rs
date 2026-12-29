//! Terminal lifecycle + the event→message mapping (008-grid-tui, US1 T017 / part of T018).
//!
//! [`init`] enters the alternate screen + raw mode and installs a panic hook that restores the
//! terminal *before* the trace prints; [`restore`] undoes it on the way out. Together they satisfy the
//! hard rule that every exit path — quit, `?`-early-return, panic — leaves a usable terminal (SC-001,
//! FR-002). OSC-52 copy (T035) and SIGTSTP suspend are layered on in US3.

use std::io::{self, Stdout};
use std::sync::Once;

use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event as CtEvent, KeyEventKind, MouseButton, MouseEventKind,
};
use crossterm::execute;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use super::message::Message;

/// Rows a single wheel notch scrolls (010). Three is the conventional terminal step — one row per
/// notch feels broken, and a full page overshoots.
const WHEEL_ROWS: i16 = 3;

/// The concrete terminal the TUI draws on.
pub type Tui = Terminal<CrosstermBackend<Stdout>>;

static MOUSE_PANIC_HOOK: Once = Once::new();

/// Enter the alternate screen + raw mode and return the ratatui terminal. `ratatui::init` also
/// installs a panic hook that restores the terminal first (SC-001) — install `color-eyre` before this
/// (in `main`) so the restored terminal then shows a pretty report.
///
/// Mouse reporting is enabled by default so the wheel scrolls the chat and left-drag selects text
/// directly in the chat viewport (with auto-copy via OSC 52 on release). Most emulators still offer
/// native selection under `Shift+drag`, and `m` in chat focus toggles mouse capture off/on at runtime.
pub fn init() -> Tui {
    init_with_mouse(true)
}

/// Same as [`init`], with explicit control over whether mouse capture is initially enabled.
pub fn init_with_mouse(mouse_capture: bool) -> Tui {
    let terminal = ratatui::init();
    if mouse_capture {
        let _ = execute!(io::stdout(), EnableMouseCapture, EnableBracketedPaste);
    } else {
        let _ = execute!(io::stdout(), EnableBracketedPaste);
    }
    // ratatui's own hook restores the screen but knows nothing about mouse mode or bracketed paste,
    // so a panic would leave the terminal reporting clicks or paste markers as escape garbage.
    // Chain ours in front of it — once, since `init` runs again on every Ctrl-Z resume and stacked
    // hooks would each re-run the whole chain.
    MOUSE_PANIC_HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste);
            prev(info);
        }));
    });
    terminal
}

/// Enable or disable terminal mouse capture at runtime (`m` toggle in chat focus).
pub fn set_mouse_capture(enabled: bool) -> io::Result<()> {
    if enabled {
        execute!(io::stdout(), EnableMouseCapture)
    } else {
        execute!(io::stdout(), DisableMouseCapture)
    }
}

/// Leave the alternate screen, disable raw mode, show the cursor. Safe to call more than once.
pub fn restore() {
    // Before the screen goes back: leaving mouse mode or bracketed paste on would make the shell
    // the user lands in print escape sequences on every click or paste.
    let _ = execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste);
    ratatui::restore();
}

/// Suspend the process the way `Ctrl-Z` does on a normal terminal (008-grid-tui, US3 T035),
/// preserving the operator's current mouse-capture toggle.
///
/// Raw mode swallows the real SIGTSTP, so the front-end recreates it: leave the alt-screen and
/// restore cooked mode **first** (so the user lands in a usable shell), re-raise `SIGTSTP` to
/// actually stop, and — once `fg` delivers `SIGCONT` and `raise` returns — re-enter the alt-screen.
/// The caller must force a full redraw afterwards, since the screen was handed back to the shell.
pub fn suspend_and_resume_with_mouse(mouse_capture: bool) -> Tui {
    restore();
    // SAFETY: `raise` only signals the calling process; SIGTSTP stops us until SIGCONT resumes.
    unsafe {
        libc::raise(libc::SIGTSTP);
    }
    init_with_mouse(mouse_capture)
}

/// RAII guard for the terminal-restore contract (008-grid-tui, T010; contracts/modes-and-cli.md).
///
/// Holding one guarantees the terminal is restored on **every** way out of [`run`](super::run) that
/// isn't a clean explicit restore: an early `?` return, or a panic unwinding through the loop. On
/// the normal quit path we call [`restore`] explicitly and then [`disarm`](Self::disarm) so the
/// guard's `Drop` doesn't restore a second time. The action is injectable so the restore-matrix
/// tests can observe the guarantee deterministically, with no real terminal (which CI lacks).
pub struct RestoreGuard {
    action: Option<Box<dyn FnMut()>>,
}

impl RestoreGuard {
    /// A guard that runs the real terminal [`restore`] on drop.
    pub fn terminal() -> Self {
        Self::with(restore)
    }

    /// A guard that runs `action` on drop instead of the real restore — the seam the matrix test
    /// uses to count restores without touching a terminal.
    pub fn with(action: impl FnMut() + 'static) -> Self {
        RestoreGuard {
            action: Some(Box::new(action)),
        }
    }

    /// Disarm the guard so its `Drop` is a no-op. Call after an explicit [`restore`] on the normal
    /// exit path to avoid restoring twice.
    pub fn disarm(&mut self) {
        self.action = None;
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        if let Some(mut action) = self.action.take() {
            action();
        }
    }
}

/// Copy `text` to the system clipboard via **OSC 52** (008-grid-tui, US3 T035). Works over SSH/tmux
/// where the *local* emulator interprets the escape (with tmux `set-clipboard on`). Best-effort.
pub fn osc52_copy(text: &str) -> io::Result<()> {
    use std::io::Write;
    let payload = crate::provider::media::base64_encode(text.as_bytes());
    let mut out = io::stdout();
    write!(out, "\x1b]52;c;{payload}\x07")?;
    out.flush()
}

/// Translate a crossterm terminal event into a reducer [`Message`] — the pure, unit-testable part of
/// the event loop (T018). Key *releases* and events the app ignores map to `None`.
pub fn message_from_event(ev: CtEvent) -> Option<Message> {
    match ev {
        // Some terminals (Kitty protocol) send Release/Repeat too; only act on presses + repeats.
        CtEvent::Key(k) if k.kind != KeyEventKind::Release => Some(Message::Key(k)),
        CtEvent::Resize(cols, rows) => Some(Message::Resize(cols, rows)),
        CtEvent::Paste(s) => Some(Message::Paste(s)),
        // Keep wheel coordinates for hit testing; left-button press/drag/release drive chat text selection.
        // Moves (hover) and other buttons stay ignored so idle hover never triggers redraws.
        CtEvent::Mouse(m) => match m.kind {
            MouseEventKind::ScrollUp => Some(Message::Wheel {
                col: m.column,
                row: m.row,
                delta: -WHEEL_ROWS,
            }),
            MouseEventKind::ScrollDown => Some(Message::Wheel {
                col: m.column,
                row: m.row,
                delta: WHEEL_ROWS,
            }),
            MouseEventKind::Down(MouseButton::Left) => Some(Message::MouseDown(m.column, m.row)),
            MouseEventKind::Drag(MouseButton::Left) => Some(Message::MouseDrag(m.column, m.row)),
            MouseEventKind::Up(MouseButton::Left) => Some(Message::MouseUp(m.column, m.row)),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn key_press_maps_to_message_release_is_ignored() {
        let press = CtEvent::Key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert!(matches!(message_from_event(press), Some(Message::Key(_))));

        let mut rel = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        rel.kind = KeyEventKind::Release;
        assert!(message_from_event(CtEvent::Key(rel)).is_none());
    }

    #[test]
    fn resize_and_paste_map_through() {
        assert!(matches!(
            message_from_event(CtEvent::Resize(80, 24)),
            Some(Message::Resize(80, 24))
        ));
        assert!(matches!(
            message_from_event(CtEvent::Paste("hi".into())),
            Some(Message::Paste(s)) if s == "hi"
        ));
    }

    #[test]
    fn wheel_and_left_selection_mouse_events_map_while_hover_and_other_buttons_are_ignored() {
        use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
        let ev = |kind, column, row| {
            CtEvent::Mouse(MouseEvent {
                kind,
                column,
                row,
                modifiers: KeyModifiers::NONE,
            })
        };
        assert!(matches!(
            message_from_event(ev(MouseEventKind::ScrollUp, 7, 4)),
            Some(Message::Wheel { col:7,row:4,delta }) if delta == -WHEEL_ROWS
        ));
        assert!(matches!(
            message_from_event(ev(MouseEventKind::ScrollDown, 7, 4)),
            Some(Message::Wheel { col:7,row:4,delta }) if delta == WHEEL_ROWS
        ));
        assert!(matches!(
            message_from_event(ev(MouseEventKind::Down(MouseButton::Left), 4, 7)),
            Some(Message::MouseDown(4, 7))
        ));
        assert!(matches!(
            message_from_event(ev(MouseEventKind::Drag(MouseButton::Left), 9, 8)),
            Some(Message::MouseDrag(9, 8))
        ));
        assert!(matches!(
            message_from_event(ev(MouseEventKind::Up(MouseButton::Left), 9, 8)),
            Some(Message::MouseUp(9, 8))
        ));
        // Hover and secondary buttons stay ignored so they never wake or redraw the loop.
        assert!(message_from_event(ev(MouseEventKind::Moved, 1, 2)).is_none());
        assert!(message_from_event(ev(MouseEventKind::Down(MouseButton::Right), 1, 2)).is_none());
        assert!(message_from_event(ev(MouseEventKind::Down(MouseButton::Middle), 1, 2)).is_none());
    }

    #[test]
    fn restore_guard_runs_on_drop_and_unwind_unless_disarmed() {
        use std::cell::Cell;
        use std::panic::{catch_unwind, AssertUnwindSafe};
        use std::rc::Rc;

        let n = Rc::new(Cell::new(0));
        let mk = || {
            let c = n.clone();
            RestoreGuard::with(move || c.set(c.get() + 1))
        };

        drop(mk());
        assert_eq!(n.get(), 1);

        assert!(catch_unwind(AssertUnwindSafe(|| {
            let _g = mk();
            panic!("boom");
        }))
        .is_err());
        assert_eq!(n.get(), 2);

        let mut g = mk();
        g.disarm();
        drop(g);
        assert_eq!(n.get(), 2);
    }
}
