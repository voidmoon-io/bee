//! The honeycomb palette (003-visual-render, FR-026): basic ANSI color constants plus `paint` and
//! `is_color_enabled` helpers for the status grid and color gating. Suppressed when `NO_COLOR` is
//! set (any value, per <https://no-color.org>).

/// Yellow — info, banners, the bee identity.
pub const HONEY: &str = "33";
/// Green — success / pass / allowed.
pub const POLLEN: &str = "32";
/// Red — error / fail / denied.
pub const STING: &str = "31";
/// Dim — footers, metadata, tool args.
pub const SMOKE: &str = "2";
/// Cyan — steering, highlights, links.
pub const ROYAL: &str = "36";

/// Whether ANSI color should be emitted. `false` when `NO_COLOR` is set to any value.
pub fn is_color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

/// Wrap `text` in an SGR sequence for `code`, or return it unchanged when color is disabled.
/// Byte-identical to the legacy `terminal.rs::paint` (SC-012).
pub fn paint(code: &str, text: &str) -> String {
    if is_color_enabled() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Serialises the tests that toggle the process-global `NO_COLOR`.
///
/// Each such test already checks both colour states in one body, precisely to avoid racing — but
/// they live in different modules of the *same* test binary (`tui::panels`, `tui::view`,
/// `tui::theme_bridge`, `tui::markdown`), so they still run concurrently with **each other**. One
/// clearing the variable while another has it set makes the suite's outcome depend on thread
/// scheduling, which is how a green run and a red run come out of identical code. Every site that
/// mutates `NO_COLOR` takes this first.
#[cfg(all(test, feature = "tui"))]
pub(crate) static NO_COLOR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`NO_COLOR_LOCK`], ignoring poisoning: a panicking test has already reported its own
/// failure, and refusing the lock afterwards would turn that one failure into every failure.
#[cfg(all(test, feature = "tui"))]
pub(crate) fn lock_no_color() -> std::sync::MutexGuard<'static, ()> {
    NO_COLOR_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
