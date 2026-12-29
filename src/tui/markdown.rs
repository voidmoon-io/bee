//! Markdown → chat lines (010), delegating to the front-end-neutral renderer in
//! [`crate::render::markdown`] so the full-screen TUI and the inline REPL render headings,
//! emphasis, lists, links, tables, and code blocks identically.

use ratatui::text::Line;

/// Render `md` as chat rows, each exactly one row tall at `width` columns.
pub fn render(md: &str, width: u16) -> Vec<Line<'static>> {
    crate::render::markdown::render_lines(md, width)
}
