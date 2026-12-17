//! Read-only foreground tool output and operator-created interactive shell tabs.
#[cfg(target_os = "linux")]
pub(super) mod pty;
use super::{interaction::Scroll, theme_bridge::role_style};
use crate::viz::theme::Role;
use ghostty_vt::style::RgbColor;
use ghostty_vt::{
    error::Result,
    render::{CellIterator, RenderState, RowIterator},
    terminal::{Options, ScrollViewport, Terminal},
};
use ratatui::style::{Color, Modifier};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    widgets::{Block, Paragraph},
    Frame,
};

#[derive(Default)]
pub(super) struct Output {
    pub open: bool,
    #[cfg(target_os = "linux")]
    tabs: Vec<pty::Tab>,
    #[cfg(target_os = "linux")]
    index: usize,
    #[cfg(target_os = "linux")]
    pub requested: bool,
    screen: Option<Result<Screen>>,
}

struct Screen {
    vt: Terminal,
    render: RenderState,
    size: (u16, u16),
}

impl Output {
    #[cfg(target_os = "linux")]
    pub fn shell_selected(&self) -> bool {
        self.index > 0
    }

    pub fn push(&mut self, name: &str, stderr: bool, clean: &str) {
        let first = self.screen.is_none();
        let Ok(screen) = self.screen.get_or_insert_with(Screen::new) else {
            return;
        };
        let vt = &mut screen.vt;
        // All terminal controls originate here. Never interpret child-provided escapes.
        let label: String = crate::safe_text::safe_line(name).chars().take(48).collect();
        let line: String = clean.chars().take(4096).collect();
        let channel = if stderr { " stderr" } else { "" };
        let clipped = if line.len() < clean.len() { "…" } else { "" };
        if !first {
            vt.vt_write(b"\r\n");
        }
        vt.vt_write(format!("\x1b[1m[{label}{channel}]\x1b[0m {line}{clipped}").as_bytes());
    }

    pub fn scroll(&mut self, action: Scroll) {
        let screen = self.screen.as_mut().and_then(|s| s.as_mut().ok());
        #[cfg(target_os = "linux")]
        let screen = self
            .index
            .checked_sub(1)
            .and_then(|i| self.tabs.get_mut(i))
            .map(|t| &mut t.screen)
            .or(screen);
        if let Some(screen) = screen {
            screen.vt.scroll_viewport(match action {
                Scroll::Up(n) => ScrollViewport::Delta(-(n as isize)),
                Scroll::Down(n) => ScrollViewport::Delta(n as isize),
                Scroll::Top => ScrollViewport::Top,
                Scroll::Bottom => ScrollViewport::Bottom,
            });
        }
    }

    pub fn render(&mut self, frame: &mut Frame<'_>, area: Rect, focused: bool) {
        #[cfg(target_os = "linux")]
        if self.index > 0 {
            let n = self.tabs.len();
            let tab = &mut self.tabs[self.index - 1];
            let kind = if tab.tests { "tests" } else { "shell" };
            let state = match tab.result {
                Some(s) if tab.tests && s.success() => " · passed".into(),
                Some(s) if tab.tests => format!(" · failed ({s})"),
                _ if tab.done => " · exited".into(),
                _ if tab.tests => " · running".into(),
                _ => String::new(),
            };
            let border = Block::bordered()
                .title(format!(
                    " {} {kind} {}/{}{} · F4 hide · F8 close ",
                    tab.label, self.index, n, state
                ))
                .border_style(role_style(if focused { Role::Accent } else { Role::Dim }));
            let inner = border.inner(area);
            frame.render_widget(border, area);
            if !inner.is_empty() {
                tab.draw(frame, inner, focused);
            }
            return;
        }
        let history = self
            .screen
            .as_ref()
            .and_then(|s| s.as_ref().ok())
            .is_some_and(|s| matches!(s.vt.is_viewport_active(), Ok(false)));
        let title = if history {
            " Tool output · history · End follows "
        } else {
            " Tool output · read only · F4 closes "
        };
        let border = Block::bordered()
            .title(title)
            .border_style(role_style(if focused { Role::Accent } else { Role::Dim }));
        let inner = border.inner(area);
        frame.render_widget(border, area);
        if inner.is_empty() {
            return;
        }
        let Some(screen) = &mut self.screen else {
            frame.render_widget(
                Paragraph::new("Waiting for foreground tool output…").style(role_style(Role::Dim)),
                inner,
            );
            return;
        };
        let Ok(screen) = screen else {
            frame.render_widget(
                Paragraph::new("Could not initialize tool output").style(role_style(Role::Error)),
                inner,
            );
            return;
        };
        let (inner, gutter) = super::scrollbox::split_gutter(inner);
        if screen.draw(inner, frame.buffer_mut()).is_err() {
            frame.render_widget(
                Paragraph::new("Tool output unavailable").style(role_style(Role::Error)),
                inner,
            );
        } else if let Ok(bar) = screen.vt.scrollbar() {
            super::scrollbox::draw_scrollbar(
                frame,
                gutter,
                bar.total as usize,
                bar.offset as usize,
                bar.len as usize,
            );
        }
    }
}

impl Screen {
    fn new() -> Result<Self> {
        Ok(Self {
            vt: Terminal::new(Options {
                cols: 80,
                rows: 8,
                max_scrollback: 512 * 1024,
            })?,
            render: RenderState::new()?,
            size: (80, 8),
        })
    }

    fn draw(&mut self, area: Rect, buf: &mut Buffer) -> Result<Option<(u16, u16)>> {
        if self.size != (area.width, area.height) {
            self.vt.resize(area.width, area.height, 0, 0)?;
            self.size = (area.width, area.height);
        }
        // Ratatui starts with an empty frame, even for unchanged terminal rows.
        let snapshot = self.render.update(&self.vt)?;
        let mut rows = RowIterator::new()?;
        let mut cells = CellIterator::new()?;
        let mut lines = rows.update(&snapshot)?;
        let mut text = String::new();
        let rgb = |c: RgbColor| Color::Rgb(c.r, c.g, c.b);
        for y in area.y..area.bottom() {
            let Some(row) = lines.next() else { break };
            let mut line = cells.update(row)?;
            for x in area.x..area.right() {
                let Some(cell) = line.next() else { break };
                text.clear();
                cell.graphemes_utf8(&mut text)?;
                let out = &mut buf[(x, y)];
                out.reset();
                if !text.is_empty() {
                    // A cell must never emit a control sequence or rewrite adjacent chrome.
                    if matches!(
                        crate::safe_text::safe_line(&text),
                        std::borrow::Cow::Borrowed(_)
                    ) {
                        out.set_symbol(&text);
                    } else {
                        out.set_symbol("�");
                    }
                }
                if let Some(fg) = cell.fg_color()? {
                    out.set_fg(rgb(fg));
                }
                if let Some(bg) = cell.bg_color()? {
                    out.set_bg(rgb(bg));
                }
                let style = cell.style()?;
                out.modifier.set(Modifier::BOLD, style.bold);
                out.modifier.set(Modifier::ITALIC, style.italic);
                out.modifier.set(Modifier::REVERSED, style.inverse);
                out.modifier.set(Modifier::HIDDEN, style.invisible);
            }
        }
        snapshot.clean()?;
        if !snapshot.cursor_visible()? {
            return Ok(None);
        }
        Ok(snapshot
            .cursor_viewport()?
            .filter(|c| c.x < area.width && c.y < area.height)
            .map(|c| (area.x + c.x, area.y + c.y)))
    }
}
