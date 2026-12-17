use anyhow::Result;
use ghostty_vt::{
    key::{Action, Encoder, Event, Key},
    render::{CellIterator, RenderState, RowIterator},
    style::RgbColor,
    terminal::{Options, Terminal},
};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier},
};

pub struct Pane {
    pub vt: Terminal,
    render: RenderState,
    encoder: Encoder,
}

impl Pane {
    pub fn new(cols: u16, rows: u16) -> Result<Self> {
        Ok(Self {
            vt: Terminal::new(Options {
                cols,
                rows,
                max_scrollback: 256 * 1024,
            })?,
            render: RenderState::new()?,
            encoder: Encoder::new()?,
        })
    }

    pub fn encode(&mut self, key: Key, text: Option<char>) -> Result<Vec<u8>> {
        let mut event = Event::new()?;
        event.set_action(Action::Press).set_key(key);
        if let Some(c) = text {
            event
                .set_utf8(Some(c.to_string()))
                .set_unshifted_codepoint(c);
        }
        let mut bytes = Vec::new();
        self.encoder
            .set_options_from_terminal(&self.vt)
            .encode_to_vec(&event, &mut bytes)?;
        Ok(bytes)
    }

    // Each Ratatui frame starts fresh, so copy even rows that Ghostty marks clean.
    pub fn draw(&mut self, area: Rect, buf: &mut Buffer) -> Result<Option<(u16, u16)>> {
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
                    out.set_symbol(&text);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn styled_unicode_and_cursor_survive_redraw() -> Result<()> {
        let mut pane = Pane::new(12, 3)?;
        let area = Rect::new(2, 1, 12, 3);
        for byte in "\x1b[1;38;2;12;34;56m界e\u{301}!\x1b[0m".as_bytes() {
            pane.vt.vt_write(&[*byte]);
        }
        for _ in 0..2 {
            let mut buf = Buffer::empty(Rect::new(0, 0, 16, 5));
            buf[(1, 1)].set_symbol("|");
            assert_eq!(pane.draw(area, &mut buf)?, Some((6, 1)));
            assert_eq!(buf[(1, 1)].symbol(), "|");
            assert_eq!(buf[(2, 1)].symbol(), "界");
            assert_eq!(buf[(4, 1)].symbol(), "e\u{301}");
            assert_eq!(buf[(5, 1)].symbol(), "!");
            assert_eq!(buf[(5, 1)].fg, Color::Rgb(12, 34, 56));
            assert!(buf[(5, 1)].modifier.contains(Modifier::BOLD));
        }
        Ok(())
    }

    #[test]
    fn resize_and_alternate_screen() -> Result<()> {
        let mut pane = Pane::new(10, 4)?;
        pane.vt.vt_write(b"A\x1b[?1049h\x1b[HB\x1b[?25l");
        let mut buf = Buffer::empty(Rect::new(0, 0, 10, 4));
        assert_eq!(pane.draw(buf.area, &mut buf)?, None);
        assert_eq!(buf[(0, 0)].symbol(), "B");
        pane.vt.vt_write(b"\x1b[?1049l");
        pane.vt.resize(8, 3, 0, 0)?;
        pane.vt.vt_write(b"\x1b[3;8HZ");
        pane.draw(Rect::new(0, 0, 8, 3), &mut buf)?;
        assert_eq!(buf[(0, 0)].symbol(), "A");
        assert_eq!(buf[(7, 2)].symbol(), "Z");
        Ok(())
    }

    #[test]
    fn keys_follow_application_cursor_mode() -> Result<()> {
        let mut pane = Pane::new(10, 4)?;
        assert_eq!(pane.encode(Key::Unidentified, Some('界'))?, "界".as_bytes());
        assert_eq!(pane.encode(Key::Enter, None)?, b"\r");
        assert_eq!(pane.encode(Key::ArrowUp, None)?, b"\x1b[A");
        pane.vt.vt_write(b"\x1b[?1h");
        assert_eq!(pane.encode(Key::ArrowUp, None)?, b"\x1bOA");
        Ok(())
    }
}
