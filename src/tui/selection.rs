//! Chat viewport text selection (drag, double-click word, triple-click line) and cell extraction.
//!
//! Selection endpoints are stored in chat-flow coordinates ([`ChatPos`]: absolute row index from
//! the top of the transcript + column within the chat text area) so wheel scrolling moves the
//! viewport without clobbering or drifting an active selection.

use std::time::{Duration, Instant};

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};

/// Maximum elapsed time between consecutive clicks to count as a double- or triple-click.
pub const MULTI_CLICK_WINDOW: Duration = Duration::from_millis(400);

/// How long the footer displays a brief copy confirmation after selecting or yanking text.
pub const COPY_NOTICE_TTL: Duration = Duration::from_millis(2500);

/// A cell coordinate in the virtualized chat transcript.
///
/// `row` is the 0-based absolute row index from the top of the chat flow; `col` is the 0-based
/// column offset inside the chat text area (`0..area.width`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChatPos {
    pub row: usize,
    pub col: u16,
}

impl ChatPos {
    pub const fn new(row: usize, col: u16) -> Self {
        Self { row, col }
    }
}

/// Granularity of an active selection gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionMode {
    Char,
    Word,
    Line,
}

/// An active or settled selection in the chat viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatSelection {
    /// Start of the anchor (single cell for `Char`, word start for `Word`, col 0 for `Line`).
    pub anchor: ChatPos,
    /// Inclusive end of the anchor (same as `anchor` for `Char`, word end for `Word`, line end for `Line`).
    pub anchor_end: ChatPos,
    /// Current drag endpoint (inclusive).
    pub focus: ChatPos,
    /// Selection granularity.
    pub mode: SelectionMode,
    /// True while the left mouse button is held down.
    pub dragging: bool,
    /// True once the pointer moved off the anchor, or for double-/triple-click selections.
    /// Releasing a single click with `active == false` clears the selection instead of copying.
    pub active: bool,
}

impl ChatSelection {
    /// Start a character selection on single left-button press.
    pub fn start_char(pos: ChatPos) -> Self {
        Self {
            anchor: pos,
            anchor_end: pos,
            focus: pos,
            mode: SelectionMode::Char,
            dragging: true,
            active: false,
        }
    }

    /// Start a word selection on double-click.
    pub fn start_word(row: usize, start_col: u16, end_col: u16) -> Self {
        let start = ChatPos::new(row, start_col);
        let end = ChatPos::new(row, end_col);
        Self {
            anchor: start,
            anchor_end: end,
            focus: end,
            mode: SelectionMode::Word,
            dragging: true,
            active: true,
        }
    }

    /// Start a full-line selection on triple-click.
    pub fn start_line(row: usize, width: u16) -> Self {
        let start = ChatPos::new(row, 0);
        let end = ChatPos::new(row, width.saturating_sub(1));
        Self {
            anchor: start,
            anchor_end: end,
            focus: end,
            mode: SelectionMode::Line,
            dragging: true,
            active: true,
        }
    }

    /// Normalized `(start, end)` bounds (inclusive, `start <= end`).
    pub fn bounds(&self) -> (ChatPos, ChatPos) {
        match self.mode {
            SelectionMode::Char => {
                if self.anchor <= self.focus {
                    (self.anchor, self.focus)
                } else {
                    (self.focus, self.anchor)
                }
            }
            SelectionMode::Word | SelectionMode::Line => {
                if self.focus >= self.anchor {
                    (self.anchor, self.focus.max(self.anchor_end))
                } else {
                    (self.focus, self.anchor_end)
                }
            }
        }
    }
}

/// Geometry of the chat text area captured by the most recent draw pass so mouse events can map
/// terminal `(col, row)` coordinates into chat-flow [`ChatPos`] coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChatViewport {
    /// Screen rect of the chat text area (excluding the right-hand scrollbar gutter).
    pub area: Rect,
    /// Absolute chat-flow row currently drawn at `area.y`.
    pub top: usize,
    /// Total number of virtualized rows in the chat flow.
    pub total_rows: usize,
}

impl ChatViewport {
    /// Whether `(col, row)` falls inside the rendered chat text area.
    pub fn contains(&self, col: u16, row: u16) -> bool {
        self.area.width > 0
            && self.area.height > 0
            && col >= self.area.x
            && col < self.area.right()
            && row >= self.area.y
            && row < self.area.bottom()
    }

    /// Map a screen click inside the chat area to a [`ChatPos`]. Returns `None` if outside the
    /// chat area or below the last rendered row of a short transcript.
    pub fn hit_test(&self, col: u16, row: u16) -> Option<ChatPos> {
        if !self.contains(col, row) || self.total_rows == 0 {
            return None;
        }
        let abs_row = self.top.saturating_add(usize::from(row - self.area.y));
        if abs_row >= self.total_rows {
            return None;
        }
        Some(ChatPos::new(abs_row, col - self.area.x))
    }

    /// Map a drag coordinate to a [`ChatPos`], clamping smoothly to the chat viewport edges and
    /// the transcript's row bounds.
    pub fn clamp_drag(&self, col: u16, row: u16) -> Option<ChatPos> {
        if self.area.width == 0 || self.area.height == 0 || self.total_rows == 0 {
            return None;
        }
        if row < self.area.y {
            return Some(ChatPos::new(self.top.min(self.total_rows - 1), 0));
        }
        let max_col = self.area.width.saturating_sub(1);
        let rel_col = col
            .clamp(self.area.x, self.area.right().saturating_sub(1))
            .saturating_sub(self.area.x);
        if row >= self.area.bottom() {
            let bottom_row = self
                .top
                .saturating_add(usize::from(self.area.height.saturating_sub(1)))
                .min(self.total_rows - 1);
            return Some(ChatPos::new(bottom_row, max_col));
        }
        let abs_row = self.top.saturating_add(usize::from(row - self.area.y));
        if abs_row >= self.total_rows {
            Some(ChatPos::new(self.total_rows - 1, max_col))
        } else {
            Some(ChatPos::new(abs_row, rel_col))
        }
    }
}

/// Tracks rapid consecutive left clicks for double-click (word) and triple-click (line) selection.
#[derive(Debug, Clone, Copy)]
pub struct ClickTracker {
    last_at: Instant,
    last_pos: ChatPos,
    count: u8,
}

impl ClickTracker {
    /// Record a click at `pos` at timestamp `now` and return the click streak (`1`, `2`, or `3`).
    pub fn record(tracker: &mut Option<Self>, pos: ChatPos, now: Instant) -> u8 {
        let count = match tracker {
            Some(prev)
                if now.saturating_duration_since(prev.last_at) <= MULTI_CLICK_WINDOW
                    && prev.last_pos.row == pos.row
                    && prev.last_pos.col.abs_diff(pos.col) <= 1 =>
            {
                (prev.count % 3) + 1
            }
            _ => 1,
        };
        *tracker = Some(Self {
            last_at: now,
            last_pos: pos,
            count,
        });
        count
    }
}

/// Render a single styled [`Line`] into a 1-row [`Buffer`] of `width` columns using the exact same
/// grapheme/width layout ratatui uses on screen.
pub fn render_line_to_buffer(line: &Line<'_>, width: u16) -> Buffer {
    let w = width.max(1);
    let mut buf = Buffer::empty(Rect::new(0, 0, w, 1));
    buf.set_line(0, 0, line, w);
    buf
}

/// Extract text from columns `start_col..=end_col` (inclusive, relative to `buf.area.x`) of row
/// `y` in `buf`, handling double-width Unicode glyphs without splitting or duplicating trailing
/// continuation cells, and trimming trailing padding spaces.
pub fn extract_row_slice(buf: &Buffer, y: u16, start_col: u16, end_col: u16) -> String {
    let width = buf.area.width;
    if width == 0 || y < buf.area.y || y >= buf.area.bottom() || start_col > end_col {
        return String::new();
    }
    let mut out = String::new();
    let mut x: u16 = 0;
    while x < width {
        let sym = buf[(buf.area.x + x, y)].symbol();
        let w = (Span::raw(sym).width() as u16).max(1);
        let cell_end = x.saturating_add(w - 1);
        if x <= end_col && cell_end >= start_col {
            out.push_str(sym);
        }
        x = x.saturating_add(w);
    }
    let trimmed_len = out.trim_end_matches(' ').len();
    out.truncate(trimmed_len);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Whitespace,
    Word,
    Punct,
}

fn classify_grapheme(sym: &str) -> CharClass {
    if sym.is_empty() || sym.chars().all(char::is_whitespace) {
        CharClass::Whitespace
    } else if sym.chars().any(|c| c.is_alphanumeric() || c == '_') {
        CharClass::Word
    } else {
        CharClass::Punct
    }
}

/// Find the inclusive `(start_col, end_col)` display column span of the word (or contiguous
/// punctuation/whitespace run) under `col` on row `y` of `buf`.
pub fn word_bounds_in_buffer(buf: &Buffer, y: u16, col: u16) -> (u16, u16) {
    let width = buf.area.width;
    if width == 0 || y < buf.area.y || y >= buf.area.bottom() {
        return (col, col);
    }
    let mut graphemes: Vec<(u16, u16, CharClass)> = Vec::new();
    let mut x: u16 = 0;
    while x < width {
        let sym = buf[(buf.area.x + x, y)].symbol();
        let w = (Span::raw(sym).width() as u16).max(1);
        let cell_end = x.saturating_add(w - 1).min(width - 1);
        graphemes.push((x, cell_end, classify_grapheme(sym)));
        x = x.saturating_add(w);
    }
    let clamped = col.min(width - 1);
    let Some(idx) = graphemes
        .iter()
        .position(|&(s, e, _)| clamped >= s && clamped <= e)
    else {
        return (clamped, clamped);
    };
    let target = graphemes[idx].2;
    let mut left = idx;
    while left > 0 && graphemes[left - 1].2 == target {
        left -= 1;
    }
    let mut right = idx;
    while right + 1 < graphemes.len() && graphemes[right + 1].2 == target {
        right += 1;
    }
    (graphemes[left].0, graphemes[right].1)
}

/// Highlight the visible portion of `selection` directly in `buf` using `Modifier::REVERSED` so it
/// stays legible under every theme as well as `NO_COLOR`.
pub fn highlight_selection_in_buffer(
    buf: &mut Buffer,
    area: Rect,
    top: usize,
    selection: ChatSelection,
) {
    if !selection.active || area.width == 0 || area.height == 0 {
        return;
    }
    let (start, end) = selection.bounds();
    for dy in 0..area.height {
        let abs_row = top.saturating_add(usize::from(dy));
        if abs_row < start.row || abs_row > end.row {
            continue;
        }
        let row_start = if abs_row == start.row { start.col } else { 0 };
        let row_end = if abs_row == end.row {
            end.col.min(area.width - 1)
        } else {
            area.width - 1
        };
        if row_start > row_end {
            continue;
        }
        let sy = area.y + dy;
        let mut x: u16 = 0;
        while x < area.width {
            let sym = buf[(area.x + x, sy)].symbol();
            let w = (Span::raw(sym).width() as u16).max(1);
            let cell_end = x.saturating_add(w - 1);
            if x <= row_end && cell_end >= row_start {
                for cx in x..x.saturating_add(w).min(area.width) {
                    let cell = &mut buf[(area.x + cx, sy)];
                    let next = cell.style().add_modifier(Modifier::REVERSED);
                    cell.set_style(next);
                }
            }
            x = x.saturating_add(w);
        }
    }
}

/// Short human-readable footer confirmation for a completed copy (`"copied 12 chars"` / `"copied 3 lines"`).
pub fn format_copy_notice(text: &str) -> String {
    let lines = text.lines().count();
    if lines > 1 {
        format!("copied {lines} lines")
    } else {
        let chars = text.chars().count();
        let noun = if chars == 1 { "char" } else { "chars" };
        format!("copied {chars} {noun}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_row_slice_trims_trailing_padding_and_handles_wide_unicode() {
        // "A東B🚀!" -> col 0:'A', 1..=2:'東', 3:'B', 4..=5:'🚀', 6:'!', 7..15:' '
        let line = Line::raw("A東B🚀!");
        let buf = render_line_to_buffer(&line, 16);

        assert_eq!(extract_row_slice(&buf, 0, 0, 15), "A東B🚀!");
        assert_eq!(extract_row_slice(&buf, 0, 0, 1), "A東");
        // Starting on the second half of '東' still includes the whole glyph without a stray space.
        assert_eq!(extract_row_slice(&buf, 0, 2, 3), "東B");
        assert_eq!(extract_row_slice(&buf, 0, 4, 6), "🚀!");
        // Selecting only empty trailing padding yields empty string.
        assert_eq!(extract_row_slice(&buf, 0, 8, 15), "");
    }

    #[test]
    fn word_bounds_selects_identifiers_wide_words_and_punctuation() {
        let line = Line::raw("fn hello_world(東京): ok");
        let buf = render_line_to_buffer(&line, 40);

        // "hello_world" occupies cols 3..=13
        assert_eq!(word_bounds_in_buffer(&buf, 0, 6), (3, 13));
        assert_eq!(extract_row_slice(&buf, 0, 3, 13), "hello_world");

        // "東京" occupies cols 15..=18 (two wide chars)
        assert_eq!(word_bounds_in_buffer(&buf, 0, 16), (15, 18));
        assert_eq!(extract_row_slice(&buf, 0, 15, 18), "東京");

        // "):" occupies cols 19..=20
        assert_eq!(word_bounds_in_buffer(&buf, 0, 19), (19, 20));
        assert_eq!(extract_row_slice(&buf, 0, 19, 20), "):");
    }

    #[test]
    fn highlight_marks_reversed_cells_with_scroll_offset_and_wide_chars() {
        let area = Rect::new(0, 1, 10, 3);
        let mut buf = Buffer::empty(Rect::new(0, 0, 10, 5));
        buf.set_line(0, 1, &Line::raw("row10"), 10);
        buf.set_line(0, 2, &Line::raw("A東B"), 10);
        buf.set_line(0, 3, &Line::raw("row12"), 10);

        // Viewport top is absolute row 10; select from (11, 2) (second cell of '東') to (11, 3) ('B').
        let mut sel = ChatSelection::start_char(ChatPos::new(11, 2));
        sel.focus = ChatPos::new(11, 3);
        sel.active = true;
        highlight_selection_in_buffer(&mut buf, area, 10, sel);

        assert!(!buf[(0, 2)]
            .style()
            .add_modifier
            .contains(Modifier::REVERSED));
        // Both cells of '東' (cols 1 and 2) and 'B' (col 3) are reversed.
        for col in [1, 2, 3] {
            assert!(
                buf[(col, 2)]
                    .style()
                    .add_modifier
                    .contains(Modifier::REVERSED),
                "col {col} should be highlighted"
            );
        }
        assert!(!buf[(4, 2)]
            .style()
            .add_modifier
            .contains(Modifier::REVERSED));
        assert!(!buf[(0, 1)]
            .style()
            .add_modifier
            .contains(Modifier::REVERSED));
    }

    #[test]
    fn viewport_hit_test_and_clamp_respect_scroll_offset() {
        let vp = ChatViewport {
            area: Rect::new(0, 1, 20, 5),
            top: 10,
            total_rows: 18,
        };
        assert_eq!(vp.hit_test(4, 3), Some(ChatPos::new(12, 4)));
        assert_eq!(vp.hit_test(4, 0), None); // header row
        assert_eq!(vp.hit_test(20, 2), None); // gutter col

        // Dragging above viewport clamps to top row col 0; dragging below clamps to bottom visible row.
        assert_eq!(vp.clamp_drag(5, 0), Some(ChatPos::new(10, 0)));
        assert_eq!(vp.clamp_drag(5, 10), Some(ChatPos::new(14, 19)));
    }

    #[test]
    fn click_tracker_counts_double_and_triple_clicks_within_window_and_resets_after() {
        let mut tracker = None;
        let t0 = Instant::now();
        let pos = ChatPos::new(2, 5);
        assert_eq!(ClickTracker::record(&mut tracker, pos, t0), 1);
        assert_eq!(
            ClickTracker::record(&mut tracker, pos, t0 + Duration::from_millis(150)),
            2
        );
        assert_eq!(
            ClickTracker::record(&mut tracker, pos, t0 + Duration::from_millis(300)),
            3
        );
        // Fourth rapid click cycles back to 1.
        assert_eq!(
            ClickTracker::record(&mut tracker, pos, t0 + Duration::from_millis(450)),
            1
        );
        // Slow click resets to 1.
        assert_eq!(
            ClickTracker::record(&mut tracker, pos, t0 + Duration::from_secs(2)),
            1
        );
    }
}
