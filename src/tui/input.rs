//! Minimal multi-line text input (008-grid-tui, US1 T014).
//!
//! A `Vec<char>` buffer + cursor (char-indexed, so insert/delete never split a UTF-8 boundary), with
//! input history. Pure state — no terminal, no rendering here (the view draws `text()` + `cursor()`).

/// [`InputState::layout`]: the rows a box of a given width shows, and the cursor's `(row, column)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputLayout {
    pub rows: Vec<String>,
    pub cursor: (usize, usize),
}

/// Terminal columns `c` takes (wide CJK = 2, combining = 0), as the renderer measures it.
fn char_width(c: char) -> usize {
    let mut buf = [0u8; 4];
    ratatui::text::Span::raw(&*c.encode_utf8(&mut buf)).width()
}

/// The editable input line(s) below the chat.
#[derive(Debug, Default)]
pub struct InputState {
    chars: Vec<char>,
    cursor: usize,
    history: Vec<String>,
    /// Position while browsing history with ↑/↓ (`None` = editing a fresh line).
    hist: Option<usize>,
}

impl InputState {
    /// The current buffer as a string (may contain `\n`).
    pub fn text(&self) -> String {
        self.chars.iter().collect()
    }

    /// Char-index of the cursor (0..=len).
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }

    /// Insert one character at the cursor.
    pub fn insert_char(&mut self, c: char) {
        self.chars.insert(self.cursor, c);
        self.cursor += 1;
        self.hist = None;
    }

    /// Insert a string at the cursor (multi-line paste safe).
    pub fn insert_str(&mut self, s: &str) {
        for c in s.chars() {
            self.chars.insert(self.cursor, c);
            self.cursor += 1;
        }
        self.hist = None;
    }

    /// Insert a newline (Shift/Alt+Enter — a soft break, not a submit).
    pub fn newline(&mut self) {
        self.insert_char('\n');
    }

    /// Delete the character before the cursor.
    pub fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
    }

    /// Delete the character at the cursor.
    pub fn delete(&mut self) {
        if self.cursor < self.chars.len() {
            self.chars.remove(self.cursor);
        }
    }

    pub fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }
    pub fn right(&mut self) {
        if self.cursor < self.chars.len() {
            self.cursor += 1;
        }
    }
    pub fn home(&mut self) {
        self.cursor = 0;
    }
    pub fn end(&mut self) {
        self.cursor = self.chars.len();
    }

    /// Move the cursor to the start of the current hard line (`Ctrl+A`).
    pub fn line_home(&mut self) {
        let (start, _) = self.line_bounds(self.cursor);
        self.cursor = start;
    }

    /// Move the cursor to the end of the current hard line (`Ctrl+E`).
    pub fn line_end(&mut self) {
        let (_, end) = self.line_bounds(self.cursor);
        self.cursor = end;
    }

    /// Move the cursor left by one word (`Alt+Left` / `Ctrl+Left` / `Alt+b`).
    pub fn word_left(&mut self) {
        while self.cursor > 0 && self.chars[self.cursor - 1].is_whitespace() {
            self.cursor -= 1;
        }
        while self.cursor > 0 && !self.chars[self.cursor - 1].is_whitespace() {
            self.cursor -= 1;
        }
    }

    /// Move the cursor right by one word (`Alt+Right` / `Ctrl+Right` / `Alt+f`).
    pub fn word_right(&mut self) {
        let len = self.chars.len();
        while self.cursor < len && self.chars[self.cursor].is_whitespace() {
            self.cursor += 1;
        }
        while self.cursor < len && !self.chars[self.cursor].is_whitespace() {
            self.cursor += 1;
        }
    }

    /// Delete the word before the cursor (`Ctrl+W` / `Alt+Backspace`).
    pub fn delete_word_back(&mut self) {
        let end = self.cursor;
        self.word_left();
        if self.cursor < end {
            self.chars.drain(self.cursor..end);
            self.hist = None;
        }
    }

    /// Delete from the start of the current hard line to the cursor (`Ctrl+U`).
    pub fn kill_to_line_start(&mut self) {
        let (start, _) = self.line_bounds(self.cursor);
        if start < self.cursor {
            self.chars.drain(start..self.cursor);
            self.cursor = start;
            self.hist = None;
        }
    }

    /// Delete from the cursor to the end of the current hard line (`Ctrl+K`).
    pub fn kill_to_line_end(&mut self) {
        let (_, end) = self.line_bounds(self.cursor);
        if self.cursor < end {
            self.chars.drain(self.cursor..end);
            self.hist = None;
        }
    }

    /// The half-open char range of the line the cursor sits on, excluding its terminating `\n`.
    /// The buffer laid out for a box `width` columns wide: every hard line broken into rows of at most
    /// `width` display columns, plus where the cursor lands in them. The break is by character, not by
    /// word, so a row is always full before the next begins and the cursor arithmetic stays exact
    /// while the text is still being typed. Always at least one row.
    pub fn layout(&self, width: usize) -> InputLayout {
        let width = width.max(1);
        let mut rows = vec![String::new()];
        let mut col = 0usize;
        let mut cursor = None;
        for (i, &c) in self.chars.iter().enumerate() {
            if c == '\n' {
                if i == self.cursor {
                    cursor = Some((rows.len() - 1, col));
                }
                rows.push(String::new());
                col = 0;
                continue;
            }
            let w = char_width(c);
            if col > 0 && col + w > width {
                rows.push(String::new());
                col = 0;
            }
            if i == self.cursor {
                cursor = Some((rows.len() - 1, col));
            }
            rows.last_mut().expect("at least one row").push(c);
            col += w;
        }
        let cursor = cursor.unwrap_or_else(|| {
            // At the end of the buffer. A full last row puts the cursor at the start of the next one,
            // where the next character will go.
            if col >= width {
                rows.push(String::new());
                (rows.len() - 1, 0)
            } else {
                (rows.len() - 1, col)
            }
        });
        InputLayout { rows, cursor }
    }

    fn line_bounds(&self, idx: usize) -> (usize, usize) {
        let start = self.chars[..idx]
            .iter()
            .rposition(|&c| c == '\n')
            .map(|p| p + 1)
            .unwrap_or(0);
        let end = self.chars[idx..]
            .iter()
            .position(|&c| c == '\n')
            .map(|p| idx + p)
            .unwrap_or(self.chars.len());
        (start, end)
    }

    /// The cursor as `(row, column)`, both 0-based — what the view needs to place the terminal
    /// cursor on a soft-wrapped multi-line buffer.
    pub fn line_col(&self) -> (usize, usize) {
        let (start, _) = self.line_bounds(self.cursor);
        let row = self.chars[..start].iter().filter(|&&c| c == '\n').count();
        (row, self.cursor - start)
    }

    /// Whether the buffer holds a soft newline (Shift/Alt+Enter), so ↑/↓ have somewhere to go.
    pub fn is_multiline(&self) -> bool {
        self.chars.contains(&'\n')
    }

    /// Move the cursor up one line, keeping the column where the shorter line allows. Returns
    /// `false` when already on the first line — the caller then scrolls the chat instead (010).
    pub fn cursor_up(&mut self) -> bool {
        let (start, _) = self.line_bounds(self.cursor);
        if start == 0 {
            return false;
        }
        let col = self.cursor - start;
        let (prev_start, prev_end) = self.line_bounds(start - 1);
        self.cursor = prev_start + col.min(prev_end - prev_start);
        true
    }

    /// Move the cursor down one line. Returns `false` on the last line (the caller scrolls).
    pub fn cursor_down(&mut self) -> bool {
        let (start, end) = self.line_bounds(self.cursor);
        if end >= self.chars.len() {
            return false;
        }
        let col = self.cursor - start;
        let next_start = end + 1;
        let (_, next_end) = self.line_bounds(next_start);
        self.cursor = next_start + col.min(next_end - next_start);
        true
    }

    /// Clear the buffer (does not touch history).
    pub fn clear(&mut self) {
        self.chars.clear();
        self.cursor = 0;
        self.hist = None;
    }

    /// Take the buffer for submission: `None` when it's blank, otherwise the text (recorded in
    /// history and cleared). The caller sends the returned text to the model.
    pub fn take(&mut self) -> Option<String> {
        let text = self.text();
        if text.trim().is_empty() {
            self.clear();
            return None;
        }
        self.history.push(text.clone());
        self.clear();
        Some(text)
    }

    /// Recall the previous history entry into the buffer (↑).
    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next = match self.hist {
            None => self.history.len() - 1,
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.hist = Some(next);
        self.set_from(self.history[next].clone());
    }

    /// Move forward through history toward the fresh line (↓).
    pub fn history_next(&mut self) {
        match self.hist {
            Some(i) if i + 1 < self.history.len() => {
                self.hist = Some(i + 1);
                self.set_from(self.history[i + 1].clone());
            }
            Some(_) => {
                // Past the newest entry → back to an empty fresh line.
                self.hist = None;
                self.clear();
            }
            None => {}
        }
    }

    /// Load previously persisted history from `path` (compatible with rustyline's `#V2` format).
    /// Errors are ignored — history is a convenience, never load-bearing.
    pub fn load_history(&mut self, path: &std::path::Path) {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        for line in raw.lines() {
            if line == "#V2" || line.trim().is_empty() {
                continue;
            }
            let entry = line.replace("\\n", "\n");
            self.history.push(entry);
        }
    }

    /// Append one submitted entry to `path` (creating the file with rustyline's `#V2` header if
    /// missing). Errors are ignored.
    pub fn append_history(path: &std::path::Path, entry: &str) {
        use std::io::Write;
        let existed = path.exists();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        else {
            return;
        };
        if !existed {
            let _ = writeln!(file, "#V2");
        }
        let escaped = entry.replace('\n', "\\n");
        let _ = writeln!(file, "{escaped}");
    }

    fn set_from(&mut self, s: String) {
        self.chars = s.chars().collect();
        self.cursor = self.chars.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer(s: &str) -> InputState {
        let mut i = InputState::default();
        i.insert_str(s);
        i
    }

    #[test]
    fn a_long_line_wraps_into_rows_and_the_cursor_follows_it() {
        let mut i = buffer("abcdefghij");
        let l = i.layout(4);
        assert_eq!(l.rows, ["abcd", "efgh", "ij"]);
        assert_eq!(l.cursor, (2, 2));
        // A full last row: the cursor waits at the start of the next.
        let l = buffer("abcdefgh").layout(4);
        assert_eq!(l.rows, ["abcd", "efgh", ""]);
        assert_eq!(l.cursor, (2, 0));
        // Mid-buffer, on a wrapped row.
        i.home();
        for _ in 0..5 {
            i.right();
        }
        assert_eq!(i.layout(4).cursor, (1, 1));
    }

    #[test]
    fn hard_newlines_and_wide_characters_lay_out_exactly() {
        let l = buffer("ab\n\ncdefg").layout(3);
        assert_eq!(l.rows, ["ab", "", "cde", "fg"]);
        assert_eq!(l.cursor, (3, 2));
        // Two-column characters never straddle a row break.
        let l = buffer("a日本語").layout(4);
        assert_eq!(l.rows, ["a日", "本語", ""]);
        assert_eq!(l.cursor, (2, 0));
        assert_eq!(InputState::default().layout(10).rows, [""]);
    }

    #[test]
    fn the_cursor_moves_between_soft_newlines_and_reports_where_it_is() {
        let mut i = buffer("one\ntwo");
        assert!(i.is_multiline());
        assert_eq!(i.line_col(), (1, 3), "at the end of the second line");
        assert!(i.cursor_up());
        assert_eq!(i.line_col(), (0, 3), "same column, one line up");
        assert!(i.cursor_down());
        assert_eq!(i.line_col(), (1, 3));
    }

    #[test]
    fn the_outer_lines_refuse_to_move_so_the_caller_can_scroll_instead() {
        // The `false` return is the whole contract with `handle_input_key` (010): nowhere left to go
        // inside the buffer means the keystroke belongs to the chat flow.
        let mut single = buffer("just one line");
        assert!(!single.cursor_up());
        assert!(!single.cursor_down());
        assert_eq!(
            single.line_col(),
            (0, 13),
            "a refused move never shifts the cursor"
        );

        let mut multi = buffer("one\ntwo");
        assert!(multi.cursor_up());
        assert!(!multi.cursor_up(), "already on the first line");
        assert!(multi.cursor_down());
        assert!(!multi.cursor_down(), "already on the last line");
    }

    #[test]
    fn a_shorter_line_clamps_the_column_rather_than_overshooting() {
        let mut i = buffer("ab\nlonger");
        assert_eq!(i.line_col(), (1, 6));
        assert!(i.cursor_up());
        assert_eq!(i.line_col(), (0, 2), "clamped to the end of the short line");
    }

    #[test]
    fn an_empty_buffer_has_nowhere_to_go() {
        let mut i = InputState::default();
        assert!(!i.is_multiline());
        assert!(!i.cursor_up());
        assert!(!i.cursor_down());
        assert_eq!(i.line_col(), (0, 0));
    }

    #[test]
    fn history_persists_across_sessions_in_rustyline_v2_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("repl_history");
        InputState::append_history(&path, "first command");
        InputState::append_history(&path, "line one\nline two");

        let mut loaded = InputState::default();
        loaded.load_history(&path);
        loaded.history_prev();
        assert_eq!(loaded.text(), "line one\nline two");
        loaded.history_prev();
        assert_eq!(loaded.text(), "first command");
    }

    #[test]
    fn readline_line_and_word_edits_work_on_multiline_buffers() {
        let mut i = buffer("alpha beta\ngamma delta eps");
        i.word_left();
        assert_eq!(i.cursor(), "alpha beta\ngamma delta ".len());
        i.delete_word_back();
        assert_eq!(i.text(), "alpha beta\ngamma eps");
        i.line_home();
        assert_eq!(i.line_col(), (1, 0));
        i.word_right();
        assert_eq!(i.line_col(), (1, 5));
        i.kill_to_line_end();
        assert_eq!(i.text(), "alpha beta\ngamma");
        i.kill_to_line_start();
        assert_eq!(i.text(), "alpha beta\n");
        i.line_end();
        assert_eq!(i.line_col(), (1, 0));
    }
}
