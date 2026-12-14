//! TUI modal for `ask_user` clarifying questions.
//!
//! All modal state, key handling, rendering, and queuing live here so the hooks in
//! `src/tui/{mod,app,view}.rs` stay minimal. Model-supplied text is sanitized through
//! [`crate::safe_text`] on construction before anything reaches ratatui.

use std::collections::VecDeque;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use ratatui::Frame;
use tokio::sync::oneshot;

use super::app::App;
use super::theme_bridge::{dim_style, role_style, role_style_bold};
use crate::operator::{
    QuestionAnswer, QuestionAsk, QuestionOption, QuestionOutcome, QuestionReceiver,
    QuestionRequest, MAX_ANSWER_CHARS,
};
use crate::safe_text::{safe_block, safe_line};
use crate::viz::theme::Role as ThemeRole;

/// What the operator sees when a question answer arrived too late.
const QUESTION_TOO_LATE: &str = "question already timed out — answer dropped";

/// State of an active `ask_user` modal in the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionModal {
    /// Sanitized title shown on the modal border (e.g. `"question"` or `"subagent 'scout' asks"`).
    pub title: String,
    /// Sanitized question text (control sequences neutralized).
    pub question: String,
    /// Sanitized choices.
    pub options: Vec<QuestionOption>,
    /// Whether the operator may type a custom free-text reply.
    pub allow_free_text: bool,
    /// Highlighted row: `0..options.len()` for options, or `options.len()` for custom reply.
    pub selected: usize,
    /// True when keystrokes go into the free-text buffer.
    pub editing: bool,
    /// Operator's custom reply text.
    pub input: String,
    /// Character cursor position within `input`.
    pub cursor: usize,
}

impl QuestionModal {
    /// Build a sanitized modal from a [`QuestionRequest`].
    pub fn from_request(req: &QuestionRequest) -> Self {
        let title = if req.subagents.is_empty() {
            "question".to_string()
        } else {
            let names: Vec<_> = req
                .subagents
                .iter()
                .map(|a| format!("'{}'", safe_line(a)))
                .collect();
            format!("subagent {} asks", names.join(" › "))
        };
        let question = safe_block(&req.question).into_owned();
        let options: Vec<QuestionOption> = req
            .options
            .iter()
            .map(|o| QuestionOption {
                label: safe_line(&o.label).into_owned(),
                description: o
                    .description
                    .as_deref()
                    .map(|d| safe_line(d).into_owned())
                    .filter(|d| !d.trim().is_empty()),
            })
            .collect();
        let editing = options.is_empty();
        QuestionModal {
            title,
            question,
            options,
            allow_free_text: req.allow_free_text,
            selected: 0,
            editing,
            input: String::new(),
            cursor: 0,
        }
    }

    /// Process one key event. Returns `Some(outcome)` when the modal closes with an answer or
    /// dismissal; `None` while the modal remains open.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<QuestionOutcome> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if key.code == KeyCode::Esc || (ctrl && key.code == KeyCode::Char('c')) {
            return Some(QuestionOutcome::Declined);
        }

        if self.editing {
            return self.handle_edit_key(key, ctrl);
        }

        match key.code {
            KeyCode::Up | KeyCode::Char('k') if !ctrl => {
                self.selected = self.selected.saturating_sub(1);
                None
            }
            KeyCode::Down | KeyCode::Char('j') if !ctrl => {
                if self.selected + 1 < self.options.len() {
                    self.selected += 1;
                } else if self.allow_free_text {
                    self.selected = self.options.len();
                    self.editing = true;
                }
                None
            }
            KeyCode::Tab if !ctrl && self.allow_free_text => {
                self.selected = self.options.len();
                self.editing = true;
                None
            }
            KeyCode::Char(d @ '1'..='9') if !ctrl => {
                let idx = (d as usize) - ('1' as usize);
                self.options.get(idx).map(|opt| {
                    QuestionOutcome::Answered(QuestionAnswer::option(idx, opt.label.clone()))
                })
            }
            KeyCode::Enter => self.options.get(self.selected).map(|opt| {
                QuestionOutcome::Answered(QuestionAnswer::option(self.selected, opt.label.clone()))
            }),
            _ => None,
        }
    }

    fn handle_edit_key(&mut self, key: KeyEvent, ctrl: bool) -> Option<QuestionOutcome> {
        match key.code {
            KeyCode::Enter => {
                let trimmed = self.input.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(QuestionOutcome::Answered(QuestionAnswer::free_text(
                        trimmed,
                    )))
                }
            }
            KeyCode::Up if !self.options.is_empty() => {
                self.editing = false;
                self.selected = self.options.len() - 1;
                None
            }
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    let byte = char_to_byte(&self.input, self.cursor);
                    self.input.remove(byte);
                }
                None
            }
            KeyCode::Delete => {
                let len = self.input.chars().count();
                if self.cursor < len {
                    let byte = char_to_byte(&self.input, self.cursor);
                    self.input.remove(byte);
                }
                None
            }
            KeyCode::Left => {
                self.cursor = self.cursor.saturating_sub(1);
                None
            }
            KeyCode::Right => {
                let len = self.input.chars().count();
                self.cursor = (self.cursor + 1).min(len);
                None
            }
            KeyCode::Home => {
                self.cursor = 0;
                None
            }
            KeyCode::End => {
                self.cursor = self.input.chars().count();
                None
            }
            KeyCode::Char(c) if !ctrl => {
                self.push_char(c);
                None
            }
            _ => None,
        }
    }

    /// Insert pasted text into the free-text input when free text is allowed.
    pub fn insert_str(&mut self, s: &str) {
        if !self.allow_free_text && !self.options.is_empty() {
            return;
        }
        if !self.editing {
            self.selected = self.options.len();
            self.editing = true;
        }
        for c in s.chars() {
            let mapped = if c == '\n' || c == '\r' { ' ' } else { c };
            if !mapped.is_control() {
                self.push_char(mapped);
            }
        }
    }

    fn push_char(&mut self, c: char) {
        if self.input.chars().count() >= MAX_ANSWER_CHARS {
            return;
        }
        let byte = char_to_byte(&self.input, self.cursor);
        self.input.insert(byte, c);
        self.cursor += 1;
    }
}

fn char_to_byte(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte, _)| byte)
}

/// Draw the centered `QuestionModal` over `area`, returning its screen rect when rendered.
pub fn render(frame: &mut Frame<'_>, area: Rect, modal: &QuestionModal) -> Option<Rect> {
    if area.width < 12 || area.height < 6 {
        return None;
    }

    let max_w = area.width.saturating_sub(4).clamp(24, 76);
    let inner_w = max_w.saturating_sub(4).max(16) as usize;

    let mut lines: Vec<Line<'_>> = Vec::new();
    for raw in modal.question.lines() {
        if raw.is_empty() {
            lines.push(Line::from(""));
            continue;
        }
        for wl in textwrap::wrap(raw, inner_w) {
            lines.push(Line::from(Span::styled(format!(" {wl}"), Style::default())));
        }
    }

    if !modal.options.is_empty() {
        lines.push(Line::from(""));
        for (i, opt) in modal.options.iter().enumerate() {
            let is_sel = !modal.editing && modal.selected == i;
            let marker = if is_sel { "▸ " } else { "  " };
            let label_style = if is_sel {
                role_style_bold(ThemeRole::Accent).add_modifier(Modifier::REVERSED)
            } else {
                role_style_bold(ThemeRole::Accent)
            };
            let mut spans = vec![
                Span::raw(" "),
                Span::styled(marker, role_style_bold(ThemeRole::Accent)),
                Span::styled(format!("{}. {}", i + 1, opt.label), label_style),
            ];
            if let Some(desc) = &opt.description {
                spans.push(Span::styled(format!(" — {desc}"), dim_style()));
            }
            lines.push(Line::from(spans));
        }
    }

    let mut input_row_idx: Option<usize> = None;
    let mut input_prefix_len: usize = 0;
    if modal.allow_free_text || modal.options.is_empty() {
        lines.push(Line::from(""));
        let prefix = if modal.options.is_empty() {
            " ❯ "
        } else {
            " ▸ Other: "
        };
        let inactive_prefix = if modal.options.is_empty() {
            " ❯ "
        } else {
            "   Other: "
        };
        let shown_prefix = if modal.editing {
            prefix
        } else {
            inactive_prefix
        };
        let prefix_style = if modal.editing {
            role_style_bold(ThemeRole::Accent)
        } else {
            dim_style()
        };
        let avail = inner_w.saturating_sub(shown_prefix.chars().count()).max(8);
        let (visible_input, cursor_offset) = window_input(&modal.input, modal.cursor, avail);
        let body_span = if visible_input.is_empty() && !modal.editing {
            Span::styled("(type a custom reply)", dim_style())
        } else {
            Span::styled(visible_input, Style::default())
        };
        input_row_idx = Some(lines.len());
        input_prefix_len = shown_prefix.chars().count() + cursor_offset;
        lines.push(Line::from(vec![
            Span::styled(shown_prefix, prefix_style),
            body_span,
        ]));
    }

    lines.push(Line::from(""));
    let hint = match (modal.options.len(), modal.editing, modal.allow_free_text) {
        (0, _, _) => " Enter send · Esc decline".to_string(),
        (_, true, _) => " Enter send · ↑ options · Esc decline".to_string(),
        (n, false, true) => {
            format!(" ↑↓ select · 1-{n} pick · Tab custom · Enter confirm · Esc decline")
        }
        (n, false, false) => format!(" ↑↓ select · 1-{n} pick · Enter confirm · Esc decline"),
    };
    lines.push(Line::from(Span::styled(hint, dim_style())));

    let content_w = lines
        .iter()
        .map(Line::width)
        .max()
        .unwrap_or(40)
        .saturating_add(3) as u16;
    let w = content_w.clamp(44.min(max_w), max_w);
    let max_h = area.height.saturating_sub(2).max(6);
    let h = (lines.len() as u16).saturating_add(2).min(max_h);
    let popup = center(area, w, h);

    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(role_style(ThemeRole::Info))
        .title(Span::styled(
            format!(" {} ", modal.title),
            role_style_bold(ThemeRole::Info),
        ));
    let inner = block.inner(popup);
    frame.render_widget(Paragraph::new(lines).block(block), popup);

    if modal.editing {
        if let Some(row) = input_row_idx {
            let row = row as u16;
            if row < inner.height {
                let cx = inner.x + (input_prefix_len as u16).min(inner.width.saturating_sub(1));
                let cy = inner.y + row;
                frame.set_cursor_position(Position::new(cx, cy));
            }
        }
    }
    Some(popup)
}

/// Slice `input` so the character at `cursor` stays visible within `width` columns.
fn window_input(input: &str, cursor: usize, width: usize) -> (String, usize) {
    let chars: Vec<char> = input.chars().collect();
    if chars.len() <= width {
        return (input.to_string(), cursor.min(chars.len()));
    }
    let start = cursor.saturating_sub(width.saturating_sub(1));
    let end = (start + width).min(chars.len());
    let slice: String = chars[start..end].iter().collect();
    (slice, cursor.saturating_sub(start))
}

fn center(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

/// Tracks the live `ask_user` question channel reply and FIFO queue of any waiting questions so
/// `src/tui/mod.rs` only needs two one-line calls.
#[derive(Default)]
pub struct QuestionQueue {
    asking: Option<oneshot::Sender<QuestionOutcome>>,
    queued: VecDeque<QuestionAsk>,
}

impl QuestionQueue {
    pub fn new() -> Self {
        QuestionQueue::default()
    }

    /// Receive a new question from the channel, showing it now if idle or queueing it otherwise.
    pub fn push(&mut self, app: &mut App, ask: QuestionAsk) {
        if self.asking.is_none() {
            app.ask_question(QuestionModal::from_request(&ask.request));
            self.asking = Some(ask.reply);
        } else {
            self.queued.push_back(ask);
        }
    }

    /// Deliver any completed answer from `app`, dismiss timed-out questions, and promote the next
    /// queued question when the current one finishes.
    pub fn settle(&mut self, app: &mut App) {
        if let Some(outcome) = app.take_question_answer() {
            let sent = self.asking.take().map(|reply| reply.send(outcome).is_ok());
            if sent != Some(true) {
                app.system_line(QUESTION_TOO_LATE);
            }
        }
        if self.asking.as_ref().is_some_and(|r| r.is_closed()) {
            self.asking.take();
            app.close_question();
        }
        if self.asking.is_none() {
            while let Some(next) = self.queued.pop_front() {
                if !next.reply.is_closed() {
                    app.ask_question(QuestionModal::from_request(&next.request));
                    self.asking = Some(next.reply);
                    break;
                }
            }
        }
    }
}

/// Wait for the next `ask_user` question, or pend forever when no channel is attached.
pub async fn next_question(rx: &mut Option<QuestionReceiver>) -> Option<QuestionAsk> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn sample_request(allow_free_text: bool) -> QuestionRequest {
        QuestionRequest {
            question: "Which storage engine?".into(),
            options: vec![
                QuestionOption {
                    label: "PostgreSQL".into(),
                    description: Some("Network DB".into()),
                },
                QuestionOption {
                    label: "SQLite".into(),
                    description: None,
                },
            ],
            allow_free_text,
            subagents: Vec::new(),
        }
    }

    #[test]
    fn arrow_and_enter_select_option_and_digit_shortcut_picks_directly() {
        let mut modal = QuestionModal::from_request(&sample_request(true));
        assert!(!modal.editing);
        assert_eq!(modal.handle_key(key(KeyCode::Down)), None);
        assert_eq!(modal.selected, 1);
        assert_eq!(
            modal.handle_key(key(KeyCode::Enter)),
            Some(QuestionOutcome::Answered(QuestionAnswer::option(
                1, "SQLite"
            )))
        );

        let mut modal2 = QuestionModal::from_request(&sample_request(true));
        assert_eq!(
            modal2.handle_key(key(KeyCode::Char('1'))),
            Some(QuestionOutcome::Answered(QuestionAnswer::option(
                0,
                "PostgreSQL"
            )))
        );
    }

    #[test]
    fn navigating_past_last_option_enters_free_text_and_submits() {
        let mut modal = QuestionModal::from_request(&sample_request(true));
        modal.handle_key(key(KeyCode::Down));
        modal.handle_key(key(KeyCode::Down));
        assert!(modal.editing);
        for c in "DuckDB".chars() {
            assert_eq!(modal.handle_key(key(KeyCode::Char(c))), None);
        }
        assert_eq!(
            modal.handle_key(key(KeyCode::Enter)),
            Some(QuestionOutcome::Answered(QuestionAnswer::free_text(
                "DuckDB"
            )))
        );
    }

    #[test]
    fn esc_and_ctrl_c_decline_and_strict_mode_disables_free_text() {
        let mut modal = QuestionModal::from_request(&sample_request(false));
        modal.handle_key(key(KeyCode::Down));
        modal.handle_key(key(KeyCode::Down));
        assert!(!modal.editing);
        assert_eq!(modal.selected, 1);
        assert_eq!(
            modal.handle_key(key(KeyCode::Esc)),
            Some(QuestionOutcome::Declined)
        );

        let mut modal2 = QuestionModal::from_request(&sample_request(true));
        assert_eq!(
            modal2.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Some(QuestionOutcome::Declined)
        );
    }

    #[test]
    fn free_text_only_starts_editing_and_ignores_blank_enter() {
        let req = QuestionRequest {
            question: "What should the module be named?".into(),
            options: Vec::new(),
            allow_free_text: true,
            subagents: Vec::new(),
        };
        let mut modal = QuestionModal::from_request(&req);
        assert!(modal.editing);
        assert_eq!(modal.handle_key(key(KeyCode::Enter)), None);
        modal.insert_str("auth_core");
        assert_eq!(
            modal.handle_key(key(KeyCode::Enter)),
            Some(QuestionOutcome::Answered(QuestionAnswer::free_text(
                "auth_core"
            )))
        );
    }

    #[test]
    fn renders_safely_with_control_sequences_stripped() {
        let req = QuestionRequest {
            question: "Pick \x1b[2Jone\rFAKE\u{202e}rtl".into(),
            options: vec![QuestionOption {
                label: "Alpha\x1b]0;pwn\x07".into(),
                description: Some("Safe\ndesc".into()),
            }],
            allow_free_text: true,
            subagents: vec!["scout".into()],
        };
        let modal = QuestionModal::from_request(&req);
        let mut term = Terminal::new(TestBackend::new(90, 24)).unwrap();
        term.draw(|f| {
            render(f, f.area(), &modal);
        })
        .unwrap();
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        assert!(out.contains("subagent 'scout' asks"), "{out}");
        assert!(out.contains("1. Alpha"), "{out}");
        assert!(out.contains("Other:"), "{out}");
        assert!(!out.contains('\x1b'), "ESC leaked into buffer:\n{out}");
        assert!(!out.contains('\u{202e}'), "bidi leaked into buffer:\n{out}");
    }

    #[test]
    fn queue_delivers_answers_promotes_next_and_handles_timeouts() {
        let mut app = App::new(100, 30);
        let mut q = QuestionQueue::new();
        let (tx1, mut rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        q.push(
            &mut app,
            QuestionAsk {
                request: sample_request(true),
                reply: tx1,
            },
        );
        q.push(
            &mut app,
            QuestionAsk {
                request: sample_request(false),
                reply: tx2,
            },
        );
        assert!(app.question.is_some());
        app.question = None;
        app.question_answer = Some(QuestionOutcome::Answered(QuestionAnswer::option(
            0,
            "PostgreSQL",
        )));
        q.settle(&mut app);
        assert_eq!(
            rx1.try_recv(),
            Ok(QuestionOutcome::Answered(QuestionAnswer::option(
                0,
                "PostgreSQL"
            )))
        );
        // Second queued question promoted automatically.
        assert!(app.question.is_some());
        drop(rx2); // timeout
        q.settle(&mut app);
        assert!(app.question.is_none());
    }
}
