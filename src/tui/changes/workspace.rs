use super::{App, Review, Row};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

pub(super) struct Editor {
    hunk: Option<usize>,
    text: String,
}
impl Editor {
    pub(super) fn prompt(&self, width: u16) -> String {
        let label = if self.hunk.is_some() {
            "Note · Enter save"
        } else {
            "Tests · Enter run"
        };
        let mut text = self.text.as_str();
        while unicode_width::UnicodeWidthStr::width(text) + label.len() + 5 > usize::from(width)
            && !text.is_empty()
        {
            text = &text[text.chars().next().expect("nonempty text").len_utf8()..];
        }
        format!("{label}  {text}▏")
    }
}
impl Review {
    pub(super) fn feedback(&self, file: usize) -> String {
        if !self.comments.keys().any(|(i, _)| *i == file) {
            return String::new();
        }
        let mut notes = Vec::new();
        let Some(f) = self.listing.files.get(file) else {
            return String::new();
        };
        let mut index = 0;
        for row in super::diff::parse(f) {
            if let Row::Hunk(header) = row {
                if let Some(text) = self.comments.get(&(file, index)) {
                    notes.push(format!("{} {header} — {text}", f.path));
                }
                index += 1;
            }
        }
        notes.join("\n")
    }
    pub(in crate::tui) fn paste(&mut self, s: &str) -> bool {
        let Some(editor) = &mut self.editor else {
            return false;
        };
        if !s.chars().any(char::is_control) && editor.text.len() + s.len() <= 1024 {
            editor.text.push_str(s);
        }
        true
    }
}

impl App {
    pub(in crate::tui) fn review_input(&mut self, key: KeyEvent) -> bool {
        let Some(r) = &mut self.review else {
            return false;
        };
        r.notice.clear();
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if let Some(mut editor) = r.editor.take() {
            match key.code {
                KeyCode::Esc => return true,
                KeyCode::Char('c') if ctrl => return true,
                KeyCode::Enter => {
                    if let Some(hunk) = editor.hunk {
                        let id = (r.selected, hunk);
                        if editor.text.trim().is_empty() {
                            r.comments.remove(&id);
                        } else {
                            r.comments.insert(id, editor.text);
                        }
                    } else {
                        #[cfg(all(feature = "ghostty", target_os = "linux"))]
                        if !editor.text.trim().is_empty() {
                            r.test_requested = Some(editor.text);
                        }
                    }
                    return true;
                }
                KeyCode::Backspace => {
                    editor.text.pop();
                }
                KeyCode::Char(c) if !ctrl && !c.is_control() && editor.text.len() < 1024 => {
                    editor.text.push(c)
                }
                _ => {}
            }
            r.editor = Some(editor);
            return true;
        }
        match key.code {
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            KeyCode::F(4) | KeyCode::F(8) if r.tests => {
                if key.code == KeyCode::F(8) {
                    self.output.close();
                }
                r.tests = false;
                self.close_output();
            }
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            KeyCode::Char('c') if ctrl && r.tests => {
                if let Some(tab) = self.output.active() {
                    tab.key(key);
                }
            }
            KeyCode::Char('m') if !ctrl => {
                if r.hunks.is_empty() || r.body.is_empty() {
                    r.notice = "Select a diff hunk first".into();
                    return true;
                }
                let i = r.hunks.partition_point(|&at| at <= r.top).saturating_sub(1);
                r.top = r.hunks[i];
                r.editor = Some(Editor {
                    hunk: Some(i),
                    text: r
                        .comments
                        .get(&(r.selected, i))
                        .cloned()
                        .unwrap_or_default(),
                });
            }
            KeyCode::Char('r') if ctrl => {
                if r.comments.is_empty() {
                    r.notice = "Press m to add a hunk note first".into();
                    return true;
                }
                if r.approving() {
                    if r.body.is_empty() {
                        r.tree_focus = false;
                        r.notice =
                            "Return to the diff and press Ctrl-R to request revisions".into();
                        return true;
                    }
                    for choices in &mut r.included {
                        choices.fill(false);
                    }
                    if !r.approve() {
                        return true;
                    }
                } else {
                    let notes = (0..r.listing.files.len())
                        .map(|i| r.feedback(i))
                        .filter(|n| !n.is_empty())
                        .collect::<Vec<_>>()
                        .join("\n");
                    self.outbox = Some(format!(
                        "Please revise the changes using these review comments:\n{notes}"
                    ));
                }
                self.review = None;
            }
            KeyCode::Char('g') | KeyCode::F(9) if !r.approving() => {
                if self.exchange_running {
                    r.notice = "Git and tests are available between turns".into();
                } else if key.code == KeyCode::Char('g') {
                    r.git_requested = true;
                } else if cfg!(all(feature = "ghostty", target_os = "linux")) {
                    r.editor = Some(Editor {
                        hunk: None,
                        text: String::new(),
                    });
                } else {
                    r.notice =
                        "Test terminals require a Linux build with --features ghostty".into();
                }
            }
            _ => return false,
        }
        true
    }
}
