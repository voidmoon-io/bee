//! Focus traversal and scroll gestures shared by the transcript and tool output.
use super::app::Focus;
use crossterm::event::KeyCode;
use ratatui::layout::{Position, Rect};

#[derive(Default)]
pub(super) struct Regions {
    pub input: Rect,
    pub chat: Rect,
    pub dock: Rect,
    #[cfg(feature = "ghostty")]
    pub output: Rect,
}

impl Regions {
    pub fn target(&self, col: u16, row: u16) -> Option<Focus> {
        let pos = Position::new(col, row);
        // The narrow dock sheet overlaps chat.
        if self.dock.contains(pos) {
            return Some(Focus::Panels);
        }
        #[cfg(feature = "ghostty")]
        if self.output.contains(pos) {
            return Some(Focus::Output);
        }
        if self.input.contains(pos) {
            return Some(Focus::Input);
        }
        self.chat.contains(pos).then_some(Focus::Chat)
    }

    pub fn cycle(&self, current: Focus, panels: bool, reverse: bool) -> Focus {
        let order = [
            Some(Focus::Input),
            Some(Focus::Chat),
            #[cfg(feature = "ghostty")]
            (!self.output.is_empty()).then_some(Focus::Output),
            panels.then_some(Focus::Panels),
        ];
        let Some(index) = order.iter().position(|f| *f == Some(current)) else {
            return Focus::Input;
        };
        let step = if reverse { order.len() - 1 } else { 1 };
        (1..=order.len())
            .find_map(|i| order[(index + i * step) % order.len()])
            .unwrap_or(Focus::Input)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Scroll {
    Up(u16),
    Down(u16),
    Top,
    Bottom,
}

impl Scroll {
    pub fn from_key(key: KeyCode) -> Option<Self> {
        Some(match key {
            KeyCode::Up | KeyCode::Char('k') => Self::Up(1),
            KeyCode::Down | KeyCode::Char('j') => Self::Down(1),
            KeyCode::PageUp => Self::Up(10),
            KeyCode::PageDown => Self::Down(10),
            KeyCode::Home => Self::Top,
            KeyCode::End | KeyCode::Char('G') => Self::Bottom,
            _ => return None,
        })
    }
}
