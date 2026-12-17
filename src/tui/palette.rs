//! Interactive fuzzy Command Palette (`Ctrl+K` or `:` in Chat/Dock focus) — Cockpit v2.
//!
//! Pure model + renderer (`PaletteState`, `PaletteAction`, `render`), following the exact same
//! TEA pattern as `question.rs` and `overlay.rs`. Every action here is also reachable via keyboard
//! or slash command: the palette is discoverability, never a second command language.

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use ratatui::Frame;

use super::theme_bridge::{
    dim_style, elevated_bg, keycap_style, role_style, role_style_bold, surface_bg,
};
use crate::viz::theme::{self, Role as ThemeRole};
use crate::viz::themes;

/// A concrete action executed by the reducer when the operator hits Enter in the palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteAction {
    SwitchTheme(&'static str),
    ToggleDockZoom,
    ToggleActivePanelPin,
    InspectActivePanel,
    OpenTelemetryPanel,
    OpenCellsDemoPanel,
    ClearPanels,
    CycleVerbosity,
    ToggleMouseCapture,
    ToggleAnimations,
    YankLastReply,
    RunSlashCommand(&'static str),
    OpenHelp,
    Quit,
}

/// One searchable entry in the command palette.
#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub category: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub action: PaletteAction,
}

/// Live state of the command palette modal.
#[derive(Debug, Clone, Default)]
pub struct PaletteState {
    pub query: String,
    pub selected: usize,
}

impl PaletteState {
    pub fn open() -> Self {
        Self::default()
    }

    pub fn push_char(&mut self, c: char) {
        self.query.push(c);
        self.selected = 0;
    }

    pub fn backspace(&mut self) {
        self.query.pop();
        self.selected = 0;
    }

    pub fn move_up(&mut self, count: usize) {
        if count == 0 {
            self.selected = 0;
        } else if self.selected == 0 {
            self.selected = count - 1;
        } else {
            self.selected -= 1;
        }
    }

    pub fn move_down(&mut self, count: usize) {
        if count == 0 {
            self.selected = 0;
        } else {
            self.selected = (self.selected + 1) % count;
        }
    }

    /// Filtered + fuzzy-ranked entries for the current query.
    pub fn matches(&self) -> Vec<PaletteEntry> {
        let mut all = catalog();
        let q = self.query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return all;
        }
        let mut scored: Vec<(i32, PaletteEntry)> = all
            .drain(..)
            .filter_map(|entry| {
                let hay = format!("{} {}", entry.category, entry.label).to_ascii_lowercase();
                fuzzy_score(&hay, &q).map(|score| (score, entry))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.label.cmp(b.1.label)));
        scored.into_iter().map(|(_, e)| e).collect()
    }

    /// The currently highlighted action, if any match exists.
    pub fn chosen(&self) -> Option<PaletteAction> {
        let items = self.matches();
        items
            .get(self.selected.min(items.len().saturating_sub(1)))
            .map(|e| e.action.clone())
    }
}

/// Subsequence fuzzy scorer: prefers contiguous matches and word-boundary hits.
pub(super) fn fuzzy_score(haystack: &str, needle: &str) -> Option<i32> {
    if let Some(pos) = haystack.find(needle) {
        return Some(200 - pos as i32);
    }
    let mut score = 0i32;
    let mut prev_match: Option<usize> = None;
    let mut cursor = 0usize;
    let bytes = haystack.as_bytes();
    for nb in needle.bytes() {
        let rel = bytes[cursor..].iter().position(|&b| b == nb)?;
        let idx = cursor + rel;
        score += 10;
        if prev_match == Some(idx.saturating_sub(1)) {
            score += 8;
        }
        if idx == 0 || matches!(bytes[idx - 1], b' ' | b'-' | b':') {
            score += 6;
        }
        prev_match = Some(idx);
        cursor = idx + 1;
    }
    Some(score)
}

/// The full static command catalog.
pub fn catalog() -> Vec<PaletteEntry> {
    let mut out = vec![
        PaletteEntry {
            category: "dock",
            label: "Open live session telemetry panel",
            hint: "viz",
            action: PaletteAction::OpenTelemetryPanel,
        },
        PaletteEntry {
            category: "viz",
            label: "Open procedural cells showcase",
            hint: "cells",
            action: PaletteAction::OpenCellsDemoPanel,
        },
        PaletteEntry {
            category: "dock",
            label: "Toggle dock zoom (split / focus)",
            hint: "z",
            action: PaletteAction::ToggleDockZoom,
        },
        PaletteEntry {
            category: "dock",
            label: "Pin or unpin active panel",
            hint: "P",
            action: PaletteAction::ToggleActivePanelPin,
        },
        PaletteEntry {
            category: "dock",
            label: "Ask about active panel in chat",
            hint: "a",
            action: PaletteAction::InspectActivePanel,
        },
        PaletteEntry {
            category: "dock",
            label: "Clear all panels",
            hint: "",
            action: PaletteAction::ClearPanels,
        },
        PaletteEntry {
            category: "session",
            label: "Compact conversation history",
            hint: "/compact",
            action: PaletteAction::RunSlashCommand("/compact"),
        },
        PaletteEntry {
            category: "session",
            label: "Clear conversation history",
            hint: "/clear",
            action: PaletteAction::RunSlashCommand("/clear"),
        },
        PaletteEntry {
            category: "session",
            label: "Show session cost & usage",
            hint: "/cost",
            action: PaletteAction::RunSlashCommand("/cost"),
        },
        PaletteEntry {
            category: "session",
            label: "List / switch configured models",
            hint: "/models",
            action: PaletteAction::RunSlashCommand("/models"),
        },
        PaletteEntry {
            category: "session",
            label: "Show session status",
            hint: "/status",
            action: PaletteAction::RunSlashCommand("/status"),
        },
        PaletteEntry {
            category: "view",
            label: "Toggle call view (quiet comb / verbose code)",
            hint: "^O",
            action: PaletteAction::CycleVerbosity,
        },
        PaletteEntry {
            category: "view",
            label: "Toggle mouse capture (native select)",
            hint: "m",
            action: PaletteAction::ToggleMouseCapture,
        },
        PaletteEntry {
            category: "view",
            label: "Toggle motion & animations",
            hint: "",
            action: PaletteAction::ToggleAnimations,
        },
        PaletteEntry {
            category: "chat",
            label: "Copy latest reply (OSC 52)",
            hint: "y",
            action: PaletteAction::YankLastReply,
        },
        PaletteEntry {
            category: "help",
            label: "Show keyboard shortcuts",
            hint: "?",
            action: PaletteAction::OpenHelp,
        },
        PaletteEntry {
            category: "session",
            label: "Quit bee",
            hint: "q",
            action: PaletteAction::Quit,
        },
    ];
    for &name in themes::BUILTIN_NAMES {
        out.push(PaletteEntry {
            category: "theme",
            label: name,
            hint: if theme::active_theme().name == name {
                "active"
            } else {
                ""
            },
            action: PaletteAction::SwitchTheme(name),
        });
    }
    out
}

/// Render the centered fuzzy command palette modal over `area`, returning its screen rect.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &PaletteState) -> Rect {
    let items = state.matches();
    let total = catalog().len();
    let w = area.width.saturating_sub(6).clamp(36, 68);
    let max_rows = area.height.saturating_sub(8).clamp(4, 14) as usize;
    let visible_rows = items.len().clamp(1, max_rows);
    let h = (visible_rows as u16 + 4).min(area.height.saturating_sub(2).max(5));
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 3;
    let popup = Rect::new(x, y, w.min(area.width), h.min(area.height));

    frame.render_widget(Clear, popup);
    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(role_style(ThemeRole::Accent))
        .title(Span::styled(
            " command palette ",
            role_style_bold(ThemeRole::Accent),
        ))
        .title_bottom(Span::styled(
            format!(
                " {}/{} · ↑↓ move · Enter run · Esc close ",
                items.len(),
                total
            ),
            dim_style(),
        ));
    if let Some(bg) = surface_bg() {
        block = block.style(Style::default().bg(bg));
    }
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height < 2 {
        return popup;
    }

    let [query_row, sep_row, list_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(inner);

    // Search prompt row
    let query_line = Line::from(vec![
        Span::styled(" ❯ ", role_style_bold(ThemeRole::Info)),
        if state.query.is_empty() {
            Span::styled("type to filter commands or themes…", dim_style())
        } else {
            Span::styled(state.query.clone(), role_style(ThemeRole::Text))
        },
        Span::styled("▏", role_style(ThemeRole::Accent)),
    ]);
    frame.render_widget(Paragraph::new(query_line), query_row);

    // Hairline separator
    frame.render_widget(
        Paragraph::new(Line::styled(
            "─".repeat(usize::from(sep_row.width)),
            dim_style(),
        )),
        sep_row,
    );

    if items.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::styled("  no matching commands", dim_style())),
            list_area,
        );
        return popup;
    }

    let sel = state.selected.min(items.len() - 1);
    let rows_avail = usize::from(list_area.height);
    let offset = sel.saturating_sub(rows_avail.saturating_sub(1));
    let list_w = usize::from(list_area.width);
    let sel_bg = elevated_bg();

    for (vis_idx, entry) in items.iter().skip(offset).take(rows_avail).enumerate() {
        let abs_idx = offset + vis_idx;
        let is_sel = abs_idx == sel;
        let row_rect = Rect::new(
            list_area.x,
            list_area.y + vis_idx as u16,
            list_area.width,
            1,
        );

        let marker = if is_sel { "▸ " } else { "  " };
        let cat = format!("{:<7} ", entry.category);
        let hint_w = if entry.hint.is_empty() {
            0
        } else {
            entry.hint.chars().count() + 3
        };
        let label_budget = list_w.saturating_sub(2 + 8 + hint_w + 1);
        let label: String = entry.label.chars().take(label_budget).collect();
        let pad = list_w.saturating_sub(2 + 8 + label.chars().count() + hint_w);

        let mut base = if is_sel {
            match sel_bg {
                Some(bg) => Style::default().bg(bg).add_modifier(Modifier::BOLD),
                None => Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD),
            }
        } else {
            Style::default()
        };
        if !is_sel {
            if let Some(bg) = surface_bg() {
                base = base.bg(bg);
            }
        }

        let mut spans = vec![
            Span::styled(marker, base.patch(role_style_bold(ThemeRole::Accent))),
            Span::styled(cat, base.patch(role_style(ThemeRole::Info))),
            Span::styled(label, base.patch(role_style(ThemeRole::Text))),
            Span::styled(" ".repeat(pad), base),
        ];
        if !entry.hint.is_empty() {
            let h_style = if is_sel {
                base.patch(keycap_style())
            } else {
                base.patch(dim_style())
            };
            spans.push(Span::styled(format!(" {} ", entry.hint), h_style));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), row_rect);
    }
    popup
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_filter_ranks_matches_and_wraps_selection() {
        let mut p = PaletteState::open();
        let all = p.matches().len();
        assert!(all >= 12);

        for c in "tok".chars() {
            p.push_char(c);
        }
        let filtered = p.matches();
        assert!(
            filtered.iter().any(|e| e.label == "tokyo-night"),
            "expected tokyo-night in {:?}",
            filtered.iter().map(|e| e.label).collect::<Vec<_>>()
        );
        p.move_up(filtered.len());
        assert_eq!(p.selected, filtered.len() - 1);
        p.move_down(filtered.len());
        assert_eq!(p.selected, 0);
    }
}
