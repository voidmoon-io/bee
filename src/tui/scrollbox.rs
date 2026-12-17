//! Shared viewport geometry for virtualized panes. Content stays in the owning widget.
use super::theme_bridge::{role_style, subtle_border_style};
use crate::viz::theme::Role;
use ratatui::{
    layout::Rect,
    widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState},
    Frame,
};

/// Width of the scrollbar gutter reserved on the right of the chat pane (010).
pub(crate) const GUTTER: u16 = 1;

/// Split the scrollbar gutter off the right edge of the chat pane. Reserved unconditionally rather
/// than only while content overflows: a gutter that appeared on overflow would re-wrap the entire
/// flow at that exact moment, shifting every line sideways under the reader's eye.
pub(super) fn split_gutter(area: Rect) -> (Rect, Option<Rect>) {
    if area.width <= GUTTER {
        return (area, None);
    }
    let text = Rect {
        width: area.width - GUTTER,
        ..area
    };
    let gutter = Rect {
        x: area.x + area.width - GUTTER,
        width: GUTTER,
        ..area
    };
    (text, Some(gutter))
}

pub(super) fn draw_scrollbar(
    frame: &mut Frame<'_>,
    gutter: Option<Rect>,
    total: usize,
    top: usize,
    height: usize,
) {
    // Where the reader is in the flow. Drawn only when the conversation is taller than the pane —
    // a fully-visible conversation has no scroll position worth reporting.
    if let (Some(gutter), true) = (gutter, total > height) {
        let mut state = ScrollbarState::new(total)
            .position(top)
            .viewport_content_length(height);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .track_symbol(Some("│"))
                .thumb_symbol("┃")
                .style(subtle_border_style())
                .thumb_style(role_style(Role::Accent))
                .begin_symbol(None)
                .end_symbol(None),
            gutter,
            &mut state,
        );
    }
}
