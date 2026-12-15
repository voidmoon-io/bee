//! Theme → ratatui `Style` bridge (008-grid-tui, T007).
//!
//! Maps the harness's semantic [`Role`]s through the active theme to a ratatui [`Style`], reusing the
//! [`theme_to_ratatui_color`] mapping the headless renderer already uses. **Honors `NO_COLOR`**: when
//! color is disabled it returns an unstyled `Style`, so the full-screen path stays legible in
//! monochrome exactly like the inline REPL (FR-014 / SC-005; resolves analysis G2).

use ratatui::style::{Color, Modifier, Style};

use crate::viz::buffer_render::theme_to_ratatui_color;
use crate::viz::palette;
use crate::viz::theme::{self, Role};

/// The ratatui foreground [`Style`] for a semantic role under the active theme. Unstyled under
/// `NO_COLOR`.
pub fn role_style(role: Role) -> Style {
    if !palette::is_color_enabled() {
        return Style::default();
    }
    Style::default().fg(theme_to_ratatui_color(theme::active_theme().get(role)))
}

/// [`role_style`] with the bold modifier (titles, the focused message role). Bold survives `NO_COLOR`
/// — weight is not color — so a monochrome terminal still carries the emphasis.
pub fn role_style_bold(role: Role) -> Style {
    role_style(role).add_modifier(Modifier::BOLD)
}

/// The dim style for metadata / footers (`Role::Dim`), unstyled under `NO_COLOR`.
pub fn dim_style() -> Style {
    role_style(Role::Dim)
}

/// A filled badge — dark ink on the role's color, for the header's `bee` mark. Under `NO_COLOR` it
/// degrades to bold reverse video, which carries the same "this is a label, not text" weight on a
/// monochrome terminal.
pub fn badge_style(role: Role) -> Style {
    if !palette::is_color_enabled() {
        return Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED);
    }
    Style::default()
        .fg(Color::Black)
        .bg(theme_to_ratatui_color(theme::active_theme().get(role)))
        .add_modifier(Modifier::BOLD)
}

/// Surface background tone from the active theme's extended palette (`surface0` for bars/rails,
/// `surface1` for elevated keycaps/pills). Returns `None` on basic-ANSI themes (`honeycomb`) and
/// under `NO_COLOR` so monochrome and 16-color terminals stay clean.
pub fn surface_bg() -> Option<Color> {
    if !palette::is_color_enabled() {
        return None;
    }
    theme::active_theme()
        .extended("surface0")
        .map(theme_to_ratatui_color)
}

/// Slightly lighter elevated surface (`surface1`), for active chips, keycaps, and palette selection.
pub fn elevated_bg() -> Option<Color> {
    if !palette::is_color_enabled() {
        return None;
    }
    theme::active_theme()
        .extended("surface1")
        .or_else(|| theme::active_theme().extended("surface0"))
        .map(theme_to_ratatui_color)
}

/// Style for a semantic role painted onto the chrome surface band (header/telemetry/footer).
pub fn surface_style(role: Role) -> Style {
    let base = role_style(role);
    match surface_bg() {
        Some(bg) => base.bg(bg),
        None => base,
    }
}

/// A compact pill/chip on the elevated surface (e.g. `2 DENIED`, active dock tab, focus tag).
pub fn pill_style(role: Role) -> Style {
    if !palette::is_color_enabled() {
        return Style::default().add_modifier(Modifier::BOLD);
    }
    let base = role_style_bold(role);
    match elevated_bg() {
        Some(bg) => base.bg(bg),
        None => base,
    }
}

/// A keycap chip in the footer / command palette (`Ctrl+K`, `Enter`, `Tab`).
pub fn keycap_style() -> Style {
    if !palette::is_color_enabled() {
        return Style::default().add_modifier(Modifier::BOLD);
    }
    let base = role_style_bold(Role::Accent);
    match elevated_bg() {
        Some(bg) => base.bg(bg),
        None => base,
    }
}

/// Visual density tier for a Micro-Wax Comb brick's background tint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaxTier {
    /// Subtle frosted surface (passive reads, cached replays).
    Frosted,
    /// Medium weave surface (shell, `vbash`, `codemode`, external calls).
    Weave,
    /// Rich dense wax (file edits, writes, errors, running baseline).
    Dense,
    /// High-emphasis wax (focused/selected brick, kernel denials, running pulse peak).
    Bright,
}

fn mix_rgb(base: (u8, u8, u8), tint: (u8, u8, u8), pct: u16) -> Color {
    let inv = 100u16.saturating_sub(pct);
    let r = ((u16::from(base.0) * inv + u16::from(tint.0) * pct) / 100) as u8;
    let g = ((u16::from(base.1) * inv + u16::from(tint.1) * pct) / 100) as u8;
    let b = ((u16::from(base.2) * inv + u16::from(tint.2) * pct) / 100) as u8;
    Color::Rgb(r, g, b)
}

/// Style for one Micro-Wax Comb brick: semantic foreground + theme-blended wax background on
/// truecolor themes, clean ANSI degradation on 16-color themes, and monochrome bold/reverse under
/// `NO_COLOR`.
pub fn wax_cell_style(role: Role, tier: WaxTier, bold: bool) -> Style {
    if !palette::is_color_enabled() {
        let mut st = Style::default();
        if bold || matches!(tier, WaxTier::Dense | WaxTier::Bright) {
            st = st.add_modifier(Modifier::BOLD);
        }
        if tier == WaxTier::Bright {
            st = st.add_modifier(Modifier::REVERSED);
        }
        return st;
    }
    let active = theme::active_theme();
    let fg_tc = active.get(role);
    let mut st = Style::default().fg(theme_to_ratatui_color(fg_tc));
    if bold {
        st = st.add_modifier(Modifier::BOLD);
    }
    match (fg_tc, active.extended("surface0")) {
        (
            theme::ThemeColor::Rgb { r, g, b },
            Some(theme::ThemeColor::Rgb {
                r: sr,
                g: sg,
                b: sb,
            }),
        ) => {
            // Pull surface0 slightly deeper on dark themes so wax cells sit crisply on the canvas.
            let dark = (u16::from(*sr) + u16::from(*sg) + u16::from(*sb)) < 384;
            let base = if dark {
                (
                    sr.saturating_sub(14),
                    sg.saturating_sub(14),
                    sb.saturating_sub(14),
                )
            } else {
                (*sr, *sg, *sb)
            };
            let pct = match tier {
                WaxTier::Frosted => 14,
                WaxTier::Weave => 26,
                WaxTier::Dense => 38,
                WaxTier::Bright => 50,
            };
            st = st.bg(mix_rgb(base, (*r, *g, *b), pct));
        }
        _ => {
            // Basic ANSI theme (e.g. `honeycomb`): reserve reverse video for high-emphasis cells
            // so the 16-color palette stays legible without harsh background blocks.
            if tier == WaxTier::Bright {
                st = st.add_modifier(Modifier::REVERSED | Modifier::BOLD);
            }
        }
    }
    st
}

/// Subtle hairline border color (`surface2` on truecolor themes, else `Role::Dim`).
pub fn subtle_border_style() -> Style {
    if !palette::is_color_enabled() {
        return Style::default();
    }
    match theme::active_theme().extended("surface2") {
        Some(c) => Style::default().fg(theme_to_ratatui_color(c)),
        None => dim_style(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_toggles_the_foreground() {
        let _no_color = crate::viz::palette::lock_no_color();
        // NO_COLOR is process-global, so both states are checked in one serial test to avoid racing a
        // parallel test in this binary (mirrors the palette tests).
        // With NO_COLOR set (SC-005): no foreground color (monochrome floor); bold still applies.
        std::env::set_var("NO_COLOR", "1");
        assert_eq!(role_style(Role::Info), Style::default());
        assert_eq!(role_style(Role::Error).fg, None);
        assert!(role_style_bold(Role::Info)
            .add_modifier
            .contains(Modifier::BOLD));
        // With NO_COLOR unset: a foreground color is carried.
        std::env::remove_var("NO_COLOR");
        assert!(role_style(Role::Info).fg.is_some());
    }

    #[test]
    fn wax_cell_style_honors_no_color_and_bright_emphasis() {
        let _no_color = crate::viz::palette::lock_no_color();
        std::env::set_var("NO_COLOR", "1");
        let frosted = wax_cell_style(Role::Success, WaxTier::Frosted, false);
        assert_eq!(frosted, Style::default());
        let bright = wax_cell_style(Role::Accent, WaxTier::Bright, true);
        assert!(bright.fg.is_none());
        assert!(bright.bg.is_none());
        assert!(bright.add_modifier.contains(Modifier::REVERSED));
        assert!(bright.add_modifier.contains(Modifier::BOLD));
        std::env::remove_var("NO_COLOR");
        let colored = wax_cell_style(Role::Success, WaxTier::Weave, false);
        assert!(colored.fg.is_some());
    }
}
