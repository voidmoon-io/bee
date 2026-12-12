//! Front-end-neutral markdown renderer shared by the full-screen TUI and the inline REPL.
//!
//! Every entry point sanitizes input through [`crate::safe_text::safe_block`] before parsing so
//! untrusted text can never inject terminal control sequences. Colors resolve through the active
//! semantic theme ([`crate::viz::theme`]); when `NO_COLOR` is active, colors are stripped while
//! weight and italics survive.
//!
//! Tables are laid out directly using terminal display widths (handling CJK and emoji cells): wide
//! tables shrink and wrap text inside aligned cells, falling back to a per-row record layout when
//! too many columns cannot fit. Fenced code blocks render with a subtle left gutter and truncate
//! over-long lines rather than word-wrapping them. [`StreamMarkdown`] buffers streamed deltas per
//! top-level block so half-received fences, tables, or paragraphs never render broken.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::safe_text::safe_block;
use crate::viz::buffer_render::theme_to_ratatui_color;
use crate::viz::glyph;
use crate::viz::palette;
use crate::viz::sprite_render::{detect_color_mode, ColorMode};
use crate::viz::theme::{self, Role, ThemeColor};

/// Minimum target content width for a shrunk table column before falling back to record layout.
const MIN_COL_WIDTH: usize = 8;

/// Cap on the open streaming block buffer (64 KiB) so an unclosed fence cannot grow unbounded.
pub const DEFAULT_MAX_OPEN_BYTES: usize = 64 * 1024;

/// Display width of `s` in terminal columns (CJK wide characters = 2, combining marks = 0).
pub fn display_width(s: &str) -> usize {
    Span::raw(s).width()
}

fn char_display_width(c: char) -> usize {
    let mut buf = [0u8; 4];
    let s: &str = c.encode_utf8(&mut buf);
    Span::raw(s).width()
}

fn role_style_with(role: Role, color: bool) -> Style {
    if !color {
        return Style::default();
    }
    Style::default().fg(theme_to_ratatui_color(theme::active_theme().get(role)))
}

fn dim_style_with(color: bool) -> Style {
    role_style_with(Role::Dim, color)
}

/// Bullet glyphs cycled by list nesting depth (0 -> `•`, 1 -> `◦`, 2 -> `▪`).
const LIST_BULLETS: [&str; 3] = ["•", "◦", "▪"];

fn bullet_for_depth(depth: usize) -> &'static str {
    LIST_BULLETS[depth % LIST_BULLETS.len()]
}

fn heading_style_with(level: u8, color: bool) -> Style {
    match level {
        1 => role_style_with(Role::Info, color).add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        2 => role_style_with(Role::Info, color).add_modifier(Modifier::BOLD),
        3 => role_style_with(Role::Accent, color).add_modifier(Modifier::BOLD),
        _ => role_style_with(Role::Accent, color).add_modifier(Modifier::ITALIC),
    }
}

fn list_marker_style_with(color: bool) -> Style {
    role_style_with(Role::Accent, color)
}

/// A rendered prose line paired with an optional hanging prefix repeated on wrapped continuations.
struct ProseLine {
    line: Line<'static>,
    continuation: Vec<Span<'static>>,
}

#[cfg(feature = "tui")]
mod tui_backend {
    use super::*;
    use tui_markdown::{AlertKind, BuiltinCodeTheme, Options, StyleSheet};

    /// Bee's markdown look, expressed in semantic roles (design-system §1).
    #[derive(Debug, Clone, Copy)]
    pub(super) struct BeeStyleSheet {
        pub(super) color: bool,
    }

    impl StyleSheet for BeeStyleSheet {
        fn heading(&self, level: u8) -> Style {
            heading_style_with(level, self.color)
        }

        fn heading_marker(&self, _level: u8) -> &str {
            // Render headings with hierarchy (color + bold/underline/italic + spacing) rather than
            // leaking literal `#` / `##` / `###` markdown syntax into the terminal.
            ""
        }

        fn code_block_fence(&self) -> &str {
            ""
        }

        fn code(&self) -> Style {
            role_style_with(Role::Accent, self.color)
        }

        fn link(&self) -> Style {
            role_style_with(Role::Accent, self.color).add_modifier(Modifier::UNDERLINED)
        }

        fn blockquote(&self) -> Style {
            dim_style_with(self.color).add_modifier(Modifier::ITALIC)
        }

        fn list_marker(&self) -> Style {
            list_marker_style_with(self.color)
        }

        fn heading_meta(&self) -> Style {
            dim_style_with(self.color)
        }

        fn metadata_block(&self) -> Style {
            dim_style_with(self.color)
        }

        fn html(&self) -> Style {
            dim_style_with(self.color)
        }

        fn math_inline(&self) -> Style {
            role_style_with(Role::Accent, self.color).add_modifier(Modifier::ITALIC)
        }

        fn math_display(&self) -> Style {
            role_style_with(Role::Accent, self.color)
        }

        fn footnote_ref(&self) -> Style {
            dim_style_with(self.color).add_modifier(Modifier::ITALIC)
        }

        fn footnote_def(&self) -> Style {
            dim_style_with(self.color)
        }

        fn alert(&self, kind: AlertKind) -> Style {
            match kind {
                AlertKind::Note | AlertKind::Warning => role_style_with(Role::Info, self.color),
                AlertKind::Tip => role_style_with(Role::Success, self.color),
                AlertKind::Important => role_style_with(Role::Accent, self.color),
                AlertKind::Caution => role_style_with(Role::Error, self.color),
            }
        }

        fn table_header(&self) -> Style {
            role_style_with(Role::Info, self.color).add_modifier(Modifier::BOLD)
        }

        fn table_border(&self) -> Style {
            dim_style_with(self.color)
        }

        fn image_alt(&self) -> Style {
            dim_style_with(self.color).add_modifier(Modifier::ITALIC)
        }
    }

    fn code_theme() -> BuiltinCodeTheme {
        match theme::active_theme().name.as_str() {
            "catppuccin-latte" => BuiltinCodeTheme::InspiredGitHub,
            "catppuccin-mocha" | "catppuccin-frappe" | "catppuccin-macchiato" => {
                BuiltinCodeTheme::Base16MochaDark
            }
            "dracula" | "gruvbox" => BuiltinCodeTheme::Base16EightiesDark,
            _ => BuiltinCodeTheme::Base16OceanDark,
        }
    }

    /// Ascending order of list indentation depth: `tui-markdown` may emit the leading spaces as a
    /// separate span from the marker (`"  "` then `"  - "`), so the caller adds both before the
    /// four-space depth step is applied.
    fn marker_spaces(s: &str) -> usize {
        s.bytes().take_while(|&b| b == b' ').count()
    }

    /// Parse a `tui-markdown` unordered list marker span (`"- "`, `"  - "`, `"- [ ] "`).
    /// Returns `(leading_spaces, optional_task_checked)`; the caller supplies the rest of the indent.
    fn parse_tui_unordered_marker(s: &str) -> Option<(usize, Option<bool>)> {
        let sp = marker_spaces(s);
        match &s[sp..] {
            "- " => Some((sp, None)),
            "- [ ] " => Some((sp, Some(false))),
            "- [x] " => Some((sp, Some(true))),
            _ => None,
        }
    }

    /// Parse a `tui-markdown` ordered list marker span (`"1. "`, `"  10. "`).
    /// Returns `(leading_spaces, digits)`; the caller supplies the rest of the indent.
    fn parse_tui_ordered_marker(s: &str) -> Option<(usize, &str)> {
        let sp = marker_spaces(s);
        let digits = s[sp..].strip_suffix(". ")?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((sp, digits))
    }

    /// Normalize link URL suffixes emitted by `tui-markdown` (`label` + `" ("` + underlined `url` +
    /// `")"`): omit redundant `(url)` when `label == url`, and style `(url)` dimly instead of as a
    /// second underlined link.
    fn normalize_link_spans(spans: Vec<Span<'static>>, color: bool) -> Vec<Span<'static>> {
        let mut out: Vec<Span<'static>> = Vec::with_capacity(spans.len());
        let mut i = 0usize;
        while i < spans.len() {
            if i + 2 < spans.len()
                && spans[i].content.as_ref() == " ("
                && spans[i].style == Style::default()
                && spans[i + 1]
                    .style
                    .add_modifier
                    .contains(Modifier::UNDERLINED)
                && spans[i + 2].content.as_ref() == ")"
                && spans[i + 2].style == Style::default()
            {
                let url = spans[i + 1].content.as_ref();
                let mut prev_label = String::new();
                for s in out.iter().rev() {
                    if s.style.add_modifier.contains(Modifier::UNDERLINED) {
                        prev_label.insert_str(0, s.content.as_ref());
                    } else {
                        break;
                    }
                }
                if !url.is_empty() && prev_label != url {
                    out.push(Span::styled(format!(" ({url})"), dim_style_with(color)));
                }
                i += 3;
                continue;
            }
            out.push(spans[i].clone());
            i += 1;
        }
        out
    }

    pub(super) fn render_prose(md: &str, width: u16, color: bool) -> Vec<ProseLine> {
        // Always parse with color=true so semantic marker styles (e.g. ordered list_marker) remain
        // distinguishable during normalization, then strip fg/bg at the end when `color == false`.
        let marker_style_sentinel = list_marker_style_with(true);
        let options = Options::new(BeeStyleSheet { color: true }).code_theme(code_theme());
        let text = tui_markdown::from_str_with_options(md, &options);
        let mut out = Vec::with_capacity(text.lines.len());

        for line in text.lines {
            let mut line_style = line.style;
            let raw_spans: Vec<Span<'static>> = line
                .spans
                .into_iter()
                .filter(|s| !s.content.is_empty())
                .map(|s| Span::styled(s.content.to_string(), s.style))
                .collect();

            // Thematic break (`---`) -> crisp dim horizontal rule.
            if line_style == Style::default()
                && raw_spans.len() == 1
                && raw_spans[0].content.as_ref() == "---"
                && raw_spans[0].style == Style::default()
            {
                let rule_len = usize::from(width).clamp(1, 24);
                out.push(ProseLine {
                    line: Line::styled(glyph::HLINE.repeat(rule_len), dim_style_with(color)),
                    continuation: Vec::new(),
                });
                continue;
            }

            let spans = normalize_link_spans(raw_spans, true);

            // 1. Strip leading blockquote `>` prefixes emitted by tui-markdown and replace with `│ `.
            let mut quote_depth = 0usize;
            let mut cursor = 0usize;
            while cursor < spans.len() && spans[cursor].content.as_ref() == ">" {
                quote_depth += 1;
                cursor += 1;
            }
            if quote_depth > 0 && cursor < spans.len() && spans[cursor].content.as_ref() == " " {
                cursor += 1;
            }

            let mut prefix_spans: Vec<Span<'static>> = Vec::new();
            let mut continuation: Vec<Span<'static>> = Vec::new();
            let mut body_spans: Vec<Span<'static>> = spans[cursor..].to_vec();

            if quote_depth > 0 {
                let q_bar = Span::styled(format!("{} ", glyph::VLINE), dim_style_with(true));
                for _ in 0..quote_depth {
                    prefix_spans.push(q_bar.clone());
                    continuation.push(q_bar.clone());
                }
            }

            // 2. Replace raw `- ` unordered markers and normalize ordered list indentation & hanging wraps
            //    (before patching blockquote line_style onto body spans so marker style checks work inside quotes too).
            //
            // `tui-markdown` 0.3.15 emits the leading indent as its own span (`"  "`, `"    "`) before
            // the marker (`"- "`), where 0.3.12 emitted one span (`"  - "`). Collect the pure-space
            // spans first and only consume them when a marker follows; an indented non-list line
            // keeps its spaces.
            let mut lead_end = 0usize;
            let mut lead_spaces = 0usize;
            while let Some(span) = body_spans.get(lead_end) {
                if span.style == Style::default()
                    && !span.content.is_empty()
                    && span.content.chars().all(|c| c == ' ')
                {
                    lead_spaces += span.content.chars().count();
                    lead_end += 1;
                } else {
                    break;
                }
            }
            if let Some(first) = body_spans.get(lead_end) {
                if first.style == Style::default() {
                    if let Some((marker_sp, marker_task)) =
                        parse_tui_unordered_marker(first.content.as_ref())
                    {
                        let total = lead_spaces + marker_sp;
                        if total.is_multiple_of(4) {
                            let depth = total / 4;
                            let indent = "  ".repeat(depth);
                            let bullet = bullet_for_depth(depth);
                            body_spans.drain(0..=lead_end);
                            prefix_spans.push(Span::styled(
                                format!("{indent}{bullet} "),
                                list_marker_style_with(true),
                            ));
                            let mut hang_w = 2 * depth + 2;
                            // A task box may be inside the marker span or the span after it.
                            let (task, inline_box) = match marker_task {
                                Some(checked) => (Some(checked), true),
                                None => match body_spans.first().map(|s| s.content.as_ref()) {
                                    Some("[ ] ") => (Some(false), false),
                                    Some("[x] ") => (Some(true), false),
                                    _ => (None, false),
                                },
                            };
                            if let Some(checked) = task {
                                let (box_str, box_style) = if checked {
                                    ("[x] ", role_style_with(Role::Success, true))
                                } else {
                                    ("[ ] ", dim_style_with(true))
                                };
                                prefix_spans.push(Span::styled(box_str, box_style));
                                hang_w += 4;
                                if !inline_box {
                                    body_spans.remove(0);
                                }
                            }
                            continuation.push(Span::raw(" ".repeat(hang_w)));
                        }
                    }
                } else if first.style == marker_style_sentinel {
                    if let Some((marker_sp, digits)) =
                        parse_tui_ordered_marker(first.content.as_ref())
                    {
                        let digits = digits.to_string();
                        let total = lead_spaces + marker_sp;
                        if total.is_multiple_of(4) {
                            let depth = total / 4;
                            body_spans.drain(0..=lead_end);
                            let indent = "  ".repeat(depth);
                            let marker = format!("{indent}{digits}. ");
                            let mut hang_w = display_width(&marker);
                            prefix_spans.push(Span::styled(marker, list_marker_style_with(true)));
                            // Ordered task list items emit `[ ] ` / `[x] ` as the next span.
                            if let Some(next) = body_spans.first() {
                                if next.style == Style::default()
                                    && matches!(next.content.as_ref(), "[ ] " | "[x] ")
                                {
                                    let checked = next.content.as_ref() == "[x] ";
                                    let box_style = if checked {
                                        role_style_with(Role::Success, true)
                                    } else {
                                        dim_style_with(true)
                                    };
                                    prefix_spans
                                        .push(Span::styled(next.content.to_string(), box_style));
                                    hang_w += 4;
                                    body_spans.remove(0);
                                }
                            }
                            continuation.push(Span::raw(" ".repeat(hang_w)));
                        }
                    }
                }
            }

            if quote_depth > 0 {
                // Apply the blockquote line style directly to body spans so `│ ` and list bullets stay un-italicized.
                for s in &mut body_spans {
                    s.style = line_style.patch(s.style);
                }
                line_style = Style::default();
            }

            let mut final_spans = prefix_spans;
            final_spans.extend(body_spans);
            let mut owned = Line::from(final_spans).style(line_style);
            if !color {
                owned = strip_colors(owned);
                for s in &mut continuation {
                    s.style.fg = None;
                    s.style.bg = None;
                }
            }
            out.push(ProseLine {
                line: owned,
                continuation,
            });
        }
        out
    }

    pub(super) fn highlight_code(lang: &str, code: &str, color: bool) -> Vec<Line<'static>> {
        // Choose a fence delimiter longer than any backtick run inside `code`.
        let max_ticks = code.split(|c| c != '`').map(str::len).max().unwrap_or(0);
        let fence = "`".repeat(max_ticks.max(3) + 1);
        let md = format!("{fence}{lang}\n{code}\n{fence}\n");
        let options = Options::new(BeeStyleSheet { color }).code_theme(code_theme());
        let text = tui_markdown::from_str_with_options(&md, &options);
        let raw_lines: Vec<Line<'static>> = text
            .lines
            .into_iter()
            .map(|l| {
                let owned = Line::from(
                    l.spans
                        .into_iter()
                        .map(|s| Span::styled(s.content.to_string(), s.style))
                        .collect::<Vec<_>>(),
                )
                .style(l.style);
                if color {
                    owned
                } else {
                    strip_colors(owned)
                }
            })
            .collect();

        // Strip any synthetic fence lines (` ```lang ` / ` ``` `) if present.
        let mut start = 0;
        let mut end = raw_lines.len();
        if start < end {
            let first: String = raw_lines[start]
                .spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect();
            let trimmed = first.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                start += 1;
            }
        }
        if end > start {
            let last: String = raw_lines[end - 1]
                .spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect();
            let trimmed = last.trim();
            if !trimmed.is_empty()
                && (trimmed.chars().all(|c| c == '`') && trimmed.len() >= 3
                    || trimmed.chars().all(|c| c == '~') && trimmed.len() >= 3)
            {
                end -= 1;
            }
        }
        if start < end {
            raw_lines[start..end].to_vec()
        } else {
            code.lines()
                .map(|l| Line::styled(l.to_string(), role_style_with(Role::Accent, color)))
                .collect()
        }
    }
}

/// Render `md` into styled lines sized to `width` columns, honoring `NO_COLOR`.
pub fn render_lines(md: &str, width: u16) -> Vec<Line<'static>> {
    render_lines_with_color(md, width, palette::is_color_enabled())
}

/// Render `md` into styled lines sized to `width` columns with an explicit `color` flag.
pub fn render_lines_with_color(md: &str, width: u16, color: bool) -> Vec<Line<'static>> {
    let sanitized = safe_block(md);
    let width = width.max(1);
    let blocks = split_blocks(&sanitized);
    let mut out: Vec<Line<'static>> = Vec::new();

    for (idx, block) in blocks.into_iter().enumerate() {
        if idx > 0 && !out.is_empty() && !line_is_blank(out.last().expect("non-empty")) {
            out.push(Line::raw(""));
        }
        match block {
            Block::Prose(text) => {
                if text.trim().is_empty() {
                    continue;
                }
                let rendered = render_prose_block(&text, width, color);
                for line in rendered {
                    out.extend(wrap_prose_line(line, width));
                }
            }
            Block::CodeFence { lang, code, closed } => {
                out.extend(render_code_fence(&lang, &code, closed, width, color));
            }
            Block::Table(table) => {
                out.extend(render_table(&table, width, color));
            }
        }
    }

    // Trim trailing empty lines introduced by block joins.
    while out.len() > 1 && line_is_blank(out.last().expect("len > 1")) {
        out.pop();
    }
    out
}

/// Render `md` into ANSI-escaped lines for the inline REPL.
///
/// When `color` is `false` (`NO_COLOR=1`), foreground/background color SGR codes are omitted while
/// weight (bold) and italics survive.
pub fn render_ansi(md: &str, width: u16, color: bool) -> Vec<String> {
    let lines = render_lines_with_color(md, width, color);
    lines_to_ansi(&lines, color)
}

/// Serialize styled [`Line`]s to ANSI strings (no OSC 8 hyperlinks).
pub fn lines_to_ansi(lines: &[Line<'_>], color: bool) -> Vec<String> {
    let mode = detect_color_mode();
    lines.iter().map(|l| line_to_ansi(l, color, mode)).collect()
}

fn line_to_ansi(line: &Line<'_>, color: bool, mode: ColorMode) -> String {
    let mut out = String::new();
    let mut cur_sgr = String::new();
    let mut run = String::new();

    let flush = |out: &mut String, run: &mut String, sgr: &str| {
        if run.is_empty() {
            return;
        }
        if sgr.is_empty() {
            out.push_str(run);
        } else {
            out.push_str("\x1b[");
            out.push_str(sgr);
            out.push('m');
            out.push_str(run);
            out.push_str("\x1b[0m");
        }
        run.clear();
    };

    for span in &line.spans {
        if span.content.is_empty() {
            continue;
        }
        let eff = line.style.patch(span.style);
        let sgr = style_to_sgr(eff, color, mode);
        if sgr != cur_sgr {
            flush(&mut out, &mut run, &cur_sgr);
            cur_sgr = sgr;
        }
        run.push_str(span.content.as_ref());
    }
    flush(&mut out, &mut run, &cur_sgr);
    out
}

fn style_to_sgr(style: Style, color: bool, mode: ColorMode) -> String {
    let mut parts: Vec<String> = Vec::new();
    let m = style.add_modifier;
    if m.contains(Modifier::BOLD) {
        parts.push("1".into());
    }
    if color && m.contains(Modifier::DIM) {
        parts.push("2".into());
    }
    if m.contains(Modifier::ITALIC) {
        parts.push("3".into());
    }
    if m.contains(Modifier::UNDERLINED) {
        parts.push("4".into());
    }
    if m.contains(Modifier::REVERSED) {
        parts.push("7".into());
    }
    if m.contains(Modifier::CROSSED_OUT) {
        parts.push("9".into());
    }
    if color {
        if let Some(fg) = style.fg.and_then(|c| color_to_sgr(c, mode, false)) {
            parts.push(fg);
        }
        if let Some(bg) = style.bg.and_then(|c| color_to_sgr(c, mode, true)) {
            parts.push(bg);
        }
    }
    parts.join(";")
}

fn color_to_sgr(c: Color, mode: ColorMode, bg: bool) -> Option<String> {
    let base: u8 = if bg { 10 } else { 0 };
    Some(match c {
        Color::Black => (30 + base).to_string(),
        Color::Red => (31 + base).to_string(),
        Color::Green => (32 + base).to_string(),
        Color::Yellow => (33 + base).to_string(),
        Color::Blue => (34 + base).to_string(),
        Color::Magenta => (35 + base).to_string(),
        Color::Cyan => (36 + base).to_string(),
        Color::Gray => (37 + base).to_string(),
        Color::DarkGray => (90 + base).to_string(),
        Color::LightRed => (91 + base).to_string(),
        Color::LightGreen => (92 + base).to_string(),
        Color::LightYellow => (93 + base).to_string(),
        Color::LightBlue => (94 + base).to_string(),
        Color::LightMagenta => (95 + base).to_string(),
        Color::LightCyan => (96 + base).to_string(),
        Color::White => (97 + base).to_string(),
        Color::Rgb(r, g, b) => {
            if bg {
                match mode {
                    ColorMode::TrueColor => format!("48;2;{r};{g};{b}"),
                    _ => {
                        let fg = ThemeColor::Rgb { r, g, b }.sgr_params(mode);
                        fg.replacen("38;", "48;", 1)
                    }
                }
            } else {
                ThemeColor::Rgb { r, g, b }.sgr_params(mode)
            }
        }
        Color::Indexed(i) => {
            if bg {
                format!("48;5;{i}")
            } else {
                format!("38;5;{i}")
            }
        }
        Color::Reset => return None,
    })
}

fn line_is_blank(line: &Line<'_>) -> bool {
    line.spans.iter().all(|s| s.content.trim().is_empty())
}

#[cfg(feature = "tui")]
fn strip_colors(line: Line<'static>) -> Line<'static> {
    let style = Style {
        fg: None,
        bg: None,
        ..line.style
    };
    let spans: Vec<Span<'static>> = line
        .spans
        .into_iter()
        .map(|mut s| {
            s.style.fg = None;
            s.style.bg = None;
            s
        })
        .collect();
    Line::from(spans).style(style)
}

fn render_prose_block(md: &str, width: u16, color: bool) -> Vec<ProseLine> {
    #[cfg(feature = "tui")]
    {
        tui_backend::render_prose(md, width, color)
    }
    #[cfg(not(feature = "tui"))]
    {
        render_prose_fallback(md, width, color)
    }
}

/// Lightweight markdown prose renderer used when the `tui` feature (and `tui-markdown`) is off.
#[cfg(not(feature = "tui"))]
fn render_prose_fallback(md: &str, width: u16, color: bool) -> Vec<ProseLine> {
    let mut out = Vec::new();
    let mut list_indents: Vec<usize> = Vec::new();

    for raw in md.lines() {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() {
            list_indents.clear();
            out.push(ProseLine {
                line: Line::raw(""),
                continuation: Vec::new(),
            });
            continue;
        }
        if is_thematic_break(trimmed) {
            list_indents.clear();
            let rule_len = usize::from(width).clamp(1, 24);
            out.push(ProseLine {
                line: Line::styled(glyph::HLINE.repeat(rule_len), dim_style_with(color)),
                continuation: Vec::new(),
            });
            continue;
        }
        if let Some((level, rest)) = parse_heading(trimmed) {
            list_indents.clear();
            if out
                .last()
                .is_some_and(|prev: &ProseLine| !line_is_blank(&prev.line))
            {
                out.push(ProseLine {
                    line: Line::raw(""),
                    continuation: Vec::new(),
                });
            }
            let style = heading_style_with(level as u8, color);
            let spans = parse_inline_spans(rest, Style::default(), color);
            out.push(ProseLine {
                line: Line::from(spans).style(style),
                continuation: Vec::new(),
            });
            continue;
        }
        // Blockquotes (including nested `>> `)
        if trimmed.starts_with('>') {
            list_indents.clear();
            let mut quote_depth = 0usize;
            let mut rest = trimmed;
            while let Some(after) = rest.strip_prefix('>') {
                quote_depth += 1;
                rest = after.strip_prefix(' ').unwrap_or(after);
            }
            let q_bar = Span::styled(format!("{} ", glyph::VLINE), dim_style_with(color));
            let mut spans = Vec::new();
            let mut continuation = Vec::new();
            for _ in 0..quote_depth {
                spans.push(q_bar.clone());
                continuation.push(q_bar.clone());
            }
            let style = dim_style_with(color).add_modifier(Modifier::ITALIC);
            spans.extend(parse_inline_spans(rest, style, color));
            out.push(ProseLine {
                line: Line::from(spans),
                continuation,
            });
            continue;
        }
        // Unordered or ordered list items with nesting depth tracking and hanging indent.
        let lead_spaces = raw
            .chars()
            .take_while(|&c| c == ' ' || c == '\t')
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum::<usize>();
        if let Some((rest, task)) = parse_fallback_unordered(trimmed) {
            let depth = resolve_list_depth(&mut list_indents, lead_spaces);
            let indent = "  ".repeat(depth);
            let bullet = bullet_for_depth(depth);
            let mut spans = vec![Span::styled(
                format!("{indent}{bullet} "),
                list_marker_style_with(color),
            )];
            let mut hang_w = 2 * depth + 2;
            if let Some(checked) = task {
                let (box_str, box_style) = if checked {
                    ("[x] ", role_style_with(Role::Success, color))
                } else {
                    ("[ ] ", dim_style_with(color))
                };
                spans.push(Span::styled(box_str, box_style));
                hang_w += 4;
            }
            spans.extend(parse_inline_spans(rest, Style::default(), color));
            out.push(ProseLine {
                line: Line::from(spans),
                continuation: vec![Span::raw(" ".repeat(hang_w))],
            });
            continue;
        }
        if let Some((digits, rest, task)) = parse_fallback_ordered(trimmed) {
            let depth = resolve_list_depth(&mut list_indents, lead_spaces);
            let indent = "  ".repeat(depth);
            let marker = format!("{indent}{digits}. ");
            let mut hang_w = display_width(&marker);
            let mut spans = vec![Span::styled(marker, list_marker_style_with(color))];
            if let Some(checked) = task {
                let (box_str, box_style) = if checked {
                    ("[x] ", role_style_with(Role::Success, color))
                } else {
                    ("[ ] ", dim_style_with(color))
                };
                spans.push(Span::styled(box_str, box_style));
                hang_w += 4;
            }
            spans.extend(parse_inline_spans(rest, Style::default(), color));
            out.push(ProseLine {
                line: Line::from(spans),
                continuation: vec![Span::raw(" ".repeat(hang_w))],
            });
            continue;
        }

        list_indents.clear();
        out.push(ProseLine {
            line: Line::from(parse_inline_spans(raw, Style::default(), color)),
            continuation: Vec::new(),
        });
    }
    out
}

#[cfg(not(feature = "tui"))]
fn resolve_list_depth(stack: &mut Vec<usize>, lead_spaces: usize) -> usize {
    while stack.last().is_some_and(|&top| lead_spaces < top) {
        stack.pop();
    }
    if stack.last().copied() != Some(lead_spaces) {
        stack.push(lead_spaces);
    }
    stack.len().saturating_sub(1)
}

#[cfg(not(feature = "tui"))]
fn strip_task_prefix(s: &str) -> (&str, Option<bool>) {
    if let Some(rest) = s.strip_prefix("[ ] ") {
        (rest, Some(false))
    } else if let Some(rest) = s.strip_prefix("[x] ").or_else(|| s.strip_prefix("[X] ")) {
        (rest, Some(true))
    } else {
        (s, None)
    }
}

#[cfg(not(feature = "tui"))]
fn parse_fallback_unordered(trimmed: &str) -> Option<(&str, Option<bool>)> {
    let rest = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))?;
    Some(strip_task_prefix(rest))
}

#[cfg(not(feature = "tui"))]
fn parse_fallback_ordered(trimmed: &str) -> Option<(&str, &str, Option<bool>)> {
    let digits_len = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 || digits_len > 9 {
        return None;
    }
    let digits = &trimmed[..digits_len];
    let after = &trimmed[digits_len..];
    let rest = after
        .strip_prefix(". ")
        .or_else(|| after.strip_prefix(") "))?;
    let (body, task) = strip_task_prefix(rest);
    Some((digits, body, task))
}

/// Parse inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[label](url)`) into styled spans.
/// Shared by table cells (in all builds) and the headless prose fallback.
fn parse_inline_spans(input: &str, base: Style, color: bool) -> Vec<Span<'static>> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut plain = String::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    let flush_plain = |plain: &mut String, spans: &mut Vec<Span<'static>>| {
        if !plain.is_empty() {
            spans.push(Span::styled(std::mem::take(plain), base));
        }
    };

    while i < bytes.len() {
        // CommonMark §2.4: backslash escapes apply only to ASCII punctuation (`\*`, `\|`, `` \` ``).
        // Non-punctuation like `\x1b` (from `safe_block`) stays literal.
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let rest = &input[i + 1..];
            if let Some(ch) = rest.chars().next().filter(char::is_ascii_punctuation) {
                plain.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        // Inline code: `...`
        if bytes[i] == b'`' {
            if let Some(end) = input[i + 1..].find('`') {
                flush_plain(&mut plain, &mut spans);
                let code = &input[i + 1..i + 1 + end];
                spans.push(Span::styled(
                    code.to_string(),
                    base.patch(role_style_with(Role::Accent, color)),
                ));
                i = i + 1 + end + 1;
                continue;
            }
        }
        // Bold: **...**
        if input[i..].starts_with("**") {
            if let Some(end) = input[i + 2..].find("**") {
                if end > 0 {
                    flush_plain(&mut plain, &mut spans);
                    let inner = &input[i + 2..i + 2 + end];
                    spans.push(Span::styled(
                        inner.to_string(),
                        base.add_modifier(Modifier::BOLD),
                    ));
                    i = i + 2 + end + 2;
                    continue;
                }
            }
        }
        // Italic: *...*
        if bytes[i] == b'*' && !input[i..].starts_with("**") {
            if let Some(end) = input[i + 1..].find('*') {
                if end > 0 && !input[i + 1..].starts_with(' ') {
                    flush_plain(&mut plain, &mut spans);
                    let inner = &input[i + 1..i + 1 + end];
                    spans.push(Span::styled(
                        inner.to_string(),
                        base.add_modifier(Modifier::ITALIC),
                    ));
                    i = i + 1 + end + 1;
                    continue;
                }
            }
        }
        // Link: [label](url) -> underlined label + dim (url), never OSC 8.
        if bytes[i] == b'[' {
            if let Some(rel_close) = input[i + 1..].find("](") {
                let label = &input[i + 1..i + 1 + rel_close];
                let url_start = i + 1 + rel_close + 2;
                if let Some(rel_paren) = input[url_start..].find(')') {
                    let url = input[url_start..url_start + rel_paren].trim();
                    flush_plain(&mut plain, &mut spans);
                    spans.push(Span::styled(
                        label.to_string(),
                        base.patch(
                            role_style_with(Role::Accent, color).add_modifier(Modifier::UNDERLINED),
                        ),
                    ));
                    if !url.is_empty() && url != label {
                        spans.push(Span::styled(format!(" ({url})"), dim_style_with(color)));
                    }
                    i = url_start + rel_paren + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8");
        plain.push(ch);
        i += ch.len_utf8();
    }
    flush_plain(&mut plain, &mut spans);
    if spans.is_empty() {
        spans.push(Span::styled(String::new(), base));
    }
    spans
}

// --- Top-level block splitter (tables, code fences, prose) --------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Align {
    Left,
    Center,
    Right,
}

#[derive(Debug, Clone)]
struct ParsedTable {
    headers: Vec<String>,
    aligns: Vec<Align>,
    rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone)]
enum Block {
    Prose(String),
    CodeFence {
        lang: String,
        code: String,
        closed: bool,
    },
    Table(ParsedTable),
}

fn fence_open(line: &str) -> Option<(char, usize, String)> {
    let lead = line.bytes().take_while(|&b| b == b' ').count();
    if lead > 3 {
        return None;
    }
    let rest = &line[lead..];
    let ch = rest.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = rest.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return None;
    }
    let info = rest[count..].trim();
    // Backtick info strings may not contain backticks (CommonMark §4.5).
    if ch == '`' && info.contains('`') {
        return None;
    }
    let lang = info.split_whitespace().next().unwrap_or("").to_string();
    Some((ch, count, lang))
}

fn is_fence_close(line: &str, ch: char, min_count: usize) -> bool {
    let lead = line.bytes().take_while(|&b| b == b' ').count();
    if lead > 3 {
        return false;
    }
    let rest = &line[lead..];
    let count = rest.chars().take_while(|&c| c == ch).count();
    count >= min_count && rest[count..].trim().is_empty()
}

fn parse_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if rest.is_empty() {
        return Some((hashes, ""));
    }
    rest.strip_prefix(' ').map(|r| (hashes, r.trim_end()))
}

fn is_thematic_break(trimmed: &str) -> bool {
    let mut marker: Option<char> = None;
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if matches!(ch, '-' | '*' | '_') {
            match marker {
                None => {
                    marker = Some(ch);
                    count = 1;
                }
                Some(m) if m == ch => count += 1,
                Some(_) => return false,
            }
        } else {
            return false;
        }
    }
    count >= 3
}

fn is_list_item(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || trimmed.starts_with("+ ")
        || trimmed == "-"
        || trimmed == "*"
        || trimmed == "+"
    {
        return true;
    }
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && digits <= 9 {
        let rest = &trimmed[digits..];
        return rest.starts_with(". ") || rest.starts_with(") ");
    }
    false
}

/// Split one pipe-table line into trimmed cell strings, honoring escaped pipes `\|`.
fn split_table_cells(line: &str) -> Vec<String> {
    let mut s = line.trim();
    if let Some(stripped) = s.strip_prefix('|') {
        s = stripped;
    }
    if let Some(stripped) = s.strip_suffix('|') {
        // Don't strip an escaped trailing `\|`.
        if !stripped.ends_with('\\') {
            s = stripped;
        }
    }
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'|') {
            cur.push('|');
            chars.next();
        } else if c == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Parse a GFM pipe-table separator line (`| :--- | ---: | :---: |`).
fn parse_table_separator(line: &str) -> Option<Vec<Align>> {
    let trimmed = line.trim();
    if !trimmed.contains('-') || !trimmed.contains('|') {
        return None;
    }
    let cells = split_table_cells(trimmed);
    if cells.is_empty() {
        return None;
    }
    let mut aligns = Vec::with_capacity(cells.len());
    for cell in cells {
        let c = cell.trim();
        if c.is_empty() {
            return None;
        }
        let left = c.starts_with(':');
        let right = c.ends_with(':');
        let inner = c.trim_start_matches(':').trim_end_matches(':');
        if inner.is_empty() || !inner.chars().all(|ch| ch == '-') {
            return None;
        }
        aligns.push(match (left, right) {
            (true, true) => Align::Center,
            (false, true) => Align::Right,
            _ => Align::Left,
        });
    }
    Some(aligns)
}

fn looks_like_table_row(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && t.contains('|')
}

fn split_blocks(md: &str) -> Vec<Block> {
    let lines: Vec<&str> = md.lines().collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut prose = String::new();
    let mut i = 0;

    let flush_prose = |prose: &mut String, blocks: &mut Vec<Block>| {
        if !prose.trim().is_empty() {
            blocks.push(Block::Prose(std::mem::take(prose)));
        } else {
            prose.clear();
        }
    };

    while i < lines.len() {
        let line = lines[i];

        // 1. Fenced code block
        if let Some((ch, count, lang)) = fence_open(line) {
            flush_prose(&mut prose, &mut blocks);
            i += 1;
            let mut code_lines = Vec::new();
            let mut closed = false;
            while i < lines.len() {
                if is_fence_close(lines[i], ch, count) {
                    closed = true;
                    i += 1;
                    break;
                }
                code_lines.push(lines[i]);
                i += 1;
            }
            let code = if closed {
                code_lines.join("\n")
            } else {
                // Keep opening fence line for raw fallback so nothing is lost.
                let mut raw = vec![line];
                raw.extend(code_lines);
                raw.join("\n")
            };
            blocks.push(Block::CodeFence { lang, code, closed });
            continue;
        }

        // 2. Pipe table (header + separator + 0..N body rows)
        if looks_like_table_row(line) && i + 1 < lines.len() {
            if let Some(mut aligns) = parse_table_separator(lines[i + 1]) {
                let mut headers = split_table_cells(line);
                let ncols = headers.len().max(aligns.len());
                headers.resize(ncols, String::new());
                aligns.resize(ncols, Align::Left);
                flush_prose(&mut prose, &mut blocks);
                i += 2;
                let mut rows = Vec::new();
                while i < lines.len() && looks_like_table_row(lines[i]) {
                    let mut cells = split_table_cells(lines[i]);
                    cells.resize(ncols, String::new());
                    rows.push(cells);
                    i += 1;
                }
                blocks.push(Block::Table(ParsedTable {
                    headers,
                    aligns,
                    rows,
                }));
                continue;
            }
        }

        // 3. Prose
        if !prose.is_empty() {
            prose.push('\n');
        }
        prose.push_str(line);
        i += 1;
    }

    flush_prose(&mut prose, &mut blocks);
    blocks
}

// --- Code block rendering (gutter + truncation, never word-wrapped) -----------------------------

fn render_code_fence(
    lang: &str,
    code: &str,
    closed: bool,
    width: u16,
    color: bool,
) -> Vec<Line<'static>> {
    let width = usize::from(width.max(1));
    if !closed {
        // Unclosed fence at end-of-stream: render raw so nothing is swallowed.
        return code
            .lines()
            .flat_map(|l| {
                wrap_line(
                    Line::styled(l.to_string(), dim_style_with(color)),
                    width as u16,
                )
            })
            .collect();
    }

    let mut out = Vec::new();
    let gutter_style = dim_style_with(color);
    let gutter = || Span::styled(format!("{} ", glyph::VLINE), gutter_style);

    if !lang.is_empty() {
        out.push(Line::from(vec![
            gutter(),
            Span::styled(lang.to_string(), dim_style_with(color)),
        ]));
    }

    let highlighted: Vec<Line<'static>> = {
        #[cfg(feature = "tui")]
        {
            tui_backend::highlight_code(lang, code, color)
        }
        #[cfg(not(feature = "tui"))]
        {
            code.lines()
                .map(|l| Line::styled(l.to_string(), role_style_with(Role::Accent, color)))
                .collect()
        }
    };

    // Reserve 2 columns for `│ `.
    let code_budget = width.saturating_sub(2).max(1);
    let mut truncated_lines = 0usize;

    for raw_line in highlighted {
        let base_style = raw_line.style;
        let spans: Vec<Span<'static>> = raw_line
            .spans
            .into_iter()
            .map(|s| Span::styled(s.content.to_string(), base_style.patch(s.style)))
            .collect();
        let line_w: usize = spans.iter().map(Span::width).sum();
        let mut row_spans = vec![gutter()];
        if line_w <= code_budget {
            row_spans.extend(spans);
        } else {
            truncated_lines += 1;
            let keep = code_budget.saturating_sub(1);
            row_spans.extend(truncate_spans(&spans, keep));
            row_spans.push(Span::styled("…", dim_style_with(color)));
        }
        out.push(Line::from(row_spans));
    }

    if truncated_lines > 0 {
        let noun = if truncated_lines == 1 {
            "line"
        } else {
            "lines"
        };
        out.push(Line::styled(
            format!("  ({truncated_lines} {noun} truncated at {width} cols)"),
            dim_style_with(color),
        ));
    }

    out
}

fn truncate_spans(spans: &[Span<'static>], max_cols: usize) -> Vec<Span<'static>> {
    let mut out = Vec::new();
    let mut used = 0usize;
    for span in spans {
        if used >= max_cols {
            break;
        }
        let sw = span.width();
        if used + sw <= max_cols {
            out.push(span.clone());
            used += sw;
            continue;
        }
        let mut kept = String::new();
        for ch in span.content.chars() {
            let cw = char_display_width(ch);
            if used + cw > max_cols {
                break;
            }
            kept.push(ch);
            used += cw;
        }
        if !kept.is_empty() {
            out.push(Span::styled(kept, span.style));
        }
        break;
    }
    out
}

// --- Table rendering (display-width sizing, cell wrapping, record fallback) ---------------------

fn render_table(table: &ParsedTable, width: u16, color: bool) -> Vec<Line<'static>> {
    let ncols = table.headers.len();
    if ncols == 0 {
        return Vec::new();
    }
    let avail = usize::from(width.max(4));
    let border = dim_style_with(color);

    // Pre-parse every cell into styled spans so measurement and wrapping agree on display width.
    let header_cells: Vec<Vec<Span<'static>>> = table
        .headers
        .iter()
        .map(|h| {
            parse_inline_spans(
                h,
                role_style_with(Role::Info, color).add_modifier(Modifier::BOLD),
                color,
            )
        })
        .collect();
    let body_cells: Vec<Vec<Vec<Span<'static>>>> = table
        .rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|c| parse_inline_spans(c, Style::default(), color))
                .collect()
        })
        .collect();

    // Natural display width per column.
    let mut nat = vec![1usize; ncols];
    for (c, cell) in header_cells.iter().enumerate() {
        nat[c] = nat[c].max(spans_width(cell));
    }
    for row in &body_cells {
        for (c, cell) in row.iter().enumerate() {
            if c < ncols {
                nat[c] = nat[c].max(spans_width(cell));
            }
        }
    }

    // Light box overhead: `│ ` + cell + ` ` per col + trailing `│` = 3 * ncols + 1.
    let overhead = 3 * ncols + 1;
    let min_widths: Vec<usize> = nat.iter().map(|&w| w.clamp(1, MIN_COL_WIDTH)).collect();
    let min_total: usize = min_widths.iter().sum::<usize>() + overhead;

    if min_total > avail {
        return render_table_as_records(table, &header_cells, &body_cells, avail, color);
    }

    // Start from natural widths; if wider than `avail`, shrink the widest columns iteratively.
    let mut col_w = nat;
    let mut total: usize = col_w.iter().sum::<usize>() + overhead;
    while total > avail {
        // Find the widest column strictly above its minimum width.
        let Some((idx, _)) = col_w
            .iter()
            .enumerate()
            .filter(|&(i, &w)| w > min_widths[i])
            .max_by_key(|&(_, &w)| w)
        else {
            break;
        };
        col_w[idx] -= 1;
        total -= 1;
    }

    let mut out = Vec::new();
    out.push(table_rule('┌', '┬', '┐', &col_w, border));
    emit_table_row(&mut out, &header_cells, &col_w, &table.aligns, border);
    out.push(table_rule('├', '┼', '┤', &col_w, border));
    for row in &body_cells {
        emit_table_row(&mut out, row, &col_w, &table.aligns, border);
    }
    out.push(table_rule('└', '┴', '┘', &col_w, border));
    out
}

fn table_rule(left: char, mid: char, right: char, widths: &[usize], style: Style) -> Line<'static> {
    let mut s = String::new();
    s.push(left);
    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            s.push(mid);
        }
        for _ in 0..(w + 2) {
            s.push('─');
        }
    }
    s.push(right);
    Line::styled(s, style)
}

fn emit_table_row(
    out: &mut Vec<Line<'static>>,
    cells: &[Vec<Span<'static>>],
    col_w: &[usize],
    aligns: &[Align],
    border: Style,
) {
    let wrapped: Vec<Vec<Vec<Span<'static>>>> = col_w
        .iter()
        .enumerate()
        .map(|(c, &w)| {
            let spans = cells.get(c).map(Vec::as_slice).unwrap_or(&[]);
            wrap_spans_display(spans, w)
        })
        .collect();
    let row_height = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);

    for line_idx in 0..row_height {
        let mut row_spans: Vec<Span<'static>> = Vec::new();
        row_spans.push(Span::styled("│", border));
        for (c, &w) in col_w.iter().enumerate() {
            let cell_line = wrapped[c].get(line_idx).map(Vec::as_slice).unwrap_or(&[]);
            let cell_w = spans_width(cell_line);
            let pad = w.saturating_sub(cell_w);
            let align = aligns.get(c).copied().unwrap_or(Align::Left);
            let (pad_l, pad_r) = match align {
                Align::Left => (0, pad),
                Align::Right => (pad, 0),
                Align::Center => (pad / 2, pad - pad / 2),
            };
            row_spans.push(Span::raw(" ".repeat(1 + pad_l)));
            row_spans.extend(cell_line.iter().cloned());
            row_spans.push(Span::raw(" ".repeat(1 + pad_r)));
            row_spans.push(Span::styled("│", border));
        }
        out.push(Line::from(row_spans));
    }
}

fn render_table_as_records(
    table: &ParsedTable,
    header_cells: &[Vec<Span<'static>>],
    body_cells: &[Vec<Vec<Span<'static>>>],
    width: usize,
    color: bool,
) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    let rule = Line::styled(glyph::HLINE.repeat(width.min(40)), dim_style_with(color));

    if body_cells.is_empty() {
        // Header-only table fallback: list headers.
        for h in &table.headers {
            out.push(Line::styled(
                h.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ));
        }
        return out;
    }

    for (r_idx, row) in body_cells.iter().enumerate() {
        if r_idx > 0 {
            out.push(rule.clone());
        }
        for (c, h_spans) in header_cells.iter().enumerate() {
            let val_spans = row.get(c).map(Vec::as_slice).unwrap_or(&[]);
            let mut combined = h_spans.clone();
            combined.push(Span::styled(": ", dim_style_with(color)));
            combined.extend(val_spans.iter().cloned());
            let wrap_w = width.saturating_sub(2).max(4);
            let wrapped = wrap_spans_display(&combined, wrap_w);
            for (li, spans) in wrapped.into_iter().enumerate() {
                if li == 0 {
                    out.push(Line::from(spans));
                } else {
                    let mut indented = vec![Span::raw("  ")];
                    indented.extend(spans);
                    out.push(Line::from(indented));
                }
            }
        }
    }
    out
}

fn spans_width(spans: &[Span<'_>]) -> usize {
    spans.iter().map(Span::width).sum()
}

/// Display-width-aware word wrapper for styled spans (handles CJK wide chars and emoji safely).
fn wrap_spans_display(spans: &[Span<'static>], max_w: usize) -> Vec<Vec<Span<'static>>> {
    let max_w = max_w.max(1);
    if spans_width(spans) <= max_w {
        return vec![spans.to_vec()];
    }

    // Flatten into `(char, Style, display_width)` units.
    let chars: Vec<(char, Style, usize)> = spans
        .iter()
        .flat_map(|s| {
            s.content
                .chars()
                .map(move |c| (c, s.style, char_display_width(c)))
        })
        .collect();

    let mut out = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let mut cur_w = 0usize;
        let mut end = start;
        let mut last_space: Option<usize> = None;
        while end < chars.len() {
            let (c, _, cw) = chars[end];
            if cur_w + cw > max_w {
                break;
            }
            if c.is_whitespace() {
                last_space = Some(end);
            }
            cur_w += cw;
            end += 1;
        }
        if end == chars.len() {
            out.push(coalesce_units(&chars[start..end]));
            break;
        }
        // Guarantee forward progress even if a single wide char exceeds `max_w` (e.g. width == 1).
        let brk = match last_space {
            Some(sp) if sp > start => sp,
            _ if end == start => start + 1,
            _ => end,
        };
        out.push(coalesce_units(&chars[start..brk]));
        start = brk;
        while start < chars.len() && chars[start].0.is_whitespace() {
            start += 1;
        }
    }
    if out.is_empty() {
        out.push(Vec::new());
    }
    out
}

fn coalesce_units(units: &[(char, Style, usize)]) -> Vec<Span<'static>> {
    let mut out: Vec<Span<'static>> = Vec::new();
    for &(c, style, _) in units {
        match out.last_mut() {
            Some(last) if last.style == style => last.content.to_mut().push(c),
            _ => out.push(Span::styled(c.to_string(), style)),
        }
    }
    out
}

/// Break one styled [`Line`] into rows of at most `width` display columns, preserving span styles.
///
/// A line that already fits passes through untouched so leading indentation and interior spacing
/// survive intact.
pub fn wrap_line(line: Line<'_>, width: u16) -> Vec<Line<'static>> {
    let line_style = line.style;
    let owned_spans: Vec<Span<'static>> = line
        .spans
        .iter()
        .map(|s| Span::styled(s.content.to_string(), s.style))
        .collect();
    if line.width() <= usize::from(width.max(1)) {
        return vec![Line::from(owned_spans).style(line_style)];
    }
    wrap_spans_display(&owned_spans, usize::from(width.max(1)))
        .into_iter()
        .map(|spans| Line::from(spans).style(line_style))
        .collect()
}

/// Break a [`ProseLine`] into rows of at most `width` display columns, repeating `continuation` on
/// wrapped rows so unordered lists, ordered lists, and blockquotes keep clean hanging alignment.
fn wrap_prose_line(prose: ProseLine, width: u16) -> Vec<Line<'static>> {
    let max_w = usize::from(width.max(1));
    let ProseLine { line, continuation } = prose;
    if continuation.is_empty() || line.width() <= max_w {
        return wrap_line(line, width);
    }
    let cont_w = spans_width(&continuation);
    if cont_w + 4 > max_w {
        return wrap_line(line, width);
    }
    let line_style = line.style;
    let (prefix_spans, body_spans) = split_spans_at_width(&line.spans, cont_w);
    let body_budget = max_w - cont_w;
    let wrapped_body = wrap_spans_display(&body_spans, body_budget);
    wrapped_body
        .into_iter()
        .enumerate()
        .map(|(i, body_row)| {
            let mut row = if i == 0 {
                prefix_spans.clone()
            } else {
                continuation.clone()
            };
            row.extend(body_row);
            Line::from(row).style(line_style)
        })
        .collect()
}

fn split_spans_at_width(
    spans: &[Span<'static>],
    target_w: usize,
) -> (Vec<Span<'static>>, Vec<Span<'static>>) {
    let mut prefix = Vec::new();
    let mut rest = Vec::new();
    let mut used = 0usize;
    let mut done = false;
    for span in spans {
        if done || used >= target_w {
            rest.push(span.clone());
            continue;
        }
        let sw = span.width();
        if used + sw <= target_w {
            prefix.push(span.clone());
            used += sw;
        } else {
            let mut pre = String::new();
            let mut rem = String::new();
            for ch in span.content.chars() {
                let cw = char_display_width(ch);
                if !done && used + cw <= target_w {
                    pre.push(ch);
                    used += cw;
                } else {
                    done = true;
                    rem.push(ch);
                }
            }
            if !pre.is_empty() {
                prefix.push(Span::styled(pre, span.style));
            }
            if !rem.is_empty() {
                rest.push(Span::styled(rem, span.style));
            }
        }
    }
    (prefix, rest)
}

// --- Block-buffered streaming markdown ----------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Empty,
    Paragraph,
    PendingTable,
    Table,
    List { saw_blank: bool },
    Quote,
    Fence { ch: char, count: usize },
}

/// Final block flushed when a markdown stream ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushedBlock {
    pub text: String,
    /// `true` when the block is an unclosed code fence (or exceeded the open-block cap) and should
    /// be shown raw rather than parsed as a closed fence.
    pub raw: bool,
}

/// Incremental block-buffered markdown splitter for streaming assistant prose.
///
/// Feed arbitrary chunks (even 1 byte at a time) via [`StreamMarkdown::push`]. Completed top-level
/// blocks are returned immediately; the single currently open block stays buffered and can be
/// inspected via [`StreamMarkdown::open_text`] for a raw/dim preview. Call
/// [`StreamMarkdown::finish`] at end-of-stream (`AssistantEnd`).
#[derive(Debug, Clone)]
pub struct StreamMarkdown {
    lines: Vec<String>,
    partial: String,
    state: StreamState,
    open_bytes: usize,
    max_open_bytes: usize,
}

impl Default for StreamMarkdown {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamMarkdown {
    pub fn new() -> Self {
        Self::with_cap(DEFAULT_MAX_OPEN_BYTES)
    }

    pub fn with_cap(max_open_bytes: usize) -> Self {
        Self {
            lines: Vec::new(),
            partial: String::new(),
            state: StreamState::Empty,
            open_bytes: 0,
            max_open_bytes: max_open_bytes.max(256),
        }
    }

    /// Feed a streamed chunk. Returns any top-level blocks that completed on this chunk.
    pub fn push(&mut self, delta: &str) -> Vec<FlushedBlock> {
        let mut completed = Vec::new();
        for ch in delta.chars() {
            if ch == '\n' {
                let line = std::mem::take(&mut self.partial);
                self.push_complete_line(line, &mut completed);
            } else {
                self.partial.push(ch);
                self.open_bytes += ch.len_utf8();
            }
            if self.open_bytes >= self.max_open_bytes {
                let raw = matches!(self.state, StreamState::Fence { .. });
                if let Some(block) = self.drain_open(raw) {
                    completed.push(block);
                }
            }
        }
        completed
    }

    /// The currently open (not yet completed) block text, for raw/dim preview.
    pub fn open_text(&self) -> String {
        if self.lines.is_empty() && self.partial.is_empty() {
            return String::new();
        }
        let mut out = self.lines.join("\n");
        if !self.partial.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&self.partial);
        }
        out
    }

    /// Whether any open block text is currently buffered.
    pub fn has_open(&self) -> bool {
        !self.lines.is_empty() || !self.partial.is_empty()
    }

    /// Flush whatever remains in the open buffer at `AssistantEnd`.
    pub fn finish(&mut self) -> Option<FlushedBlock> {
        let raw = matches!(self.state, StreamState::Fence { .. });
        self.drain_open(raw)
    }

    /// Reset all state (used on clear or between messages).
    pub fn reset(&mut self) {
        self.lines.clear();
        self.partial.clear();
        self.state = StreamState::Empty;
        self.open_bytes = 0;
    }

    fn drain_open(&mut self, raw: bool) -> Option<FlushedBlock> {
        if !self.partial.is_empty() {
            self.lines.push(std::mem::take(&mut self.partial));
        }
        while self.lines.last().is_some_and(|l| l.trim().is_empty()) {
            self.lines.pop();
        }
        self.state = StreamState::Empty;
        self.open_bytes = 0;
        if self.lines.is_empty() {
            return None;
        }
        let text = std::mem::take(&mut self.lines).join("\n");
        Some(FlushedBlock { text, raw })
    }

    fn emit_lines(&mut self, raw: bool, out: &mut Vec<FlushedBlock>) {
        while self.lines.last().is_some_and(|l| l.trim().is_empty()) {
            self.lines.pop();
        }
        if !self.lines.is_empty() {
            out.push(FlushedBlock {
                text: std::mem::take(&mut self.lines).join("\n"),
                raw,
            });
        }
        self.state = StreamState::Empty;
        self.open_bytes = self.partial.len();
    }

    fn push_complete_line(&mut self, line: String, out: &mut Vec<FlushedBlock>) {
        let trimmed = line.trim();
        let blank = trimmed.is_empty();

        match self.state {
            StreamState::Fence { ch, count } => {
                let closes = is_fence_close(&line, ch, count);
                self.lines.push(line);
                if closes {
                    self.emit_lines(false, out);
                }
                return;
            }
            StreamState::PendingTable => {
                if parse_table_separator(&line).is_some() {
                    self.lines.push(line);
                    self.state = StreamState::Table;
                    return;
                }
                // Not a table after all: treat as paragraph and fall through to Paragraph rules.
                self.state = StreamState::Paragraph;
            }
            StreamState::Table => {
                if !blank && looks_like_table_row(&line) {
                    self.lines.push(line);
                    return;
                }
                self.emit_lines(false, out);
                if blank {
                    return;
                }
                // Fall through to start a fresh block with `line`.
            }
            StreamState::List { saw_blank } => {
                if blank {
                    if saw_blank {
                        self.emit_lines(false, out);
                    } else {
                        self.lines.push(line);
                        self.state = StreamState::List { saw_blank: true };
                    }
                    return;
                }
                let indented = line.starts_with("  ") || line.starts_with('\t');
                if is_list_item(&line) || indented {
                    self.lines.push(line);
                    self.state = StreamState::List { saw_blank: false };
                    return;
                }
                if saw_blank {
                    // Blank line followed by non-list text ends the list.
                    self.emit_lines(false, out);
                    // Fall through to start a fresh block with `line`.
                } else if fence_open(&line).is_some()
                    || parse_heading(trimmed).is_some()
                    || is_thematic_break(trimmed)
                {
                    self.emit_lines(false, out);
                } else {
                    // Tight lazy continuation line inside list item.
                    self.lines.push(line);
                    return;
                }
            }
            StreamState::Quote => {
                if blank {
                    self.emit_lines(false, out);
                    return;
                }
                if trimmed.starts_with('>') {
                    self.lines.push(line);
                    return;
                }
                self.emit_lines(false, out);
                // Fall through to start a fresh block with `line`.
            }
            StreamState::Paragraph => {
                if blank {
                    self.emit_lines(false, out);
                    return;
                }
                if fence_open(&line).is_some()
                    || parse_heading(trimmed).is_some()
                    || is_thematic_break(trimmed)
                {
                    self.emit_lines(false, out);
                    // Fall through to start the new block.
                } else {
                    self.lines.push(line);
                    return;
                }
            }
            StreamState::Empty => {}
        }

        // State is now Empty; classify `line`.
        if blank {
            return;
        }
        if let Some((ch, count, _)) = fence_open(&line) {
            self.lines.push(line);
            self.state = StreamState::Fence { ch, count };
        } else if parse_heading(trimmed).is_some() || is_thematic_break(trimmed) {
            self.lines.push(line);
            self.emit_lines(false, out);
        } else if trimmed.starts_with('>') {
            self.lines.push(line);
            self.state = StreamState::Quote;
        } else if is_list_item(&line) {
            self.lines.push(line);
            self.state = StreamState::List { saw_blank: false };
        } else if looks_like_table_row(&line) {
            self.lines.push(line);
            self.state = StreamState::PendingTable;
        } else {
            self.lines.push(line);
            self.state = StreamState::Paragraph;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_text(lines: &[Line<'_>]) -> Vec<String> {
        lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect()
    }

    #[test]
    fn three_column_table_wraps_cells_and_aligns_borders_at_40_80_120() {
        let md = "\
| Front-end | Description | Status |
| :--- | :---: | ---: |
| inline REPL | Renders markdown with ANSI styling and CJK 東京 🚀 | 100% |
| full-screen TUI | Renders the exact same styled lines in ratatui | 95% |
";
        for width in [40u16, 80, 120] {
            let lines = render_lines_with_color(md, width, false);
            let texts = plain_text(&lines);
            assert!(!texts.is_empty(), "width {width} produced no lines");
            // Every physical line fits within `width` display columns.
            for (idx, line) in lines.iter().enumerate() {
                assert!(
                    line.width() <= usize::from(width),
                    "width {width} line {idx} overflowed ({}): {:?}",
                    line.width(),
                    texts[idx]
                );
            }
            // Box border vertical bars align at identical display columns on every row.
            let bar_positions = |s: &str| -> Vec<usize> {
                let mut cols = Vec::new();
                let mut col = 0usize;
                for ch in s.chars() {
                    if matches!(
                        ch,
                        '│' | '┌' | '┬' | '┐' | '├' | '┼' | '┤' | '└' | '┴' | '┘'
                    ) {
                        cols.push(col);
                    }
                    col += char_display_width(ch);
                }
                cols
            };
            let expected = bar_positions(&texts[0]);
            assert_eq!(
                expected.len(),
                4,
                "3 cols => 4 borders at width {width}: {texts:?}"
            );
            for (idx, row) in texts.iter().enumerate() {
                assert_eq!(
                    bar_positions(row),
                    expected,
                    "border misaligned at width {width} row {idx}:\n{}",
                    texts.join("\n")
                );
            }
            let joined = texts.join("\n");
            assert!(joined.contains("東京"), "CJK preserved: {joined}");
            assert!(joined.contains("🚀"), "emoji preserved: {joined}");
        }
    }

    #[test]
    fn eight_column_table_falls_back_to_record_layout_when_narrow_and_box_when_wide() {
        let md = "\
| A | B | C | D | E | F | G | H |
|---|---|---|---|---|---|---|---|
| one | two | three | four | five | six | seven | eight |
| 東京 | 🚀 | beta | gamma | delta | epsilon | zeta | eta |
";
        // At 40 cols, 8 columns cannot fit box layout => record layout with `header: value`.
        let narrow = render_lines_with_color(md, 40, false);
        let narrow_text = plain_text(&narrow).join("\n");
        assert!(
            narrow_text.contains("A: one") && narrow_text.contains("H: eight"),
            "expected record layout at 40 cols:\n{narrow_text}"
        );
        assert!(
            narrow_text.contains("A: 東京") && narrow_text.contains("B: 🚀"),
            "CJK & emoji survive record fallback:\n{narrow_text}"
        );
        for line in &narrow {
            assert!(
                line.width() <= 40,
                "narrow record line overflowed ({}): {:?}",
                line.width(),
                line
            );
        }

        // At 120 cols, 8 columns fit as a box table with aligned borders.
        let wide = render_lines_with_color(md, 120, false);
        let wide_texts = plain_text(&wide);
        assert!(
            wide_texts[0].starts_with('┌'),
            "expected box table at 120 cols:\n{}",
            wide_texts.join("\n")
        );
        for line in &wide {
            assert!(line.width() <= 120);
        }
    }

    #[test]
    fn long_code_line_is_truncated_never_wrapped_with_gutter_and_note() {
        let long_line = format!("let s = \"{}\";", "x".repeat(200));
        let md = format!("```rust\n{long_line}\nlet ok = 1;\n```\n");
        let lines = render_lines_with_color(&md, 60, false);
        let texts = plain_text(&lines);
        // Header + 2 code lines + truncation note = 4 lines (code line NOT wrapped into 4 rows).
        assert_eq!(
            texts.len(),
            4,
            "expected 4 lines, got:\n{}",
            texts.join("\n")
        );
        assert!(texts[0].contains("rust"), "lang header: {:?}", texts[0]);
        assert!(texts[1].starts_with("│ "), "gutter: {:?}", texts[1]);
        assert!(
            texts[1].ends_with('…'),
            "truncated with ellipsis: {:?}",
            texts[1]
        );
        assert!(
            texts[2].contains("let ok = 1;"),
            "short line intact: {:?}",
            texts[2]
        );
        assert!(
            texts[3].contains("1 line truncated at 60 cols"),
            "truncation note: {:?}",
            texts[3]
        );
        for line in &lines {
            assert!(line.width() <= 60, "code row exceeded width: {line:?}");
        }
    }

    #[test]
    fn no_color_ansi_keeps_bold_and_italic_without_color_codes() {
        let ansi = render_ansi("plain **bold** and *italic*", 80, false);
        let joined = ansi.join("\n");
        assert!(
            joined.contains("\x1b[1mbold\x1b[0m"),
            "bold kept: {joined:?}"
        );
        assert!(
            joined.contains("\x1b[3mitalic\x1b[0m"),
            "italic kept: {joined:?}"
        );
        // No 30-38, 40-48, or 90-97 color SGR codes.
        for code in [
            "30", "31", "32", "33", "34", "35", "36", "37", "38;", "90", "91",
        ] {
            assert!(
                !joined.contains(&format!("\x1b[{code}")),
                "unexpected color code {code} in NO_COLOR output: {joined:?}"
            );
        }
    }

    #[test]
    fn escape_sequences_inside_markdown_are_defanged() {
        let attack = "hello **\x1b[2J\x1b]0;pwned\x07world**";
        let ansi = render_ansi(attack, 80, false).join("\n");
        assert!(ansi.contains("\\x1b[2J"), "escape was defanged: {ansi:?}");
        assert!(
            !ansi.contains("\x1b[2J"),
            "raw CSI must not survive: {ansi:?}"
        );
        assert!(
            !ansi.contains("\x1b]0;"),
            "raw OSC must not survive: {ansi:?}"
        );
    }

    #[test]
    fn links_render_text_and_dim_url_without_osc8() {
        let lines = render_lines_with_color("See [bee docs](https://example.com/bee).", 80, false);
        let text = plain_text(&lines).join("\n");
        assert!(text.contains("bee docs"), "label preserved: {text}");
        assert_eq!(
            text.matches("(https://example.com/bee)").count(),
            1,
            "url shown dimly exactly once (never duplicated): {text}"
        );
        // Self-labeled link does not repeat the identical URL in parens.
        let same = render_lines_with_color(
            "Visit [https://example.com](https://example.com).",
            80,
            false,
        );
        let same_text = plain_text(&same).join("\n");
        assert_eq!(
            same_text.matches("https://example.com").count(),
            1,
            "identical label/url should not repeat: {same_text}"
        );
        let ansi = render_ansi("See [bee docs](https://example.com/bee).", 80, true).join("\n");
        assert!(!ansi.contains("\x1b]8;"), "no OSC 8 hyperlinks: {ansi:?}");
    }

    #[test]
    fn headings_render_without_raw_hashes_and_keep_visual_hierarchy() {
        let md = "\
# Top Heading

## What went wrong

### Deeper Detail

#### Minor Note
";
        let colored = render_lines_with_color(md, 60, true);
        let texts = plain_text(&colored);
        for raw in ["# ", "## ", "### ", "#### "] {
            assert!(
                texts.iter().all(|t| !t.contains(raw)),
                "raw markdown heading prefix {raw:?} leaked:\n{}",
                texts.join("\n")
            );
        }
        let find = |needle: &str| -> &Line<'static> {
            let idx = texts
                .iter()
                .position(|t| t == needle)
                .unwrap_or_else(|| panic!("missing heading {needle:?} in {texts:?}"));
            &colored[idx]
        };
        let h1 = find("Top Heading");
        let h2 = find("What went wrong");
        let h3 = find("Deeper Detail");
        let h4 = find("Minor Note");

        assert!(h1
            .style
            .add_modifier
            .contains(Modifier::BOLD | Modifier::UNDERLINED));
        assert!(h2.style.add_modifier.contains(Modifier::BOLD));
        assert!(!h2.style.add_modifier.contains(Modifier::UNDERLINED));
        assert!(h3.style.add_modifier.contains(Modifier::BOLD));
        assert!(h4.style.add_modifier.contains(Modifier::ITALIC));
        assert!(h1.style.fg.is_some() && h2.style.fg.is_some() && h3.style.fg.is_some());

        // Under NO_COLOR, colors strip cleanly while weight/underline/italic survive.
        let mono = render_lines_with_color(md, 60, false);
        let mono_texts = plain_text(&mono);
        assert_eq!(mono_texts, texts);
        for line in &mono {
            assert_eq!(line.style.fg, None);
            for span in &line.spans {
                assert_eq!(span.style.fg, None);
            }
        }
    }

    #[test]
    fn nested_unordered_lists_use_clean_bullets_and_hanging_indents() {
        let md = "\
- Top level item that is long enough to wrap cleanly onto the next row
  - Nested bullet item that also wraps cleanly with matching indentation
    - Deepest bullet item wrapping cleanly at third nesting level
";
        let lines = render_lines_with_color(md, 34, false);
        let texts = plain_text(&lines);
        assert!(
            texts.iter().all(|t| !t.trim_start().starts_with("- ")),
            "raw hyphen list marker leaked:\n{}",
            texts.join("\n")
        );
        for line in &lines {
            assert!(
                line.width() <= 34,
                "list row overflowed width 34 ({}): {:?}",
                line.width(),
                line
            );
        }

        let top_idx = texts
            .iter()
            .position(|t| t.starts_with("• Top"))
            .expect("depth 0 bullet •");
        assert!(
            texts[top_idx + 1].starts_with("  ") && !texts[top_idx + 1].starts_with("   "),
            "depth 0 hanging indent should be 2 spaces:\n{}",
            texts.join("\n")
        );

        let mid_idx = texts
            .iter()
            .position(|t| t.starts_with("  ◦ Nested"))
            .expect("depth 1 bullet ◦");
        assert!(
            texts[mid_idx + 1].starts_with("    ") && !texts[mid_idx + 1].starts_with("     "),
            "depth 1 hanging indent should be 4 spaces:\n{}",
            texts.join("\n")
        );

        let deep_idx = texts
            .iter()
            .position(|t| t.starts_with("    ▪ Deepest"))
            .expect("depth 2 bullet ▪");
        assert!(
            texts[deep_idx + 1].starts_with("      ")
                && !texts[deep_idx + 1].starts_with("       "),
            "depth 2 hanging indent should be 6 spaces:\n{}",
            texts.join("\n")
        );
    }

    #[test]
    fn ordered_lists_wrap_with_exact_hanging_indents() {
        let md = "\
1. First ordered item that wraps cleanly onto a second display row

Later:

10. Tenth ordered item that wraps aligned past its double-digit marker
";
        let lines = render_lines_with_color(md, 30, false);
        let texts = plain_text(&lines);
        for line in &lines {
            assert!(line.width() <= 30, "ordered row overflowed: {line:?}");
        }
        let first_idx = texts
            .iter()
            .position(|t| t.starts_with("1. First"))
            .expect("1. marker");
        assert!(
            texts[first_idx + 1].starts_with("   ") && !texts[first_idx + 1].starts_with("    "),
            "single-digit ordered hanging indent = 3 spaces:\n{}",
            texts.join("\n")
        );
        let tenth_idx = texts
            .iter()
            .position(|t| t.starts_with("10. Tenth"))
            .expect("10. marker");
        assert!(
            texts[tenth_idx + 1].starts_with("    ") && !texts[tenth_idx + 1].starts_with("     "),
            "double-digit ordered hanging indent = 4 spaces:\n{}",
            texts.join("\n")
        );
    }

    #[test]
    fn blockquotes_and_thematic_breaks_render_cleanly_with_continuation_gutter() {
        let md = "\
> Quoted prose that is long enough to wrap onto a second line cleanly.

---
";
        let lines = render_lines_with_color(md, 32, false);
        let texts = plain_text(&lines);
        assert!(
            texts.iter().all(|t| !t.starts_with("> ")),
            "raw > prefix replaced by │:\n{}",
            texts.join("\n")
        );
        let q_lines: Vec<&String> = texts.iter().filter(|t| t.starts_with("│ ")).collect();
        assert!(
            q_lines.len() >= 2,
            "wrapped blockquote keeps │ gutter on every line:\n{}",
            texts.join("\n")
        );
        assert!(
            texts.iter().any(|t| t.contains("───")),
            "thematic break renders with box-drawing rule:\n{}",
            texts.join("\n")
        );
    }

    #[test]
    fn escape_and_bidi_sequences_are_defanged_across_headings_lists_and_tables() {
        let attack = "\
## \x1b[31mEvil\x1b[0m \u{202E}heading

- \x1b]52;c;cHduZWQ=\x07item

| Col |
|---|
| \x1b[2Jcell |
";
        let ansi = render_ansi(attack, 60, false).join("\n");
        assert!(!ansi.contains("\x1b[31m"), "raw SGR defanged: {ansi:?}");
        assert!(!ansi.contains("\x1b]52;"), "raw OSC 52 defanged: {ansi:?}");
        assert!(!ansi.contains("\x1b[2J"), "raw CSI defanged: {ansi:?}");
        assert!(
            !ansi.contains('\u{202E}'),
            "raw bidi override defanged: {ansi:?}"
        );
    }

    #[test]
    fn task_lists_and_nested_ordered_lists_render_cleanly() {
        let md = "\
- [ ] Unchecked task item that wraps cleanly to the next line
- [x] Checked task item
  1. Nested first ordered item that wraps cleanly with hanging indent
  2. Nested second ordered item
";
        let lines = render_lines_with_color(md, 34, false);
        let texts = plain_text(&lines);
        assert!(
            texts.iter().all(|t| !t.trim_start().starts_with("- ")),
            "no raw hyphen markers in task list:\n{}",
            texts.join("\n")
        );
        let unchecked_idx = texts
            .iter()
            .position(|t| t.starts_with("• [ ] Unchecked"))
            .expect("unchecked task bullet");
        assert!(
            texts[unchecked_idx + 1].starts_with("      "),
            "task wrap aligns past `• [ ] ` (6 spaces):\n{}",
            texts.join("\n")
        );
        assert!(
            texts.iter().any(|t| t.starts_with("• [x] Checked")),
            "checked task bullet:\n{}",
            texts.join("\n")
        );
        let nested_ord_idx = texts
            .iter()
            .position(|t| t.starts_with("  1. Nested first"))
            .expect("nested ordered item");
        assert!(
            texts[nested_ord_idx + 1].starts_with("     ")
                && !texts[nested_ord_idx + 1].starts_with("      "),
            "nested ordered wrap aligns past `  1. ` (5 spaces):\n{}",
            texts.join("\n")
        );
    }

    #[cfg(feature = "tui")]
    #[test]
    fn list_inside_blockquote_keeps_quote_bar_and_bullet_hanging_indent() {
        let md = "> - Quoted bullet item that is long enough to wrap onto a second row\n";
        let lines = render_lines_with_color(md, 32, false);
        let texts = plain_text(&lines);
        assert!(
            texts[0].starts_with("│ • Quoted"),
            "quoted bullet prefix:\n{}",
            texts.join("\n")
        );
        assert!(
            texts.len() >= 2 && texts[1].starts_with("│   ") && !texts[1].starts_with("│    "),
            "quoted bullet continuation keeps │ + 2 spaces:\n{}",
            texts.join("\n")
        );
    }

    #[test]
    fn streaming_markdown_is_invariant_across_1_byte_7_byte_and_whole_chunks() {
        let doc = "\
# Heading

First **bold** paragraph.

- item one
- item two

```rust
fn demo() {}
```

| K | V |
|---|---|
| a | 1 |

Tail paragraph.";

        let run = |chunk_size: usize| -> Vec<String> {
            let mut sm = StreamMarkdown::new();
            let mut blocks = Vec::new();
            let bytes = doc.as_bytes();
            let mut pos = 0;
            while pos < bytes.len() {
                let mut end = (pos + chunk_size).min(bytes.len());
                while end < bytes.len() && !doc.is_char_boundary(end) {
                    end += 1;
                }
                for b in sm.push(&doc[pos..end]) {
                    blocks.push(b.text);
                }
                pos = end;
            }
            if let Some(b) = sm.finish() {
                blocks.push(b.text);
            }
            blocks
        };

        let one = run(1);
        let seven = run(7);
        let whole = run(doc.len());
        assert_eq!(one, whole, "1-byte chunking matches whole-document");
        assert_eq!(seven, whole, "7-byte chunking matches whole-document");
        assert!(whole.len() >= 5, "emitted distinct blocks: {whole:?}");
    }

    #[test]
    fn unclosed_fence_flushes_as_raw_text_at_end_of_stream() {
        let mut sm = StreamMarkdown::new();
        let emitted = sm.push("```rust\nfn half_written() {\n");
        assert!(emitted.is_empty(), "unclosed fence stays buffered");
        assert!(sm.open_text().contains("fn half_written"));
        let final_block = sm.finish().expect("flushed on finish");
        assert!(final_block.raw, "unclosed fence marked raw");
        assert!(final_block.text.contains("fn half_written"));
        // Rendering the unclosed fence produces visible text, not swallowed.
        let rendered = render_lines_with_color(&final_block.text, 60, false);
        let text = plain_text(&rendered).join("\n");
        assert!(text.contains("fn half_written"), "not swallowed: {text}");
    }

    #[test]
    fn tui_and_inline_render_identical_text_for_all_markdown_elements() {
        let md = "\
# Section Heading

A paragraph with **bold**, *italic*, `inline_code`, and a [link](https://example.com).

- first item
- second item

```rust
let answer = 42;
```

| Front-end | Status |
| :--- | ---: |
| inline | ok |
| tui | ok |
";
        let tui_lines = render_lines_with_color(md, 72, true);
        let tui_plain = plain_text(&tui_lines);
        let ansi_lines = render_ansi(md, 72, true);
        let strip_sgr = |s: &str| -> String {
            let mut out = String::new();
            let mut chars = s.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\x1b' && chars.peek() == Some(&'[') {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ch.is_ascii_alphabetic() {
                            break;
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        let inline_plain: Vec<String> = ansi_lines.iter().map(|l| strip_sgr(l)).collect();
        assert_eq!(
            inline_plain, tui_plain,
            "TUI and inline REPL must render identical text for every markdown construct"
        );
    }
}
