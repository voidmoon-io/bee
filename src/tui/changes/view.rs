use super::{
    diff::{Code, Row},
    Review,
};
use crate::tui::{
    scrollbox,
    theme_bridge::{role_style, role_style_bold},
};
use crate::viz::theme::Role;
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Clear, Paragraph},
    Frame,
};
use std::{collections::BTreeMap, sync::LazyLock};
use syntect::{easy::HighlightLines, highlighting::ThemeSet, parsing::SyntaxSet};
use unicode_width::UnicodeWidthStr;

static SYNTAX: LazyLock<SyntaxSet> = LazyLock::new(SyntaxSet::load_defaults_nonewlines);
static THEMES: LazyLock<ThemeSet> = LazyLock::new(ThemeSet::load_defaults);

fn code_line<'a>(code: &'a Code, path: &str) -> Line<'a> {
    let text = code.text.as_str();
    let mut spans = Vec::new();
    let mut offset = 0;
    let mut push = |part: &'a str, style: Style| {
        let end = offset + part.len();
        let start = code.emphasis.start.clamp(offset, end) - offset;
        let stop = code.emphasis.end.clamp(offset, end) - offset;
        if start < stop {
            spans.push(Span::styled(&part[..start], style));
            spans.push(Span::styled(
                &part[start..stop],
                style.add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            ));
            spans.push(Span::styled(&part[stop..], style));
        } else {
            spans.push(Span::styled(part, style));
        }
        offset = end;
    };
    let extension = std::path::Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    // Bound regex work and isolate incomplete multi-line fragments between hunks.
    if text.len() <= 2048 && crate::viz::palette::is_color_enabled() {
        if let Some(syntax) = SYNTAX.find_syntax_by_extension(extension) {
            let theme = match crate::viz::theme::active_theme().name.as_str() {
                "catppuccin-latte" => "InspiredGitHub",
                "catppuccin-mocha" | "catppuccin-frappe" | "catppuccin-macchiato" => {
                    "base16-mocha.dark"
                }
                "dracula" | "gruvbox" => "base16-eighties.dark",
                _ => "base16-ocean.dark",
            };
            if let Ok(tokens) =
                HighlightLines::new(syntax, &THEMES.themes[theme]).highlight_line(text, &SYNTAX)
            {
                for (style, token) in tokens {
                    let c = style.foreground;
                    push(token, Style::default().fg(Color::Rgb(c.r, c.g, c.b)));
                }
                return Line::from(spans);
            }
        }
    }
    push(text, role_style(Role::Text));
    Line::from(spans)
}

fn code(
    frame: &mut Frame<'_>,
    area: Rect,
    path: &str,
    line: &Code,
    sign: char,
    number: usize,
    scroll: u16,
) {
    let role = match sign {
        '+' => Role::Success,
        '-' => Role::Error,
        _ => Role::Dim,
    };
    let gutter = format!("{number:>4} {sign} ");
    let width = gutter.len() as u16;
    frame.render_widget(Line::styled(gutter, role_style(role)), area);
    if area.width > width {
        let content = Rect::new(area.x + width, area.y, area.width - width, 1);
        let text = code_line(line, path);
        let clipped = text.width() > usize::from(scroll) + usize::from(content.width);
        frame.render_widget(Paragraph::new(text).scroll((0, scroll)), content);
        if clipped {
            // The line runs on past the right edge. Say so: an edit under review must not be able
            // to hide what it adds behind a run of spaces.
            let edge = Rect::new(content.right() - 1, content.y, 1, 1);
            frame.render_widget(Span::styled("»", role_style_bold(Role::Accent)), edge);
        }
    }
}

fn row(area: Rect, y: u16) -> Rect {
    Rect::new(area.x, area.y + y, area.width, 1)
}

impl Review {
    pub(in crate::tui) fn draw(&mut self, frame: &mut Frame<'_>, area: Rect) {
        self.poll();
        let area = if self.fullscreen { frame.area() } else { area };
        frame.render_widget(Clear, area);
        if area.height < 3 || area.width < 10 {
            return;
        }
        let count = self.listing.files.len();
        let name = self
            .listing
            .files
            .get(self.selected)
            .map(|f| f.path.as_str())
            .unwrap_or("");
        let title = format!(
            " Changes · {} · {}/{}  {} ",
            self.listing.title,
            (self.selected + 1).min(count),
            count,
            name
        );
        let block = Block::bordered()
            .title(title)
            .border_style(role_style(Role::Accent));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let show_tree = (!self.fullscreen && inner.width >= 78) || self.tree_focus;
        let tree_width = if !show_tree {
            0
        } else if inner.width < 78 {
            inner.width
        } else {
            (inner.width / 4).clamp(26, 40)
        };
        self.tree = Rect::new(inner.x, inner.y, tree_width, inner.height.saturating_sub(1));
        self.body = Rect::new(
            inner.x + tree_width,
            inner.y,
            inner.width - tree_width,
            self.tree.height,
        );
        self.hits.clear();
        self.folders.clear();
        if count == 0 {
            let empty = if self.loading() {
                "Loading changes…"
            } else if !self.listing.note.is_empty() && self.listing.note != "Tool previews" {
                &self.listing.note
            } else {
                "No recorded changes"
            };
            frame.render_widget(Line::styled(empty, role_style(Role::Dim)), inner);
        } else {
            if self.tree.width > 0 {
                self.draw_tree(frame);
            }
            if !self.body.is_empty() {
                self.draw_diff(frame);
            }
        }
        let prompt;
        let keys = if let Some(editor) = &self.editor {
            prompt = editor.prompt(inner.width);
            prompt.as_str()
        } else if !self.notice.is_empty() {
            &self.notice
        } else if self.approving() {
            prompt = format!(
                "Ctrl-Y apply {}/{} · Esc reject · Space hunk · a file · [ ] files · m note · Ctrl-R revise",
                self.included.iter().flatten().filter(|&&b| b).count(),
                self.included.iter().map(Vec::len).sum::<usize>()
            );
            prompt.as_str()
        } else if self.tree_focus {
            "↑↓ files · Enter review · Esc close"
        } else if inner.width >= 92 {
            if cfg!(all(feature = "ghostty", target_os = "linux")) {
                "Esc close · g Git · F9 tests · m note · Ctrl-R send · Tab files · n/p hunk · v layout · c fold"
            } else {
                "Esc close · g Git · m note · Ctrl-R send · Tab files · n/p hunk · v layout · c fold"
            }
        } else if inner.width >= 64 {
            "Esc close · g Git · m note · Ctrl-R send · Tab files · n/p hunk"
        } else {
            "Esc close · g Git · m note · Tab files"
        };
        frame.render_widget(
            Line::styled(keys, role_style(Role::Dim)),
            row(inner, inner.height - 1),
        );
    }

    fn draw_tree(&mut self, frame: &mut Frame<'_>) {
        let mut entries = Vec::new();
        let mut dirs = BTreeMap::new();
        let mut current = 0;
        for (i, file) in self.listing.files.iter().enumerate() {
            let mut hidden = false;
            let mut depth = 0;
            for (at, _) in file.path.match_indices('/') {
                let dir = &file.path[..=at];
                let closed = self.collapsed.contains(dir);
                let pos = *dirs.entry(dir).or_insert_with(|| {
                    let index = entries.len();
                    let label = dir.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                    entries.push((
                        None,
                        format!(
                            "{}{} {label}/",
                            "  ".repeat(depth.min(5)),
                            if closed { "▸" } else { "▾" }
                        ),
                        dir,
                    ));
                    index
                });
                depth += 1;
                if closed {
                    hidden = true;
                    if i == self.selected {
                        current = pos;
                    }
                    break;
                }
            }
            if hidden {
                continue;
            }
            if i == self.selected {
                current = entries.len();
            }
            let name = file.path.rsplit('/').next().unwrap_or("");
            let flag = if self.approving() {
                let choices = &self.included[i];
                if choices.iter().all(|v| *v) {
                    "[x] "
                } else if choices.contains(&true) {
                    "[-] "
                } else {
                    "[ ] "
                }
            } else {
                &file.status
            };
            entries.push((
                Some(i),
                format!("{}{flag}{name}", "  ".repeat(depth.min(5))),
                "",
            ));
        }
        let area = self.tree;
        let height = area.height as usize;
        self.tree_top = self
            .tree_top
            .min(current)
            .max((current + 1).saturating_sub(height));
        for (y, (id, name, dir)) in entries.iter().skip(self.tree_top).take(height).enumerate() {
            let line = row(area, y as u16);
            let Some(index) = *id else {
                self.folders.push((line.y, dir.to_string()));
                frame.render_widget(Line::styled(name.as_str(), role_style(Role::Dim)), line);
                continue;
            };
            self.hits.push((line.y, index));
            let f = &self.listing.files[index];
            let active = self.selected == index;
            let marker = if active && self.tree_focus {
                "▶"
            } else if active {
                "›"
            } else {
                " "
            };
            let style = if active {
                role_style_bold(Role::Accent)
            } else {
                role_style(Role::Text)
            };
            let (added, removed) = if f.unknown_counts {
                ("".into(), " — ".into())
            } else {
                (
                    format!(" +{}", f.added),
                    format!(" -{}{} ", f.removed, if f.partial { "*" } else { "" }),
                )
            };
            let avail = (area.width as usize).saturating_sub(added.len() + removed.len() + 1);
            let mut start = name.len();
            let mut used = 0;
            for (i, g) in
                unicode_segmentation::UnicodeSegmentation::grapheme_indices(name.as_str(), true)
                    .rev()
            {
                used += g.width();
                if used > avail {
                    break;
                }
                start = i;
            }
            let label = &name[start..];
            let pad = " ".repeat(avail.saturating_sub(label.width()));
            frame.render_widget(
                Line::from(vec![
                    Span::styled(format!("{marker}{label}{pad}"), style),
                    Span::styled(added, role_style(Role::Success)),
                    Span::styled(removed, role_style(Role::Error)),
                ]),
                line,
            );
        }
    }

    fn draw_diff(&mut self, frame: &mut Frame<'_>) {
        let file = &self.listing.files[self.selected];
        self.width = self.body.width;
        let split = self.split.unwrap_or(self.width >= 100) && self.width >= 52;
        let mode = if split { "Split" } else { "Unified" };
        let mut status = if file.unknown_counts {
            format!("{mode} · counts unavailable")
        } else {
            format!("{mode} +{} -{}", file.added, file.removed)
        };
        if file.partial {
            status.push_str(" · partial*");
        }
        if self.compact {
            status.push_str(" · folded");
        }
        if self.git_loading() {
            status.push_str(" · Loading…");
        }
        if !self.listing.note.is_empty() {
            status.push_str(" · ");
            status.push_str(&self.listing.note);
        }
        let area = Rect::new(
            self.body.x,
            self.body.y + 1,
            self.body.width,
            self.body.height - 1,
        );
        let (area, gutter) = scrollbox::split_gutter(area);
        self.hunks.clear();
        let mut lines = Vec::new();
        let mut insertions = Vec::new();
        // Unified order is all deletions then all additions for each replacement.
        for entry in &self.rows {
            if !matches!(entry, Row::Change(..)) {
                lines.append(&mut insertions);
            }
            match entry {
                Row::Context(..) if self.compact => continue,
                Row::Hunk(_) => self.hunks.push(lines.len()),
                Row::Change(l, r) if !split => {
                    if l.is_some() {
                        lines.push((entry, false));
                    }
                    if r.is_some() {
                        insertions.push((entry, true));
                    }
                    continue;
                }
                _ => {}
            }
            lines.push((entry, false));
        }
        lines.append(&mut insertions);
        self.height = lines.len();
        self.top = self.top.min(self.height.saturating_sub(1));
        if self.approving() {
            let hunk = self.hunks.partition_point(|&at| at <= self.top).max(1);
            status.push_str(&format!(
                " · hunk {hunk}/{} · n/p move",
                self.included[self.selected].len()
            ));
        }
        frame.render_widget(
            Line::styled(status, role_style(Role::Info)),
            row(self.body, 0),
        );
        for (y, (entry, addition)) in lines
            .iter()
            .skip(self.top)
            .take(area.height as usize)
            .enumerate()
        {
            let line = row(area, y as u16);
            let half = if split { line.width / 2 } else { line.width };
            let left = Rect::new(line.x, line.y, half, 1);
            let right = if split {
                Rect::new(line.x + half, line.y, line.width - half, 1)
            } else {
                left
            };
            let draw = |frame: &mut Frame<'_>, area, c: &Code, sign, n| {
                code(frame, area, &file.path, c, sign, n, self.horizontal)
            };
            match entry {
                Row::Header(s) => {
                    frame.render_widget(Line::styled(s.as_str(), role_style_bold(Role::Info)), line)
                }
                Row::Hunk(s) => {
                    let i = self
                        .hunks
                        .binary_search(&(self.top + y))
                        .expect("hunk row has an index");
                    let mut label = if self.approving() {
                        format!(
                            "[{}] {s}",
                            if self.included[self.selected][i] {
                                'x'
                            } else {
                                ' '
                            }
                        )
                    } else {
                        s.clone()
                    };
                    if let Some(note) = self.comments.get(&(self.selected, i)) {
                        label = format!("✎ {note}  {label}");
                    }
                    frame.render_widget(Line::styled(label, role_style(Role::Accent)), line)
                }
                Row::Context(c, new) => {
                    draw(frame, left, c, ' ', if split { c.number } else { *new });
                    if split {
                        draw(frame, right, c, ' ', *new);
                    }
                }
                Row::Change(l, r) => {
                    if let Some(c) = l.as_ref().filter(|_| split || !*addition) {
                        draw(frame, left, c, '-', c.number);
                    }
                    if let Some(c) = r.as_ref().filter(|_| split || *addition) {
                        draw(frame, right, c, '+', c.number);
                    }
                }
            }
        }
        scrollbox::draw_scrollbar(frame, gutter, self.height, self.top, area.height as usize);
    }
}
