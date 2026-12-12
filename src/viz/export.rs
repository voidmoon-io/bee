//! Headless visualization exporters (`RenderSpec` / ratatui `Buffer` → ANSI, HTML, SVG).
//!
//! Pure presenters following `@voidmoon/cells`' dumb-presenter rule: no terminal backend, works in
//! headless (`--no-default-features`) builds, used by both `bee viz replay/export` and `xtask`.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};

use crate::render_spec::RenderSpec;
use crate::viz::buffer_render::{render_into, spec_height};

/// Render any [`RenderSpec`] into a fresh headless [`Buffer`] sized to `width` (capped to 120×40).
pub fn render_spec_to_buffer(spec: &RenderSpec, width: u16) -> Buffer {
    let w = width.clamp(16, 120);
    let h = spec_height(spec, w).clamp(1, 40);
    let area = Rect::new(0, 0, w, h);
    let mut buf = Buffer::empty(area);
    render_into(spec, area, &mut buf);
    buf
}

/// Export a [`Buffer`] to 24-bit TrueColor ANSI lines.
pub fn buffer_to_ansi(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in buf.area.y..buf.area.bottom() {
        for x in buf.area.x..buf.area.right() {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            let (fg, bg) = (cell.fg, cell.bg);
            if fg != Color::Reset || bg != Color::Reset {
                if let Some(code) = color_to_ansi_fg(fg) {
                    out.push_str(&code);
                }
                if let Some(code) = color_to_ansi_bg(bg) {
                    out.push_str(&code);
                }
                if cell.modifier.contains(Modifier::BOLD) {
                    out.push_str("\x1b[1m");
                }
                out.push_str(sym);
                out.push_str("\x1b[0m");
            } else {
                out.push_str(sym);
            }
        }
        out.push('\n');
    }
    out
}

/// Export a [`Buffer`] to a self-contained dark-themed HTML document with run-length batched RGB
/// `<span>` runs (directly inspired by `@voidmoon/cells`' `toHtml`).
pub fn buffer_to_html(buf: &Buffer, title: &str) -> String {
    let escaped_title = escape_xml(title);
    let mut out = format!(
        concat!(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n",
            "<title>{title}</title>\n<style>\n",
            "body{{margin:0;padding:24px;background:#181825;color:#cdd6f4;",
            "font-family:ui-monospace,'DejaVu Sans Mono','SFMono-Regular',monospace;}}\n",
            ".frame{{display:inline-block;padding:16px 20px;background:#1e1e2e;",
            "border:1px solid #313244;border-radius:10px;}}\n",
            ".title{{color:#f9e2af;font-weight:700;font-size:13px;margin:0 0 10px 0;}}\n",
            "pre{{margin:0;font-size:13px;line-height:1.25;white-space:pre;}}\n",
            "</style>\n</head>\n<body>\n<div class=\"frame\">\n",
            "<div class=\"title\">{title}</div>\n<pre>"
        ),
        title = escaped_title
    );

    for y in buf.area.y..buf.area.bottom() {
        let mut x = buf.area.x;
        while x < buf.area.right() {
            let cell = &buf[(x, y)];
            let style = effective_style(cell);
            let mut run = String::new();
            while x < buf.area.right() {
                let c = &buf[(x, y)];
                if effective_style(c) != style {
                    break;
                }
                run.push_str(c.symbol());
                x += 1;
            }
            let (fg, bg, bold) = style;
            let escaped = escape_xml(&run);
            if fg.is_none() && bg.is_none() && !bold {
                out.push_str(&escaped);
            } else {
                let mut css = String::new();
                if let Some(hex) = fg {
                    css.push_str(&format!("color:{hex};"));
                }
                if let Some(hex) = bg {
                    css.push_str(&format!("background:{hex};"));
                }
                if bold {
                    css.push_str("font-weight:700;");
                }
                out.push_str(&format!("<span style=\"{css}\">{escaped}</span>"));
            }
        }
        out.push('\n');
    }
    out.push_str("</pre>\n</div>\n</body>\n</html>\n");
    out
}

/// Export a [`Buffer`] to crisp vector SVG with geometric Braille, blocks/sparklines, box drawing,
/// honeycomb hexagons, and UI glyphs (zero font-fallback tofu on headless rasterizers).
pub fn buffer_to_svg(buf: &Buffer, title: &str) -> String {
    // DejaVu Sans Mono advance is 1233/2048 em (~0.60205 em): at 13.3px, one cell is 8.007px wide,
    // so `cell_w = 8.0` matches native monospace character advance with zero kerning drift.
    let cell_w: f32 = 8.0;
    let cell_h: f32 = 16.8;
    let width = buf.area.width as f32 * cell_w;
    let height = buf.area.height as f32 * cell_h;
    let pad = 20.0;
    let title_h = 28.0;
    let total_w = width + pad * 2.0;
    let total_h = height + pad * 2.0 + title_h;

    let mut svg = format!(
        concat!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total_w} {total_h}\"",
            // Single real monospace family name (no comma list) so both browsers and headless SVG
            // rasterizers resolve true monospace instead of falling back to a proportional sans.
            " font-family=\"DejaVu Sans Mono\" font-size=\"13.3\">\n",
            "<rect width=\"{total_w}\" height=\"{total_h}\" fill=\"#181825\" rx=\"10\"/>\n",
            "<rect x=\"{frame_x}\" y=\"{frame_y}\" width=\"{frame_w}\" height=\"{frame_h}\"",
            " fill=\"#1e1e2e\" stroke=\"#313244\" stroke-width=\"1\" rx=\"6\"/>\n",
            "<circle cx=\"{d1}\" cy=\"{dy}\" r=\"4.5\" fill=\"#f38ba8\"/>\n",
            "<circle cx=\"{d2}\" cy=\"{dy}\" r=\"4.5\" fill=\"#f9e2af\"/>\n",
            "<circle cx=\"{d3}\" cy=\"{dy}\" r=\"4.5\" fill=\"#a6e3a1\"/>\n",
            "<text x=\"{title_x}\" y=\"{title_y}\" fill=\"#cdd6f4\" font-weight=\"bold\"",
            " font-size=\"12\" opacity=\"0.85\">{title}</text>\n",
        ),
        total_w = total_w,
        total_h = total_h,
        frame_x = pad - 4.0,
        frame_y = pad + title_h - 4.0,
        frame_w = width + 8.0,
        frame_h = height + 8.0,
        d1 = pad + 4.0,
        d2 = pad + 18.0,
        d3 = pad + 32.0,
        dy = pad + 8.0,
        title_x = pad + 48.0,
        title_y = pad + 12.0,
        title = escape_xml(title),
    );

    let top_y = pad + title_h;
    for y in buf.area.y..buf.area.bottom() {
        let cell_top = top_y + (y as f32) * cell_h;
        let baseline = cell_top + cell_h - 4.0;

        // Pass 1: run-length merged background fills for the row (zero seams between adjacent cells).
        let mut x = buf.area.x;
        while x < buf.area.right() {
            let (_, bg, _) = effective_style(&buf[(x, y)]);
            if let Some(hex) = bg {
                let start = x;
                while x < buf.area.right()
                    && effective_style(&buf[(x, y)]).1.as_deref() == Some(hex.as_str())
                {
                    x += 1;
                }
                let px = pad + (start as f32) * cell_w;
                let rw = ((x - start) as f32) * cell_w;
                svg.push_str(&format!(
                    r#"<rect x="{px:.1}" y="{cell_top:.1}" width="{rw:.1}" height="{cell_h:.1}" fill="{hex}"/>"#,
                ));
            } else {
                x += 1;
            }
        }

        // Pass 2: foreground — geometric vectors for special glyphs, run-length batched `<text>`
        // spans for normal monospace text so kerning and horizontal alignment are pixel-exact.
        let mut x = buf.area.x;
        while x < buf.area.right() {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            if sym == " " || sym.is_empty() {
                x += 1;
                continue;
            }
            let (fg_opt, _, bold) = effective_style(cell);
            let fg_hex = fg_opt.unwrap_or_else(|| "#cdd6f4".into());
            let px = pad + (x as f32) * cell_w;

            if emit_geometric_glyph(&mut svg, sym, px, cell_top, cell_w, cell_h, &fg_hex) {
                x += 1;
                continue;
            }

            // Batch consecutive same-style non-geometric text cells (including single spaces
            // between words of the same style) into one crisp `<text xml:space="preserve">` run.
            let mut run = String::new();
            while x < buf.area.right() {
                let c = &buf[(x, y)];
                let s = c.symbol();
                if s.is_empty() {
                    x += 1;
                    continue;
                }
                let (c_fg, _, c_bold) = effective_style(c);
                let c_hex = c_fg.unwrap_or_else(|| "#cdd6f4".into());
                if s != " " && (c_hex != fg_hex || c_bold != bold || is_geometric_glyph(s)) {
                    break;
                }
                if s == " " {
                    // Only include spaces if followed by another cell of the same text style.
                    let next_matches = (x + 1 < buf.area.right()).then(|| {
                        let nc = &buf[(x + 1, y)];
                        let ns = nc.symbol();
                        let (n_fg, _, n_bold) = effective_style(nc);
                        let n_hex = n_fg.unwrap_or_else(|| "#cdd6f4".into());
                        ns != " "
                            && !ns.is_empty()
                            && n_hex == fg_hex
                            && n_bold == bold
                            && !is_geometric_glyph(ns)
                    });
                    if next_matches != Some(true) {
                        break;
                    }
                }
                run.push_str(s);
                x += 1;
            }
            let weight = if bold { r#" font-weight="bold""# } else { "" };
            let escaped = escape_xml(&run);
            svg.push_str(&format!(
                r#"<text x="{px:.1}" y="{baseline:.1}" fill="{fg_hex}"{weight} xml:space="preserve">{escaped}</text>"#,
            ));
        }
        svg.push('\n');
    }

    svg.push_str("</svg>\n");
    svg
}

fn is_geometric_glyph(sym: &str) -> bool {
    let mut chars = sym.chars();
    let Some(ch) = chars.next() else {
        return false;
    };
    if chars.next().is_some() {
        return false;
    }
    ('\u{2800}'..='\u{28ff}').contains(&ch)
        || matches!(
            ch,
            '█' | '▀'
                | '▄'
                | '░'
                | '▒'
                | '▓'
                | '▁'
                | '▂'
                | '▃'
                | '▅'
                | '▆'
                | '▇'
                | '▏'
                | '┃'
                | '─'
                | '│'
                | '╭'
                | '╮'
                | '╰'
                | '╯'
                | '┌'
                | '┐'
                | '└'
                | '┘'
                | '├'
                | '┤'
                | '┬'
                | '┴'
                | '┼'
                | '⬡'
                | '⬢'
                | '◆'
                | '✓'
                | '✗'
                | '❯'
                | '▸'
                | '●'
                | '•'
                | '∙'
                | '·'
                | '○'
                | '→'
                | '↑'
                | '↓'
                | '⚠'
                | '⋯'
        )
}

fn effective_style(cell: &ratatui::buffer::Cell) -> (Option<String>, Option<String>, bool) {
    let reversed = cell.modifier.contains(Modifier::REVERSED);
    let (fg, bg) = if reversed {
        (
            if cell.bg == Color::Reset {
                Color::Rgb(0x1e, 0x1e, 0x2e)
            } else {
                cell.bg
            },
            if cell.fg == Color::Reset {
                Color::Rgb(0xcd, 0xd6, 0xf4)
            } else {
                cell.fg
            },
        )
    } else {
        (cell.fg, cell.bg)
    };
    (
        color_to_hex(fg),
        color_to_hex(bg),
        cell.modifier.contains(Modifier::BOLD),
    )
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn emit_geometric_glyph(
    svg: &mut String,
    sym: &str,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    fill: &str,
) -> bool {
    let mut chars = sym.chars();
    let Some(ch) = chars.next() else {
        return false;
    };
    if chars.next().is_some() {
        return false;
    }

    if ('\u{2800}'..='\u{28ff}').contains(&ch) {
        let mask = (ch as u32 - 0x2800) as u8;
        if mask == 0 {
            return true;
        }
        let bits = [1u8, 8, 2, 16, 4, 32, 64, 128];
        let r = (w * 0.16).min(h * 0.09);
        for sy in 0..4 {
            for sx in 0..2 {
                if (mask & bits[sy * 2 + sx]) != 0 {
                    let cx = x + (sx as f32 + 0.5) * (w * 0.5);
                    let cy = y + (sy as f32 + 0.5) * (h * 0.25);
                    svg.push_str(&format!(
                        r#"<circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.2}" fill="{fill}"/>"#,
                    ));
                }
            }
        }
        return true;
    }

    let mx = x + w * 0.5;
    let my = y + h * 0.5;
    let rx = x + w;
    let by = y + h;

    match ch {
        '█' => {
            svg.push_str(&format!(
                r#"<rect x="{x:.1}" y="{y:.1}" width="{w:.1}" height="{h:.1}" fill="{fill}"/>"#,
            ));
            true
        }
        '▀' => {
            svg.push_str(&format!(
                r#"<rect x="{x:.1}" y="{y:.1}" width="{w:.1}" height="{:.1}" fill="{fill}"/>"#,
                h * 0.5
            ));
            true
        }
        '▄' => {
            svg.push_str(&format!(
                r#"<rect x="{x:.1}" y="{:.1}" width="{w:.1}" height="{:.1}" fill="{fill}"/>"#,
                y + h * 0.5,
                h * 0.5
            ));
            true
        }
        '░' | '▒' | '▓' => {
            let op = match ch {
                '░' => 0.25,
                '▒' => 0.52,
                _ => 0.78,
            };
            svg.push_str(&format!(
                r#"<rect x="{x:.1}" y="{y:.1}" width="{w:.1}" height="{h:.1}" fill="{fill}" opacity="{op}"/>"#,
            ));
            true
        }
        '▁' | '▂' | '▃' | '▅' | '▆' | '▇' => {
            let frac = match ch {
                '▁' => 1.0 / 8.0,
                '▂' => 2.0 / 8.0,
                '▃' => 3.0 / 8.0,
                '▅' => 5.0 / 8.0,
                '▆' => 6.0 / 8.0,
                _ => 7.0 / 8.0,
            };
            let bh = h * frac;
            svg.push_str(&format!(
                r#"<rect x="{x:.1}" y="{:.1}" width="{w:.1}" height="{bh:.1}" fill="{fill}"/>"#,
                by - bh
            ));
            true
        }
        '▏' => {
            svg.push_str(&format!(
                r#"<rect x="{x:.1}" y="{:.1}" width="1.6" height="{:.1}" fill="{fill}"/>"#,
                y + 2.0,
                h - 4.0
            ));
            true
        }
        '┃' => {
            svg.push_str(&format!(
                r#"<line x1="{mx:.1}" y1="{y:.1}" x2="{mx:.1}" y2="{by:.1}" stroke="{fill}" stroke-width="2.6" stroke-linecap="round"/>"#,
            ));
            true
        }
        '─' => {
            svg.push_str(&format!(
                r#"<line x1="{x:.1}" y1="{my:.1}" x2="{rx:.1}" y2="{my:.1}" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '│' => {
            svg.push_str(&format!(
                r#"<line x1="{mx:.1}" y1="{y:.1}" x2="{mx:.1}" y2="{by:.1}" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '╭' => {
            svg.push_str(&format!(
                r#"<path d="M {rx:.1} {my:.1} Q {mx:.1} {my:.1} {mx:.1} {by:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '╮' => {
            svg.push_str(&format!(
                r#"<path d="M {x:.1} {my:.1} Q {mx:.1} {my:.1} {mx:.1} {by:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '╰' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {y:.1} Q {mx:.1} {my:.1} {rx:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '╯' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {y:.1} Q {mx:.1} {my:.1} {x:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┌' => {
            svg.push_str(&format!(
                r#"<path d="M {rx:.1} {my:.1} L {mx:.1} {my:.1} L {mx:.1} {by:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┐' => {
            svg.push_str(&format!(
                r#"<path d="M {x:.1} {my:.1} L {mx:.1} {my:.1} L {mx:.1} {by:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '└' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {y:.1} L {mx:.1} {my:.1} L {rx:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┘' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {y:.1} L {mx:.1} {my:.1} L {x:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '├' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {y:.1} L {mx:.1} {by:.1} M {mx:.1} {my:.1} L {rx:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┤' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {y:.1} L {mx:.1} {by:.1} M {x:.1} {my:.1} L {mx:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┬' => {
            svg.push_str(&format!(
                r#"<path d="M {x:.1} {my:.1} L {rx:.1} {my:.1} M {mx:.1} {my:.1} L {mx:.1} {by:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┴' => {
            svg.push_str(&format!(
                r#"<path d="M {x:.1} {my:.1} L {rx:.1} {my:.1} M {mx:.1} {y:.1} L {mx:.1} {my:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '┼' => {
            svg.push_str(&format!(
                r#"<path d="M {x:.1} {my:.1} L {rx:.1} {my:.1} M {mx:.1} {y:.1} L {mx:.1} {by:.1}" fill="none" stroke="{fill}" stroke-width="1"/>"#,
            ));
            true
        }
        '⬡' | '⬢' => {
            let r = w * 0.42;
            let pts = format!(
                "{:.1},{:.1} {:.1},{:.1} {:.1},{:.1} {:.1},{:.1} {:.1},{:.1} {:.1},{:.1}",
                mx,
                my - r,
                mx + r * 0.866,
                my - r * 0.5,
                mx + r * 0.866,
                my + r * 0.5,
                mx,
                my + r,
                mx - r * 0.866,
                my + r * 0.5,
                mx - r * 0.866,
                my - r * 0.5,
            );
            if ch == '⬢' {
                svg.push_str(&format!(r#"<polygon points="{pts}" fill="{fill}"/>"#));
            } else {
                svg.push_str(&format!(
                    r#"<polygon points="{pts}" fill="none" stroke="{fill}" stroke-width="1.2"/>"#
                ));
            }
            true
        }
        '◆' => {
            let r = w * 0.38;
            svg.push_str(&format!(
                r#"<polygon points="{mx:.1},{:.1} {:.1},{my:.1} {mx:.1},{:.1} {:.1},{my:.1}" fill="{fill}"/>"#,
                my - r,
                mx + r,
                my + r,
                mx - r,
            ));
            true
        }
        '✓' => {
            svg.push_str(&format!(
                r#"<path d="M {:.1} {:.1} L {:.1} {:.1} L {:.1} {:.1}" fill="none" stroke="{fill}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>"#,
                x + w * 0.16,
                my + h * 0.04,
                x + w * 0.42,
                my + h * 0.24,
                x + w * 0.86,
                my - h * 0.22,
            ));
            true
        }
        '✗' => {
            svg.push_str(&format!(
                r#"<path d="M {:.1} {:.1} L {:.1} {:.1} M {:.1} {:.1} L {:.1} {:.1}" fill="none" stroke="{fill}" stroke-width="1.5" stroke-linecap="round"/>"#,
                x + w * 0.2,
                my - h * 0.2,
                x + w * 0.8,
                my + h * 0.2,
                x + w * 0.8,
                my - h * 0.2,
                x + w * 0.2,
                my + h * 0.2,
            ));
            true
        }
        '❯' => {
            svg.push_str(&format!(
                r#"<path d="M {:.1} {:.1} L {:.1} {:.1} L {:.1} {:.1}" fill="none" stroke="{fill}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>"#,
                x + w * 0.24,
                my - h * 0.22,
                x + w * 0.72,
                my,
                x + w * 0.24,
                my + h * 0.22,
            ));
            true
        }
        '▸' => {
            svg.push_str(&format!(
                r#"<polygon points="{:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="{fill}"/>"#,
                x + w * 0.22,
                my - h * 0.22,
                x + w * 0.78,
                my,
                x + w * 0.22,
                my + h * 0.22,
            ));
            true
        }
        '●' | '•' | '∙' | '·' => {
            let r = match ch {
                '●' => w * 0.34,
                '•' => w * 0.24,
                '∙' => w * 0.16,
                _ => w * 0.11,
            };
            svg.push_str(&format!(
                r#"<circle cx="{mx:.1}" cy="{my:.1}" r="{r:.2}" fill="{fill}"/>"#,
            ));
            true
        }
        '○' => {
            svg.push_str(&format!(
                r#"<circle cx="{mx:.1}" cy="{my:.1}" r="{:.2}" fill="none" stroke="{fill}" stroke-width="1.2"/>"#,
                w * 0.30,
            ));
            true
        }
        '→' => {
            svg.push_str(&format!(
                r#"<path d="M {:.1} {my:.1} L {:.1} {my:.1} M {:.1} {:.1} L {:.1} {my:.1} L {:.1} {:.1}" fill="none" stroke="{fill}" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>"#,
                x + w * 0.14,
                x + w * 0.84,
                x + w * 0.56,
                my - h * 0.16,
                x + w * 0.84,
                x + w * 0.56,
                my + h * 0.16,
            ));
            true
        }
        '↑' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {:.1} L {mx:.1} {:.1} M {:.1} {:.1} L {mx:.1} {:.1} L {:.1} {:.1}" fill="none" stroke="{fill}" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>"#,
                y + h * 0.78,
                y + h * 0.22,
                x + w * 0.22,
                y + h * 0.42,
                y + h * 0.22,
                x + w * 0.78,
                y + h * 0.42,
            ));
            true
        }
        '↓' => {
            svg.push_str(&format!(
                r#"<path d="M {mx:.1} {:.1} L {mx:.1} {:.1} M {:.1} {:.1} L {mx:.1} {:.1} L {:.1} {:.1}" fill="none" stroke="{fill}" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>"#,
                y + h * 0.22,
                y + h * 0.78,
                x + w * 0.22,
                y + h * 0.58,
                y + h * 0.78,
                x + w * 0.78,
                y + h * 0.58,
            ));
            true
        }
        '⚠' => {
            svg.push_str(&format!(
                r#"<polygon points="{mx:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="none" stroke="{fill}" stroke-width="1.3" stroke-linejoin="round"/><line x1="{mx:.1}" y1="{:.1}" x2="{mx:.1}" y2="{:.1}" stroke="{fill}" stroke-width="1.3" stroke-linecap="round"/><circle cx="{mx:.1}" cy="{:.1}" r="0.9" fill="{fill}"/>"#,
                my - h * 0.28,
                x + w * 0.9,
                my + h * 0.26,
                x + w * 0.1,
                my + h * 0.26,
                my - h * 0.10,
                my + h * 0.08,
                my + h * 0.18,
            ));
            true
        }
        '⋯' => {
            for offset in [-0.28f32, 0.0, 0.28] {
                svg.push_str(&format!(
                    r#"<circle cx="{:.1}" cy="{my:.1}" r="1.0" fill="{fill}"/>"#,
                    mx + w * offset
                ));
            }
            true
        }
        _ => false,
    }
}

fn color_to_hex(c: Color) -> Option<String> {
    match c {
        Color::Rgb(r, g, b) => Some(format!("#{r:02x}{g:02x}{b:02x}")),
        Color::Black => Some("#000000".into()),
        Color::Red => Some("#cc0000".into()),
        Color::Green => Some("#00cc00".into()),
        Color::Yellow => Some("#cccc00".into()),
        Color::Blue => Some("#0000cc".into()),
        Color::Magenta => Some("#cc00cc".into()),
        Color::Cyan => Some("#00cccc".into()),
        Color::Gray => Some("#aaaaaa".into()),
        Color::DarkGray => Some("#555555".into()),
        Color::LightRed => Some("#ff5555".into()),
        Color::LightGreen => Some("#55ff55".into()),
        Color::LightYellow => Some("#ffff55".into()),
        Color::LightBlue => Some("#5555ff".into()),
        Color::LightMagenta => Some("#ff55ff".into()),
        Color::LightCyan => Some("#55ffff".into()),
        Color::White => Some("#ffffff".into()),
        Color::Reset => None,
        _ => None,
    }
}

fn color_to_ansi_fg(c: Color) -> Option<String> {
    match c {
        Color::Rgb(r, g, b) => Some(format!("\x1b[38;2;{r};{g};{b}m")),
        Color::Black => Some("\x1b[30m".into()),
        Color::Red => Some("\x1b[31m".into()),
        Color::Green => Some("\x1b[32m".into()),
        Color::Yellow => Some("\x1b[33m".into()),
        Color::Blue => Some("\x1b[34m".into()),
        Color::Magenta => Some("\x1b[35m".into()),
        Color::Cyan => Some("\x1b[36m".into()),
        Color::Gray => Some("\x1b[37m".into()),
        Color::DarkGray => Some("\x1b[90m".into()),
        Color::LightRed => Some("\x1b[91m".into()),
        Color::LightGreen => Some("\x1b[92m".into()),
        Color::LightYellow => Some("\x1b[93m".into()),
        Color::LightBlue => Some("\x1b[94m".into()),
        Color::LightMagenta => Some("\x1b[95m".into()),
        Color::LightCyan => Some("\x1b[96m".into()),
        Color::White => Some("\x1b[97m".into()),
        Color::Reset => None,
        _ => None,
    }
}

fn color_to_ansi_bg(c: Color) -> Option<String> {
    match c {
        Color::Rgb(r, g, b) => Some(format!("\x1b[48;2;{r};{g};{b}m")),
        Color::Black => Some("\x1b[40m".into()),
        Color::Red => Some("\x1b[41m".into()),
        Color::Green => Some("\x1b[42m".into()),
        Color::Yellow => Some("\x1b[43m".into()),
        Color::Blue => Some("\x1b[44m".into()),
        Color::Magenta => Some("\x1b[45m".into()),
        Color::Cyan => Some("\x1b[46m".into()),
        Color::Gray => Some("\x1b[47m".into()),
        Color::Reset => None,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_spec::{PipelineStage, TreeNode};

    #[test]
    fn html_and_svg_exporters_render_tree_and_pipeline() {
        let spec = RenderSpec::Pipeline {
            title: "CI".into(),
            stages: vec![
                PipelineStage {
                    label: "build".into(),
                    status: "done".into(),
                    detail: None,
                },
                PipelineStage {
                    label: "test".into(),
                    status: "running".into(),
                    detail: Some("42/50".into()),
                },
            ],
        };
        let buf = render_spec_to_buffer(&spec, 60);
        let html = buffer_to_html(&buf, "ci");
        assert!(html.contains("<pre>") && html.contains("build") && html.contains("test"));
        let svg = buffer_to_svg(&buf, "ci");
        assert!(svg.starts_with("<svg") && svg.contains("</svg>"));

        let tree = RenderSpec::Tree {
            title: "Delegations".into(),
            nodes: vec![TreeNode {
                label: "root".into(),
                status: Some("ok".into()),
                detail: Some("12ms".into()),
                children: vec![TreeNode {
                    label: "scanner".into(),
                    status: Some("denied".into()),
                    detail: None,
                    children: vec![],
                }],
            }],
        };
        let tbuf = render_spec_to_buffer(&tree, 50);
        let thtml = buffer_to_html(&tbuf, "tree");
        assert!(thtml.contains("root") && thtml.contains("scanner"));
    }
}
