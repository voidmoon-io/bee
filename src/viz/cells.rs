//! Headless, deterministic procedural cell-field compositor inspired by `@voidmoon/cells`.
//!
//! Four rules carried over from `cells`:
//! 1. **Headless core** — operates purely on flat `tone` / `glyph` / `ink` arrays.
//! 2. **Time and chance are inputs** — deterministic `SplitMix64` hash + periodic value noise.
//!    Given `(spec, cols, rows, time, seed)`, the output is byte-identical on every run.
//! 3. **Dumb presenter** — [`present_frame_into`] writes the finished cell grid into a ratatui
//!    `Buffer` using the active theme's semantic ink slots.
//! 4. **A frame is text** — [`frame_to_text`] produces plain monochrome text for `to_ascii()`
//!    and golden tests, and `NO_COLOR` strips ink colors while keeping every glyph.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};

use crate::render_spec::{CanvasLayer, CanvasPass, CanvasSource, GraphEdge, GraphNode};
use crate::viz::buffer_render::theme_to_ratatui_color;
use crate::viz::palette;
use crate::viz::theme;

/// Built-in classic ASCII tone ramp (blank first, light → dark).
const DEFAULT_RAMP: &str = " .:-=+*#%@";

const BLOCK_CHARS: [char; 5] = [' ', '░', '▒', '▓', '█'];
const DOT_CHARS: [char; 5] = [' ', '·', '∙', '•', '●'];

/// 2×4 Braille dot bitmasks (row-major: 4 rows × 2 cols).
const BRAILLE_BITS: [u8; 8] = [1, 8, 2, 16, 4, 32, 64, 128];
/// Ordered Bayer thresholds for sub-cell 2×4 Braille synthesis.
const BRAILLE_BAYER: [f32; 8] = [
    0.5 / 8.0,
    4.5 / 8.0,
    6.5 / 8.0,
    2.5 / 8.0,
    1.5 / 8.0,
    5.5 / 8.0,
    7.5 / 8.0,
    3.5 / 8.0,
];

/// 4×4 Bayer threshold matrix normalized to `[0, 1)`.
const BAYER4: [f32; 16] = [
    0.0 / 16.0,
    8.0 / 16.0,
    2.0 / 16.0,
    10.0 / 16.0,
    12.0 / 16.0,
    4.0 / 16.0,
    14.0 / 16.0,
    6.0 / 16.0,
    3.0 / 16.0,
    11.0 / 16.0,
    1.0 / 16.0,
    9.0 / 16.0,
    15.0 / 16.0,
    7.0 / 16.0,
    13.0 / 16.0,
    5.0 / 16.0,
];

/// Palette slot indices matching semantic roles + theme accents.
const INK_GROUND: u8 = 0;
const INK_TEXT: u8 = 1;
const INK_DIM: u8 = 2;
const INK_ACCENT: u8 = 3;
const INK_INFO: u8 = 4;
const INK_SUCCESS: u8 = 5;
const INK_ERROR: u8 = 6;
const INK_MAUVE: u8 = 7;
const INK_PEACH: u8 = 8;
const INK_TEAL: u8 = 9;

fn parse_ink(name: Option<&str>) -> u8 {
    match name.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("ground" | "bg") => INK_GROUND,
        Some("dim" | "smoke" | "shade" | "mute") => INK_DIM,
        Some("accent" | "royal" | "blue" | "cyan" | "active") => INK_ACCENT,
        Some("info" | "honey" | "yellow" | "gold" | "warn" | "warning") => INK_INFO,
        Some("success" | "pollen" | "green" | "ok" | "pass") => INK_SUCCESS,
        Some("error" | "sting" | "red" | "ember" | "fail" | "denied") => INK_ERROR,
        Some("mauve" | "purple" | "lavender" | "magenta") => INK_MAUVE,
        Some("peach" | "orange") => INK_PEACH,
        Some("teal" | "sky" | "foam") => INK_TEAL,
        _ => INK_TEXT,
    }
}

fn ink_to_color(slot: u8) -> Color {
    let t = theme::active_theme();
    let tc = match slot {
        INK_GROUND => t.extended("surface0").unwrap_or(&t.dim).clone(),
        INK_DIM => t.dim.clone(),
        INK_ACCENT => t.accent.clone(),
        INK_INFO => t.info.clone(),
        INK_SUCCESS => t.success.clone(),
        INK_ERROR => t.error.clone(),
        INK_MAUVE => theme::resolve_color_name(t, "mauve"),
        INK_PEACH => theme::resolve_color_name(t, "peach"),
        INK_TEAL => theme::resolve_color_name(t, "teal"),
        _ => t.text.clone(),
    };
    theme_to_ratatui_color(&tc)
}

/// One composited layer in the cell grid.
#[derive(Debug, Clone)]
pub struct CellLayer {
    pub cols: usize,
    pub rows: usize,
    pub tone: Vec<f32>,
    pub glyph: Vec<char>,
    pub ink: Vec<u8>,
    pub bold: Vec<bool>,
    pub alpha: f32,
}

impl CellLayer {
    fn blank(cols: usize, rows: usize, alpha: f32) -> Self {
        let n = cols * rows;
        Self {
            cols,
            rows,
            tone: vec![0.0; n],
            glyph: vec!['\0'; n],
            ink: vec![INK_TEXT; n],
            bold: vec![false; n],
            alpha: alpha.clamp(0.0, 1.0),
        }
    }

    fn set_glyph(&mut self, x: usize, y: usize, ch: char, tone: f32, ink: u8, bold: bool) {
        if x < self.cols && y < self.rows {
            let idx = y * self.cols + x;
            self.tone[idx] = tone.clamp(0.0, 1.0);
            self.glyph[idx] = ch;
            self.ink[idx] = ink;
            self.bold[idx] = bold;
        }
    }
}

/// A finished, presenter-ready frame of characters + ink slots.
#[derive(Debug, Clone)]
pub struct CellFrame {
    pub cols: usize,
    pub rows: usize,
    pub tone: Vec<f32>,
    pub glyph: Vec<char>,
    pub ink: Vec<u8>,
    pub bold: Vec<bool>,
}

/// Deterministic 2D hash in `[0, 1]` using SplitMix64 mixing.
fn hash2(x: i32, y: i32, seed: u64) -> f32 {
    let mut z = (x as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (y as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ seed.wrapping_mul(0x94D0_49BB_1331_11EB);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    ((z >> 40) as f32) / ((1u64 << 24) as f32)
}

fn smoothstep(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn value_noise(x: f32, y: f32, seed: u64) -> f32 {
    let xi = x.floor() as i32;
    let yi = y.floor() as i32;
    let xf = smoothstep(x - xi as f32);
    let yf = smoothstep(y - yi as f32);
    let a = hash2(xi, yi, seed);
    let b = hash2(xi + 1, yi, seed);
    let c = hash2(xi, yi + 1, seed);
    let d = hash2(xi + 1, yi + 1, seed);
    let top = a + (b - a) * xf;
    let bot = c + (d - c) * xf;
    top + (bot - top) * yf
}

fn fbm(x: f32, y: f32, octaves: u8, seed: u64) -> f32 {
    let octs = octaves.clamp(1, 5);
    let mut sum = 0.0f32;
    let mut amp = 0.5f32;
    let mut freq = 1.0f32;
    let mut norm = 0.0f32;
    for o in 0..octs {
        sum += amp * value_noise(x * freq, y * freq, seed.wrapping_add(u64::from(o) * 97));
        norm += amp;
        amp *= 0.5;
        freq *= 2.02;
    }
    if norm > 0.0 {
        (sum / norm).clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn eval_source(
    source: &CanvasSource,
    cols: usize,
    rows: usize,
    seed: u64,
    time: f32,
    alpha: f32,
) -> CellLayer {
    let mut layer = CellLayer::blank(cols, rows, alpha);
    // Aspect ratio 2.0 accounts for terminal cells being ~2x taller than wide.
    let aspect = 2.0f32;
    match source {
        CanvasSource::Noise {
            scale,
            octaves,
            ink,
        } => {
            let slot = parse_ink(ink.as_deref());
            let sc = (*scale as f32).clamp(0.02, 2.0);
            for y in 0..rows {
                for x in 0..cols {
                    let v = fbm(
                        x as f32 * sc + time * 0.35,
                        y as f32 * sc * aspect + time * 0.15,
                        *octaves,
                        seed,
                    );
                    let idx = y * cols + x;
                    layer.tone[idx] = v;
                    layer.ink[idx] = slot;
                }
            }
        }
        CanvasSource::Plasma {
            freq_x,
            freq_y,
            ink,
        } => {
            let slot = parse_ink(ink.as_deref());
            let fx = (*freq_x as f32).clamp(0.05, 4.0);
            let fy = (*freq_y as f32).clamp(0.05, 4.0);
            let cx = cols as f32 * 0.5;
            let cy = rows as f32 * 0.5;
            for y in 0..rows {
                for x in 0..cols {
                    let dx = (x as f32 - cx) * 0.25;
                    let dy = (y as f32 - cy) * 0.25 * aspect;
                    let dist = (dx * dx + dy * dy).sqrt();
                    let w1 = (x as f32 * fx * 0.35 + time).sin();
                    let w2 = (y as f32 * fy * 0.35 * aspect - time * 0.7).cos();
                    let w3 = (dist * 1.4 - time * 1.2).sin();
                    let v = ((w1 + w2 + w3) / 3.0 * 0.5 + 0.5).clamp(0.0, 1.0);
                    let idx = y * cols + x;
                    layer.tone[idx] = v;
                    layer.ink[idx] = slot;
                }
            }
        }
        CanvasSource::Radial {
            cx,
            cy,
            radius,
            ring,
            eclipse,
            ink,
        } => {
            let slot = parse_ink(ink.as_deref());
            let center_x = (*cx as f32).clamp(0.0, 1.0) * (cols.saturating_sub(1) as f32);
            let center_y = (*cy as f32).clamp(0.0, 1.0) * (rows.saturating_sub(1) as f32);
            let scale_dim = (cols as f32).min(rows as f32 * aspect).max(1.0);
            let rad = ((*radius as f32).clamp(0.05, 1.0) * scale_dim * 0.5).max(1.0);
            let occ_x = center_x + rad * 0.26 * (time * 0.5).cos();
            let occ_y = center_y - rad * 0.12 / aspect;
            for y in 0..rows {
                for x in 0..cols {
                    let dx = x as f32 - center_x;
                    let dy = (y as f32 - center_y) * aspect;
                    let d = (dx * dx + dy * dy).sqrt() / rad;
                    let mut v = if *ring {
                        (1.0 - (d - 0.85).abs() * 4.5).clamp(0.0, 1.0)
                    } else if d <= 1.0 {
                        // Soft sphere shading with subtle rim glow.
                        let z = (1.0 - d * d).max(0.0).sqrt();
                        (0.35 + 0.65 * z - (dx / rad) * 0.22).clamp(0.0, 1.0)
                    } else if d < 1.32 {
                        // Corona halo outside the limb.
                        ((1.0 - (d - 1.0) / 0.32).powi(2) * 0.42).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    if *eclipse && d < 1.05 {
                        let edx = x as f32 - occ_x;
                        let edy = (y as f32 - occ_y) * aspect;
                        let ed = (edx * edx + edy * edy).sqrt() / (rad * 0.84);
                        if ed < 1.0 {
                            let rim = (ed - 0.82).clamp(0.0, 0.18) / 0.18;
                            v *= rim * rim;
                        }
                    }
                    let idx = y * cols + x;
                    layer.tone[idx] = v;
                    layer.ink[idx] = slot;
                }
            }
        }
        CanvasSource::ScalarGrid { values, ink } => {
            let slot = parse_ink(ink.as_deref());
            let src_h = values.len();
            let src_w = values.iter().map(Vec::len).max().unwrap_or(0);
            if src_h == 0 || src_w == 0 {
                return layer;
            }
            let mut min_v = f64::INFINITY;
            let mut max_v = f64::NEG_INFINITY;
            for row in values {
                for &v in row {
                    if v.is_finite() {
                        min_v = min_v.min(v);
                        max_v = max_v.max(v);
                    }
                }
            }
            if !min_v.is_finite() || !max_v.is_finite() {
                return layer;
            }
            let span = (max_v - min_v).max(1e-9);
            let sample = |sx: usize, sy: usize| -> f32 {
                let v = values
                    .get(sy)
                    .and_then(|r| r.get(sx))
                    .copied()
                    .filter(|v| v.is_finite())
                    .unwrap_or(min_v);
                ((v - min_v) / span).clamp(0.0, 1.0) as f32
            };
            for y in 0..rows {
                let fy = if rows > 1 && src_h > 1 {
                    (y as f32 / (rows - 1) as f32) * (src_h - 1) as f32
                } else {
                    0.0
                };
                let y0 = (fy.floor() as usize).min(src_h - 1);
                let y1 = (y0 + 1).min(src_h - 1);
                let ty = fy - y0 as f32;
                for x in 0..cols {
                    let fx = if cols > 1 && src_w > 1 {
                        (x as f32 / (cols - 1) as f32) * (src_w - 1) as f32
                    } else {
                        0.0
                    };
                    let x0 = (fx.floor() as usize).min(src_w - 1);
                    let x1 = (x0 + 1).min(src_w - 1);
                    let tx = fx - x0 as f32;
                    let v00 = sample(x0, y0);
                    let v10 = sample(x1, y0);
                    let v01 = sample(x0, y1);
                    let v11 = sample(x1, y1);
                    let top = v00 + (v10 - v00) * tx;
                    let bot = v01 + (v11 - v01) * tx;
                    let idx = y * cols + x;
                    layer.tone[idx] = (top + (bot - top) * ty).clamp(0.0, 1.0);
                    layer.ink[idx] = slot;
                }
            }
        }
        CanvasSource::Graph { nodes, edges } => {
            draw_graph(&mut layer, nodes, edges);
        }
    }
    layer
}

fn draw_graph(layer: &mut CellLayer, nodes: &[GraphNode], edges: &[GraphEdge]) {
    let cols = layer.cols;
    let rows = layer.rows;
    if cols < 6 || rows < 3 {
        return;
    }
    // Map node id -> (cx, cy) cell coordinates.
    let mut coords: std::collections::HashMap<&str, (usize, usize)> =
        std::collections::HashMap::new();
    for node in nodes {
        let pad_x = 3usize.min(cols / 4);
        let pad_y = 1usize.min(rows / 3);
        let usable_w = cols.saturating_sub(pad_x * 2 + 1).max(1);
        let usable_h = rows.saturating_sub(pad_y * 2 + 1).max(1);
        let cx = pad_x + ((node.x.clamp(0.0, 1.0) as f32) * usable_w as f32).round() as usize;
        let cy = pad_y + ((node.y.clamp(0.0, 1.0) as f32) * usable_h as f32).round() as usize;
        coords.insert(node.id.as_str(), (cx.min(cols - 1), cy.min(rows - 1)));
    }

    // Draw routed orthogonal edges first so node badges sit cleanly on top.
    for edge in edges {
        let (Some(&(x0, y0)), Some(&(x1, y1))) =
            (coords.get(edge.from.as_str()), coords.get(edge.to.as_str()))
        else {
            continue;
        };
        let slot = parse_ink(edge.color.as_deref().or(Some("dim")));
        let mid_x = (x0 + x1) / 2;
        // Horizontal from x0 to mid_x at y0
        for x in x0.min(mid_x)..=x0.max(mid_x) {
            layer.set_glyph(x, y0, '─', 0.85, slot, false);
        }
        // Vertical from y0 to y1 at mid_x
        if y0 != y1 {
            for y in y0.min(y1)..=y0.max(y1) {
                layer.set_glyph(mid_x, y, '│', 0.85, slot, false);
            }
            // Corners
            let c1 = match (x0 <= mid_x, y1 > y0) {
                (true, true) => '╮',
                (true, false) => '╯',
                (false, true) => '╭',
                (false, false) => '╰',
            };
            let c2 = match (mid_x <= x1, y1 > y0) {
                (true, true) => '╰',
                (true, false) => '╭',
                (false, true) => '╯',
                (false, false) => '╮',
            };
            layer.set_glyph(mid_x, y0, c1, 0.9, slot, false);
            layer.set_glyph(mid_x, y1, c2, 0.9, slot, false);
        }
        // Horizontal from mid_x to x1 at y1
        for x in mid_x.min(x1)..=mid_x.max(x1) {
            if x != mid_x || y0 == y1 {
                layer.set_glyph(x, y1, '─', 0.85, slot, false);
            }
        }
        // Optional short edge label near the midpoint (placed one row above horizontal edges so
        // adjacent node pills never clip it).
        if let Some(label) = &edge.label {
            let trimmed: String = label.chars().take(12).collect();
            let (start, ly) = if y0 == y1 {
                let half = trimmed.chars().count() / 2;
                (mid_x.saturating_sub(half), y0.saturating_sub(1))
            } else {
                (mid_x.saturating_add(1), (y0 + y1) / 2)
            };
            for (i, ch) in trimmed.chars().enumerate() {
                layer.set_glyph(start + i, ly, ch, 0.9, INK_DIM, false);
            }
        }
    }

    // Draw node pills (`⬢ label`) on top of edges.
    for node in nodes {
        let Some(&(cx, cy)) = coords.get(node.id.as_str()) else {
            continue;
        };
        let status_ink = parse_ink(node.status.as_deref().or(Some("accent")));
        let marker = match node.status.as_deref() {
            Some("error" | "denied" | "fail") => '✗',
            Some("warn" | "warning" | "info") => '⚠',
            Some("ok" | "success" | "pass") => '●',
            _ => '⬢',
        };
        let text = format!("{marker} {}", node.label);
        let len = text.chars().count();
        let start_x = cx.saturating_sub(len / 2).min(cols.saturating_sub(len));
        // Clear 1-cell horizontal padding around the node so edges don't visually jam into text.
        if start_x > 0 {
            layer.set_glyph(start_x - 1, cy, ' ', 0.0, INK_DIM, false);
        }
        if start_x + len < cols {
            layer.set_glyph(start_x + len, cy, ' ', 0.0, INK_DIM, false);
        }
        for (i, ch) in text.chars().enumerate() {
            let ink = if i == 0 { status_ink } else { INK_TEXT };
            layer.set_glyph(start_x + i, cy, ch, 1.0, ink, i == 0);
        }
    }
}

fn apply_pass(frame: &mut CellFrame, pass: &CanvasPass) {
    let cols = frame.cols;
    let rows = frame.rows;
    let n = cols * rows;
    match pass {
        CanvasPass::Levels {
            contrast,
            gamma,
            cutoff,
        } => {
            let c = (*contrast as f32).clamp(0.1, 5.0);
            let g = (*gamma as f32).clamp(0.1, 5.0);
            let cut = (*cutoff as f32).clamp(0.0, 0.95);
            for k in 0..n {
                if frame.glyph[k] != '\0' {
                    continue;
                }
                let mut t = frame.tone[k].clamp(0.0, 1.0);
                t = ((t - 0.5) * c + 0.5).clamp(0.0, 1.0);
                t = t.powf(g);
                if t < cut {
                    t = 0.0;
                }
                frame.tone[k] = t;
            }
        }
        CanvasPass::Dither { strength } => {
            let s = (*strength as f32).clamp(0.0, 1.0);
            for y in 0..rows {
                for x in 0..cols {
                    let k = y * cols + x;
                    if frame.glyph[k] != '\0' || frame.tone[k] <= 0.0 {
                        continue;
                    }
                    let b = BAYER4[(y & 3) * 4 + (x & 3)] - 0.5;
                    frame.tone[k] = (frame.tone[k] + b * s * 0.35).clamp(0.0, 1.0);
                }
            }
        }
        CanvasPass::Style { mode, ramp } => {
            let mode_s = mode.trim().to_ascii_lowercase();
            match mode_s.as_str() {
                "blocks" => {
                    for k in 0..n {
                        if frame.glyph[k] != '\0' || frame.tone[k] <= 0.0 {
                            continue;
                        }
                        let idx = (frame.tone[k] * 4.0).round().clamp(1.0, 4.0) as usize;
                        frame.glyph[k] = BLOCK_CHARS[idx];
                    }
                }
                "dots" => {
                    for k in 0..n {
                        if frame.glyph[k] != '\0' || frame.tone[k] <= 0.0 {
                            continue;
                        }
                        let idx = (frame.tone[k] * 4.0).round().clamp(1.0, 4.0) as usize;
                        frame.glyph[k] = DOT_CHARS[idx];
                    }
                }
                "braille" => {
                    let snap = frame.tone.clone();
                    for y in 0..rows {
                        let y_up = y.saturating_sub(1) * cols;
                        let y_mid = y * cols;
                        let y_dn = (y + 1).min(rows - 1) * cols;
                        for x in 0..cols {
                            let k = y_mid + x;
                            if frame.glyph[k] != '\0' || snap[k] <= 0.0 {
                                continue;
                            }
                            let c = snap[k];
                            let x_l = x.saturating_sub(1);
                            let x_r = (x + 1).min(cols - 1);
                            let tl = snap[y_mid + x_l];
                            let tr = snap[y_mid + x_r];
                            let tu = snap[y_up + x];
                            let td = snap[y_dn + x];
                            let mut mask = 0u8;
                            for sy in 0..4 {
                                let fy = (sy as f32 - 1.5) * 0.25;
                                let vy = if fy < 0.0 {
                                    c + (tu - c) * (-fy)
                                } else {
                                    c + (td - c) * fy
                                };
                                for sx in 0..2 {
                                    let v = if sx == 0 {
                                        vy + (tl - c) * 0.25
                                    } else {
                                        vy + (tr - c) * 0.25
                                    };
                                    let bi = sy * 2 + sx;
                                    if v > BRAILLE_BAYER[bi] {
                                        mask |= BRAILLE_BITS[bi];
                                    }
                                }
                            }
                            if mask != 0 {
                                if let Some(ch) = char::from_u32(0x2800 | u32::from(mask)) {
                                    frame.glyph[k] = ch;
                                }
                            } else {
                                frame.tone[k] = 0.0;
                            }
                        }
                    }
                }
                _ => {
                    let chars: Vec<char> = ramp
                        .as_deref()
                        .filter(|s| s.chars().count() >= 2)
                        .unwrap_or(DEFAULT_RAMP)
                        .chars()
                        .collect();
                    let last = chars.len().saturating_sub(1);
                    for k in 0..n {
                        if frame.glyph[k] != '\0' || frame.tone[k] <= 0.0 {
                            continue;
                        }
                        let idx = (frame.tone[k] * last as f32).round() as usize;
                        let ch = chars[idx.min(last)];
                        if ch == ' ' {
                            frame.tone[k] = 0.0;
                        } else {
                            frame.glyph[k] = ch;
                        }
                    }
                }
            }
        }
        CanvasPass::Contour { threshold, ink } => {
            let snap = frame.tone.clone();
            let thr = (*threshold as f32).clamp(0.02, 0.9);
            let slot = parse_ink(ink.as_deref().or(Some("accent")));
            for y in 1..rows.saturating_sub(1) {
                for x in 1..cols.saturating_sub(1) {
                    let k = y * cols + x;
                    if frame.glyph[k] != '\0' {
                        continue;
                    }
                    let gx = snap[y * cols + (x + 1)] - snap[y * cols + (x - 1)];
                    let gy = snap[(y + 1) * cols + x] - snap[(y - 1) * cols + x];
                    let mag = (gx * gx + gy * gy).sqrt();
                    if mag >= thr {
                        // Stroke runs perpendicular to the gradient (along the iso-contour).
                        let angle = gy.atan2(gx);
                        let deg = (angle.to_degrees() + 180.0) % 180.0;
                        let ch = if !(22.5..157.5).contains(&deg) {
                            '│'
                        } else if deg < 67.5 {
                            '/'
                        } else if deg < 112.5 {
                            '─'
                        } else {
                            '\\'
                        };
                        frame.glyph[k] = ch;
                        frame.ink[k] = slot;
                        frame.tone[k] = mag.clamp(0.5, 1.0);
                    }
                }
            }
        }
        CanvasPass::Edge { threshold, ink } => {
            let snap = frame.tone.clone();
            let thr = (*threshold as f32).clamp(0.02, 0.9);
            let slot = parse_ink(ink.as_deref().or(Some("info")));
            for y in 1..rows.saturating_sub(1) {
                for x in 1..cols.saturating_sub(1) {
                    let k = y * cols + x;
                    let gx = snap[y * cols + (x + 1)] - snap[y * cols + (x - 1)];
                    let gy = snap[(y + 1) * cols + x] - snap[(y - 1) * cols + x];
                    let mag = (gx * gx + gy * gy).sqrt();
                    if mag >= thr {
                        frame.ink[k] = slot;
                        frame.bold[k] = true;
                    }
                }
            }
        }
    }
}

/// Evaluate a declarative canvas scene into a deterministic [`CellFrame`].
pub fn evaluate_canvas(
    cols: usize,
    rows: usize,
    seed: u64,
    time: f32,
    layers: &[CanvasLayer],
    passes: &[CanvasPass],
) -> CellFrame {
    let cols = cols.clamp(1, 120);
    let rows = rows.clamp(1, 40);
    let n = cols * rows;
    let mut frame = CellFrame {
        cols,
        rows,
        tone: vec![0.0; n],
        glyph: vec!['\0'; n],
        ink: vec![INK_TEXT; n],
        bold: vec![false; n],
    };

    for spec in layers {
        let layer = eval_source(&spec.source, cols, rows, seed, time, spec.alpha as f32);
        if layer.alpha <= 0.0 {
            continue;
        }
        for k in 0..n {
            let t = layer.tone[k] * layer.alpha;
            if layer.glyph[k] != '\0' {
                if layer.glyph[k] == ' ' {
                    frame.glyph[k] = ' ';
                    frame.tone[k] = 0.0;
                } else {
                    frame.glyph[k] = layer.glyph[k];
                    frame.tone[k] = t.max(0.1);
                    frame.ink[k] = layer.ink[k];
                    frame.bold[k] = layer.bold[k];
                }
            } else if t > frame.tone[k] && frame.glyph[k] == '\0' {
                frame.tone[k] = t.clamp(0.0, 1.0);
                frame.ink[k] = layer.ink[k];
            }
        }
    }

    for pass in passes {
        apply_pass(&mut frame, pass);
    }

    // Finalize any remaining unset glyphs using the default classic ramp.
    let ramp: Vec<char> = DEFAULT_RAMP.chars().collect();
    let last = ramp.len() - 1;
    for k in 0..n {
        if frame.glyph[k] == '\0' {
            if frame.tone[k] <= 0.02 {
                frame.glyph[k] = ' ';
            } else {
                let idx = (frame.tone[k] * last as f32).round() as usize;
                frame.glyph[k] = ramp[idx.min(last)];
            }
        }
    }
    frame
}

/// The char a raw cell write may carry in place of `ch`.
///
/// `Cell::set_symbol` / `Cell::set_char` do not filter, and the backend prints a cell's symbol as
/// is, so a control char written there is a control char sent to the terminal: a run of adjacent
/// cells spells out an escape sequence. Controls (C0, DEL, C1), bidi and zero-width formatting,
/// line/paragraph separators and tag characters become U+FFFD; everything else is unchanged.
/// Validation already escapes these in a script's strings (`render_api`); this is the last line.
pub(crate) fn cell_char(ch: char) -> char {
    let interpreted = ch.is_control()
        || matches!(
            ch,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        );
    if interpreted {
        '\u{fffd}'
    } else {
        ch
    }
}

/// Presenter: blit a [`CellFrame`] into a Ratatui [`Buffer`] region using semantic palette slots.
pub fn present_frame_into(frame: &CellFrame, area: Rect, buf: &mut Buffer) {
    let color_on = palette::is_color_enabled();
    let draw_w = frame.cols.min(usize::from(area.width));
    let draw_h = frame.rows.min(usize::from(area.height));
    for y in 0..draw_h {
        for x in 0..draw_w {
            let k = y * frame.cols + x;
            let ch = frame.glyph[k];
            if ch == ' ' || ch == '\0' {
                continue;
            }
            let mut style = Style::default();
            if color_on {
                style = style.fg(ink_to_color(frame.ink[k]));
            }
            if frame.bold[k] {
                style = style.add_modifier(Modifier::BOLD);
            }
            let mut s = [0u8; 4];
            let sym = cell_char(ch).encode_utf8(&mut s);
            let cell = &mut buf[(area.x + x as u16, area.y + y as u16)];
            cell.set_symbol(sym);
            cell.set_style(style);
        }
    }
}

/// Plain monochrome text rendering for `RenderSpec::to_ascii()` and golden snapshot tests.
pub fn frame_to_text(frame: &CellFrame) -> String {
    let mut out = String::with_capacity((frame.cols + 1) * frame.rows);
    for y in 0..frame.rows {
        let start = y * frame.cols;
        let row: String = frame.glyph[start..start + frame.cols]
            .iter()
            .map(|&c| if c == '\0' { ' ' } else { cell_char(c) })
            .collect();
        out.push_str(row.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eclipse_with_braille_and_edge_pass_is_deterministic() {
        let layers = vec![CanvasLayer {
            source: CanvasSource::Radial {
                cx: 0.5,
                cy: 0.5,
                radius: 0.78,
                ring: false,
                eclipse: true,
                ink: Some("info".into()),
            },
            alpha: 1.0,
        }];
        let passes = vec![
            CanvasPass::Levels {
                contrast: 1.2,
                gamma: 0.9,
                cutoff: 0.08,
            },
            CanvasPass::Style {
                mode: "braille".into(),
                ramp: None,
            },
            CanvasPass::Edge {
                threshold: 0.25,
                ink: Some("accent".into()),
            },
        ];
        let a = frame_to_text(&evaluate_canvas(36, 12, 42, 0.0, &layers, &passes));
        let b = frame_to_text(&evaluate_canvas(36, 12, 42, 0.0, &layers, &passes));
        assert_eq!(a, b, "same seed/time must yield byte-identical frames");
        assert!(
            a.chars().any(|c| ('\u{2800}'..='\u{28ff}').contains(&c)),
            "braille pass should synthesize braille glyphs:\n{a}"
        );
    }

    #[test]
    fn graph_source_renders_nodes_and_routed_edges() {
        let layers = vec![CanvasLayer {
            source: CanvasSource::Graph {
                nodes: vec![
                    GraphNode {
                        id: "agent".into(),
                        label: "bee".into(),
                        x: 0.2,
                        y: 0.5,
                        status: Some("active".into()),
                    },
                    GraphNode {
                        id: "sandbox".into(),
                        label: "ebpf".into(),
                        x: 0.8,
                        y: 0.2,
                        status: Some("ok".into()),
                    },
                    GraphNode {
                        id: "shadow".into(),
                        label: "/etc/shadow".into(),
                        x: 0.8,
                        y: 0.8,
                        status: Some("denied".into()),
                    },
                ],
                edges: vec![
                    GraphEdge {
                        from: "agent".into(),
                        to: "sandbox".into(),
                        label: Some("allow".into()),
                        color: Some("success".into()),
                    },
                    GraphEdge {
                        from: "agent".into(),
                        to: "shadow".into(),
                        label: Some("EACCES".into()),
                        color: Some("error".into()),
                    },
                ],
            },
            alpha: 1.0,
        }];
        let txt = frame_to_text(&evaluate_canvas(48, 10, 1, 0.0, &layers, &[]));
        assert!(txt.contains("bee"), "{txt}");
        assert!(txt.contains("ebpf"), "{txt}");
        assert!(txt.contains("/etc/shadow"), "{txt}");
        assert!(txt.contains('─') || txt.contains('│'), "edges:\n{txt}");
    }

    /// A node label, an edge label and a custom ramp are script-controlled, and every glyph is
    /// written with `Cell::set_symbol`, which filters nothing: adjacent cells would spell out the
    /// escape sequence on the wire. No interpreted char may reach a cell.
    #[test]
    fn an_escape_sequence_in_a_graph_never_reaches_a_cell() {
        let osc52 = "\u{1b}]52;c;ZWNobyBwd25lZA==\u{7}";
        let noise = CanvasLayer {
            source: CanvasSource::Noise {
                scale: 0.18,
                octaves: 3,
                ink: None,
            },
            alpha: 1.0,
        };
        let graph = CanvasLayer {
            source: CanvasSource::Graph {
                nodes: vec![
                    GraphNode {
                        id: "a".into(),
                        label: osc52.into(),
                        x: 0.2,
                        y: 0.5,
                        status: None,
                    },
                    GraphNode {
                        id: "b".into(),
                        label: "\u{9b}2J\u{202e}b\u{200b}".into(),
                        x: 0.8,
                        y: 0.5,
                        status: None,
                    },
                ],
                edges: vec![GraphEdge {
                    from: "a".into(),
                    to: "b".into(),
                    label: Some("\u{1b}[2J".into()),
                    color: None,
                }],
            },
            alpha: 1.0,
        };
        let layers = vec![noise, graph];
        let passes = vec![CanvasPass::Style {
            mode: "ramp".into(),
            ramp: Some("\u{1b}\u{7}\u{2066}".into()),
        }];
        let frame = evaluate_canvas(60, 8, 1, 0.0, &layers, &passes);
        let area = Rect::new(0, 0, 60, 8);
        let mut buf = Buffer::empty(area);
        present_frame_into(&frame, area, &mut buf);
        let mut drawn = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                drawn.push_str(buf[(x, y)].symbol());
            }
        }
        assert!(
            drawn.contains("52;c;ZWNobyBwd25lZA=="),
            "label kept:\n{drawn}"
        );
        assert!(
            frame.glyph.iter().any(|c| c.is_control()),
            "the test must put a raw control char in the frame for the sink to stop"
        );
        for text in [drawn, frame_to_text(&frame).replace('\n', "")] {
            let bad: Vec<char> = text.chars().filter(|c| cell_char(*c) != *c).collect();
            assert!(bad.is_empty(), "interpreted chars reached a cell: {bad:?}");
        }
    }
}
