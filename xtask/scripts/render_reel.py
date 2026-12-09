#!/usr/bin/env python3
"""Rasterize a `BEER` frame dump from `cargo xtask viz-reel` into a crisp animated GIF.

Draws block elements, sparklines, box-drawing borders, braille charts/spinners, and Bee's
signature glyphs as exact pixel-aligned primitives so the 24x24 half-block bee sprite,
panel borders, and charts render with zero gaps or font-fallback tofu.
"""

from __future__ import annotations

import argparse
import math
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

# Catppuccin Mocha window & terminal colors
OUTER_BG = (0x11, 0x11, 0x1B)       # Crust
TERM_BG = (0x1E, 0x1E, 0x2E)        # Base
TITLE_BG = (0x18, 0x18, 0x25)       # Mantle
BORDER_COL = (0x31, 0x32, 0x44)     # Surface0
DEFAULT_FG = (0xCD, 0xD6, 0xF4)     # Text
SUBTEXT = (0xA6, 0xAD, 0xC8)        # Subtext0
HONEY = (0xE5, 0xA1, 0x00)          # Bee honey brand accent
HONEY_BG = (0x2D, 0x26, 0x1B)       # Subtle warm pill bg
DOT_RED = (0xF3, 0x8B, 0xA8)
DOT_YELLOW = (0xF9, 0xE2, 0xAF)
DOT_GREEN = (0xA6, 0xE3, 0xA1)

# Cell geometry (crisp 1:2 aspect ratio -> 24x24 half-block bee sprite is perfectly square!)
CELL_W = 8
CELL_H = 16
FONT_SIZE = 13

OUTER_PAD = 12
INNER_PAD_X = 12
INNER_PAD_Y = 8
TITLEBAR_H = 34
RADIUS = 10

LOWER_BLOCKS = {
    "▁": 1, "▂": 2, "▃": 3, "▄": 4, "▅": 5, "▆": 6, "▇": 7, "█": 8,
}
LEFT_BLOCKS = {
    "▏": 1, "▎": 2, "▍": 3, "▌": 4, "▋": 5, "▊": 6, "▉": 7,
}

# Box-drawing connectivity: (up, right, down, left, heavy)
BOX_CHARS: dict[str, tuple[bool, bool, bool, bool, bool]] = {
    "─": (False, True, False, True, False),
    "━": (False, True, False, True, True),
    "│": (True, False, True, False, False),
    "┃": (True, False, True, False, True),
    "┌": (False, True, True, False, False),
    "╭": (False, True, True, False, False),
    "┏": (False, True, True, False, True),
    "┐": (False, False, True, True, False),
    "╮": (False, False, True, True, False),
    "┓": (False, False, True, True, True),
    "└": (True, True, False, False, False),
    "╰": (True, True, False, False, False),
    "┗": (True, True, False, False, True),
    "┘": (True, False, False, True, False),
    "╯": (True, False, False, True, False),
    "┛": (True, False, False, True, True),
    "├": (True, True, True, False, False),
    "┣": (True, True, True, False, True),
    "┤": (True, False, True, True, False),
    "┫": (True, False, True, True, True),
    "┬": (False, True, True, True, False),
    "┳": (False, True, True, True, True),
    "┴": (True, True, False, True, False),
    "┻": (True, True, False, True, True),
    "┼": (True, True, True, True, False),
    "╋": (True, True, True, True, True),
    "╴": (False, False, False, True, False),
    "╶": (False, True, False, False, False),
    "╵": (True, False, False, False, False),
    "╷": (False, False, True, False, False),
}


def find_font(candidates: list[str], size: int) -> ImageFont.FreeTypeFont:
    for path in candidates:
        if os.path.isfile(path):
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def load_fonts(repo_root: Path):
    bundled = str(repo_root / "xtask/viz-web/assets/DejaVuSansMono.ttf")
    regular = find_font(
        [
            bundled,
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        ],
        FONT_SIZE,
    )
    bold = find_font(
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansMono-Bold.ttf",
            bundled,
        ],
        FONT_SIZE,
    )
    ui_font = find_font(
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            bundled,
        ],
        12,
    )
    ui_sub = find_font(
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            bundled,
        ],
        11,
    )
    sym_font = find_font(
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            bundled,
        ],
        FONT_SIZE,
    )
    return regular, bold, ui_font, ui_sub, sym_font


def dim_color(rgb: tuple[int, int, int], bg: tuple[int, int, int]) -> tuple[int, int, int]:
    return (
        int(rgb[0] * 0.6 + bg[0] * 0.4),
        int(rgb[1] * 0.6 + bg[1] * 0.4),
        int(rgb[2] * 0.6 + bg[2] * 0.4),
    )


def blend(fg: tuple[int, int, int], bg: tuple[int, int, int], alpha: float) -> tuple[int, int, int]:
    return (
        int(fg[0] * alpha + bg[0] * (1.0 - alpha)),
        int(fg[1] * alpha + bg[1] * (1.0 - alpha)),
        int(fg[2] * alpha + bg[2] * (1.0 - alpha)),
    )


def draw_vector_glyph(
    draw: ImageDraw.ImageDraw,
    sym: str,
    x: int,
    y: int,
    fg: tuple[int, int, int],
    bg: tuple[int, int, int],
) -> bool:
    """Draw exact pixel-aligned primitives for block/box/braille/bee glyphs. Returns True if handled."""
    w, h = CELL_W, CELL_H
    x2, y2 = x + w - 1, y + h - 1

    # Half blocks (24x24 bee sprite uses these heavily!)
    if sym == "▀":
        draw.rectangle([x, y, x2, y + h // 2 - 1], fill=fg)
        return True
    if sym == "▄":
        draw.rectangle([x, y + h // 2, x2, y2], fill=fg)
        return True
    if sym == "█":
        draw.rectangle([x, y, x2, y2], fill=fg)
        return True
    if sym == "▐":
        draw.rectangle([x + w // 2, y, x2, y2], fill=fg)
        return True
    if sym == "░":
        draw.rectangle([x, y, x2, y2], fill=blend(fg, bg, 0.25))
        return True
    if sym == "▒":
        draw.rectangle([x, y, x2, y2], fill=blend(fg, bg, 0.50))
        return True
    if sym == "▓":
        draw.rectangle([x, y, x2, y2], fill=blend(fg, bg, 0.75))
        return True

    # Lower eighth blocks (sparklines, bar charts)
    if sym in LOWER_BLOCKS:
        eighths = LOWER_BLOCKS[sym]
        bh = max(1, (h * eighths) // 8)
        draw.rectangle([x, y + h - bh, x2, y2], fill=fg)
        return True

    # Left eighth blocks (gauges)
    if sym in LEFT_BLOCKS:
        eighths = LEFT_BLOCKS[sym]
        bw = max(1, (w * eighths) // 8)
        draw.rectangle([x, y, x + bw - 1, y2], fill=fg)
        return True

    # Box-drawing lines (seamless joins)
    if sym in BOX_CHARS:
        up, right, down, left, heavy = BOX_CHARS[sym]
        cx = x + w // 2
        cy = y + h // 2
        thick = 2 if heavy else 1
        half = thick // 2
        draw.rectangle([cx - half, cy - half, cx + (thick - 1 - half), cy + (thick - 1 - half)], fill=fg)
        if up:
            draw.rectangle([cx - half, y, cx + (thick - 1 - half), cy], fill=fg)
        if down:
            draw.rectangle([cx - half, cy, cx + (thick - 1 - half), y2], fill=fg)
        if left:
            draw.rectangle([x, cy - half, cx, cy + (thick - 1 - half)], fill=fg)
        if right:
            draw.rectangle([cx, cy - half, x2, cy + (thick - 1 - half)], fill=fg)
        return True

    # Double horizontal / vertical
    if sym == "═":
        cy = y + h // 2
        draw.rectangle([x, cy - 2, x2, cy - 2], fill=fg)
        draw.rectangle([x, cy + 1, x2, cy + 1], fill=fg)
        return True
    if sym == "║":
        cx = x + w // 2
        draw.rectangle([cx - 2, y, cx - 2, y2], fill=fg)
        draw.rectangle([cx + 1, y, cx + 1, y2], fill=fg)
        return True

    # Braille patterns (U+2800..U+28FF) — line charts & spinners
    if len(sym) == 1:
        cp = ord(sym)
        if 0x2800 <= cp <= 0x28FF:
            bits = cp - 0x2800
            if bits == 0:
                return True
            # Standard 2x4 braille dot map:
            # col 0: bits 0,1,2,6  |  col 1: bits 3,4,5,7
            dot_coords = [
                (0, 0, 0),
                (1, 0, 1),
                (2, 0, 2),
                (3, 1, 0),
                (4, 1, 1),
                (5, 1, 2),
                (6, 0, 3),
                (7, 1, 3),
            ]
            for bit_idx, col, row in dot_coords:
                if bits & (1 << bit_idx):
                    dx = x + 1 + col * 4
                    dy = y + 1 + row * 4
                    draw.rectangle([dx, dy, dx + 1, dy + 1], fill=fg)
            return True

    # Bee signature geometric glyphs
    if sym == "⬡":
        cx = x + w / 2.0
        cy = y + h / 2.0 + 0.5
        r = 3.6
        pts = [
            (cx + r * math.cos(math.radians(60 * i - 30)), cy + r * math.sin(math.radians(60 * i - 30)))
            for i in range(6)
        ]
        draw.polygon(pts, outline=fg)
        return True
    if sym == "●":
        cx = x + w // 2
        cy = y + h // 2
        draw.ellipse([cx - 2, cy - 2, cx + 2, cy + 2], fill=fg)
        return True
    if sym == "○":
        cx = x + w // 2
        cy = y + h // 2
        draw.ellipse([cx - 2, cy - 2, cx + 2, cy + 2], outline=fg)
        return True
    if sym == "▸":
        cx = x + w // 2
        cy = y + h // 2
        draw.polygon([(cx - 2, cy - 3), (cx + 2, cy), (cx - 2, cy + 3)], fill=fg)
        return True

    return False


def read_frames(path: Path):
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic != b"BEER":
            raise ValueError(f"invalid magic {magic!r} in {path}")
        (version, cols, rows, fps) = struct.unpack("<BHHH", f.read(7))
        if version != 1:
            raise ValueError(f"unsupported BEER version {version}")

        frames = []
        total_cells = cols * rows
        while True:
            tag = f.read(1)
            if not tag or tag == b"\x00":
                break
            if tag != b"\x01":
                raise ValueError(f"unexpected frame tag {tag!r}")
            (label_len,) = struct.unpack("<H", f.read(2))
            label = f.read(label_len).decode("utf-8", errors="replace")
            cells = []
            for _ in range(total_cells):
                flags, fr, fg, fb, br, bg, bb, sym_len = struct.unpack("<BBBBBBBB", f.read(8))
                sym = f.read(sym_len).decode("utf-8", errors="replace")
                cells.append((flags, (fr, fg, fb), (br, bg, bb), sym))
            frames.append((label, cells))
        return cols, rows, fps, frames


def render_frame(
    cols: int,
    rows: int,
    label: str,
    cells: list,
    frame_idx: int,
    total_frames: int,
    fonts,
) -> Image.Image:
    regular, bold, ui_font, ui_sub, sym_font = fonts

    term_w = cols * CELL_W
    term_h = rows * CELL_H
    win_w = term_w + INNER_PAD_X * 2
    win_h = TITLEBAR_H + term_h + INNER_PAD_Y * 2
    img_w = win_w + OUTER_PAD * 2
    img_h = win_h + OUTER_PAD * 2

    img = Image.new("RGB", (img_w, img_h), OUTER_BG)
    draw = ImageDraw.Draw(img)

    wx0, wy0 = OUTER_PAD, OUTER_PAD
    wx1, wy1 = wx0 + win_w - 1, wy0 + win_h - 1

    # Window container + subtle border
    draw.rounded_rectangle([wx0, wy0, wx1, wy1], radius=RADIUS, fill=TERM_BG, outline=BORDER_COL, width=1)

    # Titlebar background
    draw.rounded_rectangle(
        [wx0 + 1, wy0 + 1, wx1 - 1, wy0 + TITLEBAR_H],
        radius=RADIUS - 1,
        fill=TITLE_BG,
    )
    draw.rectangle([wx0 + 1, wy0 + TITLEBAR_H - RADIUS, wx1 - 1, wy0 + TITLEBAR_H], fill=TITLE_BG)
    draw.line([wx0 + 1, wy0 + TITLEBAR_H, wx1 - 1, wy0 + TITLEBAR_H], fill=BORDER_COL, width=1)

    # Traffic lights
    dot_y = wy0 + TITLEBAR_H // 2
    for i, col in enumerate((DOT_RED, DOT_YELLOW, DOT_GREEN)):
        dx = wx0 + 18 + i * 18
        draw.ellipse([dx - 5, dot_y - 5, dx + 5, dot_y + 5], fill=col)

    # Centered title
    title_text = "bee repl  ·  eBPF-LSM enforce  ·  catppuccin-mocha"
    tb = draw.textbbox((0, 0), title_text, font=ui_font)
    tw = tb[2] - tb[0]
    th = tb[3] - tb[1]
    title_x = wx0 + 82
    title_y = wy0 + (TITLEBAR_H - th) // 2 - 1
    # Small honey hexagon badge before title
    hx, hy = title_x - 10, wy0 + TITLEBAR_H // 2
    hex_pts = [
        (hx + 5 * math.cos(math.radians(60 * i - 30)), hy + 5 * math.sin(math.radians(60 * i - 30)))
        for i in range(6)
    ]
    draw.polygon(hex_pts, outline=HONEY, fill=HONEY_BG)
    draw.text((title_x + 2, title_y), title_text, fill=SUBTEXT, font=ui_font)

    # Beat pill on right side of titlebar
    if label:
        lb = draw.textbbox((0, 0), label, font=ui_sub)
        lw = lb[2] - lb[0]
        lh = lb[3] - lb[1]
        pill_pad_x = 10
        pill_w = lw + pill_pad_x * 2
        px1 = wx1 - 12
        px0 = px1 - pill_w
        py0 = wy0 + 6
        py1 = wy0 + TITLEBAR_H - 6
        if px0 > title_x + tw + 16:
            draw.rounded_rectangle([px0, py0, px1, py1], radius=6, fill=HONEY_BG, outline=HONEY, width=1)
            draw.text((px0 + pill_pad_x, wy0 + (TITLEBAR_H - lh) // 2 - 1), label, fill=HONEY, font=ui_sub)

    # Progress hairline along bottom of titlebar
    progress = (frame_idx + 1) / max(1, total_frames)
    prog_x1 = wx0 + 1 + int((win_w - 2) * progress)
    draw.line([wx0 + 1, wy0 + TITLEBAR_H, prog_x1, wy0 + TITLEBAR_H], fill=HONEY, width=2)

    # Terminal cells
    origin_x = wx0 + INNER_PAD_X
    origin_y = wy0 + TITLEBAR_H + INNER_PAD_Y

    for idx, (flags, fg_rgb, bg_rgb, sym) in enumerate(cells):
        row = idx // cols
        col = idx % cols
        cx = origin_x + col * CELL_W
        cy = origin_y + row * CELL_H

        fg_set = bool(flags & (1 << 0))
        bg_set = bool(flags & (1 << 1))
        is_bold = bool(flags & (1 << 2))
        is_dim = bool(flags & (1 << 3))
        is_underline = bool(flags & (1 << 5))

        bg = bg_rgb if bg_set else TERM_BG
        fg = fg_rgb if fg_set else DEFAULT_FG
        if is_dim:
            fg = dim_color(fg, bg)

        if bg_set:
            draw.rectangle([cx, cy, cx + CELL_W - 1, cy + CELL_H - 1], fill=bg)

        if sym and sym != " ":
            if not draw_vector_glyph(draw, sym, cx, cy, fg, bg):
                font = bold if is_bold else regular
                # Non-ASCII symbols outside Latin/punctuation fall back to DejaVuSans
                if len(sym) == 1 and ord(sym) > 0x2500:
                    font = sym_font
                draw.text((cx, cy + 1), sym, fill=fg, font=font)

        if is_underline:
            draw.line([cx, cy + CELL_H - 2, cx + CELL_W - 1, cy + CELL_H - 2], fill=fg, width=1)

    return img


def encode_gif(frames_dir: Path, output_gif: Path, fps: int):
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg not found on PATH")
    output_gif.parent.mkdir(parents=True, exist_ok=True)
    palette = frames_dir / "palette.png"

    pattern = str(frames_dir / "frame_%04d.png")
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-v", "error",
            "-framerate", str(fps),
            "-i", pattern,
            "-vf", "palettegen=max_colors=192:stats_mode=diff",
            str(palette),
        ],
        check=True,
    )
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-v", "error",
            "-framerate", str(fps),
            "-i", pattern,
            "-i", str(palette),
            "-lavfi", "paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle",
            "-loop", "0",
            str(output_gif),
        ],
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description="Rasterize BEER TUI frames into an animated GIF")
    parser.add_argument("--input", required=True, type=Path, help="Path to frames.bin")
    parser.add_argument("--output", required=True, type=Path, help="Output GIF path")
    parser.add_argument("--previews", type=Path, default=None, help="Optional dir to save keyframe PNGs")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    fonts = load_fonts(repo_root)
    cols, rows, fps, frames = read_frames(args.input)
    print(f"rasterizing {len(frames)} frames ({cols}x{rows} @ {fps}fps)...")

    if args.previews:
        args.previews.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="bee-reel-") as tmp:
        tmp_path = Path(tmp)
        seen_labels: dict[str, int] = {}
        for i, (label, cells) in enumerate(frames):
            img = render_frame(cols, rows, label, cells, i, len(frames), fonts)
            out_png = tmp_path / f"frame_{i:04d}.png"
            img.save(out_png)
            if args.previews:
                seen_labels[label] = seen_labels.get(label, 0) + 1
                # Capture near the end of each beat for visual inspection
                is_beat_end = (i == len(frames) - 1) or (frames[i + 1][0] != label)
                if is_beat_end:
                    beat_idx = len(seen_labels)
                    img.save(args.previews / f"beat_{beat_idx}.png")
        encode_gif(tmp_path, args.output, fps)

    size_kb = args.output.stat().st_size / 1024.0
    print(f"wrote {args.output} ({size_kb:.1f} KiB)")


if __name__ == "__main__":
    main()
