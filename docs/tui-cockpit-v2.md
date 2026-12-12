# TUI Cockpit v2

Status: **implemented.** Status rail, grouped turn cards (with inline expand, edit diffs, and
same-tool run collapsing), Smart Hybrid Dock (auto-split, tabbed overflow, zoom, pin/reorder,
persisted `ui.toml` layout, single-pane bottom sheet), fuzzy Command Palette with live theme
switching and meta-command parity, and focus/motion polish are all live. The design system in
[`design-system.md`](./design-system.md) continues to govern color, glyphs, sanitization, motion,
and the monochrome floor.

The goal: the TUI should read as **mission control for an agent run**, not a chat window with a
sidebar.

---

## The frame

```
┌ bee  model  ·  plan 4/9                         working 2 · 1.2/64 MiB ┐
│ turn 12 · 7 calls · 11 tools · 2 denied · 12.3k→678 tok · $0.0123 · ctx 41% · 2 live · 4m12s │
├───────────────────────────────────────────────┬───────────────────────┤
│ chat / turn cards                             │ dock                  │
│                                               │ ┌ dashboard ────────┐ │
│  ┌ turn 12 · 7 calls · 1.9s ────────────────┐ │ │ gauge  table  ... │ │
│  │ ✓ read_file src/tui/view.rs  41 lines    │ │ └───────────────────┘ │
│  │ ✓ search    "status rail" → 3 hits        │ │ ┌ trace ────────────┐ │
│  │ ✗ bash      cargo test → 1 failed        │ │ │ waterfall         │ │
│  └───────────────────────────────────────────┘ │ └───────────────────┘ │
│  assistant prose renders as markdown           │                       │
├───────────────────────────────────────────────┴───────────────────────┤
│ > multi-line input                                                     │
├────────────────────────────────────────────────────────────────────────┤
│ Enter send   Tab focus   ⌘K palette   ? help   q quit                  │
└────────────────────────────────────────────────────────────────────────┘
```

Regions are fixed: identity rail (1), telemetry rail (1), chat, dock, input, footer (1). The rail
does not move when a number gains a digit.

## Slices

### 1. Status rail — implemented

- Identity row: bee badge, model, plan summary, working/mood, durable size.
- Telemetry row: turn, model calls, tool calls, denials, tokens, spend, context %, live tool count,
  session age. Unpriced models say `unpriced`, never `$0`.
- Host-derived only. The agent cannot forge it and does not re-render it.
- Segments are dropped whole by priority on narrow terminals: `cached` and session age first, then
  the live count, then tools; `turn`, `ctx`, and spend are the last to go.
- `NO_COLOR` keeps every value as text.
- The same data is available to an agent dashboard through `telemetry(title).metric(name)`, which
  resolves at draw time and never sends values through the model.

### 2. Turn cards — implemented

- Each group of tool cards renders inside a derived vertical rail (`╭─ turn N · K calls · F failed`,
  `│`, `╰───`), computed from the cards so replacing a running card with its result never duplicates
  the group.
- Consecutive identical successful single-line calls (≥3) collapse (`✓ read_file ×4  #1..#4`).
- Successful `edit_file` / `write_file` cards render a compact inline `-`/`+` diff preview.
- Pressing `e` in Chat focus toggles inline detail expansion from `CallLedger`; `/show N` remains
  the full-transcript escape hatch.

### 3. Smart Hybrid Dock — implemented

- Left hairline separator (`│`, accented on focus), numbered tab strip (`1:tests` `2:trace`), and
  **auto-split stacking** at tight natural content height when ≤4 panels fit (zero empty voids).
- Automatically switches to tabbed mode on overflow (`1/12 · j/k`), or on operator zoom (`z`).
- Operator ownership: `P` pins/unpins (pinned panels show `◆`, sort first, and survive agent
  `clear_panels()`), `[`/`]` reorders, `a` inspects the active panel in chat, `1`–`9` / `h`/`l` /
  `j`/`k` switch tabs, and preferences persist in `~/.config/bee/ui.toml` + `.bee/ui.toml`.
- Single-pane (`p`) opens a **bottom sheet anchored directly above the input box** so the operator
  can inspect panels and keep typing without covering the input line.

### 4. Command palette — implemented

- `Ctrl+K` (or `:` in Chat/Dock focus) opens a fuzzy-scored action palette (`src/tui/palette.rs`).
- Covers live theme switching across all 10 built-in themes, dock controls (zoom, pin, inspect,
  clear, live telemetry, procedural cells demo), view toggles (verbosity, mouse capture, motion),
  yank, help, quit, and slash meta-commands (`/compact`, `/clear`, `/cost`, `/models`, `/status`).

### 5. Focus and motion — implemented

- Focus ring: Input → Chat → Dock (`Tab` cycles, `Esc` unwinds modals, header focus chip shows the
  active region, dock border highlights on focus).
- Sleek hairline scrollbar (`│` track + `┃` thumb), surface-banded header & footer with keycaps.
- Motion grammar stays strictly decoration; `BEE_NO_ANIMATION` silences all motion.

## Invariants (do not break)

- Colors come from `Role`, never a literal SGR/hex.
- Every signal survives `NO_COLOR` and a non-tty.
- One glyph vocabulary; new glyphs need a reason.
- Untrusted text is sanitized before styling.
- Fixed region order and fixed column order; chrome does not reflow between frames.
- The terminal is restored on quit, Ctrl-C, Ctrl-Z, and panic.
- A panel's content is also reachable on a narrow terminal.
- Motion is decoration: with motion off, the same content is on screen immediately.
