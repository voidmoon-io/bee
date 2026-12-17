# Tables and code blocks that fit

Status: ready-for-agent (partial — see Comments 2026-12-11)

## Problem

- `tui-markdown` 0.3.12 renders tables with box borders, but `wrap_line`
  (`src/tui/markdown.rs:~120`) word-wraps any line wider than the pane. A wide table's rows break
  mid-border and the grid falls apart.
- Long code lines get the same treatment.

## Change

**Tables.** Lay out tables ourselves, in the shared renderer from 04, rather than wrapping the
crate's pre-rendered rows. Either intercept table events, or post-process via `TableBuilder` if
the crate exposes enough.

1. Measure each column's natural width (display width, not chars).
2. If the table fits, render it as today.
3. If not, shrink the widest columns proportionally down to a minimum (~8), and **wrap text
   within cells**, so a row becomes several physical lines that keep the borders aligned.
4. If it still can't fit (too many columns), fall back to a **record layout**: one block per row,
   `header: value` lines, with a rule between records.
5. Respect alignment markers. Header row bold. Rule lines dim. Use a light border style
   (`─ │ ┼`), not heavy boxes, to match the design system's restraint.

**Code blocks.**

- Never word-wrap code. Truncate over-long lines with a dim `…` and a note
  (`(3 lines truncated at 100 cols)`). The full text stays available through `/show` (02) for tool
  output, and through copy in the TUI.
- Language label in a dim header line, and a subtle left gutter (`│`) so code reads as a block
  after the colours are stripped.

## Acceptance

- Snapshot tests at widths 40, 80 and 120 for a 3-column and an 8-column table, including CJK and
  emoji cells.
- The border columns line up on every physical line.
- A 200-column code line is truncated, not wrapped.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Layout and code truncation landed (`src/render/markdown.rs:1349-1500`, tests `:1970`, `:2067`). Remaining: the 8-column table is tested at widths 40 and 120 only; add width 80 and a border-alignment assertion for 8 columns.
