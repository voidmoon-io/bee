# Shared markdown renderer, inline REPL included

Status: done (verified against main `6312f8f`, 2026-12-11)

## Problem

- The inline REPL prints assistant markdown raw (`src/repl/terminal.rs:260-296`).
- The TUI renders it via `src/tui/markdown.rs` (`tui-markdown` 0.3.12, syntect, `BeeStyleSheet`),
  but that module and the crate are gated behind the `tui` feature.

## Change

1. Move the parse-and-style half of `src/tui/markdown.rs` to a front-end-neutral module (e.g.
   `src/render/markdown.rs`) that produces styled lines: a span list with semantic `Role`s and
   modifiers. The ratatui `Line` conversion stays in `src/tui`.
2. Add an ANSI writer for those lines on the inline side. Resolve roles through the existing
   theme/`Role` path (`viz::theme`); `NO_COLOR` degrades exactly as it does today
   (`strip_colors`).
3. Move `tui-markdown` (and `highlight-code`) to a feature the inline REPL can use. Decide whether
   that is on by default (PRD open question 4).
4. Width: use the terminal width, capped at a readable maximum (~100). That replaces the fixed
   `WRAP_WIDTH = 88`.
5. Sanitize before parsing (`safe_block`), as today. Links render as text plus a dim URL. No OSC 8
   hyperlinks unless explicitly enabled, since they're an escape-sequence surface.

## Acceptance

- Snapshot tests: headings, emphasis, lists, inline code, fenced code, links, and a table each
  render identically (modulo encoding) through the TUI and inline paths.
- `NO_COLOR=1` output has no colour SGR but keeps bold and italics.
- An escape sequence inside markdown text is still defanged.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `src/render/markdown.rs` is the shared renderer; acceptance tests at `:2102`, `:2125`, `:2480`. The inline REPL was retired in `d219f03`, so the ~100-column cap that replaced its `WRAP_WIDTH` no longer applies.
