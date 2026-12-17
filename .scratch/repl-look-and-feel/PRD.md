# REPL look and feel: say what happened, render what was written

Status: in-progress (04, 05 done; 01, 02, 06, 07, 08 partial; 03 undecided)

Companion to `.scratch/repl-visibility/` (silent turns, activity tracker). That plan makes work
*visible*; this one makes it *legible*. Code references are as of `3f62481` (2026-11-04).

## Problem

1. **Tool calls are a lot of text and very little context.** Scrolling through Rust source going
   past doesn't tell you what the agent was doing, when, or why.
2. **Markdown is ignored.** The model writes markdown, but the inline REPL prints it raw (`#`,
   `**`, pipe tables). The TUI renders it, but only after the message finishes, and wide tables
   come out broken.

## What the code does today

### Tool calls

- **Plain path** (non-durable `run_exchange`): `▸ name {json args clipped to 100 chars}` dimmed,
  then the first 40 lines of the result in the success/error colour, then `… N more line(s)`
  (`src/repl/terminal.rs:304-336`, `MAX_RESULT_LINES = 40`). A `read_file` is 40 lines of source
  every time.
- **Grouped path** (durable sessions and codemode, `tool_event`): the inline override
  (`src/repl/terminal.rs:298-302`) prints **all** of `CallEvent::text()`
  (`src/repl/presentation.rs:63-107`). That includes the full arguments JSON, the **entire Python
  source** of a codemode script, the **entire result** with no line cap, the receipt id, and one
  `audit: {json}` line per kernel event. This is the most likely source of the walls of Rust
  scrolling past.
- Nothing says *why* a call was made. The model's prose before the calls is the only context, and
  it's separated from them by a screen of output.
- Calls have no duration, no per-turn grouping, and nothing that ties "turn 3" to what you see.
- Each tool knows its own args best, but the presentation is generic: the same JSON dump for
  `read_file`, `edit_file`, `bash`, `search`.

### Markdown

- **Inline REPL:** `assistant_delta` (`src/repl/terminal.rs:260`) sanitizes and greedily wraps at
  88 columns. That is all it does with markdown.
- **TUI:** `src/tui/markdown.rs` renders finished assistant messages through `tui-markdown`
  0.3.12 (syntect highlighting, `BeeStyleSheet` roles). That version *does* render tables with box
  borders, but:
  - **Wide tables break.** `wrap_line` (`src/tui/markdown.rs:~120`) word-wraps any row wider than
    the pane, which splits the box-drawing rows apart.
  - **Streaming prose is raw** until `AssistantEnd` (`src/tui/view.rs:580-590`), by design, to
    avoid an unclosed fence flickering.
- `tui-markdown` is gated behind the `tui` feature, so the inline REPL can't use it today.

## Goals

- Every tool call reads as **one line that says what it did**, with the detail one keystroke or
  command away rather than in the scrollback.
- You can see **why** a group of calls happened and **when**, without reading their output.
- Assistant prose is rendered markdown in **both** front-ends, **while streaming**, and tables fit
  the terminal.
- One renderer and one presentation model shared by both front-ends. Today they drift (see
  `repl-visibility` 07).

## Non-goals

- Changing what the model receives. Every change here is presentation; tool results given to the
  model stay byte-identical.
- A full pager or file browser.

## Target look (inline REPL)

```
❯ why does the TUI drop the footer?

  I'll trace where the exchange footer is emitted and check whether the TUI path calls it.

  ┌ turn 1 · 4 calls · 3.1s
  │ ✓ search      "exchange_footer" → 3 hits in 2 files              0.2s
  │ ✓ read_file   src/tui/mod.rs:300-340 (41 lines)                  0.0s
  │ ✓ read_file   src/repl.rs:1830-1860 (31 lines)                   0.0s
  │ ✗ bash        cargo test tui::footer → 1 failed                  2.9s
  │     test tui::footer_emitted ... FAILED
  │     assertion failed: events.contains(Footer)            (/show 4 for full output)
  └

  ## What's happening

  `tui::run_turn` never calls **`footer`**, so…

  ┌──────────────┬───────────┬─────────┐
  │ Front-end    │ Footer    │ Outcome │
  ├──────────────┼───────────┼─────────┤
  │ inline       │ yes       │ no      │
  │ TUI          │ no        │ no      │
  └──────────────┴───────────┴─────────┘
```

Successful calls are one line each. Errors and denials show a short preview. Full output is behind
`/show <n>`. The turn header gives the count and the time; the model's sentence before the group
gives the *why*.

## Plan

| # | Issue | Depends on |
|---|-------|------------|
| 01 | [Per-tool call summaries](issues/01-tool-summaries.md) | — |
| 02 | [Compact call cards, turn grouping, `/show`](issues/02-call-cards.md) | 01; running state from `repl-visibility` 04 |
| 03 | [Optional `description` on calls (the "why")](issues/03-call-intent.md) | 02 |
| 04 | [Shared markdown renderer, inline REPL included](issues/04-shared-markdown.md) | — |
| 05 | [Block-buffered streaming markdown](issues/05-streaming-markdown.md) | 04 |
| 06 | [Tables and code blocks that fit](issues/06-tables-and-code.md) | 04 |
| 07 | [Diffs for `edit_file` / `write_file`](issues/07-edit-diffs.md) | 02 |
| 08 | [Verbosity setting](issues/08-verbosity.md) | 02 |

Suggested order: **01 → 02** (biggest win for the scrolling problem), and **04 → 06 → 05** in
parallel. Then 07, 03, 08.

## Open questions

1. **Default verbosity.** Should successful calls be collapsed to one line by default? Recommended:
   yes, with `verbose` restoring today's output.
2. **Inline vs TUI first.** Which front-end do you actually live in? The plan shares the model, but
   rendering work lands in one first. Recommended: inline first, since it has no markdown at all.
3. **Ask the model for a `description`** on `bash`/`codemode` calls (issue 03)? It's cheap context,
   but it changes tool schemas, so it touches evals and costs a few tokens per call.
4. **Should `tui-markdown` (and syntect) leave the `tui` feature**, so an inline-only build gets
   markdown? This adds compile time and binary size to the minimal build.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Open questions: 1 decided (`Normal` default), 2 decided (inline REPL retired in `d219f03`), 4 decided (`tui-markdown` stays in the `tui` feature). 3 (`description` on calls) is still open.
