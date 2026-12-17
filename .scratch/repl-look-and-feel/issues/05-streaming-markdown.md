# Block-buffered streaming markdown

Status: done (verified against main `6312f8f`, 2026-12-11)

## Problem

- The TUI shows raw markdown until `AssistantEnd` (`src/tui/view.rs:580-590`), so the formatting
  only appears once the reply is finished.
- The inline REPL can't re-render after the fact: lines that have scrolled off can't be reclaimed.

## Change

Render markdown **block by block** as it streams:

- Buffer deltas. When a top-level block is complete, render and emit it. A block is complete when:
  - a paragraph is followed by a blank line;
  - a heading line ends;
  - a list ends at a blank line followed by non-list text;
  - a fenced code block's closing fence arrives;
  - a table hits a non-table line.
- While a block is open, show it raw and dim (inline: on a reclaimable tail via `reclaim_prefix`;
  TUI: as the open message's last block). On completion, replace it with the rendered form.
- The open-block buffer has a size cap. If a code fence never closes, flush it as raw at
  `AssistantEnd`.
- A finished message is rendered from the full source once (as today in the TUI), so the final
  result never depends on how the stream happened to be chunked.

## Acceptance

- Feeding the same markdown in 1-byte, 7-byte and whole-message chunks yields identical final
  output.
- An unclosed fence at end of stream renders as raw text, not swallowed.
- In the inline REPL, no rendered line is ever re-emitted once it has scrolled.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `StreamMarkdown` (`src/render/markdown.rs:1723`), chunking test `:2416`, unclosed fence `:2465`. The inline-REPL criterion is moot since `d219f03`.
