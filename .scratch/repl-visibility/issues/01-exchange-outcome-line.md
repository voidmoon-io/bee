# Show how every exchange ended, in both front-ends

Status: done

## Problem

The inline REPL prints a dim footer after each exchange (`src/repl.rs:1846`), but it doesn't say
*why* the exchange ended. The TUI prints nothing at all: `tui::run_turn` never emits
`SessionEvent::Footer`, and `finish_exchange` (`src/tui/app.rs:219`) only changes the mascot's
mood. The comment at `src/tui/mod.rs:321` says the exchange "emits its trailing events
(footer/TurnDone)", which is no longer true.

So when a turn ends without text (issue 03) or is terminated (issue 02), the TUI shows nothing.

## Change

After every exchange, in both front-ends, emit one footer line that includes:

- the `ExchangeOutcome` variant (`Responded`, `Terminated(reason)`, error, cancelled, …)
- the last model turn's stop reason (needs issue 03 for streaming to be accurate)
- `output_tokens` and `reasoning_tokens` (`Usage` already carries both)
- whether any assistant text or tool result was rendered this exchange

Reuse `exchange_footer`; call it from `tui::run_turn` when the exchange returns. Fix the stale
comment. Non-`Responded` outcomes should use the error/warn role, not dim.

## Acceptance

- A mock-model test (`src/provider/mock_model.rs`) where the model returns empty text: both
  front-ends' output sinks receive a footer naming the outcome and `0` rendered text.
- A `Terminated` exchange shows the reason in the footer in the TUI.

## Comments

- 2026-11-04: Implemented on branch `feat/repl-visibility` (worktree `~/git/bee-vis`, uncommitted), together with issues 01–03. See that branch's diff for details.
- 2026-11-04: Merged in PR #52 (4a98ee3).
