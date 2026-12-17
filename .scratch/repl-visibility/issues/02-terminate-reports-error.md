# `terminate!` must tell the user why

Status: done

## Problem

`terminate!` in `run_exchange` (`src/repl.rs:626`) returns `ExchangeOutcome::Terminated(reason)`
without calling `output.error`. Paths that reach it:

- escalation init failure (`:645`)
- turn-counter overflow (`:660`)
- `BeforeModelCall` hook error or timeout from `lifecycle_step` (`:702`)
- a tool call ending terminated, or `sandbox.check_cleanup()` failing (`:949`) — call-level causes
  are escalation `Err` (`src/call.rs:278,312`) and an `AfterToolResult` hook error (`:364`)

The visible symptom for the tool case: `▸ tool …` appears, then no result line, no error, and the
turn is over. The only exception today is the `turn_start` scope-narrowing error (`:684`), which
`report_turn_start` prints.

## Change

Have `terminate!` call `output.error(&reason)` before returning, in the error role. For the tool
case, also emit the tool result line (or an "unresolved" line) so the `▸` call isn't left dangling.
Check the durable driver for the same pattern.

## Acceptance

- Test: a `BeforeModelCall` hook that errors produces an `error` callback containing the hook
  failure.
- Test: an `AfterToolResult` hook that errors produces both a closing line for the tool call and an
  error.

## Comments

- 2026-11-04: Implemented on branch `feat/repl-visibility` (worktree `~/git/bee-vis`, uncommitted), together with issues 01–03. See that branch's diff for details.
- The durable driver already reports its errors through `output.error`. It does not carry `last_stop`/`reasoning_chars` (they are `None`/`0` there).
- 2026-11-04: Merged in PR #52 (4a98ee3).
