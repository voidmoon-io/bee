# Lessons ledger: admitted by code, killed by code

Status: done

## Problem

What an episode learns about a target is lost when it ends. Keeping it as free text would make
things worse: a wrong lesson that never expires misleads every later run.

## Change

An append-only event log folded into a view, like the findings ledger (`src/findings.rs`).

- **Lesson**: `{id, scope, kind, text, check, admitted_at, last_proven_at, state}`.
  - `kind`: `fact` (how the target works), `recipe` (a setup that works), `tried` (an approach
    and why it failed), `primitive` (a proven capability).
  - `text`: one line, at most 240 chars.
  - `scope`: target identity (see PRD open question).
  - `check`: the repro report id that proved it, which carries its `reproduction::Plan`.
  - `state`: `alive` or `dead`, with the reason and the receipt that killed it.
- **Admission (code only).** `lesson_propose` is accepted only if the cited repro report's
  decision shows positives fired and controls did not. `tried` lessons may instead cite the repro
  report that showed the approach failing. No report, or a failed control → refused, with the
  reason.
- **Death (code only).**
  - `lesson_recheck(id)` re-runs the check's plan. A different decision → `dead`.
  - `lesson_contradict(id, receipt_id)` lets an agent report a contradiction. It only marks the
    lesson `suspect`; code then rechecks it. The agent can't kill a lesson by saying so.
- Storage next to the findings ledger, per project. Dead lessons stay in the log and are never
  injected.

## Acceptance

- Tests: a proposal citing a report with a firing control is refused; one with a clean report is
  admitted; a recheck whose positive no longer fires kills the lesson; `lesson_contradict` alone
  never changes `alive` to `dead`.
- Folding the log twice gives the same view; two writers lose nothing (reuse the findings
  ledger's storage tests).
- No tool lets the model set `state` directly.

## Comments

- 2026-12-02 (agent): PR https://github.com/voidmoon-io/bee/pull/84. Lessons ledger + lesson_propose/recheck/contradict; tests/lessons_ledger.rs 10/10; full `--features mcp,sec,astgrep-rust` suite green on bee-build (1292 passed).

- 2026-12-06: merged as PR #84.
