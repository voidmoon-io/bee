# REPL visibility: no silent turns, no invisible work

Status: in-progress (05, 06 done; 07, 08 partial; 04 needs a design call)

Source: read-only review of the REPL/TUI on `feat/edit-file-and-skill-budget` @ `3f62481`
(2026-11-04). Line references are as of that commit. Nothing here has been reproduced live yet —
every finding comes from reading code; the ones marked *verified* were re-read after the review.

## Problem

Most effort so far has gone into headless agent runs. In the interactive REPL (inline and `--tui`),
two things make the harness feel broken:

1. **Swallowed turns.** The user submits input; the turn ends with no reply text, no error, and no
   sign of what happened.
2. **Invisible work.** While a tool runs — a `cargo build` through `bash`, a scanner, a codemode
   batch — nothing on screen says so. No spinner, no elapsed time, no output. The same is true of
   compaction, hooks, MCP refresh and waiting on the escalation lock. A long build is
   indistinguishable from a hang.

A third, smaller request rides along: let the agent (or the operator) ask Codex or Claude Code for
a third opinion.

## Findings

### Swallowed turns (ranked by likelihood)

| # | Finding | Where | Issue |
|---|---------|-------|-------|
| 1 | Reasoning-only / empty reply counts as `Responded`; reasoning stream items dropped; streaming stop reason always `EndTurn` (verified) | `src/provider/rig_model.rs:162,178`, `src/repl.rs:862`, `src/repl.rs:530` | [03](issues/03-empty-reply-and-stop-reason.md) |
| 2 | `terminate!` returns `Terminated(reason)` without printing anything (verified) | `src/repl.rs:626`; reached from `:645,:660,:702,:949`, `src/call.rs:278,312,364` | [02](issues/02-terminate-reports-error.md) |
| 3 | TUI never emits an exchange footer, so it never shows how a turn ended (verified) | `src/tui/mod.rs:321` (stale comment), `src/tui/app.rs:219` | [01](issues/01-exchange-outcome-line.md) |
| 4 | Inline REPL: no feedback before the spinner — MCP refresh, `BeforeModelCall` hooks, compaction (up to 120 s) | `src/repl.rs:725,780` | [04](issues/04-activity-tracker.md) |
| 5 | No idle timeout on the model stream; working indicator clears on first event, so a stalled stream looks finished | `src/repl.rs:494-535` | [05](issues/05-stream-idle-timeout.md) |
| 6 | TUI drops operator/consent lines emitted between turns (`let _ =` on a dropped receiver) | `src/tui/events/mod.rs:41`, `src/tui/mod.rs:264` | [07](issues/07-tui-parity.md) |

### Invisible work (verified)

- `busy_start` fires only when the model call is dispatched (`src/repl.rs:780`) and stops on the
  first stream event. The tool loop (`src/repl.rs:896-970`) runs every call **sequentially** with
  only a `▸ name args` line before and a one-line result after.
- `exec::drain` (`src/tools/exec.rs:117`) buffers child stdout/stderr into a `Vec` until exit. No
  output reaches the screen while a build runs.
- No elapsed time is shown for any tool call. The per-call timeout (`tool_timeout_secs`,
  `src/call.rs:47`) is the only bound, and the user can't see how close a call is to it.
- `CallOutcome::Running` already exists (`src/repl/presentation.rs:46`) but only the durable
  driver emits it (`src/session/driver/presentation.rs:31`).

See [04](issues/04-activity-tracker.md) for the proposed design.

### REPL polish and front-end drift

- **Interrupt.** TUI Ctrl-C quits the session, even from the consent modal (verified,
  `src/tui/app.rs:448`). Inline Ctrl-C mid-turn does nothing; inline non-durable `/cancel` becomes
  steering text. → [06](issues/06-interrupt.md)
- **TUI denial mark.** A result with a denied kernel event shows `✓` with no `⚠ DENIED` (verified,
  `src/tui/app.rs:771`), against design-system Principle 2. The inline REPL gets it right
  (`src/repl/terminal.rs:340`). → [07](issues/07-tui-parity.md)
- **TUI has no slash commands** except `/cancel`; `/help`, `/save`, `/clear`, `/quit` go to the
  model. `--save` with `--tui` silently saves nothing. Mid-turn input steers inline but queues in
  the TUI. → [07](issues/07-tui-parity.md)
- **Standards drift:** hardcoded SGR at `src/repl/terminal.rs:74`; glyph literals outside
  `viz::glyph` (`src/tui/app.rs:754,771`, `⬢` in `view.rs`, `↳` in `repl.rs`); `bee-repl` naming
  left over after ADR 0002 (`src/repl.rs:1536`, default save name, `.scratch/TUI-RUNBOOK.md`).
  → [07](issues/07-tui-parity.md)
- **Structural smells (judgement calls, not issues yet):** `run_exchange` is ~500 lines
  (`src/repl.rs:588-1104`); `build_transcript` takes the same 8-argument clump three times
  (`:1537,:1729,:1878`) and wants a `SessionLedger`; `"denied"` string compares in four places; 32
  `#[cfg(feature = "durable-sessions")]` sites in `repl.rs`; `ReplConfig` mixes engine and display
  settings; the TUI re-builds session setup instead of sharing it with `run_repl`
  (`src/tui/mod.rs:67-75`). The activity tracker in 04 is a natural moment to extract a shared
  session core.

### Third opinion

Recommended: a native `consult` tool that shells out to `codex exec --json` / `claude -p
--output-format stream-json` in read-only mode, spawned inside bee's scope, operator-enabled only,
consent per call. → [08](issues/08-consult-tool.md)

## Order of work

1. [01](issues/01-exchange-outcome-line.md), [02](issues/02-terminate-reports-error.md),
   [03](issues/03-empty-reply-and-stop-reason.md) — small, and together they make every silent
   turn say why. Do these first; they double as the diagnostic.
2. [04](issues/04-activity-tracker.md) — the background-work view. Larger; needs a design pass.
3. [05](issues/05-stream-idle-timeout.md), [06](issues/06-interrupt.md) — once activities exist,
   a stalled stream and a cancel both have somewhere to show up.
4. [07](issues/07-tui-parity.md) — parity and standards cleanup.
5. [08](issues/08-consult-tool.md) — independent; can run in parallel.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Still undecided: whether the live output tail shows by default or only in `/jobs` (neither exists in the TUI).
