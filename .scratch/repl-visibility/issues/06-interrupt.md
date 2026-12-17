# Interrupt a turn without killing the session

Status: done (verified against main `6312f8f`, 2026-12-11)

## Problem

- TUI: Ctrl-C sets `should_quit`, even mid-turn and even in the consent modal, where it also
  answers Denied (`src/tui/app.rs:448,490`).
- Inline REPL: Ctrl-C mid-turn does nothing (`src/repl.rs:1828`).
- Inline, non-durable: typing `/cancel` mid-turn is sent to the model as steering text
  (`src/repl.rs:1820`).

## Change

In both front-ends:

- Esc, or the first Ctrl-C while a turn is running, cancels the turn: the in-flight model stream
  is dropped, the running tool call gets the existing timeout/kill path (process-group/cgroup kill,
  `src/tools/exec.rs:33-51`), and the exchange returns `Cancelled` with a visible line.
- A second Ctrl-C within ~1 s, or Ctrl-C while idle, quits.
- In the consent modal, Ctrl-C/Esc denies the request and does not quit.
- `/cancel` is intercepted mid-turn in every mode, never sent to the model.
- Update `HELP_TEXT` (`src/repl.rs:457`) and the TUI help overlay (`src/tui/view.rs:833`).

## Acceptance

- Mid-turn cancel during a `bash sleep 30` call kills the child (no orphan per
  `sandbox.check_cleanup`) and shows a cancelled line; the session remains usable.
- Ctrl-C in the consent modal leaves the TUI running.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Tests: `src/tui/app.rs:2286`, `:2378`, `:2414`; `tests/hardening.rs:108`. Inline-REPL items are moot since `d219f03`. No TUI end-to-end test of the child kill.
