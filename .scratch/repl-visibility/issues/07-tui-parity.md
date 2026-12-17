# TUI parity with the inline REPL, and design-system fixes

Status: ready-for-agent (partial — see Comments 2026-12-11)

`docs/design-system.md` says the two front-ends stay in lock-step. They don't.

## Hard violations (documented rules)

- **Denial mark.** `src/tui/app.rs:771` picks `✗`/`✓` from `result.is_error` only and ignores
  `audit`, so a successful result with a denied kernel event shows `✓` with no `⚠ DENIED`. Breaks
  design-system Principle 2 and the Denial-line component. Inline gets it right
  (`src/repl/terminal.rs:340-345`) — share that logic.
- **Hardcoded SGR.** `src/repl/terminal.rs:74` `format!("\x1b[2m{text}\x1b[0m")` → resolve through
  `Role::Dim` (Principle 1).
- **Glyph literals.** `src/tui/app.rs:754` (`▸`), `:771` (`✗`/`✓`) duplicate `viz::glyph`; `⬢`
  (`src/tui/view.rs:194,755`) and `↳` (`src/repl.rs:479,1812`) are outside the vocabulary — add
  them to `viz::glyph` or replace them (Principle 3).
- **`bee-repl` naming** after ADR 0002: `src/repl.rs:1536` (`eprintln!("bee-repl: …")`), default
  save name `bee-repl-session.json` (`:451,:1728`), and `.scratch/TUI-RUNBOOK.md`, which builds
  `--bin bee-repl`.

## Parity gaps

- TUI has no slash commands except `/cancel` (`src/tui/mod.rs:401`); `/help`, `/save`, `/clear`,
  `/quit`, `/tools`, `/mcp`, `/skill` go to the model. Route TUI input through
  `parse_meta_command` (`src/repl.rs:425`).
- `--save` with `--tui` silently does nothing: `tui::run` returns `io::Result<()>`,
  `src/app/repl.rs:397` returns `None`, and the save branch at `:441` is skipped. Either return the
  transcript or print an error.
- Mid-turn input steers inline (`src/repl.rs:1812-1820`) but queues as the next turn in the
  non-durable TUI (`src/tui/mod.rs:342`). Pick one behaviour.
- Operator/consent lines emitted between turns are dropped (`src/tui/events/mod.rs:41`, `let _ =`
  on a receiver dropped after the turn, sink bound at `src/tui/mod.rs:264`). Bind the operator to a
  session-lifetime sink.
- `SessionEvent::Error` renders as `Role::System` with a plain `error: ` prefix
  (`src/tui/app.rs:807-811`) — use the error role.
- TUI input history isn't persisted (`src/tui/input.rs:11` vs the inline history file at
  `src/repl.rs:1291`).
- `print_banner` (`src/app/repl.rs:470`) prints just before the TUI enters the alternate screen,
  so it is never seen.
- Inline consent prompt is plain info text re-printed after each steering line
  (`src/repl/consent_input.rs:44-49`) and the prompt stays `bee> `. Give it a distinct styled
  prompt (e.g. `grant? [y/n]>`) in the accent role.

## Acceptance

- A TUI test feeding a denied audit event with a non-error result renders `⚠` and `DENIED`.
- `/help` and `/save` work in the TUI; `--save --tui` writes a transcript.
- `rg 'bee-repl' src .scratch/TUI-RUNBOOK.md` finds nothing.

## Comments

- 2026-11-04: TUI became the default front-end (PR #53), so this issue now matters more.
- 2026-12-11 (audit against main `6312f8f`): Landed: denial mark, shared slash router, `--save`, session-lifetime operator sink, error role, persisted history. Remaining: `bee-repl` still appears in `src/app/session.rs:3` and `.scratch/TUI-RUNBOOK.md`; glyph literals `↳` (`src/repl.rs:718`) and `▸ ` (`src/tui/palette.rs:350`, `src/tui/question.rs:248`) are outside `viz::glyph`; the banner still prints before the alternate screen.
