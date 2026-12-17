# Diffs for `edit_file` / `write_file`

Status: ready-for-agent (partial — see Comments 2026-12-11)

## Problem

File edits are the calls you most want to eyeball, and today they show either the tool's text
result or nothing useful.

## Change

- `edit_file` (`src/fileops.rs`, renamed from `edit.rs` on this branch): the card shows `+a −r`.
  Errors and `verbose` mode also show a unified diff with ≤ 3 lines of context, capped at about 20
  lines, using the success/error roles for added/removed lines (no literal colours). `/show <n>`
  gives the full diff.
- `write_file`: a new file shows `new file · N lines`. An overwrite shows a diff summary computed
  against the prior content, if the tool has it. Never read the file again just to display it.
- The diff is built from data the tool already has. If computing it needs the old content, the tool
  returns it in a display-only field that is **not** sent to the model.

## Acceptance

- Snapshot test of a 2-hunk edit at default and verbose verbosity.
- The model-visible `ToolResult.content` is unchanged.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Landed: display-only `ToolResult.diff`, worker-side unified diff, `+a −r` on the card. Remaining: the card preview is rebuilt from call args in Normal mode instead of showing `result.diff` on errors and in verbose; `/show` prints `result.content` without the diff; `new file · N lines` wording; a card-rendering test of a two-hunk edit at default and verbose.
