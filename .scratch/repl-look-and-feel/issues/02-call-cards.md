# Compact call cards, turn grouping, `/show`

Status: ready-for-agent (partial — see Comments 2026-12-11)

Needs a decision on default verbosity (PRD open question 1) before an agent picks it up.

## Problem

- The plain path dumps 40 result lines per call; the grouped path (`tool_event`,
  `src/repl/terminal.rs:298-302`) dumps everything: full args, full codemode Python, the uncapped
  result, and audit JSON.
- There is no turn structure, no durations, and no way to get the detail back once it's been
  collapsed.

## Change

1. **One presentation for both paths.** Route the plain path through `tool_event`, or make
   `tool_call`/`tool_result` build a `CallEvent`, so there is one renderer and the inline override
   stops dumping `CallEvent::text()`. Keep `text()` as the full-detail form behind `/show`.
2. **Call card** = status glyph, tool name (fixed width), summary target, summary result, duration.
   - Success: one line.
   - Error or denial: one line plus `preview` (≤ 5 lines). Denials keep `⚠ DENIED` (design-system
     Principle 2).
   - Running: the activity line from `repl-visibility` 04 occupies the card's row and is replaced
     in place on completion.
3. **Turn group.** Cards for one model turn sit under a header `turn N · K calls · T`, drawn with
   the group glyphs. Codemode nested calls indent under their script (`CallContext.depth` and
   `parent` already exist in `src/repl/presentation.rs`).
4. **Collapse runs.** Three or more consecutive successful calls of the same tool collapse into
   `✓ read_file ×5  src/a.rs, src/b.rs, … (+2)`.
5. **Numbered detail.** Each card gets a short session-scoped number. `/show <n>` prints the full
   `CallEvent::text()` (args, full output, receipt, audit). `/show` with no argument shows the last
   call. In the TUI, Enter on a focused card expands it in place.
6. **Audit lines** render as one human line per denial (`⚠ DENIED write /etc/passwd`), never raw
   JSON, except under `/show`.

## Acceptance

- A session with a codemode batch reading five files produces ≤ 8 lines of call output by default.
- `/show <n>` reproduces today's full `CallEvent::text()` byte-for-byte.
- Denied audit events are visible in the collapsed view.
- Both front-ends render from the same `CallEvent` and summary.

## Comments

- 2026-12-11 (audit against main `6312f8f`): The blocking decision is made: default verbosity is `Normal` (`src/repl/presentation.rs:146`). All acceptance criteria are met (`render_call_card`, `/show`, tests at `presentation.rs:1152-1244`). Remaining: turn duration in the header; the target list on collapsed runs (today `×N #a..#b`); per-card focus and expand (`e` toggles the latest card only); ticking elapsed on a running card (needs repl-visibility 04).
