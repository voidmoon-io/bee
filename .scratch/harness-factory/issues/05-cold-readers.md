# Cold readers for reports

Status: done (code); wiring and live run outstanding

## Problem

A reviewer that reads the writer's instructions becomes a second writer. Delegation already
starts each agent with only its own instructions and no skills (`src/delegate.rs:533,543`), but
no reviewer agents exist, and the writer can still paste its own instructions into the `task`
prompt.

## Change

- Three agent definitions shipped under `/skills`:
  - `reader-triager`: reads the report as the program's triager. Output: accept, needs-info or
    reject, each with the exact sentence that drove it.
  - `reader-owner`: reads it as the team that owns the component. Output: is the root cause
    right, is the fix right, what's missing.
  - `replayer`: replays the exploit steps from the report alone, using a **second** set of
    credentials or account, and saves receipts. Output: reproduced / not reproduced, with the
    step that diverged.
- None of them get edit tools for the report. They return findings; they don't rewrite.
- The `task` call for these agents passes only a report path and evidence ids. bee rejects a
  `task` prompt for a `reader-*` agent over a small size limit (e.g. 1 KiB), so instructions
  can't be smuggled in.
- The `bounty-report` skill runs all three before a draft is marked ready for human review.

## Acceptance

- Tests: a `reader-*` delegation with a long prompt is refused; the built child scenario has no
  skills and no write tools.
- The `replayer` cannot see the first account's credentials (separate secret ref in its scope).
- One real report run through all three, with their outputs in `## Comments`.

## Comments

- 2026-12-02 — implementation PR: https://github.com/voidmoon-io/bee/pull/87 (branch
  `feat/hf-05-cold-readers`). Adds `max-task-bytes` and `account:` agent frontmatter, an
  operator-only `[accounts]` table, and the three agent definitions. The "one real report through
  all three" item is not done: it needs a real model. The text to add to `bounty-report` is in the
  PR body.

- 2026-12-06: merged as PR #87.
- 2026-12-11 (audit against main `6312f8f`): The three reader agents and their tests exist. `bounty-report` does not invoke them, and no real report has been run through all three.
