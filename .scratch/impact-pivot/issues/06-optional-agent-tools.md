# Agent definitions: `optional-tools`, granted only if the session holds them

Status: done (merged in PR #82, commit `7574b7b`)

## Problem

The angle agents must work in source-only sessions, HTTP-only sessions and mixed sessions.
Today every tool an agent names must be held by the delegating session, or the delegation is
refused (`ToolNotHeld`, `src/delegate.rs:375`). Supporting both would mean writing every agent
twice.

## Change

- Add an `optional-tools:` key to the frontmatter. At delegation, the child gets
  `tools ∪ (optional-tools ∩ held)`. Required `tools` keep the refusal behavior.
- The delegation record lists which optional tools were dropped. The child's prompt tells it
  which tools it has, so it doesn't plan around a missing `http_replay`.
- The drafts in `../skills/` already use this key. Today it is ignored as an unknown key, so the
  agents currently get only their required tools.

## Acceptance

- In a source-only session, a `pivot-entry` delegation gets the source tools and drops the HTTP
  tools, recorded in the delegation.
- A required tool that isn't held is still refused.

## Comments

**2026-12-01, `feat/impact-pivot`:**
- **Dropped tools** are reported on the delegation's progress line and in a note appended to
  the child's instructions.
- **Not recorded:** `DelegationRecord` doesn't store them. The child transcript's tool list
  shows what it got.
