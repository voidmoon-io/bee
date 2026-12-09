# `impact-pivot` skill and the six `pivot-*` agents

Status: done (merged in PR #82, commit `7574b7b`)

## Change

Drafts are in `../skills/`. Move them to a discovered root (`.claude/skills/` or
`~/.claude/skills/`) once 01 and 03 land, because they reference `ask_model` and
`behavior-reproduced`. Until then they work with the ask-model step skipped.

- Each agent's `tools:` must be a subset of the delegating session's tools. Source agents and
  HTTP agents differ only in which evidence tools they actually call. Tools the session doesn't
  hold are refused at delegation, which is the intended behavior.
- `pivot-skeptic` should run on a different model from the main session (`model: <alias>`).

## Acceptance

- `bee` discovers all seven definitions with no diagnostics.
- A mock-model run delegates to two angles and gets back reports in the expected shape.

## Comments

**2026-12-01, `feat/impact-pivot`:**
- **Location:** shipped at the repo root under `skills/`. Install by copying to
  `~/.claude/skills/`, because bee refuses symlinked skill directories.
- **Test:** `tests/shipped_skills.rs` checks the skills load with no warnings and name only
  known tools. It caught a YAML error: an unquoted `: ` in `pivot-entry`'s description meant
  that agent never loaded.
- **Removed `finish` from required tools.** Required tools are checked against the parent
  session, so a headless run without `finish` refused every pivot agent. Subagents always get
  `finish` anyway.
- **`model: skeptic` is gone.** A profile alias the operator hasn't configured refuses the
  delegation, so the README says how to add one.
