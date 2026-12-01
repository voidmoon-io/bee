# `impact-pivot` skill and the six `pivot-*` agents

Status: needs-triage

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
