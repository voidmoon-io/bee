# Optional `description` on calls: the "why"

Status: needs-triage

## Problem

Cards (issue 02) say *what* each call did. The *why* lives only in the model's prose before the
calls, and the model often doesn't write any before a batch.

## Change

Add an optional `description` string (≤ 80 chars, e.g. "check whether the TUI emits a footer") to
the `bash` and `codemode` schemas. Possibly to every tool through a shared schema helper.

- When present, it becomes the card's title and the target moves to a dim second column.
- Strip it from the args before execution so tools never see it. Record it in the transcript.
- It's model-written text: `safe_line` it and never interpret it.

## Trade-offs

- It changes tool schemas, so re-run the eval scaffolding (`.scratch/ax-evals`) to check it
  doesn't degrade tool use.
- It costs a few output tokens per call.
- The alternative, with zero schema change, is to show the last sentence of the preceding prose as
  the group header. That is cheaper but less reliable.

## Acceptance

- With `description` supplied, the card shows it; the tool's received args are unchanged from
  today.
- Eval pass rate is not worse than baseline.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Not started and still undecided: no `description` field on the `bash` or `codemode` schemas.
