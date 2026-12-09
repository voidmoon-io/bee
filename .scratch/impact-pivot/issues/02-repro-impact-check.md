# Repro: prove impact separately from behavior

Status: done (merged in PR #82, commit `7574b7b`)

## Problem

`repro_run` decides `Reproduced` from `stdout_contains` and always sets
`impact_supported: "unknown"` (`src/reproduction.rs:377`). Nothing can show impact, so a pivot
can only end in the model's say-so.

## Change

- Add an optional `impact` block to `Plan`: a separate signal (`stdout_contains`, file written
  at a path, exit status) checked on the positive run and absent on the control run.
- `impact_supported` becomes `supported`, `not-supported` or `unknown` (no impact block).
- HTTP side: the equivalent check over a replay/send response (a body or header match on a
  stored exchange), so HTTP pivots can prove impact without a local program.

## Acceptance

- Positive run shows the impact signal and control run doesn't → `supported`.
- Behavior reproduced but no impact signal → `not-supported`.
- Existing plans with no impact block still parse and report `unknown`.

## Comments

**2026-12-01, `feat/impact-pivot`:**
- **Local:** `Plan.impact.stdout_contains`. The result is `supported` only when the behavior
  reproduced, every positive showed the signal, and no control or comparison did. It is
  `not-supported` when the impact was looked for and not shown, and `unknown` without a signal.
- **HTTP:** a new comb tool, `http_impact {id, control, contains, where}`, matches the signal
  over the stored responses and returns no target bytes. The result is `unknown` when a body was
  evicted or truncated and the signal wasn't found in it.
- **Not done:** a file-written signal. The scratch workspace is deleted after each attempt.
