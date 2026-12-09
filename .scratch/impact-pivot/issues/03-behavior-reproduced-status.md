# Checkpoint status `behavior-reproduced`

Status: done (merged in PR #82, commit `7574b7b`)

## Problem

There's no recorded state meaning "the bug fires but its impact is unproven", so nothing
reliably prompts a pivot.

## Change

- Add `behavior-reproduced` to `hunt::Status`. It requires grounded evidence plus a `repro_run`
  receipt whose decision is `reproduced` and whose `impact_supported` isn't `supported`.
- The `impact-pivot` skill's description triggers on this status.
- Child checkpoints from pivots use `parent_id` = the gap checkpoint, so `hunt_resume` shows the
  pivot tree.

## Acceptance

- `behavior-reproduced` without a reproduced repro receipt is refused, with a reason.
- Resuming the gap checkpoint lists its pivot children.

## Also: HTTP-only hunts

`hunt_checkpoint` requires a `snapshot` (a `source_pin` receipt), and its anchors are
`source_read` ranges. An HTTP-only pivot therefore can't save its branches. Make `snapshot`
optional when the anchors are exchange ids, with roles mapped the same way (`entrypoint` =
request, `effect` = response evidence).

## Comments

**2026-12-01, `feat/impact-pivot`:**
- **`snapshot` is optional.** A checkpoint can now cite `observed` anchors: a `repro_run`
  receipt, an `http_impact` receipt, or an exchange from `http_send`, `http_replay`, `http_get`
  or `http_fuzz`.
- **Schema:** checkpoints with no pin or with observed anchors are schema 2. Existing v1 records
  still parse.
- **`behavior-reproduced` needs an `effect` anchor** that shows the behavior but not the impact.
  If the impact is already `supported`, the checkpoint is refused, because that's no longer a
  pivot point.
- **`source-supported` still requires its `effect` in source.**
