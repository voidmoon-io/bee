# Checkpoint status `behavior-reproduced`

Status: needs-triage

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
