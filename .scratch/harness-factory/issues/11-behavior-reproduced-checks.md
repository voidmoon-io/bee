# `behavior-reproduced` needs harness evidence

Status: done

From the 07 audit.

## Problem

- `src/hunt.rs:216` admits `behavior-reproduced` on an `effect` anchor to any recorded HTTP
  exchange. HTTP has no control and no harness-set behavior field, so the status rests on the
  model's word. (`repro_run` does have a control.)
- The skill requires the blocking mechanism to be quoted from evidence
  (`skills/impact-pivot/SKILL.md:21`), but `behavior-reproduced` needs no `countercheck` anchor
  and the text is never checked (`hunt.rs:282`).

## Change

- For HTTP, `behavior-reproduced` requires an `http_impact`-style receipt with a sibling control
  and a behavior signal present in the exploit and absent from the control. Without one, the
  checkpoint is marked `asserted`.
- `behavior-reproduced` requires a `countercheck`-role anchor, and code checks that the quoted
  blocker text occurs in that receipt.

## Acceptance

- Tests: an HTTP effect anchor with no controlled receipt is marked asserted; a missing
  countercheck anchor is refused; a quoted blocker not found in the receipt is refused.

## Comments

- 2026-12-02: PR https://github.com/voidmoon-io/bee/pull/91 (branch feat/hf-11-behavior-evidence). http_impact gained check:"behavior" (verdict in behavior_supported); checkpoints carry harness-set behavior: controlled|asserted (schema 3); behavior-reproduced needs a countercheck anchor whose receipt contains the quote (whitespace-collapsed, case-sensitive, >=4 chars).

- 2026-12-06: merged as PR #91.
