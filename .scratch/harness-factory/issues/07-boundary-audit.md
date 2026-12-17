# Boundary audit: code vs. model

Status: done

## Problem

The rule is: code does what needs no judgment (scope, evidence, pausing, counting), and the
model does what does (where to look, what an odd result means, when to climb). Two kinds of
violation creep in:

- **Code guessing for the model**, e.g. heuristics that decide the agent is stuck, or that rank
  leads.
- **The model trusted with something code should do**, e.g. counting attempts, deciding whether
  something is in scope, or asserting impact without a harness-set field.

## Change

A read-only pass over `src/stuck.rs`, `src/guidance.rs`, `src/hunt.rs`, `src/reproduction.rs`,
`src/grants/`, `src/tools/finding.rs` and the shipped skills. For each place where one side does
the other's job, write a one-line entry: file:line, which way it goes wrong, and the proposed
move. Results go in `## Comments`; anything worth changing becomes its own issue.

## Acceptance

- The list exists and every entry is either filed as an issue or marked "keep" with a reason.

## Comments

Audit pass 2026-12-02 (read-only; nothing compiled). Format: `file:line — direction — what happens — proposed move — keep/change`. Ranked within each group by how much it matters.

### Change

- `crates/comb/src/api/impact.rs:69` — model-trusted — `http_impact` takes the model's word that `control` "differs only by not exploiting"; code only checks `id != control`, so any unrelated exchange (another path, a 404) can serve as control and yield `impact_supported: supported` — code checks the control is the same host + method + path as the exploit (or refuses with "control is not a sibling of the exploit") — change
- `crates/comb/src/api/impact.rs:59` / `src/reproduction.rs:111` — model-trusted — the model picks the impact signal, and nothing stops it from picking a string it put in the exploit itself (request bytes / `plan.input`); a reflecting endpoint or echoing probe then "proves" impact — refuse an impact signal that occurs in the exploit request (http) or in `plan.input` (repro); the reflection check belongs to the impact signal only, not the behavior signal, where reflection is legitimate — change
- `skills/pivot-*/SKILL.md:45` (all six agents) — model-trusted — "Don't send state-changing requests unless consent is granted" is prompt-only: no method gate exists in `crates/comb` or `[policy.http]`, and "consent" names no mechanism the agent could check — add a `[policy.http]` method allowlist (default safe methods) whose widening goes through the existing escalate/consent cycle like `http_targets`; then the prompt line can point at it — change
- `src/tools/finding.rs:157` — model-trusted — `severity_vector` is the model's impact claim (C:H/I:H, PR:N…); the score is computed, but from asserted inputs, with no tie to a harness impact field. `impact-pivot/SKILL.md:68` ("record a finding only for proven impact") is the only guard, and it is a prompt — keep accepting the vector, but have code stamp the severity `impact: proven` only when an `evidence_refs` receipt is a `repro_run`/`http_impact` with `impact_supported: supported`, else `impact: asserted`, and show that in `list_findings` — change
- `src/tools/finding.rs:128` — model-trusted — `corroborated` is true for any valid receipt of any tool (a `bash ls` counts), so "corroborated" in the reply and the list says less than it reads — render per-ref what the receipt is (tool + harness fields: `decision`, `impact_supported`) instead of one boolean — change
- `src/hunt.rs:216` — model-trusted — `behavior-reproduced` is admitted on an `effect` anchor to *any* recorded HTTP exchange (`_ => a.exchange_id.is_some()`); for HTTP there is no harness-set behavior field, so the status is the model's assertion. `repro_run` has a control; HTTP does not — require an `http_impact`-style receipt with a control (e.g. `in_exchange && !in_control` for a behavior signal) or mark the status as asserted in the checkpoint — change
- `skills/impact-pivot/SKILL.md:50`, `skills/pivot-*/SKILL.md:36` — model-trusted (counting) — "test at most 3 ideas" is counted by the model; only turn-limit and spend are enforced — code counts `hunt_checkpoint`s whose `parent_id` is the gap id per child and refuses past the cap (cap passed on the `task` call, not in prose) — change (low; turn/spend caps already bound the damage)
- `skills/impact-pivot/SKILL.md:21` + `src/hunt.rs:282` — model-trusted — the gap checkpoint's `countercheck` must be "quoted from evidence", but `behavior-reproduced` requires no `countercheck` anchor and the text is unchecked — require a `countercheck`-role anchor for `behavior-reproduced`, or check the `countercheck` string occurs in a cited receipt — change (low)
- `src/grants/escalate.rs:364` — code-guesses (scope) — every filesystem denial proposes `Access::Write`, even a read denial; the operator is asked to approve more than the evidence shows. Not strictly a boundary issue, but it is code over-reading the denial — propose `Read` when the audit op is a read open (needs the access mask in the audit event), else keep `Write` — change (low; consent + ceiling still gate it)

### Keep

- `src/stuck.rs:208` — neither — stuck-ness is decided only by counting byte-identical calls (canonical JSON) and harness-set `is_error`/denial; no similarity heuristic, no "progress" judgment. The reminder text advises, the model decides what to do. Correct split — keep
- `src/stuck.rs:308` — neither — the policy reminder suggests `finish blocked` only "if you cannot complete the task without it"; the model makes that call. Fires on harness-observed denials, not a guess — keep
- `src/tools/finish.rs:43` / `src/episode.rs:170` — model-trusted, deliberately — `completed|blocked|abandoned` is the model's word and drives exit code 0 vs EXIT_INCOMPLETE. Whether a task is done is judgment; the harness's own end states (turn/spend/deadline) are set by code in `delegate.rs:judge` and never by the model. Revisit only if exit 0 is consumed as "found something" — keep
- `src/hunt.rs:279` — neither — roles (`entrypoint`, `effect`, `countercheck`…) are the model's reading of a receipt; code checks only that each required role is anchored to a real, successful, same-pin receipt. Judging whether a range really is the countercheck is judgment — keep
- `src/reproduction.rs:535` / `:553` — neither — `decision` and `impact_supported` are computed by code from attempt signals with controls and repetitions; the model cannot set them. The right shape (see the two signal-choice entries above for the gap) — keep
- `src/tools/finding.rs:95` — neither — a supplied score is refused, not dropped; `deny_unknown_fields` closes alternate spellings — keep
- `skills/impact-pivot/SKILL.md:58` — neither — the parent re-runs each `impact-signal-seen` proof itself rather than trusting the child's summary; with receipts not citable across sessions that re-run is the enforced path — keep
- `skills/pivot-entry/SKILL.md:33` — neither — idea ranking ("more than one model ranks higher") is the model's call; code ranking leads would be the wrong direction — keep
- `src/grants/mod.rs:251` / `src/grants/escalate.rs:126` — neither — ceiling check before consent, consent before apply, TTL expiry by turn count, unmet-delta narrowing: all code, none promptable — keep
- `src/grants/escalate.rs:389` — neither — reactive grants are proposed from the exact denied resource, not from the model's stated intent; human consent decides — keep
- `src/guidance.rs` — n/a — loads/frames AGENTS.md; no decisions on either side — keep
- `src/tools/outcome.rs` — neither — fail-closed result type: a refusal can never render as a clean result. Pure code-side — keep


Filed 2026-12-02: change entries 1–2 → 08, 3 → 09, 4–5 → 10, 6 and 8 → 11, 7 and 9 → 12.
