# Run and review the first live cycle

Status: ready-for-agent
Type: HITL
Implementation: complete

## Parent

[PRD](../PRD.md)

## What to build

Freeze the dollar budget, repetitions and review gate with the operator. Run development trials through the Vault-backed OpenRouter proxy, freeze one candidate, and evaluate the untouched holdout.

## Acceptance criteria

- [x] Budget and trial count are explicitly approved before execution.
- [x] Current proxy allowance is checked without extracting credentials.
- [x] Candidate is frozen before holdout runs and is not tuned on holdout results.
- [x] Retain/reject/insufficient-evidence recommendation cites exact evidence and uncertainty.

## Blocked by

[03-paired-playbooks.md](03-paired-playbooks.md)

## Comments

2026-11-04: User approved the PRD and proposed slices.

2026-11-04: User authorized live trials with up to $20 and requested a current DeepSeek Flash model. Selected deepseek/deepseek-v4.1-flash-1017, two repetitions (32 development plus 16 holdout episodes), the conservative existing gate, and identical 8192-token caps. Existing non-resetting provider cap is $10; no key limit was increased. Six initial episodes were retained separately after an AX stream interruption. Corrected semantic evidence scoring on development evidence, tested detached execution, and froze scorer v2 before the restarted development run and holdout. See [plan](../live-deepseek-v1/PLAN.json).

2026-11-04: Completed all 48 planned live episodes with a frozen candidate/scorer and validated paired reports. Both gates recommend retain_baseline. Final shared-key usage was $0.211219579, below the existing $10 cap and user-authorized $20 ceiling. Six completed episodes from an interrupted attempt remain excluded. Original scores and separate qualitative review preserve formatting versus investigation distinctions. AX task verified suspended. [Final review](../live-deepseek-v1/REVIEW.md).
