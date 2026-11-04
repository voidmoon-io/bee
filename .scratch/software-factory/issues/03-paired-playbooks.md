# Compare a frozen candidate end to end

Status: ready-for-agent
Type: AFK
Implementation: complete

## Parent

[PRD](../PRD.md)

## What to build

Accept versioned playbooks, match baseline/candidate trials and produce a reviewable paired report. Demonstrate the cycle using mocks without an effectiveness claim.

## Acceptance criteria

- [x] Model, binary, tasks, budgets and tool surface match within pairs.
- [x] Missing or mismatched pairs cannot support a recommendation.
- [x] Report wins/ties/losses, unsupported confirmations, misses, exclusions and denominators.
- [x] Record playbook/scorer/task provenance and retain failed runs.
- [x] No automatic promotion or publication occurs.

## Blocked by

[02-source-runtime-corpus.md](02-source-runtime-corpus.md)

## Comments

2026-11-04: User approved the PRD and proposed slices.

2026-11-04: Implemented versioned playbook inputs, per-episode provenance, evidence-validating paired reports and provisional review gates. All 26 tests and 54 real-Bee mock episodes passed. Development and holdout reports validate complete matched pairs and correctly remain mock_pipeline_only. No automatic promotion, external publication or paid calls. Evidence: [review](../playbook-validation-v1/REVIEW.md).
