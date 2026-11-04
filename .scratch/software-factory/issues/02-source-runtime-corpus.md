# Investigate reproducible source-plus-runtime tasks

Status: ready-for-agent
Type: AFK
Implementation: complete

## Parent

[PRD](../PRD.md)

## What to build

Extend the existing evaluator and AX transfer with generated source-plus-runtime tasks, verified vulnerable/patched counterparts, negative controls and a frozen family split.

## Acceptance criteria

- [x] Runtime probes independently verify every fixture variant.
- [x] Development and holdout families are disjoint and fingerprinted.
- [x] Agent context contains target source and runtime access but no expected-answer labels.
- [x] Local mock CLI and AX artifact packaging support the extended corpus.

## Blocked by

[01-explain-outcomes.md](01-explain-outcomes.md)

## Comments

2026-11-04: User approved the PRD and proposed slices.

2026-11-04: Added twelve frozen source/runtime tasks, separate verifier instances, fresh agent working directories, source-aware diagnostic replay, and AX bundle upload. All 18 tests pass; 16 development, 8 holdout and 6 legacy endpoint mock episodes pass. AX upload script was executed locally and its transferred modules imported successfully; no remote AX run was performed. Evidence: [validation review](../corpus-validation-v1/REVIEW.md). Source reasoning is requested but not automatically adjudicated; runtime evidence is scored.
