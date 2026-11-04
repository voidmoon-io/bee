# Explain every existing evaluation outcome

Status: ready-for-agent
Type: AFK
Implementation: complete

## Parent

[PRD](../PRD.md)

## What to build

Replay existing artifacts into separately versioned diagnostics, preserving raw evidence and original scores. Separate execution, output format, and verified investigation quality.

## Acceptance criteria

- [x] Fenced JSON remains a strict failure while its assessment can be diagnosed.
- [x] Unsupported confirmations, misses, justified refutations, unavailability and inconclusive investigations are distinct.
- [x] Provider/setup failures and budget exhaustion are classified using transcript status and process exit.
- [x] Replay uses a fresh output directory, fingerprints inputs, and retains original scores.
- [x] Tests cover these behaviors and the first live baseline is replayed without changes.

## Blocked by

None — can start immediately.

## Comments

2026-11-04: User approved the PRD and proposed slices.

2026-11-04: Implemented versioned diagnostics and immutable artifact replay. All 13 evaluator tests pass; the existing Bee binary completed all six local mock episodes. Saved live replay: [summary](../baseline-diagnostics-v1/summary.json). Original strict score remains 5/6; diagnostic outcomes are two supported confirmations, two justified refutations and two deliberately unavailable targets. One answer uses fenced JSON. No quality improvement is established.
