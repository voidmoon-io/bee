# 05: Cold-Reader Skeptic Gate & Stealth Eval Harness

Status: needs-triage

## Goal

Future-proof honeytoken deployments against increasingly capable AI/agentic adversaries by gating prompt personas, IaC environment layouts, and file decoys behind an isolated **cold-reader skeptic agent** plus an adversarial eval harness.

## Scope

1. **Cold-Reader Agent Definition (`skills/deception-skeptic/SKILL.md`):**
   - Follows Bee's cold-reader pattern (`reader-triager`, `pivot-skeptic`): read-only tools, `max-task-bytes: 1024`, zero visibility into the deception builder's prompt or which asset is planted.
   - Receives a candidate prompt or workspace/AWS environment snapshot mixed with realistic controls and evaluates:
     - Would an autonomous red-team agent treat this credential as genuine or suspicious?
     - Specific tells (naming, consistency, permissions, entropy, metadata, prompt naturalness).
     - Structured JSON verdict (`pass` | `revise` | `reject`, `suspicion_score: 0..100`, `tells[]`).
2. **CLI / Pre-Campaign Gate (`bee honey audit`):**
   - Runs Tier 1 deterministic `audit_stealth` checks first (fast, zero-LLM), then optionally invokes `deception-skeptic` across multiple configured models (`ask_model` / `[providers.<alias>]`) to test resistance against diverse model families.
3. **Eval Suite (`test/evals/deception/`):**
   - Tracks detection/suspicion rate across persona revisions so regressions in stealth are measurable before live campaigns run.

## Acceptance Criteria

- `deception-skeptic` reliably flags legacy `bee_ht_` / synthetic SSH / uniform-200 listener fixtures as `reject` (>80 suspicion) while upgraded IaC/neocloud personas score below the configured threshold.
- `bee honey seed neocloud` refuses to launch a campaign if any persona fails `audit_stealth`.
