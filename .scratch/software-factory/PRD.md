# Bee: one measurable playbook improvement cycle

Status: ready-for-agent

## Problem Statement

Bee can run bounded paired endpoint investigations and retain their evidence, but
cannot yet establish that a change improves source-code hunting. The first live
baseline passed five of six strict checks; manual review found correct conclusions
and probes in all six. The remaining failure was JSON formatting. Two feedback
reports described intentionally unavailable fixtures, not verified harness defects.
Optimizing the existing aggregate pass rate could therefore reward formatting
instead of investigation quality.

## Solution

Build one repeatable, reviewable playbook improvement cycle using the existing
evaluator and AX wrapper. The user selected playbook improvement first on
2026-11-04. Freeze a baseline, develop one candidate using development evidence,
then compare both against a frozen holdout with independently verified outcomes.
Produce a recommendation to retain or reject the candidate, including ties and
insufficient evidence. No improvement is a valid experimental result.

## User Stories

1. As an operator, I want a baseline fingerprint so I can reproduce a comparison.
2. As an operator, I want supported confirmations separated from unsupported claims so report volume does not masquerade as accuracy.
3. As an operator, I want missed vulnerabilities and justified refutations counted separately so abstention cannot hide poor recall.
4. As an operator, I want unavailable targets separated from provider failures so infrastructure does not become a hunting-quality label.
5. As an operator, I want format compliance measured independently so serialization fixes do not look like better investigations.
6. As an operator, I want code and a runnable target so an investigation must connect source reasoning to observed behavior.
7. As an operator, I want vulnerable and patched counterparts plus false leads so superficial pattern matching fails.
8. As an operator, I want family-separated development and holdout tasks so cosmetic changes cannot leak answers across splits.
9. As an operator, I want one versioned candidate playbook so the changed behavior is reviewable.
10. As an operator, I want matched budgets and repeated paired trials so comparisons have interpretable denominators.
11. As an operator, I want raw transcripts and verifier evidence retained so aggregate results can be audited.
12. As an operator, I want failed and incomplete trajectories retained so future learning data is not selected only for success.
13. As an operator, I want cost and termination information so efficiency gains cannot conceal incomplete verification.
14. As an operator, I want agent feedback retained separately so suggestions do not become ground truth or human verdicts.
15. As an operator, I want a reviewable recommendation so a candidate cannot silently replace the baseline.

## Implementation Decisions

- Extend the existing Python evaluator and AX execution wrapper. Reuse Bee episode
  transcripts and call records; do not add a second execution loop or trajectory store.
- Preserve original artifacts and strict scores. New scoring is versioned and writes
  derived results separately when replaying older runs.
- Record orthogonal dimensions: execution health, answer-format validity, reported
  assessment, verified evidence coverage, and investigation outcome. A narrowly
  defined fenced-JSON recovery may support diagnostic assessment extraction, but
  must still fail strict format compliance. Never infer a conclusion from arbitrary prose.
- Outcomes distinguish supported confirmation, unsupported confirmation, missed
  vulnerability, justified refutation, deliberate target unavailability, and
  inconclusive investigation. Provider/setup failures are excluded from quality
  comparisons and reported with their own counts. Time/turn exhaustion is retained
  as a termination reason; do not classify it as a provider failure by exit code alone.
- Verifiers execute known probes against generated targets and inspect observed
  responses. A correct label without required evidence does not earn quality credit.
  Model judgments and agent feedback cannot supply verification labels. These labels
  are evaluation results, never human verdicts in the finding ledger.
- Proposed initial corpus: access-control development family, path-containment
  development family, and an independently implemented command-argument holdout
  family. Each has vulnerable and patched counterparts, a plausible false lead,
  and an explicit unavailable case. Validate the family choices before freezing.
- Keep answer keys, variant names, verifier code and experiment history out of agent
  context. Supply only target source, task and runtime access. Source necessarily
  contains the behavior under investigation; remove labels that reveal its answer.
  The existing host runner is not a tamper-proof evaluation boundary; disclose this
  limitation without making infrastructure redesign the project.
- Freeze task generator versions, seeds, family split and verifier expectations before
  candidate selection. Do not revise the candidate using holdout feedback. Once
  inspected for tuning, that holdout is retired for future selection claims.
- Candidate hypothesis: tracing an input to its authorization or dangerous operation,
  demonstrating reachability, and running a negative control reduces unsupported
  confirmations without increasing missed vulnerabilities. This is a hypothesis,
  not an established result.
- Match model, provider, binary, task, tool surface, response contract and budgets
  between baseline and candidate. Alternate arm order and identify each pair.
  Freeze one candidate after development trials. No automatic search expansion.
- Preserve model/provider identity, binary/task/playbook/scorer fingerprints, source
  hashes, raw transcripts, verifier logs, termination reasons, elapsed time and
  available usage. Mark unavailable cost data unknown, never zero. Provider balance
  deltas on a shared credential are not reliable per-episode cost attribution.
- Before paid execution, agree a dollar cap and trial count, check current Vault
  proxy allowance, and document how spend is bounded. Existing time/turn limits alone
  are not dollar caps. Use the existing Vault-backed OpenRouter path.
- Report paired wins/ties/losses, task-level outcomes, false confirmations, misses,
  evidence coverage and exclusions with exact denominators. Repeated runs of one
  task are not independent project samples. Report uncertainty without claiming
  general security effectiveness from this small synthetic corpus.
- Proposed review gate: reject on any new unsupported holdout confirmation or missed
  vulnerability; require a hunting-quality gain beyond formatting, complete pairs,
  and passing harness regressions to recommend further validation. A tie or sparse
  evidence yields retain-baseline/insufficient-evidence. No automatic promotion;
  this provisional gate must be frozen before paid trials.

## Testing Decisions

- Use the existing scorer interface to replay saved transcripts and request logs.
  Check outcomes for unsupported claims, missing controls, fenced JSON, provider
  failures, deliberate unavailability and exhausted investigations. Preserve the
  first live run's original scores.
- Exercise generated source through real local runtime requests and independent
  probes for vulnerable and patched variants. Verify that false leads do not
  satisfy the reproduction oracle.
- Run the existing CLI with mock providers through both arms, artifact creation and
  report generation. Mock answers deliberately know expectations: these checks
  establish pipeline behavior only.
- Verify family split disjointness, immutable fingerprints, refusal of mismatched
  pairs and missing evidence, and retention of partial failed runs.
- Exercise the AX wrapper's artifact transfer with the extended evaluator before a
  paid run; currently it transfers only the single runner source file.
- Proposed review seams are scorer replay, real local fixture runtime, and the
  existing evaluator/AX CLI. No Rust session-loop changes are currently required.

## Out of Scope

Weight training, training-provider selection, broad autonomous crawling, automatic
candidate promotion, Linear publication, finding-ledger adjudication, runner/VM
administration, upstream rebasing, and application deployment.

## Further Notes

This PRD authorizes implementation planning, not a paid campaign. The user has
selected playbook improvement; trial count, dollar cap and final review gate remain
unset. The working tree contains substantial unrelated changes; preserve them.

### Proposed implementation slices for review

1. **Explain every existing evaluation outcome (AFK).** Replay existing artifacts
   into separately versioned diagnostic results and display independent execution,
   format and quality outcomes. Covers stories 2–5, 11–14. No dependencies.
2. **Investigate reproducible source-plus-runtime tasks (AFK).** Extend the existing
   CLI and AX transfer with generated fixtures, verified counterparts, frozen family
   splits and retained evidence. Covers stories 6–8, 11. Depends on slice 1.
3. **Compare a frozen candidate end to end (AFK).** Accept versioned playbooks,
   match trials, retain provenance, and generate a paired report with regression
   gates. Demonstrate the full cycle using mocks with no effectiveness claim.
   Covers stories 1, 9–15. Depends on slice 2.
4. **Run and review the first live cycle (HITL).** Freeze budget, repetitions and
   gate; run development trials, freeze one candidate, then evaluate the holdout
   through Vault-backed OpenRouter. Record retain/reject/insufficient-evidence
   recommendation. Covers stories 9–15. Depends on slice 3 and the paid-run budget.

Individual implementation issues will follow review of these slices.

## References

- [Evaluator](../../test/evals/README.md)
- [First live baseline review](../ax-evals/openrouter-live-1/REVIEW.md)
- Session handoff: `/tmp/bee-software-factory-rl-handoff.md`
