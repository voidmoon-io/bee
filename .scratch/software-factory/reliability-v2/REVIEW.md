# Evaluation reliability refinement

2026-11-04. Implemented locally; no live calls, promotion, or deployment.

## Changes

- Receipt protocol v1 validates assessment structure and references during an
  episode. Rejected submissions can be repaired within the existing budget.
  The first accepted assessment is final; identical retries are idempotent.
- Diagnostic v3 consumes the receipt rather than final prose for new runs.
  Only cited target requests count. Receipt acceptance cannot overcome missing
  controls or incomplete execution. Historical text scoring remains available
  for legacy inputs; original frozen trial artifacts were not changed.
- Reports hash and replay receipts, check all supplied source files, and recompute
  outcomes. Historical replay refuses receipt runs rather than ignoring evidence.
- Source corpus v2 adds four development variants across three source files:
  indirect export authorization, its protected counterpart, an unreachable unsafe
  helper, and unavailable runtime. Five discriminating probes are independently
  verified. The corpus explicitly refuses a holdout split.
- AX payloads include the protocol and both corpora. No remote task was resumed.

## Verification

`python3 -m unittest discover -s test/evals -p 'test_*.py'`: **36 passed**.
Loopback tests required normal sandbox escalation. Coverage includes rejected then
repaired submissions, conflicting replacements, fabricated references, exhausted
runs, missing controls, equivalent probes, wrong runtime behavior, report replay,
and removal of cited evidence with recomputed artifact hashes.

- [Final source-v2 mock report](verified-source-v2-report/REPORT.md): 8/8 episodes
  passed, four complete pairs, three quality pairs, one unavailable pair excluded.
- [Endpoint compatibility report](verified-endpoint-report/REPORT.md): 6/6 episodes
  passed, three complete pairs, two quality pairs, one unavailable pair excluded.
- Both reports validate with no errors and recommend `mock_pipeline_only`.
- The earlier `mock-source-v2` directory is an intermediate smoke run, superseded
  by `verified-source-v2`; its code fingerprints predate the final revision.

## Interpretation and next boundary

These mocks prove orchestration and evidence handling, not live reporting
reliability or hunting improvement. Source references are checked for existence
and bounds, not semantic correctness. The corpus is one inspected synthetic
family, not a representative project benchmark. Host mode remains an imperfect
isolation boundary. The receipt service exposes only this episode's observations;
its validation does not reveal expected assessment labels.

Next, verify live submission reliability on development material under a newly
agreed trial count and budget, then broaden independently reviewed tasks and freeze
fresh holdout material before candidate selection. Neither the inspected v1
holdout nor these v2 development tasks constitute fresh holdout evidence. The
baseline remains retained from the previous live campaign.
