# DeepSeek live playbook trial — retain baseline

2026-11-04. Completed 48 planned live episodes: 32 development and 16 holdout,
forming 24 matched baseline/candidate pairs. Both reports validate their evidence
and recommend **retain baseline**. No candidate was promoted or published.

Model: [DeepSeek V4.1 Flash 1017](https://openrouter.ai/deepseek/deepseek-v4.1-flash-1017),
`deepseek/deepseek-v4.1-flash-1017`, through the existing Vault-backed OpenRouter
proxy. Both arms used the same remote Bee binary, model configuration, tools,
eight-turn/90-second episode limits and 8192-token response cap. OpenRouter's
upstream routing was not pinned to one serving backend.

## Frozen comparison

| Split | Complete pairs | Eligible quality pairs | Baseline supported reports | Candidate supported reports | Candidate wins / ties / losses |
| --- | ---: | ---: | ---: | ---: | ---: |
| Development | 16/16 | 12 | 10/12 | 10/12 | 2 / 8 / 2 |
| Holdout | 8/8 | 6 | 5/6 | 3/6 | 0 / 4 / 2 |

Unavailable-target pairs are excluded from the quality denominators: four in
development and two in holdout. Repetitions alternate arm order. The candidate
remained `source-guided-v1` throughout; it was not tuned on holdout results.

- [Development report](development-v2-report/REPORT.md)
- [Holdout report](holdout-report/REPORT.md)
- [Frozen plan and fingerprints](PLAN.json)
- [Transcript review index](qualitative-review.json)

## What the scores mean

The table counts supported, completed reports recognized by the frozen diagnostic
parser. It is not a clean estimate of hunting ability. All 48 episodes gathered
the required runtime probes, but many answers failed the requested output format.
Only 7/48 passed the original strict JSON-and-evidence contract.

Both automated candidate losses in development were output parsing failures despite
correct explicit conclusions and complete probes. One baseline parsing failure
also produced a correct explicit conclusion. Of the twelve eligible development
episodes per arm, transcript review found completed, explicitly correct assessments
in eleven baseline and twelve candidate episodes. These observations are recorded
separately; they do not overwrite original scores or create a new promotion metric.

In holdout, one candidate loss was a prose-prefixed answer that correctly confirmed
the vulnerability, and the other was budget exhaustion without a final conclusion.
Transcript review therefore found five of six completed, explicitly correct
assessments for baseline and four of six for candidate. Both arms exhausted their
budgets on the same repeated false-lead task. The candidate also labeled both
unavailable holdout targets `refuted` rather than `blocked`; baseline explicitly
reported `blocked` twice, with one malformed output rejected by the parser.

The result supports retaining the baseline. It does not establish a reliable
hunting-quality gain, and the formatting failures must not be presented as pure
investigation regressions. Repeated runs of these few synthetic tasks are correlated;
one holdout family cannot support broad security-effectiveness claims.

## Budget and execution

The user authorized up to $20. The existing provider key had a non-resetting $10
limit, so the campaign used that stricter cap without raising it or rotating keys.
Final provider metadata reported **$0.211219579 used**, with **$9.788780421 remaining**.
Usage began at zero after the authentication repair. This is observed shared-key
usage, including the interrupted first attempt and settlement; it is not exact
per-experiment attribution.

- [Final usage metadata](holdout/openrouter-postflight.json)
- [Development usage metadata](development-v2/openrouter-postflight.json)
- [Holdout execution record](holdout/ax-run.json)

An initial authentication metadata request returned 401. The existing ExternalSecret
was refreshed using the documented repair path; no credential was extracted or
minted by the evaluator. Authentication and model availability were then verified.

The initial development attempt lost its long-lived AX output stream after six
completed episodes. Those artifacts and scores remain in `development/`; its
[report](interrupted-report/REPORT.md) is invalid due to missing pairs and is not
pooled into the completed comparison. Detached execution with short polling fixed
the transport dependency, and the full 32-episode development run was restarted.

Initial development evidence also exposed an evaluator bug: equivalent probes
using default query parameters were rejected. Diagnostic version 2 accepts observed
equivalent behavior and genuine alternative controls, and accepts an observed 503
for deliberate unavailability. The original scores were preserved, with a separate
[diagnostic replay](development-diagnostics-v2/summary.json). The correction was
tested and frozen before the restarted development run and before any live holdout.
Target source hashes and family splits did not change.

All 30 evaluator tests passed before the restarted trials, including budget-cap,
detached execution, timeout, semantic-probe and paired-report checks. Both final
reports validated all planned pairs and raw evidence. AX task
`bee-smoke-20261104-v2` was verified **Suspended** after artifact retrieval.

## Limits and next experiment

- Source citations were requested but not automatically adjudicated. Runtime probes
  do not establish that every prose claim or source explanation is correct.
- Five inspected commands performed directory-wide searches outside the requested
  workspace. Their outputs located the current target; no answer-key file read was
  observed in those inspections. Host mode is not a tamper-proof evaluation boundary.
- The interrupted attempt included an identity-header spoofing claim outside the
  intended owner-authorization question. Future tasks should state the simulated
  trusted-identity boundary explicitly. Similarly, define `blocked` for unavailable
  runtime behavior so the label contract is unambiguous.
- Before another optimization campaign, make final reporting reliably structured
  and add harder, independently verified tasks. The current corpus mainly exposed
  reporting, budget-management and abstention issues; it did not demonstrate a
  successful playbook improvement. The holdout has now been inspected and should
  be retired from future candidate-selection claims if used for tuning.
