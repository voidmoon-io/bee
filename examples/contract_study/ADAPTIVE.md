# Adaptive verification budget trial

Freeze this protocol before inspecting new inputs. Keep the existing 20
baseline probes and 100 separate scoring cases across 32 tasks. Preserve
the five saved direct inputs on state tasks. Ask the same DeepSeek model
for five more on those tasks and ten inputs on the other 24, using public
specifications only. Score the first five separately from extensions.
Discard duplicate or held-out inputs without consulting labels.

Compare five checks, ten checks, and a two-stage policy. Always include
the baseline and first five. On a clean first stage, add five for state
or compatibility tasks, or if either cached peer disagrees on a first-stage
input. Compare a cheaper family-only policy and an equal-allocation random
control. All policies stop after a failed stage. For state tasks also try
replacing the five extra examples with longer over-limit graph walks,
preserving all five first examples. Use 30 seeds for randomized allocation
and graph paths. Require independent reference evidence for all verdicts.
Replay seed zero through both CLI providers.

Measure extra input checks beyond the 20, peer work separately, and
detections against the held-out outcome. Include correct controls, cached
first answers, the three prior seeded changes and two additional stress
cases. Truncate inputs after 12 items or clamp n to four. Count mismatches
on holdout passes separately. This study reuses known tasks and bugs.

## Exploratory follow-up

The initial limit and truncation mutations prompted an additional strategy.
Use only proposed input shapes. Extend a passing task with the longest
remaining input if it exceeds every earlier length, and the largest n if
it exceeds every earlier n. Deduplicate the two. This targets the measured
weaknesses directly, so fresh tasks and other defect types are needed to
assess transfer. Preserve every previous policy and its observed results.

## Results

Across 32 tasks and seven batches the 100-case holdout marked 152
task/submission pairs wrong. Two were saved first submissions and 150
were controlled changes. Every policy caught both wrong first submissions.
No policy rejected the correct controls. The seeded changes are correlated
and do not estimate the error rate of a live agent.

| Budget rule | Extra checked inputs | Peer outputs | Detected out of 152 | Additional confirmed defects |
| --- | ---: | ---: | ---: | ---: |
| Five | 1,120 | 0 | 144 | 1 |
| Up to ten | 1,515 | 0 | 148 | 3 |
| Extend state and compatibility | 1,325 | 0 | 147 | 3 |
| Also extend on peer conflict | 1,345 | 1,900 | 147 | 3 |
| Random at matched allocation | 1,345 | 0 | 147.17 | 2.70 |
| Adaptive with graph extensions for state | 1,345 | 1,900 | 144.23 | 1 |
| Range extension (exploratory) | 1,172 | 0 | 147 | 2 |

The fixed 20 existing probes cost 4,480 input evaluations under each policy
and are excluded from the extra column. Each policy checks the first five
new inputs together with those 20. A failure stops further spending for that
submission. Counts model the chosen checks. The offline runner precomputed
all answers for paired comparisons. Counts are not elapsed time, tokens or
price. For the two randomized rows the detections are means over 30 seeds.
The raw JSON sums detections over runs and lists per-task misses.
The study used 42 new DeepSeek requests costing $0.003812034, including
refills. Earlier examples, peer code, graphs and first answers were reused.

Only local_extrema had a conflict among tasks eligible for peer escalation.
It produced no additional detections. The cheaper family-only rule also
missed truncation on dense_rank that the ten-check rule caught. Graph
extensions always used n=2, leaving them blind to clamping n to four.

Three apparent false alarms exposed a gap in the held-out scorer. The
clamp-to-four change passed all 100 scoring cases for lru, undo and batch.
New, separately written examples with n=5 show why those flags were valid.
Five distinct keys fit in a cache of five, five undos can restore the
initial value, and a run of four must be omitted when five are required.
See test_adaptive.py. The original 152 labels stay fixed for comparison.

Keep the always-run project checks. In this pilot extending all eligible
tasks is the most sensitive deterministic strategy. The adaptive heuristic
provided no clear advantage over matched random allocation. Test range
extension on unseen tasks before adopting it. No production gate changed.

## Offline reproduction

Use the provider replay prerequisites in README.md. From the repository root

```sh
cargo build --no-default-features --bin bee
cd examples/contract_study
python3 -B -m unittest test_adaptive test_paths test_semantic test_boundaries test_study test_coverage_trial test_providers
python3 -B adaptive_trial.py ../../target/debug/bee > /tmp/bee-budget-results.json
diff -u adaptive-results.json /tmp/bee-budget-results.json
```

The first selection of all seven policies and seven batches runs through
both unittest and Node in 49 offline CLI sessions. The other seeds use the
independent scorer. The optional paid generator reads a key from stdin and
takes a fresh output path. The replay uses the saved adaptive-inputs.jsonl.
