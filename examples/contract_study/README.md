# Advisory completion checks on 32 new tasks

**Recommendation** Keep generated checks advisory. Give a failing example to
the agent when independent verification is inexpensive. Keep trusted project
tests as the completion gate. This study found no accuracy gain from adding
two peer implementations to an invariant checker.

## Design

The [plan](PLAN.md) and [file hashes](frozen.json) were recorded before the
hosted run. Eight tasks each cover state machines, transformations, backwards
compatibility and two Python modules. These are synthetic tasks with independent
scoring functions. The two-module tasks check the public behavior of both
modules, without verifying the internal call graph.

The driver uses OpenRouter DeepSeek V4.1 Flash 1214 at temperature zero.
The first answer, two peer submissions and a property checker each receive a
separate prompt. Two peers use different instructions with the same model.
The driver forwards submissions and advisory feedback through the existing
multifile example's Bee episode loop. Bee allows one revision. The first
answer is shared. All final submissions are scored, regardless of the
feedback. The advisory arms ask for a revision on a signal, showing up to
two examples. The generic review control always revises. Matching requests
reuse the cached response. The first-answer baseline is a snapshot.

For each task 20 inputs exercise the candidates and 100 disjoint inputs
determine success. Passing requires exact output on all 100. The model sees
no scoring answers. The scorer and prompts were written for this study,
without external adjudication. Empty input is exercised during feedback and
absent from the randomly sampled scoring set. The scoring inputs of each
task are correlated. Count tasks as the primary unit.

## Results

| Approach | Original solved | Expanded solved | Revisions, original → expanded | Expanded tokens including verification |
| --- | ---: | ---: | ---: | ---: |
| First answer | 30 | 30 | 0 → 0 | 7,461 |
| Always review | 30 | 30 | 32 → 32 | 19,979 |
| One peer | 30 | 30 | 1 → 2 | 17,292 |
| Generated properties | 30 | 31 | 7 → 9 | 33,782 |
| Properties or two peers agreeing against candidate | 30 | 31 | 7 → 9 | 49,856 |

The exploratory expansion added 200 inputs per task with longer sequences
and a changed sampling distribution. It reused every first response, checker,
peer and scoring case. There were no regressions on the 30 initially passing
tasks. Only two initial failures offered repair opportunities. The one
improvement is weak evidence and should be tested on a new sample. Identical
retry prompts can share an answer across arms.

* **greedy** missed 14 cases by treating surviving neighbors as adjacent
  after deletions. Broader inputs exposed 17 discrepancies with the peer.
  The peer-only retry still failed. Property and combined retries passed.
* **ledger** missed five cases involving nested commits and an outer rollback.
  Both peers agreed with each other across all 220 probes, including ten
  wrong answers. For n=2 the commands [-1,-1,5,-3,-2] should end at zero.
  Agreement alone cannot establish correctness.

The provider reported $0.013570122 for the original batch and $0.014094423
for all 173 unique calls across both runs, using request-level usage data.
The second figure includes the first. Per-arm token counts include that arm's
required generators even when another arm reused their answers.

## Controlled mistakes

After the two live batches we ran an offline signal test. Each checker saw
3,200 correct outputs and variants produced by increasing n, dropping the
last input or reversing the input. We removed unchanged outputs per variant,
leaving 7,007 incorrect pairs. Some variants can produce the same answer.
These are deliberately selected mistakes, not independent real defects.
Here a signal counts if any discrepancy or false property is reported.

| Method | Correct outputs flagged | Incorrect outputs flagged |
| --- | ---: | ---: |
| One peer | 32 | 6,999 |
| Both peers agree against output | 31 | 6,841 |
| Generated properties | 516 | 7,006 |
| Properties or corroborated disagreement | 529 | 7,007 |

A generated checker may reimplement behavior despite instructions to check
invariants. No assertion here establishes that the checker used only true
metamorphic properties. The stress test measures detection, not autonomous
repair. In particular, a single wrong check should not force a rewrite.

## Reproduce offline

From the repository root on Linux with Bubblewrap, user namespaces, merged
/usr and Python 3.12, run the following commands. Replay executes the model
sources only in the existing isolated worker. These are cooperative experiments.

```sh
cargo build --no-default-features --example multifile
cd examples/contract_study
python3 -B -m unittest test_study
python3 -B report.py
python3 -B replay.py
python3 -B stress.py | cmp - stress.json
```

The standard and expanded rows are in results.jsonl and expanded.jsonl.
generators.json and revisions.json are non-executable JSON data for replay.
The cache keys are hashes of the request messages. For a new paid experiment,
use a fresh directory and private key file. Keep the original results intact.
The expanded runner specifically validates reuse of the recorded first batch.

```sh
cache=$(mktemp -d)
python3 -B study.py --live "$cache" < "$OPENROUTER_KEY_FILE" > "$cache/new.jsonl"
```

## Provider replay

Before changing the completion gate or adding a provider, replay the same
answers through the CLI. The recorded run used Node 22.23.4, Python and the
same isolated Bubblewrap worker as the original study. No hosted calls are
needed. Run from the repository root.

```sh
cargo build --no-default-features --bin bee
python3 -B examples/contract_study/provider_trial.py target/debug/bee > /tmp/bee-providers.json
diff -u examples/contract_study/provider-results.json /tmp/bee-providers.json
(cd examples/contract_study && python3 -B -m unittest test_study test_providers)
```

For the old Python-only binary use `--legacy` after the binary path.
The pre-change binary and the two-provider run produced identical summaries.
The script checks the actual verdict and individual case observations for
each provider against the visible expected results before writing the summary.
The negative controls cover an empty test file, duplicate identities, a skip,
a passing edit, a failure, a deleted file and a modified test.

Each of 15 sessions starts green, then a mock agent replaces a JSON file of
answers and attempts completion. Only the isolated worker executes model
code. The host test runners see the same data. Each runner has one test per
task, covering 32 tasks. The five batches use correct answers, saved DeepSeek
first answers, and three controlled changes to inputs. Each batch runs on the
original 20 probes, the expanded 220 probes and the 100 scoring cases. The
100-case run is a wiring check with the answers exposed. The 20 and 220
probe sets are disjoint from those scoring cases.

The original probes missed both erroneous first answers (greedy and ledger)
and two of 93 task/mutation pairs with a scoring discrepancy (larger n for
ledger and undo). The expanded probes caught all four misses. Neither set
flagged a task that passed scoring. Each count is per task within a batch.
The mutations are correlated. Both adapters use identical expectations, so
their agreement tests the integration and adds no independent evidence of
correctness. This replay measures detection, not the ability to repair code.

An initial whole-batch assertion on the larger-n variant exhausted Node's
15-second probe budget and correctly produced review_required. The final
fixtures compare one input at a time to limit failure diagnostics. The
production timeout is unchanged. Large project suites can still hit it.

## Choosing five extra checks

The offline coverage trial starts with the original 20 inputs. For each
task and candidate it shuffles the 200 additional probes with 100 fixed
seeds. Random selection takes the first five. Guided selection takes five
with the most peer disagreements, preserving the same order for ties.
The selector has no expected outputs. It uses both saved DeepSeek peers
and candidate outputs on all 200 inputs. Only the budget of extra trusted
checks is equal. Comparing total cost would require charging the extra
executions. The independent reference evaluates selected cases and the
100 disjoint scoring cases. A peer never supplies a pass/fail decision.

Run from the repository root after building Bee as above.

```sh
python3 -B examples/contract_study/coverage_trial.py target/debug/bee > /tmp/bee-coverage.json
diff -u examples/contract_study/coverage-results.json /tmp/bee-coverage.json
(cd examples/contract_study && python3 -B -m unittest test_coverage_trial)
```

Seed zero also runs through the actual CLI with both providers for each
batch and selection method. The other seeds use the offline scorer. Repeated
selections measure sensitivity to input choice on these same tasks. They
are not independent model attempts. This is a retrospective experiment
on known misses with an available reference, not a production gate.

Of the 100 selections, guided selection caught greedy 100 times and random
selection caught it 34 times. Both caught ledger 25 times. The peers shared
the ledger mistake. On the two missed larger-n mutations, guided selection
caught ledger 99 times and undo 100 times, versus 24 and 35 at random.
There were no false alarms against the scoring labels. The study supports
using disagreement to prioritize expensive checks when an independent oracle
exists. It also shows why agreement cannot establish correctness.

See [automatic boundary exploration](BOUNDARY.md) for the five-check follow-up, fresh input pools and reproducible CLI runs.

The [semantic exploration pilot](SEMANTIC.md) compares model-proposed sequences with walks through model-proposed state graphs.

The [longer path experiment](PATHS.md) compares direct examples with graph walks under a fixed five-check budget.

The [adaptive budget trial](ADAPTIVE.md) compares fixed, family, peer, graph and range-based allocations across all 32 tasks.
