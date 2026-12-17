# Semantic exploration pilot

Use the existing eight state tasks and cached first submissions. Ask
DeepSeek V4.1 Flash 1214 for an abstract transition graph and separately
for five command sequences per description. No answers, code, known failures,
scoring labels or task names in the queries. Fix n=2 and 10 commands per
sequence. Use only validated JSON data from the generator.

Compare the direct answer, uniform random commands and graph walks that
prefer unseen pairs of consecutive edges, breaking ties randomly. Generate
five distinct inputs per task excluding all prior inputs. Run 30 seeds for
randomized strategies. A fixed direct answer counts only once. Retain all
20 original probes. Score independently with the existing reference. Replay
the first selection through both Bee providers. Report real first-submission
failures and the same three controlled changes separately. Only ledger has
a known real failure in this subset. This exploratory test cannot establish
general performance.

## Findings

The original probes missed three defects in this subset. The direct arm
used one fixed set per task. The other arms used 30 sets of five sequences
each, with a single inferred graph per task shared across seeds.

| Defect | Direct set | Graph sets | Uniform sets |
| --- | --- | ---: | ---: |
| Ledger first submission | caught | 0/30 | 0/30 |
| Ledger increased n | missed | 4/30 | 0/30 |
| Undo increased n | caught | 0/30 | 0/30 |

No holdout-passing answer was flagged. The direct arm and the graph arm
each had a single model generation per task before validation retries.
The 30 selections measure variation in traversal. They are not independent
model attempts. The first seed of each randomized arm and each direct set
ran through the CLI with both providers for all five batches.

The graph can express the shortest nested-commit counterexample. With n=2,
commands `[-1,-1,1,-3,-2]` begin twice, add one, commit the inner transaction
and roll back the outer one. The cached implementation leaves one instead of
zero. Across 150 graph paths, 44 contained the two begins consecutively and
four contained the first three commands together. None continued that prefix
with a commit. Pair coverage did not exercise this longer interaction.
The direct example `[1,-1,2,-1,3,-3,-2,4,-1,5]` produced four instead of
one immediately after rollback. The direct example is independent of the
graph and need not be representable with the same numeric commands.

The generator received only the public description and arm prompt. Three
graphs had invalid sizes or dangling states, and two direct sets used -5
outside the requested range. Six repair calls brought all 16 proposals
into shape. The first graph repairs used a four-state limit and subsequent
corrections added explicit state names. The generator now includes that
clarification from the first retry. The archive retains every attempt.
Validation establishes shape only. The reference supplies every expected
answer. OpenRouter reported $0.0019863122 for 22 calls.

## Reproduce

Use the same prerequisites as the [provider replay](README.md#provider-replay).
The following replay is offline. Run from the repository root.

```sh
cargo build --no-default-features --bin bee
cd examples/contract_study
python3 -B -m unittest test_semantic
python3 -B semantic_trial.py ../../target/debug/bee > /tmp/semantic-replay.json
diff -u semantic-results.json /tmp/semantic-replay.json
```

For a new paid run, supply a new output filename to semantic_generate.py,
redirect the private key file to stdin and use the new file with the
trial's `--proposals` option. Keep the recorded set intact.
