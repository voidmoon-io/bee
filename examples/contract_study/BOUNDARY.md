# Boundary exploration protocol

This is a retrospective experiment. We already know the four misses, including
the transaction ordering problem. No production behavior changes. Reuse the
32 tasks, first submissions, three mutation batches, correct controls, 100
seeds, 20 baseline tests, and 100 scoring inputs. Select five extra inputs.
Compare to the saved random and disagreement controls. Verify seed zero
through both CLI providers for each new arm and batch. Count any signals on
holdout-passing answers separately. Preserve the original scoring set.

1. Select from the existing 200 extra inputs by greedily covering new
   length, run, value, control-transition and record-field boundaries.
2. Generate five fresh inputs from the input family and literals in the
   public specification. Exercise lengths near n, repeated commands,
   ordered combinations of control codes, and absent/null/zero fields.
3. Give the first two slots to peer disagreements when available. Fill
   the remaining slots from the generated inputs in order.

Exclude duplicate and held-out inputs from fresh cases. Use no labels or
task names to choose boundaries. Charge the hybrid for scanning the pool
with peers. For all arms only the study reference supplies expected values.
A common seed is a paired input selection, not a new model submission.

## Recorded results

Each entry counts detections in 100 selections for one previously missed
answer. The first two columns concern real model answers. The last two
concern increasing the parameter by one in the reference implementation.

| Five extra checks | Greedy | Ledger | Ledger mutation | Undo mutation |
| --- | ---: | ---: | ---: | ---: |
| Random from the pool | 34 | 25 | 24 | 35 |
| Peer disagreement | 100 | 25 | 99 | 100 |
| New boundary coverage within the pool | 8 | 100 | 64 | 100 |
| Freshly generated boundaries | 63 | 74 | 0 | 100 |
| Up to two disagreements plus generated cases | 100 | 74 | 77 | 100 |
| Exploratory disagreement then pool boundaries | 100 | 100 | 99 | 100 |

The first two rows are the saved coverage trial controls. No arm flagged a
holdout-passing submission. The original 20 checks remain included. New
cases use a narrow parser for the public task templates in this study.
They include repeated inputs of length n−1, n and n+1, optional fields, and
ordered combinations of literal negative command codes. This is tailored
to the study domains. In particular, only one description declares three
distinct negative commands. The generator for that shape repeats the first
command twice at n=2, which cannot expose every change to the capacity.

The final row is a post-hoc follow-up. Rank inputs on which at least one
peer disagrees first. Fill any remaining slots with distinct inputs from
the five chosen by greedy boundary coverage. When all peers agree, all five
checks come from the boundary selector. Seed zero of every new arm and
batch passed through both Python and Node in Bee. Other seeds were scored
offline. The results measure detection only with independent expected
answers. The full suite is still needed to establish a regression baseline.

## Reproduction

Use the same Linux prerequisites as the [provider trial](README.md#provider-replay).
From the repository root run

```sh
cargo build --no-default-features --bin bee
cd examples/contract_study
python3 -B -m unittest test_boundaries test_coverage_trial test_providers test_study
python3 -B boundary_trial.py ../../target/debug/bee > /tmp/boundary.json
diff -u boundary-results.json /tmp/boundary.json
python3 -B boundary_fresh.py > /tmp/fresh.json
diff -u boundary-fresh.json /tmp/fresh.json
```

## Sensitivity to the input pool

The same 38-command ledger input at index 181 was selected in every one of
the original 100 pool runs. To measure that dependency we drew 30 fresh
pools of 200 inputs per failing model task, excluding all original probes,
scoring cases and prior draws. This exploratory offline check uses the same
integer-list sampling distribution and runs the saved submissions and peers
in the isolated worker. Every pool contained at least one witness for each
defect. Only the five selected inputs contribute to the policy counts.

| Policy | Greedy out of 30 | Ledger out of 30 |
| --- | ---: | ---: |
| Random | 8 | 12 |
| Boundary coverage | 4 | 10 |
| Peer disagreement | 30 | 12 |
| Disagreement then boundary coverage | 30 | 10 |

The fixed-pool advantage for ledger disappeared. Generic feature coverage
tracks pairs of control codes but does not represent nesting depth or
which transaction is open. Keep this selector experimental. A better test
would generate state transitions for new tasks with reviewable semantics
and evaluate on fresh pools before looking at their results.
