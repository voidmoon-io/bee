# Longer transition sequences

This follow-up uses the original saved graphs, five direct examples, eight
state tasks, 20 baseline probes, 100 held-out scoring cases and submission
cache. No additional hosted calls. We know the nested transaction witness
and two parameter mutations, so the experiment is retrospective.

Keep n=2, five extra checks, and ten commands per check. Compare all five
direct examples, the previous pair-based walk, and a walk that reaches a
distant state, exercises an operation there, leaves and tries to return.
Combine three direct examples with two walks from each strategy. Cycle
through every three-of-five subset three times over 30 seeds. Use the same
subset for both mixed strategies. No selection uses task names, outputs or
expected answers. Keep the previous scoring protocol including first-seed
replay through Python and Node. Count selections catching all three known
misses and check for signals on answers that passed the holdout.

## Exploratory follow-up

After scoring the original arms, compare retaining three direct examples by
greedy coverage of command triples (collapse positive payloads to one symbol,
shuffle ties). Pair them with either the previous long walks or two new
over-limit walks. The latter try repeating the last incoming command once
when it leaves the abstract state unchanged, then take a different action,
exit and return. This deliberately targets capacity errors after seeing the
original misses. Keep the same ten commands and five extra checks.

## Results

Each number counts selections that detected the defect. All five direct
examples form one fixed set. The other rows use 30 selections from the same
cached inputs and graphs. Each task gets its own five checks. The last
column counts seeds that caught all three defects across the two tasks.

| Strategy | Ledger submission | Ledger capacity mutation | Undo history mutation | All three |
| --- | ---: | ---: | ---: | ---: |
| Direct only (one set) | 1 | 0 | 1 | 0 |
| Pair coverage | 0 | 4 | 0 | 0 |
| Longer paths | 19 | 2 | 10 | 0 |
| Three direct + two pair walks | 18 | 0 | 18 | 0 |
| Three direct + two longer paths | 20 | 1 | 18 | 0 |
| Diverse direct + longer paths (exploratory) | 7 | 1 | 30 | 0 |
| Diverse direct + over-limit paths (exploratory) | 9 | 5 | 30 | 2 |

The longer traversal changed how the ten commands were spent. It used
shortest paths to reach distant states, prioritized actions that stayed
in the same state, and varied the exit before returning to the start if
possible. The exact nested transaction witness `[-1,-1,1,-3,-2]` appeared
in 19 of 150 long sequences and none of the original 150 pair walks.

The mixed strategy caught the real defect on two additional selections
compared with pairing the same three direct examples with short walks.
Selecting direct examples by triple coverage improved undo detection but
often removed the one example with the nested rollback. No arm flagged
an answer that passed the holdout. A reference implementation supplied
expected values in every arm. These are detection counts, not repair rates.

Keep the direct examples when possible. The small, retrospective study
provides little reason to automatically displace them with generated walks.
The next comparison should measure the marginal value of extra paths on
unseen tasks against an equal number of fresh direct examples.

## Reproduction

Follow the [semantic pilot prerequisites](SEMANTIC.md). Run from the
repository root. The first selection of each arm and batch goes through
both CLI providers, for 35 offline sessions. All remaining selections
use the same independent scorer.

```sh
cargo build --no-default-features --bin bee
cd examples/contract_study
python3 -B -m unittest test_paths test_semantic test_boundaries test_study test_coverage_trial test_providers
python3 -B path_trial.py ../../target/debug/bee > /tmp/path-results.json
diff -u path-results.json /tmp/path-results.json
```
