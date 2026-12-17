# Deriving completion checks from a repository test suite

The benchmark restores 16 individual functions in the [more-itertools 10.6.0 source distribution](https://pypi.org/project/more-itertools/10.6.0/).
The archive digest is pinned in bench.py. Only Python package and test files
are loaded. The repository is evaluated as a package, but the editing task is
bounded to a single function. The model sees its signature, documentation and
available imports. It cannot browse the repository or modify the tests.

## Contract discovery

Run unittest discovery on the intact version. Of 826 tests and doctests, 825
passed and one was skipped. Replace the target implementation with a stub
raising NotImplementedError and rerun the passing set. The newly failing IDs
form the requirements, including callers that exercise the changed function
indirectly. Subtests count once under their runnable parent.

Sort those IDs by SHA-256, give alternating IDs to the completion verifier,
and reserve the rest for scoring. The resulting contracts have 77 visible
and 68 reserved test assignments across the 16 tasks. IDs can recur across
tasks. The final scorer runs all 825 baseline-passing tests on valid submissions,
including the reserved cases and unaffected tests. Invalid submissions and
failed processes cannot pass. At most five diagnostics are retained per check.

## Experiment

The Python driver uses the existing multifile example's Rust adapter. A first
OpenRouter response from DeepSeek Flash is shared by all three Bee episodes.
The adapter maps every submission to a Finish call. Plain accepts immediately.
Review always requests one revision. Guided requests one revision only after
failed checks and includes their diagnostics. If checks still fail, the episode
runs out of turns. An accepted submission that fails final scoring counts as
a false completion. This measures the adapter's acceptance policy, not whether
a model would claim success in an unrestricted session.

Only the generated function body is inserted. Each test process runs in a
fresh Bubblewrap namespace with a temporary filesystem and read-only /usr.
The worker receives package files and test IDs without the API key or Bee
checkout. Tests and candidate code run in the same Python interpreter. This
benchmark assumes cooperative code. Reserved tests are excluded from feedback,
but the source distribution is public and may be familiar to the model.

## Reproduction

Use Linux with Bubblewrap, user namespaces, a merged /usr layout, and Python
3.12. Build the adapter at the repository root, then run the offline checks.

```sh
cargo build --no-default-features --example multifile
cd examples/repository_contract
python3 -B -m unittest test_bench
python3 -B summarize.py
```

To generate a fresh manifest, run the following. Supply a local sdist via
`--archive PATH` to avoid downloading it.

```sh
python3 -B bench.py > /tmp/bee-contracts-new.json
```

The following step incurs provider charges. Set OPENROUTER_KEY_FILE to the
path of the private key file. Keep the recorded data unchanged.

```sh
python3 -B bench.py --live /tmp/bee-contracts-new.json < "$OPENROUTER_KEY_FILE" > /tmp/bee-repo-new.jsonl
```

The initial body-pilot.jsonl used JSON-encoded function bodies and only the
last line of each failure. It scored 1/16 plain, 2/16 review and 2/16 guided.
Mixed indentation and missing failure details made some outcomes ambiguous.
The current runner requests complete Python functions and provides syntax
locations and longer test diagnostics. Both runs used the same contract split.
The runs have different initial answers, so any change between them cannot be
attributed to the output format alone.

## Recorded complete-function run

| Policy | Solved | Accepted with failures | Unfinished | Calls | Tokens |
| --- | ---: | ---: | ---: | ---: | ---: |
| First submission | 7 | 9 | 0 | 16 | 15,406 |
| Always review | 7 | 9 | 0 | 32 | 36,941 |
| Inferred contract | 8 | 1 | 7 | 25 | 33,751 |

The comparison cost $0.010363703 counting shared calls once. Guided feedback
fixed minmax on the second attempt. Generic review fixed none of the nine
failing first submissions. The guided split_at submission passed its three
visible checks but failed the reserved test_combination, where maxsplit and
keep_separator interact. A final full-suite check would have caught this
before acceptance. Seven rejections do not represent additional solves.

Treat this as evidence about recognition of incomplete work on this package.
The repair difference is one task. The public benchmark is small and uses
one model and one sample per task. A useful next evaluation would test whether
the discovery method works on changes without a known-good implementation.

## New features without a reference implementation

Ten requests add functions absent from the pinned package. Each takes a
one-shot integer iterable and a positive integer. The request and 44 independent
examples in features.py were written before generation. Only the requests were
sent to the generator and coding model. Similar inputs may occur independently.
No reference implementation was used to select generated checks.

DeepSeek Flash generated up to six input/output examples per request. An
initial attempt failed on an oversized case set. The recorded run used the
first six structurally valid examples within input bounds. The generated
answers were frozen before coding. Bee used those examples for feedback and
acceptance. Final scoring excluded generated expectations and used the 44
independent examples across tasks plus 825 existing tests per valid submission.

All ten first submissions and all ten generic revisions passed. Seven guided
submissions were rejected after retry. Three still passed independent scoring.
Four regressed, including two invalid Python responses. A separate audit written
after generation found 13 incorrect answers among 59 generated examples. A
fresh call to the same model saw only the inputs and request. Of 48 answers
that agreed, seven were still wrong. This screen was evaluated retrospectively
and never changed the trial. The complete recorded run including generation
and screening cost $0.004313144, excluding the interrupted generation attempt.

Run the offline analysis from this directory with the same prerequisites.

```sh
python3 -B -m unittest test_bench test_features
python3 -B feature_summary.py
python3 -B feature_audit.py
```

For a new paid trial redirect the private key to stdin for each command.
Save generation output to a fresh JSONL path and pass it to the live runner.
The optional screen reads the recorded feature-contracts.jsonl.

```sh
python3 -B feature_trial.py --generate < "$OPENROUTER_KEY_FILE" > /tmp/bee-new-features.jsonl
python3 -B feature_trial.py --live /tmp/bee-new-features.jsonl < "$OPENROUTER_KEY_FILE" > /tmp/bee-new-answers.jsonl
python3 -B feature_screen.py --live < "$OPENROUTER_KEY_FILE" > /tmp/bee-new-screen.jsonl
```
