# How Bee should verify new features

## Decision

Use existing project tests and explicit, executable requirements to block a
Finish call. For new behavior, let a model suggest **inputs**. Execute a
separate implementation to propose outputs. Record disagreements and abstain
when behavior is uncertain. Keep generated results advisory until an independent
source establishes the requirement. Do not let an unverified expectation force
an edit to a passing solution.

This recommendation comes from ten research assignments using OpenRouter
DeepSeek V4.1 Flash 1214 and two local experiments. The product comparisons
use vendor documentation. We did not run the commercial products.

## What transferred from the research

| Research area | Strongest fit for Bee | Practical constraint |
| --- | --- | --- |
| Test oracles | [Konstantinou et al.](https://arxiv.org/abs/2410.21136) investigate whether generated checks capture intended behavior. Track mistaken expectations separately from defects in the submitted code. | Our previous requirements-only generator already had no access to the implementation. Hiding it was insufficient. |
| Differential execution | [CodeT](https://arxiv.org/abs/2207.10397) combines agreement across programs and tests. Our adaptation measures the quality of the expected answers themselves. | Different prompts to one model can share a misconception. |
| Metamorphic testing | [GenMorph](https://arxiv.org/abs/2312.15302) and [its implementation](https://github.com/jonayerdi/genmorph) search for relations between executions. Try translating all inputs by a constant for a gap-based grouping function. | Review the relation first. Scaling values and the gap parameter by two is unsound. With one missing integer allowed, 0 and 2 group together. With two allowed, 0 and 4 split. |
| Property testing | [Arrow's Rust round-trip tests](https://github.com/apache/arrow-rs/blob/main/parquet-variant/tests/proptest.rs) deliberately include unusual inputs. [Hypothesis stateful testing](https://hypothesis.readthedocs.io/en/latest/stateful.html) compares operation sequences to a simpler model. | Generate empty, singleton and exact-boundary cases explicitly. Preserve minimized failures for replay. |
| Mutation testing | [Just et al.](https://homes.cs.washington.edu/~rjust/publ/mutants_real_faults_fse_2014.pdf) study how well artificial faults stand in for real ones. [mutmut](https://github.com/boxed/mutmut) is an option for Python. | We used controlled defects with concrete witnesses. Real-world defect detection remains unmeasured. |
| Agent grading | [SWE-bench grading](https://github.com/SWE-bench/SWE-bench/blob/main/swebench/harness/grading.py) separates repairs from retained behavior. | Record final code quality even when the gate refuses completion. |
| Products | [Diffblue Cover](https://cover-docs.diffblue.com/get-started/what-is-diffblue-cover) targets regression suites. [VectorCAST Reqs2x](https://www.vector.com/en/business-unit/code-testing-and-verification/resources/vectorcast-2026-launches-ai-powered-requirements-based-test-creator/) exposes requirement mappings and tests for review. [Copilot](https://docs.github.com/en/copilot/tutorials/write-tests) assists with test authoring. | Borrow the separation between proposing, reviewing and enforcing a check. No purchase is needed for this trial. |
| Formal methods | [CrossHair](https://crosshair.readthedocs.io/en/latest/introduction.html) can look for Python counterexamples. [Kani](https://model-checking.github.io/kani/reference/experimental/contracts.html) supports experimental Rust contracts. | Use these for trusted specifications. They cannot establish whether the specification matches intent. |
| Clarification | [Jha et al.](https://www.csl.sri.com/users/tiwari/papers/icse2010.pdf) use inputs that distinguish alternative programs. | Ask about a minimal disagreement only if the written task and project checks leave it unresolved. |
| Evaluation design | [EvalPlus](https://arxiv.org/abs/2305.01210) broadens test inputs to expose solutions that pass weaker suites. | Freeze the scorer and count rejected but correct submissions separately. Split by task family when measuring transfer. |

## Experiment 1. Predicting answers versus running code

For each of the ten previously audited features, we made three separate
requests with the same model at temperature zero. We asked for direct code,
index-based code and explicit state respectively. No request included input
examples, expected answers, the reference or another response. Each function
ran in a separate Bubblewrap process against its original inputs and 100
seeded nonempty additional inputs. The 30 response digests differed. That
does not establish algorithmic independence. The reference in feature_audit.py
was used only for scoring.

| Method on the same 59 inputs | Correct | Wrong | Abstained |
| --- | ---: | ---: | ---: |
| Original generated answers | 46 | 13 | 0 |
| Keep answers matching a second blind prediction | 41 | 7 | 11 |
| Keep original answers matching all three executions | 46 | 0 | 13 |
| Use outputs of the direct implementation alone | 59 | 0 | 0 |
| Use outputs only on unanimous execution | 59 | 0 | 0 |

All three executions also matched the reference on 1,000 additional cases.
The three-way vote had no measurable advantage here. The 30 calls cost
$0.002587992. This is a retrospective check of proposed answers on ten familiar
features, not a new end-to-end agent completion rate. Each function contributes
many correlated cases. The original coding model also passed all ten tasks on
its first try, so these tasks provide little information about hard problems.

## Experiment 2. Do those checks catch defective code?

We applied ten input, output and boundary changes to each audit function.
A separate bounded grid found an input demonstrating different behavior for
each of the 100 changes. This establishes that each change is observable. It
does not make them 100 independent real bugs. Some changes can behave alike.
All suites below accepted the original audit functions. Suites that reject
correct reference code do not receive credit for catching faults.

| Checks | Seeded faults detected out of 100 |
| --- | ---: |
| Filter the original answers by unanimity | 64 |
| Use executed answers on the original inputs | 65 |
| Existing 44 independent examples | 78 |
| Executed answers plus 1,000 additional inputs | 91 |
| Above plus the explicit empty-input rule, added after inspection | 100 |

All nine misses in the expanded run were empty-input faults. The final row is
a post-hoc diagnostic. It shows how one requirement written directly in the
task can cover an entire class of omissions.

## Recommended next live run

Freeze 30 new tasks across at least three families, including stateful edits
and cases where the first implementation fails. Prepare a reviewed scorer
in advance. Generate one implementation in a separate context from the
coding agent. Compare plain review, advisory execution feedback, and advisory
feedback plus a second implementation on disagreements. Give each arm the
same first answer and one revision opportunity. Add explicit project tests
to every arm. Keep the evaluator's examples out of prompts.

Measure task-level improvements and regressions, false acceptance, correct
solutions refused, abstentions, cost and latency. Score every final program.
Report differences by task family. Before making generated checks mandatory,
repeat on a fresh set with independent adjudication of every disputed case.

## Reproduce

Use the Linux environment described in README.md. From this directory run

```sh
python3 -B -m unittest discover
python3 -B vote_report.py
python3 -B mutation_trial.py
```

The offline reports use votes.jsonl. A new paid run can be captured separately
with `python3 -B votes.py --live < "$OPENROUTER_KEY_FILE" > /tmp/bee-votes-new.jsonl`.
Only outputs, response hashes and usage are retained. The scripts do not
register a production Finish gate or store provider credentials.
