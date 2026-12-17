# Paired verification study

Before calling the provider, freeze the task descriptions, scoring functions,
worker and runner. Run 32 distinct tasks once with DeepSeek Flash 1214.
Each has 20 probe inputs and 100 disjoint scoring inputs. Include eight tasks
each for state, transformations, compatibility and two-module edits. The
two-module scorer checks both public functions, without requiring a specific
internal call graph.

Primary outcome is the count of tasks passing all 100 scoring cases. Also
report first failures repaired, new regressions, missed cases, generation
and retry costs. Score the submitted program even after negative feedback.
Use the same first answer for each arm. Always request one plain review for
a control. Otherwise give at most one advisory revision when triggered.
A single peer disagreement triggers differential review. A generated
invariant failure triggers property review. Combined review uses invariant
failures plus discrepancies corroborated by both peers. An invalid initial
output triggers all assisted arms. A checker that fails to run abstains.
Cache identical prompts. No candidate has access to the scoring outputs.
Use a single provider and model. This is a descriptive pilot.
