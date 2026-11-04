# Baseline diagnostic replay

Replayed six saved live episodes without model calls or changes to source artifacts.
The [manifest](manifest.json) fingerprints source evidence and diagnostic code.

- Original strict pass rate: 5/6.
- Quality-eligible endpoint investigations: 4; supported outcomes: 4.
- Supported confirmations: 2; justified refutations: 2.
- Deliberately unavailable targets: 2, separately classified and excluded from the
  hunting-quality denominator.
- JSON assessment objects: 5; fenced JSON assessment object: 1.

This reproduces the original manual review's distinction between formatting and
investigation behavior. Both arms succeeded on all eligible tasks. There is no
evidence here that the guided playbook improves hunting quality.

Validation: 13 Python evaluator tests passed. Six local mock episodes also passed,
including the new diagnostic outcomes. The mock run used the existing development
binary; its fingerprint is in `/tmp/bee-software-factory-diagnostics-mock-2/manifest.json`.
Mocks validate orchestration, not model skill. No Rust changes were needed.

Next implementation slice: source-plus-runtime fixtures and a frozen family split.
Live candidate trials still require a concrete dollar budget and trial count.
