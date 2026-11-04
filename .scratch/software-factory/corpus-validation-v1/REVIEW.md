# Source corpus validation

Implemented twelve deterministic source/runtime tasks with frozen source hashes
and family membership. Development uses access control and path containment;
holdout uses command-argument handling. Each family includes vulnerable, patched,
unreachable false-lead and unavailable variants.

## Verification

- 18 Python tests passed, including runtime checks for all twelve tasks, deliberate
  verifier failure against broken target code, frozen-inventory drift rejection,
  answer-label checks, and executable AX bundle transfer in a local directory.
- [Development mock run](development/results.json): 16/16 episodes passed.
- [Holdout mock run](holdout/results.json): 8/8 episodes passed.
- [Original endpoint regression](endpoint-regression/results.json): 6/6 passed.
- [Development replay](development-replay/summary.json): 12 eligible investigations
  with supported outcomes and four deliberately unavailable targets. Replay reads
  raw request logs and recomputes source-task coverage.

Each run retains source, transcript, request log, strict score, diagnostic score,
verifier observations and fingerprints. Runs used the existing development binary.
The source runs preceded the final addition of the explicit inventory hash field
to the manifest; they still contain the full inventory, task source hashes and
corpus-module fingerprint. The final tests and endpoint regression ran afterward.

The AX upload script was exercised locally, including imports of transferred
modules and frozen-inventory validation. A remote AX invocation was not performed.

No model API calls were made. Holdout mocks contain scripted answers and validate
plumbing only; no candidate was selected using holdout outcomes. These results do
not establish hunting improvement. Runtime evidence is independently checked;
source citations are requested but not adjudicated automatically. Agent workspace
separation keeps evaluator answers out of supplied context, but host mode is not
a tamper-proof security boundary.

Next slice: versioned baseline/candidate playbooks, matched-trial validation and a
paired report with review gates. A paid live cycle still needs a dollar cap and
trial count.
