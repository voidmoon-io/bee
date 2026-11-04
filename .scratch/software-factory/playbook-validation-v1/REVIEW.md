# Paired playbook validation

Completed implementation slice 3: versioned baseline/candidate playbooks, matched
episode provenance, raw-evidence validation, paired reporting, and provisional
review gates. No live inference, candidate promotion or external publication.

## Evidence

- 26 tests passed, including missing/duplicate pairs, mismatched model/binary/task
  contracts, tampered evidence, stale scores, formatting-only gains, provider
  failures, harmful regressions, playbook validation and failed-run retention.
- [Development report](development-report/REPORT.md): 32 mock episodes, 16 complete
  pairs, 12 eligible ties, four deliberately unavailable pairs excluded.
- [Holdout report](holdout-report/REPORT.md): 16 mock episodes, eight complete pairs,
  six eligible ties, two deliberately unavailable pairs excluded.
- [Endpoint regression report](endpoint-report/REPORT.md): six mock episodes, three
  complete pairs, two eligible ties and one unavailable pair excluded.
- Every report validates artifact hashes and recomputes scores from saved runtime
  evidence. Each reports `mock_pipeline_only`. These are pipeline checks, not
  evidence that a candidate improves hunting.
- Repetition 1 reverses baseline/candidate order. All runs used the same existing
  development Bee binary, fingerprinted in each manifest.
- AX packaging tests execute the upload script locally and verify the transferred
  modules. Remote AX execution was not performed during this slice.

The reports retain exact playbook contents/hashes, task/source versions, model,
provider configuration fingerprint, budgets, tools, scorer/report versions and
per-episode artifact hashes. Original evidence is retained alongside reports.
Cost remains unknown rather than inferred from shared provider balances.

## Next live-cycle boundary

Implementation slices 1–3 are complete. Slice 4 requires a concrete dollar cap,
trial count and final review gate before any paid execution. The current two-repeat
mock demonstration comprises 32 development and 16 holdout episodes; that is not
authorization to spend on 48 model episodes.

The provisional gate detects descriptive signals only. Even a clean repeated live
holdout signal requires human review and regression checks. The holdout is one
synthetic family, source citations are not automatically adjudicated, and repeated
tasks are not independent projects. No general hunting-effectiveness claim is
supported by these mock results.
