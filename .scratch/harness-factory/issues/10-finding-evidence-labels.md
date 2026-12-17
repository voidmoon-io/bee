# Findings show what their evidence actually proves

Status: done

From the 07 audit.

## Problem

- `severity_vector` (`src/tools/finding.rs:157`) is the model's impact claim. Code computes the
  score from it but never ties it to a harness-set impact field.
- `corroborated` (`finding.rs:128`) is true for any valid receipt, so a `bash ls` receipt counts.

## Change

- Code labels a finding's severity `impact: proven` only when a cited receipt is a `repro_run` or
  `http_impact` with `impact_supported: supported`, and `impact: asserted` otherwise.
  `list_findings` shows the label.
- Replace the single `corroborated` flag with a per-reference line: the receipt's tool and its
  harness-set fields (`decision`, `impact_supported`).

## Acceptance

- Tests: a finding citing only a `bash` receipt shows `impact: asserted`; one citing a supported
  `repro_run` shows `impact: proven`; the model has no argument that sets the label.

## Comments

- 2026-12-02: PR https://github.com/voidmoon-io/bee/pull/88 (`feat/hf-10-finding-evidence-labels`). Label + per-receipt summary stored on the Observed event at record time; cross-session receipts stay refused; old entries fold as asserted. No SARIF export exists (sarif.rs is import only).

- 2026-12-06: merged as PR #88.
