# Source audit workflow (`bee audit`)

Status: Implemented in this change.

## Goal

Make Bee's existing source-analysis tools usable as one built-in, resumable,
evidence-producing audit workflow without turning Bee into a commercial product or
weakening its invariants:

- **No arbitrary generated-code execution.** `repro_run` only runs operator-declared
  reproduction profiles. HTTP proofs run only through the scoped Interceptor
  (`[policy.http]`, `http_scope`/`http_send`/`http_impact`).
- **No machine-written verdicts.** Findings are recorded by agents with receipts;
  human adjudication stays exclusively in `bee findings adjudicate`.
- **No automatic promotion or PRs.** Reports are local artifacts.
- **Fail-closed capability model.** Every stage still runs through the existing
  session builder, policies, consent/scopes and static attenuation checks.

## Workflow (`workflows/audit.toml`, embedded as the default for `bee audit`)

Stages:

1. `pin` (deterministic): resolves the repository cwd and full 40-character `HEAD`
   commit with fixed git commands.
2. `collect` (deterministic): fixed local lexical scan over tracked files emitting
   metadata-only lead candidates (path, line, rule, class, title, severity, digest).
   No source text leaves the scan; candidates are leads, never findings.
3. `batch` (deterministic): chunks leads into batches of four for bounded triage.
4. `triage` (agent, `foreach` batches): pins the source, reads pages with
   `source_read`, checks `list_findings` for prior verdicts, and returns per-lead
   assessments (`supported`, `contradicted`, `insufficient`, `known`).
5. `flatten` (deterministic): joins leads and assessments into counts + items.
6. `queue` (deterministic): passes only `supported` leads to proof.
7. `prove` (agent, `foreach` supported leads): re-reads pinned source, optionally
   runs `repro_run` against operator configured profiles and/or scoped HTTP checks
   against `target_host`, records a finding citing its own session receipts, and
   optionally records a `hunt_checkpoint`. Never records impact it did not measure.
8. `queue_review` (deterministic): collects recorded findings for cold review.
9. `cold_review` (agent, `foreach` recorded finding): independent review using only
   `list_findings` and `receipt_get`; advisory state only.
10. `report` (deterministic): coverage counts, decision:
    - `clear`: no recorded findings
    - `review`: findings recorded
    - `gate_failed`: `gate = true` and no finding has agent-reported proven impact
    - `incomplete`: lead collection was truncated

Workflow inputs: `threat_model` (string, optional), `target_host` (string, optional;
opt-in HTTP target already permitted by `[policy.http]`), `gate` (boolean, default false).

## Report and SARIF

`bee audit report` and the post-run step of `bee audit` fold the finding ledger via
`bee::findings::fold` and write under `--report-dir` (default `.bee/audit`):

- `audit-report.json`: typed report with findings, evidence grade
  (`proven` / `source_supported` / `asserted`), impact, severity, verdict, receipts,
  counts, coverage and skipped ledger events.
- `audit-report.md`: human-readable report plus a "What this does not prove" section.
- `audit.sarif`: SARIF 2.1.0 results with `beeFindingId/v1` fingerprints and
  evidence-grade properties.

`bee audit` exits `0` on completed workflow, `3` (`EX_INCOMPLETE`) on blocked
(truncated coverage), and `65` (`EX_DATAERR`) on failed (gate) or workflow error.

## Feature gates

`bee audit` and `bee::audit` compile with `--features findings`. Running the
embedded workflow requires the tools it names to be built: `sec` (findings, source,
repro, scanners, gitlog, astgrep, cvss) and optionally `intercept` for live HTTP
proofs. Missing features fail workflow validation before any model client or scope.
