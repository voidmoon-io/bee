# Review existing Bee findings

This proof of concept compares two snapshots of the finding ledger. Three deterministic
stages compare IDs, triage each in-scope finding with bounded `foreach`, and summarize
the result. They make no model or tool calls and never write to the ledger.

## Try the fixture

From the repository root, with a debug build of Bee and jq installed, run

```bash
bee=./target/debug/bee
"$bee" workflow validate workflows/review
"$bee" workflow run workflows/review --host \
  --input-json @workflows/review/example.json --out review.json
jq -r '.outputs.report.markdown' review.json
cargo build --features findings --bin bee  # includes the ledger bridge prerequisite
python3 workflows/review/test.py
```

The example uses shortened IDs and only the fields consumed by this workflow.
Expect two new findings awaiting review, one known finding and one with a human
verdict. A fifth finding falls outside the changed paths. The test uses the same
debug binary unless you set `BEE`.

The example uses unenforced host mode for trusted, local workflow code. In CI use
a trusted workflow revision, binary, policy and inputs. Keep the full report and
checkpoints private. The Markdown summary contains counts and fixed labels only.

## Compare project snapshots

Save a trusted copy of the base revision's folded `.bee/findings/view.json` as
`base-view.json`. Refresh the current view through your usual upstream collection
process. Both snapshots must belong to the same project. The view is a cache, so
check freshness before asserting coverage.

```bash
git diff --name-only -z origin/main...HEAD > paths.z &&
jq -n --slurpfile base base-view.json --slurpfile head .bee/findings/view.json \
  --rawfile paths paths.z '
  {baseline: $base[0], current: $head[0],
   changed_paths: ($paths | split("\u0000") | map(select(length > 0)))}' > inputs.json
```

Omit `changed_paths` for all paths. An empty list selects none. Matching uses
exact repository-relative paths, including the filename. This filters existing
findings and cannot establish which files were reviewed. It does not run a scanner,
revalidate evidence, infer fixes from missing IDs or detect new sightings of known IDs.

Only after confirming that collection finished for the selected scope, run

```bash
./target/debug/bee workflow run workflows/review --policy "$REVIEW_POLICY" \
  --input-json @inputs.json --input coverage_complete=true --out review.json
```

Set `REVIEW_POLICY` to your local policy path. Add `--input gate=true` to fail on
new IDs without a verdict. Use the same inputs and `--resume <run-id>` after an
interruption. Start a fresh run for changed snapshots.

| Decision | Exit | Meaning |
|---|---:|---|
| clear | 0 | No new IDs awaiting a human verdict in scope |
| review | 0 | New IDs awaiting a verdict, advisory mode |
| gate_failed | 65 | New IDs awaiting a verdict, gate enabled |
| incomplete | 3 | Coverage unconfirmed or either view reports skipped events |

Read `.outputs.report.decision` alongside the exit code since execution errors can
also exit nonzero. Incomplete coverage takes precedence over the gate. The current
verdict wins when present, otherwise the baseline verdict is retained. Every verdict
state, including confirmed and deferred, counts as adjudicated. This gate measures
new unadjudicated work only. It cannot certify that a change is safe.

## Optional AI review and revalidation

Run `ai.toml` for one approved packet. Both reviewers receive only the claim
and evidence fields from the runtime inputs. Never pass
either finding view or a full report as an AI input. Project guidance is disabled
and both agents have only the `finish` tool.

Try the synthetic packet with a configured provider and its key in the environment.
For OpenRouter, use a Bee provider file with `api_key_env = "OPENROUTER_API_KEY"`.

```bash
./target/debug/bee workflow validate workflows/review/ai.toml
./target/debug/bee workflow run workflows/review/ai.toml --host \
  --provider "$HOME/.config/bee/provider.toml" \
  --input-json @workflows/review/packet.json --out assessment.json
jq '.outputs | {review, revalidate, report}' assessment.json
```

For a real comparison, select a pending ID from the offline report and prepare
a local draft using the same input snapshots used to generate that report.

```bash
jq '.outputs.triage[] | select(.action == "review" or .action == "needs_evidence")' review.json
jq -e --arg id "$FINDING_ID" '.current.findings[] | select(.id == $id) |
  {id, claim: .title, evidence}' inputs.json > draft.json
```

Review and redact the draft before supplying it in place of the fixture. Use a
trusted workflow and a policy in place of host mode for production data. Protect
transcripts, checkpoints and model output as sensitive data.

The second agent assesses the evidence independently without seeing the first
assessment. Both use the selected provider. The final stage preserves the input ID
and returns `supported`, `contradicted`, `insufficient` or `disagreement`. Invalid
assessments fail the run. Reasons are untrusted model text. These advisories
never update a verdict or override the offline gate. The workflow requests a
$0.50 shared spend limit and six total turns per packet. The regression tests
use a loopback provider with a dummy credential.

## Run comparison and AI review together

Use `combined.toml` for a single invocation. It compares snapshots, triages the
rows, queues approved evidence, runs both agent passes, reconciles assessments
by ordered foreach index and produces the same gate decision as the offline run.

The following example uses trusted synthetic inputs. Set `OPENROUTER_API_KEY`
in the environment when using the OpenRouter configuration described above.

```bash
jq --slurpfile packet workflows/review/packet.json '
  (.current.findings[] | select(.id == $packet[0].id)).approved =
    ($packet[0] | {claim, evidence})' workflows/review/example.json > snapshot.json
./target/debug/bee workflow run workflows/review/combined.toml --host \
  --provider "$HOME/.config/bee/provider.toml" --input snapshot=snapshot.json \
  --out combined.json
jq '.outputs.report' combined.json
```

Prepare the snapshot locally from trusted inputs. Only an operator should add
`approved` objects. Strip any preexisting approvals from imported records.
Each claim and evidence string must be nonempty and at most 2,000 characters.
Only new, in-scope IDs without verdicts and with approved packets get AI calls.
Incomplete coverage skips both passes. A missing approval leaves the ID pending.
The report shows how many pending IDs received assessments. The provider is
required at startup even when the queue ends up empty.

The first script reads the snapshot using `read_file`. Use a small local file
within that tool's read limit. Both agent stages set `prompt_inputs = {}`.
Their assigned item contains only the approved claim and evidence. The queue
keeps IDs separately and rejoins results by ordered foreach index. Neither
reviewer gets the other packets, workflow inputs, trigger, prior assessments
or scan metadata. Both agents get only `finish`. Local stage outputs,
reports and checkpoints remain sensitive. Use a fresh run after changing
the prompt policy, workflow or inputs.
The shared limits are 24 turns, $0.50 and 300 seconds. A failed run is not a
clear result. Review the JSON reasons before acting on an advisory.

## Fresh Cargo dependency scan

The combined workflow starts with an optional OSV-Scanner stage. Run from the
trusted repository root with Git, Python 3 and OSV-Scanner v2.8.0 on PATH.
Refresh the [offline crates.io database](https://google.github.io/osv-scanner/usage/offline-mode/)
before scanning. OSV returns 1 when it finds matches. Other nonzero results
during database preparation need investigation.

```bash
osv-scanner scan source --download-offline-databases --offline-vulnerabilities \
  -L Cargo.lock --format json > initial-osv.json || test "$?" = 1
./target/debug/bee workflow run workflows/review/combined.toml --host \
  --provider "$HOME/.config/bee/provider.toml" --input scan=true --out dependencies.json
jq '.outputs.report' dependencies.json
```

Use a fresh run ID for each scan. Resume reuses checkpointed results. The stage
uses a fixed shell command with no runtime input interpolation. It scans all
tracked Cargo.lock files in the working tree with OSV in offline mode. It checks
OSV's v2.8.0 coverage messages and fails if a file or database is missing, the
output is truncated or the status disagrees with the matches. No code is built.
Use trusted tooling and configuration in host mode.

With no snapshot, the baseline is empty and there are no AI calls. Each match
is keyed by lockfile path, package, version and one ID per OSV alias group.
The scan covers locked versions including tooling and experimental projects.
Review maintenance notices and applicability separately.

For subsequent runs create a baseline from a trusted previous scan.

```bash
jq '{baseline:{findings:(.outputs.scan as $s | [$s.matches[] |
  {path:$s.paths[.[0]], id:([$s.paths[.[0]], .[1], .[2], .[3]] | join(":"))}])}}' \
  dependencies.json > baseline.json
```

Add `--input snapshot=baseline.json` alongside `--input scan=true`. Scan mode
uses only the snapshot's optional baseline and operator-authored `approvals`
map keyed by match ID. Each approved value contains claim and evidence.
The scanner supplies the entire current view. No path filter is applied.
Only approved claim and evidence fields are shared. Leave approvals empty
for local-only comparison.

## Rust source maintenance scan

Run from a trusted Git checkout with Python 3. The combined workflow still
requires a configured provider at startup. Without approvals it makes zero
model calls. Use a fresh run ID to read the current working tree.

```bash
./target/debug/bee workflow run workflows/review/combined.toml --host \
  --provider "$HOME/.config/bee/provider.toml" --input source=true --out source.json
jq '.outputs.report.source, .outputs.compare.rows' source.json
```

Add `--input scan=true` to include OSV results. Source-only mode needs no OSV
installation. Both modes accept the optional baseline and approvals described
above. To baseline the source-only results, run
`jq '{baseline:{findings:.outputs.compare.rows | map({id,path})}}' source.json > baseline.json`.

The source stage checks tracked UTF-8 Rust files for line-leading maintenance
comments (TODO, FIXME, HACK), unfinished macros, deprecation attributes,
undocumented test exclusions and opening or closing merge markers. It counts
single-line ignore attributes with a nonempty quoted reason separately. Those
do not affect the gate. These are lexical checks. They can miss inline or
multiline constructs and match examples inside raw strings. A clear result
only describes these rules. It makes no security or test coverage claim.

The scanner emits metadata only. Identity combines path, rule, a digest of
the trimmed line and an occurrence number for identical lines. Moving a match
within a file preserves its ID. The line number is available on the comparison
row. Keep sensitive metadata out of approved claim and evidence fields.

## Security pattern scan

The combined workflow includes a stronger DeepSec-style security candidate stage.
Enable it with `--input security=true`; `--input source=true` also runs it together
with the Rust maintenance markers. It scans tracked Rust, Python, shell, JS/TS
and GitHub Actions workflow files, excluding test and fixture paths and inline
Rust `#[cfg(test)]` items. It mirrors the public DeepSec matcher approach with a
fixed, local rule set:

| Rule | Category | Checks |
|---|---|---|
| `hardcoded-secret` | secrets | Token/key formats, private-key headers, literal credential assignments |
| `secret-in-log` | secrets | Secret-named values passed to Rust, Python or JS logging |
| `weak-crypto` | crypto | MD5/SHA1 use and weak token randomness |
| `non-constant-time-compare` | crypto | Direct equality checks on MAC/signature values |
| `sql-format` | injection | SQL built through Rust `format!` with interpolation, Python f-strings/format, or JS template strings |
| `shell-exec` | injection | Shell subprocesses, Python `shell=True`, shell `eval`, JS `child_process` |
| `code-eval` | injection | Python `eval`/`exec`, JS `eval`/`new Function` |
| `unsafe-deserialization` | injection | Python `pickle` and `yaml.load` patterns |
| `tls-verify-disabled` | transport | Certificate/hostname verification disabled |
| `insecure-permissions` | permissions | Group/world-writable modes in code or chmod |
| `gh-workflow-risk` | supply-chain | `pull_request_target`, write-all permissions, expression injection |
| `unpinned-action` | supply-chain | GitHub Actions referenced by tag or branch instead of commit SHA |
| `unverified-download` | supply-chain | `curl`/`wget` piped into a shell or tar |

```bash
./target/debug/bee workflow run workflows/review/combined.toml --host \
  --provider "$HOME/.config/bee/provider.toml" --input security=true --out security.json
jq '.outputs.report.security, .outputs.compare.rows' security.json
```

Matches are review candidates, not confirmed vulnerabilities. Rules are lexical;
they can miss control-flow and data-flow issues and can flag fixtures, template
code or safe-by-construction helpers. A clear result only describes these
rules. The scanner emits only path, line, rule ID, severity/category summary and
a digest of the trimmed line; source text stays local. As with the other scan
modes, a `snapshot` input supplies baselines and approvals keyed by the emitted
finding ID (`security:<path>:<rule>:<digest>:<occurrence>`). To baseline a
previous security run, use
`jq '{baseline:{findings:.outputs.compare.rows | map({id,path})}}' security.json > baseline.json`.

## Review the authoritative finding ledger

The optional local Python bridge uses a Bee build with the `findings` feature.
It reads the current fold through `bee findings list --json`, rejects skipped
events and leaves sightings and human verdicts untouched. It handles existing
ledger records only. A scan candidate is never automatically promoted.

From the trusted project root, prepare a private draft outside the checkout.

```bash
cargo build --features findings --bin bee
umask 077
review_dir=$(mktemp -d)
python3 workflows/review/ledger.py > "$review_dir/drafts.json"
```

Override the debug binary with `BEE` and the default project ledger directory
with `--ledger DIR`. Drafts are local and unapproved. The helper masks common
credential assignments, bearer tokens, private keys and addresses, then limits
each field to 2,000 characters. These heuristics can miss sensitive data.
Inspect and edit both fields before setting `approved` to true for selected
IDs. Keep the revision unchanged. Never use a repository-supplied approvals file.

```bash
python3 workflows/review/ledger.py --approvals "$review_dir/drafts.json" \
  --state "$HOME/.local/state/bee/review-cache" \
  --provider "$HOME/.config/bee/provider.toml" --policy "$REVIEW_POLICY"
```

The policy must allow reading the temporary snapshot within the private state
directory. Host mode is available for trusted local fixtures. The bridge submits
one combined workflow with no scan flags and an empty comparison baseline.
Pending counts represent all unadjudicated records. Approved packets with
cached assessments remain pending until a human decides. The JSON report
marks reused advisories with `cached: true` and includes the model call count.

Each private cache file holds both model responses, the advisory and the run ID.
Keys include the ledger location, finding revision, approved packet, workflow
and script contents, and provider file contents. Sightings alone do not invalidate
the cache. Changed canonical evidence requires new approval. A human verdict
takes precedence on the next fold. Use a fresh state directory for an external
model change hidden behind the same provider configuration. Cache publication
is atomic per record after a successful run. Concurrent runs can duplicate spend.
