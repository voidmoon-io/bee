# Tiered completion checks

Run this offline demo from the repository root with Python 3 and a POSIX shell.

```sh
cargo run --no-default-features --example completion_contract
cargo test --no-default-features --example completion_contract
cargo test --no-default-features --lib tools::finish
```

Each case starts with a fresh temporary Python project. Bee's standard episode
loop processes a scripted edit and a Finish call. The request is to rename
`timeout` to `request_timeout` while preserving old configuration files.

| Case | What happens |
| --- | --- |
| Plain | The default-value test passes. The original Finish tool accepts a change that breaks old configurations. |
| Repair | The missing legacy behavior refuses completion. Bee sends the check ID back, the script repairs it, and the next Finish call succeeds with warnings. |
| MissingTest | A test disappears after discovery. Bee records `review_required` and the script ends as blocked. |
| Correct | Both keys work on the first edit. Advisory disagreements do not cost another turn. |

The example discovers unittest IDs and generates probes for both keys from
the narrow request template in main.rs. It records source hashes and a
baseline before editing. Afterward a separate process tests a value absent
from those probes. A deterministic peer prefers the old key when both are
given. A simulated generated property assumes the timeout is nonnegative.
Neither rule was requested, so neither can block the repair.

## Automatic discovery in a headless run

From the root of a trusted Python project with Bee configured, run

```sh
bee run --discover-checks --task "Fix the failing config loader tests"
```

Bare `--discover-checks` selects Python `unittest`. To select Node's built-in
test runner or require both suites, use

```sh
bee run --discover-checks=node --task "Fix the failing loader tests"
bee run --discover-checks=unittest,node --task "Preserve both clients"
```

Bee runs every selected provider in order before the first turn and again
at each eligible `finish(completed)`. Discovery requires `bash` and `finish`.
Each probe gets 15 seconds in the session sandbox. Tests execute project
code, unconfined with `--host`. Use trusted projects only.

Python uses isolated interpreter startup and unittest discovery from the
current directory. The Node adapter was tested with Node 22.23.4. It looks
for regular `*.test.js`, `*.test.cjs` and `*.test.mjs` files directly in the
current directory, `test/` and `tests/`. It uses the node:test event stream
and requires a final summary. It does not run package scripts. Each Node
identity includes the file, line, column and test name. Ambiguous repeated
identities are unsupported. Assertion errors are distinguishable from
runner problems when the failing assertion uses Node's built-in assert.

* Existing passes become regression checks. Existing assertion failures must
  also pass, even if unrelated to the prompt. Use this mode on a suite where
  that is the desired outcome. Baseline skips and expected failures are excluded.
* A failed assertion or a new failing test refuses completion. A disappeared
  or skipped required case, changed test module, or unreadable receipt requests
  review. Add new tests in separate modules to preserve the baseline.
* Empty suites, import errors, duplicate IDs and unusable baseline receipts
  stop startup. The transcript records both receipts on a successful recheck.
  A blocked or abandoned run can still end without passing.
* This covers single standard runs only. Conventional unittest IDs retain
  their `test:` prefix. Other IDs use a provider prefix and SHA-256. Look
  up the original name in `data.evidence.ids`. Baseline and current
  receipts are keyed by provider. A truncated receipt cannot certify completion.

Passing the suite provides evidence for behaviors it exercises. The flag
doesn't infer untested requirements from the prompt or protect against
deliberate manipulation of the test process. The rename probes above
are specific to the offline example.

Run the offline CLI regression test with

```sh
cargo test --no-default-features --test core run_command::discovery_blocks
```

## Adding a provider

A trusted Rust embedder can set `EpisodeOptions.discover_checks` to a vector
of `bee::tools::finish::discovery::Provider { name, command }`. Each fixed
command writes one JSON object on stdout and exits zero even for assertion
failures. Use a nonzero exit for an unusable report. The CLI only exposes
built-ins. A minimal receipt looks like this.

```json
{"cases":{"Config / legacy":"passed"},"files":{"test.js":"digest"},"clean":true,"errors":false}
```

Use unique, stable case names and content hashes for test files. Case states
are `passed`, `failed` and `unavailable`. Set `clean` to the overall suite result
and `errors` for setup or execution errors. The shared verifier freezes the
baseline, assigns check IDs and applies the same rules to every provider.
The CLI doesn't load third-party commands from a repository. See the
[offline comparison](../contract_study/README.md#provider-replay) for the
test procedure.

## Library integration

The embedding application owns the contract and supplies a trusted Rust
implementation of `bee::tools::finish::contract::Verifier`. Its async
`verify(&self, sandbox: &Sandbox) -> Report` method returns fresh observations
for declared check IDs. The Finish tool never accepts verification evidence
from the model. Given a verifier, registration looks like this.

```rust
use std::sync::Arc;
use bee::tools::{ToolDeps, ToolRegistry};
use bee::tools::finish::contract::{Contract, Source};

let contract = Contract::new([
    ("test_default".into(), Source::Regression),
    ("accept_timeout".into(), Source::ExplicitRequirement),
    ("accept_request_timeout".into(), Source::ExplicitRequirement),
    ("peer_old_key_first".into(), Source::Peer),
    ("property_nonnegative".into(), Source::GeneratedProperty),
], verifier).unwrap();

let mut tools = ToolRegistry::with_deps(Arc::new(ToolDeps {
    completion: Some(Arc::new(contract)),
    ..ToolDeps::default()
}));
tools.register("finish").unwrap();
```

Only `finish(completed)` after the milestone check invokes verification.
A missing observation is unavailable. Unavailable or conflicting required
checks take precedence over ordinary failures and request operator review.
The verifier supplies conflict classifications. The tool records a nonterminal
error and suggests ending as blocked if unresolved. It does not open an
interactive approval dialog. Advisory checks only produce warnings, including
when unavailable. A terminal warning is visible in the transcript and does
not ask the model for a revision.

The Finish result's `data` holds the decision, failed IDs, warning IDs,
review IDs, check origins, observations and verifier evidence. Use short,
stable check IDs and keep evidence bounded and free of secrets.

Custom verifiers remain an opt-in library API. The CLI does not read a
contract file. The example uses a trusted host fixture. Do not substitute
arbitrary model code into its shell commands.
