# bee — eBPF-Enforced Sandbox Harness for Coding Agents

bee is a Rust library and CLI that provides kernel-enforced, capability-scoped sandboxing for AI
coding agents. It uses eBPF **LSM** hooks (via [Aya](https://aya-rs.dev)) to enforce per-tool-call and
per-subagent policy — file access control, process-exec allowlisting, and network egress filtering —
without containers, VMs, or namespace overhead.

See [`specs/001-ebpf-agent-sandbox/`](specs/001-ebpf-agent-sandbox/) for the full spec, plan, research,
data model, and contracts.

## Design principles (constitution)

1. **Deny-by-default & fail-closed** — zero capabilities to start; refuse rather than degrade silently.
2. **Capability attenuation** — a subagent policy is *provably* a subset of its parent.
3. **Kernel enforcement is authoritative** — user space compiles/loads/observes; the kernel decides.
4. **Policy-as-data** — declarative, diffable, reviewable TOML is the source of truth.
5. **Library-first, runtime-free core** — the CLI is a thin wrapper; the core needs no async runtime.

## Workspace

| Crate | Role | Status |
|-------|------|--------|
Five packages, one host executable ([ADR-0002](docs/adr/0002-present-bee-as-one-user-facing-application.md)):

```text
Cargo.toml           # workspace root *and* the `bee` application package
src/                 # the harness library (episodes, tools, REPL core, render pipeline)
src/app/             # the application layer: commands, config resolution, session construction
crates/
  core/  common/  userspace/  ebpf/
```

| Package | Role | Status |
|-------|------|--------|
| `bee` (root) | The application and sole host executable, plus the harness library it drives | ✅ host-tested; enforcement behind features |
| `crates/common` | `#[repr(C)]` map layouts + verifier-safe matcher primitives (`no_std`) | ✅ implemented + tested |
| `crates/core` | Policy types, TOML parsing, compiler/glob-lowering, attenuation validator, audit types | ✅ implemented + tested |
| `crates/userspace` | Support detection, cgroup lifecycle, hardened launcher (incl. process hardening, FR-011), engine gating | ✅ host logic tested; ⏳ eBPF attach behind `--features enforce` |
| `crates/ebpf` | LSM programs (`file_open`, `bprm_check_security`, `socket_connect`), built as `bee-lsm` | ⏳ requires nightly bpf toolchain + BPF-LSM kernel |
| `src/intercept` (feature `intercept`) | HTTP(S) interception: the confined `bee proxy-worker`, the exchange store, and the `http_*` tools (019) | ✅ host-tested; ⏳ kernel half on the VM matrix |

The four `crates/` packages stay separate because their runtime, kernel, `no_std`, and BPF-target
constraints earn it. The harness library does not: it has exactly one consumer.

## Build & test

User-space crates build on **stable** Rust:

```bash
cargo build
cargo test          # ~47 unit/integration/property tests (no kernel needed)
cargo clippy --workspace --all-targets
```

Mutation testing of the scope-enforcement code (the path matcher, the policy-subset proof, host
matching, the proxy scope, grants and delegation) is a manual job, not CI:
`test/mutants.sh [group...]` runs [`cargo-mutants`](https://mutants.rs) over just those files and
the tests that cover them. The script header lists the groups and what each excludes; expect a
couple of hours for every group on an 8-core machine.

Try the CLI (works without a special kernel):

```bash
./target/debug/bee                                                    # help — bare `bee` runs nothing
./target/debug/bee check                                              # kernel support gates
./target/debug/bee validate --policy policies/cargo-test.toml         # prove policy is runnable
./target/debug/bee validate --policy policies/subagent.toml \
                            --parent policies/parent.toml             # attenuation check
```

`bee validate` warns when an unpinned executable allow rule resolves through a
symlink (for example, `sh` → `/usr/bin/dash`). The kernel matches the resolved
file path; validation leaves the grant unchanged. Explicitly allow the reported
target if intended, understanding that this also permits executing that target
directly. Inode-pinned (`!`) rules already identify the target file and do not
produce this warning. `bee check` checks kernel support, not policy rules.

### The two primary journeys

```bash
# Headless: one agent episode, a batch of them, or a concurrent batch.
./target/debug/bee run --scenario <scenario.toml> --provider <provider.toml>

# Interactive: chat with a sandboxed agent, inline or full-screen.
./target/debug/bee repl --policy <policy.toml> --provider <provider.toml>
```

Both resolve the same **effective configuration** — explicit flags, then `--config <file>`, then
`.bee/config.toml`, then `~/.config/bee/config.toml` — and both refuse to start rather than run
unenforced by accident. A session with no policy needs an explicit `--host`, which says out loud
that tools will run as hardened host processes with no kernel scope. See
[ADR-0001](docs/adr/0001-configuration-files-are-optional.md) and
[ADR-0002](docs/adr/0002-present-bee-as-one-user-facing-application.md).

`bee exec --policy P -- COMMAND` runs a single host command inside a scope. It is a **diagnostic** —
a way to prove a policy enforces with no agent in the picture — and needs a BPF-LSM kernel, so it
fails closed on an ordinary host. `bee metrics` reports recorded usage, cost, and latency.

### Full-screen TUI

`bee repl` opens a full-screen chat surface with model-owned live panels (008-grid-tui). It is the
only interactive front-end; `bee run` is the headless one and `bee acp` serves editor clients:

```bash
./target/release/bee repl --provider <provider.toml>              # full screen
./target/release/bee repl --resume                                 # the latest session here
./target/release/bee repl --fork <session-id>                      # a copy of a saved session
```

`--resume` and `--fork` show the saved conversation and carry on from it; each turn is saved as it
finishes. A durable session (`--session-dir`, `--session-id`) resumes an unfinished submission before
it takes new input, and shows its conversation size against the 64 MiB limit in the header — durable
sessions are not compacted, so one that reaches the limit takes no new submissions and says to start
a new session.

Durable sessions expose `codemode`: bounded Python composes registered tools with `call_tool`, admits up to four calls together with `call_tools`, and can nest scripts four levels deep. Every call keeps the normal consent, budget, receipt and recovery rules. See [implementation and limits](specs/023-codemode/implementation.md).

Visual scripts use **Python via Monty**, with bounded execution in a disposable Bee worker. Rhai is no longer supported; see the [Python drawing API and migration guide](docs/python-visuals.md).

The agent can address a rendered widget to a named side panel with `render_to("metrics", widget)`
(and `render_to_ttl` / `remove_panel` / `clear_panels` to manage them); an untargeted `render(widget)`
still flows inline. `bee repl` needs a terminal: when stdin or stdout is not one (a pipe, CI),
`TERM=dumb`, or the window is below 40×10, it exits with an error naming `bee run` and `bee acp`. Plain
SSH with a TTY is fine. The TUI is the `tui` cargo feature, on by default; `--no-default-features`
builds without a terminal backend and so without `bee repl`.

Assistant replies render as **markdown** once the message finishes streaming — headings, emphasis,
lists, links and code, styled through the active theme's semantic roles rather than a second palette.
A skill's instructions render the same way when you `/skill <name>`, and the agent can emit a block
itself with `markdown(source)` in a render script.

Keys: `↑`/`↓` and the mouse wheel scroll the conversation (they move the cursor first when the input
holds a `Shift+Enter` newline), `PgUp`/`PgDn` page it, `gg`/`G` jump to the ends, `Ctrl-P`/`Ctrl-N`
walk input history, `Tab` focus, `p` panel overlay on narrow terminals, `y` yank, `?` help, `q` quit.
Mouse reporting is on so the wheel works, which means drag-to-select is the terminal's `Shift`-click
gesture there.

## Long runs: context budget, stuck detection, finish (025)

**Context budget.** Every model request is measured before it is sent, and one over the budget (the
model's window less room for the reply) is never sent: the run ends as `context exhausted` instead of
in a provider error. Each tool result the model sees is capped; the transcript keeps the full output.
With `compaction = true`, a long session stays inside the budget: past `soft`, bulky old results are
replaced by one-line stubs that keep what was denied; past `hard`, the oldest turns are folded into a
summary the model writes, framed as untrusted data (or removed, with a marker, if that call fails).
The first message and the newest turns are never touched, and the transcript always keeps every turn.
**Compaction is off by default** until a paired run against a real model shows it costs no
completions.

```toml
# ~/.config/bee/config.toml, .bee/config.toml, or a scenario file (top-level, beside [scenario])
[context]
window_tokens    = 200000   # default: the model table, else [provider] context_window, else 32000
compaction       = false
soft             = 0.60     # share of the budget where elision starts
hard             = 0.85     # share where summarization starts
target_gap       = 0.10     # compaction aims for soft − target_gap
recent_share     = 0.30     # share kept verbatim at the end (never fewer than two turns)
bulky_tokens     = 300      # a result above this may be elided
summary_share    = 0.10     # the summary's maximum size
result_cap_bytes = 24000    # the model sees at most min(result_cap_bytes,
result_cap_share = 0.10     #   result_cap_share of the budget) of one result

[stuck]
remind_after        = 5     # identical calls before a reminder
denied_remind_after = 2     # identical calls denied by policy before a policy reminder
stop_after          = 8     # identical failing calls before the run (or REPL exchange) ends
stop                = true  # false: remind, never stop
```

The window comes from, in order: the scenario's `[context] window_tokens`, the user's and project's,
`[provider] context_window`, bee's table of known models, then 32,000 (with a one-time notice). The
layers merge key by key, and a bad combination (for example `soft` above `hard`) refuses to start.

**Finish.** A headless standard-mode run is offered a `finish(outcome, summary)` tool and ends when
the model calls it; prose alone gets one reminder, then ends the run as `ended without finish`. Set
`finish = false` under `[scenario]` to keep the older ending, where the first text-only turn completes
the run. CTF runs and the REPL never see `finish`. `bee run` exits **0** only for
`finish` with outcome `completed` (or a normal ending where finish was not offered) and **3** for a run
that ended without completing its task — see `bee run --help`.

**Where steps and tokens go.** `bee metrics steps [<transcript>…] [--session <id>] [--json]` reads
transcripts written by `bee run` (one per file, or the JSON array `bee run` prints; none or `-` reads
stdin). It puts every tool call in exactly one class:

| Class | Tools |
|---|---|
| `target` | `http_send`, `http_replay`, `http_fuzz`, `repro_run` |
| `analysis` | `bash`, `search`, `source_pin`, `source_read`, `ast_grep`, `symbols`, `git_log`, `web_fetch`, `scan`, `read_file`, `list_directory`, `glob`, and the `http_*` tools that only read recorded traffic (`http_get`, `http_impact`, `http_history`, `http_sitemap`, `http_leads`, `http_scope`) |
| `paperwork` | `record_finding`, `list_findings`, `hunt_checkpoint`, `hunt_resume`, `receipt_get`, `feedback`, `render`, `finish` |
| `delegation` | `task`, `ask_model`, `consult` |
| `other` | anything else, listed by name |

Some tools are classified provisionally until settled (`PROVISIONAL_TABLE` in `src/metrics/steps.rs`):
`write_file`, `edit_file`, `ensure_line`, `skill`, `decision_evaluate` and `http_intercept` count as
analysis; `cvss`, `ask_user`, `submit_flag` and `give_up` as paperwork. `bash` is always analysis:
a transcript does not record the target scope, so it cannot show that a command touched the target.
Each call inside a `codemode` script counts; the script call itself does not. A `task` delegation's
child transcript gets its own breakdown, shown under the parent and not added to its counts.

The re-read share is `cache_read / (input + cache_read + cache_write)`. It comes from the rows of
`metrics/events.jsonl` (or `--path`) for the episode's session: `--session <id>` when given (one
transcript only), else the one `episode:<scenario>:<pid>` or `batch:<scenario>:<pid>` session with
the transcript's model and rows inside its start and end time. With no such session, or more than
one, it comes from the transcript's own `usage`. Transcripts recorded before 2026-11-29 by an
OpenAI-compatible provider counted cache reads inside `input_tokens` too, which understates their
share. `--json` prints:

```jsonc
{
  "episodes": [{
    "source": "out/run.json",          // the file it was read from, "-" for stdin
    "scenario_id": "…", "model_id": "…",
    "steps": {"total": 9, "target": 0, "analysis": 8, "paperwork": 1, "delegation": 0, "other": 0},
    "other_tools": {"mcp__x__y": 2},    // the calls counted as `other`, by tool name
    "delegations": [{"tool": "task", "agent": "…",
                     "child": null}],   // or {steps, other_tools, delegations} of the child
    "tokens": {                         // null when neither source has token counts
      "source": "metrics",              // or "transcript"
      "session_ids": ["episode:…:123"], // empty for "transcript"
      "model_calls": 9,                 // null for "transcript"
      "input_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0,
      "total_input_tokens": 0,          // input + cache_read + cache_write
      "reread_share": 0.83,             // 0..1, null when there was no input
      "input_tokens_per_step": 3421.8   // null when there were no steps
    }
  }],
  "total": {"episodes": 1, "steps": {…}, "other_tools": {…}, "tokens": {…}}  // top-level steps only
}
```

**Lessons.** With `repro`, a session can keep lessons about a source target across episodes in
`.bee/lessons` (beside the finding ledger). A lesson is one line plus the `repro_run` report that
proved it. Code admits it only when that report ran on a pinned snapshot, every positive fired and
no control did (`lesson_propose`), and kills it when the check, re-run on a newer commit, gives a
different decision (`lesson_recheck`; `lesson_contradict` only marks it suspect). At the start of an
episode, bee rechecks the lessons on the target's current commit before the first model turn and
injects the survivors as a harness note. After it, a separate lesson writer, which sees only the
episode's report and checkpoint receipt ids, can propose new ones:

```toml
[lessons]
write        = true   # run the lesson writer after an episode (default false; a project
                      #   config may only turn it off)
inject       = true   # inject lessons into an episode on the same repository (default)
max          = 10     # lessons injected at most
recheck_max  = 5      # rechecks before the first turn; the rest are marked "unverified since"
recheck_secs = 60     # time budget for those rechecks
repository   = "."    # the source target (default: the working directory)
```

## Durable sessions (opt-in)

Agents can call `feedback({"category":"confusion","message":"..."})` to leave
feedback about the harness or tools. Categories are `bug`, `confusion`,
`suggestion`, and `positive`; messages must be nonblank and at most 4,000 characters.
Feedback is included in the default tool set. Scenarios with an explicit `tools`
list must include `feedback` to enable it. Durable codemode scripts can also call it.
The submission is stored in the ordinary transcript's tool-call arguments (JSON
on stdout or the `bee run --out` file), with its result and receipt in durable
sessions. It does not end the run. Filter calls named `feedback` with successful
results to collect accepted submissions; replay retains the same call identity.

With `--features durable-sessions`, `run` and `repl` can share a persisted session
using `--session-dir`, `--session-id`, and `--request-id` or `--resume`. Committed
results retain their receipts on reopen; interrupted tools with unknown outcomes
are not automatically repeated. Attempt budgets and retry deadlines survive restart;
`--tool-call-limit` bounds tool attempts, and transcripts record unresolved usage.
With `repro` enabled, completed reproduction probes survive crashes; a probe with
unknown outcome remains unresolved and is never automatically repeated.
See the [durable sessions plan](docs/durable-sessions-plan.md#stage-4-implementation)
for commands, supported configurations, and recovery limits.

## Security analysis tooling (opt-in)

For durable tool receipts and evidence-linked findings, see
[native research tooling](docs/native-research-tooling.md). With the `findings` feature,
adding `receipt_get` to the session tool list enables receipt capture in both `run` and `repl`.
The `source` feature adds `source_pin` and `source_read` for commit-pinned source evidence;
it is also included in `sec`.
The same feature provides `hunt_checkpoint` and `hunt_resume` for durable hypotheses
and source-grounded investigation history across sessions.
The `repro` feature (also in `sec`) adds `repro_run`: operator-configured repeated
behavior experiments with mandatory negative controls and durable result receipts.
It can materialize pinned source for each attempt and compare the same probe against
a second commit, with source provenance and comparison outcomes recorded separately.

The proposed [reconnaissance workflow](docs/reconnaissance-workflows.md) maps ARTEX-style collection
into Bee tools, skills, and durable evidence, with a staged plan for live web investigations.
It distinguishes existing foundations from capabilities still to be implemented.

Tools for using an agent to *review* code, rather than only to write it. All default-off: a build
that selects none of them has the dependency graph it had before they existed.

```bash
cargo build --features sec,astgrep-rust,astgrep-python   # everything, with two grammars
cargo build --features findings                          # just the ledger
cargo build --features astgrep,astgrep-rust              # just structural search, one grammar
```

| Feature | Tool | What it is |
|---|---|---|
| `astgrep` + `astgrep-<lang>` | `ast_grep` | Structural search over the parse tree, so a match in a comment or a string literal is not a match. One feature per grammar — each is compiled C, so a build pays only for the languages it scans. |
| `findings` | `record_finding`, `list_findings` | The durable finding ledger. |
| `cvss` | `cvss` | Severity **computed** from a vector, never asserted by the model. |
| `scanners` | `scan` | External scanner adapters — Opengrep for pattern rules, CodeQL for whole-program analysis. Implies `findings`. |
| `gitlog` | `git_log` | Repository history via `gix` — `log` for the commits touching a path, `blame` for the commit that introduced one line. Read-only; runs in a scope-joined child like every other file tool, because `.git` is a directory of files. |
| `sec` | — | Umbrella for all of the above. Grammars stay explicit. |

**Two tiers, one rule.** When the value is the *engine*, bee links the crate and runs it as a
scope-joined child. When the value is a curated *rule corpus*, bee drives the third-party binary
instead of reimplementing it — under an inode-pinned `exec.allow` grant, with argv built from typed
inputs. The model chooses what to scan; never how the scanner is configured.

```toml
# policy — the capability
[exec]
allow = ["!/home/you/.local/bin/opengrep"]      # `!` pins the inode

# config — how the granted binary is configured (operator-only)
[security.scanners.opengrep]
rules = "/etc/bee/opengrep-rules"               # `auto` is refused: a scanning scope has no egress
```

**CodeQL is the same shape, plus a version pin.** The grant names the bundle's own CLI; the pin is
verified by running it before anything is analysed, so a bundle that is not the one the operator
provisioned is an explicit unavailability rather than a thin set of results.

```toml
[exec]
allow = ["!/opt/codeql-bundle/codeql/codeql"]

[security.scanners.codeql]
bundle_version = "codeql-bundle-v2.26.1"        # or "2.26.1" — either spelling of the same pin
```

Databases are built one way, `--build-mode=none`, so `actions`, `csharp`, `java`, `javascript`,
`python`, and `ruby` are analysable and everything else is **declined by name**. Extracting a
compiled language means intercepting the build's process spawns, which would mean admitting every
compiler and linker that build happens to invoke — an unbounded widening of the very scope bee
exists to hold. Half-support would be worse than none: a thin database yields few findings, which
reads exactly like clean code.

**Findings outlive the session.** They land in `.bee/findings/ledger.jsonl` — append-only, one JSON
object per line, meant to be committed and reviewed in a pull request. Re-running merges rather than
duplicating, and identity excludes the line number so code movement does not mint a duplicate.

```bash
./target/debug/bee findings list
./target/debug/bee findings adjudicate <id> --state false-positive --note "sanitised upstream"
```

Adjudication is CLI-only and has no tool equivalent: an agent can record what it saw, and only a
person can rule on it. A later automated rediscovery appends a sighting and cannot clear the verdict.

**Every tool answers in three states** — completed, could-not-run, or failed. A missing binary, an
ungranted scanner, a substituted binary, a timeout, or an unparseable report each say so explicitly.
None of them can render as "scanned, found nothing", because a security tool that reports no issues
when it did not run is worse than one that was never installed.

> **MSRV note.** The application package declares Rust **1.88** (`ast-grep-core`'s floor). The
> embeddable crates — `bee-core`, `bee-common`, `bee-userspace` — keep **1.85**.

## HTTP(S) interception (opt-in, `intercept`)

For testing web applications in scope: an interception proxy the agent drives through tools, whose
target scope the kernel holds rather than a filter over a history view.

```bash
cargo build --features intercept            # host tier
cargo build --features intercept,enforce    # kernel-enforced
```

```toml
[policy.http]
targets = ["app.test:443", "10.20.0.5:8080"]   # may be tested
egress  = ["index.crates.io:443"]              # reachable as a tunnel, never testable
inspect = ["app.test"]                         # decrypt TLS for these hosts only
```

With `[policy.http]` present, tool children reach **only** the session proxy, and the proxy, in its
own kernel scope, reaches only the resolved targets and egress hosts. The proxy adds the checks an
address cannot express: host name, CONNECT host = SNI, the `Host` header, the role, and pacing. It
labels which layer enforces every rule. A session whose kernel would not block (host mode, a build
without `enforce`, an observe-mode policy) refuses to start unless you pass `--http-scope-advisory`.

| Tool | What it does |
|---|---|
| `http_scope` | What may be tested, what is only reachable, and which layer enforces each rule. Read-only. |
| `http_send` | One request, structured or **byte-exact raw**; returns an exchange id and a bounded preview. |
| `http_get` | One bounded view of an exchange: headers, a decoded byte range, a grep, a JSON pointer, the raw head. |
| `http_history` | Typed filters over recorded traffic, as compact rows. |
| `http_replay` | Re-send with edits and get a **measured** diff (a noise probe suppresses volatile values). |
| `http_sitemap` | A tree of paths, methods, statuses and parameter names seen. |
| `http_fuzz` | Marker templates × payload sets within the policy's limits, answered with clusters and outliers. |
| `http_intercept` | Session-only modify/drop/hold rules over other tools' traffic. |
| `http_leads` | Passive leads noticed in traffic. Leads are not findings. |

Widening the target scope is the operator's call: a refused host becomes a consent prompt naming
exactly that `host:port`, bounded by the ceiling. `bee http export --har` writes HAR 1.2 with proxy
credentials stripped. The walkthrough is `specs/019-http-intercept/quickstart.md`.

## Kernel requirements (for enforcement)

The `enforce` feature and the `crates/ebpf` package require:

* Linux **≥ 5.7** with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`,
* **`bpf` in the active LSM list** — check `cat /sys/kernel/security/lsm` for a `bpf` token; if absent,
  add `lsm=...,bpf` to the kernel cmdline and reboot (`CONFIG_BPF_LSM=y` alone is *not* sufficient),
* **cgroup v2** unified hierarchy, and
* the nightly bpf toolchain: `rustup toolchain install nightly --component rust-src` and
  `cargo install bpf-linker` (LLVM version matched to the pinned nightly — the top build-break risk).

`bee check` verifies these gates and **fails closed** (exit 65) when enforcement is unavailable, so bee
never runs with silently-absent enforcement.

## Caveats worth knowing

* **Policy preparation has two stages.** `bee-core` compiles author intent into a backend-neutral
  `CompiledPolicy`; `bee-userspace` must then produce an eBPF `EnforcementPlan` before any kernel state
  is touched. `bee validate` runs both stages, so success means the policy is runnable by this backend.
* **Current eBPF glob support** covers exact/subtree, postfix (`*.ext`), segment (`**/name`), and
  single-segment bounded-star (`*`) patterns, as well as inode-pinned executables (`!path`) and
  scope-wide exfiltration correlation (`[policy.exfiltration]`, correlating allowed sensitive-file
  opens with subsequent `socket_connect` and `socket_sendmsg` calls). Enabled exfiltration detection
  with empty `sensitive_paths` fails closed during enforcement planning, and non-eBPF fallback
  backends (Landlock+seccomp, Seatbelt) fail closed when exfiltration detection is enabled. Nothing
  is silently weakened.
* **Path matching sees resolved paths.** LSM hooks mediate opens and path mutations (unlink, rename,
  hard link, mkdir/rmdir, mknod, symlink, truncate, chmod, chown) after path resolution, so
  enforcement is TOCTOU-resistant, though a rule written against a *symlink's* name won't match its
  target, and name-based file rules don't catch alternate bind mounts to the same inode. Inode-pinned
  executable rules (`!path`) are matched on `(i_ino, s_dev)` identity rather than path.
* **Capabilities** to load LSM programs: `CAP_BPF + CAP_PERFMON` (possibly `+ CAP_MAC_ADMIN`) or
  `CAP_SYS_ADMIN`. The exact minimal set is kernel-version-dependent — verify empirically per target.

## Beyond the MVP & remaining boundaries

Exfiltration detection (US3 / FR-012) is now enforced in the BPF-LSM backend (correlating
sensitive-file opens across the scope with subsequent `socket_connect` and `socket_sendmsg` calls,
including pre-connected sockets). The unprivileged Linux Landlock+seccomp fallback
(`--sandbox landlock`) and experimental macOS Seatbelt backend (`--sandbox seatbelt`) are also
implemented, failing closed on capabilities those backends cannot enforce (such as observe mode,
exfiltration detection, and cgroup resource limits).

Windows support and behavior when bee runs inside an existing container without BPF-LSM or
delegated cgroup v2 remain out of scope (see the spec's assumptions).

## License

MIT OR Apache-2.0
