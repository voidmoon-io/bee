# bee — eBPF-Enforced Sandbox Harness for Coding Agents

bee is a Rust library and CLI that provides kernel-enforced, capability-scoped sandboxing for AI
coding agents. It uses eBPF **LSM** hooks (via [Aya](https://aya-rs.dev)) to enforce per-tool-call
and per-subagent policy — file access control, process-exec allowlisting, exfiltration correlation,
and network egress filtering — without containers, VMs, or namespace overhead.

<p align="center">
  <img src="docs/assets/bee-demo.gif" alt="bee interactive TUI demo reel: 24×24 mascot, eBPF-LSM kernel denial and operator consent, model-owned live panels, streaming markdown, inline charts, takeover overlay, and verified milestones" width="960" />
</p>

See [`specs/001-ebpf-agent-sandbox/`](specs/001-ebpf-agent-sandbox/) for the core sandbox spec,
[`CONTEXT.md`](CONTEXT.md) for the domain glossary, and [Documentation](#documentation) below for
subsystem guides.

## Design principles (constitution)

1. **Deny-by-default & fail-closed** — zero capabilities to start; refuse rather than degrade silently.
2. **Capability attenuation** — a subagent policy is *provably* a subset of its parent.
3. **Kernel enforcement is authoritative** — user space compiles/loads/observes; the kernel decides.
4. **Policy-as-data** — declarative, diffable, reviewable TOML is the source of truth.
5. **Library-first, runtime-free core** — the CLI is a thin wrapper; the core needs no async runtime.

## Workspace

One primary host executable ([ADR-0002](docs/adr/0002-present-bee-as-one-user-facing-application.md))
backed by focused library crates, plus the standalone `comb` HTTP interception crate/CLI:

```text
Cargo.toml           # workspace root *and* the `bee` application package
src/                 # the harness library (episodes, tools, REPL core, TUI, workflows, render pipeline)
src/app/             # the application layer: commands, config resolution, session construction
workflows/           # declarative multi-stage workflow specs (e.g. audit.toml)
crates/
  common/  core/  paths/  data/  script/  orchestrator/  userspace/  ebpf/  comb/  comb-wire/  comb-cli/
```

| Package | Role | Status |
|---------|------|--------|
| `bee` (root) | The application and sole host executable, plus the harness library it drives | ✅ host-tested; kernel enforcement behind `--features enforce` |
| `crates/common` | `#[repr(C)]` map layouts + verifier-safe matcher primitives (`no_std`) | ✅ implemented + tested |
| `crates/core` | Policy types, TOML parsing, compiler/glob-lowering, attenuation validator, workflow spec/DAG validator, audit types | ✅ implemented + tested |
| `crates/paths` | Cross-platform configuration, state, data, cache, and runtime path resolution ([ADR-0003](docs/adr/0003-cross-platform-config-and-data-paths.md)) | ✅ implemented + tested |
| `crates/data` | Structured data lifting, extraction, diffing, and bounded rendering pipelines | ✅ implemented + tested |
| `crates/script` | Embedded PsychoScript (TypeScript) compiler and visual/codemode host runtime | ✅ implemented + tested |
| [`crates/orchestrator`](crates/orchestrator/README.md) | Session recovery, model streams, tool dispatch, trigger routing and workflow transitions | ✅ shared by headless, interactive and durable runs |
| `crates/userspace` | Support detection, cgroup lifecycle, hardened launcher (incl. process hardening, FR-011), eBPF/Landlock/Seatbelt backends | ✅ host logic tested; ⏳ eBPF attach behind `--features enforce` |
| `crates/ebpf` | LSM programs (`file_open`, `bprm_check_security`, `socket_connect`, path mutations, exfiltration), built as `bee-lsm` | ⏳ requires nightly bpf toolchain + BPF-LSM kernel |
| `crates/comb`, `crates/comb-wire` & `crates/comb-cli` | HTTP(S) interception library, pure wire-packet codec/mutator, and standalone CLI: confined proxy worker, exchange store, replay, fuzz, diff (019) | ✅ host-tested; ⏳ kernel half on the VM matrix |

The `crates/` packages stay separate because their runtime, kernel, `no_std`, and BPF-target
constraints earn it. The harness library does not: it has one consumer.

## Build & test

User-space crates build on **stable** Rust:

```bash
cargo build
cargo test                              # unit, integration, and property tests (no kernel needed)
cargo clippy --workspace --all-targets
```

The [Tear CLI models](test/tear/README.md) exercise concurrent initialization,
provider configuration, and durable request replay against the built binary.
CI runs them in the durable investigation recovery job.
See the [orchestrator operations guide](docs/orchestrator-operations.md) for upgrade, backup and recovery instructions.

The source build uses a pinned Git revision of PsychoScript. Before moving
offline, run `cargo fetch --locked` with the same Cargo home, then build with
`cargo build --locked --offline`. For an isolated build machine, run
`cargo vendor --locked vendor > .cargo/vendor-config.toml` and transfer both outputs
with the checkout. Build using `cargo --config .cargo/vendor-config.toml build --locked --offline`
from the repository root. Publishing the dependent crates on crates.io requires
a compatible registry release of PsychoScript first.

Use the stable toolchain for the workspace. These minimums come from the package manifests.
The locked dependency graph can require newer Rust. In particular, the locked `time` crate
requires Rust 1.88 for `bee-core` and `bee-userspace`.

<!-- msrv:start -->
| Package | Declared minimum Rust |
| --- | --- |
| `bee` | 1.99.1 |
| `bee-common` | 1.85 |
| `bee-core` | 1.85 |
| `bee-data` | 1.85 |
| `bee-orchestrator` | 1.99.1 |
| `bee-paths` | 1.85 |
| `bee-script` | 1.99.1 |
| `bee-userspace` | 1.85 |
| `comb` | 1.96 |
| `comb-cli` | 1.99.1 |
| `comb-wire` | 1.85 |
<!-- msrv:end -->

CI runs the [live enforcement matrix](test/vm/README.md) on pull requests to main, pushes
to main and version tags matching `v*`. Require a passing `enforce and concurrency type-check`
job for the release commit. Missing KVM access, skipped cases and incomplete results fail the job.
The portable library suite also runs on macOS and Windows.

Bee reads operator skills from the [configuration directory](docs/adr/0003-cross-platform-config-and-data-paths.md)
under `skills/`, then checks `~/.claude/skills` and project skills. Provider credit responses now
use the cache directory. Existing caches can expire in place.

Mutation testing of the scope-enforcement code (the path matcher, the policy-subset proof, host
matching, the proxy scope, grants and delegation) is a manual job, not CI:
`test/mutants.sh [group...]` runs [`cargo-mutants`](https://mutants.rs) over just those files and
the tests that cover them. The script header lists the groups and what each excludes; expect a
couple of hours for every group on an 8-core machine.

Try the CLI (works without a special kernel):

```bash
./target/debug/bee                                                    # help — bare `bee` runs nothing
./target/debug/bee check                                              # kernel & backend support gates
./target/debug/bee check --sandbox landlock                           # check a specific backend
./target/debug/bee validate --policy policies/cargo-test.toml         # prove policy is runnable
./target/debug/bee validate --policy policies/subagent.toml \
                            --parent policies/parent.toml             # attenuation check
./target/debug/bee workflow validate workflows/audit.toml          # static DAG/script/policy check
```

`bee validate` warns when an unpinned executable allow rule resolves through a
symlink (for example, `sh` → `/usr/bin/dash`). The kernel matches the resolved
file path; validation leaves the grant unchanged. Explicitly allow the reported
target if intended, understanding that this also permits executing that target
directly. Inode-pinned (`!`) rules already identify the target file and do not
produce this warning. `bee check` checks kernel support, not policy rules.

## Command surface

| Command | Purpose |
|---------|---------|
| `bee run` | Headless session: one agent episode, a sequential batch, or a concurrent batch. |
| `bee repl` | Full-screen interactive TUI with model-owned live panels, animated mascot, consent prompts, and optional shadow snapshots. |
| `bee acp` | Serve the Agent Client Protocol over stdio for editor clients (T3 Code, Zed), with per-session model switching (`--features acp`). |
| `bee workflow` | Run typed stages, dispatch PsychoScript events, [inspect and control durable runs](crates/orchestrator/README.md#operate-subscription-runs), and stream committed events. |
| `bee trigger` | Validate (`validate`), evaluate (`tick`), and inspect (`status`) zero-LLM cron & event triggers. |
| `bee metrics` | Report recorded LLM usage, cost, latency, and per-episode step classes & cache re-read share (`bee metrics steps`). |
| `bee credits` | Show prepaid API credit balances, burn pace, and spend-down recommendations across configured providers. |
| `bee findings` | List and human-adjudicate findings in the project finding ledger (`--features findings`). |
| `bee audit` | Run the built-in source audit workflow (pin → collect → triage → prove → cold review → report) and write `audit-report.md`, `audit-report.json`, and `audit.sarif` (`--features findings`; full workflow needs `--features sec`, HTTP proofs need `intercept`). `bee audit report` renders reports from the ledger only. |
| `bee http` | Export recorded Interceptor exchanges as HAR 1.2 with credentials stripped (`--features intercept`). |
| `bee mcp` | Operator-side OAuth 2.1 `login`, `logout`, and `status` for remote MCP servers (`--features mcp`). |
| `bee zword` | Operator-side `setup`, `status`, and inode-pinned zero-egress sandbox `policy` generator for [Zword](https://github.com/jlgore/zword) binary reverse engineering (`zword-mcp`). |
| `bee check` / `validate` / `exec` | Diagnostics: verify backend gates, compile/attenuation-check policies, or run a single host command in a scope. |

### The primary journeys

```bash
# Headless: one agent episode, a batch of them, or a concurrent batch.
./target/debug/bee run --scenario <scenario.toml> --provider <provider.toml>

# Interactive: chat with a sandboxed agent in the full-screen TUI.
./target/debug/bee repl --policy <policy.toml> --provider <provider.toml>

# Editor integration: serve ACP sessions (each in its own kernel scope).
./target/debug/bee acp --policy <policy.toml> --provider <provider.toml>
```

All session commands resolve the same **effective configuration** — explicit flags, then
`--config <file>`, then project configuration (`.bee/config.toml`), then user configuration
(`~/.config/bee/config.toml`) — and refuse to start rather than run unenforced by accident.
Operator-only sections (`[breaker]`, `[credits]`, `[provider.failover]`, `[provider.routing]`,
`[provider.quota_park]`, and widening grants) are refused in untrusted project
configuration. A session with no policy needs
an explicit `--host` (or `--sandbox host`), which says out loud that tools will run as hardened
host processes with no kernel scope. See
[ADR-0001](docs/adr/0001-configuration-files-are-optional.md) and
[ADR-0002](docs/adr/0002-present-bee-as-one-user-facing-application.md).

`bee exec --policy P -- COMMAND` runs a single host command inside a scope (`--sandbox ebpf`,
`landlock`, `seatbelt`, or `host`). It is a **diagnostic** — a way to prove a policy enforces with
no agent in the picture — and fails closed when the requested backend is unavailable.

## Full-screen TUI (`bee repl`)

`bee repl` opens a full-screen chat surface with model-owned live panels (008-grid-tui). It is the
only interactive front-end; `bee run` is the headless one and `bee acp` serves editor clients:

```bash
./target/release/bee repl --provider <provider.toml>              # full screen
./target/release/bee repl --resume                                # the latest session here
./target/release/bee repl --fork <session-id>                     # a copy of a saved session
./target/release/bee repl --snapshots --provider <provider.toml>  # with staged /diff /undo /redo
```

`--resume` and `--fork` show the saved conversation and carry on from it; each turn is saved as it
finishes. A durable session (`--session-dir`, `--session-id`) resumes an unfinished submission
before it takes new input, and shows its conversation size against the 64 MiB limit in the header —
durable sessions are not compacted, so one that reaches the limit takes no new submissions and says
to start a new session.

### Private presentation

Use `bee repl --private` (or `bee --private`) with your normal provider and sandbox flags on
Unix. Start sharing once the **PRIVATE** view appears and stop before exiting to your shell.
The view shows the sandbox backend, turn progress, counts and per-session tool aliases.
It hides typed and pasted text, replies, tool details, panels and diagnostics. The mode stays
on until exit. Press Enter to send, Esc to clear, and Ctrl-C to cancel or quit.

Permission requests are denied, including startup grants. Operator questions, clipboard copying,
history recall and slash commands other than `/quit` and `/exit` are unavailable. Workspace mode
and edit review require a normal session. Run without `--private` off stream to troubleshoot.

**Storage is unchanged.** Prompts still reach the provider. History, session files and
`--save` transcripts can contain the original text. `--redact-transcript` separately scrubs
known secret shapes from the saved transcript. The shell command line and terminal scrollback
are outside Bee's control.

### Model-owned panels, visuals & themes

Visual scripts use **TypeScript via PsychoScript** by default, with bounded execution in a
disposable `bee psychoscript-worker` process. See the [visual scripting guide](docs/visuals.md).

The agent can address a rendered widget (tables, gauges, sparklines, line/bar/area/scatter charts,
heatmaps, dot grids, log tails, sprites, and N×M `grid()` dashboards) to a named side panel with
`render_to("metrics", widget)` (and `render_to_ttl` / `remove_panel` / `clear_panels` to manage
them), or request a full-screen takeover (`--visual-level takeover`, always carrying an
`Esc to dismiss` bar and TTL). An untargeted `render(widget)` flows inline through the same
truecolor buffer pipeline.

Built-in themes: `honeycomb` (default), `catppuccin-latte`, `catppuccin-frappe`,
`catppuccin-macchiato`, `catppuccin-mocha`, `dracula`, and `nord`. Terminal background detection
(OSC 11) is bounded to 250ms so first-frame paint never stalls on slow terminals.

Assistant replies render as **markdown** once the message finishes streaming — headings, emphasis,
lists, links and code, styled through the active theme's semantic roles. A skill's instructions
render the same way when you `/skill <name>`, and the agent can emit a block itself with
`markdown(source)` in a render script.

### Semantic status & mascot moods

The `status` tool lets the agent signal structured semantic states (`milestone`, `success`,
`warning`, `error`, `working`, `info`) with a sanitized single-line label rendered in a persistent
footer badge and reflected in the 24×24 bee mascot's expressions (`idle`, `thinking`, `working`,
`finished`, `waiting`, `concerned`). Bee-derived errors and kernel denials always take precedence
over agent claims, and agent milestone celebrations are rate-limited (10s cooldown) and respect
`--no-animation` / `BEE_NO_ANIMATION`.

### Shadow workspace snapshots (`/diff`, `/undo`, `/redo`)

Opt in via `--snapshots` or `[repl] snapshots = true` in user configuration (untrusted project
configuration may only turn snapshots off, never on). Before each turn, bee captures a pure-Rust
content-addressed snapshot under `.bee/snapshots/<session-id>/` concurrently with the LLM stream
(zero TTFT impact, honoring `.gitignore`, capping blobs at 2 MiB, and never touching `.git/`,
`.bee/findings/`, or `.bee/snapshots/`):

- `/diff [turn]` — inspect workspace changes for a turn
- `/undo [turn]` — stage a rollback of workspace files (Phase 1, reversible)
- `/redo` — clear a staged rollback and restore the latest tree (Phase 2)
- Sending the next prompt commits a staged undo and truncates conversation history cleanly (Phase 3)

### Terminal requirements & keys

`bee repl` needs a terminal: when stdin or stdout is not one (a pipe, CI), `TERM=dumb`, or the
window is below 40×10, it exits with an error naming `bee run` and `bee acp`. Plain SSH with a TTY
is fine. The TUI is the `tui` cargo feature, on by default; `--no-default-features` builds without
a terminal backend and so without `bee repl`.

Slash commands inside `bee repl` include `/model [alias]` (list or switch configured `[providers.<alias>]`
profiles mid-session, sanitizing foreign reasoning signatures and retargeting the context budget),
`/compact` (summarize older conversation turns on demand to free context or scrub content-filtered
tool output), `/diff`, `/undo`, `/redo`, `/retry`, `/skill`, `/show`, `/verbose`, `/credits`, and `/help`.
Built-in `explore` (read-only) and `general` subagents are available through the `task` tool out of
the box — including in `bee repl --host` (with the honest `UNENFORCED` notice) — and any
operator-authored `SKILL.md` with `kind: agent` overrides or extends them.

`↑`/`↓` scroll the conversation (moving the cursor first inside a
multi-line `Shift+Enter` input), `PgUp`/`PgDn` page it, `gg`/`G` jump to the ends,
`Ctrl-P`/`Ctrl-N` walk input history, `Tab` and `Shift+Tab` cycle focus, `p` toggles the panel overlay on narrow
terminals, `c` continues past a circuit-breaker pause (when input is empty), `y` yanks via OSC 52,
`?` opens help, `q` quits. Mouse reporting is on so the wheel works; native drag-to-select uses your
terminal's `Shift`-click gesture.

Click the prompt, chat, or a panel to focus it. The wheel scrolls the pane under the
pointer or switches dock tabs without moving keyboard focus.

### Reviewing changes

Press **F5** to open the session changes explorer. Click a completed file edit
in chat to inspect that call alone. The viewer keeps the prompt intact and
opens side by side when there is room for two code columns. Underlining marks
the changed portion of paired lines. Syntax colors use the file extension.

| Key | Action |
| --- | --- |
| `Tab`, then `↑` / `↓` and `Enter` | Browse the file tree and return to the diff |
| Click a folder or use `←` / `→` in the tree | Collapse or expand a directory |
| `[` / `]` | Previous or next file |
| `g` | Open or refresh the Git explorer between turns |
| `m`, then `Enter` | Save a comment on the current hunk |
| `Ctrl-R` | Send saved comments to the agent for revision |
| `F9` | Enter a test command between turns on Linux with Ghostty |
| `n` / `p` | Next or previous hunk |
| `v` | Switch unified and split layouts when both fit |
| `c` | Hide or restore unchanged context lines |
| `z` | Toggle fullscreen |
| Arrows, `PgUp` / `PgDn`, `Home` / `End` | Pan or scroll the diff |
| `Esc`, `q` or `F5` | Close review |

With **`--snapshots`**, F5 compares the first recorded pre-turn tree with the
latest completed post-turn tree, including workspace edits made outside Bee
between captures. A staged `/undo` changes the comparison endpoint to the
restored tree. `/redo` returns to the recorded session comparison.
`/diff [turn]` opens that turn in the viewer and keeps its text in chat.

Without snapshots, **Edit activity** groups successful `edit_file`, `write_file`
and `ensure_line` calls in this conversation by path. Counts sum those individual
edits, so a line edited twice can count twice. Use Git or snapshots to see
changes made outside these file tools. A star marks partial previews. Binary files,
large summaries and omitted previews can lack line counts. The explorer keeps
up to 4 MiB of patch text per review and never opens a tool-supplied path.

### Git, comments and tests

Press **F5**, then **g** to browse tracked and untracked files under the current
directory. The two status columns show the index and working tree. For example,
` M` means an unstaged modification, `M ` a staged one and `??` an untracked file.
Counts add the staged and unstaged changes. Select a file to load its preview.
Unchanged tracked files show their index contents. Press **g** again to refresh.
Close and reopen **F5** to return to session history.

Git runs in a sandbox slot and requires the `bash` tool and permission to execute
Git. Bee skips system and global Git configuration, external diffs and text
conversion. Each Git command has a 2 MiB output limit. The explorer reports
errors if Git is unavailable or the sandbox denies access.

Use **n** or **p** to position a hunk at the top of the diff. Press **m** to edit
its note, **Enter** to save or **Esc** to cancel. Saving an empty note removes it.
**Ctrl-R** sends all notes with their file paths and hunk ranges to the agent.
Your chat draft stays intact. Closing review discards unsent notes.

With Linux Ghostty support, press **F9** in a completed review and enter a
command such as `cargo test -p bee --lib`. **Enter** runs it under the same
conditions as a shell tab. The pane below the diff shows output and the process
exit status. Use the wheel to scroll, **Ctrl-C** to interrupt, **F4** to hide or
**F8** to close. An explicitly chosen `--host` session runs commands on the host.
Test commands run on files already on disk.

### Review edits before writing

Start `bee repl` with **`--review-edits`** to review each proposed `edit_file`,
`write_file` or `ensure_line` change. Bee groups up to eight consecutive edits
to distinct paths from one model response. Repeated paths and intervening tools
start a new review. All hunks start selected, including files you have yet to visit.

Use **[** and **]** to change files and **a** to toggle the current file.
Use **n** and **p** to move between hunks, then **Space** or a click on a hunk
header to toggle it. **Ctrl-Y** applies the selection and returns any notes with
each tool result. **Ctrl-R** rejects the queue and sends your notes for revision.
**Esc** or **q** rejects the queue without feedback.

Bee executes each approved call in order and reports how many hunks it applied.
If a later file fails its precondition, earlier writes remain in place.

The sandboxed file worker reads the file again before writing. A stale preview,
a closed prompt or an expired call cannot authorize the write. Review supports
regular UTF-8 files up to 256 KiB and refuses oversized previews. Tabs, carriage
returns and literal backslashes are escaped for display. An empty new file has
one selectable hunk.

This option is unavailable in durable sessions. It covers the three built-in
file tools in the current session. Shell commands, external tools, delegated
agents and snapshot restores can still change files independently. Use the
sandbox policy and tool allowlist to restrict those paths.

### Multi-agent workspaces

On Linux, build with `cargo build -p bee --features ghostty` and run
`target/debug/bee repl --workspace` with your usual model and sandbox options.
Each split starts a fresh Bee process with its own conversation, approvals,
and terminal tabs. Up to eight agents can run at once. They share the working
directory, so coordinate edits to the same files. Use `--review-edits` to
inspect proposed changes from the built-in file tools.

**F10** opens searchable workspace commands. **F12** opens the focused agent's
command palette. The first click in another pane focuses it.

| Action | Shortcut |
| --- | --- |
| Overview of all agents, including hidden panes | Alt+O |
| Split to the right or below | Alt+V or Alt+H |
| Focus a neighbor or cycle panes | Alt+Arrow or Alt+N |
| Grow or shrink the focused pane | Alt+= or Alt+−, or drag a divider |
| Maximize or restore | Alt+Z |
| Save or load a named layout | Alt+S or Alt+L |
| Close a pane or quit the workspace | Alt+W or Alt+Q |

When space is tight, Bee shows only the focused pane. Other agents keep
running. Enlarge the terminal to see the splits again.

Named layouts in `$XDG_CONFIG_HOME/bee/workspaces.json` (by default
`~/.config/bee/workspaces.json`) store splits, sizes, focus, and maximization.
Loading a layout keeps live agents and requires enough slots for all of them.
Press **Enter** in an empty slot to start a fresh agent. Loading never replays
commands or starts agents. Use **F10** to delete a layout.

Workspace mode is incompatible with `--session-dir`, `--resume`, `--fork`,
and `--save`.

#### Keep a workspace across restarts

Run `bee repl --workspace=release` with your usual provider and policy flags.
Split panes, work in each one, then quit with **Alt+Q** and confirm with **y**.
Run the same command in the same directory to reopen the workspace. Bee
restores the layout, focus, and each pane’s ordinary session history. Only
one copy of a named workspace can be open at a time. Bare `--workspace`
still starts fresh.

**Alt+O** shows each agent’s current activity and active wakeup count.
Use ↑/↓ and Enter to focus an agent. Answer approvals in that agent’s pane.
Closing a pane with **Alt+W** removes it from a multi-pane workspace.
Quitting the workspace keeps the panes.

Quitting stops agents and terminals. Bee saves completed exchanges.
Unfinished work, shell processes, approval requests, and grants do not
carry over. On reopen, each agent uses the current configuration and
policy. [Wakeups](#wakeups) that came due while closed can trigger a turn
on resume. Workspace metadata lives under `$XDG_STATE_HOME/bee/workspaces`
(default `~/.local/state/bee/workspaces`). It contains no launch arguments.

For a trusted Git repository, add `--workspace-worktrees` when creating
and reopening a named workspace. Each new agent starts at the root of a
separate detached Git worktree at HEAD. Uncommitted changes and untracked
project configuration in the original checkout are absent. Use absolute
paths for explicit configuration, provider, and policy files. Run
`git worktree list` to locate the checkouts. Bee keeps them after closing
panes so you can recover edits. Commit or copy your work before removing
unused checkouts with `git worktree remove`. Worktrees separate edits and
share Git metadata. Each agent’s sandbox policy still controls access.

### Workspace and terminal tabs

Drag the left edge of the side dock or the top border of the output pane.
Bee saves the sizes in the user UI preferences on release and clamps them to
the available space. Project `.bee/ui.toml` can override `dock_width` in columns
and `output_height` in rows. Restoring a layout never launches a process.

Build with `cargo build -p bee --features ghostty` to enable **F4** in `bee repl`.
On Linux the first build needs Zig 0.17.x and downloads pinned libghostty-vt release
sources. Set `ZIG` to the compiler's absolute path if needed. The default build skips Ghostty.

**F4** opens or closes the output pane below chat. While focused, use `j`/`k`,
the arrows, or `PgUp`/`PgDn` to scroll, `Home` to see the oldest retained line,
`End` to follow new output, and `Esc` to close. Use `Tab` to leave the pane open
while typing in the prompt.

The pane keeps bounded, in-memory history of foreground tool output, including
lines received while closed. `/clear` discards it. This is a rate-limited preview
that can skip lines. Bee sanitizes terminal controls and labels stderr. The tool output
tab is always read-only.

On Linux, **F6** starts an interactive `/bin/sh` between turns when the `bash`
tool is enabled. **F7** cycles through tool output and up to eight shells.
**F8** closes the focused shell. **F4** hides or restores the pane while shells
keep running. Click the prompt to return keyboard focus. In a focused shell,
Tab, Esc and Ctrl-C go to the child. Paste accepts a single line without
control characters. Use the mouse wheel for scrollback. Closing Bee or using
`/clear` drops the tabs.

Shells use the session's Landlock policy at launch. In an explicitly unenforced
`--host` session, the tab is marked **HOST**. Interactive tabs are unavailable
under live eBPF scopes and in sessions requiring per-call environment or proxy
hooks. A failed launch never retries with weaker confinement.

### Editor integration (`bee acp`)

Built with `--features acp`, `bee acp` speaks the Agent Client Protocol over stdin/stdout so
clients such as T3 Code or Zed can run sandboxed bee sessions. Each session advertises a `model`
config option listing `[provider]` (`default`) and every `[providers.<alias>]` profile; switching
models mid-session retargets the context budget, strips foreign-provider reasoning blocks, and
persists the selection across `session/load`.

## Long runs: context budget, circuit breaker, plans, failover & finish

### Context budget, spillover & precomputed compaction

Every model request is measured before it is sent, and one over the **context budget** (the model's
window less room for the reply) is never sent: the run ends as `context exhausted` instead of in a
provider error.

Oversized tool results are capped with a UTF-8- and line-boundary-safe **head + tail spillover**
preview (default 35% head / 65% tail via `result_head_share`, so errors and exit summaries at the
end stay visible) plus an omission marker citing the durable `receipt_id` when receipts are active.
`receipt_get` supports bounded views (`offset`/`limit` by lines or bytes, plus ReDoS-safe `grep`
with `context_lines` and `max_matches`) while preserving untrusted `<untrusted-data>` provenance
envelopes.

A long session compacts itself, so it stays under the **working size**: 300,000 tokens
(`working_tokens`), or the budget if that is smaller. A model with a 1M window is not filled just
because it can be: accuracy falls and each turn costs more well before then. Past `soft`,
**elision** replaces bulky old results with one-line stubs that keep what was denied; past `hard`,
**summarization** folds the oldest turns in the middle region into a summary framed as untrusted
data (or removes them with a marker if that call fails). The preamble and recent window are never
touched, and the transcript always keeps every turn in full. Beside the summary bee puts what it
knows itself: the plan as it stands, and the files its file tools changed and read. Each fold
replaces that state. Elision frees at least `target_gap` at a time, because every edit to earlier
messages rewrites the prompt cache. With `precompute = true`, bee spawns a single cache-aware
background summarization task once estimated tokens cross `hard - precompute_lead` while the prompt
cache is still hot (`cache_ttl_secs`, aligned with 1-hour extended prompt-cache TTL), swapping ready
summaries in with zero synchronous wait when `hard` triggers. `compaction` is on by default
(`compaction = false` turns it off); `precompute` is **off by default** until paired runs validate
completion parity. If the provider still refuses a request for its length, bee compacts hard and
retries that turn once. Subagents inherit these settings; one that runs on another model uses that
model's own window.

```toml
# ~/.config/bee/config.toml, .bee/config.toml, or a scenario file (top-level, beside [scenario])
[context]
window_tokens     = 200000  # default: model table, else [provider] context_window, else 32000
working_tokens    = 300000  # compaction keeps the conversation under this
compaction        = true
precompute        = false   # background precomputed compaction ahead of `hard`
precompute_lead   = 0.15    # start precomputing at `hard - precompute_lead`
cache_ttl_secs    = 3600    # skip background precompute once prompt cache is cold
soft              = 0.60    # share of the working size where elision starts
hard              = 0.85    # share where summarization starts
target_gap        = 0.10    # compaction aims for soft − target_gap
recent_share      = 0.30    # share kept verbatim at the end (never fewer than two turns)
bulky_tokens      = 300     # a result above this may be elided
summary_share     = 0.10    # the summary's maximum size
result_cap_bytes  = 24000   # the model sees at most min(result_cap_bytes,
result_cap_share  = 0.10    #   result_cap_share of the working size) of one
result_head_share = 0.35    # 35% head / 65% tail preview on truncated tool results

[stuck]
remind_after        = 5     # identical calls before a reminder
denied_remind_after = 2     # identical calls denied by policy before a policy reminder
stop_after          = 8     # identical failing calls before the run (or REPL exchange) ends
stop                = true  # false: remind, never stop
```

The window comes from, in order: the scenario's `[context] window_tokens`, project and user
configuration, `[provider] context_window`, bee's table of known models, then 32,000 (with a
one-time notice). Layers merge key by key, and a bad combination (such as `soft` above `hard`)
refuses to start.

### Progress-based circuit breaker & dollar backstop

Long healthy tasks are no longer cut off at a flat 25-call cap. Instead, both `bee repl` and
`bee run` run a 4-stage progress-based **circuit breaker** (`Running → Warning → Check → Paused`)
paired with a hard dollar backstop (explicit `--budget N` still works when set). `[breaker]` is
operator-only and refused in untrusted project configuration:

```toml
# ~/.config/bee/config.toml (operator-only)
[breaker]
enabled            = true
failing_streak     = 4      # consecutive failing calls (any tool) before Warning
denial_streak      = 3      # consecutive policy denials before Warning
oscillation_cycles = 2      # A/B/A/B call oscillation cycles before Warning
no_novelty_turns   = 5      # consecutive tool turns with zero novel output digests
max_spend_usd      = 25.0   # hard dollar backstop per exchange
max_trips          = 2      # pause unconditionally on repeated trips
# judge_provider   = "fast" # optional [providers.<alias>] advisory verdict (continue/redirect/stop)
```

An advisory `judge_provider` sees only the goal and compact one-line call summaries, never alters
policy, charges its spend to the backstop and metrics, and fails toward the operator (`Paused`) on
error. In `bee repl`, press `c` (with empty input) to continue past a pause.

### Durable milestone plans

The `plan` tool (`add`, `start`, `complete`, `block`, `update`, `list`) lets agents pace long
durable and interactive sessions around milestones persisted in SQLite across crashes and
`--resume`. Writing a milestone never grants new capability. Completing a milestone with an
optional `verify_cmd` runs that command inside the session's existing sandbox (exit `0` →
`Verified`; non-zero → refused; no command → `Claimed`, reported separately from verified
milestones in metrics). Unique milestone completions refill turn and tool-call allowances, and
`finish(outcome="completed")` is refused while any milestone remains open.

### Wakeups

An agent can ask to be started again later, in the same conversation: "wake me up when September
ends", "wake me when CI passes", "wake me when this site stops answering 200". It calls `wake_create`
with a time or a condition and a note to its future self, ends its turn, and is given a new turn with
that note when the time comes or the condition holds. `wake_list` and `wake_cancel` manage what is
waiting, and the list survives context compaction.

A time is one of `at` (a date or time), `after` (`20m`, `1d`), `cron` (five fields) or `every` (`30m`).
Times are read on an IANA zone's clock, the machine's unless `timezone` says otherwise, and follow its
daylight-saving changes. A condition wakes the agent once, with what was seen, and is one of:

| `when` | Wakes when | Checked with |
|---|---|---|
| `ci` | CI finishes, passed or failed, on a PR, commit, branch or run | `gh_read` |
| `url_down` | a URL stops answering with a 2xx status, twice in a row | `web_fetch` |
| `url_up` | a URL answers with a 2xx status | `web_fetch` |
| `job` | a background job ends | nothing: bee is told |
| `script` | a JavaScript codemode snippet returns `{wake: true}` | `codemode` |

- A check is the call the agent could have made itself, so it needs the same tool and passes the same
  policy, grants and hooks. The first is made inside `wake_create`: a condition that already holds, or a
  check that cannot work, is reported there and then. Later ones run only while the session is idle and
  never ask for consent; one that is refused or keeps failing wakes the agent to deal with it. No model
  is called until the condition holds.
- Waiting for a time costs nothing: bee sleeps on one kernel timer until the earliest wakeup, and the
  timer keeps to the wall clock across suspend. Checks start 30 seconds apart and slow down as the wait
  grows, to once every 1 to 5 minutes; `check_every` sets a fixed gap (at least 15 seconds). Checks due
  at about the same time are made together, one check serves every wakeup with the same condition, and
  an unchanged CI answer does not count against GitHub's rate limit.
- A wakeup's turn runs under the session's own policy and consent. It grants nothing.
- Wakeups are saved under `~/.local/state/bee/wakeups`. One that comes due while its session is closed
  runs, marked late, when the session is next opened with `--resume`; starting bee in the same
  directory says which sessions have wakeups waiting. A repeating wakeup that missed several runs
  makes one.
- A repeat runs at most every 5 minutes. Repeats and conditions end after 7 days unless `until` says
  otherwise, and the agent is woken if a condition has not held by then. A session holds at most 20
  waiting wakeups.

They are offered in `bee repl` and `bee acp`, not to batch runs, durable sessions or subagents.

### Multi-provider failover & durable quota parking

Operator-only `[provider.failover]` and `[provider.quota_park]` keep long runs moving across
transient provider errors and long `429 Retry-After` windows:

```toml
# ~/.config/bee/config.toml (operator-only)
[provider.failover]
aliases                  = ["backup-sonnet", "backup-gemini"]
max_retries_per_provider = 2
max_episode_retries      = 8
quick_retry_max_secs     = 10
on_content_filter        = true   # immediately fail over on provider content-filter / refusal blocks

[provider.quota_park]
max_pause_secs       = 3600 # durable SQLite park window (0 = disabled)
quick_retry_max_secs = 10
```

Failover recovers back to the primary route on subsequent turns, strips foreign-provider reasoning
blocks and preserves Gemini function-call thought signatures cleanly, strips every failover key env
var from sandboxed tool children, and attributes cost per route. In durable sessions, long `429`
windows commit a `Parked` state (`--wait-on-park` to wait inline) and resume from the exact
uncommitted turn once `resume_after` elapses.

### Provider routing

Bee supports operator-configured fallback providers. It no longer collects classifier
training data or scores prompts locally. Existing databases and model bundles stay in place.

When upgrading, remove the `[telemetry]` and `[lessons]` sections, the provider metadata
fields `auth_mode` and `cvp_tier`, and any `preflight_*`, `model_dir` or `scorer_timeout_ms`
keys under `[provider.routing]`. Keep the fallback aliases you want to use.

Remove calls to the retired `refine`, `feedback`, `harness` and `telemetry`
commands from automation. Use `bee workflow validate`, `bee trigger validate`
and `bee workflow run` for the former top-level validation and workflow flags.
Use `bee run` for headless requests. The former `repl --no-tui` switch is gone.
See [workflow storage and upgrades](crates/orchestrator/README.md#recovery-boundaries)
before opening an existing state directory.

```toml
# ~/.config/bee/config.toml (operator-only; API keys always stay in env vars, never in TOML)
[provider]
path = "provider.toml"

[providers.openrouter-deepseek]
path = "providers/openrouter-deepseek.toml"   # api_key_env = "OPENROUTER_API_KEY"

[providers.local-qwen]
path = "providers/local-qwen.toml"            # keyless local Ollama / vLLM

[provider.routing]
refusal_aliases       = ["openrouter-deepseek", "local-qwen"]

[provider.routing.category_aliases]
cyber = ["local-qwen", "openrouter-deepseek"] # jump directly on Anthropic stop_details.category = "cyber"
```

- **Mid-stream & HTTP refusal failover:** `FailoverModel` extracts structured `StopDetails`
  (including Anthropic `stop_details.category = "cyber"` and `cyber_verification.{type,tier}`),
  peeks early stream deltas when refusal fallbacks exist so mid-stream refusals transparently
  switch to the matching fallback route before polluting UI output or conversation history.

### Background bash jobs

Long-running sandboxed shell commands can run asynchronously inside the session scope and be
managed with `job_wait`, `job_read`, and `job_kill`.

### Finish tool

A headless standard-mode run is offered the `finish(outcome, summary)` tool and ends when the model
calls it; prose alone gets one reminder, then ends the run as `ended without finish`. Set
`finish = false` under `[scenario]` to keep the older ending, where the first text-only turn
completes the run. CTF runs and the REPL never see `finish`. `bee run` exits **0** only for
`finish` with outcome `completed` (or a normal ending where finish was not offered) and **3** for a
run that ended without completing its task — see `bee run --help`.

### Metrics, step classes & credits

**Where steps and tokens go.** `bee metrics steps [<transcript>…] [--session <id>] [--json]` reads
transcripts written by `bee run` (one per file, or the JSON array `bee run` prints; none or `-`
reads stdin). It puts every tool call in one class:

| Class | Tools |
|---|---|
| `target` | `http_send`, `http_replay`, `http_fuzz`, `repro_run` |
| `analysis` | `bash`, `search`, `source_pin`, `source_read`, `ast_grep`, `symbols`, `git_log`, `web_fetch`, `scan`, `read_file`, `list_directory`, `glob`, and read-only `http_*` tools (`http_get`, `http_impact`, `http_history`, `http_sitemap`, `http_leads`, `http_scope`) |
| `paperwork` | `record_finding`, `list_findings`, `hunt_checkpoint`, `hunt_resume`, `receipt_get`, `render`, `finish` |
| `delegation` | `task`, `ask_model`, `consult` |
| `other` | anything else, listed by name |

Some tools are classified provisionally until settled (`PROVISIONAL_TABLE` in `src/metrics/steps.rs`):
`write_file`, `edit_file`, `ensure_line`, `skill`, `decision_evaluate` and `http_intercept` count as
analysis; `cvss`, `ask_user`, `submit_flag` and `give_up` as paperwork. `bash` is always analysis:
a transcript does not record the target scope, so it cannot show that a command touched the target.
Each call inside a `codemode` script counts; the script call itself does not. A `task` delegation's
child transcript gets its own breakdown, shown under the parent and not added to its counts.

The re-read share is `cache_read / (input + cache_read + cache_write)` from `metrics/events.jsonl`
(or `--path` / `--session <id>`), falling back to transcript `usage`. 1-hour extended prompt-cache
writes are priced separately.

**Prepaid credit pacing.** `bee credits [--refresh] [--json]` reconciles operator-configured
`[credits]` balances with local `events.jsonl` tail spend and prints burn pace and spend-down
recommendations.

### Event-driven workflows

[`bee-orchestrator`](crates/orchestrator/README.md) handles model streams, ordered tool
calls, durable session recovery, trigger admission, TOML stage transitions and PsychoScript
effects. Rust hosts can subscribe to live headless and interactive messages, authenticated
pushes and polled pages. Enable `durable-sessions` for committed message replay. TOML
workflows use the SQLite journal in every Bee build. Pass `--workflows program.toml`
to a durable `run`, `repl` or `acp` session. [Controllers](crates/orchestrator/README.md#directing-a-durable-turn)
can answer locally, stop a proposed tool or steer a reply into another turn.
They also cover [nested proposals and delegated agents](crates/orchestrator/README.md#nested-calls-and-delegated-agents).
Observers consume committed messages. For external pushes and poll pages, use
[`bee workflow serve` and `bee workflow submit`](crates/orchestrator/README.md#persistent-service)
for automatic execution or `bee workflow dispatch` for a single pass.
Both executors accept a [Linux enforcement policy](crates/orchestrator/README.md#enforced-external-workflows)
with CPU, memory, process and elapsed-time limits, or explicit unconfined `--host` execution.
See the [tested programs and delivery formats](crates/orchestrator/README.md#application-programs).

Trusted hooks can block an operation before execution. Observer workflows consume
accepted messages through the same inbox for live and durable sessions. Use the
[activity view](crates/orchestrator/README.md#enforcement-and-observation) to
watch conversation counts without receiving prompt text or tool results.
[Workflow replay](crates/orchestrator/README.md#replay-and-fault-testing) checks
committed decisions without reissuing tools. Existing workflow databases migrate
on open and retain their previous tool receipts.

### Deterministic zero-LLM cron & event triggers (`bee trigger`)

Use [wake controllers](crates/orchestrator/README.md#controlling-standalone-trigger-wakes)
with `bee trigger tick --workflows` or `bee trigger watch --workflows` to suppress
a proposed wake before Bee charges it or invokes a provider.

[Webhook delivery](crates/orchestrator/README.md#durable-webhook-delivery) is journaled
before `bee trigger watch` returns HTTP 202. Restart with the same state directory
to resume pending subscribers. Check `bee trigger dlq` for interrupted or uncertain work.
Watch runs up to four independent triggers concurrently. Set
[`--concurrency`, `--inbox-capacity` and trigger priority](crates/orchestrator/README.md#trigger-execution-limits)
to control parallelism and backlog size.

Declarative trigger specs evaluate 5-field UTC cron schedules or event payloads using a bounded
TypeScript probe script via PsychoScript over read-only and registered MCP tools. The probe makes
zero LLM calls. Bee only wakes an agent if the probe returns `wake = true` and passes per-`dedup_key` cooldown and
sliding-window rate-limit checks. Wake payloads are wrapped in fresh 96-bit nonced
`<untrusted-data source="trigger:<name>">` envelopes, and both probe and wake policies are statically
attenuated against an operator ceiling:

```bash
./target/debug/bee trigger validate triggers/watch.toml --ceiling-policy policies/ceiling.toml
./target/debug/bee trigger tick triggers/watch.toml --provider provider.toml
./target/debug/bee trigger status triggers/watch.toml
```

### Declarative typed multi-stage workflows (`bee workflow`)

Multi-stage TOML workflows compose **zero-LLM deterministic stages** (bounded TypeScript scripts via
PsychoScript or typed bee tools) with **attenuated subagent stages**, typed JSON `output_schema` validation, bounded
parallel `foreach` fan-outs, `<untrusted-data source="workflow:<stage>">` handoff framing, shared
turn and USD budgets, and a durable journal for `--resume`.

```bash
./target/debug/bee workflow validate workflows/audit.toml --policy policies/ceiling.toml
./target/debug/bee workflow run workflows/my-flow.toml --policy policies/ceiling.toml --provider provider.toml
./target/debug/bee workflow run workflows/my-flow.toml --resume <run-id>
```

Bee claims each stage and each `foreach` item before execution and records the result in
`<checkpoint-dir>/.run-<run-id>/journal.sqlite3`. Resume with the same definition, inputs
and trigger context to keep the original deadline and usage. Only one writer can run
a given ID at a time. JSON-only checkpoints are retired. Bee leaves `<run-id>.json`
untouched and refuses to start over under that ID. Review prior effects before starting
a new run with a different ID.
An interrupted claim blocks further execution. Inspect `workflow timeline --stages`
and [reconcile the attempt](crates/orchestrator/README.md#recovery-boundaries)
before resuming. A confirmed result advances the workflow without repeating the action.

Bee pins [PsychoScript v0.22.0](https://github.com/anomalyco/psychoscript/releases/tag/v0.22.0)
(Rust crate 0.10.3, revision `aebf7d67`). Finish suspended scripts before upgrading. Unframed
snapshots and continuations from incompatible runtimes cannot resume. A durable session
bound to the previous runtime can also fail its compatibility check. Review any effects
already performed before starting a fresh run.

The [review workflow proof of concept](workflows/review/README.md) compares two finding views,
triages new IDs and produces a Markdown summary with an optional CI gate. The combined
workflow can check tracked Rust files for maintenance markers, run a security pattern scan,
scan Cargo lockfiles with OSV-Scanner and review approved evidence packets.

Use `prompt_inputs = {}` on an agent stage to expose only its assigned foreach
item as dynamic task data. To add named runtime inputs, upstream stage outputs or
the trigger, set e.g. `prompt_inputs = { inputs = ["topic"], outputs = ["summary"], trigger = true }`.
Omitting the table retains full prompt context. Output selection includes the entire
named output. This controls prompt framing only. Tools, project guidance, transcripts
and checkpoint access require their own controls.

Static validation proves DAG/FSM soundness, script syntax, tool/feature availability, forbidden
finding-adjudication exclusion, and `stage_policy ⊆ parent` for every stage before any kernel scope
or LLM client exists.

### MCP & on-demand codemode discovery (`--features mcp`)

Remote MCP servers configured with `auth = "oauth"` use operator-side OAuth 2.1 sign-in
(`bee mcp login <server>`, `bee mcp logout <server>`, `bee mcp status`); sessions only consume
stored credentials and never open browsers.

Setting `codemode = true` on a `[[mcp.servers]]` entry keeps large MCP tool catalogs out of the
top-level LLM prompt while keeping them callable inside TypeScript `codemode` scripts via
harness-provenance `mcp_list_tools` and `mcp_describe_tool` discovery helpers, with sequential audit
attribution and provenance taint propagation onto enclosing results. Per-server
`tool_timeout_secs` can also override `[mcp] tool_timeout_secs` for slower analysis servers.

For binary reverse engineering, `bee zword setup`, `bee zword status`, and `bee zword policy`
configure [Zword](https://github.com/jlgore/zword) (`zword-mcp`) inside Bee's sandbox with zero
network egress, inode-pinned execution, and a matching `skills/zword` agent skill. See
[`docs/zword.md`](docs/zword.md).

## Durable sessions (opt-in)

The [conversation engine](crates/orchestrator/src/engine.rs) drives both live turns and recovery.
Build with `--features durable-sessions,acp` to hand a SQLite session between clients.
Use the same absolute `--session-dir`, `--session-id`, working directory, provider, tools,
system prompt, visual settings and sandbox settings. Close each client before opening the next.
Durable clients share the headless default system prompt. If a previous TUI session used a
different prompt, supply its original text with `--system`.

- `bee run` accepts `--task TEXT --request-id ID` for new work and `--resume ID` for recovery.
- `bee repl` restores committed messages and automatically continues unfinished work.
- `bee acp` with these session flags accepts `session/load` for that ID only. Loading replays
  history without running the pending request. Send a text prompt containing only `/resume`
  to continue it. Start ACP with `--resume ID` to select a specific request for replay.
  Client-supplied MCP servers and model changes are disabled for this session.

Committed results retain their receipts on reopen. Bee never automatically repeats an
interrupted tool with an unknown outcome. Attempt budgets, retry deadlines, milestone plans
and quota parks survive restart. `--tool-call-limit` bounds tool attempts.

Durable submissions accept text only. The exchange API rejects images and PDFs before
submitting or resuming work. Ordinary exchanges can still send attachments.

Removing the embedded Python worker changed the durable session fingerprint. If an older session
reports an incompatible runtime or configuration, start a fresh session.

Durable TypeScript scripts compose registered tools with `call_tool`. Bee
admits up to four calls together with `call_tools`, and can nest scripts four levels deep while
keeping normal consent, budget, receipt, and recovery rules. See
[durable sessions plan](docs/durable-sessions-plan.md#stage-4-implementation) and
[codemode implementation](specs/023-codemode/implementation.md).

## Security analysis tooling (opt-in)

Tools for using an agent to *review* code, rather than only write it. All are default-off so a plain
build keeps its minimal dependency graph. See [native research tooling](docs/native-research-tooling.md)
and the [reconnaissance workflow](docs/reconnaissance-workflows.md).

```bash
cargo build --features sec,astgrep-rust,astgrep-python   # everything, with two grammars
cargo build --features findings                          # just the finding ledger
cargo build --features astgrep,astgrep-rust              # just structural search, one grammar
```

| Feature | Tool | What it is |
|---|---|---|
| `astgrep` + `astgrep-<lang>` | `ast_grep` | Structural search over the parse tree, so a match in a comment or string literal is not a match. One feature per grammar (`rust`, `python`, `javascript`, `typescript`, `go`, `c`, `cpp`, `java`, `ruby`). |
| `findings` | `record_finding`, `list_findings`, `receipt_get` | Append-only finding ledger and durable evidence receipts, with impact labeled `proven` vs `asserted` from cited receipts. |
| `source` | `source_pin`, `source_read`, `hunt_checkpoint`, `hunt_resume` | Commit-pinned source evidence and durable source-grounded investigation hypotheses across sessions. |
| `repro` | `repro_run` | Repeated behavior experiments with mandatory negative controls and commit comparison. |
| `cvss` | `cvss` | Severity **computed** from a vector, never asserted by the model. |
| `scanners` | `scan` | External scanner adapters — Opengrep for pattern rules, CodeQL (`--build-mode=none` with bundle version pin) for whole-program analysis. Implies `findings`. |
| `gitlog` | `git_log` | Read-only repository history (`log`, `blame`) via `gix`, run as a scope-joined child so `.git` reads stay under kernel enforcement. |
| `sec` | — | Umbrella for `findings`, `astgrep`, `gitlog`, `cvss`, `scanners`, `source`, and `repro`. Grammars stay explicit. |

**Two tiers, one rule.** When the value is the *engine*, bee links the crate as a **native tool**
run as a scope-joined child. When the value is a curated *rule corpus*, bee drives the **external
scanner** binary under an inode-pinned `exec.allow` grant, with argv built from typed inputs — the
model chooses what to scan, never how the scanner is configured:

```toml
# policy — the capability
[exec]
allow = ["!/home/you/.local/bin/opengrep"]      # `!` pins the inode

# config — how the granted binary is configured (operator-only)
[security.scanners.opengrep]
rules = "/etc/bee/opengrep-rules"               # `auto` is refused: a scanning scope has no egress

[security.scanners.codeql]
bundle_version = "codeql-bundle-v2.26.1"        # verified before analysis begins
```

**Built-in audit workflow (`bee audit`).** `workflows/audit.toml` is embedded into the binary and
runs one resumable source audit: pins `HEAD`, collects metadata-only lexical leads in fixed batches
of four, triages them with agents that must cite `source_read` receipts, proves supported leads via
operator-configured `repro_run` profiles and/or scoped `http_impact` checks, cold-reviews recorded
findings from the ledger and receipts, and folds coverage plus findings into Markdown, JSON, and
SARIF 2.1.0 reports under `.bee/audit/` (override with `--report-dir`). It never writes human
verdicts, never executes generated code, and never commits or opens a PR.

```bash
cargo build --features sec,intercept            # full workflow (intercept optional for HTTP proofs)
./target/debug/bee audit --provider provider.toml --threat-model "payments API"
./target/debug/bee audit --provider provider.toml --policy policy.toml \
    --target-host app.test --report-dir audit-out
./target/debug/bee audit report --out audit-out # re-render from .bee/findings only
```

**Findings outlive the session.** They land in `.bee/findings/ledger.jsonl` — append-only, meant to
be committed and reviewed in a pull request. Re-running merges rather than duplicating, and identity
excludes the line number so code movement does not mint a duplicate. **Verdicts** are CLI-only and
operator-only:

```bash
./target/debug/bee findings list
./target/debug/bee findings adjudicate <id> --state false-positive --note "sanitised upstream"
```

**Subagent delegation & pivot bounds.** Operator-authored agent definitions (`SKILL.md` with
`kind: agent`, including cold-reader roles) run in attenuated child scopes via `task`, with optional
`gap_id` + `max_tests` caps enforced by code on `hunt_checkpoint`.

**Every tool answers in three states** — completed, could-not-run, or failed. A missing binary,
ungranted scanner, substituted binary, timeout, or unparseable report each say so explicitly and
never render as "scanned, found nothing."

## HTTP(S) interception (opt-in, `intercept`)

For testing web applications in scope: an **Interceptor** (`crates/comb` + confined `bee proxy-worker`)
whose **target scope** the kernel holds rather than a filter over a history view.

```bash
cargo build --features intercept            # host tier
cargo build --features intercept,enforce    # kernel-enforced
```

```toml
[policy.http]
targets = ["app.test:443", "10.20.0.5:8080"]   # may be tested
egress  = ["index.crates.io:443"]              # reachable as a tunnel, never testable
inspect = ["app.test"]                         # decrypt TLS for these hosts only
methods = ["GET", "POST"]                      # optional request-method allowlist
```

With `[policy.http]` present, tool children reach **only** the session proxy, and the proxy, in its
own **proxy scope**, reaches only the resolved targets and egress hosts. The proxy enforces host
name, CONNECT host = SNI, `Host` header, HTTP method allowlist, role, and pacing, labeling which
layer enforces each rule. A session whose kernel would not block refuses to start unless you pass
`--http-scope-advisory`.

Every request the proxy can see into carries `X-Bee-Session: <session id>`, so a target's owner can
recognise bee's traffic, match it to your exchange store and block it. That covers plain HTTP,
inspected HTTPS, and `http_send`/`http_replay`/`http_fuzz`. The worker sets it and replaces any
value already present, again after an intercept rule edits a request. Raw sends are byte-exact
apart from that one line, inserted after the request line. All of that traffic shares one pacer,
`[policy.http.limits]` `rps` and `concurrency`. A forwarded request keeps its concurrency slot only
until its response headers arrive. A target that is not in `inspect` is an opaque tunnel: only its
opening is paced, and what flows inside is neither marked nor paced per request. Egress tunnels are
neither marked nor paced.

| Tool | What it does |
|---|---|
| `http_scope` | What may be tested, what is only reachable, and which layer enforces each rule. Read-only. |
| `http_send` | One request, structured or **byte-exact raw** (plus the traffic marker); returns an exchange id and a bounded preview. |
| `http_get` | One bounded view of an exchange: headers, decoded byte range, grep, JSON pointer, raw head. |
| `http_history` | Typed filters over recorded traffic, as compact rows. |
| `http_replay` | Re-send with edits and get a **measured** diff (a noise probe suppresses volatile values). |
| `http_sitemap` | Tree of paths, methods, statuses and parameter names seen. |
| `http_fuzz` | Marker templates × payload sets within policy limits, answered with clusters and outliers. |
| `http_intercept` | Session-only modify/drop/hold rules over other tools' traffic. |
| `http_leads` | Passive leads noticed in traffic. Leads are not findings. |

Widening the target scope is the operator's call: a refused host becomes a consent prompt naming
exactly that `host:port`, bounded by the ceiling. `bee http export --har` writes HAR 1.2 with proxy
credentials stripped. Walkthrough: [`specs/019-http-intercept/quickstart.md`](specs/019-http-intercept/quickstart.md).

## Kernel requirements & sandbox backends

The `enforce` feature and `crates/ebpf` require:

* Linux **≥ 5.7** with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`,
* **`bpf` in the active LSM list** — check `cat /sys/kernel/security/lsm` for a `bpf` token; if
  absent, add `lsm=...,bpf` to the kernel cmdline and reboot (`CONFIG_BPF_LSM=y` alone is *not*
  sufficient),
* **cgroup v2** unified hierarchy (with `cgroup.kill` support), and
* the nightly bpf toolchain: `rustup toolchain install nightly --component rust-src` and
  `cargo install bpf-linker` (LLVM version matched to the pinned nightly).

`bee check` verifies these gates and **fails closed** (exit 65) when enforcement is unavailable.

### Additional backends

* **Linux Landlock + seccomp (`--sandbox landlock`)** — unprivileged Linux enforcement (including
  nested carve-outs via userns mounts where available).
* **macOS Seatbelt (`--sandbox seatbelt`)** — experimental macOS enforcement.
* **Host (`--host` / `--sandbox host`)** — explicit opt-in hardened, credential-stripped host
  processes with no kernel scope.

Non-eBPF backends fail closed on capabilities they cannot enforce (observe mode, exfiltration
detection, cgroup resource limits) and never silently downgrade.

## Caveats worth knowing

* **Policy preparation has two stages.** `bee-core` compiles author intent into a backend-neutral
  `CompiledPolicy`; `bee-userspace` produces a backend `EnforcementPlan` before any kernel state is
  touched. `bee validate` runs both stages, so success means the policy is runnable.
* **eBPF glob, inode & multicall rules.** Glob support covers exact/subtree, postfix (`*.ext`),
  segment (`**/name`), and single-segment bounded-star (`*`) patterns, plus inode-pinned
  executables (`!path`). Multicall exec binaries (e.g. `busybox`) fail closed unless
  `allow_multicall = true` is explicitly set.
* **Exfiltration correlation.** `[policy.exfiltration]` correlates allowed sensitive-file opens
  across the scope with subsequent `socket_connect` and `socket_sendmsg` calls (including
  pre-connected sockets). Empty `sensitive_paths` when enabled fails closed.
* **Resolved paths & access granularity.** LSM hooks mediate opens and path mutations (`unlink`,
  `rename`, `link`, `mkdir`/`rmdir`, `mknod`, `symlink`, `truncate`, `chmod`, `chown`) after path
  resolution, so enforcement is TOCTOU-resistant (rules written against a symlink name won't match
  its target). `file_open` audit events record requested access (`read` vs `write`) so read denials
  propose read-only grants.
* **Capabilities** to load LSM programs: `CAP_BPF + CAP_PERFMON` (possibly `+ CAP_MAC_ADMIN`) or
  `CAP_SYS_ADMIN`, depending on kernel version.
* **Out of scope:** Windows support and running inside a container without BPF-LSM or delegated
  cgroup v2.

## Documentation

* [`CONTEXT.md`](CONTEXT.md) — ubiquitous domain vocabulary
* [`docs/design-system.md`](docs/design-system.md) — TUI visual language, semantic roles, mascot & motion axes
* [`docs/tui-cockpit-v2.md`](docs/tui-cockpit-v2.md) — the Cockpit v2 frame: status rail, turn cards, dock, palette
* [`docs/agentic-visualization-v2.md`](docs/agentic-visualization-v2.md) — live panel protocol, bindings, interaction, layout ownership
* [`docs/visuals.md`](docs/visuals.md) — visual scripting API (TypeScript) and sandbox limits
* [`docs/harness-library.md`](docs/harness-library.md) — harness architecture, build modes, and credential isolation
* [`docs/hardening.md`](docs/hardening.md) — execution, subprocess, cgroup, MCP, and storage guarantees
* [`docs/durable-sessions-plan.md`](docs/durable-sessions-plan.md) — durable SQLite session architecture and recovery
* [`docs/native-research-tooling.md`](docs/native-research-tooling.md) — receipts, findings, source pinning, and repro probes
* [`docs/reconnaissance-workflows.md`](docs/reconnaissance-workflows.md) — staged web reconnaissance design
* [`specs/029-source-audit-workflow/spec.md`](specs/029-source-audit-workflow/spec.md) — built-in source audit workflow and report/SARIF design
* [`docs/adr/`](docs/adr/) — architecture decision records
* [`xtask/README.md`](xtask/README.md) — visual regression snapshots, widget gallery, TUI screens, and demo reel generator (`cargo xtask viz-reel`)

## License

MIT OR Apache-2.0
