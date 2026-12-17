# Harness Roadmap: Closing Bee's Coding, Provider, Orchestration, UI & Kernel Gaps

Status: in-progress (Waves 0–3 landed except four items — see Comments)

Baseline: `fix/turn-liveness` @ `d2ad599` (2026-11-29). Synthesized from five parallel read-only architecture audits across the repository with **zero local compilation**.

---

## 1. Small-Disk / Zero-Local-Compile Operating Rules

`target/` currently does not exist (`0 B` used; `.git` is `9.7 MiB`). Building Bee's full feature matrix locally (`rmcp` + `reqwest` + `rustls` + `aws-lc-rs` + bundled `rusqlite` + `tree-sitter` C grammars + `ratatui`) balloons `target/` to 15–30 GiB — multiplied by `N` if parallel subagents compile in separate worktrees.

Every subagent brief in this plan enforces four rules:

1. **Hard ban on local `cargo` compilation**: Never run `cargo build`, `cargo check`, `cargo test`, `cargo clippy`, or `cargo run` on this machine.
2. **Local syntax + formatting gate (`0 B` disk cost)**: Validate edited Rust files locally with `rustfmt --check --edition 2021 <edited-files>`, which parses the full Rust AST in <50 ms without touching `target/`.
3. **Preserve `Cargo.lock` (`--locked` CI invariant)**: Every job in `.github/workflows/ci.yml` runs `--locked`.
   - Already in `[[package]] name = "bee"` in `Cargo.lock` (zero lockfile diff needed): `rig-core 0.40.0` (includes `anthropic`, OpenAI `ResponsesCompletionModel`, `gemini`, `Reasoning` + signatures, `Image`, and PDF `Document`), `reqwest 0.13.5`, `time` (`parsing`), `ratatui 0.30.2`, `tui-markdown 0.3.12`, `unicode-width`, `unicode-truncate`, `ripgrep-api 0.2.0`.
   - Already in `Cargo.lock` transitively (`ignore 0.4.30`, `globset 0.4.19`, `base64`): promoting any of these to direct `[dependencies]` in `Cargo.toml` requires only `cargo update --workspace` (metadata-only, `0 B` in `target/`).
4. **Off-box compile & test verification**: Each wave pushes a branch (or runs on a remote build host) so GitHub Actions runs all 5 required jobs (`fmt`, `clippy`, `test`, `durable`, `enforce-check`), with kernel-plane changes gated on the remote KubeVirt VM (`ac-matrix-vm` via `test/vm/matrix.sh`). Worktree checkouts without `target/` cost ~15 MiB each and are pruned immediately on merge.

---

## 2. Reconciled Audit vs. Existing `.scratch/` Trackers

Before spawning implementation agents, our read-only audit verified what **already landed** by `d2ad599` vs. what remains open — avoiding wasted subagent work and catching several latent bugs:

### Already Fixed on `HEAD` (Do Not Re-Implement)
- **`VULN-FINDINGS-current.md` `F-001` & `F-002`**: Transactional BPF map reload (`crates/userspace/src/reload.rs:1-175`) and bounded `AuditDemux` (`crates/userspace/src/audit_demux.rs:13-29`, plus `bee` now routes synchronously via **Supervisor** in `src/supervisor.rs:227`) are **done**.
- **`.scratch/repl-visibility/` issues `01`, `02`, `03`, `05`, `06`**: Exchange outcome footers in both front-ends (`#52`), `terminate!` error reporting (`#52`), empty/reasoning-only reply notices (`#52`), `120s` stream idle timeout (`#71`), Esc/Ctrl-C turn cancellation, and TUI kernel denial alert lines (`#71`) are **done**.
- **`.scratch/repl-look-and-feel/` issue `01`**: Per-tool one-line summaries (`src/repl/summary.rs`, `#54`) landed, missing only `edit_file` / `ensure_line` / `glob` arms.
- **Inode-pinned executables (`017`)**: Implemented in `crates/ebpf/src/main.rs:294-300`; only `README.md:339-343` is stale.

### Critical Latent Bugs & Traps Discovered by the Audit
1. **Preamble drift across entry points (`src/app/repl.rs:347`, `src/app/acp.rs:223`)**: `episode.rs` uses `session.system_prompt` from the **Session builder**, whereas `repl`, `tui`, and `acp` re-derive from `ReplConfig.system_prompt` — bypassing any **Session builder** system-prompt enrichment.
2. **OpenAI cached & reasoning token double-counting (`src/provider/rig_model.rs:450`)**: Rig maps OpenAI `prompt_tokens` (inclusive of `cached_tokens`) to `input_tokens` and `completion_tokens` (inclusive of `reasoning_tokens`) to `output_tokens`, while `pricing::cost` and `context::budget::recalibrate` treat them as Anthropic-style exclusive remainders.
3. **Dropped thinking signatures break multi-turn Anthropic tool loops (`src/provider/rig_model.rs:173, 428`)**: `StreamedAssistantContent::Reasoning` and `AssistantContent::Reasoning` are dropped from `Turn` and `Message::Assistant`, losing cryptographic `signature` / `redacted_thinking` blocks across tool-use turns.
4. **Stdio MCP servers break dynamic grants under `enforce` (`src/session/mod.rs:395`, `src/sandbox.rs:406`)**: Spawned into `tool_scope`, a stdio MCP server keeps `cgroup.events` at `populated 1` for the whole session, causing `EnforcedSandbox::reload` to **always fail** when widening/narrowing capabilities, while MCP grandchild processes leak unattributed audit events.
5. **TUI `last_tool_call` single-slot overwrite (`src/tui/app.rs:140`)**: `Option<(String, Value)>` overwrites earlier calls whenever multiple tool calls start before results land.
6. **Kernel `ebpf::match_subtree` trailing-slash / `"/"` bug (`TRIAGE f009`, `crates/ebpf/src/main.rs:507-524`)**: Unlike `bee_common::matcher::subtree_match`, the eBPF matcher checks `buf[len] == b'/'` without normalizing `"/"` or trailing slashes, silently missing descendants on `"/"` or `"/dir/"`.
7. **Remote MCP redirect SSRF (`TRIAGE f049`, `src/mcp/bridge.rs:436-480`)**: `McpPolicy::allow_url` only checks the initial URL; `reqwest`'s default redirect policy follows 302s to arbitrary hosts without re-validating `McpPolicy`.
8. **`tests/session_parity.rs:101-127` invariant**: Asserts that `Interactive` and `Autonomous` sessions built from the same `SessionSpec` produce identical `SessionSnapshot`s (including **Tool surface** schemas) modulo **Operator** kind and timeout.

---

## 3. Shared-File Hotspots & Why Wave 0 Exists

Naive parallelization across these features collides immediately on five central files:
- `src/tools.rs` (`Tool` trait, `ToolDeps`, `DEFAULT_TOOLS`, `build()`)
- `src/provider.rs` (`Message`, `Turn`, `ToolCall`, `Usage`)
- `src/session/{mod,spec}.rs` (`SessionSpec`, `build_from`)
- `src/app/config/{mod,file}.rs` (`FileConfig`, `user_only_sections`, `EffectiveConfig`)
- `src/repl.rs` & `src/tui/{mod,app}.rs` (`ReplOutput`, `run_exchange`, `run_repl`, `App`)

**Solution**: Land a tiny **Wave 0 (Lead Seam Commit, ~120 LOC)** that defines the shared trait/struct hooks upfront with default/empty serde behaviors, unlocking **6 completely file-disjoint subagents in Wave 1** and **6 file-disjoint subagents in Wave 2**.

```mermaid
flowchart TD
    W0["Wave 0: Shared Seam Prep (~120 LOC, single lead commit)<br/>provider types · Tool::call_streaming · ToolDeps.operator · built.system_prompt fix · Cargo.toml flags"]
    W0 --> W1A["1A: Guidance & Preamble<br/>AGENTS.md / CLAUDE.md"]
    W0 --> W1B["1B: Scoped File Ops<br/>glob + edit_file diffs"]
    W0 --> W1C["1C: Provider & Reasoning<br/>thinking sigs + OpenAI/Gemini + UsageShape"]
    W0 --> W1D["1D: Credit Pacing & Pricing<br/>pricing.rs + bee credits + fetchers"]
    W0 --> W1E["1E: Subagents & Durable Fixes<br/>per-agent models + worktrees + Monty/finish"]
    W0 --> W1F["1F: MCP Security & Resources<br/>per-MCP scopes + f049 redirects + resources"]

    W1A & W1B & W1C & W1D & W1E & W1F --> W2A["2A: Parallel Read-Only Tools<br/>+ REPL task fan-out + live bash tail"]
    W1A & W1B & W1C & W1D & W1E & W1F --> W2B["2B: REPL/TUI Parity & Markdown<br/>slash router + --save + tables + call cards"]
    W1A & W1B & W1C & W1D & W1E & W1F --> W2C["2C: Operator ask_user<br/>REPL + TUI QuestionModal + ACP"]
    W1A & W1B & W1C & W1D & W1E & W1F --> W2D["2D: Multimodal & Context Budget<br/>image/PDF read_file + ACP + token math"]
    W1A & W1B & W1C & W1D & W1E & W1F --> W2E["2E: Session Continuity & Hooks<br/>--resume / --fork / /undo + ACP load_session + hooks"]
    W1A & W1B & W1C & W1D & W1E & W1F --> W2F["2F: Scoped web_fetch & symbols<br/>fetch-worker + egress ProxyScope + tree-sitter symbols"]

    W2A & W2B & W2C & W2D & W2E & W2F --> W3A["3A: BPF-LSM Complete Mediation<br/>path_* + socket_sendmsg + segment globs + f009"]
    W2A & W2B & W2C & W2D & W2E & W2F --> W3B["3B: Cgroup v2 Limits & Map Teardown<br/>pids/memory/cpu.max + f033/f043/f045"]
    W2A & W2B & W2C & W2D & W2E & W2F --> W3C["3C: Unprivileged Landlock + Seatbelt<br/>--sandbox=landlock|seatbelt + seccomp"]
```

---

## 4. Detailed Wave & Subagent Breakdown

### Wave 0 — Shared Seam Prep (Size XS, Coordinator Only)
Touches shared trait/struct definitions once so Wave 1 agents never edit the same files:
- **`Cargo.toml` (+ `cargo update -w`)**: Promote `reqwest` (non-optional) and `time/parsing`; add `ignore = "0.4"` and `globset = "0.4"` (already in `Cargo.lock`); declare optional feature flags `fetch` and `consult`.
- **`src/provider.rs`**: Add `ReasoningBlock`, `MediaKind`, and `Attachment` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`) on `Message::User`, `Message::Assistant`, `Message::ToolResult`, and `Turn`.
- **`src/tools.rs`**: Add `pub operator: Option<Operator>` on `ToolDeps`, `pub attachments: Vec<Attachment>` + `pub diff: Option<String>` (display-only, `skip_serializing_if`) on `ToolResult`, `ToolOutputSink` + defaulted `Tool::call_streaming`, and `Tool::is_parallel_safe(&self) -> bool { false }`.
- **`src/repl.rs` & `src/app/{repl,acp}.rs`**: Pass `built.system_prompt` into `ReplConfig` (fixing the **Session builder** **Preamble** bug); add defaulted `ReplOutput::tool_output` and `ActivityId`/`ActivityKind` hooks; flip `App.last_tool_call` in `src/tui/app.rs:140` to `VecDeque`.
- **`src/context/config.rs:76`**: Flip `compaction` default to `true` (keeping `[context]` overridable per scenario/config; verified safe with `durable-sessions`, which checks `ContextConfig == Default::default()` before resolution).

---

### Wave 1 — Six Parallel Subagents (100% File-Disjoint)

| Subagent | Scope & Key Deliverables | Exclusive Owned Files | Size |
|---|---|---|---|
| **Agent 1A: Guidance & Preamble** | Load trusted `~/.config/bee/AGENTS.md` directly into `Conversation.system`; read untrusted `<workdir>/AGENTS.md` (fallback `CLAUDE.md`) **inside `tool_scope` via `bee file-worker`** after sandbox creation (`32 KiB` cap) and wrap in a **session-fixed nonced `<untrusted-repo-guidance>` block** (`025 R10` cache-safe, survives `/clear`). Gate via `SessionSpec.project_guidance` (on for `repl`/`acp`/`run --task`, off by default for `Scenario` TOMLs to preserve benchmarks). | `src/guidance.rs` *(new)*, `src/provider/framing.rs`, `src/session/spec.rs`, `src/session/mod.rs` (step 9.5) | **S/M** |
| **Agent 1B: Scoped `glob` & `edit_file` Diffs** | Add `FileRequest::Glob` in `bee file-worker` using `ignore::WalkBuilder` + `globset` (in-scope `file_open` mediation, `0`=ok / `1`=bad glob / `2`=root `EACCES` for reactive escalation, `RetrySafe` durable contract). Compute bounded unified diffs (`+a −r` + 3-line context hunks) inside `file-worker` on `edit_file` / `write_file` overwrite without host-side re-reads (`.scratch/repl-look-and-feel` `01` + `07`). | `src/fileops.rs`, `src/tools/files.rs`, `src/repl/summary.rs` | **M** |
| **Agent 1C: Provider, Reasoning & `UsageShape`** | Preserve `ReasoningBlock` + `signature` / `redacted` in `map_rig_stream` and `to_turn`, reconstructing `AssistantContent::Reasoning` before `Text`/`ToolCall` on matching providers. Add `ProviderType::OpenAi` (Responses API `/v1/responses`) and `ProviderType::Gemini` from `rig-core` 0.40; generalize `thinking` & `effort` (`reasoning.effort`, `reasoning_effort`, `thinkingConfig`). Fix OpenAI/Gemini `UsageShape::Inclusive` cached-input & reasoning-output double-counting (`.scratch/credit-pacing` `01a`). | `src/config.rs`, `src/provider/rig_model.rs`, `src/provider/limits.rs`, `src/provider/mock_model.rs`, `src/context/summary.rs`, `tests/support/fixtures.rs` | **M** |
| **Agent 1D: Credit Pacing & Pricing** | Implement `.scratch/credit-pacing` `01b`–`05a`: update `PRICING_VERSION` with Claude 5, OpenAI (`gpt-5*`, `o3*`, `o4-mini*`), and Gemini rates + historical `events.jsonl` re-pricing and cache-health report (`>5m` TTL gap & `<50%` hit diagnostics). Add operator-only `[credits]` in `user_only_sections()`, `bee credits` CLI, cached Anthropic/OpenAI org cost fetchers, spend-down advisor, and `DEFAULT_KEY_VARS` admin-key scrubbing. | `src/credits/*` *(new)*, `src/app/credits.rs` *(new)*, `src/metrics.rs`, `src/metrics/pricing.rs`, `src/metrics/report.rs`, `src/app/metrics.rs`, `src/app/config/{file,mod}.rs`, `src/app/mod.rs`, `src/main.rs` | **M** |
| **Agent 1E: Subagent Models, Worktrees & Durable Fixes** | Add operator-only `[providers.<alias>]` profiles + `model: <alias>` and `isolation: worktree` on `kind: agent` `SKILL.md` (`SystemResolver::with_root(&wt_path)` so `:project_root = write` confines writes to `<wt_path>` while keeping `<parent>/.git` read-only and `.bee` denied!). Close durable-driver `finish` support and `.scratch/023-codemode-followups` `08` Monty checkpoint diagnostic. | `crates/userspace/src/resolve.rs`, `src/skills.rs`, `src/delegate.rs`, `src/python.rs`, `src/session/driver/{codemode,execution,presentation,types}.rs`, `src/app/durable.rs` | **M/L** |
| **Agent 1F: MCP Child Scopes, Redirect Fix & Resources** | Fix `TRIAGE f049` (custom `reqwest::redirect::Policy` re-validating `McpPolicy::allow_url` on every hop and blocking credentialed cross-origin redirects). Spawn each stdio MCP server into its own flat child scope `{tool_scope}-mcp-{name}` on **Supervisor** — unblocking `EnforcedSandbox::reload` (`populated 0` on `tool_scope`) and attributing all MCP grandchildren! Expose MCP resources via `mcp__{server}__list_resources` / `read_resource` `Tool` proxies (`<untrusted-data>` framed). | `src/mcp/{bridge,transport,proxy,config}.rs`, `src/sandbox.rs` (MCP scope helper & `DEFAULT_KEY_VARS`) | **M** |

---

### Wave 2 — Six Parallel Subagents (Depends on Wave 1 Seams, File-Disjoint)

| Subagent | Scope & Key Deliverables | Exclusive Owned Files | Size |
|---|---|---|---|
| **Agent 2A: Parallel Tools & Live `bash` Streaming** | Generalize `023`'s `executor_cgroup_id` slot batching to standard loops (`episode.rs` + `repl.rs`): run consecutive `is_parallel_safe()` read-only tools concurrently (`MAX_PARALLEL_TOOLS = 8`), drain once on parent, demux audit by `executor_cgroup_id`, and run sequential reactive escalation/retry if needed. Add `task` fan-out to `repl.rs`. Wire throttled live stdout/stderr tail in `exec::drain` → `ReplOutput::tool_output` + activity tracker (`.scratch/repl-visibility` `04`). | `src/call.rs`, `src/tools/exec.rs`, `src/tools/bash.rs`, `src/episode.rs`, `src/acp/output.rs` | **M/L** |
| **Agent 2B: REPL/TUI Parity, Call Cards & Shared Markdown** | Close `.scratch/repl-visibility` `07` and `.scratch/repl-look-and-feel` `02`, `04`, `05`, `06`, `08`: extract shared slash-command router (`/help`, `/tools`, `/policy`, `/skills`, `/skill`, `/audit`, `/save`, `/clear`, `/retry`, `/credits`, `/show`, `/verbose`, `/quit`) for both inline REPL and TUI; return `ReplSession` from `tui::run` so `--save --tui` works; session-lifetime `Operator` sink in TUI; compact call cards + `/show <n>`; move `tui-markdown` to shared renderer with cell-wrapping tables and block-buffered streaming markdown. | `src/render/markdown.rs` *(new)*, `src/tui/{mod,app,view,markdown,chat,input}.rs`, `src/repl/{terminal,presentation}.rs` | **L** |
| **Agent 2C: Structured `ask_user` & `consult`** | Add `ask_user` via a dedicated `Operator` question channel (kept separate from `ConsentLog` and respecting `tests/session_parity.rs`): `Autonomous` immediately returns actionable `Unavailable`; `Interactive` routes through inline single-reader prompt, TUI `QuestionModal`, and ACP `RequestPermissionRequest` choice cards. Optional `--features consult` (`consult` tool + `/consult` with `!`-pinned `codex`/`claude`, per-call consent, `<untrusted-data>` framing per `.scratch/repl-visibility` `08`). | `src/operator.rs`, `src/tools/ask_user.rs` *(new)*, `src/tools/consult.rs` *(new)*, `src/repl/consent_input.rs`, `src/tui/question.rs` *(new)* | **M** |
| **Agent 2D: Multimodal Inputs & Context Budget Math** | Detect PNG/JPEG/GIF/WebP/PDF magic bytes in `bee file-worker` (`MAX_MEDIA_BYTES = 5 MiB`, higher `run_child` pipe cap for `ReadFile`), populate `ToolResult.attachments` (`Provenance::Child`), enable `PromptCapabilities.image(true)` + PDF blobs in `bee acp`, and implement separate vision/PDF token estimation (`(w*h)/750` / `2200/page`) in `context::budget` so base64 bytes never corrupt text `ratio` calibration or skip **Middle region** **Elision**. | `src/context/{budget,compact,mod}.rs`, `tests/context_compaction.rs` (+ small media parser hook in `src/tools/files.rs`) | **M** |
| **Agent 2E: Session Continuity (`--resume`/`--fork`/`/undo`), ACP `load_session` & Hooks** | Persist standard session records under `$XDG_STATE_HOME/bee/sessions/<id>.json` (outside `:project_root`; **never** persisting policy grants — always re-validated against current **Effective configuration**). Add `--resume`, `--fork`, `/undo` (exchange checkpoints), `bee acp` `load_session(true)` + opt-in `[acp] client_mcp_remote`, and configurable lifecycle hooks (narrowing-only `[[hooks.deny]]` in project/user config; subprocess `[[hooks.commands]]` strictly in `user_only_sections()`). | `src/session/history.rs` *(new)*, `src/hooks.rs`, `src/repl.rs` (outer loop/meta), `src/app/repl.rs`, `src/acp/{mod,agent}.rs`, `src/app/acp.rs` | **L** |
| **Agent 2F: Scoped `web_fetch` & Native `symbols`** | Add `bee fetch-worker` (`--features fetch`, GET-only, blocks loopback/RFC1918/link-local unless in policy, per-hop host check, HTML→text cleaning, `Provenance::Remote`) + allow `egress`-only `[policy.http]` activation in `bee-core` so coding policies get hostname-resolved **Proxy scope** egress without enabling offensive `http_*` tools. Add read-only `symbols` **Native tool** (`file_outline`, `find_symbol` over compiled-in `tree-sitter` grammars inside `astgrep-worker`). | `src/fetch.rs` *(new)*, `src/tools/fetch.rs` *(new)*, `src/astgrep.rs`, `src/tools/astgrep.rs`, `crates/core/src/policy.rs` (`is_active` / egress helper) | **M** |

---

### Wave 3 — Kernel Enforcement, Resource Limits & Unprivileged Backends (File-Disjoint)

Kept in a dedicated wave because Wave 3A/3B require `enforce-check` (nightly + `bpf-linker` in CI) and live KubeVirt VM validation (`test/vm/matrix.sh`):

| Subagent | Scope & Key Deliverables | Exclusive Owned Files | Size |
|---|---|---|---|
| **Agent 3A: BPF-LSM Complete Mediation & Globs** | Attach sleepable `path_unlink`, `path_rmdir`, `path_mkdir`, `path_mknod`, `path_symlink`, `path_rename` (both dirs), `path_link` (both `old_dentry` hard-link aliasing and `new_dir`!), `path_truncate`, `file_truncate`, `path_chmod`, `path_chown`, plus `socket_sendmsg` (`msg_name != NULL` unconnected UDP/QUIC mediation, `f003`). Fix `f009` (`"/"` and trailing-slash `match_subtree`). Add `FS_KIND_SEGMENT` (`**/name`) & bounded-star globs via `#[inline(never)]` / `bpf_loop` within the 1M-insn verifier cap; fix stale `README.md:339`; update `test/vm/cases.txt` + `remote-matrix.sh`. | `crates/ebpf/src/main.rs`, `crates/common/src/{lib,layout,matcher}.rs`, `crates/userspace/src/{kbtf,loader,plan}.rs`, `crates/core/src/audit.rs`, `src/grants/escalate.rs`, `README.md`, `test/vm/*` | **L** |
| **Agent 3B: Cgroup v2 Limits, Policy Strictness & Map Cleanup** | Add `[policy.limits]` (`pids_max`, `memory_max`, `cpu_max`) with attenuation inheritance (`child <= parent`), enabling `+pids +memory +cpu` **only** on `/sys/fs/cgroup/bee/cgroup.subtree_control` (avoiding cgroup v2 internal-process `EBUSY` on `<scope>/call-<N>`!). Add `#[serde(deny_unknown_fields)]` across policy structs (`f033`), reject relative `Prefix` paths (`f043`), and delete per-scope BPF map entries on confirmed teardown (`f045`). | `crates/core/src/{policy,attenuation,compiler}.rs`, `crates/userspace/src/{cgroup,lib,reload}.rs`, `src/supervisor.rs` | **M** |
| **Agent 3C: Unprivileged `Landlock` + `seccomp` & macOS `Seatbelt`** | Add explicit `--sandbox <ebpf\|landlock\|seatbelt\|host>` (zero silent downgrade; reported in `bee check` and transcripts). Implement `LandlockPlan` (`O_PATH` inode-verified exec allowlist, `seccomp` blocking `io_uring_setup` / UDP / `AF_UNIX`, and either `CLONE_NEWUSER\|CLONE_NEWNS` ro/tmpfs masks for `.git`/`.bee` carve-outs inside `:project_root = write` or fail-closed refusal when nested carve-outs cannot be enforced!). Target-gate Linux-isms in `bee-userspace` and add experimental macOS `SeatbeltPlan`. | `crates/userspace/src/{landlock,seccomp,seatbelt,spawn,hardening,detect}.rs`, `src/app/session.rs`, `src/session/parts.rs` | **L** |

---

## 5. Open Decisions Before Spawning Implementation Subagents

1. **Scope of first launch**: Run **Wave 0 + all 6 Wave-1 subagents** now, or prioritize a subset first (e.g., Coding Ergonomics + Provider/Reasoning + REPL/TUI before Kernel Wave 3)?
2. **Off-box build/test loop**: Should subagent branches be pushed to `origin` (draft PRs / `ci/*` branches) so GitHub Actions compiles and runs the `--locked` test + `enforce-check` suites, or do you have a remote dev/VM host you prefer us to sync/build on?
3. **Subagent harness**: Keep subagents on native `invoke_subagent` (`Workspace: "share"`), or route specific lanes via T3 `delegate_task` (`isolation: "worktree"`) onto other models/providers?

## Comments

- 2026-12-11 (audit against main `6312f8f`): Landed in code: Wave 0, 1B–1F, 2B, 2D, 2F, 3A–3C (VM and macOS runs not re-checked). Remaining: 1A project guidance is off for `bee run --task` (`src/episode.rs:1618`); 2A the TUI drops the live `bash` tail and has no `/jobs`; 2C no `/consult` command; 2E no remote client MCP for ACP, and config hooks are not wired into `bee run`.
