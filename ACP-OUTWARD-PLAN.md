# Outward ACP Roadmap — Scoped Multi-Harness Delegation & Tool Exposure

> **Purpose**: Source specification for creating a Linear epic and scoped child tickets to evolve `bee`'s outward Agent Client Protocol (ACP) support (calling external harnesses such as Claude Code, Codex, and OpenCode as `bee` subagents).
> **Baseline**: `026-acp` (`src/acp/harness.rs`, `src/delegate.rs`, `specs/026-acp/contracts/harness-runtime.md`).

---

## 1. Context & Architectural Thesis

In an agentic system there are two distinct ways to run a subagent:

1. **In-harness subagent (`018-subagent-scopes`)**: `bee` owns the inference loop, context window, compaction, prompt, and first-class tool surface.
2. **External harness over ACP (`026-acp` outward)**: `bee` acts as a **confined control plane / meta-harness**, delegating the inner loop to a first-party harness (Claude Code, Codex, OpenCode) inside an eBPF-LSM child scope + per-subagent `comb` proxy scope.

Today, `026-acp` treats external harnesses as **one-shot, tool-less black boxes**: `src/acp/harness.rs` opens `session/new` with `mcpServers = []`, sends a single `session/prompt`, ignores the agent's `SKILL.md` body/tools/model, and tears the process down immediately after the turn ends.

### Why `bee` is uniquely suited for ACP + exposed tools

In generic control planes (e.g. `t3code`), exposing general-purpose tools to an ACP harness causes **tool collision**—injected MCP tools compete with the harness's own RL-tuned `Read`/`Edit`/`Bash` primitives and bloat its context window.

`bee` has a cleaner split:
- Let the foreign harness keep its native coding/shell tools (confined by the child kernel scope).
- Expose **`bee`'s domain and stateful tools** (`findings`, `http_*` interceptor exchanges, `siem_*`, `honeytoken`, `astgrep`, `gitlog`, `cvss`, `scanners`, `source`, `repro`, `task`) over a **scoped host MCP bridge**.

Those tools carry state and guarantees that live inside `bee` (the finding ledger, exchange store, verdict integrity, confined workers), so they **complement** rather than compete with the external harness's built-in tools—giving external models `bee`'s security and analysis surface while keeping the kernel scope as the real boundary.

---

## 2. Current Baseline & Gaps (`026-acp`)

What already ships:
- Child eBPF-LSM scope derived via `Policy::derive_harness` with `HARNESS_STORES` credential isolation (`src/delegate.rs:1262`).
- Per-subagent `comb` proxy scope with SNI-checked CONNECT tunneling and resolve-and-admit for CDN provider hosts (`specs/026-acp/research.md` R8–R9).
- Client capabilities locked down (`fs: false`, `terminal: false`) and permission requests auto-answered (`allow_once` ≫ `allow_always` ≫ `cancelled`) and recorded (`src/acp/harness.rs:202, 416`).
- Hardened spawn (`tool_command_as`), shared deadline + `session/cancel` grace period, and `cgroup.kill` teardown.

Key gaps to address:
1. **No tool exposure**: `NewSessionRequest::new(cwd)` sends `mcpServers = []`; `SKILL.md` `tools:` is rejected/warned on `runtime.acp` agents.
2. **Incomplete `SKILL.md` wiring**: `agent.body` (role instructions), `agent.model`, and `agent.account` are not wired into `delegate::harness`.
3. **One-shot lifecycle only**: Every delegation cold-starts the external harness (Node/Bun startup + lost prompt cache); no follow-up turns or session reuse.
4. **No turn/token/spend visibility**: ACP v1 leaves `turns_used`/`tokens_used` as `None`, so `[delegation] max_spend_usd` and `turn-limit` cannot bound external harnesses.
5. **Post-mortem audit only**: `sandbox.drain_audit(None)` runs only after `drive()` returns (`src/acp/harness.rs:274`), giving no live denial visibility or escalation path during long runs.
6. **Fragmented external-agent tooling**: `src/tools/consult.rs` maintains a separate hardcoded CLI wrapper for `codex`/`claude` alongside ACP.

---

## 3. Non-Negotiable Security & Architecture Invariants

Every ticket below MUST preserve these invariants:

1. **Never enable ACP client `fs/*` or `terminal/*`**: Client callbacks execute inside `bee`'s host process, outside the child kernel scope (R12).
2. **Strict 018 tool-surface attenuation**: An ACP agent may only be exposed tools listed in its `SKILL.md` `tools:` **and** held by the delegating parent session (`src/delegate.rs:449`). Project config can never widen this.
3. **Scope-preserving tool execution (Principle III)**: Any worker-backed tool exposed over the MCP bridge (`astgrep`, `scanners`, `search`, `gitlog`, etc.) MUST still exec its worker inside the **child's `Sandbox`** and run through `CallLifecycle`—never unconfined in `bee`'s host process. Stateful `bee`-owned tools (`findings`, `http_*`, `siem_*`) MUST attribute records to `CallOrigin::Harness(<agent>)` and enforce the child's derived policy.
4. **eBPF rule budget awareness**: The eBPF backend holds 8 filesystem rules per scope (4 used by `PROTECTED_DEFAULTS`). Prefer loopback-port / credential-authenticated transports over adding extra filesystem path rules wherever possible.
5. **Pure core & feature gating**: `bee-core` and `bee-common` stay runtime-free (`tests/core_deps_guard.rs`). Any MCP server dependencies (e.g., enabling `rmcp`'s `server` feature in `Cargo.toml`) remain feature-gated behind `acp`/`mcp` and out of minimal/headless default builds.

---

## 4. Proposed Linear Epic & Tickets

**Suggested Epic**: `Outward ACP v2: Scoped Tool Exposure, Multi-Turn Sessions & Governance`

---

### Ticket 1 (P1): Scoped MCP Tool Bridge for Outward ACP Harnesses

**Depends on**: None (foundational)

**Problem**
External ACP harnesses run with `mcpServers = []` (`src/acp/harness.rs:438`), so they cannot access `bee`'s finding ledger, intercepted HTTP exchanges, SIEM observations, structural search, scanners, or `task` delegation.

**Design**
- Lift the `tools` restriction for `runtime.acp` agent definitions (`specs/026-acp/contracts/harness-runtime.md` & `src/skills/`), validating `agent.tools ⊆ parent.registry` before creating any scope (matching 018 FR-012).
- Build a per-delegation **host MCP bridge** (gated on `acp` + `mcp`, using `rmcp` server support or a lightweight JSON-RPC MCP handler) bound to the child's attenuated `ToolRegistry`, child `Sandbox`, `CallLifecycle`, and `CallOrigin::Harness(agent)`.
- **Transport (two-tier for adapter compatibility)**:
  - **Core listener**: Per-delegation loopback Streamable-HTTP MCP listener on an ephemeral localhost port with a per-delegation bearer token (same pattern as `comb`'s proxy loopback credential—uses 0 filesystem rules and needs no `exec` allowlist entry).
  - **Stdio shim fallback** (if target ACP v1 adapters only accept `McpServer::Stdio`): A thin `bee mcp-bridge` subcommand passed in `NewSessionRequest.mcp_servers` that connects only to the authenticated loopback listener.
- Pass the configured server(s) in `NewSessionRequest.mcp_servers`.
- Record bridge tool invocations (arguments, status, duration, kernel denials) in `HarnessRecord` / `DelegationRecord`.
- Emit a clear warning/doc guidance discouraging exposing `bash`/`files` over the bridge when the harness already has native shell/file tools (avoid tool collision).

**Key Files**
- `Cargo.toml` (`rmcp` server feature gating)
- `src/acp/harness.rs` (`HarnessSpec`, `NewSessionRequest.mcp_servers`)
- `src/acp/mcp_bridge.rs` (new: scoped MCP server dispatching through child `CallLifecycle` + `Sandbox`)
- `src/delegate.rs` (`harness()` tool-surface validation & bridge lifecycle)
- `src/skills/` (allow `tools:` on `AgentRuntime::Acp`)
- `specs/026-acp/contracts/harness-runtime.md`

**Acceptance Criteria**
- [ ] An `AgentRuntime::Acp` definition listing `tools: [finding_record, astgrep_search]` fails before scope creation if the parent session does not hold those tools.
- [ ] A scripted `fake_harness` receives the MCP server in `session/new`, invokes a `bee` tool through it, and receives the tool result; worker-backed tools execute inside the child's kernel scope (verified via audit attribution / VM test).
- [ ] Attempting to invoke a tool not listed in `agent.tools` or calling the loopback listener without the per-delegation bearer token is rejected.
- [ ] Bridge listener and any shim processes are torn down deterministically with the child scope on completion, cancel, or deadline.

---

### Ticket 2 (P1): Honor Full `SKILL.md` Agent Contract on ACP Harnesses

**Depends on**: None (can run in parallel with Ticket 1)

**Problem**
`delegate::harness` (`src/delegate.rs:1262–1445`) currently drops `agent.body`, ignores `agent.model`, and skips `agent.account` isolation—causing `SKILL.md` agent definitions to behave inconsistently between native 018 subagents and ACP harnesses.

**Design**
- **Instructions (`agent.body`)**: When `agent.body` is non-empty, pass it cleanly to the ACP session—either as a clearly delimited operator-instruction block prepended to the first `session/prompt` (keeping `max_task_bytes` enforced strictly against `req.prompt` so the delegating model cannot smuggle instructions) or via an ACP system-prompt/instruction field if negotiated.
- **Model & mode selection**: After `session/new`, inspect advertised session config options / modes. If the agent definition specifies `model` (or a new optional `runtime.acp.mode`, e.g. `plan`/`code`), send `session/set_config_option` (matching `MODEL_CONFIG_ID` in `src/acp/mod.rs`) / `session/set_mode` before `session/prompt`. Fail loudly if an explicitly requested model/mode is rejected by the harness rather than silently running the wrong model.
- **Account isolation (`agent.account`)**: Apply the same `[accounts]` deny derivation to `harness()` / `derive_harness()` as native subagents (`src/delegate.rs:472`), failing cleanly if the derived policy exceeds the 8-rule eBPF filesystem budget.

**Key Files**
- `src/delegate.rs` (`harness()`)
- `src/acp/harness.rs` (`HarnessSpec`, `converse()`)
- `src/skills/` (`AgentRuntime::Acp` optional `mode`)
- `specs/026-acp/contracts/harness-runtime.md`

**Acceptance Criteria**
- [ ] Non-empty `SKILL.md` body is delivered to the ACP harness on turn 1 while `max_task_bytes` still validates only the caller's `req.prompt`.
- [ ] Requesting a configured `model` or `mode` sends `session/set_config_option` / `session/set_mode` and records the selected option in `HarnessRecord`; an unsupported requested value fails the delegation clearly.
- [ ] An ACP agent declaring `account: <name>` is denied other `[accounts]` paths in its derived kernel policy.

---

### Ticket 3 (P2): Multi-Turn & Reusable Scoped ACP Subagent Sessions

**Depends on**: Tickets 1 & 2

**Problem**
`src/acp/harness.rs` spawns, handshakes, runs one `session/prompt`, and destroys the child harness on every `task` call. Iterative workflows (e.g. code → scan/repro in `bee` → fix in external harness) pay repeated startup latency and lose the child's prompt cache and conversational state.

**Design**
- Introduce a **session-scoped child handle table** owned by the delegating session (torn down unconditionally on parent session end, cancel, or deadline).
- Extend `task` (or add a `resume` / `session_id` parameter) so the delegating model can send follow-up `session/prompt` turns to an existing live ACP child handle (or resume via ACP `session/load` when supported and configured).
- Keep the child's kernel scope, `comb` proxy scope, and MCP bridge alive across turns of that handle, draining audit/proxy events per turn so each delegation turn gets an accurate slice in the parent transcript.
- Enforce `max_concurrent` across active live handles and add an idle timeout + explicit close path so idle harnesses cannot leak scopes or processes.

**Key Files**
- `src/acp/harness.rs` (split `HarnessSession` handle from one-shot `run()`)
- `src/delegate.rs` & `src/tools/task.rs` (optional handle continuation + lifecycle cleanup)
- `src/transcript.rs` (per-turn `HarnessRecord` linkage)

**Acceptance Criteria**
- [ ] Parent can send >= 2 turns to the same ACP subagent handle without respawning the child process; the child retains conversation context across turns.
- [ ] Each turn attributes its own tool calls, audit events, and proxy events to that delegation call.
- [ ] Parent cancellation, deadline expiry, idle timeout, or session teardown reaps all live child scopes (`cgroup.kill` + `populated 0`).

---

### Ticket 4 (P2): ACP v2 Protocol Negotiation, Usage Accounting & Spend Caps

**Depends on**: None (independent protocol upgrade)

**Problem**
`src/acp/harness.rs` hardcodes `ProtocolVersion::V1` (`line 416`), which provides no token, turn, or cost telemetry (`specs/026-acp/research.md` R14). Consequently `turns_used`, `tokens_used`, `turn-limit`, and `[delegation] max_spend_usd` are unenforced on ACP subagents.

**Design**
- Upgrade / configure `agent-client-protocol` to negotiate ACP v2 capabilities (with automatic fallback to v1 when the downstream harness responds with v1), capturing:
  - Token usage & cost updates
  - Plan updates (`session/update` plan entries) surfaced to the progress sink
  - Richer tool-call diffs/locations
- Populate `DelegationRecord.turns_used` and `tokens_used` (and spend) whenever the harness reports them; keep `None` ("unreported") when running against a v1-only adapter.
- Enforce `[delegation] max_spend_usd` and `agent.turn_limit` reactively on incoming usage/turn notifications: when exceeded, send `session/cancel`, wait `CANCEL_GRACE`, tear down the scope, and return `CutShort` naming the cap breached.

**Key Files**
- `Cargo.toml` (`agent-client-protocol` version/features)
- `src/acp/mod.rs`, `src/acp/harness.rs` (version negotiation, update handlers, reactive cap enforcement)
- `src/transcript.rs` (`HarnessRecord` usage/plan fields)

**Acceptance Criteria**
- [ ] Outward client negotiates v2 against a v2-capable harness and falls back cleanly to v1 against a v1-only harness.
- [ ] Reported tokens/spend/turns populate `DelegationRecord` and trigger `session/cancel` + `CutShort` when `max_spend_usd` or `turn-limit` is exceeded.
- [ ] Plan updates stream to the delegating session's progress sink without cluttering the parent's final report.

---

### Ticket 5 (P2): Live Kernel Audit Streaming & Optional Escalation Path

**Depends on**: Ticket 1 (benefits from live MCP tool calls)

**Problem**
`src/acp/harness.rs:274` drains kernel audit events only *after* `drive()` completes. During long harness runs, operators have no live visibility into kernel denials, and interactive sessions have no way to widen a scope within the ceiling if the harness hits an expected boundary.

**Design**
- Drain `sandbox.drain_audit` periodically during `drive()` (e.g., on `ToolCallUpdate` completion and a short ticker) and emit compact denial lines to `spec.progress` (e.g., `[claude] denied: write /path/to/file`).
- Deduplicate drained events into the final `HarnessRun.audit`.
- **Optional opt-in escalation (Interactive operator only)**: When a denial falls within the session ceiling and the agent definition explicitly allows interactive escalation, surface a `ConsentAsk` naming the subagent (`026-acp` US2). Because `bee` cannot replay an external harness's internal syscall, document clearly that granting widens the child scope for the harness's subsequent retry rather than transparently retrying the failed call.

**Key Files**
- `src/acp/harness.rs` (`drive()`, progress emission)
- `src/delegate.rs` (optional escalation hook wiring)

**Acceptance Criteria**
- [ ] Kernel denials triggered by a running ACP harness appear in progress output before the turn finishes and are not duplicated in `HarnessRun.audit`.
- [ ] Autonomous sessions never prompt for escalation; requests beyond ceiling are never prompted.

---

### Ticket 6 (P3): Unify `consult` Under Read-Only ACP Profiles & Clarify Host Mode

**Depends on**: Tickets 1 & 2

**Problem**
`src/tools/consult.rs` implements a separate, hardcoded CLI runner for `codex` and `claude` with custom flag builders and output scraping, duplicating logic that ACP now standardizes. Meanwhile, developers testing locally without eBPF (`--host` mode) cannot exercise ACP subagent workflows at all (`src/delegate.rs:1288`).

**Design**
- Evaluate migrating `consult` (or adding an ACP-backed `consult` backend) to invoke read-only ACP agent definitions while keeping `consult`'s existing guardrails: explicit operator opt-in, per-call interactive consent (`Operator::consent`), `BEE_CONSULT_ACTIVE` recursion guard, and `Provenance::Remote` framing.
- Decide explicitly on `--host` / unscoped mode for ACP harnesses:
  - Default remains **refused** (preserving 026 FR-017: a foreign harness's own prompts are not a security boundary).
  - Optionally add an explicit operator-only `[acp] allow_unenforced_harness = true` (rejected in project config) for local macOS/non-BPF development, emitting the loud `UNENFORCED` warning in the report and transcript.

**Key Files**
- `src/tools/consult.rs`
- `src/delegate.rs`
- `src/app/config/`

**Acceptance Criteria**
- [ ] Clear decision recorded (ADR or spec update) on `consult` unification vs. deprecation.
- [ ] Any unscoped dev opt-in is strictly operator-config-only, off by default, and loudly marked `UNENFORCED`.

---

## 5. Recommended Phasing & Verification

| Phase | Tickets | Outcome |
| :--- | :--- | :--- |
| **Phase 1 — Core Capability** | Ticket 1, Ticket 2 | External ACP harnesses receive `bee`'s attenuated tools (findings, interceptor, SIEM, scanners), `SKILL.md` instructions, model/mode selection, and account isolation. |
| **Phase 2 — Ergonomics & Bounds** | Ticket 3, Ticket 4 | Multi-turn reusable ACP subagents + ACP v2 usage/cost visibility and spend/turn caps. |
| **Phase 3 — Observability & Cleanup** | Ticket 5, Ticket 6 | Live kernel-denial streaming/escalation and `consult` consolidation. |

### Verification Strategy
- **Host CI (`fake_harness.rs`)**: Extend `src/acp/fake_harness.rs` to act as an MCP client (calling tools exposed via `NewSessionRequest.mcp_servers`), honor `session/set_config_option`, support multi-turn prompts, and emit v2 usage/plan notifications.
- **VM Matrix (`test/vm/matrix.sh`)**: Verify under real eBPF-LSM + `comb` that:
  1. Worker-backed tools called over the MCP bridge execute inside the child's kernel scope (and denials attribute to the child scope, not the parent).
  2. Unauthorized loopback requests to the MCP bridge are rejected.
  3. Real adapters (`claude-agent-acp`, `codex-acp`, `opencode`) work end-to-end—explicitly closing the open risk in `specs/026-acp/research.md` around Codex behind `HTTPS_PROXY` and nested Landlock/bubblewrap sandboxing.
