# The harness library

Drives an LLM agent through a multi-turn tool loop whose tools execute **inside a bee scope**,
producing an auditable episode transcript. Feature `002-llm-harness`, slice 1 (US1).

The multi-turn loop, tool execution, retry/backoff, output truncation, and per-tool-call audit
correlation all live here — not in [Rig](https://rig.rs/), which is confined behind the `Model`
provider seam. A kernel denial a tool hits shows up in the transcript as an `EACCES` result **and**
a `file_open` denial from the audit ring: the harness is orchestration; the LSM is the boundary
(Constitution III).

## Build modes

| Mode | Tools run as | Used for |
|------|--------------|----------|
| **default** | hardened, credential-stripped **host** processes (no kernel scope) | offline `MockModel` tests, live-provider smoke |
| **`--features enforce`** | children joined to a real bee scope cgroup; kernel denials drained into the transcript | the VM enforcement case |

The `enforce` feature is **opt-in** so the default workspace build stays free of the eBPF toolchain
(Constitution V / SC-005).

## Layout

- `provider` — the `Model` seam + value types; `MockModel` (offline), `RigModel` (Anthropic +
  configurable OpenAI-compatible, Gemini thought signatures, 1h prompt-cache TTL), and
  `FailoverModel` (multi-provider failover + durable quota parking).
- `tools` — scoped file/search/bash tools (plus background `job_*` jobs), `render`, `plan`,
  `status`, `harness_state`, `task` delegation, `codemode`, and opt-in security/HTTP/MCP tools.
- `sandbox` & `supervisor` — the `Host` / `Enforced` (eBPF-LSM, Landlock+seccomp, Seatbelt) seam
  and shared scope supervisor across episodes, batches, proxy scopes, and subagents.
- `episode` & `repl` — the bee-owned turn loops, progress-based circuit breaker (`breaker`),
  context budget / spillover / precomputed compaction (`context`), milestone plans (`plan`),
  shadow workspace snapshots (`snapshot`), living lessons (`lessons`), and durable SQLite driver (`session`).
- `workflow`, `trigger`, & `refine` — declarative multi-stage workflows, zero-LLM TypeScript (or legacy Monty) cron/event
  triggers, and the `$5`-capped offline refinement cycle.
- `tui` & `acp` — the full-screen ratatui front-end (`bee repl`) and Agent Client Protocol server (`bee acp`).
- `transcript` & `metrics` — `EpisodeTranscript`, head+tail truncation, step-class telemetry, and credit pacing.
- `scenario` / `config` — declarative TOML inputs (Constitution IV).

The commands that drive all of this — `bee run`, `bee repl`, `bee acp`, `bee workflow`, `bee trigger`,
`bee refine`, `bee harness`, `bee metrics`, `bee credits`, `bee findings`, `bee http`, `bee mcp` — live
in `src/app/`, reached only from `src/main.rs`. Library and application are one package because the
library has one consumer (ADR-0002).

## Quickstart

```bash
# Offline, deterministic (host — no kernel, no network)
cargo test

# Live provider smoke (host — network, no enforcement; skipped when absent)
cargo test --test core live_smoke:: -- --nocapture

# One episode via the CLI (mock provider — no key needed). `--host` is required on a build
# without enforcement: bee refuses to run unenforced unless you say so.
cargo run -- run --host \
  --scenario specs/002-llm-harness/examples/read-denied-ssh.toml \
  --provider specs/002-llm-harness/examples/mock-read-denied.toml
```

Enforcement assertions run on the BPF-LSM VM (`test/vm/README.md`) as the `episode-file-deny` /
`episode-allow` cases. See `specs/002-llm-harness/quickstart.md` for the full validation path.

## Credentials (FR-018)

Provider keys are named by env var (`api_key_env`), never embedded in config or the transcript.
Every tool child is spawned with the primary and all secondary/failover provider key vars stripped
from its environment, and the harness marks itself non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`) so a
same-uid child cannot read keys from `/proc/<harness-pid>/environ`.
