# Foundational Data Engine (`bee-data`) & Virtual Bash Sandbox (`bashkit`)

Status: done (01–04 done)

## Why

Bee agents and deterministic harness layers constantly bridge unstructured text and structured data across multiple boundaries:

1. **Tool outputs vs Context budget:** Structured tools (`siem_query`, `gh_list`, `http_*`, `finding_*`, `search`, `glob`, MCP tools) emit large payloads that models often only need 2–3 fields from, while unstructured tools (real `bash`, Tier-2 subprocess plugins, external CLI outputs, raw log lines) emit plain text (`ToolResult.data = None`) that callers must scrape by hand.
2. **Script & workflow ergonomics:** `PsychoScript` (`codemode`, Tier-1 plugins, deterministic workflow stages, trigger probes) only has `JSON.parse` / `JSON.stringify` — parsing TOML, YAML, CSV, CLI tables, `logfmt`, unified diffs, or HTTP messages requires fragile hand-rolled string splitting.
3. **Locked-down & portable shell pipelines:** Real `bash` (`sh -c` in [src/tools/bash.rs](../../src/tools/bash.rs)) requires inode-pinned `exec.allow` grants for every external utility (`sh`, `grep`, `sed`, `awk`, `jq`, `find`) under eBPF-LSM enforcement, and runs host binaries directly under `Sandbox::Host`. Models are fluent in POSIX Bash pipelines, yet raw byte pipes struggle between text-oriented Unix tools and JSON-oriented Bee tools unless structured lifting and rendering are first-class.

Putting a pure **Lift -> Project -> Render** engine at the base of the workspace (`crates/data` / `bee-data`) solves the structured-data problem once for **every** layer (`tools::runtime`, `PsychoScript`, plugins, deterministic workflows, trigger probes, compaction summaries, and a `bashkit`-powered virtual Bash sandbox + code mode).

## What

1. **`crates/data` (`bee-data`)** — Pure, synchronous, zero-I/O, zero-`tokio` workspace crate:
   - **`lift`**: Parse formatted or unstructured text into canonical `serde_json::Value` under hard byte, row, and recursion limits:
     - Structured formats: `json`, `jsonl`, `yaml`, `toml`, `csv`, `tsv`, `dotenv` (plus extension-based `auto`).
     - Unstructured / semi-structured lifters: `table` (whitespace-, tab-, and pipe-aligned column detector), `kv` / `logfmt` (`key="val"` and `Key: Value` headers), `extract` (Nushell-style `{ip} [{ts}] "{method} {path}" {status:int}` templates compiled to linear-time `regex`, plus named-capture regex mode), `rg` (`path:line[:col]:text`), `diff` (unified diff files/hunks), `http` (raw HTTP request/response), `url`, `jwt` (untrusted base64url header/claims inspection), and `lines`.
   - **`project`**: Compile and evaluate `jaq` (`jq`-compatible) filters over `serde_json::Value` with deterministic context-clone step fuel, live recursion-depth bounds, output-item caps, and output-byte caps.
   - **`render`**: Format canonical `serde_json::Value` into `json`, `jsonl`, `yaml`, `toml`, `csv`, `tsv`, `dotenv`/`kv`, `lines`, `md` (GitHub-Flavored Markdown tables), and `table` (aligned plain-text columns), plus compact structural shape descriptors (`describe_shape`) for compaction elision stubs.
2. **Runtime & `PsychoScript` integration (`bee`)**:
   - Zero-ambient synchronous `data` namespace in `bee psychoscript-worker` (`data.from`, `data.extract`, `data.query`, `data.to`, `data.pipeline`, `data.describe`), advertised in the `codemode` `.d.ts` catalog (`codemode`, Tier-1 plugins, deterministic workflow stages, trigger probes).
   - First-class `data` tool / runtime lifting & projection helpers so direct model turns, real `bash` calls, and subprocess plugins can lift unstructured text into `ToolResult.data` and project/render bulky outputs before they consume the **Context budget**.
3. **Virtual Bash Sandbox (`bee bashkit-worker`)**:
   - Confined scope-joined worker subprocess running `bashkit` (`default-features = false`, `jq`) with zero external `exec.allow` binaries.
   - `NamespaceFs`: `/workspace` mounted read-only (scoped host reads mediated by kernel `file_open` policy; omitted in receipt-strict sessions when configured) + `/scratch` and `/tmp` mounted read-write (`InMemoryFs` with byte/file quotas, persisted across turns via `Bash::snapshot()`).
   - Custom builtins `from`, `extract`, and `to` backed directly by `bee-data` so Bash pipelines behave identically to `PsychoScript` `data.*` and runtime projections.
4. **Bash Code Mode (`HostCall` bridge over Bee's Tool surface)**:
   - Register every `EffectClass::codemode_eligible` tool on the session's **Tool surface** as a virtual Bash builtin inside `bee bashkit-worker` (`--flag val` schema coercion, `--json '{...}'`, `--json -` stdin/heredoc, JSON output by default with `-r`/`--raw` for `.text`), plus `bee_batch` for `1..=4` concurrent `ParallelSlot` calls.
   - Stream `ExecutionEvent::HostCall` frames over worker stdio back to the harness, dispatching every inner call through Bee's **Call lifecycle** / `ToolRegistry` (preserving `Scope`, `MAX_CALLS`, receipts, `IdempotencyCache`, untrusted `Provenance` tainting, and operator escalation).

## Decisions

- **`bee-data` has zero ambient authority by Cargo manifest.** No `tokio`, no `reqwest`, no `rusqlite`, no `std::fs` file APIs, and `bee-core` / `bee-common` never depend on `bee-data` (preserving [tests/core_deps_guard.rs](../../tests/core_deps_guard.rs)).
- **`serde_json::Value` is the canonical intermediate representation.** Every lifter produces `Value`, `jaq` transforms `Value -> Value`, and every renderer consumes `Value`, eliminating O(N²) pairwise converters.
- **Deterministic fuel & size caps on every path.** Untrusted inputs and model-authored `extract` / `jq` expressions cannot trigger catastrophic regex backtracking (linear-time `regex` crate only), YAML alias bombs (`serde_yaml_ng`), unbounded recursion (`MeteredData` context limit + value depth cap), or OOM allocations.
- **Virtual Bash runs in `bee bashkit-worker`, never in the harness process.** Keeps memory/CPU spikes and any scoped `/workspace` file opens inside the session's `Sandbox` cgroup scope with stripped credentials (`INHERITED_ENV_VARS`).
- **Avoid VFS split-brain by default.** `/workspace` in virtual Bash is read-only; persistent scratch work lives in `/scratch` and `/tmp`, while real repository mutations route explicitly through Bee's convergent file tools (`edit_file`, `write_file`, `ensure_line`).

## Slices

| # | Issue | Status |
| --- | --- | --- |
| 01 | [Create `crates/data` (`bee-data`): Lift, Project (`jaq`), and Render](issues/01-bee-data-crate.md) | done |
| 02 | [Wire `bee-data` into `PsychoScript` (`data.*`) and `tools::runtime` (`bash` parse / projection)](issues/02-runtime-and-psychoscript-data.md) | done |
| 03 | [Virtual Bash sandbox (`bee bashkit-worker`, `NamespaceFs`, snapshots, `from`/`extract`/`to`)](issues/03-bashkit-worker-sandbox.md) | done |
| 04 | [Bash code mode: `HostCall` Tool surface bridge, `bee_batch`, and plugin/workflow runtime](issues/04-bash-codemode-tool-bridge.md) | done |
