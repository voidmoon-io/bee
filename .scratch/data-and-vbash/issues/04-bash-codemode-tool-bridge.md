# Bash code mode: `HostCall` Tool surface bridge, `bee_batch`, and plugin/workflow runtime

Status: done

Bridge Bee's **Tool surface** and **Call lifecycle** into `bee bashkit-worker` using `bashkit`'s `Bash::start_execution` / `ExecutionEvent::HostCall` API.

## Scope

1. **Tool surface -> Bash builtins:**
   - Register every `EffectClass::codemode_eligible` tool in `Scope` (consistent with [src/tools/codemode.rs](../../../src/tools/codemode.rs)) as an event-backed builtin inside `bee bashkit-worker`.
   - Argument parsing: schema-driven `--key value` coercion (strings, integers, numbers, booleans, JSON arrays/objects), plus `--json '<obj>'` and `--json -` (reading JSON arguments from `stdin` / heredocs for multiline edits and nested MCP payloads).
   - Output contract: emit canonical JSON (`ToolResult.data` when present, else `{ "ok": true, "text": ... }`, or full envelope with `--envelope`); `-r` / `--raw` emits `ToolResult.text` directly; failures write `ToolFailure` + hint to `stderr` and return exit code `1`.
   - `bee_batch` builtin: reads `1..=MAX_BATCH_CALLS` JSON `{ name, arguments }` lines from `stdin` and yields a batch RPC frame so parallel-safe reads run concurrently across `Sandbox::parallel_slot`s.
2. **Stdio RPC & Call lifecycle integration:**
   - Frame `WorkerEvent::{HostCall, HostBatch, Complete, Error}` on worker stdout and `HostReply` on worker stdin.
   - Route every inner tool call through Bee's real `ToolRegistry` / **Call lifecycle** (`Scope::allows`, shared `MAX_CALLS = 32` budget, receipts, `IdempotencyCache`, untrusted `Provenance` taint propagation, and operator escalation).
   - For `durable-sessions`, persist the updated `Bash::snapshot()` on completion; crash recovery mid-script replays deterministically from the prior turn's snapshot against journaled/idempotent inner tool calls.
3. **Tool surface & plugin/workflow wiring:**
   - Expose as `vbash` (and/or `language = "bash"` in `codemode` / `runtime = "bashkit"` in Tier-1 `tool.toml` plugins and deterministic workflow stages).

## Done when

- Multi-tool Bash pipelines (`glob | jq | search | to md`, multiline `edit_file --json - <<'EOF'`, `bee_batch` parallel reads, MCP calls) run end-to-end with receipts, provenance tainting, `MAX_CALLS` enforcement, and snapshot persistence across turns.
