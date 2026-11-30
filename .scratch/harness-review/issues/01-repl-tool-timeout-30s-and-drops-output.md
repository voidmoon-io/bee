# REPL tool timeout is a hardcoded 30s and a timeout discards all output

Status: fixed-unverified (commit below; not compiled — verify at restart)
Severity: high (blocks real coding work from the REPL)

## Probe
```
bash: for i in $(seq 1 40); do echo tick $i; sleep 1; done
→ [tool error] tool timed out after 30s
```
30 lines had been printed (and streamed live to the TUI), yet the model receives none of them.
Also hit naturally: `find / -newermt …` and any non-trivial `cargo build` / `cargo test`.

## Observed
- `ReplConfig::tool_timeout_secs` defaults to 30 (`src/repl.rs:243`) and nothing in `src/app/`
  sets it — no config key, no CLI flag. (`ask_user`/`consult` get operator timeout + slack.)
- On timeout `run_call_with_sink` (`src/call.rs` ~L255) replaces the outcome with
  `stopped("tool timed out after 30s")`; the capture's head/tail is dropped.

## Expected
1. Configurable: `[repl] tool_timeout_secs` in config + `--tool-timeout` flag; sensible default
   for a coding harness (e.g. 120–600s).
2. Optional per-call `timeout_secs` argument on `bash` (bounded by a policy ceiling), so the
   model can ask for a long build explicitly.
3. On timeout, return what was captured (head + tail, as `run_shell_streaming` now keeps) followed
   by `[timed out after Ns — process tree killed]`, `is_error = true`.

## Notes
- Parallel batch path (`run_parallel_batch`) uses the same `PerCall` timeout; fix both.
- The process tree is cleaned up correctly on timeout (verified: no orphans).

## Comments
- Fix written source-only during the live session (no build allowed: rebuilding replaces the
  running binary). Branch `fix/truncation-and-input-wrap`.
  - `exec::capture_with` takes an optional `Deadline`: on expiry it SIGKILLs the process group,
    the drains reach EOF, and the head+tail captured so far is returned.
  - `exec::run_shell_streaming_with_timeout`: result ends `[timed out after Ns; process killed]`,
    `is_error = true` (not "killed by signal 9").
  - `bash` gains `timeout_secs` (default 120, clamp 1..=1800). `bash::outer_timeout` makes the
    REPL's (`repl.rs`) and durable driver's (`session/driver/execution.rs`) per-call limit
    outlast the command's own by 15s, so the output-keeping timeout always fires first.
  - `[session] tool_timeout_secs` configures the REPL's ordinary per-call limit (default 30,
    min 1), wired through `EffectiveConfig` → `ReplConfig`.
  - Tests: `tests/hardening.rs::a_shell_timeout_keeps_what_was_printed_and_kills_the_group`,
    `bash::tests::*`, `config::tests::the_session_tool_timeout_is_configurable_and_never_zero`.
- Not covered: `bash` *inside codemode scripts* (`session/driver/codemode.rs` script deadline
  still uses the plain `tool_timeout_ms`), so a codemode leaf can still be cut at 30s with no
  output. No `--tool-timeout` CLI flag yet.
- Verify at restart: `cargo test --test hardening a_shell_timeout`, `cargo test --lib bash::`,
  `cargo test --lib config::tests`, then live: `for i in $(seq 1 40); do echo tick $i; sleep 1; done`
  should now complete (default 120s), and with `timeout_secs: 5` return ticks 1–5 + the marker.
