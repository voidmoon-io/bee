# Create `crates/data` (`bee-data`): Lift, Project (`jaq`), and Render

Status: done

Create workspace member `crates/data` (`package = "bee-data"`, pure synchronous Rust, `#![forbid(unsafe_code)]`, zero async/network/filesystem dependencies; `bee-core` and `bee-common` stay untouched).

## Scope

1. **Limits & errors (`DataLimits`, `DataError`):**
   - Configurable hard ceilings with safe defaults: `max_input_bytes` (4 MiB), `max_rows` (25_000), `max_depth` (64), `max_query_bytes` (16 KiB), `max_jq_steps` (250_000), `max_jq_live_contexts` (64), `max_output_items` (25_000), `max_output_bytes` (4 MiB).
   - Actionable typed errors (`LimitExceeded`, `InvalidFormat`, `Parse`, `Compile`, `Eval`, `Render`) with hints suitable for `ToolFailure`.
2. **`lift` (`LiftFormat`, `LiftOptions`, `lift`, `extract`):**
   - Structured: `json`, `jsonl`, `yaml`, `toml`, `csv`, `tsv` (with optional scalar type inference for int/float/bool/null), `dotenv`, `auto` (from path hint).
   - Unstructured / semi-structured:
     - `table`: whitespace-column, pipe-table (Markdown/ASCII), and tab-separated table detector (`skip_lines`, `has_header`).
     - `kv` / `logfmt` / `headers`: quoted `key="val"` logfmt lines and `Key: Value` header blocks.
     - `extract`: Nushell-style `{field}` / `{field:int|float|bool|json}` template compiler onto linear-time `regex`, plus named-capture `--regex` mode.
     - Domain lifters: `rg` (`path:line[:col]:text`), `diff` (unified diff file + hunk metadata), `http` (raw HTTP request or response via `httparse`), `url` (parsed components + query map via `url`), `jwt` (base64url header + claims inspection without signature trust), and `lines`.
3. **`project` (`query`, `query_first`):**
   - `jaq-core` 3.1 + `jaq-std` 3.0 + `jaq-json` 2.0 compiler & evaluator with custom `DataT` context-clone fuel + live-context depth metering (`catch_unwind` over deterministic budget marker) so non-emitting infinite loops (`def f: f; f` or `until(false; .)`) abort deterministically within `max_jq_steps`.
4. **`render` (`RenderFormat`, `render`, `describe_shape`):**
   - Formats: `json`, `json_pretty`, `jsonl`, `yaml`, `toml`, `csv`, `tsv`, `kv`/`dotenv`, `lines`, `md` (GFM Markdown table for arrays of objects/primitives or key-value objects, escaping `|` and newlines), and `table` (aligned plain-text table).
   - `describe_shape(&Value) -> String`: concise structural descriptor (e.g., `"array[142] of object{ip, method, path, status}"`) for context compaction elision and summaries.
5. **`pipeline` (`PipelineSpec`, `run_pipeline`):**
   - Composable `Lift -> optional Extract -> optional jq Query -> optional Render` single-call helper used across tools, scripts, and virtual Bash builtins.

## Done when

- `cargo test -p bee-data` passes unit tests covering every lifter, template/regex extractor, fuel-bounded `jaq` filter (including infinite-loop/recursion rejection), renderer, and `proptest` fuzzing over arbitrary strings/tables/templates.
- `tests/core_deps_guard.rs` and `tests/test_support_absent.rs` pass unchanged.
