# Wire `bee-data` into `PsychoScript` (`data.*`) and `tools::runtime` (`bash` parse / projection)

Status: done

Connect `bee-data` to Bee's script runtime and direct tool execution layer so existing sessions, plugins, deterministic workflow stages, and trigger probes immediately gain structured lifting, querying, and format translation.

## Scope

1. **`PsychoScript` `data` intrinsic namespace ([src/script/psychoscript.rs](../../../src/script/psychoscript.rs), [src/script/mod.rs](../../../src/script/mod.rs)):**
   - Expose synchronous zero-ambient `HostFunction`s on a global `data` namespace in `bee psychoscript-worker`:
     - `data.from(format, input, options?)` -> lifted JSON value
     - `data.extract(pattern, input, options?)` -> array of typed JSON records
     - `data.query(filter, value)` -> projected JSON value (single result unwrapped or array when `multiple: true` / stream)
     - `data.to(format, value)` -> rendered string
     - `data.pipeline(input, spec)` -> end-to-end lift + query + render
     - `data.describe(value)` -> concise structural summary string
   - Update `render_ts_catalog` in [src/script/mod.rs](../../../src/script/mod.rs) so `codemode` advertises compact TypeScript declarations for `declare const data: { ... }`.
2. **Structured lifting & projection on `bash` ([src/tools/bash.rs](../../../src/tools/bash.rs)):**
   - Add optional `parse` (`"json"`, `"jsonl"`, `"yaml"`, `"toml"`, `"csv"`, `"tsv"`, `"table"`, `"logfmt"`, `"kv"`, `"headers"`, `"rg"`, `"diff"`, `"http"`, `"url"`, `"jwt"`, `"lines"`, or `"extract:<template>"`), `query` (optional `jaq` expression), and `format` (optional `RenderFormat` for model-facing output) parameters on foreground `bash` calls.
   - When `parse` (or `query`/`format`) is supplied and the command exits 0, run `bee-data` over the captured stdout: attach the lifted/projected `Value` as `ToolResult.data` (so `codemode`, workflows, and triggers receive typed `.data` from real CLI runs!) and, when `query` or `format` is requested, render the projected result cleanly within `DEFAULT_OUTPUT_CAP` while preserving `[stderr]` and untrusted `Provenance`.

## Done when

- `PsychoScript` `codemode` scripts, Tier-1 plugins, workflow deterministic stages, and trigger probes can call `data.from` / `data.extract` / `data.query` / `data.to` without burning host suspensions.
- Foreground `bash` calls with `parse` / `query` / `format` populate `ToolResult.data` and project output cleanly, covered by unit and integration tests.
