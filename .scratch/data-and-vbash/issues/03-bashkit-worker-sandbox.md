# Virtual Bash sandbox (`bee bashkit-worker`, `NamespaceFs`, snapshots, `from`/`extract`/`to`)

Status: done

Add an opt-in Cargo feature (`vbash`, included in `full`, application package only) linking `bashkit` (`default-features = false`, `features = ["jq"]`) and introducing the confined `bee bashkit-worker` subcommand.

## Scope

1. **Worker boundary (`bee bashkit-worker`):**
   - Spawned through `Sandbox` (`run_worker` / hardened stdio child) so execution stays inside the session's kernel scope with `INHERITED_ENV_VARS` credential stripping and strict memory, command-count, loop-iteration, call-depth, output-byte, and timeout caps.
   - Disable `bashkit`'s ambient network client by default (network requests either refused or routed explicitly through Bee's Interceptor in a later HTTP transport hook).
2. **VFS layout (`NamespaceFs` + `InMemoryFs` + snapshots):**
   - `/scratch` and `/tmp`: writable `InMemoryFs` bounded by `FsLimits` (e.g. 32 MiB, 4_096 entries), serialized at call completion via `Bash::snapshot()` and restored via `Bash::from_snapshot()` on the next turn so variables, shell functions, `cwd`, and scratch artifacts persist across turns (and serialize cleanly in `durable-sessions`).
   - `/workspace`: optional read-only `RealFs` mount rooted at `sandbox.cwd()` inside the scope-joined worker (so kernel `file_open` policy mediates every read; omitted when receipt-strict evidence mode requires all source reads to flow through receipted tools). Writes to `/workspace` return `EROFS` with a hint naming `edit_file` / `write_file` / `ensure_line`.
3. **`bee-data` builtins inside `bashkit`:**
   - Register `from`, `extract`, and `to` custom `Builtin`s wrapping `bee-data` (`ctx.stdin` or VFS file paths resolved against `ctx.cwd` and `ctx.fs`), giving POSIX Bash pipelines full parity with `PsychoScript` `data.*`.

## Done when

- `bee bashkit-worker` executes multi-step pipelines (`rg`, `awk`, `jq`, `yq`, `from`, `extract`, `to`), enforces VFS quotas and read-only `/workspace`, persists `/scratch` + shell state across turns via v2 snapshots, and passes `core_deps_guard`.
