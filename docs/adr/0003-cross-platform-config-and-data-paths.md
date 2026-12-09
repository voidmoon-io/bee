# Cross-platform configuration, state, data, and cache paths

*Resolves [MOON-293](https://linear.app/voidmoon/issue/MOON-293/settle-config-and-data-path-conventions-for-macos-and-windows). Implemented in M1 by [MOON-300](https://linear.app/voidmoon/issue/MOON-300/os-layer-portable-terminal-probing-and-config-path-resolution).*

## Context

ADR-0001 amended user configuration to `~/.config/bee/config.toml` (honouring `XDG_CONFIG_HOME`) and kept runtime state under `$XDG_STATE_HOME/bee/` (`~/.local/state/bee/`). Those assumptions are Linux-centric: Windows has no `$HOME`/XDG convention, and macOS separates human-edited CLI configuration from application state and caches. Today path resolution is also duplicated across `src/app/config/`, `src/guidance.rs`, `src/metrics.rs`, `src/repl.rs`, `src/session/history.rs`, `src/mcp/oauth.rs`, `src/workflow/store.rs`, `src/credits/fetch.rs`, `src/telemetry/store.rs`, and `crates/comb-cli/`.

## Decision

Every OS follows one explicit mapping across five categories. **Project configuration and project-local artifacts** (`.bee/config.toml`, `.bee/findings/`, `.bee/http/`, `.bee/siem/`, `.bee/harness-state/`) remain `.bee/` relative to the repository working directory on all three OSes.

| Category | Examples | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- | :--- |
| **Config** *(operator-edited)* | `config.toml`, `provider.toml`, `providers/*.toml`, `AGENTS.md`, user skills | `$XDG_CONFIG_HOME/bee`<br>fallback `~/.config/bee` | `$XDG_CONFIG_HOME/bee` if set<br>fallback `~/.config/bee` | `%APPDATA%\bee`<br>(`FOLDERID_RoamingAppData`) |
| **State** *(machine-local durable)* | `metrics/events.jsonl`, `repl_history`, `sessions/*.json`, `workflows/`, `triggers/`, `telemetry/refusals.sqlite`, `mcp-auth/` *(until OS keychain)* | `$XDG_STATE_HOME/bee`<br>fallback `~/.local/state/bee` | `$XDG_STATE_HOME/bee` if set<br>fallback `~/Library/Application Support/bee/state` | `%LOCALAPPDATA%\bee\state`<br>(`FOLDERID_LocalAppData`) |
| **Data** *(durable assets)* | Local/downloaded model weights (`models/`), durable app assets | `$XDG_DATA_HOME/bee`<br>fallback `~/.local/share/bee` | `$XDG_DATA_HOME/bee` if set<br>fallback `~/Library/Application Support/bee/data` | `%LOCALAPPDATA%\bee\data` |
| **Cache** *(regenerable)* | `credits/*.json`, fetched catalog/metadata caches | `$XDG_CACHE_HOME/bee`<br>fallback `~/.cache/bee` | `$XDG_CACHE_HOME/bee` if set<br>fallback `~/Library/Caches/bee` | `%LOCALAPPDATA%\bee\cache` |
| **Runtime / IPC** *(ephemeral)* | Local IPC sockets/pipes, per-session lock/control files | `$XDG_RUNTIME_DIR/bee`<br>fallback `/tmp/bee-<uid>` (`0700`) | `$XDG_RUNTIME_DIR/bee` if set<br>fallback `$TMPDIR/bee-<uid>` (`0700`) | Named Pipes `\\.\pipe\bee-<sid>-*`; temp files under `%TEMP%\bee-<sid>` |

### Rationale

1. **macOS keeps `~/.config/bee` for Config.** Operator configuration is human-edited TOML and Markdown (`config.toml`, `provider.toml`, `AGENTS.md`) that developers manage with dotfiles. Keeping `~/.config/bee` (honouring `XDG_CONFIG_HOME`) matches Linux and avoids hiding hand-edited config inside `~/Library/Application Support/`. Meanwhile State, Data, and Cache use native macOS `~/Library/Application Support/bee/{state,data}` and `~/Library/Caches/bee` (unless the user explicitly sets `XDG_*` variables), so Time Machine / cache exclusion and macOS desktop hygiene work naturally.
2. **Windows separates Roaming (`%APPDATA%`) from Local (`%LOCALAPPDATA%`).** Hand-edited configuration lives in `%APPDATA%\bee\`, whereas machine-local logs, SQLite databases, session histories, model weights, and OAuth credentials live under `%LOCALAPPDATA%\bee\{state,data,cache}` so they never roam across machines or corrupt SQLite WAL files.
3. **Cache is distinct from State.** Regenerable caches (such as provider credit responses currently under `$XDG_STATE_HOME/bee/credits/`) move under the Cache root when M1 consolidates path resolution, keeping State strictly for non-regenerable user history, logs, and credentials.

### Security invariants

- **Outside `:project_root`.** User config, state, data, and cache directories are never resolved inside a repository tree.
- **Owner-only permissions.** Sensitive state directories (`sessions/`, `mcp-auth/`, `telemetry/`) and runtime directories must be created with `0700` directory / `0600` file modes on Unix and an explicit current-user-only DACL on Windows.
- **Fail closed on missing roots.** If the OS environment supplies neither an explicit override nor a valid user home/Known Folder, resolution returns `None` rather than falling back to a shared or current-working directory.

### Single owner in code (M1 handoff)

Path resolution must have **one owner**: a `bee_userspace::os::paths` module (implemented in M1 under `MOON-300`), exposing a pure resolver taking injected environment/platform inputs alongside the process-environment entry point. Every existing site that reads `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR`, or `HOME` directly migrates onto that module, and no other crate resolves user/state/data/cache/runtime paths independently.
