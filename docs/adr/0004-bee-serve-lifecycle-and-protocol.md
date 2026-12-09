# `bee serve` lifecycle and protocol boundary

*Resolves [MOON-313](https://linear.app/voidmoon/issue/MOON-313/decide-bee-serve-lifecycle-spawn-per-workspace-or-shared-daemon). Governs M3 ([MOON-314](https://linear.app/voidmoon/issue/MOON-314/bee-serve-server-skeleton-over-the-local-ipc-transport)–[MOON-319](https://linear.app/voidmoon/issue/MOON-319/headless-client-test-suite-for-bee-serve-m3-exit-gate)).*

## Context

With cross-platform enforcement (M2) and the Rune desktop GUI (M4) on the roadmap, `bee` needs a server mode (`bee serve`) that front ends and headless test clients can drive. Three architectural choices must be settled before M3 begins:

1. **Process lifecycle:** spawn one `bee serve` per workspace, or run one shared local daemon across workspaces and front ends?
2. **Privileged helper boundary:** merge OS enforcement helpers into a daemon, or keep them separate behind `EnforcementBackend`?
3. **Wire protocol:** extend `bee acp` with custom `bee/*` methods, or define a dedicated `bee serve` protocol?

## Decisions

### 1. Spawn per workspace is the default lifecycle

Front ends such as the Rune desktop app launch `bee serve` as a **managed child process per workspace**.

- **Authority and blast-radius isolation.** Each workspace owns its own effective configuration, project policy ceiling, capability grants, finding ledger (`.bee/findings/`), exchange store (`.bee/http/`), and SIEM observation store (`.bee/siem/`). A per-workspace process cannot accidentally leak credentials, grants, or file descriptors across unrelated repositories.
- **Simple, zero-install lifecycle.** Closing a workspace terminates its `bee serve` child and triggers supervisor teardown of every child scope and worker. Unprivileged desktop users do not need to install, upgrade, or manage a background user service.
- **Transport modes (`MOON-314`).**
  - **stdio (default for GUI-spawned workspaces):** zero socket or pipe surface; lifecycle is bound directly to the parent's pipe EOF.
  - **Per-workspace local IPC (optional / headless tests):** an owner-only Unix domain socket (`0600` inside `$XDG_RUNTIME_DIR/bee/`, or `$TMPDIR/bee-<uid>`) on Linux/macOS or a current-user-only Named Pipe (`\\.\pipe\bee-<sid>-<workspace>`) on Windows. This satisfies `MOON-314` and `MOON-319` headless client tests and leaves room for optional local TUI attach to a running workspace without committing to a multi-workspace ambient daemon.
- **Cross-frontend session continuity.** Switching between `bee repl` and the Rune GUI relies on the existing on-disk session history (`sessions/<id>.json`) and `.bee/` stores rather than a shared resident daemon.

### 2. Privileged enforcement helpers stay separate from `bee serve`

Where an OS requires elevated privilege for kernel or network enforcement — the Windows WFP service (`MOON-310`), an optional Linux `systemd` socket helper for BPF-LSM (`MOON-311`), or a future macOS Endpoint Security / Network Extension (`MOON-324`) — that helper remains a **small, narrowly scoped, OS-specific privileged service** behind the `EnforcementBackend` trait (`MOON-295`).

It is **never** merged into `bee serve`. Keeping LLM transport, JSON parsing, tool orchestration, and UI streaming inside an unprivileged per-workspace `bee serve` process keeps the privileged TCB minimal and ensures an application-layer bug cannot directly hold kernel or firewall privileges.

### 3. Dedicated `bee serve` protocol alongside `bee acp`, sharing one typed stream

`bee serve` defines its own typed JSON-RPC / framed-message protocol rather than overloading `bee acp` with `bee/*` extension methods.

- **`bee acp` stays clean standard ACP v1.** External ACP clients (T3 Code, editors, third-party harnesses) connect to `bee acp` without depending on Bee-specific protocol extensions.
- **`bee serve` exposes Bee's full workbench natively.** `BackendCapabilities`, comb interception workbench (`MOON-316`), finding adjudication, policy/audit inspection (`MOON-317`), output payload browsing, scoped browser credentials (`MOON-318`), and visual panel updates are first-class typed operations rather than shoehorned into generic ACP chat updates.
- **One engine boundary, zero duplicated wiring.** `bee repl` (TUI), `bee acp`, and `bee serve` are thin adapters over the same typed, serializable event and command boundary (`MOON-303`: `SessionEvent`, `ConsentRequest`, `AuditEvent`, `ProxyEvent`, `FindingEvent`, `VisualUpdate`; `Prompt`, `Cancel`, `RespondConsent`, `AdjudicateFinding`, `CombAction`).

## Consequences

- `docs/adr/0002-present-bee-as-one-user-facing-application.md` is updated to describe `bee` as one host engine serving multiple front ends (`bee run`, `bee repl`, `bee acp`, `bee serve`).
- M3 (`MOON-314`–`MOON-319`) targets a per-workspace `bee serve` binary speaking the `MOON-303` event/command types over stdio and owner-only local IPC, with no background daemon installer or cross-workspace caller-auth layer required.
- If live multi-client attachment across workspaces is ever needed later, a thin coordinator can sit in front of per-workspace `bee serve` instances without changing the workspace isolation boundary or privileged helpers.
