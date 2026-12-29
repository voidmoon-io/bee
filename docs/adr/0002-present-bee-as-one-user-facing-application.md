# Present Bee as one engine with several front ends

Bee installs one host executable, `bee`, housing one session engine — configuration resolution, policy compilation and attenuation, supervisor-managed enforcement, call lifecycle, and typed event/command streams — behind several front ends:

- `bee run` for headless harness and batch execution,
- `bee repl` for interactive terminal (TUI) sessions,
- `bee acp` for standard ACP v1 external clients, and
- `bee serve` for per-workspace local-IPC / stdio serving to the Rune desktop GUI and headless clients (see ADR-0004).

Diagnostics, policy validation, metrics, findings, MCP sign-in, and internal confined workers (`bee search-worker`, `bee proxy-worker`, `bee siem-worker`, `bee psychoscript-worker`, `bee fetch-worker`) remain subcommands of `bee` rather than separately installed user binaries. `bee-harness` and `bee-cli` form the application package, `bee-hardening` lives in `bee-userspace`, and `bee-core`, `bee-userspace`, `bee-common`, and `bee-ebpf` remain separate because their runtime, kernel, `no_std`, and BPF-target constraints provide real leverage. Narrow OS-specific privileged enforcement helpers (Windows WFP service, optional Linux BPF-LSM helper, macOS System Extension) remain separate from `bee` behind the `EnforcementBackend` seam rather than folding privilege into the application binary.
