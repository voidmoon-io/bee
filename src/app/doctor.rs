//! `bee doctor` — deterministic environment, config, sandbox, and runtime diagnostics with
//! optional single-turn LLM troubleshooting (`--ask`).
//!
//! Design principles:
//! - **Deterministic first, read-only always:** every check reuses Bee's real resolution paths
//!   (`bee_userspace::detect_all`, `app::config::resolve`, `app::session::resolve_enforcement`,
//!   `Policy::compile`, `bee::script::psychoscript::compile_check`) so `bee doctor` can never
//!   drift from `bee repl` / `bee run`.
//! - **Zero secret leakage:** credential checks test env-var *presence* only (`var_os`); secret
//!   values are never read, printed, serialized, or sent to `--ask`.
//! - **Optional single-turn LLM guidance (`--ask`):** sends the redacted JSON `DoctorReport`
//!   (plus an optional `--problem` symptom) in one tool-less completion turn for tailored
//!   remediation, falling back cleanly to the deterministic report if no provider is ready.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use bee::config::ProviderType;
use bee::provider::{Conversation, Model};
use bee::{model_from_config, ProviderConfig};
use bee_userspace::{BackendSupport, SandboxBackend, SystemResolver};
use clap::Args;
use serde::Serialize;

use crate::app::config::{self, EffectiveConfig, Flags, ResolveError};
use crate::app::session::{self, EX_SOFTWARE};

const CMD: &str = "bee doctor";
const DEFAULT_ASK_TIMEOUT_SECS: u64 = 45;

const DOCTOR_SYSTEM_PROMPT: &str = "\
You are `bee doctor`, a focused troubleshooting assistant for the Bee sandboxed coding-agent harness.
You are given a deterministic JSON diagnostic report collected from the user's local Bee binary,
OS sandbox probes, configuration layers, policy resolution, and provider credential checks
(secret values are never present — only boolean presence flags).

Respond concisely with:
1. Root cause(s), citing the exact check IDs from the report (e.g. `sandbox.enforcement`, `providers.credentials`).
2. The minimal concrete fix (exact `~/.config/bee/config.toml` snippet or `bee` CLI command).
3. One verification command (`bee doctor ...` or `bee repl ...`).

Rules:
- Base every claim strictly on the supplied JSON report; do not invent flags, config keys, or checks.
- Never suggest silently weakening enforcement; when recommending `--host` or `--sandbox landlock`, state the enforcement trade-off explicitly in one short phrase.
- Keep the answer direct and terminal-friendly (under ~25 lines).";

#[derive(Args, Debug, Clone, Default)]
pub struct DoctorArgs {
    /// Explicit configuration file to inspect (same precedence as `bee repl` / `bee run`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Simulate or check a specific policy TOML file.
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Simulate or check a ceiling policy TOML file.
    #[arg(long, value_name = "FILE")]
    pub ceiling_policy: Option<PathBuf>,
    /// Provider TOML path, or `[providers.<alias>]` name to use for `--ask`.
    #[arg(long, value_name = "FILE_OR_ALIAS")]
    pub provider: Option<String>,
    /// Simulate or check a specific sandbox backend (`ebpf`, `landlock`, `seatbelt`, `host`).
    #[arg(long, value_name = "BACKEND")]
    pub sandbox: Option<SandboxBackend>,
    /// Shorthand for `--sandbox host`.
    #[arg(long, conflicts_with = "policy")]
    pub host: bool,
    /// Emit the structured deterministic diagnostic report as JSON.
    #[arg(long)]
    pub json: bool,
    /// Send the deterministic report (secret-free) to a configured LLM for tailored troubleshooting guidance.
    #[arg(long, alias = "explain")]
    pub ask: bool,
    /// Optional symptom or error message to include when calling `--ask`.
    #[arg(long, value_name = "TEXT")]
    pub problem: Option<String>,
    /// Scrub the user's home directory path from output (recommended before sharing or `--ask`).
    #[arg(long)]
    pub redact: bool,
    /// Timeout in seconds for `--ask` LLM completion (default: 45).
    #[arg(long, default_value_t = DEFAULT_ASK_TIMEOUT_SECS)]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendReport {
    pub ebpf_supported: bool,
    pub ebpf_feature_compiled: bool,
    pub landlock_abi: Option<u32>,
    pub landlock_userns: bool,
    pub seccomp_filter: bool,
    pub seatbelt_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub parent_cgroup: String,
    pub parent_cgroup_writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigLayerInfo {
    pub origin: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub alias: String,
    pub provider: String,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    pub credential_present: bool,
    pub keyless: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorGuidance {
    pub model: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub executable: String,
    pub compiled_features: Vec<&'static str>,
    pub backends: BackendReport,
    pub config_layers: Vec<ConfigLayerInfo>,
    pub providers: Vec<ProviderStatus>,
    pub checks: Vec<DoctorCheck>,
    pub summary: DoctorSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance: Option<DoctorGuidance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance_error: Option<String>,
}

/// Entry point for `bee doctor`.
pub fn main(args: DoctorArgs) -> ExitCode {
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("{CMD}: cannot determine current directory: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };

    let (mut report, resolved) = collect_report(&cwd, &args);

    if args.redact {
        redact_report(&mut report);
    }

    if args.ask {
        match run_ask_guidance(&report, resolved.as_ref(), &args) {
            Ok(guidance) => report.guidance = Some(guidance),
            Err(err) => report.guidance_error = Some(err),
        }
    }

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(e) => {
                eprintln!("{CMD}: failed to serialize report: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
    } else {
        print!("{}", format_human_report(&report));
    }

    if report.summary.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Collect every deterministic diagnostic check (purely read-only, zero LLM calls).
pub fn collect_report(cwd: &Path, args: &DoctorArgs) -> (DoctorReport, Option<EffectiveConfig>) {
    let discovered = config::file::discover(cwd, args.config.as_deref());
    collect_report_from_layers(discovered, args)
}

/// Pure core of [`collect_report`] over pre-discovered config layers (isolated from host `~/.config`).
pub fn collect_report_from_layers(
    discovered: Result<Vec<config::file::Layer>, config::file::LoadError>,
    args: &DoctorArgs,
) -> (DoctorReport, Option<EffectiveConfig>) {
    let support = bee_userspace::detect_all();
    let features = compiled_features();
    let exe = bee::tools::exec::bee_executable();
    let mut checks = Vec::new();
    let mut config_layers = Vec::new();
    let mut providers = Vec::new();

    // 1. Binary & worker executable readiness.
    checks.push(check_executable(&exe));

    // 2. Embedded script runtimes (TypeScript PsychoScript primary, optional legacy Python).
    checks.push(check_psychoscript_runtime());
    checks.push(check_legacy_python_runtime());

    // 3. OS & kernel sandbox backends.
    checks.push(check_backends(&support));

    // 4. Config layer discovery.
    let loaded_layers = match discovered {
        Ok(layers) => {
            for layer in &layers {
                let origin = match layer.origin {
                    config::file::Origin::User => "user",
                    config::file::Origin::Project => "project",
                    config::file::Origin::Explicit => "explicit",
                };
                config_layers.push(ConfigLayerInfo {
                    origin: origin.to_string(),
                    path: layer.path.display().to_string(),
                });
            }
            if layers.is_empty() {
                checks.push(DoctorCheck {
                    id: "config.layers".into(),
                    category: "config".into(),
                    status: CheckStatus::Warn,
                    summary: "no configuration files found (user or project)".into(),
                    detail: bee::viz::theme::config_path()
                        .map(|p| format!("expected user config at {}", p.display())),
                    fix: Some(
                        "Run `bee init` to generate starter config, provider, and policy files in ~/.config/bee/, then re-run `bee doctor`."
                            .into(),
                    ),
                });
            } else {
                let desc = config_layers
                    .iter()
                    .map(|l| format!("{} ({})", l.origin, l.path))
                    .collect::<Vec<_>>()
                    .join(", ");
                checks.push(DoctorCheck {
                    id: "config.layers".into(),
                    category: "config".into(),
                    status: CheckStatus::Pass,
                    summary: format!("loaded {} config layer(s)", config_layers.len()),
                    detail: Some(desc),
                    fix: None,
                });
            }
            Some(layers)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "config.layers".into(),
                category: "config".into(),
                status: CheckStatus::Fail,
                summary: format!("configuration load error: {err}"),
                detail: None,
                fix: Some(
                    "Fix the TOML syntax or move operator-only sections ([provider], [sandbox], [policy] ceiling) from .bee/config.toml into ~/.config/bee/config.toml."
                        .into(),
                ),
            });
            None
        }
    };

    // 5. Effective configuration resolution (using the exact same path as `bee repl` / `bee run`).
    let flags = build_resolve_flags(args);
    let resolved = if let Some(layers) = &loaded_layers {
        match config::resolve_from_layers(layers, &flags) {
            Ok(cfg) => {
                checks.push(DoctorCheck {
                    id: "config.resolution".into(),
                    category: "config".into(),
                    status: CheckStatus::Pass,
                    summary: format!(
                        "resolved effective config (provider: {}/{})",
                        cfg.provider.provider.as_str(),
                        cfg.provider.model
                    ),
                    detail: cfg
                        .policy_path
                        .as_ref()
                        .map(|p| format!("policy: {}", p.display())),
                    fix: None,
                });
                Some(cfg)
            }
            Err(err) => {
                checks.push(check_resolve_error(&err));
                None
            }
        }
    } else {
        None
    };

    // 6. Enforcement compatibility, policy compilation, provider credentials, tools, and MCP.
    if let Some(cfg) = &resolved {
        let policy_configured = cfg.policy.is_some();
        let explicit_policy = cfg.policy_path.is_some();
        checks.push(check_enforcement(
            policy_configured,
            explicit_policy,
            cfg.sandbox,
            &support,
            cfg.policy_path.as_deref(),
        ));

        if let Some(policy) = &cfg.policy {
            checks.push(check_policy_compile(policy));
        }

        let (prov_statuses, prov_check) = check_providers(cfg);
        providers = prov_statuses;
        checks.push(prov_check);

        checks.push(check_tools_surface(cfg));

        if cfg.tools.iter().any(|t| t.starts_with("gh_")) {
            checks.push(check_github_credential());
        }
        if cfg.tools.iter().any(|t| t.starts_with("linear_")) {
            checks.push(check_linear_credential());
        }
        if let Some(c) = check_plugins(&cfg.tools) {
            checks.push(c);
        }

        #[cfg(feature = "mcp")]
        if let Some(mcp_path) = &cfg.mcp_config {
            checks.push(check_mcp_config(mcp_path));
        }
    }

    let summary = summarize_checks(&checks);
    let backends = BackendReport {
        ebpf_supported: support.ebpf.is_supported(),
        ebpf_feature_compiled: cfg!(feature = "enforce"),
        landlock_abi: support.landlock_abi,
        landlock_userns: support.landlock_userns,
        seccomp_filter: support.seccomp_filter,
        seatbelt_available: support.seatbelt_available,
        container: support.container.clone(),
        parent_cgroup: support.parent_cgroup.clone(),
        parent_cgroup_writable: support.parent_cgroup_writable,
    };

    let executable = match &exe {
        Ok(p) => p.display().to_string(),
        Err(e) => format!("<unresolved: {e}>"),
    };
    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        executable,
        compiled_features: features,
        backends,
        config_layers,
        providers,
        checks,
        summary,
        guidance: None,
        guidance_error: None,
    };
    (report, resolved)
}

fn build_resolve_flags(args: &DoctorArgs) -> Flags {
    // If `--provider` points to an existing file on disk, pass it as a provider path flag;
    // otherwise treat it as an alias selector for `--ask`.
    let provider_path = args.provider.as_deref().and_then(|value| {
        let p = PathBuf::from(value);
        (p.is_file() || value.ends_with(".toml") || value.contains(std::path::MAIN_SEPARATOR))
            .then_some(p)
    });
    let sandbox = if args.host {
        Some(SandboxBackend::Host)
    } else {
        args.sandbox
    };
    Flags {
        config: args.config.clone(),
        provider: provider_path,
        policy: args.policy.clone(),
        ceiling_policy: args.ceiling_policy.clone(),
        sandbox,
        ..Flags::default()
    }
}

fn compiled_features() -> Vec<&'static str> {
    vec![
        #[cfg(feature = "tui")]
        "tui",
        #[cfg(feature = "acp")]
        "acp",
        #[cfg(feature = "enforce")]
        "enforce",
        #[cfg(feature = "durable-sessions")]
        "durable-sessions",
        #[cfg(feature = "findings")]
        "findings",
        #[cfg(feature = "scanners")]
        "scanners",
        #[cfg(feature = "repro")]
        "repro",
        #[cfg(feature = "fetch")]
        "fetch",
        #[cfg(feature = "astgrep")]
        "astgrep",
        #[cfg(feature = "gitlog")]
        "gitlog",
        #[cfg(feature = "cvss")]
        "cvss",
        #[cfg(feature = "source")]
        "source",
        #[cfg(feature = "consult")]
        "consult",
        #[cfg(feature = "decisions")]
        "decisions",
        #[cfg(feature = "intercept")]
        "intercept",
        #[cfg(feature = "mcp")]
        "mcp",
        #[cfg(feature = "purple")]
        "purple",
        #[cfg(feature = "concurrent")]
        "concurrent",
        #[cfg(feature = "legacy-python")]
        "legacy-python",
    ]
}

fn check_executable(exe: &Result<PathBuf, String>) -> DoctorCheck {
    match exe {
        Ok(path) if path.is_file() => DoctorCheck {
            id: "binary.executable".into(),
            category: "binary".into(),
            status: CheckStatus::Pass,
            summary: format!("bee binary found at {}", path.display()),
            detail: Some(format!(
                "v{} ({}/{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            )),
            fix: None,
        },
        Ok(path) => DoctorCheck {
            id: "binary.executable".into(),
            category: "binary".into(),
            status: CheckStatus::Fail,
            summary: format!("bee worker executable missing at {}", path.display()),
            detail: Some(
                "Internal confined workers (file-worker, search-worker, psychoscript-worker) re-exec this binary."
                    .into(),
            ),
            fix: Some("Reinstall bee or ensure `bee` is on PATH and not deleted after startup.".into()),
        },
        Err(err) => DoctorCheck {
            id: "binary.executable".into(),
            category: "binary".into(),
            status: CheckStatus::Fail,
            summary: format!("could not resolve bee worker executable: {err}"),
            detail: Some(
                "Internal confined workers (file-worker, search-worker, psychoscript-worker) re-exec this binary."
                    .into(),
            ),
            fix: Some("Ensure `bee` is installed cleanly and accessible via /proc/self/exe or PATH.".into()),
        },
    }
}

fn check_psychoscript_runtime() -> DoctorCheck {
    match bee::script::psychoscript::compile_check("return 1;") {
        Ok(()) => DoctorCheck {
            id: "runtime.psychoscript".into(),
            category: "runtime".into(),
            status: CheckStatus::Pass,
            summary: format!(
                "TypeScript codemode runtime ready ({})",
                bee::script::psychoscript::RUNTIME_ID
            ),
            detail: None,
            fix: None,
        },
        Err(err) => DoctorCheck {
            id: "runtime.psychoscript".into(),
            category: "runtime".into(),
            status: CheckStatus::Fail,
            summary: format!("PsychoScript TypeScript runtime smoke check failed: {err}"),
            detail: None,
            fix: Some(
                "Rebuild bee cleanly with `cargo build --release --locked --features full`.".into(),
            ),
        },
    }
}

fn check_legacy_python_runtime() -> DoctorCheck {
    #[cfg(feature = "legacy-python")]
    {
        match bee::python::compile_check("1") {
            Ok(()) => DoctorCheck {
                id: "runtime.legacy_python".into(),
                category: "runtime".into(),
                status: CheckStatus::Pass,
                summary: format!(
                    "legacy Python codemode runtime compiled in ({})",
                    bee::python::RUNTIME_ID
                ),
                detail: None,
                fix: None,
            },
            Err(err) => DoctorCheck {
                id: "runtime.legacy_python".into(),
                category: "runtime".into(),
                status: CheckStatus::Fail,
                summary: format!("legacy Monty Python runtime smoke check failed: {err}"),
                detail: None,
                fix: Some(
                    "Rebuild without `--features legacy-python` or inspect Monty build.".into(),
                ),
            },
        }
    }
    #[cfg(not(feature = "legacy-python"))]
    {
        DoctorCheck {
            id: "runtime.legacy_python".into(),
            category: "runtime".into(),
            status: CheckStatus::Pass,
            summary: "TypeScript-only build (deprecated legacy-python feature disabled)".into(),
            detail: Some("Enable `--features legacy-python` only if you still run legacy Monty Python scripts.".into()),
            fix: None,
        }
    }
}

fn check_backends(support: &BackendSupport) -> DoctorCheck {
    let mut available = Vec::new();
    if support.ebpf.is_supported() && cfg!(feature = "enforce") {
        available.push("ebpf");
    }
    if support.is_backend_supported(SandboxBackend::Landlock) {
        available.push("landlock");
    }
    if support.is_backend_supported(SandboxBackend::Seatbelt) {
        available.push("seatbelt");
    }
    available.push("host");

    let has_kernel_enforcement = available.iter().any(|b| *b != "host");
    let detail = format!("{support}");
    if has_kernel_enforcement {
        DoctorCheck {
            id: "sandbox.backends".into(),
            category: "sandbox".into(),
            status: CheckStatus::Pass,
            summary: format!("available sandbox backends: {}", available.join(", ")),
            detail: Some(detail),
            fix: None,
        }
    } else {
        DoctorCheck {
            id: "sandbox.backends".into(),
            category: "sandbox".into(),
            status: CheckStatus::Warn,
            summary: "only unenforced `host` backend is available on this machine".into(),
            detail: Some(detail),
            fix: Some(
                "Run on Linux 5.13+ (for Landlock) or Linux with BPF-LSM + `--features enforce`, or explicitly opt into `[sandbox] backend = \"host\"`."
                    .into(),
            ),
        }
    }
}

fn check_resolve_error(err: &ResolveError) -> DoctorCheck {
    let fix = match err {
        ResolveError::UnboundedProjectPolicy { .. } => {
            "Set `[policy] ceiling = \"...\"` in ~/.config/bee/config.toml, or pass `--ceiling-policy <FILE>` / `--policy <FILE>`."
        }
        ResolveError::Attenuation(_) => {
            "Narrow the requested policy so every filesystem/exec/network/http grant fits within your ceiling policy."
        }
        ResolveError::Incomplete(_) => {
            "Run `bee init` to generate starter config, or add `[provider] path = \"provider.toml\"` to ~/.config/bee/config.toml."
        }
        ResolveError::Provider { .. } => {
            "Verify the referenced provider TOML exists and has valid `provider`, `model`, and `api_key_env` fields."
        }
        ResolveError::Policy { .. } => {
            "Verify the referenced policy TOML exists and validates cleanly with `bee validate --policy <FILE>`."
        }
        ResolveError::Sandbox(_) => {
            "Set `[sandbox] backend` to one of `ebpf`, `landlock`, `seatbelt`, or `host`."
        }
        _ => "Inspect ~/.config/bee/config.toml and .bee/config.toml to resolve the configuration error.",
    };
    DoctorCheck {
        id: "config.resolution".into(),
        category: "config".into(),
        status: CheckStatus::Fail,
        summary: format!("effective config resolution failed: {err}"),
        detail: None,
        fix: Some(fix.to_string()),
    }
}

fn check_enforcement(
    policy_configured: bool,
    explicit_policy: bool,
    requested: Option<SandboxBackend>,
    support: &BackendSupport,
    policy_path: Option<&Path>,
) -> DoctorCheck {
    match session::resolve_enforcement(policy_configured, explicit_policy, requested) {
        Ok(enforcement) => {
            let backend = requested.unwrap_or(SandboxBackend::Ebpf);
            let mut warn_note = None;
            if backend == SandboxBackend::Ebpf && !support.ebpf.is_supported() {
                warn_note = Some(
                    "eBPF-LSM is not supported on this host; sessions will refuse unless run on a BPF-LSM kernel or switched to `--sandbox landlock`.",
                );
            } else if backend == SandboxBackend::Landlock
                && !support.is_backend_supported(SandboxBackend::Landlock)
            {
                warn_note = Some("Landlock is not supported on this host.");
            }
            if let Some(note) = warn_note {
                DoctorCheck {
                    id: "sandbox.enforcement".into(),
                    category: "sandbox".into(),
                    status: CheckStatus::Fail,
                    summary: format!("selected backend `{backend}` is unsupported on this host"),
                    detail: Some(note.to_string()),
                    fix: Some(
                        "Choose an available backend from `sandbox.backends` (e.g. `[sandbox] backend = \"landlock\"` or `\"host\"`)."
                            .into(),
                    ),
                }
            } else {
                DoctorCheck {
                    id: "sandbox.enforcement".into(),
                    category: "sandbox".into(),
                    status: CheckStatus::Pass,
                    summary: format!(
                        "enforcement configuration valid ({enforcement:?}, backend: {backend})"
                    ),
                    detail: None,
                    fix: None,
                }
            }
        }
        Err(err) => {
            let fix = if requested == Some(SandboxBackend::Host) && explicit_policy {
                let pol = policy_path
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "your configured policy".into());
                format!(
                    "Either comment out `[policy]` ({pol}) in ~/.config/bee/config.toml when using `--host`, or enforce that policy with `--sandbox landlock` instead of `--host`."
                )
            } else if requested.is_none() && !cfg!(feature = "enforce") {
                if policy_configured && support.is_backend_supported(SandboxBackend::Landlock) {
                    "Set `[sandbox] backend = \"landlock\"` in ~/.config/bee/config.toml (or pass `--sandbox landlock`) to enforce your policy without root/eBPF.".into()
                } else {
                    "Set `[sandbox] backend = \"host\"` (with no `[policy]`) for unenforced local runs, or pass `--sandbox landlock --policy <FILE>` on Linux.".into()
                }
            } else {
                "Supply `--policy <FILE>` (or `[policy] path` in config) for enforced mode, or pass `--host` without a configured policy.".into()
            };
            DoctorCheck {
                id: "sandbox.enforcement".into(),
                category: "sandbox".into(),
                status: CheckStatus::Fail,
                summary: "sandbox/policy combination would refuse at session start".into(),
                detail: Some(err.detail),
                fix: Some(fix),
            }
        }
    }
}

fn check_policy_compile(policy: &bee_core::Policy) -> DoctorCheck {
    let resolver = SystemResolver::current();
    match policy.compile(&resolver) {
        Ok(compiled) => {
            let warnings = bee_userspace::resolve::exec_path_warnings(&compiled);
            if warnings.is_empty() {
                DoctorCheck {
                    id: "policy.compile".into(),
                    category: "policy".into(),
                    status: CheckStatus::Pass,
                    summary: format!("policy `{}` compiled cleanly", policy.name),
                    detail: None,
                    fix: None,
                }
            } else {
                DoctorCheck {
                    id: "policy.compile".into(),
                    category: "policy".into(),
                    status: CheckStatus::Warn,
                    summary: format!(
                        "policy `{}` compiled with {} exec-path warning(s)",
                        policy.name,
                        warnings.len()
                    ),
                    detail: Some(warnings.join("\n")),
                    fix: Some("Use canonical absolute paths in `[policy.exec].allow` to avoid symlink mismatches.".into()),
                }
            }
        }
        Err(err) => DoctorCheck {
            id: "policy.compile".into(),
            category: "policy".into(),
            status: CheckStatus::Fail,
            summary: format!("policy `{}` failed to compile: {err}", policy.name),
            detail: None,
            fix: Some("Run `bee validate --policy <FILE>` and fix invalid paths or rules.".into()),
        },
    }
}

fn inspect_provider(alias: &str, cfg: &ProviderConfig) -> ProviderStatus {
    let env_name = if !cfg.api_key_env.is_empty() {
        Some(cfg.api_key_env.clone())
    } else {
        cfg.provider.default_api_key_env().map(str::to_string)
    };
    let keyless = cfg.provider == ProviderType::Mock
        || (cfg.provider == ProviderType::OpenAiCompat && env_name.is_none());
    let credential_present = keyless
        || env_name
            .as_deref()
            .is_some_and(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()));
    ProviderStatus {
        alias: alias.to_string(),
        provider: cfg.provider.as_str().to_string(),
        model: cfg.model.clone(),
        api_key_env: env_name,
        credential_present,
        keyless,
        base_url: cfg.base_url.clone(),
    }
}

fn check_providers(cfg: &EffectiveConfig) -> (Vec<ProviderStatus>, DoctorCheck) {
    let mut statuses = Vec::with_capacity(1 + cfg.providers.len());
    let primary = inspect_provider("primary", &cfg.provider);
    let primary_missing = !primary.credential_present;
    let primary_env = primary.api_key_env.clone();
    statuses.push(primary);

    let mut missing_secondary = Vec::new();
    for (alias, prof) in &cfg.providers {
        let st = inspect_provider(alias, prof);
        if !st.credential_present {
            missing_secondary.push(format!(
                "{} ({})",
                alias,
                st.api_key_env.as_deref().unwrap_or("unset")
            ));
        }
        statuses.push(st);
    }

    let check = if primary_missing {
        let var = primary_env.as_deref().unwrap_or("API_KEY");
        DoctorCheck {
            id: "providers.credentials".into(),
            category: "providers".into(),
            status: CheckStatus::Fail,
            summary: format!("primary provider credential env var `{var}` is missing or empty"),
            detail: (!missing_secondary.is_empty()).then(|| {
                format!(
                    "secondary aliases also missing keys: {}",
                    missing_secondary.join(", ")
                )
            }),
            fix: Some(format!(
                "Export `{var}` in your shell environment, or switch `[provider] path` to a configured keyless/ready profile."
            )),
        }
    } else if !missing_secondary.is_empty() {
        DoctorCheck {
            id: "providers.credentials".into(),
            category: "providers".into(),
            status: CheckStatus::Warn,
            summary: format!(
                "primary provider ready; {} secondary alias(es) missing env vars",
                missing_secondary.len()
            ),
            detail: Some(format!("missing: {}", missing_secondary.join(", "))),
            fix: Some(
                "Export the missing env vars if you use those profiles for failover, refusal routing, or `ask_model`."
                    .into(),
            ),
        }
    } else {
        DoctorCheck {
            id: "providers.credentials".into(),
            category: "providers".into(),
            status: CheckStatus::Pass,
            summary: format!(
                "all {} configured provider(s) have credentials ready",
                statuses.len()
            ),
            detail: None,
            fix: None,
        }
    };
    (statuses, check)
}

fn check_tools_surface(cfg: &EffectiveConfig) -> DoctorCheck {
    let has_codemode = cfg.tools.iter().any(|t| t == "codemode");
    let has_http_tools = cfg.tools.iter().any(|t| t.starts_with("http_"));
    let has_http_policy = cfg
        .policy
        .as_ref()
        .and_then(|p| p.http.as_ref())
        .is_some_and(|h| !h.targets.is_empty());
    let has_siem_tools = cfg.tools.iter().any(|t| t.starts_with("siem_"));
    let has_siem_policy = cfg.policy.as_ref().and_then(|p| p.siem.as_ref()).is_some();
    let has_honey_tools = cfg.tools.iter().any(|t| t.starts_with("honey_"));
    let has_honey_policy = cfg
        .policy
        .as_ref()
        .and_then(|p| p.honeytoken.as_ref())
        .is_some();

    let mut notes = Vec::new();
    if has_http_tools && !has_http_policy {
        notes.push(
            "`http_*` tools are listed in `[session] tools`, but no active `[policy.http]` targets are configured; they will refuse calls until a policy with `[policy.http]` is active.",
        );
    }
    if has_siem_tools && !has_siem_policy {
        notes.push(
            "`siem_*` tools are listed in `[session] tools`, but no `[policy.siem]` section is configured.",
        );
    }
    if has_honey_tools && !has_honey_policy {
        notes.push(
            "`honey_*` tools are listed in `[session] tools`, but no `[policy.honeytoken]` section is configured.",
        );
    }

    if notes.is_empty() {
        DoctorCheck {
            id: "tools.surface".into(),
            category: "tools".into(),
            status: CheckStatus::Pass,
            summary: format!(
                "{} tool(s) configured (codemode: {})",
                cfg.tools.len(),
                if has_codemode { "enabled" } else { "disabled" }
            ),
            detail: None,
            fix: None,
        }
    } else {
        DoctorCheck {
            id: "tools.surface".into(),
            category: "tools".into(),
            status: CheckStatus::Warn,
            summary: format!(
                "{} tool(s) configured, with {} policy-gating notice(s)",
                cfg.tools.len(),
                notes.len()
            ),
            detail: Some(notes.join("\n")),
            fix: Some(
                "Pass `--sandbox landlock --policy <FILE>` with `[policy.http]` / `[policy.siem]` when using those tools, or omit `[session] tools` to let Bee activate tools dynamically."
                    .into(),
            ),
        }
    }
}

/// Where the `gh_*` tools would get a credential. Never prints the token; runs no network call.
fn check_github_credential() -> DoctorCheck {
    let env_source = ["GH_TOKEN", "GITHUB_TOKEN"]
        .into_iter()
        .find(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()));
    let source = match env_source {
        Some(k) => Ok(k.to_string()),
        None => match std::process::Command::new("gh")
            .args(["auth", "token", "--hostname", "github.com"])
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() && !out.stdout.trim_ascii().is_empty() => {
                Ok("gh auth token (the gh CLI login)".to_string())
            }
            Ok(_) => Err("gh is installed but not logged in to github.com".to_string()),
            Err(_) => {
                Err("GH_TOKEN/GITHUB_TOKEN are unset and the gh CLI is not installed".to_string())
            }
        },
    };
    match source {
        Ok(src) => DoctorCheck {
            id: "tools.github".into(),
            category: "tools".into(),
            status: CheckStatus::Pass,
            summary: format!("GitHub tools have a credential (from {src})"),
            detail: Some(
                "The token is held in memory and passed only to `bee forge-worker` on stdin. Under an enforcing policy, allow api.github.com:443.".into(),
            ),
            fix: None,
        },
        Err(why) => DoctorCheck {
            id: "tools.github".into(),
            category: "tools".into(),
            status: CheckStatus::Warn,
            summary: format!("GitHub tools are enabled but have no credential: {why}"),
            detail: None,
            fix: Some(bee::forge::creds::GITHUB_HINT.into()),
        },
    }
}

/// Where the `linear_*` tools would get a key. Reads only file metadata; no network call.
fn check_linear_credential() -> DoctorCheck {
    match bee::forge::creds::linear() {
        Ok(found) => DoctorCheck {
            id: "tools.linear".into(),
            category: "tools".into(),
            status: CheckStatus::Pass,
            summary: format!("Linear tools have a key (from {})", found.source.describe()),
            detail: Some("Run `bee auth linear --status` to check it against Linear. Under an enforcing policy, allow api.linear.app:443.".into()),
            fix: None,
        },
        Err(why) => DoctorCheck {
            id: "tools.linear".into(),
            category: "tools".into(),
            status: CheckStatus::Warn,
            summary: format!("Linear tools are enabled but have no key: {why}"),
            detail: None,
            fix: Some(bee::forge::creds::LINEAR_HINT.into()),
        },
    }
}

/// Plugins a session here would load (MOON-373). `None` when there are none, so a setup without
/// plugins sees no extra line. Warns on a plugin that does not load, and on one whose `uses` names
/// a tool the configured sessions do not enable (calls to it would be refused).
fn check_plugins(session_tools: &[String]) -> Option<DoctorCheck> {
    let cwd = std::env::current_dir().ok();
    let (plugins, problems) = bee::plugins::discover(cwd.as_deref());
    // Agent-authored candidates (MOON-374) waiting for `bee plugin promote` or `reject`.
    let pending = bee::plugins::user_dir()
        .map(|d| bee::plugins::candidates::list(&d).len())
        .unwrap_or(0);
    if plugins.is_empty() && problems.is_empty() && pending == 0 {
        return None;
    }
    let mut notes: Vec<String> = problems
        .iter()
        .map(|p| format!("{}: {}", p.dir.display(), p.reason))
        .collect();
    // What a session actually registers, including tools that come with others (`job_*` with
    // `bash`, `receipt_get` with the evidence tools).
    let registry = bee::tools::registry_for(session_tools, None);
    for p in &plugins {
        let missing: Vec<&str> = p
            .uses
            .iter()
            .filter(|u| !u.starts_with("mcp__") && !registry.contains(u))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            notes.push(format!(
                "{}: uses {} but sessions here do not enable {}",
                p.name,
                missing.join(", "),
                if missing.len() == 1 { "it" } else { "them" }
            ));
        }
    }
    if !bee::plugins::enabled() {
        notes.push("BEE_PLUGINS is off: sessions load no plugins".into());
    }
    let names: Vec<&str> = plugins.iter().map(|p| p.name.as_str()).collect();
    Some(DoctorCheck {
        id: "tools.plugins".into(),
        category: "tools".into(),
        status: if notes.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        summary: format!(
            "{} plugin(s) load{}{}{}",
            plugins.len(),
            if names.is_empty() {
                String::new()
            } else {
                format!(": {}", names.join(", "))
            },
            if problems.is_empty() {
                String::new()
            } else {
                format!("; {} do not load", problems.len())
            },
            if pending == 0 {
                String::new()
            } else {
                format!("; {pending} candidate(s) await review (`bee plugin candidates`)")
            }
        ),
        detail: (!notes.is_empty()).then(|| notes.join("\n")),
        fix: (!notes.is_empty()).then(|| {
            "Run `bee plugin list` for details; `bee plugin validate <dir>` checks one.".into()
        }),
    })
}

#[cfg(feature = "mcp")]
fn check_mcp_config(path: &Path) -> DoctorCheck {
    match bee::McpPolicy::from_path(path) {
        Ok(pol) => DoctorCheck {
            id: "mcp.config".into(),
            category: "mcp".into(),
            status: CheckStatus::Pass,
            summary: format!(
                "MCP config {} valid ({} server(s))",
                path.display(),
                pol.servers.len()
            ),
            detail: None,
            fix: None,
        },
        Err(err) => DoctorCheck {
            id: "mcp.config".into(),
            category: "mcp".into(),
            status: CheckStatus::Fail,
            summary: format!("MCP config {} invalid: {err}", path.display()),
            detail: None,
            fix: Some(
                "Fix the MCP TOML file or remove `[mcp] config` from your bee config.".into(),
            ),
        },
    }
}

fn summarize_checks(checks: &[DoctorCheck]) -> DoctorSummary {
    let pass = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();
    let warn = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let fail = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    DoctorSummary {
        pass,
        warn,
        fail,
        healthy: fail == 0,
    }
}

/// Scrub the current user's `$HOME` directory prefix from every path and text field in `report`.
pub fn redact_report(report: &mut DoctorReport) {
    let Some(home) = std::env::var_os("HOME").map(|h| h.to_string_lossy().into_owned()) else {
        return;
    };
    if home.is_empty() || home == "/" {
        return;
    }
    redact_report_with_home(report, &home);
}

fn redact_report_with_home(report: &mut DoctorReport, home: &str) {
    let scrub = |s: &mut String| {
        if s.contains(home) {
            *s = s.replace(home, "~");
        }
    };
    scrub(&mut report.executable);
    for layer in &mut report.config_layers {
        scrub(&mut layer.path);
    }
    for check in &mut report.checks {
        scrub(&mut check.summary);
        if let Some(d) = &mut check.detail {
            scrub(d);
        }
        if let Some(f) = &mut check.fix {
            scrub(f);
        }
    }
}

fn select_provider_for_ask<'a>(
    cfg: &'a EffectiveConfig,
    requested_alias: Option<&str>,
) -> Result<(String, &'a ProviderConfig), String> {
    if let Some(alias) = requested_alias {
        if let Some(prof) = cfg.providers.get(alias) {
            return Ok((alias.to_string(), prof));
        }
        // If `--provider` was a path to a TOML file, `config::resolve` already loaded it into `cfg.provider`.
        let p = Path::new(alias);
        if p.is_file() || alias.ends_with(".toml") || alias.contains(std::path::MAIN_SEPARATOR) {
            return Ok(("primary".to_string(), &cfg.provider));
        }
        return Err(format!(
            "unknown provider alias `{alias}` (available: {})",
            if cfg.providers.is_empty() {
                "primary only".to_string()
            } else {
                cfg.providers.keys().cloned().collect::<Vec<_>>().join(", ")
            }
        ));
    }

    if inspect_provider("primary", &cfg.provider).credential_present {
        return Ok(("primary".to_string(), &cfg.provider));
    }
    for (alias, prof) in &cfg.providers {
        if inspect_provider(alias, prof).credential_present {
            return Ok((alias.clone(), prof));
        }
    }
    Err("no configured provider has credentials set in the environment; set an API key env var or configure a keyless provider before running `--ask`".into())
}

fn run_ask_guidance(
    report: &DoctorReport,
    resolved: Option<&EffectiveConfig>,
    args: &DoctorArgs,
) -> Result<DoctorGuidance, String> {
    let cfg = resolved.ok_or_else(|| {
        "cannot run `--ask` because configuration failed to resolve; fix `config.layers` / `config.resolution` first or pass `--provider <FILE>`"
            .to_string()
    })?;
    let (_alias, provider_cfg) = select_provider_for_ask(cfg, args.provider.as_deref())?;
    let key_env = if !provider_cfg.api_key_env.is_empty() {
        Some(provider_cfg.api_key_env.as_str())
    } else {
        provider_cfg.provider.default_api_key_env()
    };
    let api_key = key_env
        .map(|var| std::env::var(var).unwrap_or_default())
        .unwrap_or_default();
    let model = model_from_config(provider_cfg, &api_key)
        .map_err(|e| format!("failed to build model for `--ask`: {e}"))?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start async runtime for `--ask`: {e}"))?;
    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    rt.block_on(request_guidance(
        model.as_ref(),
        report,
        args.problem.as_deref(),
        timeout,
    ))
}

/// Send the secret-free deterministic `DoctorReport` JSON in one tool-less completion turn.
pub async fn request_guidance(
    model: &dyn Model,
    report: &DoctorReport,
    problem: Option<&str>,
    timeout: Duration,
) -> Result<DoctorGuidance, String> {
    let report_json = serde_json::to_string_pretty(report)
        .map_err(|e| format!("failed to serialize report for `--ask`: {e}"))?;
    let mut prompt = String::new();
    if let Some(symptom) = problem.map(str::trim).filter(|s| !s.is_empty()) {
        prompt.push_str("User-reported symptom / error:\n");
        prompt.push_str(symptom);
        prompt.push_str("\n\n");
    }
    prompt.push_str("Deterministic `bee doctor` report (JSON):\n```json\n");
    prompt.push_str(&report_json);
    prompt.push_str("\n```\n");

    let convo = Conversation::new(DOCTOR_SYSTEM_PROMPT, prompt);
    let turn = tokio::time::timeout(timeout, model.complete(&convo, &[]))
        .await
        .map_err(|_| format!("`--ask` timed out after {}s", timeout.as_secs()))?
        .map_err(|e| format!("provider error during `--ask`: {e}"))?;

    let advice = turn
        .text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "provider returned an empty troubleshooting response".to_string())?
        .to_string();

    Ok(DoctorGuidance {
        model: model.id().to_string(),
        advice,
    })
}

/// Format a concise, terminal-friendly report.
pub fn format_human_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "bee doctor v{} ({}/{}) — {} feature(s) compiled\n",
        report.version,
        report.os,
        report.arch,
        report.compiled_features.len()
    ));
    out.push_str(&format!("binary: {}\n\n", report.executable));

    for check in &report.checks {
        out.push_str(&format!(
            "[{}] {}: {}\n",
            check.status.badge(),
            check.id,
            check.summary
        ));
        if let Some(detail) = &check.detail {
            for line in detail.lines() {
                out.push_str(&format!("       {line}\n"));
            }
        }
        if let Some(fix) = &check.fix {
            out.push_str(&format!("  fix: {fix}\n"));
        }
    }

    out.push_str(&format!(
        "\nsummary: {} passed, {} warning(s), {} failed\n",
        report.summary.pass, report.summary.warn, report.summary.fail
    ));

    if let Some(guidance) = &report.guidance {
        out.push_str(&format!("\n--- LLM guidance ({}) ---\n", guidance.model));
        out.push_str(&guidance.advice);
        if !guidance.advice.ends_with('\n') {
            out.push('\n');
        }
    } else if let Some(err) = &report.guidance_error {
        out.push_str(&format!("\n--- LLM guidance unavailable ---\n{err}\n"));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee::provider::{mock_model::MockModel, Turn};

    fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&p, content).expect("write fixture");
        p
    }

    fn isolated_report(
        cfg_path: &Path,
        args: &DoctorArgs,
    ) -> (DoctorReport, Option<EffectiveConfig>) {
        let layer = config::file::load(cfg_path, config::file::Origin::Explicit)
            .expect("load fixture config")
            .expect("fixture config exists");
        collect_report_from_layers(Ok(vec![layer]), args)
    }

    #[test]
    fn host_mode_with_policy_is_flagged_deterministically_with_fix() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_file(
            tmp.path(),
            "provider.toml",
            "[provider]\nprovider = \"mock\"\nmodel = \"mock-1\"\n\n[[provider.script]]\ntext = \"hi\"\n",
        );
        write_file(
            tmp.path(),
            "policy.toml",
            "[policy]\nname = \"p\"\nmode = \"observe\"\n",
        );
        let cfg = write_file(
            tmp.path(),
            "config.toml",
            "[provider]\npath = \"provider.toml\"\n[policy]\npath = \"policy.toml\"\n",
        );
        let args = DoctorArgs {
            host: true,
            ..DoctorArgs::default()
        };
        let (report, _) = isolated_report(&cfg, &args);
        assert!(!report.summary.healthy);
        let enf = report
            .checks
            .iter()
            .find(|c| c.id == "sandbox.enforcement")
            .expect("enforcement check");
        assert_eq!(enf.status, CheckStatus::Fail);
        assert!(
            enf.fix
                .as_deref()
                .unwrap_or("")
                .contains("--sandbox landlock"),
            "{enf:?}"
        );
    }

    #[test]
    fn clean_host_config_passes_and_redacts_home_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_file(
            tmp.path(),
            "provider.toml",
            "[provider]\nprovider = \"mock\"\nmodel = \"mock-1\"\n\n[[provider.script]]\ntext = \"hi\"\n",
        );
        let cfg = write_file(
            tmp.path(),
            "config.toml",
            "[provider]\npath = \"provider.toml\"\n[sandbox]\nbackend = \"host\"\n",
        );
        let args = DoctorArgs::default();
        let (mut report, resolved) = isolated_report(&cfg, &args);
        assert!(resolved.is_some());
        assert!(report.summary.healthy, "{:#?}", report.checks);
        let fake_home = tmp.path().display().to_string();
        redact_report_with_home(&mut report, &fake_home);
        assert!(
            report
                .config_layers
                .iter()
                .all(|l| !l.path.contains(&fake_home)),
            "{:?}",
            report.config_layers
        );
    }

    #[test]
    fn missing_primary_api_key_reports_env_name_never_value() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_file(
            tmp.path(),
            "provider.toml",
            "[provider]\nprovider = \"anthropic\"\nmodel = \"claude-sonnet-4-5\"\napi_key_env = \"BEE_DOCTOR_UNSET_TEST_API_KEY\"\n",
        );
        let cfg = write_file(
            tmp.path(),
            "config.toml",
            "[provider]\npath = \"provider.toml\"\n[sandbox]\nbackend = \"host\"\n",
        );
        let args = DoctorArgs::default();
        let (report, _) = isolated_report(&cfg, &args);
        let cred = report
            .checks
            .iter()
            .find(|c| c.id == "providers.credentials")
            .expect("credentials check");
        assert_eq!(cred.status, CheckStatus::Fail);
        assert!(cred.summary.contains("BEE_DOCTOR_UNSET_TEST_API_KEY"));
        assert!(!report.providers[0].credential_present);
    }

    #[tokio::test]
    async fn ask_sends_deterministic_json_report_with_zero_tools() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_file(
            tmp.path(),
            "provider.toml",
            "[provider]\nprovider = \"mock\"\nmodel = \"mock-1\"\n\n[[provider.script]]\ntext = \"hi\"\n",
        );
        let cfg = write_file(
            tmp.path(),
            "config.toml",
            "[provider]\npath = \"provider.toml\"\n[sandbox]\nbackend = \"host\"\n",
        );
        let args = DoctorArgs::default();
        let (report, _) = isolated_report(&cfg, &args);

        let model = MockModel::from_fn(|convo| {
            let body = match convo.messages.first() {
                Some(bee::provider::Message::User { text, .. }) => text.clone(),
                _ => String::new(),
            };
            assert!(body.contains("sandbox.enforcement"));
            assert!(body.contains("cannot launch repl"));
            Turn::text("1. Root cause: none, healthy.\n2. Fix: none.\n3. Verify: bee doctor")
        })
        .with_id("mock/doctor");

        let guidance = request_guidance(
            &model,
            &report,
            Some("cannot launch repl"),
            Duration::from_secs(5),
        )
        .await
        .expect("guidance");
        assert_eq!(guidance.model, "mock/doctor");
        assert!(guidance.advice.contains("Verify: bee doctor"));
    }
}
