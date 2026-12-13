//! Session construction, shared by `bee run` and `bee repl` (consolidation issue 03).
//!
//! `bee-episode` and `bee-repl` each built a session from scratch: set the process non-dumpable,
//! resolve and install the theme, load the provider, read the key from its named variable, build
//! the model. Two copies, in two orders, with two sets of error strings — and when they drifted,
//! the enforcement behaviour of a headless run and an interactive run drifted with them.
//!
//! This is that sequence, once. It takes an [`EffectiveConfig`] and returns the pieces a session
//! runs on. What it deliberately does *not* do is decide anything: the presentation choices, the
//! consent prompting, and the sandbox lifetime belong to the command, because those are the parts
//! that genuinely differ between headless and interactive.

use std::process::ExitCode;

use bee::{model_from_config, set_non_dumpable, Model};

use crate::app::config::EffectiveConfig;

/// Exit codes, from `sysexits.h` — the ones the harness binaries have always used. A CI harness
/// somewhere is reading these, so they are an interface rather than an implementation detail.
pub const EX_USAGE: u8 = 64;
pub const EX_DATAERR: u8 = 65;
// EX_UNAVAILABLE (69) is now chosen in the library, by `bee::episode::exit_code`.
pub const EX_SOFTWARE: u8 = 70;
pub const EX_IOERR: u8 = 74;

/// The constructed pieces of a session: a model to talk to and the name of the variable holding its
/// key, which tool children must not inherit.
pub struct Session {
    pub model: Box<dyn Model>,
    /// The operator's `[providers.<alias>]` models, and which of them `ask_model` may ask.
    pub models: bee::session::Models,
    /// The provider's `api_key_env`, or `None` for a keyless provider (`mock`, a local endpoint).
    /// Carried separately because stripping it from tool children is a security property, not a
    /// detail of the model.
    pub key_env: Option<String>,
    /// Secondary `[providers.<alias>]` key variables (including failover routes) that tool
    /// children must never inherit.
    pub extra_key_envs: Vec<String>,
}

/// Why a session could not be built. Each is a refusal before the provider is contacted.
pub struct SessionError {
    pub detail: String,
    pub code: u8,
}

impl SessionError {
    fn new(detail: impl Into<String>, code: u8) -> Self {
        SessionError {
            detail: detail.into(),
            code,
        }
    }
}

/// Harden the process, install the presentation, and build the model.
///
/// The ordering matters and is the reason this is one function rather than a handful of helpers a
/// command could call in any sequence:
///
/// 1. Non-dumpable first, before anything can read the key out of `/proc/<pid>/environ` (FR-018).
/// 2. The visual gate before anything can render, because the render tool reads the level
///    process-globally and the gate must be in place before the first script evaluates.
/// 3. The theme before anything draws.
/// 4. The model last — it is the first thing that could touch the network.
pub fn build(cfg: &EffectiveConfig, command: &str) -> Result<Session, SessionError> {
    // Non-fatal: env-stripping remains the primary defence, and refusing to start because a
    // hardening nicety failed would trade a real session for a marginal gain.
    if let Err(e) = set_non_dumpable() {
        eprintln!("{command}: warning: could not set non-dumpable: {e}");
    }

    bee::visual_gate::set(cfg.visual);

    if let Some(w) = &cfg.theme_warning {
        eprintln!("{command}: {w}");
    }
    bee::viz::theme::init_theme(cfg.theme.clone());

    // The key comes from its named variable, never from a config file (FR-018). Empty is fine for
    // local endpoints and for `mock`.
    let key_env = (!cfg.provider.api_key_env.is_empty()).then(|| cfg.provider.api_key_env.clone());
    let api_key = match &key_env {
        Some(name) => std::env::var(name).unwrap_or_default(),
        None => String::new(),
    };

    let primary_model = model_from_config(&cfg.provider, &api_key)
        .map_err(|e| SessionError::new(format!("model error: {e}"), EX_SOFTWARE))?;
    let models = secondary_models(cfg)?;
    let extra_key_envs = collect_extra_key_envs(&cfg.providers, &cfg.siem, &cfg.credits);

    let is_mock = cfg.provider.provider == bee::config::ProviderType::Mock;
    let session_id = bee::session::history::generate_session_id(command);
    // Never pollute the operator's real local refusal telemetry DB or pay Candle load cost on
    // scripted offline `mock` runs (tests, demos, `bee refine --mock`).
    let telemetry = (!is_mock)
        .then(|| {
            bee::telemetry::TelemetryRecorder::from_config(&cfg.telemetry, &session_id, command)
        })
        .flatten();
    let scorer = if !is_mock && cfg.routing.preflight_mode != bee::config::PreflightMode::Off {
        let model_dir = cfg
            .routing
            .model_dir
            .clone()
            .or_else(bee::telemetry::default_model_dir);
        match model_dir {
            Some(dir) => match bee::telemetry::load_local_scorer(&dir) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!(
                        "{command}: note: pre-flight refusal classifier unavailable ({e}); continuing fail-open"
                    );
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    let needs_router = !cfg.failover.aliases.is_empty()
        || (!is_mock
            && (!cfg.routing.referenced_aliases().is_empty()
                || cfg.routing.preflight_mode != bee::config::PreflightMode::Off
                || telemetry.is_some()));

    let model: Box<dyn Model> = if !needs_router {
        primary_model
    } else {
        let primary_route = bee::provider::failover::FailoverRoute::new(
            "primary",
            std::sync::Arc::from(primary_model),
        )
        .with_window(cfg.provider.context_window, cfg.provider.max_tokens)
        .with_auth(
            cfg.provider.effective_auth_mode(),
            cfg.provider.cvp_tier.clone(),
        );
        let mut named_routes = std::collections::BTreeMap::new();
        for (alias, profile_model) in &models.profiles {
            let pcfg = cfg.providers.get(alias);
            named_routes.insert(
                alias.clone(),
                bee::provider::failover::FailoverRoute::new(alias.clone(), profile_model.clone())
                    .with_window(
                        pcfg.and_then(|c| c.context_window),
                        pcfg.and_then(|c| c.max_tokens),
                    )
                    .with_auth(
                        pcfg.map(bee::config::ProviderConfig::effective_auth_mode)
                            .unwrap_or(bee::config::ProviderAuthMode::Unknown),
                        pcfg.and_then(|c| c.cvp_tier.clone()),
                    ),
            );
        }
        let mut fallback_routes = Vec::with_capacity(cfg.failover.aliases.len());
        for alias in &cfg.failover.aliases {
            let route = named_routes.get(alias).ok_or_else(|| {
                SessionError::new(
                    format!("[provider.failover] unknown alias '{alias}'"),
                    EX_SOFTWARE,
                )
            })?;
            fallback_routes.push(route.clone());
        }
        let metrics = bee::metrics::Recorder::new(command, &session_id);
        Box::new(
            bee::provider::failover::FailoverModel::new(
                primary_route,
                fallback_routes,
                cfg.failover.clone(),
            )
            .with_metrics(metrics)
            .with_routing(cfg.routing.clone(), named_routes)
            .with_telemetry(telemetry)
            .with_scorer(scorer),
        )
    };

    Ok(Session {
        model,
        models,
        key_env,
        extra_key_envs,
    })
}

/// Build every `[providers.<alias>]` profile, each with the key from its own named variable. They
/// are offered to subagents that name one (`model: <alias>`) and, for the aliases `[ask_model]`
/// lists, to `ask_model`. A profile that cannot be built refuses the session: the operator named it.
pub fn secondary_models(cfg: &EffectiveConfig) -> Result<bee::session::Models, SessionError> {
    let mut profiles = std::collections::BTreeMap::new();
    for (alias, provider) in &cfg.providers {
        let key = if provider.api_key_env.is_empty() {
            String::new()
        } else {
            std::env::var(&provider.api_key_env).unwrap_or_default()
        };
        let model = model_from_config(provider, &key).map_err(|e| {
            SessionError::new(format!("[providers.{alias}] model error: {e}"), EX_SOFTWARE)
        })?;
        profiles.insert(alias.clone(), std::sync::Arc::from(model));
    }
    Ok(bee::session::Models {
        profiles,
        ask: cfg.ask_models.clone(),
    })
}

/// Print a session error the way every command should and turn it into an exit code.
pub fn fail(command: &str, e: &SessionError) -> ExitCode {
    eprintln!("{command}: {}", e.detail);
    ExitCode::from(e.code)
}

// --- tool children, and the enforcement invariant ------------------------------------------
//
// Skills, grants, the sandbox and the rest of a session are assembled by the library's Session
// builder (`bee::session::build`, 024 FR-006); the commands only map configuration onto its spec.

/// Collect all secondary provider API key, SIEM credential, and credit admin-key env var names
/// that must be stripped from tool children, hooks, and overlays alongside the primary key.
fn collect_extra_key_envs(
    providers: &std::collections::BTreeMap<String, bee::ProviderConfig>,
    siem: &bee::siem_config::SiemConfig,
    credits: &bee::credits::CreditsConfig,
) -> Vec<String> {
    let mut vars: Vec<String> = providers
        .values()
        .filter(|p| !p.api_key_env.is_empty())
        .map(|p| p.api_key_env.clone())
        .collect();
    for env_var in siem
        .credential_env_vars()
        .into_iter()
        .chain(credits.admin_key_envs())
    {
        if !vars.contains(&env_var) {
            vars.push(env_var);
        }
    }
    vars
}

/// The environment variables tool children must not inherit: the provider key plus anything else
/// the session names (MCP token variables are added by the caller that knows about them).
pub fn strip_vars(key_env: Option<&str>) -> Vec<String> {
    bee::sandbox::key_vars(key_env)
}

// --- the enforcement invariant ----------------------------------------------------------------
//
// Bee's first design principle is deny-by-default and fail-closed: refuse rather than degrade
// silently. `bee exec` has always honoured it. The sessions did not — an interactive session
// without a policy became a host session, announced by one line of a six-line banner, and a session
// *with* a policy on a build without enforcement had that policy parsed, accepted, and ignored.
//
// After this, unenforced execution is something the operator asks for.

/// Merge `--sandbox` and `--host` CLI flags. Refuses contradictions (`--host` alongside a
/// non-`host` `--sandbox`).
pub fn merge_sandbox_flag(
    sandbox: Option<bee_userspace::SandboxBackend>,
    host: bool,
) -> Result<Option<bee_userspace::SandboxBackend>, EnforcementError> {
    if host {
        if let Some(b) = sandbox {
            if b != bee_userspace::SandboxBackend::Host {
                return Err(EnforcementError {
                    detail: format!(
                        "--host conflicts with --sandbox {b}: asking for host mode and {b} \
                         enforcement are contradictory; drop one."
                    ),
                    code: EX_USAGE,
                });
            }
        }
        return Ok(Some(bee_userspace::SandboxBackend::Host));
    }
    Ok(sandbox)
}

/// Why a session may not start. Distinct problems produce distinct diagnostics so an operator is
/// never sent in the wrong direction.
pub struct EnforcementError {
    pub detail: String,
    pub code: u8,
}

/// Decide what the session runs under, or refuse (Constitution I — never silently downgrade).
///
/// `policy_configured` is whether *any* source produced a policy for this session — a flag,
/// configuration, or a scenario file's own `policy_path`. `explicit_policy` is narrower: whether
/// the operator asked for one on the command line or in configuration, which is what can contradict
/// `--host` / `--sandbox host`. A scenario file naming a policy does not contradict it: a scenario
/// is a portable artifact, and running one on a host build while saying so is legitimate.
///
/// When `requested` is `None`, defaults to [`bee_userspace::SandboxBackend::Ebpf`] (preserving all
/// existing fail-closed behavior).
pub fn resolve_enforcement(
    policy_configured: bool,
    explicit_policy: bool,
    requested: Option<bee_userspace::SandboxBackend>,
) -> Result<bee::session::Enforcement, EnforcementError> {
    use bee::session::Enforcement;
    use bee_userspace::SandboxBackend;

    let backend = requested.unwrap_or(SandboxBackend::Ebpf);
    match backend {
        SandboxBackend::Host => {
            if explicit_policy {
                return Err(EnforcementError {
                    detail: "--host / --sandbox host means run with no kernel scope, but a policy \
                             was configured. Asking for a policy and asking to run unenforced are \
                             contradictory: drop one."
                        .to_string(),
                    code: EX_USAGE,
                });
            }
            Ok(Enforcement::Host)
        }
        SandboxBackend::Ebpf => {
            if !cfg!(feature = "enforce") {
                let detail = if policy_configured {
                    "a policy is configured, but this `bee` was built without enforcement, so \
                     nothing would enforce it under `--sandbox ebpf`.\n  Rebuild with `--features \
                     enforce` on the nightly bpf toolchain,\n  or pass `--sandbox landlock` for \
                     unprivileged Linux enforcement,\n  or drop the policy and pass `--host` to run \
                     unenforced on purpose."
                } else {
                    "refusing to start an unenforced session.\n  This `bee` was built without \
                     enforcement, so tools would run as hardened host processes with no kernel \
                     scope.\n  Rebuild with `--features enforce`, pass `--sandbox landlock --policy \
                     <FILE>`, or pass `--host` to accept unenforced mode on purpose."
                };
                return Err(EnforcementError {
                    detail: detail.to_string(),
                    code: EX_USAGE,
                });
            }
            if !policy_configured {
                return Err(EnforcementError {
                    detail: "incomplete configuration:\n  - a policy — what the agent's tools are \
                             allowed to do\n      supply it with --policy <FILE>\n      or `[policy] \
                             path` in project configuration (.bee/config.toml)\n      or `[policy] \
                             path` in user configuration (~/.config/bee/config.toml)\n      or pass \
                             --host to run with no kernel scope on purpose"
                        .to_string(),
                    code: EX_USAGE,
                });
            }
            Ok(Enforcement::Kernel)
        }
        SandboxBackend::Landlock => {
            if !cfg!(target_os = "linux") {
                return Err(EnforcementError {
                    detail: "--sandbox landlock is only supported on Linux (fail-closed; never \
                             downgrades)"
                        .to_string(),
                    code: EX_UNSUPPORTED,
                });
            }
            if !policy_configured {
                return Err(EnforcementError {
                    detail: "--sandbox landlock requires a policy (--policy <FILE> or `[policy] \
                             path` in configuration)"
                        .to_string(),
                    code: EX_USAGE,
                });
            }
            Ok(Enforcement::Landlock)
        }
        SandboxBackend::Seatbelt => {
            if !cfg!(target_os = "macos") {
                return Err(EnforcementError {
                    detail: "--sandbox seatbelt is only supported on macOS (fail-closed; never \
                             downgrades)"
                        .to_string(),
                    code: EX_UNSUPPORTED,
                });
            }
            if !policy_configured {
                return Err(EnforcementError {
                    detail: "--sandbox seatbelt requires a policy (--policy <FILE> or `[policy] \
                             path` in configuration)"
                        .to_string(),
                    code: EX_USAGE,
                });
            }
            Ok(Enforcement::Seatbelt)
        }
    }
}

/// Refuse before starting if the chosen sandbox backend is not supported on this host.
pub fn require_backend_support(
    enforcement: bee::session::Enforcement,
) -> Result<(), EnforcementError> {
    match enforcement {
        bee::session::Enforcement::Host => Ok(()),
        bee::session::Enforcement::Kernel => {
            let support = bee_userspace::Engine::supported();
            if support.is_supported() {
                return Ok(());
            }
            Err(EnforcementError {
                detail: format!(
                    "refusing to run: kernel cannot enforce eBPF-LSM (fail-closed)\n{support}"
                ),
                code: EX_UNSUPPORTED,
            })
        }
        bee::session::Enforcement::Landlock => {
            #[cfg(target_os = "linux")]
            {
                if bee_userspace::landlock::probe_abi().is_none() {
                    return Err(EnforcementError {
                        detail: "refusing to run: Linux Landlock ABI v1+ is not active on this \
                                 kernel (fail-closed)"
                            .to_string(),
                        code: EX_UNSUPPORTED,
                    });
                }
                if !bee_userspace::seccomp::probe_seccomp() {
                    return Err(EnforcementError {
                        detail: "refusing to run: Linux seccomp filter support is unavailable on \
                                 this kernel (fail-closed)"
                            .to_string(),
                        code: EX_UNSUPPORTED,
                    });
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            Err(EnforcementError {
                detail: "refusing to run: --sandbox landlock is only supported on Linux \
                         (fail-closed)"
                    .to_string(),
                code: EX_UNSUPPORTED,
            })
        }
        bee::session::Enforcement::Seatbelt => {
            if bee_userspace::seatbelt::probe_available() {
                Ok(())
            } else {
                Err(EnforcementError {
                    detail: "refusing to run: macOS Seatbelt (/usr/bin/sandbox-exec) is not \
                             available on this host (fail-closed)"
                        .to_string(),
                    code: EX_UNSUPPORTED,
                })
            }
        }
    }
}

/// Say plainly, once, on stderr, that nothing is enforcing. A banner line is not enough: it scrolls
/// past, and it is invisible in a piped log.
pub fn announce_host_mode(command: &str) {
    eprintln!(
        "{command}: HOST MODE — no kernel scope is in effect. Tools run as hardened, \
         credential-stripped host processes with no capability enforcement."
    );
}

/// Exit code for an unsupported kernel/backend, matching `bee exec`.
pub const EX_UNSUPPORTED: u8 = 65;

#[cfg(test)]
mod tests {
    use super::*;
    use bee::session::Enforcement;
    use bee_userspace::SandboxBackend;

    #[test]
    fn merge_sandbox_flag_detects_host_conflicts() {
        assert_eq!(
            merge_sandbox_flag(None, true).ok(),
            Some(Some(SandboxBackend::Host))
        );
        assert_eq!(
            merge_sandbox_flag(Some(SandboxBackend::Host), true).ok(),
            Some(Some(SandboxBackend::Host))
        );
        assert_eq!(
            merge_sandbox_flag(Some(SandboxBackend::Landlock), false).ok(),
            Some(Some(SandboxBackend::Landlock))
        );
        for backend in [
            SandboxBackend::Ebpf,
            SandboxBackend::Landlock,
            SandboxBackend::Seatbelt,
        ] {
            let err = merge_sandbox_flag(Some(backend), true).unwrap_err();
            assert_eq!(err.code, EX_USAGE);
            assert!(err.detail.contains("conflicts"), "{}", err.detail);
        }
    }

    #[test]
    fn resolve_enforcement_is_fail_closed_across_backends() {
        // Host + explicit policy -> refused.
        let err = resolve_enforcement(true, true, Some(SandboxBackend::Host)).unwrap_err();
        assert_eq!(err.code, EX_USAGE);

        // Host without explicit policy -> Ok(Host).
        assert_eq!(
            resolve_enforcement(false, false, Some(SandboxBackend::Host)).ok(),
            Some(Enforcement::Host)
        );

        // Landlock without policy -> refused.
        let err = resolve_enforcement(false, false, Some(SandboxBackend::Landlock)).unwrap_err();
        #[cfg(target_os = "linux")]
        assert_eq!(err.code, EX_USAGE);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(err.code, EX_UNSUPPORTED);

        // Landlock with policy on Linux -> Ok(Landlock) even without `--features enforce`.
        #[cfg(target_os = "linux")]
        assert_eq!(
            resolve_enforcement(true, true, Some(SandboxBackend::Landlock)).ok(),
            Some(Enforcement::Landlock)
        );

        // Seatbelt on Linux -> refused fail-closed (EX_UNSUPPORTED), never downgrades.
        #[cfg(not(target_os = "macos"))]
        {
            let err = resolve_enforcement(true, true, Some(SandboxBackend::Seatbelt)).unwrap_err();
            assert_eq!(err.code, EX_UNSUPPORTED);
        }

        // Default (None => Ebpf) without enforce feature -> refused, never downgrades to landlock/host.
        #[cfg(not(feature = "enforce"))]
        {
            let err = resolve_enforcement(true, true, None).unwrap_err();
            assert_eq!(err.code, EX_USAGE);
        }
    }

    #[test]
    fn extra_key_envs_includes_credit_admin_keys() {
        let credits: bee::credits::CreditsConfig = toml::from_str(
            r#"
[anthropic]
admin_key_env = "CUSTOM_CREDITS_ADMIN_KEY"

[[anthropic.grant]]
name = "monthly"
amount_usd = 100.0
recurring = "monthly"
admin_key_env = "GRANT_ADMIN_KEY"
"#,
        )
        .expect("parse credits config");
        let vars = collect_extra_key_envs(
            &std::collections::BTreeMap::new(),
            &bee::siem_config::SiemConfig::default(),
            &credits,
        );
        assert!(vars.contains(&"CUSTOM_CREDITS_ADMIN_KEY".to_string()));
        assert!(vars.contains(&"GRANT_ADMIN_KEY".to_string()));
    }
}
