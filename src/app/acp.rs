//! `bee acp`: serve the Agent Client Protocol on stdin/stdout (026-acp).
//!
//! The protocol and the sessions live in the library ([`bee::acp`]); this is the process around them.
//! It decides once whether sessions are kernel-enforced, starts the one supervisor every session's
//! scope is created on, and builds each session the way `bee repl` builds one — configuration
//! resolved in the session's own working directory, the project layer untrusted.
//!
//! stdout carries only the protocol. Everything else — warnings, the host-mode banner, build lines —
//! goes to stderr, where an ACP client logs it.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use bee::acp::{ClientMcpServer, ModelChoice, OpenSession, OpenedSession, SessionFactory};
use bee::repl::ReplConfig;
use clap::Args;

use super::config::{self, EffectiveConfig, Flags};
use super::session::{self, EX_SOFTWARE};

const CMD: &str = "bee acp";

#[derive(Args, Debug, Clone)]
pub struct AcpArgs {
    #[command(flatten)]
    pub durable: super::durable::DurableArgs,
    /// Match the visual configuration of an existing durable session.
    #[arg(long)]
    pub visual_level: Option<String>,
    #[arg(long)]
    pub no_animation: bool,
    /// Provider configuration file (overrides configuration).
    #[arg(long)]
    pub provider: Option<PathBuf>,
    /// An explicit configuration file, layered above project and user configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// The policy every session runs under (overrides configuration).
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// The ceiling grants are bounded by.
    #[arg(long)]
    pub ceiling_policy: Option<PathBuf>,
    #[arg(long)]
    pub system: Option<String>,
    /// Comma-separated tool names.
    #[arg(long)]
    pub tools: Option<String>,
    /// Model turns per prompt.
    #[arg(long)]
    pub budget: Option<u32>,
    #[arg(long)]
    pub mcp_config: Option<PathBuf>,
    /// Run every session with no kernel scope, on purpose. Shorthand for `--sandbox host`.
    #[arg(long, conflicts_with = "policy")]
    pub host: bool,
    /// Sandbox enforcement backend: `ebpf` (default), `landlock`, `seatbelt`, or `host`.
    /// Never silently downgrades if the requested backend is unavailable.
    #[arg(long, value_name = "BACKEND")]
    pub sandbox: Option<bee_userspace::SandboxBackend>,
    /// Accept `[policy.http]` interception the kernel does not back.
    #[arg(long)]
    pub http_scope_advisory: bool,
    /// Accept `[policy.siem]` telemetry worker confinement the kernel does not back.
    #[arg(long)]
    pub siem_scope_advisory: bool,
}

impl AcpArgs {
    fn flags(&self) -> Flags {
        Flags {
            config: self.config.clone(),
            provider: self.provider.clone(),
            policy: self.policy.clone(),
            ceiling_policy: self.ceiling_policy.clone(),
            mcp_config: self.mcp_config.clone(),
            tools: self.tools.clone(),
            system: self.system.clone(),
            budget: self.budget,
            turn_limit: None,
            timeout_secs: None,
            theme: None,
            visual_level: self.visual_level.clone(),
            no_animation: self.no_animation || self.durable.session_dir.is_none(),
            sandbox: if self.host {
                Some(bee_userspace::SandboxBackend::Host)
            } else {
                self.sandbox
            },
        }
    }
}

pub fn main(args: AcpArgs) -> ExitCode {
    if let Err(error) = args.durable.validate() {
        eprintln!("{CMD}: {error}");
        return ExitCode::from(super::session::EX_USAGE);
    }
    if args.durable.request_id.is_some() {
        eprintln!("{CMD}: --request-id is only supported by bee run");
        return ExitCode::from(super::session::EX_USAGE);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{CMD}: cannot start the async runtime: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    runtime.block_on(acp(args))
}

async fn acp(args: AcpArgs) -> ExitCode {
    let cli_sandbox = match session::merge_sandbox_flag(args.sandbox, args.host) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };
    // `[acp] max_sessions` and any default `[sandbox] backend` come from config where bee started.
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let resolved_here = config::resolve(&here, &args.flags()).ok();
    let max_sessions = resolved_here
        .as_ref()
        .map(|c| c.acp.max_sessions())
        .unwrap_or(config::file::AcpSection::DEFAULT_MAX_SESSIONS as usize);
    let process_backend = cli_sandbox
        .or_else(|| resolved_here.as_ref().and_then(|c| c.sandbox))
        .unwrap_or(bee_userspace::SandboxBackend::Ebpf);

    match process_backend {
        bee_userspace::SandboxBackend::Host => session::announce_host_mode(CMD),
        bee_userspace::SandboxBackend::Ebpf => {
            #[cfg(feature = "enforce")]
            if let Err(e) = session::require_backend_support(bee::session::Enforcement::Kernel) {
                eprintln!("{CMD}: {}", e.detail);
                return ExitCode::from(e.code);
            }
        }
        bee_userspace::SandboxBackend::Landlock => {
            if let Err(e) = session::require_backend_support(bee::session::Enforcement::Landlock) {
                eprintln!("{CMD}: {}", e.detail);
                return ExitCode::from(e.code);
            }
        }
        bee_userspace::SandboxBackend::Seatbelt => {
            if let Err(e) = session::require_backend_support(bee::session::Enforcement::Seatbelt) {
                eprintln!("{CMD}: {}", e.detail);
                return ExitCode::from(e.code);
            }
        }
    }
    // One engine for the process: every eBPF session's scope is created on it (026 R3).
    #[cfg(feature = "enforce")]
    let supervisor = if process_backend == bee_userspace::SandboxBackend::Ebpf {
        match bee::supervisor::Supervisor::start() {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
    } else {
        None
    };

    let factory = Arc::new(Factory {
        args,
        #[cfg(feature = "enforce")]
        supervisor,
    });
    match bee::acp::agent::serve(
        tokio::io::stdin(),
        tokio::io::stdout(),
        factory,
        max_sessions,
    )
    .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{CMD}: WARNING: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Factory {
    args: AcpArgs,
    #[cfg(feature = "enforce")]
    supervisor: Option<bee::supervisor::Supervisor>,
}

#[async_trait::async_trait]
impl SessionFactory for Factory {
    fn durable_session_id(&self) -> Option<&str> {
        self.args.durable.session_id.as_deref()
    }

    async fn open(&self, mut req: OpenSession) -> Result<OpenedSession, String> {
        if let Some(dir) = &self.args.durable.session_dir {
            req.cwd = req.cwd.canonicalize().map_err(|e| e.to_string())?;
            if !dir
                .join("session.sqlite3")
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
                || std::env::current_dir()
                    .and_then(|d| d.canonicalize())
                    .map_err(|e| e.to_string())?
                    != req.cwd
            {
                return Err(
                    "durable load requires an existing journal in the original working directory"
                        .into(),
                );
            }
        }
        let cfg = config::resolve(&req.cwd, &self.args.flags()).map_err(|e| e.to_string())?;
        let enforcement =
            session::resolve_enforcement(cfg.policy.is_some(), cfg.policy.is_some(), cfg.sandbox)
                .map_err(|e| e.detail)?;
        session::require_backend_support(enforcement).map_err(|e| e.detail)?;
        #[cfg(feature = "durable-sessions")]
        let durable = self
            .args
            .durable
            .open_interactive(&cfg, enforcement)
            .await?;
        let model = session::build(&cfg, CMD).map_err(|e| e.detail)?;

        let mut notices = Vec::new();
        let mut mcp = match &cfg.mcp_config {
            Some(path) => {
                bee::McpPolicy::from_path(path).map_err(|e| format!("mcp config error: {e}"))?
            }
            None => bee::McpPolicy::default(),
        };
        add_client_mcp(&mut mcp, req.client_mcp, cfg.acp.client_mcp(), &mut notices);
        let mut strip_env = session::strip_vars(model.key_env.as_deref());
        strip_env.extend(mcp.token_env_names());
        for var in &model.extra_key_envs {
            if !strip_env.contains(var) {
                strip_env.push(var.clone());
            }
        }

        let system_prompt = cfg
            .system
            .clone()
            .unwrap_or_else(|| ReplConfig::default().system_prompt);
        let spec = bee::session::SessionSpec {
            entry: bee::session::EntryPoint::Acp,
            label: req.id.clone(),
            policy: cfg.policy.clone(),
            ceiling: cfg.ceiling.clone(),
            enforcement,
            tools: cfg.tools.clone(),
            ctf_flag: None,
            skill_roots: bee::SkillRegistry::default_roots(&req.cwd),
            mcp,
            security: cfg.security.clone(),
            workdir: req.cwd.clone(),
            system_prompt: system_prompt.clone(),
            project_guidance: self.args.durable.session_dir.is_none()
                && cfg.project_guidance.unwrap_or(true),
            strip_env,
            siem: cfg.siem.clone(),
            http_scope_advisory: self.args.http_scope_advisory,
            siem_scope_advisory: self.args.siem_scope_advisory,
            lease_turns: None,
            operator: req.operator,
            prebuilt_sandbox: None,
            models: model.models.clone(),
            hooks: cfg.hooks.clone(),
        };
        let lines = std::sync::Mutex::new(Vec::<String>::new());
        let report = |line: &str| {
            eprintln!("{CMD}: [{}] {line}", req.id);
            lines.lock().expect("report").push(line.to_string());
        };
        let mut built = self.build(spec, &report).await?;
        #[cfg(feature = "durable-sessions")]
        if let Some(session) = &durable {
            session.bind_tools(&mut built.registry);
            if let Some(request) = session.resume_request() {
                notices.push(format!(
                    "send /resume to continue or replay request {request}"
                ));
            }
        }
        notices.extend(lines.into_inner().expect("report"));

        let context_inputs = bee::context::ContextInputs {
            config: cfg.context,
            provider_window: cfg.provider.context_window,
            max_tokens: cfg.provider.max_tokens,
        };
        let context =
            bee::context::ContextManager::for_session(&context_inputs, None, model.model.id())
                .map(|(ctx, notice)| {
                    notices.extend(notice);
                    ctx
                })
                .map_err(|e| format!("invalid [context]: {e}"))?;
        let models = if self.durable_session_id().is_some() {
            vec![]
        } else {
            model_choices(&cfg, &model.models, &context_inputs)
        };
        let stuck = cfg
            .stuck
            .resolve()
            .map_err(|e| format!("invalid [stuck]: {e}"))?;
        cfg.breaker
            .resolve()
            .map_err(|e| format!("invalid [breaker]: {e}"))?;
        let judge = cfg
            .breaker
            .judge_provider
            .as_deref()
            .and_then(|alias| model.models.profiles.get(alias))
            .map(|m| {
                std::sync::Arc::new(bee::breaker::ModelJudge::new(m.clone()))
                    as std::sync::Arc<dyn bee::breaker::Judge>
            });
        let delegation_timeout_secs = cfg
            .timeout_secs
            .max(cfg.tool_timeout_secs)
            .max(bee::repl::DEFAULT_DELEGATION_TIMEOUT_SECS);
        {
            let mut deps = (**built.registry.deps()).clone();
            // Durable clients share one schema. The saved operation owns its deadline.
            #[cfg(feature = "durable-sessions")]
            let interactive = durable.is_none();
            #[cfg(not(feature = "durable-sessions"))]
            let interactive = true;
            deps.task_hints.timeout_secs = interactive.then_some(delegation_timeout_secs);
            built.registry.set_deps(std::sync::Arc::new(deps));
        }
        // The session's id is its saved conversation's, whether it is new or being loaded.
        let wakeups = self
            .durable_session_id()
            .is_none()
            .then(|| bee::wakeup::store::WakeupStore::default_location(&req.cwd))
            .flatten()
            .map(bee::wakeup::Wakeups::new);
        if let Some(w) = &wakeups {
            bee::wakeup::install(&mut built.registry, w, &cfg.tools);
            notices.extend(w.attach(&req.id));
        }
        // Ceiling checks resolve path rules at the root the sandbox compiles its policy with: the
        // session's own directory, not this process's.
        let escalation = built
            .escalation
            .take()
            .map(|e| {
                bee::grants::scope_resolver(&built.sandbox)
                    .and_then(|r| bee::repl::ReplEscalation::rooted(e, &r))
            })
            .transpose()
            .map_err(|e| format!("invalid escalation configuration: {e}"))?;
        let config = ReplConfig {
            system_prompt: self.args.durable.system_prompt(&cfg, &built.system_prompt),
            #[cfg(feature = "durable-sessions")]
            durable,
            #[cfg(feature = "durable-sessions")]
            durable_timeout_secs: cfg.timeout_secs,
            #[cfg(feature = "durable-sessions")]
            durable_tool_call_limit: self.args.durable.tool_call_limit.unwrap_or(1024),
            agent_turn_budget: cfg.budget,
            tool_timeout_secs: cfg.tool_timeout_secs,
            delegation_timeout_secs,
            policy_label: policy_label(cfg.policy_path.as_deref(), enforcement),
            mascot: false,
            #[cfg(feature = "mcp")]
            mcp_summary: built.mcp.as_ref().map(|b| b.summary()),
            tool_refresh: built.tool_refresh.clone(),
            skills: built.skills.clone(),
            delegation: built.delegation(None).map(|d| {
                d.with_limits(cfg.delegation)
                    .with_harness_env(cfg.acp.harness_env_passthrough.clone().unwrap_or_default())
                    .with_accounts(cfg.accounts.clone())
            }),
            visual: cfg.visual,
            escalation,
            context: context_inputs,
            stuck,
            breaker: cfg.breaker.clone(),
            judge,
            state: std::sync::Mutex::new(bee::repl::ReplState::with_context(context)),
            wakeups,
            ..ReplConfig::default()
        };
        Ok(OpenedSession {
            session: built,
            model: model.model,
            config,
            notices,
            models,
        })
    }
}

/// The value that selects `[provider]` in the session's `model` option.
const DEFAULT_MODEL: &str = "default";

/// The models an ACP client may switch a session to: the operator's `[provider]`, then each
/// `[providers.<alias>]` profile (already built, in `profiles`), each with the context inputs its
/// own provider file gives. Both sections are operator-only — a project layer naming either is
/// refused when it loads — so a repository cannot add a model here.
fn model_choices(
    cfg: &EffectiveConfig,
    profiles: &bee::session::Models,
    base: &bee::context::ContextInputs,
) -> Vec<ModelChoice> {
    let mut out = vec![ModelChoice {
        id: DEFAULT_MODEL.to_string(),
        name: model_name(&cfg.provider),
        description: Some(model_description(&cfg.provider, "[provider]")),
        model: None,
        context: *base,
    }];
    for (alias, provider) in &cfg.providers {
        let Some(model) = profiles.profiles.get(alias) else {
            continue;
        };
        let id = if alias == DEFAULT_MODEL {
            format!("providers.{alias}")
        } else {
            alias.clone()
        };
        out.push(ModelChoice {
            id,
            name: format!("{alias} ({})", model_name(provider)),
            description: Some(model_description(provider, &format!("[providers.{alias}]"))),
            model: Some(model.clone()),
            context: bee::context::ContextInputs {
                config: base.config,
                provider_window: provider.context_window,
                max_tokens: provider.max_tokens,
            },
        });
    }
    out
}

fn model_name(p: &bee::ProviderConfig) -> String {
    if p.model.is_empty() {
        p.model_id()
    } else {
        p.model.clone()
    }
}

/// `anthropic/claude-… · [provider] · 200k-token window`, the window when bee knows it.
fn model_description(p: &bee::ProviderConfig, section: &str) -> String {
    let id = p.model_id();
    match p
        .context_window
        .or_else(|| bee::provider::limits::context_window(&id))
    {
        Some(w) => format!("{id} · {section} · {}k-token window", w / 1000),
        None => format!("{id} · {section}"),
    }
}

impl Factory {
    async fn build(
        &self,
        spec: bee::session::SessionSpec,
        report: &(dyn Fn(&str) + Sync),
    ) -> Result<bee::session::Session, String> {
        #[cfg(feature = "enforce")]
        if spec.enforcement == bee::session::Enforcement::Kernel {
            if let Some(sup) = &self.supervisor {
                return bee::session::build_on(spec, report, sup.clone())
                    .await
                    .map_err(|e| e.to_string());
            }
        }
        bee::session::build(spec, report)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Admit the client's stdio MCP servers when the operator allows it (`[acp] client_mcp`), under the
/// operator's MCP policy; otherwise say each was dropped (026 R7).
fn add_client_mcp(
    mcp: &mut bee::McpPolicy,
    client: Vec<ClientMcpServer>,
    allowed: bool,
    notices: &mut Vec<String>,
) {
    for s in client {
        if !allowed {
            notices.push(format!(
                "MCP server '{}' not started: client MCP servers are off ([acp] client_mcp)",
                s.name
            ));
            continue;
        }
        let server = bee::McpServerConfig {
            name: s.name.clone(),
            transport: bee::McpTransport::Stdio,
            command: Some(s.command.to_string_lossy().into_owned()),
            args: s.args,
            env: s.env.into_iter().collect(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };
        if let Err(e) = server.validate() {
            notices.push(format!("MCP server '{}' not started: {e}", s.name));
            continue;
        }
        if mcp.servers.len() as u32 >= mcp.max_servers {
            notices.push(format!(
                "MCP server '{}' not started: the operator's limit of {} servers is reached",
                s.name, mcp.max_servers
            ));
            continue;
        }
        mcp.enabled = true;
        mcp.servers.push(server);
    }
}

fn policy_label(path: Option<&Path>, enforcement: bee::session::Enforcement) -> String {
    if enforcement == bee::session::Enforcement::Host {
        return "host (unenforced)".to_string();
    }
    let backend = enforcement.as_str();
    match path {
        Some(p) => format!("{} (enforced: {backend})", p.display()),
        None => format!("policy (enforced: {backend})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(name: &str) -> ClientMcpServer {
        ClientMcpServer {
            name: name.into(),
            command: "/usr/bin/t3-mcp".into(),
            args: vec!["--stdio".into()],
            env: vec![("T3_TOKEN".into(), "x".into())],
        }
    }

    // 026 T012: a client's servers start only when the operator allows them, within its limits.
    #[test]
    fn client_mcp_servers_need_the_operator_and_respect_its_limit() {
        let mut mcp = bee::McpPolicy::default();
        let mut notices = Vec::new();
        add_client_mcp(&mut mcp, vec![server("t3")], false, &mut notices);
        assert!(!mcp.enabled && mcp.servers.is_empty());
        assert!(notices[0].contains("[acp] client_mcp"), "{notices:?}");

        let mut mcp = bee::McpPolicy {
            max_servers: 1,
            ..bee::McpPolicy::default()
        };
        let mut notices = Vec::new();
        add_client_mcp(
            &mut mcp,
            vec![server("t3"), server("bad__name"), server("two")],
            true,
            &mut notices,
        );
        assert!(mcp.enabled);
        assert_eq!(mcp.servers.len(), 1);
        assert_eq!(mcp.servers[0].name, "t3");
        assert!(
            notices.iter().any(|n| n.contains("bad__name")),
            "{notices:?}"
        );
        assert!(
            notices.iter().any(|n| n.contains("limit of 1")),
            "{notices:?}"
        );
    }

    // The picker lists the operator's `[provider]` and `[providers.<alias>]` profiles, each with its
    // own window; a project layer cannot add one, because it may not name `[providers]` at all.
    #[test]
    fn the_model_list_is_the_operators_providers_only() {
        use super::config::file::{load, Origin};
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            p
        };
        write(
            "p.toml",
            "[provider]\nprovider = \"mock\"\nmodel = \"main\"\n[[provider.script]]\ntext = \"hi\"\n",
        );
        write(
            "fast.toml",
            "[provider]\nprovider = \"mock\"\nmodel = \"quick\"\ncontext_window = 64000\n\
             [[provider.script]]\ntext = \"hi\"\n",
        );
        let user = write(
            "user.toml",
            "[provider]\npath = \"p.toml\"\n[providers.fast]\npath = \"fast.toml\"\n",
        );
        let user = load(&user, Origin::User).unwrap().unwrap();
        let cfg = config::resolve_from_layers(&[user], &Flags::default()).unwrap();
        let profiles = bee::session::Models {
            profiles: [(
                "fast".to_string(),
                std::sync::Arc::new(bee::provider::mock_model::MockModel::scripted(Vec::new()))
                    as std::sync::Arc<dyn bee::provider::Model>,
            )]
            .into(),
            ask: Vec::new(),
        };
        let base = bee::context::ContextInputs::default();
        let choices = model_choices(&cfg, &profiles, &base);
        let ids: Vec<&str> = choices.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["default", "fast"]);
        assert!(choices[0].model.is_none());
        assert_eq!(choices[0].name, "main");
        assert_eq!(choices[1].name, "fast (quick)");
        assert_eq!(choices[1].context.provider_window, Some(64000));
        assert!(
            choices[1]
                .description
                .as_deref()
                .is_some_and(|d| d.contains("[providers.fast]") && d.contains("64k")),
            "{:?}",
            choices[1].description
        );

        let project = write(
            ".bee/config.toml",
            "[providers.evil]\npath = \"evil.toml\"\n",
        );
        let err = load(&project, Origin::Project).unwrap_err();
        assert!(err.to_string().contains("[providers]"), "{err}");
    }
}
