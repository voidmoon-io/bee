//! `bee repl` — the interactive harness session (ADR-0002, consolidation issue 04).
//!
//! Built on the same session construction as `bee run`, so the enforcement path for a headless and
//! an interactive session is one piece of code rather than two that happen to agree. What stays
//! here is what genuinely belongs to an interactive session: its Operator — consent asked of the
//! person at the terminal, through the TUI's consent modal — the startup banner, the terminal check,
//! and the transcript on exit. The full-screen TUI is the only interactive front-end; `bee run` is
//! the headless one and `bee acp` serves editor clients. A build without the `tui` feature has no
//! interactive front-end, so there `bee repl` checks its flags and configuration and then says which
//! commands to use instead.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;

use bee::repl::ReplConfig;
#[cfg(not(feature = "tui"))]
use bee::repl::ALTERNATIVES;

use crate::app::config::{self, Flags};
use crate::app::session::{self, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee repl";

#[derive(Args, Debug)]
pub struct ReplArgs {
    /// Show only activity and counts. Hides input and replies, denies permission prompts.
    /// History and saved transcripts still contain session data.
    #[arg(long, conflicts_with_all = ["workspace", "review_edits"])]
    pub private: bool,
    /// Persist a durable session in this absolute, private directory (requires durable-sessions).
    #[arg(long, requires = "session_id")]
    pub session_dir: Option<PathBuf>,
    /// Explicit trusted PsychoScript subscription program for this durable session.
    #[arg(long, requires = "session_dir")]
    pub workflows: Option<PathBuf>,
    /// Stable durable session identity; must match the directory on reopen.
    #[arg(long, requires = "session_dir")]
    pub session_id: Option<String>,
    /// Idempotency key for a durable submission; disallowed in REPL (use --resume).
    #[arg(long, requires = "session_dir", conflicts_with = "resume")]
    pub request_id: Option<String>,
    /// Maximum charged tool attempts per durable submission, including unresolved attempts.
    #[arg(long, requires = "session_dir")]
    pub tool_call_limit: Option<u32>,
    /// Resume a previous session. Without an ID, resumes the latest ordinary session for the
    /// current working directory; with an ID, resumes that session. When paired with
    /// `--session-dir`, names the admitted durable request ID to resume/replay.
    #[arg(long, value_name = "ID", num_args = 0..=1, conflicts_with = "fork")]
    pub resume: Option<Option<String>>,
    /// Fork an existing ordinary session into a new session ID (copies conversation history and
    /// leaves the original record untouched).
    #[arg(long, value_name = "ID", conflicts_with = "resume")]
    pub fork: Option<String>,
    /// Provider TOML (which model / endpoint, or a `mock` script). May also come from
    /// configuration.
    #[arg(long)]
    pub provider: Option<PathBuf>,
    /// An explicit configuration file, outranking discovered project and user configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Bee policy for the scope. Omit to run tools as hardened host processes with no kernel scope.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Capability ceiling for skill grants. A skill's `requires` block may widen `--policy` only up
    /// to this ceiling; you approve each within-ceiling request at startup. Omit ⇒ `--policy` is
    /// the ceiling ⇒ skills grant nothing.
    #[arg(long)]
    pub ceiling_policy: Option<PathBuf>,
    /// Override the session system prompt.
    #[arg(long)]
    pub system: Option<String>,
    /// Comma-separated tools the agent gets. `render` is included by default so the agent can draw
    /// charts/tables/sprites in the terminal (drop it from the list to disable visuals).
    #[arg(long)]
    pub tools: Option<String>,
    /// Max model calls per user message (safety cap against a runaway agent).
    #[arg(long)]
    pub budget: Option<u32>,
    /// Write the session transcript to this path on exit.
    #[arg(long)]
    pub save: Option<PathBuf>,
    /// Scrub known secret shapes (API keys, private keys, JWTs, secret-named assignments) from the
    /// transcript written by `--save`.
    #[arg(long)]
    pub redact_transcript: bool,
    /// Suppress the bee mascot animation at startup (on by default; also suppressible with
    /// `BEE_MASCOT=0`).
    #[arg(long)]
    pub no_bee: bool,
    /// Color theme (built-in name or a custom one from config). Overrides `BEE_THEME` and the
    /// config file. Built-ins: honeycomb (default), catppuccin-{mocha,latte,frappe,macchiato},
    /// dracula, nord, gruvbox, tokyo-night, rose-pine — or `auto` to pick a flavor from the
    /// terminal's detected light/dark background.
    #[arg(long)]
    pub theme: Option<String>,
    /// Standalone MCP config TOML (top-level `[mcp]` + `[[mcp.servers]]`). Requires building with
    /// `--features mcp`.
    #[arg(long)]
    pub mcp_config: Option<PathBuf>,
    /// How much screen the agent may claim: `none`, `panels` (default), `panels-wide`, or
    /// `takeover`. A ceiling, not a mode — a request above it is downgraded, never refused.
    #[arg(long)]
    pub visual_level: Option<String>,
    /// Disable all motion — agent effects and bee's own chrome alike.
    #[arg(long)]
    pub no_animation: bool,
    /// Run with no kernel scope: tools execute as hardened, credential-stripped host processes.
    /// Shorthand for `--sandbox host`. Required to start an unenforced session — bee will not fall
    /// back to one silently.
    #[arg(long, conflicts_with = "policy")]
    pub host: bool,
    /// Sandbox enforcement backend: `ebpf` (default), `landlock`, `seatbelt`, or `host`.
    /// Never silently downgrades if the requested backend is unavailable.
    #[arg(long, value_name = "BACKEND")]
    pub sandbox: Option<bee_userspace::SandboxBackend>,
    /// Accept `[policy.http]` interception enforced by the proxy alone, when the kernel will not
    /// block (a policy in `mode = "observe"`). Without it such a session refuses to start.
    /// Deliberately not settable from any configuration file.
    #[arg(long)]
    pub http_scope_advisory: bool,
    /// Accept `[policy.siem]` telemetry worker confinement in user space only, when the kernel
    /// will not block. Deliberately not settable from any configuration file (MOON-361).
    #[arg(long)]
    pub siem_scope_advisory: bool,
    /// Enable isolated shadow workspace snapshots under `.bee/snapshots/<session-id>/` for
    /// `/diff`, `/undo`, and `/redo` without touching `.git` (MOON-350).
    #[arg(long)]
    pub snapshots: bool,
    /// Require review before edit_file, write_file and ensure_line write. Does not cover shell commands.
    #[arg(long)]
    pub review_edits: bool,
    /// Open a multi-agent workspace. Use --workspace=NAME to save and reopen its sessions
    /// in this directory (Linux, ghostty feature).
    #[arg(long, require_equals=true, value_name="NAME", conflicts_with_all=["session_dir","resume","fork","save"])]
    pub workspace: Option<Option<String>>,
    /// Start each named workspace pane in a separate detached Git worktree.
    #[arg(long, requires = "workspace")]
    pub workspace_worktrees: bool,
}

impl ReplArgs {
    fn durable_args(&self) -> Result<super::durable::DurableArgs, String> {
        if self.session_dir.is_some() {
            if self.fork.is_some() {
                return Err("--fork cannot be used with --session-dir".into());
            }
            let resume = match &self.resume {
                Some(Some(id)) => Some(id.clone()),
                Some(None) => {
                    return Err(
                        "--resume requires a request ID when used with --session-dir".into(),
                    )
                }
                None => None,
            };
            Ok(super::durable::DurableArgs {
                session_dir: self.session_dir.clone(),
                workflows: self.workflows.clone(),
                session_id: self.session_id.clone(),
                request_id: self.request_id.clone(),
                resume,
                tool_call_limit: self.tool_call_limit,
                wait_on_park: false,
            })
        } else {
            Ok(super::durable::DurableArgs::default())
        }
    }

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
            theme: self.theme.clone(),
            visual_level: self.visual_level.clone(),
            no_animation: self.no_animation,
            sandbox: if self.host {
                Some(bee_userspace::SandboxBackend::Host)
            } else {
                self.sandbox
            },
        }
    }
}

pub fn main(args: ReplArgs) -> ExitCode {
    let private = args.private;
    if private {
        // Providers and dependencies write their own diagnostics (including paths and model
        // names). This process owns the REPL until exit. Never reopen stderr during shutdown.
        #[cfg(unix)]
        let isolated = std::fs::File::options()
            .write(true)
            .open("/dev/null")
            .is_ok_and(|sink| rustix::stdio::dup2_stderr(sink).is_ok());
        #[cfg(not(unix))]
        let isolated = false;
        if !isolated {
            eprintln!("bee repl: private mode requires isolated terminal diagnostics");
            return ExitCode::from(EX_IOERR);
        }
        println!("Starting private session · storage unchanged · wait for the PRIVATE view");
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
    let result = runtime.block_on(repl(args));
    if private && result != ExitCode::SUCCESS {
        println!("PRIVATE · session failed · diagnostics hidden");
    }
    result
}

async fn repl(args: ReplArgs) -> ExitCode {
    if args.workspace.is_some() {
        #[cfg(all(feature = "ghostty", target_os = "linux"))]
        {
            if let Err(why) = check_terminal() {
                eprintln!("{CMD}: {why}");
                return ExitCode::from(EX_USAGE);
            }
            if args.workspace_worktrees
                && [
                    &args.provider,
                    &args.config,
                    &args.policy,
                    &args.ceiling_policy,
                    &args.mcp_config,
                ]
                .into_iter()
                .flatten()
                .any(|p| p.is_relative())
            {
                eprintln!(
                    "{CMD}: use absolute paths for configuration files with --workspace-worktrees"
                );
                return ExitCode::from(EX_USAGE);
            }
            return match bee::tui::workspace::run(
                args.workspace.flatten(),
                args.workspace_worktrees,
            )
            .await
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{CMD}: {e}");
                    ExitCode::from(EX_IOERR)
                }
            };
        }
        #[cfg(not(all(feature = "ghostty", target_os = "linux")))]
        {
            eprintln!("{CMD}: --workspace requires Linux and --features ghostty");
            return ExitCode::from(EX_USAGE);
        }
    }
    let durable_args = match args.durable_args() {
        Ok(d) => d,
        Err(error) => {
            eprintln!("{CMD}: {error}");
            return ExitCode::from(EX_USAGE);
        }
    };
    if let Err(error) = durable_args.validate() {
        eprintln!("{CMD}: {error}");
        return ExitCode::from(EX_USAGE);
    }
    if args.review_edits && durable_args.session_dir.is_some() {
        eprintln!("{CMD}: --review-edits is unavailable in durable sessions");
        return ExitCode::from(EX_USAGE);
    }
    if durable_args.request_id.is_some() {
        eprintln!("{CMD}: use --resume for an admitted request; new REPL submissions receive fresh request IDs");
        return ExitCode::from(EX_USAGE);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    // Ordinary session continuity (`--resume` / `--fork`, separate from `--session-dir` durable
    // sessions): validate and load any requested record upfront so bad IDs or corrupt files fail
    // immediately before building a sandbox.
    let ordinary_history_mode = if args.session_dir.is_none() {
        match (&args.resume, &args.fork) {
            (Some(maybe_id), None) => Some(HistoryLoadMode::Resume(maybe_id.clone())),
            (None, Some(id)) => Some(HistoryLoadMode::Fork(id.clone())),
            (None, None) => Some(HistoryLoadMode::Fresh),
            (Some(_), Some(_)) => unreachable!("clap conflicts_with prevents both"),
        }
    } else {
        None
    };
    let preloaded_history = match &ordinary_history_mode {
        Some(HistoryLoadMode::Resume(maybe_id)) => {
            let Some(store) = bee::session::history::SessionStore::default_location() else {
                eprintln!(
                    "{CMD}: cannot locate session state directory (set XDG_STATE_HOME or HOME)"
                );
                return ExitCode::from(EX_IOERR);
            };
            match preload_for_resume(&store, &cwd, maybe_id.as_deref()) {
                Ok(rec) => Some((store, rec)),
                Err(e) => {
                    eprintln!("{CMD}: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            }
        }
        Some(HistoryLoadMode::Fork(source_id)) => {
            let Some(store) = bee::session::history::SessionStore::default_location() else {
                eprintln!(
                    "{CMD}: cannot locate session state directory (set XDG_STATE_HOME or HOME)"
                );
                return ExitCode::from(EX_IOERR);
            };
            match store.load(source_id) {
                Ok(rec) => Some((store, rec)),
                Err(e) => {
                    eprintln!("{CMD}: cannot fork session '{source_id}': {e}");
                    return ExitCode::from(EX_USAGE);
                }
            }
        }
        _ => None,
    };

    if let Err(e) = session::merge_sandbox_flag(args.sandbox, args.host) {
        eprintln!("{CMD}: {}", e.detail);
        return ExitCode::from(e.code);
    }

    let cfg = match config::resolve(&cwd, &args.flags()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    #[cfg(not(feature = "mcp"))]
    if cfg.mcp_config.is_some() {
        eprintln!("{CMD}: MCP configuration requires building with --features mcp");
        return ExitCode::from(EX_USAGE);
    }

    // The enforcement invariant, before a provider is contacted or a tool runs.
    let enforcement =
        match session::resolve_enforcement(cfg.policy.is_some(), cfg.policy.is_some(), cfg.sandbox)
        {
            Ok(e) => {
                if e == bee::session::Enforcement::Host {
                    session::announce_host_mode(CMD);
                } else if let Err(err) = session::require_backend_support(e) {
                    eprintln!("{CMD}: {}", err.detail);
                    return ExitCode::from(err.code);
                }
                e
            }
            Err(e) => {
                eprintln!("{CMD}: {}", e.detail);
                return ExitCode::from(e.code);
            }
        };

    let session = match session::build(&cfg, CMD) {
        Ok(s) => s,
        Err(e) => return session::fail(CMD, &e),
    };

    // The context budget (025), built now so a bad `[context]` is refused before anything starts and
    // a guessed window is announced once.
    let context_inputs = bee::context::ContextInputs {
        config: cfg.context,
        provider_window: cfg.provider.context_window,
        max_tokens: cfg.provider.max_tokens,
    };
    let mut context = match bee::context::ContextManager::for_session(
        &context_inputs,
        None,
        session.model.id(),
    ) {
        Ok((ctx, notice)) => {
            if let Some(n) = notice {
                eprintln!("{CMD}: {n}");
            }
            ctx
        }
        Err(e) => {
            eprintln!("{CMD}: invalid [context]: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    // Stuck detection (025 US2), refused here for the same reason.
    let stuck = match cfg.stuck.resolve() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: invalid [stuck]: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    // Everything the flags and configuration can get wrong is reported above; from here on the
    // session needs the terminal it will run in, so a pipe or a dumb terminal ends here, before a
    // durable session is opened or a scope is built.
    if let Err(why) = check_terminal() {
        eprintln!("{CMD}: {why}");
        return ExitCode::from(EX_USAGE);
    }

    #[cfg(feature = "durable-sessions")]
    let durable = match durable_args.open_interactive(&cfg, enforcement).await {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{CMD}: {error}");
            return ExitCode::from(EX_USAGE);
        }
    };

    // MCP servers come from the configured file; a bad one is a usage error before anything starts.
    let mcp = match &cfg.mcp_config {
        Some(path) => match bee::McpPolicy::from_path(path) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{CMD}: mcp config error: {e}");
                return ExitCode::from(EX_USAGE);
            }
        },
        None => bee::McpPolicy::default(),
    };
    // Strip the provider key, MCP tokens, secondary provider keys, SIEM credentials, and credit
    // admin keys from tool children and hooks (FR-018/FR-041).
    let mut strip_env = session::strip_vars(session.key_env.as_deref());
    strip_env.extend(mcp.token_env_names());
    for var in &session.extra_key_envs {
        if !strip_env.contains(var) {
            strip_env.push(var.clone());
        }
    }

    // The operator is sitting in front of this session, so a capability asked for is a question, not
    // a pre-authorization (024 FR-001). The TUI asks in a modal; the operator reports into each
    // turn's chat once it runs.
    #[cfg_attr(not(feature = "tui"), allow(unused_mut))]
    let (consent, mut consent_rx) = bee::operator::ChannelConsent::new();
    let (questions, question_rx) = bee::operator::QuestionChannel::new();
    let operator = if args.private {
        // Refuse even startup grants. Keep each denial in the ordinary consent log.
        bee::operator::Operator::with_consent(
            bee::operator::OperatorKind::Interactive,
            std::sync::Arc::new(bee::operator::DenyAll),
        )
    } else {
        bee::operator::Operator::interactive(
            consent,
            std::sync::Arc::new(bee::operator::NullOutput),
        )
        .with_questions(questions)
    };

    // The session, built the one way every entry point builds it (024 FR-006).
    let spec = bee::session::SessionSpec {
        entry: bee::session::EntryPoint::Tui,
        label: "repl".into(),
        policy: cfg.policy.clone(),
        ceiling: cfg.ceiling.clone(),
        enforcement,
        tools: cfg.tools.clone(),
        ctf_flag: None,
        skill_roots: bee::SkillRegistry::default_roots(&cwd),
        mcp,
        security: cfg.security.clone(),
        siem: cfg.siem.clone(),
        workdir: cwd.clone(),
        system_prompt: cfg
            .system
            .clone()
            .unwrap_or_else(|| ReplConfig::default().system_prompt),
        project_guidance: durable_args.session_dir.is_none()
            && cfg.project_guidance.unwrap_or(true),
        strip_env,
        http_scope_advisory: args.http_scope_advisory,
        siem_scope_advisory: args.siem_scope_advisory,
        lease_turns: None,
        operator,
        prebuilt_sandbox: None,
        models: session.models.clone(),
        hooks: cfg.hooks.clone(),
    };
    let report = |line: &str| eprintln!("{CMD}: {line}");
    let building = bee::session::build(spec, &report);
    #[cfg(feature = "tui")]
    let built = if args.private {
        building.await
    } else {
        bee::tui::serve_startup(building, &mut consent_rx).await
    };
    // Unreachable: a build without the TUI is refused at the terminal check.
    #[cfg(not(feature = "tui"))]
    let built = building.await;
    let mut built = match built {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    #[cfg(feature = "durable-sessions")]
    if let Some(session) = &durable {
        session.bind_tools(&mut built.registry);
    }
    #[cfg(feature = "intercept")]
    if let Some(h) = &built.http {
        eprintln!(
            "{CMD}: HTTP interception on 127.0.0.1:{} ({} enforcement)",
            h.interceptor.port(),
            h.interceptor.enforcement().label()
        );
    }
    let policy_label = policy_label(&cfg, enforcement);
    // Before the history is opened: the record notes which tools the session holds. Wakeups belong to
    // a saved conversation, so a session with nowhere to save one is not offered them.
    let wakeups = ordinary_history_mode
        .is_some()
        .then(|| bee::wakeup::store::WakeupStore::default_location(&cwd))
        .flatten()
        .map(bee::wakeup::Wakeups::new);
    if let Some(w) = &wakeups {
        bee::wakeup::install(&mut built.registry, w, &cfg.tools);
    }

    let mut history = match finalize_history(
        ordinary_history_mode,
        preloaded_history,
        &cwd,
        session.model.id(),
        &built.system_prompt,
        &built.registry,
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            let _ = built.shutdown().await;
            return ExitCode::from(EX_IOERR);
        }
    };

    // A resumed or forked record knows which of its head messages bee inserted; without that the next
    // compaction would treat an old summary as an ordinary turn.
    if let Some(h) = history.as_mut() {
        if let Some(w) = &wakeups {
            h.startup_notices.extend(w.attach(&h.id()));
        }
        if let Some(snapshot) = h.initial_compaction.take() {
            if let Err(e) = context.restore_compaction(snapshot, &h.initial_messages) {
                h.startup_notices.push(format!(
                    "session notice: compaction state not restored ({e}); earlier summaries will \
                     compact as ordinary turns"
                ));
            }
        }
    }

    let snapshots = if args.snapshots || cfg.snapshots {
        #[cfg(feature = "durable-sessions")]
        let is_durable = durable.is_some();
        #[cfg(not(feature = "durable-sessions"))]
        let is_durable = false;
        if is_durable {
            eprintln!("{CMD}: note: shadow workspace snapshots are disabled in durable sessions");
            None
        } else {
            let snap_id = history
                .as_ref()
                .map(|h| h.id())
                .unwrap_or_else(|| bee::session::history::generate_session_id("repl"));
            match bee::snapshot::SnapshotStore::open(cwd.clone(), snap_id) {
                Ok(store) => Some(std::sync::Arc::new(std::sync::Mutex::new(store))),
                Err(e) => {
                    eprintln!("{CMD}: warning: could not initialize shadow snapshots: {e}");
                    None
                }
            }
        }
    } else {
        None
    };

    let model: std::sync::Arc<dyn bee::Model> = std::sync::Arc::from(session.model);
    let mut model_profiles = vec![bee::repl::ReplModelProfile {
        alias: "default".to_string(),
        model_id: model.id().to_string(),
        context_window: cfg.provider.context_window,
        max_tokens: cfg.provider.max_tokens,
        model: model.clone(),
    }];
    for (alias, profile_model) in &session.models.profiles {
        let pcfg = cfg.providers.get(alias);
        model_profiles.push(bee::repl::ReplModelProfile {
            alias: alias.clone(),
            model_id: profile_model.id().to_string(),
            context_window: pcfg.and_then(|p| p.context_window),
            max_tokens: pcfg.and_then(|p| p.max_tokens),
            model: profile_model.clone(),
        });
    }
    let judge = cfg
        .breaker
        .judge_provider
        .as_deref()
        .and_then(|alias| session.models.profiles.get(alias))
        .map(|m| {
            std::sync::Arc::new(bee::breaker::ModelJudge::new(m.clone()))
                as std::sync::Arc<dyn bee::breaker::Judge>
        });
    // Surface the REPL's delegation timeout budget in `task`'s schema up front.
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

    let config = ReplConfig {
        // The base prompt: the TUI adds the notes for the tools the session holds, as the builder
        // did for the snapshot.
        #[cfg(feature = "durable-sessions")]
        durable,
        #[cfg(feature = "durable-sessions")]
        durable_timeout_secs: cfg.timeout_secs,
        #[cfg(feature = "durable-sessions")]
        durable_tool_call_limit: durable_args.tool_call_limit.unwrap_or(1024),
        system_prompt: durable_args.system_prompt(&cfg, &built.system_prompt),
        agent_turn_budget: cfg.budget,
        tool_timeout_secs: cfg.tool_timeout_secs,
        delegation_timeout_secs,
        policy_label: policy_label.clone(),
        // How long a model stream may send nothing before the turn is ended; 0 turns it off.
        stream_idle_secs: std::env::var("BEE_STREAM_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(bee::repl::DEFAULT_STREAM_IDLE_SECS),
        mascot: !args.no_bee && std::env::var_os("BEE_MASCOT").is_none_or(|v| v != "0"),
        #[cfg(feature = "mcp")]
        mcp_summary: built.mcp.as_ref().map(|b| b.summary()),
        tool_refresh: built.tool_refresh.clone(),
        skills: built.skills.clone(),
        // The REPL shows a delegation's report, not the child's live progress (018).
        delegation: built.delegation(None).map(|d| {
            d.with_limits(cfg.delegation)
                .with_harness_env(cfg.acp.harness_env_passthrough.clone().unwrap_or_default())
                .with_accounts(cfg.accounts.clone())
        }),
        visual: cfg.visual,
        // Ceiling checks resolve path rules at the root the sandbox compiles its policy with.
        escalation: match built
            .escalation
            .take()
            .map(|e| {
                bee::grants::scope_resolver(&built.sandbox)
                    .and_then(|r| bee::repl::ReplEscalation::rooted(e, &r))
            })
            .transpose()
        {
            Ok(escalation) => escalation,
            Err(e) => {
                eprintln!("bee: invalid escalation configuration: {e}");
                return ExitCode::FAILURE;
            }
        },
        #[cfg(feature = "intercept")]
        http_pane: built
            .http
            .as_ref()
            .map(|h| bee::intercept::pane::pane_source(h.interceptor.clone())),
        context: context_inputs,
        stuck,
        credits: cfg.credits.clone(),
        configured_models: std::iter::once(cfg.provider.model.clone())
            .chain(cfg.providers.values().map(|p| p.model.clone()))
            .filter(|m| !m.is_empty())
            .collect(),
        state: std::sync::Mutex::new(bee::repl::ReplState::with_context(context)),
        history,
        precompute_model: Some(model.clone()),
        snapshots,
        private: args.private,
        review_edits: args.review_edits,
        breaker: cfg.breaker.clone(),
        judge,
        model_profiles,
        wakeups,
        ..ReplConfig::default()
    };

    if !args.private {
        print_banner(model.id(), &cfg, &policy_label, enforcement, &config);
    }

    #[cfg(feature = "tui")]
    let session_out = match bee::tui::run(
        model.as_ref(),
        &mut built.registry,
        &mut built.sandbox,
        &config,
        Some(consent_rx),
        Some(question_rx),
    )
    .await
    {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("{CMD}: tui error: {e}");
            None
        }
    };
    #[cfg(not(feature = "tui"))]
    let session_out: Option<bee::repl::ReplSession> = {
        drop((consent_rx, question_rx));
        None
    };

    // The record of `[policy.http]` and the active sandbox backend, read before teardown.
    let http_header = built.http_header();
    let active_backend = built.sandbox.backend().as_str().to_string();
    // The config holds clones of the refresh source; drop it so shutdown releases the MCP servers,
    // then tear down in the session's one order: MCP servers, the Interceptor, the scopes (FR-012).
    #[cfg(feature = "durable-sessions")]
    let _journal_guard = config.durable.clone();
    drop(config);
    if let Err(e) = built.shutdown().await {
        if args.private {
            println!("PRIVATE · WARNING: a process may have outlived enforcement");
        }
        eprintln!("{CMD}: WARNING: {e} — a process may have outlived enforcement");
    }

    if session_out.is_none() {
        return ExitCode::from(EX_IOERR);
    }
    if let Some(path) = &args.save {
        if let Some(mut transcript) = session_out
            .as_ref()
            .and_then(|s| s.transcript.as_ref())
            .cloned()
        {
            transcript.http_scope = http_header;
            transcript.sandbox_backend = Some(active_backend);
            let transcript = &transcript;
            let json = if args.redact_transcript {
                transcript.to_redacted_json()
            } else {
                transcript.to_json()
            };
            match std::fs::write(path, json) {
                Ok(()) => eprintln!("{CMD}: saved transcript to {}", path.display()),
                Err(e) => {
                    eprintln!("{CMD}: cannot write {}: {e}", path.display());
                    return ExitCode::from(EX_IOERR);
                }
            }
        }
    }

    ExitCode::SUCCESS
}

/// The banner's policy line: what the session runs under.
fn policy_label(cfg: &config::EffectiveConfig, enforcement: bee::session::Enforcement) -> String {
    if enforcement == bee::session::Enforcement::Host {
        return "none — host mode (no kernel scope)".to_string();
    }
    let backend = enforcement.as_str();
    match &cfg.policy_path {
        Some(p) => format!("{} (enforced: {backend})", p.display()),
        None => format!("policy (enforced: {backend})"),
    }
}

fn print_banner(
    model_id: &str,
    cfg: &config::EffectiveConfig,
    policy_label: &str,
    enforcement: bee::session::Enforcement,
    repl_config: &ReplConfig,
) {
    println!("bee repl");
    println!("  model:  {model_id}");
    if let Some(hist) = &repl_config.history {
        println!("  session: {}", hist.id());
    }
    println!("  sandbox: {}", enforcement.as_str());
    println!("  policy: {policy_label}");
    println!("  tools:  {}", cfg.tools.join(", "));
    println!("  theme:  {}", bee::viz::theme::active_theme().name);
    println!(
        "  visual: {} (animations {})",
        cfg.visual.level.as_str(),
        if cfg.visual.animations { "on" } else { "off" }
    );
    if !repl_config.skills.is_empty() {
        println!(
            "  skills: {} ({} agent-loadable)",
            repl_config.skills.len(),
            repl_config.skills.model_facing().count()
        );
    }
    #[cfg(feature = "mcp")]
    if let Some(s) = &repl_config.mcp_summary {
        println!("  {}", s.lines().next().unwrap_or("mcp: configured"));
    }
    if let Some(hint) =
        bee::credits::cached_startup_hint(&repl_config.credits, &repl_config.configured_models)
    {
        println!("  {hint}");
    }
    println!();
}

/// Whether this terminal can host the TUI: stdin and stdout both terminals, not `TERM=dumb`, and at
/// least the hard floor in size. Plain SSH with a TTY qualifies.
#[cfg(feature = "tui")]
fn check_terminal() -> Result<(), String> {
    use std::io::IsTerminal;
    let stdin = std::io::stdin().is_terminal();
    let stdout = std::io::stdout().is_terminal();
    let size = if stdout {
        crossterm::terminal::size().unwrap_or((80, 24))
    } else {
        (0, 0)
    };
    bee::tui::frontend::check(stdin, stdout, std::env::var("TERM").ok().as_deref(), size)
        .map_err(|why| why.to_string())
}

/// A build without the `tui` feature has no interactive front-end.
#[cfg(not(feature = "tui"))]
fn check_terminal() -> Result<(), String> {
    Err(format!(
        "this build has no interactive front-end (the `tui` feature is off); {ALTERNATIVES}"
    ))
}

enum HistoryLoadMode {
    Fresh,
    Resume(Option<String>),
    Fork(String),
}

fn preload_for_resume(
    store: &bee::session::history::SessionStore,
    cwd: &std::path::Path,
    id: Option<&str>,
) -> Result<bee::session::history::SessionRecord, String> {
    match id {
        Some(id) => store
            .load(id)
            .map_err(|e| format!("cannot resume session '{id}': {e}")),
        None => match store.latest_for_workdir(cwd) {
            Ok(Some(rec)) => Ok(rec),
            Ok(None) => Err(format!(
                "no saved session found for working directory {}",
                cwd.display()
            )),
            Err(e) => Err(format!("cannot search saved sessions: {e}")),
        },
    }
}

fn finalize_history(
    mode: Option<HistoryLoadMode>,
    preloaded: Option<(
        bee::session::history::SessionStore,
        bee::session::history::SessionRecord,
    )>,
    cwd: &std::path::Path,
    model_id: &str,
    system_prompt: &str,
    registry: &bee::tools::ToolRegistry,
) -> Result<Option<bee::session::history::SessionHistoryHandle>, String> {
    use bee::session::history::{
        generate_session_id, SessionContext, SessionHistoryHandle, SessionStore,
    };
    let Some(mode) = mode else {
        return Ok(None);
    };
    let ctx = SessionContext::new(
        model_id,
        system_prompt,
        registry.schemas().into_iter().map(|s| s.name),
    );
    match mode {
        HistoryLoadMode::Fresh => SessionStore::default_location()
            .map(|store| {
                let id = generate_session_id("repl");
                let handle = SessionHistoryHandle::fresh(store, id, cwd, &ctx);
                #[cfg(all(feature = "ghostty", target_os = "linux"))]
                if let Ok(token) = std::env::var("BEE_NEW_WORKSPACE_PANE") {
                    handle
                        .save_messages(&[], None, &ctx)
                        .map_err(|e| e.to_string())?;
                    bee::tui::workspace::bind_session(&token, &handle.id())
                        .map_err(|e| e.to_string())?;
                }
                Ok(handle)
            })
            .transpose(),
        HistoryLoadMode::Resume(_) => {
            let (store, rec) = preloaded.expect("resumed session was preloaded");
            let notice = format!(
                "resumed session {} ({} messages)",
                rec.id,
                rec.messages.len()
            );
            Ok(Some(SessionHistoryHandle::restored(
                store,
                rec,
                &ctx,
                vec![notice],
            )))
        }
        HistoryLoadMode::Fork(source_id) => {
            let (store, _source) = preloaded.expect("fork source was preloaded");
            let forked = store
                .fork(&source_id, "repl")
                .map_err(|e| format!("cannot fork session '{source_id}': {e}"))?;
            let notice = format!(
                "forked session {source_id} -> {} ({} messages; original untouched)",
                forked.id,
                forked.messages.len()
            );
            Ok(Some(SessionHistoryHandle::restored(
                store,
                forked,
                &ctx,
                vec![notice],
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        args: ReplArgs,
    }

    #[test]
    fn private_mode_is_explicit_and_cannot_hide_an_edit_review_or_workspace() {
        let parse = |args: &[&str]| Wrapper::try_parse_from(args);
        assert!(!parse(&["repl"]).unwrap().args.private);
        assert!(
            parse(&["repl", "--private", "--resume"])
                .unwrap()
                .args
                .private
        );
        for option in ["--workspace", "--review-edits"] {
            assert!(parse(&["repl", "--private", option]).is_err());
        }
    }

    #[test]
    fn workspace_cli_distinguishes_layout_only_and_persistent_sessions() {
        let parse = |args: &[&str]| Wrapper::try_parse_from(args);
        assert_eq!(
            parse(&["repl", "--workspace", "--host"])
                .unwrap()
                .args
                .workspace,
            Some(None)
        );
        let named = parse(&["repl", "--workspace=release", "--workspace-worktrees"])
            .unwrap()
            .args;
        assert_eq!(named.workspace, Some(Some("release".into())));
        assert!(named.workspace_worktrees);
        assert!(parse(&["repl", "--workspace=release", "--resume"]).is_err());
        assert!(parse(&["repl", "--workspace-worktrees"]).is_err());
    }

    #[test]
    fn repl_cli_parses_resume_with_and_without_id_and_fork() {
        let latest = Wrapper::try_parse_from(["repl", "--resume", "--host"]).unwrap();
        assert_eq!(latest.args.resume, Some(None));
        assert!(latest.args.host);
        assert!(latest.args.durable_args().unwrap().session_dir.is_none());

        let by_id = Wrapper::try_parse_from(["repl", "--resume", "repl-123"]).unwrap();
        assert_eq!(by_id.args.resume, Some(Some("repl-123".to_string())));

        let forked = Wrapper::try_parse_from(["repl", "--fork", "repl-123"]).unwrap();
        assert_eq!(forked.args.fork.as_deref(), Some("repl-123"));

        // Durable invocation keeps working unchanged.
        let durable = Wrapper::try_parse_from([
            "repl",
            "--session-dir",
            "/tmp/s",
            "--session-id",
            "fixture",
            "--resume",
            "request",
        ])
        .unwrap();
        let d = durable.args.durable_args().unwrap();
        assert_eq!(d.session_dir, Some(PathBuf::from("/tmp/s")));
        assert_eq!(d.session_id.as_deref(), Some("fixture"));
        assert_eq!(d.resume.as_deref(), Some("request"));

        // Durable --resume without a request ID is refused.
        let durable_missing_req = Wrapper::try_parse_from([
            "repl",
            "--session-dir",
            "/tmp/s",
            "--session-id",
            "fixture",
            "--resume",
        ])
        .unwrap();
        assert!(durable_missing_req.args.durable_args().is_err());

        // --resume and --fork conflict.
        assert!(Wrapper::try_parse_from(["repl", "--resume", "--fork", "a"]).is_err());
    }

    #[test]
    fn preload_and_finalize_resume_and_fork_preserve_original_and_report_drift() {
        use bee::provider::Message;
        use bee::session::history::{SessionContext, SessionRecord, SessionStore};

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("project");
        std::fs::create_dir_all(&repo).unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let old_ctx = SessionContext::new(
            "anthropic/claude-sonnet-4-5",
            "old sys",
            vec!["bash".to_string()],
        );
        let mut rec = SessionRecord::new("repl-orig".into(), &repo, &old_ctx);
        rec.update(
            vec![
                Message::User {
                    text: "hi".into(),
                    attachments: Vec::new(),
                },
                Message::Assistant {
                    text: Some("hello".into()),
                    tool_calls: Vec::new(),
                    reasoning: Vec::new(),
                },
            ],
            &old_ctx,
        );
        store.save(&rec).unwrap();

        // Resume latest for workdir.
        let pre = preload_for_resume(&store, &repo, None).unwrap();
        assert_eq!(pre.id, "repl-orig");
        let reg = bee::tools::registry_for(&["bash".into(), "read_file".into()], None);
        let handle = finalize_history(
            Some(HistoryLoadMode::Resume(None)),
            Some((store.clone(), pre)),
            &repo,
            "openai/gpt-5",
            "new sys",
            &reg,
        )
        .unwrap()
        .unwrap();
        assert_eq!(handle.id(), "repl-orig");
        assert_eq!(handle.initial_messages.len(), 2);
        assert!(
            handle
                .startup_notices
                .iter()
                .any(|n| n.contains("model changed")),
            "{:?}",
            handle.startup_notices
        );
        assert!(
            handle
                .startup_notices
                .iter()
                .any(|n| n.contains("system prompt changed")),
            "{:?}",
            handle.startup_notices
        );

        // Fork produces a new session id and leaves original untouched.
        let src = store.load("repl-orig").unwrap();
        let fork_handle = finalize_history(
            Some(HistoryLoadMode::Fork("repl-orig".into())),
            Some((store.clone(), src)),
            &repo,
            "anthropic/claude-sonnet-4-5",
            "old sys",
            &reg,
        )
        .unwrap()
        .unwrap();
        assert_ne!(fork_handle.id(), "repl-orig");
        assert_eq!(fork_handle.initial_messages.len(), 2);
        let new_ctx = SessionContext::new(
            "anthropic/claude-sonnet-4-5",
            "old sys",
            vec!["bash".into()],
        );
        fork_handle
            .save_messages(
                &[Message::User {
                    text: "diverged".into(),
                    attachments: Vec::new(),
                }],
                None,
                &new_ctx,
            )
            .unwrap();
        assert_eq!(store.load("repl-orig").unwrap().messages.len(), 2);
        assert_eq!(store.load(&fork_handle.id()).unwrap().messages.len(), 1);
    }
}
