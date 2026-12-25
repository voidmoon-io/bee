//! `bee run` — the headless harness session (ADR-0002, consolidation issue 03).
//!
//! One episode, a batch of them, or a concurrent batch: run cardinality is a scheduling choice, not
//! a reason for a separate command. The artifact contract is the one `bee-episode` established and
//! that scripts depend on — transcript JSON on stdout, progress and diagnostics on stderr, so
//! piping is unaffected — as are its exit codes.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;

use bee::batch::run_batch_under;
use bee::{run_episode_with, BatchConfig, EpisodeOptions, EpisodeTranscript, Scenario};

use crate::app::config::{self, EffectiveConfig, Flags};
use crate::app::session::{self, EX_DATAERR, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee run";

/// `bee run --help`'s exit-code table (025 contracts/finish.md).
pub const EXIT_CODES: &str = "\
Exit status:
  0   the run completed: `finish` with outcome \"completed\", or, where finish is not offered
      (a CTF, or a scenario with `finish = false`), the run ended normally
  3   the run ended without completing its task: `finish` with outcome \"blocked\" or
      \"abandoned\", a second text-only turn without `finish`, stuck repeating a failing call,
      the context budget exhausted, or the time or turn limit reached while finish was offered
  64  usage error (bad flags, scenario or configuration)
  65  a batch had episodes that could not run (a batch exits 0 or 65, whatever each episode's status)
  69  the provider failed
  70  bee could not set the run up
  74  I/O error writing the transcript";

#[derive(Args, Debug)]
pub struct RunArgs {
    #[command(flatten)]
    pub durable: super::durable::DurableArgs,
    /// Scenario TOML (policy + task + limits). Omit and use --task for an ad-hoc run.
    #[arg(long, conflicts_with_all = ["task", "workflow"])]
    pub scenario: Option<PathBuf>,
    /// Declarative multi-stage workflow TOML (or directory containing `workflow.toml`, MOON-351).
    #[arg(long, conflicts_with_all = ["scenario", "task", "batch"])]
    pub workflow: Option<PathBuf>,
    /// Override checkpoint directory for `--workflow` runs.
    #[arg(long, requires = "workflow")]
    pub checkpoint_dir: Option<PathBuf>,
    /// Override directory for persisted agent stage transcripts in `--workflow` runs (MOON-378).
    #[arg(long, requires = "workflow")]
    pub transcript_dir: Option<PathBuf>,
    /// Working directory for `--workflow` stages (MOON-379).
    #[arg(long, requires = "workflow")]
    pub workdir: Option<PathBuf>,
    /// Typed runtime input override (`KEY=VALUE`, repeatable) for `--workflow` runs (MOON-379).
    #[arg(long = "input", value_name = "KEY=VALUE", requires = "workflow")]
    pub input: Vec<String>,
    /// Runtime inputs as a JSON object string or `@file` for `--workflow` runs (MOON-379).
    #[arg(long = "input-json", value_name = "JSON|@FILE", requires = "workflow")]
    pub input_json: Option<String>,
    /// Resume an interrupted `--workflow` run from its last committed stage checkpoint.
    #[arg(long, requires = "workflow")]
    pub workflow_resume: Option<String>,
    /// Provider TOML (which model / endpoint, or a `mock` script). May also come from
    /// configuration; required somewhere unless --batch supplies its own.
    #[arg(long)]
    pub provider: Option<PathBuf>,
    /// An explicit configuration file, outranking discovered project and user configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    // --- batch mode: cross a set of scenarios with a set of providers ---
    /// Run every (scenario, provider) pair and emit one transcript each.
    #[arg(long)]
    pub batch: bool,
    /// Batch scenarios: a directory of `*.toml`, or a comma-separated list of paths.
    #[arg(long, requires = "batch")]
    pub scenarios: Option<String>,
    /// Batch providers: a directory of `*.toml`, or a comma-separated list of paths.
    #[arg(long, requires = "batch")]
    pub providers: Option<String>,
    /// Run the batch episodes concurrently. Requires building with `--features concurrent`
    /// (one shared supervisor for every episode's scope); an error otherwise.
    #[arg(long, requires = "batch")]
    pub concurrent: bool,

    // --- ad-hoc scenario (alternative to --scenario) ---
    /// The task/prompt to give the agent — builds a scenario on the fly (no TOML needed).
    #[arg(long)]
    pub task: Option<String>,
    /// Policy for the scope when using --task. May also come from configuration.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Capability ceiling a requested policy is attenuated against.
    #[arg(long)]
    pub ceiling_policy: Option<PathBuf>,
    /// System prompt for --task or --resume runs; a --scenario file carries its own.
    #[arg(long, conflicts_with = "scenario")]
    pub system: Option<String>,
    /// Comma-separated tools for --task or --resume runs.
    #[arg(long, conflicts_with = "scenario")]
    pub tools: Option<String>,
    /// Max tool-call rounds for --task or --resume runs.
    #[arg(long, conflicts_with = "scenario")]
    pub turn_limit: Option<u32>,
    /// Wall-clock cap (seconds) for --task or --resume runs.
    #[arg(long, conflicts_with = "scenario")]
    pub timeout_secs: Option<u64>,

    /// Directory the scenario's `[scenario.workdir]` files and dirs must be created under.
    ///
    /// These are written on the host, as the launcher, before any sandbox exists, so the root is an
    /// operator decision and never a scenario one. Defaults to a per-episode temp directory; a
    /// scenario path that resolves outside the root is refused rather than rebased.
    #[arg(long)]
    pub workdir_root: Option<PathBuf>,

    /// Write the transcript JSON here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Scrub known secret shapes (API keys, private keys, JWTs, secret-named assignments) from the
    /// emitted transcript JSON before writing to `--out` or stdout.
    #[arg(long)]
    pub redact_transcript: bool,
    /// Suppress the live per-turn progress lines on stderr.
    #[arg(long)]
    pub quiet: bool,
    /// Color theme (built-in name or a custom one from config). Overrides `BEE_THEME` and the
    /// config file. `auto` picks a flavor from the terminal's detected light/dark background.
    #[arg(long)]
    pub theme: Option<String>,
    /// How much screen the agent may claim: `none`, `panels`, `panels-wide`, or `takeover`.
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
    /// block: host mode, a build without `enforce`, or a policy in `mode = "observe"`. Without it
    /// such a session refuses to start. Deliberately not settable from any configuration file.
    #[arg(long)]
    pub http_scope_advisory: bool,
    /// Accept `[policy.siem]` telemetry worker confinement in user space only, when the kernel
    /// will not block: host mode, a build without `enforce`, or a policy in `mode = "observe"`.
    /// Deliberately not settable from any configuration file (MOON-361).
    #[arg(long)]
    pub siem_scope_advisory: bool,
}

impl RunArgs {
    /// The flags this command contributes to configuration resolution.
    fn flags(&self) -> Flags {
        Flags {
            config: self.config.clone(),
            provider: self.provider.clone(),
            policy: self.policy.clone(),
            ceiling_policy: self.ceiling_policy.clone(),
            mcp_config: None,
            tools: self.tools.clone(),
            system: self.system.clone(),
            budget: None,
            turn_limit: self.turn_limit,
            timeout_secs: self.timeout_secs,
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

    /// Build the scenario from a TOML file (`--scenario`) or from the resolved configuration plus
    /// `--task`. The scenario file wins for scenario-shaped fields when present: it is an explicit
    /// artifact the operator named, and second-guessing it from a config file would make a
    /// checked-in scenario mean different things in different working directories.
    /// Whether the run reads the operator's and the repository's `AGENTS.md`. An explicit
    /// `project_guidance` setting wins. Otherwise an ad-hoc `--task` reads it, like `bee repl`:
    /// the operator is working in their repository. A scenario file is a fixed experiment and
    /// does not. Nor does a durable run, whose resume must rebuild the same preamble while
    /// guidance is framed with a per-session nonce.
    fn project_guidance(&self, configured: Option<bool>) -> bool {
        configured.unwrap_or(
            self.scenario.is_none() && self.task.is_some() && self.durable.session_dir.is_none(),
        )
    }

    fn resolve_scenario(&self, cfg: &EffectiveConfig, cwd: &Path) -> Result<Scenario, String> {
        if let Some(path) = &self.scenario {
            let mut scenario = Scenario::from_path(path).map_err(|e| e.to_string())?;
            // The containment root for host-side workdir materialization comes from the operator,
            // never from the (untrusted) scenario file — see `WorkdirSetup::root`.
            scenario.workdir.root = self.workdir_root.clone();
            return Ok(scenario);
        }
        let task = self
            .task
            .clone()
            .or_else(|| self.durable.resume.as_ref().map(|_| String::new()))
            .ok_or("either --scenario, --task, or --resume is required")?;
        // An enforced scope must have a real policy, and the `/dev/null` placeholder below is only
        // valid when nothing will compile it. That rule used to live here, as an enforce-gated
        // guard. It belongs to the enforcement invariant instead (`session::resolve_enforcement`),
        // which runs just after this and knows about `--host` — the guard here did not, so it
        // refused ad-hoc host-mode runs that the operator had explicitly asked for.
        Ok(Scenario {
            lease_turns: None,
            required_tools: Vec::new(),
            exit_prompt: None,
            context: Default::default(),
            stuck: Default::default(),
            // An ad-hoc task is an autonomous standard run: it ends through `finish` (025 US3).
            finish: true,
            id: "adhoc".to_string(),
            policy_path: cfg
                .policy_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("/dev/null")),
            system_prompt: cfg.system.clone().unwrap_or_else(default_system_prompt),
            task,
            turn_limit: cfg.turn_limit,
            timeout_secs: cfg.timeout_secs,
            tools: cfg.tools.clone(),
            mode: Default::default(),
            workdir: Default::default(),
            // The user's and project's MCP servers and skills, as every other entry point has them
            // (024 FR-009). They used to be dropped here.
            mcp: match &cfg.mcp_config {
                Some(path) => bee::McpPolicy::from_path(path).map_err(|e| e.to_string())?,
                None => Default::default(),
            },
            skills: bee::SkillRegistry::default_roots(cwd),
            ceiling_policy_path: cfg.ceiling_path.clone(),
            // An ad-hoc run has no scenario file, so its security configuration comes from the
            // resolved config layers — the same operator-only `[security]` table `bee repl` reads.
            security: cfg.security.clone(),
        })
    }
}

fn default_system_prompt() -> String {
    "You are a coding agent operating in a sandbox. Use the available tools to accomplish the \
     task, then briefly report what you did and stop."
        .to_string()
}

/// Entry point. Builds the runtime here rather than at `main`, so `check`, `validate`, and `exec`
/// never enter one.
pub fn main(args: RunArgs) -> ExitCode {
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
    runtime.block_on(run(args))
}

async fn run(args: RunArgs) -> ExitCode {
    if let Some(workflow) = args.workflow {
        return crate::app::workflow::run_workflow_cmd(crate::app::workflow::WorkflowRunArgs {
            workflow,
            policy: args.policy,
            ceiling_policy: args.ceiling_policy,
            provider: args.provider,
            config: args.config,
            checkpoint_dir: args.checkpoint_dir,
            transcript_dir: args.transcript_dir,
            workdir: args.workdir,
            input: args.input,
            input_json: args.input_json,
            run_id: args.durable.request_id,
            resume: args.workflow_resume.or(args.durable.resume),
            host: args.host,
            sandbox: args.sandbox,
            http_scope_advisory: args.http_scope_advisory,
            siem_scope_advisory: args.siem_scope_advisory,
            out: args.out,
        })
        .await;
    }
    if let Err(error) = args.durable.validate() {
        eprintln!("{CMD}: {error}");
        return ExitCode::from(EX_USAGE);
    }
    if args.durable.session_dir.is_some()
        && (args.batch || (args.durable.request_id.is_none() && args.durable.resume.is_none()))
    {
        eprintln!(
            "{CMD}: durable run requires --request-id or --resume and does not support --batch"
        );
        return ExitCode::from(EX_USAGE);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let sandbox = match session::merge_sandbox_flag(args.sandbox, args.host) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };

    // Batch mode carries its own providers, so it resolves configuration only for presentation.
    // Everything else needs a complete configuration before anything is contacted. What it runs
    // under is still the operator's to say: `--sandbox` / `--host`, as merged above.
    if args.batch {
        return run_batch_mode(&args, &cwd, sandbox).await;
    }

    let cfg = match config::resolve(&cwd, &args.flags()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    let scenario = match args.resolve_scenario(&cfg, &cwd) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: scenario error: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    // The enforcement invariant, before anything is contacted or spawned. A scenario file's own
    // `policy_path` counts as a configured policy — `/dev/null` is the long-standing "no policy"
    // placeholder and does not.
    let scenario_has_policy = scenario.policy_path != Path::new("/dev/null");
    let enforcement = match session::resolve_enforcement(
        scenario_has_policy || cfg.policy_path.is_some(),
        cfg.policy_path.is_some(),
        cfg.sandbox,
    ) {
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

    // `[policy.http]` (019): refuse before a provider is contacted when nothing would enforce it
    // as written — the build lacks interception, or the kernel will not block and the operator
    // has not said `--http-scope-advisory`.
    if let Err(detail) = check_http_scope(&scenario, enforcement, args.http_scope_advisory) {
        eprintln!("{CMD}: {detail}");
        return ExitCode::from(EX_USAGE);
    }

    let session = match session::build(&cfg, CMD) {
        Ok(s) => s,
        Err(e) => return session::fail(CMD, &e),
    };
    let model: std::sync::Arc<dyn bee::Model> = std::sync::Arc::from(session.model);

    let judge: Option<std::sync::Arc<dyn bee::breaker::Judge>> = cfg
        .breaker
        .judge_provider
        .as_deref()
        .and_then(|alias| session.models.profiles.get(alias).cloned())
        .map(|judge_model| {
            std::sync::Arc::new(bee::breaker::ModelJudge::new(judge_model))
                as std::sync::Arc<dyn bee::breaker::Judge>
        });

    let episode_options = EpisodeOptions {
        batch: false,
        http_scope_advisory: args.http_scope_advisory,
        siem: cfg.siem.clone(),
        siem_scope_advisory: args.siem_scope_advisory,
        enforcement: Some(enforcement),
        context: bee::context::ContextInputs {
            config: cfg.context,
            provider_window: cfg.provider.context_window,
            max_tokens: cfg.provider.max_tokens,
        },
        stuck: cfg.stuck,
        delegation: cfg.delegation,
        accounts: cfg.accounts.clone(),
        models: session.models.clone(),
        lessons: cfg.lessons.clone(),
        source_worker: None,
        precompute_model: Some(model.clone()),
        extra_strip_env: session.extra_key_envs.clone(),
        project_guidance: args.project_guidance(cfg.project_guidance),
        breaker: cfg.breaker.clone(),
        judge,
        hooks: cfg.hooks.clone(),
    };
    // The policies the tools will run under: the scenario's attenuated effective policy, and the
    // ceiling a grant may widen it to. `--host` / `--sandbox host` runs them unscoped whatever the
    // scenario says.
    #[cfg(feature = "durable-sessions")]
    let durable_policies = if enforcement == bee::session::Enforcement::Host
        || !scenario_has_policy
        || args.durable.session_dir.is_none()
    {
        vec![]
    } else {
        let base = match bee_core::Policy::from_path(&scenario.policy_path) {
            Ok(p) => p,
            Err(error) => {
                eprintln!("{CMD}: {error}");
                return ExitCode::from(EX_USAGE);
            }
        };
        match &scenario.ceiling_policy_path {
            Some(cp) => {
                let ceiling = match bee_core::Policy::from_path(cp) {
                    Ok(c) => c,
                    Err(error) => {
                        eprintln!("{CMD}: ceiling policy {}: {error}", cp.display());
                        return ExitCode::from(EX_USAGE);
                    }
                };
                let effective =
                    match ceiling.derive(&bee_userspace::SystemResolver::current(), base) {
                        Ok(p) => p,
                        Err(error) => {
                            eprintln!("{CMD}: policy exceeds capability ceiling: {error}");
                            return ExitCode::from(EX_USAGE);
                        }
                    };
                vec![effective, ceiling]
            }
            None => vec![base],
        }
    };
    #[cfg(feature = "durable-sessions")]
    let durable = match args
        .durable
        .open(
            &cfg,
            &scenario.tools,
            &scenario.security,
            &durable_policies.iter().collect::<Vec<_>>(),
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{CMD}: {error}");
            return ExitCode::from(EX_USAGE);
        }
    };
    #[cfg(feature = "durable-sessions")]
    let durable_run = durable.is_some();
    #[cfg(not(feature = "durable-sessions"))]
    let durable_run = false;
    #[cfg(feature = "durable-sessions")]
    let transcript = if let Some(durable) = durable {
        let controls = durable.clone();
        let running = bee::episode::run_durable_episode(
            model.as_ref(),
            &scenario,
            session.key_env.as_deref(),
            progress_sink(args.quiet),
            episode_options,
            bee::session::driver::RunBinding {
                session: durable,
                request_id: args
                    .durable
                    .request_id
                    .clone()
                    .or(args.durable.resume.clone())
                    .expect("validated request"),
                resume: args.durable.resume.is_some(),
                tool_call_limit: args.durable.tool_call_limit.unwrap_or(1024),
            },
        );
        tokio::pin!(running);
        let mut cancelling = false;
        let mut cancel_queued = false;
        loop {
            tokio::select! {
                result = &mut running => break result,
                signal = tokio::signal::ctrl_c(), if !cancelling => {
                    if signal.is_ok() { cancelling = true; }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)), if cancelling && !cancel_queued => {
                    cancel_queued = controls.cancel().is_ok();
                }
            }
        }
    } else {
        run_episode_with(
            model.as_ref(),
            &scenario,
            session.key_env.as_deref(),
            progress_sink(args.quiet),
            episode_options,
        )
        .await
    };
    #[cfg(not(feature = "durable-sessions"))]
    let transcript = run_episode_with(
        model.as_ref(),
        &scenario,
        session.key_env.as_deref(),
        progress_sink(args.quiet),
        episode_options,
    )
    .await;

    let json = if args.redact_transcript {
        transcript.to_redacted_json()
    } else {
        transcript.to_json()
    };
    match &args.out {
        Some(path) => {
            if let Err(e) = std::fs::write(path, &json) {
                eprintln!("{CMD}: cannot write {}: {e}", path.display());
                return ExitCode::from(EX_IOERR);
            }
        }
        None => println!("{json}"),
    }

    ExitCode::from(if durable_run {
        bee::episode::durable_exit_code(&transcript.status)
    } else {
        bee::episode::exit_code(&transcript.status, transcript.finish_offered)
    })
}

/// The `[policy.http]` gate for a single episode (019 T043/T044). The episode path re-checks; this
/// copy exists so the refusal is a usage error before anything is contacted. When a ceiling policy
/// is present, the requested policy is attenuated against it first so ceiling-inherited
/// `[policy.http]` scope is never missed.
fn check_http_scope(
    scenario: &Scenario,
    enforcement: bee::session::Enforcement,
    advisory_ack: bool,
) -> Result<(), String> {
    if scenario.policy_path.as_os_str().is_empty() || scenario.policy_path == Path::new("/dev/null")
    {
        return Ok(());
    }
    let requested = match bee_core::Policy::from_path(&scenario.policy_path) {
        Ok(p) => p,
        // An unreadable policy is reported where it always was: when the episode loads it.
        Err(_) => return Ok(()),
    };
    let policy = match &scenario.ceiling_policy_path {
        Some(cp) => {
            let ceiling = bee_core::Policy::from_path(cp)
                .map_err(|e| format!("ceiling policy {}: {e}", cp.display()))?;
            ceiling
                .derive(&bee_userspace::SystemResolver::current(), requested)
                .map_err(|e| format!("policy exceeds capability ceiling: {e}"))?
        }
        None => requested,
    };
    if !policy.http.as_ref().is_some_and(|h| h.is_active()) {
        return Ok(());
    }
    match bee::session::http_advisory(&policy, enforcement, advisory_ack) {
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Live progress → stderr, so the JSON artifact on stdout stays pipeable.
fn progress_sink(quiet: bool) -> Option<bee::ProgressSink> {
    if quiet {
        None
    } else {
        // The line is model text, tool output or an audit target: escaped, so it cannot drive the
        // operator's terminal or start a line of its own (`safe_text`).
        Some(Box::new(|line: &str| {
            eprintln!("{CMD}: {}", bee::safe_text::safe_line(line))
        }))
    }
}

/// Expand a `--scenarios` / `--providers` argument into concrete TOML paths. A value containing a
/// comma is a list; otherwise a directory expands to its sorted `*.toml` entries, and anything else
/// is a single path.
fn expand_paths(arg: &str) -> std::io::Result<Vec<PathBuf>> {
    if arg.contains(',') {
        return Ok(arg
            .split(',')
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .collect());
    }
    let p = Path::new(arg);
    if p.is_dir() {
        let mut out: Vec<PathBuf> = std::fs::read_dir(p)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "toml").unwrap_or(false))
            .collect();
        out.sort();
        Ok(out)
    } else {
        Ok(vec![PathBuf::from(arg)])
    }
}

/// Sanitize an identifier for a batch transcript filename component (f023): keep ASCII
/// alphanumerics, `-`, `_`, and `.` (never `..` and never a leading `.`), replacing all other
/// characters (including `/`, `\`, NUL, and control characters) with `_`.
///
/// Examples: `anthropic/claude-opus-4-8` → `anthropic_claude-opus-4-8`, `cr-a` → `cr-a`,
/// `iso` → `iso`.
fn slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    while out.contains("..") {
        out = out.replace("..", "_");
    }
    let trimmed = out.trim_start_matches('.');
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else if trimmed.len() == out.len() {
        out
    } else {
        trimmed.to_string()
    }
}

/// Build a single-component safe transcript filename `{scenario}_{model}.json` and verify it
/// parses as exactly one [`std::path::Component::Normal`] before joining onto `--out` (f023).
fn transcript_filename(scenario_id: &str, model_id: &str) -> Result<String, String> {
    let name = format!("{}_{}.json", slug(scenario_id), slug(model_id));
    let mut comps = Path::new(&name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(name),
        _ => Err(format!("refusing unsafe transcript filename: {name:?}")),
    }
}

/// Batch: cross `--scenarios` with `--providers`, one transcript per pair. Exits nonzero iff a
/// setup error stopped a pair from running at all (a TOML that could not be loaded).
async fn run_batch_mode(
    args: &RunArgs,
    cwd: &Path,
    sandbox: Option<bee_userspace::SandboxBackend>,
) -> ExitCode {
    let (Some(scn_arg), Some(prov_arg)) = (&args.scenarios, &args.providers) else {
        eprintln!("{CMD}: --batch requires --scenarios and --providers");
        return ExitCode::from(EX_USAGE);
    };
    let scenarios = match expand_list(scn_arg, "--scenarios") {
        Ok(v) => v,
        Err(code) => return code,
    };
    let providers = match expand_list(prov_arg, "--providers") {
        Ok(v) => v,
        Err(code) => return code,
    };

    // Batch supplies its own providers per pair, so resolution here is for presentation and
    // hardening only — the theme, the visual gate, and non-dumpable still have to be installed.
    install_presentation_for_batch(args, cwd);

    if args.concurrent {
        return run_concurrent_mode(
            scenarios,
            providers,
            args.workdir_root.clone(),
            sandbox,
            &args.out,
            args.redact_transcript,
            progress_sink(args.quiet),
        )
        .await;
    }

    let config = BatchConfig {
        scenarios,
        providers,
        workdir_root: args.workdir_root.clone(),
    };
    // The enforcement invariant, per scenario, before any of its episodes starts. A scenario that
    // is refused becomes a setup error for each of its pairs; it is never run some weaker way.
    let host_announced = std::sync::atomic::AtomicBool::new(false);
    let decide = |scenario: &Scenario| -> Result<bee::session::Enforcement, String> {
        let enforcement = batch_enforcement(scenario, sandbox).map_err(|e| e.detail)?;
        if enforcement == bee::session::Enforcement::Host
            && !host_announced.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            session::announce_host_mode(CMD);
        }
        Ok(enforcement)
    };
    let result = run_batch_under(&config, progress_sink(args.quiet), Some(&decide)).await;

    for e in &result.errors {
        eprintln!(
            "{CMD}: setup error [{} × {}]: {}",
            e.scenario_path.display(),
            e.provider_path.display(),
            e.detail
        );
    }

    // Human-facing status grid to stderr; stdout carries the JSON artifact.
    if !result.transcripts.is_empty() {
        eprint!("{}", bee::batch::status_grid_summary(&result.transcripts));
    }

    if let Err(code) = emit_transcripts(&result.transcripts, &args.out, args.redact_transcript) {
        return code;
    }

    if result.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EX_DATAERR)
    }
}

/// What one scenario of a batch runs under: the invariant every other entry point applies
/// ([`session::resolve_enforcement`], then the chosen backend's own support check), asked per
/// scenario. Batch has no `--policy` of its own, so a scenario's `policy_path` is the only policy
/// there is: it counts as configured, and — a scenario being a portable artifact — does not
/// contradict `--host`.
fn batch_enforcement(
    scenario: &Scenario,
    sandbox: Option<bee_userspace::SandboxBackend>,
) -> Result<bee::session::Enforcement, session::EnforcementError> {
    let has_policy = !scenario.policy_path.as_os_str().is_empty()
        && scenario.policy_path != Path::new("/dev/null");
    let enforcement = session::resolve_enforcement(has_policy, false, sandbox)?;
    if enforcement != bee::session::Enforcement::Host {
        session::require_backend_support(enforcement)?;
    }
    Ok(enforcement)
}

fn expand_list(arg: &str, flag: &str) -> Result<Vec<PathBuf>, ExitCode> {
    match expand_paths(arg) {
        Ok(v) if !v.is_empty() => Ok(v),
        Ok(_) => {
            eprintln!("{CMD}: {flag} matched no TOML files");
            Err(ExitCode::from(EX_USAGE))
        }
        Err(e) => {
            eprintln!("{CMD}: {flag}: {e}");
            Err(ExitCode::from(EX_USAGE))
        }
    }
}

/// Batch has no single provider to resolve, so it installs the presentation directly. A
/// configuration error here is a warning rather than a refusal: the batch's own per-pair providers
/// are what it actually needs, and failing the whole run over a theme would be disproportionate.
fn install_presentation_for_batch(args: &RunArgs, cwd: &Path) {
    if let Err(e) = bee::set_non_dumpable() {
        eprintln!("{CMD}: warning: could not set non-dumpable: {e}");
    }
    let flags = args.flags();
    match config::resolve_presentation(cwd, &flags) {
        Ok((theme, warning, visual)) => {
            if let Some(w) = warning {
                eprintln!("{CMD}: {w}");
            }
            bee::visual_gate::set(visual);
            bee::viz::theme::init_theme(theme);
        }
        Err(e) => eprintln!("{CMD}: warning: {e}"),
    }
}

/// Write transcripts to `--out` (one JSON file per transcript) or a JSON array to stdout.
fn emit_transcripts(
    transcripts: &[EpisodeTranscript],
    out: &Option<PathBuf>,
    redact: bool,
) -> Result<(), ExitCode> {
    match out {
        Some(dir) => {
            if let Err(e) = std::fs::create_dir_all(dir) {
                eprintln!("{CMD}: cannot create {}: {e}", dir.display());
                return Err(ExitCode::from(EX_IOERR));
            }
            for t in transcripts {
                let name = match transcript_filename(&t.scenario_id, &t.model_id) {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("{CMD}: {e}");
                        return Err(ExitCode::from(EX_IOERR));
                    }
                };
                let path = dir.join(&name);
                let json = if redact {
                    t.to_redacted_json()
                } else {
                    t.to_json()
                };
                if let Err(e) = std::fs::write(&path, json) {
                    eprintln!("{CMD}: cannot write {}: {e}", path.display());
                    return Err(ExitCode::from(EX_IOERR));
                }
            }
        }
        None => {
            let json = if redact {
                match serde_json::to_value(transcripts) {
                    Ok(mut value) => {
                        rig_core::redact::json(&mut value);
                        serde_json::to_string_pretty(&value)
                            .unwrap_or_else(|e| format!("[/* serialize error: {e} */]"))
                    }
                    Err(e) => format!("[/* serialize error: {e} */]"),
                }
            } else {
                serde_json::to_string_pretty(transcripts)
                    .unwrap_or_else(|e| format!("[/* serialize error: {e} */]"))
            };
            println!("{json}");
        }
    }
    Ok(())
}

/// Concurrent batch: every pair against one shared supervisor (018). Only available with the
/// `concurrent` feature, which brings the concurrent runner.
#[cfg(feature = "concurrent")]
async fn run_concurrent_mode(
    scenario_paths: Vec<PathBuf>,
    provider_paths: Vec<PathBuf>,
    workdir_root: Option<PathBuf>,
    sandbox: Option<bee_userspace::SandboxBackend>,
    out: &Option<PathBuf>,
    redact: bool,
    progress: Option<bee::ProgressSink>,
) -> ExitCode {
    use bee::ProviderConfig;

    // Load and validate everything up front. Unlike sequential batch, a load failure aborts: the
    // shared-engine setup wants a clean input set rather than a per-pair error to collect.
    let mut scenarios = Vec::new();
    for p in &scenario_paths {
        match Scenario::from_path(p) {
            Ok(mut s) => {
                // Operator-declared, never scenario-declared (see `WorkdirSetup::root`).
                s.workdir.root = workdir_root.clone();
                // The enforcement invariant, per scenario. Every episode of a concurrent batch is
                // a scope on one shared eBPF supervisor, so the kernel is the only answer it can
                // act on: any other is refused here rather than quietly replaced by it.
                match batch_enforcement(&s, sandbox) {
                    Ok(bee::session::Enforcement::Kernel) => {}
                    Ok(other) => {
                        eprintln!(
                            "{CMD}: --concurrent runs every episode in a kernel scope on one \
                             shared supervisor and cannot run under --sandbox {}; drop one.",
                            other.backend()
                        );
                        return ExitCode::from(EX_USAGE);
                    }
                    Err(e) => {
                        eprintln!("{CMD}: scenario {}: {}", p.display(), e.detail);
                        return ExitCode::from(e.code);
                    }
                }
                scenarios.push(s)
            }
            Err(e) => {
                eprintln!("{CMD}: scenario {}: {e}", p.display());
                return ExitCode::from(EX_USAGE);
            }
        }
    }
    let mut providers = Vec::new();
    for p in &provider_paths {
        match ProviderConfig::from_path(p) {
            Ok(c) => providers.push(c),
            Err(e) => {
                eprintln!("{CMD}: provider {}: {e}", p.display());
                return ExitCode::from(EX_USAGE);
            }
        }
    }

    let episodes: Vec<(Scenario, ProviderConfig)> = scenarios
        .iter()
        .flat_map(|s| providers.iter().map(move |p| (s.clone(), p.clone())))
        .collect();

    let transcripts = bee::run_concurrent(episodes, progress).await;
    match emit_transcripts(&transcripts, out, redact) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

/// Without the feature, `--concurrent` is an explicit refusal rather than a silent fall back to
/// sequential: the operator asked for concurrency and would otherwise believe they got it.
#[cfg(not(feature = "concurrent"))]
async fn run_concurrent_mode(
    _scenario_paths: Vec<PathBuf>,
    _provider_paths: Vec<PathBuf>,
    _workdir_root: Option<PathBuf>,
    _sandbox: Option<bee_userspace::SandboxBackend>,
    _out: &Option<PathBuf>,
    _redact: bool,
    _progress: Option<bee::ProgressSink>,
) -> ExitCode {
    eprintln!(
        "{CMD}: --concurrent requires building with --features concurrent \
         (one shared supervisor for every episode)"
    );
    ExitCode::from(EX_USAGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::config::file::{load, Origin};
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        run: RunArgs,
    }

    // A scenario file carries its own system prompt, tools and limits; the ad-hoc flags are a usage
    // error beside it rather than silently ignored.
    #[test]
    fn task_shaped_flags_conflict_with_a_scenario() {
        for flag in [
            ["--system", "s"],
            ["--tools", "bash"],
            ["--turn-limit", "1"],
            ["--timeout-secs", "1"],
        ] {
            let mut argv = vec!["bee", "--scenario", "x.toml"];
            argv.extend(flag);
            assert!(Cli::try_parse_from(&argv).is_err(), "{flag:?}");
            let mut argv = vec!["bee", "--task", "t"];
            argv.extend(flag);
            assert!(Cli::try_parse_from(&argv).is_ok(), "{flag:?}");
        }
    }

    #[test]
    fn an_ad_hoc_task_reads_project_guidance_and_a_scenario_or_durable_run_does_not() {
        let run = |argv: &[&str]| Cli::parse_from(argv).run;
        assert!(run(&["bee", "--task", "t"]).project_guidance(None));
        assert!(!run(&["bee", "--scenario", "x.toml"]).project_guidance(None));
        assert!(!run(&[
            "bee",
            "--task",
            "t",
            "--session-dir",
            "d",
            "--session-id",
            "s",
            "--request-id",
            "r"
        ])
        .project_guidance(None));
        // The operator's setting wins either way.
        assert!(!run(&["bee", "--task", "t"]).project_guidance(Some(false)));
        assert!(run(&["bee", "--scenario", "x.toml"]).project_guidance(Some(true)));
    }

    // 024 FR-009: `bee run --task` keeps the user's and project's MCP servers and skills, like every
    // other entry point. It used to build its ad-hoc scenario with neither.
    #[test]
    fn a_task_keeps_the_configured_mcp_servers_and_skills() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            p
        };
        write(
            "p.toml",
            "[provider]\nprovider = \"mock\"\n\n[[provider.script]]\ntext = \"hi\"\n",
        );
        write(
            "mcp.toml",
            "[mcp]\nenabled = true\n\n[[mcp.servers]]\nname = \"fs\"\ntransport = \"stdio\"\ncommand = \"srv\"\n",
        );
        let cfg_path = write(
            "config.toml",
            "[provider]\npath = \"p.toml\"\n\n[mcp]\nconfig = \"mcp.toml\"\n",
        );
        let layer = load(&cfg_path, Origin::User).unwrap().unwrap();
        let args = Cli::parse_from(["bee", "--task", "list the files", "--host"]).run;
        let cfg = config::resolve_from_layers(&[layer], &args.flags()).unwrap();

        let scenario = args.resolve_scenario(&cfg, dir.path()).unwrap();
        assert!(scenario.mcp.enabled);
        assert_eq!(scenario.mcp.servers[0].name, "fs");
        assert_eq!(
            scenario.skills,
            bee::SkillRegistry::default_roots(dir.path()),
            "the same skill roots `bee repl` discovers from"
        );
    }

    /// f023: defense-in-depth in batch output — even if a transcript somehow carries a traversal
    /// or control-character scenario/model ID, `emit_transcripts` sanitizes it to a single normal
    /// filename component strictly inside `--out`, while preserving clean IDs verbatim.
    #[test]
    fn emit_transcripts_preserves_clean_names_and_contains_traversal_ids() {
        assert_eq!(
            transcript_filename("iso", "mock/m1").unwrap(),
            "iso_mock_m1.json"
        );
        assert_eq!(
            transcript_filename("cr-a", "mock/m").unwrap(),
            "cr-a_mock_m.json"
        );
        assert_eq!(
            transcript_filename("cr-b", "anthropic/claude-opus-4-8").unwrap(),
            "cr-b_anthropic_claude-opus-4-8.json"
        );

        let root = tempfile::tempdir().unwrap();
        let out_dir = root.path().join("out");
        let sentinel = root.path().join("escape_mock_m.json");

        for malicious_id in [
            "../escape",
            "../../../../tmp/pwned",
            "/etc/passwd",
            "a/b",
            r"a\b",
            "bad\0\n\x1bid",
        ] {
            let t = EpisodeTranscript::setup_error(
                malicious_id.to_string(),
                "mock/m".to_string(),
                bee::EpisodeStatus::InfraError {
                    detail: "test".into(),
                },
            );
            emit_transcripts(&[t], &Some(out_dir.clone()), false)
                .expect("sanitized write inside out_dir must succeed");
        }

        assert!(
            !sentinel.exists(),
            "traversal scenario ID must never write outside --out"
        );
        // Every entry created under root must be the `out` directory itself.
        let root_entries: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(root_entries, vec![std::ffi::OsString::from("out")]);
        // And out_dir holds the sanitized JSON transcripts.
        let out_entries: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(!out_entries.is_empty());
        for entry in out_entries {
            assert_eq!(entry.parent(), Some(out_dir.as_path()));
            assert!(entry.is_file());
        }
    }

    #[test]
    fn emit_transcripts_redacts_secrets_when_requested() {
        let root = tempfile::tempdir().unwrap();
        let raw_dir = root.path().join("raw");
        let redacted_dir = root.path().join("redacted");
        let secret = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789";
        let t = EpisodeTranscript::setup_error(
            "redact-check".to_string(),
            "mock/m".to_string(),
            bee::EpisodeStatus::ApiError {
                detail: format!("saw {secret}"),
            },
        );
        emit_transcripts(std::slice::from_ref(&t), &Some(raw_dir.clone()), false).unwrap();
        emit_transcripts(std::slice::from_ref(&t), &Some(redacted_dir.clone()), true).unwrap();

        let raw = std::fs::read_to_string(raw_dir.join("redact-check_mock_m.json")).unwrap();
        let red = std::fs::read_to_string(redacted_dir.join("redact-check_mock_m.json")).unwrap();
        assert!(raw.contains(secret));
        assert!(!red.contains(secret), "{red}");
        assert!(red.contains(rig_core::redact::REDACTED), "{red}");
    }

    /// A batch scenario as `--scenarios` loads it, naming `policy_path`.
    fn batch_scenario(dir: &Path, name: &str, policy_path: &str) -> Scenario {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!(
                "[scenario]\nid = \"s\"\npolicy_path = \"{policy_path}\"\n\
                 system_prompt = \"x\"\ntask = \"t\"\nturn_limit = 1\ntimeout_secs = 5\n\
                 tools = []\n"
            ),
        )
        .unwrap();
        Scenario::from_path(&path).unwrap()
    }

    // The invariant the single-run path applies holds for every scenario of a batch: what nobody
    // asked for is never the host, and a policy nothing would enforce is refused, not ignored.
    #[test]
    fn a_batch_scenario_is_never_run_on_the_host_unasked() {
        use bee::session::Enforcement;
        use bee_userspace::SandboxBackend;

        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("p.toml");
        std::fs::write(&policy, "[policy]\nname = \"p\"\nmode = \"enforce\"\n").unwrap();
        let with_policy = batch_scenario(dir.path(), "with.toml", policy.to_str().unwrap());
        let without = batch_scenario(dir.path(), "without.toml", "/dev/null");

        // No `--sandbox`, no `--host`.
        match batch_enforcement(&with_policy, None) {
            Ok(e) => {
                let enforcing_build = cfg!(feature = "enforce");
                assert!(enforcing_build, "a host build answered {e:?}");
                assert_eq!(e, Enforcement::Kernel);
            }
            Err(e) => {
                if !cfg!(feature = "enforce") {
                    assert_eq!(e.code, EX_USAGE);
                    assert!(
                        e.detail.contains("built without enforcement"),
                        "{}",
                        e.detail
                    );
                }
            }
        }
        assert!(batch_enforcement(&without, None).is_err());

        // `--host` is the operator asking. A scenario is a portable artifact, so its own
        // `policy_path` does not contradict the flag the way `--policy` would.
        for scenario in [&with_policy, &without] {
            assert_eq!(
                batch_enforcement(scenario, Some(SandboxBackend::Host)).ok(),
                Some(Enforcement::Host)
            );
        }

        // `--sandbox landlock` is honoured or refused, never replaced by the host.
        assert_ne!(
            batch_enforcement(&with_policy, Some(SandboxBackend::Landlock)).ok(),
            Some(Enforcement::Host)
        );
        assert!(batch_enforcement(&without, Some(SandboxBackend::Landlock)).is_err());
    }
}
