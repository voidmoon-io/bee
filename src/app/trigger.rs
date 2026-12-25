//! `bee trigger` — deterministic cron & event workflows (MOON-344).
//!
//! Subcommands:
//! - `bee trigger validate <file.toml>` — offline validation of cron/event, TypeScript/Python
//!   probe syntax, read-only probe tools, and policy/ceiling attenuation (`probe_policy ⊆ ceiling`
//!   and `action_policy ⊆ ceiling`).
//! - `bee trigger tick <file.toml>` — one-shot evaluation suitable for cron/systemd timers or
//!   event webhooks. Runs the deterministic probe (TypeScript default, legacy Python) with **zero
//!   LLM calls**; constructs the provider model and wakes the agent ONLY when the probe returns
//!   `wake = true` and passes dedup/cooldown/rate-limit checks.
//! - `bee trigger status <file.toml>` — prints persisted cursor state, consecutive failure counter,
//!   and recent tick history.
//! - `bee trigger dlq <file.toml>` — inspects dead-lettered events persisted in `dlq.jsonl`.
//! - `bee trigger watch <paths>...` — composable background scheduler for one or more cron/event
//!   triggers, with optional isolated authenticated external webhook ingress (`--webhook-listen` +
//!   `--webhook-config`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};

use bee::session::{EntryPoint, SessionSpec};
use bee::trigger::runner::try_lock_tick_at;
use bee::trigger::scheduler::{load_and_validate_triggers_with_reports, wait_for_abort};
use bee::trigger::validate::{load_probe_mcp_policy_confined, resolve_probe_dirs};
use bee::trigger::{
    busy_report, check_probe_policy_read_only, execute_workflow_wake, record_tick_error,
    schedule_skip_report, tick_locked_with_hooks, validate_trigger_file, wake_backoff_secs,
    ShutdownSignals, TickOptions, TickOutcome, TickReport, TriggerEngineEvent, TriggerExecutor,
    TriggerScheduler, TriggerSpec, TriggerStore, ValidateOptions, WakeOutcome, WebhookConfig,
    WebhookServer,
};
use bee::workflow::{
    LiveAgentExecutor, StageKind, ValidateOptions as WorkflowValidateOptions, WorkflowRunOptions,
    WorkflowSpec, WorkflowStore,
};
use bee::{run_episode_with, EpisodeOptions};

use crate::app::config::{self, Flags};
use crate::app::session::{self, EX_DATAERR, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee trigger";

#[derive(Args, Debug)]
pub struct TriggerArgs {
    #[command(subcommand)]
    pub cmd: TriggerCmd,
}

#[derive(Subcommand, Debug)]
pub enum TriggerCmd {
    /// Offline-validate a trigger spec: cron/event syntax, probe script compilation (TypeScript
    /// default / legacy Python), read-only probe tools, and static policy + ceiling attenuation.
    Validate {
        /// Path to the trigger TOML file.
        trigger: PathBuf,
        /// Optional operator capability ceiling policy (`probe.policy` and `wake.policy` must
        /// both be subsets of this ceiling).
        #[arg(long)]
        ceiling_policy: Option<PathBuf>,
        /// Skip compiling policies against the local host resolver (for host-mode specs).
        #[arg(long)]
        host: bool,
        /// Emit validation report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Evaluate one trigger tick (zero LLM calls unless the deterministic probe wakes the agent).
    Tick {
        /// Path to the trigger TOML file.
        trigger: PathBuf,
        /// Override state directory (defaults to `$XDG_STATE_HOME/bee/triggers/<name>`).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional event payload JSON file (for `event = "..."` triggers).
        #[arg(long, conflicts_with = "event_json")]
        event_file: Option<PathBuf>,
        /// Optional inline JSON event payload (for `event = "..."` triggers).
        #[arg(long, conflicts_with = "event_file")]
        event_json: Option<String>,
        /// Optional expected event name (verified against `trigger.event`).
        #[arg(long)]
        event_name: Option<String>,
        /// Bypass cron schedule matching and run the probe immediately.
        #[arg(long)]
        force: bool,
        /// Run the probe and evaluate cooldown/rate limits without waking the agent or mutating
        /// persisted state.
        #[arg(long)]
        dry_run: bool,
        /// Provider TOML used ONLY if the trigger fires and wakes the agent.
        #[arg(long)]
        provider: Option<PathBuf>,
        /// Explicit configuration file used ONLY if the trigger fires and wakes the agent.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Operator capability ceiling policy enforced on both the probe and the woken agent.
        #[arg(long)]
        ceiling_policy: Option<PathBuf>,
        /// Run unenforced in host mode (shorthand for `--sandbox host`).
        #[arg(long)]
        host: bool,
        /// Sandbox enforcement backend (`ebpf`, `landlock`, `seatbelt`, `host`).
        #[arg(long, value_name = "BACKEND")]
        sandbox: Option<bee_userspace::SandboxBackend>,
        /// Suppress live agent progress lines on stderr.
        #[arg(long)]
        quiet: bool,
        /// Emit the tick report as JSON on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Show persisted state, failure status, and recent tick history for a trigger.
    Status {
        /// Path to the trigger TOML file.
        trigger: PathBuf,
        /// Override state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Number of recent history entries to show (default 10).
        #[arg(long, default_value_t = 10)]
        history: usize,
        /// Emit status as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect dead-lettered events (`dlq.jsonl`) for a trigger.
    Dlq {
        /// Path to the trigger TOML file.
        trigger: PathBuf,
        /// Override state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Maximum number of recent dead-letter entries to show (default 20).
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Emit dead-letter entries as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the composable background trigger scheduler (and optional authenticated webhook ingress).
    Watch {
        /// One or more trigger TOML files or directories containing `.toml` triggers.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Operator capability ceiling policy enforced on every probe and woken agent.
        #[arg(long)]
        ceiling_policy: Option<PathBuf>,
        /// Provider TOML used ONLY when a trigger fires and wakes an agent.
        #[arg(long)]
        provider: Option<PathBuf>,
        /// Explicit configuration file used ONLY when a trigger fires and wakes an agent.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Base state directory (each trigger stores state under `<state_dir>/<trigger_name>`).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Run unenforced in host mode (shorthand for `--sandbox host`).
        #[arg(long)]
        host: bool,
        /// Sandbox enforcement backend (`ebpf`, `landlock`, `seatbelt`, `host`).
        #[arg(long, value_name = "BACKEND")]
        sandbox: Option<bee_userspace::SandboxBackend>,
        /// Bind address for the isolated external webhook HTTP listener (`<host:port>`).
        /// Requires `--webhook-config`.
        #[arg(long, value_name = "HOST:PORT")]
        webhook_listen: Option<SocketAddr>,
        /// Declarative operator-owned webhook sources TOML (requires `--webhook-listen`).
        #[arg(long)]
        webhook_config: Option<PathBuf>,
        /// Execute a single scheduler pass (due cron triggers + queued events) and exit.
        #[arg(long)]
        once: bool,
        /// Suppress live probe/wake progress lines on stderr.
        #[arg(long)]
        quiet: bool,
        /// Emit typed `TriggerEngineEvent` records as newline-delimited JSON on stdout.
        #[arg(long)]
        json: bool,
    },
}

pub fn main(args: TriggerArgs) -> ExitCode {
    match args.cmd {
        TriggerCmd::Validate {
            trigger,
            ceiling_policy,
            host,
            json,
        } => cmd_validate(&trigger, ceiling_policy.as_deref(), host, json),
        TriggerCmd::Status {
            trigger,
            state_dir,
            history,
            json,
        } => cmd_status(&trigger, state_dir.as_deref(), history, json),
        TriggerCmd::Dlq {
            trigger,
            state_dir,
            limit,
            json,
        } => cmd_dlq(&trigger, state_dir.as_deref(), limit, json),
        TriggerCmd::Watch {
            paths,
            ceiling_policy,
            provider,
            config,
            state_dir,
            host,
            sandbox,
            webhook_listen,
            webhook_config,
            once,
            quiet,
            json,
        } => {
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
            runtime.block_on(cmd_watch(WatchCmdArgs {
                paths,
                ceiling_policy,
                provider,
                config,
                state_dir,
                host,
                sandbox,
                webhook_listen,
                webhook_config,
                once,
                quiet,
                json,
            }))
        }
        TriggerCmd::Tick {
            trigger,
            state_dir,
            event_file,
            event_json,
            event_name,
            force,
            dry_run,
            provider,
            config,
            ceiling_policy,
            host,
            sandbox,
            quiet,
            json,
        } => {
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
            runtime.block_on(cmd_tick(TickCmdArgs {
                trigger,
                state_dir,
                event_file,
                event_json,
                event_name,
                force,
                dry_run,
                provider,
                config,
                ceiling_policy,
                host,
                sandbox,
                quiet,
                json,
            }))
        }
    }
}

pub fn cmd_validate(
    trigger_path: &Path,
    ceiling_path: Option<&Path>,
    host: bool,
    json_out: bool,
) -> ExitCode {
    let opts = ValidateOptions {
        skip_policy_compile: host,
    };
    match validate_trigger_file(trigger_path, ceiling_path, &opts) {
        Ok(report) => {
            if json_out {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("{CMD}: {e}");
                        return ExitCode::from(EX_SOFTWARE);
                    }
                }
            } else {
                let atten = if report.attenuated_against_ceiling {
                    " (probe & action policies attenuated against ceiling)"
                } else {
                    ""
                };
                let wf_note = report
                    .workflow
                    .as_ref()
                    .map(|wf| format!(" [workflow '{}' ({} stage(s))]", wf.name, wf.stage_count))
                    .unwrap_or_default();
                println!(
                    "trigger '{}' ({}) is valid{wf_note}{atten}",
                    report.name, report.mode
                );
                for w in &report.warnings {
                    eprintln!("{CMD}: warning: {w}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for e in errors {
                eprintln!("{CMD}: {e}");
            }
            ExitCode::from(EX_USAGE)
        }
    }
}

fn cmd_status(
    trigger_path: &Path,
    state_dir: Option<&Path>,
    history_limit: usize,
    json_out: bool,
) -> ExitCode {
    let spec = match TriggerSpec::from_path(trigger_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let dir = match resolve_state_dir(&spec, state_dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let store = match TriggerStore::open(&dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let state = match store.load_state() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let history = match store.recent_history_tail(history_limit) {
        Ok(tail) => {
            if tail.skipped > 0 {
                eprintln!(
                    "{CMD}: warning: skipped {} unreadable history line(s)",
                    tail.skipped
                );
            }
            tail.entries
        }
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    if json_out {
        let out = serde_json::json!({
            "trigger": spec.trigger.name,
            "state_dir": dir,
            "state": state,
            "history": history,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("trigger: {}", spec.trigger.name);
        println!("state_dir: {}", dir.display());
        println!("last_outcome: {:?}", state.last_outcome);
        println!("last_tick_unix: {:?}", state.last_tick_unix);
        println!("last_wake_unix: {:?}", state.last_wake_unix);
        println!(
            "consecutive_failures: {} (alert threshold: {})",
            state.consecutive_failures, spec.trigger.failure_alert_after
        );
        if state.consecutive_wake_failures > 0 {
            println!(
                "consecutive_wake_failures: {} (retry backoff: {}s after last_wake_unix)",
                state.consecutive_wake_failures,
                wake_backoff_secs(state.consecutive_wake_failures)
            );
        }
        println!("cursor_state: {}", state.cursor_state);
        if !history.is_empty() {
            println!("recent history ({}):", history.len());
            for row in &history {
                println!(
                    "  ts={} outcome={:?} llm_called={} probe_calls={} reason={}",
                    row.timestamp_unix,
                    row.outcome,
                    row.llm_called,
                    row.probe_calls,
                    row.reason
                        .as_deref()
                        .or(row.error.as_deref())
                        .or(row.suppressed_by.as_deref())
                        .unwrap_or("-")
                );
            }
        }
    }
    ExitCode::SUCCESS
}

fn cmd_dlq(
    trigger_path: &Path,
    state_dir: Option<&Path>,
    limit: usize,
    json_out: bool,
) -> ExitCode {
    let spec = match TriggerSpec::from_path(trigger_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let dir = match resolve_state_dir(&spec, state_dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let store = match TriggerStore::open(&dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let entries = match store.recent_dlq_tail(limit) {
        Ok(tail) => {
            if tail.skipped > 0 {
                eprintln!(
                    "{CMD}: warning: skipped {} unreadable dead-letter line(s)",
                    tail.skipped
                );
            }
            tail.entries
        }
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    if json_out {
        let out = serde_json::json!({
            "trigger": spec.trigger.name,
            "state_dir": dir,
            "entries": entries,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if entries.is_empty() {
        println!(
            "trigger '{}': dead-letter queue is empty ({})",
            spec.trigger.name,
            dir.display()
        );
    } else {
        println!(
            "trigger '{}' dead-letter queue ({} entries, {}):",
            spec.trigger.name,
            entries.len(),
            dir.display()
        );
        for row in &entries {
            println!(
                "  ts={} reason={} event={} dedup={} error={}",
                row.timestamp_unix,
                row.reason,
                row.event_name.as_deref().unwrap_or("-"),
                row.dedup_key.as_deref().unwrap_or("-"),
                row.error.as_deref().unwrap_or("-")
            );
        }
    }
    ExitCode::SUCCESS
}

struct TickCmdArgs {
    trigger: PathBuf,
    state_dir: Option<PathBuf>,
    event_file: Option<PathBuf>,
    event_json: Option<String>,
    event_name: Option<String>,
    force: bool,
    dry_run: bool,
    provider: Option<PathBuf>,
    config: Option<PathBuf>,
    ceiling_policy: Option<PathBuf>,
    host: bool,
    sandbox: Option<bee_userspace::SandboxBackend>,
    quiet: bool,
    json: bool,
}

struct WatchCmdArgs {
    paths: Vec<PathBuf>,
    ceiling_policy: Option<PathBuf>,
    provider: Option<PathBuf>,
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    host: bool,
    sandbox: Option<bee_userspace::SandboxBackend>,
    webhook_listen: Option<SocketAddr>,
    webhook_config: Option<PathBuf>,
    once: bool,
    quiet: bool,
    json: bool,
}

#[derive(Clone)]
struct CliExecConfig {
    enforcement: bee::session::Enforcement,
    requested_sandbox: Option<bee_userspace::SandboxBackend>,
    is_host: bool,
    provider: Option<PathBuf>,
    config: Option<PathBuf>,
    ceiling_policy: Option<PathBuf>,
    hooks: bee::hooks::HooksConfig,
    extra_strip_env: Vec<String>,
    quiet: bool,
}

struct CliTriggerExecutor {
    cfg: CliExecConfig,
}

#[async_trait::async_trait]
impl TriggerExecutor for CliTriggerExecutor {
    async fn execute_tick(
        &self,
        spec: &TriggerSpec,
        store: &TriggerStore,
        opts: &TickOptions,
    ) -> Result<TickReport, String> {
        execute_cli_trigger_tick(spec, store, opts, &self.cfg).await
    }

    /// Stop the tick when `abort` fires, then shut its probe session down in order; dropping
    /// the tick future from outside would leave that to `Drop`, which cannot await.
    async fn execute_tick_abortable(
        &self,
        spec: &TriggerSpec,
        store: &TriggerStore,
        opts: &TickOptions,
        abort: watch::Receiver<bool>,
    ) -> Option<Result<TickReport, String>> {
        run_cli_trigger_tick(spec, store, opts, &self.cfg, Some(abort))
            .await
            .transpose()
    }
}

/// Drive `fut` to completion, or drop it (`None`) when `abort` fires first. `fut` is polled
/// first: one that has finished wins over an abort arriving at the same moment, because a
/// finished tick's outcome is already on disk.
async fn until_abort<F: std::future::Future>(
    fut: F,
    abort: Option<&mut watch::Receiver<bool>>,
) -> Option<F::Output> {
    let Some(abort) = abort else {
        return Some(fut.await);
    };
    tokio::pin!(fut);
    tokio::select! {
        biased;
        out = &mut fut => Some(out),
        _ = wait_for_abort(abort) => None,
    }
}

/// How long an aborted tick waits for its probe session to shut down before giving up on it.
const PROBE_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

async fn execute_cli_trigger_tick(
    spec: &TriggerSpec,
    store: &TriggerStore,
    tick_opts: &TickOptions,
    cfg: &CliExecConfig,
) -> Result<TickReport, String> {
    run_cli_trigger_tick(spec, store, tick_opts, cfg, None)
        .await?
        .ok_or_else(|| "tick aborted".to_string())
}

/// Run one tick. `Ok(None)` means `abort` fired before the tick produced an outcome; a tick that
/// produced one returns it even if `abort` fired afterwards, while its probe session shut down.
async fn run_cli_trigger_tick(
    spec: &TriggerSpec,
    store: &TriggerStore,
    tick_opts: &TickOptions,
    cfg: &CliExecConfig,
    mut abort: Option<watch::Receiver<bool>>,
) -> Result<Option<TickReport>, String> {
    // Take the per-trigger lock before anything expensive. An overlapping tick (system cron
    // firing every minute into a ten-minute wake) gives up here instead of building a probe
    // session and queueing behind the wake with a timestamp that goes stale while it waits.
    let Some(lock) = try_lock_tick_at(store, tick_opts.now)? else {
        return busy_report(spec, store, tick_opts).map(Some);
    };
    // Under the lock, and still before the probe sandbox or any MCP server exists.
    if let Some(skipped) = schedule_skip_report(spec, store, &lock, tick_opts)? {
        return Ok(Some(skipped));
    }

    let has_ceiling = cfg.ceiling_policy.is_some();

    // Re-check probe script path containment and probe working directory under a ceiling policy
    // on every tick: files/symlinks can change under a long-running `bee trigger watch`.
    let probe_dirs = resolve_probe_dirs(spec, has_ceiling)?;

    // Load probe policy (attenuated against ceiling if provided) unless running in host mode.
    let probe_policy = if cfg.is_host {
        None
    } else {
        let probe_policy_path = if has_ceiling {
            let root = spec.trigger_root();
            let base = spec.base_dir.as_deref().unwrap_or(&root);
            bee::workflow::validate::resolve_contained_path(
                &root,
                base,
                &spec.probe.policy,
                "probe.policy",
            )?
        } else {
            spec.probe_policy_path()
        };
        let p = bee_core::Policy::from_path(&probe_policy_path)
            .map_err(|e| format!("probe policy error: {e}"))?;
        let effective = if let Some(ceiling_path) = &cfg.ceiling_policy {
            let ceiling = bee_core::Policy::from_path(ceiling_path)
                .map_err(|e| format!("ceiling policy error: {e}"))?;
            // At the root the probe session compiles its policy with (`workdir` below).
            let resolver = bee::grants::resolver_at(Some(&probe_dirs.policy_root))?;
            ceiling
                .derive(&resolver, p)
                .map_err(|e| format!("probe policy exceeds ceiling: {e}"))?
        } else {
            p
        };
        // Validation checked this at startup; the files may have changed under a long `watch`.
        check_probe_policy_read_only(&effective)
            .map_err(|errs| format!("probe policy {}", errs.join("; ")))?;
        Some(effective)
    };

    // The MCP config can change under a long `watch` as well: every probe MCP server must still
    // name its `allowed_tools`, and under a ceiling policy untrusted triggers may not declare MCP.
    let probe_mcp = load_probe_mcp_policy_confined(spec, has_ceiling)?;

    // Build the read-only probe session WITHOUT touching provider keys or constructing any Model.
    let mut strip_env = bee::sandbox::key_vars(None);
    strip_env.extend(probe_mcp.token_env_names());
    strip_env.extend(cfg.extra_strip_env.iter().cloned());
    let quiet = cfg.quiet;
    let probe_spec = SessionSpec {
        entry: EntryPoint::Headless,
        label: format!("probe-{}", spec.trigger.name),
        enforcement: cfg.enforcement,
        policy: probe_policy,
        ceiling: None,
        siem: Default::default(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        strip_env,
        tools: spec.probe.tools.clone(),
        mcp: probe_mcp,
        skill_roots: vec![],
        operator: bee::operator::Operator::autonomous(Arc::new(bee::operator::NullOutput)),
        lease_turns: None,
        system_prompt: String::new(),
        project_guidance: false,
        ctf_flag: None,
        security: Default::default(),
        // Pin `:project_root` to `policy_root` (trigger root under a ceiling), and set tool cwd below.
        workdir: probe_dirs.policy_root,
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks: cfg.hooks.clone(),
    };
    let mut probe_session = bee::session::build(probe_spec, &|line| {
        if !quiet {
            eprintln!("[probe] {line}");
        }
    })
    .await
    .map_err(|e| format!("probe session setup failed: {e}"))?;
    probe_session.sandbox.set_cwd(Some(probe_dirs.workdir));

    let wake_spec = spec.clone();
    let provider_flag = cfg.provider.clone();
    let config_flag = cfg.config.clone();
    let ceiling_flag = cfg.ceiling_policy.clone();
    let requested_sandbox = cfg.requested_sandbox;
    let enforcement = cfg.enforcement;
    let is_host = cfg.is_host;
    let extra_strip_env = cfg.extra_strip_env.clone();
    let workflow_store_dir = store.dir().join("workflow-runs");
    let probe_hooks = probe_session
        .escalation
        .as_ref()
        .map_or(&[][..], |e| e.hooks.as_slice());

    let tick_fut = tick_locked_with_hooks(
        spec,
        store,
        &lock,
        &probe_session.registry,
        &mut probe_session.sandbox,
        probe_hooks,
        has_ceiling,
        tick_opts,
        |wake_ctx| async move {
            // ONLY reached when the deterministic probe fired and passed cooldown/rate-limit!
            let cwd = std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;

            // MOON-381: `wake.workflow` executes a declarative multi-stage workflow with the
            // framed trigger envelope + structured trigger payload.
            if let Some(wf_rel) = wake_spec.wake.workflow.as_deref() {
                let wf_path = if ceiling_flag.is_some() {
                    let root = wake_spec.trigger_root();
                    let base = wake_spec.base_dir.as_deref().unwrap_or(&root);
                    bee::workflow::validate::resolve_contained_path(
                        &root,
                        base,
                        wf_rel,
                        "wake.workflow",
                    )?
                } else {
                    wake_spec.resolve_path(wf_rel)
                };
                let (wf_spec, wf_dir) = WorkflowSpec::from_path(&wf_path)
                    .map_err(|e| format!("wake.workflow '{}' error: {e}", wf_path.display()))?;
                let parent_policy = match &ceiling_flag {
                    Some(p) => Some(
                        bee_core::Policy::from_path(p)
                            .map_err(|e| format!("ceiling policy '{}' error: {e}", p.display()))?,
                    ),
                    None => None,
                };
                let has_agent_stage = wf_spec.stages.values().any(|s| s.kind == StageKind::Agent);
                let requests_siem = wf_spec.stages.values().any(|s| {
                    s.tools
                        .iter()
                        .chain(s.tool.iter())
                        .any(|t| bee::tools::SIEM_TOOLS.contains(&t.as_str()))
                });
                let (agent_executor, strip_env, delegation_max_concurrent, siem, hooks) =
                    if has_agent_stage {
                        let flags = Flags {
                            config: config_flag,
                            provider: provider_flag,
                            policy: None,
                            ceiling_policy: ceiling_flag.clone(),
                            mcp_config: None,
                            tools: None,
                            system: None,
                            budget: None,
                            turn_limit: None,
                            timeout_secs: None,
                            theme: None,
                            visual_level: None,
                            no_animation: true,
                            sandbox: requested_sandbox,
                        };
                        let resolved_cfg =
                            config::resolve(&cwd, &flags).map_err(|e| e.to_string())?;
                        let built = session::build(&resolved_cfg, CMD).map_err(|e| e.detail)?;
                        let mut strip = session::strip_vars(built.key_env.as_deref());
                        for var in built.extra_key_envs.iter().chain(extra_strip_env.iter()) {
                            if !strip.contains(var) {
                                strip.push(var.clone());
                            }
                        }
                        let (_, max_conc) = resolved_cfg.delegation.resolve();
                        let context_inputs = bee::context::ContextInputs {
                            config: resolved_cfg.context,
                            provider_window: resolved_cfg.provider.context_window,
                            max_tokens: resolved_cfg.provider.max_tokens,
                        };
                        let siem_cfg = if requests_siem
                            || parent_policy.as_ref().is_some_and(|p| p.siem.is_some())
                        {
                            resolved_cfg.siem.clone()
                        } else {
                            Default::default()
                        };
                        let judge = resolved_cfg
                            .breaker
                            .judge_provider
                            .as_deref()
                            .and_then(|alias| built.models.profiles.get(alias))
                            .map(|m| {
                                Arc::new(bee::breaker::ModelJudge::new(m.clone()))
                                    as Arc<dyn bee::breaker::Judge>
                            });
                        let hooks_cfg = resolved_cfg.hooks.clone();
                        let exec: Arc<dyn bee::workflow::AgentStageExecutor> =
                            Arc::new(LiveAgentExecutor {
                                model: Arc::from(built.model),
                                models: built.models,
                                provider_configs: resolved_cfg.providers.clone(),
                                enforcement,
                                strip_env: strip.clone(),
                                siem: siem_cfg.clone(),
                                context: context_inputs,
                                stuck: resolved_cfg.stuck,
                                hooks: hooks_cfg.clone(),
                                delegation: resolved_cfg.delegation,
                                accounts: resolved_cfg.accounts.clone(),
                                harness_env: resolved_cfg
                                    .acp
                                    .harness_env_passthrough
                                    .clone()
                                    .unwrap_or_default(),
                                breaker: resolved_cfg.breaker.clone(),
                                judge,
                                siem_scope_advisory: false,
                                http_scope_advisory: false,
                            });
                        (Some(exec), strip, max_conc, siem_cfg, hooks_cfg)
                    } else {
                        let flags = Flags {
                            config: config_flag,
                            ceiling_policy: ceiling_flag.clone(),
                            sandbox: requested_sandbox,
                            ..Flags::default()
                        };
                        let bounds = config::resolve_operator_bounds(&cwd, &flags)
                            .map_err(|e| e.to_string())?;
                        let siem_cfg = if requests_siem
                            || parent_policy.as_ref().is_some_and(|p| p.siem.is_some())
                        {
                            bounds.siem
                        } else {
                            Default::default()
                        };
                        let hooks_cfg = bounds.hooks;
                        let mut strip = bee::sandbox::key_vars(None);
                        for var in siem_cfg
                            .credential_env_vars()
                            .into_iter()
                            .chain(extra_strip_env)
                        {
                            if !strip.contains(&var) {
                                strip.push(var);
                            }
                        }
                        (
                            None,
                            strip,
                            bee::delegate::DEFAULT_MAX_CONCURRENT as usize,
                            siem_cfg,
                            hooks_cfg,
                        )
                    };

                let checkpoint_store = WorkflowStore::open(workflow_store_dir)
                    .map_err(|e| format!("workflow checkpoint store error: {e}"))?;
                let wf_opts = WorkflowRunOptions {
                    workflow_dir: wf_dir,
                    workdir: None,
                    inputs: Default::default(),
                    parent_policy,
                    validate_opts: WorkflowValidateOptions {
                        skip_policy_compile: is_host,
                    },
                    checkpoint_store: Some(checkpoint_store),
                    transcript_dir: None,
                    run_id: None,
                    resume: false,
                    delegation_max_concurrent,
                    agent_executor,
                    enforcement,
                    strip_env,
                    siem,
                    hooks,
                    siem_scope_advisory: false,
                    http_scope_advisory: false,
                    trigger_context: None,
                    deterministic_registry: None,
                    stop_after_stage: None,
                };
                return execute_workflow_wake(&wf_path, &wake_ctx, wf_opts).await;
            }

            let flags = Flags {
                config: config_flag,
                provider: provider_flag,
                policy: None,
                ceiling_policy: ceiling_flag.clone(),
                mcp_config: None,
                tools: None,
                system: None,
                budget: None,
                turn_limit: None,
                timeout_secs: None,
                theme: None,
                visual_level: None,
                no_animation: true,
                sandbox: requested_sandbox,
            };
            let resolved_cfg = config::resolve(&cwd, &flags).map_err(|e| e.to_string())?;
            let built = session::build(&resolved_cfg, CMD).map_err(|e| e.detail)?;
            let effective_ceiling_path = ceiling_flag.or(resolved_cfg.ceiling_path.clone());
            let scenario = wake_spec
                .build_wake_scenario(&wake_ctx.framed_envelope, effective_ceiling_path.clone())?;
            // Re-verify wake policy attenuation against the operator ceiling before launching the
            // woken episode (protects against policy edits during a long-running `bee trigger watch`).
            if !is_host {
                if let Some(ceiling_path) = &effective_ceiling_path {
                    let ceiling = bee_core::Policy::from_path(ceiling_path).map_err(|e| {
                        format!("ceiling policy '{}' error: {e}", ceiling_path.display())
                    })?;
                    let wake_pol =
                        bee_core::Policy::from_path(&scenario.policy_path).map_err(|e| {
                            format!(
                                "wake policy '{}' error: {e}",
                                scenario.policy_path.display()
                            )
                        })?;
                    ceiling
                        .derive(&bee::grants::resolver_at(None)?, wake_pol)
                        .map_err(|e| format!("wake policy exceeds ceiling: {e}"))?;
                }
            }
            // The line is model text, tool output or an audit target: escaped, so it cannot drive
            // the operator's terminal or start a line of its own (`safe_text`).
            let progress = (!quiet).then(|| {
                Box::new(|line: &str| eprintln!("[wake] {}", bee::safe_text::safe_line(line)))
                    as bee::ProgressSink
            });
            let mut wake_strip_env = built.extra_key_envs;
            wake_strip_env.extend(extra_strip_env);
            let eopts = EpisodeOptions {
                enforcement: Some(enforcement),
                http_scope_advisory: false,
                models: built.models,
                extra_strip_env: wake_strip_env,
                hooks: resolved_cfg.hooks.clone(),
                ..Default::default()
            };
            let transcript = run_episode_with(
                built.model.as_ref(),
                &scenario,
                built.key_env.as_deref(),
                progress,
                eopts,
            )
            .await;
            let succeeded = matches!(
                transcript.status,
                bee::transcript::EpisodeStatus::Completed
                    | bee::transcript::EpisodeStatus::NoToolCalls
                    | bee::transcript::EpisodeStatus::Captured { .. }
                    | bee::transcript::EpisodeStatus::Finished {
                        outcome: bee::tools::finish::FinishOutcome::Completed,
                        ..
                    }
            );
            if !succeeded {
                return Err(format!(
                    "woken episode did not complete: {:?} ({} turn(s))",
                    transcript.status,
                    transcript.turns.len()
                ));
            }
            Ok(WakeOutcome {
                status: format!("{:?}", transcript.status),
                detail: Some(format!("{} turn(s)", transcript.turns.len())),
                workflow_run_id: None,
                workflow_status: None,
            })
        },
    );
    // `None`: the abort signal cut the tick short before it produced an outcome.
    let outcome = until_abort(tick_fut, abort.as_mut()).await;

    // The tick future is gone (finished or dropped); the probe session is still ours to close,
    // with the tick lock held until it is. An abort that arrives during this shutdown no longer
    // changes the outcome; it only bounds how long a stuck shutdown is waited for.
    match abort.as_mut() {
        None => {
            let _ = probe_session.shutdown().await;
        }
        Some(rx) => {
            let give_up = async {
                wait_for_abort(rx).await;
                tokio::time::sleep(PROBE_SHUTDOWN_GRACE).await;
            };
            tokio::select! {
                _ = probe_session.shutdown() => {}
                _ = give_up => eprintln!(
                    "{CMD}: probe session of trigger '{}' did not shut down within {}s of the abort",
                    spec.trigger.name,
                    PROBE_SHUTDOWN_GRACE.as_secs()
                ),
            }
        }
    }
    outcome.transpose()
}

async fn cmd_watch(args: WatchCmdArgs) -> ExitCode {
    if args.webhook_listen.is_some() != args.webhook_config.is_some() {
        eprintln!("{CMD}: --webhook-listen and --webhook-config must be provided together");
        return ExitCode::from(EX_USAGE);
    }

    let cli_sandbox = match session::merge_sandbox_flag(args.sandbox, args.host) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let bounds_flags = Flags {
        config: args.config.clone(),
        ceiling_policy: args.ceiling_policy.clone(),
        sandbox: cli_sandbox,
        ..Flags::default()
    };
    let bounds = match config::resolve_operator_bounds(&cwd, &bounds_flags) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let requested_sandbox = cli_sandbox.or(bounds.sandbox);
    let effective_ceiling_policy = bounds.ceiling_path;
    let is_host = requested_sandbox == Some(bee_userspace::SandboxBackend::Host);
    let enforcement = match session::resolve_enforcement(!is_host, false, requested_sandbox) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };

    let val_opts = ValidateOptions {
        skip_policy_compile: is_host,
    };
    let managed = match load_and_validate_triggers_with_reports(
        &args.paths,
        effective_ceiling_policy.as_deref(),
        &val_opts,
        args.state_dir.as_deref(),
    ) {
        Ok((managed, reports)) => {
            // Shown once, at startup: what the probes are allowed that an operator should know.
            for report in &reports {
                print_validation_warnings(report);
            }
            managed
        }
        Err(errors) => {
            for e in errors {
                eprintln!("{CMD}: {e}");
            }
            return ExitCode::from(EX_USAGE);
        }
    };

    // Validate & resolve webhook configuration and secrets up front (fail closed before binding).
    let mut webhook_strip_env = Vec::new();
    let resolved_webhook = match &args.webhook_config {
        Some(path) => {
            let cfg = match WebhookConfig::from_path(path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{CMD}: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            };
            webhook_strip_env = cfg.secret_env_names();
            match cfg.resolve_from_env() {
                Ok(resolved) => Some(resolved),
                Err(errors) => {
                    for e in errors {
                        eprintln!("{CMD}: {e}");
                    }
                    return ExitCode::from(EX_USAGE);
                }
            }
        }
        None => None,
    };

    let (events_tx, mut events_rx) = mpsc::unbounded_channel::<TriggerEngineEvent>();
    let json_out = args.json;
    let quiet = args.quiet;
    let printer = tokio::spawn(async move {
        while let Some(ev) = events_rx.recv().await {
            if json_out {
                if let Ok(line) = serde_json::to_string(&ev) {
                    println!("{line}");
                }
            } else if !quiet || is_failure_event(&ev) {
                print_engine_event(&ev);
            }
        }
    });

    let executor = Arc::new(CliTriggerExecutor {
        cfg: CliExecConfig {
            enforcement,
            requested_sandbox,
            is_host,
            provider: args.provider,
            config: args.config,
            ceiling_policy: effective_ceiling_policy,
            hooks: bounds.hooks,
            extra_strip_env: webhook_strip_env,
            quiet: args.quiet,
        },
    });
    let scheduler = match TriggerScheduler::new(managed, executor, Some(events_tx)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    let (incoming_tx, mut incoming_rx) = mpsc::channel(256);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (abort_tx, abort_rx) = watch::channel(false);

    // Optional decoupled webhook ingress listener.
    let webhook_server = match (args.webhook_listen, resolved_webhook) {
        (Some(addr), Some(cfg)) => {
            match WebhookServer::bind(addr, cfg, scheduler.event_route_counts(), incoming_tx).await
            {
                Ok(server) => {
                    if !args.quiet && !args.json {
                        eprintln!(
                            "{CMD}: webhook ingress listening on http://{}",
                            server.local_addr()
                        );
                    }
                    Some(server)
                }
                Err(e) => {
                    eprintln!("{CMD}: {e}");
                    return ExitCode::from(EX_IOERR);
                }
            }
        }
        _ => {
            drop(incoming_tx);
            None
        }
    };

    if args.once {
        let results = scheduler
            .run_once(OffsetDateTime::now_utc(), Some(&mut incoming_rx))
            .await;
        drop(webhook_server);
        drop(scheduler);
        let _ = printer.await;
        let had_error = results.iter().any(|r| {
            matches!(
                r,
                Err(_)
                    | Ok(TickReport {
                        outcome: TickOutcome::ProbeFailed { .. }
                            | TickOutcome::WakeFailed { .. }
                            | TickOutcome::LockStuck { .. },
                        ..
                    })
            )
        });
        return if had_error {
            ExitCode::from(EX_DATAERR)
        } else {
            ExitCode::SUCCESS
        };
    }

    // Install the signal handlers before anything is started. From here on SIGINT and SIGTERM
    // are queued for the task below instead of killing the process, including one that arrives
    // before that task is first polled or between its two waits.
    let mut stop_signals = StopSignals::register();
    if !args.quiet {
        eprintln!(
            "{CMD}: watching {} trigger(s); SIGINT or SIGTERM stops, a second one aborts the tick in flight",
            scheduler.triggers().len()
        );
    }

    let webhook_task = webhook_server.map(|server| {
        let rx = shutdown_rx.clone();
        tokio::spawn(async move { server.serve(rx).await })
    });

    // SIGINT and SIGTERM are handled alike. The first asks for a graceful stop: ingress closes,
    // nothing new starts, and a wake in flight is allowed to finish. The second cancels that wake.
    let signal_shutdown_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        if !stop_signals.recv().await {
            return;
        }
        eprintln!(
            "{CMD}: shutdown requested; finishing the tick in flight, if any (signal again to abort it)"
        );
        let _ = signal_shutdown_tx.send(true);
        if stop_signals.recv().await {
            eprintln!("{CMD}: aborting the tick in flight");
            let _ = abort_tx.send(true);
        }
    });

    let run_res = scheduler
        .run(
            &mut incoming_rx,
            ShutdownSignals::new(shutdown_rx, abort_rx),
        )
        .await;
    let _ = shutdown_tx.send(true);
    signal_task.abort();
    if let Some(task) = webhook_task {
        let _ = task.await;
    }
    // `run` closed the channel before draining it, so nothing was accepted after that. This
    // second pass only catches a send that raced the close itself.
    scheduler.dead_letter_queued_events(&mut incoming_rx, "shutdown");
    drop(scheduler);
    let _ = printer.await;

    match run_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            ExitCode::from(EX_SOFTWARE)
        }
    }
}

/// The stop signals `watch` listens for: SIGINT (Ctrl-C) and, on Unix, SIGTERM.
///
/// On Unix the listeners are created once, by [`StopSignals::register`], and reused for every
/// wait. Creating them is what replaces the default "terminate the process" disposition, and a
/// signal delivered between two waits stays queued on the listener instead of being lost.
struct StopSignals {
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
}

impl StopSignals {
    /// Must be called inside the runtime, before the work the signals are meant to stop starts.
    fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                interrupt: signal(SignalKind::interrupt()).ok(),
                terminate: signal(SignalKind::terminate()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Wait for the next stop signal. `false` when no signal handler could be set.
    async fn recv(&mut self) -> bool {
        #[cfg(unix)]
        {
            match (self.interrupt.as_mut(), self.terminate.as_mut()) {
                (Some(int), Some(term)) => tokio::select! {
                    got = int.recv() => got.is_some(),
                    got = term.recv() => got.is_some(),
                },
                (Some(only), None) | (None, Some(only)) => only.recv().await.is_some(),
                (None, None) => false,
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await.is_ok()
        }
    }
}

fn print_validation_warnings(report: &bee::trigger::ValidationReport) {
    for w in &report.warnings {
        eprintln!("{CMD}: warning: trigger '{}': {w}", report.name);
    }
}

/// Engine events that report a failure or a lost-and-preserved event: shown even with `--quiet`.
fn is_failure_event(ev: &TriggerEngineEvent) -> bool {
    matches!(
        ev,
        TriggerEngineEvent::TickError { .. }
            | TriggerEngineEvent::TickRecordWarning { .. }
            | TriggerEngineEvent::TickAborted { .. }
            | TriggerEngineEvent::EventDeadLettered { .. }
            | TriggerEngineEvent::FailureAlert { .. }
    )
}

fn print_engine_event(ev: &TriggerEngineEvent) {
    match ev {
        TriggerEngineEvent::ScheduledTick {
            trigger, schedule, ..
        } => {
            println!("trigger '{trigger}': scheduled tick ({schedule})");
        }
        TriggerEngineEvent::EventReceived {
            source, event_name, ..
        } => {
            println!("event received: source={source} event={event_name}");
        }
        TriggerEngineEvent::EventRouted {
            source,
            event_name,
            matched_triggers,
            ..
        } => {
            println!(
                "event routed: source={source} event={event_name} matched={}",
                matched_triggers.join(",")
            );
        }
        TriggerEngineEvent::EventDeadLettered {
            trigger,
            event_name,
            reason,
            error,
            ..
        } => {
            eprintln!(
                "trigger '{trigger}': dead-lettered (event={}, reason={}, error={})",
                event_name.as_deref().unwrap_or("-"),
                reason,
                error.as_deref().unwrap_or("-")
            );
        }
        TriggerEngineEvent::TickCompleted { report } => {
            println!(
                "trigger '{}': completed outcome={} llm_called={}",
                report.trigger,
                report.outcome.label(),
                report.llm_called
            );
        }
        TriggerEngineEvent::TickError {
            trigger,
            event_name,
            error,
            consecutive_failures,
            dead_lettered,
            ..
        } => {
            eprintln!(
                "trigger '{trigger}': tick error (event={}, consecutive={consecutive_failures}, dead_lettered={dead_lettered}): {error}",
                event_name.as_deref().unwrap_or("-")
            );
        }
        TriggerEngineEvent::TickRecordWarning {
            trigger,
            event_name,
            warning,
            ..
        } => {
            eprintln!(
                "trigger '{trigger}': warning: tick finished but its record is incomplete (event={}): {warning}",
                event_name.as_deref().unwrap_or("-")
            );
        }
        TriggerEngineEvent::TickAborted {
            trigger,
            event_name,
            dead_lettered,
            ..
        } => {
            eprintln!(
                "trigger '{trigger}': tick aborted on shutdown (event={}, dead_lettered={dead_lettered})",
                event_name.as_deref().unwrap_or("-")
            );
        }
        TriggerEngineEvent::FailureAlert {
            trigger,
            consecutive_failures,
            threshold,
            error,
            ..
        } => {
            eprintln!(
                "trigger '{trigger}': [FAILURE ALERT] consecutive={consecutive_failures}/{threshold}: {}",
                error.as_deref().unwrap_or("-")
            );
        }
        TriggerEngineEvent::FailureRecovered {
            trigger,
            previous_failures,
            ..
        } => {
            println!(
                "trigger '{trigger}': recovered after {previous_failures} consecutive failure(s)"
            );
        }
    }
}

async fn cmd_tick(args: TickCmdArgs) -> ExitCode {
    let spec = match TriggerSpec::from_path(&args.trigger) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let cli_sandbox = match session::merge_sandbox_flag(args.sandbox, args.host) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let bounds_flags = Flags {
        config: args.config.clone(),
        ceiling_policy: args.ceiling_policy.clone(),
        sandbox: cli_sandbox,
        ..Flags::default()
    };
    let bounds = match config::resolve_operator_bounds(&cwd, &bounds_flags) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let requested_sandbox = cli_sandbox.or(bounds.sandbox);
    let effective_ceiling_policy = bounds.ceiling_path;
    let is_host = requested_sandbox == Some(bee_userspace::SandboxBackend::Host);
    let val_opts = ValidateOptions {
        skip_policy_compile: is_host,
    };
    match validate_trigger_file(
        &args.trigger,
        effective_ceiling_policy.as_deref(),
        &val_opts,
    ) {
        // To stderr, so `--json` output on stdout stays one report.
        Ok(validation) => print_validation_warnings(&validation),
        Err(errors) => {
            for e in errors {
                eprintln!("{CMD}: {e}");
            }
            return ExitCode::from(EX_USAGE);
        }
    }

    let event = match load_event(args.event_file.as_deref(), args.event_json.as_deref()) {
        Ok(ev) => ev,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    let enforcement = match session::resolve_enforcement(!is_host, false, requested_sandbox) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };

    let state_dir = match resolve_state_dir(&spec, args.state_dir.as_deref()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let store = match TriggerStore::open(&state_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };

    let now = OffsetDateTime::now_utc();

    // Fast-path schedule pre-check BEFORE building the probe sandbox or spawning MCP servers.
    // `tick()` still re-checks under the exclusive `flock` so concurrent invocations stay atomic.
    if !args.force && spec.trigger.schedule.is_some() {
        let state = match store.load_state() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_IOERR);
            }
        };
        match bee::trigger::check_schedule_due(&spec, &state, now, args.force) {
            Ok(Some(schedule)) => {
                let report = bee::trigger::TickReport {
                    trigger: spec.trigger.name.clone(),
                    timestamp_unix: now.unix_timestamp(),
                    outcome: TickOutcome::SkippedSchedule {
                        schedule: schedule.clone(),
                    },
                    llm_called: false,
                    probe_calls: 0,
                    probe_invocations: 0,
                    probe_receipts: vec![],
                    consecutive_failures: state.consecutive_failures,
                    failure_alert: state.consecutive_failures >= spec.trigger.failure_alert_after,
                    dead_lettered: false,
                    record_warnings: vec![],
                };
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                } else {
                    println!(
                        "trigger '{}': skipped (schedule '{}' did not match)",
                        report.trigger, schedule
                    );
                }
                return ExitCode::SUCCESS;
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_USAGE);
            }
        }
    }

    let tick_opts = TickOptions {
        now,
        event_name: args.event_name,
        event,
        force: args.force,
        dry_run: args.dry_run,
        scheduled_for: None,
    };
    let exec_cfg = CliExecConfig {
        enforcement,
        requested_sandbox,
        is_host,
        provider: args.provider,
        config: args.config,
        ceiling_policy: effective_ceiling_policy,
        hooks: bounds.hooks,
        extra_strip_env: vec![],
        quiet: args.quiet,
    };
    let report = execute_cli_trigger_tick(&spec, &store, &tick_opts, &exec_cfg).await;

    match report {
        Ok(report) => {
            // The outcome below was committed; these are the records of it that were not.
            for w in &report.record_warnings {
                eprintln!(
                    "{CMD}: warning: trigger '{}': tick finished but its record is incomplete: {w}",
                    report.trigger
                );
            }
            if let TickOutcome::LockStuck {
                held_secs,
                holder_pid,
                threshold_secs,
            } = &report.outcome
            {
                eprintln!(
                    "{CMD}: trigger '{}': [FAILURE ALERT] another tick (pid {}) has held the tick lock for {held_secs}s (threshold {threshold_secs}s); no tick of this trigger can run until it is gone{}",
                    report.trigger,
                    holder_pid.map_or_else(|| "?".to_string(), |p| p.to_string()),
                    if report.dead_lettered {
                        "; event dead-lettered"
                    } else {
                        ""
                    }
                );
            } else if report.failure_alert
                && !matches!(
                    report.outcome,
                    TickOutcome::ProbeFailed { .. } | TickOutcome::WakeFailed { .. }
                )
            {
                // The two failed outcomes print their own alert below.
                eprintln!(
                    "{CMD}: trigger '{}': [FAILURE ALERT] consecutive={} (outcome {})",
                    report.trigger,
                    report.consecutive_failures,
                    report.outcome.label()
                );
            }
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                match &report.outcome {
                    TickOutcome::SkippedSchedule { schedule } => {
                        println!(
                            "trigger '{}': skipped (schedule '{}' did not match)",
                            report.trigger, schedule
                        );
                    }
                    TickOutcome::SkippedBusy {} => {
                        println!(
                            "trigger '{}': skipped (another tick of this trigger is in progress){}",
                            report.trigger,
                            if report.dead_lettered {
                                "; event dead-lettered"
                            } else {
                                ""
                            }
                        );
                    }
                    // Reported on stderr above.
                    TickOutcome::LockStuck { .. } => {}
                    TickOutcome::WakeBlocked {
                        reason,
                        wake_outcome,
                        ..
                    } => {
                        println!(
                            "trigger '{}': woken -> workflow blocked, waiting for an operator ({}){}",
                            report.trigger,
                            wake_outcome.detail.as_deref().unwrap_or(""),
                            reason
                                .as_deref()
                                .map(|r| format!(" — {r}"))
                                .unwrap_or_default()
                        );
                    }
                    TickOutcome::CheckedNoWake { reason } => {
                        println!(
                            "trigger '{}': checked, no wake (0 LLM calls){}",
                            report.trigger,
                            reason
                                .as_deref()
                                .map(|r| format!(" — {r}"))
                                .unwrap_or_default()
                        );
                    }
                    TickOutcome::Suppressed {
                        by,
                        dedup_key,
                        reason,
                    } => {
                        println!(
                            "trigger '{}': suppressed by {by} (0 LLM calls, key={}){}",
                            report.trigger,
                            dedup_key.as_deref().unwrap_or("-"),
                            reason
                                .as_deref()
                                .map(|r| format!(" — {r}"))
                                .unwrap_or_default()
                        );
                    }
                    TickOutcome::DryRunWouldWake {
                        reason, dedup_key, ..
                    } => {
                        println!(
                            "trigger '{}': dry-run would wake (0 LLM calls, key={}){}",
                            report.trigger,
                            dedup_key.as_deref().unwrap_or("-"),
                            reason
                                .as_deref()
                                .map(|r| format!(" — {r}"))
                                .unwrap_or_default()
                        );
                    }
                    TickOutcome::Woken {
                        reason,
                        wake_outcome,
                        ..
                    } => {
                        println!(
                            "trigger '{}': woken -> {} ({}){}",
                            report.trigger,
                            wake_outcome.status,
                            wake_outcome.detail.as_deref().unwrap_or(""),
                            reason
                                .as_deref()
                                .map(|r| format!(" — {r}"))
                                .unwrap_or_default()
                        );
                    }
                    TickOutcome::ProbeFailed {
                        error,
                        consecutive_failures,
                        failure_alert,
                    } => {
                        let alert = if *failure_alert {
                            " [FAILURE ALERT]"
                        } else {
                            ""
                        };
                        eprintln!(
                            "trigger '{}': probe failed (consecutive={consecutive_failures}){alert}: {error}",
                            report.trigger
                        );
                    }
                    TickOutcome::WakeFailed {
                        error,
                        consecutive_failures,
                        failure_alert,
                        ..
                    } => {
                        let alert = if *failure_alert {
                            " [FAILURE ALERT]"
                        } else {
                            ""
                        };
                        eprintln!(
                            "trigger '{}': wake failed (consecutive={consecutive_failures}){alert}: {error}",
                            report.trigger
                        );
                    }
                }
            }
            // An ordinary overlap (`skipped_busy`) exits 0; a lock stuck for hours does not.
            if matches!(
                report.outcome,
                TickOutcome::ProbeFailed { .. }
                    | TickOutcome::WakeFailed { .. }
                    | TickOutcome::LockStuck { .. }
            ) {
                ExitCode::from(EX_DATAERR)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            // No report means nothing was recorded: keep the event and count the failure here.
            let record = record_tick_error(&spec, &store, &tick_opts, &e);
            eprintln!("{CMD}: {e}");
            if record.dead_lettered {
                eprintln!("{CMD}: event preserved in the dead-letter queue (`bee trigger dlq`)");
            }
            ExitCode::from(EX_SOFTWARE)
        }
    }
}

fn resolve_state_dir(spec: &TriggerSpec, explicit: Option<&Path>) -> Result<PathBuf, String> {
    match explicit {
        Some(dir) => Ok(dir.to_path_buf()),
        None => TriggerStore::default_dir(&spec.trigger.name),
    }
}

fn load_event(
    event_file: Option<&Path>,
    event_json: Option<&str>,
) -> Result<Option<Value>, String> {
    match (event_file, event_json) {
        (Some(path), None) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read event file '{}': {e}", path.display()))?;
            let val: Value = serde_json::from_str(&text)
                .map_err(|e| format!("invalid JSON in event file '{}': {e}", path.display()))?;
            Ok(Some(val))
        }
        (None, Some(raw)) => {
            let val: Value =
                serde_json::from_str(raw).map_err(|e| format!("invalid --event-json: {e}"))?;
            Ok(Some(val))
        }
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err("pass either --event-file or --event-json, not both".into()),
    }
}
