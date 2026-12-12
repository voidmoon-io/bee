//! `bee workflow` — declarative typed multi-stage workflows (MOON-351).
//!
//! Subcommands:
//! - `bee workflow validate <path>` — offline validation of DAG/FSM soundness, typed output
//!   schemas, TypeScript/Python script compilation, feature/tool availability, and static policy
//!   attenuation (`stage_policy ⊆ parent`) before any kernel scope or LLM client exists.
//! - `bee workflow run <path>` — execute a validated workflow with zero-LLM deterministic stages,
//!   attenuated subagent stages, bounded `foreach` fan-out, shared `Budget` + `SpendCap`, and
//!   atomic stage checkpoints for crash/`--resume`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};

use bee::workflow::{
    run_workflow, validate_workflow_file, LiveAgentExecutor, StageKind, ValidateOptions,
    WorkflowRunOptions, WorkflowRunStatus, WorkflowStore,
};

use crate::app::config::{self, Flags};
use crate::app::session::{self, EX_DATAERR, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee workflow";

#[derive(Args, Debug)]
pub struct WorkflowArgs {
    #[command(subcommand)]
    pub cmd: WorkflowCmd,
}

#[derive(Subcommand, Debug)]
pub enum WorkflowCmd {
    /// Offline-validate a workflow TOML (or directory containing `workflow.toml`): DAG soundness,
    /// deterministic scripts (TypeScript default / legacy Python), tool/feature availability, and
    /// static policy attenuation (`stage ⊆ parent`).
    Validate {
        /// Path to `workflow.toml` or a directory containing `workflow.toml`.
        workflow: PathBuf,
        /// Parent capability ceiling policy (`stage_policy ⊆ parent` verified for every stage).
        #[arg(long, alias = "parent")]
        policy: Option<PathBuf>,
        /// Skip compiling policies against the local host resolver (for host-mode specs).
        #[arg(long)]
        host: bool,
        /// Emit the validation report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Execute a declarative multi-stage workflow with atomic stage checkpoints.
    Run(WorkflowRunArgs),
}

#[derive(Args, Debug)]
pub struct WorkflowRunArgs {
    /// Path to `workflow.toml` or a directory containing `workflow.toml`.
    pub workflow: PathBuf,
    /// Parent capability ceiling policy enforced statically across every stage.
    #[arg(long, alias = "parent")]
    pub policy: Option<PathBuf>,
    /// Provider TOML (required only if the workflow reaches an `agent` stage).
    #[arg(long)]
    pub provider: Option<PathBuf>,
    /// Explicit configuration file.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Override checkpoint directory (defaults to `$XDG_STATE_HOME/bee/workflows`).
    #[arg(long)]
    pub checkpoint_dir: Option<PathBuf>,
    /// Stable run ID for checkpointing (auto-generated if omitted).
    #[arg(long, conflicts_with = "resume")]
    pub run_id: Option<String>,
    /// Resume an interrupted workflow run from its last committed stage checkpoint.
    #[arg(long, conflicts_with = "run_id")]
    pub resume: Option<String>,
    /// Run unenforced in host mode (shorthand for `--sandbox host`).
    #[arg(long)]
    pub host: bool,
    /// Sandbox enforcement backend (`ebpf`, `landlock`, `seatbelt`, `host`).
    #[arg(long, value_name = "BACKEND")]
    pub sandbox: Option<bee_userspace::SandboxBackend>,
    /// Write the JSON workflow report to this file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

pub fn main(args: WorkflowArgs) -> ExitCode {
    match args.cmd {
        WorkflowCmd::Validate {
            workflow,
            policy,
            host,
            json,
        } => cmd_validate(&workflow, policy.as_deref(), host, json),
        WorkflowCmd::Run(run_args) => {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("{CMD}: cannot start async runtime: {e}");
                    return ExitCode::from(EX_SOFTWARE);
                }
            };
            runtime.block_on(run_workflow_cmd(run_args))
        }
    }
}

/// Offline static validation entry point shared by `bee workflow validate` and `bee validate --workflow`.
pub fn cmd_validate(
    workflow: &Path,
    parent_policy: Option<&Path>,
    skip_compile: bool,
    json_out: bool,
) -> ExitCode {
    let opts = ValidateOptions {
        skip_policy_compile: skip_compile,
    };
    match validate_workflow_file(workflow, parent_policy, &opts) {
        Ok((_, _, report)) => {
            if json_out {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("{CMD}: json error: {e}");
                        return ExitCode::from(EX_SOFTWARE);
                    }
                }
            } else {
                let atten = if report.attenuated_against_parent {
                    " (all stages proven <= parent policy)"
                } else {
                    ""
                };
                println!(
                    "workflow '{}' is valid: {} stage(s) ({} deterministic, {} agent){atten}",
                    report.name,
                    report.stage_count,
                    report.deterministic_stages.len(),
                    report.agent_stages.len(),
                );
            }
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for e in errors {
                eprintln!("workflow validation error: {e}");
            }
            ExitCode::from(EX_USAGE)
        }
    }
}

/// Execute a workflow from `bee workflow run` or `bee run --workflow`.
pub async fn run_workflow_cmd(args: WorkflowRunArgs) -> ExitCode {
    let requested_sandbox = match session::merge_sandbox_flag(args.sandbox, args.host) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{CMD}: {}", e.detail);
            return ExitCode::from(e.code);
        }
    };
    let host_mode = requested_sandbox == Some(bee_userspace::SandboxBackend::Host);
    let validate_opts = ValidateOptions {
        skip_policy_compile: host_mode,
    };

    let (spec, workflow_dir, _val_report) =
        match validate_workflow_file(&args.workflow, args.policy.as_deref(), &validate_opts) {
            Ok(v) => v,
            Err(errors) => {
                for e in errors {
                    eprintln!("{CMD}: {e}");
                }
                return ExitCode::from(EX_USAGE);
            }
        };

    let has_policy = args.policy.is_some() || spec.stages.values().any(|s| s.policy.is_some());
    let enforcement =
        match session::resolve_enforcement(has_policy, args.policy.is_some(), requested_sandbox) {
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

    let parent_policy = match &args.policy {
        Some(p) => match bee_core::Policy::from_path(p) {
            Ok(pol) => Some(pol),
            Err(e) => {
                eprintln!("{CMD}: parent policy '{}' error: {e}", p.display());
                return ExitCode::from(EX_USAGE);
            }
        },
        None => None,
    };

    // Only construct an LLM model if the workflow actually contains an `agent` stage!
    let has_agent_stage = spec.stages.values().any(|s| s.kind == StageKind::Agent);
    let (agent_executor, strip_env, delegation_max_concurrent) = if has_agent_stage {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let flags = Flags {
            config: args.config.clone(),
            provider: args.provider.clone(),
            policy: args.policy.clone(),
            sandbox: requested_sandbox,
            ..Flags::default()
        };
        let cfg = match config::resolve(&cwd, &flags) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_USAGE);
            }
        };
        let built = match session::build(&cfg, CMD) {
            Ok(s) => s,
            Err(e) => return session::fail(CMD, &e),
        };
        let mut strip = session::strip_vars(built.key_env.as_deref());
        for p in cfg.providers.values() {
            if !p.api_key_env.is_empty() {
                strip.push(p.api_key_env.clone());
            }
        }
        let (_, max_conc) = cfg.delegation.resolve();
        let exec: Arc<dyn bee::workflow::AgentStageExecutor> = Arc::new(LiveAgentExecutor {
            model: Arc::from(built.model),
            enforcement,
            strip_env: strip.clone(),
        });
        (Some(exec), strip, max_conc)
    } else {
        (
            None,
            bee::sandbox::key_vars(None),
            bee::delegate::DEFAULT_MAX_CONCURRENT as usize,
        )
    };

    let checkpoint_dir = args
        .checkpoint_dir
        .or_else(WorkflowStore::default_dir)
        .unwrap_or_else(|| PathBuf::from(".bee/workflows"));
    let checkpoint_store = match WorkflowStore::open(checkpoint_dir) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("{CMD}: checkpoint store error: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };

    let (run_id, resume) = match (&args.resume, &args.run_id) {
        (Some(id), _) => (Some(id.clone()), true),
        (None, id) => (id.clone(), false),
    };

    let opts = WorkflowRunOptions {
        workflow_dir,
        parent_policy,
        validate_opts,
        checkpoint_store,
        run_id,
        resume,
        delegation_max_concurrent,
        agent_executor,
        enforcement,
        strip_env,
        deterministic_registry: None,
        stop_after_stage: None,
    };

    let report = match run_workflow(&spec, &opts).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_DATAERR);
        }
    };

    let json = match serde_json::to_string_pretty(&report) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: json error: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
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

    match report.status {
        WorkflowRunStatus::Completed => ExitCode::SUCCESS,
        WorkflowRunStatus::Blocked => ExitCode::from(bee::episode::EXIT_INCOMPLETE),
        WorkflowRunStatus::Failed | WorkflowRunStatus::Running => ExitCode::from(EX_DATAERR),
    }
}
