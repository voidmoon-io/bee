//! Dispatch and operate durable subscriptions, or validate and run typed stages.

mod dispatch;
mod operations;
pub(super) use dispatch::read_program;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};
use serde_json::Value;

use bee::workflow::{
    parse_cli_input_value, run_workflow, validate_workflow_file, validate_workflow_rooted,
    LiveAgentExecutor, StageKind, ValidateOptions, WorkflowRunOptions, WorkflowRunStatus,
    WorkflowSpec, WorkflowStore,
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
    /// Admit a pushed event or poll page and drive pending PsychoScript subscriptions.
    Dispatch(dispatch::Dispatch),
    /// Own the external journal and automatically run ready workflows until stopped.
    Serve(dispatch::Serve),
    /// Queue a push or poll page using the installed program without running tools.
    Submit(dispatch::Submit),
    #[command(flatten)]
    Operations(operations::Command),
    /// Offline-validate a workflow TOML (or directory containing `workflow.toml`): DAG soundness,
    /// deterministic scripts (TypeScript), tool/feature availability, and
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
    /// Execute a declarative multi-stage workflow with durable stage receipts.
    Run(Box<WorkflowRunArgs>),
}

#[derive(Args, Debug)]
pub struct WorkflowRunArgs {
    /// Path to `workflow.toml` or a directory containing `workflow.toml`.
    pub workflow: PathBuf,
    /// Parent capability ceiling policy enforced statically across every stage.
    #[arg(long, alias = "parent")]
    pub policy: Option<PathBuf>,
    /// Operator capability ceiling policy (also honored from user config `[policy] ceiling`).
    /// When combined with `--policy`, `--policy` is attenuated against this ceiling.
    #[arg(long)]
    pub ceiling_policy: Option<PathBuf>,
    /// Provider TOML (required only if the workflow reaches an `agent` stage).
    #[arg(long)]
    pub provider: Option<PathBuf>,
    /// Explicit configuration file.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Override workflow journal directory (defaults to `$XDG_STATE_HOME/bee/workflows`).
    #[arg(long)]
    pub checkpoint_dir: Option<PathBuf>,
    /// Override directory for persisted agent stage transcripts (MOON-378).
    #[arg(long)]
    pub transcript_dir: Option<PathBuf>,
    /// Working directory for workflow stages (defaults to `[workflow].workdir`, else caller cwd, MOON-379).
    #[arg(long)]
    pub workdir: Option<PathBuf>,
    /// Typed runtime input override (`KEY=VALUE`, repeatable, MOON-379).
    #[arg(long = "input", value_name = "KEY=VALUE")]
    pub input: Vec<String>,
    /// Runtime inputs as a JSON object string or `@path/to/inputs.json` (MOON-379).
    #[arg(long = "input-json", value_name = "JSON|@FILE")]
    pub input_json: Option<String>,
    /// Stable run ID for journal recovery (auto-generated if omitted).
    #[arg(long, conflicts_with = "resume")]
    pub run_id: Option<String>,
    /// Resume from committed stage and item receipts in the SQLite journal.
    #[arg(long, conflicts_with = "run_id")]
    pub resume: Option<String>,
    /// Run unenforced in host mode (shorthand for `--sandbox host`).
    #[arg(long)]
    pub host: bool,
    /// Sandbox enforcement backend (`ebpf`, `landlock`, `seatbelt`, `host`).
    #[arg(long, value_name = "BACKEND")]
    pub sandbox: Option<bee_userspace::SandboxBackend>,
    /// Accept `[policy.http]` interception enforced by the proxy alone.
    #[arg(long)]
    pub http_scope_advisory: bool,
    /// Accept `[policy.siem]` telemetry worker confinement in user space only.
    #[arg(long)]
    pub siem_scope_advisory: bool,
    /// Write the JSON workflow report to this file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

pub fn main(args: WorkflowArgs) -> ExitCode {
    match args.cmd {
        WorkflowCmd::Operations(command) => {
            block_on(async move { report(command.execute().await) })
        }
        WorkflowCmd::Validate {
            workflow,
            policy,
            host,
            json,
        } => cmd_validate(&workflow, policy.as_deref(), host, json),
        WorkflowCmd::Run(args) => block_on(run_workflow_cmd(*args)),
        WorkflowCmd::Dispatch(args) => block_on(async move { report(args.run().await) }),
        WorkflowCmd::Serve(args) => block_on(async move { report(args.run().await) }),
        WorkflowCmd::Submit(args) => report(args.run()),
    }
}

fn report(result: Result<(), impl std::fmt::Display>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            ExitCode::from(EX_DATAERR)
        }
    }
}

fn block_on(command: impl std::future::Future<Output = ExitCode>) -> ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(command),
        Err(e) => {
            eprintln!("{CMD}: cannot start async runtime: {e}");
            ExitCode::from(EX_SOFTWARE)
        }
    }
}

/// Offline static validation entry point.
fn cmd_validate(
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

/// Execute a workflow from `bee workflow run`.
async fn run_workflow_cmd(args: WorkflowRunArgs) -> ExitCode {
    let cli_sandbox = match session::merge_sandbox_flag(args.sandbox, args.host) {
        Ok(b) => b,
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
    let host_mode = requested_sandbox == Some(bee_userspace::SandboxBackend::Host);
    let validate_opts = ValidateOptions {
        skip_policy_compile: host_mode,
    };

    // Derive effective parent ceiling from operator bounds (`--ceiling-policy` / user config
    // `[policy] ceiling`) and explicit CLI `--policy` (attenuating `--policy` against the ceiling
    // when both are present).
    let explicit_policy = match &args.policy {
        Some(p) => match bee_core::Policy::from_path(p) {
            Ok(pol) => Some(pol),
            Err(e) => {
                eprintln!("{CMD}: parent policy '{}' error: {e}", p.display());
                return ExitCode::from(EX_USAGE);
            }
        },
        None => None,
    };
    // Both are the operator's own: compared at the operator's root (`--workdir`, else the
    // process working directory). Each stage's policy is then compared at that stage's root.
    let parent_policy = match (bounds.ceiling, explicit_policy) {
        (Some(ceiling), Some(explicit)) => match bee::grants::resolver_at(args.workdir.as_deref())
            .and_then(|r| ceiling.derive(&r, explicit).map_err(|e| e.to_string()))
        {
            Ok(derived) => Some(derived),
            Err(e) => {
                eprintln!("{CMD}: --policy exceeds operator ceiling: {e}");
                return ExitCode::from(EX_USAGE);
            }
        },
        (Some(ceiling), None) => Some(ceiling),
        (None, Some(explicit)) => Some(explicit),
        (None, None) => None,
    };

    let (spec, workflow_dir) = match WorkflowSpec::from_path(&args.workflow) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    if let Err(errors) = validate_workflow_rooted(
        &spec,
        &workflow_dir,
        parent_policy.as_ref(),
        args.workdir.as_deref(),
        &validate_opts,
    ) {
        for e in errors {
            eprintln!("{CMD}: {e}");
        }
        return ExitCode::from(EX_USAGE);
    }

    // Parse and validate CLI `--input-json` + `--input key=value` against `[inputs]` before
    // building any model client or sandbox scope (MOON-379).
    let raw_inputs = match parse_workflow_inputs(&spec, args.input_json.as_deref(), &args.input) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    if let Err(errs) = spec.resolve_inputs(&raw_inputs) {
        for e in errs {
            eprintln!("{CMD}: {e}");
        }
        return ExitCode::from(EX_USAGE);
    }

    let all_stages_have_policy =
        parent_policy.is_some() || spec.stages.values().all(|s| s.policy.is_some());
    if !host_mode && !all_stages_have_policy && spec.stages.values().any(|s| s.policy.is_some()) {
        let missing: Vec<&str> = spec
            .stages
            .iter()
            .filter_map(|(id, s)| s.policy.is_none().then_some(id.as_str()))
            .collect();
        eprintln!(
            "{CMD}: stage(s) {} omit `policy` while other stages declare one (and no parent/ceiling \
             policy is set); declare `policy` on every stage, pass --policy/--ceiling-policy, or \
             pass --host",
            missing.join(", ")
        );
        return ExitCode::from(EX_USAGE);
    }
    let enforcement = match session::resolve_enforcement(
        all_stages_have_policy,
        parent_policy.is_some(),
        requested_sandbox,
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

    // Only construct an LLM model if the workflow actually contains an `agent` stage!
    let has_agent_stage = spec.stages.values().any(|s| s.kind == StageKind::Agent);
    let requests_siem = spec.stages.values().any(|s| {
        s.tools
            .iter()
            .chain(s.tool.iter())
            .any(|t| bee::tools::SIEM_TOOLS.contains(&t.as_str()))
    });
    let (agent_executor, strip_env, delegation_max_concurrent, siem, hooks) = if has_agent_stage {
        let flags = Flags {
            config: args.config.clone(),
            provider: args.provider.clone(),
            policy: args.policy.clone(),
            ceiling_policy: bounds.ceiling_path.clone(),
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
        for var in &built.extra_key_envs {
            if !strip.contains(var) {
                strip.push(var.clone());
            }
        }
        let (_, max_conc) = cfg.delegation.resolve();
        let context_inputs = bee::context::ContextInputs {
            config: cfg.context,
            provider_window: cfg.provider.context_window,
            max_tokens: cfg.provider.max_tokens,
        };
        let siem_cfg = if requests_siem || parent_policy.as_ref().is_some_and(|p| p.siem.is_some())
        {
            cfg.siem.clone()
        } else {
            Default::default()
        };
        let judge = cfg
            .breaker
            .judge_provider
            .as_deref()
            .and_then(|alias| built.models.profiles.get(alias))
            .map(|m| {
                Arc::new(bee::breaker::ModelJudge::new(m.clone())) as Arc<dyn bee::breaker::Judge>
            });
        let hooks_cfg = cfg.hooks.clone();
        let exec: Arc<dyn bee::workflow::AgentStageExecutor> = Arc::new(LiveAgentExecutor {
            model: Arc::from(built.model),
            models: built.models,
            provider_configs: cfg.providers.clone(),
            enforcement,
            strip_env: strip.clone(),
            siem: siem_cfg.clone(),
            context: context_inputs,
            stuck: cfg.stuck,
            hooks: hooks_cfg.clone(),
            delegation: cfg.delegation,
            accounts: cfg.accounts.clone(),
            harness_env: cfg.acp.harness_env_passthrough.clone().unwrap_or_default(),
            breaker: cfg.breaker.clone(),
            judge,
            siem_scope_advisory: args.siem_scope_advisory,
            http_scope_advisory: args.http_scope_advisory,
        });
        (Some(exec), strip, max_conc, siem_cfg, hooks_cfg)
    } else {
        let siem_cfg = if requests_siem || parent_policy.as_ref().is_some_and(|p| p.siem.is_some())
        {
            bounds.siem
        } else {
            Default::default()
        };
        let hooks_cfg = bounds.hooks;
        let mut strip = bee::sandbox::key_vars(None);
        for var in siem_cfg.credential_env_vars() {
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
        workdir: args.workdir,
        inputs: raw_inputs,
        parent_policy,
        validate_opts,
        checkpoint_store,
        transcript_dir: args.transcript_dir,
        run_id,
        resume,
        delegation_max_concurrent,
        agent_executor,
        enforcement,
        strip_env,
        siem,
        hooks,
        siem_scope_advisory: args.siem_scope_advisory,
        http_scope_advisory: args.http_scope_advisory,
        trigger_context: None,
        deterministic_registry: None,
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

    // An unmet exit gate is in the JSON report (`stages[].exit_gate_unmet`); say it on stderr too,
    // where an operator reading the terminal will see it.
    for stage in &report.stages {
        if !stage.exit_gate_unmet.is_empty() {
            eprintln!(
                "{CMD}: stage '{}' ended with its exit gate unmet: required tool(s) never called \
                 successfully: {}",
                stage.stage_id,
                stage.exit_gate_unmet.join(", ")
            );
        }
    }

    match report.status {
        WorkflowRunStatus::Completed => ExitCode::SUCCESS,
        WorkflowRunStatus::Blocked => ExitCode::from(bee::episode::EXIT_INCOMPLETE),
        WorkflowRunStatus::Failed | WorkflowRunStatus::Running => ExitCode::from(EX_DATAERR),
    }
}

/// Parse `--input-json <JSON|@file>` and repeatable `--input key=value` overrides into a map of
/// typed JSON values according to `spec.inputs` (MOON-379).
pub fn parse_workflow_inputs(
    spec: &WorkflowSpec,
    input_json: Option<&str>,
    kv_pairs: &[String],
) -> Result<BTreeMap<String, Value>, String> {
    let mut map = BTreeMap::new();
    if let Some(raw_or_file) = input_json {
        let json_text = if let Some(path) = raw_or_file.strip_prefix('@') {
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read --input-json file '{path}': {e}"))?
        } else {
            raw_or_file.to_string()
        };
        let parsed: Value =
            serde_json::from_str(&json_text).map_err(|e| format!("invalid --input-json: {e}"))?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| "--input-json must be a JSON object".to_string())?;
        for (k, v) in obj {
            map.insert(k.clone(), v.clone());
        }
    }
    for pair in kv_pairs {
        let Some((key, raw_val)) = pair.split_once('=') else {
            return Err(format!("invalid --input '{pair}': expected KEY=VALUE"));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("invalid --input '{pair}': key must not be empty"));
        }
        let val = match spec.inputs.get(key) {
            Some(schema) => parse_cli_input_value(&schema.kind, raw_val)
                .map_err(|e| format!("invalid --input '{key}': {e}"))?,
            None => Value::String(raw_val.to_string()),
        };
        map.insert(key.to_string(), val);
    }
    Ok(map)
}
