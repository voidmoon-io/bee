//! `bee audit` — built-in source audit workflow plus report/SARIF generation
//! (specs/029-source-audit-workflow).
//!
//! `bee audit` embeds `workflows/audit.toml` by default, runs it through the declarative
//! workflow engine with the same policy/provider/enforcement resolution as
//! `bee workflow run`, then folds the finding ledger into:
//!   * `audit-report.json`
//!   * `audit-report.md`
//!   * `audit.sarif`
//!
//! `bee audit report` skips the workflow and emits those files from the existing ledger.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};
use serde_json::Value;

use bee::audit::{
    fold_ledger_report, report_from_view, write_report, write_workflow_report, AuditCoverage,
    AuditReport, DEFAULT_REPORT_DIR, EMBEDDED_WORKFLOW,
};
use bee::findings::{fold, Ledger};
use bee::safe_text::safe_line;
use bee::workflow::{
    run_workflow, validate_workflow_rooted, LiveAgentExecutor, StageKind, ValidateOptions,
    WorkflowRunOptions, WorkflowRunStatus, WorkflowSpec, WorkflowStore,
};

use crate::app::config::{self, Flags};
use crate::app::session::{self, EX_DATAERR, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee audit";

#[derive(Args, Debug)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub cmd: Option<AuditCmd>,
    #[command(flatten)]
    pub run: AuditRunArgs,
}

#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    /// Render `audit-report.json`, `audit-report.md`, and `audit.sarif` from the existing
    /// finding ledger without running the workflow.
    Report(AuditReportArgs),
}

#[derive(Args, Debug)]
pub struct AuditReportArgs {
    /// Ledger directory (default: `.bee/findings` under the current directory).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Output directory for the report files (default: `.bee/audit`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print the structured report JSON to stdout instead of a short summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AuditRunArgs {
    /// Workflow TOML (default: the embedded built-in audit workflow).
    #[arg(long)]
    pub workflow: Option<PathBuf>,
    /// Provider TOML for the agent stages.
    #[arg(long)]
    pub provider: Option<PathBuf>,
    /// Parent capability ceiling policy enforced statically across every stage.
    #[arg(long, alias = "parent")]
    pub policy: Option<PathBuf>,
    /// Operator capability ceiling policy (also honored from user config `[policy] ceiling`).
    #[arg(long)]
    pub ceiling_policy: Option<PathBuf>,
    /// Explicit configuration file.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Override checkpoint directory (defaults to `$XDG_STATE_HOME/bee/workflows`).
    #[arg(long)]
    pub checkpoint_dir: Option<PathBuf>,
    /// Override directory for persisted agent stage transcripts.
    #[arg(long)]
    pub transcript_dir: Option<PathBuf>,
    /// Working directory for workflow stages (defaults to caller cwd).
    #[arg(long)]
    pub workdir: Option<PathBuf>,
    /// Typed runtime input override (`KEY=VALUE`, repeatable).
    #[arg(long = "input", value_name = "KEY=VALUE")]
    pub input: Vec<String>,
    /// Runtime inputs as a JSON object string or `@path/to/inputs.json`.
    #[arg(long = "input-json", value_name = "JSON|@FILE")]
    pub input_json: Option<String>,
    /// What matters most in your own words (sets the `threat_model` input).
    #[arg(long)]
    pub threat_model: Option<String>,
    /// Optional live HTTP target host already permitted by `[policy.http]`.
    #[arg(long)]
    pub target_host: Option<String>,
    /// Fail (exit 65) when findings were recorded but none has agent-reported proven impact.
    #[arg(long)]
    pub gate: bool,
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
    /// Accept `[policy.http]` interception enforced by the proxy alone.
    #[arg(long)]
    pub http_scope_advisory: bool,
    /// Directory for `audit-report.json`, `audit-report.md`, `audit.sarif` and `workflow.json`
    /// (default: `.bee/audit` under the working directory).
    #[arg(long)]
    pub report_dir: Option<PathBuf>,
    /// Print the structured audit report JSON to stdout instead of a short summary.
    #[arg(long)]
    pub json: bool,
}

pub fn main(args: AuditArgs) -> ExitCode {
    if let Some(cmd) = args.cmd {
        return match cmd {
            AuditCmd::Report(a) => report_cmd(a),
        };
    }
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
    runtime.block_on(run_audit(args.run))
}

fn report_cmd(args: AuditReportArgs) -> ExitCode {
    let ledger = Ledger::resolve(args.dir.as_deref());
    let view = match fold(&ledger) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    let report = report_from_view(&view, "report", None, None, None);
    let out_dir = args
        .out
        .unwrap_or_else(|| PathBuf::from(DEFAULT_REPORT_DIR));
    if let Err(e) = write_report(&out_dir, &report) {
        eprintln!(
            "{CMD}: cannot write report to {}: {e}",
            safe_line(&out_dir.display().to_string())
        );
        return ExitCode::from(EX_IOERR);
    }
    print_summary(&report, &out_dir, args.json);
    ExitCode::SUCCESS
}

fn print_summary(report: &AuditReport, out_dir: &std::path::Path, json: bool) {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("{CMD}: json error: {e}"),
        }
        return;
    }
    println!(
        "decision: {} ({} finding(s): proven {}, source-supported {}, asserted {})",
        safe_line(&report.decision),
        report.counts.total,
        report.counts.proven,
        report.counts.source_supported,
        report.counts.asserted
    );
    println!(
        "report: {}",
        safe_line(&out_dir.join("audit-report.md").display().to_string())
    );
    println!(
        "json: {}",
        safe_line(&out_dir.join("audit-report.json").display().to_string())
    );
    println!(
        "sarif: {}",
        safe_line(&out_dir.join("audit.sarif").display().to_string())
    );
}

async fn run_audit(args: AuditRunArgs) -> ExitCode {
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

    let (spec, workflow_dir) = match &args.workflow {
        Some(path) => match WorkflowSpec::from_path(path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_USAGE);
            }
        },
        None => match WorkflowSpec::from_toml(EMBEDDED_WORKFLOW) {
            Ok(spec) => (spec, cwd.clone()),
            Err(e) => {
                eprintln!("{CMD}: embedded workflow error: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        },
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
        eprintln!(
            "{CMD}: built-in workflow needs `--features sec` (and `intercept` for HTTP proofs); \
             or pass --workflow with a workflow matching your build"
        );
        return ExitCode::from(EX_USAGE);
    }

    let mut raw_inputs = match crate::app::workflow::parse_workflow_inputs(
        &spec,
        args.input_json.as_deref(),
        &args.input,
    ) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    if let Some(tm) = &args.threat_model {
        raw_inputs.insert("threat_model".to_string(), Value::String(tm.clone()));
    }
    if let Some(host) = &args.target_host {
        raw_inputs.insert("target_host".to_string(), Value::String(host.clone()));
    }
    if args.gate {
        raw_inputs.insert("gate".to_string(), Value::Bool(true));
    }
    if let Err(errs) = spec.resolve_inputs(&raw_inputs) {
        for e in errs {
            eprintln!("{CMD}: {e}");
        }
        return ExitCode::from(EX_USAGE);
    }

    let all_stages_have_policy =
        parent_policy.is_some() || spec.stages.values().all(|s| s.policy.is_some());
    if !host_mode && !all_stages_have_policy && spec.stages.values().any(|s| s.policy.is_some()) {
        eprintln!(
            "{CMD}: stages omit `policy` while others declare one; pass --policy/--ceiling-policy or --host"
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

    let has_agent_stage = spec.stages.values().any(|s| s.kind == StageKind::Agent);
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
        let siem_cfg = if parent_policy.as_ref().is_some_and(|p| p.siem.is_some()) {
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
            siem_scope_advisory: false,
            http_scope_advisory: args.http_scope_advisory,
        });
        (Some(exec), strip, max_conc, siem_cfg, hooks_cfg)
    } else {
        let siem_cfg = bounds.siem;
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
        workdir: args.workdir.clone(),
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
        siem_scope_advisory: false,
        http_scope_advisory: args.http_scope_advisory,
        trigger_context: None,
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

    let workdir = args.workdir.clone().unwrap_or_else(|| cwd.clone());
    let workdir = if workdir.is_absolute() {
        workdir
    } else {
        cwd.join(workdir)
    };
    let report_dir = match args.report_dir.clone() {
        Some(p) if p.is_absolute() => p,
        Some(p) => workdir.join(p),
        None => workdir.join(DEFAULT_REPORT_DIR),
    };
    let workflow_json = match serde_json::to_string_pretty(&report) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{CMD}: workflow json error: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    if let Err(e) = write_workflow_report(&report_dir, workflow_json.as_bytes()) {
        eprintln!(
            "{CMD}: cannot write workflow report to {}: {e}",
            safe_line(&report_dir.display().to_string())
        );
        return ExitCode::from(EX_IOERR);
    }

    let final_out = report.outputs.get("report");
    let decision = final_out
        .and_then(|v| v.get("decision"))
        .and_then(Value::as_str)
        .unwrap_or(match report.status {
            WorkflowRunStatus::Completed => "clear",
            WorkflowRunStatus::Blocked => "incomplete",
            WorkflowRunStatus::Failed | WorkflowRunStatus::Running => "failed",
        })
        .to_string();
    let coverage = final_out
        .and_then(|v| v.get("coverage"))
        .cloned()
        .and_then(|v| serde_json::from_value::<AuditCoverage>(v).ok());
    let commit = report
        .outputs
        .get("pin")
        .and_then(|v| v.get("commit"))
        .and_then(Value::as_str)
        .map(str::to_string);

    // The canonical project root the stages record under (`stage_security`); it also keeps a
    // `--workdir` holding `..` or a symlink readable by the ledger's no-follow path walk.
    let ledger_root = workdir.canonicalize().unwrap_or_else(|_| workdir.clone());
    let ledger = Ledger::at(ledger_root.join(".bee/findings"));
    let audit_report = match fold_ledger_report(
        &ledger,
        &decision,
        coverage,
        Some(report.run_id.clone()),
        commit,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{CMD}: cannot fold ledger: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };
    if let Err(e) = write_report(&report_dir, &audit_report) {
        eprintln!(
            "{CMD}: cannot write report to {}: {e}",
            safe_line(&report_dir.display().to_string())
        );
        return ExitCode::from(EX_IOERR);
    }
    print_summary(&audit_report, &report_dir, args.json);

    match report.status {
        WorkflowRunStatus::Completed => ExitCode::SUCCESS,
        WorkflowRunStatus::Blocked => ExitCode::from(bee::episode::EXIT_INCOMPLETE),
        WorkflowRunStatus::Failed | WorkflowRunStatus::Running => ExitCode::from(EX_DATAERR),
    }
}
