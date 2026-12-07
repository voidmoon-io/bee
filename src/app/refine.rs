//! `bee refine` — declarative offline self-improvement workflow under a hard `$5.00` cap
//! (MOON-355).
//!
//! Runs the 4-stage workflow defined in `workflows/refine.toml`:
//!   1. `mine` (deterministic, dev-only; never reads holdout splits)
//!   2. `propose` (deterministic mock or attenuated live LLM; creates ONE reversible `Candidate`
//!      revision with rollback ID in `.bee/harness-state/ledger.jsonl`)
//!   3. `evaluate` (deterministic paired baseline vs candidate eval via `test/evals/run.py` +
//!      `report.py` on the frozen v2 holdout)
//!   4. `gate_and_report` (deterministic verdict + human-reviewable `REPORT.md`; NO automatic
//!      promotion).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;

use bee::refine::{
    run_refine, RefineConfig, RefineError, RefineMode, DEFAULT_MAX_SPEND_USD, DEFAULT_WORKFLOW_PATH,
};
use bee::safe_text::safe_line;

use crate::app::config::{self, Flags};
use crate::app::session::{self, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee refine";

#[derive(Args, Debug)]
pub struct RefineArgs {
    /// Declarative workflow TOML (default: `workflows/refine.toml`).
    #[arg(long, default_value = DEFAULT_WORKFLOW_PATH)]
    pub workflow: PathBuf,
    /// Immutable output directory for this refinement cycle (must not already exist).
    #[arg(long)]
    pub output: PathBuf,
    /// Run in offline zero-spend mock pipeline mode (mutually exclusive with `--provider`).
    #[arg(long, conflicts_with = "provider")]
    pub mock: bool,
    /// Provider TOML for a live `$5`-capped refinement cycle (mutually exclusive with `--mock`).
    #[arg(long, conflicts_with = "mock")]
    pub provider: Option<PathBuf>,
    /// Path to the `bee` binary used for paired eval runs (defaults to current executable).
    #[arg(long)]
    pub bee: Option<PathBuf>,
    /// Directory containing `test/evals/run.py` and `report.py` (default: `test/evals`).
    #[arg(long, default_value = "test/evals")]
    pub evals_dir: PathBuf,
    /// Baseline playbook JSON (default: `test/evals/playbooks/baseline-v1.json`).
    #[arg(long, default_value = "test/evals/playbooks/baseline-v1.json")]
    pub baseline_playbook: PathBuf,
    /// Development artifact directories to mine for failure modes (repeatable; holdout dirs skipped).
    #[arg(long = "mine-dir")]
    pub mine_dirs: Vec<PathBuf>,
    /// Optional MOON-335 metrics JSONL file to mine for verified vs claimed milestones.
    #[arg(long)]
    pub metrics: Option<PathBuf>,
    /// Reversible harness-state ledger directory (default: `.bee/harness-state`).
    #[arg(long, default_value = bee::harness_state::DEFAULT_DIR)]
    pub harness_state_dir: PathBuf,
    /// Eval corpus (`endpoint`, `source`, or `source-v2`; default: `source-v2`).
    #[arg(long, default_value = "source-v2")]
    pub corpus: String,
    /// Eval split (`development` or `holdout`; default: `holdout`).
    #[arg(long, default_value = "holdout")]
    pub split: String,
    /// Number of paired repetitions (default: 1 for `--mock`, 2 for live).
    #[arg(long)]
    pub repeats: Option<u32>,
    /// Hard USD spend ceiling for this cycle (default & maximum: `$5.00`).
    #[arg(long, default_value_t = DEFAULT_MAX_SPEND_USD)]
    pub max_spend_usd: f64,
    /// Print the final `RefineReport` JSON to stdout instead of a concise summary.
    #[arg(long)]
    pub json: bool,
}

pub fn main(args: RefineArgs) -> ExitCode {
    if !args.mock && args.provider.is_none() {
        eprintln!("{CMD}: specify either --mock or --provider <TOML>");
        return ExitCode::from(EX_USAGE);
    }

    let mode = if args.mock {
        RefineMode::Mock
    } else {
        RefineMode::Live {
            provider_path: args.provider.clone().expect("checked above"),
        }
    };

    let bee_bin = match args.bee {
        Some(p) => p,
        None => match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{CMD}: cannot locate current bee executable: {e}");
                return ExitCode::from(EX_IOERR);
            }
        },
    };

    let repeats = args.repeats.unwrap_or(if matches!(mode, RefineMode::Mock) {
        1
    } else {
        2
    });

    let cfg = RefineConfig {
        workflow_path: args.workflow,
        output_dir: args.output,
        mode: mode.clone(),
        bee_bin,
        evals_dir: args.evals_dir,
        baseline_playbook: args.baseline_playbook,
        mine_dirs: args.mine_dirs,
        metrics_path: args.metrics,
        harness_state_dir: args.harness_state_dir,
        corpus: args.corpus,
        split: args.split,
        repeats,
        max_spend_usd: args.max_spend_usd,
    };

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

    runtime.block_on(async move {
        let live_model: Option<Box<dyn bee::Model>> = match &mode {
            RefineMode::Mock => None,
            RefineMode::Live { provider_path } => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let flags = Flags {
                    provider: Some(provider_path.clone()),
                    ..Flags::default()
                };
                let resolved = match config::resolve(&cwd, &flags) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("{CMD}: {e}");
                        return ExitCode::from(EX_USAGE);
                    }
                };
                let built = match session::build(&resolved, CMD) {
                    Ok(s) => s,
                    Err(e) => return session::fail(CMD, &e),
                };
                Some(built.model)
            }
        };

        match run_refine(&cfg, live_model.as_deref()).await {
            Ok(report) => {
                if args.json {
                    match serde_json::to_string_pretty(&report) {
                        Ok(s) => println!("{s}"),
                        Err(e) => {
                            eprintln!("{CMD}: json error: {e}");
                            return ExitCode::from(EX_SOFTWARE);
                        }
                    }
                } else {
                    println!(
                        "verdict: {} (automatic_promotion=false, revision_id={}, spend=${:.4}/${:.2})",
                        report.verdict.as_str(),
                        safe_line(&report.candidate.revision_id),
                        report.spend.total_spend_usd,
                        report.spend.max_spend_usd
                    );
                    println!("report: {}", cfg.output_dir.join("REPORT.md").display());
                    println!("rollback: {}", safe_line(&report.rollback_command));
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{CMD}: {}", safe_line(&err.to_string()));
                match err {
                    RefineError::InvalidConfig(_)
                    | RefineError::WorkflowValidation(_)
                    | RefineError::BudgetExceeded(_) => ExitCode::from(EX_USAGE),
                    RefineError::Io(_) => ExitCode::from(EX_IOERR),
                    _ => ExitCode::from(EX_SOFTWARE),
                }
            }
        }
    })
}
