//! `bee metrics` — report on the LLM usage, cost, cache health, and latency log the harness
//! records (consolidation issue 06, credit-pacing issues 01 & 05).
//!
//! Reads the append-only JSONL log, optionally filters it, dynamically re-prices historical calls
//! whose `cost_usd` was `None` without mutating the file on disk, and prints a summary: total
//! spend, prompt-cache health (per-model hit/write rates, estimated USD saved, low-hit sessions,
//! and `>5m` idle cache re-writes), cost and tokens by model / project / day, and latency /
//! time-to-first-token percentiles. Records carry no prompt content — only counts, model, and
//! timing.
//!
//! `bee metrics steps` reads episode transcripts instead, and splits their tool calls into target,
//! analysis, paperwork, delegation and other, with the share of input tokens that was the model
//! re-reading cached context (harness-factory 01).
//!
//! The default path stays `$XDG_STATE_HOME/bee/metrics/events.jsonl`. That is *state*, not
//! configuration, and issue 02 deliberately left it where it is.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};

use bee::metrics::{self, report, steps};
use bee::transcript::EpisodeTranscript;

use crate::app::session::{EX_DATAERR, EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee metrics";

#[derive(Args, Debug)]
pub struct MetricsArgs {
    #[command(subcommand)]
    pub cmd: Option<MetricsCmd>,
    /// Override the metrics log path (default: $XDG_STATE_HOME/bee/metrics/events.jsonl).
    #[arg(long, global = true)]
    pub path: Option<PathBuf>,
    /// Only include calls whose project path contains this substring.
    #[arg(long)]
    pub project: Option<String>,
    /// Only include calls whose model id contains this substring.
    #[arg(long)]
    pub model: Option<String>,
    /// Only include calls on or after this date (YYYY-MM-DD).
    #[arg(long)]
    pub since: Option<String>,
    /// Print the (filtered) raw records as JSON instead of the summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum MetricsCmd {
    /// Split episode transcripts' tool calls into target / analysis / paperwork / delegation /
    /// other, and report the share of input tokens that was the model re-reading cached context.
    Steps(StepsArgs),
}

#[derive(Args, Debug)]
pub struct StepsArgs {
    /// Transcript files from `bee run` (one transcript, or the JSON array `bee run` prints to
    /// stdout). `-` or none reads stdin.
    pub transcripts: Vec<PathBuf>,
    /// The metrics session id to read token counts from (one transcript only). Without it, the
    /// session is found from the transcript's scenario, model and run time, or the transcript's own
    /// usage is used.
    #[arg(long)]
    pub session: Option<String>,
    /// Print the report as JSON (schema in the README, "Long runs").
    #[arg(long)]
    pub json: bool,
}

pub fn main(args: MetricsArgs) -> ExitCode {
    let path = args.path.or_else(metrics::metrics_path);
    if let Some(MetricsCmd::Steps(steps_args)) = args.cmd {
        return steps_main(steps_args, path);
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("{CMD}: no metrics path (set XDG_STATE_HOME or HOME, or pass --path)");
            return ExitCode::from(EX_IOERR);
        }
    };

    let mut records = metrics::read_log(&path);
    records.retain(|r| {
        args.project.as_ref().is_none_or(|p| r.project.contains(p))
            && args.model.as_ref().is_none_or(|m| r.model_id.contains(m))
            && args
                .since
                .as_ref()
                .is_none_or(|d| r.ts.as_str() >= d.as_str())
    });

    if args.json {
        for r in &mut records {
            if r.cost_usd.is_none() {
                r.cost_usd = r.effective_cost();
            }
        }
        match serde_json::to_string_pretty(&records) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{CMD}: serialize error: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
        return ExitCode::SUCCESS;
    }

    println!("metrics: {} ({} records)", path.display(), records.len());
    print!("{}", report::render(&report::aggregate(&records)));
    ExitCode::SUCCESS
}

/// Read the transcripts in `file` (`-` for stdin): one transcript, or an array of them.
fn read_transcripts(file: &Path) -> Result<Vec<EpisodeTranscript>, String> {
    let text = if file == Path::new("-") {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("stdin: {e}"))?;
        s
    } else {
        std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?
    };
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    let parsed = if value.is_array() {
        serde_json::from_value(value)
    } else {
        serde_json::from_value(value).map(|t| vec![t])
    };
    parsed.map_err(|e| format!("{}: not a bee transcript: {e}", file.display()))
}

fn steps_main(args: StepsArgs, log: Option<PathBuf>) -> ExitCode {
    let files = if args.transcripts.is_empty() {
        vec![PathBuf::from("-")]
    } else {
        args.transcripts
    };
    let mut transcripts = Vec::new();
    for file in &files {
        match read_transcripts(file) {
            Ok(ts) => transcripts.extend(ts.into_iter().map(|t| (file.display().to_string(), t))),
            Err(e) => {
                eprintln!("{CMD} steps: {e}");
                return ExitCode::from(EX_DATAERR);
            }
        }
    }
    if args.session.is_some() && transcripts.len() != 1 {
        eprintln!(
            "{CMD} steps: --session needs exactly one transcript, got {}",
            transcripts.len()
        );
        return ExitCode::from(EX_USAGE);
    }
    let records = log.map(|p| metrics::read_log(&p)).unwrap_or_default();
    let episodes = transcripts
        .iter()
        .map(|(source, t)| {
            let rows = steps::session_records(t, &records, args.session.as_deref());
            (source.clone(), t, rows)
        })
        .collect();
    let r = steps::report(episodes);
    if args.json {
        match serde_json::to_string_pretty(&r) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{CMD} steps: serialize error: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
    } else {
        print!("{}", steps::render(&r));
    }
    ExitCode::SUCCESS
}
