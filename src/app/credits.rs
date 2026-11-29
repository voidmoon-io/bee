//! `bee credits` — prepaid API credit balance, burn pace, and spend-down advice across Anthropic,
//! OpenAI, and other configured providers (credit-pacing issues 02–04).
//!
//! Resolves `[credits]` from operator-owned configuration (`~/.config/bee/config.toml` or
//! `--config`, never `.bee/config.toml` and without requiring `--provider`), reconciles cached or
//! freshly fetched organization cost buckets with local `events.jsonl` tail spend, and prints
//! remaining credit, pace, and advise-only recommendations.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use time::OffsetDateTime;

use bee::{credits, metrics, set_non_dumpable};

use crate::app::config::{self, Flags};
use crate::app::session::{EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee credits";

#[derive(Args, Debug)]
pub struct CreditsArgs {
    /// An explicit configuration file, outranking discovered project and user configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Override the local metrics log path (default: $XDG_STATE_HOME/bee/metrics/events.jsonl).
    #[arg(long)]
    pub path: Option<PathBuf>,
    /// Bypass the 1-hour provider cost cache and fetch fresh daily buckets from admin APIs.
    #[arg(long)]
    pub refresh: bool,
    /// Print the structured credits report as JSON instead of plain text.
    #[arg(long)]
    pub json: bool,
}

pub fn main(args: CreditsArgs) -> ExitCode {
    if let Err(e) = set_non_dumpable() {
        eprintln!("{CMD}: warning: could not set non-dumpable: {e}");
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let flags = Flags {
        config: args.config.clone(),
        ..Flags::default()
    };

    let credits_cfg = match config::resolve_credits(&cwd, &flags) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let configured_models = config::configured_models_best_effort(&cwd, &flags);

    let records = args
        .path
        .or_else(metrics::metrics_path)
        .as_deref()
        .map(metrics::read_log)
        .unwrap_or_default();
    let cache_dir = credits::default_cache_dir();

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

    let report = runtime.block_on(credits::collect_report(
        &credits_cfg,
        &configured_models,
        &records,
        cache_dir.as_deref(),
        args.refresh,
        OffsetDateTime::now_utc(),
    ));

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{CMD}: serialize error: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
        return ExitCode::SUCCESS;
    }

    print!("{}", credits::render(&report));
    ExitCode::SUCCESS
}
