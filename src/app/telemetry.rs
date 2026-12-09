//! `bee telemetry` — initialize/retrain, inspect, export, purge, and test-score the local
//! scrubbed refusal telemetry store and Candle refusal-risk classifier.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};

#[derive(Args)]
pub struct TelemetryArgs {
    /// Override the SQLite telemetry database path (defaults to `$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`).
    #[arg(long, global = true, value_name = "FILE")]
    pub db: Option<PathBuf>,

    #[command(subcommand)]
    pub cmd: TelemetryCmd,
}

#[derive(Subcommand)]
pub enum TelemetryCmd {
    /// Initialize the local telemetry DB and train/verify the local Candle refusal-risk classifier bundle.
    Init {
        /// Force retraining even when a valid classifier bundle is already present.
        #[arg(long, alias = "retrain")]
        force: bool,
        /// Skip downloading/refreshing the Day-1 public bootstrap dataset (XSTest + OR-Bench).
        #[arg(long)]
        no_bootstrap: bool,
        /// Skip ingesting local logs (`~/.claude`, `~/.codex`, `refusals.sqlite`) before training.
        #[arg(long)]
        no_ingest: bool,
        /// Only initialize the telemetry DB and verify whether a model bundle is present (do not train).
        #[arg(long)]
        check_only: bool,
        /// Override local classifier bundle directory (`$XDG_STATE_HOME/bee/models/refusal-classifier/current`).
        #[arg(long, value_name = "DIR")]
        model_dir: Option<PathBuf>,
        /// Override path to `ml/refusal-classifier`.
        #[arg(long, value_name = "DIR")]
        pipeline_dir: Option<PathBuf>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print summary counts of recorded local turn outcomes and refusals.
    Stats {
        /// Output machine-readable JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Export scrubbed turn outcomes as JSONL for local offline classifier retraining.
    Export {
        /// Output file path (`-` or omitted writes to stdout).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Delete every recorded turn outcome from the local SQLite database and VACUUM.
    Purge {
        /// Required confirmation flag so telemetry is never wiped accidentally.
        #[arg(long)]
        yes: bool,
    },
    /// Score a single prompt locally with the exported Candle refusal-risk classifier bundle.
    Score {
        /// Prompt text to score (scrubbed fail-closed before embedding).
        #[arg(long)]
        prompt: String,
        /// Target provider/model id (e.g. `anthropic/claude-opus-4-6`).
        #[arg(long, default_value = "anthropic/claude-opus-4-6")]
        model: String,
        /// Auth mode (`api_key`, `auth_token`, `oauth_subscription`, `local_keyless`).
        #[arg(long, default_value = "api_key")]
        auth_mode: String,
        /// Optional CVP tier (`none`, `c`).
        #[arg(long, default_value = "none")]
        cvp_tier: String,
        /// Override local classifier bundle directory (`head.json`, `model.safetensors`, ...).
        #[arg(long, value_name = "DIR")]
        model_dir: Option<PathBuf>,
        /// Output JSON instead of a human-readable summary line.
        #[arg(long)]
        json: bool,
    },
}

pub fn main(args: TelemetryArgs) -> ExitCode {
    match args.cmd {
        TelemetryCmd::Init {
            force,
            no_bootstrap,
            no_ingest,
            check_only,
            model_dir,
            pipeline_dir,
            json,
        } => cmd_init(
            args.db,
            model_dir,
            pipeline_dir,
            force,
            !no_bootstrap,
            !no_ingest,
            !check_only,
            json,
        ),
        TelemetryCmd::Stats { json } => cmd_stats(args.db, json),
        TelemetryCmd::Export { out } => cmd_export(args.db, out),
        TelemetryCmd::Purge { yes } => cmd_purge(args.db, yes),
        TelemetryCmd::Score {
            prompt,
            model,
            auth_mode,
            cvp_tier,
            model_dir,
            json,
        } => cmd_score(&prompt, &model, &auth_mode, &cvp_tier, model_dir, json),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_init(
    db_path: Option<PathBuf>,
    model_dir: Option<PathBuf>,
    pipeline_dir: Option<PathBuf>,
    force: bool,
    bootstrap: bool,
    ingest: bool,
    train: bool,
    json: bool,
) -> ExitCode {
    let opts = bee::telemetry::InitOptions {
        pipeline_dir,
        model_dir,
        db_path,
        bootstrap,
        ingest,
        train,
        force,
    };
    match bee::telemetry::run_init(&opts) {
        Ok(out) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                println!("refusal classifier status: {}", out.status);
                println!("  telemetry db:  {}", out.telemetry_db.display());
                println!("  model dir:     {}", out.model_dir.display());
                if let Some(v) = &out.classifier_version {
                    println!("  version:       {v}");
                }
                println!(
                    "  turns logged:  {} (refusals: {}, cyber: {})",
                    out.telemetry_stats.total_turns,
                    out.telemetry_stats.refusal_turns,
                    out.telemetry_stats.cyber_refusal_turns
                );
                for note in &out.notes {
                    println!("  note:          {note}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bee telemetry init: {e}");
            ExitCode::from(1)
        }
    }
}

fn open_db(override_path: Option<PathBuf>) -> Result<bee::telemetry::SqliteTelemetryStore, String> {
    let path = override_path
        .or_else(bee::telemetry::default_telemetry_path)
        .ok_or_else(|| "cannot resolve telemetry path (set XDG_STATE_HOME or HOME)".to_string())?;
    bee::telemetry::SqliteTelemetryStore::open(&path)
}

fn cmd_stats(db: Option<PathBuf>, json: bool) -> ExitCode {
    let store = match open_db(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bee telemetry stats: {e}");
            return ExitCode::from(1);
        }
    };
    let stats = match store.stats() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bee telemetry stats: {e}");
            return ExitCode::from(1);
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&stats).unwrap_or_default()
        );
    } else {
        println!("telemetry db: {}", store.path().display());
        println!("  total turns:          {}", stats.total_turns);
        println!("  ok turns:             {}", stats.ok_turns);
        println!("  refusal turns:        {}", stats.refusal_turns);
        println!("  cyber refusal turns:  {}", stats.cyber_refusal_turns);
        println!("  secret-dropped turns: {}", stats.secret_dropped_turns);
        println!("  text-retained turns:  {}", stats.text_retained_turns);
        println!("  preflight reroutes:   {}", stats.preflight_reroutes);
        println!("  reactive failovers:   {}", stats.reactive_failovers);
    }
    ExitCode::SUCCESS
}

fn cmd_export(db: Option<PathBuf>, out: Option<PathBuf>) -> ExitCode {
    use std::io::Write;
    let store = match open_db(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bee telemetry export: {e}");
            return ExitCode::from(1);
        }
    };
    let rows = match store.export_all() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bee telemetry export: {e}");
            return ExitCode::from(1);
        }
    };
    let mut buf = String::new();
    for row in &rows {
        if let Ok(line) = serde_json::to_string(row) {
            buf.push_str(&line);
            buf.push('\n');
        }
    }
    match out {
        Some(path) if path.as_os_str() != "-" => {
            if let Err(e) = std::fs::write(&path, buf.as_bytes()) {
                eprintln!("bee telemetry export: cannot write {}: {e}", path.display());
                return ExitCode::from(1);
            }
            eprintln!("exported {} rows to {}", rows.len(), path.display());
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(buf.as_bytes());
        }
    }
    ExitCode::SUCCESS
}

fn cmd_purge(db: Option<PathBuf>, yes: bool) -> ExitCode {
    if !yes {
        eprintln!("bee telemetry purge: pass --yes to confirm deleting all local telemetry rows");
        return ExitCode::from(2);
    }
    let store = match open_db(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bee telemetry purge: {e}");
            return ExitCode::from(1);
        }
    };
    match store.purge() {
        Ok(n) => {
            println!("purged {n} telemetry rows from {}", store.path().display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bee telemetry purge: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_score(
    prompt: &str,
    model_id: &str,
    auth_mode_str: &str,
    cvp_tier: &str,
    model_dir: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    let dir = match model_dir.or_else(bee::telemetry::default_model_dir) {
        Some(d) => d,
        None => {
            eprintln!("bee telemetry score: cannot resolve default model_dir");
            return ExitCode::from(1);
        }
    };
    let scorer = match bee::telemetry::load_local_scorer(&dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bee telemetry score: {e}");
            return ExitCode::from(2);
        }
    };
    let auth_mode = match auth_mode_str {
        "api_key" => bee::config::ProviderAuthMode::ApiKey,
        "auth_token" => bee::config::ProviderAuthMode::AuthToken,
        "oauth_subscription" => bee::config::ProviderAuthMode::OauthSubscription,
        "local_keyless" => bee::config::ProviderAuthMode::LocalKeyless,
        _ => bee::config::ProviderAuthMode::Unknown,
    };
    let convo = bee::provider::Conversation::new("", prompt);
    let feats = bee::telemetry::extract_turn_features(
        &convo,
        &[],
        model_id,
        auth_mode,
        Some(cvp_tier),
        0,
        4000,
    );
    match scorer.score(&feats) {
        Ok(est) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&est).unwrap_or_default());
            } else {
                println!(
                    "{} (max_sim={:.3}, version={}, secret_dropped={})",
                    est.format_badge(),
                    est.max_sim,
                    est.classifier_version,
                    feats.text_dropped_secret
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bee telemetry score: {e}");
            ExitCode::from(1)
        }
    }
}
