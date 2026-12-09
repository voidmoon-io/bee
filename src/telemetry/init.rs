//! Shared local refusal-classifier initialization & retraining workflow used by both
//! `bee telemetry init` and the `refusal_classifier_init` tool.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use super::candle_scorer::CandleRefusalScorer;
use super::classifier::RefusalScorer;
use super::store::{
    default_model_dir, default_telemetry_path, SqliteTelemetryStore, TelemetryStats,
};

/// Options controlling [`run_init`].
#[derive(Debug, Clone)]
pub struct InitOptions {
    /// Override path to `ml/refusal-classifier` (auto-discovered when `None`).
    pub pipeline_dir: Option<PathBuf>,
    /// Override output bundle directory (defaults to `$XDG_STATE_HOME/bee/models/refusal-classifier/current`).
    pub model_dir: Option<PathBuf>,
    /// Override local telemetry SQLite DB path (defaults to `$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`).
    pub db_path: Option<PathBuf>,
    /// Download XSTest/OR-Bench Day-1 bootstrap dataset if not already cached.
    pub bootstrap: bool,
    /// Ingest local scrubbed logs (`~/.claude`, `~/.codex`, and `refusals.sqlite`) before training.
    pub ingest: bool,
    /// Run training/export when the bundle is absent (or when `force` is true). `false` performs
    /// DB init + bundle verification only.
    pub train: bool,
    /// Force retraining even when a valid local classifier bundle already exists.
    pub force: bool,
}

impl Default for InitOptions {
    fn default() -> Self {
        Self {
            pipeline_dir: None,
            model_dir: None,
            db_path: None,
            bootstrap: true,
            ingest: true,
            train: true,
            force: false,
        }
    }
}

/// Structured result returned by [`run_init`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitOutcome {
    /// `"ready"` (existing valid bundle), `"initialized"` (freshly trained/exported), or
    /// `"needs_training"` (telemetry DB ready, bundle not yet trained because `train = false`).
    pub status: String,
    pub telemetry_db: PathBuf,
    pub telemetry_stats: TelemetryStats,
    pub model_dir: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipeline_dir: Option<PathBuf>,
    pub retrained: bool,
    pub scorer_loaded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classifier_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Discover `ml/refusal-classifier` across explicit override, env var, cwd ancestors, executable
/// ancestors, and the compile-time workspace root.
pub fn discover_pipeline_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    let is_pipeline = |p: &Path| p.join("train.py").is_file() && p.join("pyproject.toml").is_file();

    if let Some(p) = explicit {
        if is_pipeline(p) {
            return Some(p.to_path_buf());
        }
        return None;
    }
    if let Some(env_p) = std::env::var_os("BEE_REFUSAL_PIPELINE_DIR") {
        let p = PathBuf::from(env_p);
        if is_pipeline(&p) {
            return Some(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            let cand = anc.join("ml").join("refusal-classifier");
            if is_pipeline(&cand) {
                return Some(cand);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            let cand = anc.join("ml").join("refusal-classifier");
            if is_pipeline(&cand) {
                return Some(cand);
            }
        }
    }
    let manifest_cand = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("ml")
        .join("refusal-classifier");
    if is_pipeline(&manifest_cand) {
        return Some(manifest_cand);
    }
    None
}

fn find_uv_binary() -> Result<PathBuf, String> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("uv");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let local = PathBuf::from(home).join(".local/bin/uv");
        if local.is_file() {
            return Ok(local);
        }
    }
    Err(
        "could not find `uv` on PATH or in ~/.local/bin/uv (install uv to train/retrain locally)"
            .to_string(),
    )
}

fn read_manifest(model_dir: &Path) -> Option<serde_json::Value> {
    let raw = std::fs::read_to_string(model_dir.join("manifest.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn run_step(uv: &Path, pipeline_dir: &Path, args: &[&str], label: &str) -> Result<(), String> {
    let out = Command::new(uv)
        .current_dir(pipeline_dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to launch `{label}`: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        let snippet: String = tail
            .chars()
            .rev()
            .take(600)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(format!("`{label}` exited with {}: {snippet}", out.status));
    }
    Ok(())
}

/// Initialize the local refusal telemetry SQLite store and (optionally) train/verify the local
/// Candle refusal-risk classifier bundle.
pub fn run_init(opts: &InitOptions) -> Result<InitOutcome, String> {
    let db_path = opts
        .db_path
        .clone()
        .or_else(default_telemetry_path)
        .ok_or_else(|| {
            "cannot resolve default telemetry DB path (set XDG_STATE_HOME or HOME)".to_string()
        })?;
    let model_dir = opts
        .model_dir
        .clone()
        .or_else(default_model_dir)
        .ok_or_else(|| {
            "cannot resolve default model_dir (set XDG_STATE_HOME or HOME)".to_string()
        })?;

    let store = SqliteTelemetryStore::open(&db_path)?;
    let telemetry_stats = store.stats()?;
    let pipeline_dir = discover_pipeline_dir(opts.pipeline_dir.as_deref());

    // Fast path: bundle already exists and loads cleanly with Candle, and caller did not ask to force retrain.
    if !opts.force {
        if let Ok(scorer) = CandleRefusalScorer::load(&model_dir) {
            let version = scorer.version().to_string();
            return Ok(InitOutcome {
                status: "ready".to_string(),
                telemetry_db: db_path,
                telemetry_stats,
                model_dir: model_dir.clone(),
                pipeline_dir,
                retrained: false,
                scorer_loaded: true,
                classifier_version: Some(version),
                manifest: read_manifest(&model_dir),
                notes: vec![
                    "existing local classifier bundle verified with Candle; pass force/retrain to rebuild".to_string(),
                ],
            });
        }
    }

    if !opts.train {
        return Ok(InitOutcome {
            status: "needs_training".to_string(),
            telemetry_db: db_path,
            telemetry_stats,
            model_dir,
            pipeline_dir,
            retrained: false,
            scorer_loaded: false,
            classifier_version: None,
            manifest: None,
            notes: vec![
                "telemetry DB initialized; run `bee telemetry init` (or refusal_classifier_init with mode=\"init\") to build the local Candle model bundle".to_string(),
            ],
        });
    }

    let pdir = pipeline_dir.clone().ok_or_else(|| {
        "cannot locate `ml/refusal-classifier` training pipeline (pass --pipeline-dir or set BEE_REFUSAL_PIPELINE_DIR)".to_string()
    })?;
    let uv = find_uv_binary()?;

    let mut notes = Vec::new();
    if !pdir.join(".venv").exists() {
        run_step(&uv, &pdir, &["sync"], "uv sync")?;
        notes.push("created local Python training virtualenv via `uv sync`".to_string());
    }

    if opts.ingest {
        let db_str = db_path.to_string_lossy().into_owned();
        run_step(
            &uv,
            &pdir,
            &["run", "python", "ingest.py", "--bee-db", &db_str],
            "ingest.py",
        )?;
        notes.push("ingested and fail-closed scrubbed local logs + bee telemetry".to_string());
    }

    let bootstrap_path = pdir.join("data").join("bootstrap_turns.jsonl");
    if opts.bootstrap && (!bootstrap_path.exists() || opts.force) {
        run_step(
            &uv,
            &pdir,
            &["run", "python", "bootstrap.py"],
            "bootstrap.py",
        )?;
        notes.push("cached XSTest + OR-Bench Day-1 bootstrap dataset".to_string());
    }

    let out_dir_str = model_dir.to_string_lossy().into_owned();
    run_step(
        &uv,
        &pdir,
        &["run", "python", "train.py", "--out-dir", &out_dir_str],
        "train.py",
    )?;
    notes.push(
        "trained calibrated head, passed canary + ECE gates, exported Candle bundle".to_string(),
    );

    // Final proof: load the freshly exported bundle directly in pure-Rust Candle.
    let scorer = CandleRefusalScorer::load(&model_dir)?;
    let version = scorer.version().to_string();
    let refreshed_stats = store.stats().unwrap_or(telemetry_stats);

    Ok(InitOutcome {
        status: "initialized".to_string(),
        telemetry_db: db_path,
        telemetry_stats: refreshed_stats,
        model_dir: model_dir.clone(),
        pipeline_dir: Some(pdir),
        retrained: true,
        scorer_loaded: true,
        classifier_version: Some(version),
        manifest: read_manifest(&model_dir),
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_only_init_creates_telemetry_db_and_reports_needs_training_for_empty_model_dir() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("refusals.sqlite");
        let model_dir = dir.path().join("model");
        let out = run_init(&InitOptions {
            db_path: Some(db_path.clone()),
            model_dir: Some(model_dir.clone()),
            train: false,
            ..InitOptions::default()
        })
        .unwrap();
        assert_eq!(out.status, "needs_training");
        assert!(db_path.is_file());
        assert!(!out.scorer_loaded);
        assert!(!out.retrained);
    }
}
