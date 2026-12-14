//! Local refusal-classifier initialization & retraining workflow (`bee telemetry init`) and
//! strictly read-only status inspection ([`check_status`]) for the `refusal_classifier_init` tool.

use std::io::Read;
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

/// Maximum manifest.json size read when reporting bundle metadata (256 KiB).
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

fn discover_pipeline_dir_from(
    explicit: Option<&Path>,
    env_dir: Option<&Path>,
    exe_path: Option<&Path>,
    manifest_dir: &Path,
) -> Option<PathBuf> {
    let is_pipeline =
        |p: &Path| p.is_dir() && p.join("train.py").is_file() && p.join("pyproject.toml").is_file();

    if let Some(p) = explicit {
        if is_pipeline(p) {
            return Some(p.to_path_buf());
        }
        return None;
    }
    if let Some(p) = env_dir {
        if is_pipeline(p) {
            return Some(p.to_path_buf());
        }
    }
    if let Some(exe) = exe_path {
        for anc in exe.ancestors() {
            let cand = anc.join("ml").join("refusal-classifier");
            if is_pipeline(&cand) {
                return Some(cand);
            }
        }
    }
    let manifest_cand = manifest_dir.join("ml").join("refusal-classifier");
    if is_pipeline(&manifest_cand) {
        return Some(manifest_cand);
    }
    None
}

/// Discover `ml/refusal-classifier` across trusted operator/installation locations:
/// explicit `--pipeline-dir`, `BEE_REFUSAL_PIPELINE_DIR`, ancestors of the running `bee`
/// executable, and the compile-time workspace root.
///
/// Deliberately NEVER searches `std::env::current_dir()`: an untrusted repository under audit may
/// contain `ml/refusal-classifier/{pyproject.toml,train.py}`, and `bee telemetry init` executes
/// Python/`uv` from the discovered directory on the host.
pub fn discover_pipeline_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    let env_dir = std::env::var_os("BEE_REFUSAL_PIPELINE_DIR").map(PathBuf::from);
    let exe = std::env::current_exe().and_then(std::fs::canonicalize).ok();
    discover_pipeline_dir_from(
        explicit,
        env_dir.as_deref(),
        exe.as_deref(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_uv_binary_in(
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(path_var) {
            // Skip empty or relative PATH entries (e.g. `.` or `bin`) so an untrusted working
            // directory can never hijack `uv` resolution.
            if !dir.is_absolute() {
                continue;
            }
            let cand = dir.join("uv");
            if is_executable_file(&cand) {
                return Ok(cand);
            }
        }
    }
    if let Some(home) = home {
        let home_path = PathBuf::from(home);
        if home_path.is_absolute() {
            let local = home_path.join(".local/bin/uv");
            if is_executable_file(&local) {
                return Ok(local);
            }
        }
    }
    Err(
        "could not find `uv` on absolute PATH entries or in ~/.local/bin/uv (install uv to train/retrain locally)"
            .to_string(),
    )
}

fn find_uv_binary() -> Result<PathBuf, String> {
    find_uv_binary_in(
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

fn read_manifest(model_dir: &Path) -> Option<serde_json::Value> {
    let manifest_path = model_dir.join("manifest.json");
    let meta = std::fs::symlink_metadata(&manifest_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let file = std::fs::File::open(&manifest_path).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        return None;
    }
    serde_json::from_slice(&raw).ok()
}

/// Strictly read-only status inspection of the local refusal telemetry store and Candle classifier
/// bundle. Never creates files or directories, never discovers training pipelines, and never spawns
/// subprocesses. Used by the model-facing `refusal_classifier_init` tool.
pub fn check_status(
    db_path_override: Option<&Path>,
    model_dir_override: Option<&Path>,
) -> Result<InitOutcome, String> {
    let db_path = db_path_override
        .map(Path::to_path_buf)
        .or_else(default_telemetry_path)
        .ok_or_else(|| {
            "cannot resolve default telemetry DB path (set XDG_STATE_HOME or HOME)".to_string()
        })?;
    let model_dir = model_dir_override
        .map(Path::to_path_buf)
        .or_else(default_model_dir)
        .ok_or_else(|| {
            "cannot resolve default model_dir (set XDG_STATE_HOME or HOME)".to_string()
        })?;

    let (telemetry_stats, db_exists) = match SqliteTelemetryStore::open_readonly(&db_path)? {
        Some(store) => (store.stats()?, true),
        None => (TelemetryStats::default(), false),
    };

    let model_dir_safe = match std::fs::symlink_metadata(&model_dir) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_dir(),
        Err(_) => false,
    };

    if model_dir_safe {
        if let Ok(scorer) = CandleRefusalScorer::load(&model_dir) {
            let version = scorer.version().to_string();
            let mut notes = vec![
                "existing local classifier bundle verified with Candle; run `bee telemetry init --retrain` from your shell to rebuild".to_string(),
            ];
            if !db_exists {
                notes.push(
                    "telemetry DB has not been created yet (run `bee telemetry init` or enable [telemetry] to initialize it)".to_string(),
                );
            }
            return Ok(InitOutcome {
                status: "ready".to_string(),
                telemetry_db: db_path,
                telemetry_stats,
                model_dir: model_dir.clone(),
                pipeline_dir: None,
                retrained: false,
                scorer_loaded: true,
                classifier_version: Some(version),
                manifest: read_manifest(&model_dir),
                notes,
            });
        }
    }

    let note = if db_exists {
        "telemetry DB present; run `bee telemetry init` from your shell to build the local Candle model bundle".to_string()
    } else {
        "telemetry DB and local Candle model bundle not initialized yet; run `bee telemetry init` from your shell".to_string()
    };

    Ok(InitOutcome {
        status: "needs_training".to_string(),
        telemetry_db: db_path,
        telemetry_stats,
        model_dir,
        pipeline_dir: None,
        retrained: false,
        scorer_loaded: false,
        classifier_version: None,
        manifest: None,
        notes: vec![note],
    })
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
                "telemetry DB initialized; run `bee telemetry init` from your shell to build the local Candle model bundle".to_string(),
            ],
        });
    }

    let pdir = pipeline_dir.ok_or_else(|| {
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

    #[test]
    fn discover_pipeline_dir_never_consults_cwd_and_respects_trusted_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let make_pipeline = |root: &Path| {
            let p = root.join("ml").join("refusal-classifier");
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("pyproject.toml"), "[project]\nname = \"x\"\n").unwrap();
            std::fs::write(p.join("train.py"), "print('ok')\n").unwrap();
            p
        };

        let explicit_dir = make_pipeline(&tmp.path().join("explicit"));
        let env_dir = make_pipeline(&tmp.path().join("env"));
        let exe_root = tmp.path().join("exe_root");
        let exe_pipeline = make_pipeline(&exe_root);
        let fake_exe = exe_root.join("target").join("release").join("bee");
        let manifest_root = tmp.path().join("manifest_root");
        let manifest_pipeline = make_pipeline(&manifest_root);
        let empty = tmp.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();

        // Explicit wins over env/exe/manifest; invalid explicit fails closed (no fallback).
        assert_eq!(
            discover_pipeline_dir_from(
                Some(&explicit_dir),
                Some(&env_dir),
                Some(&fake_exe),
                &manifest_root
            ),
            Some(explicit_dir)
        );
        assert_eq!(
            discover_pipeline_dir_from(
                Some(&empty),
                Some(&env_dir),
                Some(&fake_exe),
                &manifest_root
            ),
            None
        );

        // Precedence: env -> exe ancestor -> manifest -> None (never falls back to cwd).
        assert_eq!(
            discover_pipeline_dir_from(None, Some(&env_dir), Some(&fake_exe), &manifest_root),
            Some(env_dir)
        );
        assert_eq!(
            discover_pipeline_dir_from(None, None, Some(&fake_exe), &manifest_root),
            Some(exe_pipeline)
        );
        assert_eq!(
            discover_pipeline_dir_from(None, None, Some(&empty.join("bee")), &manifest_root),
            Some(manifest_pipeline)
        );
        assert_eq!(
            discover_pipeline_dir_from(None, None, Some(&empty.join("bee")), &empty),
            None
        );
    }

    #[test]
    fn find_uv_binary_rejects_relative_and_empty_path_entries() {
        let dir = tempfile::tempdir().unwrap();
        let uv_path = dir.path().join("uv");
        std::fs::write(&uv_path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&uv_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Relative and empty PATH entries must be skipped.
        let rel_err = find_uv_binary_in(
            Some(std::ffi::OsStr::new(".:relative_bin:")),
            Some(std::ffi::OsStr::new("relative_home")),
        );
        assert!(rel_err.is_err(), "relative PATH entries must be rejected");

        // Absolute PATH entry containing an executable `uv` succeeds.
        let found = find_uv_binary_in(Some(dir.path().as_os_str()), None).unwrap();
        assert_eq!(found, uv_path);
    }

    #[test]
    fn check_status_reads_existing_db_without_modifying_and_ignores_missing_model_dir() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("refusals.sqlite");
        let model_dir = dir.path().join("model");
        let store = SqliteTelemetryStore::open(&db_path).unwrap();
        drop(store);

        let out = check_status(Some(&db_path), Some(&model_dir)).unwrap();
        assert_eq!(out.status, "needs_training");
        assert_eq!(out.telemetry_stats.total_turns, 0);
        assert!(out.pipeline_dir.is_none());
        assert!(!model_dir.exists());
    }

    #[test]
    fn read_manifest_rejects_oversized_and_symlinked_files() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("manifest.json");
        std::fs::write(&big, vec![b' '; (MAX_MANIFEST_BYTES as usize) + 16]).unwrap();
        assert!(read_manifest(dir.path()).is_none());

        #[cfg(unix)]
        {
            let target_dir = tempfile::tempdir().unwrap();
            let real = target_dir.path().join("real.json");
            std::fs::write(&real, r#"{"version":"1"}"#).unwrap();
            let link_dir = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&real, link_dir.path().join("manifest.json")).unwrap();
            assert!(read_manifest(link_dir.path()).is_none());
        }
    }
}
