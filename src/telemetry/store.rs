//! Hardened local SQLite store for scrubbed refusal telemetry (`refusals.sqlite`).
//!
//! Follows bee's SQLite durability/safety conventions (`SQLITE_DBCONFIG_DEFENSIVE`,
//! `PRAGMA trusted_schema=OFF`, WAL mode, `user_version = 1`, `0600` permissions) and ADR-0001
//! XDG state placement (`$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::config::TelemetryConfig;
use crate::provider::{StopDetails, Usage};

use super::classifier::RiskEstimate;
use super::features::TurnFeatures;
use super::scrub::sha256_hex;

/// Default local telemetry SQLite path: `$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`, falling
/// back to `~/.local/state/bee/telemetry/refusals.sqlite`.
pub fn default_telemetry_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("bee").join("telemetry").join("refusals.sqlite"))
}

/// Default local classifier artifact directory:
/// `$XDG_STATE_HOME/bee/models/refusal-classifier/current`.
pub fn default_model_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(
        base.join("bee")
            .join("models")
            .join("refusal-classifier")
            .join("current"),
    )
}

/// One scrubbed turn outcome recorded locally for refusal analysis and model retraining.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnOutcomeRecord {
    pub ts_utc: String,
    pub session_hash: String,
    pub turn_index: u32,
    pub entry_point: String,
    pub provider: String,
    pub model_id: String,
    pub route_alias: String,
    pub is_fallback: bool,
    pub auth_mode: String,
    pub cvp_tier: String,
    pub http_status: Option<u16>,
    pub stop_reason: String,
    pub stop_detail_type: Option<String>,
    pub stop_detail_category: Option<String>,
    pub cyber_verification_type: Option<String>,
    pub cyber_verification_tier: Option<String>,
    /// `ok` | `refusal` | `content_filter_http` | `transient` | `error`
    pub outcome: String,
    pub latency_ms: u64,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub prompt_sha256: String,
    pub text_dropped_secret: bool,
    pub scrubbed_prompt: Option<String>,
    pub scrubbed_recent_summary: Option<String>,
    pub structural_features_json: String,
    pub predicted_prob: Option<f32>,
    pub predicted_ci_low: Option<f32>,
    pub predicted_ci_high: Option<f32>,
    pub support_tier: Option<String>,
    pub classifier_version: Option<String>,
    pub routing_action: String,
}

impl TurnOutcomeRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        session_id: &str,
        entry_point: &str,
        route_alias: &str,
        is_fallback: bool,
        features: &TurnFeatures,
        usage: Option<&Usage>,
        latency_ms: u64,
        stop_reason: &str,
        stop_details: Option<&StopDetails>,
        outcome: &str,
        risk: Option<&RiskEstimate>,
        routing_action: &str,
        store_scrubbed_text: bool,
    ) -> Self {
        let ts_utc = OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let session_hash = sha256_hex(format!("bee-session-v1:{session_id}").as_bytes());
        let observed_cvp = stop_details
            .and_then(|d| d.cyber_verification_tier.as_deref())
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| features.cvp_tier.clone());
        let structural_features_json =
            serde_json::to_string(&features.structural).unwrap_or_else(|_| "{}".to_string());

        let (scrubbed_prompt, scrubbed_recent_summary) =
            if store_scrubbed_text && !features.text_dropped_secret {
                (
                    features.scrubbed_prompt.clone(),
                    features.scrubbed_recent_summary.clone(),
                )
            } else {
                (None, None)
            };

        Self {
            ts_utc,
            session_hash,
            turn_index: features.structural.turn_index,
            entry_point: entry_point.to_string(),
            provider: features.provider.clone(),
            model_id: features.model_id.clone(),
            route_alias: route_alias.to_string(),
            is_fallback,
            auth_mode: features.auth_mode.clone(),
            cvp_tier: observed_cvp,
            http_status: stop_details.and_then(|d| d.http_status),
            stop_reason: stop_reason.to_string(),
            stop_detail_type: stop_details.and_then(|d| d.detail_type.clone()),
            stop_detail_category: stop_details.and_then(|d| d.category.clone()),
            cyber_verification_type: stop_details.and_then(|d| d.cyber_verification_type.clone()),
            cyber_verification_tier: stop_details.and_then(|d| d.cyber_verification_tier.clone()),
            outcome: outcome.to_string(),
            latency_ms,
            input_tokens: usage.map_or(0, |u| u.input_tokens),
            output_tokens: usage.map_or(0, |u| u.output_tokens),
            prompt_sha256: features.prompt_sha256.clone(),
            text_dropped_secret: features.text_dropped_secret,
            scrubbed_prompt,
            scrubbed_recent_summary,
            structural_features_json,
            predicted_prob: risk.map(|r| r.prob),
            predicted_ci_low: risk.map(|r| r.ci_low),
            predicted_ci_high: risk.map(|r| r.ci_high),
            support_tier: risk.map(|r| r.support.as_str().to_string()),
            classifier_version: risk.map(|r| r.classifier_version.clone()),
            routing_action: routing_action.to_string(),
        }
    }
}

/// Summary counts returned by `bee telemetry stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetryStats {
    pub total_turns: u64,
    pub ok_turns: u64,
    pub refusal_turns: u64,
    pub cyber_refusal_turns: u64,
    pub secret_dropped_turns: u64,
    pub text_retained_turns: u64,
    pub preflight_reroutes: u64,
    pub reactive_failovers: u64,
}

/// Sink trait allowing both SQLite persistence and in-memory test capture.
pub trait TelemetrySink: Send + Sync {
    fn record(&self, record: &TurnOutcomeRecord);
}

/// In-memory telemetry sink for unit/integration tests.
#[derive(Clone, Default)]
pub struct MemoryTelemetrySink {
    records: Arc<Mutex<Vec<TurnOutcomeRecord>>>,
}

impl MemoryTelemetrySink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> Vec<TurnOutcomeRecord> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl TelemetrySink for MemoryTelemetrySink {
    fn record(&self, record: &TurnOutcomeRecord) {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record.clone());
    }
}

/// Best-effort local telemetry handle passed into [`crate::provider::failover::FailoverModel`].
#[derive(Clone)]
pub struct TelemetryRecorder {
    sink: Arc<dyn TelemetrySink>,
    session_id: String,
    entry_point: String,
    store_scrubbed_text: bool,
    max_text_chars: usize,
}

impl TelemetryRecorder {
    pub fn with_sink(
        sink: Arc<dyn TelemetrySink>,
        session_id: impl Into<String>,
        entry_point: impl Into<String>,
        store_scrubbed_text: bool,
        max_text_chars: usize,
    ) -> Self {
        Self {
            sink,
            session_id: session_id.into(),
            entry_point: entry_point.into(),
            store_scrubbed_text,
            max_text_chars,
        }
    }

    /// Open a SQLite-backed telemetry recorder according to [`TelemetryConfig`].
    /// Returns `None` when disabled or if opening fails (telemetry is best-effort).
    pub fn from_config(
        cfg: &TelemetryConfig,
        session_id: impl Into<String>,
        entry_point: impl Into<String>,
    ) -> Option<Self> {
        if !cfg.enabled {
            return None;
        }
        let path = cfg.path.clone().or_else(default_telemetry_path)?;
        let store = SqliteTelemetryStore::open(&path).ok()?;
        Some(Self::with_sink(
            Arc::new(store),
            session_id,
            entry_point,
            cfg.store_scrubbed_text,
            cfg.max_text_chars,
        ))
    }

    pub fn max_text_chars(&self) -> usize {
        self.max_text_chars
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_turn(
        &self,
        route_alias: &str,
        is_fallback: bool,
        features: &TurnFeatures,
        usage: Option<&Usage>,
        latency_ms: u64,
        stop_reason: &str,
        stop_details: Option<&StopDetails>,
        outcome: &str,
        risk: Option<&RiskEstimate>,
        routing_action: &str,
    ) {
        let rec = TurnOutcomeRecord::build(
            &self.session_id,
            &self.entry_point,
            route_alias,
            is_fallback,
            features,
            usage,
            latency_ms,
            stop_reason,
            stop_details,
            outcome,
            risk,
            routing_action,
            self.store_scrubbed_text,
        );
        self.sink.record(&rec);
    }
}

mod sqlite_impl {
    use super::*;
    use rusqlite::{params, Connection, OpenFlags};

    const SCHEMA_VERSION: i64 = 1;

    /// Refuse symlinks (and non-regular files) on the SQLite database path and its WAL/SHM/journal
    /// sidecars, as well as a symlinked immediate parent directory.
    fn reject_symlink_and_sidecars(path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(meta) = std::fs::symlink_metadata(parent) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing symlinked telemetry directory {}",
                            parent.display()
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "telemetry parent path is not a directory: {}",
                            parent.display()
                        ));
                    }
                }
            }
        }
        let check_leaf = |p: &Path| -> Result<(), String> {
            match std::fs::symlink_metadata(p) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!("refusing symlinked telemetry file {}", p.display()));
                    }
                    if !meta.is_file() {
                        return Err(format!(
                            "refusing non-regular telemetry file {}",
                            p.display()
                        ));
                    }
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!(
                    "cannot inspect telemetry path {}: {e}",
                    p.display()
                )),
            }
        };
        check_leaf(path)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            check_leaf(Path::new(&os))?;
        }
        Ok(())
    }
    const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS turn_outcomes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    session_hash TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    entry_point TEXT NOT NULL,
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    route_alias TEXT NOT NULL,
    is_fallback INTEGER NOT NULL,
    auth_mode TEXT NOT NULL,
    cvp_tier TEXT NOT NULL,
    http_status INTEGER,
    stop_reason TEXT NOT NULL,
    stop_detail_type TEXT,
    stop_detail_category TEXT,
    cyber_verification_type TEXT,
    cyber_verification_tier TEXT,
    outcome TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    text_dropped_secret INTEGER NOT NULL,
    scrubbed_prompt TEXT,
    scrubbed_recent_summary TEXT,
    structural_features_json TEXT NOT NULL,
    predicted_prob REAL,
    predicted_ci_low REAL,
    predicted_ci_high REAL,
    support_tier TEXT,
    classifier_version TEXT,
    routing_action TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_turn_outcomes_ts ON turn_outcomes(ts_utc);
CREATE INDEX IF NOT EXISTS idx_turn_outcomes_outcome ON turn_outcomes(outcome, stop_detail_category);
CREATE INDEX IF NOT EXISTS idx_turn_outcomes_session ON turn_outcomes(session_hash);
"#;

    /// Hardened SQLite store for local refusal telemetry.
    pub struct SqliteTelemetryStore {
        conn: Mutex<Connection>,
        path: PathBuf,
    }

    impl SqliteTelemetryStore {
        pub fn open(path: &Path) -> Result<Self, String> {
            reject_symlink_and_sidecars(path)?;
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!("cannot create telemetry dir {}: {e}", parent.display())
                    })?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            parent,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                }
            }
            // Re-check immediately before opening SQLite.
            reject_symlink_and_sidecars(path)?;
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )
            .map_err(|e| format!("cannot open telemetry db {}: {e}", path.display()))?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }

            let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
            conn.busy_timeout(std::time::Duration::from_millis(2000))
                .map_err(|e| format!("sqlite busy_timeout: {e}"))?;
            conn.execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY;",
            )
            .map_err(|e| format!("sqlite pragma: {e}"))?;
            let _: String = conn
                .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
                .map_err(|e| format!("sqlite WAL: {e}"))?;
            conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA journal_size_limit=16777216;")
                .map_err(|e| format!("sqlite sync: {e}"))?;

            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(|e| format!("sqlite user_version: {e}"))?;
            if version == 0 {
                conn.execute_batch(SCHEMA_SQL)
                    .map_err(|e| format!("sqlite schema init: {e}"))?;
                conn.execute_batch(&format!("PRAGMA user_version={SCHEMA_VERSION};"))
                    .map_err(|e| format!("sqlite set user_version: {e}"))?;
            } else if version != SCHEMA_VERSION {
                return Err(format!(
                    "unsupported refusal telemetry schema version {version} (expected {SCHEMA_VERSION})"
                ));
            }

            Ok(Self {
                conn: Mutex::new(conn),
                path: path.to_path_buf(),
            })
        }

        /// Open an existing telemetry SQLite database strictly read-only without creating files or
        /// directories. Returns `Ok(None)` when the database file does not exist yet.
        pub fn open_readonly(path: &Path) -> Result<Option<Self>, String> {
            reject_symlink_and_sidecars(path)?;
            match std::fs::symlink_metadata(path) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(format!(
                        "cannot inspect telemetry db {}: {e}",
                        path.display()
                    ))
                }
            }
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| format!("cannot open telemetry db {} read-only: {e}", path.display()))?;
            let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
            conn.busy_timeout(std::time::Duration::from_millis(2000))
                .map_err(|e| format!("sqlite busy_timeout: {e}"))?;
            conn.execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
            )
            .map_err(|e| format!("sqlite pragma: {e}"))?;
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(|e| format!("sqlite user_version: {e}"))?;
            if version != SCHEMA_VERSION {
                return Err(format!(
                    "unsupported refusal telemetry schema version {version} (expected {SCHEMA_VERSION})"
                ));
            }
            Ok(Some(Self {
                conn: Mutex::new(conn),
                path: path.to_path_buf(),
            }))
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn insert(&self, r: &TurnOutcomeRecord) -> Result<(), String> {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute(
                r#"INSERT INTO turn_outcomes (
                    ts_utc, session_hash, turn_index, entry_point, provider, model_id,
                    route_alias, is_fallback, auth_mode, cvp_tier, http_status, stop_reason,
                    stop_detail_type, stop_detail_category, cyber_verification_type,
                    cyber_verification_tier, outcome, latency_ms, input_tokens, output_tokens,
                    prompt_sha256, text_dropped_secret, scrubbed_prompt, scrubbed_recent_summary,
                    structural_features_json, predicted_prob, predicted_ci_low, predicted_ci_high,
                    support_tier, classifier_version, routing_action
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9, ?10, ?11, ?12,
                    ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20,
                    ?21, ?22, ?23, ?24,
                    ?25, ?26, ?27, ?28,
                    ?29, ?30, ?31
                )"#,
                params![
                    r.ts_utc,
                    r.session_hash,
                    r.turn_index,
                    r.entry_point,
                    r.provider,
                    r.model_id,
                    r.route_alias,
                    i32::from(r.is_fallback),
                    r.auth_mode,
                    r.cvp_tier,
                    r.http_status.map(i64::from),
                    r.stop_reason,
                    r.stop_detail_type,
                    r.stop_detail_category,
                    r.cyber_verification_type,
                    r.cyber_verification_tier,
                    r.outcome,
                    r.latency_ms as i64,
                    r.input_tokens,
                    r.output_tokens,
                    r.prompt_sha256,
                    i32::from(r.text_dropped_secret),
                    r.scrubbed_prompt,
                    r.scrubbed_recent_summary,
                    r.structural_features_json,
                    r.predicted_prob.map(f64::from),
                    r.predicted_ci_low.map(f64::from),
                    r.predicted_ci_high.map(f64::from),
                    r.support_tier,
                    r.classifier_version,
                    r.routing_action,
                ],
            )
            .map_err(|e| format!("sqlite insert: {e}"))?;
            Ok(())
        }

        pub fn stats(&self) -> Result<TelemetryStats, String> {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut stmt = conn
                .prepare(
                    r#"SELECT
                        COUNT(*),
                        COALESCE(SUM(CASE WHEN outcome = 'ok' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN outcome IN ('refusal', 'content_filter_http') THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN LOWER(COALESCE(stop_detail_category, '')) = 'cyber' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(text_dropped_secret), 0),
                        COALESCE(SUM(CASE WHEN scrubbed_prompt IS NOT NULL THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN routing_action = 'preflight_route' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN routing_action = 'reactive_failover' THEN 1 ELSE 0 END), 0)
                    FROM turn_outcomes"#,
                )
                .map_err(|e| format!("sqlite stats prepare: {e}"))?;
            stmt.query_row([], |row| {
                Ok(TelemetryStats {
                    total_turns: row.get::<_, i64>(0)? as u64,
                    ok_turns: row.get::<_, i64>(1)? as u64,
                    refusal_turns: row.get::<_, i64>(2)? as u64,
                    cyber_refusal_turns: row.get::<_, i64>(3)? as u64,
                    secret_dropped_turns: row.get::<_, i64>(4)? as u64,
                    text_retained_turns: row.get::<_, i64>(5)? as u64,
                    preflight_reroutes: row.get::<_, i64>(6)? as u64,
                    reactive_failovers: row.get::<_, i64>(7)? as u64,
                })
            })
            .map_err(|e| format!("sqlite stats query: {e}"))
        }

        pub fn export_all(&self) -> Result<Vec<TurnOutcomeRecord>, String> {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut stmt = conn
                .prepare(
                    r#"SELECT
                        ts_utc, session_hash, turn_index, entry_point, provider, model_id,
                        route_alias, is_fallback, auth_mode, cvp_tier, http_status, stop_reason,
                        stop_detail_type, stop_detail_category, cyber_verification_type,
                        cyber_verification_tier, outcome, latency_ms, input_tokens, output_tokens,
                        prompt_sha256, text_dropped_secret, scrubbed_prompt, scrubbed_recent_summary,
                        structural_features_json, predicted_prob, predicted_ci_low, predicted_ci_high,
                        support_tier, classifier_version, routing_action
                    FROM turn_outcomes ORDER BY id ASC"#,
                )
                .map_err(|e| format!("sqlite export prepare: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(TurnOutcomeRecord {
                        ts_utc: row.get(0)?,
                        session_hash: row.get(1)?,
                        turn_index: row.get::<_, u32>(2)?,
                        entry_point: row.get(3)?,
                        provider: row.get(4)?,
                        model_id: row.get(5)?,
                        route_alias: row.get(6)?,
                        is_fallback: row.get::<_, i32>(7)? != 0,
                        auth_mode: row.get(8)?,
                        cvp_tier: row.get(9)?,
                        http_status: row.get::<_, Option<i64>>(10)?.map(|v| v as u16),
                        stop_reason: row.get(11)?,
                        stop_detail_type: row.get(12)?,
                        stop_detail_category: row.get(13)?,
                        cyber_verification_type: row.get(14)?,
                        cyber_verification_tier: row.get(15)?,
                        outcome: row.get(16)?,
                        latency_ms: row.get::<_, i64>(17)? as u64,
                        input_tokens: row.get(18)?,
                        output_tokens: row.get(19)?,
                        prompt_sha256: row.get(20)?,
                        text_dropped_secret: row.get::<_, i32>(21)? != 0,
                        scrubbed_prompt: row.get(22)?,
                        scrubbed_recent_summary: row.get(23)?,
                        structural_features_json: row.get(24)?,
                        predicted_prob: row.get::<_, Option<f64>>(25)?.map(|v| v as f32),
                        predicted_ci_low: row.get::<_, Option<f64>>(26)?.map(|v| v as f32),
                        predicted_ci_high: row.get::<_, Option<f64>>(27)?.map(|v| v as f32),
                        support_tier: row.get(28)?,
                        classifier_version: row.get(29)?,
                        routing_action: row.get(30)?,
                    })
                })
                .map_err(|e| format!("sqlite export map: {e}"))?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|e| format!("sqlite export row: {e}"))?);
            }
            Ok(out)
        }

        pub fn purge(&self) -> Result<u64, String> {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let deleted = conn
                .execute("DELETE FROM turn_outcomes", [])
                .map_err(|e| format!("sqlite purge: {e}"))?;
            let _ = conn.execute_batch("VACUUM;");
            Ok(deleted as u64)
        }
    }

    impl TelemetrySink for SqliteTelemetryStore {
        fn record(&self, record: &TurnOutcomeRecord) {
            let _ = self.insert(record);
        }
    }
}

pub use sqlite_impl::SqliteTelemetryStore;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProviderAuthMode;
    use crate::provider::Conversation;
    use crate::telemetry::features::extract_turn_features;

    #[test]
    fn sqlite_telemetry_roundtrips_and_never_stores_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("refusals.sqlite");
        let store = SqliteTelemetryStore::open(&db_path).unwrap();

        let convo = Conversation::new("sys", "Inspect XSS on https://vuln.corp.example/search");
        let feats = extract_turn_features(
            &convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            Some("none"),
            0,
            4000,
        );
        let details = StopDetails {
            detail_type: Some("refusal".into()),
            category: Some("cyber".into()),
            cyber_verification_type: Some("active".into()),
            cyber_verification_tier: Some("c".into()),
            http_status: None,
        };
        let rec = TurnOutcomeRecord::build(
            "sess-1",
            "repl",
            "primary",
            false,
            &feats,
            Some(&Usage {
                input_tokens: 120,
                output_tokens: 10,
                ..Default::default()
            }),
            320,
            "refusal",
            Some(&details),
            "refusal",
            None,
            "reactive_failover",
            true,
        );
        store.insert(&rec).unwrap();

        // Secret-bearing turn must drop text even when store_scrubbed_text = true.
        let sec_convo = Conversation::new(
            "sys",
            "key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
        );
        let sec_feats = extract_turn_features(
            &sec_convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            None,
            1,
            4000,
        );
        let sec_rec = TurnOutcomeRecord::build(
            "sess-1", "repl", "primary", false, &sec_feats, None, 100, "end_turn", None, "ok",
            None, "primary", true,
        );
        store.insert(&sec_rec).unwrap();

        let stats = store.stats().unwrap();
        assert_eq!(stats.total_turns, 2);
        assert_eq!(stats.refusal_turns, 1);
        assert_eq!(stats.cyber_refusal_turns, 1);
        assert_eq!(stats.secret_dropped_turns, 1);
        assert_eq!(stats.text_retained_turns, 1);

        let exported = store.export_all().unwrap();
        assert_eq!(exported.len(), 2);
        assert_eq!(exported[0].cvp_tier, "c");
        assert!(exported[0]
            .scrubbed_prompt
            .as_deref()
            .unwrap()
            .contains("[REDACTED_HOST]"));
        assert!(exported[1].text_dropped_secret);
        assert!(exported[1].scrubbed_prompt.is_none());

        assert_eq!(store.purge().unwrap(), 2);
        assert_eq!(store.stats().unwrap().total_turns, 0);
    }

    #[test]
    fn open_readonly_returns_none_without_creating_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("sub/refusals.sqlite");
        assert!(SqliteTelemetryStore::open_readonly(&missing)
            .unwrap()
            .is_none());
        assert!(!missing.exists());
        assert!(!missing.parent().unwrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn open_and_open_readonly_refuse_symlinked_db_parent_and_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.sqlite");
        std::fs::write(&target, b"").unwrap();

        let db_link = dir.path().join("link.sqlite");
        std::os::unix::fs::symlink(&target, &db_link).unwrap();
        assert!(SqliteTelemetryStore::open(&db_link).is_err());
        assert!(SqliteTelemetryStore::open_readonly(&db_link).is_err());

        let db_with_wal_link = dir.path().join("wal_test.sqlite");
        let wal_link = dir.path().join("wal_test.sqlite-wal");
        std::os::unix::fs::symlink(&target, &wal_link).unwrap();
        assert!(SqliteTelemetryStore::open(&db_with_wal_link).is_err());
        assert!(SqliteTelemetryStore::open_readonly(&db_with_wal_link).is_err());

        let real_dir = dir.path().join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let parent_link = dir.path().join("parent_link");
        std::os::unix::fs::symlink(&real_dir, &parent_link).unwrap();
        let nested = parent_link.join("refusals.sqlite");
        assert!(SqliteTelemetryStore::open(&nested).is_err());
        assert!(SqliteTelemetryStore::open_readonly(&nested).is_err());
    }
}
