//! Local SQLite + content-addressed blob adapter for [`ObservationStore`] (MOON-357 / MOON-362).
//!
//! Layout under `.bee/siem/` (mirroring `.bee/http/`):
//! - `index.sqlite` — observation metadata, join provenance, typed entity links, and policy refusals
//! - `blobs/<aa>/<sha256>` — content-addressed JSON row arrays
//!
//! All SQLite and disk operations execute on `tokio::task::spawn_blocking` behind the async
//! [`ObservationStore`] trait so future server-side KV or graph adapters drop in without changing
//! any caller.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::dirfd;

use super::store::ObservationStore;
use super::{
    CoverageAssessment, CoverageRecord, EntityLink, JoinKind, JoinMeta, Observation,
    ObservationFilter, ObservationId, ObservationSlice, ObservationSummary, QueryRow, QueryWindow,
    RuleReplayReport, RuleReplayVerdict, RuleTestRecord, SiemRefusal, StoreError, TypedQuery,
};

/// Schema version written by this build (v2 adds `rule_tests` and `coverage_records`).
pub const SCHEMA_VERSION: u32 = 2;

/// Hard upper bound on a single content-addressed observation row blob (16 MiB).
pub const MAX_OBSERVATION_BLOB_BYTES: u64 = 16 * 1024 * 1024;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
    seq               INTEGER PRIMARY KEY AUTOINCREMENT,
    id                TEXT NOT NULL UNIQUE,
    session_id        TEXT NOT NULL,
    engagement_id     TEXT,
    call_id           TEXT NOT NULL,
    action_receipt_id TEXT,
    backend           TEXT NOT NULL,
    source            TEXT NOT NULL,
    query_json        TEXT NOT NULL,
    window_start      TEXT NOT NULL,
    window_end        TEXT NOT NULL,
    row_count         INTEGER NOT NULL,
    truncated         INTEGER NOT NULL,
    bytes_scanned     INTEGER NOT NULL,
    join_kind         TEXT NOT NULL,
    join_key          TEXT,
    join_detail       TEXT,
    links_json        TEXT NOT NULL,
    rows_blob_sha256  TEXT NOT NULL,
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS obs_session    ON observations(session_id, seq);
CREATE INDEX IF NOT EXISTS obs_engagement ON observations(engagement_id, seq);
CREATE INDEX IF NOT EXISTS obs_receipt    ON observations(action_receipt_id);
CREATE INDEX IF NOT EXISTS obs_backend    ON observations(backend, source);
CREATE TABLE IF NOT EXISTS refusals (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    id         TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL,
    call_id    TEXT NOT NULL,
    backend    TEXT NOT NULL,
    source     TEXT NOT NULL,
    limit_name TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ref_session ON refusals(session_id, seq);
CREATE TABLE IF NOT EXISTS rule_tests (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    id                      TEXT NOT NULL UNIQUE,
    session_id              TEXT NOT NULL,
    engagement_id           TEXT,
    call_id                 TEXT NOT NULL,
    rule_id                 TEXT NOT NULL,
    source                  TEXT NOT NULL,
    mitre_techniques_json   TEXT NOT NULL,
    positive_observation_id TEXT NOT NULL,
    control_ids_json        TEXT NOT NULL,
    verdict                 TEXT NOT NULL,
    report_json             TEXT NOT NULL,
    created_at              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rt_session ON rule_tests(session_id, seq);
CREATE TABLE IF NOT EXISTS coverage_records (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    id                      TEXT NOT NULL UNIQUE,
    session_id              TEXT NOT NULL,
    engagement_id           TEXT,
    call_id                 TEXT NOT NULL,
    mitre_techniques_json   TEXT NOT NULL,
    state                   TEXT NOT NULL,
    assessment_json         TEXT NOT NULL,
    created_at              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cov_session ON coverage_records(session_id, seq);
"#;

/// Local SQLite + content-addressed blob implementation of [`ObservationStore`].
#[derive(Clone)]
pub struct SqliteObservationStore {
    inner: Arc<SqliteInner>,
}

struct SqliteInner {
    root: PathBuf,
    blobs_dir: File,
    conn: Mutex<Connection>,
}

impl SqliteObservationStore {
    /// Open or initialize the SQLite observation store at `root` (e.g. `<workdir>/.bee/siem`).
    ///
    /// Every directory component along `root`, the `blobs/` subtree, and the SQLite database
    /// files (`index.sqlite`, `-wal`, `-shm`) are verified against symlink/non-regular/hardlink
    /// escapes via descriptor-anchored `O_NOFOLLOW` operations before touching SQLite.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        let root_dir = dirfd::ensure_dir_path(&root, 0o700).map_err(|e| {
            StoreError::Io(format!("open observation store {}: {e}", root.display()))
        })?;
        let blobs_dir = dirfd::ensure_dir(&root_dir, c"blobs", 0o700).map_err(|e| {
            if dirfd::is_symlink_open_err(&root_dir, c"blobs", &e) {
                StoreError::Io(format!(
                    "refusing symlink blobs directory under {}",
                    root.display()
                ))
            } else {
                StoreError::Io(format!(
                    "open blobs directory under {}: {e}",
                    root.display()
                ))
            }
        })?;

        for db_entry in [c"index.sqlite", c"index.sqlite-wal", c"index.sqlite-shm"] {
            verify_db_entry(&root_dir, db_entry)?;
        }

        let db_path = root.join("index.sqlite");
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| StoreError::Unavailable(format!("open {}: {e}", db_path.display())))?;

        conn.busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| StoreError::Unavailable(format!("sqlite busy_timeout: {e}")))?;
        retry_busy(|| {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
            )
        })
        .map_err(|e| StoreError::Unavailable(format!("sqlite pragmas: {e}")))?;
        retry_busy(|| conn.execute_batch(SCHEMA))
            .map_err(|e| StoreError::Unavailable(format!("sqlite schema: {e}")))?;

        let existing_version: Option<String> = retry_busy(|| {
            conn.query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()
        })
        .map_err(|e| StoreError::Unavailable(format!("read schema_version: {e}")))?;

        match existing_version {
            None => {
                retry_busy(|| {
                    conn.execute(
                        "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?1)",
                        params![SCHEMA_VERSION.to_string()],
                    )
                })
                .map_err(|e| StoreError::Unavailable(format!("write schema_version: {e}")))?;
            }
            Some(v) => {
                let parsed = v.parse::<u32>().map_err(|_| {
                    StoreError::Corrupt(format!(
                        "invalid schema_version '{v}' in observation store"
                    ))
                })?;
                if parsed > SCHEMA_VERSION {
                    return Err(StoreError::Unavailable(format!(
                        "observation store schema version {parsed} is newer than supported {SCHEMA_VERSION}"
                    )));
                }
                if parsed < SCHEMA_VERSION {
                    // Backwards-compatible migration: `SCHEMA` already ran idempotently with
                    // `CREATE TABLE IF NOT EXISTS`, so bump recorded version.
                    retry_busy(|| {
                        conn.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
                            params![SCHEMA_VERSION.to_string()],
                        )
                    })
                    .map_err(|e| StoreError::Unavailable(format!("migrate schema_version: {e}")))?;
                }
            }
        }

        Ok(Self {
            inner: Arc::new(SqliteInner {
                root,
                blobs_dir,
                conn: Mutex::new(conn),
            }),
        })
    }

    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.inner
            .conn
            .lock()
            .map_err(|_| StoreError::Io("sqlite observation store lock poisoned".into()))
    }

    fn put_sync(&self, obs: Observation) -> Result<ObservationId, StoreError> {
        let rows_bytes = serde_json::to_vec(&obs.rows)
            .map_err(|e| StoreError::Corrupt(format!("serialize observation rows: {e}")))?;
        let blob_sha = publish_blob(&self.inner.blobs_dir, &rows_bytes)?;

        let query_json = serde_json::to_string(&obs.query)
            .map_err(|e| StoreError::Corrupt(format!("serialize query: {e}")))?;
        let links_json = serde_json::to_string(&obs.links)
            .map_err(|e| StoreError::Corrupt(format!("serialize links: {e}")))?;
        let join_kind_str = join_kind_to_str(obs.join.kind);

        let conn = self.lock_conn()?;
        let existing: Option<(String, String, String, u64)> = retry_busy(|| {
            conn.query_row(
                "SELECT session_id, query_json, rows_blob_sha256, bytes_scanned \
                 FROM observations WHERE id = ?1",
                params![obs.id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get::<_, i64>(3)? as u64,
                    ))
                },
            )
            .optional()
        })
        .map_err(|e| StoreError::Io(format!("lookup observation: {e}")))?;

        if let Some((sess, q_json, sha, bytes)) = existing {
            if sess == obs.session_id
                && q_json == query_json
                && sha == blob_sha
                && bytes == obs.bytes_scanned
            {
                return Ok(obs.id);
            }
            return Err(StoreError::Conflict(format!(
                "observation '{}' already exists with different content",
                obs.id
            )));
        }

        retry_busy(|| {
            conn.execute(
                "INSERT INTO observations (
                    id, session_id, engagement_id, call_id, action_receipt_id,
                    backend, source, query_json, window_start, window_end,
                    row_count, truncated, bytes_scanned, join_kind, join_key,
                    join_detail, links_json, rows_blob_sha256, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                params![
                    obs.id.as_str(),
                    obs.session_id,
                    obs.engagement_id,
                    obs.call_id,
                    obs.action_receipt_id,
                    obs.backend,
                    obs.source,
                    query_json,
                    obs.query.window.start,
                    obs.query.window.end,
                    obs.rows.len() as i64,
                    i64::from(obs.truncated),
                    obs.bytes_scanned as i64,
                    join_kind_str,
                    obs.join.key,
                    obs.join.detail,
                    links_json,
                    blob_sha,
                    obs.created_at,
                ],
            )
        })
        .map_err(|e| StoreError::Io(format!("insert observation: {e}")))?;

        Ok(obs.id)
    }

    fn get_sync(&self, id: &ObservationId) -> Result<Option<Observation>, StoreError> {
        let row_meta = {
            let conn = self.lock_conn()?;
            retry_busy(|| {
                conn.query_row(
                    "SELECT id, session_id, engagement_id, call_id, action_receipt_id,
                            backend, source, query_json, truncated, bytes_scanned,
                            join_kind, join_key, join_detail, links_json, rows_blob_sha256,
                            created_at
                     FROM observations WHERE id = ?1",
                    params![id.as_str()],
                    |row| {
                        Ok(StoredObsRow {
                            id: row.get(0)?,
                            session_id: row.get(1)?,
                            engagement_id: row.get(2)?,
                            call_id: row.get(3)?,
                            action_receipt_id: row.get(4)?,
                            backend: row.get(5)?,
                            source: row.get(6)?,
                            query_json: row.get(7)?,
                            truncated: row.get::<_, i64>(8)? != 0,
                            bytes_scanned: row.get::<_, i64>(9)? as u64,
                            join_kind: row.get(10)?,
                            join_key: row.get(11)?,
                            join_detail: row.get(12)?,
                            links_json: row.get(13)?,
                            rows_blob_sha256: row.get(14)?,
                            created_at: row.get(15)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(|e| StoreError::Io(format!("select observation: {e}")))?
        };

        let Some(m) = row_meta else {
            return Ok(None);
        };
        let rows = read_blob_rows(&self.inner.blobs_dir, &m.rows_blob_sha256)?;
        let query: TypedQuery = serde_json::from_str(&m.query_json)
            .map_err(|e| StoreError::Corrupt(format!("corrupt query_json: {e}")))?;
        let links: Vec<EntityLink> = serde_json::from_str(&m.links_json)
            .map_err(|e| StoreError::Corrupt(format!("corrupt links_json: {e}")))?;
        let join = JoinMeta {
            kind: join_kind_from_str(&m.join_kind)?,
            key: m.join_key,
            detail: m.join_detail,
        };
        Ok(Some(Observation {
            id: ObservationId::new(m.id)?,
            session_id: m.session_id,
            engagement_id: m.engagement_id,
            call_id: m.call_id,
            action_receipt_id: m.action_receipt_id,
            backend: m.backend,
            source: m.source,
            query,
            rows,
            truncated: m.truncated,
            bytes_scanned: m.bytes_scanned,
            join,
            links,
            created_at: m.created_at,
        }))
    }

    fn list_sync(&self, filter: &ObservationFilter) -> Result<Vec<ObservationSummary>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, engagement_id, call_id, action_receipt_id,
                        backend, source, window_start, window_end, row_count,
                        truncated, bytes_scanned, join_kind, join_key, join_detail, created_at
                 FROM observations
                 WHERE (?1 IS NULL OR session_id = ?1)
                   AND (?2 IS NULL OR engagement_id = ?2)
                   AND (?3 IS NULL OR action_receipt_id = ?3)
                   AND (?4 IS NULL OR backend = ?4)
                   AND (?5 IS NULL OR source = ?5)
                 ORDER BY seq DESC
                 LIMIT ?6",
            )
            .map_err(|e| StoreError::Io(format!("prepare list_observations: {e}")))?;

        let limit = filter.limit.map(|l| l as i64).unwrap_or(-1);
        let mapped = stmt
            .query_map(
                params![
                    filter.session_id.as_deref(),
                    filter.engagement_id.as_deref(),
                    filter.action_receipt_id.as_deref(),
                    filter.backend.as_deref(),
                    filter.source.as_deref(),
                    limit,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)? != 0,
                        row.get::<_, i64>(11)? as u64,
                        row.get::<_, String>(12)?,
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, Option<String>>(14)?,
                        row.get::<_, String>(15)?,
                    ))
                },
            )
            .map_err(|e| StoreError::Io(format!("query list_observations: {e}")))?;

        let mut out = Vec::new();
        for item in mapped {
            let (
                id,
                session_id,
                engagement_id,
                call_id,
                action_receipt_id,
                backend,
                source,
                window_start,
                window_end,
                row_count,
                truncated,
                bytes_scanned,
                join_kind,
                join_key,
                join_detail,
                created_at,
            ) = item.map_err(|e| StoreError::Io(format!("read observation row: {e}")))?;
            out.push(ObservationSummary {
                id: ObservationId::new(id)?,
                session_id,
                engagement_id,
                call_id,
                action_receipt_id,
                backend,
                source,
                window: QueryWindow {
                    start: window_start,
                    end: window_end,
                },
                row_count: row_count.max(0) as usize,
                truncated,
                bytes_scanned,
                join: JoinMeta {
                    kind: join_kind_from_str(&join_kind)?,
                    key: join_key,
                    detail: join_detail,
                },
                created_at,
            });
        }
        Ok(out)
    }

    fn record_refusal_sync(&self, r: SiemRefusal) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        retry_busy(|| {
            conn.execute(
                "INSERT OR IGNORE INTO refusals (
                    id, session_id, call_id, backend, source, limit_name, detail, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.id,
                    r.session_id,
                    r.call_id,
                    r.backend,
                    r.source,
                    r.limit,
                    r.detail,
                    r.created_at,
                ],
            )
        })
        .map_err(|e| StoreError::Io(format!("insert refusal: {e}")))?;
        Ok(())
    }

    fn list_refusals_sync(&self, session_id: Option<&str>) -> Result<Vec<SiemRefusal>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, call_id, backend, source, limit_name, detail, created_at
                 FROM refusals
                 WHERE (?1 IS NULL OR session_id = ?1)
                 ORDER BY seq ASC",
            )
            .map_err(|e| StoreError::Io(format!("prepare list_refusals: {e}")))?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                Ok(SiemRefusal {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    call_id: row.get(2)?,
                    backend: row.get(3)?,
                    source: row.get(4)?,
                    limit: row.get(5)?,
                    detail: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(|e| StoreError::Io(format!("query list_refusals: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| StoreError::Io(format!("read refusal: {e}")))?);
        }
        Ok(out)
    }

    fn save_rule_test_sync(&self, r: RuleTestRecord) -> Result<(), StoreError> {
        let mitre_json = serde_json::to_string(&r.mitre_techniques)
            .map_err(|e| StoreError::Corrupt(format!("serialize mitre_techniques: {e}")))?;
        let control_ids_json = serde_json::to_string(&r.control_observation_ids)
            .map_err(|e| StoreError::Corrupt(format!("serialize control_observation_ids: {e}")))?;
        let report_json = serde_json::to_string(&r.report)
            .map_err(|e| StoreError::Corrupt(format!("serialize rule test report: {e}")))?;
        let conn = self.lock_conn()?;
        retry_busy(|| {
            conn.execute(
                "INSERT OR IGNORE INTO rule_tests (
                    id, session_id, engagement_id, call_id, rule_id, source,
                    mitre_techniques_json, positive_observation_id, control_ids_json,
                    verdict, report_json, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    r.id,
                    r.session_id,
                    r.engagement_id,
                    r.call_id,
                    r.rule_id,
                    r.source,
                    mitre_json,
                    r.positive_observation_id,
                    control_ids_json,
                    r.verdict.as_str(),
                    report_json,
                    r.created_at,
                ],
            )
        })
        .map_err(|e| StoreError::Io(format!("insert rule_test: {e}")))?;
        Ok(())
    }

    fn list_rule_tests_sync(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<RuleTestRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, engagement_id, call_id, rule_id, source,
                        mitre_techniques_json, positive_observation_id, control_ids_json,
                        verdict, report_json, created_at
                 FROM rule_tests
                 WHERE (?1 IS NULL OR session_id = ?1)
                 ORDER BY seq DESC
                 LIMIT ?2",
            )
            .map_err(|e| StoreError::Io(format!("prepare list_rule_tests: {e}")))?;
        let lim = limit.map(|l| l as i64).unwrap_or(-1);
        let mapped = stmt
            .query_map(params![session_id, lim], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                ))
            })
            .map_err(|e| StoreError::Io(format!("query list_rule_tests: {e}")))?;
        let mut out = Vec::new();
        for item in mapped {
            let (
                id,
                session_id,
                engagement_id,
                call_id,
                rule_id,
                source,
                mitre_json,
                positive_observation_id,
                control_ids_json,
                verdict_str,
                report_json,
                created_at,
            ) = item.map_err(|e| StoreError::Io(format!("read rule_test: {e}")))?;
            let mitre_techniques: Vec<String> = serde_json::from_str(&mitre_json)
                .map_err(|e| StoreError::Corrupt(format!("corrupt mitre_techniques_json: {e}")))?;
            let control_observation_ids: Vec<String> = serde_json::from_str(&control_ids_json)
                .map_err(|e| StoreError::Corrupt(format!("corrupt control_ids_json: {e}")))?;
            let verdict: RuleReplayVerdict = serde_json::from_value(serde_json::Value::String(
                verdict_str.clone(),
            ))
            .map_err(|e| StoreError::Corrupt(format!("corrupt verdict '{verdict_str}': {e}")))?;
            let report: RuleReplayReport = serde_json::from_str(&report_json)
                .map_err(|e| StoreError::Corrupt(format!("corrupt report_json: {e}")))?;
            out.push(RuleTestRecord {
                id,
                session_id,
                engagement_id,
                call_id,
                rule_id,
                source,
                mitre_techniques,
                positive_observation_id,
                control_observation_ids,
                verdict,
                report,
                created_at,
            });
        }
        Ok(out)
    }

    fn save_coverage_sync(&self, r: CoverageRecord) -> Result<(), StoreError> {
        let mitre_json = serde_json::to_string(&r.mitre_techniques)
            .map_err(|e| StoreError::Corrupt(format!("serialize mitre_techniques: {e}")))?;
        let assessment_json = serde_json::to_string(&r.assessment)
            .map_err(|e| StoreError::Corrupt(format!("serialize coverage assessment: {e}")))?;
        let conn = self.lock_conn()?;
        retry_busy(|| {
            conn.execute(
                "INSERT OR IGNORE INTO coverage_records (
                    id, session_id, engagement_id, call_id,
                    mitre_techniques_json, state, assessment_json, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.id,
                    r.session_id,
                    r.engagement_id,
                    r.call_id,
                    mitre_json,
                    r.assessment.state.as_str(),
                    assessment_json,
                    r.created_at,
                ],
            )
        })
        .map_err(|e| StoreError::Io(format!("insert coverage_record: {e}")))?;
        Ok(())
    }

    fn list_coverage_sync(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CoverageRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, engagement_id, call_id,
                        mitre_techniques_json, assessment_json, created_at
                 FROM coverage_records
                 WHERE (?1 IS NULL OR session_id = ?1)
                 ORDER BY seq DESC
                 LIMIT ?2",
            )
            .map_err(|e| StoreError::Io(format!("prepare list_coverage: {e}")))?;
        let lim = limit.map(|l| l as i64).unwrap_or(-1);
        let mapped = stmt
            .query_map(params![session_id, lim], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| StoreError::Io(format!("query list_coverage: {e}")))?;
        let mut out = Vec::new();
        for item in mapped {
            let (id, session_id, engagement_id, call_id, mitre_json, assessment_json, created_at) =
                item.map_err(|e| StoreError::Io(format!("read coverage_record: {e}")))?;
            let mitre_techniques: Vec<String> = serde_json::from_str(&mitre_json)
                .map_err(|e| StoreError::Corrupt(format!("corrupt mitre_techniques_json: {e}")))?;
            let assessment: CoverageAssessment = serde_json::from_str(&assessment_json)
                .map_err(|e| StoreError::Corrupt(format!("corrupt assessment_json: {e}")))?;
            out.push(CoverageRecord {
                id,
                session_id,
                engagement_id,
                call_id,
                mitre_techniques,
                assessment,
                created_at,
            });
        }
        Ok(out)
    }
}

struct StoredObsRow {
    id: String,
    session_id: String,
    engagement_id: Option<String>,
    call_id: String,
    action_receipt_id: Option<String>,
    backend: String,
    source: String,
    query_json: String,
    truncated: bool,
    bytes_scanned: u64,
    join_kind: String,
    join_key: Option<String>,
    join_detail: Option<String>,
    links_json: String,
    rows_blob_sha256: String,
    created_at: String,
}

#[async_trait::async_trait]
impl ObservationStore for SqliteObservationStore {
    async fn put_observation(&self, observation: Observation) -> Result<ObservationId, StoreError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.put_sync(observation))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn get_observation(&self, id: &ObservationId) -> Result<Option<Observation>, StoreError> {
        let this = self.clone();
        let id = id.clone();
        tokio::task::spawn_blocking(move || this.get_sync(&id))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn slice_observation(
        &self,
        id: &ObservationId,
        offset: usize,
        limit: usize,
    ) -> Result<Option<ObservationSlice>, StoreError> {
        let Some(obs) = self.get_observation(id).await? else {
            return Ok(None);
        };
        let total_rows = obs.rows.len();
        let start = offset.min(total_rows);
        let end = start.saturating_add(limit).min(total_rows);
        let rows = obs.rows[start..end].to_vec();
        let truncated = end < total_rows || obs.truncated;
        Ok(Some(ObservationSlice {
            id: id.clone(),
            total_rows,
            offset: start,
            rows,
            truncated,
        }))
    }

    async fn list_observations(
        &self,
        filter: &ObservationFilter,
    ) -> Result<Vec<ObservationSummary>, StoreError> {
        let this = self.clone();
        let filter = filter.clone();
        tokio::task::spawn_blocking(move || this.list_sync(&filter))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn record_refusal(&self, refusal: SiemRefusal) -> Result<(), StoreError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.record_refusal_sync(refusal))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn list_refusals(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<SiemRefusal>, StoreError> {
        let this = self.clone();
        let sess = session_id.map(str::to_string);
        tokio::task::spawn_blocking(move || this.list_refusals_sync(sess.as_deref()))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn save_rule_test(&self, record: RuleTestRecord) -> Result<(), StoreError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.save_rule_test_sync(record))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn list_rule_tests(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<RuleTestRecord>, StoreError> {
        let this = self.clone();
        let sess = session_id.map(str::to_string);
        tokio::task::spawn_blocking(move || this.list_rule_tests_sync(sess.as_deref(), limit))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn save_coverage(&self, record: CoverageRecord) -> Result<(), StoreError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.save_coverage_sync(record))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }

    async fn list_coverage(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CoverageRecord>, StoreError> {
        let this = self.clone();
        let sess = session_id.map(str::to_string);
        tokio::task::spawn_blocking(move || this.list_coverage_sync(sess.as_deref(), limit))
            .await
            .map_err(|e| StoreError::Unavailable(format!("store worker panicked: {e}")))?
    }
}

fn verify_db_entry(root_dir: &File, name: &CStr) -> Result<(), StoreError> {
    match dirfd::fstatat_nofollow(root_dir, name) {
        Ok(st) => {
            if dirfd::is_symlink_stat(&st) {
                return Err(StoreError::Io(format!(
                    "refusing symlink database entry '{}'",
                    name.to_string_lossy()
                )));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(StoreError::Io(format!(
                    "refusing non-regular database entry '{}'",
                    name.to_string_lossy()
                )));
            }
            if st.st_nlink != 1 {
                return Err(StoreError::Io(format!(
                    "refusing hardlinked database entry '{}'",
                    name.to_string_lossy()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::Io(format!(
            "stat database entry '{}': {e}",
            name.to_string_lossy()
        ))),
    }
}

fn validate_blob_sha(sha: &str) -> Result<(CString, CString), StoreError> {
    if sha.len() != 64
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::Corrupt(format!("invalid blob sha256 '{sha}'")));
    }
    let bucket = CString::new(&sha[..2])
        .map_err(|e| StoreError::Corrupt(format!("invalid blob bucket: {e}")))?;
    let name =
        CString::new(sha).map_err(|e| StoreError::Corrupt(format!("invalid blob sha256: {e}")))?;
    Ok((bucket, name))
}

fn publish_blob(blobs_dir: &File, bytes: &[u8]) -> Result<String, StoreError> {
    if bytes.len() as u64 > MAX_OBSERVATION_BLOB_BYTES {
        return Err(StoreError::Io(format!(
            "observation blob ({} bytes) exceeds {MAX_OBSERVATION_BLOB_BYTES}-byte limit",
            bytes.len()
        )));
    }
    let sha = format!("{:x}", Sha256::digest(bytes));
    let (bucket_cstr, sha_cstr) = validate_blob_sha(&sha)?;
    let bucket_dir = dirfd::ensure_dir(blobs_dir, &bucket_cstr, 0o700).map_err(|e| {
        if dirfd::is_symlink_open_err(blobs_dir, &bucket_cstr, &e) {
            StoreError::Io(format!("refusing symlink blob bucket '{}'", &sha[..2]))
        } else {
            StoreError::Io(format!("open blob bucket '{}': {e}", &sha[..2]))
        }
    })?;
    match dirfd::fstatat_nofollow(&bucket_dir, &sha_cstr) {
        Ok(st) => {
            if dirfd::is_symlink_stat(&st)
                || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st.st_nlink != 1
            {
                return Err(StoreError::Io(format!(
                    "refusing unsafe existing blob entry '{sha}'"
                )));
            }
            return Ok(sha);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(StoreError::Io(format!("stat blob '{sha}': {e}"))),
    }
    dirfd::write_file_atomic(&bucket_dir, &sha_cstr, bytes, 0o600)
        .map_err(|e| StoreError::Io(format!("write blob '{sha}': {e}")))?;
    Ok(sha)
}

fn read_blob_rows(blobs_dir: &File, sha: &str) -> Result<Vec<QueryRow>, StoreError> {
    let (bucket_cstr, sha_cstr) = validate_blob_sha(sha)?;
    let bucket_dir = dirfd::open_dir(blobs_dir, &bucket_cstr).map_err(|e| {
        if dirfd::is_symlink_open_err(blobs_dir, &bucket_cstr, &e) {
            StoreError::Corrupt(format!("refusing symlink blob bucket '{}'", &sha[..2]))
        } else {
            StoreError::Corrupt(format!("open blob bucket '{}': {e}", &sha[..2]))
        }
    })?;
    let bytes = dirfd::read_regular_bounded(&bucket_dir, &sha_cstr, MAX_OBSERVATION_BLOB_BYTES)
        .map_err(|e| StoreError::Corrupt(format!("read blob {sha}: {e}")))?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != sha {
        return Err(StoreError::Corrupt(format!(
            "blob digest mismatch for {sha}: got {actual}"
        )));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| StoreError::Corrupt(format!("decode blob rows {sha}: {e}")))
}

fn join_kind_to_str(kind: JoinKind) -> &'static str {
    match kind {
        JoinKind::HarnessMarker => "harness_marker",
        JoinKind::TargetIdentity => "target_identity",
        JoinKind::TimeWindow => "time_window",
        JoinKind::Unjoined => "unjoined",
    }
}

fn join_kind_from_str(s: &str) -> Result<JoinKind, StoreError> {
    match s {
        "harness_marker" => Ok(JoinKind::HarnessMarker),
        "target_identity" => Ok(JoinKind::TargetIdentity),
        "time_window" => Ok(JoinKind::TimeWindow),
        "unjoined" => Ok(JoinKind::Unjoined),
        other => Err(StoreError::Corrupt(format!("unknown join_kind '{other}'"))),
    }
}

fn retry_busy<T>(mut f: impl FnMut() -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    let deadline = Instant::now() + BUSY_TIMEOUT;
    loop {
        match f() {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::DatabaseBusy && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r,
        }
    }
}
