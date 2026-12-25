//! Durable SQLite implementation of [`HoneytokenStore`].
//!
//! Stores honeytoken metadata and forensic trip events in `<dir>/honeytokens.sqlite` with WAL
//! journaling, bounded busy timeouts, and idempotent schema initialization. The database holds
//! live canary tokens, so its directory is created `0700` and its files `0600`.

use std::collections::BTreeMap;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bee_core::honeytoken::{
    HoneytokenKind, HoneytokenRecord, HoneytokenStatus, HoneytokenTrip, TripChannel,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::store::{HoneytokenFilter, HoneytokenStore};

const SCHEMA_VERSION: u32 = 1;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS honeytoken_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS honeytokens (
    id TEXT PRIMARY KEY,
    engagement_id TEXT,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    canary_token TEXT NOT NULL UNIQUE,
    match_needle TEXT NOT NULL,
    deployed_path TEXT,
    file_sha256 TEXT,
    callback_url TEXT,
    dns_hostname TEXT,
    mitre_techniques_json TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    retired_at TEXT,
    notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_honeytokens_canary ON honeytokens(canary_token);
CREATE INDEX IF NOT EXISTS idx_honeytokens_needle ON honeytokens(match_needle);
CREATE INDEX IF NOT EXISTS idx_honeytokens_status ON honeytokens(status);

CREATE TABLE IF NOT EXISTS honeytoken_trips (
    id TEXT PRIMARY KEY,
    honeytoken_id TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    channel TEXT NOT NULL,
    source_ip TEXT,
    user_agent TEXT,
    http_method TEXT,
    http_path TEXT,
    headers_json TEXT NOT NULL,
    siem_observation_id TEXT,
    siem_backend TEXT,
    summary TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_honeytoken_trips_token ON honeytoken_trips(honeytoken_id, detected_at DESC);
"#;

/// Restrict `path` to its owner (`0600`), creating it first when `create` is set. A missing file
/// with `create` unset, and a symlink, are left alone: a symlinked database is opened by SQLite as
/// before, and its target's mode is not this store's to change.
fn ensure_private_file(path: &Path, create: bool) -> std::io::Result<()> {
    let opened = std::fs::OpenOptions::new()
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    match opened {
        Ok(file) => file.set_permissions(std::fs::Permissions::from_mode(0o600)),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Ok(()),
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// SQLite-backed [`HoneytokenStore`].
#[derive(Clone)]
pub struct SqliteHoneytokenStore {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl SqliteHoneytokenStore {
    /// Open or create `<dir>/honeytokens.sqlite`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                format!(
                    "failed to create honeytoken store dir {}: {e}",
                    dir.display()
                )
            })?;
        let db_path = dir.join("honeytokens.sqlite");
        // Created here rather than by SQLite, so the database never exists with the umask's
        // permissions. SQLite gives its WAL and SHM files the database's mode.
        ensure_private_file(&db_path, true)
            .map_err(|e| format!("failed to create {}: {e}", db_path.display()))?;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.clone().into_os_string();
            sidecar.push(suffix);
            // Left behind by a store opened before this restriction; best effort.
            let _ = ensure_private_file(Path::new(&sidecar), false);
        }
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("failed to open {}: {e}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| format!("failed to configure SQLite busy_timeout: {e}"))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("failed to enable SQLite WAL: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("failed to configure SQLite synchronous: {e}"))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("failed to initialize honeytoken schema: {e}"))?;
        conn.execute(
            "INSERT OR IGNORE INTO honeytoken_meta (key, value) VALUES ('schema_version', ?1)",
            params![SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| format!("failed to persist honeytoken schema version: {e}"))?;
        Ok(Self {
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Path to the underlying SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    async fn with_conn<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, String> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn
                .lock()
                .map_err(|_| "honeytoken SQLite mutex poisoned".to_string())?;
            f(&guard)
        })
        .await
        .map_err(|e| format!("honeytoken store task failed: {e}"))?
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<HoneytokenRecord> {
    let kind_str: String = row.get(3)?;
    let mitre_json: String = row.get(11)?;
    let status_str: String = row.get(13)?;

    let kind = HoneytokenKind::from_str(&kind_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let status = HoneytokenStatus::from_str(&status_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            13,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let mitre_techniques: Vec<String> = serde_json::from_str(&mitre_json).unwrap_or_default();

    Ok(HoneytokenRecord {
        id: row.get(0)?,
        engagement_id: row.get(1)?,
        session_id: row.get(2)?,
        kind,
        label: row.get(4)?,
        canary_token: row.get(5)?,
        match_needle: row.get(6)?,
        deployed_path: row.get(7)?,
        file_sha256: row.get(8)?,
        callback_url: row.get(9)?,
        dns_hostname: row.get(10)?,
        mitre_techniques,
        rule_id: row.get(12)?,
        status,
        created_at: row.get(14)?,
        retired_at: row.get(15)?,
        notes: row.get(16)?,
    })
}

fn row_to_trip(row: &rusqlite::Row<'_>) -> rusqlite::Result<HoneytokenTrip> {
    let channel_str: String = row.get(3)?;
    let headers_json: String = row.get(8)?;
    let channel = TripChannel::from_str(&channel_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let headers: BTreeMap<String, String> = serde_json::from_str(&headers_json).unwrap_or_default();

    Ok(HoneytokenTrip {
        id: row.get(0)?,
        honeytoken_id: row.get(1)?,
        detected_at: row.get(2)?,
        channel,
        source_ip: row.get(4)?,
        user_agent: row.get(5)?,
        http_method: row.get(6)?,
        http_path: row.get(7)?,
        headers,
        siem_observation_id: row.get(9)?,
        siem_backend: row.get(10)?,
        summary: row.get(11)?,
    })
}

const SELECT_RECORD_COLS: &str = "id, engagement_id, session_id, kind, label, canary_token, \
    match_needle, deployed_path, file_sha256, callback_url, dns_hostname, \
    mitre_techniques_json, rule_id, status, created_at, retired_at, notes";

const SELECT_TRIP_COLS: &str = "id, honeytoken_id, detected_at, channel, source_ip, user_agent, \
    http_method, http_path, headers_json, siem_observation_id, siem_backend, summary";

#[async_trait]
impl HoneytokenStore for SqliteHoneytokenStore {
    async fn put(&self, record: &HoneytokenRecord) -> Result<(), String> {
        let rec = record.clone();
        self.with_conn(move |conn| {
            let mitre_json = serde_json::to_string(&rec.mitre_techniques)
                .map_err(|e| format!("serializing mitre_techniques: {e}"))?;
            conn.execute(
                "INSERT INTO honeytokens (
                    id, engagement_id, session_id, kind, label, canary_token, match_needle,
                    deployed_path, file_sha256, callback_url, dns_hostname,
                    mitre_techniques_json, rule_id, status, created_at, retired_at, notes
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(id) DO UPDATE SET
                    engagement_id = excluded.engagement_id,
                    session_id = excluded.session_id,
                    kind = excluded.kind,
                    label = excluded.label,
                    canary_token = excluded.canary_token,
                    match_needle = excluded.match_needle,
                    deployed_path = excluded.deployed_path,
                    file_sha256 = excluded.file_sha256,
                    callback_url = excluded.callback_url,
                    dns_hostname = excluded.dns_hostname,
                    mitre_techniques_json = excluded.mitre_techniques_json,
                    rule_id = excluded.rule_id,
                    status = excluded.status,
                    created_at = excluded.created_at,
                    retired_at = excluded.retired_at,
                    notes = excluded.notes",
                params![
                    rec.id,
                    rec.engagement_id,
                    rec.session_id,
                    rec.kind.as_str(),
                    rec.label,
                    rec.canary_token,
                    rec.match_needle,
                    rec.deployed_path,
                    rec.file_sha256,
                    rec.callback_url,
                    rec.dns_hostname,
                    mitre_json,
                    rec.rule_id,
                    rec.status.as_str(),
                    rec.created_at,
                    rec.retired_at,
                    rec.notes,
                ],
            )
            .map_err(|e| format!("failed to store honeytoken {}: {e}", rec.id))?;
            Ok(())
        })
        .await
    }

    async fn get(&self, id: &str) -> Result<Option<HoneytokenRecord>, String> {
        let id = id.to_string();
        self.with_conn(move |conn| {
            let sql = format!("SELECT {SELECT_RECORD_COLS} FROM honeytokens WHERE id = ?1");
            conn.query_row(&sql, params![id], row_to_record)
                .optional()
                .map_err(|e| format!("failed to read honeytoken: {e}"))
        })
        .await
    }

    async fn find_by_canary_or_needle(
        &self,
        token: &str,
    ) -> Result<Option<HoneytokenRecord>, String> {
        let token = token.to_string();
        self.with_conn(move |conn| {
            let sql = format!(
                "SELECT {SELECT_RECORD_COLS} FROM honeytokens \
                 WHERE canary_token = ?1 OR match_needle = ?1 LIMIT 1"
            );
            conn.query_row(&sql, params![token], row_to_record)
                .optional()
                .map_err(|e| format!("failed to look up honeytoken by canary: {e}"))
        })
        .await
    }

    async fn list(&self, filter: &HoneytokenFilter) -> Result<Vec<HoneytokenRecord>, String> {
        let filter = filter.clone();
        self.with_conn(move |conn| {
            let sql = format!(
                "SELECT {SELECT_RECORD_COLS} FROM honeytokens \
                 ORDER BY created_at DESC, id ASC"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| format!("failed to prepare honeytoken list query: {e}"))?;
            let rows = stmt
                .query_map([], row_to_record)
                .map_err(|e| format!("failed to query honeytokens: {e}"))?;
            let mut out = Vec::new();
            for row in rows {
                let rec = row.map_err(|e| format!("failed to decode honeytoken row: {e}"))?;
                if filter.status.is_some_and(|s| rec.status != s) {
                    continue;
                }
                if filter.kind.is_some_and(|k| rec.kind != k) {
                    continue;
                }
                if filter
                    .engagement_id
                    .as_deref()
                    .is_some_and(|e| rec.engagement_id.as_deref() != Some(e))
                {
                    continue;
                }
                if filter
                    .session_id
                    .as_deref()
                    .is_some_and(|s| rec.session_id != s)
                {
                    continue;
                }
                out.push(rec);
            }
            Ok(out)
        })
        .await
    }

    async fn count_live(&self) -> Result<u32, String> {
        self.with_conn(move |conn| {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM honeytokens WHERE status IN ('active', 'triggered')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| format!("failed to count live honeytokens: {e}"))?;
            Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
        })
        .await
    }

    async fn mark_triggered(&self, id: &str) -> Result<(), String> {
        let id = id.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "UPDATE honeytokens SET status = 'triggered' WHERE id = ?1 AND status = 'active'",
                params![id],
            )
            .map_err(|e| format!("failed to mark honeytoken triggered: {e}"))?;
            Ok(())
        })
        .await
    }

    async fn mark_retired(&self, id: &str, retired_at: &str) -> Result<(), String> {
        let id = id.to_string();
        let retired_at = retired_at.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "UPDATE honeytokens SET status = 'retired', retired_at = ?2 WHERE id = ?1",
                params![id, retired_at],
            )
            .map_err(|e| format!("failed to mark honeytoken retired: {e}"))?;
            Ok(())
        })
        .await
    }

    async fn record_trip(&self, trip: &HoneytokenTrip) -> Result<(), String> {
        let trip = trip.clone();
        self.with_conn(move |conn| {
            let headers_json = serde_json::to_string(&trip.headers)
                .map_err(|e| format!("serializing trip headers: {e}"))?;
            conn.execute(
                "INSERT OR IGNORE INTO honeytoken_trips (
                    id, honeytoken_id, detected_at, channel, source_ip, user_agent,
                    http_method, http_path, headers_json, siem_observation_id,
                    siem_backend, summary
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    trip.id,
                    trip.honeytoken_id,
                    trip.detected_at,
                    trip.channel.as_str(),
                    trip.source_ip,
                    trip.user_agent,
                    trip.http_method,
                    trip.http_path,
                    headers_json,
                    trip.siem_observation_id,
                    trip.siem_backend,
                    trip.summary,
                ],
            )
            .map_err(|e| format!("failed to store honeytoken trip {}: {e}", trip.id))?;
            Ok(())
        })
        .await
    }

    async fn list_trips(&self, honeytoken_id: Option<&str>) -> Result<Vec<HoneytokenTrip>, String> {
        let honeytoken_id = honeytoken_id.map(str::to_string);
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            if let Some(id) = honeytoken_id {
                let sql = format!(
                    "SELECT {SELECT_TRIP_COLS} FROM honeytoken_trips \
                     WHERE honeytoken_id = ?1 ORDER BY detected_at DESC, id ASC"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("failed to prepare trip query: {e}"))?;
                let rows = stmt
                    .query_map(params![id], row_to_trip)
                    .map_err(|e| format!("failed to query trips: {e}"))?;
                for row in rows {
                    out.push(row.map_err(|e| format!("failed to decode trip row: {e}"))?);
                }
            } else {
                let sql = format!(
                    "SELECT {SELECT_TRIP_COLS} FROM honeytoken_trips \
                     ORDER BY detected_at DESC, id ASC"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("failed to prepare trip query: {e}"))?;
                let rows = stmt
                    .query_map([], row_to_trip)
                    .map_err(|e| format!("failed to query trips: {e}"))?;
                for row in rows {
                    out.push(row.map_err(|e| format!("failed to decode trip row: {e}"))?);
                }
            }
            Ok(out)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// The store holds live canary tokens: nobody but its owner may read it.
    #[test]
    fn store_directory_and_database_are_created_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".bee/honeytokens");
        let store = SqliteHoneytokenStore::open(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(tmp.path().join(".bee").as_path()), 0o700);
        assert_eq!(mode(store.db_path()), 0o600);
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = store.db_path().to_path_buf().into_os_string();
            sidecar.push(suffix);
            let sidecar = PathBuf::from(sidecar);
            if sidecar.exists() {
                assert_eq!(mode(&sidecar), 0o600, "{}", sidecar.display());
            }
        }
    }

    /// A database an earlier bee created with the umask's permissions is narrowed on open.
    #[test]
    fn an_existing_world_readable_database_is_narrowed() {
        let tmp = tempfile::tempdir().unwrap();
        let db = {
            let store = SqliteHoneytokenStore::open(tmp.path()).unwrap();
            store.db_path().to_path_buf()
        };
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let store = SqliteHoneytokenStore::open(tmp.path()).unwrap();
        assert_eq!(mode(store.db_path()), 0o600);
    }

    /// A symlinked database keeps working, and its target's mode is left alone.
    #[test]
    fn a_symlinked_database_is_opened_without_changing_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tmp.path().join("elsewhere.sqlite");
        std::fs::write(&elsewhere, b"").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644)).unwrap();
        let dir = tmp.path().join("store");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("honeytokens.sqlite")).unwrap();
        SqliteHoneytokenStore::open(&dir).unwrap();
        assert_eq!(mode(&elsewhere), 0o644);
    }
}
