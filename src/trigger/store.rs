//! Durable private state & append-only audit store for deterministic triggers (MOON-344).
//!
//! Stores per-trigger cursor state, dedup cooldown timestamps, sliding-window wake counters,
//! consecutive failure counters (`state.json`, written atomically with `fsync` + `0o600`), and
//! an append-only tick audit log (`history.jsonl`). Works in every build with zero SQLite dep.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// High-level classification of one trigger tick outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TickOutcomeKind {
    SkippedSchedule,
    CheckedNoWake,
    Suppressed,
    DryRunWouldWake,
    Woken,
    ProbeFailed,
    WakeFailed,
}

/// Persisted mutable state for a single trigger across ticks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerState {
    /// Persisted JSON object handed to the Monty probe as `inputs["state"]`.
    #[serde(default = "empty_object")]
    pub cursor_state: Value,
    /// Consecutive probe errors/failures since the last successful probe run.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Last tick timestamp (Unix seconds).
    #[serde(default)]
    pub last_tick_unix: Option<i64>,
    /// Last tick outcome kind.
    #[serde(default)]
    pub last_outcome: Option<TickOutcomeKind>,
    /// Last admitted wake timestamp (Unix seconds).
    #[serde(default)]
    pub last_wake_unix: Option<i64>,
    /// `dedup_key -> last_wake_unix` for cooldown suppression.
    #[serde(default)]
    pub dedup_seen: BTreeMap<String, i64>,
    /// Recent wake timestamps (Unix seconds) for sliding rate-window enforcement.
    #[serde(default)]
    pub wake_timestamps: Vec<i64>,
    /// UTC minute bucket (`unix_timestamp / 60`) of the last scheduled tick that executed.
    /// Prevents cron triggers from double-firing within the same UTC minute unless `--force` is set.
    #[serde(default)]
    pub last_schedule_minute: Option<i64>,
    /// Consecutive wake attempts that started but did not finish successfully. Non-zero means the
    /// probe condition is still pending a retry: it drives retry backoff and keeps `cursor_state`
    /// from advancing while a retry is suppressed. Reset by a successful wake or a no-wake probe.
    #[serde(default)]
    pub consecutive_wake_failures: u32,
}

fn empty_object() -> Value {
    json!({})
}

impl Default for TriggerState {
    fn default() -> Self {
        Self {
            cursor_state: json!({}),
            consecutive_failures: 0,
            last_tick_unix: None,
            last_outcome: None,
            last_wake_unix: None,
            dedup_seen: BTreeMap::new(),
            wake_timestamps: Vec::new(),
            last_schedule_minute: None,
            consecutive_wake_failures: 0,
        }
    }
}

impl TriggerState {
    /// Prune expired dedup keys and out-of-window wake timestamps relative to `now_unix`.
    pub fn prune(&mut self, now_unix: i64, cooldown_secs: u64, rate_window_secs: u64) {
        if cooldown_secs == 0 {
            self.dedup_seen.clear();
        } else {
            let cutoff = now_unix.saturating_sub(cooldown_secs as i64);
            self.dedup_seen.retain(|_, ts| *ts > cutoff);
        }
        let window_cutoff = now_unix.saturating_sub(rate_window_secs as i64);
        self.wake_timestamps.retain(|ts| *ts > window_cutoff);
    }

    /// True if `dedup_key` woke within the last `cooldown_secs`.
    pub fn is_dedup_active(&self, dedup_key: &str, now_unix: i64, cooldown_secs: u64) -> bool {
        if cooldown_secs == 0 {
            return false;
        }
        let cutoff = now_unix.saturating_sub(cooldown_secs as i64);
        self.dedup_seen
            .get(dedup_key)
            .is_some_and(|ts| *ts > cutoff)
    }

    /// Count of wakes inside `[now_unix - rate_window_secs, now_unix]`.
    pub fn wakes_in_window(&self, now_unix: i64, rate_window_secs: u64) -> usize {
        let cutoff = now_unix.saturating_sub(rate_window_secs as i64);
        self.wake_timestamps
            .iter()
            .filter(|ts| **ts > cutoff)
            .count()
    }
}

/// One append-only audit row recorded in `history.jsonl` for every tick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TickHistoryEntry {
    pub timestamp_unix: i64,
    pub trigger: String,
    pub outcome: TickOutcomeKind,
    pub llm_called: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub probe_calls: usize,
    pub probe_invocations: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_receipts: Vec<String>,
    pub consecutive_failures: u32,
    pub failure_alert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_status: Option<String>,
    /// Workflow run ID when this tick executed a `wake.workflow` target (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_run_id: Option<String>,
    /// Terminal workflow status when this tick executed a `wake.workflow` target (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_status: Option<String>,
}

/// One dead-lettered event persisted in `dlq.jsonl` when an event-driven trigger fails
/// (`probe_failed` or `wake_failed`) or is rate-limited (`rate_limit`), so the event payload is
/// preserved rather than silently lost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadLetterEntry {
    pub timestamp_unix: i64,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_name: Option<String>,
    /// Why the event was dead-lettered (`"probe_failed"`, `"wake_failed"`, or `"rate_limit"`).
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_payload: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_payload: Option<Value>,
}

/// Exclusive advisory lock (`flock(LOCK_EX)` on Unix) serializing ticks for one trigger so
/// overlapping cron/event invocations cannot double-wake or clobber `cursor_state`.
pub struct TriggerLock {
    _file: File,
}

/// Default size at which `dlq.jsonl` is rotated to `dlq.jsonl.1` (8 MiB).
pub const DEFAULT_DLQ_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Default number of rotated dead-letter files kept (`dlq.jsonl.1` ..= `dlq.jsonl.3`).
pub const DEFAULT_DLQ_ROTATED_FILES: usize = 3;

/// Most bytes one tail read scans backwards from the end of a file (64 MiB). A read that stops
/// here sets [`JsonlTail::truncated`].
pub const MAX_TAIL_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Longest single line a tail read will parse (16 MiB). A longer line is skipped and counted.
const MAX_TAIL_LINE_BYTES: usize = 16 * 1024 * 1024;

/// The most recent records of a JSONL file, plus how many lines in the scanned window could not
/// be parsed and were skipped (a torn append after a crash or `ENOSPC`, a line that a concurrent
/// appender had not finished writing, or a line too long to parse).
#[derive(Debug, Clone)]
pub struct JsonlTail<T> {
    /// Parsed records, oldest first.
    pub entries: Vec<T>,
    /// Unparsable lines skipped while collecting `entries`.
    pub skipped: usize,
    /// True when the read stopped at [`MAX_TAIL_SCAN_BYTES`] before it had the requested number
    /// of records: older records exist that were not looked at.
    pub truncated: bool,
}

/// Serializes dead-letter rotation against appends and reads between threads of this process,
/// on every platform. Between processes the `.dlq.lock` file lock does the same on Unix.
static DLQ_GATE: RwLock<()> = RwLock::new(());

/// Held while the dead-letter files are appended to and rotated (exclusive) or read (shared).
struct DlqGuard {
    _file: File,
    _gate: DlqGate,
}

#[allow(dead_code)] // the guards are held, not read
enum DlqGate {
    Shared(RwLockReadGuard<'static, ()>),
    Exclusive(RwLockWriteGuard<'static, ()>),
}

/// File-backed state & audit store for one trigger.
#[derive(Debug, Clone)]
pub struct TriggerStore {
    dir: PathBuf,
    dlq_max_bytes: u64,
    dlq_rotated_files: usize,
}

impl TriggerStore {
    /// Open (creating if absent, with private `0o700` permissions on Unix) a trigger state directory.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create trigger state dir '{}': {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            dir,
            dlq_max_bytes: DEFAULT_DLQ_MAX_BYTES,
            dlq_rotated_files: DEFAULT_DLQ_ROTATED_FILES,
        })
    }

    /// Override the dead-letter rotation policy: `dlq.jsonl` is rotated before an append that
    /// would take it past `max_bytes`, and `rotated_files` older files are kept (`0` discards the
    /// full file instead of keeping it).
    pub fn with_dlq_rotation(mut self, max_bytes: u64, rotated_files: usize) -> Self {
        self.dlq_max_bytes = max_bytes.max(1);
        self.dlq_rotated_files = rotated_files;
        self
    }

    /// Default per-user state directory: `$XDG_STATE_HOME/bee/triggers/<name>` or
    /// `$HOME/.local/state/bee/triggers/<name>`.
    pub fn default_dir(trigger_name: &str) -> Result<PathBuf, String> {
        let base = std::env::var_os("XDG_STATE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("state"))
            })
            .ok_or_else(|| "cannot determine trigger state directory (neither XDG_STATE_HOME nor HOME is set); pass --state-dir".to_string())?;
        Ok(base.join("bee").join("triggers").join(trigger_name))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    fn history_path(&self) -> PathBuf {
        self.dir.join("history.jsonl")
    }

    fn dlq_path(&self) -> PathBuf {
        self.dir.join("dlq.jsonl")
    }

    fn rotated_dlq_path(&self, generation: usize) -> PathBuf {
        self.dir.join(format!("dlq.jsonl.{generation}"))
    }

    fn lock_path(&self) -> PathBuf {
        self.dir.join(".trigger.lock")
    }

    fn dlq_lock_path(&self) -> PathBuf {
        self.dir.join(".dlq.lock")
    }

    /// Lock the dead-letter files: exclusive for an append (which may rotate), shared for a read
    /// that spans `dlq.jsonl` and its rotated generations. Unlike [`Self::lock`] this is held only
    /// for the file operations themselves, so a reader never waits for a running tick. It is
    /// always taken after the trigger lock, never before it.
    fn lock_dlq(&self, exclusive: bool) -> Result<DlqGuard, String> {
        let gate = if exclusive {
            DlqGate::Exclusive(DLQ_GATE.write().unwrap_or_else(|e| e.into_inner()))
        } else {
            DlqGate::Shared(DLQ_GATE.read().unwrap_or_else(|e| e.into_inner()))
        };
        let file = open_and_flock(&self.dlq_lock_path(), exclusive, "trigger dlq lock")?;
        Ok(DlqGuard {
            _file: file,
            _gate: gate,
        })
    }

    /// Acquire an exclusive advisory lock (`flock(LOCK_EX)` on Unix) on this trigger's state dir.
    /// Released automatically when the returned [`TriggerLock`] is dropped.
    pub fn lock(&self) -> Result<TriggerLock, String> {
        let file = open_and_flock(&self.lock_path(), true, "trigger state lock")?;
        Ok(TriggerLock { _file: file })
    }

    /// Load current persisted state, or [`TriggerState::default`] if this trigger has never ticked.
    pub fn load_state(&self) -> Result<TriggerState, String> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(TriggerState::default());
        }
        let bytes = fs::read(&path)
            .map_err(|e| format!("cannot read trigger state '{}': {e}", path.display()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("corrupt trigger state '{}': {e}", path.display()))
    }

    /// Atomically persist `state` via temp file + `sync_all` + `rename` (`0o600` on Unix).
    pub fn save_state(&self, state: &TriggerState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("cannot serialize trigger state: {e}"))?;
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!("state.json.tmp.{}.{seq}", std::process::id()));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create temp state '{}': {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(&bytes)
            .map_err(|e| format!("cannot write temp state '{}': {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("cannot sync temp state '{}': {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, self.state_path()).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot commit trigger state: {e}")
        })
    }

    /// Append one tick audit entry to `history.jsonl` (`0o600` + `sync_data`).
    pub fn append_history(&self, entry: &TickHistoryEntry) -> Result<(), String> {
        append_jsonl(&self.history_path(), entry, "trigger history")
    }

    /// Read the most recent `limit` audit entries from `history.jsonl` (newest last) using a
    /// bounded backwards tail scan so large history logs do not allocate unbounded memory.
    /// Unparsable lines are skipped; use [`Self::recent_history_tail`] to learn how many.
    pub fn recent_history(&self, limit: usize) -> Result<Vec<TickHistoryEntry>, String> {
        self.recent_history_tail(limit).map(|tail| tail.entries)
    }

    /// Like [`Self::recent_history`], also reporting how many unparsable lines were skipped.
    pub fn recent_history_tail(&self, limit: usize) -> Result<JsonlTail<TickHistoryEntry>, String> {
        read_jsonl_tail(&self.history_path(), limit, "trigger history")
    }

    /// Append one dead-lettered event entry to `dlq.jsonl` (`0o600` + `sync_data`), rotating the
    /// file first when the append would take it past the size limit. The rotation and the append
    /// happen under the dead-letter lock, so this is safe to call with or without the trigger
    /// lock held and from several writers at once.
    pub fn append_dlq(&self, entry: &DeadLetterEntry) -> Result<(), String> {
        let line = serialize_jsonl_line(entry, "trigger dlq")?;
        let _guard = self.lock_dlq(true)?;
        self.rotate_dlq_if_needed(line.len() as u64)?;
        append_line(&self.dlq_path(), &line, "trigger dlq")
    }

    /// Read the most recent `limit` dead-letter entries (newest last), continuing into rotated
    /// files when `dlq.jsonl` holds fewer. Unparsable lines are skipped; use
    /// [`Self::recent_dlq_tail`] to learn how many.
    pub fn recent_dlq(&self, limit: usize) -> Result<Vec<DeadLetterEntry>, String> {
        self.recent_dlq_tail(limit).map(|tail| tail.entries)
    }

    /// Like [`Self::recent_dlq`], also reporting how many unparsable lines were skipped and
    /// whether the scan bound was hit.
    ///
    /// The read holds the dead-letter lock in shared mode, so it sees the files between two
    /// rotations, never part-way through one. It also does not depend on that lock (which is a
    /// thread-level lock only off Unix, and unknown to an older writer): every generation is
    /// opened before any is read, a generation that is absent is passed over instead of ending
    /// the read, and a file reached under two names is read once.
    pub fn recent_dlq_tail(&self, limit: usize) -> Result<JsonlTail<DeadLetterEntry>, String> {
        let mut tail = JsonlTail {
            entries: Vec::new(),
            skipped: 0,
            truncated: false,
        };
        if limit == 0 {
            return Ok(tail);
        }
        let _guard = self.lock_dlq(false)?;

        // Newest first: `dlq.jsonl`, then `.1`, `.2`, ...
        let paths = std::iter::once(self.dlq_path()).chain(
            (1..=self.dlq_rotated_files).map(|generation| self.rotated_dlq_path(generation)),
        );
        let mut files: Vec<(PathBuf, File)> = Vec::new();
        let mut identities: Vec<FileIdentity> = Vec::new();
        for path in paths {
            let Some(file) = open_if_present(&path, "trigger dlq")? else {
                continue;
            };
            let identity = file_identity(&file);
            if identity.is_some() {
                if identities.contains(&identity) {
                    continue;
                }
                identities.push(identity);
            }
            files.push((path, file));
        }

        // Each scan gets what is left of the byte budget, so the bound covers the whole call.
        let mut scan_budget = MAX_TAIL_SCAN_BYTES;
        for (path, mut file) in files {
            if tail.entries.len() >= limit {
                break;
            }
            if scan_budget == 0 {
                tail.truncated = true;
                break;
            }
            let wanted = limit - tail.entries.len();
            let (older, scanned): (JsonlTail<DeadLetterEntry>, u64) =
                read_jsonl_tail_from(&mut file, &path, wanted, "trigger dlq", scan_budget)?;
            scan_budget = scan_budget.saturating_sub(scanned);
            tail.skipped = tail.skipped.saturating_add(older.skipped);
            tail.truncated |= older.truncated;
            let mut entries = older.entries;
            entries.append(&mut tail.entries);
            tail.entries = entries;
            if tail.truncated {
                // Records between the scan bound and the start of this file were not read, so
                // anything from an older file would leave a gap.
                break;
            }
        }
        Ok(tail)
    }

    /// Rotate `dlq.jsonl` when appending `incoming_bytes` would take it past the size limit:
    /// `dlq.jsonl` becomes `dlq.jsonl.1`, each older file moves up one, and the file past the
    /// retention count is deleted. Called under the exclusive dead-letter lock, where the size is
    /// read. A file that has gone by the time it is renamed (another writer that does not share
    /// the lock got there first) is not an error.
    fn rotate_dlq_if_needed(&self, incoming_bytes: u64) -> Result<(), String> {
        let path = self.dlq_path();
        let current_len = match fs::metadata(&path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("cannot stat trigger dlq '{}': {e}", path.display())),
        };
        // An empty file is never rotated, so one oversized entry still lands somewhere.
        if current_len == 0 || current_len.saturating_add(incoming_bytes) <= self.dlq_max_bytes {
            return Ok(());
        }
        if self.dlq_rotated_files == 0 {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!(
                    "cannot discard full trigger dlq '{}': {e}",
                    path.display()
                )),
                _ => Ok(()),
            };
        }
        // Oldest first, so a crash part-way leaves a gap in the numbering (which readers pass
        // over and the next rotation closes) and never overwrites a file that is still wanted.
        for generation in (1..self.dlq_rotated_files).rev() {
            rename_if_present(
                &self.rotated_dlq_path(generation),
                &self.rotated_dlq_path(generation + 1),
            )?;
        }
        rename_if_present(&path, &self.rotated_dlq_path(1))
    }
}

/// Rename `from` to `to`, treating a `from` that does not exist as already done.
fn rename_if_present(from: &Path, to: &Path) -> Result<(), String> {
    match fs::rename(from, to) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!(
            "cannot rotate trigger dlq '{}': {e}",
            from.display()
        )),
        _ => Ok(()),
    }
}

/// Open (creating if absent) a lock file and take an advisory `flock` on it: exclusive or
/// shared. Off Unix the file is opened but not locked.
fn open_and_flock(path: &Path, exclusive: bool, label: &str) -> Result<File, String> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("cannot open {label} '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        let operation = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        loop {
            // SAFETY: `file` is open for the duration of the loop and `operation` is `LOCK_EX` or `LOCK_SH`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), operation) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("cannot lock {label} '{}': {err}", path.display()));
        }
    }
    #[cfg(not(unix))]
    let _ = exclusive;
    Ok(file)
}

/// Open `path` for reading; `None` when it does not exist.
fn open_if_present(path: &Path, label: &str) -> Result<Option<File>, String> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {label} '{}': {e}", path.display())),
    }
}

/// What tells two open files apart: device and inode on Unix, nothing elsewhere (`None` never
/// matches, so every file is read).
type FileIdentity = Option<(u64, u64)>;

fn file_identity(file: &File) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        None
    }
}

const TAIL_CHUNK_BYTES: usize = 64 * 1024;

fn serialize_jsonl_line<T: Serialize>(entry: &T, label: &str) -> Result<String, String> {
    let mut line =
        serde_json::to_string(entry).map_err(|e| format!("cannot serialize {label} entry: {e}"))?;
    line.push('\n');
    Ok(line)
}

fn append_jsonl<T: Serialize>(path: &Path, entry: &T, label: &str) -> Result<(), String> {
    append_line(path, &serialize_jsonl_line(entry, label)?, label)
}

/// Append one newline-terminated record. If the file does not already end in a newline (an
/// earlier append was torn by a crash or `ENOSPC`), the record starts on a fresh line so the torn
/// fragment stays a separate, skippable line instead of corrupting this record too.
fn append_line(path: &Path, line: &str, label: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("cannot open {label} '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let needs_newline = ends_without_newline(&mut file)
        .map_err(|e| format!("cannot inspect {label} '{}': {e}", path.display()))?;
    // One buffer, one write: with O_APPEND the separator and the record land together.
    let mut buf = Vec::with_capacity(line.len() + 1);
    if needs_newline {
        buf.push(b'\n');
    }
    buf.extend_from_slice(line.as_bytes());
    file.write_all(&buf)
        .map_err(|e| format!("cannot append {label}: {e}"))?;
    file.sync_data()
        .map_err(|e| format!("cannot sync {label}: {e}"))
}

fn ends_without_newline(file: &mut File) -> std::io::Result<bool> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(len - 1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

/// Read up to the last `limit` parsable JSONL records from `path` (oldest-to-newest) by scanning
/// backward in fixed chunks from EOF rather than reading the entire file into memory. Lines that
/// are not valid records are skipped and counted rather than failing the read: a torn append
/// leaves one behind, and a concurrent append can show a partial last line. A file that does not
/// exist reads as empty.
fn read_jsonl_tail<T: DeserializeOwned>(
    path: &Path,
    limit: usize,
    label: &str,
) -> Result<JsonlTail<T>, String> {
    let empty = JsonlTail {
        entries: Vec::new(),
        skipped: 0,
        truncated: false,
    };
    if limit == 0 {
        return Ok(empty);
    }
    let Some(mut file) = open_if_present(path, label)? else {
        return Ok(empty);
    };
    read_jsonl_tail_from(&mut file, path, limit, label, MAX_TAIL_SCAN_BYTES).map(|(tail, _)| tail)
}

/// Lines of a file collected newest first while it is scanned backwards.
struct TailLines<T> {
    limit: usize,
    /// Parsed records, newest first.
    entries: Vec<T>,
    skipped: usize,
}

impl<T: DeserializeOwned> TailLines<T> {
    fn is_full(&self) -> bool {
        self.entries.len() >= self.limit
    }

    /// Take one complete line. Blank lines are ignored; a line is counted as skipped only while
    /// records are still wanted, so damage older than the requested window is not reported.
    fn take(&mut self, line: &[u8]) {
        if self.is_full() || line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        match serde_json::from_slice::<T>(line) {
            Ok(entry) => self.entries.push(entry),
            Err(_) => self.skipped = self.skipped.saturating_add(1),
        }
    }

    fn skip_oversized(&mut self) {
        if !self.is_full() {
            self.skipped = self.skipped.saturating_add(1);
        }
    }
}

/// The end of a line whose start has not been reached yet, held as the chunks it was read in
/// (latest part of the line first) so a long line is assembled once, not once per chunk.
#[derive(Default)]
struct LineTail {
    pieces: Vec<Vec<u8>>,
    len: usize,
    /// The line passed [`MAX_TAIL_LINE_BYTES`]; its bytes were dropped.
    oversized: bool,
}

impl LineTail {
    /// Add `earlier`, the bytes that come directly before what is held.
    fn prepend(&mut self, earlier: &[u8]) {
        if earlier.is_empty() || self.oversized {
            return;
        }
        self.len = self.len.saturating_add(earlier.len());
        if self.len > MAX_TAIL_LINE_BYTES {
            self.oversized = true;
            self.pieces = Vec::new();
        } else {
            self.pieces.push(earlier.to_vec());
        }
    }

    /// The line is complete with `start` as its first bytes: hand it to `lines` and reset.
    fn finish<T: DeserializeOwned>(&mut self, start: &[u8], lines: &mut TailLines<T>) {
        let held = std::mem::take(self);
        if held.oversized || held.len.saturating_add(start.len()) > MAX_TAIL_LINE_BYTES {
            lines.skip_oversized();
        } else if held.pieces.is_empty() {
            lines.take(start);
        } else {
            let mut line = Vec::with_capacity(held.len + start.len());
            line.extend_from_slice(start);
            for piece in held.pieces.iter().rev() {
                line.extend_from_slice(piece);
            }
            lines.take(&line);
        }
    }
}

/// [`read_jsonl_tail`] over an open file, scanning at most `max_scan_bytes`. Also returns the
/// number of bytes scanned.
///
/// The scan goes back until `limit` records have parsed or the start of the file is reached, so
/// unparsable and blank lines do not shorten the result. One chunk and the line being assembled
/// are held at a time.
fn read_jsonl_tail_from<T: DeserializeOwned>(
    file: &mut File,
    path: &Path,
    limit: usize,
    label: &str,
    max_scan_bytes: u64,
) -> Result<(JsonlTail<T>, u64), String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("cannot stat {label} '{}': {e}", path.display()))?
        .len();
    let mut lines = TailLines {
        limit,
        entries: Vec::new(),
        skipped: 0,
    };
    let mut pending = LineTail::default();
    let mut pos = file_len;
    let mut scanned: u64 = 0;
    let mut truncated = false;
    let mut chunk = Vec::new();

    while pos > 0 && !lines.is_full() {
        let budget = max_scan_bytes.saturating_sub(scanned);
        if budget == 0 {
            truncated = true;
            break;
        }
        // At most `TAIL_CHUNK_BYTES`, so the value fits `usize` on every target.
        let to_read = pos.min(TAIL_CHUNK_BYTES as u64).min(budget);
        pos -= to_read;
        scanned = scanned.saturating_add(to_read);
        chunk.resize(to_read as usize, 0);
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| format!("cannot seek {label} '{}': {e}", path.display()))?;
        file.read_exact(&mut chunk)
            .map_err(|e| format!("cannot read {label} '{}': {e}", path.display()))?;

        // Newest line first. Every segment but the first starts right after a newline, so it is
        // the start of a line; the first one is too only at the start of the file.
        let mut segments = chunk.rsplit(|&b| b == b'\n').peekable();
        while let Some(segment) = segments.next() {
            if segments.peek().is_some() || pos == 0 {
                pending.finish(segment, &mut lines);
            } else {
                pending.prepend(segment);
            }
        }
    }

    let mut entries = lines.entries;
    entries.reverse();
    Ok((
        JsonlTail {
            entries,
            skipped: lines.skipped,
            truncated,
        },
        scanned,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_history_tail_reads_bounded_window_across_large_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        // Write > 128 KiB of history (> 2 tail chunks) to exercise backwards chunking & partial-line trimming.
        let pad = "x".repeat(400);
        for i in 0..400 {
            store
                .append_history(&TickHistoryEntry {
                    timestamp_unix: 1_700_000_000 + i,
                    trigger: "tail-test".into(),
                    outcome: TickOutcomeKind::CheckedNoWake,
                    llm_called: false,
                    reason: Some(format!("entry-{i}-{pad}")),
                    dedup_key: None,
                    suppressed_by: None,
                    error: None,
                    probe_calls: 0,
                    probe_invocations: 1,
                    probe_receipts: vec![],
                    consecutive_failures: 0,
                    failure_alert: false,
                    wake_status: None,
                    workflow_run_id: None,
                    workflow_status: None,
                })
                .unwrap();
        }
        let recent = store.recent_history(5).unwrap();
        assert_eq!(recent.len(), 5);
        assert_eq!(recent[0].timestamp_unix, 1_700_000_395);
        assert_eq!(recent[4].timestamp_unix, 1_700_000_399);
        assert!(recent[4]
            .reason
            .as_deref()
            .unwrap()
            .starts_with("entry-399-"));
    }

    #[test]
    fn dlq_append_and_recent_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        assert!(store.recent_dlq(10).unwrap().is_empty());

        for i in 0..3 {
            store
                .append_dlq(&DeadLetterEntry {
                    timestamp_unix: 100 + i,
                    trigger: "evt-trig".into(),
                    event_name: Some("github.release".into()),
                    reason: "wake_failed".into(),
                    error: Some(format!("err-{i}")),
                    dedup_key: Some(format!("k-{i}")),
                    event_payload: Some(json!({"seq": i})),
                    probe_payload: Some(json!({"tag": format!("v{i}")})),
                })
                .unwrap();
        }
        let entries = store.recent_dlq(2).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].timestamp_unix, 101);
        assert_eq!(entries[1].timestamp_unix, 102);
        assert_eq!(entries[1].event_payload, Some(json!({"seq": 2})));
    }

    fn dlq_entry(seq: i64, pad: usize) -> DeadLetterEntry {
        DeadLetterEntry {
            timestamp_unix: seq,
            trigger: "evt-trig".into(),
            event_name: Some("github.release".into()),
            reason: "wake_failed".into(),
            error: None,
            dedup_key: None,
            event_payload: Some(json!({"seq": seq, "pad": "p".repeat(pad)})),
            probe_payload: None,
        }
    }

    #[test]
    fn append_after_torn_write_starts_a_fresh_line_and_reader_skips_the_fragment() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        store.append_dlq(&dlq_entry(1, 0)).unwrap();

        // Simulate a crash or ENOSPC part-way through `write_all`: a record prefix, no newline.
        let mut file = OpenOptions::new()
            .append(true)
            .open(store.dlq_path())
            .unwrap();
        file.write_all(br#"{"timestamp_unix":2,"trigger":"evt-tr"#)
            .unwrap();
        drop(file);

        // A reader racing that append sees the partial last line: skipped, not an error.
        let racing = store.recent_dlq_tail(10).unwrap();
        assert_eq!(racing.entries.len(), 1);
        assert_eq!(racing.skipped, 1);

        store.append_dlq(&dlq_entry(3, 0)).unwrap();

        let tail = store.recent_dlq_tail(10).unwrap();
        let seen: Vec<i64> = tail.entries.iter().map(|e| e.timestamp_unix).collect();
        assert_eq!(
            seen,
            vec![1, 3],
            "the record after the torn write is intact"
        );
        assert_eq!(tail.skipped, 1, "the torn fragment is reported");
        // The source-compatible API keeps working instead of failing on the fragment.
        assert_eq!(store.recent_dlq(10).unwrap().len(), 2);
        // A window that does not reach the fragment does not report it.
        assert_eq!(store.recent_dlq_tail(1).unwrap().skipped, 0);
    }

    #[test]
    fn history_reader_skips_unparsable_lines() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        fs::write(store.history_path(), b"not json\n\xff\xfe\n").unwrap();
        let tail = store.recent_history_tail(10).unwrap();
        assert!(tail.entries.is_empty());
        assert_eq!(tail.skipped, 2);
        assert!(store.recent_history(10).unwrap().is_empty());
    }

    #[test]
    fn dlq_rotates_at_size_limit_and_keeps_a_bounded_number_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let line_len = serialize_jsonl_line(&dlq_entry(0, 200), "t").unwrap().len() as u64;
        // Room for exactly two entries per file, two rotated files kept.
        let store = TriggerStore::open(dir.path())
            .unwrap()
            .with_dlq_rotation(line_len * 2, 2);

        for seq in 0..2 {
            store.append_dlq(&dlq_entry(seq, 200)).unwrap();
        }
        assert!(
            !store.rotated_dlq_path(1).exists(),
            "at the limit, not past it"
        );
        store.append_dlq(&dlq_entry(2, 200)).unwrap();
        assert!(
            store.rotated_dlq_path(1).exists(),
            "rotated at the size limit"
        );
        assert_eq!(fs::metadata(store.dlq_path()).unwrap().len(), line_len);

        for seq in 3..10 {
            store.append_dlq(&dlq_entry(seq, 200)).unwrap();
        }
        assert!(store.rotated_dlq_path(2).exists());
        assert!(!store.rotated_dlq_path(3).exists(), "retention is bounded");
        for path in [
            store.dlq_path(),
            store.rotated_dlq_path(1),
            store.rotated_dlq_path(2),
        ] {
            assert!(fs::metadata(path).unwrap().len() <= line_len * 2);
        }

        // Reads continue into rotated files, oldest first; entries 0..4 were rotated out.
        let seen: Vec<i64> = store
            .recent_dlq(100)
            .unwrap()
            .iter()
            .map(|e| e.timestamp_unix)
            .collect();
        assert_eq!(seen, vec![4, 5, 6, 7, 8, 9]);
        let last_three: Vec<i64> = store
            .recent_dlq(3)
            .unwrap()
            .iter()
            .map(|e| e.timestamp_unix)
            .collect();
        assert_eq!(last_three, vec![7, 8, 9]);

        // The on-disk format of an entry is unchanged: one JSON object per line.
        let raw = fs::read_to_string(store.rotated_dlq_path(1)).unwrap();
        for line in raw.lines() {
            serde_json::from_str::<DeadLetterEntry>(line).unwrap();
        }
    }

    fn seqs(entries: &[DeadLetterEntry]) -> Vec<i64> {
        entries.iter().map(|e| e.timestamp_unix).collect()
    }

    /// Append raw bytes to the live dead-letter file, as a torn or foreign write would.
    fn append_raw(store: &TriggerStore, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(store.dlq_path())
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    #[test]
    fn tail_reads_past_unparsable_lines_until_the_limit_is_met() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        // An older rotated generation that must not be reached.
        fs::write(
            store.rotated_dlq_path(1),
            serialize_jsonl_line(&dlq_entry(1, 0), "t").unwrap(),
        )
        .unwrap();
        // More than two tail chunks of valid entries, then a last chunk in which four valid
        // lines are mixed with three torn ones and a blank one.
        for seq in 100..400 {
            store.append_dlq(&dlq_entry(seq, 400)).unwrap();
        }
        for seq in 400..404 {
            append_raw(&store, b"{\"timestamp_unix\":9,\"trig\n");
            if seq == 402 {
                append_raw(&store, b"\n");
            }
            store.append_dlq(&dlq_entry(seq, 0)).unwrap();
        }
        // Three torn lines were written above (one per entry but the last append heals its own).
        let tail = store.recent_dlq_tail(5).unwrap();
        assert_eq!(seqs(&tail.entries), vec![399, 400, 401, 402, 403]);
        assert_eq!(tail.skipped, 4);
        assert!(!tail.truncated);

        // The whole file, however large the limit.
        let all = store.recent_dlq_tail(usize::MAX).unwrap();
        assert_eq!(all.entries.len(), 305);
        assert_eq!(all.entries[0].timestamp_unix, 1);
        assert_eq!(all.skipped, 4);
    }

    #[test]
    fn tail_scan_is_bounded_and_reports_when_the_bound_was_hit() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        // Two-digit sequence numbers, so every line has the same length.
        for seq in 10..60 {
            store.append_dlq(&dlq_entry(seq, 100)).unwrap();
        }
        let line_len = serialize_jsonl_line(&dlq_entry(10, 100), "t")
            .unwrap()
            .len() as u64;
        let path = store.dlq_path();
        let read = |limit: usize, max_scan: u64| {
            let mut file = File::open(&path).unwrap();
            read_jsonl_tail_from::<DeadLetterEntry>(&mut file, &path, limit, "t", max_scan).unwrap()
        };

        // Room to scan ten whole lines: ten records, the bound reported, nothing counted as
        // skipped for the line the bound cut through.
        let (tail, scanned) = read(40, line_len * 10 + 5);
        assert_eq!(seqs(&tail.entries), (50..60).collect::<Vec<_>>());
        assert!(tail.truncated);
        assert_eq!(tail.skipped, 0);
        assert_eq!(scanned, line_len * 10 + 5);

        // A limit met inside the bound is not truncated.
        let (tail, _) = read(3, line_len * 10 + 5);
        assert_eq!(seqs(&tail.entries), vec![57, 58, 59]);
        assert!(!tail.truncated);

        // The bound reaching the start of the file is not truncated either.
        let (tail, scanned) = read(100, u64::MAX);
        assert_eq!(tail.entries.len(), 50);
        assert!(!tail.truncated);
        assert_eq!(scanned, line_len * 50);
    }

    #[test]
    fn dlq_read_passes_over_a_missing_generation() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        let line = |seq| serialize_jsonl_line(&dlq_entry(seq, 0), "t").unwrap();
        // The state a crash between two renames of one rotation leaves: `.1` already moved to
        // `.2`, `dlq.jsonl` not yet moved to `.1`.
        fs::write(store.rotated_dlq_path(3), line(1)).unwrap();
        fs::write(store.rotated_dlq_path(2), line(2)).unwrap();
        fs::write(store.dlq_path(), line(3)).unwrap();
        assert_eq!(seqs(&store.recent_dlq(10).unwrap()), vec![1, 2, 3]);

        // No live file at all (rotated away, nothing appended since).
        fs::remove_file(store.dlq_path()).unwrap();
        assert_eq!(seqs(&store.recent_dlq(10).unwrap()), vec![1, 2]);

        // The next rotation closes the gap without losing a generation.
        let store = store.with_dlq_rotation(1, 4);
        store.append_dlq(&dlq_entry(4, 0)).unwrap();
        store.append_dlq(&dlq_entry(5, 0)).unwrap();
        assert_eq!(seqs(&store.recent_dlq(10).unwrap()), vec![1, 2, 4, 5]);
        assert!(store.rotated_dlq_path(1).exists());
    }

    #[cfg(unix)]
    #[test]
    fn dlq_read_returns_a_file_reached_under_two_names_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path()).unwrap();
        for seq in 0..3 {
            store.append_dlq(&dlq_entry(seq, 0)).unwrap();
        }
        // What a reader sees when a rotation moves `dlq.jsonl` to `dlq.jsonl.1` between its
        // two opens: one file, under both names.
        fs::hard_link(store.dlq_path(), store.rotated_dlq_path(1)).unwrap();
        assert_eq!(seqs(&store.recent_dlq(10).unwrap()), vec![0, 1, 2]);
    }

    #[test]
    fn rotation_tolerates_files_another_writer_already_moved() {
        let dir = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(dir.path())
            .unwrap()
            .with_dlq_rotation(1, 0);
        // Nothing to rotate, with and without retention.
        store.rotate_dlq_if_needed(10).unwrap();
        rename_if_present(&store.dlq_path(), &store.rotated_dlq_path(1)).unwrap();
        assert!(!store.rotated_dlq_path(1).exists());
        // Retention 0 discards the full file; the entry still lands.
        store.append_dlq(&dlq_entry(1, 0)).unwrap();
        store.append_dlq(&dlq_entry(2, 0)).unwrap();
        assert_eq!(seqs(&store.recent_dlq(10).unwrap()), vec![2]);
    }

    #[test]
    fn readers_see_each_entry_once_and_in_order_while_writers_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let line_len = serialize_jsonl_line(&dlq_entry(100, 40), "t")
            .unwrap()
            .len() as u64;
        // Three entries per file and room for every generation, so nothing is ever deleted and
        // a correct read is exactly `0..n` for some `n`.
        let store = TriggerStore::open(dir.path())
            .unwrap()
            .with_dlq_rotation(line_len * 3, 200);
        const ENTRIES: i64 = 240;

        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                // Two stores on the same directory, as two processes would have.
                let other = store.clone();
                for seq in 0..ENTRIES {
                    let target = if seq % 2 == 0 { &store } else { &other };
                    target.append_dlq(&dlq_entry(100 + seq, 40)).unwrap();
                }
                done.store(true, Ordering::SeqCst);
            });
            let mut reads = 0u32;
            loop {
                let finished = done.load(Ordering::SeqCst);
                let seen = seqs(&store.recent_dlq(usize::MAX).unwrap());
                let expected: Vec<i64> = (100..100 + seen.len() as i64).collect();
                assert_eq!(
                    seen, expected,
                    "read {reads} saw a gap, a repeat or disorder"
                );
                reads += 1;
                if finished {
                    assert_eq!(seen.len() as i64, ENTRIES);
                    break;
                }
            }
            writer.join().unwrap();
        });
    }
}
