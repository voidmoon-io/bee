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

/// File-backed state & audit store for one trigger.
#[derive(Debug, Clone)]
pub struct TriggerStore {
    dir: PathBuf,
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
        Ok(Self { dir })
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

    fn lock_path(&self) -> PathBuf {
        self.dir.join(".trigger.lock")
    }

    /// Acquire an exclusive advisory lock (`flock(LOCK_EX)` on Unix) on this trigger's state dir.
    /// Released automatically when the returned [`TriggerLock`] is dropped.
    pub fn lock(&self) -> Result<TriggerLock, String> {
        let path = self.lock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("cannot open trigger lock '{}': {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::io::AsRawFd;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!(
                    "cannot lock trigger state '{}': {err}",
                    path.display()
                ));
            }
        }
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
    pub fn recent_history(&self, limit: usize) -> Result<Vec<TickHistoryEntry>, String> {
        read_jsonl_tail(&self.history_path(), limit, "trigger history")
    }

    /// Append one dead-lettered event entry to `dlq.jsonl` (`0o600` + `sync_data`).
    pub fn append_dlq(&self, entry: &DeadLetterEntry) -> Result<(), String> {
        append_jsonl(&self.dlq_path(), entry, "trigger dlq")
    }

    /// Read the most recent `limit` dead-letter entries from `dlq.jsonl` (newest last).
    pub fn recent_dlq(&self, limit: usize) -> Result<Vec<DeadLetterEntry>, String> {
        read_jsonl_tail(&self.dlq_path(), limit, "trigger dlq")
    }
}

const TAIL_CHUNK_BYTES: usize = 64 * 1024;

fn append_jsonl<T: Serialize>(path: &Path, entry: &T, label: &str) -> Result<(), String> {
    let mut line =
        serde_json::to_string(entry).map_err(|e| format!("cannot serialize {label} entry: {e}"))?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("cannot open {label} '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(line.as_bytes())
        .map_err(|e| format!("cannot append {label}: {e}"))?;
    file.sync_data()
        .map_err(|e| format!("cannot sync {label}: {e}"))
}

/// Read up to the last `limit` JSONL records from `path` (oldest-to-newest) by scanning backward
/// in fixed chunks from EOF rather than reading the entire file into memory.
fn read_jsonl_tail<T: DeserializeOwned>(
    path: &Path,
    limit: usize,
    label: &str,
) -> Result<Vec<T>, String> {
    if !path.exists() || limit == 0 {
        return Ok(Vec::new());
    }
    let mut file =
        File::open(path).map_err(|e| format!("cannot read {label} '{}': {e}", path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("cannot stat {label} '{}': {e}", path.display()))?
        .len();
    if file_len == 0 {
        return Ok(Vec::new());
    }

    // Collect chunks from EOF backward until we have seen at least `limit + 1` non-empty line
    // boundaries (an extra boundary guarantees the earliest kept line is complete) or reached BOF.
    let mut pos = file_len;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut newlines_seen: usize = 0;

    while pos > 0 {
        let to_read = (pos as usize).min(TAIL_CHUNK_BYTES);
        pos -= to_read as u64;
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| format!("cannot seek {label} '{}': {e}", path.display()))?;
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)
            .map_err(|e| format!("cannot read {label} '{}': {e}", path.display()))?;
        newlines_seen += buf.iter().filter(|&&b| b == b'\n').count();
        chunks.push(buf);
        // Stop once we have strictly more than `limit` newlines (counting a possible trailing `\n`),
        // so after dropping any partial leading fragment we still have at least `limit` complete lines.
        if newlines_seen > limit + 1 {
            break;
        }
    }

    chunks.reverse();
    let total_len: usize = chunks.iter().map(Vec::len).sum();
    let mut combined = Vec::with_capacity(total_len);
    for chunk in chunks {
        combined.extend_from_slice(&chunk);
    }

    // If we stopped before byte 0, drop the leading partial line up to the first `\n`.
    let slice = if pos > 0 {
        match combined.iter().position(|&b| b == b'\n') {
            Some(idx) => &combined[idx + 1..],
            None => &combined[..],
        }
    } else {
        &combined[..]
    };

    let raw_lines: Vec<&[u8]> = slice
        .split(|&b| b == b'\n')
        .filter(|line| !line.iter().all(|b| b.is_ascii_whitespace()))
        .collect();
    let start_idx = raw_lines.len().saturating_sub(limit);
    let mut entries = Vec::with_capacity(raw_lines.len() - start_idx);
    for (idx, raw) in raw_lines[start_idx..].iter().enumerate() {
        let text = std::str::from_utf8(raw).map_err(|e| {
            format!(
                "corrupt UTF-8 in {label} tail entry {} in '{}': {e}",
                idx + 1,
                path.display()
            )
        })?;
        let entry: T = serde_json::from_str(text).map_err(|e| {
            format!(
                "corrupt {label} entry {} in '{}': {e}",
                idx + 1,
                path.display()
            )
        })?;
        entries.push(entry);
    }
    Ok(entries)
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
}
