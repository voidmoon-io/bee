//! The filesystem supplies a private directory and an advisory tick lease.
//! The orchestration journal owns all persisted trigger data.
use crate::{dirfd, workflow::WorkflowStore};
use bee_orchestrator::journal::{
    triggers::{DeliveryReceipt, Recorded, Tail, TickLockInfo, WorkflowHandoff},
    Journal,
};
pub use bee_orchestrator::{
    journal::triggers::{DeadLetterEntry, TickHistoryEntry},
    trigger::{TickOutcomeKind, TriggerState},
};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

#[derive(Debug)]
pub struct TriggerLock(File);
impl Drop for TriggerLock {
    fn drop(&mut self) {
        dirfd::flock_unlock(&self.0);
    }
}

#[derive(Clone)]
pub struct TriggerStore {
    workflows: WorkflowStore,
    delivery: Option<String>,
    journal: Arc<Mutex<Journal>>,
}
impl std::fmt::Debug for TriggerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TriggerStore")
            .field("dir", &self.dir())
            .finish_non_exhaustive()
    }
}

fn lock_file(dir: &File) -> io::Result<File> {
    let file = dirfd::openat(
        dir,
        c".trigger.lock",
        libc::O_RDWR | libc::O_CREAT | libc::O_NONBLOCK,
        0o600,
    )?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != dir.metadata()?.uid() {
        return Err(io::Error::other("unsafe trigger lock"));
    }
    Ok(file)
}

impl TriggerStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let root = dirfd::ensure_dir_path(path, 0o700).map_err(|e| e.to_string())?;
        // Serialize first open without keeping a database transaction across a probe.
        dirfd::flock_exclusive(&root).map_err(|e| e.to_string())?;
        let migrated = WorkflowStore::trigger_marker(&root).map_err(|e| e.to_string())?;
        // Open a separate descriptor so the bootstrap lock is released on return.
        let dir = dirfd::open_dir(&root, c".").map_err(|e| e.to_string())?;
        let workflows = WorkflowStore::for_trigger(path.to_owned(), dir);
        let mut journal = workflows
            .trigger_journal(!migrated)
            .map_err(|e| e.to_string())?;
        if !journal.trigger_initialized().map_err(|e| e.to_string())? {
            if migrated {
                return Err("missing trigger state in existing journal".into());
            }
            migrate(path, &root, &mut journal)?;
        }
        if !migrated {
            dirfd::write_file_atomic(&root, c".trigger-journal", b"1", 0o600)
                .map_err(|e| e.to_string())?;
        }
        journal.trigger_state().map_err(|e| e.to_string())?;
        journal
            .install_target_receipts()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            delivery: None,
            workflows,
            journal: Arc::new(Mutex::new(journal)),
        })
    }

    pub(super) fn for_delivery(&self, token: String) -> Self {
        Self {
            delivery: Some(token),
            ..self.clone()
        }
    }
    pub(super) fn delivery_receipt(&self, token: &str) -> Result<Option<DeliveryReceipt>, String> {
        self.db()?
            .delivery_receipt(token)
            .map_err(|e| e.to_string())
    }
    pub(super) fn forget_delivery(&self, token: &str) -> Result<(), String> {
        self.db()?.forget_delivery(token).map_err(|e| e.to_string())
    }
    pub fn workflows(&self) -> &WorkflowStore {
        &self.workflows
    }
    pub fn dir(&self) -> &Path {
        self.workflows.root()
    }
    pub fn default_dir(trigger_name: &str) -> Result<PathBuf, String> {
        let base = bee_userspace::os::paths::Root::State
            .current()
            .ok_or("cannot determine trigger state directory; pass --state-dir")?;
        Ok(base.join("triggers").join(trigger_name))
    }
    fn db(&self) -> Result<MutexGuard<'_, Journal>, String> {
        self.journal
            .lock()
            .map_err(|_| "trigger journal poisoned".into())
    }
    pub(super) fn acquire(&self, wait: bool) -> io::Result<Option<TriggerLock>> {
        let file = lock_file(self.workflows.directory())?;
        if wait {
            dirfd::flock_exclusive(&file)?;
        } else if !dirfd::try_flock_exclusive(&file)? {
            return Ok(None);
        }
        Ok(Some(TriggerLock(file)))
    }
    pub fn lock(&self) -> Result<TriggerLock, String> {
        self.acquire(true)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "trigger busy".into())
    }
    pub(crate) fn begin_tick(&self, now: i64) -> Result<Option<TriggerLock>, String> {
        let Some(lock) = self.acquire(false).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        self.db()?
            .begin_tick(std::process::id(), now)
            .map_err(|e| e.to_string())?;
        Ok(Some(lock))
    }
    pub(crate) fn has_program(&self) -> Result<bool, String> {
        self.db()?.has_program().map_err(|e| e.to_string())
    }
    pub(crate) fn owner(&self) -> Result<TickLockInfo, String> {
        self.db()?.trigger_owner().map_err(|e| e.to_string())
    }
    pub fn load_state(&self) -> Result<TriggerState, String> {
        self.db()?.trigger_state().map_err(|e| e.to_string())
    }
    pub(crate) fn fail_tick(
        &self,
        now: i64,
        entry: Option<&DeadLetterEntry>,
    ) -> Result<Option<u32>, String> {
        self.db()?
            .fail_tick(self.delivery.as_deref(), now, entry)
            .map_err(|e| e.to_string())
    }
    pub fn save_state(&self, state: &TriggerState) -> Result<(), String> {
        self.db()?.save_trigger(state).map_err(|e| e.to_string())
    }
    pub(super) fn handoff(&self) -> Result<Option<WorkflowHandoff>, String> {
        self.db()?.workflow_handoff().map_err(|e| e.to_string())
    }
    pub(crate) fn claim(
        &self,
        state: &TriggerState,
        now: i64,
        pending: Option<&DeadLetterEntry>,
        workflow: Option<&WorkflowHandoff>,
    ) -> Result<(), String> {
        self.db()?
            .claim_wake(self.delivery.as_deref(), state, now, pending, workflow)
            .map_err(|e| e.to_string())
    }
    pub(crate) fn settle(
        &self,
        state: &TriggerState,
        row: &TickHistoryEntry,
        dead: Option<&DeadLetterEntry>,
    ) -> Result<Recorded, String> {
        self.db()?
            .settle_tick(self.delivery.as_deref(), state, row, dead)
            .map_err(|e| e.to_string())
    }
    // When a new event discovers an interrupted wake, only the previous
    // wake has an outcome. The current event still needs its own receipt.
    pub(super) fn settle_interrupted(
        &self,
        state: &TriggerState,
        row: &TickHistoryEntry,
    ) -> Result<Recorded, String> {
        self.db()?
            .settle_tick(None, state, row, None)
            .map_err(|e| e.to_string())
    }
    pub fn append_history(&self, row: &TickHistoryEntry) -> Result<(), String> {
        self.db()?.trigger_history(row).map_err(|e| e.to_string())
    }
    pub fn append_dlq(&self, row: &DeadLetterEntry) -> Result<(), String> {
        self.db()?
            .dead_letter(self.delivery.as_deref(), row)
            .map_err(|e| e.to_string())
    }
    pub fn recent_history_tail(&self, n: usize) -> Result<Tail<TickHistoryEntry>, String> {
        self.db()?.recent_ticks(n).map_err(|e| e.to_string())
    }
    pub fn recent_dlq_tail(&self, n: usize) -> Result<Tail<DeadLetterEntry>, String> {
        self.db()?.recent_dead_letters(n).map_err(|e| e.to_string())
    }
}

fn import_rows<T: serde::de::DeserializeOwned>(
    root: &File,
    name: &str,
    insert: impl Fn(T) -> Result<(), bee_orchestrator::journal::Error>,
) -> Result<(), String> {
    let file = match dirfd::openat(
        root,
        &CString::new(name).map_err(|e| e.to_string())?,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(format!("unsafe {name}"));
    }
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    const LIMIT: u64 = 64 * 1024 * 1024;
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(LIMIT + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > LIMIT {
            return Err(format!("oversized row in {name}"));
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice(&line) {
            Ok(row) => insert(row).map_err(|e| e.to_string())?,
            Err(e) if e.is_eof() && !line.ends_with(b"\n") => return Ok(()),
            Err(e) => return Err(format!("cannot import {name}: {e}")),
        }
    }
}

fn migrate(path: &Path, root: &File, journal: &mut Journal) -> Result<(), String> {
    let lease = lock_file(root).map_err(|e| e.to_string())?;
    if !dirfd::try_flock_exclusive(&lease).map_err(|e| e.to_string())? {
        return Err("cannot migrate while a tick is active".into());
    }
    let owner = match dirfd::read_regular_bounded(root, c".trigger.lock", 4096) {
        Ok(bytes) if bytes.is_empty() => TickLockInfo::default(),
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid tick owner: {e}"))?
        }
        Err(e) => return Err(e.to_string()),
    };
    let state: TriggerState =
        match dirfd::read_regular_bounded(root, c"state.json", 32 * 1024 * 1024) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("invalid trigger state: {e}"))?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => TriggerState::default(),
            Err(e) => return Err(e.to_string()),
        };
    if state.controlled && !journal.has_program().map_err(|e| e.to_string())? {
        return Err("missing pinned trigger decision journal".into());
    }
    journal.initialize_trigger(&state, owner, |import| {
        import_rows(root, "history.jsonl", |row| import.history(&row))?;
        let mut generations = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            if let Some(n) = name
                .to_str()
                .and_then(|n| n.strip_prefix("dlq.jsonl."))
                .and_then(|n| n.parse::<usize>().ok())
            {
                if n > 0 && name.to_string_lossy() == format!("dlq.jsonl.{n}") {
                    generations.push(n);
                }
            }
        }
        generations.sort_unstable();
        for n in generations.into_iter().rev() {
            import_rows(root, &format!("dlq.jsonl.{n}"), |row| {
                import.dead_letter(&row)
            })?;
        }
        import_rows(root, "dlq.jsonl", |row| import.dead_letter(&row))?;
        let runs = path.join("workflow-runs");
        if runs.try_exists().map_err(|e| e.to_string())? {
            let old = WorkflowStore::open(runs.clone()).map_err(|e| e.to_string())?;
            for entry in fs::read_dir(runs).map_err(|e| e.to_string())? {
                let name = entry.map_err(|e| e.to_string())?.file_name();
                let Some(id) = name.to_str().and_then(|n| n.strip_prefix(".run-")) else {
                    continue;
                };
                if old
                    .path_for(id)
                    .map_err(|e| e.to_string())?
                    .try_exists()
                    .map_err(|e| e.to_string())?
                {
                    let source = old.stage_journal(id, false).map_err(|e| e.to_string())?;
                    import.stages(&source, id).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn letter(n: i64) -> DeadLetterEntry {
        serde_json::from_value(json!({"timestamp_unix":n,"trigger":"alarm","reason":"wake_failed","event_payload":{"seq":n}})).unwrap()
    }
    fn history() -> TickHistoryEntry {
        serde_json::from_value(json!({"timestamp_unix":5,"trigger":"alarm","outcome":TickOutcomeKind::WakeFailed,"llm_called":true,"probe_calls":0,"probe_invocations":1,"consecutive_failures":1,"failure_alert":false})).unwrap()
    }
    #[test]
    fn import_rolls_back_then_retries_once_and_preserves_interrupted_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path();
        let write = |name: &str, body: Vec<u8>| fs::write(path.join(name), body).unwrap();
        write(
            "state.json",
            br#"{"last_schedule_minute":23,"cursor_state":{"seen":true}}"#.to_vec(),
        );
        write(
            ".trigger.lock",
            br#"{"pid":123,"taken_unix":4,"wake_started_unix":5}"#.to_vec(),
        );
        write("history.jsonl", serde_json::to_vec(&history()).unwrap());
        write("dlq.jsonl.7", serde_json::to_vec(&letter(1)).unwrap());
        write("dlq.jsonl", b"bad\n".to_vec());
        assert!(TriggerStore::open(path).is_err());
        assert!(!path.join(".trigger-journal").exists());
        write(
            "dlq.jsonl",
            format!("{}\n{{", serde_json::to_string(&letter(2)).unwrap()).into_bytes(),
        );
        let store = TriggerStore::open(path).unwrap();
        assert_eq!(store.owner().unwrap().wake_started_unix, Some(5));
        drop(store);
        write("state.json", b"invalid".to_vec());
        fs::remove_file(path.join(".trigger-journal")).unwrap();
        let store = TriggerStore::open(path).unwrap();
        assert_eq!(store.load_state().unwrap().last_schedule_minute, Some(23));
        assert_eq!(
            store.load_state().unwrap().cursor_state,
            json!({"seen":true})
        );
        assert_eq!(store.recent_history_tail(10).unwrap().entries.len(), 1);
        assert_eq!(
            store
                .recent_dlq_tail(10)
                .unwrap()
                .entries
                .iter()
                .map(|e| e.timestamp_unix)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(
            store.recent_dlq_tail(1).unwrap().entries[0].timestamp_unix,
            2
        );
        assert!(store.recent_dlq_tail(0).unwrap().entries.is_empty());
    }
    #[test]
    fn invalid_state_or_lost_database_never_resets_a_cursor() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path();
        fs::write(path.join("state.json"), b"{").unwrap();
        assert!(TriggerStore::open(path).is_err());
        fs::remove_file(path.join("state.json")).unwrap();
        drop(TriggerStore::open(path).unwrap());
        fs::remove_file(path.join(".events/journal.sqlite3")).unwrap();
        assert!(TriggerStore::open(path).is_err());
    }
    #[test]
    fn failed_claim_and_settlement_leave_no_partial_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(tmp.path()).unwrap();
        let peer = TriggerStore::open(tmp.path()).unwrap();
        let _lease = store.begin_tick(3).unwrap().unwrap();
        assert!(peer.begin_tick(4).unwrap().is_none());
        let db = rusqlite::Connection::open(tmp.path().join(".events/journal.sqlite3")).unwrap();
        db.execute_batch("CREATE TRIGGER fail_claim BEFORE UPDATE OF wake ON orch_trigger BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
        let mut state = store.load_state().unwrap();
        state.wake_timestamps.push(3);
        assert!(store.claim(&state, 3, Some(&letter(3)), None).is_err());
        assert_eq!(peer.owner().unwrap().wake_started_unix, None);
        assert!(peer.load_state().unwrap().wake_timestamps.is_empty());
        db.execute_batch("DROP TRIGGER fail_claim; CREATE TRIGGER fail_dlq BEFORE INSERT ON orch_trigger_log WHEN NEW.dlq=1 BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
        store.claim(&state, 3, Some(&letter(3)), None).unwrap();
        assert!(store.claim(&state, 4, None, None).is_err());
        state.fail_wake();
        assert!(store.settle(&state, &history(), Some(&letter(3))).is_err());
        assert_eq!(peer.owner().unwrap().wake_started_unix, Some(3));
        assert_eq!(peer.load_state().unwrap().consecutive_failures, 0);
        assert!(peer.recent_history_tail(1).unwrap().entries.is_empty());
        db.execute_batch("DROP TRIGGER fail_dlq").unwrap();
        store.settle(&state, &history(), Some(&letter(3))).unwrap();
        assert_eq!(peer.owner().unwrap().wake_started_unix, None);
        assert_eq!(peer.load_state().unwrap().consecutive_failures, 1);
        assert_eq!(peer.recent_dlq_tail(2).unwrap().entries.len(), 1);
    }

    #[test]
    fn concurrent_open_and_append_share_one_history() {
        let tmp = tempfile::tempdir().unwrap();
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for n in 0..4 {
                let path = tmp.path();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let store = TriggerStore::open(path).unwrap();
                    for i in 0..8 {
                        store.append_dlq(&letter(n * 8 + i)).unwrap();
                    }
                });
            }
        });
        let store = TriggerStore::open(tmp.path()).unwrap();
        let mut seqs = store
            .recent_dlq_tail(100)
            .unwrap()
            .entries
            .into_iter()
            .map(|row| row.timestamp_unix)
            .collect::<Vec<_>>();
        seqs.sort_unstable();
        assert_eq!(seqs, (0..32).collect::<Vec<_>>());
    }

    #[test]
    fn acknowledged_abort_is_not_dead_lettered_twice() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TriggerStore::open(tmp.path()).unwrap();
        let state = store.load_state().unwrap();
        let mut event = letter(3);
        let lease = store.begin_tick(3).unwrap().unwrap();
        store.claim(&state, 3, Some(&event), None).unwrap();
        drop(lease);
        event.reason = "aborted".into();
        store.append_dlq(&event).unwrap();
        let _lease = store.begin_tick(4).unwrap().unwrap();
        let mut row = history();
        row.wake_status = Some("interrupted".into());
        store.settle(&state, &row, None).unwrap();
        assert_eq!(store.recent_dlq_tail(10).unwrap().entries.len(), 1);
    }
}
