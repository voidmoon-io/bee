//! Wakeups on disk: one private JSON file each, under bee's state directory.
//!
//! `wakeups/<workspace>/<session>/w3.json`. Sessions of one workspace sit together so a single
//! background process can later serve them all. A session's directory also holds a lease file: the
//! process that has it locked is the one that runs the session's wakeups, so a session open in two
//! terminals never runs one twice, and a process that dies lets go of it without cleanup.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::watch::Watch;
use super::when::Schedule;
use crate::session::history::{canonical_workdir, ensure_private_dir, sessions_dir_from};

const SCHEMA_VERSION: u32 = 1;
/// Larger than any wakeup the tools can write.
const MAX_FILE_BYTES: u64 = 512 * 1024;
const LEASE_FILE: &str = "lease";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waiting for `due_at`, or for its condition.
    Active,
    /// Ran for the last time.
    Done,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wakeup {
    pub schema_version: u32,
    /// `w1`, `w2`, …: unique within its session.
    pub id: String,
    pub session_id: String,
    /// What the agent wrote to its future self.
    pub note: String,
    pub schedule: Schedule,
    /// IANA name.
    pub timezone: String,
    pub created_at: i64,
    /// When its turn is due; while it waits for a condition, when that is next checked.
    pub due_at: i64,
    /// What it waits for, when that is not a time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch: Option<Watch>,
    /// A repeating wakeup does not run after this, and a condition is not waited for any longer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    pub state: State,
    #[serde(default)]
    pub runs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired_at: Option<i64>,
}

impl Wakeup {
    pub fn new(id: String, session_id: String, note: String, schedule: Schedule) -> Wakeup {
        Wakeup {
            schema_version: SCHEMA_VERSION,
            id,
            session_id,
            note,
            schedule,
            timezone: "UTC".into(),
            created_at: 0,
            due_at: 0,
            watch: None,
            until: None,
            state: State::Active,
            runs: 0,
            last_fired_at: None,
        }
    }

    /// Whether it is still waiting for its condition, so that what is due is a check, not a turn.
    pub fn watching(&self) -> bool {
        self.watch.as_ref().is_some_and(|w| w.outcome.is_none())
    }

    pub fn number(&self) -> u32 {
        number_of(&self.id).unwrap_or(0)
    }

    pub fn tz(&self) -> jiff::tz::TimeZone {
        jiff::tz::TimeZone::get(&self.timezone).unwrap_or(jiff::tz::TimeZone::UTC)
    }
}

/// `w12` → 12. Anything else is not a wakeup id, so an id never reaches a path unchecked.
pub fn number_of(id: &str) -> Option<u32> {
    let digits = id.strip_prefix('w')?;
    let n: u32 = digits.parse().ok()?;
    (n > 0 && n.to_string() == digits).then_some(n)
}

/// The wakeups of one workspace.
#[derive(Debug, Clone)]
pub struct WakeupStore {
    dir: PathBuf,
}

/// Another session's waiting wakeups, for the notice at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub session_id: String,
    pub count: usize,
    pub overdue: usize,
}

impl WakeupStore {
    /// The store for `workdir` under `root` (`…/bee/wakeups`).
    pub fn new(root: &Path, workdir: &Path) -> WakeupStore {
        let hash = format!(
            "{:x}",
            Sha256::digest(canonical_workdir(workdir).as_bytes())
        );
        WakeupStore {
            dir: root.join(&hash[..16]),
        }
    }

    /// The store for `workdir` in bee's state directory, beside the saved sessions. `None` when there
    /// is no home directory to keep it in.
    pub fn default_location(workdir: &Path) -> Option<WakeupStore> {
        let xdg = std::env::var_os("XDG_STATE_HOME");
        let home = std::env::var_os("HOME");
        let sessions = sessions_dir_from(xdg.as_deref(), home.as_deref())?;
        Some(Self::new(&sessions.with_file_name("wakeups"), workdir))
    }

    fn session_dir(&self, session_id: &str) -> Result<PathBuf, String> {
        crate::session::history::validate_session_id(session_id).map_err(|e| e.to_string())?;
        Ok(self.dir.join(session_id))
    }

    /// Whether the session has ever had a wakeup.
    pub fn exists(&self, session_id: &str) -> bool {
        self.session_dir(session_id).is_ok_and(|d| d.is_dir())
    }

    /// Take the session's lease, making its directory if it has none: `Ok(None)` when another process holds it.
    pub fn lease(&self, session_id: &str) -> Result<Option<File>, String> {
        let dir = self.session_dir(session_id)?;
        if let Some(root) = self.dir.parent() {
            ensure_private_dir(root).map_err(|e| e.to_string())?;
        }
        ensure_private_dir(&self.dir).map_err(|e| e.to_string())?;
        ensure_private_dir(&dir).map_err(|e| e.to_string())?;
        let file = private_options()
            .create(true)
            .open(dir.join(LEASE_FILE))
            .map_err(|e| format!("open the wakeup lease: {e}"))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(format!("lock the wakeup lease: {e}")),
        }
    }

    /// Every wakeup of the session, in id order, and a line for each file that could not be read.
    pub fn load(&self, session_id: &str) -> Result<(Vec<Wakeup>, Vec<String>), String> {
        let dir = self.session_dir(session_id)?;
        let mut wakeups = Vec::new();
        let mut problems = Vec::new();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((wakeups, problems)),
            Err(e) => return Err(format!("read {}: {e}", dir.display())),
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            if number_of(id).is_none() {
                continue;
            }
            match read_wakeup(&entry.path(), id, session_id) {
                Ok(w) => wakeups.push(w),
                Err(e) => problems.push(format!("wakeup {id} could not be read: {e}")),
            }
        }
        wakeups.sort_by_key(Wakeup::number);
        Ok((wakeups, problems))
    }

    /// Write `w`, replacing its previous version atomically.
    pub fn save(&self, w: &Wakeup) -> Result<(), String> {
        let path = self.path(w)?;
        let tmp = path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(w).map_err(|e| e.to_string())?;
        let write = || -> std::io::Result<()> {
            match fs::remove_file(&tmp) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut f = private_options().create_new(true).open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)
        };
        write().map_err(|e| format!("save wakeup {}: {e}", w.id))
    }

    pub fn remove(&self, w: &Wakeup) {
        if let Ok(path) = self.path(w) {
            let _ = fs::remove_file(path);
        }
    }

    /// Other sessions of this workspace with active wakeups that no open bee process is serving.
    pub fn waiting_elsewhere(&self, session_id: &str, now: i64) -> Vec<Waiting> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(other) = entry.file_name().into_string() else {
                continue;
            };
            if other == session_id {
                continue;
            }
            let Ok((wakeups, _)) = self.load(&other) else {
                continue;
            };
            // Nobody has looked at a condition since its session closed, so it is never overdue.
            let due: Vec<bool> = wakeups
                .iter()
                .filter(|w| w.state == State::Active)
                .map(|w| !w.watching() && w.due_at <= now)
                .collect();
            // Taking the lease is the only honest test of whether someone holds it.
            if due.is_empty() || !matches!(self.lease(&other), Ok(Some(_))) {
                continue;
            }
            out.push(Waiting {
                session_id: other,
                count: due.len(),
                overdue: due.iter().filter(|overdue| **overdue).count(),
            });
        }
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    fn path(&self, w: &Wakeup) -> Result<PathBuf, String> {
        number_of(&w.id).ok_or_else(|| format!("invalid wakeup id '{}'", w.id))?;
        Ok(self
            .session_dir(&w.session_id)?
            .join(format!("{}.json", w.id)))
    }
}

fn private_options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts
}

fn read_wakeup(path: &Path, id: &str, session_id: &str) -> Result<Wakeup, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Non-blocking, so a pipe planted under the name cannot hang bee.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("the file is too large".into());
    }
    let w: Wakeup = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if w.schema_version != SCHEMA_VERSION {
        return Err(format!("unsupported schema version {}", w.schema_version));
    }
    if w.id != id || w.session_id != session_id {
        return Err("it names another wakeup".into());
    }
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, WakeupStore) {
        let tmp = tempfile::tempdir().unwrap();
        let s = WakeupStore::new(&tmp.path().join("wakeups"), tmp.path());
        (tmp, s)
    }

    fn wakeup(id: &str, session: &str, due_at: i64) -> Wakeup {
        Wakeup {
            due_at,
            ..Wakeup::new(id.into(), session.into(), "note".into(), Schedule::Once)
        }
    }

    #[test]
    fn wakeups_round_trip_privately_and_one_bad_file_hides_no_others() {
        let (_tmp, s) = store();
        let _lease = s.lease("s1").unwrap().unwrap();
        for n in [2, 10, 1] {
            s.save(&wakeup(&format!("w{n}"), "s1", n)).unwrap();
        }
        let dir = s.session_dir("s1").unwrap();
        fs::write(dir.join("w3.json"), "{").unwrap();
        fs::write(dir.join("../x.json"), "{").unwrap();
        let (all, problems) = s.load("s1").unwrap();
        let ids: Vec<&str> = all.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(ids, ["w1", "w2", "w10"]);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("w3"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(dir.join("w1.json")), 0o600);
            assert_eq!(mode(dir), 0o700);
        }
    }

    #[test]
    fn ids_and_sessions_cannot_leave_the_store() {
        let (_tmp, s) = store();
        for bad in ["../w1", "w0", "w01", "w", "w1/..", "x1", "w+1"] {
            assert_eq!(number_of(bad), None, "{bad}");
            assert!(s.save(&wakeup(bad, "s1", 0)).is_err(), "{bad}");
        }
        assert!(s.load("../elsewhere").is_err());
        assert!(s.lease("../elsewhere").is_err());
    }

    #[test]
    fn one_process_holds_a_sessions_lease_and_dropping_it_frees_it() {
        let (_tmp, s) = store();
        let held = s.lease("s1").unwrap();
        assert!(held.is_some());
        assert!(s.lease("s1").unwrap().is_none());
        assert!(s.lease("s2").unwrap().is_some());
        drop(held);
        assert!(s.lease("s1").unwrap().is_some());
    }

    #[test]
    fn only_unserved_sessions_with_active_wakeups_are_reported_waiting() {
        let (_tmp, s) = store();
        for (session, state) in [
            ("closed", State::Active),
            ("finished", State::Done),
            ("open", State::Active),
            ("mine", State::Active),
        ] {
            drop(s.lease(session).unwrap());
            let mut w = wakeup("w1", session, 10);
            w.state = state;
            s.save(&w).unwrap();
        }
        s.save(&wakeup("w2", "closed", 1000)).unwrap();
        let _open = s.lease("open").unwrap().unwrap();
        assert_eq!(
            s.waiting_elsewhere("mine", 100),
            vec![Waiting {
                session_id: "closed".into(),
                count: 2,
                overdue: 1
            }]
        );
    }
}
