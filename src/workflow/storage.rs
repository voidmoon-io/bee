//! Private SQLite journals and exclusive execution leases.
use super::{CheckpointError, WorkflowCheckpoint};
use crate::{dirfd, session::history::validate_session_id};
use bee_orchestrator::journal::Journal;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Clone)]
pub struct WorkflowStore {
    root: PathBuf,
    dir: Arc<File>,
    trigger: bool,
}
pub(super) struct Session {
    pub journal: Journal,
    pub(super) _lease: File,
}

fn checked(id: &str) -> Result<(), CheckpointError> {
    validate_session_id(id).map_err(|e| CheckpointError::InvalidRunId(id.into(), e.to_string()))
}
impl WorkflowStore {
    pub fn open(root: PathBuf) -> Result<Self, CheckpointError> {
        let dir = Arc::new(dirfd::ensure_dir_path(&root, 0o700)?);
        let trigger = Self::trigger_marker(&dir)?;
        Ok(Self { root, dir, trigger })
    }
    pub(crate) fn delivery_journal(root: &Path) -> Result<(Journal, File), CheckpointError> {
        let store = Self::open(root.to_owned())?;
        let dir = store.lease(c".trigger-inbox")?;
        let existing = match dirfd::read_regular_bounded(&store.dir, c".trigger-inbox-version", 64)
        {
            Ok(bytes) if bytes == b"1" => true,
            Ok(_) => return Err(io::Error::other("unknown inbox version").into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let journal = Self::database(
            &root.join(".trigger-inbox/journal.sqlite3"),
            &dir,
            true,
            !existing,
        )?;
        journal.install_deliveries(existing)?;
        if !existing {
            dirfd::write_file_atomic(&store.dir, c".trigger-inbox-version", b"1", 0o600)?;
        }
        Ok((journal, dir))
    }
    pub(crate) fn trigger_marker(dir: &File) -> io::Result<bool> {
        match dirfd::read_regular_bounded(dir, c".trigger-journal", 64) {
            Ok(bytes) if bytes == b"1" => Ok(true),
            Ok(_) => Err(io::Error::other("unknown trigger journal version")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    pub(crate) fn for_trigger(root: PathBuf, dir: File) -> Self {
        Self {
            root,
            dir: Arc::new(dir),
            trigger: true,
        }
    }
    pub(crate) fn directory(&self) -> &File {
        &self.dir
    }
    pub(crate) fn trigger_journal(&self, create: bool) -> Result<Journal, CheckpointError> {
        let dir = if create {
            let dir = dirfd::ensure_dir(&self.dir, c".events", 0o700)?;
            self.dir.sync_all()?;
            dir
        } else {
            dirfd::open_dir(&self.dir, c".events")?
        };
        Self::database(
            &self.root.join(".events/journal.sqlite3"),
            &dir,
            true,
            create,
        )
    }
    pub(crate) fn stage_journal(
        &self,
        id: &str,
        writable: bool,
    ) -> Result<Journal, CheckpointError> {
        let path = self.path_for(id)?;
        let dir = if self.trigger {
            dirfd::open_dir(&self.dir, c".events")?
        } else {
            let name = CString::new(format!(".run-{id}")).map_err(io::Error::from)?;
            dirfd::open_dir(&self.dir, &name)?
        };
        Self::database(&path, &dir, writable, false)
    }
    pub fn default_dir() -> Option<PathBuf> {
        Some(
            bee_userspace::os::paths::Root::State
                .current()?
                .join("workflows"),
        )
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn path_for(&self, id: &str) -> Result<PathBuf, CheckpointError> {
        checked(id)?;
        let name = if self.trigger {
            ".events".into()
        } else {
            format!(".run-{id}")
        };
        Ok(self.root.join(name).join("journal.sqlite3"))
    }
    pub fn load(&self, id: &str) -> Result<WorkflowCheckpoint, CheckpointError> {
        let journal = match self.stage_journal(id, false) {
            Err(CheckpointError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CheckpointError::NotFound(id.into()))
            }
            result => result?,
        };
        journal
            .stage_history(id)?
            .ok_or_else(|| CheckpointError::NotFound(id.into()))
    }

    pub(super) fn resume_trigger(
        &self,
        id: &str,
    ) -> Result<Option<super::WorkflowTriggerContext>, CheckpointError> {
        if !self.trigger {
            return Ok(None);
        }
        Ok(self
            .trigger_journal(false)?
            .workflow_handoff()?
            .filter(|h| h.run == id)
            .map(|h| serde_json::from_value(h.context))
            .transpose()?)
    }
    pub fn reconcile_stage(
        &self,
        id: &str,
        sequence: i64,
        result: Option<bee_orchestrator::journal::stages::VerifiedStage>,
    ) -> Result<(), CheckpointError> {
        self.load(id)?;
        self.acquire(id)?
            .journal
            .reconcile_stage(id, sequence, result)?;
        Ok(())
    }

    pub(super) fn acquire(&self, id: &str) -> Result<Session, CheckpointError> {
        checked(id)?;
        if self.trigger {
            return Ok(Session {
                journal: self.trigger_journal(false)?,
                _lease: self.lease(c".stage-lease")?,
            });
        }
        let name = CString::new(format!(".run-{id}")).map_err(io::Error::from)?;
        let dir = self.lease(&name)?;
        let journal = Self::database(&self.path_for(id)?, &dir, true, true)?;
        // A removed checkpoint format must never turn a resume into fresh effects.
        if !journal.has_stages(id)? {
            let old = CString::new(format!("{id}.json")).map_err(io::Error::from)?;
            match dirfd::fstatat_nofollow(&self.dir, &old) {
                Ok(_) => {
                    return Err(CheckpointError::InvalidRunId(
                        id.into(),
                        "retired JSON checkpoint exists. Use a new ID for a new run".into(),
                    ))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Session {
            journal,
            _lease: dir,
        })
    }

    fn lease(&self, name: &std::ffi::CStr) -> Result<File, CheckpointError> {
        let dir = dirfd::ensure_dir(&self.dir, name, 0o700)?;
        self.dir.sync_all()?;
        if !dirfd::try_flock_exclusive(&dir)? {
            return Err(CheckpointError::Busy);
        }
        Ok(dir)
    }

    pub(super) fn subscriptions(
        &self,
        session: bool,
        existing: bool,
    ) -> Result<Session, CheckpointError> {
        if self.trigger && !session {
            return Err(io::Error::other("trigger journal reserved for wake decisions").into());
        }
        let name = if session {
            c".session-events"
        } else {
            c".events"
        };
        let dir = self.lease(name)?;
        let path = self
            .root
            .join(std::ffi::OsStr::from_bytes(name.to_bytes()))
            .join("journal.sqlite3");
        let journal = Self::database(&path, &dir, true, !existing)?;
        Ok(Session {
            journal,
            _lease: dir,
        })
    }

    /// Controls use the same private directory and sidecar checks as execution.
    /// Reconciliation must be exclusive with the owner of a live tool claim.
    pub fn control<T>(
        path: &Path,
        exclusive: bool,
        apply: impl FnOnce(&mut Journal) -> Result<T, bee_orchestrator::journal::Error>,
    ) -> Result<T, CheckpointError> {
        let dir = path
            .parent()
            .filter(|dir| {
                path.file_name() == Some(std::ffi::OsStr::new("journal.sqlite3"))
                    && matches!(
                        dir.file_name().and_then(|s| s.to_str()),
                        Some(".events" | ".session-events")
                    )
            })
            .ok_or_else(|| io::Error::other("expected an existing subscription journal"))?;
        let held = File::open(dir)?;
        if exclusive && !dirfd::try_flock_exclusive(&held)? {
            return Err(CheckpointError::Busy);
        }
        let mut journal = Self::database(path, &held, true, false)?;
        Ok(apply(&mut journal)?)
    }

    fn database(
        path: &Path,
        dir: &File,
        writable: bool,
        create: bool,
    ) -> Result<Journal, CheckpointError> {
        let held = dir.metadata()?;
        let named = std::fs::symlink_metadata(path.parent().expect("journal directory"))?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let unsafe_path =
            || io::Error::new(io::ErrorKind::InvalidInput, "unsafe workflow journal path");
        if !named.is_dir()
            || held.dev() != named.dev()
            || held.ino() != named.ino()
            || held.uid() != uid
            || held.mode() & 0o077 != 0
        {
            return Err(unsafe_path().into());
        }
        for name in [
            c"journal.sqlite3",
            c"journal.sqlite3-wal",
            c"journal.sqlite3-shm",
            c"journal.sqlite3-journal",
        ] {
            match dirfd::fstatat_nofollow(dir, name) {
                Ok(stat)
                    if stat.st_mode & libc::S_IFMT == libc::S_IFREG
                        && stat.st_nlink == 1
                        && stat.st_uid == uid
                        && stat.st_mode & 0o077 == 0 => {}
                Ok(_) => return Err(unsafe_path().into()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if name == c"journal.sqlite3" {
                        if !create {
                            return Err(CheckpointError::NotFound(path.display().to_string()));
                        }
                        drop(dirfd::openat(
                            dir,
                            name,
                            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                            0o600,
                        )?);
                        dir.sync_all()?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(if writable {
            Journal::open_existing(path)?
        } else {
            Journal::open_read_only(path)?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};
    #[test]
    fn private_journal_fences_writers_and_rejects_unsafe_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let store = WorkflowStore::open(root.clone()).unwrap();
        let link = tmp.path().join("link");
        symlink(&root, &link).unwrap();
        assert!(WorkflowStore::open(link).is_err());
        assert!(store.acquire("../outside").is_err());
        let lease = store.acquire("run").unwrap();
        assert!(matches!(store.acquire("run"), Err(CheckpointError::Busy)));
        drop(lease);
        let path = store.path_for("run").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let outside = tmp.path().join("outside");
        fs::write(&outside, b"safe").unwrap();
        for suffix in ["-wal", "-shm", "-journal", ""] {
            let target = path.with_file_name(format!("journal.sqlite3{suffix}"));
            if suffix.is_empty() {
                fs::remove_file(&target).unwrap()
            }
            symlink(&outside, &target).unwrap();
            assert!(store.acquire("run").is_err());
            fs::remove_file(&target).unwrap();
        }
        fs::hard_link(&outside, &path).unwrap();
        assert!(store.acquire("run").is_err());
        for (id, hard) in [("hard", true), ("sym", false)] {
            let legacy = root.join(format!("{id}.json"));
            if hard {
                fs::hard_link(&outside, legacy).unwrap()
            } else {
                symlink(&outside, legacy).unwrap()
            }
            assert!(matches!(store.load(id), Err(CheckpointError::NotFound(_))));
            assert!(store.acquire(id).is_err());
        }
        assert_eq!(fs::read(outside).unwrap(), b"safe");
    }
}
