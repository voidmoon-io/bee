//! A named workspace owns pane identities independently of layout presets.
use super::layout::{self, Layout};
use crate::session::history::{default_sessions_dir, generate_session_id, validate_session_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    process::Command,
};

fn root() -> io::Result<PathBuf> {
    default_sessions_dir()
        .filter(|p| p.is_absolute())
        .map(|p| p.with_file_name("workspaces"))
        .ok_or_else(|| io::Error::other("An absolute session state directory is required"))
}
fn binding(token: &str) -> io::Result<PathBuf> {
    validate_session_id(token).map_err(io::Error::other)?;
    Ok(root()?.join("panes").join(token))
}
/// Called once by the child after its initial history record is durable.
pub fn bind_session(token: &str, id: &str) -> io::Result<()> {
    let path = binding(token)?;
    if path.try_exists()? {
        return Err(io::Error::other("Pane already has a session"));
    }
    layout::write_json(&path, &id)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub layout: Layout,
    pub panes: BTreeMap<u8, String>,
    pub isolated: bool,
}
// A concurrently forked process can hold a copy until exec. Explicitly
// unlock on every exit path so an immediate reopen never waits for that copy.
struct WorkspaceLock(File);
impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(super) struct Store {
    path: PathBuf,
    _lock: WorkspaceLock,
    pub saved: Option<Snapshot>,
    pub isolated: bool,
}
impl Store {
    pub fn open(name: &str, isolated: bool) -> io::Result<Self> {
        let cwd = std::env::current_dir()?;
        let key = format!("{:x}", Sha256::digest(cwd.as_os_str().as_encoded_bytes()));
        Self::at(&root()?.join(key), name, isolated)
    }
    fn at(dir: &Path, name: &str, isolated: bool) -> io::Result<Self> {
        if !layout::valid_name(name) || name.trim().is_empty() {
            return Err(io::Error::other(
                "Invalid workspace name (1–32 letters, numbers, spaces, - or _)",
            ));
        }
        fs::create_dir_all(dir)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{name}.lock")))?;
        lock.try_lock()
            .map_err(|_| io::Error::other("Cannot lock workspace; it may already be open"))?;
        let lock = WorkspaceLock(lock);
        let path = dir.join(format!("{name}.json"));
        let saved = if path.try_exists()? {
            let s: Snapshot = serde_json::from_slice(&fs::read(&path)?)?;
            if !s.layout.valid()
                || s.panes.keys().any(|k| !s.layout.ids().contains(k))
                || s.panes.values().collect::<BTreeSet<_>>().len() != s.panes.len()
                || s.panes.values().any(|v| validate_session_id(v).is_err())
            {
                return Err(io::Error::other("Invalid workspace state"));
            }
            if isolated != s.isolated {
                return Err(io::Error::other(
                    "Use the original workspace worktree setting",
                ));
            }
            Some(s)
        } else {
            None
        };
        Ok(Self {
            path,
            _lock: lock,
            saved,
            isolated,
        })
    }
    pub fn save(&mut self, layout: &Layout, panes: &BTreeMap<u8, String>) -> io::Result<()> {
        if self
            .saved
            .as_ref()
            .is_some_and(|s| &s.layout == layout && &s.panes == panes)
        {
            return Ok(());
        }
        let s = Snapshot {
            layout: layout.clone(),
            panes: panes.clone(),
            isolated: self.isolated,
        };
        layout::write_json(&self.path, &s)?;
        self.saved = Some(s);
        Ok(())
    }
    pub fn prepare(&self, existing: Option<&String>) -> io::Result<Pane> {
        let token = existing
            .cloned()
            .unwrap_or_else(|| generate_session_id("pane"));
        let path = binding(&token)?;
        let resume = if path.try_exists()? {
            let id: String = serde_json::from_slice(&fs::read(path)?)?;
            validate_session_id(&id).map_err(io::Error::other)?;
            Some(id)
        } else {
            None
        };
        let cwd = if self.isolated {
            let dir = root()?.join("trees").join(&token);
            if existing.is_none() {
                create_tree(&std::env::current_dir()?, &dir)?;
            }
            if !dir.join(".git").is_file() {
                return Err(io::Error::other(format!(
                    "Missing worktree {}",
                    dir.display()
                )));
            }
            Some(dir)
        } else {
            None
        };
        Ok(Pane { token, resume, cwd })
    }
}

pub(in crate::tui) struct Pane {
    pub token: String,
    pub resume: Option<String>,
    pub cwd: Option<PathBuf>,
}
fn create_tree(repo: &Path, dir: &Path) -> io::Result<()> {
    let output = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "worktree",
            "add",
            "--detach",
        ])
        .arg(dir)
        .arg("HEAD")
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reopen_recovers_panes_and_geometry_and_excludes_other_writers() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::at(dir.path(), "release", false);
        let mut store = open().unwrap();
        assert!(open().is_err());
        let mut layout = Layout::default();
        layout.split(true);
        layout.maximized = true;
        let panes = BTreeMap::from([(1, "pane-a".into()), (2, "pane-b".into())]);
        store.save(&layout, &panes).unwrap();
        drop(store);
        assert!(Store::at(dir.path(), "release", true).is_err());
        let restored = open().unwrap().saved.unwrap();
        assert_eq!(restored.layout, layout);
        assert_eq!(restored.panes, panes);
    }

    #[test]
    fn reject_invalid_or_ambiguous_state_without_overwriting_it() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::at(dir.path(), "release", false);
        assert!(Store::at(dir.path(), "../release", false).is_err());
        let path = dir.path().join("release.json");
        fs::write(&path, "{").unwrap();
        assert!(open().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{");
        let mut layout = Layout::default();
        layout.split(false);
        for (id, token) in [(2, "pane-a"), (2, "../file"), (3, "pane-b")] {
            let panes = BTreeMap::from([(1, "pane-a".into()), (id, token.into())]);
            layout::write_json(
                &path,
                &Snapshot {
                    layout: layout.clone(),
                    panes,
                    isolated: false,
                },
            )
            .unwrap();
            assert!(open().is_err());
        }
    }

    #[test]
    fn worktree_edits_survive_and_are_separate() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| {
            assert!(Command::new("git")
                .current_dir(&repo)
                .args(args)
                .output()
                .unwrap()
                .status
                .success())
        };
        git(&["init", "-q"]);
        fs::write(repo.join("a"), "original").unwrap();
        git(&["add", "a"]);
        git(&[
            "-c",
            "user.name=Bee",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "init",
        ]);
        let tree = dir.path().join("tree");
        create_tree(&repo, &tree).unwrap();
        fs::write(tree.join("a"), "edited").unwrap();
        assert!(create_tree(&repo, &tree).is_err());
        assert_eq!(fs::read(tree.join("a")).unwrap(), b"edited");
        assert_eq!(fs::read(repo.join("a")).unwrap(), b"original");
    }
}
