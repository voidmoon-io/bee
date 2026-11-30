//! The identity of bee's own executable, pinned once for the life of the process.
//!
//! Tools re-exec bee as scope-joined workers (`bee file-worker`, `bee search-worker`, …). When the
//! file on disk is replaced or removed under a running session — a rebuild, an upgrade, `cargo
//! install` — there is nothing safe left to exec: the old file is gone, and a new build at the same
//! path may speak a different worker protocol and is not the inode the tool scope allowed. Every
//! worker spawn then fails, and a model handed those failures only retries them.
//!
//! So bee records the device and inode of its executable at startup ([`pin`]) and each session loop
//! and the call lifecycle ask [`check`] before a model call or a tool call. A mismatch is terminal:
//! the session says so once and stops, and the operator restarts bee.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The bee executable is no longer the file this process started from. Its `Display` is the
/// message every front end shows; it is one line so a line-oriented client renders it whole.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The bee binary ({path}) was replaced or removed while this session was running. Tool calls \
     can no longer run safely. Restart bee to continue; `--resume` picks a saved or durable \
     session back up."
)]
pub struct Replaced {
    path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    device: u64,
    inode: u64,
}

/// What the file at `path` is now: its identity, or `Err(true)` when nothing is there. Any other
/// failure to stat is `Err(false)` — not evidence of a replacement.
fn file_id(path: &Path) -> Result<FileId, bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match std::fs::metadata(path) {
            Ok(meta) => Ok(FileId {
                device: meta.dev(),
                inode: meta.ino(),
            }),
            Err(e) => Err(e.kind() == std::io::ErrorKind::NotFound),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(false)
    }
}

/// An executable path and the file that was there when it was pinned.
#[derive(Debug, Clone)]
pub struct Pinned {
    path: PathBuf,
    /// `None` when the file could not be identified at pin time; nothing can be detected then.
    id: Option<FileId>,
}

impl Pinned {
    /// Pin whatever file is at `path` now.
    pub fn of(path: PathBuf) -> Pinned {
        Pinned {
            id: file_id(&path).ok(),
            path,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `Err` once the path names a different file than the pinned one, or no file at all.
    pub fn check(&self) -> Result<(), Replaced> {
        let Some(pinned) = self.id else {
            return Ok(());
        };
        match file_id(&self.path) {
            Ok(now) if now == pinned => Ok(()),
            Err(false) => Ok(()),
            Ok(_) | Err(true) => Err(Replaced {
                path: self.path.display().to_string(),
            }),
        }
    }
}

static PINNED: OnceLock<Result<Pinned, String>> = OnceLock::new();

/// The pinned bee executable, resolved on first use. `main` calls [`pin`] before anything else so
/// that first use is process start; a library embedder that never does pins at its first worker
/// spawn or check instead.
pub fn pinned() -> Result<&'static Pinned, String> {
    PINNED
        .get_or_init(|| {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            // Under `cargo test` the current executable is a harness, so the workers come from the
            // application binary in the profile directory — otherwise the worker subcommand would
            // be handed to the test harness.
            Ok(Pinned::of(match harness_profile_dir(&exe) {
                Some(profile) => profile.join("bee"),
                None => exe,
            }))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Record the executable's identity now. Call first thing in `main`.
pub fn pin() {
    let _ = pinned();
}

/// `Err` once the bee executable on disk is no longer the one this process pinned.
pub fn check() -> Result<(), Replaced> {
    #[cfg(test)]
    if simulated::SIMULATED.get() {
        return Err(Replaced {
            path: "/test/bee".into(),
        });
    }
    match pinned() {
        Ok(pinned) => pinned.check(),
        Err(_) => Ok(()),
    }
}

/// A loop test cannot swap the binary every test in its process shares, so it flips this instead.
/// Thread-local: only the test that asked sees a replaced binary.
#[cfg(test)]
pub(crate) mod simulated {
    use std::cell::Cell;

    thread_local! {
        pub(super) static SIMULATED: Cell<bool> = const { Cell::new(false) };
    }

    /// The binary reads as replaced on this thread until the guard drops.
    pub(crate) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            SIMULATED.set(false);
        }
    }

    pub(crate) fn guard() -> Guard {
        Guard
    }

    pub(crate) fn replace_now() {
        SIMULATED.set(true);
    }
}

/// The cargo profile directory (`target/debug`) when `exe` is a test harness, in either layout:
/// `<profile>/deps/<name>-<hash>`, or cargo 1.100's `<profile>/build/<pkg>/<hash>/out/<name>-<hash>`.
fn harness_profile_dir(exe: &Path) -> Option<&Path> {
    let dir = exe.parent()?;
    if dir.ends_with("deps") {
        return dir.parent();
    }
    if !dir.ends_with("out") {
        return None;
    }
    let build = dir.parent()?.parent()?.parent()?;
    build.ends_with("build").then(|| build.parent()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_harness_resolves_to_its_profile_directory_in_both_cargo_layouts() {
        let profile = Some(Path::new("/t/debug"));
        assert_eq!(
            harness_profile_dir(Path::new("/t/debug/deps/glob-0a1b")),
            profile
        );
        assert_eq!(
            harness_profile_dir(Path::new("/t/debug/build/bee/0a1b/out/glob-0a1b")),
            profile
        );
        assert_eq!(harness_profile_dir(Path::new("/usr/local/bin/bee")), None);
        assert_eq!(harness_profile_dir(Path::new("/srv/out/bee")), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_pinned_file_passes_until_it_is_replaced_or_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bee");
        std::fs::write(&path, "one").unwrap();
        let pinned = Pinned::of(path.clone());
        assert_eq!(pinned.check(), Ok(()));

        // An install writes the new build beside the old one and renames it into place: same
        // path, different inode.
        let staged = dir.path().join("bee.new");
        std::fs::write(&staged, "two").unwrap();
        std::fs::rename(&staged, &path).unwrap();
        let replaced = pinned.check().unwrap_err().to_string();
        assert!(replaced.contains("replaced or removed"), "{replaced}");
        assert!(replaced.contains("Restart bee"), "{replaced}");
        assert!(replaced.contains(&path.display().to_string()), "{replaced}");
        assert!(!replaced.contains('\n'), "{replaced}");

        let pinned = Pinned::of(path.clone());
        assert_eq!(pinned.check(), Ok(()));
        std::fs::remove_file(&path).unwrap();
        assert!(pinned.check().is_err());
    }

    #[test]
    fn a_file_that_was_never_there_is_not_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let pinned = Pinned::of(dir.path().join("absent"));
        assert_eq!(pinned.check(), Ok(()));
    }
}
