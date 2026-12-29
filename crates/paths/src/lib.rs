//! ADR-0003 directory selection. Callers own creation and permissions.
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    Config,
    State,
    Data,
    Cache,
}

fn absolute(value: Option<&OsStr>) -> Option<&Path> {
    value
        .map(Path::new)
        .filter(|p| p.is_absolute() && !p.components().any(|c| c == Component::ParentDir))
}

/// The operator home, when the environment names an absolute directory.
pub fn home() -> Option<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    absolute(std::env::var_os(key).as_deref()).map(Path::to_owned)
}

/// Preserve support for operator skills shared with other clients.
pub fn shared_skills() -> Option<PathBuf> {
    outside_repository(home()?.join(".claude/skills"))
}

impl Root {
    /// Resolve injected platform inputs without consulting the environment or filesystem.
    /// On Windows the override is the corresponding roaming or local AppData directory.
    pub fn resolve(
        self,
        platform: Platform,
        base: Option<&OsStr>,
        home: Option<&OsStr>,
    ) -> Option<PathBuf> {
        use Root::*;
        if platform == Platform::Windows {
            let bee = absolute(base)?.join("bee");
            return Some(match self {
                Config => bee,
                State => bee.join("state"),
                Data => bee.join("data"),
                Cache => bee.join("cache"),
            });
        }
        if let Some(dir) = absolute(base) {
            return Some(dir.join("bee"));
        }
        let home = absolute(home)?;
        Some(home.join(match (platform, self) {
            (_, Config) => ".config/bee",
            (Platform::MacOs, State) => "Library/Application Support/bee/state",
            (Platform::MacOs, Data) => "Library/Application Support/bee/data",
            (Platform::MacOs, Cache) => "Library/Caches/bee",
            (_, State) => ".local/state/bee",
            (_, Data) => ".local/share/bee",
            (_, Cache) => ".cache/bee",
        }))
    }

    /// Locate an operator directory, ignoring empty and relative environment values.
    pub fn current(self) -> Option<PathBuf> {
        let platform = if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Linux
        };
        let key = match (platform, self) {
            (Platform::Windows, Root::Config) => "APPDATA",
            (Platform::Windows, _) => "LOCALAPPDATA",
            (_, Root::Config) => "XDG_CONFIG_HOME",
            (_, Root::State) => "XDG_STATE_HOME",
            (_, Root::Cache) => "XDG_CACHE_HOME",
            (_, Root::Data) => "XDG_DATA_HOME",
        };
        let dir = self.resolve(
            platform,
            std::env::var_os(key).as_deref(),
            home().as_deref().map(Path::as_os_str),
        )?;
        outside_repository(dir)
    }
}

// Inspect the nearest existing ancestor as well, so a symlinked base and a
// not-yet-created Bee directory have the same repository check.
fn outside_repository(dir: PathBuf) -> Option<PathBuf> {
    for ancestor in dir.ancestors() {
        match ancestor.canonicalize() {
            Ok(real) => {
                for parent in real.ancestors().chain(dir.ancestors()) {
                    if parent.join(".git").try_exists().ok()? {
                        return None;
                    }
                }
                return Some(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Private runtime parent for Unix IPC files. Keep comb and Bee in separate directories.
#[cfg(unix)]
pub fn runtime(app: Runtime) -> Option<PathBuf> {
    let name = match app {
        Runtime::Bee => "bee",
        Runtime::Comb => "comb",
    };
    if let Some(base) =
        absolute(std::env::var_os("XDG_RUNTIME_DIR").as_deref()).filter(|p| p.is_dir())
    {
        return outside_repository(base.join(name));
    }
    #[cfg(target_os = "macos")]
    let tmp = absolute(std::env::var_os("TMPDIR").as_deref())?.to_owned();
    #[cfg(not(target_os = "macos"))]
    let tmp = Path::new("/tmp");
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    outside_repository(tmp.join(format!("{name}-{uid}")))
}

#[cfg(unix)]
pub enum Runtime {
    Bee,
    Comb,
}

#[cfg(test)]
mod tests {
    use super::{Platform::*, Root::*, *};

    #[test]
    fn platform_defaults_and_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let h = Some(home.as_os_str());
        for (root, linux, mac, win) in [
            (Config, ".config/bee", ".config/bee", "bee"),
            (
                State,
                ".local/state/bee",
                "Library/Application Support/bee/state",
                "bee/state",
            ),
            (
                Data,
                ".local/share/bee",
                "Library/Application Support/bee/data",
                "bee/data",
            ),
            (Cache, ".cache/bee", "Library/Caches/bee", "bee/cache"),
        ] {
            for (platform, suffix) in [(Linux, linux), (MacOs, mac)] {
                for invalid in [
                    None,
                    Some(OsStr::new("")),
                    Some(OsStr::new("relative")),
                    Some(home.join("../bad").as_os_str()),
                ] {
                    assert_eq!(root.resolve(platform, invalid, h), Some(home.join(suffix)));
                    assert_eq!(root.resolve(platform, invalid, None), None);
                }
                assert_eq!(root.resolve(platform, h, None), Some(home.join("bee")));
            }
            assert_eq!(root.resolve(Windows, h, None), Some(home.join(win)));
            assert_eq!(root.resolve(Windows, None, h), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_base_cannot_redirect_into_a_checkout() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let link = temp.path().join("config");
        std::os::unix::fs::symlink(repo, &link).unwrap();
        assert_eq!(outside_repository(link.join("bee")), None);
    }

    #[test]
    fn excludes_repository_roots_including_worktrees() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("new/bee");
        assert_eq!(outside_repository(dir.clone()), Some(dir.clone()));
        std::fs::write(temp.path().join(".git"), "gitdir: elsewhere").unwrap();
        assert_eq!(outside_repository(dir), None);
    }
}
