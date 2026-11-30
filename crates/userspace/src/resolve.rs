//! Host-environment [`bee_core::Resolver`] used to compile policies against the real machine.
//!
//! The `Resolver` trait lives in `bee-core` (pure, no ambient I/O — NFR-005); this concrete
//! implementation — reading cwd / `$HOME` / `PATH` / system DNS — lives here in `bee-userspace`, the
//! crate that owns host-facing operations and already provides [`crate::spawn::resolve_in_path`].
//! Shared by the application package (the standard abstract-trait-in-core, concrete-impl-in-a-
//! higher-crate pattern). Sync only — no async runtime; `resolve_host` blocks at policy-compile
//! time, before any agent loop runs.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use bee_core::{CompileError, ExecIdentity, Resolver};

/// Diagnose path rules that differ from the path the kernel sees. This is advisory:
/// validation never rewrites a grant, and pinned rules already identify the target inode.
pub fn exec_path_warnings(policy: &bee_core::CompiledPolicy) -> Vec<String> {
    use std::os::unix::ffi::OsStrExt;

    policy.exec.iter().filter(|rule| !rule.pin_inode).filter_map(|rule| {
        let path = Path::new(std::ffi::OsStr::from_bytes(&rule.path));
        match path.canonicalize() {
            Ok(target) if target != path => Some(format!(
                "exec allow path '{}' resolves to '{}'; the kernel matches the resolved file path, so this entry may deny execution. Explicitly allow '{}' if intended (also permits executing that target directly). The rule is unchanged.",
                path.display(), target.display(), target.display()
            )),
            Ok(_) => None,
            Err(error) => Some(format!(
                "cannot inspect exec allow path '{}': {error}; resolved-path matching could not be checked. The rule is unchanged.",
                path.display()
            )),
        }
    }).collect()
}

/// Convert a libc `st_dev` into the kernel's `s_dev` encoding — a **conversion, not a cast**.
///
/// glibc packs a 64-bit `dev_t` with the major split across two ranges; the kernel's `s_dev` is the
/// 32-bit `(major << 20) | minor` that `new_encode_dev` produces, and that is the value the LSM hook
/// reads out of `super_block`. Comparing the two directly would silently never match, which for a
/// pin means an exec the operator granted is denied — fail-closed, but for a reason no one could
/// diagnose.
#[cfg(target_os = "linux")]
pub(crate) fn kernel_dev(st_dev: u64) -> u32 {
    let major = libc::major(st_dev);
    let minor = libc::minor(st_dev);
    ((major & 0xfff) << 20) | (minor & 0xf_ffff)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn kernel_dev(st_dev: u64) -> u32 {
    st_dev as u32
}

/// Resolver backed by the real host environment (cwd, `$HOME`, `PATH`, system DNS).
pub struct SystemResolver {
    root: String,
    home: String,
}

impl SystemResolver {
    /// Capture the current host environment: cwd as project root (fallback `"."`) and `$HOME`
    /// (fallback `"/root"`).
    pub fn current() -> Self {
        let root = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".into());
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
        SystemResolver { root, home }
    }

    /// Capture `$HOME` and `PATH` from the host environment while resolving `:project_root`
    /// against `project_root` rather than the process working directory.
    pub fn with_root(project_root: impl Into<PathBuf>) -> Result<Self, CompileError> {
        use std::path::Component;

        let raw = project_root.into();
        if raw.as_os_str().is_empty() {
            return Err(CompileError::UnsupportedGlob(
                String::new(),
                "project root must not be empty".into(),
            ));
        }
        let resolved = match raw.canonicalize() {
            Ok(canon) => canon,
            Err(_)
                if raw.is_absolute()
                    && !raw
                        .components()
                        .any(|c| matches!(c, Component::ParentDir | Component::CurDir)) =>
            {
                raw
            }
            Err(e) => {
                return Err(CompileError::UnsupportedGlob(
                    raw.display().to_string(),
                    format!("cannot resolve project root: {e}"),
                ));
            }
        };
        let root_str = resolved.to_str().ok_or_else(|| {
            CompileError::UnsupportedGlob(
                resolved.display().to_string(),
                "project root is not valid UTF-8".into(),
            )
        })?;
        let root = if root_str.len() > 1 {
            root_str.trim_end_matches('/').to_string()
        } else {
            root_str.to_string()
        };
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
        Ok(SystemResolver { root, home })
    }
}

impl Resolver for SystemResolver {
    fn project_root(&self) -> &str {
        &self.root
    }
    fn home(&self) -> &str {
        &self.home
    }
    fn resolve_exec(&self, name: &str) -> Result<PathBuf, CompileError> {
        crate::spawn::resolve_in_path(name)
            .ok_or_else(|| CompileError::UnresolvableExec(name.into(), "not found on PATH".into()))
    }
    fn resolve_exec_identity(&self, path: &Path) -> Result<ExecIdentity, CompileError> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).map_err(|e| {
            CompileError::UnresolvableExec(path.display().to_string(), format!("cannot stat: {e}"))
        })?;
        Ok(ExecIdentity {
            ino: meta.ino(),
            dev: kernel_dev(meta.dev()),
        })
    }
    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, CompileError> {
        use std::net::ToSocketAddrs;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let addrs = (host, 0u16)
            .to_socket_addrs()
            .map_err(|e| CompileError::UnresolvableHost(host.into(), e.to_string()))?;
        let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
        if ips.is_empty() {
            return Err(CompileError::UnresolvableHost(
                host.into(),
                "no addresses".into(),
            ));
        }
        Ok(ips)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_returns_nonempty_paths() {
        let r = SystemResolver::current();
        assert!(!r.project_root().is_empty());
        assert!(!r.home().is_empty());
    }

    #[test]
    fn resolve_exec_finds_sh() {
        let r = SystemResolver::current();
        let p = r.resolve_exec("sh").expect("sh resolves on PATH");
        assert!(p.is_absolute(), "expected an absolute path, got {p:?}");
    }

    #[test]
    fn resolve_exec_rejects_missing() {
        let r = SystemResolver::current();
        let err = r.resolve_exec("definitely-not-a-binary-xyz").unwrap_err();
        assert!(matches!(err, CompileError::UnresolvableExec(..)));
    }

    #[test]
    fn resolve_host_parses_ip_literal() {
        let r = SystemResolver::current();
        let ips = r.resolve_host("127.0.0.1").expect("ip literal resolves");
        assert_eq!(ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn with_root_overrides_project_root_and_preserves_host_env() {
        let cur = SystemResolver::current();
        let dir = std::env::temp_dir().join(format!("bee-resolve-root-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let canon = dir.canonicalize().unwrap();

        let r = SystemResolver::with_root(&dir).expect("existing root resolves");
        assert_eq!(r.project_root(), canon.to_str().unwrap());
        assert_eq!(r.home(), cur.home());
        assert_eq!(
            r.resolve_exec("sh").unwrap(),
            cur.resolve_exec("sh").unwrap()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn with_root_accepts_clean_absolute_and_rejects_bad_paths() {
        let r = SystemResolver::with_root("/synthetic/acp/workdir/").unwrap();
        assert_eq!(r.project_root(), "/synthetic/acp/workdir");
        assert_eq!(SystemResolver::with_root("/").unwrap().project_root(), "/");

        assert!(SystemResolver::with_root("").is_err());
        assert!(SystemResolver::with_root("definitely-missing-relative-root-xyz").is_err());
        assert!(SystemResolver::with_root("/definitely-missing-xyz/../escape").is_err());
    }
}
