//! cgroup v2 scope lifecycle (FR-004, research R4).
//!
//! bee creates one cgroup per scope under a configurable parent and identifies it by the kernel
//! cgroup id — the value `bpf_get_current_cgroup_id()` returns in-kernel, which on cgroupfs equals
//! the directory's inode number. The id is the key for every per-scope BPF map.

use std::ffi::CString;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Default parent cgroup under which bee creates scope cgroups.
pub const DEFAULT_PARENT: &str = "/sys/fs/cgroup/bee";

/// The cgroup id (== inode number on cgroupfs) of `path`. Matches `bpf_get_current_cgroup_id()`.
// `st_ino` is `u64` on glibc/Linux but not on every target; the cast keeps this portable.
#[allow(clippy::unnecessary_cast)]
pub fn cgroup_id(path: &Path) -> io::Result<u64> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `c` is a valid NUL-terminated path; `st` is writable for the syscall's duration.
    let rc = unsafe { libc::stat(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: stat succeeded, so `st` is initialized.
    let st = unsafe { st.assume_init() };
    Ok(st.st_ino as u64)
}

/// Create the scope cgroup directory `<parent>/<scope_id>`. Requires delegated cgroup v2 controllers
/// or root. Returns the created path.
pub fn create_scope_cgroup(parent: &str, scope_id: &str) -> io::Result<PathBuf> {
    let path = Path::new(parent).join(scope_id);
    std::fs::create_dir_all(&path)?;
    Ok(path)
}

/// Ensure every cgroup v2 controller required by `limits` (`pids`, `memory`, `cpu`) is enabled on
/// `parent` (and any ancestor cgroups up to the cgroupfs root that do not yet delegate it).
///
/// When `limits` is empty this is a no-op so policies without resource limits continue working on
/// restricted cgroup setups.
///
/// **No-internal-processes rule**: controllers are enabled ONLY on `parent` (e.g.
/// `/sys/fs/cgroup/bee/cgroup.subtree_control`), NEVER on `<scope>/cgroup.subtree_control`.
/// `<scope>` may hold processes and/or child cgroups (`call-N`, `batch-...`), and setting
/// `pids.max`/`memory.max`/`cpu.max` on `<scope>` enforces hierarchically across the whole subtree
/// without triggering `EBUSY`.
pub fn enable_parent_controllers(
    parent: &Path,
    limits: &bee_core::ResourceLimits,
) -> io::Result<()> {
    if limits.is_empty() {
        return Ok(());
    }

    let mut needed: Vec<&str> = Vec::new();
    if limits.pids_max.is_some() {
        needed.push("pids");
    }
    if limits.memory_max.is_some() {
        needed.push("memory");
    }
    if limits.cpu_max.is_some() {
        needed.push("cpu");
    }

    std::fs::create_dir_all(parent)?;

    // Walk up from `parent` to the highest ancestor that exposes `cgroup.subtree_control`, then
    // enable missing controllers top-down so each child inherits them into `cgroup.controllers`.
    let mut chain = vec![parent.to_path_buf()];
    let mut cur = parent.parent();
    while let Some(anc) = cur {
        if anc.join("cgroup.subtree_control").exists() {
            chain.push(anc.to_path_buf());
            cur = anc.parent();
        } else {
            break;
        }
    }
    chain.reverse();

    for dir in chain {
        let subtree_path = dir.join("cgroup.subtree_control");
        let existing = std::fs::read_to_string(&subtree_path).map_err(|e| {
            io::Error::new(e.kind(), format!("read {}: {e}", subtree_path.display()))
        })?;
        let enabled: Vec<&str> = existing.split_ascii_whitespace().collect();
        let missing: Vec<&str> = needed
            .iter()
            .copied()
            .filter(|ctrl| !enabled.contains(ctrl))
            .collect();
        if missing.is_empty() {
            continue;
        }

        let controllers_path = dir.join("cgroup.controllers");
        if controllers_path.exists() {
            let avail_raw = std::fs::read_to_string(&controllers_path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("read {}: {e}", controllers_path.display()),
                )
            })?;
            let available: Vec<&str> = avail_raw.split_ascii_whitespace().collect();
            for ctrl in &missing {
                if !available.contains(ctrl) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "cgroup v2 controller '{ctrl}' is not available in {}",
                            controllers_path.display()
                        ),
                    ));
                }
            }
        }

        let enable_str = missing
            .iter()
            .map(|c| format!("+{c}"))
            .collect::<Vec<_>>()
            .join(" ");
        std::fs::write(&subtree_path, format!("{enable_str}\n")).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("write '{enable_str}' to {}: {e}", subtree_path.display()),
            )
        })?;
    }

    Ok(())
}

/// Write `pids.max`, `memory.max`, and/or `cpu.max` on `scope_path`. Fails closed if any requested
/// limit cannot be written.
pub fn apply_scope_limits(scope_path: &Path, limits: &bee_core::ResourceLimits) -> io::Result<()> {
    if let Some(pids) = limits.pids_max {
        let p = scope_path.join("pids.max");
        std::fs::write(&p, format!("{pids}\n"))
            .map_err(|e| io::Error::new(e.kind(), format!("write {}: {e}", p.display())))?;
    }
    if let Some(mem) = limits.memory_max {
        let p = scope_path.join("memory.max");
        std::fs::write(&p, format!("{mem}\n"))
            .map_err(|e| io::Error::new(e.kind(), format!("write {}: {e}", p.display())))?;
    }
    if let Some(cpu) = limits.cpu_max {
        let p = scope_path.join("cpu.max");
        std::fs::write(&p, format!("{cpu}\n"))
            .map_err(|e| io::Error::new(e.kind(), format!("write {}: {e}", p.display())))?;
    }
    Ok(())
}

/// Kill every process still in the scope cgroup, including descendants the launcher never had a
/// handle on.
///
/// A tool child that daemonizes a redirected background process (`cmd >/dev/null 2>&1 &`) leaves
/// that descendant running when the direct child exits: the launcher only ever waits on and kills
/// the shell it spawned. The descendant stays in the scope cgroup — enforced, but only for as long
/// as the engine holds the LSM programs attached. Tearing the scope down without killing it first
/// hands the survivor an *unenforced* process, which is a sandbox escape rather than a leak.
///
/// Requires subtree-wide `cgroup.kill` and confirms emptiness before enforcement can detach.
pub fn kill_scope_cgroup(cgroup: &Path) -> io::Result<()> {
    std::fs::write(cgroup.join("cgroup.kill"), "1")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        let events = std::fs::read_to_string(cgroup.join("cgroup.events"))?;
        if events.lines().any(|line| line == "populated 0") {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("processes remain in {} after SIGKILL", cgroup.display()),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// Remove a scope cgroup directory (must be empty of processes).
pub fn teardown_scope_cgroup(cgroup: &Path) -> io::Result<()> {
    std::fs::remove_dir(cgroup)
}

/// The `cgroup.procs` path for a scope, as a NUL-terminated C string ready for a fork-safe join.
pub fn procs_path_c(cgroup: &Path) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(cgroup.join("cgroup.procs").as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

/// Join the *current* process to a cgroup by writing `0` to `cgroup.procs`, using only raw
/// open/write/close syscalls so it is safe to call from a `pre_exec` hook (between fork and exec).
///
/// # Safety
/// Must be called in a context where issuing raw syscalls is sound (e.g. a `pre_exec` child).
pub fn raw_join_self(procs_path: &std::ffi::CStr) -> io::Result<()> {
    // SAFETY: open/write/close are async-signal-safe; `procs_path` is a valid NUL-terminated path.
    unsafe {
        let fd = libc::open(procs_path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let buf = b"0\n";
        let n = libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len());
        let werr = io::Error::last_os_error();
        libc::close(fd);
        if n < 0 {
            return Err(werr);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_id_reads_inode() {
        // The root filesystem always exists; its inode is a stable nonzero id.
        let id = cgroup_id(Path::new("/")).expect("stat /");
        assert_ne!(id, 0);
    }

    #[test]
    fn cgroup_id_errors_on_missing() {
        assert!(cgroup_id(Path::new("/nonexistent/bee/scope")).is_err());
    }

    fn test_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("bee-cgroup-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn enable_parent_controllers_is_noop_when_limits_empty() {
        let missing = PathBuf::from("/nonexistent/bee/cgroup-parent");
        enable_parent_controllers(&missing, &bee_core::ResourceLimits::default())
            .expect("empty limits must not touch cgroupfs");
    }

    #[test]
    fn enable_parent_controllers_walks_ancestors_and_enables_missing() {
        let root = test_dir("ancestors");
        let parent = root.join("bee");
        std::fs::create_dir_all(&parent).unwrap();

        // Root has pids/memory/cpu available; only pids already enabled in subtree_control.
        std::fs::write(root.join("cgroup.controllers"), "cpu io memory pids\n").unwrap();
        std::fs::write(root.join("cgroup.subtree_control"), "pids\n").unwrap();
        // Parent has all three available, none enabled in subtree_control yet.
        std::fs::write(parent.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        std::fs::write(parent.join("cgroup.subtree_control"), "").unwrap();

        let limits = bee_core::ResourceLimits {
            pids_max: Some(32),
            memory_max: Some(64 * 1024 * 1024),
            cpu_max: Some(bee_core::CpuMax {
                quota_us: 50_000,
                period_us: 100_000,
            }),
        };

        enable_parent_controllers(&parent, &limits).unwrap();

        // Root needed only memory + cpu (pids was already enabled).
        assert_eq!(
            std::fs::read_to_string(root.join("cgroup.subtree_control")).unwrap(),
            "+memory +cpu\n"
        );
        // Parent needed all three.
        assert_eq!(
            std::fs::read_to_string(parent.join("cgroup.subtree_control")).unwrap(),
            "+pids +memory +cpu\n"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn enable_parent_controllers_fails_closed_when_controller_unavailable() {
        let root = test_dir("missing-ctrl");
        let parent = root.join("bee");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(parent.join("cgroup.controllers"), "pids\n").unwrap();
        std::fs::write(parent.join("cgroup.subtree_control"), "").unwrap();

        let limits = bee_core::ResourceLimits {
            pids_max: Some(16),
            memory_max: Some(1024 * 1024),
            cpu_max: None,
        };
        let err = enable_parent_controllers(&parent, &limits).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_scope_limits_writes_only_requested_files_and_never_subtree_control() {
        let scope = test_dir("scope-limits");
        let limits = bee_core::ResourceLimits {
            pids_max: Some(8),
            memory_max: Some(536_870_912),
            cpu_max: Some(bee_core::CpuMax {
                quota_us: 50_000,
                period_us: 100_000,
            }),
        };

        apply_scope_limits(&scope, &limits).unwrap();

        assert_eq!(
            std::fs::read_to_string(scope.join("pids.max")).unwrap(),
            "8\n"
        );
        assert_eq!(
            std::fs::read_to_string(scope.join("memory.max")).unwrap(),
            "536870912\n"
        );
        assert_eq!(
            std::fs::read_to_string(scope.join("cpu.max")).unwrap(),
            "50000 100000\n"
        );
        assert!(!scope.join("cgroup.subtree_control").exists());

        let _ = std::fs::remove_dir_all(&scope);
    }
}
