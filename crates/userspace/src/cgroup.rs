//! cgroup v2 scope lifecycle (FR-004, research R4).
//!
//! bee creates one cgroup per scope under a configurable parent and identifies it by the kernel
//! cgroup id — the value `bpf_get_current_cgroup_id()` returns in-kernel, which on cgroupfs equals
//! the directory's inode number. The id is the key for every per-scope BPF map.

use std::ffi::CString;
use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Unified cgroup v2 mount root on Linux.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Default parent cgroup under which bee creates scope cgroups.
pub const DEFAULT_PARENT: &str = "/sys/fs/cgroup/bee";

/// Environment variable overriding the default parent cgroup directory.
pub const PARENT_CGROUP_ENV: &str = "BEE_PARENT_CGROUP";

/// Container runtime detected from standard Linux container markers and `/proc/self/cgroup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerRuntime {
    Docker,
    Podman,
    Kubernetes,
    Containerd,
    Generic,
}

impl ContainerRuntime {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Kubernetes => "kubernetes",
            Self::Containerd => "containerd",
            Self::Generic => "generic",
        }
    }
}

impl fmt::Display for ContainerRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Non-destructive status probe for a candidate cgroup v2 parent directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupParentStatus {
    pub path: PathBuf,
    pub writable: bool,
    pub cgroup_kill_supported: bool,
    pub self_cgroup: Option<String>,
    pub container: Option<ContainerRuntime>,
}

/// Parse the unified cgroup v2 entry (`0::<rel_path>`) from `/proc/self/cgroup` contents.
///
/// Returns `Some("/")` for the root cgroup, `Some("/kubepods/...")` for a nested cgroup, and
/// `None` for cgroup v1-only or malformed inputs.
pub fn parse_proc_self_cgroup_v2(contents: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if let Some(rel) = line.strip_prefix("0::") {
            let rel = rel.trim();
            if rel.starts_with('/') {
                return Some(rel.to_string());
            }
        }
    }
    None
}

/// Read `/proc/self/cgroup` and parse the current process's unified cgroup v2 path.
pub fn detect_self_cgroup() -> Option<String> {
    let contents = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    parse_proc_self_cgroup_v2(&contents)
}

/// Pure container runtime detector from filesystem marker flags and `/proc/self/cgroup` text.
pub fn detect_container_from(
    dockerenv: bool,
    containerenv: bool,
    proc_cgroup: Option<&str>,
) -> Option<ContainerRuntime> {
    let lowered = proc_cgroup.map(str::to_ascii_lowercase);
    if let Some(ref cg) = lowered {
        if cg.contains("kubepods") {
            return Some(ContainerRuntime::Kubernetes);
        }
        if cg.contains("libpod") || cg.contains("podman") {
            return Some(ContainerRuntime::Podman);
        }
        if cg.contains("cri-containerd") || cg.contains("containerd") {
            return Some(ContainerRuntime::Containerd);
        }
        if cg.contains("docker") {
            return Some(ContainerRuntime::Docker);
        }
    }
    if containerenv {
        return Some(ContainerRuntime::Podman);
    }
    if dockerenv {
        return Some(ContainerRuntime::Docker);
    }
    if let Some(ref cg) = lowered {
        if cg.contains("/lxc") || cg.contains("lxc.payload") || cg.contains("lxc.monitor") {
            return Some(ContainerRuntime::Generic);
        }
    }
    None
}

/// Probe the running environment for a container runtime.
pub fn detect_container() -> Option<ContainerRuntime> {
    let dockerenv = Path::new("/.dockerenv").exists();
    let containerenv = Path::new("/run/.containerenv").exists();
    let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok();
    detect_container_from(dockerenv, containerenv, proc_cgroup.as_deref())
}

/// Pure core of [`resolve_default_parent`] for deterministic unit testing.
///
/// Resolution order:
/// 1. Explicit `env_override` (`BEE_PARENT_CGROUP`) when set and non-empty.
/// 2. `<cgroup_root>/bee` when `<cgroup_root>/bee` exists and is writable, or `<cgroup_root>` is
///    writable (preserves standard host `/sys/fs/cgroup/bee`).
/// 3. `<cgroup_root>/<self_cgroup>/bee` when `self_cgroup` is a non-root path and
///    `<cgroup_root>/<self_cgroup>` (or its `bee` child) is writable (delegated container or
///    systemd user slice).
/// 4. `<cgroup_root>/bee` fallback (fail closed at scope creation with a clear error).
pub fn resolve_default_parent_with<F>(
    env_override: Option<&str>,
    cgroup_root: &Path,
    self_cgroup: Option<&str>,
    is_writable: F,
) -> PathBuf
where
    F: Fn(&Path) -> bool,
{
    if let Some(val) = env_override.map(str::trim).filter(|v| !v.is_empty()) {
        return PathBuf::from(val);
    }

    let root_bee = cgroup_root.join("bee");
    if is_writable(&root_bee) || is_writable(cgroup_root) {
        return root_bee;
    }

    if let Some(self_cg) = self_cgroup {
        let rel = self_cg.trim().trim_start_matches('/');
        if !rel.is_empty() {
            let rel_path = Path::new(rel);
            let safe = rel_path
                .components()
                .all(|c| matches!(c, Component::Normal(_)));
            if safe {
                let self_dir = cgroup_root.join(rel_path);
                let self_bee = self_dir.join("bee");
                if is_writable(&self_bee) || is_writable(&self_dir) {
                    return self_bee;
                }
            }
        }
    }

    root_bee
}

/// Resolve the default parent cgroup directory for this process.
pub fn resolve_default_parent() -> PathBuf {
    let env_override = std::env::var(PARENT_CGROUP_ENV).ok();
    let self_cgroup = detect_self_cgroup();
    resolve_default_parent_with(
        env_override.as_deref(),
        Path::new(CGROUP_ROOT),
        self_cgroup.as_deref(),
        is_dir_writable,
    )
}

/// Probe `parent` without creating or deleting any cgroup directories.
pub fn probe_parent_status(parent: &Path) -> CgroupParentStatus {
    let self_cgroup = detect_self_cgroup();
    let container = detect_container();
    let writable = is_parent_writable(parent);
    let cgroup_kill_supported = probe_cgroup_kill(parent, self_cgroup.as_deref());
    CgroupParentStatus {
        path: parent.to_path_buf(),
        writable,
        cgroup_kill_supported,
        self_cgroup,
        container,
    }
}

fn is_dir_writable(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `AT_FDCWD` + `AT_EACCESS` checks effective
    // UID/GID write+search permission and respects read-only mounts (`EROFS` even for root).
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

fn is_parent_writable(parent: &Path) -> bool {
    if parent.starts_with(CGROUP_ROOT)
        && !Path::new(CGROUP_ROOT).join("cgroup.controllers").exists()
    {
        return false;
    }
    if parent.exists() {
        return is_dir_writable(parent);
    }
    for anc in parent.ancestors().skip(1) {
        if anc.exists() {
            return is_dir_writable(anc);
        }
    }
    false
}

fn probe_cgroup_kill(parent: &Path, self_cgroup: Option<&str>) -> bool {
    if parent.join("cgroup.kill").exists() {
        return true;
    }
    for anc in parent.ancestors().skip(1) {
        if anc.join("cgroup.kill").exists() {
            return true;
        }
        if anc == Path::new(CGROUP_ROOT) || anc == Path::new("/") {
            break;
        }
        if anc.exists() && !anc.join("cgroup.controllers").exists() {
            break;
        }
    }
    // On Linux cgroup v2, the root cgroup (`/sys/fs/cgroup`) does not expose `cgroup.kill` —
    // only non-root cgroups do. When `parent` has not been created yet under `/sys/fs/cgroup`,
    // check the current process's own non-root cgroup or a few existing child cgroups without
    // creating anything.
    if parent.starts_with(CGROUP_ROOT) {
        if let Some(rel) = self_cgroup.map(|s| s.trim().trim_start_matches('/')) {
            if !rel.is_empty() {
                let rel_path = Path::new(rel);
                if rel_path
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)))
                    && Path::new(CGROUP_ROOT)
                        .join(rel_path)
                        .join("cgroup.kill")
                        .exists()
                {
                    return true;
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(CGROUP_ROOT) {
            for entry in entries.flatten().take(16) {
                let p = entry.path();
                if p.is_dir() && p.join("cgroup.kill").exists() {
                    return true;
                }
            }
        }
    }
    false
}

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
        std::fs::write(&subtree_path, format!("{enable_str}\n"))
            .map_err(|e| format_subtree_control_error(&dir, &subtree_path, &enable_str, e))?;
    }

    Ok(())
}

fn format_subtree_control_error(
    dir: &Path,
    subtree_path: &Path,
    enable_str: &str,
    err: io::Error,
) -> io::Error {
    if err.raw_os_error() == Some(libc::EBUSY) || err.kind() == io::ErrorKind::ResourceBusy {
        return io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!(
                "write '{enable_str}' to {} failed with EBUSY (Linux cgroup v2 \
                 no-internal-processes rule): {} currently contains live processes, so \
                 controllers cannot be delegated to child cgroups; move processes in {} into a \
                 leaf cgroup or pass a delegated empty parent via --parent-cgroup or \
                 {PARENT_CGROUP_ENV}",
                subtree_path.display(),
                dir.display(),
                dir.display(),
            ),
        );
    }
    io::Error::new(
        err.kind(),
        format!("write '{enable_str}' to {}: {err}", subtree_path.display()),
    )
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
    // SAFETY: `open` is async-signal-safe and `procs_path` is a valid NUL-terminated path.
    let fd = unsafe { libc::open(procs_path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let buf = b"0\n";
    // SAFETY: `write` is async-signal-safe; `fd` is open and `buf` is valid for `buf.len()` bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    let werr = io::Error::last_os_error();
    // SAFETY: `close` is async-signal-safe and `fd` is owned by this function.
    unsafe {
        libc::close(fd);
    }
    if n < 0 {
        return Err(werr);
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

    #[test]
    fn parse_proc_self_cgroup_v2_handles_root_nested_hybrid_and_v1_only() {
        assert_eq!(parse_proc_self_cgroup_v2("0::/\n"), Some("/".to_string()));
        assert_eq!(
            parse_proc_self_cgroup_v2("  0::/kubepods/burstable/pod123  \n"),
            Some("/kubepods/burstable/pod123".to_string())
        );
        // Hybrid v1 + v2 file picks the unified 0:: line.
        let hybrid = "\
12:memory:/docker/abcdef
11:pids:/docker/abcdef
0::/system.slice/docker-abcdef.scope
";
        assert_eq!(
            parse_proc_self_cgroup_v2(hybrid),
            Some("/system.slice/docker-abcdef.scope".to_string())
        );
        // Pure cgroup v1 has no 0:: line.
        let v1_only = "12:memory:/docker/abcdef\n11:pids:/docker/abcdef\n";
        assert_eq!(parse_proc_self_cgroup_v2(v1_only), None);
        // Missing leading slash or empty path is rejected.
        assert_eq!(parse_proc_self_cgroup_v2("0::relative/path\n"), None);
        assert_eq!(parse_proc_self_cgroup_v2("0::\n"), None);
        assert_eq!(parse_proc_self_cgroup_v2(""), None);
    }

    #[test]
    fn detect_container_from_classifies_runtimes_and_bare_host() {
        // Bare metal / VM systemd slice
        assert_eq!(
            detect_container_from(
                false,
                false,
                Some("0::/user.slice/user-1000.slice/session-1.scope\n")
            ),
            None
        );
        assert_eq!(detect_container_from(false, false, None), None);

        // Docker via /.dockerenv (cgroupns=private) and via cgroup token
        assert_eq!(
            detect_container_from(true, false, Some("0::/\n")),
            Some(ContainerRuntime::Docker)
        );
        assert_eq!(
            detect_container_from(false, false, Some("0::/system.slice/docker-1234.scope\n")),
            Some(ContainerRuntime::Docker)
        );

        // Podman via /run/.containerenv and via libpod token
        assert_eq!(
            detect_container_from(false, true, Some("0::/\n")),
            Some(ContainerRuntime::Podman)
        );
        assert_eq!(
            detect_container_from(false, false, Some("0::/machine.slice/libpod-abc.scope\n")),
            Some(ContainerRuntime::Podman)
        );

        // Kubernetes wins over containerd / docker tokens when kubepods is present
        assert_eq!(
            detect_container_from(
                true,
                false,
                Some("0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-abc.scope\n")
            ),
            Some(ContainerRuntime::Kubernetes)
        );

        // Standalone containerd
        assert_eq!(
            detect_container_from(
                false,
                false,
                Some("0::/system.slice/containerd.service/default-123\n")
            ),
            Some(ContainerRuntime::Containerd)
        );
        assert_eq!(
            detect_container_from(false, false, Some("0::/cri-containerd-xyz.scope\n")),
            Some(ContainerRuntime::Containerd)
        );

        // Generic LXC container
        assert_eq!(
            detect_container_from(false, false, Some("0::/lxc.payload.demo\n")),
            Some(ContainerRuntime::Generic)
        );
    }

    #[test]
    fn resolve_default_parent_with_precedence_and_fallbacks() {
        let root = Path::new("/sys/fs/cgroup");

        // 1. Explicit env override always wins, even if nothing is writable.
        assert_eq!(
            resolve_default_parent_with(
                Some("/sys/fs/cgroup/custom-bee"),
                root,
                Some("/kubepods/pod1"),
                |_| false
            ),
            PathBuf::from("/sys/fs/cgroup/custom-bee")
        );
        // Whitespace-only override is ignored.
        assert_eq!(
            resolve_default_parent_with(Some("   "), root, Some("/kubepods/pod1"), |p| p
                == Path::new("/sys/fs/cgroup/kubepods/pod1")),
            PathBuf::from("/sys/fs/cgroup/kubepods/pod1/bee")
        );

        // 2. Host root writable -> /sys/fs/cgroup/bee (preserves host default).
        assert_eq!(
            resolve_default_parent_with(
                None,
                root,
                Some("/user.slice/user-1000.slice/session-1.scope"),
                |p| p == root
            ),
            PathBuf::from("/sys/fs/cgroup/bee")
        );
        // Existing writable /sys/fs/cgroup/bee also selects host default even if root is RO.
        assert_eq!(
            resolve_default_parent_with(None, root, Some("/kubepods/pod1"), |p| p
                == Path::new("/sys/fs/cgroup/bee")),
            PathBuf::from("/sys/fs/cgroup/bee")
        );

        // 3. Delegated container or systemd slice subtree when root is read-only.
        assert_eq!(
            resolve_default_parent_with(None, root, Some("/kubepods/burstable/pod1"), |p| p
                == Path::new("/sys/fs/cgroup/kubepods/burstable/pod1")),
            PathBuf::from("/sys/fs/cgroup/kubepods/burstable/pod1/bee")
        );

        // 4. Read-only fallback returns DEFAULT_PARENT rather than guessing.
        assert_eq!(
            resolve_default_parent_with(None, root, Some("/kubepods/pod1"), |_| false),
            PathBuf::from(DEFAULT_PARENT)
        );
        // Root self_cgroup ("/") cannot be delegated as a nested subtree.
        assert_eq!(
            resolve_default_parent_with(None, root, Some("/"), |_| false),
            PathBuf::from(DEFAULT_PARENT)
        );
        // Path traversal in self_cgroup is rejected.
        assert_eq!(
            resolve_default_parent_with(None, root, Some("/../tmp"), |p| p
                == Path::new("/sys/fs/cgroup/../tmp")),
            PathBuf::from(DEFAULT_PARENT)
        );
    }

    #[test]
    fn probe_parent_status_is_non_destructive_and_reports_writability_and_kill() {
        let root = test_dir("probe");
        let missing_parent = root.join("bee");
        assert!(!missing_parent.exists());

        // Ancestor exists and is writable, but has no cgroup.kill.
        let status = probe_parent_status(&missing_parent);
        assert_eq!(status.path, missing_parent);
        assert!(status.writable);
        assert!(!status.cgroup_kill_supported);
        // Probe must never create directories.
        assert!(!missing_parent.exists());

        // Adding cgroup.kill on the ancestor is detected without creating `parent`.
        std::fs::write(root.join("cgroup.kill"), "").unwrap();
        let status_with_kill = probe_parent_status(&missing_parent);
        assert!(status_with_kill.cgroup_kill_supported);
        assert!(!missing_parent.exists());

        // A regular file at `parent` is not a writable directory.
        let not_a_dir = root.join("file-not-dir");
        std::fs::write(&not_a_dir, "").unwrap();
        assert!(!probe_parent_status(&not_a_dir).writable);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ebusy_subtree_control_error_explains_no_internal_processes_rule() {
        let dir = Path::new("/sys/fs/cgroup");
        let subtree = dir.join("cgroup.subtree_control");
        let err = format_subtree_control_error(
            dir,
            &subtree,
            "+pids +memory",
            io::Error::from_raw_os_error(libc::EBUSY),
        );
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy);
        let msg = err.to_string();
        assert!(msg.contains("no-internal-processes"), "{msg}");
        assert!(msg.contains("--parent-cgroup"), "{msg}");
        assert!(msg.contains(PARENT_CGROUP_ENV), "{msg}");
        assert!(msg.contains("/sys/fs/cgroup"), "{msg}");
    }
}
