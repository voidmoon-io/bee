//! Fail-closed support detection (FR-009 / SC-007, research R3).
//!
//! Before attaching any program, bee MUST prove the kernel can enforce. This module reads the
//! authoritative runtime signals and reports a per-gate diagnostic. The parsing logic is pure and
//! unit-tested with fixtures; [`detect`] wires it to the real `/proc` and `/sys` files.

use std::fmt;
use std::str::FromStr;

/// Explicit sandbox enforcement backend chosen by the operator (`--sandbox` / `[sandbox] backend`).
///
/// Bee never silently downgrades from one backend to another (Constitution I).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxBackend {
    /// Linux eBPF-LSM + cgroup v2 scope (default; requires `--features enforce`, BPF-LSM kernel,
    /// and privileges to load eBPF programs).
    Ebpf,
    /// Unprivileged Linux Landlock + seccomp filter (works without `--features enforce` or root).
    Landlock,
    /// Experimental macOS Seatbelt (`/usr/bin/sandbox-exec`). Fails closed on non-macOS hosts.
    Seatbelt,
    /// Hardened, credential-stripped host processes with no kernel scope (explicitly requested).
    Host,
}

impl SandboxBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ebpf => "ebpf",
            Self::Landlock => "landlock",
            Self::Seatbelt => "seatbelt",
            Self::Host => "host",
        }
    }
}

impl fmt::Display for SandboxBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SandboxBackend {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ebpf" => Ok(Self::Ebpf),
            "landlock" => Ok(Self::Landlock),
            "seatbelt" => Ok(Self::Seatbelt),
            "host" => Ok(Self::Host),
            other => Err(format!(
                "unknown sandbox backend '{other}' (expected one of: ebpf, landlock, seatbelt, host)"
            )),
        }
    }
}

/// Minimum kernel for BPF LSM programs.
pub const MIN_KERNEL: (u32, u32) = (5, 7);

/// Combined support probe across all sandbox backends (`bee check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSupport {
    /// eBPF-LSM + cgroup v2 support gates.
    pub ebpf: Support,
    /// Linux Landlock ABI version (`Some(abi)` when ABI >= 1, `None` when unavailable).
    pub landlock_abi: Option<u32>,
    /// Whether unprivileged `CLONE_NEWUSER | CLONE_NEWNS` mount masks succeed (required for
    /// nested carve-outs under Landlock).
    pub landlock_userns: bool,
    /// Whether Linux `SECCOMP_MODE_FILTER` (`SECCOMP_RET_ERRNO`) is supported.
    pub seccomp_filter: bool,
    /// Whether macOS Seatbelt (`/usr/bin/sandbox-exec`) is available.
    pub seatbelt_available: bool,
    /// Detected container runtime, if running inside a container (e.g. `"docker"`, `"kubernetes"`).
    pub container: Option<String>,
    /// Resolved default cgroup v2 parent directory for eBPF scopes.
    pub parent_cgroup: String,
    /// Whether `parent_cgroup` (or its nearest existing ancestor) is writable by the current user.
    /// Informational only: `bee check` may run unprivileged while `bee exec`/`run` runs as root.
    pub parent_cgroup_writable: bool,
}

impl BackendSupport {
    /// Whether `backend` can run on this host (not counting build-time Cargo features like
    /// `--features enforce`).
    pub fn is_backend_supported(&self, backend: SandboxBackend) -> bool {
        match backend {
            SandboxBackend::Ebpf => self.ebpf.is_supported(),
            SandboxBackend::Landlock => self.landlock_abi.is_some() && self.seccomp_filter,
            SandboxBackend::Seatbelt => self.seatbelt_available,
            SandboxBackend::Host => true,
        }
    }
}

impl fmt::Display for BackendSupport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.ebpf)?;
        match self.landlock_abi {
            Some(abi) => {
                let userns = if self.landlock_userns {
                    "available"
                } else {
                    "restricted (no nested carve-out masks)"
                };
                writeln!(
                    f,
                    "landlock         [PASS] ABI v{abi} (userns mount masks: {userns})"
                )?;
            }
            None => {
                writeln!(f, "landlock         [FAIL] unavailable")?;
            }
        }
        writeln!(
            f,
            "seccomp filter   [{}]",
            if self.seccomp_filter { "PASS" } else { "FAIL" }
        )?;
        writeln!(
            f,
            "macos seatbelt   [{}]{}",
            if self.seatbelt_available {
                "PASS"
            } else {
                "FAIL"
            },
            if cfg!(target_os = "macos") {
                ""
            } else {
                " macOS only"
            }
        )?;
        write!(
            f,
            "cgroup parent    [INFO] {} (writable: {}; container: {})",
            self.parent_cgroup,
            if self.parent_cgroup_writable {
                "yes"
            } else {
                "no"
            },
            self.container.as_deref().unwrap_or("none"),
        )
    }
}

/// Probe all sandbox backends on the running host.
pub fn detect_all() -> BackendSupport {
    let ebpf = detect();
    #[cfg(target_os = "linux")]
    let (landlock_abi, landlock_userns, seccomp_filter) = (
        crate::landlock::probe_abi(),
        crate::landlock::probe_userns(),
        crate::seccomp::probe_seccomp(),
    );
    #[cfg(not(target_os = "linux"))]
    let (landlock_abi, landlock_userns, seccomp_filter) = (None, false, false);

    #[cfg(target_os = "linux")]
    let (container, parent_cgroup, parent_cgroup_writable) = {
        let resolved = crate::cgroup::resolve_default_parent();
        let status = crate::cgroup::probe_parent_status(&resolved);
        (
            status.container.map(|c| c.as_str().to_string()),
            status.path.display().to_string(),
            status.writable,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (container, parent_cgroup, parent_cgroup_writable) =
        (None, "/sys/fs/cgroup/bee".to_string(), false);

    let seatbelt_available = crate::seatbelt::probe_available();

    BackendSupport {
        ebpf,
        landlock_abi,
        landlock_userns,
        seccomp_filter,
        seatbelt_available,
        container,
        parent_cgroup,
        parent_cgroup_writable,
    }
}

/// Result of the support probe. Enforcement is available only when every gate passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Support {
    /// Kernel ≥ 5.7.
    pub kernel_ok: bool,
    /// `bpf` is in the active LSM list (`/sys/kernel/security/lsm`).
    pub bpf_lsm_active: bool,
    /// cgroup v2 unified hierarchy is mounted.
    pub cgroup_v2: bool,
    /// bee's compiled-in kernel struct offsets match the running kernel's BTF (`kbtf`). A mismatch
    /// means the eBPF probe would read the wrong fields and fail **open**, so this is a hard gate.
    pub offsets_ok: bool,
    /// Detected kernel version (major, minor), if parseable.
    pub kernel_version: Option<(u32, u32)>,
    /// First failing gate's human-readable reason, if any.
    pub reason: Option<String>,
}

impl Support {
    /// All gates pass → bee may attach and enforce.
    pub fn is_supported(&self) -> bool {
        self.kernel_ok && self.bpf_lsm_active && self.cgroup_v2 && self.offsets_ok
    }
}

impl fmt::Display for Support {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = |b: bool| if b { "PASS" } else { "FAIL" };
        writeln!(
            f,
            "kernel>=5.7      [{}] {}",
            mark(self.kernel_ok),
            self.kernel_version
                .map(|(a, b)| format!("{a}.{b}"))
                .unwrap_or_else(|| "unknown".into())
        )?;
        writeln!(f, "bpf in LSM list  [{}]", mark(self.bpf_lsm_active))?;
        writeln!(f, "cgroup v2        [{}]", mark(self.cgroup_v2))?;
        write!(f, "kernel offsets   [{}]", mark(self.offsets_ok))?;
        if let Some(r) = &self.reason {
            write!(f, "\n=> {r}")?;
        }
        Ok(())
    }
}

/// Parse a kernel `uname -r` release string into `(major, minor)`.
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut it = release.split(['.', '-', '_']);
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    Some((major, minor))
}

/// Is `(major, minor)` at least `MIN_KERNEL`?
pub fn kernel_meets_min(v: (u32, u32)) -> bool {
    v >= MIN_KERNEL
}

/// Does the `/sys/kernel/security/lsm` contents contain an exact `bpf` token?
/// `CONFIG_BPF_LSM=y` alone is insufficient — `bpf` must be in the *active* list (research R3).
pub fn lsm_list_has_bpf(contents: &str) -> bool {
    contents.trim().split(',').any(|tok| tok.trim() == "bpf")
}

/// Probe the running kernel. Any failure leaves `is_supported() == false` (fail-closed).
pub fn detect() -> Support {
    let kernel_version = read_kernel_release().and_then(|r| parse_kernel_version(&r));
    let kernel_ok = kernel_version.map(kernel_meets_min).unwrap_or(false);

    let bpf_lsm_active = std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|s| lsm_list_has_bpf(&s))
        .unwrap_or(false);

    // cgroup v2 unified hierarchy exposes cgroup.controllers at the mount root.
    let cgroup_v2 = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();

    // Validate compiled kernel struct offsets against the running kernel's BTF (fail-closed: a
    // mismatch would make the eBPF probe read the wrong fields and fail open).
    #[cfg(target_os = "linux")]
    let offset_check = crate::kbtf::check_running();
    #[cfg(not(target_os = "linux"))]
    let offset_check: Result<(), String> = Err("eBPF LSM is only supported on Linux".into());
    let offsets_ok = offset_check.is_ok();
    let offset_reason = offset_check.err();

    let reason = if !kernel_ok {
        Some(format!(
            "kernel {} is below the required {}.{} for BPF LSM",
            kernel_version
                .map(|(a, b)| format!("{a}.{b}"))
                .unwrap_or_else(|| "unknown".into()),
            MIN_KERNEL.0,
            MIN_KERNEL.1
        ))
    } else if !bpf_lsm_active {
        Some(
            "'bpf' is not in the active LSM list (/sys/kernel/security/lsm); add 'lsm=...,bpf' to \
             the kernel cmdline and reboot"
                .into(),
        )
    } else if !cgroup_v2 {
        Some("cgroup v2 unified hierarchy is not mounted at /sys/fs/cgroup".into())
    } else if !offsets_ok {
        offset_reason
    } else {
        None
    };

    Support {
        kernel_ok,
        bpf_lsm_active,
        cgroup_v2,
        offsets_ok,
        kernel_version,
        reason,
    }
}

fn read_kernel_release() -> Option<String> {
    // /proc/sys/kernel/osrelease is the release string without a syscall.
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing() {
        assert_eq!(
            parse_kernel_version("6.6.114.1-microsoft-standard-WSL2"),
            Some((6, 6))
        );
        assert_eq!(parse_kernel_version("5.7.0"), Some((5, 7)));
        assert_eq!(parse_kernel_version("5.15.0-generic"), Some((5, 15)));
        assert_eq!(parse_kernel_version("garbage"), None);
    }

    #[test]
    fn min_kernel_boundary() {
        assert!(!kernel_meets_min((5, 6)));
        assert!(kernel_meets_min((5, 7)));
        assert!(kernel_meets_min((6, 1)));
        assert!(!kernel_meets_min((4, 19)));
    }

    #[test]
    fn lsm_token_matching() {
        assert!(lsm_list_has_bpf("lockdown,capability,yama,apparmor,bpf"));
        assert!(lsm_list_has_bpf("bpf"));
        assert!(!lsm_list_has_bpf("lockdown,capability,yama,apparmor"));
        // Must be an exact token, not a substring of another LSM name.
        assert!(!lsm_list_has_bpf("lockdown,bpfcontain,yama"));
    }

    #[test]
    fn unsupported_when_all_fail() {
        let s = Support {
            kernel_ok: false,
            bpf_lsm_active: false,
            cgroup_v2: false,
            offsets_ok: false,
            kernel_version: Some((5, 4)),
            reason: Some("old kernel".into()),
        };
        assert!(!s.is_supported());
    }

    #[test]
    fn sandbox_backend_parse_and_display() {
        for (raw, expected) in [
            ("ebpf", SandboxBackend::Ebpf),
            ("EBPF", SandboxBackend::Ebpf),
            ("landlock", SandboxBackend::Landlock),
            ("seatbelt", SandboxBackend::Seatbelt),
            ("host", SandboxBackend::Host),
        ] {
            let parsed: SandboxBackend = raw.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), expected.as_str());
        }
        assert!("bogus".parse::<SandboxBackend>().is_err());
    }

    #[test]
    fn backend_support_reports_each_backend() {
        let ebpf = Support {
            kernel_ok: true,
            bpf_lsm_active: false,
            cgroup_v2: true,
            offsets_ok: true,
            kernel_version: Some((6, 8)),
            reason: Some("no bpf".into()),
        };
        let bs = BackendSupport {
            ebpf,
            landlock_abi: Some(4),
            landlock_userns: false,
            seccomp_filter: true,
            seatbelt_available: false,
            container: Some("docker".into()),
            parent_cgroup: "/sys/fs/cgroup/bee".into(),
            parent_cgroup_writable: false,
        };
        assert!(!bs.is_backend_supported(SandboxBackend::Ebpf));
        assert!(bs.is_backend_supported(SandboxBackend::Landlock));
        assert!(!bs.is_backend_supported(SandboxBackend::Seatbelt));
        assert!(bs.is_backend_supported(SandboxBackend::Host));
        let rendered = bs.to_string();
        assert!(rendered.contains("landlock         [PASS] ABI v4"));
        assert!(rendered.contains("seccomp filter   [PASS]"));
        assert!(rendered.contains("macos seatbelt   [FAIL]"));
        assert!(rendered.contains(
            "cgroup parent    [INFO] /sys/fs/cgroup/bee (writable: no; container: docker)"
        ));
    }

    #[test]
    fn unwritable_parent_cgroup_is_informational_and_does_not_fail_ebpf_support() {
        let ebpf = Support {
            kernel_ok: true,
            bpf_lsm_active: true,
            cgroup_v2: true,
            offsets_ok: true,
            kernel_version: Some((6, 8)),
            reason: None,
        };
        let bs = BackendSupport {
            ebpf,
            landlock_abi: Some(4),
            landlock_userns: true,
            seccomp_filter: true,
            seatbelt_available: false,
            container: None,
            parent_cgroup: "/sys/fs/cgroup/bee".into(),
            parent_cgroup_writable: false,
        };
        assert!(bs.ebpf.is_supported());
        assert!(bs.is_backend_supported(SandboxBackend::Ebpf));
        assert!(bs.to_string().contains(
            "cgroup parent    [INFO] /sys/fs/cgroup/bee (writable: no; container: none)"
        ));
    }
}
