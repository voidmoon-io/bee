//! Unprivileged Linux Landlock + seccomp sandbox plan and fork-safe enforcer.
//!
//! Zero external crate dependencies: invokes Linux Landlock syscalls (`444`/`445`/`446`, identical
//! on `x86_64` and `aarch64`) directly via [`libc::syscall`] and pairs them with
//! [`crate::seccomp::SeccompFilter`].
//!
//! ## Fail-closed semantics
//! * Refuses `Mode::Observe`, enabled exfiltration detection, unresolved `[policy.http]` proxy
//!   loopbacks, non-prefix glob rules (`Postfix`, `Segment`, `BoundedStar`), network rules on
//!   Landlock ABI < 4, unidentified inode pins, and deny-only policies with no explicit allow rules.
//! * Detects nested carve-outs (e.g. `:project_root/.git = read` or `:project_root/.bee = deny`
//!   under `:project_root = write`). When unprivileged user/mount namespaces are available, records
//!   read-only bind mounts and empty `tmpfs` masks applied before `landlock_restrict_self`. When
//!   unprivileged userns is restricted (e.g. Ubuntu 24.04 `kernel.apparmor_restrict_unprivileged_userns = 1`),
//!   refuses to start rather than silently dropping the carve-out.
//! * Network rules on Landlock ABI v4 mediate outbound TCP at **port granularity** (not IP
//!   granularity) and are paired with seccomp rules blocking `AF_UNIX`, UDP `SOCK_DGRAM`, and
//!   addressed `sendto`.

use std::ffi::{CString, OsStr};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use bee_common::AccessMode;
use bee_core::{CompiledPolicy, ExecIdentity, FsPrimitive, Mode};
use thiserror::Error;

use crate::seccomp::SeccompFilter;
use crate::spawn::{hardened_command_with_hooks, SpawnError};

/// Linux Landlock syscall numbers (identical on `x86_64` and `aarch64`).
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

/// Linux mount API syscall numbers (Linux 5.2+, identical on `x86_64` and `aarch64`), used to
/// mask denied regular files with an invisible detached `0000`-mode empty tmpfs file.
const SYS_OPEN_TREE: libc::c_long = 428;
const SYS_MOVE_MOUNT: libc::c_long = 429;
const SYS_FSOPEN: libc::c_long = 430;
const SYS_FSCONFIG: libc::c_long = 431;
const SYS_FSMOUNT: libc::c_long = 432;

const FSOPEN_CLOEXEC: u32 = 0x0000_0001;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u32 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u32 = 0x0000_0004;
const MOUNT_ATTR_NOEXEC: u32 = 0x0000_0008;
const OPEN_TREE_CLONE: u32 = 1;
const OPEN_TREE_CLOEXEC: u32 = libc::O_CLOEXEC as u32;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;

/// Linux UAPI `struct statfs` (`<asm-generic/statfs.h>`, identical on `x86_64` and `aarch64`).
/// Used with `SYS_statfs` because `libc::statfs` hides `f_flags` inside private `f_spare` padding.
#[repr(C)]
struct LinuxStatfs {
    f_type: libc::c_long,
    f_bsize: libc::c_long,
    f_blocks: libc::c_long,
    f_bfree: libc::c_long,
    f_bavail: libc::c_long,
    f_files: libc::c_long,
    f_ffree: libc::c_long,
    f_fsid: [i32; 2],
    f_namelen: libc::c_long,
    f_frsize: libc::c_long,
    f_flags: libc::c_long,
    f_spare: [libc::c_long; 4],
}

const _: () = assert!(std::mem::size_of::<LinuxStatfs>() == std::mem::size_of::<libc::statfs>());

/// Mount flags that Linux locks inside unprivileged user namespaces (`MNT_LOCK_*`): omitting an
/// already-set flag during `MS_BIND | MS_REMOUNT | MS_RDONLY` causes the kernel to return `EPERM`.
const PRESERVE_MOUNT_FLAGS: libc::c_ulong = libc::MS_NOSUID
    | libc::MS_NODEV
    | libc::MS_NOEXEC
    | libc::MS_SYNCHRONOUS
    | libc::MS_NOATIME
    | libc::MS_NODIRATIME
    | libc::MS_RELATIME;

/// `landlock_create_ruleset` flag to query the highest supported ABI version.
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

/// `landlock_add_rule` rule types (`enum landlock_rule_type`).
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

/// Landlock filesystem access flags (`<linux/landlock.h>`).
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI >= 2
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI >= 3

/// Landlock network access flags (ABI >= 4).
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Subset of FS rights valid when adding a `PATH_BENEATH` rule on a non-directory inode.
const FILE_ACCESS_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE;

/// Directory read-only rights.
const READ_ACCESS_DIR: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

/// Full read + write rights for writable paths (intersected with ABI-handled bits).
const WRITE_ACCESS_ALL: u64 = LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

/// Standard runtime binary/library directories (granted EXECUTE only when `compiled.exec` is empty;
/// granted read-only when an explicit exec allowlist is active).
const RUNTIME_EXEC_DIRS: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin"];

/// Minimal non-executable read-only runtime files/dirs needed by dynamically linked binaries.
/// Never includes `/home`, `/root`, `~`, or `/tmp`.
const RUNTIME_RO_PATHS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.preload",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/ssl",
    "/dev/zero",
    "/dev/urandom",
];

/// Dynamic linkers permitted to execute when an explicit exec allowlist is active so dynamically
/// linked allowlisted binaries can start.
const DYNAMIC_LINKERS: &[&str] = &[
    "/lib64/ld-linux-x86-64.so.2",
    "/usr/lib64/ld-linux-x86-64.so.2",
    "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
    "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
];

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// How a nested carve-out beneath a broader allow rule is enforced via mount namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskKind {
    /// Carve a read-only subtree out of a writable parent (`MS_BIND | MS_REMOUNT | MS_RDONLY`).
    ReadOnlyBind,
    /// Hide a denied subtree beneath an allowed parent (empty read-only `tmpfs`).
    EmptyTmpfs,
}

/// One mount-namespace mask required to enforce a nested carve-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountMask {
    pub path: PathBuf,
    pub kind: MaskKind,
}

/// One filesystem allow grant compiled into a [`LandlockPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockFsGrant {
    pub path: PathBuf,
    pub writable: bool,
}

/// One allowlisted executable compiled into a [`LandlockPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockExecRule {
    pub path: PathBuf,
    pub pin_inode: bool,
    pub identity: Option<ExecIdentity>,
}

/// Why a [`CompiledPolicy`] cannot be faithfully enforced by Landlock + seccomp.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LandlockPlanError {
    #[error("Landlock ABI v1+ is required, but this kernel reported ABI {abi}")]
    UnsupportedAbi { abi: u32 },
    #[error(
        "Landlock backend cannot enforce observe mode (Landlock has no dry-run/audit-only mode)"
    )]
    ObserveModeUnsupported,
    #[error("Landlock backend cannot enforce enabled exfiltration detection")]
    UnsupportedExfiltration,
    #[error(
        "Landlock backend cannot enforce [policy.http] proxy loopback scope \
         (use --sandbox ebpf or pass --http-scope-advisory)"
    )]
    ProxyLoopbackUnsupported,
    #[error(
        "Landlock backend cannot enforce [policy.limits] cgroup v2 resource limits \
         (use --sandbox ebpf)"
    )]
    UnsupportedLimits,
    #[error(
        "Landlock backend cannot enforce filesystem {kind} rule '{target}' \
         (only prefix rules are supported)"
    )]
    UnsupportedRule { kind: &'static str, target: String },
    #[error("Landlock backend requires ABI v4+ for network egress rules (kernel has ABI {abi})")]
    NetworkRequiresAbiV4 { abi: u32 },
    #[error("inode-pinned executable '{target}' has no resolved identity")]
    UnidentifiedPin { target: String },
    #[error(
        "Landlock backend cannot enforce nested carve-out '{carved_out}' under '{parent}': \
         unprivileged mount namespaces are restricted on this host \
         (e.g. kernel.apparmor_restrict_unprivileged_userns=1); \
         use --sandbox ebpf or narrow the policy to non-overlapping directories"
    )]
    NestedCarveoutUnavailable { parent: String, carved_out: String },
    #[error(
        "Landlock backend cannot enforce allow rule '{child}' beneath masked carve-out '{mask}'"
    )]
    NestedOverrideUnderMask { mask: String, child: String },
    #[error(
        "Landlock backend cannot enforce a deny-only filesystem policy with no explicit \
         read/write allow grants"
    )]
    DenyOnlyPolicyUnsupported,
}

/// A validated, immutable Landlock + seccomp enforcement plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPlan {
    pub abi: u32,
    pub fs_grants: Vec<LandlockFsGrant>,
    pub runtime_exec_dirs: Vec<PathBuf>,
    pub runtime_ro_paths: Vec<PathBuf>,
    pub allow_dev_null: bool,
    pub allow_proc_self: bool,
    pub exec_allow: Vec<LandlockExecRule>,
    pub dynamic_linkers: Vec<PathBuf>,
    /// Optional harness binary (`bee`) allowed to execute for internal workers when `exec_allow` is
    /// empty (used by session sandboxes, never by `bee exec`).
    pub harness_exe: Option<PathBuf>,
    /// Unique sorted TCP egress ports (ABI v4+; port-granularity, not IP-granularity).
    pub net_ports: Vec<u16>,
    /// Nested carve-out masks (non-empty only when `userns_available == true`).
    pub mount_masks: Vec<MountMask>,
    pub seccomp: SeccompFilter,
}

impl LandlockPlan {
    /// Prepare a Landlock + seccomp plan against explicit kernel capabilities `(abi, userns_available)`.
    /// Pure: performs no kernel or filesystem I/O so unit tests can exercise every refusal gate.
    pub fn prepare(
        compiled: &CompiledPolicy,
        abi: u32,
        userns_available: bool,
    ) -> Result<Self, LandlockPlanError> {
        if abi < 1 {
            return Err(LandlockPlanError::UnsupportedAbi { abi });
        }
        if compiled.mode == Mode::Observe {
            return Err(LandlockPlanError::ObserveModeUnsupported);
        }
        if compiled.exfiltration_enabled {
            return Err(LandlockPlanError::UnsupportedExfiltration);
        }
        if compiled.proxy_loopback_required {
            return Err(LandlockPlanError::ProxyLoopbackUnsupported);
        }
        if !compiled.limits.is_empty() {
            return Err(LandlockPlanError::UnsupportedLimits);
        }
        if !compiled.net.is_empty() && abi < 4 {
            return Err(LandlockPlanError::NetworkRequiresAbiV4 { abi });
        }

        // Validate executable pins up front (fail closed if a pin lacks an identity).
        let mut exec_allow = Vec::with_capacity(compiled.exec.len());
        for rule in &compiled.exec {
            if rule.pin_inode && rule.identity.is_none() {
                return Err(LandlockPlanError::UnidentifiedPin {
                    target: display_bytes(&rule.path),
                });
            }
            exec_allow.push(LandlockExecRule {
                path: PathBuf::from(OsStr::from_bytes(&rule.path)),
                pin_inode: rule.pin_inode,
                identity: rule.identity,
            });
        }

        // Lower filesystem primitives: only Prefix rules are enforceable by Landlock.
        // Deduplicate exact same normalized path with last-rule-wins (matching eBPF plan semantics).
        let mut normalized: Vec<(PathBuf, AccessMode)> = Vec::with_capacity(compiled.fs.len());
        for prim in &compiled.fs {
            let (raw_path, mode) = match prim {
                FsPrimitive::Prefix { path, mode, .. } => (path.as_slice(), *mode),
                FsPrimitive::Postfix { suffix, .. } => {
                    return Err(LandlockPlanError::UnsupportedRule {
                        kind: "postfix",
                        target: display_bytes(suffix),
                    });
                }
                FsPrimitive::Segment { name, .. } => {
                    return Err(LandlockPlanError::UnsupportedRule {
                        kind: "segment",
                        target: display_bytes(name),
                    });
                }
                FsPrimitive::BoundedStar { pattern, .. } => {
                    return Err(LandlockPlanError::UnsupportedRule {
                        kind: "bounded-star",
                        target: display_bytes(pattern),
                    });
                }
            };
            let path = normalize_path(Path::new(OsStr::from_bytes(raw_path)));
            if let Some(pos) = normalized.iter().position(|(p, _)| *p == path) {
                normalized.remove(pos);
            }
            normalized.push((path, mode));
        }

        let mut fs_grants: Vec<LandlockFsGrant> = Vec::new();
        let mut deny_paths: Vec<PathBuf> = Vec::new();
        for (path, mode) in normalized {
            if mode.is_deny() {
                deny_paths.push(path);
            } else {
                fs_grants.push(LandlockFsGrant {
                    path,
                    writable: mode.contains(AccessMode::WRITE),
                });
            }
        }

        if fs_grants.is_empty() && !deny_paths.is_empty() {
            return Err(LandlockPlanError::DenyOnlyPolicyUnsupported);
        }

        // Detect nested carve-outs: a more-restrictive Prefix rule strictly beneath a broader grant.
        let mut mount_masks: Vec<(PathBuf, PathBuf, MaskKind)> = Vec::new();
        for parent in &fs_grants {
            for deny in &deny_paths {
                if is_strict_descendant(&parent.path, deny) {
                    mount_masks.push((parent.path.clone(), deny.clone(), MaskKind::EmptyTmpfs));
                }
            }
            if parent.writable {
                for child in &fs_grants {
                    if !child.writable && is_strict_descendant(&parent.path, &child.path) {
                        mount_masks.push((
                            parent.path.clone(),
                            child.path.clone(),
                            MaskKind::ReadOnlyBind,
                        ));
                    }
                }
            }
        }

        // Filter minimal system runtime paths against policy DENY rules.
        let mut runtime_exec_dirs = Vec::new();
        for raw in RUNTIME_EXEC_DIRS {
            let rp = PathBuf::from(raw);
            if deny_paths.iter().any(|d| path_covers(d, &rp)) {
                continue;
            }
            for d in deny_paths.iter().filter(|d| is_strict_descendant(&rp, d)) {
                mount_masks.push((rp.clone(), d.clone(), MaskKind::EmptyTmpfs));
            }
            runtime_exec_dirs.push(rp);
        }

        let mut runtime_ro_paths = Vec::new();
        for raw in RUNTIME_RO_PATHS {
            let rp = PathBuf::from(raw);
            if deny_paths.iter().any(|d| path_covers(d, &rp)) {
                continue;
            }
            for d in deny_paths.iter().filter(|d| is_strict_descendant(&rp, d)) {
                mount_masks.push((rp.clone(), d.clone(), MaskKind::EmptyTmpfs));
            }
            runtime_ro_paths.push(rp);
        }

        let dev_null = Path::new("/dev/null");
        let allow_dev_null = !deny_paths.iter().any(|d| path_covers(d, dev_null));

        let proc_self = Path::new("/proc/self");
        let allow_proc_self = !deny_paths.iter().any(|d| path_covers(d, proc_self));

        let dynamic_linkers = if exec_allow.is_empty() {
            Vec::new()
        } else {
            DYNAMIC_LINKERS
                .iter()
                .map(PathBuf::from)
                .filter(|p| !deny_paths.iter().any(|d| path_covers(d, p)))
                .collect()
        };

        // Deduplicate mount masks (EmptyTmpfs wins over ReadOnlyBind on the same path) and sort
        // shallowest-first so outer masks are mounted before inner ones.
        let mut deduped_masks: Vec<(PathBuf, PathBuf, MaskKind)> = Vec::new();
        for (parent, target, kind) in mount_masks {
            if let Some(existing) = deduped_masks.iter_mut().find(|(_, t, _)| *t == target) {
                if kind == MaskKind::EmptyTmpfs {
                    existing.2 = MaskKind::EmptyTmpfs;
                }
            } else {
                deduped_masks.push((parent, target, kind));
            }
        }
        deduped_masks.sort_by(|a, b| {
            path_depth(&a.1)
                .cmp(&path_depth(&b.1))
                .then_with(|| a.1.cmp(&b.1))
        });

        // Verify no allow grant sits beneath an incompatible mask (e.g. `.bee/scan = write` under
        // `.bee = deny` when `:project_root = write`).
        for (_, mask_path, kind) in &deduped_masks {
            for grant in &fs_grants {
                if is_strict_descendant(mask_path, &grant.path) {
                    let incompatible = match kind {
                        MaskKind::EmptyTmpfs => true,
                        MaskKind::ReadOnlyBind => grant.writable,
                    };
                    if incompatible {
                        return Err(LandlockPlanError::NestedOverrideUnderMask {
                            mask: mask_path.display().to_string(),
                            child: grant.path.display().to_string(),
                        });
                    }
                }
            }
        }

        // Fail closed when nested carve-outs are required but unprivileged userns is unavailable.
        if let Some((parent, carved_out, _)) = deduped_masks.first() {
            if !userns_available {
                return Err(LandlockPlanError::NestedCarveoutUnavailable {
                    parent: parent.display().to_string(),
                    carved_out: carved_out.display().to_string(),
                });
            }
        }

        let final_masks = deduped_masks
            .into_iter()
            .map(|(_, path, kind)| MountMask { path, kind })
            .collect();

        let mut net_ports: Vec<u16> = compiled.net.iter().map(|n| n.port).collect();
        net_ports.sort_unstable();
        net_ports.dedup();
        let network_enforced = !net_ports.is_empty();

        Ok(Self {
            abi,
            fs_grants,
            runtime_exec_dirs,
            runtime_ro_paths,
            allow_dev_null,
            allow_proc_self,
            exec_allow,
            dynamic_linkers,
            harness_exe: None,
            net_ports,
            mount_masks: final_masks,
            seccomp: SeccompFilter::for_policy(network_enforced),
        })
    }

    /// Probe the running kernel's Landlock ABI and userns availability, then prepare the plan.
    pub fn prepare_host(compiled: &CompiledPolicy) -> Result<Self, LandlockPlanError> {
        let abi = probe_abi().ok_or(LandlockPlanError::UnsupportedAbi { abi: 0 })?;
        let userns = probe_userns();
        Self::prepare(compiled, abi, userns)
    }

    /// Allow executing `exe` (the `bee` binary itself) when no explicit exec allowlist is active,
    /// so internal worker subcommands (`bee file-worker`, `bee search-worker`, ...) can start even
    /// when `bee` resides outside `/usr`/`/bin`.
    pub fn with_harness_exe(mut self, exe: PathBuf) -> Self {
        if self.exec_allow.is_empty() {
            self.harness_exe = Some(exe);
        }
        self
    }

    /// Whether network egress restrictions are active (ABI v4 TCP connect + seccomp UDP/Unix deny).
    pub fn network_enforced(&self) -> bool {
        !self.net_ports.is_empty()
    }

    /// Build the Landlock ruleset file descriptor in the parent process (`FD_CLOEXEC` set).
    ///
    /// Opens each target path with `O_PATH | O_CLOEXEC`, verifies inode pins via `fstat` before
    /// adding exec rules, adds all FS and TCP port rules, and closes every path fd before returning
    /// the single ruleset fd.
    pub fn build_ruleset_fd(&self) -> io::Result<OwnedFd> {
        let handled_fs = handled_access_fs(self.abi);
        let handled_net = if self.network_enforced() {
            LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        };
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        // ABI < 4 kernels only know the 8-byte `handled_access_fs` struct layout.
        let attr_size = if handled_net != 0 {
            std::mem::size_of::<LandlockRulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };
        // SAFETY: valid pointer + size for `landlock_create_ruleset`.
        let raw_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: syscall returned a newly created owned fd.
        let ruleset = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
        // Ensure the ruleset fd is closed on `execve` so it never leaks into the sandboxed child.
        // SAFETY: valid fd, F_SETFD takes one integer flag.
        if unsafe { libc::fcntl(ruleset.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }

        // 1. Runtime binary/library dirs.
        let runtime_dir_access = if self.exec_allow.is_empty() {
            (READ_ACCESS_DIR | LANDLOCK_ACCESS_FS_EXECUTE) & handled_fs
        } else {
            READ_ACCESS_DIR & handled_fs
        };
        for dir in &self.runtime_exec_dirs {
            add_path_rule_optional(ruleset.as_raw_fd(), dir, runtime_dir_access, handled_fs)?;
        }

        // 2. Runtime read-only files/dirs.
        let ro_access = READ_ACCESS_DIR & handled_fs;
        for path in &self.runtime_ro_paths {
            add_path_rule_optional(ruleset.as_raw_fd(), path, ro_access, handled_fs)?;
        }

        // 3. `/dev/null` (read + write + truncate for shell redirections, unless denied).
        if self.allow_dev_null {
            let null_access = (LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_TRUNCATE)
                & handled_fs;
            add_path_rule_optional(
                ruleset.as_raw_fd(),
                Path::new("/dev/null"),
                null_access,
                handled_fs,
            )?;
        }

        // 4. Policy filesystem grants.
        for grant in &self.fs_grants {
            let access = if grant.writable {
                WRITE_ACCESS_ALL & handled_fs
            } else {
                READ_ACCESS_DIR & handled_fs
            };
            add_path_rule_optional(ruleset.as_raw_fd(), &grant.path, access, handled_fs)?;
        }

        // 5. Explicit exec allowlist (O_PATH + inode pin verification) + dynamic linkers.
        let exec_access = (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE) & handled_fs;
        if !self.exec_allow.is_empty() {
            for rule in &self.exec_allow {
                add_exec_rule_verified(ruleset.as_raw_fd(), rule, exec_access, handled_fs)?;
            }
            for linker in &self.dynamic_linkers {
                add_path_rule_optional(ruleset.as_raw_fd(), linker, exec_access, handled_fs)?;
            }
        } else if let Some(exe) = &self.harness_exe {
            add_path_rule_optional(ruleset.as_raw_fd(), exe, exec_access, handled_fs)?;
        }

        // 6. Network TCP connect port rules (ABI >= 4).
        for &port in &self.net_ports {
            let net_attr = LandlockNetPortAttr {
                allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                port: u64::from(port),
            };
            // SAFETY: valid ruleset fd and `LandlockNetPortAttr` pointer.
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset.as_raw_fd(),
                    LANDLOCK_RULE_NET_PORT,
                    &net_attr as *const LandlockNetPortAttr,
                    0u32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(ruleset)
    }

    /// Build a hardened [`Command`] that applies mount masks (if any), `pre_exec_hardening`,
    /// `drop_privileges`, `landlock_restrict_self`, and [`SeccompFilter::apply`] before `execve`.
    pub fn command(&self, program: &str, args: &[String]) -> Result<Command, SpawnError> {
        let ruleset_fd = self.build_ruleset_fd()?;
        let prepared_masks = prepare_mount_masks(&self.mount_masks, &self.fs_grants)?;
        let seccomp = self.seccomp.clone();
        let allow_proc_self = self.allow_proc_self;
        let handled_fs = handled_access_fs(self.abi);

        let pre_harden = if prepared_masks.is_some() {
            Some(move || {
                if let Some(masks) = &prepared_masks {
                    apply_mount_masks(masks)?;
                }
                Ok(())
            })
        } else {
            None
        };

        let post_harden = move || {
            // Add `/proc/self` inside the forked child so it binds to the child's own `/proc/<pid>`,
            // not the parent's. Raw syscalls only — 100% async-signal-safe.
            if allow_proc_self {
                add_proc_self_raw(ruleset_fd.as_raw_fd(), READ_ACCESS_DIR & handled_fs)?;
            }
            // SAFETY: PR_SET_NO_NEW_PRIVS was already set by `drop_privileges()`, and `ruleset_fd`
            // is a valid open Landlock ruleset descriptor.
            let rc =
                unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd.as_raw_fd(), 0u32) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            seccomp.apply()?;
            Ok(())
        };

        hardened_command_with_hooks(program, args, pre_harden, Some(post_harden))
    }
}

/// Probe the highest Landlock ABI version supported by the running kernel (`None` if disabled or
/// unavailable).
pub fn probe_abi() -> Option<u32> {
    // SAFETY: null attr + size 0 with `LANDLOCK_CREATE_RULESET_VERSION` queries the ABI version
    // without allocating any kernel object or changing process state.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        Some(rc as u32)
    } else {
        None
    }
}

/// Probe whether unprivileged `unshare(CLONE_NEWUSER | CLONE_NEWNS)` + `uid_map`/`gid_map` setup
/// succeeds on this host.
///
/// Runs inside a short-lived forked child using only async-signal-safe syscalls so the calling
/// process's namespaces are never mutated and multithreaded callers remain safe.
///
/// The child first makes itself non-dumpable, because every session command does that to the
/// harness before it prepares a sandbox (and forked tool children inherit it). Probing from that
/// state keeps `bee check` honest: it answers whether a session can set up mount masks, not
/// whether a fresh dumpable process could.
pub fn probe_userns() -> bool {
    // SAFETY: `geteuid` is a side-effect-free syscall with no preconditions.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` is a side-effect-free syscall with no preconditions.
    let gid = unsafe { libc::getegid() };
    let uid_map = format!("{uid} {uid} 1\n");
    let gid_map = format!("{gid} {gid} 1\n");

    // SAFETY: child executes only raw syscalls + `_exit` (no allocator, no locks).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        // SAFETY: PR_SET_DUMPABLE takes one integer argument; the rest are ignored.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            // SAFETY: async-signal-safe termination of the forked probe child.
            unsafe { libc::_exit(1) };
        }
        let code = match setup_userns_raw(uid_map.as_bytes(), gid_map.as_bytes()) {
            Ok(()) => 0,
            Err(_) => 1,
        };
        // SAFETY: async-signal-safe termination of the forked probe child.
        unsafe { libc::_exit(code) };
    }

    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: valid pid and writable status.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        }
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return false;
    }
}

/// One pre-encoded mount mask plus its intermediate ancestor directories strictly beneath the
/// shallowest covering writable grant (checked shallowest-first with `lstat` so a symlink planted
/// at an intermediate component beneath a writable root fails closed with `ELOOP`).
struct PreparedMaskEntry {
    ancestors: Vec<CString>,
    path: CString,
    kind: MaskKind,
}

/// Pre-formatted, fork-safe mount mask payloads built in the parent process.
struct PreparedMasks {
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    entries: Vec<PreparedMaskEntry>,
}

fn prepare_mount_masks(
    masks: &[MountMask],
    fs_grants: &[LandlockFsGrant],
) -> io::Result<Option<PreparedMasks>> {
    if masks.is_empty() {
        return Ok(None);
    }
    // SAFETY: `geteuid` is a side-effect-free syscall with no preconditions.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` is a side-effect-free syscall with no preconditions.
    let gid = unsafe { libc::getegid() };
    let mut entries = Vec::with_capacity(masks.len());
    for m in masks {
        let mut ancestors = Vec::new();
        if let Some(writable_root) = fs_grants
            .iter()
            .filter(|g| g.writable && is_strict_descendant(&g.path, &m.path))
            .min_by_key(|g| path_depth(&g.path))
        {
            let mut cur = m.path.parent();
            while let Some(p) = cur {
                if !is_strict_descendant(&writable_root.path, p) {
                    break;
                }
                let c = CString::new(p.as_os_str().as_bytes()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "mount mask ancestor has NUL")
                })?;
                ancestors.push(c);
                cur = p.parent();
            }
            ancestors.reverse();
        }
        let path = CString::new(m.path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mount mask path has NUL"))?;
        entries.push(PreparedMaskEntry {
            ancestors,
            path,
            kind: m.kind,
        });
    }
    Ok(Some(PreparedMasks {
        uid_map: format!("{uid} {uid} 1\n").into_bytes(),
        gid_map: format!("{gid} {gid} 1\n").into_bytes(),
        entries,
    }))
}

/// Fork-safe user + mount namespace setup and carve-out masking.
fn apply_mount_masks(masks: &PreparedMasks) -> io::Result<()> {
    setup_userns_raw(&masks.uid_map, &masks.gid_map)?;

    // Prevent mount events from propagating outside the child's private mount namespace.
    // SAFETY: valid C string "/", standard MS_REC | MS_PRIVATE remount.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    'masks: for entry in &masks.entries {
        // Verify no intermediate component beneath a writable parent grant was replaced with a
        // symlink: `lstat(target)` alone only checks the leaf and would follow symlinked parents
        // out of the workspace.
        for anc in &entry.ancestors {
            let mut st = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: valid C string and writable stat buffer.
            if unsafe { libc::lstat(anc.as_ptr(), st.as_mut_ptr()) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    continue 'masks;
                }
                return Err(err);
            }
            // SAFETY: lstat succeeded.
            let st = unsafe { st.assume_init() };
            if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
        }

        let path = &entry.path;
        let kind = entry.kind;
        // Inspect the target without following symlinks: a symlink (including a dangling one) at a
        // carve-out path must fail closed rather than masking an attacker-chosen target or
        // silently skipping via ENOENT.
        let mut st = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: valid C string and writable stat buffer.
        if unsafe { libc::lstat(path.as_ptr(), st.as_mut_ptr()) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            return Err(err);
        }
        // SAFETY: lstat succeeded.
        let st = unsafe { st.assume_init() };
        let file_type = st.st_mode & libc::S_IFMT;
        if file_type == libc::S_IFLNK {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let is_dir = file_type == libc::S_IFDIR;

        match kind {
            MaskKind::ReadOnlyBind => {
                let bind_flags = if is_dir {
                    libc::MS_BIND | libc::MS_REC
                } else {
                    libc::MS_BIND
                };
                // SAFETY: valid C string path for self-bind mount.
                if unsafe {
                    libc::mount(
                        path.as_ptr(),
                        path.as_ptr(),
                        std::ptr::null(),
                        bind_flags,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                // Preserve any locked mount flags (e.g. nosuid/nodev/noexec/noatime/relatime) so
                // remounting read-only inside an unprivileged userns never fails with EPERM.
                let mut sfs = MaybeUninit::<LinuxStatfs>::uninit();
                let preserved =
                    // SAFETY: valid C string and writable `LinuxStatfs` buffer for `SYS_statfs`.
                    if unsafe { libc::syscall(libc::SYS_statfs, path.as_ptr(), sfs.as_mut_ptr()) }
                        == 0
                    {
                        // SAFETY: SYS_statfs succeeded.
                        let sfs = unsafe { sfs.assume_init() };
                        (sfs.f_flags as libc::c_ulong) & PRESERVE_MOUNT_FLAGS
                    } else {
                        0
                    };
                // SAFETY: remount the bind mount read-only, preserving locked mount flags.
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        path.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | preserved,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            MaskKind::EmptyTmpfs => {
                if is_dir {
                    // SAFETY: mount an empty read-only tmpfs over the denied directory subtree.
                    if unsafe {
                        libc::mount(
                            c"tmpfs".as_ptr(),
                            path.as_ptr(),
                            c"tmpfs".as_ptr(),
                            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                            c"size=0,mode=000".as_ptr().cast(),
                        )
                    } != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                } else {
                    mask_non_dir_inaccessible_raw(path)?;
                }
            }
        }
    }
    Ok(())
}

/// Fork-safe masking of a denied non-directory (regular file, FIFO, etc.): creates a zero-byte
/// `mode=0000` regular file inside a detached, invisible in-memory `tmpfs`, bind-mounts it onto
/// `target` via Linux's mount API (`fsopen`/`fsconfig`/`fsmount`/`open_tree`/`move_mount`), and
/// remounts it read-only. Leaves zero footprint on the host filesystem.
fn mask_non_dir_inaccessible_raw(target: &std::ffi::CStr) -> io::Result<()> {
    // SAFETY: valid C string and flags for `fsopen`.
    let fs_fd = unsafe { libc::syscall(SYS_FSOPEN, c"tmpfs".as_ptr(), FSOPEN_CLOEXEC) };
    if fs_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fs_fd = fs_fd as i32;
    // SAFETY: `fs_fd` is an open fsopen context; `FSCONFIG_CMD_CREATE` ignores null key/value pointers.
    let cfg_rc = unsafe {
        libc::syscall(
            SYS_FSCONFIG,
            fs_fd,
            FSCONFIG_CMD_CREATE,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_void>(),
            0i32,
        )
    };
    if cfg_rc != 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `fs_fd` is owned by this function and closed on error exit.
        unsafe { libc::close(fs_fd) };
        return Err(err);
    }
    // SAFETY: `fs_fd` is a finalized fsopen context ready to be instantiated with `fsmount`.
    let mnt_fd = unsafe {
        libc::syscall(
            SYS_FSMOUNT,
            fs_fd,
            FSMOUNT_CLOEXEC,
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
        )
    };
    // SAFETY: `fs_fd` is owned by this function and no longer needed after `fsmount`.
    unsafe { libc::close(fs_fd) };
    if mnt_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mnt_fd = mnt_fd as i32;

    // Create a zero-byte mode-0000 file inside the detached tmpfs.
    // SAFETY: `mnt_fd` is an open detached mount fd and `c"denied"` is a valid NUL-terminated name.
    let file_fd = unsafe {
        libc::openat(
            mnt_fd,
            c"denied".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o000 as libc::c_uint,
        )
    };
    if file_fd < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `mnt_fd` is owned by this function and closed on error exit.
        unsafe { libc::close(mnt_fd) };
        return Err(err);
    }
    // SAFETY: `file_fd` is an open regular file descriptor in our private tmpfs.
    let fchmod_rc = unsafe { libc::fchmod(file_fd, 0) };
    // SAFETY: `file_fd` is owned by this function and closed once permissions are set.
    unsafe { libc::close(file_fd) };
    if fchmod_rc != 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `mnt_fd` is owned by this function and closed on error exit.
        unsafe { libc::close(mnt_fd) };
        return Err(err);
    }

    // SAFETY: `mnt_fd` is an open mount fd containing `"denied"`, cloned as a detached mount tree.
    let tree_fd = unsafe {
        libc::syscall(
            SYS_OPEN_TREE,
            mnt_fd,
            c"denied".as_ptr(),
            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
        )
    };
    // SAFETY: `mnt_fd` is owned by this function and no longer needed after `open_tree`.
    unsafe { libc::close(mnt_fd) };
    if tree_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let tree_fd = tree_fd as i32;

    // `MOVE_MOUNT_T_SYMLINKS` is intentionally omitted so the kernel refuses to follow a trailing
    // symlink at `target` even if one raced in after `lstat`.
    // SAFETY: `tree_fd` is an open detached mount fd, and `c""` / `target` are valid C strings.
    let move_rc = unsafe {
        libc::syscall(
            SYS_MOVE_MOUNT,
            tree_fd,
            c"".as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    // SAFETY: `tree_fd` is owned by this function and closed after `move_mount`.
    unsafe { libc::close(tree_fd) };
    if move_rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `target` is a valid C string; `MS_BIND | MS_REMOUNT` accepts null source/fstype/data.
    let remount_rc = unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if remount_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Fork-safe `unshare(CLONE_NEWUSER | CLONE_NEWNS)` + `setgroups` + `uid_map`/`gid_map` writes.
///
/// Must run in a forked child, never in the harness itself: it briefly makes the calling process
/// dumpable (see [`write_id_maps_dumpable`]).
fn setup_userns_raw(uid_map: &[u8], gid_map: &[u8]) -> io::Result<()> {
    // SAFETY: standard Linux unshare flags.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    write_id_maps_dumpable(uid_map, gid_map)
}

/// Write `setgroups`, `uid_map` and `gid_map` for the calling process, which must already be in
/// its new user namespace.
///
/// The kernel owns a non-dumpable process's `/proc/<pid>` files as root (`task_dump_owner`). Every
/// session command makes the harness non-dumpable, and a forked child inherits that, so an
/// unprivileged child's open of its own `/proc/self/uid_map` fails with `EACCES`. A parent can't
/// write the maps for it either: the child's files are root-owned to the parent too. So the
/// child becomes dumpable for just these three writes and goes back to non-dumpable before
/// anything else runs, failing closed if it can't. During that window a same-uid process outside
/// any Landlock domain could ptrace the child (Yama permitting); a Landlock-sandboxed sibling
/// can't, because Landlock forbids ptrace of a process outside its domain.
fn write_id_maps_dumpable(uid_map: &[u8], gid_map: &[u8]) -> io::Result<()> {
    // SAFETY: PR_GET_DUMPABLE takes no arguments and only reads a process attribute.
    let was_dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } == 1;
    if !was_dumpable {
        // SAFETY: PR_SET_DUMPABLE takes one integer argument; the rest are ignored.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let written = write_id_maps(uid_map, gid_map);
    // SAFETY: as above; restoring the inherited non-dumpable state.
    if !was_dumpable && unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    written
}

fn write_id_maps(uid_map: &[u8], gid_map: &[u8]) -> io::Result<()> {
    // Writing "deny" to /proc/self/setgroups is required before writing gid_map unprivileged.
    if let Err(e) = raw_write_file(c"/proc/self/setgroups", b"deny") {
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(e);
        }
    }
    raw_write_file(c"/proc/self/uid_map", uid_map)?;
    raw_write_file(c"/proc/self/gid_map", gid_map)?;
    Ok(())
}

fn raw_write_file(path: &std::ffi::CStr, data: &[u8]) -> io::Result<()> {
    // SAFETY: valid C string, raw open/write/close (async-signal-safe).
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open for writing and `data` is valid for `data.len()` bytes.
    let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    let write_err = if written < 0 {
        Some(io::Error::last_os_error())
    } else if (written as usize) != data.len() {
        Some(io::Error::new(io::ErrorKind::WriteZero, "short proc write"))
    } else {
        None
    };
    // SAFETY: `fd` is owned by this function and closed before returning.
    unsafe { libc::close(fd) };
    match write_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Async-signal-safe helper run in `pre_exec` to grant `/proc/self` (the child's own proc dir).
fn add_proc_self_raw(ruleset_fd: i32, access: u64) -> io::Result<()> {
    if access == 0 {
        return Ok(());
    }
    // SAFETY: valid C string, O_PATH | O_CLOEXEC.
    let fd = unsafe { libc::open(c"/proc/self".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err);
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    // SAFETY: `ruleset_fd` is an open Landlock ruleset and `attr` is a valid repr(C) struct.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    let err = if rc != 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `fd` is owned by this function and closed after adding the rule.
    unsafe { libc::close(fd) };
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn handled_access_fs(abi: u32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

/// Open `path` with `O_PATH | O_CLOEXEC`, `fstat` it to mask directory-only rights off non-dirs,
/// and add a `PATH_BENEATH` rule. Skips cleanly if `path` does not exist (`ENOENT` / `ENOTDIR`).
fn add_path_rule_optional(
    ruleset_fd: i32,
    path: &Path,
    access: u64,
    handled_fs: u64,
) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: valid C string, O_PATH | O_CLOEXEC.
    let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) {
            return Ok(());
        }
        return Err(err);
    }
    // SAFETY: open returned an owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    add_fd_rule(ruleset_fd, fd.as_raw_fd(), access, handled_fs)
}

/// Open an allowlisted executable with `O_PATH | O_CLOEXEC`, verify its `(ino, dev)` pin if
/// `rule.pin_inode` is set (fail closed on mismatch!), and add its `PATH_BENEATH` rule.
fn add_exec_rule_verified(
    ruleset_fd: i32,
    rule: &LandlockExecRule,
    access: u64,
    handled_fs: u64,
) -> io::Result<()> {
    let c = CString::new(rule.path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "exec path contains NUL"))?;
    // SAFETY: valid C string, O_PATH | O_CLOEXEC.
    let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "cannot open allowlisted executable '{}': {}",
                rule.path.display(),
                io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: open returned an owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st = fstat_fd(fd.as_raw_fd())?;
    if rule.pin_inode {
        let expected = rule.identity.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "missing inode identity for pinned exec '{}'",
                    rule.path.display()
                ),
            )
        })?;
        let actual_ino = st.st_ino;
        let actual_dev = crate::resolve::kernel_dev(st.st_dev);
        if actual_ino != expected.ino || actual_dev != expected.dev {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "inode pin mismatch for '{}': expected (ino={}, dev={}), got (ino={}, dev={})",
                    rule.path.display(),
                    expected.ino,
                    expected.dev,
                    actual_ino,
                    actual_dev
                ),
            ));
        }
    }
    add_fd_rule_with_stat(ruleset_fd, fd.as_raw_fd(), &st, access, handled_fs)
}

fn fstat_fd(fd: i32) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded.
    Ok(unsafe { st.assume_init() })
}

fn add_fd_rule(ruleset_fd: i32, path_fd: i32, access: u64, handled_fs: u64) -> io::Result<()> {
    let st = fstat_fd(path_fd)?;
    add_fd_rule_with_stat(ruleset_fd, path_fd, &st, access, handled_fs)
}

fn add_fd_rule_with_stat(
    ruleset_fd: i32,
    path_fd: i32,
    st: &libc::stat,
    access: u64,
    handled_fs: u64,
) -> io::Result<()> {
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let effective = if is_dir {
        access & handled_fs
    } else {
        access & FILE_ACCESS_MASK & handled_fs
    };
    if effective == 0 {
        return Ok(());
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access: effective,
        parent_fd: path_fd,
    };
    // SAFETY: valid ruleset fd and `LandlockPathBeneathAttr` pointer.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn display_bytes(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn normalize_path(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > 1 {
        let trimmed = bytes.iter().rposition(|&b| b != b'/').map_or(1, |i| i + 1);
        PathBuf::from(OsStr::from_bytes(&bytes[..trimmed]))
    } else {
        path.to_path_buf()
    }
}

fn path_covers(ancestor: &Path, candidate: &Path) -> bool {
    candidate.starts_with(ancestor)
}

fn is_strict_descendant(parent: &Path, child: &Path) -> bool {
    child != parent && child.starts_with(parent)
}

fn path_depth(path: &Path) -> usize {
    path.components().count()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use bee_common::AccessMode;
    use bee_core::{CompiledExec, CompiledNet, CompiledPolicy, ExecIdentity, FsPrimitive, Mode};

    use super::*;

    fn prefix(path: &[u8], mode: AccessMode) -> FsPrimitive {
        FsPrimitive::Prefix {
            path: path.to_vec(),
            subtree: true,
            mode,
        }
    }

    #[test]
    fn refuses_unsupported_abi_observe_exfil_proxy_and_globs() {
        let base = CompiledPolicy {
            fs: vec![prefix(
                b"/tmp/work",
                AccessMode::READ.union(AccessMode::WRITE),
            )],
            ..CompiledPolicy::default()
        };
        assert_eq!(
            LandlockPlan::prepare(&base, 0, false).unwrap_err(),
            LandlockPlanError::UnsupportedAbi { abi: 0 }
        );

        let observe = CompiledPolicy {
            mode: Mode::Observe,
            ..base.clone()
        };
        assert_eq!(
            LandlockPlan::prepare(&observe, 4, true).unwrap_err(),
            LandlockPlanError::ObserveModeUnsupported
        );

        let exfil = CompiledPolicy {
            exfiltration_enabled: true,
            ..base.clone()
        };
        assert_eq!(
            LandlockPlan::prepare(&exfil, 4, true).unwrap_err(),
            LandlockPlanError::UnsupportedExfiltration
        );

        let proxy = CompiledPolicy {
            proxy_loopback_required: true,
            ..base.clone()
        };
        assert_eq!(
            LandlockPlan::prepare(&proxy, 4, true).unwrap_err(),
            LandlockPlanError::ProxyLoopbackUnsupported
        );

        for (prim, kind) in [
            (
                FsPrimitive::Postfix {
                    suffix: b".env".to_vec(),
                    mode: AccessMode::DENY,
                },
                "postfix",
            ),
            (
                FsPrimitive::Segment {
                    name: b".git".to_vec(),
                    mode: AccessMode::DENY,
                },
                "segment",
            ),
            (
                FsPrimitive::BoundedStar {
                    pattern: b"secret*".to_vec(),
                    mode: AccessMode::DENY,
                },
                "bounded-star",
            ),
        ] {
            let pol = CompiledPolicy {
                fs: vec![prefix(b"/tmp/work", AccessMode::READ), prim],
                ..CompiledPolicy::default()
            };
            assert!(matches!(
                LandlockPlan::prepare(&pol, 4, true),
                Err(LandlockPlanError::UnsupportedRule { kind: k, .. }) if k == kind
            ));
        }
    }

    #[test]
    fn network_rules_require_abi_v4_and_enable_seccomp_network_filter() {
        let compiled = CompiledPolicy {
            fs: vec![prefix(b"/tmp/work", AccessMode::READ)],
            net: vec![
                CompiledNet {
                    addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    port: 443,
                },
                CompiledNet {
                    addr: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    port: 443,
                },
                CompiledNet {
                    addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    port: 8080,
                },
            ],
            ..CompiledPolicy::default()
        };
        assert_eq!(
            LandlockPlan::prepare(&compiled, 3, false).unwrap_err(),
            LandlockPlanError::NetworkRequiresAbiV4 { abi: 3 }
        );
        let plan = LandlockPlan::prepare(&compiled, 4, false).unwrap();
        assert_eq!(plan.net_ports, vec![443, 8080]);
        assert!(plan.network_enforced());
        assert!(plan.seccomp.network_enforced());
    }

    #[test]
    fn nested_carveout_fails_closed_without_userns_and_records_masks_with_userns() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/repo/.git", AccessMode::READ),
                prefix(b"/repo/.bee", AccessMode::DENY),
                prefix(b"/repo", AccessMode::READ.union(AccessMode::WRITE)),
            ],
            ..CompiledPolicy::default()
        };

        // Without userns -> fail closed!
        let err = LandlockPlan::prepare(&compiled, 4, false).unwrap_err();
        assert!(matches!(
            err,
            LandlockPlanError::NestedCarveoutUnavailable { .. }
        ));

        // With userns -> records both masks cleanly!
        let plan = LandlockPlan::prepare(&compiled, 4, true).unwrap();
        assert_eq!(
            plan.mount_masks,
            vec![
                MountMask {
                    path: PathBuf::from("/repo/.bee"),
                    kind: MaskKind::EmptyTmpfs,
                },
                MountMask {
                    path: PathBuf::from("/repo/.git"),
                    kind: MaskKind::ReadOnlyBind,
                },
            ]
        );
    }

    #[test]
    fn non_overlapping_work_and_ro_succeeds_without_userns() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/home/u/.ssh", AccessMode::DENY),
                prefix(b"/tmp/work", AccessMode::READ.union(AccessMode::WRITE)),
                prefix(b"/tmp/ro", AccessMode::READ),
            ],
            ..CompiledPolicy::default()
        };
        let plan = LandlockPlan::prepare(&compiled, 4, false).unwrap();
        assert!(plan.mount_masks.is_empty());
        assert_eq!(plan.fs_grants.len(), 2);
        // Never grants /home, /root, or /tmp implicitly.
        assert!(!plan
            .runtime_ro_paths
            .iter()
            .any(|p| p == Path::new("/home")));
        assert!(!plan.runtime_ro_paths.iter().any(|p| p == Path::new("/tmp")));
    }

    #[test]
    fn deny_rule_strips_matching_runtime_path() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/tmp/work", AccessMode::READ),
                prefix(b"/etc/hosts", AccessMode::DENY),
                prefix(b"/dev/null", AccessMode::DENY),
            ],
            ..CompiledPolicy::default()
        };
        let plan = LandlockPlan::prepare(&compiled, 4, false).unwrap();
        assert!(!plan
            .runtime_ro_paths
            .iter()
            .any(|p| p == Path::new("/etc/hosts")));
        assert!(!plan.allow_dev_null);
    }

    #[test]
    fn deny_only_policy_fails_closed() {
        let compiled = CompiledPolicy {
            fs: vec![prefix(b"/secret", AccessMode::DENY)],
            ..CompiledPolicy::default()
        };
        assert_eq!(
            LandlockPlan::prepare(&compiled, 4, false).unwrap_err(),
            LandlockPlanError::DenyOnlyPolicyUnsupported
        );
    }

    #[test]
    fn unidentified_exec_pin_fails_closed() {
        let compiled = CompiledPolicy {
            fs: vec![prefix(b"/tmp/work", AccessMode::READ)],
            exec: vec![CompiledExec {
                path: b"/bin/cat".to_vec(),
                pin_inode: true,
                identity: None,
            }],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            LandlockPlan::prepare(&compiled, 4, false),
            Err(LandlockPlanError::UnidentifiedPin { .. })
        ));
    }

    #[test]
    fn live_landlock_enforces_fs_and_exec_allowlist_unprivileged() {
        let Some(abi) = probe_abi() else {
            eprintln!("Landlock unavailable on this kernel; skipping live test");
            return;
        };
        let base = std::env::temp_dir().join(format!("bee-ll-unit-{}", std::process::id()));
        let work = base.join("work");
        let ro = base.join("ro");
        let secret = base.join("secret");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(ro.join("readme.txt"), "hello-ro\n").unwrap();
        std::fs::write(secret.join("key.txt"), "top-secret\n").unwrap();

        let compiled = CompiledPolicy {
            fs: vec![
                prefix(
                    work.as_os_str().as_bytes(),
                    AccessMode::READ.union(AccessMode::WRITE),
                ),
                prefix(ro.as_os_str().as_bytes(), AccessMode::READ),
                prefix(secret.as_os_str().as_bytes(), AccessMode::DENY),
            ],
            ..CompiledPolicy::default()
        };
        let plan = LandlockPlan::prepare(&compiled, abi, false).unwrap();

        // 1. Write inside `work` succeeds.
        let out_file = work.join("out.txt");
        let mut cmd = plan
            .command(
                "/bin/sh",
                &["-c".into(), format!("echo ok > {}", out_file.display())],
            )
            .unwrap();
        assert!(
            cmd.status().unwrap().success(),
            "write in work must succeed"
        );
        assert_eq!(std::fs::read_to_string(&out_file).unwrap().trim(), "ok");

        // 2. Write inside `ro` fails.
        let mut cmd = plan
            .command(
                "/bin/sh",
                &[
                    "-c".into(),
                    format!("echo nope > {}", ro.join("nope.txt").display()),
                ],
            )
            .unwrap();
        assert!(!cmd.status().unwrap().success(), "write in ro must fail");

        // 3. Read inside `secret` fails.
        let mut cmd = plan
            .command("/bin/cat", &[secret.join("key.txt").display().to_string()])
            .unwrap();
        assert!(!cmd.status().unwrap().success(), "read in secret must fail");

        // 4. Exec allowlist with inode pin: /bin/cat allowed, /bin/echo denied.
        let cat_path = std::fs::canonicalize("/bin/cat").unwrap();
        let meta = std::fs::metadata(&cat_path).unwrap();
        use std::os::unix::fs::MetadataExt;
        let exec_compiled = CompiledPolicy {
            fs: vec![prefix(ro.as_os_str().as_bytes(), AccessMode::READ)],
            exec: vec![CompiledExec {
                path: cat_path.as_os_str().as_bytes().to_vec(),
                pin_inode: true,
                identity: Some(ExecIdentity {
                    ino: meta.ino(),
                    dev: crate::resolve::kernel_dev(meta.dev()),
                }),
            }],
            ..CompiledPolicy::default()
        };
        let exec_plan = LandlockPlan::prepare(&exec_compiled, abi, false).unwrap();
        let out = exec_plan
            .command(
                cat_path.to_str().unwrap(),
                &[ro.join("readme.txt").display().to_string()],
            )
            .unwrap()
            .output()
            .unwrap();
        assert!(out.status.success(), "allowlisted pinned /bin/cat must run");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello-ro\n");

        // The binary that must be denied has to be a different file from cat. With multicall
        // coreutils (uutils on Ubuntu 26.04+, busybox) `echo` and `cat` share one inode, so
        // allowlisting cat admits echo as well. That is a policy gap tracked as MOON-326; this
        // test checks that a genuinely unlisted file is refused.
        let cat_id = (meta.dev(), meta.ino());
        let denied = [
            "/bin/echo",
            "/bin/ls",
            "/bin/true",
            "/bin/sh",
            "/usr/bin/env",
        ]
        .into_iter()
        .find(|p| std::fs::metadata(p).is_ok_and(|m| (m.dev(), m.ino()) != cat_id))
        .expect("no executable distinct from /bin/cat to use as the denied binary");
        let denied_err = exec_plan
            .command(denied, &["--version".into()])
            .unwrap()
            .output();
        match denied_err {
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EACCES)),
            Ok(out) => panic!("unallowlisted {denied} unexpectedly succeeded: {out:?}"),
        }

        // 5. Wrong inode pin fails closed at build_ruleset_fd time.
        let bad_pin = CompiledPolicy {
            fs: vec![prefix(ro.as_os_str().as_bytes(), AccessMode::READ)],
            exec: vec![CompiledExec {
                path: cat_path.as_os_str().as_bytes().to_vec(),
                pin_inode: true,
                identity: Some(ExecIdentity {
                    ino: meta.ino().wrapping_add(1),
                    dev: crate::resolve::kernel_dev(meta.dev()),
                }),
            }],
            ..CompiledPolicy::default()
        };
        let bad_plan = LandlockPlan::prepare(&bad_pin, abi, false).unwrap();
        assert!(bad_plan.build_ruleset_fd().is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_resource_limits_fail_closed() {
        let compiled = CompiledPolicy {
            fs: vec![prefix(
                b"/tmp/work",
                AccessMode::READ.union(AccessMode::WRITE),
            )],
            limits: bee_core::ResourceLimits {
                pids_max: Some(16),
                ..Default::default()
            },
            ..CompiledPolicy::default()
        };
        assert_eq!(
            LandlockPlan::prepare(&compiled, 4, false),
            Err(LandlockPlanError::UnsupportedLimits)
        );
    }

    #[test]
    fn multiple_deny_rules_under_runtime_dirs_are_all_masked() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/tmp/work", AccessMode::READ),
                prefix(b"/usr/bin/curl", AccessMode::DENY),
                prefix(b"/usr/bin/wget", AccessMode::DENY),
                prefix(b"/etc/ssl/private", AccessMode::DENY),
                prefix(b"/etc/ssl/certs", AccessMode::DENY),
            ],
            ..CompiledPolicy::default()
        };
        let plan = LandlockPlan::prepare(&compiled, 4, true).unwrap();
        let masked: Vec<&Path> = plan.mount_masks.iter().map(|m| m.path.as_path()).collect();
        for want in [
            Path::new("/usr/bin/curl"),
            Path::new("/usr/bin/wget"),
            Path::new("/etc/ssl/private"),
            Path::new("/etc/ssl/certs"),
        ] {
            assert!(
                masked.contains(&want),
                "expected {} in mount_masks, got {masked:?}",
                want.display()
            );
        }
    }

    #[test]
    fn live_landlock_masks_denied_and_ro_regular_files_and_refuses_symlinks() {
        let Some(abi) = probe_abi() else {
            eprintln!("Landlock unavailable on this kernel; skipping live test");
            return;
        };
        if !probe_userns() {
            eprintln!("unprivileged userns restricted on this host; skipping live test");
            return;
        }

        let base = std::env::temp_dir().join(format!("bee-ll-filemask-{}", std::process::id()));
        let work = base.join("work");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&work).unwrap();
        let secret_file = work.join(".env");
        let ro_file = work.join("locked.txt");
        let ok_file = work.join("ok.txt");
        std::fs::write(&secret_file, "TOP_SECRET=42\n").unwrap();
        std::fs::write(&ro_file, "immutable-content\n").unwrap();

        let compiled = CompiledPolicy {
            fs: vec![
                prefix(
                    work.as_os_str().as_bytes(),
                    AccessMode::READ.union(AccessMode::WRITE),
                ),
                prefix(secret_file.as_os_str().as_bytes(), AccessMode::DENY),
                prefix(ro_file.as_os_str().as_bytes(), AccessMode::READ),
            ],
            ..CompiledPolicy::default()
        };
        let plan = LandlockPlan::prepare(&compiled, abi, true).unwrap();

        // 1. Writing a sibling file inside `work` succeeds.
        let status = plan
            .command(
                "/bin/sh",
                &["-c".into(), format!("echo hi > {}", ok_file.display())],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(status.success(), "write to sibling file must succeed");

        // 2. Reading, writing, or unlinking the denied regular file fails and leaks nothing.
        let read_secret = plan
            .command("/bin/cat", &[secret_file.display().to_string()])
            .unwrap()
            .output()
            .unwrap();
        assert!(
            !read_secret.status.success(),
            "reading denied regular file must fail"
        );
        assert!(
            read_secret.stdout.is_empty(),
            "denied regular file leaked bytes: {:?}",
            String::from_utf8_lossy(&read_secret.stdout)
        );
        let write_secret = plan
            .command(
                "/bin/sh",
                &["-c".into(), format!("echo pwn > {}", secret_file.display())],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(
            !write_secret.success(),
            "writing denied regular file must fail"
        );
        let rm_secret = plan
            .command("/bin/rm", &["-f".into(), secret_file.display().to_string()])
            .unwrap()
            .status()
            .unwrap();
        assert!(
            !rm_secret.success(),
            "unlinking denied regular file must fail"
        );
        assert_eq!(
            std::fs::read_to_string(&secret_file).unwrap(),
            "TOP_SECRET=42\n",
            "host secret file must remain untouched"
        );

        // 3. Reading the read-only regular file succeeds; writing to it fails.
        let read_ro = plan
            .command("/bin/cat", &[ro_file.display().to_string()])
            .unwrap()
            .output()
            .unwrap();
        assert!(read_ro.status.success(), "reading ro file must succeed");
        assert_eq!(
            String::from_utf8_lossy(&read_ro.stdout),
            "immutable-content\n"
        );
        let write_ro = plan
            .command(
                "/bin/sh",
                &["-c".into(), format!("echo nope > {}", ro_file.display())],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(!write_ro.success(), "writing ro file must fail");

        // 4. A symlink (valid or dangling) at a denied carve-out path must fail closed with ELOOP.
        let symlink_target = base.join("outside.txt");
        std::fs::write(&symlink_target, "outside\n").unwrap();
        std::fs::remove_file(&secret_file).unwrap();
        std::os::unix::fs::symlink(&symlink_target, &secret_file).unwrap();
        let err = plan
            .command("/bin/true", &[])
            .unwrap()
            .status()
            .unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ELOOP),
            "symlink at carve-out target must fail closed with ELOOP, got {err:?}"
        );

        // Dangling symlink must ALSO fail closed with ELOOP (never silently skipped as ENOENT).
        std::fs::remove_file(&symlink_target).unwrap();
        let err = plan
            .command("/bin/true", &[])
            .unwrap()
            .status()
            .unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ELOOP),
            "dangling symlink at carve-out target must fail closed with ELOOP, got {err:?}"
        );

        // 5. A symlinked intermediate directory beneath a writable parent grant must ALSO fail
        //    closed with ELOOP rather than being followed to an outside directory.
        let outside_dir = base.join("outside_dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("secret.txt"), "outside-secret\n").unwrap();
        let nested_dir = work.join("sub");
        let nested_secret = nested_dir.join("secret.txt");
        let nested_compiled = CompiledPolicy {
            fs: vec![
                prefix(
                    work.as_os_str().as_bytes(),
                    AccessMode::READ.union(AccessMode::WRITE),
                ),
                prefix(nested_secret.as_os_str().as_bytes(), AccessMode::DENY),
            ],
            ..CompiledPolicy::default()
        };
        let nested_plan = LandlockPlan::prepare(&nested_compiled, abi, true).unwrap();
        std::os::unix::fs::symlink(&outside_dir, &nested_dir).unwrap();
        let err = nested_plan
            .command("/bin/true", &[])
            .unwrap()
            .status()
            .unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ELOOP),
            "symlinked intermediate ancestor beneath writable parent must fail closed with ELOOP, got {err:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
