//! Shared layouts and matcher primitives for bee.
//!
//! This crate is `no_std` and dependency-light so it can be used from both the eBPF probe
//! crate (`bee-ebpf`) and the user-space loader (`bee-userspace`). It defines:
//!
//! * the `#[repr(C)]` structs that are the on-the-wire layout of the BPF maps (identical on
//!   both sides — see `data-model.md`), and
//! * the **verifier-safe matcher primitives** (`matcher`) that decide whether a resolved path
//!   matches a compiled rule. Keeping this logic here (rather than inside `bee-ebpf`) lets it be
//!   unit-tested on the host with an ordinary `cargo test` (analyze finding I1).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod layout;
pub mod matcher;

pub use layout::*;

/// Maximum bytes of a path stored/compared in-kernel. Full `PATH_MAX` for `bpf_d_path` output.
pub const PATH_MAX: usize = 4096;
/// Max bytes of an audit target string (path or "addr:port"), truncated if longer.
pub const TARGET_MAX: usize = 256;

/// Compiled-in kernel struct field offsets, the single source of truth for both the eBPF probe
/// (which reads these fields at constant offsets) and the user-space startup guard (which validates
/// them against the running kernel's BTF and refuses to run on a mismatch — see
/// `bee-userspace::kbtf`). These are per-kernel: a wrong offset reads the wrong field and enforcement
/// fails **open**, so they MUST be validated at load time, never trusted blindly. Values below are
/// for the target kernel (6.8 x86_64). Retarget via `pahole -C <struct> | grep <field>`.
pub mod offsets {
    /// `offsetof(struct file, f_path)` — the `struct path` passed to `bpf_d_path`.
    pub const FILE_F_PATH: usize = 152;
    /// `offsetof(struct file, f_mode)` — `fmode_t` (u32); the requested-access bits.
    pub const FILE_F_MODE: usize = 20;
    /// `offsetof(struct linux_binprm, file)` — the `struct file *` of the program being exec'd.
    pub const BINPRM_FILE: usize = 64;

    // The chain that answers "which file is this, regardless of what it is called" (017). An
    // executable's identity is `(i_ino, s_dev)`, reached from the same `struct file *` the exec hook
    // already holds: file → f_inode → {i_ino, i_sb → s_dev}.
    /// `offsetof(struct file, f_inode)` — the `struct inode *` this file refers to.
    pub const FILE_F_INODE: usize = 168;
    /// `offsetof(struct inode, i_ino)` — the inode number (`unsigned long`, u64 on x86_64).
    pub const INODE_I_INO: usize = 80;
    /// `offsetof(struct inode, i_sb)` — the `struct super_block *` the inode lives on.
    pub const INODE_I_SB: usize = 56;
    /// `offsetof(struct super_block, s_dev)` — `dev_t` (u32), the kernel's device encoding.
    pub const SUPER_BLOCK_S_DEV: usize = 16;

    /// `offsetof(struct msghdr, msg_name)` — optional destination `struct sockaddr *` for
    /// unconnected `sendmsg`/`sendto` (f003).
    pub const MSGHDR_MSG_NAME: usize = 0;
    /// `offsetof(struct msghdr, msg_namelen)` — byte length of `msg_name` (`int`, i32).
    pub const MSGHDR_MSG_NAMELEN: usize = 8;

    /// `offsetof(struct path, mnt)` — `struct vfsmount *`.
    pub const PATH_MNT: usize = 0;
    /// `offsetof(struct path, dentry)` — `struct dentry *`.
    pub const PATH_DENTRY: usize = 8;

    /// `offsetof(struct dentry, d_parent)` — `struct dentry *` of the parent directory.
    pub const DENTRY_D_PARENT: usize = 24;
    /// `offsetof(struct dentry, d_name)` — embedded `struct qstr` holding this dentry's name.
    pub const DENTRY_D_NAME: usize = 32;
    /// `offsetof(struct qstr, name)` — `const unsigned char *` (NUL-terminated component name).
    pub const QSTR_NAME: usize = 8;

    /// `offsetof(struct socket, sk)` — `struct sock *` backing a kernel `struct socket`.
    pub const SOCKET_SK: usize = 24;
    /// `offsetof(struct sock, __sk_common)` — embedded `struct sock_common` (always 0).
    pub const SOCK_SK_COMMON: usize = 0;
    /// `offsetof(struct sock_common, skc_family)` — `unsigned short` address family.
    pub const SOCK_COMMON_FAMILY: usize = 16;
    /// `offsetof(struct sock_common, skc_bound_dev_if)` — `int` interface index set by
    /// `SO_BINDTODEVICE` / `SO_BINDTOIFINDEX` (0 when unbound).
    pub const SOCK_COMMON_BOUND_DEV_IF: usize = 20;

    /// `(struct, member, compiled_offset)` triples the loader validates against the running kernel's
    /// BTF at startup. If any disagrees, bee refuses to enforce (fail-closed).
    pub const VALIDATED: &[(&str, &str, usize)] = &[
        ("file", "f_path", FILE_F_PATH),
        ("file", "f_mode", FILE_F_MODE),
        ("linux_binprm", "file", BINPRM_FILE),
        ("file", "f_inode", FILE_F_INODE),
        ("inode", "i_ino", INODE_I_INO),
        ("inode", "i_sb", INODE_I_SB),
        ("super_block", "s_dev", SUPER_BLOCK_S_DEV),
        ("msghdr", "msg_name", MSGHDR_MSG_NAME),
        ("msghdr", "msg_namelen", MSGHDR_MSG_NAMELEN),
        ("path", "mnt", PATH_MNT),
        ("path", "dentry", PATH_DENTRY),
        ("dentry", "d_parent", DENTRY_D_PARENT),
        ("dentry", "d_name", DENTRY_D_NAME),
        ("qstr", "name", QSTR_NAME),
        ("socket", "sk", SOCKET_SK),
        ("sock", "__sk_common", SOCK_SK_COMMON),
        ("sock_common", "skc_family", SOCK_COMMON_FAMILY),
        ("sock_common", "skc_bound_dev_if", SOCK_COMMON_BOUND_DEV_IF),
    ];
}

/// `ScopeMeta.flags` bit: this scope enforces network egress (its policy has ≥1 allow rule).
pub const FLAG_NET_ENFORCED: u8 = 0b0000_0001;
/// `ScopeMeta.flags` bit: this scope's policy declares ≥1 filesystem `write` grant, so it manages
/// its write surface — writes to paths no rule grants are denied (deny-by-default writes). When
/// unset, the scope declares no writable roots and writes are allowed unless an explicit `deny`/`read`
/// rule blocks them (bee is not managing this scope's write surface). See `matcher::fs_open_blocked`.
pub const FLAG_FS_WRITE_DEFAULT_DENY: u8 = 0b0000_0010;
/// `ScopeMeta.flags` bit: this scope enforces exfiltration correlation (taints the scope when any
/// process opens a path matching `EXFIL_SENSITIVE` and blocks subsequent network connects/sends).
pub const FLAG_EXFIL_ENFORCED: u8 = 0b0000_0100;
/// `ScopeMeta.flags` bit: this scope is a Wire worker scope (ADR 0005 Decision 3), the only scope
/// allowed raw/packet sockets, mediated by `WIRE_IFACE` on `AF_PACKET` binds/sends.
pub const FLAG_WIRE_SCOPE: u8 = 0b0000_1000;

/// File access mode bitflags. `DENY` is a hard sentinel that overrides grants at equal specificity.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AccessMode(pub u8);

impl AccessMode {
    pub const READ: AccessMode = AccessMode(0b0000_0001);
    pub const WRITE: AccessMode = AccessMode(0b0000_0010);
    pub const DENY: AccessMode = AccessMode(0b1000_0000);

    #[inline]
    pub const fn contains(self, other: AccessMode) -> bool {
        (self.0 & other.0) == other.0
    }
    #[inline]
    pub const fn is_deny(self) -> bool {
        self.0 & AccessMode::DENY.0 != 0
    }
    /// Does this mode grant the requested access? `DENY` never grants.
    #[inline]
    pub const fn grants(self, requested: AccessMode) -> bool {
        !self.is_deny() && self.contains(requested)
    }
    #[inline]
    pub const fn union(self, other: AccessMode) -> AccessMode {
        AccessMode(self.0 | other.0)
    }
}

/// Enforcement mode for a scope.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScopeMode {
    /// Block denied operations (default).
    Enforce = 0,
    /// Allow but emit an "observed" audit record (dry-run, FR-016).
    Observe = 1,
}

/// Operation an LSM hook was evaluating, recorded in an audit event.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    FileOpen = 0,
    Exec = 1,
    Connect = 2,
    Exfil = 3,
    SendMsg = 4,
    PathUnlink = 5,
    PathRmdir = 6,
    PathMkdir = 7,
    PathMknod = 8,
    PathSymlink = 9,
    PathTruncate = 10,
    FileTruncate = 11,
    PathChmod = 12,
    PathChown = 13,
    PathRename = 14,
    PathLink = 15,
    SocketCreate = 16,
    SocketBind = 17,
    SocketSetsockopt = 18,
}

/// Outcome recorded in an audit event.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Blocked (enforce mode).
    Denied = 0,
    /// Would-deny but allowed (observe / dry-run mode).
    Observed = 1,
}

/// The access a denied `file_open` asked for, carried in [`AuditRecord::access`]. `Unknown` is what
/// every other op, a hook that could not read the mode, and an eBPF object older than this field
/// record (the byte was padding, always zero).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpenAccess {
    Unknown = 0,
    /// Opened without `FMODE_WRITE`.
    Read = 1,
    /// Opened with `FMODE_WRITE`, or a path-mutation hook.
    Write = 2,
}
