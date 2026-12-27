//! Zero-dependency Linux classic-BPF seccomp filter (`PR_SET_SECCOMP` / `SECCOMP_MODE_FILTER`).
//!
//! Applied in `pre_exec` right after `PR_SET_NO_NEW_PRIVS` and `landlock_restrict_self`:
//! * Always validates `seccomp_data.arch` so compat/x32 syscall tables cannot bypass filtering.
//! * Always denies `io_uring_setup`, `io_uring_enter`, and `io_uring_register` (`EPERM`) to block
//!   io_uring-based sandbox bypasses even if a ring descriptor were ever inherited.
//! * Always denies `socket(AF_PACKET, *, *)` and `socket(AF_INET | AF_INET6, SOCK_RAW, *)`
//!   (`EPERM`) unconditionally (ADR 0005 Decision 1): tool children never open packet or raw IP
//!   sockets regardless of policy mode or capability set.
//! * When network egress is enforced by Landlock ABI v4 (which mediates `AF_INET`/`AF_INET6`
//!   TCP `connect` only), allowlists `socket` strictly to `(AF_INET | AF_INET6)` with
//!   `(type & SOCK_TYPE_MASK) == SOCK_STREAM` and `protocol` in `{0, IPPROTO_TCP}`, denying every
//!   other domain (`AF_UNIX`, `AF_VSOCK`, `AF_PACKET`, `AF_NETLINK`, ...), socket type
//!   (`SOCK_DGRAM`, `SOCK_RAW`, `SOCK_SEQPACKET`, ...), and non-TCP stream protocol
//!   (`IPPROTO_MPTCP`, `IPPROTO_SCTP`, ...), and additionally denies
//!   `sendto(..., dest_addr != NULL, ...)`.

use std::io;

/// `seccomp_data` byte offsets (stable Linux UAPI, little-endian x86_64 and aarch64).
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LO: u32 = 16;
const OFFSET_ARG1_LO: u32 = 24;
const OFFSET_ARG2_LO: u32 = 32;
const OFFSET_ARG4_LO: u32 = 48;
const OFFSET_ARG4_HI: u32 = 52;

/// Classic BPF instruction opcodes (`<linux/filter.h>`).
const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_K: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_AND: u16 = 0x50;

/// Seccomp return actions (`<linux/seccomp.h>`).
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;
const DENY_EPERM: u32 = SECCOMP_RET_ERRNO | ((libc::EPERM as u32) & SECCOMP_RET_DATA);

/// Mask for the base socket type bits in `socket(..., type, ...)`, stripping `SOCK_NONBLOCK`
/// and `SOCK_CLOEXEC` (`SOCK_TYPE_MASK` in `<linux/net.h>`).
const SOCK_TYPE_MASK: u32 = 0x0f;

/// `AUDIT_ARCH_*` values (`<linux/audit.h>`).
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

/// Architecture-specific syscall numbers used by the seccomp filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompArch {
    pub audit_arch: u32,
    pub sys_io_uring_setup: u32,
    pub sys_io_uring_enter: u32,
    pub sys_io_uring_register: u32,
    pub sys_socket: u32,
    pub sys_sendto: u32,
}

impl SeccompArch {
    /// x86_64 Linux syscall table.
    pub const X86_64: Self = Self {
        audit_arch: AUDIT_ARCH_X86_64,
        sys_io_uring_setup: 425,
        sys_io_uring_enter: 426,
        sys_io_uring_register: 427,
        sys_socket: 41,
        sys_sendto: 44,
    };

    /// aarch64 Linux syscall table.
    pub const AARCH64: Self = Self {
        audit_arch: AUDIT_ARCH_AARCH64,
        sys_io_uring_setup: 425,
        sys_io_uring_enter: 426,
        sys_io_uring_register: 427,
        sys_socket: 198,
        sys_sendto: 206,
    };

    /// The running target's architecture.
    pub const fn current() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::AARCH64
        }
    }
}

/// Classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Classic BPF program descriptor (`struct sock_fprog`).
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Pre-compiled classic-BPF seccomp filter. Built in the parent process so [`Self::apply`]
/// issues only a single async-signal-safe `prctl` syscall inside `pre_exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompFilter {
    instructions: Vec<SockFilter>,
    network_enforced: bool,
}

impl SeccompFilter {
    /// Build a filter for the current Linux architecture.
    pub fn for_policy(network_enforced: bool) -> Self {
        Self::for_arch(SeccompArch::current(), network_enforced)
    }

    /// Build a filter for an explicit architecture (pure and unit-testable across arches).
    pub fn for_arch(arch: SeccompArch, network_enforced: bool) -> Self {
        let instructions = if network_enforced {
            build_network_enforced(arch)
        } else {
            build_base(arch)
        };
        Self {
            instructions,
            network_enforced,
        }
    }

    /// Build the confined `bee wire-worker` filter for the current architecture (ADR 0005
    /// Decision 1): denies wrong arch and `io_uring_*`, and allowlists `socket()` strictly to
    /// `AF_PACKET (SOCK_RAW | SOCK_DGRAM)` and `(AF_INET | AF_INET6) SOCK_RAW`.
    pub fn for_wire() -> Self {
        Self::for_wire_arch(SeccompArch::current())
    }

    /// Build the `bee wire-worker` filter for an explicit architecture (pure and unit-testable).
    pub fn for_wire_arch(arch: SeccompArch) -> Self {
        Self {
            instructions: build_wire(arch),
            network_enforced: true,
        }
    }

    /// Whether this filter also blocks `AF_UNIX`, UDP `SOCK_DGRAM`, and addressed `sendto`.
    pub fn network_enforced(&self) -> bool {
        self.network_enforced
    }

    /// Raw BPF instructions (for diagnostics and unit testing).
    pub fn instructions(&self) -> &[SockFilter] {
        &self.instructions
    }

    /// Install the filter on the calling thread via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`.
    ///
    /// **Precondition**: `PR_SET_NO_NEW_PRIVS` must already be set on the calling thread (e.g.
    /// by [`crate::hardening::drop_privileges`]).
    ///
    /// Fork-safe / async-signal-safe: performs no heap allocation and issues only one raw `prctl`.
    pub fn apply(&self) -> io::Result<()> {
        let len = u16::try_from(self.instructions.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seccomp filter exceeds u16::MAX",
            )
        })?;
        let prog = SockFprog {
            len,
            filter: self.instructions.as_ptr(),
        };
        // SAFETY: `prog` points to `self.instructions` which lives for the duration of the call,
        // and the BPF program has been verified to end in RET instructions with valid jumps.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Base filter: reject wrong arch, `io_uring_{setup,enter,register}`, `socket(AF_PACKET, *)`,
/// and `socket(AF_INET | AF_INET6, SOCK_RAW, *)` with `EPERM`; allow everything else.
fn build_base(arch: SeccompArch) -> Vec<SockFilter> {
    // Terminal return indices: ALLOW = 14, DENY = 15.
    vec![
        // 0: load seccomp_data.arch
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        // 1: if arch == expected -> 2, else -> 15 (DENY; 15 - 2 = 13)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch, 0, 13),
        // 2: load seccomp_data.nr
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        // 3: nr == io_uring_setup -> 15 (DENY; 15 - 4 = 11), else -> 4
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_setup, 11, 0),
        // 4: nr == io_uring_enter -> 15 (DENY; 15 - 5 = 10), else -> 5
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_enter, 10, 0),
        // 5: nr == io_uring_register -> 15 (DENY; 15 - 6 = 9), else -> 6
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_register, 9, 0),
        // 6: nr == socket -> 7, else -> 14 (ALLOW; 14 - 7 = 7)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_socket, 0, 7),
        // 7: load socket domain (arg0 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
        // 8: domain == AF_PACKET -> 15 (DENY; 15 - 9 = 6), else -> 9
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_PACKET as u32, 6, 0),
        // 9: domain == AF_INET -> 11 (11 - 10 = 1), else -> 10
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 1, 0),
        // 10: domain == AF_INET6 -> 11, else -> 14 (ALLOW; 14 - 11 = 3)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 0, 3),
        // 11: load socket type (arg1 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO),
        // 12: mask out SOCK_NONBLOCK / SOCK_CLOEXEC
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK),
        // 13: type == SOCK_RAW -> 15 (DENY; 15 - 14 = 1), else -> 14 (ALLOW)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SOCK_RAW as u32, 1, 0),
        // 14: allow
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // 15: deny with EPERM
        bpf_stmt(BPF_RET | BPF_K, DENY_EPERM),
    ]
}

/// Network-enforced filter: base rules + strict `socket()` allowlist (`AF_INET`/`AF_INET6`
/// `SOCK_STREAM` with protocol `0` or `IPPROTO_TCP`, matching Linux Landlock's TCP-only hook) +
/// deny `sendto(..., dest_addr != NULL, ...)`.
fn build_network_enforced(arch: SeccompArch) -> Vec<SockFilter> {
    // Terminal return indices: DENY = 21, ALLOW = 22.
    vec![
        // 0: load arch
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        // 1: arch == expected -> 2, else -> 21 (DENY; 21 - 2 = 19)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch, 0, 19),
        // 2: load nr
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        // 3: nr == io_uring_setup -> 21 (DENY; 21 - 4 = 17), else -> 4
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_setup, 17, 0),
        // 4: nr == io_uring_enter -> 21 (DENY; 21 - 5 = 16), else -> 5
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_enter, 16, 0),
        // 5: nr == io_uring_register -> 21 (DENY; 21 - 6 = 15), else -> 6
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_register, 15, 0),
        // 6: nr == socket -> 7, else -> 16 (sendto; 16 - 7 = 9)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_socket, 0, 9),
        // 7: load socket domain (arg0 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
        // 8: domain == AF_INET -> 10 (10 - 9 = 1), else -> 9
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 1, 0),
        // 9: domain == AF_INET6 -> 10, else -> 21 (DENY; 21 - 10 = 11)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 0, 11),
        // 10: load socket type (arg1 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO),
        // 11: mask out SOCK_NONBLOCK / SOCK_CLOEXEC
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK),
        // 12: type == SOCK_STREAM -> 13, else -> 21 (DENY; 21 - 13 = 8)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SOCK_STREAM as u32, 0, 8),
        // 13: load socket protocol (arg2 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO),
        // 14: protocol == 0 (default TCP for SOCK_STREAM) -> 22 (ALLOW; 22 - 15 = 7), else -> 15
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 7, 0),
        // 15: protocol == IPPROTO_TCP -> 22 (ALLOW; 22 - 16 = 6), else -> 21 (DENY; 21 - 16 = 5)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::IPPROTO_TCP as u32, 6, 5),
        // 16: A still holds nr; nr == sendto -> 17, else -> 22 (ALLOW; 22 - 17 = 5)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_sendto, 0, 5),
        // 17: load sendto dest_addr low 32 bits (arg4)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG4_LO),
        // 18: arg4_lo == 0 -> 19, else -> 21 (DENY; 21 - 19 = 2)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2),
        // 19: load sendto dest_addr high 32 bits (arg4)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG4_HI),
        // 20: arg4_hi == 0 -> 22 (ALLOW; 22 - 21 = 1), else -> 21 (DENY; 21 - 21 = 0)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        // 21: DENY with EPERM
        bpf_stmt(BPF_RET | BPF_K, DENY_EPERM),
        // 22: ALLOW
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ]
}

/// Wire worker filter (ADR 0005 Decision 1): reject wrong arch and `io_uring_{setup,enter,register}`,
/// and allowlist `socket()` strictly to `AF_PACKET (SOCK_RAW | SOCK_DGRAM)` and
/// `(AF_INET | AF_INET6) SOCK_RAW`. Every other socket family or type (`AF_UNIX`, `AF_NETLINK`,
/// `AF_VSOCK`, TCP/UDP `AF_INET`/`AF_INET6`) returns `EPERM`.
fn build_wire(arch: SeccompArch) -> Vec<SockFilter> {
    // Terminal return indices: ALLOW = 18, DENY = 19.
    vec![
        // 0: load arch
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        // 1: arch == expected -> 2, else -> 19 (DENY; 19 - 2 = 17)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch, 0, 17),
        // 2: load nr
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        // 3: nr == io_uring_setup -> 19 (DENY; 19 - 4 = 15), else -> 4
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_setup, 15, 0),
        // 4: nr == io_uring_enter -> 19 (DENY; 19 - 5 = 14), else -> 5
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_enter, 14, 0),
        // 5: nr == io_uring_register -> 19 (DENY; 19 - 6 = 13), else -> 6
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_io_uring_register, 13, 0),
        // 6: nr == socket -> 7, else -> 18 (ALLOW; 18 - 7 = 11)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.sys_socket, 0, 11),
        // 7: load socket domain (arg0 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
        // 8: domain == AF_PACKET -> 9, else -> 13 (13 - 9 = 4)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_PACKET as u32, 0, 4),
        // 9: load socket type (arg1 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO),
        // 10: mask out SOCK_NONBLOCK / SOCK_CLOEXEC
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK),
        // 11: type == SOCK_RAW -> 18 (ALLOW; 18 - 12 = 6), else -> 12
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SOCK_RAW as u32, 6, 0),
        // 12: type == SOCK_DGRAM -> 18 (ALLOW; 18 - 13 = 5), else -> 19 (DENY; 19 - 13 = 6)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SOCK_DGRAM as u32, 5, 6),
        // 13: A still holds domain; domain == AF_INET -> 15 (15 - 14 = 1), else -> 14
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 1, 0),
        // 14: domain == AF_INET6 -> 15, else -> 19 (DENY; 19 - 15 = 4)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 0, 4),
        // 15: load socket type (arg1 low 32 bits)
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO),
        // 16: mask out SOCK_NONBLOCK / SOCK_CLOEXEC
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK),
        // 17: type == SOCK_RAW -> 18 (ALLOW; 18 - 18 = 0), else -> 19 (DENY; 19 - 18 = 1)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SOCK_RAW as u32, 0, 1),
        // 18: ALLOW
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // 19: DENY with EPERM
        bpf_stmt(BPF_RET | BPF_K, DENY_EPERM),
    ]
}

/// Probe whether the running kernel supports `SECCOMP_MODE_FILTER` with `SECCOMP_RET_ERRNO`
/// without mutating the current process's seccomp state.
pub fn probe_seccomp() -> bool {
    const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;
    let action: u32 = SECCOMP_RET_ERRNO;
    // SAFETY: read-only seccomp query taking a pointer to a single u32 action.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_GET_ACTION_AVAIL,
            0u32,
            &action as *const u32,
        )
    };
    if rc == 0 {
        return true;
    }
    // Fallback for older kernels without SECCOMP_GET_ACTION_AVAIL: PR_GET_SECCOMP returns >= 0
    // when CONFIG_SECCOMP is enabled.
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOSYS) || err.raw_os_error() == Some(libc::EINVAL) {
        // SAFETY: PR_GET_SECCOMP is read-only and takes no arguments.
        return unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } >= 0;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic `seccomp_data` matching `<linux/seccomp.h>` for verifying every BPF branch.
    #[derive(Default)]
    struct SeccompData {
        nr: u32,
        arch: u32,
        args: [u64; 6],
    }

    impl SeccompData {
        fn read_u32(&self, offset: u32) -> u32 {
            match offset {
                OFFSET_NR => self.nr,
                OFFSET_ARCH => self.arch,
                o if (16..64).contains(&o) && (o - 16) % 4 == 0 => {
                    let idx = ((o - 16) / 8) as usize;
                    let hi = ((o - 16) % 8) == 4;
                    if hi {
                        (self.args[idx] >> 32) as u32
                    } else {
                        self.args[idx] as u32
                    }
                }
                other => panic!("unexpected seccomp_data offset {other}"),
            }
        }
    }

    /// Tiny classic-BPF interpreter that executes a [`SeccompFilter`] against `data`.
    fn eval(filter: &SeccompFilter, data: &SeccompData) -> u32 {
        let insns = filter.instructions();
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < insns.len() {
            let insn = insns[pc];
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = data.read_u32(insn.k);
                    pc += 1;
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                    acc &= insn.k;
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let skip = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                    pc = pc + 1 + skip;
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unsupported BPF opcode {other:#x} at pc={pc}"),
            }
        }
        panic!("BPF program fell off the end without RET");
    }

    #[test]
    fn base_filter_denies_wrong_arch_and_io_uring_on_both_arches() {
        for arch in [SeccompArch::X86_64, SeccompArch::AARCH64] {
            let f = SeccompFilter::for_arch(arch, false);

            // Wrong arch -> EPERM
            let wrong_arch = SeccompData {
                nr: 1,
                arch: 0x4000_0003, // AUDIT_ARCH_I386
                args: [0; 6],
            };
            assert_eq!(eval(&f, &wrong_arch), DENY_EPERM);

            // io_uring_setup / enter / register -> EPERM
            for nr in [
                arch.sys_io_uring_setup,
                arch.sys_io_uring_enter,
                arch.sys_io_uring_register,
            ] {
                let uring = SeccompData {
                    nr,
                    arch: arch.audit_arch,
                    args: [0; 6],
                };
                assert_eq!(eval(&f, &uring), DENY_EPERM);
            }

            // Regular syscall (e.g. socket AF_UNIX, AF_INET stream/dgram) -> ALLOW when network
            // is not enforced
            let unix_sock = SeccompData {
                nr: arch.sys_socket,
                arch: arch.audit_arch,
                args: [libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
            };
            assert_eq!(eval(&f, &unix_sock), SECCOMP_RET_ALLOW);

            for (domain, ty) in [
                (libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC),
                (libc::AF_INET, libc::SOCK_DGRAM),
                (libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK),
            ] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr: arch.sys_socket,
                            arch: arch.audit_arch,
                            args: [domain as u64, ty as u64, 0, 0, 0, 0],
                        }
                    ),
                    SECCOMP_RET_ALLOW
                );
            }
        }
    }

    #[test]
    fn raw_and_packet_sockets_denied_in_both_policy_modes() {
        for arch in [SeccompArch::X86_64, SeccompArch::AARCH64] {
            for network_enforced in [false, true] {
                let f = SeccompFilter::for_arch(arch, network_enforced);
                for (domain, ty, proto) in [
                    (libc::AF_PACKET, libc::SOCK_RAW, 0),
                    (libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0),
                    (libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP),
                    (
                        libc::AF_INET,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                        libc::IPPROTO_RAW,
                    ),
                    (libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6),
                    (
                        libc::AF_INET6,
                        libc::SOCK_RAW | libc::SOCK_NONBLOCK,
                        libc::IPPROTO_RAW,
                    ),
                ] {
                    assert_eq!(
                        eval(
                            &f,
                            &SeccompData {
                                nr: arch.sys_socket,
                                arch: arch.audit_arch,
                                args: [domain as u64, ty as u64, proto as u64, 0, 0, 0],
                            }
                        ),
                        DENY_EPERM,
                        "expected EPERM for domain={domain} ty={ty} network_enforced={network_enforced}"
                    );
                }
            }
        }
    }

    #[test]
    fn network_filter_blocks_unix_udp_and_addressed_sendto_while_allowing_tcp() {
        for arch in [SeccompArch::X86_64, SeccompArch::AARCH64] {
            let f = SeccompFilter::for_arch(arch, true);

            // Wrong arch -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: 0,
                        arch: 0xdead_beef,
                        args: [0; 6],
                    }
                ),
                DENY_EPERM
            );

            // io_uring_setup -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_io_uring_setup,
                        arch: arch.audit_arch,
                        args: [0; 6],
                    }
                ),
                DENY_EPERM
            );

            // socket(AF_UNIX, SOCK_STREAM, 0) -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_socket,
                        arch: arch.audit_arch,
                        args: [libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
                    }
                ),
                DENY_EPERM
            );

            // socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) -> EPERM
            let dgram_flags = (libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u64;
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_socket,
                        arch: arch.audit_arch,
                        args: [libc::AF_INET as u64, dgram_flags, 0, 0, 0, 0],
                    }
                ),
                DENY_EPERM
            );

            // socket(AF_INET6, SOCK_DGRAM, 0) -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_socket,
                        arch: arch.audit_arch,
                        args: [libc::AF_INET6 as u64, libc::SOCK_DGRAM as u64, 0, 0, 0, 0],
                    }
                ),
                DENY_EPERM
            );

            // socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) -> ALLOW (mediated by Landlock)
            let stream_flags = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64;
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_socket,
                        arch: arch.audit_arch,
                        args: [libc::AF_INET as u64, stream_flags, 0, 0, 0, 0],
                    }
                ),
                SECCOMP_RET_ALLOW
            );

            // socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP) -> ALLOW
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_socket,
                        arch: arch.audit_arch,
                        args: [
                            libc::AF_INET6 as u64,
                            (libc::SOCK_STREAM | libc::SOCK_NONBLOCK) as u64,
                            libc::IPPROTO_TCP as u64,
                            0,
                            0,
                            0,
                        ],
                    }
                ),
                SECCOMP_RET_ALLOW
            );

            // Non-TCP stream protocols (MPTCP = 262, SCTP = 132) bypass Landlock TCP hooks -> EPERM
            for proto in [262u64, 132u64, libc::IPPROTO_UDP as u64] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr: arch.sys_socket,
                            arch: arch.audit_arch,
                            args: [libc::AF_INET as u64, stream_flags, proto, 0, 0, 0],
                        }
                    ),
                    DENY_EPERM,
                    "protocol {proto} must be denied"
                );
            }

            // Non-STREAM socket types on AF_INET/AF_INET6 (SOCK_RAW, SOCK_SEQPACKET) -> EPERM
            for ty in [libc::SOCK_RAW as u64, libc::SOCK_SEQPACKET as u64] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr: arch.sys_socket,
                            arch: arch.audit_arch,
                            args: [libc::AF_INET as u64, ty, 0, 0, 0, 0],
                        }
                    ),
                    DENY_EPERM,
                    "socket type {ty} must be denied"
                );
            }

            // Non-INET socket domains (AF_VSOCK, AF_PACKET, AF_NETLINK, AF_BLUETOOTH) -> EPERM
            for domain in [
                libc::AF_VSOCK as u64,
                libc::AF_PACKET as u64,
                libc::AF_NETLINK as u64,
                libc::AF_BLUETOOTH as u64,
            ] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr: arch.sys_socket,
                            arch: arch.audit_arch,
                            args: [domain, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
                        }
                    ),
                    DENY_EPERM,
                    "socket domain {domain} must be denied"
                );
            }

            // io_uring_enter / io_uring_register -> EPERM
            for nr in [arch.sys_io_uring_enter, arch.sys_io_uring_register] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr,
                            arch: arch.audit_arch,
                            args: [0; 6],
                        }
                    ),
                    DENY_EPERM
                );
            }

            // sendto(..., NULL, 0) -> ALLOW (connected TCP send)
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_sendto,
                        arch: arch.audit_arch,
                        args: [3, 0x1000, 16, 0, 0, 0],
                    }
                ),
                SECCOMP_RET_ALLOW
            );

            // sendto(..., non-NULL low bits, 16) -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_sendto,
                        arch: arch.audit_arch,
                        args: [3, 0x1000, 16, 0, 0x0000_0000_0000_2000, 16],
                    }
                ),
                DENY_EPERM
            );

            // sendto(..., non-NULL high bits only, 16) -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: arch.sys_sendto,
                        arch: arch.audit_arch,
                        args: [3, 0x1000, 16, 0, 0x0000_7fff_0000_0000, 16],
                    }
                ),
                DENY_EPERM
            );

            // Unrelated syscall (read=0) -> ALLOW
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: 0,
                        arch: arch.audit_arch,
                        args: [0; 6],
                    }
                ),
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[test]
    fn live_seccomp_blocks_io_uring_and_network_sockets_unprivileged() {
        assert!(probe_seccomp(), "kernel must support seccomp filter");

        // Fork a child so we never mutate the test runner's own seccomp state.
        // SAFETY: test child runs raw syscalls + `_exit` to avoid mutating the test runner's seccomp state.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let ok = (|| -> bool {
                if crate::hardening::drop_privileges().is_err() {
                    return false;
                }
                let filter = SeccompFilter::for_policy(true);
                if filter.apply().is_err() {
                    return false;
                }
                // 1. io_uring_setup must return EPERM.
                // SAFETY: invoking `io_uring_setup` under seccomp expecting `EPERM` before kernel dereference.
                let rc = unsafe {
                    libc::syscall(
                        SeccompArch::current().sys_io_uring_setup as libc::c_long,
                        1u32,
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    return false;
                }
                // 2. socket(AF_UNIX, SOCK_STREAM, 0) must return EPERM.
                // SAFETY: valid socket domain/type/protocol arguments; returns an fd or -1.
                let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
                if fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    return false;
                }
                // 3. socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) must return EPERM.
                // SAFETY: valid socket domain/type/protocol arguments; returns an fd or -1.
                let fd = unsafe {
                    libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
                };
                if fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    return false;
                }
                // 4. socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP=262) must return EPERM
                //    (MPTCP bypasses Landlock's IPPROTO_TCP-only connect hook).
                // SAFETY: valid socket domain/type/protocol arguments; returns an fd or -1.
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 262) };
                if fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    return false;
                }
                // 5. socket(AF_VSOCK, SOCK_STREAM, 0) must return EPERM.
                // SAFETY: valid socket domain/type/protocol arguments; returns an fd or -1.
                let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
                if fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    return false;
                }
                // 6. socket(AF_INET, SOCK_STREAM, 0) and explicit IPPROTO_TCP must succeed (left to Landlock).
                // SAFETY: valid socket domain/type/protocol arguments; owned fd closed immediately below.
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                if fd < 0 {
                    return false;
                }
                // SAFETY: `fd` was just returned by `socket` and is owned by this test.
                unsafe { libc::close(fd) };
                // SAFETY: valid socket domain/type/protocol arguments; owned fd closed immediately below.
                let fd =
                    unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP) };
                if fd < 0 {
                    return false;
                }
                // SAFETY: `fd` was just returned by `socket` and is owned by this test.
                unsafe { libc::close(fd) };
                true
            })();
            // SAFETY: async-signal-safe termination of the forked test child.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status: libc::c_int = 0;
        // SAFETY: `pid` is our forked child and `status` is a valid writable `c_int`.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "seccomp child probe failed with status {status}"
        );
    }

    #[test]
    fn wire_filter_allows_only_packet_and_raw_ip_sockets_on_both_arches() {
        for arch in [SeccompArch::X86_64, SeccompArch::AARCH64] {
            let f = SeccompFilter::for_wire_arch(arch);

            // Wrong arch -> EPERM
            assert_eq!(
                eval(
                    &f,
                    &SeccompData {
                        nr: 0,
                        arch: 0x4000_0003,
                        args: [0; 6],
                    }
                ),
                DENY_EPERM
            );

            // io_uring_* -> EPERM
            for nr in [
                arch.sys_io_uring_setup,
                arch.sys_io_uring_enter,
                arch.sys_io_uring_register,
            ] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr,
                            arch: arch.audit_arch,
                            args: [0; 6],
                        }
                    ),
                    DENY_EPERM
                );
            }

            // Allowed wire socket shapes
            for (domain, ty) in [
                (libc::AF_PACKET, libc::SOCK_RAW),
                (libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC),
                (libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK),
                (libc::AF_INET, libc::SOCK_RAW),
                (libc::AF_INET, libc::SOCK_RAW | libc::SOCK_CLOEXEC),
                (libc::AF_INET6, libc::SOCK_RAW | libc::SOCK_NONBLOCK),
            ] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr: arch.sys_socket,
                            arch: arch.audit_arch,
                            args: [domain as u64, ty as u64, 0, 0, 0, 0],
                        }
                    ),
                    SECCOMP_RET_ALLOW,
                    "expected ALLOW for wire socket domain={domain} ty={ty}"
                );
            }

            // Denied non-wire socket shapes
            for (domain, ty) in [
                (libc::AF_PACKET, libc::SOCK_STREAM),
                (libc::AF_INET, libc::SOCK_STREAM),
                (libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC),
                (libc::AF_INET6, libc::SOCK_STREAM),
                (libc::AF_INET6, libc::SOCK_DGRAM),
                (libc::AF_UNIX, libc::SOCK_STREAM),
                (libc::AF_UNIX, libc::SOCK_DGRAM),
                (libc::AF_NETLINK, libc::SOCK_RAW),
                (libc::AF_VSOCK, libc::SOCK_STREAM),
            ] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr: arch.sys_socket,
                            arch: arch.audit_arch,
                            args: [domain as u64, ty as u64, 0, 0, 0, 0],
                        }
                    ),
                    DENY_EPERM,
                    "expected DENY for wire socket domain={domain} ty={ty}"
                );
            }

            // Non-socket syscalls (read, sendto) -> ALLOW
            for nr in [0, arch.sys_sendto] {
                assert_eq!(
                    eval(
                        &f,
                        &SeccompData {
                            nr,
                            arch: arch.audit_arch,
                            args: [3, 0x1000, 16, 0, 0x2000, 16],
                        }
                    ),
                    SECCOMP_RET_ALLOW
                );
            }
        }
    }

    #[test]
    fn live_wire_seccomp_blocks_tcp_unix_netlink_and_io_uring() {
        assert!(probe_seccomp(), "kernel must support seccomp filter");
        // SAFETY: test child runs raw syscalls + `_exit` to avoid mutating the test runner.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let ok = (|| -> bool {
                if crate::hardening::drop_privileges().is_err() {
                    return false;
                }
                if SeccompFilter::for_wire().apply().is_err() {
                    return false;
                }
                // io_uring_setup -> EPERM
                // SAFETY: invoking `io_uring_setup` expecting `EPERM` before dereference.
                let rc = unsafe {
                    libc::syscall(
                        SeccompArch::current().sys_io_uring_setup as libc::c_long,
                        1u32,
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    return false;
                }
                // TCP, UDP, AF_UNIX, AF_NETLINK -> all EPERM from seccomp
                for (domain, ty) in [
                    (libc::AF_INET, libc::SOCK_STREAM),
                    (libc::AF_INET, libc::SOCK_DGRAM),
                    (libc::AF_UNIX, libc::SOCK_STREAM),
                    (libc::AF_NETLINK, libc::SOCK_RAW),
                ] {
                    // SAFETY: valid socket arguments; expects -1/EPERM from seccomp.
                    let fd = unsafe { libc::socket(domain, ty, 0) };
                    if fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                        return false;
                    }
                }
                true
            })();
            // SAFETY: async-signal-safe termination of forked test child.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status: libc::c_int = 0;
        // SAFETY: `pid` is our forked child and `status` is writable.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "wire seccomp child probe failed with status {status}"
        );
    }
}
