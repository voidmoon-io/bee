#![no_std]
#![no_main]

//! bee eBPF LSM programs.
//!
//! Programs are attached globally (`BPF_LSM_MAC`) and scope enforcement per cgroup by filtering on
//! `bpf_get_current_cgroup_id()` (with ancestor walk via [`resolve_scope`]). Return `0` to allow,
//! a negative errno to deny.
//!
//! Mediated hooks:
//! * `socket_connect` / `socket_sendmsg` — deny outbound connections and unconnected datagrams
//!   (f003) outside the per-scope `NET_ALLOW` allowlist.
//! * `file_open` — resolve the path with `bpf_d_path` and apply the per-scope rule list (subtree,
//!   postfix `*.ext`, segment `**/name`, bounded-star single-segment `*` globs) plus
//!   deny-by-default writes.
//! * `bprm_check_security` — enforce executable allowlists (inode-pinned identity first, then
//!   path).
//! * Path-mutation hooks (`path_unlink`, `path_rmdir`, `path_mkdir`, `path_mknod`, `path_symlink`,
//!   `path_truncate`, `file_truncate`, `path_chmod`, `path_chown`, `path_rename`, `path_link`) —
//!   all mediated as writes (`is_write = true`) against the full resolved target path(s).
//!
//! **A hook that cannot evaluate an operation refuses it** ([`deny_unevaluated`]). Null arguments,
//! an unavailable scratch buffer, an unresolvable path, a depth/length overflow, and an address
//! family the hook does not decode all return the denial errno rather than `0`, and emit an audit
//! record.
//!
//! All hardcoded kernel struct offsets live in [`bee_common::offsets`] and are validated against
//! `/sys/kernel/btf/vmlinux` at startup (`bee-userspace::kbtf`).

use core::ffi::c_void;

use aya_ebpf::{
    bindings::path,
    helpers::{
        bpf_d_path, bpf_get_current_ancestor_cgroup_id, bpf_get_current_cgroup_id,
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, generated,
    },
    macros::{lsm, map},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use bee_common::{
    layout::{
        DenyList, DenyRule, NetKey, ScopeMeta, WireIfaceKey, WireNetList, WireNetRule,
        FS_KIND_BOUNDED_STAR, FS_KIND_POSTFIX, FS_KIND_SEGMENT, FS_KIND_SUBTREE,
        WIRE_NET_MAX_RULES,
    },
    AccessMode, AuditRecord, Decision, Op, OpenAccess, ScopeMode, DENY_MAX_RULES, DENY_PREFIX_MAX,
    PATH_MAX, TARGET_MAX,
};

const EPERM: i32 = 1;
const EACCES: i32 = 13;

/// Kernel struct field offsets (target 6.8 x86_64), validated against BTF at startup.
use bee_common::offsets::{
    BINPRM_FILE as BINPRM_FILE_OFF, DENTRY_D_NAME as DENTRY_D_NAME_OFF,
    DENTRY_D_PARENT as DENTRY_D_PARENT_OFF, FILE_F_INODE as FILE_F_INODE_OFF,
    FILE_F_MODE as FILE_F_MODE_OFF, FILE_F_PATH as FILE_F_PATH_OFF, INODE_I_INO as INODE_I_INO_OFF,
    INODE_I_SB as INODE_I_SB_OFF, MSGHDR_MSG_NAME as MSGHDR_MSG_NAME_OFF,
    MSGHDR_MSG_NAMELEN as MSGHDR_MSG_NAMELEN_OFF, PATH_DENTRY as PATH_DENTRY_OFF,
    QSTR_NAME as QSTR_NAME_OFF, SOCKET_SK as SOCKET_SK_OFF,
    SOCK_COMMON_BOUND_DEV_IF as SOCK_COMMON_BOUND_DEV_IF_OFF,
    SOCK_COMMON_FAMILY as SOCK_COMMON_FAMILY_OFF, SOCK_SK_COMMON as SOCK_SK_COMMON_OFF,
    SUPER_BLOCK_S_DEV as SUPER_BLOCK_S_DEV_OFF,
};

/// `FMODE_WRITE` (UAPI-stable): the open requests write access. Set for `O_WRONLY`/`O_RDWR`.
const FMODE_WRITE: u32 = 0x2;

use bee_common::{
    FLAG_EXFIL_ENFORCED, FLAG_FS_WRITE_DEFAULT_DENY, FLAG_NET_ENFORCED, FLAG_WIRE_SCOPE,
};

// UAPI address families & socket types (stable Linux ABI).
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const AF_PACKET: u16 = 17;
const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;
const SOCK_TYPE_MASK: i32 = 0x0f;
const SOL_SOCKET: i32 = 1;
const SO_BINDTODEVICE: i32 = 25;
const SO_BINDTOIFINDEX: i32 = 62;

/// Max dentry depth walked via `dentry->d_parent`. Exceeding this fails closed.
const MAX_DENTRY_DEPTH: usize = 48;
/// Scratch buffer size for reading a single path component (`NAME_MAX` = 255 + NUL).
const NAME_BUF_SIZE: usize = 512;
const NAME_MAX_LEN: usize = 255;
/// Reserve 256 bytes at the tail of `WALKBUF` / `PATHBUF` so variable-offset
/// `bpf_probe_read_kernel` writes of up to `NAME_MAX_LEN` bytes are provably in bounds.
const WALK_END: usize = PATH_MAX - 256;
/// Max bytes scanned by `match_segment` and `compute_mount_prefix_len`. Beyond this bound,
/// `match_segment` fails closed (`deny` matches, grant does not) and `compute_mount_prefix_len`
/// fails closed (`-1`).
const SEGMENT_SCAN_MAX: usize = 192;
/// Max steps for the two-pointer wildcard matcher on a basename (`<= 255` bytes). Beyond this
/// bound on long basenames or pathological backtracking, `match_bounded_star` fails closed
/// (`deny` matches, grant does not).
const STAR_MAX_STEPS: usize = 128;

/// Cgroups bee manages, keyed by cgroup id → mode/flags. Absence ⇒ not ours ⇒ do not enforce.
#[map]
static SCOPES: HashMap<u64, ScopeMeta> = HashMap::with_max_entries(1024, 0);

const MAX_CGROUP_DEPTH: i32 = 16;

/// Resolve the bee scope governing the current task. Returns the governing scope cgroup id, or `0`
/// if the current task is not inside any bee scope.
#[inline(never)]
fn resolve_scope() -> u64 {
    let cur = unsafe { bpf_get_current_cgroup_id() };
    if unsafe { SCOPES.get(&cur) }.is_some() {
        return cur;
    }
    let mut level: i32 = 0;
    while level < MAX_CGROUP_DEPTH {
        let id = unsafe { bpf_get_current_ancestor_cgroup_id(level) };
        if id != 0 && id != cur && unsafe { SCOPES.get(&id) }.is_some() {
            return id;
        }
        level += 1;
    }
    0
}

/// Does this scope enforce filesystem rules (either an `FS_DENY` entry or
/// `FLAG_FS_WRITE_DEFAULT_DENY`)? Kept `#[inline(never)]` so callers do not split verifier state
/// on `ScopeMeta.flags` before invoking `check_pathbuf`.
#[inline(never)]
fn scope_enforces_fs(cgid: u64) -> bool {
    if unsafe { FS_DENY.get(&cgid) }.is_some() {
        return true;
    }
    if let Some(meta) = unsafe { SCOPES.get(&cgid) } {
        return meta.flags & FLAG_FS_WRITE_DEFAULT_DENY != 0;
    }
    false
}

/// Does this scope enforce network egress (`FLAG_NET_ENFORCED`)?
#[inline(never)]
fn scope_enforces_net(cgid: u64) -> bool {
    if let Some(meta) = unsafe { SCOPES.get(&cgid) } {
        return meta.flags & FLAG_NET_ENFORCED != 0;
    }
    false
}

/// Does this scope enforce exfiltration correlation (`FLAG_EXFIL_ENFORCED`)?
#[inline(never)]
fn scope_enforces_exfil(cgid: u64) -> bool {
    if let Some(meta) = unsafe { SCOPES.get(&cgid) } {
        return meta.flags & FLAG_EXFIL_ENFORCED != 0;
    }
    false
}

/// Is this scope a Wire worker scope (`FLAG_WIRE_SCOPE`, ADR 0005 Decision 3)?
#[inline(never)]
fn scope_is_wire(cgid: u64) -> bool {
    if let Some(meta) = unsafe { SCOPES.get(&cgid) } {
        return meta.flags & FLAG_WIRE_SCOPE != 0;
    }
    false
}

/// Does `file_open` need to inspect paths for this scope (either FS rules or exfil correlation)?
#[inline(never)]
fn scope_needs_file_open(cgid: u64) -> bool {
    scope_enforces_fs(cgid) || scope_enforces_exfil(cgid)
}

/// Has any process in `cgid` opened a sensitive path?
#[inline(never)]
fn is_exfil_tainted(cgid: u64) -> bool {
    matches!(unsafe { EXFIL_TAINT.get(&cgid) }, Some(&1))
}

/// Per-cgroup file rules (denies + read/write grants, sorted most-specific-first).
#[map]
static FS_DENY: HashMap<u64, DenyList> = HashMap::with_max_entries(1024, 0);

/// Allowed network destinations, keyed by `{cgroup_id, family, port, addr}`. Presence ⇒ allowed.
#[map]
static NET_ALLOW: HashMap<NetKey, u8> = HashMap::with_max_entries(4096, 0);

/// Allowed `AF_PACKET` interface indexes for Wire scopes (`FLAG_WIRE_SCOPE`), keyed by
/// `{cgroup_id, ifindex}` (ADR 0005 Decision 3). Presence ⇒ allowed.
#[map]
static WIRE_IFACE: HashMap<WireIfaceKey, u8> = HashMap::with_max_entries(256, 0);

/// Allowed lab IPv4/IPv6 CIDR prefixes per Wire scope for raw IP sockets (ADR 0005 Decision 3).
/// Kept strictly separate from `NET_ALLOW` (session IP egress).
#[map]
static WIRE_NET: HashMap<u64, WireNetList> = HashMap::with_max_entries(1024, 0);

/// Per-cgroup executable allowlist (inode pins + path prefixes). Presence ⇒ exec is enforced.
#[map]
static EXEC_ALLOW: HashMap<u64, DenyList> = HashMap::with_max_entries(1024, 0);

/// Per-cgroup sensitive path patterns for exfiltration correlation (US3 / FR-012).
#[map]
static EXFIL_SENSITIVE: HashMap<u64, DenyList> = HashMap::with_max_entries(1024, 0);

/// Scope-wide exfiltration taint latch (`cgid -> 1` once any process in the scope opens a
/// sensitive path). Cleared only on scope teardown.
#[map]
static EXFIL_TAINT: HashMap<u64, u8> = HashMap::with_max_entries(1024, 0);

/// Primary per-CPU path scratch buffer (`bpf_d_path` output / assembled full path).
#[map]
static PATHBUF: PerCpuArray<[u8; PATH_MAX]> = PerCpuArray::with_max_entries(1, 0);

/// Secondary per-CPU path scratch buffer for bounded `dentry->d_parent` walks and suffix checks.
#[map]
static WALKBUF: PerCpuArray<[u8; PATH_MAX]> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU scratch buffer for reading a single dentry component name (`qstr.name`).
#[map]
static NAMEBUF: PerCpuArray<[u8; NAME_BUF_SIZE]> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU matcher state (`[u16; 6]`) so loop-carried matcher variables live in map memory and
/// converge cleanly across branches in the BPF verifier without bit-packing overhead.
#[map]
static MATCH_STATE: PerCpuArray<[u16; 6]> = PerCpuArray::with_max_entries(1, 0);

/// Audit records streamed to user space.
#[map]
static AUDIT_RB: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Refuse an operation the hook enforces but could not evaluate.
#[inline(never)]
fn deny_unevaluated(cgid: u64, op: u8, errno: i32) -> i32 {
    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    emit_audit(cgid, op, observe, errno, OpenAccess::Unknown as u8);
    if observe {
        0
    } else {
        errno
    }
}

// ---------------------------------------------------------------------------
// Network hooks: socket_connect & socket_sendmsg (f003, US3 exfiltration)
// ---------------------------------------------------------------------------

/// Parse an `AF_INET` or `AF_INET6` `sockaddr` into `key.{family, port, addr}`.
/// Returns `true` iff `addr` is a valid IPv4/IPv6 sockaddr.
#[inline(never)]
fn parse_ip_sockaddr(addr: *const u8, addr_len: i32, key: &mut NetKey) -> bool {
    if addr.is_null() || addr_len < 2 {
        return false;
    }
    let family = match unsafe { bpf_probe_read_kernel(addr as *const u16) } {
        Ok(f) => f,
        Err(_) => return false,
    };
    match family {
        AF_INET => {
            if addr_len < 8 {
                return false;
            }
            let Ok(port_be) = (unsafe { bpf_probe_read_kernel((addr as usize + 2) as *const u16) })
            else {
                return false;
            };
            let Ok(a) = (unsafe { bpf_probe_read_kernel((addr as usize + 4) as *const [u8; 4]) })
            else {
                return false;
            };
            key.family = AF_INET;
            key.port = u16::from_be(port_be);
            key.addr = [0; 16];
            key.addr[..4].copy_from_slice(&a);
            true
        }
        AF_INET6 => {
            if addr_len < 24 {
                return false;
            }
            let Ok(port_be) = (unsafe { bpf_probe_read_kernel((addr as usize + 2) as *const u16) })
            else {
                return false;
            };
            let Ok(a) = (unsafe { bpf_probe_read_kernel((addr as usize + 8) as *const [u8; 16]) })
            else {
                return false;
            };
            key.family = AF_INET6;
            key.port = u16::from_be(port_be);
            key.addr = a;
            true
        }
        _ => false,
    }
}

/// Block (or observe) a network operation from an exfiltration-tainted scope.
/// Extracts the 20-byte binary `ip:port` target when `addr` is a valid `AF_INET`/`AF_INET6`
/// `sockaddr`, or emits an empty target otherwise (e.g. pre-connected `sendmsg` or non-IP).
#[inline(never)]
fn block_exfil_net(cgid: u64, addr: *const u8, addr_len: i32) -> i32 {
    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    let mut key = NetKey {
        cgroup_id: cgid,
        family: 0,
        port: 0,
        _pad: [0; 4],
        addr: [0; 16],
    };
    if parse_ip_sockaddr(addr, addr_len, &mut key) {
        emit_audit_net(cgid, Op::Exfil as u8, observe, -EPERM, &key);
    } else {
        emit_audit(
            cgid,
            Op::Exfil as u8,
            observe,
            -EPERM,
            OpenAccess::Unknown as u8,
        );
    }
    if observe {
        0
    } else {
        -EPERM
    }
}

/// Block (or observe) `socket_sendmsg` from an exfiltration-tainted scope, extracting
/// `msg->msg_name` when present (e.g. unconnected UDP `sendto`) or auditing an empty target for
/// pre-connected sockets (`msg_name == NULL`).
#[inline(never)]
fn block_exfil_sendmsg(cgid: u64, msg: *const u8) -> i32 {
    let mut msg_name: *const u8 = core::ptr::null();
    let mut msg_namelen: i32 = 0;
    if !msg.is_null() {
        if let Ok(p) = unsafe {
            bpf_probe_read_kernel((msg as usize + MSGHDR_MSG_NAME_OFF) as *const *const u8)
        } {
            msg_name = p;
        }
        if let Ok(n) =
            unsafe { bpf_probe_read_kernel((msg as usize + MSGHDR_MSG_NAMELEN_OFF) as *const i32) }
        {
            msg_namelen = n;
        }
    }
    block_exfil_net(cgid, msg_name, msg_namelen)
}

/// Validate a destination `sockaddr` against `NET_ALLOW` for `socket_connect` and `socket_sendmsg`.
#[inline(never)]
fn mediate_sockaddr(cgid: u64, op: u8, addr: *const u8, addr_len: i32) -> i32 {
    let mut key = NetKey {
        cgroup_id: cgid,
        family: 0,
        port: 0,
        _pad: [0; 4],
        addr: [0; 16],
    };
    if !parse_ip_sockaddr(addr, addr_len, &mut key) {
        return deny_unevaluated(cgid, op, -EPERM);
    }

    if unsafe { NET_ALLOW.get(&key) }.is_some() {
        return 0;
    }

    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    emit_audit_net(cgid, op, observe, -EPERM, &key);
    if observe {
        0
    } else {
        -EPERM
    }
}

/// Validate an `AF_PACKET` `sockaddr_ll` against `WIRE_IFACE` (ADR 0005 Decision 3).
/// Rejects `ifindex <= 0` (including `0`, which binds to all interfaces) and any unlisted ifindex.
#[inline(never)]
fn mediate_wire_packet_sockaddr(cgid: u64, op: u8, addr: *const u8, addr_len: i32) -> i32 {
    if addr.is_null() || addr_len < 8 {
        return deny_unevaluated(cgid, op, -EPERM);
    }
    // `struct sockaddr_ll`: sll_family (u16 @ 0), sll_protocol (__be16 @ 2), sll_ifindex (i32 @ 4).
    let Ok(ifindex) = (unsafe { bpf_probe_read_kernel((addr as usize + 4) as *const i32) }) else {
        return deny_unevaluated(cgid, op, -EPERM);
    };
    if ifindex > 0 {
        let key = WireIfaceKey {
            cgroup_id: cgid,
            ifindex: ifindex as u32,
            _pad: 0,
        };
        if unsafe { WIRE_IFACE.get(&key) }.is_some() {
            return 0;
        }
    }
    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    let mut audit_key = NetKey {
        cgroup_id: cgid,
        family: AF_PACKET,
        port: 0,
        _pad: [0; 4],
        addr: [0; 16],
    };
    let idx_bytes = if ifindex > 0 {
        (ifindex as u32).to_le_bytes()
    } else {
        0u32.to_le_bytes()
    };
    audit_key.addr[0] = idx_bytes[0];
    audit_key.addr[1] = idx_bytes[1];
    audit_key.addr[2] = idx_bytes[2];
    audit_key.addr[3] = idx_bytes[3];
    emit_audit_net(cgid, op, observe, -EPERM, &audit_key);
    if observe {
        0
    } else {
        -EPERM
    }
}

#[lsm(hook = "socket_create")]
pub fn socket_create(ctx: LsmContext) -> i32 {
    // Never mediate kernel-internal sockets (`kern != 0`).
    let kern: i32 = ctx.arg(3);
    if kern != 0 {
        return 0;
    }
    let cgid = resolve_scope();
    if cgid == 0 {
        return 0;
    }
    let family: i32 = ctx.arg(0);
    let raw_type: i32 = ctx.arg(1);
    let sock_type = raw_type & SOCK_TYPE_MASK;
    let allowed = if scope_is_wire(cgid) {
        // ADR 0005 Decisions 1 & 3: a Wire scope may open only packet sockets or raw IP sockets.
        (family == AF_PACKET as i32 && (sock_type == SOCK_RAW || sock_type == SOCK_DGRAM))
            || ((family == AF_INET as i32 || family == AF_INET6 as i32) && sock_type == SOCK_RAW)
    } else {
        // Ordinary tool/proxy scopes may never open AF_PACKET or raw IP sockets.
        !(family == AF_PACKET as i32
            || ((family == AF_INET as i32 || family == AF_INET6 as i32) && sock_type == SOCK_RAW))
    };
    if allowed {
        return 0;
    }
    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    emit_audit_socket_create(cgid, observe, -EPERM, family, sock_type);
    if observe {
        0
    } else {
        -EPERM
    }
}

/// Check whether `(family, addr)` matches one CIDR prefix in `WIRE_NET[cgid]`.
#[inline(never)]
fn wire_net_matches_rule(rule: &WireNetRule, family: u16, addr: &[u8; 16]) -> bool {
    if rule.family != family {
        return false;
    }
    let max_bits = if family == AF_INET {
        32usize
    } else if family == AF_INET6 {
        128usize
    } else {
        return false;
    };
    let plen = rule.prefix_len as usize;
    if plen == 0 || plen > max_bits {
        return false;
    }
    let mut i: usize = 0;
    while i < 16 {
        let bit_start = i * 8;
        if bit_start >= plen {
            break;
        }
        let rem = plen - bit_start;
        let mask: u8 = if rem >= 8 {
            0xff
        } else {
            !(0xffu8.wrapping_shr((rem as u32) & 7))
        };
        if (addr[i] & mask) != (rule.addr[i] & mask) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(never)]
fn wire_net_allows(cgid: u64, family: u16, addr: &[u8; 16]) -> bool {
    let Some(list) = (unsafe { WIRE_NET.get(&cgid) }) else {
        return false;
    };
    let count = (list.count as usize).min(WIRE_NET_MAX_RULES);
    let mut i: usize = 0;
    while i < WIRE_NET_MAX_RULES {
        if i >= count {
            break;
        }
        if wire_net_matches_rule(&list.rules[i], family, addr) {
            return true;
        }
        i += 1;
    }
    false
}

/// Read `sock->sk->__sk_common.skc_bound_dev_if` (0 when unbound, <0 on read failure).
#[inline(never)]
fn read_sock_bound_dev_if(sock: *const u8) -> i32 {
    if sock.is_null() {
        return -1;
    }
    let Ok(sk) =
        (unsafe { bpf_probe_read_kernel((sock as usize + SOCKET_SK_OFF) as *const *const u8) })
    else {
        return -1;
    };
    if sk.is_null() {
        return -1;
    }
    match unsafe {
        bpf_probe_read_kernel(
            (sk as usize + SOCK_SK_COMMON_OFF + SOCK_COMMON_BOUND_DEV_IF_OFF) as *const i32,
        )
    } {
        Ok(idx) => idx,
        Err(_) => -1,
    }
}

/// Read `sock->sk->__sk_common.skc_family` (0 on read failure).
#[inline(never)]
fn read_sock_family(sock: *const u8) -> u16 {
    if sock.is_null() {
        return 0;
    }
    let Ok(sk) =
        (unsafe { bpf_probe_read_kernel((sock as usize + SOCKET_SK_OFF) as *const *const u8) })
    else {
        return 0;
    };
    if sk.is_null() {
        return 0;
    }
    match unsafe {
        bpf_probe_read_kernel(
            (sk as usize + SOCK_SK_COMMON_OFF + SOCK_COMMON_FAMILY_OFF) as *const u16,
        )
    } {
        Ok(fam) => fam,
        Err(_) => 0,
    }
}

/// True iff `sock` is bound via `SO_BINDTODEVICE`/`SO_BINDTOIFINDEX` to an ifindex in `WIRE_IFACE`.
#[inline(never)]
fn wire_sock_bound_if_ok(cgid: u64, sock: *const u8) -> bool {
    let bound_if = read_sock_bound_dev_if(sock);
    if bound_if <= 0 {
        return false;
    }
    let key = WireIfaceKey {
        cgroup_id: cgid,
        ifindex: bound_if as u32,
        _pad: 0,
    };
    unsafe { WIRE_IFACE.get(&key) }.is_some()
}

/// Validate a raw `AF_INET`/`AF_INET6` sockaddr in a Wire scope against `WIRE_NET` (not
/// `NET_ALLOW`) and, for `connect`/`sendmsg`, require `skc_bound_dev_if` ∈ `WIRE_IFACE`
/// (ADR 0005 Decision 3). Kept to <= 5 args for the BPF subprogram ABI.
#[inline(never)]
fn mediate_wire_ip_sockaddr(
    cgid: u64,
    op: u8,
    sock: *const u8,
    addr: *const u8,
    addr_len: i32,
) -> i32 {
    let mut key = NetKey {
        cgroup_id: cgid,
        family: 0,
        port: 0,
        _pad: [0; 4],
        addr: [0; 16],
    };
    if !parse_ip_sockaddr(addr, addr_len, &mut key) {
        return deny_unevaluated(cgid, op, -EPERM);
    }
    let require_bound_if = op != Op::SocketBind as u8;
    let net_ok = wire_net_allows(cgid, key.family, &key.addr);
    let if_ok = !require_bound_if || wire_sock_bound_if_ok(cgid, sock);
    if net_ok && if_ok {
        return 0;
    }
    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    emit_audit_net(cgid, op, observe, -EPERM, &key);
    if observe {
        0
    } else {
        -EPERM
    }
}

#[lsm(hook = "socket_setsockopt")]
pub fn socket_setsockopt(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 {
        return 0;
    }
    let level: i32 = ctx.arg(1);
    let optname: i32 = ctx.arg(2);
    if level == SOL_SOCKET && (optname == SO_BINDTODEVICE || optname == SO_BINDTOIFINDEX) {
        if !scope_is_wire(cgid) && scope_enforces_net(cgid) {
            let observe = match unsafe { SCOPES.get(&cgid) } {
                Some(m) => m.mode == ScopeMode::Observe as u8,
                None => false,
            };
            emit_audit_pair(
                cgid,
                Op::SocketSetsockopt as u8,
                observe,
                -EPERM,
                level,
                optname,
            );
            return if observe { 0 } else { -EPERM };
        }
    }
    0
}

#[lsm(hook = "socket_bind")]
pub fn socket_bind(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 {
        return 0;
    }
    let sock: *const u8 = ctx.arg(0);
    let addr: *const u8 = ctx.arg(1);
    let addr_len: i32 = ctx.arg(2);
    if scope_is_wire(cgid) {
        if addr.is_null() || addr_len < 2 {
            return deny_unevaluated(cgid, Op::SocketBind as u8, -EPERM);
        }
        let Ok(family) = (unsafe { bpf_probe_read_kernel(addr as *const u16) }) else {
            return deny_unevaluated(cgid, Op::SocketBind as u8, -EPERM);
        };
        if family == AF_PACKET {
            return mediate_wire_packet_sockaddr(cgid, Op::SocketBind as u8, addr, addr_len);
        }
        return mediate_wire_ip_sockaddr(cgid, Op::SocketBind as u8, sock, addr, addr_len);
    }
    // Defense in depth: even an inherited AF_PACKET fd in a non-Wire scope cannot bind.
    if !addr.is_null() && addr_len >= 2 {
        if let Ok(AF_PACKET) = unsafe { bpf_probe_read_kernel(addr as *const u16) } {
            return mediate_wire_packet_sockaddr(cgid, Op::SocketBind as u8, addr, addr_len);
        }
    }
    0
}

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 {
        return 0;
    }
    let sock: *const u8 = ctx.arg(0);
    let addr: *const u8 = ctx.arg(1);
    let addr_len: i32 = ctx.arg(2);
    if scope_enforces_exfil(cgid) && is_exfil_tainted(cgid) {
        let rc = block_exfil_net(cgid, addr, addr_len);
        if rc != 0 {
            return rc;
        }
    }
    if scope_is_wire(cgid) {
        return mediate_wire_ip_sockaddr(cgid, Op::Connect as u8, sock, addr, addr_len);
    }
    if !scope_enforces_net(cgid) {
        return 0;
    }
    mediate_sockaddr(cgid, Op::Connect as u8, addr, addr_len)
}

#[lsm(hook = "socket_sendmsg")]
pub fn socket_sendmsg(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 {
        return 0;
    }
    let sock: *const u8 = ctx.arg(0);
    // arg1 is `struct msghdr *msg`.
    let msg: *const u8 = ctx.arg(1);
    if scope_enforces_exfil(cgid) && is_exfil_tainted(cgid) {
        let rc = block_exfil_sendmsg(cgid, msg);
        if rc != 0 {
            return rc;
        }
    }
    let is_wire = scope_is_wire(cgid);
    if !scope_enforces_net(cgid) && !is_wire {
        return 0;
    }
    if msg.is_null() {
        return deny_unevaluated(cgid, Op::SendMsg as u8, -EPERM);
    }
    let msg_name = match unsafe {
        bpf_probe_read_kernel((msg as usize + MSGHDR_MSG_NAME_OFF) as *const *const u8)
    } {
        Ok(p) => p,
        Err(_) => return deny_unevaluated(cgid, Op::SendMsg as u8, -EPERM),
    };
    let msg_namelen = match unsafe {
        bpf_probe_read_kernel((msg as usize + MSGHDR_MSG_NAMELEN_OFF) as *const i32)
    } {
        Ok(n) => n,
        Err(_) => return deny_unevaluated(cgid, Op::SendMsg as u8, -EPERM),
    };
    // Already-connected or bound socket (`msg_name == NULL`):
    // - For ordinary scopes, destination was mediated by `socket_connect`.
    // - For Wire scopes, `AF_PACKET` was mediated by `socket_bind`; raw `AF_INET`/`AF_INET6`
    //   must still hold a valid `skc_bound_dev_if` ∈ `WIRE_IFACE`; unknown families fail closed.
    if msg_name.is_null() || msg_namelen <= 0 {
        if !is_wire {
            return 0;
        }
        let fam = read_sock_family(sock);
        if fam == AF_PACKET {
            return 0;
        }
        if fam == AF_INET || fam == AF_INET6 {
            if wire_sock_bound_if_ok(cgid, sock) {
                return 0;
            }
            return deny_unevaluated(cgid, Op::SendMsg as u8, -EPERM);
        }
        return deny_unevaluated(cgid, Op::SendMsg as u8, -EPERM);
    }
    if is_wire {
        if msg_namelen >= 2 {
            if let Ok(AF_PACKET) = unsafe { bpf_probe_read_kernel(msg_name as *const u16) } {
                return mediate_wire_packet_sockaddr(cgid, Op::SendMsg as u8, msg_name, msg_namelen);
            }
        }
        return mediate_wire_ip_sockaddr(cgid, Op::SendMsg as u8, sock, msg_name, msg_namelen);
    }
    mediate_sockaddr(cgid, Op::SendMsg as u8, msg_name, msg_namelen)
}

// ---------------------------------------------------------------------------
// File open & exec hooks
// ---------------------------------------------------------------------------

/// If `PATHBUF[0..plen]` matches any sensitive-path rule in `EXFIL_SENSITIVE[cgid]`, latch
/// `EXFIL_TAINT[cgid] = 1`.
#[inline(never)]
fn check_exfil_taint_pathbuf(cgid: u64, plen: usize) {
    if is_exfil_tainted(cgid) {
        return;
    }
    let buf_ptr = match PATHBUF.get_ptr(0) {
        Some(p) => p,
        None => return,
    };
    let sensitive = match unsafe { EXFIL_SENSITIVE.get(&cgid) } {
        Some(list) => list,
        None => return,
    };
    let buf = unsafe { &*buf_ptr };
    if fs_match_mode(buf, plen, sensitive) >= 0 {
        let val: u8 = 1;
        let _ = EXFIL_TAINT.insert(&cgid, &val, 0);
    }
}

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_needs_file_open(cgid) {
        return 0;
    }

    let file: *const c_void = ctx.arg(0);
    if file.is_null() {
        return deny_unevaluated(cgid, Op::FileOpen as u8, -EACCES);
    }
    let f_mode = unsafe { *((file as usize + FILE_F_MODE_OFF) as *const u32) };
    let is_write_raw = f_mode & FMODE_WRITE;

    let buf_ptr = match PATHBUF.get_ptr_mut(0) {
        Some(p) => p,
        None => return deny_unevaluated(cgid, Op::FileOpen as u8, -EACCES),
    };
    let path_ptr = (file as usize + FILE_F_PATH_OFF) as *mut path;
    let ret = unsafe { bpf_d_path(path_ptr, buf_ptr as *mut i8, PATH_MAX as u32) };
    if ret <= 0 {
        return deny_unevaluated(cgid, Op::FileOpen as u8, -EACCES);
    }
    let plen = resolved_len(ret);
    if scope_enforces_fs(cgid) {
        let rc = check_pathbuf(cgid, Op::FileOpen as u8, is_write_raw, plen);
        if rc != 0 {
            return rc;
        }
    }
    if scope_enforces_exfil(cgid) {
        check_exfil_taint_pathbuf(cgid, plen);
    }
    0
}

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 {
        return 0;
    }
    let allow = match unsafe { EXEC_ALLOW.get(&cgid) } {
        Some(a) => a,
        None => return 0,
    };

    let bprm: *const u8 = ctx.arg(0);
    if bprm.is_null() {
        return deny_unevaluated(cgid, Op::Exec as u8, -EACCES);
    }
    let file_val = unsafe { *((bprm as usize + BINPRM_FILE_OFF) as *const usize) };
    if file_val == 0 {
        return deny_unevaluated(cgid, Op::Exec as u8, -EACCES);
    }

    let (ino, dev) = file_identity(file_val);
    if allow_pins(allow, ino, dev) {
        return 0;
    }

    let buf_ptr = match PATHBUF.get_ptr_mut(0) {
        Some(p) => p,
        None => return deny_unevaluated(cgid, Op::Exec as u8, -EACCES),
    };
    let path_ptr = (file_val + FILE_F_PATH_OFF) as *mut path;
    let ret = unsafe { bpf_d_path(path_ptr, buf_ptr as *mut i8, PATH_MAX as u32) };
    if ret <= 0 {
        return deny_unevaluated(cgid, Op::Exec as u8, -EACCES);
    }
    let plen = resolved_len(ret);
    let buf = unsafe { &*buf_ptr };
    if matches_any(buf, plen, allow) {
        return 0;
    }

    let observe = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => m.mode == ScopeMode::Observe as u8,
        None => false,
    };
    emit_audit(
        cgid,
        Op::Exec as u8,
        observe,
        -EACCES,
        AUDIT_WITH_PATH | OpenAccess::Unknown as u8,
    );
    if observe {
        0
    } else {
        -EACCES
    }
}

// ---------------------------------------------------------------------------
// Path-mutation hooks (all checked with is_write = true)
// ---------------------------------------------------------------------------

#[lsm(hook = "path_unlink")]
pub fn path_unlink(ctx: LsmContext) -> i32 {
    let dir: *mut path = ctx.arg(0);
    let dentry: *const u8 = ctx.arg(1);
    mediate_dir_dentry_hook(Op::PathUnlink as u8, dir, dentry)
}

#[lsm(hook = "path_rmdir")]
pub fn path_rmdir(ctx: LsmContext) -> i32 {
    let dir: *mut path = ctx.arg(0);
    let dentry: *const u8 = ctx.arg(1);
    mediate_dir_dentry_hook(Op::PathRmdir as u8, dir, dentry)
}

#[lsm(hook = "path_mkdir")]
pub fn path_mkdir(ctx: LsmContext) -> i32 {
    let dir: *mut path = ctx.arg(0);
    let dentry: *const u8 = ctx.arg(1);
    mediate_dir_dentry_hook(Op::PathMkdir as u8, dir, dentry)
}

#[lsm(hook = "path_mknod")]
pub fn path_mknod(ctx: LsmContext) -> i32 {
    // Use bounded dentry->d_parent walk so this works even on kernels where path_mknod is outside
    // sleepable_lsm_hooks / btf_allowlist_d_path.
    let dir: *const u8 = ctx.arg(0);
    let dentry: *const u8 = ctx.arg(1);
    mediate_dir_dentry_walk_hook(Op::PathMknod as u8, dir, dentry)
}

#[lsm(hook = "path_symlink")]
pub fn path_symlink(ctx: LsmContext) -> i32 {
    let dir: *mut path = ctx.arg(0);
    let dentry: *const u8 = ctx.arg(1);
    mediate_dir_dentry_hook(Op::PathSymlink as u8, dir, dentry)
}

#[lsm(hook = "path_truncate")]
pub fn path_truncate(ctx: LsmContext) -> i32 {
    let p: *mut path = ctx.arg(0);
    mediate_path_hook(Op::PathTruncate as u8, p)
}

#[lsm(hook = "file_truncate")]
pub fn file_truncate(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_enforces_fs(cgid) {
        return 0;
    }

    // arg0 is `struct file *`. `security_file_truncate` is not in Linux 6.8's d_path allowlist,
    // so resolve `file->f_path.dentry` via a bounded `dentry->d_parent` walk.
    let file: *const u8 = ctx.arg(0);
    if file.is_null() {
        return deny_unevaluated(cgid, Op::FileTruncate as u8, -EACCES);
    }
    let dentry = match unsafe {
        bpf_probe_read_kernel(
            (file as usize + FILE_F_PATH_OFF + PATH_DENTRY_OFF) as *const *const u8,
        )
    } {
        Ok(d) => d,
        Err(_) => return deny_unevaluated(cgid, Op::FileTruncate as u8, -EACCES),
    };
    let plen = walk_dentry_into_pathbuf(dentry);
    if plen <= 0 {
        return deny_unevaluated(cgid, Op::FileTruncate as u8, -EACCES);
    }
    check_pathbuf(cgid, Op::FileTruncate as u8, 1, plen as usize)
}

#[lsm(hook = "path_chmod")]
pub fn path_chmod(ctx: LsmContext) -> i32 {
    let p: *mut path = ctx.arg(0);
    mediate_path_hook(Op::PathChmod as u8, p)
}

#[lsm(hook = "path_chown")]
pub fn path_chown(ctx: LsmContext) -> i32 {
    let p: *mut path = ctx.arg(0);
    mediate_path_hook(Op::PathChown as u8, p)
}

#[lsm(hook = "path_rename")]
pub fn path_rename(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_enforces_fs(cgid) {
        return 0;
    }

    // Mediate BOTH old_dir + old_dentry AND new_dir + new_dentry as writes.
    let old_dir: *mut path = ctx.arg(0);
    let old_dentry: *const u8 = ctx.arg(1);
    let r1 = mediate_dir_dentry_in_scope(cgid, Op::PathRename as u8, old_dir, old_dentry);
    if r1 != 0 {
        return r1;
    }

    let new_dir: *mut path = ctx.arg(2);
    let new_dentry: *const u8 = ctx.arg(3);
    mediate_dir_dentry_in_scope(cgid, Op::PathRename as u8, new_dir, new_dentry)
}

#[lsm(hook = "path_link")]
pub fn path_link(ctx: LsmContext) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_enforces_fs(cgid) {
        return 0;
    }

    let old_dentry: *const u8 = ctx.arg(0);
    let new_dir: *mut path = ctx.arg(1);
    let new_dentry: *const u8 = ctx.arg(2);

    // 1. Mediate destination `new_dir + new_dentry` as write.
    let r1 = mediate_dir_dentry_in_scope(cgid, Op::PathLink as u8, new_dir, new_dentry);
    if r1 != 0 {
        return r1;
    }

    // 2. Mediate source `old_dentry` as write (hard-linking a denied or read-only file into a
    // writable directory would grant a writable alias to the same inode). Reconcile any submount
    // prefix from `new_dir` (hard links cannot cross mounts).
    let plen = resolve_link_source_path(old_dentry, new_dir);
    if plen <= 0 {
        return deny_unevaluated(cgid, Op::PathLink as u8, -EACCES);
    }
    check_pathbuf(cgid, Op::PathLink as u8, 1, plen as usize)
}

// ---------------------------------------------------------------------------
// Path mediation helpers (all `#[inline(never)]` subprograms obey BPF ABI:
// <= 5 scalar/ptr args, <= 64-bit return value)
// ---------------------------------------------------------------------------

/// Evaluate `PATHBUF[0..plen]` against `FS_DENY[cgid]` + `write_default_deny` and emit audit on
/// denial/observation. `is_write_raw != 0` indicates a write operation; kept as a raw `u32` until
/// after `fs_match_mode` returns so the verifier does not multiply rule-matching states by 4x.
#[inline(never)]
fn check_pathbuf(cgid: u64, op: u8, is_write_raw: u32, plen: usize) -> i32 {
    let meta = match unsafe { SCOPES.get(&cgid) } {
        Some(m) => *m,
        None => return 0,
    };
    let buf_ptr = match PATHBUF.get_ptr(0) {
        Some(p) => p,
        None => return deny_unevaluated(cgid, op, -EACCES),
    };
    let buf = unsafe { &*buf_ptr };
    let matched_mode = match unsafe { FS_DENY.get(&cgid) } {
        Some(list) => fs_match_mode(buf, plen, list),
        None => -1,
    };
    let is_write = is_write_raw != 0;
    let blocked = if matched_mode >= 0 {
        let mode = AccessMode(matched_mode as u8);
        if mode.is_deny() {
            true
        } else {
            let requested = if is_write {
                AccessMode::WRITE
            } else {
                AccessMode::READ
            };
            !mode.contains(requested)
        }
    } else {
        is_write && (meta.flags & FLAG_FS_WRITE_DEFAULT_DENY != 0)
    };
    if !blocked {
        return 0;
    }
    let observe = meta.mode == ScopeMode::Observe as u8;
    let access = if is_write {
        OpenAccess::Write
    } else {
        OpenAccess::Read
    };
    emit_audit(cgid, op, observe, -EACCES, AUDIT_WITH_PATH | access as u8);
    if observe {
        0
    } else {
        -EACCES
    }
}

#[inline(always)]
fn mediate_path_hook(op: u8, p: *mut path) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_enforces_fs(cgid) {
        return 0;
    }
    if p.is_null() {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    let buf_ptr = match PATHBUF.get_ptr_mut(0) {
        Some(ptr) => ptr,
        None => return deny_unevaluated(cgid, op, -EACCES),
    };
    let ret = unsafe { bpf_d_path(p, buf_ptr as *mut i8, PATH_MAX as u32) };
    if ret <= 0 {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    let plen = resolved_len(ret);
    check_pathbuf(cgid, op, 1, plen)
}

#[inline(always)]
fn mediate_dir_dentry_hook(op: u8, dir: *mut path, dentry: *const u8) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_enforces_fs(cgid) {
        return 0;
    }
    mediate_dir_dentry_in_scope(cgid, op, dir, dentry)
}

/// Resolve `dir` via `bpf_d_path`, append `'/'` + `dentry->d_name.name`, and mediate as write.
/// Kept `#[inline(always)]` so `dir` retains its trusted BTF pointer type for `bpf_d_path`.
#[inline(always)]
fn mediate_dir_dentry_in_scope(cgid: u64, op: u8, dir: *mut path, dentry: *const u8) -> i32 {
    if dir.is_null() || dentry.is_null() {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    let buf_ptr = match PATHBUF.get_ptr_mut(0) {
        Some(p) => p,
        None => return deny_unevaluated(cgid, op, -EACCES),
    };
    let ret = unsafe { bpf_d_path(dir, buf_ptr as *mut i8, PATH_MAX as u32) };
    if ret <= 0 {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    let dir_len = resolved_len(ret);
    let full_len = append_dentry_name_to_pathbuf(dir_len, dentry);
    if full_len <= 0 {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    check_pathbuf(cgid, op, 1, full_len as usize)
}

/// Non-`bpf_d_path` variant for hooks outside `btf_allowlist_d_path` (`path_mknod`): walk
/// `dir->dentry` via `dentry->d_parent`, then append `dentry->d_name.name`.
#[inline(never)]
fn mediate_dir_dentry_walk_hook(op: u8, dir: *const u8, dentry: *const u8) -> i32 {
    let cgid = resolve_scope();
    if cgid == 0 || !scope_enforces_fs(cgid) {
        return 0;
    }
    if dir.is_null() || dentry.is_null() {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    let dir_dentry = match unsafe {
        bpf_probe_read_kernel((dir as usize + PATH_DENTRY_OFF) as *const *const u8)
    } {
        Ok(d) => d,
        Err(_) => return deny_unevaluated(cgid, op, -EACCES),
    };
    let dir_len = walk_dentry_into_pathbuf(dir_dentry);
    if dir_len <= 0 {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    let full_len = append_dentry_name_to_pathbuf(dir_len as usize, dentry);
    if full_len <= 0 {
        return deny_unevaluated(cgid, op, -EACCES);
    }
    check_pathbuf(cgid, op, 1, full_len as usize)
}

/// Append `'/'` (unless `PATHBUF[0..dir_len]` is `"/"`) and `dentry->d_name.name` to `PATHBUF`,
/// NUL-terminating the result. Returns new length `> 0`, or `-1` on error/overflow (fail-closed).
#[inline(never)]
fn append_dentry_name_to_pathbuf(dir_len: usize, dentry: *const u8) -> i64 {
    if dir_len == 0 || dir_len > WALK_END - 2 || dentry.is_null() {
        return -1;
    }
    let Ok(name_ptr) = (unsafe {
        bpf_probe_read_kernel(
            (dentry as usize + DENTRY_D_NAME_OFF + QSTR_NAME_OFF) as *const *const u8,
        )
    }) else {
        return -1;
    };
    if name_ptr.is_null() {
        return -1;
    }
    let Some(name_buf) = NAMEBUF.get_ptr_mut(0) else {
        return -1;
    };
    let nret = unsafe {
        generated::bpf_probe_read_kernel_str(
            name_buf as *mut c_void,
            NAME_BUF_SIZE as u32,
            name_ptr as *const c_void,
        )
    };
    if nret <= 1 {
        return -1;
    }
    let nlen = (nret as usize) - 1;
    if nlen == 0 || nlen > NAME_MAX_LEN {
        return -1;
    }

    let Some(path_buf_ptr) = PATHBUF.get_ptr_mut(0) else {
        return -1;
    };
    let path_buf = unsafe { &mut *path_buf_ptr };
    let mut pos = dir_len;
    if !(dir_len == 1 && path_buf[0] == b'/') {
        path_buf[pos] = b'/';
        pos += 1;
    }
    if pos > WALK_END - 1 {
        return -1;
    }
    // Single helper copy of `nlen + 1` bytes (includes trailing NUL); `pos <= WALK_END - 1` and
    // `nlen + 1 <= 256` guarantee `pos + nlen + 1 <= PATH_MAX`.
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            (path_buf_ptr as *mut u8).add(pos) as *mut c_void,
            (nlen + 1) as u32,
            name_buf as *const c_void,
        )
    };
    if rc < 0 {
        return -1;
    }
    let total = pos + nlen;
    path_buf[total & (PATH_MAX - 1)] = 0;
    total as i64
}

// ---------------------------------------------------------------------------
// Bounded `dentry->d_parent` walker + `path_link` mount-prefix reconciliation
// ---------------------------------------------------------------------------

/// Walk `dentry` up to its mount root into `WALKBUF` (right-aligned ending at `WALK_END`).
/// Returns packed `((start_off as i64) << 16) | (len as i64)` on success, or `-1` on error.
#[inline(never)]
fn walk_dentry_to_walkbuf(dentry: *const u8) -> i64 {
    if dentry.is_null() {
        return -1;
    }
    let Some(walk_buf_ptr) = WALKBUF.get_ptr_mut(0) else {
        return -1;
    };
    let Some(name_buf) = NAMEBUF.get_ptr_mut(0) else {
        return -1;
    };

    let mut cur = dentry as usize;
    let mut pos = WALK_END;
    let mut reached_root = false;

    let mut step = 0usize;
    while step < MAX_DENTRY_DEPTH {
        let Ok(parent) =
            (unsafe { bpf_probe_read_kernel((cur + DENTRY_D_PARENT_OFF) as *const usize) })
        else {
            return -1;
        };
        if parent == 0 {
            return -1;
        }
        if parent == cur {
            reached_root = true;
            break;
        }
        let Ok(name_ptr) = (unsafe {
            bpf_probe_read_kernel((cur + DENTRY_D_NAME_OFF + QSTR_NAME_OFF) as *const *const u8)
        }) else {
            return -1;
        };
        if name_ptr.is_null() {
            return -1;
        }
        let nret = unsafe {
            generated::bpf_probe_read_kernel_str(
                name_buf as *mut c_void,
                NAME_BUF_SIZE as u32,
                name_ptr as *const c_void,
            )
        };
        if nret <= 1 {
            return -1;
        }
        let nlen = (nret as usize) - 1;
        if nlen == 0 || nlen > NAME_MAX_LEN || pos < 1 + nlen {
            return -1;
        }
        let new_pos = pos - nlen;
        if new_pos > WALK_END {
            return -1;
        }
        // `new_pos <= WALK_END` (`PATH_MAX - 256`) and `nlen <= 255` ⇒ provably in bounds.
        let rc = unsafe {
            generated::bpf_probe_read_kernel(
                (walk_buf_ptr as *mut u8).add(new_pos) as *mut c_void,
                nlen as u32,
                name_buf as *const c_void,
            )
        };
        if rc < 0 {
            return -1;
        }
        unsafe { (*walk_buf_ptr)[(new_pos - 1) & (PATH_MAX - 1)] = b'/' };
        pos = new_pos - 1;
        cur = parent;
        step += 1;
    }

    if !reached_root {
        return -1;
    }
    let walk_buf = unsafe { &mut *walk_buf_ptr };
    if pos == WALK_END {
        walk_buf[WALK_END - 1] = b'/';
        walk_buf[WALK_END] = 0;
        return (((WALK_END - 1) as i64) << 16) | 1;
    }
    walk_buf[WALK_END] = 0;
    let len = WALK_END - pos;
    ((pos as i64) << 16) | (len as i64)
}

/// Walk `dentry` into `WALKBUF` and copy the resulting path left-aligned into `PATHBUF` (with NUL).
/// Returns length `> 0`, or `-1` on error.
#[inline(never)]
fn walk_dentry_into_pathbuf(dentry: *const u8) -> i64 {
    let packed = walk_dentry_to_walkbuf(dentry);
    if packed < 0 {
        return -1;
    }
    let start = ((packed >> 16) as usize) & (PATH_MAX - 1);
    let len = (packed & 0xffff) as usize;
    if len == 0 || len > WALK_END {
        return -1;
    }
    let Some(walk_buf_ptr) = WALKBUF.get_ptr(0) else {
        return -1;
    };
    let Some(path_buf_ptr) = PATHBUF.get_ptr_mut(0) else {
        return -1;
    };
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            path_buf_ptr as *mut c_void,
            len as u32,
            (walk_buf_ptr as *const u8).add(start) as *const c_void,
        )
    };
    if rc < 0 {
        return -1;
    }
    let path_buf = unsafe { &mut *path_buf_ptr };
    path_buf[len & (PATH_MAX - 1)] = 0;
    len as i64
}

/// Resolve `old_dentry` for `path_link(old_dentry, new_dir, new_dentry)` into `PATHBUF`.
/// Returns path length `> 0`, or `-1` on error.
///
/// Kept `#[inline(always)]` so `new_dir` retains its trusted BTF pointer type for `bpf_d_path`.
#[inline(always)]
fn resolve_link_source_path(old_dentry: *const u8, new_dir: *mut path) -> i64 {
    if old_dentry.is_null() || new_dir.is_null() {
        return -1;
    }
    let Some(path_buf_ptr) = PATHBUF.get_ptr_mut(0) else {
        return -1;
    };
    let ret = unsafe { bpf_d_path(new_dir, path_buf_ptr as *mut i8, PATH_MAX as u32) };
    if ret <= 0 {
        return -1;
    }
    let full_len = resolved_len(ret);
    if full_len == 0 {
        return -1;
    }
    let Ok(new_dir_dentry) = (unsafe {
        bpf_probe_read_kernel((new_dir as usize + PATH_DENTRY_OFF) as *const *const u8)
    }) else {
        return -1;
    };
    let rel_packed = walk_dentry_to_walkbuf(new_dir_dentry);
    if rel_packed < 0 {
        return -1;
    }
    let rel_start = ((rel_packed >> 16) as usize) & (PATH_MAX - 1);
    let rel_len = (rel_packed & 0xffff) as usize;

    let mount_prefix_len = compute_mount_prefix_len(full_len, rel_start, rel_len);
    if mount_prefix_len < 0 {
        return -1;
    }
    let old_packed = walk_dentry_to_walkbuf(old_dentry);
    if old_packed < 0 {
        return -1;
    }
    let old_start = ((old_packed >> 16) as usize) & (PATH_MAX - 1);
    let old_len = (old_packed & 0xffff) as usize;

    assemble_mounted_path(mount_prefix_len as usize, old_start, old_len)
}

#[inline(never)]
fn compute_mount_prefix_len(full_len: usize, rel_start: usize, rel_len: usize) -> i64 {
    if full_len == 0 || rel_len == 0 || full_len < rel_len || rel_len > SEGMENT_SCAN_MAX {
        return -1;
    }
    let Some(pbuf_ptr) = PATHBUF.get_ptr(0) else {
        return -1;
    };
    let Some(wbuf_ptr) = WALKBUF.get_ptr(0) else {
        return -1;
    };
    let pbuf = unsafe { &*pbuf_ptr };
    let wbuf = unsafe { &*wbuf_ptr };
    if rel_len == 1 && wbuf[rel_start & (PATH_MAX - 1)] == b'/' {
        if full_len == 1 && pbuf[0] == b'/' {
            return 0;
        }
        return full_len as i64;
    }
    let prefix_len = full_len - rel_len;
    let mut mismatch = 0u8;
    let mut i = 0usize;
    while i < SEGMENT_SCAN_MAX {
        if i >= rel_len {
            break;
        }
        let a = pbuf[(prefix_len + i) & (PATH_MAX - 1)];
        let b = wbuf[(rel_start + i) & (PATH_MAX - 1)];
        mismatch |= a ^ b;
        i += 1;
    }
    if mismatch != 0 {
        return -1;
    }
    prefix_len as i64
}

#[inline(never)]
fn assemble_mounted_path(mount_prefix_len: usize, old_start: usize, old_len: usize) -> i64 {
    if old_len == 0 || mount_prefix_len > 2048 || old_len > 2046 {
        return -1;
    }
    let copy_len = core::hint::black_box(old_len) & 0x7ff;
    let Some(wbuf_ptr) = WALKBUF.get_ptr(0) else {
        return -1;
    };
    let Some(pbuf_ptr) = PATHBUF.get_ptr_mut(0) else {
        return -1;
    };
    let wbuf = unsafe { &*wbuf_ptr };
    let pbuf = unsafe { &mut *pbuf_ptr };
    if mount_prefix_len > 0 && copy_len == 1 && wbuf[old_start & (PATH_MAX - 1)] == b'/' {
        pbuf[mount_prefix_len & (PATH_MAX - 1)] = 0;
        return mount_prefix_len as i64;
    }
    // `mount_prefix_len <= 2048` and `copy_len <= 2047` ⇒ `mount_prefix_len + copy_len <= 4095`.
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            (pbuf_ptr as *mut u8).add(mount_prefix_len) as *mut c_void,
            copy_len as u32,
            (wbuf_ptr as *const u8).add(old_start & (PATH_MAX - 1)) as *const c_void,
        )
    };
    if rc < 0 {
        return -1;
    }
    let total = mount_prefix_len + copy_len;
    pbuf[total & (PATH_MAX - 1)] = 0;
    total as i64
}

// ---------------------------------------------------------------------------
// Path matching primitives (exact mirrors of `bee_common::matcher`)
// ---------------------------------------------------------------------------

/// Convert `bpf_d_path`'s positive return (bytes written, `1..=PATH_MAX`, including trailing NUL)
/// to path length in `0..=PATH_MAX-1` without branching (branching here forks downstream verifier
/// verification of `check_pathbuf` into separate `plen=4095` and `plen=scalar` paths).
#[inline(always)]
fn resolved_len(ret: i64) -> usize {
    ((ret as usize).wrapping_sub(1)) & (PATH_MAX - 1)
}

/// Dispatch `buf[0..plen]` against `rule` by `rule.kind`.
#[inline(never)]
fn rule_matches(buf: &[u8; PATH_MAX], plen: usize, rule: &DenyRule) -> bool {
    // Break BPF verifier scalar-ID linkage between caller's `plen` and the four matchers so no
    // matcher's length checks narrow `fs_should_block`'s `plen` and fork subsequent rules.
    let local_plen = if let Some(st_ptr) = MATCH_STATE.get_ptr_mut(0) {
        let slot = (st_ptr as *mut u16).wrapping_add(5);
        unsafe {
            core::ptr::write_volatile(slot, plen as u16);
            (core::ptr::read_volatile(slot) as usize) & (PATH_MAX - 1)
        }
    } else {
        return AccessMode(rule.mode).is_deny();
    };
    match rule.kind {
        FS_KIND_SUBTREE => match_subtree(buf, local_plen, rule),
        FS_KIND_POSTFIX => match_postfix(buf, local_plen, rule),
        FS_KIND_SEGMENT => match_segment(buf, local_plen, rule),
        FS_KIND_BOUNDED_STAR => match_bounded_star(buf, local_plen, rule),
        _ => false,
    }
}

/// The identity of the file being executed: `(i_ino, s_dev)`.
#[inline(always)]
fn file_identity(file_val: usize) -> (u64, u32) {
    let inode = unsafe { *((file_val + FILE_F_INODE_OFF) as *const usize) };
    if inode == 0 {
        return (0, 0);
    }
    let ino = unsafe { *((inode + INODE_I_INO_OFF) as *const u64) };
    let sb = unsafe { *((inode + INODE_I_SB_OFF) as *const usize) };
    if sb == 0 {
        return (0, 0);
    }
    let dev = unsafe { *((sb + SUPER_BLOCK_S_DEV_OFF) as *const u32) };
    (ino, dev)
}

#[inline(never)]
fn allow_pins(list: &DenyList, ino: u64, dev: u32) -> bool {
    if ino == 0 {
        return false;
    }
    let count = if (list.count as usize) < DENY_MAX_RULES {
        list.count as usize
    } else {
        DENY_MAX_RULES
    };
    let mut i = 0usize;
    while i < DENY_MAX_RULES {
        if i >= count {
            break;
        }
        let rule = &list.rules[i];
        if rule.ino != 0 && rule.ino == ino && rule.dev == dev {
            return true;
        }
        i += 1;
    }
    false
}

/// Executable allowlist scan (unpinned rules only; pins handled by [`allow_pins`]).
#[inline(never)]
fn matches_any(buf: &[u8; PATH_MAX], plen: usize, list: &DenyList) -> bool {
    let count = if (list.count as usize) < DENY_MAX_RULES {
        list.count as usize
    } else {
        DENY_MAX_RULES
    };
    let mut i = 0usize;
    while i < DENY_MAX_RULES {
        if i >= count {
            break;
        }
        let rule = &list.rules[i];
        if rule.ino == 0 && match_subtree(buf, plen, rule) {
            return true;
        }
        i += 1;
    }
    false
}

/// Return the `AccessMode` byte of the first matching rule in `list` (`0..=255`), or `-1` if no
/// rule matched. Kept independent of `is_write` and `write_default_deny` so the verifier checks
/// the rule loop once per call site instead of multiplying by 4x.
#[inline(never)]
fn fs_match_mode(buf: &[u8; PATH_MAX], plen: usize, list: &DenyList) -> i32 {
    let count = if (list.count as usize) < DENY_MAX_RULES {
        list.count as usize
    } else {
        DENY_MAX_RULES
    };

    let mut i = 0usize;
    while i < DENY_MAX_RULES {
        if i >= count {
            break;
        }
        let rule = &list.rules[i];
        if rule_matches(buf, plen, rule) {
            return rule.mode as i32;
        }
        i += 1;
    }
    -1
}

/// Path ends with `rule.bytes[..len]` (compiled from `*.ext`).
#[inline(never)]
fn match_postfix(buf: &[u8; PATH_MAX], plen: usize, rule: &DenyRule) -> bool {
    let rl = rule.len as usize;
    if rl == 0 || rl > DENY_PREFIX_MAX || plen < rl {
        return false;
    }
    let mut i = 0usize;
    while i < DENY_PREFIX_MAX {
        if i >= rl {
            break;
        }
        let pidx = (plen - 1 - i) & (PATH_MAX - 1);
        let ridx = (rl - 1 - i) & (DENY_PREFIX_MAX - 1);
        if buf[pidx] != rule.bytes[ridx] {
            return false;
        }
        i += 1;
    }
    true
}

/// Subtree/exact match (f009): matches `bee_common::matcher::subtree_match` exactly.
/// Handles root `"/"` (matches any absolute path) and trailing slashes on prefix rules.
#[inline(never)]
fn match_subtree(buf: &[u8; PATH_MAX], plen: usize, rule: &DenyRule) -> bool {
    let mut len = rule.len as usize;
    if len == 0 || len > DENY_PREFIX_MAX {
        return false;
    }
    if len == 1 && rule.bytes[0] == b'/' {
        return plen > 0 && buf[0] == b'/';
    }
    if rule.bytes[(len - 1) & (DENY_PREFIX_MAX - 1)] == b'/' {
        len -= 1;
    }
    if len == 0 || (len == 1 && rule.bytes[0] == b'/') {
        return plen > 0 && buf[0] == b'/';
    }
    if len > plen {
        return false;
    }
    let mut i = 0usize;
    while i < DENY_PREFIX_MAX {
        if i >= len {
            break;
        }
        if buf[i & (PATH_MAX - 1)] != rule.bytes[i & (DENY_PREFIX_MAX - 1)] {
            return false;
        }
        i += 1;
    }
    len == plen || buf[len & (PATH_MAX - 1)] == b'/'
}

/// Segment match (`**/name`): scans `buf[0..plen]` keeping `comp_pos` in `MATCH_STATE[0]` via
/// volatile map reads/writes so every loop iteration converges to one verifier state. Exact mirror
/// of `bee_common::matcher::segment_match` (and fails closed if `plen > SEGMENT_SCAN_MAX`).
#[inline(never)]
fn match_segment(buf: &[u8; PATH_MAX], plen: usize, rule: &DenyRule) -> bool {
    let rlen = rule.len as usize;
    if rlen == 0 || rlen > DENY_PREFIX_MAX || plen < rlen {
        return false;
    }
    let Some(st_ptr) = MATCH_STATE.get_ptr_mut(0) else {
        return AccessMode(rule.mode).is_deny();
    };
    let st = st_ptr as *mut u16;
    let truncated = (plen > SEGMENT_SCAN_MAX) as u16;
    let raw_limit = if plen < SEGMENT_SCAN_MAX {
        plen
    } else {
        SEGMENT_SCAN_MAX
    };
    unsafe {
        core::ptr::write_volatile(st.add(0), 0); // comp_pos
        core::ptr::write_volatile(st.add(1), truncated);
        core::ptr::write_volatile(st.add(2), raw_limit as u16);
    }

    let limit = (unsafe { core::ptr::read_volatile(st.add(2)) } as usize) & 0x1ff;
    let mut i = 0usize;
    while i < SEGMENT_SCAN_MAX {
        if i >= limit {
            break;
        }
        let b = buf[i & (PATH_MAX - 1)];
        let comp_pos = unsafe { core::ptr::read_volatile(st.add(0)) } as usize;
        let next_pos: u16;
        if b == b'/' {
            if comp_pos == rlen {
                return true;
            }
            next_pos = 0;
        } else if comp_pos < rlen && b == rule.bytes[comp_pos & (DENY_PREFIX_MAX - 1)] {
            next_pos = (comp_pos + 1) as u16;
        } else {
            next_pos = (DENY_PREFIX_MAX + 1) as u16;
        }
        unsafe { core::ptr::write_volatile(st.add(0), next_pos) };
        i += 1;
    }
    if unsafe { core::ptr::read_volatile(st.add(1)) } != 0 {
        // Path exceeded scan bound without an earlier match: fail closed.
        return AccessMode(rule.mode).is_deny();
    }
    let final_pos = unsafe { core::ptr::read_volatile(st.add(0)) } as usize;
    final_pos == rlen
}

/// Bounded-star basename glob match: scans backwards up to 256 bytes (Linux `NAME_MAX` = 255) for
/// the last `'/'`, then runs the linear two-pointer wildcard matcher with loop-carried `u16` state
/// in `MATCH_STATE[0..4]`. Exact mirror of `bee_common::matcher::bounded_star_match` (fails closed
/// if step cap is exceeded).
#[inline(never)]
fn match_bounded_star(buf: &[u8; PATH_MAX], plen: usize, rule: &DenyRule) -> bool {
    let rlen = rule.len as usize;
    if rlen == 0 || rlen > DENY_PREFIX_MAX || plen == 0 {
        return false;
    }

    let Some(st_ptr) = MATCH_STATE.get_ptr_mut(0) else {
        return AccessMode(rule.mode).is_deny();
    };
    let st = st_ptr as *mut u16;

    // Find the last '/' within the final 256 bytes (Linux NAME_MAX = 255).
    unsafe {
        core::ptr::write_volatile(st.add(4), 0);
        core::ptr::write_volatile(st.add(5), plen as u16);
    }
    let mut back = 0usize;
    while back < 256 {
        if back >= plen {
            break;
        }
        let idx = (plen - 1 - back) & (PATH_MAX - 1);
        if buf[idx] == b'/' {
            unsafe {
                core::ptr::write_volatile(st.add(4), (plen - back) as u16);
                core::ptr::write_volatile(st.add(5), back as u16);
            }
            break;
        }
        back += 1;
    }
    let base_start = (unsafe { core::ptr::read_volatile(st.add(4)) } as usize) & (PATH_MAX - 1);
    let base_len = (unsafe { core::ptr::read_volatile(st.add(5)) } as usize) & (PATH_MAX - 1);
    if base_len == 0 || base_len > NAME_MAX_LEN {
        return false;
    }

    unsafe {
        core::ptr::write_volatile(st.add(0), 0); // bi
        core::ptr::write_volatile(st.add(1), 0); // pi
        core::ptr::write_volatile(st.add(2), u16::MAX); // star_pi (u16::MAX == None)
        core::ptr::write_volatile(st.add(3), 0); // star_bi
    }

    let mut step = 0usize;
    while step < STAR_MAX_STEPS {
        let bi = unsafe { core::ptr::read_volatile(st.add(0)) } as usize;
        let bl = (unsafe { core::ptr::read_volatile(st.add(5)) } as usize) & 0xff;
        if bi >= bl {
            break;
        }
        let pi = unsafe { core::ptr::read_volatile(st.add(1)) } as usize;
        let star_pi = unsafe { core::ptr::read_volatile(st.add(2)) } as usize;
        let star_bi = unsafe { core::ptr::read_volatile(st.add(3)) } as usize;

        let b = buf[(base_start + (bi & 0xff)) & (PATH_MAX - 1)];
        let p = rule.bytes[pi & (DENY_PREFIX_MAX - 1)];
        let mut next_bi = bi;
        let mut next_pi = pi;
        let mut next_star_pi = star_pi;
        let mut next_star_bi = star_bi;
        if pi < rlen && p == b'*' {
            next_star_pi = pi;
            next_pi = pi + 1;
            next_star_bi = bi;
        } else if pi < rlen && p == b {
            next_pi = pi + 1;
            next_bi = bi + 1;
        } else if star_pi != u16::MAX as usize {
            next_pi = star_pi + 1;
            next_star_bi = star_bi + 1;
            next_bi = star_bi + 1;
        } else {
            return false;
        }
        unsafe {
            core::ptr::write_volatile(st.add(0), next_bi as u16);
            core::ptr::write_volatile(st.add(1), next_pi as u16);
            core::ptr::write_volatile(st.add(2), next_star_pi as u16);
            core::ptr::write_volatile(st.add(3), next_star_bi as u16);
        }
        step += 1;
    }

    let bi = unsafe { core::ptr::read_volatile(st.add(0)) } as usize;
    if bi < base_len {
        // Long basename or pathological backtracking hit step cap: fail closed.
        return AccessMode(rule.mode).is_deny();
    }
    let mut pi = unsafe { core::ptr::read_volatile(st.add(1)) } as usize;
    let mut t = 0usize;
    while t < DENY_PREFIX_MAX {
        let ch = rule.bytes[pi & (DENY_PREFIX_MAX - 1)];
        if pi >= rlen || ch != b'*' {
            break;
        }
        pi += 1;
        t += 1;
    }
    pi == rlen
}

// ---------------------------------------------------------------------------
// Audit helpers
// ---------------------------------------------------------------------------

#[inline(never)]
fn executor_cgroup_id(scope: u64) -> u64 {
    let mut level = 0;
    while level < MAX_CGROUP_DEPTH - 1 {
        if unsafe { bpf_get_current_ancestor_cgroup_id(level) } == scope {
            let child = unsafe { bpf_get_current_ancestor_cgroup_id(level + 1) };
            return if child == 0 { scope } else { child };
        }
        level += 1;
    }
    scope
}

/// `emit_audit`'s `detail` bit: copy the resolved path in `PATHBUF` into the record's target. The
/// low bits carry the `OpenAccess` (a BPF subprogram takes at most five arguments).
const AUDIT_WITH_PATH: u8 = 0x80;

#[inline(never)]
fn emit_audit(cgid: u64, op: u8, observe: bool, errno: i32, detail: u8) {
    let has_path = detail & AUDIT_WITH_PATH != 0;
    let access = detail & !AUDIT_WITH_PATH;
    if let Some(mut slot) = AUDIT_RB.reserve::<AuditRecord>(0) {
        let pidtgid = bpf_get_current_pid_tgid();
        let ptr = slot.as_mut_ptr();
        unsafe {
            core::ptr::write_bytes(ptr, 0, 1);
            core::ptr::addr_of_mut!((*ptr).ts_ns).write_unaligned(bpf_ktime_get_ns());
            core::ptr::addr_of_mut!((*ptr).cgroup_id).write_unaligned(cgid);
            core::ptr::addr_of_mut!((*ptr).executor_cgroup_id)
                .write_unaligned(executor_cgroup_id(cgid));
            core::ptr::addr_of_mut!((*ptr).pid).write_unaligned(pidtgid as u32);
            core::ptr::addr_of_mut!((*ptr).tgid).write_unaligned((pidtgid >> 32) as u32);
            core::ptr::addr_of_mut!((*ptr).op).write_unaligned(op);
            core::ptr::addr_of_mut!((*ptr).decision).write_unaligned(if observe {
                Decision::Observed as u8
            } else {
                Decision::Denied as u8
            });
            core::ptr::addr_of_mut!((*ptr).errno).write_unaligned(if observe { 0 } else { errno });
            core::ptr::addr_of_mut!((*ptr).access).write_unaligned(access);
            let mut tlen = 0u16;
            if has_path {
                if let Some(p_ptr) = PATHBUF.get_ptr(0) {
                    let p = &*p_ptr;
                    let dst = core::ptr::addr_of_mut!((*ptr).target) as *mut u8;
                    let mut i = 0usize;
                    while i < TARGET_MAX - 1 {
                        let b = p[i];
                        if b == 0 {
                            break;
                        }
                        dst.add(i).write(b);
                        i += 1;
                    }
                    tlen = i as u16;
                }
            }
            core::ptr::addr_of_mut!((*ptr).target_len).write_unaligned(tlen);
        }
        slot.submit(0);
    }
}

/// Emit an 8-byte pair audit record (`Op::SocketCreate` or `Op::SocketSetsockopt`).
#[inline(never)]
fn emit_audit_pair(cgid: u64, op: u8, observe: bool, errno: i32, a: i32, b: i32) {
    if let Some(mut slot) = AUDIT_RB.reserve::<AuditRecord>(0) {
        let pidtgid = bpf_get_current_pid_tgid();
        let ptr = slot.as_mut_ptr();
        unsafe {
            core::ptr::write_bytes(ptr, 0, 1);
            core::ptr::addr_of_mut!((*ptr).ts_ns).write_unaligned(bpf_ktime_get_ns());
            core::ptr::addr_of_mut!((*ptr).cgroup_id).write_unaligned(cgid);
            core::ptr::addr_of_mut!((*ptr).executor_cgroup_id)
                .write_unaligned(executor_cgroup_id(cgid));
            core::ptr::addr_of_mut!((*ptr).pid).write_unaligned(pidtgid as u32);
            core::ptr::addr_of_mut!((*ptr).tgid).write_unaligned((pidtgid >> 32) as u32);
            core::ptr::addr_of_mut!((*ptr).op).write_unaligned(op);
            core::ptr::addr_of_mut!((*ptr).decision).write_unaligned(if observe {
                Decision::Observed as u8
            } else {
                Decision::Denied as u8
            });
            core::ptr::addr_of_mut!((*ptr).errno).write_unaligned(if observe { 0 } else { errno });
            core::ptr::addr_of_mut!((*ptr).target_len).write_unaligned(8u16);
            let dst = core::ptr::addr_of_mut!((*ptr).target) as *mut u8;
            let ab = a.to_le_bytes();
            let bb = b.to_le_bytes();
            dst.add(0).write(ab[0]);
            dst.add(1).write(ab[1]);
            dst.add(2).write(ab[2]);
            dst.add(3).write(ab[3]);
            dst.add(4).write(bb[0]);
            dst.add(5).write(bb[1]);
            dst.add(6).write(bb[2]);
            dst.add(7).write(bb[3]);
        }
        slot.submit(0);
    }
}

#[inline(never)]
fn emit_audit_socket_create(cgid: u64, observe: bool, errno: i32, family: i32, sock_type: i32) {
    emit_audit_pair(
        cgid,
        Op::SocketCreate as u8,
        observe,
        errno,
        family,
        sock_type,
    );
}

#[inline(never)]
fn emit_audit_net(cgid: u64, op: u8, observe: bool, errno: i32, key: &NetKey) {
    if let Some(mut slot) = AUDIT_RB.reserve::<AuditRecord>(0) {
        let pidtgid = bpf_get_current_pid_tgid();
        let ptr = slot.as_mut_ptr();
        unsafe {
            core::ptr::write_bytes(ptr, 0, 1);
            core::ptr::addr_of_mut!((*ptr).ts_ns).write_unaligned(bpf_ktime_get_ns());
            core::ptr::addr_of_mut!((*ptr).cgroup_id).write_unaligned(cgid);
            core::ptr::addr_of_mut!((*ptr).executor_cgroup_id)
                .write_unaligned(executor_cgroup_id(cgid));
            core::ptr::addr_of_mut!((*ptr).pid).write_unaligned(pidtgid as u32);
            core::ptr::addr_of_mut!((*ptr).tgid).write_unaligned((pidtgid >> 32) as u32);
            core::ptr::addr_of_mut!((*ptr).op).write_unaligned(op);
            core::ptr::addr_of_mut!((*ptr).decision).write_unaligned(if observe {
                Decision::Observed as u8
            } else {
                Decision::Denied as u8
            });
            core::ptr::addr_of_mut!((*ptr).errno).write_unaligned(if observe { 0 } else { errno });
            core::ptr::addr_of_mut!((*ptr).target_len).write_unaligned(20u16);
            let dst = core::ptr::addr_of_mut!((*ptr).target) as *mut u8;
            let fam = key.family.to_le_bytes();
            let port = key.port.to_be_bytes();
            dst.add(0).write(fam[0]);
            dst.add(1).write(fam[1]);
            dst.add(2).write(port[0]);
            dst.add(3).write(port[1]);
            let mut i = 0usize;
            while i < 16 {
                dst.add(4 + i).write(key.addr[i]);
                i += 1;
            }
        }
        slot.submit(0);
    }
}

#[link_section = "license"]
#[used]
static LICENSE: [u8; 4] = *b"GPL\0";

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
