//! Audit event types (FR-007). `AuditEvent` is the JSON-serializable user-space view of a kernel
//! [`bee_common::AuditRecord`], matching `contracts/audit-event.schema.json`.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use bee_common::{AuditRecord, Decision, Op, OpenAccess};

/// A structured record of a denied (or would-be-denied) operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// ISO-8601 / RFC-3339 wall-clock time.
    pub ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    pub cgroup_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor_cgroup_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tgid: Option<u32>,
    pub op: String,
    pub decision: String,
    pub errno: i32,
    pub target: String,
    /// What a denied `file_open` asked for: `read` or `write`. Absent when the kernel did not say
    /// (other ops, an unevaluated open, an eBPF object older than the field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
}

fn op_str(op: u8) -> &'static str {
    match op {
        x if x == Op::FileOpen as u8 => "file_open",
        x if x == Op::Exec as u8 => "exec",
        x if x == Op::Connect as u8 => "connect",
        x if x == Op::Exfil as u8 => "exfil",
        x if x == Op::SendMsg as u8 => "sendmsg",
        x if x == Op::PathUnlink as u8 => "path_unlink",
        x if x == Op::PathRmdir as u8 => "path_rmdir",
        x if x == Op::PathMkdir as u8 => "path_mkdir",
        x if x == Op::PathMknod as u8 => "path_mknod",
        x if x == Op::PathSymlink as u8 => "path_symlink",
        x if x == Op::PathTruncate as u8 => "path_truncate",
        x if x == Op::FileTruncate as u8 => "file_truncate",
        x if x == Op::PathChmod as u8 => "path_chmod",
        x if x == Op::PathChown as u8 => "path_chown",
        x if x == Op::PathRename as u8 => "path_rename",
        x if x == Op::PathLink as u8 => "path_link",
        x if x == Op::SocketCreate as u8 => "socket_create",
        x if x == Op::SocketBind as u8 => "socket_bind",
        x if x == Op::SocketSetsockopt as u8 => "socket_setsockopt",
        _ => "unknown",
    }
}

fn access_str(a: u8) -> Option<&'static str> {
    match a {
        x if x == OpenAccess::Read as u8 => Some("read"),
        x if x == OpenAccess::Write as u8 => Some("write"),
        _ => None,
    }
}

fn decision_str(d: u8) -> &'static str {
    match d {
        x if x == Decision::Denied as u8 => "denied",
        x if x == Decision::Observed as u8 => "observed",
        _ => "unknown",
    }
}

/// Size of the binary destination a connect record carries (019 P5): `family: u16 LE`,
/// `port: u16 BE`, then the 16-byte address laid out exactly like `NetKey.addr` — IPv4 in the first
/// four bytes with the remaining twelve zero, IPv6 in all sixteen.
pub const CONNECT_TARGET_LEN: usize = 20;

/// Size of the binary payload a `socket_create` record carries: `family: i32 LE`, `type: i32 LE`.
pub const SOCKET_CREATE_TARGET_LEN: usize = 8;

/// Size of the binary payload a `socket_setsockopt` record carries: `level: i32 LE`, `optname: i32 LE`.
pub const SOCKET_SETSOCKOPT_TARGET_LEN: usize = 8;

fn format_socket_setsockopt_target(t: &[u8]) -> String {
    if t.is_empty() {
        return String::new();
    }
    if t.len() != SOCKET_SETSOCKOPT_TARGET_LEN {
        return "<malformed>".into();
    }
    let level = i32::from_le_bytes([t[0], t[1], t[2], t[3]]);
    let optname = i32::from_le_bytes([t[4], t[5], t[6], t[7]]);
    let lvl = match level {
        1 => "sol_socket".to_string(),
        0 => "ipproto_ip".to_string(),
        41 => "ipproto_ipv6".to_string(),
        263 => "sol_packet".to_string(),
        n => format!("level_{n}"),
    };
    let opt = match (level, optname) {
        (1, 25) => "so_bindtodevice".to_string(),
        (1, 62) => "so_bindtoifindex".to_string(),
        _ => format!("opt_{optname}"),
    };
    format!("{lvl}:{opt}")
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const AF_PACKET: u16 = 17;

fn format_socket_create_target(t: &[u8]) -> String {
    if t.is_empty() {
        return String::new();
    }
    if t.len() != SOCKET_CREATE_TARGET_LEN {
        return "<malformed>".into();
    }
    let family = i32::from_le_bytes([t[0], t[1], t[2], t[3]]);
    let sock_type = i32::from_le_bytes([t[4], t[5], t[6], t[7]]);
    let fam_name = match family {
        1 => "af_unix".to_string(),
        2 => "af_inet".to_string(),
        10 => "af_inet6".to_string(),
        16 => "af_netlink".to_string(),
        17 => "af_packet".to_string(),
        n => format!("af_{n}"),
    };
    let type_name = match sock_type {
        1 => "sock_stream".to_string(),
        2 => "sock_dgram".to_string(),
        3 => "sock_raw".to_string(),
        5 => "sock_seqpacket".to_string(),
        n => format!("type_{n}"),
    };
    format!("{fam_name}:{type_name}")
}

/// Format a connect/bind/sendmsg record's binary destination as `ip:port` (`[v6]:port` for IPv6,
/// `af_packet:ifindex=<N>` for `AF_PACKET`).
///
/// An empty target — a record from an eBPF object older than P5 — formats as `""`, which
/// [`crate`] consumers already treat as "destination unknown". Anything else that is not exactly the
/// documented encoding formats as `<malformed>` rather than as a plausible-looking address: a wrong
/// destination in an audit record is worse than an admittedly missing one, because a grant built from
/// it would widen the scope to the wrong place.
fn format_connect_target(t: &[u8]) -> String {
    if t.is_empty() {
        return String::new();
    }
    if t.len() != CONNECT_TARGET_LEN {
        return "<malformed>".into();
    }
    let family = u16::from_le_bytes([t[0], t[1]]);
    let port = u16::from_be_bytes([t[2], t[3]]);
    let addr = &t[4..20];
    match family {
        AF_INET if addr[4..].iter().all(|b| *b == 0) => {
            let ip = std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
            format!("{ip}:{port}")
        }
        AF_INET6 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(addr);
            format!("[{}]:{port}", std::net::Ipv6Addr::from(a))
        }
        AF_PACKET if port == 0 && addr[4..].iter().all(|b| *b == 0) => {
            let ifindex = u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]);
            format!("af_packet:ifindex={ifindex}")
        }
        _ => "<malformed>".into(),
    }
}

impl AuditEvent {
    /// Build an event from a kernel record. `ts` is the wall-clock time the user-space consumer maps
    /// the record's monotonic `ts_ns` to (the monotonic→wall conversion is a loader concern).
    pub fn from_record(rec: &AuditRecord, scope_id: Option<String>, ts: OffsetDateTime) -> Self {
        let len = (rec.target_len as usize).min(rec.target.len());
        let target = if rec.op == Op::Connect as u8
            || rec.op == Op::SendMsg as u8
            || rec.op == Op::Exfil as u8
            || rec.op == Op::SocketBind as u8
        {
            format_connect_target(&rec.target[..len])
        } else if rec.op == Op::SocketCreate as u8 {
            format_socket_create_target(&rec.target[..len])
        } else if rec.op == Op::SocketSetsockopt as u8 {
            format_socket_setsockopt_target(&rec.target[..len])
        } else {
            String::from_utf8_lossy(&rec.target[..len]).into_owned()
        };
        AuditEvent {
            ts: ts
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
            scope_id,
            cgroup_id: rec.cgroup_id,
            executor_cgroup_id: Some(rec.executor_cgroup_id),
            pid: Some(rec.pid),
            tgid: Some(rec.tgid),
            op: op_str(rec.op).to_string(),
            decision: decision_str(rec.decision).to_string(),
            errno: rec.errno,
            target,
            access: access_str(rec.access).map(str::to_string),
        }
    }

    /// Serialize to a single JSON line.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("AuditEvent is always serializable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec() -> AuditRecord {
        let mut target = [0u8; bee_common::TARGET_MAX];
        let s = b"/home/jg/.ssh/id_rsa";
        target[..s.len()].copy_from_slice(s);
        AuditRecord {
            executor_cgroup_id: 0,
            ts_ns: 0,
            cgroup_id: 74213,
            pid: 40122,
            tgid: 40122,
            op: Op::FileOpen as u8,
            decision: Decision::Denied as u8,
            access: 0,
            _pad: 0,
            errno: -13,
            target_len: s.len() as u16,
            _pad2: [0; 6],
            target,
        }
    }

    #[test]
    fn maps_record_to_json() {
        let ev = AuditEvent::from_record(
            &rec(),
            Some("cargo-test-1a2b".into()),
            OffsetDateTime::UNIX_EPOCH,
        );
        assert_eq!(ev.op, "file_open");
        assert_eq!(ev.decision, "denied");
        assert_eq!(ev.errno, -13);
        assert_eq!(ev.target, "/home/jg/.ssh/id_rsa");
        assert_eq!(ev.cgroup_id, 74213);
        let json = ev.to_json();
        assert!(json.contains("\"op\":\"file_open\""));
        assert!(json.contains("\"target\":\"/home/jg/.ssh/id_rsa\""));
    }

    #[test]
    fn a_file_record_carries_the_access_the_open_asked_for() {
        let at = |access: u8| {
            let mut r = rec();
            r.access = access;
            AuditEvent::from_record(&r, None, OffsetDateTime::UNIX_EPOCH)
        };
        assert_eq!(at(OpenAccess::Read as u8).access.as_deref(), Some("read"));
        assert_eq!(at(OpenAccess::Write as u8).access.as_deref(), Some("write"));
        // An older eBPF object left the byte zero: unknown, and absent from the JSON.
        let old = at(OpenAccess::Unknown as u8);
        assert_eq!(old.access, None);
        assert!(!old.to_json().contains("access"));
        assert!(at(OpenAccess::Read as u8)
            .to_json()
            .contains("\"access\":\"read\""));
    }

    // ── 019 P5: a kernel connect denial names its destination (FR-009, research R13) ─────────────

    /// A connect record carrying the 20-byte binary destination the eBPF hook writes:
    /// `family: u16 LE`, `port: u16 BE`, `addr: [u8; 16]` laid out like `NetKey.addr`.
    fn connect_rec(family: u16, port: u16, addr: [u8; 16], target_len: u16) -> AuditRecord {
        let mut r = rec();
        r.op = Op::Connect as u8;
        r.target = [0u8; bee_common::TARGET_MAX];
        r.target[0..2].copy_from_slice(&family.to_le_bytes());
        r.target[2..4].copy_from_slice(&port.to_be_bytes());
        r.target[4..20].copy_from_slice(&addr);
        r.target_len = target_len;
        r
    }

    fn v4(a: [u8; 4]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&a);
        out
    }

    fn target_of(r: &AuditRecord) -> String {
        AuditEvent::from_record(r, None, OffsetDateTime::UNIX_EPOCH).target
    }

    #[test]
    fn a_v4_connect_formats_as_ip_port() {
        assert_eq!(
            target_of(&connect_rec(2, 443, v4([10, 0, 0, 5]), 20)),
            "10.0.0.5:443"
        );
    }

    #[test]
    fn a_v4_connect_with_trailing_bytes_is_malformed() {
        let mut addr = v4([10, 0, 0, 5]);
        addr[15] = 1;
        assert_eq!(target_of(&connect_rec(2, 443, addr, 20)), "<malformed>");
    }

    #[test]
    fn a_v6_connect_formats_bracketed() {
        let ip: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            target_of(&connect_rec(10, 443, ip.octets(), 20)),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn a_connect_without_a_target_formats_empty() {
        // Records from an eBPF object older than P5 carry no destination.
        let mut r = rec();
        r.op = Op::Connect as u8;
        r.target_len = 0;
        assert_eq!(target_of(&r), "");
    }

    #[test]
    fn a_connect_target_of_the_wrong_size_or_family_is_malformed() {
        assert_eq!(
            target_of(&connect_rec(2, 443, v4([1, 2, 3, 4]), 19)),
            "<malformed>"
        );
        assert_eq!(
            target_of(&connect_rec(1, 443, v4([1, 2, 3, 4]), 20)),
            "<malformed>"
        );
    }

    #[test]
    fn a_file_record_is_unchanged() {
        assert_eq!(target_of(&rec()), "/home/jg/.ssh/id_rsa");
    }

    #[test]
    fn sendmsg_formats_binary_destination_like_connect() {
        let mut r = connect_rec(2, 53, v4([8, 8, 8, 8]), 20);
        r.op = Op::SendMsg as u8;
        let ev = AuditEvent::from_record(&r, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev.op, "sendmsg");
        assert_eq!(ev.target, "8.8.8.8:53");
    }

    #[test]
    fn socket_create_and_bind_wire_records_decode_cleanly() {
        let mut create = rec();
        create.op = Op::SocketCreate as u8;
        create.target = [0u8; bee_common::TARGET_MAX];
        create.target[0..4].copy_from_slice(&17i32.to_le_bytes()); // AF_PACKET
        create.target[4..8].copy_from_slice(&3i32.to_le_bytes()); // SOCK_RAW
        create.target_len = SOCKET_CREATE_TARGET_LEN as u16;
        let ev = AuditEvent::from_record(&create, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev.op, "socket_create");
        assert_eq!(ev.target, "af_packet:sock_raw");

        let mut addr = [0u8; 16];
        addr[0..4].copy_from_slice(&7u32.to_le_bytes());
        let mut bind = connect_rec(AF_PACKET, 0, addr, 20);
        bind.op = Op::SocketBind as u8;
        let ev = AuditEvent::from_record(&bind, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev.op, "socket_bind");
        assert_eq!(ev.target, "af_packet:ifindex=7");

        // Non-zero trailing bytes on AF_PACKET are rejected as malformed.
        let mut bad_addr = addr;
        bad_addr[4] = 1;
        let mut bad_bind = connect_rec(AF_PACKET, 0, bad_addr, 20);
        bad_bind.op = Op::SocketBind as u8;
        assert_eq!(target_of(&bad_bind), "<malformed>");

        // socket_setsockopt carries (level: i32 LE, optname: i32 LE).
        let mut opt = rec();
        opt.op = Op::SocketSetsockopt as u8;
        opt.target = [0u8; bee_common::TARGET_MAX];
        opt.target[0..4].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
        opt.target[4..8].copy_from_slice(&25i32.to_le_bytes()); // SO_BINDTODEVICE
        opt.target_len = SOCKET_SETSOCKOPT_TARGET_LEN as u16;
        let ev = AuditEvent::from_record(&opt, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev.op, "socket_setsockopt");
        assert_eq!(ev.target, "sol_socket:so_bindtodevice");

        opt.target[4..8].copy_from_slice(&62i32.to_le_bytes()); // SO_BINDTOIFINDEX
        assert_eq!(target_of(&opt), "sol_socket:so_bindtoifindex");

        opt.target_len = 4;
        assert_eq!(target_of(&opt), "<malformed>");
    }

    #[test]
    fn exfil_formats_binary_destination_and_empty_target() {
        let mut r4 = connect_rec(2, 443, v4([127, 0, 0, 1]), 20);
        r4.op = Op::Exfil as u8;
        let ev4 = AuditEvent::from_record(&r4, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev4.op, "exfil");
        assert_eq!(ev4.target, "127.0.0.1:443");

        let ip6: std::net::Ipv6Addr = "::1".parse().unwrap();
        let mut r6 = connect_rec(10, 8443, ip6.octets(), 20);
        r6.op = Op::Exfil as u8;
        let ev6 = AuditEvent::from_record(&r6, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev6.op, "exfil");
        assert_eq!(ev6.target, "[::1]:8443");

        // Pre-connected sendmsg without msg_name carries an empty target (len == 0).
        let mut empty = rec();
        empty.op = Op::Exfil as u8;
        empty.target_len = 0;
        let ev_empty = AuditEvent::from_record(&empty, None, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(ev_empty.op, "exfil");
        assert_eq!(ev_empty.target, "");
    }

    #[test]
    fn path_mutation_ops_map_to_expected_names() {
        let cases = [
            (Op::PathUnlink, "path_unlink"),
            (Op::PathRmdir, "path_rmdir"),
            (Op::PathMkdir, "path_mkdir"),
            (Op::PathMknod, "path_mknod"),
            (Op::PathSymlink, "path_symlink"),
            (Op::PathTruncate, "path_truncate"),
            (Op::FileTruncate, "file_truncate"),
            (Op::PathChmod, "path_chmod"),
            (Op::PathChown, "path_chown"),
            (Op::PathRename, "path_rename"),
            (Op::PathLink, "path_link"),
        ];
        for (op, expected) in cases {
            let mut r = rec();
            r.op = op as u8;
            let ev = AuditEvent::from_record(&r, None, OffsetDateTime::UNIX_EPOCH);
            assert_eq!(ev.op, expected);
            assert_eq!(ev.target, "/home/jg/.ssh/id_rsa");
        }
    }
}
