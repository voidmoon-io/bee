//! Pure preparation of a backend-neutral compiled Policy for the current eBPF backend.
//!
//! An [`EnforcementPlan`] is the only policy representation in `bee-userspace` that means
//! “structurally installable.” Planning performs no kernel I/O and must complete before a cgroup or
//! BPF map is touched.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bee_common::layout::{
    DenyList, NetKey, ScopeMeta, WireNetList, WireNetRule, WIRE_NET_MAX_RULES,
};
use bee_common::{
    AccessMode, ScopeMode, DENY_MAX_RULES, DENY_PREFIX_MAX, FLAG_EXFIL_ENFORCED,
    FLAG_FS_WRITE_DEFAULT_DENY, FLAG_NET_ENFORCED, FLAG_WIRE_SCOPE, FS_KIND_BOUNDED_STAR,
    FS_KIND_POSTFIX, FS_KIND_SEGMENT, FS_KIND_SUBTREE,
};
use bee_core::{CompiledPolicy, FsPrimitive};
use thiserror::Error;

/// Maximum entries in the current backend's global network allow map.
const NET_MAX_ENTRIES: usize = 4096;
/// Maximum entries in the current backend's global Wire interface allow map.
const WIRE_IFACE_MAX_ENTRIES: usize = 256;

/// A complete, immutable plan for installing one compiled Policy into the eBPF backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnforcementPlan {
    pub(crate) meta: ScopeMeta,
    pub(crate) fs_rules: DenyList,
    pub(crate) has_fs_rules: bool,
    pub(crate) exec_rules: DenyList,
    pub(crate) has_exec_rules: bool,
    pub(crate) exfil_rules: DenyList,
    pub(crate) has_exfil_rules: bool,
    /// Map-ready templates. Scope installation fills in the runtime cgroup id.
    pub(crate) net_rules: Vec<NetKey>,
    /// Allowed `AF_PACKET` interface indexes for a Wire scope (`FLAG_WIRE_SCOPE`).
    pub(crate) wire_ifaces: Vec<u32>,
    /// Allowed raw-IP destination CIDRs for a Wire scope (`WIRE_NET`, ADR 0005 Decision 3).
    pub(crate) wire_nets: WireNetList,
    /// Cgroup v2 resource limits applied to the scope cgroup.
    pub(crate) limits: bee_core::ResourceLimits,
}

impl EnforcementPlan {
    /// Validate and encode backend-neutral policy intent for the current eBPF implementation.
    pub fn prepare(
        compiled: &CompiledPolicy,
        effective_mode: ScopeMode,
    ) -> Result<Self, PlanError> {
        let fs_rules = plan_filesystem(&compiled.fs)?;
        let exec_rules = plan_exec(&compiled.exec)?;
        let net_rules = plan_network(&compiled.net)?;

        let (exfil_rules, has_exfil_rules) = if compiled.exfiltration_enabled {
            if compiled.sensitive.is_empty() {
                return Err(PlanError::EmptyExfiltrationPaths);
            }
            (plan_exfiltration(&compiled.sensitive)?, true)
        } else {
            (DenyList::EMPTY, false)
        };
        // 019: a tool policy with `[policy.http]` whose proxy loopback rule was never applied would
        // install with no network rule — which this backend reads as unrestricted egress.
        if compiled.proxy_loopback_required {
            return Err(PlanError::ProxyLoopbackMissing);
        }

        let mut flags = 0;
        if !net_rules.is_empty() {
            flags |= FLAG_NET_ENFORCED;
        }
        if compiled.fs_write_default_deny
            || fs_rules.rules[..fs_rules.count as usize]
                .iter()
                .any(|rule| AccessMode(rule.mode).contains(AccessMode::WRITE))
        {
            flags |= FLAG_FS_WRITE_DEFAULT_DENY;
        }
        if has_exfil_rules {
            flags |= FLAG_EXFIL_ENFORCED;
        }

        Ok(Self {
            meta: ScopeMeta {
                mode: effective_mode as u8,
                flags,
                _pad: [0; 6],
            },
            has_fs_rules: fs_rules.count > 0,
            fs_rules,
            has_exec_rules: exec_rules.count > 0,
            exec_rules,
            exfil_rules,
            has_exfil_rules,
            net_rules,
            wire_ifaces: Vec::new(),
            wire_nets: WireNetList::EMPTY,
            limits: compiled.limits,
        })
    }

    /// Prepare a Wire worker scope (`FLAG_WIRE_SCOPE`, ADR 0005 Decision 3) granting `AF_PACKET`
    /// bind/sendmsg strictly on `ifaces` (every entry must be non-zero). Raw IP sockets have no
    /// permitted destination CIDRs unless installed with [`Self::wire_scope_with_nets`].
    pub fn wire_scope(
        compiled: &CompiledPolicy,
        effective_mode: ScopeMode,
        ifaces: &[u32],
    ) -> Result<Self, PlanError> {
        Self::wire_scope_with_nets(compiled, effective_mode, ifaces, &[])
    }

    /// Prepare a Wire worker scope (`FLAG_WIRE_SCOPE`, ADR 0005 Decision 3) granting `AF_PACKET`
    /// bind/sendmsg strictly on `ifaces` and raw `AF_INET`/`AF_INET6` bind/connect/sendmsg
    /// strictly to lab CIDRs in `nets` (never `NET_ALLOW`, and `connect`/`sendmsg` also require
    /// `skc_bound_dev_if` ∈ `ifaces`).
    pub fn wire_scope_with_nets(
        compiled: &CompiledPolicy,
        effective_mode: ScopeMode,
        ifaces: &[u32],
        nets: &[WireNetRule],
    ) -> Result<Self, PlanError> {
        if ifaces.is_empty() {
            return Err(PlanError::InvalidWireIfaces(
                "wire scope requires at least one lab interface index".into(),
            ));
        }
        let mut deduped = Vec::with_capacity(ifaces.len());
        for &idx in ifaces {
            if idx == 0 {
                return Err(PlanError::InvalidWireIfaces(
                    "interface index 0 (wildcard) is never permitted in a wire scope".into(),
                ));
            }
            if !deduped.contains(&idx) {
                deduped.push(idx);
            }
        }
        if deduped.len() > WIRE_IFACE_MAX_ENTRIES {
            return Err(PlanError::TooManyRules {
                capability: "wire_iface",
                actual: deduped.len(),
                max: WIRE_IFACE_MAX_ENTRIES,
            });
        }

        let mut deduped_nets: Vec<WireNetRule> = Vec::with_capacity(nets.len());
        for &rule in nets {
            let norm = normalize_wire_net_rule(rule)?;
            if !deduped_nets.contains(&norm) {
                deduped_nets.push(norm);
            }
        }
        if deduped_nets.len() > WIRE_NET_MAX_RULES {
            return Err(PlanError::TooManyRules {
                capability: "wire_net",
                actual: deduped_nets.len(),
                max: WIRE_NET_MAX_RULES,
            });
        }
        let mut wire_nets = WireNetList::EMPTY;
        for (i, rule) in deduped_nets.iter().enumerate() {
            wire_nets.rules[i] = *rule;
        }
        wire_nets.count = deduped_nets.len() as u32;

        let mut plan = Self::prepare(compiled, effective_mode)?;
        plan.meta.flags |= FLAG_WIRE_SCOPE;
        plan.wire_ifaces = deduped;
        plan.wire_nets = wire_nets;
        Ok(plan)
    }

    /// Allowed `AF_PACKET` interface indexes for a Wire scope (empty for ordinary scopes).
    pub fn wire_ifaces(&self) -> &[u32] {
        &self.wire_ifaces
    }

    /// Allowed raw-IP lab CIDRs (`WIRE_NET`) for a Wire scope (empty for ordinary scopes).
    pub fn wire_nets(&self) -> &[WireNetRule] {
        let count = (self.wire_nets.count as usize).min(WIRE_NET_MAX_RULES);
        &self.wire_nets.rules[..count]
    }

    /// True if this plan configures a Wire worker scope (`FLAG_WIRE_SCOPE`).
    pub fn is_wire_scope(&self) -> bool {
        self.meta.flags & FLAG_WIRE_SCOPE != 0
    }

    /// Effective Scope mode encoded by this plan.
    pub fn mode(&self) -> ScopeMode {
        if self.meta.mode == ScopeMode::Observe as u8 {
            ScopeMode::Observe
        } else {
            ScopeMode::Enforce
        }
    }

    /// Number of filesystem rules that will be installed.
    pub fn filesystem_rule_count(&self) -> usize {
        self.fs_rules.count as usize
    }

    /// Number of executable rules that will be installed.
    pub fn executable_rule_count(&self) -> usize {
        self.exec_rules.count as usize
    }

    /// Number of network destinations that will be installed.
    pub fn network_rule_count(&self) -> usize {
        self.net_rules.len()
    }

    /// Number of exfiltration sensitive-path rules that will be installed.
    pub fn exfiltration_rule_count(&self) -> usize {
        self.exfil_rules.count as usize
    }

    /// Whether exfiltration detection is enforced by this plan.
    pub fn exfiltration_enabled(&self) -> bool {
        self.has_exfil_rules
    }

    /// Cgroup v2 resource limits carried by this plan.
    pub fn limits(&self) -> bee_core::ResourceLimits {
        self.limits
    }
}

/// A backend capability or structural limit prevents a compiled Policy from being installed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("inode-pinned executable '{target}' has reserved inode zero")]
    ZeroInode { target: String },
    #[error("eBPF backend cannot enforce filesystem {kind} rule '{target}'")]
    UnsupportedFilesystem { kind: &'static str, target: String },
    #[error("exfiltration detection is enabled but no sensitive_paths are configured")]
    EmptyExfiltrationPaths,
    /// A tool policy with `[policy.http]` targets reached the backend without its proxy loopback
    /// rule (019). Installing it would leave the scope with no network rule at all.
    #[error(
        "policy has [policy.http] targets but no proxy loopback rule; tool children would have \
         unrestricted egress (this policy runs only in a session that starts the interception proxy)"
    )]
    ProxyLoopbackMissing,
    #[error(
        "{capability} rule '{target}' is too long for the eBPF backend ({actual} > {max} bytes)"
    )]
    RuleTooLong {
        capability: &'static str,
        target: String,
        actual: usize,
        max: usize,
    },
    #[error("too many {capability} rules for the eBPF backend ({actual} > {max})")]
    TooManyRules {
        capability: &'static str,
        actual: usize,
        max: usize,
    },
    #[error("invalid wire interface list: {0}")]
    InvalidWireIfaces(String),
    #[error("invalid wire CIDR rule: {0}")]
    InvalidWireNet(String),
}

/// Parse an IPv4 or IPv6 CIDR string (e.g. `"10.9.0.0/24"` or `"fd00:9::/64"`) into a
/// host-bit-masked [`WireNetRule`] for `WIRE_NET` (ADR 0005 Decision 3).
pub fn parse_wire_cidr(cidr: &str) -> Result<WireNetRule, PlanError> {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return Err(PlanError::InvalidWireNet(format!(
            "expected '<ip>/<prefix>', got '{cidr}'"
        )));
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|e| PlanError::InvalidWireNet(format!("invalid IP in '{cidr}': {e}")))?;
    let prefix_len: u8 = prefix_str.parse().map_err(|e| {
        PlanError::InvalidWireNet(format!("invalid prefix length in '{cidr}': {e}"))
    })?;
    match ip {
        IpAddr::V4(v4) => wire_net_rule_v4(v4, prefix_len),
        IpAddr::V6(v6) => wire_net_rule_v6(v6, prefix_len),
    }
}

/// Construct a host-bit-masked IPv4 [`WireNetRule`].
pub fn wire_net_rule_v4(ip: Ipv4Addr, prefix_len: u8) -> Result<WireNetRule, PlanError> {
    if prefix_len == 0 || prefix_len > 32 {
        return Err(PlanError::InvalidWireNet(format!(
            "IPv4 prefix length must be in 1..=32, got {prefix_len}"
        )));
    }
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&ip.octets());
    normalize_wire_net_rule(WireNetRule {
        family: 2,
        prefix_len,
        _pad: 0,
        addr,
    })
}

/// Construct a host-bit-masked IPv6 [`WireNetRule`].
pub fn wire_net_rule_v6(ip: Ipv6Addr, prefix_len: u8) -> Result<WireNetRule, PlanError> {
    if prefix_len == 0 || prefix_len > 128 {
        return Err(PlanError::InvalidWireNet(format!(
            "IPv6 prefix length must be in 1..=128, got {prefix_len}"
        )));
    }
    normalize_wire_net_rule(WireNetRule {
        family: 10,
        prefix_len,
        _pad: 0,
        addr: ip.octets(),
    })
}

fn normalize_wire_net_rule(mut rule: WireNetRule) -> Result<WireNetRule, PlanError> {
    let max_bits: u8 = match rule.family {
        2 => 32,
        10 => 128,
        other => {
            return Err(PlanError::InvalidWireNet(format!(
                "unsupported address family {other} (expected AF_INET=2 or AF_INET6=10)"
            )));
        }
    };
    if rule.prefix_len == 0 || rule.prefix_len > max_bits {
        return Err(PlanError::InvalidWireNet(format!(
            "prefix length {} out of range 1..={max_bits}",
            rule.prefix_len
        )));
    }
    rule._pad = 0;
    let plen = rule.prefix_len as usize;
    for (i, byte) in rule.addr.iter_mut().enumerate() {
        let bit_start = i * 8;
        if bit_start >= plen {
            *byte = 0;
        } else {
            let rem = plen - bit_start;
            if rem < 8 {
                *byte &= !(0xffu8 >> rem);
            }
        }
    }
    Ok(rule)
}

fn display_bytes(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether an enforced scope with these filesystem rules lets a tool open `path` for writing.
/// Decided by the same deny list and matcher the kernel program runs, so it cannot drift from
/// enforcement. `write_default_deny` is [`CompiledPolicy::fs_write_default_deny`].
pub fn filesystem_allows_write(
    rules: &[FsPrimitive],
    write_default_deny: bool,
    path: &[u8],
) -> Result<bool, PlanError> {
    let list = plan_filesystem(rules)?;
    Ok(!bee_common::matcher::fs_open_blocked(
        path,
        &list,
        true,
        write_default_deny,
    ))
}

/// Lexically normalize an absolute filesystem prefix byte slice: collapses repeated `/`
/// separators, removes `.` segments, strips trailing `/` (preserving `"/"`), and fails closed on
/// relative paths, `..` components, or embedded NUL bytes.
fn normalize_abs_path_bytes(path: &[u8]) -> Option<Vec<u8>> {
    if !path.starts_with(b"/") || path.contains(&0) {
        return None;
    }
    let mut segs: Vec<&[u8]> = Vec::new();
    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return Some(b"/".to_vec());
    }
    let total_len: usize = segs.iter().map(|s| 1 + s.len()).sum();
    let mut out = Vec::with_capacity(total_len);
    for seg in segs {
        out.push(b'/');
        out.extend_from_slice(seg);
    }
    Some(out)
}

fn plan_filesystem(rules: &[FsPrimitive]) -> Result<DenyList, PlanError> {
    let mut encoded: Vec<(u8, u8, Vec<u8>)> = Vec::with_capacity(rules.len());
    for rule in rules {
        let (kind, mode, bytes) = match rule {
            FsPrimitive::Prefix { path, mode, .. } => {
                let norm = normalize_abs_path_bytes(path).ok_or_else(|| {
                    PlanError::UnsupportedFilesystem {
                        kind: "prefix",
                        target: display_bytes(path),
                    }
                })?;
                (FS_KIND_SUBTREE, mode.0, norm)
            }
            FsPrimitive::Postfix { suffix, mode } => (FS_KIND_POSTFIX, mode.0, suffix.clone()),
            FsPrimitive::Segment { name, mode } => (FS_KIND_SEGMENT, mode.0, name.clone()),
            FsPrimitive::BoundedStar { pattern, mode } => {
                (FS_KIND_BOUNDED_STAR, mode.0, pattern.clone())
            }
        };
        if bytes.len() > DENY_PREFIX_MAX {
            return Err(PlanError::RuleTooLong {
                capability: "filesystem",
                target: display_bytes(&bytes),
                actual: bytes.len(),
                max: DENY_PREFIX_MAX,
            });
        }
        // Later author rules override an injected protected default for the exact same region.
        if let Some(index) = encoded
            .iter()
            .position(|(k, _, b)| *k == kind && *b == bytes)
        {
            encoded.remove(index);
        }
        encoded.push((kind, mode, bytes));
    }

    if encoded.len() > DENY_MAX_RULES {
        return Err(PlanError::TooManyRules {
            capability: "filesystem",
            actual: encoded.len(),
            max: DENY_MAX_RULES,
        });
    }

    encoded.sort_by(|a, b| {
        let ka = bee_common::matcher::rule_sort_key(a.0, a.1, a.2.len());
        let kb = bee_common::matcher::rule_sort_key(b.0, b.1, b.2.len());
        kb.cmp(&ka)
    });

    let mut list = DenyList::EMPTY;
    for (i, (kind, mode, bytes)) in encoded.iter().enumerate() {
        list.rules[i].kind = *kind;
        list.rules[i].mode = *mode;
        list.rules[i].len = bytes.len() as u16;
        list.rules[i].bytes[..bytes.len()].copy_from_slice(bytes);
    }
    list.count = encoded.len() as u32;
    Ok(list)
}

fn plan_exfiltration(rules: &[FsPrimitive]) -> Result<DenyList, PlanError> {
    let mut encoded: Vec<(u8, Vec<u8>)> = Vec::with_capacity(rules.len());
    for rule in rules {
        let (kind, bytes) = match rule {
            FsPrimitive::Prefix { path, .. } => {
                let norm = normalize_abs_path_bytes(path).ok_or_else(|| {
                    PlanError::UnsupportedFilesystem {
                        kind: "prefix",
                        target: display_bytes(path),
                    }
                })?;
                (FS_KIND_SUBTREE, norm)
            }
            FsPrimitive::Postfix { suffix, .. } => (FS_KIND_POSTFIX, suffix.clone()),
            FsPrimitive::Segment { name, .. } => (FS_KIND_SEGMENT, name.clone()),
            FsPrimitive::BoundedStar { pattern, .. } => (FS_KIND_BOUNDED_STAR, pattern.clone()),
        };
        if bytes.len() > DENY_PREFIX_MAX {
            return Err(PlanError::RuleTooLong {
                capability: "exfiltration",
                target: display_bytes(&bytes),
                actual: bytes.len(),
                max: DENY_PREFIX_MAX,
            });
        }
        if !encoded.iter().any(|(k, b)| *k == kind && *b == bytes) {
            encoded.push((kind, bytes));
        }
    }

    if encoded.len() > DENY_MAX_RULES {
        return Err(PlanError::TooManyRules {
            capability: "exfiltration",
            actual: encoded.len(),
            max: DENY_MAX_RULES,
        });
    }

    let mut list = DenyList::EMPTY;
    for (i, (kind, bytes)) in encoded.iter().enumerate() {
        list.rules[i].kind = *kind;
        // Mark as DENY so in-kernel matcher scan-cap overflows fail closed (taint the scope).
        list.rules[i].mode = AccessMode::DENY.0;
        list.rules[i].len = bytes.len() as u16;
        list.rules[i].bytes[..bytes.len()].copy_from_slice(bytes);
    }
    list.count = encoded.len() as u32;
    Ok(list)
}

fn plan_exec(rules: &[bee_core::CompiledExec]) -> Result<DenyList, PlanError> {
    if rules.len() > DENY_MAX_RULES {
        return Err(PlanError::TooManyRules {
            capability: "executable",
            actual: rules.len(),
            max: DENY_MAX_RULES,
        });
    }

    let mut list = DenyList::EMPTY;
    for (i, rule) in rules.iter().enumerate() {
        // A pinned rule is decided in the kernel by identity, so `ExecMatch::Pinned` always
        // carries one by construction; the path rides along for the audit line only (017 FR-004).
        if let bee_core::ExecMatch::Pinned(id) = rule.match_by {
            // The kernel wire format reserves zero for path matching.
            if id.ino == 0 {
                return Err(PlanError::ZeroInode {
                    target: display_bytes(&rule.path),
                });
            }
            list.rules[i].ino = id.ino;
            list.rules[i].dev = id.dev;
        }
        if rule.path.len() > DENY_PREFIX_MAX {
            return Err(PlanError::RuleTooLong {
                capability: "executable",
                target: display_bytes(&rule.path),
                actual: rule.path.len(),
                max: DENY_PREFIX_MAX,
            });
        }
        list.rules[i].kind = FS_KIND_SUBTREE;
        list.rules[i].len = rule.path.len() as u16;
        list.rules[i].bytes[..rule.path.len()].copy_from_slice(&rule.path);
    }
    list.count = rules.len() as u32;
    Ok(list)
}

fn plan_network(rules: &[bee_core::CompiledNet]) -> Result<Vec<NetKey>, PlanError> {
    if rules.len() > NET_MAX_ENTRIES {
        return Err(PlanError::TooManyRules {
            capability: "network",
            actual: rules.len(),
            max: NET_MAX_ENTRIES,
        });
    }

    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        let mut key = NetKey {
            cgroup_id: 0,
            family: 0,
            port: rule.port,
            _pad: [0; 4],
            addr: [0; 16],
        };
        match rule.addr {
            std::net::IpAddr::V4(v4) => {
                key.family = 2;
                key.addr[..4].copy_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                key.family = 10;
                key.addr = v6.octets();
            }
        }
        out.push(key);
    }
    out.sort_by_key(|key| (key.family, key.addr, key.port));
    out.dedup_by_key(|key| (key.family, key.addr, key.port));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use bee_common::{
        AccessMode, FLAG_EXFIL_ENFORCED, FLAG_FS_WRITE_DEFAULT_DENY, FLAG_NET_ENFORCED,
    };
    use bee_core::{CompiledExec, CompiledNet, CompiledPolicy, FsPrimitive};

    use super::*;

    fn prefix(path: &[u8], mode: AccessMode) -> FsPrimitive {
        FsPrimitive::Prefix {
            path: path.to_vec(),
            subtree: true,
            mode,
        }
    }

    /// 019 research R2, mirrored against the host reference matcher: the proxy scope's worker
    /// binary stays readable under every prefix deny, its siblings do not, and writes are refused.
    #[test]
    fn the_proxy_scope_reads_its_worker_binary_and_nothing_near_it() {
        use bee_common::matcher::fs_open_blocked;
        use std::path::{Path, PathBuf};

        struct R;
        impl bee_core::Resolver for R {
            fn project_root(&self) -> &str {
                "/home/u/proj"
            }
            fn home(&self) -> &str {
                "/home/u"
            }
            fn resolve_exec(&self, n: &str) -> Result<PathBuf, bee_core::CompileError> {
                Ok(PathBuf::from(n))
            }
            fn resolve_exec_identity(
                &self,
                _: &Path,
            ) -> Result<bee_core::ExecIdentity, bee_core::CompileError> {
                unreachable!()
            }
            fn resolve_host(&self, _: &str) -> Result<Vec<IpAddr>, bee_core::CompileError> {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))])
            }
        }
        let policy = bee_core::Policy::from_toml(
            "[policy]\nname = \"p\"\n[policy.http]\ntargets = [\"app.test:443\"]\n",
        )
        .unwrap();
        for exe in [
            "/home/u/proj/target/debug/bee",
            "/home/ubuntu/bee",
            "/usr/bin/bee",
        ] {
            let c = policy
                .compile_http(&R, Path::new(exe))
                .unwrap()
                .unwrap()
                .proxy_scope;
            let plan = EnforcementPlan::prepare(&c, ScopeMode::Enforce).unwrap();
            assert_ne!(plan.meta.flags & FLAG_FS_WRITE_DEFAULT_DENY, 0);
            assert_ne!(plan.meta.flags & FLAG_NET_ENFORCED, 0);
            let read = |p: &str| !fs_open_blocked(p.as_bytes(), &plan.fs_rules, false, true);
            let write = |p: &str| !fs_open_blocked(p.as_bytes(), &plan.fs_rules, true, true);
            assert!(read(exe), "{exe} unreadable");
            assert!(!write(exe), "{exe} writable");
            // Under a denied prefix the exact rule must not widen to its neighbours. (`/usr/bin` is
            // not denied at all, so a sibling there is readable, as any system file is.)
            if exe.starts_with("/home") {
                assert!(!read(&format!("{exe}-sibling")), "{exe}: sibling readable");
            }
            assert!(!read("/home/u/proj/src/main.rs"));
            assert!(!read("/home/u/proj/.bee/http/index.sqlite"));
            assert!(!read("/home/u/.ssh/id_ed25519"));
            assert!(!read("/root/.aws/credentials"));
            assert!(!read("/home/other/notes"));
            assert!(read("/etc/resolv.conf"));
            assert!(read("/etc/ssl/certs/ca-certificates.crt"));
            assert!(read("/lib/x86_64-linux-gnu/libc.so.6"));
            assert!(!write("/tmp/x"));
        }
    }

    #[test]
    fn a_tool_policy_missing_its_proxy_loopback_is_refused() {
        let compiled = CompiledPolicy {
            proxy_loopback_required: true,
            ..CompiledPolicy::default()
        };
        assert_eq!(
            EnforcementPlan::prepare(&compiled, ScopeMode::Enforce),
            Err(PlanError::ProxyLoopbackMissing)
        );
        let fixed = bee_core::compiler::with_proxy_loopback(compiled, 4000);
        let plan = EnforcementPlan::prepare(&fixed, ScopeMode::Enforce).unwrap();
        assert_eq!(plan.network_rule_count(), 1);
        assert_ne!(plan.meta.flags & FLAG_NET_ENFORCED, 0);
    }

    #[test]
    fn empty_plan_is_installable_and_carries_mode() {
        let plan =
            EnforcementPlan::prepare(&CompiledPolicy::default(), ScopeMode::Observe).unwrap();
        assert_eq!(plan.mode(), ScopeMode::Observe);
        assert_eq!(plan.filesystem_rule_count(), 0);
        assert_eq!(plan.executable_rule_count(), 0);
        assert_eq!(plan.network_rule_count(), 0);
        assert_eq!(plan.meta.flags, 0);
    }

    #[test]
    fn filesystem_rules_are_ordered_and_write_intent_sets_default_deny() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/project", AccessMode::READ.union(AccessMode::WRITE)),
                prefix(b"/project/.git", AccessMode::READ),
                FsPrimitive::Postfix {
                    suffix: b".pem".to_vec(),
                    mode: AccessMode::DENY,
                },
            ],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert_eq!(plan.fs_rules.rules[0].kind, FS_KIND_POSTFIX);
        assert_eq!(&plan.fs_rules.rules[0].bytes[..4], b".pem");
        assert_eq!(&plan.fs_rules.rules[1].bytes[..13], b"/project/.git");
        assert_ne!(plan.meta.flags & FLAG_FS_WRITE_DEFAULT_DENY, 0);
    }

    #[test]
    fn deny_breaks_equal_specificity_tie() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/project", AccessMode::READ),
                prefix(b"/project", AccessMode::DENY),
            ],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert!(AccessMode(plan.fs_rules.rules[0].mode).is_deny());
    }

    #[test]
    fn later_rule_overrides_same_region() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/project/.git", AccessMode::READ),
                prefix(b"/project/.git", AccessMode::READ.union(AccessMode::WRITE)),
            ],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert_eq!(plan.filesystem_rule_count(), 1);
        assert!(AccessMode(plan.fs_rules.rules[0].mode).contains(AccessMode::WRITE));
        assert_ne!(plan.meta.flags & FLAG_FS_WRITE_DEFAULT_DENY, 0);
    }

    #[test]
    fn segment_and_bounded_star_filesystem_kinds_install_and_enforce_limits() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/project", AccessMode::READ.union(AccessMode::WRITE)),
                FsPrimitive::Segment {
                    name: b"target".to_vec(),
                    mode: AccessMode::DENY,
                },
                FsPrimitive::BoundedStar {
                    pattern: b"foo*bar".to_vec(),
                    mode: AccessMode::DENY,
                },
            ],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert_eq!(plan.filesystem_rule_count(), 3);
        // Basename glob outranks segment glob, which outranks directory subtree.
        assert_eq!(plan.fs_rules.rules[0].kind, FS_KIND_BOUNDED_STAR);
        assert_eq!(&plan.fs_rules.rules[0].bytes[..7], b"foo*bar");
        assert_eq!(plan.fs_rules.rules[1].kind, FS_KIND_SEGMENT);
        assert_eq!(&plan.fs_rules.rules[1].bytes[..6], b"target");
        assert_eq!(plan.fs_rules.rules[2].kind, FS_KIND_SUBTREE);

        // Length limits still fail closed for segment and bounded-star rules.
        let long_seg = CompiledPolicy {
            fs: vec![FsPrimitive::Segment {
                name: vec![b'a'; DENY_PREFIX_MAX + 1],
                mode: AccessMode::DENY,
            }],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&long_seg, ScopeMode::Enforce),
            Err(PlanError::RuleTooLong {
                capability: "filesystem",
                ..
            })
        ));

        let long_star = CompiledPolicy {
            fs: vec![FsPrimitive::BoundedStar {
                pattern: vec![b'*'; DENY_PREFIX_MAX + 1],
                mode: AccessMode::DENY,
            }],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&long_star, ScopeMode::Enforce),
            Err(PlanError::RuleTooLong {
                capability: "filesystem",
                ..
            })
        ));
    }

    #[test]
    fn filesystem_capacity_and_encoded_length_fail_closed() {
        let at_limit = CompiledPolicy {
            fs: (0..DENY_MAX_RULES)
                .map(|i| prefix(format!("/p/{i}").as_bytes(), AccessMode::READ))
                .collect(),
            ..CompiledPolicy::default()
        };
        assert_eq!(
            EnforcementPlan::prepare(&at_limit, ScopeMode::Enforce)
                .unwrap()
                .filesystem_rule_count(),
            DENY_MAX_RULES
        );

        let too_many = CompiledPolicy {
            fs: (0..=DENY_MAX_RULES)
                .map(|i| prefix(format!("/p/{i}").as_bytes(), AccessMode::READ))
                .collect(),
            ..CompiledPolicy::default()
        };
        assert_eq!(
            EnforcementPlan::prepare(&too_many, ScopeMode::Enforce).unwrap_err(),
            PlanError::TooManyRules {
                capability: "filesystem",
                actual: DENY_MAX_RULES + 1,
                max: DENY_MAX_RULES,
            }
        );

        let mut too_long = vec![b'x'; DENY_PREFIX_MAX + 1];
        too_long[0] = b'/';
        let long = CompiledPolicy {
            fs: vec![prefix(&too_long, AccessMode::READ)],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&long, ScopeMode::Enforce),
            Err(PlanError::RuleTooLong {
                capability: "filesystem",
                ..
            })
        ));
    }

    #[test]
    fn a_pin_installs_carrying_the_identity_it_was_given() {
        // 017: this is the case that used to be refused outright, which made every 016 scanner
        // grant uninstallable. The rule now carries identity; the path is along for the audit line.
        let pinned = CompiledPolicy {
            exec: vec![CompiledExec::pinned(
                b"/usr/bin/opengrep".to_vec(),
                bee_core::ExecIdentity {
                    ino: 4242,
                    dev: 66_306,
                },
            )],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&pinned, ScopeMode::Enforce).expect("a pin installs");
        assert_eq!(plan.exec_rules.count, 1);
        assert_eq!(plan.exec_rules.rules[0].ino, 4242);
        assert_eq!(plan.exec_rules.rules[0].dev, 66_306);
        assert!(plan.exec_rules.rules[0].is_pinned());
    }

    #[test]
    fn a_zero_inode_cannot_turn_a_pin_into_a_path_rule() {
        let policy = CompiledPolicy {
            exec: vec![CompiledExec::pinned(
                b"/bin/tool".to_vec(),
                bee_core::ExecIdentity { ino: 0, dev: 1 },
            )],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&policy, ScopeMode::Enforce),
            Err(PlanError::ZeroInode { .. })
        ));
    }

    #[test]
    fn an_unpinned_rule_carries_no_identity() {
        let unpinned = CompiledPolicy {
            exec: vec![CompiledExec::by_path(b"/usr/bin/cargo".to_vec())],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&unpinned, ScopeMode::Enforce).unwrap();
        assert!(!plan.exec_rules.rules[0].is_pinned(), "ino must stay 0");
    }

    #[test]
    fn executable_length_and_count_fail_closed() {
        let long = CompiledPolicy {
            exec: vec![CompiledExec::by_path(vec![b'x'; DENY_PREFIX_MAX + 1])],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&long, ScopeMode::Enforce),
            Err(PlanError::RuleTooLong {
                capability: "executable",
                ..
            })
        ));

        let too_many = CompiledPolicy {
            exec: (0..=DENY_MAX_RULES)
                .map(|i| CompiledExec::by_path(format!("/bin/tool-{i}").into_bytes()))
                .collect(),
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&too_many, ScopeMode::Enforce),
            Err(PlanError::TooManyRules {
                capability: "executable",
                ..
            })
        ));
    }

    #[test]
    fn network_rules_are_deterministic_deduplicated_and_flagged() {
        let v4 = CompiledNet {
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 443,
        };
        let v6 = CompiledNet {
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 80,
        };
        let compiled = CompiledPolicy {
            net: vec![v6, v4.clone(), v4],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert_eq!(plan.network_rule_count(), 2);
        assert_eq!(plan.net_rules[0].family, 2);
        assert_eq!(plan.net_rules[1].family, 10);
        assert_ne!(plan.meta.flags & FLAG_NET_ENFORCED, 0);
    }

    #[test]
    fn exfiltration_planning_enforces_paths_and_fails_closed_when_empty_or_oversized() {
        let empty = CompiledPolicy {
            exfiltration_enabled: true,
            ..CompiledPolicy::default()
        };
        assert_eq!(
            EnforcementPlan::prepare(&empty, ScopeMode::Enforce).unwrap_err(),
            PlanError::EmptyExfiltrationPaths
        );

        let configured = CompiledPolicy {
            exfiltration_enabled: true,
            sensitive: vec![
                prefix(b"/secrets/key", AccessMode::READ),
                FsPrimitive::Postfix {
                    suffix: b".pem".to_vec(),
                    mode: AccessMode::READ,
                },
                FsPrimitive::Segment {
                    name: b"credentials".to_vec(),
                    mode: AccessMode::READ,
                },
                FsPrimitive::BoundedStar {
                    pattern: b"token*.json".to_vec(),
                    mode: AccessMode::READ,
                },
                // Duplicate entry is deduplicated without consuming an extra slot.
                prefix(b"/secrets/key", AccessMode::READ),
            ],
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&configured, ScopeMode::Enforce).unwrap();
        assert!(plan.exfiltration_enabled());
        assert_eq!(plan.exfiltration_rule_count(), 4);
        assert_ne!(plan.meta.flags & FLAG_EXFIL_ENFORCED, 0);
        assert_eq!(plan.exfil_rules.rules[0].kind, FS_KIND_SUBTREE);
        assert_eq!(plan.exfil_rules.rules[1].kind, FS_KIND_POSTFIX);
        assert_eq!(plan.exfil_rules.rules[2].kind, FS_KIND_SEGMENT);
        assert_eq!(plan.exfil_rules.rules[3].kind, FS_KIND_BOUNDED_STAR);
        for rule in plan.exfil_rules.rules.iter().take(4) {
            assert!(AccessMode(rule.mode).is_deny());
        }

        let disabled_metadata = CompiledPolicy {
            exfiltration_enabled: false,
            sensitive: vec![prefix(b"/secret", AccessMode::READ)],
            ..CompiledPolicy::default()
        };
        let disabled_plan =
            EnforcementPlan::prepare(&disabled_metadata, ScopeMode::Enforce).unwrap();
        assert!(!disabled_plan.exfiltration_enabled());
        assert_eq!(disabled_plan.exfiltration_rule_count(), 0);
        assert_eq!(disabled_plan.meta.flags & FLAG_EXFIL_ENFORCED, 0);

        let too_many = CompiledPolicy {
            exfiltration_enabled: true,
            sensitive: (0..=DENY_MAX_RULES)
                .map(|i| prefix(format!("/secret/{i}").as_bytes(), AccessMode::READ))
                .collect(),
            ..CompiledPolicy::default()
        };
        assert_eq!(
            EnforcementPlan::prepare(&too_many, ScopeMode::Enforce).unwrap_err(),
            PlanError::TooManyRules {
                capability: "exfiltration",
                actual: DENY_MAX_RULES + 1,
                max: DENY_MAX_RULES,
            }
        );

        let mut too_long = vec![b'x'; DENY_PREFIX_MAX + 1];
        too_long[0] = b'/';
        let long = CompiledPolicy {
            exfiltration_enabled: true,
            sensitive: vec![prefix(&too_long, AccessMode::READ)],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            EnforcementPlan::prepare(&long, ScopeMode::Enforce),
            Err(PlanError::RuleTooLong {
                capability: "exfiltration",
                ..
            })
        ));
    }

    #[test]
    fn network_capacity_fails_closed() {
        let compiled = CompiledPolicy {
            net: (0..=NET_MAX_ENTRIES)
                .map(|i| CompiledNet {
                    addr: IpAddr::V6(Ipv6Addr::from(i as u128)),
                    port: 443,
                })
                .collect(),
            ..CompiledPolicy::default()
        };
        assert_eq!(
            EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap_err(),
            PlanError::TooManyRules {
                capability: "network",
                actual: NET_MAX_ENTRIES + 1,
                max: NET_MAX_ENTRIES,
            }
        );
    }

    #[test]
    fn plan_propagates_resource_limits() {
        let limits = bee_core::ResourceLimits {
            pids_max: Some(32),
            memory_max: Some(256 * 1024 * 1024),
            cpu_max: Some(bee_core::CpuMax {
                quota_us: 50_000,
                period_us: 100_000,
            }),
        };
        let compiled = CompiledPolicy {
            limits,
            ..CompiledPolicy::default()
        };
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert_eq!(plan.limits(), limits);
    }

    #[test]
    fn plan_normalizes_prefix_paths_and_rejects_traversal() {
        // A trailing-slash or `/./` write rule must normalize to `/project/.bee` so a later
        // `/project/.bee` deny deduplicates it instead of losing on byte-length specificity.
        let rules = vec![
            prefix(b"/project", AccessMode::READ.union(AccessMode::WRITE)),
            prefix(b"/project/.bee/", AccessMode::READ.union(AccessMode::WRITE)),
            prefix(b"/project/./.bee", AccessMode::DENY),
        ];
        assert!(!filesystem_allows_write(&rules, true, b"/project/.bee/config.toml").unwrap());

        for bad in [b"/project/../etc".as_slice(), b"relative/path", b"/a/\0b"] {
            assert!(
                matches!(
                    EnforcementPlan::prepare(
                        &CompiledPolicy {
                            fs: vec![prefix(bad, AccessMode::READ)],
                            ..CompiledPolicy::default()
                        },
                        ScopeMode::Enforce
                    ),
                    Err(PlanError::UnsupportedFilesystem { kind: "prefix", .. })
                ),
                "expected UnsupportedFilesystem for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn wire_scope_plan_sets_flag_dedups_and_rejects_empty_or_zero_ifindex() {
        let compiled = CompiledPolicy::default();
        assert!(matches!(
            EnforcementPlan::wire_scope(&compiled, ScopeMode::Enforce, &[]),
            Err(PlanError::InvalidWireIfaces(_))
        ));
        assert!(matches!(
            EnforcementPlan::wire_scope(&compiled, ScopeMode::Enforce, &[0]),
            Err(PlanError::InvalidWireIfaces(_))
        ));
        assert!(matches!(
            EnforcementPlan::wire_scope(&compiled, ScopeMode::Enforce, &[2, 0]),
            Err(PlanError::InvalidWireIfaces(_))
        ));

        let too_many: Vec<u32> = (1..=(WIRE_IFACE_MAX_ENTRIES as u32 + 1)).collect();
        assert!(matches!(
            EnforcementPlan::wire_scope(&compiled, ScopeMode::Enforce, &too_many),
            Err(PlanError::TooManyRules {
                capability: "wire_iface",
                ..
            })
        ));

        let plan = EnforcementPlan::wire_scope(&compiled, ScopeMode::Enforce, &[4, 2, 4]).unwrap();
        assert!(plan.is_wire_scope());
        assert_eq!(plan.wire_ifaces(), &[4, 2]);
        assert_ne!(plan.meta.flags & FLAG_WIRE_SCOPE, 0);

        let ordinary = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce).unwrap();
        assert!(!ordinary.is_wire_scope());
        assert!(ordinary.wire_ifaces().is_empty());
        assert!(ordinary.wire_nets().is_empty());
    }

    #[test]
    fn wire_scope_nets_parse_mask_dedup_and_enforce_bounds() {
        let compiled = CompiledPolicy::default();
        let v4 = parse_wire_cidr("10.9.0.42/24").unwrap();
        assert_eq!(v4.family, 2);
        assert_eq!(v4.prefix_len, 24);
        assert_eq!(&v4.addr[..4], &[10, 9, 0, 0]);
        assert_eq!(&v4.addr[4..], &[0u8; 12]);

        let v6 = parse_wire_cidr("fd00:9::2/64").unwrap();
        assert_eq!(v6.family, 10);
        assert_eq!(v6.prefix_len, 64);
        assert_eq!(v6.addr, Ipv6Addr::new(0xfd00, 9, 0, 0, 0, 0, 0, 0).octets());

        // /0 (wildcard all-internet) and out-of-range prefixes are refused fail-closed.
        for bad in [
            "10.9.0.0/0",
            "10.9.0.0/33",
            "fd00:9::/0",
            "fd00:9::/129",
            "10.9.0.1",
            "not-an-ip/24",
        ] {
            assert!(
                matches!(parse_wire_cidr(bad), Err(PlanError::InvalidWireNet(_))),
                "expected InvalidWireNet for {bad}"
            );
        }

        // Deduplication merges identical masked CIDRs (e.g. .1/24 and .42/24).
        let v4_same = parse_wire_cidr("10.9.0.1/24").unwrap();
        let plan = EnforcementPlan::wire_scope_with_nets(
            &compiled,
            ScopeMode::Enforce,
            &[3],
            &[v4, v4_same, v6],
        )
        .unwrap();
        assert_eq!(plan.wire_nets(), &[v4, v6]);

        // Exceeding WIRE_NET_MAX_RULES fails closed.
        let too_many: Vec<WireNetRule> = (0..=WIRE_NET_MAX_RULES)
            .map(|i| parse_wire_cidr(&format!("10.9.{i}.0/24")).unwrap())
            .collect();
        assert!(matches!(
            EnforcementPlan::wire_scope_with_nets(&compiled, ScopeMode::Enforce, &[3], &too_many),
            Err(PlanError::TooManyRules {
                capability: "wire_net",
                ..
            })
        ));
    }
}
