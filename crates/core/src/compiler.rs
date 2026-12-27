//! Policy compiler: authoring [`Policy`] → backend-neutral [`CompiledPolicy`].
//!
//! Two responsibilities that the constitution keeps out of the kernel:
//! 1. **Glob lowering** — reduce each path pattern to a verifier-safe primitive
//!    (exact/subtree/postfix/segment/bounded-star), or fail closed on an irreducible pattern (R6).
//! 2. **Name resolution** — resolve `:project_root`/`~` tokens, executable names → paths, and
//!    domains → IPs, via an injected [`Resolver`] (no ambient I/O in the core logic — NFR-005).

use std::net::IpAddr;
use std::path::PathBuf;

pub use bee_common::AccessMode;

use crate::error::CompileError;
use crate::policy::{Mode, Policy, ResourceLimits};

/// Evidence that an allowlisted executable resolves to a multicall binary shared with other
/// commands (MOON-326).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MulticallInfo {
    /// Canonical path of the shared executable image.
    pub resolved: PathBuf,
    /// Names of other sibling commands that share the same executable image/inode.
    pub aliases: Vec<String>,
}

/// Host-environment resolution injected into the compiler so it stays pure and testable.
pub trait Resolver {
    /// Absolute project root (replaces the `:project_root` token).
    fn project_root(&self) -> &str;
    /// Absolute home directory (replaces a leading `~`).
    fn home(&self) -> &str;
    /// Resolve an executable name or path to an absolute path (PATH search + existence check).
    fn resolve_exec(&self, name: &str) -> Result<PathBuf, CompileError>;
    /// Identity of an already-resolved executable, for a `!`-pinned entry only (017 FR-001).
    ///
    /// Separate from [`Resolver::resolve_exec`] because most entries never need it, and because
    /// failure here means something different: the path resolved, but the file it names could not be
    /// identified — which must be a refusal, never a rule that matches the path loosely (FR-004).
    fn resolve_exec_identity(&self, path: &std::path::Path) -> Result<ExecIdentity, CompileError>;
    /// Inspect an already-resolved executable for multicall binary over-grant (MOON-326).
    /// Returns `Some` when the underlying image/inode is shared with other distinct commands
    /// (such as `busybox` or `uutils`/`coreutils`), so allowing `path` silently permits those too.
    fn resolve_exec_multicall(&self, _path: &std::path::Path) -> Option<MulticallInfo> {
        None
    }
    /// Resolve a network host (domain/IP/CIDR) to concrete IP addresses.
    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, CompileError>;
}

/// The two path anchors of a [`Resolver`], and nothing else: what [`crate::attenuation`] reads of
/// one. An owned snapshot, so a caller can keep the anchors a policy was checked against (and check
/// against the same ones later) without holding the resolver they came from.
///
/// It resolves no executable and no host — both are refusals — so compiling a policy with it fails
/// closed on the first `exec` or `network` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAnchors {
    project_root: std::borrow::Cow<'static, str>,
    home: std::borrow::Cow<'static, str>,
}

impl PathAnchors {
    /// Anchors known at compile time.
    pub const fn fixed(project_root: &'static str, home: &'static str) -> Self {
        Self {
            project_root: std::borrow::Cow::Borrowed(project_root),
            home: std::borrow::Cow::Borrowed(home),
        }
    }

    /// The anchors `r` resolves `:project_root` and `~` to.
    pub fn of(r: &dyn Resolver) -> Self {
        Self {
            project_root: std::borrow::Cow::Owned(r.project_root().to_string()),
            home: std::borrow::Cow::Owned(r.home().to_string()),
        }
    }
}

impl Resolver for PathAnchors {
    fn project_root(&self) -> &str {
        &self.project_root
    }
    fn home(&self) -> &str {
        &self.home
    }
    fn resolve_exec(&self, name: &str) -> Result<PathBuf, CompileError> {
        Err(CompileError::UnresolvableExec(
            name.into(),
            "path anchors resolve no executables".into(),
        ))
    }
    fn resolve_exec_identity(&self, path: &std::path::Path) -> Result<ExecIdentity, CompileError> {
        Err(CompileError::UnresolvableExec(
            path.display().to_string(),
            "path anchors resolve no executables".into(),
        ))
    }
    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, CompileError> {
        Err(CompileError::UnresolvableHost(
            host.into(),
            "path anchors resolve no hosts".into(),
        ))
    }
}

/// A lowered filesystem rule region + access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsPrimitive {
    /// Exact or subtree match on a resolved absolute path (both go to the LPM prefix map;
    /// `subtree=true` means "and everything beneath").
    Prefix {
        path: Vec<u8>,
        subtree: bool,
        mode: AccessMode,
    },
    /// Literal suffix, e.g. `.log` from `*.log`.
    Postfix { suffix: Vec<u8>, mode: AccessMode },
    /// A path component equals a literal, e.g. `target` from `**/target`.
    Segment { name: Vec<u8>, mode: AccessMode },
    /// Single-segment `*` glob matched against the basename.
    BoundedStar { pattern: Vec<u8>, mode: AccessMode },
}

/// The identity of a file: what a pin actually names (017).
///
/// A path is a way of *reaching* a file, not the file itself, and the two can come apart between the
/// moment a policy is written and the moment an image is loaded. `dev` is the **kernel's** `s_dev`
/// encoding rather than the libc `st_dev` the host reports — the resolver converts, because the
/// comparison happens in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecIdentity {
    pub ino: u64,
    pub dev: u32,
}

/// How a compiled executable rule is matched in the kernel (017).
///
/// Encoding path-vs-inode matching as a sum type makes "pinned without an identity" and
/// "unpinned with a dangling identity" unrepresentable at compile time, removing redundant
/// runtime checks from every enforcement backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMatch {
    /// Match by resolved path.
    Path,
    /// Match by pinned `(ino, dev)` identity (TOCTOU-hard); the path rides along for audit only.
    Pinned(ExecIdentity),
}

/// A compiled executable rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledExec {
    pub path: Vec<u8>,
    pub match_by: ExecMatch,
}

impl CompiledExec {
    /// An unpinned executable rule matched by its resolved path.
    pub fn by_path(path: Vec<u8>) -> Self {
        Self {
            path,
            match_by: ExecMatch::Path,
        }
    }

    /// An inode-pinned executable rule carrying its verified `(ino, dev)` identity.
    pub fn pinned(path: Vec<u8>, identity: ExecIdentity) -> Self {
        Self {
            path,
            match_by: ExecMatch::Pinned(identity),
        }
    }

    /// True when this rule is inode-pinned rather than path-matched.
    pub fn is_pinned(&self) -> bool {
        matches!(self.match_by, ExecMatch::Pinned(_))
    }

    /// The pinned `(ino, dev)` identity when inode-pinned, or `None` for a path rule.
    pub fn identity(&self) -> Option<ExecIdentity> {
        match self.match_by {
            ExecMatch::Path => None,
            ExecMatch::Pinned(id) => Some(id),
        }
    }
}

/// A compiled network egress rule (one per resolved IP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNet {
    pub addr: IpAddr,
    pub port: u16,
}

/// Normalized, host-resolved policy intent.
///
/// This representation is backend-neutral: it may contain capabilities that a particular
/// enforcement backend cannot install. Backends must prepare and validate their own runnable plan
/// before touching enforcement state.
#[derive(Debug, Clone, Default)]
pub struct CompiledPolicy {
    pub mode: Mode,
    pub fs: Vec<FsPrimitive>,
    pub exec: Vec<CompiledExec>,
    pub net: Vec<CompiledNet>,
    /// Whether the author requested exfiltration detection.
    pub exfiltration_enabled: bool,
    /// Resolved sensitive paths for an exfiltration-capable backend.
    pub sensitive: Vec<FsPrimitive>,
    /// Deny every write-open no rule grants, even when no rule grants a write (019, research R2).
    /// The backend otherwise latches write-default-deny only on the presence of a `write` rule.
    pub fs_write_default_deny: bool,
    /// Set by [`Policy::compile`] when `[policy.http]` is active: the tool scope's only network rule
    /// must be the session proxy's loopback port, which only the session builder knows. A plan
    /// refuses to install a policy still carrying this flag, so no path — a session, a reload after
    /// a grant, `bee exec` — can install the tool scope with *no* network rule, which the kernel
    /// would read as unrestricted egress. [`with_proxy_loopback`] clears it.
    pub proxy_loopback_required: bool,
    /// Cgroup v2 resource limits carried from `[policy.limits]`.
    pub limits: ResourceLimits,
}

impl Policy {
    /// Normalize and resolve this policy without choosing an enforcement backend. Fails closed on
    /// irreducible authoring patterns or unresolvable names. Target: < 50ms for ≤100 path + ≤50 net
    /// rules (SC-006).
    pub fn compile(&self, r: &dyn Resolver) -> Result<CompiledPolicy, CompileError> {
        validate_limits(&self.limits)?;
        let fs = self.compile_filesystem(r)?;

        let mut exec = Vec::new();
        for entry in &self.exec.allow {
            let (name, pin) = match entry.strip_prefix('!') {
                Some(rest) => (rest, true),
                None => (entry.as_str(), false),
            };
            let path = r.resolve_exec(name)?;
            // Fail closed on multicall binaries (uutils, busybox, etc.) unless the policy
            // explicitly acknowledges the over-grant (MOON-326).
            if !self.exec.allow_multicall {
                if let Some(info) = r.resolve_exec_multicall(&path) {
                    return Err(CompileError::MulticallExec {
                        entry: entry.clone(),
                        resolved: info.resolved.display().to_string(),
                        aliases: info.aliases.join(", "),
                    });
                }
            }
            // Resolved here rather than at install time so a pin that names nothing identifiable is
            // a compile-time refusal — the operator learns it when they write the policy, not when
            // the kernel silently has one fewer rule than they think.
            let match_by = if pin {
                ExecMatch::Pinned(r.resolve_exec_identity(&path)?)
            } else {
                ExecMatch::Path
            };
            exec.push(CompiledExec {
                path: path.into_os_string().into_encoded_bytes(),
                match_by,
            });
        }

        let mut net = Vec::new();
        for entry in &self.network.allow {
            let (host, port) = split_host_port(entry)?;
            for addr in r.resolve_host(host)? {
                net.push(CompiledNet { addr, port });
            }
        }

        let mut sensitive = Vec::new();
        for raw in &self.exfiltration.sensitive_paths {
            let resolved = resolve_tokens(raw, r);
            sensitive.push(lower_resolved_pattern(&resolved, AccessMode::READ)?);
        }

        // Validate `[policy.siem]` (MOON-359) so a bad telemetry policy always refuses to start.
        let _ = self.compile_siem()?;

        Ok(CompiledPolicy {
            mode: self.mode,
            fs,
            exec,
            net,
            exfiltration_enabled: self.exfiltration.enabled,
            sensitive,
            fs_write_default_deny: self.denies_unmatched_writes(),
            proxy_loopback_required: self.http.as_ref().is_some_and(|h| h.is_active()),
            limits: self.limits,
        })
    }

    /// The filesystem rules alone, in the order [`Policy::compile`] emits them. Needs only path
    /// tokens from `r` — no executable or DNS resolution — so a caller can ask what the kernel would
    /// allow at a path without compiling the rest of the policy.
    pub fn compile_filesystem(&self, r: &dyn Resolver) -> Result<Vec<FsPrimitive>, CompileError> {
        let mut fs = Vec::new();
        // Inject FR-008 protected defaults first, then explicit rules; explicit rules that name the
        // same resolved path override (a later duplicate prefix with the same length wins at load).
        // That override is the *author's* prerogative: for a derived policy, attenuation has already
        // refused any child grant reaching into a protected region that the parent did not name
        // explicitly, so nothing untrusted gets here (see [`crate::attenuation`]).
        for (raw, access) in PROTECTED_DEFAULTS {
            let resolved = resolve_tokens(raw, r);
            fs.push(lower_resolved_pattern(&resolved, *access)?);
        }

        // Fold explicit rules that resolve to the exact same normalized primitive conservatively
        // (strictest mode wins: DENY < READ < WRITE), so conflicting aliases in one policy (e.g.
        // `:project_root/x` vs `:project_root/./x`, or `/proj/x` vs `:project_root/x`) fail closed
        // instead of depending on BTreeMap ASCII order.
        let mut explicit: Vec<FsPrimitive> = Vec::with_capacity(self.filesystem.len());
        for (raw, access) in &self.filesystem {
            let resolved = resolve_tokens(raw, r);
            let prim = lower_resolved_pattern(&resolved, access.to_bits())?;
            if let Some(existing) = explicit.iter_mut().find(|e| same_fs_target(e, &prim)) {
                narrow_primitive_mode(existing, prim_mode(&prim));
            } else {
                explicit.push(prim);
            }
        }
        fs.extend(explicit);
        Ok(fs)
    }

    /// Compile `[policy.http]` into the proxy scope (kernel) and the HTTP scope (worker) — 019,
    /// contracts/policy-http.md. `Ok(None)` when the section is absent or has no targets.
    ///
    /// `worker_exe` is the resolved, canonical path of the binary the proxy worker execs — the caller
    /// passes `std::env::current_exe()` canonicalised — so the core stays free of ambient I/O.
    pub fn compile_http(
        &self,
        r: &dyn Resolver,
        worker_exe: &std::path::Path,
    ) -> Result<Option<CompiledHttp>, CompileError> {
        let Some(http) = self.http.as_ref().filter(|h| h.is_active()) else {
            return Ok(None);
        };
        self.compile_http_section(http, r, worker_exe).map(Some)
    }

    /// [`compile_http`](Self::compile_http) for a **harness** (026 research R8): its proxy runs even
    /// with no targets, because its egress — the model provider's hosts, tunnelled by name — is its
    /// only route out. `Ok(None)` when it has neither targets nor egress.
    pub fn compile_http_egress(
        &self,
        r: &dyn Resolver,
        worker_exe: &std::path::Path,
    ) -> Result<Option<CompiledHttp>, CompileError> {
        let Some(http) = self
            .http
            .as_ref()
            .filter(|h| !h.targets.is_empty() || !h.egress.is_empty())
        else {
            return Ok(None);
        };
        self.compile_http_section(http, r, worker_exe).map(Some)
    }

    fn compile_http_section(
        &self,
        http: &crate::policy::HttpPolicy,
        r: &dyn Resolver,
        worker_exe: &std::path::Path,
    ) -> Result<CompiledHttp, CompileError> {
        if !self.network.allow.is_empty() {
            return Err(CompileError::HttpWithDirectNetwork(
                self.network.allow.join(", "),
            ));
        }
        for e in &http.egress {
            if http.targets.iter().any(|t| t.host == e.host) {
                return Err(CompileError::HostRoleConflict(e.host.clone()));
            }
        }
        for p in &http.inspect {
            if !http.targets.iter().any(|t| p.matches(&t.host)) {
                return Err(CompileError::InspectOutsideTargets(p.to_string()));
            }
        }
        for p in &http.insecure_upstream {
            if !http.inspect.iter().any(|i| i.covers(p) == Some(true)) {
                return Err(CompileError::InsecureOutsideInspect(p.to_string()));
            }
        }
        let l = &http.limits;
        for (name, zero) in [
            ("rps", l.rps == 0),
            ("concurrency", l.concurrency == 0),
            ("max_requests_per_run", l.max_requests_per_run == 0),
            ("max_body_bytes", l.max_body_bytes == 0),
            ("store_cap_bytes", l.store_cap_bytes == 0),
            ("connect_timeout_s", l.connect_timeout_s == 0),
            ("response_timeout_s", l.response_timeout_s == 0),
        ] {
            if zero {
                return Err(CompileError::ZeroLimit(name.into()));
            }
        }
        // A timeout of years is no timeout: both waits have a ceiling.
        for (name, value, max) in [
            (
                "connect_timeout_s",
                l.connect_timeout_s,
                crate::policy::MAX_CONNECT_TIMEOUT_S,
            ),
            (
                "response_timeout_s",
                l.response_timeout_s,
                crate::policy::MAX_RESPONSE_TIMEOUT_S,
            ),
        ] {
            if value > max {
                return Err(CompileError::LimitTooLarge(name.into(), max));
            }
        }

        let entry =
            |hp: &crate::policy::HostPort, role: Role| -> Result<ScopeEntry, CompileError> {
                let mut resolved = r.resolve_host(&hp.host)?;
                resolved.sort();
                resolved.dedup();
                let mut enforced_by: Vec<EnforcedBy> = resolved
                    .iter()
                    .map(|a| EnforcedBy::Kernel {
                        addr: *a,
                        port: hp.port,
                    })
                    .collect();
                enforced_by.push(EnforcedBy::Proxy {
                    host: hp.host.clone(),
                });
                Ok(ScopeEntry {
                    host: hp.host.clone(),
                    port: hp.port,
                    resolved,
                    role,
                    enforced_by,
                })
            };
        let targets = http
            .targets
            .iter()
            .map(|t| entry(t, Role::Target))
            .collect::<Result<Vec<_>, _>>()?;
        let egress = http
            .egress
            .iter()
            .map(|t| entry(t, Role::Egress))
            .collect::<Result<Vec<_>, _>>()?;

        let mut net: Vec<CompiledNet> = Vec::new();
        for e in targets.iter().chain(&egress) {
            for addr in &e.resolved {
                let n = CompiledNet {
                    addr: *addr,
                    port: e.port,
                };
                if !net.contains(&n) {
                    net.push(n);
                }
            }
        }

        let proxy_scope = CompiledPolicy {
            mode: self.mode,
            fs: proxy_scope_fs(r, worker_exe),
            exec: vec![CompiledExec::by_path(
                worker_exe.as_os_str().as_encoded_bytes().to_vec(),
            )],
            net,
            exfiltration_enabled: false,
            sensitive: Vec::new(),
            fs_write_default_deny: true,
            proxy_loopback_required: false,
            limits: ResourceLimits::default(),
        };
        Ok(CompiledHttp {
            proxy_scope,
            http_scope: HttpScope {
                targets,
                egress,
                inspect: http.inspect.clone(),
                insecure_upstream: http.insecure_upstream.clone(),
                methods: http.methods(),
                limits: http.limits,
            },
        })
    }

    /// Compile `[policy.siem]` into an enforceable telemetry capability (`CompiledSiem`) — MOON-359.
    /// `Ok(None)` when the section is absent (no telemetry access).
    pub fn compile_siem(&self) -> Result<Option<CompiledSiem>, CompileError> {
        let Some(siem) = &self.siem else {
            return Ok(None);
        };
        siem.validate().map_err(CompileError::InvalidSiem)?;
        Ok(Some(CompiledSiem {
            backends: siem.backends.clone(),
            sources: siem.sources.clone(),
            max_window_secs: siem.effective_max_window(),
            max_rows: siem.effective_max_rows(),
            scan_bytes: siem.effective_scan_bytes(),
        }))
    }

    /// Compile the confined kernel scope for `bee siem-worker` (MOON-359 / MOON-361): network
    /// egress **only** to the resolved configured backend `HostPort`s, zero filesystem writes, and
    /// reduced filesystem reads (same read-deny rules as `proxy_scope_fs`).
    ///
    /// `Ok(None)` when `[policy.siem]` is absent. Fails closed if `[policy.siem]` is active but no
    /// backend endpoints are provided.
    pub fn compile_siem_worker_scope(
        &self,
        r: &dyn Resolver,
        worker_exe: &std::path::Path,
        backend_endpoints: &[crate::policy::HostPort],
    ) -> Result<Option<CompiledPolicy>, CompileError> {
        let Some(_compiled) = self.compile_siem()? else {
            return Ok(None);
        };
        if backend_endpoints.is_empty() {
            return Err(CompileError::InvalidSiem(
                "at least one resolved backend endpoint is required for the siem worker scope"
                    .into(),
            ));
        }
        let mut net: Vec<CompiledNet> = Vec::new();
        for ep in backend_endpoints {
            let mut resolved = r.resolve_host(&ep.host)?;
            resolved.sort();
            resolved.dedup();
            for addr in resolved {
                let rule = CompiledNet {
                    addr,
                    port: ep.port,
                };
                if !net.contains(&rule) {
                    net.push(rule);
                }
            }
        }
        Ok(Some(CompiledPolicy {
            mode: self.mode,
            fs: proxy_scope_fs(r, worker_exe),
            exec: vec![CompiledExec::by_path(
                worker_exe.as_os_str().as_encoded_bytes().to_vec(),
            )],
            net,
            exfiltration_enabled: false,
            sensitive: Vec::new(),
            fs_write_default_deny: true,
            proxy_loopback_required: false,
            limits: ResourceLimits::default(),
        }))
    }

    /// Compile the confined kernel scope for `bee wire-worker` (ADR 0005 Decision 3): zero
    /// ordinary IP egress, zero filesystem writes, reduced filesystem reads (same read-deny rules
    /// as `proxy_scope_fs`), and exec pinned to `worker_exe`. The caller pairs this with
    /// `EnforcementPlan::wire_scope(..., &[sender_ifindex])` to grant `FLAG_WIRE_SCOPE` and
    /// populate `WIRE_IFACE`.
    ///
    /// Returns `Ok(None)` when `[policy.wire]` is absent or inactive.
    pub fn compile_wire_worker_scope(
        &self,
        r: &dyn Resolver,
        worker_exe: &std::path::Path,
    ) -> Result<Option<CompiledPolicy>, CompileError> {
        let Some(wire) = self.wire.as_ref().filter(|w| w.is_active()) else {
            return Ok(None);
        };
        wire.validate().map_err(CompileError::InvalidWire)?;
        Ok(Some(CompiledPolicy {
            mode: self.mode,
            fs: proxy_scope_fs(r, worker_exe),
            exec: vec![CompiledExec::by_path(
                worker_exe.as_os_str().as_encoded_bytes().to_vec(),
            )],
            net: Vec::new(),
            exfiltration_enabled: false,
            sensitive: Vec::new(),
            fs_write_default_deny: true,
            proxy_loopback_required: false,
            limits: ResourceLimits::default(),
        }))
    }
}

/// The proxy scope's filesystem rules (research R2).
///
/// The kernel file model is a **deny list** — reads with no matching rule are allowed — so this is a
/// *reduced* read surface, not an empty one. It denies reads of the project, the operator's home,
/// `/home`, `/root`, and every protected credential directory not already beneath one of those;
/// leaves the loader, libc, `/etc/ssl`, `/etc/resolv.conf`, `/etc/hosts` and `/etc/nsswitch.conf`
/// readable; and (with [`CompiledPolicy::fs_write_default_deny`]) refuses every write.
///
/// The one grant is an **exact read rule for the worker binary**. `file_open` fires on exec, the
/// worker is exec'd after it joins the scope, and both a dev build (`target/debug/bee` under the
/// project) and the VM matrix binary (`/home/ubuntu/bee`) sit under denied prefixes. Rules are
/// installed most-specific-first and the first match decides, so the longer binary path outranks
/// every prefix deny above it.
///
/// Bounded by the kernel's per-scope rule budget (`DENY_MAX_RULES` = 8): at most 1 + 4 + 2 rules.
fn proxy_scope_fs(r: &dyn Resolver, worker_exe: &std::path::Path) -> Vec<FsPrimitive> {
    let mut denies: Vec<Vec<u8>> = Vec::new();
    let push_deny = |path: String, denies: &mut Vec<Vec<u8>>| {
        let normalized = normalize_prefix_pattern(&path)
            .unwrap_or_else(|_| path.trim_end_matches('/').to_string());
        let p = normalized.into_bytes();
        if p.is_empty() || p == b"/" {
            return;
        }
        // Skip a region a deny already covers: it adds a rule, not a restriction.
        let covered = denies
            .iter()
            .any(|d| p == *d || (p.len() > d.len() && p.starts_with(d) && p[d.len()] == b'/'));
        if !covered {
            denies.retain(|d| !(d.len() > p.len() && d.starts_with(&p) && d[p.len()] == b'/'));
            denies.push(p);
        }
    };
    for p in [
        r.project_root().to_string(),
        r.home().to_string(),
        "/home".to_string(),
        "/root".to_string(),
    ] {
        push_deny(p, &mut denies);
    }
    for (raw, mode) in PROTECTED_DEFAULTS {
        if mode.is_deny() {
            push_deny(resolve_tokens(raw, r), &mut denies);
        }
    }

    let mut fs = vec![FsPrimitive::Prefix {
        path: worker_exe.as_os_str().as_encoded_bytes().to_vec(),
        subtree: false,
        mode: AccessMode::READ,
    }];
    fs.extend(denies.into_iter().map(|path| FsPrimitive::Prefix {
        path,
        subtree: true,
        mode: AccessMode::DENY,
    }));
    fs
}

impl FsPrimitive {
    /// A read grant for exactly `path` (and anything beneath it). Used for the one file a scope must
    /// be able to read even when the policy denies its parent — the session CA bundle (019 US4).
    pub fn read_grant(path: &std::path::Path) -> FsPrimitive {
        FsPrimitive::Prefix {
            path: path.as_os_str().as_encoded_bytes().to_vec(),
            subtree: false,
            mode: AccessMode::READ,
        }
    }
}

/// Replace a tool policy's network with exactly `127.0.0.1:<port>` — the session proxy (019,
/// research R4). With `[policy.http]` present this is the tool scope's **only** network rule, so
/// `FLAG_NET_ENFORCED` is always set and a child that ignores `HTTP_PROXY` reaches nothing.
pub fn with_proxy_loopback(mut tool: CompiledPolicy, port: u16) -> CompiledPolicy {
    tool.net = vec![CompiledNet {
        addr: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
    }];
    tool.proxy_loopback_required = false;
    tool
}

/// Let a tool scope exec the harness's own binary, so the in-scope workers behind the built-in
/// file and search tools (`bee file-worker`, `bee search-worker`, …) run under any exec allowlist.
/// Reading and writing what the filesystem rules grant is table stakes for a tool scope; it should
/// not also need an exec rule naming the harness.
///
/// This adds no file or network authority: the worker runs in the same scope, with the same
/// privilege drop, so the LSM mediates every open and connect exactly as for any other child. With
/// no exec allowlist the policy is returned unchanged — exec is unenforced there, and adding a rule
/// would turn enforcement on and deny everything else.
///
/// `harness_exe` is the resolved, canonical path of that binary, as for [`Policy::compile_http`].
pub fn with_harness_exec(
    mut tool: CompiledPolicy,
    harness_exe: &std::path::Path,
) -> CompiledPolicy {
    let path = harness_exe.as_os_str().as_encoded_bytes();
    if !tool.exec.is_empty() && !tool.exec.iter().any(|e| e.path == path) {
        tool.exec.push(CompiledExec::by_path(path.to_vec()));
    }
    tool
}

/// Output of [`Policy::compile_siem`]: the validated telemetry query capability enforced before
/// any request reaches a backend (MOON-359).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompiledSiem {
    pub backends: Vec<String>,
    pub sources: Vec<String>,
    pub max_window_secs: u64,
    pub max_rows: u32,
    pub scan_bytes: u64,
}

impl CompiledSiem {
    /// Enforce `[policy.siem]` on `query` before it reaches any backend.
    ///
    /// Checks allowed backends, allowed sources, window ceiling, row cap, and remaining session
    /// scan budget. Any violation fails closed with [`crate::siem::TelemetryError::CouldNotRun`]
    /// (`PolicyRefused`).
    pub fn check_query(
        &self,
        query: &crate::siem::TypedQuery,
        scanned_bytes_so_far: u64,
    ) -> Result<(), crate::siem::TelemetryError> {
        if !self.backends.iter().any(|b| b == &query.backend) {
            return Err(crate::siem::TelemetryError::policy_refused(
                "backends",
                format!(
                    "backend '{}' is not in [policy.siem].backends ({})",
                    query.backend,
                    self.backends.join(", ")
                ),
            ));
        }
        if !self.sources.iter().any(|s| s == &query.source) {
            return Err(crate::siem::TelemetryError::policy_refused(
                "sources",
                format!(
                    "source '{}' is not in [policy.siem].sources ({})",
                    query.source,
                    self.sources.join(", ")
                ),
            ));
        }
        let duration_secs = query.window.duration_secs()?;
        if duration_secs > self.max_window_secs {
            return Err(crate::siem::TelemetryError::policy_refused(
                "max_window",
                format!(
                    "requested window {duration_secs}s exceeds [policy.siem].max_window ({}s)",
                    self.max_window_secs
                ),
            ));
        }
        if query.limit == 0 || query.limit > self.max_rows {
            return Err(crate::siem::TelemetryError::policy_refused(
                "max_rows",
                format!(
                    "requested limit {} is outside 1..={} ([policy.siem].max_rows)",
                    query.limit, self.max_rows
                ),
            ));
        }
        if scanned_bytes_so_far >= self.scan_bytes {
            return Err(crate::siem::TelemetryError::policy_refused(
                "scan_bytes",
                format!(
                    "session scan budget exhausted ({scanned_bytes_so_far} >= {} bytes)",
                    self.scan_bytes
                ),
            ));
        }
        Ok(())
    }
}

/// Output of [`Policy::compile_http`]: what the kernel installs for the proxy, and what the proxy
/// worker enforces in user space.
#[derive(Debug, Clone)]
pub struct CompiledHttp {
    /// Network = resolved `targets ∪ egress`; filesystem per `proxy_scope_fs`; exec = the worker.
    pub proxy_scope: CompiledPolicy,
    pub http_scope: HttpScope,
}

/// The scope the proxy worker enforces: host names, roles, inspection and limits.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HttpScope {
    pub targets: Vec<ScopeEntry>,
    pub egress: Vec<ScopeEntry>,
    pub inspect: Vec<crate::pattern::HostPattern>,
    pub insecure_upstream: Vec<crate::pattern::HostPattern>,
    /// Request methods the proxy forwards to a target; any other is `refused_method`. Always the
    /// resolved list (the default filled in), so the worker never decides what "absent" means.
    #[serde(default = "crate::policy::default_http_methods")]
    pub methods: Vec<crate::policy::HttpMethod>,
    pub limits: crate::policy::HttpLimits,
}

impl HttpScope {
    /// Whether the proxy forwards a request with this method. Exact, case-sensitive match.
    pub fn allows_method(&self, method: &str) -> bool {
        self.methods.iter().any(|m| m.as_str() == method)
    }
}

/// One scope host, its compiled addresses, and the layers that enforce it (FR-011).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScopeEntry {
    pub host: String,
    pub port: u16,
    /// The addresses the kernel permits for this entry, resolved at compile time.
    pub resolved: Vec<IpAddr>,
    pub role: Role,
    /// One `Kernel` rule per resolved address, plus the `Proxy` host-name check.
    pub enforced_by: Vec<EnforcedBy>,
}

/// What a scope host may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Testable: model-originated requests and inspection allowed.
    Target,
    /// Reachable as a tunnel only; refused by model-originated tools.
    Egress,
}

/// The layer that enforces a scope rule — shown with every rule so a user-space check is never
/// presented as a kernel guarantee (Constitution III).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "layer", rename_all = "snake_case")]
pub enum EnforcedBy {
    /// The kernel permits the proxy scope to connect to this address and port.
    Kernel { addr: IpAddr, port: u16 },
    /// The proxy checks the host name (and CONNECT host = SNI, and the role).
    Proxy { host: String },
}

/// FR-008: within any writable root, protect VCS/config/credential dirs unless explicitly overridden.
///
/// Held in **authoring tokens**, not resolved paths, because two callers need it: [`Policy::compile`]
/// resolves and injects it, and [`crate::attenuation`] resolves it with the same [`Resolver`] before
/// comparing it with a child's rules. One table, one truth.
/// The known harness credential stores (026 research R10): one harness must not read another's
/// sign-in. Denied to a harness subagent unless both its agent and its parent name the store
/// ([`Policy::derive_harness`]). Not part of [`PROTECTED_DEFAULTS`]: bee's own sessions — and its
/// skill roots under `~/.claude/skills` — are unchanged.
pub const HARNESS_STORES: &[&str] = &[
    "~/.claude",
    "~/.claude.json",
    "~/.codex",
    "~/.local/share/opencode",
    "~/.config/opencode",
];

pub const PROTECTED_DEFAULTS: &[(&str, AccessMode)] = &[
    (":project_root/.git", AccessMode::READ),
    (":project_root/.bee", AccessMode::DENY),
    ("~/.ssh", AccessMode::DENY),
    ("~/.aws", AccessMode::DENY),
];

fn validate_limits(limits: &ResourceLimits) -> Result<(), CompileError> {
    if limits.pids_max == Some(0) {
        return Err(CompileError::InvalidLimit(
            "pids_max".into(),
            "must be greater than zero".into(),
        ));
    }
    if limits.memory_max == Some(0) {
        return Err(CompileError::InvalidLimit(
            "memory_max".into(),
            "must be greater than zero".into(),
        ));
    }
    if let Some(cpu) = limits.cpu_max {
        if cpu.quota_us < 1000 || cpu.period_us < 1000 {
            return Err(CompileError::InvalidLimit(
                "cpu_max".into(),
                format!(
                    "quota_us ({}) and period_us ({}) must each be >= 1000 microseconds",
                    cpu.quota_us, cpu.period_us
                ),
            ));
        }
    }
    Ok(())
}

fn same_fs_target(a: &FsPrimitive, b: &FsPrimitive) -> bool {
    match (a, b) {
        (
            FsPrimitive::Prefix {
                path: pa,
                subtree: sa,
                ..
            },
            FsPrimitive::Prefix {
                path: pb,
                subtree: sb,
                ..
            },
        ) => pa == pb && sa == sb,
        (FsPrimitive::Postfix { suffix: sa, .. }, FsPrimitive::Postfix { suffix: sb, .. }) => {
            sa == sb
        }
        (FsPrimitive::Segment { name: na, .. }, FsPrimitive::Segment { name: nb, .. }) => na == nb,
        (
            FsPrimitive::BoundedStar { pattern: pa, .. },
            FsPrimitive::BoundedStar { pattern: pb, .. },
        ) => pa == pb,
        _ => false,
    }
}

fn prim_mode(prim: &FsPrimitive) -> AccessMode {
    match prim {
        FsPrimitive::Prefix { mode, .. }
        | FsPrimitive::Postfix { mode, .. }
        | FsPrimitive::Segment { mode, .. }
        | FsPrimitive::BoundedStar { mode, .. } => *mode,
    }
}

fn strictest_mode(a: AccessMode, b: AccessMode) -> AccessMode {
    if a.is_deny() || b.is_deny() {
        AccessMode::DENY
    } else if !a.contains(AccessMode::WRITE) || !b.contains(AccessMode::WRITE) {
        AccessMode::READ
    } else {
        AccessMode::WRITE.union(AccessMode::READ)
    }
}

fn narrow_primitive_mode(prim: &mut FsPrimitive, incoming: AccessMode) {
    let slot = match prim {
        FsPrimitive::Prefix { mode, .. }
        | FsPrimitive::Postfix { mode, .. }
        | FsPrimitive::Segment { mode, .. }
        | FsPrimitive::BoundedStar { mode, .. } => mode,
    };
    *slot = strictest_mode(*slot, incoming);
}

/// Lexically normalize a filesystem prefix rule anchored at `/`, `:project_root`, or `~`.
///
/// Collapses repeated `/` separators, eliminates `.` components, and strips trailing `/` (while
/// preserving root `"/"`). Fails closed on relative paths, `..` traversal components, and embedded
/// NUL bytes so equivalent spellings (e.g. `:project_root/./.bee`, `:project_root//.bee`,
/// `:project_root/.bee/`) always compare equal during attenuation and backend compilation.
pub fn normalize_prefix_pattern(raw: &str) -> Result<String, CompileError> {
    if raw.contains('\0') {
        return Err(CompileError::RelativePath(raw.to_string()));
    }
    let (anchor, rest) = if let Some(rest) = raw.strip_prefix(":project_root") {
        if rest.is_empty() || rest.starts_with('/') {
            (":project_root", rest)
        } else {
            return Err(CompileError::RelativePath(raw.to_string()));
        }
    } else if let Some(rest) = raw.strip_prefix('~') {
        if rest.is_empty() || rest.starts_with('/') {
            ("~", rest)
        } else {
            return Err(CompileError::RelativePath(raw.to_string()));
        }
    } else if let Some(rest) = raw.strip_prefix('/') {
        ("/", rest)
    } else {
        return Err(CompileError::RelativePath(raw.to_string()));
    };

    let mut segs: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CompileError::RelativePath(raw.to_string()));
        }
        segs.push(seg);
    }

    if anchor == "/" {
        if segs.is_empty() {
            Ok("/".to_string())
        } else {
            let mut out = String::with_capacity(raw.len());
            for seg in segs {
                out.push('/');
                out.push_str(seg);
            }
            Ok(out)
        }
    } else if segs.is_empty() {
        Ok(anchor.to_string())
    } else {
        let mut out = String::with_capacity(raw.len());
        out.push_str(anchor);
        for seg in segs {
            out.push('/');
            out.push_str(seg);
        }
        Ok(out)
    }
}

/// Resolve `:project_root` and a leading `~` to absolute paths. Other characters pass through.
pub fn resolve_tokens(raw: &str, r: &dyn Resolver) -> String {
    if let Some(rest) = raw.strip_prefix(":project_root") {
        if rest.is_empty() || rest.starts_with('/') {
            return format!("{}{}", r.project_root(), rest);
        }
    }
    if let Some(rest) = raw.strip_prefix('~') {
        if rest.is_empty() || rest.starts_with('/') {
            return format!("{}{}", r.home(), rest);
        }
    }
    raw.to_string()
}

/// Lower a post-token-resolution pattern and guarantee every resulting `Prefix` path is absolute
/// (starts with `/`), lexically normalized, and free of `..` traversal components.
fn lower_resolved_pattern(resolved: &str, mode: AccessMode) -> Result<FsPrimitive, CompileError> {
    let prim = lower_pattern(resolved, mode)?;
    if let FsPrimitive::Prefix { ref path, .. } = prim {
        if !path.starts_with(b"/") {
            return Err(CompileError::RelativePath(resolved.to_string()));
        }
    }
    Ok(prim)
}

/// Classify a pattern into a verifier-safe primitive, or fail closed.
///
/// Lowering rules (research R6):
/// * no `*` → Prefix{subtree} (covers exact and subtree; must start with `/`, `:project_root`,
///   or `~`, be lexically normalized of `.`/`//`/trailing `/`, and contain no `..` component)
/// * `**/<name>` (name no `/`,`*`) → Segment(name)
/// * `*<suffix>` (suffix no `/`,`*`) → Postfix(suffix) (e.g. `*.log`)
/// * single segment with `*` (no `/`) → BoundedStar
/// * anything else (mid-path `**`, dir-anchored glob) → UnsupportedGlob
pub fn lower_pattern(resolved: &str, mode: AccessMode) -> Result<FsPrimitive, CompileError> {
    if !resolved.contains('*') {
        let normalized = normalize_prefix_pattern(resolved)?;
        return Ok(FsPrimitive::Prefix {
            path: normalized.into_bytes(),
            subtree: true,
            mode,
        });
    }

    if resolved.contains('\0') {
        return Err(CompileError::UnsupportedGlob(
            resolved.to_string(),
            "glob pattern must not contain NUL bytes".into(),
        ));
    }

    let b = resolved.as_bytes();

    // `**/<name>`
    if let Some(name) = resolved.strip_prefix("**/") {
        if !name.is_empty() && !name.contains('/') && !name.contains('*') {
            return Ok(FsPrimitive::Segment {
                name: name.as_bytes().to_vec(),
                mode,
            });
        }
    }

    // `*<suffix>` — leading star, single segment, no further star.
    if let Some(suffix) = resolved.strip_prefix('*') {
        if !suffix.is_empty() && !suffix.contains('/') && !suffix.contains('*') {
            return Ok(FsPrimitive::Postfix {
                suffix: suffix.as_bytes().to_vec(),
                mode,
            });
        }
    }

    // Single-segment glob (no `/`), any number of `*`.
    if !resolved.contains('/') {
        return Ok(FsPrimitive::BoundedStar {
            pattern: b.to_vec(),
            mode,
        });
    }

    Err(CompileError::UnsupportedGlob(
        resolved.to_string(),
        "dir-anchored or mid-path '**' globs are not verifier-safe; use a bare '*.ext'/'**/name' \
         pattern or a subtree rule"
            .into(),
    ))
}

/// Split `host:port`, handling bracketed IPv6 (`[::1]:443`).
fn split_host_port(entry: &str) -> Result<(&str, u16), CompileError> {
    let (host, port) = entry
        .rsplit_once(':')
        .ok_or_else(|| CompileError::BadNetRule(entry.to_string(), "expected host:port".into()))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port
        .parse()
        .map_err(|_| CompileError::BadNetRule(entry.to_string(), "invalid port".into()))?;
    if host.is_empty() {
        return Err(CompileError::BadNetRule(
            entry.to_string(),
            "empty host".into(),
        ));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> AccessMode {
        AccessMode::READ
    }

    #[test]
    fn lower_plain_path_is_subtree() {
        let p = lower_pattern("/home/u/project", m()).unwrap();
        assert_eq!(
            p,
            FsPrimitive::Prefix {
                path: b"/home/u/project".to_vec(),
                subtree: true,
                mode: m()
            }
        );
    }

    #[test]
    fn lower_postfix() {
        assert_eq!(
            lower_pattern("*.log", m()).unwrap(),
            FsPrimitive::Postfix {
                suffix: b".log".to_vec(),
                mode: m()
            }
        );
    }

    #[test]
    fn lower_segment() {
        assert_eq!(
            lower_pattern("**/target", m()).unwrap(),
            FsPrimitive::Segment {
                name: b"target".to_vec(),
                mode: m()
            }
        );
    }

    #[test]
    fn lower_bounded_star() {
        assert_eq!(
            lower_pattern("foo*bar", m()).unwrap(),
            FsPrimitive::BoundedStar {
                pattern: b"foo*bar".to_vec(),
                mode: m()
            }
        );
    }

    #[test]
    fn lower_irreducible_is_error() {
        // mid-path glob
        assert!(matches!(
            lower_pattern("/var/*/secret", m()),
            Err(CompileError::UnsupportedGlob(..))
        ));
        // dir-anchored postfix
        assert!(matches!(
            lower_pattern("/proj/*.log", m()),
            Err(CompileError::UnsupportedGlob(..))
        ));
        // bare mid-path **
        assert!(matches!(
            lower_pattern("/var/**/x", m()),
            Err(CompileError::UnsupportedGlob(..))
        ));
    }

    #[test]
    fn host_port_split() {
        assert_eq!(
            split_host_port("crates.io:443").unwrap(),
            ("crates.io", 443)
        );
        assert_eq!(split_host_port("[::1]:8080").unwrap(), ("::1", 8080));
        assert!(split_host_port("noport").is_err());
        assert!(split_host_port("host:notaport").is_err());
    }
}

#[cfg(test)]
mod harness_exec_tests {
    use super::*;

    fn exec(path: &str) -> CompiledExec {
        CompiledExec::by_path(path.as_bytes().to_vec())
    }

    #[test]
    fn an_exec_allowlist_gains_the_harness_once() {
        let tool = CompiledPolicy {
            exec: vec![exec("/usr/bin/cargo")],
            ..Default::default()
        };
        let bee = std::path::Path::new("/opt/bee/bee");
        let once = with_harness_exec(tool, bee);
        assert_eq!(once.exec, [exec("/usr/bin/cargo"), exec("/opt/bee/bee")]);
        assert_eq!(with_harness_exec(once.clone(), bee).exec, once.exec);
    }

    #[test]
    fn no_allowlist_stays_unenforced() {
        let tool = with_harness_exec(
            CompiledPolicy::default(),
            std::path::Path::new("/opt/bee/bee"),
        );
        assert!(
            tool.exec.is_empty(),
            "a rule here would turn exec enforcement on"
        );
    }

    #[test]
    fn compile_wire_worker_scope_pins_binary_and_denies_writes_and_ip_egress() {
        use crate::policy::{Policy, WirePolicy};
        struct FakeResolver;
        impl Resolver for FakeResolver {
            fn project_root(&self) -> &str {
                "/work/proj"
            }
            fn home(&self) -> &str {
                "/home/alice"
            }
            fn resolve_host(&self, _: &str) -> Result<Vec<std::net::IpAddr>, CompileError> {
                Ok(Vec::new())
            }
            fn resolve_exec(&self, name: &str) -> Result<std::path::PathBuf, CompileError> {
                Ok(std::path::PathBuf::from(name))
            }
            fn resolve_exec_identity(
                &self,
                _: &std::path::Path,
            ) -> Result<ExecIdentity, CompileError> {
                Ok(ExecIdentity { dev: 0, ino: 0 })
            }
        }
        let mut p = Policy::from_toml("[policy]\nname = \"w\"\nmode = \"enforce\"\n").unwrap();
        let exe = std::path::Path::new("/work/proj/target/release/bee");
        assert!(p
            .compile_wire_worker_scope(&FakeResolver, exe)
            .unwrap()
            .is_none());

        p.wire = Some(WirePolicy {
            labs: vec!["netns-basic".into()],
            pps: 1000,
            max_frames_per_run: 100,
            dos_probes: false,
            host_kernel_strategies: false,
        });
        let compiled = p
            .compile_wire_worker_scope(&FakeResolver, exe)
            .unwrap()
            .expect("active [policy.wire] compiles worker scope");
        assert!(compiled.fs_write_default_deny);
        assert!(compiled.net.is_empty());
        assert_eq!(compiled.exec.len(), 1);
        assert_eq!(compiled.exec[0].path, exe.as_os_str().as_encoded_bytes());
        assert!(matches!(
            compiled.fs.first(),
            Some(FsPrimitive::Prefix {
                path,
                subtree: false,
                mode,
            }) if path == exe.as_os_str().as_encoded_bytes() && *mode == AccessMode::READ
        ));
    }
}
