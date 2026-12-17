//! Attenuation: prove a derived policy is a subset of its parent (FR-005, SC-002).
//!
//! The validator is **sound and conservative** (constitution Principle II): when subset containment
//! cannot be proven it rejects (fail-closed), even at the cost of rejecting some children that would
//! in fact be safe. Reasoning is at the authoring level over raw pattern strings — parent and child
//! share the same token vocabulary (`:project_root`, `~`), so string-level subtree reasoning is
//! valid without resolving to the host environment.
//!
//! # Silence inherits, it does not reset
//!
//! Checking the child's *stated* rules against the parent is only half of subset containment. The
//! other half is what the child leaves out. An authoring policy says nothing about a dimension it
//! omits, and every layer below reads "no rules" as "nothing to enforce": an empty
//! `[policy.network]` clears `FLAG_NET_ENFORCED`, an empty `[policy.exec]` installs no `EXEC_ALLOW`
//! entry, and no write rule anywhere leaves `FLAG_FS_WRITE_DEFAULT_DENY` unset. That reading is
//! deliberate for a **root** policy — an operator who writes no network rules is not asking for an
//! egress firewall — but for a *derived* policy it inverts the whole point: the shortest possible
//! child would silently out-rank the parent that bounds it.
//!
//! So [`Policy::derive`] does not hand back the request as written. It returns the **effective**
//! child policy, under one rule applied uniformly:
//!
//! > A dimension the child does not mention is inherited from the parent, and a restriction the
//! > parent placed inside a region the child re-grants is re-added if the child dropped it.
//!
//! Inheriting (rather than rejecting, or defaulting to deny-all) is what keeps the rule usable: a
//! subagent policy that narrows only the filesystem should not have to restate the parent's exec
//! and network lists to avoid being handed either nothing or everything. The result is always ⊆ the
//! parent, because every inherited rule *is* a parent rule.
//!
//! The same reasoning covers two smaller leaks: an inode pin (`!bin`) is part of a parent's
//! restriction, so a child naming the same executable unpinned inherits the pin; and the FR-008
//! protected defaults ([`crate::compiler::PROTECTED_DEFAULTS`]) are injected during *compilation*,
//! after this check runs, so a child grant reaching into `~/.ssh` or `.git` is refused here unless
//! the parent named that region explicitly. Overriding a protected default is the author's
//! prerogative; it is not inherited by an untrusted child.

use std::collections::BTreeMap;

use crate::compiler::{lower_pattern, normalize_prefix_pattern, FsPrimitive, PROTECTED_DEFAULTS};
use crate::error::AttenuationError;
use crate::policy::{Access, Policy};
use bee_common::AccessMode;

/// A pattern's region for containment reasoning.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Region {
    /// A concrete path (exact/subtree).
    Prefix(Vec<u8>),
    /// A glob, identified by a canonical (kind, bytes) key. Two globs are "the same region" iff equal.
    Glob(u8, Vec<u8>),
}

fn region_of(raw: &str) -> Option<Region> {
    match lower_pattern(raw, AccessMode::READ).ok()? {
        FsPrimitive::Prefix { path, .. } => Some(Region::Prefix(path)),
        FsPrimitive::Postfix { suffix, .. } => Some(Region::Glob(0, suffix)),
        FsPrimitive::Segment { name, .. } => Some(Region::Glob(1, name)),
        FsPrimitive::BoundedStar { pattern, .. } => Some(Region::Glob(2, pattern)),
    }
}

/// Most restrictive of two access levels (`Deny < Read < Write`).
fn strictest_access(a: Access, b: Access) -> Access {
    match (a, b) {
        (Access::Deny, _) | (_, Access::Deny) => Access::Deny,
        (Access::Read, _) | (_, Access::Read) => Access::Read,
        (Access::Write, Access::Write) => Access::Write,
    }
}

/// Canonical filesystem map key: normalizes non-glob prefixes so equivalent spellings
/// (`:project_root/.bee`, `:project_root/./.bee`, `:project_root//.bee/`) share one key.
fn canonical_fs_key(raw: &str) -> String {
    if raw.contains('*') {
        return raw.to_string();
    }
    normalize_prefix_pattern(raw).unwrap_or_else(|_| raw.to_string())
}

/// True iff `fs` explicitly names the canonical prefix `target` and its effective access (folding
/// any duplicate aliases conservatively) is not `Deny`.
fn fs_explicitly_grants_prefix(fs: &BTreeMap<String, Access>, target: &[u8]) -> bool {
    let mut eff: Option<Access> = None;
    for (raw, &access) in fs {
        if matches!(region_of(raw), Some(Region::Prefix(p)) if p.as_slice() == target) {
            eff = Some(match eff {
                Some(prev) => strictest_access(prev, access),
                None => access,
            });
        }
    }
    eff.is_some_and(|a| a != Access::Deny)
}

/// True if canonical prefix `outer` contains `inner` (inner == outer, or inner lies beneath outer).
fn prefix_contains(outer: &[u8], inner: &[u8]) -> bool {
    if inner == outer {
        return true;
    }
    if outer == b"/" {
        return inner.starts_with(b"/");
    }
    inner.len() > outer.len() && inner.starts_with(outer) && inner[outer.len()] == b'/'
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Anchor {
    Root,
    Home,
    ProjectRoot,
}

/// Split a lexically normalized prefix into its anchor and remaining suffix (`b""` or starting with
/// `b'/'`).
fn split_anchor(path: &[u8]) -> Option<(Anchor, &[u8])> {
    if let Some(rest) = path.strip_prefix(b":project_root") {
        if rest.is_empty() || rest.starts_with(b"/") {
            return Some((Anchor::ProjectRoot, rest));
        }
    }
    if let Some(rest) = path.strip_prefix(b"~") {
        if rest.is_empty() || rest.starts_with(b"/") {
            return Some((Anchor::Home, rest));
        }
    }
    if path == b"/" {
        return Some((Anchor::Root, b""));
    }
    if path.starts_with(b"/") {
        return Some((Anchor::Root, path));
    }
    None
}

/// True iff `haystack` (starting with `/`) contains `needle` (non-empty, starting with `/`,
/// no trailing `/`) at path-component boundaries — i.e. `haystack` ends with `needle` or has
/// `needle` immediately followed by `/`.
fn contains_path_segment_sequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    if haystack.ends_with(needle) {
        return true;
    }
    let max_start = haystack.len() - needle.len();
    for i in 0..max_start {
        if &haystack[i..i + needle.len()] == needle && haystack[i + needle.len()] == b'/' {
            return true;
        }
    }
    false
}

/// True iff any non-empty trailing component sequence of `outer_suffix` (starting at a `/`) is a
/// path prefix of `inner_suffix`. Catches straddling cross-token overlaps such as
/// `outer = "~/.local/share/opencode"` vs `inner = ":project_root/opencode/auth"`.
fn suffix_prefix_segment_overlap(outer_suffix: &[u8], inner_suffix: &[u8]) -> bool {
    if outer_suffix.is_empty() || inner_suffix.is_empty() {
        return false;
    }
    for (idx, &b) in outer_suffix.iter().enumerate() {
        if b == b'/' {
            let tail = &outer_suffix[idx..];
            if prefix_contains(tail, inner_suffix) {
                return true;
            }
        }
    }
    false
}

/// True iff `inner` equals or lies beneath `outer` directly (same anchor) OR could equal or lie
/// beneath `outer` under some host resolution of `~` / `:project_root` (cross-anchor aliasing).
///
/// Fails closed when `outer` is a token-anchored restriction (`PROTECTED_DEFAULTS`,
/// `HARNESS_STORES`, or a parent token-anchored denial/read-only rule) and `inner` is an absolute
/// or differently-anchored child grant whose resolved path could otherwise equal or outrank `outer`
/// at compile/load time.
fn may_alias_inside(outer: &[u8], inner: &[u8]) -> bool {
    if prefix_contains(outer, inner) {
        return true;
    }
    let (Some((outer_anchor, outer_suffix)), Some((inner_anchor, inner_suffix))) =
        (split_anchor(outer), split_anchor(inner))
    else {
        return false;
    };
    if outer_anchor == inner_anchor {
        return false;
    }
    match (outer_anchor, inner_anchor) {
        (Anchor::Home | Anchor::ProjectRoot, Anchor::Root) => {
            if outer_suffix.is_empty() {
                inner != b"/"
            } else {
                contains_path_segment_sequence(inner, outer_suffix)
            }
        }
        (Anchor::Home, Anchor::ProjectRoot) | (Anchor::ProjectRoot, Anchor::Home) => {
            if outer_suffix.is_empty() {
                !inner_suffix.is_empty()
            } else if inner_suffix.is_empty() {
                false
            } else {
                contains_path_segment_sequence(inner_suffix, outer_suffix)
                    || suffix_prefix_segment_overlap(outer_suffix, inner_suffix)
            }
        }
        (Anchor::Root, Anchor::Home | Anchor::ProjectRoot) => false,
        _ => false,
    }
}

/// Normalize a `callback_base_url` for containment checks: lowercase scheme and authority (RFC 3986
/// case-insensitive), preserve path case, and strip trailing `/`.
fn normalize_callback_url_for_prefix(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let Some(scheme_end) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let rest_start = scheme_end + 3;
    let authority_end = trimmed[rest_start..]
        .find('/')
        .map(|i| rest_start + i)
        .unwrap_or(trimmed.len());
    let mut out = String::with_capacity(trimmed.len());
    out.push_str(&trimmed[..authority_end].to_ascii_lowercase());
    out.push_str(&trimmed[authority_end..]);
    out
}

impl Policy {
    /// Derive a validated child policy that is provably ⊆ `self`. Returns the **effective** child —
    /// the request plus every parent restriction it left out (see the module docs) — or the first
    /// [`AttenuationError`] found.
    pub fn derive(&self, request: Policy) -> Result<Policy, AttenuationError> {
        // Mode may only stay the same or become stricter (parent Enforce ⇒ child Enforce).
        if request.mode.strictness() < self.mode.strictness() {
            return Err(AttenuationError::new(
                "mode",
                "child mode is looser than parent (parent enforces; child must enforce)",
            ));
        }

        self.check_filesystem(&request.filesystem)?;
        self.check_exec(&request)?;
        self.check_network(&request)?;
        self.check_http(&request)?;
        self.check_siem(&request)?;
        self.check_honeytoken(&request)?;
        self.check_limits(&request)?;
        // Exfiltration: monotonic via `inherit_restrictions` (a child inherits the parent's
        // enabled flag and every sensitive path; it may only add paths or enable detection).

        Ok(self.inherit_restrictions(request))
    }

    /// Derive a **harness** subagent's policy (026 research R8, R10): `request` is the agent's
    /// requested policy, whose `network.allow` lists its model provider's hosts *by name*.
    ///
    /// Those names are checked against what the parent holds by exact name — its `network.allow`, or
    /// when it intercepts its `[policy.http]` targets and egress — and become the egress of the
    /// harness's own proxy. They never become kernel address rules: the harness's kernel network is
    /// its proxy's loopback port alone. When the parent intercepts, the harness's proxy also gets the
    /// parent's targets (so its tests are recorded too), inspect and limits.
    ///
    /// Each harness credential store in `stores` is denied, unless the agent *and* the parent both
    /// name it explicitly: one harness must not read another's sign-in. The caller passes the
    /// [`HARNESS_STORES`](crate::compiler::HARNESS_STORES) present on this machine: unmatched reads
    /// are allowed, so every deny is a kernel rule, and the eBPF backend holds few of them. A store
    /// created after the scope is built is not denied.
    ///
    /// Everything else is [`derive`](Self::derive): the result is ⊆ `self`.
    pub fn derive_harness(
        &self,
        mut request: Policy,
        stores: &[&str],
    ) -> Result<Policy, AttenuationError> {
        let parent_http = self.http.as_ref().filter(|h| h.is_active());
        let provider = std::mem::take(&mut request.network.allow);
        let mut egress = Vec::with_capacity(provider.len());
        for entry in &provider {
            let hp = crate::policy::HostPort::try_from(entry.clone())
                .map_err(|e| AttenuationError::new(format!("network:{entry}"), e))?;
            let held = match parent_http {
                Some(h) => h.targets.contains(&hp) || h.egress.contains(&hp),
                None => self.network.allow.iter().any(|p| p == entry),
            };
            if !held {
                return Err(AttenuationError::new(
                    format!("network:{entry}"),
                    if parent_http.is_some() {
                        "provider host not in parent's [policy.http] targets or egress (by name)"
                    } else {
                        "provider host not in parent's network allowlist (by name)"
                    },
                ));
            }
            if !egress.contains(&hp) {
                egress.push(hp);
            }
        }
        if parent_http.is_none() && !self.network.allow.is_empty() && egress.is_empty() {
            return Err(AttenuationError::new(
                "network",
                "harness must declare at least one provider host when parent enforces [policy.network]",
            ));
        }
        let requested_fs = request.filesystem.clone();
        let mut child = self.derive(request)?;

        // Its kernel network is the proxy port alone; every name it reaches is in its proxy's scope.
        child.network.allow.clear();
        let mut http = if let Some(parent_h) = parent_http {
            // Preserve any validated narrowing the child requested in `[policy.http]` (targets,
            // methods, inspect, insecure_upstream, limits) rather than widening back to parent.
            child.http.take().unwrap_or_else(|| parent_h.clone())
        } else {
            let mut h = crate::policy::HttpPolicy::default();
            h.targets.clear();
            h
        };
        // The provider hosts, and nothing else the parent tunnels: a harness reaches what it
        // declared.
        http.egress = egress
            .into_iter()
            .filter(|hp| !http.targets.contains(hp))
            .collect();
        child.http = Some(http);

        for store in stores {
            let store_key = canonical_fs_key(store);
            let store_bytes = store_key.as_bytes();
            let jointly_named = fs_explicitly_grants_prefix(&requested_fs, store_bytes)
                && fs_explicitly_grants_prefix(&self.filesystem, store_bytes);
            if !jointly_named {
                // Remove any child rule targeting the store or a subpath beneath it — including
                // absolute or cross-token spellings (e.g. `/home/alice/.codex/auth.json` or
                // `:project_root/.codex/auth.json`) — so a more-specific entry can never override
                // the store-level denial downstream.
                child.filesystem.retain(|raw, _| {
                    !matches!(region_of(raw), Some(Region::Prefix(kp)) if may_alias_inside(store_bytes, &kp))
                });
                child.filesystem.insert(store_key, Access::Deny);
            }
        }
        Ok(child)
    }

    /// Close what the request left unsaid. Every rule added here is a parent rule, so the result is
    /// still ⊆ `self`; what changes is that the child can no longer *widen by omission*.
    fn inherit_restrictions(&self, mut child: Policy) -> Policy {
        child.defaults.deny_unmatched_writes |= self.denies_unmatched_writes();

        // Filesystem. A child that states no path rules inherits the parent's map wholesale: the
        // alternative — an empty rule set — is read downstream as "no filesystem enforcement",
        // which is the widening this exists to stop. A child that does state rules keeps them, but
        // re-acquires every parent read-only/deny restriction. Otherwise a region the child never
        // went near could become writable through the root's unmatched-path behavior.
        //
        // Prefix keys are canonicalized and duplicate aliases folded conservatively (strictest
        // access wins) so two spellings of the same path can never coexist and shadow each other.
        let mut effective_fs: BTreeMap<String, Access> = BTreeMap::new();
        let insert_strictest = |map: &mut BTreeMap<String, Access>, raw: &str, access: Access| {
            let key = canonical_fs_key(raw);
            map.entry(key)
                .and_modify(|existing| *existing = strictest_access(*existing, access))
                .or_insert(access);
        };
        if child.filesystem.is_empty() {
            for (raw, &access) in &self.filesystem {
                insert_strictest(&mut effective_fs, raw, access);
            }
        } else {
            for (raw, &access) in &child.filesystem {
                insert_strictest(&mut effective_fs, raw, access);
            }
            for (raw, &access) in &self.filesystem {
                if access != Access::Write {
                    insert_strictest(&mut effective_fs, raw, access);
                }
            }
        }
        child.filesystem = effective_fs;

        // Executables. An empty child list installs no allowlist at all, which the kernel reads as
        // unrestricted execution; inherit the parent's list instead. A child that names executables
        // keeps its (already validated ⊆) selection, but each entry re-acquires the parent's inode
        // pin — dropping the `!` is a widening, since a pinned rule survives a swapped binary.
        if child.exec.allow.is_empty() {
            child.exec.allow = self.exec.allow.clone();
            child.exec.allow_multicall = self.exec.allow_multicall;
        } else {
            for entry in &mut child.exec.allow {
                if entry.starts_with('!') {
                    continue;
                }
                if self.exec.allow.iter().any(|p| p == &format!("!{entry}")) {
                    entry.insert(0, '!');
                }
            }
        }

        // Network. An empty child list clears `FLAG_NET_ENFORCED` and permits every destination;
        // inherit the parent's allowlist instead.
        if child.network.allow.is_empty() {
            child.network.allow = self.network.allow.clone();
        }

        // Interception scope (019). A child that says nothing about `[policy.http]` is still bound
        // by the parent's: without it the child's tool scope would compile with no proxy loopback
        // rule and reach whatever its own network list says — or, empty, everything.
        if child.http.is_none() {
            child.http = self.http.clone();
        }
        // A child section that lists no methods means the default — but only as far as the parent
        // allows: a parent narrower than the default narrows the child too. Left absent when the
        // parent covers the whole default, so the common case serialises as written.
        if let (Some(parent), Some(http)) = (&self.http, child.http.as_mut()) {
            if http.methods.is_none() {
                let allowed = parent.methods();
                let defaults = crate::policy::default_http_methods();
                if !defaults.iter().all(|m| allowed.contains(m)) {
                    http.methods = Some(
                        defaults
                            .into_iter()
                            .filter(|m| allowed.contains(m))
                            .collect(),
                    );
                }
            }
        }

        // Resource limits (`[policy.limits]`): any limit omitted by the child inherits the parent's
        // cap so silence can never remove a cgroup resource bound.
        if child.limits.pids_max.is_none() {
            child.limits.pids_max = self.limits.pids_max;
        }
        if child.limits.memory_max.is_none() {
            child.limits.memory_max = self.limits.memory_max;
        }
        if child.limits.cpu_max.is_none() {
            child.limits.cpu_max = self.limits.cpu_max;
        }

        // Exfiltration (`[policy.exfiltration]`, f032): monotonic — a child inherits the parent's
        // enabled flag and every sensitive path so omitting the section can never silently disable
        // detection.
        child.exfiltration.enabled |= self.exfiltration.enabled;
        for path in &self.exfiltration.sensitive_paths {
            if !child.exfiltration.sensitive_paths.contains(path) {
                child.exfiltration.sensitive_paths.push(path.clone());
            }
        }

        // Telemetry (`[policy.siem]`, MOON-359): positive capability. A child that omits
        // `[policy.siem]` gets no telemetry access (strict narrowing). When both parent and child
        // declare `[policy.siem]`, any cap the child omitted inherits the parent's effective cap so
        // silence can never widen a limit back to a larger default.
        if let (Some(parent), Some(siem)) = (&self.siem, child.siem.as_mut()) {
            if siem.max_window.is_none() {
                siem.max_window = Some(parent.effective_max_window());
            }
            if siem.max_rows.is_none() {
                siem.max_rows = Some(parent.effective_max_rows());
            }
            if siem.scan_bytes.is_none() {
                siem.scan_bytes = Some(parent.effective_scan_bytes());
            }
        }

        // Deception / honeytokens (`[policy.honeytoken]`): positive capability. Omitting the block
        // in a child narrows to no honeytoken access. When both parent and child declare it,
        // omitted caps/kind allowlists inherit the parent's effective restrictions so silence can
        // never widen back to defaults.
        if let (Some(parent), Some(ht)) = (&self.honeytoken, child.honeytoken.as_mut()) {
            if ht.max_active.is_none() {
                ht.max_active = Some(parent.effective_max_active());
            }
            if ht.allowed_kinds.is_empty() && !parent.allowed_kinds.is_empty() {
                ht.allowed_kinds = parent.allowed_kinds.clone();
            }
        }

        child
    }

    /// `[policy.limits]` attenuation: `child.limits <= self.limits` (fail-closed).
    fn check_limits(&self, request: &Policy) -> Result<(), AttenuationError> {
        let (p, c) = (&self.limits, &request.limits);
        if c.pids_max == Some(0) {
            return Err(AttenuationError::new(
                "limits.pids_max",
                "pids_max must be greater than zero",
            ));
        }
        if let (Some(parent_pids), Some(child_pids)) = (p.pids_max, c.pids_max) {
            if child_pids > parent_pids {
                return Err(AttenuationError::new(
                    "limits.pids_max",
                    format!("child pids_max ({child_pids}) exceeds parent ({parent_pids})"),
                ));
            }
        }

        if c.memory_max == Some(0) {
            return Err(AttenuationError::new(
                "limits.memory_max",
                "memory_max must be greater than zero",
            ));
        }
        if let (Some(parent_mem), Some(child_mem)) = (p.memory_max, c.memory_max) {
            if child_mem > parent_mem {
                return Err(AttenuationError::new(
                    "limits.memory_max",
                    format!("child memory_max ({child_mem}) exceeds parent ({parent_mem})"),
                ));
            }
        }

        if let Some(child_cpu) = c.cpu_max {
            if child_cpu.quota_us < 1000 || child_cpu.period_us < 1000 {
                return Err(AttenuationError::new(
                    "limits.cpu_max",
                    "cpu_max quota_us and period_us must each be >= 1000",
                ));
            }
            if let Some(parent_cpu) = p.cpu_max {
                if parent_cpu.period_us == 0 {
                    return Err(AttenuationError::new(
                        "limits.cpu_max",
                        "parent cpu_max period_us must be non-zero",
                    ));
                }
                let lhs = (child_cpu.quota_us as u128) * (parent_cpu.period_us as u128);
                let rhs = (parent_cpu.quota_us as u128) * (child_cpu.period_us as u128);
                if lhs > rhs {
                    return Err(AttenuationError::new(
                        "limits.cpu_max",
                        format!("child cpu_max ({child_cpu}) exceeds parent ({parent_cpu})"),
                    ));
                }
            }
        }

        Ok(())
    }

    /// `[policy.http]` subset rules (data-model.md §Attenuation rules). An absent child section is
    /// not checked here — it inherits, in [`Policy::inherit_restrictions`].
    fn check_http(&self, request: &Policy) -> Result<(), AttenuationError> {
        let Some(child) = &request.http else {
            return Ok(());
        };
        let empty = crate::policy::HttpPolicy::default();
        let parent = self.http.as_ref().unwrap_or(&empty);

        // A section with no targets is inactive: the child's tool scope would compile with no proxy
        // loopback rule and fall back to its own network list — under an intercepting parent that
        // list is empty, which the kernel reads as "everything". Turning interception off is not a
        // narrowing, so it is refused rather than silently inherited.
        if parent.is_active() && !child.is_active() {
            return Err(AttenuationError::new(
                "http.targets",
                "an empty targets list would drop the parent's interception scope; \
                 name a subset of its targets or omit [policy.http] to inherit it",
            ));
        }

        for t in &child.targets {
            if !parent.targets.contains(t) {
                return Err(AttenuationError::new(
                    format!("http.targets:{t}"),
                    "target not in parent's [policy.http] targets",
                ));
            }
        }
        for e in &child.egress {
            if !parent.egress.contains(e) && !parent.targets.contains(e) {
                return Err(AttenuationError::new(
                    format!("http.egress:{e}"),
                    "egress host not in parent's [policy.http] targets or egress",
                ));
            }
        }
        for (field, child_pats, parent_pats) in [
            ("inspect", &child.inspect, &parent.inspect),
            (
                "insecure_upstream",
                &child.insecure_upstream,
                &parent.insecure_upstream,
            ),
        ] {
            for c in child_pats {
                // `Some(true)` from some parent pattern, or refuse. `None` (undecidable) is a refusal
                // exactly as `Some(false)` is: an unprovable subset is not a subset.
                if !parent_pats.iter().any(|p| p.covers(c) == Some(true)) {
                    return Err(AttenuationError::new(
                        format!("http.{field}:{c}"),
                        "pattern not provably covered by the parent's",
                    ));
                }
            }
        }
        // Methods (harness-factory 09): a child names a subset of what the parent allows — the
        // parent's default when it lists none. An absent child list is resolved in
        // `inherit_restrictions`, never read here as "anything".
        if let Some(methods) = &child.methods {
            let allowed = parent.methods();
            for m in methods {
                if !allowed.contains(m) {
                    return Err(AttenuationError::new(
                        format!("http.methods:{m}"),
                        "method not in parent's [policy.http] methods",
                    ));
                }
            }
        }
        let (c, p) = (&child.limits, &parent.limits);
        for (name, over) in [
            ("rps", c.rps > p.rps),
            ("concurrency", c.concurrency > p.concurrency),
            (
                "max_requests_per_run",
                c.max_requests_per_run > p.max_requests_per_run,
            ),
            ("max_body_bytes", c.max_body_bytes > p.max_body_bytes),
            ("store_cap_bytes", c.store_cap_bytes > p.store_cap_bytes),
            (
                "connect_timeout_s",
                c.connect_timeout_s > p.connect_timeout_s,
            ),
            (
                "response_timeout_s",
                c.response_timeout_s > p.response_timeout_s,
            ),
        ] {
            // A parent without `[policy.http]` has no limits to exceed, but it also has no targets,
            // so a child that reaches here with a target was already refused above.
            if over && self.http.is_some() {
                return Err(AttenuationError::new(
                    format!("http.limits.{name}"),
                    "limit exceeds the parent's",
                ));
            }
        }
        Ok(())
    }

    /// `[policy.siem]` subset rules (MOON-359).
    ///
    /// Telemetry access is an explicit positive capability: omitting `[policy.siem]` in a child
    /// narrows to no telemetry access. If a child declares `[policy.siem]`, the parent must also
    /// declare it and every requested backend, source, and numeric ceiling must be a subset of the
    /// parent's.
    fn check_siem(&self, request: &Policy) -> Result<(), AttenuationError> {
        let Some(child) = &request.siem else {
            return Ok(());
        };
        let Some(parent) = &self.siem else {
            return Err(AttenuationError::new(
                "siem",
                "parent holds no [policy.siem] telemetry capability",
            ));
        };
        if let Err(reason) = child.validate() {
            return Err(AttenuationError::new("siem", reason));
        }
        for backend in &child.backends {
            if !parent.backends.contains(backend) {
                return Err(AttenuationError::new(
                    format!("siem.backends:{backend}"),
                    "backend not in parent's [policy.siem] backends",
                ));
            }
        }
        for source in &child.sources {
            if !parent.sources.contains(source) {
                return Err(AttenuationError::new(
                    format!("siem.sources:{source}"),
                    "source not in parent's [policy.siem] sources",
                ));
            }
        }
        if let Some(w) = child.max_window {
            if w > parent.effective_max_window() {
                return Err(AttenuationError::new(
                    "siem.max_window",
                    format!(
                        "child max_window ({w}s) exceeds parent's ({}s)",
                        parent.effective_max_window()
                    ),
                ));
            }
        }
        if let Some(r) = child.max_rows {
            if r > parent.effective_max_rows() {
                return Err(AttenuationError::new(
                    "siem.max_rows",
                    format!(
                        "child max_rows ({r}) exceeds parent's ({})",
                        parent.effective_max_rows()
                    ),
                ));
            }
        }
        if let Some(b) = child.scan_bytes {
            if b > parent.effective_scan_bytes() {
                return Err(AttenuationError::new(
                    "siem.scan_bytes",
                    format!(
                        "child scan_bytes ({b}) exceeds parent's ({})",
                        parent.effective_scan_bytes()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// `[policy.honeytoken]` subset rules.
    ///
    /// Positive capability: omitting `[policy.honeytoken]` in a child narrows to no honeytoken
    /// capability. When a child declares `[policy.honeytoken]`, the parent must also declare it
    /// and every requested path, kind, callback URL, canary domain, listener permission, and
    /// active-token ceiling must be a subset of the parent's.
    fn check_honeytoken(&self, request: &Policy) -> Result<(), AttenuationError> {
        let Some(child) = &request.honeytoken else {
            return Ok(());
        };
        let Some(parent) = &self.honeytoken else {
            return Err(AttenuationError::new(
                "honeytoken",
                "parent holds no [policy.honeytoken] capability",
            ));
        };
        if let Err(reason) = child.validate() {
            return Err(AttenuationError::new("honeytoken", reason));
        }
        if child.allow_http_listener && !parent.allow_http_listener {
            return Err(AttenuationError::new(
                "honeytoken.allow_http_listener",
                "child requests allow_http_listener = true, which parent does not grant",
            ));
        }
        for path in &child.allowed_paths {
            if !parent.path_allowed(path, None) {
                return Err(AttenuationError::new(
                    format!("honeytoken.allowed_paths:{path}"),
                    "path is not covered by parent's [policy.honeytoken].allowed_paths",
                ));
            }
        }
        for &kind in &child.allowed_kinds {
            if !parent.kind_allowed(kind) {
                return Err(AttenuationError::new(
                    format!("honeytoken.allowed_kinds:{kind}"),
                    "kind not permitted by parent's [policy.honeytoken].allowed_kinds",
                ));
            }
        }
        if let Some(child_url) = &child.callback_base_url {
            let Some(parent_url) = &parent.callback_base_url else {
                return Err(AttenuationError::new(
                    "honeytoken.callback_base_url",
                    "parent declares no [policy.honeytoken].callback_base_url",
                ));
            };
            let p_norm = normalize_callback_url_for_prefix(parent_url);
            let c_norm = normalize_callback_url_for_prefix(child_url);
            let covered = c_norm == p_norm
                || c_norm
                    .strip_prefix(&p_norm)
                    .is_some_and(|rest| rest.starts_with('/'));
            if !covered {
                return Err(AttenuationError::new(
                    "honeytoken.callback_base_url",
                    format!(
                        "child callback_base_url '{child_url}' is not under parent '{parent_url}'"
                    ),
                ));
            }
        }
        if let Some(child_domain) = &child.canary_domain {
            let Some(parent_domain) = &parent.canary_domain else {
                return Err(AttenuationError::new(
                    "honeytoken.canary_domain",
                    "parent declares no [policy.honeytoken].canary_domain",
                ));
            };
            let p_norm = parent_domain.to_ascii_lowercase();
            let c_norm = child_domain.to_ascii_lowercase();
            let covered = c_norm == p_norm
                || c_norm
                    .strip_suffix(&p_norm)
                    .is_some_and(|prefix| prefix.ends_with('.'));
            if !covered {
                return Err(AttenuationError::new(
                    "honeytoken.canary_domain",
                    format!(
                        "child canary_domain '{child_domain}' is not equal to or a subdomain of parent '{parent_domain}'"
                    ),
                ));
            }
        }
        if let Some(max) = child.max_active {
            if max > parent.effective_max_active() {
                return Err(AttenuationError::new(
                    "honeytoken.max_active",
                    format!(
                        "child max_active ({max}) exceeds parent's ({})",
                        parent.effective_max_active()
                    ),
                ));
            }
        }
        Ok(())
    }

    fn check_filesystem(&self, child: &BTreeMap<String, Access>) -> Result<(), AttenuationError> {
        for (raw, &access) in child {
            if access == Access::Deny {
                continue; // adding a denial always narrows.
            }
            let cap = format!("filesystem:{raw}");
            let region = region_of(raw)
                .ok_or_else(|| AttenuationError::new(&cap, "child pattern is not a valid rule"))?;

            match region {
                Region::Prefix(pc) => self.check_prefix_grant(&cap, &pc, access, child)?,
                Region::Glob(kind, bytes) => {
                    // Conservative: a glob grant is permitted only if the parent has an identical
                    // glob rule granting at least this access.
                    let ok = self.filesystem.iter().any(|(pr, &pa)| {
                        pa != Access::Deny
                            && access.is_subset_of(pa)
                            && region_of(pr) == Some(Region::Glob(kind, bytes.clone()))
                    });
                    if !ok {
                        return Err(AttenuationError::new(
                            &cap,
                            "glob grant not provably contained in parent (needs an identical parent glob rule)",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Sound check for a concrete-path child grant.
    fn check_prefix_grant(
        &self,
        cap: &str,
        pc: &[u8],
        access: Access,
        child: &BTreeMap<String, Access>,
    ) -> Result<(), AttenuationError> {
        // 1. Parent's effective access AT pc = the most specific parent rule whose region ⊇ pc.
        // When two parent rules normalize to the exact same prefix (equal length), the strictest
        // access wins so conflicting aliases fail closed.
        let mut eff: Option<(Access, usize)> = None;
        for (pr, &pa) in &self.filesystem {
            if let Some(Region::Prefix(pp)) = region_of(pr) {
                if prefix_contains(&pp, pc) {
                    match eff {
                        Some((prev_a, prev_len)) if pp.len() == prev_len => {
                            eff = Some((strictest_access(prev_a, pa), prev_len));
                        }
                        Some((_, prev_len)) if pp.len() < prev_len => {}
                        _ => eff = Some((pa, pp.len())),
                    }
                }
            }
        }
        let parent_access = match eff {
            None => {
                return Err(AttenuationError::new(
                    cap,
                    "no parent rule covers this path",
                ));
            }
            Some((Access::Deny, _)) => {
                return Err(AttenuationError::new(cap, "parent denies this path"));
            }
            Some((a, _)) => a,
        };
        if !access.is_subset_of(parent_access) {
            return Err(AttenuationError::new(
                cap,
                "requested access exceeds the parent's access for this path",
            ));
        }

        // 1b. FR-008 protected regions are injected at compile time, *after* this check, and a
        // more-specific rule out-ranks them at load. A broad parent grant must therefore not let a
        // child reach into `~/.ssh` (or write `.git`) by naming it precisely — including via an
        // absolute or cross-token spelling such as `/home/alice/.ssh` or `:project_root/.ssh`.
        self.check_protected(cap, pc, access)?;

        // 1c. Cross-anchor parent restrictions: if the parent holds a token-anchored denial or
        // lesser grant (e.g. `:project_root/secrets = deny` or `~ = deny`) and the child grants a
        // differently-anchored path that could resolve equal to or inside it (e.g.
        // `/work/repo/secrets/key.pem`), fail closed so the child's resolved path cannot outrank
        // the parent's restriction at compile time.
        let pc_anchor = split_anchor(pc).map(|(a, _)| a);
        for (pr, &pa) in &self.filesystem {
            if access.is_subset_of(pa) {
                continue;
            }
            if let Some(Region::Prefix(pd)) = region_of(pr) {
                let pd_anchor = split_anchor(&pd).map(|(a, _)| a);
                if pd_anchor != pc_anchor && may_alias_inside(&pd, pc) {
                    return Err(AttenuationError::new(
                        cap,
                        format!(
                            "path may alias restricted parent rule '{pr}'; \
                             cannot prove containment across unresolved path tokens"
                        ),
                    ));
                }
            }
        }

        // 2. Any parent rule that REDUCES access *inside* pc must be replicated by the child.
        for (pr, &pa) in &self.filesystem {
            let reduces = !access.is_subset_of(pa); // deny, or a lesser grant
            if !reduces {
                continue;
            }
            match region_of(pr) {
                Some(Region::Prefix(pd)) if prefix_contains(pc, &pd) && pd.as_slice() != pc => {
                    if !child_replicates_prefix(child, &pd, pa) {
                        return Err(AttenuationError::new(
                            cap,
                            "parent restricts a path inside this grant; child must replicate that restriction",
                        ));
                    }
                }
                // A parent glob restriction could intersect pc; require the child replicates it.
                Some(Region::Glob(kind, bytes))
                    if !child_replicates_glob(child, kind, &bytes, pa) =>
                {
                    return Err(AttenuationError::new(
                        cap,
                        "parent has a glob restriction that may intersect this grant; child must replicate it",
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Refuse a child grant that lands inside an FR-008 protected region, unless the protected
    /// default already permits that access (`.git` is read-only, not denied) or the parent named a
    /// region inside the protected one explicitly — an override the operator authored, which the
    /// child is merely inheriting rather than inventing.
    fn check_protected(
        &self,
        cap: &str,
        pc: &[u8],
        access: Access,
    ) -> Result<(), AttenuationError> {
        for (raw, protected) in PROTECTED_DEFAULTS {
            let Some(Region::Prefix(pp)) = region_of(raw) else {
                continue; // the table holds concrete paths; a glob there would be a bug.
            };
            if !may_alias_inside(&pp, pc) {
                continue;
            }
            if protected.grants(access.to_bits()) {
                continue; // e.g. reading `.git`, which the default allows.
            }
            let overridden = self.filesystem.iter().any(|(pr, &pa)| {
                pa != Access::Deny
                    && access.is_subset_of(pa)
                    && matches!(region_of(pr), Some(Region::Prefix(pe))
                        if may_alias_inside(&pp, &pe) && prefix_contains(&pe, pc))
            });
            if !overridden {
                return Err(AttenuationError::new(
                    cap,
                    format!(
                        "path lies inside the protected region '{raw}' (FR-008); \
                         the parent must grant it explicitly for a child to receive it"
                    ),
                ));
            }
        }
        Ok(())
    }

    fn check_exec(&self, request: &Policy) -> Result<(), AttenuationError> {
        if request.exec.allow_multicall && !self.exec.allow_multicall {
            return Err(AttenuationError::new(
                "exec:allow_multicall",
                "child requests allow_multicall = true, which parent does not grant",
            ));
        }
        for entry in &request.exec.allow {
            let name = entry.strip_prefix('!').unwrap_or(entry);
            let ok = self
                .exec
                .allow
                .iter()
                .any(|p| p.strip_prefix('!').unwrap_or(p) == name);
            if !ok {
                return Err(AttenuationError::new(
                    format!("exec:{name}"),
                    "executable not in parent's allowlist",
                ));
            }
        }
        Ok(())
    }

    fn check_network(&self, request: &Policy) -> Result<(), AttenuationError> {
        for entry in &request.network.allow {
            if !self.network.allow.iter().any(|p| p == entry) {
                return Err(AttenuationError::new(
                    format!("network:{entry}"),
                    "destination not in parent's allowlist",
                ));
            }
        }
        Ok(())
    }
}

fn child_replicates_prefix(
    child: &BTreeMap<String, Access>,
    pd: &[u8],
    parent_access: Access,
) -> bool {
    child.iter().any(|(cr, &ca)| {
        ca.is_subset_of(parent_access)
            && matches!(region_of(cr), Some(Region::Prefix(cp)) if prefix_contains(&cp, pd))
    })
}

fn child_replicates_glob(
    child: &BTreeMap<String, Access>,
    kind: u8,
    bytes: &[u8],
    parent_access: Access,
) -> bool {
    child.iter().any(|(cr, &ca)| {
        ca.is_subset_of(parent_access) && region_of(cr) == Some(Region::Glob(kind, bytes.to_vec()))
    })
}
