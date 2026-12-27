//! Runtime capability-grant state machine (007-dynamic-grants).
//!
//! [`ActivePolicy`] is the loop's mutable current policy, kept within `[base, ceiling]`. A grant is a
//! [`GrantLease`] layered onto `base`; `active` is always `base ∪ (live leases' deltas)`. Widening
//! ([`ActivePolicy::try_apply`]) is validated `⊆ ceiling` via [`bee_core`] attenuation *before* it is
//! accepted — beyond-ceiling grants are refused (the unpromptable bound, Constitution II). Narrowing
//! ([`ActivePolicy::expire`] / [`ActivePolicy::release`]) drops leases and recomputes.
//!
//! Attenuation compares path rules as the paths they resolve to, so an [`ActivePolicy`] carries the
//! [`PathAnchors`] its policies are compiled against — [`resolver_at`] the scope's policy root — and
//! checks every widening against those.
//!
//! Apart from reading those anchors once, this module is pure (`bee_core::Policy` only, no async, no
//! kernel) and fully host-testable. The escalation cycle that consumes it — consent,
//! `Sandbox::reload`, retry — lives in [`escalate`].

use std::collections::{BTreeMap, BTreeSet};

use bee_core::{Access, PathAnchors, Policy, Resolver};

pub mod escalate;

/// Stable identifier for a lease, targetable by de-escalation. Deterministic (a per-policy counter),
/// so tests and audits are reproducible.
pub type GrantId = String;

/// A capability change, in bee-core policy vocabulary. Produced by a skill's `requires` block, by a
/// reactive kernel denial, or explicitly. `tools` is harness registry membership (Layer 1); the rest
/// fold into the compiled policy (Layer 2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantDelta {
    pub tools: Vec<String>,
    pub filesystem: BTreeMap<String, Access>,
    pub exec: Vec<String>,
    pub net: Vec<String>,
    /// `host:port` entries to add to the interception **target** scope (019 US3). Folded into
    /// `[policy.http].targets`; the ceiling's `[policy.http]` bounds them like any other grant.
    pub http_targets: Vec<String>,
    /// Request methods to add to `[policy.http].methods` (harness-factory 09), e.g. `POST`. Bounded
    /// by the ceiling's methods like a target by its targets.
    pub http_methods: Vec<String>,
}

impl GrantDelta {
    /// True when the delta grants nothing (equivalent to no grant).
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
            && self.filesystem.is_empty()
            && self.exec.is_empty()
            && self.net.is_empty()
            && self.http_targets.is_empty()
            && self.http_methods.is_empty()
    }

    /// Fold `other` into this delta: the union of both, a path asked for twice taking the more
    /// permissive access. How grants proposed by several hooks for one event combine (024 FR-034).
    pub fn merge(&mut self, other: GrantDelta) {
        fn union(mine: &mut Vec<String>, theirs: Vec<String>) {
            for x in theirs {
                if !mine.contains(&x) {
                    mine.push(x);
                }
            }
        }
        union(&mut self.tools, other.tools);
        union(&mut self.exec, other.exec);
        union(&mut self.net, other.net);
        union(&mut self.http_targets, other.http_targets);
        union(&mut self.http_methods, other.http_methods);
        for (path, access) in other.filesystem {
            let merged = match self.filesystem.get(&path) {
                Some(&mine) => more_permissive(mine, access),
                None => access,
            };
            self.filesystem.insert(path, merged);
        }
    }
}

/// Why a lease was granted — provenance for the audit trail (Constitution IV).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantOrigin {
    /// A discovered skill's `requires`, resolved before the session's first turn (024).
    Startup { skill: String },
    /// A tool hit a kernel denial and the grant covers that resource.
    ReactiveDenial { op: String, target: String },
    /// A loaded skill's `requires` block asked for it.
    SkillRequires { skill: String },
    /// A subprocess plugin's `requires`, proposed before its call (MOON-375).
    PluginRequires { plugin: String },
    /// Explicitly requested (e.g. a de-escalatable manual grant).
    Explicit,
    /// The interception proxy refused a call's request to `host:port` (019 US3).
    ProxyRefusal {
        host: String,
        port: u16,
        call: String,
    },
    /// The interception proxy refused a call's `method` request to an in-scope `host:port`: the
    /// method is not in `[policy.http].methods` (harness-factory 09).
    ProxyMethodRefusal {
        method: String,
        host: String,
        port: u16,
        call: String,
    },
    /// A subagent asked (018 US7): `inner` is why it asked, so a prompt can name both who and why.
    /// A grandchild's request nests: the outermost `agent` is the session's direct subagent.
    Subagent {
        agent: String,
        inner: Box<GrantOrigin>,
    },
}

/// How long a grant lives. Turn counts are deterministic (the default, reproducible in scored runs);
/// `Forever` narrows only on explicit de-escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ttl {
    /// Expires once `granted_at_turn + n` turns have started.
    Turns(u32),
    /// Never auto-expires; dropped only by [`ActivePolicy::release`].
    Forever,
}

/// One approved grant, tracked so it can be narrowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantLease {
    pub id: GrantId,
    pub origin: GrantOrigin,
    pub delta: GrantDelta,
    pub ttl: Ttl,
    pub granted_at_turn: u32,
}

impl GrantLease {
    /// The turn at which this lease expires, if it has a finite TTL.
    pub fn expires_at_turn(&self) -> Option<u32> {
        match self.ttl {
            Ttl::Turns(n) => Some(self.granted_at_turn.saturating_add(n)),
            Ttl::Forever => None,
        }
    }

    /// True when `turn` has reached the lease's expiry.
    pub fn is_expired(&self, turn: u32) -> bool {
        self.expires_at_turn().is_some_and(|e| turn >= e)
    }
}

/// Fold a delta's Layer-2 rules into a policy (widening). Filesystem grants raise to the more
/// permissive access; exec/net additions are unioned. Tools are *not* policy — the caller registers
/// them separately.
fn fold_delta(policy: &mut Policy, delta: &GrantDelta) {
    for (path, &access) in &delta.filesystem {
        let raised = match policy.filesystem.get(path) {
            Some(&existing) => more_permissive(existing, access),
            None => access,
        };
        policy.filesystem.insert(path.clone(), raised);
    }
    // An empty allowlist means exec is not enforced: adding a rule would turn enforcement on and
    // deny every other program, so an exec grant there is already held.
    if !policy.exec.allow.is_empty() {
        for e in &delta.exec {
            if !policy.exec.allow.contains(e) {
                policy.exec.allow.push(e.clone());
            }
        }
    }
    for n in &delta.net {
        if !policy.network.allow.contains(n) {
            policy.network.allow.push(n.clone());
        }
    }
    // Target-scope additions (019). A malformed entry is dropped here and so cannot widen; with no
    // `[policy.http]` section there is nothing to add to — and the ceiling check then refuses the
    // grant, because a section created from nothing has no parent to be a subset of.
    for t in &delta.http_targets {
        let Ok(hp) = bee_core::HostPort::try_from(t.clone()) else {
            continue;
        };
        let http = policy.http.get_or_insert_with(Default::default);
        if !http.targets.contains(&hp) {
            http.targets.push(hp);
        }
    }
    // Method additions (harness-factory 09), onto the methods in force — the default when none are
    // listed — so granting `POST` keeps `GET`. Malformed entries are dropped and cannot widen; with
    // no `[policy.http]` section the ceiling check refuses, as for a target.
    for m in &delta.http_methods {
        let Ok(m) = bee_core::HttpMethod::try_from(m.clone()) else {
            continue;
        };
        let http = policy.http.get_or_insert_with(Default::default);
        let mut methods = http.methods();
        if !methods.contains(&m) {
            methods.push(m);
        }
        http.methods = Some(methods);
    }
}

/// The resolver a policy rooted at `root` is compiled with — the process working directory when
/// `None` — and so the one its attenuation has to use: a ceiling check made against one root and a
/// compile against another would disagree about what `:project_root` names.
pub fn resolver_at(
    root: Option<&std::path::Path>,
) -> Result<bee_userspace::SystemResolver, String> {
    match root.filter(|dir| !dir.as_os_str().is_empty()) {
        Some(dir) => bee_userspace::SystemResolver::with_root(dir)
            .map_err(|e| format!("policy root {}: {e}", dir.display())),
        None => Ok(bee_userspace::SystemResolver::current()),
    }
}

/// [`resolver_at`] the root `sandbox` recompiles its policy against (its policy root, else the
/// process working directory).
pub fn scope_resolver(
    sandbox: &crate::sandbox::Sandbox,
) -> Result<bee_userspace::SystemResolver, String> {
    resolver_at(sandbox.policy_root())
}

/// The more-permissive of two access levels (Write > Read > Deny).
fn more_permissive(a: Access, b: Access) -> Access {
    fn rank(x: Access) -> u8 {
        match x {
            Access::Deny => 0,
            Access::Read => 1,
            Access::Write => 2,
        }
    }
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

/// The loop's mutable current policy: `base` ⊆ `active` ⊆ `ceiling`, with `active = base ∪ live
/// leases`. Widening is attenuation-checked; narrowing drops leases.
#[derive(Debug, Clone)]
pub struct ActivePolicy {
    base: Policy,
    ceiling: Policy,
    active: Policy,
    leases: Vec<GrantLease>,
    next_id: u64,
    /// What `:project_root` and `~` resolve to in every ceiling check.
    anchors: PathAnchors,
}

impl ActivePolicy {
    /// Start at `base`, bounded by `ceiling`, for a policy compiled against the process working
    /// directory and `$HOME`. Pass `base.clone()` as the ceiling for instructions-only (nothing can
    /// widen). A session rooted anywhere else uses [`ActivePolicy::rooted`]; [`escalate::escalate`]
    /// re-anchors to its sandbox before every check either way.
    pub fn new(base: Policy, ceiling: Policy) -> Result<Self, String> {
        Self::rooted(base, ceiling, &bee_userspace::SystemResolver::current())
    }

    /// [`ActivePolicy::new`] for policies compiled with `resolver` — [`scope_resolver`] of the
    /// session's sandbox.
    pub fn rooted(base: Policy, ceiling: Policy, resolver: &dyn Resolver) -> Result<Self, String> {
        let anchors = PathAnchors::of(resolver);
        let base = ceiling
            .derive(&anchors, base)
            .map_err(|e| format!("invalid base policy: {e}"))?;
        let active = base.clone();
        Ok(ActivePolicy {
            base,
            ceiling,
            active,
            leases: Vec::new(),
            next_id: 0,
            anchors,
        })
    }

    /// Check every later widening against the paths `resolver` resolves to: the one the scope is
    /// about to be recompiled with. Policies already held are not re-derived.
    pub fn anchor_to(&mut self, resolver: &dyn Resolver) {
        self.anchors = PathAnchors::of(resolver);
    }

    /// The currently enforced policy (source of the next reload's plan).
    pub fn active(&self) -> &Policy {
        &self.active
    }

    /// The attenuation ceiling.
    pub fn ceiling(&self) -> &Policy {
        &self.ceiling
    }

    /// Live leases, in grant order.
    pub fn leases(&self) -> &[GrantLease] {
        &self.leases
    }

    /// Tools granted by any live lease (Layer 1 membership).
    pub fn granted_tools(&self) -> BTreeSet<String> {
        self.leases
            .iter()
            .flat_map(|l| l.delta.tools.iter().cloned())
            .collect()
    }

    /// Recompute `active` from `base` plus every live lease's delta.
    fn recompute(&mut self) -> Result<(), String> {
        let mut p = self.base.clone();
        for lease in &self.leases {
            fold_delta(&mut p, &lease.delta);
        }
        self.active = self
            .ceiling
            .derive(&self.anchors, p)
            .map_err(|e| format!("invalid lease policy: {e}"))?;
        Ok(())
    }

    /// Attenuation pre-check: would widening by `delta` stay `⊆ ceiling`? Does **not** mutate — used
    /// by [`escalate::escalate`] to refuse a beyond-ceiling request *before* consulting consent.
    pub fn check_widen(&self, delta: &GrantDelta) -> Result<(), String> {
        self.check_net_enforceable(delta)?;
        let mut candidate = self.active.clone();
        fold_delta(&mut candidate, delta);
        self.ceiling
            .derive(&self.anchors, candidate)
            .map(|_| ())
            .map_err(|e| format!("exceeds capability ceiling: {e}"))
    }

    /// Under an active `[policy.http]` the tool scope's only network rule is the proxy loopback:
    /// every reload re-applies it over `network.allow` (019), and `compile_http` refuses a policy
    /// that names both. A direct `net` grant would therefore be approved, recorded and never
    /// enforced — and break the next recompile. Refused before consent, so nobody is asked.
    fn check_net_enforceable(&self, delta: &GrantDelta) -> Result<(), String> {
        let intercepting = self.active.http.as_ref().is_some_and(|h| h.is_active());
        if intercepting && !delta.net.is_empty() {
            return Err(format!(
                "direct network grant {:?} has no effect under [policy.http]: tool traffic goes \
                 through the proxy; grant an http target instead",
                delta.net
            ));
        }
        Ok(())
    }

    /// The part of `delta` that `active` does not already grant.
    ///
    /// A skill's `requires` block is resolved once at startup (006-skills) and again by
    /// [`escalate::SkillEscalationHook`] every time the model calls `skill` — so without this, the
    /// second pass re-proposes capabilities the first already granted. That is harmless with a
    /// non-interactive sink, which approves silently, and is not harmless at all with a prompting
    /// one: the operator is asked to re-approve what they already approved, once per call. So a
    /// delta is narrowed to what is genuinely new before consent is consulted, and an escalation
    /// with nothing left in it never becomes a prompt.
    ///
    /// Filesystem rules are compared **key for key**, not by prefix containment, even though the
    /// compiler resolves them most-specific-first. That is the conservative direction: a request for
    /// `/srv/x` under a held `/srv` is treated as unmet and escalates redundantly, which costs a
    /// prompt. Reading it the other way would mean suppressing a request the compiler might not
    /// actually have covered, which costs a capability the model was told it had.
    ///
    /// `tools` are registry membership rather than policy, so they pass through untouched — the
    /// caller filters them against the live [`crate::tools::ToolRegistry`].
    pub fn unmet(&self, delta: &GrantDelta) -> GrantDelta {
        let mut out = GrantDelta {
            tools: delta.tools.clone(),
            ..Default::default()
        };
        for (path, &want) in &delta.filesystem {
            let held = self.active.filesystem.get(path).copied();
            // Held at least as permissively as asked ⇒ already granted.
            if held.is_some_and(|h| more_permissive(h, want) == h) {
                continue;
            }
            out.filesystem.insert(path.clone(), want);
        }
        // With no exec allowlist, exec is unenforced and every program is already allowed.
        for e in delta
            .exec
            .iter()
            .filter(|_| !self.active.exec.allow.is_empty())
        {
            if !self
                .active
                .exec
                .allow
                .iter()
                .any(|held| held == e || held.strip_prefix('!') == Some(e.as_str()))
            {
                out.exec.push(e.clone());
            }
        }
        for n in &delta.net {
            if !self.active.network.allow.contains(n) {
                out.net.push(n.clone());
            }
        }
        for t in &delta.http_targets {
            let held = bee_core::HostPort::try_from(t.clone()).is_ok_and(|hp| {
                self.active
                    .http
                    .as_ref()
                    .is_some_and(|h| h.targets.contains(&hp))
            });
            if !held {
                out.http_targets.push(t.clone());
            }
        }
        for m in &delta.http_methods {
            let held = bee_core::HttpMethod::try_from(m.clone()).is_ok_and(|m| {
                self.active
                    .http
                    .as_ref()
                    .is_some_and(|h| h.methods().contains(&m))
            });
            if !held {
                out.http_methods.push(m.clone());
            }
        }
        out
    }

    fn mint_id(&mut self) -> GrantId {
        let id = format!("g{}", self.next_id);
        self.next_id += 1;
        id
    }

    /// Attempt to widen with `delta` as a new lease. Validates `active ∪ delta ⊆ ceiling` FIRST
    /// (attenuation, not consent) — a beyond-ceiling delta returns `Err(reason)` and changes nothing.
    /// On success returns the new lease id. Consent is the caller's concern (see [`escalate`]).
    pub fn try_apply(
        &mut self,
        origin: GrantOrigin,
        delta: GrantDelta,
        ttl: Ttl,
        turn: u32,
    ) -> Result<GrantId, String> {
        if let Ttl::Turns(n) = ttl {
            if n == 0 || turn.checked_add(n).is_none() {
                return Err("invalid finite lease duration".into());
            }
        }
        if self.next_id == u64::MAX {
            return Err("grant id space exhausted".into());
        }
        self.check_net_enforceable(&delta)?;
        let mut candidate = self.active.clone();
        fold_delta(&mut candidate, &delta);
        let candidate = self
            .ceiling
            .derive(&self.anchors, candidate)
            .map_err(|e| format!("exceeds capability ceiling: {e}"))?;
        let id = self.mint_id();
        self.leases.push(GrantLease {
            id: id.clone(),
            origin,
            delta,
            ttl,
            granted_at_turn: turn,
        });
        self.active = candidate;
        Ok(id)
    }

    /// Drop every lease expired at `turn`; returns the dropped ids (empty ⇒ no narrowing needed).
    pub fn expire(&mut self, turn: u32) -> Result<Vec<GrantId>, String> {
        let mut dropped = Vec::new();
        let mut kept = Vec::with_capacity(self.leases.len());
        for lease in std::mem::take(&mut self.leases) {
            if lease.is_expired(turn) {
                dropped.push(lease.id);
            } else {
                kept.push(lease);
            }
        }
        self.leases = kept;
        if !dropped.is_empty() {
            self.recompute()?;
        }
        Ok(dropped)
    }

    /// Drop the lease with `id`; returns true if one was removed (⇒ narrowing needed).
    pub fn release(&mut self, id: &str) -> Result<bool, String> {
        let before = self.leases.len();
        self.leases.retain(|l| l.id != id);
        let dropped = self.leases.len() != before;
        if dropped {
            self.recompute()?;
        }
        Ok(dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The resolver [`ActivePolicy::new`] anchors to.
    fn here() -> bee_userspace::SystemResolver {
        bee_userspace::SystemResolver::current()
    }

    fn policy(name: &str, fs: &[(&str, Access)]) -> Policy {
        let mut p = Policy {
            name: name.to_string(),
            description: None,
            mode: bee_core::Mode::Enforce,
            filesystem: BTreeMap::new(),
            exec: Default::default(),
            network: Default::default(),
            defaults: Default::default(),
            exfiltration: Default::default(),
            http: None,
            siem: None,
            honeytoken: None,
            wire: None,
            limits: Default::default(),
        };
        for (path, access) in fs {
            p.filesystem.insert(path.to_string(), *access);
        }
        p
    }

    fn fs_delta(path: &str, access: Access) -> GrantDelta {
        let mut d = GrantDelta::default();
        d.filesystem.insert(path.to_string(), access);
        d
    }

    #[test]
    fn a_direct_net_grant_is_refused_while_intercepting() {
        // Review of #21: the reload re-applies the proxy loopback over `network.allow`, so the grant
        // would be approved and never enforced.
        let mut base = policy("base", &[]);
        base.http = Some(bee_core::policy::HttpPolicy {
            targets: vec![bee_core::HostPort::try_from("app.test:443".to_string()).unwrap()],
            ..Default::default()
        });
        let mut ceiling = base.clone();
        ceiling.network.allow.push("10.0.0.5:443".into());
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let d = GrantDelta {
            net: vec!["10.0.0.5:443".into()],
            ..Default::default()
        };
        assert!(ap.check_widen(&d).unwrap_err().contains("[policy.http]"));
        assert!(ap
            .try_apply(GrantOrigin::Explicit, d, Ttl::Forever, 0)
            .is_err());
    }

    // ── harness-factory 09: method grants ──────────────────────────────────────────────────────

    fn http_policy(name: &str, methods: Option<&[&str]>) -> Policy {
        let mut p = policy(name, &[]);
        p.http = Some(bee_core::policy::HttpPolicy {
            targets: vec![bee_core::HostPort::try_from("app.test:443".to_string()).unwrap()],
            methods: methods.map(|ms| {
                ms.iter()
                    .map(|m| bee_core::HttpMethod::try_from(m.to_string()).unwrap())
                    .collect()
            }),
            ..Default::default()
        });
        p
    }

    fn methods_of(ap: &ActivePolicy) -> Vec<String> {
        ap.active()
            .http
            .as_ref()
            .unwrap()
            .methods()
            .into_iter()
            .map(String::from)
            .collect()
    }

    #[test]
    fn a_method_grant_adds_to_the_default_within_the_ceiling() {
        let base = http_policy("base", None);
        let ceiling = http_policy("ceiling", Some(&["GET", "HEAD", "OPTIONS", "POST"]));
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let post = GrantDelta {
            http_methods: vec!["POST".into()],
            ..Default::default()
        };
        assert_eq!(ap.unmet(&post), post);
        ap.try_apply(GrantOrigin::Explicit, post.clone(), Ttl::Forever, 0)
            .unwrap();
        assert_eq!(methods_of(&ap), ["GET", "HEAD", "OPTIONS", "POST"]);
        assert!(ap.unmet(&post).is_empty(), "held now");
        // A held default method is never re-asked for.
        let get = GrantDelta {
            http_methods: vec!["GET".into()],
            ..Default::default()
        };
        assert!(ap.unmet(&get).is_empty());
    }

    #[test]
    fn a_method_beyond_the_ceiling_is_refused() {
        let base = http_policy("base", None);
        let ap = ActivePolicy::new(base.clone(), base).unwrap();
        let delete = GrantDelta {
            http_methods: vec!["DELETE".into()],
            ..Default::default()
        };
        let err = ap.check_widen(&delete).unwrap_err();
        assert!(err.contains("http.methods:DELETE"), "{err}");
    }

    // ── `unmet` — what is left of a delta once what is already held is taken out ────────────────

    #[test]
    fn unmet_drops_what_is_already_held_at_the_same_or_greater_access() {
        let base = policy("base", &[("/a", Access::Write), ("/b", Access::Read)]);
        let ap = ActivePolicy::new(base.clone(), base).unwrap();

        // Held at exactly the asked access, and held more permissively than asked: both satisfied.
        assert!(ap.unmet(&fs_delta("/a", Access::Write)).is_empty());
        assert!(ap.unmet(&fs_delta("/a", Access::Read)).is_empty());
        assert!(ap.unmet(&fs_delta("/b", Access::Read)).is_empty());
    }

    #[test]
    fn an_exec_grant_never_turns_on_an_empty_allowlist() {
        let d = GrantDelta {
            exec: vec!["/opt/tool/run".into()],
            ..Default::default()
        };
        // No allowlist: exec is unenforced, so the grant is already held and folds to nothing.
        let open = policy("open", &[]);
        assert!(ActivePolicy::new(open.clone(), open.clone())
            .unwrap()
            .unmet(&d)
            .is_empty());
        let mut folded = open;
        fold_delta(&mut folded, &d);
        assert!(folded.exec.allow.is_empty());
        // An enforcing allowlist: the program is missing, and folding adds it.
        let mut strict = policy("strict", &[]);
        strict.exec.allow.push("/bin/sh".into());
        let ap = ActivePolicy::new(strict.clone(), strict.clone()).unwrap();
        assert_eq!(ap.unmet(&d).exec, ["/opt/tool/run"]);
        fold_delta(&mut strict, &d);
        assert_eq!(strict.exec.allow, ["/bin/sh", "/opt/tool/run"]);
    }

    #[test]
    fn unmet_keeps_an_upgrade_and_anything_unheld() {
        let base = policy("base", &[("/b", Access::Read)]);
        let ap = ActivePolicy::new(base.clone(), base).unwrap();

        // Read held, write asked — an upgrade is a widening, not a re-request.
        assert_eq!(
            ap.unmet(&fs_delta("/b", Access::Write))
                .filesystem
                .get("/b"),
            Some(&Access::Write)
        );
        // Never mentioned at all.
        assert_eq!(
            ap.unmet(&fs_delta("/c", Access::Read)).filesystem.get("/c"),
            Some(&Access::Read)
        );
    }

    #[test]
    fn unmet_compares_paths_key_for_key_rather_than_by_prefix() {
        // `/srv` is held, `/srv/x` is asked. The compiler would resolve the child under the parent,
        // so this *is* a redundant request — but `unmet` keeps it anyway. Erring this way costs a
        // consent prompt; erring the other way would suppress a request whose coverage was only
        // assumed, and hand the model a capability nobody granted.
        let base = policy("base", &[("/srv", Access::Write)]);
        let ap = ActivePolicy::new(base.clone(), base).unwrap();
        assert_eq!(
            ap.unmet(&fs_delta("/srv/x", Access::Write))
                .filesystem
                .get("/srv/x"),
            Some(&Access::Write)
        );
    }

    #[test]
    fn unmet_filters_exec_and_net_against_what_is_allowed() {
        let mut base = policy("base", &[]);
        base.exec.allow = vec!["/usr/bin/git".to_string()];
        base.network.allow = vec!["example.com:443".to_string()];
        let ap = ActivePolicy::new(base.clone(), base).unwrap();

        let delta = GrantDelta {
            exec: vec!["/usr/bin/git".into(), "/usr/bin/cargo".into()],
            net: vec!["example.com:443".into(), "crates.io:443".into()],
            ..Default::default()
        };
        let left = ap.unmet(&delta);
        assert_eq!(left.exec, vec!["/usr/bin/cargo".to_string()]);
        assert_eq!(left.net, vec!["crates.io:443".to_string()]);
    }

    #[test]
    fn unmet_leaves_tools_alone_because_they_are_not_policy() {
        // Registry membership is Layer 1; `ActivePolicy` has no view of it, so the caller filters.
        let base = policy("base", &[]);
        let ap = ActivePolicy::new(base.clone(), base).unwrap();
        let delta = GrantDelta {
            tools: vec!["bash".into()],
            ..Default::default()
        };
        assert_eq!(ap.unmet(&delta).tools, vec!["bash".to_string()]);
    }

    #[test]
    fn starts_at_base_no_leases() {
        let base = policy("base", &[("/a", Access::Read)]);
        let ap = ActivePolicy::new(base.clone(), base.clone()).unwrap();
        assert_eq!(ap.active().filesystem, base.filesystem);
        assert!(ap.leases().is_empty());
    }

    #[test]
    fn apply_within_ceiling_widens() {
        let base = policy("base", &[]);
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let id = ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/tmp/w", Access::Write),
                Ttl::Forever,
                0,
            )
            .expect("within ceiling");
        assert_eq!(ap.active().filesystem.get("/tmp/w"), Some(&Access::Write));
        assert_eq!(ap.leases().len(), 1);
        assert_eq!(ap.leases()[0].id, id);
    }

    #[test]
    fn apply_beyond_ceiling_is_refused_and_noop() {
        let base = policy("base", &[]);
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let err = ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/etc", Access::Write),
                Ttl::Forever,
                0,
            )
            .unwrap_err();
        assert!(err.contains("exceeds capability ceiling"));
        assert!(!ap.active().filesystem.contains_key("/etc"));
        assert!(ap.leases().is_empty());
    }

    #[test]
    fn expire_narrows_at_ttl() {
        let base = policy("base", &[]);
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        ap.try_apply(
            GrantOrigin::Explicit,
            fs_delta("/tmp/w", Access::Write),
            Ttl::Turns(1),
            0,
        )
        .unwrap();
        // Live on turn 0.
        assert!(ap.active().filesystem.contains_key("/tmp/w"));
        assert!(ap.expire(0).unwrap().is_empty(), "not yet expired");
        // Expires at turn 1.
        let dropped = ap.expire(1).unwrap();
        assert_eq!(dropped.len(), 1);
        assert!(!ap.active().filesystem.contains_key("/tmp/w"));
    }

    #[test]
    fn release_drops_a_named_lease() {
        let base = policy("base", &[]);
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let id = ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/tmp/w", Access::Write),
                Ttl::Forever,
                0,
            )
            .unwrap();
        assert!(ap.release(&id).unwrap());
        assert!(!ap.release(&id).unwrap(), "already gone");
        assert!(!ap.active().filesystem.contains_key("/tmp/w"));
    }

    #[test]
    fn granted_tools_union_over_live_leases() {
        let base = policy("base", &[]);
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let mut d = fs_delta("/tmp/w", Access::Write);
        d.tools = vec!["bash".into(), "read_file".into()];
        ap.try_apply(GrantOrigin::Explicit, d, Ttl::Forever, 0)
            .unwrap();
        let tools = ap.granted_tools();
        assert!(tools.contains("bash") && tools.contains("read_file"));
    }

    // ---- found untested by the first cargo-mutants run (test/mutants.sh) ------------------------

    #[test]
    fn exec_and_net_grants_reach_the_active_policy() {
        let mut base = policy("base", &[]);
        base.exec.allow = vec!["ls".into()];
        base.network.allow = vec!["1.1.1.1:53".into()];
        let mut ceiling = base.clone();
        ceiling.exec.allow.push("cargo".into());
        ceiling.network.allow.push("2.2.2.2:443".into());
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let delta = GrantDelta {
            exec: vec!["cargo".into()],
            net: vec!["2.2.2.2:443".into()],
            ..Default::default()
        };
        ap.try_apply(GrantOrigin::Explicit, delta, Ttl::Forever, 0)
            .unwrap();
        assert_eq!(ap.active().exec.allow, vec!["ls", "cargo"]);
        assert_eq!(ap.active().network.allow, vec!["1.1.1.1:53", "2.2.2.2:443"]);
    }

    fn http(targets: &[&str]) -> bee_core::HttpPolicy {
        bee_core::HttpPolicy {
            targets: targets
                .iter()
                .map(|t| bee_core::HostPort::try_from(t.to_string()).unwrap())
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn an_http_target_grant_reaches_the_active_policy_and_unmet_sees_it() {
        let mut base = policy("base", &[]);
        base.http = Some(http(&["a.test:443"]));
        let mut ceiling = policy("ceiling", &[]);
        ceiling.http = Some(http(&["a.test:443", "b.test:443"]));
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let delta = GrantDelta {
            http_targets: vec!["a.test:443".into(), "b.test:443".into()],
            ..Default::default()
        };
        // Only the target not already held is unmet.
        assert_eq!(ap.unmet(&delta).http_targets, vec!["b.test:443"]);
        ap.try_apply(GrantOrigin::Explicit, delta.clone(), Ttl::Forever, 0)
            .unwrap();
        assert_eq!(ap.active().http, Some(http(&["a.test:443", "b.test:443"])));
        assert!(ap.unmet(&delta).http_targets.is_empty());
    }

    #[test]
    fn a_granted_target_the_ceiling_inspects_is_inspected() {
        // A floor cannot list `inspect` for a host that is not yet one of its targets (the compiler
        // refuses a pattern outside the targets), so the pattern has to arrive with the grant:
        // otherwise the granted target is an opaque tunnel, past the method list and the record.
        let pat = |s: &str| bee_core::HostPattern::try_from(s.to_string()).unwrap();
        let mut base = policy("base", &[]);
        base.http = Some(http(&["a.test:443"]));
        let mut ceiling = policy("ceiling", &[]);
        ceiling.http = Some(bee_core::HttpPolicy {
            inspect: vec![pat("b.test")],
            ..http(&["a.test:443", "b.test:443"])
        });
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let inspected = |ap: &ActivePolicy| ap.active().http.as_ref().unwrap().inspect.clone();
        assert!(inspected(&ap).is_empty(), "nothing to inspect yet");

        let delta = GrantDelta {
            http_targets: vec!["b.test:443".into()],
            ..Default::default()
        };
        let id = ap
            .try_apply(GrantOrigin::Explicit, delta, Ttl::Forever, 0)
            .unwrap();
        assert_eq!(inspected(&ap), vec![pat("b.test")]);

        // And it leaves with the lease: a pattern with no target would not compile.
        assert!(ap.release(&id).unwrap());
        assert!(inspected(&ap).is_empty());
    }

    #[test]
    fn a_grant_is_checked_as_the_path_it_resolves_to() {
        // A kernel denial names an absolute path; the ceiling is written with tokens. They are one
        // region when the token resolves there, in both directions.
        let anchors = PathAnchors::fixed("/work/project", "/home/agent");
        let ceiling = policy(
            "ceiling",
            &[
                ("/", Access::Read),
                (":project_root", Access::Write),
                ("~/.ssh", Access::Deny),
            ],
        );
        let base = policy("base", &[(":project_root/src", Access::Write)]);
        let mut ap = ActivePolicy::rooted(base, ceiling, &anchors).unwrap();

        // Inside what `:project_root = write` grants.
        assert!(ap
            .check_widen(&fs_delta("/work/project/build/out.o", Access::Write))
            .is_ok());
        // Under the ceiling's `~/.ssh = deny`, and inside the protected `.git`: beyond the ceiling,
        // so never put to an operator — an autonomous one would have said yes.
        let err = ap
            .check_widen(&fs_delta("/home/agent/.ssh/id_rsa", Access::Read))
            .unwrap_err();
        assert!(err.contains("parent denies"), "{err}");
        let err = ap
            .check_widen(&fs_delta(
                "/work/project/.git/hooks/pre-commit",
                Access::Write,
            ))
            .unwrap_err();
        assert!(err.contains("protected region"), "{err}");
        let before = ap.active().clone();
        assert!(ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/home/agent/.ssh/id_rsa", Access::Read),
                Ttl::Forever,
                0,
            )
            .is_err());
        assert_eq!(ap.active(), &before);

        // Re-anchored to a scope rooted elsewhere, the same absolute path is no longer the project.
        ap.anchor_to(&PathAnchors::fixed("/elsewhere", "/home/agent"));
        assert!(ap
            .check_widen(&fs_delta("/work/project/build/out.o", Access::Write))
            .is_err());
    }

    #[test]
    fn every_lease_gets_its_own_id() {
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(policy("base", &[]), ceiling).unwrap();
        let a = ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/tmp/a", Access::Write),
                Ttl::Forever,
                0,
            )
            .unwrap();
        let b = ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/tmp/b", Access::Write),
                Ttl::Forever,
                0,
            )
            .unwrap();
        assert_ne!(a, b);
        // Releasing one lease leaves the other.
        assert!(ap.release(&a).unwrap());
        assert_eq!(ap.leases().len(), 1);
        assert!(ap.active().filesystem.contains_key("/tmp/b"));
    }

    #[test]
    fn a_zero_turn_lease_is_refused() {
        let ceiling = policy("ceiling", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(policy("base", &[]), ceiling).unwrap();
        let err = ap
            .try_apply(
                GrantOrigin::Explicit,
                fs_delta("/tmp/w", Access::Write),
                Ttl::Turns(0),
                0,
            )
            .unwrap_err();
        assert!(err.contains("invalid finite lease duration"), "{err}");
        assert!(ap.leases().is_empty());
    }

    #[test]
    fn merge_unions_lists_without_duplicates() {
        let mut d = GrantDelta {
            tools: vec!["a".into()],
            exec: vec!["ls".into()],
            ..Default::default()
        };
        d.merge(GrantDelta {
            tools: vec!["a".into(), "b".into()],
            exec: vec!["ls".into(), "cargo".into()],
            ..Default::default()
        });
        assert_eq!(d.tools, vec!["a", "b"]);
        assert_eq!(d.exec, vec!["ls", "cargo"]);
    }

    // T028 — attenuation property test (Constitution II gate): no sequence of apply/expire/release
    // ever yields an active policy outside [base, ceiling], and active always reconstructs from
    // base + live leases.
    mod property {
        use super::*;
        use proptest::prelude::*;

        #[derive(Debug, Clone)]
        enum Op {
            Apply(usize, u32), // ceiling-path index, ttl turns
            Expire(u32),
            Release(usize), // lease index (mod live count)
        }

        fn op_strategy() -> impl Strategy<Value = Op> {
            prop_oneof![
                (0usize..3, 0u32..4).prop_map(|(p, t)| Op::Apply(p, t)),
                (0u32..8).prop_map(Op::Expire),
                (0usize..8).prop_map(Op::Release),
            ]
        }

        proptest! {
            #[test]
            fn active_stays_within_bounds(ops in prop::collection::vec(op_strategy(), 0..40)) {
                // Ceiling permits write under three distinct subtrees; base grants nothing.
                let base = policy("base", &[]);
                let ceiling = policy("ceiling", &[
                    ("/a", Access::Write), ("/b", Access::Write), ("/c", Access::Write),
                ]);
                let paths = ["/a/x", "/b/x", "/c/x"];
                let base = ceiling.derive(&here(), base).unwrap();
                let mut ap = ActivePolicy::new(base.clone(), ceiling.clone()).unwrap();
                let mut turn = 0u32;

                for op in ops {
                    match op {
                        Op::Apply(p, ttl) => {
                            // Always within ceiling by construction; must succeed.
                            let _ = ap.try_apply(
                                GrantOrigin::Explicit,
                                fs_delta(paths[p], Access::Write),
                                Ttl::Turns(ttl),
                                turn,
                            );
                        }
                        Op::Expire(t) => { let _ = ap.expire(t).unwrap(); turn = turn.max(t); }
                        Op::Release(i) => {
                            if let Some(id) = ap.leases().get(i % ap.leases().len().max(1))
                                .map(|l| l.id.clone()) {
                                ap.release(&id).unwrap();
                            }
                        }
                    }

                    // Invariant 1: active ⊆ ceiling (attenuation holds after every step).
                    prop_assert!(ceiling.derive(&here(), ap.active().clone()).is_ok());
                    // Invariant 2: active ⊇ base (never drops below the floor).
                    prop_assert!(ap.active().derive(&here(), base.clone()).is_ok());
                    // Invariant 3: active == base ∪ live-lease deltas (no orphaned rules).
                    let mut rebuilt = base.clone();
                    for lease in ap.leases() { fold_delta(&mut rebuilt, &lease.delta); }
                    prop_assert_eq!(&ap.active().filesystem, &rebuilt.filesystem);
                }
            }
        }

        // 018 T052 (FR-014, SC-003): the same, across a delegation tree. A subagent is spawned from
        // any live node as `derive(request)` under a ceiling that is its parent's active policy at
        // that moment (`delegate::child_escalation`); every node then applies, expires and releases
        // grants on its own. Whatever the order, no node's authority leaves the ceiling it was
        // given, that ceiling is the parent's authority at spawn — not the parent's later, possibly
        // narrower one (FR-016) — and the session's ceiling bounds the whole tree.
        #[derive(Debug, Clone)]
        enum TreeOp {
            Spawn(usize, Vec<(usize, bool)>), // parent node, requested (path, write?) pairs
            Apply(usize, usize, u32),         // node, path, ttl turns
            Expire(usize, u32),
            Release(usize, usize),
        }

        const TREE_PATHS: [&str; 6] = ["/a/x", "/b/x", "/c/x", "/a", "/d", "/"];

        fn tree_op() -> impl Strategy<Value = TreeOp> {
            prop_oneof![
                (
                    0usize..8,
                    prop::collection::vec((0usize..6, any::<bool>()), 0..3)
                )
                    .prop_map(|(n, r)| TreeOp::Spawn(n, r)),
                (0usize..8, 0usize..6, 0u32..4).prop_map(|(n, p, t)| TreeOp::Apply(n, p, t)),
                (0usize..8, 0u32..8).prop_map(|(n, t)| TreeOp::Expire(n, t)),
                (0usize..8, 0usize..8).prop_map(|(n, i)| TreeOp::Release(n, i)),
            ]
        }

        struct Node {
            active: ActivePolicy,
            /// The parent's active policy when this node was spawned; `None` for the session.
            spawned_under: Option<Policy>,
        }

        proptest! {
            #[test]
            fn a_delegation_tree_stays_within_bounds(ops in prop::collection::vec(tree_op(), 0..60)) {
                let session_ceiling = policy("ceiling", &[
                    ("/a", Access::Write), ("/b", Access::Write), ("/c", Access::Write),
                ]);
                let base = session_ceiling.derive(&here(), policy("base", &[])).unwrap();
                let mut nodes = vec![Node {
                    active: ActivePolicy::new(base, session_ceiling.clone()).unwrap(),
                    spawned_under: None,
                }];
                let mut turn = 0u32;

                for op in ops {
                    match op {
                        TreeOp::Spawn(n, request) => {
                            let parent = nodes[n % nodes.len()].active.active().clone();
                            let fs: Vec<(&str, Access)> = request
                                .iter()
                                .map(|&(p, w)| {
                                    (TREE_PATHS[p], if w { Access::Write } else { Access::Read })
                                })
                                .collect();
                            // An over-broad request is refused before anything exists (FR-010).
                            if let Ok(derived) = parent.derive(&here(), policy("child", &fs)) {
                                let active = ActivePolicy::new(derived, parent.clone());
                                prop_assert!(active.is_ok(), "a derived child fits under its parent");
                                nodes.push(Node {
                                    active: active.unwrap(),
                                    spawned_under: Some(parent),
                                });
                            }
                        }
                        TreeOp::Apply(n, p, ttl) => {
                            let n = n % nodes.len();
                            let _ = nodes[n].active.try_apply(
                                GrantOrigin::Explicit,
                                fs_delta(TREE_PATHS[p], Access::Write),
                                Ttl::Turns(ttl),
                                turn,
                            );
                        }
                        TreeOp::Expire(n, t) => {
                            let n = n % nodes.len();
                            let _ = nodes[n].active.expire(t).unwrap();
                            turn = turn.max(t);
                        }
                        TreeOp::Release(n, i) => {
                            let n = n % nodes.len();
                            let ap = &mut nodes[n].active;
                            if let Some(id) = ap.leases().get(i % ap.leases().len().max(1))
                                .map(|l| l.id.clone()) {
                                ap.release(&id).unwrap();
                            }
                        }
                    }

                    for node in &nodes {
                        let active = node.active.active().clone();
                        // Every node stays within its own ceiling…
                        prop_assert!(node.active.ceiling().derive(&here(), active.clone()).is_ok());
                        // …which for a subagent is exactly its parent's authority at spawn (FR-015)…
                        if let Some(under) = &node.spawned_under {
                            prop_assert_eq!(node.active.ceiling(), under);
                            prop_assert!(under.derive(&here(), active.clone()).is_ok());
                        }
                        // …and the session's ceiling bounds the whole tree.
                        prop_assert!(session_ceiling.derive(&here(), active).is_ok());
                    }
                }
            }
        }
    }
}
