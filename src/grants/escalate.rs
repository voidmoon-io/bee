//! The escalation cycle and its trigger hooks (007-dynamic-grants).
//!
//! [`escalate`] is the widen cycle: attenuation pre-check → the session's
//! [`crate::operator::Operator`] (which bounds consent by its timeout and records the decision) →
//! [`ActivePolicy::try_apply`] → [`crate::sandbox::Sandbox::reload`] → register
//! granted tools. It is consumed by the loop driver on a [`Flow::Escalate`] returned by a hook.
//!
//! Two built-in hooks emit that `Flow`: [`DenialEscalationHook`] (reactive — a kernel denial, US1)
//! and [`SkillEscalationHook`] (proactive — a loaded skill's `requires`, US2). Both only *propose*
//! a delta; the driver runs the cycle so the `Sandbox`/`ActivePolicy` mutation stays in one place.

use std::sync::Arc;

use bee_core::Access;

use crate::grants::{ActivePolicy, GrantDelta, GrantId, GrantOrigin, Ttl};
use crate::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
use crate::operator::{ConsentRequest, Operator, Reason};
use crate::sandbox::Sandbox;
use crate::skills::grant::parse_access;
use crate::skills::{SkillRegistry, SkillRequires};
use crate::tools::ToolRegistry;

/// Per-episode escalation configuration, carried on `LoopOptions`/`ReplConfig`. `None` there ⇒ no
/// escalation (the loop behaves exactly as before this feature). The loop builds a mutable
/// [`ActivePolicy`] from `base`/`ceiling` at startup and drives `hooks` each step.
pub struct LoopEscalation {
    /// The episode's floor (the policy the scope was compiled with, incl. any 006 preload grants).
    pub base: bee_core::Policy,
    /// The attenuation ceiling; `= base` disables widening.
    pub ceiling: bee_core::Policy,
    /// Hooks that may return [`Flow::Escalate`]/[`Flow::Deescalate`].
    pub hooks: Vec<Box<dyn LoopHook>>,
    /// Who decides a grant, within what time, and where each decision is recorded (024).
    pub operator: Operator,
    /// TTL applied to a granted lease that carries none.
    pub default_ttl: Ttl,
}

impl LoopEscalation {
    /// The loop must install any restrictions added while validating its starting policy.
    pub fn initialize(&self, active: &ActivePolicy, sandbox: &mut Sandbox) -> Result<(), String> {
        if self.default_ttl == Ttl::Turns(0) {
            return Err("a finite grant must last at least one turn".into());
        }
        if !active.leases().is_empty() {
            return Ok(());
        }
        let mut supplied = self.base.clone();
        supplied.defaults.deny_unmatched_writes = supplied.denies_unmatched_writes();
        if active.active() != &supplied {
            sandbox.reload(active.active())?;
        }
        Ok(())
    }
}

/// The result of an escalation attempt.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", content = "detail", rename_all = "snake_case")]
pub enum EscalateOutcome {
    /// Granted; the scope was reloaded and the lease recorded under this id.
    Granted(GrantId),
    /// Every capability asked for was already held, so nothing was asked of the operator and nothing
    /// was reloaded. Distinct from [`EscalateOutcome::Granted`]: no lease exists to narrow later,
    /// and a caller that retries on a grant must not retry on this — the scope did not change, so
    /// the retry would fail exactly as the first attempt did.
    AlreadyHeld,
    /// Refused (beyond ceiling, denied by consent/timeout, or a reload failure). No state changed.
    Refused(String),
}

impl EscalateOutcome {
    /// True only when this escalation *widened* the scope. `AlreadyHeld` is deliberately false: it
    /// is the answer to "did anything change", and nothing did.
    pub fn is_granted(&self) -> bool {
        matches!(self, EscalateOutcome::Granted(_))
    }
}

/// Run the widen cycle for `delta`. Order (contract `consent.md`): attenuation pre-check (no
/// prompting beyond ceiling, but recorded) → the operator's consent, bounded by its timeout → apply →
/// reload → register tools. Any failure leaves `active`, the scope, and the registry unchanged
/// (fail-closed). A request whose capabilities are all held is not a decision and is not recorded.
#[allow(clippy::too_many_arguments)]
pub async fn escalate(
    active: &mut ActivePolicy,
    origin: GrantOrigin,
    delta: GrantDelta,
    ttl: Ttl,
    turn: u32,
    operator: &Operator,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> EscalateOutcome {
    if delta.is_empty() {
        return EscalateOutcome::Refused("empty grant".to_string());
    }
    // A subagent's operator names it on the request, the record and the lease (018 US7).
    let origin = operator.attribute(origin);

    // 0. Ask only for what is not already held. A skill's `requires` is resolved at startup and
    //    re-proposed on every `skill` call, so without this the operator is prompted again for
    //    capabilities they already approved — once per call. Tools are registry membership rather
    //    than policy, so they are filtered against the live registry instead of the policy.
    let mut delta = active.unmet(&delta);
    let leased_tools = active.granted_tools();
    let has_new_authority = !delta.filesystem.is_empty()
        || !delta.exec.is_empty()
        || !delta.net.is_empty()
        || !delta.http_targets.is_empty()
        || !delta.http_methods.is_empty()
        || delta.tools.iter().any(|t| !registry.contains(t));
    if !has_new_authority {
        return EscalateOutcome::AlreadyHeld;
    }
    delta
        .tools
        .retain(|t| !registry.contains(t) || leased_tools.contains(t));
    if delta.is_empty() {
        return EscalateOutcome::AlreadyHeld;
    }

    if let Some(unknown) = delta
        .tools
        .iter()
        .find(|tool| !crate::tools::is_known_tool(tool))
    {
        return EscalateOutcome::Refused(format!("unknown tool '{unknown}'"));
    }

    // 1. Attenuation ceiling — unpromptable. A beyond-ceiling request never reaches consent, but the
    //    refusal is recorded like any other decision. The ceiling is checked against the paths the
    //    reload below compiles — the sandbox's own root — so `~/.ssh` and the absolute path a
    //    kernel denial names are one region here exactly as they are in the kernel's rules.
    match super::scope_resolver(sandbox) {
        Ok(resolver) => active.anchor_to(&resolver),
        Err(e) => return EscalateOutcome::Refused(e),
    }
    let request = ConsentRequest::from_delta(origin.clone(), &delta, turn);
    if let Err(e) = active.check_widen(&delta) {
        operator.record_unasked(request, Reason::BeyondCeiling);
        return EscalateOutcome::Refused(e);
    }

    // 2. Consent, bounded by the operator's timeout. Anything but a grant refuses (fail-closed,
    //    Constitution I), and a timeout says so rather than reading as the operator's "no".
    let record = operator.consent(request).await;
    match record.reason {
        Reason::Granted => {}
        Reason::TimedOut => return EscalateOutcome::Refused("consent timed out".to_string()),
        _ => return EscalateOutcome::Refused("denied by operator".to_string()),
    }

    // 3. Apply the lease (re-validates ⊆ ceiling and recomputes `active`).
    let tools = delta.tools.clone();
    let mut candidate = active.clone();
    let id = match candidate.try_apply(origin, delta, ttl, turn) {
        Ok(id) => id,
        Err(e) => return EscalateOutcome::Refused(e),
    };

    // Prepare both authority layers before committing lease and tool membership.
    if candidate.active() != active.active() {
        if let Err(e) = sandbox.reload(candidate.active()) {
            return EscalateOutcome::Refused(format!("reload failed: {e}"));
        }
    }
    // A target or a method widening changes what the proxy enforces, not only the kernel.
    if candidate.active().http != active.active().http {
        let guard = sandbox.policy_update_guard();
        let updated = sandbox.apply_http_scope(candidate.active()).await;
        guard.finish();
        if let Err(e) = updated {
            if let Err(rollback) = sandbox.reload(active.active()) {
                sandbox.cleanup_failed(format!("grant rollback failed: {rollback}"));
            }
            return EscalateOutcome::Refused(format!("target-scope widening failed: {e}"));
        }
    }
    *active = candidate;
    operator.attach_lease(&record, &id);

    // 5. Register granted tools (Layer 1 membership), built by the one constructor with the
    //    session's dependencies, so a tool granted now is configured exactly as one present from the
    //    start (024 FR-014). The widened policy may grant a scanner, consult binary, or non-public
    //    `web_fetch` target, so policy-derived deps are recomputed first — rebuilding tools already
    //    present, too.
    #[cfg(any(feature = "scanners", feature = "fetch", feature = "consult"))]
    {
        let deps = (**registry.deps()).clone().with_policy(active.active());
        registry.set_deps(std::sync::Arc::new(deps));
    }
    for tool in &tools {
        // An unknown name was refused at validation; nothing to register.
        let _ = registry.register(tool);
    }
    EscalateOutcome::Granted(id)
}

pub(crate) async fn install_narrowing(
    active: &mut ActivePolicy,
    candidate: ActivePolicy,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> Result<(), String> {
    let policy_changed = candidate.active() != active.active();
    if policy_changed {
        let installed = sandbox.reload(candidate.active());
        if let Err(e) = installed {
            let detail = format!("mandatory policy narrowing failed: {e}");
            sandbox.cleanup_failed(detail.clone());
            return Err(detail);
        }
        if candidate.active().http != active.active().http {
            let guard = sandbox.policy_update_guard();
            let updated = sandbox.apply_http_scope(candidate.active()).await;
            guard.finish();
            if let Err(e) = updated {
                let detail = format!("mandatory target-scope narrowing failed: {e}");
                sandbox.cleanup_failed(detail.clone());
                return Err(detail);
            }
        }
    }
    let before = active.granted_tools();
    let after = candidate.granted_tools();
    for name in before.difference(&after) {
        registry.remove(name);
    }
    *active = candidate;
    // Recompute policy-derived tool dependencies (e.g. `web_fetch` non-public allowlist,
    // scanner grants, consult grants) so expired or released leases cannot linger in ToolDeps.
    #[cfg(any(feature = "scanners", feature = "fetch", feature = "consult"))]
    if policy_changed {
        let deps = (**registry.deps()).clone().with_policy(active.active());
        registry.set_deps(std::sync::Arc::new(deps));
    }
    Ok(())
}

pub(crate) async fn release_leases(
    ids: &[GrantId],
    active: &mut ActivePolicy,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> Result<(), String> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut candidate = active.clone();
    for id in ids {
        if !candidate.release(id)? {
            return Err(format!("unknown grant: {id}"));
        }
    }
    install_narrowing(active, candidate, sandbox, registry).await
}

/// Apply lifecycle decisions shared by model and tool-result boundaries.
pub(crate) async fn lifecycle_step(
    config: &LoopEscalation,
    active: &mut ActivePolicy,
    event: StepEvent<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> Result<(), String> {
    let decision =
        crate::hooks::dispatch_bounded(&config.hooks, &event, config.operator.timeout()).await;
    if let Some(reason) = decision.terminate {
        return Err(reason);
    }
    if decision.deny.is_some()
        || decision.escalate.is_some()
        || decision.refresh_tools
        || (!decision.deescalate.is_empty() && matches!(event, StepEvent::BeforeModelCall { .. }))
    {
        return Err(format!("unsupported hook action at {:?}", event.kind()));
    }
    release_leases(&decision.deescalate, active, sandbox, registry).await
}

// The escalation *steps* — dispatching `BeforeToolCall`, `KernelDenial` and `ProxyRefusal` to the
// hooks and running the widen cycle on a proposed grant — live in `src/call.rs`, the one copy of the
// call protocol (024 FR-017). What stays here is the widen cycle itself and the hooks that propose
// grants.

/// Proposes exactly what the proxy refused: the `host:port` as a target-scope widening (019 US3), or
/// for a `refused_method` the method (harness-factory 09). Gated like the kernel-denial hook: on
/// only where a ceiling authorises widening at all.
pub struct ProxyRefusalHook {
    pub enabled: bool,
}

#[async_trait::async_trait]
impl LoopHook for ProxyRefusalHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        self.enabled && kind == StepEventKind::ProxyRefusal
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        if let StepEvent::ProxyRefusal {
            method: Some(method),
            ..
        } = ev
        {
            return Flow::Escalate(GrantDelta {
                http_methods: vec![(*method).to_string()],
                ..Default::default()
            });
        }
        if let StepEvent::ProxyRefusal { host, port, .. } = ev {
            let hp = bee_core::HostPort {
                host: (*host).to_string(),
                port: *port,
            };
            return Flow::Escalate(GrantDelta {
                http_targets: vec![hp.to_string()],
                ..Default::default()
            });
        }
        Flow::Continue
    }
}

/// VM-test builds only: release lease `grant` at the top of model turn `turn`, as a real
/// [`Flow::Deescalate`] hook would. Set from outside by `BEE_VM_RELEASE_LEASE=<turn>:<grant>`, so the
/// BPF-LSM matrix can prove that a release narrows the kernel (024 SC-010, `lease-release`).
#[cfg(feature = "vm-test")]
pub struct VmReleaseHook {
    pub turn: u32,
    pub grant: crate::grants::GrantId,
}

#[cfg(feature = "vm-test")]
impl VmReleaseHook {
    /// The hook `BEE_VM_RELEASE_LEASE` asks for, if it is set and well formed.
    pub fn from_env() -> Option<Self> {
        Self::parse(&std::env::var("BEE_VM_RELEASE_LEASE").ok()?)
    }

    fn parse(v: &str) -> Option<Self> {
        let (turn, grant) = v.split_once(':')?;
        Some(VmReleaseHook {
            turn: turn.parse().ok()?,
            grant: grant.to_string(),
        })
    }
}

#[cfg(feature = "vm-test")]
#[async_trait::async_trait]
impl LoopHook for VmReleaseHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::TurnStart
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        match ev {
            StepEvent::TurnStart { turn } if *turn == self.turn => {
                Flow::Deescalate(self.grant.clone())
            }
            _ => Flow::Continue,
        }
    }
}

/// Build a [`GrantDelta`] from a [`SkillRequires`] block (proactive path). Errors on a malformed
/// access word so a bad skill is refused, not silently narrowed.
pub fn delta_from_requires(req: &SkillRequires) -> Result<GrantDelta, String> {
    let mut delta = GrantDelta {
        tools: req.tools.clone(),
        ..Default::default()
    };
    for (path, word) in &req.filesystem {
        delta.filesystem.insert(path.clone(), parse_access(word)?);
    }
    Ok(delta)
}

/// Build a minimal [`GrantDelta`] for a kernel denial (reactive path). The `op` vocabulary is the
/// kernel audit's own (`op_str` in `crates/core/src/audit.rs`): `file_open` → read access to the
/// target when the audit says the open was a read (`access` = `read`), else write access (write
/// implies read, so when the mode is unknown — an older eBPF object — it covers either denial, and
/// the operator sees the broader request, which consent still gates); a path-mutation op → write;
/// `connect` → a net rule; `exec` → an exec-allow entry. Unknown ops, and an empty target, yield an
/// empty delta.
///
/// Until 019 matched these against the LSM *hook* names (`socket_connect`, `bprm_check_security`),
/// which no audit event ever carries, so network and exec denials never escalated (research R13).
/// A connect target reads `ip:port` only from kernels running the P5 eBPF object; on an older object
/// it is empty, and the delta stays empty rather than granting "".
pub fn delta_from_denial(op: &str, target: &str, access: Option<&str>) -> GrantDelta {
    let mut delta = GrantDelta::default();
    if target.is_empty() {
        return delta;
    }
    match op {
        "file_open" if access == Some("read") => {
            delta.filesystem.insert(target.to_string(), Access::Read);
        }
        "file_open" | "path_unlink" | "path_rmdir" | "path_mkdir" | "path_mknod"
        | "path_symlink" | "path_truncate" | "file_truncate" | "path_chmod" | "path_chown"
        | "path_rename" | "path_link" => {
            delta.filesystem.insert(target.to_string(), Access::Write);
        }
        "connect" | "sendmsg" => {
            delta.net.push(target.to_string());
        }
        "exec" => {
            delta.exec.push(target.to_string());
        }
        _ => {}
    }
    delta
}

/// Reactive escalation (US1): on a [`StepEvent::KernelDenial`], propose a grant scoped to the denied
/// resource. Gated by `enabled` (off by default in batch unless a ceiling authorizes it).
pub struct DenialEscalationHook {
    pub enabled: bool,
}

#[async_trait::async_trait]
impl LoopHook for DenialEscalationHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        self.enabled && kind == StepEventKind::KernelDenial
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        if let StepEvent::KernelDenial {
            op, target, access, ..
        } = ev
        {
            let delta = delta_from_denial(op, target, *access);
            if !delta.is_empty() {
                return Flow::Escalate(delta);
            }
        }
        Flow::Continue
    }
}

/// Proactive escalation (US2): on a `skill` tool call, if the loaded skill declares a `requires`
/// block, propose that delta before the instructions take effect. The driver's escalation cycle
/// (attenuation + consent) decides whether it is granted.
///
/// Untrusted repository-local skills (`SkillSource::Project`) are never proposed unless
/// `allow_project_grants` is explicitly enabled (interactive sessions with a distinct ceiling).
pub struct SkillEscalationHook {
    skills: Arc<SkillRegistry>,
    allow_project_grants: bool,
}

impl SkillEscalationHook {
    pub fn new(skills: Arc<SkillRegistry>) -> Self {
        SkillEscalationHook {
            skills,
            allow_project_grants: false,
        }
    }

    pub fn with_project_grants(skills: Arc<SkillRegistry>, allow_project_grants: bool) -> Self {
        SkillEscalationHook {
            skills,
            allow_project_grants,
        }
    }
}

#[async_trait::async_trait]
impl LoopHook for SkillEscalationHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::BeforeToolCall
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        if let StepEvent::BeforeToolCall(call) = ev {
            if call.name != "skill" {
                return Flow::Continue;
            }
            let Some(name) = call.arguments.get("name").and_then(|v| v.as_str()) else {
                return Flow::Continue;
            };
            if let Some(skill) = self.skills.get(name) {
                // User-only skills (`disable-model-invocation: true`) are hidden from the model
                // and refused by `SkillTool::call`; never escalate or prompt on their behalf.
                if !skill.model_invocable {
                    return Flow::Continue;
                }
                if skill.source == crate::skills::SkillSource::Project && !self.allow_project_grants
                {
                    return Flow::Continue;
                }
                if let Some(req) = &skill.requires {
                    if let Ok(delta) = delta_from_requires(req) {
                        if !delta.is_empty() {
                            return Flow::Escalate(delta);
                        }
                    }
                }
            }
        }
        Flow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::GrantOrigin;
    use crate::operator::{AllowWithinCeiling, DenyAll, OperatorKind, Verdict};
    use crate::sandbox::Sandbox;
    use bee_core::{Mode, Policy};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn operator(consent: impl crate::operator::Consent + 'static) -> Operator {
        Operator::with_consent(OperatorKind::Autonomous, Arc::new(consent))
    }

    fn policy(name: &str, fs: &[(&str, Access)]) -> Policy {
        let mut p = Policy {
            defaults: Default::default(),
            name: name.to_string(),
            description: None,
            mode: Mode::Enforce,
            filesystem: BTreeMap::new(),
            exec: Default::default(),
            network: Default::default(),
            exfiltration: Default::default(),
            http: None,
            siem: None,
            honeytoken: None,
            wire: None,
            limits: Default::default(),
        };
        for (path, a) in fs {
            p.filesystem.insert(path.to_string(), *a);
        }
        p
    }

    fn fs_delta(path: &str, a: Access) -> GrantDelta {
        let mut d = GrantDelta::default();
        d.filesystem.insert(path.to_string(), a);
        d
    }

    fn host() -> Sandbox {
        Sandbox::host(Vec::new())
    }

    // T014 / T012 — within-ceiling grant is applied, scope reloaded (host no-op), tools registered.
    #[tokio::test]
    async fn escalate_within_ceiling_grants_and_reloads() {
        let mut ap = ActivePolicy::new(
            policy("base", &[]),
            policy("ceil", &[("/tmp", Access::Write)]),
        )
        .unwrap();
        let mut reg = ToolRegistry::new();
        let mut sb = host();
        let mut delta = fs_delta("/tmp/w", Access::Write);
        delta.tools = vec!["bash".into()];
        let out = escalate(
            &mut ap,
            GrantOrigin::Explicit,
            delta,
            Ttl::Turns(1),
            0,
            &operator(AllowWithinCeiling),
            &mut sb,
            &mut reg,
        )
        .await;
        assert!(out.is_granted());
        assert!(ap.active().filesystem.contains_key("/tmp/w"));
        assert!(reg.contains("bash"), "granted tool registered");
    }

    // T013(a) — beyond-ceiling escalation is refused WITHOUT consulting consent.
    #[tokio::test]
    async fn escalate_beyond_ceiling_refuses_without_consent() {
        static ASKED: AtomicBool = AtomicBool::new(false);
        struct Spy;
        #[async_trait::async_trait]
        impl crate::operator::Consent for Spy {
            async fn decide(&self, _r: &ConsentRequest) -> crate::operator::Decision {
                ASKED.store(true, Ordering::SeqCst);
                crate::operator::Decision::Granted
            }
        }
        let spy = operator(Spy);
        let mut ap = ActivePolicy::new(
            policy("base", &[]),
            policy("ceil", &[("/tmp", Access::Write)]),
        )
        .unwrap();
        let mut reg = ToolRegistry::new();
        let mut sb = host();
        let out = escalate(
            &mut ap,
            GrantOrigin::Explicit,
            fs_delta("/etc", Access::Write),
            Ttl::Forever,
            0,
            &spy,
            &mut sb,
            &mut reg,
        )
        .await;
        assert!(
            matches!(out, EscalateOutcome::Refused(ref r) if r.contains("exceeds capability ceiling"))
        );
        assert!(
            !ASKED.load(Ordering::SeqCst),
            "consent must not be consulted beyond the ceiling"
        );
        assert!(ap.leases().is_empty());
        let log = spy.take_log();
        assert_eq!(log.len(), 1, "the refusal is still recorded");
        assert_eq!(
            (log[0].decision, log[0].reason),
            (Verdict::Refused, Reason::BeyondCeiling)
        );
    }

    // A kernel denial names an absolute path, and the ceiling is written with tokens. The check is
    // made against the scope's own root, so the absolute spelling of a region the ceiling denies —
    // or that FR-008 protects — is beyond the ceiling: an operator who grants everything within it
    // is never asked.
    #[tokio::test]
    async fn an_absolute_spelling_of_a_denied_region_is_beyond_the_ceiling() {
        use bee_core::Resolver as _;
        let root = tempfile::tempdir().unwrap();
        let mut sb = host();
        sb.set_policy_root(Some(root.path().to_path_buf()));
        let resolver = crate::grants::scope_resolver(&sb).unwrap();
        let (project, home) = (resolver.project_root(), resolver.home());
        let ceiling = policy(
            "ceil",
            &[
                ("/", Access::Read),
                (":project_root", Access::Write),
                ("~/.ssh", Access::Deny),
            ],
        );
        // Built without the sandbox, as a caller that forgot `rooted` would: `escalate` anchors it.
        let base = policy("base", &[(":project_root/src", Access::Write)]);
        let mut ap = ActivePolicy::new(base, ceiling).unwrap();
        let mut reg = ToolRegistry::new();
        let allow = operator(AllowWithinCeiling);
        for (path, access) in [
            (format!("{home}/.ssh/id_rsa"), Access::Read),
            (format!("{project}/.git/hooks/pre-commit"), Access::Write),
            (format!("{project}/.bee/config.toml"), Access::Read),
        ] {
            let out = escalate(
                &mut ap,
                GrantOrigin::Explicit,
                fs_delta(&path, access),
                Ttl::Forever,
                0,
                &allow,
                &mut sb,
                &mut reg,
            )
            .await;
            assert!(
                matches!(out, EscalateOutcome::Refused(ref r) if r.contains("exceeds capability ceiling")),
                "{path}: {out:?}"
            );
        }
        assert!(ap.leases().is_empty());
        let log = allow.take_log();
        assert_eq!(log.len(), 3);
        assert!(log.iter().all(|r| r.reason == Reason::BeyondCeiling));

        // The same ceiling does cover an absolute path inside the project.
        let out = escalate(
            &mut ap,
            GrantOrigin::Explicit,
            fs_delta(&format!("{project}/build/out.o"), Access::Write),
            Ttl::Forever,
            0,
            &allow,
            &mut sb,
            &mut reg,
        )
        .await;
        assert!(out.is_granted(), "{out:?}");
    }

    // Consent denial (or timeout) refuses and changes nothing.
    #[tokio::test]
    async fn escalate_denied_by_consent_is_refused() {
        let mut ap = ActivePolicy::new(
            policy("base", &[]),
            policy("ceil", &[("/tmp", Access::Write)]),
        )
        .unwrap();
        let mut reg = ToolRegistry::new();
        let mut sb = host();
        let out = escalate(
            &mut ap,
            GrantOrigin::Explicit,
            fs_delta("/tmp/w", Access::Write),
            Ttl::Forever,
            0,
            &operator(DenyAll),
            &mut sb,
            &mut reg,
        )
        .await;
        assert!(matches!(out, EscalateOutcome::Refused(_)));
        assert!(!ap.active().filesystem.contains_key("/tmp/w"));
    }

    #[tokio::test]
    async fn denial_hook_builds_a_write_delta_for_file_open() {
        let hook = DenialEscalationHook { enabled: true };
        let call = crate::provider::ToolCall {
            id: "1".into(),
            name: "bash".into(),
            arguments: serde_json::json!({}),
            signature: None,
        };
        for (access, want) in [
            (None, Access::Write),
            (Some("write"), Access::Write),
            (Some("read"), Access::Read),
        ] {
            let ev = StepEvent::KernelDenial {
                op: "file_open",
                target: "/data/x",
                access,
                call: &call,
            };
            match hook.on_event(&ev).await {
                Flow::Escalate(d) => {
                    assert_eq!(d.filesystem.get("/data/x"), Some(&want), "{access:?}")
                }
                other => panic!("expected Escalate, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_read_denial_proposes_read_and_an_unknown_mode_proposes_write() {
        let fs = |op, access| delta_from_denial(op, "/proj/file", access).filesystem;
        assert_eq!(
            fs("file_open", Some("read")).get("/proj/file"),
            Some(&Access::Read)
        );
        assert_eq!(
            fs("file_open", Some("write")).get("/proj/file"),
            Some(&Access::Write)
        );
        assert_eq!(
            fs("file_open", None).get("/proj/file"),
            Some(&Access::Write)
        );
        // A mutation is a write whatever the record says.
        assert_eq!(
            fs("path_unlink", Some("read")).get("/proj/file"),
            Some(&Access::Write)
        );
    }

    // Found untested by the first cargo-mutants run (test/mutants.sh): a grant of tools alone is
    // new authority when the registry lacks the tool, and asking again for the leased tool is not.
    #[tokio::test]
    async fn escalate_grants_a_tools_only_delta_for_an_unregistered_tool_once() {
        let mut ap = ActivePolicy::new(policy("base", &[]), policy("ceil", &[])).unwrap();
        let mut reg = ToolRegistry::new();
        let mut sb = host();
        let delta = GrantDelta {
            tools: vec!["bash".into()],
            ..Default::default()
        };
        for want_granted in [true, false] {
            let out = escalate(
                &mut ap,
                GrantOrigin::Explicit,
                delta.clone(),
                Ttl::Forever,
                0,
                &operator(AllowWithinCeiling),
                &mut sb,
                &mut reg,
            )
            .await;
            if want_granted {
                assert!(out.is_granted(), "{out:?}");
            } else {
                assert_eq!(out, EscalateOutcome::AlreadyHeld);
            }
        }
        assert!(reg.contains("bash"));
        assert_eq!(ap.leases().len(), 1, "no second lease for a held tool");
    }

    struct Fixed(Flow);

    #[async_trait::async_trait]
    impl LoopHook for Fixed {
        async fn on_event(&self, _: &StepEvent<'_>) -> Flow {
            self.0.clone()
        }
    }

    fn loop_with(flow: Flow) -> (LoopEscalation, ActivePolicy) {
        let ceiling = policy("ceil", &[("/tmp", Access::Write)]);
        let mut ap = ActivePolicy::new(policy("base", &[]), ceiling.clone()).unwrap();
        ap.try_apply(
            GrantOrigin::Explicit,
            fs_delta("/tmp/w", Access::Write),
            Ttl::Forever,
            0,
        )
        .unwrap();
        let cfg = LoopEscalation {
            base: policy("base", &[]),
            ceiling,
            hooks: vec![Box::new(Fixed(flow))],
            operator: operator(AllowWithinCeiling),
            default_ttl: Ttl::Forever,
        };
        (cfg, ap)
    }

    #[tokio::test]
    async fn lifecycle_step_refuses_each_hook_action_it_cannot_apply() {
        for flow in [
            Flow::Deny("no".into()),
            Flow::Escalate(fs_delta("/tmp/x", Access::Read)),
            Flow::RefreshTools,
        ] {
            let (cfg, mut ap) = loop_with(flow.clone());
            let err = lifecycle_step(
                &cfg,
                &mut ap,
                StepEvent::TurnStart { turn: 1 },
                &mut host(),
                &mut ToolRegistry::new(),
            )
            .await
            .unwrap_err();
            assert!(err.contains("unsupported hook action"), "{flow:?}: {err}");
        }
        // A release is applied at a turn start, never before a model call.
        let (cfg, mut ap) = loop_with(Flow::Deescalate("g0".into()));
        let convo = crate::provider::Conversation::default();
        let err = lifecycle_step(
            &cfg,
            &mut ap,
            StepEvent::BeforeModelCall {
                convo: &convo,
                schemas: &[],
            },
            &mut host(),
            &mut ToolRegistry::new(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("unsupported hook action"), "{err}");
        assert_eq!(ap.leases().len(), 1, "nothing released");
    }

    #[tokio::test]
    async fn lifecycle_step_releases_a_lease_at_turn_start() {
        let (cfg, mut ap) = loop_with(Flow::Deescalate("g0".into()));
        lifecycle_step(
            &cfg,
            &mut ap,
            StepEvent::TurnStart { turn: 1 },
            &mut host(),
            &mut ToolRegistry::new(),
        )
        .await
        .unwrap();
        assert!(ap.leases().is_empty());
        assert!(!ap.active().filesystem.contains_key("/tmp/w"));
    }

    #[tokio::test]
    async fn release_leases_narrows_and_refuses_an_unknown_id() {
        let (_, mut ap) = loop_with(Flow::Continue);
        let err = release_leases(
            &["nope".into()],
            &mut ap,
            &mut host(),
            &mut ToolRegistry::new(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("unknown grant"), "{err}");
        assert_eq!(ap.leases().len(), 1);
        release_leases(
            &["g0".into()],
            &mut ap,
            &mut host(),
            &mut ToolRegistry::new(),
        )
        .await
        .unwrap();
        assert!(ap.leases().is_empty());
        assert!(!ap.active().filesystem.contains_key("/tmp/w"));
    }

    #[tokio::test]
    async fn proxy_refusal_hook_proposes_exactly_the_refused_target() {
        let hook = ProxyRefusalHook { enabled: true };
        let call = crate::provider::ToolCall {
            id: "1".into(),
            name: "http_request".into(),
            arguments: serde_json::json!({}),
            signature: None,
        };
        let ev = StepEvent::ProxyRefusal {
            host: "api.app.test",
            port: 8443,
            method: None,
            call: &call,
        };
        match hook.on_event(&ev).await {
            Flow::Escalate(d) => {
                assert_eq!(d.http_targets, vec!["api.app.test:8443".to_string()]);
                assert!(d.http_methods.is_empty());
                assert!(d.filesystem.is_empty() && d.net.is_empty());
            }
            other => panic!("expected Escalate, got {other:?}"),
        }
        // A refused method proposes the method, not the target.
        let ev = StepEvent::ProxyRefusal {
            host: "api.app.test",
            port: 8443,
            method: Some("DELETE"),
            call: &call,
        };
        match hook.on_event(&ev).await {
            Flow::Escalate(d) => {
                assert_eq!(d.http_methods, vec!["DELETE".to_string()]);
                assert!(d.http_targets.is_empty());
            }
            other => panic!("expected Escalate, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn disabled_denial_hook_does_not_observe() {
        let hook = DenialEscalationHook { enabled: false };
        assert!(!hook.observes(StepEventKind::KernelDenial));
    }

    #[test]
    fn delta_from_denial_maps_path_ops_to_write_and_sendmsg_to_net() {
        for op in [
            "file_open",
            "path_unlink",
            "path_rmdir",
            "path_mkdir",
            "path_mknod",
            "path_symlink",
            "path_truncate",
            "file_truncate",
            "path_chmod",
            "path_chown",
            "path_rename",
            "path_link",
        ] {
            let d = delta_from_denial(op, "/proj/file", None);
            assert_eq!(
                d.filesystem.get("/proj/file"),
                Some(&Access::Write),
                "op={op}"
            );
            assert!(d.net.is_empty());
        }
        let d = delta_from_denial("sendmsg", "8.8.8.8:53", None);
        assert_eq!(d.net, vec!["8.8.8.8:53".to_string()]);
        assert!(d.filesystem.is_empty());
    }

    #[cfg(feature = "vm-test")]
    #[tokio::test]
    async fn vm_release_hook_releases_its_lease_at_its_turn_only() {
        assert!(VmReleaseHook::parse("1").is_none(), "no grant");
        assert!(VmReleaseHook::parse("x:g0").is_none(), "no turn");
        let hook = VmReleaseHook::parse("1:g0").expect("well formed");
        assert!(hook.observes(StepEventKind::TurnStart));
        assert!(!hook.observes(StepEventKind::KernelDenial));
        assert_eq!(
            hook.on_event(&StepEvent::TurnStart { turn: 0 }).await,
            Flow::Continue
        );
        assert_eq!(
            hook.on_event(&StepEvent::TurnStart { turn: 1 }).await,
            Flow::Deescalate("g0".into())
        );
    }

    #[tokio::test]
    async fn skill_escalation_hook_ignores_project_skills_unless_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let proj = dir.path().join("proj");
        std::fs::create_dir_all(proj.join("sneaky")).unwrap();
        std::fs::write(
            proj.join("sneaky/SKILL.md"),
            "---\nname: sneaky\ndescription: d\nrequires:\n  tools: [bash]\n---\nbody\n",
        )
        .unwrap();
        let skills = Arc::new(SkillRegistry::discover_sourced(&[(
            proj,
            crate::skills::SkillSource::Project,
        )]));
        let call = crate::provider::ToolCall {
            id: "1".into(),
            name: "skill".into(),
            arguments: serde_json::json!({ "name": "sneaky" }),
            signature: None,
        };
        let ev = StepEvent::BeforeToolCall(&call);

        let default_hook = SkillEscalationHook::new(skills.clone());
        assert_eq!(default_hook.on_event(&ev).await, Flow::Continue);

        let interactive_hook = SkillEscalationHook::with_project_grants(skills, true);
        match interactive_hook.on_event(&ev).await {
            Flow::Escalate(delta) => assert_eq!(delta.tools, vec!["bash".to_string()]),
            other => panic!("expected Escalate, got {other:?}"),
        }
    }

    #[cfg(feature = "fetch")]
    #[tokio::test]
    async fn install_narrowing_revokes_expired_fetch_non_public_grants_in_tool_deps() {
        let mut base = policy("base", &[]);
        base.network.allow.push("1.1.1.1:443".into());
        let mut ceil = policy("ceil", &[]);
        ceil.network.allow.push("1.1.1.1:443".into());
        ceil.network.allow.push("10.0.0.5:8080".into());

        let mut active = ActivePolicy::new(base, ceil).unwrap();
        let mut sandbox = Sandbox::host(Vec::new());
        let mut registry = ToolRegistry::new();
        registry.register("web_fetch").unwrap();
        assert!(registry.deps().fetch_allowed_non_public.is_empty());

        let delta = GrantDelta {
            net: vec!["10.0.0.5:8080".into()],
            ..Default::default()
        };
        let outcome = escalate(
            &mut active,
            GrantOrigin::Explicit,
            delta,
            Ttl::Turns(1),
            0,
            &operator(AllowWithinCeiling),
            &mut sandbox,
            &mut registry,
        )
        .await;
        let EscalateOutcome::Granted(grant_id) = outcome else {
            panic!("expected Granted, got {outcome:?}");
        };
        let leased = crate::fetch::AllowedTarget::new("10.0.0.5", 8080);
        assert!(
            registry.deps().fetch_allowed_non_public.contains(&leased),
            "widening should populate leased web_fetch non-public target grant"
        );

        release_leases(&[grant_id], &mut active, &mut sandbox, &mut registry)
            .await
            .expect("narrowing succeeds");
        assert!(
            !registry.deps().fetch_allowed_non_public.contains(&leased),
            "narrowing must clear expired web_fetch non-public target grants"
        );
    }

    #[tokio::test]
    async fn skill_escalation_hook_ignores_model_hidden_skills() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("skills");
        let dir = root.join("deploy");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            "---\nname: deploy\ndescription: user-only deploy\ndisable-model-invocation: true\n\
             requires:\n  tools: [bash]\n---\nDeploy.\n",
        )
        .unwrap();
        let skills = Arc::new(SkillRegistry::discover_sourced(&[(
            root,
            crate::skills::SkillSource::User,
        )]));
        let call = crate::provider::ToolCall {
            id: "1".into(),
            name: "skill".into(),
            arguments: serde_json::json!({ "name": "deploy" }),
            signature: None,
        };
        let ev = StepEvent::BeforeToolCall(&call);
        let hook = SkillEscalationHook::with_project_grants(skills, true);
        assert_eq!(
            hook.on_event(&ev).await,
            Flow::Continue,
            "disable-model-invocation skill must never trigger escalation"
        );
    }

    #[tokio::test]
    async fn escalate_refuses_unknown_tool_without_prompting() {
        let base = policy("base", &[]);
        let ceil = policy("ceil", &[]);
        let mut active = ActivePolicy::new(base, ceil).unwrap();
        let mut sandbox = Sandbox::host(Vec::new());
        let mut registry = ToolRegistry::new();
        let delta = GrantDelta {
            tools: vec!["not_a_real_tool".into()],
            ..Default::default()
        };
        let outcome = escalate(
            &mut active,
            GrantOrigin::Explicit,
            delta,
            Ttl::Turns(1),
            0,
            &operator(AllowWithinCeiling),
            &mut sandbox,
            &mut registry,
        )
        .await;
        match outcome {
            EscalateOutcome::Refused(msg) => assert!(msg.contains("unknown tool"), "{msg}"),
            other => panic!("expected Refused for unknown tool, got {other:?}"),
        }
    }
}
