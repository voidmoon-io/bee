//! The steps of building a session that each entry point used to do its own way (024 R5): resolving
//! skill grants, the `[policy.http]` advisory check, the scanner report directory, and the sandbox.

use bee_core::{Access, Policy};

use super::spec::{BuildError, Enforcement, SessionSpec, SystemParts};
use crate::sandbox::Sandbox;
use crate::skills::{Skill, SkillRegistry};

/// A policy granting nothing, used when a session has none.
pub(crate) fn empty_policy() -> Policy {
    Policy {
        defaults: Default::default(),
        name: "none".to_string(),
        description: None,
        mode: bee_core::Mode::default(),
        filesystem: std::collections::BTreeMap::new(),
        exec: Default::default(),
        network: Default::default(),
        exfiltration: Default::default(),
        http: None,
        siem: None,
        honeytoken: None,
        limits: Default::default(),
    }
}

/// Start-up skill grants and their outcome.
pub(super) struct Grants {
    /// The policy to compile: the spec's, widened by approved grants, skill directories and the
    /// scanner report directory. Empty when the spec has no policy.
    pub policy: Policy,
    /// Tools approved skills asked for.
    pub tools: Vec<String>,
    pub granted: Vec<String>,
    pub refused: Vec<(String, String)>,
}

/// Resolve every discovered skill's `requires` against the policy and ceiling, asking the spec's
/// operator about each within-ceiling request (006). Without a policy there is nothing to widen,
/// and nothing is asked. With one, each skill directory becomes readable, so bundled resources
/// resolve, and a granted scanner's report directory becomes writable (FR-010).
pub(super) async fn resolve_grants(spec: &SessionSpec, skills: &SkillRegistry) -> Grants {
    let Some(base) = &spec.policy else {
        return Grants {
            policy: empty_policy(),
            tools: Vec::new(),
            granted: Vec::new(),
            refused: Vec::new(),
        };
    };
    let ceiling = spec.ceiling.clone().unwrap_or_else(|| base.clone());
    let skill_refs: Vec<&Skill> = skills.iter().collect();
    let mut outcome =
        crate::skills::resolve_grants(&skill_refs, base, &ceiling, &spec.operator).await;
    // Declaring a skills root authorizes reading it: read, never write — a skill's files are inputs.
    // Never carve out a project skill directory over an explicit `Access::Deny` in the policy.
    for s in &skill_refs {
        if s.source == crate::skills::SkillSource::Project
            && policy_explicitly_denies_path(&outcome.policy, &s.dir, &spec.workdir)
        {
            continue;
        }
        if let Some(dir) = s.dir.to_str() {
            outcome
                .policy
                .filesystem
                .entry(dir.to_string())
                .or_insert(Access::Read);
        }
    }
    widen_for_scanner_reports(&mut outcome.policy, &spec.security);
    Grants {
        policy: outcome.policy,
        tools: outcome.tools,
        granted: outcome.granted,
        refused: outcome.refused,
    }
}

/// True when `policy.filesystem` declares an explicit `Access::Deny` on `target` or one of its
/// ancestor prefixes (expanding `:project_root` against `workdir`).
pub(super) fn policy_explicitly_denies_path(
    policy: &Policy,
    target: &std::path::Path,
    workdir: &std::path::Path,
) -> bool {
    let target_canon = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let workdir_canon = (!workdir.as_os_str().is_empty())
        .then(|| std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf()));
    policy.filesystem.iter().any(|(raw, access)| {
        if *access != Access::Deny {
            return false;
        }
        let expanded = if raw == ":project_root" {
            match &workdir_canon {
                Some(w) => w.clone(),
                None => return false,
            }
        } else if let Some(rest) = raw.strip_prefix(":project_root/") {
            match &workdir_canon {
                Some(w) => w.join(rest),
                None => return false,
            }
        } else {
            std::path::PathBuf::from(raw)
        };
        let rule_canon = std::fs::canonicalize(&expanded).unwrap_or(expanded);
        target.starts_with(&rule_canon) || target_canon.starts_with(&rule_canon)
    })
}

/// Granting a scanner authorizes the report exchange the scan is made of (017, FR-010).
///
/// The two-child pipeline has the scanner write SARIF to `.bee/scan/` and `bee sarif-worker` read it
/// back — both tool children, both under the scope. But `:project_root/.bee` is a default protection
/// (`PROTECTED_DEFAULTS`): bee's own state is denied to tool children. So a resolved scanner grant
/// widens the policy by exactly one subtree; more-specific-wins carves `.bee/scan` out while the rest
/// of `.bee` — `findings/` above all — stays denied. Applied for every entry point: the REPL used to
/// skip it, so `scan` failed there under enforcement.
pub(super) fn widen_for_scanner_reports(
    policy: &mut Policy,
    security: &crate::security::SecurityConfig,
) {
    #[cfg(feature = "scanners")]
    {
        if crate::scanners::grants_from_policy(Some(policy), security).is_empty() {
            return;
        }
        policy
            .filesystem
            .entry(format!(":project_root/{}", crate::tools::scanner::SCAN_DIR))
            .or_insert(Access::Write);
    }
    #[cfg(not(feature = "scanners"))]
    {
        let _ = (policy, security);
    }
}

/// The `[policy.http]` advisory check, the one copy for every entry point (FR-011).
///
/// `Ok(None)`: no interception, or interception the kernel backs. `Ok(Some(reason))`: interception
/// enforced by the proxy alone, which the operator accepted with `--http-scope-advisory`. `Err`: the
/// build cannot intercept, or the operator has not accepted the advisory mode.
pub fn http_advisory(
    policy: &Policy,
    enforcement: Enforcement,
    accepted: bool,
) -> Result<Option<String>, BuildError> {
    if !policy.http.as_ref().is_some_and(|h| h.is_active()) {
        return Ok(None);
    }
    #[cfg(not(feature = "intercept"))]
    {
        let _ = (enforcement, accepted);
        Err(BuildError(
            "the policy declares [policy.http] targets, but bee was built without --features \
             intercept; refusing to run its tools with an unenforced scope"
                .into(),
        ))
    }
    #[cfg(feature = "intercept")]
    {
        let kernel_scope = enforcement == Enforcement::Kernel;
        match crate::intercept::session::advisory_reason(policy, kernel_scope) {
            Some(reason) if !accepted => Err(BuildError(
                crate::intercept::session::advisory_refusal(&reason),
            )),
            other => Ok(other),
        }
    }
}

/// The `[policy.siem]` advisory check, shared across every entry point (MOON-361).
///
/// `Ok(None)`: no `[policy.siem]`, or a kernel-enforced SIEM worker scope. `Ok(Some(reason))`:
/// SIEM worker running in advisory mode accepted via `--siem-scope-advisory`. `Err`: the build
/// lacks `--features purple`, or the operator has not accepted advisory mode.
pub fn siem_advisory(
    policy: &Policy,
    enforcement: Enforcement,
    accepted: bool,
) -> Result<Option<String>, BuildError> {
    if policy.siem.is_none() {
        return Ok(None);
    }
    #[cfg(not(feature = "purple"))]
    {
        let _ = (enforcement, accepted);
        Err(BuildError(
            "the policy declares [policy.siem], but bee was built without --features purple; \
             refusing to run with an inactive telemetry policy"
                .into(),
        ))
    }
    #[cfg(feature = "purple")]
    {
        let kernel_scope = enforcement == Enforcement::Kernel;
        match crate::siem::session::advisory_reason(policy, kernel_scope) {
            Some(reason) if !accepted => {
                Err(BuildError(crate::siem::session::advisory_refusal(&reason)))
            }
            other => Ok(other),
        }
    }
}

/// The interception setup a sandbox was built with: `Some` when `[policy.http]` is active.
#[cfg(feature = "intercept")]
pub(super) type HttpPrepared = Option<crate::intercept::session::Prepared>;
#[cfg(not(feature = "intercept"))]
pub(super) type HttpPrepared = Option<std::convert::Infallible>;

/// `s` reduced to `[A-Za-z0-9-]`, for scope and session names.
pub(crate) fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

fn resolver_for(workdir: &std::path::Path) -> Result<bee_userspace::SystemResolver, String> {
    if workdir.as_os_str().is_empty() {
        Ok(bee_userspace::SystemResolver::current())
    } else {
        bee_userspace::SystemResolver::with_root(workdir)
            .map_err(|e| format!("policy compile: {e}"))
    }
}

/// Build the sandbox the session's tools run in: an eBPF kernel scope, a Landlock + seccomp
/// sandbox, a macOS Seatbelt sandbox, or a host sandbox. With `[policy.http]` active the proxy
/// listener is bound first, the proxy port becomes the tool scope's only network rule, and (under
/// eBPF enforcement) the proxy scope is attached; the caller starts the worker.
pub(super) fn build_sandbox(
    spec: &SessionSpec,
    policy: &Policy,
    scope_id: &str,
    #[cfg_attr(
        not(any(feature = "intercept", feature = "enforce")),
        allow(unused_variables)
    )]
    system: &SystemParts,
) -> Result<(Sandbox, HttpPrepared), String> {
    let (mut sandbox, prepared) = build_backend_sandbox(spec, policy, scope_id, system)?;
    // The root the policy was just compiled against: a reload and a subagent's scope reuse it.
    sandbox.set_policy_root(Some(spec.workdir.clone()));
    Ok((sandbox, prepared))
}

fn build_backend_sandbox(
    spec: &SessionSpec,
    policy: &Policy,
    scope_id: &str,
    #[cfg_attr(
        not(any(feature = "intercept", feature = "enforce")),
        allow(unused_variables)
    )]
    system: &SystemParts,
) -> Result<(Sandbox, HttpPrepared), String> {
    match spec.enforcement {
        Enforcement::Kernel => {
            #[cfg(feature = "enforce")]
            let supervisor = system.supervisor.clone();
            #[cfg(not(feature = "enforce"))]
            let supervisor = None;
            kernel_sandbox(
                &spec.workdir,
                policy,
                scope_id,
                spec.strip_env.clone(),
                supervisor,
            )
        }
        Enforcement::Landlock => {
            landlock_sandbox(&spec.workdir, policy, spec.strip_env.clone(), system)
        }
        Enforcement::Seatbelt => {
            seatbelt_sandbox(&spec.workdir, policy, spec.strip_env.clone(), system)
        }
        Enforcement::Host => {
            let prepared = prepare_advisory_http(&spec.workdir, policy, system)?;
            Ok((Sandbox::host(spec.strip_env.clone()), prepared))
        }
    }
}

#[cfg_attr(not(feature = "intercept"), allow(unused_variables))]
fn prepare_advisory_http(
    workdir: &std::path::Path,
    policy: &Policy,
    system: &SystemParts,
) -> Result<HttpPrepared, String> {
    #[cfg(feature = "intercept")]
    {
        if policy.http.as_ref().is_some_and(|h| h.is_active()) {
            let resolver = crate::intercept::session::WithHosts {
                system: resolver_for(workdir)?,
                hosts: &system.hosts,
            };
            return match &system.worker_exe {
                Some(exe) => crate::intercept::session::prepare_for(policy, &resolver, exe.clone()),
                None => crate::intercept::session::prepare(policy, &resolver),
            };
        }
        Ok(None)
    }
    #[cfg(not(feature = "intercept"))]
    {
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn landlock_sandbox(
    workdir: &std::path::Path,
    policy: &Policy,
    strip_env: Vec<String>,
    system: &SystemParts,
) -> Result<(Sandbox, HttpPrepared), String> {
    let resolver = resolver_for(workdir)?;
    let prepared = prepare_advisory_http(workdir, policy, system)?;
    #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
    let mut compiled = policy
        .compile(&resolver)
        .map_err(|e| format!("policy compile: {e}"))?;
    #[cfg(feature = "intercept")]
    if let Some(p) = &prepared {
        compiled = p.tool_policy(compiled);
    }
    let compiled = crate::tools::exec::tool_scope(compiled)?;
    let mut plan = bee_userspace::LandlockPlan::prepare_host(&compiled)
        .map_err(|e| format!("landlock plan: {e}"))?;
    if let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) {
        plan = plan.with_harness_exe(exe);
    }
    let sandbox = Sandbox::landlock(plan, workdir.to_path_buf(), strip_env);
    Ok((sandbox, prepared))
}

#[cfg(not(target_os = "linux"))]
fn landlock_sandbox(
    _workdir: &std::path::Path,
    _policy: &Policy,
    _strip_env: Vec<String>,
    _system: &SystemParts,
) -> Result<(Sandbox, HttpPrepared), String> {
    Err("Landlock enforcement is only supported on Linux".into())
}

#[cfg(target_os = "macos")]
fn seatbelt_sandbox(
    workdir: &std::path::Path,
    policy: &Policy,
    strip_env: Vec<String>,
    system: &SystemParts,
) -> Result<(Sandbox, HttpPrepared), String> {
    let resolver = resolver_for(workdir)?;
    let prepared = prepare_advisory_http(workdir, policy, system)?;
    #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
    let mut compiled = policy
        .compile(&resolver)
        .map_err(|e| format!("policy compile: {e}"))?;
    #[cfg(feature = "intercept")]
    if let Some(p) = &prepared {
        compiled = p.tool_policy(compiled);
    }
    let compiled = crate::tools::exec::tool_scope(compiled)?;
    let harness_exe = std::env::current_exe().and_then(|p| p.canonicalize()).ok();
    let plan = bee_userspace::SeatbeltPlan::prepare_with_harness(&compiled, harness_exe.as_deref())
        .map_err(|e| format!("seatbelt plan: {e}"))?;
    let sandbox = Sandbox::seatbelt(plan, workdir.to_path_buf(), harness_exe, strip_env);
    Ok((sandbox, prepared))
}

#[cfg(not(target_os = "macos"))]
fn seatbelt_sandbox(
    _workdir: &std::path::Path,
    _policy: &Policy,
    _strip_env: Vec<String>,
    _system: &SystemParts,
) -> Result<(Sandbox, HttpPrepared), String> {
    Err("Seatbelt enforcement is only supported on macOS".into())
}

#[cfg(feature = "enforce")]
pub(crate) fn kernel_sandbox(
    workdir: &std::path::Path,
    policy: &Policy,
    scope_id: &str,
    strip_env: Vec<String>,
    supervisor: Option<crate::supervisor::Supervisor>,
) -> Result<(Sandbox, HttpPrepared), String> {
    use bee_userspace::{EnforcementPlan, ScopeMode};

    let resolver = resolver_for(workdir)?;
    // 019: bind the proxy listener and compile the proxy scope *before* the tool policy, whose only
    // network rule becomes the proxy port.
    #[cfg(feature = "intercept")]
    let prepared = crate::intercept::session::prepare(policy, &resolver)?;
    #[cfg(not(feature = "intercept"))]
    let prepared: HttpPrepared = None;
    #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
    let mut compiled = policy
        .compile(&resolver)
        .map_err(|e| format!("policy compile: {e}"))?;
    #[cfg(feature = "intercept")]
    if let Some(p) = &prepared {
        compiled = p.tool_policy(compiled);
    }
    let compiled = crate::tools::exec::tool_scope(compiled)?;
    let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce)
        .map_err(|e| format!("enforcement plan: {e}"))?;
    // The session's enforcement owner (018) — its own, or the process's when several sessions share
    // one engine (026). The sandbox's scope handle keeps it, and so the engine's programs, alive for
    // the whole session.
    let supervisor = match supervisor {
        Some(s) => s,
        None => crate::supervisor::Supervisor::start()?,
    };
    let scope = supervisor.create_scope(scope_id, scope_id, None, &plan)?;
    // The proxy scope is created on the same supervisor, as the tool scope's child (019 P4).
    #[cfg(feature = "intercept")]
    let sidecar = match &prepared {
        Some(p) => Some(
            crate::intercept::session::attach_sidecar(&scope, &p.compiled).inspect_err(|_| {
                let _ = scope.teardown();
            })?,
        ),
        None => None,
    };
    #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
    let mut sandbox = Sandbox::enforced(scope, strip_env);
    #[cfg(feature = "intercept")]
    if let Some(sc) = sidecar {
        sandbox = sandbox.with_sidecar(sc).map_err(|(sb, sc, e)| {
            let _ = sc.handle().teardown();
            let _ = sb.teardown();
            e.to_string()
        })?;
    }
    Ok((sandbox, prepared))
}

/// Without the feature there is no kernel scope to build; [`super::spec::refuse_unsupported`] refuses
/// `Enforcement::Kernel` before this point.
#[cfg(not(feature = "enforce"))]
fn kernel_sandbox(
    _workdir: &std::path::Path,
    _policy: &Policy,
    _scope_id: &str,
    _strip_env: Vec<String>,
    _supervisor: Option<std::convert::Infallible>,
) -> Result<(Sandbox, HttpPrepared), String> {
    Err("kernel enforcement is not compiled into this bee".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::Resolver;

    #[test]
    fn resolver_for_uses_workdir_when_set_and_falls_back_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let canon = dir.path().canonicalize().unwrap();

        let with_dir = resolver_for(dir.path()).unwrap();
        assert_eq!(with_dir.project_root(), canon.to_str().unwrap());

        let mut p = empty_policy();
        p.filesystem.insert(":project_root".into(), Access::Write);
        let compiled = p.compile(&with_dir).unwrap();
        let expected_git = format!("{}/.git", canon.display()).into_bytes();
        assert!(compiled.fs.iter().any(|rule| matches!(
            rule,
            bee_core::FsPrimitive::Prefix { path, .. } if path == &expected_git
        )));

        let fallback = resolver_for(std::path::Path::new("")).unwrap();
        assert_eq!(
            fallback.project_root(),
            bee_userspace::SystemResolver::current().project_root()
        );
    }
}
