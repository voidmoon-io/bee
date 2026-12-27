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
        wire: None,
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
/// and nothing is asked. When both a policy and a ceiling are present, the base policy is first
/// attenuated against the ceiling (`ceiling.derive(base)`) so every subsequent step — advisories,
/// sandbox compilation, Interceptor, SIEM, MCP, guidance, and lessons — operates strictly within
/// the ceiling. With a policy, each skill directory becomes readable, so bundled resources resolve,
/// and a granted scanner's report directory becomes writable (FR-010).
pub(super) async fn resolve_grants(
    spec: &SessionSpec,
    skills: &SkillRegistry,
) -> Result<Grants, String> {
    let Some(base) = &spec.policy else {
        return Ok(Grants {
            policy: empty_policy(),
            tools: Vec::new(),
            granted: Vec::new(),
            refused: Vec::new(),
        });
    };
    // The root `build_sandbox` compiles the policy against: the ceiling is checked against the same
    // paths the kernel is given.
    let resolver = crate::grants::resolver_at(Some(&spec.workdir))?;
    let (effective_base, ceiling) = match &spec.ceiling {
        Some(c) => {
            let derived = c
                .derive(&resolver, base.clone())
                .map_err(|e| format!("policy exceeds capability ceiling: {e}"))?;
            (derived, c.clone())
        }
        None => (base.clone(), base.clone()),
    };
    let skill_refs: Vec<&Skill> = skills.iter().collect();
    let mut outcome = crate::skills::resolve_grants(
        &skill_refs,
        &effective_base,
        &ceiling,
        &spec.operator,
        &bee_core::PathAnchors::of(&resolver),
    )
    .await;
    // Declaring a skills root authorizes reading it: read, never write — a skill's files are inputs.
    // Never carve out a project skill directory over an explicit `Access::Deny` in either the
    // effective policy or the ceiling.
    for s in &skill_refs {
        if s.source == crate::skills::SkillSource::Project
            && (policy_explicitly_denies_path(&outcome.policy, &s.dir, &spec.workdir)
                || policy_explicitly_denies_path(&ceiling, &s.dir, &spec.workdir))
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
    protect_findings_dir(
        &mut outcome.policy,
        spec.security.findings_dir.as_deref(),
        &spec.workdir,
    );
    Ok(Grants {
        policy: outcome.policy,
        tools: outcome.tools,
        granted: outcome.granted,
        refused: outcome.refused,
    })
}

/// True when `policy.filesystem` declares an explicit `Access::Deny` on `target` or one of its
/// ancestor prefixes (expanding `:project_root`, `~/`, and trailing `/*` / `/**` globs against
/// `workdir`).
pub(super) fn policy_explicitly_denies_path(
    policy: &Policy,
    target: &std::path::Path,
    workdir: &std::path::Path,
) -> bool {
    let target_lex = normalize_lexical(target);
    let target_canon = canonical_with_tail(target);
    let workdir_lex = (!workdir.as_os_str().is_empty()).then(|| normalize_lexical(workdir));
    let workdir_canon = (!workdir.as_os_str().is_empty()).then(|| canonical_with_tail(workdir));
    policy.filesystem.iter().any(|(raw, access)| {
        if *access != Access::Deny {
            return false;
        }
        let forms =
            resolve_policy_rule_forms(raw, workdir_lex.as_deref(), workdir_canon.as_deref());
        forms.iter().any(|rule| {
            target.starts_with(rule)
                || target_lex.starts_with(rule)
                || target_canon.starts_with(rule)
        })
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

/// Normalize `.` and `..` components lexically without touching the filesystem.
fn normalize_lexical(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(c.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Resolve the deepest existing ancestor via `canonicalize` and re-append any not-yet-created tail.
fn canonical_with_tail(path: &std::path::Path) -> std::path::PathBuf {
    let mut cur = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut full = canon;
            for part in tail.into_iter().rev() {
                full.push(part);
            }
            return normalize_lexical(&full);
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) if parent != cur => {
                tail.push(name);
                cur = parent;
            }
            _ => return normalize_lexical(path),
        }
    }
}

fn resolve_policy_rule_forms(
    raw: &str,
    workdir_lex: Option<&std::path::Path>,
    workdir_canon: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    let trimmed = raw
        .strip_suffix("/**")
        .or_else(|| raw.strip_suffix("/*"))
        .unwrap_or(raw);
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if trimmed == ":project_root" {
        if let Some(w) = workdir_lex {
            roots.push(w.to_path_buf());
        }
        if let Some(w) = workdir_canon {
            if !roots.contains(&w.to_path_buf()) {
                roots.push(w.to_path_buf());
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix(":project_root/") {
        if let Some(w) = workdir_lex {
            roots.push(w.join(rest));
        }
        if let Some(w) = workdir_canon {
            let p = w.join(rest);
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
    } else if trimmed == "~" || trimmed.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
            let p = if let Some(rest) = trimmed.strip_prefix("~/") {
                home.join(rest)
            } else {
                home
            };
            roots.push(p);
        }
    } else {
        roots.push(std::path::PathBuf::from(trimmed));
    }

    let mut out = Vec::new();
    for p in roots {
        let lex = normalize_lexical(&p);
        if !out.contains(&lex) {
            out.push(lex);
        }
        let canon = canonical_with_tail(&p);
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

/// Deny tool-scope access to a custom `[security] findings_dir` (and its `<findings_dir>/lessons`
/// subdirectory), matching the `PROTECTED_DEFAULTS` guarantee for `.bee/findings`.
///
/// Human verdicts in the finding ledger are never writable by an agent (`CONTEXT.md`). When the
/// operator moves the ledger outside `.bee/` via `[security] findings_dir`, removing any subpath
/// grants beneath it and installing `Access::Deny` in both the active policy and the escalation
/// ceiling keeps tool children — including `bee findings adjudicate` — from modifying it.
pub(super) fn protect_findings_dir(
    policy: &mut Policy,
    findings_dir: Option<&std::path::Path>,
    workdir: &std::path::Path,
) {
    let Some(raw_dir) = findings_dir else {
        return;
    };
    if raw_dir.as_os_str().is_empty() {
        return;
    }
    let workdir_lex = if workdir.as_os_str().is_empty() {
        std::env::current_dir().ok().map(|p| normalize_lexical(&p))
    } else if workdir.is_absolute() {
        Some(normalize_lexical(workdir))
    } else {
        std::env::current_dir()
            .ok()
            .map(|cwd| normalize_lexical(&cwd.join(workdir)))
    };
    let workdir_canon = workdir_lex.as_deref().map(canonical_with_tail);

    let abs = if raw_dir.is_absolute() {
        raw_dir.to_path_buf()
    } else if let Some(base) = &workdir_lex {
        base.join(raw_dir)
    } else {
        raw_dir.to_path_buf()
    };
    let lex = normalize_lexical(&abs);
    let canon = canonical_with_tail(&abs);
    let mut protected = vec![lex.clone()];
    if canon != lex {
        protected.push(canon);
    }

    // Strip any subpath rules beneath `findings_dir` so longest-prefix match cannot carve out
    // write/read access to `ledger.jsonl`, `view.json`, or `lessons/` over the directory Deny.
    policy.filesystem.retain(|raw_key, _| {
        let forms =
            resolve_policy_rule_forms(raw_key, workdir_lex.as_deref(), workdir_canon.as_deref());
        !forms
            .iter()
            .any(|form| protected.iter().any(|prot| form.starts_with(prot)))
    });

    for prot in protected {
        if let Some(s) = prot.to_str() {
            policy.filesystem.insert(s.to_string(), Access::Deny);
        }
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

    #[test]
    fn custom_findings_dir_is_denied_and_strips_conflicting_subpath_rules() {
        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().join("repo");
        let custom_findings = dir.path().join("external-findings");
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::create_dir_all(custom_findings.join("lessons")).unwrap();

        let mut p = empty_policy();
        p.filesystem
            .insert(dir.path().to_string_lossy().into_owned(), Access::Write);
        p.filesystem.insert(
            custom_findings
                .join("ledger.jsonl")
                .to_string_lossy()
                .into_owned(),
            Access::Write,
        );
        p.filesystem.insert(
            custom_findings
                .join("lessons")
                .to_string_lossy()
                .into_owned(),
            Access::Write,
        );

        protect_findings_dir(&mut p, Some(&custom_findings), &workdir);

        let canon_findings = custom_findings.canonicalize().unwrap();
        let canon_str = canon_findings.to_string_lossy().into_owned();
        assert_eq!(
            p.filesystem.get(&canon_str),
            Some(&Access::Deny),
            "custom findings_dir must be denied: {:?}",
            p.filesystem
        );
        assert!(
            !p.filesystem
                .keys()
                .any(|k| k.contains("ledger.jsonl") || k.contains("lessons")),
            "subpath grants beneath findings_dir must be stripped: {:?}",
            p.filesystem
        );

        let resolver = resolver_for(&workdir).unwrap();
        let compiled = p.compile(&resolver).unwrap();
        assert!(
            compiled.fs.iter().any(|rule| matches!(
                rule,
                bee_core::FsPrimitive::Prefix { path, mode, .. }
                    if path == canon_str.as_bytes() && *mode == Access::Deny.to_bits()
            )),
            "compiled policy must deny custom findings_dir"
        );
    }

    #[test]
    fn relative_findings_dir_resolves_against_workdir_and_strips_project_root_subpaths() {
        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().join("repo");
        std::fs::create_dir_all(workdir.join("audit-state")).unwrap();

        let mut p = empty_policy();
        p.filesystem.insert(":project_root".into(), Access::Write);
        p.filesystem.insert(
            ":project_root/audit-state/ledger.jsonl".into(),
            Access::Write,
        );

        protect_findings_dir(&mut p, Some(std::path::Path::new("audit-state")), &workdir);

        assert!(
            !p.filesystem
                .contains_key(":project_root/audit-state/ledger.jsonl"),
            "conflicting :project_root subpath under relative findings_dir must be removed"
        );
        let canon = workdir.join("audit-state").canonicalize().unwrap();
        assert_eq!(
            p.filesystem.get(canon.to_str().unwrap()),
            Some(&Access::Deny)
        );
    }

    #[tokio::test]
    async fn resolve_grants_attenuates_base_against_ceiling_and_refuses_widening() {
        let dir = tempfile::tempdir().unwrap();
        let mut base = empty_policy();
        base.filesystem.insert(":project_root".into(), Access::Read);

        let mut ceiling = empty_policy();
        ceiling
            .filesystem
            .insert(":project_root".into(), Access::Read);
        ceiling.filesystem.insert("/secret".into(), Access::Deny);
        ceiling.network.allow.push("api.example.com:443".into());

        let spec = crate::session::SessionSpec {
            entry: crate::session::EntryPoint::Headless,
            label: "attenuate".into(),
            policy: Some(base),
            ceiling: Some(ceiling.clone()),
            enforcement: crate::session::Enforcement::Host,
            tools: vec!["read_file".into()],
            ctf_flag: None,
            skill_roots: Vec::new(),
            mcp: Default::default(),
            security: Default::default(),
            siem: Default::default(),
            workdir: dir.path().to_path_buf(),
            system_prompt: String::new(),
            project_guidance: false,
            strip_env: Vec::new(),
            http_scope_advisory: false,
            siem_scope_advisory: false,
            lease_turns: None,
            operator: crate::operator::Operator::autonomous(std::sync::Arc::new(
                crate::operator::NullOutput,
            )),
            prebuilt_sandbox: None,
            models: Default::default(),
            hooks: Default::default(),
        };

        let grants = match resolve_grants(&spec, &SkillRegistry::default()).await {
            Ok(g) => g,
            Err(e) => panic!("valid sub-policy should attenuate cleanly: {e}"),
        };
        assert_eq!(
            grants.policy.network.allow,
            vec!["api.example.com:443".to_string()],
            "attenuated policy must inherit ceiling's network allowlist"
        );
        assert_eq!(
            grants.policy.filesystem.get("/secret"),
            Some(&Access::Deny),
            "attenuated policy must inherit ceiling's explicit deny"
        );

        // A requested base that widens beyond the ceiling is refused before any scope exists.
        let mut wide = empty_policy();
        wide.filesystem.insert("/etc".into(), Access::Write);
        let mut bad_spec = spec;
        bad_spec.policy = Some(wide);
        let err = match resolve_grants(&bad_spec, &SkillRegistry::default()).await {
            Err(e) => e,
            Ok(_) => panic!("policy exceeding ceiling must be refused"),
        };
        assert!(err.contains("exceeds capability ceiling"), "{err}");
    }

    #[tokio::test]
    async fn policy_explicitly_denies_path_honors_globs_and_ceiling_denies() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let skill_dir = repo.join(".claude").join("skills").join("proj-skill");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: proj-skill\ndescription: d\n---\nbody\n",
        )
        .unwrap();

        let mut p = empty_policy();
        p.filesystem
            .insert(":project_root/.claude/**".into(), Access::Deny);
        assert!(
            policy_explicitly_denies_path(&p, &skill_dir, &repo),
            "glob deny :project_root/.claude/** must cover project skill directory"
        );

        // Even if base didn't repeat the deny, a ceiling deny prevents carving out Read access.
        let mut base = empty_policy();
        base.filesystem.insert(":project_root".into(), Access::Read);
        let mut ceiling = empty_policy();
        ceiling
            .filesystem
            .insert(":project_root".into(), Access::Read);
        ceiling
            .filesystem
            .insert(":project_root/.claude/**".into(), Access::Deny);

        let skills = SkillRegistry::discover_for_project(
            &[repo.join(".claude").join("skills")],
            Some(&repo),
        );
        let spec = crate::session::SessionSpec {
            entry: crate::session::EntryPoint::Headless,
            label: "deny-glob".into(),
            policy: Some(base),
            ceiling: Some(ceiling),
            enforcement: crate::session::Enforcement::Host,
            tools: vec!["read_file".into()],
            ctf_flag: None,
            skill_roots: vec![repo.join(".claude").join("skills")],
            mcp: Default::default(),
            security: Default::default(),
            siem: Default::default(),
            workdir: repo.clone(),
            system_prompt: String::new(),
            project_guidance: false,
            strip_env: Vec::new(),
            http_scope_advisory: false,
            siem_scope_advisory: false,
            lease_turns: None,
            operator: crate::operator::Operator::autonomous(std::sync::Arc::new(
                crate::operator::NullOutput,
            )),
            prebuilt_sandbox: None,
            models: Default::default(),
            hooks: Default::default(),
        };

        let grants = resolve_grants(&spec, &skills).await.unwrap();
        assert!(
            !grants
                .policy
                .filesystem
                .contains_key(skill_dir.to_str().unwrap()),
            "project skill dir must not be carved out as Read over a glob deny: {:?}",
            grants.policy.filesystem
        );
    }
}
