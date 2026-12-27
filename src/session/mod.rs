//! The Session builder (024 FR-006–FR-012, contracts/session-builder.md, research R5).
//!
//! One library function, [`build`], turns a [`SessionSpec`] into a running [`Session`]: skill grants,
//! the `[policy.http]` advisory, the sandbox, the Interceptor, the tool surface, MCP servers,
//! escalation and the system prompt, in one order, for every entry point. Entry points differ only in
//! what they put in the spec. [`Session::shutdown`] tears the parts down in one order — MCP servers,
//! then the Interceptor, then the scopes — and a `Drop` guard does what it can of that if a session is
//! dropped without it.
//!
//! MCP servers run in the tool scope. Each server's own process is attributed by `tgid`: its kernel
//! events belong to a call made to that server, and otherwise go to a per-server record
//! ([`crate::sandbox::Sandbox::take_mcp_audit`]) — never to an unrelated open call (FR-027).
//! **Processes an MCP server spawns are not attributed** — their events stay in the tool scope's
//! stream, in whichever call is open — until MCP servers get their own scope (018-subagent-scopes).
//! The `tgid` is matched in bee's PID namespace; see the sandbox's `McpAttribution` for the limits.
//!
//! The loops (`run_loop`, `run_exchange`) still take the session's parts — its registry, sandbox and
//! escalation — rather than the session itself; routing them through `Session` would rewrite both
//! loops again for no change in behaviour.

#[cfg(feature = "durable-sessions")]
pub mod driver;
/// Durable decision core used by the optional shared session driver.
pub mod durable;
pub mod history;
pub mod parts;
pub mod spec;

pub use parts::{http_advisory, siem_advisory};
pub use spec::{refuse_unsupported, BuildError, Enforcement, EntryPoint, Models, SessionSpec};

use spec::SystemParts;

use std::sync::Arc;

use crate::grants::escalate::{
    DenialEscalationHook, LoopEscalation, ProxyRefusalHook, SkillEscalationHook,
};
use crate::grants::Ttl;
use crate::hooks::LoopHook;
use crate::sandbox::Sandbox;
use crate::skills::SkillRegistry;
use crate::tools::{ToolDeps, ToolRegistry};
use crate::turn::ToolRefresh;

/// A serializable view of a [`Session`] (see [`Session::snapshot`]).
#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionSnapshot {
    pub tools: Vec<crate::tools::SurfaceEntry>,
    pub policy_fs: Option<Vec<String>>,
    pub ceiling_fs: Option<Vec<String>>,
    /// Who decides grants, and how long a decision may take.
    pub operator: crate::operator::OperatorKind,
    pub consent_timeout_secs: u64,
    pub lease_turns: Option<u32>,
    pub system_prompt: String,
    pub http_advisory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub siem_advisory: Option<String>,
}

/// A running session: what the loops run on, and what must be torn down after.
pub struct Session {
    pub sandbox: Sandbox,
    pub registry: ToolRegistry,
    /// Escalation: the floor, the ceiling, the hooks that propose grants, and who decides them.
    pub escalation: Option<LoopEscalation>,
    /// The session's one operator (FR-001). Its log is the session's consent record.
    pub operator: crate::operator::Operator,
    pub skills: Arc<SkillRegistry>,
    /// The operator's secondary models, offered to subagents that name one.
    pub models: Models,
    /// The base prompt plus the notes for the tools the session holds — the same for every entry point.
    pub system_prompt: String,
    /// Why `[policy.http]` is enforced by the proxy alone, when it is.
    pub http_advisory: Option<String>,
    /// Why `[policy.siem]` worker confinement is advisory, when it is.
    pub siem_advisory: Option<String>,
    /// The source MCP tools are refreshed from at turn start.
    pub tool_refresh: Option<Arc<dyn ToolRefresh>>,
    #[cfg(feature = "intercept")]
    pub http: Option<crate::intercept::session::HttpSession>,
    #[cfg(feature = "purple")]
    pub siem: Option<crate::siem::session::SiemSession>,
    #[cfg(feature = "wire")]
    pub wire: Option<crate::wire::WireRuntime>,
    #[cfg(feature = "mcp")]
    pub mcp: Option<Arc<crate::mcp::McpBridge>>,
    /// True when the operator explicitly started an unscoped `--host` session with no policy.
    unscoped_host: bool,
    closed: bool,
    /// Each teardown stage, in the order it ran (`test-support` only).
    #[cfg(feature = "test-support")]
    pub teardown_log: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl Session {
    /// Tear the session down in its one order (FR-012): background jobs and MCP servers — whose
    /// children live in the tool scope — then the Interceptor, whose proxy scope goes before the
    /// tool scope, then the scopes. A scope that will not empty is returned, never swallowed:
    /// something outlived enforcement.
    pub async fn shutdown(&mut self) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.stage("jobs");
        self.registry.deps().jobs.shutdown().await;
        self.stage("mcp");
        self.tool_refresh = None;
        #[cfg(feature = "mcp")]
        drop(self.mcp.take());
        self.stage("interceptor");
        #[cfg(feature = "intercept")]
        if let Some(h) = self.http.take() {
            h.shutdown().await;
        }
        #[cfg(feature = "purple")]
        if let Some(s) = self.siem.take() {
            s.shutdown().await;
        }
        #[cfg(feature = "wire")]
        if let Some(w) = self.wire.take() {
            w.shutdown().await;
        }
        self.stage("scopes");
        self.sandbox.teardown()
    }

    /// The delegation settings a loop over this session runs with (018): `Some` exactly when the
    /// session holds the `task` tool.
    pub fn delegation(
        &self,
        progress: Option<crate::delegate::SharedProgress>,
    ) -> Option<crate::delegate::Delegation> {
        self.registry.contains("task").then(|| {
            crate::delegate::Delegation::new(self.skills.clone(), progress)
                .with_models(self.models.profiles.clone())
                .with_unscoped_host(self.unscoped_host)
        })
    }

    /// What every entry point's session must agree on (SC-001): the tools and their dependencies, the
    /// escalation floor and ceiling, how grants are decided, and the system prompt. Serializable, so
    /// two sessions compare as data; the Operator — the one thing allowed to differ — is not in it.
    pub fn snapshot(&self) -> SessionSnapshot {
        let esc = self.escalation.as_ref();
        SessionSnapshot {
            tools: self.registry.surface(),
            policy_fs: esc.map(|e| e.base.filesystem.keys().cloned().collect()),
            ceiling_fs: esc.map(|e| e.ceiling.filesystem.keys().cloned().collect()),
            operator: self.operator.kind(),
            consent_timeout_secs: self.operator.timeout().as_secs(),
            lease_turns: esc.and_then(|e| match e.default_ttl {
                Ttl::Turns(n) => Some(n),
                Ttl::Forever => None,
            }),
            system_prompt: self.system_prompt.clone(),
            http_advisory: self.http_advisory.clone(),
            siem_advisory: self.siem_advisory.clone(),
        }
    }

    /// The `[policy.http]` record for a transcript (019 T044).
    pub fn http_header(&self) -> Option<crate::transcript::HttpSessionHeader> {
        #[cfg(feature = "intercept")]
        if let Some(h) = &self.http {
            return Some(crate::transcript::HttpSessionHeader {
                enforcement: h.interceptor.enforcement().label().into(),
                advisory_reason: self.http_advisory.clone(),
                advisory_acknowledged: self.http_advisory.is_some(),
            });
        }
        None
    }

    #[cfg_attr(not(feature = "test-support"), allow(unused_variables))]
    fn stage(&self, name: &'static str) {
        #[cfg(feature = "test-support")]
        self.teardown_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(name);
    }
}

impl Drop for Session {
    /// A session dropped without [`Session::shutdown`] — an error path — still releases its parts in
    /// the same order, as far as that can be done without awaiting: background jobs, MCP servers,
    /// then the scopes. The proxy worker is reaped when its handle drops; the CA bundle is deleted
    /// here.
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.stage("jobs");
        self.registry.deps().jobs.kill_all();
        self.stage("mcp");
        self.tool_refresh = None;
        #[cfg(feature = "mcp")]
        drop(self.mcp.take());
        self.stage("interceptor");
        #[cfg(feature = "intercept")]
        if let Some(h) = self.http.take() {
            h.remove_ca_bundle();
        }
        #[cfg(feature = "wire")]
        if let Some(w) = self.wire.take() {
            w.drop_labs_sync();
        }
        self.stage("scopes");
        let _ = self.sandbox.teardown();
    }
}

/// Build a session from `spec` (contracts/session-builder.md). `report` receives the lines an operator
/// should see while it is built — skill warnings, grant outcomes, the advisory banner — in the
/// wording the headless progress stream has always used. Every refusal happens before a scope exists.
pub async fn build(
    spec: SessionSpec,
    report: &(dyn Fn(&str) + Sync),
) -> Result<Session, BuildError> {
    build_from(spec, report, SystemParts::default()).await
}

/// [`build`], with the proxy worker run from `worker_exe` — a test binary is not `bee` — and `hosts`
/// resolved before the system resolver, for `[policy.http]` and the worker alike (024 T048). Host
/// enforcement only: a kernel session's scopes are compiled against the real system.
#[cfg(feature = "test-support")]
pub async fn build_with(
    spec: SessionSpec,
    report: &(dyn Fn(&str) + Sync),
    worker_exe: std::path::PathBuf,
    hosts: Vec<(String, std::net::IpAddr)>,
) -> Result<Session, BuildError> {
    build_from(
        spec,
        report,
        // The struct update supplies the feature-gated fields, which a slim build does not have.
        #[allow(clippy::needless_update)]
        SystemParts {
            worker_exe: Some(worker_exe),
            hosts,
            ..SystemParts::default()
        },
    )
    .await
}

/// [`build`], creating the session's scopes on `supervisor` rather than starting an engine of its own
/// (026 R3): `bee acp` serves several sessions from one process and one eBPF object.
#[cfg(feature = "enforce")]
pub async fn build_on(
    spec: SessionSpec,
    report: &(dyn Fn(&str) + Sync),
    supervisor: crate::supervisor::Supervisor,
) -> Result<Session, BuildError> {
    build_from(
        spec,
        report,
        SystemParts {
            supervisor: Some(supervisor),
            ..SystemParts::default()
        },
    )
    .await
}

async fn build_from(
    mut spec: SessionSpec,
    report: &(dyn Fn(&str) + Sync),
    #[cfg_attr(
        not(any(feature = "intercept", feature = "wire", feature = "enforce")),
        allow(unused_variables)
    )]
    system: SystemParts,
) -> Result<Session, BuildError> {
    // A sandbox the entry point built is torn down if the session is refused, so its scope does not
    // outlive the refusal.
    let prebuilt = spec.prebuilt_sandbox.take();
    let refuse = |e: BuildError| {
        if let Some(sb) = &prebuilt {
            let _ = sb.teardown();
        }
        Err(e)
    };

    // 1. Refuse what this entry point cannot provide.
    if let Err(e) = refuse_unsupported(&spec) {
        return refuse(e);
    }
    if spec.enforcement == Enforcement::Kernel && !system.is_default() {
        return refuse(BuildError(
            "a test's worker binary and host names apply to host enforcement only".into(),
        ));
    }

    // 2. Skills, the same discovery for every entry point. A malformed skill warns; it never aborts.
    //    When the session requests `task`, include built-in fallback agents (`explore`, `general`)
    //    without overriding any operator-authored `User` agent (and never shadowed by `Project` ones).
    let project_root = (!spec.workdir.as_os_str().is_empty()).then_some(spec.workdir.as_path());
    let mut discovered = SkillRegistry::discover_for_project(&spec.skill_roots, project_root);
    if spec.tools.iter().any(|t| t == "task") {
        discovered = discovered.with_builtin_agents();
    }
    let skills = Arc::new(discovered);
    for w in skills.warnings() {
        report(&format!(
            "skill warning: {}: {}",
            w.path.display(),
            w.reason
        ));
    }

    // 3. Start-up grants, before the scope compiles, so the attenuated and grant-widened policy is
    //    what gets enforced.
    let grants = match parts::resolve_grants(&spec, &skills).await {
        Ok(g) => g,
        Err(e) => return refuse(BuildError(e)),
    };
    for name in &grants.granted {
        report(&format!(
            "skill grant: '{name}' capabilities granted (within ceiling)"
        ));
    }
    for (name, reason) in &grants.refused {
        report(&format!("skill grant: '{name}' refused — {reason}"));
    }

    // 4. The `[policy.http]` and `[policy.siem]` advisories, once.
    let http_advisory =
        match http_advisory(&grants.policy, spec.enforcement, spec.http_scope_advisory) {
            Ok(a) => a,
            Err(e) => return refuse(e),
        };
    #[cfg(feature = "intercept")]
    if let Some(reason) = &http_advisory {
        report(&crate::intercept::session::advisory_banner(reason));
    }
    let siem_advisory =
        match siem_advisory(&grants.policy, spec.enforcement, spec.siem_scope_advisory) {
            Ok(a) => a,
            Err(e) => return refuse(e),
        };
    #[cfg(feature = "purple")]
    if let Some(reason) = &siem_advisory {
        report(&crate::siem::session::advisory_banner(reason));
    }

    // 5. The tool surface, built from the session's dependencies (FR-013). The Interceptor joins
    //    below, once it is running; `set_deps` rebuilds the tools named before it.
    let run_id = format!("{}-{}", spec.label, std::process::id());
    let hunt_checkpoint_enabled = cfg!(feature = "source")
        && spec
            .tools
            .iter()
            .chain(&grants.tools)
            .any(|t| t == "hunt_checkpoint");
    let deps = ToolDeps {
        ctf_flag: spec.ctf_flag.clone(),
        // Only model-facing skills make a `skill` tool worth offering.
        skills: skills
            .model_facing()
            .next()
            .is_some()
            .then(|| skills.clone()),
        // 018: `task` is offered only when there is an agent to delegate to.
        agents: skills.agents().next().is_some().then(|| skills.clone()),
        task_hints: crate::tools::task::TaskToolHints {
            kernel_enforced: Some(spec.enforcement != Enforcement::Host),
            timeout_secs: None,
            hunt_checkpoint_enabled,
        },
        operator: Some(spec.operator.clone()),
        #[cfg(feature = "findings")]
        ask_models: spec.models.askable(),
        ..ToolDeps::default()
    }
    .with_security(&spec.security, Some(&grants.policy), &run_id);
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    for tool in spec.tools.iter().chain(&grants.tools) {
        // Validation rejected unknown names before a session was asked for.
        let _ = registry.register(tool);
    }
    let _ = registry.register("skill");
    // Offered when the operator listed a model to ask (a build without `findings` registers its
    // refusing stub, so the operator learns why it is missing).
    if !spec.models.ask.is_empty() {
        let _ = registry.register("ask_model");
    }
    // 5b. Tier 1 script plugins (MOON-373). They add no capability: each may call only tools this
    //     session already holds. A batch run stays reproducible without them.
    let mut loaded: Vec<crate::plugins::Plugin> = Vec::new();
    if !matches!(spec.entry, EntryPoint::Batch { .. }) && crate::plugins::enabled() {
        let (plugins, problems) = crate::plugins::discover(Some(&spec.workdir));
        for p in problems {
            report(&format!(
                "plugin {}: not loaded — {}",
                p.dir.display(),
                p.reason
            ));
        }
        for p in plugins {
            if registry.contains(&p.name) {
                report(&format!(
                    "plugin {}: not loaded — a tool named `{}` is already registered",
                    p.dir.display(),
                    p.name
                ));
                continue;
            }
            loaded.push(p.clone());
            registry.insert(Box::new(crate::plugins::PluginTool::new(p)));
        }
    }

    // 6. The escalation floor is the grant-widened policy, before it moves into the scope.
    //    Compile configured `[hooks]` here (before creating any sandbox or sidecar) with provider,
    //    MCP, and SIEM secret env vars stripped from subprocess hook environments.
    let mut hook_strip_env = spec.strip_env.clone();
    for var in spec
        .mcp
        .token_env_names()
        .into_iter()
        .chain(spec.siem.credential_env_vars())
    {
        if !hook_strip_env.contains(&var) {
            hook_strip_env.push(var);
        }
    }
    let configured_hooks = match spec.hooks.build_hooks(&hook_strip_env) {
        Ok(hooks) => hooks,
        Err(e) => return refuse(BuildError(format!("invalid [hooks]: {e}"))),
    };
    let escalation = escalation(&spec, &grants.policy, &skills, &loaded, configured_hooks);

    // 7. The sandbox, and with `[policy.http]` the proxy listener and proxy scope.
    let label = parts::sanitize(&spec.label);
    let scope_id = match spec.entry {
        EntryPoint::Tui => format!("bee-session-{}", std::process::id()),
        // Several to a process: the session id, not the pid, keeps them apart.
        EntryPoint::Acp => format!("bee-acp-{label}"),
        EntryPoint::Headless | EntryPoint::Batch { .. } => {
            format!("bee-episode-{label}-{}", std::process::id())
        }
    };
    #[cfg_attr(not(feature = "intercept"), allow(unused_variables))]
    let (mut sandbox, http_prepared) = match prebuilt {
        // A concurrent batch's scope, already created on its shared engine. `[policy.http]` was
        // refused above, so there is no proxy to prepare.
        Some(sandbox) => (sandbox, None),
        None => {
            parts::build_sandbox(&spec, &grants.policy, &scope_id, &system).map_err(BuildError)?
        }
    };
    // An ACP client names each session's directory; every other entry point runs in bee's own.
    if spec.entry == EntryPoint::Acp {
        sandbox.set_cwd(Some(spec.workdir.clone()));
    }

    // 8. The proxy worker, in its sidecar scope or advisory, and the HTTP tools' handle on it.
    #[cfg(feature = "intercept")]
    let http = match http_prepared {
        Some(prepared) => {
            let enforcement = match &http_advisory {
                Some(reason) => crate::intercept::sidecar::Enforcement::Advisory {
                    reason: reason.clone(),
                },
                None => crate::intercept::sidecar::Enforcement::Kernel,
            };
            let session_id = format!("{label}-{}", std::process::id());
            let child_proxies = crate::intercept::session::ChildProxies {
                worker_exe: prepared.worker_exe.clone(),
                hosts: system.hosts.clone(),
                project_root: spec.workdir.clone(),
                enforcement: enforcement.clone(),
            };
            match crate::intercept::session::start(
                prepared,
                &mut sandbox,
                &session_id,
                &spec.workdir,
                enforcement,
                crate::intercept::session::worker_resolver(system.hosts.clone()),
                None,
            )
            .await
            {
                Ok(h) => {
                    let mut deps = (**registry.deps())
                        .clone()
                        .with_interceptor(h.interceptor.clone());
                    deps.child_proxies = Some(Arc::new(child_proxies));
                    registry.set_deps(Arc::new(deps));
                    Some(h)
                }
                Err(detail) => {
                    let _ = sandbox.teardown();
                    return Err(BuildError(format!("HTTP interception: {detail}")));
                }
            }
        }
        None => None,
    };

    // 8b. Confined `bee siem-worker`, when `[policy.siem]` is active (MOON-361).
    #[cfg(feature = "purple")]
    let siem = if grants.policy.siem.is_some() {
        let enforcement = match &siem_advisory {
            Some(reason) => crate::siem::session::SiemEnforcement::Advisory {
                reason: reason.clone(),
            },
            None => crate::siem::session::SiemEnforcement::Kernel,
        };
        let resolver = if spec.workdir.as_os_str().is_empty() {
            bee_userspace::SystemResolver::current()
        } else {
            match bee_userspace::SystemResolver::with_root(&spec.workdir) {
                Ok(r) => r,
                Err(e) => {
                    #[cfg(feature = "intercept")]
                    if let Some(h) = http {
                        h.shutdown().await;
                    }
                    let _ = sandbox.teardown();
                    return Err(BuildError(format!("SIEM policy compile: {e}")));
                }
            }
        };
        let prepared = match &system.worker_exe {
            Some(exe) => crate::siem::session::prepare_for(
                &grants.policy,
                &spec.siem,
                &resolver,
                exe.clone(),
                |k| std::env::var(k).ok(),
            ),
            None => crate::siem::session::prepare(&grants.policy, &spec.siem, &resolver),
        };
        let prepared = match prepared {
            Ok(Some(p)) => p,
            Ok(None) => unreachable!("policy.siem is Some"),
            Err(detail) => {
                #[cfg(feature = "intercept")]
                if let Some(h) = http {
                    h.shutdown().await;
                }
                let _ = sandbox.teardown();
                return Err(BuildError(format!("SIEM worker: {detail}")));
            }
        };
        match crate::siem::session::start(prepared, &sandbox, enforcement).await {
            Ok(s) => {
                let siem_dir = if spec.workdir.as_os_str().is_empty() {
                    std::path::PathBuf::from(".bee/siem")
                } else {
                    spec.workdir.join(".bee/siem")
                };
                let store = match crate::siem::store_sqlite::SqliteObservationStore::open(&siem_dir)
                {
                    Ok(st) => Arc::new(st) as Arc<dyn crate::siem::store::ObservationStore>,
                    Err(detail) => {
                        s.shutdown().await;
                        #[cfg(feature = "intercept")]
                        if let Some(h) = http {
                            h.shutdown().await;
                        }
                        let _ = sandbox.teardown();
                        return Err(BuildError(format!("SIEM observation store: {detail}")));
                    }
                };
                let session_id = format!("{label}-{}", std::process::id());
                let runtime =
                    crate::siem::runtime::SiemRuntime::from_worker(&session_id, &s.worker, store);
                let marker_rt = runtime.clone();
                sandbox.add_env_provider(Box::new(move |call: &crate::sandbox::CallContext| {
                    let marker = marker_rt.marker_for_call(&call.call_id);
                    crate::sandbox::EnvOverlay::new(vec![("BEE_ACTION_MARKER".into(), marker)])
                        .unwrap_or_default()
                }));
                let deps = (**registry.deps()).clone().with_siem(runtime);
                registry.set_deps(Arc::new(deps));
                Some(s)
            }
            Err(detail) => {
                #[cfg(feature = "intercept")]
                if let Some(h) = http {
                    h.shutdown().await;
                }
                let _ = sandbox.teardown();
                return Err(BuildError(format!("SIEM worker: {detail}")));
            }
        }
    } else {
        None
    };

    // 8c. Honeytoken runtime, when `[policy.honeytoken]` is active (Purple).
    #[cfg(feature = "purple")]
    if let Some(ht_policy) = grants.policy.honeytoken.clone() {
        let store_dir = crate::honeytoken::default_store_dir(&spec.workdir);
        let store = match crate::honeytoken::SqliteHoneytokenStore::open(&store_dir) {
            Ok(st) => Arc::new(st) as Arc<dyn crate::honeytoken::HoneytokenStore>,
            Err(detail) => {
                if let Some(s) = siem {
                    s.shutdown().await;
                }
                #[cfg(feature = "intercept")]
                if let Some(h) = http {
                    h.shutdown().await;
                }
                let _ = sandbox.teardown();
                return Err(BuildError(format!("honeytoken store: {detail}")));
            }
        };
        let session_id = format!("{label}-{}", std::process::id());
        let project_root = (!spec.workdir.as_os_str().is_empty())
            .then(|| spec.workdir.to_string_lossy().into_owned());
        let siem_rt = registry.deps().siem.clone();
        let runtime = crate::honeytoken::HoneytokenRuntime::new(ht_policy, store, session_id)
            .with_siem(siem_rt)
            .with_project_root(project_root);
        let deps = (**registry.deps()).clone().with_honeytoken(runtime);
        registry.set_deps(Arc::new(deps));
    }

    // 8d. Wire lab runtime, when `[policy.wire]` is active (ADR 0005).
    #[cfg(feature = "wire")]
    let wire = if let Some(wire_policy) = grants
        .policy
        .wire
        .as_ref()
        .filter(|w| w.is_active())
        .cloned()
    {
        let worker_exe = match system.worker_exe.clone() {
            Some(exe) => exe,
            None => match crate::tools::exec::bee_executable() {
                Ok(exe) => exe,
                Err(detail) => {
                    #[cfg(feature = "purple")]
                    if let Some(s) = siem {
                        s.shutdown().await;
                    }
                    #[cfg(feature = "intercept")]
                    if let Some(h) = http {
                        h.shutdown().await;
                    }
                    let _ = sandbox.teardown();
                    return Err(BuildError(format!("wire worker executable: {detail}")));
                }
            },
        };
        let session_id = format!("{label}-{}", std::process::id());
        #[cfg(all(feature = "enforce", target_os = "linux"))]
        let runtime = if let Some(scope) = sandbox.scope_handle() {
            let resolver = if spec.workdir.as_os_str().is_empty() {
                bee_userspace::SystemResolver::current()
            } else {
                match bee_userspace::SystemResolver::with_root(&spec.workdir) {
                    Ok(r) => r,
                    Err(e) => {
                        #[cfg(feature = "purple")]
                        if let Some(s) = siem {
                            s.shutdown().await;
                        }
                        #[cfg(feature = "intercept")]
                        if let Some(h) = http {
                            h.shutdown().await;
                        }
                        let _ = sandbox.teardown();
                        return Err(BuildError(format!("wire policy compile: {e}")));
                    }
                }
            };
            let compiled_worker = match grants
                .policy
                .compile_wire_worker_scope(&resolver, &worker_exe)
            {
                Ok(Some(c)) => c,
                Ok(None) => unreachable!("policy.wire is active"),
                Err(e) => {
                    #[cfg(feature = "purple")]
                    if let Some(s) = siem {
                        s.shutdown().await;
                    }
                    #[cfg(feature = "intercept")]
                    if let Some(h) = http {
                        h.shutdown().await;
                    }
                    let _ = sandbox.teardown();
                    return Err(BuildError(format!("wire worker scope: {e}")));
                }
            };
            crate::wire::WireRuntime::enforced(
                wire_policy,
                session_id,
                worker_exe,
                scope,
                compiled_worker,
            )
        } else {
            crate::wire::WireRuntime::new(wire_policy, session_id, worker_exe)
        };
        #[cfg(not(all(feature = "enforce", target_os = "linux")))]
        let runtime = crate::wire::WireRuntime::new(wire_policy, session_id, worker_exe);
        let deps = (**registry.deps()).clone().with_wire(runtime.clone());
        registry.set_deps(Arc::new(deps));
        Some(runtime)
    } else {
        None
    };

    // 9. MCP servers, once the sandbox exists: their stdio children run in its scope.
    #[cfg(feature = "mcp")]
    let mcp = if spec.mcp.enabled {
        let bridge = Arc::new(crate::mcp::McpBridge::connect(spec.mcp.clone(), &sandbox).await);
        bridge.register_into(&mut registry);
        sandbox.set_mcp_servers(bridge.server_tgids());
        Some(bridge)
    } else {
        None
    };
    #[cfg(feature = "mcp")]
    let tool_refresh = mcp.clone().map(|b| b as Arc<dyn ToolRefresh>);
    #[cfg(not(feature = "mcp"))]
    let tool_refresh = None;

    // 10. The Preamble's system prompt: optional operator and in-scope repository guidance (with a
    //     single session-fixed nonce so prompt caching holds across turns and `/clear`), then the
    //     notes for the tools the session actually holds.
    let base_prompt = if spec.project_guidance {
        let guidance = crate::guidance::load_guidance(&spec.workdir, &sandbox).await;
        #[cfg(feature = "enforce")]
        if matches!(sandbox, Sandbox::Enforced(_)) {
            sandbox.settle().await;
            let _ = sandbox.drain_audit(None);
        }
        format!("{}{guidance}", spec.system_prompt)
    } else {
        spec.system_prompt.clone()
    };
    let system_prompt = crate::repl::effective_system_prompt(&base_prompt, &registry);

    let unscoped_host = spec.enforcement == Enforcement::Host && spec.policy.is_none();
    Ok(Session {
        sandbox,
        registry,
        escalation: Some(escalation),
        operator: spec.operator.clone(),
        skills,
        models: spec.models.clone(),
        system_prompt,
        http_advisory,
        siem_advisory,
        tool_refresh,
        #[cfg(feature = "intercept")]
        http,
        #[cfg(feature = "purple")]
        siem,
        #[cfg(feature = "wire")]
        wire,
        #[cfg(feature = "mcp")]
        mcp,
        unscoped_host,
        closed: false,
        #[cfg(feature = "test-support")]
        teardown_log: Arc::default(),
    })
}

/// Escalation for a session (007). Widening on a kernel denial or a proxy refusal needs a declared
/// ceiling — the operator's authorization; a skill's `requires` can always be proposed. The ceiling
/// admits each skill directory as readable, as the floor already does.
fn escalation(
    spec: &SessionSpec,
    floor: &bee_core::Policy,
    skills: &Arc<SkillRegistry>,
    plugins: &[crate::plugins::Plugin],
    configured_hooks: Vec<Box<dyn LoopHook>>,
) -> LoopEscalation {
    let mut ceiling = spec.ceiling.clone().unwrap_or_else(|| floor.clone());
    for s in skills.iter() {
        if s.source == crate::skills::SkillSource::Project
            && (parts::policy_explicitly_denies_path(&ceiling, &s.dir, &spec.workdir)
                || parts::policy_explicitly_denies_path(floor, &s.dir, &spec.workdir))
        {
            continue;
        }
        if let Some(dir) = s.dir.to_str() {
            ceiling
                .filesystem
                .entry(dir.to_string())
                .or_insert(bee_core::Access::Read);
        }
    }
    parts::widen_for_scanner_reports(&mut ceiling, &spec.security);
    parts::protect_findings_dir(
        &mut ceiling,
        spec.security.findings_dir.as_deref(),
        &spec.workdir,
    );
    let widening = spec.ceiling.is_some();
    let allow_project_skill_grants =
        widening && spec.operator.kind() == crate::operator::OperatorKind::Interactive;
    let mut hooks: Vec<Box<dyn LoopHook>> = vec![
        Box::new(DenialEscalationHook { enabled: widening }),
        // 019 US3: a proxy refusal proposes exactly the refused host:port, within the ceiling's
        // `[policy.http]`.
        Box::new(ProxyRefusalHook { enabled: widening }),
        Box::new(SkillEscalationHook::with_project_grants(
            skills.clone(),
            allow_project_skill_grants,
        )),
    ];
    if let Some(h) = crate::plugins::subprocess::PluginEscalationHook::new(plugins) {
        hooks.push(Box::new(h));
    }
    #[cfg(feature = "vm-test")]
    if let Some(h) = crate::grants::escalate::VmReleaseHook::from_env() {
        hooks.push(Box::new(h));
    }
    hooks.extend(configured_hooks);
    LoopEscalation {
        base: floor.clone(),
        ceiling,
        hooks,
        operator: spec.operator.clone(),
        default_ttl: spec.lease_turns.map_or(Ttl::Forever, Ttl::Turns),
    }
}
