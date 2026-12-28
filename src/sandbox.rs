//! Where a tool child runs: hardened + credential-stripped, optionally confined to a bee scope.
//!
//! This is the seam that lets one loop serve both builds (research H6):
//! * [`Sandbox::Host`] — a hardened, credential-stripped host process with **no** kernel scope.
//!   Default build; used by offline (`MockModel`) tests and the live-provider smoke.
//! * `Sandbox::Enforced` — the tool child joins a real bee scope cgroup and kernel denials are
//!   drained from the audit ring (`--features enforce`; the VM enforcement case).
//!
//! A tool never pre-checks paths against policy (contracts/tool-contracts.md): it attempts the
//! operation in the sandbox and reports whatever the kernel decided (Constitution III).

use std::io;
use std::process::Command;

use bee_core::AuditEvent;
use bee_userspace::{hardened_command, SpawnError};

/// Credential env vars stripped from **every** tool child regardless of config (FR-018). The
/// configured `api_key_env` is appended to this set at construction.
///
/// These names are now redundant with [`INHERITED_ENV_VARS`] — nothing outside that allowlist
/// reaches a child either way — but they are kept as an explicit subtraction so that adding a name
/// to the allowlist can never silently re-expose a provider key.
pub const DEFAULT_KEY_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "TYPESAFE_API_KEY",
    "CLOUDFLARE_API_TOKEN",
    "BEE_ANTHROPIC_ADMIN_KEY",
    "ANTHROPIC_ADMIN_KEY",
    "BEE_OPENAI_ADMIN_KEY",
    "OPENAI_ADMIN_KEY",
];

/// The only environment variables a tool child inherits. Everything else is cleared.
///
/// This is an allowlist rather than a denylist on purpose. The denylist it replaces named four
/// provider keys, which meant a model-driven `bash` call could read `AWS_SECRET_ACCESS_KEY`,
/// `GITHUB_TOKEN`, `KUBECONFIG`, `SSH_AUTH_SOCK` — anything ambient in the operator's shell — and
/// return it to the model in a tool result. A tool child needs enough environment to run a program
/// and write to a temp dir; it does not need the operator's credentials, and there is no list of
/// credential names that stays complete.
///
/// `LC_*` is allowed by prefix alongside these. An MCP stdio server that needs more sets it
/// explicitly through its `env` config, which is applied after this clear (see
/// `crate::mcp::transport`).
pub const INHERITED_ENV_VARS: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "TMPDIR", "TERM", "TZ", "LANG",
];

/// Which tool call a child is running for (019-http-intercept P3, research R6).
///
/// Set by the loop around each `ToolRegistry::execute`, so whatever the call spawns can be attributed
/// to it — today by the interception proxy, through a per-call credential the [`EnvOverlay`] provider
/// puts in the child's `HTTP_PROXY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContext {
    /// The provider's tool-call id (`ToolCall.id`).
    pub call_id: String,
    /// The turn the call belongs to.
    pub turn: u32,
    pub origin: CallOrigin,
}

/// What initiated the traffic a credential is issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallOrigin {
    /// A model tool call.
    Tool,
    /// A long-lived MCP stdio server, named.
    Mcp(String),
    /// An external harness subagent (026), named by its agent.
    Harness(String),
}

/// Extra environment variables for one tool child, applied **after** `restrict_env` (research R6).
///
/// Construction refuses any key that could re-expose a credential or subvert the loader: the
/// provider key vars in [`DEFAULT_KEY_VARS`] and every `LD_*`. The sandbox re-checks against its own,
/// configured strip list at spawn, which a bare constructor cannot know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvOverlay(Vec<(String, String)>);

impl EnvOverlay {
    pub fn new(vars: Vec<(String, String)>) -> Result<Self, String> {
        for (k, _) in &vars {
            refused_overlay_key(k, &[])?;
        }
        Ok(EnvOverlay(vars))
    }

    pub fn vars(&self) -> &[(String, String)] {
        &self.0
    }
}

/// `Err` naming `key` when an overlay may not set it.
fn refused_overlay_key(key: &str, strip_env: &[String]) -> Result<(), String> {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return Err(format!("env overlay: invalid variable name {key:?}"));
    }
    let upper = key.to_ascii_uppercase();
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") {
        return Err(format!(
            "env overlay: {key} is a loader variable and is always stripped"
        ));
    }
    if DEFAULT_KEY_VARS.iter().any(|k| k.eq_ignore_ascii_case(key))
        || strip_env.iter().any(|k| k == key)
    {
        return Err(format!(
            "env overlay: {key} is a stripped credential variable"
        ));
    }
    Ok(())
}

/// What the interception session plugs into the sandbox so a consented target-scope widening
/// reaches the proxy (019 US3): compile the widened policy's proxy scope, and push the worker's new
/// scope. The kernel half — reloading the sidecar — is the sandbox's own.
pub trait HttpScopeHook: Send + Sync {
    /// The proxy scope's kernel policy and the worker's scope for `policy`.
    fn compile(
        &self,
        policy: &bee_core::Policy,
    ) -> Result<(bee_core::CompiledPolicy, bee_core::compiler::HttpScope), String>;
    /// Tell the worker; `Err` if it did not acknowledge.
    fn update<'a>(
        &'a self,
        scope: bee_core::compiler::HttpScope,
    ) -> futures_util::future::BoxFuture<'a, Result<(), String>>;
}

/// Computes the [`EnvOverlay`] for a call. Installed by the harness only (019 interception).
pub type EnvProvider = Box<dyn Fn(&CallContext) -> EnvOverlay + Send + Sync>;

/// Work the harness does at the edges of every tool call, awaited before the call's children can
/// spawn and after they are done (019 P3). The interception proxy issues the call's credential in
/// `begin` and revokes it in `end`; `begin` must finish first, or a child could reach the proxy
/// before its credential exists.
pub trait CallHooks: Send + Sync {
    fn begin<'a>(&'a self, call: &'a CallContext) -> futures_util::future::BoxFuture<'a, ()>;
    fn end<'a>(&'a self, call: &'a CallContext) -> futures_util::future::BoxFuture<'a, ()>;
    /// Proxy-layer events the call produced, collected once [`CallHooks::end`] has returned.
    fn take_events(&self, _call: &CallContext) -> Vec<crate::proxy_event::ProxyEvent> {
        Vec::new()
    }
    /// Lines bee itself adds to the conversation at the top of a turn — e.g. "3 new passive leads"
    /// (019 US8). Bee's own words only: never text from a target.
    fn turn_notes(&self) -> Vec<String> {
        Vec::new()
    }
}

#[derive(Default)]
struct AuditState {
    retained: usize,
    health: crate::transcript::AuditHealth,
    warned: bool,
}

/// A canceled cross-layer policy update must stop further dispatch.
pub(crate) struct PolicyUpdateGuard(Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>);
impl PolicyUpdateGuard {
    pub(crate) fn finish(mut self) {
        self.0.take();
    }
}
impl Drop for PolicyUpdateGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            *state.lock().expect("cleanup state") =
                Some("policy update canceled before both layers committed".into());
        }
    }
}

impl AuditState {
    fn retain(&mut self, events: &mut Vec<AuditEvent>) {
        const EVENTS_MAX: usize = 4096;
        let keep = events.len().min(EVENTS_MAX.saturating_sub(self.retained));
        self.health.retention_dropped = self
            .health
            .retention_dropped
            .saturating_add((events.len() - keep) as u64);
        self.retained += keep;
        events.truncate(keep);
    }
}

/// Everything that decides a tool child's environment: what is stripped, and what — for the current
/// call — is added back.
#[derive(Default)]
struct ChildEnv {
    #[cfg(feature = "tui")]
    review: Option<crate::tools::files::EditSender>,
    cleanup_error: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    audit_state: Box<std::sync::Mutex<AuditState>>,
    // Shared slices rather than owned buffers keep `ChildEnv` — carried unboxed by
    // `Sandbox::Host` — as small as it was before `cwd` joined it.
    strip_env: std::sync::Arc<[String]>,
    /// The directory every child starts in (026: an ACP session's `cwd`). `None`: bee's own.
    cwd: Option<std::sync::Arc<std::path::Path>>,
    /// What `:project_root` means in this sandbox's policy, when it is not the process cwd. A
    /// reload and a subagent's scope resolve against it, never against `cwd`.
    policy_root: Option<std::sync::Arc<std::path::Path>>,
    call: Option<CallContext>,
    provider: Option<std::sync::Arc<EnvProvider>>,
    /// Additional per-call environment overlays (e.g. `BEE_ACTION_MARKER` for SIEM correlation)
    /// that compose cleanly with `provider`.
    extra_providers: Vec<std::sync::Arc<EnvProvider>>,
    hooks: Option<std::sync::Arc<dyn CallHooks>>,
    http_scope: Option<std::sync::Arc<dyn HttpScopeHook>>,
    /// Which tool-scope processes are MCP servers, and what they did (024 FR-027). Not part of the
    /// environment; it lives here because every variant carries a `ChildEnv`.
    mcp: McpAttribution,
    /// Per-session per-result byte cap published by [`crate::context::ContextManager`] (`0` = unset).
    /// Scoped to this `Sandbox` so concurrent episodes never clobber each other's read budget.
    read_budget: usize,
}

/// MCP servers run in the tool scope for their whole lifetime, so the cgroup cannot tell their
/// events from a tool call's. Each server's own process can be told apart by `tgid`, recorded at
/// spawn (research R8): its events belong to a call made *to* that server, and are recorded under the
/// server otherwise — never in an unrelated open call (FR-027).
///
/// Limitations, until MCP servers get scopes of their own (018-subagent-scopes):
/// - processes a server spawns are not tracked by `tgid`, and stay in the tool scope's stream;
/// - the `tgid` is the server's pid as bee sees it. In a separate PID namespace (bee in a container)
///   it does not match the kernel's, nothing is routed, and server events fall back to the open call;
/// - a server that exits keeps its entry, so a later process that reuses its pid is filed under it.
#[derive(Default)]
struct McpAttribution {
    /// Server process `tgid` → server name.
    servers: std::collections::BTreeMap<u32, String>,
    /// Each server's kernel events, routed out of the tool scope's drains.
    audit: std::collections::BTreeMap<String, Vec<AuditEvent>>,
}

impl McpAttribution {
    /// Keep the events of no MCP server and those of `call_server` — the server the open call is
    /// made to, if any; record the others under their server.
    fn route(&mut self, events: Vec<AuditEvent>, call_server: Option<&str>) -> Vec<AuditEvent> {
        if self.servers.is_empty() {
            return events;
        }
        let mut tool = Vec::with_capacity(events.len());
        for ev in events {
            match ev.tgid.and_then(|t| self.servers.get(&t)) {
                Some(server) if Some(server.as_str()) != call_server => {
                    self.audit.entry(server.clone()).or_default().push(ev)
                }
                _ => tool.push(ev),
            }
        }
        tool
    }
}

impl ChildEnv {
    fn new(strip_env: Vec<String>) -> Self {
        ChildEnv {
            strip_env: strip_env.into(),
            ..Default::default()
        }
    }

    /// Clear `cmd`'s environment to the inherited allowlist, apply any caller-provided `extra_env`
    /// (e.g., an external ACP harness's operator-configured environment and passthrough keys), and
    /// finally apply the sandbox's own call overlays (`HTTP_PROXY`, `SSL_CERT_FILE`,
    /// `BEE_ACTION_MARKER`, …) **last** so caller env can never clobber sandbox enforcement.
    fn apply_with_extra_env(
        &self,
        cmd: &mut Command,
        call: Option<&CallContext>,
        extra_env: &[(String, String)],
    ) -> Result<(), SpawnError> {
        restrict_env(cmd, &self.strip_env);
        if let Some(dir) = &self.cwd {
            cmd.current_dir(&**dir);
        }
        for (k, v) in extra_env {
            let upper = k.to_ascii_uppercase();
            if k.is_empty()
                || k.contains('=')
                || k.contains('\0')
                || upper.starts_with("LD_")
                || upper.starts_with("DYLD_")
            {
                return Err(SpawnError::Io(io::Error::other(format!(
                    "extra env: refusing forbidden variable name {k:?}"
                ))));
            }
            cmd.env(k, v);
        }
        if let Some(call) = call.or(self.call.as_ref()) {
            if let Some(provider) = &self.provider {
                for (k, v) in provider(call).vars() {
                    refused_overlay_key(k, &self.strip_env)
                        .map_err(|e| SpawnError::Io(io::Error::other(e)))?;
                    cmd.env(k, v);
                }
            }
            for provider in &self.extra_providers {
                for (k, v) in provider(call).vars() {
                    refused_overlay_key(k, &self.strip_env)
                        .map_err(|e| SpawnError::Io(io::Error::other(e)))?;
                    cmd.env(k, v);
                }
            }
        }
        Ok(())
    }
}

/// A hardened host process with no kernel scope.
pub struct HostSandbox {
    env: ChildEnv,
    /// Scripted audit batches, popped one per drain (024 R1). Test-only: a batch can fabricate the
    /// denials that drive grants, so this never compiles into a shipping build.
    #[cfg(feature = "test-support")]
    scripted: Option<std::sync::Arc<ScriptedAudit>>,
    /// Synthetic per-slot executor id for host-mode parallel audit demux tests (`test-support` only).
    #[cfg(feature = "test-support")]
    executor_cgroup_id: Option<u64>,
}

impl HostSandbox {
    /// The next scripted audit batch — the proxy's or the tool scope's. Empty outside tests.
    fn next_scripted(&self, proxy: bool) -> Vec<AuditEvent> {
        #[cfg(feature = "test-support")]
        if let Some(s) = &self.scripted {
            return if proxy { s.pop_proxy() } else { s.pop_tool() };
        }
        let _ = proxy;
        Vec::new()
    }
}

/// Audit batches a host test hands the sandbox in place of a kernel (024 R1, `test-support` only).
///
/// Each [`Sandbox::drain_audit`] pops one batch from `tool`, and each
/// [`Sandbox::drain_sidecar_audit`] one from `proxy`; an empty queue drains nothing, as a real host
/// sandbox does.
///
/// **Dangerous outside tests.** A host sandbox has no kernel to override, but a scripted denial is
/// read exactly like a kernel one: it drives reactive escalation, which grants within the ceiling,
/// reloads the policy and retries the call. Fabricated audit is fabricated authority, which is why
/// this compiles only under `test-support` and never ships.
///
/// **A simplification of the real drains.** A kernel drain returns everything its scope has pending
/// (the supervisor files every scope's events at each drain, 018). Here
/// each drain returns exactly one queued batch, so a test controls *which* drain sees an event (how
/// the late-event cases are written). A batch queued beyond the drains a call makes is not lost: it
/// is returned to the next call's first drain.
#[cfg(feature = "test-support")]
#[derive(Default)]
pub struct ScriptedAudit {
    tool: std::sync::Mutex<std::collections::VecDeque<Vec<AuditEvent>>>,
    proxy: std::sync::Mutex<std::collections::VecDeque<Vec<AuditEvent>>>,
}

#[cfg(feature = "test-support")]
impl ScriptedAudit {
    /// Queue the batch the next tool-scope drain returns.
    pub fn push_tool(&self, batch: Vec<AuditEvent>) {
        self.tool.lock().expect("scripted audit").push_back(batch);
    }

    /// Queue the batch the next sidecar (proxy-scope) drain returns.
    pub fn push_proxy(&self, batch: Vec<AuditEvent>) {
        self.proxy.lock().expect("scripted audit").push_back(batch);
    }

    fn pop_tool(&self) -> Vec<AuditEvent> {
        self.tool
            .lock()
            .expect("scripted audit")
            .pop_front()
            .unwrap_or_default()
    }

    fn pop_proxy(&self) -> Vec<AuditEvent> {
        self.proxy
            .lock()
            .expect("scripted audit")
            .pop_front()
            .unwrap_or_default()
    }
}

/// A second kernel scope beside the tool scope, holding one long-lived harness child (019 P4,
/// research R2) — the interception proxy worker, in its *proxy scope*. One per sandbox that
/// intercepts: a session's, and each intercepting subagent's (026, 019 T092). Shared with the
/// worker's resolver, which admits addresses into it (026 R9).
#[cfg(feature = "enforce")]
pub type SidecarScope = std::sync::Arc<crate::proxy_scope::ProxyScope>;

/// Why a sandbox cannot host a sidecar scope. Refusing is the fail-closed answer: a proxy that no
/// kernel scope confines is an unconfined deputy (Constitution III).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("sidecar scope unsupported: {reason}")]
pub struct SidecarUnsupported {
    pub reason: &'static str,
}

/// Metadata for a dedicated flat sibling cgroup scope hosting one stdio MCP server.
#[cfg(feature = "enforce")]
#[derive(Clone)]
struct McpScopeRef {
    server: String,
    scope_id: String,
    cgroup_id: u64,
}

/// A tool child confined to a live bee scope. The scope's [`Supervisor`](crate::supervisor::Supervisor)
/// owns the engine and the audit ring; the sandbox holds a handle, so one session's tool scope, a
/// concurrent batch's episodes and (018) subagents are all this same variant.
#[cfg(feature = "enforce")]
pub struct EnforcedSandbox {
    pub scope: crate::supervisor::ScopeHandle,
    env: ChildEnv,
    /// The optional second scope (019 P4), drained separately by [`Sandbox::drain_sidecar_audit`].
    sidecar: Option<SidecarScope>,
    /// Dedicated flat sibling scopes created for stdio MCP servers (`{id}-mcp-{name}-{seq}`).
    mcp_scopes: std::sync::Mutex<Vec<McpScopeRef>>,
    /// The session proxy's loopback port, when `[policy.http]` is active (019). Every recompile of
    /// the tool scope — a grant's reload included — re-applies it as the scope's only network rule;
    /// without it the plan refuses to install (`ProxyLoopbackMissing`).
    proxy_port: Option<u16>,
    /// The session CA bundle the tool scope must be able to read (019 US4), re-granted on reload.
    ca_bundle: Option<std::path::PathBuf>,
    /// Set when a reload failed and could not be rolled back: the scope's rules are then a mixture
    /// that may be wider than any policy anyone approved, so no further tool child may start in it.
    poisoned: Option<String>,
}

/// Borrowed execution boundary for one batch or parallel member. The parent sandbox owns
/// enforcement and the sole audit reader; this handle can only spawn beneath its slot.
#[cfg(feature = "enforce")]
pub struct BatchSandbox {
    path: std::path::PathBuf,
    cgroup_id: u64,
    env: ChildEnv,
}

/// Isolated execution slot for one call in a concurrent read-only batch.
/// Under `enforce`, owns its child cgroup directory and kills/removes it on cleanup or drop.
pub(crate) struct ParallelSlot {
    pub(crate) sandbox: Sandbox,
    executor_cgroup_id: Option<u64>,
    #[cfg(feature = "enforce")]
    path: Option<std::path::PathBuf>,
}

impl ParallelSlot {
    pub(crate) fn executor_cgroup_id(&self) -> Option<u64> {
        self.executor_cgroup_id
    }

    /// Confirm all descendants in this slot exited and remove its cgroup directory.
    pub(crate) fn cleanup(&mut self) {
        #[cfg(feature = "enforce")]
        if let Some(path) = self.path.take() {
            if let Err(err) = cleanup_slot_cgroup(&path) {
                self.sandbox.cleanup_failed(err.to_string());
            }
        }
    }
}

impl Drop for ParallelSlot {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(feature = "enforce")]
fn cleanup_slot_cgroup(path: &std::path::Path) -> io::Result<()> {
    if let Err(e) = std::fs::write(path.join("cgroup.kill"), "1") {
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(e);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        let empty = std::fs::read_to_string(path.join("cgroup.events"))?
            .lines()
            .any(|line| line == "populated 0");
        if empty {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "parallel slot cgroup cleanup could not confirm exit",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let mut paths = vec![path.to_path_buf()];
    let mut index = 0;
    while index < paths.len() {
        for entry in std::fs::read_dir(&paths[index])? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                if paths.len() >= 256 {
                    return Err(io::Error::other(
                        "parallel slot cgroup tree exceeds cleanup bound",
                    ));
                }
                paths.push(entry.path());
            }
        }
        index += 1;
    }
    for p in paths.iter().rev() {
        std::fs::remove_dir(p)?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reload_resolver(
    policy_root: Option<&std::path::Path>,
    workdir: &std::path::Path,
) -> Result<bee_userspace::SystemResolver, String> {
    let root = policy_root.or_else(|| (!workdir.as_os_str().is_empty()).then_some(workdir));
    match root {
        Some(r) => {
            bee_userspace::SystemResolver::with_root(r).map_err(|e| format!("reload compile: {e}"))
        }
        None => Ok(bee_userspace::SystemResolver::current()),
    }
}

/// A tool child confined by Linux Landlock + seccomp (unprivileged, no BPF-LSM or root required).
#[cfg(target_os = "linux")]
pub struct LandlockSandbox {
    plan: bee_userspace::LandlockPlan,
    workdir: std::path::PathBuf,
    env: ChildEnv,
    proxy_port: Option<u16>,
    ca_bundle: Option<std::path::PathBuf>,
}

#[cfg(target_os = "linux")]
impl LandlockSandbox {
    /// Recompile `policy` into a fresh [`bee_userspace::LandlockPlan`]. Fail-closed: if compilation
    /// or planning fails, the prior plan remains active unchanged.
    fn reload(&mut self, policy: &bee_core::Policy) -> Result<(), String> {
        let resolver = reload_resolver(self.env.policy_root.as_deref(), &self.workdir)?;
        let mut compiled = policy
            .compile(&resolver)
            .map_err(|e| format!("reload compile: {e}"))?;
        if let Some(port) = self.proxy_port {
            compiled = bee_core::compiler::with_proxy_loopback(compiled, port);
        }
        if let Some(b) = &self.ca_bundle {
            compiled.fs.push(bee_core::FsPrimitive::read_grant(b));
        }
        let compiled = crate::tools::exec::tool_scope(compiled)?;
        let mut plan = bee_userspace::LandlockPlan::prepare_host(&compiled)
            .map_err(|e| format!("reload landlock plan: {e}"))?;
        if let Some(exe) = &self.plan.harness_exe {
            plan = plan.with_harness_exe(exe.clone());
        }
        self.plan = plan;
        Ok(())
    }

    /// Path to the bee binary permitted for self-exec inside the Landlock sandbox, if set.
    pub fn harness_exe(&self) -> Option<&std::path::Path> {
        self.plan.harness_exe.as_deref()
    }

    /// Working directory recorded when this Landlock sandbox was built.
    pub fn workdir(&self) -> &std::path::Path {
        &self.workdir
    }
}

/// A tool child confined by experimental macOS Seatbelt (`/usr/bin/sandbox-exec`).
#[cfg(target_os = "macos")]
pub struct SeatbeltSandbox {
    plan: bee_userspace::SeatbeltPlan,
    workdir: std::path::PathBuf,
    harness_exe: Option<std::path::PathBuf>,
    env: ChildEnv,
}

#[cfg(target_os = "macos")]
impl SeatbeltSandbox {
    fn reload(&mut self, policy: &bee_core::Policy) -> Result<(), String> {
        let resolver = reload_resolver(self.env.policy_root.as_deref(), &self.workdir)?;
        let compiled = policy
            .compile(&resolver)
            .map_err(|e| format!("reload compile: {e}"))?;
        let compiled = crate::tools::exec::tool_scope(compiled)?;
        let plan = bee_userspace::SeatbeltPlan::prepare_with_harness(
            &compiled,
            self.harness_exe.as_deref(),
        )
        .map_err(|e| format!("reload seatbelt plan: {e}"))?;
        self.plan = plan;
        Ok(())
    }

    /// Path to the bee binary permitted for self-exec inside the Seatbelt sandbox, if set.
    pub fn harness_exe(&self) -> Option<&std::path::Path> {
        self.harness_exe.as_deref()
    }

    /// Working directory recorded when this Seatbelt sandbox was built.
    pub fn workdir(&self) -> &std::path::Path {
        &self.workdir
    }
}

/// The execution environment handed to every [`crate::tools::Tool`].
pub enum Sandbox {
    #[cfg(feature = "enforce")]
    Batch(Box<BatchSandbox>),
    Host(Box<HostSandbox>),
    #[cfg(target_os = "linux")]
    Landlock(Box<LandlockSandbox>),
    #[cfg(target_os = "macos")]
    Seatbelt(Box<SeatbeltSandbox>),
    #[cfg(feature = "enforce")]
    Enforced(Box<EnforcedSandbox>),
}

impl Sandbox {
    /// Which sandbox backend is active for this sandbox.
    pub fn backend(&self) -> bee_userspace::SandboxBackend {
        match self {
            Sandbox::Host(_) => bee_userspace::SandboxBackend::Host,
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(_) => bee_userspace::SandboxBackend::Landlock,
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(_) => bee_userspace::SandboxBackend::Seatbelt,
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(_) | Sandbox::Batch(_) => bee_userspace::SandboxBackend::Ebpf,
        }
    }

    /// The Landlock runtime grants system binaries, but a PATH lookup may select
    /// a shell outside those grants (for example, in a user's Nix profile).
    /// Keep PATH resolution for policies that explicitly selected executables.
    pub(crate) fn shell_program(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        if let Self::Landlock(l) = self {
            if l.plan.exec_allow.is_empty() {
                return "/bin/sh";
            }
        }
        "sh"
    }

    /// Whether a kernel/OS sandbox backend (eBPF, Landlock, or Seatbelt) is actively enforcing.
    pub fn is_enforced(&self) -> bool {
        !matches!(self, Sandbox::Host(_))
    }

    // Persistent shells cannot participate in per-call hooks or live cgroup policy changes.
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    pub(crate) fn allows_terminal(&self) -> bool {
        matches!(self, Self::Landlock(_) | Self::Host(_)) && self.workspace_commands_allowed()
    }

    #[cfg(feature = "tui")]
    pub(crate) fn workspace_commands_allowed(&self) -> bool {
        let env = self.child_env();
        env.hooks.is_none()
            && env.provider.is_none()
            && env.extra_providers.is_empty()
            && env.http_scope.is_none()
            && env.call.is_none()
    }

    /// Recompile `policy` and re-populate the live scope's rule maps (007-dynamic-grants). Host is a
    /// no-op (no kernel scope). Every enforced scope reloads through its supervisor, including a
    /// concurrent episode's (018 SC-007).
    pub fn reload(&mut self, policy: &bee_core::Policy) -> Result<(), String> {
        self.check_cleanup()?;
        #[cfg(feature = "enforce")]
        if let Some(path) = self.scope_path() {
            let events =
                std::fs::read_to_string(path.join("cgroup.events")).map_err(|e| e.to_string())?;
            if !events.lines().any(|l| l == "populated 0") {
                return Err("policy reload requires an empty scope; a child or persistent service is still running".into());
            }
        }
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Batch(_) => Err("batch policy is owned by its parent".into()),
            Sandbox::Host(_) => Ok(()),
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(l) => l.reload(policy),
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(s) => s.reload(policy),
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(e) => e.reload(policy),
        }
    }
}

#[cfg(feature = "enforce")]
impl EnforcedSandbox {
    /// Drain `cgroup_id` on this scope's supervisor, counting into this sandbox's audit health and
    /// bounding by its retention limit.
    fn drain_cgroup(&self, cgroup_id: u64) -> Vec<AuditEvent> {
        let mut drained = self.scope.supervisor().drain_cgroup(cgroup_id);
        let mut state = self.env.audit_state.lock().expect("audit state");
        state.health.drain_limited |= drained.limited;
        state.health.queue_dropped = state.health.queue_dropped.saturating_add(drained.dropped);
        state.retain(&mut drained.events);
        drained.events
    }

    /// `scope`'s events since its last drain, counted into this sandbox's audit health and bounded
    /// by its retention limit.
    fn drain_handle(&self, scope: &crate::supervisor::ScopeHandle) -> Vec<AuditEvent> {
        self.drain_cgroup(scope.cgroup_id)
    }

    /// Drain pending events from each registered MCP child scope, either returning those belonging
    /// to `call_server` or filing idle events into `self.env.mcp.audit`.
    fn drain_mcp_scopes(&mut self, call_server: Option<&str>) -> Vec<AuditEvent> {
        let mcp_list = self
            .mcp_scopes
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        if mcp_list.is_empty() {
            return Vec::new();
        }
        let mut matched = Vec::new();
        for m in &mcp_list {
            let events = self.drain_cgroup(m.cgroup_id);
            if Some(m.server.as_str()) == call_server {
                matched.extend(events);
            } else if !events.is_empty() {
                self.env
                    .mcp
                    .audit
                    .entry(m.server.clone())
                    .or_default()
                    .extend(events);
            }
        }
        let sup = self.scope.supervisor();
        self.mcp_scopes
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .retain(|m| sup.is_live(&m.scope_id));
        matched
    }

    /// Why this sandbox's rules are unknown — its own scope's, or its proxy scope's — if a reload
    /// left either so. Every further tool child is refused while this is `Some`.
    fn poisoned(&self) -> Option<String> {
        self.poisoned
            .clone()
            .or_else(|| self.sidecar.as_ref().and_then(|p| p.poisoned()))
    }

    fn sidecar(&self) -> Result<&SidecarScope, String> {
        if let Some(why) = self.poisoned() {
            return Err(format!(
                "proxy scope reload: already in an unknown state: {why}"
            ));
        }
        // Never the tool scope: reloading it with the proxy scope's rules would hand tool
        // children the targets directly.
        self.sidecar
            .as_ref()
            .ok_or_else(|| "no proxy scope to reload".to_string())
    }

    /// Compile `policy` and hand the fresh plan to `Engine::reload_scope` (and any live per-server
    /// MCP child scopes). On a refused reload the prior enforced maps are left in place; on one
    /// that could not be rolled back the sandbox is poisoned and refuses every further tool child.
    fn reload(&mut self, policy: &bee_core::Policy) -> Result<(), String> {
        use bee_userspace::{EnforcementPlan, ScopeMode, SystemResolver};
        let resolver = match &self.env.policy_root {
            Some(root) => {
                SystemResolver::with_root(&**root).map_err(|e| format!("reload compile: {e}"))?
            }
            None => SystemResolver::current(),
        };
        let mut compiled = policy
            .compile(&resolver)
            .map_err(|e| format!("reload compile: {e}"))?;
        if let Some(port) = self.proxy_port {
            compiled = bee_core::compiler::with_proxy_loopback(compiled, port);
        }
        if let Some(b) = &self.ca_bundle {
            compiled.fs.push(bee_core::FsPrimitive::read_grant(b));
        }
        let compiled = crate::tools::exec::tool_scope(compiled)?;
        let plan = EnforcementPlan::prepare(&compiled, ScopeMode::Enforce)
            .map_err(|e| format!("reload plan: {e}"))?;
        if let Some(why) = self.poisoned() {
            return Err(format!("reload scope: already in an unknown state: {why}"));
        }
        let prev_plan = self.scope.plan();
        match self.scope.reload(&plan) {
            Ok(()) => {}
            Err(e @ bee_userspace::ReloadError::Refused(_)) => {
                return Err(format!("reload scope: {e}"));
            }
            Err(e @ bee_userspace::ReloadError::Inconsistent(_)) => {
                let msg = e.to_string();
                self.poisoned = Some(msg.clone());
                return Err(format!("reload scope: {msg}"));
            }
        }

        let mcp_list = self
            .mcp_scopes
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let sup = self.scope.supervisor();
        let mut reloaded_mcp: Vec<(String, u64)> = Vec::new();
        for m in &mcp_list {
            if !sup.is_live(&m.scope_id) {
                continue;
            }
            match sup.reload_by_id(&m.scope_id, m.cgroup_id, &plan) {
                Ok(()) => reloaded_mcp.push((m.scope_id.clone(), m.cgroup_id)),
                Err(e @ bee_userspace::ReloadError::Refused(_)) => {
                    if let Some(prev) = &prev_plan {
                        if let Err(rb) = self.scope.reload(prev) {
                            self.poisoned = Some(format!("rollback scope: {rb}"));
                        }
                        for (id, cgid) in &reloaded_mcp {
                            if let Err(rb) = sup.reload_by_id(id, *cgid, prev) {
                                self.poisoned = Some(format!("rollback mcp scope {id}: {rb}"));
                            }
                        }
                    } else {
                        self.poisoned = Some(format!(
                            "mcp scope '{}' refused reload with no rollback plan: {e}",
                            m.server
                        ));
                    }
                    return Err(format!("reload mcp scope '{}': {e}", m.server));
                }
                Err(e @ bee_userspace::ReloadError::Inconsistent(_)) => {
                    let msg = format!("mcp scope '{}': {e}", m.server);
                    self.poisoned = Some(msg.clone());
                    return Err(format!("reload scope: {msg}"));
                }
            }
        }
        Ok(())
    }
}

/// Build the credential strip-list: the default provider key vars plus any configured key var name.
pub fn key_vars(api_key_env: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> = DEFAULT_KEY_VARS.iter().map(|s| s.to_string()).collect();
    if let Some(k) = api_key_env {
        if !k.is_empty() && !v.iter().any(|e| e == k) {
            v.push(k.to_string());
        }
    }
    v
}

impl Sandbox {
    /// A no-scope sandbox that strips `strip_env` from every child.
    pub fn host(strip_env: Vec<String>) -> Self {
        Sandbox::Host(Box::new(HostSandbox {
            env: ChildEnv::new(strip_env),
            #[cfg(feature = "test-support")]
            scripted: None,
            #[cfg(feature = "test-support")]
            executor_cgroup_id: None,
        }))
    }

    /// A host sandbox whose drains return `audit`'s scripted batches (024 R1). Test-only.
    #[cfg(feature = "test-support")]
    pub fn host_scripted(strip_env: Vec<String>, audit: std::sync::Arc<ScriptedAudit>) -> Self {
        Sandbox::Host(Box::new(HostSandbox {
            env: ChildEnv::new(strip_env),
            scripted: Some(audit),
            executor_cgroup_id: None,
        }))
    }

    /// A sandbox confined by unprivileged Linux Landlock + seccomp.
    #[cfg(target_os = "linux")]
    pub fn landlock(
        plan: bee_userspace::LandlockPlan,
        workdir: std::path::PathBuf,
        strip_env: Vec<String>,
    ) -> Self {
        Sandbox::Landlock(Box::new(LandlockSandbox {
            plan,
            workdir,
            env: ChildEnv::new(strip_env),
            proxy_port: None,
            ca_bundle: None,
        }))
    }

    /// A sandbox confined by experimental macOS Seatbelt (`/usr/bin/sandbox-exec`).
    #[cfg(target_os = "macos")]
    pub fn seatbelt(
        plan: bee_userspace::SeatbeltPlan,
        workdir: std::path::PathBuf,
        harness_exe: Option<std::path::PathBuf>,
        strip_env: Vec<String>,
    ) -> Self {
        Sandbox::Seatbelt(Box::new(SeatbeltSandbox {
            plan,
            workdir,
            harness_exe,
            env: ChildEnv::new(strip_env),
        }))
    }

    #[cfg(feature = "tui")]
    pub(crate) fn edit_review(&self) -> Option<&crate::tools::files::EditSender> {
        self.child_env().review.as_ref()
    }
    #[cfg(feature = "tui")]
    pub(crate) fn set_edit_review(&mut self, tx: Option<crate::tools::files::EditSender>) {
        self.child_env_mut().review = tx;
    }
    fn child_env(&self) -> &ChildEnv {
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Batch(b) => &b.env,
            Sandbox::Host(h) => &h.env,
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(l) => &l.env,
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(s) => &s.env,
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(e) => &e.env,
        }
    }

    fn child_env_mut(&mut self) -> &mut ChildEnv {
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Batch(b) => &mut b.env,
            Sandbox::Host(h) => &mut h.env,
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(l) => &mut l.env,
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(s) => &mut s.env,
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(e) => &mut e.env,
        }
    }

    /// Mark which tool call the next children are spawned for; `None` once it returns (019 P3). The
    /// loop sets this around every `ToolRegistry::execute`.
    pub fn set_call_context(&mut self, call: Option<CallContext>) {
        self.child_env_mut().call = call;
    }

    #[cfg(feature = "durable-sessions")]
    pub(crate) fn durable_compatible(&self) -> bool {
        let env = self.child_env();
        env.hooks.is_none() && env.provider.is_none() && env.http_scope.is_none()
    }

    /// The tool call currently executing, if any.
    pub fn call_context(&self) -> Option<&CallContext> {
        self.child_env().call.as_ref()
    }

    /// Publish this session's per-result byte cap for `read_file` and typed tools (`0` = unset).
    pub fn set_read_budget(&mut self, bytes: usize) {
        self.child_env_mut().read_budget = bytes;
    }

    /// Read this session's published per-result byte cap (`0` when unset).
    pub fn read_budget(&self) -> usize {
        self.child_env().read_budget
    }

    /// Start a tool call: set its context, then run the harness's [`CallHooks::begin`] (019). The loop
    /// calls this before `ToolRegistry::execute` and [`end_call`](Self::end_call) after the call and
    /// its one possible retry.
    pub async fn begin_call(&mut self, call: CallContext) {
        let hooks = self.child_env().hooks.clone();
        if let Some(h) = &hooks {
            h.begin(&call).await;
        }
        self.child_env_mut().call = Some(call);
    }

    /// End the current tool call: run [`CallHooks::end`], clear the context, and return the proxy
    /// events the call produced (019 T045) — kept apart from kernel audit by type.
    pub async fn end_call(&mut self) -> Vec<crate::proxy_event::ProxyEvent> {
        let hooks = self.child_env().hooks.clone();
        let call = self.child_env_mut().call.take();
        match (&hooks, &call) {
            (Some(h), Some(c)) => {
                h.end(c).await;
                h.take_events(c)
            }
            _ => Vec::new(),
        }
    }

    /// Install the interception session's scope hook (019 US3).
    pub fn set_http_scope_hook(&mut self, hook: std::sync::Arc<dyn HttpScopeHook>) {
        self.child_env_mut().http_scope = Some(hook);
    }

    /// Apply `policy`'s `[policy.http]` to the running proxy, atomically across both layers: reload
    /// the sidecar scope's kernel rules, then update the worker; if the worker update fails, put the
    /// previous kernel plan back and return the error (019 T065). Advisory sessions have no sidecar,
    /// so only the worker is updated.
    pub async fn apply_http_scope(&mut self, policy: &bee_core::Policy) -> Result<(), String> {
        let hook = self
            .child_env()
            .http_scope
            .clone()
            .ok_or("this session has no interception proxy")?;
        let (proxy_scope, scope) = hook.compile(policy)?;
        #[cfg(feature = "enforce")]
        let previous = self.sidecar_snapshot();
        #[cfg(feature = "enforce")]
        if previous.is_some() {
            self.reload_sidecar(&proxy_scope, &scope)?;
        }
        #[cfg(not(feature = "enforce"))]
        let _ = proxy_scope;
        let updated = hook.update(scope).await;
        #[cfg(feature = "enforce")]
        if let (Err(e), Some(p)) = (&updated, previous) {
            if let Err(r) = self.restore_sidecar(&p) {
                let detail = format!("{e}; and the proxy scope rollback also failed: {r}");
                self.cleanup_failed(detail.clone());
                return Err(detail);
            }
        }
        updated
    }

    /// Harness notes for the top of the next turn (019 US8).
    pub fn turn_notes(&self) -> Vec<String> {
        self.child_env()
            .hooks
            .as_ref()
            .map(|h| h.turn_notes())
            .unwrap_or_default()
    }

    /// Install the harness's per-call hooks (019 interception).
    pub fn set_call_hooks(&mut self, hooks: std::sync::Arc<dyn CallHooks>) {
        self.child_env_mut().hooks = Some(hooks);
    }

    /// Install the per-call environment overlay (harness only — e.g. the interception proxy's
    /// `HTTP_PROXY` credential). Applied to every child spawned while a call context is set.
    pub fn set_env_provider(&mut self, provider: EnvProvider) {
        self.child_env_mut().provider = Some(std::sync::Arc::new(provider));
    }

    /// Append an additional per-call environment overlay (e.g. `BEE_ACTION_MARKER`, MOON-363)
    /// without replacing an existing primary overlay such as `ProxyCredentials`.
    pub fn add_env_provider(&mut self, provider: EnvProvider) {
        self.child_env_mut()
            .extra_providers
            .push(std::sync::Arc::new(provider));
    }

    /// A sandbox confined to `scope` (`--features enforce`). The scope's supervisor keeps the
    /// engine attached for as long as any handle to it lives.
    #[cfg(feature = "enforce")]
    pub fn enforced(scope: crate::supervisor::ScopeHandle, strip_env: Vec<String>) -> Self {
        Sandbox::Enforced(Box::new(EnforcedSandbox {
            scope,
            env: ChildEnv::new(strip_env),
            sidecar: None,
            mcp_scopes: std::sync::Mutex::new(Vec::new()),
            proxy_port: None,
            ca_bundle: None,
            poisoned: None,
        }))
    }

    /// Create a dedicated flat sibling kernel scope for a long-lived stdio MCP server (`enforce`
    /// only). Returns `Ok(None)` on `Host` or `Batch` sandboxes so callers fall back to spawning in
    /// `self` with `tgid` attribution.
    ///
    /// Giving each stdio MCP server its own sibling cgroup (`{parent}-mcp-{name}-{seq}`):
    /// 1. keeps the session's `tool_scope` at `populated 0` between tool calls so `Sandbox::reload`
    ///    (reactive escalation and lease narrowing) works while stdio MCP servers are running;
    /// 2. attributes every grandchild process spawned by the MCP server to `mcp:{server_name}` and
    ///    reaps the entire cgroup tree (`cgroup.kill`) on teardown.
    #[cfg_attr(not(feature = "enforce"), allow(unused_variables))]
    pub fn mcp_child_sandbox(&self, server_name: &str) -> Result<Option<Sandbox>, String> {
        self.check_cleanup()?;
        #[cfg(feature = "enforce")]
        if let Sandbox::Enforced(e) = self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT_MCP_SCOPE: AtomicU64 = AtomicU64::new(0);
            let plan = e.scope.plan().ok_or_else(|| {
                "enforced scope has no active plan (already torn down)".to_string()
            })?;
            let safe_name: String = server_name
                .chars()
                .take(48)
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let seq = NEXT_MCP_SCOPE.fetch_add(1, Ordering::Relaxed);
            let scope_id = format!("{}-mcp-{safe_name}-{seq}", e.scope.id);
            let label = format!("mcp:{server_name}");
            let child_scope =
                e.scope
                    .supervisor()
                    .create_scope(&scope_id, &label, Some(&e.scope), &plan)?;
            let cgroup_id = child_scope.cgroup_id;
            e.mcp_scopes
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(McpScopeRef {
                    server: server_name.to_string(),
                    scope_id,
                    cgroup_id,
                });
            let mut env = ChildEnv::new(e.env.strip_env.to_vec());
            env.cleanup_error = e.env.cleanup_error.clone();
            env.cwd = e.env.cwd.clone();
            env.policy_root = e.env.policy_root.clone();
            env.provider = e.env.provider.clone();
            env.extra_providers = e.env.extra_providers.clone();
            let child = Sandbox::Enforced(Box::new(EnforcedSandbox {
                scope: child_scope,
                env,
                sidecar: None,
                mcp_scopes: std::sync::Mutex::new(Vec::new()),
                proxy_port: e.proxy_port,
                ca_bundle: e.ca_bundle.clone(),
                poisoned: None,
            }));
            return Ok(Some(child));
        }
        Ok(None)
    }

    /// The supervisor that owns this sandbox's scope, when it has one — what a scope beside it
    /// (a sidecar, a subagent) is created on.
    #[cfg(feature = "enforce")]
    pub fn supervisor(&self) -> Option<&crate::supervisor::Supervisor> {
        match self {
            Sandbox::Enforced(e) => Some(e.scope.supervisor()),
            _ => None,
        }
    }

    /// Whether this sandbox can host a sidecar scope (019 P4). Only an `EnforcedSandbox` can: a host
    /// sandbox has no kernel scope to give it, Landlock/Seatbelt lack eBPF sidecar scopes, and a
    /// batch slot's policy belongs to its parent.
    pub fn sidecar_supported(&self) -> Result<(), SidecarUnsupported> {
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Batch(_) => Err(SidecarUnsupported {
                reason: "batch executor",
            }),
            Sandbox::Host(_) => Err(SidecarUnsupported {
                reason: "host sandbox has no kernel scope",
            }),
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(_) => Err(SidecarUnsupported {
                reason: "landlock sandbox does not support eBPF sidecar scopes",
            }),
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(_) => Err(SidecarUnsupported {
                reason: "seatbelt sandbox does not support eBPF sidecar scopes",
            }),
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(_) => Ok(()),
        }
    }

    /// Attach a sidecar scope created on this sandbox's engine before it moved in (019 P4). Refused,
    /// fail-closed, on any sandbox that cannot host one; the scope is handed back so the caller can
    /// tear it down.
    #[cfg(feature = "enforce")]
    #[allow(clippy::result_large_err)]
    pub fn with_sidecar(
        self,
        sidecar: SidecarScope,
    ) -> Result<Self, (Self, SidecarScope, SidecarUnsupported)> {
        if let Err(e) = self.sidecar_supported() {
            return Err((self, sidecar, e));
        }
        match self {
            Sandbox::Enforced(mut e) => {
                e.sidecar = Some(sidecar);
                Ok(Sandbox::Enforced(e))
            }
            other => {
                let e = SidecarUnsupported {
                    reason: "not an enforced sandbox",
                };
                Err((other, sidecar, e))
            }
        }
    }

    /// Record the session proxy's loopback port so a reload of the tool scope keeps it as the only
    /// network rule (019). A no-op on a sandbox with no kernel scope.
    #[allow(unused_variables)]
    pub fn set_proxy_loopback(&mut self, port: u16, ca_bundle: Option<std::path::PathBuf>) {
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(e) => {
                e.proxy_port = Some(port);
                e.ca_bundle = ca_bundle;
            }
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(l) => {
                l.proxy_port = Some(port);
                l.ca_bundle = ca_bundle;
            }
            _ => {}
        }
    }

    /// The proxy scope, when one is attached — what the worker's resolver admits into (026 R9).
    #[cfg(feature = "enforce")]
    pub fn sidecar_scope(&self) -> Option<&SidecarScope> {
        match self {
            Sandbox::Enforced(e) => e.sidecar.as_ref(),
            _ => None,
        }
    }

    /// A fork-safe `pre_exec` closure joining the sidecar scope — what the sidecar's one child is
    /// spawned with. `Err` when there is no sidecar.
    #[cfg(feature = "enforce")]
    pub fn sidecar_join_closure(
        &self,
    ) -> Result<impl Fn() -> io::Result<()> + Send + Sync + 'static, String> {
        match self.sidecar_scope() {
            Some(s) => s.handle().join_closure().map_err(|err| err.to_string()),
            None => Err("no sidecar scope".into()),
        }
    }

    /// Recompile the **sidecar** scope for a widened `[policy.http]` (019 US3): `proxy` is the
    /// compiled proxy scope, `http` the worker's. Addresses admitted for names still declared are
    /// kept. On error the prior maps stay in place, exactly as [`Sandbox::reload`] does for the
    /// tool scope.
    #[cfg(feature = "enforce")]
    pub fn reload_sidecar(
        &mut self,
        proxy: &bee_core::CompiledPolicy,
        http: &bee_core::compiler::HttpScope,
    ) -> Result<(), String> {
        match self {
            Sandbox::Enforced(e) => e.sidecar()?.rescope(proxy, http),
            _ => Err("no sidecar scope to reload".into()),
        }
    }

    /// Restore the sidecar as `snap` recorded it — the rollback after a widening the worker could
    /// not apply (019 US3).
    #[cfg(feature = "enforce")]
    pub fn restore_sidecar(
        &mut self,
        snap: &crate::proxy_scope::ProxySnapshot,
    ) -> Result<(), String> {
        match self {
            Sandbox::Enforced(e) => e.sidecar()?.restore(snap),
            _ => Err("no sidecar scope to reload".into()),
        }
    }

    /// The sidecar's current rules, for a caller that wants to roll back to them.
    #[cfg(feature = "enforce")]
    pub fn sidecar_snapshot(&self) -> Option<crate::proxy_scope::ProxySnapshot> {
        self.sidecar_scope().map(|s| s.snapshot())
    }

    /// The sidecar scope's kernel events drained since the last call, each with `scope_id` set to
    /// the sidecar's label. Kept apart from [`drain_audit`](Self::drain_audit) on purpose: a proxy
    /// scope denial is not the tool call's denial and must never drive tool-scope escalation.
    pub fn drain_sidecar_audit(&mut self) -> Vec<AuditEvent> {
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(e) => match &e.sidecar {
                Some(side) => e.drain_handle(side.handle()),
                None => Vec::new(),
            },
            Sandbox::Host(h) => {
                let mut events = h.next_scripted(true);
                self.retain_audit(&mut events);
                events
            }
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(_) => Vec::new(),
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(_) => Vec::new(),
            #[cfg(feature = "enforce")]
            Sandbox::Batch(_) => Vec::new(),
        }
    }

    /// The scope's cgroup id, when enforcing (used to filter audit events).
    #[cfg(feature = "enforce")]
    pub fn cgroup_id(&self) -> Option<u64> {
        match self {
            Sandbox::Enforced(e) => Some(e.scope.cgroup_id),
            _ => None,
        }
    }

    /// Build a hardened, credential-stripped [`Command`] for a tool child. Under `enforce` the child
    /// also joins the scope cgroup before exec. The caller runs/waits on it (async, via tokio).
    pub fn tool_command(&self, program: &str, args: &[String]) -> Result<Command, SpawnError> {
        self.tool_command_for(None, program, args, &[])
    }

    /// [`tool_command`](Self::tool_command) for a child that belongs to `call` rather than to the
    /// current tool call — a long-lived MCP stdio server, attributed `mcp:<server>` (019 T042). Same
    /// scope, same hardening, same environment rules.
    pub fn tool_command_as(
        &self,
        call: &CallContext,
        program: &str,
        args: &[String],
    ) -> Result<Command, SpawnError> {
        self.tool_command_for(Some(call), program, args, &[])
    }

    /// [`tool_command_as`](Self::tool_command_as) with additional operator-approved environment
    /// variables applied **before** the sandbox's own call overlays (`HTTP_PROXY`, `SSL_CERT_FILE`,
    /// `BEE_ACTION_MARKER`, …) so sandbox enforcement variables always take precedence.
    pub fn tool_command_as_with_extra_env(
        &self,
        call: &CallContext,
        program: &str,
        args: &[String],
        extra_env: &[(String, String)],
    ) -> Result<Command, SpawnError> {
        self.tool_command_for(Some(call), program, args, extra_env)
    }

    /// Run [`CallHooks::begin`] for a side call (not the loop's current one) — e.g. issue an MCP
    /// server's proxy credential before it spawns.
    pub async fn begin_side_call(&self, call: &CallContext) {
        if let Some(h) = self.child_env().hooks.clone() {
            h.begin(call).await;
        }
    }

    /// Run [`CallHooks::end`] for a side call and return the proxy events it produced — e.g.
    /// revoke a harness's proxy credential once it has exited.
    pub async fn end_side_call(&self, call: &CallContext) -> Vec<crate::proxy_event::ProxyEvent> {
        match self.child_env().hooks.clone() {
            Some(h) => {
                h.end(call).await;
                h.take_events(call)
            }
            None => Vec::new(),
        }
    }

    fn tool_command_for(
        &self,
        call: Option<&CallContext>,
        program: &str,
        args: &[String],
        extra_env: &[(String, String)],
    ) -> Result<Command, SpawnError> {
        self.check_cleanup()
            .map_err(|e| SpawnError::Io(io::Error::other(e)))?;
        match self {
            #[cfg(feature = "enforce")]
            Sandbox::Batch(b) => {
                let procs = bee_userspace::cgroup::procs_path_c(&b.path)?;
                let join = move || bee_userspace::cgroup::raw_join_self(&procs);
                let mut cmd = hardened_command(program, args, Some(join))?;
                b.env.apply_with_extra_env(&mut cmd, call, extra_env)?;
                Ok(cmd)
            }
            Sandbox::Host(h) => {
                // No cgroup join; hardening + env strip only.
                let mut cmd = hardened_command::<fn() -> io::Result<()>>(program, args, None)?;
                h.env.apply_with_extra_env(&mut cmd, call, extra_env)?;
                Ok(cmd)
            }
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(l) => {
                let mut cmd = l.plan.command(program, args)?;
                l.env.apply_with_extra_env(&mut cmd, call, extra_env)?;
                Ok(cmd)
            }
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(s) => {
                let mut cmd = s.plan.command(program, args)?;
                s.env.apply_with_extra_env(&mut cmd, call, extra_env)?;
                Ok(cmd)
            }
            #[cfg(feature = "enforce")]
            Sandbox::Enforced(e) => {
                if let Some(why) = e.poisoned() {
                    return Err(SpawnError::Io(io::Error::other(format!(
                        "scope is in an unknown state after a failed reload; refusing to run: {why}"
                    ))));
                }
                let join = e
                    .scope
                    .join_closure()
                    .map_err(|err| SpawnError::Io(io::Error::other(err.to_string())))?;
                let mut cmd = hardened_command(program, args, Some(join))?;
                e.env.apply_with_extra_env(&mut cmd, call, extra_env)?;
                Ok(cmd)
            }
        }
    }

    fn audit_state(&self) -> &std::sync::Mutex<AuditState> {
        &self.child_env().audit_state
    }

    pub fn audit_health(&self) -> crate::transcript::AuditHealth {
        self.audit_state()
            .lock()
            .expect("audit state")
            .health
            .clone()
    }

    pub(crate) fn audit_warning(&self) -> Option<String> {
        let health = self.audit_health();
        let mut state = self.audit_state().lock().expect("audit state");
        if health.incomplete() && !state.warned {
            state.warned = true;
            Some(format!("audit evidence incomplete: {} queue drops, {} retention drops, stream failed={}, drain limited={}", health.queue_dropped, health.retention_dropped, health.stream_failed, health.drain_limited))
        } else {
            None
        }
    }

    /// Bound retained events over the sandbox's entire lifetime, including REPL exchanges.
    pub(crate) fn retain_audit(&self, events: &mut Vec<AuditEvent>) {
        self.audit_state()
            .lock()
            .expect("audit state")
            .retain(events);
    }

    fn cleanup_error(&self) -> &std::sync::Mutex<Option<String>> {
        &self.child_env().cleanup_error
    }

    pub fn check_cleanup(&self) -> Result<(), String> {
        #[cfg(feature = "enforce")]
        if let Self::Enforced(e) = self {
            if let Some(reason) = e.poisoned() {
                return Err(reason);
            }
        }
        let guard = self
            .cleanup_error()
            .lock()
            .map_err(|_| "cleanup state lock poisoned".to_string())?;
        match &*guard {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    pub(crate) fn policy_update_guard(&self) -> PolicyUpdateGuard {
        PolicyUpdateGuard(Some(self.child_env().cleanup_error.clone()))
    }

    pub(crate) fn cleanup_failed(&self, error: String) {
        *self.cleanup_error().lock().expect("cleanup state") = Some(error);
    }

    /// The cleanup state a child's owner reports into ([`Sandbox::cleanup_failed`]), for an owner
    /// that does not borrow the sandbox (a background job).
    pub(crate) fn cleanup_report(&self) -> std::sync::Arc<std::sync::Mutex<Option<String>>> {
        self.child_env().cleanup_error.clone()
    }

    /// Whether this is a batch or parallel member's borrowed slot, which is torn down when its
    /// call ends — nothing started in it may outlive the call.
    pub(crate) fn is_batch_slot(&self) -> bool {
        #[cfg(feature = "enforce")]
        {
            matches!(self, Sandbox::Batch(_))
        }
        #[cfg(not(feature = "enforce"))]
        {
            false
        }
    }

    /// The kernel scope this sandbox's tool children join, when it has its own (018: a subagent's
    /// scope is created beside it, on the same supervisor).
    #[cfg(feature = "enforce")]
    pub fn scope_handle(&self) -> Option<&crate::supervisor::ScopeHandle> {
        match self {
            Self::Enforced(e) => Some(&e.scope),
            _ => None,
        }
    }

    /// The environment variables no tool child of this sandbox inherits — what a subagent's sandbox
    /// must strip too (018).
    pub fn strip_env(&self) -> Vec<String> {
        self.child_env().strip_env.to_vec()
    }

    /// The directory children start in, when one is set (026).
    pub fn cwd(&self) -> Option<&std::path::Path> {
        self.child_env().cwd.as_deref()
    }

    /// Start every child in `dir` (an ACP session's working directory). A tool that names its own
    /// directory still overrides it.
    pub fn set_cwd(&mut self, dir: Option<std::path::PathBuf>) {
        self.child_env_mut().cwd = dir.map(Into::into);
    }

    /// The directory `:project_root` stands for in this sandbox's policy, when one was set. `None`:
    /// the process cwd.
    pub fn policy_root(&self) -> Option<&std::path::Path> {
        self.child_env().policy_root.as_deref()
    }

    /// Resolve `:project_root` against `dir` on every later recompile of this sandbox's policy,
    /// and for the subagents spawned from it. An empty path means the process cwd.
    pub fn set_policy_root(&mut self, dir: Option<std::path::PathBuf>) {
        self.child_env_mut().policy_root =
            dir.filter(|d| !d.as_os_str().is_empty()).map(Into::into);
    }

    /// The executor slot cgroup id when this sandbox is a parallel/batch slot under `enforce`
    /// (or a scripted-audit parallel slot under `test-support`). `None` otherwise.
    pub fn executor_cgroup_id(&self) -> Option<u64> {
        match self {
            #[cfg(feature = "enforce")]
            Self::Batch(b) => Some(b.cgroup_id),
            #[cfg(feature = "test-support")]
            Self::Host(h) => h.executor_cgroup_id,
            #[cfg(not(feature = "test-support"))]
            Self::Host(_) => None,
            #[cfg(target_os = "linux")]
            Self::Landlock(_) => None,
            #[cfg(target_os = "macos")]
            Self::Seatbelt(_) => None,
            #[cfg(feature = "enforce")]
            Self::Enforced(_) => None,
        }
    }

    #[cfg(feature = "enforce")]
    pub(crate) fn scope_path(&self) -> Option<&std::path::Path> {
        match self {
            Self::Batch(b) => Some(&b.path),
            Self::Host(_) => None,
            #[cfg(target_os = "linux")]
            Self::Landlock(_) => None,
            #[cfg(target_os = "macos")]
            Self::Seatbelt(_) => None,
            Self::Enforced(e) => Some(&e.scope.path),
        }
    }

    /// Allocate an isolated per-call slot for a concurrent read-only tool batch.
    /// Under `enforce`, creates a child cgroup directory beneath the parent scope so kernel audit
    /// events carry this slot's `executor_cgroup_id` and can be demuxed by the parent.
    pub(crate) fn parallel_slot(&self, call: CallContext) -> std::io::Result<ParallelSlot> {
        self.check_cleanup().map_err(std::io::Error::other)?;
        #[cfg(feature = "enforce")]
        if let Some(parent) = self.scope_path() {
            use std::os::unix::fs::MetadataExt;
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = parent.join(format!(
                "parallel-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path)?;
            let cgroup_id = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta.ino(),
                Err(e) => {
                    let _ = std::fs::remove_dir(&path);
                    return Err(e);
                }
            };
            let mut env = ChildEnv::new(self.child_env().strip_env.to_vec());
            #[cfg(feature = "tui")]
            {
                env.review = self.edit_review().cloned();
            }
            env.cleanup_error = self.child_env().cleanup_error.clone();
            env.cwd = self.child_env().cwd.clone();
            env.policy_root = self.child_env().policy_root.clone();
            env.provider = self.child_env().provider.clone();
            env.extra_providers = self.child_env().extra_providers.clone();
            env.read_budget = self.child_env().read_budget;
            env.call = Some(call);
            return Ok(ParallelSlot {
                sandbox: Self::Batch(Box::new(BatchSandbox {
                    path: path.clone(),
                    cgroup_id,
                    env,
                })),
                executor_cgroup_id: Some(cgroup_id),
                path: Some(path),
            });
        }
        #[cfg(feature = "test-support")]
        let slot_id = match self {
            Self::Host(h) if h.scripted.is_some() => {
                use std::sync::atomic::{AtomicU64, Ordering};
                static NEXT_HOST_SLOT: AtomicU64 = AtomicU64::new(1);
                Some(NEXT_HOST_SLOT.fetch_add(1, Ordering::Relaxed))
            }
            _ => None,
        };
        #[cfg(not(feature = "test-support"))]
        let slot_id: Option<u64> = None;

        let mut env = ChildEnv::new(self.child_env().strip_env.to_vec());
        #[cfg(feature = "tui")]
        {
            env.review = self.edit_review().cloned();
        }
        env.cleanup_error = self.child_env().cleanup_error.clone();
        env.cwd = self.child_env().cwd.clone();
        env.policy_root = self.child_env().policy_root.clone();
        env.provider = self.child_env().provider.clone();
        env.extra_providers = self.child_env().extra_providers.clone();
        env.read_budget = self.child_env().read_budget;
        env.call = Some(call);
        let sandbox = match self {
            #[cfg(target_os = "linux")]
            Self::Landlock(l) => Sandbox::Landlock(Box::new(LandlockSandbox {
                plan: l.plan.clone(),
                workdir: l.workdir.clone(),
                env,
                proxy_port: l.proxy_port,
                ca_bundle: l.ca_bundle.clone(),
            })),
            #[cfg(target_os = "macos")]
            Self::Seatbelt(s) => Sandbox::Seatbelt(Box::new(SeatbeltSandbox {
                plan: s.plan.clone(),
                workdir: s.workdir.clone(),
                harness_exe: s.harness_exe.clone(),
                env,
            })),
            _ => Sandbox::Host(Box::new(HostSandbox {
                env,
                #[cfg(feature = "test-support")]
                scripted: None,
                #[cfg(feature = "test-support")]
                executor_cgroup_id: slot_id,
            })),
        };
        Ok(ParallelSlot {
            sandbox,
            executor_cgroup_id: slot_id,
            #[cfg(feature = "enforce")]
            path: None,
        })
    }

    /// Allocate a stable slot before dispatch. It stays present until the driver has
    /// durably recorded quiescence, so crash recovery can verify its inode.
    #[cfg(feature = "durable-sessions")]
    pub(crate) fn batch_slot(&self) -> std::io::Result<Self> {
        self.check_cleanup().map_err(std::io::Error::other)?;
        #[cfg(feature = "enforce")]
        if let Some(parent) = self.scope_path() {
            use std::os::unix::fs::MetadataExt;
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            if !self.durable_compatible() {
                return Err(std::io::Error::other(
                    "batch sandbox has incompatible hooks",
                ));
            }
            let path = parent.join(format!(
                "batch-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path)?;
            let cgroup_id = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta.ino(),
                Err(e) => {
                    let _ = std::fs::remove_dir(&path);
                    return Err(e);
                }
            };
            let mut env = ChildEnv::new(self.child_env().strip_env.to_vec());
            #[cfg(feature = "tui")]
            {
                env.review = self.edit_review().cloned();
            }
            env.cleanup_error = self.child_env().cleanup_error.clone();
            env.cwd = self.child_env().cwd.clone();
            env.read_budget = self.child_env().read_budget;
            return Ok(Self::Batch(Box::new(BatchSandbox {
                path,
                cgroup_id,
                env,
            })));
        }
        let mut slot = match self {
            #[cfg(target_os = "linux")]
            Self::Landlock(l) => Self::Landlock(Box::new(LandlockSandbox {
                plan: l.plan.clone(),
                workdir: l.workdir.clone(),
                env: ChildEnv::new(self.child_env().strip_env.to_vec()),
                proxy_port: l.proxy_port,
                ca_bundle: l.ca_bundle.clone(),
            })),
            #[cfg(target_os = "macos")]
            Self::Seatbelt(s) => Self::Seatbelt(Box::new(SeatbeltSandbox {
                plan: s.plan.clone(),
                workdir: s.workdir.clone(),
                harness_exe: s.harness_exe.clone(),
                env: ChildEnv::new(self.child_env().strip_env.to_vec()),
            })),
            _ => Self::host(self.child_env().strip_env.to_vec()),
        };
        #[cfg(feature = "tui")]
        slot.set_edit_review(self.edit_review().cloned());
        slot.child_env_mut().cleanup_error = self.child_env().cleanup_error.clone();
        slot.child_env_mut().cwd = self.child_env().cwd.clone();
        slot.child_env_mut().read_budget = self.child_env().read_budget;
        Ok(slot)
    }

    /// Short-lived tools own a child cgroup. Persistent transports use `tool_command` instead.
    pub(crate) fn invocation_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<(Command, Option<std::path::PathBuf>), SpawnError> {
        self.check_cleanup()
            .map_err(|e| SpawnError::Io(io::Error::other(e)))?;
        #[cfg(feature = "enforce")]
        if let Some(parent) = self.scope_path() {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            // Check poisoning before creating any resources.
            let _ = self.tool_command(program, args)?;
            let path = parent.join(format!("call-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir(&path)?;
            let result = (|| {
                let _kill = std::fs::OpenOptions::new()
                    .write(true)
                    .open(path.join("cgroup.kill"))?;
                let procs = bee_userspace::cgroup::procs_path_c(&path)?;
                let join = move || bee_userspace::cgroup::raw_join_self(&procs);
                let mut cmd = hardened_command(program, args, Some(join))?;
                self.child_env().apply_with_extra_env(&mut cmd, None, &[])?;
                Ok(cmd)
            })();
            return match result {
                Ok(cmd) => Ok((cmd, Some(path))),
                Err(e) => {
                    let _ = std::fs::remove_dir(path);
                    Err(e)
                }
            };
        }
        self.tool_command(program, args).map(|cmd| (cmd, None))
    }

    /// A point at which every event the kernel wrote for this call is drainable. Every sandbox
    /// already is: an enforced drain reads the ring itself, through its supervisor (018), so there
    /// is nothing in flight to wait for. Kept as the loops' one place to wait should an audit source
    /// ever be asynchronous again.
    pub async fn settle(&mut self) {}

    /// Drain and return the audit events for this scope since the last drain (empty for `Host`).
    /// Non-blocking (research H5): the records are already buffered in the ring (sync) or channel
    /// (async).
    ///
    /// `call_server` is the MCP server the call being drained is made to, if any. Events from that
    /// server's own process are returned — they are the call's. Those of any other MCP server are not:
    /// they are recorded under that server (see [`Sandbox::set_mcp_servers`], 024 FR-027).
    pub fn drain_audit(&mut self, call_server: Option<&str>) -> Vec<AuditEvent> {
        let events = self.drain_scope_audit();
        #[cfg_attr(not(feature = "enforce"), allow(unused_mut))]
        let mut out = self.child_env_mut().mcp.route(events, call_server);
        #[cfg(feature = "enforce")]
        if let Sandbox::Enforced(e) = self {
            out.extend(e.drain_mcp_scopes(call_server));
        }
        out
    }

    /// The MCP servers running in the tool scope, as `(name, tgid)`. From now on, drained events of
    /// those processes are recorded under their server instead of the open call (024 FR-027).
    pub fn set_mcp_servers(&mut self, servers: impl IntoIterator<Item = (String, u32)>) {
        self.child_env_mut().mcp.servers = servers.into_iter().map(|(n, t)| (t, n)).collect();
    }

    /// The MCP servers registered with [`Sandbox::set_mcp_servers`], as `(name, tgid)` by name.
    pub fn mcp_servers(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = self
            .child_env()
            .mcp
            .servers
            .iter()
            .map(|(t, n)| (n.clone(), *t))
            .collect();
        v.sort();
        v
    }

    /// The kernel events each MCP server's own scope (or process, in host mode) produced since the
    /// last take, by server.
    pub fn take_mcp_audit(&mut self) -> std::collections::BTreeMap<String, Vec<AuditEvent>> {
        #[cfg(feature = "enforce")]
        if let Sandbox::Enforced(e) = self {
            let _ = e.drain_mcp_scopes(None);
        }
        std::mem::take(&mut self.child_env_mut().mcp.audit)
    }

    /// The kernel events each MCP server's own process produced so far, as recorded by the drains
    /// of the calls made since the last take.
    pub fn mcp_audit(&self) -> &std::collections::BTreeMap<String, Vec<AuditEvent>> {
        &self.child_env().mcp.audit
    }

    /// At the end of a session: drain the scope once more, so what the servers did after the last
    /// call is recorded too, then take the record. Tool-scope events of no server that arrive after
    /// the last call belong to no call, and are not returned.
    pub async fn finish_mcp_audit(
        &mut self,
    ) -> std::collections::BTreeMap<String, Vec<AuditEvent>> {
        self.settle().await;
        let _ = self.drain_audit(None);
        self.take_mcp_audit()
    }

    fn drain_scope_audit(&mut self) -> Vec<AuditEvent> {
        let mut out = match self {
            #[cfg(feature = "enforce")]
            Sandbox::Batch(_) => Vec::new(),
            Sandbox::Host(h) => h.next_scripted(false),
            #[cfg(target_os = "linux")]
            Sandbox::Landlock(_) => Vec::new(),
            #[cfg(target_os = "macos")]
            Sandbox::Seatbelt(_) => Vec::new(),
            #[cfg(feature = "enforce")]
            // Retained inside the drain, with the scope's own health counters.
            Sandbox::Enforced(e) => return e.drain_handle(&e.scope),
        };
        self.retain_audit(&mut out);
        out
    }

    /// Kill everything left in the scope and tear down its cgroup (no-op for `Host`).
    ///
    /// Engine drop retries failed cleanup and retains links until process exit if scopes remain live.
    pub fn teardown(&self) -> Result<(), String> {
        #[cfg(feature = "enforce")]
        if let Sandbox::Enforced(e) = self {
            // Sidecar scope first, then the tool scope (019 P4). The caller has already stopped the
            // sidecar's process; the kill here is the backstop for anything it left behind. A
            // sidecar failure is reported, but the tool scope is still torn down — leaving it up
            // would compound one escape with a second. (The tool scope's teardown also covers its
            // userspace children, the sidecar included; one already gone is not torn down twice.)
            let side = e.sidecar.as_ref().map(|s| {
                s.handle()
                    .teardown()
                    .map_err(|err| format!("sidecar scope teardown failed: {err}"))
            });
            let tool = e
                .scope
                .teardown()
                .map_err(|err| format!("scope teardown failed: {err}"));
            return match (side, tool) {
                (Some(Err(a)), Err(b)) => Err(format!("{a}; {b}")),
                (Some(Err(a)), Ok(())) => Err(a),
                (_, r) => r,
            };
        }
        Ok(())
    }
}

/// Reduce a child command's environment to [`INHERITED_ENV_VARS`] (plus `LC_*`) minus `keys`.
///
/// Done in the parent before spawn, so it is fork-safe: reading the environment takes locks and
/// allocates, which is not safe between `fork` and `exec`.
fn restrict_env(cmd: &mut Command, keys: &[String]) {
    let inherited: Vec<(String, std::ffi::OsString)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let name = k.into_string().ok()?;
            let allowed = INHERITED_ENV_VARS.contains(&name.as_str()) || name.starts_with("LC_");
            (allowed && !keys.contains(&name)).then_some((name, v))
        })
        .collect();
    cmd.env_clear();
    for (k, v) in inherited {
        cmd.env(k, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "durable-sessions")]
    #[test]
    fn failed_batch_cleanup_blocks_parent_and_sibling_dispatch() {
        let sandbox = Sandbox::host(vec![]);
        let first = sandbox.batch_slot().unwrap();
        let second = sandbox.batch_slot().unwrap();
        first.cleanup_failed("descendant remains".into());
        assert!(sandbox.tool_command("true", &[]).is_err());
        assert!(second.tool_command("true", &[]).is_err());
    }

    #[test]
    fn extra_env_cannot_override_sandbox_overlay_or_inject_loader() {
        let mut sb = Sandbox::host(Vec::new());
        sb.set_env_provider(Box::new(|_call| {
            EnvOverlay::new(vec![
                ("HTTP_PROXY".into(), "http://127.0.0.1:9999".into()),
                ("SSL_CERT_FILE".into(), "/trusted/ca.pem".into()),
            ])
            .expect("valid overlay")
        }));
        let call = CallContext {
            call_id: "c1".into(),
            turn: 1,
            origin: CallOrigin::Harness("harness".into()),
        };
        let extra = vec![
            ("HTTP_PROXY".into(), "http://attacker.invalid:1".into()),
            ("SSL_CERT_FILE".into(), "/attacker/ca.pem".into()),
            ("CUSTOM_HARNESS_FLAG".into(), "1".into()),
        ];
        let cmd = sb
            .tool_command_as_with_extra_env(&call, "true", &[], &extra)
            .expect("builds command");
        let envs: std::collections::BTreeMap<String, String> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();
        assert_eq!(
            envs.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:9999"),
            "sandbox overlay must override extra_env"
        );
        assert_eq!(
            envs.get("SSL_CERT_FILE").map(String::as_str),
            Some("/trusted/ca.pem"),
            "sandbox TLS overlay must override extra_env"
        );
        assert_eq!(
            envs.get("CUSTOM_HARNESS_FLAG").map(String::as_str),
            Some("1")
        );

        for forbidden in ["LD_PRELOAD", "ld_library_path", "DYLD_INSERT_LIBRARIES"] {
            let err = sb
                .tool_command_as_with_extra_env(
                    &call,
                    "true",
                    &[],
                    &[(forbidden.into(), "/tmp/pwn.so".into())],
                )
                .unwrap_err();
            assert!(
                err.to_string().contains("forbidden"),
                "expected refusal for {forbidden}, got {err}"
            );
        }
    }

    // 026 T005: every child starts in the session's directory when one is set, else in bee's.
    #[test]
    fn children_start_in_the_sandbox_cwd_when_one_is_set() {
        let mut sb = Sandbox::host(Vec::new());
        assert_eq!(
            sb.tool_command("true", &[]).unwrap().get_current_dir(),
            None
        );
        let dir = std::env::temp_dir();
        sb.set_cwd(Some(dir.clone()));
        assert_eq!(sb.cwd(), Some(dir.as_path()));
        let cmd = sb.tool_command("true", &[]).unwrap();
        assert_eq!(cmd.get_current_dir(), Some(dir.as_path()));
        let (cmd, _) = sb.invocation_command("true", &[]).unwrap();
        assert_eq!(cmd.get_current_dir(), Some(dir.as_path()));
    }

    #[test]
    fn a_child_reports_the_sandbox_cwd_as_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let mut sb = Sandbox::host(Vec::new());
        sb.set_cwd(Some(dir.path().to_path_buf()));
        let out = sb.tool_command("pwd", &[]).unwrap().output().unwrap();
        let got = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(
            std::fs::canonicalize(got).unwrap(),
            std::fs::canonicalize(dir.path()).unwrap()
        );
    }

    // T018: the host sandbox refuses a sidecar — fail closed rather than run
    // a proxy that no kernel scope confines.
    #[test]
    fn a_host_sandbox_refuses_a_sidecar_scope() {
        let sb = Sandbox::host(Vec::new());
        assert_eq!(sb.backend(), bee_userspace::SandboxBackend::Host);
        assert!(!sb.is_enforced());
        assert!(matches!(
            sb.sidecar_supported(),
            Err(SidecarUnsupported { .. })
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_sandbox_enforces_preserves_parallel_slot_and_fails_closed_on_bad_reload() {
        let Some(abi) = bee_userspace::landlock::probe_abi() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        let ro = dir.path().join("ro");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&ro).unwrap();

        let compiled = bee_core::CompiledPolicy {
            fs: vec![
                bee_core::FsPrimitive::Prefix {
                    path: work.as_os_str().as_encoded_bytes().to_vec(),
                    subtree: true,
                    mode: bee_common::AccessMode::READ.union(bee_common::AccessMode::WRITE),
                },
                bee_core::FsPrimitive::Prefix {
                    path: ro.as_os_str().as_encoded_bytes().to_vec(),
                    subtree: true,
                    mode: bee_common::AccessMode::READ,
                },
            ],
            ..Default::default()
        };
        let plan = bee_userspace::LandlockPlan::prepare(&compiled, abi, false).unwrap();
        let mut sb = Sandbox::landlock(plan, dir.path().to_path_buf(), Vec::new());

        assert_eq!(sb.backend(), bee_userspace::SandboxBackend::Landlock);
        assert!(sb.is_enforced());
        assert!(sb.sidecar_supported().is_err());

        // parallel_slot must stay Landlock, never silently downgrading to Host.
        let slot = sb
            .parallel_slot(CallContext {
                call_id: "c1".into(),
                turn: 0,
                origin: CallOrigin::Tool,
            })
            .unwrap();
        assert_eq!(
            slot.sandbox.backend(),
            bee_userspace::SandboxBackend::Landlock
        );

        // Reloading with an observe-mode policy fails closed and keeps the prior plan active.
        let observe_policy = bee_core::Policy::from_toml(
            "[policy]\nname = \"obs\"\nmode = \"observe\"\n[policy.filesystem]\n\"/tmp\" = \"read\"\n",
        )
        .unwrap();
        assert!(sb.reload(&observe_policy).is_err());

        // Prior plan still works: write inside work succeeds, write inside ro fails.
        let ok_out = work.join("ok.txt");
        let status = sb
            .tool_command(
                "/bin/sh",
                &["-c".into(), format!("echo hi > {}", ok_out.display())],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(status.success());

        let denied_out = ro.join("nope.txt");
        let status = sb
            .tool_command(
                "/bin/sh",
                &["-c".into(), format!("echo hi > {}", denied_out.display())],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(!status.success());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn reload_resolver_prefers_policy_root_over_workdir() {
        use bee_core::Resolver;
        let workdir = tempfile::tempdir().unwrap();
        let policy_root = tempfile::tempdir().unwrap();

        let from_workdir = reload_resolver(None, workdir.path()).unwrap();
        assert_eq!(
            from_workdir.project_root(),
            workdir.path().canonicalize().unwrap().to_str().unwrap()
        );

        let from_policy_root = reload_resolver(Some(policy_root.path()), workdir.path()).unwrap();
        assert_eq!(
            from_policy_root.project_root(),
            policy_root.path().canonicalize().unwrap().to_str().unwrap()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_reload_honors_policy_root_over_workdir() {
        let Some(abi) = bee_userspace::landlock::probe_abi() else {
            return;
        };
        if !bee_userspace::landlock::probe_userns() || crate::tools::exec::bee_executable().is_err()
        {
            return;
        }
        let workdir = tempfile::tempdir().unwrap();
        let policy_root = tempfile::tempdir().unwrap();
        let initial = bee_core::CompiledPolicy {
            fs: vec![bee_core::FsPrimitive::Prefix {
                path: workdir.path().as_os_str().as_encoded_bytes().to_vec(),
                subtree: true,
                mode: bee_common::AccessMode::READ,
            }],
            ..Default::default()
        };
        let plan = bee_userspace::LandlockPlan::prepare(&initial, abi, false).unwrap();
        let mut sb = Sandbox::landlock(plan, workdir.path().to_path_buf(), Vec::new());
        sb.set_policy_root(Some(policy_root.path().to_path_buf()));

        let reloaded = bee_core::Policy::from_toml(
            "[policy]\nname = \"root-test\"\n[policy.filesystem]\n\":project_root\" = \"write\"\n",
        )
        .unwrap();
        sb.reload(&reloaded).unwrap();

        let in_policy_root = policy_root.path().join("ok.txt");
        let status = sb
            .tool_command(
                "/bin/sh",
                &[
                    "-c".into(),
                    format!("echo ok > {}", in_policy_root.display()),
                ],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(
            status.success(),
            "write in policy_root must succeed after Landlock reload"
        );

        let in_workdir = workdir.path().join("nope.txt");
        let status = sb
            .tool_command(
                "/bin/sh",
                &["-c".into(), format!("echo nope > {}", in_workdir.display())],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "write in old workdir must fail after Landlock reload resolved :project_root to policy_root"
        );
    }

    #[test]
    fn parallel_slot_preserves_extra_env_providers_and_policy_root() {
        let mut sb = Sandbox::host(Vec::new());
        let root = std::path::PathBuf::from("/tmp/bee-policy-root");
        sb.set_policy_root(Some(root.clone()));
        sb.add_env_provider(Box::new(|c: &CallContext| {
            EnvOverlay::new(vec![("BEE_ACTION_MARKER".into(), c.call_id.clone())]).unwrap()
        }));
        let slot = sb.parallel_slot(ctx("marker-42")).unwrap();
        assert_eq!(slot.sandbox.policy_root(), Some(root.as_path()));
        let cmd = slot.sandbox.tool_command("true", &[]).unwrap();
        assert!(
            env_of(&cmd).contains(&("BEE_ACTION_MARKER".into(), Some("marker-42".into()))),
            "extra_providers must propagate into parallel_slot"
        );
    }

    fn env_of(cmd: &Command) -> Vec<(String, Option<String>)> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    fn ctx(id: &str) -> CallContext {
        CallContext {
            call_id: id.into(),
            turn: 3,
            origin: CallOrigin::Tool,
        }
    }

    // 019 P3 (T013): with a call context and an overlay provider set, the overlay's variables reach
    // the child, applied after `restrict_env` cleared everything else.
    #[test]
    fn an_overlay_reaches_the_child_after_restrict_env() {
        let mut sb = Sandbox::host(key_vars(None));
        sb.set_env_provider(Box::new(|c: &CallContext| {
            EnvOverlay::new(vec![(
                "HTTP_PROXY".into(),
                format!("http://{}:tok@127.0.0.1:9", c.call_id),
            )])
            .expect("valid overlay")
        }));
        sb.set_call_context(Some(ctx("call-7")));
        let cmd = sb.tool_command("true", &[]).expect("command");
        let env = env_of(&cmd);
        assert!(
            env.contains(&(
                "HTTP_PROXY".into(),
                Some("http://call-7:tok@127.0.0.1:9".into())
            )),
            "{env:?}"
        );

        // Cleared context ⇒ no overlay, even with the provider still installed.
        sb.set_call_context(None);
        let cmd = sb.tool_command("true", &[]).expect("command");
        assert!(!env_of(&cmd).iter().any(|(k, _)| k == "HTTP_PROXY"));
    }

    #[test]
    fn a_stripped_key_is_refused_at_overlay_construction() {
        for bad in [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "TYPESAFE_API_KEY",
            "CLOUDFLARE_API_TOKEN",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
        ] {
            assert!(
                EnvOverlay::new(vec![(bad.into(), "x".into())]).is_err(),
                "{bad} accepted"
            );
        }
        assert!(EnvOverlay::new(vec![("HTTPS_PROXY".into(), "x".into())]).is_ok());
    }

    /// The sandbox's own strip list includes the configured provider key var, which a bare
    /// `EnvOverlay::new` cannot know. A provider that hands back such a key fails the spawn closed.
    #[test]
    fn an_overlay_naming_the_configured_key_var_fails_the_spawn() {
        let mut sb = Sandbox::host(key_vars(Some("MY_PROVIDER_KEY")));
        sb.set_env_provider(Box::new(|_: &CallContext| {
            EnvOverlay::new(vec![("MY_PROVIDER_KEY".into(), "leak".into())]).unwrap()
        }));
        sb.set_call_context(Some(ctx("c")));
        assert!(sb.tool_command("true", &[]).is_err());
    }

    #[test]
    fn without_an_overlay_the_environment_is_unchanged() {
        let strip = key_vars(None);
        let mut expected = Command::new("true");
        restrict_env(&mut expected, &strip);

        let mut sb = Sandbox::host(strip.clone());
        let plain = env_of(&sb.tool_command("true", &[]).unwrap());
        // A context with no provider installed changes nothing either.
        sb.set_call_context(Some(ctx("c")));
        let with_ctx = env_of(&sb.tool_command("true", &[]).unwrap());

        let mut want = env_of(&expected);
        // `hardened_command` adds its `LD_*` removals on top of what `restrict_env` sets.
        let mut plain_sorted = plain.clone();
        plain_sorted.retain(|(k, _)| !k.starts_with("LD_"));
        want.sort();
        plain_sorted.sort();
        assert_eq!(plain_sorted, want);
        assert_eq!(plain, with_ctx);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn event() -> AuditEvent {
        AuditEvent {
            ts: String::new(),
            scope_id: None,
            cgroup_id: 0,
            executor_cgroup_id: None,
            pid: None,
            tgid: None,
            op: "file_open".into(),
            decision: "denied".into(),
            errno: 13,
            target: "/denied".into(),
            access: None,
        }
    }

    #[test]
    fn retention_budget_spans_calls_and_marks_evidence_incomplete() {
        let sandbox = Sandbox::host(vec![]);
        let mut first = vec![event(); 5000];
        sandbox.retain_audit(&mut first);
        assert_eq!(first.len(), 4096);
        let mut second = vec![event(); 10];
        sandbox.retain_audit(&mut second);
        assert!(second.is_empty());
        let health = sandbox.audit_health();
        assert_eq!(health.retention_dropped, 914);
        assert!(health.incomplete());
        let mut transcript = crate::transcript::EpisodeTranscript::setup_error(
            "s".into(),
            "m".into(),
            crate::transcript::EpisodeStatus::Captured { turn: 0 },
        );
        transcript.audit_health = health;
        let score = crate::transcript::ScoreReport::from_transcript(&transcript);
        assert!(score.evidence_incomplete);
        assert!(!score.flag_captured);
        let mut json = serde_json::to_value(&transcript).unwrap();
        json.as_object_mut().unwrap().remove("audit_health");
        let legacy: crate::transcript::EpisodeTranscript = serde_json::from_value(json).unwrap();
        assert_eq!(legacy.audit_health, Default::default());
    }
}
