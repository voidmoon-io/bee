//! Harness-side lifecycle for the confined `bee siem-worker` (MOON-361).
//!
//! Mirrors [`crate::intercept::session`]:
//! 1. Refuse to start when kernel enforcement is non-blocking (host mode, non-`enforce` build, or
//!    `mode = "observe"`) unless the operator explicitly passed [`ADVISORY_FLAG`] on the CLI.
//! 2. Compile `[policy.siem]` + the worker's kernel scope (network egress only to configured
//!    backend addresses, zero FS writes, reduced FS reads) and resolve backend credentials from
//!    operator env vars.
//! 3. Under `enforce`, create a flat `siem` kernel scope on the session's `Supervisor` as a
//!    userspace child of the tool scope so teardown reaps it first.
//! 4. Spawn `bee siem-worker` with a cleared environment (never passing secrets in env or argv),
//!    deliver resolved credentials strictly over its private stdin `Init` frame, and expose a
//!    [`SiemWorkerHandle`] implementing [`TelemetryBackend`] per configured backend.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bee_core::{CompiledPolicy, CompiledSiem, Mode, Policy, Resolver};
use tokio::io::BufReader;
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

use crate::sandbox::Sandbox;
use crate::siem_config::SiemConfig;

use super::control::{
    FromWorker, ResolvedAuth, ToWorker, WorkerBackendInit, MAX_CONTROL_LINE_BYTES,
};
use super::worker::{read_bounded_line, write_frame};
use super::{
    AlertRecord, BackendCapabilities, CouldNotRunKind, DeployedRule, ExportedRule, LogSource,
    NativeQuery, QueryPage, QueryWindow, RuleExportRequest, TelemetryBackend, TelemetryError,
};

/// Operator CLI flag accepting non-kernel worker confinement. Never readable from config files.
pub const ADVISORY_FLAG: &str = "--siem-scope-advisory";

/// Safe minimal env vars forwarded to `bee siem-worker` (never credentials).
const WORKER_SAFE_ENV_VARS: &[&str] = &["PATH", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"];

/// Whether `policy` activates `[policy.siem]`.
pub fn wants_siem(policy: Option<&Policy>) -> bool {
    policy.and_then(|p| p.siem.as_ref()).is_some()
}

/// Why this session's enforcement does not confine the SIEM worker in the kernel, if it does not.
pub fn advisory_reason(policy: &Policy, kernel_scope: bool) -> Option<String> {
    if !kernel_scope {
        return Some(if cfg!(feature = "enforce") {
            "host mode: no kernel scope".into()
        } else {
            "this bee was built without enforcement".into()
        });
    }
    (policy.mode == Mode::Observe)
        .then(|| "the policy is in observe mode: the kernel audits and then allows".into())
}

/// Refusal printed when `[policy.siem]` is active under non-blocking enforcement without the flag.
pub fn advisory_refusal(reason: &str) -> String {
    format!(
        "refusing to start SIEM worker: {reason}.\n  [policy.siem] backend egress and credential \
         isolation would not be kernel-enforced — tool children could reach backends directly.\n  \
         Pass {ADVISORY_FLAG} to accept that on purpose."
    )
}

/// Banner printed when the operator accepted advisory SIEM enforcement.
pub fn advisory_banner(reason: &str) -> String {
    format!(
        "SIEM SCOPE ADVISORY — {reason}. [policy.siem] is enforced in user space only, not by the \
         kernel ({ADVISORY_FLAG})."
    )
}

/// How the running `bee siem-worker` is confined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiemEnforcement {
    Kernel,
    Advisory { reason: String },
}

/// Compiled policy, worker kernel scope, and resolved backend inits ready to spawn `bee siem-worker`.
pub struct PreparedSiem {
    pub compiled: CompiledSiem,
    pub worker_scope: CompiledPolicy,
    pub backends: Vec<WorkerBackendInit>,
    pub field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    pub worker_exe: PathBuf,
}

/// Compile `[policy.siem]`, resolve configured backend endpoints into the worker's kernel scope,
/// and resolve backend auth credentials from operator environment variables.
pub fn prepare(
    policy: &Policy,
    config: &SiemConfig,
    resolver: &dyn Resolver,
) -> Result<Option<PreparedSiem>, String> {
    let worker_exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| format!("cannot resolve the bee binary for the siem worker: {e}"))?;
    prepare_for(policy, config, resolver, worker_exe, |k| {
        std::env::var(k).ok()
    })
}

/// [`prepare`] with an explicit worker binary path and env-lookup closure (for offline tests).
pub fn prepare_for<F>(
    policy: &Policy,
    config: &SiemConfig,
    resolver: &dyn Resolver,
    worker_exe: PathBuf,
    env_lookup: F,
) -> Result<Option<PreparedSiem>, String>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(compiled) = policy
        .compile_siem()
        .map_err(|e| format!("[policy.siem]: {e}"))?
    else {
        return Ok(None);
    };
    config.validate().map_err(|e| format!("[siem]: {e}"))?;
    let endpoints = config.endpoint_host_ports(&compiled.backends)?;
    let worker_scope = policy
        .compile_siem_worker_scope(resolver, &worker_exe, &endpoints)
        .map_err(|e| format!("[policy.siem] worker scope: {e}"))?
        .ok_or_else(|| "expected compiled siem worker scope".to_string())?;

    let mut backends = Vec::with_capacity(compiled.backends.len());
    for name in &compiled.backends {
        let cfg = config
            .backends
            .get(name)
            .ok_or_else(|| format!("missing [siem.backends.{name}] configuration"))?
            .clone();
        let auth = ResolvedAuth::from_lookup(name, &cfg.auth, &env_lookup)?;
        backends.push(WorkerBackendInit {
            name: name.clone(),
            config: cfg,
            auth,
            max_window_secs: compiled.max_window_secs,
            max_rows: compiled.max_rows,
            field_mappings: config.field_mappings.clone(),
        });
    }

    Ok(Some(PreparedSiem {
        compiled,
        worker_scope,
        backends,
        field_mappings: config.field_mappings.clone(),
        worker_exe,
    }))
}

#[cfg(feature = "enforce")]
mod live_scope {
    use bee_core::{CompiledPolicy, Mode};
    use bee_userspace::{EnforcementPlan, ScopeMode};

    use crate::supervisor::ScopeHandle;

    /// Flat `siem` kernel scope created on the session's `Supervisor` as a userspace child of the
    /// tool scope so teardown kills and removes it first.
    pub struct SiemScope {
        scope: ScopeHandle,
    }

    impl SiemScope {
        pub fn create(
            tool_scope: &ScopeHandle,
            compiled_worker_scope: &CompiledPolicy,
        ) -> Result<Self, String> {
            let mode = match compiled_worker_scope.mode {
                Mode::Enforce => ScopeMode::Enforce,
                Mode::Observe => ScopeMode::Observe,
            };
            let plan = EnforcementPlan::prepare(compiled_worker_scope, mode)
                .map_err(|e| format!("siem scope plan: {e}"))?;
            let scope = tool_scope
                .supervisor()
                .create_scope(
                    &format!("{}-siem", tool_scope.id),
                    "siem",
                    Some(tool_scope),
                    &plan,
                )
                .map_err(|e| format!("create siem scope: {e}"))?;
            Ok(Self { scope })
        }

        pub fn handle(&self) -> &ScopeHandle {
            &self.scope
        }
    }
}

#[cfg(feature = "enforce")]
pub use live_scope::SiemScope;

/// Cloneable handle to a running `bee siem-worker` child process.
#[derive(Clone)]
pub struct SiemWorkerHandle {
    inner: Arc<WorkerInner>,
}

struct WorkerInner {
    compiled: CompiledSiem,
    enforcement: SiemEnforcement,
    backends: Vec<String>,
    capabilities: BTreeMap<String, BackendCapabilities>,
    field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    available: AtomicBool,
    next_id: AtomicU64,
    rpc: Mutex<Option<WorkerIo>>,
}

struct WorkerIo {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl SiemWorkerHandle {
    pub fn compiled(&self) -> &CompiledSiem {
        &self.inner.compiled
    }

    pub fn enforcement(&self) -> &SiemEnforcement {
        &self.inner.enforcement
    }

    pub fn backends(&self) -> &[String] {
        &self.inner.backends
    }

    pub fn field_mappings(&self) -> &BTreeMap<String, BTreeMap<String, Vec<String>>> {
        &self.inner.field_mappings
    }

    pub fn available(&self) -> bool {
        self.inner.available.load(Ordering::Acquire)
    }

    /// Return a [`TelemetryBackend`] view scoped to one named backend inside the worker.
    pub fn backend(&self, name: impl Into<String>) -> WorkerBackendView {
        WorkerBackendView {
            handle: self.clone(),
            backend: name.into(),
        }
    }

    async fn call(&self, frame: ToWorker) -> Result<FromWorker, TelemetryError> {
        let mut guard = self.inner.rpc.lock().await;
        let Some(io) = guard.as_mut() else {
            self.inner.available.store(false, Ordering::Release);
            return Err(worker_unavailable("siem worker is not running"));
        };
        if let Err(e) = write_frame(&mut io.stdin, &frame).await {
            self.inner.available.store(false, Ordering::Release);
            let _ = io.child.kill().await;
            *guard = None;
            return Err(worker_unavailable(format!(
                "failed sending request to siem worker: {e}"
            )));
        }
        match read_bounded_line(&mut io.stdout, MAX_CONTROL_LINE_BYTES).await {
            Ok(Some(line)) => serde_json::from_str::<FromWorker>(&line).map_err(|e| {
                self.inner.available.store(false, Ordering::Release);
                worker_unavailable(format!("malformed reply from siem worker: {e}"))
            }),
            Ok(None) => {
                self.inner.available.store(false, Ordering::Release);
                let _ = io.child.wait().await;
                *guard = None;
                Err(worker_unavailable("siem worker exited unexpectedly"))
            }
            Err(e) => {
                self.inner.available.store(false, Ordering::Release);
                let _ = io.child.kill().await;
                *guard = None;
                Err(worker_unavailable(format!(
                    "failed reading reply from siem worker: {e}"
                )))
            }
        }
    }

    pub async fn capabilities(&self, backend: &str) -> Result<BackendCapabilities, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::Capabilities {
                id,
                backend: backend.to_string(),
            })
            .await?
        {
            FromWorker::Capabilities { result, .. } => result,
            other => Err(worker_unavailable(format!(
                "unexpected capabilities reply: {other:?}"
            ))),
        }
    }

    pub async fn sources(&self, backend: &str) -> Result<Vec<LogSource>, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::Sources {
                id,
                backend: backend.to_string(),
            })
            .await?
        {
            FromWorker::Sources { result, .. } => result,
            other => Err(worker_unavailable(format!(
                "unexpected sources reply: {other:?}"
            ))),
        }
    }

    pub async fn query(
        &self,
        backend: &str,
        native: &NativeQuery,
        window: &QueryWindow,
        limit: u32,
    ) -> Result<QueryPage, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::Query {
                id,
                backend: backend.to_string(),
                native: native.clone(),
                window: window.clone(),
                limit,
            })
            .await?
        {
            FromWorker::Query { result, .. } => result,
            other => Err(worker_unavailable(format!(
                "unexpected query reply: {other:?}"
            ))),
        }
    }

    pub async fn latency(&self, backend: &str, source: &str) -> Result<Duration, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::Latency {
                id,
                backend: backend.to_string(),
                source: source.to_string(),
            })
            .await?
        {
            FromWorker::Latency { result, .. } => result.map(Duration::from_secs),
            other => Err(worker_unavailable(format!(
                "unexpected latency reply: {other:?}"
            ))),
        }
    }

    pub async fn export(
        &self,
        backend: &str,
        rule: &RuleExportRequest,
    ) -> Result<ExportedRule, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::Export {
                id,
                backend: backend.to_string(),
                rule: rule.clone(),
            })
            .await?
        {
            FromWorker::Export { result, .. } => result,
            other => Err(worker_unavailable(format!(
                "unexpected export reply: {other:?}"
            ))),
        }
    }

    pub async fn list_alerts(
        &self,
        backend: &str,
        window: Option<&QueryWindow>,
        limit: u32,
    ) -> Result<Vec<AlertRecord>, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::ListAlerts {
                id,
                backend: backend.to_string(),
                window: window.cloned(),
                limit,
            })
            .await?
        {
            FromWorker::ListAlerts { result, .. } => result,
            other => Err(worker_unavailable(format!(
                "unexpected list_alerts reply: {other:?}"
            ))),
        }
    }

    pub async fn list_rules(&self, backend: &str) -> Result<Vec<DeployedRule>, TelemetryError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call(ToWorker::ListRules {
                id,
                backend: backend.to_string(),
            })
            .await?
        {
            FromWorker::ListRules { result, .. } => result,
            other => Err(worker_unavailable(format!(
                "unexpected list_rules reply: {other:?}"
            ))),
        }
    }

    /// Gracefully stop `bee siem-worker` (or kill it if unresponsive). Idempotent.
    pub async fn shutdown(&self) {
        self.inner.available.store(false, Ordering::Release);
        let mut guard = self.inner.rpc.lock().await;
        let Some(mut io) = guard.take() else {
            return;
        };
        let _ = write_frame(&mut io.stdin, &ToWorker::Shutdown).await;
        drop(io.stdin);
        let wait = tokio::time::timeout(Duration::from_secs(2), io.child.wait()).await;
        if wait.is_err() {
            let _ = io.child.kill().await;
            let _ = io.child.wait().await;
        }
    }
}

/// A [`TelemetryBackend`] adapter backed by one named backend inside [`SiemWorkerHandle`].
#[derive(Clone)]
pub struct WorkerBackendView {
    handle: SiemWorkerHandle,
    backend: String,
}

#[async_trait::async_trait]
impl TelemetryBackend for WorkerBackendView {
    fn capabilities(&self) -> BackendCapabilities {
        self.handle
            .inner
            .capabilities
            .get(&self.backend)
            .copied()
            .unwrap_or_default()
    }

    async fn sources(&self) -> Result<Vec<LogSource>, TelemetryError> {
        self.handle.sources(&self.backend).await
    }

    async fn query(
        &self,
        native: &NativeQuery,
        window: &QueryWindow,
        limit: u32,
    ) -> Result<QueryPage, TelemetryError> {
        self.handle
            .query(&self.backend, native, window, limit)
            .await
    }

    async fn latency(&self, source: &str) -> Result<Duration, TelemetryError> {
        self.handle.latency(&self.backend, source).await
    }

    async fn export(&self, rule: &RuleExportRequest) -> Result<ExportedRule, TelemetryError> {
        self.handle.export(&self.backend, rule).await
    }

    async fn list_alerts(
        &self,
        window: Option<&QueryWindow>,
        limit: u32,
    ) -> Result<Vec<AlertRecord>, TelemetryError> {
        self.handle.list_alerts(&self.backend, window, limit).await
    }

    async fn list_rules(&self) -> Result<Vec<DeployedRule>, TelemetryError> {
        self.handle.list_rules(&self.backend).await
    }
}

/// Owned SIEM session attached to a running `bee` session. Tears down the worker on drop.
pub struct SiemSession {
    pub worker: SiemWorkerHandle,
    #[cfg(feature = "enforce")]
    _scope: Option<SiemScope>,
}

impl SiemSession {
    pub async fn shutdown(&self) {
        self.worker.shutdown().await;
    }
}

impl Drop for SiemSession {
    fn drop(&mut self) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let worker = self.worker.clone();
            rt.spawn(async move { worker.shutdown().await });
        }
    }
}

/// Spawn `bee siem-worker` (inside its own kernel `SiemScope` under `Kernel` enforcement, or as a
/// hardened child under `Advisory`), complete the private stdin `Init` handshake, and return the
/// live [`SiemSession`].
pub async fn start(
    prepared: PreparedSiem,
    sandbox: &Sandbox,
    enforcement: SiemEnforcement,
) -> Result<SiemSession, String> {
    #[cfg(feature = "enforce")]
    let scope = match &enforcement {
        SiemEnforcement::Kernel => {
            let tool_scope = sandbox
                .scope_handle()
                .ok_or("a kernel-enforced SIEM worker needs a live enforced tool scope")?;
            Some(SiemScope::create(tool_scope, &prepared.worker_scope)?)
        }
        SiemEnforcement::Advisory { .. } => None,
    };

    #[cfg(not(feature = "enforce"))]
    {
        let _ = sandbox;
        if matches!(enforcement, SiemEnforcement::Kernel) {
            return Err("kernel enforcement is not compiled into this bee".into());
        }
    }

    let std_cmd = build_worker_command(
        &prepared.worker_exe,
        #[cfg(feature = "enforce")]
        scope.as_ref(),
    )?;
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn bee siem-worker: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or("bee siem-worker stdin pipe missing")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("bee siem-worker stdout pipe missing")?;
    let mut stdout = BufReader::new(stdout);

    // Send resolved credentials strictly over the private stdin pipe.
    write_frame(
        &mut stdin,
        &ToWorker::Init {
            backends: prepared.backends,
        },
    )
    .await
    .map_err(|e| format!("siem-worker init write failed: {e}"))?;

    let ready_line = tokio::time::timeout(
        Duration::from_secs(10),
        read_bounded_line(&mut stdout, MAX_CONTROL_LINE_BYTES),
    )
    .await
    .map_err(|_| "timed out waiting for bee siem-worker Ready handshake".to_string())?
    .map_err(|e| format!("siem-worker init read failed: {e}"))?
    .ok_or_else(|| "bee siem-worker exited before sending Ready".to_string())?;

    let (ready_backends, ready_capabilities) = match serde_json::from_str::<FromWorker>(&ready_line)
    {
        Ok(FromWorker::Ready {
            backends,
            capabilities,
        }) => (backends, capabilities),
        Ok(FromWorker::InitError { detail }) => {
            let _ = child.kill().await;
            return Err(format!("siem-worker refused init: {detail}"));
        }
        Ok(other) => {
            let _ = child.kill().await;
            return Err(format!(
                "unexpected handshake frame from siem-worker: {other:?}"
            ));
        }
        Err(e) => {
            let _ = child.kill().await;
            return Err(format!("malformed handshake frame from siem-worker: {e}"));
        }
    };

    let worker = SiemWorkerHandle {
        inner: Arc::new(WorkerInner {
            compiled: prepared.compiled,
            enforcement,
            backends: ready_backends,
            capabilities: ready_capabilities,
            field_mappings: prepared.field_mappings,
            available: AtomicBool::new(true),
            next_id: AtomicU64::new(1),
            rpc: Mutex::new(Some(WorkerIo {
                child,
                stdin,
                stdout,
            })),
        }),
    };

    Ok(SiemSession {
        worker,
        #[cfg(feature = "enforce")]
        _scope: scope,
    })
}

fn build_worker_command(
    worker_exe: &Path,
    #[cfg(feature = "enforce")] scope: Option<&SiemScope>,
) -> Result<std::process::Command, String> {
    let exe = worker_exe.to_string_lossy().into_owned();
    let args = vec!["siem-worker".to_string()];

    #[cfg(feature = "enforce")]
    let mut cmd = match scope {
        Some(s) => {
            let join = s.handle().join_closure().map_err(|e| e.to_string())?;
            bee_userspace::hardened_command(&exe, &args, Some(join))
                .map_err(|e| format!("prepare confined siem-worker command: {e}"))?
        }
        None => bee_userspace::hardened_command::<fn() -> std::io::Result<()>>(&exe, &args, None)
            .map_err(|e| format!("prepare advisory siem-worker command: {e}"))?,
    };

    #[cfg(not(feature = "enforce"))]
    let mut cmd = bee_userspace::hardened_command::<fn() -> std::io::Result<()>>(&exe, &args, None)
        .map_err(|e| format!("prepare advisory siem-worker command: {e}"))?;

    // Clear environment completely and keep only minimal safe system variables (never secrets).
    cmd.env_clear();
    for var in WORKER_SAFE_ENV_VARS {
        if let Ok(val) = std::env::var(var) {
            cmd.env(var, val);
        }
    }
    Ok(cmd)
}

fn worker_unavailable(detail: impl Into<String>) -> TelemetryError {
    TelemetryError::CouldNotRun {
        reason: CouldNotRunKind::WorkerUnavailable {
            detail: detail.into(),
        },
    }
}
