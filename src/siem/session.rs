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
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, BufReader};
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
    request_timeout: Duration,
    available: AtomicBool,
    next_id: AtomicU64,
    rpc: Mutex<Option<WorkerIo>>,
}

struct WorkerIo {
    child: Child,
    chan: RpcChannel<ChildStdin, BufReader<ChildStdout>>,
}

/// The request/reply pipe pair to the worker, with the state one exchange needs kept here rather
/// than in the exchange's future. A caller may drop [`RpcChannel::exchange`] at any await (the
/// tool-call deadline, or a cancel) while its request is still running in the worker; the next
/// exchange must then not take that request's reply for its own.
struct RpcChannel<W, R> {
    writer: W,
    reader: R,
    /// The bytes of the reply line read so far. A dropped exchange loses none of them, so the
    /// next one resumes at the same frame boundary.
    partial: Vec<u8>,
    /// Set while a request frame is being written. An exchange dropped mid-write leaves a torn
    /// frame in the pipe, and the worker can no longer be trusted to answer in step.
    write_in_flight: bool,
}

impl<W, R> RpcChannel<W, R>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    fn new(writer: W, reader: R) -> Self {
        Self {
            writer,
            reader,
            partial: Vec::new(),
            write_in_flight: false,
        }
    }

    /// Send `frame`, whose request id is `id`, and return the reply that carries the same id.
    ///
    /// Ids must increase from one exchange to the next. The worker answers in request order, so a
    /// reply with a smaller id answers an exchange that was dropped before reading it: it is
    /// discarded. Any other frame means the two ends are out of step, which is an error; after
    /// any error the channel must not be used again.
    async fn exchange(&mut self, id: u64, frame: &ToWorker) -> Result<FromWorker, String> {
        if self.write_in_flight {
            return Err("an earlier request to the siem worker was abandoned half-written".into());
        }
        self.write_in_flight = true;
        write_frame(&mut self.writer, frame)
            .await
            .map_err(|e| format!("failed sending request to siem worker: {e}"))?;
        self.write_in_flight = false;
        loop {
            let line = self
                .read_line()
                .await
                .map_err(|e| format!("failed reading reply from siem worker: {e}"))?
                .ok_or_else(|| "siem worker exited unexpectedly".to_string())?;
            let reply = serde_json::from_str::<FromWorker>(&line)
                .map_err(|e| format!("malformed reply from siem worker: {e}"))?;
            match reply_id(&reply) {
                Some(got) if got == id => return Ok(reply),
                Some(got) if got < id => continue,
                Some(got) => {
                    return Err(format!(
                        "siem worker answered request {got} while request {id} was pending"
                    ));
                }
                None => {
                    return Err(format!(
                        "unexpected frame from siem worker while request {id} was pending: {reply:?}"
                    ));
                }
            }
        }
    }

    /// Read one bounded reply line, or `None` at end of stream. Unlike
    /// [`read_bounded_line`] this keeps the bytes read so far in `self`, so it can be dropped at
    /// its await and called again without losing or splitting a frame.
    async fn read_line(&mut self) -> Result<Option<String>, String> {
        loop {
            let available = self
                .reader
                .fill_buf()
                .await
                .map_err(|e| format!("read control frame: {e}"))?;
            if available.is_empty() && self.partial.is_empty() {
                return Ok(None);
            }
            let newline = available.iter().position(|&b| b == b'\n');
            let take = newline.unwrap_or(available.len());
            if self.partial.len() + take > MAX_CONTROL_LINE_BYTES {
                return Err(format!(
                    "control frame exceeds maximum size ({MAX_CONTROL_LINE_BYTES} bytes)"
                ));
            }
            self.partial.extend_from_slice(&available[..take]);
            let at_end = available.is_empty();
            self.reader.consume(take + usize::from(newline.is_some()));
            if newline.is_some() || at_end {
                return String::from_utf8(std::mem::take(&mut self.partial))
                    .map(Some)
                    .map_err(|e| format!("control frame is not valid UTF-8: {e}"));
            }
        }
    }
}

/// The request id a reply frame answers; `None` for the handshake and shutdown frames.
fn reply_id(frame: &FromWorker) -> Option<u64> {
    match frame {
        FromWorker::Capabilities { id, .. }
        | FromWorker::Sources { id, .. }
        | FromWorker::Query { id, .. }
        | FromWorker::Latency { id, .. }
        | FromWorker::Export { id, .. }
        | FromWorker::ListAlerts { id, .. }
        | FromWorker::ListRules { id, .. } => Some(*id),
        FromWorker::Ready { .. } | FromWorker::InitError { .. } | FromWorker::ShuttingDown => None,
    }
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

    /// The longest per-request HTTP timeout among this worker's backends: how long one request
    /// to the worker can take before the worker itself answers with a timeout.
    pub fn request_timeout(&self) -> Duration {
        self.inner.request_timeout
    }

    /// Return a [`TelemetryBackend`] view scoped to one named backend inside the worker.
    pub fn backend(&self, name: impl Into<String>) -> WorkerBackendView {
        WorkerBackendView {
            handle: self.clone(),
            backend: name.into(),
        }
    }

    /// Send one request and return its reply.
    ///
    /// The request id is taken under the RPC lock, so ids reach the worker in increasing order and
    /// [`RpcChannel::exchange`] can match the reply to the request. Dropping this future (the
    /// tool-call deadline, or a cancel) leaves the worker usable: the next call discards the
    /// abandoned request's reply instead of returning it as its own. A channel that is out of
    /// step in any other way retires the worker.
    async fn call(
        &self,
        request: impl FnOnce(u64) -> ToWorker,
    ) -> Result<FromWorker, TelemetryError> {
        let mut guard = self.inner.rpc.lock().await;
        let Some(io) = guard.as_mut() else {
            self.inner.available.store(false, Ordering::Release);
            return Err(worker_unavailable("siem worker is not running"));
        };
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = request(id);
        match io.chan.exchange(id, &frame).await {
            Ok(reply) => Ok(reply),
            Err(detail) => {
                self.inner.available.store(false, Ordering::Release);
                // Taken out of the slot first: if this future is dropped during the kill, the
                // worker is still gone (`kill_on_drop`) and never reused.
                if let Some(mut io) = guard.take() {
                    let _ = io.child.kill().await;
                }
                Err(worker_unavailable(detail))
            }
        }
    }

    pub async fn capabilities(&self, backend: &str) -> Result<BackendCapabilities, TelemetryError> {
        match self
            .call(|id| ToWorker::Capabilities {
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
        match self
            .call(|id| ToWorker::Sources {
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
        match self
            .call(|id| ToWorker::Query {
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
        match self
            .call(|id| ToWorker::Latency {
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
        match self
            .call(|id| ToWorker::Export {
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
        match self
            .call(|id| ToWorker::ListAlerts {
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
        match self
            .call(|id| ToWorker::ListRules {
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
        let Some(io) = guard.take() else {
            return;
        };
        let WorkerIo { mut child, chan } = io;
        let RpcChannel {
            mut writer,
            reader: _reader,
            ..
        } = chan;
        let _ = write_frame(&mut writer, &ToWorker::Shutdown).await;
        drop(writer);
        let wait = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        if wait.is_err() {
            let _ = child.kill().await;
            let _ = child.wait().await;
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
    let request_timeout = Duration::from_secs(
        prepared
            .backends
            .iter()
            .map(|b| b.config.timeout_secs)
            .max()
            .unwrap_or(0),
    );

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
            request_timeout,
            available: AtomicBool::new(true),
            next_id: AtomicU64::new(1),
            rpc: Mutex::new(Some(WorkerIo {
                child,
                chan: RpcChannel::new(stdin, stdout),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, DuplexStream};

    type TestChannel = RpcChannel<DuplexStream, BufReader<DuplexStream>>;

    /// A channel, and the worker's ends of its two pipes for the test to drive by hand.
    fn channel(request_pipe_bytes: usize) -> (TestChannel, BufReader<DuplexStream>, DuplexStream) {
        let (to_worker, worker_in) = tokio::io::duplex(request_pipe_bytes);
        let (worker_out, from_worker) = tokio::io::duplex(64 * 1024);
        (
            RpcChannel::new(to_worker, BufReader::new(from_worker)),
            BufReader::new(worker_in),
            worker_out,
        )
    }

    fn request(id: u64) -> ToWorker {
        ToWorker::Latency {
            id,
            backend: "loki-lab".into(),
            source: "tetragon.process".into(),
        }
    }

    fn reply(id: u64, secs: u64) -> String {
        let mut line = serde_json::to_string(&FromWorker::Latency {
            id,
            result: Ok(secs),
        })
        .unwrap();
        line.push('\n');
        line
    }

    async fn request_id_read_by_worker(worker_in: &mut BufReader<DuplexStream>) -> u64 {
        let mut line = String::new();
        worker_in.read_line(&mut line).await.unwrap();
        match serde_json::from_str::<ToWorker>(&line).unwrap() {
            ToWorker::Latency { id, .. } => id,
            other => panic!("unexpected request {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_dropped_call_does_not_hand_its_reply_to_the_next_call() {
        let (mut chan, mut worker_in, mut worker_out) = channel(64 * 1024);

        // Request 1 is written, then its caller is dropped before the worker answers (the
        // tool-call deadline fired while the backend was slow).
        let dropped =
            tokio::time::timeout(Duration::from_millis(50), chan.exchange(1, &request(1))).await;
        assert!(dropped.is_err(), "the first call must still be in flight");
        assert_eq!(request_id_read_by_worker(&mut worker_in).await, 1);

        // The worker answers it late. Its reply now sits in the pipe ahead of the next one.
        worker_out
            .write_all(reply(1, 111).as_bytes())
            .await
            .unwrap();

        let worker = tokio::spawn(async move {
            assert_eq!(request_id_read_by_worker(&mut worker_in).await, 2);
            worker_out
                .write_all(reply(2, 222).as_bytes())
                .await
                .unwrap();
            (worker_in, worker_out)
        });
        let got = chan.exchange(2, &request(2)).await.unwrap();
        assert!(
            matches!(
                got,
                FromWorker::Latency {
                    id: 2,
                    result: Ok(222)
                }
            ),
            "the second call must get its own reply, not the stale one: {got:?}"
        );
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn a_call_dropped_in_the_middle_of_a_reply_line_does_not_split_the_frame() {
        let (mut chan, mut worker_in, mut worker_out) = channel(64 * 1024);
        let stale = reply(1, 111);
        let (head, tail) = stale.split_at(stale.len() / 2);

        // Half of reply 1 is already readable when the first call is dropped.
        worker_out.write_all(head.as_bytes()).await.unwrap();
        let dropped =
            tokio::time::timeout(Duration::from_millis(50), chan.exchange(1, &request(1))).await;
        assert!(dropped.is_err());
        assert_eq!(request_id_read_by_worker(&mut worker_in).await, 1);

        worker_out.write_all(tail.as_bytes()).await.unwrap();
        worker_out
            .write_all(reply(2, 222).as_bytes())
            .await
            .unwrap();
        let got = chan.exchange(2, &request(2)).await.unwrap();
        assert!(
            matches!(
                got,
                FromWorker::Latency {
                    id: 2,
                    result: Ok(222)
                }
            ),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn a_reply_that_answers_no_pending_request_is_an_error_not_a_result() {
        // A reply from the future: the two ends are out of step.
        let (mut chan, _worker_in, mut worker_out) = channel(64 * 1024);
        worker_out
            .write_all(reply(9, 999).as_bytes())
            .await
            .unwrap();
        let err = chan.exchange(2, &request(2)).await.unwrap_err();
        assert!(err.contains("answered request 9"), "{err}");

        // A frame that answers no request at all.
        let (mut chan, _worker_in, mut worker_out) = channel(64 * 1024);
        let mut line = serde_json::to_string(&FromWorker::ShuttingDown).unwrap();
        line.push('\n');
        worker_out.write_all(line.as_bytes()).await.unwrap();
        let err = chan.exchange(1, &request(1)).await.unwrap_err();
        assert!(err.contains("unexpected frame"), "{err}");

        // End of stream while a request is pending.
        let (mut chan, _worker_in, worker_out) = channel(64 * 1024);
        drop(worker_out);
        let err = chan.exchange(1, &request(1)).await.unwrap_err();
        assert!(err.contains("exited unexpectedly"), "{err}");
    }

    #[tokio::test]
    async fn a_call_dropped_while_writing_its_request_poisons_the_channel() {
        // A request pipe too small for one frame, and a worker that is not reading.
        let (mut chan, _worker_in, _worker_out) = channel(8);
        let dropped =
            tokio::time::timeout(Duration::from_millis(50), chan.exchange(1, &request(1))).await;
        assert!(dropped.is_err(), "the write must still be in flight");
        let err = chan.exchange(2, &request(2)).await.unwrap_err();
        assert!(err.contains("half-written"), "{err}");
    }

    /// The whole path through [`SiemWorkerHandle`], against a scripted child process standing in
    /// for `bee siem-worker`: it answers request 1 late, after its caller has given up.
    #[cfg(unix)]
    #[tokio::test]
    async fn handle_survives_a_dropped_call_and_answers_the_next_one_correctly() {
        let script = r#"
read -r first
sleep 0.4
printf '%s\n' '{"op":"latency","id":1,"result":{"Ok":111}}'
read -r second
printf '%s\n' '{"op":"latency","id":2,"result":{"Ok":222}}'
read -r rest
"#;
        let mut child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sh");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let handle = SiemWorkerHandle {
            inner: Arc::new(WorkerInner {
                compiled: CompiledSiem {
                    backends: vec!["loki-lab".into()],
                    sources: vec!["tetragon.process".into()],
                    max_window_secs: 3600,
                    max_rows: 500,
                    scan_bytes: 1 << 20,
                },
                enforcement: SiemEnforcement::Advisory {
                    reason: "test".into(),
                },
                backends: vec!["loki-lab".into()],
                capabilities: BTreeMap::new(),
                field_mappings: BTreeMap::new(),
                request_timeout: Duration::from_secs(30),
                available: AtomicBool::new(true),
                next_id: AtomicU64::new(1),
                rpc: Mutex::new(Some(WorkerIo {
                    child,
                    chan: RpcChannel::new(stdin, stdout),
                })),
            }),
        };

        let dropped = tokio::time::timeout(
            Duration::from_millis(100),
            handle.latency("loki-lab", "tetragon.process"),
        )
        .await;
        assert!(dropped.is_err(), "the first call must time out in flight");

        let second = handle
            .latency("loki-lab", "tetragon.process")
            .await
            .expect("the worker is still usable");
        assert_eq!(
            second,
            Duration::from_secs(222),
            "the stale reply to the dropped call must not be returned"
        );
        assert!(handle.available());
        handle.shutdown().await;
    }
}
