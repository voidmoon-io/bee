//! The harness side of the interception proxy (019 T041, contracts/proxy-control.md).
//!
//! [`Interceptor`] spawns `bee proxy-worker` — joined to the proxy scope under enforcement, merely
//! hardened in advisory mode — with the harness-bound listener as fd 3 and the control channel on
//! stdio. A reader task writes every `exchange`, `tunnel` and refusal into the [`Store`], answers the
//! worker's name lookups, and completes pending requests. If the worker dies, every HTTP tool reports
//! `interceptor_unavailable` and tool children reach nothing (their scope admits only the proxy
//! port); the harness restarts it **once**, announcing it, and then gives up.
//!
//! A restart fails closed. The new worker is not available, and holds no credential, until every
//! intercept rule has been restored on it: rules are replayed first, credentials last, so a request
//! that reaches it in between is answered `407` rather than forwarded past a rule. If a rule or a
//! credential cannot be restored, or the whole restart outlasts `RESTART_DEADLINE`, the proxy is
//! stopped for the session instead of serving without it.
//!
//! Everything the replay reads — rules, scope, credentials — changes only under one gate, which
//! the replay holds from start to finish. A change is recorded here while its caller still holds
//! the gate its worker acknowledged it under, so the replay can never snapshot the state between
//! a worker's ack and the record of it, and the order recorded is the order applied.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, ChildStdin};
use tokio::sync::oneshot;

use bee_core::compiler::HttpScope;

use crate::control::{
    CodecError, ExchangeRecord, FrameReader, FrameWriter, FromWorker, OriginKind, ProxyEvent,
    RawTarget, ToWorker, WireCtx, PROTOCOL_VERSION,
};
use crate::store::{ExchangeBytes, Store};

/// How long to wait for the worker's `hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for an `ack`.
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Restarts allowed per session (contract §Process).
const MAX_RESTARTS: u32 = 1;
/// How long the one restart may take from the worker's death to the last credential restored:
/// spawn, `hello`, every rule, every credential. Past it the proxy is stopped for the session. The
/// restart holds the state gate throughout, so this is also the longest a tool call can wait on
/// it (`issue` and `revoke` run around every call).
const RESTART_DEADLINE: Duration = Duration::from_secs(20);
/// Maximum unattributed proxy events retained in memory (e.g. `407` bad-credential refusals
/// carrying no call id). Older unattributed events are evicted once full so repeated bad-auth
/// traffic cannot grow `events[""]` without bound.
const MAX_UNATTRIBUTED_EVENTS: usize = 256;
/// Segments in the largest frame a worker sends: an exchange's request head and body, its response
/// head and body, and the original head and body of a request a rule rewrote.
const MAX_WORKER_SEGMENTS: usize = 6;
/// Name lookups run for the worker at once, and how many more may wait their turn. Each one holds
/// a blocking thread, and the worker is not trusted to ask at a sane rate; past the second number
/// a lookup is refused instead of queued.
const MAX_CONCURRENT_LOOKUPS: usize = 16;
const MAX_QUEUED_LOOKUPS: usize = 256;

/// Test hook: called with the name of each restart-replay step as it is reached, and awaited
/// before the replay goes on. `launched`: the new worker is up and nothing is restored; `rules`:
/// every rule is back and no credential is; `credentials`: both are back, the proxy not yet
/// available. Time spent in it does not count against the restart deadline.
///
/// Also called with `acked` by `add_rule`, `remove_rule` and `update_scope`, between the worker's
/// ack and the change being recorded here.
#[doc(hidden)]
pub type ReplayHook = Arc<
    dyn Fn(&'static str) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Called with every proxy event as it arrives.
pub type EventSink = Box<dyn Fn(&ProxyEvent) + Send + Sync>;

/// Whether the session's scope rules are enforced by the kernel or only by the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enforcement {
    /// Both layers: the proxy runs in its own kernel scope; tool children reach only the proxy.
    Kernel,
    /// Proxy only (`--http-scope-advisory`): host mode, a non-`enforce` build, or `mode = "observe"`.
    Advisory { reason: String },
}

impl Enforcement {
    pub fn label(&self) -> &'static str {
        match self {
            Enforcement::Kernel => "kernel",
            Enforcement::Advisory { .. } => "advisory",
        }
    }
}

/// Builds the worker's command. Under enforcement this joins the proxy scope; in advisory mode it is
/// a hardened command with no join. Called again for the one restart.
pub type SpawnFn = Box<dyn Fn() -> std::io::Result<std::process::Command> + Send + Sync>;

/// Resolves names for the worker (research R2 addendum). The harness is outside every scope.
pub type HarnessResolver = Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>;

/// The system resolver.
pub fn system_resolver() -> HarnessResolver {
    Arc::new(|host: &str| {
        use std::net::ToSocketAddrs;
        (host, 0)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .map_err(|e| e.to_string())
    })
}

pub struct InterceptorConfig {
    pub session_id: String,
    pub project_root: PathBuf,
    pub http_scope: HttpScope,
    pub enforcement: Enforcement,
    pub resolver: HarnessResolver,
    /// Resolve-and-admit (026 R9): when set, every name the worker asks for is passed through it
    /// after resolution, and the worker is told the answer was admitted. `None` keeps the
    /// compile-time address set as the only one the worker connects to.
    pub admit: Option<Arc<dyn Admit>>,
    /// Who this worker records for, written once to the store (026 T051). `None` for a session's
    /// own proxy.
    pub attribution: Option<Attribution>,
    /// Where to write the session CA bundle whenever the worker sends its CA certificate (both on
    /// initial start and after a crash restart, when the restarted worker mints a fresh CA).
    pub ca_bundle: Option<PathBuf>,
}

/// Which subagent a proxy belongs to (026 T051). Every exchange, tunnel and refusal its worker
/// records carries its `session_id`; this row maps that id to the subagent's scope and delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    /// The kernel scope the subagent's tools run in.
    pub scope_id: String,
    /// The parent's `task` call that started the delegation.
    pub delegation_id: String,
    /// The proxy session of the sandbox that delegated.
    pub parent_session: String,
    pub agent: String,
}

/// What [`Admit::admit`] did for one lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdmitOutcome {
    /// Every address the kernel now holds for the name: what the worker is answered.
    pub addrs: Vec<IpAddr>,
    /// Addresses this lookup added. Non-empty means the proxy scope was reloaded.
    pub added: Vec<IpAddr>,
    /// Addresses dropped to stay within the per-host bound.
    pub evicted: Vec<IpAddr>,
}

/// Admits resolved addresses into a proxy scope's kernel rules (026 R9). Called off the async
/// runtime; it may block on a scope reload. `Err` refuses the lookup: a name the scope does not
/// declare, or a reload that failed.
pub trait Admit: Send + Sync {
    fn admit(&self, host: &str, addrs: &[IpAddr]) -> Result<AdmitOutcome, String>;
}

/// Why an HTTP tool could not get an answer from the proxy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InterceptError {
    #[error("interceptor_unavailable: {0}")]
    Unavailable(String),
    #[error("{code}: {message}")]
    Worker { code: String, message: String },
    #[error("store: {0}")]
    Store(String),
}

enum Reply {
    Ack,
    Exchange(String, Box<ExchangeRecord>),
    Error { code: String, message: String },
}

/// What the worker answered a `send`.
#[derive(Debug, Clone)]
pub struct Sent {
    pub exchange_id: String,
    pub record: ExchangeRecord,
}

struct Live {
    writer: Option<FrameWriter<ChildStdin>>,
    child: Option<Child>,
    alive: bool,
    /// A restarted worker is up but its rules and credentials are still being restored. Only the
    /// replay itself may write to it; everything else sees the proxy as unavailable.
    recovering: bool,
    restarts: u32,
}

struct Inner {
    cfg: InterceptorConfig,
    port: u16,
    /// The harness's copy of fd 3. Dropped when the worker is given up on, so a client trying the
    /// proxy is refused at once instead of queueing on a socket nobody will accept from.
    listener: Mutex<Option<std::net::TcpListener>>,
    spawn: SpawnFn,
    live: tokio::sync::Mutex<Live>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    next_req: AtomicU64,
    store: Mutex<Store>,
    /// call id → its token, while the call is live.
    tokens: Mutex<HashMap<String, String>>,
    /// token → context, re-issued to a restarted worker.
    issued: Mutex<HashMap<String, WireCtx>>,
    /// Proxy events not yet collected, by call id (`""` for unattributed).
    events: Mutex<HashMap<String, Vec<ProxyEvent>>>,
    /// Announcements for the operator (restart, death, eviction).
    notices: Mutex<Vec<String>>,
    ca_cert_pem: Mutex<Option<String>>,
    on_event: Mutex<Option<EventSink>>,
    /// The scope the worker currently enforces: the configured one, replaced on each acknowledged
    /// `scope.update` (US3). A restarted worker is initialised with this, not the original.
    scope: Mutex<HttpScope>,
    /// A scope sent to the worker in a `scope.update` that is not recorded in `scope` yet. The
    /// worker may ask for one of its names between applying it and its ack being recorded here.
    scope_pending: Mutex<Option<HttpScope>>,
    /// Bounds the name lookups run for the worker ([`MAX_CONCURRENT_LOOKUPS`]).
    lookups: Arc<tokio::sync::Semaphore>,
    /// Lookups running or waiting to ([`MAX_QUEUED_LOOKUPS`]).
    lookups_waiting: AtomicUsize,
    /// Fuzz runs awaiting their `fuzz.done` (US6).
    fuzz_waiters: Mutex<HashMap<String, oneshot::Sender<FuzzCounts>>>,
    /// Intercept rules installed this session, with hit counts from `rule_fired` events (US7).
    rules: Mutex<Vec<RuleInfo>>,
    /// Requests held right now (US7).
    held: Mutex<Vec<HeldInfo>>,
    next_rule: AtomicU64,
    /// The highest hold number any worker of this session has reported. A restarted worker is
    /// told to continue after it, so a hold id never names two requests in one session.
    hold_seq: AtomicU32,
    /// Serialises every change to the state a restart replays — credentials (`issue`, `revoke`),
    /// rules (`add_rule`, `remove_rule`) and scope (`update_scope`) — against the replay and
    /// against each other. Held from before the worker is asked until the change is recorded
    /// here, and by the restart from the death to the end of the replay. So: a revoke is neither
    /// lost to a worker not accepting it yet nor undone by the replay re-issuing its token; a
    /// rule or scope change the dead worker acknowledged is in what the new one is given; and
    /// rules are recorded in the order the worker applied them.
    gate: tokio::sync::Mutex<()>,
    /// Tasks waiting for `gate` right now (a test synchronises on it).
    gate_waiters: AtomicUsize,
    replay_hook: Mutex<Option<ReplayHook>>,
}

/// An installed intercept rule, as the harness tracks it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub spec: serde_json::Value,
    pub hits: u64,
}

/// A request a hold rule is keeping until the model decides (or its deadline passes).
#[derive(Debug, Clone, serde::Serialize)]
pub struct HeldInfo {
    pub hold_id: String,
    pub summary: String,
    pub deadline: String,
}

/// What a fuzz run did, as the worker counted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzCounts {
    pub sent: u32,
    pub refused: u32,
    pub failed: u32,
    pub state: String,
}

/// The harness's handle on the session proxy. Cheap to clone.
#[derive(Clone)]
pub struct Interceptor {
    inner: Arc<Inner>,
}

impl Interceptor {
    /// Spawn the worker on `listener` (fd 3), send `init`, and wait for `hello`.
    pub async fn start(
        cfg: InterceptorConfig,
        listener: std::net::TcpListener,
        spawn: SpawnFn,
    ) -> Result<Interceptor, String> {
        let port = listener
            .local_addr()
            .map_err(|e| format!("listener: {e}"))?
            .port();
        let mut store = Store::open(&cfg.project_root, &cfg.session_id, &cfg.http_scope.limits)
            .map_err(|e| e.to_string())?;
        if store.is_read_only() {
            return Err(
                "the .bee/http store was written by a newer bee; refusing to start interception"
                    .into(),
            );
        }
        if let Some(a) = &cfg.attribution {
            store
                .insert_attribution(a)
                .map_err(|e| format!("exchange store attribution: {e}"))?;
        }
        let me = Self::assemble(cfg, port, listener, spawn, store);
        me.launch(false).await?;
        Ok(me)
    }

    /// The handle with no worker behind it yet: what [`Interceptor::start`] launches one for.
    fn assemble(
        cfg: InterceptorConfig,
        port: u16,
        listener: std::net::TcpListener,
        spawn: SpawnFn,
        store: Store,
    ) -> Interceptor {
        let cfg_scope = cfg.http_scope.clone();
        let inner = Arc::new(Inner {
            cfg,
            port,
            listener: Mutex::new(Some(listener)),
            spawn,
            live: tokio::sync::Mutex::new(Live {
                writer: None,
                child: None,
                alive: false,
                recovering: false,
                restarts: 0,
            }),
            pending: Mutex::new(HashMap::new()),
            next_req: AtomicU64::new(1),
            store: Mutex::new(store),
            tokens: Mutex::new(HashMap::new()),
            issued: Mutex::new(HashMap::new()),
            events: Mutex::new(HashMap::new()),
            notices: Mutex::new(Vec::new()),
            ca_cert_pem: Mutex::new(None),
            on_event: Mutex::new(None),
            scope: Mutex::new(cfg_scope),
            scope_pending: Mutex::new(None),
            lookups: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
            lookups_waiting: AtomicUsize::new(0),
            fuzz_waiters: Mutex::new(HashMap::new()),
            rules: Mutex::new(Vec::new()),
            held: Mutex::new(Vec::new()),
            next_rule: AtomicU64::new(1),
            hold_seq: AtomicU32::new(0),
            gate: tokio::sync::Mutex::new(()),
            gate_waiters: AtomicUsize::new(0),
            replay_hook: Mutex::new(None),
        });
        Interceptor { inner }
    }

    /// The loopback port tool children are pointed at.
    pub fn port(&self) -> u16 {
        self.inner.port
    }

    pub fn session_id(&self) -> &str {
        &self.inner.cfg.session_id
    }

    /// The scope the worker currently enforces.
    pub fn http_scope(&self) -> HttpScope {
        self.inner.scope.lock().expect("scope lock").clone()
    }

    pub fn enforcement(&self) -> &Enforcement {
        &self.inner.cfg.enforcement
    }

    /// The session CA certificate, when `inspect` is non-empty (US4).
    pub fn ca_cert_pem(&self) -> Option<String> {
        self.inner.ca_cert_pem.lock().expect("ca lock").clone()
    }

    /// Run `f` against the store.
    pub fn with_store<T>(&self, f: impl FnOnce(&mut Store) -> T) -> T {
        f(&mut self.inner.store.lock().expect("store lock"))
    }

    /// Called for every proxy event as it arrives (front-ends render refusals live).
    pub fn set_event_sink(&self, f: EventSink) {
        *self.inner.on_event.lock().expect("sink lock") = Some(f);
    }

    /// Proxy events recorded for `call_id` since the last call, oldest first.
    pub fn take_events(&self, call_id: &str) -> Vec<ProxyEvent> {
        self.inner
            .events
            .lock()
            .expect("events lock")
            .remove(call_id)
            .unwrap_or_default()
    }

    /// Operator announcements (a restart, the worker giving up, store eviction) since the last call.
    pub fn take_notices(&self) -> Vec<String> {
        std::mem::take(&mut *self.inner.notices.lock().expect("notices lock"))
    }

    pub async fn available(&self) -> bool {
        self.inner.live.lock().await.alive
    }

    /// The live token for `call_id`, if one was issued.
    pub fn token_for(&self, call_id: &str) -> Option<String> {
        self.inner
            .tokens
            .lock()
            .expect("tokens lock")
            .get(call_id)
            .cloned()
    }

    /// Take the state gate (see `Inner::gate`).
    async fn gate(&self) -> tokio::sync::MutexGuard<'_, ()> {
        struct Waiting<'a>(&'a AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.inner.gate_waiters.fetch_add(1, Ordering::SeqCst);
        let _waiting = Waiting(&self.inner.gate_waiters);
        self.inner.gate.lock().await
    }

    /// Mint a credential for `ctx`, register it with the worker, and wait for the ack.
    ///
    /// Waits out a restart in progress (at most `RESTART_DEADLINE`); if the proxy did not come
    /// back, this fails at once with [`InterceptError::Unavailable`].
    pub async fn issue(&self, ctx: WireCtx) -> Result<String, InterceptError> {
        let _gate = self.gate().await;
        let token = mint_token()?;
        let token_for_msg = token.clone();
        let ctx_for_msg = ctx.clone();
        self.request(
            |req_id| ToWorker::CredsIssue {
                req_id,
                token: token_for_msg,
                ctx: ctx_for_msg,
            },
            &[],
            ACK_TIMEOUT,
        )
        .await?;
        self.inner
            .tokens
            .lock()
            .expect("tokens lock")
            .insert(ctx.call_id.clone(), token.clone());
        self.inner
            .issued
            .lock()
            .expect("issued lock")
            .insert(token.clone(), ctx);
        Ok(token)
    }

    /// Revoke the credential issued for `call_id`. A dead worker has no credentials to revoke.
    ///
    /// Waits out a restart replay in progress: revoking in the middle of one would either reach a
    /// worker that does not hold the token yet, or be undone when the replay re-issues it.
    pub async fn revoke(&self, call_id: &str) {
        let _gate = self.gate().await;
        let Some(token) = self
            .inner
            .tokens
            .lock()
            .expect("tokens lock")
            .remove(call_id)
        else {
            return;
        };
        self.inner
            .issued
            .lock()
            .expect("issued lock")
            .remove(&token);
        let _ = self
            .request(
                |req_id| ToWorker::CredsRevoke { req_id, token },
                &[],
                ACK_TIMEOUT,
            )
            .await;
    }

    /// Send `bytes` byte-exact to `raw` through the worker, and record the exchange. The worker
    /// inserts one `X-Bee-Session` line after the request line (replacing any already there); the
    /// record holds the bytes as sent.
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        raw: RawTarget,
        bytes: Vec<u8>,
        ctx: WireCtx,
        kind: OriginKind,
        parent: Option<String>,
        tags: Vec<String>,
        timeout: Duration,
    ) -> Result<Sent, InterceptError> {
        let max_seg = self
            .inner
            .cfg
            .http_scope
            .limits
            .max_body_bytes
            .saturating_add(1 << 20);
        if (bytes.len() as u64) > max_seg {
            return Err(InterceptError::Worker {
                code: "request_too_large".into(),
                message: format!(
                    "request of {} bytes exceeds maximum control segment size ({max_seg} bytes)",
                    bytes.len()
                ),
            });
        }
        match self
            .request(
                |req_id| ToWorker::Send {
                    req_id,
                    raw,
                    timeout_ms: timeout.as_millis() as u64,
                    ctx,
                    kind,
                    parent,
                    tags,
                },
                &[&bytes],
                timeout + Duration::from_secs(5),
            )
            .await?
        {
            Reply::Exchange(exchange_id, record) => Ok(Sent {
                exchange_id,
                record: *record,
            }),
            _ => Err(InterceptError::Worker {
                code: "protocol".into(),
                message: "send answered without an exchange".into(),
            }),
        }
    }

    /// Run a fuzz run (US6): stream `variants` to the worker in batches of ≤ 256, and wait for its
    /// `fuzz.done`. The worker paces every variant at `min(rps, policy)` and the session's own limit,
    /// re-checks scope on each, and records each as an exchange tagged `fuzz` and `v<index>`.
    #[allow(clippy::too_many_arguments)]
    pub async fn fuzz(
        &self,
        run_id: &str,
        raw: RawTarget,
        variants: Vec<Vec<u8>>,
        ctx: WireCtx,
        rps: u32,
        concurrency: u32,
        timeout: Duration,
        budget: Duration,
    ) -> Result<FuzzCounts, InterceptError> {
        let max_seg = self
            .inner
            .cfg
            .http_scope
            .limits
            .max_body_bytes
            .saturating_add(1 << 20);
        if let Some(v) = variants.iter().find(|v| (v.len() as u64) > max_seg) {
            return Err(InterceptError::Worker {
                code: "request_too_large".into(),
                message: format!(
                    "fuzz variant of {} bytes exceeds maximum control segment size ({max_seg} bytes)",
                    v.len()
                ),
            });
        }
        let (tx, rx) = oneshot::channel();
        self.inner
            .fuzz_waiters
            .lock()
            .expect("fuzz lock")
            .insert(run_id.to_string(), tx);
        let _waiter_guard = FuzzWaiterGuard {
            inner: Arc::clone(&self.inner),
            run_id: run_id.to_string(),
        };
        let total = variants.len();
        let mut offset = 0usize;
        let mut chunks = variants.chunks(256).peekable();
        let empty = chunks.peek().is_none();
        if empty {
            // Nothing to send still completes the run.
            self.write(
                &ToWorker::FuzzStart {
                    run_id: run_id.into(),
                    raw: raw.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                    ctx: ctx.clone(),
                    count: 0,
                    offset: 0,
                    last: true,
                    rps,
                    concurrency,
                },
                &[],
            )
            .await?;
        }
        for chunk in chunks {
            let segs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
            self.write(
                &ToWorker::FuzzStart {
                    run_id: run_id.into(),
                    raw: raw.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                    ctx: ctx.clone(),
                    count: chunk.len() as u32,
                    offset: offset as u32,
                    last: offset + chunk.len() >= total,
                    rps,
                    concurrency,
                },
                &segs,
            )
            .await?;
            offset += chunk.len();
        }
        match tokio::time::timeout(budget, rx).await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(_)) => Err(InterceptError::Unavailable(
                "the proxy worker exited".into(),
            )),
            Err(_) => {
                let _ = self
                    .write(
                        &ToWorker::FuzzCancel {
                            run_id: run_id.into(),
                        },
                        &[],
                    )
                    .await;
                Err(InterceptError::Worker {
                    code: "timeout".into(),
                    message: format!(
                        "the fuzz run exceeded its {}s budget and was cancelled",
                        budget.as_secs()
                    ),
                })
            }
        }
    }

    /// Install an intercept rule (US7); returns its id. `matcher`/`action` are validated by the worker.
    pub async fn add_rule(
        &self,
        matcher: serde_json::Value,
        action: serde_json::Value,
    ) -> Result<String, InterceptError> {
        // Under the gate from the request to the record: a worker that acks and then dies cannot
        // be replaced by one restored from a rule list this rule is not in yet, and two rules
        // added at once are recorded in the order the worker took them.
        let _gate = self.gate().await;
        let id = format!("R{}", self.inner.next_rule.fetch_add(1, Ordering::Relaxed));
        let spec = serde_json::json!({ "id": id, "matcher": matcher, "action": action });
        let spec_for_msg = spec.clone();
        self.request(
            |req_id| ToWorker::RuleAdd {
                req_id,
                rule: spec_for_msg,
            },
            &[],
            ACK_TIMEOUT,
        )
        .await?;
        self.test_step("acked").await;
        self.inner.rules.lock().expect("rules lock").push(RuleInfo {
            id: id.clone(),
            spec,
            hits: 0,
        });
        Ok(id)
    }

    pub async fn remove_rule(&self, rule_id: &str) -> Result<(), InterceptError> {
        // Under the gate, as `add_rule`: a removal the worker acknowledged is never re-installed
        // by a restart that read the rule list before the removal was recorded.
        let _gate = self.gate().await;
        self.request(
            |req_id| ToWorker::RuleRemove {
                req_id,
                rule_id: rule_id.into(),
            },
            &[],
            ACK_TIMEOUT,
        )
        .await?;
        self.test_step("acked").await;
        self.inner
            .rules
            .lock()
            .expect("rules lock")
            .retain(|r| r.id != rule_id);
        Ok(())
    }

    /// Decide a held request: `"forward"`, `"drop"`, or `{"forward_edited": [Edit…]}`.
    pub async fn release_hold(
        &self,
        hold_id: &str,
        decision: serde_json::Value,
    ) -> Result<(), InterceptError> {
        self.request(
            |req_id| ToWorker::HoldRelease {
                req_id,
                hold_id: hold_id.into(),
                decision,
            },
            &[],
            ACK_TIMEOUT,
        )
        .await?;
        self.inner
            .held
            .lock()
            .expect("held lock")
            .retain(|h| h.hold_id != hold_id);
        Ok(())
    }

    /// Installed rules with hit counts, and the requests held now.
    pub fn rules_and_holds(&self) -> (Vec<RuleInfo>, Vec<HeldInfo>) {
        (
            self.inner.rules.lock().expect("rules lock").clone(),
            self.inner.held.lock().expect("held lock").clone(),
        )
    }

    fn track_rule_event(&self, ev: &ProxyEvent) {
        use bee_core::proxy_event::ProxyEventKind as K;
        match ev.kind {
            K::RuleFired | K::Held => {
                let ids: Vec<String> = match (&ev.detail["rule_ids"], &ev.detail["rule_id"]) {
                    (serde_json::Value::Array(a), _) => a
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                    (_, serde_json::Value::String(s)) => vec![s.clone()],
                    _ => Vec::new(),
                };
                // Count each match once: a hold on `held`; a modify or a drop on `rule_fired`. A held
                // request later dropped by the model reports `drop_held`, which is not a new match;
                // neither is a hold that ended without a decision (its credential was revoked, or
                // its client went away), which only stops being held.
                let action = ev.detail["action"].as_str().unwrap_or("");
                let hold_ended = matches!(action, "hold_revoked" | "hold_abandoned");
                if hold_ended {
                    if let Some(h) = ev.detail["hold_id"].as_str() {
                        self.inner
                            .held
                            .lock()
                            .expect("held lock")
                            .retain(|x| x.hold_id != h);
                    }
                }
                let counts = ev.kind == K::Held || !(action == "drop_held" || hold_ended);
                if counts {
                    let mut rules = self.inner.rules.lock().expect("rules lock");
                    for r in rules.iter_mut().filter(|r| ids.contains(&r.id)) {
                        r.hits += 1;
                    }
                }
            }
            K::AutoForwarded => {
                if let Some(h) = ev.detail["hold_id"].as_str() {
                    self.inner
                        .held
                        .lock()
                        .expect("held lock")
                        .retain(|x| x.hold_id != h);
                }
            }
            _ => {}
        }
    }

    /// Replace the worker's scope (after the kernel reload, US3) and wait for the ack.
    pub async fn update_scope(&self, scope: HttpScope) -> Result<(), InterceptError> {
        // Under the gate, as `add_rule`: a restarted worker is initialised with the recorded
        // scope, so a narrowing the dead worker acknowledged (a lease that expired) must be
        // recorded before a restart can read it.
        let _gate = self.gate().await;
        let scope_for_msg = scope.clone();
        // From the moment the worker may hold the new scope until it is recorded here (or the
        // update is abandoned), a name only the new scope declares is one the worker may resolve.
        struct Pending<'a>(&'a Mutex<Option<HttpScope>>);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if let Ok(mut p) = self.0.lock() {
                    *p = None;
                }
            }
        }
        *self.inner.scope_pending.lock().expect("scope lock") = Some(scope.clone());
        let _pending = Pending(&self.inner.scope_pending);
        self.request(
            |req_id| ToWorker::ScopeUpdate {
                req_id,
                http_scope: scope_for_msg,
            },
            &[],
            ACK_TIMEOUT,
        )
        .await?;
        self.test_step("acked").await;
        *self.inner.scope.lock().expect("scope lock") = scope;
        Ok(())
    }

    /// VM-test builds only: ask the worker to `connect(2)` to `addr` (or `open(2)` `path`) from inside
    /// the proxy scope, and return the errno (0 = it succeeded). The `http-proxy-scope` and
    /// `http-proxy-fs-deny` VM cases use this to show the kernel confines the proxy itself.
    #[cfg(feature = "vm-test")]
    pub async fn debug_probe(
        &self,
        connect: Option<String>,
        read: Option<String>,
    ) -> Result<i32, InterceptError> {
        let res = match (connect, read) {
            (Some(addr), None) => {
                self.request(
                    |req_id| ToWorker::DebugConnect { req_id, addr },
                    &[],
                    Duration::from_secs(10),
                )
                .await
            }
            (None, Some(path)) => {
                self.request(
                    |req_id| ToWorker::DebugRead { req_id, path },
                    &[],
                    Duration::from_secs(10),
                )
                .await
            }
            _ => {
                return Err(InterceptError::Worker {
                    code: "invalid".into(),
                    message: "exactly one of connect/read".into(),
                })
            }
        };
        match res {
            Err(InterceptError::Worker { code, message }) if code == "errno" => {
                Ok(message.parse().unwrap_or(-1))
            }
            Err(e) => Err(e),
            Ok(_) => Ok(0),
        }
    }

    /// Ask the worker to exit, then make sure it has.
    pub async fn shutdown(&self) {
        let _ = self.write(&ToWorker::Shutdown, &[]).await;
        let mut live = self.inner.live.lock().await;
        live.alive = false;
        live.recovering = false;
        live.writer = None;
        if let Some(mut child) = live.child.take() {
            if tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
            }
        }
    }

    /// Test hook: kill the worker without telling it (the fail-closed path).
    #[doc(hidden)]
    pub async fn kill_worker_for_test(&self) {
        let mut live = self.inner.live.lock().await;
        if let Some(child) = live.child.as_mut() {
            let _ = child.kill().await;
        }
    }

    /// Test hook: pause the restart replay at each step (see [`ReplayHook`]).
    #[doc(hidden)]
    pub fn set_replay_hook_for_test(&self, hook: ReplayHook) {
        *self.inner.replay_hook.lock().expect("replay hook lock") = Some(hook);
    }

    /// Test hook: replace the stored spec of rule `rule_id`, so that replaying it to a restarted
    /// worker can be made to fail.
    #[doc(hidden)]
    pub fn set_rule_spec_for_test(&self, rule_id: &str, spec: serde_json::Value) {
        for r in self.inner.rules.lock().expect("rules lock").iter_mut() {
            if r.id == rule_id {
                r.spec = spec.clone();
            }
        }
    }

    /// Test hook: how many tasks are waiting for the state gate right now.
    #[doc(hidden)]
    pub fn gate_waiters_for_test(&self) -> usize {
        self.inner.gate_waiters.load(Ordering::SeqCst)
    }

    /// Test hook: the worker's pid.
    #[doc(hidden)]
    pub async fn worker_pid(&self) -> Option<u32> {
        self.inner
            .live
            .lock()
            .await
            .child
            .as_ref()
            .and_then(|c| c.id())
    }

    fn next_req(&self) -> u64 {
        self.inner.next_req.fetch_add(1, Ordering::Relaxed)
    }

    fn expect(&self, req_id: u64) -> oneshot::Receiver<Reply> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .expect("pending lock")
            .insert(req_id, tx);
        rx
    }

    /// Register a reply slot, write the frame, and await its reply — removing the pending slot on
    /// write error, timeout, or future cancellation so failed calls never leak `pending` entries.
    async fn request(
        &self,
        make_msg: impl FnOnce(u64) -> ToWorker,
        segs: &[&[u8]],
        timeout: Duration,
    ) -> Result<Reply, InterceptError> {
        self.request_as(make_msg, segs, timeout, false).await
    }

    /// [`Self::request`]; with `replaying`, the request may go to a worker that is still being
    /// restored (the restart replay's own frames).
    async fn request_as(
        &self,
        make_msg: impl FnOnce(u64) -> ToWorker,
        segs: &[&[u8]],
        timeout: Duration,
        replaying: bool,
    ) -> Result<Reply, InterceptError> {
        let req_id = self.next_req();
        let rx = self.expect(req_id);
        let _guard = PendingGuard {
            inner: Arc::clone(&self.inner),
            req_id,
        };
        let msg = make_msg(req_id);
        self.write_as(&msg, segs, replaying).await?;
        self.await_reply(req_id, rx, timeout).await
    }

    async fn await_reply(
        &self,
        req_id: u64,
        rx: oneshot::Receiver<Reply>,
        timeout: Duration,
    ) -> Result<Reply, InterceptError> {
        let r = tokio::time::timeout(timeout, rx).await;
        self.inner
            .pending
            .lock()
            .expect("pending lock")
            .remove(&req_id);
        match r {
            Ok(Ok(Reply::Error { code, message })) => Err(InterceptError::Worker { code, message }),
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(InterceptError::Unavailable(
                "the proxy worker exited".into(),
            )),
            Err(_) => Err(InterceptError::Unavailable(
                "the proxy worker did not answer in time".into(),
            )),
        }
    }

    async fn write(&self, msg: &ToWorker, segs: &[&[u8]]) -> Result<(), InterceptError> {
        self.write_as(msg, segs, false).await
    }

    /// Write a frame. A worker that is being restored after a restart takes frames only from the
    /// replay (`replaying`) and for answers to its own questions; to everyone else it is not running.
    async fn write_as(
        &self,
        msg: &ToWorker,
        segs: &[&[u8]],
        replaying: bool,
    ) -> Result<(), InterceptError> {
        let mut live = self.inner.live.lock().await;
        if !(live.alive || (replaying && live.recovering)) {
            return Err(InterceptError::Unavailable(if live.recovering {
                "the proxy worker is restarting".into()
            } else {
                "the proxy worker is not running".into()
            }));
        }
        let Some(w) = live.writer.as_mut() else {
            return Err(InterceptError::Unavailable(
                "the proxy worker is not running".into(),
            ));
        };
        match w.write(msg, segs).await {
            Ok(()) => Ok(()),
            // Nothing was written: the frame was refused before its first byte, so the channel is
            // intact and the worker is as it was. The fault is this one call's.
            Err(e) if !frame_error_ends_channel(&e) => Err(InterceptError::Worker {
                code: "invalid".into(),
                message: format!("the request does not fit one control frame: {e}"),
            }),
            // A frame may be half-written, and the stream cannot be resynchronised. Stop the
            // worker rather than leave it serving on credentials that can no longer be revoked;
            // its reader sees the channel end and restarts it (or gives up), as for any death.
            Err(e) => {
                live.alive = false;
                live.recovering = false;
                if let Some(child) = live.child.as_mut() {
                    let _ = child.start_kill();
                }
                Err(InterceptError::Unavailable(format!("control channel: {e}")))
            }
        }
    }

    /// Spawn the worker, hand it fd 3, send `init`, await `hello`, and start the reader. Boxed with
    /// an explicit `Send`: the reader it starts can call it again (the one restart), and a recursive
    /// `async fn` has no nameable type for the compiler to prove that of.
    ///
    /// With `recovering` the worker comes up unavailable (`Live::recovering`): the caller restores
    /// its rules and credentials, and only then marks it alive.
    fn launch(
        &self,
        recovering: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(self.launch_inner(recovering))
    }

    async fn launch_inner(&self, recovering: bool) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;

        let mut cmd = (self.inner.spawn)().map_err(|e| format!("proxy worker command: {e}"))?;
        let fd = match self.inner.listener.lock().expect("listener lock").as_ref() {
            Some(l) => l.as_raw_fd(),
            None => return Err("the proxy listener is closed".into()),
        };
        let pre_exec_fn = move || {
            // SAFETY: `dup2` is async-signal-safe and duplicates the live listener `fd` onto fd 3.
            if fd != 3 && unsafe { libc::dup2(fd, 3) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fcntl(F_SETFD)` is async-signal-safe; clears CLOEXEC on fd 3 so it survives exec.
            if unsafe { libc::fcntl(3, libc::F_SETFD, 0) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: `pre_exec_fn` only invokes async-signal-safe `dup2`/`fcntl` syscalls between fork and exec.
        unsafe {
            cmd.pre_exec(pre_exec_fn);
        }
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = tokio::process::Command::from(cmd)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn proxy worker: {e}"))?;
        let stdin = child.stdin.take().ok_or("worker stdin")?;
        let stdout = child.stdout.take().ok_or("worker stdout")?;
        if let Some(stderr) = child.stderr.take() {
            let inner = Arc::downgrade(&self.inner);
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(stderr).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    if let Some(i) = inner.upgrade() {
                        i.notices.lock().expect("notices lock").push(format!(
                            "proxy worker: {}",
                            bee_core::safe_text::safe_line(&l)
                        ));
                    }
                }
            });
        }

        let mut writer = FrameWriter::new(stdin);
        writer
            .write(
                &ToWorker::Init {
                    session_id: self.inner.cfg.session_id.clone(),
                    http_scope: self.http_scope(),
                    hold_seq: self.inner.hold_seq.load(Ordering::Relaxed),
                },
                &[],
            )
            .await
            .map_err(|e| format!("init: {e}"))?;
        let mut reader = worker_reader(stdout, self.inner.cfg.http_scope.limits.max_body_bytes);
        let hello = tokio::time::timeout(HELLO_TIMEOUT, reader.read::<FromWorker>()).await;
        match hello {
            // Another build's worker: the binary at the worker's path is not the one this harness
            // is running (replaced on disk since the session started). Its frames may not mean
            // what this harness takes them to mean, so it is not used.
            Ok(Ok(Some((FromWorker::Hello { version, .. }, _)))) if version != PROTOCOL_VERSION => {
                let _ = child.kill().await;
                return Err(format!(
                    "the proxy worker speaks control protocol version {version} and this harness \
                     version {PROTOCOL_VERSION}: they are different builds (was the binary \
                     replaced while this session was running?). Start a new session"
                ));
            }
            Ok(Ok(Some((FromWorker::Hello { ca_cert_pem, .. }, _)))) => {
                // `ca_bundle` is fixed at start while a restarted worker mints a CA from the
                // *current* scope, so a scope whose `inspect` had been emptied since would fail
                // here ("sent no CA certificate"). That cannot happen today: the only caller of
                // `update_scope` is a consented grant (or its expiry), a grant's delta carries
                // targets and methods only, and `inspect` is copied unchanged from the base
                // policy on every recompile. Refusing to start is also the fail-closed answer if
                // it ever does: children were told to trust a bundle that would no longer be
                // written.
                if let Some(bundle_path) = self.inner.cfg.ca_bundle.clone() {
                    let Some(pem) = ca_cert_pem.clone() else {
                        let _ = child.kill().await;
                        return Err(
                            "the proxy worker sent no CA certificate, but [policy.http] inspects"
                                .into(),
                        );
                    };
                    let write_res = tokio::task::spawn_blocking(move || {
                        crate::client::write_ca_bundle(&bundle_path, &pem)
                    })
                    .await
                    .map_err(|e| format!("CA bundle task: {e}"))?;
                    if let Err(e) = write_res {
                        let _ = child.kill().await;
                        return Err(e);
                    }
                }
                *self.inner.ca_cert_pem.lock().expect("ca lock") = ca_cert_pem;
            }
            Ok(Ok(other)) => {
                let _ = child.kill().await;
                return Err(format!("proxy worker did not say hello: {other:?}"));
            }
            Ok(Err(e)) => {
                let _ = child.kill().await;
                return Err(format!("proxy worker: {e}"));
            }
            Err(_) => {
                let _ = child.kill().await;
                return Err("proxy worker did not start within 10s".into());
            }
        }
        {
            let mut live = self.inner.live.lock().await;
            live.writer = Some(writer);
            live.child = Some(child);
            live.alive = !recovering;
            live.recovering = recovering;
        }
        let me = self.clone();
        tokio::spawn(async move { me.read_loop(reader).await });
        Ok(())
    }

    async fn read_loop(self, mut reader: FrameReader<tokio::process::ChildStdout>) {
        // A clean end or a malformed frame both end the channel (fail closed).
        while let Ok(Some((frame, segs))) = reader.read::<FromWorker>().await {
            self.on_frame(frame, segs).await;
        }
        self.on_death().await;
    }

    async fn on_frame(&self, frame: FromWorker, segs: Vec<Vec<u8>>) {
        match frame {
            FromWorker::Hello { .. } => {}
            FromWorker::Ack { req_id } => self.complete(req_id, Reply::Ack),
            FromWorker::Error {
                req_id,
                code,
                message,
            } => match req_id {
                Some(id) => self.complete(id, Reply::Error { code, message }),
                None => self
                    .inner
                    .notices
                    .lock()
                    .expect("notices lock")
                    .push(format!("proxy worker error: {code}: {message}")),
            },
            FromWorker::Exchange(rec) => {
                let bytes = ExchangeBytes::from_segments(segs, rec.has_original);
                let stored = self.with_store(|s| {
                    let id = s.insert_exchange(&rec, &bytes);
                    // Passive checks over what was just stored (US8): leads, never findings.
                    if let Ok(id) = &id {
                        record_leads(s, &rec, &bytes, id);
                    }
                    if let Some(sum) = s.take_eviction_summary() {
                        self.inner.notices.lock().expect("notices lock").push(format!(
                            "exchange store over its cap: evicted {} bodies ({} bytes); their rows remain",
                            sum.blobs, sum.bytes
                        ));
                    }
                    id
                });
                match (stored, rec.req_id) {
                    (Ok(id), Some(req)) => self.complete(req, Reply::Exchange(id, Box::new(rec))),
                    (Ok(_), None) => {}
                    (Err(e), Some(req)) => self.complete(
                        req,
                        Reply::Error {
                            code: "store".into(),
                            message: e.to_string(),
                        },
                    ),
                    (Err(e), None) => self
                        .inner
                        .notices
                        .lock()
                        .expect("notices lock")
                        .push(format!("exchange store: {e}")),
                }
            }
            FromWorker::Tunnel(t) => {
                let _ = self.with_store(|s| s.insert_tunnel(&t));
            }
            FromWorker::ProxyEvent(mut ev) => {
                // Which session an event belongs to is this side's knowledge, not the worker's
                // word: it goes on to the audit sink and the store under the id of the session
                // whose worker this is.
                ev.session_id.clone_from(&self.inner.cfg.session_id);
                if ev.kind.is_refusal() {
                    let evicting = self.with_store(|s| {
                        let _ = s.insert_refusal(&ev);
                        s.take_refusal_eviction_notice()
                    });
                    // Once per session: a flood of unauthenticated requests is pushing earlier
                    // refusals out of the store, and the operator should know evidence is going.
                    if evicting.is_some() {
                        let max = crate::store::MAX_UNATTRIBUTED_REFUSALS;
                        self.notice(format!(
                            "more than {max} requests without a valid proxy credential were \
                             refused this session; the exchange store keeps the newest {max} of \
                             those refusals and is now deleting older ones, so earlier \
                             unauthenticated probing may no longer be on record (the number \
                             deleted is counted)"
                        ));
                    }
                }
                self.track_rule_event(&ev);
                if let Some(sink) = self.inner.on_event.lock().expect("sink lock").as_ref() {
                    sink(&ev);
                }
                let unattributed = ev.call_id.is_none();
                let mut events = self.inner.events.lock().expect("events lock");
                let bucket = events
                    .entry(ev.call_id.clone().unwrap_or_default())
                    .or_default();
                if unattributed && bucket.len() >= MAX_UNATTRIBUTED_EVENTS {
                    let drop_n = bucket.len() + 1 - MAX_UNATTRIBUTED_EVENTS;
                    bucket.drain(0..drop_n);
                }
                bucket.push(ev);
            }
            FromWorker::Resolve { req_id, host } => {
                // The worker is not trusted: it gets no lookup for a name its scope does not
                // declare (this process is outside every scope, and a lookup is a message to
                // whoever serves the name), and no more than a bounded number at a time.
                let refused = if !self.declares(&host) {
                    Some(format!(
                        "{host} is not one of this proxy scope's targets or egress hosts"
                    ))
                } else if self.inner.lookups_waiting.fetch_add(1, Ordering::SeqCst)
                    >= MAX_QUEUED_LOOKUPS
                {
                    self.inner.lookups_waiting.fetch_sub(1, Ordering::SeqCst);
                    Some("too many name lookups are waiting".to_string())
                } else {
                    None
                };
                if let Some(error) = refused {
                    let reply = ToWorker::Resolved {
                        req_id,
                        addrs: Vec::new(),
                        error: Some(error),
                        admitted: false,
                    };
                    let _ = self.write_as(&reply, &[], true).await;
                    return;
                }
                let resolver = self.inner.cfg.resolver.clone();
                let admit = self.inner.cfg.admit.clone();
                let me = self.clone();
                tokio::spawn(async move {
                    let lookup = host.clone();
                    let turn = me.inner.lookups.clone().acquire_owned().await;
                    let r = tokio::task::spawn_blocking(move || {
                        let _turn = turn;
                        let addrs = resolver(&lookup)?;
                        match admit {
                            // The reload happens here, before the answer: the worker connects
                            // only once the kernel holds the address (026 R9).
                            Some(a) => a.admit(&lookup, &addrs).map(Some),
                            None => Ok(None),
                        }
                        .map(|o| (addrs, o))
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                    me.inner.lookups_waiting.fetch_sub(1, Ordering::SeqCst);
                    let reply = match r {
                        Ok((addrs, None)) => ToWorker::Resolved {
                            req_id,
                            addrs,
                            error: None,
                            admitted: false,
                        },
                        Ok((_, Some(o))) => {
                            if !o.added.is_empty() {
                                if let Err(e) = me.with_store(|s| s.insert_admit(&host, &o)) {
                                    me.inner
                                        .notices
                                        .lock()
                                        .expect("notices lock")
                                        .push(format!("exchange store: {e}"));
                                }
                            }
                            ToWorker::Resolved {
                                req_id,
                                addrs: o.addrs,
                                error: None,
                                admitted: true,
                            }
                        }
                        Err(e) => ToWorker::Resolved {
                            req_id,
                            addrs: Vec::new(),
                            error: Some(e),
                            admitted: false,
                        },
                    };
                    let _ = me.write_as(&reply, &[], true).await;
                });
            }
            FromWorker::FuzzDone {
                run_id,
                sent,
                refused,
                failed,
                state,
            } => {
                if let Some(tx) = self
                    .inner
                    .fuzz_waiters
                    .lock()
                    .expect("fuzz lock")
                    .remove(&run_id)
                {
                    let _ = tx.send(FuzzCounts {
                        sent,
                        refused,
                        failed,
                        state,
                    });
                }
            }
            FromWorker::Held {
                hold_id,
                summary,
                deadline,
            } => {
                if let Some(n) = crate::worker::rules::hold_number(&hold_id) {
                    self.inner.hold_seq.fetch_max(n, Ordering::Relaxed);
                }
                self.inner.held.lock().expect("held lock").push(HeldInfo {
                    hold_id,
                    summary: bee_core::safe_text::safe_line(&summary).into_owned(),
                    deadline,
                });
            }
        }
    }

    fn complete(&self, req_id: u64, reply: Reply) {
        if let Some(tx) = self
            .inner
            .pending
            .lock()
            .expect("pending lock")
            .remove(&req_id)
        {
            let _ = tx.send(reply);
        }
    }

    /// The worker is gone. Fail everything pending, then restart once — never silently.
    async fn on_death(&self) {
        let restarts = {
            let mut live = self.inner.live.lock().await;
            if !live.alive && live.writer.is_none() {
                return; // an orderly shutdown, or a worker already given up on
            }
            live.alive = false;
            live.recovering = false;
            live.writer = None;
            if let Some(mut c) = live.child.take() {
                let _ = c.kill().await;
            }
            live.restarts
        };
        // Dropping the senders wakes every waiter with "the proxy worker exited".
        // Held requests belonged to TCP connections inside the dead worker and can never resume.
        self.inner.pending.lock().expect("pending lock").clear();
        self.inner.fuzz_waiters.lock().expect("fuzz lock").clear();
        self.inner.held.lock().expect("held lock").clear();
        // From here to the end of the replay nothing the replay reads may change: whoever holds
        // the gate for a request to the dead worker was woken by the clear above, records what
        // that worker acknowledged, and lets go.
        let _gate = self.gate().await;
        if restarts >= MAX_RESTARTS {
            self.give_up("the HTTP interception proxy exited again".into())
                .await;
            return;
        }
        self.inner.live.lock().await.restarts += 1;
        self.notice("the HTTP interception proxy exited; restarting it once".into());
        let mut deadline = tokio::time::Instant::now() + RESTART_DEADLINE;
        let restored = match tokio::time::timeout_at(deadline, self.launch(true)).await {
            Ok(Ok(())) => self.replay(&mut deadline).await.map_err(|why| {
                format!(
                    "the HTTP interception proxy was restarted, but {why}; it has been stopped \
                     rather than serve traffic without everything it held"
                )
            }),
            Ok(Err(e)) => Err(format!(
                "the HTTP interception proxy could not be restarted ({e})"
            )),
            Err(_) => Err(format!(
                "the HTTP interception proxy could not be restarted (it did not start within {}s)",
                RESTART_DEADLINE.as_secs()
            )),
        };
        match restored {
            Ok(()) => {
                let mut live = self.inner.live.lock().await;
                // Unless the new worker died during the replay (its own reader saw to that).
                if live.recovering {
                    live.recovering = false;
                    live.alive = true;
                }
            }
            Err(what) => self.give_up(what).await,
        }
    }

    /// Restore a restarted worker: every intercept rule, then every live credential.
    ///
    /// The order is the guarantee. The worker accepts connections from its `hello` on, but until a
    /// credential is re-issued it answers each one `407`; so no request can be forwarded before
    /// the rule that should drop, hold or rewrite it is back. A rule that cannot be restored ends
    /// the replay with no credential issued.
    ///
    /// A credential that cannot be restored ends it too, at the first one: a worker that does not
    /// answer is not a worker to mark available, and going on would hold the gate — and with it
    /// every tool call — for one ack timeout per live credential. `deadline` bounds the whole
    /// replay either way.
    async fn replay(&self, deadline: &mut tokio::time::Instant) -> Result<(), String> {
        self.replay_step("launched", deadline).await;
        let rules: Vec<RuleInfo> = self.inner.rules.lock().expect("rules lock").clone();
        for r in rules {
            self.replay_request(
                |req_id| ToWorker::RuleAdd {
                    req_id,
                    rule: r.spec,
                },
                deadline,
            )
            .await
            .map_err(|e| format!("intercept rule {} could not be restored ({e})", r.id))?;
        }
        self.replay_step("rules", deadline).await;
        // The credentials of calls still in flight. The snapshot cannot go stale: `issue` and
        // `revoke` wait on the gate `on_death` holds, so a token revoked before the snapshot is
        // not in it, and one revoked after it is revoked on this worker once the replay is done.
        let issued: Vec<(String, WireCtx)> = self
            .inner
            .issued
            .lock()
            .expect("issued lock")
            .iter()
            .map(|(t, c)| (t.clone(), c.clone()))
            .collect();
        for (token, ctx) in issued {
            let call_id = ctx.call_id.clone();
            self.replay_request(
                |req_id| ToWorker::CredsIssue { req_id, token, ctx },
                deadline,
            )
            .await
            .map_err(|e| {
                format!("the proxy credential of call {call_id} could not be restored ({e})")
            })?;
        }
        self.replay_step("credentials", deadline).await;
        Ok(())
    }

    /// One frame of the replay, answered within what is left of `deadline` (and one ack timeout).
    async fn replay_request(
        &self,
        make_msg: impl FnOnce(u64) -> ToWorker,
        deadline: &tokio::time::Instant,
    ) -> Result<Reply, InterceptError> {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(InterceptError::Unavailable(format!(
                "the restart did not finish within {}s",
                RESTART_DEADLINE.as_secs()
            )));
        }
        self.request_as(make_msg, &[], left.min(ACK_TIMEOUT), true)
            .await
    }

    /// A replay step, for the test hook. A pause in the hook is not the worker's time: `deadline`
    /// moves out by it.
    async fn replay_step(&self, step: &'static str, deadline: &mut tokio::time::Instant) {
        let t0 = tokio::time::Instant::now();
        self.test_step(step).await;
        *deadline += t0.elapsed();
    }

    async fn test_step(&self, step: &'static str) {
        let hook = self
            .inner
            .replay_hook
            .lock()
            .expect("replay hook lock")
            .clone();
        if let Some(hook) = hook {
            hook(step).await;
        }
    }

    /// Stop the proxy for the rest of the session, saying `what` happened. Every path that gives
    /// up ends here — a second death, a restart that failed, a replay that could not restore a
    /// rule or a credential or ran out of time — so each leaves the same state: no worker, no
    /// listener (a client trying the proxy is refused at once), nothing pending or held, and no
    /// rule listed, so `rules_and_holds` does not go on reporting rules nothing enforces. No
    /// credential outlives it either: the only worker that held any is dead.
    ///
    /// Called with the state gate held.
    async fn give_up(&self, what: String) {
        {
            let mut live = self.inner.live.lock().await;
            live.alive = false;
            live.recovering = false;
            live.writer = None;
            if let Some(mut c) = live.child.take() {
                let _ = c.kill().await;
            }
        }
        self.inner.pending.lock().expect("pending lock").clear();
        self.inner.fuzz_waiters.lock().expect("fuzz lock").clear();
        self.inner.held.lock().expect("held lock").clear();
        let lost: Vec<String> = std::mem::take(&mut *self.inner.rules.lock().expect("rules lock"))
            .into_iter()
            .map(|r| r.id)
            .collect();
        // Already given up on, and announced: a restarted worker that died mid-replay is seen
        // both by the replay and by its own reader.
        if self
            .inner
            .listener
            .lock()
            .expect("listener lock")
            .take()
            .is_none()
        {
            return;
        }
        let rules = if lost.is_empty() {
            String::new()
        } else {
            format!(
                " No intercept rule is active any more (was: {}).",
                lost.join(", ")
            )
        };
        self.notice(format!(
            "{what}. HTTP tools are unavailable for the rest of this session, and tool children \
             can reach no network.{rules}"
        ));
    }

    fn notice(&self, msg: String) {
        self.inner.notices.lock().expect("notices lock").push(msg);
    }

    /// Whether `host` is a name the worker has reason to resolve: one its scope declares, or one
    /// declared by a scope it has just been sent.
    fn declares(&self, host: &str) -> bool {
        scope_declares(&self.inner.scope.lock().expect("scope lock"), host)
            || self
                .inner
                .scope_pending
                .lock()
                .expect("scope lock")
                .as_ref()
                .is_some_and(|s| scope_declares(s, host))
    }
}

/// Whether `host` is one of `scope`'s targets or egress hosts, compared as the worker compares
/// them. The worker only ever asks for the name of an entry it matched.
fn scope_declares(scope: &HttpScope, host: &str) -> bool {
    use bee_core::pattern::normalize_host;
    let host = normalize_host(host);
    scope
        .targets
        .iter()
        .chain(&scope.egress)
        .any(|e| normalize_host(&e.host) == host)
}

/// Whether a failed write leaves the control channel unusable. A frame refused for what it is —
/// too large, not serialisable — fails before any byte of it is written
/// ([`FrameWriter::write`]), so the stream is still in step; an I/O error can come mid-frame.
fn frame_error_ends_channel(e: &CodecError) -> bool {
    matches!(e, CodecError::Io(_))
}

/// The reader for a worker's frames. The worker is not trusted, so every size it declares is
/// bounded before anything is allocated: one segment by the largest body the policy stores (and a
/// head beside it), a frame by the six segments an exchange can have and by four such segments in
/// total — an exchange carries at most three bodies.
fn worker_reader<R: tokio::io::AsyncRead + Unpin>(
    stdout: R,
    max_body_bytes: u64,
) -> FrameReader<R> {
    let max_segment = max_body_bytes.saturating_add(1 << 20);
    FrameReader::new(stdout, max_segment)
        .with_frame_limits(MAX_WORKER_SEGMENTS, max_segment.saturating_mul(4))
}

struct PendingGuard {
    inner: Arc<Inner>,
    req_id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.inner.pending.lock() {
            pending.remove(&self.req_id);
        }
    }
}

struct FuzzWaiterGuard {
    inner: Arc<Inner>,
    run_id: String,
}

impl Drop for FuzzWaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut waiters) = self.inner.fuzz_waiters.lock() {
            waiters.remove(&self.run_id);
        }
    }
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG
/// (`getrandom(2)` on Linux, `/dev/urandom` on other Unix targets).
#[cfg(target_os = "linux")]
fn fill_random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        // SAFETY: `buf[offset..]` is a valid writable byte slice for the duration of the syscall.
        let rc =
            unsafe { libc::getrandom(buf[offset..].as_mut_ptr().cast(), buf.len() - offset, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "getrandom returned 0 bytes",
            ));
        }
        offset += rc as usize;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn fill_random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read as _;
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(buf)
}

/// 16 random bytes from the kernel CSPRNG, hex.
fn mint_token() -> Result<String, InterceptError> {
    let mut b = [0u8; 16];
    fill_random_bytes(&mut b).map_err(|e| {
        InterceptError::Unavailable(format!("CSPRNG failed minting a proxy credential: {e}"))
    })?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Run the passive checks over a stored exchange and record any leads (US8).
fn record_leads(store: &mut Store, rec: &ExchangeRecord, bytes: &ExchangeBytes, id: &str) {
    if bytes.resp_head.is_empty() {
        return;
    }
    let encoding = crate::store::content_encoding(&bytes.resp_head);
    let decoded = crate::slice::decode(&bytes.resp_body, &encoding, crate::passive::BODY_CAP)
        .map(|d| d.bytes)
        .unwrap_or_default();
    let path = crate::store::path_of(rec.target.as_deref().unwrap_or("/"));
    for lead in crate::passive::check(rec, bytes, &decoded) {
        let key = format!("{}|{}:{}|{}", lead.kind, rec.host, rec.port, path);
        let _ = store.record_lead(lead.kind, lead.summary, &key, id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{now_rfc3339, Origin, Outcome, SendPath, Timing, TlsInfo, MAX_JSON};
    use bee_core::compiler::{EnforcedBy, Role, ScopeEntry};
    use bee_core::policy::HttpLimits;

    fn entry(host: &str, port: u16, role: Role) -> ScopeEntry {
        ScopeEntry {
            host: host.into(),
            port,
            resolved: vec!["127.0.0.2".parse().unwrap()],
            role,
            enforced_by: vec![EnforcedBy::Proxy { host: host.into() }],
        }
    }

    fn scope() -> HttpScope {
        HttpScope {
            targets: vec![entry("app.test", 443, Role::Target)],
            egress: vec![entry("prov.test", 8443, Role::Egress)],
            inspect: vec![],
            insecure_upstream: vec![],
            methods: bee_core::policy::default_http_methods(),
            limits: HttpLimits::default(),
        }
    }

    /// An interceptor with no worker behind it: the store, the scope, and `resolver`.
    fn offline(root: &std::path::Path, resolver: HarnessResolver) -> Interceptor {
        let cfg = InterceptorConfig {
            session_id: "sess".into(),
            project_root: root.to_path_buf(),
            http_scope: scope(),
            enforcement: Enforcement::Advisory {
                reason: "test".into(),
            },
            resolver,
            admit: None,
            attribution: None,
            ca_bundle: None,
        };
        let store = Store::open(root, "sess", &cfg.http_scope.limits).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let spawn: SpawnFn = Box::new(|| Err(std::io::Error::other("no worker in this test")));
        Interceptor::assemble(cfg, 0, listener, spawn, store)
    }

    fn no_resolver() -> HarnessResolver {
        Arc::new(|host: &str| Err(format!("{host} must not be looked up")))
    }

    /// Stand `cat` in for the worker: it takes every frame written to it and hands it back, so a
    /// test can read what the worker was sent.
    async fn attach_echo(icpt: &Interceptor) -> FrameReader<tokio::process::ChildStdout> {
        let mut child = tokio::process::Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn cat");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut live = icpt.inner.live.lock().await;
        live.writer = Some(FrameWriter::new(stdin));
        live.child = Some(child);
        live.alive = true;
        FrameReader::new(stdout, 1 << 20)
    }

    #[tokio::test]
    async fn a_worker_frame_is_bounded_in_segment_count_and_total() {
        use tokio::io::AsyncWriteExt;
        let seg: &[u8] = b"x";

        // What an exchange can carry is accepted.
        let (a, b) = tokio::io::duplex(1 << 16);
        FrameWriter::new(a)
            .write(&FromWorker::Ack { req_id: 1 }, &[seg; MAX_WORKER_SEGMENTS])
            .await
            .unwrap();
        let (_, segs) = worker_reader(b, 8)
            .read::<FromWorker>()
            .await
            .unwrap()
            .expect("one frame");
        assert_eq!(segs.len(), MAX_WORKER_SEGMENTS);

        // One segment more is not.
        let (a, b) = tokio::io::duplex(1 << 16);
        FrameWriter::new(a)
            .write(
                &FromWorker::Ack { req_id: 1 },
                &[seg; MAX_WORKER_SEGMENTS + 1],
            )
            .await
            .unwrap();
        assert!(matches!(
            worker_reader(b, 8).read::<FromWorker>().await,
            Err(CodecError::TooManySegments { got: 7, max: 6 })
        ));

        // Nor are segments that each fit but together exceed the frame's total — refused on the
        // declaration alone, before a byte of them arrives (none is ever sent here).
        let each = 8 + (1u64 << 20);
        let json = serde_json::to_vec(&serde_json::json!({
            "msg": { "type": "ack", "req_id": 1 },
            "segments": [each, each, each, each, each],
        }))
        .unwrap();
        let (mut a, b) = tokio::io::duplex(1 << 16);
        a.write_all(&(json.len() as u32).to_be_bytes())
            .await
            .unwrap();
        a.write_all(&json).await.unwrap();
        assert!(matches!(
            worker_reader(b, 8).read::<FromWorker>().await,
            Err(CodecError::SegmentsTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn a_frame_too_large_to_send_fails_the_call_and_not_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let icpt = offline(dir.path(), no_resolver());
        let mut echoed = attach_echo(&icpt).await;

        let big = ToWorker::CredsRevoke {
            req_id: 1,
            token: "x".repeat(MAX_JSON + 1),
        };
        let err = icpt.write(&big, &[]).await.unwrap_err();
        assert!(
            matches!(&err, InterceptError::Worker { code, .. } if code == "invalid"),
            "{err}"
        );
        assert!(
            matches!(
                crate::ops::OpError::from(err),
                crate::ops::OpError::Invalid(_)
            ),
            "the caller's to fix, not a failure of the proxy"
        );
        // The worker is untouched and the channel still in step: the next frame arrives whole.
        assert!(icpt.available().await);
        let small = ToWorker::CredsRevoke {
            req_id: 2,
            token: "t".into(),
        };
        icpt.write(&small, &[]).await.unwrap();
        let (got, _) = echoed.read::<ToWorker>().await.unwrap().expect("one frame");
        assert_eq!(got, small);

        // An I/O error is different: the channel is gone, and the worker is stopped with it.
        {
            let mut live = icpt.inner.live.lock().await;
            live.child.as_mut().unwrap().kill().await.unwrap();
        }
        let err = icpt.write(&small, &[]).await.unwrap_err();
        assert!(matches!(err, InterceptError::Unavailable(_)), "{err}");
        assert!(!icpt.available().await);
    }

    #[tokio::test]
    async fn a_name_the_scope_does_not_declare_is_refused_before_any_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let resolver: HarnessResolver = {
            let asked = asked.clone();
            Arc::new(move |host: &str| {
                asked.lock().unwrap().push(host.to_string());
                Ok(vec!["127.0.0.2".parse().unwrap()])
            })
        };
        let icpt = offline(dir.path(), resolver);
        let mut echoed = attach_echo(&icpt).await;

        let resolve = |req_id, host: &str| FromWorker::Resolve {
            req_id,
            host: host.into(),
        };
        icpt.on_frame(resolve(1, "exfil.attacker.example"), Vec::new())
            .await;
        match echoed.read::<ToWorker>().await.unwrap().expect("an answer") {
            (
                ToWorker::Resolved {
                    req_id: 1,
                    addrs,
                    error: Some(e),
                    admitted: false,
                },
                _,
            ) => {
                assert!(addrs.is_empty());
                assert!(e.contains("exfil.attacker.example"), "{e}");
            }
            (other, _) => panic!("expected a refusal, got {other:?}"),
        }
        assert!(asked.lock().unwrap().is_empty(), "nothing was looked up");

        // A declared name — target or egress, compared as the worker compares them — is.
        icpt.on_frame(resolve(2, "PROV.test."), Vec::new()).await;
        match echoed.read::<ToWorker>().await.unwrap().expect("an answer") {
            (
                ToWorker::Resolved {
                    req_id: 2,
                    addrs,
                    error: None,
                    ..
                },
                _,
            ) => assert_eq!(addrs, vec!["127.0.0.2".parse::<IpAddr>().unwrap()]),
            (other, _) => panic!("expected an answer, got {other:?}"),
        }
        assert_eq!(*asked.lock().unwrap(), vec!["PROV.test.".to_string()]);
        assert_eq!(icpt.inner.lookups_waiting.load(Ordering::SeqCst), 0);

        // A name only a scope update in flight declares may be asked for: the worker applies the
        // update before this side records its ack.
        assert!(!icpt.declares("new.test"));
        let mut wider = scope();
        wider.targets.push(entry("new.test", 443, Role::Target));
        *icpt.inner.scope_pending.lock().unwrap() = Some(wider);
        assert!(icpt.declares("new.test"));
    }

    #[tokio::test]
    async fn a_refusal_is_recorded_under_this_session_whatever_the_worker_says() {
        let dir = tempfile::tempdir().unwrap();
        let icpt = offline(dir.path(), no_resolver());
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        {
            let seen = seen.clone();
            *icpt.inner.on_event.lock().unwrap() = Some(Box::new(move |ev: &ProxyEvent| {
                seen.lock().unwrap().push(ev.session_id.clone());
            }));
        }
        icpt.on_frame(
            FromWorker::ProxyEvent(ProxyEvent {
                ts: now_rfc3339(),
                session_id: "someone-else".into(),
                call_id: None,
                layer: "proxy".into(),
                kind: crate::control::ProxyEventKind::RefusedBadCredential,
                host: "app.test".into(),
                port: 443,
                detail: serde_json::Value::Null,
            }),
            Vec::new(),
        )
        .await;
        assert_eq!(*seen.lock().unwrap(), vec!["sess".to_string()]);
        let sessions: Vec<String> = icpt.with_store(|s| {
            let mut stmt = s.conn().prepare("SELECT session_id FROM refusals").unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        });
        assert_eq!(sessions, vec!["sess".to_string()]);
    }

    #[tokio::test]
    async fn a_shared_body_is_decoded_as_each_exchange_encoded_it() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let icpt = offline(dir.path(), no_resolver());
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"hello from the target").unwrap();
        let gz = gz.finish().unwrap();

        let rec = ExchangeRecord {
            req_id: None,
            call_id: None,
            turn: None,
            origin: Origin {
                kind: OriginKind::Tool,
                path: SendPath::Raw,
                parent: None,
                fuzz_run: None,
                rule_ids: vec![],
            },
            scheme: "http".into(),
            host: "app.test".into(),
            port: 443,
            method: Some("GET".into()),
            target: Some("/".into()),
            status: Some(200),
            tls: TlsInfo::None,
            timing: Timing {
                started: now_rfc3339(),
                ..Default::default()
            },
            req_bytes: 0,
            resp_bytes: gz.len() as u64,
            req_truncated: false,
            resp_truncated: false,
            has_original: false,
            outcome: Outcome::Completed,
            tags: vec![],
        };
        let store = |head: &[u8]| {
            let bytes = ExchangeBytes {
                req_head: b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n".to_vec(),
                resp_head: head.to_vec(),
                resp_body: gz.clone(),
                ..Default::default()
            };
            icpt.with_store(|s| s.insert_exchange(&rec, &bytes))
                .unwrap()
        };
        // The same bytes twice: first served as they are (a download), then as an encoding.
        let plain = store(b"HTTP/1.1 200 OK\r\n\r\n");
        let encoded = store(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n");

        let body = |id: &str| crate::ops::response_text(&icpt, id).unwrap().body;
        assert_eq!(body(&plain), gz, "no encoding named: the bytes as stored");
        assert_eq!(body(&encoded), b"hello from the target");
    }
}
