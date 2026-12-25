//! The proxy worker: `bee proxy-worker`, running inside the proxy scope (019, contracts/proxy-control.md).
//!
//! One per session. The harness binds the listening socket and hands it over as **fd 3**; the
//! control channel is stdio. The worker:
//! - serves the session proxy on fd 3 ([`listen`]): per-call credentials, CONNECT tunnels with the
//!   SNI check ([`connect`]), plain-HTTP forwarding ([`forward`]);
//! - sends model-originated requests byte-exact through [`raw`] (apart from the traffic marker);
//! - marks every request to a target it can see into with `X-Bee-Session` ([`marker`]), and paces
//!   all traffic to a target — sends, fuzz variants, forwarded requests, opaque tunnel opens —
//!   through one session pacer ([`pace`]);
//! - checks host names, roles and DNS drift in user space ([`scope`]), on top of the kernel's
//!   address rules for its scope;
//! - reports every exchange, tunnel and refusal to the harness, which owns the store.
//!
//! It writes nothing to disk. Name resolution is asked of the harness: the proxy scope admits only
//! the compiled target addresses, and a DNS server is not one of them (research R2 addendum).

pub mod connect;
pub mod forward;
pub mod listen;
pub mod marker;
pub mod mitm;
pub mod pace;
pub mod raw;
pub mod rules;
pub mod scope;

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch};

use bee_core::policy::HttpLimits;

use crate::control::{
    now_rfc3339, ExchangeRecord, FrameReader, FrameWriter, FromWorker, Origin, OriginKind, Outcome,
    ProxyEvent, RawTarget, SendPath, Timing, TlsInfo, ToWorker, WireCtx, PROTOCOL_VERSION,
};
use scope::{HostResolver, Refusal, ScopeChecker};

/// Exit status when fd 3 is not a listening IPv4-loopback TCP socket (contract §Process).
pub const EXIT_BAD_FD: u8 = 2;

/// How long the worker waits for the harness to resolve a name.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Head room above `max_body_bytes` for a control segment: a request head travels beside its body.
const SEGMENT_HEADROOM: u64 = 1 << 20;

/// Longest string a record carries to the harness in a frame's JSON part: a request-target, a host,
/// a failure reason. The bytes themselves travel whole in the segments; this only keeps one long
/// request line from pushing the JSON past [`crate::control::MAX_JSON`], which would stop the
/// worker (it exits rather than serve traffic it cannot report).
const MAX_RECORD_STR: usize = 8 * 1024;
/// Longest method a record carries.
const MAX_RECORD_METHOD: usize = 64;
/// Most tags a record carries, and the longest of them.
const MAX_RECORD_TAGS: usize = 64;
const MAX_RECORD_TAG: usize = 256;

/// Client connections served at once. Each can hold an upstream socket as well, so this keeps the
/// worker's descriptors under the usual limit of 1024 instead of letting `accept` run into it.
const MAX_CONNECTIONS: usize = 256;
/// The wait after a failed `accept`, doubling up to the maximum while it keeps failing.
const ACCEPT_RETRY_MIN: Duration = Duration::from_millis(50);
const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(1);
/// How long `accept` may fail without one success before the worker exits, for the harness to
/// restart it or give up on it: a proxy that accepts nothing must not look alive.
const ACCEPT_GIVE_UP: Duration = Duration::from_secs(30);

type Outgoing = (FromWorker, Vec<Vec<u8>>);
/// A name lookup waiting for the harness's answer.
type ResolveWaiter = oneshot::Sender<Result<scope::Resolution, String>>;

/// A live credential: the call it was issued to, and the channel whose closing tells everything
/// still running under the token that it was revoked.
struct Cred {
    ctx: WireCtx,
    live: watch::Sender<()>,
}

/// Resolves when a credential is revoked. Held by whatever outlives the request that presented the
/// token — a passthrough tunnel, an inspected connection, a request parked on a hold — so revoking
/// the token ends it instead of leaving it to run on a credential that no longer exists.
#[derive(Clone)]
pub struct Revoked(watch::Receiver<()>);

impl Revoked {
    /// Wait until the credential is revoked (returns at once if it already was).
    pub async fn wait(&mut self) {
        // Nothing is ever sent: the only wake-up is the sender being dropped with the credential.
        while self.0.changed().await.is_ok() {}
    }

    pub fn is_revoked(&self) -> bool {
        self.0.has_changed().is_err()
    }
}

/// A credential's liveness and the [`Revoked`] that watches it: dropping the sender revokes.
#[cfg(test)]
pub(crate) fn revocation_for_test() -> (watch::Sender<()>, Revoked) {
    let (live, rx) = watch::channel(());
    (live, Revoked(rx))
}

/// State shared by every connection and control handler.
pub struct Worker {
    pub session_id: String,
    scope: RwLock<ScopeChecker>,
    /// token → the call it was issued to. Revoked tokens are removed.
    creds: Mutex<HashMap<String, Cred>>,
    out: mpsc::UnboundedSender<Outgoing>,
    resolves: Mutex<HashMap<u64, ResolveWaiter>>,
    next_req: AtomicU64,
    pub pacer: pace::Pacer,
    pub limits: HttpLimits,
    /// The `X-Bee-Session` value set on every request to a target ([`marker`]).
    pub marker: hyper::header::HeaderValue,
    /// The session CA, when `inspect` is non-empty (US4). Its key never leaves this process.
    ca: Option<mitm::SessionCa>,
    /// Fuzz runs in flight (US6).
    fuzz: Mutex<HashMap<String, Arc<FuzzRun>>>,
    /// Intercept rules and held requests (US7). Session-only: worker memory, nothing else.
    pub rules: rules::Rules,
}

impl Worker {
    fn new(
        session_id: String,
        scope: bee_core::compiler::HttpScope,
        out: mpsc::UnboundedSender<Outgoing>,
        ca: Option<mitm::SessionCa>,
        hold_seq: u32,
    ) -> Self {
        let limits = scope.limits;
        let marker = marker::value(&session_id);
        Worker {
            ca,
            fuzz: Mutex::new(HashMap::new()),
            rules: rules::Rules::with_hold_seq(hold_seq),
            session_id,
            scope: RwLock::new(ScopeChecker::new(scope)),
            creds: Mutex::new(HashMap::new()),
            out,
            resolves: Mutex::new(HashMap::new()),
            next_req: AtomicU64::new(1),
            pacer: pace::Pacer::new(limits.rps, limits.concurrency),
            limits,
            marker,
        }
    }

    /// A snapshot of the current scope (cheap: it is small, and a snapshot never changes mid-request).
    pub fn scope(&self) -> ScopeChecker {
        self.scope.read().expect("scope lock").clone()
    }

    /// The call a credential was issued to, if it is live.
    pub fn credential(&self, token: &str) -> Option<WireCtx> {
        self.live_credential(token).map(|(ctx, _)| ctx)
    }

    /// The call a live credential was issued to, and the signal of its revocation — taken together,
    /// so a token revoked in between is never handed a signal that can no longer fire.
    pub fn live_credential(&self, token: &str) -> Option<(WireCtx, Revoked)> {
        let creds = self.creds.lock().expect("creds lock");
        let c = creds.get(token)?;
        Some((c.ctx.clone(), Revoked(c.live.subscribe())))
    }

    /// Upstream connect (and TLS handshake) bound, from `[policy.http.limits]`.
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.limits.connect_timeout_s.max(1)))
    }

    /// How long a forwarded request may make no progress, from `[policy.http.limits]`.
    pub fn response_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.limits.response_timeout_s.max(1)))
    }

    pub fn emit(&self, mut frame: FromWorker, segments: Vec<Vec<u8>>) {
        clip_frame(&mut frame);
        // A closed channel means the control writer has stopped — the harness is gone, or a frame
        // could not be written — and `serve` is exiting the worker on it.
        let _ = self.out.send((frame, segments));
    }

    /// Record a refusal as a proxy-layer event (research R14).
    pub fn refuse(&self, r: &Refusal, call_id: Option<&str>) {
        self.emit(
            FromWorker::ProxyEvent(ProxyEvent {
                ts: now_rfc3339(),
                session_id: self.session_id.clone(),
                call_id: call_id.map(str::to_string),
                layer: "proxy".into(),
                kind: r.kind,
                host: r.host.clone(),
                port: r.port,
                detail: r.detail.clone(),
            }),
            Vec::new(),
        );
    }

    /// The session CA, if this session inspects anything.
    pub fn ca(&self) -> Option<&mitm::SessionCa> {
        self.ca.as_ref()
    }

    /// A rule or hold notice as a proxy event (research R14).
    pub fn rule_event(
        &self,
        kind: crate::control::ProxyEventKind,
        host: &str,
        port: u16,
        ctx: &WireCtx,
        detail: serde_json::Value,
    ) {
        self.emit(
            FromWorker::ProxyEvent(ProxyEvent {
                ts: now_rfc3339(),
                session_id: self.session_id.clone(),
                call_id: Some(ctx.call_id.clone()),
                layer: "proxy".into(),
                kind,
                host: host.to_string(),
                port,
                detail,
            }),
            Vec::new(),
        );
    }

    /// Largest stored body.
    pub fn max_body(&self) -> u64 {
        self.limits.max_body_bytes
    }
}

impl HostResolver for Worker {
    fn resolve(
        &self,
        host: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<scope::Resolution, String>> + Send + '_>,
    > {
        let host = host.to_string();
        Box::pin(async move {
            let req_id = self.next_req.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.resolves
                .lock()
                .expect("resolves lock")
                .insert(req_id, tx);
            self.emit(FromWorker::Resolve { req_id, host }, Vec::new());
            match tokio::time::timeout(RESOLVE_TIMEOUT, rx).await {
                Ok(Ok(r)) => r,
                _ => {
                    self.resolves.lock().expect("resolves lock").remove(&req_id);
                    Err("resolution timed out".into())
                }
            }
        })
    }
}

/// Cut `s` to at most `max` bytes, on a character boundary.
fn clip(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

/// [`clip`] every string inside `v`.
fn clip_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => clip(s, MAX_RECORD_STR),
        serde_json::Value::Array(a) => a.iter_mut().for_each(clip_value),
        serde_json::Value::Object(o) => o.values_mut().for_each(clip_value),
        _ => {}
    }
}

/// Bound the strings of a frame that a client, the model or a target chose — a request line, a
/// `Host` value, tags — so that its JSON part always fits the control channel. Ids the harness
/// matches on are left alone.
fn clip_frame(frame: &mut FromWorker) {
    match frame {
        FromWorker::Exchange(rec) => {
            clip(&mut rec.host, MAX_RECORD_STR);
            if let Some(m) = &mut rec.method {
                clip(m, MAX_RECORD_METHOD);
            }
            if let Some(t) = &mut rec.target {
                clip(t, MAX_RECORD_STR);
            }
            if let TlsInfo::Inspected { sni, .. } = &mut rec.tls {
                clip(sni, MAX_RECORD_STR);
            }
            if let Outcome::Failed { reason } = &mut rec.outcome {
                clip(reason, MAX_RECORD_STR);
            }
            rec.tags.truncate(MAX_RECORD_TAGS);
            for t in &mut rec.tags {
                clip(t, MAX_RECORD_TAG);
            }
        }
        FromWorker::Tunnel(t) => {
            clip(&mut t.host, MAX_RECORD_STR);
            if let Some(sni) = &mut t.sni {
                clip(sni, MAX_RECORD_STR);
            }
            clip(&mut t.outcome, MAX_RECORD_STR);
        }
        FromWorker::ProxyEvent(ev) => {
            clip(&mut ev.host, MAX_RECORD_STR);
            clip_value(&mut ev.detail);
        }
        FromWorker::Held { summary, .. } => clip(summary, MAX_RECORD_STR),
        FromWorker::Error { message, .. } => clip(message, MAX_RECORD_STR),
        FromWorker::Hello { .. }
        | FromWorker::Resolve { .. }
        | FromWorker::FuzzDone { .. }
        | FromWorker::Ack { .. } => {}
    }
}

/// `prctl(PR_SET_DUMPABLE, 0)`: no core dump of, and no same-uid `ptrace` or `/proc/<pid>/mem`
/// read into, the process that holds the session CA key. Whatever the spawner set before `exec`
/// does not count: `execve` resets the flag, so the worker sets it itself, first thing.
#[cfg(target_os = "linux")]
fn set_non_dumpable() {
    // SAFETY: PR_SET_DUMPABLE takes a single integer argument; remaining args are ignored.
    let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
}

#[cfg(not(target_os = "linux"))]
fn set_non_dumpable() {}

/// `bee proxy-worker --session <id>`.
pub fn run(session: &str) -> ExitCode {
    set_non_dumpable();
    let listener = match take_fd3() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("proxy worker: {e}");
            return ExitCode::from(EXIT_BAD_FD);
        }
    };
    // Explicit, rather than inferred from features: rustls panics on an ambiguous provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("proxy worker: runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let session = session.to_string();
    let result = rt.block_on(async move {
        let listener =
            tokio::net::TcpListener::from_std(listener).map_err(|e| format!("listener: {e}"))?;
        serve(listener, tokio::io::stdin(), tokio::io::stdout(), &session).await
    });
    // Not a plain drop: that waits for the thread blocked reading stdin, which returns only when
    // the harness writes or closes it. A worker that stops because it can no longer report must
    // exit now, so that the harness sees the channel end.
    rt.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("proxy worker: {e}");
            ExitCode::from(1)
        }
    }
}

/// The worker proper, over any listener and control streams — `run` uses fd 3 and stdio; tests may
/// drive it in-process.
pub async fn serve<R, W>(
    listener: tokio::net::TcpListener,
    ctl_in: R,
    ctl_out: W,
    session: &str,
) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = FrameReader::new(ctl_in, 1 << 20);
    let (scope, session_id, hold_seq) = match reader.read::<ToWorker>().await {
        Ok(Some((
            ToWorker::Init {
                http_scope,
                session_id,
                hold_seq,
            },
            _,
        ))) => (http_scope, session_id, hold_seq),
        Ok(Some(_)) => return Err("first control frame was not init".into()),
        Ok(None) => return Err("control channel closed before init".into()),
        Err(e) => return Err(e.to_string()),
    };
    if session_id != session {
        return Err(format!(
            "init names session {session_id:?}, but this worker was started for {session:?}"
        ));
    }
    reader.set_max_segment(scope.limits.max_body_bytes + SEGMENT_HEADROOM);

    let (tx, mut rx) = mpsc::unbounded_channel::<Outgoing>();
    let mut writer = FrameWriter::new(ctl_out);
    let mut writer_task = tokio::spawn(async move {
        while let Some((frame, segs)) = rx.recv().await {
            let refs: Vec<&[u8]> = segs.iter().map(Vec::as_slice).collect();
            writer
                .write(&frame, &refs)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok::<(), String>(())
    });

    // The CA exists only when something is to be inspected; `hello` carries its certificate and
    // nothing else (proxy-control invariant 1).
    let ca = if scope.inspect.is_empty() {
        None
    } else {
        Some(mitm::SessionCa::generate()?)
    };
    let ca_cert_pem = ca.as_ref().map(|c| c.cert_pem().to_string());
    let worker = Arc::new(Worker::new(session_id, scope, tx, ca, hold_seq));
    worker.emit(
        FromWorker::Hello {
            version: PROTOCOL_VERSION,
            ca_cert_pem,
        },
        Vec::new(),
    );

    let mut acceptor = tokio::spawn(accept_loop(worker.clone(), listener));

    // The control loop ends the worker in the ordinary way. The other two end it because it can no
    // longer do its job, and it must not go on half-working: a worker whose frames no longer reach
    // the harness would forward traffic that is never recorded, and one that accepts nothing
    // would still look available. Exiting lets the harness see the channel close and restart it.
    let mut writer_stopped = false;
    let result = tokio::select! {
        r = control_loop(&worker, &mut reader) => r,
        w = &mut writer_task => {
            writer_stopped = true;
            Err(match w {
                Ok(Err(e)) => format!("could not report to the harness ({e}); exiting"),
                Ok(Ok(())) => "the control writer stopped; exiting".into(),
                Err(e) => format!("the control writer failed ({e}); exiting"),
            })
        }
        a = &mut acceptor => Err(match a {
            Ok(why) => format!("{why}; exiting"),
            Err(e) => format!("the proxy listener failed ({e}); exiting"),
        }),
    };
    acceptor.abort();
    drop(worker);
    if !writer_stopped {
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    }
    result
}

/// Accept client connections, at most [`MAX_CONNECTIONS`] at a time, until `accept` has failed for
/// [`ACCEPT_GIVE_UP`] without a success; returns why. One failed `accept` — the process out of
/// descriptors for a moment, a connection reset while it queued — is retried after a short wait.
async fn accept_loop(worker: Arc<Worker>, listener: tokio::net::TcpListener) -> String {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let mut failing_since: Option<tokio::time::Instant> = None;
    let mut wait = ACCEPT_RETRY_MIN;
    loop {
        // Taken before the accept: at the limit, further clients wait in the listen backlog.
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return "the proxy's connection limiter closed".into();
        };
        match listener.accept().await {
            Ok((sock, _)) => {
                failing_since = None;
                wait = ACCEPT_RETRY_MIN;
                let _ = sock.set_nodelay(true);
                tokio::spawn(listen::serve_conn(worker.clone(), sock, slot));
            }
            Err(e) => {
                drop(slot);
                let since = match failing_since {
                    Some(t) => t,
                    None => {
                        // Once per run of failures; the harness shows the worker's stderr.
                        eprintln!("proxy worker: accept failed ({e}); retrying");
                        *failing_since.insert(tokio::time::Instant::now())
                    }
                };
                if since.elapsed() >= ACCEPT_GIVE_UP {
                    return format!(
                        "the proxy listener has accepted nothing for {}s ({e})",
                        ACCEPT_GIVE_UP.as_secs()
                    );
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(ACCEPT_RETRY_MAX);
            }
        }
    }
}

async fn control_loop<R: AsyncRead + Unpin>(
    worker: &Arc<Worker>,
    reader: &mut FrameReader<R>,
) -> Result<(), String> {
    loop {
        let (frame, segs) = match reader.read::<ToWorker>().await {
            Ok(Some(f)) => f,
            // The harness closed the channel: that is the shutdown signal of last resort.
            Ok(None) => return Ok(()),
            // A malformed frame closes the channel (fail closed).
            Err(e) => return Err(e.to_string()),
        };
        match frame {
            ToWorker::Init { .. } => return Err("duplicate init".into()),
            ToWorker::CredsIssue { req_id, token, ctx } => {
                // Replacing a token's entry drops the old sender, which ends whatever was still
                // running under the earlier issue of it.
                let (live, _) = watch::channel(());
                worker
                    .creds
                    .lock()
                    .expect("creds lock")
                    .insert(token, Cred { ctx, live });
                worker.emit(FromWorker::Ack { req_id }, Vec::new());
            }
            ToWorker::CredsRevoke { req_id, token } => {
                // Dropping the entry closes its `live` channel: tunnels, inspected connections and
                // held requests under this token end now, not when their peers hang up.
                worker.creds.lock().expect("creds lock").remove(&token);
                worker.emit(FromWorker::Ack { req_id }, Vec::new());
            }
            ToWorker::ScopeUpdate { req_id, http_scope } => {
                worker.scope.write().expect("scope lock").update(http_scope);
                worker.emit(FromWorker::Ack { req_id }, Vec::new());
            }
            ToWorker::Resolved {
                req_id,
                addrs,
                error,
                admitted,
            } => {
                if let Some(tx) = worker
                    .resolves
                    .lock()
                    .expect("resolves lock")
                    .remove(&req_id)
                {
                    let _ = tx.send(match error {
                        Some(e) => Err(e),
                        None => Ok(scope::Resolution { addrs, admitted }),
                    });
                }
            }
            ToWorker::Send {
                req_id,
                raw,
                timeout_ms,
                ctx,
                kind,
                parent,
                tags,
            } => {
                let bytes = segs.into_iter().next().unwrap_or_default();
                let w = worker.clone();
                tokio::spawn(async move {
                    send_one(
                        &w,
                        Some(req_id),
                        raw,
                        timeout_ms,
                        ctx,
                        kind,
                        parent,
                        None,
                        tags,
                        bytes,
                    )
                    .await;
                });
            }
            ToWorker::Shutdown => return Ok(()),
            ToWorker::FuzzStart {
                run_id,
                raw,
                timeout_ms,
                ctx,
                count: _,
                offset,
                last,
                rps,
                concurrency,
            } => {
                use std::sync::atomic::Ordering::SeqCst;
                let run = worker.fuzz_run(&run_id, rps, concurrency);
                run.outstanding.fetch_add(1, SeqCst);
                if last {
                    run.last_seen.store(true, SeqCst);
                }
                tokio::spawn(fuzz_batch(
                    worker.clone(),
                    run_id,
                    run,
                    raw,
                    timeout_ms,
                    ctx,
                    offset,
                    segs,
                ));
            }
            ToWorker::FuzzCancel { run_id } => {
                let run = worker.fuzz.lock().expect("fuzz lock").get(&run_id).cloned();
                if let Some(run) = run {
                    run.cancelled
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    worker.maybe_finish(&run_id, &run);
                }
            }
            ToWorker::RuleAdd { req_id, rule } => {
                let r = serde_json::from_value::<rules::RuleSpec>(rule)
                    .map_err(|e| e.to_string())
                    .and_then(|spec| worker.rules.add(spec));
                worker.emit(ack_or_error(req_id, r), Vec::new());
            }
            ToWorker::RuleRemove { req_id, rule_id } => {
                let r = if worker.rules.remove(&rule_id) {
                    Ok(())
                } else {
                    Err(format!("no rule {rule_id}"))
                };
                worker.emit(ack_or_error(req_id, r), Vec::new());
            }
            ToWorker::HoldRelease {
                req_id,
                hold_id,
                decision,
            } => {
                let r = serde_json::from_value::<rules::HoldDecision>(decision)
                    .map_err(|e| e.to_string())
                    .and_then(|d| worker.rules.release(&hold_id, d));
                worker.emit(ack_or_error(req_id, r), Vec::new());
            }
            #[cfg(feature = "vm-test")]
            ToWorker::DebugConnect { req_id, addr } => {
                worker.emit(debug_connect(req_id, &addr).await, Vec::new());
            }
            #[cfg(feature = "vm-test")]
            ToWorker::DebugRead { req_id, path } => {
                worker.emit(debug_read(req_id, &path), Vec::new());
            }
        }
    }
}

/// A model-originated request: set the traffic marker, re-check scope (proxy-control invariant 2 —
/// the harness may have checked too), pace, resolve with the drift check, then send byte-exact
/// apart from the one marker line ([`marker::mark_raw`]). The record holds the bytes as sent,
/// marker included. Shared by `send` and every fuzz variant. Returns how it ended, for a fuzz
/// run's counts.
#[allow(clippy::too_many_arguments)]
async fn send_one(
    worker: &Worker,
    req_id: Option<u64>,
    raw: RawTarget,
    timeout_ms: u64,
    ctx: WireCtx,
    kind: OriginKind,
    parent: Option<String>,
    fuzz_run: Option<String>,
    tags: Vec<String>,
    bytes: Vec<u8>,
) -> SendEnd {
    let bytes = marker::mark_raw(&bytes, &worker.marker);
    let (method, target) = raw::request_line(&bytes);
    let (req_head, req_body) = raw::split_head(&bytes);
    let mut rec = ExchangeRecord {
        req_id,
        call_id: Some(ctx.call_id.clone()),
        turn: Some(ctx.turn),
        origin: Origin {
            kind,
            path: SendPath::Raw,
            parent,
            fuzz_run,
            rule_ids: vec![],
        },
        scheme: raw.scheme.clone(),
        host: raw.host.clone(),
        port: raw.port,
        method,
        target,
        status: None,
        tls: TlsInfo::None,
        timing: Timing {
            started: now_rfc3339(),
            ..Timing::default()
        },
        req_bytes: req_body.len() as u64,
        resp_bytes: 0,
        req_truncated: false,
        resp_truncated: false,
        has_original: false,
        outcome: Outcome::Completed,
        tags,
    };
    let refused = |rec: &mut ExchangeRecord, r: Refusal| {
        worker.refuse(&r, Some(&ctx.call_id));
        rec.outcome = Outcome::Refused { kind: r.kind };
    };

    let scope = worker.scope();
    let checked = scope
        .check_testable(&raw.host, raw.port)
        .and_then(|_| {
            scope.check_host_header(&raw::request_authorities(&bytes), &raw.host, raw.port)
        })
        .and_then(|_| scope.check_method(rec.method.as_deref(), &raw.host, raw.port));
    let addr = match checked {
        Err(r) => {
            refused(&mut rec, r);
            None
        }
        Ok(()) => match raw::validate_single_request(&bytes) {
            Err(reason) => {
                rec.outcome = Outcome::Failed { reason };
                None
            }
            Ok(()) => match scope.resolve_checked(&raw.host, raw.port, worker).await {
                Err(r) => {
                    refused(&mut rec, r);
                    None
                }
                Ok(a) => Some(a),
            },
        },
    };
    let mut resp_head = Vec::new();
    let mut resp_body = Vec::new();
    if let Some(addr) = addr {
        let _permit = worker.pacer.acquire().await;
        let tls = (raw.scheme == "https").then(|| raw::TlsUpstream {
            server_name: raw.host.clone(),
            insecure: scope.is_insecure_upstream(&raw.host),
        });
        match raw::send_raw(
            addr,
            tls,
            &bytes,
            worker.max_body(),
            Duration::from_millis(timeout_ms.max(1)),
        )
        .await
        {
            Ok(r) => {
                rec.status = r.status;
                rec.timing.connect_ms = Some(r.connect_ms);
                rec.timing.ttfb_ms = r.ttfb_ms;
                rec.timing.total_ms = Some(r.total_ms);
                rec.resp_bytes = r.body_wire_len;
                rec.resp_truncated = r.truncated;
                if let Some(v) = r.upstream_verified {
                    rec.tls = TlsInfo::Client {
                        upstream_verified: v,
                    };
                }
                if r.truncated {
                    rec.outcome = Outcome::Truncated;
                }
                resp_head = r.head;
                resp_body = r.body;
            }
            Err(e) => rec.outcome = Outcome::Failed { reason: e },
        }
    }
    let cap = worker.max_body() as usize;
    let req_body_rec = req_body[..req_body.len().min(cap)].to_vec();
    rec.req_truncated = req_body.len() > cap;
    let end = match &rec.outcome {
        Outcome::Refused { .. } => SendEnd::Refused,
        Outcome::Failed { .. } => SendEnd::Failed,
        _ => SendEnd::Sent,
    };
    worker.emit(
        FromWorker::Exchange(rec),
        vec![req_head.to_vec(), req_body_rec, resp_head, resp_body],
    );
    end
}

/// How one send ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendEnd {
    Sent,
    Refused,
    Failed,
}

/// One fuzz run in the worker (US6): its own pacer — never looser than the policy's, which every
/// variant also passes through — its counts, and its batches in flight.
pub struct FuzzRun {
    pacer: pace::Pacer,
    sent: std::sync::atomic::AtomicU32,
    refused: std::sync::atomic::AtomicU32,
    failed: std::sync::atomic::AtomicU32,
    outstanding: std::sync::atomic::AtomicU32,
    last_seen: std::sync::atomic::AtomicBool,
    cancelled: std::sync::atomic::AtomicBool,
    done: std::sync::atomic::AtomicBool,
}

impl Worker {
    fn fuzz_run(&self, id: &str, rps: u32, concurrency: u32) -> Arc<FuzzRun> {
        self.fuzz
            .lock()
            .expect("fuzz lock")
            .entry(id.to_string())
            .or_insert_with(|| {
                Arc::new(FuzzRun {
                    pacer: pace::Pacer::new(
                        rps.clamp(1, self.limits.rps),
                        concurrency.clamp(1, self.limits.concurrency),
                    ),
                    sent: Default::default(),
                    refused: Default::default(),
                    failed: Default::default(),
                    outstanding: Default::default(),
                    last_seen: Default::default(),
                    cancelled: Default::default(),
                    done: Default::default(),
                })
            })
            .clone()
    }

    /// Emit `fuzz.done` once: when the last batch has arrived and no batch is still running.
    fn maybe_finish(&self, id: &str, run: &FuzzRun) {
        use std::sync::atomic::Ordering::SeqCst;
        let finished = run.outstanding.load(SeqCst) == 0
            && (run.last_seen.load(SeqCst) || run.cancelled.load(SeqCst));
        if finished && !run.done.swap(true, SeqCst) {
            self.fuzz.lock().expect("fuzz lock").remove(id);
            self.emit(
                FromWorker::FuzzDone {
                    run_id: id.to_string(),
                    sent: run.sent.load(SeqCst),
                    refused: run.refused.load(SeqCst),
                    failed: run.failed.load(SeqCst),
                    state: if run.cancelled.load(SeqCst) {
                        "cancelled".into()
                    } else {
                        "completed".into()
                    },
                },
                Vec::new(),
            );
        }
    }
}

/// One batch of a fuzz run: every variant through scope, the run's pacer and the session's, then the
/// raw writer. Variants run concurrently up to the run's concurrency.
#[allow(clippy::too_many_arguments)]
async fn fuzz_batch(
    worker: Arc<Worker>,
    run_id: String,
    run: Arc<FuzzRun>,
    raw: RawTarget,
    timeout_ms: u64,
    ctx: WireCtx,
    offset: u32,
    variants: Vec<Vec<u8>>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let mut tasks = tokio::task::JoinSet::new();
    for (i, bytes) in variants.into_iter().enumerate() {
        if run.cancelled.load(SeqCst) {
            break;
        }
        let permit = run.pacer.acquire().await;
        let (w, r, raw, ctx, id) = (
            worker.clone(),
            run.clone(),
            raw.clone(),
            ctx.clone(),
            run_id.clone(),
        );
        let idx = offset + i as u32;
        tasks.spawn(async move {
            let _permit = permit;
            let end = send_one(
                &w,
                None,
                raw,
                timeout_ms,
                ctx,
                OriginKind::Fuzz,
                None,
                Some(id),
                vec!["fuzz".into(), format!("v{idx}")],
                bytes,
            )
            .await;
            match end {
                SendEnd::Sent => r.sent.fetch_add(1, SeqCst),
                SendEnd::Refused => r.refused.fetch_add(1, SeqCst),
                SendEnd::Failed => r.failed.fetch_add(1, SeqCst),
            };
        });
    }
    while tasks.join_next().await.is_some() {}
    run.outstanding.fetch_sub(1, SeqCst);
    worker.maybe_finish(&run_id, &run);
}

/// Verify fd 3 is a listening IPv4-loopback TCP socket and take ownership of it.
fn take_fd3() -> Result<std::net::TcpListener, String> {
    use std::os::fd::FromRawFd;
    const FD: libc::c_int = 3;
    // SAFETY: `sockaddr_in` is a C POD struct where all-zero bytes are a valid representation.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `sa` is valid for `len` bytes and `getsockname` writes at most `len` bytes into it.
    let rc = unsafe { libc::getsockname(FD, (&mut sa as *mut libc::sockaddr_in).cast(), &mut len) };
    if rc != 0 {
        return Err(format!(
            "fd 3 is not a socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let (family, addr) = (sa.sin_family, u32::from_be(sa.sin_addr.s_addr));
    if family != libc::AF_INET as libc::sa_family_t {
        return Err("fd 3 is not an IPv4 socket".into());
    }
    if addr != u32::from(std::net::Ipv4Addr::LOCALHOST) {
        return Err("fd 3 is not bound to 127.0.0.1".into());
    }
    let mut listening: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `listening` is a valid c_int out-parameter of the given length.
    let rc = unsafe {
        libc::getsockopt(
            FD,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut listening as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 || listening == 0 {
        return Err("fd 3 is not a listening socket".into());
    }
    // SAFETY: fd 3 was verified above to be a listening TCP socket that this process owns — the
    // harness passed it for exactly this purpose and nothing else in the worker uses it.
    let l = unsafe { std::net::TcpListener::from_raw_fd(FD) };
    l.set_nonblocking(true).map_err(|e| format!("fd 3: {e}"))?;
    Ok(l)
}

#[cfg(feature = "vm-test")]
async fn debug_connect(req_id: u64, addr: &str) -> FromWorker {
    let errno = match addr.parse::<std::net::SocketAddr>() {
        Err(e) => return error_frame(req_id, "bad_addr", e.to_string()),
        Ok(a) => match tokio::net::TcpStream::connect(a).await {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        },
    };
    error_frame(req_id, "errno", errno.to_string())
}

#[cfg(feature = "vm-test")]
fn debug_read(req_id: u64, path: &str) -> FromWorker {
    let errno = match std::fs::File::open(path) {
        Ok(_) => 0,
        Err(e) => e.raw_os_error().unwrap_or(-1),
    };
    error_frame(req_id, "errno", errno.to_string())
}

#[cfg(feature = "vm-test")]
fn error_frame(req_id: u64, code: &str, message: String) -> FromWorker {
    FromWorker::Error {
        req_id: Some(req_id),
        code: code.into(),
        message,
    }
}

fn ack_or_error(req_id: u64, r: Result<(), String>) -> FromWorker {
    match r {
        Ok(()) => FromWorker::Ack { req_id },
        Err(message) => FromWorker::Error {
            req_id: Some(req_id),
            code: "invalid".into(),
            message,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::MAX_JSON;

    fn scope() -> bee_core::compiler::HttpScope {
        bee_core::compiler::HttpScope {
            targets: vec![],
            egress: vec![],
            inspect: vec![],
            insecure_upstream: vec![],
            methods: bee_core::policy::default_http_methods(),
            limits: HttpLimits::default(),
        }
    }

    /// A request line, a `Host` value or tags of any length must not make a record too large for
    /// the control channel: the worker stops when it cannot report.
    #[tokio::test]
    async fn a_record_is_clipped_to_fit_a_control_frame() {
        let long = "é\"\\".repeat(MAX_JSON / 2);
        let mut frame = FromWorker::Exchange(ExchangeRecord {
            req_id: Some(1),
            call_id: Some("c".into()),
            turn: Some(1),
            origin: Origin {
                kind: OriginKind::Tool,
                path: SendPath::Raw,
                parent: None,
                fuzz_run: None,
                rule_ids: vec![],
            },
            scheme: "http".into(),
            host: long.clone(),
            port: 80,
            method: Some(long.clone()),
            target: Some(long.clone()),
            status: None,
            tls: TlsInfo::None,
            timing: Timing::default(),
            req_bytes: 0,
            resp_bytes: 0,
            req_truncated: false,
            resp_truncated: false,
            has_original: false,
            outcome: Outcome::Failed {
                reason: long.clone(),
            },
            tags: vec!["t".repeat(4096); 1000],
        });
        let (a, _b) = tokio::io::duplex(4 * MAX_JSON);
        let mut w = FrameWriter::new(a);
        assert!(w.write(&frame, &[]).await.is_err(), "too large as it is");
        clip_frame(&mut frame);
        w.write(&frame, &[]).await.expect("fits once clipped");
        let FromWorker::Exchange(rec) = &frame else {
            unreachable!()
        };
        assert!(rec.target.as_deref().is_some_and(|t| long.starts_with(t)));
        assert_eq!(rec.tags.len(), MAX_RECORD_TAGS);

        let mut refusal = FromWorker::ProxyEvent(ProxyEvent {
            ts: now_rfc3339(),
            session_id: "s".into(),
            call_id: None,
            layer: "proxy".into(),
            kind: crate::control::ProxyEventKind::RefusedOutOfScope,
            host: long.clone(),
            port: 80,
            detail: serde_json::json!({ "method": long, "named": [long] }),
        });
        clip_frame(&mut refusal);
        w.write(&refusal, &[]).await.expect("fits once clipped");
    }

    /// A worker whose frames no longer reach the harness must stop, not go on forwarding traffic
    /// nobody records: `serve` returns, and `run` exits the process on that.
    #[tokio::test]
    async fn the_worker_stops_when_it_can_no_longer_report() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut to_worker, ctl_in) = tokio::io::duplex(1 << 16);
        let (ctl_out, from_worker) = tokio::io::duplex(1 << 16);
        FrameWriter::new(&mut to_worker)
            .write(
                &ToWorker::Init {
                    session_id: "s".into(),
                    http_scope: scope(),
                    hold_seq: 0,
                },
                &[],
            )
            .await
            .unwrap();
        // The reading end of the worker's channel is gone, so its `hello` cannot be written. The
        // harness's own end stays open: nothing but the failed write ends the worker.
        drop(from_worker);
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            serve(listener, ctl_in, ctl_out, "s"),
        )
        .await
        .expect("the worker stops");
        assert!(ended.is_err(), "{ended:?}");
        drop(to_worker);
    }
}
