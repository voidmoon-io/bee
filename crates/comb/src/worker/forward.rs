//! Plain-HTTP forwarding for traffic from other tools (019 T040, research R1).
//!
//! An absolute-form request (`GET http://host:port/path`) from a tool child is scope-checked — only a
//! **target** may be forwarded; an egress host is reachable as a CONNECT tunnel and nothing else —
//! resolved with the drift check, and sent upstream over a fresh hyper client connection (no pool)
//! that preserves header case. `Proxy-Authorization` and `Proxy-Connection` are stripped, and the
//! traffic marker (`X-Bee-Session`, [`super::marker`]) is set — again after an intercept rule
//! rewrites the request, so no rule removes it. The response streams back to the client while its first `max_body_bytes` are teed into the exchange
//! record, which is emitted when the body ends (or the client gives up).
//!
//! Upstream waits are bounded by `[policy.http.limits]`: `connect_timeout_s` for the connect and
//! the TLS handshake, `response_timeout_s` for a request that makes no progress — its clock restarts
//! while the request body is still going out, so only the wait for the first response byte is
//! counted, never an upload that keeps moving. An upload must still average
//! [`MIN_UPLOAD_BYTES_PER_S`]: the whole body has one `response_timeout_s` plus its size at that
//! rate, so an upstream (or, on the way in, a client) that takes one piece just inside the timeout
//! each time cannot hold a request open for hours. A `504` from either wait is recorded as a
//! request that was sent: the upstream may have acted on it. A response body that is streaming has
//! no deadline at all.
//!
//! Forwarded requests share the session's pacer with model-originated sends: each waits for a
//! token and a concurrency slot (`limits.rps`, `limits.concurrency`) after any hold, before the
//! upstream connect, and keeps its slot until the response headers arrive. The slot is not held
//! while a response body streams, so a long-poll or server-sent-events response cannot take a
//! slot for good. A held request takes no slot while it waits for its decision.
//!
//! A request is forwarded only while the credential it came in on is live. That is checked when
//! the headers arrive, and again — because the call can end in between — while the request body
//! is read, while the request is held, before the upstream is connected to, and last thing before
//! the request is handed to the upstream connection. A request whose credential went first is
//! answered `407` and recorded as refused; one cancelled after it was sent (its tunnel was closed
//! on revocation, or its client hung up) is recorded as sent with no response.
//!
//! The recorded request head is reconstructed from hyper's parsed request, so it is faithful but not
//! byte-exact; byte-exact requests are the raw writer's job, for model-originated traffic.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::sync::{oneshot, watch};

use super::listen::{bad_credential_response, refusal_response, text, ProxyBody};
use super::rules::{HoldDecision, Verdict};
use super::scope::Refusal;
use super::{Revoked, Worker};
use crate::control::ProxyEventKind;
use crate::control::{
    now_rfc3339, ExchangeRecord, FromWorker, Origin, OriginKind, Outcome, SendPath, Timing,
    TlsInfo, WireCtx,
};
use crate::diff::Edit;

/// Request bodies above this are refused rather than buffered without bound.
const MAX_FORWARD_REQUEST: usize = 64 * 1024 * 1024;
/// Bound for upstream HTTP/1.1 client handshake (local set-up: nothing is read from the upstream).
const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The request body goes to hyper in pieces of this size, so the progress of an upload is visible:
/// hyper asks for the next piece only once it has room to buffer it.
const UPLOAD_CHUNK: usize = 64 * 1024;
/// The slowest a request body may move, averaged over the whole body, in either direction: from
/// the client into the proxy, and from the proxy to the upstream. 16 KiB/s (128 kbit/s) is below
/// any link a test is run over, and bounds the largest body (`MAX_FORWARD_REQUEST`) at 68
/// minutes plus one `response_timeout_s` — where the per-piece progress timeout alone allowed 17
/// hours at the default.
pub const MIN_UPLOAD_BYTES_PER_S: u64 = 16 * 1024;

/// How long `len` body bytes may take in all: one `limit` of grace, plus their size at
/// [`MIN_UPLOAD_BYTES_PER_S`].
fn upload_budget(limit: Duration, len: u64) -> Duration {
    limit + Duration::from_secs(len / MIN_UPLOAD_BYTES_PER_S)
}

pub async fn handle(
    worker: Arc<Worker>,
    ctx: WireCtx,
    revoked: Revoked,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let uri = req.uri().clone();
    if uri.scheme_str() != Some("http") {
        return text(
            StatusCode::BAD_REQUEST,
            "bee proxy: only http:// is forwarded; use CONNECT for TLS\n",
        );
    }
    let Some(auth) = uri.authority() else {
        return text(StatusCode::BAD_REQUEST, "bee proxy: no authority\n");
    };
    let host = auth.host().trim_matches(['[', ']']).to_string();
    let port = auth.port_u16().unwrap_or(80);
    let scope = worker.scope();
    let hosts: Vec<String> = req
        .headers()
        .get_all(hyper::header::HOST)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect();
    if let Err(r) = scope
        .check_testable(&host, port)
        .and_then(|_| scope.check_host_header(&hosts, &host, port))
        .and_then(|_| scope.check_method(Some(req.method().as_str()), &host, port))
    {
        worker.refuse(&r, Some(&ctx.call_id));
        return refusal_response(&r);
    }
    let addr = match scope.resolve_checked(&host, port, worker.as_ref()).await {
        Ok(a) => a,
        Err(r) => {
            worker.refuse(&r, Some(&ctx.call_id));
            return refusal_response(&r);
        }
    };
    let host_header = auth.as_str().rsplit('@').next().unwrap_or("").to_string();
    relay(
        worker,
        Caller {
            ctx,
            revoked,
            // A plain-HTTP connection is not closed on revocation.
            cut: Arc::new(AtomicBool::new(false)),
        },
        Upstream::Plain(addr),
        host,
        port,
        host_header,
        req,
    )
    .await
}

/// A request decrypted on an inspected CONNECT tunnel (US4): origin-form, already scope-checked
/// at CONNECT time; re-checked here because the tunnel outlives a scope change. `cut` is set by
/// the tunnel when it closes the connection under this request because its credential was revoked.
#[allow(clippy::too_many_arguments)]
pub async fn handle_inspected(
    worker: Arc<Worker>,
    ctx: WireCtx,
    revoked: Revoked,
    cut: Arc<AtomicBool>,
    host: String,
    port: u16,
    sni: String,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let scope = worker.scope();
    let hosts: Vec<String> = req
        .headers()
        .get_all(hyper::header::HOST)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect();
    if let Err(r) = scope
        .check_testable(&host, port)
        .and_then(|_| scope.check_host_header(&hosts, &host, port))
        .and_then(|_| scope.check_method(Some(req.method().as_str()), &host, port))
    {
        worker.refuse(&r, Some(&ctx.call_id));
        return refusal_response(&r);
    }
    let addr = match scope.resolve_checked(&host, port, worker.as_ref()).await {
        Ok(a) => a,
        Err(r) => {
            worker.refuse(&r, Some(&ctx.call_id));
            return refusal_response(&r);
        }
    };
    let insecure = scope.is_insecure_upstream(&host);
    let host_header = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    relay(
        worker,
        Caller { ctx, revoked, cut },
        Upstream::Tls {
            addr,
            sni,
            insecure,
        },
        host,
        port,
        host_header,
        req,
    )
    .await
}

/// Who a forwarded request is for: the call its credential was issued to, and the signal of that
/// credential's revocation.
struct Caller {
    ctx: WireCtx,
    revoked: Revoked,
    /// Set when the connection the request came in on is closed because of that revocation.
    cut: Arc<AtomicBool>,
}

/// How reading a request body from the client ended, when it did not end with the body.
#[derive(Debug, PartialEq, Eq)]
enum BodyEnd {
    TooLarge,
    Revoked,
    /// No piece for a whole `limit`, or slower overall than [`MIN_UPLOAD_BYTES_PER_S`].
    Stalled,
    Failed(String),
}

/// Read the client's request body, at most [`MAX_FORWARD_REQUEST`] bytes.
///
/// The headers were authenticated; the body can arrive any time after, so this is where a call
/// that has ended must stop being served: revocation ends the read at once. A client that goes
/// quiet for `limit`, or trickles slower than [`MIN_UPLOAD_BYTES_PER_S`] overall, is cut off too,
/// rather than holding a connection and a task for as long as it likes.
async fn read_request_body<B>(
    body: B,
    revoked: &mut Revoked,
    limit: Duration,
) -> Result<Bytes, BodyEnd>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut body = Limited::new(body, MAX_FORWARD_REQUEST);
    let t0 = tokio::time::Instant::now();
    let mut got: Vec<u8> = Vec::new();
    loop {
        let by =
            (tokio::time::Instant::now() + limit).min(t0 + upload_budget(limit, got.len() as u64));
        let frame = tokio::select! {
            biased;
            _ = revoked.wait() => return Err(BodyEnd::Revoked),
            f = tokio::time::timeout_at(by, body.frame()) => f,
        };
        match frame {
            Err(_) => return Err(BodyEnd::Stalled),
            Ok(None) => return Ok(Bytes::from(got)),
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    got.extend_from_slice(&data);
                }
            }
            Ok(Some(Err(e))) if e.is::<http_body_util::LengthLimitError>() => {
                return Err(BodyEnd::TooLarge)
            }
            Ok(Some(Err(e))) => return Err(BodyEnd::Failed(e.to_string())),
        }
    }
}

/// How a hold ended, when its request may still go upstream.
#[derive(Debug, PartialEq)]
enum HoldEnd {
    Decided(HoldDecision),
    /// The deadline passed, or the decision channel went away.
    Expired,
}

/// Wait out a hold. `None`: the credential the request came in on was revoked, and the request
/// must be refused — whatever else happened. Revocation is looked at first, and again once a
/// decision is in, so a release or a deadline that lands together with the revocation can never
/// forward the request. (A decision to drop stands: it forwards nothing.)
async fn hold_end(
    decision: oneshot::Receiver<HoldDecision>,
    timeout: Duration,
    revoked: &mut Revoked,
) -> Option<HoldEnd> {
    let end = tokio::select! {
        biased;
        _ = revoked.wait() => return None,
        d = tokio::time::timeout(timeout, decision) => match d {
            Ok(Ok(d)) => HoldEnd::Decided(d),
            _ => HoldEnd::Expired,
        },
    };
    if revoked.is_revoked() && end != HoldEnd::Decided(HoldDecision::Drop) {
        return None;
    }
    Some(end)
}

enum Upstream {
    Plain(std::net::SocketAddr),
    Tls {
        addr: std::net::SocketAddr,
        sni: String,
        insecure: bool,
    },
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> Io for T {}

/// Forward `req` upstream over a fresh connection and stream the response back, teeing the record.
async fn relay(
    worker: Arc<Worker>,
    caller: Caller,
    mut upstream: Upstream,
    host: String,
    port: u16,
    host_header: String,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let Caller {
        ctx,
        mut revoked,
        cut,
    } = caller;
    let started = now_rfc3339();
    let t0 = Instant::now();
    let uri = req.uri().clone();
    let (mut parts, body) = req.into_parts();
    let limit = worker.response_timeout();
    let mut body = match read_request_body(body, &mut revoked, limit).await {
        Ok(b) => b,
        Err(BodyEnd::TooLarge) => {
            return text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "bee proxy: request body too large\n",
            )
        }
        // The call ended while its request was still arriving: nothing of it goes upstream.
        Err(BodyEnd::Revoked) => {
            let r = Refusal {
                kind: ProxyEventKind::RefusedBadCredential,
                host,
                port,
                detail: serde_json::json!({
                    "reason": "credential revoked while the request body was being received",
                }),
            };
            worker.refuse(&r, Some(&ctx.call_id));
            return bad_credential_response(&r);
        }
        Err(BodyEnd::Stalled) => {
            return text(
                StatusCode::REQUEST_TIMEOUT,
                &format!(
                    "bee proxy: the request body stalled (nothing for {}s, or slower than {} \
                     KiB/s overall); nothing was sent upstream\n",
                    limit.as_secs(),
                    MIN_UPLOAD_BYTES_PER_S / 1024
                ),
            )
        }
        Err(BodyEnd::Failed(e)) => {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("bee proxy: request body: {e}\n"),
            )
        }
    };

    // Origin-form upstream; strip what was meant for the proxy.
    let target = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    parts.uri = target.parse().unwrap_or_default();
    parts.headers.remove(hyper::header::PROXY_AUTHORIZATION);
    parts.headers.remove("proxy-connection");
    if !parts.headers.contains_key(hyper::header::HOST) {
        if let Ok(v) = host_header.parse() {
            parts.headers.insert(hyper::header::HOST, v);
        }
    }
    super::marker::mark_headers(&mut parts.headers, &worker.marker);
    let mut req_head = head_of_request(&parts);
    let method = parts.method.to_string();
    let (scheme, tls) = match &upstream {
        Upstream::Plain(_) => ("http", TlsInfo::None),
        Upstream::Tls { sni, insecure, .. } => (
            "https",
            TlsInfo::Inspected {
                sni: sni.clone(),
                upstream_verified: !insecure,
            },
        ),
    };

    let mut rec = ExchangeRecord {
        req_id: None,
        call_id: Some(ctx.call_id.clone()),
        turn: Some(ctx.turn),
        origin: Origin {
            kind: OriginKind::Forwarded,
            path: SendPath::Forwarded,
            parent: None,
            fuzz_run: None,
            rule_ids: vec![],
        },
        scheme: scheme.into(),
        host,
        port,
        method: Some(method),
        target: Some(target),
        status: None,
        tls,
        timing: Timing {
            started,
            ..Timing::default()
        },
        req_bytes: body.len() as u64,
        resp_bytes: 0,
        req_truncated: false,
        resp_truncated: false,
        has_original: false,
        outcome: Outcome::Completed,
        tags: vec![],
    };
    // Intercept rules (US7): modify, drop or hold the request before it goes upstream.
    let mut original: Option<(Vec<u8>, Vec<u8>)> = None;
    let path = crate::store::path_of(rec.target.as_deref().unwrap_or("/"));
    let verdict = worker.rules.evaluate(&super::rules::Seen {
        scheme: &rec.scheme,
        host: &rec.host,
        port: rec.port,
        method: rec.method.as_deref().unwrap_or(""),
        path: &path,
        target: rec.target.as_deref().unwrap_or("/"),
        head: &req_head,
        body: &body,
    });
    let cap = worker.max_body() as usize;
    let mut to_apply: Option<(Vec<String>, Vec<Edit>)> = None;
    let mut was_held = false;
    match verdict {
        Verdict::Pass => {}
        Verdict::Modify { rule_ids, edits } => to_apply = Some((rule_ids, edits)),
        Verdict::Drop { rule_id } => {
            rec.req_truncated = body.len() > cap;
            return dropped(
                &worker,
                &ctx,
                rec,
                req_head,
                body[..body.len().min(cap)].to_vec(),
                &rule_id,
                t0,
                "drop",
            );
        }
        Verdict::Hold { rule_id, timeout } => {
            was_held = true;
            let (hold_id, rx) = worker.rules.hold();
            let deadline = crate::control::format_ts(
                time::OffsetDateTime::now_utc() + time::Duration::seconds(timeout.as_secs() as i64),
            );
            worker.emit(
                FromWorker::Held {
                    hold_id: hold_id.clone(),
                    summary: format!(
                        "{} {}:{}{}",
                        rec.method.as_deref().unwrap_or(""),
                        rec.host,
                        rec.port,
                        path
                    ),
                    deadline,
                },
                Vec::new(),
            );
            worker.rule_event(
                ProxyEventKind::Held,
                &rec.host,
                rec.port,
                &ctx,
                serde_json::json!({ "rule_id": rule_id, "hold_id": hold_id }),
            );
            rec.origin.rule_ids.push(rule_id.clone());
            // Parked: if this future is dropped here (the client hung up, or its tunnel was closed),
            // the guard forgets the hold and tells the harness, so it is not listed as held forever.
            let mut parked = Parked {
                worker: worker.clone(),
                ctx: ctx.clone(),
                host: rec.host.clone(),
                port: rec.port,
                rule_id: rule_id.clone(),
                hold_id: hold_id.clone(),
                armed: true,
            };
            // If the call this request belongs to has ended it is refused, never forwarded — not
            // at the deadline, and not by a release, even one that arrives at the same moment.
            let decision = hold_end(rx, timeout, &mut revoked).await;
            parked.armed = false;
            drop(parked);
            match decision {
                None => {
                    worker.rules.expire(&hold_id);
                    worker.rule_event(
                        ProxyEventKind::RuleFired,
                        &rec.host,
                        rec.port,
                        &ctx,
                        serde_json::json!({
                            "rule_id": rule_id, "hold_id": hold_id, "action": "hold_revoked"
                        }),
                    );
                    let r = Refusal {
                        kind: ProxyEventKind::RefusedBadCredential,
                        host: rec.host.clone(),
                        port: rec.port,
                        detail: serde_json::json!({
                            "reason": "credential revoked while the request was held",
                            "hold_id": hold_id,
                        }),
                    };
                    worker.refuse(&r, Some(&ctx.call_id));
                    rec.outcome = Outcome::Refused { kind: r.kind };
                    rec.req_truncated = body.len() > cap;
                    rec.timing.total_ms = Some(t0.elapsed().as_millis() as u64);
                    worker.emit(
                        FromWorker::Exchange(rec),
                        vec![
                            req_head,
                            body[..body.len().min(cap)].to_vec(),
                            Vec::new(),
                            Vec::new(),
                        ],
                    );
                    return bad_credential_response(&r);
                }
                Some(HoldEnd::Decided(HoldDecision::Forward)) => {}
                Some(HoldEnd::Decided(HoldDecision::Drop)) => {
                    rec.req_truncated = body.len() > cap;
                    return dropped(
                        &worker,
                        &ctx,
                        rec,
                        req_head,
                        body[..body.len().min(cap)].to_vec(),
                        &rule_id,
                        t0,
                        "drop_held",
                    );
                }
                Some(HoldEnd::Decided(HoldDecision::ForwardEdited(e))) => {
                    to_apply = Some((Vec::new(), e))
                }
                // The deadline passed (or the decision channel went away): forward unchanged, and
                // say so — a held request is never left waiting (FR-022).
                Some(HoldEnd::Expired) => {
                    worker.rules.expire(&hold_id);
                    worker.rule_event(
                        ProxyEventKind::AutoForwarded,
                        &rec.host,
                        rec.port,
                        &ctx,
                        serde_json::json!({ "rule_id": rule_id, "hold_id": hold_id }),
                    );
                }
            }
        }
    }
    if let Some((rule_ids, edits)) = to_apply {
        let (h, b) = match crate::diff::apply_edits(&req_head, &body, &edits) {
            Ok(v) => v,
            Err(e) => {
                return text(
                    StatusCode::BAD_GATEWAY,
                    &format!("bee proxy: an intercept rule's edit failed: {e}\n"),
                )
            }
        };
        // A rule may have edited or removed the marker: set it again.
        let h = super::marker::mark_raw(&h, &worker.marker);
        // A rewritten request is checked again: a rule cannot move traffic out of scope.
        let mut whole = h.clone();
        whole.extend_from_slice(&b);
        // So is its method: a rule that rewrites `GET` into `DELETE` is refused like the model
        // sending `DELETE` itself.
        let scope = worker.scope();
        if let Err(r) = scope
            .check_testable(&rec.host, rec.port)
            .and_then(|_| {
                scope.check_host_header(
                    &super::raw::request_authorities(&whole),
                    &rec.host,
                    rec.port,
                )
            })
            .and_then(|_| {
                let (method, _) = super::raw::request_line(&whole);
                scope.check_method(method.as_deref(), &rec.host, rec.port)
            })
        {
            worker.refuse(&r, Some(&ctx.call_id));
            return refusal_response(&r);
        }
        if let Err(e) = parts_from_head(&h, &mut parts) {
            return text(
                StatusCode::BAD_GATEWAY,
                &format!("bee proxy: an intercept rule produced an invalid request: {e}\n"),
            );
        }
        rec.method = Some(parts.method.to_string());
        rec.target = Some(
            parts
                .uri
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| "/".into()),
        );
        original = Some((
            std::mem::replace(&mut req_head, h),
            body[..body.len().min(cap)].to_vec(),
        ));
        body = Bytes::from(b);
        rec.req_bytes = body.len() as u64;
        rec.has_original = true;
        if !rule_ids.is_empty() {
            worker.rule_event(
                ProxyEventKind::RuleFired,
                &rec.host,
                rec.port,
                &ctx,
                serde_json::json!({ "rule_ids": rule_ids, "action": "modify" }),
            );
        }
        rec.origin.rule_ids.extend(rule_ids);
    }

    // A held request may outlive a scope narrowing or lease expiry: re-verify scope, method,
    // Host/target authorities, and DNS resolution against the current scope before connecting.
    if was_held {
        let scope = worker.scope();
        let recheck = scope
            .check_testable(&rec.host, rec.port)
            .and_then(|_| {
                scope.check_host_header(
                    &super::raw::request_authorities(&req_head),
                    &rec.host,
                    rec.port,
                )
            })
            .and_then(|_| scope.check_method(rec.method.as_deref(), &rec.host, rec.port));
        let fresh_addr = match recheck {
            Ok(()) => {
                scope
                    .resolve_checked(&rec.host, rec.port, worker.as_ref())
                    .await
            }
            Err(r) => Err(r),
        };
        match fresh_addr {
            Ok(addr) => match &mut upstream {
                Upstream::Plain(a) => *a = addr,
                Upstream::Tls {
                    addr: a,
                    sni,
                    insecure,
                } => {
                    *a = addr;
                    *insecure = scope.is_insecure_upstream(&rec.host);
                    rec.tls = TlsInfo::Inspected {
                        sni: sni.clone(),
                        upstream_verified: !*insecure,
                    };
                }
            },
            Err(r) => {
                worker.refuse(&r, Some(&ctx.call_id));
                rec.outcome = Outcome::Refused { kind: r.kind };
                rec.req_truncated = body.len() > cap;
                rec.timing.total_ms = Some(t0.elapsed().as_millis() as u64);
                worker.emit(
                    FromWorker::Exchange(rec),
                    vec![
                        req_head,
                        body[..body.len().min(cap)].to_vec(),
                        Vec::new(),
                        Vec::new(),
                    ],
                );
                return refusal_response(&r);
            }
        }
    }

    let req_body_rec = body[..body.len().min(cap)].to_vec();
    rec.req_truncated = body.len() > cap;

    let connect_timeout = worker.connect_timeout();
    let mut draft = Draft {
        worker,
        rec,
        req_head,
        req_body: req_body_rec,
        resp_head: Vec::new(),
        t0,
        original,
        revoked: revoked.clone(),
        cut,
    };

    // The call may have ended since its headers were authenticated — while its body came in, or
    // while it was held. Nothing is opened upstream for a call that is over, and a connect that
    // is under way stops when the call does.
    // Paced like every other request to a target. The wait ends with the call, like the others.
    let pacer = draft.worker.clone();
    let slot = tokio::select! {
        biased;
        _ = revoked.wait() => return draft.refuse_revoked("while waiting for the session's pacing"),
        p = pacer.pacer.acquire() => p,
    };
    if revoked.is_revoked() {
        return draft.refuse_revoked("before the upstream was connected to");
    }
    let io = tokio::select! {
        biased;
        _ = revoked.wait() => return draft.refuse_revoked("while connecting upstream"),
        r = connect_upstream(&upstream, connect_timeout) => match r {
            Ok(io) => io,
            Err((status, reason)) => return draft.fail(status, reason),
        },
    };
    draft.rec.timing.connect_ms = Some(t0.elapsed().as_millis() as u64);
    let (mut sender, conn) = match tokio::time::timeout(
        UPSTREAM_HANDSHAKE_TIMEOUT,
        hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake::<_, UploadBody>(TokioIo::new(io)),
    )
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return draft.fail(StatusCode::BAD_GATEWAY, format!("handshake failed: {e}")),
        Err(_) => {
            return draft.fail(
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "handshake timed out after {}s",
                    UPSTREAM_HANDSHAKE_TIMEOUT.as_secs()
                ),
            )
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    // The last look: `send_request` hands the request to the connection, and from then on it
    // cannot be taken back.
    if revoked.is_revoked() {
        return draft.refuse_revoked("before the request was sent upstream");
    }
    let total = body.len() as u64;
    let budget = upload_budget(limit, total);
    let upload_by = tokio::time::Instant::now() + budget;
    let (progress_tx, progress) = watch::channel(0u64);
    let sending = sender.send_request(Request::from_parts(
        parts,
        UploadBody {
            data: body,
            sent: 0,
            progress: progress_tx,
        },
    ));
    // From here the request is on its way or already there. Whatever ends the wait — a response,
    // a timeout, or this future being dropped because the connection it serves was closed — the
    // record says so: a caller must not take it for a request that was never sent (it may not be
    // safe to repeat).
    let mut unanswered = Unanswered(Some(draft));
    let resp = match await_response(sending, progress, limit, upload_by).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return unanswered
                .take()
                .fail(StatusCode::BAD_GATEWAY, format!("request failed: {e}"))
        }
        Err(Stalled { uploaded, too_slow }) => {
            let reason = if uploaded >= total {
                format!(
                    "response timed out: no response headers within {}s of the request being \
                     sent. The request was sent upstream and may have been processed",
                    limit.as_secs()
                )
            } else if too_slow {
                format!(
                    "upload too slow: {uploaded} of {total} body bytes in {}s, under the proxy's \
                     minimum of {} KiB/s. Part of the request was sent upstream and may have \
                     been processed",
                    budget.as_secs(),
                    MIN_UPLOAD_BYTES_PER_S / 1024
                )
            } else {
                format!(
                    "upload stalled: no progress for {}s after {uploaded} of {total} body bytes. \
                     Part of the request was sent upstream and may have been processed",
                    limit.as_secs()
                )
            };
            return unanswered.take().fail(StatusCode::GATEWAY_TIMEOUT, reason);
        }
    };
    let mut draft = unanswered.take();
    // Response headers are in: free the slot, so a streaming body does not hold it.
    drop(slot);
    draft.rec.timing.ttfb_ms = Some(t0.elapsed().as_millis() as u64);
    draft.rec.status = Some(resp.status().as_u16());
    draft.resp_head = head_of_response(&resp);
    let (rparts, rbody) = resp.into_parts();
    let tee = TeeBody {
        inner: rbody,
        captured: Vec::new(),
        cap,
        total: 0,
        finished: false,
        draft: Some(draft),
    };
    Response::from_parts(rparts, tee.boxed())
}

/// Connect to the upstream — TCP, then TLS for an inspected host — within `connect_timeout` each.
/// `Err` is the status and reason the client is answered with.
async fn connect_upstream(
    upstream: &Upstream,
    connect_timeout: Duration,
) -> Result<Box<dyn Io>, (StatusCode, String)> {
    let (addr, tls) = match upstream {
        Upstream::Plain(addr) => (addr, None),
        Upstream::Tls {
            addr,
            sni,
            insecure,
        } => (addr, Some((sni, insecure))),
    };
    let tcp =
        match tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err((StatusCode::BAD_GATEWAY, format!("connect failed: {e}"))),
            Err(_) => {
                return Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    format!("connect timed out after {}s", connect_timeout.as_secs()),
                ))
            }
        };
    let _ = tcp.set_nodelay(true);
    let Some((sni, insecure)) = tls else {
        return Ok(Box::new(tcp));
    };
    match tokio::time::timeout(
        connect_timeout,
        super::raw::tls_connect(
            tcp,
            &super::raw::TlsUpstream {
                server_name: sni.clone(),
                insecure: *insecure,
            },
        ),
    )
    .await
    {
        Ok(Ok(t)) => Ok(Box::new(t)),
        // The client was offered HTTP/1.1 only; an upstream that will speak nothing else is
        // reported as such, never silently downgraded or passed through (research R18).
        Ok(Err(e))
            if e.contains("NoApplicationProtocol") || e.contains("no_application_protocol") =>
        {
            Err((
                StatusCode::BAD_GATEWAY,
                "upstream_protocol_unsupported (HTTP/1.1 only)".into(),
            ))
        }
        Ok(Err(e)) => Err((StatusCode::BAD_GATEWAY, e)),
        Err(_) => Err((
            StatusCode::GATEWAY_TIMEOUT,
            format!(
                "TLS handshake timed out after {}s",
                connect_timeout.as_secs()
            ),
        )),
    }
}

/// A request parked on a hold. Dropped while still armed — the request's future was cancelled
/// mid-hold — it forgets the hold in the worker and reports it, so the harness stops listing it.
struct Parked {
    worker: Arc<Worker>,
    ctx: WireCtx,
    host: String,
    port: u16,
    rule_id: String,
    hold_id: String,
    armed: bool,
}

impl Drop for Parked {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.worker.rules.expire(&self.hold_id);
        self.worker.rule_event(
            ProxyEventKind::RuleFired,
            &self.host,
            self.port,
            &self.ctx,
            serde_json::json!({
                "rule_id": self.rule_id, "hold_id": self.hold_id, "action": "hold_abandoned"
            }),
        );
    }
}

/// The request body on its way upstream, handed to hyper [`UPLOAD_CHUNK`] at a time. `progress`
/// carries the bytes handed over so far; hyper takes a piece only when it can buffer it, so the
/// count follows the upload to within hyper's write buffer.
struct UploadBody {
    data: Bytes,
    sent: u64,
    progress: watch::Sender<u64>,
}

impl Body for UploadBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.data.is_empty() {
            return Poll::Ready(None);
        }
        let n = self.data.len().min(UPLOAD_CHUNK);
        let chunk = self.data.split_to(n);
        self.sent += n as u64;
        self.progress.send_replace(self.sent);
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.data.len() as u64)
    }
}

/// The request was given up on after `uploaded` body bytes: it made no progress for the whole
/// limit, or (`too_slow`) its upload was still going at `upload_by`.
#[derive(Debug, PartialEq, Eq)]
struct Stalled {
    uploaded: u64,
    too_slow: bool,
}

/// Wait for `sending` (the upstream's response headers), giving up when `limit` passes with
/// neither a response nor upload progress. Every piece of the body that goes out restarts the
/// clock, so an upload that keeps moving is not counted; once the body is out, what is left is the
/// time to the first response byte.
///
/// The upload as a whole must be done by `upload_by` (see [`upload_budget`]): restarting the
/// clock for every piece would otherwise let an upstream that takes one piece just inside the
/// limit each time stretch a large body over hours.
async fn await_response<F, T>(
    sending: F,
    mut progress: watch::Receiver<u64>,
    limit: Duration,
    upload_by: tokio::time::Instant,
) -> Result<T, Stalled>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(sending);
    loop {
        let step_by = (tokio::time::Instant::now() + limit).min(upload_by);
        tokio::select! {
            r = &mut sending => return Ok(r),
            step = tokio::time::timeout_at(step_by, progress.changed()) => match step {
                // Another piece went out: start the clock again.
                Ok(Ok(())) => {}
                // The body is gone — sent in full and dropped: only the response is left.
                Ok(Err(_)) => {
                    let uploaded = *progress.borrow();
                    return tokio::time::timeout(limit, &mut sending)
                        .await
                        .map_err(|_| Stalled { uploaded, too_slow: false });
                }
                Err(_) => {
                    return Err(Stalled {
                        uploaded: *progress.borrow(),
                        too_slow: tokio::time::Instant::now() >= upload_by,
                    })
                }
            },
        }
    }
}

struct Draft {
    worker: Arc<Worker>,
    rec: ExchangeRecord,
    req_head: Vec<u8>,
    req_body: Vec<u8>,
    resp_head: Vec<u8>,
    t0: Instant,
    /// The request before an intercept rule rewrote it (US7).
    original: Option<(Vec<u8>, Vec<u8>)>,
    /// The credential the request came in on.
    revoked: Revoked,
    /// Set when the connection the request came in on was closed because that credential was
    /// revoked — which is what says why a request or a response stopped short. Revocation alone
    /// does not: a client can hang up on its own after its call has ended.
    cut: Arc<AtomicBool>,
}

impl Draft {
    /// Emit the record, ended as `outcome`, with `resp_body` as what was captured of the response.
    fn emit(mut self, outcome: Outcome, resp_body: Vec<u8>) {
        self.rec.outcome = outcome;
        self.rec.timing.total_ms = Some(self.t0.elapsed().as_millis() as u64);
        let mut segs = vec![self.req_head, self.req_body, self.resp_head, resp_body];
        if let Some((h, b)) = self.original {
            segs.push(h);
            segs.push(b);
        }
        self.worker.emit(FromWorker::Exchange(self.rec), segs);
    }

    /// The upstream could not be reached, or did not answer: record that, and say it.
    fn fail(self, status: StatusCode, reason: String) -> Response<ProxyBody> {
        let resp = text(status, &format!("bee proxy: upstream {reason}\n"));
        self.emit(Outcome::Failed { reason }, Vec::new());
        resp
    }

    /// The credential was revoked before the request was sent: nothing went upstream. `407`, a
    /// refusal event, and the request recorded as refused.
    fn refuse_revoked(self, when: &str) -> Response<ProxyBody> {
        let r = Refusal {
            kind: ProxyEventKind::RefusedBadCredential,
            host: self.rec.host.clone(),
            port: self.rec.port,
            detail: serde_json::json!({ "reason": format!("credential revoked {when}") }),
        };
        self.worker.refuse(&r, self.rec.call_id.as_deref());
        let resp = bad_credential_response(&r);
        self.emit(Outcome::Refused { kind: r.kind }, Vec::new());
        resp
    }

    /// Whether the connection this request came in on was closed on revocation.
    fn was_cut(&self) -> bool {
        self.revoked.is_revoked() && self.cut.load(Ordering::SeqCst)
    }
}

/// A request that has been sent upstream and has no response yet. Dropped still holding its draft
/// — the future waiting for the response headers was cancelled, because the inspected tunnel it
/// came in on was closed at the revocation grace, or because its client hung up — it writes the
/// record that would otherwise never be written: sent upstream, no response.
struct Unanswered(Option<Draft>);

impl Unanswered {
    /// The wait is over (a response, an error or a timeout): the caller records it.
    fn take(&mut self) -> Draft {
        self.0.take().expect("taken once, when the wait ends")
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        let Some(d) = self.0.take() else {
            return;
        };
        let why = if d.was_cut() {
            "its credential was revoked and its tunnel was closed"
        } else {
            "its client went away"
        };
        d.emit(
            Outcome::Failed {
                reason: format!(
                    "no response: {why} while the proxy was waiting for response headers. The \
                     request was sent upstream and may have been processed"
                ),
            },
            Vec::new(),
        );
    }
}

/// The upstream response body, passed through to the client frame by frame while the first `cap`
/// bytes are copied into the record. The record is emitted exactly once: when the body ends, or —
/// if the client stops reading first — when the body is dropped.
struct TeeBody {
    inner: Incoming,
    captured: Vec<u8>,
    cap: usize,
    total: u64,
    finished: bool,
    draft: Option<Draft>,
}

impl TeeBody {
    fn finish(&mut self, failed: Option<String>) {
        let Some(mut d) = self.draft.take() else {
            return;
        };
        d.rec.resp_bytes = self.total;
        d.rec.resp_truncated = self.total > self.cap as u64;
        let outcome = match failed {
            Some(reason) => Outcome::Failed { reason },
            None if d.rec.resp_truncated => Outcome::Truncated,
            None => Outcome::Completed,
        };
        d.emit(outcome, std::mem::take(&mut self.captured));
    }
}

impl Body for TeeBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.total += data.len() as u64;
                    let room = this.cap.saturating_sub(this.captured.len());
                    this.captured
                        .extend_from_slice(&data[..data.len().min(room)]);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.finished = true;
                this.finish(Some(format!("upstream body: {e}")));
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.finished = true;
                this.finish(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for TeeBody {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // A body that was already at its end (HEAD, 204, 304, Content-Length: 0) may be dropped by
        // hyper without ever being polled — that is a completed exchange, not an abandoned one.
        if self.inner.is_end_stream() {
            self.finish(None);
        } else if self.draft.as_ref().is_some_and(Draft::was_cut) {
            // Only when the proxy itself closed the connection: a client that stops reading
            // after its call has ended did that on its own, and is recorded as such below.
            self.finish(Some(
                "the response was cut short: its credential was revoked".into(),
            ));
        } else {
            self.finish(Some("client stopped reading the response".into()));
        }
    }
}

fn head_of_request(parts: &hyper::http::request::Parts) -> Vec<u8> {
    let mut s = format!("{} {} HTTP/1.1\r\n", parts.method, parts.uri);
    for (k, v) in &parts.headers {
        s.push_str(k.as_str());
        s.push_str(": ");
        s.push_str(&String::from_utf8_lossy(v.as_bytes()));
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

fn head_of_response<B>(resp: &Response<B>) -> Vec<u8> {
    let st = resp.status();
    let mut s = format!(
        "HTTP/1.1 {} {}\r\n",
        st.as_u16(),
        st.canonical_reason().unwrap_or("")
    );
    for (k, v) in resp.headers() {
        s.push_str(k.as_str());
        s.push_str(": ");
        s.push_str(&String::from_utf8_lossy(v.as_bytes()));
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

/// A request an intercept rule dropped: the client gets a 502 naming the rule, the drop is a
/// `rule_fired` event, and the exchange is recorded with no response.
#[allow(clippy::too_many_arguments)]
fn dropped(
    worker: &Worker,
    ctx: &WireCtx,
    mut rec: ExchangeRecord,
    req_head: Vec<u8>,
    req_body: Vec<u8>,
    rule_id: &str,
    t0: Instant,
    action: &str,
) -> Response<ProxyBody> {
    worker.rule_event(
        ProxyEventKind::RuleFired,
        &rec.host,
        rec.port,
        ctx,
        serde_json::json!({ "rule_id": rule_id, "action": action }),
    );
    if !rec.origin.rule_ids.iter().any(|r| r == rule_id) {
        rec.origin.rule_ids.push(rule_id.to_string());
    }
    rec.outcome = Outcome::Failed {
        reason: format!("dropped by intercept rule {rule_id}"),
    };
    rec.timing.total_ms = Some(t0.elapsed().as_millis() as u64);
    worker.emit(
        FromWorker::Exchange(rec),
        vec![req_head, req_body, Vec::new(), Vec::new()],
    );
    text(
        StatusCode::BAD_GATEWAY,
        &format!("bee proxy: request dropped by intercept rule {rule_id}\n"),
    )
}

/// Replace `parts`' method, target and headers with those of a raw request head.
fn parts_from_head(head: &[u8], parts: &mut hyper::http::request::Parts) -> Result<(), String> {
    let mut hs = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut hs);
    match req.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err("the rewritten request head does not parse".into()),
    }
    parts.method = hyper::Method::from_bytes(req.method.unwrap_or("GET").as_bytes())
        .map_err(|e| e.to_string())?;
    parts.uri = req
        .path
        .unwrap_or("/")
        .parse()
        .map_err(|e: hyper::http::uri::InvalidUri| e.to_string())?;
    parts.headers.clear();
    for h in req.headers.iter() {
        let name =
            hyper::header::HeaderName::from_bytes(h.name.as_bytes()).map_err(|e| e.to_string())?;
        let value = hyper::header::HeaderValue::from_bytes(h.value).map_err(|e| e.to_string())?;
        parts.headers.append(name, value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(10);

    /// An upload deadline no test here reaches.
    fn far() -> tokio::time::Instant {
        tokio::time::Instant::now() + LIMIT * 1000
    }

    /// The regression the review found: an upload longer than the limit must not time out as long
    /// as it keeps moving, and the limit then applies from the end of the upload.
    #[tokio::test(start_paused = true)]
    async fn an_upload_longer_than_the_limit_is_not_counted() {
        let (tx, rx) = watch::channel(0u64);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<&str>();
        tokio::spawn(async move {
            // Five limits' worth of upload, a piece every half limit.
            for i in 1..=10u64 {
                tokio::time::sleep(LIMIT / 2).await;
                tx.send_replace(i);
            }
            drop(tx);
            // Then the upstream thinks for most of one more limit.
            tokio::time::sleep(LIMIT * 9 / 10).await;
            let _ = done_tx.send("response");
        });
        let t0 = tokio::time::Instant::now();
        let got = await_response(done_rx, rx, LIMIT, far()).await;
        assert_eq!(got, Ok(Ok("response")));
        assert!(
            t0.elapsed() > LIMIT * 5,
            "the upload alone outlasted the limit"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_upstream_times_out_one_limit_after_the_upload() {
        let (tx, rx) = watch::channel(0u64);
        tokio::spawn(async move {
            for i in 1..=4u64 {
                tokio::time::sleep(LIMIT / 2).await;
                tx.send_replace(i * 100);
            }
            // The body is held, not dropped, and nothing more is sent.
            std::future::pending::<()>().await;
        });
        let t0 = tokio::time::Instant::now();
        let got = await_response(std::future::pending::<()>(), rx, LIMIT, far()).await;
        assert_eq!(
            got,
            Err(Stalled {
                uploaded: 400,
                too_slow: false
            })
        );
        assert_eq!(
            t0.elapsed(),
            LIMIT * 3,
            "two limits of upload, then one of silence"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_still_applies_once_the_body_is_dropped() {
        let (tx, rx) = watch::channel(0u64);
        tx.send_replace(7);
        drop(tx);
        let got = await_response(std::future::pending::<()>(), rx, LIMIT, far()).await;
        assert_eq!(
            got,
            Err(Stalled {
                uploaded: 7,
                too_slow: false
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_upload_times_out_with_what_was_sent() {
        let (tx, rx) = watch::channel(0u64);
        tx.send_replace(3);
        let _keep = tx;
        let got = await_response(std::future::pending::<()>(), rx, LIMIT, far()).await;
        assert_eq!(
            got,
            Err(Stalled {
                uploaded: 3,
                too_slow: false
            })
        );
    }

    /// Review of #170: an upstream that takes one piece just inside the limit, every time, used
    /// to keep a request open for as long as it had pieces left — 17 hours for the largest body
    /// at the default. The whole upload now has a deadline that scales with its size.
    #[tokio::test(start_paused = true)]
    async fn a_trickled_upload_is_cut_at_its_deadline() {
        let (tx, rx) = watch::channel(0u64);
        tokio::spawn(async move {
            // A piece every 9/10 of the limit, for ever: never stalled, never done.
            let mut sent = 0u64;
            loop {
                tokio::time::sleep(LIMIT * 9 / 10).await;
                sent += UPLOAD_CHUNK as u64;
                tx.send_replace(sent);
            }
        });
        let total = 8 * 1024 * 1024;
        let budget = upload_budget(LIMIT, total);
        assert_eq!(
            budget,
            LIMIT + Duration::from_secs(512),
            "8 MiB at 16 KiB/s"
        );
        let t0 = tokio::time::Instant::now();
        let got = await_response(std::future::pending::<()>(), rx, LIMIT, t0 + budget).await;
        let Err(Stalled { uploaded, too_slow }) = got else {
            panic!("the upload is given up on: {got:?}");
        };
        assert!(too_slow, "cut by the deadline, not by a stall");
        assert!(uploaded > 0 && uploaded < total, "{uploaded}");
        assert_eq!(t0.elapsed(), budget);
    }

    #[test]
    fn the_upload_budget_bounds_the_largest_body() {
        let limit = Duration::from_secs(60);
        assert_eq!(upload_budget(limit, 0), limit);
        let worst = upload_budget(limit, MAX_FORWARD_REQUEST as u64);
        assert_eq!(worst, limit + Duration::from_secs(4096));
        // Before: 1024 pieces × 60 s.
        assert!(worst < Duration::from_secs(1024 * 60) / 10);
    }

    /// Review of #170: a release (or the hold's deadline) arriving together with the revocation
    /// of the request's credential must not forward the request. The `select!` was unbiased and
    /// its forwarding arms did not look at the credential, so which won was a coin toss.
    #[tokio::test(start_paused = true)]
    async fn a_release_that_coincides_with_revocation_does_not_forward() {
        for _ in 0..200 {
            let (live, mut revoked) = super::super::revocation_for_test();
            let (tx, rx) = oneshot::channel();
            // Both happen before the held request is polled again.
            tx.send(HoldDecision::Forward).unwrap();
            drop(live);
            assert_eq!(hold_end(rx, LIMIT, &mut revoked).await, None);
        }
        for _ in 0..200 {
            let (live, mut revoked) = super::super::revocation_for_test();
            let (tx, rx) = oneshot::channel();
            tx.send(HoldDecision::ForwardEdited(Vec::new())).unwrap();
            drop(live);
            assert_eq!(hold_end(rx, LIMIT, &mut revoked).await, None);
        }
        // A deadline that has already passed when the revocation is seen.
        for _ in 0..200 {
            let (live, mut revoked) = super::super::revocation_for_test();
            let (_tx, rx) = oneshot::channel();
            drop(live);
            assert_eq!(hold_end(rx, Duration::ZERO, &mut revoked).await, None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hold_ends_as_decided_while_its_credential_lives() {
        let (_live, mut revoked) = super::super::revocation_for_test();
        let (tx, rx) = oneshot::channel();
        tx.send(HoldDecision::Forward).unwrap();
        assert_eq!(
            hold_end(rx, LIMIT, &mut revoked).await,
            Some(HoldEnd::Decided(HoldDecision::Forward))
        );
        let (_tx, rx) = oneshot::channel();
        assert_eq!(
            hold_end(rx, LIMIT, &mut revoked).await,
            Some(HoldEnd::Expired)
        );
        // A drop forwards nothing, so it stands even if the credential went at the same time.
        let (live, mut revoked) = super::super::revocation_for_test();
        let (tx, rx) = oneshot::channel();
        tx.send(HoldDecision::Drop).unwrap();
        assert_eq!(
            hold_end(rx, LIMIT, &mut revoked).await,
            Some(HoldEnd::Decided(HoldDecision::Drop))
        );
        drop(live);
    }

    /// A request body one piece at a time, as fast or as slowly as the test sends them.
    struct Pieces(tokio::sync::mpsc::UnboundedReceiver<Bytes>);

    impl Body for Pieces {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.0.poll_recv(cx).map(|p| p.map(|b| Ok(Frame::data(b))))
        }
    }

    /// Review of #170: the headers were authenticated, the body can come hours later. A call
    /// that ended in between must not have its request read to the end and forwarded.
    #[tokio::test(start_paused = true)]
    async fn a_body_still_arriving_when_its_credential_is_revoked_is_not_read_out() {
        let (live, mut revoked) = super::super::revocation_for_test();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tx.send(Bytes::from_static(b"part")).unwrap();
        let reading =
            tokio::spawn(async move { read_request_body(Pieces(rx), &mut revoked, LIMIT).await });
        tokio::task::yield_now().await;
        drop(live);
        // The rest of the body arrives with the revocation: revocation wins.
        tx.send(Bytes::from_static(b"rest")).unwrap();
        drop(tx);
        assert_eq!(reading.await.unwrap(), Err(BodyEnd::Revoked));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_body_is_read_whole_and_a_stalled_one_is_cut_off() {
        let (_live, mut revoked) = super::super::revocation_for_test();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tx.send(Bytes::from_static(b"one ")).unwrap();
        tx.send(Bytes::from_static(b"two")).unwrap();
        drop(tx);
        assert_eq!(
            read_request_body(Pieces(rx), &mut revoked, LIMIT).await,
            Ok(Bytes::from_static(b"one two"))
        );

        // Silence for a whole limit.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tx.send(Bytes::from_static(b"start")).unwrap();
        let t0 = tokio::time::Instant::now();
        assert_eq!(
            read_request_body(Pieces(rx), &mut revoked, LIMIT).await,
            Err(BodyEnd::Stalled)
        );
        assert_eq!(t0.elapsed(), LIMIT);
        drop(tx);

        // A byte just inside every limit: never silent, and far under the minimum rate.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(LIMIT * 9 / 10).await;
                if tx.send(Bytes::from_static(b"x")).is_err() {
                    break;
                }
            }
        });
        let t0 = tokio::time::Instant::now();
        assert_eq!(
            read_request_body(Pieces(rx), &mut revoked, LIMIT).await,
            Err(BodyEnd::Stalled)
        );
        assert!(t0.elapsed() <= LIMIT * 2, "{:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn the_body_goes_out_in_pieces_and_reports_each() {
        let len = UPLOAD_CHUNK * 2 + 5;
        let (tx, rx) = watch::channel(0u64);
        let mut body = UploadBody {
            data: Bytes::from(vec![b'x'; len]),
            sent: 0,
            progress: tx,
        };
        assert_eq!(body.size_hint().exact(), Some(len as u64));
        let mut seen = Vec::new();
        let mut total = 0;
        while let Some(frame) = body.frame().await {
            total += frame.unwrap().into_data().unwrap().len();
            seen.push(*rx.borrow());
        }
        assert_eq!(total, len);
        assert_eq!(
            seen,
            vec![UPLOAD_CHUNK as u64, 2 * UPLOAD_CHUNK as u64, len as u64]
        );
        assert!(body.is_end_stream());
    }
}
