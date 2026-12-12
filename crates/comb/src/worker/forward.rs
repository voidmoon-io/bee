//! Plain-HTTP forwarding for traffic from other tools (019 T040, research R1).
//!
//! An absolute-form request (`GET http://host:port/path`) from a tool child is scope-checked — only a
//! **target** may be forwarded; an egress host is reachable as a CONNECT tunnel and nothing else —
//! resolved with the drift check, and sent upstream over a fresh hyper client connection (no pool)
//! that preserves header case. `Proxy-Authorization` and `Proxy-Connection` are stripped. The
//! response streams back to the client while its first `max_body_bytes` are teed into the exchange
//! record, which is emitted when the body ends (or the client gives up).
//!
//! Upstream waits are bounded by `[policy.http.limits]`: `connect_timeout_s` for the connect and
//! the TLS handshake, `response_timeout_s` for a request that makes no progress — its clock restarts
//! while the request body is still going out, so only the wait for the first response byte is
//! counted, never the upload. A `504` from that wait is recorded as a request that was sent: the
//! upstream may have acted on it. A response body that is streaming has no deadline at all.
//!
//! The recorded request head is reconstructed from hyper's parsed request, so it is faithful but not
//! byte-exact; byte-exact requests are the raw writer's job, for model-originated traffic.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::sync::watch;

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
        Caller { ctx, revoked },
        Upstream::Plain(addr),
        host,
        port,
        host_header,
        req,
    )
    .await
}

/// A request decrypted on an inspected CONNECT tunnel (US4): origin-form, already scope-checked
/// at CONNECT time; re-checked here because the tunnel outlives a scope change.
pub async fn handle_inspected(
    worker: Arc<Worker>,
    ctx: WireCtx,
    revoked: Revoked,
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
        Caller { ctx, revoked },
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
    upstream: Upstream,
    host: String,
    port: u16,
    host_header: String,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let Caller { ctx, mut revoked } = caller;
    let started = now_rfc3339();
    let t0 = Instant::now();
    let uri = req.uri().clone();
    let (mut parts, body) = req.into_parts();
    let mut body = match Limited::new(body, MAX_FORWARD_REQUEST).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "bee proxy: request body too large\n",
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
    let mut to_apply: Option<(Vec<String>, Vec<Edit>)> = None;
    match verdict {
        Verdict::Pass => {}
        Verdict::Modify { rule_ids, edits } => to_apply = Some((rule_ids, edits)),
        Verdict::Drop { rule_id } => {
            return dropped(
                &worker,
                &ctx,
                rec,
                req_head,
                body.to_vec(),
                &rule_id,
                t0,
                "drop",
            )
        }
        Verdict::Hold { rule_id, timeout } => {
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
            let decision = tokio::select! {
                d = tokio::time::timeout(timeout, rx) => Some(d),
                // The call this request belongs to has ended: it is refused, never forwarded —
                // not at the deadline, and not by a release that arrives later.
                _ = revoked.wait() => None,
            };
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
                    rec.timing.total_ms = Some(t0.elapsed().as_millis() as u64);
                    worker.emit(
                        FromWorker::Exchange(rec),
                        vec![req_head, body.to_vec(), Vec::new(), Vec::new()],
                    );
                    return bad_credential_response(&r);
                }
                Some(Ok(Ok(HoldDecision::Forward))) => {}
                Some(Ok(Ok(HoldDecision::Drop))) => {
                    return dropped(
                        &worker,
                        &ctx,
                        rec,
                        req_head,
                        body.to_vec(),
                        &rule_id,
                        t0,
                        "drop_held",
                    )
                }
                Some(Ok(Ok(HoldDecision::ForwardEdited(e)))) => to_apply = Some((Vec::new(), e)),
                // The deadline passed (or the decision channel went away): forward unchanged, and
                // say so — a held request is never left waiting (FR-022).
                _ => {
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
        // A rewritten request is checked again: a rule cannot move traffic out of scope.
        let mut whole = h.clone();
        whole.extend_from_slice(&b);
        // So is its method: a rule that rewrites `GET` into `DELETE` is refused like the model
        // sending `DELETE` itself.
        let scope = worker.scope();
        if let Err(r) = scope
            .check_host_header(
                &super::raw::request_authorities(&whole),
                &rec.host,
                rec.port,
            )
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
        original = Some((std::mem::replace(&mut req_head, h), body.to_vec()));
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

    let cap = worker.max_body() as usize;
    let req_body_rec = body[..body.len().min(cap)].to_vec();
    rec.req_truncated = body.len() > cap;

    let fail_with = |rec: &mut ExchangeRecord, status: StatusCode, reason: String| {
        rec.outcome = Outcome::Failed {
            reason: reason.clone(),
        };
        rec.timing.total_ms = Some(t0.elapsed().as_millis() as u64);
        worker.emit(
            FromWorker::Exchange(rec.clone()),
            vec![
                req_head.clone(),
                req_body_rec.clone(),
                Vec::new(),
                Vec::new(),
            ],
        );
        text(status, &format!("bee proxy: upstream {reason}\n"))
    };
    let fail =
        |rec: &mut ExchangeRecord, reason: String| fail_with(rec, StatusCode::BAD_GATEWAY, reason);

    let connect_timeout = worker.connect_timeout();
    let io: Box<dyn Io> = match &upstream {
        Upstream::Plain(addr) => {
            match tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr)).await
            {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    Box::new(s)
                }
                Ok(Err(e)) => return fail(&mut rec, format!("connect failed: {e}")),
                Err(_) => {
                    return fail_with(
                        &mut rec,
                        StatusCode::GATEWAY_TIMEOUT,
                        format!("connect timed out after {}s", connect_timeout.as_secs()),
                    )
                }
            }
        }
        Upstream::Tls {
            addr,
            sni,
            insecure,
        } => {
            let tcp =
                match tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => return fail(&mut rec, format!("connect failed: {e}")),
                    Err(_) => {
                        return fail_with(
                            &mut rec,
                            StatusCode::GATEWAY_TIMEOUT,
                            format!("connect timed out after {}s", connect_timeout.as_secs()),
                        )
                    }
                };
            let _ = tcp.set_nodelay(true);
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
                Ok(Ok(t)) => Box::new(t),
                // The client was offered HTTP/1.1 only; an upstream that will speak nothing else
                // is reported as such, never silently downgraded or passed through (research R18).
                Ok(Err(e))
                    if e.contains("NoApplicationProtocol")
                        || e.contains("no_application_protocol") =>
                {
                    return fail(
                        &mut rec,
                        "upstream_protocol_unsupported (HTTP/1.1 only)".into(),
                    )
                }
                Ok(Err(e)) => return fail(&mut rec, e),
                Err(_) => {
                    return fail_with(
                        &mut rec,
                        StatusCode::GATEWAY_TIMEOUT,
                        format!(
                            "TLS handshake timed out after {}s",
                            connect_timeout.as_secs()
                        ),
                    )
                }
            }
        }
    };
    rec.timing.connect_ms = Some(t0.elapsed().as_millis() as u64);
    let (mut sender, conn) = match tokio::time::timeout(
        UPSTREAM_HANDSHAKE_TIMEOUT,
        hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake::<_, UploadBody>(TokioIo::new(io)),
    )
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return fail(&mut rec, format!("handshake failed: {e}")),
        Err(_) => {
            return fail_with(
                &mut rec,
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
    let limit = worker.response_timeout();
    let total = body.len() as u64;
    let (progress_tx, progress) = watch::channel(0u64);
    let sending = sender.send_request(Request::from_parts(
        parts,
        UploadBody {
            data: body,
            sent: 0,
            progress: progress_tx,
        },
    ));
    let resp = match await_response(sending, progress, limit).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return fail(&mut rec, format!("request failed: {e}")),
        // From here the request is on its way or already there. The record and the 504 both say
        // so: a caller must not take this for a request that was never sent (it may not be safe
        // to repeat).
        Err(Stalled { uploaded }) => {
            let reason = if uploaded >= total {
                format!(
                    "response timed out: no response headers within {}s of the request being \
                     sent. The request was sent upstream and may have been processed",
                    limit.as_secs()
                )
            } else {
                format!(
                    "upload stalled: no progress for {}s after {uploaded} of {total} body bytes. \
                     Part of the request was sent upstream and may have been processed",
                    limit.as_secs()
                )
            };
            return fail_with(&mut rec, StatusCode::GATEWAY_TIMEOUT, reason);
        }
    };
    rec.timing.ttfb_ms = Some(t0.elapsed().as_millis() as u64);
    rec.status = Some(resp.status().as_u16());
    let resp_head = head_of_response(&resp);
    let (rparts, rbody) = resp.into_parts();
    let tee = TeeBody {
        inner: rbody,
        captured: Vec::new(),
        cap,
        total: 0,
        finished: false,
        draft: Some(Draft {
            worker,
            rec,
            req_head,
            req_body: req_body_rec,
            resp_head,
            t0,
            original,
            revoked,
        }),
    };
    Response::from_parts(rparts, tee.boxed())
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

/// The request made no progress for the whole limit, after `uploaded` body bytes.
#[derive(Debug, PartialEq, Eq)]
struct Stalled {
    uploaded: u64,
}

/// Wait for `sending` (the upstream's response headers), giving up when `limit` passes with
/// neither a response nor upload progress. Every piece of the body that goes out restarts the
/// clock, so a long upload is not counted; once the body is out, what is left is the time to the
/// first response byte.
async fn await_response<F, T>(
    sending: F,
    mut progress: watch::Receiver<u64>,
    limit: Duration,
) -> Result<T, Stalled>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(sending);
    loop {
        tokio::select! {
            r = &mut sending => return Ok(r),
            step = tokio::time::timeout(limit, progress.changed()) => match step {
                // Another piece went out: start the clock again.
                Ok(Ok(())) => {}
                // The body is gone — sent in full and dropped: only the response is left.
                Ok(Err(_)) => {
                    let uploaded = *progress.borrow();
                    return tokio::time::timeout(limit, &mut sending)
                        .await
                        .map_err(|_| Stalled { uploaded });
                }
                Err(_) => return Err(Stalled { uploaded: *progress.borrow() }),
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
    /// The credential the request came in on, to say why a response stopped short.
    revoked: Revoked,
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
        d.rec.timing.total_ms = Some(d.t0.elapsed().as_millis() as u64);
        d.rec.outcome = match failed {
            Some(reason) => Outcome::Failed { reason },
            None if d.rec.resp_truncated => Outcome::Truncated,
            None => Outcome::Completed,
        };
        let mut segs = vec![
            d.req_head,
            d.req_body,
            d.resp_head,
            std::mem::take(&mut self.captured),
        ];
        if let Some((h, b)) = d.original {
            segs.push(h);
            segs.push(b);
        }
        d.worker.emit(FromWorker::Exchange(d.rec), segs);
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
        } else if self.draft.as_ref().is_some_and(|d| d.revoked.is_revoked()) {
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
        let got = await_response(done_rx, rx, LIMIT).await;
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
        let got = await_response(std::future::pending::<()>(), rx, LIMIT).await;
        assert_eq!(got, Err(Stalled { uploaded: 400 }));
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
        let got = await_response(std::future::pending::<()>(), rx, LIMIT).await;
        assert_eq!(got, Err(Stalled { uploaded: 7 }));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_upload_times_out_with_what_was_sent() {
        let (tx, rx) = watch::channel(0u64);
        tx.send_replace(3);
        let _keep = tx;
        let got = await_response(std::future::pending::<()>(), rx, LIMIT).await;
        assert_eq!(got, Err(Stalled { uploaded: 3 }));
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
