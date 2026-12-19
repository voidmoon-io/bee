//! CONNECT (019 T039, research R7): the authority decides, then the ClientHello is checked.
//!
//! - Host not in `targets ∪ egress` → `403` and `refused_out_of_scope`, with **no** upstream connect.
//! - In scope → resolve with the drift check, answer `200`, take the upgraded stream, and buffer the
//!   client's ClientHello (≤ 16 KiB). Its SNI must equal the CONNECT host (`refused_sni_mismatch`
//!   otherwise, connection closed); a ClientHello without SNI passes only for an IP-literal
//!   authority. Only then is the upstream connected, the buffered bytes written, and the two sides
//!   spliced. A `tunnel` record with byte counts follows on close (FR-024).
//!
//! A tunnel lives only as long as the credential that opened it: when the token is revoked the
//! splice (or the inspected connection) is dropped, so a call that has ended cannot keep moving
//! bytes through a tunnel it left open. That holds while the tunnel is being set up too — the
//! ClientHello read, the upstream connect, the first write upstream, the client's TLS handshake on
//! an inspected tunnel — each of which is also bounded, so a client that stalls any of them holds
//! a task and a socket for seconds, not for ever.
//!
//! The opening of an opaque tunnel to a target takes a token from the session's pacer before the
//! upstream connect; what then flows inside it is encrypted end to end, so it is neither paced
//! per request nor marked (`X-Bee-Session`). Put a target in `inspect` for both. Egress tunnels
//! are not paced.
//!
//! Hosts in `inspect` are decrypted instead (US4, [`super::mitm`]) — until that lands they tunnel
//! like any other in-scope host, which only ever shows *less*.

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::listen::{empty, refusal_response, text, ProxyBody};
use super::scope::{split_authority, Refusal};
use super::{Revoked, Worker};
use crate::control::{now_rfc3339, FromWorker, ProxyEventKind, TunnelRecord, WireCtx};
use bee_core::compiler::Role;

/// Largest ClientHello the worker buffers before deciding.
const MAX_CLIENT_HELLO: usize = 16 * 1024;

/// How long a client may take to send its ClientHello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a client may take to finish its TLS handshake with the proxy on an inspected tunnel,
/// from the ClientHello on.
const CLIENT_TLS_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a request in flight on an inspected tunnel has to finish once the tunnel's credential
/// is revoked, before the connection is dropped under it.
const REVOKED_GRACE: Duration = Duration::from_secs(1);

pub async fn handle(
    worker: Arc<Worker>,
    ctx: WireCtx,
    mut revoked: Revoked,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let Some((host, port)) = req
        .uri()
        .authority()
        .and_then(|a| split_authority(a.as_str().rsplit('@').next().unwrap_or("")))
    else {
        return text(
            StatusCode::BAD_REQUEST,
            "bee proxy: CONNECT needs host:port\n",
        );
    };
    let scope = worker.scope();
    let role = match scope.check_target(&host, port) {
        Ok(role) => role,
        Err(r) => {
            worker.refuse(&r, Some(&ctx.call_id));
            return refusal_response(&r);
        }
    };
    let addr = match scope.resolve_checked(&host, port, worker.as_ref()).await {
        Ok(a) => a,
        Err(r) => {
            worker.refuse(&r, Some(&ctx.call_id));
            return refusal_response(&r);
        }
    };

    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let mut client = TokioIo::new(upgraded);
        let started = now_rfc3339();

        // Buffer the ClientHello and read its SNI before anything goes upstream.
        // A tunnel whose first bytes are not a TLS ClientHello carries nothing the SNI check can
        // vouch for, so it is refused the same way a mismatch is.
        let hello = tokio::select! {
            biased;
            _ = revoked.wait() => None,
            h = tokio::time::timeout(HELLO_TIMEOUT, read_client_hello(&mut client)) => Some(h),
        };
        let (hello, sni) = match hello {
            // The call ended before its tunnel carried anything.
            None => {
                let r = revoked_refusal(&host, port, "tunnel refused before its ClientHello");
                worker.refuse(&r, Some(&ctx.call_id));
                return;
            }
            Some(Ok(Ok(v))) => v,
            Some(Ok(Err(why))) => return refuse_hello(&worker, &ctx, &host, port, &why),
            Some(Err(_)) => {
                return refuse_hello(
                    &worker,
                    &ctx,
                    &host,
                    port,
                    "timed out waiting for a ClientHello",
                )
            }
        };
        if let Err(r) = scope.check_sni(&host, port, sni.as_deref()) {
            worker.refuse(&r, Some(&ctx.call_id));
            let _ = client.shutdown().await;
            return;
        }

        // Hosts in `inspect` are decrypted (US4): finish the client's handshake against a leaf from
        // the session CA — replaying the ClientHello already read — and serve HTTP/1.1 inside it,
        // forwarding each request upstream over a TLS connection of the worker's own.
        if scope.is_inspected(&host, port) {
            let Some(ca) = worker.ca() else {
                // `inspect` named a host but no CA exists: refuse rather than quietly tunnel.
                return refuse_hello(&worker, &ctx, &host, port, "no session CA");
            };
            let name = sni.clone().unwrap_or_else(|| host.clone());
            let Ok(cfg) = ca.server_config(&name) else {
                return refuse_hello(&worker, &ctx, &host, port, "could not mint a leaf");
            };
            let io = Prefixed {
                prefix: hello,
                pos: 0,
                inner: client,
            };
            // The client's handshake is the client's to stall: it is bounded, and it ends with
            // the credential like everything else on the tunnel.
            let accepted = tokio::select! {
                biased;
                _ = revoked.wait() => None,
                a = tokio::time::timeout(
                    CLIENT_TLS_TIMEOUT,
                    tokio_rustls::TlsAcceptor::from(cfg).accept(io),
                ) => Some(a),
            };
            let tls = match accepted {
                None => {
                    let r = revoked_refusal(
                        &host,
                        port,
                        "inspected tunnel closed during its TLS handshake",
                    );
                    worker.refuse(&r, Some(&ctx.call_id));
                    return;
                }
                Some(Ok(Ok(tls))) => tls,
                // The handshake failed: the client saw why.
                Some(Ok(Err(_))) => return,
                Some(Err(_)) => {
                    return refuse_hello(
                        &worker,
                        &ctx,
                        &host,
                        port,
                        "timed out waiting for the client's TLS handshake",
                    )
                }
            };
            let (w, c, rv) = (worker.clone(), ctx.clone(), revoked.clone());
            let conn_host = host.clone();
            // Requests being forwarded on this connection right now, up to the end of their
            // response bodies.
            let busy = Arc::new(AtomicU64::new(0));
            let in_flight = busy.clone();
            // Set when this connection is dropped under a request because of revocation, so the
            // request's record can say that is what ended it.
            let cut = Arc::new(AtomicBool::new(false));
            let cut_flag = cut.clone();
            let svc = hyper::service::service_fn(move |req| {
                let (w, c, rv, h, n) =
                    (w.clone(), c.clone(), rv.clone(), host.clone(), name.clone());
                let in_flight = in_flight.clone();
                let cut = cut_flag.clone();
                async move {
                    // Re-verify credential liveness on every request inside an inspected HTTPS
                    // keep-alive tunnel so a revoked per-call credential cannot be reused over an
                    // already-established TLS connection.
                    if rv.is_revoked() {
                        let r = revoked_refusal(&h, port, "request on an inspected tunnel");
                        w.refuse(&r, Some(&c.call_id));
                        let mut resp = super::listen::bad_credential_response(&r);
                        resp.headers_mut().insert(
                            hyper::header::CONNECTION,
                            hyper::header::HeaderValue::from_static("close"),
                        );
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    let guard = InFlight::enter(&in_flight);
                    let resp =
                        super::forward::handle_inspected(w, c, rv, cut, h, port, n, req).await;
                    Ok::<_, std::convert::Infallible>(resp.map(|inner| {
                        http_body_util::BodyExt::boxed(WhileInFlight {
                            inner,
                            _guard: guard,
                        })
                    }))
                }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .serve_connection(TokioIo::new(tls), svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => return,
                _ = revoked.wait() => {}
            }
            // Revoked. An idle connection is left to its client: the next request on it is
            // answered `407` above and closes it. One with a request in flight gets a moment to
            // answer — a request parked on a hold is refused at once — and is then dropped with
            // whatever it is still doing, so a response that is streaming stops.
            let deadline = tokio::time::Instant::now() + REVOKED_GRACE;
            loop {
                if busy.load(Ordering::SeqCst) == 0 {
                    let _ = (&mut conn).await;
                    return;
                }
                if tokio::time::Instant::now() >= deadline {
                    let r = revoked_refusal(&conn_host, port, "inspected tunnel closed");
                    worker.refuse(&r, Some(&ctx.call_id));
                    // Returning drops the connection, and with it every request still in flight:
                    // each records how far it got (sent with no response, or a response cut short).
                    cut.store(true, Ordering::SeqCst);
                    return;
                }
                tokio::select! {
                    _ = &mut conn => return,
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        }

        if revoked.is_revoked() {
            let r = revoked_refusal(&host, port, "tunnel refused before connecting");
            worker.refuse(&r, Some(&ctx.call_id));
            return;
        }

        let outcome;
        let (mut up_n, mut down_n) = (0u64, 0u64);
        // The call that opened this tunnel has ended: stop — whether that is while connecting,
        // before the buffered ClientHello has gone upstream, or with the tunnel open.
        let ended = |what: &str| {
            let r = revoked_refusal(&host, port, what);
            worker.refuse(&r, Some(&ctx.call_id));
            "credential_revoked".to_string()
        };
        // An opaque tunnel to a target carries requests the proxy cannot see, pace or mark; its
        // open is paced, so a tool that opens a connection per request is held to `limits.rps`.
        // Egress is not test traffic and is not paced.
        let paced = match role {
            Role::Target => tokio::select! {
                biased;
                _ = revoked.wait() => false,
                _ = worker.pacer.token() => true,
            },
            Role::Egress => true,
        };
        let connect_timeout = worker.connect_timeout();
        let connected = if paced {
            tokio::select! {
                biased;
                _ = revoked.wait() => None,
                c = tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr)) => {
                    Some(c)
                }
            }
        } else {
            None
        };
        match connected {
            None => outcome = ended("tunnel refused while connecting"),
            Some(Err(_)) => outcome = "connect_timed_out".to_string(),
            Some(Ok(Err(e))) => outcome = format!("connect_failed: {e}"),
            Some(Ok(Ok(mut upstream))) => {
                let _ = upstream.set_nodelay(true);
                // Nothing has gone upstream yet. The first write is the client's ClientHello: it
                // is not made for a call that is over, and it is bounded like the connect.
                let wrote = if revoked.is_revoked() {
                    None
                } else {
                    tokio::select! {
                        biased;
                        _ = revoked.wait() => None,
                        w = tokio::time::timeout(connect_timeout, upstream.write_all(&hello)) => {
                            Some(w)
                        }
                    }
                };
                match wrote {
                    None => outcome = ended("tunnel closed before anything was sent upstream"),
                    Some(Err(_)) => outcome = "upstream_write_timed_out".to_string(),
                    Some(Ok(Err(_))) => outcome = "upstream_write_failed".to_string(),
                    Some(Ok(Ok(()))) => {
                        // Counted on the read side, so the tunnel record still has its byte
                        // counts when revocation cuts the splice short.
                        let (up, down) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
                        let mut c = Counted {
                            inner: &mut client,
                            read: up.clone(),
                        };
                        let mut u = Counted {
                            inner: &mut upstream,
                            read: down.clone(),
                        };
                        tokio::select! {
                            r = tokio::io::copy_bidirectional(&mut c, &mut u) => {
                                outcome = match r {
                                    Ok(_) => "closed".into(),
                                    Err(e) => format!("error: {e}"),
                                };
                            }
                            _ = revoked.wait() => outcome = ended("tunnel closed"),
                        }
                        up_n = up.load(Ordering::Relaxed);
                        down_n = down.load(Ordering::Relaxed);
                    }
                }
            }
        }
        worker.emit(
            FromWorker::Tunnel(TunnelRecord {
                call_id: Some(ctx.call_id.clone()),
                host: host.clone(),
                port,
                sni,
                started,
                ended: now_rfc3339(),
                bytes_up: up_n + hello.len() as u64,
                bytes_down: down_n,
                outcome,
            }),
            Vec::new(),
        );
    });
    let mut resp = Response::new(empty());
    *resp.status_mut() = StatusCode::OK;
    resp
}

/// The refusal recorded when revocation ends something a credential had already started.
fn revoked_refusal(host: &str, port: u16, what: &str) -> Refusal {
    Refusal {
        kind: ProxyEventKind::RefusedBadCredential,
        host: host.to_string(),
        port,
        detail: serde_json::json!({ "reason": format!("credential revoked: {what}") }),
    }
}

fn refuse_hello(worker: &Worker, ctx: &WireCtx, host: &str, port: u16, why: &str) {
    let r = Refusal {
        kind: ProxyEventKind::RefusedSniMismatch,
        host: host.to_string(),
        port,
        detail: serde_json::json!({ "reason": why }),
    };
    worker.refuse(&r, Some(&ctx.call_id));
}

/// Read until rustls has a complete ClientHello; return the bytes read and its SNI.
async fn read_client_hello<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
) -> Result<(Vec<u8>, Option<String>), String> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let mut chunk = [0u8; 4096];
        let n = s.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("client closed before a ClientHello".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        // A fresh acceptor over everything buffered so far: cheap, and a partial hello just asks
        // for more.
        let mut acc = rustls::server::Acceptor::default();
        let mut cur = Cursor::new(&buf[..]);
        while (cur.position() as usize) < buf.len() {
            if acc.read_tls(&mut cur).is_err() {
                break;
            }
        }
        match acc.accept() {
            Ok(Some(accepted)) => {
                let sni = accepted.client_hello().server_name().map(str::to_string);
                return Ok((buf, sni));
            }
            Ok(None) => {}
            Err(_) => return Err("not a TLS ClientHello".into()),
        }
        if buf.len() > MAX_CLIENT_HELLO {
            return Err("ClientHello exceeds 16 KiB".into());
        }
    }
}

/// A stream that first replays `prefix` (the ClientHello already read for the SNI check), then reads
/// from `inner`. Writes go straight to `inner`.
struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A stream that counts the bytes read from it.
struct Counted<'a, S> {
    inner: &'a mut S,
    read: Arc<AtomicU64>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        self.read.fetch_add(n as u64, Ordering::Relaxed);
        r
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counted<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Counts a request on an inspected connection for as long as it is alive.
struct InFlight(Arc<AtomicU64>);

impl InFlight {
    fn enter(count: &Arc<AtomicU64>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        InFlight(count.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A response body that keeps its request counted as in flight until hyper is done with it.
struct WhileInFlight {
    inner: ProxyBody,
    _guard: InFlight,
}

impl hyper::body::Body for WhileInFlight {
    type Data = hyper::body::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}
