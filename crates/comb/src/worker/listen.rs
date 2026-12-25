//! The session proxy's front end (019 T037/T038): a hyper HTTP/1.1 server on fd 3.
//!
//! Every request must carry a live per-call credential — `Proxy-Authorization: Basic
//! base64(<call_id>:<token>)`, which is what clients send for `HTTP_PROXY=http://<call_id>:<token>@…`,
//! or userinfo in an absolute-form URI. No credential, a wrong one, or one revoked when its call
//! ended → `407` and `refused_bad_credential` (spec edge case "credential reuse"). Revocation also
//! reaches what a credential already started: a CONNECT tunnel (passthrough or inspected) is closed,
//! and a request parked on a hold is answered `407` instead of being forwarded. Then:
//! `CONNECT` → [`super::connect`]; absolute-form → [`super::forward`]; a WebSocket upgrade → `501`
//! (HTTP/1.1 only, research R18); anything else → `400`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{combinators::BoxBody, BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;

use super::scope::Refusal;
use super::{Revoked, Worker};
use crate::control::{ProxyEventKind, WireCtx};

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// How long a client may take to send a request head, counted from when the proxy starts waiting
/// for one — so it also closes a connection that sits idle, before its first request or between
/// two. Without it a client that connects and sends nothing holds its connection slot for good.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// A client connection together with its slot among the worker's connections. The slot is given
/// back when the socket is dropped: for a `CONNECT`, when the tunnel hyper upgraded it into ends,
/// not when the request that opened it was answered.
struct Slotted {
    sock: tokio::net::TcpStream,
    _slot: OwnedSemaphorePermit,
}

impl AsyncRead for Slotted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.sock).poll_read(cx, buf)
    }
}

impl AsyncWrite for Slotted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.sock).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.sock).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.sock).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.sock).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.sock.is_write_vectored()
    }
}

/// Serve one client connection until it closes. `slot` is its place among the worker's
/// connections, held for as long as the socket is open.
pub async fn serve_conn(
    worker: Arc<Worker>,
    sock: tokio::net::TcpStream,
    slot: OwnedSemaphorePermit,
) {
    let svc = hyper::service::service_fn(move |req| {
        let w = worker.clone();
        async move { Ok::<_, std::convert::Infallible>(handle(w, req).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(TokioIo::new(Slotted { sock, _slot: slot }), svc)
        .with_upgrades()
        .await;
}

async fn handle(worker: Arc<Worker>, req: Request<Incoming>) -> Response<ProxyBody> {
    let (host, port) = destination(&req);
    let Some((ctx, revoked)) = authenticate(&worker, &req) else {
        let r = Refusal {
            kind: ProxyEventKind::RefusedBadCredential,
            host: host.clone(),
            port,
            detail: serde_json::Value::Null,
        };
        worker.refuse(&r, None);
        return bad_credential_response(&r);
    };

    if req.method() == Method::CONNECT {
        return super::connect::handle(worker, ctx, revoked, req).await;
    }
    let ws = req
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if ws {
        return text(
            StatusCode::NOT_IMPLEMENTED,
            "WebSocket is not supported by the bee proxy (HTTP/1.1 only)\n",
        );
    }
    if req.uri().scheme().is_some() && req.uri().authority().is_some() {
        return super::forward::handle(worker, ctx, revoked, req).await;
    }
    text(
        StatusCode::BAD_REQUEST,
        "bee proxy: expected an absolute-form request or CONNECT\n",
    )
}

/// The request's destination, for refusal records: the CONNECT authority, or the absolute URI's.
fn destination(req: &Request<Incoming>) -> (String, u16) {
    let default_port = match req.uri().scheme_str() {
        Some("https") => 443,
        _ => 80,
    };
    match req.uri().authority() {
        Some(a) => (
            a.host().trim_matches(['[', ']']).to_string(),
            a.port_u16().unwrap_or(default_port),
        ),
        None => (String::new(), 0),
    }
}

/// The live call this request's credential belongs to, and the signal of that credential's
/// revocation.
fn authenticate(worker: &Worker, req: &Request<Incoming>) -> Option<(WireCtx, Revoked)> {
    let (user, token) = credentials(req)?;
    let (ctx, revoked) = worker.live_credential(&token)?;
    // The token is the secret; the call id must still agree with what it was issued to, so a token
    // can never be replayed under a different call's name.
    (ctx.call_id == user).then_some((ctx, revoked))
}

/// The `407` a request gets when its credential is missing, wrong or revoked.
pub fn bad_credential_response(r: &Refusal) -> Response<ProxyBody> {
    let mut resp = refusal_response(r);
    resp.headers_mut().insert(
        "proxy-authenticate",
        hyper::header::HeaderValue::from_static("Basic realm=\"bee\""),
    );
    resp
}

/// `(call_id, token)` from `Proxy-Authorization: Basic …`, or from absolute-form URI userinfo.
fn credentials(req: &Request<Incoming>) -> Option<(String, String)> {
    if let Some(v) = req
        .headers()
        .get(hyper::header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let (scheme, b64) = v.trim().split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = base64_decode(b64.trim())?;
        let s = String::from_utf8(decoded).ok()?;
        // The token is hex and never holds a colon; the call id may (`mcp:<server>`), and clients
        // percent-decode userinfo before encoding it, so split on the last one.
        let (u, t) = s.rsplit_once(':')?;
        return Some((
            crate::bound::percent_decode_str(u, false),
            crate::bound::percent_decode_str(t, false),
        ));
    }
    let auth = req.uri().authority()?.as_str();
    let (userinfo, _) = auth.rsplit_once('@')?;
    let (u, t) = userinfo.rsplit_once(':')?;
    Some((
        crate::bound::percent_decode_str(u, false),
        crate::bound::percent_decode_str(t, false),
    ))
}

pub fn refusal_response(r: &Refusal) -> Response<ProxyBody> {
    let status = StatusCode::from_u16(r.status()).unwrap_or(StatusCode::FORBIDDEN);
    text(status, &r.message())
}

pub fn text(status: StatusCode, body: &str) -> Response<ProxyBody> {
    let mut resp = Response::new(full(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

pub fn full(b: Bytes) -> ProxyBody {
    Full::new(b).map_err(|never| match never {}).boxed()
}

pub fn empty() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Standard (padded or unpadded) base64 for `Proxy-Authorization: Basic` tokens (rejects
/// embedded ASCII whitespace rather than ignoring it).
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    if s.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    crate::bound::b64(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_common_userinfo() {
        assert_eq!(
            base64_decode("dG9vbHVfMTphYmNk").as_deref(),
            Some(&b"toolu_1:abcd"[..])
        );
        assert_eq!(base64_decode("YQ==").as_deref(), Some(&b"a"[..]));
        assert_eq!(base64_decode("YWI").as_deref(), Some(&b"ab"[..]));
        assert!(base64_decode("a").is_none());
        assert!(base64_decode("!!!!").is_none());
        assert!(base64_decode("YQ= =").is_none());
    }
}
