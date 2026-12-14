//! Embedded, zero-fingerprint HTTP/1.1 canary callback listener (`bee honey watch`).
//!
//! Captures incoming requests touching any deployed honeytoken (via URL path `/c/<token>`,
//! arbitrary path segment, query parameter, `Authorization: Bearer`, or `X-API-Key` /
//! `X-Auth-Token` headers), records full forensic [`HoneytokenTrip`] details into
//! [`HoneytokenStore`], marks the token [`bee_core::honeytoken::HoneytokenStatus::Triggered`], emits typed ADR-0004
//! [`HoneytokenEvent`] notifications, and optionally fires an outbound wake webhook.
//!
//! **Stealth / zero-fingerprint invariant:** Every HTTP response returns the exact same configured
//! decoy status code, Content-Type, and body with zero `bee` server headers — whether or not a
//! canary token matched — so adversaries probing the endpoint cannot distinguish valid tokens from
//! noise.
//!
//! **Resource bounds:** Concurrently served connections, header read timeouts, connection lifetime,
//! and captured header counts/sizes are all strictly bounded to prevent listener DoS.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, Semaphore};

use bee_core::honeytoken::{HoneytokenEvent, HoneytokenTrip, TripChannel};

use super::store::HoneytokenStore;
use super::{mint_trip_id, now_rfc3339};

/// Default maximum concurrently served connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;
/// Default header read timeout in seconds.
pub const DEFAULT_HEADER_TIMEOUT_SECS: u64 = 10;
/// Default overall connection lifetime in seconds.
pub const DEFAULT_CONNECTION_TIMEOUT_SECS: u64 = 30;
/// Maximum HTTP headers persisted per forensic trip.
const MAX_CAPTURED_HEADERS: usize = 32;
/// Maximum byte length of one captured header value or URI path.
const MAX_CAPTURED_FIELD_BYTES: usize = 512;

/// Configuration for [`HoneytokenListener`].
#[derive(Debug, Clone)]
pub struct ListenerConfig {
    /// Local address to bind (e.g. `127.0.0.1:8787` or `127.0.0.1:0` in tests).
    pub bind: SocketAddr,
    /// Decoy HTTP response status returned for all requests (default `200`).
    pub response_status: u16,
    /// Decoy HTTP response body returned for all requests.
    pub response_body: String,
    /// Decoy `Content-Type` header returned for all requests.
    pub response_content_type: String,
    /// Cap on concurrent TCP connections served.
    pub max_connections: usize,
    /// Seconds allowed to receive the HTTP request head.
    pub header_timeout_secs: u64,
    /// Overall connection timeout in seconds.
    pub connection_timeout_secs: u64,
    /// Optional outbound webhook URL notified with the JSON [`HoneytokenEvent::Triggered`] payload
    /// whenever a canary trips (best-effort async POST with bounded timeout).
    pub wake_webhook: Option<String>,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8787)),
            response_status: 200,
            response_body: r#"{"status":"ok"}"#.to_string(),
            response_content_type: "application/json".to_string(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            header_timeout_secs: DEFAULT_HEADER_TIMEOUT_SECS,
            connection_timeout_secs: DEFAULT_CONNECTION_TIMEOUT_SECS,
            wake_webhook: None,
        }
    }
}

/// Running embedded HTTP/1.1 honeytoken callback listener.
pub struct HoneytokenListener {
    local_addr: SocketAddr,
    events_tx: broadcast::Sender<HoneytokenEvent>,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl HoneytokenListener {
    /// Bind and spawn the embedded HTTP canary callback listener.
    pub async fn start(
        config: ListenerConfig,
        store: Arc<dyn HoneytokenStore>,
    ) -> Result<Self, String> {
        let status = StatusCode::from_u16(config.response_status)
            .map_err(|e| format!("invalid decoy HTTP status {}: {e}", config.response_status))?;
        let listener = TcpListener::bind(config.bind)
            .await
            .map_err(|e| format!("failed to bind honeytoken listener on {}: {e}", config.bind))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to query bound listener address: {e}"))?;

        let (events_tx, _) = broadcast::channel::<HoneytokenEvent>(256);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let _ = events_tx.send(HoneytokenEvent::ListenerStarted {
            bind_addr: local_addr.to_string(),
            timestamp: now_rfc3339(),
        });

        let wake_client = config.wake_webhook.as_ref().and_then(|_| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .ok()
        });

        let state = Arc::new(ListenerState {
            store,
            events_tx: events_tx.clone(),
            decoy_status: status,
            decoy_body: Bytes::from(config.response_body),
            decoy_content_type: config.response_content_type,
            wake_webhook: config.wake_webhook,
            wake_client,
        });

        let max_conns = config.max_connections.max(1);
        let permits = Arc::new(Semaphore::new(max_conns));
        let header_timeout = Duration::from_secs(config.header_timeout_secs.max(1));
        let conn_timeout = Duration::from_secs(config.connection_timeout_secs.max(1));
        let events_for_stop = events_tx.clone();

        let join_handle = tokio::spawn(async move {
            loop {
                let accept_res = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };
                let Ok((stream, peer_addr)) = accept_res else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_request(req, peer_addr, &state).await,
                            )
                        }
                    });
                    let conn = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_timeout)
                        .keep_alive(false)
                        .serve_connection(io, svc);
                    let _ = tokio::time::timeout(conn_timeout, conn).await;
                });
            }
            let _ = events_for_stop.send(HoneytokenEvent::ListenerStopped {
                reason: "shutdown".into(),
                timestamp: now_rfc3339(),
            });
        });

        Ok(Self {
            local_addr,
            events_tx,
            shutdown_tx,
            join_handle: Some(join_handle),
        })
    }

    /// Actual bound local socket address (useful when binding `:0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Subscribe to live ADR-0004 [`HoneytokenEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<HoneytokenEvent> {
        self.events_tx.subscribe()
    }

    /// Gracefully stop the accept loop and await its exit.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for HoneytokenListener {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct ListenerState {
    store: Arc<dyn HoneytokenStore>,
    events_tx: broadcast::Sender<HoneytokenEvent>,
    decoy_status: StatusCode,
    decoy_body: Bytes,
    decoy_content_type: String,
    wake_webhook: Option<String>,
    wake_client: Option<reqwest::Client>,
}

async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: &Arc<ListenerState>,
) -> Response<Full<Bytes>> {
    let method = req.method().as_str().to_string();
    let uri = req.uri().clone();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    let bounded_path = truncate_str(path_and_query, MAX_CAPTURED_FIELD_BYTES);

    let candidates = extract_canary_candidates(uri.path(), uri.query(), req.headers());
    for candidate in candidates {
        if let Ok(Some(record)) = state.store.find_by_canary_or_needle(&candidate).await {
            let detected_at = now_rfc3339();
            let trip_id = mint_trip_id().unwrap_or_else(|_| format!("trip_{}", detected_at));
            let source_ip = extract_source_ip(peer_addr, req.headers());
            let user_agent = req
                .headers()
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .map(|s| truncate_str(s, MAX_CAPTURED_FIELD_BYTES));
            let headers = capture_headers(req.headers());
            let summary = format!(
                "HTTP {} {} from {} matched {} honeytoken '{}'",
                method, bounded_path, source_ip, record.kind, record.label
            );
            let trip = HoneytokenTrip {
                id: trip_id.clone(),
                honeytoken_id: record.id.clone(),
                detected_at: detected_at.clone(),
                channel: TripChannel::HttpCallback,
                source_ip: Some(source_ip.clone()),
                user_agent,
                http_method: Some(method.clone()),
                http_path: Some(bounded_path.clone()),
                headers,
                siem_observation_id: None,
                siem_backend: None,
                summary: summary.clone(),
            };
            let _ = state.store.record_trip(&trip).await;
            let _ = state.store.mark_triggered(&record.id).await;

            let event = HoneytokenEvent::Triggered {
                honeytoken_id: record.id.clone(),
                trip_id,
                channel: TripChannel::HttpCallback,
                label: record.label.clone(),
                source_ip: Some(source_ip),
                summary,
                timestamp: detected_at,
            };
            let _ = state.events_tx.send(event.clone());

            if let (Some(url), Some(client)) = (&state.wake_webhook, &state.wake_client) {
                let url = url.clone();
                let client = client.clone();
                tokio::spawn(async move {
                    let _ = client.post(&url).json(&event).send().await;
                });
            }
            break;
        }
    }

    decoy_response(state)
}

fn decoy_response(state: &ListenerState) -> Response<Full<Bytes>> {
    Response::builder()
        .status(state.decoy_status)
        .header(CONTENT_TYPE, state.decoy_content_type.as_str())
        .body(Full::new(state.decoy_body.clone()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

/// Extract potential canary tokens / needles from URL path, query parameters, and auth headers.
pub fn extract_canary_candidates(
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |cand: &str| {
        let trimmed = cand.trim();
        if trimmed.len() >= 12
            && trimmed.len() <= 128
            && !out.iter().any(|existing: &String| existing == trimmed)
        {
            out.push(trimmed.to_string());
        }
    };

    // 1. Path segments (e.g. /c/bee_ht_..., /bee_ht_..., /AKIA...).
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        push_unique(seg);
        if let Some(stripped) = seg.strip_prefix("sk_live_") {
            push_unique(stripped);
        }
    }

    // 2. Query values (?token=..., ?key=...).
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((_, val)) = pair.split_once('=') {
                push_unique(val);
                if let Some(stripped) = val.strip_prefix("sk_live_") {
                    push_unique(stripped);
                }
            } else {
                push_unique(pair);
            }
        }
    }

    // 3. Common credential headers (Authorization, X-API-Key, X-Auth-Token).
    for header_name in ["authorization", "x-api-key", "x-auth-token"] {
        if let Some(val) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
            let token = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
                .or_else(|| val.strip_prefix("Token "))
                .unwrap_or(val)
                .trim();
            push_unique(token);
            if let Some(stripped) = token.strip_prefix("sk_live_") {
                push_unique(stripped);
            }
        }
    }

    out
}

fn extract_source_ip(peer_addr: SocketAddr, headers: &HeaderMap) -> String {
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
    {
        return format!("{xff} (peer={})", peer_addr.ip());
    }
    peer_addr.ip().to_string()
}

fn capture_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers.iter().take(MAX_CAPTURED_HEADERS) {
        let key = name.as_str().to_ascii_lowercase();
        let val = value
            .to_str()
            .map(|s| truncate_str(s, MAX_CAPTURED_FIELD_BYTES))
            .unwrap_or_else(|_| "<non-utf8>".to_string());
        out.insert(key, val);
    }
    out
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}
