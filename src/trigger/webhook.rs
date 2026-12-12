//! Decoupled, authenticated external webhook ingress listener (ADR-0004).
//!
//! **Isolation invariant:** This HTTP listener accepts untrusted external webhooks ONLY and is
//! strictly isolated from any operator control plane (`bee serve`). It exposes ONLY:
//! - `POST /webhooks/<source>` — authenticated, size-bounded, rate-limited JSON webhook ingress
//! - `GET /healthz` — minimal liveness probe returning `200 OK`
//!
//! Every other path fails closed with `404 Not Found`. Every configured source MUST declare
//! authentication (`hmac_sha256` or `bearer`) backed by a non-empty environment secret, verified
//! in constant time.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use super::scheduler::IncomingWebhookEvent;

/// Default maximum request body size accepted by the webhook listener (256 KiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
/// Default sliding-window request limit per source.
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 60;
/// Default sliding-window duration in seconds per source.
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

fn default_rate_limit_max_requests() -> u32 {
    DEFAULT_RATE_LIMIT_MAX_REQUESTS
}

fn default_rate_limit_window_secs() -> u64 {
    DEFAULT_RATE_LIMIT_WINDOW_SECS
}

/// Declarative operator-owned webhook ingress configuration (`webhook.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Default maximum body size in bytes (default 256 KiB).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Configured external webhook sources (`POST /webhooks/<name>`).
    #[serde(default)]
    pub sources: Vec<WebhookSourceConfig>,
}

/// Configuration for one authenticated webhook source (`[[sources]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookSourceConfig {
    /// URL segment under `/webhooks/<name>` (`^[a-z0-9_-]+$`).
    pub name: String,
    /// Static/default logical event name (e.g. `"ci.completed"`).
    #[serde(default)]
    pub event: Option<String>,
    /// Optional HTTP header carrying the event sub-type (e.g. `"X-GitHub-Event"`), mapped as
    /// `<event_prefix>.<header_value>`.
    #[serde(default)]
    pub event_header: Option<String>,
    /// Prefix used with `event_header` (defaults to `source.name`; set to `""` to omit prefix).
    #[serde(default)]
    pub event_prefix: Option<String>,
    /// Required authentication method (`hmac_sha256` or `bearer`). Fail closed if omitted.
    #[serde(default)]
    pub auth: Option<WebhookAuthConfig>,
    /// Optional per-source body size cap in bytes (defaults to top-level `max_body_bytes`).
    #[serde(default)]
    pub max_body_bytes: Option<usize>,
    /// Maximum requests admitted per `rate_limit_window_secs` for this source (default 60).
    #[serde(default = "default_rate_limit_max_requests")]
    pub rate_limit_max_requests: u32,
    /// Sliding rate-limit window duration in seconds (default 60).
    #[serde(default = "default_rate_limit_window_secs")]
    pub rate_limit_window_secs: u64,
}

/// Authentication mechanism for an external webhook source.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebhookAuthConfig {
    /// HMAC-SHA256 signature over the raw request body bytes, verified in constant time.
    HmacSha256 {
        /// Environment variable holding the shared HMAC secret (fail closed if unset/empty).
        secret_env: String,
        /// HTTP header carrying the hex signature (e.g. `"X-Hub-Signature-256"`).
        header: String,
        /// Optional literal prefix before the hex digest (e.g. `"sha256="`).
        #[serde(default)]
        prefix: Option<String>,
    },
    /// Shared bearer token verified in constant time.
    Bearer {
        /// Environment variable holding the bearer token (fail closed if unset/empty).
        secret_env: String,
        /// Optional HTTP header name (defaults to `"Authorization"` with `"Bearer "` prefix).
        #[serde(default)]
        header: Option<String>,
    },
}

impl WebhookConfig {
    /// Parse a webhook config from TOML text.
    pub fn from_toml(toml_text: &str) -> Result<Self, String> {
        toml::from_str(toml_text).map_err(|e| format!("webhook config parse error: {e}"))
    }

    /// Load a webhook config from a TOML file on disk.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read webhook config '{}': {e}", path.display()))?;
        Self::from_toml(&content)
    }

    /// All secret environment variable names referenced by configured sources (stripped from
    /// probe and wake child environments so untrusted probes/agents cannot read signing secrets).
    pub fn secret_env_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for src in &self.sources {
            if let Some(auth) = &src.auth {
                match auth {
                    WebhookAuthConfig::HmacSha256 { secret_env, .. }
                    | WebhookAuthConfig::Bearer { secret_env, .. } => {
                        if !secret_env.is_empty() && !names.contains(secret_env) {
                            names.push(secret_env.clone());
                        }
                    }
                }
            }
        }
        names
    }

    /// Validate all sources and resolve secrets from the process environment, failing closed on
    /// any missing/empty secret or unauthenticated/invalid source.
    pub fn resolve_from_env(&self) -> Result<ResolvedWebhookConfig, Vec<String>> {
        self.resolve_with_env(|var| std::env::var(var).ok())
    }

    /// Validate all sources and resolve secrets using a custom env lookup function (useful for
    /// deterministic tests without mutating global process environment variables).
    pub fn resolve_with_env<F>(
        &self,
        mut lookup_env: F,
    ) -> Result<ResolvedWebhookConfig, Vec<String>>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut errors = Vec::new();

        if self.max_body_bytes == 0 {
            errors.push("webhook max_body_bytes must be >= 1".into());
        }
        if self.sources.is_empty() {
            errors.push("webhook config requires at least one [[sources]] entry".into());
            return Err(errors);
        }

        let mut seen = BTreeSet::new();
        let mut sources = HashMap::with_capacity(self.sources.len());

        for src in &self.sources {
            if src.name.is_empty()
                || !src
                    .name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
            {
                errors.push(format!(
                    "webhook source name '{}' must be non-empty and match [a-z0-9_-]",
                    src.name
                ));
                continue;
            }
            if !seen.insert(src.name.clone()) {
                errors.push(format!("duplicate webhook source '{}'", src.name));
                continue;
            }

            if src.event.is_none() && src.event_header.is_none() {
                errors.push(format!(
                    "webhook source '{}' must set `event` or `event_header`",
                    src.name
                ));
            }
            if let Some(ev) = &src.event {
                if !is_valid_event_name(ev) {
                    errors.push(format!(
                        "webhook source '{}' has invalid event name '{ev}' (must match [a-zA-Z0-9._:/-]+)",
                        src.name
                    ));
                }
            }
            if let Some(hdr) = &src.event_header {
                if hdr.trim().is_empty() || hdr.parse::<hyper::header::HeaderName>().is_err() {
                    errors.push(format!(
                        "webhook source '{}' has invalid event_header '{hdr}'",
                        src.name
                    ));
                }
            }
            if let Some(prefix) = &src.event_prefix {
                if !prefix.is_empty() && !is_valid_event_name(prefix) {
                    errors.push(format!(
                        "webhook source '{}' has invalid event_prefix '{prefix}'",
                        src.name
                    ));
                }
            }

            let max_body_bytes = src.max_body_bytes.unwrap_or(self.max_body_bytes);
            if max_body_bytes == 0 {
                errors.push(format!(
                    "webhook source '{}' max_body_bytes must be >= 1",
                    src.name
                ));
            }
            if src.rate_limit_max_requests == 0 {
                errors.push(format!(
                    "webhook source '{}' rate_limit_max_requests must be >= 1",
                    src.name
                ));
            }
            if src.rate_limit_window_secs == 0 {
                errors.push(format!(
                    "webhook source '{}' rate_limit_window_secs must be >= 1",
                    src.name
                ));
            }

            let resolved_auth = match &src.auth {
                None => {
                    errors.push(format!(
                        "webhook source '{}' has no auth configured (fail closed: configure hmac_sha256 or bearer)",
                        src.name
                    ));
                    continue;
                }
                Some(WebhookAuthConfig::HmacSha256 {
                    secret_env,
                    header,
                    prefix,
                }) => {
                    if header.trim().is_empty()
                        || header.parse::<hyper::header::HeaderName>().is_err()
                    {
                        errors.push(format!(
                            "webhook source '{}' has invalid hmac header '{header}'",
                            src.name
                        ));
                    }
                    let secret =
                        resolve_secret(&src.name, secret_env, &mut lookup_env, &mut errors);
                    secret.map(|bytes| ResolvedAuth::HmacSha256 {
                        secret: bytes,
                        header: header.to_ascii_lowercase(),
                        prefix: prefix.clone(),
                    })
                }
                Some(WebhookAuthConfig::Bearer { secret_env, header }) => {
                    let header_name = header
                        .as_deref()
                        .unwrap_or("authorization")
                        .trim()
                        .to_ascii_lowercase();
                    if header_name.is_empty()
                        || header_name.parse::<hyper::header::HeaderName>().is_err()
                    {
                        errors.push(format!(
                            "webhook source '{}' has invalid bearer header '{header_name}'",
                            src.name
                        ));
                    }
                    let require_bearer_prefix = header_name == "authorization";
                    let secret =
                        resolve_secret(&src.name, secret_env, &mut lookup_env, &mut errors);
                    secret.map(|bytes| ResolvedAuth::Bearer {
                        token_sha256: sha256_array(&bytes),
                        token_len: bytes.len(),
                        header: header_name,
                        require_bearer_prefix,
                    })
                }
            };

            if let Some(auth) = resolved_auth {
                sources.insert(
                    src.name.clone(),
                    ResolvedWebhookSource {
                        name: src.name.clone(),
                        event: src.event.clone(),
                        event_header: src.event_header.as_ref().map(|h| h.to_ascii_lowercase()),
                        event_prefix: src.event_prefix.clone(),
                        auth,
                        max_body_bytes,
                        rate_limit_max_requests: src.rate_limit_max_requests as usize,
                        rate_limit_window: Duration::from_secs(src.rate_limit_window_secs),
                        rate_window: Mutex::new(VecDeque::new()),
                    },
                );
            }
        }

        if errors.is_empty() {
            Ok(ResolvedWebhookConfig { sources })
        } else {
            Err(errors)
        }
    }
}

fn resolve_secret<F>(
    source_name: &str,
    secret_env: &str,
    lookup_env: &mut F,
    errors: &mut Vec<String>,
) -> Option<Vec<u8>>
where
    F: FnMut(&str) -> Option<String>,
{
    if secret_env.trim().is_empty() {
        errors.push(format!(
            "webhook source '{source_name}' auth.secret_env must not be empty"
        ));
        return None;
    }
    match lookup_env(secret_env) {
        Some(val) if !val.is_empty() => Some(val.into_bytes()),
        _ => {
            errors.push(format!(
                "webhook source '{source_name}' requires non-empty environment variable '{secret_env}'"
            ));
            None
        }
    }
}

fn is_valid_event_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
}

enum ResolvedAuth {
    HmacSha256 {
        secret: Vec<u8>,
        header: String,
        prefix: Option<String>,
    },
    Bearer {
        token_sha256: [u8; 32],
        token_len: usize,
        header: String,
        require_bearer_prefix: bool,
    },
}

impl fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HmacSha256 { header, prefix, .. } => f
                .debug_struct("HmacSha256")
                .field("header", header)
                .field("prefix", prefix)
                .field("secret", &"<redacted>")
                .finish(),
            Self::Bearer {
                header,
                require_bearer_prefix,
                ..
            } => f
                .debug_struct("Bearer")
                .field("header", header)
                .field("require_bearer_prefix", require_bearer_prefix)
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

impl ResolvedAuth {
    fn verify(&self, headers: &HeaderMap, body: &[u8]) -> bool {
        match self {
            Self::HmacSha256 {
                secret,
                header,
                prefix,
            } => {
                let Some(raw_val) = headers.get(header.as_str()).and_then(|v| v.to_str().ok())
                else {
                    return false;
                };
                let hex_str = match prefix.as_deref() {
                    Some(pfx) if !pfx.is_empty() => match raw_val.strip_prefix(pfx) {
                        Some(rest) => rest,
                        None => return false,
                    },
                    _ => raw_val,
                };
                let Some(provided_mac) = decode_hex_32(hex_str) else {
                    return false;
                };
                let expected_mac = hmac_sha256(secret, body);
                constant_time_eq_32(&expected_mac, &provided_mac)
            }
            Self::Bearer {
                token_sha256,
                token_len,
                header,
                require_bearer_prefix,
            } => {
                let Some(raw_val) = headers.get(header.as_str()).and_then(|v| v.to_str().ok())
                else {
                    return false;
                };
                let token = if *require_bearer_prefix {
                    match raw_val.strip_prefix("Bearer ") {
                        Some(t) => t,
                        None => return false,
                    }
                } else {
                    raw_val
                };
                let provided_hash = sha256_array(token.as_bytes());
                let hash_eq = constant_time_eq_32(token_sha256, &provided_hash);
                let len_eq = *token_len == token.len();
                hash_eq & len_eq
            }
        }
    }
}

#[derive(Debug)]
struct ResolvedWebhookSource {
    name: String,
    event: Option<String>,
    event_header: Option<String>,
    event_prefix: Option<String>,
    auth: ResolvedAuth,
    max_body_bytes: usize,
    rate_limit_max_requests: usize,
    rate_limit_window: Duration,
    rate_window: Mutex<VecDeque<Instant>>,
}

impl ResolvedWebhookSource {
    /// Admit a request against the per-source sliding-window rate limiter.
    fn check_rate_limit(&self, now: Instant) -> bool {
        let Ok(mut window) = self.rate_window.lock() else {
            return false;
        };
        while let Some(&front) = window.front() {
            if now.duration_since(front) >= self.rate_limit_window {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= self.rate_limit_max_requests {
            return false;
        }
        window.push_back(now);
        true
    }

    /// Derive the logical event name for a verified request.
    fn resolve_event_name(&self, headers: &HeaderMap) -> Result<String, &'static str> {
        if let Some(hdr_name) = &self.event_header {
            if let Some(hdr_val) = headers.get(hdr_name.as_str()) {
                let raw = hdr_val
                    .to_str()
                    .map_err(|_| "event header is not valid UTF-8")?
                    .trim();
                if !is_valid_event_name(raw) {
                    return Err("event header value contains invalid characters");
                }
                let prefix = self.event_prefix.as_deref().unwrap_or(&self.name);
                let combined = if prefix.is_empty() {
                    raw.to_string()
                } else {
                    format!("{prefix}.{raw}")
                };
                if !is_valid_event_name(&combined) {
                    return Err("derived event name is invalid or too long");
                }
                return Ok(combined);
            }
        }
        self.event
            .clone()
            .ok_or("missing required event header and no default event configured")
    }
}

/// Validated, secret-resolved webhook configuration ready to bind.
#[derive(Debug)]
pub struct ResolvedWebhookConfig {
    sources: HashMap<String, ResolvedWebhookSource>,
}

/// Isolated HTTP/1.1 external webhook ingress server.
pub struct WebhookServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<WebhookServerState>,
}

struct WebhookServerState {
    config: ResolvedWebhookConfig,
    event_route_counts: Arc<HashMap<String, usize>>,
    event_tx: mpsc::Sender<IncomingWebhookEvent>,
}

impl WebhookServer {
    /// Bind the isolated webhook listener on `addr`.
    pub async fn bind(
        addr: SocketAddr,
        config: ResolvedWebhookConfig,
        event_route_counts: Arc<HashMap<String, usize>>,
        event_tx: mpsc::Sender<IncomingWebhookEvent>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("cannot bind webhook listener on {addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("cannot query webhook listener local address: {e}"))?;
        Ok(Self {
            listener,
            local_addr,
            state: Arc::new(WebhookServerState {
                config,
                event_route_counts,
                event_tx,
            }),
        })
    }

    /// Actual bound socket address (useful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run the HTTP/1.1 accept loop until `shutdown_rx` signals `true`.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), String> {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let state = self.state.clone();
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let service = service_fn(move |req| {
                                    let st = state.clone();
                                    async move { Ok::<_, std::convert::Infallible>(handle_request(req, st).await) }
                                });
                                let _ = http1::Builder::new()
                                    .timer(TokioTimer::new())
                                    .header_read_timeout(Duration::from_secs(10))
                                    .serve_connection(io, service)
                                    .await;
                            });
                        }
                        Err(e) => {
                            // Transient accept error (e.g. EMFILE): back off briefly without killing server.
                            let _ = e;
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<WebhookServerState>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    // 1. Minimal liveness endpoint (strictly read-only, exposes no internals).
    if path == "/healthz" {
        if method != Method::GET {
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                json!({"error": "method not allowed"}),
            );
        }
        return json_response(StatusCode::OK, json!({"status": "ok"}));
    }

    // 2. Strictly isolated `/webhooks/<source>` route (single segment only; no control plane paths).
    let Some(source_name) = path.strip_prefix("/webhooks/") else {
        return json_response(StatusCode::NOT_FOUND, json!({"error": "not found"}));
    };
    if source_name.is_empty() || source_name.contains('/') {
        return json_response(StatusCode::NOT_FOUND, json!({"error": "not found"}));
    }
    if method != Method::POST {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error": "method not allowed"}),
        );
    }

    let Some(source) = state.config.sources.get(source_name) else {
        return json_response(StatusCode::NOT_FOUND, json!({"error": "unknown source"}));
    };

    // 3. Per-source sliding-window ingress rate limit.
    if !source.check_rate_limit(Instant::now()) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate limit exceeded"}),
        );
    }

    // 4. Reject declared oversized bodies up front, then enforce hard streaming byte cap.
    if let Some(cl_val) = req.headers().get(CONTENT_LENGTH) {
        if let Ok(cl_str) = cl_val.to_str() {
            if let Ok(len) = cl_str.trim().parse::<usize>() {
                if len > source.max_body_bytes {
                    return json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({"error": "payload too large"}),
                    );
                }
            }
        }
    }

    let (parts, body) = req.into_parts();
    let limited = Limited::new(body, source.max_body_bytes);
    let body_bytes = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({"error": "payload too large"}),
                );
            }
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "failed to read request body"}),
            );
        }
    };

    // 5. Constant-time authentication verification (HMAC-SHA256 or Bearer).
    if !source.auth.verify(&parts.headers, &body_bytes) {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
    }

    // 6. Derive logical event name.
    let event_name = match source.resolve_event_name(&parts.headers) {
        Ok(ev) => ev,
        Err(msg) => {
            return json_response(StatusCode::BAD_REQUEST, json!({"error": msg}));
        }
    };

    // 7. Strict JSON body parsing.
    let payload: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "request body must be valid JSON"}),
            );
        }
    };

    let matched_triggers = state
        .event_route_counts
        .get(&event_name)
        .copied()
        .unwrap_or(0);

    let incoming = IncomingWebhookEvent {
        source: source.name.clone(),
        event_name: event_name.clone(),
        payload,
        received_at: None,
    };

    if state.event_tx.try_send(incoming).is_err() {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "scheduler queue full or unavailable"}),
        );
    }

    json_response(
        StatusCode::ACCEPTED,
        json!({
            "accepted": true,
            "source": source.name,
            "event": event_name,
            "matched_triggers": matched_triggers,
        }),
    )
}

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .expect("static HTTP response construction")
}

/// Compute RFC 2104 HMAC-SHA256 over `message` with `key`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k0 = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k0[..32].copy_from_slice(&digest);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// Hex-encode a 32-byte digest as 64 lowercase ASCII hex chars.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sha256_array(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time equality over fixed 32-byte arrays.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vectors() {
        // RFC 4231 Test Case 1
        let mac1 = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            encode_hex_32(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex_32(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key > 64 bytes -> hashed key path)
        let mac6 = hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            encode_hex_32(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn webhook_config_fails_closed_on_missing_auth_or_empty_secret() {
        let no_auth = WebhookConfig::from_toml(
            r#"
            [[sources]]
            name = "github"
            event = "github.release"
            "#,
        )
        .unwrap();
        let errs = no_auth
            .resolve_with_env(|_| Some("secret".into()))
            .unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("no auth configured")),
            "{errs:?}"
        );

        let missing_secret = WebhookConfig::from_toml(
            r#"
            [[sources]]
            name = "github"
            event_header = "X-GitHub-Event"
            event_prefix = "github"
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "GH_SECRET"
            header = "X-Hub-Signature-256"
            prefix = "sha256="
            "#,
        )
        .unwrap();
        let errs = missing_secret.resolve_with_env(|_| None).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("GH_SECRET")), "{errs:?}");
        let errs_empty = missing_secret
            .resolve_with_env(|_| Some(String::new()))
            .unwrap_err();
        assert!(
            errs_empty.iter().any(|e| e.contains("GH_SECRET")),
            "{errs_empty:?}"
        );

        let ok = missing_secret
            .resolve_with_env(|k| (k == "GH_SECRET").then(|| "s3cr3t".into()))
            .unwrap();
        assert!(ok.sources.contains_key("github"));
    }
}
