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
//!
//! **Request order.** Nothing a caller has not authenticated for is charged to a source or
//! reveals whether a source exists: the body is read under a listener-wide size cap and a read
//! timeout, then authentication runs, and an unknown source answers exactly like a known source
//! with a wrong credential (`401`). Failed attempts are counted per peer address in their own
//! limiter; the per-source rate limit is charged last, after authentication, the replay check
//! and validation of the event name and JSON body, and only when the event has a place in the
//! queue. So neither an unauthenticated flood, nor a replayed capture, nor a signed request made
//! invalid by changing its unsigned headers can use up a source's window.
//!
//! **Replay.** Each source remembers, for `replay_window_secs`, the digest of every signed
//! message it has seen and (when `delivery_id_header` is set) the sender's delivery ID, and
//! rejects a repeat with `409`. A message is forgotten again only when it was turned away for a
//! reason its sender is expected to retry (`429` rate limited, `503` queue full); one that
//! authenticated but was malformed stays remembered. The memory is bounded and lives in this
//! process only. When full, new deliveries receive 503 until space opens.
//! Senders that sign a timestamp can be configured with `timestamp_header` +
//! `signed_payload`, which also rejects captures older than `timestamp_tolerance_secs` across
//! restarts; the replay memory of such a source always outlasts the period a signed timestamp
//! stays acceptable.
//!
//! **Connections.** At most `max_connections` are served at once and at most
//! `max_connections_per_peer` of them for one peer address, so one address cannot hold every
//! slot. A connection that times out or breaks before a complete request head arrived counts as
//! a failed attempt for its peer.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Bytes};
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Semaphore};

use super::scheduler::IncomingWebhookEvent;

/// Default maximum request body size accepted by the webhook listener (256 KiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
/// Default sliding-window request limit per source.
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 60;
/// Default sliding-window duration in seconds per source.
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Default cap on concurrently served connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Default cap on concurrently served connections from one peer address.
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: usize = 32;
/// Default time allowed for a client to send its request headers, in seconds.
pub const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 10;
/// Default time allowed for a client to send its request body, in seconds.
pub const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 15;
/// Default overall lifetime of one connection, in seconds.
pub const DEFAULT_CONNECTION_TIMEOUT_SECS: u64 = 60;
/// Default number of failed (unauthenticated, malformed or replayed) requests one peer address
/// may make per window before it is refused without its body being read.
pub const DEFAULT_AUTH_FAILURE_LIMIT_MAX_REQUESTS: u32 = 30;
/// Default failed-request window in seconds.
pub const DEFAULT_AUTH_FAILURE_LIMIT_WINDOW_SECS: u64 = 60;
/// Default replay memory window in seconds for sources that have one.
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 300;
/// Default accepted clock skew for timestamp-signed sources, in seconds.
pub const DEFAULT_TIMESTAMP_TOLERANCE_SECS: u64 = 300;

/// Longest replay window a source may configure (one day).
const MAX_REPLAY_WINDOW_SECS: u64 = 86_400;
/// Maximum live replay keys per source. Never evict unexpired keys.
const REPLAY_MEMORY_MAX_KEYS: usize = 65_536;
/// Most peer addresses tracked by the failed-request limiter.
const FAILED_AUTH_MAX_TRACKED_PEERS: usize = 16_384;
/// Longest delivery ID accepted from `delivery_id_header`.
const MAX_DELIVERY_ID_BYTES: usize = 256;
/// Seconds by which the replay memory of a timestamp-signed source must outlast twice the
/// timestamp tolerance. A timestamp is acceptable for `2 * tolerance + 1` seconds (the comparison
/// is inclusive and in whole seconds); the rest of the margin covers the wall clock, which the
/// tolerance is measured on, being adjusted relative to the monotonic clock that ages the memory.
const REPLAY_WINDOW_MARGIN_SECS: u64 = 60;
/// Longest bearer token, configured or presented. Every request hashes exactly this many bytes
/// for the bearer comparison, whatever it sent and whatever source it named.
const MAX_BEARER_TOKEN_BYTES: usize = 4096;
/// Longest value read from a timestamp header (a `u64` has at most 20 digits).
const MAX_TIMESTAMP_HEADER_BYTES: usize = 20;

fn default_max_connections_per_peer() -> usize {
    DEFAULT_MAX_CONNECTIONS_PER_PEER
}

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

fn default_header_read_timeout_secs() -> u64 {
    DEFAULT_HEADER_READ_TIMEOUT_SECS
}

fn default_body_read_timeout_secs() -> u64 {
    DEFAULT_BODY_READ_TIMEOUT_SECS
}

fn default_connection_timeout_secs() -> u64 {
    DEFAULT_CONNECTION_TIMEOUT_SECS
}

fn default_auth_failure_limit_max_requests() -> u32 {
    DEFAULT_AUTH_FAILURE_LIMIT_MAX_REQUESTS
}

fn default_auth_failure_limit_window_secs() -> u64 {
    DEFAULT_AUTH_FAILURE_LIMIT_WINDOW_SECS
}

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
    /// Maximum concurrently served connections (default 256). Further connections wait in the
    /// listen backlog.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum concurrently served connections from one peer address (default 32); further
    /// connections from that address are closed at once. IPv6 peers are grouped by /64. `0`
    /// removes the per-peer cap: use that behind a reverse proxy, where every connection comes
    /// from the proxy's address.
    #[serde(default = "default_max_connections_per_peer")]
    pub max_connections_per_peer: usize,
    /// Seconds a client has to send its request headers (default 10).
    #[serde(default = "default_header_read_timeout_secs")]
    pub header_read_timeout_secs: u64,
    /// Seconds a client has to send its request body (default 15).
    #[serde(default = "default_body_read_timeout_secs")]
    pub body_read_timeout_secs: u64,
    /// Overall lifetime of one connection in seconds (default 60).
    #[serde(default = "default_connection_timeout_secs")]
    pub connection_timeout_secs: u64,
    /// Failed requests (bad credentials, unknown source, malformed or stalled body, replay,
    /// request head that never completed) one peer address may make per
    /// `auth_failure_limit_window_secs` before it is refused with `429` without its body being
    /// read (default 30). IPv6 peers are grouped by /64. `0`
    /// disables the limit: use that behind a reverse proxy, where every request shares the
    /// proxy's address and the limit would let one caller lock out the rest.
    #[serde(default = "default_auth_failure_limit_max_requests")]
    pub auth_failure_limit_max_requests: u32,
    /// Failed-request window in seconds (default 60).
    #[serde(default = "default_auth_failure_limit_window_secs")]
    pub auth_failure_limit_window_secs: u64,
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
    /// Maximum authenticated requests admitted per `rate_limit_window_secs` for this source
    /// (default 60). Unauthenticated and replayed requests are not charged.
    #[serde(default = "default_rate_limit_max_requests")]
    pub rate_limit_max_requests: u32,
    /// Sliding rate-limit window duration in seconds (default 60).
    #[serde(default = "default_rate_limit_window_secs")]
    pub rate_limit_window_secs: u64,
    /// Optional HTTP header carrying the sender's unique delivery ID (e.g.
    /// `"X-GitHub-Delivery"`). When set the header is required, and a delivery ID already seen
    /// within `replay_window_secs` is rejected with `409`. The ID is not covered by the
    /// signature, so it supplements the signed-message digest memory rather than replacing it.
    #[serde(default)]
    pub delivery_id_header: Option<String>,
    /// Seconds a delivery is remembered so a repeat is rejected with `409`: the digest of the
    /// signed message (the body, plus the timestamp for timestamp-signed sources) and the
    /// delivery ID when `delivery_id_header` is set. Defaults to 300 for `hmac_sha256` sources
    /// and for any source with `delivery_id_header`, and to `0` (off) for plain `bearer`
    /// sources, where a captured request already contains the token. `0` turns replay memory
    /// off. A timestamp-signed source needs at least twice `timestamp_tolerance_secs` plus 60
    /// (the default is raised to that), so a message is still remembered for as long as its
    /// timestamp is acceptable.
    #[serde(default)]
    pub replay_window_secs: Option<u64>,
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
        /// Optional HTTP header carrying the Unix-seconds timestamp the sender signed (e.g.
        /// `"X-Slack-Request-Timestamp"`). Requires `signed_payload`. Requests whose timestamp
        /// is more than `timestamp_tolerance_secs` from this host's clock are rejected.
        #[serde(default)]
        timestamp_header: Option<String>,
        /// Layout of the signed message for timestamp-signed senders, with `{timestamp}` and
        /// `{body}` each appearing exactly once (e.g. `"v0:{timestamp}:{body}"`). Omit for
        /// senders that sign the raw body only.
        #[serde(default)]
        signed_payload: Option<String>,
        /// Accepted difference between the signed timestamp and this host's clock, in seconds
        /// (default 300). Only used with `timestamp_header`.
        #[serde(default)]
        timestamp_tolerance_secs: Option<u64>,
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
        if self.max_connections == 0 {
            errors.push("webhook max_connections must be >= 1".into());
        }
        for (field, value) in [
            ("header_read_timeout_secs", self.header_read_timeout_secs),
            ("body_read_timeout_secs", self.body_read_timeout_secs),
            ("connection_timeout_secs", self.connection_timeout_secs),
            (
                "auth_failure_limit_window_secs",
                self.auth_failure_limit_window_secs,
            ),
        ] {
            if value == 0 {
                errors.push(format!("webhook {field} must be >= 1"));
            }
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

            if let Some(hdr) = &src.delivery_id_header {
                if hdr.trim().is_empty() || hdr.parse::<hyper::header::HeaderName>().is_err() {
                    errors.push(format!(
                        "webhook source '{}' has invalid delivery_id_header '{hdr}'",
                        src.name
                    ));
                }
            }
            // For timestamp-signed sources: a message stamped at the far edge of the tolerance
            // stays acceptable for just over twice the tolerance after first use, and the memory
            // must outlast that.
            let mut min_replay_window_secs = 0u64;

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
                    timestamp_header,
                    signed_payload,
                    timestamp_tolerance_secs,
                }) => {
                    if header.trim().is_empty()
                        || header.parse::<hyper::header::HeaderName>().is_err()
                    {
                        errors.push(format!(
                            "webhook source '{}' has invalid hmac header '{header}'",
                            src.name
                        ));
                    }
                    let timestamp = match resolve_timestamp_scheme(
                        timestamp_header.as_deref(),
                        signed_payload.as_deref(),
                        *timestamp_tolerance_secs,
                    ) {
                        Ok(scheme) => scheme,
                        Err(msg) => {
                            errors.push(format!("webhook source '{}' {msg}", src.name));
                            None
                        }
                    };
                    if let Some(scheme) = &timestamp {
                        min_replay_window_secs = scheme
                            .tolerance_secs
                            .saturating_mul(2)
                            .saturating_add(REPLAY_WINDOW_MARGIN_SECS);
                    }
                    let secret =
                        resolve_secret(&src.name, secret_env, &mut lookup_env, &mut errors);
                    secret.map(|bytes| ResolvedAuth::HmacSha256 {
                        secret: bytes,
                        header: header.to_ascii_lowercase(),
                        prefix: prefix.clone(),
                        timestamp,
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
                    let secret = secret.filter(|bytes| {
                        let fits = bytes.len() <= MAX_BEARER_TOKEN_BYTES;
                        if !fits {
                            errors.push(format!(
                                "webhook source '{}' bearer token must be at most {MAX_BEARER_TOKEN_BYTES} bytes",
                                src.name
                            ));
                        }
                        fits
                    });
                    secret.map(|bytes| ResolvedAuth::Bearer {
                        token_digest: bearer_token_digest(&bytes),
                        header: header_name,
                        require_bearer_prefix,
                    })
                }
            };

            let replay_by_default = matches!(src.auth, Some(WebhookAuthConfig::HmacSha256 { .. }))
                || src.delivery_id_header.is_some();
            let replay_window_secs = src.replay_window_secs.unwrap_or(if replay_by_default {
                DEFAULT_REPLAY_WINDOW_SECS.max(min_replay_window_secs)
            } else {
                0
            });
            if replay_window_secs > MAX_REPLAY_WINDOW_SECS {
                errors.push(format!(
                    "webhook source '{}' replay_window_secs must be <= {MAX_REPLAY_WINDOW_SECS}",
                    src.name
                ));
            }
            if replay_window_secs == 0 && src.delivery_id_header.is_some() {
                errors.push(format!(
                    "webhook source '{}' sets delivery_id_header but replay_window_secs = 0",
                    src.name
                ));
            }
            if replay_window_secs < min_replay_window_secs {
                errors.push(format!(
                    "webhook source '{}' replay_window_secs must be >= {min_replay_window_secs} \
                     (twice timestamp_tolerance_secs plus {REPLAY_WINDOW_MARGIN_SECS}) for a \
                     timestamp-signed source",
                    src.name
                ));
            }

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
                        delivery_id_header: src
                            .delivery_id_header
                            .as_ref()
                            .map(|h| h.to_ascii_lowercase()),
                        replay: (replay_window_secs > 0).then(|| {
                            Mutex::new(ReplayMemory::new(
                                Duration::from_secs(replay_window_secs),
                                REPLAY_MEMORY_MAX_KEYS,
                            ))
                        }),
                    },
                );
            }
        }

        if errors.is_empty() {
            // One pre-authentication body cap for every path, so the size at which a request is
            // refused does not reveal whether a source exists or what its own cap is.
            let listener_max_body_bytes = sources
                .values()
                .map(|s| s.max_body_bytes)
                .fold(self.max_body_bytes, usize::max);
            Ok(ResolvedWebhookConfig {
                sources,
                listener_max_body_bytes,
                limits: WebhookLimits {
                    max_connections: self.max_connections,
                    max_connections_per_peer: self.max_connections_per_peer,
                    header_read_timeout: Duration::from_secs(self.header_read_timeout_secs),
                    body_read_timeout: Duration::from_secs(self.body_read_timeout_secs),
                    connection_timeout: Duration::from_secs(self.connection_timeout_secs),
                },
                failed_auth: FailedAuthLimiter::new(
                    self.auth_failure_limit_max_requests,
                    Duration::from_secs(self.auth_failure_limit_window_secs),
                    FAILED_AUTH_MAX_TRACKED_PEERS,
                ),
            })
        } else {
            Err(errors)
        }
    }
}

/// Connection-level bounds of the listener. Taken from [`WebhookConfig`]; override with
/// [`WebhookServer::with_limits`] (tests use sub-second timeouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookLimits {
    /// Maximum concurrently served connections.
    pub max_connections: usize,
    /// Maximum concurrently served connections from one peer address; `0` for no per-peer cap.
    pub max_connections_per_peer: usize,
    /// Time a client has to send its request headers.
    pub header_read_timeout: Duration,
    /// Time a client has to send its request body.
    pub body_read_timeout: Duration,
    /// Overall lifetime of one connection.
    pub connection_timeout: Duration,
}

/// One piece of a timestamp-signed message layout.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignedPart {
    Literal(Vec<u8>),
    Timestamp,
    Body,
}

/// How a timestamp-signed sender builds the message it signs.
#[derive(Debug)]
struct TimestampScheme {
    header: String,
    layout: Vec<SignedPart>,
    tolerance_secs: u64,
}

fn resolve_timestamp_scheme(
    timestamp_header: Option<&str>,
    signed_payload: Option<&str>,
    tolerance_secs: Option<u64>,
) -> Result<Option<TimestampScheme>, String> {
    let (header, template) = match (timestamp_header, signed_payload) {
        (None, None) => {
            return if tolerance_secs.is_some() {
                Err("sets auth.timestamp_tolerance_secs without auth.timestamp_header".into())
            } else {
                Ok(None)
            };
        }
        (Some(_), None) => {
            return Err(
                "sets auth.timestamp_header without auth.signed_payload (e.g. \"v0:{timestamp}:{body}\")"
                    .into(),
            );
        }
        (None, Some(_)) => {
            return Err("sets auth.signed_payload without auth.timestamp_header".into());
        }
        (Some(header), Some(template)) => (header, template),
    };
    if header.trim().is_empty() || header.parse::<hyper::header::HeaderName>().is_err() {
        return Err(format!("has invalid auth.timestamp_header '{header}'"));
    }
    let tolerance_secs = tolerance_secs.unwrap_or(DEFAULT_TIMESTAMP_TOLERANCE_SECS);
    if tolerance_secs == 0 {
        return Err("auth.timestamp_tolerance_secs must be >= 1".into());
    }
    let layout = parse_signed_payload(template).ok_or_else(|| {
        format!(
            "has invalid auth.signed_payload '{template}' ({{timestamp}} and {{body}} must each appear exactly once)"
        )
    })?;
    Ok(Some(TimestampScheme {
        header: header.to_ascii_lowercase(),
        layout,
        tolerance_secs,
    }))
}

/// Split a `signed_payload` template into literals and the two placeholders.
fn parse_signed_payload(template: &str) -> Option<Vec<SignedPart>> {
    const TIMESTAMP: &str = "{timestamp}";
    const BODY: &str = "{body}";
    if template.matches(TIMESTAMP).count() != 1 || template.matches(BODY).count() != 1 {
        return None;
    }
    let mut parts = Vec::new();
    let mut rest = template;
    while !rest.is_empty() {
        let next = [(TIMESTAMP, SignedPart::Timestamp), (BODY, SignedPart::Body)]
            .into_iter()
            .filter_map(|(token, part)| rest.find(token).map(|at| (at, token, part)))
            .min_by_key(|(at, _, _)| *at);
        let Some((at, token, part)) = next else {
            parts.push(SignedPart::Literal(rest.as_bytes().to_vec()));
            break;
        };
        if at > 0 {
            parts.push(SignedPart::Literal(rest.as_bytes()[..at].to_vec()));
        }
        parts.push(part);
        rest = &rest[at + token.len()..];
    }
    Some(parts)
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
        timestamp: Option<TimestampScheme>,
    },
    Bearer {
        /// [`bearer_token_digest`] of the configured token.
        token_digest: [u8; 32],
        header: String,
        require_bearer_prefix: bool,
    },
}

impl fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HmacSha256 {
                header,
                prefix,
                timestamp,
                ..
            } => f
                .debug_struct("HmacSha256")
                .field("header", header)
                .field("prefix", prefix)
                .field("timestamp", timestamp)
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

/// Result of checking a request's credential.
#[derive(Debug, PartialEq, Eq)]
enum AuthOutcome {
    /// The credential is valid. `replay_digest` identifies the signed message (the MAC for HMAC
    /// sources, the body digest for bearer sources) for the replay memory.
    Verified { replay_digest: [u8; 32] },
    /// The signature is valid but the signed timestamp is outside the tolerance.
    StaleTimestamp,
    /// Missing, malformed or wrong credential.
    Invalid,
}

/// Key for the MAC computed over requests that have no HMAC secret to check against (unknown
/// source, bearer source), so every request costs one MAC over its body whatever it targets.
const DECOY_MAC_KEY: &[u8] = b"bee-webhook-decoy";

fn decoy_mac(body: &[u8]) {
    std::hint::black_box(hmac_sha256(DECOY_MAC_KEY, body));
}

/// Digest a bearer token for comparison. The work is the same for every input: the token's
/// length and exactly [`MAX_BEARER_TOKEN_BYTES`] bytes (the token, cut or zero-padded to that
/// size) are hashed. The length is part of the digest, so a longer token never matches a
/// configured one, which is at most that long.
fn bearer_token_digest(token: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; MAX_BEARER_TOKEN_BYTES];
    let used = token.len().min(MAX_BEARER_TOKEN_BYTES);
    padded[..used].copy_from_slice(&token[..used]);
    let mut hasher = Sha256::new();
    hasher.update((token.len() as u64).to_le_bytes());
    hasher.update(padded);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// The bearer digest computed for requests that have no bearer token to check (unknown source,
/// HMAC source), so every request costs one whatever it targets.
fn decoy_bearer_digest() {
    std::hint::black_box(bearer_token_digest(&[]));
}

impl ResolvedAuth {
    fn verify(&self, headers: &HeaderMap, body: &[u8], now_unix: i64) -> AuthOutcome {
        match self {
            Self::HmacSha256 {
                secret,
                header,
                prefix,
                timestamp,
            } => {
                let provided_mac = headers
                    .get(header.as_str())
                    .and_then(|v| v.to_str().ok())
                    .and_then(|raw_val| match prefix.as_deref() {
                        Some(pfx) if !pfx.is_empty() => raw_val.strip_prefix(pfx),
                        _ => Some(raw_val),
                    })
                    .and_then(decode_hex_32);
                decoy_bearer_digest();
                let signed_timestamp = timestamp.as_ref().and_then(|scheme| {
                    let value = headers.get(scheme.header.as_str())?;
                    // Checked on the raw value so an oversized header is not scanned at all.
                    if value.len() > MAX_TIMESTAMP_HEADER_BYTES {
                        return None;
                    }
                    let raw = value.to_str().ok()?.trim();
                    let digits_only = !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit());
                    let unix = digits_only.then(|| raw.parse::<i64>().ok()).flatten()?;
                    Some((raw, unix))
                });
                // The MAC is computed even when a header is missing or malformed, so a rejected
                // request costs the same whatever was wrong with it.
                let expected_mac = match timestamp {
                    None => hmac_sha256(secret, body),
                    Some(scheme) => {
                        let ts = signed_timestamp.map_or("", |(raw, _)| raw);
                        let parts: Vec<&[u8]> = scheme
                            .layout
                            .iter()
                            .map(|part| match part {
                                SignedPart::Literal(bytes) => bytes.as_slice(),
                                SignedPart::Timestamp => ts.as_bytes(),
                                SignedPart::Body => body,
                            })
                            .collect();
                        hmac_sha256_parts(secret, &parts)
                    }
                };
                let mac_ok = constant_time_eq_32(&expected_mac, &provided_mac.unwrap_or([0u8; 32]))
                    & provided_mac.is_some();
                if !mac_ok {
                    return AuthOutcome::Invalid;
                }
                if let Some(scheme) = timestamp {
                    let Some((_, signed_unix)) = signed_timestamp else {
                        return AuthOutcome::Invalid;
                    };
                    if now_unix.abs_diff(signed_unix) > scheme.tolerance_secs {
                        return AuthOutcome::StaleTimestamp;
                    }
                }
                AuthOutcome::Verified {
                    replay_digest: expected_mac,
                }
            }
            Self::Bearer {
                token_digest,
                header,
                require_bearer_prefix,
            } => {
                decoy_mac(body);
                // A missing or malformed header is digested as an empty token, so the work does
                // not depend on what the caller sent.
                let token = headers
                    .get(header.as_str())
                    .and_then(|v| v.to_str().ok())
                    .and_then(|raw_val| {
                        if *require_bearer_prefix {
                            raw_val.strip_prefix("Bearer ")
                        } else {
                            Some(raw_val)
                        }
                    });
                let provided_digest = bearer_token_digest(token.unwrap_or("").as_bytes());
                if constant_time_eq_32(token_digest, &provided_digest) & token.is_some() {
                    AuthOutcome::Verified {
                        replay_digest: sha256_array(body),
                    }
                } else {
                    AuthOutcome::Invalid
                }
            }
        }
    }
}

/// What a source remembers about a delivery it accepted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ReplayKey {
    /// Digest of the signed message.
    Digest([u8; 32]),
    /// Sender-assigned delivery ID (unsigned).
    DeliveryId(String),
}

/// The keys one request reserved in a [`ReplayMemory`], for giving them back.
#[derive(Debug)]
struct ReplayReservation {
    seqs: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum ReplayError {
    Duplicate,
    Full,
}

/// Bounded, time-windowed memory of deliveries seen by one source.
///
/// `seen` and `order` always describe the same set of live keys: every key in `seen` has exactly
/// one entry in `order`, under the sequence number `seen` holds for it, and the reverse.
/// Capacity is therefore counted on live keys only.
#[derive(Debug)]
struct ReplayMemory {
    window: Duration,
    max_keys: usize,
    /// Live key -> sequence number of the reservation that holds it.
    seen: HashMap<ReplayKey, u64>,
    /// Live reservations in the order they were made, for expiry.
    order: BTreeMap<u64, (Instant, ReplayKey)>,
    next_seq: u64,
    /// Latest time passed to `reserve`. Times are clamped to it so `order` is chronological even
    /// when two requests sample the clock in one order and take the lock in the other.
    latest: Option<Instant>,
}

impl ReplayMemory {
    fn new(window: Duration, max_keys: usize) -> Self {
        Self {
            window,
            max_keys: max_keys.max(1),
            seen: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
            latest: None,
        }
    }

    fn forget_oldest(&mut self) {
        if let Some((_, (_, key))) = self.order.pop_first() {
            self.seen.remove(&key);
        }
    }

    /// Reserve a delivery atomically. Capacity pressure must never shorten the replay window.
    fn reserve(
        &mut self,
        now: Instant,
        keys: &[ReplayKey],
    ) -> Result<ReplayReservation, ReplayError> {
        let now = self.latest.map_or(now, |latest| latest.max(now));
        self.latest = Some(now);
        while let Some((_, (at, _))) = self.order.first_key_value() {
            if now.duration_since(*at) < self.window {
                break;
            }
            self.forget_oldest();
        }
        if keys.iter().any(|key| self.seen.contains_key(key)) {
            return Err(ReplayError::Duplicate);
        }
        // A request carries at most a digest and a delivery ID.
        let needed = keys
            .iter()
            .enumerate()
            .filter(|(i, k)| !keys[..*i].contains(k))
            .count();
        if needed > self.max_keys.saturating_sub(self.order.len()) {
            return Err(ReplayError::Full);
        }
        let mut seqs = Vec::with_capacity(needed);
        for key in keys {
            if self.seen.contains_key(key) {
                // The same key twice in one request: one reservation holds it.
                continue;
            }
            let seq = self.next_seq;
            self.next_seq += 1;
            self.seen.insert(key.clone(), seq);
            self.order.insert(seq, (now, key.clone()));
            seqs.push(seq);
        }
        debug_assert_eq!(self.seen.len(), self.order.len());
        Ok(ReplayReservation { seqs })
    }

    /// Forget what `reservation` recorded: the delivery was turned away for a reason its sender
    /// is expected to retry, so the retry must not be treated as a replay. Only this
    /// reservation's own entries are removed; a key that has since expired, been evicted or been
    /// reserved again by another request is left alone.
    fn release(&mut self, reservation: &ReplayReservation) {
        for seq in &reservation.seqs {
            if let Some((_, key)) = self.order.remove(seq) {
                self.seen.remove(&key);
            }
        }
        debug_assert_eq!(self.seen.len(), self.order.len());
    }
}

/// Peer identity for the failed-request limiter: the IPv4 address, or the /64 of an IPv6 address
/// (one host usually controls a whole /64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PeerKey {
    V4(u32),
    V6Prefix(u64),
}

impl PeerKey {
    fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4(u32::from(v4)),
            IpAddr::V6(v6) => Self::V6Prefix((u128::from(v6) >> 64) as u64),
        }
    }
}

/// Fixed-window count of failed requests per peer. It is separate from the per-source rate
/// limit and keyed by peer, so failures from one address cannot use up a source's window or
/// block authenticated senders at other addresses.
#[derive(Debug)]
struct FailedAuthLimiter {
    /// `0` disables the limiter.
    max_failures: u32,
    window: Duration,
    /// Most peers tracked at once.
    max_tracked: usize,
    peers: Mutex<HashMap<PeerKey, (Instant, u32)>>,
}

impl FailedAuthLimiter {
    fn new(max_failures: u32, window: Duration, max_tracked: usize) -> Self {
        Self {
            max_failures,
            window,
            max_tracked: max_tracked.max(1),
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// True when `peer` has used up its failure budget for the current window.
    fn is_blocked(&self, peer: PeerKey, now: Instant) -> bool {
        if self.max_failures == 0 {
            return false;
        }
        let Ok(peers) = self.peers.lock() else {
            return true;
        };
        peers.get(&peer).is_some_and(|(started, count)| {
            now.duration_since(*started) < self.window && *count >= self.max_failures
        })
    }

    fn record_failure(&self, peer: PeerKey, now: Instant) {
        if self.max_failures == 0 {
            return;
        }
        let Ok(mut peers) = self.peers.lock() else {
            return;
        };
        if !peers.contains_key(&peer) && peers.len() >= self.max_tracked {
            let window = self.window;
            peers.retain(|_, (started, _)| now.duration_since(*started) < window);
            if peers.len() >= self.max_tracked {
                self.evict_some(&mut peers);
            }
        }
        let slot = peers.entry(peer).or_insert((now, 0));
        if now.duration_since(slot.0) >= self.window {
            *slot = (now, 0);
        }
        slot.1 = slot.1.saturating_add(1);
    }

    /// Make room when every tracked peer is still inside its window. Memory stays bounded even
    /// against a caller with that many addresses, without lifting the block on everyone: a
    /// sixteenth of the entries go, peers that are not blocked before blocked ones, and the
    /// oldest window first within each group. Evicting a batch keeps the cost of this scan off
    /// most requests.
    fn evict_some(&self, peers: &mut HashMap<PeerKey, (Instant, u32)>) {
        let batch = (self.max_tracked / 16).max(1).min(peers.len());
        if batch == 0 {
            return;
        }
        let mut candidates: Vec<(bool, Instant, PeerKey)> = peers
            .iter()
            .map(|(peer, (started, count))| (*count >= self.max_failures, *started, *peer))
            .collect();
        candidates
            .select_nth_unstable_by_key(batch - 1, |(blocked, started, _)| (*blocked, *started));
        for (_, _, peer) in &candidates[..batch] {
            peers.remove(peer);
        }
    }
}

/// Count of connections being served per peer, so one address cannot hold every slot.
#[derive(Debug, Default)]
struct PeerConnections {
    counts: Mutex<HashMap<PeerKey, usize>>,
}

impl PeerConnections {
    /// Count one more connection for `peer` unless it already has `max_per_peer` (`0`: no cap).
    /// The count is given back when the guard is dropped.
    fn try_acquire(self: &Arc<Self>, peer: PeerKey, max_per_peer: usize) -> Option<PeerConnection> {
        let mut counts = self.counts.lock().ok()?;
        let count = counts.entry(peer).or_insert(0);
        if max_per_peer != 0 && *count >= max_per_peer {
            return None;
        }
        *count += 1;
        Some(PeerConnection {
            connections: self.clone(),
            peer,
        })
    }
}

/// One counted connection of a peer.
struct PeerConnection {
    connections: Arc<PeerConnections>,
    peer: PeerKey,
}

impl Drop for PeerConnection {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.connections.counts.lock() {
            if let Some(count) = counts.get_mut(&self.peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&self.peer);
                }
            }
        }
    }
}

/// Decrements the served-connection gauge when a connection ends.
struct ActiveConnection(Arc<AtomicUsize>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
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
    delivery_id_header: Option<String>,
    /// `None` when replay memory is off for this source.
    replay: Option<Mutex<ReplayMemory>>,
}

impl ResolvedWebhookSource {
    /// Admit an authenticated request against the per-source sliding-window rate limiter.
    fn check_rate_limit(&self, now: Instant) -> bool {
        let Ok(mut window) = self.rate_window.lock() else {
            return false;
        };
        // Keep the window chronological when two requests sample the clock in one order and
        // take the lock in the other.
        let now = window.back().map_or(now, |&latest| latest.max(now));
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
    listener_max_body_bytes: usize,
    limits: WebhookLimits,
    failed_auth: FailedAuthLimiter,
}

impl ResolvedWebhookConfig {
    /// Connection-level bounds resolved from the config.
    pub fn limits(&self) -> WebhookLimits {
        self.limits
    }
}

/// Isolated HTTP/1.1 external webhook ingress server.
pub struct WebhookServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    limits: WebhookLimits,
    active_connections: Arc<AtomicUsize>,
    state: Arc<WebhookServerState>,
}

struct WebhookServerState {
    config: ResolvedWebhookConfig,
    event_route_counts: Arc<HashMap<String, usize>>,
    event_tx: mpsc::Sender<IncomingWebhookEvent>,
    /// The system clocks, except in tests.
    clock: crate::clock::SharedClock,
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
            limits: config.limits,
            active_connections: Arc::new(AtomicUsize::new(0)),
            state: Arc::new(WebhookServerState {
                config,
                event_route_counts,
                event_tx,
                clock: crate::clock::SystemClock::shared(),
            }),
        })
    }

    /// Actual bound socket address (useful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Number of accepted connections being served right now. The handle stays valid while the
    /// server runs, so a caller (or a test) can observe the listener from outside.
    pub fn active_connections(&self) -> Arc<AtomicUsize> {
        self.active_connections.clone()
    }

    /// Replace the connection-level bounds taken from the config. Zero values are raised to the
    /// smallest usable bound, except `max_connections_per_peer`, where `0` means no per-peer cap.
    pub fn with_limits(mut self, limits: WebhookLimits) -> Self {
        const MIN_TIMEOUT: Duration = Duration::from_millis(1);
        self.limits = WebhookLimits {
            max_connections: limits.max_connections.max(1),
            max_connections_per_peer: limits.max_connections_per_peer,
            header_read_timeout: limits.header_read_timeout.max(MIN_TIMEOUT),
            body_read_timeout: limits.body_read_timeout.max(MIN_TIMEOUT),
            connection_timeout: limits.connection_timeout.max(MIN_TIMEOUT),
        };
        self
    }

    /// Run the HTTP/1.1 accept loop until `shutdown_rx` signals `true`.
    ///
    /// At most `max_connections` connections are served at once; a slot is taken before
    /// `accept`, so further connections wait in the listen backlog. A connection from a peer
    /// that already has `max_connections_per_peer` open is closed at once. Each connection
    /// serves one request (no keep-alive) and is dropped at `connection_timeout` whatever state
    /// it is in; one that ends by a timeout or an error before a complete request head arrived
    /// counts as a failed attempt for its peer.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), String> {
        let limits = self.limits;
        let slots = Arc::new(Semaphore::new(limits.max_connections));
        let peer_connections = Arc::new(PeerConnections::default());
        // Accept errors since the last successful accept; only the first of a burst is logged.
        let mut accept_errors_in_burst: u64 = 0;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let slot = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    continue;
                }
                slot = slots.clone().acquire_owned() => match slot {
                    Ok(slot) => slot,
                    Err(_) => break,
                },
            };
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            if accept_errors_in_burst > 0 {
                                eprintln!(
                                    "bee webhook: accepting connections again after {accept_errors_in_burst} failed accept(s)"
                                );
                                accept_errors_in_burst = 0;
                            }
                            let peer_key = PeerKey::from_ip(peer.ip());
                            let Some(peer_connection) = peer_connections
                                .try_acquire(peer_key, limits.max_connections_per_peer)
                            else {
                                // This peer holds its share of the slots already. Dropping the
                                // stream closes it; the slot goes back for another peer.
                                continue;
                            };
                            self.active_connections.fetch_add(1, Ordering::SeqCst);
                            let active = ActiveConnection(self.active_connections.clone());
                            let state = self.state.clone();
                            tokio::spawn(async move {
                                let _held = (slot, peer_connection, active);
                                let io = TokioIo::new(stream);
                                let request_seen = Arc::new(AtomicBool::new(false));
                                let seen = request_seen.clone();
                                let service_state = state.clone();
                                let service = service_fn(move |req| {
                                    seen.store(true, Ordering::SeqCst);
                                    let st = service_state.clone();
                                    async move {
                                        Ok::<_, std::convert::Infallible>(
                                            handle_request(req, st, peer, limits.body_read_timeout)
                                                .await,
                                        )
                                    }
                                });
                                let connection = http1::Builder::new()
                                    .timer(TokioTimer::new())
                                    .header_read_timeout(limits.header_read_timeout)
                                    .keep_alive(false)
                                    .serve_connection(io, service);
                                // On the deadline the connection is dropped, closing the socket.
                                let ended =
                                    tokio::time::timeout(limits.connection_timeout, connection)
                                        .await;
                                // Header read timeout, overall deadline or a broken request
                                // head: the peer held a slot without making a request. (A
                                // connection closed cleanly before sending anything is not
                                // counted; TCP health checks do that.)
                                let clean = matches!(ended, Ok(Ok(())));
                                if !clean && !request_seen.load(Ordering::SeqCst) {
                                    let now = state.clock.now_instant();
                                    state.config.failed_auth.record_failure(peer_key, now);
                                }
                            });
                        }
                        Err(e) => {
                            // Transient accept error (e.g. EMFILE): back off briefly without
                            // killing the server.
                            if accept_errors_in_burst == 0 {
                                eprintln!(
                                    "bee webhook: cannot accept connection: {e} (retrying; further errors are not logged until accepts succeed)"
                                );
                            }
                            accept_errors_in_burst = accept_errors_in_burst.saturating_add(1);
                            drop(slot);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_request<B>(
    req: Request<B>,
    state: Arc<WebhookServerState>,
    peer: SocketAddr,
    body_read_timeout: Duration,
) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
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

    // Everything from here to the authentication check behaves identically whether or not
    // `source_name` is configured: same limits, same work, same responses.
    let config = &state.config;
    let peer_key = PeerKey::from_ip(peer.ip());
    // A failure is recorded at the time it is detected, which can be a body timeout later than
    // the request started.
    let failed = |status: StatusCode, error: &str| {
        config
            .failed_auth
            .record_failure(peer_key, state.clock.now_instant());
        json_response(status, json!({"error": error}))
    };

    // 3. A peer that keeps failing is refused before its body is read. This limiter is separate
    //    from the per-source rate limit, which only authenticated requests are charged to.
    if config
        .failed_auth
        .is_blocked(peer_key, state.clock.now_instant())
    {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "too many failed requests"}),
        );
    }

    // 4. Reject declared oversized bodies up front, then enforce the hard streaming byte cap and
    //    the body read timeout. The cap here is listener-wide; the source's own cap is applied
    //    after authentication.
    let pre_auth_max_body_bytes = config.listener_max_body_bytes;
    if let Some(cl_val) = req.headers().get(CONTENT_LENGTH) {
        if let Ok(cl_str) = cl_val.to_str() {
            if let Ok(len) = cl_str.trim().parse::<usize>() {
                if len > pre_auth_max_body_bytes {
                    return failed(StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
                }
            }
        }
    }

    let (parts, body) = req.into_parts();
    let limited = Limited::new(body, pre_auth_max_body_bytes);
    let body_bytes = match tokio::time::timeout(body_read_timeout, limited.collect()).await {
        Err(_elapsed) => {
            return failed(
                StatusCode::REQUEST_TIMEOUT,
                "timed out reading request body",
            );
        }
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(err)) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                return failed(StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
            }
            return failed(StatusCode::BAD_REQUEST, "failed to read request body");
        }
    };

    // The time of this request, on both clocks, taken once the body is in: reading it can take
    // up to the body timeout, and everything below (timestamp tolerance, replay memory, rate
    // limit) must be judged at the time it happens.
    let now = state.clock.now();

    // 5. Constant-time authentication verification (HMAC-SHA256 or Bearer). An unknown source is
    //    answered exactly like a wrong credential, after the same work.
    let source = config.sources.get(source_name);
    let outcome = match source {
        Some(source) => source
            .auth
            .verify(&parts.headers, &body_bytes, now.unix_secs),
        None => {
            decoy_mac(&body_bytes);
            decoy_bearer_digest();
            AuthOutcome::Invalid
        }
    };
    let (source, replay_digest) = match (source, outcome) {
        (Some(source), AuthOutcome::Verified { replay_digest }) => (source, replay_digest),
        (_, AuthOutcome::StaleTimestamp) => {
            return failed(
                StatusCode::UNAUTHORIZED,
                "signed timestamp outside tolerance",
            );
        }
        _ => return failed(StatusCode::UNAUTHORIZED, "unauthorized"),
    };

    // From here on the request is authenticated. A request that is refused as malformed still
    // counts as a failed attempt for its peer: the event header, the delivery ID and (for
    // body-only signatures) everything but the body are outside the MAC, so a captured request
    // can be made malformed at will.

    // 6. The source's own body cap.
    if body_bytes.len() > source.max_body_bytes {
        return failed(StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
    }

    // 7. Replay check, before validation and the rate limit so a replayed capture cannot use up
    //    the source's window. A repeat counts as a failed request for the peer.
    let mut reservation = None;
    if let Some(memory) = &source.replay {
        let mut replay_keys = vec![ReplayKey::Digest(replay_digest)];
        if let Some(header) = &source.delivery_id_header {
            let delivery_id = parts
                .headers
                .get(header.as_str())
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|id| !id.is_empty() && id.len() <= MAX_DELIVERY_ID_BYTES);
            let Some(delivery_id) = delivery_id else {
                return failed(
                    StatusCode::BAD_REQUEST,
                    "missing or invalid delivery id header",
                );
            };
            replay_keys.push(ReplayKey::DeliveryId(delivery_id.to_string()));
        }
        let result = memory
            .lock()
            .map_err(|_| ReplayError::Full)
            .and_then(|mut memory| memory.reserve(now.instant, &replay_keys));
        reservation = match result {
            Ok(held) => Some(held),
            Err(ReplayError::Duplicate) => {
                return failed(StatusCode::CONFLICT, "duplicate delivery")
            }
            Err(ReplayError::Full) => {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "replay memory unavailable; retry later"}),
                )
            }
        };
    }

    match admit_authenticated(&state, source, &parts.headers, &body_bytes, now.instant) {
        Ok(response) => response,
        // Never valid, whoever sent it: it stays remembered, so the same signed message cannot
        // be sent again, with the unsigned parts repaired or not.
        Err(Rejected::Malformed(error)) => failed(StatusCode::BAD_REQUEST, error),
        // Turned away for a reason the sender is expected to retry with the identical request:
        // forget the delivery so the retry is not a replay.
        Err(Rejected::Retryable(response)) => {
            if let (Some(memory), Some(reservation)) = (&source.replay, &reservation) {
                if let Ok(mut memory) = memory.lock() {
                    memory.release(reservation);
                }
            }
            response
        }
    }
}

/// Why an authenticated, non-replayed request was not queued.
enum Rejected {
    /// The request can never be accepted as sent (`400`).
    Malformed(&'static str),
    /// The request is valid but there is no room for it now (`429`, `503`).
    Retryable(Response<Full<Bytes>>),
}

/// Validate, rate-limit and queue an authenticated, non-replayed request.
///
/// The order is what keeps the per-source rate limit for deliveries that can be queued:
/// validation that costs the source nothing comes first, then a place in the queue is claimed,
/// and only then is the rate limit charged.
#[allow(clippy::result_large_err)]
fn admit_authenticated(
    state: &WebhookServerState,
    source: &ResolvedWebhookSource,
    headers: &HeaderMap,
    body_bytes: &[u8],
    now: Instant,
) -> Result<Response<Full<Bytes>>, Rejected> {
    // 8. Derive logical event name.
    let event_name = source
        .resolve_event_name(headers)
        .map_err(Rejected::Malformed)?;

    // 9. Strict JSON body parsing.
    let payload: Value = serde_json::from_slice(body_bytes)
        .map_err(|_| Rejected::Malformed("request body must be valid JSON"))?;

    // 10. A place in the scheduler queue, claimed before the rate limit is charged so a full
    //     queue does not cost the sender part of its window.
    let Ok(queue_slot) = state.event_tx.try_reserve() else {
        return Err(Rejected::Retryable(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "scheduler queue full or unavailable"}),
        )));
    };

    // 11. Per-source sliding-window ingress rate limit (valid authenticated requests only).
    if !source.check_rate_limit(now) {
        return Err(Rejected::Retryable(json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate limit exceeded"}),
        )));
    }

    let matched_triggers = state
        .event_route_counts
        .get(&event_name)
        .copied()
        .unwrap_or(0);

    queue_slot.send(IncomingWebhookEvent {
        source: source.name.clone(),
        event_name: event_name.clone(),
        payload,
        received_at: None,
    });

    Ok(json_response(
        StatusCode::ACCEPTED,
        json!({
            "accepted": true,
            "source": source.name,
            "event": event_name,
            "matched_triggers": matched_triggers,
        }),
    ))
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
    hmac_sha256_parts(key, &[message])
}

/// HMAC-SHA256 over the concatenation of `parts`, without building the concatenation.
fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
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
    for part in parts {
        inner.update(part);
    }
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

    const HMAC_SOURCE: &str = r#"
        [[sources]]
        name = "github"
        event = "github.push"
        [sources.auth]
        kind = "hmac_sha256"
        secret_env = "S"
        header = "X-Hub-Signature-256"
    "#;

    fn resolve(toml_text: &str) -> Result<ResolvedWebhookConfig, Vec<String>> {
        WebhookConfig::from_toml(toml_text)
            .unwrap()
            .resolve_with_env(|_| Some("secret".into()))
    }

    #[test]
    fn existing_configs_resolve_with_new_defaults() {
        let cfg = resolve(HMAC_SOURCE).unwrap();
        assert_eq!(
            cfg.limits(),
            WebhookLimits {
                max_connections: DEFAULT_MAX_CONNECTIONS,
                max_connections_per_peer: DEFAULT_MAX_CONNECTIONS_PER_PEER,
                header_read_timeout: Duration::from_secs(DEFAULT_HEADER_READ_TIMEOUT_SECS),
                body_read_timeout: Duration::from_secs(DEFAULT_BODY_READ_TIMEOUT_SECS),
                connection_timeout: Duration::from_secs(DEFAULT_CONNECTION_TIMEOUT_SECS),
            }
        );
        // HMAC sources remember deliveries by default; plain bearer sources do not.
        assert!(cfg.sources["github"].replay.is_some());
        let bearer = resolve(
            r#"
            [[sources]]
            name = "ci"
            event = "ci.completed"
            [sources.auth]
            kind = "bearer"
            secret_env = "S"
            "#,
        )
        .unwrap();
        assert!(bearer.sources["ci"].replay.is_none());
    }

    #[test]
    fn replay_and_timestamp_options_are_validated() {
        let with_auth = |extra_source: &str, extra_auth: &str| {
            format!(
                r#"
                [[sources]]
                name = "s"
                event = "s.event"
                {extra_source}
                [sources.auth]
                kind = "hmac_sha256"
                secret_env = "S"
                header = "X-Sig"
                {extra_auth}
                "#
            )
        };
        let err_of = |extra_source: &str, extra_auth: &str| {
            resolve(&with_auth(extra_source, extra_auth))
                .unwrap_err()
                .join("; ")
        };

        assert!(
            err_of("delivery_id_header = \"X-Id\"\nreplay_window_secs = 0", "")
                .contains("delivery_id_header")
        );
        assert!(err_of("", "timestamp_header = \"X-Ts\"").contains("signed_payload"));
        assert!(err_of("", "signed_payload = \"{timestamp}.{body}\"").contains("timestamp_header"));
        assert!(err_of(
            "",
            "timestamp_header = \"X-Ts\"\nsigned_payload = \"{body}\""
        )
        .contains("exactly once"));
        // The replay memory must outlast the period a signed timestamp stays acceptable, which
        // is one second more than twice the tolerance: exactly twice is refused.
        assert!(err_of(
            "replay_window_secs = 600",
            "timestamp_header = \"X-Ts\"\nsigned_payload = \"{timestamp}.{body}\""
        )
        .contains("twice timestamp_tolerance_secs plus 60"));
        assert!(resolve(&with_auth(
            "replay_window_secs = 660",
            "timestamp_header = \"X-Ts\"\nsigned_payload = \"{timestamp}.{body}\""
        ))
        .is_ok());

        let ok = resolve(&with_auth(
            "",
            "timestamp_header = \"X-Ts\"\nsigned_payload = \"{timestamp}.{body}\"\ntimestamp_tolerance_secs = 900",
        ))
        .unwrap();
        let memory = ok.sources["s"].replay.as_ref().unwrap().lock().unwrap();
        assert_eq!(memory.window, Duration::from_secs(1860));
        // Strictly longer than the 2 * 900 + 1 seconds a timestamp can stay acceptable.
        assert!(memory.window > Duration::from_secs(2 * 900 + 1));
    }

    #[test]
    fn signed_payload_template_is_split_into_parts() {
        assert_eq!(
            parse_signed_payload("v0:{timestamp}:{body}").unwrap(),
            vec![
                SignedPart::Literal(b"v0:".to_vec()),
                SignedPart::Timestamp,
                SignedPart::Literal(b":".to_vec()),
                SignedPart::Body,
            ]
        );
        assert_eq!(
            parse_signed_payload("{body}{timestamp}").unwrap(),
            vec![SignedPart::Body, SignedPart::Timestamp]
        );
        assert!(parse_signed_payload("{timestamp}{timestamp}{body}").is_none());
        assert_eq!(
            hmac_sha256_parts(b"k", &[b"v0:", b"17", b":", b"{}"]),
            hmac_sha256(b"k", b"v0:17:{}")
        );
    }

    #[test]
    fn replay_memory_is_windowed_bounded_and_releasable() {
        let t0 = Instant::now();
        let key = |n: u8| ReplayKey::Digest([n; 32]);
        let mut memory = ReplayMemory::new(Duration::from_secs(10), 2);

        assert!(memory.reserve(t0, &[key(1)]).is_ok());
        assert!(memory
            .reserve(t0 + Duration::from_secs(9), &[key(1)])
            .is_err());
        // A repeat of any one key refuses the whole delivery and records nothing.
        assert!(memory.reserve(t0, &[key(2), key(1)]).is_err());
        assert!(memory.reserve(t0, &[key(2)]).is_ok());
        // Expired after the window.
        let again = memory
            .reserve(t0 + Duration::from_secs(10), &[key(1)])
            .unwrap();

        // Released keys can be reserved again straight away.
        memory.release(&again);
        assert!(memory
            .reserve(t0 + Duration::from_secs(11), &[key(1)])
            .is_ok());

        let t1 = t0 + Duration::from_secs(100);
        let mut memory = ReplayMemory::new(Duration::from_secs(10), 2);
        memory.reserve(t1, &[key(1)]).unwrap();
        assert_eq!(
            memory.reserve(t1, &[key(2), key(3)]).unwrap_err(),
            ReplayError::Full
        );
        assert_eq!(memory.seen.len(), 1);
        memory.reserve(t1, &[key(2)]).unwrap();
        assert_eq!(
            memory.reserve(t1, &[key(3)]).unwrap_err(),
            ReplayError::Full
        );
        assert_eq!(
            memory.reserve(t1, &[key(1)]).unwrap_err(),
            ReplayError::Duplicate
        );
        memory
            .reserve(t1 + Duration::from_secs(10), &[key(3)])
            .unwrap();
    }

    #[test]
    fn released_reservations_do_not_evict_live_replay_keys() {
        let t0 = Instant::now();
        let key = |n: u16| {
            let mut digest = [0u8; 32];
            digest[..2].copy_from_slice(&n.to_be_bytes());
            ReplayKey::Digest(digest)
        };
        let mut memory = ReplayMemory::new(Duration::from_secs(300), 4);

        // One accepted delivery, then far more reserve-and-release rounds than the memory holds
        // (requests that authenticated and were then turned away).
        assert!(memory.reserve(t0, &[key(0)]).is_ok());
        for n in 1..=100 {
            let turned_away = memory.reserve(t0, &[key(n)]).unwrap();
            memory.release(&turned_away);
            assert_eq!(memory.order.len(), memory.seen.len());
        }
        assert_eq!(memory.seen.len(), 1);
        assert!(
            memory.reserve(t0, &[key(0)]).is_err(),
            "the accepted delivery must still be remembered"
        );
    }

    #[test]
    fn release_removes_only_its_own_reservation() {
        let t0 = Instant::now();
        let key = ReplayKey::DeliveryId("d-1".into());
        let mut memory = ReplayMemory::new(Duration::from_secs(10), 8);

        // Request A reserves and is turned away; request B then reserves the same key and is
        // accepted. A late or repeated release for A must not forget B's delivery.
        let a = memory.reserve(t0, std::slice::from_ref(&key)).unwrap();
        memory.release(&a);
        assert!(memory.reserve(t0, std::slice::from_ref(&key)).is_ok());
        memory.release(&a);
        assert!(memory.reserve(t0, std::slice::from_ref(&key)).is_err());

        // The same after A's reservation expired and the key was reserved afresh.
        let mut memory = ReplayMemory::new(Duration::from_secs(10), 8);
        let a = memory.reserve(t0, std::slice::from_ref(&key)).unwrap();
        let later = t0 + Duration::from_secs(10);
        assert!(memory.reserve(later, std::slice::from_ref(&key)).is_ok());
        memory.release(&a);
        assert!(memory.reserve(later, std::slice::from_ref(&key)).is_err());

        // A time earlier than one already seen does not put the order out of sequence.
        assert!(memory
            .reserve(t0, &[ReplayKey::DeliveryId("d-2".into())])
            .is_ok());
        let instants: Vec<Instant> = memory.order.values().map(|(at, _)| *at).collect();
        assert!(instants.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[test]
    fn failed_auth_limiter_counts_per_peer_and_window() {
        let t0 = Instant::now();
        let a = PeerKey::from_ip("192.0.2.1".parse().unwrap());
        let b = PeerKey::from_ip("192.0.2.2".parse().unwrap());
        let limiter = FailedAuthLimiter::new(2, Duration::from_secs(60), 1024);

        limiter.record_failure(a, t0);
        assert!(!limiter.is_blocked(a, t0));
        limiter.record_failure(a, t0);
        assert!(limiter.is_blocked(a, t0));
        assert!(!limiter.is_blocked(b, t0), "other peers are unaffected");
        assert!(!limiter.is_blocked(a, t0 + Duration::from_secs(60)));

        // IPv6 peers share a budget per /64; IPv4-mapped addresses count as IPv4.
        assert_eq!(
            PeerKey::from_ip("2001:db8:0:1::1".parse().unwrap()),
            PeerKey::from_ip("2001:db8:0:1:ffff::2".parse().unwrap())
        );
        assert_ne!(
            PeerKey::from_ip("2001:db8:0:1::1".parse().unwrap()),
            PeerKey::from_ip("2001:db8:0:2::1".parse().unwrap())
        );
        assert_eq!(PeerKey::from_ip("::ffff:192.0.2.1".parse().unwrap()), a);

        // Disabled with 0.
        let off = FailedAuthLimiter::new(0, Duration::from_secs(60), 1024);
        for _ in 0..100 {
            off.record_failure(a, t0);
        }
        assert!(!off.is_blocked(a, t0));
    }

    #[test]
    fn failed_auth_limiter_keeps_blocks_when_its_table_is_full() {
        let t0 = Instant::now();
        let peer = |n: u32| PeerKey::V4(0x0a00_0000 + n);
        let limiter = FailedAuthLimiter::new(2, Duration::from_secs(60), 32);

        // Two blocked peers, then many more addresses than the table holds, each failing once
        // inside the same window.
        for blocked in [peer(1), peer(2)] {
            limiter.record_failure(blocked, t0);
            limiter.record_failure(blocked, t0);
        }
        for n in 100..1100 {
            limiter.record_failure(peer(n), t0 + Duration::from_millis(u64::from(n)));
        }
        let now = t0 + Duration::from_secs(2);
        assert!(limiter.is_blocked(peer(1), now), "block lifted by a flood");
        assert!(limiter.is_blocked(peer(2), now), "block lifted by a flood");
        assert!(
            limiter.peers.lock().unwrap().len() <= 32,
            "table is bounded"
        );

        // With nothing but blocked peers the table still stays bounded, oldest window first.
        let limiter = FailedAuthLimiter::new(1, Duration::from_secs(60), 4);
        for n in 0..10 {
            limiter.record_failure(peer(n), t0 + Duration::from_millis(u64::from(n)));
        }
        assert!(limiter.peers.lock().unwrap().len() <= 4);
        assert!(limiter.is_blocked(peer(9), now));
        assert!(!limiter.is_blocked(peer(0), now));
    }

    #[test]
    fn peer_connections_are_counted_and_given_back() {
        let connections = Arc::new(PeerConnections::default());
        let a = PeerKey::V4(1);
        let b = PeerKey::V4(2);
        let first = connections.try_acquire(a, 2).unwrap();
        let _second = connections.try_acquire(a, 2).unwrap();
        assert!(connections.try_acquire(a, 2).is_none());
        assert!(connections.try_acquire(b, 2).is_some(), "another peer");
        drop(first);
        assert!(connections.try_acquire(a, 2).is_some());
        // 0 is no cap.
        let unlimited: Vec<_> = (0..100).map(|_| connections.try_acquire(b, 0)).collect();
        assert!(unlimited.iter().all(Option::is_some));
        drop(unlimited);
        assert!(!connections.counts.lock().unwrap().contains_key(&b));
    }

    #[test]
    fn bearer_digest_is_fixed_work_and_length_aware() {
        let exact = "t".repeat(MAX_BEARER_TOKEN_BYTES);
        let longer = "t".repeat(MAX_BEARER_TOKEN_BYTES + 1);
        // Cut to the same bytes, told apart by length.
        assert_ne!(
            bearer_token_digest(exact.as_bytes()),
            bearer_token_digest(longer.as_bytes())
        );
        assert_ne!(bearer_token_digest(b"a"), bearer_token_digest(b"a\0"));
        assert_eq!(bearer_token_digest(b"abc"), bearer_token_digest(b"abc"));

        // A configured token past the bound is refused up front.
        let config = WebhookConfig::from_toml(
            r#"
            [[sources]]
            name = "ci"
            event = "ci.completed"
            [sources.auth]
            kind = "bearer"
            secret_env = "S"
            "#,
        )
        .unwrap();
        let errs = config
            .resolve_with_env(|_| Some(longer.clone()))
            .unwrap_err();
        assert!(errs.iter().any(|e| e.contains("bearer token")), "{errs:?}");
        let resolved = config.resolve_with_env(|_| Some(exact.clone())).unwrap();

        // Verification: the exact token passes; a longer one, a prefix and none do not.
        let auth = &resolved.sources["ci"].auth;
        let check = |value: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                headers.insert("authorization", value.parse().unwrap());
            }
            auth.verify(&headers, b"{}", 0)
        };
        assert!(matches!(
            check(Some(&format!("Bearer {exact}"))),
            AuthOutcome::Verified { .. }
        ));
        assert_eq!(
            check(Some(&format!("Bearer {longer}"))),
            AuthOutcome::Invalid
        );
        assert_eq!(check(Some("Bearer t")), AuthOutcome::Invalid);
        assert_eq!(
            check(Some(&exact)),
            AuthOutcome::Invalid,
            "no Bearer prefix"
        );
        assert_eq!(check(None), AuthOutcome::Invalid);
    }

    // ---- handle_request with an injected clock ------------------------------------------

    /// A request body that takes `read_secs` of the manual clock's time to arrive.
    struct SlowBody {
        data: Option<Bytes>,
        clock: crate::clock::ManualClock,
        read_secs: u64,
    }

    impl Body for SlowBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            let this = self.get_mut();
            std::task::Poll::Ready(this.data.take().map(|data| {
                this.clock.advance_secs(this.read_secs);
                Ok(hyper::body::Frame::data(data))
            }))
        }
    }

    struct Harness {
        state: Arc<WebhookServerState>,
        clock: crate::clock::ManualClock,
        events: mpsc::Receiver<IncomingWebhookEvent>,
    }

    fn harness(toml_text: &str, queue: usize) -> Harness {
        let clock = crate::clock::ManualClock::at_unix_secs(1_700_000_000);
        let (event_tx, events) = mpsc::channel(queue);
        Harness {
            state: Arc::new(WebhookServerState {
                config: resolve(toml_text).unwrap(),
                event_route_counts: Arc::new(HashMap::new()),
                event_tx,
                clock: clock.shared(),
            }),
            clock,
            events,
        }
    }

    impl Harness {
        /// POST `body` to `/webhooks/<source>`; the body takes `read_secs` to arrive.
        async fn post(
            &self,
            source: &str,
            headers: &[(&str, String)],
            body: &str,
            read_secs: u64,
        ) -> StatusCode {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(format!("/webhooks/{source}"));
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let request = request
                .body(SlowBody {
                    data: Some(Bytes::from(body.to_string())),
                    clock: self.clock.clone(),
                    read_secs,
                })
                .unwrap();
            let peer: SocketAddr = "192.0.2.7:4000".parse().unwrap();
            handle_request(request, self.state.clone(), peer, Duration::from_secs(5))
                .await
                .status()
        }
    }

    fn sign(message: &str) -> String {
        encode_hex_32(&hmac_sha256(b"secret", message.as_bytes()))
    }

    #[tokio::test]
    async fn replay_capacity_returns_retryable_error_without_forgetting_deliveries() {
        let h = harness(
            r#"
            [[sources]]
            name = "s"
            event = "s.event"
            replay_window_secs = 15
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "S"
            header = "X-Sig"
            "#,
            8,
        );
        h.state.config.sources["s"]
            .replay
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .max_keys = 1;
        let first = r#"{"n":1}"#;
        let next = r#"{"n":2}"#;
        let headers = [("x-sig", sign(first))];
        let other = [("x-sig", sign(next))];
        assert_eq!(h.post("s", &headers, first, 0).await, StatusCode::ACCEPTED);
        assert_eq!(
            h.post("s", &other, next, 0).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(h.post("s", &headers, first, 0).await, StatusCode::CONFLICT);
        h.clock.advance_secs(15);
        assert_eq!(h.post("s", &other, next, 0).await, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn replay_memory_ages_from_the_end_of_the_body_read() {
        let h = harness(
            r#"
            [[sources]]
            name = "s"
            event = "s.event"
            replay_window_secs = 15
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "S"
            header = "X-Sig"
            "#,
            8,
        );
        let body = r#"{"n":1}"#;
        let headers = [("x-sig", sign(body))];

        // The body takes 10 s to arrive; the delivery is accepted when it has.
        assert_eq!(h.post("s", &headers, body, 10).await, StatusCode::ACCEPTED);
        // 6 s after it was accepted (16 s after its headers arrived) it is still remembered.
        h.clock.advance_secs(6);
        assert_eq!(h.post("s", &headers, body, 0).await, StatusCode::CONFLICT);
        // And forgotten once the window has passed since it was accepted.
        h.clock.advance_secs(9);
        assert_eq!(h.post("s", &headers, body, 0).await, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn signed_timestamp_is_judged_at_the_end_of_the_body_read() {
        let h = harness(
            r#"
            [[sources]]
            name = "s"
            event = "s.event"
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "S"
            header = "X-Sig"
            timestamp_header = "X-Ts"
            signed_payload = "{timestamp}.{body}"
            timestamp_tolerance_secs = 60
            "#,
            8,
        );
        let body = r#"{"n":1}"#;
        // Inside the tolerance when the headers arrive, outside it when the body has.
        let stamp = crate::clock::Clock::now_unix_secs(&h.clock) - 55;
        let headers = [
            ("x-ts", stamp.to_string()),
            ("x-sig", sign(&format!("{stamp}.{body}"))),
        ];
        assert_eq!(
            h.post("s", &headers, body, 10).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn timestamp_signed_message_is_remembered_for_as_long_as_it_is_acceptable() {
        let h = harness(
            r#"
            [[sources]]
            name = "s"
            event = "s.event"
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "S"
            header = "X-Sig"
            timestamp_header = "X-Ts"
            signed_payload = "{timestamp}.{body}"
            timestamp_tolerance_secs = 900
            "#,
            8,
        );
        let body = r#"{"n":1}"#;
        // Stamped at the far edge of the tolerance: acceptable from now for 2 * 900 seconds.
        let stamp = crate::clock::Clock::now_unix_secs(&h.clock) + 900;
        let headers = [
            ("x-ts", stamp.to_string()),
            ("x-sig", sign(&format!("{stamp}.{body}"))),
        ];
        assert_eq!(h.post("s", &headers, body, 0).await, StatusCode::ACCEPTED);

        // At the last second its timestamp is acceptable it must still be a known replay.
        h.clock.advance_secs(1800);
        assert_eq!(h.post("s", &headers, body, 0).await, StatusCode::CONFLICT);
        // One second later the timestamp itself refuses it.
        h.clock.advance_secs(1);
        assert_eq!(
            h.post("s", &headers, body, 0).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn malformed_authenticated_request_is_not_charged_and_stays_remembered() {
        let mut h = harness(
            r#"
            auth_failure_limit_max_requests = 0
            [[sources]]
            name = "s"
            event_header = "X-Event"
            rate_limit_max_requests = 2
            rate_limit_window_secs = 60
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "S"
            header = "X-Sig"
            "#,
            1,
        );
        let captured = r#"{"captured":true}"#;
        let bad_event = [("x-sig", sign(captured)), ("x-event", "no spaces".into())];
        let good_event = [("x-sig", sign(captured)), ("x-event", "push".into())];

        // A captured signed request, sent with an invalid event header (outside the MAC).
        assert_eq!(
            h.post("s", &bad_event, captured, 0).await,
            StatusCode::BAD_REQUEST
        );
        // It is remembered: neither the same request nor a repaired one gets through again.
        for _ in 0..5 {
            assert_eq!(
                h.post("s", &bad_event, captured, 0).await,
                StatusCode::CONFLICT
            );
        }
        assert_eq!(
            h.post("s", &good_event, captured, 0).await,
            StatusCode::CONFLICT
        );
        // The same for a signed body that is not JSON.
        let not_json = [("x-sig", sign("not json")), ("x-event", "push".into())];
        assert_eq!(
            h.post("s", &not_json, "not json", 0).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            h.post("s", &not_json, "not json", 0).await,
            StatusCode::CONFLICT
        );

        // None of that used the source's window of two. A full queue does not either, and a
        // delivery turned away for it or for the rate limit can be retried unchanged.
        let fresh = |n: u32| {
            let body = format!(r#"{{"n":{n}}}"#);
            ([("x-sig", sign(&body)), ("x-event", "push".into())], body)
        };
        let (headers_1, body_1) = fresh(1);
        let (headers_2, body_2) = fresh(2);
        let (headers_3, body_3) = fresh(3);
        assert_eq!(
            h.post("s", &headers_1, &body_1, 0).await,
            StatusCode::ACCEPTED
        );
        for _ in 0..3 {
            assert_eq!(
                h.post("s", &headers_2, &body_2, 0).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "queue of one is full"
            );
        }
        assert_eq!(h.events.try_recv().unwrap().event_name, "s.push");
        assert_eq!(
            h.post("s", &headers_2, &body_2, 0).await,
            StatusCode::ACCEPTED,
            "retry after 503 is not a replay and the 503s were not charged"
        );
        h.events.try_recv().unwrap();
        for _ in 0..2 {
            assert_eq!(
                h.post("s", &headers_3, &body_3, 0).await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        h.clock.advance_secs(60);
        assert_eq!(
            h.post("s", &headers_3, &body_3, 0).await,
            StatusCode::ACCEPTED,
            "retry after 429 is not a replay"
        );
    }

    #[tokio::test]
    async fn malformed_authenticated_requests_count_as_failures_for_the_peer() {
        let h = harness(
            r#"
            auth_failure_limit_max_requests = 2
            [[sources]]
            name = "s"
            event_header = "X-Event"
            [sources.auth]
            kind = "hmac_sha256"
            secret_env = "S"
            header = "X-Sig"
            "#,
            8,
        );
        for n in 0..2 {
            let body = format!(r#"{{"n":{n}}}"#);
            let headers = [("x-sig", sign(&body)), ("x-event", "no spaces".into())];
            assert_eq!(
                h.post("s", &headers, &body, 0).await,
                StatusCode::BAD_REQUEST
            );
        }
        let body = r#"{"n":9}"#;
        let headers = [("x-sig", sign(body)), ("x-event", "push".into())];
        assert_eq!(
            h.post("s", &headers, body, 0).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
}
