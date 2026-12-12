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
//! limiter; the per-source rate limit is charged only after authentication and after the replay
//! check, so neither an unauthenticated flood nor a replayed capture can use up a source's window.
//!
//! **Replay.** Each source remembers, for `replay_window_secs`, the digest of every signed
//! message it accepted and (when `delivery_id_header` is set) the sender's delivery ID, and
//! rejects a repeat with `409`. The memory is bounded and lives in this process only. Senders
//! that sign a timestamp can be configured with `timestamp_header` + `signed_payload`, which
//! also rejects captures older than `timestamp_tolerance_secs` across restarts.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
/// Most replay keys remembered per source; the oldest are forgotten first.
const REPLAY_MEMORY_MAX_KEYS: usize = 65_536;
/// Most peer addresses tracked by the failed-request limiter.
const FAILED_AUTH_MAX_TRACKED_PEERS: usize = 16_384;
/// Longest delivery ID accepted from `delivery_id_header`.
const MAX_DELIVERY_ID_BYTES: usize = 256;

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
    /// Seconds a client has to send its request headers (default 10).
    #[serde(default = "default_header_read_timeout_secs")]
    pub header_read_timeout_secs: u64,
    /// Seconds a client has to send its request body (default 15).
    #[serde(default = "default_body_read_timeout_secs")]
    pub body_read_timeout_secs: u64,
    /// Overall lifetime of one connection in seconds (default 60).
    #[serde(default = "default_connection_timeout_secs")]
    pub connection_timeout_secs: u64,
    /// Failed requests (bad credentials, unknown source, malformed or stalled body, replay) one
    /// peer address may make per `auth_failure_limit_window_secs` before it is refused with
    /// `429` without its body being read (default 30). IPv6 peers are grouped by /64. `0`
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
    /// Seconds an accepted delivery is remembered so a repeat is rejected with `409`: the digest
    /// of the signed message (the body, plus the timestamp for timestamp-signed sources) and the
    /// delivery ID when `delivery_id_header` is set. Defaults to 300 for `hmac_sha256` sources
    /// and for any source with `delivery_id_header` (twice `timestamp_tolerance_secs` if that is
    /// larger), and to `0` (off) for plain `bearer` sources, where a captured request already
    /// contains the token. `0` turns replay memory off.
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
            // Twice the timestamp tolerance for timestamp-signed sources: a message stamped at
            // the far edge of the tolerance stays acceptable for that long after first use.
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
                        min_replay_window_secs = scheme.tolerance_secs.saturating_mul(2);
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
                    secret.map(|bytes| ResolvedAuth::Bearer {
                        token_sha256: sha256_array(&bytes),
                        token_len: bytes.len(),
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
                     (twice timestamp_tolerance_secs) for a timestamp-signed source",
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
                    header_read_timeout: Duration::from_secs(self.header_read_timeout_secs),
                    body_read_timeout: Duration::from_secs(self.body_read_timeout_secs),
                    connection_timeout: Duration::from_secs(self.connection_timeout_secs),
                },
                failed_auth: FailedAuthLimiter::new(
                    self.auth_failure_limit_max_requests,
                    Duration::from_secs(self.auth_failure_limit_window_secs),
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
        token_sha256: [u8; 32],
        token_len: usize,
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
                let signed_timestamp = timestamp.as_ref().and_then(|scheme| {
                    let raw = headers.get(scheme.header.as_str())?.to_str().ok()?.trim();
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
                token_sha256,
                token_len,
                header,
                require_bearer_prefix,
            } => {
                decoy_mac(body);
                let Some(raw_val) = headers.get(header.as_str()).and_then(|v| v.to_str().ok())
                else {
                    return AuthOutcome::Invalid;
                };
                let token = if *require_bearer_prefix {
                    match raw_val.strip_prefix("Bearer ") {
                        Some(t) => t,
                        None => return AuthOutcome::Invalid,
                    }
                } else {
                    raw_val
                };
                let provided_hash = sha256_array(token.as_bytes());
                let hash_eq = constant_time_eq_32(token_sha256, &provided_hash);
                let len_eq = *token_len == token.len();
                if hash_eq & len_eq {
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

/// Bounded, time-windowed memory of accepted deliveries for one source.
#[derive(Debug)]
struct ReplayMemory {
    window: Duration,
    max_keys: usize,
    seen: HashMap<ReplayKey, Instant>,
    /// Insertion order, for expiry and for forgetting the oldest key when full. An entry whose
    /// instant no longer matches `seen` was released or re-reserved and is ignored.
    order: VecDeque<(Instant, ReplayKey)>,
}

impl ReplayMemory {
    fn new(window: Duration, max_keys: usize) -> Self {
        Self {
            window,
            max_keys: max_keys.max(1),
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn forget_oldest(&mut self) {
        if let Some((at, key)) = self.order.pop_front() {
            if self.seen.get(&key) == Some(&at) {
                self.seen.remove(&key);
            }
        }
    }

    /// Record `keys` unless any of them was already seen within the window. Returns `false`
    /// (recording nothing) for a repeat.
    fn reserve(&mut self, now: Instant, keys: &[ReplayKey]) -> bool {
        while let Some((at, _)) = self.order.front() {
            if now.duration_since(*at) < self.window {
                break;
            }
            self.forget_oldest();
        }
        if keys.iter().any(|key| self.seen.contains_key(key)) {
            return false;
        }
        for key in keys {
            while self.order.len() >= self.max_keys {
                self.forget_oldest();
            }
            self.seen.insert(key.clone(), now);
            self.order.push_back((now, key.clone()));
        }
        true
    }

    /// Forget `keys` again: the delivery they were reserved for was not accepted after all, so
    /// the sender's retry must not be treated as a replay.
    fn release(&mut self, keys: &[ReplayKey]) {
        for key in keys {
            self.seen.remove(key);
        }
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
    peers: Mutex<HashMap<PeerKey, (Instant, u32)>>,
}

impl FailedAuthLimiter {
    fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures,
            window,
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
        if !peers.contains_key(&peer) && peers.len() >= FAILED_AUTH_MAX_TRACKED_PEERS {
            let window = self.window;
            peers.retain(|_, (started, _)| now.duration_since(*started) < window);
            if peers.len() >= FAILED_AUTH_MAX_TRACKED_PEERS {
                // Memory stays bounded even against a caller with that many addresses.
                peers.clear();
            }
        }
        let slot = peers.entry(peer).or_insert((now, 0));
        if now.duration_since(slot.0) >= self.window {
            *slot = (now, 0);
        }
        slot.1 = slot.1.saturating_add(1);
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
            limits: config.limits,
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

    /// Replace the connection-level bounds taken from the config. Zero values are raised to the
    /// smallest usable bound.
    pub fn with_limits(mut self, limits: WebhookLimits) -> Self {
        const MIN_TIMEOUT: Duration = Duration::from_millis(1);
        self.limits = WebhookLimits {
            max_connections: limits.max_connections.max(1),
            header_read_timeout: limits.header_read_timeout.max(MIN_TIMEOUT),
            body_read_timeout: limits.body_read_timeout.max(MIN_TIMEOUT),
            connection_timeout: limits.connection_timeout.max(MIN_TIMEOUT),
        };
        self
    }

    /// Run the HTTP/1.1 accept loop until `shutdown_rx` signals `true`.
    ///
    /// At most `max_connections` connections are served at once; a slot is taken before
    /// `accept`, so further connections wait in the listen backlog. Each connection serves one
    /// request (no keep-alive) and is dropped at `connection_timeout` whatever state it is in.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), String> {
        let limits = self.limits;
        let slots = Arc::new(Semaphore::new(limits.max_connections));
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
                            let state = self.state.clone();
                            tokio::spawn(async move {
                                let _slot = slot;
                                let io = TokioIo::new(stream);
                                let service = service_fn(move |req| {
                                    let st = state.clone();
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
                                let _ = tokio::time::timeout(limits.connection_timeout, connection)
                                    .await;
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<WebhookServerState>,
    peer: SocketAddr,
    body_read_timeout: Duration,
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

    // Everything from here to the authentication check behaves identically whether or not
    // `source_name` is configured: same limits, same work, same responses.
    let config = &state.config;
    let now = Instant::now();
    let peer_key = PeerKey::from_ip(peer.ip());
    let failed = |status: StatusCode, error: &str| {
        config.failed_auth.record_failure(peer_key, now);
        json_response(status, json!({"error": error}))
    };

    // 3. A peer that keeps failing is refused before its body is read. This limiter is separate
    //    from the per-source rate limit, which only authenticated requests are charged to.
    if config.failed_auth.is_blocked(peer_key, now) {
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

    // 5. Constant-time authentication verification (HMAC-SHA256 or Bearer). An unknown source is
    //    answered exactly like a wrong credential.
    let source = config.sources.get(source_name);
    let outcome = match source {
        Some(source) => source.auth.verify(&parts.headers, &body_bytes, unix_now()),
        None => {
            decoy_mac(&body_bytes);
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

    // 6. The source's own body cap.
    if body_bytes.len() > source.max_body_bytes {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "payload too large"}),
        );
    }

    // 7. Replay check, before the rate limit so a replayed capture cannot use up the source's
    //    window. A repeat counts as a failed request for the peer.
    let mut replay_keys = Vec::new();
    if let Some(memory) = &source.replay {
        replay_keys.push(ReplayKey::Digest(replay_digest));
        if let Some(header) = &source.delivery_id_header {
            let delivery_id = parts
                .headers
                .get(header.as_str())
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|id| !id.is_empty() && id.len() <= MAX_DELIVERY_ID_BYTES);
            let Some(delivery_id) = delivery_id else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "missing or invalid delivery id header"}),
                );
            };
            replay_keys.push(ReplayKey::DeliveryId(delivery_id.to_string()));
        }
        let fresh = memory
            .lock()
            .is_ok_and(|mut memory| memory.reserve(now, &replay_keys));
        if !fresh {
            return failed(StatusCode::CONFLICT, "duplicate delivery");
        }
    }

    match admit_authenticated(&state, source, &parts.headers, &body_bytes, now) {
        Ok(response) => response,
        Err(response) => {
            // Not accepted: forget the delivery so the sender's retry is not a replay.
            if let Some(memory) = &source.replay {
                if let Ok(mut memory) = memory.lock() {
                    memory.release(&replay_keys);
                }
            }
            response
        }
    }
}

/// Rate-limit, parse and queue an authenticated, non-replayed request. `Err` carries the
/// response for a request that was not queued.
#[allow(clippy::result_large_err)]
fn admit_authenticated(
    state: &WebhookServerState,
    source: &ResolvedWebhookSource,
    headers: &HeaderMap,
    body_bytes: &[u8],
    now: Instant,
) -> Result<Response<Full<Bytes>>, Response<Full<Bytes>>> {
    // 8. Per-source sliding-window ingress rate limit (authenticated requests only).
    if !source.check_rate_limit(now) {
        return Err(json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate limit exceeded"}),
        ));
    }

    // 9. Derive logical event name.
    let event_name = source
        .resolve_event_name(headers)
        .map_err(|msg| json_response(StatusCode::BAD_REQUEST, json!({"error": msg})))?;

    // 10. Strict JSON body parsing.
    let payload: Value = serde_json::from_slice(body_bytes).map_err(|_| {
        json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "request body must be valid JSON"}),
        )
    })?;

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
        return Err(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "scheduler queue full or unavailable"}),
        ));
    }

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
        // The replay memory must outlast the period a signed timestamp stays acceptable.
        assert!(err_of(
            "replay_window_secs = 60",
            "timestamp_header = \"X-Ts\"\nsigned_payload = \"{timestamp}.{body}\""
        )
        .contains("twice timestamp_tolerance_secs"));

        let ok = resolve(&with_auth(
            "",
            "timestamp_header = \"X-Ts\"\nsigned_payload = \"{timestamp}.{body}\"\ntimestamp_tolerance_secs = 900",
        ))
        .unwrap();
        let memory = ok.sources["s"].replay.as_ref().unwrap().lock().unwrap();
        assert_eq!(memory.window, Duration::from_secs(1800));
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

        assert!(memory.reserve(t0, &[key(1)]));
        assert!(!memory.reserve(t0 + Duration::from_secs(9), &[key(1)]));
        // A repeat of any one key refuses the whole delivery and records nothing.
        assert!(!memory.reserve(t0, &[key(2), key(1)]));
        assert!(memory.reserve(t0, &[key(2)]));
        // Expired after the window.
        assert!(memory.reserve(t0 + Duration::from_secs(10), &[key(1)]));

        // Released keys can be reserved again straight away.
        memory.release(&[key(1)]);
        assert!(memory.reserve(t0 + Duration::from_secs(11), &[key(1)]));

        // Bounded: the oldest key is forgotten to make room.
        let t1 = t0 + Duration::from_secs(100);
        let mut memory = ReplayMemory::new(Duration::from_secs(10), 2);
        for n in 1..=3 {
            assert!(memory.reserve(t1, &[key(n)]));
        }
        assert!(memory.seen.len() <= 2 && memory.order.len() <= 2);
        assert!(memory.reserve(t1, &[key(1)]), "oldest key was forgotten");
        assert!(!memory.reserve(t1, &[key(3)]));
    }

    #[test]
    fn failed_auth_limiter_counts_per_peer_and_window() {
        let t0 = Instant::now();
        let a = PeerKey::from_ip("192.0.2.1".parse().unwrap());
        let b = PeerKey::from_ip("192.0.2.2".parse().unwrap());
        let limiter = FailedAuthLimiter::new(2, Duration::from_secs(60));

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
        let off = FailedAuthLimiter::new(0, Duration::from_secs(60));
        for _ in 0..100 {
            off.record_failure(a, t0);
        }
        assert!(!off.is_blocked(a, t0));
    }
}
