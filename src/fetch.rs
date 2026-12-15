//! The `web_fetch` tool's in-scope worker (`bee fetch-worker`).
//!
//! Same security seam as [`crate::fileops`] and [`crate::search`]: the harness never performs
//! model-driven HTTP fetches itself. [`crate::tools::fetch`] execs `bee fetch-worker` inside the
//! tool scope, with [`FetchRequest`] serialized on stdin as JSON, so the kernel scope's network
//! policy mediates every socket the worker opens.
//!
//! The worker enforces defense-in-depth checks *in addition to* (never instead of) the kernel scope:
//! - GET requests only; `http` and `https` schemes only; embedded URL credentials are refused.
//! - Manual, bounded redirects (at most [`MAX_REDIRECTS`] hops) with loop detection, no
//!   `https` -> `http` downgrade, and full URL + resolved-address re-validation on every hop.
//! - Resolves each hop's hostname, validates **every** resolved IP against
//!   [`crate::mcp::policy::is_non_public_ip`] (refusing loopback, RFC1918, link-local, CGNAT,
//!   cloud metadata, ULA, unspecified, multicast, documentation, and reserved space unless
//!   explicitly named in the active policy), and connects exclusively to those validated addresses
//!   via `reqwest::ClientBuilder::resolve_to_addrs`.
//! - Bounded total request time and streamed response size; HTML is reduced to readable text.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use bee_core::policy::HostPort;
use bee_core::Policy;
use reqwest::header::{CONTENT_TYPE, LOCATION};
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};

use crate::mcp::policy::{
    canonical_ip, classify_ip, is_localhost_name, is_non_public_ip, parsed_url_host, IpClass,
};

/// Maximum redirect hops followed for one fetch.
pub const MAX_REDIRECTS: usize = crate::mcp::policy::MAX_REMOTE_REDIRECTS;
/// Default overall timeout across DNS, redirects, and body reads.
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
/// Hard ceiling on per-fetch timeout.
pub const MAX_TIMEOUT_SECS: u64 = 30;
/// Maximum raw response bytes streamed from the network before stopping.
pub const MAX_RAW_BODY_BYTES: usize = 512 * 1024;
/// Default maximum formatted text bytes returned to the model.
pub const DEFAULT_TEXT_CAP_BYTES: usize = 32 * 1024;
/// Hard ceiling on formatted text bytes returned by the worker.
pub const MAX_TEXT_CAP_BYTES: usize = 64 * 1024;
/// `bee fetch-worker`'s exit code for a request it would not make.
pub const WORKER_REFUSED: i32 = 1;
/// `bee fetch-worker`'s exit code for a request that got no usable answer.
pub const WORKER_FAILED: i32 = 2;
/// Maximum size of a serialized `FetchRequest` accepted on stdin.
const MAX_REQUEST_BYTES: u64 = 64 * 1024;

/// One `host:port` explicitly named by the active policy, permitting non-public addresses only for
/// that exact host and port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedTarget {
    pub host: String,
    pub port: u16,
}

impl AllowedTarget {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: bee_core::pattern::normalize_host(&host.into()),
            port,
        }
    }

    fn matches(&self, request_host: &str, port: u16, resolved_ip: IpAddr) -> bool {
        if self.port != port {
            return false;
        }
        let norm_req = bee_core::pattern::normalize_host(request_host);
        let ip = canonical_ip(resolved_ip);
        if let Ok(allowed_ip) = self.host.parse::<IpAddr>() {
            // Policy named an IP literal: the request must target that same IP (no domain-to-IP
            // aliasing) AND resolve to it.
            let req_matches = norm_req
                .parse::<IpAddr>()
                .is_ok_and(|req_ip| canonical_ip(req_ip) == canonical_ip(allowed_ip));
            req_matches && ip == canonical_ip(allowed_ip)
        } else {
            // Policy named a hostname: the request must be for that exact hostname on that port,
            // and the resolved address must stay within a permitted non-public trust class:
            // - Link-local (including cloud IMDS `169.254.169.254`, `fe80::/10`) and
            //   special/transition space (`0.0.0.0/8`, NAT64 `64:ff9b::/96`, 6to4, Teredo,
            //   IPv4-compatible, site-local, multicast, reserved) are never allowed via hostname.
            // - Loopback (`127.0.0.0/8`, `::1`) is allowed only for `localhost` / `*.localhost`.
            // - Private (RFC1918, CGNAT, ULA) is allowed only for non-localhost named hosts.
            if norm_req != self.host {
                return false;
            }
            match classify_ip(ip) {
                IpClass::Loopback => is_localhost_name(&self.host),
                IpClass::Private => !is_localhost_name(&self.host),
                IpClass::Public | IpClass::LinkLocal | IpClass::Special => false,
            }
        }
    }
}

/// Extract the `host:port` targets explicitly named by `policy` (`network.allow`, `[policy.http]`
/// targets and egress) so `web_fetch` permits non-public addresses only when the policy named them.
pub fn allowed_targets_from_policy(policy: &Policy) -> Vec<AllowedTarget> {
    let mut out = Vec::new();
    for raw in &policy.network.allow {
        if let Ok(hp) = HostPort::try_from(raw.clone()) {
            let entry = AllowedTarget::new(hp.host, hp.port);
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    if let Some(http) = &policy.http {
        for hp in http.targets.iter().chain(&http.egress) {
            let entry = AllowedTarget::new(hp.host.clone(), hp.port);
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out
}

/// Request serialized onto `bee fetch-worker` stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchRequest {
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_non_public: Vec<AllowedTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_raw_bytes: Option<usize>,
    /// Stop at the response's headers: any HTTP status is an answer, and no body is downloaded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub status_only: bool,
}

/// Structured exit-0 payload emitted by `bee fetch-worker` on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchResponse {
    pub final_url: String,
    pub final_host: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub content: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Why a fetch was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    Refused(String),
    Network(String),
    TimedOut(u64),
    HttpStatus { status: u16, final_url: String },
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(msg) => write!(f, "fetch refused: {msg}"),
            Self::Network(msg) => write!(f, "fetch failed: {msg}"),
            Self::TimedOut(secs) => write!(f, "fetch timed out after {secs}s"),
            Self::HttpStatus { status, final_url } => {
                write!(f, "HTTP {status} fetching {final_url}")
            }
        }
    }
}

/// Hostname resolution abstraction so unit and integration tests can exercise DNS-to-private-IP
/// blocking deterministically without real DNS.
pub trait HostResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String>;
}

/// Default system resolver (`getaddrinfo` via `std::net::ToSocketAddrs`).
pub struct SystemHostResolver;

impl HostResolver for SystemHostResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let iter = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;
        let addrs: Vec<SocketAddr> = iter.collect();
        if addrs.is_empty() {
            return Err(format!("DNS resolution returned no addresses for '{host}'"));
        }
        Ok(addrs)
    }
}

/// Parse and validate a fetch URL before any DNS lookup or socket connection:
/// `http`/`https` only, no embedded credentials, non-empty host and valid port.
pub fn validate_url_syntax(raw: &str) -> Result<(Url, String, u16), FetchError> {
    let parsed =
        Url::parse(raw).map_err(|e| FetchError::Refused(format!("invalid URL {raw:?}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(FetchError::Refused(format!(
            "unsupported URL scheme '{}' (only http and https are allowed)",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(FetchError::Refused(
            "credentials in URL are forbidden".into(),
        ));
    }
    let host = parsed_url_host(&parsed)
        .ok_or_else(|| FetchError::Refused(format!("URL {raw:?} has no host")))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| FetchError::Refused(format!("URL {raw:?} has no valid port")))?;
    Ok((parsed, host, port))
}

fn validate_resolved_addrs(
    host: &str,
    port: u16,
    addrs: &[SocketAddr],
    allowed_non_public: &[AllowedTarget],
) -> Result<(), FetchError> {
    if addrs.is_empty() {
        return Err(FetchError::Network(format!(
            "no addresses resolved for '{host}'"
        )));
    }
    let mut saw_public = false;
    let mut saw_non_public = false;
    for addr in addrs {
        let ip = canonical_ip(addr.ip());
        if is_non_public_ip(ip) {
            saw_non_public = true;
            if !allowed_non_public
                .iter()
                .any(|entry| entry.matches(host, port, ip))
            {
                return Err(FetchError::Refused(format!(
                    "host '{host}:{port}' resolved to non-public address {ip} (not allowed by policy)"
                )));
            }
        } else {
            saw_public = true;
        }
    }
    if saw_public && saw_non_public {
        return Err(FetchError::Refused(format!(
            "host '{host}:{port}' resolved to a mix of public and non-public addresses (possible DNS rebinding)"
        )));
    }
    Ok(())
}

/// Resolve `host:port` (or parse an IP literal) and validate every resulting address against
/// [`is_non_public_ip`] and `allowed_non_public`.
pub async fn resolve_and_validate(
    host: &str,
    port: u16,
    allowed_non_public: &[AllowedTarget],
    resolver: std::sync::Arc<dyn HostResolver>,
    remaining: Duration,
) -> Result<Vec<SocketAddr>, FetchError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addrs = vec![SocketAddr::new(ip, port)];
        validate_resolved_addrs(host, port, &addrs, allowed_non_public)?;
        return Ok(addrs);
    }

    if is_localhost_name(host) {
        let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        if !allowed_non_public
            .iter()
            .any(|entry| entry.matches(host, port, loopback))
        {
            return Err(FetchError::Refused(format!(
                "host '{host}:{port}' is a loopback name (not allowed by policy)"
            )));
        }
    }

    let host_owned = host.to_string();
    let resolved = tokio::time::timeout(
        remaining,
        tokio::task::spawn_blocking(move || resolver.resolve(&host_owned, port)),
    )
    .await
    .map_err(|_| FetchError::TimedOut(remaining.as_secs().max(1)))?
    .map_err(|e| FetchError::Network(format!("DNS resolver task failed: {e}")))?
    .map_err(FetchError::Network)?;

    validate_resolved_addrs(host, port, &resolved, allowed_non_public)?;
    Ok(resolved)
}

/// Snapshot of environment proxy configuration used to decide, per hop, whether `reqwest` will
/// actually route a URL through an HTTP(S) proxy or connect directly.
///
/// Only when a scheme-appropriate proxy is configured **and** `NO_PROXY` does not exclude the
/// target host may the worker skip local DNS resolution and delegate resolution to the proxy scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvProxyConfig {
    pub http_proxy: bool,
    pub https_proxy: bool,
    pub all_proxy: bool,
    pub no_proxy: Vec<String>,
}

fn is_valid_proxy_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains("://") {
        Url::parse(trimmed)
            .ok()
            .is_some_and(|u| u.host_str().is_some())
    } else {
        Url::parse(&format!("http://{trimmed}"))
            .ok()
            .is_some_and(|u| u.host_str().is_some())
    }
}

fn env_proxy_var_active(keys: &[&str]) -> bool {
    keys.iter().any(|k| {
        std::env::var(k)
            .ok()
            .is_some_and(|v| is_valid_proxy_value(&v))
    })
}

fn parse_no_proxy_entries(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn cidr_matches(cidr: &str, host: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(host_ip) = host.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    match (net_ip, host_ip) {
        (IpAddr::V4(net), _) => {
            let IpAddr::V4(target) = canonical_ip(host_ip) else {
                return false;
            };
            if prefix > 32 {
                return false;
            }
            prefix == 0 || {
                let mask = u32::MAX << (32 - prefix);
                (u32::from(net) & mask) == (u32::from(target) & mask)
            }
        }
        (IpAddr::V6(net), IpAddr::V6(target)) => {
            if prefix > 128 {
                return false;
            }
            prefix == 0 || {
                let mask = u128::MAX << (128 - prefix);
                (u128::from(net) & mask) == (u128::from(target) & mask)
            }
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

fn no_proxy_entry_matches(entry: &str, host: &str, port: u16) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    if entry == "*" {
        return true;
    }
    if entry.contains('/') {
        return cidr_matches(entry, host);
    }

    let (host_part, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return false;
        };
        if let Some(p_str) = tail.strip_prefix(':') {
            let Ok(p) = p_str.parse::<u16>() else {
                return false;
            };
            (ip_part, Some(p))
        } else if tail.is_empty() {
            (ip_part, None)
        } else {
            return false;
        }
    } else if entry.matches(':').count() == 1 {
        let Some((h, p_str)) = entry.split_once(':') else {
            return false;
        };
        let Ok(p) = p_str.parse::<u16>() else {
            return false;
        };
        (h, Some(p))
    } else {
        (entry, None)
    };

    if entry_port.is_some_and(|p| p != port) {
        return false;
    }

    if let (Ok(a), Ok(b)) = (host_part.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        return canonical_ip(a) == canonical_ip(b);
    }

    let norm_entry = bee_core::pattern::normalize_host(host_part.trim_start_matches('.'));
    if norm_entry.is_empty() {
        return false;
    }
    let norm_host = bee_core::pattern::normalize_host(host);
    norm_host == norm_entry
        || (norm_host.len() > norm_entry.len()
            && norm_host.ends_with(&norm_entry)
            && norm_host.as_bytes()[norm_host.len() - norm_entry.len() - 1] == b'.')
}

impl EnvProxyConfig {
    /// No environment proxy configured (always connect directly with local DNS pinning).
    pub fn none() -> Self {
        Self::default()
    }

    /// Read proxy variables and `NO_PROXY`/`no_proxy` rules from the current process environment.
    pub fn from_env() -> Self {
        let mut no_proxy = Vec::new();
        for key in ["NO_PROXY", "no_proxy"] {
            if let Ok(raw) = std::env::var(key) {
                no_proxy.extend(parse_no_proxy_entries(&raw));
            }
        }
        Self {
            http_proxy: env_proxy_var_active(&["http_proxy", "HTTP_PROXY"]),
            https_proxy: env_proxy_var_active(&["https_proxy", "HTTPS_PROXY"]),
            all_proxy: env_proxy_var_active(&["all_proxy", "ALL_PROXY"]),
            no_proxy,
        }
    }

    /// Whether an environment proxy actually applies to `url` (matching its scheme and not
    /// excluded by `NO_PROXY`).
    pub fn applies_to(&self, url: &Url) -> bool {
        let scheme_has_proxy = match url.scheme() {
            "http" => self.http_proxy || self.all_proxy,
            "https" => self.https_proxy || self.all_proxy,
            _ => false,
        };
        if !scheme_has_proxy {
            return false;
        }
        let Some(host) = parsed_url_host(url) else {
            return false;
        };
        let Some(port) = url.port_or_known_default() else {
            return false;
        };
        !self
            .no_proxy
            .iter()
            .any(|entry| no_proxy_entry_matches(entry, host, port))
    }
}

fn same_target_origin(host_a: &str, port_a: u16, host_b: &str, port_b: u16) -> bool {
    if port_a != port_b {
        return false;
    }
    let norm_a = bee_core::pattern::normalize_host(host_a);
    let norm_b = bee_core::pattern::normalize_host(host_b);
    if let (Ok(ip_a), Ok(ip_b)) = (norm_a.parse::<IpAddr>(), norm_b.parse::<IpAddr>()) {
        canonical_ip(ip_a) == canonical_ip(ip_b)
    } else {
        norm_a == norm_b
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn resolve_redirect_hop(
    current_url: &Url,
    location: &str,
    hop: usize,
    was_https: bool,
    visited: &[Url],
) -> Result<(Url, String, u16), FetchError> {
    if hop >= MAX_REDIRECTS {
        return Err(FetchError::Refused(format!(
            "redirect limit exceeded (max {MAX_REDIRECTS} hops)"
        )));
    }
    let next_raw = current_url
        .join(location)
        .map_err(|e| FetchError::Refused(format!("invalid redirect Location {location:?}: {e}")))?;
    let (next_url, next_host, next_port) = validate_url_syntax(next_raw.as_str())?;
    if was_https && next_url.scheme() != "https" {
        return Err(FetchError::Refused(
            "HTTPS to HTTP redirect downgrade is forbidden".into(),
        ));
    }
    if visited.iter().any(|u| u == &next_url) || current_url == &next_url {
        return Err(FetchError::Refused("redirect loop detected".into()));
    }
    Ok((next_url, next_host, next_port))
}

fn remaining_budget(deadline: Instant, total_secs: u64) -> Result<Duration, FetchError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(FetchError::TimedOut(total_secs))
}

/// Perform a scoped, GET-only HTTP(S) fetch using the system DNS resolver.
pub async fn fetch(req: &FetchRequest) -> Result<FetchResponse, FetchError> {
    let proxy_cfg = EnvProxyConfig::from_env();
    fetch_with_resolver_and_proxy(req, std::sync::Arc::new(SystemHostResolver), &proxy_cfg).await
}

/// Perform a scoped, GET-only HTTP(S) fetch using an explicit [`HostResolver`].
///
/// When `use_env_proxy` is `false` (the direct-connect path), every hop resolves the hostname via
/// `resolver`, validates every returned IP against `is_non_public_ip` + `req.allowed_non_public`,
/// and connects exclusively to those validated socket addresses via `resolve_to_addrs`.
///
/// When `use_env_proxy` is `true`, each hop checks [`EnvProxyConfig::from_env`] to determine
/// whether a proxy actually applies to that hop's scheme and host (respecting `NO_PROXY`). Any
/// hop that would connect directly still runs full DNS validation and address pinning.
pub async fn fetch_with_resolver(
    req: &FetchRequest,
    resolver: std::sync::Arc<dyn HostResolver>,
    use_env_proxy: bool,
) -> Result<FetchResponse, FetchError> {
    let proxy_cfg = if use_env_proxy {
        EnvProxyConfig::from_env()
    } else {
        EnvProxyConfig::none()
    };
    fetch_with_resolver_and_proxy(req, resolver, &proxy_cfg).await
}

/// Perform a scoped, GET-only HTTP(S) fetch using an explicit [`HostResolver`] and
/// [`EnvProxyConfig`].
pub async fn fetch_with_resolver_and_proxy(
    req: &FetchRequest,
    resolver: std::sync::Arc<dyn HostResolver>,
    proxy_cfg: &EnvProxyConfig,
) -> Result<FetchResponse, FetchError> {
    let timeout_secs = req
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let max_text_bytes = req
        .max_bytes
        .unwrap_or(DEFAULT_TEXT_CAP_BYTES)
        .clamp(1, MAX_TEXT_CAP_BYTES);
    let max_raw_bytes = req
        .max_raw_bytes
        .unwrap_or(MAX_RAW_BODY_BYTES)
        .clamp(1, MAX_RAW_BODY_BYTES);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    let (mut current_url, mut current_host, mut current_port) = validate_url_syntax(&req.url)?;
    let initial_host = current_host.clone();
    let initial_port = current_port;
    let mut left_initial_origin = false;
    let mut visited: Vec<Url> = Vec::new();
    let mut was_https = current_url.scheme() == "https";

    for hop in 0..=MAX_REDIRECTS {
        let remaining = remaining_budget(deadline, timeout_secs)?;
        // Never let a redirect from an untrusted or different origin (or a bounce through another
        // origin) pivot into a policy-allowed non-public target.
        let effective_allowed_non_public: &[AllowedTarget] = if left_initial_origin {
            &[]
        } else {
            &req.allowed_non_public
        };
        let hop_uses_proxy = proxy_cfg.applies_to(&current_url);

        let client = if hop_uses_proxy {
            // Even when routing through bee's proxy scope, enforce IP-literal and localhost
            // checks locally before sending the request.
            if let Ok(ip) = current_host.parse::<IpAddr>() {
                validate_resolved_addrs(
                    &current_host,
                    current_port,
                    &[SocketAddr::new(ip, current_port)],
                    effective_allowed_non_public,
                )?;
            } else if is_localhost_name(&current_host) {
                let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
                if !effective_allowed_non_public
                    .iter()
                    .any(|e| e.matches(&current_host, current_port, loopback))
                {
                    return Err(FetchError::Refused(format!(
                        "host '{current_host}:{current_port}' is a loopback name (not allowed by policy)"
                    )));
                }
            }
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(remaining)
                .timeout(remaining)
                .user_agent("bee-fetch/0.1")
                .build()
                .map_err(|e| FetchError::Network(format!("building HTTP client: {e}")))?
        } else {
            let validated_addrs = resolve_and_validate(
                &current_host,
                current_port,
                effective_allowed_non_public,
                resolver.clone(),
                remaining,
            )
            .await?;
            let remaining = remaining_budget(deadline, timeout_secs)?;
            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(remaining)
                .timeout(remaining)
                .user_agent("bee-fetch/0.1")
                .no_proxy();
            if current_host.parse::<IpAddr>().is_err() {
                builder = builder.resolve_to_addrs(&current_host, &validated_addrs);
            }
            builder
                .build()
                .map_err(|e| FetchError::Network(format!("building HTTP client: {e}")))?
        };

        let remaining = remaining_budget(deadline, timeout_secs)?;
        let mut resp = tokio::time::timeout(remaining, client.get(current_url.clone()).send())
            .await
            .map_err(|_| FetchError::TimedOut(timeout_secs))?
            .map_err(|e| FetchError::Network(with_causes(&e)))?;

        let status = resp.status();
        if is_redirect_status(status) {
            if let Some(loc_hdr) = resp.headers().get(LOCATION) {
                let loc = loc_hdr.to_str().map_err(|_| {
                    FetchError::Refused("redirect Location header is not valid UTF-8".into())
                })?;
                let (next_url, next_host, next_port) =
                    resolve_redirect_hop(&current_url, loc, hop, was_https, &visited)?;
                if !same_target_origin(&initial_host, initial_port, &next_host, next_port) {
                    left_initial_origin = true;
                }
                visited.push(current_url);
                if next_url.scheme() == "https" {
                    was_https = true;
                }
                current_url = next_url;
                current_host = next_host;
                current_port = next_port;
                continue;
            }
        }

        if req.status_only {
            return Ok(FetchResponse {
                final_url: current_url.to_string(),
                final_host: current_host,
                status: status.as_u16(),
                content_type: None,
                content: String::new(),
                truncated: false,
            });
        }

        if !status.is_success() {
            return Err(FetchError::HttpStatus {
                status: status.as_u16(),
                final_url: current_url.to_string(),
            });
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string());

        if let Some(ct) = content_type.as_deref() {
            if is_binary_content_type(ct) {
                return Err(FetchError::Refused(format!(
                    "refusing non-text content-type '{ct}'"
                )));
            }
        }

        let mut raw = Vec::new();
        let mut raw_truncated = false;
        loop {
            let remaining = remaining_budget(deadline, timeout_secs)?;
            let next_chunk = tokio::time::timeout(remaining, resp.chunk())
                .await
                .map_err(|_| FetchError::TimedOut(timeout_secs))?
                .map_err(|e| FetchError::Network(format!("reading response body: {e}")))?;
            let Some(chunk) = next_chunk else {
                break;
            };
            let room = max_raw_bytes.saturating_sub(raw.len());
            if chunk.len() > room {
                raw.extend_from_slice(&chunk[..room]);
                raw_truncated = true;
                break;
            }
            raw.extend_from_slice(&chunk);
        }

        let sniff_len = raw.len().min(512);
        if raw[..sniff_len].contains(&0) {
            return Err(FetchError::Refused(
                "refusing binary response body (contains NUL bytes)".into(),
            ));
        }

        let decoded = String::from_utf8_lossy(&raw);
        let text = if is_html(content_type.as_deref(), &decoded) {
            html_to_text(&decoded)
        } else {
            decoded.into_owned()
        };

        let (content, text_truncated) = truncate_utf8(&text, max_text_bytes);
        let truncated = raw_truncated || text_truncated;

        return Ok(FetchResponse {
            final_url: current_url.to_string(),
            final_host: current_host,
            status: status.as_u16(),
            content_type,
            content,
            truncated,
        });
    }

    Err(FetchError::Refused(format!(
        "redirect limit exceeded (max {MAX_REDIRECTS} hops)"
    )))
}

/// `e` and what caused it: reqwest's own text says only that sending failed, not whether the name did
/// not resolve, the connection was refused or the certificate was bad.
fn with_causes(e: &reqwest::Error) -> String {
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        let line = c.to_string();
        if !text.contains(&line) {
            text.push_str(": ");
            text.push_str(&line);
        }
        cause = c.source();
    }
    text
}

fn is_binary_content_type(ct: &str) -> bool {
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.starts_with("image/")
        || media.starts_with("audio/")
        || media.starts_with("video/")
        || media.starts_with("font/")
        || matches!(
            media.as_str(),
            "application/octet-stream"
                | "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/wasm"
        )
}

fn is_html(content_type: Option<&str>, body: &str) -> bool {
    if let Some(ct) = content_type {
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media == "text/html" || media == "application/xhtml+xml" {
            return true;
        }
        if !media.is_empty() {
            return false;
        }
    }
    let head = body.trim_start();
    let prefix: String = head.chars().take(32).collect();
    let lower = prefix.to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let end = s.floor_char_boundary(max_bytes);
    (s[..end].to_string(), true)
}

/// Reduce an HTML document to clean, readable plain text in a single linear pass.
///
/// Strips `<script>`, `<style>`, `<noscript>`, `<svg>`, `<template>`, and HTML comments; inserts
/// structural newlines for block elements and `- ` bullets for list items; decodes standard HTML
/// entities; and collapses redundant whitespace.
pub fn html_to_text(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(len.min(DEFAULT_TEXT_CAP_BYTES));
    let mut skip_until_end_tag: Option<&'static str> = None;
    let mut in_pre = false;

    while i < len {
        if let Some(skip_tag) = skip_until_end_tag {
            if let Some(rel) = find_closing_tag(&html[i..], skip_tag) {
                i += rel;
                skip_until_end_tag = None;
            } else {
                break;
            }
            continue;
        }

        if bytes[i] == b'<' {
            // HTML comment: <!-- ... -->
            if html[i..].starts_with("<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i += 4 + end + 3;
                } else {
                    break;
                }
                continue;
            }

            // Find end of tag, respecting quoted attribute values.
            if let Some(tag_end) = find_tag_end(&html[i..]) {
                let raw_tag = &html[i + 1..i + tag_end];
                i += tag_end + 1;

                let trimmed = raw_tag.trim();
                let is_closing = trimmed.starts_with('/');
                let name_start = trimmed.trim_start_matches('/').trim_start();
                let name_end = name_start
                    .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
                    .unwrap_or(name_start.len());
                let tag_name = name_start[..name_end].to_ascii_lowercase();
                let self_closing = trimmed.ends_with('/');

                if !is_closing && !self_closing {
                    match tag_name.as_str() {
                        "script" => {
                            skip_until_end_tag = Some("script");
                            continue;
                        }
                        "style" => {
                            skip_until_end_tag = Some("style");
                            continue;
                        }
                        "noscript" => {
                            skip_until_end_tag = Some("noscript");
                            continue;
                        }
                        "svg" => {
                            skip_until_end_tag = Some("svg");
                            continue;
                        }
                        "template" => {
                            skip_until_end_tag = Some("template");
                            continue;
                        }
                        _ => {}
                    }
                }

                match tag_name.as_str() {
                    "pre" => {
                        in_pre = !is_closing;
                        push_block_break(&mut out);
                    }
                    "br" => out.push('\n'),
                    "hr" => {
                        push_block_break(&mut out);
                        out.push_str("---\n");
                    }
                    "li" if !is_closing => {
                        push_line_break(&mut out);
                        out.push_str("- ");
                    }
                    "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "nav"
                    | "aside" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "blockquote"
                    | "table" | "tr" | "ul" | "ol" | "dl" | "dt" | "dd" | "title" => {
                        push_block_break(&mut out);
                    }
                    "td" | "th" if is_closing && !out.ends_with('\t') && !out.ends_with('\n') => {
                        out.push('\t');
                    }
                    _ => {}
                }
                continue;
            }
        }

        // Plain text slice up to the next '<'. When we fell through from an unclosed '<' at `i`
        // (e.g., `a < b` or an unclosed attribute quote), search after `i` so every iteration
        // makes strict forward progress (`bytes[i] == b'<'` guarantees `i + 1` is a char boundary).
        let search_start = if bytes[i] == b'<' { i + 1 } else { i };
        let next_lt = html[search_start..]
            .find('<')
            .map(|p| search_start + p)
            .unwrap_or(len);
        let chunk = decode_entities(&html[i..next_lt]);
        if in_pre {
            out.push_str(&chunk);
        } else {
            append_collapsed_text(&mut out, &chunk);
        }
        i = next_lt;
    }

    normalize_blank_lines(&out)
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn find_closing_tag(s: &str, tag: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(rel) = s[offset..].find("</") {
        let pos = offset + rel;
        let rest = &s[pos + 2..];
        let trimmed = rest.trim_start();
        if trimmed
            .as_bytes()
            .get(..tag.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(tag.as_bytes()))
        {
            let after = &trimmed[tag.len()..];
            if after.is_empty()
                || after.starts_with('>')
                || after.starts_with(|c: char| c.is_ascii_whitespace())
            {
                if let Some(gt) = s[pos..].find('>') {
                    return Some(pos + gt + 1);
                }
                return Some(s.len());
            }
        }
        offset = pos + 2;
    }
    None
}

fn push_line_break(out: &mut String) {
    let trimmed = out.trim_end_matches([' ', '\t']);
    let new_len = trimmed.len();
    out.truncate(new_len);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

fn push_block_break(out: &mut String) {
    push_line_break(out);
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
}

fn append_collapsed_text(out: &mut String, text: &str) {
    let mut pending_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                out.push(' ');
            }
            pending_space = false;
            out.push(ch);
        }
    }
    if pending_space && !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
        out.push(' ');
    }
}

fn normalize_blank_lines(s: &str) -> String {
    let mut lines = Vec::new();
    let mut prev_blank = true;
    for line in s.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            if !prev_blank {
                lines.push("");
                prev_blank = true;
            }
        } else {
            lines.push(trimmed);
            prev_blank = false;
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        if let Some(semi) = rest[1..].find(';') {
            if semi <= 12 {
                let entity = &rest[1..1 + semi];
                if let Some(decoded) = decode_one_entity(entity) {
                    out.push_str(&decoded);
                    rest = &rest[1 + semi + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

fn decode_one_entity(entity: &str) -> Option<String> {
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let code = dec.parse::<u32>().ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    match entity {
        "amp" => Some("&".into()),
        "lt" => Some("<".into()),
        "gt" => Some(">".into()),
        "quot" => Some("\"".into()),
        "apos" => Some("'".into()),
        "nbsp" => Some(" ".into()),
        "ndash" => Some("\u{2013}".into()),
        "mdash" => Some("\u{2014}".into()),
        "hellip" => Some("\u{2026}".into()),
        "copy" => Some("\u{00a9}".into()),
        _ => None,
    }
}

/// Entry point for `bee fetch-worker`: reads one [`FetchRequest`] JSON from `stdin`, executes the
/// fetch inside the current (scoped) process, and writes [`FetchResponse`] JSON to `stdout` on
/// exit `0` or a diagnostic to `stderr` on non-zero exit (`1` refused, `2` network/IO/HTTP error).
pub fn run_worker(stdin: &mut impl Read, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    let mut buf = Vec::new();
    if let Err(e) = stdin.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut buf) {
        let _ = writeln!(stderr, "fetch-worker: reading request: {e}");
        return 2;
    }
    if buf.len() as u64 > MAX_REQUEST_BYTES {
        let _ = writeln!(
            stderr,
            "fetch-worker: request exceeds {MAX_REQUEST_BYTES} bytes"
        );
        return 1;
    }
    let req: FetchRequest = match serde_json::from_slice(&buf) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(stderr, "fetch-worker: invalid request JSON: {e}");
            return 1;
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(stderr, "fetch-worker: runtime init failed: {e}");
            return 2;
        }
    };

    match rt.block_on(fetch(&req)) {
        Ok(resp) => match serde_json::to_string(&resp) {
            Ok(json) => {
                if let Err(e) = writeln!(stdout, "{json}").and_then(|()| stdout.flush()) {
                    let _ = writeln!(stderr, "fetch-worker: writing output: {e}");
                    return 2;
                }
                0
            }
            Err(e) => {
                let _ = writeln!(stderr, "fetch-worker: encoding response: {e}");
                2
            }
        },
        Err(err @ FetchError::Refused(_)) => {
            let _ = writeln!(stderr, "{err}");
            WORKER_REFUSED as u8
        }
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            WORKER_FAILED as u8
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    struct StaticResolver(HashMap<String, Vec<IpAddr>>);

    impl StaticResolver {
        fn shared(entries: &[(&str, &[&str])]) -> Arc<dyn HostResolver> {
            let mut map = HashMap::new();
            for (host, ips) in entries {
                map.insert(
                    bee_core::pattern::normalize_host(host),
                    ips.iter().map(|ip| ip.parse::<IpAddr>().unwrap()).collect(),
                );
            }
            Arc::new(Self(map))
        }
    }

    impl HostResolver for StaticResolver {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
            let key = bee_core::pattern::normalize_host(host);
            self.0
                .get(&key)
                .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
                .ok_or_else(|| format!("unknown host '{host}'"))
        }
    }

    #[test]
    fn url_validation_enforces_http_https_and_forbids_credentials() {
        assert!(validate_url_syntax("https://example.com/docs").is_ok());
        assert!(validate_url_syntax("http://example.com:8080/a?b=1").is_ok());

        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/file",
            "gopher://example.com/",
            "https://user:pass@example.com/",
            "http://token@example.com/",
            "not-a-url",
        ] {
            assert!(
                matches!(validate_url_syntax(bad), Err(FetchError::Refused(_))),
                "expected refusal for {bad}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_non_public_ip_literals_and_dns_resolutions_unless_policy_names_them() {
        let resolver = StaticResolver::shared(&[
            ("rebind-loopback.test", &["127.0.0.1"]),
            ("rebind-rfc1918.test", &["10.0.0.5"]),
            ("rebind-cgnat.test", &["100.64.1.2"]),
            ("rebind-metadata.test", &["169.254.169.254"]),
            ("rebind-ula.test", &["fd00:ec2::254"]),
            ("rebind-dual.test", &["93.184.216.34", "192.168.1.1"]),
            ("public.test", &["93.184.216.34"]),
        ]);

        // IP literals and hostnames resolving to private/loopback/link-local/CGNAT/metadata IPs
        // are all refused when no policy exception names them.
        for (host, port) in [
            ("127.0.0.1", 80),
            ("::1", 80),
            ("::ffff:127.0.0.1", 80),
            ("10.1.2.3", 443),
            ("172.16.5.4", 443),
            ("192.168.0.1", 80),
            ("100.64.0.1", 80),
            ("100.100.100.200", 80),
            ("169.254.169.254", 80),
            ("0.0.0.0", 80),
            ("0.1.2.3", 80),
            ("localhost", 8080),
            ("rebind-loopback.test", 80),
            ("rebind-rfc1918.test", 443),
            ("rebind-cgnat.test", 443),
            ("rebind-metadata.test", 80),
            ("rebind-ula.test", 80),
            ("rebind-dual.test", 443),
        ] {
            let res =
                resolve_and_validate(host, port, &[], resolver.clone(), Duration::from_secs(5))
                    .await;
            assert!(
                matches!(res, Err(FetchError::Refused(_))),
                "expected refusal for {host}:{port}, got {res:?}"
            );
        }

        // Public IP resolution is accepted.
        let ok = resolve_and_validate(
            "public.test",
            443,
            &[],
            resolver.clone(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(ok, vec!["93.184.216.34:443".parse().unwrap()]);

        // Policy naming `127.0.0.1:8080` permits ONLY `127.0.0.1:8080` (not another port, and not
        // an unrelated hostname resolving to 127.0.0.1!).
        let policy_allow = vec![
            AllowedTarget::new("127.0.0.1", 8080),
            AllowedTarget::new("rebind-rfc1918.test", 8443),
        ];
        assert!(resolve_and_validate(
            "127.0.0.1",
            8080,
            &policy_allow,
            resolver.clone(),
            Duration::from_secs(5),
        )
        .await
        .is_ok());
        assert!(
            matches!(
                resolve_and_validate(
                    "127.0.0.1",
                    9090,
                    &policy_allow,
                    resolver.clone(),
                    Duration::from_secs(5),
                )
                .await,
                Err(FetchError::Refused(_))
            ),
            "wrong port must still be refused"
        );
        assert!(
            matches!(
                resolve_and_validate(
                    "rebind-loopback.test",
                    8080,
                    &policy_allow,
                    resolver.clone(),
                    Duration::from_secs(5),
                )
                .await,
                Err(FetchError::Refused(_))
            ),
            "an unrelated hostname resolving to an allowed IP must still be refused"
        );
        assert!(resolve_and_validate(
            "rebind-rfc1918.test",
            8443,
            &policy_allow,
            resolver.clone(),
            Duration::from_secs(5),
        )
        .await
        .is_ok());
    }

    #[test]
    fn html_to_text_strips_scripts_styles_comments_and_decodes_entities() {
        let html = r#"<!doctype html>
<html>
  <head>
    <title>Bee Docs &amp; Guide</title>
    <style>body { color: red; }</style>
    <script>alert("ignore me");</script>
  </head>
  <body>
    <!-- secret comment -->
    <h1>Welcome &mdash; Bee</h1>
    <p>First &lt;paragraph&gt; with   extra   spaces.</p>
    <ul>
      <li>Item &#x31;</li>
      <li>Item &#50;</li>
    </ul>
    <noscript>hidden</noscript>
    <svg><text>vector</text></svg>
  </body>
</html>"#;

        let text = html_to_text(html);
        assert!(text.contains("Bee Docs & Guide"), "{text}");
        assert!(text.contains("Welcome \u{2014} Bee"), "{text}");
        assert!(
            text.contains("First <paragraph> with extra spaces."),
            "{text}"
        );
        assert!(text.contains("- Item 1"), "{text}");
        assert!(text.contains("- Item 2"), "{text}");
        assert!(!text.contains("alert("), "{text}");
        assert!(!text.contains("color: red"), "{text}");
        assert!(!text.contains("secret comment"), "{text}");
        assert!(!text.contains("hidden"), "{text}");
        assert!(!text.contains("vector"), "{text}");
    }

    #[test]
    fn extracts_allowed_targets_from_network_and_http_policy() {
        let toml = r#"
[policy]
name = "test"

[policy.network]
allow = ["127.0.0.1:8080", "internal.test:443"]

[policy.http]
egress = ["docs.internal:8443"]
"#;
        let policy = Policy::from_toml(toml).unwrap();
        let targets = allowed_targets_from_policy(&policy);
        assert!(targets.contains(&AllowedTarget::new("127.0.0.1", 8080)));
        assert!(targets.contains(&AllowedTarget::new("internal.test", 443)));
        assert!(targets.contains(&AllowedTarget::new("docs.internal", 8443)));
    }

    #[test]
    fn redirect_hop_validation_blocks_downgrade_schemes_creds_loops_and_hop_cap() {
        let https_origin = Url::parse("https://docs.example/a").unwrap();

        // Relative HTTPS redirect succeeds.
        let (next, host, port) = resolve_redirect_hop(&https_origin, "/b", 0, true, &[]).unwrap();
        assert_eq!(next.as_str(), "https://docs.example/b");
        assert_eq!(host, "docs.example");
        assert_eq!(port, 443);

        // HTTPS -> HTTP downgrade refused.
        assert!(matches!(
            resolve_redirect_hop(&https_origin, "http://docs.example/b", 0, true, &[]),
            Err(FetchError::Refused(msg)) if msg.contains("downgrade")
        ));

        // Non-HTTP scheme and credentials in redirect Location refused.
        for bad in [
            "file:///etc/passwd",
            "ftp://docs.example/file",
            "https://user:pass@docs.example/b",
        ] {
            assert!(
                matches!(
                    resolve_redirect_hop(&https_origin, bad, 0, true, &[]),
                    Err(FetchError::Refused(_))
                ),
                "expected refusal for redirect to {bad}"
            );
        }

        // Self-redirect loop refused.
        assert!(matches!(
            resolve_redirect_hop(&https_origin, "/a", 0, true, &[]),
            Err(FetchError::Refused(msg)) if msg.contains("loop")
        ));

        // Hop cap enforced.
        assert!(matches!(
            resolve_redirect_hop(&https_origin, "/c", MAX_REDIRECTS, true, &[]),
            Err(FetchError::Refused(msg)) if msg.contains("redirect limit")
        ));
    }

    #[test]
    fn html_to_text_terminates_on_unclosed_tags_quotes_and_multibyte_closing_tags() {
        // Previously looped forever at 100% CPU when '<' had no matching '>'.
        assert_eq!(html_to_text("<html><p>a < b"), "a < b");
        assert_eq!(html_to_text("<<<<<"), "<<<<<");
        let unclosed_quote = html_to_text(r#"<a title="unclosed>text<p>hello</p>"#);
        assert!(unclosed_quote.contains("hello"), "{unclosed_quote}");

        // Previously panicked on UTF-8 char boundary inside `find_closing_tag`.
        assert_eq!(html_to_text("<svg></éé></svg><p>ok</p>"), "ok");
        assert_eq!(
            html_to_text("<script></日本語></script><p>after</p>"),
            "after"
        );
        assert_eq!(html_to_text("<svg></éé>"), "");
    }

    #[tokio::test]
    async fn policy_named_hostname_blocks_imds_loopback_special_and_mixed_rebinding() {
        let resolver = StaticResolver::shared(&[
            ("imds.example", &["169.254.169.254"]),
            ("ll6.example", &["fe80::1"]),
            ("loopback.example", &["127.0.0.1"]),
            ("loopback6.example", &["::1"]),
            ("mapped-loopback.example", &["::ffff:127.0.0.1"]),
            ("nat64-imds.example", &["64:ff9b::169.254.169.254"]),
            ("nat64-local.example", &["64:ff9b:1::10.0.0.1"]),
            ("v4compat.example", &["::127.0.0.1"]),
            ("sixtofour.example", &["2002:a00:1::1"]),
            ("teredo.example", &["2001::1"]),
            ("sitelocal.example", &["fec0::1"]),
            ("unspec.example", &["0.0.0.0"]),
            ("mixed.example", &["93.184.216.34", "10.0.0.5"]),
            ("internal.corp", &["10.0.0.5", "fd00::1"]),
            ("localhost", &["127.0.0.1", "::1"]),
            ("evil-localhost.localhost", &["10.0.0.5"]),
        ]);

        let policy_allow = vec![
            AllowedTarget::new("imds.example", 80),
            AllowedTarget::new("ll6.example", 80),
            AllowedTarget::new("loopback.example", 80),
            AllowedTarget::new("loopback6.example", 80),
            AllowedTarget::new("mapped-loopback.example", 80),
            AllowedTarget::new("nat64-imds.example", 80),
            AllowedTarget::new("nat64-local.example", 80),
            AllowedTarget::new("v4compat.example", 80),
            AllowedTarget::new("sixtofour.example", 80),
            AllowedTarget::new("teredo.example", 80),
            AllowedTarget::new("sitelocal.example", 80),
            AllowedTarget::new("unspec.example", 80),
            AllowedTarget::new("mixed.example", 443),
            AllowedTarget::new("internal.corp", 443),
            AllowedTarget::new("localhost", 8080),
            AllowedTarget::new("evil-localhost.localhost", 8080),
        ];

        for (host, port) in [
            ("imds.example", 80),
            ("ll6.example", 80),
            ("loopback.example", 80),
            ("loopback6.example", 80),
            ("mapped-loopback.example", 80),
            ("nat64-imds.example", 80),
            ("nat64-local.example", 80),
            ("v4compat.example", 80),
            ("sixtofour.example", 80),
            ("teredo.example", 80),
            ("sitelocal.example", 80),
            ("unspec.example", 80),
            ("mixed.example", 443),
            ("evil-localhost.localhost", 8080),
        ] {
            let res = resolve_and_validate(
                host,
                port,
                &policy_allow,
                resolver.clone(),
                Duration::from_secs(5),
            )
            .await;
            assert!(
                matches!(res, Err(FetchError::Refused(_))),
                "expected refusal for policy-named host {host}:{port}, got {res:?}"
            );
        }

        // Legitimate private-only named host and localhost-only loopback remain allowed.
        assert!(resolve_and_validate(
            "internal.corp",
            443,
            &policy_allow,
            resolver.clone(),
            Duration::from_secs(5),
        )
        .await
        .is_ok());
        assert!(resolve_and_validate(
            "localhost",
            8080,
            &policy_allow,
            resolver,
            Duration::from_secs(5),
        )
        .await
        .is_ok());
    }

    #[test]
    fn env_proxy_config_checks_scheme_and_no_proxy_rules() {
        let u = |s: &str| Url::parse(s).unwrap();

        let http_only = EnvProxyConfig {
            http_proxy: true,
            https_proxy: false,
            all_proxy: false,
            no_proxy: Vec::new(),
        };
        assert!(http_only.applies_to(&u("http://example.com/")));
        assert!(!http_only.applies_to(&u("https://example.com/")));

        let https_only = EnvProxyConfig {
            http_proxy: false,
            https_proxy: true,
            all_proxy: false,
            no_proxy: Vec::new(),
        };
        assert!(!https_only.applies_to(&u("http://example.com/")));
        assert!(https_only.applies_to(&u("https://example.com/")));

        let wildcard_bypass = EnvProxyConfig {
            http_proxy: true,
            https_proxy: true,
            all_proxy: true,
            no_proxy: vec!["*".into()],
        };
        assert!(!wildcard_bypass.applies_to(&u("http://example.com/")));
        assert!(!wildcard_bypass.applies_to(&u("https://example.com/")));

        let selective = EnvProxyConfig {
            http_proxy: true,
            https_proxy: true,
            all_proxy: false,
            no_proxy: vec![
                "rebind.evil.test".into(),
                ".corp.internal".into(),
                "127.0.0.0/8".into(),
                "example.com:8443".into(),
                "[::1]:8080".into(),
            ],
        };
        assert!(!selective.applies_to(&u("https://rebind.evil.test/")));
        assert!(!selective.applies_to(&u("https://sub.rebind.evil.test/")));
        assert!(!selective.applies_to(&u("https://corp.internal/")));
        assert!(!selective.applies_to(&u("https://api.corp.internal/")));
        assert!(selective.applies_to(&u("https://notcorp.internal/")));
        assert!(!selective.applies_to(&u("http://127.0.0.1:9000/")));
        assert!(!selective.applies_to(&u("https://example.com:8443/")));
        assert!(selective.applies_to(&u("https://example.com/")));
        assert!(!selective.applies_to(&u("http://[::1]:8080/")));
        assert!(selective.applies_to(&u("http://[::1]:9090/")));

        assert!(is_valid_proxy_value("http://127.0.0.1:8080"));
        assert!(is_valid_proxy_value("http://call:tok@127.0.0.1:8080"));
        assert!(!is_valid_proxy_value(""));
        assert!(!is_valid_proxy_value("   "));
        assert!(!is_valid_proxy_value("://bad"));
    }
}
