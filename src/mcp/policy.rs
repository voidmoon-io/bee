//! MCP policy: the `[mcp]` table — the master switch, domain allowlist/denylist, and the server
//! list. Pure declarative data (Constitution IV, always compiled). Domain *matching* and resolution
//! land in the remote slice (US9/T025); this module carries the types and their parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::config::McpServerConfig;

/// Maximum number of HTTP redirect hops followed for a remote MCP server connection.
pub const MAX_REMOTE_REDIRECTS: usize = 5;

/// A single allow/deny domain rule: `"example.com"` or `"*.example.com"` (subdomains only, never the
/// bare apex). The type moved into `bee-core` as [`bee_core::HostPattern`] (019-http-intercept), so
/// `[policy.http]` attenuation shares exactly these semantics; the MCP name is kept as an alias.
pub use bee_core::HostPattern as DomainPattern;

/// Extract the hostname from a URL (scheme/userinfo/port/path stripped), for domain gating. Handles
/// bracketed IPv6 literals. Returns `None` if no host is present.
pub fn url_host(url: &str) -> Option<&str> {
    let after_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(rest) // IPv6 literal
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    (!host.is_empty()).then_some(host)
}

/// Extract the unbracketed host string from a parsed [`reqwest::Url`].
pub fn parsed_url_host(url: &reqwest::Url) -> Option<&str> {
    let raw = url.host_str()?;
    let host = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    (!host.is_empty()).then_some(host)
}

/// Whether two parsed HTTP(S) URLs have the exact same `(scheme, host, port)` origin.
pub fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    if a.scheme() != b.scheme() || a.port_or_known_default() != b.port_or_known_default() {
        return false;
    }
    match (parsed_url_host(a), parsed_url_host(b)) {
        (Some(ha), Some(hb)) => {
            bee_core::pattern::normalize_host(ha) == bee_core::pattern::normalize_host(hb)
        }
        _ => false,
    }
}

/// Normalize an IP address, unwrapping IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Whether `host` is `localhost` or a `*.localhost` subdomain (RFC 6761 §6.3), after
/// case-folding and stripping any trailing root dot.
pub fn is_localhost_name(host: &str) -> bool {
    let norm = bee_core::pattern::normalize_host(host);
    norm == "localhost" || norm.ends_with(".localhost")
}

/// Parse `host` (after trimming and stripping any trailing dot) as an IP address and canonicalize
/// IPv4-mapped IPv6 addresses.
fn parse_canonical_ip(host: &str) -> Option<IpAddr> {
    let norm = bee_core::pattern::normalize_host(host);
    norm.parse::<IpAddr>().ok().map(canonical_ip)
}

/// Whether `pattern` matches `host` for the **denylist**: matches normal domain rules and also
/// treats alternate IP encodings with the same canonical address (e.g. `::ffff:7f00:1` vs
/// `127.0.0.1`, or expanded IPv6 vs compressed IPv6) as matching an exact IP rule.
fn denied_pattern_matches(
    pattern: &DomainPattern,
    norm_host: &str,
    host_ip: Option<IpAddr>,
) -> bool {
    if pattern.matches(norm_host) {
        return true;
    }
    if let (DomainPattern::Exact(entry), Some(ip)) = (pattern, host_ip) {
        if let Ok(entry_ip) = entry.parse::<IpAddr>() {
            return canonical_ip(entry_ip) == ip;
        }
    }
    false
}

/// Coarse address class used for SSRF prevention and DNS-rebinding boundaries across `web_fetch`,
/// remote MCP transport, and proxy scope dynamic admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpClass {
    Public,
    Private,
    Loopback,
    LinkLocal,
    Special,
}

fn classify_v4(v4: Ipv4Addr) -> IpClass {
    let octets = v4.octets();
    if v4.is_loopback() {
        IpClass::Loopback
    } else if v4.is_link_local() {
        IpClass::LinkLocal
    } else if v4.is_private()
        // Shared address space / CGNAT (100.64.0.0/10)
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
    {
        IpClass::Private
    } else if v4.is_unspecified()
        // "This network" (0.0.0.0/8), which Linux routes to loopback
        || octets[0] == 0
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // Benchmarking (198.18.0.0/15) & IETF protocol assignments (192.0.0.0/24)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // Reserved (240.0.0.0/4)
        || (octets[0] & 0xf0) == 240
    {
        IpClass::Special
    } else {
        IpClass::Public
    }
}

fn classify_v6(v6: Ipv6Addr) -> IpClass {
    // Unwrap IPv4-mapped IPv6 (`::ffff:0:0/96`) so `::ffff:169.254.169.254`, `::ffff:127.0.0.1`,
    // and `::ffff:10.0.0.1` are classified identically to their IPv4 equivalents.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let segs = v6.segments();
    if v6.is_loopback() {
        IpClass::Loopback
    } else if (segs[0] & 0xffc0) == 0xfe80 {
        // Link-local unicast (fe80::/10)
        IpClass::LinkLocal
    } else if (segs[0] & 0xfe00) == 0xfc00 {
        // Unique local (fc00::/7)
        IpClass::Private
    } else if v6.is_unspecified()
        || v6.is_multicast()
        // Only IANA Global Unicast (2000::/3) is public; this blocks NAT64 (64:ff9b::/96,
        // 64:ff9b:1::/48), IPv4-compatible (::/96), SIIT (::ffff:0:0:0/96), discard (100::/64),
        // deprecated site-local (fec0::/10), and unallocated space.
        || (segs[0] & 0xe000) != 0x2000
        // Documentation (2001:db8::/32)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        // IETF protocol assignments (2001::/23 — includes Teredo 2001::/32 & benchmarking)
        || (segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0)
        // 6to4 transition (2002::/16)
        || segs[0] == 0x2002
    {
        IpClass::Special
    } else {
        IpClass::Public
    }
}

/// Classify `ip` into its coarse routing / trust class (unwrapping IPv4-mapped IPv6).
pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Whether `ip` lies outside public unicast space — including loopback, RFC1918 private,
/// link-local (cloud metadata `169.254.169.254`, `fe80::/10`), CGNAT (`100.64.0.0/10`), ULA,
/// unspecified, multicast, documentation, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`),
/// IPv4-compatible (`::/96`), SIIT (`::ffff:0:0:0/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`),
/// deprecated site-local (`fec0::/10`), and reserved/unallocated space.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    classify_ip(ip) != IpClass::Public
}

/// The `[mcp]` table. Every field defaults (fail-closed): an absent/partial `[mcp]` is disabled with
/// no remote reachability (research R10/R11).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpPolicy {
    /// Master switch. `false`/absent ⇒ no MCP servers, no MCP tools (SC-027).
    pub enabled: bool,
    /// Remote allowlist. Empty ⇒ no remote server may connect (deny-by-default).
    pub allowed_domains: Vec<DomainPattern>,
    /// Always-denied domains; take precedence over `allowed_domains`.
    pub denied_domains: Vec<DomainPattern>,
    /// Cap on simultaneously-connected servers.
    pub max_servers: u32,
    /// Per-MCP-tool-call timeout, seconds (FR-038).
    pub tool_timeout_secs: u64,
    /// Whether the agent may connect to servers not listed in `servers`. Fail-closed default (FR-040).
    pub allow_dynamic_connect: bool,
    /// The `[[mcp.servers]]` array.
    pub servers: Vec<McpServerConfig>,
}

impl Default for McpPolicy {
    fn default() -> Self {
        McpPolicy {
            enabled: false,
            allowed_domains: Vec::new(),
            denied_domains: Vec::new(),
            max_servers: 5,
            tool_timeout_secs: 30,
            allow_dynamic_connect: false,
            servers: Vec::new(),
        }
    }
}

impl McpPolicy {
    /// Load an MCP policy from a standalone TOML file with a top-level `[mcp]` table (and
    /// `[[mcp.servers]]`) — used by the REPL's `--mcp-config` (US10).
    pub fn from_path(path: &std::path::Path) -> Result<McpPolicy, crate::config::ConfigError> {
        #[derive(Deserialize)]
        struct McpFile {
            #[serde(default)]
            mcp: McpPolicy,
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| crate::config::ConfigError::read(path, e))?;
        let file: McpFile =
            toml::from_str(&text).map_err(|e| crate::config::ConfigError::parse(path, e))?;
        file.mcp
            .validate()
            .map_err(crate::config::ConfigError::Invalid)?;
        Ok(file.mcp)
    }

    /// The per-tool-call timeout as a `Duration`.
    pub fn tool_timeout(&self) -> Duration {
        Duration::from_secs(self.tool_timeout_secs)
    }

    /// The names of every configured `token_env` — added to the sandbox credential strip-list so MCP
    /// tokens never leak into a stdio server child's environment (FR-041, T012).
    pub fn token_env_names(&self) -> Vec<String> {
        self.servers
            .iter()
            .filter_map(|s| s.token_env.clone())
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// Decide whether a remote MCP server at `host` may be connected (FR-035). Resolution order:
    /// **denied → allowed → deny-by-default**. IP literals never match wildcard domain rules, and
    /// denylist IP entries also block alternate encodings (such as IPv4-mapped IPv6) of the same
    /// canonical address.
    pub fn allow_host(&self, host: &str) -> Result<(), String> {
        let norm = bee_core::pattern::normalize_host(host);
        let host_ip = norm.parse::<IpAddr>().ok().map(canonical_ip);
        if self
            .denied_domains
            .iter()
            .any(|p| denied_pattern_matches(p, &norm, host_ip))
        {
            return Err(format!(
                "connection refused by MCP policy — domain {host} is in the denylist"
            ));
        }
        let is_ip = host_ip.is_some();
        if self.allowed_domains.iter().any(|p| match p {
            DomainPattern::Exact(_) => p.matches(&norm),
            DomainPattern::Wildcard(_) => !is_ip && p.matches(&norm),
        }) {
            return Ok(());
        }
        Err(format!(
            "connection refused by MCP policy — domain {host} not in the allowlist"
        ))
    }

    /// True only when `host` is a `localhost` name that passes [`Self::allow_host`] via an
    /// explicit [`DomainPattern::Exact`] rule (never a wildcard).
    pub fn exact_allows_localhost(&self, host: &str) -> bool {
        let norm = bee_core::pattern::normalize_host(host);
        is_localhost_name(&norm)
            && self.allow_host(&norm).is_ok()
            && self
                .allowed_domains
                .iter()
                .any(|p| matches!(p, DomainPattern::Exact(_)) && p.matches(&norm))
    }

    /// Validate DNS-resolved addresses for `host` before opening a socket from the unsandboxed
    /// harness process.
    ///
    /// Re-verifies [`Self::allow_host`], requires at least one resolved address, and refuses **any**
    /// non-public IP (`127.0.0.0/8`, `::1`, `169.254.169.254`, RFC1918, CGNAT, ULA, link-local,
    /// unspecified, multicast, reserved) — preventing DNS-rebinding and hostname-to-private-IP
    /// SSRF. Loopback addresses are permitted only when `host` is an exact-allowed `localhost`
    /// entry and matches `initial_host` (when pinned), so redirects or off-origin lookups cannot
    /// pivot onto loopback.
    pub fn validate_resolved_addrs(
        &self,
        host: &str,
        initial_host: Option<&str>,
        addrs: &[SocketAddr],
    ) -> Result<(), String> {
        self.allow_host(host)?;
        if addrs.is_empty() {
            return Err(format!(
                "connection refused by MCP policy — DNS returned no addresses for {host}"
            ));
        }
        let norm = bee_core::pattern::normalize_host(host);
        let same_as_initial =
            initial_host.is_none_or(|init| bee_core::pattern::normalize_host(init) == norm);
        let allow_loopback = same_as_initial && self.exact_allows_localhost(&norm);
        let literal_ip = parse_canonical_ip(&norm);
        let initial_ip = initial_host.and_then(parse_canonical_ip);

        for addr in addrs {
            let ip = canonical_ip(addr.ip());
            if let Some(lit) = literal_ip {
                if ip != lit {
                    return Err(format!(
                        "connection refused by MCP policy — host {host} resolved to unexpected address {ip}"
                    ));
                }
                if is_non_public_ip(ip) && initial_host.is_some() && initial_ip != Some(lit) {
                    return Err(format!(
                        "connection refused by MCP policy — non-public IP {ip} is forbidden"
                    ));
                }
                continue;
            }
            if is_non_public_ip(ip) {
                if allow_loopback && ip.is_loopback() {
                    continue;
                }
                return Err(format!(
                    "connection refused by MCP policy — host {host} resolved to non-public address {ip}"
                ));
            }
        }
        Ok(())
    }

    /// Refuse pivoting from `origin` to a non-public IP literal or `localhost` target unless
    /// `origin` already targeted that exact same canonical IP or `localhost` host.
    pub fn validate_non_public_pivot(
        &self,
        origin: &reqwest::Url,
        target: &reqwest::Url,
        context: &str,
    ) -> Result<(), String> {
        let Some(target_host) = parsed_url_host(target) else {
            return Err(format!(
                "{context} refused — cannot parse host from {:?}",
                target.as_str()
            ));
        };
        let norm_target = bee_core::pattern::normalize_host(target_host);
        let norm_origin = parsed_url_host(origin).map(bee_core::pattern::normalize_host);

        if let Some(ip) = parse_canonical_ip(&norm_target) {
            let origin_same_ip = norm_origin
                .as_deref()
                .and_then(parse_canonical_ip)
                .is_some_and(|orig_ip| orig_ip == ip);
            if is_non_public_ip(ip) && !origin_same_ip {
                return Err(format!(
                    "{context} refused — target non-public IP {ip} is forbidden"
                ));
            }
        } else if is_localhost_name(&norm_target) {
            let origin_same_host = norm_origin.as_deref() == Some(norm_target.as_str());
            if !origin_same_host {
                return Err(format!(
                    "{context} refused — target loopback host {target_host} is forbidden"
                ));
            }
        }
        Ok(())
    }

    /// Decide whether a remote MCP server at `url` may be connected (FR-035). Resolution order:
    /// **denied → allowed → deny-by-default**. Returns `Ok(())` to allow, or `Err(reason)` with a
    /// transcript-ready message to refuse — evaluated **before** any transport is opened (SC-021).
    pub fn allow_url(&self, url: &str) -> Result<(), String> {
        let host = url_host(url).ok_or_else(|| {
            format!("connection refused by MCP policy — cannot parse host from {url:?}")
        })?;
        self.allow_host(host)
    }

    /// Parse and validate an initial remote MCP endpoint URL before any socket is opened.
    ///
    /// Enforces `http`/`https` scheme, forbids embedded URL credentials, and validates the host
    /// parsed by [`reqwest::Url`] against [`McpPolicy::allow_host`] so there is no parser mismatch.
    pub fn validate_remote_url(&self, url: &str) -> Result<reqwest::Url, String> {
        self.allow_url(url)?;
        let parsed = reqwest::Url::parse(url)
            .map_err(|e| format!("connection refused by MCP policy — invalid URL {url:?}: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "connection refused by MCP policy — unsupported URL scheme '{}'",
                parsed.scheme()
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(
                "connection refused by MCP policy — credentials in remote URL are forbidden".into(),
            );
        }
        let host = parsed_url_host(&parsed).ok_or_else(|| {
            format!("connection refused by MCP policy — cannot parse host from {url:?}")
        })?;
        self.allow_host(host)?;
        Ok(parsed)
    }

    /// Re-validate a single HTTP redirect hop (`TRIAGE f049`) fail-closed:
    /// - caps total redirect hops to [`MAX_REMOTE_REDIRECTS`] (`<= 5`) and rejects redirect loops;
    /// - requires `http`/`https`, forbids embedded URL credentials, and refuses any `https` ->
    ///   `http` scheme downgrade;
    /// - when `has_bearer_auth` is set (`token_env` configured), refuses any cross-origin redirect
    ///   (`scheme`, `host`, or `port` differs from `initial`);
    /// - re-validates the redirect target host against [`McpPolicy::allow_host`] and forbids
    ///   redirecting to loopback/private/link-local/metadata IP literals unless `initial` already
    ///   targeted that exact IP.
    pub fn validate_redirect(
        &self,
        initial: &reqwest::Url,
        previous: &[reqwest::Url],
        target: &reqwest::Url,
        has_bearer_auth: bool,
    ) -> Result<(), String> {
        if previous.len() > MAX_REMOTE_REDIRECTS {
            return Err(format!(
                "MCP redirect refused — redirect limit exceeded (max {MAX_REMOTE_REDIRECTS} hops)"
            ));
        }
        if previous.iter().any(|u| u == target) {
            return Err("MCP redirect refused — redirect loop detected".into());
        }
        if !matches!(target.scheme(), "http" | "https") {
            return Err(format!(
                "MCP redirect refused — unsupported URL scheme '{}'",
                target.scheme()
            ));
        }
        if !target.username().is_empty() || target.password().is_some() {
            return Err("MCP redirect refused — credentials in redirect URL are forbidden".into());
        }
        let was_https =
            initial.scheme() == "https" || previous.iter().any(|u| u.scheme() == "https");
        if was_https && target.scheme() != "https" {
            return Err("MCP redirect refused — HTTPS to HTTP scheme downgrade".into());
        }
        let target_host = parsed_url_host(target).ok_or_else(|| {
            format!(
                "connection refused by MCP policy — cannot parse host from {:?}",
                target.as_str()
            )
        })?;
        self.allow_host(target_host)?;
        self.validate_non_public_pivot(initial, target, "MCP redirect")?;
        if has_bearer_auth && !same_origin(initial, target) {
            return Err(
                "MCP redirect refused — cross-origin redirect is forbidden when bearer auth is configured"
                    .into(),
            );
        }
        Ok(())
    }

    /// Semantic validation (called from `Scenario::validate`). Only enforced when `enabled`.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_servers < 1 {
            return Err("mcp.max_servers must be >= 1".into());
        }
        if self.tool_timeout_secs < 1 {
            return Err("mcp.tool_timeout_secs must be >= 1".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for s in &self.servers {
            s.validate()?;
            if !seen.insert(&s.name) {
                return Err(format!("duplicate mcp server name: {}", s.name));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<DomainPattern, String> {
        DomainPattern::try_from(s.to_string())
    }

    #[test]
    fn parses_exact_and_wildcard() {
        assert_eq!(
            parse("Example.com").unwrap(),
            DomainPattern::Exact("example.com".into())
        );
        assert_eq!(
            parse("*.Company.com").unwrap(),
            DomainPattern::Wildcard("company.com".into())
        );
        // trailing dot normalized away
        assert_eq!(
            parse("example.com.").unwrap(),
            DomainPattern::Exact("example.com".into())
        );
    }

    #[test]
    fn rejects_bare_and_malformed_wildcards() {
        assert!(parse("*").is_err());
        assert!(parse("*com").is_err());
        assert!(parse("*.a*b.com").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn roundtrips_through_string() {
        for s in ["example.com", "*.company.com"] {
            let p = parse(s).unwrap();
            assert_eq!(String::from(p.clone()), s);
        }
    }

    #[test]
    fn default_is_disabled_and_fail_closed() {
        let p = McpPolicy::default();
        assert!(!p.enabled);
        assert_eq!(p.max_servers, 5);
        assert_eq!(p.tool_timeout_secs, 30);
        assert!(!p.allow_dynamic_connect);
        assert!(p.validate().is_ok()); // disabled → no checks
    }

    #[test]
    fn wildcard_matching_rules() {
        let w = DomainPattern::try_from("*.company.com".to_string()).unwrap();
        assert!(w.matches("a.company.com"));
        assert!(w.matches("a.b.company.com"));
        assert!(w.matches("A.Company.Com")); // case-insensitive
        assert!(w.matches("x.company.com.")); // trailing dot normalized
        assert!(!w.matches("company.com")); // bare apex excluded
        assert!(!w.matches("evilcompany.com")); // suffix-substring, not a subdomain
        assert!(!w.matches("company.com.evil.com"));

        let e = DomainPattern::try_from("mcp.internal.dev".to_string()).unwrap();
        assert!(e.matches("mcp.internal.dev"));
        assert!(!e.matches("x.mcp.internal.dev"));
        assert!(!e.matches("mcp.internal.dev.evil.com"));
    }

    /// The normative resolution matrix from contracts/mcp-policy.md §3.
    #[test]
    fn resolution_matrix() {
        let pol = |allow: &[&str], deny: &[&str]| McpPolicy {
            enabled: true,
            allowed_domains: allow
                .iter()
                .map(|s| DomainPattern::try_from(s.to_string()).unwrap())
                .collect(),
            denied_domains: deny
                .iter()
                .map(|s| DomainPattern::try_from(s.to_string()).unwrap())
                .collect(),
            ..Default::default()
        };
        let host_of = |p: &McpPolicy, url: &str| p.allow_url(url).is_ok();

        // 1: exact allow
        assert!(host_of(
            &pol(&["mcp.internal.dev"], &[]),
            "https://mcp.internal.dev/tools"
        ));
        // 2: not allowed → refuse
        assert!(!host_of(
            &pol(&["mcp.internal.dev"], &[]),
            "https://mcp.evil.dev/tools"
        ));
        // 3: denied wins over wildcard allow
        assert!(!host_of(
            &pol(&["*.company.com"], &["admin.company.com"]),
            "https://admin.company.com/mcp"
        ));
        // 4: wildcard allow
        assert!(host_of(
            &pol(&["*.company.com"], &["admin.company.com"]),
            "https://app.company.com/mcp"
        ));
        // 5: wildcard ≠ apex
        assert!(!host_of(
            &pol(&["*.company.com"], &[]),
            "https://company.com/mcp"
        ));
        // 6: empty allowlist → refuse everything
        assert!(!host_of(&pol(&[], &[]), "https://anything.example/mcp"));
    }

    #[test]
    fn url_host_extraction() {
        assert_eq!(
            url_host("https://mcp.internal.dev/github"),
            Some("mcp.internal.dev")
        );
        assert_eq!(
            url_host("https://user@db.company.com:8443/mcp?x=1"),
            Some("db.company.com")
        );
        assert_eq!(
            url_host("http://[2001:db8::1]:9000/mcp"),
            Some("2001:db8::1")
        );
        assert_eq!(url_host("mcp.internal.dev/x"), Some("mcp.internal.dev"));
    }

    proptest::proptest! {
        // A wildcard `*.suffix` never matches the bare apex and never matches a label that merely
        // ends with the suffix text without a dot boundary (the substring-attack class).
        #[test]
        fn wildcard_never_matches_apex_or_substring(
            label in "[a-z]{1,8}",
            suffix in "[a-z]{1,6}\\.[a-z]{2,4}",
        ) {
            let w = DomainPattern::Wildcard(suffix.clone());
            let subdomain = format!("{label}.{suffix}");
            let substring = format!("{label}{suffix}");
            proptest::prop_assert!(!w.matches(&suffix));      // apex excluded
            proptest::prop_assert!(w.matches(&subdomain));    // real subdomain matches
            proptest::prop_assert!(!w.matches(&substring));   // no dot boundary → no match
        }
    }

    #[test]
    fn rejects_duplicate_server_names() {
        let srv = McpServerConfig {
            name: "fs".into(),
            transport: super::super::config::McpTransport::Stdio,
            command: Some("srv".into()),
            args: vec![],
            env: Default::default(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };
        let p = McpPolicy {
            enabled: true,
            servers: vec![srv.clone(), srv],
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn redirect_revalidation_enforces_domain_scheme_ssrf_hops_and_origin() {
        let pol = McpPolicy {
            enabled: true,
            allowed_domains: vec![parse("*.company.com").unwrap(), parse("127.0.0.1").unwrap()],
            denied_domains: vec![parse("admin.company.com").unwrap()],
            ..Default::default()
        };
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        let init_https = pol
            .validate_remote_url("https://app.company.com/mcp")
            .unwrap();

        // Allowed cross-subdomain HTTPS -> HTTPS when no bearer auth is configured.
        assert!(pol
            .validate_redirect(
                &init_https,
                std::slice::from_ref(&init_https),
                &u("https://api.company.com/mcp"),
                false,
            )
            .is_ok());

        // Refused when bearer auth (`token_env`) is configured and origin differs (host or port).
        assert!(pol
            .validate_redirect(
                &init_https,
                std::slice::from_ref(&init_https),
                &u("https://api.company.com/mcp"),
                true,
            )
            .is_err());
        assert!(pol
            .validate_redirect(
                &init_https,
                std::slice::from_ref(&init_https),
                &u("https://app.company.com:8443/mcp"),
                true,
            )
            .is_err());
        // Same-origin redirect with bearer auth (explicit default port 443 == implicit 443) is OK.
        assert!(pol
            .validate_redirect(
                &init_https,
                std::slice::from_ref(&init_https),
                &u("https://app.company.com:443/v2/mcp"),
                true,
            )
            .is_ok());

        // HTTPS -> HTTP scheme downgrade is always refused.
        assert!(pol
            .validate_redirect(
                &init_https,
                std::slice::from_ref(&init_https),
                &u("http://app.company.com/mcp"),
                false,
            )
            .is_err());

        // Disallowed, denied, and loopback/metadata IP redirect targets are refused — even though
        // `127.0.0.1` is in `allowed_domains`, redirecting from a domain to a non-public IP is
        // refused fail-closed.
        for bad in [
            "https://evil.example/mcp",
            "https://admin.company.com/mcp",
            "https://127.0.0.1:8080/mcp",
            "http://169.254.169.254/latest/meta-data/",
            "ftp://app.company.com/mcp",
            "https://user:pass@app.company.com/mcp",
        ] {
            assert!(
                pol.validate_redirect(
                    &init_https,
                    std::slice::from_ref(&init_https),
                    &u(bad),
                    false,
                )
                .is_err(),
                "expected refusal for {bad}"
            );
        }

        // Hop cap: 5 hops (`previous.len() == 5`) allowed; 6th hop (`previous.len() == 6`) refused.
        let five: Vec<reqwest::Url> = (0..MAX_REMOTE_REDIRECTS)
            .map(|i| u(&format!("https://app.company.com/hop/{i}")))
            .collect();
        assert!(pol
            .validate_redirect(
                &init_https,
                &five,
                &u("https://app.company.com/final"),
                false,
            )
            .is_ok());
        let mut six = five;
        six.push(u("https://app.company.com/hop/5"));
        assert!(pol
            .validate_redirect(
                &init_https,
                &six,
                &u("https://app.company.com/final"),
                false,
            )
            .is_err());
    }

    #[test]
    fn denylist_canonicalizes_ip_literals_and_wildcards_never_match_ips() {
        let pol = McpPolicy {
            enabled: true,
            allowed_domains: vec![
                parse("*.1").unwrap(),
                parse("*.localhost").unwrap(),
                parse("127.0.0.1").unwrap(),
                parse("::ffff:7f00:1").unwrap(),
                parse("0:0:0:0:0:0:0:1").unwrap(),
            ],
            denied_domains: vec![parse("127.0.0.1").unwrap(), parse("::1").unwrap()],
            ..Default::default()
        };
        for denied in [
            "127.0.0.1",
            "127.0.0.1.",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::1",
            "0:0:0:0:0:0:0:1",
        ] {
            let err = pol.allow_host(denied).unwrap_err();
            assert!(
                err.contains("denylist"),
                "expected denylist refusal for {denied}: {err}"
            );
        }
        // Wildcard `*.1` must never match an IP literal, even with a trailing dot.
        let wild_only = McpPolicy {
            enabled: true,
            allowed_domains: vec![parse("*.1").unwrap(), parse("*.localhost").unwrap()],
            ..Default::default()
        };
        assert!(wild_only.allow_host("10.0.0.1").is_err());
        assert!(wild_only.allow_host("10.0.0.1.").is_err());
        assert!(!wild_only.exact_allows_localhost("sub.localhost"));
    }

    #[test]
    fn redirect_refuses_localhost_pivot_and_trailing_dot_non_public_ip() {
        let pol = McpPolicy {
            enabled: true,
            allowed_domains: vec![
                parse("*.company.com").unwrap(),
                parse("localhost").unwrap(),
                parse("127.0.0.1").unwrap(),
            ],
            ..Default::default()
        };
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        let init_remote = pol
            .validate_remote_url("https://app.company.com/mcp")
            .unwrap();

        for target in [
            "https://localhost/mcp",
            "https://localhost./mcp",
            "https://127.0.0.1/mcp",
        ] {
            assert!(
                pol.validate_redirect(
                    &init_remote,
                    std::slice::from_ref(&init_remote),
                    &u(target),
                    false,
                )
                .is_err(),
                "expected redirect refusal from remote domain to {target}"
            );
        }

        // Same-host localhost redirect when initial request was already localhost is allowed.
        let init_local = pol.validate_remote_url("http://localhost:8080/a").unwrap();
        assert!(pol
            .validate_redirect(
                &init_local,
                std::slice::from_ref(&init_local),
                &u("http://localhost:8080/b"),
                false,
            )
            .is_ok());
    }

    #[test]
    fn validate_resolved_addrs_blocks_dns_rebinding_and_non_public_ips() {
        let pol = McpPolicy {
            enabled: true,
            allowed_domains: vec![
                parse("*.company.com").unwrap(),
                parse("mcp.partner.io").unwrap(),
                parse("localhost").unwrap(),
                parse("*.localhost").unwrap(),
            ],
            ..Default::default()
        };
        let sa = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);

        // Public IPv4 and IPv6 pass for allowed domains.
        assert!(pol
            .validate_resolved_addrs(
                "app.company.com",
                Some("app.company.com"),
                &[sa("93.184.216.34")]
            )
            .is_ok());
        assert!(pol
            .validate_resolved_addrs(
                "mcp.partner.io",
                Some("mcp.partner.io"),
                &[sa("2606:2800:220:1:248:1893:25c8:1946")]
            )
            .is_ok());

        // Empty DNS response fails closed.
        assert!(pol
            .validate_resolved_addrs("app.company.com", Some("app.company.com"), &[])
            .is_err());

        // Every non-public IP class fails closed for both wildcard and exact public hostnames.
        for bad_ip in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "100.64.0.1",
            "0.0.0.0",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            // IPv6 transition, NAT64, IPv4-compatible, SIIT, 6to4, Teredo, site-local, discard,
            // documentation, and non-2000::/3 unallocated space.
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "::127.0.0.1",
            "::169.254.169.254",
            "::ffff:0:127.0.0.1",
            "2002:a00:1::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "100::1",
            "fec0::1",
            "4000::1",
        ] {
            assert!(
                pol.validate_resolved_addrs(
                    "rebind.company.com",
                    Some("rebind.company.com"),
                    &[sa(bad_ip)],
                )
                .is_err(),
                "expected refusal for {bad_ip}"
            );
            assert!(
                pol.validate_resolved_addrs(
                    "mcp.partner.io",
                    Some("mcp.partner.io"),
                    &[sa(bad_ip)],
                )
                .is_err(),
                "expected refusal for exact host -> {bad_ip}"
            );
        }

        // Mixed public + non-public DNS records fail closed.
        assert!(pol
            .validate_resolved_addrs(
                "app.company.com",
                Some("app.company.com"),
                &[sa("93.184.216.34"), sa("169.254.169.254")],
            )
            .is_err());

        // Exact-allowed `localhost` permits loopback ONLY when initial_host is also `localhost`.
        assert!(pol
            .validate_resolved_addrs(
                "localhost",
                Some("localhost"),
                &[sa("127.0.0.1"), sa("::1")]
            )
            .is_ok());
        // Even exact-allowed `localhost` refuses IMDS/private IPs and pivots from remote hosts.
        assert!(pol
            .validate_resolved_addrs("localhost", Some("localhost"), &[sa("169.254.169.254")])
            .is_err());
        assert!(pol
            .validate_resolved_addrs("localhost", Some("app.company.com"), &[sa("127.0.0.1")])
            .is_err());
        // Wildcard `*.localhost` never permits loopback DNS resolution.
        assert!(pol
            .validate_resolved_addrs("sub.localhost", Some("sub.localhost"), &[sa("127.0.0.1")])
            .is_err());
    }

    #[test]
    fn classify_ip_distinguishes_public_and_ipv6_transition_ranges() {
        let parse_ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for public in [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:470::1",
        ] {
            assert_eq!(classify_ip(parse_ip(public)), IpClass::Public, "{public}");
            assert!(!is_non_public_ip(parse_ip(public)), "{public}");
        }
        assert_eq!(classify_ip(parse_ip("127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify_ip(parse_ip("::1")), IpClass::Loopback);
        assert_eq!(classify_ip(parse_ip("::ffff:127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify_ip(parse_ip("10.0.0.1")), IpClass::Private);
        assert_eq!(classify_ip(parse_ip("100.64.1.1")), IpClass::Private);
        assert_eq!(classify_ip(parse_ip("fd00::1")), IpClass::Private);
        assert_eq!(classify_ip(parse_ip("169.254.169.254")), IpClass::LinkLocal);
        assert_eq!(classify_ip(parse_ip("fe80::1")), IpClass::LinkLocal);
        for special in [
            "0.0.0.0",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "2002:a00:1::1",
            "2001::1",
            "2001:2::1",
            "100::1",
            "fec0::1",
            "2001:db8::1",
            "4000::1",
        ] {
            assert_eq!(
                classify_ip(parse_ip(special)),
                IpClass::Special,
                "{special}"
            );
            assert!(is_non_public_ip(parse_ip(special)), "{special}");
        }
    }
}
