//! MCP policy: the `[mcp]` table — the master switch, domain allowlist/denylist, and the server
//! list. Pure declarative data (Constitution IV, always compiled). Domain *matching* and resolution
//! land in the remote slice (US9/T025); this module carries the types and their parsing.

use std::net::{IpAddr, Ipv4Addr};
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

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // "This network" (0.0.0.0/8), which Linux routes to loopback
        || octets[0] == 0
        // Shared address space / CGNAT (100.64.0.0/10)
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // Benchmarking (198.18.0.0/15) & IETF protocol assignments (192.0.0.0/24)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // Reserved (240.0.0.0/4)
        || (octets[0] & 0xf0) == 240
}

/// Whether `ip` lies in loopback, RFC1918 private, link-local (including cloud metadata
/// `169.254.169.254`), CGNAT (`100.64.0.0/10`), ULA, unspecified, multicast, documentation, or
/// reserved space.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local (fc00::/7)
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local unicast (fe80::/10)
                || (segs[0] & 0xffc0) == 0xfe80
                // Documentation (2001:db8::/32)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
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
    /// **denied → allowed → deny-by-default**. IP literals never match wildcard domain rules.
    pub fn allow_host(&self, host: &str) -> Result<(), String> {
        if self.denied_domains.iter().any(|p| p.matches(host)) {
            return Err(format!(
                "connection refused by MCP policy — domain {host} is in the denylist"
            ));
        }
        let is_ip = host.parse::<IpAddr>().is_ok();
        if self.allowed_domains.iter().any(|p| match p {
            DomainPattern::Exact(_) => p.matches(host),
            DomainPattern::Wildcard(_) => !is_ip && p.matches(host),
        }) {
            return Ok(());
        }
        Err(format!(
            "connection refused by MCP policy — domain {host} not in the allowlist"
        ))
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
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            let initial_same_ip = parsed_url_host(initial)
                .and_then(|h| h.parse::<IpAddr>().ok())
                .is_some_and(|init_ip| canonical_ip(init_ip) == canonical_ip(ip));
            if is_non_public_ip(ip) && !initial_same_ip {
                return Err(format!(
                    "MCP redirect refused — redirect to non-public IP {ip} is forbidden"
                ));
            }
        }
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
}
