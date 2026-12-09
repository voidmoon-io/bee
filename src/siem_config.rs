//! Operator-only SIEM telemetry backend configuration (`[siem]` in User configuration,
//! `~/.config/bee/config.toml` — MOON-360 / MOON-361).
//!
//! Ungated plain data (like [`crate::security`]) so operator configuration files keep parsing on
//! builds without `--features purple`, and project configuration (`.bee/config.toml`) setting
//! `[siem]` is rejected in every build.
//!
//! Credentials are **never** stored inline in TOML: `[siem.backends.<name>.auth]` names only
//! environment variables that the harness reads and delivers exclusively to the confined
//! `bee siem-worker` process, while stripping those variable names from every tool child.

use std::collections::BTreeMap;

use bee_core::HostPort;
use serde::{Deserialize, Serialize};

/// Default per-request HTTP timeout for a telemetry backend (seconds).
pub const DEFAULT_BACKEND_TIMEOUT_SECS: u64 = 30;

/// Top-level `[siem]` section in User configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemConfig {
    /// Named telemetry backends, matching `[policy.siem].backends`.
    #[serde(default)]
    pub backends: BTreeMap<String, SiemBackendConfig>,
}

/// Supported telemetry backend adapter kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemBackendKind {
    Loki,
}

/// Supported log line parsers for a configured source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogParserKind {
    #[default]
    Json,
    Raw,
}

/// Authentication configuration for one telemetry backend (env var references only; never secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemAuthConfig {
    /// Environment variable holding an HTTP Bearer token (`Authorization: Bearer <val>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_env: Option<String>,
    /// HTTP Basic Auth username (paired with `basic_password_env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_user: Option<String>,
    /// Environment variable holding the HTTP Basic Auth password (paired with `basic_user`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_password_env: Option<String>,
    /// Custom HTTP authentication header name (paired with `header_env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    /// Environment variable holding the custom header value (paired with `header_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_env: Option<String>,
}

impl SiemAuthConfig {
    /// All environment variable names referenced by this auth block.
    pub fn env_vars(&self) -> Vec<String> {
        let mut vars = Vec::new();
        if let Some(v) = &self.bearer_env {
            vars.push(v.clone());
        }
        if let Some(v) = &self.basic_password_env {
            vars.push(v.clone());
        }
        if let Some(v) = &self.header_env {
            vars.push(v.clone());
        }
        vars
    }

    /// Validate auth configuration: at most one auth scheme, paired fields complete, valid env names.
    pub fn validate(&self, backend: &str) -> Result<(), String> {
        let has_bearer = self.bearer_env.is_some();
        let has_basic = self.basic_user.is_some() || self.basic_password_env.is_some();
        let has_header = self.header_name.is_some() || self.header_env.is_some();
        let modes = usize::from(has_bearer) + usize::from(has_basic) + usize::from(has_header);
        if modes > 1 {
            return Err(format!(
                "siem.backends.{backend}.auth must specify at most one auth mode \
                 (bearer_env, basic_user+basic_password_env, or header_name+header_env)"
            ));
        }
        if let Some(env) = &self.bearer_env {
            validate_env_var_name(backend, "bearer_env", env)?;
        }
        if has_basic {
            let user = self.basic_user.as_deref().ok_or_else(|| {
                format!("siem.backends.{backend}.auth.basic_password_env requires basic_user")
            })?;
            if user.is_empty() || user.contains(['\r', '\n', ':']) {
                return Err(format!(
                    "siem.backends.{backend}.auth.basic_user must be non-empty without ':' or newlines"
                ));
            }
            let env = self.basic_password_env.as_deref().ok_or_else(|| {
                format!("siem.backends.{backend}.auth.basic_user requires basic_password_env")
            })?;
            validate_env_var_name(backend, "basic_password_env", env)?;
        }
        if has_header {
            let name = self.header_name.as_deref().ok_or_else(|| {
                format!("siem.backends.{backend}.auth.header_env requires header_name")
            })?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(format!(
                    "siem.backends.{backend}.auth.header_name '{name}' is not a valid HTTP header token"
                ));
            }
            let env = self.header_env.as_deref().ok_or_else(|| {
                format!("siem.backends.{backend}.auth.header_name requires header_env")
            })?;
            validate_env_var_name(backend, "header_env", env)?;
        }
        Ok(())
    }
}

/// Operator configuration for one logical log source on a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemSourceConfig {
    /// Backend-owned stream/index selector (e.g. `{app="tetragon"}`). The model never writes this.
    pub selector: String,
    /// Line parser (`json` or `raw`).
    #[serde(default)]
    pub parser: LogParserKind,
    /// Optional reference to the field-mapping profile for this source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_mapping: Option<String>,
    /// Configured ingestion latency window in seconds.
    #[serde(default)]
    pub latency_secs: u64,
    /// Advertised structured field names queryable on this source.
    #[serde(default)]
    pub schema_fields: Vec<String>,
}

/// Operator configuration for one telemetry backend (`[siem.backends.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemBackendConfig {
    pub kind: SiemBackendKind,
    /// Base HTTP(S) URL of the backend (e.g. `"http://loki.lab.internal:3100"`).
    pub endpoint: String,
    /// Optional multi-tenant header value (e.g. Loki `X-Scope-OrgID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Per-request HTTP timeout in seconds (default 30).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Authentication env-var configuration.
    #[serde(default)]
    pub auth: SiemAuthConfig,
    /// Configured log sources exposed by this backend, keyed by logical source name.
    #[serde(default)]
    pub sources: BTreeMap<String, SiemSourceConfig>,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_BACKEND_TIMEOUT_SECS
}

impl SiemBackendConfig {
    /// Extract the `HostPort` of `endpoint` for kernel worker-scope network compilation.
    pub fn endpoint_host_port(&self) -> Result<HostPort, String> {
        parse_http_endpoint_host_port(&self.endpoint)
    }

    pub fn validate(&self, name: &str) -> Result<(), String> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(format!("invalid siem backend name '{name}'"));
        }
        let _ = self
            .endpoint_host_port()
            .map_err(|e| format!("siem.backends.{name}.endpoint: {e}"))?;
        if self.timeout_secs == 0 {
            return Err(format!(
                "siem.backends.{name}.timeout_secs must be greater than zero"
            ));
        }
        if let Some(tid) = &self.tenant_id {
            if tid.is_empty() || tid.contains(['\r', '\n']) {
                return Err(format!(
                    "siem.backends.{name}.tenant_id must be non-empty without newlines"
                ));
            }
        }
        self.auth.validate(name)?;
        if self.sources.is_empty() {
            return Err(format!(
                "siem.backends.{name}.sources must define at least one log source"
            ));
        }
        for (src_name, src) in &self.sources {
            if src_name.is_empty()
                || !src_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            {
                return Err(format!(
                    "siem.backends.{name}.sources.{src_name}: invalid source name"
                ));
            }
            let sel = src.selector.trim();
            if sel.is_empty() {
                return Err(format!(
                    "siem.backends.{name}.sources.{src_name}.selector must not be empty"
                ));
            }
            if self.kind == SiemBackendKind::Loki && (!sel.starts_with('{') || !sel.ends_with('}'))
            {
                return Err(format!(
                    "siem.backends.{name}.sources.{src_name}.selector must be a Loki stream selector '{{...}}'"
                ));
            }
        }
        Ok(())
    }
}

impl SiemConfig {
    /// Merge a higher-precedence trusted layer into `self` (backend by backend).
    pub fn merge(mut self, higher: SiemConfig) -> SiemConfig {
        for (name, cfg) in higher.backends {
            self.backends.insert(name, cfg);
        }
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        for (name, cfg) in &self.backends {
            cfg.validate(name)?;
        }
        Ok(())
    }

    /// Every credential environment variable name configured across all SIEM backends.
    /// These names are stripped from every tool child and subagent environment.
    pub fn credential_env_vars(&self) -> Vec<String> {
        let mut vars = Vec::new();
        for cfg in self.backends.values() {
            for v in cfg.auth.env_vars() {
                if !vars.contains(&v) {
                    vars.push(v);
                }
            }
        }
        vars
    }

    /// Resolve `HostPort`s for every backend listed in `allowed_backends`. Fails closed if any
    /// policy-named backend is missing from operator configuration.
    pub fn endpoint_host_ports(
        &self,
        allowed_backends: &[String],
    ) -> Result<Vec<HostPort>, String> {
        let mut out = Vec::with_capacity(allowed_backends.len());
        for name in allowed_backends {
            let cfg = self.backends.get(name).ok_or_else(|| {
                format!(
                    "backend '{name}' named in [policy.siem] is not configured under \
                     [siem.backends.{name}] in User configuration (~/.config/bee/config.toml)"
                )
            })?;
            let hp = cfg
                .endpoint_host_port()
                .map_err(|e| format!("siem.backends.{name}.endpoint: {e}"))?;
            if !out.contains(&hp) {
                out.push(hp);
            }
        }
        Ok(out)
    }
}

fn validate_env_var_name(backend: &str, field: &str, name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit();
    if !valid {
        return Err(format!(
            "siem.backends.{backend}.auth.{field} '{name}' is not a valid environment variable name"
        ));
    }
    Ok(())
}

/// Parse an `http://` or `https://` endpoint URL into a [`HostPort`] (defaulting to port 80/443).
/// Rejects embedded userinfo (`user:pass@host`), query strings, fragments, and non-HTTP schemes.
pub fn parse_http_endpoint_host_port(endpoint: &str) -> Result<HostPort, String> {
    let trimmed = endpoint.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else {
        return Err("endpoint must start with http:// or https://".into());
    };
    if trimmed.contains(['?', '#', '\r', '\n']) {
        return Err("endpoint must not contain query, fragment, or control characters".into());
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("endpoint is missing a host".into());
    }
    if authority.contains('@') {
        return Err(
            "endpoint must not embed credentials in the URL; use [siem.backends.<name>.auth]"
                .into(),
        );
    }
    let host_port_str = if let Some(after_bracket) = authority.strip_prefix('[') {
        if let Some((_, port_part)) = after_bracket.split_once("]:") {
            let _ = port_part;
            authority.to_string()
        } else if after_bracket.ends_with(']') {
            format!("{authority}:{default_port}")
        } else {
            return Err("malformed bracketed IPv6 host in endpoint".into());
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    HostPort::try_from(host_port_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_toml() -> &'static str {
        r#"
[backends.loki-lab]
kind = "loki"
endpoint = "https://loki.lab.internal:3100"
tenant_id = "voidmoon"
timeout_secs = 20

[backends.loki-lab.auth]
bearer_env = "BEE_LOKI_TOKEN"

[backends.loki-lab.sources."tetragon.process"]
selector = '{app="tetragon"}'
parser = "json"
field_mapping = "tetragon-v1"
latency_secs = 15
schema_fields = ["process.binary", "k8s.pod_name"]
"#
    }

    #[test]
    fn parses_valid_config_extracts_endpoints_and_credential_env_vars() {
        let cfg: SiemConfig = toml::from_str(sample_toml()).expect("valid toml");
        cfg.validate().expect("validates");
        assert_eq!(cfg.credential_env_vars(), vec!["BEE_LOKI_TOKEN"]);
        let eps = cfg.endpoint_host_ports(&["loki-lab".into()]).unwrap();
        assert_eq!(
            eps,
            vec![HostPort {
                host: "loki.lab.internal".into(),
                port: 3100
            }]
        );
        // Default ports work too.
        assert_eq!(
            parse_http_endpoint_host_port("http://127.0.0.1/prefix").unwrap(),
            HostPort {
                host: "127.0.0.1".into(),
                port: 80
            }
        );
        assert_eq!(
            parse_http_endpoint_host_port("https://[::1]/loki").unwrap(),
            HostPort {
                host: "::1".into(),
                port: 443
            }
        );
    }

    #[test]
    fn rejects_inline_url_credentials_multiple_auth_modes_and_bad_selectors() {
        assert!(parse_http_endpoint_host_port("https://user:pass@loki.internal:3100").is_err());
        assert!(parse_http_endpoint_host_port("ftp://loki.internal:21").is_err());

        let mut cfg: SiemConfig = toml::from_str(sample_toml()).unwrap();
        cfg.backends.get_mut("loki-lab").unwrap().auth.header_name = Some("X-Key".into());
        cfg.backends.get_mut("loki-lab").unwrap().auth.header_env = Some("MY_KEY".into());
        assert!(cfg.validate().is_err());

        let mut cfg: SiemConfig = toml::from_str(sample_toml()).unwrap();
        cfg.backends
            .get_mut("loki-lab")
            .unwrap()
            .sources
            .get_mut("tetragon.process")
            .unwrap()
            .selector = "not-a-selector".into();
        assert!(cfg.validate().is_err());
    }
}
