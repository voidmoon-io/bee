//! Typed stdio control protocol between the bee harness and `bee siem-worker` (MOON-361).
//!
//! Credentials travel **only** in [`ToWorker::Init`] over the private stdin pipe to the confined
//! worker process — never in CLI arguments, tool-child environment variables, transcripts, or
//! metrics logs. Secret-bearing types implement a redacting [`std::fmt::Debug`].

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::siem_config::{SiemAuthConfig, SiemBackendConfig};

use super::{
    AlertRecord, DeployedRule, ExportedRule, LogSource, NativeQuery, QueryPage, QueryWindow,
    RuleExportRequest, TelemetryError,
};

/// Hard cap on one JSON control line exchanged with `bee siem-worker` (16 MiB).
pub const MAX_CONTROL_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Resolved backend authentication secret held exclusively by `bee siem-worker`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolvedAuth {
    #[default]
    None,
    Bearer {
        token: String,
    },
    Basic {
        user: String,
        password: String,
    },
    Header {
        name: String,
        value: String,
    },
}

impl ResolvedAuth {
    /// Resolve `cfg` by reading the configured operator environment variable(s).
    /// Fails closed if a configured variable is unset or empty.
    pub fn from_env(backend: &str, cfg: &SiemAuthConfig) -> Result<Self, String> {
        Self::from_lookup(backend, cfg, |k| std::env::var(k).ok())
    }

    /// Pure resolver over a lookup closure (for unit tests without mutating process env).
    pub fn from_lookup<F>(backend: &str, cfg: &SiemAuthConfig, lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(env_name) = &cfg.bearer_env {
            let token = lookup(env_name).filter(|v| !v.is_empty()).ok_or_else(|| {
                format!(
                    "siem backend '{backend}' requires environment variable '{env_name}' to be set"
                )
            })?;
            return Ok(Self::Bearer { token });
        }
        if let (Some(user), Some(env_name)) = (&cfg.basic_user, &cfg.basic_password_env) {
            let password = lookup(env_name).filter(|v| !v.is_empty()).ok_or_else(|| {
                format!(
                    "siem backend '{backend}' requires environment variable '{env_name}' to be set"
                )
            })?;
            return Ok(Self::Basic {
                user: user.clone(),
                password,
            });
        }
        if let (Some(name), Some(env_name)) = (&cfg.header_name, &cfg.header_env) {
            let value = lookup(env_name).filter(|v| !v.is_empty()).ok_or_else(|| {
                format!(
                    "siem backend '{backend}' requires environment variable '{env_name}' to be set"
                )
            })?;
            return Ok(Self::Header {
                name: name.clone(),
                value,
            });
        }
        Ok(Self::None)
    }

    /// Secret string values held by this auth credential (for redaction verification in tests).
    pub fn secret_values(&self) -> Vec<&str> {
        match self {
            Self::None => Vec::new(),
            Self::Bearer { token } => vec![token.as_str()],
            Self::Basic { password, .. } => vec![password.as_str()],
            Self::Header { value, .. } => vec![value.as_str()],
        }
    }
}

impl fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ResolvedAuth::None"),
            Self::Bearer { .. } => f.write_str("ResolvedAuth::Bearer([REDACTED])"),
            Self::Basic { user, .. } => f
                .debug_struct("ResolvedAuth::Basic")
                .field("user", user)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Header { name, .. } => f
                .debug_struct("ResolvedAuth::Header")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Initialization payload for one backend inside `bee siem-worker`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerBackendInit {
    pub name: String,
    pub config: SiemBackendConfig,
    pub auth: ResolvedAuth,
    /// Policy-enforced window ceiling (seconds), applied directly to outbound backend requests.
    pub max_window_secs: u64,
    /// Policy-enforced row cap, applied directly to outbound backend requests.
    pub max_rows: u32,
    /// Operator-configured custom field-mapping profiles (`[siem.field_mappings.<name>]`).
    #[serde(default)]
    pub field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

impl fmt::Debug for WorkerBackendInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerBackendInit")
            .field("name", &self.name)
            .field("config", &self.config)
            .field("auth", &self.auth)
            .field("max_window_secs", &self.max_window_secs)
            .field("max_rows", &self.max_rows)
            .finish()
    }
}

/// Frames sent from the bee harness to `bee siem-worker` over stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ToWorker {
    Init {
        backends: Vec<WorkerBackendInit>,
    },
    Capabilities {
        id: u64,
        backend: String,
    },
    Sources {
        id: u64,
        backend: String,
    },
    Query {
        id: u64,
        backend: String,
        native: NativeQuery,
        window: QueryWindow,
        limit: u32,
    },
    Latency {
        id: u64,
        backend: String,
        source: String,
    },
    Export {
        id: u64,
        backend: String,
        rule: RuleExportRequest,
    },
    ListAlerts {
        id: u64,
        backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window: Option<QueryWindow>,
        limit: u32,
    },
    ListRules {
        id: u64,
        backend: String,
    },
    Shutdown,
}

/// Frames sent from `bee siem-worker` back to the harness over stdout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FromWorker {
    Ready {
        backends: Vec<String>,
        #[serde(default)]
        capabilities: std::collections::BTreeMap<String, super::BackendCapabilities>,
    },
    InitError {
        detail: String,
    },
    Capabilities {
        id: u64,
        result: Result<super::BackendCapabilities, TelemetryError>,
    },
    Sources {
        id: u64,
        result: Result<Vec<LogSource>, TelemetryError>,
    },
    Query {
        id: u64,
        result: Result<QueryPage, TelemetryError>,
    },
    Latency {
        id: u64,
        result: Result<u64, TelemetryError>,
    },
    Export {
        id: u64,
        result: Result<ExportedRule, TelemetryError>,
    },
    ListAlerts {
        id: u64,
        result: Result<Vec<AlertRecord>, TelemetryError>,
    },
    ListRules {
        id: u64,
        result: Result<Vec<DeployedRule>, TelemetryError>,
    },
    ShuttingDown,
}

/// Replace any occurrence of `secrets` in `text` with `"[REDACTED]"`.
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_auth_redacts_secrets_in_debug_and_fails_closed_when_missing() {
        let auth = ResolvedAuth::Bearer {
            token: "super-secret-loki-token".into(),
        };
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("super-secret-loki-token"));
        assert!(dbg.contains("[REDACTED]"));

        let cfg = SiemAuthConfig {
            bearer_env: Some("MISSING_LOKI_TOKEN".into()),
            ..Default::default()
        };
        assert!(ResolvedAuth::from_lookup("loki-lab", &cfg, |_| None).is_err());

        let ok = ResolvedAuth::from_lookup("loki-lab", &cfg, |k| {
            (k == "MISSING_LOKI_TOKEN").then(|| "tok-123".into())
        })
        .unwrap();
        assert_eq!(ok.secret_values(), vec!["tok-123"]);
    }
}
