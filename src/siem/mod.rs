//! Portable telemetry backend and observation-store seams (MOON-358).
//!
//! Nothing above [`TelemetryBackend`] names a concrete telemetry product, and nothing above
//! [`ObservationStore`] assumes SQLite or local filesystem paths.

pub mod control;
pub mod elastic;
pub mod join;
pub mod loki;
pub mod mock;
mod regex_dialect;
pub mod runtime;
pub mod session;
pub mod store;
pub mod store_sqlite;
pub mod worker;

use std::time::Duration;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub use bee_core::siem::{
    AlertRecord, BackendCapabilities, CouldNotRunKind, DeployedRule, EntityLink, ExportedRule,
    FilterOp, JoinKind, JoinMeta, LogSource, NativeQuery, Observation, ObservationFilter,
    ObservationId, ObservationSlice, ObservationSummary, QueryFilter, QueryPage, QueryRow,
    QueryWindow, RuleExportRequest, SiemRefusal, StoreError, TelemetryError, TelemetryOutcome,
    TypedQuery,
};
pub use bee_core::siem_rules::{
    assess_coverage, builtin_field_mapping, char_has_case, compile_bounded_regex,
    compile_ignore_case_literal, count_alert_rows_for_rule, evaluate_filter,
    evaluate_filter_mapped, evaluate_rule, evaluate_rule_mapped, ip_in_cidr, is_alert_observation,
    is_firing_alert_state, is_valid_mitre_technique, parse_cidr, parse_finite_f64, parse_in_values,
    regex_matches_empty, render_sigma_yaml, replay_rule, replay_rule_multi, rule_matches_row,
    rule_matches_row_mapped, yaml_quote, ControlReplaySummary, CoverageAssessment, CoverageRecord,
    CoverageState, DetectionRule, FieldMappingEntry, FieldMappingProfile, FieldMappingRef,
    FieldMappingSpec, RuleEvalResult, RuleExpr, RuleReplayReport, RuleReplayVerdict, RuleSeverity,
    RuleTestRecord, ALERT_OBSERVATION_SOURCE, ALERT_RULE_ID_FIELD, ALERT_STARTS_AT_FIELD,
    ALERT_STATE_FIELD, BUILTIN_FIELD_MAPPINGS,
};
pub use bee_core::CompiledSiem;

pub use mock::MockBackend;
pub use store::{InMemoryObservationStore, ObservationStore};

/// The single seam every telemetry backend implements (MOON-358).
///
/// Nothing above this trait may name a telemetry product. Implementations supply any backend-
/// specific stream or index selectors internally, map errors strictly into
/// [`TelemetryError::CouldNotRun`] vs [`TelemetryError::Failed`], and declare unsupported features
/// in [`TelemetryBackend::capabilities`].
#[async_trait::async_trait]
pub trait TelemetryBackend: Send + Sync {
    /// Capabilities supported by this backend. Callers fail closed by feature name.
    fn capabilities(&self) -> BackendCapabilities;

    /// List configured log sources exposed by this backend.
    async fn sources(&self) -> Result<Vec<LogSource>, TelemetryError>;

    /// Execute a structured query against one log source within `window`, capped at `limit` rows.
    async fn query(
        &self,
        native: &NativeQuery,
        window: &QueryWindow,
        limit: u32,
    ) -> Result<QueryPage, TelemetryError>;

    /// Expected ingestion latency for `source` before queries covering an action are complete.
    async fn latency(&self, source: &str) -> Result<Duration, TelemetryError>;

    /// Export a portable detection rule into the backend's native format.
    async fn export(&self, rule: &RuleExportRequest) -> Result<ExportedRule, TelemetryError>;

    /// Query live firing alerts from this backend (fails closed with `CapabilityUnsupported` when
    /// the backend lacks `alert_query`).
    async fn list_alerts(
        &self,
        _window: Option<&QueryWindow>,
        _limit: u32,
    ) -> Result<Vec<AlertRecord>, TelemetryError> {
        self.capabilities().require("alert_query")?;
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::CapabilityUnsupported {
                feature: "alert_query".into(),
            },
        })
    }

    /// List deployed alerting rules on this backend (fails closed with `CapabilityUnsupported`
    /// when the backend lacks `rule_list`).
    async fn list_rules(&self) -> Result<Vec<DeployedRule>, TelemetryError> {
        self.capabilities().require("rule_list")?;
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::CapabilityUnsupported {
                feature: "rule_list".into(),
            },
        })
    }
}

/// Context for recording policy refusals when enforcing `[policy.siem]` before dispatch.
#[derive(Debug, Clone)]
pub struct QueryPolicyContext {
    pub session_id: String,
    pub call_id: String,
    pub scanned_bytes_so_far: u64,
}

/// Enforce `[policy.siem]` on `query` before touching `backend`, recording any policy refusal in
/// `store` and returning a three-state [`TelemetryOutcome`].
pub async fn execute_checked(
    policy: &CompiledSiem,
    backend: &dyn TelemetryBackend,
    store: &dyn ObservationStore,
    ctx: &QueryPolicyContext,
    query: &TypedQuery,
) -> TelemetryOutcome<QueryPage> {
    if let Err(err) = policy.check_query(query, ctx.scanned_bytes_so_far) {
        if let TelemetryError::CouldNotRun {
            reason:
                CouldNotRunKind::PolicyRefused {
                    ref limit,
                    ref detail,
                },
        } = err
        {
            let created_at = OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
            let refusal = SiemRefusal {
                id: format!(
                    "refusal:{}:{}:{}",
                    ctx.session_id,
                    ctx.call_id,
                    OffsetDateTime::now_utc().unix_timestamp_nanos()
                ),
                session_id: ctx.session_id.clone(),
                call_id: ctx.call_id.clone(),
                backend: query.backend.clone(),
                source: query.source.clone(),
                limit: limit.clone(),
                detail: detail.clone(),
                created_at,
            };
            let _ = store.record_refusal(refusal).await;
        }
        return TelemetryOutcome::from(Err(err));
    }

    if let Err(err) = backend.capabilities().require("query") {
        return TelemetryOutcome::from(Err(err));
    }

    let native = query.to_native();
    TelemetryOutcome::from(backend.query(&native, &query.window, query.limit).await)
}

/// Hard upper bound on a single HTTP response body buffered from a SIEM backend (16 MiB, matching
/// [`control::MAX_CONTROL_LINE_BYTES`]).
pub const MAX_SIEM_RESPONSE_BYTES: usize = control::MAX_CONTROL_LINE_BYTES;

/// Upper bound on TCP + TLS connect time for SIEM backend HTTP clients.
const SIEM_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Build a hardened HTTP client for a SIEM telemetry backend.
///
/// Always disables ambient proxy environment variables (`.no_proxy()`), disables HTTP redirects
/// (`.redirect(Policy::none())`), and bounds both connection setup and overall request duration so
/// backend credentials can never be diverted to an ambient proxy or redirect target.
pub(crate) fn build_siem_http_client(
    timeout_secs: u64,
    backend_label: &str,
) -> Result<reqwest::Client, String> {
    let total = timeout_secs.max(1);
    let connect = total.min(SIEM_CONNECT_TIMEOUT_SECS);
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(connect))
        .timeout(Duration::from_secs(total))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build {backend_label} HTTP client: {e}"))
}

/// Whether two HTTP(S) endpoint URLs share the exact same `(scheme, host, port)` origin.
///
/// Fails closed (`false`) on any parse failure, non-HTTP(S) scheme, or scheme mismatch (preventing
/// HTTPS credentials from being downgraded onto a cleartext HTTP endpoint on the same host:port).
pub(crate) fn same_http_origin(a: &str, b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (reqwest::Url::parse(a.trim()), reqwest::Url::parse(b.trim())) else {
        return false;
    };
    matches!(ua.scheme(), "http" | "https") && crate::mcp::policy::same_origin(&ua, &ub)
}

/// Read an HTTP response body from a SIEM backend up to `max_bytes`, rejecting oversized responses
/// fail-closed both from `Content-Length` headers and during chunked streaming.
pub(crate) async fn read_bounded_response_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, TelemetryError> {
    if let Some(declared) = resp.content_length() {
        if declared > max_bytes as u64 {
            return Err(TelemetryError::failed(format!(
                "{label} response ({declared} bytes) exceeds maximum response size ({max_bytes} bytes)"
            )));
        }
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        if e.is_timeout() {
            TelemetryError::timed_out(format!("reading {label} response timed out: {e}"))
        } else {
            TelemetryError::unreachable(format!("reading {label} response failed: {e}"))
        }
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(TelemetryError::failed(format!(
                "{label} response exceeds maximum response size ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::same_http_origin;

    #[test]
    fn same_http_origin_requires_matching_scheme_host_and_port_and_fails_closed() {
        assert!(same_http_origin(
            "https://loki.example:443/loki",
            "https://LOKI.EXAMPLE./alerts"
        ));
        assert!(same_http_origin(
            "http://127.0.0.1:3100",
            "http://127.0.0.1:3100/api"
        ));
        assert!(
            !same_http_origin("https://127.0.0.1:3100", "http://127.0.0.1:3100"),
            "scheme downgrade must not match"
        );
        assert!(
            !same_http_origin("http://127.0.0.1:3100", "http://127.0.0.1:9093"),
            "port mismatch must not match"
        );
        assert!(
            !same_http_origin("not-a-url", "not-a-url"),
            "unparseable URLs must fail closed"
        );
    }
}
