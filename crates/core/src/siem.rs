//! Pure telemetry backend and observation-store data types (MOON-358).
//!
//! Everything here is pure data and validation with no async runtime and no product-specific
//! concepts. Nothing above the `TelemetryBackend` seam names a concrete SIEM or log product.
//!
//! Error semantics follow bee's fail-closed rule:
//! - [`TelemetryOutcome::Completed`] with empty rows means **ran and found nothing**.
//! - [`TelemetryError::CouldNotRun`] means the query did not execute (unreachable, unauthorized,
//!   timed out, unsupported capability, policy refusal, or ingestion window still open) and can
//!   never be conflated with an empty result.
//! - [`TelemetryError::Failed`] means the query ran and failed (invalid query, parse error, or
//!   backend execution failure).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Capabilities declared by a telemetry backend so callers can fail closed by feature name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendCapabilities {
    /// Whether the backend can execute telemetry queries.
    pub query: bool,
    /// Whether the backend supports structured field filters in addition to plain line filters.
    pub structured_filters: bool,
    /// Whether the backend supports exporting a detection rule (`export(rule)`).
    pub export_rule: bool,
    /// Whether the backend supports querying live firing alerts (`list_alerts`).
    #[serde(default)]
    pub alert_query: bool,
    /// Whether the backend supports listing deployed detection rules (`list_rules`).
    #[serde(default)]
    pub rule_list: bool,
}

impl BackendCapabilities {
    /// Whether `feature` is supported by this backend. Unknown feature names fail closed (`false`).
    pub fn supports(&self, feature: &str) -> bool {
        match feature {
            "query" => self.query,
            "structured_filters" => self.structured_filters,
            "export_rule" | "export" => self.export_rule,
            "alert_query" | "list_alerts" => self.alert_query,
            "rule_list" | "list_rules" => self.rule_list,
            _ => false,
        }
    }

    /// Require `feature`, failing closed with [`CouldNotRunKind::CapabilityUnsupported`] if absent.
    pub fn require(&self, feature: &str) -> Result<(), TelemetryError> {
        if self.supports(feature) {
            Ok(())
        } else {
            Err(TelemetryError::CouldNotRun {
                reason: CouldNotRunKind::CapabilityUnsupported {
                    feature: feature.to_string(),
                },
            })
        }
    }
}

/// Description of one configured telemetry log source exposed by a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSource {
    /// Logical source name (e.g. `"process.exec"`), matching `[policy.siem].sources`.
    pub name: String,
    /// Configured backend identifier matching `[policy.siem].backends`.
    pub backend: String,
    /// Known structured field names queryable on this source.
    #[serde(default)]
    pub schema_fields: Vec<String>,
    /// Reference to the field-mapping profile normalizing this source's schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_mapping_ref: Option<String>,
    /// Expected ingestion latency in seconds before queries covering an action are complete.
    pub latency_secs: u64,
}

/// An inclusive UTC query time window, represented as RFC-3339 timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryWindow {
    pub start: String,
    pub end: String,
}

impl QueryWindow {
    /// Construct and validate a query window from two RFC-3339 timestamps (`start <= end`).
    pub fn from_rfc3339(
        start: impl Into<String>,
        end: impl Into<String>,
    ) -> Result<Self, TelemetryError> {
        let w = Self {
            start: start.into(),
            end: end.into(),
        };
        let _ = w.duration_secs()?;
        Ok(w)
    }

    /// Parse `start` and `end` as [`OffsetDateTime`] values.
    pub fn parse_bounds(&self) -> Result<(OffsetDateTime, OffsetDateTime), TelemetryError> {
        let start =
            OffsetDateTime::parse(&self.start, &Rfc3339).map_err(|e| TelemetryError::Failed {
                reason: format!("invalid query window start '{}': {e}", self.start),
            })?;
        let end =
            OffsetDateTime::parse(&self.end, &Rfc3339).map_err(|e| TelemetryError::Failed {
                reason: format!("invalid query window end '{}': {e}", self.end),
            })?;
        if end < start {
            return Err(TelemetryError::Failed {
                reason: format!(
                    "query window end '{}' precedes start '{}'",
                    self.end, self.start
                ),
            });
        }
        Ok((start, end))
    }

    /// Window span in whole seconds, rounded **up** when fractional nanoseconds are present so a
    /// sub-second overshoot cannot bypass a `[policy.siem].max_window` ceiling.
    pub fn duration_secs(&self) -> Result<u64, TelemetryError> {
        let (start, end) = self.parse_bounds()?;
        let diff = end - start;
        let whole = diff.whole_seconds();
        if whole < 0 {
            return Err(TelemetryError::Failed {
                reason: format!(
                    "query window end '{}' precedes start '{}'",
                    self.end, self.start
                ),
            });
        }
        let secs = whole as u64;
        if diff.subsec_nanoseconds() > 0 {
            secs.checked_add(1).ok_or_else(|| TelemetryError::Failed {
                reason: "query window duration overflows u64 seconds".into(),
            })
        } else {
            Ok(secs)
        }
    }
}

/// Filter comparison operator on a telemetry field or log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    Eq,
    Neq,
    Contains,
    NotContains,
    Prefix,
    Exists,
    Regex,
    NotRegex,
    ContainsIgnoreCase,
    In,
    Gt,
    Gte,
    Lt,
    Lte,
    Cidr,
}

/// One typed filter predicate supplied to a telemetry backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryFilter {
    /// Field name, or `"_line"` for a raw log-line filter.
    pub field: String,
    pub op: FilterOp,
    /// Value compared against `field`. Omitted for [`FilterOp::Exists`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Product-agnostic query payload handed to `TelemetryBackend::query(native, window, limit)`.
///
/// The adapter supplies any backend-specific stream/index selector for `source`; callers never
/// supply raw selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeQuery {
    pub source: String,
    #[serde(default)]
    pub filters: Vec<QueryFilter>,
}

/// Full typed query including target backend, source, filters, window, and row cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedQuery {
    pub backend: String,
    pub source: String,
    #[serde(default)]
    pub filters: Vec<QueryFilter>,
    pub window: QueryWindow,
    pub limit: u32,
}

impl TypedQuery {
    /// Project this query into the backend-facing [`NativeQuery`] (dropping backend routing,
    /// window, and limit which travel as explicit parameters to `TelemetryBackend::query`).
    pub fn to_native(&self) -> NativeQuery {
        NativeQuery {
            source: self.source.clone(),
            filters: self.filters.clone(),
        }
    }
}

/// One telemetry record returned by a backend query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRow {
    pub source: String,
    /// RFC-3339 event timestamp reported by the backend.
    pub timestamp: String,
    /// Parsed structured fields from the event.
    #[serde(default)]
    pub fields: BTreeMap<String, serde_json::Value>,
    /// Original log line (attacker-controlled untrusted text).
    pub raw_line: String,
}

/// Result payload of a completed backend query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryPage {
    pub rows: Vec<QueryRow>,
    /// True when the backend or row cap truncated additional matching rows.
    pub truncated: bool,
    /// Bytes scanned by this query, counted against `[policy.siem].scan_bytes`.
    pub bytes_scanned: u64,
}

/// Portable detection-rule export request passed to `TelemetryBackend::export(rule)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExportRequest {
    pub id: String,
    pub title: String,
    pub source: String,
    pub definition: serde_json::Value,
}

/// Rendered backend-specific detection rule returned by `TelemetryBackend::export(rule)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedRule {
    pub format: String,
    pub content: String,
}

/// One live alert returned by `TelemetryBackend::list_alerts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRecord {
    pub id: String,
    pub name: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub raw: serde_json::Value,
}

/// One deployed alerting rule returned by `TelemetryBackend::list_rules`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployedRule {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub enabled: bool,
}

/// Why a telemetry operation could not run. Never conflatable with a clean empty result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CouldNotRunKind {
    /// Network failure, DNS error, refused connection, or 5xx upstream outage.
    Unreachable { detail: String },
    /// Authentication or authorization rejected (e.g., 401/403).
    Unauthorized { detail: String },
    /// Backend or worker did not respond within the deadline.
    TimedOut { detail: String },
    /// The backend declared this feature unsupported in [`BackendCapabilities`].
    CapabilityUnsupported { feature: String },
    /// The confined `bee siem-worker` is not running or unavailable.
    WorkerUnavailable { detail: String },
    /// Refused before reaching the backend by `[policy.siem]`.
    PolicyRefused { limit: String, detail: String },
    /// The referenced action's ingestion latency window has not closed yet.
    TooEarly { ready_at: String, detail: String },
}

impl fmt::Display for CouldNotRunKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable { detail } => write!(f, "backend unreachable: {detail}"),
            Self::Unauthorized { detail } => write!(f, "backend unauthorized: {detail}"),
            Self::TimedOut { detail } => write!(f, "backend timed out: {detail}"),
            Self::CapabilityUnsupported { feature } => {
                write!(f, "backend does not support capability '{feature}'")
            }
            Self::WorkerUnavailable { detail } => write!(f, "siem worker unavailable: {detail}"),
            Self::PolicyRefused { limit, detail } => {
                write!(f, "refused by [policy.siem] ({limit}): {detail}")
            }
            Self::TooEarly { ready_at, detail } => {
                write!(f, "too early (ready at {ready_at}): {detail}")
            }
        }
    }
}

/// Failure modes for telemetry backend operations: strictly separates "could not run" from "failed".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TelemetryError {
    /// The operation could not run at all (unreachable, unauthorized, timed out, policy-refused,
    /// unsupported capability, or too early).
    #[error("could not run: {reason}")]
    CouldNotRun { reason: CouldNotRunKind },
    /// The operation reached the backend (or query validator) and failed (e.g., bad query).
    #[error("failed: {reason}")]
    Failed { reason: String },
}

impl TelemetryError {
    pub fn unreachable(detail: impl Into<String>) -> Self {
        Self::CouldNotRun {
            reason: CouldNotRunKind::Unreachable {
                detail: detail.into(),
            },
        }
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::CouldNotRun {
            reason: CouldNotRunKind::Unauthorized {
                detail: detail.into(),
            },
        }
    }

    pub fn timed_out(detail: impl Into<String>) -> Self {
        Self::CouldNotRun {
            reason: CouldNotRunKind::TimedOut {
                detail: detail.into(),
            },
        }
    }

    pub fn policy_refused(limit: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused {
                limit: limit.into(),
                detail: detail.into(),
            },
        }
    }

    pub fn failed(reason: impl Into<String>) -> Self {
        Self::Failed {
            reason: reason.into(),
        }
    }

    pub fn is_could_not_run(&self) -> bool {
        matches!(self, Self::CouldNotRun { .. })
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

/// Three-state structural outcome for any telemetry operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TelemetryOutcome<T> {
    /// The operation completed cleanly. An empty payload is a trustworthy negative result.
    Completed { value: T, truncated: bool },
    /// The operation could not run.
    CouldNotRun { reason: CouldNotRunKind },
    /// The operation ran and failed.
    Failed { reason: String },
}

impl<T> TelemetryOutcome<T> {
    pub fn from_result(result: Result<T, TelemetryError>, truncated: bool) -> Self {
        match result {
            Ok(value) => Self::Completed { value, truncated },
            Err(TelemetryError::CouldNotRun { reason }) => Self::CouldNotRun { reason },
            Err(TelemetryError::Failed { reason }) => Self::Failed { reason },
        }
    }

    pub fn is_completed(&self) -> bool {
        matches!(self, Self::Completed { .. })
    }

    pub fn is_could_not_run(&self) -> bool {
        matches!(self, Self::CouldNotRun { .. })
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

impl From<Result<QueryPage, TelemetryError>> for TelemetryOutcome<QueryPage> {
    fn from(result: Result<QueryPage, TelemetryError>) -> Self {
        match result {
            Ok(page) => {
                let truncated = page.truncated;
                Self::Completed {
                    value: page,
                    truncated,
                }
            }
            Err(TelemetryError::CouldNotRun { reason }) => Self::CouldNotRun { reason },
            Err(TelemetryError::Failed { reason }) => Self::Failed { reason },
        }
    }
}

// ---------------------------------------------------------------------------
// Observation store domain types (adapter-agnostic, KV/graph multi-session ready)
// ---------------------------------------------------------------------------

/// Globally unique, collision-free identifier for a persisted observation.
///
/// Intentionally an opaque string (not a bare autoincrement integer) so observations created across
/// multiple cooperating sessions or remote KV/graph backends never collide.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ObservationId(String);

impl ObservationId {
    pub const MAX_LEN: usize = 128;

    pub fn new(raw: impl Into<String>) -> Result<Self, StoreError> {
        let s = raw.into();
        if s.is_empty() || s.len() > Self::MAX_LEN {
            return Err(StoreError::InvalidId(format!(
                "observation id must be 1..={} bytes",
                Self::MAX_LEN
            )));
        }
        let valid = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'));
        if !valid {
            return Err(StoreError::InvalidId(format!(
                "observation id '{s}' contains unsupported characters"
            )));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ObservationId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value).map_err(|e| e.to_string())
    }
}

impl From<ObservationId> for String {
    fn from(id: ObservationId) -> String {
        id.0
    }
}

impl fmt::Display for ObservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How an observation was correlated back to the action that caused it (MOON-363).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    /// Matched via an opaque per-action marker generated by the harness and carried in the payload.
    HarnessMarker,
    /// Matched via structured target/execution identity (e.g., pod/job name, host, or local PID).
    TargetIdentity,
    /// Matched only by the action's receipt time window and source ingestion latency.
    TimeWindow,
    /// Observation is not joined to a specific triggering action.
    Unjoined,
}

/// Recorded provenance of an action-to-observation join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinMeta {
    pub kind: JoinKind,
    /// The specific marker, target identifier, or window string that established the join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Default for JoinMeta {
    fn default() -> Self {
        Self {
            kind: JoinKind::Unjoined,
            key: None,
            detail: None,
        }
    }
}

/// Extensible typed edge linking an observation to related entities (actions, pods, hosts,
/// findings, or other observations) so graph and KV store adapters can index multi-session graphs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityLink {
    /// Relationship label (e.g. `"triggered_by"`, `"observed_workload"`, `"supports_finding"`).
    pub relation: String,
    /// Target entity kind (e.g. `"receipt"`, `"k8s_pod"`, `"host"`, `"finding"`).
    pub target_kind: String,
    /// Target entity identifier.
    pub target_id: String,
}

/// Durable record of one completed telemetry query and its correlated rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub id: ObservationId,
    pub session_id: String,
    /// Optional multi-session coordination scope (e.g., purple-team exercise or campaign ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    /// Tool call ID of the `siem_query` call that created this observation.
    pub call_id: String,
    /// Receipt ID of the action this observation was queried against, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_receipt_id: Option<String>,
    pub backend: String,
    pub source: String,
    pub query: TypedQuery,
    pub rows: Vec<QueryRow>,
    pub truncated: bool,
    pub bytes_scanned: u64,
    pub join: JoinMeta,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<EntityLink>,
    /// RFC-3339 UTC timestamp when the observation was recorded.
    pub created_at: String,
}

impl Observation {
    /// Produce a lightweight summary without cloning the stored row payload.
    pub fn summary(&self) -> ObservationSummary {
        ObservationSummary {
            id: self.id.clone(),
            session_id: self.session_id.clone(),
            engagement_id: self.engagement_id.clone(),
            call_id: self.call_id.clone(),
            action_receipt_id: self.action_receipt_id.clone(),
            backend: self.backend.clone(),
            source: self.source.clone(),
            window: self.query.window.clone(),
            row_count: self.rows.len(),
            truncated: self.truncated,
            bytes_scanned: self.bytes_scanned,
            join: self.join.clone(),
            created_at: self.created_at.clone(),
        }
    }
}

/// Lightweight observation metadata returned by listing/search operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationSummary {
    pub id: ObservationId,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    pub call_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_receipt_id: Option<String>,
    pub backend: String,
    pub source: String,
    pub window: QueryWindow,
    pub row_count: usize,
    pub truncated: bool,
    pub bytes_scanned: u64,
    pub join: JoinMeta,
    pub created_at: String,
}

/// Bounded row slice returned when reading an observation by ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationSlice {
    pub id: ObservationId,
    pub total_rows: usize,
    pub offset: usize,
    pub rows: Vec<QueryRow>,
    pub truncated: bool,
}

/// Query filter for listing persisted observations across one or many sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_receipt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Durable record of a telemetry query refused by `[policy.siem]` before reaching any backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemRefusal {
    pub id: String,
    pub session_id: String,
    pub call_id: String,
    pub backend: String,
    pub source: String,
    pub limit: String,
    pub detail: String,
    pub created_at: String,
}

/// Errors produced by an observation-store adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum StoreError {
    #[error("invalid observation id: {0}")]
    InvalidId(String),
    #[error("observation id conflict: {0}")]
    Conflict(String),
    #[error("observation store unavailable: {0}")]
    Unavailable(String),
    #[error("corrupt observation record: {0}")]
    Corrupt(String),
    #[error("observation store I/O error: {0}")]
    Io(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_fail_closed_by_feature_name() {
        let caps = BackendCapabilities {
            query: true,
            structured_filters: true,
            export_rule: false,
            alert_query: false,
            rule_list: false,
        };
        assert!(caps.supports("query"));
        assert!(caps.supports("structured_filters"));
        assert!(!caps.supports("export_rule"));
        assert!(!caps.supports("alert_query"));
        assert!(!caps.supports("rule_list"));
        assert!(!caps.supports("unknown_future_feature"));

        assert!(caps.require("query").is_ok());
        assert_eq!(
            caps.require("export_rule"),
            Err(TelemetryError::CouldNotRun {
                reason: CouldNotRunKind::CapabilityUnsupported {
                    feature: "export_rule".into()
                }
            })
        );
    }

    #[test]
    fn query_window_rounds_subsecond_duration_up_and_rejects_reversed_bounds() {
        let exact =
            QueryWindow::from_rfc3339("2026-12-09T12:00:00Z", "2026-12-09T13:00:00Z").unwrap();
        assert_eq!(exact.duration_secs().unwrap(), 3600);

        // 1 nanosecond past 60s must count as 61s so it cannot sneak past a 60s ceiling.
        let subsec =
            QueryWindow::from_rfc3339("2026-12-09T12:00:00Z", "2026-12-09T12:01:00.000000001Z")
                .unwrap();
        assert_eq!(subsec.duration_secs().unwrap(), 61);

        let reversed = QueryWindow::from_rfc3339("2026-12-09T13:00:00Z", "2026-12-09T12:00:00Z");
        assert!(reversed.unwrap_err().is_failed());
    }

    #[test]
    fn observation_id_validation_rejects_empty_and_path_traversal() {
        assert!(ObservationId::new("O-a1b2c3-01").is_ok());
        assert!(ObservationId::new("obs:sess_1:42").is_ok());
        assert!(ObservationId::new("").is_err());
        assert!(ObservationId::new("../escape").is_err());
        assert!(ObservationId::new("bad id").is_err());
        assert!(ObservationId::new("a".repeat(ObservationId::MAX_LEN + 1)).is_err());
    }

    #[test]
    fn outcome_distinguishes_empty_completed_from_could_not_run_and_failed() {
        let empty: TelemetryOutcome<QueryPage> = Ok(QueryPage {
            rows: vec![],
            truncated: false,
            bytes_scanned: 0,
        })
        .into();
        assert!(empty.is_completed());
        assert!(!empty.is_could_not_run());
        assert!(!empty.is_failed());

        let unreachable: TelemetryOutcome<QueryPage> =
            Err(TelemetryError::unreachable("connection refused")).into();
        assert!(unreachable.is_could_not_run());
        assert!(!unreachable.is_completed());

        let bad_query: TelemetryOutcome<QueryPage> =
            Err(TelemetryError::failed("syntax error")).into();
        assert!(bad_query.is_failed());
        assert!(!bad_query.is_completed());
    }
}
