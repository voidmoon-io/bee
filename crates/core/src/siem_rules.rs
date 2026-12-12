//! Pure field-mapping profiles, portable detection rules, deterministic replay verification,
//! coverage assessment, and Sigma YAML rendering for Purple M2.
//!
//! Everything here is pure data and deterministic evaluation with zero async runtime and zero
//! product-specific dependencies (Constitution Principle V). Backends such as Loki implement
//! backend-native export (`export_rule`) from [`DetectionRule`] while `bee-core` owns canonical
//! field normalization, rule replay semantics, and portable Sigma rendering.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::siem::{
    ExportedRule, FilterOp, JoinKind, Observation, QueryFilter, QueryRow, RuleExportRequest,
    TelemetryError,
};

// ---------------------------------------------------------------------------
// Portable field-mapping profiles
// ---------------------------------------------------------------------------

/// One canonical-to-source field mapping entry.
///
/// `source_paths[0]` is the primary source path used when translating a canonical [`QueryFilter`]
/// into a backend query; every entry in `source_paths` is consulted in priority order when
/// normalizing a [`QueryRow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldMappingEntry {
    pub canonical: &'static str,
    pub source_paths: &'static [&'static str],
}

/// Named field-mapping profile normalizing raw source schemas to canonical field names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldMappingProfile {
    pub name: &'static str,
    pub description: &'static str,
    pub entries: &'static [FieldMappingEntry],
}

const TETRAGON_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "process.executable",
        source_paths: &[
            "process_exec.process.binary",
            "process_exit.process.binary",
            "process_kprobe.process.binary",
            "process.binary",
        ],
    },
    FieldMappingEntry {
        canonical: "process.args",
        source_paths: &[
            "process_exec.process.arguments",
            "process_exit.process.arguments",
            "process_kprobe.process.arguments",
            "process.arguments",
        ],
    },
    FieldMappingEntry {
        canonical: "process.pid",
        source_paths: &[
            "process_exec.process.pid",
            "process_exit.process.pid",
            "process_kprobe.process.pid",
            "process.pid",
        ],
    },
    FieldMappingEntry {
        canonical: "process.cwd",
        source_paths: &[
            "process_exec.process.cwd",
            "process_exit.process.cwd",
            "process.cwd",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.executable",
        source_paths: &[
            "process_exec.parent.binary",
            "process_exit.parent.binary",
            "parent.binary",
        ],
    },
    FieldMappingEntry {
        canonical: "process.parent.args",
        source_paths: &[
            "process_exec.parent.arguments",
            "process_exit.parent.arguments",
            "parent.arguments",
        ],
    },
    FieldMappingEntry {
        canonical: "user.id",
        source_paths: &[
            "process_exec.process.uid",
            "process_exit.process.uid",
            "process.uid",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.pod.name",
        source_paths: &[
            "process_exec.process.pod.name",
            "process_exit.process.pod.name",
            "process_kprobe.process.pod.name",
            "k8s.pod_name",
            "process.pod.name",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.namespace",
        source_paths: &[
            "process_exec.process.pod.namespace",
            "process_exit.process.pod.namespace",
            "process_kprobe.process.pod.namespace",
            "k8s.namespace",
            "process.pod.namespace",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.container.name",
        source_paths: &[
            "process_exec.process.pod.container.name",
            "process_exit.process.pod.container.name",
            "process_kprobe.process.pod.container.name",
            "k8s.container_name",
        ],
    },
    FieldMappingEntry {
        canonical: "k8s.container.image",
        source_paths: &[
            "process_exec.process.pod.container.image.name",
            "process_exit.process.pod.container.image.name",
        ],
    },
    FieldMappingEntry {
        canonical: "host.name",
        source_paths: &["node_name", "host.name"],
    },
];

const TRAWL_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "host.name",
        source_paths: &["target.node", "host.name"],
    },
    FieldMappingEntry {
        canonical: "network.interface",
        source_paths: &["target.interface", "network.interface"],
    },
    FieldMappingEntry {
        canonical: "event.provider",
        source_paths: &["source.kind", "event.provider"],
    },
    FieldMappingEntry {
        canonical: "event.kind",
        source_paths: &["observation_type", "event.kind"],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &["src_ip", "source.ip", "connection.src_ip"],
    },
    FieldMappingEntry {
        canonical: "destination.ip",
        source_paths: &["dst_ip", "destination.ip", "connection.dst_ip"],
    },
    FieldMappingEntry {
        canonical: "destination.port",
        source_paths: &["dst_port", "destination.port", "connection.dst_port"],
    },
    FieldMappingEntry {
        canonical: "network.protocol",
        source_paths: &["protocol", "network.protocol", "connection.protocol"],
    },
];

const K8S_AUDIT_V1_ENTRIES: &[FieldMappingEntry] = &[
    FieldMappingEntry {
        canonical: "k8s.audit.verb",
        source_paths: &["verb"],
    },
    FieldMappingEntry {
        canonical: "k8s.resource",
        source_paths: &["objectRef.resource"],
    },
    FieldMappingEntry {
        canonical: "k8s.subresource",
        source_paths: &["objectRef.subresource"],
    },
    FieldMappingEntry {
        canonical: "k8s.namespace",
        source_paths: &["objectRef.namespace"],
    },
    FieldMappingEntry {
        canonical: "k8s.object.name",
        source_paths: &["objectRef.name"],
    },
    FieldMappingEntry {
        canonical: "user.name",
        source_paths: &["user.username"],
    },
    FieldMappingEntry {
        canonical: "http.response.status_code",
        source_paths: &["responseStatus.code"],
    },
    FieldMappingEntry {
        canonical: "source.ip",
        source_paths: &["sourceIPs.0", "sourceIPs"],
    },
];

const IDENTITY_ENTRIES: &[FieldMappingEntry] = &[];

pub const TETRAGON_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "tetragon-v1",
    description: "Tetragon JSON export-stdout process/k8s events to canonical ECS-style fields",
    entries: TETRAGON_V1_ENTRIES,
};

pub const TRAWL_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "trawl-v1",
    description: "Trawl/Zeek network connection observations to canonical network fields",
    entries: TRAWL_V1_ENTRIES,
};

pub const K8S_AUDIT_V1_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "k8s-audit-v1",
    description: "Kubernetes API Server audit events to canonical k8s/user fields",
    entries: K8S_AUDIT_V1_ENTRIES,
};

pub const IDENTITY_PROFILE: FieldMappingProfile = FieldMappingProfile {
    name: "identity",
    description: "Pass-through profile for already-canonical telemetry sources",
    entries: IDENTITY_ENTRIES,
};

/// Look up a built-in field-mapping profile by name (`field_mapping_ref`).
pub fn builtin_field_mapping(name: &str) -> Option<&'static FieldMappingProfile> {
    match name.trim() {
        "tetragon-v1" | "tetragon-process-v1" => Some(&TETRAGON_V1_PROFILE),
        "trawl-v1" | "trawl-zeek-connection-v1" => Some(&TRAWL_V1_PROFILE),
        "k8s-audit-v1" => Some(&K8S_AUDIT_V1_PROFILE),
        "identity" => Some(&IDENTITY_PROFILE),
        _ => None,
    }
}

/// All built-in field-mapping profile names.
pub const BUILTIN_FIELD_MAPPINGS: &[&str] =
    &["tetragon-v1", "trawl-v1", "k8s-audit-v1", "identity"];

impl FieldMappingProfile {
    /// All canonical field names exposed by this profile.
    pub fn canonical_fields(&self) -> Vec<&'static str> {
        self.entries.iter().map(|e| e.canonical).collect()
    }

    /// Return all source paths backing `canonical`, if `canonical` is mapped by this profile.
    pub fn source_paths_for(&self, canonical: &str) -> Option<&'static [&'static str]> {
        self.entries
            .iter()
            .find(|e| e.canonical == canonical)
            .map(|e| e.source_paths)
    }

    /// Resolve a filter field name to all mapped source paths if it is a canonical field in this
    /// profile; otherwise return `[field]` unchanged (so raw source field paths still work).
    pub fn resolve_to_source_fields<'a>(&self, field: &'a str) -> Vec<&'a str> {
        if field == "_line" {
            return vec![field];
        }
        match self.source_paths_for(field) {
            Some(paths) if !paths.is_empty() => paths.to_vec(),
            _ => vec![field],
        }
    }

    /// Resolve a filter field name to the primary source path if it is a canonical field in this
    /// profile; otherwise return `field` unchanged (so raw source field paths still work).
    pub fn resolve_to_source_field<'a>(&self, field: &'a str) -> &'a str {
        if field == "_line" {
            return field;
        }
        self.source_paths_for(field)
            .and_then(|paths| paths.first().copied())
            .unwrap_or(field)
    }

    /// Translate canonical field names in `filters` to their primary source paths.
    pub fn translate_filters(&self, filters: &[QueryFilter]) -> Vec<QueryFilter> {
        filters
            .iter()
            .map(|f| QueryFilter {
                field: self.resolve_to_source_field(&f.field).to_string(),
                op: f.op,
                value: f.value.clone(),
            })
            .collect()
    }

    /// Enrich `row.fields` non-destructively with canonical field keys derived from raw fields.
    ///
    /// Existing canonical keys on `row.fields` are preserved, and raw source keys are never removed.
    pub fn normalize_row(&self, row: &mut QueryRow) {
        let mut additions: Vec<(String, serde_json::Value)> = Vec::new();
        for entry in self.entries {
            if row.fields.contains_key(entry.canonical) {
                continue;
            }
            for path in entry.source_paths {
                if let Some(val) = row.fields.get(*path) {
                    if !val.is_null() {
                        additions.push((entry.canonical.to_string(), val.clone()));
                        break;
                    }
                }
            }
        }
        for (k, v) in additions {
            row.fields.insert(k, v);
        }
    }
}

// ---------------------------------------------------------------------------
// Portable detection rule IR
// ---------------------------------------------------------------------------

pub const DEFAULT_RULE_THRESHOLD: u32 = 1;
pub const DEFAULT_RULE_WINDOW_SECS: u64 = 300;
pub const MAX_RULE_WINDOW_SECS: u64 = 86_400;
pub const MAX_RULE_FILTERS: usize = 64;

fn default_rule_threshold() -> u32 {
    DEFAULT_RULE_THRESHOLD
}

fn default_rule_window_secs() -> u64 {
    DEFAULT_RULE_WINDOW_SECS
}

/// Severity classification of a portable detection rule (aligned with Sigma levels).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSeverity {
    Informational,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl RuleSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for RuleSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Backend-agnostic detection rule authored and replay-verified against telemetry observations.
///
/// Semantics on one [`QueryRow`]:
/// - Every predicate in `all_of` MUST match;
/// - If `any_of` is non-empty, AT LEAST ONE predicate in `any_of` MUST match;
/// - NO predicate in `none_of` may match.
///
/// The rule triggers over an observation/window when at least `threshold` rows match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionRule {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Logical telemetry source (matches `[policy.siem].sources`).
    pub source: String,
    #[serde(default)]
    pub severity: RuleSeverity,
    /// Optional MITRE ATT&CK technique IDs (e.g. `T1552.007`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
    /// Predicates that must ALL match (logical AND).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<QueryFilter>,
    /// Predicates where AT LEAST ONE must match when non-empty (logical OR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<QueryFilter>,
    /// Exclusion predicates: if ANY matches, the row is suppressed (false-positive filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub none_of: Vec<QueryFilter>,
    /// Minimum matching rows required to trigger an alert (default 1).
    #[serde(default = "default_rule_threshold")]
    pub threshold: u32,
    /// Evaluation window in seconds for exported alerting rules (default 300).
    #[serde(default = "default_rule_window_secs")]
    pub window_secs: u64,
}

impl DetectionRule {
    /// Validate rule invariants before replay or backend export.
    pub fn validate(&self) -> Result<(), TelemetryError> {
        let id = self.id.trim();
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(TelemetryError::failed(
                "rule id must be 1..=128 ASCII chars in [A-Za-z0-9_.-]",
            ));
        }
        let title = self.title.trim();
        if title.is_empty() || title.len() > 256 || title.contains(['\r', '\n', '\0']) {
            return Err(TelemetryError::failed(
                "rule title must be 1..=256 single-line characters",
            ));
        }
        if let Some(desc) = &self.description {
            if desc.len() > 2048 || desc.contains('\0') {
                return Err(TelemetryError::failed(
                    "rule description must be <= 2048 bytes without NUL",
                ));
            }
        }
        let source = self.source.trim();
        if source.is_empty()
            || !source
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(TelemetryError::failed(format!(
                "invalid rule source '{}'",
                self.source
            )));
        }
        if self.all_of.is_empty() && self.any_of.is_empty() {
            return Err(TelemetryError::failed(
                "detection rule must specify at least one predicate in `all_of` or `any_of`",
            ));
        }
        let total_filters = self.all_of.len() + self.any_of.len() + self.none_of.len();
        if total_filters > MAX_RULE_FILTERS {
            return Err(TelemetryError::failed(format!(
                "detection rule has {total_filters} predicates (max {MAX_RULE_FILTERS})"
            )));
        }
        for f in self
            .all_of
            .iter()
            .chain(self.any_of.iter())
            .chain(self.none_of.iter())
        {
            validate_rule_filter(f)?;
        }
        if self.threshold == 0 {
            return Err(TelemetryError::failed(
                "rule threshold must be greater than zero",
            ));
        }
        if self.window_secs == 0 || self.window_secs > MAX_RULE_WINDOW_SECS {
            return Err(TelemetryError::failed(format!(
                "rule window_secs must be between 1 and {MAX_RULE_WINDOW_SECS}"
            )));
        }
        for tech in &self.mitre_techniques {
            if !is_valid_mitre_technique(tech) {
                return Err(TelemetryError::failed(format!(
                    "invalid MITRE ATT&CK technique id '{tech}' (expected e.g. T1552 or T1552.007)"
                )));
            }
        }
        Ok(())
    }

    /// Wrap this rule as a [`RuleExportRequest`] suitable for `TelemetryBackend::export`.
    pub fn to_export_request(&self) -> Result<RuleExportRequest, TelemetryError> {
        self.validate()?;
        let definition = serde_json::to_value(self).map_err(|e| {
            TelemetryError::failed(format!("failed to serialize detection rule: {e}"))
        })?;
        Ok(RuleExportRequest {
            id: self.id.clone(),
            title: self.title.clone(),
            source: self.source.clone(),
            definition,
        })
    }

    /// Parse and validate a [`DetectionRule`] back out of a [`RuleExportRequest`].
    pub fn from_export_request(req: &RuleExportRequest) -> Result<Self, TelemetryError> {
        let rule: DetectionRule = serde_json::from_value(req.definition.clone()).map_err(|e| {
            TelemetryError::failed(format!("invalid detection rule definition: {e}"))
        })?;
        rule.validate()?;
        if rule.id != req.id || rule.source != req.source {
            return Err(TelemetryError::failed(
                "export request id/source does not match embedded detection rule definition",
            ));
        }
        Ok(rule)
    }
}

fn validate_rule_filter(f: &QueryFilter) -> Result<(), TelemetryError> {
    let field = f.field.trim();
    if field.is_empty()
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(TelemetryError::failed(format!(
            "invalid filter field '{}'",
            f.field
        )));
    }
    if f.op != FilterOp::Exists && f.value.is_none() {
        return Err(TelemetryError::failed(format!(
            "filter on '{}' with op {:?} requires a value",
            f.field, f.op
        )));
    }
    Ok(())
}

fn is_valid_mitre_technique(raw: &str) -> bool {
    let s = raw.trim();
    let Some(rest) = s.strip_prefix('T').or_else(|| s.strip_prefix('t')) else {
        return false;
    };
    match rest.split_once('.') {
        Some((major, sub)) => {
            major.len() == 4
                && major.bytes().all(|b| b.is_ascii_digit())
                && sub.len() == 3
                && sub.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()),
    }
}

// ---------------------------------------------------------------------------
// Deterministic rule evaluation & replay verification
// ---------------------------------------------------------------------------

/// Result of evaluating a [`DetectionRule`] over a slice of telemetry rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvalResult {
    pub total_rows: usize,
    pub matched_count: usize,
    pub matched_indices: Vec<usize>,
    pub triggered: bool,
}

/// Harness-computed verdict for replaying a [`DetectionRule`] against persisted observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleReplayVerdict {
    /// Triggered on a strongly joined positive observation and stayed silent on a distinct control.
    Verified,
    /// Triggered on a strongly joined positive observation, but no control observation was tested.
    TruePositiveOnly,
    /// Triggered on the positive observation AND also fired on the benign control observation.
    Noisy,
    /// Triggered on the positive observation, but its join was only `time_window` or `unjoined`.
    WeakJoin,
    /// Did not meet threshold on the positive observation.
    Missed,
}

impl RuleReplayVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::TruePositiveOnly => "true_positive_only",
            Self::Noisy => "noisy",
            Self::WeakJoin => "weak_join",
            Self::Missed => "missed",
        }
    }
}

impl fmt::Display for RuleReplayVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured, harness-verified outcome of `siem_rule_test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReplayReport {
    pub rule_id: String,
    pub source: String,
    pub field_mapping: Option<String>,
    pub positive_observation_id: String,
    pub positive_join_kind: JoinKind,
    pub positive_total_rows: usize,
    pub positive_matched_rows: usize,
    pub positive_matched_indices: Vec<usize>,
    pub positive_triggered: bool,
    pub control_observation_id: Option<String>,
    pub control_total_rows: Option<usize>,
    pub control_matched_rows: Option<usize>,
    pub control_triggered: Option<bool>,
    pub threshold: u32,
    pub verdict: RuleReplayVerdict,
    pub summary: String,
}

/// Evaluate one [`QueryFilter`] against a single [`QueryRow`], consulting `profile` aliases when
/// `filter.field` is a canonical name.
pub fn evaluate_filter(
    filter: &QueryFilter,
    row: &QueryRow,
    profile: Option<&FieldMappingProfile>,
) -> bool {
    if filter.field == "_line" {
        return eval_str_op(
            filter.op,
            Some(row.raw_line.as_str()),
            filter.value.as_deref(),
        );
    }
    let values = resolve_row_values(row, &filter.field, profile);
    match filter.op {
        FilterOp::Exists => values.iter().any(|v| !v.is_empty()),
        FilterOp::Eq => {
            let Some(expected) = filter.value.as_deref() else {
                return false;
            };
            values.iter().any(|v| v == expected)
        }
        FilterOp::Contains => {
            let Some(needle) = filter.value.as_deref() else {
                return false;
            };
            values.iter().any(|v| v.contains(needle))
        }
        FilterOp::Prefix => {
            let Some(prefix) = filter.value.as_deref() else {
                return false;
            };
            values.iter().any(|v| v.starts_with(prefix))
        }
        FilterOp::Neq => {
            let Some(expected) = filter.value.as_deref() else {
                return false;
            };
            if values.is_empty() {
                !expected.is_empty()
            } else {
                values.iter().all(|v| v != expected)
            }
        }
        FilterOp::NotContains => {
            let Some(needle) = filter.value.as_deref() else {
                return false;
            };
            values.iter().all(|v| !v.contains(needle))
        }
    }
}

fn eval_str_op(op: FilterOp, actual: Option<&str>, expected: Option<&str>) -> bool {
    match op {
        FilterOp::Exists => actual.is_some_and(|s| !s.is_empty()),
        FilterOp::Eq => matches!((actual, expected), (Some(a), Some(e)) if a == e),
        FilterOp::Neq => match (actual, expected) {
            (Some(a), Some(e)) => a != e,
            (None, Some(e)) => !e.is_empty(),
            _ => false,
        },
        FilterOp::Contains => matches!((actual, expected), (Some(a), Some(e)) if a.contains(e)),
        FilterOp::NotContains => match (actual, expected) {
            (Some(a), Some(e)) => !a.contains(e),
            (None, Some(_)) => true,
            _ => false,
        },
        FilterOp::Prefix => matches!((actual, expected), (Some(a), Some(e)) if a.starts_with(e)),
    }
}

fn resolve_row_values(
    row: &QueryRow,
    field: &str,
    profile: Option<&FieldMappingProfile>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = row.fields.get(field) {
        collect_json_strings(v, &mut out);
    }
    if out.is_empty() {
        if let Some(paths) = profile.and_then(|p| p.source_paths_for(field)) {
            for path in paths {
                if let Some(v) = row.fields.get(*path) {
                    collect_json_strings(v, &mut out);
                    if !out.is_empty() {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Null => {}
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Bool(b) => out.push(b.to_string()),
        serde_json::Value::Number(n) => out.push(n.to_string()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(_) => out.push(val.to_string()),
    }
}

/// Evaluate `rule` against a single row.
pub fn rule_matches_row(
    rule: &DetectionRule,
    row: &QueryRow,
    profile: Option<&FieldMappingProfile>,
) -> bool {
    if !rule.all_of.iter().all(|f| evaluate_filter(f, row, profile)) {
        return false;
    }
    if !rule.any_of.is_empty() && !rule.any_of.iter().any(|f| evaluate_filter(f, row, profile)) {
        return false;
    }
    if rule
        .none_of
        .iter()
        .any(|f| evaluate_filter(f, row, profile))
    {
        return false;
    }
    true
}

/// Evaluate `rule` deterministically across `rows`.
pub fn evaluate_rule(
    rule: &DetectionRule,
    rows: &[QueryRow],
    profile: Option<&FieldMappingProfile>,
) -> RuleEvalResult {
    let mut matched_indices = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        if rule_matches_row(rule, row, profile) {
            matched_indices.push(idx);
        }
    }
    let matched_count = matched_indices.len();
    RuleEvalResult {
        total_rows: rows.len(),
        matched_count,
        matched_indices,
        triggered: matched_count >= rule.threshold as usize,
    }
}

/// Replay `rule` against a positive [`Observation`] and an optional benign control [`Observation`].
///
/// Fails closed if `rule` is invalid, if observation sources do not match `rule.source`, or if
/// `control` has the same observation ID as `positive`.
pub fn replay_rule(
    rule: &DetectionRule,
    positive: &Observation,
    control: Option<&Observation>,
    profile: Option<&FieldMappingProfile>,
) -> Result<RuleReplayReport, TelemetryError> {
    rule.validate()?;
    if positive.source != rule.source {
        return Err(TelemetryError::failed(format!(
            "positive observation '{}' has source '{}', expected rule source '{}'",
            positive.id, positive.source, rule.source
        )));
    }
    if let Some(ctrl) = control {
        if ctrl.id == positive.id {
            return Err(TelemetryError::failed(
                "control observation must be distinct from the positive observation",
            ));
        }
        if ctrl.source != rule.source {
            return Err(TelemetryError::failed(format!(
                "control observation '{}' has source '{}', expected rule source '{}'",
                ctrl.id, ctrl.source, rule.source
            )));
        }
    }

    let pos_eval = evaluate_rule(rule, &positive.rows, profile);
    let ctrl_eval = control.map(|c| evaluate_rule(rule, &c.rows, profile));
    let strong_join = matches!(
        positive.join.kind,
        JoinKind::HarnessMarker | JoinKind::TargetIdentity
    );

    let (verdict, summary) = if !pos_eval.triggered {
        (
            RuleReplayVerdict::Missed,
            format!(
                "rule '{}' missed: matched {}/{} rows on positive observation '{}' (threshold {})",
                rule.id, pos_eval.matched_count, pos_eval.total_rows, positive.id, rule.threshold
            ),
        )
    } else if let Some((ctrl, ce)) = control
        .zip(ctrl_eval.as_ref())
        .filter(|(_, ce)| ce.triggered)
    {
        (
            RuleReplayVerdict::Noisy,
            format!(
                "rule '{}' is noisy: triggered on positive '{}' ({}/{}) AND false-positived on control '{}' ({}/{})",
                rule.id,
                positive.id,
                pos_eval.matched_count,
                pos_eval.total_rows,
                ctrl.id,
                ce.matched_count,
                ce.total_rows
            ),
        )
    } else if !strong_join {
        (
            RuleReplayVerdict::WeakJoin,
            format!(
                "rule '{}' matched {}/{} rows on '{}', but positive observation join is {:?} (need harness_marker or target_identity to verify)",
                rule.id, pos_eval.matched_count, pos_eval.total_rows, positive.id, positive.join.kind
            ),
        )
    } else if let Some((ctrl, ce)) = control.zip(ctrl_eval.as_ref()) {
        (
            RuleReplayVerdict::Verified,
            format!(
                "rule '{}' verified: triggered on positive '{}' ({}/{} rows, join={:?}) and stayed silent on control '{}' ({}/{} rows)",
                rule.id,
                positive.id,
                pos_eval.matched_count,
                pos_eval.total_rows,
                positive.join.kind,
                ctrl.id,
                ce.matched_count,
                ce.total_rows
            ),
        )
    } else {
        (
            RuleReplayVerdict::TruePositiveOnly,
            format!(
                "rule '{}' matched positive '{}' ({}/{} rows, join={:?}), but no control observation was tested for false positives",
                rule.id,
                positive.id,
                pos_eval.matched_count,
                pos_eval.total_rows,
                positive.join.kind
            ),
        )
    };

    Ok(RuleReplayReport {
        rule_id: rule.id.clone(),
        source: rule.source.clone(),
        field_mapping: profile.map(|p| p.name.to_string()),
        positive_observation_id: positive.id.to_string(),
        positive_join_kind: positive.join.kind,
        positive_total_rows: pos_eval.total_rows,
        positive_matched_rows: pos_eval.matched_count,
        positive_matched_indices: pos_eval.matched_indices,
        positive_triggered: pos_eval.triggered,
        control_observation_id: control.map(|c| c.id.to_string()),
        control_total_rows: ctrl_eval.as_ref().map(|c| c.total_rows),
        control_matched_rows: ctrl_eval.as_ref().map(|c| c.matched_count),
        control_triggered: ctrl_eval.as_ref().map(|c| c.triggered),
        threshold: rule.threshold,
        verdict,
        summary,
    })
}

// ---------------------------------------------------------------------------
// Detection-coverage assessment
// ---------------------------------------------------------------------------

/// Harness-computed purple-team detection coverage classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// Post-latency query completed cleanly with zero matching telemetry rows.
    TelemetryBlindspot,
    /// Telemetry observed the action, but no existing alert or verified detection rule covers it.
    TelemetryOnly,
    /// Telemetry observed the action with a strong join AND either a live alert fired or a
    /// candidate rule passed positive + control replay verification (`RuleReplayVerdict::Verified`).
    DetectionVerified,
}

impl CoverageState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TelemetryBlindspot => "telemetry_blindspot",
            Self::TelemetryOnly => "telemetry_only",
            Self::DetectionVerified => "detection_verified",
        }
    }
}

impl fmt::Display for CoverageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic coverage assessment built from harness-verified observations and replay receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageAssessment {
    pub state: CoverageState,
    pub action_receipt_id: String,
    pub positive_observation_id: String,
    pub source: String,
    pub row_count: usize,
    pub join_kind: JoinKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_row_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_verdict: Option<RuleReplayVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub detail: String,
}

/// Classify purple-team coverage strictly from persisted harness evidence (never model prose).
pub fn assess_coverage(
    action_receipt_id: &str,
    positive: &Observation,
    alert: Option<&Observation>,
    rule_verdict: Option<(String, RuleReplayVerdict)>,
) -> Result<CoverageAssessment, TelemetryError> {
    if let Some(obs_receipt) = positive.action_receipt_id.as_deref() {
        if obs_receipt != action_receipt_id {
            return Err(TelemetryError::failed(format!(
                "positive observation '{}' belongs to receipt '{}', not '{}'",
                positive.id, obs_receipt, action_receipt_id
            )));
        }
    }
    let strong_join = matches!(
        positive.join.kind,
        JoinKind::HarnessMarker | JoinKind::TargetIdentity
    );
    let verified_basis = if strong_join {
        if let Some(a) = alert.filter(|a| !a.rows.is_empty()) {
            Some(format!(
                "live alert observation '{}' ({} rows)",
                a.id,
                a.rows.len()
            ))
        } else if let Some((rid, _)) = rule_verdict
            .as_ref()
            .filter(|(_, v)| *v == RuleReplayVerdict::Verified)
        {
            Some(format!("verified detection rule '{rid}'"))
        } else {
            None
        }
    } else {
        None
    };

    let (state, detail) = if positive.rows.is_empty() {
        (
            CoverageState::TelemetryBlindspot,
            format!(
                "completed query on '{}' recorded 0 rows for action '{}' — telemetry blindspot",
                positive.source, action_receipt_id
            ),
        )
    } else if let Some(basis) = verified_basis {
        (
            CoverageState::DetectionVerified,
            format!(
                "observed {} rows on '{}' (join={:?}) with {basis}",
                positive.rows.len(),
                positive.source,
                positive.join.kind
            ),
        )
    } else {
        let gap_reason = if !strong_join {
            format!(
                "join is {:?} (need harness_marker or target_identity before verifying detection)",
                positive.join.kind
            )
        } else if let Some((ref rid, rv)) = rule_verdict {
            format!("candidate rule '{rid}' replay verdict is '{rv}' (not verified)")
        } else {
            "no alert fired and no verified detection rule covers this telemetry yet".to_string()
        };
        (
            CoverageState::TelemetryOnly,
            format!(
                "observed {} rows on '{}' (join={:?}), but {gap_reason}",
                positive.rows.len(),
                positive.source,
                positive.join.kind
            ),
        )
    };

    Ok(CoverageAssessment {
        state,
        action_receipt_id: action_receipt_id.to_string(),
        positive_observation_id: positive.id.to_string(),
        source: positive.source.clone(),
        row_count: positive.rows.len(),
        join_kind: positive.join.kind,
        alert_observation_id: alert.map(|a| a.id.to_string()),
        alert_row_count: alert.map(|a| a.rows.len()),
        rule_id: rule_verdict.as_ref().map(|(id, _)| id.clone()),
        rule_verdict: rule_verdict.map(|(_, v)| v),
        detail,
    })
}

// ---------------------------------------------------------------------------
// Portable Sigma YAML renderer (zero external YAML crate required)
// ---------------------------------------------------------------------------

/// Render a validated [`DetectionRule`] as a portable Sigma v2 YAML document.
pub fn render_sigma_yaml(rule: &DetectionRule) -> Result<ExportedRule, TelemetryError> {
    rule.validate()?;
    let mut out = String::new();
    out.push_str(&format!("title: {}\n", yaml_quote(&rule.title)));
    out.push_str(&format!("id: {}\n", yaml_quote(&rule.id)));
    out.push_str("status: experimental\n");
    if let Some(desc) = &rule.description {
        if !desc.trim().is_empty() {
            out.push_str(&format!("description: {}\n", yaml_quote(desc.trim())));
        }
    }
    out.push_str("logsource:\n");
    out.push_str(&format!("  service: {}\n", yaml_quote(&rule.source)));
    out.push_str("detection:\n");

    let mut cond_parts: Vec<String> = Vec::new();
    if !rule.all_of.is_empty() {
        out.push_str("  selection_all:\n");
        write_sigma_filter_map(&mut out, &rule.all_of, "    ");
        cond_parts.push("selection_all".to_string());
    }
    if !rule.any_of.is_empty() {
        out.push_str("  selection_any:\n");
        for f in &rule.any_of {
            let (key, val) = sigma_predicate_kv(f);
            out.push_str(&format!("    - {key}: {val}\n"));
        }
        cond_parts.push("selection_any".to_string());
    }
    if !rule.none_of.is_empty() {
        out.push_str("  filter_exclude:\n");
        for f in &rule.none_of {
            let (key, val) = sigma_predicate_kv(f);
            out.push_str(&format!("    - {key}: {val}\n"));
        }
    }

    let mut condition = cond_parts.join(" and ");
    if !rule.none_of.is_empty() {
        condition = format!("{condition} and not filter_exclude");
    }
    if rule.threshold > 1 {
        condition = format!("{condition} | count() >= {}", rule.threshold);
    }
    out.push_str(&format!("  condition: {}\n", yaml_quote(&condition)));
    out.push_str(&format!("  timeframe: {}s\n", rule.window_secs));
    out.push_str(&format!("level: {}\n", rule.severity.as_str()));

    if !rule.mitre_techniques.is_empty() {
        out.push_str("tags:\n");
        for tech in &rule.mitre_techniques {
            out.push_str(&format!(
                "  - {}\n",
                yaml_quote(&format!("attack.{}", tech.trim().to_ascii_lowercase()))
            ));
        }
    }

    Ok(ExportedRule {
        format: "sigma_yaml".to_string(),
        content: out,
    })
}

fn write_sigma_filter_map(out: &mut String, filters: &[QueryFilter], indent: &str) {
    // Group repeated Sigma keys into YAML lists so duplicate keys are never emitted.
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in filters {
        let (k, v) = sigma_predicate_kv(f);
        grouped.entry(k).or_default().push(v);
    }
    for (k, vals) in grouped {
        if vals.len() == 1 {
            out.push_str(&format!("{indent}{k}: {}\n", vals[0]));
        } else {
            out.push_str(&format!("{indent}{k}:\n"));
            for v in vals {
                out.push_str(&format!("{indent}  - {v}\n"));
            }
        }
    }
}

fn sigma_predicate_kv(f: &QueryFilter) -> (String, String) {
    let field = if f.field == "_line" {
        "keywords".to_string()
    } else {
        f.field.clone()
    };
    match f.op {
        FilterOp::Exists => (format!("{field}|exists"), "true".to_string()),
        FilterOp::Eq => (field, yaml_quote(f.value.as_deref().unwrap_or(""))),
        FilterOp::Neq => (
            format!("{field}|not"),
            yaml_quote(f.value.as_deref().unwrap_or("")),
        ),
        FilterOp::Contains => (
            format!("{field}|contains"),
            yaml_quote(f.value.as_deref().unwrap_or("")),
        ),
        FilterOp::NotContains => (
            format!("{field}|not|contains"),
            yaml_quote(f.value.as_deref().unwrap_or("")),
        ),
        FilterOp::Prefix => (
            format!("{field}|startswith"),
            yaml_quote(f.value.as_deref().unwrap_or("")),
        ),
    }
}

/// Safely double-quote a scalar string for YAML output (escapes quotes, backslashes, and controls).
pub fn yaml_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem::{JoinMeta, ObservationId, QueryWindow, TypedQuery};

    fn tetragon_row(binary: &str, args: &str, pod: &str, ns: &str) -> QueryRow {
        let mut fields = BTreeMap::new();
        fields.insert(
            "process_exec.process.binary".into(),
            serde_json::json!(binary),
        );
        fields.insert(
            "process_exec.process.arguments".into(),
            serde_json::json!(args),
        );
        fields.insert(
            "process_exec.process.pod.name".into(),
            serde_json::json!(pod),
        );
        fields.insert(
            "process_exec.process.pod.namespace".into(),
            serde_json::json!(ns),
        );
        fields.insert("node_name".into(), serde_json::json!("talos-worker-1"));
        QueryRow {
            source: "tetragon.process".into(),
            timestamp: "2026-12-11T12:00:01Z".into(),
            fields,
            raw_line: format!("{{\"binary\":\"{binary}\",\"args\":\"{args}\",\"pod\":\"{pod}\"}}"),
        }
    }

    fn make_obs(id: &str, rows: Vec<QueryRow>, join_kind: JoinKind) -> Observation {
        let window =
            QueryWindow::from_rfc3339("2026-12-11T12:00:00Z", "2026-12-11T12:05:00Z").unwrap();
        Observation {
            id: ObservationId::new(id).unwrap(),
            session_id: "sess-1".into(),
            engagement_id: None,
            call_id: "call-1".into(),
            action_receipt_id: Some("sha256:action1".into()),
            backend: "loki-lab".into(),
            source: "tetragon.process".into(),
            query: TypedQuery {
                backend: "loki-lab".into(),
                source: "tetragon.process".into(),
                filters: vec![],
                window,
                limit: 100,
            },
            rows,
            truncated: false,
            bytes_scanned: 512,
            join: JoinMeta {
                kind: join_kind,
                key: Some("bee-deadbeef01020304".into()),
                detail: None,
            },
            links: vec![],
            created_at: "2026-12-11T12:00:10Z".into(),
        }
    }

    fn sa_token_rule() -> DetectionRule {
        DetectionRule {
            id: "purple-k8s-sa-token-read".into(),
            title: "Service account token read inside workload pod".into(),
            description: Some("Detects processes reading Kubernetes SA tokens.".into()),
            source: "tetragon.process".into(),
            severity: RuleSeverity::High,
            mitre_techniques: vec!["T1552.007".into()],
            all_of: vec![
                QueryFilter {
                    field: "process.args".into(),
                    op: FilterOp::Contains,
                    value: Some("/var/run/secrets/kubernetes.io/serviceaccount/token".into()),
                },
                QueryFilter {
                    field: "k8s.namespace".into(),
                    op: FilterOp::Eq,
                    value: Some("sandbox-range".into()),
                },
            ],
            any_of: vec![
                QueryFilter {
                    field: "process.executable".into(),
                    op: FilterOp::Contains,
                    value: Some("cat".into()),
                },
                QueryFilter {
                    field: "process.executable".into(),
                    op: FilterOp::Contains,
                    value: Some("sh".into()),
                },
            ],
            none_of: vec![QueryFilter {
                field: "k8s.pod.name".into(),
                op: FilterOp::Prefix,
                value: Some("kube-proxy".into()),
            }],
            threshold: 1,
            window_secs: 300,
        }
    }

    #[test]
    fn tetragon_profile_translates_filters_and_normalizes_rows_non_destructively() {
        let profile = builtin_field_mapping("tetragon-v1").expect("tetragon-v1 exists");
        let translated = profile.translate_filters(&[
            QueryFilter {
                field: "process.executable".into(),
                op: FilterOp::Eq,
                value: Some("/bin/cat".into()),
            },
            QueryFilter {
                field: "_line".into(),
                op: FilterOp::Contains,
                value: Some("bee-123".into()),
            },
            QueryFilter {
                field: "custom.raw.field".into(),
                op: FilterOp::Exists,
                value: None,
            },
        ]);
        assert_eq!(translated[0].field, "process_exec.process.binary");
        assert_eq!(translated[1].field, "_line");
        assert_eq!(translated[2].field, "custom.raw.field");

        let mut row = tetragon_row("/bin/cat", "/etc/hosts", "bee-pt-1", "sandbox-range");
        profile.normalize_row(&mut row);
        assert_eq!(row.fields.get("process.executable").unwrap(), "/bin/cat");
        assert_eq!(row.fields.get("k8s.pod.name").unwrap(), "bee-pt-1");
        assert_eq!(row.fields.get("host.name").unwrap(), "talos-worker-1");
        // Raw field preserved alongside canonical field.
        assert_eq!(
            row.fields.get("process_exec.process.binary").unwrap(),
            "/bin/cat"
        );
    }

    #[test]
    fn replay_rule_distinguishes_verified_true_positive_only_noisy_weak_join_and_missed() {
        let profile = builtin_field_mapping("tetragon-v1");
        let rule = sa_token_rule();

        let pos = make_obs(
            "O-pos-1",
            vec![tetragon_row(
                "/bin/cat",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "bee-pt-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let benign_ctrl = make_obs(
            "O-ctrl-1",
            vec![tetragon_row(
                "/bin/echo",
                "hello world",
                "bee-ctrl-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let noisy_ctrl = make_obs(
            "O-ctrl-noisy",
            vec![tetragon_row(
                "/bin/cat",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "benign-app",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );

        // Verified: TP + silent control + strong join.
        let r = replay_rule(&rule, &pos, Some(&benign_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::Verified);
        assert_eq!(r.positive_matched_rows, 1);
        assert_eq!(r.control_matched_rows, Some(0));

        // TruePositiveOnly: no control supplied.
        let r = replay_rule(&rule, &pos, None, profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::TruePositiveOnly);

        // Noisy: fires on control.
        let r = replay_rule(&rule, &pos, Some(&noisy_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::Noisy);

        // WeakJoin: TimeWindow cannot reach Verified.
        let weak_pos = make_obs("O-weak-1", pos.rows.clone(), JoinKind::TimeWindow);
        let r = replay_rule(&rule, &weak_pos, Some(&benign_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::WeakJoin);

        // Missed: rule does not match.
        let missed_pos = make_obs(
            "O-miss-1",
            benign_ctrl.rows.clone(),
            JoinKind::HarnessMarker,
        );
        let r = replay_rule(&rule, &missed_pos, Some(&benign_ctrl), profile).unwrap();
        assert_eq!(r.verdict, RuleReplayVerdict::Missed);

        // Same observation as control must be refused.
        assert!(replay_rule(&rule, &pos, Some(&pos), profile).is_err());
    }

    #[test]
    fn coverage_assessment_classifies_blindspot_telemetry_only_and_verified() {
        let empty = make_obs("O-empty", vec![], JoinKind::TimeWindow);
        let c = assess_coverage("sha256:action1", &empty, None, None).unwrap();
        assert_eq!(c.state, CoverageState::TelemetryBlindspot);

        let pos = make_obs(
            "O-pos",
            vec![tetragon_row(
                "/bin/cat",
                "token",
                "bee-pt-1",
                "sandbox-range",
            )],
            JoinKind::HarnessMarker,
        );
        let c = assess_coverage("sha256:action1", &pos, None, None).unwrap();
        assert_eq!(c.state, CoverageState::TelemetryOnly);

        let c = assess_coverage(
            "sha256:action1",
            &pos,
            None,
            Some((
                "purple-k8s-sa-token-read".into(),
                RuleReplayVerdict::Verified,
            )),
        )
        .unwrap();
        assert_eq!(c.state, CoverageState::DetectionVerified);
    }

    #[test]
    fn render_sigma_yaml_emits_valid_structure_and_escapes_scalars() {
        let rule = sa_token_rule();
        let exported = render_sigma_yaml(&rule).unwrap();
        assert_eq!(exported.format, "sigma_yaml");
        assert!(exported
            .content
            .contains("title: \"Service account token read inside workload pod\""));
        assert!(exported.content.contains("service: \"tetragon.process\""));
        assert!(exported.content.contains(
            "process.args|contains: \"/var/run/secrets/kubernetes.io/serviceaccount/token\""
        ));
        assert!(exported
            .content
            .contains("condition: \"selection_all and selection_any and not filter_exclude\""));
        assert!(exported.content.contains("level: high"));
        assert!(exported.content.contains("- \"attack.t1552.007\""));
    }

    #[test]
    fn rule_validation_rejects_empty_predicates_bad_mitre_and_zero_threshold() {
        let mut r = sa_token_rule();
        r.all_of.clear();
        r.any_of.clear();
        assert!(r.validate().is_err());

        let mut r = sa_token_rule();
        r.mitre_techniques = vec!["NOT-MITRE".into()];
        assert!(r.validate().is_err());

        let mut r = sa_token_rule();
        r.threshold = 0;
        assert!(r.validate().is_err());
    }
}
