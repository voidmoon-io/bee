//! Loki HTTP query API telemetry backend adapter (MOON-360).
//!
//! Translates typed queries into LogQL against `/loki/api/v1/query_range`:
//! - The adapter supplies the operator-configured stream selector per source; the model never
//!   writes a selector.
//! - High-cardinality values and harness markers go strictly into log-line / JSON pipeline filters,
//!   never into stream labels.
//! - `[policy.siem]` `max_window` and `max_rows` are enforced directly in the outbound HTTP
//!   request parameters (not via post-hoc trimming).
//! - Loki errors map strictly to [`TelemetryError::CouldNotRun`] (unreachable, timeout, 401/403,
//!   5xx) vs [`TelemetryError::Failed`] (400 / LogQL parse error).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::siem_config::{LogParserKind, SiemBackendConfig, SiemSourceConfig};

use super::control::ResolvedAuth;
use super::{
    BackendCapabilities, ExportedRule, FilterOp, LogSource, NativeQuery, QueryFilter, QueryPage,
    QueryRow, QueryWindow, RuleExportRequest, TelemetryBackend, TelemetryError,
};

/// Maximum error body snippet included in a `Failed` diagnostic (bytes).
const MAX_ERROR_SNIPPET: usize = 512;

/// Policy-derived query caps applied directly to outbound Loki HTTP requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LokiRequestLimits {
    pub max_window_secs: u64,
    pub max_rows: u32,
}

/// [`TelemetryBackend`] implementation for Grafana Loki's HTTP query API.
pub struct LokiBackend {
    name: String,
    endpoint: String,
    tenant_id: Option<String>,
    sources: BTreeMap<String, SiemSourceConfig>,
    auth: ResolvedAuth,
    limits: Option<LokiRequestLimits>,
    client: reqwest::Client,
}

impl LokiBackend {
    /// Construct a Loki backend from validated operator configuration and resolved credentials.
    pub fn new(
        name: impl Into<String>,
        config: SiemBackendConfig,
        auth: ResolvedAuth,
        limits: Option<LokiRequestLimits>,
    ) -> Result<Self, String> {
        let name = name.into();
        config.validate(&name)?;
        // Never follow redirects: prevents credential forwarding or egress drift outside the
        // configured backend host.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build Loki HTTP client: {e}"))?;
        let endpoint = config.endpoint.trim().trim_end_matches('/').to_string();
        Ok(Self {
            name,
            endpoint,
            tenant_id: config.tenant_id,
            sources: config.sources,
            auth,
            limits,
            client,
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = match &self.auth {
            ResolvedAuth::None => req,
            ResolvedAuth::Bearer { token } => req.bearer_auth(token),
            ResolvedAuth::Basic { user, password } => req.basic_auth(user, Some(password)),
            ResolvedAuth::Header { name, value } => req.header(name, value),
        };
        match &self.tenant_id {
            Some(tid) => req.header("X-Scope-OrgID", tid),
            None => req,
        }
    }
}

#[async_trait::async_trait]
impl TelemetryBackend for LokiBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            query: true,
            structured_filters: true,
            export_rule: false,
        }
    }

    async fn sources(&self) -> Result<Vec<LogSource>, TelemetryError> {
        Ok(self
            .sources
            .iter()
            .map(|(src_name, src)| LogSource {
                name: src_name.clone(),
                backend: self.name.clone(),
                schema_fields: src.schema_fields.clone(),
                field_mapping_ref: src.field_mapping.clone(),
                latency_secs: src.latency_secs,
            })
            .collect())
    }

    async fn query(
        &self,
        native: &NativeQuery,
        window: &QueryWindow,
        limit: u32,
    ) -> Result<QueryPage, TelemetryError> {
        let src = self.sources.get(&native.source).ok_or_else(|| {
            TelemetryError::failed(format!(
                "unknown log source '{}' on backend '{}'",
                native.source, self.name
            ))
        })?;

        let (start_dt, end_dt) = window.parse_bounds()?;
        let duration_secs = window.duration_secs()?;
        if limit == 0 {
            return Err(TelemetryError::policy_refused(
                "max_rows",
                "query limit must be at least 1",
            ));
        }
        if let Some(lim) = self.limits {
            if duration_secs > lim.max_window_secs {
                return Err(TelemetryError::policy_refused(
                    "max_window",
                    format!(
                        "query window {duration_secs}s exceeds backend ceiling {}s",
                        lim.max_window_secs
                    ),
                ));
            }
            if limit > lim.max_rows {
                return Err(TelemetryError::policy_refused(
                    "max_rows",
                    format!(
                        "query limit {limit} exceeds backend row cap {}",
                        lim.max_rows
                    ),
                ));
            }
        }

        let logql = build_logql(src, &native.filters)?;
        let start_ns = start_dt.unix_timestamp_nanos().to_string();
        let end_ns = end_dt.unix_timestamp_nanos().to_string();
        let limit_str = limit.to_string();
        let url = format!(
            "{}/loki/api/v1/query_range?query={}&start={}&end={}&limit={}&direction=backward",
            self.endpoint,
            percent_encode(&logql),
            start_ns,
            end_ns,
            limit_str
        );

        let req = self.apply_auth(self.client.get(&url));

        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("Loki request timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("Loki request failed: {e}"))
            }
        })?;

        let status = resp.status();
        let body_bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("reading Loki response timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("reading Loki response failed: {e}"))
            }
        })?;

        if !status.is_success() {
            return Err(map_http_status(status.as_u16(), &body_bytes));
        }

        parse_loki_query_range(&native.source, src.parser, limit, &body_bytes)
    }

    async fn latency(&self, source: &str) -> Result<Duration, TelemetryError> {
        let src = self.sources.get(source).ok_or_else(|| {
            TelemetryError::failed(format!(
                "unknown log source '{source}' on backend '{}'",
                self.name
            ))
        })?;
        Ok(Duration::from_secs(src.latency_secs))
    }

    async fn export(&self, _rule: &RuleExportRequest) -> Result<ExportedRule, TelemetryError> {
        self.capabilities().require("export_rule")?;
        unreachable!("export_rule is false in M1")
    }
}

/// Build a safe LogQL query starting from the operator's fixed stream selector.
///
/// The model never writes a stream selector; line filters and structured JSON field filters are
/// appended strictly after the selector with full string/regex escaping.
pub fn build_logql(
    src: &SiemSourceConfig,
    filters: &[QueryFilter],
) -> Result<String, TelemetryError> {
    let mut out = src.selector.trim().to_string();
    let mut line_filters = Vec::new();
    let mut field_filters = Vec::new();
    for f in filters {
        if f.field == "_line" {
            line_filters.push(f);
        } else {
            field_filters.push(f);
        }
    }

    for f in line_filters {
        match f.op {
            FilterOp::Exists => {
                // Every non-empty log line satisfies `_line exists`.
                out.push_str(r#" != """#);
            }
            FilterOp::Contains => {
                let val = require_filter_value(f)?;
                out.push_str(" |= \"");
                out.push_str(&escape_logql_string(val));
                out.push('"');
            }
            FilterOp::NotContains => {
                let val = require_filter_value(f)?;
                out.push_str(" != \"");
                out.push_str(&escape_logql_string(val));
                out.push('"');
            }
            FilterOp::Eq => {
                let val = require_filter_value(f)?;
                let pat = format!("^{}$", escape_re2(val));
                out.push_str(" |~ \"");
                out.push_str(&escape_logql_string(&pat));
                out.push('"');
            }
            FilterOp::Neq => {
                let val = require_filter_value(f)?;
                let pat = format!("^{}$", escape_re2(val));
                out.push_str(" !~ \"");
                out.push_str(&escape_logql_string(&pat));
                out.push('"');
            }
            FilterOp::Prefix => {
                let val = require_filter_value(f)?;
                let pat = format!("^{}", escape_re2(val));
                out.push_str(" |~ \"");
                out.push_str(&escape_logql_string(&pat));
                out.push('"');
            }
        }
    }

    if !field_filters.is_empty() {
        if src.parser != LogParserKind::Json {
            return Err(TelemetryError::failed(
                "structured field filters require source parser = \"json\"",
            ));
        }
        out.push_str(" | json");
        for f in field_filters {
            let ident = sanitize_logql_field(&f.field)?;
            match f.op {
                FilterOp::Exists => {
                    out.push_str(&format!(r#" | {ident}!="""#));
                }
                FilterOp::Eq => {
                    let val = require_filter_value(f)?;
                    out.push_str(&format!(" | {ident}=\"{}\"", escape_logql_string(val)));
                }
                FilterOp::Neq => {
                    let val = require_filter_value(f)?;
                    out.push_str(&format!(" | {ident}!=\"{}\"", escape_logql_string(val)));
                }
                FilterOp::Contains => {
                    let val = require_filter_value(f)?;
                    let pat = format!(".*{}.*", escape_re2(val));
                    out.push_str(&format!(" | {ident}=~\"{}\"", escape_logql_string(&pat)));
                }
                FilterOp::NotContains => {
                    let val = require_filter_value(f)?;
                    let pat = format!(".*{}.*", escape_re2(val));
                    out.push_str(&format!(" | {ident}!~\"{}\"", escape_logql_string(&pat)));
                }
                FilterOp::Prefix => {
                    let val = require_filter_value(f)?;
                    let pat = format!("{}.*", escape_re2(val));
                    out.push_str(&format!(" | {ident}=~\"{}\"", escape_logql_string(&pat)));
                }
            }
        }
    }

    Ok(out)
}

fn require_filter_value(f: &QueryFilter) -> Result<&str, TelemetryError> {
    f.value.as_deref().ok_or_else(|| {
        TelemetryError::failed(format!(
            "filter on '{}' with operator {:?} requires a value",
            f.field, f.op
        ))
    })
}

/// Convert a dotted field path like `process.binary` into Loki's flattened `| json` label
/// identifier `process_binary`, rejecting any character that could inject LogQL syntax.
fn sanitize_logql_field(field: &str) -> Result<String, TelemetryError> {
    if field.is_empty()
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        || field.as_bytes()[0].is_ascii_digit()
        || field.starts_with('.')
        || field.ends_with('.')
        || field.contains("..")
    {
        return Err(TelemetryError::failed(format!(
            "invalid structured filter field name '{field}'"
        )));
    }
    Ok(field.replace('.', "_"))
}

fn escape_logql_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn escape_re2(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// RFC-3986 percent-encoding for URL query parameter values (keeps `reqwest` feature-minimal).
fn percent_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len() * 3 / 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn map_http_status(status: u16, body: &[u8]) -> TelemetryError {
    let snippet = error_snippet(body);
    match status {
        401 | 403 => TelemetryError::unauthorized(format!("HTTP {status}")),
        408 | 504 => TelemetryError::timed_out(format!("HTTP {status}")),
        429 | 500..=599 => TelemetryError::unreachable(format!("HTTP {status}: {snippet}")),
        _ => TelemetryError::failed(format!("Loki rejected query (HTTP {status}): {snippet}")),
    }
}

fn error_snippet(body: &[u8]) -> String {
    let s = String::from_utf8_lossy(body);
    let trimmed = s.trim();
    if trimmed.len() <= MAX_ERROR_SNIPPET {
        trimmed.to_string()
    } else {
        let mut end = MAX_ERROR_SNIPPET;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

#[derive(Deserialize)]
struct LokiResponse {
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    data: Option<LokiData>,
}

#[derive(Deserialize)]
struct LokiData {
    #[serde(rename = "resultType")]
    result_type: String,
    #[serde(default)]
    result: Vec<LokiStream>,
    #[serde(default)]
    stats: Option<LokiStats>,
}

#[derive(Deserialize)]
struct LokiStream {
    #[serde(default)]
    stream: BTreeMap<String, String>,
    #[serde(default)]
    values: Vec<[String; 2]>,
}

#[derive(Deserialize)]
struct LokiStats {
    #[serde(default)]
    summary: Option<LokiSummaryStats>,
}

#[derive(Deserialize)]
struct LokiSummaryStats {
    #[serde(rename = "totalBytesProcessed", default)]
    total_bytes_processed: Option<u64>,
}

/// Parse a Loki `/loki/api/v1/query_range` JSON response into a [`QueryPage`].
pub fn parse_loki_query_range(
    source: &str,
    parser: LogParserKind,
    limit: u32,
    body: &[u8],
) -> Result<QueryPage, TelemetryError> {
    let parsed: LokiResponse = serde_json::from_slice(body)
        .map_err(|e| TelemetryError::failed(format!("invalid Loki JSON response: {e}")))?;
    if parsed.status != "success" {
        let detail = parsed
            .error
            .unwrap_or_else(|| format!("status '{}'", parsed.status));
        return Err(TelemetryError::failed(format!(
            "Loki query failed: {detail}"
        )));
    }
    let data = parsed
        .data
        .ok_or_else(|| TelemetryError::failed("Loki response missing data field"))?;
    if data.result_type != "streams" {
        return Err(TelemetryError::failed(format!(
            "expected Loki resultType 'streams', got '{}'",
            data.result_type
        )));
    }

    let mut rows = Vec::new();
    for stream in data.result {
        for [ts_ns_str, raw_line] in stream.values {
            let timestamp = format_loki_timestamp(&ts_ns_str);
            let mut fields = BTreeMap::new();
            if parser == LogParserKind::Json {
                if let Ok(serde_json::Value::Object(obj)) =
                    serde_json::from_str::<serde_json::Value>(&raw_line)
                {
                    flatten_json_object("", &obj, &mut fields);
                }
            }
            for (k, v) in &stream.stream {
                fields
                    .entry(format!("_stream.{k}"))
                    .or_insert_with(|| serde_json::Value::String(v.clone()));
            }
            rows.push(QueryRow {
                source: source.to_string(),
                timestamp,
                fields,
                raw_line,
            });
        }
    }

    let bytes_scanned = data
        .stats
        .and_then(|s| s.summary)
        .and_then(|s| s.total_bytes_processed)
        .unwrap_or(body.len() as u64);
    let truncated = rows.len() >= limit as usize;

    Ok(QueryPage {
        rows,
        truncated,
        bytes_scanned,
    })
}

fn format_loki_timestamp(ts_ns_str: &str) -> String {
    ts_ns_str
        .parse::<i128>()
        .ok()
        .and_then(|ns| OffsetDateTime::from_unix_timestamp_nanos(ns).ok())
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| ts_ns_str.to_string())
}

fn flatten_json_object(
    prefix: &str,
    obj: &serde_json::Map<String, serde_json::Value>,
    out: &mut BTreeMap<String, serde_json::Value>,
) {
    for (k, v) in obj {
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            serde_json::Value::Object(nested) => {
                flatten_json_object(&key, nested, out);
            }
            other => {
                out.insert(key, other.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tetragon_source() -> SiemSourceConfig {
        SiemSourceConfig {
            selector: r#"{app="tetragon"}"#.into(),
            parser: LogParserKind::Json,
            field_mapping: Some("tetragon-process-v1".into()),
            latency_secs: 15,
            schema_fields: vec!["process.binary".into(), "k8s.pod_name".into()],
        }
    }

    #[test]
    fn build_logql_keeps_selector_fixed_and_escapes_filters() {
        let src = tetragon_source();
        let filters = vec![
            QueryFilter {
                field: "_line".into(),
                op: FilterOp::Contains,
                value: Some(r#"bee-marker-"quoted"\n"#.into()),
            },
            QueryFilter {
                field: "process.binary".into(),
                op: FilterOp::Eq,
                value: Some("/bin/cat".into()),
            },
            QueryFilter {
                field: "k8s.pod_name".into(),
                op: FilterOp::Prefix,
                value: Some("bee-pt-".into()),
            },
        ];
        let q = build_logql(&src, &filters).unwrap();
        assert!(q.starts_with(r#"{app="tetragon"}"#));
        assert!(q.contains(r#"|= "bee-marker-\"quoted\"\\n""#));
        assert!(q.contains(r#"| json | process_binary="/bin/cat" | k8s_pod_name=~"bee-pt-.*""#));

        // Attempted LogQL injection in field name is rejected.
        let bad = vec![QueryFilter {
            field: r#"x="y" | drop"#.into(),
            op: FilterOp::Eq,
            value: Some("a".into()),
        }];
        assert!(build_logql(&src, &bad).unwrap_err().is_failed());
    }

    #[test]
    fn parse_loki_query_range_flattens_tetragon_json_and_tracks_bytes() {
        let fixture = r#"{
            "status": "success",
            "data": {
                "resultType": "streams",
                "result": [
                    {
                        "stream": { "app": "tetragon", "node": "lab-1" },
                        "values": [
                            [
                                "1765281900000000000",
                                "{\"process\":{\"binary\":\"/bin/cat\",\"arguments\":\"/var/run/secrets/kubernetes.io/serviceaccount/token\"},\"k8s\":{\"pod_name\":\"bee-pt-abc123\",\"namespace\":\"purple-lab\"}}"
                            ]
                        ]
                    }
                ],
                "stats": {
                    "summary": { "totalBytesProcessed": 8192 }
                }
            }
        }"#;
        let page = parse_loki_query_range(
            "tetragon.process",
            LogParserKind::Json,
            50,
            fixture.as_bytes(),
        )
        .unwrap();
        assert_eq!(page.rows.len(), 1);
        assert!(!page.truncated);
        assert_eq!(page.bytes_scanned, 8192);
        let row = &page.rows[0];
        assert_eq!(row.source, "tetragon.process");
        assert_eq!(row.timestamp, "2025-12-09T12:05:00Z");
        assert_eq!(
            row.fields.get("process.binary"),
            Some(&serde_json::json!("/bin/cat"))
        );
        assert_eq!(
            row.fields.get("k8s.pod_name"),
            Some(&serde_json::json!("bee-pt-abc123"))
        );
        assert_eq!(
            row.fields.get("_stream.app"),
            Some(&serde_json::json!("tetragon"))
        );
    }

    #[test]
    fn map_http_status_separates_could_not_run_from_failed() {
        assert!(map_http_status(401, b"unauthorized").is_could_not_run());
        assert!(map_http_status(403, b"forbidden").is_could_not_run());
        assert!(map_http_status(503, b"unavailable").is_could_not_run());
        assert!(map_http_status(504, b"gateway timeout").is_could_not_run());
        assert!(map_http_status(400, b"parse error at line 1").is_failed());
    }
}
