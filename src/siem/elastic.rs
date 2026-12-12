//! Elasticsearch / OpenSearch HTTP `_search` telemetry backend adapter (Purple M3/M4).
//!
//! Translates typed queries into Elasticsearch/OpenSearch Query DSL against
//! `POST <endpoint>/<index>/_search`:
//! - The adapter supplies the operator-configured index selector per source; the model never
//!   writes an index name or raw query DSL.
//! - `[policy.siem]` `max_window` and `max_rows` are enforced directly in the outbound request.
//! - HTTP / network errors map strictly to [`TelemetryError::CouldNotRun`] (unreachable, timeout,
//!   401/403, 429, 5xx) vs [`TelemetryError::Failed`] (400 / malformed response).
//! - Hits are flattened and normalized non-destructively via built-in or custom field-mapping
//!   profiles.
//! - `export()` emits Elastic Alerting / Watcher JSON rules, and `list_alerts()` queries an
//!   operator-configured `alert_index` when present.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::siem_config::{SiemBackendConfig, SiemSourceConfig};

use super::control::ResolvedAuth;
use super::loki::{flatten_json_object, map_http_status, LokiRequestLimits};
use super::regex_dialect::rust_regex_to_lucene;
use super::{
    parse_cidr, parse_finite_f64, parse_in_values, AlertRecord, BackendCapabilities, DetectionRule,
    ExportedRule, FieldMappingSpec, FilterOp, LogSource, NativeQuery, QueryFilter, QueryPage,
    QueryRow, QueryWindow, RuleExportRequest, RuleExpr, TelemetryBackend, TelemetryError,
};

/// Canonical name of the event-time field. A field-mapping profile may map it to the source's
/// own time field (the CloudTrail profile maps it to `eventTime`).
const TIMESTAMP_FIELD: &str = "@timestamp";

/// Maximum group buckets a Watcher export inspects per run. The composite aggregation returns
/// only 10 buckets unless `size` is set, and a watch cannot page through more.
const WATCHER_MAX_GROUP_BUCKETS: u32 = 10_000;

/// Source fields that hold the event time for `profile` (always at least one).
fn elastic_time_fields(profile: Option<&FieldMappingSpec>) -> Vec<String> {
    profile
        .map(|p| p.resolve_to_source_fields(TIMESTAMP_FIELD))
        .filter(|paths| !paths.is_empty())
        .unwrap_or_else(|| vec![TIMESTAMP_FIELD.to_string()])
}

/// Range clause on the event time, across every mapped time field.
fn elastic_time_range_clause(
    profile: Option<&FieldMappingSpec>,
    gte: &str,
    lte: &str,
) -> Result<Value, TelemetryError> {
    let fields = elastic_time_fields(profile);
    let mut ranges = Vec::with_capacity(fields.len());
    for field in &fields {
        validate_elastic_field(field)?;
        ranges.push(json!({ "range": { field: { "gte": gte, "lte": lte } } }));
    }
    Ok(if ranges.len() == 1 {
        ranges.remove(0)
    } else {
        json!({ "bool": { "should": ranges, "minimum_should_match": 1 } })
    })
}

/// Newest-first sort on the event time, across every mapped time field.
fn elastic_time_sort(profile: Option<&FieldMappingSpec>) -> Value {
    Value::Array(
        elastic_time_fields(profile)
            .iter()
            .map(|field| json!({ field: { "order": "desc", "unmapped_type": "date" } }))
            .collect(),
    )
}

/// Render a [`RuleExpr`] as a nested Elasticsearch `bool` query.
fn build_elastic_condition_clause(
    expr: &RuleExpr,
    profile: Option<&FieldMappingSpec>,
) -> Result<Value, TelemetryError> {
    Ok(match expr {
        RuleExpr::Pred(f) => build_elastic_filter_clause(f, profile)?,
        RuleExpr::Not(inner) => {
            json!({ "bool": { "must_not": [build_elastic_condition_clause(inner, profile)?] } })
        }
        RuleExpr::All(items) | RuleExpr::Any(items) => {
            if items.is_empty() {
                return Err(TelemetryError::failed(
                    "Elastic rule export cannot express an empty `all` / `any` group",
                ));
            }
            let mut clauses = Vec::with_capacity(items.len());
            for item in items {
                clauses.push(build_elastic_condition_clause(item, profile)?);
            }
            if matches!(expr, RuleExpr::All(_)) {
                json!({ "bool": { "filter": clauses } })
            } else {
                json!({ "bool": { "should": clauses, "minimum_should_match": 1 } })
            }
        }
    })
}

/// [`TelemetryBackend`] implementation for Elasticsearch and OpenSearch HTTP `_search` APIs.
pub struct ElasticBackend {
    name: String,
    endpoint: String,
    alert_index: Option<String>,
    sources: BTreeMap<String, SiemSourceConfig>,
    field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    auth: ResolvedAuth,
    limits: Option<LokiRequestLimits>,
    client: reqwest::Client,
}

impl ElasticBackend {
    /// Construct an Elastic/OpenSearch backend from validated operator configuration and resolved
    /// credentials.
    pub fn new(
        name: impl Into<String>,
        config: SiemBackendConfig,
        auth: ResolvedAuth,
        limits: Option<LokiRequestLimits>,
        field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    ) -> Result<Self, String> {
        let name = name.into();
        config.validate(&name)?;
        // Never follow redirects: prevents credential forwarding or egress drift outside the
        // configured backend host.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build Elastic HTTP client: {e}"))?;
        let endpoint = config.endpoint.trim().trim_end_matches('/').to_string();
        Ok(Self {
            name,
            endpoint,
            alert_index: config.alert_index.map(|s| s.trim().to_string()),
            sources: config.sources,
            field_mappings,
            auth,
            limits,
            client,
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.auth {
            ResolvedAuth::None => req,
            ResolvedAuth::Bearer { token } => req.bearer_auth(token),
            ResolvedAuth::Basic { user, password } => req.basic_auth(user, Some(password)),
            ResolvedAuth::Header { name, value } => req.header(name, value),
        }
    }

    fn resolve_profile(&self, src: &SiemSourceConfig) -> Option<FieldMappingSpec> {
        src.field_mapping
            .as_deref()
            .and_then(|name| FieldMappingSpec::resolve(name, &self.field_mappings))
    }
}

#[async_trait::async_trait]
impl TelemetryBackend for ElasticBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            query: true,
            structured_filters: true,
            export_rule: true,
            alert_query: self.alert_index.is_some(),
            rule_list: false,
        }
    }

    async fn sources(&self) -> Result<Vec<LogSource>, TelemetryError> {
        Ok(self
            .sources
            .iter()
            .map(|(src_name, src)| {
                let mut schema_fields = src.schema_fields.clone();
                if let Some(profile) = self.resolve_profile(src) {
                    for canonical in profile.canonical_fields() {
                        if !schema_fields.iter().any(|f| f == canonical) {
                            schema_fields.push(canonical.to_string());
                        }
                    }
                }
                LogSource {
                    name: src_name.clone(),
                    backend: self.name.clone(),
                    schema_fields,
                    field_mapping_ref: src.field_mapping.clone(),
                    latency_secs: src.latency_secs,
                }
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

        let profile = self.resolve_profile(src);
        let dsl = build_elastic_query_dsl(&native.filters, window, limit, profile.as_ref())?;
        let index = src.selector.trim();
        let url = format!("{}/{index}/_search", self.endpoint);

        let req = self.apply_auth(self.client.post(&url).json(&dsl));
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("Elastic request timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("Elastic request failed: {e}"))
            }
        })?;

        let status = resp.status();
        let body_bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("reading Elastic response timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("reading Elastic response failed: {e}"))
            }
        })?;

        if !status.is_success() {
            return Err(map_http_status("Elastic", status.as_u16(), &body_bytes));
        }

        let mut page = parse_elastic_search_response(&native.source, limit, &body_bytes)?;
        if let Some(p) = &profile {
            for row in &mut page.rows {
                p.normalize_row(row);
            }
        }
        Ok(page)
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

    async fn export(&self, req: &RuleExportRequest) -> Result<ExportedRule, TelemetryError> {
        self.capabilities().require("export_rule")?;
        let rule = DetectionRule::from_export_request(req)?;
        let src = self.sources.get(&rule.source).ok_or_else(|| {
            TelemetryError::failed(format!(
                "unknown log source '{}' on backend '{}'",
                rule.source, self.name
            ))
        })?;
        let profile = self.resolve_profile(src);
        render_elastic_watcher_json(src, &rule, profile.as_ref())
    }

    async fn list_alerts(
        &self,
        window: Option<&QueryWindow>,
        limit: u32,
    ) -> Result<Vec<AlertRecord>, TelemetryError> {
        self.capabilities().require("alert_query")?;
        let Some(index) = self.alert_index.as_deref() else {
            return Err(TelemetryError::CouldNotRun {
                reason: super::CouldNotRunKind::CapabilityUnsupported {
                    feature: "alert_query".into(),
                },
            });
        };
        if limit == 0 {
            return Err(TelemetryError::policy_refused(
                "max_rows",
                "alert query limit must be at least 1",
            ));
        }
        let effective_limit = match self.limits {
            Some(lim) => {
                if let Some(w) = window {
                    let dur = w.duration_secs()?;
                    if dur > lim.max_window_secs {
                        return Err(TelemetryError::policy_refused(
                            "max_window",
                            format!(
                                "alert window {dur}s exceeds backend ceiling {}s",
                                lim.max_window_secs
                            ),
                        ));
                    }
                }
                if limit > lim.max_rows {
                    return Err(TelemetryError::policy_refused(
                        "max_rows",
                        format!(
                            "alert query limit {limit} exceeds backend row cap {}",
                            lim.max_rows
                        ),
                    ));
                }
                limit
            }
            None => limit,
        };

        let mut filters = Vec::new();
        if let Some(w) = window {
            let _ = w.parse_bounds()?;
            filters.push(json!({
                "range": {
                    "@timestamp": {
                        "gte": w.start,
                        "lte": w.end
                    }
                }
            }));
        }
        let query = if filters.is_empty() {
            json!({ "match_all": {} })
        } else {
            json!({ "bool": { "filter": filters } })
        };
        let body = json!({
            "size": effective_limit,
            "sort": [{ "@timestamp": { "order": "desc", "unmapped_type": "date" } }],
            "query": query
        });

        let url = format!("{}/{index}/_search", self.endpoint);
        let req = self.apply_auth(self.client.post(&url).json(&body));
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("Elastic alert query timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("Elastic alert query failed: {e}"))
            }
        })?;
        let status = resp.status();
        let body_bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("reading Elastic alert response timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("reading Elastic alert response failed: {e}"))
            }
        })?;
        if !status.is_success() {
            return Err(map_http_status("Elastic", status.as_u16(), &body_bytes));
        }

        parse_elastic_alerts_response(&body_bytes)
    }
}

/// Build a typed Elasticsearch/OpenSearch `_search` JSON body from typed [`QueryFilter`]s,
/// a [`QueryWindow`], row `limit`, and optional [`FieldMappingSpec`].
pub fn build_elastic_query_dsl(
    filters: &[QueryFilter],
    window: &QueryWindow,
    limit: u32,
    profile: Option<&FieldMappingSpec>,
) -> Result<Value, TelemetryError> {
    let _ = window.parse_bounds()?;
    let mut filter_clauses = Vec::with_capacity(filters.len() + 1);
    filter_clauses.push(elastic_time_range_clause(
        profile,
        &window.start,
        &window.end,
    )?);
    for f in filters {
        filter_clauses.push(build_elastic_filter_clause(f, profile)?);
    }
    Ok(json!({
        "size": limit,
        "track_total_hits": true,
        "sort": elastic_time_sort(profile),
        "query": {
            "bool": {
                "filter": filter_clauses
            }
        }
    }))
}

/// Render a validated [`DetectionRule`] as an Elastic Alerting / Watcher JSON document.
pub fn render_elastic_watcher_json(
    src: &SiemSourceConfig,
    rule: &DetectionRule,
    profile: Option<&FieldMappingSpec>,
) -> Result<ExportedRule, TelemetryError> {
    rule.validate()?;

    let mut must_clauses = Vec::with_capacity(rule.all_of.len() + 1);
    must_clauses.push(elastic_time_range_clause(
        profile,
        &format!("now-{}s", rule.window_secs),
        "now",
    )?);
    for f in &rule.all_of {
        must_clauses.push(build_elastic_filter_clause(f, profile)?);
    }
    if let Some(cond) = &rule.condition {
        must_clauses.push(build_elastic_condition_clause(cond, profile)?);
    }

    let mut bool_obj = serde_json::Map::new();
    bool_obj.insert("filter".to_string(), Value::Array(must_clauses));

    if !rule.any_of.is_empty() {
        let mut should_clauses = Vec::with_capacity(rule.any_of.len());
        for f in &rule.any_of {
            should_clauses.push(build_elastic_filter_clause(f, profile)?);
        }
        bool_obj.insert("should".to_string(), Value::Array(should_clauses));
        bool_obj.insert("minimum_should_match".to_string(), json!(1));
    }

    if !rule.none_of.is_empty() {
        let mut must_not_clauses = Vec::with_capacity(rule.none_of.len());
        for f in &rule.none_of {
            must_not_clauses.push(build_elastic_filter_clause(f, profile)?);
        }
        bool_obj.insert("must_not".to_string(), Value::Array(must_not_clauses));
    }

    let mut search_body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {
            "bool": Value::Object(bool_obj)
        }
    });

    let condition = if rule.group_by.is_empty() {
        // Watcher's search input loads `hits.total` into the payload as a plain number, not as
        // the `{ "value": .., "relation": .. }` object of the REST search response.
        json!({
            "compare": {
                "ctx.payload.hits.total": {
                    "gte": rule.threshold
                }
            }
        })
    } else {
        let sources: Vec<Value> = rule
            .group_by
            .iter()
            .map(|field| {
                let resolved = profile
                    .map(|p| p.resolve_to_source_field(field))
                    .unwrap_or_else(|| field.clone());
                json!({ field: { "terms": { "field": resolved } } })
            })
            .collect();
        search_body["aggs"] = json!({
            "grouped_entities": {
                "composite": {
                    "size": WATCHER_MAX_GROUP_BUCKETS,
                    "sources": sources
                }
            }
        });
        json!({
            "script": {
                "source": format!(
                    "ctx.payload.aggregations.grouped_entities.buckets.stream().anyMatch(b -> b.doc_count >= {})",
                    rule.threshold
                ),
                "lang": "painless"
            }
        })
    };

    let watcher = json!({
        "metadata": {
            "bee_rule_id": rule.id,
            "title": rule.title,
            "description": rule.description,
            "severity": rule.severity.as_str(),
            "source": rule.source,
            "mitre_techniques": rule.mitre_techniques,
            "group_by": rule.group_by,
        },
        "trigger": {
            "schedule": {
                "interval": format!("{}s", rule.window_secs)
            }
        },
        "input": {
            "search": {
                "request": {
                    "indices": [src.selector.trim()],
                    "body": search_body
                }
            }
        },
        "condition": condition,
        "actions": {
            "log_alert": {
                "logging": {
                    "level": "warn",
                    "text": format!(
                        "[bee-purple] {} ({}) matched threshold >= {}",
                        rule.title, rule.id, rule.threshold
                    )
                }
            }
        }
    });

    let content = serde_json::to_string_pretty(&watcher).map_err(|e| {
        TelemetryError::failed(format!("failed to serialize Elastic Watcher JSON: {e}"))
    })?;
    Ok(ExportedRule {
        format: "elastic_watcher_json".to_string(),
        content,
    })
}

fn build_elastic_filter_clause(
    f: &QueryFilter,
    profile: Option<&FieldMappingSpec>,
) -> Result<Value, TelemetryError> {
    let paths = if f.field == "_line" {
        // `_line` is matched with term-level queries, which only see whole values on a
        // `keyword` / `wildcard` field. A profile may map `_line` to such a field (for example
        // `event.original`); without one the conventional `message` field is used.
        profile
            .and_then(|p| p.source_paths_for("_line"))
            .filter(|paths| !paths.is_empty())
            .map(<[String]>::to_vec)
            .unwrap_or_else(|| vec!["message".to_string()])
    } else {
        profile
            .map(|p| p.resolve_to_source_fields(&f.field))
            .unwrap_or_else(|| vec![f.field.clone()])
    };
    if paths.len() == 1 {
        return build_elastic_field_clause(&paths[0], f);
    }
    let is_neg = matches!(
        f.op,
        FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
    );
    if is_neg {
        // Negation over multiple mapped source paths: none of the paths may match the positive form.
        let pos_op = match f.op {
            FilterOp::Neq => FilterOp::Eq,
            FilterOp::NotContains => FilterOp::Contains,
            FilterOp::NotRegex => FilterOp::Regex,
            other => other,
        };
        let pos_filter = QueryFilter {
            field: f.field.clone(),
            op: pos_op,
            value: f.value.clone(),
        };
        let mut should = Vec::with_capacity(paths.len());
        for path in &paths {
            should.push(build_elastic_field_clause(path, &pos_filter)?);
        }
        Ok(json!({
            "bool": {
                "must_not": [{
                    "bool": {
                        "should": should,
                        "minimum_should_match": 1
                    }
                }]
            }
        }))
    } else {
        let mut should = Vec::with_capacity(paths.len());
        for path in &paths {
            should.push(build_elastic_field_clause(path, f)?);
        }
        Ok(json!({
            "bool": {
                "should": should,
                "minimum_should_match": 1
            }
        }))
    }
}

fn build_elastic_field_clause(path: &str, f: &QueryFilter) -> Result<Value, TelemetryError> {
    validate_elastic_field(path)?;
    let require_val = || -> Result<&str, TelemetryError> {
        f.value.as_deref().ok_or_else(|| {
            TelemetryError::failed(format!(
                "filter on '{}' with operator {:?} requires a value",
                f.field, f.op
            ))
        })
    };
    Ok(match f.op {
        FilterOp::Exists => json!({ "exists": { "field": path } }),
        FilterOp::Eq => {
            let v = require_val()?;
            json!({ "term": { path: v } })
        }
        FilterOp::Neq => {
            let v = require_val()?;
            json!({ "bool": { "must_not": [{ "term": { path: v } }] } })
        }
        FilterOp::Contains => {
            let v = require_val()?;
            json!({ "wildcard": { path: { "value": format!("*{}*", escape_es_wildcard(v)) } } })
        }
        FilterOp::NotContains => {
            let v = require_val()?;
            json!({
                "bool": {
                    "must_not": [{
                        "wildcard": { path: { "value": format!("*{}*", escape_es_wildcard(v)) } }
                    }]
                }
            })
        }
        FilterOp::ContainsIgnoreCase => {
            let v = require_val()?;
            json!({
                "wildcard": {
                    path: {
                        "value": format!("*{}*", escape_es_wildcard(v)),
                        "case_insensitive": true
                    }
                }
            })
        }
        FilterOp::Prefix => {
            let v = require_val()?;
            json!({ "prefix": { path: { "value": v } } })
        }
        FilterOp::Regex => {
            // Lucene `regexp` is anchored and has no `^`, `$` or inline flags.
            let v = rust_regex_to_lucene(require_val()?)?;
            json!({ "regexp": { path: { "value": v } } })
        }
        FilterOp::NotRegex => {
            let v = rust_regex_to_lucene(require_val()?)?;
            json!({ "bool": { "must_not": [{ "regexp": { path: { "value": v } } }] } })
        }
        FilterOp::In => {
            let v = require_val()?;
            let vals = parse_in_values(v)?;
            json!({ "terms": { path: vals } })
        }
        FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
            let v = require_val()?;
            let num = parse_finite_f64(v)?;
            let op_key = match f.op {
                FilterOp::Gt => "gt",
                FilterOp::Gte => "gte",
                FilterOp::Lt => "lt",
                FilterOp::Lte => "lte",
                _ => unreachable!(),
            };
            json!({ "range": { path: { op_key: num } } })
        }
        FilterOp::Cidr => {
            let v = require_val()?;
            let _ = parse_cidr(v)?;
            json!({ "term": { path: v.trim() } })
        }
    })
}

fn validate_elastic_field(field: &str) -> Result<(), TelemetryError> {
    if field.is_empty()
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@'))
        || field.starts_with('.')
        || field.ends_with('.')
        || field.contains("..")
    {
        return Err(TelemetryError::failed(format!(
            "invalid Elastic field name '{field}'"
        )));
    }
    Ok(())
}

fn escape_es_wildcard(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | '*' | '?') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[derive(Deserialize)]
struct ElasticSearchResponse {
    hits: ElasticHitsEnvelope,
}

#[derive(Deserialize)]
struct ElasticHitsEnvelope {
    #[serde(default)]
    total: Option<ElasticTotalHits>,
    #[serde(default)]
    hits: Vec<ElasticHit>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ElasticTotalHits {
    Obj {
        value: u64,
        relation: Option<String>,
    },
    Num(u64),
}

#[derive(Deserialize)]
struct ElasticHit {
    #[serde(rename = "_id", default)]
    id: Option<String>,
    #[serde(rename = "_index", default)]
    index: Option<String>,
    #[serde(rename = "_source", default)]
    source: Value,
}

/// Parse an Elasticsearch/OpenSearch `_search` JSON response into a [`QueryPage`].
pub fn parse_elastic_search_response(
    source: &str,
    limit: u32,
    body: &[u8],
) -> Result<QueryPage, TelemetryError> {
    let parsed: ElasticSearchResponse = serde_json::from_slice(body)
        .map_err(|e| TelemetryError::failed(format!("invalid Elastic JSON response: {e}")))?;

    let mut rows = Vec::with_capacity(parsed.hits.hits.len());
    for hit in parsed.hits.hits {
        let mut fields = BTreeMap::new();
        if let Value::Object(ref obj) = hit.source {
            flatten_json_object("", obj, &mut fields);
        }
        if let Some(id) = hit.id {
            fields.insert("_meta.id".to_string(), Value::String(id));
        }
        if let Some(idx) = hit.index {
            fields.insert("_meta.index".to_string(), Value::String(idx));
        }
        let timestamp = fields
            .get("@timestamp")
            .or_else(|| fields.get("timestamp"))
            .or_else(|| fields.get("eventTime"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let raw_line = serde_json::to_string(&hit.source).unwrap_or_default();
        rows.push(QueryRow {
            source: source.to_string(),
            timestamp,
            fields,
            raw_line,
        });
    }

    let total_exceeds = match parsed.hits.total {
        Some(ElasticTotalHits::Obj { value, relation }) => {
            value > rows.len() as u64 || relation.as_deref() == Some("gte")
        }
        Some(ElasticTotalHits::Num(value)) => value > rows.len() as u64,
        None => false,
    };
    let truncated = total_exceeds || rows.len() >= limit as usize;

    Ok(QueryPage {
        rows,
        truncated,
        bytes_scanned: body.len() as u64,
    })
}

/// Parse an Elasticsearch/OpenSearch `_search` response from an alert index into [`AlertRecord`]s.
pub fn parse_elastic_alerts_response(body: &[u8]) -> Result<Vec<AlertRecord>, TelemetryError> {
    let parsed: ElasticSearchResponse = serde_json::from_slice(body).map_err(|e| {
        TelemetryError::failed(format!("invalid Elastic alerts JSON response: {e}"))
    })?;

    let mut alerts = Vec::with_capacity(parsed.hits.hits.len());
    for hit in parsed.hits.hits {
        let mut fields = BTreeMap::new();
        if let Value::Object(ref obj) = hit.source {
            flatten_json_object("", obj, &mut fields);
        }
        let str_field = |keys: &[&str]| -> Option<String> {
            keys.iter().find_map(|k| {
                fields.get(*k).and_then(|v| match v {
                    Value::String(s) if !s.is_empty() => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
            })
        };
        let id = hit
            .id
            .or_else(|| str_field(&["kibana.alert.uuid", "signal.rule.id", "alert.id"]))
            .unwrap_or_else(|| format!("es-alert-{}", alerts.len()));
        let name = str_field(&[
            "kibana.alert.rule.name",
            "signal.rule.name",
            "rule.name",
            "alert.name",
            "name",
        ])
        .unwrap_or_else(|| id.clone());
        let state = str_field(&["kibana.alert.status", "alert.state", "state"])
            .unwrap_or_else(|| "firing".to_string());
        let severity = str_field(&[
            "kibana.alert.severity",
            "signal.rule.severity",
            "rule.severity",
            "severity",
        ]);
        let rule_id = str_field(&[
            "kibana.alert.rule.rule_id",
            "signal.rule.rule_id",
            "signal.rule.id",
            "rule.id",
            "bee_rule_id",
        ]);
        let starts_at = str_field(&["@timestamp", "kibana.alert.start", "timestamp"]);
        let ends_at = str_field(&["kibana.alert.last_detected"]);

        let mut labels = BTreeMap::new();
        if let Some(idx) = hit.index {
            labels.insert("_index".to_string(), idx);
        }
        for (k, v) in &fields {
            if let Some(s) = v.as_str() {
                if k.starts_with("labels.")
                    || k.starts_with("host.")
                    || k.starts_with("k8s.")
                    || k.starts_with("kubernetes.")
                {
                    labels.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut annotations = BTreeMap::new();
        if let Some(reason) = str_field(&["kibana.alert.reason", "message", "rule.description"]) {
            annotations.insert("summary".to_string(), reason);
        }

        alerts.push(AlertRecord {
            id,
            name,
            state,
            severity,
            rule_id,
            starts_at,
            ends_at,
            labels,
            annotations,
            raw: hit.source,
        });
    }
    Ok(alerts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem_config::LogParserKind;

    #[test]
    fn build_elastic_query_dsl_supports_all_ops_and_field_mapping() {
        let profile = FieldMappingSpec::resolve("cloudtrail-v1", &BTreeMap::new()).unwrap();
        let window =
            QueryWindow::from_rfc3339("2026-12-12T00:00:00Z", "2026-12-12T01:00:00Z").unwrap();
        let dsl = build_elastic_query_dsl(
            &[
                QueryFilter {
                    field: "event.action".into(),
                    op: FilterOp::In,
                    value: Some("StopLogging,DeleteTrail".into()),
                },
                QueryFilter {
                    field: "source.ip".into(),
                    op: FilterOp::Cidr,
                    value: Some("198.51.100.0/24".into()),
                },
                QueryFilter {
                    field: "user_agent.original".into(),
                    op: FilterOp::ContainsIgnoreCase,
                    value: Some("aws-cli".into()),
                },
                QueryFilter {
                    field: "response.bytes".into(),
                    op: FilterOp::Gte,
                    value: Some("1024".into()),
                },
            ],
            &window,
            25,
            Some(&profile),
        )
        .unwrap();
        assert_eq!(dsl["size"], 25);
        let filters = dsl["query"]["bool"]["filter"].as_array().unwrap();
        assert_eq!(filters.len(), 5); // time range + 4 filters
                                      // The CloudTrail profile maps the event time to `@timestamp` and `eventTime`.
        assert_eq!(
            filters[0]["bool"]["should"][0]["range"]["@timestamp"]["gte"],
            "2026-12-12T00:00:00Z"
        );
        let serialized = dsl.to_string();
        assert!(serialized.contains("eventName"));
        assert!(serialized.contains("sourceIPAddress"));
        assert!(serialized.contains("198.51.100.0/24"));
        assert!(serialized.contains("\"case_insensitive\":true"));
        assert!(serialized.contains("\"gte\":1024.0"));
    }

    #[test]
    fn render_elastic_watcher_json_emits_grouped_composite_agg() {
        let src = SiemSourceConfig {
            selector: "logs-cloudtrail-*".into(),
            parser: LogParserKind::Json,
            field_mapping: Some("cloudtrail-v1".into()),
            latency_secs: 5,
            schema_fields: vec![],
        };
        let profile = FieldMappingSpec::resolve("cloudtrail-v1", &BTreeMap::new()).unwrap();
        let rule = DetectionRule {
            id: "ct-recon-burst".into(),
            title: "CloudTrail recon burst by source IP".into(),
            description: Some("Multiple reconnaissance calls".into()),
            source: "aws.cloudtrail".into(),
            severity: super::super::RuleSeverity::High,
            mitre_techniques: vec!["T1580".into()],
            all_of: vec![QueryFilter {
                field: "event.action".into(),
                op: FilterOp::In,
                value: Some("ListBuckets,DescribeInstances".into()),
            }],
            any_of: vec![],
            none_of: vec![QueryFilter {
                field: "user.name".into(),
                op: FilterOp::Prefix,
                value: Some("aws-config".into()),
            }],
            condition: None,
            threshold: 5,
            window_secs: 300,
            group_by: vec!["source.ip".into()],
        };
        let exported = render_elastic_watcher_json(&src, &rule, Some(&profile)).unwrap();
        assert_eq!(exported.format, "elastic_watcher_json");
        let v: Value = serde_json::from_str(&exported.content).unwrap();
        assert_eq!(v["metadata"]["bee_rule_id"], "ct-recon-burst");
        assert_eq!(
            v["input"]["search"]["request"]["indices"][0],
            "logs-cloudtrail-*"
        );
        assert!(v["input"]["search"]["request"]["body"]["aggs"]["grouped_entities"].is_object());
        assert!(v["condition"]["script"]["source"]
            .as_str()
            .unwrap()
            .contains(">= 5"));
    }

    fn filter(field: &str, op: FilterOp, value: &str) -> QueryFilter {
        QueryFilter {
            field: field.into(),
            op,
            value: Some(value.into()),
        }
    }

    fn window() -> QueryWindow {
        QueryWindow::from_rfc3339("2026-12-12T00:00:00Z", "2026-12-12T01:00:00Z").unwrap()
    }

    fn plain_source() -> SiemSourceConfig {
        SiemSourceConfig {
            selector: "logs-sysmon-*".into(),
            parser: LogParserKind::Json,
            field_mapping: None,
            latency_secs: 5,
            schema_fields: vec![],
        }
    }

    fn plain_rule() -> DetectionRule {
        DetectionRule {
            id: "r".into(),
            title: "r".into(),
            description: None,
            source: "sysmon".into(),
            severity: super::super::RuleSeverity::Medium,
            mitre_techniques: vec![],
            all_of: vec![filter("EventID", FilterOp::Eq, "1")],
            any_of: vec![],
            none_of: vec![],
            condition: None,
            threshold: 3,
            window_secs: 300,
            group_by: vec![],
        }
    }

    #[test]
    fn regex_filters_are_translated_to_lucene_syntax() {
        let dsl = build_elastic_query_dsl(
            &[
                filter("Image", FilterOp::Regex, r"(?i)foo$"),
                filter("User", FilterOp::NotRegex, r"^svc_"),
            ],
            &window(),
            10,
            None,
        )
        .unwrap();
        let filters = dsl["query"]["bool"]["filter"].as_array().unwrap();
        // Lucene is anchored and has no `^`, `$` or `(?i)`: the Rust pattern verbatim would
        // match nothing.
        assert_eq!(
            filters[1]["regexp"]["Image"]["value"],
            "(.|\n)*[fF][oO][oO]"
        );
        assert_eq!(
            filters[2]["bool"]["must_not"][0]["regexp"]["User"]["value"],
            "svc_(.|\n)*"
        );
        let err = build_elastic_query_dsl(
            &[filter("Image", FilterOp::Regex, r"\d+")],
            &window(),
            10,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot be exported exactly"),
            "{err}"
        );
    }

    #[test]
    fn time_range_uses_the_profile_time_field() {
        let cloudtrail = FieldMappingSpec::resolve("cloudtrail-v1", &BTreeMap::new()).unwrap();
        let dsl = build_elastic_query_dsl(&[], &window(), 10, Some(&cloudtrail)).unwrap();
        let ranges = dsl["query"]["bool"]["filter"][0]["bool"]["should"]
            .as_array()
            .expect("one range per mapped time field");
        assert_eq!(
            ranges[0]["range"]["@timestamp"]["gte"],
            "2026-12-12T00:00:00Z"
        );
        assert_eq!(
            ranges[1]["range"]["eventTime"]["lte"],
            "2026-12-12T01:00:00Z"
        );
        assert!(dsl["sort"][1]["eventTime"].is_object());

        // Without a mapped time field the default stays `@timestamp`.
        let dsl = build_elastic_query_dsl(&[], &window(), 10, None).unwrap();
        assert_eq!(
            dsl["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"],
            "2026-12-12T00:00:00Z"
        );
    }

    #[test]
    fn line_filters_follow_a_profile_mapping_for_the_raw_line_field() {
        let dsl = build_elastic_query_dsl(
            &[filter("_line", FilterOp::Contains, "x")],
            &window(),
            10,
            None,
        )
        .unwrap();
        assert!(dsl["query"]["bool"]["filter"][1]["wildcard"]["message"].is_object());
        let custom = FieldMappingSpec::from_custom(
            "custom",
            BTreeMap::from([("_line".to_string(), vec!["event.original".to_string()])]),
        );
        let dsl = build_elastic_query_dsl(
            &[filter("_line", FilterOp::Contains, "x")],
            &window(),
            10,
            Some(&custom),
        )
        .unwrap();
        assert!(dsl["query"]["bool"]["filter"][1]["wildcard"]["event.original"].is_object());
    }

    #[test]
    fn watcher_condition_reads_integer_total_and_bounds_group_buckets() {
        let src = plain_source();
        let mut rule = plain_rule();
        let v: Value = serde_json::from_str(
            &render_elastic_watcher_json(&src, &rule, None)
                .unwrap()
                .content,
        )
        .unwrap();
        // Watcher's payload carries `hits.total` as a number; `.value` does not exist there.
        assert_eq!(
            v["condition"]["compare"]["ctx.payload.hits.total"]["gte"],
            3
        );
        assert!(v["condition"]["compare"]
            .get("ctx.payload.hits.total.value")
            .is_none());

        rule.group_by = vec!["host.name".into()];
        let v: Value = serde_json::from_str(
            &render_elastic_watcher_json(&src, &rule, None)
                .unwrap()
                .content,
        )
        .unwrap();
        // The composite aggregation returns 10 buckets unless `size` is set.
        assert_eq!(
            v["input"]["search"]["request"]["body"]["aggs"]["grouped_entities"]["composite"]
                ["size"],
            10_000
        );
    }

    #[test]
    fn watcher_renders_the_rule_condition_tree_as_nested_bool() {
        let src = plain_source();
        let mut rule = plain_rule();
        let pred = |field: &str, value: &str| RuleExpr::Pred(filter(field, FilterOp::Eq, value));
        // a OR (b AND NOT (c AND d))
        rule.condition = Some(RuleExpr::Any(vec![
            pred("a", "1"),
            RuleExpr::All(vec![
                pred("b", "1"),
                RuleExpr::Not(Box::new(RuleExpr::All(vec![
                    pred("c", "1"),
                    pred("d", "1"),
                ]))),
            ]),
        ]));
        let v: Value = serde_json::from_str(
            &render_elastic_watcher_json(&src, &rule, None)
                .unwrap()
                .content,
        )
        .unwrap();
        let filters = v["input"]["search"]["request"]["body"]["query"]["bool"]["filter"]
            .as_array()
            .unwrap();
        assert_eq!(
            filters[2],
            json!({ "bool": { "minimum_should_match": 1, "should": [
                { "term": { "a": "1" } },
                { "bool": { "filter": [
                    { "term": { "b": "1" } },
                    { "bool": { "must_not": [
                        { "bool": { "filter": [
                            { "term": { "c": "1" } },
                            { "term": { "d": "1" } }
                        ] } }
                    ] } }
                ] } }
            ] } })
        );
    }
}
