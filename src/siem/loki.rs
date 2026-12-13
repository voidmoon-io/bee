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

use crate::siem_config::{
    parse_http_endpoint_host_port, LogParserKind, SiemBackendConfig, SiemSourceConfig,
};

use super::control::ResolvedAuth;
use super::regex_dialect::{rust_regex_to_re2_full_match, rust_regex_to_re2_search};
use super::{
    parse_cidr, parse_finite_f64, parse_in_values, regex_matches_empty, yaml_quote, AlertRecord,
    BackendCapabilities, CouldNotRunKind, DeployedRule, DetectionRule, ExportedRule,
    FieldMappingSpec, FilterOp, LogSource, NativeQuery, QueryFilter, QueryPage, QueryRow,
    QueryWindow, RuleExportRequest, RuleExpr, TelemetryBackend, TelemetryError,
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
    alertmanager_url: Option<String>,
    sources: BTreeMap<String, SiemSourceConfig>,
    field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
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
        Self::with_field_mappings(name, config, auth, limits, BTreeMap::new())
    }

    /// Construct a Loki backend with operator-configured custom field-mapping profiles.
    pub fn with_field_mappings(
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
            .map_err(|e| format!("failed to build Loki HTTP client: {e}"))?;
        let endpoint = config.endpoint.trim().trim_end_matches('/').to_string();
        let alertmanager_url = config
            .alertmanager_url
            .map(|u| u.trim().trim_end_matches('/').to_string());
        Ok(Self {
            name,
            endpoint,
            tenant_id: config.tenant_id,
            alertmanager_url,
            sources: config.sources,
            field_mappings,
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

    fn resolve_profile(&self, src: &SiemSourceConfig) -> Option<FieldMappingSpec> {
        src.field_mapping
            .as_deref()
            .and_then(|name| FieldMappingSpec::resolve(name, &self.field_mappings))
    }
}

#[async_trait::async_trait]
impl TelemetryBackend for LokiBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            query: true,
            structured_filters: true,
            export_rule: true,
            alert_query: self.alertmanager_url.is_some(),
            rule_list: true,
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

        let profile = self.resolve_profile(src);
        let logql = build_logql_with_profile(src, &native.filters, profile.as_ref())?;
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
            return Err(map_http_status("Loki", status.as_u16(), &body_bytes));
        }

        let mut page = parse_loki_query_range(&native.source, src.parser, limit, &body_bytes)?;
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
        render_loki_ruler_yaml_with_profile(src, &rule, profile.as_ref())
    }

    async fn list_rules(&self) -> Result<Vec<DeployedRule>, TelemetryError> {
        self.capabilities().require("rule_list")?;
        let url = format!("{}/loki/api/v1/rules", self.endpoint);
        let req = self.apply_auth(self.client.get(&url).header("Accept", "application/json"));
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("Loki Ruler request timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("Loki Ruler request failed: {e}"))
            }
        })?;
        let status = resp.status();
        let body_bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("reading Loki Ruler response timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("reading Loki Ruler response failed: {e}"))
            }
        })?;
        if status.as_u16() == 404 {
            let txt = String::from_utf8_lossy(&body_bytes).to_ascii_lowercase();
            if txt.contains("no rule groups") {
                return Ok(Vec::new());
            }
        }
        if !status.is_success() {
            return Err(map_http_status("Loki Ruler", status.as_u16(), &body_bytes));
        }
        parse_loki_ruler_rules(&body_bytes)
    }

    async fn list_alerts(
        &self,
        window: Option<&QueryWindow>,
        limit: u32,
    ) -> Result<Vec<AlertRecord>, TelemetryError> {
        self.capabilities().require("alert_query")?;
        let Some(am_url) = self.alertmanager_url.as_deref() else {
            return Err(TelemetryError::CouldNotRun {
                reason: CouldNotRunKind::CapabilityUnsupported {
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
        if let Some(lim) = self.limits {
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
        }
        let bounds = match window {
            Some(w) => Some(w.parse_bounds()?),
            None => None,
        };

        let url = format!("{am_url}/api/v2/alerts");
        // Only attach backend auth credentials if Alertmanager shares the same host:port as Loki
        // (prevents forwarding Loki tokens to an unrelated host).
        let same_origin = parse_http_endpoint_host_port(&self.endpoint).ok()
            == parse_http_endpoint_host_port(am_url).ok();
        let req = if same_origin {
            self.apply_auth(self.client.get(&url))
        } else {
            self.client.get(&url)
        };

        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("Alertmanager request timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("Alertmanager request failed: {e}"))
            }
        })?;
        let status = resp.status();
        let body_bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                TelemetryError::timed_out(format!("reading Alertmanager response timed out: {e}"))
            } else {
                TelemetryError::unreachable(format!("reading Alertmanager response failed: {e}"))
            }
        })?;
        if !status.is_success() {
            return Err(map_http_status(
                "Alertmanager",
                status.as_u16(),
                &body_bytes,
            ));
        }
        parse_alertmanager_alerts(&body_bytes, bounds, limit)
    }
}

/// Render a validated [`DetectionRule`] as a Loki Ruler alerting rule YAML document.
///
/// Always starts from the operator's configured stream selector (`src.selector`), translates
/// canonical field names through `src.field_mapping`, and escapes all LogQL / YAML literals.
pub fn render_loki_ruler_yaml(
    src: &SiemSourceConfig,
    rule: &DetectionRule,
) -> Result<ExportedRule, TelemetryError> {
    let profile = src
        .field_mapping
        .as_deref()
        .and_then(|name| FieldMappingSpec::resolve(name, &BTreeMap::new()));
    render_loki_ruler_yaml_with_profile(src, rule, profile.as_ref())
}

/// Render a validated [`DetectionRule`] as a Loki Ruler alerting rule YAML document using an
/// explicitly resolved field-mapping profile (built-in or operator-configured custom).
pub fn render_loki_ruler_yaml_with_profile(
    src: &SiemSourceConfig,
    rule: &DetectionRule,
    profile: Option<&FieldMappingSpec>,
) -> Result<ExportedRule, TelemetryError> {
    rule.validate()?;
    let logql = build_loki_rule_logql_with_profile(src, rule, profile)?;
    let expr = if rule.group_by.is_empty() {
        format!(
            "count_over_time(({logql})[{}s]) >= {}",
            rule.window_secs, rule.threshold
        )
    } else {
        let mut labels = Vec::with_capacity(rule.group_by.len());
        for field in &rule.group_by {
            let resolved = profile
                .map(|p| p.resolve_to_source_field(field))
                .unwrap_or_else(|| field.clone());
            labels.push(sanitize_logql_field(&resolved)?);
        }
        format!(
            "sum by ({}) (count_over_time(({logql})[{}s])) >= {}",
            labels.join(", "),
            rule.window_secs,
            rule.threshold
        )
    };
    let alert_name = sanitize_alert_name(&rule.id);

    let mut out = String::new();
    out.push_str("groups:\n");
    out.push_str("  - name: \"bee-purple\"\n");
    out.push_str("    rules:\n");
    out.push_str(&format!("      - alert: {}\n", yaml_quote(&alert_name)));
    out.push_str(&format!("        expr: {}\n", yaml_quote(&expr)));
    out.push_str("        for: 0m\n");
    out.push_str("        labels:\n");
    out.push_str(&format!(
        "          severity: {}\n",
        yaml_quote(rule.severity.as_str())
    ));
    out.push_str(&format!(
        "          bee_rule_id: {}\n",
        yaml_quote(&rule.id)
    ));
    out.push_str(&format!(
        "          bee_source: {}\n",
        yaml_quote(&rule.source)
    ));
    if !rule.mitre_techniques.is_empty() {
        let joined = rule
            .mitre_techniques
            .iter()
            .map(|t| t.trim().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!(
            "          mitre_techniques: {}\n",
            yaml_quote(&joined)
        ));
    }
    out.push_str("        annotations:\n");
    out.push_str(&format!(
        "          summary: {}\n",
        yaml_quote(rule.title.trim())
    ));
    if let Some(desc) = &rule.description {
        if !desc.trim().is_empty() {
            out.push_str(&format!(
                "          description: {}\n",
                yaml_quote(desc.trim())
            ));
        }
    }

    Ok(ExportedRule {
        format: "loki_ruler_yaml".to_string(),
        content: out,
    })
}

#[cfg(test)]
fn build_loki_rule_logql(
    src: &SiemSourceConfig,
    rule: &DetectionRule,
) -> Result<String, TelemetryError> {
    let profile = src
        .field_mapping
        .as_deref()
        .and_then(|name| FieldMappingSpec::resolve(name, &BTreeMap::new()));
    build_loki_rule_logql_with_profile(src, rule, profile.as_ref())
}

/// Build a safe LogQL pipeline from a [`DetectionRule`] (supporting `all_of`, `any_of`, `none_of`).
///
/// Canonical fields mapped to multiple source paths (e.g. `process.executable` across
/// `process_exec`, `process_exit`, `process_kprobe`, and flat `process.binary`) expand across all
/// mapped paths with sound boolean semantics (OR for positive matches, AND for negative matches /
/// `none_of` exclusions).
pub fn build_loki_rule_logql_with_profile(
    src: &SiemSourceConfig,
    rule: &DetectionRule,
    profile: Option<&FieldMappingSpec>,
) -> Result<String, TelemetryError> {
    let mut out = src.selector.trim().to_string();

    // 1. Line filters from `all_of` and negated `none_of`.
    let mut all_fields = Vec::new();
    for f in &rule.all_of {
        if f.field == "_line" {
            append_logql_line_filter(&mut out, f)?;
        } else {
            all_fields.push(f.clone());
        }
    }

    let mut none_fields = Vec::new();
    for f in &rule.none_of {
        if f.field == "_line" {
            append_negated_logql_line_filter(&mut out, f)?;
        } else {
            none_fields.push(f.clone());
        }
    }

    // 2. Partition `any_of` into `_line` vs structured fields; refuse mixed `any_of` fail-closed.
    let any_line: Vec<&QueryFilter> = rule.any_of.iter().filter(|f| f.field == "_line").collect();
    let any_fields: Vec<&QueryFilter> = rule.any_of.iter().filter(|f| f.field != "_line").collect();
    if !any_line.is_empty() && !any_fields.is_empty() {
        return Err(TelemetryError::failed(
            "Loki rule export cannot mix `_line` and structured fields inside `any_of`; \
             use structured fields or split into separate rules",
        ));
    }
    if !any_line.is_empty() {
        let mut alts = Vec::with_capacity(any_line.len());
        for f in &any_line {
            let pat = match f.op {
                FilterOp::Contains => escape_re2(require_filter_value(f)?),
                // `(?i:...)`, not `(?i)...`: in RE2 a bare flag also applies to every later
                // alternative of the enclosing group.
                FilterOp::ContainsIgnoreCase => {
                    format!("(?i:{})", escape_re2(require_filter_value(f)?))
                }
                FilterOp::Eq => format!("^{}$", escape_re2(require_filter_value(f)?)),
                FilterOp::Prefix => format!("^{}", escape_re2(require_filter_value(f)?)),
                FilterOp::Exists => "(?s:.)".to_string(),
                FilterOp::Regex => {
                    format!(
                        "(?:{})",
                        rust_regex_to_re2_search(require_filter_value(f)?)?
                    )
                }
                FilterOp::In => {
                    let vals = parse_in_values(require_filter_value(f)?)?;
                    let inner: Vec<String> = vals.iter().map(|s| escape_re2(s)).collect();
                    format!("^(?:{})$", inner.join("|"))
                }
                FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex => {
                    return Err(TelemetryError::failed(
                        "Loki rule export does not allow negative `_line` operators inside `any_of`; move exclusions to `none_of`",
                    ));
                }
                FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte | FilterOp::Cidr => {
                    return Err(TelemetryError::failed(format!(
                        "Loki LogQL does not support operator {:?} on raw `_line`",
                        f.op
                    )));
                }
            };
            alts.push(pat);
        }
        let combined = format!("(?:{})", alts.join("|"));
        out.push_str(" |~ \"");
        out.push_str(&escape_logql_string(&combined));
        out.push('"');
    }

    // 3. Structured parser filters (`| json` or `| logfmt`) for `all_of`, `any_of`, negated
    //    `none_of`, and the `condition` tree.
    if !all_fields.is_empty()
        || !any_fields.is_empty()
        || !none_fields.is_empty()
        || rule.condition.is_some()
    {
        let parser_stage = match src.parser {
            LogParserKind::Json => " | json",
            LogParserKind::Logfmt => " | logfmt",
            LogParserKind::Raw => {
                return Err(TelemetryError::failed(
                    "structured field filters require source parser = \"json\" or \"logfmt\"",
                ));
            }
        };
        out.push_str(parser_stage);
        for f in &all_fields {
            let expr = format_logql_field_filter(f, profile)?;
            out.push_str(" | ");
            out.push_str(&expr);
        }
        if !any_fields.is_empty() {
            let mut exprs = Vec::with_capacity(any_fields.len());
            for f in &any_fields {
                exprs.push(format_logql_field_filter(f, profile)?);
            }
            if exprs.len() == 1 {
                out.push_str(" | ");
                out.push_str(&exprs[0]);
            } else {
                out.push_str(" | (");
                out.push_str(&exprs.join(" or "));
                out.push(')');
            }
        }
        for f in &none_fields {
            let expr = format_negated_logql_field_filter(f, profile)?;
            out.push_str(" | ");
            out.push_str(&expr);
        }
        if let Some(cond) = &rule.condition {
            out.push_str(" | ");
            out.push_str(&format_logql_condition(cond, false, profile)?);
        }
    }

    Ok(out)
}

/// Render a [`RuleExpr`] as one LogQL label filter expression.
///
/// LogQL label filters have `and`, `or` and parentheses but no `not`, so negation is pushed down
/// to the predicates with De Morgan's laws, where each operator has an exact negated form.
fn format_logql_condition(
    expr: &RuleExpr,
    negated: bool,
    profile: Option<&FieldMappingSpec>,
) -> Result<String, TelemetryError> {
    match expr {
        RuleExpr::Pred(f) => {
            if f.field == "_line" {
                return Err(TelemetryError::failed(
                    "Loki rule export cannot express a raw `_line` predicate inside a nested \
                     `condition`; LogQL line filters only combine with AND at the top level",
                ));
            }
            if negated {
                format_negated_logql_field_filter(f, profile)
            } else {
                format_logql_field_filter(f, profile)
            }
        }
        RuleExpr::Not(inner) => format_logql_condition(inner, !negated, profile),
        RuleExpr::All(items) | RuleExpr::Any(items) => {
            if items.is_empty() {
                return Err(TelemetryError::failed(
                    "Loki rule export cannot express an empty `all` / `any` group",
                ));
            }
            let is_and = matches!(expr, RuleExpr::All(_)) != negated;
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(format_logql_condition(item, negated, profile)?);
            }
            Ok(format!(
                "({})",
                parts.join(if is_and { " and " } else { " or " })
            ))
        }
    }
}

fn append_logql_line_filter(out: &mut String, f: &QueryFilter) -> Result<(), TelemetryError> {
    match f.op {
        FilterOp::Exists => out.push_str(r#" != """#),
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
        FilterOp::ContainsIgnoreCase => {
            let val = require_filter_value(f)?;
            let pat = format!("(?i:{})", escape_re2(val));
            out.push_str(" |~ \"");
            out.push_str(&escape_logql_string(&pat));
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
        FilterOp::Regex => {
            let pat = rust_regex_to_re2_search(require_filter_value(f)?)?;
            out.push_str(" |~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::NotRegex => {
            let pat = rust_regex_to_re2_search(require_filter_value(f)?)?;
            out.push_str(" !~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::In => {
            let vals = parse_in_values(require_filter_value(f)?)?;
            let alts: Vec<String> = vals.iter().map(|s| escape_re2(s)).collect();
            let pat = format!("^(?:{})$", alts.join("|"));
            out.push_str(" |~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte | FilterOp::Cidr => {
            return Err(TelemetryError::failed(format!(
                "Loki LogQL does not support operator {:?} on raw `_line`",
                f.op
            )));
        }
    }
    Ok(())
}

fn append_negated_logql_line_filter(
    out: &mut String,
    f: &QueryFilter,
) -> Result<(), TelemetryError> {
    match f.op {
        FilterOp::Exists => out.push_str(r#" |~ "^$""#),
        FilterOp::Contains => {
            let val = require_filter_value(f)?;
            out.push_str(" != \"");
            out.push_str(&escape_logql_string(val));
            out.push('"');
        }
        FilterOp::NotContains => {
            let val = require_filter_value(f)?;
            out.push_str(" |= \"");
            out.push_str(&escape_logql_string(val));
            out.push('"');
        }
        FilterOp::ContainsIgnoreCase => {
            let val = require_filter_value(f)?;
            let pat = format!("(?i:{})", escape_re2(val));
            out.push_str(" !~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::Eq => {
            let val = require_filter_value(f)?;
            let pat = format!("^{}$", escape_re2(val));
            out.push_str(" !~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::Neq => {
            let val = require_filter_value(f)?;
            let pat = format!("^{}$", escape_re2(val));
            out.push_str(" |~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::Prefix => {
            let val = require_filter_value(f)?;
            let pat = format!("^{}", escape_re2(val));
            out.push_str(" !~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::Regex => {
            let pat = rust_regex_to_re2_search(require_filter_value(f)?)?;
            out.push_str(" !~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::NotRegex => {
            let pat = rust_regex_to_re2_search(require_filter_value(f)?)?;
            out.push_str(" |~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::In => {
            let vals = parse_in_values(require_filter_value(f)?)?;
            let alts: Vec<String> = vals.iter().map(|s| escape_re2(s)).collect();
            let pat = format!("^(?:{})$", alts.join("|"));
            out.push_str(" !~ \"");
            out.push_str(&escape_logql_string(&pat));
            out.push('"');
        }
        FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte | FilterOp::Cidr => {
            return Err(TelemetryError::failed(format!(
                "Loki LogQL does not support operator {:?} on raw `_line`",
                f.op
            )));
        }
    }
    Ok(())
}

/// RE2 for "any string", newlines included. A bare `.*` stops at a newline, and field values
/// (script blocks, command lines) can span lines.
const RE2_ANY: &str = "(?s:.*)";

/// Values LogQL's numeric label filter and replay both read as a finite number. A label that
/// does not match is not a number for either side; without this guard LogQL would keep the row
/// with an `__error__` label instead of dropping it.
const LOGQL_NUMERIC_GUARD: &str =
    r"[+-]?(?:[0-9]{1,30}(?:\.[0-9]{0,30})?|\.[0-9]{1,30})(?:[eE][+-]?[0-9]{1,2})?";

/// Label values that are one whole IPv4 / IPv6 address. LogQL's `ip()` matcher also finds an
/// address inside a longer value; replay parses the whole value.
const LOGQL_IPV4_GUARD: &str = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}";
const LOGQL_IPV6_GUARD: &str = r"(?:[0-9A-Fa-f]{1,4}:|::[0-9A-Fa-f])[0-9A-Fa-f:]*";

/// Reduce a filter to a positive base operator and a polarity (`true` = negated).
///
/// `neq`, `not_contains` and `not_regex` are the negations of `eq`, `contains` and `regex` in
/// replay (true for an absent field). The exception is `neq ""`, which replay evaluates as
/// "present and not empty", the same as `exists`.
fn logql_base_op(f: &QueryFilter, negated: bool) -> (FilterOp, bool) {
    match f.op {
        FilterOp::Neq if f.value.as_deref() == Some("") => (FilterOp::Exists, negated),
        FilterOp::Neq => (FilterOp::Eq, !negated),
        FilterOp::NotContains => (FilterOp::Contains, !negated),
        FilterOp::NotRegex => (FilterOp::Regex, !negated),
        other => (other, negated),
    }
}

/// Render `f` (or its negation) as a LogQL label filter over every source path mapped to its
/// field, selecting the rows replay selects.
///
/// Replay reads the one mapped path the row carries. A positive predicate is false on an absent
/// path, so the paths are ORed; a negated one is true on an absent path, so they are ANDed.
fn format_logql_field_filter_as(
    f: &QueryFilter,
    profile: Option<&FieldMappingSpec>,
    negated: bool,
) -> Result<String, TelemetryError> {
    let paths = profile
        .map(|p| p.resolve_to_source_fields(&f.field))
        .unwrap_or_else(|| vec![f.field.clone()]);
    let mut exprs = Vec::with_capacity(paths.len());
    for path in &paths {
        exprs.push(format_logql_field_expr_for(path, f, negated)?);
    }
    if exprs.len() == 1 {
        return Ok(exprs.remove(0));
    }
    let (_, effective_negated) = logql_base_op(f, negated);
    Ok(format!(
        "({})",
        exprs.join(if effective_negated { " and " } else { " or " })
    ))
}

fn format_logql_field_filter(
    f: &QueryFilter,
    profile: Option<&FieldMappingSpec>,
) -> Result<String, TelemetryError> {
    format_logql_field_filter_as(f, profile, false)
}

fn format_negated_logql_field_filter(
    f: &QueryFilter,
    profile: Option<&FieldMappingSpec>,
) -> Result<String, TelemetryError> {
    format_logql_field_filter_as(f, profile, true)
}

/// One LogQL label filter on one label for `f`, or for its negation.
///
/// Reference semantics are replay's: a positive predicate is false when the field is absent, its
/// negation is true. LogQL reads an absent label as the empty string in string matchers and as
/// "no match" in numeric and `ip()` filters, so:
/// - a string predicate that the empty string satisfies (`eq ""`, `contains ""`, a regex that
///   matches empty, an `in` list holding `""`) is refused: LogQL cannot tell the empty value replay
///   matches from the absent field replay does not;
/// - numeric and CIDR predicates carry a guard on the label's shape, so their negation is true
///   for an absent label and a non-numeric / non-address value never raises `__error__`.
fn format_logql_field_expr_for(
    field: &str,
    f: &QueryFilter,
    negated: bool,
) -> Result<String, TelemetryError> {
    let ident = sanitize_logql_field(field)?;
    let (op, negated) = logql_base_op(f, negated);
    let matcher = |regex: bool, value: &str, matches_empty: bool| {
        if matches_empty {
            return Err(TelemetryError::failed(format!(
                "Loki LogQL cannot express operator {:?} on '{}' with a value the empty string satisfies: \
                 LogQL reads an absent label as an empty one, while the rule matches an empty value \
                 but not an absent field; test presence with `exists` instead",
                f.op, f.field
            )));
        }
        let sign = match (regex, negated) {
            (false, false) => "=",
            (false, true) => "!=",
            (true, false) => "=~",
            (true, true) => "!~",
        };
        Ok(format!("{ident}{sign}\"{}\"", escape_logql_string(value)))
    };
    match op {
        FilterOp::Exists => Ok(if negated {
            format!(r#"{ident}="""#)
        } else {
            format!(r#"{ident}!="""#)
        }),
        FilterOp::Eq => {
            let val = require_filter_value(f)?;
            matcher(false, val, val.is_empty())
        }
        FilterOp::Contains => {
            let val = require_filter_value(f)?;
            let pat = format!("{RE2_ANY}{}{RE2_ANY}", escape_re2(val));
            matcher(true, &pat, val.is_empty())
        }
        FilterOp::ContainsIgnoreCase => {
            let val = require_filter_value(f)?;
            let pat = format!("{RE2_ANY}(?i:{}){RE2_ANY}", escape_re2(val));
            matcher(true, &pat, val.is_empty())
        }
        FilterOp::Prefix => {
            let val = require_filter_value(f)?;
            let pat = format!("{}{RE2_ANY}", escape_re2(val));
            matcher(true, &pat, val.is_empty())
        }
        FilterOp::Regex => {
            // Label matchers are fully anchored; replay searches anywhere in the value.
            let raw = require_filter_value(f)?;
            let pat = rust_regex_to_re2_full_match(raw)?;
            matcher(true, &pat, regex_matches_empty(raw)?)
        }
        FilterOp::In => {
            let vals = parse_in_values(require_filter_value(f)?)?;
            let alts: Vec<String> = vals.iter().map(|s| escape_re2(s)).collect();
            let pat = format!("(?:{})", alts.join("|"));
            matcher(true, &pat, vals.iter().any(String::is_empty))
        }
        FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
            let num = parse_finite_f64(require_filter_value(f)?)?;
            let cmp = match (op, negated) {
                (FilterOp::Gt, false) | (FilterOp::Lte, true) => ">",
                (FilterOp::Gte, false) | (FilterOp::Lt, true) => ">=",
                (FilterOp::Lt, false) | (FilterOp::Gte, true) => "<",
                _ => "<=",
            };
            // `or` short-circuits, so the comparison only runs on a label that is a number.
            Ok(if negated {
                format!(
                    "({ident}!~\"{0}\" or {ident} {cmp} {num})",
                    escape_logql_string(LOGQL_NUMERIC_GUARD)
                )
            } else {
                format!(
                    "({ident}=~\"{0}\" and {ident} {cmp} {num})",
                    escape_logql_string(LOGQL_NUMERIC_GUARD)
                )
            })
        }
        FilterOp::Cidr => {
            let (net, prefix) = parse_cidr(require_filter_value(f)?)?;
            let guard = escape_logql_string(if net.is_ipv4() {
                LOGQL_IPV4_GUARD
            } else {
                LOGQL_IPV6_GUARD
            });
            Ok(if negated {
                format!("({ident}!~\"{guard}\" or {ident}!=ip(\"{net}/{prefix}\"))")
            } else {
                format!("({ident}=~\"{guard}\" and {ident}=ip(\"{net}/{prefix}\"))")
            })
        }
        FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex => {
            Err(TelemetryError::failed(format!(
                "Loki LogQL cannot express operator {:?} on '{}'",
                f.op, f.field
            )))
        }
    }
}

fn sanitize_alert_name(rule_id: &str) -> String {
    let mut out = String::from("Bee_");
    for ch in rule_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

/// Build a safe LogQL query starting from the operator's fixed stream selector.
///
/// The model never writes a stream selector; line filters and structured JSON/logfmt field filters
/// are appended strictly after the selector with full string/regex escaping.
pub fn build_logql(
    src: &SiemSourceConfig,
    filters: &[QueryFilter],
) -> Result<String, TelemetryError> {
    let profile = src
        .field_mapping
        .as_deref()
        .and_then(|name| FieldMappingSpec::resolve(name, &BTreeMap::new()));
    build_logql_with_profile(src, filters, profile.as_ref())
}

pub fn build_logql_with_profile(
    src: &SiemSourceConfig,
    filters: &[QueryFilter],
    profile: Option<&FieldMappingSpec>,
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
        append_logql_line_filter(&mut out, f)?;
    }

    if !field_filters.is_empty() {
        let parser_stage = match src.parser {
            LogParserKind::Json => " | json",
            LogParserKind::Logfmt => " | logfmt",
            LogParserKind::Raw => {
                return Err(TelemetryError::failed(
                    "structured field filters require source parser = \"json\" or \"logfmt\"",
                ));
            }
        };
        out.push_str(parser_stage);
        for f in field_filters {
            let expr = format_logql_field_filter(f, profile)?;
            out.push_str(" | ");
            out.push_str(&expr);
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

pub(crate) fn map_http_status(backend_label: &str, status: u16, body: &[u8]) -> TelemetryError {
    let snippet = error_snippet(body);
    match status {
        401 | 403 => TelemetryError::unauthorized(format!("HTTP {status}")),
        408 | 504 => TelemetryError::timed_out(format!("HTTP {status}")),
        429 | 500..=599 => TelemetryError::unreachable(format!("HTTP {status}: {snippet}")),
        _ => TelemetryError::failed(format!(
            "{backend_label} rejected query (HTTP {status}): {snippet}"
        )),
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
            match parser {
                LogParserKind::Json => {
                    if let Ok(serde_json::Value::Object(obj)) =
                        serde_json::from_str::<serde_json::Value>(&raw_line)
                    {
                        flatten_json_object("", &obj, &mut fields);
                    }
                }
                LogParserKind::Logfmt => {
                    fields = parse_logfmt_line(&raw_line);
                }
                LogParserKind::Raw => {}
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

pub(crate) fn flatten_json_object(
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

/// Parse one `logfmt` line (`key=value key2="quoted \"val\"" flag`) into structured fields.
pub fn parse_logfmt_line(line: &str) -> BTreeMap<String, serde_json::Value> {
    let mut out = BTreeMap::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Skip whitespace.
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        // Read key up to `=` or whitespace.
        let key_start = i;
        while i < len && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = line[key_start..i].trim();
        if key.is_empty() {
            if i < len && bytes[i] == b'=' {
                i += 1;
            }
            continue;
        }
        if i >= len || bytes[i] != b'=' {
            // Bare flag (logfmt boolean true).
            out.insert(key.to_string(), serde_json::Value::Bool(true));
            continue;
        }
        // Skip `=`.
        i += 1;
        if i >= len || bytes[i].is_ascii_whitespace() {
            out.insert(key.to_string(), serde_json::Value::String(String::new()));
            continue;
        }

        let (val_str, quoted) = if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < len {
                let b = bytes[i];
                if b == b'\\' && i + 1 < len {
                    i += 1;
                    match bytes[i] {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        _ => {
                            // Unknown escape: keep the backslash and the whole escaped
                            // character, which may be several bytes long.
                            s.push('\\');
                            let Some(ch) = line[i..].chars().next() else {
                                break;
                            };
                            s.push(ch);
                            i += ch.len_utf8();
                            continue;
                        }
                    }
                    i += 1;
                } else if b == b'"' {
                    i += 1;
                    break;
                } else {
                    let Some(ch) = line[i..].chars().next() else {
                        break;
                    };
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            (s, true)
        } else if bytes[i] == b'\'' {
            i += 1;
            let mut s = String::new();
            while i < len {
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                let Some(ch) = line[i..].chars().next() else {
                    break;
                };
                s.push(ch);
                i += ch.len_utf8();
            }
            (s, true)
        } else {
            let val_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            (line[val_start..i].to_string(), false)
        };

        let json_val = if quoted {
            serde_json::Value::String(val_str)
        } else if val_str == "true" {
            serde_json::Value::Bool(true)
        } else if val_str == "false" {
            serde_json::Value::Bool(false)
        } else if let Ok(n) = val_str.parse::<i64>() {
            serde_json::Value::Number(n.into())
        } else if let Ok(f) = val_str.parse::<f64>() {
            serde_json::Number::from_f64(f)
                .map(serde_json::Value::Number)
                .unwrap_or_else(|| serde_json::Value::String(val_str))
        } else {
            serde_json::Value::String(val_str)
        };
        out.insert(key.to_string(), json_val);
    }
    out
}

#[derive(Deserialize)]
struct LokiRulerGroup {
    name: String,
    #[serde(default)]
    rules: Vec<LokiRulerRule>,
}

#[derive(Deserialize)]
struct LokiRulerRule {
    #[serde(default)]
    alert: Option<String>,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    expr: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// Parse Loki Ruler `GET /loki/api/v1/rules` response (YAML or JSON namespace->groups map).
pub fn parse_loki_ruler_rules(body: &[u8]) -> Result<Vec<DeployedRule>, TelemetryError> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(Vec::new());
    }
    let namespaces: BTreeMap<String, Vec<LokiRulerGroup>> =
        serde_json::from_str(trimmed).or_else(|_| {
            serde_yaml_ng::from_str(trimmed).map_err(|e| {
                TelemetryError::failed(format!("invalid Loki Ruler rules response: {e}"))
            })
        })?;
    let mut out = Vec::new();
    for (ns, groups) in namespaces {
        for group in groups {
            let group_label = format!("{ns}/{}", group.name);
            for rule in group.rules {
                let name = rule
                    .alert
                    .or(rule.record)
                    .unwrap_or_else(|| "unnamed".to_string());
                let id = rule
                    .labels
                    .get("bee_rule_id")
                    .cloned()
                    .unwrap_or_else(|| format!("{group_label}:{name}"));
                let severity = rule.labels.get("severity").cloned();
                out.push(DeployedRule {
                    id,
                    name,
                    group: Some(group_label.clone()),
                    severity,
                    expr: rule.expr,
                    labels: rule.labels,
                    annotations: rule.annotations,
                    enabled: true,
                });
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct AlertmanagerAlert {
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(rename = "startsAt", default)]
    starts_at: Option<String>,
    #[serde(rename = "endsAt", default)]
    ends_at: Option<String>,
    #[serde(default)]
    status: Option<AlertmanagerStatus>,
}

#[derive(Deserialize)]
struct AlertmanagerStatus {
    #[serde(default)]
    state: Option<String>,
}

/// Parse Alertmanager `GET /api/v2/alerts` JSON array into [`AlertRecord`]s.
pub fn parse_alertmanager_alerts(
    body: &[u8],
    window: Option<(OffsetDateTime, OffsetDateTime)>,
    limit: u32,
) -> Result<Vec<AlertRecord>, TelemetryError> {
    let raw_list: Vec<serde_json::Value> = serde_json::from_slice(body)
        .map_err(|e| TelemetryError::failed(format!("invalid Alertmanager JSON response: {e}")))?;
    let mut out = Vec::new();
    for raw in raw_list {
        let parsed: AlertmanagerAlert = serde_json::from_value(raw.clone()).map_err(|e| {
            TelemetryError::failed(format!("invalid Alertmanager alert entry: {e}"))
        })?;
        if let Some((start_dt, end_dt)) = window {
            if let Some(ref ts) = parsed.starts_at {
                if let Ok(dt) = OffsetDateTime::parse(ts, &Rfc3339) {
                    if dt < start_dt || dt > end_dt {
                        continue;
                    }
                }
            }
        }
        let name = parsed
            .labels
            .get("alertname")
            .cloned()
            .unwrap_or_else(|| "unnamed_alert".to_string());
        let id = parsed
            .fingerprint
            .unwrap_or_else(|| format!("am-{}-{}", name, out.len()));
        // No reported state is not "active": only an alert Alertmanager reports as active counts
        // as firing.
        let state = parsed
            .status
            .and_then(|s| s.state)
            .unwrap_or_else(|| "unknown".to_string());
        let severity = parsed.labels.get("severity").cloned();
        // A `bee_rule_id` label can come from log content: a non-bee alerting rule without an
        // aggregation passes every extracted label through to its alerts. The alert name cannot,
        // the ruler sets it from the rule definition. So the label only counts on an alert that
        // also carries the name bee gave that rule when it exported it.
        let rule_id = parsed
            .labels
            .get("bee_rule_id")
            .filter(|rid| name == sanitize_alert_name(rid))
            .cloned();
        out.push(AlertRecord {
            id,
            name,
            state,
            severity,
            rule_id,
            starts_at: parsed.starts_at,
            ends_at: parsed.ends_at,
            labels: parsed.labels,
            annotations: parsed.annotations,
            raw,
        });
        if out.len() >= limit as usize {
            break;
        }
    }
    Ok(out)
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
        assert!(
            q.contains(r#"| json | process_binary="/bin/cat" | k8s_pod_name=~"bee-pt-(?s:.*)""#),
            "{q}"
        );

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
        assert!(map_http_status("Loki", 401, b"unauthorized").is_could_not_run());
        assert!(map_http_status("Loki", 403, b"forbidden").is_could_not_run());
        assert!(map_http_status("Loki", 503, b"unavailable").is_could_not_run());
        assert!(map_http_status("Loki", 504, b"gateway timeout").is_could_not_run());
        assert!(map_http_status("Loki", 400, b"parse error at line 1").is_failed());
    }

    #[test]
    fn render_loki_ruler_yaml_translates_canonical_fields_and_keeps_selector_fixed() {
        let src = tetragon_source();
        let rule = DetectionRule {
            id: "purple-sa-token-read".into(),
            title: "Read Kubernetes service account token".into(),
            description: Some("Detects workload pods reading SA tokens.".into()),
            source: "tetragon.process".into(),
            severity: super::super::RuleSeverity::High,
            mitre_techniques: vec!["T1552.007".into()],
            all_of: vec![QueryFilter {
                field: "process.args".into(),
                op: FilterOp::Contains,
                value: Some("/var/run/secrets/kubernetes.io/serviceaccount/token".into()),
            }],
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
                field: "k8s.namespace".into(),
                op: FilterOp::Eq,
                value: Some("kube-system".into()),
            }],
            condition: None,
            threshold: 2,
            window_secs: 180,
            group_by: vec![],
        };
        let exported = render_loki_ruler_yaml(&src, &rule).unwrap();
        assert_eq!(exported.format, "loki_ruler_yaml");
        assert!(exported
            .content
            .contains("alert: \"Bee_purple_sa_token_read\""));
        assert!(exported.content.contains(r#"{app=\"tetragon\"} | json"#));
        assert!(exported
            .content
            .contains("process_exec_process_arguments=~"));
        assert!(exported.content.contains(" or "));
        assert!(exported
            .content
            .contains(r#"process_exec_process_pod_namespace!=\"kube-system\""#));
        assert!(exported.content.contains("[180s]) >= 2"));
        assert!(exported.content.contains("mitre_techniques: \"T1552.007\""));
        // Multi-path canonical expansion covers process_exit, process_kprobe, and flat fields too.
        assert!(exported
            .content
            .contains("process_exit_process_arguments=~"));
        assert!(exported
            .content
            .contains("process_kprobe_process_arguments=~"));
        assert!(exported
            .content
            .contains(r#"process_exit_process_pod_namespace!=\"kube-system\""#));
    }

    #[test]
    fn build_logql_expands_multi_path_canonical_fields_with_sound_boolean_logic() {
        let src = tetragon_source();
        let filters = vec![
            QueryFilter {
                field: "process.executable".into(),
                op: FilterOp::Eq,
                value: Some("/bin/sh".into()),
            },
            QueryFilter {
                field: "k8s.namespace".into(),
                op: FilterOp::Neq,
                value: Some("kube-system".into()),
            },
        ];
        let q = build_logql(&src, &filters).unwrap();
        assert!(
            q.contains(
                r#"(process_exec_process_binary="/bin/sh" or process_exit_process_binary="/bin/sh" or process_kprobe_process_binary="/bin/sh" or process_binary="/bin/sh")"#
            ),
            "positive canonical filter must OR all mapped source paths: {q}"
        );
        assert!(
            q.contains(
                r#"(process_exec_process_pod_namespace!="kube-system" and process_exit_process_pod_namespace!="kube-system" and process_kprobe_process_pod_namespace!="kube-system" and k8s_namespace!="kube-system" and process_pod_namespace!="kube-system")"#
            ),
            "negative canonical filter must AND all mapped source paths: {q}"
        );
    }

    #[test]
    fn logfmt_parser_and_extended_logql_operators() {
        let fields = parse_logfmt_line(
            r#"level=warn msg="auth \"failed\" for user" status=403 latency=12.5 ok=false flag src_ip=10.2.3.4"#,
        );
        assert_eq!(fields["level"], serde_json::json!("warn"));
        assert_eq!(
            fields["msg"],
            serde_json::json!(r#"auth "failed" for user"#)
        );
        assert_eq!(fields["status"], serde_json::json!(403));
        assert_eq!(fields["latency"], serde_json::json!(12.5));
        assert_eq!(fields["ok"], serde_json::json!(false));
        assert_eq!(fields["flag"], serde_json::json!(true));
        assert_eq!(fields["src_ip"], serde_json::json!("10.2.3.4"));

        let src = SiemSourceConfig {
            selector: r#"{app="auth"}"#.into(),
            parser: LogParserKind::Logfmt,
            field_mapping: None,
            latency_secs: 0,
            schema_fields: vec![],
        };
        let q = build_logql(
            &src,
            &[
                QueryFilter {
                    field: "msg".into(),
                    op: FilterOp::ContainsIgnoreCase,
                    value: Some("Failed".into()),
                },
                QueryFilter {
                    field: "status".into(),
                    op: FilterOp::Gte,
                    value: Some("400".into()),
                },
                QueryFilter {
                    field: "src_ip".into(),
                    op: FilterOp::Cidr,
                    value: Some("10.0.0.0/8".into()),
                },
                QueryFilter {
                    field: "level".into(),
                    op: FilterOp::In,
                    value: Some("warn,error".into()),
                },
                QueryFilter {
                    field: "msg".into(),
                    op: FilterOp::NotRegex,
                    value: Some("healthcheck".into()),
                },
            ],
        )
        .unwrap();
        assert!(q.contains("| logfmt"));
        assert!(q.contains(r#"msg=~"(?s:.*)(?i:Failed)(?s:.*)""#), "{q}");
        assert!(q.contains(" and status >= 400)"), "{q}");
        assert!(q.contains(r#" and src_ip=ip("10.0.0.0/8"))"#), "{q}");
        assert!(q.contains(r#"level=~"(?:warn|error)""#));
        assert!(q.contains(r#"msg!~"(?s:.*)(?:healthcheck)(?s:.*)""#));

        // Unsupported numeric op on raw `_line` fails closed.
        let bad = build_logql(
            &src,
            &[QueryFilter {
                field: "_line".into(),
                op: FilterOp::Gt,
                value: Some("10".into()),
            }],
        );
        assert!(bad.unwrap_err().is_failed());
    }

    fn raw_json_source() -> SiemSourceConfig {
        SiemSourceConfig {
            selector: r#"{app="sysmon"}"#.into(),
            parser: LogParserKind::Json,
            field_mapping: None,
            latency_secs: 5,
            schema_fields: vec![],
        }
    }

    fn filter(field: &str, op: FilterOp, value: &str) -> QueryFilter {
        QueryFilter {
            field: field.into(),
            op,
            value: Some(value.into()),
        }
    }

    #[test]
    fn logfmt_escape_before_multibyte_char_does_not_panic() {
        // A backslash before a multi-byte character used to push its lead byte, advance one
        // byte, then slice mid-character and panic the `bee siem-worker`.
        let fields = parse_logfmt_line("msg=\"\\é\" next=1");
        assert_eq!(fields["msg"], serde_json::json!("\\é"));
        assert_eq!(fields["next"], serde_json::json!(1));
        let fields = parse_logfmt_line("k=\"a\\😀b\\n\" z=ok");
        assert_eq!(fields["k"], serde_json::json!("a\\😀b\n"));
        assert_eq!(fields["z"], serde_json::json!("ok"));
        for line in [
            "msg=\"\\é",
            "msg=\"\\",
            "é=\"\\ñ\" ñ=é",
            "a='\\é' b=\"\\\u{301}\"",
            "=\"\\é\"",
            "\\é=\\é",
        ] {
            let _ = parse_logfmt_line(line);
        }
    }

    #[test]
    fn regex_filters_keep_replay_semantics_in_logql() {
        let src = raw_json_source();
        let q = build_logql(
            &src,
            &[
                filter("Image", FilterOp::Regex, r"(?i)\\svchost\.exe$"),
                filter("User", FilterOp::NotRegex, "^svc_"),
                filter("_line", FilterOp::Regex, r"^\{"),
            ],
        )
        .unwrap();
        // Loki label matchers are fully anchored, so an unpadded pattern would only match a
        // value equal to it. Line filters are unanchored and need no padding.
        assert!(
            q.contains(r#"Image=~"(?s:.*)(?:\\\\(?i:svchost)\\.(?i:exe)$)(?s:.*)""#),
            "{q}"
        );
        assert!(q.contains(r#"User!~"(?s:.*)(?:^svc_)(?s:.*)""#), "{q}");
        assert!(q.contains(r#" |~ "^\\{""#), "{q}");

        // A pattern RE2 cannot express exactly is an export error.
        let err = build_logql(&src, &[filter("Image", FilterOp::Regex, r"\bcmd\b")]).unwrap_err();
        assert!(
            err.to_string().contains("cannot be exported exactly"),
            "{err}"
        );
    }

    #[test]
    fn rule_condition_tree_renders_as_logql_label_expression() {
        let src = raw_json_source();
        let pred =
            |field: &str, op: FilterOp, value: &str| RuleExpr::Pred(filter(field, op, value));
        let mut rule = DetectionRule {
            id: "tree".into(),
            title: "tree".into(),
            description: None,
            source: "sysmon".into(),
            severity: super::super::RuleSeverity::Medium,
            mitre_techniques: vec![],
            all_of: vec![filter("EventID", FilterOp::Eq, "1")],
            any_of: vec![],
            none_of: vec![],
            // a OR (b AND NOT (c AND d))
            condition: Some(RuleExpr::Any(vec![
                pred("a", FilterOp::Eq, "1"),
                RuleExpr::All(vec![
                    pred("b", FilterOp::Eq, "1"),
                    RuleExpr::Not(Box::new(RuleExpr::All(vec![
                        pred("c", FilterOp::Eq, "1"),
                        pred("d", FilterOp::Contains, "x"),
                    ]))),
                ]),
            ])),
            threshold: 1,
            window_secs: 300,
            group_by: vec![],
        };
        let q = build_loki_rule_logql(&src, &rule).unwrap();
        assert_eq!(
            q,
            r#"{app="sysmon"} | json | EventID="1" | (a="1" or (b="1" and (c!="1" or d!~"(?s:.*)x(?s:.*)")))"#
        );

        // A raw-line predicate inside the tree has no LogQL form; refuse rather than drop it.
        rule.condition = Some(RuleExpr::Any(vec![
            pred("a", FilterOp::Eq, "1"),
            pred("_line", FilterOp::Contains, "x"),
        ]));
        assert!(build_loki_rule_logql(&src, &rule).is_err());
    }

    // --- Replay equivalence -------------------------------------------------------------------
    //
    // Each test below pins the exact LogQL emitted for a rule and, next to it, what replay says
    // for rows where the field is present, absent, empty or multi-line. The LogQL is written so
    // that Loki selects the same rows; the comments name the Loki behaviour each shape relies on.

    const NUMERIC_GUARD: &str =
        r"[+-]?(?:[0-9]{1,30}(?:\\.[0-9]{0,30})?|\\.[0-9]{1,30})(?:[eE][+-]?[0-9]{1,2})?";
    const IPV4_GUARD: &str = r"(?:[0-9]{1,3}\\.){3}[0-9]{1,3}";

    fn json_row(fields: &[(&str, serde_json::Value)], raw_line: &str) -> QueryRow {
        QueryRow {
            source: "sysmon".into(),
            timestamp: "2026-12-12T00:00:00Z".into(),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
            raw_line: raw_line.to_string(),
        }
    }

    fn rule_with(
        all_of: Vec<QueryFilter>,
        any_of: Vec<QueryFilter>,
        none_of: Vec<QueryFilter>,
    ) -> DetectionRule {
        DetectionRule {
            id: "eq".into(),
            title: "eq".into(),
            description: None,
            source: "sysmon".into(),
            severity: super::super::RuleSeverity::Medium,
            mitre_techniques: vec![],
            all_of,
            any_of,
            none_of,
            condition: None,
            threshold: 1,
            window_secs: 300,
            group_by: vec![],
        }
    }

    fn replay(rule: &DetectionRule, rows: &[QueryRow]) -> Vec<bool> {
        rows.iter()
            .map(|row| super::super::rule_matches_row(rule, row, None))
            .collect()
    }

    /// Finding 1: `not (status >= 400)` is true for a row without `status`. LogQL's numeric
    /// filter is false for an absent label whichever way the comparison points, so the negation
    /// is "not a number, or the flipped comparison".
    #[test]
    fn negated_numeric_and_cidr_filters_match_replay_for_absent_labels() {
        let src = raw_json_source();
        let rows = [
            json_row(&[("status", serde_json::json!(500))], "a"),
            json_row(&[("status", serde_json::json!(200))], "b"),
            json_row(&[("other", serde_json::json!("x"))], "c"),
            json_row(&[("status", serde_json::json!(""))], "d"),
            json_row(&[("status", serde_json::json!("n/a"))], "e"),
        ];

        let positive = rule_with(vec![filter("status", FilterOp::Gte, "400")], vec![], vec![]);
        assert_eq!(
            build_loki_rule_logql(&src, &positive).unwrap(),
            format!(r#"{{app="sysmon"}} | json | (status=~"{NUMERIC_GUARD}" and status >= 400)"#)
        );
        assert_eq!(replay(&positive, &rows), [true, false, false, false, false]);

        // Loki: `status!~guard` is true for an absent, empty or non-numeric label and `or`
        // short-circuits; otherwise `status < 400` decides.
        let negated = rule_with(vec![], vec![], vec![filter("status", FilterOp::Gte, "400")]);
        assert_eq!(
            build_loki_rule_logql(&src, &negated).unwrap(),
            format!(r#"{{app="sysmon"}} | json | (status!~"{NUMERIC_GUARD}" or status < 400)"#)
        );
        assert_eq!(replay(&negated, &rows), [false, true, true, true, true]);

        // The same negation inside a condition tree, for every comparison.
        for (op, flipped) in [
            (FilterOp::Gt, "<="),
            (FilterOp::Gte, "<"),
            (FilterOp::Lt, ">="),
            (FilterOp::Lte, ">"),
        ] {
            let mut tree = rule_with(vec![filter("EventID", FilterOp::Eq, "1")], vec![], vec![]);
            tree.condition = Some(RuleExpr::Not(Box::new(RuleExpr::Pred(filter(
                "status", op, "400",
            )))));
            assert_eq!(
                build_loki_rule_logql(&src, &tree).unwrap(),
                format!(
                    r#"{{app="sysmon"}} | json | EventID="1" | (status!~"{NUMERIC_GUARD}" or status {flipped} 400)"#
                ),
                "{op:?}"
            );
        }

        // CIDR. Loki's `ip()` filter is false for an absent label for both `=` and `!=`, and it
        // also finds an address inside a longer value, which replay does not.
        let ip_rows = [
            json_row(&[("src_ip", serde_json::json!("10.1.2.3"))], "a"),
            json_row(&[("src_ip", serde_json::json!("192.168.1.1"))], "b"),
            json_row(&[("other", serde_json::json!("x"))], "c"),
            json_row(&[("src_ip", serde_json::json!(""))], "d"),
            json_row(&[("src_ip", serde_json::json!("via 10.1.2.3"))], "e"),
        ];
        let in_net = rule_with(
            vec![filter("src_ip", FilterOp::Cidr, " 10.0.0.0/8 ")],
            vec![],
            vec![],
        );
        assert_eq!(
            build_loki_rule_logql(&src, &in_net).unwrap(),
            format!(
                r#"{{app="sysmon"}} | json | (src_ip=~"{IPV4_GUARD}" and src_ip=ip("10.0.0.0/8"))"#
            )
        );
        assert_eq!(
            replay(&in_net, &ip_rows),
            [true, false, false, false, false]
        );
        let not_in_net = rule_with(
            vec![],
            vec![],
            vec![filter("src_ip", FilterOp::Cidr, "10.0.0.0/8")],
        );
        assert_eq!(
            build_loki_rule_logql(&src, &not_in_net).unwrap(),
            format!(
                r#"{{app="sysmon"}} | json | (src_ip!~"{IPV4_GUARD}" or src_ip!=ip("10.0.0.0/8"))"#
            )
        );
        assert_eq!(
            replay(&not_in_net, &ip_rows),
            [false, true, true, true, true]
        );
        let v6 = rule_with(
            vec![],
            vec![],
            vec![filter("src_ip", FilterOp::Cidr, "fd00::/8")],
        );
        assert_eq!(
            build_loki_rule_logql(&src, &v6).unwrap(),
            r#"{app="sysmon"} | json | (src_ip!~"(?:[0-9A-Fa-f]{1,4}:|::[0-9A-Fa-f])[0-9A-Fa-f:]*" or src_ip!=ip("fd00::/8"))"#
        );
    }

    /// Finding 1: a canonical field mapped to several paths. A row carries at most one of them,
    /// so ANDing plain flipped comparisons over all paths matched nothing.
    #[test]
    fn negated_numeric_filter_over_several_mapped_paths_matches_replay() {
        let src = tetragon_source();
        let profile = FieldMappingSpec::resolve("tetragon-v1", &BTreeMap::new()).unwrap();
        let paths = profile.resolve_to_source_fields("process.pid");
        assert!(paths.len() > 1, "{paths:?}");
        let rule = rule_with(
            vec![filter("_line", FilterOp::Contains, "exec")],
            vec![],
            vec![filter("process.pid", FilterOp::Gt, "100")],
        );
        let per_path: Vec<String> = paths
            .iter()
            .map(|p| {
                let label = p.replace('.', "_");
                format!(r#"({label}!~"{NUMERIC_GUARD}" or {label} <= 100)"#)
            })
            .collect();
        assert_eq!(
            build_loki_rule_logql(&src, &rule).unwrap(),
            format!(
                r#"{{app="tetragon"}} |= "exec" | json | ({})"#,
                per_path.join(" and ")
            )
        );
        let row = |fields: &[(&str, serde_json::Value)]| {
            let mut row = json_row(fields, "exec");
            row.source = "tetragon.process".into();
            row
        };
        let rows = [
            row(&[(paths[0].as_str(), serde_json::json!(50))]),
            row(&[(paths[0].as_str(), serde_json::json!(500))]),
            row(&[(paths[1].as_str(), serde_json::json!(50))]),
            row(&[(paths[1].as_str(), serde_json::json!(500))]),
            row(&[("node_name", serde_json::json!("n1"))]),
        ];
        let got: Vec<bool> = rows
            .iter()
            .map(|r| super::super::rule_matches_row_mapped(&rule, r, Some((&profile).into())))
            .collect();
        assert_eq!(got, [true, false, true, false, true]);
    }

    /// Finding 2: LogQL reads an absent label as the empty string. Replay matches an empty value
    /// and not an absent field, and no LogQL filter can tell the two apart, so a predicate the
    /// empty string satisfies is refused instead of being exported with a different meaning.
    #[test]
    fn predicates_the_empty_string_satisfies_are_refused_for_loki() {
        let src = raw_json_source();
        let rows = [
            json_row(&[("f", serde_json::json!("abc"))], "a"),
            json_row(&[("f", serde_json::json!(""))], "b"),
            json_row(&[("other", serde_json::json!("x"))], "c"),
        ];
        // (predicate, replay on [present, empty, absent]): empty and absent differ every time.
        let cases = [
            (filter("f", FilterOp::Eq, ""), [false, true, false]),
            (filter("f", FilterOp::Contains, ""), [true, true, false]),
            (
                filter("f", FilterOp::ContainsIgnoreCase, ""),
                [true, true, false],
            ),
            (filter("f", FilterOp::Prefix, ""), [true, true, false]),
            (filter("f", FilterOp::Regex, "^$"), [false, true, false]),
            (filter("f", FilterOp::Regex, ".*"), [true, true, false]),
            (filter("f", FilterOp::Regex, "x*"), [true, true, false]),
            (
                filter("f", FilterOp::In, r#"["", "abc"]"#),
                [true, true, false],
            ),
            (filter("f", FilterOp::NotContains, ""), [false, false, true]),
            (filter("f", FilterOp::NotRegex, "x*"), [false, false, true]),
        ];
        for (f, want) in cases {
            let positive = rule_with(vec![f.clone()], vec![], vec![]);
            assert_eq!(replay(&positive, &rows), want, "{f:?}");
            for rule in [
                positive,
                rule_with(vec![], vec![f.clone()], vec![]),
                rule_with(vec![], vec![], vec![f.clone()]),
            ] {
                let err = build_loki_rule_logql(&src, &rule).unwrap_err().to_string();
                assert!(
                    err.contains("the empty string satisfies") && err.contains("'f'"),
                    "{f:?}: {err}"
                );
            }
            let mut tree = rule_with(vec![], vec![], vec![]);
            tree.condition = Some(RuleExpr::Not(Box::new(RuleExpr::Pred(f.clone()))));
            assert!(build_loki_rule_logql(&src, &tree).is_err(), "{f:?}");
            assert!(
                build_logql(&src, std::slice::from_ref(&f)).is_err(),
                "{f:?}"
            );
        }
    }

    /// Finding 2: the presence tests and every predicate the empty string does not satisfy keep
    /// an exact LogQL form. For those, "absent" and "empty" get the same answer from replay,
    /// which is the only thing LogQL can give.
    #[test]
    fn presence_and_non_empty_predicates_match_replay_for_absent_and_empty_labels() {
        let src = raw_json_source();
        let rows = [
            json_row(&[("f", serde_json::json!("abc"))], "a"),
            json_row(&[("f", serde_json::json!(""))], "b"),
            json_row(&[("other", serde_json::json!("x"))], "c"),
        ];
        let exists = QueryFilter {
            field: "f".into(),
            op: FilterOp::Exists,
            value: None,
        };
        // (predicate, LogQL, replay) and (LogQL, replay) for the predicate under `none_of`.
        type Case = (
            QueryFilter,
            &'static str,
            [bool; 3],
            &'static str,
            [bool; 3],
        );
        let cases: [Case; 9] = [
            (
                exists,
                r#"f!="""#,
                [true, false, false],
                r#"f="""#,
                [false, true, true],
            ),
            // `neq ""` is "present and not empty" in replay: the same filter as `exists`.
            (
                filter("f", FilterOp::Neq, ""),
                r#"f!="""#,
                [true, false, false],
                r#"f="""#,
                [false, true, true],
            ),
            (
                filter("f", FilterOp::Eq, "abc"),
                r#"f="abc""#,
                [true, false, false],
                r#"f!="abc""#,
                [false, true, true],
            ),
            (
                filter("f", FilterOp::Neq, "abc"),
                r#"f!="abc""#,
                [false, true, true],
                r#"f="abc""#,
                [true, false, false],
            ),
            (
                filter("f", FilterOp::Contains, "b"),
                r#"f=~"(?s:.*)b(?s:.*)""#,
                [true, false, false],
                r#"f!~"(?s:.*)b(?s:.*)""#,
                [false, true, true],
            ),
            (
                filter("f", FilterOp::NotContains, "b"),
                r#"f!~"(?s:.*)b(?s:.*)""#,
                [false, true, true],
                r#"f=~"(?s:.*)b(?s:.*)""#,
                [true, false, false],
            ),
            (
                filter("f", FilterOp::Regex, "^a.c$"),
                r#"f=~"(?s:.*)(?:^a[^\\n]c$)(?s:.*)""#,
                [true, false, false],
                r#"f!~"(?s:.*)(?:^a[^\\n]c$)(?s:.*)""#,
                [false, true, true],
            ),
            (
                filter("f", FilterOp::NotRegex, "b+"),
                r#"f!~"(?s:.*)(?:b+)(?s:.*)""#,
                [false, true, true],
                r#"f=~"(?s:.*)(?:b+)(?s:.*)""#,
                [true, false, false],
            ),
            (
                filter("f", FilterOp::In, "abc,xyz"),
                r#"f=~"(?:abc|xyz)""#,
                [true, false, false],
                r#"f!~"(?:abc|xyz)""#,
                [false, true, true],
            ),
        ];
        for (f, logql, want, negated_logql, negated_want) in cases {
            let positive = rule_with(vec![f.clone()], vec![], vec![]);
            assert_eq!(
                build_loki_rule_logql(&src, &positive).unwrap(),
                format!(r#"{{app="sysmon"}} | json | {logql}"#),
                "{f:?}"
            );
            assert_eq!(replay(&positive, &rows), want, "{f:?}");
            let negated = rule_with(vec![], vec![], vec![f.clone()]);
            assert_eq!(
                build_loki_rule_logql(&src, &negated).unwrap(),
                format!(r#"{{app="sysmon"}} | json | {negated_logql}"#),
                "not {f:?}"
            );
            assert_eq!(replay(&negated, &rows), negated_want, "not {f:?}");
        }
    }

    /// Finding 3: in RE2 a bare `(?i)` runs to the end of the enclosing group, across `|`.
    #[test]
    fn case_insensitive_flag_stays_inside_its_own_line_alternative() {
        let src = raw_json_source();
        let rule = rule_with(
            vec![],
            vec![
                filter("_line", FilterOp::ContainsIgnoreCase, "foo"),
                filter("_line", FilterOp::Contains, "Bar"),
            ],
            vec![],
        );
        assert_eq!(
            build_loki_rule_logql(&src, &rule).unwrap(),
            r#"{app="sysmon"} |~ "(?:(?i:foo)|Bar)""#
        );
        let rows = [
            json_row(&[], "a FOO b"),
            json_row(&[], "a Bar b"),
            json_row(&[], "a bar b"),
        ];
        assert_eq!(replay(&rule, &rows), [true, true, false]);

        // Every other place a flag is emitted is scoped the same way.
        let all = rule_with(
            vec![
                filter("_line", FilterOp::ContainsIgnoreCase, "foo"),
                filter("f", FilterOp::ContainsIgnoreCase, "a.b"),
            ],
            vec![filter("_line", FilterOp::Regex, "(?i)x|y")],
            vec![filter("_line", FilterOp::ContainsIgnoreCase, "zed")],
        );
        let q = build_loki_rule_logql(&src, &all).unwrap();
        assert_eq!(
            q,
            r#"{app="sysmon"} |~ "(?i:foo)" !~ "(?i:zed)" |~ "(?:(?:(?i:x)|(?i:y)))" | json | f=~"(?s:.*)(?i:a\\.b)(?s:.*)""#
        );
        assert!(!q.contains("(?i)"), "{q}");
    }

    /// Finding 4: `.` does not match a newline in RE2, and label matchers are fully anchored, so
    /// an unflagged `.*` pad fails on a value that spans lines.
    #[test]
    fn wildcard_pads_cross_newlines_like_replay() {
        let src = raw_json_source();
        let script = "function a {\n  Invoke-Mimikatz -DumpCreds\n}";
        let rows = [
            json_row(&[("ScriptBlockText", serde_json::json!(script))], "a"),
            json_row(
                &[("ScriptBlockText", serde_json::json!("Get-Date\nGet-Host"))],
                "b",
            ),
            json_row(&[("other", serde_json::json!("x"))], "c"),
        ];
        let cases = [
            (
                filter("ScriptBlockText", FilterOp::Contains, "Invoke-Mimikatz"),
                r#"ScriptBlockText=~"(?s:.*)Invoke-Mimikatz(?s:.*)""#,
                [true, false, false],
            ),
            (
                filter("ScriptBlockText", FilterOp::NotContains, "Invoke-Mimikatz"),
                r#"ScriptBlockText!~"(?s:.*)Invoke-Mimikatz(?s:.*)""#,
                [false, true, true],
            ),
            (
                filter(
                    "ScriptBlockText",
                    FilterOp::ContainsIgnoreCase,
                    "invoke-mimikatz",
                ),
                r#"ScriptBlockText=~"(?s:.*)(?i:invoke-mimikatz)(?s:.*)""#,
                [true, false, false],
            ),
            (
                filter("ScriptBlockText", FilterOp::Prefix, "function"),
                r#"ScriptBlockText=~"function(?s:.*)""#,
                [true, false, false],
            ),
            (
                filter("ScriptBlockText", FilterOp::Regex, "Mimikatz"),
                r#"ScriptBlockText=~"(?s:.*)(?:Mimikatz)(?s:.*)""#,
                [true, false, false],
            ),
        ];
        for (f, logql, want) in cases {
            let rule = rule_with(vec![f.clone()], vec![], vec![]);
            let q = build_loki_rule_logql(&src, &rule).unwrap();
            assert_eq!(q, format!(r#"{{app="sysmon"}} | json | {logql}"#), "{f:?}");
            assert!(!q.contains(".*\"") || q.contains("(?s:.*)\""), "{q}");
            assert_eq!(replay(&rule, &rows), want, "{f:?}");
            // The negation, as `none_of` renders it, flips the matcher and nothing else.
            let negated = rule_with(vec![], vec![], vec![f.clone()]);
            let nq = build_loki_rule_logql(&src, &negated).unwrap();
            let flipped = if logql.contains("=~") {
                logql.replace("=~", "!~")
            } else {
                logql.replace("!~", "=~")
            };
            assert_eq!(
                nq,
                format!(r#"{{app="sysmon"}} | json | {flipped}"#),
                "not {f:?}"
            );
            let negated_want: Vec<bool> = want.iter().map(|m| !m).collect();
            assert_eq!(replay(&negated, &rows), negated_want, "not {f:?}");
        }
        // A raw line may span lines too: "any character" must not stop at a newline.
        let any_line = rule_with(
            vec![],
            vec![QueryFilter {
                field: "_line".into(),
                op: FilterOp::Exists,
                value: None,
            }],
            vec![],
        );
        assert_eq!(
            build_loki_rule_logql(&src, &any_line).unwrap(),
            r#"{app="sysmon"} |~ "(?:(?s:.))""#
        );
        assert_eq!(replay(&any_line, &[json_row(&[], "\n")]), [true]);
    }

    /// Finding 5d: the `bee_rule_id` label only names the rule on an alert that also carries the
    /// alert name bee exported for that rule; the state is what Alertmanager reported.
    #[test]
    fn alertmanager_rule_id_needs_the_exported_alert_name() {
        let body = serde_json::json!([
            {
                "fingerprint": "a1",
                "labels": { "alertname": "Bee_sa_token_read", "bee_rule_id": "sa-token-read" },
                "startsAt": "2026-12-11T12:01:00Z",
                "status": { "state": "active" }
            },
            {
                "fingerprint": "a2",
                "labels": { "alertname": "AnyLogLine", "bee_rule_id": "sa-token-read" },
                "startsAt": "2026-12-11T12:01:00Z",
                "status": { "state": "active" }
            },
            {
                "fingerprint": "a3",
                "labels": { "alertname": "Bee_sa_token_read", "bee_rule_id": "sa-token-read" },
                "startsAt": "2026-12-11T12:01:00Z",
                "status": { "state": "suppressed", "silencedBy": ["s1"] }
            },
            {
                "fingerprint": "a4",
                "labels": { "alertname": "Bee_sa_token_read", "bee_rule_id": "sa-token-read" },
                "startsAt": "2026-12-11T12:01:00Z"
            }
        ]);
        let alerts = parse_alertmanager_alerts(body.to_string().as_bytes(), None, 10).unwrap();
        let got: Vec<(Option<&str>, &str)> = alerts
            .iter()
            .map(|a| (a.rule_id.as_deref(), a.state.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (Some("sa-token-read"), "active"),
                (None, "active"),
                (Some("sa-token-read"), "suppressed"),
                (Some("sa-token-read"), "unknown"),
            ]
        );
        // The name checked is the one the ruler export writes.
        let rule = rule_with(vec![filter("a", FilterOp::Eq, "1")], vec![], vec![]);
        let mut rule = rule;
        rule.id = "sa-token-read".into();
        let yaml = render_loki_ruler_yaml(&raw_json_source(), &rule).unwrap();
        assert!(
            yaml.content.contains(r#"- alert: "Bee_sa_token_read""#),
            "{}",
            yaml.content
        );
        assert!(
            yaml.content.contains(r#"bee_rule_id: "sa-token-read""#),
            "{}",
            yaml.content
        );
    }
}
