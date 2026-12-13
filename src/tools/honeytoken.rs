//! Model-facing purple-team honeytoken tools: `honey_deploy`, `honey_list`, `honey_check`,
//! `honey_export_rule`, and `honey_retire`.
//!
//! Every tool enforces `[policy.honeytoken]` before touching disk, store, or SIEM; executes all
//! decoy file writes and removals strictly inside sandboxed `bee file-worker` children; answers
//! structurally via [`ToolOutcome`]; and frames any remote/adversary-controlled trip data (HTTP
//! headers, source IPs, User-Agents, paths, SIEM hit summaries) as `Provenance::Remote`.

use serde::Deserialize;
use serde_json::json;

use crate::honeytoken::{
    CheckRequest, DeployRequest, HoneytokenError, HoneytokenFilter, HoneytokenKind,
    HoneytokenRuntime, HoneytokenStatus, RuleExportFormat, SiemCheckStatus,
};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::runtime::EffectClass;
use crate::tools::{Provenance, Tool, ToolOutcome, ToolResult, UnavailableReason};

/// Construct one honeytoken tool by name around the session's [`HoneytokenRuntime`].
pub(crate) fn tool(name: &str, runtime: Option<HoneytokenRuntime>) -> Option<Box<dyn Tool>> {
    match name {
        "honey_deploy" => Some(Box::new(HoneyDeploy { runtime })),
        "honey_list" => Some(Box::new(HoneyList { runtime })),
        "honey_check" => Some(Box::new(HoneyCheck { runtime })),
        "honey_export_rule" => Some(Box::new(HoneyExportRule { runtime })),
        "honey_retire" => Some(Box::new(HoneyRetire { runtime })),
        _ => None,
    }
}

#[allow(clippy::result_large_err)]
fn require_runtime(runtime: &Option<HoneytokenRuntime>) -> Result<&HoneytokenRuntime, ToolResult> {
    runtime.as_ref().ok_or_else(|| {
        ToolOutcome::<()>::unavailable(UnavailableReason::HoneytokenUnavailable {
            detail: "this session has no active [policy.honeytoken] capability".into(),
        })
        .into_tool_result(|_| String::new())
    })
}

fn map_error(tool: &str, err: HoneytokenError) -> ToolResult {
    match err {
        HoneytokenError::PolicyRefused { limit, detail } => {
            ToolOutcome::<()>::unavailable(UnavailableReason::HoneytokenOutOfScope {
                limit,
                detail,
            })
            .into_tool_result(|_| String::new())
        }
        HoneytokenError::InvalidArgs(msg) => ToolResult::invalid_args(tool, msg),
        HoneytokenError::NotFound(id) => {
            ToolOutcome::<()>::failed(format!("honeytoken '{id}' not found"))
                .into_tool_result(|_| String::new())
        }
        HoneytokenError::Failed(msg) => {
            ToolOutcome::<()>::failed(msg).into_tool_result(|_| String::new())
        }
    }
}

// ---------------------------------------------------------------------------
// honey_deploy
// ---------------------------------------------------------------------------

struct HoneyDeploy {
    runtime: Option<HoneytokenRuntime>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeployArgs {
    kind: HoneytokenKind,
    label: String,
    #[serde(default)]
    deploy_path: Option<String>,
    #[serde(default)]
    custom_content: Option<String>,
    #[serde(default)]
    mitre_techniques: Vec<String>,
    #[serde(default)]
    engagement_id: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

#[async_trait::async_trait]
impl Tool for HoneyDeploy {
    fn name(&self) -> &'static str {
        "honey_deploy"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "Deploy a synthetic honeytoken decoy (HTTP canary URL, DNS canary \
                hostname, .env credential, AWS credential, API key, synthetic SSH key, or custom \
                honeyfile) within `[policy.honeytoken]`. File-backed decoys are planted through \
                the sandboxed `bee file-worker` so kernel enforcement mediates writes."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": [
                            "http_canary",
                            "dns_canary",
                            "env_credential",
                            "aws_credential",
                            "api_key",
                            "ssh_key",
                            "custom_file"
                        ],
                        "description": "Type of synthetic decoy artifact to generate."
                    },
                    "label": {
                        "type": "string",
                        "description": "Short human-readable placement label (1..=128 chars)."
                    },
                    "deploy_path": {
                        "type": "string",
                        "description": "Path inside `[policy.honeytoken].allowed_paths` to plant the decoy file (required for file-backed kinds)."
                    },
                    "custom_content": {
                        "type": "string",
                        "description": "Template body for `custom_file` (supports {{CANARY_TOKEN}}, {{CALLBACK_URL}}, {{DNS_HOSTNAME}})."
                    },
                    "mitre_techniques": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional MITRE ATT&CK technique IDs overriding defaults (e.g. [\"T1552.001\"])."
                    },
                    "engagement_id": {
                        "type": "string",
                        "description": "Optional purple-team engagement identifier."
                    },
                    "notes": {
                        "type": "string",
                        "description": "Optional rationale or placement notes."
                    }
                },
                "required": ["kind", "label"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let rt = match require_runtime(&self.runtime) {
            Ok(rt) => rt,
            Err(res) => return res,
        };
        let args: DeployArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args(self.name(), e.to_string()),
        };
        let outcome = match rt
            .deploy(
                DeployRequest {
                    kind: args.kind,
                    label: args.label,
                    deploy_path: args.deploy_path,
                    custom_content: args.custom_content,
                    mitre_techniques: args.mitre_techniques,
                    engagement_id: args.engagement_id,
                    notes: args.notes,
                },
                Some(sandbox),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return map_error(self.name(), e),
        };

        let rec = &outcome.record;
        let mut lines = vec![
            format!("Deployed honeytoken {} ({})", rec.id, rec.kind),
            format!("  label: {}", rec.label),
            format!("  status: {}", rec.status),
            format!("  match_needle: {}", rec.match_needle),
            format!("  rule_id: {}", rec.rule_id),
        ];
        if let Some(path) = &rec.deployed_path {
            lines.push(format!(
                "  deployed_path: {path} (bytes={}, sha256={})",
                outcome.bytes_written.unwrap_or(0),
                rec.file_sha256.as_deref().unwrap_or("none")
            ));
        }
        if let Some(url) = &rec.callback_url {
            lines.push(format!("  callback_url: {url}"));
        }
        if let Some(host) = &rec.dns_hostname {
            lines.push(format!("  dns_hostname: {host}"));
        }
        if !rec.mitre_techniques.is_empty() {
            lines.push(format!("  mitre: {}", rec.mitre_techniques.join(", ")));
        }

        let data = serde_json::to_value(&outcome).ok();
        let mut res = ToolOutcome::completed(lines.join("\n")).into_tool_result(|s| s);
        res.data = data;
        res.changed = Some(true);
        res
    }
}

// ---------------------------------------------------------------------------
// honey_list
// ---------------------------------------------------------------------------

struct HoneyList {
    runtime: Option<HoneytokenRuntime>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    #[serde(default)]
    status: Option<HoneytokenStatus>,
    #[serde(default)]
    kind: Option<HoneytokenKind>,
    #[serde(default)]
    engagement_id: Option<String>,
}

#[async_trait::async_trait]
impl Tool for HoneyList {
    fn name(&self) -> &'static str {
        "honey_list"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "Read-only. List deployed honeytokens with status, placement, needles, \
                and recorded trip counts."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["active", "triggered", "retired"],
                        "description": "Optional lifecycle status filter."
                    },
                    "kind": {
                        "type": "string",
                        "enum": [
                            "http_canary",
                            "dns_canary",
                            "env_credential",
                            "aws_credential",
                            "api_key",
                            "ssh_key",
                            "custom_file"
                        ],
                        "description": "Optional artifact kind filter."
                    },
                    "engagement_id": {
                        "type": "string",
                        "description": "Optional engagement ID filter."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let rt = match require_runtime(&self.runtime) {
            Ok(rt) => rt,
            Err(res) => return res,
        };
        let args: ListArgs = if arguments.is_null() {
            ListArgs::default()
        } else {
            match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(e) => return ToolResult::invalid_args(self.name(), e.to_string()),
            }
        };
        let filter = HoneytokenFilter {
            status: args.status,
            kind: args.kind,
            engagement_id: args.engagement_id,
            session_id: None,
        };
        let items = match rt.list(&filter).await {
            Ok(list) => list,
            Err(e) => return map_error(self.name(), e),
        };

        let text = if items.is_empty() {
            "No honeytokens match the filter.".to_string()
        } else {
            let mut lines = vec![format!("Honeytokens ({}):", items.len())];
            for (rec, trips) in &items {
                let target = rec
                    .deployed_path
                    .as_deref()
                    .or(rec.callback_url.as_deref())
                    .or(rec.dns_hostname.as_deref())
                    .unwrap_or("-");
                lines.push(format!(
                    "- {} [{}] kind={} label=\"{}\" trips={} target={}",
                    rec.id, rec.status, rec.kind, rec.label, trips, target
                ));
            }
            lines.join("\n")
        };

        let data = json!({
            "count": items.len(),
            "honeytokens": items.iter().map(|(rec, trips)| json!({
                "record": rec,
                "trip_count": trips,
            })).collect::<Vec<_>>(),
        });
        let mut res = ToolOutcome::completed(text).into_tool_result(|s| s);
        res.data = Some(data);
        res
    }
}

// ---------------------------------------------------------------------------
// honey_check
// ---------------------------------------------------------------------------

struct HoneyCheck {
    runtime: Option<HoneytokenRuntime>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CheckArgs {
    #[serde(default)]
    honeytoken_id: Option<String>,
    #[serde(default)]
    query_siem: bool,
    #[serde(default)]
    siem_backend: Option<String>,
    #[serde(default)]
    siem_sources: Vec<String>,
    #[serde(default)]
    window_secs: Option<u64>,
}

#[async_trait::async_trait]
impl Tool for HoneyCheck {
    fn name(&self) -> &'static str {
        "honey_check"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "Check recorded HTTP callback and file-tamper trips for one or all live \
                honeytokens, and optionally query configured `[policy.siem]` backends for live \
                telemetry hits. Returned trip metadata is framed as untrusted remote data."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "honeytoken_id": {
                        "type": "string",
                        "description": "Specific honeytoken ID to check (omit to check all live tokens)."
                    },
                    "query_siem": {
                        "type": "boolean",
                        "description": "When true, also query `[policy.siem]` backends for live needle matches."
                    },
                    "siem_backend": {
                        "type": "string",
                        "description": "Optional SIEM backend name when multiple backends are configured."
                    },
                    "siem_sources": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional subset of `[policy.siem].sources` to query."
                    },
                    "window_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Lookback window in seconds for SIEM queries (clamped to `[policy.siem].max_window`)."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let rt = match require_runtime(&self.runtime) {
            Ok(rt) => rt,
            Err(res) => return res,
        };
        let args: CheckArgs = if arguments.is_null() {
            CheckArgs::default()
        } else {
            match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(e) => return ToolResult::invalid_args(self.name(), e.to_string()),
            }
        };

        let source_tag = args
            .honeytoken_id
            .as_deref()
            .map(|id| format!("honeytoken:{id}"))
            .unwrap_or_else(|| "honeytoken:all".to_string());

        let outcome = match rt
            .check(CheckRequest {
                honeytoken_id: args.honeytoken_id,
                query_siem: args.query_siem,
                siem_backend: args.siem_backend,
                siem_sources: args.siem_sources,
                window_secs: args.window_secs,
            })
            .await
        {
            Ok(o) => o,
            Err(e) => return map_error(self.name(), e),
        };

        let mut lines = vec![format!(
            "Checked {} honeytoken(s): {} triggered, {} total trip(s).",
            outcome.checked_tokens,
            outcome.triggered_tokens,
            outcome.trips.len()
        )];
        match &outcome.siem {
            SiemCheckStatus::Skipped => {
                lines.push("SIEM check: skipped (pass query_siem=true to query telemetry).".into())
            }
            SiemCheckStatus::NotConfigured => lines.push(
                "SIEM check: not configured (no active [policy.siem] in this session).".into(),
            ),
            SiemCheckStatus::Checked {
                backend,
                sources,
                queries_run,
                new_hits,
                warnings,
            } => {
                lines.push(format!(
                    "SIEM check: backend={backend} sources=[{}] queries={queries_run} new_hits={new_hits}",
                    sources.join(", ")
                ));
                for w in warnings {
                    lines.push(format!("  warning: {w}"));
                }
            }
        }
        for trip in &outcome.trips {
            lines.push(format!(
                "- [{}] trip={} token={} at={} ip={} summary={}",
                trip.channel,
                trip.id,
                trip.honeytoken_id,
                trip.detected_at,
                trip.source_ip.as_deref().unwrap_or("-"),
                trip.summary
            ));
            if let Some(ua) = &trip.user_agent {
                lines.push(format!("    user_agent: {ua}"));
            }
            if let Some(obs) = &trip.siem_observation_id {
                lines.push(format!(
                    "    siem_observation: siem:{obs} (backend={})",
                    trip.siem_backend.as_deref().unwrap_or("-")
                ));
            }
        }

        let data = serde_json::to_value(&outcome).ok();
        let mut res = ToolOutcome::completed(lines.join("\n")).into_tool_result(|s| s);
        res.data = data;
        // Frame trip metadata (attacker HTTP headers/UA/IP/paths and SIEM rows) as untrusted data.
        if !outcome.trips.is_empty() {
            res.provenance = Provenance::Remote { source: source_tag };
        }
        res
    }
}

// ---------------------------------------------------------------------------
// honey_export_rule
// ---------------------------------------------------------------------------

struct HoneyExportRule {
    runtime: Option<HoneytokenRuntime>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRuleArgs {
    honeytoken_id: String,
    source: String,
    #[serde(default = "default_export_format")]
    format: RuleExportFormat,
    #[serde(default)]
    backend: Option<String>,
}

fn default_export_format() -> RuleExportFormat {
    RuleExportFormat::Sigma
}

#[async_trait::async_trait]
impl Tool for HoneyExportRule {
    fn name(&self) -> &'static str {
        "honey_export_rule"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "Read-only. Generate and export a zero-false-positive detection rule for \
                a deployed honeytoken in Sigma v2 YAML, Loki Ruler YAML, Elastic Watcher JSON, or \
                live `[policy.siem]` backend native format."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "honeytoken_id": {
                        "type": "string",
                        "description": "Deployed honeytoken ID to generate a rule for."
                    },
                    "source": {
                        "type": "string",
                        "description": "Logical telemetry source name (e.g. 'cloudtrail', 'dns', 'app_logs')."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["sigma", "loki", "elastic", "backend"],
                        "description": "Export format (default: 'sigma')."
                    },
                    "backend": {
                        "type": "string",
                        "description": "Target SIEM backend name when format='backend'."
                    }
                },
                "required": ["honeytoken_id", "source"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let rt = match require_runtime(&self.runtime) {
            Ok(rt) => rt,
            Err(res) => return res,
        };
        let args: ExportRuleArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args(self.name(), e.to_string()),
        };
        let exported = match rt
            .export_rule(
                &args.honeytoken_id,
                &args.source,
                args.format,
                args.backend.as_deref(),
            )
            .await
        {
            Ok(e) => e,
            Err(e) => return map_error(self.name(), e),
        };

        let text = format!(
            "Exported {} rule '{}' for honeytoken {}:\n\n{}",
            exported.exported.format,
            exported.rule.id,
            exported.honeytoken_id,
            exported.exported.content
        );
        let data = serde_json::to_value(&exported).ok();
        let mut res = ToolOutcome::completed(text).into_tool_result(|s| s);
        res.data = data;
        res
    }
}

// ---------------------------------------------------------------------------
// honey_retire
// ---------------------------------------------------------------------------

struct HoneyRetire {
    runtime: Option<HoneytokenRuntime>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireArgs {
    honeytoken_id: String,
    #[serde(default)]
    force: bool,
}

#[async_trait::async_trait]
impl Tool for HoneyRetire {
    fn name(&self) -> &'static str {
        "honey_retire"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "Retire a deployed honeytoken and remove its planted decoy file through \
                the sandboxed `bee file-worker`. Verifies the file's SHA-256 digest before removal \
                and records a `file_tamper` trip if the decoy was modified or deleted. Pass \
                `force=true` to remove a tampered decoy after preserving forensic findings."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "honeytoken_id": {
                        "type": "string",
                        "description": "ID of the honeytoken to retire."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Remove the file and retire even if SHA-256 tamper was detected (default false)."
                    }
                },
                "required": ["honeytoken_id"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let rt = match require_runtime(&self.runtime) {
            Ok(rt) => rt,
            Err(res) => return res,
        };
        let args: RetireArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args(self.name(), e.to_string()),
        };
        let outcome = match rt
            .retire(&args.honeytoken_id, args.force, Some(sandbox))
            .await
        {
            Ok(o) => o,
            Err(e) => return map_error(self.name(), e),
        };

        let text = if !outcome.retired && outcome.tampered {
            format!(
                "TAMPER DETECTED on honeytoken {} ({}): decoy file was modified on disk; \
                 recorded file_tamper trip and left the file intact for forensics. Re-run with \
                 force=true to remove and complete retirement.",
                outcome.record.id, outcome.record.label
            )
        } else if outcome.file_missing_before_retire {
            format!(
                "Retired honeytoken {} ({}): decoy file was already missing prior to retirement \
                 (recorded file_tamper trip).",
                outcome.record.id, outcome.record.label
            )
        } else if outcome.file_removed {
            format!(
                "Retired honeytoken {} ({}): verified integrity and removed decoy file.",
                outcome.record.id, outcome.record.label
            )
        } else {
            format!(
                "Retired honeytoken {} ({}).",
                outcome.record.id, outcome.record.label
            )
        };

        let data = serde_json::to_value(&outcome).ok();
        let mut res = ToolOutcome::completed(text).into_tool_result(|s| s);
        res.data = data;
        res.changed = Some(outcome.retired);
        res
    }
}
