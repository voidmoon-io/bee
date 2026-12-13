//! Policy-enforcing honeytoken runtime shared by model-facing `honey_*` tools and the `bee honey`
//! operator CLI.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use bee_core::honeytoken::{
    build_honeytoken_rule, render_decoy_material, validate_label, HoneytokenKind, HoneytokenRecord,
    HoneytokenStatus, HoneytokenTrip, TripChannel,
};
use bee_core::policy::HoneytokenPolicy;
use bee_core::siem::{
    EntityLink, ExportedRule, FilterOp, JoinMeta, Observation, QueryFilter, QueryWindow,
    TelemetryOutcome, TypedQuery,
};
use bee_core::siem_rules::{render_sigma_yaml, DetectionRule};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

use crate::fileops::{FileRequest, RemoveRequest, WriteRequest};
use crate::sandbox::Sandbox;
use crate::siem::runtime::SiemRuntime;
use crate::siem::{execute_checked, QueryPolicyContext};
use crate::siem_config::{LogParserKind, SiemSourceConfig};

use super::store::{HoneytokenFilter, HoneytokenStore};
use super::{mint_canary_token, mint_honeytoken_id, mint_trip_id, now_rfc3339, sha256_hex};

/// Errors produced by [`HoneytokenRuntime`].
#[derive(Debug, Clone)]
pub enum HoneytokenError {
    /// Refused before execution by `[policy.honeytoken]`.
    PolicyRefused { limit: String, detail: String },
    /// Invalid request arguments.
    InvalidArgs(String),
    /// Requested honeytoken ID does not exist.
    NotFound(String),
    /// Runtime or sandbox execution failure.
    Failed(String),
}

impl std::fmt::Display for HoneytokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HoneytokenError::PolicyRefused { limit, detail } => {
                write!(f, "refused by [policy.honeytoken] ({limit}): {detail}")
            }
            HoneytokenError::InvalidArgs(msg) => write!(f, "invalid arguments: {msg}"),
            HoneytokenError::NotFound(id) => write!(f, "honeytoken '{id}' not found"),
            HoneytokenError::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for HoneytokenError {}

/// Request to deploy a new honeytoken.
#[derive(Debug, Clone)]
pub struct DeployRequest {
    pub kind: HoneytokenKind,
    pub label: String,
    pub deploy_path: Option<String>,
    pub custom_content: Option<String>,
    pub mitre_techniques: Vec<String>,
    pub engagement_id: Option<String>,
    pub notes: Option<String>,
}

/// Result of [`HoneytokenRuntime::deploy`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployOutcome {
    pub record: HoneytokenRecord,
    pub file_planted: bool,
    pub bytes_written: Option<usize>,
}

/// Request to check honeytoken trips (local callbacks + optional live SIEM lookup).
#[derive(Debug, Clone, Default)]
pub struct CheckRequest {
    pub honeytoken_id: Option<String>,
    pub query_siem: bool,
    pub siem_backend: Option<String>,
    pub siem_sources: Vec<String>,
    pub window_secs: Option<u64>,
}

/// Honest SIEM check summary so "not configured" is never confused with "checked and 0 hits".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SiemCheckStatus {
    Skipped,
    NotConfigured,
    Checked {
        backend: String,
        sources: Vec<String>,
        queries_run: usize,
        new_hits: usize,
        warnings: Vec<String>,
    },
}

/// Result of [`HoneytokenRuntime::check`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckOutcome {
    pub checked_tokens: usize,
    pub triggered_tokens: usize,
    pub trips: Vec<HoneytokenTrip>,
    pub siem: SiemCheckStatus,
}

/// Target format for [`HoneytokenRuntime::export_rule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleExportFormat {
    Sigma,
    Backend,
    Loki,
    Elastic,
}

/// Result of [`HoneytokenRuntime::export_rule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedHoneytokenRule {
    pub honeytoken_id: String,
    pub rule: DetectionRule,
    pub exported: ExportedRule,
}

/// Result of [`HoneytokenRuntime::retire`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetireOutcome {
    pub record: HoneytokenRecord,
    pub file_removed: bool,
    pub file_missing_before_retire: bool,
    pub tampered: bool,
    pub tamper_trip: Option<HoneytokenTrip>,
    pub retired: bool,
}

/// Session-scoped or CLI-scoped honeytoken runtime.
#[derive(Clone)]
pub struct HoneytokenRuntime {
    policy: HoneytokenPolicy,
    store: Arc<dyn HoneytokenStore>,
    siem: Option<SiemRuntime>,
    project_root: Option<String>,
    session_id: String,
    engagement_id: Option<String>,
}

impl HoneytokenRuntime {
    pub fn new(
        policy: HoneytokenPolicy,
        store: Arc<dyn HoneytokenStore>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            policy,
            store,
            siem: None,
            project_root: None,
            session_id: session_id.into(),
            engagement_id: None,
        }
    }

    pub fn with_siem(mut self, siem: Option<SiemRuntime>) -> Self {
        self.siem = siem;
        self
    }

    pub fn with_project_root(mut self, root: Option<String>) -> Self {
        self.project_root = root;
        self
    }

    pub fn with_engagement_id(mut self, engagement_id: Option<String>) -> Self {
        self.engagement_id = engagement_id;
        self
    }

    pub fn policy(&self) -> &HoneytokenPolicy {
        &self.policy
    }

    pub fn store(&self) -> &Arc<dyn HoneytokenStore> {
        &self.store
    }

    /// Deploy a new honeytoken, enforcing `[policy.honeytoken]` before touching disk or store.
    ///
    /// When `sandbox` is `Some` (agent tool path), file planting executes strictly inside
    /// `bee file-worker` so kernel enforcement mediates the open/write. When `sandbox` is `None`
    /// (operator CLI `bee honey deploy`), the operator's host process writes directly.
    pub async fn deploy(
        &self,
        req: DeployRequest,
        sandbox: Option<&Sandbox>,
    ) -> Result<DeployOutcome, HoneytokenError> {
        if !self.policy.kind_allowed(req.kind) {
            return Err(HoneytokenError::PolicyRefused {
                limit: "allowed_kinds".into(),
                detail: format!(
                    "honeytoken kind '{}' is not permitted by [policy.honeytoken].allowed_kinds",
                    req.kind
                ),
            });
        }

        let live = self
            .store
            .count_live()
            .await
            .map_err(HoneytokenError::Failed)?;
        let cap = self.policy.effective_max_active();
        if live >= cap {
            return Err(HoneytokenError::PolicyRefused {
                limit: "max_active".into(),
                detail: format!(
                    "live honeytoken count ({live}) has reached [policy.honeytoken].max_active ({cap}); retire an existing token first"
                ),
            });
        }

        let label = validate_label(&req.label).map_err(HoneytokenError::InvalidArgs)?;

        let deploy_path = req
            .deploy_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if req.kind.requires_deploy_path() && deploy_path.is_none() {
            return Err(HoneytokenError::InvalidArgs(format!(
                "honeytoken kind '{}' requires `deploy_path`",
                req.kind
            )));
        }

        if let Some(path) = &deploy_path {
            if self.policy.allowed_paths.is_empty() {
                return Err(HoneytokenError::PolicyRefused {
                    limit: "allowed_paths".into(),
                    detail:
                        "planting decoy files requires non-empty [policy.honeytoken].allowed_paths"
                            .into(),
                });
            }
            if !self.policy.path_allowed(path, self.project_root.as_deref()) {
                return Err(HoneytokenError::PolicyRefused {
                    limit: "allowed_paths".into(),
                    detail: format!(
                        "deploy_path '{path}' is outside [policy.honeytoken].allowed_paths ({})",
                        self.policy.allowed_paths.join(", ")
                    ),
                });
            }
        }

        if req.kind == HoneytokenKind::HttpCanary && self.policy.callback_base_url.is_none() {
            return Err(HoneytokenError::PolicyRefused {
                limit: "callback_base_url".into(),
                detail: "http_canary requires [policy.honeytoken].callback_base_url".into(),
            });
        }
        if req.kind == HoneytokenKind::DnsCanary && self.policy.canary_domain.is_none() {
            return Err(HoneytokenError::PolicyRefused {
                limit: "canary_domain".into(),
                detail: "dns_canary requires [policy.honeytoken].canary_domain".into(),
            });
        }

        let id = mint_honeytoken_id().map_err(HoneytokenError::Failed)?;
        let canary_token = mint_canary_token().map_err(HoneytokenError::Failed)?;
        let artifact = render_decoy_material(
            req.kind,
            &canary_token,
            &label,
            self.policy.callback_base_url.as_deref(),
            self.policy.canary_domain.as_deref(),
            req.custom_content.as_deref(),
        )
        .map_err(HoneytokenError::InvalidArgs)?;

        let mut file_sha256 = None;
        let mut bytes_written = None;
        let mut file_planted = false;

        if let Some(path) = &deploy_path {
            let content = artifact.content.as_deref().unwrap_or("");
            let resolved_path = resolve_deploy_path(path, self.project_root.as_deref());
            plant_decoy_file(&resolved_path, content, sandbox).await?;
            file_sha256 = Some(sha256_hex(content.as_bytes()));
            bytes_written = Some(content.len());
            file_planted = true;
        }

        let mitre_techniques = if req.mitre_techniques.is_empty() {
            artifact.default_mitre_techniques
        } else {
            req.mitre_techniques
        };

        let record = HoneytokenRecord {
            id: id.clone(),
            engagement_id: req.engagement_id.or_else(|| self.engagement_id.clone()),
            session_id: self.session_id.clone(),
            kind: req.kind,
            label,
            canary_token,
            match_needle: artifact.match_needle,
            deployed_path: deploy_path
                .map(|p| resolve_deploy_path(&p, self.project_root.as_deref())),
            file_sha256,
            callback_url: artifact.callback_url,
            dns_hostname: artifact.dns_hostname,
            mitre_techniques,
            rule_id: format!("bee-honey-{id}"),
            status: HoneytokenStatus::Active,
            created_at: now_rfc3339(),
            retired_at: None,
            notes: req.notes,
        };

        self.store
            .put(&record)
            .await
            .map_err(HoneytokenError::Failed)?;

        Ok(DeployOutcome {
            record,
            file_planted,
            bytes_written,
        })
    }

    /// List deployed honeytokens with their recorded trip counts.
    pub async fn list(
        &self,
        filter: &HoneytokenFilter,
    ) -> Result<Vec<(HoneytokenRecord, usize)>, HoneytokenError> {
        let records = self
            .store
            .list(filter)
            .await
            .map_err(HoneytokenError::Failed)?;
        let trips = self
            .store
            .list_trips(None)
            .await
            .map_err(HoneytokenError::Failed)?;
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for t in &trips {
            *counts.entry(t.honeytoken_id.clone()).or_insert(0) += 1;
        }
        Ok(records
            .into_iter()
            .map(|r| {
                let c = counts.get(&r.id).copied().unwrap_or(0);
                (r, c)
            })
            .collect())
    }

    /// Check recorded trips (HTTP callbacks, file tamper) and optionally query `[policy.siem]`
    /// backends for live matches against active/targeted honeytoken needles.
    pub async fn check(&self, req: CheckRequest) -> Result<CheckOutcome, HoneytokenError> {
        let targets: Vec<HoneytokenRecord> = if let Some(id) = req.honeytoken_id.as_deref() {
            let rec = self
                .store
                .get(id)
                .await
                .map_err(HoneytokenError::Failed)?
                .ok_or_else(|| HoneytokenError::NotFound(id.to_string()))?;
            vec![rec]
        } else {
            let all = self
                .store
                .list(&HoneytokenFilter::default())
                .await
                .map_err(HoneytokenError::Failed)?;
            all.into_iter().filter(|r| r.status.is_live()).collect()
        };

        let siem_status = if !req.query_siem {
            SiemCheckStatus::Skipped
        } else if let Some(siem) = &self.siem {
            self.check_siem_for_targets(siem, &targets, &req).await?
        } else {
            SiemCheckStatus::NotConfigured
        };

        let mut trips = Vec::new();
        let mut triggered_tokens = 0usize;
        for rec in &targets {
            let token_trips = self
                .store
                .list_trips(Some(&rec.id))
                .await
                .map_err(HoneytokenError::Failed)?;
            if !token_trips.is_empty() {
                triggered_tokens += 1;
            }
            trips.extend(token_trips);
        }
        trips.sort_by(|a, b| {
            b.detected_at
                .cmp(&a.detected_at)
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(CheckOutcome {
            checked_tokens: targets.len(),
            triggered_tokens,
            trips,
            siem: siem_status,
        })
    }

    async fn check_siem_for_targets(
        &self,
        siem: &SiemRuntime,
        targets: &[HoneytokenRecord],
        req: &CheckRequest,
    ) -> Result<SiemCheckStatus, HoneytokenError> {
        let backend_name = match req
            .siem_backend
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => name.to_string(),
            None if siem.policy().backends.len() == 1 => siem.policy().backends[0].clone(),
            None => {
                return Err(HoneytokenError::InvalidArgs(format!(
                    "multiple SIEM backends configured ({}); specify `siem_backend`",
                    siem.policy().backends.join(", ")
                )));
            }
        };
        let Some(backend) = siem.backend(&backend_name) else {
            return Err(HoneytokenError::Failed(format!(
                "SIEM backend '{backend_name}' is not connected in this session"
            )));
        };

        let sources: Vec<String> = if req.siem_sources.is_empty() {
            siem.policy().sources.clone()
        } else {
            req.siem_sources.clone()
        };

        let max_win = siem.policy().max_window_secs;
        let window_secs = req.window_secs.unwrap_or(3_600).clamp(1, max_win);
        let end = siem.now();
        let start = end - time::Duration::seconds(window_secs as i64);
        let start_str = start
            .format(&Rfc3339)
            .map_err(|e| HoneytokenError::Failed(format!("formatting start timestamp: {e}")))?;
        let end_str = end
            .format(&Rfc3339)
            .map_err(|e| HoneytokenError::Failed(format!("formatting end timestamp: {e}")))?;
        let window = QueryWindow::from_rfc3339(start_str, end_str)
            .map_err(|e| HoneytokenError::InvalidArgs(e.to_string()))?;

        let existing_trips = self
            .store
            .list_trips(None)
            .await
            .map_err(HoneytokenError::Failed)?;

        let mut queries_run = 0usize;
        let mut new_hits = 0usize;
        let mut warnings = Vec::new();
        let limit = siem.policy().max_rows.min(20);

        for rec in targets {
            for source in &sources {
                queries_run += 1;
                let query = TypedQuery {
                    source: source.clone(),
                    backend: backend_name.clone(),
                    window: window.clone(),
                    filters: vec![QueryFilter {
                        field: "message".into(),
                        op: FilterOp::Contains,
                        value: Some(rec.match_needle.clone()),
                    }],
                    limit,
                };
                let ctx = QueryPolicyContext {
                    session_id: self.session_id.clone(),
                    call_id: format!("honey_check:{}:{source}", rec.id),
                    scanned_bytes_so_far: siem.scanned_bytes(),
                };
                let outcome = execute_checked(
                    siem.policy(),
                    backend.as_ref(),
                    siem.store().as_ref(),
                    &ctx,
                    &query,
                )
                .await;

                match outcome {
                    TelemetryOutcome::Completed { value: page, .. } => {
                        siem.add_scanned_bytes(page.bytes_scanned);
                        if page.rows.is_empty() {
                            continue;
                        }
                        let obs_id = siem.next_observation_id();
                        let obs_id_str = obs_id.as_str().to_string();
                        let observation = Observation {
                            id: obs_id,
                            session_id: self.session_id.clone(),
                            engagement_id: rec.engagement_id.clone(),
                            call_id: ctx.call_id.clone(),
                            action_receipt_id: None,
                            backend: backend_name.clone(),
                            source: source.clone(),
                            query: query.clone(),
                            rows: page.rows.clone(),
                            truncated: page.truncated,
                            bytes_scanned: page.bytes_scanned,
                            join: JoinMeta::default(),
                            links: vec![EntityLink {
                                relation: "triggered_honeytoken".into(),
                                target_kind: "honeytoken".into(),
                                target_id: rec.id.clone(),
                            }],
                            created_at: now_rfc3339(),
                        };
                        if let Err(e) = siem.store().put_observation(observation).await {
                            warnings.push(format!(
                                "token={} source={source}: failed to persist observation ({e})",
                                rec.id
                            ));
                        }
                        let already_recorded = existing_trips.iter().any(|t| {
                            t.honeytoken_id == rec.id
                                && t.channel == TripChannel::SiemMatch
                                && t.siem_backend.as_deref() == Some(backend_name.as_str())
                                && page
                                    .rows
                                    .first()
                                    .is_some_and(|first| t.summary.contains(&first.timestamp))
                        });
                        if already_recorded {
                            continue;
                        }
                        let trip_id =
                            mint_trip_id().unwrap_or_else(|_| format!("trip_siem_{obs_id_str}"));
                        let first_ts = page
                            .rows
                            .first()
                            .map(|r| r.timestamp.as_str())
                            .unwrap_or("unknown");
                        let source_ip = page
                            .rows
                            .first()
                            .and_then(|r| {
                                r.fields
                                    .get("source.ip")
                                    .or_else(|| r.fields.get("client.ip"))
                                    .or_else(|| r.fields.get("src_ip"))
                            })
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let summary = format!(
                            "SIEM backend '{backend_name}' source '{source}' returned {} matching \
                             row(s) for {} honeytoken '{}' (first_ts={first_ts}, obs={obs_id_str})",
                            page.rows.len(),
                            rec.kind,
                            rec.label
                        );
                        let trip = HoneytokenTrip {
                            id: trip_id,
                            honeytoken_id: rec.id.clone(),
                            detected_at: now_rfc3339(),
                            channel: TripChannel::SiemMatch,
                            source_ip,
                            user_agent: None,
                            http_method: None,
                            http_path: None,
                            headers: BTreeMap::new(),
                            siem_observation_id: Some(obs_id_str),
                            siem_backend: Some(backend_name.clone()),
                            summary,
                        };
                        self.store
                            .record_trip(&trip)
                            .await
                            .map_err(HoneytokenError::Failed)?;
                        self.store
                            .mark_triggered(&rec.id)
                            .await
                            .map_err(HoneytokenError::Failed)?;
                        new_hits += 1;
                    }
                    TelemetryOutcome::CouldNotRun { reason } => {
                        warnings.push(format!(
                            "token={} source={source}: could not run ({reason})",
                            rec.id
                        ));
                    }
                    TelemetryOutcome::Failed { reason } => {
                        warnings.push(format!(
                            "token={} source={source}: failed ({reason})",
                            rec.id
                        ));
                    }
                }
            }
        }

        Ok(SiemCheckStatus::Checked {
            backend: backend_name,
            sources,
            queries_run,
            new_hits,
            warnings,
        })
    }

    /// Generate and export a portable [`DetectionRule`] for a deployed honeytoken.
    pub async fn export_rule(
        &self,
        honeytoken_id: &str,
        source: &str,
        format: RuleExportFormat,
        backend_name: Option<&str>,
    ) -> Result<ExportedHoneytokenRule, HoneytokenError> {
        let record = self
            .store
            .get(honeytoken_id)
            .await
            .map_err(HoneytokenError::Failed)?
            .ok_or_else(|| HoneytokenError::NotFound(honeytoken_id.to_string()))?;

        let rule = build_honeytoken_rule(&record, source)
            .map_err(|e| HoneytokenError::InvalidArgs(e.to_string()))?;

        let exported = match format {
            RuleExportFormat::Sigma => {
                render_sigma_yaml(&rule).map_err(|e| HoneytokenError::Failed(e.to_string()))?
            }
            RuleExportFormat::Loki => {
                let src_cfg = SiemSourceConfig {
                    selector: format!(r#"{{job="{source}"}}"#),
                    parser: LogParserKind::Json,
                    field_mapping: Some("ecs_v1".into()),
                    latency_secs: 0,
                    schema_fields: Vec::new(),
                };
                crate::siem::loki::render_loki_ruler_yaml(&src_cfg, &rule)
                    .map_err(|e| HoneytokenError::Failed(e.to_string()))?
            }
            RuleExportFormat::Elastic => {
                let src_cfg = SiemSourceConfig {
                    selector: format!("{source}-*"),
                    parser: LogParserKind::Json,
                    field_mapping: Some("ecs_v1".into()),
                    latency_secs: 0,
                    schema_fields: Vec::new(),
                };
                crate::siem::elastic::render_elastic_watcher_json(&src_cfg, &rule, None)
                    .map_err(|e| HoneytokenError::Failed(e.to_string()))?
            }
            RuleExportFormat::Backend => {
                let Some(siem) = &self.siem else {
                    return Err(HoneytokenError::Failed(
                        "format='backend' requires an active [policy.siem] runtime; use format='sigma', 'loki', or 'elastic' instead"
                            .into(),
                    ));
                };
                let bname = match backend_name.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(n) => n.to_string(),
                    None if siem.policy().backends.len() == 1 => siem.policy().backends[0].clone(),
                    None => {
                        return Err(HoneytokenError::InvalidArgs(format!(
                            "multiple SIEM backends configured ({}); specify `backend`",
                            siem.policy().backends.join(", ")
                        )));
                    }
                };
                if !siem.policy().sources.iter().any(|s| s == source) {
                    return Err(HoneytokenError::PolicyRefused {
                        limit: "siem.sources".into(),
                        detail: format!(
                            "source '{source}' is not in [policy.siem].sources ({})",
                            siem.policy().sources.join(", ")
                        ),
                    });
                }
                let Some(backend) = siem.backend(&bname) else {
                    return Err(HoneytokenError::Failed(format!(
                        "SIEM backend '{bname}' is not connected in this session"
                    )));
                };
                let req = rule
                    .to_export_request()
                    .map_err(|e| HoneytokenError::Failed(e.to_string()))?;
                backend
                    .export(&req)
                    .await
                    .map_err(|e| HoneytokenError::Failed(e.to_string()))?
            }
        };

        Ok(ExportedHoneytokenRule {
            honeytoken_id: record.id,
            rule,
            exported,
        })
    }

    /// Retire a honeytoken, verifying file integrity before removing any planted honeyfile through
    /// `bee file-worker` (when `sandbox` is `Some`).
    ///
    /// If the decoy file was modified on disk and `force` is false, records a [`TripChannel::FileTamper`]
    /// trip, marks the token `Triggered`, and preserves the tampered file for forensics until retried
    /// with `force = true`. If the decoy file was already deleted before retirement, also records a
    /// [`TripChannel::FileTamper`] trip and marks the token `Retired`.
    pub async fn retire(
        &self,
        id: &str,
        force: bool,
        sandbox: Option<&Sandbox>,
    ) -> Result<RetireOutcome, HoneytokenError> {
        let mut record = self
            .store
            .get(id)
            .await
            .map_err(HoneytokenError::Failed)?
            .ok_or_else(|| HoneytokenError::NotFound(id.to_string()))?;

        let mut file_removed = false;
        let mut file_missing_before_retire = false;
        let mut tampered = false;
        let mut tamper_trip = None;

        if let Some(path) = record.deployed_path.as_deref() {
            let expected = if force {
                None
            } else {
                record.file_sha256.as_deref()
            };
            match remove_decoy_file(path, expected, sandbox).await? {
                RemoveOutcome::Removed => {
                    file_removed = true;
                }
                RemoveOutcome::AlreadyMissing => {
                    file_missing_before_retire = true;
                    if record.status != HoneytokenStatus::Retired {
                        tampered = true;
                        let trip = HoneytokenTrip {
                            id: mint_trip_id().unwrap_or_else(|_| format!("trip_missing_{id}")),
                            honeytoken_id: record.id.clone(),
                            detected_at: now_rfc3339(),
                            channel: TripChannel::FileTamper,
                            source_ip: None,
                            user_agent: None,
                            http_method: None,
                            http_path: None,
                            headers: BTreeMap::new(),
                            siem_observation_id: None,
                            siem_backend: None,
                            summary: format!(
                                "Planted {} decoy file '{}' was missing prior to retirement",
                                record.kind, path
                            ),
                        };
                        self.store
                            .record_trip(&trip)
                            .await
                            .map_err(HoneytokenError::Failed)?;
                        tamper_trip = Some(trip);
                    }
                }
                RemoveOutcome::Tampered { detail } => {
                    let trip = HoneytokenTrip {
                        id: mint_trip_id().unwrap_or_else(|_| format!("trip_tamper_{id}")),
                        honeytoken_id: record.id.clone(),
                        detected_at: now_rfc3339(),
                        channel: TripChannel::FileTamper,
                        source_ip: None,
                        user_agent: None,
                        http_method: None,
                        http_path: None,
                        headers: BTreeMap::new(),
                        siem_observation_id: None,
                        siem_backend: None,
                        summary: format!(
                            "Planted {} decoy file '{}' was modified before retirement ({detail})",
                            record.kind, path
                        ),
                    };
                    self.store
                        .record_trip(&trip)
                        .await
                        .map_err(HoneytokenError::Failed)?;
                    self.store
                        .mark_triggered(&record.id)
                        .await
                        .map_err(HoneytokenError::Failed)?;
                    if record.status == HoneytokenStatus::Active {
                        record.status = HoneytokenStatus::Triggered;
                    }
                    return Ok(RetireOutcome {
                        record,
                        file_removed: false,
                        file_missing_before_retire: false,
                        tampered: true,
                        tamper_trip: Some(trip),
                        retired: false,
                    });
                }
            }
        }

        let retired_at = now_rfc3339();
        self.store
            .mark_retired(&record.id, &retired_at)
            .await
            .map_err(HoneytokenError::Failed)?;
        record.status = HoneytokenStatus::Retired;
        record.retired_at = Some(retired_at);

        Ok(RetireOutcome {
            record,
            file_removed,
            file_missing_before_retire,
            tampered,
            tamper_trip,
            retired: true,
        })
    }
}

fn resolve_deploy_path(raw: &str, project_root: Option<&str>) -> String {
    let trimmed = raw.trim();
    if let Some(root) = project_root.filter(|r| !r.is_empty()) {
        if trimmed == ":project_root" {
            return root.to_string();
        }
        if let Some(rest) = trimmed.strip_prefix(":project_root/") {
            return format!("{}/{}", root.trim_end_matches('/'), rest);
        }
    }
    trimmed.to_string()
}

async fn plant_decoy_file(
    path: &str,
    content: &str,
    sandbox: Option<&Sandbox>,
) -> Result<(), HoneytokenError> {
    if let Some(sb) = sandbox {
        let req = FileRequest::Write(WriteRequest {
            path: path.to_string(),
            content: content.to_string(),
            structured_output: true,
        });
        let res = crate::tools::files::run_file_worker_structured("honey_deploy", &req, sb).await;
        if res.is_error {
            return Err(HoneytokenError::Failed(format!(
                "sandboxed honeyfile write failed: {}",
                res.content.trim()
            )));
        }
        return Ok(());
    }

    // Operator CLI path (no agent sandbox).
    let target = Path::new(path);
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| {
            HoneytokenError::Failed(format!(
                "failed to create directory {}: {e}",
                parent.display()
            ))
        })?;
    }
    std::fs::write(target, content.as_bytes())
        .map_err(|e| HoneytokenError::Failed(format!("failed to write honeyfile {path}: {e}")))
}

enum RemoveOutcome {
    Removed,
    AlreadyMissing,
    Tampered { detail: String },
}

async fn remove_decoy_file(
    path: &str,
    expected_sha256: Option<&str>,
    sandbox: Option<&Sandbox>,
) -> Result<RemoveOutcome, HoneytokenError> {
    if let Some(sb) = sandbox {
        let req = FileRequest::Remove(RemoveRequest {
            path: path.to_string(),
            expected_sha256: expected_sha256.map(str::to_string),
            structured_output: true,
        });
        let res = crate::tools::files::run_file_worker_structured("honey_retire", &req, sb).await;
        if res.is_error {
            if res.content.contains("tampered:") {
                return Ok(RemoveOutcome::Tampered {
                    detail: res.content.trim().to_string(),
                });
            }
            return Err(HoneytokenError::Failed(format!(
                "sandboxed honeyfile removal failed: {}",
                res.content.trim()
            )));
        }
        return if res.changed == Some(false) {
            Ok(RemoveOutcome::AlreadyMissing)
        } else {
            Ok(RemoveOutcome::Removed)
        };
    }

    // Operator CLI path.
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RemoveOutcome::AlreadyMissing);
        }
        Err(e) => {
            return Err(HoneytokenError::Failed(format!(
                "failed to stat honeyfile {path}: {e}"
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(HoneytokenError::Failed(format!(
            "refusing to remove non-regular file or symlink '{path}'"
        )));
    }
    if let Some(expected) = expected_sha256.filter(|s| !s.is_empty()) {
        let bytes = std::fs::read(path)
            .map_err(|e| HoneytokenError::Failed(format!("failed to read {path}: {e}")))?;
        let actual = sha256_hex(&bytes);
        if actual != expected.to_ascii_lowercase() {
            return Ok(RemoveOutcome::Tampered {
                detail: format!("expected sha256={expected}, found sha256={actual}"),
            });
        }
    }
    std::fs::remove_file(path)
        .map_err(|e| HoneytokenError::Failed(format!("failed to remove honeyfile {path}: {e}")))?;
    Ok(RemoveOutcome::Removed)
}
