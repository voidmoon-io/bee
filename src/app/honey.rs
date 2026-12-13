//! `bee honey` — operator CLI for purple-team honeytoken deployment, alerting, and rule export.
//!
//! Subcommands:
//! - `bee honey deploy` — deploy a synthetic decoy credential, honeyfile, HTTP canary, or DNS canary
//! - `bee honey list` — list deployed honeytokens with status and trip counts
//! - `bee honey check` — inspect recorded trips (HTTP callbacks, file tamper, optional SIEM hits)
//! - `bee honey watch` — run the zero-fingerprint HTTP canary callback listener (ADR-0004 NDJSON
//!   events, optional wake webhook / workflow command)
//! - `bee honey export-rules` — generate Sigma v2 YAML, Loki Ruler YAML, or Elastic Watcher JSON
//! - `bee honey retire` — verify decoy file integrity, remove planted honeyfile, and retire token

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;

use bee::honeytoken::{
    default_store_dir, CheckRequest, DeployRequest, HoneytokenEvent, HoneytokenFilter,
    HoneytokenKind, HoneytokenListener, HoneytokenRuntime, HoneytokenStatus, HoneytokenStore,
    ListenerConfig, RuleExportFormat, SqliteHoneytokenStore,
};
use bee_core::policy::HoneytokenPolicy;
use clap::{Args, Subcommand, ValueEnum};

#[derive(Args)]
pub struct HoneyArgs {
    /// Directory containing `honeytokens.sqlite` (defaults to `.bee/honeytokens`).
    #[arg(long, global = true, value_name = "DIR")]
    pub store_dir: Option<PathBuf>,

    /// Optional policy TOML providing `[policy.honeytoken]` defaults & bounds.
    #[arg(long, global = true, value_name = "FILE")]
    pub policy: Option<PathBuf>,

    #[command(subcommand)]
    pub command: HoneyCmd,
}

#[derive(Subcommand)]
pub enum HoneyCmd {
    /// Deploy a new synthetic honeytoken decoy.
    Deploy {
        /// Artifact kind: http_canary, dns_canary, env_credential, aws_credential, api_key,
        /// ssh_key, custom_file.
        #[arg(long)]
        kind: String,
        /// Human-readable placement label.
        #[arg(long)]
        label: String,
        /// Path to plant a decoy file (required for file-backed kinds).
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// Base HTTP callback URL (overrides `[policy.honeytoken].callback_base_url` when no policy is passed).
        #[arg(long, value_name = "URL")]
        callback_base_url: Option<String>,
        /// Base DNS canary domain (overrides `[policy.honeytoken].canary_domain` when no policy is passed).
        #[arg(long, value_name = "DOMAIN")]
        canary_domain: Option<String>,
        /// Custom template file path for `custom_file` decoys.
        #[arg(long, value_name = "FILE")]
        template: Option<PathBuf>,
        /// Optional MITRE ATT&CK technique IDs (repeatable).
        #[arg(long = "mitre")]
        mitre_techniques: Vec<String>,
        /// Optional engagement identifier.
        #[arg(long)]
        engagement: Option<String>,
        /// Optional placement notes.
        #[arg(long)]
        notes: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List deployed honeytokens and their trip counts.
    List {
        /// Filter by status (`active`, `triggered`, `retired`).
        #[arg(long)]
        status: Option<String>,
        /// Filter by artifact kind.
        #[arg(long)]
        kind: Option<String>,
        /// Filter by engagement ID.
        #[arg(long)]
        engagement: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect recorded trips for one or all live honeytokens.
    Check {
        /// Specific honeytoken ID to inspect (omit for all live tokens).
        #[arg(long)]
        id: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run the embedded zero-fingerprint HTTP callback listener for deployed canaries.
    Watch {
        /// Socket address to bind (default `127.0.0.1:8787`).
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        /// Decoy HTTP response status returned for all requests (default `200`).
        #[arg(long, default_value_t = 200)]
        response_status: u16,
        /// Decoy HTTP response body returned for all requests.
        #[arg(long, default_value = r#"{"status":"ok"}"#)]
        response_body: String,
        /// Decoy HTTP Content-Type header.
        #[arg(long, default_value = "application/json")]
        response_content_type: String,
        /// Optional outbound webhook URL posted with the JSON trigger event on each canary trip.
        #[arg(long, value_name = "URL")]
        wake_webhook: Option<String>,
        /// Optional declarative `bee` workflow TOML to invoke (`bee workflow run <PATH>`) on trip.
        #[arg(long, value_name = "PATH")]
        wake_workflow: Option<PathBuf>,
        /// Emit typed ADR-0004 NDJSON events on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Generate and print detection rules for one or all live honeytokens.
    ExportRules {
        /// Specific honeytoken ID (omit to export rules for all live tokens).
        #[arg(long)]
        id: Option<String>,
        /// Logical telemetry source name (e.g. `cloudtrail`, `dns`, `app_logs`).
        #[arg(long, default_value = "telemetry")]
        source: String,
        /// Export format: `sigma`, `loki`, or `elastic`.
        #[arg(long, value_enum, default_value_t = CliExportFormat::Sigma)]
        format: CliExportFormat,
    },
    /// Retire a deployed honeytoken (checking SHA-256 integrity before removing planted files).
    Retire {
        /// ID of the honeytoken to retire.
        id: String,
        /// Remove the file and retire even if SHA-256 tamper was detected.
        #[arg(long)]
        force: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExportFormat {
    Sigma,
    Loki,
    Elastic,
}

impl From<CliExportFormat> for RuleExportFormat {
    fn from(fmt: CliExportFormat) -> Self {
        match fmt {
            CliExportFormat::Sigma => RuleExportFormat::Sigma,
            CliExportFormat::Loki => RuleExportFormat::Loki,
            CliExportFormat::Elastic => RuleExportFormat::Elastic,
        }
    }
}

pub fn main(args: HoneyArgs) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("bee honey: failed to initialize async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    rt.block_on(run(args))
}

async fn run(args: HoneyArgs) -> ExitCode {
    let workdir = std::env::current_dir().unwrap_or_default();
    let store_dir = args
        .store_dir
        .unwrap_or_else(|| default_store_dir(&workdir));
    let store = match SqliteHoneytokenStore::open(&store_dir) {
        Ok(s) => Arc::new(s) as Arc<dyn HoneytokenStore>,
        Err(e) => {
            eprintln!("bee honey: {e}");
            return ExitCode::from(1);
        }
    };

    let policy_from_file = match &args.policy {
        Some(path) => match bee_core::Policy::from_path(path) {
            Ok(p) => match p.honeytoken {
                Some(ht) => Some(ht),
                None => {
                    eprintln!(
                        "bee honey: policy '{}' declares no [policy.honeytoken] section",
                        path.display()
                    );
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                eprintln!("bee honey: failed to load policy '{}': {e}", path.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let project_root =
        (!workdir.as_os_str().is_empty()).then(|| workdir.to_string_lossy().into_owned());
    let session_id = format!("cli-{}", std::process::id());

    match args.command {
        HoneyCmd::Deploy {
            kind,
            label,
            path,
            callback_base_url,
            canary_domain,
            template,
            mitre_techniques,
            engagement,
            notes,
            json,
        } => {
            let parsed_kind = match HoneytokenKind::from_str(&kind) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("bee honey deploy: {e}");
                    return ExitCode::from(2);
                }
            };
            let custom_content = match template {
                Some(tpath) => match std::fs::read_to_string(&tpath) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        eprintln!(
                            "bee honey deploy: failed to read template '{}': {e}",
                            tpath.display()
                        );
                        return ExitCode::from(1);
                    }
                },
                None => None,
            };

            let policy = match policy_from_file {
                Some(p) => p,
                None => {
                    let mut allowed_paths = Vec::new();
                    if let Some(p) = &path {
                        allowed_paths.push(p.clone());
                    }
                    let p = HoneytokenPolicy {
                        allowed_paths,
                        allowed_kinds: Vec::new(),
                        callback_base_url,
                        canary_domain,
                        max_active: None,
                        allow_http_listener: true,
                    };
                    if let Err(e) = p.validate() {
                        eprintln!("bee honey deploy: {e}");
                        return ExitCode::from(2);
                    }
                    p
                }
            };

            let runtime =
                HoneytokenRuntime::new(policy, store, session_id).with_project_root(project_root);
            match runtime
                .deploy(
                    DeployRequest {
                        kind: parsed_kind,
                        label,
                        deploy_path: path,
                        custom_content,
                        mitre_techniques,
                        engagement_id: engagement,
                        notes,
                    },
                    None,
                )
                .await
            {
                Ok(outcome) => {
                    if json {
                        match serde_json::to_string_pretty(&outcome) {
                            Ok(s) => println!("{s}"),
                            Err(e) => {
                                eprintln!("bee honey deploy: JSON encode failed: {e}");
                                return ExitCode::from(1);
                            }
                        }
                    } else {
                        let rec = &outcome.record;
                        println!("Deployed honeytoken {} ({})", rec.id, rec.kind);
                        println!("  label:        {}", rec.label);
                        println!("  match_needle: {}", rec.match_needle);
                        println!("  rule_id:      {}", rec.rule_id);
                        if let Some(p) = &rec.deployed_path {
                            println!("  path:         {p}");
                        }
                        if let Some(u) = &rec.callback_url {
                            println!("  callback_url: {u}");
                        }
                        if let Some(d) = &rec.dns_hostname {
                            println!("  dns_hostname: {d}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("bee honey deploy: {e}");
                    ExitCode::from(1)
                }
            }
        }
        HoneyCmd::List {
            status,
            kind,
            engagement,
            json,
        } => {
            let status_filter = match status {
                Some(s) => match HoneytokenStatus::from_str(&s) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!("bee honey list: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };
            let kind_filter = match kind {
                Some(k) => match HoneytokenKind::from_str(&k) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!("bee honey list: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };
            let runtime =
                HoneytokenRuntime::new(policy_from_file.unwrap_or_default(), store, session_id);
            let filter = HoneytokenFilter {
                status: status_filter,
                kind: kind_filter,
                engagement_id: engagement,
                session_id: None,
            };
            match runtime.list(&filter).await {
                Ok(items) => {
                    if json {
                        let payload: Vec<_> = items
                            .iter()
                            .map(|(rec, trips)| {
                                serde_json::json!({ "record": rec, "trip_count": trips })
                            })
                            .collect();
                        if let Ok(s) = serde_json::to_string_pretty(&payload) {
                            println!("{s}");
                        }
                    } else if items.is_empty() {
                        println!("No honeytokens found.");
                    } else {
                        for (rec, trips) in &items {
                            let target = rec
                                .deployed_path
                                .as_deref()
                                .or(rec.callback_url.as_deref())
                                .or(rec.dns_hostname.as_deref())
                                .unwrap_or("-");
                            println!(
                                "{}  {:9}  {:14}  trips={:<3}  {}  ({})",
                                rec.id, rec.status, rec.kind, trips, rec.label, target
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("bee honey list: {e}");
                    ExitCode::from(1)
                }
            }
        }
        HoneyCmd::Check { id, json } => {
            let runtime =
                HoneytokenRuntime::new(policy_from_file.unwrap_or_default(), store, session_id);
            match runtime
                .check(CheckRequest {
                    honeytoken_id: id,
                    query_siem: false,
                    siem_backend: None,
                    siem_sources: Vec::new(),
                    window_secs: None,
                })
                .await
            {
                Ok(outcome) => {
                    if json {
                        if let Ok(s) = serde_json::to_string_pretty(&outcome) {
                            println!("{s}");
                        }
                    } else {
                        println!(
                            "Checked {} honeytoken(s): {} triggered, {} trip(s).",
                            outcome.checked_tokens,
                            outcome.triggered_tokens,
                            outcome.trips.len()
                        );
                        for t in &outcome.trips {
                            println!(
                                "  [{}] {} token={} ip={} {}",
                                t.channel,
                                t.detected_at,
                                t.honeytoken_id,
                                t.source_ip.as_deref().unwrap_or("-"),
                                t.summary
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("bee honey check: {e}");
                    ExitCode::from(1)
                }
            }
        }
        HoneyCmd::Watch {
            bind,
            response_status,
            response_body,
            response_content_type,
            wake_webhook,
            wake_workflow,
            json,
        } => {
            if let Some(pol) = &policy_from_file {
                if !pol.allow_http_listener {
                    eprintln!(
                        "bee honey watch: policy forbids HTTP listener ([policy.honeytoken].allow_http_listener = false)"
                    );
                    return ExitCode::from(2);
                }
            }
            let cfg = ListenerConfig {
                bind,
                response_status,
                response_body,
                response_content_type,
                wake_webhook,
                ..ListenerConfig::default()
            };
            let listener = match HoneytokenListener::start(cfg, store).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("bee honey watch: {e}");
                    return ExitCode::from(1);
                }
            };
            let bound = listener.local_addr();
            if json {
                let ev = HoneytokenEvent::ListenerStarted {
                    bind_addr: bound.to_string(),
                    timestamp: bee::honeytoken::now_rfc3339(),
                };
                if let Ok(line) = serde_json::to_string(&ev) {
                    println!("{line}");
                }
            } else {
                eprintln!(
                    "Listening for honeytoken callbacks on http://{bound} (Ctrl-C to stop)..."
                );
            }

            let mut rx = listener.subscribe();
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        break;
                    }
                    msg = rx.recv() => {
                        match msg {
                            Ok(event) => {
                                if json {
                                    if let Ok(line) = serde_json::to_string(&event) {
                                        println!("{line}");
                                    }
                                } else if let HoneytokenEvent::Triggered {
                                    honeytoken_id,
                                    trip_id,
                                    channel,
                                    label,
                                    source_ip,
                                    summary,
                                    timestamp,
                                } = &event {
                                    println!(
                                        "[{timestamp}] ALERT honeytoken={honeytoken_id} trip={trip_id} \
                                         channel={channel} label=\"{label}\" ip={} :: {summary}",
                                        source_ip.as_deref().unwrap_or("-")
                                    );
                                }
                                if let (Some(wf_path), HoneytokenEvent::Triggered { honeytoken_id, trip_id, .. }) =
                                    (&wake_workflow, &event)
                                {
                                    spawn_wake_workflow(wf_path, honeytoken_id, trip_id);
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            listener.shutdown().await;
            ExitCode::SUCCESS
        }
        HoneyCmd::ExportRules { id, source, format } => {
            let runtime = HoneytokenRuntime::new(
                policy_from_file.unwrap_or_default(),
                store.clone(),
                session_id,
            );
            let ids: Vec<String> = if let Some(id) = id {
                vec![id]
            } else {
                match store.list(&HoneytokenFilter::default()).await {
                    Ok(records) => records
                        .into_iter()
                        .filter(|r| r.status.is_live())
                        .map(|r| r.id)
                        .collect(),
                    Err(e) => {
                        eprintln!("bee honey export-rules: {e}");
                        return ExitCode::from(1);
                    }
                }
            };
            if ids.is_empty() {
                eprintln!("bee honey export-rules: no live honeytokens found");
                return ExitCode::SUCCESS;
            }
            for (idx, token_id) in ids.iter().enumerate() {
                match runtime
                    .export_rule(token_id, &source, format.into(), None)
                    .await
                {
                    Ok(exported) => {
                        if idx > 0 {
                            println!("---");
                        }
                        println!("{}", exported.exported.content);
                    }
                    Err(e) => {
                        eprintln!("bee honey export-rules ({token_id}): {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        HoneyCmd::Retire { id, force, json } => {
            let runtime =
                HoneytokenRuntime::new(policy_from_file.unwrap_or_default(), store, session_id);
            match runtime.retire(&id, force, None).await {
                Ok(outcome) => {
                    if json {
                        if let Ok(s) = serde_json::to_string_pretty(&outcome) {
                            println!("{s}");
                        }
                    } else if !outcome.retired && outcome.tampered {
                        eprintln!(
                            "TAMPER DETECTED on {} ({}): decoy file was modified on disk. \
                             Recorded file_tamper trip and kept file intact. Re-run with --force \
                             to remove.",
                            outcome.record.id, outcome.record.label
                        );
                        return ExitCode::from(3);
                    } else {
                        println!(
                            "Retired honeytoken {} ({}) [file_removed={}, tampered={}]",
                            outcome.record.id,
                            outcome.record.label,
                            outcome.file_removed,
                            outcome.tampered
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("bee honey retire: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn spawn_wake_workflow(workflow_path: &std::path::Path, honeytoken_id: &str, trip_id: &str) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let wf = workflow_path.to_path_buf();
    let hid = honeytoken_id.to_string();
    let tid = trip_id.to_string();
    tokio::spawn(async move {
        let _ = tokio::process::Command::new(exe)
            .arg("workflow")
            .arg("run")
            .arg(&wf)
            .env("BEE_HONEYTOKEN_ID", hid)
            .env("BEE_HONEYTOKEN_TRIP_ID", tid)
            .status()
            .await;
    });
}
