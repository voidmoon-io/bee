//! Purple M2 end-to-end integration tests:
//! - Canonical field-mapping translation & non-destructive row normalization via `bee siem-worker`
//! - `siem_rule_test` replay verdicts (`verified`, `noisy`, `missed`, `weak_join`, `true_positive_only`)
//! - `siem_rule_export` for portable Sigma YAML and backend-native Loki Ruler YAML
//! - `siem_coverage` classification (`telemetry_blindspot`, `telemetry_only`, `detection_verified`)
//! - `record_finding` citing `siem:<observation-id>` + `siem_rule_test` / `siem_coverage` receipts
//! - Cross-session, same-control, mismatched-receipt, and `CapabilityUnsupported` fail-closed guards
//! - Offline validation of `specs/028-purple-m2/` and `skills/purple-detect/SKILL.md`

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bee::evidence::EvidenceStore;
use bee::findings::{fold, Impact, Ledger};
use bee::provider::{Provenance, ToolCall};
use bee::sandbox::{CallContext, CallOrigin, EnvOverlay, Sandbox};
use bee::siem::runtime::SiemRuntime;
use bee::siem::session::{prepare_for, start, SiemEnforcement};
use bee::siem::store::{InMemoryObservationStore, ObservationStore};
use bee::siem::store_sqlite::SqliteObservationStore;
use bee::siem::{
    BackendCapabilities, JoinKind, JoinMeta, LogSource, MockBackend, Observation, ObservationId,
    QueryWindow, TelemetryBackend, TypedQuery,
};
use bee::siem_config::{
    LogParserKind, SiemAuthConfig, SiemBackendConfig, SiemBackendKind, SiemConfig, SiemSourceConfig,
};
use bee::skills::SkillRegistry;
use bee::tools::{ToolDeps, ToolRegistry, ToolResult};
use bee::Scenario;
use bee_core::Policy;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn loki_stream_response(json_line: &str) -> String {
    let escaped = serde_json::to_string(json_line).unwrap();
    format!(
        r#"{{"status":"success","data":{{"resultType":"streams","result":[{{"stream":{{"namespace":"kube-system","app":"tetragon","container":"export-stdout"}},"values":[["1765454405000000000",{escaped}]]}}],"stats":{{"summary":{{"totalBytesProcessed":2048}}}}}}}}"#
    )
}

fn call(id: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
        signature: None,
    }
}

fn set_ctx(sandbox: &mut Sandbox, call_id: &str, turn: u32) {
    sandbox.set_call_context(Some(CallContext {
        call_id: call_id.into(),
        turn,
        origin: CallOrigin::Tool,
    }));
}

fn parse_tool_json(content: &str) -> serde_json::Value {
    let body = content.find('{').map(|i| &content[i..]).unwrap_or(content);
    serde_json::from_str(body).unwrap_or_else(|e| panic!("failed parsing JSON ({e}):\n{content}"))
}

fn obs_id_from_result(res: &ToolResult) -> String {
    match &res.provenance {
        Provenance::Remote { source } => source
            .strip_prefix("siem:")
            .unwrap_or_else(|| panic!("expected siem:<id> provenance, got {source}"))
            .to_string(),
        other => panic!("expected Remote provenance from siem_query, got {other:?}"),
    }
}

fn test_policy() -> Policy {
    Policy::from_toml(
        r#"
[policy]
name = "purple-m2-test"
mode = "enforce"

[policy.siem]
backends = ["loki-lab"]
sources = ["tetragon.process"]
max_window = "2h"
max_rows = 100
scan_bytes = "10MiB"
"#,
    )
    .unwrap()
}

fn test_siem_config(endpoint: String) -> SiemConfig {
    let mut sources = BTreeMap::new();
    sources.insert(
        "tetragon.process".into(),
        SiemSourceConfig {
            selector: r#"{namespace="kube-system", app="tetragon", container="export-stdout"}"#
                .into(),
            parser: LogParserKind::Json,
            field_mapping: Some("tetragon-process-v1".into()),
            latency_secs: 0,
            schema_fields: vec![
                "process_exec.process.binary".into(),
                "process_exec.process.arguments".into(),
                "process_exec.process.pod.name".into(),
                "process_exec.process.pod.namespace".into(),
                "node_name".into(),
            ],
        },
    );
    let mut cfg = SiemConfig::default();
    cfg.backends.insert(
        "loki-lab".into(),
        SiemBackendConfig {
            kind: SiemBackendKind::Loki,
            endpoint,
            tenant_id: None,
            alertmanager_url: None,
            alert_index: None,
            timeout_secs: 10,
            auth: SiemAuthConfig::default(),
            sources,
        },
    );
    cfg
}

#[tokio::test]
async fn purple_m2_full_detection_engineering_loop_end_to_end() {
    let workdir = tempfile::tempdir().unwrap();
    let policy = test_policy();
    let resolver = bee_userspace::SystemResolver::current();
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_bee"));

    let evidence = EvidenceStore::new(workdir.path().join(".bee/evidence"), "m2-sess-1");
    let ledger = Ledger::at(workdir.path().join(".bee/findings"));
    let obs_store =
        Arc::new(SqliteObservationStore::open(workdir.path().join(".bee/siem")).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");
    let replies: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
    let captured_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let replies_bg = replies.clone();
        let captured_bg = captured_reqs.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let replies_c = replies_bg.clone();
                let captured_c = captured_bg.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    captured_c
                        .lock()
                        .unwrap()
                        .push(raw.lines().next().unwrap_or("").to_string());
                    let body = replies_c.lock().unwrap().pop_front().unwrap_or_else(|| {
                        r#"{"status":"success","data":{"resultType":"streams","result":[]}}"#.into()
                    });
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
    }

    let siem_cfg = test_siem_config(endpoint);
    let prepared = prepare_for(&policy, &siem_cfg, &resolver, worker_exe, |_| None)
        .unwrap()
        .expect("prepared siem");

    let mut sandbox = Sandbox::host(vec![]);
    let siem_session = start(
        prepared,
        &sandbox,
        SiemEnforcement::Advisory {
            reason: "m2 offline test".into(),
        },
    )
    .await
    .expect("start bee siem-worker");

    // Verify WorkerBackendView reflects Loki's real M2 capabilities (export_rule = true).
    let worker_view = siem_session.worker.backend("loki-lab");
    assert!(worker_view.capabilities().export_rule);
    let sources = worker_view.sources().await.unwrap();
    assert!(sources[0]
        .schema_fields
        .contains(&"process.executable".to_string()));
    assert!(sources[0]
        .schema_fields
        .contains(&"k8s.namespace".to_string()));

    let runtime = SiemRuntime::from_worker("m2-sess-1", &siem_session.worker, obs_store.clone());
    let marker_rt = runtime.clone();
    sandbox.add_env_provider(Box::new(move |call: &CallContext| {
        EnvOverlay::new(vec![(
            "BEE_ACTION_MARKER".into(),
            marker_rt.marker_for_call(&call.call_id),
        )])
        .unwrap()
    }));

    let deps = ToolDeps {
        evidence: Some(evidence.clone()),
        ledger: Some(ledger.clone()),
        run_id: Some("m2-run-1".into()),
        ..ToolDeps::default()
    }
    .with_siem(runtime.clone());
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    for name in [
        "bash",
        "siem_sources",
        "siem_query",
        "siem_rule_test",
        "siem_rule_export",
        "siem_coverage",
        "record_finding",
    ] {
        registry.register(name).expect(name);
    }

    // 1. Run benign control action & TTP action via ToolRegistry::execute (auto-records receipts + markers).
    set_ctx(&mut sandbox, "call-ctrl", 1);
    let ctrl_res = registry
        .execute(
            &call(
                "call-ctrl",
                "bash",
                json!({ "command": "echo control $BEE_ACTION_MARKER" }),
            ),
            &sandbox,
        )
        .await;
    assert!(!ctrl_res.is_error, "{}", ctrl_res.content);
    let ctrl_receipt_id = ctrl_res.receipt_id.clone().expect("ctrl receipt");
    let ctrl_marker = evidence
        .get(&ctrl_receipt_id)
        .unwrap()
        .marker
        .expect("ctrl marker");
    assert!(ctrl_res.content.contains(&ctrl_marker));

    set_ctx(&mut sandbox, "call-ttp", 2);
    let ttp_res = registry
        .execute(
            &call(
                "call-ttp",
                "bash",
                json!({ "command": "echo ttp $BEE_ACTION_MARKER" }),
            ),
            &sandbox,
        )
        .await;
    assert!(!ttp_res.is_error, "{}", ttp_res.content);
    let ttp_receipt_id = ttp_res.receipt_id.clone().expect("ttp receipt");
    let ttp_marker = evidence
        .get(&ttp_receipt_id)
        .unwrap()
        .marker
        .expect("ttp marker");

    // Seed Loki replies: first for benign control query, second for TTP query.
    let ctrl_event = json!({
        "node_name": "talos-worker-1",
        "process_exec": {
            "process": {
                "binary": "/bin/echo",
                "arguments": "control-ok",
                "pod": {
                    "name": format!("bee-ctrl-{ctrl_marker}"),
                    "namespace": "sandbox-range"
                }
            }
        }
    })
    .to_string();
    let ttp_event = json!({
        "node_name": "talos-worker-1",
        "process_exec": {
            "process": {
                "binary": "/bin/cat",
                "arguments": "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "pod": {
                    "name": format!("bee-pt-{ttp_marker}"),
                    "namespace": "sandbox-range"
                }
            }
        }
    })
    .to_string();
    {
        let mut q = replies.lock().unwrap();
        q.push_back(loki_stream_response(&ctrl_event));
        q.push_back(loki_stream_response(&ttp_event));
    }

    // 2. Query control & TTP via `siem_query` using canonical field names.
    set_ctx(&mut sandbox, "call-q-ctrl", 3);
    let q_ctrl = registry
        .execute(
            &call(
                "call-q-ctrl",
                "siem_query",
                json!({
                    "source": "tetragon.process",
                    "action_receipt_id": ctrl_receipt_id,
                    "start": "2026-12-11T11:59:00Z",
                    "end": "2026-12-11T12:05:00Z",
                    "filters": [
                        { "field": "k8s.namespace", "op": "eq", "value": "sandbox-range" },
                        { "field": "_line", "op": "contains", "value": ctrl_marker }
                    ]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!q_ctrl.is_error, "{}", q_ctrl.content);
    let ctrl_obs_id = obs_id_from_result(&q_ctrl);

    set_ctx(&mut sandbox, "call-q-ttp", 4);
    let q_ttp = registry
        .execute(
            &call(
                "call-q-ttp",
                "siem_query",
                json!({
                    "source": "tetragon.process",
                    "action_receipt_id": ttp_receipt_id,
                    "start": "2026-12-11T11:59:00Z",
                    "end": "2026-12-11T12:05:00Z",
                    "filters": [
                        { "field": "process.executable", "op": "eq", "value": "/bin/cat" },
                        { "field": "k8s.namespace", "op": "eq", "value": "sandbox-range" },
                        { "field": "_line", "op": "contains", "value": ttp_marker }
                    ]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!q_ttp.is_error, "{}", q_ttp.content);
    let ttp_obs_id = obs_id_from_result(&q_ttp);

    // Verify canonical fields were translated in outbound LogQL and normalized onto stored rows!
    {
        let reqs = captured_reqs.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs[1].contains("process_exec_process_binary")
                && reqs[1].contains("process_exec_process_pod_namespace"),
            "expected canonical fields translated to LogQL JSON labels, got: {}",
            reqs[1]
        );
    }
    let persisted_ttp = obs_store
        .get_observation(&ObservationId::new(&ttp_obs_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted_ttp.join.kind, JoinKind::HarnessMarker);
    assert_eq!(
        persisted_ttp.rows[0].fields.get("process.executable"),
        Some(&json!("/bin/cat"))
    );
    assert_eq!(
        persisted_ttp.rows[0].fields.get("k8s.namespace"),
        Some(&json!("sandbox-range"))
    );
    assert_eq!(
        persisted_ttp.rows[0].fields.get("host.name"),
        Some(&json!("talos-worker-1"))
    );

    // 3. Initial coverage assessment -> `telemetry_only`.
    set_ctx(&mut sandbox, "call-cov-1", 5);
    let cov_init_res = registry
        .execute(
            &call(
                "call-cov-1",
                "siem_coverage",
                json!({
                    "action_receipt_id": ttp_receipt_id,
                    "positive_observation_id": ttp_obs_id
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!cov_init_res.is_error, "{}", cov_init_res.content);
    let cov_init_json = parse_tool_json(&cov_init_res.content);
    assert_eq!(cov_init_json["coverage_state"], "telemetry_only");

    // 4. Too-broad rule -> `noisy` because it fires on the benign control too.
    let noisy_rule = json!({
        "id": "purple-too-broad",
        "title": "Any process in sandbox-range",
        "source": "tetragon.process",
        "severity": "medium",
        "all_of": [
            { "field": "k8s.namespace", "op": "eq", "value": "sandbox-range" }
        ]
    });
    set_ctx(&mut sandbox, "call-rule-noisy", 6);
    let noisy_res = registry
        .execute(
            &call(
                "call-rule-noisy",
                "siem_rule_test",
                json!({
                    "rule": noisy_rule,
                    "positive_observation_id": ttp_obs_id,
                    "control_observation_id": ctrl_obs_id
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!noisy_res.is_error, "{}", noisy_res.content);
    let noisy_json = parse_tool_json(&noisy_res.content);
    assert_eq!(noisy_json["verdict"], "noisy");

    // 5. Tightened canonical rule -> `verified` (TP=1, FP=0) + durable receipt.
    let good_rule = json!({
        "id": "purple-sa-token-read",
        "title": "Workload pod reads Kubernetes service account token",
        "description": "Detects pods reading mounted SA tokens in non-system namespaces.",
        "source": "tetragon.process",
        "severity": "high",
        "mitre_techniques": ["T1552.007"],
        "all_of": [
            {
                "field": "process.args",
                "op": "contains",
                "value": "/var/run/secrets/kubernetes.io/serviceaccount/token"
            },
            { "field": "k8s.namespace", "op": "eq", "value": "sandbox-range" }
        ],
        "any_of": [
            { "field": "process.executable", "op": "contains", "value": "cat" },
            { "field": "process.executable", "op": "contains", "value": "sh" }
        ],
        "none_of": [
            { "field": "k8s.pod.name", "op": "prefix", "value": "kube-proxy" }
        ],
        "threshold": 1,
        "window_secs": 300
    });
    set_ctx(&mut sandbox, "call-rule-good", 7);
    let rule_test_res = registry
        .execute(
            &call(
                "call-rule-good",
                "siem_rule_test",
                json!({
                    "rule": good_rule,
                    "positive_observation_id": ttp_obs_id,
                    "control_observation_id": ctrl_obs_id
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!rule_test_res.is_error, "{}", rule_test_res.content);
    let rule_test_json = parse_tool_json(&rule_test_res.content);
    assert_eq!(rule_test_json["verdict"], "verified");
    assert_eq!(rule_test_json["report"]["positive_matched_rows"], 1);
    assert_eq!(rule_test_json["report"]["control_matched_rows"], 0);
    let rule_test_receipt_id = rule_test_res
        .receipt_id
        .clone()
        .expect("siem_rule_test receipt");

    // 6. Re-assess coverage with verified `siem_rule_test` receipt -> `detection_verified`.
    set_ctx(&mut sandbox, "call-cov-2", 8);
    let cov_verified_res = registry
        .execute(
            &call(
                "call-cov-2",
                "siem_coverage",
                json!({
                    "action_receipt_id": ttp_receipt_id,
                    "positive_observation_id": ttp_obs_id,
                    "rule_test_receipt_id": rule_test_receipt_id
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!cov_verified_res.is_error, "{}", cov_verified_res.content);
    let cov_verified_json = parse_tool_json(&cov_verified_res.content);
    assert_eq!(cov_verified_json["coverage_state"], "detection_verified");
    let cov_receipt_id = cov_verified_res
        .receipt_id
        .clone()
        .expect("siem_coverage receipt");

    // 7. Export verified rule to Sigma YAML and Loki Ruler YAML (via live `bee siem-worker`).
    set_ctx(&mut sandbox, "call-exp-sigma", 9);
    let sigma_res = registry
        .execute(
            &call(
                "call-exp-sigma",
                "siem_rule_export",
                json!({ "rule": good_rule, "format": "sigma" }),
            ),
            &sandbox,
        )
        .await;
    assert!(!sigma_res.is_error, "{}", sigma_res.content);
    let sigma_json = parse_tool_json(&sigma_res.content);
    assert_eq!(sigma_json["format"], "sigma_yaml");
    assert!(sigma_json["content"]
        .as_str()
        .unwrap()
        .contains("attack.t1552.007"));

    set_ctx(&mut sandbox, "call-exp-loki", 10);
    let loki_exp_res = registry
        .execute(
            &call(
                "call-exp-loki",
                "siem_rule_export",
                json!({ "rule": good_rule, "format": "backend" }),
            ),
            &sandbox,
        )
        .await;
    assert!(!loki_exp_res.is_error, "{}", loki_exp_res.content);
    let loki_exp_json = parse_tool_json(&loki_exp_res.content);
    assert_eq!(loki_exp_json["format"], "loki_ruler_yaml");
    assert_eq!(loki_exp_json["backend"], "loki-lab");
    let loki_yaml = loki_exp_json["content"].as_str().unwrap();
    assert!(loki_yaml.contains("Bee_purple_sa_token_read"));
    assert!(loki_yaml.contains("process_exec_process_arguments=~"));

    // 8. Record finding citing `siem:<obs-id>` + receipts -> verify folded ledger summaries.
    set_ctx(&mut sandbox, "call-rec", 11);
    let rec_res = registry
        .execute(
            &call(
                "call-rec",
                "record_finding",
                json!({
                    "path": "k8s/sandbox-range/sa-token-detection",
                    "class": "detection-coverage",
                    "title": "Service account token read telemetry verified with candidate detection rule",
                    "evidence": "Tetragon process_exec observed SA token read in sandbox-range; rule purple-sa-token-read passed positive + control replay and exported to Sigma + Loki Ruler.",
                    "rule_id": "purple-sa-token-read",
                    "evidence_refs": [
                        format!("siem:{ttp_obs_id}"),
                        ttp_receipt_id,
                        rule_test_receipt_id,
                        cov_receipt_id
                    ]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!rec_res.is_error, "{}", rec_res.content);
    assert!(
        rec_res.content.contains("SIEM observation: siem:"),
        "{}",
        rec_res.content
    );
    assert!(!rec_res.content.contains("prose-only evidence"));

    let view = fold(&ledger).unwrap();
    assert_eq!(view.findings.len(), 1);
    let f = &view.findings[0];
    assert_eq!(f.siem_observations.len(), 1);
    assert_eq!(f.siem_observations[0].ref_id, format!("siem:{ttp_obs_id}"));
    assert_eq!(f.siem_observations[0].source, "tetragon.process");
    assert_eq!(f.siem_observations[0].row_count, 1);
    assert_eq!(f.siem_observations[0].join_kind, "harness_marker");
    assert_eq!(
        f.siem_observations[0].action_receipt_id.as_deref(),
        Some(ttp_receipt_id.as_str())
    );
    assert_eq!(f.impact, Impact::Asserted);
    let rule_rec = f
        .receipts
        .iter()
        .find(|r| r.tool == "siem_rule_test")
        .expect("siem_rule_test receipt summarized");
    assert_eq!(rule_rec.decision.as_deref(), Some("verified"));
    let cov_rec = f
        .receipts
        .iter()
        .find(|r| r.tool == "siem_coverage")
        .expect("siem_coverage receipt summarized");
    assert_eq!(cov_rec.decision.as_deref(), Some("detection_verified"));

    siem_session.shutdown().await;
}

#[tokio::test]
async fn m2_fail_closed_guards_refuse_foreign_observations_same_control_and_unsupported_export() {
    let workdir = tempfile::tempdir().unwrap();
    let policy = test_policy();
    let compiled = policy.compile_siem().unwrap().unwrap();
    let store = Arc::new(InMemoryObservationStore::new());

    // Backend explicitly does NOT support export_rule.
    let mock = Arc::new(
        MockBackend::new()
            .with_capabilities(BackendCapabilities {
                query: true,
                structured_filters: true,
                export_rule: false,
                alert_query: false,
                rule_list: false,
            })
            .with_source(LogSource {
                name: "tetragon.process".into(),
                backend: "loki-lab".into(),
                schema_fields: vec!["process.executable".into()],
                field_mapping_ref: Some("tetragon-v1".into()),
                latency_secs: 0,
            }),
    );
    let mut backends: BTreeMap<String, Arc<dyn TelemetryBackend>> = BTreeMap::new();
    backends.insert("loki-lab".into(), mock);

    let runtime = SiemRuntime::new("sess-own", compiled, "advisory", backends, store.clone());
    let evidence = EvidenceStore::new(workdir.path().join(".bee/evidence"), "sess-own");
    let ledger = Ledger::at(workdir.path().join(".bee/findings"));
    let sandbox = Sandbox::host(vec![]);

    let window = QueryWindow::from_rfc3339("2026-12-11T12:00:00Z", "2026-12-11T12:05:00Z").unwrap();

    let action_call = call("call-a", "bash", json!({ "command": "true" }));
    let action_receipt = evidence
        .record(&action_call, &ToolResult::ok("ok"))
        .unwrap();

    store
        .put_observation(Observation {
            id: ObservationId::new("O-empty-own").unwrap(),
            session_id: "sess-own".into(),
            engagement_id: None,
            call_id: "c1".into(),
            action_receipt_id: Some(action_receipt.clone()),
            backend: "loki-lab".into(),
            source: "tetragon.process".into(),
            query: TypedQuery {
                backend: "loki-lab".into(),
                source: "tetragon.process".into(),
                filters: vec![],
                window: window.clone(),
                limit: 10,
            },
            rows: vec![],
            truncated: false,
            bytes_scanned: 0,
            join: JoinMeta {
                kind: JoinKind::TimeWindow,
                key: None,
                detail: None,
            },
            links: vec![],
            created_at: "2026-12-11T12:01:00Z".into(),
        })
        .await
        .unwrap();

    store
        .put_observation(Observation {
            id: ObservationId::new("O-foreign").unwrap(),
            session_id: "sess-other".into(),
            engagement_id: None,
            call_id: "c2".into(),
            action_receipt_id: None,
            backend: "loki-lab".into(),
            source: "tetragon.process".into(),
            query: TypedQuery {
                backend: "loki-lab".into(),
                source: "tetragon.process".into(),
                filters: vec![],
                window,
                limit: 10,
            },
            rows: vec![],
            truncated: false,
            bytes_scanned: 0,
            join: JoinMeta::default(),
            links: vec![],
            created_at: "2026-12-11T12:01:00Z".into(),
        })
        .await
        .unwrap();

    let deps = ToolDeps {
        evidence: Some(evidence.clone()),
        ledger: Some(ledger),
        run_id: Some("run-1".into()),
        ..ToolDeps::default()
    }
    .with_siem(runtime);
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    for name in [
        "siem_rule_test",
        "siem_rule_export",
        "siem_coverage",
        "record_finding",
    ] {
        registry.register(name).expect(name);
    }

    let rule = json!({
        "id": "r1",
        "title": "Test rule",
        "source": "tetragon.process",
        "all_of": [{ "field": "process.executable", "op": "eq", "value": "/bin/cat" }]
    });

    // 1. Foreign observation refused in siem_rule_test.
    let res = registry
        .execute(
            &call(
                "t1",
                "siem_rule_test",
                json!({
                    "rule": rule,
                    "positive_observation_id": "O-foreign"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(res.is_error);
    assert!(res.content.contains("different session"), "{}", res.content);

    // 2. Same observation used as both positive and control is refused.
    let res = registry
        .execute(
            &call(
                "t2",
                "siem_rule_test",
                json!({
                    "rule": rule,
                    "positive_observation_id": "O-empty-own",
                    "control_observation_id": "O-empty-own"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(res.is_error);
    assert!(res.content.contains("distinct"), "{}", res.content);

    // 3. Backend export fails closed with CapabilityUnsupported when export_rule = false.
    let res = registry
        .execute(
            &call(
                "t3",
                "siem_rule_export",
                json!({ "rule": rule, "format": "backend" }),
            ),
            &sandbox,
        )
        .await;
    assert!(res.is_error);
    assert!(
        res.content.contains("did not run:") && res.content.contains("export_rule"),
        "{}",
        res.content
    );

    // 4. Empty completed observation -> `telemetry_blindspot`.
    let res = registry
        .execute(
            &call(
                "t4",
                "siem_coverage",
                json!({
                    "action_receipt_id": action_receipt,
                    "positive_observation_id": "O-empty-own"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!res.is_error, "{}", res.content);
    let cov = parse_tool_json(&res.content);
    assert_eq!(cov["coverage_state"], "telemetry_blindspot");

    // 5. Foreign observation refused by record_finding.
    let res = registry
        .execute(
            &call(
                "t5",
                "record_finding",
                json!({
                    "path": "k8s/test",
                    "class": "detection-gap",
                    "title": "Should fail foreign obs",
                    "evidence": "Testing cross-session refusal.",
                    "evidence_refs": ["siem:O-foreign"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(res.is_error);
    assert!(res.content.contains("different session"), "{}", res.content);

    // 6. Wrong tool receipt passed as `rule_test_receipt_id` is refused.
    let res = registry
        .execute(
            &call(
                "t6",
                "siem_coverage",
                json!({
                    "action_receipt_id": action_receipt,
                    "positive_observation_id": "O-empty-own",
                    "rule_test_receipt_id": action_receipt
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(res.is_error);
    assert!(
        res.content.contains("expected 'siem_rule_test'"),
        "{}",
        res.content
    );
}

#[test]
fn purple_m2_spec_and_skill_validate_cleanly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let m2_dir = root.join("specs/028-purple-m2");

    let policy = Policy::from_path(&m2_dir.join("lab-policy.toml")).expect("m2 lab policy parses");
    assert!(policy.compile_siem().unwrap().is_some());

    let scenario =
        Scenario::from_path(&m2_dir.join("lab-scenario.toml")).expect("m2 lab scenario parses");
    assert_eq!(scenario.id, "purple-m2-lab-sa-token-detection");
    for tool in [
        "siem_sources",
        "siem_await",
        "siem_query",
        "siem_rule_test",
        "siem_rule_export",
        "siem_coverage",
        "record_finding",
    ] {
        assert!(
            scenario.tools.contains(&tool.to_string()),
            "scenario missing expected tool '{tool}'"
        );
    }

    let skills = SkillRegistry::discover(&[root.join("skills")]);
    assert!(
        skills.get("purple-detect").is_some(),
        "purple-detect skill should be discovered under skills/"
    );
}
