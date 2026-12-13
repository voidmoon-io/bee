//! Purple M3/M4 end-to-end integration tests:
//! - `ElasticBackend` HTTP `_search` Query DSL, auth header isolation, 3-state error mapping,
//!   custom/enterprise field profiles, and Watcher JSON export (direct + via `bee siem-worker`)
//! - Loki `logfmt` parsing, Ruler `list_rules`, Alertmanager `list_alerts` + worker egress scope
//! - `siem_rule_test` with `sigma_yaml` import, `group_by`, multi-control FP testing
//! - `SqliteObservationStore` v1 -> v2 schema migration + persistent `rule_tests` & `coverage_records`
//! - `siem_list`, `siem_coverage_matrix` (summary + ATT&CK Navigator v4.5 JSON), `siem_alerts`
//! - Structured `ToolResult.data` on `siem_query`, `siem_get`, `siem_list`, `siem_coverage_matrix`,
//!   and `siem_alerts`

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bee::evidence::EvidenceStore;
use bee::provider::{Provenance, ToolCall};
use bee::sandbox::{CallContext, CallOrigin, EnvOverlay, Sandbox};
use bee::siem::control::ResolvedAuth;
use bee::siem::elastic::ElasticBackend;
use bee::siem::loki::LokiRequestLimits;
use bee::siem::runtime::SiemRuntime;
use bee::siem::session::{prepare_for, start, SiemEnforcement};
use bee::siem::store::ObservationStore;
use bee::siem::store_sqlite::{SqliteObservationStore, SCHEMA_VERSION};
use bee::siem::{
    CouldNotRunKind, DetectionRule, FilterOp, NativeQuery, QueryFilter, QueryWindow, RuleSeverity,
    TelemetryBackend,
};
use bee::siem_config::{
    LogParserKind, SiemAuthConfig, SiemBackendConfig, SiemBackendKind, SiemConfig, SiemSourceConfig,
};
use bee::tools::{is_known_tool, sec_tool_family, ToolDeps, ToolRegistry, SIEM_TOOLS};
use bee_core::Policy;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct CapturedHttp {
    request_line: String,
    headers: BTreeMap<String, String>,
    body: String,
}

struct MockReply {
    status: u16,
    content_type: &'static str,
    body: String,
    delay: Duration,
}

impl MockReply {
    fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn yaml(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "application/yaml",
            body: body.into(),
            delay: Duration::ZERO,
        }
    }
}

async fn spawn_mock_http(replies: Vec<MockReply>) -> (String, Arc<Mutex<Vec<CapturedHttp>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = captured.clone();
    let queue = Arc::new(Mutex::new(VecDeque::from(replies)));

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured_c = captured_bg.clone();
            let queue_c = queue.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut content_length: usize = 0;
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            header_end = Some(end);
                            let head_str = String::from_utf8_lossy(&raw[..pos]);
                            for line in head_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if raw.len() >= end + content_length {
                            break;
                        }
                    }
                }
                let end = header_end.unwrap_or(raw.len());
                let head_str = String::from_utf8_lossy(&raw[..end]);
                let mut lines = head_str.lines();
                let request_line = lines.next().unwrap_or("").to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let body = String::from_utf8_lossy(&raw[end..]).to_string();
                captured_c.lock().unwrap().push(CapturedHttp {
                    request_line,
                    headers,
                    body,
                });

                let reply = queue_c.lock().unwrap().pop_front().unwrap_or_else(|| {
                    MockReply::json(200, r#"{"hits":{"total":{"value":0},"hits":[]}}"#)
                });
                if !reply.delay.is_zero() {
                    tokio::time::sleep(reply.delay).await;
                }
                let reason = match reply.status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    429 => "Too Many Requests",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reason,
                    reply.content_type,
                    reply.body.len(),
                    reply.body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (format!("http://{addr}"), captured)
}

fn call(id: &str, name: &str, arguments: Value) -> ToolCall {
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

#[tokio::test]
async fn elastic_backend_and_worker_dsl_auth_isolation_errors_and_rule_export() {
    let secret_apikey = "ApiKey c2VjcmV0LWVsYXN0aWMtdG9rZW4=";
    let cloudtrail_hit = json!({
        "hits": {
            "total": { "value": 1, "relation": "eq" },
            "hits": [{
                "_id": "ct-doc-1",
                "_index": "logs-aws.cloudtrail-2026.12",
                "_source": {
                    "@timestamp": "2026-12-12T12:05:00Z",
                    "eventName": "StopLogging",
                    "eventSource": "cloudtrail.amazonaws.com",
                    "sourceIPAddress": "198.51.100.42",
                    "awsRegion": "us-east-1",
                    "userIdentity": { "userName": "attacker-role" }
                }
            }]
        }
    })
    .to_string();

    let es_alert_hit = json!({
        "hits": {
            "total": { "value": 1, "relation": "eq" },
            "hits": [{
                "_id": "es-alert-99",
                "_index": ".alerts-security.alerts-default",
                "_source": {
                    "@timestamp": "2026-12-12T12:05:10Z",
                    "kibana": {
                        "alert": {
                            "status": "active",
                            "severity": "high",
                            "reason": "CloudTrail StopLogging detected",
                            "rule": {
                                "name": "AWS CloudTrail Disabled",
                                "rule_id": "rule-ct-stop"
                            }
                        }
                    }
                }
            }]
        }
    })
    .to_string();

    let (endpoint, captured) = spawn_mock_http(vec![
        MockReply::json(200, cloudtrail_hit.clone()),
        MockReply::json(200, r#"{"hits":{"total":{"value":0},"hits":[]}}"#),
        MockReply::json(401, "security_exception: invalid api key"),
        MockReply::json(429, "es_rejected_execution_exception"),
        MockReply::json(400, "parsing_exception: bad dsl"),
        MockReply {
            status: 200,
            content_type: "application/json",
            body: "{}".into(),
            delay: Duration::from_secs(3),
        },
        MockReply::json(200, es_alert_hit),
    ])
    .await;

    let mut sources = BTreeMap::new();
    sources.insert(
        "aws.cloudtrail".into(),
        SiemSourceConfig {
            selector: "logs-aws.cloudtrail-*".into(),
            parser: LogParserKind::Json,
            field_mapping: Some("cloudtrail-v1".into()),
            latency_secs: 5,
            schema_fields: vec!["eventName".into()],
        },
    );
    let backend_cfg = SiemBackendConfig {
        kind: SiemBackendKind::Elastic,
        endpoint: endpoint.clone(),
        tenant_id: None,
        alertmanager_url: None,
        alert_index: Some(".alerts-security.alerts-default".into()),
        timeout_secs: 1,
        auth: SiemAuthConfig {
            header_name: Some("Authorization".into()),
            header_env: Some("BEE_TEST_ES_APIKEY".into()),
            ..Default::default()
        },
        sources,
    };

    let backend = ElasticBackend::new(
        "es-prod",
        backend_cfg.clone(),
        ResolvedAuth::Header {
            name: "Authorization".into(),
            value: secret_apikey.into(),
        },
        Some(LokiRequestLimits {
            max_window_secs: 3600,
            max_rows: 50,
        }),
        BTreeMap::new(),
    )
    .unwrap();

    let caps = backend.capabilities();
    assert!(caps.query && caps.structured_filters && caps.export_rule && caps.alert_query);
    assert!(!caps.rule_list);

    let window = QueryWindow::from_rfc3339("2026-12-12T12:00:00Z", "2026-12-12T12:30:00Z").unwrap();
    let native = NativeQuery {
        source: "aws.cloudtrail".into(),
        filters: vec![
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
        ],
    };

    // 1. Successful Elastic query normalizes via `cloudtrail-v1` and sends typed Query DSL + auth header.
    let page = backend.query(&native, &window, 10).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].fields["event.action"], "StopLogging");
    assert_eq!(page.rows[0].fields["user.name"], "attacker-role");
    assert_eq!(page.rows[0].fields["source.ip"], "198.51.100.42");
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].request_line,
            "POST /logs-aws.cloudtrail-*/_search HTTP/1.1"
        );
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some(secret_apikey)
        );
        let dsl: Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(dsl["size"], 10);
        assert!(reqs[0].body.contains("eventName"));
        assert!(reqs[0].body.contains("198.51.100.0/24"));
    }

    // 2. Empty completed result.
    let empty = backend.query(&native, &window, 10).await.unwrap();
    assert!(empty.rows.is_empty());

    // 3. 401 -> CouldNotRun(Unauthorized) without leaking secret.
    let err_401 = backend.query(&native, &window, 10).await.unwrap_err();
    assert!(err_401.is_could_not_run());
    assert!(!err_401.to_string().contains(secret_apikey));

    // 4. 429 -> CouldNotRun(Unreachable).
    let err_429 = backend.query(&native, &window, 10).await.unwrap_err();
    assert!(err_429.is_could_not_run());

    // 5. 400 -> Failed.
    let err_400 = backend.query(&native, &window, 10).await.unwrap_err();
    assert!(err_400.is_failed());

    // 6. Timeout -> CouldNotRun(TimedOut).
    let err_to = backend.query(&native, &window, 10).await.unwrap_err();
    assert!(matches!(
        err_to,
        bee::siem::TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::TimedOut { .. }
        }
    ));

    // 7. Policy ceiling enforced in adapter (window > 3600s -> PolicyRefused).
    let huge_win =
        QueryWindow::from_rfc3339("2026-12-12T00:00:00Z", "2026-12-12T10:00:00Z").unwrap();
    let err_pol = backend.query(&native, &huge_win, 10).await.unwrap_err();
    assert!(matches!(
        err_pol,
        bee::siem::TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { ref limit, .. }
        } if limit == "max_window"
    ));

    // 8. Live Elastic alerts via configured alert_index.
    let alerts = backend.list_alerts(Some(&window), 10).await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].id, "es-alert-99");
    assert_eq!(alerts[0].name, "AWS CloudTrail Disabled");
    assert_eq!(alerts[0].severity.as_deref(), Some("high"));

    // 9. Export Elastic Alerting / Watcher JSON.
    let rule = DetectionRule {
        id: "aws-ct-stop".into(),
        title: "CloudTrail StopLogging".into(),
        description: Some("Detects CloudTrail logging disabled".into()),
        source: "aws.cloudtrail".into(),
        severity: RuleSeverity::Critical,
        mitre_techniques: vec!["T1562.008".into()],
        all_of: vec![QueryFilter {
            field: "event.action".into(),
            op: FilterOp::Eq,
            value: Some("StopLogging".into()),
        }],
        any_of: vec![],
        none_of: vec![],
        condition: None,
        threshold: 1,
        window_secs: 300,
        group_by: vec![],
    };
    let exported = backend
        .export(&rule.to_export_request().unwrap())
        .await
        .unwrap();
    assert_eq!(exported.format, "elastic_watcher_json");
    let watcher: Value = serde_json::from_str(&exported.content).unwrap();
    assert_eq!(watcher["metadata"]["bee_rule_id"], "aws-ct-stop");
    assert_eq!(
        watcher["input"]["search"]["request"]["indices"][0],
        "logs-aws.cloudtrail-*"
    );

    // 10. End-to-end through real `bee siem-worker` subprocess with Elastic + custom field profile!
    let (worker_ep, _) = spawn_mock_http(vec![MockReply::json(
        200,
        json!({
            "hits": {
                "total": { "value": 1, "relation": "eq" },
                "hits": [{
                    "_id": "custom-1",
                    "_index": "corp-app-*",
                    "_source": {
                        "@timestamp": "2026-12-12T12:05:00Z",
                        "actor": { "login": "eve" },
                        "req": { "remote_addr": "10.9.8.7" }
                    }
                }]
            }
        })
        .to_string(),
    )])
    .await;

    let policy = Policy::from_toml(
        r#"
[policy]
name = "es-worker-test"
mode = "enforce"
[policy.siem]
backends = ["es-worker"]
sources = ["corp.app"]
max_window = "1h"
max_rows = 50
scan_bytes = "5MiB"
"#,
    )
    .unwrap();
    let mut cfg = SiemConfig::default();
    cfg.field_mappings.insert(
        "corp-custom".into(),
        BTreeMap::from([
            ("user.name".into(), vec!["actor.login".into()]),
            ("source.ip".into(), vec!["req.remote_addr".into()]),
        ]),
    );
    cfg.backends.insert(
        "es-worker".into(),
        SiemBackendConfig {
            kind: SiemBackendKind::Elastic,
            endpoint: worker_ep,
            tenant_id: None,
            alertmanager_url: None,
            alert_index: None,
            timeout_secs: 5,
            auth: SiemAuthConfig::default(),
            sources: BTreeMap::from([(
                "corp.app".into(),
                SiemSourceConfig {
                    selector: "corp-app-*".into(),
                    parser: LogParserKind::Json,
                    field_mapping: Some("corp-custom".into()),
                    latency_secs: 0,
                    schema_fields: vec![],
                },
            )]),
        },
    );
    let resolver = bee_userspace::SystemResolver::current();
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_bee"));
    let prepared = prepare_for(&policy, &cfg, &resolver, worker_exe, |_| None)
        .unwrap()
        .unwrap();
    let sandbox = Sandbox::host(vec![]);
    let sess = start(
        prepared,
        &sandbox,
        SiemEnforcement::Advisory {
            reason: "elastic worker test".into(),
        },
    )
    .await
    .unwrap();
    let view = sess.worker.backend("es-worker");
    let worker_page = view
        .query(
            &NativeQuery {
                source: "corp.app".into(),
                filters: vec![QueryFilter {
                    field: "user.name".into(),
                    op: FilterOp::Eq,
                    value: Some("eve".into()),
                }],
            },
            &window,
            10,
        )
        .await
        .unwrap();
    assert_eq!(worker_page.rows.len(), 1);
    assert_eq!(worker_page.rows[0].fields["user.name"], "eve");
    assert_eq!(worker_page.rows[0].fields["source.ip"], "10.9.8.7");
    // Backend without alert_index fails closed with CapabilityUnsupported!
    let no_alerts = view.list_alerts(None, 10).await.unwrap_err();
    assert!(matches!(
        no_alerts,
        bee::siem::TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::CapabilityUnsupported { ref feature }
        } if feature == "alert_query"
    ));
    sess.shutdown().await;
}

#[tokio::test]
async fn loki_logfmt_ruler_alertmanager_siem_alerts_and_structured_tool_data() {
    let loki_token = "loki-only-secret-token";
    let logfmt_loki_reply = json!({
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [{
                "stream": { "app": "api" },
                "values": [
                    ["1765541100000000000", "level=warn user=alice action=login_failed src_ip=10.10.1.5 status=401 marker=bee-m3-marker-1"],
                    ["1765541105000000000", "level=info user=bob action=healthcheck src_ip=10.10.1.6 status=200"]
                ]
            }],
            "stats": { "summary": { "totalBytesProcessed": 512 } }
        }
    })
    .to_string();

    let ruler_yaml = r#"
bee-purple:
  - name: auth-rules
    rules:
      - alert: Bee_auth_bruteforce
        expr: 'count_over_time(({app="api"} | logfmt | status >= 400)[5m]) >= 3'
        labels:
          severity: high
          bee_rule_id: auth-bruteforce
        annotations:
          summary: Auth failures spike
"#;

    let alertmanager_json = json!([
        {
            "fingerprint": "am-fp-001",
            "status": { "state": "active" },
            "startsAt": "2026-12-12T12:05:10Z",
            "labels": {
                "alertname": "Bee_auth_bruteforce",
                "severity": "high",
                "bee_rule_id": "auth-bruteforce"
            },
            "annotations": {
                "summary": "Auth failures spike"
            }
        },
        {
            // An always-firing alert that has nothing to do with the action.
            "fingerprint": "am-fp-watchdog",
            "status": { "state": "active" },
            "startsAt": "2026-12-12T12:01:00Z",
            "labels": { "alertname": "Watchdog", "severity": "none" },
            "annotations": {}
        }
    ])
    .to_string();

    let (loki_ep, loki_captured) = spawn_mock_http(vec![
        MockReply::json(200, logfmt_loki_reply),
        MockReply::yaml(200, ruler_yaml),
    ])
    .await;
    let (am_ep, am_captured) = spawn_mock_http(vec![MockReply::json(200, alertmanager_json)]).await;

    let policy = Policy::from_toml(
        r#"
[policy]
name = "loki-m3-m4"
mode = "enforce"
[policy.siem]
backends = ["loki-lab"]
sources = ["api.logfmt"]
max_window = "2h"
max_rows = 50
scan_bytes = "5MiB"
"#,
    )
    .unwrap();

    let mut cfg = SiemConfig::default();
    cfg.backends.insert(
        "loki-lab".into(),
        SiemBackendConfig {
            kind: SiemBackendKind::Loki,
            endpoint: loki_ep,
            tenant_id: Some("tenant-a".into()),
            alertmanager_url: Some(am_ep.clone()),
            alert_index: None,
            timeout_secs: 5,
            auth: SiemAuthConfig {
                bearer_env: Some("TEST_LOKI_M3_TOKEN".into()),
                ..Default::default()
            },
            sources: BTreeMap::from([(
                "api.logfmt".into(),
                SiemSourceConfig {
                    selector: r#"{app="api"}"#.into(),
                    parser: LogParserKind::Logfmt,
                    field_mapping: None,
                    latency_secs: 0,
                    schema_fields: vec!["level".into(), "status".into(), "src_ip".into()],
                },
            )]),
        },
    );

    let resolver = bee_userspace::SystemResolver::current();
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_bee"));
    let prepared = prepare_for(&policy, &cfg, &resolver, worker_exe, |k| {
        (k == "TEST_LOKI_M3_TOKEN").then(|| loki_token.into())
    })
    .unwrap()
    .unwrap();

    // Verify Alertmanager port was compiled into confined worker network scope!
    let am_port = cfg.backends["loki-lab"]
        .alertmanager_host_port()
        .unwrap()
        .unwrap()
        .port;
    assert!(
        prepared
            .worker_scope
            .net
            .iter()
            .any(|rule| rule.port == am_port),
        "alertmanager_url must be allowed in worker kernel scope"
    );

    let workdir = tempfile::tempdir().unwrap();
    let evidence = EvidenceStore::new(workdir.path().join(".bee/evidence"), "sess-m3");
    let obs_store =
        Arc::new(SqliteObservationStore::open(workdir.path().join(".bee/siem")).unwrap());
    let mut sandbox = Sandbox::host(vec![]);
    let siem_sess = start(
        prepared,
        &sandbox,
        SiemEnforcement::Advisory {
            reason: "m3 loki test".into(),
        },
    )
    .await
    .unwrap();

    let runtime = SiemRuntime::from_worker("sess-m3", &siem_sess.worker, obs_store.clone());
    let marker_rt = runtime.clone();
    sandbox.add_env_provider(Box::new(move |c: &CallContext| {
        EnvOverlay::new(vec![(
            "BEE_ACTION_MARKER".into(),
            marker_rt.marker_for_call(&c.call_id),
        )])
        .unwrap()
    }));

    let deps = ToolDeps {
        evidence: Some(evidence.clone()),
        ..ToolDeps::default()
    }
    .with_siem(runtime.clone());
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    for name in [
        "bash",
        "siem_query",
        "siem_get",
        "siem_alerts",
        "siem_coverage",
        "siem_rule_test",
    ] {
        registry.register(name).unwrap();
    }

    // Run a simulated action so we have a receipt with target_id for strong join.
    set_ctx(&mut sandbox, "call-act", 1);
    let act = registry
        .execute(
            &call("call-act", "bash", json!({ "command": "echo trigger" })),
            &sandbox,
        )
        .await;
    let act_receipt = act.receipt_id.clone().unwrap();

    // 1. `siem_query` parses logfmt & populates structured `ToolResult.data`!
    set_ctx(&mut sandbox, "call-q", 2);
    let q_res = registry
        .execute(
            &call(
                "call-q",
                "siem_query",
                json!({
                    "source": "api.logfmt",
                    "start": "2026-12-12T12:00:00Z",
                    "end": "2026-12-12T12:15:00Z",
                    "action_receipt_id": act_receipt,
                    "target_id": "bee-m3-marker-1",
                    "filters": [{ "field": "status", "op": "gte", "value": "400" }]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!q_res.is_error, "{}", q_res.content);
    assert!(matches!(q_res.provenance, Provenance::Remote { .. }));
    let q_data = q_res.data.as_ref().expect("siem_query structured data");
    assert_eq!(q_data["row_count"], 2);
    assert_eq!(q_data["preview_rows"][0]["fields"]["user"], "alice");
    assert_eq!(q_data["preview_rows"][0]["fields"]["status"], 401);
    let pos_obs_id = q_data["observation_id"].as_str().unwrap().to_string();

    // 2. `siem_get` populates structured `ToolResult.data` (both slice and grep).
    set_ctx(&mut sandbox, "call-get", 3);
    let get_res = registry
        .execute(
            &call(
                "call-get",
                "siem_get",
                json!({ "id": pos_obs_id, "limit": 1 }),
            ),
            &sandbox,
        )
        .await;
    assert!(!get_res.is_error, "{}", get_res.content);
    let get_data = get_res.data.as_ref().expect("siem_get structured data");
    assert_eq!(get_data["returned"], 1);
    assert_eq!(get_data["total_rows"], 2);
    assert_eq!(get_data["rows"][0]["fields"]["src_ip"], "10.10.1.5");

    // 3. `siem_alerts` (mode="rules") fetches Loki Ruler YAML rules.
    set_ctx(&mut sandbox, "call-rules", 4);
    let rules_res = registry
        .execute(
            &call("call-rules", "siem_alerts", json!({ "mode": "rules" })),
            &sandbox,
        )
        .await;
    assert!(!rules_res.is_error, "{}", rules_res.content);
    assert!(matches!(rules_res.provenance, Provenance::Remote { .. }));
    let rules_data = rules_res.data.as_ref().expect("siem_alerts rules data");
    assert_eq!(rules_data["rule_count"], 1);
    assert_eq!(rules_data["rules"][0]["id"], "auth-bruteforce");

    // 4. `siem_alerts` (mode="alerts") fetches Alertmanager alerts, persists observation ID,
    // frames Provenance::Remote, and NEVER forwards Loki's bearer token to Alertmanager!
    set_ctx(&mut sandbox, "call-alerts", 5);
    let alerts_res = registry
        .execute(
            &call(
                "call-alerts",
                "siem_alerts",
                json!({
                    "mode": "alerts",
                    "start": "2026-12-12T12:00:00Z",
                    "end": "2026-12-12T12:15:00Z",
                    "action_receipt_id": act_receipt
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!alerts_res.is_error, "{}", alerts_res.content);
    assert!(matches!(alerts_res.provenance, Provenance::Remote { .. }));
    let alerts_data = alerts_res.data.as_ref().expect("siem_alerts data");
    assert_eq!(alerts_data["alert_count"], 2);
    let alert_obs_id = alerts_data["observation_id"].as_str().unwrap().to_string();
    {
        let am_reqs = am_captured.lock().unwrap();
        assert_eq!(am_reqs.len(), 1);
        assert!(am_reqs[0].request_line.starts_with("GET /api/v2/alerts"));
        assert!(
            !am_reqs[0].headers.contains_key("authorization"),
            "must never leak Loki token to different-origin Alertmanager"
        );
    }
    {
        let loki_reqs = loki_captured.lock().unwrap();
        assert!(loki_reqs[0].headers.contains_key("authorization"));
    }

    // 5. An alert observation alone names no rule under test, so active alerts (the Watchdog
    //    included) cannot mark the action `detection_verified`.
    set_ctx(&mut sandbox, "call-cov-unbound", 6);
    let cov_res = registry
        .execute(
            &call(
                "call-cov-unbound",
                "siem_coverage",
                json!({
                    "action_receipt_id": act_receipt,
                    "positive_observation_id": pos_obs_id,
                    "alert_observation_id": alert_obs_id,
                    "mitre_techniques": ["T1110"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!cov_res.is_error, "{}", cov_res.content);
    let cov_data = cov_res.data.as_ref().unwrap();
    assert_eq!(cov_data["coverage_state"], "telemetry_only");
    assert_eq!(cov_data["assessment"]["alert_matched_rows"], 0);

    // 6. Replaying a rule the alerts do not belong to leaves the Watchdog (and the alert of a
    //    different rule) without effect.
    let rule_test = |id: &'static str| {
        json!({
            "rule": {
                "id": id,
                "title": "Auth failures spike",
                "source": "api.logfmt",
                "all_of": [{ "field": "status", "op": "gte", "value": "400" }]
            },
            "positive_observation_id": pos_obs_id
        })
    };
    let mut last_rule_test_receipt = String::new();
    for (step, rule_id, want_state, want_matched) in [
        (7, "Watchdog", "telemetry_only", 0),
        (9, "auth-bruteforce", "detection_verified", 1),
    ] {
        let rt_call = format!("call-rt-{rule_id}");
        set_ctx(&mut sandbox, &rt_call, step);
        let rt_res = registry
            .execute(
                &call(&rt_call, "siem_rule_test", rule_test(rule_id)),
                &sandbox,
            )
            .await;
        assert!(!rt_res.is_error, "{}", rt_res.content);
        // No control observation: the replay alone never verifies the detection.
        assert_eq!(
            rt_res.data.as_ref().unwrap()["verdict"],
            "true_positive_only"
        );
        let rt_receipt = rt_res.receipt_id.clone().unwrap();
        last_rule_test_receipt = rt_receipt.clone();

        let cov_call = format!("call-cov-{rule_id}");
        set_ctx(&mut sandbox, &cov_call, step + 1);
        let cov_res = registry
            .execute(
                &call(
                    &cov_call,
                    "siem_coverage",
                    json!({
                        "action_receipt_id": act_receipt,
                        "positive_observation_id": pos_obs_id,
                        "alert_observation_id": alert_obs_id,
                        "rule_test_receipt_id": rt_receipt,
                        "mitre_techniques": ["T1110"]
                    }),
                ),
                &sandbox,
            )
            .await;
        assert!(!cov_res.is_error, "{}", cov_res.content);
        let cov_data = cov_res.data.as_ref().unwrap();
        assert_eq!(cov_data["coverage_state"], want_state, "rule {rule_id}");
        assert_eq!(
            cov_data["assessment"]["alert_matched_rows"], want_matched,
            "rule {rule_id}"
        );
        assert_eq!(cov_data["assessment"]["alert_row_count"], 2);
    }

    // 11. Only an observation recorded by `siem_alerts` is alert evidence. A telemetry
    //     observation is refused however its rows look: a log line can carry
    //     `{"alert":{"rule_id":...,"starts_at":...}}` and flatten to the fields of an alert row.
    set_ctx(&mut sandbox, "call-cov-forged", 11);
    let forged = registry
        .execute(
            &call(
                "call-cov-forged",
                "siem_coverage",
                json!({
                    "action_receipt_id": act_receipt,
                    "positive_observation_id": pos_obs_id,
                    "alert_observation_id": pos_obs_id,
                    "rule_test_receipt_id": last_rule_test_receipt,
                    "mitre_techniques": ["T1110"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(forged.is_error, "{}", forged.content);
    assert!(
        forged.content.contains("is the positive observation"),
        "{}",
        forged.content
    );
    //     The alert observation is not telemetry either.
    set_ctx(&mut sandbox, "call-cov-swapped", 12);
    let swapped = registry
        .execute(
            &call(
                "call-cov-swapped",
                "siem_coverage",
                json!({
                    "action_receipt_id": act_receipt,
                    "positive_observation_id": alert_obs_id,
                    "alert_observation_id": pos_obs_id,
                    "mitre_techniques": ["T1110"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(swapped.is_error, "{}", swapped.content);
    assert!(
        swapped.content.contains("is an alert observation"),
        "{}",
        swapped.content
    );
    //     And the reserved alert source cannot be queried, so `siem_query` can never record an
    //     observation under it.
    set_ctx(&mut sandbox, "call-q-reserved", 13);
    let reserved = registry
        .execute(
            &call(
                "call-q-reserved",
                "siem_query",
                json!({
                    "source": "_alerts",
                    "start": "2026-12-12T12:00:00Z",
                    "end": "2026-12-12T12:15:00Z"
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(reserved.is_error, "{}", reserved.content);
    assert!(
        reserved.content.contains("reserved for `siem_alerts`"),
        "{}",
        reserved.content
    );

    siem_sess.shutdown().await;
}

#[tokio::test]
async fn sqlite_v1_migration_sigma_import_siem_list_and_attack_navigator_matrix() {
    // 1. Verify all 10 SIEM tools are known & map to `purple` feature family.
    assert_eq!(SIEM_TOOLS.len(), 10);
    for name in SIEM_TOOLS {
        assert!(is_known_tool(name), "{name} must be known");
        assert_eq!(sec_tool_family(name), Some("purple"), "{name}");
    }

    // 2. Create a legacy v1 SQLite database and verify clean v1 -> v2 migration.
    let workdir = tempfile::tempdir().unwrap();
    let siem_dir = workdir.path().join(".bee/siem");
    std::fs::create_dir_all(siem_dir.join("blobs")).unwrap();
    {
        let conn = rusqlite::Connection::open(siem_dir.join("index.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta (key, value) VALUES ('schema_version', '1');",
        )
        .unwrap();
    }
    let store = Arc::new(SqliteObservationStore::open(&siem_dir).unwrap());
    {
        let conn = rusqlite::Connection::open(siem_dir.join("index.sqlite")).unwrap();
        let ver: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ver, SCHEMA_VERSION.to_string());
    }

    // 3. Wire SiemRuntime + tools with mock backend.
    let policy = Policy::from_toml(
        r#"
[policy]
name = "m4-matrix"
[policy.siem]
backends = ["mock"]
sources = ["win.sysmon"]
max_window = "1h"
max_rows = 100
scan_bytes = "5MiB"
"#,
    )
    .unwrap();
    let compiled = policy.compile_siem().unwrap().unwrap();
    let mock = Arc::new(
        bee::siem::MockBackend::new().with_source(bee::siem::LogSource {
            name: "win.sysmon".into(),
            backend: "mock".into(),
            schema_fields: vec!["winlog.event_data.Image".into()],
            field_mapping_ref: Some("sysmon-v1".into()),
            latency_secs: 0,
        }),
    );
    let mut backends: BTreeMap<String, Arc<dyn TelemetryBackend>> = BTreeMap::new();
    backends.insert("mock".into(), mock);
    let rt = SiemRuntime::new("sess-m4", compiled, "advisory", backends, store.clone());
    let evidence = EvidenceStore::new(workdir.path().join(".bee/evidence"), "sess-m4");
    let mut sandbox = Sandbox::host(vec![]);

    let deps = ToolDeps {
        evidence: Some(evidence.clone()),
        ..ToolDeps::default()
    }
    .with_siem(rt.clone());
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    for name in [
        "bash",
        "siem_rule_test",
        "siem_coverage",
        "siem_list",
        "siem_coverage_matrix",
    ] {
        registry.register(name).unwrap();
    }

    // Create 3 action receipts.
    let mut receipts = Vec::new();
    for i in 1..=3 {
        set_ctx(&mut sandbox, &format!("act-{i}"), i);
        let r = registry
            .execute(
                &call(
                    &format!("act-{i}"),
                    "bash",
                    json!({ "command": format!("echo act-{i}") }),
                ),
                &sandbox,
            )
            .await;
        receipts.push(r.receipt_id.unwrap());
    }

    // Persist positive, two controls, telemetry-only, and blindspot observations directly into store.
    let win = QueryWindow::from_rfc3339("2026-12-12T12:00:00Z", "2026-12-12T12:05:00Z").unwrap();
    let make_obs =
        |id: &str, receipt: Option<&str>, rows: Vec<bee::siem::QueryRow>| bee::siem::Observation {
            id: bee::siem::ObservationId::new(id).unwrap(),
            session_id: "sess-m4".into(),
            engagement_id: None,
            call_id: "q".into(),
            action_receipt_id: receipt.map(str::to_string),
            backend: "mock".into(),
            source: "win.sysmon".into(),
            query: bee::siem::TypedQuery {
                backend: "mock".into(),
                source: "win.sysmon".into(),
                filters: vec![],
                window: win.clone(),
                limit: 50,
            },
            rows,
            truncated: false,
            bytes_scanned: 128,
            join: bee::siem::JoinMeta {
                kind: bee::siem::JoinKind::HarnessMarker,
                key: Some("bee-m4".into()),
                detail: None,
            },
            links: vec![],
            created_at: "2026-12-12T12:05:00Z".into(),
        };
    let sysmon_row = |img: &str, cmd: &str, user: &str| bee::siem::QueryRow {
        source: "win.sysmon".into(),
        timestamp: "2026-12-12T12:01:00Z".into(),
        fields: BTreeMap::from([
            ("winlog.event_data.Image".into(), json!(img)),
            ("winlog.event_data.CommandLine".into(), json!(cmd)),
            ("winlog.event_data.User".into(), json!(user)),
        ]),
        raw_line: format!("{img} {cmd}"),
    };

    store
        .put_observation(make_obs(
            "O-m4-pos",
            Some(&receipts[0]),
            vec![sysmon_row(
                r"C:\Windows\System32\powershell.exe",
                "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                "CORP\\alice",
            )],
        ))
        .await
        .unwrap();
    store
        .put_observation(make_obs(
            "O-m4-ctrl1",
            None,
            vec![sysmon_row(
                r"C:\Windows\System32\notepad.exe",
                "notepad.exe notes.txt",
                "CORP\\bob",
            )],
        ))
        .await
        .unwrap();
    store
        .put_observation(make_obs(
            "O-m4-ctrl2",
            None,
            vec![sysmon_row(
                r"C:\Windows\System32\powershell.exe",
                "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                "CORP\\svc_monitor",
            )],
        ))
        .await
        .unwrap();
    store
        .put_observation(make_obs(
            "O-m4-telonly",
            Some(&receipts[1]),
            vec![sysmon_row(
                r"C:\Windows\System32\whoami.exe",
                "whoami /all",
                "CORP\\alice",
            )],
        ))
        .await
        .unwrap();
    store
        .put_observation(make_obs("O-m4-blind", Some(&receipts[2]), vec![]))
        .await
        .unwrap();

    // 4. Test `siem_rule_test` with Sigma v2 YAML import + multi-control FP testing!
    let sigma_yaml = r#"
title: Encoded PowerShell Execution
id: sigma-win-ps-enc
level: high
tags:
  - attack.t1059.001
detection:
  selection:
    process.executable|contains: "powershell.exe"
    process.args|contains: "-encodedcommand"
  filter_svc:
    user.name|contains: "svc_"
  condition: selection and not filter_svc
"#;
    set_ctx(&mut sandbox, "call-rt", 4);
    let rt_res = registry
        .execute(
            &call(
                "call-rt",
                "siem_rule_test",
                json!({
                    "sigma_yaml": sigma_yaml,
                    "source": "win.sysmon",
                    "positive_observation_id": "O-m4-pos",
                    "control_observation_ids": ["O-m4-ctrl1", "O-m4-ctrl2"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!rt_res.is_error, "{}", rt_res.content);
    let rt_data = rt_res.data.as_ref().unwrap();
    assert_eq!(rt_data["verdict"], "verified");
    assert_eq!(
        rt_data["report"]["control_results"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let rt_receipt = rt_res.receipt_id.clone().unwrap();

    // 5. Record 3 coverage classifications:
    //    - T1059.001 (inherited from siem_rule_test receipt!) -> detection_verified
    //    - T1033 -> telemetry_only
    //    - T1003.001 -> telemetry_blindspot
    set_ctx(&mut sandbox, "call-cov1", 5);
    let c1 = registry
        .execute(
            &call(
                "call-cov1",
                "siem_coverage",
                json!({
                    "action_receipt_id": receipts[0],
                    "positive_observation_id": "O-m4-pos",
                    "rule_test_receipt_id": rt_receipt
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!c1.is_error, "{}", c1.content);
    assert_eq!(
        c1.data.as_ref().unwrap()["coverage_state"],
        "detection_verified"
    );
    assert_eq!(
        c1.data.as_ref().unwrap()["mitre_techniques"],
        json!(["T1059.001"])
    );

    set_ctx(&mut sandbox, "call-cov2", 6);
    let c2 = registry
        .execute(
            &call(
                "call-cov2",
                "siem_coverage",
                json!({
                    "action_receipt_id": receipts[1],
                    "positive_observation_id": "O-m4-telonly",
                    "mitre_techniques": ["T1033"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert_eq!(
        c2.data.as_ref().unwrap()["coverage_state"],
        "telemetry_only"
    );

    set_ctx(&mut sandbox, "call-cov3", 7);
    let c3 = registry
        .execute(
            &call(
                "call-cov3",
                "siem_coverage",
                json!({
                    "action_receipt_id": receipts[2],
                    "positive_observation_id": "O-m4-blind",
                    "mitre_techniques": ["T1003.001"]
                }),
            ),
            &sandbox,
        )
        .await;
    assert_eq!(
        c3.data.as_ref().unwrap()["coverage_state"],
        "telemetry_blindspot"
    );

    // 6. Test `siem_list` returns persisted observations, rule_tests, and coverage records.
    set_ctx(&mut sandbox, "call-list", 8);
    let list_res = registry
        .execute(
            &call("call-list", "siem_list", json!({ "kind": "all" })),
            &sandbox,
        )
        .await;
    assert!(!list_res.is_error, "{}", list_res.content);
    let list_data = list_res.data.as_ref().unwrap();
    assert_eq!(list_data["observations"].as_array().unwrap().len(), 5);
    assert_eq!(list_data["rule_tests"].as_array().unwrap().len(), 1);
    assert_eq!(list_data["coverage"].as_array().unwrap().len(), 3);

    // 7. Test `siem_coverage_matrix` (summary + ATT&CK Navigator v4.5 JSON).
    set_ctx(&mut sandbox, "call-mat", 9);
    let mat_res = registry
        .execute(
            &call("call-mat", "siem_coverage_matrix", json!({})),
            &sandbox,
        )
        .await;
    assert!(!mat_res.is_error, "{}", mat_res.content);
    let mat_data = mat_res.data.as_ref().unwrap();
    assert_eq!(mat_data["detection_verified"], json!(["T1059.001"]));
    assert_eq!(mat_data["telemetry_only"], json!(["T1033"]));
    assert_eq!(mat_data["telemetry_blindspot"], json!(["T1003.001"]));
    assert_eq!(mat_data["gaps"], json!(["T1003.001", "T1033"]));

    set_ctx(&mut sandbox, "call-nav", 10);
    let nav_res = registry
        .execute(
            &call(
                "call-nav",
                "siem_coverage_matrix",
                json!({ "format": "navigator", "name": "Q4 Purple Exercise" }),
            ),
            &sandbox,
        )
        .await;
    assert!(!nav_res.is_error, "{}", nav_res.content);
    let nav = &nav_res.data.as_ref().unwrap()["navigator"];
    assert_eq!(nav["name"], "Q4 Purple Exercise");
    assert_eq!(nav["versions"]["navigator"], "4.5");
    assert_eq!(nav["versions"]["layer"], "4.5");
    assert_eq!(nav["domain"], "enterprise-attack");
    let techs = nav["techniques"].as_array().unwrap();
    assert_eq!(techs.len(), 3);
    let score_for = |id: &str| {
        techs.iter().find(|t| t["techniqueID"] == id).unwrap()["score"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(score_for("T1059.001"), 100);
    assert_eq!(score_for("T1033"), 50);
    assert_eq!(score_for("T1003.001"), 0);
}
