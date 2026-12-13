//! End-to-end tests for the Loki HTTP adapter (MOON-360) and the confined `bee siem-worker`
//! subprocess + credential isolation + advisory gate (MOON-361).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bee::sandbox::Sandbox;
use bee::session::{siem_advisory, Enforcement};
use bee::siem::control::ResolvedAuth;
use bee::siem::loki::{LokiBackend, LokiRequestLimits};
use bee::siem::session::{prepare_for, start, SiemEnforcement};
use bee::siem::{
    CouldNotRunKind, FilterOp, NativeQuery, QueryFilter, QueryWindow, RuleExportRequest,
    TelemetryBackend, TelemetryError,
};
use bee::siem_config::{
    LogParserKind, SiemAuthConfig, SiemBackendConfig, SiemBackendKind, SiemConfig, SiemSourceConfig,
};
use bee_core::Policy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
struct CapturedRequest {
    request_line: String,
    headers: BTreeMap<String, String>,
}

struct MockLokiReply {
    status: u16,
    body: String,
    delay: Duration,
}

async fn spawn_mock_loki(
    replies: Vec<MockLokiReply>,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = captured.clone();
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured_conn = captured_bg.clone();
            let queue_conn = queue.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let mut lines = raw.lines();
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
                captured_conn.lock().unwrap().push(CapturedRequest {
                    request_line,
                    headers,
                });

                let reply = queue_conn
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(MockLokiReply {
                        status: 200,
                        body: r#"{"status":"success","data":{"resultType":"streams","result":[]}}"#
                            .into(),
                        delay: Duration::ZERO,
                    });
                if !reply.delay.is_zero() {
                    tokio::time::sleep(reply.delay).await;
                }
                let reason = match reply.status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reason,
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

fn loki_backend_config(endpoint: String, timeout_secs: u64) -> SiemBackendConfig {
    let mut sources = BTreeMap::new();
    sources.insert(
        "tetragon.process".into(),
        SiemSourceConfig {
            selector: r#"{app="tetragon"}"#.into(),
            parser: LogParserKind::Json,
            field_mapping: Some("tetragon-process-v1".into()),
            latency_secs: 15,
            schema_fields: vec!["process.binary".into(), "k8s.pod_name".into()],
        },
    );
    SiemBackendConfig {
        kind: SiemBackendKind::Loki,
        endpoint,
        tenant_id: Some("voidmoon-lab".into()),
        alertmanager_url: None,
        alert_index: None,
        timeout_secs,
        auth: SiemAuthConfig {
            bearer_env: Some("BEE_TEST_LOKI_TOKEN".into()),
            ..Default::default()
        },
        sources,
    }
}

fn sample_window() -> QueryWindow {
    QueryWindow::from_rfc3339("2026-12-09T12:00:00Z", "2026-12-09T12:30:00Z").unwrap()
}

fn tetragon_fixture_body() -> String {
    r#"{
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [
                {
                    "stream": { "app": "tetragon", "cluster": "voidmoon-lab" },
                    "values": [
                        [
                            "1765281900000000000",
                            "{\"process\":{\"binary\":\"/bin/cat\",\"arguments\":\"/var/run/secrets/kubernetes.io/serviceaccount/token\"},\"k8s\":{\"pod_name\":\"bee-pt-deadbeef\",\"namespace\":\"purple-lab\"}}"
                        ]
                    ]
                }
            ],
            "stats": { "summary": { "totalBytesProcessed": 4096 } }
        }
    }"#
    .into()
}

#[tokio::test]
async fn loki_adapter_queries_maps_errors_and_never_leaks_credentials() {
    let secret = "loki-secret-token-9f8e7d";
    let (endpoint, captured) = spawn_mock_loki(vec![
        MockLokiReply {
            status: 200,
            body: tetragon_fixture_body(),
            delay: Duration::ZERO,
        },
        MockLokiReply {
            status: 200,
            body: r#"{"status":"success","data":{"resultType":"streams","result":[]}}"#.into(),
            delay: Duration::ZERO,
        },
        MockLokiReply {
            status: 401,
            body: "invalid bearer token".into(),
            delay: Duration::ZERO,
        },
        MockLokiReply {
            status: 400,
            body: "parse error at line 1, col 12: syntax error".into(),
            delay: Duration::ZERO,
        },
        MockLokiReply {
            status: 503,
            body: "ingester unavailable".into(),
            delay: Duration::ZERO,
        },
        MockLokiReply {
            status: 200,
            body: "{}".into(),
            delay: Duration::from_secs(3),
        },
    ])
    .await;

    let backend = LokiBackend::new(
        "loki-lab",
        loki_backend_config(endpoint, 1),
        ResolvedAuth::Bearer {
            token: secret.into(),
        },
        Some(LokiRequestLimits {
            max_window_secs: 3600,
            max_rows: 50,
        }),
    )
    .unwrap();

    // sources() and latency() come from operator config.
    let sources = backend.sources().await.unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].name, "tetragon.process");
    assert_eq!(
        backend.latency("tetragon.process").await.unwrap(),
        Duration::from_secs(15)
    );

    // 1. Successful query sends selector, line/json filters, limit, auth, and tenant header.
    let native = NativeQuery {
        source: "tetragon.process".into(),
        filters: vec![
            QueryFilter {
                field: "_line".into(),
                op: FilterOp::Contains,
                value: Some("bee-pt-deadbeef".into()),
            },
            QueryFilter {
                field: "process.binary".into(),
                op: FilterOp::Eq,
                value: Some("/bin/cat".into()),
            },
        ],
    };
    let page = backend.query(&native, &sample_window(), 25).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.bytes_scanned, 4096);
    assert_eq!(
        page.rows[0].fields.get("k8s.pod_name"),
        Some(&serde_json::json!("bee-pt-deadbeef"))
    );
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0]
            .request_line
            .starts_with("GET /loki/api/v1/query_range?"));
        assert!(reqs[0].request_line.contains("limit=25"));
        assert!(reqs[0].request_line.contains("direction=backward"));
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer loki-secret-token-9f8e7d")
        );
        assert_eq!(
            reqs[0].headers.get("x-scope-orgid").map(String::as_str),
            Some("voidmoon-lab")
        );
    }

    // 2. Empty result is genuinely Completed with 0 rows.
    let empty = backend.query(&native, &sample_window(), 25).await.unwrap();
    assert!(empty.rows.is_empty());

    // 3. HTTP 401 -> CouldNotRun(Unauthorized) and never leaks secret.
    let err_401 = backend
        .query(&native, &sample_window(), 25)
        .await
        .unwrap_err();
    assert!(matches!(
        err_401,
        TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::Unauthorized { .. }
        }
    ));
    assert!(!err_401.to_string().contains(secret));

    // 4. HTTP 400 -> Failed (LogQL parse error).
    let err_400 = backend
        .query(&native, &sample_window(), 25)
        .await
        .unwrap_err();
    assert!(err_400.is_failed());
    assert!(!err_400.to_string().contains(secret));

    // 5. HTTP 503 -> CouldNotRun(Unreachable).
    let err_503 = backend
        .query(&native, &sample_window(), 25)
        .await
        .unwrap_err();
    assert!(matches!(
        err_503,
        TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::Unreachable { .. }
        }
    ));

    // 6. Timeout -> CouldNotRun(TimedOut).
    let err_timeout = backend
        .query(&native, &sample_window(), 25)
        .await
        .unwrap_err();
    assert!(matches!(
        err_timeout,
        TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::TimedOut { .. }
        }
    ));

    // 7. Request exceeding LokiRequestLimits is refused before sending HTTP.
    let before = captured.lock().unwrap().len();
    let over_limit = backend
        .query(&native, &sample_window(), 51)
        .await
        .unwrap_err();
    assert!(matches!(
        over_limit,
        TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        } if limit == "max_rows"
    ));
    assert_eq!(captured.lock().unwrap().len(), before);

    // 8. export(rule) is supported in M2 (Loki Ruler YAML) and rejects invalid rule definitions.
    assert!(backend.capabilities().export_rule);
    let export_err = backend
        .export(&RuleExportRequest {
            id: "r1".into(),
            title: "t".into(),
            source: "tetragon.process".into(),
            definition: serde_json::json!({}),
        })
        .await
        .unwrap_err();
    assert!(export_err.is_failed());

    let valid_rule = bee::siem::DetectionRule {
        id: "loki-export-smoke".into(),
        title: "Detect cat reading SA token".into(),
        description: None,
        source: "tetragon.process".into(),
        severity: bee::siem::RuleSeverity::High,
        mitre_techniques: vec!["T1552.007".into()],
        all_of: vec![QueryFilter {
            field: "process.executable".into(),
            op: FilterOp::Eq,
            value: Some("/bin/cat".into()),
        }],
        any_of: vec![],
        none_of: vec![],
        condition: None,
        threshold: 1,
        window_secs: 300,
        group_by: vec![],
    };
    let exported = backend
        .export(&valid_rule.to_export_request().unwrap())
        .await
        .unwrap();
    assert_eq!(exported.format, "loki_ruler_yaml");
    assert!(exported.content.contains("Bee_loki_export_smoke"));
    assert!(exported.content.contains("process_exec_process_binary"));

    // 9. Unreachable port -> CouldNotRun(Unreachable).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_backend = LokiBackend::new(
        "loki-dead",
        loki_backend_config(format!("http://{dead_addr}"), 2),
        ResolvedAuth::None,
        None,
    )
    .unwrap();
    let dead_err = dead_backend
        .query(&native, &sample_window(), 10)
        .await
        .unwrap_err();
    assert!(matches!(
        dead_err,
        TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::Unreachable { .. }
        }
    ));
}

#[tokio::test]
async fn siem_worker_subprocess_holds_credentials_and_serves_queries_end_to_end() {
    let secret = "worker-only-secret-42xyz";
    let (endpoint, captured) = spawn_mock_loki(vec![MockLokiReply {
        status: 200,
        body: tetragon_fixture_body(),
        delay: Duration::ZERO,
    }])
    .await;

    let mut siem_cfg = SiemConfig::default();
    siem_cfg
        .backends
        .insert("loki-lab".into(), loki_backend_config(endpoint, 5));

    let policy = Policy::from_toml(
        r#"
[policy]
name = "purple-worker-test"
mode = "enforce"

[policy.siem]
backends = ["loki-lab"]
sources = ["tetragon.process"]
max_window = "2h"
max_rows = 100
scan_bytes = "10MiB"
"#,
    )
    .unwrap();

    // Advisory gate refuses host mode without --siem-scope-advisory, accepts with it.
    let err = siem_advisory(&policy, Enforcement::Host, false).unwrap_err();
    assert!(err.0.contains("--siem-scope-advisory"), "{}", err.0);
    assert!(siem_advisory(&policy, Enforcement::Host, true)
        .unwrap()
        .is_some());

    let resolver = bee_userspace::SystemResolver::current();
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_bee"));
    let prepared = prepare_for(&policy, &siem_cfg, &resolver, worker_exe, |k| {
        (k == "BEE_TEST_LOKI_TOKEN").then(|| secret.to_string())
    })
    .unwrap()
    .expect("prepared siem");

    // Verify Debug output of prepared backend init never leaks the secret.
    assert!(!format!("{:?}", prepared.backends).contains(secret));

    let sandbox = Sandbox::host(siem_cfg.credential_env_vars());
    let session = start(
        prepared,
        &sandbox,
        SiemEnforcement::Advisory {
            reason: "test".into(),
        },
    )
    .await
    .expect("siem-worker started");

    assert!(session.worker.available());
    assert_eq!(session.worker.backends(), &["loki-lab".to_string()]);

    let view = session.worker.backend("loki-lab");
    let sources = view.sources().await.unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].name, "tetragon.process");
    assert_eq!(
        view.latency("tetragon.process").await.unwrap(),
        Duration::from_secs(15)
    );

    let page = view
        .query(
            &NativeQuery {
                source: "tetragon.process".into(),
                filters: vec![],
            },
            &sample_window(),
            10,
        )
        .await
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert!(!format!("{page:?}").contains(secret));

    // Confirm the worker actually authenticated to Loki with the secret delivered over stdin.
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer worker-only-secret-42xyz")
        );
    }

    // Shutdown cleanly marks worker unavailable; subsequent queries fail closed as WorkerUnavailable.
    session.shutdown().await;
    assert!(!session.worker.available());
    let after = view
        .query(
            &NativeQuery {
                source: "tetragon.process".into(),
                filters: vec![],
            },
            &sample_window(),
            10,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        after,
        TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::WorkerUnavailable { .. }
        }
    ));
}
