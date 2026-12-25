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

#[tokio::test]
async fn loki_alertmanager_does_not_leak_auth_on_scheme_downgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let captured_bg = captured.clone();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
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
            captured_bg.lock().unwrap().push(CapturedRequest {
                request_line,
                headers,
            });
            let body = "[]";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    // Loki endpoint uses HTTPS, while Alertmanager uses cleartext HTTP on the exact same
    // host:port. Auth credentials and tenant_id must NEVER be downgraded from HTTPS to HTTP.
    let mut cfg = loki_backend_config(format!("https://{addr}"), 5);
    cfg.alertmanager_url = Some(format!("http://{addr}"));
    cfg.tenant_id = Some("secret-tenant".into());

    let backend = LokiBackend::new(
        "loki-https",
        cfg,
        ResolvedAuth::Bearer {
            token: "https-only-secret-token".into(),
        },
        None,
    )
    .unwrap();

    let alerts = backend.list_alerts(None, 10).await.unwrap();
    assert!(alerts.is_empty());

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(
        !reqs[0].headers.contains_key("authorization"),
        "Loki HTTPS auth header leaked over HTTP to Alertmanager: {:?}",
        reqs[0].headers
    );
    assert!(
        !reqs[0].headers.contains_key("x-scope-orgid"),
        "Loki tenant header leaked over HTTP to Alertmanager: {:?}",
        reqs[0].headers
    );
}

#[tokio::test]
async fn siem_backends_ignore_ambient_http_proxy_env() {
    use std::process::Stdio;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, BufReader};

    // Trap proxy that fails the test if any SIEM backend honors ambient HTTP_PROXY env vars.
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_bg = trap_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = trap.accept().await {
            trap_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = s.shutdown().await;
        }
    });

    // Direct mock backend serving both Loki GET and Elastic POST.
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = srv.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let body = if head.starts_with("POST ") {
                    r#"{"hits":{"total":{"value":0},"hits":[]}}"#
                } else {
                    r#"{"status":"success","data":{"resultType":"streams","result":[]}}"#
                };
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

    let trap_url = format!("http://{trap_addr}");
    let srv_url = format!("http://{srv_addr}");
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_bee"));
    cmd.arg("siem-worker")
        .env("HTTP_PROXY", &trap_url)
        .env("http_proxy", &trap_url)
        .env("HTTPS_PROXY", &trap_url)
        .env("https_proxy", &trap_url)
        .env("ALL_PROXY", &trap_url)
        .env("all_proxy", &trap_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().expect("spawn siem-worker");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let loki_cfg = loki_backend_config(srv_url.clone(), 5);
    let elastic_cfg = SiemBackendConfig {
        kind: SiemBackendKind::Elastic,
        endpoint: srv_url,
        tenant_id: None,
        alertmanager_url: None,
        alert_index: None,
        timeout_secs: 5,
        auth: SiemAuthConfig::default(),
        sources: BTreeMap::from([(
            "logs".into(),
            SiemSourceConfig {
                selector: "logs-*".into(),
                parser: LogParserKind::Json,
                field_mapping: None,
                latency_secs: 0,
                schema_fields: vec![],
            },
        )]),
    };

    let init = bee::siem::control::ToWorker::Init {
        backends: vec![
            bee::siem::control::WorkerBackendInit {
                name: "loki-direct".into(),
                config: loki_cfg,
                auth: ResolvedAuth::Bearer {
                    token: "loki-proxy-test-secret".into(),
                },
                max_window_secs: 7200,
                max_rows: 100,
                field_mappings: BTreeMap::new(),
            },
            bee::siem::control::WorkerBackendInit {
                name: "elastic-direct".into(),
                config: elastic_cfg,
                auth: ResolvedAuth::Bearer {
                    token: "elastic-proxy-test-secret".into(),
                },
                max_window_secs: 7200,
                max_rows: 100,
                field_mappings: BTreeMap::new(),
            },
        ],
    };
    let mut line = serde_json::to_string(&init).unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();

    let mut reply = String::new();
    stdout.read_line(&mut reply).await.unwrap();
    assert!(reply.contains("\"ready\""), "expected ready: {reply}");

    for (id, backend, source) in [
        (1u64, "loki-direct", "tetragon.process"),
        (2u64, "elastic-direct", "logs"),
    ] {
        let q = bee::siem::control::ToWorker::Query {
            id,
            backend: backend.into(),
            native: NativeQuery {
                source: source.into(),
                filters: vec![],
            },
            window: sample_window(),
            limit: 10,
        };
        let mut qline = serde_json::to_string(&q).unwrap();
        qline.push('\n');
        stdin.write_all(qline.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();

        reply.clear();
        stdout.read_line(&mut reply).await.unwrap();
        let frame: bee::siem::control::FromWorker = serde_json::from_str(&reply).unwrap();
        match frame {
            bee::siem::control::FromWorker::Query { result, .. } => {
                assert!(
                    result.is_ok(),
                    "{backend} query must succeed directly, got: {result:?}"
                );
            }
            other => panic!("unexpected reply for {backend}: {other:?}"),
        }
    }

    let _ = stdin.write_all(b"{\"op\":\"shutdown\"}\n").await;
    let _ = stdin.flush().await;
    drop(stdin);
    let _ = child.wait().await;

    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "SIEM backends must ignore ambient HTTP_PROXY / ALL_PROXY env vars"
    );
}

#[tokio::test]
async fn siem_worker_malformed_init_and_control_frames_never_echo_secrets() {
    let init_secret = "siem_init_secret_NEVER_ECHO_999";
    let malformed_init = format!(
        r#"{{"op":"init","backends":[{{"name":"loki","auth":{{"kind":"{init_secret}"}}}}]}}"#
    );
    let mut out = Vec::new();
    let err = bee::siem::worker::serve_stdio(
        tokio::io::BufReader::new(malformed_init.as_bytes()),
        &mut out,
    )
    .await
    .unwrap_err();
    let stdout_str = String::from_utf8_lossy(&out);
    assert!(
        !err.contains(init_secret),
        "siem-worker init error echoed secret: {err}"
    );
    assert!(
        !stdout_str.contains(init_secret),
        "siem-worker InitError frame echoed secret: {stdout_str}"
    );

    // Also test a malformed post-Init control frame containing a secret token.
    let ctrl_secret = "siem_ctrl_secret_NEVER_ECHO_888";
    let valid_init = r#"{"op":"init","backends":[]}"#;
    let malformed_ctrl = format!(r#"{{"op":"{ctrl_secret}"}}"#);
    let stream = format!("{valid_init}\n{malformed_ctrl}\n");
    let mut out2 = Vec::new();
    let err2 =
        bee::siem::worker::serve_stdio(tokio::io::BufReader::new(stream.as_bytes()), &mut out2)
            .await
            .unwrap_err();
    assert!(
        !err2.contains(ctrl_secret),
        "siem-worker control error echoed secret: {err2}"
    );
}

#[tokio::test]
async fn loki_and_elastic_reject_oversized_http_responses() {
    use bee::siem::elastic::ElasticBackend;

    // 1. Server declaring a 100 MB Content-Length and stalling (never sending the body):
    //    both Loki and Elastic must reject immediately on Content-Length without waiting/OOM.
    let cl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cl_addr = cl_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = cl_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000000\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                // Hold open briefly so an unbounded reader would hang until timeout.
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });

    // 2. Server streaming a chunked body exceeding 16 MiB with no Content-Length header.
    let chunk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunk_addr = chunk_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = chunk_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let payload = vec![b' '; 64 * 1024];
                let chunk_hdr = format!("{:x}\r\n", payload.len());
                // Stream up to 20 MiB (> 16 MiB cap); stop as soon as client closes.
                for _ in 0..320 {
                    if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                        || stream.write_all(&payload).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    for (label, addr) in [("content-length", cl_addr), ("chunked", chunk_addr)] {
        let ep = format!("http://{addr}");

        let mut lcfg = loki_backend_config(ep.clone(), 5);
        lcfg.alertmanager_url = Some(ep.clone());
        let loki = LokiBackend::new("loki-huge", lcfg, ResolvedAuth::None, None).unwrap();

        let q_err = tokio::time::timeout(
            Duration::from_secs(3),
            loki.query(
                &NativeQuery {
                    source: "tetragon.process".into(),
                    filters: vec![],
                },
                &sample_window(),
                10,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("Loki query ({label}) hung instead of rejecting oversized body"))
        .unwrap_err();
        assert!(
            matches!(q_err, TelemetryError::Failed { ref reason } if reason.contains("exceeds maximum response size")),
            "Loki query ({label}) expected size-cap error, got: {q_err:?}"
        );

        let r_err = tokio::time::timeout(Duration::from_secs(3), loki.list_rules())
            .await
            .unwrap_or_else(|_| panic!("Loki list_rules ({label}) hung"))
            .unwrap_err();
        assert!(
            matches!(r_err, TelemetryError::Failed { ref reason } if reason.contains("exceeds maximum response size")),
            "Loki list_rules ({label}) expected size-cap error, got: {r_err:?}"
        );

        let a_err = tokio::time::timeout(Duration::from_secs(3), loki.list_alerts(None, 10))
            .await
            .unwrap_or_else(|_| panic!("Loki list_alerts ({label}) hung"))
            .unwrap_err();
        assert!(
            matches!(a_err, TelemetryError::Failed { ref reason } if reason.contains("exceeds maximum response size")),
            "Loki list_alerts ({label}) expected size-cap error, got: {a_err:?}"
        );

        let ecfg = SiemBackendConfig {
            kind: SiemBackendKind::Elastic,
            endpoint: ep,
            tenant_id: None,
            alertmanager_url: None,
            alert_index: Some(".alerts-*".into()),
            timeout_secs: 5,
            auth: SiemAuthConfig::default(),
            sources: BTreeMap::from([(
                "logs".into(),
                SiemSourceConfig {
                    selector: "logs-*".into(),
                    parser: LogParserKind::Json,
                    field_mapping: None,
                    latency_secs: 0,
                    schema_fields: vec![],
                },
            )]),
        };
        let elastic =
            ElasticBackend::new("es-huge", ecfg, ResolvedAuth::None, None, BTreeMap::new())
                .unwrap();

        let eq_err = tokio::time::timeout(
            Duration::from_secs(3),
            elastic.query(
                &NativeQuery {
                    source: "logs".into(),
                    filters: vec![],
                },
                &sample_window(),
                10,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("Elastic query ({label}) hung"))
        .unwrap_err();
        assert!(
            matches!(eq_err, TelemetryError::Failed { ref reason } if reason.contains("exceeds maximum response size")),
            "Elastic query ({label}) expected size-cap error, got: {eq_err:?}"
        );

        let ea_err = tokio::time::timeout(Duration::from_secs(3), elastic.list_alerts(None, 10))
            .await
            .unwrap_or_else(|_| panic!("Elastic list_alerts ({label}) hung"))
            .unwrap_err();
        assert!(
            matches!(ea_err, TelemetryError::Failed { ref reason } if reason.contains("exceeds maximum response size")),
            "Elastic list_alerts ({label}) expected size-cap error, got: {ea_err:?}"
        );
    }
}
