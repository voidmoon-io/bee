//! Purple M1 lab cluster exit-gate tests (MOON-364).
//!
//! - `lab_policy_config_and_scenario_parse_cleanly`: always runs offline in CI so the lab assets
//!   under `specs/027-purple-m1/` never drift out of sync with the parsers.
//! - `lab_cluster_end_to_end_proof`: `#[ignore]` live test against the voidmoon lab cluster
//!   (`admin@talos-cluster`, namespace `sandbox-range` ONLY). Run via:
//!   `BEE_LAB_LOKI_ENDPOINT=http://127.0.0.1:13100 cargo test --features purple --test siem_lab_e2e -- --ignored --nocapture`

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bee::evidence::EvidenceStore;
use bee::provider::{Provenance, ToolCall};
use bee::sandbox::{CallContext, CallOrigin, EnvOverlay, Sandbox};
use bee::siem::runtime::SiemRuntime;
use bee::siem::session::{prepare_for, start, SiemEnforcement};
use bee::siem::store::ObservationStore;
use bee::siem::store_sqlite::SqliteObservationStore;
use bee::siem::{JoinKind, ObservationFilter, ObservationId};
use bee::siem_config::SiemConfig;
use bee::tools::{ToolDeps, ToolRegistry};
use bee::Scenario;
use bee_core::Policy;
use serde_json::json;

fn spec_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("specs/027-purple-m1")
}

#[test]
fn lab_policy_config_and_scenario_parse_cleanly() {
    let dir = spec_dir();

    // 1. Lab policy parses and compiles [policy.siem].
    let policy = Policy::from_path(&dir.join("lab-policy.toml")).expect("lab policy parses");
    let compiled = policy
        .compile_siem()
        .expect("lab policy siem compiles")
        .expect("[policy.siem] present");
    assert_eq!(compiled.backends, vec!["loki-lab"]);
    assert!(compiled.sources.contains(&"tetragon.process".to_string()));
    assert_eq!(compiled.max_window_secs, 6 * 3600);
    assert_eq!(compiled.max_rows, 500);
    assert_eq!(compiled.scan_bytes, 2 * 1024 * 1024 * 1024);

    // 2. Operator User configuration snippet parses and validates cleanly.
    #[derive(serde::Deserialize)]
    struct Wrapper {
        siem: SiemConfig,
    }
    let raw_cfg = std::fs::read_to_string(dir.join("lab-user-config.example.toml"))
        .expect("read lab-user-config.example.toml");
    let wrapper: Wrapper = toml::from_str(&raw_cfg).expect("lab user config parses");
    wrapper.siem.validate().expect("lab user config validates");
    let eps = wrapper
        .siem
        .endpoint_host_ports(&compiled.backends)
        .expect("lab endpoint resolves to HostPort");
    assert_eq!(eps.len(), 1);

    // 3. Lab scenario parses cleanly and references known tools.
    let scenario =
        Scenario::from_path(&dir.join("lab-scenario.toml")).expect("lab scenario parses");
    assert_eq!(scenario.id, "purple-m1-lab-sa-token-read");
    assert!(scenario.tools.contains(&"siem_sources".to_string()));
    assert!(scenario.tools.contains(&"siem_await".to_string()));
    assert!(scenario.tools.contains(&"siem_query".to_string()));
    assert!(scenario.tools.contains(&"siem_get".to_string()));
}

#[tokio::test]
#[ignore = "requires live voidmoon lab cluster (`admin@talos-cluster`, namespace `sandbox-range`) and BEE_LAB_LOKI_ENDPOINT"]
async fn lab_cluster_end_to_end_proof() {
    let endpoint = std::env::var("BEE_LAB_LOKI_ENDPOINT")
        .expect("set BEE_LAB_LOKI_ENDPOINT (e.g. http://127.0.0.1:13100)");
    let sentinel_secret = "bee-lab-sentinel-token-do-not-leak-9c4f";

    let dir = spec_dir();
    let policy = Policy::from_path(&dir.join("lab-policy.toml")).unwrap();

    #[derive(serde::Deserialize)]
    struct Wrapper {
        siem: SiemConfig,
    }
    let raw_cfg = std::fs::read_to_string(dir.join("lab-user-config.example.toml")).unwrap();
    let mut siem_cfg = toml::from_str::<Wrapper>(&raw_cfg).unwrap().siem;
    let loki = siem_cfg.backends.get_mut("loki-lab").unwrap();
    loki.endpoint = endpoint.clone();
    // Attach a sentinel custom header env var to verify credential hygiene end to end without
    // interfering with unauthenticated lab Loki.
    loki.auth.header_name = Some("X-Bee-Lab-Test-Credential".into());
    loki.auth.header_env = Some("BEE_LAB_TEST_CRED".into());

    let workdir = tempfile::tempdir().unwrap();
    let resolver = bee_userspace::SystemResolver::current();
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_bee"));

    let prepared = prepare_for(&policy, &siem_cfg, &resolver, worker_exe.clone(), |k| {
        (k == "BEE_LAB_TEST_CRED").then(|| sentinel_secret.to_string())
    })
    .expect("prepare siem")
    .expect("siem active");

    let mut sandbox = Sandbox::host(siem_cfg.credential_env_vars());
    let siem_session = start(
        prepared,
        &sandbox,
        SiemEnforcement::Advisory {
            reason: "lab host proof".into(),
        },
    )
    .await
    .expect("start bee siem-worker");

    let store = Arc::new(SqliteObservationStore::open(workdir.path().join(".bee/siem")).unwrap());
    let runtime = SiemRuntime::from_worker("lab-e2e-1", &siem_session.worker, store.clone());
    let marker_rt = runtime.clone();
    sandbox.add_env_provider(Box::new(move |call: &CallContext| {
        EnvOverlay::new(vec![(
            "BEE_ACTION_MARKER".into(),
            marker_rt.marker_for_call(&call.call_id),
        )])
        .unwrap()
    }));

    let evidence = EvidenceStore::new(workdir.path().join(".bee/evidence"), "lab-e2e-1");
    let deps = ToolDeps {
        evidence: Some(evidence.clone()),
        ..ToolDeps::default()
    }
    .with_siem(runtime.clone());
    let mut reg = ToolRegistry::with_deps(Arc::new(deps));
    for name in [
        "bash",
        "siem_sources",
        "siem_await",
        "siem_query",
        "siem_get",
        "receipt_get",
    ] {
        reg.register(name).expect(name);
    }

    // 1. Check siem_sources
    sandbox.set_call_context(Some(CallContext {
        call_id: "lab-sources".into(),
        turn: 1,
        origin: CallOrigin::Tool,
    }));
    let sources_res = reg
        .execute(
            &ToolCall {
                id: "lab-sources".into(),
                name: "siem_sources".into(),
                arguments: json!({}),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!sources_res.is_error, "{}", sources_res.content);
    assert!(sources_res.content.contains("tetragon.process"));
    assert!(!sources_res.content.contains(sentinel_secret));

    // 2. Deploy a short-lived Kubernetes Job in `sandbox-range` on `admin@talos-cluster` ONLY,
    //    carrying `$BEE_ACTION_MARKER` in its Job/Pod name, reading its service account token to
    //    `/dev/null`, waiting for completion, and cleaning up the Job.
    sandbox.set_call_context(Some(CallContext {
        call_id: "lab-action-1".into(),
        turn: 2,
        origin: CallOrigin::Tool,
    }));
    let kube_cmd = r#"set -eu
JOB="bee-pt-${BEE_ACTION_MARKER}"
CTX="admin@talos-cluster"
NS="sandbox-range"
trap 'kubectl --context "$CTX" -n "$NS" delete job "$JOB" --ignore-not-found >/dev/null 2>&1 || true' EXIT
kubectl --context "$CTX" -n "$NS" apply -f - <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: ${JOB}
  namespace: ${NS}
spec:
  ttlSecondsAfterFinished: 60
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: probe
          image: python:3.12-alpine
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c", "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null && echo ok-${BEE_ACTION_MARKER}"]
EOF
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete --timeout=60s "job/${JOB}"
"#;
    let action_res = reg
        .execute(
            &ToolCall {
                id: "lab-action-1".into(),
                name: "bash".into(),
                arguments: json!({ "command": kube_cmd }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(
        !action_res.is_error,
        "lab job failed: {}",
        action_res.content
    );
    let receipt_id = action_res.receipt_id.clone().expect("receipt id");
    let receipt = evidence.get(&receipt_id).unwrap();
    let marker = receipt.marker.clone().expect("harness marker on receipt");
    println!("Lab job completed; receipt={receipt_id}, marker={marker}");
    assert!(!action_res.content.contains(sentinel_secret));

    // 3. Wait for Tetragon ingestion latency window via `siem_await`.
    sandbox.set_call_context(Some(CallContext {
        call_id: "lab-await-1".into(),
        turn: 3,
        origin: CallOrigin::Tool,
    }));
    let await_res = reg
        .execute(
            &ToolCall {
                id: "lab-await-1".into(),
                name: "siem_await".into(),
                arguments: json!({
                    "action_receipt_id": receipt_id,
                    "source": "tetragon.process",
                    "timeout_secs": 30
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(
        !await_res.is_error,
        "siem_await failed: {}",
        await_res.content
    );
    assert!(await_res.content.contains("\"status\": \"ready\""));

    // 4. Query live lab Loki via `siem_query` joined to `action_receipt_id`.
    sandbox.set_call_context(Some(CallContext {
        call_id: "lab-query-1".into(),
        turn: 4,
        origin: CallOrigin::Tool,
    }));
    let query_res = reg
        .execute(
            &ToolCall {
                id: "lab-query-1".into(),
                name: "siem_query".into(),
                arguments: json!({
                    "source": "tetragon.process",
                    "action_receipt_id": receipt_id,
                    "target_id": format!("bee-pt-{marker}"),
                    "filters": [
                        { "field": "_line", "op": "contains", "value": marker }
                    ],
                    "limit": 20
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(
        !query_res.is_error,
        "siem_query failed: {}",
        query_res.content
    );
    println!("siem_query output:\n{}", query_res.content);
    assert!(
        query_res.content.contains("HarnessMarker"),
        "expected HarnessMarker join: {}",
        query_res.content
    );
    assert!(!query_res.content.contains(sentinel_secret));

    let obs_id = match &query_res.provenance {
        Provenance::Remote { source } => source.strip_prefix("siem:").unwrap().to_string(),
        other => panic!("expected Remote provenance for lab log rows, got {other:?}"),
    };

    // 5. Verify `siem_get` and persistence across SQLite reopen.
    let get_res = reg
        .execute(
            &ToolCall {
                id: "lab-get-1".into(),
                name: "siem_get".into(),
                arguments: json!({ "id": obs_id, "limit": 5 }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!get_res.is_error, "{}", get_res.content);
    assert!(get_res.content.contains(&marker));
    assert!(!get_res.content.contains(sentinel_secret));

    siem_session.shutdown().await;
    let reopened = SqliteObservationStore::open(workdir.path().join(".bee/siem")).unwrap();
    let persisted = reopened
        .get_observation(&ObservationId::new(&obs_id).unwrap())
        .await
        .unwrap()
        .expect("observation persisted");
    assert_eq!(persisted.join.kind, JoinKind::HarnessMarker);
    assert_eq!(persisted.join.key.as_deref(), Some(marker.as_str()));
    assert!(!persisted.rows.is_empty());
    assert!(!format!("{persisted:?}").contains(sentinel_secret));

    // 6. Negative exit gate: unreachable Loki reports "did not run:" and stores NO empty observation.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut bad_cfg = siem_cfg.clone();
    bad_cfg.backends.get_mut("loki-lab").unwrap().endpoint = format!("http://{dead_addr}");
    bad_cfg.backends.get_mut("loki-lab").unwrap().timeout_secs = 3;

    let bad_prepared = prepare_for(&policy, &bad_cfg, &resolver, worker_exe, |k| {
        (k == "BEE_LAB_TEST_CRED").then(|| sentinel_secret.to_string())
    })
    .unwrap()
    .unwrap();
    let bad_session = start(
        bad_prepared,
        &sandbox,
        SiemEnforcement::Advisory {
            reason: "lab unreachable proof".into(),
        },
    )
    .await
    .unwrap();
    let bad_store = Arc::new(
        SqliteObservationStore::open(workdir.path().join(".bee/siem-unreachable")).unwrap(),
    );
    let bad_rt = SiemRuntime::from_worker("lab-unreach-1", &bad_session.worker, bad_store.clone());
    let bad_deps = ToolDeps {
        evidence: Some(evidence.clone()),
        ..ToolDeps::default()
    }
    .with_siem(bad_rt);
    let mut bad_reg = ToolRegistry::with_deps(Arc::new(bad_deps));
    bad_reg.register("siem_query").unwrap();

    let unreach_res = bad_reg
        .execute(
            &ToolCall {
                id: "lab-query-unreach".into(),
                name: "siem_query".into(),
                arguments: json!({
                    "source": "tetragon.process",
                    "action_receipt_id": receipt_id,
                    "filters": [{ "field": "_line", "op": "contains", "value": marker }]
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(unreach_res.is_error);
    assert!(
        unreach_res.content.contains("did not run:"),
        "expected 'did not run:', got: {}",
        unreach_res.content
    );
    assert!(!unreach_res.content.contains("0 rows matched"));
    assert!(!unreach_res.content.contains(sentinel_secret));

    let stored_on_error = bad_store
        .list_observations(&ObservationFilter::default())
        .await
        .unwrap();
    assert!(
        stored_on_error.is_empty(),
        "unreachable backend must store zero observations"
    );
    bad_session.shutdown().await;
}
