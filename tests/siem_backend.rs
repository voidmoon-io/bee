//! Integration tests for the telemetry backend seam, mock backend, observation store adapter seam,
//! and pre-backend `[policy.siem]` refusal recording (MOON-358 & MOON-359).

use std::collections::BTreeMap;
use std::time::Duration;

use bee::siem::{
    execute_checked, BackendCapabilities, CouldNotRunKind, EntityLink, FilterOp,
    InMemoryObservationStore, JoinKind, JoinMeta, LogSource, MockBackend, Observation,
    ObservationFilter, ObservationId, ObservationStore, QueryFilter, QueryPage, QueryPolicyContext,
    QueryRow, QueryWindow, RuleExportRequest, StoreError, TelemetryBackend, TelemetryError,
    TelemetryOutcome, TypedQuery,
};
use bee_core::Policy;

fn sample_window() -> QueryWindow {
    QueryWindow::from_rfc3339("2026-12-09T12:00:00Z", "2026-12-09T12:30:00Z").unwrap()
}

fn sample_query() -> TypedQuery {
    TypedQuery {
        backend: "telemetry-lab".into(),
        source: "runtime.process".into(),
        filters: vec![QueryFilter {
            field: "binary".into(),
            op: FilterOp::Eq,
            value: Some("/bin/cat".into()),
        }],
        window: sample_window(),
        limit: 50,
    }
}

#[tokio::test]
async fn mock_backend_covers_completed_empty_could_not_run_and_failed() {
    let row = QueryRow {
        source: "runtime.process".into(),
        timestamp: "2026-12-09T12:05:00Z".into(),
        fields: BTreeMap::from([("binary".into(), serde_json::json!("/bin/cat"))]),
        raw_line: r#"{"binary":"/bin/cat","marker":"bee-abc123"}"#.into(),
    };
    let backend = MockBackend::new()
        .with_source(LogSource {
            name: "runtime.process".into(),
            backend: "telemetry-lab".into(),
            schema_fields: vec!["binary".into(), "pod_name".into()],
            field_mapping_ref: Some("ecs-process-v1".into()),
            latency_secs: 15,
        })
        .push_response(Ok(QueryPage {
            rows: vec![row.clone()],
            truncated: false,
            bytes_scanned: 1024,
        }))
        .push_response(Ok(QueryPage {
            rows: vec![],
            truncated: false,
            bytes_scanned: 256,
        }))
        .push_response(Err(TelemetryError::unreachable("connection refused")))
        .push_response(Err(TelemetryError::unauthorized("401 invalid token")))
        .push_response(Err(TelemetryError::timed_out("deadline exceeded")))
        .push_response(Err(TelemetryError::failed("query parse error")));

    assert_eq!(backend.sources().await.unwrap().len(), 1);
    assert_eq!(
        backend.latency("runtime.process").await.unwrap(),
        Duration::from_secs(15)
    );
    assert!(backend
        .latency("missing.source")
        .await
        .unwrap_err()
        .is_failed());

    let native = sample_query().to_native();
    let w = sample_window();

    // 1. Completed with rows
    let o1 = TelemetryOutcome::from(backend.query(&native, &w, 50).await);
    assert!(matches!(
        o1,
        TelemetryOutcome::Completed { ref value, truncated: false } if value.rows == vec![row]
    ));

    // 2. Completed with genuinely empty rows
    let o2 = TelemetryOutcome::from(backend.query(&native, &w, 50).await);
    assert!(matches!(
        o2,
        TelemetryOutcome::Completed { ref value, truncated: false } if value.rows.is_empty()
    ));

    // 3. Could not run: unreachable, unauthorized, timed out
    let o3 = TelemetryOutcome::from(backend.query(&native, &w, 50).await);
    assert!(matches!(
        o3,
        TelemetryOutcome::CouldNotRun {
            reason: CouldNotRunKind::Unreachable { .. }
        }
    ));
    let o4 = TelemetryOutcome::from(backend.query(&native, &w, 50).await);
    assert!(matches!(
        o4,
        TelemetryOutcome::CouldNotRun {
            reason: CouldNotRunKind::Unauthorized { .. }
        }
    ));
    let o5 = TelemetryOutcome::from(backend.query(&native, &w, 50).await);
    assert!(matches!(
        o5,
        TelemetryOutcome::CouldNotRun {
            reason: CouldNotRunKind::TimedOut { .. }
        }
    ));

    // 4. Failed: bad query
    let o6 = TelemetryOutcome::from(backend.query(&native, &w, 50).await);
    assert!(matches!(o6, TelemetryOutcome::Failed { .. }));

    // 5. Export refuses fail-closed when capability is false
    let export_req = RuleExportRequest {
        id: "rule-1".into(),
        title: "SA token read".into(),
        source: "runtime.process".into(),
        definition: serde_json::json!({"binary": "/bin/cat"}),
    };
    assert!(matches!(
        backend.export(&export_req).await,
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::CapabilityUnsupported { feature }
        }) if feature == "export_rule"
    ));

    // And succeeds when capability is explicitly enabled.
    let export_backend = MockBackend::new().with_capabilities(BackendCapabilities {
        query: true,
        structured_filters: true,
        export_rule: true,
        alert_query: false,
        rule_list: false,
    });
    let exported = export_backend.export(&export_req).await.unwrap();
    assert_eq!(exported.format, "mock");
}

#[tokio::test]
async fn policy_refused_queries_never_reach_backend_and_record_refusal() {
    let policy = Policy::from_toml(
        r#"
[policy]
name = "purple-test"
[policy.siem]
backends = ["telemetry-lab"]
sources = ["runtime.process"]
max_window = "1h"
max_rows = 100
scan_bytes = "1MiB"
"#,
    )
    .unwrap();
    let compiled = policy.compile_siem().unwrap().unwrap();
    let backend = MockBackend::new();
    let store = InMemoryObservationStore::new();
    let ctx = QueryPolicyContext {
        session_id: "sess-1".into(),
        call_id: "call-1".into(),
        scanned_bytes_so_far: 0,
    };

    // Out-of-scope source refused before reaching backend.
    let mut bad = sample_query();
    bad.source = "runtime.network".into();
    let outcome = execute_checked(&compiled, &backend, &store, &ctx, &bad).await;
    assert!(matches!(
        outcome,
        TelemetryOutcome::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { ref limit, .. }
        } if limit == "sources"
    ));
    assert!(
        backend.recorded_queries().is_empty(),
        "refused query must never reach backend"
    );

    let refusals = store.list_refusals(Some("sess-1")).await.unwrap();
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].limit, "sources");
    assert_eq!(refusals[0].source, "runtime.network");

    // Allowed query reaches backend cleanly.
    let ok_query = sample_query();
    let outcome = execute_checked(&compiled, &backend, &store, &ctx, &ok_query).await;
    assert!(outcome.is_completed());
    assert_eq!(backend.recorded_queries().len(), 1);
}

#[tokio::test]
async fn in_memory_observation_store_supports_idempotency_slicing_and_multi_session_filters() {
    let store = InMemoryObservationStore::new();
    let id1 = ObservationId::new("obs:sess-a:01").unwrap();
    let id2 = ObservationId::new("obs:sess-b:01").unwrap();

    let rows: Vec<QueryRow> = (0..5)
        .map(|i| QueryRow {
            source: "runtime.process".into(),
            timestamp: format!("2026-12-09T12:0{i}:00Z"),
            fields: BTreeMap::new(),
            raw_line: format!("line-{i}"),
        })
        .collect();

    let obs1 = Observation {
        id: id1.clone(),
        session_id: "sess-a".into(),
        engagement_id: Some("eng-purple-1".into()),
        call_id: "call-10".into(),
        action_receipt_id: Some("sha256:aaa".into()),
        backend: "telemetry-lab".into(),
        source: "runtime.process".into(),
        query: sample_query(),
        rows: rows.clone(),
        truncated: false,
        bytes_scanned: 512,
        join: JoinMeta {
            kind: JoinKind::HarnessMarker,
            key: Some("bee-marker-1".into()),
            detail: None,
        },
        links: vec![EntityLink {
            relation: "triggered_by".into(),
            target_kind: "receipt".into(),
            target_id: "sha256:aaa".into(),
        }],
        created_at: "2026-12-09T12:10:00Z".into(),
    };
    let mut obs2 = obs1.clone();
    obs2.id = id2.clone();
    obs2.session_id = "sess-b".into();
    obs2.action_receipt_id = Some("sha256:bbb".into());
    obs2.join = JoinMeta {
        kind: JoinKind::TimeWindow,
        key: None,
        detail: Some("window-only".into()),
    };

    assert_eq!(store.put_observation(obs1.clone()).await.unwrap(), id1);
    // Idempotent duplicate put succeeds.
    assert_eq!(store.put_observation(obs1.clone()).await.unwrap(), id1);
    // Conflicting payload under same ID is rejected.
    let mut conflicting = obs1.clone();
    conflicting.bytes_scanned = 9999;
    assert!(matches!(
        store.put_observation(conflicting).await,
        Err(StoreError::Conflict(_))
    ));

    store.put_observation(obs2).await.unwrap();

    // Bounded slice
    let slice = store
        .slice_observation(&id1, 1, 2)
        .await
        .unwrap()
        .expect("exists");
    assert_eq!(slice.total_rows, 5);
    assert_eq!(slice.offset, 1);
    assert_eq!(slice.rows.len(), 2);
    assert_eq!(slice.rows[0].raw_line, "line-1");
    assert_eq!(slice.rows[1].raw_line, "line-2");
    assert!(slice.truncated);

    // Multi-session engagement listing sees both sessions (newest first)
    let all = store
        .list_observations(&ObservationFilter {
            engagement_id: Some("eng-purple-1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, id2);
    assert_eq!(all[1].id, id1);

    // Session filter narrows to one
    let only_a = store
        .list_observations(&ObservationFilter {
            session_id: Some("sess-a".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].id, id1);
}
