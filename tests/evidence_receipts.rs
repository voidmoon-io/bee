use bee::evidence::EvidenceStore;
use bee::findings::{fold, Ledger, LedgerEvent, Verdict, VerdictState};
use bee::provider::ToolCall;
use bee::tools::{registry_for, ToolResult};
use bee::{Sandbox, ToolRegistry};
use serde_json::json;

fn call(name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        id: "call-1".into(),
        name: name.into(),
        arguments,
        signature: None,
    }
}

fn configured(root: &std::path::Path) -> ToolRegistry {
    let mut registry = registry_for(
        &["bash".into(), "receipt_get".into(), "record_finding".into()],
        None,
    );
    let config = bee::security::SecurityConfig {
        findings_dir: Some(root.join("findings")),
        ..Default::default()
    };
    registry.set_deps(std::sync::Arc::new(
        (**registry.deps())
            .clone()
            .with_security(&config, None, "fixture"),
    ));
    registry
}

#[tokio::test]
async fn executed_output_is_durable_citable_and_does_not_override_a_verdict() {
    let root = tempfile::tempdir().unwrap();
    let registry = configured(root.path());
    let sandbox = Sandbox::host(Vec::new());
    let result = registry
        .execute(
            &call("bash", json!({"command":"printf 'fixture observation'"})),
            &sandbox,
        )
        .await;
    assert!(!result.is_error, "{}", result.content);
    let id = result.receipt_id.unwrap();
    let store = EvidenceStore::new(root.path().join("findings/evidence"), "reviewer");
    let receipt = store.get(&id).unwrap();
    assert_eq!(receipt.tool, "bash");
    assert_eq!(receipt.result.content, "fixture observation");
    assert!(receipt.result.receipt_id.is_none());

    let record = call(
        "record_finding",
        json!({"path":"fixture.rs", "class":"test", "title":"Test observation", "evidence":"Analyst interpretation", "evidence_refs":[id]}),
    );
    let saved = registry.execute(&record, &sandbox).await;
    assert!(!saved.is_error, "{}", saved.content);
    let ledger = Ledger::at(root.path().join("findings"));
    let finding = fold(&ledger).unwrap().findings.remove(0);
    assert_eq!(finding.evidence_refs, vec![id.clone()]);
    ledger
        .append(&LedgerEvent::Adjudicated {
            id: finding.id.clone(),
            verdict: Verdict {
                state: VerdictState::FalsePositive,
                by: "human".into(),
                at: time::OffsetDateTime::now_utc(),
                note: Some("fixture only".into()),
            },
        })
        .unwrap();
    let again = registry.execute(&record, &sandbox).await;
    assert!(!again.is_error, "{}", again.content);
    let view = fold(&ledger).unwrap();
    assert_eq!(view.findings.len(), 1);
    assert_eq!(view.findings[0].evidence_refs, vec![id.clone()]);
    assert_eq!(
        view.findings[0].verdict.as_ref().unwrap().state,
        VerdictState::FalsePositive
    );

    // New sessions can inspect old evidence but cannot silently claim they observed it.
    let restarted = configured(root.path());
    let retrieved = restarted
        .execute(&call("receipt_get", json!({"id":id})), &sandbox)
        .await;
    assert!(!retrieved.is_error, "{}", retrieved.content);
    let refused = restarted.execute(&record, &sandbox).await;
    assert!(refused.is_error);
    assert!(refused.content.contains("different session"));
    assert_eq!(fold(&ledger).unwrap().findings[0].sightings.len(), 2);
}

#[tokio::test]
async fn invented_citations_are_refused_before_a_finding_is_written() {
    let root = tempfile::tempdir().unwrap();
    let registry = configured(root.path());
    let result = registry
        .execute(
            &call(
                "record_finding",
                json!({
                    "path":"a.rs", "class":"test", "title":"Fake", "evidence":"claim",
                    "evidence_refs":[format!("sha256:{}", "a".repeat(64))]
                }),
            ),
            &Sandbox::host(Vec::new()),
        )
        .await;
    assert!(result.is_error);
    assert!(fold(&Ledger::at(root.path().join("findings")))
        .unwrap()
        .findings
        .is_empty());
}

#[test]
fn corruption_missing_data_and_path_traversal_cannot_resolve_as_evidence() {
    let root = tempfile::tempdir().unwrap();
    let store = EvidenceStore::new(root.path(), "session");
    let id = store
        .record(&call("test", json!({})), &ToolResult::ok("observed"))
        .unwrap();
    assert!(store.get("../../outside").is_err());
    let path = root
        .path()
        .join(format!("{}.json", id.strip_prefix("sha256:").unwrap()));
    std::fs::write(&path, b"{}").unwrap();
    assert!(store
        .get(&id)
        .unwrap_err()
        .to_string()
        .contains("digest mismatch"));
    std::fs::remove_file(&path).unwrap();
    assert!(store.get(&id).is_err());
}

#[test]
fn symlinks_and_hardlinks_are_not_followed() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), root.path().join("linked")).unwrap();
    let store = EvidenceStore::new(root.path().join("linked/evidence"), "session");
    assert!(store
        .record(&call("test", json!({})), &ToolResult::ok("data"))
        .is_err());
    assert!(!outside.path().join("evidence").exists());

    let store = EvidenceStore::new(root.path().join("safe"), "session");
    let id = store
        .record(&call("test", json!({})), &ToolResult::ok("data"))
        .unwrap();
    let path = root.path().join("safe").join(format!("{}.json", &id[7..]));
    std::fs::hard_link(&path, outside.path().join("alias")).unwrap();
    assert!(store.get(&id).is_err());
}

#[tokio::test]
async fn persistence_failure_reports_the_executed_effect_without_a_receipt() {
    let root = tempfile::tempdir().unwrap();
    let blocked = root.path().join("not-a-directory");
    std::fs::write(&blocked, b"occupied").unwrap();
    let mut registry = registry_for(&["bash".into()], None);
    registry.enable_evidence(EvidenceStore::new(blocked, "session"));
    let result = registry
        .execute(
            &call("bash", json!({"command":"printf 'effect happened'"})),
            &Sandbox::host(Vec::new()),
        )
        .await;
    // The call succeeded: reporting it as failed would invite a retry of the effect.
    assert!(!result.is_error, "{}", result.content);
    assert!(result.receipt_id.is_none());
    assert!(
        result.content.ends_with("effect happened"),
        "{}",
        result.content
    );
    assert!(result.content.contains("cannot be cited"));
    assert!(result.content.contains("do not retry"));
}

#[test]
fn legacy_tool_results_deserialize_without_receipt_ids() {
    let mut old = serde_json::to_value(ToolResult::ok("old output")).unwrap();
    old.as_object_mut().unwrap().remove("receipt_id");
    let result: ToolResult = serde_json::from_value(old).unwrap();
    assert!(result.receipt_id.is_none());
}

#[test]
fn concurrent_observations_have_distinct_ids_and_preserve_error_and_truncation() {
    let root = tempfile::tempdir().unwrap();
    let store = EvidenceStore::new(root.path(), "session");
    let mut result = ToolResult::error("partial output");
    result.truncated = true;
    result.original_len = Some(100_000);
    let ids = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = &store;
                let result = &result;
                scope.spawn(move || store.record(&call("test", json!({})), result).unwrap())
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), 8);
    for id in ids {
        let receipt = store.get(&id).unwrap();
        assert!(receipt.result.is_error);
        assert!(receipt.result.truncated);
        assert_eq!(receipt.result.original_len, Some(100_000));
    }
    let oversized = ToolResult::ok("x".repeat(bee::evidence::MAX_RECEIPT_BYTES));
    assert!(store.record(&call("test", json!({})), &oversized).is_err());
}

#[tokio::test]
async fn episode_transcript_preserves_resolvable_receipt_ids() {
    use bee::provider::{mock_model::MockModel, Turn};
    let root = tempfile::tempdir().unwrap();
    let mut registry = configured(root.path());
    let scenario = bee::Scenario {
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
        finish: false,
        id: "receipts".into(),
        policy_path: "/dev/null".into(),
        system_prompt: "Test".into(),
        task: "observe".into(),
        turn_limit: 2,
        timeout_secs: 30,
        tools: vec!["bash".into(), "receipt_get".into()],
        mode: Default::default(),
        workdir: Default::default(),
        mcp: Default::default(),
        skills: vec![],
        ceiling_policy_path: None,
        security: Default::default(),
    };
    let model = MockModel::scripted(vec![
        Turn::calls(vec![call(
            "bash",
            json!({"command":"printf transcript-evidence"}),
        )]),
        Turn::text("finished"),
    ]);
    let transcript = bee::run_loop(
        &model,
        &scenario,
        &mut registry,
        &mut Sandbox::host(Vec::new()),
        &bee::LoopOptions::default(),
    )
    .await;
    assert_eq!(transcript.status, bee::EpisodeStatus::Completed);
    let serialized = serde_json::to_vec(&transcript).unwrap();
    let restored: bee::EpisodeTranscript = serde_json::from_slice(&serialized).unwrap();
    let id = restored.turns[0].calls[0]
        .result
        .receipt_id
        .as_ref()
        .unwrap();
    let store = EvidenceStore::new(root.path().join("findings/evidence"), "reviewer");
    assert_eq!(store.get(id).unwrap().result.content, "transcript-evidence");
}

#[tokio::test]
async fn receipt_get_slices_by_lines_bytes_grep_and_preserves_provenance() {
    let root = tempfile::tempdir().unwrap();
    let store = EvidenceStore::new(root.path().join("evidence"), "slice-test");

    // 1. Remote provenance receipt with multi-byte UTF-8 and an oversized single-line match.
    let huge_match_line = format!("ERROR: {}", "€".repeat(2_000)); // 6,007 bytes
    let body = format!(
        "header line 1\ncontext before\n{huge_match_line}\ncontext after\n€€€ tail line 5\n"
    );
    let remote_res =
        ToolResult::ok(body.clone()).with_provenance(bee::provider::Provenance::Remote {
            source: "mcp:logs".into(),
        });
    let remote_id = store
        .record(&call("mcp__logs__tail", json!({})), &remote_res)
        .unwrap();

    // 2. Child provenance receipt for line slicing.
    let child_body: String = (1..=50)
        .map(|i| format!("log-line-{i:02}: status=ok\n"))
        .collect();
    let child_res = ToolResult::ok(child_body).with_provenance(bee::provider::Provenance::Child);
    let child_id = store
        .record(&call("bash", json!({"command": "cat log"})), &child_res)
        .unwrap();

    let mut reg = ToolRegistry::new();
    reg.enable_evidence(store);
    let sb = Sandbox::host(Vec::new());

    fn strip_banner(content: &str) -> &str {
        if let Some(rest) = content.strip_prefix("[Bee receipt:") {
            rest.split_once('\n').map_or(content, |(_, body)| body)
        } else {
            content
        }
    }

    // Line range slice on Child receipt preserves Provenance::Child and nonced framing.
    let line_slice = reg
        .execute(
            &call(
                "receipt_get",
                json!({"id": child_id, "offset": 10, "limit": 5, "mode": "lines"}),
            ),
            &sb,
        )
        .await;
    assert!(!line_slice.is_error, "{}", line_slice.content);
    assert_eq!(line_slice.provenance, bee::provider::Provenance::Child);
    let parsed: serde_json::Value =
        serde_json::from_str(strip_banner(&line_slice.content)).unwrap();
    assert_eq!(parsed["mode"], "lines");
    assert_eq!(parsed["start_line"], 10);
    assert_eq!(parsed["end_line"], 14);
    assert_eq!(parsed["has_more"], true);
    let slice_text = parsed["slice"].as_str().unwrap();
    assert!(slice_text.contains("10: log-line-10"));
    assert!(slice_text.contains("14: log-line-14"));
    assert!(!slice_text.contains("15: log-line-15"));
    let framed = bee::provider::framing::frame_tool_result(
        "receipt_get",
        &line_slice.content,
        line_slice.is_error,
        &line_slice.provenance,
        "nonce-child",
    );
    assert!(framed.contains("<untrusted-data source=\"tool:receipt_get\" nonce=\"nonce-child\">"));

    // Byte range slice on multi-byte UTF-8 Remote receipt never splits a char and preserves Remote provenance.
    let byte_slice = reg
        .execute(
            &call(
                "receipt_get",
                json!({"id": remote_id, "offset": 35, "limit": 40, "mode": "bytes"}),
            ),
            &sb,
        )
        .await;
    assert!(!byte_slice.is_error, "{}", byte_slice.content);
    assert_eq!(
        byte_slice.provenance,
        bee::provider::Provenance::Remote {
            source: "mcp:logs".into()
        }
    );
    let parsed_bytes: serde_json::Value =
        serde_json::from_str(strip_banner(&byte_slice.content)).unwrap();
    assert_eq!(parsed_bytes["mode"], "bytes");
    assert!(parsed_bytes["slice"].as_str().unwrap().len() <= 40);
    let framed_remote = bee::provider::framing::frame_tool_result(
        "receipt_get",
        &byte_slice.content,
        byte_slice.is_error,
        &byte_slice.provenance,
        "nonce-remote",
    );
    assert!(framed_remote.contains("<untrusted-data source=\"mcp:logs\" nonce=\"nonce-remote\">"));

    // Grep with context lines on oversized single-line match respects `max_bytes` and reports `capped = true`.
    let grep_res = reg
        .execute(
            &call(
                "receipt_get",
                json!({"id": remote_id, "grep": "ERROR:", "context_lines": 1, "max_bytes": 512}),
            ),
            &sb,
        )
        .await;
    assert!(!grep_res.is_error, "{}", grep_res.content);
    assert_eq!(
        grep_res.provenance,
        bee::provider::Provenance::Remote {
            source: "mcp:logs".into()
        }
    );
    let parsed_grep: serde_json::Value =
        serde_json::from_str(strip_banner(&grep_res.content)).unwrap();
    assert_eq!(parsed_grep["mode"], "grep");
    assert_eq!(parsed_grep["match_count"], 1);
    assert_eq!(parsed_grep["capped"], true);
    let grep_slice = parsed_grep["slice"].as_str().unwrap();
    assert!(grep_slice.len() <= 512, "got {} bytes", grep_slice.len());
    assert!(grep_slice.contains("2- context before"));
    assert!(grep_slice.contains("3: ERROR:"));

    // Invalid combination (`grep` + `offset`) fails cleanly.
    let bad = reg
        .execute(
            &call(
                "receipt_get",
                json!({"id": child_id, "grep": "ok", "offset": 1}),
            ),
            &sb,
        )
        .await;
    assert!(bad.is_error);
}

#[tokio::test]
async fn receipt_history_recovers_call_identity_without_embedding_result_bodies() {
    let root = tempfile::tempdir().unwrap();
    let store = EvidenceStore::new(root.path().join("evidence"), "history-test");
    let identified = |id: &str, tool: &str, arguments: serde_json::Value| ToolCall {
        id: id.into(),
        name: tool.into(),
        arguments,
        signature: None,
    };
    let mut ids = Vec::new();
    for (id, tool, args, body) in [
        (
            "c0",
            "bash",
            json!({"command":"cat first.log"}),
            "first-secret-body",
        ),
        (
            "c1",
            "read_file",
            json!({"path":"src/lib.rs"}),
            "second-secret-body",
        ),
        (
            "c2",
            "bash",
            json!({"command":"git status"}),
            "third-secret-body",
        ),
    ] {
        ids.push(
            store
                .record(&identified(id, tool, args), &ToolResult::ok(body))
                .unwrap(),
        );
    }

    let page = store.history(bee::evidence::ReceiptFilter {
        limit: 2,
        ..Default::default()
    });
    assert_eq!(page.total, 3);
    assert_eq!(page.calls.len(), 2);
    assert_eq!(page.calls[0].call_id, "c2");
    assert_eq!(page.calls[1].call_id, "c1");
    assert!(page.next_before.is_some());
    let older = store.history(bee::evidence::ReceiptFilter {
        before: page.next_before,
        limit: 2,
        ..Default::default()
    });
    assert_eq!(older.calls.len(), 1);
    assert_eq!(older.calls[0].call_id, "c0");
    assert_eq!(older.calls[0].id, ids[0]);
    assert_eq!(older.next_before, None);

    let found = store.history(bee::evidence::ReceiptFilter {
        search: Some("FIRST.LOG".into()),
        ..Default::default()
    });
    assert_eq!(found.total, 1);
    assert_eq!(found.calls[0].call_id, "c0");
    let by_call = store.history(bee::evidence::ReceiptFilter {
        call_id: Some("c1".into()),
        ..Default::default()
    });
    assert_eq!(by_call.calls[0].tool, "read_file");
    let serialized = serde_json::to_string(&page).unwrap();
    assert!(!serialized.contains("secret-body"), "{serialized}");
    assert!(serialized.contains("git status"), "{serialized}");

    // The public tool exposes the same bounded projection, and its schema no longer requires id.
    let mut registry = ToolRegistry::new();
    registry.enable_evidence(store.clone());
    let schema = registry.schema_for("receipt_get").unwrap();
    assert!(schema.parameters["required"].is_null());
    let listed = registry
        .execute(
            &identified("history", "receipt_get", json!({})),
            &Sandbox::host(Vec::new()),
        )
        .await;
    assert!(!listed.is_error, "{}", listed.content);
    let body = listed
        .content
        .split_once('\n')
        .map_or(listed.content.as_str(), |(_, body)| body);
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(parsed["calls"].as_array().unwrap().len() >= 3);

    // A separately constructed reviewer gets no session history merely by sharing the directory.
    let reviewer = EvidenceStore::new(root.path().join("evidence"), "reviewer");
    assert_eq!(reviewer.history(Default::default()).total, 0);
    assert_eq!(reviewer.get(&ids[0]).unwrap().call_id, "c0");

    // Reattaching the owning durable session lazily rebuilds metadata from committed receipts.
    let session = bee::session::durable::SessionId(store.session_id().to_string());
    let reattached = EvidenceStore::for_session(root.path().join("evidence"), &session).unwrap();
    reattached.admit_committed(&ids);
    let restored = reattached.history(Default::default());
    assert_eq!(restored.total, 3);
    assert_eq!(restored.calls[0].call_id, "c2");
}
