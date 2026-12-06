#![cfg(feature = "source")]

use bee::evidence::EvidenceStore;
use bee::provider::ToolCall;
use bee::tools::{registry_for, ToolResult};
use bee::{Sandbox, ToolRegistry};
use serde_json::{json, Value};

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: "fixture".into(),
        name: name.into(),
        arguments,
        signature: None,
    }
}

struct Fixture {
    root: tempfile::TempDir,
    store: EvidenceStore,
    registry: ToolRegistry,
    snapshot: String,
    source: String,
}

fn registry(store: &EvidenceStore, root: &std::path::Path) -> ToolRegistry {
    let mut registry = registry_for(&["hunt_checkpoint".into(), "hunt_resume".into()], None);
    registry.enable_evidence(store.clone());
    registry.set_deps(std::sync::Arc::new(
        (**registry.deps()).clone().with_security(
            &bee::security::SecurityConfig {
                findings_dir: Some(root.join("findings")),
                ..Default::default()
            },
            None,
            "hunt-test",
        ),
    ));
    registry
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let store = EvidenceStore::new(root.path().join("evidence"), "first-session");
        let pin = json!({"repository":"/fixture", "commit":"a".repeat(40), "tree":"b".repeat(40)});
        // Fixture producer receipts. Real scoped source production is tested in pinned_source.
        let snapshot = store
            .record(
                &call("source_pin", json!({})),
                &ToolResult::ok(pin.to_string()),
            )
            .unwrap();
        let source = store
            .record(
                &call("source_read", json!({})),
                &ToolResult::ok(
                    json!({
                        "pin":pin,"path":"src/auth.rs","blob":"c".repeat(40),
                        "file_sha256":"d".repeat(64),"range_sha256":"e".repeat(64),
                        "start_line":1,"end_line":2,"total_lines":2,"content":"guard\neffect\n"
                    })
                    .to_string(),
                ),
            )
            .unwrap();
        let registry = registry(&store, root.path());
        Self {
            root,
            store,
            registry,
            snapshot,
            source,
        }
    }

    fn input(&self) -> Value {
        json!({"snapshot":self.snapshot,"title":"Authorization boundary","actor":"Unauthenticated caller",
            "invariant":"Only owners may mutate records","hypothesis":"Alternate route skips guard",
            "countercheck":"Trace the alternate route's middleware","observation":"Found a guard and a write",
            "next_action":"Trace caller registration","unknowns":["Whether middleware is shared"],
            "status":"exploring","evidence":[{"receipt_id":self.source,"role":"guard"}]})
    }

    async fn save(&self, input: Value) -> String {
        let result = self
            .registry
            .execute(&call("hunt_checkpoint", input), &Sandbox::host(vec![]))
            .await;
        assert!(!result.is_error, "{}", result.content);
        result.receipt_id.unwrap()
    }

    fn remove(&self, id: &str) {
        std::fs::remove_file(
            self.root
                .path()
                .join("evidence")
                .join(format!("{}.json", &id[7..])),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn branches_survive_restart_and_history_pages_without_duplication() {
    let f = Fixture::new();
    let root = f.save(f.input()).await;
    let mut input = f.input();
    input["parent_id"] = json!(root);
    let left = f.save(input.clone()).await;
    input["observation"] = json!("Independent investigation branch");
    let right = f.save(input.clone()).await;
    input["parent_id"] = json!(left);
    let tip = f.save(input).await;
    let restarted_store = EvidenceStore::new(f.root.path().join("evidence"), "second-session");
    let restarted = registry(&restarted_store, f.root.path());
    let resumed = restarted
        .execute(
            &call("hunt_resume", json!({"id":tip,"limit":2})),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!resumed.is_error, "{}", resumed.content);
    let page: Value = serde_json::from_str(
        &restarted_store
            .get(&resumed.receipt_id.unwrap())
            .unwrap()
            .result
            .content,
    )
    .unwrap();
    assert_eq!(page["history"][0]["id"], left);
    assert_eq!(page["history"][1]["id"], tip);
    assert_eq!(page["older_checkpoint_id"], root);
    let older = bee::hunt::resume(
        &restarted_store,
        bee::hunt::ResumeInput {
            id: root.clone(),
            limit: 2,
        },
    )
    .unwrap();
    assert_eq!(older.history.len(), 1);
    assert!(older.older_checkpoint_id.is_none());
    let branch = bee::hunt::resume(
        &restarted_store,
        bee::hunt::ResumeInput {
            id: right.clone(),
            limit: 10,
        },
    )
    .unwrap();
    assert_eq!(
        branch
            .history
            .iter()
            .map(|e| e.id.as_str())
            .collect::<Vec<_>>(),
        vec![root.as_str(), right.as_str()]
    );
    let mut continuation = f.input();
    continuation["parent_id"] = json!(tip);
    let continued = restarted
        .execute(
            &call("hunt_checkpoint", continuation),
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!continued.is_error, "{}", continued.content);
    assert!(!f.root.path().join("findings/ledger.jsonl").exists());
}

#[tokio::test]
async fn rejects_forged_evidence_cross_pin_parents_and_unearned_status() {
    let f = Fixture::new();
    let root = f.save(f.input()).await;
    let mut cases = Vec::new();
    let mut input = f.input();
    input["evidence"][0]["receipt_id"] = json!(root);
    cases.push(input);
    let mut input = f.input();
    input["status"] = json!("source-supported");
    cases.push(input);
    let mut input = f.input();
    input["status"] = json!("rejected");
    cases.push(input);
    let mut input = f.input();
    input["status"] = json!("verified");
    cases.push(input);
    let mut input = f.input();
    input["actor"] = json!("  ");
    cases.push(input);
    let mut input = f.input();
    input["title"] = json!("x".repeat(257));
    cases.push(input);
    let mut input = f.input();
    input["parent_id"] = json!(format!("sha256:{}", "0".repeat(64)));
    cases.push(input);
    let other_pin = f
        .store
        .record(
            &call("source_pin", json!({})),
            &ToolResult::ok(
                json!({
                    "repository":"/fixture","commit":"f".repeat(40),"tree":"b".repeat(40)
                })
                .to_string(),
            ),
        )
        .unwrap();
    let mut input = f.input();
    input["snapshot"] = json!(other_pin);
    cases.push(input.clone());
    input["parent_id"] = json!(root);
    input["evidence"] = json!([]);
    cases.push(input);
    for input in cases {
        let result = f
            .registry
            .execute(&call("hunt_checkpoint", input), &Sandbox::host(vec![]))
            .await;
        assert!(result.is_error, "{}", result.content);
    }
    let mut supported = f.input();
    supported["status"] = json!("source-supported");
    supported["evidence"] = json!(["entrypoint", "effect", "countercheck"]
        .map(|role| json!({"receipt_id":f.source,"role":role})));
    let id = f.save(supported).await;
    let checkpoint: bee::hunt::Checkpoint =
        serde_json::from_str(&f.store.get(&id).unwrap().result.content).unwrap();
    assert_eq!(checkpoint.input.status, bee::hunt::Status::SourceSupported);
    assert_eq!(checkpoint.anchors[0].path, "src/auth.rs");
    assert!(!f.root.path().join("findings/ledger.jsonl").exists());
}

#[tokio::test]
async fn missing_evidence_is_visible_and_missing_history_is_an_error() {
    let f = Fixture::new();
    let root = f.save(f.input()).await;
    let mut input = f.input();
    input["parent_id"] = json!(root);
    let tip = f.save(input).await;
    f.remove(&f.source);
    let page = bee::hunt::resume(
        &f.store,
        bee::hunt::ResumeInput {
            id: tip.clone(),
            limit: 10,
        },
    )
    .unwrap();
    assert_eq!(page.history[0].evidence_problems[0].receipt_id, f.source);
    assert_eq!(page.history.len(), 2);
    f.remove(&root);
    assert!(bee::hunt::resume(&f.store, bee::hunt::ResumeInput { id: tip, limit: 10 }).is_err());
    assert!(bee::hunt::resume(
        &f.store,
        bee::hunt::ResumeInput {
            id: f.snapshot.clone(),
            limit: 10
        }
    )
    .is_err());
}

#[tokio::test]
async fn byte_budget_produces_a_cursor_and_oversize_checkpoints_are_refused() {
    let f = Fixture::new();
    let mut input = f.input();
    input["unknowns"] = json!(vec!["x".repeat(1024); 10]);
    let mut latest = f.save(input.clone()).await;
    for _ in 0..7 {
        input["parent_id"] = json!(latest);
        latest = f.save(input.clone()).await;
    }
    let page = bee::hunt::resume(
        &f.store,
        bee::hunt::ResumeInput {
            id: latest,
            limit: 10,
        },
    )
    .unwrap();
    assert!(page.history.len() < 8);
    assert!(page.older_checkpoint_id.is_some());
    assert!(serde_json::to_vec(&page).unwrap().len() <= 64 * 1024);
    input["unknowns"] = json!(vec!["x".repeat(1024); 20]);
    let refused = f
        .registry
        .execute(&call("hunt_checkpoint", input), &Sandbox::host(vec![]))
        .await;
    assert!(refused.is_error);
    assert!(refused.content.contains("16 KiB"));
}

#[tokio::test]
async fn normal_session_setup_enables_capture_for_hunt_tools() {
    let f = Fixture::new();
    let mut tools = registry_for(&["hunt_checkpoint".into(), "hunt_resume".into()], None);
    tools.set_deps(std::sync::Arc::new((**tools.deps()).clone().with_security(
        &bee::security::SecurityConfig {
            findings_dir: Some(f.root.path().into()),
            ..Default::default()
        },
        None,
        "normal-session",
    )));
    let result = tools
        .execute(&call("hunt_checkpoint", f.input()), &Sandbox::host(vec![]))
        .await;
    assert!(!result.is_error, "{}", result.content);
    let id = result.receipt_id.unwrap();
    assert_eq!(f.store.get(&id).unwrap().tool, "hunt_checkpoint");
    assert!(tools.contains("receipt_get"));
    for limit in [0, 11] {
        let refused = tools
            .execute(
                &call("hunt_resume", json!({"id":id,"limit":limit})),
                &Sandbox::host(vec![]),
            )
            .await;
        assert!(refused.is_error);
    }
    let mut input = f.input();
    input["verified"] = json!(true);
    let refused = tools
        .execute(&call("hunt_checkpoint", input), &Sandbox::host(vec![]))
        .await;
    assert!(refused.is_error);
}

// --- behavior-reproduced and observed anchors (impact-pivot issue 03) ---------------------------

fn repro_receipt(f: &Fixture, decision: &str, impact: &str) -> String {
    f.store
        .record(
            &call("repro_run", json!({})),
            &ToolResult::ok(json!({"decision": decision, "impact_supported": impact}).to_string()),
        )
        .unwrap()
}

fn exchange_receipt(f: &Fixture) -> String {
    f.store
        .record(
            &call("http_send", json!({"url": "https://t.example/"})),
            &ToolResult::ok(
                json!({
                    "id": "E1a2b3c4-7", "status": 200,
                    "headers_preview": [["Content-Security-Policy", "script-src 'self'"]],
                    "body_preview": "<p>Forbidden:\n   tenant mismatch</p>"
                })
                .to_string(),
            ),
        )
        .unwrap()
}

async fn try_save(f: &Fixture, input: Value) -> bee::tools::ToolResult {
    f.registry
        .execute(&call("hunt_checkpoint", input), &Sandbox::host(vec![]))
        .await
}

#[tokio::test]
async fn behavior_reproduced_needs_a_reproduction_with_unproven_impact() {
    let f = Fixture::new();
    let mut input = f.input();
    input["status"] = json!("behavior-reproduced");

    // The source range reads "guard\neffect\n": the quote matches with whitespace collapsed.
    input["countercheck"] = json!("guard  effect");
    let unproven = repro_receipt(&f, "reproduced", "unknown");
    input["evidence"] = json!([
        {"receipt_id": unproven, "role": "effect"},
        {"receipt_id": f.source, "role": "countercheck"}
    ]);
    let id = f.save(input.clone()).await;
    let receipt = f.store.get(&id).unwrap();
    let saved: bee::hunt::Checkpoint = serde_json::from_str(&receipt.result.content).unwrap();
    assert_eq!(saved.schema_version, 3);
    assert_eq!(saved.observed[0].decision.as_deref(), Some("reproduced"));
    assert_eq!(
        saved.behavior,
        Some(bee::hunt::BehaviorEvidence::Controlled),
        "a repro_run has its own control"
    );

    let proven = repro_receipt(&f, "reproduced", "supported");
    input["evidence"] = json!([
        {"receipt_id": proven, "role": "effect"},
        {"receipt_id": f.source, "role": "countercheck"}
    ]);
    let refused = try_save(&f, input.clone()).await;
    assert!(refused.is_error);
    assert!(
        refused
            .content
            .contains("proven impact is not a pivot point"),
        "{}",
        refused.content
    );

    let not_reproduced = repro_receipt(&f, "not-reproduced", "unknown");
    input["evidence"] = json!([{"receipt_id": not_reproduced, "role": "effect"}]);
    assert!(try_save(&f, input.clone()).await.is_error);

    input["evidence"] = json!([{"receipt_id": f.source, "role": "effect"}]);
    assert!(
        try_save(&f, input).await.is_error,
        "a source read is not a reproduction"
    );
}

#[tokio::test]
async fn an_http_investigation_checkpoints_without_a_snapshot_and_branches() {
    let f = Fixture::new();
    let exchange = exchange_receipt(&f);
    let mut input = f.input();
    input.as_object_mut().unwrap().remove("snapshot");
    input["status"] = json!("behavior-reproduced");
    input["countercheck"] = json!("`Content-Security-Policy: script-src 'self'`");
    input["evidence"] = json!([
        {"receipt_id": exchange, "role": "effect"},
        {"receipt_id": exchange, "role": "countercheck"}
    ]);
    let gap = f.save(input.clone()).await;

    let mut branch = input.clone();
    branch["parent_id"] = json!(gap);
    branch["status"] = json!("rejected");
    branch["evidence"] = json!([{"receipt_id": exchange, "role": "countercheck"}]);
    let child = f.save(branch).await;

    let page = bee::hunt::resume(
        &f.store,
        bee::hunt::ResumeInput {
            id: child,
            limit: 3,
        },
    )
    .unwrap();
    assert_eq!(page.history.len(), 2);
    assert!(page.history[0].checkpoint.pin.is_none());
    assert_eq!(
        page.history[0].checkpoint.observed[0]
            .exchange_id
            .as_deref(),
        Some("E1a2b3c4-7")
    );
    assert!(page.history.iter().all(|h| h.evidence_problems.is_empty()));

    // Without a snapshot there is no pin to read source at.
    input["evidence"] = json!([{"receipt_id": f.source, "role": "guard"}]);
    input["status"] = json!("exploring");
    let refused = try_save(&f, input).await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("needs a snapshot"),
        "{}",
        refused.content
    );
}

#[tokio::test]
async fn source_supported_still_needs_its_effect_in_source() {
    let f = Fixture::new();
    let exchange = exchange_receipt(&f);
    let mut input = f.input();
    input["status"] = json!("source-supported");
    input["evidence"] = json!([
        {"receipt_id": f.source, "role": "entrypoint"},
        {"receipt_id": exchange, "role": "effect"},
        {"receipt_id": f.source, "role": "countercheck"}
    ]);
    let refused = try_save(&f, input).await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("Effect in source"),
        "{}",
        refused.content
    );
}

/// hf-12: with a pivot-test cap set, code counts the gap's children and refuses the one past it.
/// A refused or invalid checkpoint takes no slot, and a checkpoint under another parent is not
/// counted.
#[tokio::test]
async fn a_test_cap_refuses_the_gap_child_past_it() {
    let mut f = Fixture::new();
    let gap = f.save(f.input()).await;
    let mut deps = (**f.registry.deps()).clone();
    deps.test_cap = Some(bee::hunt::TestCap::new(gap.clone(), 2));
    f.registry.set_deps(std::sync::Arc::new(deps));

    let mut child = f.input();
    child["parent_id"] = json!(gap);
    // Invalid: refused by validation, so it uses no slot.
    let mut invalid = child.clone();
    invalid["status"] = json!("source-supported");
    assert!(try_save(&f, invalid).await.is_error);

    let first = f.save(child.clone()).await;
    // Under another parent: not a test of the gap, not counted.
    let mut grandchild = f.input();
    grandchild["parent_id"] = json!(first);
    f.save(grandchild).await;
    f.save(child.clone()).await;

    let refused = try_save(&f, child).await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("pivot test cap reached") && refused.content.contains("at most 2"),
        "{}",
        refused.content
    );
}

// --- behavior evidence and the quoted blocker (harness-factory issue 11) --------------------------

fn behavior_check(f: &Fixture, verdict: &str) -> String {
    f.store
        .record(
            &call("http_impact", json!({"check": "behavior"})),
            &ToolResult::ok(
                json!({"id": "E1a2b3c4-7", "control": "E1a2b3c4-8", "check": "behavior",
                    "in_exchange": verdict == "supported", "in_control": false,
                    "behavior_supported": verdict, "complete": true})
                .to_string(),
            ),
        )
        .unwrap()
}

fn gap_input(f: &Fixture, effect: &str, countercheck: &str) -> Value {
    let mut input = f.input();
    input.as_object_mut().unwrap().remove("snapshot");
    input["status"] = json!("behavior-reproduced");
    input["countercheck"] = json!("Forbidden: tenant mismatch");
    input["evidence"] = json!([
        {"receipt_id": effect, "role": "effect"},
        {"receipt_id": countercheck, "role": "countercheck"}
    ]);
    input
}

fn saved(f: &Fixture, id: &str) -> bee::hunt::Checkpoint {
    serde_json::from_str(&f.store.get(id).unwrap().result.content).unwrap()
}

#[tokio::test]
async fn an_http_effect_without_a_controlled_check_is_marked_asserted() {
    let f = Fixture::new();
    let exchange = exchange_receipt(&f);

    let id = f.save(gap_input(&f, &exchange, &exchange)).await;
    let gap = saved(&f, &id);
    assert_eq!(gap.behavior, Some(bee::hunt::BehaviorEvidence::Asserted));
    let reply = try_save(&f, gap_input(&f, &exchange, &exchange)).await;
    assert!(
        reply.content.contains(r#""behavior":"asserted""#),
        "the reply shows it: {}",
        reply.content
    );

    // A behavior check that found the signal in the exploit and not in its sibling control.
    let controlled = behavior_check(&f, "supported");
    let id = f.save(gap_input(&f, &controlled, &exchange)).await;
    assert_eq!(
        saved(&f, &id).behavior,
        Some(bee::hunt::BehaviorEvidence::Controlled)
    );
    assert_eq!(
        saved(&f, &id).observed[0].behavior_supported.as_deref(),
        Some("supported")
    );

    // A behavior check that did not show it controls nothing: still asserted.
    let missed = behavior_check(&f, "not-supported");
    let id = f.save(gap_input(&f, &missed, &exchange)).await;
    assert_eq!(
        saved(&f, &id).behavior,
        Some(bee::hunt::BehaviorEvidence::Asserted)
    );

    // The model cannot supply the field.
    let mut input = gap_input(&f, &exchange, &exchange);
    input["behavior"] = json!("controlled");
    assert!(try_save(&f, input).await.is_error);

    // hunt_resume shows it.
    let page = bee::hunt::resume(&f.store, bee::hunt::ResumeInput { id, limit: 1 }).unwrap();
    assert_eq!(
        page.history[0].checkpoint.behavior,
        Some(bee::hunt::BehaviorEvidence::Asserted)
    );
}

#[tokio::test]
async fn behavior_reproduced_without_a_countercheck_anchor_is_refused() {
    let f = Fixture::new();
    let exchange = exchange_receipt(&f);
    let mut input = gap_input(&f, &exchange, &exchange);
    input["evidence"] = json!([{"receipt_id": exchange, "role": "effect"}]);
    let refused = try_save(&f, input).await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("requires a Countercheck anchor"),
        "{}",
        refused.content
    );
}

#[tokio::test]
async fn a_blocker_quote_not_in_the_countercheck_receipt_is_refused() {
    let f = Fixture::new();
    let exchange = exchange_receipt(&f);

    let mut input = gap_input(&f, &exchange, &exchange);
    input["countercheck"] = json!("the WAF blocked it");
    let refused = try_save(&f, input).await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("was not found there"),
        "{}",
        refused.content
    );

    // The quote is in the exchange, but the countercheck anchor is another receipt.
    let mut input = gap_input(&f, &exchange, &exchange);
    input["evidence"] = json!([
        {"receipt_id": exchange, "role": "effect"},
        {"receipt_id": behavior_check(&f, "supported"), "role": "countercheck"}
    ]);
    assert!(try_save(&f, input).await.is_error);

    // Matching is case-sensitive, and a near-empty quote matches nothing.
    let mut input = gap_input(&f, &exchange, &exchange);
    input["countercheck"] = json!("forbidden: Tenant Mismatch");
    assert!(try_save(&f, input.clone()).await.is_error);
    input["countercheck"] = json!("`p`");
    assert!(try_save(&f, input).await.is_error);
}

#[tokio::test]
async fn an_old_behavior_reproduced_checkpoint_still_folds() {
    let f = Fixture::new();
    let exchange = exchange_receipt(&f);
    // A schema-2 gap saved before issue 11: no countercheck anchor, no `behavior`.
    let mut old_input = gap_input(&f, &exchange, &exchange);
    old_input["evidence"] = json!([{"receipt_id": exchange, "role": "effect"}]);
    let old = json!({
        "schema_version": 2,
        "input": old_input,
        "anchors": [],
        "observed": [{"receipt_id": exchange, "role": "effect", "tool": "http_send",
            "exchange_id": "E1a2b3c4-7"}]
    });
    let gap = f
        .store
        .record(
            &call("hunt_checkpoint", json!({})),
            &ToolResult::ok(old.to_string()),
        )
        .unwrap();

    let mut child = gap_input(&f, &exchange, &exchange);
    child["parent_id"] = json!(gap);
    child["status"] = json!("rejected");
    let child = f.save(child).await;
    let page = bee::hunt::resume(
        &f.store,
        bee::hunt::ResumeInput {
            id: child,
            limit: 3,
        },
    )
    .unwrap();
    assert_eq!(page.history.len(), 2);
    assert_eq!(page.history[0].checkpoint.schema_version, 2);
    assert_eq!(page.history[0].checkpoint.behavior, None);
}
