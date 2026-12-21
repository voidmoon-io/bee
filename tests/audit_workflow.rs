//! Tests for the built-in `bee audit` workflow and report/SARIF rendering (spec 029).

use std::fs;
#[cfg(feature = "sec")]
use std::sync::Arc;

#[cfg(feature = "sec")]
use async_trait::async_trait;
#[cfg(feature = "sec")]
use bee::audit::EMBEDDED_WORKFLOW;
use bee::audit::{fold_ledger_report, report_from_view, to_sarif, write_report, AuditCoverage};
use bee::findings::{
    record, Finding, FindingSource, Impact, Ledger, LedgerEvent, ReceiptSummary, Severity,
    SeverityBand, Sighting,
};
#[cfg(feature = "sec")]
use bee::tools::registry_for;
#[cfg(feature = "sec")]
use bee::workflow::{
    run_workflow, validate_workflow_rooted, AgentStageExecutor, AgentStageInput, AgentStageOutput,
    StageStatus, ValidateOptions, WorkflowRunOptions, WorkflowRunStatus, WorkflowSpec,
};
use serde_json::{json, Value};

#[cfg(feature = "sec")]
struct StubAgent;

#[cfg(feature = "sec")]
impl StubAgent {
    fn ids(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(pos) = rest.find("security:") {
            let tail = &rest[pos..];
            let end = tail.find('"').unwrap_or(tail.len());
            let id = &tail[..end];
            if !id.is_empty() && !out.iter().any(|x| x == id) {
                out.push(id.to_string());
            }
            rest = &tail[end.max(1)..];
        }
        out
    }
}

#[cfg(feature = "sec")]
#[async_trait]
impl AgentStageExecutor for StubAgent {
    async fn run_agent_stage(&self, input: AgentStageInput) -> Result<AgentStageOutput, String> {
        let output: Value = match input.stage_id.as_str() {
            "triage" => {
                let ids = Self::ids(&input.framed_task);
                let assessments: Vec<Value> = ids
                    .into_iter()
                    .map(|id| {
                        json!({
                            "id": id,
                            "assessment": "supported",
                            "reason": "stub triage"
                        })
                    })
                    .collect();
                json!({ "assessments": assessments })
            }
            "prove" => json!({
                "path": "app.py",
                "line": 1,
                "class": "sql-injection",
                "title": "SQL query built by string interpolation",
                "recorded": false,
                "finding_id": "",
                "proof": "source-only",
                "reason": "stub prove"
            }),
            "cold_review" => json!({
                "finding_id": "",
                "assessment": "insufficient",
                "reason": "stub review"
            }),
            other => return Err(format!("unexpected agent stage '{other}'")),
        };
        Ok(AgentStageOutput {
            status: StageStatus::Completed,
            output,
            llm_calls: 1,
            tool_calls: 1,
            usage: None,
            duration_ms: 1,
            error: None,
            transcript_path: None,
            feedback: Vec::new(),
            exit_gate_unmet: Vec::new(),
        })
    }
}

#[cfg(feature = "sec")]
#[test]
fn embedded_workflow_parses_and_validates_when_sec_features_are_built() {
    let spec = WorkflowSpec::from_toml(EMBEDDED_WORKFLOW).expect("embedded workflow parses");
    assert_eq!(spec.name, "bee-audit");
    assert_eq!(spec.entry, "pin");
    for stage in [
        "pin",
        "collect",
        "batch",
        "triage",
        "flatten",
        "queue",
        "prove",
        "queue_review",
        "cold_review",
        "report",
    ] {
        assert!(spec.stages.contains_key(stage), "missing stage {stage}");
    }
    let dir = tempfile::tempdir().unwrap();
    validate_workflow_rooted(
        &spec,
        dir.path(),
        None,
        None,
        &ValidateOptions {
            skip_policy_compile: true,
        },
    )
    .expect("embedded workflow validates");
}

#[cfg(feature = "sec")]
#[tokio::test]
async fn embedded_workflow_runs_end_to_end_offline_with_a_stub_agent() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    fs::write(
        repo.join("app.py"),
        "def search(uid):\n    query = \"SELECT * FROM users WHERE id = \" + uid\n    return query\n",
    )
    .unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "audit@test.invalid"],
        vec!["config", "user.name", "Audit Test"],
        vec!["add", "app.py"],
        vec!["commit", "-q", "-m", "fixture"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(repo)
            .status()
            .expect("git available");
        assert!(status.success(), "git {args:?} failed");
    }

    let spec = WorkflowSpec::from_toml(EMBEDDED_WORKFLOW).unwrap();
    let registry = Arc::new(registry_for(&["bash".to_string()], None));
    let report = run_workflow(
        &spec,
        &WorkflowRunOptions {
            workflow_dir: repo.to_path_buf(),
            workdir: Some(repo.to_path_buf()),
            inputs: Default::default(),
            validate_opts: ValidateOptions {
                skip_policy_compile: true,
            },
            delegation_max_concurrent: 2,
            agent_executor: Some(Arc::new(StubAgent)),
            deterministic_registry: Some(registry),
            run_id: Some("audit-test-1".into()),
            ..Default::default()
        },
    )
    .await
    .expect("audit workflow runs");

    assert_eq!(report.status, WorkflowRunStatus::Completed);
    let pin = &report.outputs["pin"];
    assert_eq!(pin["commit"].as_str().unwrap().len(), 40);
    let collect = &report.outputs["collect"];
    assert!(
        !collect["leads"].as_array().unwrap().is_empty(),
        "collect should find the SQL interpolation lead: {collect}"
    );
    assert!(collect["files_scanned"].as_u64().unwrap() >= 1);
    assert_eq!(report.outputs["flatten"]["counts"]["supported"], 1);
    assert_eq!(report.outputs["prove"].as_array().unwrap().len(), 1);
    let final_out = &report.outputs["report"];
    assert_eq!(final_out["decision"], "clear");
    assert_eq!(final_out["coverage"]["recorded"], 0);
    assert!(final_out["markdown"]
        .as_str()
        .unwrap()
        .contains("Bee source audit coverage"));
}

#[test]
fn report_generation_marks_proven_source_supported_and_asserted() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::at(dir.path().join(".bee/findings"));

    let asserted = Finding::new(
        "src/a.rs".into(),
        "path-traversal".into(),
        "Unchecked path".into(),
        "path flows to open".into(),
        FindingSource::Tool("model".into()),
    );
    let asserted_id = record(&ledger, asserted, Sighting::now("run-1")).unwrap();
    ledger
        .append(&LedgerEvent::Scored {
            id: asserted_id,
            severity: Severity {
                vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N".into(),
                score: 4.3,
                band: SeverityBand::Medium,
            },
        })
        .unwrap();

    let mut source_supported = Finding::new(
        "src/b.rs".into(),
        "sql-injection".into(),
        "SQL built by format".into(),
        "request query reaches execute".into(),
        FindingSource::Tool("model".into()),
    );
    let read_receipt = ReceiptSummary {
        id: "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
        tool: "source_read".into(),
        decision: None,
        impact_supported: None,
    };
    source_supported.evidence_refs = vec![read_receipt.id.clone()];
    source_supported.receipts = vec![read_receipt];
    source_supported.impact = Impact::from_receipts(&source_supported.receipts);
    record(&ledger, source_supported, Sighting::now("run-1")).unwrap();

    let mut proven = Finding::new(
        "src/c.rs".into(),
        "command-injection".into(),
        "Shell command built from input".into(),
        "reproduced in sandbox".into(),
        FindingSource::Tool("model".into()),
    );
    let proof_receipt = ReceiptSummary {
        id: "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        tool: "repro_run".into(),
        decision: Some("reproduced".into()),
        impact_supported: Some("supported".into()),
    };
    proven.evidence_refs = vec![proof_receipt.id.clone()];
    proven.receipts = vec![proof_receipt];
    proven.impact = Impact::from_receipts(&proven.receipts);
    let proven_id = record(&ledger, proven, Sighting::now("run-1")).unwrap();
    ledger
        .append(&LedgerEvent::Scored {
            id: proven_id,
            severity: Severity {
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
                score: 9.8,
                band: SeverityBand::Critical,
            },
        })
        .unwrap();

    let coverage = AuditCoverage {
        files_scanned: 3,
        leads_total: 5,
        batches: 2,
        supported: 3,
        contradicted: 1,
        insufficient: 1,
        known: 0,
        recorded: 3,
        proof_proven: 1,
        proof_source_only: 1,
        proof_unable: 0,
        cold_review_supported: 2,
        cold_review_contradicted: 0,
        cold_review_insufficient: 1,
        ..Default::default()
    };
    let report = fold_ledger_report(
        &ledger,
        "review",
        Some(coverage),
        Some("run-1".into()),
        Some("a".repeat(40)),
    )
    .unwrap();
    assert_eq!(report.counts.total, 3);
    assert_eq!(report.counts.proven, 1);
    assert_eq!(report.counts.source_supported, 1);
    assert_eq!(report.counts.asserted, 1);
    assert_eq!(report.counts.critical, 1);
    assert_eq!(report.findings[0].class, "command-injection");
    assert_eq!(report.findings[0].grade.as_str(), "proven");

    let out = dir.path().join("reports");
    write_report(&out, &report).unwrap();
    let md = fs::read_to_string(out.join("audit-report.md")).unwrap();
    assert!(md.contains("proven 1, source-supported 1, asserted 1"));
    assert!(md.contains("## Coverage"));
    assert!(md.contains("What this does not prove"));
    let sarif: Value =
        serde_json::from_str(&fs::read_to_string(out.join("audit.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["level"], "error");
    assert_eq!(
        results[0]["partialFingerprints"]["beeFindingId/v1"],
        report.findings[0].id.as_str()
    );
    assert_eq!(results[0]["properties"]["evidence_grade"], "proven");
    let json: Value =
        serde_json::from_str(&fs::read_to_string(out.join("audit-report.json")).unwrap()).unwrap();
    assert_eq!(json["coverage"]["batches"], 2);
}

#[test]
fn audit_report_cli_writes_reports_from_existing_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join(".bee/findings");
    let ledger = Ledger::at(&ledger_dir);
    let finding = Finding::new(
        "src/x.rs".into(),
        "hardcoded-secret".into(),
        "Hardcoded token".into(),
        "literal token in source".into(),
        FindingSource::Scanner("pattern".into()),
    );
    record(&ledger, finding, Sighting::now("run-cli")).unwrap();

    let out_dir = dir.path().join("out");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bee"))
        .args([
            "audit",
            "report",
            "--dir",
            ledger_dir.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run bee audit report");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["decision"], "report");
    assert_eq!(parsed["counts"]["total"], 1);
    assert!(out_dir.join("audit-report.md").is_file());
    assert!(out_dir.join("audit-report.json").is_file());
    assert!(out_dir.join("audit.sarif").is_file());
}

#[test]
fn report_view_without_coverage_still_renders() {
    let view = bee::findings::View::default();
    let report = report_from_view(&view, "clear", None, None, None);
    assert_eq!(report.counts.total, 0);
    assert_eq!(to_sarif(&report)["runs"][0]["results"], json!([]));
    let md = bee::audit::render_markdown(&report);
    assert!(md.contains("No findings are recorded"));
}
