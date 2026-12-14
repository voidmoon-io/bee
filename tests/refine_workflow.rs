//! Integration tests for MOON-355: declarative `bee refine` workflow (`workflows/refine.toml`),
//! holdout-safe mining, $5 hard cap enforcement, gate decisions, and end-to-end `--mock` paired
//! execution with reversible candidate revision rollback.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use bee::harness_state::{HarnessStateStore, RevisionStatus};
use bee::refine::{
    gate_decision, mine_artifacts, validate_spend_cap, RefineError, RefineVerdict,
    HARD_MAX_SPEND_USD,
};
use bee::workflow::{validate_workflow_file, ValidateOptions};
use serde_json::json;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bee-moon355-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn workflows_refine_toml_validates_offline_under_moon351() {
    let wf_path = repo_root().join("workflows/refine.toml");
    let (spec, _dir, report) = validate_workflow_file(
        &wf_path,
        None,
        &ValidateOptions {
            skip_policy_compile: true,
        },
    )
    .expect("workflows/refine.toml must pass offline MOON-351 validation");

    assert_eq!(spec.name, "bee-refine");
    assert_eq!(spec.entry, "mine");
    assert_eq!(spec.max_spend_usd, Some(5.0));
    assert_eq!(report.stage_count, 4);
    assert_eq!(
        report.deterministic_stages,
        vec![
            "evaluate".to_string(),
            "gate_and_report".to_string(),
            "mine".to_string(),
        ]
    );
    assert_eq!(report.agent_stages, vec!["propose".to_string()]);
    let propose = spec.stages.get("propose").expect("propose stage");
    assert_eq!(
        propose.tools,
        vec!["read_file".to_string(), "harness_state".to_string()]
    );
    assert!(propose.max_spend_usd.unwrap_or(99.0) <= 1.0);
}

#[test]
fn mine_artifacts_skips_holdout_and_aggregates_dev_telemetry() {
    let tmp = TempDir::new("mine");

    // 1. Development eval directory (should be mined).
    let dev_ep = tmp.path.join("dev-run/00-task1-baseline");
    fs::create_dir_all(&dev_ep).unwrap();
    fs::write(
        tmp.path.join("dev-run/manifest.json"),
        json!({"split": "development"}).to_string(),
    )
    .unwrap();
    fs::write(
        dev_ep.join("score.json"),
        json!({
            "task": {"id": "t1", "split": "development"},
            "diagnostics": {"outcome": "missed_vulnerability"},
            "step_metrics": {
                "total_calls": 10,
                "target_calls": 4,
                "analysis_calls": 2,
                "paperwork_calls": 4,
                "prompt_tokens": 1000,
                "cache_read_tokens": 200
            },
            "milestones": {
                "milestones_verified": 0,
                "milestones_claimed": 3,
                "total_spend_usd": 0.5
            }
        })
        .to_string(),
    )
    .unwrap();

    // 2. Holdout directory (MUST be skipped so holdout never leaks into mining!).
    let holdout_ep = tmp.path.join("holdout-run/00-secret-baseline");
    fs::create_dir_all(&holdout_ep).unwrap();
    fs::write(
        tmp.path.join("holdout-run/manifest.json"),
        json!({"split": "holdout"}).to_string(),
    )
    .unwrap();
    fs::write(
        holdout_ep.join("score.json"),
        json!({
            "task": {"id": "h1", "split": "holdout"},
            "diagnostics": {"outcome": "unsupported_confirmation"},
            "milestones": {"milestones_verified": 99, "milestones_claimed": 0}
        })
        .to_string(),
    )
    .unwrap();

    let summary = mine_artifacts(std::slice::from_ref(&tmp.path), None);
    assert_eq!(summary.episodes_scanned, 1);
    assert!(summary.skipped_holdout_dirs >= 1);
    assert_eq!(summary.missed_vulnerabilities, 1);
    assert_eq!(
        summary.unsupported_confirmations, 0,
        "holdout directory must never be mined"
    );
    assert_eq!(summary.milestones_verified, 0);
    assert_eq!(summary.milestones_claimed, 3);
    assert!((summary.paperwork_share - 0.4).abs() < 1e-6);
    assert_eq!(summary.cache_reread_share, Some(0.2));
    assert!(summary
        .failure_modes
        .iter()
        .any(|m| m.starts_with("missed_vulnerability:")));
    assert!(summary
        .failure_modes
        .iter()
        .any(|m| m.starts_with("high_paperwork_share:")));
    assert!(summary
        .failure_modes
        .iter()
        .any(|m| m.starts_with("unverified_milestones:")));
}

#[test]
fn spend_cap_and_gate_decisions_fail_closed() {
    assert!(validate_spend_cap(HARD_MAX_SPEND_USD).is_ok());
    assert!(validate_spend_cap(2.5).is_ok());
    assert!(matches!(
        validate_spend_cap(5.01),
        Err(RefineError::BudgetExceeded(_))
    ));
    assert!(matches!(
        validate_spend_cap(0.0),
        Err(RefineError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_spend_cap(-1.0),
        Err(RefineError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_spend_cap(f64::NAN),
        Err(RefineError::InvalidConfig(_))
    ));

    assert_eq!(
        gate_decision(
            &json!({"recommendation": "holdout_signal_requires_review_and_regression_checks", "errors": [], "milestone_regressions": []}),
            true
        ),
        RefineVerdict::RecommendCandidate
    );
    // Over-cap forces retain_baseline even when eval recommendation is positive.
    assert_eq!(
        gate_decision(
            &json!({"recommendation": "holdout_signal_requires_review_and_regression_checks", "errors": [], "milestone_regressions": []}),
            false
        ),
        RefineVerdict::RetainBaseline
    );
    // Verified-milestone regression forces retain_baseline.
    assert_eq!(
        gate_decision(
            &json!({"recommendation": "holdout_signal_requires_review_and_regression_checks", "errors": [], "milestone_regressions": [{"pair": [0, "t1"]}]}),
            true
        ),
        RefineVerdict::RetainBaseline
    );
    assert_eq!(
        gate_decision(
            &json!({"recommendation": "mock_pipeline_only", "errors": []}),
            true
        ),
        RefineVerdict::MockPipelineOnly
    );
    assert_eq!(
        gate_decision(
            &json!({"recommendation": "insufficient_evidence", "errors": []}),
            true
        ),
        RefineVerdict::InsufficientEvidence
    );
    assert_eq!(
        gate_decision(
            &json!({"recommendation": "mock_pipeline_only", "errors": ["tampered"]}),
            true
        ),
        RefineVerdict::InvalidComparison
    );
}

#[test]
fn bee_refine_mock_end_to_end_produces_report_and_reversible_candidate() {
    let tmp = TempDir::new("e2e-mock");
    let out_dir = tmp.path.join("cycle-01");
    let hs_dir = tmp.path.join("harness-state");
    let bee_bin = Path::new(env!("CARGO_BIN_EXE_bee"));
    let root = repo_root();

    let output = Command::new(bee_bin)
        .current_dir(&root)
        .env("HOME", &tmp.path)
        .env("XDG_CONFIG_HOME", tmp.path.join("config"))
        .env("XDG_STATE_HOME", tmp.path.join("state"))
        .args([
            "refine",
            "--mock",
            "--workflow",
            root.join("workflows/refine.toml").to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--harness-state-dir",
            hs_dir.to_str().unwrap(),
            "--corpus",
            "source-v2",
            "--split",
            "holdout",
            "--repeats",
            "1",
            "--max-spend-usd",
            "5.0",
            "--json",
        ])
        .output()
        .expect("run bee refine --mock");

    assert!(
        output.status.success(),
        "bee refine --mock failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid refine-report json");
    assert_eq!(report["verdict"], "mock_pipeline_only");
    assert_eq!(report["automatic_promotion"], false);
    assert_eq!(report["spend"]["within_cap"], true);
    assert_eq!(report["spend"]["total_spend_usd"], 0.0);
    assert_eq!(report["evaluation"]["corpus"], "source-v2");
    assert_eq!(report["evaluation"]["split"], "holdout");
    assert_eq!(report["evaluation"]["report"]["complete_pairs"], 4);

    let rev_id = report["candidate"]["revision_id"]
        .as_str()
        .expect("candidate revision_id");
    assert!(!rev_id.is_empty());

    // Confirm REPORT.md and refine-report.json exist on disk.
    let md = fs::read_to_string(out_dir.join("REPORT.md")).expect("REPORT.md");
    assert!(md.contains("Automatic promotion:** `false`"));
    assert!(md.contains(rev_id));
    assert!(out_dir.join("refine-report.json").is_file());

    // Confirm candidate revision is strictly `Candidate` (never auto-promoted!) and rolls back cleanly.
    let store = HarnessStateStore::new(&hs_dir);
    let view = store.load_view().expect("load harness-state view");
    let rec = view.find_revision(rev_id).expect("revision in ledger");
    assert_eq!(rec.status, RevisionStatus::Candidate);

    let rb = Command::new(bee_bin)
        .args([
            "harness",
            "--dir",
            hs_dir.to_str().unwrap(),
            "rollback",
            rev_id,
            "--reason",
            "mock cycle cleanup",
        ])
        .output()
        .expect("run bee harness rollback");
    assert!(rb.status.success(), "{:?}", rb);
    assert_eq!(
        store
            .load_view()
            .unwrap()
            .find_revision(rev_id)
            .unwrap()
            .status,
        RevisionStatus::RolledBack
    );
}
