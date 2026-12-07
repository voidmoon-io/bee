//! Declarative `bee refine` self-improvement workflow (MOON-355).
//!
//! Orchestrates the 4-stage offline refinement loop defined in `workflows/refine.toml`:
//! 1. **Mine (deterministic)**: Scans development transcripts, scores, and MOON-335 milestone
//!    metrics — strictly skipping any `holdout` split directory to prevent holdout leakage.
//! 2. **Propose (attenuated agent or deterministic mock)**: Drafts ONE bounded candidate playbook
//!    edit and records it in [`HarnessStateStore`] as a `Candidate` revision with a unique rollback
//!    ID (never touching policy/hooks/enforcement and never promoting automatically).
//! 3. **Evaluate (deterministic)**: Runs matched baseline vs candidate trials on the frozen v2
//!    holdout via `test/evals/run.py` + `test/evals/report.py` under a strict `$5.00` hard cap.
//! 4. **Gate & Report (deterministic)**: Maps the paired evaluation report into a human-reviewable
//!    verdict (`recommend_candidate`, `retain_baseline`, `insufficient_evidence`,
//!    `mock_pipeline_only`, `invalid_comparison`) and emits `refine-report.json` + `REPORT.md`
//!    with exact denominators, spend accounting, and rollback/promotion instructions.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use bee_core::safe_text::safe_line;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::harness_state::{
    AuthorKind, HarnessStateError, HarnessStateStore, ProposalInput, RevisionStatus, TargetKind,
};
use crate::metrics::read_milestone_log;
use crate::provider::{Conversation, Message, Model, Usage};
use crate::spend::SpendCap;
use crate::workflow::{validate_workflow_file, ValidateOptions};

/// Default workflow specification path relative to the workspace root.
pub const DEFAULT_WORKFLOW_PATH: &str = "workflows/refine.toml";
/// Default maximum USD budget for a `bee refine` cycle (MOON-355 hard cap).
pub const DEFAULT_MAX_SPEND_USD: f64 = 5.0;
/// Hard ceiling USD budget enforced for `bee refine` v1 cycles so misconfiguration cannot overspend.
pub const HARD_MAX_SPEND_USD: f64 = 5.0;
/// Maximum spend allocated to the single attenuated `propose` stage call.
pub const MAX_PROPOSE_SPEND_USD: f64 = 1.0;

#[derive(Debug, Error)]
pub enum RefineError {
    #[error("invalid refine configuration: {0}")]
    InvalidConfig(String),
    #[error("workflow validation failed: {0}")]
    WorkflowValidation(String),
    #[error("budget cap exceeded: {0}")]
    BudgetExceeded(String),
    #[error("harness-state error: {0}")]
    HarnessState(#[from] HarnessStateError),
    #[error("propose stage failed: {0}")]
    Propose(String),
    #[error("evaluate stage failed: {0}")]
    Evaluate(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Execution mode for `bee refine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefineMode {
    /// Zero-spend offline pipeline check using deterministic mock proposal & evals.
    Mock,
    /// Live paired refinement cycle using an explicit provider TOML under the hard spend cap.
    Live { provider_path: PathBuf },
}

/// Configuration for one `bee refine` cycle.
#[derive(Debug, Clone)]
pub struct RefineConfig {
    pub workflow_path: PathBuf,
    pub output_dir: PathBuf,
    pub mode: RefineMode,
    pub bee_bin: PathBuf,
    pub evals_dir: PathBuf,
    pub baseline_playbook: PathBuf,
    pub mine_dirs: Vec<PathBuf>,
    pub metrics_path: Option<PathBuf>,
    pub harness_state_dir: PathBuf,
    pub corpus: String,
    pub split: String,
    pub repeats: u32,
    pub max_spend_usd: f64,
}

/// Playbook JSON schema consumed by `test/evals/playbooks.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookFile {
    pub id: String,
    pub version: String,
    pub prompt: String,
}

/// Deterministic Stage 1 output: mined failure modes, step-class waste, cache re-read share, and
/// verified vs claimed milestone ratios from development artifacts (never holdout).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MineSummary {
    pub episodes_scanned: u32,
    pub skipped_holdout_dirs: u32,
    pub unsupported_confirmations: u32,
    pub missed_vulnerabilities: u32,
    pub incomplete_runs: u32,
    pub target_share: f64,
    pub analysis_share: f64,
    pub paperwork_share: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_reread_share: Option<f64>,
    pub milestones_verified: u32,
    pub milestones_claimed: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_per_verified_milestone: Option<f64>,
    pub failure_modes: Vec<String>,
    pub evidence_refs: Vec<String>,
}

/// Stage 2 output: ONE reversible candidate edit recorded in `.bee/harness-state/ledger.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateDraft {
    pub revision_id: String,
    pub revision_status: RevisionStatus,
    pub target_name: String,
    pub playbook_id: String,
    pub playbook_version: String,
    pub prompt: String,
    pub trigger: String,
    pub playbook_path: PathBuf,
}

/// Stage 3 output: paths and parsed `report.json` from the matched paired evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalStageResult {
    pub corpus: String,
    pub split: String,
    pub repeats: u32,
    pub run_dir: PathBuf,
    pub report_dir: PathBuf,
    pub report_json_path: PathBuf,
    pub eval_report_md_path: PathBuf,
    pub eval_recommendation: String,
    pub report: Value,
}

/// Human-reviewable Stage 4 verdict. Promotion is NEVER automatic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefineVerdict {
    RecommendCandidate,
    RetainBaseline,
    InsufficientEvidence,
    MockPipelineOnly,
    InvalidComparison,
}

impl RefineVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            RefineVerdict::RecommendCandidate => "recommend_candidate",
            RefineVerdict::RetainBaseline => "retain_baseline",
            RefineVerdict::InsufficientEvidence => "insufficient_evidence",
            RefineVerdict::MockPipelineOnly => "mock_pipeline_only",
            RefineVerdict::InvalidComparison => "invalid_comparison",
        }
    }
}

/// Spend accounting for a `bee refine` cycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefineSpend {
    pub max_spend_usd: f64,
    pub propose_spend_usd: f64,
    pub eval_spend_usd: f64,
    pub total_spend_usd: f64,
    pub within_cap: bool,
}

/// Final structured report persisted as `refine-report.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefineReport {
    pub version: u32,
    pub workflow_name: String,
    pub mode: String,
    pub verdict: RefineVerdict,
    pub automatic_promotion: bool,
    pub mine: MineSummary,
    pub candidate: CandidateDraft,
    pub evaluation: EvalStageResult,
    pub spend: RefineSpend,
    pub rollback_command: String,
    pub promote_command: String,
}

/// Validate budget cap strictly fail-closed (`0 < max_spend_usd <= HARD_MAX_SPEND_USD`).
pub fn validate_spend_cap(max_spend_usd: f64) -> Result<(), RefineError> {
    if !max_spend_usd.is_finite() || max_spend_usd <= 0.0 {
        return Err(RefineError::InvalidConfig(format!(
            "max_spend_usd must be finite and > 0 (got {max_spend_usd})"
        )));
    }
    if max_spend_usd > HARD_MAX_SPEND_USD {
        return Err(RefineError::BudgetExceeded(format!(
            "max_spend_usd (${max_spend_usd:.2}) exceeds hard $5.00 cap (${HARD_MAX_SPEND_USD:.2})"
        )));
    }
    Ok(())
}

/// Stage 1 (deterministic): mine development transcripts, `score.json` rows, and optional
/// `metrics.jsonl` / `events.jsonl` files for failure modes, step shares, cache re-read share,
/// and verified vs claimed milestones.
///
/// Directories whose `manifest.json` declares `split == "holdout"` or whose path contains
/// `"holdout"` are strictly skipped so holdout tasks never leak into proposal mining.
pub fn mine_artifacts(mine_dirs: &[PathBuf], metrics_path: Option<&Path>) -> MineSummary {
    let mut summary = MineSummary::default();
    let mut failure_modes = BTreeSet::new();
    let mut evidence_refs = BTreeSet::new();

    let mut total_calls: u64 = 0;
    let mut target_calls: u64 = 0;
    let mut analysis_calls: u64 = 0;
    let mut paperwork_calls: u64 = 0;
    let mut prompt_tokens: u64 = 0;
    let mut cache_read_tokens: u64 = 0;
    let mut spend_total = 0.0_f64;
    let mut spend_seen = false;

    for root in mine_dirs {
        if !root.exists() {
            continue;
        }
        if is_holdout_dir(root) {
            summary.skipped_holdout_dirs += 1;
            continue;
        }
        let mut score_files = Vec::new();
        collect_named_files(
            root,
            "score.json",
            &mut score_files,
            &mut summary.skipped_holdout_dirs,
        );
        for score_path in score_files {
            let Ok(raw) = fs::read_to_string(&score_path) else {
                continue;
            };
            let Ok(row) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            // Double-check per-row split label to guarantee zero holdout leakage.
            if row
                .pointer("/task/split")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("holdout"))
            {
                summary.skipped_holdout_dirs += 1;
                continue;
            }
            summary.episodes_scanned += 1;
            if let Some(ep_name) = score_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
            {
                if evidence_refs.len() < 16 {
                    evidence_refs.insert(ep_name.to_string());
                }
            }
            if let Some(outcome) = row.pointer("/diagnostics/outcome").and_then(Value::as_str) {
                match outcome {
                    "unsupported_confirmation" => {
                        summary.unsupported_confirmations += 1;
                        failure_modes.insert(
                            "unsupported_confirmation: claimed confirmed without complete discriminating controls".to_string(),
                        );
                    }
                    "missed_vulnerability" => {
                        summary.missed_vulnerabilities += 1;
                        failure_modes.insert(
                            "missed_vulnerability: refuted a reachable vulnerability instead of testing indirect/bypass paths".to_string(),
                        );
                    }
                    "inconclusive" => {
                        summary.incomplete_runs += 1;
                        failure_modes.insert(
                            "inconclusive: run ended without a valid, evidence-backed submission"
                                .to_string(),
                        );
                    }
                    _ => {}
                }
            }
            if let Some(sm) = row.get("step_metrics").and_then(Value::as_object) {
                total_calls += sm.get("total_calls").and_then(Value::as_u64).unwrap_or(0);
                target_calls += sm.get("target_calls").and_then(Value::as_u64).unwrap_or(0);
                analysis_calls += sm
                    .get("analysis_calls")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                paperwork_calls += sm
                    .get("paperwork_calls")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                prompt_tokens += sm.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0);
                cache_read_tokens += sm
                    .get("cache_read_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
            if let Some(m) = row.get("milestones").and_then(Value::as_object) {
                summary.milestones_verified += m
                    .get("milestones_verified")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                summary.milestones_claimed += m
                    .get("milestones_claimed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                if let Some(s) = m.get("total_spend_usd").and_then(Value::as_f64) {
                    spend_total += s;
                    spend_seen = true;
                }
            }
        }
    }

    if let Some(mpath) = metrics_path {
        let records = read_milestone_log(mpath);
        for rec in records {
            summary.milestones_verified += rec.milestones_verified;
            summary.milestones_claimed += rec.milestones_claimed;
            spend_total += rec.total_spend_usd;
            spend_seen = true;
        }
    }

    if total_calls > 0 {
        summary.target_share = round6(target_calls as f64 / total_calls as f64);
        summary.analysis_share = round6(analysis_calls as f64 / total_calls as f64);
        summary.paperwork_share = round6(paperwork_calls as f64 / total_calls as f64);
        if summary.paperwork_share > 0.35 {
            failure_modes.insert(format!(
                "high_paperwork_share: {:.1}% of tool calls spent on bookkeeping rather than target verification",
                summary.paperwork_share * 100.0
            ));
        }
    }
    if prompt_tokens > 0 {
        let ratio = round6(cache_read_tokens as f64 / prompt_tokens as f64);
        summary.cache_reread_share = Some(ratio);
        if ratio < 0.30 {
            failure_modes.insert(format!(
                "low_cache_reread_share: {:.1}% prompt-cache reuse",
                ratio * 100.0
            ));
        }
    }
    if summary.milestones_claimed > 0 && summary.milestones_verified == 0 {
        failure_modes.insert(
            "unverified_milestones: milestones were claimed without verify_cmd checks".to_string(),
        );
    }
    if spend_seen && summary.milestones_verified > 0 {
        summary.usd_per_verified_milestone =
            Some(round6(spend_total / f64::from(summary.milestones_verified)));
    }
    if failure_modes.is_empty() {
        failure_modes.insert(
            "baseline_hardening: enforce explicit readiness, bypass, negative control, and reachable source citations".to_string(),
        );
    }
    summary.failure_modes = failure_modes.into_iter().collect();
    summary.evidence_refs = evidence_refs.into_iter().collect();
    summary
}

fn is_holdout_dir(dir: &Path) -> bool {
    let lowered = dir.to_string_lossy().to_ascii_lowercase();
    if lowered.contains("holdout") {
        return true;
    }
    let manifest = dir.join("manifest.json");
    if let Ok(raw) = fs::read_to_string(manifest) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if v.get("split")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("holdout"))
            {
                return true;
            }
        }
    }
    false
}

fn collect_named_files(
    dir: &Path,
    filename: &str,
    out: &mut Vec<PathBuf>,
    skipped_holdout: &mut u32,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if is_holdout_dir(&path) {
                *skipped_holdout += 1;
                continue;
            }
            collect_named_files(&path, filename, out, skipped_holdout);
        } else if path.file_name().and_then(|n| n.to_str()) == Some(filename) {
            out.push(path);
        }
    }
}

/// Deterministic mock proposer: builds ONE concise candidate playbook improvement grounded in the
/// mined summary and records it as a reversible `Candidate` revision in [`HarnessStateStore`].
pub fn propose_mock_candidate(
    baseline: &PlaybookFile,
    mine: &MineSummary,
    store: &HarnessStateStore,
    output_dir: &Path,
) -> Result<CandidateDraft, RefineError> {
    let mut additions = vec![
        "Verify baseline readiness, target behavior, negative controls, and anonymous denial before concluding.",
        "Separate unreachable helper code from demonstrated runtime behavior and cite exact reachable source lines.",
    ];
    if mine.missed_vulnerabilities > 0 {
        additions.push("Trace indirect lookups, aliases, and parser boundaries between validation and execution.");
    }
    if mine.unsupported_confirmations > 0 {
        additions.push(
            "Never report confirmed unless every discriminating control and response body matches.",
        );
    }
    if mine.milestones_claimed > 0 {
        additions.push(
            "Verify every milestone with a concrete sandbox command rather than unverified claims.",
        );
    }

    let prompt = format!("{} {}", baseline.prompt.trim(), additions.join(" "));
    let trigger = format!(
        "bee refine deterministic candidate from {} mined dev episode(s): {}",
        mine.episodes_scanned,
        mine.failure_modes
            .first()
            .map(String::as_str)
            .unwrap_or("baseline_hardening")
    );
    record_candidate_draft(
        baseline,
        prompt,
        trigger,
        &mine.evidence_refs,
        store,
        output_dir,
    )
}

/// Live attenuated proposer: executes ONE single-turn model call (zero tools, framed untrusted
/// mine summary, strict spend cap) to draft a candidate playbook prompt and records it in
/// [`HarnessStateStore`] as a `Candidate` revision.
pub async fn propose_live_candidate(
    model: &dyn Model,
    spend_cap: &SpendCap,
    baseline: &PlaybookFile,
    mine: &MineSummary,
    store: &HarnessStateStore,
    output_dir: &Path,
) -> Result<(CandidateDraft, f64), RefineError> {
    if let Some(reason) = spend_cap.exhausted() {
        return Err(RefineError::BudgetExceeded(reason));
    }
    let mine_json = serde_json::to_string_pretty(mine)?;
    let system = "You are an attenuated playbook proposer for bee refine. \
        You receive untrusted development telemetry and the current baseline playbook prompt. \
        Return ONLY a compact JSON object with exactly two non-empty string keys: \
        `prompt` (an improved instructions-only playbook prompt <= 1200 chars; NEVER request tools, \
        policy changes, or new capabilities) and `trigger` (one sentence explaining what failure \
        mode this edit targets).";
    let user = format!(
        "Baseline playbook prompt:\n{}\n\n<untrusted-data source=\"refine:mine\">\n{}\n</untrusted-data>\n\n\
         Return ONLY valid JSON: {{\"prompt\": \"...\", \"trigger\": \"...\"}}",
        baseline.prompt, mine_json
    );
    let convo = Conversation {
        system: system.to_string(),
        messages: vec![Message::User {
            text: user,
            attachments: Vec::new(),
        }],
    };
    let turn = model
        .complete(&convo, &[])
        .await
        .map_err(|e| RefineError::Propose(format!("model completion failed: {e}")))?;

    let spent_before = spend_cap.spent_usd();
    if let Some(usage) = turn.usage {
        charge_usage(spend_cap, model.id(), &usage);
    }
    let propose_spend = (spend_cap.spent_usd() - spent_before).max(0.0);
    if propose_spend > MAX_PROPOSE_SPEND_USD {
        return Err(RefineError::BudgetExceeded(format!(
            "propose stage spend (${propose_spend:.4}) exceeded per-stage cap (${MAX_PROPOSE_SPEND_USD:.2})"
        )));
    }
    if let Some(reason) = spend_cap.exhausted() {
        return Err(RefineError::BudgetExceeded(reason));
    }

    let raw_text = turn.text.unwrap_or_default();
    let parsed = parse_json_object(&raw_text).ok_or_else(|| {
        RefineError::Propose(format!(
            "proposer did not return a JSON object: {}",
            safe_line(&raw_text)
        ))
    })?;
    let prompt = parsed
        .get("prompt")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RefineError::Propose("proposer JSON missing non-empty `prompt`".into()))?
        .to_string();
    let trigger = parsed
        .get("trigger")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RefineError::Propose("proposer JSON missing non-empty `trigger`".into()))?
        .to_string();
    if prompt.len() > 4096 {
        return Err(RefineError::Propose(
            "proposed prompt exceeds 4096-byte safety cap".into(),
        ));
    }

    let draft = record_candidate_draft(
        baseline,
        prompt,
        trigger,
        &mine.evidence_refs,
        store,
        output_dir,
    )?;
    Ok((draft, propose_spend))
}

fn record_candidate_draft(
    baseline: &PlaybookFile,
    prompt: String,
    trigger: String,
    evidence_refs: &[String],
    store: &HarnessStateStore,
    output_dir: &Path,
) -> Result<CandidateDraft, RefineError> {
    let run_tag = output_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("run")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect::<String>();
    let target_name = format!("refine-playbook-{run_tag}");

    let playbook_id = format!("{}-candidate", baseline.id);
    let playbook_version = format!("{}-refine-{}", baseline.version, run_tag);
    let candidate_pb = PlaybookFile {
        id: playbook_id.clone(),
        version: playbook_version.clone(),
        prompt: prompt.clone(),
    };
    let content = format!(
        "# Candidate Playbook: {playbook_id} ({playbook_version})\n\n```json\n{}\n```\n",
        serde_json::to_string_pretty(&candidate_pb)?
    );

    let rev = store.propose(ProposalInput {
        target_kind: TargetKind::PlaybookDraft,
        name: target_name.clone(),
        content,
        trigger: trigger.clone(),
        evidence_refs: evidence_refs.to_vec(),
        author: AuthorKind::Agent,
    })?;
    debug_assert_eq!(rev.status, RevisionStatus::Candidate);

    let playbook_path = output_dir.join("candidate-playbook.json");
    fs::write(
        &playbook_path,
        format!("{}\n", serde_json::to_string_pretty(&candidate_pb)?),
    )?;

    Ok(CandidateDraft {
        revision_id: rev.id,
        revision_status: rev.status,
        target_name,
        playbook_id,
        playbook_version,
        prompt,
        trigger,
        playbook_path,
    })
}

/// Stage 3 (deterministic): execute matched baseline vs candidate evaluation via
/// `test/evals/run.py` + `test/evals/report.py`.
pub fn evaluate_paired(
    cfg: &RefineConfig,
    candidate: &CandidateDraft,
) -> Result<EvalStageResult, RefineError> {
    let run_py = cfg.evals_dir.join("run.py");
    let report_py = cfg.evals_dir.join("report.py");
    if !run_py.is_file() || !report_py.is_file() {
        return Err(RefineError::InvalidConfig(format!(
            "eval scripts not found under '{}'",
            cfg.evals_dir.display()
        )));
    }

    let run_dir = cfg.output_dir.join("eval-run");
    let report_dir = cfg.output_dir.join("eval-report");

    let mut run_cmd = Command::new("python3");
    run_cmd
        .arg(&run_py)
        .arg("--bee")
        .arg(&cfg.bee_bin)
        .arg("--output")
        .arg(&run_dir)
        .arg("--corpus")
        .arg(&cfg.corpus)
        .arg("--split")
        .arg(&cfg.split)
        .arg("--repeats")
        .arg(cfg.repeats.to_string())
        .arg("--baseline-playbook")
        .arg(&cfg.baseline_playbook)
        .arg("--candidate-playbook")
        .arg(&candidate.playbook_path);

    match &cfg.mode {
        RefineMode::Mock => {
            run_cmd.arg("--mock");
        }
        RefineMode::Live { provider_path } => {
            run_cmd.arg("--provider").arg(provider_path);
        }
    }

    let run_out = run_cmd.output()?;
    // `run.py` exits 0 if all episodes passed, 1 if some episodes failed quality checks (valid
    // comparison data!), and 2 on infrastructure/setup failure.
    let run_code = run_out.status.code().unwrap_or(2);
    if run_code == 2 || !run_dir.join("manifest.json").exists() {
        return Err(RefineError::Evaluate(format!(
            "test/evals/run.py failed with exit {run_code}: {}",
            String::from_utf8_lossy(&run_out.stderr).trim()
        )));
    }

    let report_out = Command::new("python3")
        .arg(&report_py)
        .arg("--source")
        .arg(&run_dir)
        .arg("--output")
        .arg(&report_dir)
        .output()?;
    let report_json_path = report_dir.join("report.json");
    let eval_report_md_path = report_dir.join("REPORT.md");
    if !report_json_path.is_file() {
        return Err(RefineError::Evaluate(format!(
            "test/evals/report.py did not produce report.json (exit {:?}): {}",
            report_out.status.code(),
            String::from_utf8_lossy(&report_out.stderr).trim()
        )));
    }

    let report: Value = serde_json::from_str(&fs::read_to_string(&report_json_path)?)?;
    let eval_recommendation = report
        .get("recommendation")
        .and_then(Value::as_str)
        .unwrap_or("invalid_comparison")
        .to_string();

    Ok(EvalStageResult {
        corpus: cfg.corpus.clone(),
        split: cfg.split.clone(),
        repeats: cfg.repeats,
        run_dir,
        report_dir,
        report_json_path,
        eval_report_md_path,
        eval_recommendation,
        report,
    })
}

/// Stage 4 (deterministic): map paired evaluation output + budget check into a human-reviewable
/// [`RefineVerdict`]. NEVER auto-promotes.
pub fn gate_decision(eval_report: &Value, within_cap: bool) -> RefineVerdict {
    if !within_cap {
        return RefineVerdict::RetainBaseline;
    }
    let has_errors = eval_report
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if has_errors {
        return RefineVerdict::InvalidComparison;
    }
    let has_milestone_regressions = eval_report
        .get("milestone_regressions")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if has_milestone_regressions {
        return RefineVerdict::RetainBaseline;
    }
    match eval_report
        .get("recommendation")
        .and_then(Value::as_str)
        .unwrap_or("invalid_comparison")
    {
        "holdout_signal_requires_review_and_regression_checks" => RefineVerdict::RecommendCandidate,
        "retain_baseline" => RefineVerdict::RetainBaseline,
        "insufficient_evidence" | "development_signal_requires_frozen_holdout" => {
            RefineVerdict::InsufficientEvidence
        }
        "mock_pipeline_only" => RefineVerdict::MockPipelineOnly,
        _ => RefineVerdict::InvalidComparison,
    }
}

/// Execute the full 4-stage `bee refine` cycle end-to-end.
pub async fn run_refine(
    cfg: &RefineConfig,
    live_model: Option<&dyn Model>,
) -> Result<RefineReport, RefineError> {
    validate_spend_cap(cfg.max_spend_usd)?;
    if cfg.repeats == 0 || cfg.repeats > 20 {
        return Err(RefineError::InvalidConfig(format!(
            "repeats must be 1..=20 (got {})",
            cfg.repeats
        )));
    }
    if cfg.output_dir.exists() {
        return Err(RefineError::InvalidConfig(format!(
            "output directory '{}' already exists; refine outputs are immutable",
            cfg.output_dir.display()
        )));
    }

    // Validate the declarative MOON-351 workflow spec up front (fail closed!).
    let (spec, _wf_dir, _val_report) = validate_workflow_file(
        &cfg.workflow_path,
        None,
        &ValidateOptions {
            skip_policy_compile: true,
        },
    )
    .map_err(|errs| RefineError::WorkflowValidation(errs.join("; ")))?;

    if let Some(wf_cap) = spec.max_spend_usd {
        if wf_cap > HARD_MAX_SPEND_USD {
            return Err(RefineError::BudgetExceeded(format!(
                "workflow '{}' declares max_spend_usd=${wf_cap:.2} > hard cap ${HARD_MAX_SPEND_USD:.2}",
                spec.name
            )));
        }
    }

    let baseline: PlaybookFile =
        serde_json::from_str(&fs::read_to_string(&cfg.baseline_playbook)?)?;
    fs::create_dir_all(&cfg.output_dir)?;

    let spend_cap = SpendCap::new(cfg.max_spend_usd);
    let store = HarnessStateStore::new(&cfg.harness_state_dir);

    // Stage 1: Mine (deterministic, dev-only — never holdout).
    let mine = mine_artifacts(&cfg.mine_dirs, cfg.metrics_path.as_deref());
    fs::write(
        cfg.output_dir.join("mine-summary.json"),
        format!("{}\n", serde_json::to_string_pretty(&mine)?),
    )?;

    // Stage 2: Propose ONE reversible Candidate revision.
    let (candidate, propose_spend_usd) = match &cfg.mode {
        RefineMode::Mock => (
            propose_mock_candidate(&baseline, &mine, &store, &cfg.output_dir)?,
            0.0,
        ),
        RefineMode::Live { .. } => {
            let model = live_model.ok_or_else(|| {
                RefineError::InvalidConfig(
                    "live refine mode requires a configured LLM model".into(),
                )
            })?;
            propose_live_candidate(model, &spend_cap, &baseline, &mine, &store, &cfg.output_dir)
                .await?
        }
    };

    // Stage 3: Evaluate baseline vs candidate paired on frozen holdout.
    let evaluation = evaluate_paired(cfg, &candidate)?;
    let eval_spend_usd = estimate_eval_spend_usd(&evaluation.run_dir);
    let total_spend_usd = round6(propose_spend_usd + eval_spend_usd);
    let within_cap = total_spend_usd <= cfg.max_spend_usd;
    let spend = RefineSpend {
        max_spend_usd: cfg.max_spend_usd,
        propose_spend_usd: round6(propose_spend_usd),
        eval_spend_usd: round6(eval_spend_usd),
        total_spend_usd,
        within_cap,
    };

    // Stage 4: Gate & Report (deterministic; NEVER auto-promotes).
    let verdict = gate_decision(&evaluation.report, within_cap);
    let rollback_command = format!(
        "bee harness --dir {} rollback {} --reason \"rejected after refine evaluation\"",
        cfg.harness_state_dir.display(),
        candidate.revision_id
    );
    let promote_command = format!(
        "bee harness --dir {} promote {} --note \"approved after human review of {}\"",
        cfg.harness_state_dir.display(),
        candidate.revision_id,
        cfg.output_dir.join("REPORT.md").display()
    );

    let report = RefineReport {
        version: 1,
        workflow_name: spec.name,
        mode: match cfg.mode {
            RefineMode::Mock => "mock".to_string(),
            RefineMode::Live { .. } => "live".to_string(),
        },
        verdict,
        automatic_promotion: false,
        mine,
        candidate,
        evaluation,
        spend,
        rollback_command,
        promote_command,
    };

    fs::write(
        cfg.output_dir.join("refine-report.json"),
        format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;
    fs::write(
        cfg.output_dir.join("REPORT.md"),
        render_markdown_report(&report),
    )?;

    Ok(report)
}

/// Render the human-reviewable `REPORT.md` with exact denominators, spend, and rollback ID.
pub fn render_markdown_report(report: &RefineReport) -> String {
    let ev = &report.evaluation.report;
    let complete_pairs = ev
        .get("complete_pairs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let expected_pairs = ev
        .get("expected_pairs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let quality_pairs = ev.get("quality_pairs").and_then(Value::as_u64).unwrap_or(0);
    let excluded_pairs = ev
        .get("excluded_pairs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let wins = ev.get("wins").and_then(Value::as_u64).unwrap_or(0);
    let ties = ev.get("ties").and_then(Value::as_u64).unwrap_or(0);
    let losses = ev.get("losses").and_then(Value::as_u64).unwrap_or(0);
    let harmful = ev
        .get("new_harmful_outcomes")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let milestone_regs = ev
        .get("milestone_regressions")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    let mut out = String::new();
    out.push_str("# `bee refine` Cycle Report\n\n");
    out.push_str(&format!("- **Verdict:** `{}`\n", report.verdict.as_str()));
    out.push_str(&format!(
        "- **Workflow:** `{}`\n",
        safe_line(&report.workflow_name)
    ));
    out.push_str(&format!("- **Mode:** `{}`\n", safe_line(&report.mode)));
    out.push_str("- **Automatic promotion:** `false` (explicit operator review required)\n");
    out.push_str(&format!(
        "- **Candidate revision ID:** `{}` (`status = {}`)\n",
        safe_line(&report.candidate.revision_id),
        report.candidate.revision_status
    ));
    out.push_str(&format!(
        "- **Spend:** `${:.4}` / `${:.2}` hard cap (propose `${:.4}`, eval `${:.4}`, within_cap=`{}`)\n\n",
        report.spend.total_spend_usd,
        report.spend.max_spend_usd,
        report.spend.propose_spend_usd,
        report.spend.eval_spend_usd,
        report.spend.within_cap
    ));

    out.push_str("## 1. Mined Development Summary (Holdout Excluded)\n\n");
    out.push_str(&format!(
        "- Dev episodes scanned: `{}` (skipped holdout dirs: `{}`)\n",
        report.mine.episodes_scanned, report.mine.skipped_holdout_dirs
    ));
    out.push_str(&format!(
        "- Failure counts: unsupported_confirmations=`{}`, missed_vulnerabilities=`{}`, incomplete=`{}`\n",
        report.mine.unsupported_confirmations,
        report.mine.missed_vulnerabilities,
        report.mine.incomplete_runs
    ));
    out.push_str(&format!(
        "- Milestones (mined): verified=`{}`, claimed(unverified)=`{}`\n",
        report.mine.milestones_verified, report.mine.milestones_claimed
    ));
    out.push_str("- Triggered focus areas:\n");
    for mode in &report.mine.failure_modes {
        out.push_str(&format!("  - {}\n", safe_line(mode)));
    }

    out.push_str("\n## 2. Candidate Edit\n\n");
    out.push_str(&format!(
        "- Target: `playbook_draft:{}`\n",
        safe_line(&report.candidate.target_name)
    ));
    out.push_str(&format!(
        "- Trigger: {}\n",
        safe_line(&report.candidate.trigger)
    ));
    out.push_str(&format!(
        "- Playbook JSON: `{}`\n",
        safe_line(&report.candidate.playbook_path.display().to_string())
    ));

    out.push_str("\n## 3. Paired Evaluation Summary\n\n");
    out.push_str(&format!(
        "- Corpus / Split / Repeats: `{}` / `{}` / `{}`\n",
        safe_line(&report.evaluation.corpus),
        safe_line(&report.evaluation.split),
        report.evaluation.repeats
    ));
    out.push_str(&format!(
        "- Eval recommendation: `{}`\n",
        safe_line(&report.evaluation.eval_recommendation)
    ));
    out.push_str(&format!(
        "- Pairs: complete=`{complete_pairs}/{expected_pairs}`, quality_eligible=`{quality_pairs}`, excluded=`{excluded_pairs}`\n"
    ));
    out.push_str(&format!(
        "- Candidate wins/ties/losses: `{wins}/{ties}/{losses}` (new harmful outcomes=`{harmful}`, verified-milestone regressions=`{milestone_regs}`)\n"
    ));

    out.push_str("\n## 4. Operator Actions (Manual Only)\n\n");
    out.push_str("To **reject and roll back** this candidate revision:\n\n```sh\n");
    out.push_str(&safe_line(&report.rollback_command));
    out.push_str("\n```\n\nTo **promote** after independent human review:\n\n```sh\n");
    out.push_str(&safe_line(&report.promote_command));
    out.push_str("\n```\n");
    out
}

fn estimate_eval_spend_usd(run_dir: &Path) -> f64 {
    let mut total = 0.0_f64;
    let Ok(entries) = fs::read_dir(run_dir) else {
        return 0.0;
    };
    for entry in entries.flatten() {
        let transcript_path = entry.path().join("transcript.json");
        let Ok(raw) = fs::read_to_string(transcript_path) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(model_id) = v.get("model_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(usage_val) = v.get("usage") else {
            continue;
        };
        let Ok(usage) = serde_json::from_value::<Usage>(usage_val.clone()) else {
            continue;
        };
        if let Some(cost) = crate::metrics::pricing::cost(model_id, &usage) {
            total += cost;
        }
    }
    total
}

fn charge_usage(spend_cap: &SpendCap, model_id: &str, usage: &Usage) {
    spend_cap.record(model_id, usage);
}

fn parse_json_object(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if v.is_object() {
            return Some(v);
        }
    }
    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.len() >= 3
        && (lines[0] == "```json" || lines[0] == "```")
        && lines[lines.len() - 1] == "```"
    {
        let inner = lines[1..lines.len() - 1].join("\n");
        if let Ok(v) = serde_json::from_str::<Value>(&inner) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    None
}

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}
