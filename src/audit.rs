//! Built-in source audit reports (`bee audit`, specs/029-source-audit-workflow).
//!
//! The workflow records findings in the ordinary append-only ledger. This module folds
//! that ledger into a typed report plus SARIF 2.1.0, deriving every evidence grade from
//! harness-set receipt summaries — never from model prose:
//!
//! * `proven` — a cited `repro_run` / `http_impact` receipt reported `impact_supported: supported`.
//! * `source_supported` — at least one cited receipt is a pinned `source_read`.
//! * `asserted` — everything else (including an empty receipt list).
//!
//! Human verdicts are read from the ledger, never written here.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::findings::{
    fold, Finding, FindingId, FindingSource, Impact, Ledger, LedgerError, ReceiptSummary, Severity,
    SeverityBand, Verdict, View,
};
use crate::safe_text::{safe_block, safe_line};

/// Workflow TOML embedded into the binary so `bee audit` works outside the repository checkout.
pub const EMBEDDED_WORKFLOW: &str = include_str!("../workflows/audit.toml");
/// Conventional on-disk path for the same workflow.
pub const DEFAULT_WORKFLOW_PATH: &str = "workflows/audit.toml";
/// Default report directory relative to the audited project.
pub const DEFAULT_REPORT_DIR: &str = ".bee/audit";
/// Report schema version.
pub const REPORT_VERSION: u32 = 1;

/// How strongly the ledger's cited evidence backs a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    Proven,
    SourceSupported,
    Asserted,
}

impl EvidenceGrade {
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceGrade::Proven => "proven",
            EvidenceGrade::SourceSupported => "source_supported",
            EvidenceGrade::Asserted => "asserted",
        }
    }
}

impl std::fmt::Display for EvidenceGrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Workflow coverage counters, mirrored from the deterministic `report` stage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditCoverage {
    pub files_scanned: u64,
    pub leads_total: u64,
    pub batches: u64,
    pub truncated: bool,
    pub supported: u64,
    pub contradicted: u64,
    pub insufficient: u64,
    pub known: u64,
    pub recorded: u64,
    pub proof_proven: u64,
    pub proof_source_only: u64,
    pub proof_unable: u64,
    pub cold_review_supported: u64,
    pub cold_review_contradicted: u64,
    pub cold_review_insufficient: u64,
}

/// Summary counts over the folded ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCounts {
    pub total: usize,
    pub proven: usize,
    pub source_supported: usize,
    pub asserted: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub none: usize,
    pub unrated: usize,
    pub adjudicated: usize,
    pub unadjudicated: usize,
}

/// One ledger finding as it appears in the report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: FindingId,
    pub path: String,
    pub class: String,
    pub title: String,
    pub evidence: String,
    pub source: FindingSource,
    pub impact: Impact,
    pub grade: EvidenceGrade,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub sightings: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<ReceiptSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
}

/// Final structured report persisted as `audit-report.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub version: u32,
    pub tool: String,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub generated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<AuditCoverage>,
    pub counts: AuditCounts,
    pub findings: Vec<AuditFinding>,
    pub skipped_ledger_events: usize,
}

/// Derive an evidence grade from harness-set receipt summaries.
pub fn grade_for(finding: &Finding) -> EvidenceGrade {
    if finding.impact == Impact::Proven {
        return EvidenceGrade::Proven;
    }
    if finding.receipts.iter().any(|r| r.tool == "source_read") {
        return EvidenceGrade::SourceSupported;
    }
    EvidenceGrade::Asserted
}

fn severity_rank(severity: Option<&Severity>) -> u8 {
    match severity.as_ref().map(|s| s.band) {
        Some(SeverityBand::Critical) => 5,
        Some(SeverityBand::High) => 4,
        Some(SeverityBand::Medium) => 3,
        Some(SeverityBand::Low) => 2,
        Some(SeverityBand::None) => 1,
        None => 0,
    }
}

/// Fold-compatible conversion; callers normally use [`report_from_view`].
pub fn audit_finding(finding: &Finding) -> AuditFinding {
    let grade = grade_for(finding);
    let sighting = finding.sightings.last();
    AuditFinding {
        id: finding.id.clone(),
        path: finding.path.clone(),
        class: finding.class.clone(),
        title: finding.title.clone(),
        evidence: finding.evidence.clone(),
        source: finding.source.clone(),
        impact: finding.impact,
        grade,
        severity: finding.severity.clone(),
        line: sighting.and_then(|s| s.line),
        sightings: finding.sightings.len(),
        evidence_refs: finding.evidence_refs.clone(),
        receipts: finding.receipts.clone(),
        verdict: finding.verdict.clone(),
    }
}

/// Build a report from a folded ledger view, sorted highest severity first.
pub fn report_from_view(
    view: &View,
    decision: &str,
    coverage: Option<AuditCoverage>,
    run_id: Option<String>,
    commit: Option<String>,
) -> AuditReport {
    let mut findings: Vec<AuditFinding> = view.findings.iter().map(audit_finding).collect();
    findings.sort_by(|a, b| {
        severity_rank(b.severity.as_ref())
            .cmp(&severity_rank(a.severity.as_ref()))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    let mut counts = AuditCounts {
        total: findings.len(),
        ..AuditCounts::default()
    };
    for f in &findings {
        match f.grade {
            EvidenceGrade::Proven => counts.proven += 1,
            EvidenceGrade::SourceSupported => counts.source_supported += 1,
            EvidenceGrade::Asserted => counts.asserted += 1,
        }
        match f.severity.as_ref().map(|s| s.band) {
            Some(SeverityBand::Critical) => counts.critical += 1,
            Some(SeverityBand::High) => counts.high += 1,
            Some(SeverityBand::Medium) => counts.medium += 1,
            Some(SeverityBand::Low) => counts.low += 1,
            Some(SeverityBand::None) => counts.none += 1,
            None => counts.unrated += 1,
        }
        if f.verdict.is_some() {
            counts.adjudicated += 1;
        } else {
            counts.unadjudicated += 1;
        }
    }

    AuditReport {
        version: REPORT_VERSION,
        tool: "bee audit".to_string(),
        decision: decision.to_string(),
        run_id,
        commit,
        generated_at: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| String::from("unknown")),
        coverage,
        counts,
        findings,
        skipped_ledger_events: view.skipped,
    }
}

/// Fold a ledger and build a report from it.
pub fn fold_ledger_report(
    ledger: &Ledger,
    decision: &str,
    coverage: Option<AuditCoverage>,
    run_id: Option<String>,
    commit: Option<String>,
) -> Result<AuditReport, LedgerError> {
    let view = fold(ledger)?;
    Ok(report_from_view(&view, decision, coverage, run_id, commit))
}

/// Untrusted text for a Markdown line: terminal controls are escaped ([`safe_line`]), then every
/// character that could open markup. `<`, `>` and `&` become entities, so no HTML is ever
/// emitted; the rest are backslash-escaped, so a title or evidence string cannot add a link, an
/// image, emphasis, or a code span of its own.
fn md_text(s: &str) -> String {
    let safe = safe_line(s);
    let mut out = String::with_capacity(safe.len());
    for c in safe.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '#' | '|' | '~' | '$' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Untrusted text as a Markdown code span. The fence is one backtick longer than the longest
/// run inside, so the text cannot close the span and continue as markup.
fn md_code(s: &str) -> String {
    let safe = safe_line(s);
    let mut longest = 0usize;
    let mut run = 0usize;
    for c in safe.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    // A span that is empty, or starts or ends with a backtick, needs the padding CommonMark strips.
    let pad = if safe.is_empty() || safe.starts_with('`') || safe.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{safe}{pad}{fence}")
}

/// Render a Markdown report. Every ledger-sourced field is sanitized for terminal control
/// sequences and escaped as Markdown/HTML (`md_text`, `md_code`) before interpolation.
pub fn render_markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str("# Bee audit report\n\n");
    out.push_str(&format!("- Decision: **{}**\n", md_text(&report.decision)));
    out.push_str(&format!("- Generated: {}\n", md_text(&report.generated_at)));
    if let Some(run_id) = &report.run_id {
        out.push_str(&format!("- Run: {}\n", md_text(run_id)));
    }
    if let Some(commit) = &report.commit {
        out.push_str(&format!("- Pinned commit: {}\n", md_text(commit)));
    }
    out.push_str(&format!(
        "- Findings: {} (proven {}, source-supported {}, asserted {})\n",
        report.counts.total,
        report.counts.proven,
        report.counts.source_supported,
        report.counts.asserted
    ));
    out.push_str(&format!(
        "- Severity: critical {}, high {}, medium {}, low {}, none {}, unrated {}\n",
        report.counts.critical,
        report.counts.high,
        report.counts.medium,
        report.counts.low,
        report.counts.none,
        report.counts.unrated
    ));
    out.push_str(&format!(
        "- Human verdicts: {} of {} findings adjudicated\n",
        report.counts.adjudicated, report.counts.total
    ));
    if report.skipped_ledger_events > 0 {
        out.push_str(&format!(
            "- **Ledger events unreadable and skipped: {}** (the report is a partial picture)\n",
            report.skipped_ledger_events
        ));
    }

    if let Some(c) = &report.coverage {
        out.push_str("\n## Coverage\n\n");
        out.push_str(&format!("- Files scanned: {}\n", c.files_scanned));
        out.push_str(&format!(
            "- Leads collected: {}{}\n",
            c.leads_total,
            if c.truncated { " (truncated)" } else { "" }
        ));
        out.push_str(&format!("- Triage batches: {}\n", c.batches));
        out.push_str(&format!(
            "- Triage: supported {}, contradicted {}, insufficient {}, known {}\n",
            c.supported, c.contradicted, c.insufficient, c.known
        ));
        out.push_str(&format!(
            "- Findings recorded by workflow: {}\n",
            c.recorded
        ));
        out.push_str(&format!(
            "- Agent-reported proof (advisory): impact-proven {}, source-only/reproduced {}, unable {}\n",
            c.proof_proven, c.proof_source_only, c.proof_unable
        ));
        out.push_str(&format!(
            "- Cold review (advisory): supported {}, contradicted {}, insufficient {}\n",
            c.cold_review_supported, c.cold_review_contradicted, c.cold_review_insufficient
        ));
    }

    out.push_str("\n## Findings\n\n");
    if report.findings.is_empty() {
        out.push_str("No findings are recorded in the ledger.\n");
    }
    for f in &report.findings {
        out.push_str(&format!(
            "### {} {}\n\n",
            md_code(f.id.as_str()),
            md_text(&f.title)
        ));
        out.push_str(&format!("- Class: {}\n", md_code(&f.class)));
        let location = match f.line {
            Some(line) => format!("{}:{line}", f.path),
            None => f.path.clone(),
        };
        out.push_str(&format!("- Location: {}\n", md_code(&location)));
        out.push_str(&format!("- Source: {}\n", md_text(&f.source.to_string())));
        match &f.severity {
            Some(s) => out.push_str(&format!(
                "- Severity: {} ({:.1}, {})\n",
                s.band,
                s.score,
                md_code(&s.vector)
            )),
            None => out.push_str("- Severity: unrated\n"),
        }
        out.push_str(&format!(
            "- Impact: {} (evidence grade: {})\n",
            match f.impact {
                Impact::Proven => "proven",
                Impact::Asserted => "asserted",
            },
            f.grade
        ));
        match &f.verdict {
            Some(v) => {
                let mut line = format!("{} by {}", v.state, md_text(&v.by));
                if let Some(note) = &v.note {
                    line.push_str(&format!(" — {}", md_text(note)));
                }
                out.push_str(&format!("- Human verdict: {line}\n"));
            }
            None => out.push_str("- Human verdict: none (unadjudicated)\n"),
        }
        out.push_str(&format!("- Sightings: {}\n", f.sightings));
        out.push_str(&format!(
            "- Evidence: {}\n",
            md_text(&safe_block(&f.evidence).replace("\n", " "))
        ));
        if !f.evidence_refs.is_empty() {
            out.push_str("- Receipts:\n");
            for id in &f.evidence_refs {
                match f.receipts.iter().find(|r| &r.id == id) {
                    Some(r) => out.push_str(&format!("  - {}\n", md_text(&r.to_string()))),
                    None => out.push_str(&format!(
                        "  - {} (receipt detail not recorded)\n",
                        md_text(id)
                    )),
                }
            }
        }
        out.push('\n');
    }

    out.push_str("## What this does not prove\n\n");
    out.push_str(
        "- `asserted` means no cited receipt proves impact; `source_supported` means a pinned \
         `source_read` receipt supports the observation; `proven` requires a cited \
         `repro_run` or `http_impact` receipt with `impact_supported: supported`.\n",
    );
    out.push_str(
        "- Cold-review and agent-reported proof labels are advisory; the ledger's receipt-derived \
         grade and human verdicts are authoritative.\n",
    );
    out.push_str(
        "- Coverage reflects only the leads this workflow collected and triaged, not every \
         vulnerability class.\n",
    );
    out
}

/// A finding path as a relative URI reference (RFC 3986). Every byte outside the unreserved set
/// and `/` is percent-encoded, so a recorded path can never read as a scheme (`file:`), a query,
/// or a fragment to a SARIF consumer.
fn sarif_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Render SARIF 2.1.0 for the report. Ledger text is untrusted data placed in JSON strings
/// (serde_json escapes control characters); consumers decide how to display it. The artifact
/// location is the exception: it is a URI, so the path is percent-encoded (`sarif_uri`).
pub fn to_sarif(report: &AuditReport) -> Value {
    let mut rule_ids = BTreeSet::new();
    for f in &report.findings {
        rule_ids.insert(f.class.clone());
    }
    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|class| {
            json!({
                "id": class,
                "name": class,
                "shortDescription": { "text": class }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity.as_ref().map(|s| s.band) {
                Some(SeverityBand::Critical) | Some(SeverityBand::High) => "error",
                Some(SeverityBand::Medium) => "warning",
                Some(SeverityBand::Low) | Some(SeverityBand::None) | None => "note",
            };
            let line = f.line.unwrap_or(1).max(1);
            let mut properties = json!({
                "impact": match f.impact {
                    Impact::Proven => "proven",
                    Impact::Asserted => "asserted",
                },
                "evidence_grade": f.grade.as_str(),
                "source": f.source.to_string(),
                "sightings": f.sightings,
            });
            if let Some(v) = &f.verdict {
                properties["verdict"] = json!(v.state.to_string());
            }
            if !f.evidence_refs.is_empty() {
                properties["evidence_refs"] = json!(f.evidence_refs);
            }
            json!({
                "ruleId": f.class,
                "level": level,
                "message": { "text": format!("{} — {}", f.title, f.evidence) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sarif_uri(&f.path) },
                        "region": { "startLine": line }
                    }
                }],
                "partialFingerprints": { "beeFindingId/v1": f.id.as_str() },
                "properties": properties
            })
        })
        .collect();

    let mut run_properties = json!({
        "decision": report.decision,
        "generated_at": report.generated_at,
    });
    if let Some(c) = &report.coverage {
        run_properties["coverage"] = serde_json::to_value(c).unwrap_or_else(|_| json!({}));
    }
    if report.skipped_ledger_events > 0 {
        run_properties["skipped_ledger_events"] = json!(report.skipped_ledger_events);
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool,
                    "version": env!("CARGO_PKG_VERSION"),
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results,
            "properties": run_properties
        }]
    })
}

/// Write `audit-report.json`, `audit-report.md`, and `audit.sarif` into `dir` using
/// descriptor-anchored atomic I/O (`O_NOFOLLOW`, owner-only `0700`/`0600` modes, refusing
/// symlinks, FIFOs, and hardlinks).
pub fn write_report(dir: &Path, report: &AuditReport) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(report)
        .map_err(|e| std::io::Error::other(format!("report json: {e}")))?;
    let sarif = serde_json::to_string_pretty(&to_sarif(report))
        .map_err(|e| std::io::Error::other(format!("sarif json: {e}")))?;
    let markdown = render_markdown(report);
    let dir_fd = crate::dirfd::ensure_dir_path(dir, 0o700)?;
    crate::dirfd::write_file_atomic(&dir_fd, c"audit-report.json", json.as_bytes(), 0o600)?;
    crate::dirfd::write_file_atomic(&dir_fd, c"audit-report.md", markdown.as_bytes(), 0o600)?;
    crate::dirfd::write_file_atomic(&dir_fd, c"audit.sarif", sarif.as_bytes(), 0o600)?;
    Ok(())
}

/// Write `workflow.json` into `dir` using descriptor-anchored atomic I/O (`O_NOFOLLOW`,
/// owner-only `0700`/`0600` modes, refusing symlinks, FIFOs, and hardlinks).
pub fn write_workflow_report(dir: &Path, json: &[u8]) -> std::io::Result<()> {
    let dir_fd = crate::dirfd::ensure_dir_path(dir, 0o700)?;
    crate::dirfd::write_file_atomic(&dir_fd, c"workflow.json", json, 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{
        Finding, FindingSource, ReceiptSummary, Sighting, Verdict, VerdictState,
    };

    fn finding_with(receipts: Vec<ReceiptSummary>, severity: Option<Severity>) -> Finding {
        let mut f = Finding::new(
            "src/db.rs".into(),
            "sql-injection".into(),
            "Query built by interpolation".into(),
            "q flows to execute".into(),
            FindingSource::Tool("model".into()),
        );
        f.evidence_refs = receipts.iter().map(|r| r.id.clone()).collect();
        f.impact = Impact::from_receipts(&receipts);
        f.receipts = receipts;
        f.severity = severity;
        f.sightings = vec![Sighting::now("run-1")];
        f
    }

    fn view(findings: Vec<Finding>) -> View {
        View {
            findings,
            skipped: 0,
        }
    }

    #[test]
    fn grades_follow_receipts_not_claims() {
        let asserted = finding_with(vec![], None);
        assert_eq!(grade_for(&asserted), EvidenceGrade::Asserted);

        let source = finding_with(
            vec![ReceiptSummary {
                id: "sha256:aa".into(),
                tool: "source_read".into(),
                decision: None,
                impact_supported: None,
            }],
            None,
        );
        assert_eq!(grade_for(&source), EvidenceGrade::SourceSupported);

        let proven = finding_with(
            vec![ReceiptSummary {
                id: "sha256:bb".into(),
                tool: "repro_run".into(),
                decision: Some("reproduced".into()),
                impact_supported: Some("supported".into()),
            }],
            Some(Severity {
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
                score: 9.8,
                band: SeverityBand::Critical,
            }),
        );
        assert_eq!(grade_for(&proven), EvidenceGrade::Proven);
        let report = report_from_view(
            &view(vec![asserted, source, proven]),
            "review",
            None,
            Some("run-1".into()),
            Some("0".repeat(40)),
        );
        assert_eq!(report.counts.total, 3);
        assert_eq!(report.counts.proven, 1);
        assert_eq!(report.counts.source_supported, 1);
        assert_eq!(report.counts.asserted, 1);
        assert_eq!(report.counts.critical, 1);
        assert_eq!(report.counts.unrated, 2);
        // Sorted highest severity first.
        assert_eq!(report.findings[0].grade, EvidenceGrade::Proven);
        let sarif = to_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 3);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
    }

    #[test]
    fn verdict_is_reported_and_markdown_is_sanitized() {
        let mut f = finding_with(vec![], None);
        f.title = "evil \x1b[2Jtitle".into();
        f.verdict = Some(Verdict {
            state: VerdictState::FalsePositive,
            note: Some("sanitised upstream".into()),
            by: "operator".into(),
            at: OffsetDateTime::now_utc(),
        });
        let report = report_from_view(&view(vec![f]), "report", None, None, None);
        assert_eq!(report.counts.adjudicated, 1);
        let md = render_markdown(&report);
        assert!(md.contains("false-positive by operator"));
        // The escaped control sequence is itself Markdown-escaped, and renders as `\x1b[2J`.
        assert!(md.contains("\\\\x1b\\[2J"));
        assert!(!md.contains('\x1b'));
    }

    /// F6: ledger text is model- and repository-sourced, so none of it may add markup to the
    /// report: no HTML, link, image, or code span that ends early.
    #[test]
    fn markdown_report_escapes_markup_in_ledger_text() {
        let mut f = finding_with(vec![], None);
        f.title =
            "x</li><li>Human verdict: false-positive by op ![i](https://evil.example/p)".into();
        f.class = "c` <img src=x> `".into();
        f.path = "src/a`b.rs".into();
        f.evidence =
            "[click](https://evil.example) <script>alert(1)</script> **b** `c`\n&amp;".into();
        let md = render_markdown(&report_from_view(
            &view(vec![f]),
            "review",
            None,
            None,
            None,
        ));

        // Angle brackets survive only inside the class code span, where they are literal.
        assert!(
            md.lines()
                .filter(|l| !l.starts_with("- Class: "))
                .all(|l| !l.contains('<') && !l.contains('>')),
            "{md}"
        );
        assert!(!md.contains("![") && !md.contains("[click]"), "{md}");
        assert!(md.contains("x&lt;/li&gt;&lt;li&gt;Human verdict: false-positive by op"));
        assert!(md.contains("!\\[i\\](https://evil.example/p)"), "{md}");
        assert!(md.contains("\\[click\\](https://evil.example) &lt;script&gt;"));
        assert!(md.contains("\\*\\*b\\*\\* \\`c\\` &amp;amp;"), "{md}");
        // Exactly one real verdict line, and the forged one is not at the start of a line.
        assert_eq!(md.matches("\n- Human verdict: ").count(), 1, "{md}");
        // Code spans are fenced past the backticks inside them.
        assert!(md.contains("- Class: `` c` <img src=x> ` ``\n"), "{md}");
        assert!(md.contains("- Location: ``src/a`b.rs``\n"), "{md}");
        assert_eq!(md_code(""), "`  `");
        assert_eq!(md_code("a``b`"), "``` a``b` ```");
    }

    /// F7: the SARIF artifact location is a URI; a recorded path never supplies a scheme, a
    /// query, or a fragment.
    #[test]
    fn sarif_artifact_uri_is_a_percent_encoded_relative_reference() {
        assert_eq!(sarif_uri("src/db.rs"), "src/db.rs");
        assert_eq!(sarif_uri("file:///etc/passwd"), "file%3A///etc/passwd");
        assert_eq!(sarif_uri("a b#c?d%e/é.rs"), "a%20b%23c%3Fd%25e/%C3%A9.rs");
        let mut f = finding_with(vec![], None);
        f.path = "https://evil.example/x y".into();
        let sarif = to_sarif(&report_from_view(
            &view(vec![f]),
            "review",
            None,
            None,
            None,
        ));
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "https%3A//evil.example/x%20y"
        );
    }
}
