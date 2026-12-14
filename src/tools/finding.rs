//! The `record_finding` and `list_findings` tools (016-native-tools US2).
//!
//! These are the model's window onto [`crate::findings`]. Two properties shape their surface:
//!
//! **The model may state a finding, never a score.** `record_finding` takes a *vector* when the
//! caller wants severity attached, and the number is computed from it (FR-005). A record arriving
//! with a pre-populated score is refused rather than quietly recomputed — silently accepting it
//! would let a fabricated number pass review as a measured one.
//!
//! **Neither tool spawns a child.** They touch `.bee/findings/`, which is bee's own state, not
//! target source — the same category as the episode transcript. The sandboxed-child seam exists to
//! put *target* reads under the LSM, and there is no target read here to mediate.
//!
//! Both carry their run id and ledger location from construction, because [`Tool::call`] receives
//! only a [`Sandbox`] and neither is derivable from it. The default construction points at
//! `.bee/findings` under the working directory; a caller that knows the episode id replaces it.

use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;

use crate::findings::{
    fold, record, Finding, FindingId, FindingSource, Impact, Ledger, LedgerError, ReceiptSummary,
    SiemEvidenceSummary, Sighting, View, IMPACT_TOOLS,
};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::outcome::{audit_failure, ToolOutcome};
use crate::tools::{Tool, ToolResult};

/// The cap on findings one `list_findings` call returns.
const LIST_LIMIT: usize = 200;

/// A run identifier for a ledger written outside an episode (a REPL session, a direct CLI call).
/// The pid and the wall clock together are enough to tell two local runs apart in the log.
fn default_run_id() -> String {
    format!(
        "run-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp()
    )
}

/// `deny_unknown_fields` because the `severity_score` trap below only catches the spelling it
/// names. A caller who nests `severity = { score: … }` instead would otherwise have the whole object
/// dropped by serde — no score reaches the ledger, so FR-005 is not *violated*, but the caller is
/// silently ignored rather than told, which is the exact failure the trap exists to prevent. Every
/// unrecognised field is now a refusal, so there is no spelling of "here is my score" that bee
/// accepts quietly.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordArgs {
    path: String,
    class: String,
    title: String,
    evidence: String,
    #[serde(default)]
    evidence_refs: Vec<String>,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
    #[serde(default)]
    rule_id: Option<String>,
    /// A CVSS vector to score. Deliberately a *vector*, not a score.
    #[serde(default)]
    severity_vector: Option<String>,
    /// Present only so a caller that supplies it gets an explicit refusal (FR-005) rather than
    /// having it silently ignored — which would leave them believing bee accepted their number.
    #[serde(default)]
    severity_score: Option<serde_json::Value>,
}

/// `{ path, class, title, evidence, line?, rule_id?, severity_vector? }` → a finding id.
#[derive(Clone)]
pub struct RecordFinding {
    ledger: Ledger,
    run_id: String,
    evidence: Option<crate::evidence::EvidenceStore>,
    #[cfg(feature = "purple")]
    siem: Option<crate::siem::runtime::SiemRuntime>,
}

impl RecordFinding {
    pub fn with_evidence(mut self, store: Option<crate::evidence::EvidenceStore>) -> Self {
        self.evidence = store;
        self
    }

    #[cfg(feature = "purple")]
    pub fn with_siem(mut self, runtime: Option<crate::siem::runtime::SiemRuntime>) -> Self {
        self.siem = runtime;
        self
    }

    async fn resolve_siem_refs(&self, refs: &[String]) -> Result<Vec<SiemEvidenceSummary>, String> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(not(feature = "purple"))]
        {
            let _ = refs;
            Err("siem:<observation-id> citations require a build with `--features purple`".into())
        }
        #[cfg(feature = "purple")]
        {
            let Some(rt) = &self.siem else {
                return Err(
                    "siem:<observation-id> citations require an active [policy.siem] session"
                        .into(),
                );
            };
            let mut out = Vec::with_capacity(refs.len());
            for raw in refs {
                let id_str = raw.strip_prefix("siem:").unwrap_or(raw).trim();
                let obs_id = crate::siem::ObservationId::new(id_str)
                    .map_err(|e| format!("invalid siem evidence ref '{raw}': {e}"))?;
                let obs = rt
                    .store()
                    .get_observation(&obs_id)
                    .await
                    .map_err(|e| format!("failed reading observation '{obs_id}': {e}"))?
                    .ok_or_else(|| {
                        format!("unknown siem observation '{obs_id}' in evidence_refs")
                    })?;
                if obs.session_id != rt.session_id() {
                    return Err(format!(
                        "siem observation '{obs_id}' belongs to a different session and cannot be cited"
                    ));
                }
                let join_kind = serde_json::to_value(obs.join.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| format!("{:?}", obs.join.kind));
                out.push(SiemEvidenceSummary {
                    ref_id: format!("siem:{obs_id}"),
                    source: obs.source,
                    row_count: obs.rows.len(),
                    join_kind,
                    action_receipt_id: obs.action_receipt_id,
                });
            }
            Ok(out)
        }
    }

    fn run(&self, args: RecordArgs, siem_observations: Vec<SiemEvidenceSummary>) -> ToolResult {
        // FR-005, stated at the surface: refuse an asserted score rather than dropping it. A caller
        // whose number was silently discarded would go on believing the ledger holds it.
        if args.severity_score.is_some() {
            return failed(
                "record_finding",
                "a severity score may not be supplied: state `severity_vector` instead and the \
                 score is computed from it",
            );
        }

        if args.evidence_refs.len() > crate::findings::MAX_EVIDENCE_REFS {
            return ToolResult::invalid_args("record_finding", "too many evidence references");
        }
        let mut http_refs = Vec::new();
        let mut receipt_refs = Vec::new();
        for r in args.evidence_refs {
            if r.starts_with("http:") {
                http_refs.push(r);
            } else if r.starts_with("siem:") {
                // Already validated asynchronously in `resolve_siem_refs`.
            } else {
                receipt_refs.push(r);
            }
        }
        let refs = match validate_refs(&self.ledger, http_refs) {
            Ok(refs) => refs,
            Err(e) => return ToolResult::invalid_args("record_finding", e),
        };
        let mut receipts = Vec::with_capacity(receipt_refs.len());
        if !receipt_refs.is_empty() {
            let Some(store) = &self.evidence else {
                return failed(
                    "record_finding",
                    "evidence capture is not enabled; enable receipt_get",
                );
            };
            // Refuses a receipt from any other session, a subagent's included: a child runs under
            // its own evidence session, so the parent re-runs the proof rather than citing it.
            if let Err(error) = store.validate_citations(&receipt_refs) {
                return failed(
                    "record_finding",
                    format!("invalid evidence citation: {error}"),
                );
            }
            for id in &receipt_refs {
                match store.get(id) {
                    Ok(receipt) => receipts.push(summarize(id, &receipt)),
                    Err(error) => {
                        return failed(
                            "record_finding",
                            format!("invalid evidence citation: {error}"),
                        )
                    }
                }
            }
        }
        let impact = Impact::from_receipts(&receipts);
        let mut finding = Finding::new(
            args.path,
            args.class,
            args.title,
            args.evidence,
            FindingSource::Tool("model".to_string()),
        );
        finding.reidentify();
        finding.evidence_refs = receipt_refs;
        finding.receipts = receipts.clone();
        finding.siem_observations = siem_observations.clone();
        finding.impact = impact;

        let sighting = Sighting {
            evidence_refs: refs.clone(),
            run_id: self.run_id.clone(),
            at: OffsetDateTime::now_utc(),
            line: args.line,
            end_line: args.end_line,
            rule_id: args.rule_id,
        };

        let id = match record(&self.ledger, finding, sighting) {
            Ok(id) => id,
            Err(e) => return failed("record_finding", e),
        };

        let mut body = format!("recorded finding {id}");
        if receipts.is_empty() && refs.is_empty() && siem_observations.is_empty() {
            body.push_str("\nprose-only evidence: uncorroborated by a harness receipt");
        }
        for receipt in &receipts {
            body.push_str(&format!("\nevidence receipt: {receipt}"));
        }
        for reference in &refs {
            if reference.starts_with("http:") {
                body.push_str(&format!("\nHTTP evidence: {reference}"));
            }
        }
        for obs in &siem_observations {
            body.push_str(&format!("\nSIEM observation: {obs}"));
        }
        if let Some(vector) = args.severity_vector {
            body.push_str(&score_and_attach(&self.ledger, &id, &vector));
        }
        // Report the merge, because it is the thing the model cannot otherwise see: a second
        // sighting means an earlier run — or an earlier turn — already knew about this.
        if let Ok(view) = fold(&self.ledger) {
            if let Some(f) = view.get(&id) {
                // The folded label, not this call's: an earlier sighting may already have proven it.
                body.push_str(&format!("\n{}", f.impact));
                if f.sightings.len() > 1 {
                    body.push_str(&format!(
                        "\nalready known: {} sightings, first seen in run {}",
                        f.sightings.len(),
                        f.sightings[0].run_id
                    ));
                }
                if let Some(v) = &f.verdict {
                    body.push_str(&format!(
                        "\na human already adjudicated this: {} (by {})",
                        v.state, v.by
                    ));
                }
            }
        }
        ToolOutcome::completed(body).into_tool_result(|b| b)
    }

    pub fn new(ledger: Ledger, run_id: impl Into<String>) -> Self {
        RecordFinding {
            ledger,
            run_id: run_id.into(),
            evidence: None,
            #[cfg(feature = "purple")]
            siem: None,
        }
    }
}

impl Default for RecordFinding {
    fn default() -> Self {
        RecordFinding::new(Ledger::resolve(None), default_run_id())
    }
}

#[async_trait::async_trait]
impl Tool for RecordFinding {
    fn name(&self) -> &'static str {
        "record_finding"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::IdempotentAppend
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "record_finding".to_string(),
            description: "Record a security finding in the project's durable finding ledger. Use \
                          this the moment a finding is established, not at the end of the session: \
                          the ledger survives the episode, merges with what earlier runs found, and \
                          preserves any human verdict already attached. Recording the same finding \
                          twice is safe — it appends a sighting rather than duplicating. Every \
                          field is required except the optional location and severity vector; a \
                          record without evidence is refused."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Repo-relative path of the affected file."
                    },
                    "class": {
                        "type": "string",
                        "description": "Issue class slug, e.g. \"sql-injection\", \"path-traversal\"."
                    },
                    "title": {
                        "type": "string",
                        "description": "One-line statement of the defect."
                    },
                    "evidence": {
                        "type": "string",
                        "description": "What makes this real: the code, the reachable path, the reason it matters."
                    },
                    "evidence_refs": {
                        "type": "array", "items": {"type": "string"}, "maxItems": 16,
                        "description": "Optional harness-issued receipt ids from this session, recorded http:<exchange id> references, or persisted siem:<observation id> references. Provenance only, not execution verification. Unknown, corrupt, or foreign-session references are refused."
                    },
                    "line": { "type": "integer", "description": "1-indexed line, when the finding has one." },
                    "end_line": { "type": "integer", "description": "1-indexed end line, when the finding spans a range." },
                    "rule_id": { "type": "string", "description": "The rule identifier that fired, when one did." },
                    "severity_vector": {
                        "type": "string",
                        "description": "A CVSS vector (e.g. \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"). \
                                        State the vector only — the score is computed from it. Do NOT supply a score."
                    }
                },
                "required": ["path", "class", "title", "evidence"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let args: RecordArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("record_finding", e),
        };
        if args.evidence_refs.len() > crate::findings::MAX_EVIDENCE_REFS {
            return ToolResult::invalid_args("record_finding", "too many evidence references");
        }
        let siem_refs: Vec<String> = args
            .evidence_refs
            .iter()
            .filter(|r| r.starts_with("siem:"))
            .cloned()
            .collect();
        let siem_observations = match self.resolve_siem_refs(&siem_refs).await {
            Ok(obs) => obs,
            Err(err) => return failed("record_finding", err),
        };
        let owned = self.clone();
        match crate::findings::run_ledger_work(move || owned.run(args, siem_observations)).await {
            Ok(result) => result,
            Err(error) => failed("record_finding", error),
        }
    }
}

/// The longest harness field value copied into the ledger. The real values are short enums
/// (`reproduced`, `not-supported`); anything longer is not one of them and is dropped.
const MAX_FIELD_BYTES: usize = 32;

/// Read what a receipt is off the receipt itself. Only a successful result is read: an errored or
/// truncated report has no trustworthy field to copy, so it records the tool alone and cannot
/// prove impact.
fn summarize(id: &str, receipt: &crate::evidence::Receipt) -> ReceiptSummary {
    let mut summary = ReceiptSummary {
        id: id.to_string(),
        tool: receipt.tool.clone(),
        decision: None,
        impact_supported: None,
    };
    let is_purple_summary_tool =
        matches!(receipt.tool.as_str(), "siem_rule_test" | "siem_coverage");
    if (!IMPACT_TOOLS.contains(&receipt.tool.as_str()) && !is_purple_summary_tool)
        || receipt.result.is_error
        || receipt.result.truncated
    {
        return summary;
    }
    let Ok(report) = serde_json::from_str::<serde_json::Value>(&receipt.result.content) else {
        return summary;
    };
    let field = |key: &str| {
        report
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|v| v.len() <= MAX_FIELD_BYTES)
            .map(str::to_string)
    };
    match receipt.tool.as_str() {
        "repro_run" => {
            summary.decision = field("decision");
            summary.impact_supported = field("impact_supported");
        }
        "http_impact" => {
            summary.impact_supported = field("impact_supported");
        }
        "siem_rule_test" => {
            summary.decision = field("verdict");
        }
        "siem_coverage" => {
            summary.decision = field("coverage_state");
        }
        _ => {}
    }
    summary
}

/// Score `vector` and append a `Scored` event — the only path that may write a severity (FR-005).
///
/// Returns the line to append to the tool's reply. A vector that does not parse is reported and the
/// finding stands without a severity: the record is already durable, and refusing the whole call
/// over an unscoreable vector would throw away the part that worked.
#[cfg(feature = "cvss")]
fn score_and_attach(ledger: &Ledger, id: &FindingId, vector: &str) -> String {
    use crate::findings::LedgerEvent;

    if let Ok(view) = fold(ledger) {
        if let Some(v) = view.get(id).and_then(|f| f.verdict.as_ref()) {
            return format!(
                "\nseverity not attached: finding already has a human verdict ({} by {}); \
                 automated rescoring is refused",
                v.state, v.by
            );
        }
    }

    match crate::tools::cvss::score(vector) {
        Ok(scored) => {
            let severity = scored.into_severity();
            let line = format!("\nseverity {:.1} ({})", severity.score, severity.band);
            match ledger.append(&LedgerEvent::Scored {
                id: id.clone(),
                severity,
            }) {
                Ok(()) => {
                    crate::findings::refresh_view(ledger);
                    line
                }
                Err(e) => format!("\nseverity not attached: {e}"),
            }
        }
        Err(detail) => format!("\nseverity not attached: `{vector}` did not parse: {detail}"),
    }
}

#[cfg(not(feature = "cvss"))]
fn score_and_attach(_ledger: &Ledger, _id: &FindingId, _vector: &str) -> String {
    // Fail-closed at the level that matters here: say the severity is absent rather than let the
    // caller assume a vector they supplied was scored and stored.
    "\nseverity not attached: this build has no `cvss` feature".to_string()
}

#[derive(Deserialize)]
struct ListArgs {
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `{ class?, verdict?, path?, limit? }` → the folded ledger, filtered and bounded.
#[derive(Clone)]
pub struct ListFindings {
    ledger: Ledger,
}

impl ListFindings {
    fn run(&self, arguments: serde_json::Value) -> ToolResult {
        let args: ListArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("list_findings", e),
        };

        let view = match fold(&self.ledger) {
            Ok(v) => v,
            Err(e) => return failed("list_findings", e),
        };

        let limit = args.limit.unwrap_or(LIST_LIMIT).min(LIST_LIMIT);
        let matched: Vec<&Finding> = view
            .findings
            .iter()
            .filter(|f| args.class.as_ref().is_none_or(|c| &f.class == c))
            .filter(|f| {
                args.path
                    .as_ref()
                    .is_none_or(|p| f.path.starts_with(p.as_str()))
            })
            .filter(|f| match args.verdict.as_deref() {
                None => true,
                Some("none") => f.verdict.is_none(),
                Some(want) => f
                    .verdict
                    .as_ref()
                    .is_some_and(|v| v.state.to_string() == want),
            })
            .collect();

        let truncated = matched.len() > limit;
        let shown: Vec<&Finding> = matched.into_iter().take(limit).collect();
        let body = render_list(&shown, &view);
        ToolOutcome::completed_truncated(body, truncated).into_tool_result(|b| b)
    }

    pub fn new(ledger: Ledger) -> Self {
        ListFindings { ledger }
    }
}

impl Default for ListFindings {
    fn default() -> Self {
        ListFindings::new(Ledger::resolve(None))
    }
}

#[async_trait::async_trait]
impl Tool for ListFindings {
    fn name(&self) -> &'static str {
        "list_findings"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "list_findings".to_string(),
            description: format!(
                "List findings already recorded for this project, including ones from earlier \
                 sessions and any human verdicts attached to them. Check this BEFORE investigating \
                 an area: a finding already marked false-positive does not need rediscovering, and \
                 one already confirmed does not need re-arguing. Capped at {LIST_LIMIT}."
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "class": { "type": "string", "description": "Only findings of this issue class." },
                    "verdict": {
                        "type": "string",
                        "description": "Only findings with this human verdict: confirmed, false-positive, fixed, deferred, or \"none\" for unadjudicated."
                    },
                    "path": { "type": "string", "description": "Only findings whose path starts with this prefix." },
                    "limit": { "type": "integer", "description": "Maximum findings to return." }
                }
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let owned = self.clone();
        match crate::findings::run_ledger_work(move || owned.run(arguments)).await {
            Ok(result) => result,
            Err(error) => failed("list_findings", error),
        }
    }
}

/// Render the folded findings for the model. Raw text: the model sees the record as **data**
/// (FR-016), and the escaping that protects the *operator's terminal* happens at the front-end
/// (FR-015), not here — sanitizing on this path would corrupt the evidence the model reasons over.
fn render_list(findings: &[&Finding], view: &View) -> String {
    if findings.is_empty() {
        let mut s = crate::tools::outcome::clean_scan(view.findings.len(), "recorded findings");
        if view.skipped > 0 {
            s.push_str(&format!(
                " ({} ledger events unreadable by this build)",
                view.skipped
            ));
        }
        return s;
    }

    let mut out = String::new();
    for f in findings {
        let loc = match f.sightings.last().and_then(|s| s.line) {
            Some(line) => format!("{}:{line}", f.path),
            None => f.path.clone(),
        };
        out.push_str(&format!("{} [{}] {loc} — {}", f.id, f.class, f.title));
        if let Some(sev) = &f.severity {
            out.push_str(&format!(" · {:.1} {}", sev.score, sev.band));
        }
        out.push_str(&format!(" · {}", f.impact));
        if let Some(v) = &f.verdict {
            out.push_str(&format!(" · verdict: {}", v.state));
        }
        out.push_str(&format!(
            " · {} sighting(s) · {}",
            f.sightings.len(),
            f.source
        ));
        out.push('\n');
        let http_refs: std::collections::BTreeSet<_> = f
            .sightings
            .iter()
            .flat_map(|s| s.evidence_refs.iter())
            .collect();
        if f.evidence_refs.is_empty() && http_refs.is_empty() {
            out.push_str("  evidence: prose-only; uncorroborated by a harness receipt\n");
        }
        for line in f.receipt_lines() {
            out.push_str(&format!("  evidence receipt: {line}\n"));
        }
        for reference in http_refs {
            out.push_str(&format!("  HTTP evidence: {reference}\n"));
        }
    }
    if view.skipped > 0 {
        out.push_str(&format!(
            "note: {} ledger events were unreadable by this build\n",
            view.skipped
        ));
    }
    out
}

/// A failed ledger operation, audited then rendered. Never a `Completed` with nothing in it.
fn failed(tool: &str, reason: impl std::fmt::Display) -> ToolResult {
    let reason = reason.to_string();
    audit_failure(tool, &reason);
    ToolOutcome::<String>::failed(reason).into_tool_result(|b| b)
}

/// Widen a [`LedgerError`] into the tool-facing text. Kept as a named conversion so every caller
/// renders a refusal the same way.
impl From<LedgerError> for ToolOutcome<FindingId> {
    fn from(e: LedgerError) -> Self {
        ToolOutcome::failed(e)
    }
}

/// Check `evidence_refs` (019 US8, FR-027): at most [`crate::findings::MAX_EVIDENCE_REFS`], each
/// `http:<exchange-id>`, each present in this project's exchange store **now**. An id that does not
/// resolve is refused: evidence is cited, never invented.
#[cfg_attr(not(feature = "intercept"), allow(unused_variables))]
fn validate_refs(ledger: &Ledger, refs: Vec<String>) -> Result<Vec<String>, String> {
    if refs.len() > crate::findings::MAX_EVIDENCE_REFS {
        return Err(format!(
            "evidence_refs holds at most {} references",
            crate::findings::MAX_EVIDENCE_REFS
        ));
    }
    for r in &refs {
        let Some(id) = r.strip_prefix("http:") else {
            return Err(format!("evidence ref `{r}` must be `http:<exchange id>`"));
        };
        #[cfg(feature = "intercept")]
        {
            if crate::intercept::store::resolve_ref(&ledger.project_root(), id)
                == crate::intercept::store::RefState::Missing
            {
                return Err(format!("no recorded exchange `{id}` to cite"));
            }
        }
    }
    #[cfg(not(feature = "intercept"))]
    if !refs.is_empty() {
        return Err(
            "HTTP evidence refs need the exchange store, which this build lacks \
             (rebuild with --features intercept)"
                .into(),
        );
    }
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{FindingId, VerdictState};

    fn sandbox() -> Sandbox {
        Sandbox::host(Vec::new())
    }

    fn tmp_ledger(dir: &std::path::Path) -> Ledger {
        Ledger::at(dir.join("findings"))
    }

    #[tokio::test]
    async fn recording_the_same_finding_twice_reports_the_merge() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = RecordFinding::new(tmp_ledger(tmp.path()), "run-1");
        let args = json!({
            "path": "src/db.rs",
            "class": "sql-injection",
            "title": "Query built by concatenation",
            "evidence": "format!(\"select … {}\", user)",
            "line": 42
        });

        let first = tool.call(args.clone(), &sandbox()).await;
        assert!(!first.is_error, "{}", first.content);
        assert!(first.content.contains("recorded finding"));
        assert!(!first.content.contains("already known"));

        let second = tool.call(args, &sandbox()).await;
        assert!(
            second.content.contains("already known"),
            "{}",
            second.content
        );
    }

    #[tokio::test]
    async fn a_supplied_score_is_refused_rather_than_recomputed() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = RecordFinding::new(tmp_ledger(tmp.path()), "run-1");
        let result = tool
            .call(
                json!({
                    "path": "src/db.rs",
                    "class": "sql-injection",
                    "title": "t",
                    "evidence": "e",
                    "severity_score": 9.8
                }),
                &sandbox(),
            )
            .await;
        assert!(result.is_error);
        assert!(result
            .content
            .contains("severity score may not be supplied"));
        // And nothing was written: the refusal is total, not partial.
        assert!(!tmp_ledger(tmp.path()).log_path().exists());
    }

    /// The trap field catches one spelling. A caller who nests the score under a `severity` object
    /// used to have it dropped in silence — believing bee had taken their number when it had not.
    #[tokio::test]
    async fn a_score_nested_under_another_name_is_refused_too() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = RecordFinding::new(tmp_ledger(tmp.path()), "run-1");
        let result = tool
            .call(
                json!({
                    "path": "src/db.rs",
                    "class": "sql-injection",
                    "title": "t",
                    "evidence": "e",
                    "severity": { "score": 9.8, "band": "critical" }
                }),
                &sandbox(),
            )
            .await;
        assert!(result.is_error, "{}", result.content);
        assert!(
            result.content.contains("severity"),
            "the refusal must name the field it did not understand: {}",
            result.content
        );
        assert!(!tmp_ledger(tmp.path()).log_path().exists());
    }

    #[tokio::test]
    async fn a_missing_field_is_refused_with_the_field_named() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = RecordFinding::new(tmp_ledger(tmp.path()), "run-1");
        let result = tool
            .call(
                json!({"path": "src/db.rs", "class": "c", "title": "t", "evidence": "  "}),
                &sandbox(),
            )
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("evidence"), "{}", result.content);
    }

    #[tokio::test]
    async fn an_empty_ledger_lists_as_a_clean_scan_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = ListFindings::new(tmp_ledger(tmp.path()));
        let result = tool.call(json!({}), &sandbox()).await;
        assert!(!result.is_error);
        assert!(result.content.contains(crate::tools::outcome::CLEAN_PREFIX));
    }

    #[tokio::test]
    async fn listing_surfaces_the_human_verdict() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = tmp_ledger(tmp.path());
        let rec = RecordFinding::new(ledger.clone(), "run-1");
        rec.call(
            json!({"path": "src/a.rs", "class": "sqli", "title": "t", "evidence": "e"}),
            &sandbox(),
        )
        .await;

        let id = FindingId::derive("src/a.rs", "sqli", "t");
        ledger
            .append(&crate::findings::LedgerEvent::Adjudicated {
                id,
                verdict: crate::findings::Verdict {
                    state: VerdictState::FalsePositive,
                    note: None,
                    by: "jg".into(),
                    at: OffsetDateTime::now_utc(),
                },
            })
            .unwrap();

        let list = ListFindings::new(ledger).call(json!({}), &sandbox()).await;
        assert!(list.content.contains("false-positive"), "{}", list.content);

        // …and filtering by it works, which is what makes the list usable once it is long.
        let filtered = ListFindings::new(tmp_ledger(tmp.path()))
            .call(json!({"verdict": "confirmed"}), &sandbox())
            .await;
        assert!(filtered
            .content
            .contains(crate::tools::outcome::CLEAN_PREFIX));
    }

    fn receipt(store: &crate::evidence::EvidenceStore, tool: &str, content: &str) -> String {
        let call = crate::provider::ToolCall {
            id: "c1".into(),
            name: tool.into(),
            arguments: json!({}),
            signature: None,
        };
        store.record(&call, &ToolResult::ok(content)).unwrap()
    }

    async fn record_citing(
        tmp: &std::path::Path,
        store: crate::evidence::EvidenceStore,
        refs: Vec<String>,
    ) -> ToolResult {
        RecordFinding::new(tmp_ledger(tmp), "run-1")
            .with_evidence(Some(store))
            .call(
                json!({
                    "path": "src/a.rs", "class": "sqli", "title": "t", "evidence": "e",
                    "evidence_refs": refs
                }),
                &sandbox(),
            )
            .await
    }

    #[tokio::test]
    async fn a_finding_citing_only_a_bash_receipt_is_impact_asserted() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::evidence::EvidenceStore::new(tmp.path().join("evidence"), "t");
        let id = receipt(&store, "bash", "file1\nfile2");
        let result = record_citing(tmp.path(), store, vec![id.clone()]).await;
        assert!(!result.is_error, "{}", result.content);
        assert!(
            result.content.contains("impact: asserted"),
            "{}",
            result.content
        );
        assert!(
            result.content.contains(&format!("bash {id}")),
            "{}",
            result.content
        );

        let view = fold(&tmp_ledger(tmp.path())).unwrap();
        assert_eq!(view.findings[0].impact, Impact::Asserted);
        let list = ListFindings::new(tmp_ledger(tmp.path()))
            .call(json!({}), &sandbox())
            .await;
        assert!(
            list.content.contains("impact: asserted"),
            "{}",
            list.content
        );
        assert!(
            list.content
                .contains(&format!("evidence receipt: bash {id}")),
            "{}",
            list.content
        );
    }

    #[tokio::test]
    async fn a_finding_citing_a_supported_repro_run_is_impact_proven() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::evidence::EvidenceStore::new(tmp.path().join("evidence"), "t");
        let id = receipt(
            &store,
            "repro_run",
            r#"{"decision":"reproduced","impact_supported":"supported"}"#,
        );
        let result = record_citing(tmp.path(), store, vec![id.clone()]).await;
        assert!(!result.is_error, "{}", result.content);
        assert!(
            result.content.contains("impact: proven"),
            "{}",
            result.content
        );

        let view = fold(&tmp_ledger(tmp.path())).unwrap();
        let f = &view.findings[0];
        assert_eq!(f.impact, Impact::Proven);
        assert_eq!(f.receipts[0].decision.as_deref(), Some("reproduced"));
        let list = ListFindings::new(tmp_ledger(tmp.path()))
            .call(json!({}), &sandbox())
            .await;
        assert!(list.content.contains("impact: proven"), "{}", list.content);
        assert!(
            list.content.contains(&format!(
                "repro_run {id} decision: reproduced impact_supported: supported"
            )),
            "{}",
            list.content
        );
    }

    /// The same tool reporting anything but `supported`, or a different tool reporting it, is not
    /// proof: the label reads the receipt's tool as well as its field.
    #[tokio::test]
    async fn only_a_supported_impact_tool_receipt_proves_impact() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::evidence::EvidenceStore::new(tmp.path().join("evidence"), "t");
        let refs = vec![
            receipt(
                &store,
                "repro_run",
                r#"{"decision":"reproduced","impact_supported":"not-supported"}"#,
            ),
            receipt(&store, "bash", r#"{"impact_supported":"supported"}"#),
        ];
        let result = record_citing(tmp.path(), store, refs).await;
        assert!(
            result.content.contains("impact: asserted"),
            "{}",
            result.content
        );
    }

    /// The label is the harness's: there is no argument that sets it, under any spelling.
    #[tokio::test]
    async fn the_model_cannot_set_the_impact_label() {
        for field in ["impact", "receipts"] {
            let tmp = tempfile::tempdir().unwrap();
            let mut args =
                json!({"path": "src/a.rs", "class": "sqli", "title": "t", "evidence": "e"});
            args[field] = json!("proven");
            let result = RecordFinding::new(tmp_ledger(tmp.path()), "run-1")
                .call(args, &sandbox())
                .await;
            assert!(result.is_error, "{field}: {}", result.content);
            assert!(!tmp_ledger(tmp.path()).log_path().exists());
        }
        let schema = RecordFinding::default().schema().parameters;
        let props = schema["properties"].as_object().unwrap();
        assert!(!props.contains_key("impact") && !props.contains_key("receipts"));
    }

    /// A receipt from another session (a subagent runs under its own) is refused, not labeled.
    #[tokio::test]
    async fn a_receipt_from_another_session_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("evidence");
        let child = crate::evidence::EvidenceStore::new(&root, "child");
        let id = receipt(
            &child,
            "repro_run",
            r#"{"decision":"reproduced","impact_supported":"supported"}"#,
        );
        let parent = crate::evidence::EvidenceStore::new(&root, "parent");
        let result = record_citing(tmp.path(), parent, vec![id]).await;
        assert!(result.is_error, "{}", result.content);
        assert!(
            result.content.contains("different session"),
            "{}",
            result.content
        );
        assert!(!tmp_ledger(tmp.path()).log_path().exists());
    }

    /// An entry written before per-receipt detail existed: receipt ids, no `receipts`, no `impact`.
    /// It still folds, reads as asserted, and lists its ids as lacking detail.
    #[tokio::test]
    async fn an_entry_without_receipt_detail_still_folds() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = tmp_ledger(tmp.path());
        ledger.ensure_dir().unwrap();
        let id = FindingId::derive("src/a.rs", "sqli", "t");
        let receipt_id = format!("sha256:{}", "a".repeat(64));
        let old = json!({
            "event": "observed", "id": id, "run_id": "r", "at": "2026-11-01T00:00:00Z",
            "sighting": {"run_id": "r", "at": "2026-11-01T00:00:00Z"},
            "finding": {
                "id": id, "path": "src/a.rs", "class": "sqli", "title": "t", "evidence": "e",
                "evidence_refs": [receipt_id],
                "source": {"kind": "tool", "name": "model"}
            }
        });
        std::fs::write(ledger.log_path(), format!("{old}\n")).unwrap();

        let view = fold(&ledger).unwrap();
        assert_eq!(view.skipped, 0);
        let f = &view.findings[0];
        assert_eq!(f.impact, Impact::Asserted);
        assert!(f.receipts.is_empty());
        let list = ListFindings::new(ledger).call(json!({}), &sandbox()).await;
        assert!(
            list.content.contains("impact: asserted"),
            "{}",
            list.content
        );
        assert!(
            list.content
                .contains(&format!("{receipt_id} (receipt detail not recorded)")),
            "{}",
            list.content
        );
    }

    /// A later sighting citing proof upgrades the label; a later unproven one does not downgrade it.
    #[tokio::test]
    async fn proof_on_any_sighting_labels_the_finding_proven() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::evidence::EvidenceStore::new(tmp.path().join("evidence"), "t");
        let bash = receipt(&store, "bash", "ls");
        let proof = receipt(
            &store,
            "http_impact",
            r#"{"id":"E1","impact_supported":"supported"}"#,
        );
        record_citing(tmp.path(), store.clone(), vec![bash.clone()]).await;
        record_citing(tmp.path(), store.clone(), vec![proof]).await;
        record_citing(tmp.path(), store, vec![bash]).await;
        let view = fold(&tmp_ledger(tmp.path())).unwrap();
        assert_eq!(view.findings[0].impact, Impact::Proven);
        assert_eq!(view.findings[0].receipts.len(), 2);
    }

    #[cfg(feature = "cvss")]
    #[tokio::test]
    async fn a_vector_is_scored_by_the_crate_and_stored() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = tmp_ledger(tmp.path());
        let result = RecordFinding::new(ledger.clone(), "run-1")
            .call(
                json!({
                    "path": "src/a.rs", "class": "sqli", "title": "t", "evidence": "e",
                    "severity_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                }),
                &sandbox(),
            )
            .await;
        assert!(result.content.contains("9.8"), "{}", result.content);
        let view = fold(&ledger).unwrap();
        let sev = view.findings[0].severity.as_ref().expect("severity stored");
        assert!((sev.score - 9.8).abs() < 0.05);
    }

    #[cfg(feature = "cvss")]
    #[tokio::test]
    async fn an_unparseable_vector_leaves_the_finding_recorded_and_unscored() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = tmp_ledger(tmp.path());
        let result = RecordFinding::new(ledger.clone(), "run-1")
            .call(
                json!({
                    "path": "src/a.rs", "class": "sqli", "title": "t", "evidence": "e",
                    "severity_vector": "CVSS:3.1/nonsense"
                }),
                &sandbox(),
            )
            .await;
        assert!(result.content.contains("recorded finding"));
        assert!(result.content.contains("severity not attached"));
        let view = fold(&ledger).unwrap();
        assert!(view.findings[0].severity.is_none(), "no guessed score");
    }
}
