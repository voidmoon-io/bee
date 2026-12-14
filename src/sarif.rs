//! SARIF ingestion: a third-party scanner's report, normalised into bee findings
//! (016-native-tools US3).
//!
//! ## Why bee models SARIF itself instead of using `serde-sarif`
//!
//! Measured (research R4/R5): an Opengrep SARIF over a single three-line Python file is
//! **1,912,546 bytes**, of which **99.96% is the embedded rule catalogue** — 1074 rule objects
//! carrying descriptions, help text, and tags — to deliver **839 bytes** of results. A faithful
//! model of the 2.1.0 schema materialises all of it to reach the part that matters. The structs
//! below name only the fields bee reads; serde ignores the rest.
//!
//! One thing bee does need from that catalogue: Opengrep reports a rule's severity on the *rule*
//! (`defaultConfiguration.level`), not on the result, so a normaliser that skipped the array
//! entirely could never populate `advisory_level` at all. `retain_rule_levels` streams the array
//! and retains **only** `id → level` — two short strings per rule, bounded by
//! [`MAX_RULE_LEVELS`] — while the descriptions, help text, and tags that are the 99.96% are parsed
//! and dropped without ever being allocated.
//!
//! ## Why this runs in a child rather than in the harness
//!
//! The same measurement forces the shape of the pipeline. 1.9 MB against a 102,400-byte
//! `DEFAULT_OUTPUT_CAP` means capturing the report on stdout truncates it into unparseable JSON —
//! which would surface as "the scanner found nothing", the exact failure FR-012 exists to prevent.
//! So the scanner writes a file and `bee sarif-worker` reads it **inside the scope**. Having the
//! harness read that file instead would be reading around the sandbox (Constitution III), so the
//! normaliser is a second scope-joined child and the output is bounded before it is ever rendered.
//!
//! ## Everything in here is untrusted
//!
//! `message.text` and `region.snippet.text` are verbatim attacker-controlled source. They enter the
//! ledger as **data**, are escaped by [`crate::safe_text`] at every front-end (FR-015), and a
//! scanner's `level` is recorded as advisory only — it never becomes a [`crate::findings::Severity`], because
//! severity comes from the computed path alone (FR-005).

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::findings::{Finding, FindingSource};

/// The cap on findings one scan contributes. Matches `search`'s `MATCH_LIMIT` precedent, and bites
/// **before** rendering so the transport cap never has to cut a structured result mid-object.
pub const MAX_FINDINGS_PER_SCAN: usize = 200;

/// The path recorded for a finding the report gives no location for — a whole-program result.
/// Kept rather than dropped: a result with no location is still a result, and silently discarding
/// one would under-report a scan that ran correctly.
pub const WHOLE_PROGRAM: &str = "(whole program)";

/// The cap on `id → level` pairs retained from one report's rule catalogue.
///
/// The measured registry ruleset carries 1074 rules; 4096 leaves room for a corpus several times
/// that while keeping a hostile report from turning an unbounded array into unbounded retention.
/// Exceeding it costs only advisory levels for the overflow — never a finding, and never the scan.
pub const MAX_RULE_LEVELS: usize = 4096;

/// Upper bound on a SARIF report read by `bee sarif-worker`.
///
/// Bounds worker memory on hostile or runaway reports while leaving ample headroom over real
/// Opengrep/CodeQL SARIF outputs (measured ~2 MiB for an Opengrep full-catalogue report).
pub const MAX_SARIF_BYTES: u64 = 64 * 1024 * 1024;

// ── The subset bee reads (data-model.md §Scanner Report) ─────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct Report {
    #[serde(default)]
    runs: Vec<Run>,
}

#[derive(Debug, Deserialize)]
struct Run {
    #[serde(default)]
    invocations: Vec<Invocation>,
    #[serde(default)]
    results: Vec<SarifResult>,
    /// Read for exactly one thing: the rule → level map (see [`retain_rule_levels`]).
    #[serde(default)]
    tool: Option<Tool>,
}

#[derive(Debug, Deserialize)]
struct Tool {
    #[serde(default)]
    driver: Option<Driver>,
}

#[derive(Debug, Deserialize)]
struct Driver {
    /// The catalogue, collapsed to `id → level` as it streams past. Never materialised as objects.
    #[serde(default, deserialize_with = "retain_rule_levels")]
    rules: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct RuleMeta {
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "defaultConfiguration", default)]
    default_configuration: Option<DefaultConfiguration>,
}

#[derive(Debug, Deserialize)]
struct DefaultConfiguration {
    #[serde(default)]
    level: Option<String>,
}

/// Stream `tool.driver.rules`, keeping `id → level` and discarding everything else.
///
/// The sequence is drained to the end even once [`MAX_RULE_LEVELS`] is reached — stopping early
/// would abort the deserializer mid-document and turn a large catalogue into "unparseable report",
/// i.e. a scan that ran fine reading as a failure. Overflow costs advisory levels, nothing more.
fn retain_rule_levels<'de, D>(d: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Collapse;

    impl<'de> serde::de::Visitor<'de> for Collapse {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a SARIF rule catalogue")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut levels = BTreeMap::new();
            while let Some(rule) = seq.next_element::<RuleMeta>()? {
                if levels.len() >= MAX_RULE_LEVELS {
                    continue;
                }
                let level = rule
                    .default_configuration
                    .and_then(|c| c.level)
                    .filter(|l| !l.trim().is_empty());
                if let (Some(id), Some(level)) = (rule.id, level) {
                    levels.insert(id, level);
                }
            }
            Ok(levels)
        }
    }

    d.deserialize_seq(Collapse)
}

#[derive(Debug, Deserialize)]
struct Invocation {
    /// Whether the scanner considers its own run to have succeeded. **This, not the exit status, is
    /// the signal** (research R6).
    #[serde(rename = "executionSuccessful", default)]
    execution_successful: bool,
}

#[derive(Debug, Deserialize)]
struct SarifResult {
    #[serde(rename = "ruleId", default)]
    rule_id: Option<String>,
    /// The scanner's own severity. Advisory only.
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    message: Option<Message>,
    #[serde(default)]
    locations: Vec<Location>,
}

#[derive(Debug, Deserialize)]
struct Message {
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Location {
    #[serde(rename = "physicalLocation", default)]
    physical_location: Option<PhysicalLocation>,
}

#[derive(Debug, Deserialize)]
struct PhysicalLocation {
    #[serde(rename = "artifactLocation", default)]
    artifact_location: Option<ArtifactLocation>,
    #[serde(default)]
    region: Option<Region>,
}

#[derive(Debug, Deserialize)]
struct ArtifactLocation {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Region {
    #[serde(rename = "startLine", default)]
    start_line: Option<u32>,
    #[serde(rename = "endLine", default)]
    end_line: Option<u32>,
    #[serde(default)]
    snippet: Option<Snippet>,
}

#[derive(Debug, Deserialize)]
struct Snippet {
    #[serde(default)]
    text: Option<String>,
}

// ── Normalised output ────────────────────────────────────────────────────────────────────────────

/// One normalised finding plus the location the report gave for it. The location travels beside the
/// finding rather than inside it because a line number is an attribute of a *sighting*, not of a
/// finding's identity (contract `finding-ledger.md`).
#[derive(Debug, Clone, PartialEq, serde::Serialize, Deserialize)]
pub struct ScanFinding {
    pub path: String,
    pub class: String,
    pub title: String,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// The scanner's own `level`, recorded verbatim and never promoted to a severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_level: Option<String>,
}

impl ScanFinding {
    /// The ledger record this represents, attributed to the scanner that produced it.
    pub fn to_finding(&self, scanner: &str) -> Finding {
        let mut f = Finding::new(
            self.path.clone(),
            self.class.clone(),
            self.title.clone(),
            self.evidence.clone(),
            FindingSource::Scanner(scanner.to_string()),
        );
        f.advisory_level = self.advisory_level.clone();
        f.reidentify();
        f
    }
}

/// What one report yielded.
#[derive(Debug, Clone, Default, serde::Serialize, Deserialize)]
pub struct ScanOutcome {
    /// Whether the scanner said its own run succeeded. **False when the report says nothing**: a
    /// missing `executionSuccessful` is not evidence of success (Constitution I).
    pub execution_successful: bool,
    pub findings: Vec<ScanFinding>,
    /// Set when [`MAX_FINDINGS_PER_SCAN`] bit, so incompleteness is stated rather than inferred.
    pub truncated: bool,
}

/// Parse a SARIF document and normalise its results, bounded at `limit`.
///
/// Returns `Err` with the parse diagnostic for a document that does not parse — deliberately not an
/// empty result, which would be indistinguishable from a scanner that ran cleanly.
pub fn normalise(raw: &str, _scanner: &str, limit: usize) -> Result<ScanOutcome, String> {
    let report: Report =
        serde_json::from_str(raw).map_err(|e| format!("unparseable report: {e}"))?;

    // Success is unanimous or it is not success: one run reporting failure taints the report, since
    // the results of a failed run are by definition partial.
    let invocations: Vec<&Invocation> = report.runs.iter().flat_map(|r| &r.invocations).collect();
    let execution_successful =
        !invocations.is_empty() && invocations.iter().all(|i| i.execution_successful);

    let mut findings = Vec::new();
    let mut truncated = false;
    for run in &report.runs {
        // Per run, because a rule id is only meaningful against the driver that declared it.
        let levels = run
            .tool
            .as_ref()
            .and_then(|t| t.driver.as_ref())
            .map(|d| &d.rules);
        for result in &run.results {
            if findings.len() >= limit {
                truncated = true;
                break;
            }
            findings.push(normalise_result(result, levels));
        }
        if truncated {
            break;
        }
    }

    Ok(ScanOutcome {
        execution_successful,
        findings,
        truncated,
    })
}

fn normalise_result(
    result: &SarifResult,
    rule_levels: Option<&BTreeMap<String, String>>,
) -> ScanFinding {
    // A result's own `level` overrides the rule's default, per SARIF 2.1.0 §3.27.10 — the rule
    // default is what applies when the result is silent, which for Opengrep is always.
    let level = result
        .level
        .clone()
        .filter(|l| !l.trim().is_empty())
        .or_else(|| {
            let id = result.rule_id.as_deref()?;
            rule_levels?.get(id).cloned()
        });

    let physical = result
        .locations
        .first()
        .and_then(|l| l.physical_location.as_ref());
    let region = physical.and_then(|p| p.region.as_ref());

    let path = physical
        .and_then(|p| p.artifact_location.as_ref())
        .and_then(|a| a.uri.as_deref())
        .map(crate::findings::normalise_path)
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| WHOLE_PROGRAM.to_string());

    let title = result
        .message
        .as_ref()
        .and_then(|m| m.text.clone())
        .filter(|t| !t.trim().is_empty())
        // A result with no message still has to be recordable — validation requires a non-empty
        // title, and refusing the whole report over one terse result would lose the others.
        .unwrap_or_else(|| {
            format!(
                "{} reported an issue with no message",
                result.rule_id.as_deref().unwrap_or("the scanner")
            )
        });

    let evidence = region
        .and_then(|r| r.snippet.as_ref())
        .and_then(|s| s.text.clone())
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| match (&result.rule_id, &level) {
            (Some(rule), Some(level)) => format!("rule {rule} fired at {level} with no snippet"),
            (Some(rule), None) => format!("rule {rule} fired with no snippet"),
            _ => "the scanner reported no snippet".to_string(),
        });

    ScanFinding {
        // The rule id doubles as the issue class: it is the scanner's own taxonomy, which is more
        // specific than anything bee could infer, and it keeps two runs of the same rule merging.
        class: result
            .rule_id
            .clone()
            .unwrap_or_else(|| "unclassified".to_string()),
        path,
        title,
        evidence,
        line: region.and_then(|r| r.start_line),
        end_line: region.and_then(|r| r.end_line),
        rule_id: result.rule_id.clone(),
        advisory_level: level,
    }
}

// ── The worker (`bee sarif-worker`) ──────────────────────────────────────────────────────────────

/// Arguments for the `sarif-worker` subcommand.
#[derive(clap::Args, Debug, Clone)]
pub struct SarifArgs {
    /// The report to read. Opened **inside the scope**, which is the point of this subcommand.
    #[arg(long)]
    pub report: std::path::PathBuf,
    /// The scanner that produced it, for attribution.
    #[arg(long)]
    pub source: String,
    /// Cap on findings emitted.
    #[arg(long, default_value_t = MAX_FINDINGS_PER_SCAN)]
    pub limit: usize,
}

/// Read, normalise, and print — one JSON object per line.
///
/// JSONL rather than one array, deliberately. The set is already bounded, so the transport cap
/// should never bite; if it ever did, a cut array fails to parse *entirely* and the scan reads as
/// empty, whereas a cut stream of lines costs only the last record. The failure mode this feature
/// exists to prevent deserves two independent defences.
fn read_bounded_report(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("report {} is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    file.take(MAX_SARIF_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_SARIF_BYTES {
        return Err(format!(
            "report {} exceeds the {} byte limit",
            path.display(),
            MAX_SARIF_BYTES
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("report {} is not valid UTF-8: {e}", path.display()))
}

pub fn run_worker(args: &SarifArgs) -> Result<(), String> {
    let raw = read_bounded_report(&args.report)?;
    let outcome = normalise(&raw, &args.source, args.limit)?;

    // The header line carries what the findings cannot: whether the scan ran at all, and whether the
    // set was cut. A consumer that saw only findings could not tell an empty scan from a failed one.
    let header = serde_json::json!({
        "kind": "scan_outcome",
        "execution_successful": outcome.execution_successful,
        "truncated": outcome.truncated,
        "count": outcome.findings.len(),
    });
    println!("{header}");
    for f in &outcome.findings {
        match serde_json::to_string(f) {
            Ok(line) => println!("{line}"),
            Err(e) => return Err(format!("could not serialise a finding: {e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_documented_subset_is_read() {
        // A report carrying a large rule catalogue normalises without materialising it. The proof
        // that matters is behavioural: unknown fields are ignored and the result is unaffected.
        let report = r#"{"version":"2.1.0","runs":[{
            "tool":{"driver":{"name":"Opengrep","rules":[{"id":"r1","help":{"text":"…"}}]}},
            "invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[]}],
            "results":[{"ruleId":"r1","message":{"text":"m"},"fingerprints":{"x":"y"},
                "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py","uriBaseId":"%SRCROOT%"},
                "region":{"startLine":2,"endLine":2,"snippet":{"text":"code"}}}}]}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert!(out.execution_successful);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].line, Some(2));
        assert_eq!(out.findings[0].evidence, "code");
    }

    #[test]
    fn an_unparseable_document_is_an_error_not_an_empty_scan() {
        assert!(normalise("{ not json", "opengrep", 10).is_err());
        assert!(normalise("", "opengrep", 10).is_err());
    }

    #[test]
    fn one_failed_run_taints_the_report() {
        let report = r#"{"runs":[
            {"invocations":[{"executionSuccessful":true}],"results":[]},
            {"invocations":[{"executionSuccessful":false}],"results":[]}]}"#;
        assert!(
            !normalise(report, "opengrep", 10)
                .unwrap()
                .execution_successful
        );
    }

    #[test]
    fn a_result_without_a_message_still_records_something_reviewable() {
        // Validation requires a non-empty title and evidence; a terse result must not make the
        // whole report unrecordable.
        let report = r#"{"runs":[{"invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1"}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        let f = out.findings[0].to_finding("opengrep");
        assert!(crate::findings::validate(&f).is_ok(), "{f:?}");
    }

    #[test]
    fn the_scanner_level_is_advisory_and_never_a_severity() {
        let report = r#"{"runs":[{"invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1","level":"error","message":{"text":"m"}}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert_eq!(out.findings[0].advisory_level.as_deref(), Some("error"));
        let f = out.findings[0].to_finding("opengrep");
        assert_eq!(f.advisory_level.as_deref(), Some("error"));
        assert!(f.severity.is_none(), "a level must never become a score");
    }

    #[test]
    fn a_rule_default_level_reaches_a_result_that_carries_none() {
        // Opengrep's actual shape: the result is silent, the catalogue holds the severity.
        let report = r#"{"runs":[{
            "tool":{"driver":{"name":"Opengrep","rules":[
                {"id":"r1","defaultConfiguration":{"level":"error"},
                 "help":{"text":"a long help string that must never be retained"}}]}},
            "invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1","message":{"text":"m"}}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert_eq!(out.findings[0].advisory_level.as_deref(), Some("error"));
        assert!(
            out.findings[0].to_finding("opengrep").severity.is_none(),
            "reaching the level must not start scoring findings"
        );
    }

    #[test]
    fn a_results_own_level_wins_over_the_rules_default() {
        let report = r#"{"runs":[{
            "tool":{"driver":{"rules":[{"id":"r1","defaultConfiguration":{"level":"note"}}]}},
            "invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1","level":"error","message":{"text":"m"}}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert_eq!(out.findings[0].advisory_level.as_deref(), Some("error"));
    }

    #[test]
    fn a_rule_id_with_no_matching_catalogue_entry_is_simply_unlevelled() {
        let report = r#"{"runs":[{
            "tool":{"driver":{"rules":[{"id":"other","defaultConfiguration":{"level":"error"}}]}},
            "invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1","message":{"text":"m"}}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert!(out.findings[0].advisory_level.is_none());
    }

    #[test]
    fn an_oversized_catalogue_costs_levels_and_never_the_scan() {
        // The retention cap must degrade, not abort: the finding still lands.
        let rules: Vec<String> = (0..MAX_RULE_LEVELS + 50)
            .map(|i| format!(r#"{{"id":"r{i}","defaultConfiguration":{{"level":"error"}}}}"#))
            .collect();
        let report = format!(
            r#"{{"runs":[{{"tool":{{"driver":{{"rules":[{}]}}}},
            "invocations":[{{"executionSuccessful":true}}],
            "results":[{{"ruleId":"r{}","message":{{"text":"m"}}}}]}}]}}"#,
            rules.join(","),
            MAX_RULE_LEVELS + 10
        );
        let out = normalise(&report, "opengrep", 10).expect("an overlong catalogue still parses");
        assert_eq!(out.findings.len(), 1);
        assert!(
            out.findings[0].advisory_level.is_none(),
            "a rule past the cap has no retained level — but the finding survives"
        );
    }

    #[test]
    fn a_report_with_no_catalogue_at_all_still_normalises() {
        let report = r#"{"runs":[{"invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1","message":{"text":"m"}}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].advisory_level.is_none());
    }

    #[test]
    fn a_scanner_relative_path_normalises_like_every_other_finding_path() {
        let report = r#"{"runs":[{"invocations":[{"executionSuccessful":true}],
            "results":[{"ruleId":"r1","message":{"text":"m"},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":"./src/a.py"}}}]}]}]}"#;
        let out = normalise(report, "opengrep", 10).unwrap();
        assert_eq!(out.findings[0].path, "src/a.py");
    }

    #[cfg(unix)]
    #[test]
    fn worker_refuses_symlinked_report_file() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real.sarif");
        std::fs::write(
            &target,
            r#"{"runs":[{"invocations":[{"executionSuccessful":true}],"results":[]}]}"#,
        )
        .unwrap();
        let link = tmp.path().join("link.sarif");
        symlink(&target, &link).unwrap();

        let err = read_bounded_report(&link).expect_err("symlink report must be refused");
        assert!(err.contains("cannot read"), "{err}");
    }
}
