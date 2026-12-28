//! Where an episode's steps and input tokens go (harness-factory 01): `bee metrics steps`.
//!
//! Every recorded tool call gets exactly one [`StepClass`] from a fixed table, by tool name. A call
//! inside a codemode script counts on its own; the script call itself does not. A delegation's
//! child transcript gets its own breakdown, nested under the call that ran it and not added to the
//! parent's counts. The re-read share is `cache_read / (input + cache_read + cache_write)` over the
//! episode's model calls: from `metrics/events.jsonl` when the episode's session can be found
//! there, else from the usage the transcript itself recorded.
//!
//! `bash` is always `analysis`. The issue wanted `bash` to count as `target` when its audit events
//! show it touched the target scope, but a transcript does not record the target scope (the host
//! set or the materialized source tree), and the proxy scope's events on a call are drained by time
//! window rather than attributed to the call, so the transcript cannot decide that reliably.

use std::collections::BTreeMap;

use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use super::CallRecord;
use crate::transcript::{EpisodeTranscript, RecordedCall};

/// What a step was spent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepClass {
    /// Sent something to the target, or ran a controlled experiment against it.
    Target,
    /// Read code, recorded traffic, or the workspace; ran a command.
    Analysis,
    /// Recorded, checkpointed, scored, rendered, or ended the run.
    Paperwork,
    /// Handed work to another agent or model.
    Delegation,
    /// Not in either table.
    Other,
}

impl StepClass {
    pub const ALL: [StepClass; 5] = [
        StepClass::Target,
        StepClass::Analysis,
        StepClass::Paperwork,
        StepClass::Delegation,
        StepClass::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            StepClass::Target => "target",
            StepClass::Analysis => "analysis",
            StepClass::Paperwork => "paperwork",
            StepClass::Delegation => "delegation",
            StepClass::Other => "other",
        }
    }
}

/// The script tool. Its own call is not a step; the calls it makes are.
pub const SCRIPT_TOOL: &str = "codemode";

/// The settled classification (harness-factory PRD, "Decisions").
pub const CLASS_TABLE: &[(&str, StepClass)] = &[
    // Traffic to the target. `http_get`, `http_impact`, `http_history`, `http_sitemap` and
    // `http_leads` only read exchanges already recorded by the proxy, so they are analysis.
    ("http_send", StepClass::Target),
    ("http_replay", StepClass::Target),
    ("http_fuzz", StepClass::Target),
    ("http_browse", StepClass::Target),
    ("net_send", StepClass::Target),
    ("net_fuzz", StepClass::Target),
    ("net_diff", StepClass::Target),
    ("net_dos_probe", StepClass::Target),
    ("repro_run", StepClass::Target),
    ("http_get", StepClass::Analysis),
    ("http_impact", StepClass::Analysis),
    ("http_history", StepClass::Analysis),
    ("http_sitemap", StepClass::Analysis),
    ("http_leads", StepClass::Analysis),
    ("http_scope", StepClass::Analysis),
    ("net_scope", StepClass::Analysis),
    ("net_dissect", StepClass::Analysis),
    ("net_build", StepClass::Analysis),
    ("net_run_get", StepClass::Analysis),
    ("net_crash_triage", StepClass::Analysis),
    ("net_layer_load", StepClass::Analysis),
    ("net_state", StepClass::Analysis),
    ("siem_sources", StepClass::Analysis),
    ("siem_query", StepClass::Analysis),
    ("siem_get", StepClass::Analysis),
    ("siem_await", StepClass::Analysis),
    ("siem_rule_test", StepClass::Analysis),
    ("siem_rule_export", StepClass::Analysis),
    ("siem_coverage", StepClass::Analysis),
    ("siem_list", StepClass::Analysis),
    ("siem_coverage_matrix", StepClass::Analysis),
    ("siem_alerts", StepClass::Analysis),
    ("honey_deploy", StepClass::Target),
    ("honey_retire", StepClass::Target),
    ("honey_list", StepClass::Analysis),
    ("honey_check", StepClass::Analysis),
    ("honey_export_rule", StepClass::Analysis),
    ("search", StepClass::Analysis),
    ("source_pin", StepClass::Analysis),
    ("source_read", StepClass::Analysis),
    ("ast_grep", StepClass::Analysis),
    ("symbols", StepClass::Analysis),
    ("git_log", StepClass::Analysis),
    ("web_fetch", StepClass::Analysis),
    ("gh_read", StepClass::Analysis),
    ("gh_list", StepClass::Analysis),
    ("gh_search", StepClass::Analysis),
    ("gh_security_history", StepClass::Analysis),
    ("linear_read", StepClass::Paperwork),
    ("linear_list", StepClass::Paperwork),
    ("linear_edit", StepClass::Paperwork),
    ("linear_ensure_line", StepClass::Paperwork),
    ("gh_edit", StepClass::Paperwork),
    ("gh_ensure_line", StepClass::Paperwork),
    ("gh_ensure_comment", StepClass::Paperwork),
    ("gh_ensure_issue", StepClass::Paperwork),
    ("gh_ensure_pr", StepClass::Paperwork),
    ("git_push", StepClass::Paperwork),
    ("git_fetch", StepClass::Paperwork),
    ("linear_ensure_issue", StepClass::Paperwork),
    ("linear_ensure_comment", StepClass::Paperwork),
    ("scan", StepClass::Analysis),
    // See the module doc: the transcript cannot tell a `bash` call that touched the target.
    ("bash", StepClass::Analysis),
    ("read_file", StepClass::Analysis),
    ("list_directory", StepClass::Analysis),
    ("glob", StepClass::Analysis),
    ("record_finding", StepClass::Paperwork),
    ("list_findings", StepClass::Paperwork),
    ("hunt_checkpoint", StepClass::Paperwork),
    ("hunt_resume", StepClass::Paperwork),
    ("receipt_get", StepClass::Paperwork),
    ("feedback", StepClass::Paperwork),
    ("render", StepClass::Paperwork),
    ("finish", StepClass::Paperwork),
    ("task", StepClass::Delegation),
    ("ask_model", StepClass::Delegation),
    ("consult", StepClass::Delegation),
];

/// Tools the issue's table did not name, classified provisionally. Each is a judgement call;
/// move it to [`CLASS_TABLE`] once settled.
pub const PROVISIONAL_TABLE: &[(&str, StepClass)] = &[
    // Writing the workspace: drafting a PoC or notes, not touching the target.
    ("write_file", StepClass::Analysis),
    ("edit_file", StepClass::Analysis),
    ("ensure_line", StepClass::Analysis),
    // Loading instructions.
    ("skill", StepClass::Analysis),
    ("decision_evaluate", StepClass::Analysis),
    // Shapes later proxy traffic; sends nothing itself.
    ("http_intercept", StepClass::Analysis),
    ("cvss", StepClass::Paperwork),
    ("ask_user", StepClass::Paperwork),
    ("wake_create", StepClass::Paperwork),
    ("wake_list", StepClass::Paperwork),
    ("wake_cancel", StepClass::Paperwork),
    // CTF terminal tools: ending the run, like `finish`.
    ("submit_flag", StepClass::Paperwork),
    ("give_up", StepClass::Paperwork),
];

/// The class of a call to tool `name`. A name in neither table is [`StepClass::Other`], except
/// Zword reverse-engineering MCP calls (`mcp__zword__*`), which are static binary analysis.
pub fn classify(name: &str) -> StepClass {
    if name.starts_with("mcp__zword__") {
        return StepClass::Analysis;
    }
    CLASS_TABLE
        .iter()
        .chain(PROVISIONAL_TABLE)
        .find(|(n, _)| *n == name)
        .map_or(StepClass::Other, |(_, c)| *c)
}

/// Step counts by class. Every class is always present, so the JSON keys are stable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StepCounts {
    pub total: u64,
    pub target: u64,
    pub analysis: u64,
    pub paperwork: u64,
    pub delegation: u64,
    pub other: u64,
}

impl StepCounts {
    pub fn get(&self, class: StepClass) -> u64 {
        match class {
            StepClass::Target => self.target,
            StepClass::Analysis => self.analysis,
            StepClass::Paperwork => self.paperwork,
            StepClass::Delegation => self.delegation,
            StepClass::Other => self.other,
        }
    }

    fn add(&mut self, class: StepClass, n: u64) {
        self.total += n;
        match class {
            StepClass::Target => self.target += n,
            StepClass::Analysis => self.analysis += n,
            StepClass::Paperwork => self.paperwork += n,
            StepClass::Delegation => self.delegation += n,
            StepClass::Other => self.other += n,
        }
    }

    fn merge(&mut self, other: &StepCounts) {
        for class in StepClass::ALL {
            self.add(class, other.get(class));
        }
    }
}

/// One episode's (or one delegation's) steps.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct StepBreakdown {
    pub steps: StepCounts,
    /// Calls counted as `other`, by tool name.
    pub other_tools: BTreeMap<String, u64>,
    /// Delegations this transcript ran, in call order, each with its child's breakdown.
    pub delegations: Vec<DelegationSteps>,
}

/// A delegation and what its child did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DelegationSteps {
    /// The tool that delegated.
    pub tool: String,
    pub agent: String,
    /// The child's breakdown; `None` when it has no transcript (refused, or an external harness).
    pub child: Option<StepBreakdown>,
}

/// Classify every call in `transcript`.
pub fn breakdown(transcript: &EpisodeTranscript) -> StepBreakdown {
    let mut out = StepBreakdown::default();
    for call in transcript.turns.iter().flat_map(|t| &t.calls) {
        count_call(&mut out, call);
    }
    out
}

fn count_call(out: &mut StepBreakdown, call: &RecordedCall) {
    let name = call.call.name.as_str();
    if name == SCRIPT_TOOL {
        return;
    }
    let class = classify(name);
    out.steps.add(class, 1);
    if class == StepClass::Other {
        *out.other_tools.entry(name.to_string()).or_default() += 1;
    }
    if let Some(child) = &call.child {
        out.delegations.push(DelegationSteps {
            tool: name.to_string(),
            agent: child.agent.clone(),
            child: child.transcript.as_deref().map(breakdown),
        });
    }
}

/// Where an episode's input tokens came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSource {
    /// Rows of `metrics/events.jsonl` for the episode's session.
    Metrics,
    /// The `usage` the transcript recorded.
    Transcript,
}

/// The episode's input tokens and how much of them was the model re-reading cached context.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TokenShare {
    pub source: TokenSource,
    /// The metrics sessions read; empty for [`TokenSource::Transcript`].
    pub session_ids: Vec<String>,
    /// Model calls counted; `None` for [`TokenSource::Transcript`], which records only totals.
    pub model_calls: Option<u64>,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    /// `input + cache_read + cache_write`.
    pub total_input_tokens: u64,
    /// `cache_read / total_input`, 0..=1; `None` when there was no input.
    pub reread_share: Option<f64>,
    /// `total_input / steps`; `None` when there were no steps.
    pub input_tokens_per_step: Option<f64>,
}

impl TokenShare {
    fn new(
        source: TokenSource,
        session_ids: Vec<String>,
        model_calls: Option<u64>,
        (input, read, write): (u64, u64, u64),
        steps: u64,
    ) -> TokenShare {
        let total = input + read + write;
        TokenShare {
            source,
            session_ids,
            model_calls,
            input_tokens: input,
            cache_read_tokens: read,
            cache_write_tokens: write,
            total_input_tokens: total,
            reread_share: (total > 0).then_some(read as f64 / total as f64),
            input_tokens_per_step: (steps > 0).then_some(total as f64 / steps as f64),
        }
    }
}

/// How long after the transcript's `ended_at` a metrics row may still belong to it.
const WINDOW_SLACK: Duration = Duration::seconds(5);

/// The metrics sessions that recorded `transcript`'s model calls, and those calls. With `session`
/// given, every row with that id. Otherwise, rows whose id is `episode:<scenario>:<pid>` or
/// `batch:<scenario>:<pid>`, whose model is the transcript's, and whose time falls inside its run;
/// used only when that leaves exactly one session id.
pub fn session_records<'a>(
    transcript: &EpisodeTranscript,
    records: &'a [CallRecord],
    session: Option<&str>,
) -> Vec<&'a CallRecord> {
    if let Some(id) = session {
        return records.iter().filter(|r| r.session_id == id).collect();
    }
    let parse = |s: &str| OffsetDateTime::parse(s, &Rfc3339).ok();
    let (Some(start), Some(end)) = (
        parse(&transcript.timing.started_at),
        parse(&transcript.timing.ended_at),
    ) else {
        return Vec::new();
    };
    let ours = |id: &str| {
        ["episode", "batch"].iter().any(|kind| {
            id.strip_prefix(kind)
                .and_then(|r| r.strip_prefix(':'))
                .and_then(|r| r.strip_prefix(transcript.scenario_id.as_str()))
                .and_then(|r| r.strip_prefix(':'))
                .is_some_and(|pid| pid.parse::<u32>().is_ok())
        })
    };
    let matched: Vec<&CallRecord> = records
        .iter()
        .filter(|r| r.model_id == transcript.model_id && ours(&r.session_id))
        .filter(|r| parse(&r.ts).is_some_and(|ts| ts >= start && ts <= end + WINDOW_SLACK))
        .collect();
    let first = matched.first().map(|r| r.session_id.as_str());
    if matched.iter().all(|r| Some(r.session_id.as_str()) == first) {
        matched
    } else {
        Vec::new()
    }
}

/// The token share for `transcript` over `steps` steps: from `rows` when there are any, else from
/// the transcript's own usage, else `None`.
pub fn token_share(
    transcript: &EpisodeTranscript,
    rows: &[&CallRecord],
    steps: u64,
) -> Option<TokenShare> {
    if !rows.is_empty() {
        let mut ids: Vec<String> = rows.iter().map(|r| r.session_id.clone()).collect();
        ids.sort();
        ids.dedup();
        let sum = |f: fn(&CallRecord) -> u64| rows.iter().map(|r| f(r)).sum::<u64>();
        let counts = (
            sum(|r| r.input_tokens as u64),
            sum(|r| r.cache_read_tokens as u64),
            sum(|r| r.usage().total_cache_write_tokens()),
        );
        return Some(TokenShare::new(
            TokenSource::Metrics,
            ids,
            Some(rows.len() as u64),
            counts,
            steps,
        ));
    }
    let u = transcript.usage.as_ref()?;
    let counts = (
        u.input_tokens as u64,
        u.cache_read_tokens as u64,
        u.total_cache_write_tokens(),
    );
    Some(TokenShare::new(
        TokenSource::Transcript,
        Vec::new(),
        None,
        counts,
        steps,
    ))
}

/// One episode's report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EpisodeSteps {
    /// The file the transcript was read from (`-` for stdin).
    pub source: String,
    pub scenario_id: String,
    pub model_id: String,
    #[serde(flatten)]
    pub breakdown: StepBreakdown,
    pub tokens: Option<TokenShare>,
}

/// The sum over every episode: top-level steps only, never a delegation's.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct StepsTotal {
    pub episodes: u64,
    pub steps: StepCounts,
    pub other_tools: BTreeMap<String, u64>,
    /// Summed over the episodes that have token counts.
    pub tokens: Option<TokenShare>,
}

/// The whole `bee metrics steps --json` document.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StepsReport {
    pub episodes: Vec<EpisodeSteps>,
    pub total: StepsTotal,
}

/// Token counts summed across episodes, with the steps of the episodes they came from.
#[derive(Default)]
struct TokenSum {
    ids: Vec<String>,
    calls: Option<u64>,
    counts: (u64, u64, u64),
    steps: u64,
    all_metrics: bool,
}

/// Build the report for `episodes`, each a source label and its transcript, with its metrics rows.
pub fn report(episodes: Vec<(String, &EpisodeTranscript, Vec<&CallRecord>)>) -> StepsReport {
    let mut out = Vec::new();
    let mut total = StepsTotal::default();
    let mut sum: Option<TokenSum> = None;
    for (source, transcript, rows) in episodes {
        let breakdown = breakdown(transcript);
        let share = token_share(transcript, &rows, breakdown.steps.total);
        total.episodes += 1;
        total.steps.merge(&breakdown.steps);
        for (name, n) in &breakdown.other_tools {
            *total.other_tools.entry(name.clone()).or_default() += n;
        }
        if let Some(s) = &share {
            let t = sum.get_or_insert_with(|| TokenSum {
                calls: Some(0),
                all_metrics: true,
                ..TokenSum::default()
            });
            t.ids.extend(s.session_ids.iter().cloned());
            t.calls = t.calls.zip(s.model_calls).map(|(a, b)| a + b);
            t.counts.0 += s.input_tokens;
            t.counts.1 += s.cache_read_tokens;
            t.counts.2 += s.cache_write_tokens;
            t.steps += breakdown.steps.total;
            t.all_metrics &= s.source == TokenSource::Metrics;
        }
        out.push(EpisodeSteps {
            source,
            scenario_id: transcript.scenario_id.clone(),
            model_id: transcript.model_id.clone(),
            breakdown,
            tokens: share,
        });
    }
    total.tokens = sum.map(|t| {
        let source = if t.all_metrics {
            TokenSource::Metrics
        } else {
            TokenSource::Transcript
        };
        TokenShare::new(source, t.ids, t.calls, t.counts, t.steps)
    });
    StepsReport {
        episodes: out,
        total,
    }
}

fn pct(n: u64, of: u64) -> String {
    if of == 0 {
        "-".to_string()
    } else {
        format!("{:.1}%", n as f64 * 100.0 / of as f64)
    }
}

fn render_counts(out: &mut String, indent: &str, b: &StepCounts, other: &BTreeMap<String, u64>) {
    for class in StepClass::ALL {
        let n = b.get(class);
        out.push_str(&format!(
            "{indent}{:<11}{n:>7}  {:>6}\n",
            class.as_str(),
            pct(n, b.total)
        ));
    }
    out.push_str(&format!("{indent}{:<11}{:>7}\n", "steps", b.total));
    if !other.is_empty() {
        let list: Vec<String> = other.iter().map(|(k, v)| format!("{k}×{v}")).collect();
        out.push_str(&format!("{indent}other tools: {}\n", list.join(", ")));
    }
}

fn render_delegations(out: &mut String, depth: usize, delegations: &[DelegationSteps]) {
    let indent = "  ".repeat(depth + 1);
    for d in delegations {
        out.push_str(&format!("{indent}{} → {}:", d.tool, d.agent));
        match &d.child {
            None => out.push_str(" no transcript\n"),
            Some(c) => {
                out.push('\n');
                render_counts(out, &format!("{indent}  "), &c.steps, &c.other_tools);
                render_delegations(out, depth + 1, &c.delegations);
            }
        }
    }
}

fn render_tokens(out: &mut String, t: &Option<TokenShare>) {
    let Some(t) = t else {
        out.push_str("  tokens: not recorded\n");
        return;
    };
    let from = match t.source {
        TokenSource::Metrics => match t.model_calls {
            Some(n) => format!("metrics, {n} model calls"),
            None => "metrics".to_string(),
        },
        TokenSource::Transcript => "transcript usage".to_string(),
    };
    let share = t
        .reread_share
        .map_or("-".to_string(), |s| format!("{:.1}%", s * 100.0));
    let per_step = t
        .input_tokens_per_step
        .map_or("-".to_string(), |p| super::report::human(p.round() as u64));
    out.push_str(&format!(
        "  tokens ({from}): input {} · re-read {share} · {per_step} per step\n",
        super::report::human(t.total_input_tokens),
    ));
    if !t.session_ids.is_empty() {
        out.push_str(&format!("  session: {}\n", t.session_ids.join(", ")));
    }
}

/// Render the report as plain text: one table per episode, and a total when there are several.
pub fn render(r: &StepsReport) -> String {
    let mut out = String::new();
    for e in &r.episodes {
        out.push_str(&format!(
            "episode {} ({}) — {}\n",
            e.scenario_id, e.model_id, e.source
        ));
        render_counts(&mut out, "  ", &e.breakdown.steps, &e.breakdown.other_tools);
        if !e.breakdown.delegations.is_empty() {
            out.push_str("  delegations (not in the counts above):\n");
            render_delegations(&mut out, 1, &e.breakdown.delegations);
        }
        render_tokens(&mut out, &e.tokens);
        out.push('\n');
    }
    if r.episodes.len() > 1 {
        out.push_str(&format!("total ({} episodes)\n", r.total.episodes));
        render_counts(&mut out, "  ", &r.total.steps, &r.total.other_tools);
        render_tokens(&mut out, &r.total.tokens);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn call(id: &str, name: &str) -> Value {
        json!({"call": {"id": id, "name": name, "arguments": {}},
               "result": {"content": "", "is_error": false}})
    }

    fn transcript(calls: Vec<Value>, usage: Option<Value>) -> EpisodeTranscript {
        let mut t = json!({
            "scenario_id": "hunt",
            "model_id": "anthropic/claude-opus-4-8",
            "status": {"status": "completed"},
            "turns": [{"index": 0, "calls": calls, "duration_ms": 1}],
            "timing": {"started_at": "2026-12-01T10:00:00Z", "ended_at": "2026-12-01T10:10:00Z",
                       "total_ms": 600000},
        });
        if let Some(u) = usage {
            t["usage"] = u;
        }
        serde_json::from_value(t).expect("fixture transcript")
    }

    fn every_listed_tool() -> Vec<Value> {
        CLASS_TABLE
            .iter()
            .chain(PROVISIONAL_TABLE)
            .enumerate()
            .map(|(i, (name, _))| call(&format!("c{i}"), name))
            .collect()
    }

    #[test]
    fn every_listed_tool_gets_its_class() {
        let calls = every_listed_tool();
        let b = breakdown(&transcript(calls, None));
        let mut want = StepCounts::default();
        for (_, class) in CLASS_TABLE.iter().chain(PROVISIONAL_TABLE) {
            want.add(*class, 1);
        }
        assert_eq!(b.steps, want);
        assert_eq!(b.steps.other, 0);
        assert!(b.other_tools.is_empty());
    }

    #[test]
    fn issue_table_classes() {
        for (name, class) in [
            ("http_send", StepClass::Target),
            ("repro_run", StepClass::Target),
            ("bash", StepClass::Analysis),
            ("search", StepClass::Analysis),
            ("source_read", StepClass::Analysis),
            ("record_finding", StepClass::Paperwork),
            ("hunt_checkpoint", StepClass::Paperwork),
            ("finish", StepClass::Paperwork),
            ("task", StepClass::Delegation),
            ("ask_model", StepClass::Delegation),
            ("consult", StepClass::Delegation),
        ] {
            assert_eq!(classify(name), class, "{name}");
        }
    }

    #[test]
    fn no_tool_is_in_both_tables() {
        for (name, _) in PROVISIONAL_TABLE {
            assert!(
                !CLASS_TABLE.iter().any(|(n, _)| n == name),
                "{name} is in both tables"
            );
        }
    }

    #[test]
    fn unknown_tool_is_other_by_name_and_nothing_is_dropped() {
        let calls = vec![
            call("a", "read_file"),
            call("b", "mcp__thing__frob"),
            call("c", "mcp__thing__frob"),
            call("d", "brand_new"),
        ];
        let b = breakdown(&transcript(calls, None));
        assert_eq!(b.steps.total, 4);
        assert_eq!(b.steps.analysis, 1);
        assert_eq!(b.steps.other, 3);
        assert_eq!(b.other_tools.get("mcp__thing__frob"), Some(&2));
        assert_eq!(b.other_tools.get("brand_new"), Some(&1));
    }

    #[test]
    fn codemode_children_count_and_the_script_does_not() {
        let mut inner = call("k1", "bash");
        inner["parent_call_id"] = json!("s1");
        let mut nested_script = call("s2", SCRIPT_TOOL);
        nested_script["parent_call_id"] = json!("s1");
        let mut deep = call("k2", "record_finding");
        deep["parent_call_id"] = json!("s2");
        let calls = vec![inner, deep, nested_script, call("s1", SCRIPT_TOOL)];
        let b = breakdown(&transcript(calls, None));
        assert_eq!(b.steps.total, 2);
        assert_eq!(b.steps.analysis, 1);
        assert_eq!(b.steps.paperwork, 1);
        assert_eq!(b.steps.other, 0);
    }

    #[test]
    fn delegation_nests_the_childs_breakdown() {
        let child = json!({
            "scenario_id": "hunt/sub", "model_id": "m", "status": {"status": "completed"},
            "turns": [{"index": 0, "duration_ms": 1,
                       "calls": [call("x1", "http_send"), call("x2", "http_send"),
                                 call("x3", "finish")]}],
            "timing": {"started_at": "", "ended_at": "", "total_ms": 0},
        });
        let mut task = call("t1", "task");
        task["child"] = json!({
            "agent": "prober", "scope_id": "s", "enforced": true, "depth": 1,
            "outcome": {"kind": "completed"}, "transcript": child,
        });
        let mut refused = call("t2", "task");
        refused["child"] = json!({
            "agent": "ghost", "scope_id": "", "enforced": false, "depth": 1,
            "outcome": {"kind": "refused", "reason": {"kind": "unknown_agent", "name": "ghost"}},
        });
        let b = breakdown(&transcript(
            vec![task, refused, call("a", "ask_model")],
            None,
        ));
        assert_eq!(b.steps.delegation, 3);
        assert_eq!(b.steps.total, 3, "child steps are nested, not added");
        assert_eq!(b.delegations.len(), 2);
        let c = b.delegations[0].child.as_ref().expect("child breakdown");
        assert_eq!(b.delegations[0].agent, "prober");
        assert_eq!(c.steps.target, 2);
        assert_eq!(c.steps.paperwork, 1);
        assert_eq!(b.delegations[1].child, None);
    }

    fn row(session: &str, ts: &str, input: u32, read: u32, write: u32) -> CallRecord {
        CallRecord {
            ts: ts.to_string(),
            session_id: session.to_string(),
            kind: "episode".to_string(),
            project: "/p".to_string(),
            provider: "anthropic".to_string(),
            model_id: "anthropic/claude-opus-4-8".to_string(),
            input_tokens: input,
            output_tokens: 10,
            cache_read_tokens: read,
            cache_write_tokens: write,
            reasoning_tokens: 0,
            ttft_ms: None,
            latency_ms: 1,
            throughput_tok_s: None,
            stop_reason: "tool_use".to_string(),
            outcome: "ok".to_string(),
            cost_usd: None,
            pricing_version: "x".to_string(),
            cache_write_1h_tokens: 0,
        }
    }

    #[test]
    fn reread_share_from_metrics_rows() {
        let t = transcript(vec![call("a", "bash"), call("b", "bash")], None);
        let rows = [
            row("episode:hunt:41", "2026-12-01T10:01:00Z", 100, 0, 900),
            row("episode:hunt:41", "2026-12-01T10:02:00Z", 50, 800, 50),
            // Another run of the same scenario, a day later.
            row("episode:hunt:42", "2026-12-02T10:02:00Z", 1, 1, 1),
            // A scenario whose id only starts the same.
            row("episode:hunt:sub:41", "2026-12-01T10:02:00Z", 1, 1, 1),
        ];
        let matched = session_records(&t, &rows, None);
        assert_eq!(matched.len(), 2);
        let s = token_share(&t, &matched, 2).expect("share");
        assert_eq!(s.source, TokenSource::Metrics);
        assert_eq!(s.session_ids, vec!["episode:hunt:41".to_string()]);
        assert_eq!(s.total_input_tokens, 1900);
        assert!((s.reread_share.unwrap() - 800.0 / 1900.0).abs() < 1e-9);
        assert_eq!(s.input_tokens_per_step, Some(950.0));
    }

    #[test]
    fn ambiguous_sessions_fall_back_to_transcript_usage() {
        let usage = json!({"input_tokens": 10, "output_tokens": 5, "cache_read_tokens": 30});
        let t = transcript(vec![call("a", "bash")], Some(usage));
        let rows = [
            row("episode:hunt:41", "2026-12-01T10:01:00Z", 1, 1, 1),
            row("episode:hunt:43", "2026-12-01T10:02:00Z", 1, 1, 1),
        ];
        let matched = session_records(&t, &rows, None);
        assert!(matched.is_empty());
        let s = token_share(&t, &matched, 1).expect("share");
        assert_eq!(s.source, TokenSource::Transcript);
        assert_eq!(s.total_input_tokens, 40);
        assert_eq!(s.reread_share, Some(0.75));
        // An explicit session picks its rows whatever the window.
        assert_eq!(session_records(&t, &rows, Some("episode:hunt:43")).len(), 1);
    }

    #[test]
    fn total_sums_episodes_and_json_keys_are_stable() {
        let usage = json!({"input_tokens": 10, "output_tokens": 5, "cache_read_tokens": 30});
        let a = transcript(vec![call("a", "http_send"), call("b", "frob")], Some(usage));
        let b = transcript(vec![call("c", "finish")], None);
        let r = report(vec![
            ("a.json".to_string(), &a, Vec::new()),
            ("b.json".to_string(), &b, Vec::new()),
        ]);
        assert_eq!(r.total.episodes, 2);
        assert_eq!(r.total.steps.total, 3);
        assert_eq!(r.total.other_tools.get("frob"), Some(&1));
        assert_eq!(r.total.tokens.as_ref().unwrap().total_input_tokens, 40);
        let v = serde_json::to_value(&r).unwrap();
        let e = &v["episodes"][0];
        for key in [
            "source",
            "scenario_id",
            "model_id",
            "steps",
            "other_tools",
            "delegations",
        ] {
            assert!(e.get(key).is_some(), "episode key {key}");
        }
        for key in [
            "total",
            "target",
            "analysis",
            "paperwork",
            "delegation",
            "other",
        ] {
            assert!(e["steps"].get(key).is_some(), "steps key {key}");
        }
        assert_eq!(e["tokens"]["source"], "transcript");
        assert_eq!(v["episodes"][1]["tokens"], Value::Null);
        let text = render(&r);
        assert!(text.contains("total (2 episodes)"), "{text}");
        assert!(text.contains("other tools: frob×1"), "{text}");
    }

    #[test]
    fn zword_mcp_tools_classify_as_analysis() {
        assert_eq!(classify("mcp__zword__decompile"), StepClass::Analysis);
        assert_eq!(classify("mcp__zword__find_string"), StepClass::Analysis);
        assert_eq!(classify("mcp__zword__callers"), StepClass::Analysis);
        assert_eq!(classify("mcp__other__foo"), StepClass::Other);
    }
}
