//! Usage/cost/performance metrics for LLM calls (in-harness; not a kernel concern).
//!
//! Every model call the harness makes can be recorded as one [`CallRecord`] appended to a global,
//! append-only JSONL log at `$XDG_STATE_HOME/bee/metrics/events.jsonl`, tagged with the project it
//! ran in. Records carry token counts, latency, time-to-first-token (streaming only), the derived
//! USD cost, and outcome — **never prompt content**, so the log is safe to keep. The [`report`]
//! module aggregates the log; [`pricing`] turns raw token counts into cost; [`steps`] splits an
//! episode transcript's tool calls by what they were spent on.
//!
//! Recording is opt-in per call site via a [`Recorder`]: the REPL and episode entry points build one
//! and pass it down, while the host tests that drive the loop directly pass `None`, so the suite
//! never writes to the real store.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::provider::{StopReason, Usage};

pub mod pricing;
pub mod report;
pub mod steps;

/// One recorded model call. Serialized one-per-line to the metrics log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallRecord {
    /// When the call completed (RFC 3339).
    pub ts: String,
    /// The session/episode this call belongs to (groups calls from one run).
    pub session_id: String,
    /// Which entry point produced it: `repl`, `episode`, or `batch`.
    pub kind: String,
    /// The working directory the run happened in (for per-project attribution).
    pub project: String,
    /// Provider shape, parsed from the model id prefix (`anthropic`, `openai-compat`, `mock`, …).
    pub provider: String,
    /// The full model id as the provider reports it (e.g. `anthropic/claude-opus-4-8`).
    pub model_id: String,
    pub input_tokens: u32,
    pub output_tokens: u32,
    #[serde(default)]
    pub cache_read_tokens: u32,
    #[serde(default)]
    pub cache_write_tokens: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_write_1h_tokens: u32,
    #[serde(default)]
    pub reasoning_tokens: u32,
    /// Time to first streamed event, in ms — `None` for non-streaming (episode) calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    /// Total wall-clock for the call (dispatch → final token), in ms.
    pub latency_ms: u64,
    /// Output tokens per second over the call, when derivable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_tok_s: Option<f64>,
    /// Why the model stopped (`end_turn`, `tool_use`, …), or the error kind on a failed call.
    pub stop_reason: String,
    /// `ok` or `error:<kind>`.
    pub outcome: String,
    /// Derived USD cost, or `None` when the model is unpriced (local endpoints / mock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    /// The pricing table version the cost was computed against.
    pub pricing_version: String,
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// Split a model id into `(provider, model)` on the first `/`. `anthropic/claude-opus-4-8` →
/// `("anthropic", "claude-opus-4-8")`; an id with no slash is all model, provider `"unknown"`.
fn split_provider(model_id: &str) -> (&str, &str) {
    match model_id.split_once('/') {
        Some((p, _)) => (p, model_id),
        None => ("unknown", model_id),
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

impl CallRecord {
    /// Assemble a record, deriving cost (via [`pricing`]) and throughput from the raw inputs.
    #[allow(clippy::too_many_arguments)]
    fn build(
        session_id: &str,
        kind: &str,
        project: &str,
        model_id: &str,
        usage: Usage,
        latency_ms: u64,
        ttft_ms: Option<u64>,
        stop_reason: &str,
        outcome: &str,
    ) -> Self {
        let (provider, _) = split_provider(model_id);
        // Throughput over the generation window: output tokens ÷ (latency after first token). Fall
        // back to whole-call latency when there is no TTFT (non-streaming).
        let gen_ms = match ttft_ms {
            Some(t) => latency_ms.saturating_sub(t),
            None => latency_ms,
        };
        let throughput_tok_s = (gen_ms > 0 && usage.output_tokens > 0)
            .then_some(usage.output_tokens as f64 / (gen_ms as f64 / 1000.0));
        CallRecord {
            ts: rfc3339(OffsetDateTime::now_utc()),
            session_id: session_id.to_string(),
            kind: kind.to_string(),
            project: project.to_string(),
            provider: provider.to_string(),
            model_id: model_id.to_string(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            cache_write_tokens: usage.cache_write_tokens,
            cache_write_1h_tokens: usage.cache_write_1h_tokens,
            reasoning_tokens: usage.reasoning_tokens,
            ttft_ms,
            latency_ms,
            throughput_tok_s,
            stop_reason: stop_reason.to_string(),
            outcome: outcome.to_string(),
            cost_usd: pricing::cost(model_id, &usage),
            pricing_version: pricing::PRICING_VERSION.to_string(),
        }
    }

    /// Reconstruct the [`Usage`] counts recorded on this call.
    pub fn usage(&self) -> Usage {
        Usage {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_read_tokens: self.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens,
            cache_write_1h_tokens: self.cache_write_1h_tokens,
            reasoning_tokens: self.reasoning_tokens,
        }
    }

    /// Stored `cost_usd`, or a dynamic recomputation against the current [`pricing`] table when
    /// `cost_usd` was `None` (historical calls logged before a model entered the pricing table).
    /// Never mutates the log on disk.
    pub fn effective_cost(&self) -> Option<f64> {
        self.cost_usd
            .or_else(|| pricing::cost(&self.model_id, &self.usage()))
    }
}

/// The stop reason as the string stored in a record.
pub fn stop_label(stop: &StopReason) -> &'static str {
    match stop {
        StopReason::EndTurn => "end_turn",
        StopReason::ToolUse => "tool_use",
        StopReason::MaxTokens => "max_tokens",
        StopReason::Other(_) if stop.is_refusal() => "refusal",
        StopReason::Other(_) => "other",
    }
}

/// The metrics log path: `$XDG_STATE_HOME/bee/metrics/events.jsonl`, falling back to
/// `~/.local/state/bee/metrics/events.jsonl`. Creates the parent directory. `None` if neither
/// `XDG_STATE_HOME` nor `HOME` is set.
pub fn metrics_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    let dir = base.join("bee").join("metrics");
    create_private_dir(&dir);
    Some(dir.join("events.jsonl"))
}

/// Create the metrics directory for its owner only (`0700`): the log names every project path and
/// session the operator ran. Best-effort, like the rest of metrics recording.
fn create_private_dir(dir: &Path) {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let _ = builder.create(dir);
    #[cfg(unix)]
    {
        // A directory an earlier bee created with the umask's permissions.
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

/// The current working directory as a string, for per-project attribution. `"?"` if unavailable.
fn current_project() -> String {
    std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "?".to_string())
}

/// Records one run's model calls to the metrics log. Construct once per run and pass it to the loop;
/// each `record` call appends a single line. Errors are swallowed — metrics are best-effort and must
/// never take down a session.
#[derive(Clone)]
pub struct Recorder {
    path: PathBuf,
    session_id: String,
    kind: String,
    project: String,
}

impl Recorder {
    /// Build a recorder writing to an explicit metrics log `path` (useful in tests and custom runners).
    pub fn to_path(path: impl Into<PathBuf>, kind: &str, session_id: impl Into<String>) -> Self {
        Recorder {
            path: path.into(),
            session_id: session_id.into(),
            kind: kind.to_string(),
            project: current_project(),
        }
    }

    /// Build a recorder for a run of `kind` (`repl`/`episode`/`batch`) identified by `session_id`.
    /// Returns `None` when no metrics path is resolvable (recording then simply doesn't happen).
    pub fn new(kind: &str, session_id: impl Into<String>) -> Option<Self> {
        Some(Recorder {
            path: metrics_path()?,
            session_id: session_id.into(),
            kind: kind.to_string(),
            project: current_project(),
        })
    }

    /// Append one call to the log.
    pub fn record(
        &self,
        model_id: &str,
        usage: Usage,
        latency_ms: u64,
        ttft_ms: Option<u64>,
        stop_reason: &str,
        outcome: &str,
    ) {
        let rec = CallRecord::build(
            &self.session_id,
            &self.kind,
            &self.project,
            model_id,
            usage,
            latency_ms,
            ttft_ms,
            stop_reason,
            outcome,
        );
        append(&self.path, &rec);
    }

    /// Append a milestone metrics summary row for this run (MOON-335 / MOON-332).
    pub fn record_milestones(&self, model_id: &str, summary: &crate::plan::PlanMetrics) {
        let (provider, _) = split_provider(model_id);
        let rec = MilestoneRecord {
            ts: rfc3339(OffsetDateTime::now_utc()),
            session_id: self.session_id.clone(),
            kind: "milestones".to_string(),
            project: self.project.clone(),
            provider: provider.to_string(),
            model_id: model_id.to_string(),
            total_milestones: summary.total_milestones,
            milestones_completed: summary.milestones_completed,
            milestones_verified: summary.milestones_verified,
            milestones_claimed: summary.milestones_claimed,
            milestones_blocked: summary.milestones_blocked,
            milestones_open: summary.milestones_open,
            total_spend_usd: summary.total_spend_usd,
            usd_per_milestone: summary.usd_per_milestone,
        };
        append_json(&self.path, &rec);
    }
}

/// One run's milestone metrics summary (MOON-335 / MOON-332). Stored in the same append-only JSONL
/// log (`kind = "milestones"`); [`read_log`] skips non-call rows cleanly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MilestoneRecord {
    pub ts: String,
    pub session_id: String,
    pub kind: String,
    pub project: String,
    pub provider: String,
    pub model_id: String,
    pub total_milestones: u32,
    pub milestones_completed: u32,
    pub milestones_verified: u32,
    pub milestones_claimed: u32,
    pub milestones_blocked: u32,
    pub milestones_open: u32,
    pub total_spend_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_per_milestone: Option<f64>,
}

/// Append one record to `path` as a single JSON line (atomic for our line sizes on POSIX).
fn append(path: &Path, rec: &CallRecord) {
    append_json(path, rec);
}

fn append_json<T: Serialize>(path: &Path, rec: &T) {
    let Ok(mut line) = serde_json::to_string(rec) else {
        return;
    };
    line.push('\n');
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// Read every milestone summary record from the log at `path`, skipping call rows and unparseable
/// lines.
pub fn read_milestone_log(path: &Path) -> Vec<MilestoneRecord> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| serde_json::from_str::<MilestoneRecord>(line).ok())
        .filter(|r| r.kind == "milestones")
        .collect()
}

/// Read every record from the log at `path`, skipping unparseable lines (forward-compatible with
/// records written by a newer schema).
pub fn read_log(path: &Path) -> Vec<CallRecord> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<CallRecord>(l).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_usage() -> Usage {
        Usage {
            input_tokens: 1000,
            output_tokens: 500,
            cache_read_tokens: 4000,
            cache_write_tokens: 200,
            reasoning_tokens: 100,
            cache_write_1h_tokens: 0,
        }
    }

    /// The log names every project path and session the operator ran: nobody else may read it.
    #[cfg(unix)]
    #[test]
    fn metrics_directory_and_log_are_created_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let tmp = tempfile::tempdir().unwrap();

        // A directory an earlier bee left world-readable is narrowed, and a new one starts narrow.
        let loose = tmp.path().join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        for dir in [loose, tmp.path().join("state/bee/metrics")] {
            create_private_dir(&dir);
            assert_eq!(mode(&dir), 0o700, "{}", dir.display());
            let log = dir.join("events.jsonl");
            Recorder::to_path(&log, "repl", "s1").record(
                "mock/scripted",
                sample_usage(),
                10,
                None,
                "end_turn",
                "ok",
            );
            assert_eq!(mode(&log), 0o600, "{}", log.display());
            assert_eq!(read_log(&log).len(), 1);
        }
    }

    #[test]
    fn provider_split() {
        assert_eq!(split_provider("anthropic/claude-opus-4-8").0, "anthropic");
        assert_eq!(split_provider("mock/scripted").0, "mock");
        assert_eq!(split_provider("bare-id").0, "unknown");
    }

    #[test]
    fn build_derives_cost_and_throughput() {
        let rec = CallRecord::build(
            "s1",
            "repl",
            "/proj",
            "anthropic/claude-opus-4-8",
            sample_usage(),
            2000,
            Some(400),
            "end_turn",
            "ok",
        );
        assert_eq!(rec.provider, "anthropic");
        assert!(rec.cost_usd.unwrap() > 0.0);
        // throughput uses the post-first-token window: 500 tok / 1.6s = 312.5 tok/s
        assert!(
            (rec.throughput_tok_s.unwrap() - 312.5).abs() < 0.01,
            "{:?}",
            rec.throughput_tok_s
        );
    }

    #[test]
    fn unpriced_model_has_no_cost() {
        let rec = CallRecord::build(
            "s1",
            "repl",
            "/p",
            "mock/scripted",
            sample_usage(),
            100,
            None,
            "end_turn",
            "ok",
        );
        assert_eq!(rec.cost_usd, None);
    }

    #[test]
    fn append_then_read_roundtrips() {
        let dir = std::env::temp_dir().join(format!("bee-metrics-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("events.jsonl");
        let _ = std::fs::remove_file(&path);
        for i in 0..3 {
            let rec = CallRecord::build(
                "s",
                "episode",
                "/p",
                "anthropic/claude-haiku-4-5",
                sample_usage(),
                100 + i,
                None,
                "tool_use",
                "ok",
            );
            append(&path, &rec);
        }
        let back = read_log(&path);
        assert_eq!(back.len(), 3);
        assert_eq!(back[0].model_id, "anthropic/claude-haiku-4-5");
        let _ = std::fs::remove_file(&path);
    }
}
