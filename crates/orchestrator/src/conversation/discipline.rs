//! Turn-scoped behavioral linting ("Interpreter Discipline", Phase 4).
//!
//! Runs deterministic, zero-LLM rules over the current turn/exchange's timestamped tool calls and
//! parsed `bash` commands, emitting `Lifetime::Turn` request-local contributions (excluded from
//! compaction) for semantic anti-patterns that [`crate::stuck::StreakTracker`] and
//! [`crate::breaker::CircuitBreaker`] do not catch:
//! - **Tight `job_read` polling**: >= 2 `job_read` calls on the same `job_id` within a short
//!   window without an intervening `job_wait`.
//! - **Shell tool substitution**: simple non-piped `bash` commands invoking `cat`/`head`/`tail`,
//!   `rg`/`grep`, `find`, or `sed -i` when the corresponding dedicated tool (`read_file`,
//!   `search`, `glob`, `edit_file`) is present on the active Tool surface.
//! - **Variant-argument denied-target probes**: >= 2 distinct call shapes hitting kernel or proxy
//!   denials on the same target path or host (catching workarounds that evade exact-match streak
//!   tracking).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use serde_json::Value;

use serde::{Deserialize, Serialize};
/// Whether a contribution is required or competes for the advisory token budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContributionClass {
    /// Always included regardless of the advisory token budget.
    Mandatory,
    /// Subject to the shared advisory token budget, evicted lowest-priority first.
    Advice,
}

/// Default window (seconds) within which repeated `job_read` calls on one job count as polling.
pub const DEFAULT_JOB_POLL_WINDOW_SECS: u64 = 10;
/// Default distinct denied call shapes against one target before issuing a reprimand.
pub const DEFAULT_DENIED_TARGET_REPEATS: u32 = 2;

/// Priority band for discipline reprimands (mandatory items sit near stuck reminders; advice items
/// compete cleanly within the advisory token budget).
pub const PRIORITY_DISCIPLINE_MANDATORY: i32 = -80;
pub const PRIORITY_DISCIPLINE_ADVICE: i32 = 60;

/// Configuration for the discipline contributor / [`inspect_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisciplineConfig {
    pub enabled: bool,
    pub job_poll_window_secs: u64,
    pub shell_tool_substitution: bool,
    pub denied_target_repeats: u32,
}

impl Default for DisciplineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            job_poll_window_secs: DEFAULT_JOB_POLL_WINDOW_SECS,
            shell_tool_substitution: true,
            denied_target_repeats: DEFAULT_DENIED_TARGET_REPEATS,
        }
    }
}

/// One tool call observed in the current turn/exchange, with its timestamp and normalized denial
/// targets (kernel path or proxy `host:port`).
#[derive(Debug, Clone)]
pub struct ObservedCall {
    pub tool: String,
    pub arguments: Value,
    pub at: Instant,
    pub denied_targets: Vec<String>,
}

/// One advisory or mandatory reprimand produced by [`inspect_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reprimand {
    pub id: String,
    pub instruction: String,
    pub class: ContributionClass,
    pub priority: i32,
}

/// Inspect `calls` against deterministic turn-scoped discipline rules.
pub fn inspect_turn(
    calls: &[ObservedCall],
    tool_names: &[String],
    cfg: &DisciplineConfig,
) -> Vec<Reprimand> {
    if !cfg.enabled || calls.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(r) = check_job_polling(calls, cfg.job_poll_window_secs) {
        out.push(r);
    }
    if cfg.shell_tool_substitution {
        if let Some(r) = check_shell_substitution(calls, tool_names) {
            out.push(r);
        }
    }
    if cfg.denied_target_repeats >= 2 {
        if let Some(r) = check_denied_target_probes(calls, cfg.denied_target_repeats) {
            out.push(r);
        }
    }
    out
}

fn check_job_polling(calls: &[ObservedCall], window_secs: u64) -> Option<Reprimand> {
    if window_secs == 0 {
        return None;
    }
    let window = Duration::from_secs(window_secs);
    let mut last_read: HashMap<&str, Instant> = HashMap::new();
    let mut polled_jobs: BTreeSet<String> = BTreeSet::new();

    for call in calls {
        let Some(job_id) = call
            .arguments
            .get("id")
            .or_else(|| call.arguments.get("job_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        match call.tool.as_str() {
            "job_wait" => {
                // Waiting properly resets the poll window for this job.
                last_read.remove(job_id);
            }
            "job_read" => {
                if let Some(prev) = last_read.get(job_id) {
                    if call.at.saturating_duration_since(*prev) <= window {
                        polled_jobs.insert(job_id.to_string());
                    }
                }
                last_read.insert(job_id, call.at);
            }
            _ => {}
        }
    }

    if polled_jobs.is_empty() {
        return None;
    }
    let jobs: Vec<String> = polled_jobs.into_iter().collect();
    Some(Reprimand {
        id: "discipline-job-poll".into(),
        instruction: format!(
            "[bee] Avoid polling `job_read` repeatedly on {} within {window_secs}s. Use `job_wait` \
             to block cleanly until output or completion, or continue independent work.",
            jobs.join(", ")
        ),
        class: ContributionClass::Mandatory,
        priority: PRIORITY_DISCIPLINE_MANDATORY,
    })
}

fn check_shell_substitution(calls: &[ObservedCall], tool_names: &[String]) -> Option<Reprimand> {
    let has = |name: &str| tool_names.iter().any(|t| t == name);
    let mut suggestions: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();

    for call in calls {
        if call.tool != "bash" {
            continue;
        }
        let Some(cmd) = call.arguments.get("command").and_then(Value::as_str) else {
            continue;
        };
        let Some(words) = parse_simple_command(cmd) else {
            continue;
        };
        let Some((prog, args)) = strip_env_assignments(&words) else {
            continue;
        };
        let base = prog.rsplit('/').next().unwrap_or(prog);
        match base {
            "cat" if has("read_file") => {
                suggestions.insert(("cat", "read_file"));
            }
            "head" if has("read_file") => {
                suggestions.insert(("head", "read_file"));
            }
            "tail" if has("read_file") => {
                suggestions.insert(("tail", "read_file"));
            }
            "rg" if has("search") => {
                suggestions.insert(("rg", "search"));
            }
            "grep" if has("search") => {
                suggestions.insert(("grep", "search"));
            }
            "egrep" if has("search") => {
                suggestions.insert(("egrep", "search"));
            }
            "fgrep" if has("search") => {
                suggestions.insert(("fgrep", "search"));
            }
            "find" if has("glob") => {
                suggestions.insert(("find", "glob"));
            }
            "sed" if has("edit_file") && is_in_place_sed(args) => {
                suggestions.insert(("sed -i", "edit_file"));
            }
            _ => {}
        }
    }

    if suggestions.is_empty() {
        return None;
    }
    let pairs: Vec<String> = suggestions
        .into_iter()
        .map(|(shell_cmd, tool)| format!("`{shell_cmd}` -> `{tool}`"))
        .collect();
    Some(Reprimand {
        id: "discipline-shell-substitution".into(),
        instruction: format!(
            "[bee] Prefer dedicated structured tools over simple `bash` commands ({}). Dedicated \
             tools give bounded output, revision checks, and cleaner transcripts.",
            pairs.join(", ")
        ),
        class: ContributionClass::Advice,
        priority: PRIORITY_DISCIPLINE_ADVICE,
    })
}

fn check_denied_target_probes(calls: &[ObservedCall], threshold: u32) -> Option<Reprimand> {
    // Track distinct `(tool, canonical_args)` shapes per denied target so we catch variant-arg
    // probing without duplicating `StreakTracker`'s identical-call policy reminder.
    let mut per_target: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for call in calls {
        if call.denied_targets.is_empty() {
            continue;
        }
        let shape = (call.tool.clone(), call.arguments.to_string());
        for target in &call.denied_targets {
            per_target
                .entry(target.clone())
                .or_default()
                .insert(shape.clone());
        }
    }
    let repeated: Vec<String> = per_target
        .into_iter()
        .filter(|(_, shapes)| shapes.len() >= threshold as usize)
        .map(|(target, _)| target)
        .collect();
    if repeated.is_empty() {
        return None;
    }
    Some(Reprimand {
        id: "discipline-denied-target".into(),
        instruction: format!(
            "[bee] Multiple distinct calls in this turn were denied access to {}. Do not keep \
             probing the same denied target with different commands or flags; work within your \
             granted scope or report the block.",
            repeated.join(", ")
        ),
        class: ContributionClass::Mandatory,
        priority: PRIORITY_DISCIPLINE_MANDATORY - 10,
    })
}

/// Parse a simple single POSIX shell command into words.
///
/// Returns `None` if the command is malformed/unclosed or uses shell composition (`|`, `;`, `&`,
/// `>`, `<`, `\n`, backticks, `$(...)`, `(`, `)`) where `bash` is genuinely needed.
fn parse_simple_command(input: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            match c {
                '"' => in_double = false,
                '\\' => {
                    let next = chars.next()?;
                    cur.push(next);
                }
                '$' if chars.peek() == Some(&'(') => return None,
                '`' => return None,
                _ => cur.push(c),
            }
            continue;
        }
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            '\\' => {
                let next = chars.next()?;
                cur.push(next);
                in_word = true;
            }
            '|' | ';' | '&' | '>' | '<' | '\n' | '\r' | '`' | '(' | ')' => return None,
            '$' if chars.peek() == Some(&'(') => return None,
            _ => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_single || in_double {
        return None;
    }
    if in_word {
        words.push(cur);
    }
    (!words.is_empty()).then_some(words)
}

fn strip_env_assignments(words: &[String]) -> Option<(&str, &[String])> {
    let mut idx = 0;
    while idx < words.len() {
        let w = &words[idx];
        let is_assign = w.split_once('=').is_some_and(|(k, _)| {
            k.chars().next().is_some_and(|c| !c.is_ascii_digit())
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if is_assign {
            idx += 1;
        } else {
            return Some((w.as_str(), &words[idx + 1..]));
        }
    }
    None
}

fn is_in_place_sed(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-i" || a.starts_with("-i") || a == "--in-place" || a.starts_with("--in-place=")
    })
}
