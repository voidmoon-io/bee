//! What a wakeup can wait for besides a time: CI, a web address, a background job, or a script's word.
//!
//! A check is a tool call the agent could have made itself — `gh_read`, `web_fetch`, `codemode` — run
//! for it without a model ([`super::check`]). So a condition needs the same tool, passes the same hooks
//! and reaches no further than the session does, and there is no second way out of the sandbox to keep
//! safe. A job needs no call: bee is told when it ends.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::call::CallOutcome;
use crate::forge::github::{self, GhRef};
use crate::provider::ToolCall;
use crate::tools::runtime::ToolFailureKind;
use crate::trigger::probe::{parse_verdict, ProbeVerdict};

/// The longest script a wakeup keeps.
pub const MAX_SCRIPT_BYTES: usize = 8 * 1024;
/// The most of a script's `payload` that reaches the woken agent.
const MAX_SEEN_BYTES: usize = 16 * 1024;
/// A commit with no CI at all after this long is not going to get any.
const CI_SILENT_SECS: i64 = 15 * 60;

/// Something to wait for. Stored with the wakeup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "on", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// CI finishes, pass or fail, on a pull request, commit or Actions run.
    Ci { target: String },
    /// `url` stops answering with a 2xx status.
    UrlDown { url: String },
    /// `url` answers with a 2xx status.
    UrlUp { url: String },
    /// A background job of this session ends.
    Job { id: String },
    /// A codemode script returns `wake: true`.
    Script { source: String },
}

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// Not yet. `state` is what a script keeps for its next run.
    Waiting { seen: String, state: Option<Value> },
    /// It looks so, but one bad answer is often a blip: look again before waking anyone.
    Suspect { seen: String },
    /// The wait is over.
    Met { seen: String },
    /// The check did not work. `lasting`: trying again will not help.
    Failed { why: String, lasting: bool },
}

impl Condition {
    /// Wait for CI on whatever `raw` names.
    pub fn ci(raw: &str) -> Result<Condition, String> {
        let target = match github::parse_ref(raw)? {
            // A pull request and an issue have the same short form; CI settles which it is.
            GhRef::Issue {
                owner,
                repo,
                number,
            }
            | GhRef::Pull {
                owner,
                repo,
                number,
            } => format!("https://github.com/{owner}/{repo}/pull/{number}"),
            GhRef::Commit { .. } | GhRef::Run { .. } => raw.trim().to_string(),
            _ => {
                return Err(format!(
                    "`ci` takes a pull request (owner/repo#12), a commit or branch \
                     (owner/repo@main) or an Actions run URL, not {raw:?}"
                ))
            }
        };
        Ok(Condition::Ci { target })
    }

    pub fn script(source: &str) -> Result<Condition, String> {
        if source.trim().is_empty() || source.len() > MAX_SCRIPT_BYTES {
            return Err(format!("`script` takes 1 to {MAX_SCRIPT_BYTES} bytes"));
        }
        Ok(Condition::Script {
            source: source.to_string(),
        })
    }

    /// The tool the session must have for this condition.
    pub fn tool(&self) -> &'static str {
        match self {
            Condition::Ci { .. } => "gh_read",
            Condition::UrlDown { .. } | Condition::UrlUp { .. } => "web_fetch",
            Condition::Job { .. } => "bash",
            Condition::Script { .. } => "codemode",
        }
    }

    /// The call that checks it. `None` for a job.
    pub fn call(&self, state: &Value, now: i64) -> Option<ToolCall> {
        let arguments = match self {
            Condition::Ci { target } => json!({"ref": target, "include": ["checks"], "limit": 1}),
            // The status is the whole question, so nothing after the headers is downloaded.
            Condition::UrlDown { url } | Condition::UrlUp { url } => {
                json!({"url": url, "max_bytes": 0})
            }
            Condition::Script { source } => {
                json!({"source": source, "inputs": {"state": state, "now_unix": now}})
            }
            Condition::Job { .. } => return None,
        };
        Some(ToolCall {
            id: "wake-check".into(),
            name: self.tool().into(),
            arguments,
            signature: None,
        })
    }

    /// Read the answer to [`call`](Self::call). `waited` is how long ago the wakeup was made.
    pub fn judge(&self, outcome: &CallOutcome, waited: i64) -> Seen {
        let failed = |why: String, lasting: bool| Seen::Failed { why, lasting };
        if let Some(reason) = outcome
            .refused_by_hook
            .as_ref()
            .or(outcome.terminated.as_ref())
        {
            return failed(reason.clone(), true);
        }
        let result = &outcome.result;
        if outcome.timed_out {
            return failed(one_line(&result.content), false);
        }
        let kind = result.failure.as_ref().map(|f| f.kind);
        if result.is_error {
            let why = match &result.failure {
                Some(f) => one_line(&f.message),
                None => one_line(&result.content),
            };
            // Landlock refuses a connection without an audit event; the error is all there is to see.
            let denied = outcome
                .audit
                .iter()
                .any(|e| e.decision == "denied" && e.op.contains("connect"))
                || why.contains("(os error 13)");
            if let (Condition::UrlDown { .. } | Condition::UrlUp { .. }, false) = (self, denied) {
                if kind == Some(ToolFailureKind::Unavailable) {
                    return self.answer(false, format!("no answer ({why})"));
                }
            }
            let why = if denied {
                format!("the session's policy does not allow it ({why})")
            } else {
                why
            };
            let lasting = denied
                || matches!(
                    kind,
                    Some(
                        ToolFailureKind::InvalidArgs
                            | ToolFailureKind::NotFound
                            | ToolFailureKind::NotGranted
                            | ToolFailureKind::KernelDenied
                            | ToolFailureKind::NotCompiledIn
                    )
                );
            return failed(why, lasting);
        }
        let data = result.data.as_ref().unwrap_or(&Value::Null);
        match self {
            Condition::UrlDown { .. } | Condition::UrlUp { .. } => {
                match data.get("status").and_then(Value::as_u64) {
                    Some(status) => {
                        self.answer((200..300).contains(&status), format!("HTTP {status}"))
                    }
                    None => failed("web_fetch reported no status".into(), false),
                }
            }
            Condition::Ci { .. } => judge_ci(data, waited),
            Condition::Script { .. } => match parse_verdict(data.clone()) {
                Ok(verdict) => judge_script(verdict),
                Err(e) => failed(e.to_string(), true),
            },
            Condition::Job { .. } => failed("a job is not checked by a call".into(), true),
        }
    }

    /// What a web address's answer means to this condition.
    fn answer(&self, up: bool, seen: String) -> Seen {
        match (self, up) {
            (Condition::UrlDown { .. }, false) => Seen::Suspect { seen },
            (Condition::UrlUp { .. }, true) => Seen::Met { seen },
            _ => Seen::Waiting { seen, state: None },
        }
    }

    /// The longest bee goes between checks when the agent does not say: a site that goes down is news
    /// at once, while most of what else is waited for takes a while.
    pub fn longest_gap(&self) -> i64 {
        match self {
            Condition::UrlDown { .. } => 60,
            Condition::Ci { .. } => 120,
            _ => 300,
        }
    }

    /// Ends the sentence "waiting until …".
    pub fn describe(&self) -> String {
        match self {
            Condition::Ci { target } => format!("CI finishes on {target}"),
            Condition::UrlDown { url } => format!("{url} stops answering with a 2xx status"),
            Condition::UrlUp { url } => format!("{url} answers with a 2xx status"),
            Condition::Job { id } => format!("background job {id} ends"),
            Condition::Script { .. } => "its script says to wake".into(),
        }
    }
}

fn judge_ci(data: &Value, waited: i64) -> Seen {
    let Some(ci) = data.get("ci").filter(|c| c.is_object()) else {
        return Seen::Failed {
            why:
                "GitHub did not give the state of its checks; the token may not be allowed to read \
                  them"
                    .into(),
            lasting: false,
        };
    };
    let seen = github::describe_ci(ci);
    match ci.get("state").and_then(Value::as_str) {
        Some("passed" | "failed") => Seen::Met { seen },
        Some("none") => {
            let state = data.get("state").and_then(Value::as_str);
            if let Some(closed @ ("closed" | "merged")) = state {
                return Seen::Met {
                    seen: format!("{seen}, and the pull request is {closed}"),
                };
            }
            if waited >= CI_SILENT_SECS {
                return Seen::Met {
                    seen: format!(
                        "{seen} in {} minutes; it may not run for this commit",
                        CI_SILENT_SECS / 60
                    ),
                };
            }
            Seen::Waiting { seen, state: None }
        }
        _ => Seen::Waiting { seen, state: None },
    }
}

fn judge_script(verdict: ProbeVerdict) -> Seen {
    let reason = verdict.reason.as_deref().map(one_line);
    if !verdict.wake {
        return Seen::Waiting {
            seen: reason.unwrap_or_else(|| "the script says not yet".into()),
            state: verdict.next_state,
        };
    }
    let mut seen = reason.unwrap_or_else(|| "the script says to wake".into());
    if let Some(payload) = verdict.payload {
        let text = match payload {
            Value::String(text) => text,
            other => serde_json::to_string_pretty(&other).unwrap_or_default(),
        };
        seen.push('\n');
        seen.push_str(&text[..text.floor_char_boundary(MAX_SEEN_BYTES)]);
        if text.len() > MAX_SEEN_BYTES {
            seen.push_str("\n[truncated]");
        }
    }
    Seen::Met { seen }
}

/// Remote text as one bounded line.
fn one_line(text: &str) -> String {
    const MAX: usize = 300;
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let line = crate::safe_text::safe_line(&joined).into_owned();
    match line.char_indices().nth(MAX) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::runtime::ToolFailure;
    use crate::tools::ToolResult;

    fn outcome(result: ToolResult) -> CallOutcome {
        CallOutcome {
            terminated: None,
            result,
            audit: Vec::new(),
            denied_attempt_audit: Vec::new(),
            proxy_audit: Vec::new(),
            proxy_events: Vec::new(),
            denied_attempt_proxy_events: Vec::new(),
            retried: false,
            timed_out: false,
            escalations: Vec::new(),
            refused_by_hook: None,
            delegation: None,
            pending_delegation: None,
        }
    }

    fn ok(data: Value) -> CallOutcome {
        outcome(ToolResult::ok("").with_data(data))
    }

    fn fail(f: ToolFailure) -> CallOutcome {
        outcome(f.into_tool_result())
    }

    fn waiting(s: &Seen) -> bool {
        matches!(s, Seen::Waiting { .. })
    }

    #[test]
    fn a_url_is_down_when_it_does_not_answer_well_but_not_when_bee_may_not_ask() {
        let url = || "https://a.example".to_string();
        let (down, up) = (
            Condition::UrlDown { url: url() },
            Condition::UrlUp { url: url() },
        );
        assert!(waiting(&down.judge(&ok(json!({"status": 204})), 0)));
        assert!(waiting(&up.judge(&ok(json!({"status": 301})), 0)));
        assert!(matches!(
            up.judge(&ok(json!({"status": 200})), 0),
            Seen::Met { .. }
        ));
        for bad in [
            ok(json!({"status": 503})),
            fail(ToolFailure::unavailable("connection refused", None)),
        ] {
            assert!(matches!(down.judge(&bad, 0), Seen::Suspect { .. }));
            assert!(waiting(&up.judge(&bad, 0)));
        }
        for refused in [
            fail(ToolFailure::not_granted("non-public address", None)),
            fail(ToolFailure::unavailable(
                "connect: Permission denied (os error 13)",
                None,
            )),
            CallOutcome {
                refused_by_hook: Some("no".into()),
                ..outcome(ToolResult::refused_by_hook("no"))
            },
        ] {
            let seen = down.judge(&refused, 0);
            assert!(
                matches!(seen, Seen::Failed { lasting: true, .. }),
                "{seen:?}"
            );
        }
    }

    #[test]
    fn ci_wakes_when_it_finishes_or_plainly_will_not_run() {
        let ci = Condition::ci("o/r#12").unwrap();
        assert_eq!(
            ci.describe(),
            "CI finishes on https://github.com/o/r/pull/12"
        );
        let state =
            |ci: &str, pr: &str| ok(json!({"state": pr, "ci": {"state": ci, "sha": "abc"}}));
        assert!(waiting(&ci.judge(&state("pending", "open"), 9999)));
        assert!(waiting(&ci.judge(&state("none", "open"), 60)));
        for (over, waited) in [
            (state("passed", "open"), 0),
            (state("failed", "open"), 0),
            (state("none", "merged"), 0),
            (state("none", "open"), CI_SILENT_SECS),
        ] {
            assert!(matches!(ci.judge(&over, waited), Seen::Met { .. }));
        }
        assert!(matches!(
            ci.judge(&ok(json!({"state": "open", "ci": null})), 0),
            Seen::Failed { lasting: false, .. }
        ));
        for not_ci in ["o/r", "o/r:README.md", "nonsense"] {
            assert!(Condition::ci(not_ci).is_err(), "{not_ci}");
        }
        assert!(Condition::ci("o/r@main").is_ok());
    }

    #[test]
    fn a_script_must_return_a_verdict() {
        let script = Condition::script("return {wake: false}").unwrap();
        assert_eq!(
            script.judge(
                &ok(json!({"wake": false, "reason": "3 left", "next_state": {"n": 3}})),
                0
            ),
            Seen::Waiting {
                seen: "3 left".into(),
                state: Some(json!({"n": 3}))
            }
        );
        let Seen::Met { seen } = script.judge(&ok(json!({"wake": true, "payload": [1]})), 0) else {
            panic!("should wake");
        };
        assert!(seen.contains('1'));
        assert!(matches!(
            script.judge(&ok(Value::Null), 0),
            Seen::Failed { lasting: true, .. }
        ));
        let big = script.judge(
            &ok(json!({"wake": true, "payload": "é".repeat(MAX_SEEN_BYTES)})),
            0,
        );
        assert!(matches!(big, Seen::Met { seen } if seen.ends_with("[truncated]")));
        assert!(Condition::script(&"x".repeat(MAX_SCRIPT_BYTES + 1)).is_err());
    }
}
