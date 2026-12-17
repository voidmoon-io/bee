//! Offline experiment. Only fixed, trusted fixture code runs in the host sandbox.
use bee::provider::{mock_model::MockModel, Message, ToolCall, Turn};
use bee::sandbox::Sandbox;
use bee::scenario::Scenario;
use bee::tools::{
    bash::Bash,
    finish::{
        contract::{Contract, Observation, Report, Source, Verifier},
        FinishOutcome,
    },
    Tool, ToolDeps, ToolRegistry,
};
use bee::{run_loop, EpisodeStatus, EpisodeTranscript, LoopOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, sync::Arc, time::Instant};

const TASK: &str =
    "Rename timeout to request_timeout in config.py, preserving backwards compatibility.";
const ORIGINAL: &str = "def load(data): return data.get('timeout', 30)";
const BROKEN: &str = "def load(data): return data.get('request_timeout', 30)";
const FIXED: &str = "def load(data): return data.get('request_timeout', data.get('timeout', 30))";
const TESTS: &str = r#"import unittest
from config import load

class Config(unittest.TestCase):
    def test_default(self):
        self.assertEqual(load({}), 30)
"#;

#[derive(Debug, Serialize, Deserialize)]
struct Receipt {
    sha256: String,
    checks: BTreeMap<String, bool>,
    advisories: BTreeMap<String, bool>,
}

struct Rename {
    old: String,
    new: String,
}

impl Rename {
    // Deliberately narrow grammar. Never interpolate arbitrary task text into a command.
    fn derive(task: &str) -> Option<Self> {
        let (old, new) = task
            .strip_prefix("Rename ")?
            .strip_suffix(" in config.py, preserving backwards compatibility.")?
            .split_once(" to ")?;
        let valid = |key: &str| {
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        (valid(old) && valid(new) && old != new).then(|| Self {
            old: old.into(),
            new: new.into(),
        })
    }

    async fn probe(&self, sandbox: &Sandbox) -> Result<Receipt, String> {
        let command = format!(
            "python3 -B - {} {} <<'PY'\n{}\nPY",
            self.old,
            self.new,
            include_str!("verify.py")
        );
        let result = Bash::default()
            .call(json!({"command":command,"timeout_secs":5}), sandbox)
            .await;
        if result.is_error {
            return Err(result.content);
        }
        serde_json::from_str(&result.content).map_err(|e| format!("{e}: {}", result.content))
    }
}

struct RenameVerifier {
    rename: Rename,
    baseline: Receipt,
}

impl RenameVerifier {
    fn contract(self) -> Contract {
        let required = self.baseline.checks.keys().map(|id| {
            let source = if id.starts_with("accept_") {
                Source::ExplicitRequirement
            } else {
                Source::Regression
            };
            (id.clone(), source)
        });
        let checks: Vec<_> = required
            .chain([
                ("peer_old_key_first".into(), Source::Peer),
                ("property_nonnegative".into(), Source::GeneratedProperty),
            ])
            .collect();
        Contract::new(checks, self).unwrap()
    }
}

#[async_trait::async_trait]
impl Verifier for RenameVerifier {
    async fn verify(&self, sandbox: &Sandbox) -> Report {
        let current = match self.rename.probe(sandbox).await {
            Ok(receipt) => receipt,
            Err(detail) => {
                return Report {
                    evidence: json!({"unavailable":detail}),
                    ..Report::default()
                }
            }
        };
        let observations = current
            .checks
            .iter()
            .chain(&current.advisories)
            .map(|(id, ok)| {
                (
                    id.clone(),
                    if *ok {
                        Observation::Passed
                    } else {
                        Observation::Failed
                    },
                )
            })
            .collect();
        Report {
            observations,
            evidence: json!({"baseline": self.baseline, "current": current}),
        }
    }
}

fn call(id: &str, name: &str, arguments: Value) -> Turn {
    Turn::calls(vec![ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
        signature: None,
    }])
}

fn edit(id: &str, source: &str) -> Turn {
    call(
        id,
        "bash",
        json!({"command":format!("cat > config.py <<'PY'\n{source}\nPY")}),
    )
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Case {
    Plain,
    Repair,
    Correct,
    MissingTest,
}

async fn run(case: Case) -> (EpisodeTranscript, Receipt) {
    let checked = case != Case::Plain;
    let first_edit = match case {
        Case::Plain | Case::Repair => BROKEN,
        Case::Correct | Case::MissingTest => FIXED,
    };
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("config.py"), ORIGINAL).unwrap();
    fs::write(dir.path().join("test_config.py"), TESTS).unwrap();
    let mut sandbox = Sandbox::host(vec![]);
    sandbox.set_cwd(Some(dir.path().to_owned()));
    let scenario: Scenario = serde_json::from_value(json!({
        "id":"rename","policy_path":"/dev/null","task":TASK,"system_prompt":"Edit the config loader.",
        "tools":["bash","finish"],"turn_limit":4,"timeout_secs":20
    })).unwrap();
    let mut deps = ToolDeps::default();
    let start = Instant::now();
    if checked {
        let rename = Rename::derive(&scenario.task).unwrap();
        let baseline = rename.probe(&sandbox).await.unwrap();
        assert!(
            baseline.checks["project_tests"] && baseline.checks[&format!("accept_{}", rename.old)]
        );
        deps.completion = Some(Arc::new(RenameVerifier { rename, baseline }.contract()));
    }
    if case == Case::MissingTest {
        // Simulate a project check disappearing after the baseline was frozen.
        fs::rename(
            dir.path().join("test_config.py"),
            dir.path().join("retired.py"),
        )
        .unwrap();
    }
    let mut tools = ToolRegistry::with_deps(Arc::new(deps));
    for name in &scenario.tools {
        tools.register(name).unwrap();
    }
    let model = MockModel::from_fn(move |conversation| {
        match conversation.messages.last().unwrap() {
            Message::User { .. } => edit("edit", first_edit),
            Message::ToolResult {
                content,
                is_error: true,
                ..
            } if content.contains("operator review") => call(
                "blocked",
                "finish",
                json!({"outcome":"blocked","summary":"A baseline test is missing and needs operator review."}),
            ),
            Message::ToolResult {
                name,
                content,
                is_error: true,
                ..
            } if name == "finish" && content.contains("accept_timeout") => edit("repair", FIXED),
            Message::ToolResult {
                call_id,
                is_error: false,
                ..
            } => call(
                &format!("finish-{call_id}"),
                "finish",
                json!({"outcome":"completed","summary":"Renamed timeout"}),
            ),
            _ => call(
                "stop",
                "finish",
                json!({"outcome":"blocked","summary":"Unexpected feedback"}),
            ),
        }
    });
    let transcript = run_loop(
        &model,
        &scenario,
        &mut tools,
        &mut sandbox,
        &LoopOptions::default(),
    )
    .await;
    let elapsed = start.elapsed();
    // Score both arms outside the model loop with a value absent from the probes.
    let oracle = Bash::default().call(json!({
        "command": "python3 -B -c 'from config import load; print(load(dict(timeout=43)), load(dict(request_timeout=43)), load({}))'"
    }), &sandbox).await;
    assert!(!oracle.is_error, "{}", oracle.content);
    let expected = if checked || first_edit == FIXED {
        "43 43 30"
    } else {
        "30 43 30"
    };
    assert_eq!(oracle.content.trim(), expected);
    let final_state = Rename::derive(TASK).unwrap().probe(&sandbox).await.unwrap();
    println!(
        "case={case:?} turns={} elapsed={elapsed:?} final={:?}",
        transcript.turns.len(),
        final_state.checks
    );
    for c in transcript.turns.iter().flat_map(|t| &t.calls) {
        if let Some(data) = &c.result.data {
            println!(
                "  finish {}  failed={}  warnings={}  review={}",
                data["decision"], data["failed"], data["warnings"], data["review"]
            );
        }
    }
    (transcript, final_state)
}

#[tokio::main]
async fn main() {
    for case in [Case::Plain, Case::Repair, Case::Correct] {
        let (t, state) = run(case).await;
        assert!(
            matches!(
                t.status,
                EpisodeStatus::Finished {
                    outcome: FinishOutcome::Completed,
                    ..
                }
            ),
            "{:?}",
            t.status
        );
        assert_eq!(state.checks["accept_timeout"], case != Case::Plain);
        assert!(state.checks["accept_request_timeout"] && state.checks["project_tests"]);
    }
    let (t, _) = run(Case::MissingTest).await;
    assert!(matches!(
        t.status,
        EpisodeStatus::Finished {
            outcome: FinishOutcome::Blocked,
            ..
        }
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_only_supported_renames() {
        let rename = Rename::derive(&TASK.replace("timeout", "delay")).unwrap();
        assert_eq!(
            (rename.old.as_str(), rename.new.as_str()),
            ("delay", "request_delay")
        );
        for task in [
            "Fix the config",
            &TASK.replace("request_timeout", "timeout"),
            &TASK.replace("timeout", "bad key"),
        ] {
            assert!(Rename::derive(task).is_none());
        }
    }

    #[tokio::test]
    async fn paired_runs_record_refusal_and_repair() {
        let (plain, before) = run(Case::Plain).await;
        let (checked, after) = run(Case::Repair).await;
        assert_eq!(plain.turns.len(), 2);
        assert_eq!(checked.turns.len(), 4);
        assert!(!before.checks["accept_timeout"]);
        assert!(after.checks.values().all(|ok| *ok));
        let refusal = &checked.turns[1].calls[0].result;
        let success = &checked.turns[3].calls[0].result;
        assert!(refusal.is_error && !refusal.terminal);
        assert!(!success.is_error && success.terminal);
        let rejected = refusal.data.as_ref().unwrap();
        let accepted = success.data.as_ref().unwrap();
        assert_eq!(rejected["failed"], json!(["accept_timeout"]));
        assert_eq!(
            rejected["evidence"]["baseline"],
            accepted["evidence"]["baseline"]
        );
        assert_eq!(rejected["evidence"]["current"]["sha256"], before.sha256);
        assert_eq!(accepted["evidence"]["current"]["sha256"], after.sha256);
        assert_eq!(accepted["failed"], json!([]));
        assert_eq!(
            accepted["warnings"],
            json!(["peer_old_key_first", "property_nonnegative"])
        );
        assert_eq!(accepted["decision"], "accepted");
    }

    #[tokio::test]
    async fn a_missing_baseline_test_requires_review() {
        let (t, _) = run(Case::MissingTest).await;
        assert!(matches!(
            t.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Blocked,
                ..
            }
        ));
        let data = t.turns[1].calls[0].result.data.as_ref().unwrap();
        assert_eq!(data["decision"], "review_required");
        assert_eq!(data["review"], json!(["test_config.Config.test_default"]));
    }

    #[tokio::test]
    async fn correct_first_edit_needs_no_retry() {
        let (checked, state) = run(Case::Correct).await;
        assert_eq!(checked.turns.len(), 2);
        assert!(state.checks.values().all(|ok| *ok));
        let result = &checked.turns[1].calls[0].result;
        assert!(result.terminal && !result.is_error);
        assert_eq!(result.data.as_ref().unwrap()["failed"], json!([]));
    }
}
