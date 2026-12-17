//! Optional, session-owned completion checks for the headless Finish tool.
//! Only trusted Rust callers install a contract. No command or check is read from tool arguments.
use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Value};

use crate::sandbox::Sandbox;
use crate::tools::ToolResult;

/// The origin fixes the authority of a check before the first model turn.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Regression,
    ExplicitRequirement,
    Peer,
    GeneratedProperty,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Passed,
    Failed,
    /// No usable result. Missing IDs are treated the same way.
    Unavailable,
    /// The verifier identified mutually inconsistent requirements.
    Conflict,
}

/// A fresh evaluation of one artifact. Keep untrusted details in evidence, out of feedback.
#[derive(Default)]
pub struct Report {
    pub observations: BTreeMap<String, Observation>,
    pub evidence: Value,
}

/// A trusted harness implementation. Use the session sandbox for any project execution.
/// Report checks independently so a missing advisory never invalidates a required result.
#[async_trait::async_trait]
pub trait Verifier: Send + Sync {
    async fn verify(&self, sandbox: &Sandbox) -> Report;
}

pub struct Contract {
    checks: BTreeMap<String, Source>,
    verifier: Box<dyn Verifier>,
}

impl Contract {
    /// IDs are short harness-owned labels, visible in feedback and in the transcript.
    pub fn new(
        checks: impl IntoIterator<Item = (String, Source)>,
        verifier: impl Verifier + 'static,
    ) -> Result<Self, &'static str> {
        let mut declared = BTreeMap::new();
        for (id, source) in checks {
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
            {
                return Err("invalid completion check ID");
            }
            if declared.insert(id, source).is_some() {
                return Err("duplicate completion check ID");
            }
        }
        if declared.is_empty() {
            return Err("completion contract needs at least one check");
        }
        Ok(Self {
            checks: declared,
            verifier: Box::new(verifier),
        })
    }

    pub(super) async fn complete(&self, sandbox: &Sandbox) -> ToolResult {
        let report = self.verifier.verify(sandbox).await;
        let mut failed = Vec::new();
        let mut warnings = Vec::new();
        let mut review = Vec::new();
        let mut checks = BTreeMap::new();
        for (id, source) in &self.checks {
            let observed = report
                .observations
                .get(id)
                .copied()
                .unwrap_or(Observation::Unavailable);
            checks.insert(id, json!({"source":source, "observation":observed}));
            match (source, observed) {
                (_, Observation::Passed) => {}
                (Source::Peer | Source::GeneratedProperty, _) => warnings.push(id.as_str()),
                (_, Observation::Failed) => failed.push(id.as_str()),
                (_, Observation::Unavailable | Observation::Conflict) => review.push(id.as_str()),
            }
        }
        let (decision, result) = if !review.is_empty() {
            (
                "review_required",
                ToolResult::error(format!(
                    "finish: operator review required for {}. If unresolved, finish as blocked.",
                    review.join(", ")
                )),
            )
        } else if !failed.is_empty() {
            (
                "refused",
                ToolResult::error(format!(
                    "finish: required checks failed: {}. Fix these and retry, or finish as blocked.",
                    failed.join(", ")
                )),
            )
        } else if !warnings.is_empty() {
            (
                "accepted",
                ToolResult::terminal_ok(format!(
                    "run finished: completed (advisory checks: {})",
                    warnings.join(", ")
                )),
            )
        } else {
            (
                "accepted",
                ToolResult::terminal_ok("run finished: completed"),
            )
        };
        result.with_data(json!({
            "decision":decision, "failed":failed, "warnings":warnings, "review":review,
            "checks":checks, "evidence":report.evidence
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ToolCall;
    use crate::tools::{ToolDeps, ToolRegistry};
    use std::sync::Arc;

    struct Fixed(Option<Observation>);

    #[async_trait::async_trait]
    impl Verifier for Fixed {
        async fn verify(&self, _: &Sandbox) -> Report {
            Report {
                observations: self.0.map(|o| ("test".to_owned(), o)).into_iter().collect(),
                evidence: json!("raw diagnostic"),
            }
        }
    }

    fn registry(source: Source, observation: Option<Observation>) -> ToolRegistry {
        let contract = Contract::new([("test".to_owned(), source)], Fixed(observation)).unwrap();
        let mut tools = ToolRegistry::with_deps(Arc::new(ToolDeps {
            completion: Some(Arc::new(contract)),
            ..Default::default()
        }));
        tools.register("finish").unwrap();
        tools
    }

    async fn finish(tools: &ToolRegistry, outcome: &str) -> ToolResult {
        tools.execute(&ToolCall {
            id:"f".into(),name:"finish".into(),signature:None,
            arguments:json!({"outcome":outcome,"summary":"done","checks":{"test":"passed"}}),
        }, &Sandbox::host(vec![])).await
    }

    #[test]
    fn invalid_declarations_are_rejected() {
        assert!(Contract::new([], Fixed(None)).is_err());
        assert!(Contract::new(
            [("a".into(), Source::Regression), ("a".into(), Source::Peer)],
            Fixed(None)
        )
        .is_err());
        assert!(Contract::new([("bad\nid".into(), Source::Regression)], Fixed(None)).is_err());
    }

    #[tokio::test]
    async fn required_checks_fail_closed_after_registry_rebuild() {
        for source in [Source::Regression, Source::ExplicitRequirement] {
            for (observation, decision) in [
                (None, "review_required"),
                (Some(Observation::Unavailable), "review_required"),
                (Some(Observation::Conflict), "review_required"),
                (Some(Observation::Failed), "refused"),
                (Some(Observation::Passed), "accepted"),
            ] {
                let mut tools = registry(source, observation);
                tools.set_deps(tools.deps().clone());
                let result = finish(&tools, "completed").await;
                assert_eq!(result.terminal, decision == "accepted");
                assert_eq!(result.is_error, !result.terminal);
                assert!(!result.content.contains("raw diagnostic"));
                assert_eq!(result.data.unwrap()["decision"], decision);
            }
        }
    }

    #[tokio::test]
    async fn advisory_signals_never_require_another_turn() {
        for source in [Source::Peer, Source::GeneratedProperty] {
            for observation in [None, Some(Observation::Conflict), Some(Observation::Failed)] {
                let result = finish(&registry(source, observation), "completed").await;
                assert!(result.terminal && !result.is_error);
                assert_eq!(result.data.unwrap()["warnings"], json!(["test"]));
            }
        }
    }

    #[tokio::test]
    async fn milestone_refusals_and_other_outcomes_skip_verification() {
        let tools = registry(Source::Regression, None);
        tools
            .deps()
            .plan
            .lock()
            .unwrap()
            .add("one", "Edit", "Tests pass", None)
            .unwrap();
        for outcome in ["completed", "blocked", "abandoned", "invalid"] {
            let result = finish(&tools, outcome).await;
            assert_eq!(result.terminal, matches!(outcome, "blocked" | "abandoned"));
            assert!(result.data.is_none());
            if outcome == "completed" {
                assert!(result.content.contains("milestone"));
            }
        }
    }
}
