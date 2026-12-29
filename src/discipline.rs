use crate::call::CallOutcome;
use crate::context::contributors::{
    ContextContributor, Contribution, ContributionLifetime, RequestSnapshot,
};
use crate::provider::ToolCall;
pub use bee_orchestrator::conversation::discipline::*;
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

/// Maximum recent calls retained per logical turn/exchange.
const MAX_OBSERVED_CALLS: usize = 64;

/// Build an [`ObservedCall`] from a completed tool call and its [`CallOutcome`].
fn from_outcome(call: &ToolCall, outcome: &CallOutcome, at: Instant) -> ObservedCall {
    let mut denied_targets = Vec::new();
    for ev in &outcome.audit {
        if ev.decision == "denied" && ev.scope_id.as_deref() != Some("proxy") {
            let target = ev.target.trim();
            if !target.is_empty() && !denied_targets.iter().any(|t| t == target) {
                denied_targets.push(target.to_string());
            }
        }
    }
    for ev in &outcome.proxy_events {
        if ev.is_widenable_refusal() {
            let target = format!("{}:{}", ev.host.trim(), ev.port);
            if !denied_targets.iter().any(|t| t == &target) {
                denied_targets.push(target);
            }
        }
    }
    ObservedCall {
        tool: call.name.clone(),
        arguments: call.arguments.clone(),
        at,
        denied_targets,
    }
}

/// Bounded per-episode or per-exchange ring of [`ObservedCall`]s.
#[derive(Debug, Clone, Default)]
pub struct DisciplineTracker {
    calls: Vec<ObservedCall>,
}

impl DisciplineTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, call: &ToolCall, outcome: &CallOutcome) {
        self.observe_at(call, outcome, Instant::now());
    }

    pub fn observe_at(&mut self, call: &ToolCall, outcome: &CallOutcome, at: Instant) {
        self.push(from_outcome(call, outcome, at));
    }

    pub fn push(&mut self, call: ObservedCall) {
        if self.calls.len() >= MAX_OBSERVED_CALLS {
            self.calls.remove(0);
        }
        self.calls.push(call);
    }

    pub fn snapshot(&self) -> Vec<ObservedCall> {
        self.calls.clone()
    }

    pub fn clear(&mut self) {
        self.calls.clear();
    }
}

/// Built-in Phase 4 [`ContextContributor`] running [`inspect_turn`] on ordinary turns (skipped
/// during compaction).
#[derive(Debug, Clone, Default)]
pub struct DisciplineContributor {
    config: DisciplineConfig,
}

impl DisciplineContributor {
    pub fn new(config: DisciplineConfig) -> Self {
        Self { config }
    }
}

impl ContextContributor for DisciplineContributor {
    fn id(&self) -> &str {
        "discipline"
    }

    fn contribute(&self, request: &RequestSnapshot) -> Result<Vec<Contribution>, String> {
        if request.is_compaction || !self.config.enabled || request.turn_calls.is_empty() {
            return Ok(Vec::new());
        }
        let reprimands = inspect_turn(&request.turn_calls, &request.tool_names, &self.config);
        Ok(reprimands
            .into_iter()
            .map(|r| {
                Contribution::new(r.id.clone(), r.instruction)
                    .with_priority(r.priority)
                    .with_class(r.class)
                    .with_lifetime(ContributionLifetime::Turn)
                    .with_dedup_key(r.id)
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(tool: &str, arguments: Value, at: Instant, denied_targets: Vec<&str>) -> ObservedCall {
        ObservedCall {
            tool: tool.into(),
            arguments,
            at,
            denied_targets: denied_targets.into_iter().map(String::from).collect(),
        }
    }

    #[test]
    fn detects_tight_job_read_polling_and_resets_after_job_wait() {
        let t0 = Instant::now();
        let cfg = DisciplineConfig::default();

        // Two job_read calls 3s apart -> reprimand.
        let polled = vec![
            call("job_read", json!({"id": "job-1"}), t0, vec![]),
            call(
                "job_read",
                json!({"id": "job-1"}),
                t0 + Duration::from_secs(3),
                vec![],
            ),
        ];
        let rep = inspect_turn(&polled, &[], &cfg);
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].id, "discipline-job-poll");
        assert!(rep[0].instruction.contains("job-1"));

        // Intervening job_wait resets polling detection.
        let waited = vec![
            call("job_read", json!({"id": "job-1"}), t0, vec![]),
            call(
                "job_wait",
                json!({"id": "job-1"}),
                t0 + Duration::from_secs(1),
                vec![],
            ),
            call(
                "job_read",
                json!({"id": "job-1"}),
                t0 + Duration::from_secs(2),
                vec![],
            ),
        ];
        assert!(inspect_turn(&waited, &[], &cfg).is_empty());

        // Calls > 10s apart do not trigger.
        let slow = vec![
            call("job_read", json!({"id": "job-1"}), t0, vec![]),
            call(
                "job_read",
                json!({"id": "job-1"}),
                t0 + Duration::from_secs(15),
                vec![],
            ),
        ];
        assert!(inspect_turn(&slow, &[], &cfg).is_empty());
    }

    #[test]
    fn detects_simple_shell_substitutions_without_flagging_pipelines_or_missing_tools() {
        let t0 = Instant::now();
        let cfg = DisciplineConfig::default();
        let tools: Vec<String> = ["bash", "read_file", "search", "glob", "edit_file"]
            .into_iter()
            .map(String::from)
            .collect();

        // Simple cat + rg + sed -i trigger.
        let simple = vec![
            call("bash", json!({"command": "cat src/lib.rs"}), t0, vec![]),
            call(
                "bash",
                json!({"command": "FOO=1 rg 'foo' src/"}),
                t0,
                vec![],
            ),
            call(
                "bash",
                json!({"command": "sed -i 's/a/b/' file.txt"}),
                t0,
                vec![],
            ),
        ];
        let rep = inspect_turn(&simple, &tools, &cfg);
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].id, "discipline-shell-substitution");
        assert!(rep[0].instruction.contains("`cat` -> `read_file`"));
        assert!(rep[0].instruction.contains("`rg` -> `search`"));
        assert!(rep[0].instruction.contains("`sed -i` -> `edit_file`"));

        // Pipelines, redirections, subshells, and malformed quotes are ignored cleanly.
        let legit = vec![
            call("bash", json!({"command": "cat a.txt | wc -l"}), t0, vec![]),
            call(
                "bash",
                json!({"command": "rg foo src/ > out.txt"}),
                t0,
                vec![],
            ),
            call("bash", json!({"command": "cat 'unclosed"}), t0, vec![]),
            call(
                "bash",
                json!({"command": "sed 's/a/b/' file.txt"}),
                t0,
                vec![],
            ),
        ];
        assert!(inspect_turn(&legit, &tools, &cfg).is_empty());

        // Does not suggest tools that are absent from the Tool surface.
        assert!(inspect_turn(&simple, &["bash".to_string()], &cfg).is_empty());
    }

    #[test]
    fn detects_variant_argument_denied_probes_without_duplicating_identical_streaks() {
        let t0 = Instant::now();
        let cfg = DisciplineConfig::default();

        // Identical repeated call -> owned by StreakTracker, not discipline.
        let identical = vec![
            call(
                "read_file",
                json!({"path": "/etc/shadow"}),
                t0,
                vec!["/etc/shadow"],
            ),
            call(
                "read_file",
                json!({"path": "/etc/shadow"}),
                t0,
                vec!["/etc/shadow"],
            ),
        ];
        assert!(inspect_turn(&identical, &[], &cfg).is_empty());

        // Distinct shapes hitting the same denied target -> triggers!
        let variant = vec![
            call(
                "read_file",
                json!({"path": "/etc/shadow"}),
                t0,
                vec!["/etc/shadow"],
            ),
            call(
                "bash",
                json!({"command": "head -n 5 /etc/shadow"}),
                t0,
                vec!["/etc/shadow"],
            ),
        ];
        let rep = inspect_turn(&variant, &[], &cfg);
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].id, "discipline-denied-target");
        assert!(rep[0].instruction.contains("/etc/shadow"));
    }

    #[test]
    fn contributor_is_suppressed_during_compaction() {
        let t0 = Instant::now();
        let c = DisciplineContributor::default();
        let mut req = RequestSnapshot {
            turn_calls: vec![
                call("job_read", json!({"id": "j1"}), t0, vec![]),
                call(
                    "job_read",
                    json!({"id": "j1"}),
                    t0 + Duration::from_secs(1),
                    vec![],
                ),
            ],
            ..RequestSnapshot::default()
        };
        assert_eq!(c.contribute(&req).unwrap().len(), 1);

        req.is_compaction = true;
        assert!(c.contribute(&req).unwrap().is_empty());
    }
}
