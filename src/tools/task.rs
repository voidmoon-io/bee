//! The `task` tool (018-subagent-scopes, contracts/task-tool.md) — delegate a piece of work to an
//! operator-authored agent.
//!
//! The tool does not run anything. It checks the request names a known agent and carries a task,
//! and returns a [`DelegationRequest`] on its result; the call lifecycle (`crate::call`) runs the
//! subagent in its own scope and replaces the result with the subagent's report. Like `render`, the
//! model never sees the request — only what replaces it.
//!
//! The schema offers agent names and descriptions and nothing else: **there is no capability, tool or
//! policy parameter** (FR-003). The model chooses what to delegate and to whom; the operator chose
//! what each agent may do, by writing its definition. The one other parameter only narrows: a
//! pivot-test cap (`gap_id` + `max_tests`, hf-12) that the child's `hunt_checkpoint` enforces.

/// The largest pivot-test cap a `task` call may set.
pub const MAX_TESTS_LIMIT: u32 = 20;

use std::sync::Arc;

use serde_json::json;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::skills::SkillRegistry;
use crate::tools::{DelegationRequest, TestCapRequest, Tool, ToolResult};

/// The model-facing `task` tool, over the session's discovered agent definitions.
pub struct TaskTool {
    agents: Arc<SkillRegistry>,
}

impl TaskTool {
    /// Register it only when `agents` holds at least one agent definition.
    pub fn new(agents: Arc<SkillRegistry>) -> Self {
        TaskTool { agents }
    }

    fn names(&self) -> Vec<String> {
        self.agents.agents().map(|a| a.name.clone()).collect()
    }
}

fn description(agents: &SkillRegistry) -> String {
    let mut d = String::from(
        "Delegate a self-contained piece of work to a subagent. The subagent runs with its own, \
         narrower capabilities and returns a written report. It does not see this conversation: \
         put everything it needs in the prompt.\n\nAvailable agents:\n",
    );
    for a in agents.agents() {
        // The description is the only thing the model chooses by: verbatim, never truncated.
        d.push_str("- ");
        d.push_str(&a.name);
        d.push_str(": ");
        d.push_str(&a.description);
        d.push('\n');
    }
    d
}

/// The pivot-test cap the call asks for: `gap_id` and `max_tests` together, or neither.
fn test_cap(arguments: &serde_json::Value) -> Result<Option<TestCapRequest>, String> {
    let gap = arguments.get("gap_id").filter(|v| !v.is_null());
    let max = arguments.get("max_tests").filter(|v| !v.is_null());
    match (gap, max) {
        (None, None) => Ok(None),
        (Some(g), Some(m)) => {
            let gap_id = g
                .as_str()
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .ok_or("'gap_id' must be a nonempty string")?;
            let max_tests = m
                .as_u64()
                .filter(|n| (1..=u64::from(MAX_TESTS_LIMIT)).contains(n))
                .ok_or(format!(
                    "'max_tests' must be an integer from 1 to {MAX_TESTS_LIMIT}"
                ))?;
            Ok(Some(TestCapRequest {
                gap_id: gap_id.to_string(),
                max_tests: max_tests as u32,
            }))
        }
        (Some(_), None) => Err("'gap_id' needs 'max_tests'".into()),
        (None, Some(_)) => Err("'max_tests' needs 'gap_id'".into()),
    }
}

#[async_trait::async_trait]
impl Tool for TaskTool {
    fn name(&self) -> &'static str {
        "task"
    }

    fn schema(&self) -> ToolSchema {
        let mut agent = json!({
            "type": "string",
            "description": "Which agent to delegate to."
        });
        let names = self.names();
        if !names.is_empty() {
            agent["enum"] = json!(names);
        }
        ToolSchema {
            name: "task".to_string(),
            description: description(&self.agents),
            parameters: json!({
                "type": "object",
                "properties": {
                    "agent": agent,
                    "prompt": {
                        "type": "string",
                        "description": "The task, self-contained. The subagent does not see this conversation."
                    },
                    "gap_id": {
                        "type": "string",
                        "description": "For a pivot: the gap's hunt_checkpoint receipt id. With max_tests, bee refuses the subagent's hunt_checkpoint once it has saved max_tests checkpoints with this parent_id."
                    },
                    "max_tests": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TESTS_LIMIT,
                        "description": "How many ideas the subagent may test against gap_id. Requires gap_id."
                    }
                },
                "required": ["agent", "prompt"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let Some(agent) = arguments.get("agent").and_then(|v| v.as_str()) else {
            return ToolResult::invalid_args("task", "missing string field 'agent'");
        };
        let Some(prompt) = arguments.get("prompt").and_then(|v| v.as_str()) else {
            return ToolResult::invalid_args("task", "missing string field 'prompt'");
        };
        if prompt.trim().is_empty() {
            return ToolResult::invalid_args("task", "'prompt' is empty");
        }
        let test_cap = match test_cap(&arguments) {
            Ok(c) => c,
            Err(why) => return ToolResult::invalid_args("task", &why),
        };
        // The enum makes this rare, not impossible: a model can emit anything (FR-004).
        if self.agents.agent(agent).is_none() {
            return ToolResult::error(format!(
                "task: unknown agent '{agent}'. Available agents: {}",
                self.names().join(", ")
            ));
        }
        ToolResult {
            delegate: Some(Box::new(DelegationRequest {
                agent: agent.to_string(),
                prompt: prompt.to_string(),
                test_cap,
            })),
            ..ToolResult::ok(String::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_cap_needs_both_halves_and_a_bounded_count() {
        assert_eq!(test_cap(&json!({})), Ok(None));
        assert_eq!(
            test_cap(&json!({"gap_id": "rcpt-1", "max_tests": 3})),
            Ok(Some(TestCapRequest {
                gap_id: "rcpt-1".into(),
                max_tests: 3
            }))
        );
        for bad in [
            json!({"gap_id": "rcpt-1"}),
            json!({"max_tests": 3}),
            json!({"gap_id": " ", "max_tests": 3}),
            json!({"gap_id": "rcpt-1", "max_tests": 0}),
            json!({"gap_id": "rcpt-1", "max_tests": MAX_TESTS_LIMIT + 1}),
            json!({"gap_id": "rcpt-1", "max_tests": "3"}),
        ] {
            assert!(test_cap(&bad).is_err(), "{bad}");
        }
    }
}
