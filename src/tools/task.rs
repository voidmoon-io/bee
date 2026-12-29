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
use crate::skills::{AgentIsolation, SkillRegistry};
use crate::tools::{DelegationRequest, TestCapRequest, Tool, ToolResult};

/// Session-level context surfaced up front in the `task` tool's schema so the model can size
/// subagent prompts and know enforcement posture before delegating.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskToolHints {
    /// Whether subagent scopes are kernel-enforced (`Some(true)`), host/unenforced
    /// (`Some(false)`), or unknown (`None`).
    pub kernel_enforced: Option<bool>,
    /// Shared wall-clock deadline in seconds for one delegation call or parallel batch, if known.
    pub timeout_secs: Option<u64>,
    /// Whether `hunt_checkpoint` is enabled in this session (gates `gap_id` and `max_tests`).
    pub hunt_checkpoint_enabled: bool,
}

/// The model-facing `task` tool, over the session's discovered agent definitions.
pub struct TaskTool {
    agents: Arc<SkillRegistry>,
    hints: TaskToolHints,
}

impl TaskTool {
    /// Register it only when `agents` holds at least one agent definition.
    pub fn new(agents: Arc<SkillRegistry>) -> Self {
        TaskTool {
            agents,
            hints: TaskToolHints::default(),
        }
    }

    /// Construct with session-level budget, enforcement, and capability hints.
    pub fn with_hints(agents: Arc<SkillRegistry>, hints: TaskToolHints) -> Self {
        TaskTool { agents, hints }
    }

    fn names(&self) -> Vec<String> {
        self.agents.agents().map(|a| a.name.clone()).collect()
    }
}

fn description(agents: &SkillRegistry, hints: &TaskToolHints) -> String {
    let mut d = String::from(
        "Delegate a self-contained piece of work to a subagent. The subagent runs with its own, \
         narrower capabilities and returns a written report. It does not see this conversation: \
         put everything it needs in the prompt.\n",
    );
    match hints.timeout_secs {
        Some(secs) => d.push_str(&format!(
            "\nBudget: parallel task calls in one turn share a single {secs}s deadline; size \
             prompts to fit each agent's turn limit and consider testing one subagent before \
             fanning out broadly.\n"
        )),
        None => d.push_str(
            "\nBudget: parallel task calls in one turn share the session deadline; size prompts \
             to fit each agent's turn limit and consider testing one subagent before fanning out \
             broadly.\n",
        ),
    }
    match hints.kernel_enforced {
        Some(true) => d.push_str(
            "Enforcement: subagents run inside kernel-enforced scopes narrowed to their declared \
             capabilities.\n",
        ),
        Some(false) => d.push_str(
            "Enforcement: WARNING — this session has NO kernel scope (host mode). Subagent \
             capability limits are validated against policy but NOT enforced by the kernel.\n",
        ),
        None => {}
    }
    d.push_str("\nAvailable agents:\n");
    for a in agents.agents() {
        // The description is the only thing the model chooses by: verbatim, never truncated.
        d.push_str("- ");
        d.push_str(&a.name);
        let mut meta = vec![format!("max {} turns", a.turn_limit)];
        if let Some(bytes) = a.max_task_bytes {
            meta.push(format!("max {bytes}B prompt"));
        }
        if let Some(usd) = a.max_spend_usd {
            meta.push(format!("max ${usd:.2}"));
        }
        if a.isolation == AgentIsolation::Worktree {
            meta.push("worktree".to_string());
        }
        d.push_str(" (");
        d.push_str(&meta.join(", "));
        d.push_str("): ");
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
    #[cfg(feature = "durable-sessions")]
    fn supports_journal(&self) -> bool {
        true
    }
    #[cfg(feature = "durable-sessions")]
    fn durable_contract(&self) -> super::ToolContract {
        super::ToolContract {
            version: 2,
            recovery: crate::session::durable::RecoveryPolicy::Reconcile,
        }
    }
    fn name(&self) -> &'static str {
        "task"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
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
        let mut props = serde_json::Map::new();
        props.insert("agent".to_string(), agent);
        props.insert(
            "prompt".to_string(),
            json!({
                "type": "string",
                "description": "The task, self-contained. The subagent does not see this conversation."
            }),
        );
        if self.hints.hunt_checkpoint_enabled {
            props.insert(
                "gap_id".to_string(),
                json!({
                    "type": "string",
                    "description": "For a pivot: the gap's hunt_checkpoint receipt id. With max_tests, bee refuses the subagent's hunt_checkpoint once it has saved max_tests checkpoints with this parent_id."
                }),
            );
            props.insert(
                "max_tests".to_string(),
                json!({
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_TESTS_LIMIT,
                    "description": "How many ideas the subagent may test against gap_id. Requires gap_id."
                }),
            );
        }
        ToolSchema {
            name: "task".to_string(),
            description: description(&self.agents, &self.hints),
            parameters: json!({
                "type": "object",
                "properties": props,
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

    #[test]
    fn schema_surfaces_budget_enforcement_and_gates_hunt_cap_params() {
        let dir = tempfile::tempdir().unwrap();
        let agent_dir = dir.path().join("explore");
        std::fs::create_dir_all(&agent_dir).unwrap();
        std::fs::write(
            agent_dir.join("SKILL.md"),
            "---\nname: explore\ndescription: Read-only codebase explorer.\nkind: agent\ntools: [read_file]\nturn-limit: 12\n---\nExplore safely.\n",
        )
        .unwrap();
        let agents = Arc::new(SkillRegistry::discover(&[dir.path().to_path_buf()]));

        // Without hunt_checkpoint: gap_id/max_tests omitted; host mode warning + budget shown.
        let tool = TaskTool::with_hints(
            agents.clone(),
            TaskToolHints {
                kernel_enforced: Some(false),
                timeout_secs: Some(90),
                hunt_checkpoint_enabled: false,
            },
        );
        let schema = tool.schema();
        assert!(
            schema.description.contains("max 12 turns"),
            "{}",
            schema.description
        );
        assert!(
            schema.description.contains("90s deadline"),
            "{}",
            schema.description
        );
        assert!(
            schema.description.contains("NO kernel scope"),
            "{}",
            schema.description
        );
        let props = schema.parameters["properties"].as_object().unwrap();
        assert!(!props.contains_key("gap_id"));
        assert!(!props.contains_key("max_tests"));

        // With hunt_checkpoint + kernel enforcement: gap_id/max_tests included; enforced shown.
        let tool_enforced = TaskTool::with_hints(
            agents,
            TaskToolHints {
                kernel_enforced: Some(true),
                timeout_secs: None,
                hunt_checkpoint_enabled: true,
            },
        );
        let schema2 = tool_enforced.schema();
        assert!(
            schema2.description.contains("kernel-enforced scopes"),
            "{}",
            schema2.description
        );
        let props2 = schema2.parameters["properties"].as_object().unwrap();
        assert!(props2.contains_key("gap_id"));
        assert!(props2.contains_key("max_tests"));
    }
}
