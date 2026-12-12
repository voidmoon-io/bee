//! `status` tool — lets the agent report a semantic status state and short label (MOON-331).
//!
//! Display-only: never grants capability, never alters policy or findings, and is always tagged
//! [`crate::status::StatusSource::Agent`] (an unverified claim).

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::status::{StatusState, StatusUpdate, MAX_STATUS_LABEL_CHARS};
use crate::tools::{Tool, ToolResult};

pub struct StatusTool;

#[async_trait]
impl Tool for StatusTool {
    fn name(&self) -> &'static str {
        "status"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "status".into(),
            description: "Report a semantic status state and short label for the user's status \
                          indicator. Use sparingly: most tool calls need no status update. \
                          Reserve `milestone` for major completions (e.g. build/tests passing, \
                          task completed). Agent states are display-only claims."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["milestone", "success", "warning", "error", "working", "info"],
                        "description": "Semantic state: milestone (major completion), success, warning, error, working, or info."
                    },
                    "label": {
                        "type": "string",
                        "description": format!("Short status label (capped at {MAX_STATUS_LABEL_CHARS} chars).")
                    }
                },
                "required": ["state", "label"]
            }),
        }
    }

    async fn call(&self, args: Value, _sandbox: &Sandbox) -> ToolResult {
        let Some(raw_state) = args.get("state").and_then(Value::as_str) else {
            return ToolResult::error("missing required string parameter `state`");
        };
        let Some(state) = StatusState::parse(raw_state) else {
            return ToolResult::error(format!(
                "invalid status state '{raw_state}': expected one of milestone, success, warning, error, working, info"
            ));
        };
        let Some(raw_label) = args.get("label").and_then(Value::as_str) else {
            return ToolResult::error("missing required string parameter `label`");
        };
        let update = StatusUpdate::agent(state, raw_label);
        if update.label.is_empty() {
            return ToolResult::error("parameter `label` must not be empty");
        }
        let mut res = ToolResult::ok(format!(
            "status reported (agent claim): [{}] {}",
            update.state.as_str(),
            update.label
        ));
        res.status_update = Some(update);
        res
    }
}
