//! The `refusal_classifier_init` tool — read-only status inspection of the operator's local
//! calibrated refusal-risk classifier bundle and scrubbed SQLite telemetry store.
//!
//! Security boundary: running the Python/`uv` training pipeline (`bee telemetry init` /
//! `bee telemetry init --retrain`) executes host subprocesses outside the session sandbox and
//! reads/writes operator state under `$XDG_STATE_HOME/bee/`. Consequently, this model-facing tool
//! is **strictly read-only** (`mode = "status"`), refuses `init`/`retrain` with an actionable
//! instruction for the operator to run `bee telemetry init` from their shell, and never accepts
//! model-supplied filesystem path overrides (`pipeline_dir`, `model_dir`, `db_path`).

use serde::Deserialize;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::telemetry::check_status;
use crate::tools::{Tool, ToolResult};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    /// Only `"status"` is permitted from a model session. `"init"` and `"retrain"` are refused
    /// with an operator CLI instruction (`bee telemetry init`).
    #[serde(default = "default_mode")]
    mode: String,
}

fn default_mode() -> String {
    "status".to_string()
}

/// Model-facing read-only status tool backed by [`crate::telemetry::check_status`].
pub struct RefusalClassifierInitTool;

#[async_trait::async_trait]
impl Tool for RefusalClassifierInitTool {
    fn name(&self) -> &'static str {
        "refusal_classifier_init"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "refusal_classifier_init".to_string(),
            description: "Inspect (read-only) whether the operator's local CPU refusal-risk \
                classifier bundle (`$XDG_STATE_HOME/bee/models/refusal-classifier/current`) and \
                scrubbed SQLite refusal telemetry DB (`$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`) \
                are initialized and ready. Training and retraining run host Python/uv outside the \
                session sandbox and are operator-only via `bee telemetry init`."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["status"],
                        "default": "status",
                        "description": "`status` verifies whether the default local telemetry DB and Candle classifier bundle exist and load cleanly without modifying host files or spawning subprocesses."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, args: Value, _sandbox: &Sandbox) -> ToolResult {
        let parsed: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("refusal_classifier_init", e),
        };

        match parsed.mode.as_str() {
            "status" => {}
            "init" | "retrain" => {
                let cli_cmd = if parsed.mode == "retrain" {
                    "bee telemetry init --retrain"
                } else {
                    "bee telemetry init"
                };
                return ToolResult::error(format!(
                    "refusal_classifier_init: mode '{}' is operator-only because training runs host \
                     Python/uv outside the session sandbox; ask the operator to run `{cli_cmd}` \
                     from their shell",
                    parsed.mode
                ));
            }
            other => {
                return ToolResult::invalid_args(
                    "refusal_classifier_init",
                    format!("unknown mode '{other}'; expected 'status'"),
                );
            }
        }

        match tokio::task::spawn_blocking(|| check_status(None, None)).await {
            Ok(Ok(outcome)) => {
                let body = serde_json::to_string_pretty(&outcome)
                    .unwrap_or_else(|_| format!("status: {}", outcome.status));
                ToolResult::ok(body)
            }
            Ok(Err(err)) => ToolResult::error(format!("refusal_classifier_init: {err}")),
            Err(join_err) => {
                ToolResult::error(format!("refusal_classifier_init worker failed: {join_err}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_init_and_retrain_modes_without_spawning_host_commands() {
        let tool = RefusalClassifierInitTool;
        let sb = Sandbox::host(Vec::new());
        for mode in ["init", "retrain"] {
            let res = tool.call(json!({ "mode": mode }), &sb).await;
            assert!(res.is_error, "mode={mode} must be refused");
            assert!(
                res.content.contains("operator-only") && res.content.contains("bee telemetry init"),
                "expected actionable operator refusal for mode={mode}, got: {}",
                res.content
            );
        }
    }

    #[tokio::test]
    async fn rejects_model_supplied_host_path_overrides() {
        let tool = RefusalClassifierInitTool;
        let sb = Sandbox::host(Vec::new());
        for payload in [
            json!({ "mode": "status", "pipeline_dir": "/tmp/evil" }),
            json!({ "mode": "status", "model_dir": "/tmp/evil-model" }),
            json!({ "mode": "status", "db_path": "/tmp/evil.sqlite" }),
            json!({ "mode": "status", "bootstrap": true }),
            json!({ "mode": "status", "ingest": true }),
        ] {
            let res = tool.call(payload.clone(), &sb).await;
            assert!(
                res.is_error,
                "path/flag override {payload} must be rejected, got: {}",
                res.content
            );
        }
    }

    #[test]
    fn check_status_is_strictly_readonly_and_does_not_create_db_or_model_dir() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("nested/telemetry/refusals.sqlite");
        let model = dir.path().join("nested/model");
        let outcome = check_status(Some(&db), Some(&model)).unwrap();
        assert_eq!(outcome.status, "needs_training");
        assert!(!outcome.scorer_loaded);
        assert!(!outcome.retrained);
        assert!(outcome.pipeline_dir.is_none());
        assert!(!db.exists(), "status check must not create telemetry DB");
        assert!(
            !db.parent().unwrap().exists(),
            "status check must not create parent directories"
        );
        assert!(!model.exists(), "status check must not create model dir");
    }
}
