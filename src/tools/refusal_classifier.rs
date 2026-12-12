//! The `refusal_classifier_init` tool — initialize, verify, or retrain the operator's local
//! calibrated refusal-risk classifier bundle and scrubbed SQLite telemetry store.
//!
//! Mirrors `bee telemetry init` so an agent in `bee repl` (or an explicit session tool list) can
//! guide a user through bootstrapping or refreshing their local Candle classifier without leaving
//! the session.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::telemetry::{run_init, InitOptions};
use crate::tools::{Tool, ToolResult};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    /// `"status"` (verify DB + bundle without training), `"init"` (train if bundle is missing),
    /// or `"retrain"` (force fresh local ingest + calibration + Candle bundle export).
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default = "default_true")]
    bootstrap: bool,
    #[serde(default = "default_true")]
    ingest: bool,
    #[serde(default)]
    model_dir: Option<PathBuf>,
    #[serde(default)]
    pipeline_dir: Option<PathBuf>,
    #[serde(default)]
    db_path: Option<PathBuf>,
}

fn default_mode() -> String {
    "init".to_string()
}

fn default_true() -> bool {
    true
}

/// Model-facing tool backed by [`crate::telemetry::run_init`].
pub struct RefusalClassifierInitTool;

#[async_trait::async_trait]
impl Tool for RefusalClassifierInitTool {
    fn name(&self) -> &'static str {
        "refusal_classifier_init"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "refusal_classifier_init".to_string(),
            description: "Initialize, check status of, or retrain the local CPU refusal-risk \
                classifier bundle (`$XDG_STATE_HOME/bee/models/refusal-classifier/current`) and \
                scrubbed SQLite refusal telemetry DB (`$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`). \
                Mirrors `bee telemetry init`. All secret-bearing turns are dropped fail-closed and \
                PII/target hosts are redacted locally."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["status", "init", "retrain"],
                        "default": "init",
                        "description": "`status` initializes the DB and verifies an existing bundle without training; `init` trains only if no valid bundle exists; `retrain` forces a fresh ingest + calibration + export."
                    },
                    "bootstrap": {
                        "type": "boolean",
                        "default": true,
                        "description": "Include Day-1 public bootstrap data (XSTest + OR-Bench) if not already cached."
                    },
                    "ingest": {
                        "type": "boolean",
                        "default": true,
                        "description": "Ingest and scrub local session logs and bee refusal telemetry before training."
                    },
                    "model_dir": {
                        "type": "string",
                        "description": "Optional override directory for the exported Candle classifier bundle."
                    },
                    "pipeline_dir": {
                        "type": "string",
                        "description": "Optional override path to `ml/refusal-classifier`."
                    },
                    "db_path": {
                        "type": "string",
                        "description": "Optional override path to `refusals.sqlite`."
                    }
                }
            }),
        }
    }

    async fn call(&self, args: Value, _sandbox: &Sandbox) -> ToolResult {
        let parsed: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("refusal_classifier_init", e),
        };

        let (train, force) = match parsed.mode.as_str() {
            "status" => (false, false),
            "init" => (true, false),
            "retrain" => (true, true),
            other => {
                return ToolResult::invalid_args(
                    "refusal_classifier_init",
                    format!("unknown mode '{other}'; expected 'status', 'init', or 'retrain'"),
                );
            }
        };

        let opts = InitOptions {
            pipeline_dir: parsed.pipeline_dir,
            model_dir: parsed.model_dir,
            db_path: parsed.db_path,
            bootstrap: parsed.bootstrap,
            ingest: parsed.ingest,
            train,
            force,
        };

        match tokio::task::spawn_blocking(move || run_init(&opts)).await {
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
    async fn status_mode_initializes_db_and_returns_structured_json() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("refusals.sqlite");
        let model = dir.path().join("model");
        let tool = RefusalClassifierInitTool;
        let sb = Sandbox::host(Vec::new());
        let res = tool
            .call(
                json!({
                    "mode": "status",
                    "db_path": db.to_string_lossy(),
                    "model_dir": model.to_string_lossy(),
                }),
                &sb,
            )
            .await;
        assert!(!res.is_error, "unexpected error: {}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["status"], "needs_training");
        assert!(db.is_file());
    }
}
