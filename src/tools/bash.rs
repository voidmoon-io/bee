//! The `bash` tool: run a shell command (`sh -c <command>`) inside the scope.

use serde::Deserialize;
use serde_json::json;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::exec::run_shell_streaming;
use crate::tools::{Tool, ToolOutputSink, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

#[derive(Deserialize)]
struct Args {
    command: String,
}

/// `{ "command": string }` → `sh -c <command>` in the sandbox.
pub struct Bash;

#[async_trait::async_trait]
impl Tool for Bash {
    fn name(&self) -> &'static str {
        "bash"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "bash".to_string(),
            description: "Run a shell command via `sh -c` inside the sandbox. Returns stdout, then \
                          any stderr after a `[stderr]` line. A non-zero exit (including a kernel \
                          permission denial) is reported as an error whose last line is \
                          `[exit code: N]` or `[killed by signal N]`. Long output keeps its \
                          beginning and its end, with a marker where the middle was cut."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "The shell command to execute." }
                },
                "required": ["command"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        self.call_streaming(arguments, sandbox, None).await
    }

    async fn call_streaming(
        &self,
        arguments: serde_json::Value,
        sandbox: &Sandbox,
        sink: Option<&ToolOutputSink<'_>>,
    ) -> ToolResult {
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("bash", e),
        };
        run_shell_streaming(
            sandbox,
            "sh",
            &["-c".to_string(), args.command],
            DEFAULT_OUTPUT_CAP,
            sink,
        )
        .await
    }
}
