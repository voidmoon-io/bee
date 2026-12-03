//! The `bash` tool: run a shell command (`sh -c <command>`) inside the scope.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::exec::run_child_streaming;
use crate::tools::job::JobTable;
use crate::tools::{Tool, ToolOutputSink, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

#[derive(Deserialize)]
struct Args {
    command: String,
    #[serde(default)]
    background: bool,
}

/// `{ "command": string, "background"?: bool }` → `sh -c <command>` in the sandbox. In the
/// background it runs as a job of the session's [`JobTable`] (harness-factory 02).
#[derive(Default)]
pub struct Bash {
    jobs: Arc<JobTable>,
}

impl Bash {
    /// `bash` whose background jobs go in `jobs` — the table the session's job tools read.
    pub fn new(jobs: Arc<JobTable>) -> Self {
        Bash { jobs }
    }
}

#[async_trait::async_trait]
impl Tool for Bash {
    fn name(&self) -> &'static str {
        "bash"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "bash".to_string(),
            description: "Run a shell command via `sh -c` inside the sandbox. Returns stdout, any \
                          stderr, and the exit code. A non-zero exit (including a kernel permission \
                          denial) is reported as an error. With `background: true` the command \
                          starts as a background job and the call returns its id at once; follow \
                          it with job_wait (block until it ends), job_read (only new output) and \
                          job_kill. Use it for long scans, builds and fuzz runs instead of \
                          retrying with longer timeouts."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "The shell command to execute." },
                    "background": {
                        "type": "boolean",
                        "description": "Start as a background job and return its id at once."
                    }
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
        let args: Args = match serde_json::from_value(arguments.clone()) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("bash", e),
        };
        if args.background {
            let argv = ["-c".to_string(), args.command];
            return match self.jobs.start(arguments, sandbox, "sh", &argv) {
                Ok(id) => ToolResult::ok(format!(
                    "Started background job {id}. job_wait {{\"id\": \"{id}\", \"timeout_secs\": N}} \
                     blocks until it ends; job_read returns only output new since the last read; \
                     job_kill stops it. It is killed when the session ends."
                )),
                Err(e) => ToolResult::error(format!("bash: {e}")),
            };
        }
        run_child_streaming(
            sandbox,
            "sh",
            &["-c".to_string(), args.command],
            None,
            DEFAULT_OUTPUT_CAP,
            sink,
        )
        .await
    }
}
