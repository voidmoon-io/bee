//! The `bash` tool: run a shell command (`sh -c <command>`) inside the scope.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::exec::run_shell_streaming_with_timeout_and_cwd;
use crate::tools::job::JobTable;
use crate::tools::{Tool, ToolOutputSink, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

/// How long a command may run when the call does not say.
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
/// The most a call may ask for. Builds and test suites fit; a runaway does not hold the session.
pub const MAX_TIMEOUT_SECS: u64 = 1800;
/// How much longer than the command's own limit the call's outer limit runs, so the command's
/// timeout — which keeps the output — always fires before the outer one, which discards it.
pub const OUTER_SLACK_SECS: u64 = 15;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    command: String,
    #[serde(default)]
    background: bool,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    cwd: Option<String>,
}

/// Resolve an optional `cwd` argument safely relative to `sandbox.cwd()` (or the process cwd when
/// the sandbox has none). Rejects empty strings and NUL bytes.
fn resolve_cwd(raw: Option<&str>, sandbox: &Sandbox) -> Result<Option<PathBuf>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Err("`cwd` must not be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("`cwd` must not contain NUL bytes".to_string());
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Ok(Some(path.to_path_buf()));
    }
    if let Some(base) = sandbox.cwd() {
        Ok(Some(base.join(path)))
    } else {
        Ok(Some(
            std::env::current_dir()
                .map(|base| base.join(path))
                .unwrap_or_else(|_| path.to_path_buf()),
        ))
    }
}

/// The command's own time limit for a `bash` call's arguments: the requested `timeout_secs`
/// clamped to `1..=MAX_TIMEOUT_SECS`, or [`DEFAULT_TIMEOUT_SECS`]. Unparseable arguments get the
/// default (the call itself will be refused as invalid).
pub fn command_timeout(arguments: &serde_json::Value) -> Duration {
    clamped(
        arguments
            .get("timeout_secs")
            .and_then(serde_json::Value::as_u64),
    )
}

fn clamped(requested: Option<u64>) -> Duration {
    Duration::from_secs(
        requested
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS),
    )
}

/// The per-call limit a front-end should give a `bash` call: never less than `base` (the
/// session's ordinary tool limit), and always long enough for the command's own timeout to fire
/// first and report what was printed.
pub fn outer_timeout(arguments: &serde_json::Value, base: Duration) -> Duration {
    base.max(command_timeout(arguments) + Duration::from_secs(OUTER_SLACK_SECS))
}

/// `{ "command": string, "background"?: bool, "timeout_secs"?: integer }` → `sh -c <command>` in
/// the sandbox. In the background it runs as a job of the session's [`JobTable`] (harness-factory
/// 02).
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

/// Build the `sh` argv and spawn `cwd` for a shell command.
///
/// On macOS Seatbelt (`/usr/bin/sandbox-exec`), kernel confinement activates at `execve` rather
/// than inside `pre_exec`, so a caller-supplied `cwd` must be entered inside the confined shell
/// instead of before `execve`. On Linux/other platforms, `spawn_child` applies `cwd` in a
/// post-confinement `pre_exec` hook after mount masks, cgroup join, privilege drop, Landlock, and
/// seccomp are active.
fn shell_argv_and_cwd(
    sandbox: &Sandbox,
    command: String,
    cwd: Option<PathBuf>,
) -> (Vec<String>, Option<PathBuf>) {
    #[cfg(target_os = "macos")]
    if matches!(sandbox, Sandbox::Seatbelt(_)) {
        if let Some(dir) = cwd {
            return (
                vec![
                    "-c".to_string(),
                    "cd -- \"$1\" || exit $?\nexec sh -c \"$2\"".to_string(),
                    "sh".to_string(),
                    dir.to_string_lossy().into_owned(),
                    command,
                ],
                None,
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = sandbox;
    (vec!["-c".to_string(), command], cwd)
}

#[async_trait::async_trait]
impl Tool for Bash {
    fn name(&self) -> &'static str {
        "bash"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "bash".to_string(),
            description: format!(
                "Run a shell command via `sh -c` inside the sandbox. Returns stdout, then any \
                 stderr after a `[stderr]` line. A non-zero exit (including a kernel permission \
                 denial) is reported as an error whose last line is `[exit code: N]` or \
                 `[killed by signal N]`. Long output keeps its beginning and its end, with a \
                 marker where the middle was cut. Foreground commands are killed after \
                 `timeout_secs` (default {DEFAULT_TIMEOUT_SECS}, max {MAX_TIMEOUT_SECS}); the \
                 result then holds what it printed and ends `[timed out after Ns; process \
                 killed]`. With `background: true` the command starts as a background job and \
                 the call returns its id at once; follow it with job_wait (block until it ends), \
                 job_read (only new output) and job_kill. Use it for long scans, builds and fuzz \
                 runs instead of retrying with longer timeouts."
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "The shell command to execute." },
                    "background": {
                        "type": "boolean",
                        "description": "Start as a background job and return its id at once."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TIMEOUT_SECS,
                        "description": format!(
                            "Kill a foreground command after this many seconds (default {DEFAULT_TIMEOUT_SECS})."
                        )
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory for the command (relative paths resolve against the session working directory)."
                    }
                },
                "required": ["command"],
                "additionalProperties": false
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
        let cwd = match resolve_cwd(args.cwd.as_deref(), sandbox) {
            Ok(dir) => dir,
            Err(e) => return ToolResult::invalid_args("bash", e),
        };
        let (argv, spawn_cwd) = shell_argv_and_cwd(sandbox, args.command, cwd);
        if args.background {
            return match self
                .jobs
                .start_in_cwd(arguments, sandbox, "sh", &argv, spawn_cwd)
            {
                Ok(id) => ToolResult::ok(format!(
                    "Started background job {id}. job_wait {{\"id\": \"{id}\", \"timeout_secs\": N}} \
                     blocks until it ends; job_read returns only output new since the last read; \
                     job_kill stops it. It is killed when the session ends."
                )),
                Err(e) => ToolResult::error(format!("bash: {e}")),
            };
        }
        let timeout = clamped(args.timeout_secs);
        run_shell_streaming_with_timeout_and_cwd(
            sandbox,
            "sh",
            &argv,
            DEFAULT_OUTPUT_CAP,
            sink,
            Some(timeout),
            spawn_cwd,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_timeout_defaults_and_clamps() {
        assert_eq!(
            command_timeout(&json!({"command": "x"})).as_secs(),
            DEFAULT_TIMEOUT_SECS
        );
        assert_eq!(
            command_timeout(&json!({"command": "x", "timeout_secs": 0})).as_secs(),
            1
        );
        assert_eq!(
            command_timeout(&json!({"command": "x", "timeout_secs": 600})).as_secs(),
            600
        );
        assert_eq!(
            command_timeout(&json!({"command": "x", "timeout_secs": 99_999})).as_secs(),
            MAX_TIMEOUT_SECS
        );
        // Not a non-negative integer: the default, never a panic.
        assert_eq!(
            command_timeout(&json!({"command": "x", "timeout_secs": "lots"})).as_secs(),
            DEFAULT_TIMEOUT_SECS
        );
    }

    #[test]
    fn the_outer_limit_always_outlasts_the_command() {
        let base = Duration::from_secs(30);
        let outer = outer_timeout(&json!({"command": "x"}), base);
        assert_eq!(outer.as_secs(), DEFAULT_TIMEOUT_SECS + OUTER_SLACK_SECS);
        let outer = outer_timeout(&json!({"command": "x", "timeout_secs": 5}), base);
        assert_eq!(
            outer, base,
            "a short command still gets the session's ordinary limit"
        );
        let big = Duration::from_secs(10_000);
        assert_eq!(outer_timeout(&json!({"command": "x"}), big), big);
    }

    #[tokio::test]
    async fn bash_cwd_resolves_relative_to_sandbox_and_rejects_empty() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        let mut sb = Sandbox::host(vec![]);
        sb.set_cwd(Some(dir.path().to_path_buf()));

        let tool = Bash::default();
        let rel = tool
            .call(json!({"command": "pwd", "cwd": "nested"}), &sb)
            .await;
        assert!(!rel.is_error, "{}", rel.content);
        let expected = std::fs::canonicalize(&sub).unwrap();
        let got = std::fs::canonicalize(rel.content.trim()).unwrap();
        assert_eq!(got, expected);

        let empty = tool
            .call(json!({"command": "pwd", "cwd": "   "}), &sb)
            .await;
        assert!(empty.is_error);
        assert!(
            empty.content.contains("invalid arguments"),
            "{}",
            empty.content
        );
    }

    #[tokio::test]
    async fn bash_rejects_unknown_fields_and_schema_forbids_additional_properties() {
        let tool = Bash::default();
        assert_eq!(
            tool.schema().parameters["additionalProperties"],
            json!(false)
        );
        let sb = Sandbox::host(vec![]);
        let res = tool
            .call(json!({"command": "echo hi", "timeout": 10}), &sb)
            .await;
        assert!(res.is_error);
        assert!(
            res.content.contains("invalid arguments"),
            "expected invalid arguments error, got: {}",
            res.content
        );
    }
}
