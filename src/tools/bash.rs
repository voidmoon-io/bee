//! The `bash` tool: run a shell command (`sh -c <command>`) inside the scope.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::exec::run_shell_streaming_with_pipeline;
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
    grace_secs: Option<u64>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    parse: Option<String>,
    #[serde(default)]
    extract: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

fn build_pipeline_spec(args: &Args) -> Result<Option<bee_data::PipelineSpec>, String> {
    if args.parse.is_none()
        && args.extract.is_none()
        && args.query.is_none()
        && args.format.is_none()
    {
        return Ok(None);
    }
    if args.background || args.grace_secs.is_some() {
        return Err(
            "`parse`, `extract`, `query`, and `format` cannot be combined with `background: true` \
             or `grace_secs`"
                .into(),
        );
    }
    let limits = bee_data::DataLimits::default();
    let from = args
        .parse
        .as_deref()
        .map(bee_data::LiftFormat::parse)
        .transpose()
        .map_err(|e| format!("{e} ({})", e.hint()))?;
    let to = args
        .format
        .as_deref()
        .map(bee_data::RenderFormat::parse)
        .transpose()
        .map_err(|e| format!("{e} ({})", e.hint()))?;
    if let Some(pat) = args.extract.as_deref() {
        bee_data::validate_extract_pattern(pat, &bee_data::ExtractOptions::default(), &limits)
            .map_err(|e| format!("{e} ({})", e.hint()))?;
    }
    if let Some(q) = args.query.as_deref() {
        bee_data::validate_query(q, &limits).map_err(|e| format!("{e} ({})", e.hint()))?;
    }
    Ok(Some(bee_data::PipelineSpec {
        from,
        extract: args.extract.clone(),
        query: args.query.clone(),
        to,
        ..bee_data::PipelineSpec::default()
    }))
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
            .or_else(|| arguments.get("grace_secs"))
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
                    "grace_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TIMEOUT_SECS,
                        "description": "Optional foreground blocking-grace window (seconds): returns output directly if the command finishes within `grace_secs`, otherwise hands it off to a background job (`job_id`) without killing it."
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
                    },
                    "parse": {
                        "type": "string",
                        "description": "Optional structured lifter for stdout on exit 0 (`json`, `jsonl`, `yaml`, `toml`, `csv`, `tsv`, `dotenv`, `table`, `logfmt`, `kv`, `headers`, `rg`, `diff`, `http`, `url`, `jwt`, `lines`, `auto`). Populates structured `.data`."
                    },
                    "extract": {
                        "type": "string",
                        "description": "Optional `{field}` / `{field:int|float|bool|json|rest}` line template extracting typed JSON records from stdout on exit 0."
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional jq filter applied to lifted/extracted stdout before returning."
                    },
                    "format": {
                        "type": "string",
                        "description": "Optional output format for structured stdout (`json`, `json_pretty`, `jsonl`, `yaml`, `toml`, `csv`, `tsv`, `dotenv`, `kv`, `md`, `table`, `lines`)."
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
        if args.background && args.grace_secs.is_some() {
            return ToolResult::invalid_args(
                "bash",
                "`background: true` and `grace_secs` are mutually exclusive",
            );
        }
        let cwd = match resolve_cwd(args.cwd.as_deref(), sandbox) {
            Ok(dir) => dir,
            Err(e) => return ToolResult::invalid_args("bash", e),
        };
        let pipeline = match build_pipeline_spec(&args) {
            Ok(spec) => spec,
            Err(e) => return ToolResult::invalid_args("bash", e),
        };
        let (argv, spawn_cwd) = shell_argv_and_cwd(sandbox, args.command, cwd);
        let shell = sandbox.shell_program();
        if args.background {
            return match self
                .jobs
                .start_in_cwd(arguments, sandbox, shell, &argv, spawn_cwd)
            {
                Ok(id) => ToolResult::ok(format!(
                    "Started background job {id}. job_wait {{\"id\": \"{id}\", \"timeout_secs\": N}} \
                     blocks until it ends; job_read returns only output new since the last read; \
                     job_kill stops it. It is killed when the session ends."
                )),
                Err(e) => ToolResult::error(format!("bash: {e}")),
            };
        }
        if let Some(grace_secs) = args.grace_secs {
            let grace = clamped(Some(grace_secs));
            let id = match self
                .jobs
                .start_in_cwd(arguments, sandbox, shell, &argv, spawn_cwd)
            {
                Ok(id) => id,
                Err(e) => return ToolResult::error(format!("bash: {e}")),
            };
            return match self.jobs.wait_or_handoff(&id, grace).await {
                Ok(res) => res,
                Err(e) => ToolResult::error(format!("bash: {e}")),
            };
        }
        let timeout = clamped(args.timeout_secs);
        run_shell_streaming_with_pipeline(
            sandbox,
            shell,
            &argv,
            DEFAULT_OUTPUT_CAP,
            sink,
            Some(timeout),
            spawn_cwd,
            pipeline.as_ref(),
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

    #[tokio::test]
    async fn bash_lifts_projects_and_formats_stdout_while_preserving_stderr_and_provenance() {
        let tool = Bash::default();
        let sb = Sandbox::host(vec![]);

        let res = tool
            .call(
                json!({
                    "command": "printf 'NAME   PORT  TLS\\napi    443   true\\nadmin  8080  false\\n'; printf 'warn: demo\\n' >&2",
                    "parse": "table",
                    "query": "map(select(.tls == true))",
                    "format": "md"
                }),
                &sb,
            )
            .await;

        assert!(!res.is_error, "{}", res.content);
        assert_eq!(res.provenance, crate::provider::Provenance::Child);
        assert_eq!(
            res.data,
            Some(json!([{ "name": "api", "port": 443, "tls": true }]))
        );
        assert!(
            res.content.contains("| name | port | tls |"),
            "{}",
            res.content
        );
        assert!(
            res.content.contains("| api | 443 | true |"),
            "{}",
            res.content
        );
        assert!(
            res.content.contains("[stderr]\nwarn: demo"),
            "{}",
            res.content
        );
    }

    #[tokio::test]
    async fn bash_rejects_bad_query_before_spawning_command() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let mut sb = Sandbox::host(vec![]);
        sb.set_cwd(Some(dir.path().to_path_buf()));

        let tool = Bash::default();
        let res = tool
            .call(
                json!({
                    "command": format!("touch {}", marker.display()),
                    "parse": "json",
                    "query": ".broken["
                }),
                &sb,
            )
            .await;

        assert!(res.is_error);
        assert!(res.content.contains("invalid arguments"), "{}", res.content);
        assert!(
            !marker.exists(),
            "command must not run when `query` fails pre-spawn compile check"
        );
    }

    #[tokio::test]
    async fn bash_rejects_ambient_env_and_halt_queries_before_spawning_command() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let mut sb = Sandbox::host(vec![]);
        sb.set_cwd(Some(dir.path().to_path_buf()));
        let tool = Bash::default();

        for expr in [
            "env",
            "halt",
            "halt_error",
            "now",
            "debug",
            "stderr",
            "localtime",
        ] {
            let res = tool
                .call(
                    json!({
                        "command": format!("touch {}", marker.display()),
                        "parse": "json",
                        "query": expr
                    }),
                    &sb,
                )
                .await;
            assert!(
                res.is_error,
                "query `{expr}` must be refused: {}",
                res.content
            );
            assert!(
                res.content.contains("invalid arguments"),
                "query `{expr}` must fail pre-spawn validation: {}",
                res.content
            );
        }
        assert!(
            !marker.exists(),
            "command must not run when ambient jq filter is refused"
        );
    }
}
