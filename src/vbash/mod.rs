//! Confined pure-Rust virtual Bash sandbox (`bee bashkit-worker`, `.scratch/data-and-vbash`).
//!
//! Runs `bashkit` inside a scope-joined worker subprocess with:
//! - Quota-bounded `InMemoryFs` backing `/scratch` and `/tmp`, snapshotted (`Bash::snapshot()`) at
//!   the end of each run and restored (`Bash::restore_snapshot()`) on subsequent turns.
//! - Optional read-only `/workspace` live mount ([`vfs::ReadOnlyWorkspaceFs`]) mediated by the
//!   kernel scope's `file_open` policy and detached prior to snapshotting so repository files are
//!   never copied into snapshot state.
//! - Zero external `exec.allow` binaries and zero ambient network access.
//! - First-class `from`, `extract`, and `to` structured-data builtins powered by [`bee_data`],
//!   composing directly with `bashkit`'s in-process `jq`, `yq`, `rg`, `awk`, `sed`, and coreutils.

pub mod bridge;
pub mod builtins;
pub mod vfs;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bashkit::{Bash, ExecutionLimits, FileSystem, FsLimits, InMemoryFs};
use serde::{Deserialize, Serialize};

use self::bridge::{
    read_json_line, write_json_line, BeeBatchBuiltin, BeeCallBuiltin, HostFrame, RpcAction,
    RpcBroker, ToolBridgeBuiltin, WorkerFrame,
};
use self::builtins::{ExtractBuiltin, FromBuiltin, ToBuiltin};
use self::vfs::ReadOnlyWorkspaceFs;

pub const RUNTIME_ID: &str = "bashkit-0.24.0/bee-vbash-1";

pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FRAME_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

pub const MAX_VFS_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_VFS_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_VFS_FILES: u64 = 4_096;
pub const MAX_VFS_DIRS: u64 = 1_024;

pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 5_000;
pub const MAX_EXEC_TIMEOUT_MS: u64 = 60_000;
const WORKER_SLACK_MS: u64 = 2_000;

fn default_true() -> bool {
    true
}

/// Wire request sent on `bee bashkit-worker` stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VbashRequest {
    /// POSIX Bash script body to evaluate inside the virtual environment.
    pub script: String,
    /// Optional sealed `bashkit` snapshot bytes from the previous turn in this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Vec<u8>>,
    /// Mount the session working directory read-only at `/workspace` (default: true).
    #[serde(default = "default_true")]
    pub mount_workspace: bool,
    /// Host path to mount at `/workspace` when `mount_workspace` is true (defaults to worker cwd).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<PathBuf>,
    /// Optional virtual working directory override for this invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Optional non-secret environment variables exported before execution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Execution deadline in milliseconds (clamped to `100..=MAX_EXEC_TIMEOUT_MS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl VbashRequest {
    pub fn new(script: impl Into<String>) -> Self {
        Self {
            script: script.into(),
            snapshot: None,
            mount_workspace: true,
            workspace_root: None,
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: None,
        }
    }
}

/// Wire response emitted on `bee bashkit-worker` stdout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VbashResponse {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    /// Updated sealed `bashkit` snapshot capturing `/scratch`, `/tmp`, variables, functions, and
    /// virtual `cwd` (excluding `/workspace` host files). `None` if execution failed before restore
    /// or timed out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Vec<u8>>,
    /// Fatal worker/sandbox error (e.g. resource limit, invalid snapshot, bad request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl VbashResponse {
    fn fatal(msg: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 1,
            stdout_truncated: false,
            stderr_truncated: false,
            snapshot: None,
            error: Some(msg.into()),
        }
    }
}

fn clamped_timeout(raw_ms: Option<u64>) -> Duration {
    Duration::from_millis(
        raw_ms
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_MS)
            .clamp(100, MAX_EXEC_TIMEOUT_MS),
    )
}

fn build_fs_limits() -> FsLimits {
    FsLimits::new()
        .max_total_bytes(MAX_VFS_TOTAL_BYTES)
        .max_file_size(MAX_VFS_FILE_BYTES)
        .max_file_count(MAX_VFS_FILES)
        .max_dir_count(MAX_VFS_DIRS)
}

fn build_exec_limits(timeout: Duration) -> ExecutionLimits {
    ExecutionLimits {
        timeout,
        parser_timeout: Duration::from_secs(2).min(timeout),
        max_input_bytes: MAX_SCRIPT_BYTES,
        max_commands: 5_000,
        max_loop_iterations: 5_000,
        max_total_loop_iterations: 50_000,
        max_function_depth: 16,
        ..ExecutionLimits::default()
    }
}

fn cap_stream_utf8(raw: String, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw, false);
    }
    let end = raw.floor_char_boundary(max_bytes);
    let omitted = raw.len() - end;
    let mut out = raw[..end].to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("[... {omitted} bytes truncated ...]\n"));
    (out, true)
}

fn validate_request(request: &VbashRequest) -> Result<(), String> {
    if request.script.trim().is_empty() {
        return Err("virtual bash script must not be empty".into());
    }
    if request.script.len() > MAX_SCRIPT_BYTES {
        return Err(format!(
            "virtual bash script exceeds {} KiB limit",
            MAX_SCRIPT_BYTES / 1024
        ));
    }
    if let Some(ref snap) = request.snapshot {
        if snap.len() > MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "virtual bash snapshot exceeds {} MiB limit",
                MAX_SNAPSHOT_BYTES / (1024 * 1024)
            ));
        }
    }
    Ok(())
}

async fn prepare_bash(
    request: &VbashRequest,
    tools: Vec<crate::provider::ToolSchema>,
    mcp_tools: Vec<String>,
    broker: Option<RpcBroker>,
) -> Result<(Bash, bool), String> {
    validate_request(request)?;
    let timeout = clamped_timeout(request.timeout_ms);
    let fs_limits = build_fs_limits();
    let mem_fs = Arc::new(InMemoryFs::with_limits(fs_limits.clone()));

    let initial_cwd = if request.mount_workspace {
        "/workspace"
    } else {
        "/scratch"
    };

    let mut builder = Bash::builder()
        .fs(Arc::clone(&mem_fs) as Arc<dyn FileSystem>)
        .filesystem_limits(fs_limits)
        .limits(build_exec_limits(timeout))
        .username("bee")
        .hostname("vbash")
        .env("HOME", "/scratch")
        .env("TMPDIR", "/tmp")
        .env("SCRATCH", "/scratch")
        .env("WORKSPACE", "/workspace")
        .cwd(initial_cwd)
        .builtin("from", Box::new(FromBuiltin))
        .builtin("extract", Box::new(ExtractBuiltin))
        .builtin("to", Box::new(ToBuiltin));

    if let Some(rpc_broker) = broker {
        let mut schema_map = BTreeMap::new();
        for schema in tools {
            let name = schema.name.clone();
            schema_map.insert(name.clone(), schema.clone());
            // Never shadow core shell syntax keywords or `from`/`extract`/`to`.
            if !matches!(name.as_str(), "from" | "extract" | "to" | "bash" | "vbash") {
                builder = builder.builtin(
                    name,
                    Box::new(ToolBridgeBuiltin::new(schema, rpc_broker.clone())),
                );
            }
        }
        for mcp_name in mcp_tools {
            if !schema_map.contains_key(&mcp_name) {
                let synthetic = crate::provider::ToolSchema {
                    name: mcp_name.clone(),
                    description: format!("MCP tool `{mcp_name}`"),
                    parameters: serde_json::json!({ "type": "object" }),
                };
                builder = builder.builtin(
                    mcp_name,
                    Box::new(ToolBridgeBuiltin::new(synthetic, rpc_broker.clone())),
                );
            }
        }
        let shared_schemas = Arc::new(schema_map);
        builder = builder
            .builtin(
                "bee_call",
                Box::new(BeeCallBuiltin::new(shared_schemas, rpc_broker.clone())),
            )
            .builtin("bee_batch", Box::new(BeeBatchBuiltin::new(rpc_broker)));
    }

    let mut bash = builder.build();

    if let Some(ref snap_bytes) = request.snapshot {
        bash.restore_snapshot(snap_bytes)
            .map_err(|e| format!("failed to restore virtual bash snapshot: {e}"))?;
    } else {
        let _ = mem_fs.mkdir(Path::new("/scratch"), true).await;
        let _ = mem_fs.mkdir(Path::new("/tmp"), true).await;
    }

    let mut mounted_workspace = false;
    if request.mount_workspace {
        let host_root = match request.workspace_root {
            Some(ref p) => p.clone(),
            None => std::env::current_dir()
                .map_err(|e| format!("cannot resolve workspace directory: {e}"))?,
        };
        let ro_fs = ReadOnlyWorkspaceFs::new(host_root)
            .map_err(|e| format!("cannot open workspace root for read-only mount: {e}"))?;
        bash.mount("/workspace", Arc::new(ro_fs))
            .map_err(|e| format!("failed to mount /workspace: {e}"))?;
        mounted_workspace = true;
    }

    for (k, v) in &request.env {
        if crate::sandbox::DEFAULT_KEY_VARS.contains(&k.as_str()) || k.starts_with("LD_") {
            return Err(format!("refusing restricted environment variable '{k}'"));
        }
        bash.set_env(k, v);
    }

    if !mounted_workspace && request.cwd.is_none() {
        let mut state = bash.shell_state();
        if state.cwd.starts_with("/workspace") {
            state.cwd = PathBuf::from("/scratch");
            bash.restore_shell_state(&state);
        }
    }

    if let Some(ref explicit_cwd) = request.cwd {
        if explicit_cwd.trim().is_empty() || explicit_cwd.contains('\0') {
            return Err("virtual bash `cwd` must be a non-empty path without NUL bytes".into());
        }
        let mut state = bash.shell_state();
        state.cwd = if Path::new(explicit_cwd).is_absolute() {
            PathBuf::from(explicit_cwd)
        } else {
            state.cwd.join(explicit_cwd)
        };
        bash.restore_shell_state(&state);
    }

    Ok((bash, mounted_workspace))
}

fn finalize_bash(
    bash: Bash,
    mounted_workspace: bool,
    exec_res: bashkit::Result<bashkit::ExecResult>,
) -> Result<VbashResponse, String> {
    if mounted_workspace {
        let _ = bash.unmount("/workspace");
    }
    match exec_res {
        Ok(res) => {
            let next_snapshot = bash
                .snapshot()
                .map_err(|e| format!("failed to capture virtual bash snapshot: {e}"))?;
            if next_snapshot.len() > MAX_SNAPSHOT_BYTES {
                return Err(format!(
                    "virtual bash snapshot exceeds {} MiB limit",
                    MAX_SNAPSHOT_BYTES / (1024 * 1024)
                ));
            }
            let (stdout, stdout_truncated) = cap_stream_utf8(
                String::from_utf8_lossy(res.stdout.as_bytes()).into_owned(),
                MAX_OUTPUT_BYTES,
            );
            let (stderr, stderr_truncated) = cap_stream_utf8(
                String::from_utf8_lossy(res.stderr.as_bytes()).into_owned(),
                MAX_OUTPUT_BYTES,
            );
            Ok(VbashResponse {
                stdout,
                stderr,
                exit_code: res.exit_code,
                stdout_truncated,
                stderr_truncated,
                snapshot: Some(next_snapshot),
                error: None,
            })
        }
        Err(err) => Ok(VbashResponse::fatal(err.to_string())),
    }
}

/// Evaluate one [`VbashRequest`] asynchronously inside `bashkit` (no host tool callbacks).
pub async fn evaluate_async(request: VbashRequest) -> Result<VbashResponse, String> {
    let (mut bash, mounted_workspace) =
        prepare_bash(&request, Vec::new(), Vec::new(), None).await?;
    let exec_res = bash.exec(&request.script).await;
    finalize_bash(bash, mounted_workspace, exec_res)
}

/// Serve one interactive RPC session (`--rpc`) over `reader` / `writer`.
pub async fn serve_rpc_stdio<R, W>(mut reader: R, mut writer: W) -> Result<(), String>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let Some(first_line) = read_json_line(&mut reader, MAX_FRAME_BYTES).await? else {
        return Ok(());
    };
    let start: HostFrame = match serde_json::from_str(&first_line) {
        Ok(f) => f,
        Err(e) => {
            let resp = VbashResponse::fatal(format!("malformed Start frame: {e}"));
            write_json_line(&mut writer, &WorkerFrame::Complete { response: resp }).await?;
            return Ok(());
        }
    };
    let HostFrame::Start {
        request,
        tools,
        mcp_tools,
    } = start
    else {
        let resp = VbashResponse::fatal("expected Start frame first");
        write_json_line(&mut writer, &WorkerFrame::Complete { response: resp }).await?;
        return Ok(());
    };

    let (rpc_tx, mut rpc_rx) = tokio::sync::mpsc::channel(4);
    let broker = RpcBroker::new(rpc_tx);

    let (mut bash, mounted_workspace) =
        match prepare_bash(&request, tools, mcp_tools, Some(broker)).await {
            Ok(pair) => pair,
            Err(err) => {
                let resp = VbashResponse::fatal(err);
                write_json_line(&mut writer, &WorkerFrame::Complete { response: resp }).await?;
                return Ok(());
            }
        };

    let exec_res = {
        let exec_fut = bash.exec(&request.script);
        tokio::pin!(exec_fut);
        let mut rpc_closed = false;
        loop {
            tokio::select! {
                res = &mut exec_fut => break res,
                maybe_ticket = rpc_rx.recv(), if !rpc_closed => {
                    let Some(ticket) = maybe_ticket else {
                        rpc_closed = true;
                        continue;
                    };
                    let out_frame = match ticket.action {
                        RpcAction::Call { name, arguments } => WorkerFrame::Call { name, arguments },
                        RpcAction::Batch { calls } => WorkerFrame::Batch { calls },
                    };
                    write_json_line(&mut writer, &out_frame).await?;
                    let Some(reply_line) = read_json_line(&mut reader, MAX_FRAME_BYTES).await? else {
                        return Err("host closed stdio while tool call was pending".into());
                    };
                    let reply_frame: HostFrame = serde_json::from_str(&reply_line)
                        .map_err(|e| format!("invalid host reply frame: {e}"))?;
                    match reply_frame {
                        HostFrame::Reply { result } => {
                            let _ = ticket.reply_tx.send(result);
                        }
                        HostFrame::Start { .. } => {
                            return Err("unexpected duplicate Start frame".into());
                        }
                    }
                }
            }
        }
    };

    let response =
        finalize_bash(bash, mounted_workspace, exec_res).unwrap_or_else(VbashResponse::fatal);
    write_json_line(&mut writer, &WorkerFrame::Complete { response }).await
}

/// Synchronous entry wrapper creating a single-threaded Tokio runtime for `bee bashkit-worker`.
pub fn evaluate(request: VbashRequest) -> Result<VbashResponse, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| format!("failed to create virtual bash worker runtime: {e}"))?;
    rt.block_on(evaluate_async(request))
}

/// Execute one [`VbashRequest`] inside a disposable, sandboxed `bee bashkit-worker` subprocess.
pub async fn execute(
    mut request: VbashRequest,
    sandbox: &crate::Sandbox,
) -> Result<VbashResponse, String> {
    if request.mount_workspace && request.workspace_root.is_none() {
        request.workspace_root = sandbox
            .cwd()
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok());
    }
    let outer_timeout =
        clamped_timeout(request.timeout_ms) + Duration::from_millis(WORKER_SLACK_MS);
    let input = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    if input.len() > MAX_FRAME_BYTES {
        return Err("virtual bash request exceeds frame byte limit".into());
    }
    let exe = crate::tools::exec::bee_executable()?;
    let result = tokio::time::timeout(
        outer_timeout,
        crate::tools::exec::run_worker(
            sandbox,
            exe.to_str().ok_or("worker executable path is not UTF-8")?,
            &[
                "bashkit-worker".into(),
                "--parent".into(),
                std::process::id().to_string(),
            ],
            input,
            MAX_FRAME_BYTES,
        ),
    )
    .await
    .map_err(|_| "virtual bash worker deadline exceeded".to_string())?;

    if result.is_error || result.truncated {
        return Err(result.content);
    }
    serde_json::from_str(&result.content)
        .map_err(|e| format!("invalid virtual bash worker response: {e}"))
}

/// Entry point for the hidden `bee bashkit-worker --parent <pid> [--rpc]` subprocess.
pub fn worker_main(parent: u32, rpc: bool) -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` has no pointer preconditions and ensures the worker dies with its supervisor.
        let pdeath = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        // SAFETY: `getppid` has no preconditions and catches a supervisor exit before `prctl` completed.
        let current_parent = unsafe { libc::getppid() };
        if pdeath != 0 || current_parent as u32 != parent {
            return std::process::ExitCode::FAILURE;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = parent;

    let _ = crate::set_non_dumpable();

    if rpc {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return std::process::ExitCode::FAILURE;
        };
        let res = rt.block_on(async {
            let stdin = tokio::io::BufReader::new(tokio::io::stdin());
            let stdout = tokio::io::stdout();
            serve_rpc_stdio(stdin, stdout).await
        });
        return match res {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::FAILURE,
        };
    }

    let response = (|| {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take((MAX_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err("virtual bash request exceeds frame byte limit".into());
        }
        let req: VbashRequest = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        evaluate(req)
    })()
    .unwrap_or_else(VbashResponse::fatal);

    match serde_json::to_vec(&response) {
        Ok(bytes) if bytes.len() <= MAX_FRAME_BYTES => {
            if std::io::stdout().write_all(&bytes).is_ok() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        _ => std::process::ExitCode::FAILURE,
    }
}
