//! `bee zword` — operator-side setup, diagnostics, and least-privilege sandbox policy generator
//! for [Zword](https://github.com/jlgore/zword) (`zword-mcp` / `zword`).
//!
//! Lives strictly in `src/app/` (never reachable from the agent tool surface). Configuring an MCP
//! server entry or writing directories on disk confers **zero** execution authority until the
//! operator attaches the MCP config (`[mcp] config = "..."` or `--mcp-config`) and allows the
//! inode-pinned binary in their sandbox policy (`[policy.exec].allow`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use bee::mcp::config::{McpServerConfig, McpTransport};
use bee::mcp::policy::{url_host, DomainPattern};
use bee::McpPolicy;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::app::config::{self, Flags};
use crate::app::session::{EX_IOERR, EX_USAGE};

const CMD: &str = "bee zword";
pub const DEFAULT_SERVER_NAME: &str = "zword";
pub const DEFAULT_TOOLS_CATALOG: &str = "compact";
pub const DEFAULT_CALL_BUDGET_MS: u64 = 5_000;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 65_536;
pub const DEFAULT_IDLE_SHUTDOWN_SECS: u64 = 600;
pub const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_HTTP_TOKEN_ENV: &str = "ZWORD_MCP_HTTP_TOKEN";

const MIN_CALL_BUDGET_MS: u64 = 100;
const MAX_CALL_BUDGET_MS: u64 = 600_000;
const MIN_MAX_OUTPUT_BYTES: usize = 1024;
const MAX_MAX_OUTPUT_BYTES: usize = 3 * 1024 * 1024;
const MAX_IDLE_SHUTDOWN_SECS: u64 = 604_800;

#[derive(Args, Debug)]
pub struct ZwordArgs {
    /// An explicit Bee configuration file, outranking discovered user configuration.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Standalone MCP config TOML (defaults to `[mcp] config` or `~/.config/bee/mcp.toml`).
    #[arg(long, global = true, value_name = "PATH")]
    pub mcp_config: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: ZwordCmd,
}

#[derive(Subcommand, Debug)]
pub enum ZwordCmd {
    /// Configure `zword-mcp` in Bee's MCP config (sandboxed stdio by default, or shared HTTP) and
    /// optionally emit a matching least-privilege sandbox policy.
    Setup(Box<SetupArgs>),
    /// Report `zword-mcp` / `zword` installation, inode pin, MCP configuration, and skill status.
    Status {
        /// Explicit path to `zword-mcp` (defaults to configured entry or `PATH`).
        #[arg(long, value_name = "PATH")]
        binary: Option<PathBuf>,
        /// Explicit path to the `zword` CLI binary (defaults to `PATH`).
        #[arg(long, value_name = "PATH")]
        cli_binary: Option<PathBuf>,
        /// Configured MCP server name to inspect.
        #[arg(long, default_value = DEFAULT_SERVER_NAME)]
        name: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print a ready-to-use, inode-pinned, zero-egress Bee sandbox policy TOML for `zword-mcp`.
    Policy {
        /// Explicit path to `zword-mcp` (defaults to configured entry or `PATH`).
        #[arg(long, value_name = "PATH")]
        binary: Option<PathBuf>,
        /// Explicit path to the `zword` CLI binary (used with `--include-cli`, defaults to `PATH`).
        #[arg(long, value_name = "PATH")]
        cli_binary: Option<PathBuf>,
        /// Also pin the `zword` CLI executable under `[policy.exec]`.
        #[arg(long)]
        include_cli: bool,
        /// Content-addressed Zword store directory (writable in policy).
        #[arg(long, value_name = "DIR")]
        store: Option<PathBuf>,
        /// Sample/binary directory readable by `zword-mcp` (repeatable).
        #[arg(long = "import-root", value_name = "DIR")]
        import_roots: Vec<PathBuf>,
        /// Also allow read-only access to `:project_root`.
        #[arg(long)]
        read_project: bool,
        /// Configured MCP server name to read defaults from when flags are omitted.
        #[arg(long, default_value = DEFAULT_SERVER_NAME)]
        name: String,
    },
}

#[derive(Args, Debug, Clone)]
pub struct SetupArgs {
    /// MCP server name in `[[mcp.servers]]` (becomes the `mcp__<name>__*` tool prefix).
    #[arg(long, default_value = DEFAULT_SERVER_NAME)]
    pub name: String,
    /// Path to the `zword-mcp` executable (stdio mode; defaults to locating `zword-mcp` on `PATH`).
    #[arg(long, value_name = "PATH")]
    pub binary: Option<PathBuf>,
    /// Content-addressed Zword store directory (created with 0700 permissions on Unix).
    /// Defaults to `$XDG_DATA_HOME/bee/zword/store`.
    #[arg(long, value_name = "DIR")]
    pub store: Option<PathBuf>,
    /// Directory `zword-mcp` may import binaries from (repeatable). Defaults to
    /// `$XDG_DATA_HOME/bee/zword/samples` unless `--allow-path-open` is set.
    #[arg(long = "import-root", value_name = "DIR")]
    pub import_roots: Vec<PathBuf>,
    /// Pass `--allow-path-open` to stdio `zword-mcp` so Bee's sandbox policy alone bounds readable
    /// binary files (refused with `--http`).
    #[arg(long)]
    pub allow_path_open: bool,
    /// Zword `--tools` catalog (`compact`, `core`, `all`, `core,apple`, `bytecode`, etc.).
    #[arg(long, default_value = DEFAULT_TOOLS_CATALOG)]
    pub tools: String,
    /// Default per-call index-preparation budget in milliseconds (`--call-budget-ms`, 100..=600000).
    #[arg(long, default_value_t = DEFAULT_CALL_BUDGET_MS)]
    pub call_budget_ms: u64,
    /// Maximum result text bytes per reply (`--max-output-bytes`, 1024..=3145728).
    #[arg(long, default_value_t = DEFAULT_MAX_OUTPUT_BYTES)]
    pub max_output_bytes: usize,
    /// Idle shutdown timeout in seconds for stdio `zword-mcp` (`--idle-shutdown-secs`, 0..=604800).
    #[arg(long, default_value_t = DEFAULT_IDLE_SHUTDOWN_SECS)]
    pub idle_shutdown_secs: u64,
    /// Allow same-user local session attachment (omits `--no-local-session`).
    #[arg(long)]
    pub allow_local_session: bool,
    /// Per-tool-call timeout in seconds for this MCP server entry.
    #[arg(long, default_value_t = DEFAULT_TOOL_TIMEOUT_SECS)]
    pub tool_timeout_secs: u64,
    /// Expose Zword tools only through Bee's `codemode` discovery helpers (`mcp_list_tools` /
    /// `mcp_describe_tool`) instead of the top-level prompt catalog.
    #[arg(long)]
    pub codemode: bool,
    /// Connect to a shared local `zword-mcp --listen` server over Streamable HTTP (for example,
    /// `http://127.0.0.1:8765/mcp`) instead of spawning a stdio child.
    #[arg(long, value_name = "URL")]
    pub http: Option<String>,
    /// Environment variable holding the HTTP Bearer token (used with `--http`; never written as a
    /// secret value).
    #[arg(long, default_value = DEFAULT_HTTP_TOKEN_ENV)]
    pub token_env: String,
    /// Also write a least-privilege, inode-pinned Bee sandbox policy TOML to this path (stdio mode).
    #[arg(long, value_name = "PATH")]
    pub policy_out: Option<PathBuf>,
    /// Allow read-only access to `:project_root` in the generated policy (`--policy-out`).
    #[arg(long)]
    pub read_project: bool,
    /// Replace an existing server entry of the same name (or overwrite `--policy-out`).
    #[arg(long)]
    pub force: bool,
    /// Show the files and configuration that would be written without modifying disk.
    #[arg(long, alias = "print")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FilePin {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Debug, Clone, Serialize)]
struct BinaryInfo {
    found: bool,
    path: Option<String>,
    version: Option<String>,
    pin: Option<FilePin>,
}

#[derive(Debug, Clone, Serialize)]
struct ConfiguredZword {
    mcp_config: String,
    server_name: String,
    transport: String,
    command_or_url: Option<String>,
    store: Option<String>,
    import_roots: Vec<String>,
    allow_path_open: bool,
    tools_catalog: Option<String>,
    codemode: bool,
    tool_timeout_secs: u64,
    store_exists: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
struct StatusReport {
    mcp_feature_compiled: bool,
    zword_mcp: BinaryInfo,
    zword_cli: BinaryInfo,
    configured: Option<ConfiguredZword>,
    skill_installed: bool,
    skill_path: Option<String>,
    notes: Vec<String>,
}

pub fn main(args: ZwordArgs) -> ExitCode {
    if let Err(e) = bee::set_non_dumpable() {
        eprintln!("{CMD}: warning: could not set non-dumpable: {e}");
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let flags = Flags {
        config: args.config.clone(),
        mcp_config: args.mcp_config.clone(),
        ..Flags::default()
    };

    match args.cmd {
        ZwordCmd::Setup(setup) => cmd_setup(&cwd, &flags, *setup),
        ZwordCmd::Status {
            binary,
            cli_binary,
            name,
            json,
        } => cmd_status(
            &cwd,
            &flags,
            binary.as_deref(),
            cli_binary.as_deref(),
            &name,
            json,
        ),
        ZwordCmd::Policy {
            binary,
            cli_binary,
            include_cli,
            store,
            import_roots,
            read_project,
            name,
        } => cmd_policy(
            &cwd,
            &flags,
            binary.as_deref(),
            cli_binary.as_deref(),
            include_cli,
            store.as_deref(),
            &import_roots,
            read_project,
            &name,
        ),
    }
}

fn default_config_dir() -> Result<PathBuf, String> {
    let cfg_path = bee::viz::theme::config_path().ok_or_else(|| {
        "cannot locate Bee config directory (set XDG_CONFIG_HOME or HOME)".to_string()
    })?;
    cfg_path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "invalid Bee config directory".to_string())
}

fn default_data_dir() -> Result<PathBuf, String> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Ok(xdg.join("bee").join("zword"));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            "cannot locate Bee data directory (set XDG_DATA_HOME or HOME, or pass --store)"
                .to_string()
        })?;
    #[cfg(target_os = "macos")]
    {
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("bee")
            .join("data")
            .join("zword"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(home.join(".local").join("share").join("bee").join("zword"))
    }
}

fn default_mcp_config_path(cwd: &Path, flags: &Flags) -> Result<(PathBuf, bool), String> {
    if let Some(p) = config::resolve_mcp_config(cwd, flags).map_err(|e| e.to_string())? {
        return Ok((p, true));
    }
    Ok((default_config_dir()?.join("mcp.toml"), false))
}

fn resolve_abs(path: &Path, cwd: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    fs::canonicalize(&joined).unwrap_or(joined)
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn read_pin(path: &Path) -> Option<FilePin> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path).ok()?;
        Some(FilePin {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn probe_version(path: &Path) -> Option<String> {
    let out = Command::new(path).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?.trim();
    (!first.is_empty()).then(|| first.to_string())
}

fn resolve_executable(explicit: Option<&Path>, fallback_name: &str) -> Result<PathBuf, String> {
    let raw = match explicit {
        Some(p) => p.to_path_buf(),
        None => find_on_path(fallback_name).ok_or_else(|| {
            format!(
                "could not find `{fallback_name}` on PATH — install Zword from \
                 https://github.com/jlgore/zword or pass `--binary /abs/path/to/{fallback_name}`"
            )
        })?,
    };
    let canonical = fs::canonicalize(&raw)
        .map_err(|e| format!("cannot resolve executable {}: {e}", raw.display()))?;
    if !is_executable_file(&canonical) {
        return Err(format!(
            "{} is not an executable regular file",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn validate_stdio_bounds(args: &SetupArgs) -> Result<(), String> {
    if args.tools.trim().is_empty() {
        return Err("`--tools` must not be empty".into());
    }
    if !(MIN_CALL_BUDGET_MS..=MAX_CALL_BUDGET_MS).contains(&args.call_budget_ms) {
        return Err(format!(
            "`--call-budget-ms` must be between {MIN_CALL_BUDGET_MS} and {MAX_CALL_BUDGET_MS}"
        ));
    }
    if !(MIN_MAX_OUTPUT_BYTES..=MAX_MAX_OUTPUT_BYTES).contains(&args.max_output_bytes) {
        return Err(format!(
            "`--max-output-bytes` must be between {MIN_MAX_OUTPUT_BYTES} and {MAX_MAX_OUTPUT_BYTES}"
        ));
    }
    if args.idle_shutdown_secs > MAX_IDLE_SHUTDOWN_SECS {
        return Err(format!(
            "`--idle-shutdown-secs` must be <= {MAX_IDLE_SHUTDOWN_SECS}"
        ));
    }
    if args.tool_timeout_secs < 1 {
        return Err("`--tool-timeout-secs` must be >= 1".into());
    }
    Ok(())
}

/// Build the `[[mcp.servers]]` entry and any required `allowed_domains` entry for `zword`.
fn build_server_config(
    args: &SetupArgs,
    binary: Option<&Path>,
    store: Option<&Path>,
    import_roots: &[PathBuf],
) -> Result<(McpServerConfig, Option<DomainPattern>), String> {
    if args.tool_timeout_secs < 1 {
        return Err("`--tool-timeout-secs` must be >= 1".into());
    }

    if let Some(url) = &args.http {
        if args.allow_path_open {
            return Err("`--allow-path-open` cannot be used with `--http`".into());
        }
        if args.policy_out.is_some() {
            return Err(
                "`--policy-out` applies to sandboxed stdio mode (omit `--http` to generate a stdio policy)"
                    .into(),
            );
        }
        let trimmed = url.trim();
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("invalid `--http` URL {trimmed:?}: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "`--http` URL must use http or https, got {:?}",
                parsed.scheme()
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("`--http` URL must not embed credentials; use `--token-env`".into());
        }
        let host = url_host(trimmed)
            .ok_or_else(|| format!("cannot extract host from `--http` URL {trimmed:?}"))?;
        let domain = DomainPattern::try_from(host.to_string())
            .map_err(|e| format!("invalid host {host:?} in `--http` URL: {e}"))?;
        let token_env = args.token_env.trim();
        let cfg = McpServerConfig {
            name: args.name.clone(),
            transport: McpTransport::StreamableHttp,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: Some(trimmed.to_string()),
            token_env: (!token_env.is_empty()).then(|| token_env.to_string()),
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: args.codemode,
            tool_timeout_secs: Some(args.tool_timeout_secs),
        };
        cfg.validate()?;
        return Ok((cfg, Some(domain)));
    }

    validate_stdio_bounds(args)?;
    let bin = binary.ok_or("stdio setup requires a resolved `zword-mcp` binary")?;
    let store = store.ok_or("stdio setup requires a resolved store directory")?;
    for root in import_roots {
        if paths_overlap(store, root) {
            return Err(format!(
                "store ({}) and import root ({}) must not overlap",
                store.display(),
                root.display()
            ));
        }
    }

    let bin_str = bin
        .to_str()
        .ok_or("zword-mcp binary path must be valid UTF-8")?
        .to_string();
    let store_str = store
        .to_str()
        .ok_or("zword store path must be valid UTF-8")?
        .to_string();

    let mut cli_args = vec!["--store".to_string(), store_str];
    for root in import_roots {
        let root_str = root
            .to_str()
            .ok_or("zword import-root path must be valid UTF-8")?
            .to_string();
        cli_args.push("--import-root".to_string());
        cli_args.push(root_str);
    }
    if args.allow_path_open {
        cli_args.push("--allow-path-open".to_string());
    }
    cli_args.push("--tools".to_string());
    cli_args.push(args.tools.trim().to_string());
    cli_args.push("--call-budget-ms".to_string());
    cli_args.push(args.call_budget_ms.to_string());
    cli_args.push("--max-output-bytes".to_string());
    cli_args.push(args.max_output_bytes.to_string());
    if args.idle_shutdown_secs > 0 {
        cli_args.push("--idle-shutdown-secs".to_string());
        cli_args.push(args.idle_shutdown_secs.to_string());
    }
    if !args.allow_local_session {
        cli_args.push("--no-local-session".to_string());
    }

    let cfg = McpServerConfig {
        name: args.name.clone(),
        transport: McpTransport::Stdio,
        command: Some(bin_str),
        args: cli_args,
        env: BTreeMap::new(),
        url: None,
        token_env: None,
        auth: None,
        oauth: None,
        allowed_tools: None,
        denied_tools: None,
        codemode: args.codemode,
        tool_timeout_secs: Some(args.tool_timeout_secs),
    };
    cfg.validate()?;
    Ok((cfg, None))
}

/// Merge `server` (and optional `allowed_domain`) into `existing`, refusing to replace a different
/// entry with the same name unless `force` is true.
fn merge_mcp_policy(
    existing: Option<McpPolicy>,
    server: McpServerConfig,
    allowed_domain: Option<DomainPattern>,
    force: bool,
) -> Result<(McpPolicy, &'static str), String> {
    let mut policy = existing.unwrap_or_default();
    policy.enabled = true;
    if let Some(domain) = allowed_domain {
        if !policy.allowed_domains.contains(&domain) {
            policy.allowed_domains.push(domain);
        }
    }
    let action = if let Some(slot) = policy.servers.iter_mut().find(|s| s.name == server.name) {
        let same = toml::to_string(slot).ok() == toml::to_string(&server).ok();
        if same {
            "unchanged"
        } else if force {
            *slot = server;
            "updated"
        } else {
            return Err(format!(
                "MCP server '{}' already exists with different settings; re-run with `--force` to replace it",
                server.name
            ));
        }
    } else {
        policy.servers.push(server);
        "added"
    };
    policy.validate()?;
    Ok((policy, action))
}

/// Serialize `policy` into a standalone Bee MCP TOML file (`[mcp]` + `[[mcp.servers]]`).
fn render_mcp_toml(policy: &McpPolicy) -> Result<String, String> {
    #[derive(Serialize)]
    struct McpFile<'a> {
        mcp: &'a McpPolicy,
    }
    let body = toml::to_string_pretty(&McpFile { mcp: policy })
        .map_err(|e| format!("failed to serialize MCP config: {e}"))?;
    Ok(format!(
        "# Bee MCP configuration (managed with `bee zword setup`).\n\
         # Reference from ~/.config/bee/config.toml under `[mcp] config = \"mcp.toml\"`,\n\
         # or pass `--mcp-config <path>` to `bee repl` / `bee run` / `bee acp`.\n\n\
         {body}"
    ))
}

/// Render a complete, least-privilege, zero-egress Bee sandbox policy TOML for `zword-mcp`.
pub fn render_zword_policy(
    zword_mcp_bin: &Path,
    zword_cli_bin: Option<&Path>,
    store: &Path,
    import_roots: &[PathBuf],
    read_project: bool,
) -> Result<String, String> {
    let mcp_str = zword_mcp_bin
        .to_str()
        .ok_or("zword-mcp path must be valid UTF-8")?;
    let store_str = store
        .to_str()
        .ok_or("zword store path must be valid UTF-8")?;

    let mut fs_lines = Vec::new();
    if read_project {
        fs_lines.push("\":project_root\" = \"read\"".to_string());
    }
    fs_lines.push(format!(
        "{} = \"write\"",
        toml::Value::String(store_str.to_string())
    ));
    for root in import_roots {
        let root_str = root
            .to_str()
            .ok_or("import-root path must be valid UTF-8")?;
        if root_str == store_str {
            continue;
        }
        fs_lines.push(format!(
            "{} = \"read\"",
            toml::Value::String(root_str.to_string())
        ));
    }

    let mut exec_entries = vec![format!(
        "    {},",
        toml::Value::String(format!("!{mcp_str}"))
    )];
    if let Some(cli) = zword_cli_bin {
        let cli_str = cli.to_str().ok_or("zword CLI path must be valid UTF-8")?;
        if cli_str != mcp_str {
            exec_entries.push(format!(
                "    {},",
                toml::Value::String(format!("!{cli_str}"))
            ));
        }
    }

    let rendered = format!(
        "# Least-privilege Bee sandbox policy for Zword reverse engineering.\n\
         # Generated by `bee zword policy`. Zero network egress; binaries are inode-pinned (`!`).\n\
         # Note: `zword-mcp` re-execs itself for worker isolation, which the same `!` pin covers.\n\n\
         [policy]\n\
         name = \"zword\"\n\
         description = \"Sandboxed binary reverse engineering with Zword (no network egress)\"\n\
         mode = \"enforce\"\n\n\
         [policy.filesystem]\n\
         {}\n\n\
         [policy.exec]\n\
         allow = [\n\
         {}\n\
         ]\n\n\
         [policy.network]\n\
         allow = []\n\n\
         [policy.exfiltration]\n\
         enabled = false\n\
         sensitive_paths = [\"~/.ssh\", \"~/.aws\", \"~/.gnupg\", \"~/.config/gcloud\"]\n",
        fs_lines.join("\n"),
        exec_entries.join("\n"),
    );

    // Self-check against `bee-core` so we never emit an unparseable policy.
    bee_core::Policy::from_toml(&rendered)
        .map_err(|e| format!("internal error: generated policy failed validation: {e}"))?;
    Ok(rendered)
}

fn create_dir_private(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path)
        .map_err(|e| format!("failed to create directory {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to set 0700 on {}: {e}", path.display()))?;
    }
    Ok(())
}

fn write_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut file =
        fs::File::create(&tmp).map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to replace {}: {e}", path.display())
    })
}

fn extract_zword_args(args: &[String]) -> (Option<String>, Vec<String>, bool, Option<String>) {
    let mut store = None;
    let mut import_roots = Vec::new();
    let mut allow_path_open = false;
    let mut tools = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                if let Some(val) = args.get(i + 1) {
                    store = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--import-root" => {
                if let Some(val) = args.get(i + 1) {
                    import_roots.push(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--tools" => {
                if let Some(val) = args.get(i + 1) {
                    tools = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--allow-path-open" => {
                allow_path_open = true;
            }
            other => {
                if let Some(v) = other.strip_prefix("--store=") {
                    store = Some(v.to_string());
                } else if let Some(v) = other.strip_prefix("--import-root=") {
                    import_roots.push(v.to_string());
                } else if let Some(v) = other.strip_prefix("--tools=") {
                    tools = Some(v.to_string());
                }
            }
        }
        i += 1;
    }
    (store, import_roots, allow_path_open, tools)
}

fn load_configured_zword(
    mcp_path: &Path,
    server_name: &str,
) -> Option<(McpPolicy, McpServerConfig)> {
    let policy = McpPolicy::from_path(mcp_path).ok()?;
    let srv = policy
        .servers
        .iter()
        .find(|s| s.name == server_name)
        .cloned()?;
    Some((policy, srv))
}

fn cmd_setup(cwd: &Path, flags: &Flags, args: SetupArgs) -> ExitCode {
    let (mcp_path, mcp_wired_in_config) = match default_mcp_config_path(cwd, flags) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{CMD} setup: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    let (binary, store, import_roots) = if args.http.is_some() {
        (None, None, Vec::new())
    } else {
        let bin = match resolve_executable(args.binary.as_deref(), "zword-mcp") {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{CMD} setup: {e}");
                return ExitCode::from(EX_USAGE);
            }
        };
        let store = match &args.store {
            Some(s) => resolve_abs(s, cwd),
            None => match default_data_dir() {
                Ok(d) => d.join("store"),
                Err(e) => {
                    eprintln!("{CMD} setup: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            },
        };
        let roots: Vec<PathBuf> = if !args.import_roots.is_empty() {
            args.import_roots
                .iter()
                .map(|r| resolve_abs(r, cwd))
                .collect()
        } else if args.allow_path_open {
            Vec::new()
        } else {
            match default_data_dir() {
                Ok(d) => vec![d.join("samples")],
                Err(e) => {
                    eprintln!("{CMD} setup: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            }
        };
        (Some(bin), Some(store), roots)
    };

    let (server, allowed_domain) =
        match build_server_config(&args, binary.as_deref(), store.as_deref(), &import_roots) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{CMD} setup: {e}");
                return ExitCode::from(EX_USAGE);
            }
        };

    let existing = if mcp_path.exists() {
        match McpPolicy::from_path(&mcp_path) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!(
                    "{CMD} setup: existing MCP config {} is invalid: {e}",
                    mcp_path.display()
                );
                return ExitCode::from(EX_USAGE);
            }
        }
    } else {
        None
    };

    let (merged, action) = match merge_mcp_policy(existing, server, allowed_domain, args.force) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{CMD} setup: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    let mcp_toml = match render_mcp_toml(&merged) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{CMD} setup: {e}");
            return ExitCode::from(EX_IOERR);
        }
    };

    let policy_toml = match (&args.policy_out, &binary, &store) {
        (Some(_), Some(bin), Some(st)) => {
            match render_zword_policy(bin, None, st, &import_roots, args.read_project) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("{CMD} setup: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            }
        }
        _ => None,
    };

    if let Some(policy_path) = &args.policy_out {
        if policy_path.exists() && !args.force && !args.dry_run {
            eprintln!(
                "{CMD} setup: refusing to overwrite existing policy {} (pass `--force`)",
                policy_path.display()
            );
            return ExitCode::from(EX_USAGE);
        }
    }

    if args.dry_run {
        println!("[dry-run] MCP config ({action}): {}", mcp_path.display());
        if let Some(st) = &store {
            println!("[dry-run] store dir (0700): {}", st.display());
        }
        for root in &import_roots {
            println!("[dry-run] import-root dir: {}", root.display());
        }
        println!("\n--- {} ---\n{}", mcp_path.display(), mcp_toml);
        if let (Some(policy_path), Some(policy_text)) = (&args.policy_out, &policy_toml) {
            println!("--- {} ---\n{}", policy_path.display(), policy_text);
        }
        return ExitCode::SUCCESS;
    }

    if let Some(st) = &store {
        if let Err(e) = create_dir_private(st) {
            eprintln!("{CMD} setup: {e}");
            return ExitCode::from(EX_IOERR);
        }
    }
    for root in &import_roots {
        if let Err(e) = fs::create_dir_all(root) {
            eprintln!(
                "{CMD} setup: failed to create import root {}: {e}",
                root.display()
            );
            return ExitCode::from(EX_IOERR);
        }
    }
    if let Err(e) = write_file_atomic(&mcp_path, &mcp_toml) {
        eprintln!("{CMD} setup: {e}");
        return ExitCode::from(EX_IOERR);
    }
    if let (Some(policy_path), Some(policy_text)) = (&args.policy_out, &policy_toml) {
        if let Err(e) = write_file_atomic(policy_path, policy_text) {
            eprintln!("{CMD} setup: {e}");
            return ExitCode::from(EX_IOERR);
        }
    }

    println!(
        "Configured Zword MCP server '{}' ({action}) in {}",
        args.name,
        mcp_path.display()
    );
    if let Some(st) = &store {
        println!("  store      : {}", st.display());
    }
    for root in &import_roots {
        println!("  import-root: {}", root.display());
    }
    if let Some(policy_path) = &args.policy_out {
        println!("  policy     : {}", policy_path.display());
    }
    if !cfg!(feature = "mcp") {
        println!(
            "\nNote: this `bee` binary was built without `--features mcp`.\n\
             Rebuild with `cargo build --features mcp` (or `--features full`) to connect MCP servers."
        );
    }
    if !mcp_wired_in_config {
        let config_file = default_config_dir()
            .map(|d| d.join("config.toml"))
            .unwrap_or_else(|_| PathBuf::from("~/.config/bee/config.toml"));
        println!(
            "\nEnable this MCP config in {}:\n\
               [mcp]\n\
               config = {:?}\n\
             Or pass `--mcp-config {}` on each session command.",
            config_file.display(),
            mcp_path.display().to_string(),
            mcp_path.display()
        );
    }
    if args.http.is_none() && args.policy_out.is_none() {
        println!(
            "\nRun `bee zword policy` to print an inode-pinned, zero-egress sandbox policy for this setup."
        );
    }
    ExitCode::SUCCESS
}

fn inspect_binary(explicit: Option<&Path>, fallback_name: &str) -> BinaryInfo {
    let resolved = match explicit {
        Some(p) => fs::canonicalize(p).ok().filter(|c| is_executable_file(c)),
        None => find_on_path(fallback_name).and_then(|p| fs::canonicalize(p).ok()),
    };
    match resolved {
        Some(path) => BinaryInfo {
            found: true,
            version: probe_version(&path),
            pin: read_pin(&path),
            path: Some(path.display().to_string()),
        },
        None => BinaryInfo {
            found: false,
            path: None,
            version: None,
            pin: None,
        },
    }
}

fn installed_skill_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let path = home
        .join(".claude")
        .join("skills")
        .join("zword")
        .join("SKILL.md");
    Some(path)
}

fn cmd_status(
    cwd: &Path,
    flags: &Flags,
    binary: Option<&Path>,
    cli_binary: Option<&Path>,
    server_name: &str,
    json_out: bool,
) -> ExitCode {
    let mcp_path_res = default_mcp_config_path(cwd, flags);
    let configured_pair = mcp_path_res.as_ref().ok().and_then(|(p, _)| {
        load_configured_zword(p, server_name).map(|(pol, srv)| (p.clone(), pol, srv))
    });

    let effective_mcp_bin = binary.map(Path::to_path_buf).or_else(|| {
        configured_pair
            .as_ref()
            .and_then(|(_, _, srv)| srv.command.as_deref())
            .map(PathBuf::from)
    });

    let zword_mcp = inspect_binary(effective_mcp_bin.as_deref(), "zword-mcp");
    let zword_cli = inspect_binary(cli_binary, "zword");

    let configured = configured_pair.map(|(mcp_path, policy, srv)| {
        let (store, import_roots, allow_path_open, tools_catalog) = extract_zword_args(&srv.args);
        let store_exists = store.as_deref().map(|s| Path::new(s).is_dir());
        let transport = match srv.transport {
            McpTransport::Stdio => "stdio",
            McpTransport::Sse => "sse",
            McpTransport::StreamableHttp => "streamable_http",
        };
        ConfiguredZword {
            mcp_config: mcp_path.display().to_string(),
            server_name: srv.name.clone(),
            transport: transport.to_string(),
            command_or_url: srv.command.clone().or_else(|| srv.url.clone()),
            store,
            import_roots,
            allow_path_open,
            tools_catalog,
            codemode: srv.codemode,
            tool_timeout_secs: srv.effective_tool_timeout(&policy).as_secs(),
            store_exists,
        }
    });

    let skill_path = installed_skill_path();
    let skill_installed = skill_path.as_deref().is_some_and(Path::is_file);

    let mut notes = Vec::new();
    if !cfg!(feature = "mcp") {
        notes.push(
            "this bee binary was built without `--features mcp`; rebuild with `--features mcp` (or `full`) to connect zword-mcp".into(),
        );
    }
    if !zword_mcp.found {
        notes.push(
            "`zword-mcp` not found on PATH; install Zword from https://github.com/jlgore/zword"
                .into(),
        );
    }
    if configured.is_none() {
        notes.push(format!(
            "no MCP server named '{server_name}' configured yet; run `bee zword setup`"
        ));
    }
    if !skill_installed {
        notes.push(
            "optional: install the zword agent skill with `cp -r skills/zword ~/.claude/skills/`"
                .into(),
        );
    }

    let report = StatusReport {
        mcp_feature_compiled: cfg!(feature = "mcp"),
        zword_mcp,
        zword_cli,
        configured,
        skill_installed,
        skill_path: skill_path.map(|p| p.display().to_string()),
        notes,
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize StatusReport")
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "MCP feature : {}",
        if report.mcp_feature_compiled {
            "enabled"
        } else {
            "disabled (rebuild with --features mcp)"
        }
    );
    match &report.zword_mcp.path {
        Some(p) => {
            let ver = report.zword_mcp.version.as_deref().unwrap_or("unknown");
            let pin = report
                .zword_mcp
                .pin
                .map(|fp| format!(" (dev={}, ino={})", fp.dev, fp.ino))
                .unwrap_or_default();
            println!("zword-mcp   : {p} [{ver}]{pin}");
        }
        None => println!("zword-mcp   : missing"),
    }
    match &report.zword_cli.path {
        Some(p) => {
            let ver = report.zword_cli.version.as_deref().unwrap_or("unknown");
            println!("zword CLI   : {p} [{ver}]");
        }
        None => println!("zword CLI   : missing (optional)"),
    }
    match &report.configured {
        Some(c) => {
            println!(
                "MCP config  : {} (server '{}')",
                c.mcp_config, c.server_name
            );
            println!(
                "Transport   : {} (timeout={}s, codemode={})",
                c.transport, c.tool_timeout_secs, c.codemode
            );
            if let Some(st) = &c.store {
                let exists = if c.store_exists == Some(true) {
                    "exists"
                } else {
                    "missing"
                };
                println!("Store       : {st} ({exists})");
            }
            if !c.import_roots.is_empty() {
                println!("Import roots: {}", c.import_roots.join(", "));
            } else if c.allow_path_open {
                println!("Path access : --allow-path-open (bounded by Bee sandbox policy)");
            }
            if let Some(cat) = &c.tools_catalog {
                println!("Tools       : {cat}");
            }
        }
        None => println!("MCP config  : not configured"),
    }
    println!(
        "Skill       : {}",
        if report.skill_installed {
            "installed (~/.claude/skills/zword/SKILL.md)"
        } else {
            "not installed"
        }
    );
    for note in &report.notes {
        println!("Note        : {note}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
fn cmd_policy(
    cwd: &Path,
    flags: &Flags,
    binary: Option<&Path>,
    cli_binary: Option<&Path>,
    include_cli: bool,
    store_flag: Option<&Path>,
    import_roots_flag: &[PathBuf],
    read_project: bool,
    server_name: &str,
) -> ExitCode {
    let configured = default_mcp_config_path(cwd, flags)
        .ok()
        .and_then(|(p, _)| load_configured_zword(&p, server_name));
    let (cfg_cmd, cfg_store, cfg_roots) = match &configured {
        Some((_, srv)) => {
            let (st, roots, _, _) = extract_zword_args(&srv.args);
            (
                srv.command.as_deref().map(PathBuf::from),
                st.map(PathBuf::from),
                roots.into_iter().map(PathBuf::from).collect::<Vec<_>>(),
            )
        }
        None => (None, None, Vec::new()),
    };

    let effective_bin = binary.map(Path::to_path_buf).or(cfg_cmd);
    let zword_mcp_bin = match resolve_executable(effective_bin.as_deref(), "zword-mcp") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{CMD} policy: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };

    let zword_cli_bin = if include_cli || cli_binary.is_some() {
        match resolve_executable(cli_binary, "zword") {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("{CMD} policy: {e}");
                return ExitCode::from(EX_USAGE);
            }
        }
    } else {
        None
    };

    let store = match store_flag.map(|p| resolve_abs(p, cwd)).or(cfg_store) {
        Some(s) => s,
        None => match default_data_dir() {
            Ok(d) => d.join("store"),
            Err(e) => {
                eprintln!("{CMD} policy: {e}");
                return ExitCode::from(EX_USAGE);
            }
        },
    };

    let import_roots: Vec<PathBuf> = if !import_roots_flag.is_empty() {
        import_roots_flag
            .iter()
            .map(|r| resolve_abs(r, cwd))
            .collect()
    } else if !cfg_roots.is_empty() {
        cfg_roots
    } else {
        match default_data_dir() {
            Ok(d) => vec![d.join("samples")],
            Err(_) => Vec::new(),
        }
    };

    match render_zword_policy(
        &zword_mcp_bin,
        zword_cli_bin.as_deref(),
        &store,
        &import_roots,
        read_project,
    ) {
        Ok(toml) => {
            print!("{toml}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{CMD} policy: {e}");
            ExitCode::from(EX_USAGE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_setup_args() -> SetupArgs {
        SetupArgs {
            name: DEFAULT_SERVER_NAME.into(),
            binary: None,
            store: None,
            import_roots: Vec::new(),
            allow_path_open: false,
            tools: DEFAULT_TOOLS_CATALOG.into(),
            call_budget_ms: DEFAULT_CALL_BUDGET_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            idle_shutdown_secs: DEFAULT_IDLE_SHUTDOWN_SECS,
            allow_local_session: false,
            tool_timeout_secs: DEFAULT_TOOL_TIMEOUT_SECS,
            codemode: false,
            http: None,
            token_env: DEFAULT_HTTP_TOKEN_ENV.into(),
            policy_out: None,
            read_project: false,
            force: false,
            dry_run: false,
        }
    }

    #[test]
    fn stdio_server_config_has_expected_flags_and_defaults() {
        let args = default_setup_args();
        let bin = Path::new("/usr/local/bin/zword-mcp");
        let store = Path::new("/var/data/zword/store");
        let roots = vec![PathBuf::from("/var/data/zword/samples")];

        let (cfg, domain) = build_server_config(&args, Some(bin), Some(store), &roots).unwrap();
        assert!(domain.is_none());
        assert_eq!(cfg.name, "zword");
        assert_eq!(cfg.transport, McpTransport::Stdio);
        assert_eq!(cfg.command.as_deref(), Some("/usr/local/bin/zword-mcp"));
        assert_eq!(cfg.tool_timeout_secs, Some(120));
        assert!(!cfg.codemode);
        assert_eq!(
            cfg.args,
            vec![
                "--store",
                "/var/data/zword/store",
                "--import-root",
                "/var/data/zword/samples",
                "--tools",
                "compact",
                "--call-budget-ms",
                "5000",
                "--max-output-bytes",
                "65536",
                "--idle-shutdown-secs",
                "600",
                "--no-local-session",
            ]
        );
    }

    #[test]
    fn stdio_refuses_overlapping_store_and_import_root() {
        let args = default_setup_args();
        let bin = Path::new("/usr/local/bin/zword-mcp");
        let err = build_server_config(
            &args,
            Some(bin),
            Some(Path::new("/data/zword")),
            &[PathBuf::from("/data/zword/samples")],
        )
        .unwrap_err();
        assert!(err.contains("must not overlap"), "{err}");

        let err2 = build_server_config(
            &args,
            Some(bin),
            Some(Path::new("/data/zword/store")),
            &[PathBuf::from("/data/zword")],
        )
        .unwrap_err();
        assert!(err2.contains("must not overlap"), "{err2}");
    }

    #[test]
    fn http_server_config_sets_domain_and_token_env_and_refuses_allow_path_open() {
        let mut args = default_setup_args();
        args.http = Some("http://127.0.0.1:8765/mcp".into());
        args.codemode = true;

        let (cfg, domain) = build_server_config(&args, None, None, &[]).unwrap();
        assert_eq!(cfg.transport, McpTransport::StreamableHttp);
        assert_eq!(cfg.url.as_deref(), Some("http://127.0.0.1:8765/mcp"));
        assert_eq!(cfg.token_env.as_deref(), Some("ZWORD_MCP_HTTP_TOKEN"));
        assert!(cfg.codemode);
        assert_eq!(domain, Some(DomainPattern::Exact("127.0.0.1".into())));

        args.allow_path_open = true;
        let err = build_server_config(&args, None, None, &[]).unwrap_err();
        assert!(err.contains("--allow-path-open"), "{err}");
    }

    #[test]
    fn http_refuses_embedded_credentials() {
        let mut args = default_setup_args();
        args.http = Some("http://user:pass@127.0.0.1:8765/mcp".into());
        let err = build_server_config(&args, None, None, &[]).unwrap_err();
        assert!(err.contains("credentials"), "{err}");
    }

    #[test]
    fn merge_preserves_other_servers_and_guards_existing_entry() {
        let other = McpServerConfig {
            name: "linear".into(),
            transport: McpTransport::StreamableHttp,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: Some("https://mcp.linear.app/mcp".into()),
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };
        let existing = McpPolicy {
            enabled: true,
            allowed_domains: vec![DomainPattern::Exact("mcp.linear.app".into())],
            servers: vec![other],
            ..Default::default()
        };

        let args = default_setup_args();
        let (srv1, _) = build_server_config(
            &args,
            Some(Path::new("/usr/local/bin/zword-mcp")),
            Some(Path::new("/tmp/zw-store")),
            &[PathBuf::from("/tmp/zw-samples")],
        )
        .unwrap();

        let (merged, action) = merge_mcp_policy(Some(existing), srv1.clone(), None, false).unwrap();
        assert_eq!(action, "added");
        assert_eq!(merged.servers.len(), 2);

        // Identical re-run is idempotent.
        let (merged2, action2) = merge_mcp_policy(Some(merged), srv1, None, false).unwrap();
        assert_eq!(action2, "unchanged");

        // Changing settings without --force fails closed.
        let mut args2 = default_setup_args();
        args2.tools = "core,apple".into();
        let (srv2, _) = build_server_config(
            &args2,
            Some(Path::new("/usr/local/bin/zword-mcp")),
            Some(Path::new("/tmp/zw-store")),
            &[PathBuf::from("/tmp/zw-samples")],
        )
        .unwrap();
        let err = merge_mcp_policy(Some(merged2.clone()), srv2.clone(), None, false).unwrap_err();
        assert!(err.contains("--force"), "{err}");

        let (merged3, action3) = merge_mcp_policy(Some(merged2), srv2, None, true).unwrap();
        assert_eq!(action3, "updated");
        assert_eq!(merged3.servers.len(), 2);

        // Serialized TOML round-trips cleanly through McpPolicy::from_path.
        let rendered = render_mcp_toml(&merged3).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.toml");
        fs::write(&path, &rendered).unwrap();
        let parsed = McpPolicy::from_path(&path).unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.servers.len(), 2);
        assert_eq!(parsed.servers[1].tool_timeout_secs, Some(120));
    }

    #[test]
    fn rendered_policy_is_valid_zero_egress_and_inode_pinned() {
        let toml = render_zword_policy(
            Path::new("/usr/local/bin/zword-mcp"),
            Some(Path::new("/usr/local/bin/zword")),
            Path::new("/home/analyst/.local/share/bee/zword/store"),
            &[PathBuf::from("/home/analyst/samples")],
            true,
        )
        .unwrap();
        let pol = bee_core::Policy::from_toml(&toml).unwrap();
        assert_eq!(pol.name, "zword");
        assert!(pol.network.allow.is_empty());
        assert_eq!(
            pol.exec.allow,
            vec!["!/usr/local/bin/zword-mcp", "!/usr/local/bin/zword"]
        );
        assert_eq!(
            pol.filesystem.get(":project_root"),
            Some(&bee_core::Access::Read)
        );
        assert_eq!(
            pol.filesystem
                .get("/home/analyst/.local/share/bee/zword/store"),
            Some(&bee_core::Access::Write)
        );
        assert_eq!(
            pol.filesystem.get("/home/analyst/samples"),
            Some(&bee_core::Access::Read)
        );
    }
}
