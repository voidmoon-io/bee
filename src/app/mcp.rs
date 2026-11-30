//! `bee mcp` — the operator's side of remote MCP sign-in (MOON-333).
//!
//! Sign-in is an operator action, never the agent's: `login` is the only place bee opens a browser
//! or listens for an OAuth redirect, and no session can reach it. `logout` removes a stored sign-in;
//! `status` lists the configured servers and their auth state without printing any token.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};

use bee::mcp::oauth::{self, AuthStore};
use bee::{set_non_dumpable, McpPolicy, McpServerConfig};

use crate::app::config::{self, Flags};
use crate::app::session::{EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee mcp";
/// How long `login` waits for the browser to come back.
const LOGIN_WAIT: Duration = Duration::from_secs(300);

#[derive(Args, Debug)]
pub struct McpArgs {
    /// An explicit configuration file, outranking discovered user configuration.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// The MCP configuration file (default: `[mcp] config` from the user configuration).
    #[arg(long, global = true)]
    pub mcp_config: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: McpCmd,
}

#[derive(Subcommand, Debug)]
pub enum McpCmd {
    /// Sign in to a remote MCP server configured with `auth = "oauth"`: discover its authorization
    /// server, register a client if none is configured, open the browser, and store the tokens.
    Login {
        /// The `[[mcp.servers]]` name.
        server: String,
        /// Print the sign-in URL instead of opening a browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// Remove a server's stored sign-in.
    Logout {
        /// The `[[mcp.servers]]` name.
        server: String,
    },
    /// List the configured MCP servers and their auth state. Never prints a token.
    Status,
}

fn load_policy(args: &McpArgs) -> Result<McpPolicy, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let flags = Flags {
        config: args.config.clone(),
        mcp_config: args.mcp_config.clone(),
        ..Flags::default()
    };
    let path = config::resolve_mcp_config(&cwd, &flags)
        .map_err(|e| e.to_string())?
        .ok_or(
            "no MCP configuration: set `[mcp] config = \"…\"` in ~/.config/bee/config.toml or \
             pass --mcp-config",
        )?;
    McpPolicy::from_path(&path).map_err(|e| e.to_string())
}

fn find<'a>(policy: &'a McpPolicy, name: &str) -> Result<&'a McpServerConfig, String> {
    policy
        .servers
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| {
            let names: Vec<&str> = policy.servers.iter().map(|s| s.name.as_str()).collect();
            format!(
                "no MCP server named '{name}' (configured: {})",
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                }
            )
        })
}

/// Ask the desktop to open `url`. Best effort: the URL is always printed as well.
fn open_browser(url: &str) -> bool {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    std::process::Command::new(opener)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

pub fn main(args: McpArgs) -> ExitCode {
    if let Err(e) = set_non_dumpable() {
        eprintln!("{CMD}: warning: could not set non-dumpable: {e}");
    }
    let policy = match load_policy(&args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{CMD}: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let auth_dir = oauth::default_auth_dir();

    match &args.cmd {
        McpCmd::Status => {
            if policy.servers.is_empty() {
                println!("no MCP servers configured");
            }
            for s in &policy.servers {
                let target = match (&s.url, &s.command) {
                    (Some(url), _) => url.clone(),
                    (None, Some(cmd)) => cmd.clone(),
                    (None, None) => String::new(),
                };
                println!(
                    "{}  {}  {}",
                    s.name,
                    target,
                    oauth::describe_auth(s, auth_dir.as_deref())
                );
            }
            ExitCode::SUCCESS
        }
        McpCmd::Logout { server } => {
            let cfg = match find(&policy, server) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{CMD}: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            };
            let Some(dir) = auth_dir else {
                eprintln!("{CMD}: cannot locate the state directory (set XDG_STATE_HOME or HOME)");
                return ExitCode::from(EX_IOERR);
            };
            match AuthStore::new(dir).remove(&cfg.name) {
                Ok(true) => {
                    eprintln!(
                        "{CMD}: removed the stored sign-in for '{}'. Tokens already issued stay \
                         valid until they expire or are revoked at the provider.",
                        cfg.name
                    );
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("{CMD}: '{}' had no stored sign-in", cfg.name);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{CMD}: cannot remove the sign-in for '{}': {e}", cfg.name);
                    ExitCode::from(EX_IOERR)
                }
            }
        }
        McpCmd::Login { server, no_browser } => {
            let cfg = match find(&policy, server) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{CMD}: {e}");
                    return ExitCode::from(EX_USAGE);
                }
            };
            if !cfg.uses_oauth() {
                eprintln!(
                    "{CMD}: '{}' is not configured with `auth = \"oauth\"`; nothing to sign in to",
                    cfg.name
                );
                return ExitCode::from(EX_USAGE);
            }
            let Some(dir) = auth_dir else {
                eprintln!("{CMD}: cannot locate the state directory (set XDG_STATE_HOME or HOME)");
                return ExitCode::from(EX_IOERR);
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("{CMD}: cannot start the async runtime: {e}");
                    return ExitCode::from(EX_SOFTWARE);
                }
            };
            let no_browser = *no_browser;
            let mut show = |url: &str| {
                if no_browser || !open_browser(url) {
                    eprintln!("Open this URL in a browser to sign in:\n\n  {url}\n");
                } else {
                    eprintln!(
                        "Opened the browser to sign in. If it did not open, visit:\n\n  {url}\n"
                    );
                }
                eprintln!(
                    "Waiting up to {}s for the sign-in to finish…",
                    LOGIN_WAIT.as_secs()
                );
            };
            let store = AuthStore::new(dir);
            match runtime.block_on(oauth::login(cfg, &policy, &store, LOGIN_WAIT, &mut show)) {
                Ok(summary) => {
                    eprintln!(
                        "{CMD}: signed in to '{}' via {}{}; credentials stored in {}",
                        cfg.name,
                        summary.authorization_server,
                        if summary.registered_client {
                            " (registered a new client)"
                        } else {
                            ""
                        },
                        summary.credential_file.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{CMD}: sign-in to '{}' failed: {e}", cfg.name);
                    ExitCode::from(EX_SOFTWARE)
                }
            }
        }
    }
}
