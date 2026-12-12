//! `bee plugin` — inspect and try Tier 1 script plugins (MOON-373).
//!
//! - `bee plugin list [--json]` shows every plugin a session in this directory would load, and
//!   every plugin directory that would not load, with the reason.
//! - `bee plugin validate <dir>` checks one plugin directory: manifest, name, `uses`, and that
//!   `main.ts` compiles.
//! - `bee plugin test <name> [--input JSON]` runs a plugin once on the host with its `uses` tools,
//!   the same way a session runs it, and prints the result.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use serde_json::{json, Value};

use bee::plugins::{self, Origin, Plugin};

use crate::app::session::{EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee plugin";

#[derive(Args, Debug)]
pub struct PluginArgs {
    #[command(subcommand)]
    pub action: PluginAction,
}

#[derive(Subcommand, Debug)]
pub enum PluginAction {
    /// Show the plugins a session here would load, and the ones that would not load.
    List {
        /// One JSON object per line.
        #[arg(long)]
        json: bool,
    },
    /// Check one plugin directory (tool.toml + its entry script).
    Validate {
        /// The plugin's directory.
        dir: PathBuf,
    },
    /// Run a plugin once with its `uses` tools on the host, and print the result.
    Test {
        /// The plugin's name, as `list` prints it.
        name: String,
        /// The arguments, as a JSON object. Default: {}.
        #[arg(long)]
        input: Option<String>,
    },
}

fn effect(p: &Plugin) -> &'static str {
    use bee::tools::runtime::EffectClass::*;
    match p.effect {
        PureRead => "read",
        ConvergentWrite => "convergent write",
        IdempotentAppend => "idempotent append",
        ExternalEffect => "external effect",
        SessionControl => "session control",
    }
}

fn row(p: &Plugin) -> Value {
    json!({
        "name": p.name, "origin": p.origin.label(), "dir": p.dir, "effect": effect(p),
        "uses": p.uses, "description": p.description,
    })
}

pub fn main(args: PluginArgs) -> ExitCode {
    match args.action {
        PluginAction::List { json } => list(json),
        PluginAction::Validate { dir } => validate(dir),
        PluginAction::Test { name, input } => test(&name, input.as_deref()),
    }
}

fn cwd() -> Option<PathBuf> {
    std::env::current_dir().ok()
}

fn list(as_json: bool) -> ExitCode {
    let (plugins, problems) = plugins::discover(cwd().as_deref());
    if as_json {
        for p in &plugins {
            println!("{}", row(p));
        }
        for p in &problems {
            println!("{}", json!({"dir": p.dir, "error": p.reason}));
        }
    } else {
        if plugins.is_empty() && problems.is_empty() {
            println!(
                "No plugins. Add one under {} or ./.bee/plugins/<name>/ (tool.toml + main.ts).",
                plugins::user_dir()
                    .map(|d| format!("{}/<name>/", d.display()))
                    .unwrap_or_else(|| "~/.config/bee/plugins/<name>/".into())
            );
        }
        for p in &plugins {
            println!(
                "{}  [{}, {}]  uses: {}\n    {}\n    {}",
                p.name,
                p.origin.label(),
                effect(p),
                if p.uses.is_empty() {
                    "(none)".to_string()
                } else {
                    p.uses.join(", ")
                },
                p.description,
                p.dir.display()
            );
        }
        for p in &problems {
            println!("NOT LOADED  {}\n    {}", p.dir.display(), p.reason);
        }
    }
    if problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn validate(dir: PathBuf) -> ExitCode {
    // A directory under ./.bee/plugins is validated as the project plugin it would load as.
    let in_project = cwd()
        .and_then(|c| plugins::project_dir(&c).canonicalize().ok())
        .zip(dir.canonicalize().ok())
        .is_some_and(|(root, d)| d.starts_with(root));
    let origin = if in_project {
        Origin::Project
    } else {
        Origin::User
    };
    match plugins::load(&dir, origin) {
        Ok(p) => {
            println!(
                "ok: `{}` ({}), uses: {}",
                p.name,
                effect(&p),
                if p.uses.is_empty() {
                    "(none)".into()
                } else {
                    p.uses.join(", ")
                }
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{CMD} validate: {}: {e}", dir.display());
            ExitCode::from(1)
        }
    }
}

fn test(name: &str, input: Option<&str>) -> ExitCode {
    let (plugins, _) = plugins::discover(cwd().as_deref());
    let Some(plugin) = plugins.into_iter().find(|p| p.name == name) else {
        eprintln!("{CMD} test: no plugin named `{name}` (see `bee plugin list`)");
        return ExitCode::from(EX_USAGE);
    };
    let arguments: Value = match input.map(serde_json::from_str).transpose() {
        Ok(v) => v.unwrap_or_else(|| json!({})),
        Err(e) => {
            eprintln!("{CMD} test: --input is not JSON: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let builtin: Vec<String> = plugin
        .uses
        .iter()
        .filter(|u| !u.starts_with("mcp__"))
        .cloned()
        .collect();
    let skipped: Vec<&String> = plugin
        .uses
        .iter()
        .filter(|u| u.starts_with("mcp__"))
        .collect();
    if !skipped.is_empty() {
        eprintln!(
            "note: MCP tools are not connected here; calls to {} will be refused",
            skipped
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    eprintln!("note: runs on the host without kernel enforcement, like `bee run --host`");
    let mut registry = bee::tools::registry_for(&builtin, None);
    registry.insert(Box::new(plugins::PluginTool::new(plugin)));
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{CMD} test: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    let call = bee::provider::ToolCall {
        id: "plugin-test".into(),
        name: name.into(),
        arguments,
        signature: None,
    };
    let result = rt.block_on(registry.execute(&call, &bee::Sandbox::host(vec![])));
    println!("{}", result.content);
    if let Some(d) = &result.data {
        if !d.is_string() {
            eprintln!("data: {d}");
        }
    }
    if result.is_error {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
