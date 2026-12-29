//! `bee plugin` — inspect and try Tier 1 script plugins (MOON-373).
//!
//! - `bee plugin list [--json]` shows every plugin a session in this directory would load, and
//!   every plugin directory that would not load, with the reason.
//! - `bee plugin validate <dir>` checks one plugin directory: manifest, name, `uses`, and that
//!   `main.ts` compiles.
//! - `bee plugin test <name> [--input JSON]` runs a plugin once on the host with its `uses` tools,
//!   the same way a session runs it, and prints the result.
//!
//! Agent-authored candidates (MOON-374), proposed with `tool_create` scope "candidate":
//!
//! - `bee plugin candidates [--json]` lists them, with their script and, when one would replace an
//!   active plugin, the diff.
//! - `bee plugin promote <name> [--id ID] [--replace]` makes one an active user plugin.
//! - `bee plugin reject <name> [--id ID]` drops one revision, or every revision of the name.
//! - `bee plugin remove <name>` sets an active user plugin aside under `.removed/`.
//!
//! Tier 2 subprocess plugins (MOON-375) in a repository's `.bee/plugins/` load only once approved:
//!
//! - `bee plugin approve <dir> [--revoke]` shows what the plugin runs and asks for, and records
//!   approval of that exact content (any change to its files needs approving again).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use serde_json::{json, Value};

use bee::plugins::{self, candidates, subprocess, Origin, Plugin, Runtime};
use bee::safe_text::safe_line;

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
    /// Check one plugin directory: tool.toml, and its entry script or subprocess command.
    Validate {
        /// The plugin's directory.
        dir: PathBuf,
    },
    /// Run a plugin once on the host (a script with its `uses` tools, or a subprocess command) and
    /// print the result.
    Test {
        /// The plugin's name, as `list` prints it.
        name: String,
        /// The arguments, as a JSON object. Default: {}.
        #[arg(long)]
        input: Option<String>,
    },
    /// List the tools agents proposed with `tool_create` scope "candidate".
    Candidates {
        /// One JSON object per line.
        #[arg(long)]
        json: bool,
    },
    /// Make a candidate an active user plugin, loaded by later sessions.
    Promote {
        name: String,
        /// The revision to promote. Default: the newest.
        #[arg(long)]
        id: Option<String>,
        /// Move an active plugin of the same name aside under `.removed/` instead of refusing.
        #[arg(long)]
        replace: bool,
    },
    /// Drop a candidate revision, or every revision of the name.
    Reject {
        name: String,
        #[arg(long)]
        id: Option<String>,
    },
    /// Set an active user plugin aside under `.removed/` (move it back to restore it).
    Remove { name: String },
    /// Allow a repository's subprocess plugin to load, pinned to its current content.
    Approve {
        /// The plugin's directory under `.bee/plugins/`.
        dir: PathBuf,
        /// Withdraw the approval instead.
        #[arg(long)]
        revoke: bool,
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
    let mut r = json!({
        "name": p.name, "origin": p.origin.label(), "dir": p.dir, "effect": effect(p),
        "uses": p.uses, "description": p.description,
        "runtime": if p.is_script() { plugins::RUNTIME } else { subprocess::RUNTIME },
    });
    if let Runtime::Subprocess(s) = &p.runtime {
        r["command"] = json!(s.command);
    }
    r
}

/// What a plugin calls: its `uses`, or a subprocess plugin's command.
fn calls(p: &Plugin) -> String {
    match &p.runtime {
        Runtime::Subprocess(s) => format!("runs: {}", safe_line(&s.command.join(" "))),
        Runtime::Script if p.uses.is_empty() => "uses: (none)".to_string(),
        Runtime::Script => format!("uses: {}", p.uses.join(", ")),
    }
}

fn approve(dir: &std::path::Path, revoke: bool) -> ExitCode {
    // Revoking needs no plugin: the repository may have broken or deleted it.
    if revoke {
        return match subprocess::set_approval(dir, None) {
            Ok(path) => {
                println!(
                    "revoked approval of {} in {}",
                    dir.display(),
                    path.display()
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail("approve", &e),
        };
    }
    // A symlink would approve its target while showing this name; discovery refuses it anyway.
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return fail(
            "approve",
            &format!(
                "{} is a symlink; approve the real directory",
                safe_line(&dir.display().to_string())
            ),
        );
    }
    let shown = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    // Loaded as the operator's own would be, so an unapproved project plugin can be inspected.
    let plugin = match plugins::load(dir, Origin::User) {
        Ok(p) => p,
        Err(e) => return fail("approve", &format!("{}: {e}", dir.display())),
    };
    let Runtime::Subprocess(spec) = &plugin.runtime else {
        return fail(
            "approve",
            "only subprocess plugins need approving; script plugins add no capability",
        );
    };
    println!("`{}` ({})", safe_line(&plugin.name), effect(&plugin));
    println!("  {}", calls(&plugin));
    let r = &spec.requires;
    for (path, access) in &r.filesystem {
        println!("  asks for filesystem {access:?}: {}", safe_line(path));
    }
    for e in &r.exec {
        println!("  asks to exec: {}", safe_line(e));
    }
    for n in &r.net {
        println!("  asks for network: {}", safe_line(n));
    }
    println!(
        "  approval covers every file in {} (fingerprint {}), not files outside it the command \
         reaches",
        safe_line(&shown.display().to_string()),
        spec.fingerprint
    );
    match subprocess::set_approval(dir, Some(&spec.fingerprint)) {
        Ok(path) => {
            println!(
                "approved `{}` in {}",
                safe_line(&plugin.name),
                path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail("approve", &e),
    }
}

pub fn main(args: PluginArgs) -> ExitCode {
    match args.action {
        PluginAction::List { json } => list(json),
        PluginAction::Validate { dir } => validate(dir),
        PluginAction::Test { name, input } => test(&name, input.as_deref()),
        PluginAction::Candidates { json } => with_root(|root| candidates(root, json)),
        PluginAction::Promote { name, id, replace } => {
            with_root(
                |root| match candidates::promote(root, &name, id.as_deref(), replace) {
                    Ok(done) => {
                        println!("promoted `{name}` to {}", done.plugin_dir.display());
                        if let Some(r) = done.replaced {
                            println!("the plugin it replaced is at {}", r.display());
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail("promote", &e),
                },
            )
        }
        PluginAction::Reject { name, id } => {
            with_root(
                |root| match candidates::reject(root, &name, id.as_deref()) {
                    Ok(n) => {
                        println!("rejected {n} revision(s) of `{name}`");
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail("reject", &e),
                },
            )
        }
        PluginAction::Approve { dir, revoke } => approve(&dir, revoke),
        PluginAction::Remove { name } => with_root(|root| match candidates::remove(root, &name) {
            Ok(to) => {
                println!("removed `{name}`; it is now at {}", to.display());
                ExitCode::SUCCESS
            }
            Err(e) => fail("remove", &e),
        }),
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
                "No plugins. Add one under {} or ./.bee/plugins/<name>/ (tool.toml with main.ts, or tool.toml with runtime = \"subprocess\").",
                plugins::user_dir()
                    .map(|d| format!("{}/<name>/", d.display()))
                    .unwrap_or_else(|| "~/.config/bee/plugins/<name>/".into())
            );
        }
        for p in &plugins {
            println!(
                "{}  [{}, {}]  {}\n    {}\n    {}",
                p.name,
                p.origin.label(),
                effect(p),
                calls(p),
                // Project plugin text comes from the repository.
                safe_line(&p.description),
                safe_line(&p.dir.display().to_string())
            );
        }
        for p in &problems {
            println!(
                "NOT LOADED  {}\n    {}",
                safe_line(&p.dir.display().to_string()),
                safe_line(&p.reason)
            );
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
            println!("ok: `{}` ({}), {}", p.name, effect(&p), calls(&p));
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

fn fail(what: &str, e: &str) -> ExitCode {
    eprintln!("{CMD} {what}: {e}");
    ExitCode::from(1)
}

fn with_root(f: impl FnOnce(&std::path::Path) -> ExitCode) -> ExitCode {
    match plugins::user_dir() {
        Some(root) => f(&root),
        None => fail("", "no plugin directory: set HOME or XDG_CONFIG_HOME"),
    }
}

fn candidates(root: &std::path::Path, as_json: bool) -> ExitCode {
    let all = candidates::list(root);
    if all.is_empty() && !as_json {
        println!("No candidates. Agents propose them with tool_create scope \"candidate\".");
    }
    for c in &all {
        let active = plugins::load(&root.join(&c.name), Origin::User).ok();
        if as_json {
            let mut row = json!({
                "name": c.name, "id": c.id, "dir": c.dir, "fixture": c.fixture,
                "replaces_active": active.is_some(),
            });
            match &c.plugin {
                Ok(p) => {
                    row["effect"] = json!(effect(p));
                    row["uses"] = json!(p.uses);
                    row["description"] = json!(p.description);
                }
                Err(e) => row["error"] = json!(e),
            }
            println!("{row}");
            continue;
        }
        println!("{}  {}", safe_line(&c.name), safe_line(&c.id));
        let p = match &c.plugin {
            Ok(p) => p,
            Err(e) => {
                println!(
                    "    DOES NOT LOAD: {}\n    {}",
                    safe_line(e),
                    safe_line(&c.dir.display().to_string())
                );
                continue;
            }
        };
        println!(
            "    [{}]  uses: {}\n    {}\n    {}",
            effect(p),
            if p.uses.is_empty() {
                "(none)".to_string()
            } else {
                p.uses.join(", ")
            },
            safe_line(&p.description),
            safe_line(&c.dir.display().to_string())
        );
        if !c.fixture.is_empty() {
            let inputs: Vec<String> = c
                .fixture
                .iter()
                .map(|v| safe_line(&v.to_string()).into_owned())
                .collect();
            println!("    tested on: {}", inputs.join(", "));
        }
        match &active {
            Some(a) => {
                println!(
                    "    replaces the active plugin at {}:",
                    safe_line(&a.dir.display().to_string())
                );
                // The manifest too: parameters, uses or the timeout can change alone.
                // What is on disk, whatever kind of plugin it is.
                let manifest = |p: &Plugin| {
                    std::fs::read_to_string(p.dir.join(plugins::MANIFEST)).unwrap_or_default()
                };
                if !a.is_script() {
                    println!("    the active plugin is a subprocess plugin: {}", calls(a));
                }
                let diff = format!(
                    "{}{}",
                    unified_diff("tool.toml", &manifest(a), &manifest(p)),
                    unified_diff("main.ts", &a.source, &p.source)
                );
                for line in diff.lines() {
                    println!("    {}", safe_line(line));
                }
            }
            None => {
                for line in p.source.lines() {
                    println!("    | {}", safe_line(line));
                }
            }
        }
        println!(
            "    promote: bee plugin promote {} --id {}{}",
            safe_line(&c.name),
            safe_line(&c.id),
            if active.is_some() { " --replace" } else { "" }
        );
    }
    ExitCode::SUCCESS
}

/// Pure-Rust line-level unified diff (LCS-based for clean minimal hunks, falling back to full
/// replacement if line count is very large).
fn unified_diff(label: &str, before: &str, after: &str) -> String {
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut out = format!("--- a/{label}\n+++ b/{label}\n");
    if old_lines.is_empty() && new_lines.is_empty() {
        return out;
    }

    out.push_str(&format!(
        "@@ -1,{} +1,{} @@\n",
        old_lines.len(),
        new_lines.len()
    ));

    // Bound DP table size so adversarial inputs cannot blow memory or CPU.
    const MAX_LCS_CELLS: usize = 200_000;
    if old_lines.len().saturating_mul(new_lines.len()) <= MAX_LCS_CELLS {
        let m = old_lines.len();
        let n = new_lines.len();
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if old_lines[i] == new_lines[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if old_lines[i] == new_lines[j] {
                out.push(' ');
                out.push_str(old_lines[i]);
                out.push('\n');
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push('-');
                out.push_str(old_lines[i]);
                out.push('\n');
                i += 1;
            } else {
                out.push('+');
                out.push_str(new_lines[j]);
                out.push('\n');
                j += 1;
            }
        }
        while i < m {
            out.push('-');
            out.push_str(old_lines[i]);
            out.push('\n');
            i += 1;
        }
        while j < n {
            out.push('+');
            out.push_str(new_lines[j]);
            out.push('\n');
            j += 1;
        }
    } else {
        for l in old_lines {
            out.push('-');
            out.push_str(l);
            out.push('\n');
        }
        for l in new_lines {
            out.push('+');
            out.push_str(l);
            out.push('\n');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn plugin_diff_shows_changes_from_active_to_proposed_source() {
        assert_eq!(
            super::unified_diff("main.ts", "shared\nbefore", "shared\nafter"),
            "--- a/main.ts\n+++ b/main.ts\n@@ -1,2 +1,2 @@\n shared\n-before\n+after\n"
        );
    }
}
