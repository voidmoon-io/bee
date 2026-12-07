//! `bee harness` — operator-side inspection, diffing, rollback, and promotion of reversible
//! runtime harness-state revisions (MOON-353).
//!
//! Promotion (`Candidate` -> `Active`) lives exclusively here on the operator's side of the
//! boundary, never in the agent's tool surface. Every untrusted text field printed to the terminal
//! is sanitized through [`bee::safe_text`].

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Args, Subcommand};

use bee::harness_state::{
    format_diff, format_list, format_revision, AuthorKind, HarnessStateError, HarnessStateStore,
    RevisionStatus, TargetKind,
};
use bee::safe_text::{safe_block, safe_line};

use crate::app::session::{EX_IOERR, EX_USAGE};

const CMD: &str = "bee harness";

#[derive(Args, Debug)]
pub struct HarnessArgs {
    /// Harness-state store directory (default: `.bee/harness-state` under the current directory).
    #[arg(long, global = true)]
    pub dir: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: HarnessCmd,
}

#[derive(Subcommand, Debug)]
pub enum HarnessCmd {
    /// List recorded harness-state revisions.
    List {
        /// Filter by target kind (`note`, `skill`, `playbook_draft`).
        #[arg(long)]
        kind: Option<String>,
        /// Filter by status (`candidate`, `active`, `rolled_back`).
        #[arg(long)]
        status: Option<String>,
        /// Print the folded state view as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show metadata, diff, and content for one revision ID.
    Show {
        /// Revision ID as shown by `bee harness list`.
        id: String,
        /// Print the revision record as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the unified diff for one revision ID.
    Diff {
        /// Revision ID as shown by `bee harness list`.
        id: String,
    },
    /// Roll back a revision ID and restore its exact prior content.
    Rollback {
        /// Revision ID to roll back.
        id: String,
        /// Why this revision is being rolled back.
        #[arg(long)]
        reason: String,
    },
    /// Operator-only: promote a `candidate` revision to `active`.
    Promote {
        /// Candidate revision ID to promote.
        id: String,
        /// Optional operator note recorded beside the promotion event.
        #[arg(long)]
        note: Option<String>,
        /// Operator identity (defaults to `$USER` or `operator`).
        #[arg(long)]
        by: Option<String>,
    },
}

pub fn main(args: HarnessArgs) -> ExitCode {
    let store = HarnessStateStore::resolve(args.dir.as_deref());
    match args.cmd {
        HarnessCmd::List { kind, status, json } => {
            cmd_list(&store, kind.as_deref(), status.as_deref(), json)
        }
        HarnessCmd::Show { id, json } => cmd_show(&store, &id, json),
        HarnessCmd::Diff { id } => cmd_diff(&store, &id),
        HarnessCmd::Rollback { id, reason } => cmd_rollback(&store, &id, &reason),
        HarnessCmd::Promote { id, note, by } => cmd_promote(&store, &id, note.as_deref(), by),
    }
}

fn cmd_list(
    store: &HarnessStateStore,
    kind: Option<&str>,
    status: Option<&str>,
    json: bool,
) -> ExitCode {
    let kind_filter = match kind {
        Some(k) => match TargetKind::from_str(k) {
            Ok(parsed) => Some(parsed),
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_USAGE);
            }
        },
        None => None,
    };
    let status_filter = match status {
        Some(s) => match RevisionStatus::from_str(s) {
            Ok(parsed) => Some(parsed),
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_USAGE);
            }
        },
        None => None,
    };

    let view = match store.load_view() {
        Ok(v) => v,
        Err(e) => return print_err(e),
    };

    if json {
        match serde_json::to_string_pretty(&view) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_IOERR);
            }
        }
        return ExitCode::SUCCESS;
    }

    print!("{}", format_list(&view, kind_filter, status_filter));
    ExitCode::SUCCESS
}

fn cmd_show(store: &HarnessStateStore, id: &str, json: bool) -> ExitCode {
    let view = match store.load_view() {
        Ok(v) => v,
        Err(e) => return print_err(e),
    };
    let Some(rec) = view.find_revision(id) else {
        eprintln!("{CMD}: revision '{}' not found", safe_line(id));
        return ExitCode::from(EX_USAGE);
    };

    if json {
        match serde_json::to_string_pretty(rec) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{CMD}: {e}");
                return ExitCode::from(EX_IOERR);
            }
        }
        return ExitCode::SUCCESS;
    }

    print!("{}", format_revision(rec));
    ExitCode::SUCCESS
}

fn cmd_diff(store: &HarnessStateStore, id: &str) -> ExitCode {
    let view = match store.load_view() {
        Ok(v) => v,
        Err(e) => return print_err(e),
    };
    let Some(rec) = view.find_revision(id) else {
        eprintln!("{CMD}: revision '{}' not found", safe_line(id));
        return ExitCode::from(EX_USAGE);
    };
    print!("{}", format_diff(rec));
    ExitCode::SUCCESS
}

fn cmd_rollback(store: &HarnessStateStore, id: &str, reason: &str) -> ExitCode {
    match store.rollback(id, reason, AuthorKind::Operator) {
        Ok(out) => {
            let restored = match &out.restored_revision_id {
                Some(prev) => format!("restored prior revision {}", safe_line(prev)),
                None => "removed artifact (restored absent state)".to_string(),
            };
            println!(
                "rolled back {} ({}:{}) via {} — {}",
                safe_line(&out.target_revision_id),
                out.target_kind,
                safe_line(&out.name),
                safe_line(&out.rollback_event_id),
                restored
            );
            print!("{}", safe_block(&out.diff));
            ExitCode::SUCCESS
        }
        Err(e) => print_err(e),
    }
}

fn cmd_promote(
    store: &HarnessStateStore,
    id: &str,
    note: Option<&str>,
    by: Option<String>,
) -> ExitCode {
    let actor = by
        .or_else(|| std::env::var("USER").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "operator".to_string());
    match store.promote(id, &actor, note) {
        Ok(rec) => {
            println!(
                "promoted {} ({}:{}) to active by {}",
                safe_line(&rec.id),
                rec.target_kind,
                safe_line(&rec.name),
                safe_line(rec.promoted_by.as_deref().unwrap_or(&actor))
            );
            ExitCode::SUCCESS
        }
        Err(e) => print_err(e),
    }
}

fn print_err(err: HarnessStateError) -> ExitCode {
    eprintln!("{CMD}: {}", safe_line(&err.to_string()));
    match err {
        HarnessStateError::Refused(_)
        | HarnessStateError::NotFound(_)
        | HarnessStateError::Conflict(_) => ExitCode::from(EX_USAGE),
        HarnessStateError::Io(_) | HarnessStateError::CorruptLedger { .. } => {
            ExitCode::from(EX_IOERR)
        }
    }
}
