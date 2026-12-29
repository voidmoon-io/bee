//! Operator commands share the journal's verified projections and controls.
use super::{PathBuf, WorkflowStore};
use bee_orchestrator::journal::Journal;
use serde_json::{json, Value};
use std::io::{self, Write};

#[derive(clap::Subcommand, Debug)]
pub enum Command {
    /// Retire intermediate history for up to 256 terminal runs through this ID.
    Compact {
        journal: PathBuf,
        #[arg(long)]
        through: i64,
    },
    /// Print a completed PsychoScript return value as JSON. May contain private data.
    Result { journal: PathBuf, run: i64 },
    /// Print one recorded stage effect result. May contain private tool output.
    StageResult {
        journal: PathBuf,
        run: String,
        attempt: i64,
        ordinal: i64,
    },
    /// Inspect a trusted journal read-only. Prints ordered receipts without payloads.
    Timeline {
        journal: PathBuf,
        /// Subscription run number, or stage run ID with --stages.
        run: String,
        #[arg(long)]
        stages: bool,
        /// Inspect a session.sqlite3 file using its session ID.
        #[arg(long, conflicts_with = "stages")]
        session: bool,
    },
    /// List up to 256 verified runs without arguments or results.
    Runs {
        journal: PathBuf,
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long)]
        active: bool,
    },
    /// Stream committed metadata as JSON lines. Resume after the last cursor.
    Events {
        journal: PathBuf,
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long)]
        run: Option<i64>,
        #[arg(long)]
        follow: bool,
    },
    /// Show up to 256 installed versions and workflow names.
    Deployments {
        journal: PathBuf,
        #[arg(long, default_value_t = 0)]
        after: u32,
    },
    /// Park an observer before its next effect. Deadlines keep advancing.
    Pause { journal: PathBuf, run: i64 },
    /// Release a paused observer for its owning dispatcher.
    Resume { journal: PathBuf, run: i64 },
    /// Cancel an observer and its child workflows.
    Cancel { journal: PathBuf, run: i64 },
    /// Resolve an interrupted stage with a verified JSON receipt on stdin.
    ReconcileStage {
        #[arg(long)]
        checkpoint_dir: PathBuf,
        run: String,
        sequence: i64,
        /// Confirm there was no external effect and authorize a fresh attempt.
        #[arg(long)]
        no_effect: bool,
    },
    /// Settle an uncertain tool claim using a verified JSON result on stdin.
    Reconcile {
        journal: PathBuf,
        run: i64,
        sequence: u64,
    },
}

impl Command {
    pub async fn execute(self) -> Result<(), Box<dyn std::error::Error>> {
        let value = match self {
            Self::Compact { journal, through } => {
                let count = WorkflowStore::control(&journal, true, |db| db.compact(through))?;
                json!({"compacted":count})
            }
            Self::StageResult {
                journal,
                run,
                attempt,
                ordinal,
            } => Journal::open_read_only(&journal)?.stage_result(&run, attempt, ordinal)?,
            Self::Result { journal, run } => {
                let state = Journal::open_read_only(&journal)?.inspect(run)?;
                let bee_orchestrator::Effect::Complete(value) = state.effect()? else {
                    return Err(format!("run {run} has no completed value").into());
                };
                value.clone()
            }
            Self::Timeline {
                journal,
                run,
                session: true,
                ..
            } => {
                use bee::session::durable::{store, SessionId};
                store::timeline(&journal, &SessionId(run)).map_err(|e| e.to_string())?
            }
            Self::Timeline {
                journal,
                run,
                stages,
                ..
            } => {
                let db = Journal::open_read_only(&journal)?;
                if stages {
                    db.stage_timeline(&run)?.ok_or("unknown stage run")?
                } else {
                    db.timeline(
                        run.parse()
                            .map_err(|_| "expected a numeric subscription run or --stages")?,
                    )?
                }
            }
            Self::Runs {
                journal,
                after,
                active,
            } => Value::Array(Journal::open_read_only(&journal)?.runs(after, active)?),
            Self::Deployments { journal, after } => {
                Value::Array(Journal::open_read_only(&journal)?.deployments(after)?)
            }
            Self::Events {
                journal,
                mut after,
                run,
                follow,
            } => {
                let db = Journal::open_read_only(&journal)?;
                let mut changes =
                    follow.then(|| bee::workflow::service::JournalChanges::new(&journal));
                let mut out = io::stdout().lock();
                loop {
                    let page = db.events(after, run)?;
                    for event in &page {
                        if let Err(e) = writeln!(out, "{event}").and_then(|_| out.flush()) {
                            if e.kind() == io::ErrorKind::BrokenPipe {
                                return Ok(());
                            }
                            return Err(e.into());
                        }
                        after = event["cursor"].as_i64().ok_or("invalid event cursor")?;
                    }
                    if page.len() < 256 {
                        let Some(watcher) = &mut changes else {
                            return Ok(());
                        };
                        watcher.changed().await;
                    }
                }
            }
            Self::Pause { journal, run } => control(journal, run, Journal::pause)?,
            Self::Resume { journal, run } => control(journal, run, Journal::resume)?,
            Self::Cancel { journal, run } => control(journal, run, Journal::cancel)?,
            Self::ReconcileStage {
                checkpoint_dir,
                run,
                sequence,
                no_effect,
            } => {
                let verified = if no_effect {
                    None
                } else {
                    Some(serde_json::from_str(&super::dispatch::bounded(
                        io::stdin().lock(),
                    )?)?)
                };
                WorkflowStore::open(checkpoint_dir)?.reconcile_stage(&run, sequence, verified)?;
                json!({"run":run,"reconciled":sequence,"retry":no_effect})
            }
            Self::Reconcile {
                journal,
                run,
                sequence,
            } => {
                let result = serde_json::from_str(&super::dispatch::bounded(io::stdin().lock())?)?;
                WorkflowStore::control(&journal, true, |db| db.reconcile(run, sequence, result))?;
                json!({"run":run,"reconciled":sequence})
            }
        };
        writeln!(io::stdout().lock(), "{value}")?;
        Ok(())
    }
}

fn control(
    path: PathBuf,
    run: i64,
    apply: fn(&mut Journal, i64) -> Result<(), bee_orchestrator::journal::Error>,
) -> Result<Value, Box<dyn std::error::Error>> {
    WorkflowStore::control(&path, false, |db| apply(db, run))?;
    Ok(json!({"run":run,"accepted":true}))
}
