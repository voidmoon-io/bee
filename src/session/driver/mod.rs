//! Opt-in shared durable conversation driver. SQLite and the core have one serialized owner.
//! UI callbacks are observations of committed state; admission IDs survive process restarts.
use bee_orchestrator::session::budget;
mod codemode;
mod control;
mod conversation;
use bee_orchestrator::subscriptions::inbox::{self, CommittedFeed, CommittedSource};
pub use inbox::WorkflowEvents;
pub type WorkflowInbox<'a> = inbox::WorkflowInbox<'a, Session>;
pub type WorkflowInboxError = inbox::WorkflowInboxError<DriverError>;
pub(crate) mod delegation;
mod execution;
mod executor;
pub mod journal;
mod parallel;
mod presentation;
mod recovery;
mod retention;
mod storage;
mod types;

pub use budget::{Budget, Charge, Reservation};
pub use presentation::{exchange, run_episode, RunBinding};
pub use retention::Retention;
pub use types::{Limits, ParkedState, Report};

/// Optional diagnostics/fault-injection observer. Called on the storage owner thread;
/// implementations must not wait on session APIs or acknowledge external work.
pub trait Observer: Send + Sync {
    fn before_commit(&self, _commit: &core::Commit) {}
    fn committed(&self, _commit: &core::Commit) {}
    fn worker_committed(&self, _record: &core::store::journal::WorkerRecord) {}
}

use crate::evidence::EvidenceStore;
use crate::provider::{Conversation, Message, Model, Turn};
use crate::repl::ReplOutput;
use crate::session::durable::{self as core, store::Submission, *};
use crate::tools::{ToolRegistry, ToolResult};
use crate::transcript::{EpisodeStatus, RecordedCall, TranscriptTurn};
use crate::Sandbox;
use futures_util::StreamExt;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use types::{Active, Input, Journal, Step};

#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error(transparent)]
    Provider(#[from] crate::provider::ModelError),
    #[error(transparent)]
    Core(#[from] core::Error),
    #[error(transparent)]
    Store(#[from] core::store::StoreError),
    #[error(transparent)]
    Adapter(#[from] crate::tools::durable::AdapterError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("workflow decision interrupted: {0}")]
    Workflow(#[from] crate::orchestration::RuntimeError),
    #[error("session storage owner stopped; reopen the session")]
    StorageClosed,
    #[error("durable session configuration changed; reopen with compatible current configuration")]
    Incompatible,
    #[error("session driver was interrupted; reopen before continuing")]
    Interrupted,
    #[error("submission cancelled; interrupted effects may have an unknown outcome")]
    Cancelled,
    #[error("submission deadline exceeded")]
    Expired,
    #[error("submission call budget exhausted")]
    BudgetExhausted,
    #[error("unresolved operation {0}: old executor/result could not be reconciled; no tool was replayed")]
    Unresolved(u64),
    #[error("{0}")]
    Refused(String),
    /// Bee's executable changed under the session. Unlike a refusal this leaves the submission
    /// active: nothing about the request is wrong, and it resumes once bee is restarted.
    #[error(transparent)]
    BinaryReplaced(#[from] crate::binary::Replaced),
    /// Provider returned a long `429 Retry-After` window and the session parked durably in SQLite
    /// (MOON-348). Like `BinaryReplaced`, this leaves the submission active so `--resume` resumes
    /// from the uncommitted model turn once `now >= resume_after_ms`.
    #[error(
        "provider {provider} rate-limited; session parked until {resume_after_ms}ms ({reason})"
    )]
    Parked {
        resume_after_ms: u64,
        provider: String,
        reason: String,
    },
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
pub fn fingerprint(value: &impl serde::Serialize) -> Result<String, DriverError> {
    use sha2::{Digest, Sha256};
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}
pub fn request_id() -> Result<String, DriverError> {
    let mut bytes = [0u8; 16];
    bee_userspace::hardening::fill_random_bytes(&mut bytes)
        .map_err(|error| DriverError::Refused(error.to_string()))?;
    Ok(format!("{:032x}", u128::from_le_bytes(bytes)))
}

struct Control {
    id: String,
    input: Input,
}

/// A durable conversation's size against the limit past which it takes no new submissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationSize {
    pub bytes: u64,
    pub limit: u64,
}

/// Why a full session refuses a submission, and what to do instead.
fn conversation_full_reason(bytes: u64, limit: u64) -> String {
    format!(
        "this session's conversation is full ({} of {} MiB); it takes no new submissions. \
         Durable sessions are not compacted yet, so start a new session (a new --session-dir \
         and --session-id) to continue",
        bytes / (1024 * 1024),
        limit / (1024 * 1024)
    )
}

/// Clock source returning milliseconds since the Unix epoch. Used by tests to drive durable
/// deadlines and quota-park windows deterministically without wall-clock sleeps.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

// Only subscribers need a replay buffer. Keep it under the feed lock so a slow
// subscriber can reconnect while the driver is waiting on a model or tool.
struct SessionFeed {
    feed: CommittedFeed,
    replay: Option<Vec<Message>>,
}
impl SessionFeed {
    fn commit(&mut self, messages: &[Message]) {
        if let Some(replay) = &mut self.replay {
            replay.extend_from_slice(&messages[replay.len()..]);
        }
        self.feed.commit(messages);
    }

    fn subscribe(&self, after: usize) -> Result<WorkflowEvents, DriverError> {
        self.feed
            .subscribe(self.replay.as_deref().unwrap_or_default(), after)
            .ok_or_else(|| DriverError::Refused("workflow cursor exceeds session history".into()))
    }
}

/// Shared by the driver and UI. Sending a control queues it; only the driver's acknowledgement
/// means it was durably admitted. The bounded queue rejects overload rather than dropping input.
pub struct Session {
    files: crate::tools::files::FileObservationCache,
    events: Arc<Mutex<SessionFeed>>,
    driver: tokio::sync::Mutex<Driver>,
    controls: mpsc::Sender<Control>,
    current: tokio::sync::watch::Sender<Option<String>>,
    resume: Option<String>,
    evidence: EvidenceStore,
}
#[async_trait::async_trait]
impl CommittedSource for Session {
    type Error = DriverError;
    async fn source(&self) -> String {
        self.events
            .lock()
            .expect("session feed")
            .feed
            .source()
            .into()
    }
    async fn subscribe(&self, after: usize) -> Result<WorkflowEvents, DriverError> {
        {
            let events = self.events.lock().expect("session feed");
            if events.replay.is_some() {
                return events.subscribe(after);
            }
        }
        let driver = self.driver.lock().await;
        let mut events = self.events.lock().expect("session feed");
        let position = events.feed.activity().borrow().position;
        events.replay.get_or_insert_with(|| {
            driver
                .journal
                .as_ref()
                .map_or_else(Vec::new, |j| j.conversation.messages[..position].to_vec())
        });
        events.subscribe(after)
    }
}
impl Session {
    /// Watch committed counts without copying message bodies to a second store.
    pub async fn activity(
        &self,
    ) -> tokio::sync::watch::Receiver<bee_orchestrator::projection::Activity> {
        self.events.lock().expect("session feed").feed.activity()
    }
    pub async fn workflow_events(&self, after: usize) -> Result<WorkflowEvents, DriverError> {
        self.subscribe(after).await
    }
    pub async fn bind_workflows<'a>(
        &'a self,
        runtime: &'a crate::orchestration::Runtime,
    ) -> Result<WorkflowInbox<'a>, WorkflowInboxError> {
        WorkflowInbox::bind(self, runtime).await
    }

    pub async fn open(
        path: PathBuf,
        id: SessionId,
        compatibility: String,
        resume: Option<String>,
    ) -> Result<Arc<Self>, DriverError> {
        Self::open_observed(path, id, compatibility, resume, None).await
    }
    pub async fn open_observed(
        path: PathBuf,
        id: SessionId,
        compatibility: String,
        resume: Option<String>,
        observer: Option<Arc<dyn Observer>>,
    ) -> Result<Arc<Self>, DriverError> {
        Self::open_with_clock(path, id, compatibility, resume, observer, None).await
    }
    pub async fn open_with_clock(
        path: PathBuf,
        id: SessionId,
        compatibility: String,
        resume: Option<String>,
        observer: Option<Arc<dyn Observer>>,
        clock: Option<Clock>,
    ) -> Result<Arc<Self>, DriverError> {
        let evidence = EvidenceStore::for_session(path.join("evidence"), &id)?;
        let (storage, snapshot, activation, inbox, archived) =
            storage::Storage::open(path.clone(), id, observer.clone()).await?;
        let mut journal: Option<Journal> = snapshot
            .driver()
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        // v2 has no script stack; v2/v3 have no batch executors. Both default empty.
        if let Some(journal) = journal.as_mut().filter(|j| matches!(j.version, 2 | 3)) {
            journal.version = types::JOURNAL_VERSION;
        }
        match &mut journal {
            Some(journal) => journal.conversation.restore(archived)?,
            None if !archived.is_empty() => return Err(core::Error::InvalidSnapshot.into()),
            None => {}
        }
        if let Some(journal) = &journal {
            journal.validate(&snapshot, &inbox)?;
        } else if !snapshot.operations().is_empty() {
            return Err(DriverError::Incompatible);
        }
        if journal
            .as_ref()
            .is_some_and(|j| j.compatibility != compatibility)
        {
            return Err(DriverError::Incompatible);
        }
        if let Some(active) = journal.as_mut().and_then(|j| j.active.as_mut()) {
            active.budget.interrupt();
        }
        if let Some(journal) = journal.as_mut() {
            // Sessions from before the journal kept receipt IDs still have them in their entries.
            for entry in snapshot.entries() {
                if let Some(receipt) = &entry.result.receipt {
                    journal.commit_receipt(&receipt.id);
                }
            }
            evidence.admit_committed(&journal.receipts);
        }
        let resume = resume.or_else(|| unfinished(journal.as_ref(), &inbox).map(str::to_owned));
        let (controls, rx) = mpsc::channel(16);
        let wall_ms = clock.as_ref().map_or_else(now_ms, |c| c());
        let clock_epoch_ms = wall_ms
            .max(snapshot.observed_ms())
            .max(journal.as_ref().map_or(0, |j| j.observed_ms));
        let events = Arc::new(Mutex::new(SessionFeed {
            replay: None,
            feed: CommittedFeed::new(
                snapshot.session().0.clone(),
                journal
                    .as_ref()
                    .map_or(&[][..], |j| j.conversation.messages.as_slice()),
            ),
        }));
        let files = crate::tools::files::FileObservationCache::new();
        if let Some(j) = &journal {
            for (path, sha) in &j.files {
                files.record(path, sha.clone());
            }
        }
        let mut driver = Driver {
            files: files.clone(),
            program: None,
            path,
            observer,
            is_child: false,
            events: events.clone(),
            storage,
            state: State::open(snapshot, activation)?,
            journal,
            compatibility,
            inbox,
            controls: rx,
            evidence: evidence.clone(),
            interrupted: false,
            history_shown: false,
            replay_consumed: false,
            clock,
            clock_epoch_ms,
            clock_start: std::time::Instant::now(),
            retention: Retention::default(),
            quota_park: crate::config::QuotaParkConfig::default(),
            wait_on_park: false,
        };
        driver.apply(Event::Activate { now_ms: wall_ms }).await?;
        Ok(Arc::new(Self {
            files,
            events,
            driver: tokio::sync::Mutex::new(driver),
            controls,
            current: tokio::sync::watch::channel(None).0,
            resume,
            evidence,
        }))
    }
    /// Bind the operator-selected program before accepting the first submission.
    pub async fn install_program(
        &self,
        program: crate::workflow::program::Program,
    ) -> Result<(), String> {
        let mut driver = self.driver.lock().await;
        let root = driver.path.clone();
        let id = driver.state.committed().session().0.clone();
        let existing = driver.journal.is_some();
        let application = tokio::task::spawn_blocking(move || {
            crate::workflow::program::Application::open(root, program, Some(&id), existing)
        })
        .await
        .map_err(|e| e.to_string())??;
        driver.program = Some(Arc::new(application));
        Ok(())
    }
    /// The same tool surface and evidence namespace apply to every durable client.
    pub fn bind_tools(&self, registry: &mut ToolRegistry) {
        registry.enable_evidence(self.evidence());
        self.bind_files(registry);
    }

    fn bind_files(&self, registry: &mut ToolRegistry) {
        if !self.files.shared_with(&registry.deps().file_observations) {
            let mut deps = (**registry.deps()).clone();
            deps.file_observations = self.files.clone();
            registry.set_deps(Arc::new(deps));
        }
    }

    pub fn evidence(&self) -> EvidenceStore {
        self.evidence.clone()
    }
    /// Replace when finished submissions are pruned. The default suits real sessions.
    pub async fn set_retention(&self, retention: Retention) -> Result<(), DriverError> {
        if retention.keep >= retention.trigger || retention.trigger > MAX_OPERATIONS {
            return Err(DriverError::Refused("invalid retention".into()));
        }
        self.driver.lock().await.retention = retention;
        Ok(())
    }
    /// Configure durable quota-parking thresholds and whether the driver sleeps in-process
    /// (`wait_on_park = true`) or returns [`DriverError::Parked`] immediately (`false`, default).
    pub async fn set_quota_park(&self, config: crate::config::QuotaParkConfig, wait_on_park: bool) {
        let mut driver = self.driver.lock().await;
        driver.quota_park = config;
        driver.wait_on_park = wait_on_park;
    }
    /// Read the active submission's persisted quota-park state, if any.
    pub async fn parked_state(&self) -> Result<Option<ParkedState>, DriverError> {
        let driver = self.driver.lock().await;
        let Some(value) = driver.state.committed().driver() else {
            return Ok(None);
        };
        let journal: Journal = serde_json::from_value(value.clone())?;
        Ok(journal.active.and_then(|a| a.parked))
    }
    /// Read the committed milestone plan for `request` (finished or active), if any (MOON-335).
    pub async fn plan(&self, request: &str) -> Result<Option<crate::plan::Plan>, DriverError> {
        let driver = self.driver.lock().await;
        let Some(value) = driver.state.committed().driver() else {
            return Ok(None);
        };
        let journal: Journal = serde_json::from_value(value.clone())?;
        Ok(journal
            .finished
            .get(request)
            .and_then(|r| r.plan.clone())
            .or_else(|| {
                journal
                    .active
                    .filter(|a| a.request_id == request)
                    .and_then(|a| a.plan)
            }))
    }
    pub fn resume_request(&self) -> Option<&str> {
        self.resume.as_deref()
    }
    /// A pending admission takes precedence over an optional completed replay.
    pub fn resume_target(&self) -> Option<String> {
        let driver = self.driver.try_lock().ok()?;
        unfinished(driver.journal.as_ref(), &driver.inbox)
            .map(str::to_owned)
            .or_else(|| self.resume.clone().filter(|_| !driver.replay_consumed))
    }

    #[cfg(feature = "tui")]
    pub(crate) fn has_unfinished(&self) -> bool {
        self.driver
            .try_lock()
            .is_ok_and(|driver| unfinished(driver.journal.as_ref(), &driver.inbox).is_some())
    }

    /// How much of the conversation limit the session has used. Durable sessions are not compacted
    /// (docs/durable-sessions-plan.md), so a session that reaches the limit takes no new
    /// submissions. Waits for a running submission to end; call it between submissions.
    pub async fn conversation_size(&self) -> Result<ConversationSize, DriverError> {
        let driver = self.driver.lock().await;
        let bytes = match &driver.journal {
            Some(journal) => journal.conversation.total_bytes()?,
            None => 0,
        };
        Ok(ConversationSize {
            bytes,
            limit: driver.retention.conversation_bytes,
        })
    }
    /// Read accounting from the last acknowledged checkpoint, including after a failed run.
    pub async fn budget(&self, request: &str) -> Result<Option<Budget>, DriverError> {
        let driver = self.driver.lock().await;
        let Some(value) = driver.state.committed().driver() else {
            return Ok(None);
        };
        let journal: Journal = serde_json::from_value(value.clone())?;
        let mut budget = journal
            .finished
            .get(request)
            .map(|r| r.budget.clone())
            .or_else(|| {
                journal
                    .active
                    .filter(|a| a.request_id == request)
                    .map(|a| a.budget)
            });
        if driver.interrupted {
            if let Some(budget) = &mut budget {
                budget.interrupt();
            }
        }
        Ok(budget)
    }
    /// The committed record of a finished or interrupted submission, with every receipted call
    /// validated against its committed entry. Interrupted reports carry an infrastructure status.
    pub async fn partial_report(
        &self,
        request: &str,
        registry: &ToolRegistry,
    ) -> Result<Option<Report>, DriverError> {
        let driver = self.driver.lock().await;
        let snapshot = driver.state.committed();
        let Some(value) = snapshot.driver() else {
            return Ok(None);
        };
        let journal: Journal = serde_json::from_value(value.clone())?;
        let mut report = if let Some(report) = journal.finished.get(request) {
            report.clone()
        } else if let Some(active) = journal.active.filter(|a| a.request_id == request) {
            Report {
                request_id: active.request_id,
                cancelled: false,
                status: EpisodeStatus::InfraError {
                    detail: "interrupted submission; partial committed results".into(),
                },
                turns: active.turns,
                usage: active.usage,
                started_ms: active.started_ms,
                ended_ms: snapshot.observed_ms(),
                model_calls: active.model_calls,
                budget: active.budget,
                plan: active.plan,
                milestone_refills: active.milestone_refills,
            }
        } else {
            return Ok(None);
        };
        driver.validate_receipts(&report, registry)?;
        if driver.interrupted {
            report.budget.interrupt();
        }
        Ok(Some(report))
    }
    fn current_submission(&self) -> Result<String, DriverError> {
        self.current
            .borrow()
            .clone()
            .ok_or_else(|| DriverError::Refused("no active submission".into()))
    }
    pub fn steer(&self, text: String) -> Result<(), DriverError> {
        if text.len() > 16 * 1024 {
            return Err(DriverError::Refused("steering input exceeds 16 KiB".into()));
        }
        let parent = self.current_submission()?;
        self.send(Input::Steering { parent, text })
    }
    pub fn cancel(&self) -> Result<(), DriverError> {
        let parent = self.current_submission()?;
        self.send(Input::Cancel { parent })
    }
    #[cfg(feature = "acp")]
    pub(crate) async fn cancel_prompt(&self) -> Result<(), DriverError> {
        // ACP can receive cancellation before the prompt has acquired the driver.
        // The caller races this wait against that same turn's completion.
        let mut current = self.current.subscribe();
        let parent = current
            .wait_for(Option::is_some)
            .await
            .map_err(|_| DriverError::StorageClosed)?
            .clone()
            .expect("active request");
        self.controls
            .send(Control {
                id: request_id()?,
                input: Input::Cancel { parent },
            })
            .await
            .map_err(|_| DriverError::StorageClosed)
    }
    fn send(&self, input: Input) -> Result<(), DriverError> {
        self.controls
            .try_send(Control {
                id: request_id()?,
                input,
            })
            .map_err(|_| {
                DriverError::Refused(
                    "session control queue full or closed; input was not acknowledged".into(),
                )
            })
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &self,
        request: &str,
        text: Option<&str>,
        system: &str,
        limits: Limits,
        model: &dyn Model,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
    ) -> Result<(Report, Conversation), DriverError> {
        let mut driver = self.driver.lock().await;
        if driver.interrupted {
            return Err(DriverError::Interrupted);
        }
        if let Some(program) = &driver.program {
            program
                .check_tools(registry)
                .map_err(DriverError::Refused)?;
        }
        self.bind_files(registry);
        // Finish the previous handoff before a later report can replace it.
        driver.admit_observation().await?;
        let workflow_timeout = limits.tool_timeout_ms.div_ceil(1000).max(1);
        use bee_orchestrator::execution::{Command, Submission};
        let mut input = Submission::new(
            if text.is_some() {
                Command::Human
            } else {
                Command::Resume
            },
            driver
                .events
                .lock()
                .expect("session feed")
                .feed
                .source()
                .to_owned(),
        );
        input.request = Some(request.into());
        input.workspace = sandbox
            .policy_root()
            .or_else(|| sandbox.cwd())
            .map(Into::into);
        self.current.send_replace(Some(request.into()));
        let result = input
            .run(
                Box::pin(driver.run(
                    request, text, system, limits, model, registry, sandbox, output, hooks,
                )),
                |result| {
                    use bee_orchestrator::execution::Outcome;
                    match result {
                        Ok(_) => Outcome::Completed,
                        Err(DriverError::Parked { .. }) => Outcome::Waiting,
                        Err(DriverError::Unresolved(_)) => Outcome::Uncertain,
                        Err(DriverError::Refused(_) | DriverError::Incompatible) => {
                            Outcome::Refused
                        }
                        Err(
                            DriverError::Cancelled
                            | DriverError::Interrupted
                            | DriverError::BinaryReplaced(_),
                        ) => Outcome::Interrupted,
                        Err(_) => Outcome::Failed,
                    }
                },
            )
            .await;
        if let Err(error @ DriverError::Unresolved(_)) = &result {
            driver.report_unresolved_scripts(error, output);
        }
        if result.is_ok() && text.is_none() && self.resume_request() == Some(request) {
            driver.replay_consumed = true;
        }
        driver.interrupted = driver.interrupted
            && result.is_err()
            && !matches!(result, Err(DriverError::Parked { .. }));
        self.current.send_replace(None);
        while driver.controls.try_recv().is_ok() {
            output.error("input was not admitted: its submission already ended; submit it again");
        }
        // No workflow runs on history load. The submission has released its
        // leases, and this lock keeps the sandbox exclusive until drain ends.
        if let (Some(program), Ok((report, _))) = (&driver.program, &result) {
            driver.admit_observation().await?;
            if program.has_observers && report.publish_messages() {
                Box::pin(program.drain(
                    registry,
                    sandbox,
                    hooks.map_or(&[][..], |h| &h.hooks),
                    workflow_timeout,
                    |id, progress| {
                        let status = match progress {
                            crate::orchestration::Progress::Complete(_) => "completed",
                            crate::orchestration::Progress::Paused => "paused",
                            crate::orchestration::Progress::Waiting { .. } => "waiting",
                            crate::orchestration::Progress::Sleeping { .. } => "sleeping",
                        };
                        output.info(&format!("workflow {id} {status}"));
                    },
                ))
                .await
                .map_err(|e| {
                    DriverError::Refused(format!("workflow failed after submission commit: {e}"))
                })?;
            }
        }
        result
    }
}

/// The first path in a session directory that a tool under `policy` could write, if any. A session
/// directory a tool can write is not a record of what tools did. Decided with the kernel's own
/// matcher; `resolver` supplies `:project_root` and `~`. An observe-mode policy blocks nothing.
pub fn tool_writable_path(
    policy: &bee_core::Policy,
    dir: &std::path::Path,
    resolver: &dyn bee_core::Resolver,
) -> Result<Option<PathBuf>, String> {
    use std::os::unix::ffi::OsStrExt;
    if policy.mode == bee_core::Mode::Observe {
        return Ok(Some(dir.to_path_buf()));
    }
    let rules = policy
        .compile_filesystem(resolver)
        .map_err(|e| e.to_string())?;
    let default_deny = policy.denies_unmatched_writes();
    let evidence = dir.join("evidence");
    // Receipt names are digests; both extremes stand in for any suffix rule over hex.
    let mut candidates = vec![
        dir.to_path_buf(),
        dir.join("session.sqlite3"),
        dir.join("session.sqlite3-wal"),
        dir.join("session.sqlite3-shm"),
        dir.join("session.sqlite3-journal"),
        evidence.join(format!("{}.json", "0".repeat(64))),
        evidence.join(format!("{}.json", "f".repeat(64))),
        evidence,
    ];
    // Check concrete descendant grants as well as the generated names used by
    // segment, suffix and basename rules. A child may own its own observers.
    for rule in &rules {
        if let bee_core::FsPrimitive::Prefix { path, .. } = rule {
            let p = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
            if p.starts_with(dir) {
                candidates.push(p.to_owned());
            }
        }
    }
    for base in [
        dir.to_owned(),
        dir.join("child-0"),
        dir.join(format!("child-{}", "f".repeat(64))),
    ] {
        candidates.push(base.clone());
        for suffix in ["", "-wal", "-shm", "-journal"] {
            candidates.push(base.join(format!("session.sqlite3{suffix}")));
            candidates.push(base.join(format!(".session-events/journal.sqlite3{suffix}")));
        }
        candidates.push(base.join(".session-events"));
        candidates.push(base.join("evidence"));
        candidates.push(base.join(format!("evidence/{}.json", "0".repeat(64))));
    }
    for path in candidates {
        let writable = bee_userspace::filesystem_allows_write(
            &rules,
            default_deny,
            path.as_os_str().as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        if writable {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// A committed inbox admission can precede the first snapshot of its active turn.
fn unfinished<'a>(journal: Option<&'a Journal>, inbox: &'a [Submission]) -> Option<&'a str> {
    if let Some(active) = journal.and_then(|j| j.active.as_ref()) {
        return Some(&active.request_id);
    }
    inbox
        .iter()
        .find(|s| {
            journal.is_none_or(|j| !j.finished.contains_key(&s.request_id))
                && s.input["kind"] == "Submission"
        })
        .map(|s| s.request_id.as_str())
}

struct Driver {
    files: crate::tools::files::FileObservationCache,
    program: Option<Arc<crate::workflow::program::Application>>,
    is_child: bool,
    path: PathBuf,
    observer: Option<Arc<dyn Observer>>,
    events: Arc<Mutex<SessionFeed>>,
    storage: storage::Storage,
    state: State,
    journal: Option<Journal>,
    compatibility: String,
    inbox: Vec<Submission>,
    controls: mpsc::Receiver<Control>,
    evidence: EvidenceStore,
    interrupted: bool,
    history_shown: bool,
    replay_consumed: bool,
    clock: Option<Clock>,
    clock_epoch_ms: u64,
    clock_start: std::time::Instant,
    retention: Retention,
    quota_park: crate::config::QuotaParkConfig,
    wait_on_park: bool,
}
impl Report {
    fn publish_messages(&self) -> bool {
        !self.cancelled
            && matches!(
                self.status,
                EpisodeStatus::Completed
                    | EpisodeStatus::NoToolCalls
                    | EpisodeStatus::Captured { .. }
                    | EpisodeStatus::Finished { .. }
            )
    }
}

impl Driver {
    async fn admit_observation(&self) -> Result<(), DriverError> {
        let (Some(program), Some(journal)) = (&self.program, &self.journal) else {
            return Ok(());
        };
        let Some(boundary) = journal.observation else {
            return Ok(());
        };
        let messages = journal
            .conversation
            .conversation()
            .messages
            .get(..boundary.end)
            .ok_or_else(|| DriverError::Refused("invalid workflow message boundary".into()))?;
        program
            .runtime
            .catch_up(
                &self.state.committed().session().0,
                messages,
                boundary.publish,
                &journal.notes,
            )
            .await
            .map_err(|e| {
                DriverError::Refused(format!(
                    "workflow admission failed after submission commit: {e}"
                ))
            })
    }

    fn journal(&self) -> &Journal {
        self.journal.as_ref().expect("initialized journal")
    }
    fn journal_mut(&mut self) -> &mut Journal {
        self.journal.as_mut().expect("initialized journal")
    }
    fn active(&self) -> &Active {
        self.journal().active.as_ref().expect("active submission")
    }
    fn active_mut(&mut self) -> &mut Active {
        self.journal_mut()
            .active
            .as_mut()
            .expect("active submission")
    }
    async fn apply(&mut self, event: Event) -> Result<Vec<Effect>, DriverError> {
        // A publication commits its receipt ID atomically with the journal checkpoint below.
        let published = match (&event, &self.journal) {
            (Event::Published { receipt_id, .. }, Some(_)) => Some(receipt_id.clone()),
            _ => None,
        };
        let Some(id) = published else {
            return self.apply_retiring(event, Vec::new()).await;
        };
        let before = self.journal().receipts.clone();
        let evicted = self.journal_mut().commit_receipt(&id);
        match self.apply_retiring(event, Vec::new()).await {
            Ok(effects) => {
                self.evidence.admit_committed([&id]);
                if let Some(evicted) = evicted {
                    self.evidence.forget_committed(&evicted);
                }
                Ok(effects)
            }
            Err(error) => {
                self.journal_mut().receipts = before;
                Err(error)
            }
        }
    }
    async fn apply_retiring(
        &mut self,
        event: Event,
        retire: Vec<String>,
    ) -> Result<Vec<Effect>, DriverError> {
        // An over-long tail moves to the conversation table with this commit, or not at all.
        let archival = match &mut self.journal {
            Some(journal) => journal.conversation.archive()?,
            None => None,
        };
        let result = self.commit_event(event, retire, archival.as_ref()).await;
        if let (Err(_), Some(archival)) = (&result, &archival) {
            self.journal_mut().conversation.unarchive(archival);
        }
        result
    }
    async fn commit_event(
        &mut self,
        event: Event,
        retire: Vec<String>,
        archival: Option<&conversation::Archival>,
    ) -> Result<Vec<Effect>, DriverError> {
        let effects = if let Some(journal) = &mut self.journal {
            journal.files = self.files.snapshot();
            core::on_event_with_checkpoint(&mut self.state, event, serde_json::to_value(journal)?)?
        } else {
            on_event(&mut self.state, event)?
        };
        if let [Effect::Persist(commit)] = effects.as_slice() {
            let appends = archival.map(|a| a.appends.clone()).unwrap_or_default();
            match self.storage.commit(*commit.clone(), retire, appends).await {
                Ok(id) => {
                    let effects = on_event(&mut self.state, Event::Committed(id))?;
                    self.events.lock().expect("session feed").commit(
                        self.journal
                            .as_ref()
                            .map_or(&[][..], |j| j.conversation.messages.as_slice()),
                    );
                    Ok(effects)
                }
                Err(error) => {
                    on_event(&mut self.state, Event::CommitFailed(commit.id.clone()))?;
                    Err(error)
                }
            }
        } else {
            debug_assert!(archival.is_none(), "an archival needs a commit");
            Ok(effects)
        }
    }
    async fn save(&mut self) -> Result<(), DriverError> {
        // The checkpoint commit carries the serialized journal; this payload is replaced.
        self.apply(Event::Checkpoint(serde_json::Value::Null))
            .await?;
        Ok(())
    }
    async fn admit(&mut self, id: String, input: Input) -> Result<Submission, DriverError> {
        let submission = self.storage.admit(id, serde_json::to_value(input)?).await?;
        if !self.inbox.iter().any(|s| s.sequence == submission.sequence) {
            self.inbox.push(submission.clone());
        }
        Ok(submission)
    }
    pub(super) fn wall_ms(&self) -> u64 {
        self.clock.as_ref().map_or_else(now_ms, |c| c())
    }
    fn clock_elapsed_ms(&self) -> u64 {
        if self.clock.is_some() {
            0
        } else {
            self.clock_start
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX)
        }
    }
    fn time(&mut self) -> u64 {
        let now = observed_time(
            self.wall_ms(),
            self.journal()
                .observed_ms
                .max(self.state.committed().observed_ms()),
            self.clock_epoch_ms,
            self.clock_elapsed_ms(),
        );
        self.journal_mut().observed_ms = now;
        now
    }
    async fn begin(
        &mut self,
        request: &str,
        text: Option<&str>,
        system: &str,
        limits: Limits,
        runtime: String,
    ) -> Result<Option<Report>, DriverError> {
        if !limits.valid() {
            return Err(DriverError::Refused(
                "invalid durable submission limits".into(),
            ));
        }
        if self.journal.is_none() {
            self.journal = Some(Journal {
                files: Default::default(),
                version: types::JOURNAL_VERSION,
                compatibility: self.compatibility.clone(),
                runtime: runtime.clone(),
                conversation: conversation::StoredConversation::new(system.into()),
                next_operation: 1,
                next_wake_generation: 1,
                observed_ms: self.wall_ms(),
                active: None,
                finished: BTreeMap::new(),
                observation: None,
                notes: Default::default(),
                receipts: Default::default(),
            });
        }
        self.check_runtime(system, &runtime)?;
        if unfinished(self.journal.as_ref(), &self.inbox).is_some_and(|id| id != request) {
            return Err(DriverError::Refused(
                "resume the unfinished submission before admitting another".into(),
            ));
        }
        let admitted = if let Some(existing) = self.inbox.iter().find(|s| s.request_id == request) {
            let Input::Submission { text: saved, .. } =
                serde_json::from_value(existing.input.clone())?
            else {
                return Err(DriverError::Refused(
                    "request ID belongs to a control input".into(),
                ));
            };
            if text.is_some_and(|text| text != saved) {
                return Err(core::store::StoreError::Conflict.into());
            }
            existing.clone()
        } else {
            let text =
                text.ok_or_else(|| DriverError::Refused("resume request not found".into()))?;
            let bytes = self.journal().conversation.total_bytes()?;
            if bytes >= self.retention.conversation_bytes {
                return Err(DriverError::Refused(conversation_full_reason(
                    bytes,
                    self.retention.conversation_bytes,
                )));
            }
            // A dropped future from the first mutation onward requires reopening.
            self.interrupted = true;
            self.prune().await?;
            let started_ms = self.time();
            use core::store::StoreError;
            let admission = self
                .admit(
                    request.into(),
                    Input::Submission {
                        text: text.into(),
                        limits,
                        started_ms,
                    },
                )
                .await;
            // Only clean refusals at the inbox boundary are safe to retry in memory.
            // A failed checkpoint or a dropped future still requires reopening.
            if matches!(
                admission,
                Err(DriverError::Store(
                    StoreError::InvalidInput
                        | StoreError::Conflict
                        | StoreError::Limit
                        | StoreError::Retired
                ))
            ) {
                self.interrupted = false;
            }
            admission?
        };
        if let Some(report) = self.journal().finished.get(request) {
            return Ok(Some(report.clone()));
        }
        self.interrupted = true;
        if self.journal().active.is_none() {
            let Input::Submission {
                text,
                limits,
                started_ms,
            } = serde_json::from_value(admitted.input)?
            else {
                unreachable!()
            };
            let deadline_ms = started_ms
                .checked_add(limits.timeout_ms)
                .ok_or(core::Error::Limit)?;
            self.journal_mut().notes.clear();
            self.journal_mut().conversation.push(Message::User {
                text,
                attachments: Vec::new(),
            });
            self.journal_mut().active = Some(Active {
                request_id: request.into(),
                limits,
                started_ms,
                deadline_ms,
                turns: vec![],
                usage: None,
                model_calls: 0,
                step: Step::Model {
                    operation: None,
                    chunks: vec![],
                },
                consumed_inputs: admitted.sequence,
                cancelling: false,
                timed_out: false,
                budget: Budget::default(),
                wake: None,
                scripts: vec![],
                batch_executors: Default::default(),
                parked: None,
                plan: None,
                milestone_refills: 0,
            });
            self.save().await?;
        }
        Ok(None)
    }
    async fn control(
        &mut self,
        control: Control,
        output: &dyn ReplOutput,
    ) -> Result<(), DriverError> {
        use bee_orchestrator::execution::{Command, Submission as CommandInput};
        let Some(kind) = control.input.control_for(&self.active().request_id) else {
            output.error("input was not admitted: its submission already ended");
            return Ok(());
        };
        let cancel = kind == Command::Cancel;
        let mut command = CommandInput::new(
            kind,
            self.events
                .lock()
                .expect("session feed")
                .feed
                .source()
                .to_owned(),
        );
        command.request = Some(control.id.clone());
        command
            .run(
                async {
                    let admitted = self.admit(control.id, control.input).await?;
                    output.steering(&format!("admitted input {}", admitted.request_id));
                    if cancel {
                        self.cancel_intent().await?;
                    }
                    Ok(())
                },
                Result::is_ok,
            )
            .await
    }
    async fn cancel_intent(&mut self) -> Result<(), DriverError> {
        self.active_mut().cancelling = true;
        self.active_mut().budget.interrupt();
        self.retry().clear();
        self.save().await?;
        self.cancel_script().await?;
        if let Some(id) = self.active().step.operation() {
            if self.state.committed().operation(id).is_some() {
                // A stop the deadline forced is recorded as one, not as an operator cancel.
                let event = if self.active().timed_out {
                    Event::Expire { id }
                } else {
                    Event::Cancel { id }
                };
                self.apply(event).await?;
            }
        }
        Ok(())
    }
    async fn sync_inputs(
        &mut self,
        output: &dyn ReplOutput,
        inject: bool,
    ) -> Result<(), DriverError> {
        self.consume_inputs(output, inject).await?;
        self.check_stopping().await
    }
    async fn consume_inputs(
        &mut self,
        output: &dyn ReplOutput,
        inject: bool,
    ) -> Result<(), DriverError> {
        while let Ok(control) = self.controls.try_recv() {
            self.control(control, output).await?;
        }
        let parent = self.active().request_id.clone();
        let entries: Vec<_> = self
            .inbox
            .iter()
            .filter(|s| s.sequence > self.active().consumed_inputs)
            .cloned()
            .collect();
        for entry in entries {
            match serde_json::from_value::<Input>(entry.input)? {
                Input::Cancel { parent: p } if p == parent => {
                    self.cancel_intent().await?;
                }
                Input::Steering { parent: p, text } if p == parent && inject => {
                    self.journal_mut().conversation.push(Message::User {
                        text,
                        attachments: Vec::new(),
                    });
                    self.active_mut().consumed_inputs = entry.sequence;
                    self.save().await?;
                }
                _ => {}
            }
        }
        Ok(())
    }
    async fn check_stopping(&mut self) -> Result<(), DriverError> {
        let committed_result = self
            .active()
            .step
            .operation()
            .and_then(|id| self.state.committed().operation(id))
            .is_some_and(|op| {
                matches!(op.phase, Phase::Publishing { .. } | Phase::Completed { .. })
            });
        let completed_response = match &self.active().step {
            Step::Tools {
                model_operation,
                operation: None,
                ..
            } => {
                let op = self
                    .state
                    .committed()
                    .operation(*model_operation)
                    .ok_or(core::Error::InvalidSnapshot)?;
                if let Phase::Completed { result, .. } = &op.phase {
                    serde_json::from_value::<Turn>(result.output.clone())?
                        .tool_calls
                        .is_empty()
                        || self
                            .active()
                            .turns
                            .last()
                            .and_then(|t| t.calls.last())
                            .is_some_and(|c| c.result.terminal)
                } else {
                    false
                }
            }
            _ => false,
        };
        if !committed_result && !completed_response {
            if self.active().timed_out {
                return Err(DriverError::Expired);
            }
            if self.active().cancelling {
                return Err(DriverError::Cancelled);
            }
            if self.time() >= self.active().deadline_ms {
                self.active_mut().timed_out = true;
                self.cancel_intent().await?;
                return Err(DriverError::Expired);
            }
        }
        Ok(())
    }
    async fn wait<T>(
        &mut self,
        future: impl std::future::Future<Output = T>,
        deadline: u64,
        output: &dyn ReplOutput,
    ) -> Result<T, DriverError> {
        let remaining = deadline.saturating_sub(self.time());
        if remaining == 0 {
            self.active_mut().timed_out = true;
            self.cancel_intent().await?;
            return Err(DriverError::Expired);
        }
        let timer = tokio::time::sleep(Duration::from_millis(remaining));
        tokio::pin!(timer);
        tokio::pin!(future);
        loop {
            tokio::select! {
                biased;
                control = self.controls.recv() => if let Some(control) = control {
                    self.control(control, output).await?;
                    if self.active().cancelling { return Err(DriverError::Cancelled); }
                },
                _ = &mut timer => {
                    let remaining = deadline.saturating_sub(self.time());
                    if remaining != 0 {
                        timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(remaining));
                        continue;
                    }
                    self.active_mut().timed_out = true;
                    self.cancel_intent().await?;
                    return Err(DriverError::Expired);
                }
                result = &mut future => return Ok(result),
            }
        }
    }
    pub(super) fn committed_operation(&self, id: OperationId) -> Result<&Operation, DriverError> {
        self.state
            .committed()
            .operation(id)
            .ok_or(DriverError::Core(core::Error::NotFound))
    }
    async fn operation(
        &mut self,
        spec: OperationSpec,
        model: bool,
        sandbox: &Sandbox,
    ) -> Result<OperationId, DriverError> {
        let id = match self.active().step.operation() {
            Some(id) => id,
            None => {
                let id = OperationId(self.journal().next_operation);
                self.journal_mut().next_operation =
                    id.0.checked_add(1).ok_or(core::Error::Limit)?;
                match &mut self.active_mut().step {
                    Step::Model { operation, .. } => *operation = Some(id),
                    Step::Tools {
                        operation,
                        executor,
                        ..
                    } => {
                        *operation = Some(id);
                        *executor = executor::Executor::capture(sandbox)?;
                    }
                }
                id
            }
        };
        if self.state.committed().operation(id).is_none() {
            self.apply(Event::Submit { id, spec }).await?;
        }
        let phase = self.committed_operation(id)?.phase.clone();
        if let Phase::Recovering { attempt } = phase {
            let stopped = if model {
                true
            } else {
                match &self.active().step {
                    Step::Tools {
                        executor: Some(executor),
                        ..
                    } => executor.stop().await.unwrap_or(false),
                    _ => false,
                }
            };
            let now_ms = self.time();
            self.apply(Event::Recovered {
                token: RecoveryToken {
                    activation: self.state.activation(),
                    attempt,
                },
                outcome: if stopped {
                    RecoveryOutcome::Quiescent
                } else {
                    RecoveryOutcome::Unknown
                },
                now_ms,
            })
            .await?;
        }
        match self.committed_operation(id)?.phase {
            Phase::Cancelling { reason, .. } | Phase::Stopped { reason, .. } => {
                return Err(match reason {
                    core::StopReason::Deadline => DriverError::Expired,
                    core::StopReason::Cancelled => DriverError::Cancelled,
                });
            }
            Phase::Unresolved { .. } | Phase::Recovering { .. } => {
                return Err(DriverError::Unresolved(id.0))
            }
            _ => {}
        }
        Ok(id)
    }
    async fn authorize(&mut self, id: OperationId) -> Result<Attempt, DriverError> {
        let now = self.time();
        let operation = self.committed_operation(id)?;
        if now < operation.spec.deadline_ms {
            let kind = operation.spec.kind;
            let refills = self.active().milestone_refills;
            let limit = if kind == WorkKind::Model {
                self.active().limits.effective_turns(refills)
            } else {
                self.active().limits.effective_tool_calls(refills)
            };
            if self.active().budget.charged(kind) >= limit {
                return Err(DriverError::BudgetExhausted);
            }
            let attempt = Attempt {
                session: self.state.committed().session().clone(),
                activation: self.state.activation(),
                operation: id,
                number: operation
                    .attempts
                    .checked_add(1)
                    .ok_or(core::Error::Limit)?,
            };
            self.active_mut().budget.reserve(attempt, kind, limit)?;
            self.active_mut().model_calls = self.active().budget.charged(WorkKind::Model);
            self.retry().clear();
        }
        self.apply(Event::Authorize { id, now_ms: now }).await?;
        match &self.committed_operation(id)?.phase {
            Phase::Running { attempt } => Ok(attempt.clone()),
            _ => Err(DriverError::Expired),
        }
    }
    // A stopped executor cannot tell us whether an external effect committed.
    fn ensure_resolved(&self) -> Result<(), DriverError> {
        if let Some((id, _)) = self.state.committed().operations().iter().find(|(_, op)| {
            matches!(
                op.phase,
                Phase::Unresolved { .. } | Phase::Recovering { .. } | Phase::Cancelling { .. }
            )
        }) {
            return Err(DriverError::Unresolved(id.0));
        }
        Ok(())
    }

    async fn finish(
        &mut self,
        status: EpisodeStatus,
        cancelled: bool,
        output: &dyn ReplOutput,
    ) -> Result<Report, DriverError> {
        self.ensure_resolved()?;
        let ended_ms = self.time();
        // Admitted steering is acknowledged, so an ending that leaves it unread (a terminal tool,
        // cancellation, a deadline) says so rather than dropping it silently.
        let request = self.active().request_id.clone();
        for entry in self
            .inbox
            .iter()
            .filter(|s| s.sequence > self.active().consumed_inputs)
        {
            if let Ok(Input::Steering { parent, .. }) = serde_json::from_value(entry.input.clone())
            {
                if parent == request {
                    output.error(&format!(
                        "input {} was admitted but the submission ended before using it; submit it again",
                        entry.request_id
                    ));
                }
            }
        }
        if self.active().cancelling {
            if let Step::Tools {
                model_operation,
                next,
                ..
            } = self.active().step.clone()
            {
                if let Some(Operation {
                    phase: Phase::Completed { result, .. },
                    ..
                }) = self.state.committed().operation(model_operation)
                {
                    let turn: Turn = serde_json::from_value(result.output.clone())?;
                    self.record_stopped_scripts()?;
                    let root_audit = self.active().scripts.first().map(|script| {
                        (script.parent().to_string(), script.worker_audit().to_vec())
                    });
                    for call in turn.tool_calls.into_iter().skip(next) {
                        let result = ToolResult::error("submission stopped; no committed tool result is available and its external outcome may be unknown");
                        self.journal_mut().conversation.push(Message::ToolResult {
                            provenance: result.provenance.clone(),
                            call_id: call.id.clone(),
                            name: call.name.clone(),
                            content: result.content.clone(),
                            is_error: true,
                            attachments: Vec::new(),
                        });
                        let audit = root_audit
                            .as_ref()
                            .filter(|(id, _)| *id == call.id)
                            .map(|(_, audit)| audit.clone())
                            .unwrap_or_default();
                        if let Some(turn) = self.active_mut().turns.last_mut() {
                            turn.calls.push(RecordedCall {
                                parent_call_id: None,
                                proxy_events: vec![],
                                denied_attempt_audit: vec![],
                                denied_attempt_proxy_events: vec![],
                                escalations: vec![],
                                retried: false,
                                timed_out: false,
                                not_run: false,
                                refused_by_hook: None,
                                child: None,
                                call,
                                result,
                                audit,
                            });
                        }
                    }
                }
            }
        }
        let active = self.active().clone();
        let report = Report {
            request_id: active.request_id.clone(),
            status,
            cancelled,
            turns: active.turns,
            usage: active.usage,
            started_ms: active.started_ms,
            ended_ms,
            model_calls: active.model_calls,
            budget: active.budget,
            plan: active.plan,
            milestone_refills: active.milestone_refills,
        };
        if self.program.as_ref().is_some_and(|p| p.has_observers) {
            self.journal_mut().observation = Some(types::Observation {
                end: self.journal().conversation.conversation().messages.len(),
                publish: report.publish_messages(),
            });
        }
        self.journal_mut()
            .finished
            .insert(active.request_id, report.clone());
        self.journal_mut().active = None;
        self.save().await?;
        Ok(report)
    }
    async fn cleanup_cancelled(&mut self, sandbox: &Sandbox) -> Result<(), DriverError> {
        self.reconcile_batch_executors().await?;
        self.cleanup_script_siblings(sandbox).await?;
        let Some(id) = self.active().step.operation() else {
            return Ok(());
        };
        let Some(operation) = self.state.committed().operation(id) else {
            return Ok(());
        };
        let Phase::Cancelling { attempt, .. } = &operation.phase else {
            return Ok(());
        };
        let attempt = attempt.clone();
        let resumed_here = matches!(&self.active().step, Step::Tools { executor_activation: Some(activation), .. } if activation == &self.state.activation().0.to_string());
        if attempt.activation != self.state.activation() && !resumed_here {
            let stopped = match &self.active().step {
                Step::Model { .. } => true,
                Step::Tools {
                    executor: Some(executor),
                    ..
                } => executor.stop().await.unwrap_or(false),
                _ => false,
            };
            if !stopped {
                return Err(DriverError::Unresolved(id.0));
            }
        }
        sandbox.check_cleanup().map_err(DriverError::Refused)?;
        self.apply(Event::Cleaned {
            token: RecoveryToken {
                activation: self.state.activation(),
                attempt,
            },
        })
        .await?;
        Ok(())
    }
}

fn observed_time(wall_ms: u64, previous_ms: u64, epoch_ms: u64, elapsed_ms: u64) -> u64 {
    wall_ms
        .max(previous_ms)
        .max(epoch_ms.saturating_add(elapsed_ms))
}

#[cfg(test)]
mod clock_tests {
    use super::observed_time;

    #[test]
    fn clock_rollback_and_reactivation_do_not_restore_remaining_time() {
        let mut observed = 100;
        let mut remaining = 100;
        for (wall, elapsed) in [(110, 10), (40, 20), (20, 30), (150, 35), (0, 60)] {
            observed = observed_time(wall, observed, 100, elapsed);
            let next = 200u64.saturating_sub(observed);
            assert!(next <= remaining);
            assert!(observed >= 100 + elapsed);
            remaining = next;
        }
        let reopened_epoch = observed;
        assert_eq!(observed_time(0, observed, reopened_epoch, 0), observed);
        assert_eq!(observed_time(0, observed, reopened_epoch, 5), observed + 5);
        assert_eq!(observed_time(0, 0, u64::MAX - 1, 2), u64::MAX);
    }
}
