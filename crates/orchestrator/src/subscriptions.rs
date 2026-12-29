//! Async host for one trusted set of subscriptions. SQLite work runs off the
//! executor. No transaction or journal lock spans a worker or tool invocation.
use super::execution::{Command, Submission};
use super::{
    journal::{self, Delivery, Journal},
    Event, Reply, Subscription,
};
use crate::conversation::ToolCall;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("workflow {0} is already running")]
    Busy(i64),
    #[error("workflow execution capacity reached, retry the durable run later")]
    AtCapacity,
    #[error(transparent)]
    Journal(#[from] journal::Error),
    #[error("workflow storage worker unavailable")]
    Storage,
    #[error("workflow failed: {0}")]
    Failed(String),
    #[error("workflow cancelled")]
    Cancelled,
    #[error("tool outcome requires reconciliation at run {run}, sequence {sequence}: {detail}")]
    Uncertain {
        run: i64,
        sequence: u64,
        detail: String,
    },
}

#[derive(Debug, PartialEq)]
pub enum Progress {
    Paused,
    Complete(Value),
    Sleeping {
        unix: i64,
    },
    Waiting {
        topic: String,
        call_id: Option<String>,
    },
}

#[async_trait::async_trait]
pub trait EffectHost: Send {
    async fn evaluate(
        &mut self,
        request: bee_script::Request,
    ) -> Result<bee_script::Response, String>;
    /// Return worker slots in completion order. Stop after a terminal race
    /// result or the first error. Never issue proposed tools in this method.
    async fn parallel(
        &mut self,
        _requests: Vec<bee_script::Request>,
        _race: bool,
    ) -> Result<Vec<(usize, bee_script::Response)>, String> {
        Err("host does not support parallel evaluations".into())
    }
    async fn tool(&mut self, call: &ToolCall) -> Result<Value, String>;
}

struct Running<'a> {
    ids: &'a Mutex<std::collections::HashSet<i64>>,
    id: i64,
    changed: &'a tokio::sync::Notify,
}
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.ids.lock().expect("running workflows").remove(&self.id);
        self.changed.notify_waiters();
    }
}

pub struct Subscriptions {
    journal: Arc<tokio::sync::Mutex<Journal>>,
    running: Mutex<std::collections::HashSet<i64>>,
    max_running: std::num::NonZeroUsize,
    routes: Arc<[Subscription]>,
    changed: Arc<tokio::sync::Notify>,
}

impl Subscriptions {
    pub fn new(journal: Journal, routes: Vec<Subscription>) -> Self {
        Self {
            changed: journal.changes(),
            journal: Arc::new(tokio::sync::Mutex::new(journal)),
            running: Default::default(),
            max_running: std::num::NonZeroUsize::new(16).expect("nonzero concurrency"),
            routes: routes.into(),
        }
    }
    /// Excess runs stay in SQLite. Dropping the drive future releases its slot,
    /// even when a claimed tool still needs manual reconciliation.
    pub fn with_max_running(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.max_running = limit;
        self
    }

    pub fn max_running(&self) -> std::num::NonZeroUsize {
        self.max_running
    }

    fn enter(&self, id: i64) -> Result<Running<'_>, RuntimeError> {
        let mut ids = self.running.lock().map_err(|_| RuntimeError::Storage)?;
        if ids.contains(&id) {
            return Err(RuntimeError::Busy(id));
        }
        if ids.len() >= self.max_running.get() {
            return Err(RuntimeError::AtCapacity);
        }
        ids.insert(id);
        Ok(Running {
            ids: &self.running,
            id,
            changed: &self.changed,
        })
    }

    async fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Journal, &[Subscription]) -> Result<T, journal::Error> + Send + 'static,
    ) -> Result<T, RuntimeError> {
        // Queue asynchronously before occupying a blocking worker.
        let mut guard = self.journal.clone().lock_owned().await;
        let routes = self.routes.clone();
        tokio::task::spawn_blocking(move || Ok(f(&mut guard, &routes)?))
            .await
            .map_err(|_| RuntimeError::Storage)?
    }

    pub async fn deliver(&self, delivery: Delivery) -> Result<Vec<i64>, RuntimeError> {
        delivery
            .submission()
            .run(
                self.db(move |db, routes| db.deliver(delivery, routes)),
                Result::is_ok,
            )
            .await
    }

    /// For trusted adapters only. Build the envelope from authenticated transport
    /// metadata. The remote sender controls only the payload.
    pub async fn publish(&self, event: Event) -> Result<Vec<i64>, RuntimeError> {
        self.deliver(Delivery::Event(event)).await
    }
    pub(crate) async fn session_position(&self, source: String) -> Result<usize, RuntimeError> {
        self.db(move |db, _| db.session_position(&source)).await
    }
    pub(crate) async fn session_event(&self, event: Event) -> Result<Vec<i64>, RuntimeError> {
        self.deliver(Delivery::Committed(event)).await
    }
    pub async fn poll(
        &self,
        source: String,
        expected: Option<String>,
        next: String,
        events: Vec<Event>,
    ) -> Result<Vec<i64>, RuntimeError> {
        self.deliver(Delivery::Page {
            source,
            expected,
            next,
            events,
        })
        .await
    }
    pub async fn cursor(&self, source: String) -> Result<Option<String>, RuntimeError> {
        self.db(move |db, _| db.cursor(&source)).await
    }
    pub async fn pending(&self, after: i64) -> Result<Vec<(i64, bool)>, RuntimeError> {
        self.db(move |db, _| db.pending(after)).await
    }
    /// Scan ready and uncertain observers once in admission order. No database
    /// guard survives a yield. An unsettled run is revisited only on a new scan.
    pub fn ready_observers(
        &self,
    ) -> impl futures_util::Stream<Item = Result<(i64, bool), RuntimeError>> + '_ {
        let page = std::vec::IntoIter::default();
        futures_util::stream::try_unfold((0, page), move |(after, mut page)| async move {
            if page.as_slice().is_empty() {
                page = self
                    .db(move |db, _| db.pending_page(after, true))
                    .await?
                    .into_iter();
            }
            Ok(page.next().map(|entry| (entry, (entry.0, page))))
        })
    }

    /// Await a page of pending runs, including uncertain effects for reconciliation.
    pub async fn wait_pending_with<F: std::future::Future<Output = ()>>(
        &self,
        sleep: impl Fn(i64) -> F,
    ) -> Result<Vec<(i64, bool)>, RuntimeError> {
        self.wait_next(sleep, |db, running| db.next_excluding(&running))
            .await
    }

    /// Invalidate outstanding scheduler reads after a cross-process journal write.
    pub async fn data_version(&self) -> Result<i64, RuntimeError> {
        self.db(|db, _| db.data_version()).await
    }
    pub fn notify_external_change(&self) {
        self.changed.notify_waiters();
    }

    /// Reserve capacity for scheduled activations even before their first poll.
    pub async fn wait_for_observer<F: std::future::Future<Output = ()>>(
        &self,
        after: &str,
        active: &std::collections::BTreeMap<i64, String>,
        per_workflow: std::num::NonZeroUsize,
        sleep: impl Fn(i64) -> F,
    ) -> Result<(i64, String), RuntimeError> {
        let mut counts = std::collections::BTreeMap::new();
        for name in active.values() {
            *counts.entry(name).or_insert(0usize) += 1;
        }
        let full: Vec<_> = counts
            .into_iter()
            .filter(|(_, n)| *n >= per_workflow.get())
            .map(|(name, _)| name.clone())
            .collect();
        let after = after.to_owned();
        let ids: Vec<_> = active.keys().copied().collect();
        self.wait_next(sleep, move |db, mut running| {
            running.extend(&ids);
            db.next_observer(&after, &running, &full)
        })
        .await
    }

    async fn wait_next<T: Send + 'static, F: std::future::Future<Output = ()>>(
        &self,
        sleep: impl Fn(i64) -> F,
        scan: impl Fn(
                &Journal,
                std::collections::HashSet<i64>,
            ) -> Result<crate::schedule::Next<T>, journal::Error>
            + Clone
            + Send
            + 'static,
    ) -> Result<T, RuntimeError> {
        use crate::schedule::{wait, Next};
        wait(
            &self.changed,
            || async {
                let running = self.running.lock().expect("running workflows").clone();
                if running.len() >= self.max_running.get() {
                    return Next::Signal;
                }
                let scan = scan.clone();
                match self.db(move |db, _| scan(db, running)).await {
                    Ok(Next::At(at)) => Next::At(at),
                    Ok(Next::Signal) => Next::Signal,
                    Ok(Next::Ready(runs)) => Next::Ready(Ok(runs)),
                    Err(e) => Next::Ready(Err(e)),
                }
            },
            sleep,
        )
        .await
    }
    pub async fn begin_activation(
        &self,
        id: i64,
        boot: String,
        cgroup: u64,
    ) -> Result<(), RuntimeError> {
        self.db(move |db, _| db.begin_activation(id, boot, cgroup))
            .await
    }
    // Once admitted the run owns an orch_scopes row. Keep the scope alive
    // and release the async journal lock between attempts until it settles.
    async fn finalize_scope(
        &self,
        write: impl Fn(&mut Journal) -> Result<(), journal::Error> + Copy + Send + 'static,
    ) -> Result<(), RuntimeError> {
        loop {
            match self.db(move |db, _| write(db)).await {
                Err(RuntimeError::Journal(e)) if e.is_busy() => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await
                }
                result => return result,
            }
        }
    }
    pub async fn close_activation(&self, id: i64, cgroup: u64) -> Result<(), RuntimeError> {
        self.finalize_scope(move |db| db.close_activation(id, cgroup, false))
            .await
    }
    pub async fn account(
        &self,
        id: i64,
        cgroup: u64,
        usage: journal::Usage,
    ) -> Result<(), RuntimeError> {
        self.finalize_scope(move |db| db.account(id, cgroup, usage))
            .await
    }
    pub async fn pause(&self, id: i64) -> Result<(), RuntimeError> {
        self.db(move |db, _| db.pause(id)).await
    }
    pub async fn resume(&self, id: i64) -> Result<(), RuntimeError> {
        self.db(move |db, _| db.resume(id)).await
    }
    pub async fn cancel(&self, id: i64) -> Result<(), RuntimeError> {
        Submission::new(Command::Cancel, format!("event-{id}"))
            .run(self.db(move |db, _| db.cancel(id)), Result::is_ok)
            .await
    }
    pub async fn replay(&self, id: i64) -> Result<journal::Replay, RuntimeError> {
        self.db(move |db, _| db.replay(id)).await
    }
    pub async fn runs(&self, after: i64, active: bool) -> Result<Vec<Value>, RuntimeError> {
        self.db(move |db, _| db.runs(after, active)).await
    }
    pub async fn events(&self, after: i64, run: Option<i64>) -> Result<Vec<Value>, RuntimeError> {
        self.db(move |db, _| db.events(after, run)).await
    }
    pub async fn deployments(&self, after: u32) -> Result<Vec<Value>, RuntimeError> {
        self.db(move |db, _| db.deployments(after)).await
    }
    pub async fn timeline(&self, id: i64) -> Result<Value, RuntimeError> {
        self.db(move |db, _| db.timeline(id)).await
    }
    pub async fn inspect(&self, id: i64) -> Result<super::Run, RuntimeError> {
        self.db(move |db, _| db.inspect(id)).await
    }
    pub async fn reconcile(
        &self,
        id: i64,
        sequence: u64,
        verified_result: Value,
    ) -> Result<(), RuntimeError> {
        let _slot = self.enter(id)?;
        self.db(move |db, _| db.reconcile(id, sequence, verified_result))
            .await
    }

    /// Re-drive a pending run. Repeated delivery of a finished run returns its
    /// saved output. A claimed mutation is never automatically dispatched again.
    /// Supply the same attenuated registry and sandbox on every activation.
    pub async fn drive(
        &self,
        id: i64,
        workspace: Option<std::path::PathBuf>,
        host: &mut impl EffectHost,
    ) -> Result<Progress, RuntimeError> {
        let _slot = self.enter(id)?;
        let mut input = Submission::new(Command::Workflow(id), format!("event-{id}"));
        input.workspace = workspace;
        input
            .run(
                async {
                    let stop = effects::drive(&mut SubscriptionDriver {
                        runtime: self,
                        id,
                        host,
                    })
                    .await;
                    match stop {
                        Err(RuntimeError::Journal(journal::Error::Paused)) => Ok(Progress::Paused),
                        Err(e) => Err(e),
                        Ok(stop) => match stop {
                            Stop::Complete(value) => Ok(Progress::Complete(value)),
                            Stop::Sleeping(unix) => Ok(Progress::Sleeping { unix }),
                            Stop::Waiting { topic, call_id } => {
                                Ok(Progress::Waiting { topic, call_id })
                            }
                            Stop::Failed(reason) => Err(RuntimeError::Failed(reason)),
                            Stop::Cancelled => Err(RuntimeError::Cancelled),
                        },
                    }
                },
                |result| {
                    use super::execution::Outcome;
                    match result {
                        Ok(
                            Progress::Paused | Progress::Waiting { .. } | Progress::Sleeping { .. },
                        ) => Outcome::Waiting,
                        Ok(Progress::Complete(_)) => Outcome::Completed,
                        Err(RuntimeError::Cancelled) => Outcome::Interrupted,
                        Err(
                            RuntimeError::Uncertain { .. }
                            | RuntimeError::Journal(journal::Error::Uncertain),
                        ) => Outcome::Uncertain,
                        Err(_) => Outcome::Failed,
                    }
                },
            )
            .await
    }
}

pub mod control;
pub mod inbox;
pub mod program;

use crate::effects::{self, Action, Stop};

struct SubscriptionDriver<'a, H> {
    runtime: &'a Subscriptions,
    id: i64,
    host: &'a mut H,
}
impl<H: EffectHost> effects::Driver for SubscriptionDriver<'_, H> {
    type Error = RuntimeError;
    async fn next(
        &mut self,
        previous: Option<(u64, Reply)>,
    ) -> Result<(u64, crate::Effect), RuntimeError> {
        let id = self.id;
        if let Some((sequence, reply)) = previous {
            self.runtime
                .db(move |db, _| db.settle(id, sequence, reply))
                .await
                .map_err(|e| match e {
                    RuntimeError::Journal(journal::Error::Uncertain) => RuntimeError::Uncertain {
                        run: id,
                        sequence,
                        detail: "tool result exceeds the journal limit".into(),
                    },
                    other => other,
                })?;
        }
        let dispatch = self
            .runtime
            .db(move |db, routes| db.claim_for(id, routes))
            .await?;
        Ok((dispatch.sequence, dispatch.effect))
    }
    async fn perform(&mut self, sequence: u64, action: Action) -> Result<Reply, RuntimeError> {
        let id = self.id;
        let host = &mut self.host;
        Ok(match action {
            Action::Parallel { requests, race } => Reply::Workers(
                host.parallel(requests, race)
                    .await
                    .unwrap_or_else(|message| vec![(0, bee_script::Response::Error { message })]),
            ),
            Action::Evaluate(request) => Reply::Worker(
                host.evaluate(request)
                    .await
                    .unwrap_or_else(|message| bee_script::Response::Error { message }),
            ),
            Action::Tool { ordinal, call } => {
                let tool = ToolCall {
                    id: format!("workflow:event-{id}:call:{ordinal}"),
                    name: call.name,
                    arguments: call.arguments,
                    signature: None,
                };
                Reply::Tool(
                    host.tool(&tool)
                        .await
                        .map_err(|detail| RuntimeError::Uncertain {
                            run: id,
                            sequence,
                            detail,
                        })?,
                )
            }
        })
    }
}
