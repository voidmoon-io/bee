//! Transport-agnostic trigger engine events and composable [`TriggerScheduler`].
//!
//! Designed so both the CLI daemon (`bee trigger watch`) and future front ends (`bee serve`,
//! desktop apps) consume the exact same typed [`TriggerEngineEvent`] stream without duplicating
//! cron wakeup math, event fan-out routing, failure alerting/recovery, or graceful shutdown.

use bee_orchestrator::journal::triggers::DeliveryReceipt;
use bee_orchestrator::schedule::execution::{Execution, Host, Job, Ticket, Window};
type Report = Result<TickReport, String>;

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};

use super::runner::{record_tick_error, TickOptions, TickOutcome, TickReport};
use super::spec::TriggerSpec;
use super::store::{DeadLetterEntry, TriggerStore};
use super::validate::{validate_trigger, ValidateOptions, ValidationReport};
use bee_orchestrator::trigger::routes::Routes;

/// Typed, serializable engine events emitted by [`TriggerScheduler`].
///
/// Consumed identically by `bee trigger watch` (human log or `--json` NDJSON) and future
/// `bee serve` / desktop front ends (ADR-0004).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TriggerEngineEvent {
    ScheduledTick {
        timestamp_unix: i64,
        trigger: String,
        schedule: String,
    },
    EventReceived {
        timestamp_unix: i64,
        source: String,
        event_name: String,
    },
    EventRouted {
        timestamp_unix: i64,
        source: String,
        event_name: String,
        matched_triggers: Vec<String>,
    },
    EventDeadLettered {
        timestamp_unix: i64,
        trigger: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_name: Option<String>,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    TickCompleted {
        report: TickReport,
    },
    FailureAlert {
        timestamp_unix: i64,
        trigger: String,
        consecutive_failures: u32,
        threshold: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    FailureRecovered {
        timestamp_unix: i64,
        trigger: String,
        previous_failures: u32,
    },
    /// A tick ended in an error instead of an outcome (unreadable policy, probe session setup
    /// failure, corrupt trigger state, I/O error). No `TickCompleted` follows.
    TickError {
        timestamp_unix: i64,
        trigger: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_name: Option<String>,
        error: String,
        consecutive_failures: u32,
        /// Whether the tick's event payload was preserved in the dead-letter queue.
        dead_lettered: bool,
    },
    /// The tick committed its outcome despite a failed audit history insert.
    TickRecordWarning {
        timestamp_unix: i64,
        trigger: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_name: Option<String>,
        warning: String,
    },
    /// A tick in flight was cancelled by the abort signal. No `TickCompleted` follows.
    TickAborted {
        timestamp_unix: i64,
        trigger: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_name: Option<String>,
        dead_lettered: bool,
    },
}

/// The two stages of stopping [`TriggerScheduler::run`].
///
/// `graceful` (first SIGINT/SIGTERM): start nothing new, let the tick in flight finish, then
/// dead-letter whatever is still queued. A wake is a paid model run with side effects, so it is
/// not cut short just because the daemon was asked to stop.
///
/// `abort` (second signal): cancel the tick in flight as well. A wake cancelled this way was
/// already counted against the rate limit and is retried with backoff on a later tick.
#[derive(Debug, Clone)]
pub struct ShutdownSignals {
    pub graceful: watch::Receiver<bool>,
    pub abort: watch::Receiver<bool>,
}

async fn stopping(signals: &ShutdownSignals) {
    let mut shutdown = signals.graceful.clone();
    let mut abort = signals.abort.clone();
    if signals.is_stopping() {
        return;
    }
    tokio::select! {
        _=shutdown.wait_for(|s|*s)=>{},
        _=wait_for_abort(&mut abort)=>{}
    }
}

impl ShutdownSignals {
    pub fn new(graceful: watch::Receiver<bool>, abort: watch::Receiver<bool>) -> Self {
        Self { graceful, abort }
    }

    /// True once either stage has been requested.
    pub fn is_stopping(&self) -> bool {
        *self.graceful.borrow() || *self.abort.borrow()
    }
}

/// Structured external event handed into [`TriggerScheduler`] (e.g. from the isolated webhook
/// ingress listener or an in-process caller).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingWebhookEvent {
    /// Authenticated ingress source name (e.g. `"github"` or `"manual"`).
    pub source: String,
    /// Logical event name matched against `TriggerMeta.event` (e.g. `"github.release"`).
    pub event_name: String,
    /// Strictly parsed JSON event payload.
    pub payload: Value,
    /// Optional timestamp override (defaults to `OffsetDateTime::now_utc()` when `None`).
    #[serde(skip)]
    pub received_at: Option<OffsetDateTime>,
}

/// One validated trigger paired with its private durable [`TriggerStore`].
#[derive(Debug, Clone)]
pub struct ManagedTrigger {
    pub spec: TriggerSpec,
    pub store: TriggerStore,
}

/// Execution seam for running a single due trigger tick.
///
/// Implementations MUST construct the probe sandbox lazily inside `execute_tick` (never on
/// skipped ticks) and MUST construct any LLM provider client lazily inside the `tick()` wake
/// callback (zero LLM calls on no-wake / suppressed / failed probe ticks).
#[async_trait::async_trait]
pub trait TriggerExecutor: Send + Sync {
    async fn execute_tick(
        &self,
        spec: &TriggerSpec,
        store: &TriggerStore,
        opts: &TickOptions,
    ) -> Result<TickReport, String>;

    /// Run one tick that the scheduler may abort (second stop signal). `None` means the tick was
    /// cut short before it produced an outcome; a tick that has produced one returns it even if
    /// `abort` fired meanwhile, so a finished tick is never recorded as aborted.
    ///
    /// The default drops the tick future when `abort` fires, which leaves whatever the tick had
    /// built to its `Drop`. An executor that holds resources needing an orderly async shutdown
    /// (a probe session) overrides this, stops the tick itself, and tears them down before it
    /// returns `None`.
    async fn execute_tick_abortable(
        &self,
        spec: &TriggerSpec,
        store: &TriggerStore,
        opts: &TickOptions,
        mut abort: watch::Receiver<bool>,
    ) -> Option<Result<TickReport, String>> {
        tokio::select! {
            biased;
            res = self.execute_tick(spec, store, opts) => Some(res),
            _ = wait_for_abort(&mut abort) => None,
        }
    }
}

/// Expand files and directories into sorted trigger TOML paths, validate every trigger up front
/// (failing closed on any syntax, read-only probe policy, or ceiling error, or duplicate trigger
/// names), open each trigger's [`TriggerStore`], and return each trigger's [`ValidationReport`]
/// (in the same order) so the caller can show its warnings.
pub fn load_and_validate_triggers_with_reports(
    paths: &[PathBuf],
    ceiling_path: Option<&Path>,
    val_opts: &ValidateOptions,
    state_dir_base: Option<&Path>,
) -> Result<(Vec<ManagedTrigger>, Vec<ValidationReport>), Vec<String>> {
    if paths.is_empty() {
        return Err(vec![
            "at least one trigger file or directory path is required".into(),
        ]);
    }

    let mut errors = Vec::new();
    let ceiling = match ceiling_path {
        Some(p) => match bee_core::Policy::from_path(p) {
            Ok(c) => Some(c),
            Err(e) => {
                return Err(vec![format!("ceiling policy '{}' error: {e}", p.display())]);
            }
        },
        None => None,
    };

    let mut trigger_files = Vec::new();
    for path in paths {
        if !path.exists() {
            errors.push(format!("trigger path '{}' does not exist", path.display()));
            continue;
        }
        if path.is_dir() {
            match std::fs::read_dir(path) {
                Ok(entries) => {
                    let mut dir_files = Vec::new();
                    for entry in entries {
                        match entry {
                            Ok(ent) => {
                                let p = ent.path();
                                if p.is_file()
                                    && p.extension()
                                        .and_then(|e| e.to_str())
                                        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
                                {
                                    dir_files.push(p);
                                }
                            }
                            Err(e) => errors.push(format!(
                                "cannot read directory entry in '{}': {e}",
                                path.display()
                            )),
                        }
                    }
                    dir_files.sort();
                    if dir_files.is_empty() {
                        errors.push(format!(
                            "trigger directory '{}' contains no .toml files",
                            path.display()
                        ));
                    } else {
                        trigger_files.extend(dir_files);
                    }
                }
                Err(e) => errors.push(format!(
                    "cannot read trigger directory '{}': {e}",
                    path.display()
                )),
            }
        } else {
            trigger_files.push(path.clone());
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut seen_names = BTreeSet::new();
    let mut specs = Vec::with_capacity(trigger_files.len());
    let mut reports = Vec::with_capacity(trigger_files.len());
    for file in &trigger_files {
        let spec = match TriggerSpec::from_path(file) {
            Ok(s) => s,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let report = match validate_trigger(&spec, ceiling.as_ref(), val_opts) {
            Ok(report) => report,
            Err(val_errs) => {
                for e in val_errs {
                    errors.push(format!("{}: {e}", file.display()));
                }
                continue;
            }
        };
        if !seen_names.insert(spec.trigger.name.clone()) {
            errors.push(format!(
                "duplicate trigger name '{}' in '{}'",
                spec.trigger.name,
                file.display()
            ));
            continue;
        }
        specs.push(spec);
        reports.push(report);
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut managed = Vec::with_capacity(specs.len());
    for spec in specs {
        let dir = match state_dir_base {
            Some(base) => base.join(&spec.trigger.name),
            None => TriggerStore::default_dir(&spec.trigger.name).map_err(|e| vec![e])?,
        };
        let store = TriggerStore::open(&dir).map_err(|e| vec![e])?;
        managed.push(ManagedTrigger { spec, store });
    }
    Ok((managed, reports))
}

#[derive(Debug, Clone, Copy, Default)]
struct FailureStatus {
    consecutive_failures: u32,
    alerted: bool,
}

struct Adapter<'a, E: TriggerExecutor> {
    scheduler: &'a TriggerScheduler<E>,
    signals: Option<&'a ShutdownSignals>,
}

#[async_trait::async_trait]
impl<E: TriggerExecutor> Host for Adapter<'_, E> {
    type Output = Report;
    fn routes(&self) -> &Routes {
        &self.scheduler.routes
    }
    async fn ready(&self) -> Result<Vec<(i64, usize)>, String> {
        self.scheduler.inbox.blocking(|i| i.ready()).await
    }
    fn priority(&self, key: usize) -> u8 {
        self.scheduler
            .triggers
            .get(key)
            .map_or(0, |t| t.spec.trigger.priority)
    }
    async fn changed(&self) {
        self.scheduler.inbox.changed().await
    }
    async fn sleep(&self, at: i64) {
        crate::wakeup::timer::sleep_until(at).await
    }
    fn stopped(&self) -> bool {
        self.signals.is_some_and(ShutdownSignals::is_stopping)
    }
    async fn stop(&self) {
        match self.signals {
            Some(s) => stopping(s).await,
            None => std::future::pending().await,
        }
    }
    async fn perform(&self, job: Job) -> Result<Option<Report>, String> {
        match job {
            Job::Cron(idx, w) => Ok(self.scheduler.cron_tick(idx, w, self.signals).await),
            Job::Push(id) => match self
                .scheduler
                .inbox
                .blocking(move |i| i.next(Some(id)))
                .await?
            {
                Some(d) => self.scheduler.dispatch_one(d, self.signals).await,
                None => Ok(None),
            },
        }
    }
}

/// Composable background scheduler for one or more validated cron/event triggers.
pub struct TriggerScheduler<E: TriggerExecutor> {
    triggers: Vec<ManagedTrigger>,
    routes: Arc<Routes>,
    inbox: super::TriggerInbox,
    execution: Execution,
    executor: Arc<E>,
    events_tx: Option<mpsc::UnboundedSender<TriggerEngineEvent>>,
    failure_status: Mutex<HashMap<String, FailureStatus>>,
}

impl<E: TriggerExecutor> TriggerScheduler<E> {
    /// Construct a new scheduler from validated [`ManagedTrigger`]s.
    ///
    /// Fails closed if `triggers` is empty, contains duplicate trigger names, or has any invalid
    /// cron schedule expression.
    pub fn new(
        triggers: Vec<ManagedTrigger>,
        executor: Arc<E>,
        events_tx: Option<mpsc::UnboundedSender<TriggerEngineEvent>>,
    ) -> Result<Self, String> {
        Self::with_limits(triggers, executor, events_tx, 4, 256)
    }

    pub fn with_limits(
        triggers: Vec<ManagedTrigger>,
        executor: Arc<E>,
        events_tx: Option<mpsc::UnboundedSender<TriggerEngineEvent>>,
        concurrency: usize,
        capacity: usize,
    ) -> Result<Self, String> {
        let execution = Execution::new(concurrency)?;
        if !(1..=4096).contains(&capacity) {
            return Err("inbox capacity must be between 1 and 4096".into());
        }
        if triggers.is_empty() {
            return Err("TriggerScheduler requires at least one trigger".into());
        }
        let routes = Routes::compile(triggers.iter().map(|managed| {
            let meta = &managed.spec.trigger;
            (
                meta.name.as_str(),
                meta.schedule.as_deref(),
                meta.event.as_deref(),
            )
        }))?;
        let mut failure_map = HashMap::with_capacity(triggers.len());
        for managed in &triggers {
            let name = &managed.spec.trigger.name;
            let state = managed.store.load_state()?;
            failure_map.insert(
                name.clone(),
                FailureStatus {
                    consecutive_failures: state.consecutive_failures,
                    alerted: state.consecutive_failures >= managed.spec.trigger.failure_alert_after,
                },
            );
        }

        let root = triggers[0]
            .store
            .dir()
            .parent()
            .ok_or("trigger state has no parent")?;
        if triggers
            .iter()
            .any(|t| t.store.dir().parent() != Some(root))
        {
            return Err("watched triggers must share a state root".into());
        }
        let routes = Arc::new(routes);
        let inbox = super::TriggerInbox::bind(root, capacity, routes.clone(), &triggers)?;
        Ok(Self {
            inbox,
            execution,
            triggers,
            routes,
            executor,
            events_tx,
            failure_status: Mutex::new(failure_map),
        })
    }

    pub fn triggers(&self) -> &[ManagedTrigger] {
        &self.triggers
    }

    pub fn inbox(&self) -> super::TriggerInbox {
        self.inbox.clone()
    }

    /// Compute the earliest next cron wakeup strictly after `after` across all scheduled triggers,
    /// returning `(next_utc_minute, trigger_indices_due_at_that_minute)`.
    pub fn next_cron_wakeup(&self, after: OffsetDateTime) -> Option<(OffsetDateTime, Vec<usize>)> {
        self.routes.next_cron_wakeup(after)
    }

    /// Route an external event by exact `TriggerMeta.event == Some(event_name)` match, fanning out
    /// to every matching trigger.
    pub async fn route_event(
        &self,
        event_name: &str,
        payload: Value,
    ) -> Result<Vec<TickReport>, String> {
        self.route_incoming_event(IncomingWebhookEvent {
            source: "direct".into(),
            event_name: event_name.to_string(),
            payload,
            received_at: None,
        })
        .await
    }

    /// Route an [`IncomingWebhookEvent`] to every trigger whose `trigger.event` matches
    /// `incoming.event_name`.
    pub async fn route_incoming_event(
        &self,
        incoming: IncomingWebhookEvent,
    ) -> Result<Vec<TickReport>, String> {
        let direct = self.inbox.blocking(move |i| i.direct(incoming)).await?;
        let id = direct.id;
        let mut reports = Vec::new();
        let mut failure = None;
        while let Some(d) = self.inbox.blocking(move |i| i.next(Some(id))).await? {
            let idx = match d.targets.get(d.position) {
                Some(t) => self.inbox.target(t)?,
                None => usize::MAX,
            };
            let mut ticket = self.ticket(idx);
            ticket.start().await;
            match self.dispatch_one(d, None).await? {
                Some(Ok(report)) => reports.push(report),
                Some(Err(e)) => {
                    failure.get_or_insert(e);
                }
                None => {}
            }
        }
        failure.map_or(Ok(reports), Err)
    }

    /// The journal selects one destination. An abandoned claim is never
    /// re-executed blindly, even for an executor with no local receipts.
    async fn dispatch_one(
        &self,
        d: bee_orchestrator::journal::deliveries::Delivery,
        signals: Option<&ShutdownSignals>,
    ) -> Result<Option<Result<TickReport, String>>, String> {
        let event = &d.event;
        let now = match event.pinned_unix {
            Some(t) => OffsetDateTime::from_unix_timestamp(t).map_err(|e| e.to_string())?,
            None => OffsetDateTime::now_utc(),
        };
        if d.position == 0 && !d.claimed {
            self.emit(TriggerEngineEvent::EventReceived {
                timestamp_unix: now.unix_timestamp(),
                source: event.source.clone(),
                event_name: event.event_name.clone(),
            });
            self.emit(TriggerEngineEvent::EventRouted {
                timestamp_unix: now.unix_timestamp(),
                source: event.source.clone(),
                event_name: event.event_name.clone(),
                matched_triggers: d.targets.iter().map(|t| t.name.clone()).collect(),
            });
        }
        let Some(target) = d.targets.get(d.position) else {
            if !d.claimed {
                self.inbox.claim_async(&d).await?;
            }
            self.inbox.blocking(move |i| i.finish(&d)).await?;
            return Ok(None);
        };
        let idx = self.inbox.target(target)?;
        let token = d.token();
        let mut managed = self.triggers[idx].clone();
        managed.store = managed.store.for_delivery(token.clone());
        let opts = TickOptions {
            now,
            event_name: Some(event.event_name.clone()),
            event: Some(event.payload.clone()),
            ..Default::default()
        };
        let report = if d.claimed {
            match managed.store.delivery_receipt(&token)? {
                Some(DeliveryReceipt::Settled) => {}
                Some(DeliveryReceipt::WakeStarted) => {
                    super::runner::recover_delivery(&managed.spec, &managed.store, now)?
                }
                None => {
                    if !self.dead_letter(&managed, &opts, "delivery_uncertain") {
                        return Err("cannot preserve uncertain delivery".into());
                    }
                }
            }
            None
        } else {
            self.inbox.claim_async(&d).await?;
            match self.execute(&managed, &opts, signals).await {
                Some(Ok(report)) => {
                    self.record_report_events(&managed.spec, Some(&event.event_name), &report);
                    Some(Ok(report))
                }
                Some(Err(e)) => {
                    self.record_tick_error(&managed, &opts, &e);
                    if managed.store.delivery_receipt(&token)? != Some(DeliveryReceipt::Settled) {
                        return Err(format!("could not preserve failed delivery: {e}"));
                    }
                    Some(Err(format!("trigger '{}': {e}", target.name)))
                }
                None => {
                    self.record_aborted(&managed, &opts);
                    if managed.store.delivery_receipt(&token)? != Some(DeliveryReceipt::Settled) {
                        return Err("cannot preserve aborted delivery".into());
                    }
                    None
                }
            }
        };
        self.inbox.blocking(move |i| i.finish(&d)).await?;
        managed.store.forget_delivery(&token)?;
        Ok(report)
    }

    fn ticket(&self, idx: usize) -> Ticket<'_> {
        self.execution.queue(
            idx,
            self.triggers
                .get(idx)
                .map_or(0, |t| t.spec.trigger.priority),
        )
    }

    async fn cron_tick(
        &self,
        idx: usize,
        window: Window,
        signals: Option<&ShutdownSignals>,
    ) -> Option<Report> {
        let managed = &self.triggers[idx];
        let now = if signals.is_some() {
            OffsetDateTime::now_utc().max(window.now)
        } else {
            window.now
        };
        let mut opts = TickOptions {
            now,
            ..Default::default()
        };
        let state = match managed.store.load_state() {
            Ok(s) => s,
            Err(e) => {
                self.record_tick_error(managed, &opts, &e);
                return Some(Err(e));
            }
        };
        opts.scheduled_for = Some(self.routes.schedule(idx)?.due(
            window.now,
            window.after,
            state.last_schedule_minute,
        )?);
        self.emit(TriggerEngineEvent::ScheduledTick {
            timestamp_unix: now.unix_timestamp(),
            trigger: managed.spec.trigger.name.clone(),
            schedule: managed.spec.trigger.schedule.clone()?,
        });
        match self.execute(managed, &opts, signals).await {
            Some(Ok(report)) => {
                self.record_report_events(&managed.spec, None, &report);
                Some(Ok(report))
            }
            Some(Err(e)) => {
                self.record_tick_error(managed, &opts, &e);
                Some(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)))
            }
            None => {
                self.record_aborted(managed, &opts);
                None
            }
        }
    }

    /// Run one tick. `None` means the abort signal cut it short before it produced an outcome
    /// (see [`TriggerExecutor::execute_tick_abortable`]).
    async fn execute(
        &self,
        managed: &ManagedTrigger,
        opts: &TickOptions,
        signals: Option<&ShutdownSignals>,
    ) -> Option<Result<TickReport, String>> {
        match signals {
            None => Some(
                self.executor
                    .execute_tick(&managed.spec, &managed.store, opts)
                    .await,
            ),
            Some(signals) => {
                self.executor
                    .execute_tick_abortable(
                        &managed.spec,
                        &managed.store,
                        opts,
                        signals.abort.clone(),
                    )
                    .await
            }
        }
    }

    pub async fn run_due_cron_at(&self, now: OffsetDateTime) -> Vec<Report> {
        self.pass(Some(now), now, false).await
    }
    pub async fn run_once(&self, now: OffsetDateTime) -> Vec<Report> {
        self.pass(Some(now), now, true).await
    }
    async fn pass(
        &self,
        after: Option<OffsetDateTime>,
        now: OffsetDateTime,
        pushes: bool,
    ) -> Vec<Report> {
        self.drive(Some(Window { after, now }), pushes, None)
            .await
            .unwrap_or_else(|e| vec![Err(e)])
    }
    pub async fn run(&self, signals: ShutdownSignals) -> Result<(), String> {
        self.drive(None, true, Some(&signals)).await.map(|_| ())
    }

    async fn drive(
        &self,
        window: Option<Window>,
        pushes: bool,
        signals: Option<&ShutdownSignals>,
    ) -> Result<Vec<Report>, String> {
        self.execution
            .drive(
                &Adapter {
                    scheduler: self,
                    signals,
                },
                window,
                pushes,
            )
            .await
    }

    /// Write `opts.event` to `managed`'s dead-letter queue without running a tick.
    fn dead_letter(&self, managed: &ManagedTrigger, opts: &TickOptions, reason: &str) -> bool {
        let timestamp_unix = opts.now.unix_timestamp();
        let trigger = managed.spec.trigger.name.clone();
        let event_name = opts
            .event_name
            .clone()
            .or_else(|| managed.spec.trigger.event.clone());
        let entry = DeadLetterEntry {
            timestamp_unix,
            trigger: trigger.clone(),
            event_name: event_name.clone(),
            reason: reason.to_string(),
            error: None,
            dedup_key: None,
            event_payload: opts.event.clone(),
            probe_payload: None,
        };
        match managed.store.append_dlq(&entry) {
            Ok(()) => {
                self.emit(TriggerEngineEvent::EventDeadLettered {
                    timestamp_unix,
                    trigger,
                    event_name,
                    reason: reason.to_string(),
                    error: None,
                });
                true
            }
            Err(e) => {
                self.emit(TriggerEngineEvent::TickError {
                    timestamp_unix,
                    trigger,
                    event_name,
                    error: format!("delivery could not be dead-lettered ({reason}): {e}"),
                    consecutive_failures: 0,
                    dead_lettered: false,
                });
                false
            }
        }
    }

    /// A tick was cancelled by the abort signal. A wake it had started is already counted and
    /// will be retried with backoff (see [`super::runner::tick_locked`]); its event, if any, goes
    /// to the dead-letter queue.
    fn record_aborted(&self, managed: &ManagedTrigger, opts: &TickOptions) {
        let dead_lettered = opts.event.is_some() && self.dead_letter(managed, opts, "aborted");
        self.emit(TriggerEngineEvent::TickAborted {
            timestamp_unix: opts.now.unix_timestamp(),
            trigger: managed.spec.trigger.name.clone(),
            event_name: opts.event_name.clone(),
            dead_lettered,
        });
    }

    /// A tick ended in `Err`, so it produced no report, no history row and no engine event of its
    /// own. Dead-letter its event, count the failure, and say so.
    fn record_tick_error(&self, managed: &ManagedTrigger, opts: &TickOptions, error: &str) {
        let spec = &managed.spec;
        let record = record_tick_error(spec, &managed.store, opts, error);
        let timestamp_unix = opts.now.unix_timestamp();
        let event_name = opts.event_name.clone();

        let (consecutive_failures, alert) = match self.failure_status.lock() {
            Ok(mut guard) => {
                let entry = guard.entry(spec.trigger.name.clone()).or_default();
                entry.consecutive_failures = record
                    .consecutive_failures
                    .unwrap_or_else(|| entry.consecutive_failures.saturating_add(1));
                let alert = entry.consecutive_failures >= spec.trigger.failure_alert_after;
                entry.alerted |= alert;
                (entry.consecutive_failures, alert)
            }
            Err(_) => (record.consecutive_failures.unwrap_or(1), false),
        };

        self.emit(TriggerEngineEvent::TickError {
            timestamp_unix,
            trigger: spec.trigger.name.clone(),
            event_name: event_name.clone(),
            error: error.to_string(),
            consecutive_failures,
            dead_lettered: record.dead_lettered,
        });
        if record.dead_lettered {
            self.emit(TriggerEngineEvent::EventDeadLettered {
                timestamp_unix,
                trigger: spec.trigger.name.clone(),
                event_name: event_name.or_else(|| spec.trigger.event.clone()),
                reason: "tick_error".into(),
                error: Some(error.to_string()),
            });
        }
        if alert {
            self.emit(TriggerEngineEvent::FailureAlert {
                timestamp_unix,
                trigger: spec.trigger.name.clone(),
                consecutive_failures,
                threshold: spec.trigger.failure_alert_after,
                error: Some(error.to_string()),
            });
        }
    }

    fn emit(&self, event: TriggerEngineEvent) {
        if let Some(tx) = &self.events_tx {
            let _ = tx.send(event);
        }
    }

    fn record_report_events(
        &self,
        spec: &TriggerSpec,
        event_name: Option<&str>,
        report: &TickReport,
    ) {
        if report.dead_lettered {
            let (reason, error) = match &report.outcome {
                TickOutcome::ProbeFailed { error, .. } => {
                    ("probe_failed".to_string(), Some(error.clone()))
                }
                TickOutcome::WakeFailed { error, .. } => {
                    ("wake_failed".to_string(), Some(error.clone()))
                }
                TickOutcome::Suppressed { by, .. } => (by.clone(), None),
                TickOutcome::SkippedBusy {} | TickOutcome::LockStuck { .. } => {
                    ("busy".to_string(), None)
                }
                _ => ("unknown".to_string(), None),
            };
            self.emit(TriggerEngineEvent::EventDeadLettered {
                timestamp_unix: report.timestamp_unix,
                trigger: report.trigger.clone(),
                event_name: event_name
                    .map(str::to_string)
                    .or_else(|| spec.trigger.event.clone()),
                reason,
                error,
            });
        }

        for warning in &report.record_warnings {
            self.emit(TriggerEngineEvent::TickRecordWarning {
                timestamp_unix: report.timestamp_unix,
                trigger: report.trigger.clone(),
                event_name: event_name.map(str::to_string),
                warning: warning.clone(),
            });
        }

        let mut alert_event = None;
        let mut recovered_event = None;
        if let Ok(mut guard) = self.failure_status.lock() {
            let entry = guard.entry(spec.trigger.name.clone()).or_default();
            match &report.outcome {
                TickOutcome::ProbeFailed {
                    error,
                    consecutive_failures,
                    failure_alert,
                }
                | TickOutcome::WakeFailed {
                    error,
                    consecutive_failures,
                    failure_alert,
                    ..
                } => {
                    entry.consecutive_failures = *consecutive_failures;
                    if *failure_alert {
                        entry.alerted = true;
                        alert_event = Some(TriggerEngineEvent::FailureAlert {
                            timestamp_unix: report.timestamp_unix,
                            trigger: report.trigger.clone(),
                            consecutive_failures: *consecutive_failures,
                            threshold: spec.trigger.failure_alert_after,
                            error: Some(error.clone()),
                        });
                    }
                }
                // The lock holder owns trigger state, so this failure is counted in memory only.
                TickOutcome::LockStuck {
                    held_secs,
                    holder_pid,
                    ..
                } => {
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                    entry.alerted = true;
                    alert_event = Some(TriggerEngineEvent::FailureAlert {
                        timestamp_unix: report.timestamp_unix,
                        trigger: report.trigger.clone(),
                        consecutive_failures: entry.consecutive_failures,
                        threshold: spec.trigger.failure_alert_after,
                        error: Some(format!(
                            "tick lock held for {held_secs}s by pid {}; no tick of this trigger can run",
                            holder_pid.map_or_else(|| "?".to_string(), |p| p.to_string())
                        )),
                    });
                }
                // Suppressed, or handed an event that does not match, while a failed wake awaits
                // its retry: still failing, not recovered. The count can also have grown without
                // a failed tick (a wake that killed its process is counted by the next tick), so
                // this is where such a trigger crosses the alert threshold.
                TickOutcome::Suppressed { .. } | TickOutcome::CheckedNoWake { .. }
                    if report.consecutive_failures > 0 =>
                {
                    entry.consecutive_failures = report.consecutive_failures;
                    if report.failure_alert && !entry.alerted {
                        entry.alerted = true;
                        alert_event = Some(TriggerEngineEvent::FailureAlert {
                            timestamp_unix: report.timestamp_unix,
                            trigger: report.trigger.clone(),
                            consecutive_failures: report.consecutive_failures,
                            threshold: spec.trigger.failure_alert_after,
                            error: None,
                        });
                    }
                }
                TickOutcome::CheckedNoWake { .. }
                | TickOutcome::Suppressed { .. }
                | TickOutcome::Woken { .. }
                | TickOutcome::WakeBlocked { .. } => {
                    if entry.alerted
                        || entry.consecutive_failures >= spec.trigger.failure_alert_after
                    {
                        recovered_event = Some(TriggerEngineEvent::FailureRecovered {
                            timestamp_unix: report.timestamp_unix,
                            trigger: report.trigger.clone(),
                            previous_failures: entry.consecutive_failures,
                        });
                    }
                    entry.consecutive_failures = 0;
                    entry.alerted = false;
                }
                TickOutcome::SkippedSchedule { .. }
                | TickOutcome::SkippedBusy {}
                | TickOutcome::DryRunWouldWake { .. } => {}
            }
        }

        if let Some(ev) = alert_event {
            self.emit(ev);
        }
        if let Some(ev) = recovered_event {
            self.emit(ev);
        }
        self.emit(TriggerEngineEvent::TickCompleted {
            report: report.clone(),
        });
    }
}

/// Resolve once `rx` (a [`ShutdownSignals`] channel) holds `true`. Never resolves if its sender
/// goes away first.
pub async fn wait_for_abort(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(hour: u8, minute: u8, second: u8) -> OffsetDateTime {
        let date =
            time::Date::from_calendar_date(2026, time::Month::December, 6).expect("valid date");
        let t = time::Time::from_hms(hour, minute, second).expect("valid time");
        time::PrimitiveDateTime::new(date, t).assume_utc()
    }

    /// Records each tick it is handed and moves the per-minute guard as a real tick would.
    #[derive(Default)]
    struct RecordingExecutor {
        ticks: Mutex<Vec<(String, OffsetDateTime, Option<OffsetDateTime>)>>,
    }

    #[async_trait::async_trait]
    impl TriggerExecutor for RecordingExecutor {
        async fn execute_tick(
            &self,
            spec: &TriggerSpec,
            store: &TriggerStore,
            opts: &TickOptions,
        ) -> Result<TickReport, String> {
            self.ticks.lock().expect("ticks lock").push((
                spec.trigger.name.clone(),
                opts.now,
                opts.scheduled_for,
            ));
            let mut state = store.load_state()?;
            let minute = opts
                .scheduled_for
                .unwrap_or(opts.now)
                .unix_timestamp()
                .div_euclid(60);
            state.last_schedule_minute = Some(minute);
            store.save_state(&state)?;
            Ok(TickReport {
                trigger: spec.trigger.name.clone(),
                timestamp_unix: opts.now.unix_timestamp(),
                outcome: TickOutcome::CheckedNoWake { reason: None },
                llm_called: false,
                probe_calls: 0,
                probe_invocations: 0,
                probe_receipts: vec![],
                consecutive_failures: 0,
                failure_alert: false,
                dead_lettered: false,
                record_warnings: vec![],
            })
        }
    }

    fn cron_trigger(dir: &Path, name: &str, schedule: &str) -> ManagedTrigger {
        let spec = TriggerSpec::from_toml(
            &format!(
                "[trigger]\nname = \"{name}\"\nschedule = \"{schedule}\"\n\n\
                 [probe]\npolicy = \"/dev/null\"\nscript = \"return {{ wake: false }};\"\ntools = []\n\n\
                 [wake]\npolicy = \"/dev/null\"\ntask = \"Fix\"\n"
            ),
            Some(dir.to_path_buf()),
        )
        .expect("valid trigger");
        let store = TriggerStore::open(dir.join(name)).expect("state dir");
        ManagedTrigger { spec, store }
    }

    #[tokio::test]
    async fn restart_coalesces_offline_fires_once_from_each_saved_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let executor = Arc::new(RecordingExecutor::default());
        let restart = || {
            TriggerScheduler::new(
                vec![cron_trigger(dir.path(), "hourly", "0 * * * *")],
                executor.clone(),
                None,
            )
            .unwrap()
        };
        restart().pass(None, utc(8, 0, 0), false).await;
        restart().pass(None, utc(11, 7, 0), false).await;
        restart().pass(None, utc(11, 8, 0), false).await;
        let ticks = executor.ticks.lock().unwrap();
        assert_eq!(ticks.len(), 2);
        assert_eq!(ticks[1].2, Some(utc(11, 0, 0)));
    }

    /// Finding 7a: a fire that fell due while the loop was busy with a wake is evaluated once
    /// when the loop resumes. Before, `next_cron_wakeup(now)` only looked ahead, so it was lost.
    #[tokio::test]
    async fn cron_fire_missed_during_a_long_wake_is_caught_up_exactly_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = Arc::new(RecordingExecutor::default());
        let scheduler = TriggerScheduler::new(
            vec![
                cron_trigger(dir.path(), "hourly", "0 * * * *"),
                cron_trigger(dir.path(), "minutely", "* * * * *"),
                cron_trigger(dir.path(), "half-past", "30 * * * *"),
            ],
            executor.clone(),
            None,
        )
        .expect("scheduler");
        let taken = || std::mem::take(&mut *executor.ticks.lock().expect("ticks lock"));

        // The loop last evaluated cron at 10:59:30, then a wake held it until 11:07:20.
        let resumed = utc(11, 7, 20);
        scheduler.pass(Some(utc(10, 59, 30)), resumed, false).await;
        assert_eq!(
            taken(),
            vec![
                // The 11:00 fire was missed: evaluated late, against the minute it was due.
                ("hourly".to_string(), resumed, Some(utc(11, 0, 0))),
                // Eight fires were missed (11:00..=11:07); they collapse into one evaluation.
                ("minutely".to_string(), resumed, Some(resumed)),
                // "half-past" had no fire in the window and is left alone.
            ]
        );

        // Nothing is owed any more: the next pass in the same minute runs nothing.
        scheduler.pass(Some(resumed), utc(11, 7, 50), false).await;
        assert_eq!(taken(), vec![]);

        // A missed fire that another tick (system cron) has since overtaken needs no catch-up.
        let hourly = &scheduler.triggers()[0].store;
        let mut state = hourly.load_state().expect("state");
        state.last_schedule_minute = Some(utc(12, 0, 0).unix_timestamp().div_euclid(60));
        hourly.save_state(&state).expect("save");
        scheduler
            .pass(Some(utc(11, 59, 0)), utc(12, 3, 30), false)
            .await;
        let ran: Vec<String> = taken().into_iter().map(|t| t.0).collect();
        assert_eq!(ran, vec!["minutely".to_string()]);

        // Review finding 4: an external tick ran the first missed fire of a gap. The later fire
        // in the same gap is still owed; taking the earliest missed fire used to drop it.
        let dir5 = tempfile::tempdir().expect("tempdir");
        let executor5 = Arc::new(RecordingExecutor::default());
        let five = TriggerScheduler::new(
            vec![cron_trigger(dir5.path(), "five", "*/5 * * * *")],
            executor5.clone(),
            None,
        )
        .expect("scheduler");
        let store5 = &five.triggers()[0].store;
        let mut state = store5.load_state().expect("state");
        state.last_schedule_minute = Some(utc(11, 0, 0).unix_timestamp().div_euclid(60));
        store5.save_state(&state).expect("save");
        five.pass(Some(utc(10, 59, 30)), resumed, false).await;
        assert_eq!(
            std::mem::take(&mut *executor5.ticks.lock().expect("ticks lock")),
            vec![("five".to_string(), resumed, Some(utc(11, 5, 0)))]
        );
        // And once 11:05 has run, the same window owes nothing more.
        five.pass(Some(utc(10, 59, 30)), utc(11, 8, 10), false)
            .await;
        assert!(executor5.ticks.lock().expect("ticks lock").is_empty());

        // Without a catch-up window only the current minute counts, as before.
        assert!(scheduler.run_due_cron_at(utc(13, 15, 0)).await.len() == 1);
        let ran: Vec<String> = taken().into_iter().map(|t| t.0).collect();
        assert_eq!(ran, vec!["minutely".to_string()]);
    }
}
