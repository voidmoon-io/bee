//! Transport-agnostic trigger engine events and composable [`TriggerScheduler`].
//!
//! Designed so both the CLI daemon (`bee trigger watch`) and future front ends (`bee serve`,
//! desktop apps) consume the exact same typed [`TriggerEngineEvent`] stream without duplicating
//! cron wakeup math, event fan-out routing, failure alerting/recovery, or graceful shutdown.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};

use super::cron::CronSchedule;
use super::runner::{check_schedule_due, record_tick_error, TickOptions, TickOutcome, TickReport};
use super::spec::TriggerSpec;
use super::store::{DeadLetterEntry, TriggerStore};
use super::validate::{validate_trigger, ValidateOptions, ValidationReport};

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
    /// failure, corrupt `state.json`, I/O error). No `TickCompleted` follows.
    TickError {
        timestamp_unix: i64,
        trigger: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_name: Option<String>,
        error: String,
        consecutive_failures: u32,
        /// Whether the tick's event payload was preserved in `dlq.jsonl`.
        dead_lettered: bool,
    },
    /// A tick finished and committed its outcome, but part of its record could not be written (a
    /// history row, or the dead-letter entry of an event). The `TickCompleted` that follows
    /// stands; this is not a failed tick and is not counted as one.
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

impl ShutdownSignals {
    pub fn new(graceful: watch::Receiver<bool>, abort: watch::Receiver<bool>) -> Self {
        Self { graceful, abort }
    }

    /// Graceful shutdown only: a tick in flight always runs to completion.
    pub fn graceful_only(graceful: watch::Receiver<bool>) -> Self {
        let (_never, abort) = watch::channel(false);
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
/// names), and open each trigger's [`TriggerStore`].
pub fn load_and_validate_triggers(
    paths: &[PathBuf],
    ceiling_path: Option<&Path>,
    val_opts: &ValidateOptions,
    state_dir_base: Option<&Path>,
) -> Result<Vec<ManagedTrigger>, Vec<String>> {
    load_and_validate_triggers_with_reports(paths, ceiling_path, val_opts, state_dir_base)
        .map(|(managed, _)| managed)
}

/// [`load_and_validate_triggers`], also returning each trigger's [`ValidationReport`] (in the
/// same order) so the caller can show its warnings.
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

/// Composable background scheduler for one or more validated cron/event triggers.
pub struct TriggerScheduler<E: TriggerExecutor> {
    triggers: Vec<ManagedTrigger>,
    schedules: Vec<Option<CronSchedule>>,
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
        if triggers.is_empty() {
            return Err("TriggerScheduler requires at least one trigger".into());
        }
        let mut seen = BTreeSet::new();
        let mut schedules = Vec::with_capacity(triggers.len());
        let mut failure_map = HashMap::with_capacity(triggers.len());

        for managed in &triggers {
            let name = &managed.spec.trigger.name;
            if !seen.insert(name.clone()) {
                return Err(format!("duplicate trigger name '{name}'"));
            }
            let parsed = match &managed.spec.trigger.schedule {
                Some(expr) => Some(CronSchedule::parse(expr)?),
                None => None,
            };
            schedules.push(parsed);

            let state = managed.store.load_state().unwrap_or_default();
            failure_map.insert(
                name.clone(),
                FailureStatus {
                    consecutive_failures: state.consecutive_failures,
                    alerted: state.consecutive_failures >= managed.spec.trigger.failure_alert_after,
                },
            );
        }

        Ok(Self {
            triggers,
            schedules,
            executor,
            events_tx,
            failure_status: Mutex::new(failure_map),
        })
    }

    pub fn triggers(&self) -> &[ManagedTrigger] {
        &self.triggers
    }

    /// Names of all loaded triggers subscribed to `event_name`.
    pub fn matching_event_triggers(&self, event_name: &str) -> Vec<String> {
        self.triggers
            .iter()
            .filter(|m| m.spec.trigger.event.as_deref() == Some(event_name))
            .map(|m| m.spec.trigger.name.clone())
            .collect()
    }

    /// Precomputed map of `event_name -> matched trigger count` for decoupled webhook ingress.
    pub fn event_route_counts(&self) -> Arc<HashMap<String, usize>> {
        let mut counts = HashMap::new();
        for managed in &self.triggers {
            if let Some(ev) = &managed.spec.trigger.event {
                *counts.entry(ev.clone()).or_insert(0) += 1;
            }
        }
        Arc::new(counts)
    }

    /// Compute the earliest next cron wakeup strictly after `after` across all scheduled triggers,
    /// returning `(next_utc_minute, trigger_indices_due_at_that_minute)`.
    pub fn next_cron_wakeup(&self, after: OffsetDateTime) -> Option<(OffsetDateTime, Vec<usize>)> {
        let mut earliest: Option<OffsetDateTime> = None;
        let mut indices = Vec::new();
        for (idx, sched) in self.schedules.iter().enumerate() {
            let Some(cron) = sched else {
                continue;
            };
            let Some(next_dt) = cron.next_after(after) else {
                continue;
            };
            match earliest {
                None => {
                    earliest = Some(next_dt);
                    indices.clear();
                    indices.push(idx);
                }
                Some(cur) if next_dt < cur => {
                    earliest = Some(next_dt);
                    indices.clear();
                    indices.push(idx);
                }
                Some(cur) if next_dt == cur => {
                    indices.push(idx);
                }
                Some(_) => {}
            }
        }
        earliest.map(|dt| (dt, indices))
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
        self.route_event_inner(incoming, None).await
    }

    async fn route_event_inner(
        &self,
        incoming: IncomingWebhookEvent,
        signals: Option<&ShutdownSignals>,
    ) -> Result<Vec<TickReport>, String> {
        let received = incoming.received_at.unwrap_or_else(OffsetDateTime::now_utc);
        let ts = received.unix_timestamp();

        self.emit(TriggerEngineEvent::EventReceived {
            timestamp_unix: ts,
            source: incoming.source.clone(),
            event_name: incoming.event_name.clone(),
        });

        let matched_indices = self.matching_event_indices(&incoming.event_name);
        let matched_names: Vec<String> = matched_indices
            .iter()
            .map(|&i| self.triggers[i].spec.trigger.name.clone())
            .collect();

        self.emit(TriggerEngineEvent::EventRouted {
            timestamp_unix: ts,
            source: incoming.source.clone(),
            event_name: incoming.event_name.clone(),
            matched_triggers: matched_names,
        });

        let mut reports = Vec::with_capacity(matched_indices.len());
        let mut first_err: Option<String> = None;
        for idx in matched_indices {
            let managed = &self.triggers[idx];
            // An earlier trigger's wake may have run for minutes: take a fresh clock per trigger
            // unless the caller pinned one.
            let opts = TickOptions {
                now: incoming.received_at.unwrap_or_else(OffsetDateTime::now_utc),
                event_name: Some(incoming.event_name.clone()),
                event: Some(incoming.payload.clone()),
                force: false,
                dry_run: false,
                scheduled_for: None,
            };
            if signals.is_some_and(ShutdownSignals::is_stopping) {
                self.dead_letter(managed, &opts, "shutdown");
                continue;
            }
            match self.execute(managed, &opts, signals).await {
                Some(Ok(report)) => {
                    self.record_report_events(&managed.spec, Some(&incoming.event_name), &report);
                    reports.push(report);
                }
                Some(Err(e)) => {
                    self.record_tick_error(managed, &opts, &e);
                    if first_err.is_none() {
                        first_err = Some(format!("trigger '{}': {e}", managed.spec.trigger.name));
                    }
                }
                None => self.record_aborted(managed, &opts),
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(reports)
    }

    fn matching_event_indices(&self, event_name: &str) -> Vec<usize> {
        self.triggers
            .iter()
            .enumerate()
            .filter_map(|(i, m)| (m.spec.trigger.event.as_deref() == Some(event_name)).then_some(i))
            .collect()
    }

    /// Evaluate every scheduled trigger that is due at `now`.
    ///
    /// Performs a fast schedule & per-minute check against persisted state BEFORE calling
    /// [`TriggerExecutor::execute_tick`] so skipped ticks never construct a probe sandbox or LLM
    /// client. A tick that ends in `Err` is recorded (failure counter, [`TriggerEngineEvent::TickError`])
    /// before it is returned, so a caller that drops the result loses nothing.
    pub async fn run_due_cron_at(&self, now: OffsetDateTime) -> Vec<Result<TickReport, String>> {
        self.run_cron(None, now, true, None).await
    }

    /// Evaluate scheduled triggers once each: those whose schedule matches the minute of `now`,
    /// and, when `missed_after` is set, those with a fire in `(missed_after, now]` that was never
    /// evaluated because the loop was busy with a wake. Several missed fires of one trigger
    /// collapse into a single evaluation, of the latest one that no tick has run yet.
    async fn run_cron(
        &self,
        missed_after: Option<OffsetDateTime>,
        now: OffsetDateTime,
        pin_clock: bool,
        signals: Option<&ShutdownSignals>,
    ) -> Vec<Result<TickReport, String>> {
        let mut results = Vec::new();
        for (idx, managed) in self.triggers.iter().enumerate() {
            let Some(cron) = &self.schedules[idx] else {
                continue;
            };
            let Some(schedule_expr) = managed.spec.trigger.schedule.as_deref() else {
                continue;
            };
            // Cheap gate first: nothing due this minute and no fire in the catch-up window.
            let window_fire = missed_after
                .and_then(|after| cron.next_after(after))
                .filter(|fire| *fire <= now);
            if !cron.matches(now) && window_fire.is_none() {
                continue;
            }
            if signals.is_some_and(ShutdownSignals::is_stopping) {
                break;
            }
            let tick_now = if pin_clock {
                now
            } else {
                OffsetDateTime::now_utc().max(now)
            };
            let opts_for = |scheduled_for: OffsetDateTime| TickOptions {
                now: tick_now,
                event_name: None,
                event: None,
                force: false,
                dry_run: false,
                scheduled_for: Some(scheduled_for),
            };
            // Pre-check before invoking executor (never builds a probe sandbox on skipped ticks).
            let state = match managed.store.load_state() {
                Ok(s) => s,
                Err(e) => {
                    self.record_tick_error(managed, &opts_for(now), &e);
                    results.push(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)));
                    continue;
                }
            };
            let scheduled_for = if cron.matches(now) {
                now
            } else {
                // Catch up on the latest missed fire that nothing has evaluated yet: one after
                // the window's start and after the last scheduled minute any tick (this loop or
                // an external `bee trigger tick`) ran. Taking the earliest instead would drop
                // every later fire in the gap once something else had run that first one.
                let evaluated_through = state
                    .last_schedule_minute
                    .and_then(|m| m.checked_mul(60)?.checked_add(59))
                    .and_then(|ts| OffsetDateTime::from_unix_timestamp(ts).ok());
                let after = match (missed_after, evaluated_through) {
                    (Some(a), Some(b)) => a.max(b),
                    (Some(a), None) => a,
                    (None, _) => continue,
                };
                match cron.latest_in(after, now) {
                    Some(fire) => fire,
                    None => continue,
                }
            };
            let opts = opts_for(scheduled_for);
            match check_schedule_due(&managed.spec, &state, scheduled_for, false) {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(e) => {
                    self.record_tick_error(managed, &opts, &e);
                    results.push(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)));
                    continue;
                }
            }

            self.emit(TriggerEngineEvent::ScheduledTick {
                timestamp_unix: opts.now.unix_timestamp(),
                trigger: managed.spec.trigger.name.clone(),
                schedule: schedule_expr.to_string(),
            });

            match self.execute(managed, &opts, signals).await {
                Some(Ok(report)) => {
                    self.record_report_events(&managed.spec, None, &report);
                    results.push(Ok(report));
                }
                Some(Err(e)) => {
                    self.record_tick_error(managed, &opts, &e);
                    results.push(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)));
                }
                None => self.record_aborted(managed, &opts),
            }
        }
        results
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

    /// Run a single scheduler pass at `now` (evaluating due cron triggers and draining any
    /// already-queued incoming events without blocking).
    pub async fn run_once(
        &self,
        now: OffsetDateTime,
        mut incoming_rx: Option<&mut mpsc::Receiver<IncomingWebhookEvent>>,
    ) -> Vec<Result<TickReport, String>> {
        let mut out = self.run_due_cron_at(now).await;
        if let Some(rx) = incoming_rx.as_mut() {
            while let Ok(ev) = rx.try_recv() {
                match self.route_incoming_event(ev).await {
                    Ok(reports) => out.extend(reports.into_iter().map(Ok)),
                    Err(e) => out.push(Err(e)),
                }
            }
        }
        out
    }

    /// Run the continuous scheduler loop until shutdown is requested (or there are no cron
    /// schedules and `incoming_rx` closes).
    ///
    /// Ticks run one at a time. A cron fire that falls due while a wake is running is evaluated
    /// once when the loop resumes; it is not skipped. Between ticks the loop sleeps until the
    /// earliest due trigger, an incoming event, or shutdown, with zero busy-waiting.
    ///
    /// Shutdown has two stages (see [`ShutdownSignals`]). `graceful` lets the tick in flight
    /// finish and starts nothing new; `abort` cancels the tick in flight. Either way, every event
    /// still queued on `incoming_rx` is written to its triggers' dead-letter queues before this
    /// returns: its sender was already told the event was accepted.
    pub async fn run(
        &self,
        incoming_rx: &mut mpsc::Receiver<IncomingWebhookEvent>,
        signals: ShutdownSignals,
    ) -> Result<(), String> {
        let mut shutdown_rx = signals.graceful.clone();
        let mut abort_rx = signals.abort.clone();
        if signals.is_stopping() {
            self.dead_letter_queued_events(incoming_rx, "shutdown");
            return Ok(());
        }

        // Evaluate any cron trigger that matches the current minute at startup (per-minute guard
        // prevents double-firing if restarted within the same UTC minute).
        let mut evaluated_until = OffsetDateTime::now_utc();
        self.run_cron(None, evaluated_until, false, Some(&signals))
            .await;

        let has_cron = self.schedules.iter().any(Option::is_some);
        let mut incoming_closed = false;

        loop {
            if signals.is_stopping() {
                break;
            }
            if !has_cron && incoming_closed {
                break;
            }

            // Every fire after `evaluated_until` is still owed an evaluation. One at or before
            // `now` is due, or was missed while a wake held the loop: run it now, once.
            let now = OffsetDateTime::now_utc();
            let next_due = self.next_cron_wakeup(evaluated_until).map(|(dt, _)| dt);
            if next_due.is_some_and(|due| due <= now) {
                self.run_cron(Some(evaluated_until), now, false, Some(&signals))
                    .await;
                evaluated_until = now;
                continue;
            }
            let sleep_fut = async {
                if let Some(target) = next_due {
                    let wait_ns = (target - now).whole_nanoseconds().max(0) as u64;
                    tokio::time::sleep(Duration::from_nanos(wait_ns)).await;
                    // Guard against slight timer early-wakeup so we never evaluate before `target`.
                    let after = OffsetDateTime::now_utc();
                    if after < target {
                        let rem = (target - after).whole_nanoseconds().max(0) as u64;
                        tokio::time::sleep(Duration::from_nanos(rem)).await;
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            };

            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || signals.is_stopping() {
                        break;
                    }
                }
                _ = wait_for_abort(&mut abort_rx) => break,
                maybe_ev = incoming_rx.recv(), if !incoming_closed => {
                    match maybe_ev {
                        Some(ev) => {
                            // Errors are recorded where they happen; see `record_tick_error`.
                            let _ = self.route_event_inner(ev, Some(&signals)).await;
                        }
                        None => {
                            incoming_closed = true;
                        }
                    }
                }
                // The fire is evaluated at the top of the next iteration.
                _ = sleep_fut, if next_due.is_some() => {}
            }
        }

        self.dead_letter_queued_events(incoming_rx, "shutdown");
        Ok(())
    }

    /// Close `incoming_rx` and move every event already queued on it into the dead-letter queue
    /// of each trigger subscribed to it, without running anything. Returns how many entries were
    /// written.
    ///
    /// Closing comes first. A sender that outlives its listener (a connection task still
    /// handling a request) would otherwise succeed in queueing an event after the drain, tell
    /// its client the event was accepted, and lose it when the receiver is dropped. Once closed,
    /// such a send fails and the client is told to retry, while everything buffered before the
    /// close is still received here.
    ///
    /// [`TriggerScheduler::run`] does this on its way out. Calling it again later is harmless.
    pub fn dead_letter_queued_events(
        &self,
        incoming_rx: &mut mpsc::Receiver<IncomingWebhookEvent>,
        reason: &str,
    ) -> usize {
        let mut written = 0;
        incoming_rx.close();
        while let Ok(incoming) = incoming_rx.try_recv() {
            for idx in self.matching_event_indices(&incoming.event_name) {
                let opts = TickOptions {
                    now: incoming.received_at.unwrap_or_else(OffsetDateTime::now_utc),
                    event_name: Some(incoming.event_name.clone()),
                    event: Some(incoming.payload.clone()),
                    force: false,
                    dry_run: false,
                    scheduled_for: None,
                };
                if self.dead_letter(&self.triggers[idx], &opts, reason) {
                    written += 1;
                }
            }
        }
        written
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
                    error: format!("event lost: cannot dead-letter it ({reason}): {e}"),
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
                // The lock holder owns `state.json`, so this failure is counted in memory only.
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
        scheduler
            .run_cron(Some(utc(10, 59, 30)), resumed, true, None)
            .await;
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
        scheduler
            .run_cron(Some(resumed), utc(11, 7, 50), true, None)
            .await;
        assert_eq!(taken(), vec![]);

        // A missed fire that another tick (system cron) has since overtaken needs no catch-up.
        let hourly = &scheduler.triggers()[0].store;
        let mut state = hourly.load_state().expect("state");
        state.last_schedule_minute = Some(utc(12, 0, 0).unix_timestamp().div_euclid(60));
        hourly.save_state(&state).expect("save");
        scheduler
            .run_cron(Some(utc(11, 59, 0)), utc(12, 3, 30), true, None)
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
        five.run_cron(Some(utc(10, 59, 30)), resumed, true, None)
            .await;
        assert_eq!(
            std::mem::take(&mut *executor5.ticks.lock().expect("ticks lock")),
            vec![("five".to_string(), resumed, Some(utc(11, 5, 0)))]
        );
        // And once 11:05 has run, the same window owes nothing more.
        five.run_cron(Some(utc(10, 59, 30)), utc(11, 8, 10), true, None)
            .await;
        assert!(executor5.ticks.lock().expect("ticks lock").is_empty());

        // Without a catch-up window only the current minute counts, as before.
        assert!(scheduler.run_due_cron_at(utc(13, 15, 0)).await.len() == 1);
        let ran: Vec<String> = taken().into_iter().map(|t| t.0).collect();
        assert_eq!(ran, vec!["minutely".to_string()]);
    }
}
