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
use super::runner::{check_schedule_due, TickOptions, TickOutcome, TickReport};
use super::spec::TriggerSpec;
use super::store::TriggerStore;
use super::validate::{validate_trigger, ValidateOptions};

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
    for file in &trigger_files {
        let spec = match TriggerSpec::from_path(file) {
            Ok(s) => s,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if let Err(val_errs) = validate_trigger(&spec, ceiling.as_ref(), val_opts) {
            for e in val_errs {
                errors.push(format!("{}: {e}", file.display()));
            }
            continue;
        }
        if !seen_names.insert(spec.trigger.name.clone()) {
            errors.push(format!(
                "duplicate trigger name '{}' in '{}'",
                spec.trigger.name,
                file.display()
            ));
            continue;
        }
        specs.push(spec);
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
    Ok(managed)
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
        let now = incoming.received_at.unwrap_or_else(OffsetDateTime::now_utc);
        let ts = now.unix_timestamp();

        self.emit(TriggerEngineEvent::EventReceived {
            timestamp_unix: ts,
            source: incoming.source.clone(),
            event_name: incoming.event_name.clone(),
        });

        let matched_indices: Vec<usize> = self
            .triggers
            .iter()
            .enumerate()
            .filter_map(|(i, m)| {
                (m.spec.trigger.event.as_deref() == Some(incoming.event_name.as_str())).then_some(i)
            })
            .collect();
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
            let opts = TickOptions {
                now,
                event_name: Some(incoming.event_name.clone()),
                event: Some(incoming.payload.clone()),
                force: false,
                dry_run: false,
            };
            match self
                .executor
                .execute_tick(&managed.spec, &managed.store, &opts)
                .await
            {
                Ok(report) => {
                    self.record_report_events(&managed.spec, Some(&incoming.event_name), &report);
                    reports.push(report);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(format!("trigger '{}': {e}", managed.spec.trigger.name));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(reports)
    }

    /// Evaluate every scheduled trigger that is due at `now`.
    ///
    /// Performs a fast schedule & per-minute check against persisted state BEFORE calling
    /// [`TriggerExecutor::execute_tick`] so skipped ticks never construct a probe sandbox or LLM
    /// client.
    pub async fn run_due_cron_at(&self, now: OffsetDateTime) -> Vec<Result<TickReport, String>> {
        let mut results = Vec::new();
        for (idx, managed) in self.triggers.iter().enumerate() {
            if self.schedules[idx].is_none() {
                continue;
            }
            let Some(schedule_expr) = managed.spec.trigger.schedule.as_deref() else {
                continue;
            };
            // Pre-check before invoking executor (never builds a probe sandbox on skipped ticks).
            let state = match managed.store.load_state() {
                Ok(s) => s,
                Err(e) => {
                    results.push(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)));
                    continue;
                }
            };
            match check_schedule_due(&managed.spec, &state, now, false) {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(e) => {
                    results.push(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)));
                    continue;
                }
            }

            self.emit(TriggerEngineEvent::ScheduledTick {
                timestamp_unix: now.unix_timestamp(),
                trigger: managed.spec.trigger.name.clone(),
                schedule: schedule_expr.to_string(),
            });

            let opts = TickOptions {
                now,
                event_name: None,
                event: None,
                force: false,
                dry_run: false,
            };
            match self
                .executor
                .execute_tick(&managed.spec, &managed.store, &opts)
                .await
            {
                Ok(report) => {
                    self.record_report_events(&managed.spec, None, &report);
                    results.push(Ok(report));
                }
                Err(e) => {
                    results.push(Err(format!("trigger '{}': {e}", managed.spec.trigger.name)))
                }
            }
        }
        results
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

    /// Run the continuous scheduler loop until `shutdown_rx` becomes `true` (or there are no cron
    /// schedules and `incoming_rx` closes).
    ///
    /// Computes exact next cron wakeups via [`CronSchedule::next_after`] and sleeps until the
    /// earliest due trigger, an incoming event, or graceful shutdown — zero busy-waiting.
    pub async fn run(
        &self,
        mut incoming_rx: mpsc::Receiver<IncomingWebhookEvent>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), String> {
        if *shutdown_rx.borrow() {
            return Ok(());
        }

        // Evaluate any cron trigger that matches the current minute at startup (per-minute guard
        // prevents double-firing if restarted within the same UTC minute).
        let _ = self.run_due_cron_at(OffsetDateTime::now_utc()).await;

        let has_cron = self.schedules.iter().any(Option::is_some);
        let mut incoming_closed = false;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if !has_cron && incoming_closed {
                break;
            }

            let now = OffsetDateTime::now_utc();
            let next_due = self.next_cron_wakeup(now).map(|(dt, _)| dt);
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
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_ev = incoming_rx.recv(), if !incoming_closed => {
                    match maybe_ev {
                        Some(ev) => {
                            let _ = self.route_incoming_event(ev).await;
                        }
                        None => {
                            incoming_closed = true;
                        }
                    }
                }
                _ = sleep_fut, if next_due.is_some() => {
                    let fire_at = next_due.unwrap_or_else(OffsetDateTime::now_utc);
                    let eval_now = OffsetDateTime::now_utc().max(fire_at);
                    let _ = self.run_due_cron_at(eval_now).await;
                }
            }
        }

        Ok(())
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
                TickOutcome::CheckedNoWake { .. }
                | TickOutcome::Suppressed { .. }
                | TickOutcome::Woken { .. } => {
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
                TickOutcome::SkippedSchedule { .. } | TickOutcome::DryRunWouldWake { .. } => {}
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
