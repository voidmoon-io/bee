//! Trigger tick orchestrator: schedule/event gate → zero-LLM probe → cooldown/rate-limit →
//! nonced `<untrusted-data>` framed wake dispatch (MOON-344).

use std::future::Future;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::provider::framing::{frame_untrusted, sanitize_for_nonce};
use crate::sandbox::Sandbox;
use crate::tools::ToolRegistry;
use crate::workflow::{
    run_workflow, WorkflowRunOptions, WorkflowRunStatus, WorkflowSpec, WorkflowTriggerContext,
};

use super::cron::CronSchedule;
use super::probe::{ProbeRunConfig, ProbeToolCall};
use super::spec::TriggerSpec;
use super::store::{
    DeadLetterEntry, TickHistoryEntry, TickOutcomeKind, TriggerState, TriggerStore,
};

/// Options for one [`tick`] evaluation.
#[derive(Debug, Clone)]
pub struct TickOptions {
    /// Timestamp at which to evaluate the cron schedule, cooldowns, and rate window.
    pub now: OffsetDateTime,
    /// Optional expected event name (e.g. `"github.release"`). When set, [`tick`] fails closed
    /// unless `spec.trigger.event == Some(event_name)`.
    pub event_name: Option<String>,
    /// Optional event payload (for `event = "..."` triggers, or passed through on `--event-*`).
    pub event: Option<Value>,
    /// Bypass the cron schedule check and run the probe immediately.
    pub force: bool,
    /// Run the deterministic probe and evaluate dedup/rate limits, but never invoke the wake
    /// callback or persist wake timestamps (still persists `next_state`? No — dry-run leaves
    /// wake state untouched so operators can test triggers safely!).
    pub dry_run: bool,
    /// The cron fire this tick evaluates, when that is not the minute of `now`: a scheduler
    /// catching up on a fire it missed during a long wake. Only the schedule match and the
    /// per-minute guard use it; every persisted timestamp still comes from `now`.
    pub scheduled_for: Option<OffsetDateTime>,
}

impl Default for TickOptions {
    fn default() -> Self {
        Self {
            now: OffsetDateTime::now_utc(),
            event_name: None,
            event: None,
            force: false,
            dry_run: false,
            scheduled_for: None,
        }
    }
}

/// Untrusted wake context handed to the wake callback ONLY when the probe fires and is not
/// suppressed by cooldown or rate limits.
#[derive(Debug, Clone, Serialize)]
pub struct WakeContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_run_id: Option<String>,
    pub trigger_name: String,
    pub reason: Option<String>,
    pub dedup_key: Option<String>,
    pub payload: Option<Value>,
    pub event: Option<Value>,
    pub probe_receipts: Vec<String>,
    pub probe_calls: Vec<ProbeToolCall>,
    /// Pre-framed `<untrusted-data source="trigger:<name>" nonce="...">...</untrusted-data>`
    /// envelope ready to append to the operator's base task prompt.
    pub framed_envelope: String,
}

/// Summary returned by the wake callback after running the target agent or workflow.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WakeOutcome {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Workflow run ID when this wake executed a `wake.workflow` target (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_run_id: Option<String>,
    /// Terminal workflow status (`completed`, `blocked`, `failed`, `running`) when this wake
    /// executed a `wake.workflow` target (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_status: Option<String>,
}

impl WakeContext {
    /// Convert this trigger wake context into a [`WorkflowTriggerContext`] for `wake.workflow`
    /// execution (MOON-381): structured JSON payload for deterministic stages and the already-nonced
    /// `<untrusted-data source="trigger:<name>" nonce="...">` envelope for `agent` stages.
    pub fn to_workflow_trigger_context(&self) -> WorkflowTriggerContext {
        WorkflowTriggerContext {
            trigger_name: self.trigger_name.clone(),
            structured_payload: json!({
                "trigger": self.trigger_name,
                "reason": self.reason,
                "dedup_key": self.dedup_key,
                "payload": self.payload,
                "event": self.event,
                "probe_receipts": self.probe_receipts,
            }),
            framed_envelope: self.framed_envelope.clone(),
        }
    }
}

/// Execute a `wake.workflow` target for a trigger wake (MOON-381), injecting the structured trigger
/// payload and nonced `<untrusted-data>` envelope into `run_workflow` and returning a [`WakeOutcome`]
/// carrying `workflow_run_id` and `workflow_status`.
///
/// The returned [`WakeOutcome`] carries the terminal `workflow_status`. [`tick`] records `failed`
/// and `running` as `WakeFailed` (preserving `cursor_state` and incrementing
/// `consecutive_failures`) and `blocked` as [`TickOutcome::WakeBlocked`]; `workflow_run_id` and
/// `workflow_status` are kept in trigger history either way.
pub async fn execute_workflow_wake(
    workflow_path: &Path,
    wake_ctx: &WakeContext,
    mut opts: WorkflowRunOptions,
) -> Result<WakeOutcome, String> {
    let (wf_spec, wf_dir) =
        WorkflowSpec::from_path(workflow_path).map_err(|e| format!("wake.workflow error: {e}"))?;
    opts.workflow_dir = wf_dir;
    if let Some(id) = &wake_ctx.workflow_run_id {
        opts.run_id = Some(id.clone());
    }
    opts.trigger_context = Some(wake_ctx.to_workflow_trigger_context());
    let report = run_workflow(&wf_spec, &opts)
        .await
        .map_err(|e| format!("wake.workflow '{}' failed: {e}", wf_spec.name))?;
    let wf_status = match report.status {
        WorkflowRunStatus::Completed => "completed",
        WorkflowRunStatus::Blocked => "blocked",
        WorkflowRunStatus::Failed => "failed",
        WorkflowRunStatus::Running => "running",
    };
    let detail = format!(
        "workflow '{}' run {} ({} stage(s), status={wf_status})",
        report.workflow_name,
        report.run_id,
        report.stages.len()
    );
    Ok(WakeOutcome {
        status: wf_status.to_string(),
        detail: Some(detail),
        workflow_run_id: Some(report.run_id),
        workflow_status: Some(wf_status.to_string()),
    })
}

/// Detailed outcome of one trigger tick.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TickOutcome {
    SkippedSchedule {
        schedule: String,
    },
    /// Another tick of this trigger was in progress, so this one gave up without running.
    SkippedBusy {},
    /// Another tick of this trigger has held the tick lock for longer than
    /// [`TICK_LOCK_STUCK_SECS`]: its holder is probably hung, and until it goes away no tick of
    /// this trigger can run. Reported as a failure, unlike an ordinary short overlap.
    LockStuck {
        /// Seconds since the holder took the lock.
        held_secs: u64,
        /// Process that took the lock, as recorded in the journal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder_pid: Option<u32>,
        threshold_secs: u64,
    },
    CheckedNoWake {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Suppressed {
        by: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    DryRunWouldWake {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        framed_envelope: String,
    },
    Woken {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        wake_outcome: WakeOutcome,
    },
    /// The wake ran and its workflow ended in `blocked`, a designed terminal state: the run is
    /// checkpointed and waits for an operator. Not a failure, and not retried.
    WakeBlocked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        wake_outcome: WakeOutcome,
    },
    ProbeFailed {
        error: String,
        consecutive_failures: u32,
        failure_alert: bool,
    },
    WakeFailed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        error: String,
        consecutive_failures: u32,
        failure_alert: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workflow_run_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workflow_status: Option<String>,
    },
}

impl TickOutcome {
    /// The persisted history kind. Three outcomes have none of their own: `SkippedBusy` writes no
    /// history at all and reports as a skip, `LockStuck` is stored as a skip whose `error` names
    /// the stuck holder, and `WakeBlocked` is stored as `Woken` with `wake_status = "blocked"`.
    /// Use [`TickOutcome::label`] to tell them apart.
    pub fn kind(&self) -> TickOutcomeKind {
        match self {
            Self::SkippedSchedule { .. } | Self::SkippedBusy {} | Self::LockStuck { .. } => {
                TickOutcomeKind::SkippedSchedule
            }
            Self::WakeBlocked { .. } => TickOutcomeKind::Woken,
            Self::CheckedNoWake { .. } => TickOutcomeKind::CheckedNoWake,
            Self::Suppressed { .. } => TickOutcomeKind::Suppressed,
            Self::DryRunWouldWake { .. } => TickOutcomeKind::DryRunWouldWake,
            Self::Woken { .. } => TickOutcomeKind::Woken,
            Self::ProbeFailed { .. } => TickOutcomeKind::ProbeFailed,
            Self::WakeFailed { .. } => TickOutcomeKind::WakeFailed,
        }
    }

    /// Stable snake_case name of this outcome, the same string as its serialized `kind` tag.
    pub fn label(&self) -> &'static str {
        match self {
            Self::SkippedSchedule { .. } => "skipped_schedule",
            Self::SkippedBusy {} => "skipped_busy",
            Self::LockStuck { .. } => "lock_stuck",
            Self::CheckedNoWake { .. } => "checked_no_wake",
            Self::Suppressed { .. } => "suppressed",
            Self::DryRunWouldWake { .. } => "dry_run_would_wake",
            Self::Woken { .. } => "woken",
            Self::WakeBlocked { .. } => "wake_blocked",
            Self::ProbeFailed { .. } => "probe_failed",
            Self::WakeFailed { .. } => "wake_failed",
        }
    }
}

/// Full report returned by [`tick`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TickReport {
    pub trigger: String,
    pub timestamp_unix: i64,
    pub outcome: TickOutcome,
    /// True ONLY when the wake callback was actually invoked. Guaranteed `false` for
    /// `SkippedSchedule`, `SkippedBusy`, `LockStuck`, `CheckedNoWake`, `Suppressed`,
    /// `DryRunWouldWake`, and `ProbeFailed`.
    pub llm_called: bool,
    pub probe_calls: usize,
    pub probe_invocations: u32,
    pub probe_receipts: Vec<String>,
    pub consecutive_failures: u32,
    pub failure_alert: bool,
    /// True when the event payload for this tick was persisted to the dead-letter queue (event-driven
    /// `ProbeFailed`, `WakeFailed`, `SkippedBusy`, `LockStuck`, or `Suppressed` by `rate_limit`
    /// or `backoff`).
    #[serde(default)]
    pub dead_lettered: bool,
    /// An audit history insert failed. The outcome stands and must not be
    /// recorded again as a failed tick.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_warnings: Vec<String>,
}

/// Generate a fresh 96-bit base64url-safe nonce for `<untrusted-data>` wake envelopes.
fn fresh_nonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut bytes = [0u8; 12];
    let mut filled = false;
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut bytes).is_ok() {
                filled = true;
            }
        }
    }
    if !filled {
        let s1 = RandomState::new().build_hasher().finish().to_le_bytes();
        let s2 = RandomState::new().build_hasher().finish().to_le_bytes();
        bytes[..8].copy_from_slice(&s1);
        bytes[8..].copy_from_slice(&s2[..4]);
    }
    // 24 lowercase hex chars = 96 bits of entropy, safe in XML attributes.
    let mut out = String::with_capacity(24);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Build the nonced `<untrusted-data source="trigger:<name>" nonce="...">` envelope carrying
/// probe reason, dedup key, payload, event, and probe receipt IDs. Neutralizes any closing
/// `</untrusted-data>` tag or literal nonce inside untrusted probe fields.
pub fn build_wake_envelope(
    trigger_name: &str,
    reason: Option<&str>,
    dedup_key: Option<&str>,
    payload: Option<&Value>,
    event: Option<&Value>,
    probe_receipts: &[String],
) -> String {
    let nonce = fresh_nonce();
    let body = serde_json::to_string_pretty(&json!({
        "trigger": trigger_name,
        "reason": reason,
        "dedup_key": dedup_key,
        "payload": payload,
        "event": event,
        "probe_receipts": probe_receipts,
    }))
    .unwrap_or_else(|_| "{}".into());
    let clean = sanitize_for_nonce(&body, &nonce);
    let source = format!("trigger:{trigger_name}");
    frame_untrusted(&source, &clean, &nonce)
}

/// Check whether a scheduled trigger is due at `now` (honoring `--force`, cron match, and the
/// per-minute guard against double-firing within the same UTC minute).
///
/// The guard also skips a minute that a later scheduled tick has already passed: a catch-up fire
/// chosen before the lock was taken may have been overtaken by another process since.
///
/// Returns `Ok(None)` when the trigger should run, or `Ok(Some(schedule))` when it should skip.
pub fn check_schedule_due(
    spec: &TriggerSpec,
    state: &TriggerState,
    now: OffsetDateTime,
    force: bool,
) -> Result<Option<String>, String> {
    if force {
        return Ok(None);
    }
    let Some(schedule_expr) = &spec.trigger.schedule else {
        return Ok(None);
    };
    let schedule = CronSchedule::parse(schedule_expr)?;
    if schedule
        .due(now, Some(now), state.last_schedule_minute)
        .is_none()
    {
        return Ok(Some(schedule_expr.clone()));
    }
    Ok(None)
}

use bee_orchestrator::trigger::{clamp_future_timestamps, Decision, WakeLimits};
pub use bee_orchestrator::trigger::{
    wake_backoff_secs, WAKE_BACKOFF_BASE_SECS, WAKE_BACKOFF_MAX_SECS,
};

/// How long another tick may hold the tick lock before a tick that finds it held reports
/// [`TickOutcome::LockStuck`] instead of an ordinary [`TickOutcome::SkippedBusy`]. Generous on
/// purpose: a wake is a whole model episode or workflow and may legitimately run for hours.
pub const TICK_LOCK_STUCK_SECS: u64 = 6 * 3600;

pub use bee_orchestrator::journal::triggers::TickLockInfo;
pub fn read_tick_lock_info(store: &TriggerStore) -> Option<TickLockInfo> {
    store.owner().ok().filter(|i| i.pid != 0)
}
#[derive(Debug)]
pub struct TickLock {
    _lease: super::store::TriggerLock,
    store: TriggerStore,
}
impl TickLock {
    fn interrupted_wake(&self) -> Result<Option<i64>, String> {
        Ok(self.store.owner()?.wake_started_unix)
    }
}
pub fn try_lock_tick(store: &TriggerStore) -> Result<Option<TickLock>, String> {
    try_lock_tick_at(store, OffsetDateTime::now_utc())
}
pub fn try_lock_tick_at(
    store: &TriggerStore,
    now: OffsetDateTime,
) -> Result<Option<TickLock>, String> {
    Ok(store
        .begin_tick(now.unix_timestamp())?
        .map(|lease| TickLock {
            _lease: lease,
            store: store.clone(),
        }))
}

pub(super) fn recover_delivery(
    spec: &TriggerSpec,
    store: &TriggerStore,
    now: OffsetDateTime,
) -> Result<(), String> {
    if store.owner()?.wake_started_unix.is_some() {
        let lock = try_lock_tick_at(store, now)?
            .ok_or("interrupted delivery still has an active owner")?;
        recover_wake(
            spec,
            store,
            &lock,
            &mut store.load_state()?,
            now.unix_timestamp(),
        )?;
    }
    Ok(())
}

fn recover_wake(
    spec: &TriggerSpec,
    store: &TriggerStore,
    lock: &TickLock,
    state: &mut TriggerState,
    now_unix: i64,
) -> Result<Vec<String>, String> {
    if let Some(started_unix) = lock.interrupted_wake()? {
        let handoff = store.handoff()?;
        if let Some(h) = &handoff {
            match store.workflows().load(&h.run) {
                Ok(run) if run.status==WorkflowRunStatus::Running=>return Err(format!("interrupted workflow {} requires reconciliation or resume before the next tick",h.run)),
                Ok(run) if matches!(run.status,WorkflowRunStatus::Completed|WorkflowRunStatus::Blocked)=>{
                    *state=h.success.clone();
                    let mut row=history_row(spec,now_unix,TickOutcomeKind::Woken,state);
                    row.workflow_run_id=Some(h.run.clone());
                    row.workflow_status=Some(if run.status==WorkflowRunStatus::Completed{"completed"}else{"blocked"}.into());
                    row.wake_status=row.workflow_status.clone();
                    row.llm_called=run.total_llm_calls>0;
                    return Ok(store.settle_interrupted(state,&row)?.warnings);
                }
                Ok(_)|Err(bee_orchestrator::workflow::execution::CheckpointError::NotFound(_))=>{},
                Err(e)=>return Err(e.to_string()),
            }
        }
        state.fail_wake();
        let mut row = history_row(spec, now_unix, TickOutcomeKind::WakeFailed, state);
        row.workflow_run_id = handoff.map(|h| h.run);
        row.llm_called = true;
        row.wake_status = Some("interrupted".into());
        row.error = Some(format!(
                "the wake started at {started_unix} never concluded: its process was killed or its tick was aborted"
            ));
        return Ok(store.settle_interrupted(state, &row)?.warnings);
    }

    Ok(vec![])
}

/// Fail closed unless an explicitly named incoming event is the one this trigger subscribes to.
fn check_event_name(spec: &TriggerSpec, opts: &TickOptions) -> Result<(), String> {
    if let Some(incoming_event) = opts.event_name.as_deref() {
        if spec.trigger.event.as_deref() != Some(incoming_event) {
            return Err(format!(
                "trigger '{}' expects event {:?}, got '{incoming_event}'",
                spec.trigger.name, spec.trigger.event
            ));
        }
    }
    Ok(())
}

fn is_event_tick(spec: &TriggerSpec, opts: &TickOptions) -> bool {
    spec.trigger.event.is_some() || opts.event.is_some()
}

fn dlq_row(
    spec: &TriggerSpec,
    opts: &TickOptions,
    timestamp_unix: i64,
    reason: &str,
    error: Option<String>,
) -> DeadLetterEntry {
    DeadLetterEntry {
        timestamp_unix,
        trigger: spec.trigger.name.clone(),
        event_name: opts
            .event_name
            .clone()
            .or_else(|| spec.trigger.event.clone()),
        reason: reason.into(),
        error,
        dedup_key: None,
        event_payload: opts.event.clone(),
        probe_payload: None,
    }
}

fn history_row(
    spec: &TriggerSpec,
    timestamp_unix: i64,
    outcome: TickOutcomeKind,
    state: &TriggerState,
) -> TickHistoryEntry {
    TickHistoryEntry {
        timestamp_unix,
        trigger: spec.trigger.name.clone(),
        outcome,
        llm_called: false,
        reason: None,
        dedup_key: None,
        suppressed_by: None,
        error: None,
        probe_calls: 0,
        probe_invocations: 0,
        probe_receipts: vec![],
        consecutive_failures: state.consecutive_failures,
        failure_alert: state.consecutive_failures >= spec.trigger.failure_alert_after,
        wake_status: None,
        workflow_run_id: None,
        workflow_status: None,
    }
}

/// Report for a tick that found another tick of the same trigger in progress. Nothing ran and
/// no state was written; an event carried by this tick is dead-lettered so it is not lost.
///
/// An ordinary overlap is [`TickOutcome::SkippedBusy`]. When the holder took the lock more than
/// [`TICK_LOCK_STUCK_SECS`] before `opts.now`, the report is [`TickOutcome::LockStuck`] with
/// `failure_alert` set, and a history row says so: a hung holder would otherwise make every tick
/// succeed silently. Trigger state belongs to the holder and is left alone, so the persisted
/// `consecutive_failures` does not move; the alert is carried by the report and the history row.
pub fn busy_report(
    spec: &TriggerSpec,
    store: &TriggerStore,
    opts: &TickOptions,
) -> Result<TickReport, String> {
    check_event_name(spec, opts)?;
    let now_unix = opts.now.unix_timestamp();
    let mut dead_lettered = false;
    if is_event_tick(spec, opts) && !opts.dry_run {
        store.append_dlq(&dlq_row(spec, opts, now_unix, "busy", None))?;
        dead_lettered = true;
    }
    let mut report = TickReport {
        trigger: spec.trigger.name.clone(),
        timestamp_unix: now_unix,
        outcome: TickOutcome::SkippedBusy {},
        llm_called: false,
        probe_calls: 0,
        probe_invocations: 0,
        probe_receipts: vec![],
        consecutive_failures: 0,
        failure_alert: false,
        dead_lettered,
        record_warnings: vec![],
    };
    let stuck = read_tick_lock_info(store).and_then(|holder| {
        let held_secs = u64::try_from(now_unix.saturating_sub(holder.taken_unix)).ok()?;
        (held_secs >= TICK_LOCK_STUCK_SECS).then_some((holder, held_secs))
    });
    let Some((holder, held_secs)) = stuck else {
        return Ok(report);
    };

    let state = store.load_state().unwrap_or_default();
    report.consecutive_failures = state.consecutive_failures;
    report.failure_alert = true;
    report.outcome = TickOutcome::LockStuck {
        held_secs,
        holder_pid: Some(holder.pid),
        threshold_secs: TICK_LOCK_STUCK_SECS,
    };
    if !opts.dry_run {
        let mut row = history_row(spec, now_unix, TickOutcomeKind::SkippedSchedule, &state);
        row.error = Some(format!(
            "tick lock held for {held_secs}s by pid {} (stuck threshold {TICK_LOCK_STUCK_SECS}s); no tick can run until that process is gone",
            holder.pid
        ));
        row.failure_alert = true;
        if let Err(e) = store.append_history(&row) {
            report
                .record_warnings
                .push(format!("history row not written: {e}"));
        }
    }
    Ok(report)
}

/// The `SkippedSchedule` report for a scheduled trigger that is not due, or `None` when the tick
/// should go on to run its probe. Call with the tick lock held, before building a probe session.
pub fn schedule_skip_report(
    spec: &TriggerSpec,
    store: &TriggerStore,
    lock: &TickLock,
    opts: &TickOptions,
) -> Result<Option<TickReport>, String> {
    if lock.store.dir() != store.dir() {
        return Err("tick lease belongs to a different trigger store".into());
    }
    let state = store.load_state()?;
    let due_at = opts.scheduled_for.unwrap_or(opts.now);
    Ok(
        check_schedule_due(spec, &state, due_at, opts.force)?.map(|schedule| TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: opts.now.unix_timestamp(),
            outcome: TickOutcome::SkippedSchedule { schedule },
            llm_called: false,
            probe_calls: 0,
            probe_invocations: 0,
            probe_receipts: vec![],
            consecutive_failures: state.consecutive_failures,
            failure_alert: state.consecutive_failures >= spec.trigger.failure_alert_after,
            dead_lettered: false,
            record_warnings: vec![],
        }),
    )
}

/// What [`record_tick_error`] managed to persist.
#[derive(Debug, Clone, Copy, Default)]
pub struct TickErrorRecord {
    /// Persisted `consecutive_failures` after the bump, when trigger state could be updated.
    pub consecutive_failures: Option<u32>,
    /// True when the tick's event payload was written to the dead-letter queue.
    pub dead_lettered: bool,
}

/// Record a tick that ended in `Err` instead of a [`TickReport`] (unreadable policy, probe
/// session setup failure, corrupt or unwritable trigger state): dead-letter its event and bump
/// the persisted failure counter. Only for an `Err`: a tick that returned a report has recorded
/// its own outcome, even when the report carries `record_warnings`. Best effort by design, because the failure being recorded may be
/// the state directory itself; the caller still has to surface `error`.
pub fn record_tick_error(
    spec: &TriggerSpec,
    store: &TriggerStore,
    opts: &TickOptions,
    error: &str,
) -> TickErrorRecord {
    let mut record = TickErrorRecord::default();
    // A dry run records nothing, and an event addressed to another trigger is a caller mistake,
    // not this trigger's failure.
    if opts.dry_run || check_event_name(spec, opts).is_err() {
        return record;
    }
    let now_unix = opts.now.unix_timestamp();
    let entry = is_event_tick(spec, opts)
        .then(|| dlq_row(spec, opts, now_unix, "tick_error", Some(error.to_string())));
    if let Ok(Some(_lease)) = store.acquire(false) {
        if let Ok(Some(count)) = store.fail_tick(now_unix, entry.as_ref()) {
            record.consecutive_failures = Some(count);
            record.dead_lettered = entry.is_some();
            return record;
        }
    }
    // A busy or unreadable cursor must not prevent preserving the delivery.
    record.dead_lettered = entry.is_some_and(|row| store.append_dlq(&row).is_ok());
    record
}

/// Execute one trigger tick, or report [`TickOutcome::SkippedBusy`] at once when another tick of
/// the same trigger is in progress. See [`tick_locked`] for the steps.
pub async fn tick<F, Fut>(
    spec: &TriggerSpec,
    store: &TriggerStore,
    probe_registry: &ToolRegistry,
    probe_sandbox: &mut Sandbox,
    opts: &TickOptions,
    wake_fn: F,
) -> Result<TickReport, String>
where
    F: FnOnce(WakeContext) -> Fut,
    Fut: Future<Output = Result<WakeOutcome, String>>,
{
    let Some(lock) = try_lock_tick_at(store, opts.now)? else {
        return busy_report(spec, store, opts);
    };
    tick_locked(
        spec,
        store,
        &lock,
        probe_registry,
        probe_sandbox,
        opts,
        wake_fn,
    )
    .await
}

/// Execute one trigger tick with the tick lock already held (take it with [`try_lock_tick`]
/// before building the probe session):
/// 1. Check cron schedule match and per-minute guard (unless `opts.force` or event trigger).
/// 2. Run the zero-LLM script probe through the workflow engine.
/// 3. Apply retry backoff, dedup cooldown and sliding rate-window checks.
/// 4. ONLY if `wake == true` and not suppressed (and not `dry_run`), count the wake against the
///    cooldown and rate window, persist that, and then invoke `wake_fn`.
/// 5. Persist updated state, dead-letter entry and audit history row.
///
/// A wake is counted before it runs, as a failure until it reports otherwise. A wake that fails,
/// or that never returns because the process died, is therefore still rate-limited and backed
/// off, and `cursor_state` stays put so its condition is retried instead of dropped. A wake that
/// never returned is also found by the next tick (through the marker in the journal) and
/// counted in `consecutive_failures`, so a wake that keeps killing its process reaches the
/// failure alert.
///
/// `Err` means the tick has no recorded outcome; record it with [`record_tick_error`]. A tick
/// whose outcome and state were committed reports audit failures through
/// [`TickReport::record_warnings`]. Required dead letters commit with the state.
pub async fn tick_locked<F, Fut>(
    spec: &TriggerSpec,
    store: &TriggerStore,
    lock: &TickLock,
    probe_registry: &ToolRegistry,
    probe_sandbox: &mut Sandbox,
    opts: &TickOptions,
    wake_fn: F,
) -> Result<TickReport, String>
where
    F: FnOnce(WakeContext) -> Fut,
    Fut: Future<Output = Result<WakeOutcome, String>>,
{
    tick_locked_with_hooks(
        spec,
        store,
        lock,
        probe_registry,
        probe_sandbox,
        &[],
        false,
        None,
        opts,
        wake_fn,
    )
    .await
}

/// [`tick_locked`] with configured lifecycle hooks for probe tool calls and optional ceiling
/// confinement for `probe.script_path`.
#[allow(clippy::too_many_arguments)]
pub async fn tick_locked_with_hooks<F, Fut>(
    spec: &TriggerSpec,
    store: &TriggerStore,
    lock: &TickLock,
    probe_registry: &ToolRegistry,
    probe_sandbox: &mut Sandbox,
    probe_hooks: &[Box<dyn crate::hooks::LoopHook>],
    confined: bool,
    controller: Option<&crate::workflow::program::WakeProgram>,
    opts: &TickOptions,
    wake_fn: F,
) -> Result<TickReport, String>
where
    F: FnOnce(WakeContext) -> Fut,
    Fut: Future<Output = Result<WakeOutcome, String>>,
{
    let now_unix = opts.now.unix_timestamp();
    let is_event_tick = is_event_tick(spec, opts);
    let alert_after = spec.trigger.failure_alert_after;

    // Enforce explicit event-name matching fail-closed before touching state or running the probe.
    check_event_name(spec, opts)?;

    // 1. Schedule gate (skipped on --force or event-driven triggers), then load persisted state.
    if let Some(report) = schedule_skip_report(spec, store, lock, opts)? {
        return Ok(report);
    }
    let mut state = store.load_state()?;
    let guard = crate::workflow::program::WakeProgram::open(
        controller,
        store,
        &spec.trigger.name,
        opts.dry_run,
        state.controlled,
    )?;
    state.controlled = guard.is_some();
    let mut record_warnings: Vec<String> = Vec::new();

    if !opts.dry_run {
        record_warnings.extend(recover_wake(spec, store, lock, &mut state, now_unix)?);
    }

    // 2. Prune expired windows & run the ZERO-LLM probe. A timestamp later than `now` (the
    //    clock stepped back) carries no usable age: count it from now, which bounds every wait
    //    by its own window instead of by the size of the step.
    clamp_future_timestamps(&mut state, now_unix);
    state.prune(
        now_unix,
        spec.trigger.cooldown_secs,
        spec.trigger.rate_window_secs,
    );
    let language = spec.probe_language()?;
    let source = spec.load_probe_source_confined(confined)?;
    let probe_cfg = ProbeRunConfig {
        trigger_name: spec.trigger.name.clone(),
        language,
        source,
        state: state.cursor_state.clone(),
        event: opts.event.clone(),
        now_unix,
        max_calls: spec.probe.max_calls,
        max_runs: spec.probe.max_runs,
        timeout_secs: spec.probe.timeout_secs,
    };

    let probe_result = super::probe::run_event_probe(
        &probe_cfg,
        probe_registry,
        probe_sandbox,
        probe_hooks,
        opts.event_name.as_deref().or(spec.trigger.event.as_deref()),
    )
    .await;
    let scheduled_for = (spec.trigger.schedule.is_some() && !opts.force)
        .then(|| opts.scheduled_for.unwrap_or(opts.now).unix_timestamp());
    state.record_tick(now_unix, scheduled_for);

    let probe_res = match probe_result {
        Ok(res) => res,
        Err(err) => {
            // Honest failure reporting: NEVER record CheckedNoWake and NEVER overwrite cursor_state.
            let error = err.to_string();
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_outcome = Some(TickOutcomeKind::ProbeFailed);
            let failure_alert = state.consecutive_failures >= alert_after;
            let mut dead_lettered = false;
            if !opts.dry_run {
                let mut row = history_row(spec, now_unix, TickOutcomeKind::ProbeFailed, &state);
                row.error = Some(error.clone());
                let dlq = is_event_tick
                    .then(|| dlq_row(spec, opts, now_unix, "probe_failed", Some(error.clone())));
                let recorded = store.settle(&state, &row, dlq.as_ref())?;
                dead_lettered = recorded.dead_lettered;
                record_warnings.extend(recorded.warnings);
            }
            return Ok(TickReport {
                trigger: spec.trigger.name.clone(),
                timestamp_unix: now_unix,
                outcome: TickOutcome::ProbeFailed {
                    error,
                    consecutive_failures: state.consecutive_failures,
                    failure_alert,
                },
                llm_called: false,
                probe_calls: 0,
                probe_invocations: 0,
                probe_receipts: vec![],
                consecutive_failures: state.consecutive_failures,
                failure_alert,
                dead_lettered,
                record_warnings,
            });
        }
    };

    // Probe succeeded cleanly: collect receipt IDs (defer committing `cursor_state` and resetting
    // `consecutive_failures` until after wake succeeds so a failed wake never drops an event).
    let probe_calls_count = probe_res.calls.len();
    let probe_invocations = probe_res.invocations;
    let probe_receipts: Vec<String> = probe_res
        .calls
        .iter()
        .filter_map(|c| c.receipt_id.clone())
        .collect();
    let verdict = probe_res.verdict;
    let probe_row = |kind: TickOutcomeKind, state: &TriggerState| {
        let mut row = history_row(spec, now_unix, kind, state);
        row.reason = verdict.reason.clone();
        row.dedup_key = verdict.dedup_key.clone();
        row.probe_calls = probe_calls_count;
        row.probe_invocations = probe_invocations;
        row.probe_receipts = probe_receipts.clone();
        row
    };
    let probe_dlq = |reason: &str, error: Option<String>| {
        let mut entry = dlq_row(spec, opts, now_unix, reason, error);
        entry.dedup_key = verdict.dedup_key.clone();
        entry.probe_payload = verdict.payload.clone();
        entry
    };

    // 3. Deterministic no-wake path: ZERO LLM calls.
    let mut decision = state.decide(
        &verdict,
        now_unix,
        is_event_tick,
        opts.force,
        WakeLimits {
            cooldown_secs: spec.trigger.cooldown_secs,
            rate_window_secs: spec.trigger.rate_window_secs,
            max_wakes_per_window: spec.trigger.max_wakes_per_window,
        },
    );
    let mut suppression_reason = verdict.reason.clone();
    if let (Decision::Wake, Some(guard)) = (&decision, guard.as_ref()) {
        let payload = json!({"event":opts.event,"event_name":spec.trigger.event,"scheduled_for":scheduled_for,"verdict":verdict});
        if let Some(reason) = guard
            .stop_reason(&spec.trigger.name, payload, probe_sandbox)
            .await?
        {
            suppression_reason = Some(reason);
            decision = state.suppress(&verdict, "workflow");
        }
    }
    if decision == Decision::Idle {
        let failure_alert = state.consecutive_failures >= alert_after;
        if !opts.dry_run {
            let row = probe_row(TickOutcomeKind::CheckedNoWake, &state);
            record_warnings.extend(store.settle(&state, &row, None)?.warnings);
        }
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::CheckedNoWake {
                reason: verdict.reason,
            },
            llm_called: false,
            probe_calls: probe_calls_count,
            probe_invocations,
            probe_receipts,
            consecutive_failures: state.consecutive_failures,
            failure_alert,
            dead_lettered: false,
            record_warnings,
        });
    }

    // 4. Backoff, cooldown & rate-limit suppression: ZERO LLM calls. `--force` is the operator
    //    asking for a retry now, so it skips the backoff (never the cooldown or the rate limit).
    if let Decision::Suppressed(by) = decision {
        let failure_alert = state.consecutive_failures >= alert_after;
        let mut dead_lettered = false;
        if !opts.dry_run {
            let mut row = probe_row(TickOutcomeKind::Suppressed, &state);
            row.suppressed_by = Some(by.into());
            row.reason = suppression_reason.clone();
            // A cooldown repeat is a duplicate by design; the other two drop a distinct event.
            let dlq = (is_event_tick && by != "cooldown").then(|| probe_dlq(by, None));
            let recorded = store.settle(&state, &row, dlq.as_ref())?;
            dead_lettered = recorded.dead_lettered;
            record_warnings.extend(recorded.warnings);
        }
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::Suppressed {
                by: by.into(),
                dedup_key: verdict.dedup_key,
                reason: suppression_reason,
            },
            llm_called: false,
            probe_calls: probe_calls_count,
            probe_invocations,
            probe_receipts,
            consecutive_failures: state.consecutive_failures,
            failure_alert,
            dead_lettered,
            record_warnings,
        });
    }

    // 5. Build nonced `<untrusted-data>` wake envelope.
    let framed_envelope = build_wake_envelope(
        &spec.trigger.name,
        verdict.reason.as_deref(),
        verdict.dedup_key.as_deref(),
        verdict.payload.as_ref(),
        opts.event.as_ref(),
        &probe_receipts,
    );

    if opts.dry_run {
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::DryRunWouldWake {
                reason: verdict.reason,
                dedup_key: verdict.dedup_key,
                framed_envelope,
            },
            llm_called: false,
            probe_calls: probe_calls_count,
            probe_invocations,
            probe_receipts,
            consecutive_failures: 0,
            failure_alert: false,
            dead_lettered: false,
            record_warnings,
        });
    }

    // 6. Condition met and admitted. Count the wake against the cooldown and the rate window
    //    BEFORE it runs, and as a failed attempt until it reports success. Refusing to start a
    //    wake that cannot be accounted for is what keeps a failing trigger rate-limited.
    state.claim(&verdict, now_unix);
    let pending = is_event_tick.then(|| probe_dlq("interrupted", None));
    let wake_ctx = WakeContext {
        workflow_run_id: spec
            .wake
            .workflow
            .as_ref()
            .map(|_| crate::session::history::generate_session_id("wake")),
        trigger_name: spec.trigger.name.clone(),
        reason: verdict.reason.clone(),
        dedup_key: verdict.dedup_key.clone(),
        payload: verdict.payload.clone(),
        event: opts.event.clone(),
        probe_receipts: probe_receipts.clone(),
        probe_calls: probe_res.calls,
        framed_envelope,
    };
    let handoff = if let Some(run) = &wake_ctx.workflow_run_id {
        let mut success = state.clone();
        success.succeed(&verdict);
        Some(bee_orchestrator::journal::triggers::WorkflowHandoff {
            run: run.clone(),
            success,
            context: serde_json::to_value(wake_ctx.to_workflow_trigger_context())
                .map_err(|e| e.to_string())?,
        })
    } else {
        None
    };
    store.claim(&state, now_unix, pending.as_ref(), handoff.as_ref())?;
    let wake_result = match wake_fn(wake_ctx).await {
        // `failed` is a crash and `running` means the run stopped short of a terminal state.
        Ok(outcome)
            if matches!(
                outcome.workflow_status.as_deref(),
                Some("failed" | "running")
            ) =>
        {
            let err = outcome.detail.clone().unwrap_or_else(|| {
                format!(
                    "wake workflow ended with status '{}'",
                    outcome.workflow_status.as_deref().unwrap_or("failed")
                )
            });
            Err((err, outcome.workflow_run_id, outcome.workflow_status))
        }
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            if let Some(h) = &handoff {
                match store.workflows().load(&h.run) {
                    Ok(_) => {
                        return Err(format!(
                            "recover workflow {} before retrying: {error}",
                            h.run
                        ))
                    }
                    Err(bee_orchestrator::workflow::execution::CheckpointError::NotFound(_)) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            Err((error, None, None))
        }
    };

    let wake_outcome = match wake_result {
        Ok(outcome) => outcome,
        Err((error, workflow_run_id, workflow_status)) => {
            // Wake failed: keep `cursor_state` unchanged so the condition is not silently dropped,
            // increment `consecutive_failures`, and persist state + history for alerting/audit.
            state.fail_wake();
            let failure_alert = state.consecutive_failures >= alert_after;
            let mut row = probe_row(TickOutcomeKind::WakeFailed, &state);
            row.llm_called = true;
            row.error = Some(error.clone());
            row.wake_status = Some(
                workflow_status
                    .clone()
                    .unwrap_or_else(|| "failed".to_string()),
            );
            row.workflow_run_id = workflow_run_id.clone();
            row.workflow_status = workflow_status.clone();
            let dlq = is_event_tick.then(|| probe_dlq("wake_failed", Some(error.clone())));
            let recorded = store.settle(&state, &row, dlq.as_ref())?;
            record_warnings.extend(recorded.warnings);
            return Ok(TickReport {
                trigger: spec.trigger.name.clone(),
                timestamp_unix: now_unix,
                outcome: TickOutcome::WakeFailed {
                    reason: verdict.reason,
                    dedup_key: verdict.dedup_key,
                    error,
                    consecutive_failures: state.consecutive_failures,
                    failure_alert,
                    workflow_run_id,
                    workflow_status,
                },
                llm_called: true,
                probe_calls: probe_calls_count,
                probe_invocations,
                probe_receipts,
                consecutive_failures: state.consecutive_failures,
                failure_alert,
                dead_lettered: recorded.dead_lettered,
                record_warnings,
            });
        }
    };

    // The wake finished: either it completed, or its workflow parked itself in `blocked`, which
    // is a designed terminal state. A blocked run is checkpointed and waits for an operator, so
    // the condition is handed over, not pending: commit the cursor and do not retry.
    state.succeed(&verdict);
    let mut row = probe_row(TickOutcomeKind::Woken, &state);
    row.llm_called = true;
    row.wake_status = Some(wake_outcome.status.clone());
    row.workflow_run_id = wake_outcome.workflow_run_id.clone();
    row.workflow_status = wake_outcome.workflow_status.clone();
    record_warnings.extend(store.settle(&state, &row, None)?.warnings);

    let outcome = if wake_outcome.workflow_status.as_deref() == Some("blocked") {
        TickOutcome::WakeBlocked {
            reason: verdict.reason,
            dedup_key: verdict.dedup_key,
            wake_outcome,
        }
    } else {
        TickOutcome::Woken {
            reason: verdict.reason,
            dedup_key: verdict.dedup_key,
            wake_outcome,
        }
    };
    Ok(TickReport {
        trigger: spec.trigger.name.clone(),
        timestamp_unix: now_unix,
        outcome,
        llm_called: true,
        probe_calls: probe_calls_count,
        probe_invocations,
        probe_receipts,
        consecutive_failures: 0,
        failure_alert: false,
        dead_lettered: false,
        record_warnings,
    })
}
