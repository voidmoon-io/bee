//! Trigger tick orchestrator: schedule/event gate → zero-LLM probe → cooldown/rate-limit →
//! nonced `<untrusted-data>` framed wake dispatch (MOON-344).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
use super::probe::{run_probe_with_hooks, ProbeRunConfig, ProbeToolCall};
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
        /// Process that took the lock, as recorded in the lock file.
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
    /// True when the event payload for this tick was persisted to `dlq.jsonl` (event-driven
    /// `ProbeFailed`, `WakeFailed`, `SkippedBusy`, `LockStuck`, or `Suppressed` by `rate_limit`
    /// or `backoff`).
    #[serde(default)]
    pub dead_lettered: bool,
    /// Records of this tick that could not be written after its outcome and `state.json` were
    /// committed: a history row, a dead-letter entry, or the wake marker. The outcome above
    /// stands and must not be recorded again as a failed tick; these say what the audit trail
    /// (or, for a dead-letter entry, the event's safety net) is missing.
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
    let now_minute = now.unix_timestamp().div_euclid(60);
    if !schedule.matches(now)
        || state
            .last_schedule_minute
            .is_some_and(|last| last >= now_minute)
    {
        return Ok(Some(schedule_expr.clone()));
    }
    Ok(None)
}

/// First retry delay after a failed wake, in seconds.
pub const WAKE_BACKOFF_BASE_SECS: u64 = 60;
/// Upper bound on the retry delay after repeated failed wakes, in seconds.
pub const WAKE_BACKOFF_MAX_SECS: u64 = 3600;

/// Minimum seconds between a failed wake and its retry: 60s, doubling per consecutive failed
/// wake, capped at one hour. Zero when no wake has failed.
pub fn wake_backoff_secs(consecutive_wake_failures: u32) -> u64 {
    match consecutive_wake_failures {
        0 => 0,
        n => WAKE_BACKOFF_BASE_SECS
            .saturating_mul(1u64 << (n - 1).min(16))
            .min(WAKE_BACKOFF_MAX_SECS),
    }
}

/// How long another tick may hold the tick lock before a tick that finds it held reports
/// [`TickOutcome::LockStuck`] instead of an ordinary [`TickOutcome::SkippedBusy`]. Generous on
/// purpose: a wake is a whole model episode or workflow and may legitimately run for hours.
pub const TICK_LOCK_STUCK_SECS: u64 = 6 * 3600;

/// What the holder of the tick lock writes into the lock file, for the ticks that find it held
/// and for the next holder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickLockInfo {
    /// Process that took the lock.
    pub pid: u32,
    /// When it took the lock (Unix seconds, from the tick's `now`).
    pub taken_unix: i64,
    /// Set just before a wake starts and cleared once its result is recorded. A value found by
    /// the next holder means that wake never concluded: its process was killed or its tick was
    /// aborted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_started_unix: Option<i64>,
}

fn tick_lock_path(store: &TriggerStore) -> PathBuf {
    // Must name the file `TriggerStore::lock` locks, so both kinds of holder exclude each other.
    store.dir().join(".trigger.lock")
}

/// Read what the current (or last) holder of the tick lock recorded. `None` when the file is
/// missing, empty (a holder that records nothing, such as [`TriggerStore::lock`]) or mid-rewrite.
pub fn read_tick_lock_info(store: &TriggerStore) -> Option<TickLockInfo> {
    let bytes = std::fs::read(tick_lock_path(store)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_tick_lock_info(mut file: &std::fs::File, info: &TickLockInfo) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let bytes = serde_json::to_vec(info).map_err(std::io::Error::other)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&bytes)?;
    file.set_len(bytes.len() as u64)?;
    file.sync_data()
}

/// Proof that this process holds the per-trigger tick lock. Released on drop.
#[derive(Debug)]
pub struct TickLock {
    file: std::fs::File,
    info: Mutex<TickLockInfo>,
}

impl TickLock {
    /// Start time of a wake that a previous holder began and never concluded, if any.
    pub fn interrupted_wake(&self) -> Option<i64> {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wake_started_unix
    }

    /// Record in the lock file that a wake is starting (`Some`) or has concluded (`None`).
    fn set_wake_started(&self, started_unix: Option<i64>) -> Result<(), String> {
        let mut info = self.info.lock().unwrap_or_else(|e| e.into_inner());
        info.wake_started_unix = started_unix;
        write_tick_lock_info(&self.file, &info)
            .map_err(|e| format!("cannot update trigger lock file: {e}"))
    }
}

impl Drop for TickLock {
    /// Unlock explicitly instead of leaving it to `close`. An `flock` belongs to the open file
    /// description, and a child forked by another thread holds a copy of that description until
    /// it execs; closing our descriptor alone would leave the trigger locked for that long, and
    /// the next tick would wrongly find it busy.
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file` is an open descriptor owned by this guard.
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(not(unix))]
        let _ = &self.file;
    }
}

/// [`try_lock_tick_at`] stamped with the wall clock.
pub fn try_lock_tick(store: &TriggerStore) -> Result<Option<TickLock>, String> {
    try_lock_tick_at(store, OffsetDateTime::now_utc())
}

/// Take the per-trigger tick lock without waiting. `Ok(None)` means another tick of this trigger
/// is in progress (in this process or another one).
///
/// This is the same advisory lock as [`TriggerStore::lock`], taken with `LOCK_NB`: a tick that
/// overlaps a long wake gives up at once, where a blocking lock queues one process per cron
/// minute and then runs each of them with the timestamp it captured before waiting.
///
/// The holder writes a [`TickLockInfo`] into the lock file, stamped with `now`, so that a tick
/// finding the lock held can tell a short overlap from a holder that has been stuck for hours
/// (see [`busy_report`]).
///
/// **Not on Unix:** no lock is taken at all. This always returns `Ok(Some(_))`, overlapping
/// ticks are not excluded, and neither `SkippedBusy` nor `LockStuck` is ever reported.
pub fn try_lock_tick_at(
    store: &TriggerStore,
    now: OffsetDateTime,
) -> Result<Option<TickLock>, String> {
    let path = tick_lock_path(store);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("cannot open trigger lock '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        loop {
            // SAFETY: `file` is an open descriptor owned by this function.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => return Ok(None),
                _ => {
                    return Err(format!(
                        "cannot lock trigger state '{}': {err}",
                        path.display()
                    ))
                }
            }
        }
    }
    // A wake marker left by the previous holder outlives it: carry it over until a tick has
    // accounted for it.
    let info = TickLockInfo {
        pid: std::process::id(),
        taken_unix: now.unix_timestamp(),
        wake_started_unix: read_tick_lock_info(store).and_then(|prev| prev.wake_started_unix),
    };
    // Best effort: the lock itself is what excludes other ticks.
    let _ = write_tick_lock_info(&file, &info);
    Ok(Some(TickLock {
        file,
        info: Mutex::new(info),
    }))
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

/// What [`persist_tick`] wrote besides `state.json`.
#[derive(Debug, Default)]
struct Recorded {
    /// True when a dead-letter entry was asked for and written.
    dead_lettered: bool,
    /// Writes that failed after the state was committed.
    warnings: Vec<String>,
}

/// Write one tick's records: state, then the dead-letter entry, then the history row.
///
/// `Err` means the state could not be committed, and then nothing else is written: the tick has
/// no recorded outcome and its caller records it with [`record_tick_error`], which also keeps the
/// event. Once the state is committed the outcome stands. A dead-letter or history write that
/// fails after that is returned as a warning, never as `Err`: treating it as a failed tick would
/// count a second failure and dead-letter the same event again, or dead-letter an event whose
/// wake succeeded. Both writes are attempted, so an unwritable `history.jsonl` cannot cost the
/// event its dead-letter entry.
fn persist_tick(
    store: &TriggerStore,
    state: &TriggerState,
    history: &TickHistoryEntry,
    dlq: Option<&DeadLetterEntry>,
) -> Result<Recorded, String> {
    store.save_state(state)?;
    let mut recorded = Recorded::default();
    if let Some(entry) = dlq {
        match store.append_dlq(entry) {
            Ok(()) => recorded.dead_lettered = true,
            Err(e) => recorded
                .warnings
                .push(format!("event NOT dead-lettered ({}): {e}", entry.reason)),
        }
    }
    if let Err(e) = store.append_history(history) {
        recorded
            .warnings
            .push(format!("history row not written: {e}"));
    }
    Ok(recorded)
}

/// Report for a tick that found another tick of the same trigger in progress. Nothing ran and
/// no state was written; an event carried by this tick is dead-lettered so it is not lost.
///
/// An ordinary overlap is [`TickOutcome::SkippedBusy`]. When the holder took the lock more than
/// [`TICK_LOCK_STUCK_SECS`] before `opts.now`, the report is [`TickOutcome::LockStuck`] with
/// `failure_alert` set, and a history row says so: a hung holder would otherwise make every tick
/// succeed silently. `state.json` belongs to the holder and is left alone, so the persisted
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
    _lock: &TickLock,
    opts: &TickOptions,
) -> Result<Option<TickReport>, String> {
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
    /// Persisted `consecutive_failures` after the bump, when `state.json` could be updated.
    pub consecutive_failures: Option<u32>,
    /// True when the tick's event payload was written to `dlq.jsonl`.
    pub dead_lettered: bool,
}

/// Record a tick that ended in `Err` instead of a [`TickReport`] (unreadable policy, probe
/// session setup failure, corrupt or unwritable `state.json`): dead-letter its event and bump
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
    if is_event_tick(spec, opts) {
        let entry = dlq_row(spec, opts, now_unix, "tick_error", Some(error.to_string()));
        record.dead_lettered = store.append_dlq(&entry).is_ok();
    }
    // Only under the lock: a tick that is still running owns `state.json`.
    if let Ok(Some(_lock)) = try_lock_tick(store) {
        if let Ok(mut state) = store.load_state() {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_tick_unix = Some(now_unix);
            if store.save_state(&state).is_ok() {
                record.consecutive_failures = Some(state.consecutive_failures);
            }
        }
    }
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
/// 2. Run the zero-LLM script probe via [`run_probe_with_hooks`].
/// 3. Apply retry backoff, dedup cooldown and sliding rate-window checks.
/// 4. ONLY if `wake == true` and not suppressed (and not `dry_run`), count the wake against the
///    cooldown and rate window, persist that, and then invoke `wake_fn`.
/// 5. Persist updated state, dead-letter entry and audit history row.
///
/// A wake is counted before it runs, as a failure until it reports otherwise. A wake that fails,
/// or that never returns because the process died, is therefore still rate-limited and backed
/// off, and `cursor_state` stays put so its condition is retried instead of dropped. A wake that
/// never returned is also found by the next tick (through the marker in the lock file) and
/// counted in `consecutive_failures`, so a wake that keeps killing its process reaches the
/// failure alert.
///
/// `Err` means the tick has no recorded outcome; record it with [`record_tick_error`]. A tick
/// whose outcome and state were committed returns its report even if a later history or
/// dead-letter write failed, and lists those in [`TickReport::record_warnings`].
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
    opts: &TickOptions,
    wake_fn: F,
) -> Result<TickReport, String>
where
    F: FnOnce(WakeContext) -> Fut,
    Fut: Future<Output = Result<WakeOutcome, String>>,
{
    let now_unix = opts.now.unix_timestamp();
    let schedule_minute = opts
        .scheduled_for
        .unwrap_or(opts.now)
        .unix_timestamp()
        .div_euclid(60);
    let is_scheduled = spec.trigger.schedule.is_some();
    let is_event_tick = is_event_tick(spec, opts);
    let alert_after = spec.trigger.failure_alert_after;

    // Enforce explicit event-name matching fail-closed before touching state or running the probe.
    check_event_name(spec, opts)?;

    // 1. Schedule gate (skipped on --force or event-driven triggers), then load persisted state.
    if let Some(report) = schedule_skip_report(spec, store, lock, opts)? {
        return Ok(report);
    }
    let mut state = store.load_state()?;
    let mut record_warnings: Vec<String> = Vec::new();

    // A wake that a previous tick started and never concluded (process killed, tick aborted) is
    // a failure nobody has counted yet.
    if !opts.dry_run {
        if let Some(started_unix) = lock.interrupted_wake() {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_outcome = Some(TickOutcomeKind::WakeFailed);
            store.save_state(&state)?;
            if let Err(e) = lock.set_wake_started(None) {
                record_warnings.push(e);
            }
            let mut row = history_row(spec, now_unix, TickOutcomeKind::WakeFailed, &state);
            row.llm_called = true;
            row.wake_status = Some("interrupted".into());
            row.error = Some(format!(
                "the wake started at {started_unix} never concluded: its process was killed or its tick was aborted"
            ));
            if let Err(e) = store.append_history(&row) {
                record_warnings.push(format!("history row not written: {e}"));
            }
        }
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

    let probe_result =
        run_probe_with_hooks(&probe_cfg, probe_registry, probe_sandbox, probe_hooks).await;
    state.last_tick_unix = Some(now_unix);
    if is_scheduled && !opts.force {
        // A catch-up tick evaluates an earlier minute; never move the guard backwards.
        state.last_schedule_minute = Some(
            state
                .last_schedule_minute
                .map_or(schedule_minute, |m| m.max(schedule_minute)),
        );
    }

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
                let recorded = persist_tick(store, &state, &row, dlq.as_ref())?;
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
    let retry_pending = state.consecutive_wake_failures > 0;
    if !verdict.wake {
        if !is_event_tick {
            // A polling probe inspects the same condition on every tick, so "no wake" says the
            // condition is gone, and with it the retry of a wake that failed on it.
            state.consecutive_failures = 0;
            state.consecutive_wake_failures = 0;
            if let Some(next_state) = verdict.next_state.clone() {
                state.cursor_state = next_state;
            }
        } else if !retry_pending {
            // The probe ran cleanly, which ends a run of probe failures.
            state.consecutive_failures = 0;
            if let Some(next_state) = verdict.next_state.clone() {
                state.cursor_state = next_state;
            }
        }
        // Otherwise: an event that does not match says nothing about the failed wake still
        // waiting for its retry. The counters and the cursor held for that retry stay put.
        state.last_outcome = Some(TickOutcomeKind::CheckedNoWake);
        let failure_alert = state.consecutive_failures >= alert_after;
        if !opts.dry_run {
            let row = probe_row(TickOutcomeKind::CheckedNoWake, &state);
            record_warnings.extend(persist_tick(store, &state, &row, None)?.warnings);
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
    let backoff_secs = wake_backoff_secs(state.consecutive_wake_failures);
    let in_backoff = retry_pending
        && !opts.force
        && state
            .last_wake_unix
            .is_some_and(|t| now_unix < t.saturating_add(backoff_secs as i64));
    let suppressed_by = if in_backoff {
        Some("backoff")
    } else if verdict
        .dedup_key
        .as_deref()
        .is_some_and(|key| state.is_dedup_active(key, now_unix, spec.trigger.cooldown_secs))
    {
        Some("cooldown")
    } else if state.wakes_in_window(now_unix, spec.trigger.rate_window_secs)
        >= spec.trigger.max_wakes_per_window as usize
    {
        Some("rate_limit")
    } else {
        None
    };

    if let Some(by) = suppressed_by {
        // While a failed wake awaits its retry the cursor must not advance and the failure count
        // must not reset: either would drop the condition the failed wake was meant to handle.
        if !retry_pending {
            state.consecutive_failures = 0;
            if let Some(next_state) = verdict.next_state.clone() {
                state.cursor_state = next_state;
            }
        }
        state.last_outcome = Some(TickOutcomeKind::Suppressed);
        let failure_alert = state.consecutive_failures >= alert_after;
        let mut dead_lettered = false;
        if !opts.dry_run {
            let mut row = probe_row(TickOutcomeKind::Suppressed, &state);
            row.suppressed_by = Some(by.into());
            // A cooldown repeat is a duplicate by design; the other two drop a distinct event.
            let dlq = (is_event_tick && by != "cooldown").then(|| probe_dlq(by, None));
            let recorded = persist_tick(store, &state, &row, dlq.as_ref())?;
            dead_lettered = recorded.dead_lettered;
            record_warnings.extend(recorded.warnings);
        }
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::Suppressed {
                by: by.into(),
                dedup_key: verdict.dedup_key,
                reason: verdict.reason,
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
    if let Some(key) = &verdict.dedup_key {
        state.dedup_seen.insert(key.clone(), now_unix);
    }
    state.wake_timestamps.push(now_unix);
    state.last_wake_unix = Some(now_unix);
    state.consecutive_wake_failures = state.consecutive_wake_failures.saturating_add(1);
    // The marker goes first: if the process dies inside the wake, the next tick finds it.
    lock.set_wake_started(Some(now_unix))?;
    if let Err(e) = store.save_state(&state) {
        let _ = lock.set_wake_started(None);
        return Err(e);
    }

    let wake_ctx = WakeContext {
        trigger_name: spec.trigger.name.clone(),
        reason: verdict.reason.clone(),
        dedup_key: verdict.dedup_key.clone(),
        payload: verdict.payload.clone(),
        event: opts.event.clone(),
        probe_receipts: probe_receipts.clone(),
        probe_calls: probe_res.calls,
        framed_envelope,
    };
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
        Err(error) => Err((error, None, None)),
    };

    // The wake has concluded, one way or the other.
    if let Err(e) = lock.set_wake_started(None) {
        record_warnings.push(e);
    }

    let wake_outcome = match wake_result {
        Ok(outcome) => outcome,
        Err((error, workflow_run_id, workflow_status)) => {
            // Wake failed: keep `cursor_state` unchanged so the condition is not silently dropped,
            // increment `consecutive_failures`, and persist state + history for alerting/audit.
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_outcome = Some(TickOutcomeKind::WakeFailed);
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
            let recorded = persist_tick(store, &state, &row, dlq.as_ref())?;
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
    state.consecutive_failures = 0;
    state.consecutive_wake_failures = 0;
    if let Some(next_state) = verdict.next_state.clone() {
        state.cursor_state = next_state;
    }
    state.last_outcome = Some(TickOutcomeKind::Woken);
    let mut row = probe_row(TickOutcomeKind::Woken, &state);
    row.llm_called = true;
    row.wake_status = Some(wake_outcome.status.clone());
    row.workflow_run_id = wake_outcome.workflow_run_id.clone();
    row.workflow_status = wake_outcome.workflow_status.clone();
    record_warnings.extend(persist_tick(store, &state, &row, None)?.warnings);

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

/// Pull every persisted timestamp that lies after `now_unix` back to `now_unix`.
///
/// The backoff, cooldown and rate window all compare `now` with a stored timestamp. After the
/// clock steps backwards those timestamps lie in the future, and each check would hold for the
/// size of the step plus its own window. A future timestamp is treated as "just now" instead.
fn clamp_future_timestamps(state: &mut TriggerState, now_unix: i64) {
    if let Some(last) = state.last_wake_unix.as_mut() {
        *last = (*last).min(now_unix);
    }
    for ts in state.wake_timestamps.iter_mut() {
        *ts = (*ts).min(now_unix);
    }
    for ts in state.dedup_seen.values_mut() {
        *ts = (*ts).min(now_unix);
    }
}
