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
use super::probe::{run_probe, ProbeRunConfig, ProbeToolCall};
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
}

impl Default for TickOptions {
    fn default() -> Self {
        Self {
            now: OffsetDateTime::now_utc(),
            event_name: None,
            event: None,
            force: false,
            dry_run: false,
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
/// If the workflow terminates in `failed`, `blocked`, or `running`, the returned [`WakeOutcome`]
/// carries that `workflow_status` so [`tick`] records `WakeFailed` accounting (preserving
/// `cursor_state` and incrementing `consecutive_failures`) while retaining `workflow_run_id` and
/// `workflow_status` in trigger history.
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
    pub fn kind(&self) -> TickOutcomeKind {
        match self {
            Self::SkippedSchedule { .. } => TickOutcomeKind::SkippedSchedule,
            Self::CheckedNoWake { .. } => TickOutcomeKind::CheckedNoWake,
            Self::Suppressed { .. } => TickOutcomeKind::Suppressed,
            Self::DryRunWouldWake { .. } => TickOutcomeKind::DryRunWouldWake,
            Self::Woken { .. } => TickOutcomeKind::Woken,
            Self::ProbeFailed { .. } => TickOutcomeKind::ProbeFailed,
            Self::WakeFailed { .. } => TickOutcomeKind::WakeFailed,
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
    /// `SkippedSchedule`, `CheckedNoWake`, `Suppressed`, `DryRunWouldWake`, and `ProbeFailed`.
    pub llm_called: bool,
    pub probe_calls: usize,
    pub probe_invocations: u32,
    pub probe_receipts: Vec<String>,
    pub consecutive_failures: u32,
    pub failure_alert: bool,
    /// True when the event payload for this tick was persisted to `dlq.jsonl` (event-driven
    /// `ProbeFailed`, `WakeFailed`, or `Suppressed` by `rate_limit`).
    #[serde(default)]
    pub dead_lettered: bool,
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
    if !schedule.matches(now) || state.last_schedule_minute == Some(now_minute) {
        return Ok(Some(schedule_expr.clone()));
    }
    Ok(None)
}

/// Execute one trigger tick:
/// 1. Acquire exclusive advisory lock on `store` (preventing overlapping double-wakes/state races).
/// 2. Check cron schedule match and per-minute guard (unless `opts.force` or event trigger).
/// 3. Run the zero-LLM script probe via [`run_probe`].
/// 4. Apply dedup cooldown & sliding rate-window checks.
/// 5. ONLY if `wake == true` and not suppressed (and not `dry_run`), invoke `wake_fn`.
/// 6. Persist updated state & append audit history row (including on wake failures).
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
    let now_unix = opts.now.unix_timestamp();
    let now_minute = now_unix.div_euclid(60);
    let is_scheduled = spec.trigger.schedule.is_some();
    let is_event_tick = spec.trigger.event.is_some() || opts.event.is_some();

    // Enforce explicit event-name matching fail-closed before touching state or running the probe.
    if let Some(incoming_event) = opts.event_name.as_deref() {
        if spec.trigger.event.as_deref() != Some(incoming_event) {
            return Err(format!(
                "trigger '{}' expects event {:?}, got '{incoming_event}'",
                spec.trigger.name, spec.trigger.event
            ));
        }
    }

    // 0. Serialize ticks for this trigger across processes and concurrent tasks.
    let lock_store = store.clone();
    let _lock = tokio::task::spawn_blocking(move || lock_store.lock())
        .await
        .map_err(|e| format!("trigger lock task panicked: {e}"))??;

    // 1. Load persisted state & check schedule gate (skipped on --force or event-driven triggers).
    let mut state = store.load_state()?;
    if let Some(schedule) = check_schedule_due(spec, &state, opts.now, opts.force)? {
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::SkippedSchedule { schedule },
            llm_called: false,
            probe_calls: 0,
            probe_invocations: 0,
            probe_receipts: vec![],
            consecutive_failures: state.consecutive_failures,
            failure_alert: state.consecutive_failures >= spec.trigger.failure_alert_after,
            dead_lettered: false,
        });
    }

    // 2. Prune expired windows & run the ZERO-LLM probe.
    state.prune(
        now_unix,
        spec.trigger.cooldown_secs,
        spec.trigger.rate_window_secs,
    );
    let language = spec.probe_language()?;
    let source = spec.load_probe_source()?;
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

    let probe_res = match run_probe(&probe_cfg, probe_registry, probe_sandbox).await {
        Ok(res) => res,
        Err(err) => {
            // Honest failure reporting: NEVER record CheckedNoWake and NEVER overwrite cursor_state.
            let error = err.to_string();
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_tick_unix = Some(now_unix);
            if is_scheduled && !opts.force {
                state.last_schedule_minute = Some(now_minute);
            }
            state.last_outcome = Some(TickOutcomeKind::ProbeFailed);
            let failure_alert = state.consecutive_failures >= spec.trigger.failure_alert_after;
            let mut dead_lettered = false;
            if !opts.dry_run {
                store.save_state(&state)?;
                store.append_history(&TickHistoryEntry {
                    timestamp_unix: now_unix,
                    trigger: spec.trigger.name.clone(),
                    outcome: TickOutcomeKind::ProbeFailed,
                    llm_called: false,
                    reason: None,
                    dedup_key: None,
                    suppressed_by: None,
                    error: Some(error.clone()),
                    probe_calls: 0,
                    probe_invocations: 0,
                    probe_receipts: vec![],
                    consecutive_failures: state.consecutive_failures,
                    failure_alert,
                    wake_status: None,
                    workflow_run_id: None,
                    workflow_status: None,
                })?;
                if is_event_tick {
                    store.append_dlq(&DeadLetterEntry {
                        timestamp_unix: now_unix,
                        trigger: spec.trigger.name.clone(),
                        event_name: opts
                            .event_name
                            .clone()
                            .or_else(|| spec.trigger.event.clone()),
                        reason: "probe_failed".into(),
                        error: Some(error.clone()),
                        dedup_key: None,
                        event_payload: opts.event.clone(),
                        probe_payload: None,
                    })?;
                    dead_lettered = true;
                }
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
            });
        }
    };

    // Probe succeeded cleanly: collect receipt IDs (defer committing `cursor_state` and resetting
    // `consecutive_failures` until after wake succeeds so a failed wake never drops an event).
    state.last_tick_unix = Some(now_unix);
    if is_scheduled && !opts.force {
        state.last_schedule_minute = Some(now_minute);
    }
    let probe_calls_count = probe_res.calls.len();
    let probe_invocations = probe_res.invocations;
    let probe_receipts: Vec<String> = probe_res
        .calls
        .iter()
        .filter_map(|c| c.receipt_id.clone())
        .collect();

    // 3. Deterministic no-wake path: ZERO LLM calls.
    if !probe_res.verdict.wake {
        state.consecutive_failures = 0;
        if let Some(next_state) = probe_res.verdict.next_state.clone() {
            state.cursor_state = next_state;
        }
        state.last_outcome = Some(TickOutcomeKind::CheckedNoWake);
        if !opts.dry_run {
            store.save_state(&state)?;
            store.append_history(&TickHistoryEntry {
                timestamp_unix: now_unix,
                trigger: spec.trigger.name.clone(),
                outcome: TickOutcomeKind::CheckedNoWake,
                llm_called: false,
                reason: probe_res.verdict.reason.clone(),
                dedup_key: probe_res.verdict.dedup_key.clone(),
                suppressed_by: None,
                error: None,
                probe_calls: probe_calls_count,
                probe_invocations,
                probe_receipts: probe_receipts.clone(),
                consecutive_failures: 0,
                failure_alert: false,
                wake_status: None,
                workflow_run_id: None,
                workflow_status: None,
            })?;
        }
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::CheckedNoWake {
                reason: probe_res.verdict.reason,
            },
            llm_called: false,
            probe_calls: probe_calls_count,
            probe_invocations,
            probe_receipts,
            consecutive_failures: 0,
            failure_alert: false,
            dead_lettered: false,
        });
    }

    // 4. Cooldown & rate-limit suppression: ZERO LLM calls.
    let suppressed_by = if let Some(key) = probe_res.verdict.dedup_key.as_deref() {
        if state.is_dedup_active(key, now_unix, spec.trigger.cooldown_secs) {
            Some("cooldown")
        } else {
            None
        }
    } else {
        None
    }
    .or_else(|| {
        if state.wakes_in_window(now_unix, spec.trigger.rate_window_secs)
            >= spec.trigger.max_wakes_per_window as usize
        {
            Some("rate_limit")
        } else {
            None
        }
    });

    if let Some(by) = suppressed_by {
        state.consecutive_failures = 0;
        if let Some(next_state) = probe_res.verdict.next_state.clone() {
            state.cursor_state = next_state;
        }
        state.last_outcome = Some(TickOutcomeKind::Suppressed);
        let mut dead_lettered = false;
        if !opts.dry_run {
            store.save_state(&state)?;
            store.append_history(&TickHistoryEntry {
                timestamp_unix: now_unix,
                trigger: spec.trigger.name.clone(),
                outcome: TickOutcomeKind::Suppressed,
                llm_called: false,
                reason: probe_res.verdict.reason.clone(),
                dedup_key: probe_res.verdict.dedup_key.clone(),
                suppressed_by: Some(by.into()),
                error: None,
                probe_calls: probe_calls_count,
                probe_invocations,
                probe_receipts: probe_receipts.clone(),
                consecutive_failures: 0,
                failure_alert: false,
                wake_status: None,
                workflow_run_id: None,
                workflow_status: None,
            })?;
            if by == "rate_limit" && is_event_tick {
                store.append_dlq(&DeadLetterEntry {
                    timestamp_unix: now_unix,
                    trigger: spec.trigger.name.clone(),
                    event_name: opts
                        .event_name
                        .clone()
                        .or_else(|| spec.trigger.event.clone()),
                    reason: "rate_limit".into(),
                    error: None,
                    dedup_key: probe_res.verdict.dedup_key.clone(),
                    event_payload: opts.event.clone(),
                    probe_payload: probe_res.verdict.payload.clone(),
                })?;
                dead_lettered = true;
            }
        }
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::Suppressed {
                by: by.into(),
                dedup_key: probe_res.verdict.dedup_key,
                reason: probe_res.verdict.reason,
            },
            llm_called: false,
            probe_calls: probe_calls_count,
            probe_invocations,
            probe_receipts,
            consecutive_failures: 0,
            failure_alert: false,
            dead_lettered,
        });
    }

    // 5. Build nonced `<untrusted-data>` wake envelope.
    let framed_envelope = build_wake_envelope(
        &spec.trigger.name,
        probe_res.verdict.reason.as_deref(),
        probe_res.verdict.dedup_key.as_deref(),
        probe_res.verdict.payload.as_ref(),
        opts.event.as_ref(),
        &probe_receipts,
    );

    if opts.dry_run {
        return Ok(TickReport {
            trigger: spec.trigger.name.clone(),
            timestamp_unix: now_unix,
            outcome: TickOutcome::DryRunWouldWake {
                reason: probe_res.verdict.reason,
                dedup_key: probe_res.verdict.dedup_key,
                framed_envelope,
            },
            llm_called: false,
            probe_calls: probe_calls_count,
            probe_invocations,
            probe_receipts,
            consecutive_failures: 0,
            failure_alert: false,
            dead_lettered: false,
        });
    }

    // 6. Condition met and admitted: invoke the target agent wake callback.
    let wake_ctx = WakeContext {
        trigger_name: spec.trigger.name.clone(),
        reason: probe_res.verdict.reason.clone(),
        dedup_key: probe_res.verdict.dedup_key.clone(),
        payload: probe_res.verdict.payload.clone(),
        event: opts.event.clone(),
        probe_receipts: probe_receipts.clone(),
        probe_calls: probe_res.calls,
        framed_envelope,
    };
    let wake_result = match wake_fn(wake_ctx).await {
        Ok(outcome)
            if matches!(
                outcome.workflow_status.as_deref(),
                Some("failed" | "blocked" | "running")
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

    let wake_outcome = match wake_result {
        Ok(outcome) => outcome,
        Err((error, workflow_run_id, workflow_status)) => {
            // Wake failed: keep `cursor_state` unchanged so the condition is not silently dropped,
            // increment `consecutive_failures`, and persist state + history for alerting/audit.
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_outcome = Some(TickOutcomeKind::WakeFailed);
            let failure_alert = state.consecutive_failures >= spec.trigger.failure_alert_after;
            let mut dead_lettered = false;
            store.save_state(&state)?;
            store.append_history(&TickHistoryEntry {
                timestamp_unix: now_unix,
                trigger: spec.trigger.name.clone(),
                outcome: TickOutcomeKind::WakeFailed,
                llm_called: true,
                reason: probe_res.verdict.reason.clone(),
                dedup_key: probe_res.verdict.dedup_key.clone(),
                suppressed_by: None,
                error: Some(error.clone()),
                probe_calls: probe_calls_count,
                probe_invocations,
                probe_receipts: probe_receipts.clone(),
                consecutive_failures: state.consecutive_failures,
                failure_alert,
                wake_status: Some(
                    workflow_status
                        .clone()
                        .unwrap_or_else(|| "failed".to_string()),
                ),
                workflow_run_id: workflow_run_id.clone(),
                workflow_status: workflow_status.clone(),
            })?;
            if is_event_tick {
                store.append_dlq(&DeadLetterEntry {
                    timestamp_unix: now_unix,
                    trigger: spec.trigger.name.clone(),
                    event_name: opts
                        .event_name
                        .clone()
                        .or_else(|| spec.trigger.event.clone()),
                    reason: "wake_failed".into(),
                    error: Some(error.clone()),
                    dedup_key: probe_res.verdict.dedup_key.clone(),
                    event_payload: opts.event.clone(),
                    probe_payload: probe_res.verdict.payload.clone(),
                })?;
                dead_lettered = true;
            }
            return Ok(TickReport {
                trigger: spec.trigger.name.clone(),
                timestamp_unix: now_unix,
                outcome: TickOutcome::WakeFailed {
                    reason: probe_res.verdict.reason,
                    dedup_key: probe_res.verdict.dedup_key,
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
                dead_lettered,
            });
        }
    };

    state.consecutive_failures = 0;
    if let Some(next_state) = probe_res.verdict.next_state.clone() {
        state.cursor_state = next_state;
    }
    if let Some(key) = &probe_res.verdict.dedup_key {
        state.dedup_seen.insert(key.clone(), now_unix);
    }
    state.wake_timestamps.push(now_unix);
    state.last_wake_unix = Some(now_unix);
    state.last_outcome = Some(TickOutcomeKind::Woken);
    store.save_state(&state)?;
    store.append_history(&TickHistoryEntry {
        timestamp_unix: now_unix,
        trigger: spec.trigger.name.clone(),
        outcome: TickOutcomeKind::Woken,
        llm_called: true,
        reason: probe_res.verdict.reason.clone(),
        dedup_key: probe_res.verdict.dedup_key.clone(),
        suppressed_by: None,
        error: None,
        probe_calls: probe_calls_count,
        probe_invocations,
        probe_receipts: probe_receipts.clone(),
        consecutive_failures: 0,
        failure_alert: false,
        wake_status: Some(wake_outcome.status.clone()),
        workflow_run_id: wake_outcome.workflow_run_id.clone(),
        workflow_status: wake_outcome.workflow_status.clone(),
    })?;

    Ok(TickReport {
        trigger: spec.trigger.name.clone(),
        timestamp_unix: now_unix,
        outcome: TickOutcome::Woken {
            reason: probe_res.verdict.reason,
            dedup_key: probe_res.verdict.dedup_key,
            wake_outcome,
        },
        llm_called: true,
        probe_calls: probe_calls_count,
        probe_invocations,
        probe_receipts,
        consecutive_failures: 0,
        failure_alert: false,
        dead_lettered: false,
    })
}
