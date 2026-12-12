//! Trigger tick orchestrator: schedule/event gate → zero-LLM probe → cooldown/rate-limit →
//! nonced `<untrusted-data>` framed wake dispatch (MOON-344).

use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::provider::framing::{frame_untrusted, sanitize_for_nonce};
use crate::sandbox::Sandbox;
use crate::tools::ToolRegistry;

use super::cron::CronSchedule;
use super::probe::{run_probe, ProbeRunConfig, ProbeToolCall};
use super::spec::TriggerSpec;
use super::store::{TickHistoryEntry, TickOutcomeKind, TriggerStore};

/// Options for one [`tick`] evaluation.
#[derive(Debug, Clone)]
pub struct TickOptions {
    /// Timestamp at which to evaluate the cron schedule, cooldowns, and rate window.
    pub now: OffsetDateTime,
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

/// Summary returned by the wake callback after running the target agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeOutcome {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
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

/// Execute one trigger tick:
/// 1. Check cron schedule match (unless `opts.force` or event trigger).
/// 2. Run the zero-LLM Monty probe script via [`run_probe`].
/// 3. Apply dedup cooldown & sliding rate-window checks.
/// 4. ONLY if `wake == true` and not suppressed (and not `dry_run`), invoke `wake_fn`.
/// 5. Persist updated state & append audit history row.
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

    // 1. Schedule gate (skipped on --force or event-driven triggers).
    if !opts.force {
        if let Some(schedule_expr) = &spec.trigger.schedule {
            let schedule = CronSchedule::parse(schedule_expr)?;
            if !schedule.matches(opts.now) {
                let state = store.load_state()?;
                return Ok(TickReport {
                    trigger: spec.trigger.name.clone(),
                    timestamp_unix: now_unix,
                    outcome: TickOutcome::SkippedSchedule {
                        schedule: schedule_expr.clone(),
                    },
                    llm_called: false,
                    probe_calls: 0,
                    probe_invocations: 0,
                    probe_receipts: vec![],
                    consecutive_failures: state.consecutive_failures,
                    failure_alert: state.consecutive_failures >= spec.trigger.failure_alert_after,
                });
            }
        }
    }

    // 2. Load persisted cursor state & probe source, then run the ZERO-LLM probe.
    let mut state = store.load_state()?;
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
            state.last_outcome = Some(TickOutcomeKind::ProbeFailed);
            let failure_alert = state.consecutive_failures >= spec.trigger.failure_alert_after;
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
                })?;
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
            });
        }
    };

    // Probe succeeded cleanly: reset consecutive failures and collect receipt IDs.
    state.consecutive_failures = 0;
    state.last_tick_unix = Some(now_unix);
    let probe_calls_count = probe_res.calls.len();
    let probe_invocations = probe_res.invocations;
    let probe_receipts: Vec<String> = probe_res
        .calls
        .iter()
        .filter_map(|c| c.receipt_id.clone())
        .collect();
    if let Some(next_state) = probe_res.verdict.next_state.clone() {
        state.cursor_state = next_state;
    }

    // 3. Deterministic no-wake path: ZERO LLM calls.
    if !probe_res.verdict.wake {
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
        state.last_outcome = Some(TickOutcomeKind::Suppressed);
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
            })?;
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
    let wake_outcome = wake_fn(wake_ctx).await?;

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
    })
}
