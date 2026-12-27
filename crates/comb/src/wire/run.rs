//! Running Cases and fuzzing strategies against a lab: send frames, capture what comes back,
//! match each captured frame to the step it answers, and fold batch outcomes into groups.
//!
//! The result is a log of every frame in both directions, in time order. Captured bytes come
//! from the target and are untrusted. Everything derived from them here is numbers and hex.

use std::time::Duration;

use comb_wire::{
    answers, expand, group_outcomes, plan, signature, strategy_info, Answer, Case, CaseError,
    DissectOptions, Group, Hex, Outcome, Packet, Plan, Registry, Seed, Step, StrategyError,
};
use serde::Serialize;

use super::control::MAX_WAIT_MS;
use super::lab::{Frame, Lab, LabError};

/// The layer a lab interface's frames start with.
const LINK: &str = "ethernet";

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("{0}")]
    Case(#[from] CaseError),
    #[error("{0}")]
    Strategy(#[from] StrategyError),
    #[error("{0}")]
    Lab(#[from] LabError),
    #[error("step {step} waits {delay_us} microseconds, more than a lab can")]
    Delay { step: usize, delay_us: u64 },
    #[error("planned {planned} frames; the limit is {limit}")]
    FrameLimit { planned: usize, limit: usize },
    #[error(
        "strategy `{strategy}` targets kernel crash paths and lab `{lab}` shares the host kernel; \
         set host_kernel_strategies = true to allow it"
    )]
    HostKernelRefused { strategy: String, lab: String },
    #[error("case contains guest actions, which lab `{lab}` does not support (requires a QEMU lab guest agent)")]
    GuestActionsUnsupported { lab: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Sent,
    Received,
}

/// One frame of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FrameRecord {
    pub direction: Direction,
    /// Microseconds since the run began.
    pub at_us: u64,
    /// The frame's length on the wire, which is more than `bytes` if a capture was cut short.
    pub wire_len: u32,
    pub bytes: Hex,
    /// One line per layer, as `comb_wire::Packet::summary` gives it.
    pub summary: Vec<String>,
    /// What the frame is, as `comb_wire::signature` names it.
    pub signature: String,
    /// What is wrong with the frame, as `comb_wire::Packet::anomaly_set` gives it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<String>,
    /// For a sent frame, the step that sent it. For a received one, the step it answers, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
    /// How a received frame answers that step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<Answer>,
    /// Why the kernel refused a sent frame, if it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What happened when a Case ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseRun {
    /// Every frame sent and captured, in time order.
    pub frames: Vec<FrameRecord>,
    /// Captured frames left out of `frames` because a lab limit was reached.
    pub dropped: u32,
    /// The run in one line, for grouping with other runs: the signatures of the answers, in the
    /// order they arrived and without repeats, `send_error` if every sent frame was refused by the
    /// kernel, or `none`.
    pub outcome: Outcome,
}

impl CaseRun {
    /// The frames that answer `step`, in the order they arrived.
    pub fn answers_to(&self, step: usize) -> impl Iterator<Item = &FrameRecord> {
        self.frames
            .iter()
            .filter(move |f| f.direction == Direction::Received && f.step == Some(step))
    }
}

/// Bounds and capture settings for a batch of Cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    /// Capture window after each Case's last sent frame.
    pub window: Duration,
    /// Maximum total frames across every Case in the batch, checked before sending anything.
    pub max_frames: usize,
    /// Maximum frames per second paced between Cases in the batch (`0` = unpaced). Pacing applies
    /// between Cases so intra-Case step delays (such as fragment arrival gaps) stay exact.
    pub pps: u32,
    /// Maximum Case IDs kept per outcome group in [`BatchRun::groups`].
    pub group_keep: usize,
    /// Allow strategies that target kernel crash paths on labs sharing the host kernel
    /// (ADR 0005 §4–5).
    pub host_kernel_strategies: bool,
}

impl Default for BatchLimits {
    fn default() -> Self {
        Self {
            window: Duration::from_millis(100),
            max_frames: 1000,
            pps: 2000,
            group_keep: 5,
            host_kernel_strategies: false,
        }
    }
}

/// What happened when a batch of Cases ran on a lab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchRun {
    /// Total frames submitted across all Cases in the batch.
    pub frames_sent: usize,
    /// Total captured frames left out because lab limits were reached.
    pub dropped: u32,
    /// Per-Case runs, in input order.
    pub runs: Vec<CaseRun>,
    /// Outcomes folded by `(response, anomalies)`, largest group first.
    pub groups: Vec<Group>,
}

/// A strategy variant that could not be built during expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedVariant {
    pub variant: usize,
    pub error: String,
}

/// What happened when a named strategy expanded and ran on a lab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StrategyRun {
    pub plan: Plan,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedVariant>,
    pub batch: BatchRun,
}

fn record(
    direction: Direction,
    at_us: u64,
    wire_len: u32,
    bytes: Vec<u8>,
    pkt: &Packet,
) -> FrameRecord {
    FrameRecord {
        direction,
        at_us,
        wire_len,
        bytes: Hex(bytes),
        summary: pkt.summary(),
        signature: signature(pkt),
        anomalies: pkt.anomaly_set(),
        step: None,
        answer: None,
        error: None,
    }
}

struct RenderedCase {
    frames: Vec<(comb_wire::Frame, u32)>,
}

fn render_case(reg: &Registry, case: &Case) -> Result<RenderedCase, RunError> {
    let rendered = case.render(reg)?;
    let mut frames = Vec::with_capacity(rendered.len());
    for (step, f) in rendered.into_iter().enumerate() {
        let delay_us = u32::try_from(f.delay_us).map_err(|_| RunError::Delay {
            step,
            delay_us: f.delay_us,
        })?;
        frames.push((f, delay_us));
    }
    Ok(RenderedCase { frames })
}

async fn run_rendered(
    lab: &mut Lab,
    reg: &Registry,
    case: &Case,
    rendered: &RenderedCase,
    window: Duration,
) -> Result<CaseRun, RunError> {
    if case.has_guest_actions() {
        return Err(RunError::GuestActionsUnsupported {
            lab: lab.profile().name.clone(),
        });
    }
    let frames: Vec<Frame<'_>> = rendered
        .frames
        .iter()
        .map(|(f, delay_us)| Frame {
            bytes: &f.bytes,
            delay_us: *delay_us,
        })
        .collect();
    let got = lab.exchange(&frames, window).await?;

    // Each sent frame as the target's stack would read it: from its seed's first layer.
    let send_steps: Vec<(usize, &comb_wire::Send)> = case
        .steps
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| match s {
            Step::Send(send) => Some((idx, send)),
            Step::Guest(_) => None,
        })
        .collect();
    let mut sent: Vec<(FrameRecord, Packet)> = Vec::with_capacity(rendered.frames.len());
    for (((f, _), s), (step, send)) in rendered.frames.iter().zip(&got.sent).zip(send_steps) {
        let seed = &case.seeds[send.seed];
        let pkt = reg.dissect(&seed.first, &f.bytes, &seed.opts());
        let wire_len = u32::try_from(f.bytes.len()).unwrap_or(u32::MAX);
        let mut rec = record(Direction::Sent, s.at_us, wire_len, f.bytes.clone(), &pkt);
        rec.step = Some(step);
        rec.error = s.error.clone();
        sent.push((rec, pkt));
    }

    let mut anomalies: Vec<String> = sent.iter().flat_map(|(r, _)| r.anomalies.clone()).collect();
    anomalies.sort();
    anomalies.dedup();
    let mut response: Vec<String> = Vec::new();
    let mut log: Vec<FrameRecord> = Vec::with_capacity(sent.len() + got.received.len());
    for c in got.received {
        let pkt = reg.dissect(LINK, &c.bytes, &DissectOptions::default());
        let mut rec = record(Direction::Received, c.at_us, c.wire_len, c.bytes, &pkt);
        let matched = sent
            .iter()
            .rev()
            .filter(|(s, _)| s.error.is_none() && s.at_us <= rec.at_us)
            .find_map(|(s, out)| answers(out, &pkt).map(|answer| (s.step, answer)));
        if let Some((step, answer)) = matched {
            rec.step = step;
            rec.answer = Some(answer);
            if !response.contains(&rec.signature) {
                response.push(rec.signature.clone());
            }
        }
        log.push(rec);
    }
    let all_send_errors = !sent.is_empty() && sent.iter().all(|(s, _)| s.error.is_some());
    log.extend(sent.into_iter().map(|(rec, _)| rec));
    // Stable, and a sent frame sorts before a capture with the same time.
    log.sort_by_key(|f| (f.at_us, f.direction == Direction::Received));

    let id = if case.id.is_empty() {
        case.compute_id()
    } else {
        case.id.clone()
    };
    let response = if !response.is_empty() {
        response.join(",")
    } else if all_send_errors {
        "send_error".into()
    } else {
        "none".into()
    };
    Ok(CaseRun {
        frames: log,
        dropped: got.dropped,
        outcome: Outcome {
            case: id,
            response,
            anomalies,
        },
    })
}

/// Send `case` through `lab` and capture until `window` after its last frame.
///
/// A captured frame is matched to the latest step sent before it that it answers. A frame the
/// target sent unasked stays in the log with no step.
pub async fn run_case(
    lab: &mut Lab,
    reg: &Registry,
    case: &Case,
    window: Duration,
) -> Result<CaseRun, RunError> {
    let rendered = render_case(reg, case)?;
    run_rendered(lab, reg, case, &rendered, window).await
}

fn check_host_kernel(lab: &Lab, strategy: &str, allow_host_kernel: bool) -> Result<(), RunError> {
    if lab.profile().shares_host_kernel()
        && !allow_host_kernel
        && strategy_info(strategy).is_some_and(|s| s.kernel_crash)
    {
        return Err(RunError::HostKernelRefused {
            strategy: strategy.into(),
            lab: lab.profile().name.clone(),
        });
    }
    Ok(())
}

/// Run a batch of Cases in order under `limits`, and fold their outcomes into groups.
///
/// Frame-count limits, host-kernel strategy guards, window bounds, and Case rendering are all
/// checked before any frame is sent to the lab.
pub async fn run_cases(
    lab: &mut Lab,
    reg: &Registry,
    cases: &[Case],
    limits: BatchLimits,
) -> Result<BatchRun, RunError> {
    let max_window = Duration::from_millis(u64::from(MAX_WAIT_MS));
    if limits.window > max_window {
        return Err(RunError::Lab(LabError::Limit(format!(
            "the delays and the window may each be at most {MAX_WAIT_MS} ms"
        ))));
    }
    let mut planned: usize = 0;
    for case in cases {
        if let Some(strategy) = case.lineage.strategy.as_deref() {
            check_host_kernel(lab, strategy, limits.host_kernel_strategies)?;
        }
        planned = planned.saturating_add(case.steps.len());
    }
    if planned > limits.max_frames {
        return Err(RunError::FrameLimit {
            planned,
            limit: limits.max_frames,
        });
    }
    let mut rendered = Vec::with_capacity(cases.len());
    for case in cases {
        let built = render_case(reg, case)?;
        let delay = Duration::from_micros(
            built
                .frames
                .iter()
                .map(|(_, d)| u64::from(*d))
                .fold(0u64, u64::saturating_add),
        );
        if delay > max_window {
            return Err(RunError::Lab(LabError::Limit(format!(
                "the delays and the window may each be at most {MAX_WAIT_MS} ms"
            ))));
        }
        rendered.push(built);
    }

    let batch_start = tokio::time::Instant::now();
    let mut paced_frames: u64 = 0;
    let mut runs = Vec::with_capacity(cases.len());
    let mut dropped: u32 = 0;
    for (case, built) in cases.iter().zip(&rendered) {
        if limits.pps > 0 && paced_frames > 0 {
            let due_ns = paced_frames.saturating_mul(1_000_000_000) / u64::from(limits.pps);
            let next_due = batch_start + Duration::from_nanos(due_ns);
            if tokio::time::Instant::now() < next_due {
                tokio::time::sleep_until(next_due).await;
            }
        }
        let run = run_rendered(lab, reg, case, built, limits.window).await?;
        dropped = dropped.saturating_add(run.dropped);
        paced_frames = paced_frames.saturating_add(built.frames.len() as u64);
        runs.push(run);
    }
    let outcomes: Vec<Outcome> = runs.iter().map(|r| r.outcome.clone()).collect();
    let groups = group_outcomes(&outcomes, limits.group_keep);
    Ok(BatchRun {
        frames_sent: planned,
        dropped,
        runs,
        groups,
    })
}

/// Plan, expand, and run a named fuzzing strategy over `seed` under `limits`.
///
/// The host-kernel guard and pre-expansion case-count check both run before any Cases are
/// expanded; the exact total frame count is checked again before any frame is sent.
pub async fn run_strategy(
    lab: &mut Lab,
    reg: &Registry,
    strategy: &str,
    seed: &Seed,
    mutation_seed: u64,
    limits: BatchLimits,
) -> Result<StrategyRun, RunError> {
    if strategy_info(strategy).is_none() {
        return Err(RunError::Strategy(StrategyError::Unknown(strategy.into())));
    }
    check_host_kernel(lab, strategy, limits.host_kernel_strategies)?;
    let planned = plan(reg, strategy, seed)?;
    if planned.count > limits.max_frames {
        return Err(RunError::FrameLimit {
            planned: planned.count,
            limit: limits.max_frames,
        });
    }
    let expansion = expand(reg, strategy, seed, mutation_seed, limits.max_frames)?;
    let batch = run_cases(lab, reg, &expansion.cases, limits).await?;
    let skipped = expansion
        .skipped
        .into_iter()
        .map(|(variant, error)| SkippedVariant {
            variant,
            error: error.to_string(),
        })
        .collect();
    Ok(StrategyRun {
        plan: expansion.plan,
        skipped,
        batch,
    })
}
