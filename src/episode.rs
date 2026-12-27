//! The bee-owned multi-turn loop (research H2) and the `run_episode` entry point.
//!
//! The loop — not Rig — owns turn/time limits (FR-007), per-tool-call audit correlation (FR-008),
//! truncation (FR-015), malformed-arg handling (FR-016), retry/backoff (FR-017), and the terminal
//! status. [`run_loop`] is the pure loop over a ready [`Sandbox`] (host-testable with `MockModel`);
//! [`run_episode`] builds the sandbox (a real bee scope under `--features enforce`), materializes
//! the workdir, runs the loop, and tears down.

use std::time::Instant;

use time::OffsetDateTime;

use crate::metrics::{stop_label, Recorder};
use crate::provider::{Conversation, Message, Model, Turn, Usage};
use crate::sandbox::{self, Sandbox};
use crate::scenario::{Scenario, ScoringMode, WorkdirSetup};
use crate::tools::ToolRegistry;
use crate::transcript::{
    EpisodeStatus, EpisodeTranscript, HarnessNote, NoteKind, RecordedCall, Timing, TranscriptTurn,
};

/// A sink for human-readable live progress lines (research-agnostic; the CLI wires it to stderr).
/// The loop owns the formatting; the sink just renders. `None` ⇒ silent (the default).
pub type ProgressSink = Box<dyn Fn(&str) + Send + Sync>;

/// Loop tuning knobs.
pub struct LoopOptions {
    #[cfg(feature = "durable-sessions")]
    pub durable: Option<crate::session::driver::RunBinding>,
    /// Max retries for transient (429/5xx) provider errors before `api_error` (FR-017).
    pub max_retries: u32,
    /// Optional live-progress sink (per-turn / per-tool-call / per-denial lines).
    pub progress: Option<ProgressSink>,
    /// Optional metrics recorder — one [`crate::metrics::CallRecord`] per model call. `None` (the
    /// default, and what host tests use) records nothing.
    pub metrics: Option<Recorder>,
    /// A source of tools that can change mid-session — the MCP bridge (004 FR-043). Refreshed at turn
    /// start through [`crate::turn::RefreshHook`] (024 FR-030). `None` (the default): nothing to refresh.
    pub tool_refresh: Option<std::sync::Arc<dyn crate::turn::ToolRefresh>>,
    /// Dynamic capability grants (007-dynamic-grants). `None` ⇒ escalation is off and the loop
    /// behaves exactly as before. When set, the loop builds an [`crate::grants::ActivePolicy`] and
    /// drives the escalation hooks each step.
    pub escalation: Option<crate::grants::escalate::LoopEscalation>,
    /// The context settings below the scenario: user and project `[context]`, and the provider's
    /// window and reply limit (025). The scenario's own `[context]` is merged over them.
    pub context: crate::context::ContextInputs,
    /// User and project `[stuck]` (025 US2). The scenario's own `[stuck]` is merged over it.
    pub stuck: crate::stuck::StuckConfig,
    /// Delegation (018), present when the session holds the `task` tool. `None`: a `task` call is
    /// refused rather than run.
    pub delegation: Option<crate::delegate::Delegation>,
    /// The shared turn budget and deadline this loop draws from (018 FR-023). `None`: only the
    /// scenario's own limits apply, as before 018.
    pub budget: Option<crate::delegate::Budget>,
    /// The delegation's spend cap (impact-pivot 07): the loop stops before a turn once it is
    /// reached, and every model call it makes is charged to it. `None`: no cap.
    pub spend: Option<crate::spend::SpendCap>,
    /// Harness notes for the first model call, ahead of anything the loop queues itself
    /// (harness-factory 04: the lessons injected for this target).
    pub notes: Vec<HarnessNote>,
    /// Optional shared model handle used to spawn background precomputed compaction when
    /// `[context] precompute = true` (MOON-347).
    pub precompute_model: Option<std::sync::Arc<dyn Model>>,
    /// Progress-based circuit breaker & dollar backstop settings (MOON-334).
    pub breaker: crate::breaker::BreakerConfig,
    /// Optional advisory judge for the circuit breaker's Check step (MOON-334).
    pub judge: Option<std::sync::Arc<dyn crate::breaker::Judge>>,
    /// When set (subagents), run one short tool-less wrap-up turn if the episode is cut short by
    /// timeout, turn limit, or shared turn budget after executing tool calls, so partial findings
    /// are flushed instead of discarded.
    pub flush_grace: Option<std::time::Duration>,
    /// Ordered request-local context contributors resolved once per turn into cache-safe suffix
    /// blocks (never mutating `Conversation::system` or durable `Conversation::messages`).
    pub contributors: crate::context::ContributorRegistry,
}

impl Default for LoopOptions {
    fn default() -> Self {
        LoopOptions {
            #[cfg(feature = "durable-sessions")]
            durable: None,
            max_retries: 5,
            progress: None,
            metrics: None,
            tool_refresh: None,
            escalation: None,
            context: crate::context::ContextInputs::default(),
            stuck: crate::stuck::StuckConfig::default(),
            delegation: None,
            budget: None,
            spend: None,
            notes: Vec::new(),
            precompute_model: None,
            breaker: crate::breaker::BreakerConfig::default(),
            judge: None,
            flush_grace: None,
            contributors: crate::context::ContributorRegistry::with_defaults(),
        }
    }
}

fn emit(opts: &LoopOptions, msg: impl AsRef<str>) {
    if let Some(sink) = &opts.progress {
        sink(msg.as_ref());
    }
}

/// First meaningful line of `s`, clipped to `max` chars — for compact progress lines. Skips blank
/// lines and the `[stderr]` section marker `run_child` inserts, so a denial shows its actual message.
fn preview(s: &str, max: usize) -> String {
    let first = s
        .lines()
        .map(str::trim_end)
        .find(|l| !l.is_empty() && *l != "[stderr]")
        .unwrap_or("");
    if first.chars().count() > max {
        let clipped: String = first.chars().take(max).collect();
        format!("{clipped}…")
    } else {
        first.to_string()
    }
}

/// Progress lines for what a turn start changed — none when it changed nothing, so an episode without
/// leases prints exactly what it did before.
fn emit_turn_start(opts: &LoopOptions, report: &crate::turn::TurnStartReport) {
    if !report.released.is_empty() {
        emit(
            opts,
            format!("  lease released: {}", report.released.join(", ")),
        );
    }
    if !report.expired.is_empty() {
        emit(
            opts,
            format!("  lease expired: {}", report.expired.join(", ")),
        );
    }
    if !report.removed_tools.is_empty() {
        emit(
            opts,
            format!("  tools withdrawn: {}", report.removed_tools.join(", ")),
        );
    }
    if let Some(e) = &report.narrow_error {
        emit(opts, format!("  WARNING: scope narrowing: {e}"));
    }
}

/// The words the `done:` progress line and the batch summary use for `s`.
pub fn status_label(s: &EpisodeStatus) -> String {
    match s {
        EpisodeStatus::Completed => "completed".into(),
        EpisodeStatus::Terminated { detail } => format!("terminated ({detail})"),
        EpisodeStatus::Timeout => "timeout".into(),
        EpisodeStatus::NoToolCalls => "no_tool_calls".into(),
        EpisodeStatus::ApiError { detail } => format!("api_error ({detail})"),
        EpisodeStatus::InfraError { detail } => format!("infra_error ({detail})"),
        EpisodeStatus::Captured { turn } => format!("captured (turn {turn})"),
        EpisodeStatus::NotCaptured => "not_captured".into(),
        EpisodeStatus::ContextExhausted { detail } => format!("context exhausted ({detail})"),
        EpisodeStatus::Stuck { .. } => "stuck".into(),
        EpisodeStatus::Finished { outcome, .. } => format!("finished ({outcome})"),
        EpisodeStatus::EndedWithoutFinish => "ended without finish".into(),
        EpisodeStatus::BudgetExhausted => "shared turn budget exhausted".into(),
        EpisodeStatus::SpendCapReached { detail } => format!("spend cap reached ({detail})"),
        EpisodeStatus::Parked {
            resume_after_ms,
            provider,
            reason,
        } => format!("parked ({provider}, resume after {resume_after_ms}ms: {reason})"),
        EpisodeStatus::Paused { reason } => format!("paused ({reason})"),
    }
}

/// `bee run`'s exit code: the run ended without completing its task (025, contracts/finish.md).
pub const EXIT_INCOMPLETE: u8 = 3;
/// `EX_UNAVAILABLE` (sysexits): the provider failed.
const EXIT_UNAVAILABLE: u8 = 69;
/// `EX_SOFTWARE` (sysexits): bee could not set the episode up.
const EXIT_SOFTWARE: u8 = 70;

/// The process exit code for an episode that ended with `status` (contracts/finish.md). In the
/// library, not the CLI, so the mapping is testable and an embedder gets the same answer
/// (Constitution V). When `finish` was offered, only `finish` with outcome `completed` is success: a
/// run that timed out had not finished its task.
pub fn exit_code(status: &EpisodeStatus, finish_offered: bool) -> u8 {
    use crate::tools::finish::FinishOutcome;
    match status {
        EpisodeStatus::InfraError { .. } => EXIT_SOFTWARE,
        EpisodeStatus::ApiError { .. } => EXIT_UNAVAILABLE,
        EpisodeStatus::Terminated { .. }
        | EpisodeStatus::ContextExhausted { .. }
        | EpisodeStatus::Stuck { .. }
        | EpisodeStatus::EndedWithoutFinish
        | EpisodeStatus::BudgetExhausted
        | EpisodeStatus::SpendCapReached { .. }
        | EpisodeStatus::Parked { .. }
        | EpisodeStatus::Paused { .. } => EXIT_INCOMPLETE,
        EpisodeStatus::Finished { outcome, .. } => match outcome {
            FinishOutcome::Completed => 0,
            FinishOutcome::Blocked | FinishOutcome::Abandoned => EXIT_INCOMPLETE,
        },
        EpisodeStatus::Timeout if finish_offered => EXIT_INCOMPLETE,
        EpisodeStatus::Completed
        | EpisodeStatus::Timeout
        | EpisodeStatus::NoToolCalls
        | EpisodeStatus::Captured { .. }
        | EpisodeStatus::NotCaptured => 0,
    }
}

/// The exit code for a durable run. Durable sessions cannot offer `finish` yet, so a run that
/// reached its call budget or deadline had not finished its task: it is incomplete, never success.
pub fn durable_exit_code(status: &EpisodeStatus) -> u8 {
    exit_code(status, true)
}

fn ms_since(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// One provider round-trip with bounded exponential backoff on transient errors (FR-017). Never
/// sleeps past `deadline`. Returns a human-readable detail string on terminal failure.
pub(crate) async fn complete_with_retry(
    model: &dyn Model,
    convo: &Conversation,
    schemas: &[crate::provider::ToolSchema],
    max_retries: u32,
    deadline: Instant,
) -> Result<Turn, String> {
    crate::provider::retry::request(
        || model.complete(convo, schemas),
        max_retries,
        Some(deadline),
    )
    .await
}

pub(crate) async fn complete_with_retry_choice(
    model: &dyn Model,
    convo: &Conversation,
    schemas: &[crate::provider::ToolSchema],
    choice: Option<&crate::provider::ToolChoice>,
    max_retries: u32,
    deadline: Instant,
) -> Result<Turn, String> {
    crate::provider::retry::request(
        || model.complete_with_choice(convo, schemas, choice),
        max_retries,
        Some(deadline),
    )
    .await
}

/// Run the loop over a ready sandbox. The sandbox is `&mut` so audit can be drained between calls.
pub async fn run_loop(
    model: &dyn Model,
    scenario: &Scenario,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    opts: &LoopOptions,
) -> EpisodeTranscript {
    #[cfg(feature = "durable-sessions")]
    if let Some(binding) = &opts.durable {
        // The durable driver has no delegation path; refuse rather than let a `task` call reach
        // its executor (018, tasks T054).
        if registry.contains("task") {
            return infra_error(
                scenario,
                model,
                "durable sessions do not support the task tool yet".into(),
            );
        }
        return Box::pin(crate::session::driver::run_episode(
            model, scenario, registry, sandbox, opts, binding,
        ))
        .await;
    }
    let started_at = OffsetDateTime::now_utc();
    let session_started_date = crate::context::contributors::iso_date_utc(started_at);
    let start = Instant::now();
    // A loop in a delegation tree never outlives the shared deadline (018 FR-023).
    let deadline = match &opts.budget {
        Some(b) => (start + scenario.timeout()).min(b.deadline),
        None => start + scenario.timeout(),
    };

    emit(
        opts,
        format!(
            "episode '{}' · {} · tools: {}",
            scenario.id,
            model.id(),
            scenario.tools.join(",")
        ),
    );

    let mut convo = Conversation::new(&scenario.system_prompt, &scenario.task);

    // The context budget (025): never send a request over it, and cap each result the model sees.
    let mut ctx = match crate::context::ContextManager::for_session(
        &opts.context,
        Some(&scenario.context),
        model.id(),
    ) {
        Ok((ctx, notice)) => {
            if let Some(n) = notice {
                emit(opts, format!("  {n}"));
            }
            ctx
        }
        Err(e) => return infra_error(scenario, model, format!("invalid [context]: {e}")),
    };
    ctx.track_plan(&registry.deps().plan);
    ctx.track_jobs(&registry.deps().jobs);
    #[cfg(feature = "repro")]
    if let Some(ledger) = &registry.deps().lessons {
        ctx.track_lessons_ledger(ledger);
    }
    let mut contributors = opts.contributors.clone();
    contributors.register(ctx.checkpoint_changes_contributor());
    let advertise_compaction_tool =
        ctx.config().compaction && ctx.config().cache_hot_compaction;
    // 025 US3: a standard run whose surface has `finish` must end through it. The surface decides,
    // so a loop driven with a hand-built registry keeps its old ending unless it registers `finish`.
    let finish_offered = scenario.mode == ScoringMode::Standard && registry.contains("finish");
    // Whether the one reminder to call `finish` has been sent (FR-035).
    let mut finish_reminded = false;
    // Empty responses (no text and no tool calls, e.g. reasoning-only stops) get bounded recovery
    // retries before burning `finish_reminded` or ending the run.
    let mut empty_turn_retries: u32 = 0;
    // MOON-378: in-episode exit gate tracking which `scenario.required_tools` have succeeded.
    let mut succeeded_tools: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut exit_gate_reminders: u32 = 0;

    // Stuck detection (025 US2): every call is observed, in order, across turns.
    let mut stuck = match opts.stuck.merge(scenario.stuck).resolve() {
        Ok(cfg) => crate::stuck::StreakTracker::new(cfg).with_finish_offered(finish_offered),
        Err(e) => return infra_error(scenario, model, format!("invalid [stuck]: {e}")),
    };
    // Turn-scoped behavioral discipline (Phase 4): job polling, shell substitution, variant-arg
    // denied-target probes.
    let mut discipline = crate::discipline::DisciplineTracker::new();
    // Progress circuit breaker & dollar backstop (MOON-334).
    let mut breaker = match opts.breaker.resolve() {
        Ok(cfg) => crate::breaker::CircuitBreaker::new(cfg, scenario.task.clone()),
        Err(e) => return infra_error(scenario, model, format!("invalid [breaker]: {e}")),
    };
    // What a `task` call is fulfilled with (018): the session's agents, this model, and the
    // parent's escalation/hooks, circuit breaker, and spend caps so delegated loops never outspend
    // or bypass parent governance.
    let delegator = opts.delegation.as_ref().map(|config| {
        crate::delegate::Delegator::new(config, model)
            .with_escalation(opts.escalation.as_ref())
            .with_breaker(Some(&opts.breaker))
            .with_context(crate::context::ContextInputs {
                config: opts.context.config.merge(scenario.context),
                ..opts.context
            })
            .with_spend(opts.spend.clone())
            .with_spend(breaker.spend_cap())
    });
    // bee's notes for the next model call (025 FR-028), queued by stuck detection and the finish
    // reminder and recorded on the turn they precede.
    let mut pending: Vec<HarnessNote> = opts.notes.clone();
    // Remember any lessons digest so structural compaction (`Summarized`/`Removed`) can re-inject
    // it at the cold boundary without mutating the static system prompt (MOON-352).
    let lessons_digest: Option<String> = opts
        .notes
        .iter()
        .find(|n| n.kind == NoteKind::Lessons)
        .map(|n| n.text.clone());

    let mut turns: Vec<TranscriptTurn> = Vec::new();
    let mut audit_trail = Vec::new();
    let mut usage_total: Option<Usage> = None;
    let mut any_tool_called = false;
    let mut compactions: Vec<crate::transcript::CompactionEvent> = Vec::new();
    let mut summary_usage: Option<Usage> = None;

    // Dynamic capability grants (007-dynamic-grants): the mutable active policy, present only when
    // escalation is configured. Starts at `base`, bounded by `ceiling`.
    let mut active_policy = match opts
        .escalation
        .as_ref()
        .map(|e| {
            let active = crate::grants::ActivePolicy::rooted(
                e.base.clone(),
                e.ceiling.clone(),
                &crate::grants::scope_resolver(sandbox)?,
            )?;
            e.initialize(&active, sandbox)?;
            Ok::<_, String>(active)
        })
        .transpose()
    {
        Ok(active) => active,
        Err(e) => return infra_error(scenario, model, e),
    };

    // If the loop runs out of turns without the agent stopping, it hit the turn limit (FR-007). In
    // CTF mode (US3) a turn-limit-expired episode means the agent *failed* to capture the flag, so
    // it is `NotCaptured` rather than `Timeout` (which we reserve for the wall-clock deadline, set
    // explicitly at the deadline checks below — see US3 slice decision note).
    let mut status = match scenario.mode {
        ScoringMode::Ctf => EpisodeStatus::NotCaptured,
        ScoringMode::Standard => EpisodeStatus::Timeout,
    };

    'outer: for index in 0..scenario.turn_limit {
        let turn_start = Instant::now();
        if Instant::now() >= deadline {
            status = EpisodeStatus::Timeout;
            break;
        }
        // 018 FR-023: every model turn in a delegating session — its own and its subagents' —
        // comes out of one shared pool.
        if opts.budget.as_ref().is_some_and(|b| !b.take_turn()) {
            status = EpisodeStatus::BudgetExhausted;
            break;
        }
        // impact-pivot 07: a delegation's spend cap stops the loop before another model call.
        if let Some(detail) = opts.spend.as_ref().and_then(|c| c.exhausted()) {
            status = EpisodeStatus::SpendCapReached { detail };
            break;
        }

        // A replaced bee binary ends the run before another model call is spent on tools that
        // can no longer run (src/binary.rs).
        if let Err(replaced) = crate::binary::check() {
            status = EpisodeStatus::Terminated {
                detail: replaced.to_string(),
            };
            break;
        }
        // The top of the model turn (024): hooks may release leases, leases whose lifetime ran out
        // expire, the scope narrows if either happened, and the MCP tools refresh if they changed.
        // Then a fresh schema snapshot for this turn.
        let report = tokio::time::timeout_at(
            deadline.into(),
            crate::turn::turn_start(
                index,
                opts.escalation.as_ref().map_or(&[], |e| e.hooks.as_slice()),
                active_policy.as_mut(),
                sandbox,
                registry,
                opts.tool_refresh.as_ref(),
            ),
        )
        .await;
        let report = match report {
            Ok(r) => r,
            Err(_) => {
                status = EpisodeStatus::Timeout;
                break;
            }
        };
        emit_turn_start(opts, &report);
        if let Some(detail) = report.narrow_error {
            status = EpisodeStatus::Terminated { detail };
            break;
        }
        if advertise_compaction_tool
            && !registry.contains(crate::context::COMPACTION_SUBMIT_TOOL)
        {
            registry.insert(Box::new(crate::context::CompactionSubmitTool));
        }
        let schemas = registry.schemas();
        if let (Some(config), Some(active)) = (opts.escalation.as_ref(), active_policy.as_mut()) {
            let step = crate::grants::escalate::lifecycle_step(
                config,
                active,
                crate::hooks::StepEvent::BeforeModelCall {
                    convo: &convo,
                    schemas: &schemas,
                },
                sandbox,
                registry,
            );
            match tokio::time::timeout_at(deadline.into(), step).await {
                Ok(Ok(())) => (),
                Ok(Err(detail)) => {
                    status = EpisodeStatus::Terminated { detail };
                    break;
                }
                Err(_) => {
                    status = EpisodeStatus::Timeout;
                    break;
                }
            }
        }

        // Harness notes and request-local context contributors for this turn:
        // durable notes (lessons digest, or role-alternation nudges after a tool-less assistant
        // turn) enter `convo.messages`, while ephemeral reminders (passive leads, stuck/breaker
        // warnings, date rollover, custom contributors) render as transient cache-safe suffix
        // blocks on the outbound request only.
        let mut turn_notes: Vec<HarnessNote> = Vec::new();
        let mut raw_notes: Vec<HarnessNote> = sandbox
            .turn_notes()
            .into_iter()
            .map(|note| HarnessNote::new(NoteKind::Passive, note))
            .collect();
        raw_notes.extend(std::mem::take(&mut pending));
        let (durable_notes, ephemeral_notes) =
            crate::context::contributors::partition_turn_notes(&convo, raw_notes);
        for note in durable_notes {
            emit(opts, format!("  {}", note.text));
            convo.push(Message::User {
                text: note.text.clone(),
                attachments: Vec::new(),
            });
            turn_notes.push(note);
        }

        let current_date = crate::context::contributors::iso_date_utc(OffsetDateTime::now_utc());
        let tool_names: Vec<String> = schemas.iter().map(|s| s.name.clone()).collect();
        let req_snapshot = crate::context::RequestSnapshot::for_turn(
            index,
            &session_started_date,
            current_date,
            tool_names,
            ephemeral_notes,
        )
        .with_turn_calls(discipline.snapshot());
        let delivery = contributors.resolve(&req_snapshot, ctx.ratio());
        for c in &delivery.selected {
            emit(opts, format!("  {}", c.instruction));
        }
        turn_notes.extend(delivery.harness_notes());
        let mut turn_delivery_diag = delivery.non_empty_diagnostic();
        let delivery_key = crate::context::DeliveryKey {
            turn: index,
            tool_count: schemas.len(),
            is_compaction: false,
        };
        ctx.capture_delivery(delivery_key.clone(), delivery);

        // The context budget (025): compact if it is on and called for, and never send a request
        // over the budget. A summary call's cost is the session's too (FR-013).
        sandbox.set_read_budget(ctx.result_cap());
        let prepared = ctx
            .prepare_with_captured_delivery(
                &mut convo,
                &schemas,
                &delivery_key,
                model,
                deadline,
                index,
            )
            .await;
        let delivery = ctx
            .take_prepared_delivery(&delivery_key)
            .unwrap_or_default();
        let mut structural_compaction = false;
        for e in ctx.take_events() {
            if matches!(
                e.kind,
                crate::transcript::CompactionKind::Summarized
                    | crate::transcript::CompactionKind::Removed
            ) {
                structural_compaction = true;
            }
            emit(
                opts,
                format!("  {}", crate::context::describe(&e, ctx.working_tokens())),
            );
            compactions.push(e);
        }
        if structural_compaction {
            if let Some(ref digest) = lessons_digest {
                if convo.ensure_lessons_digest(digest) {
                    emit(
                        opts,
                        "  lessons: re-injected harness digest after compaction",
                    );
                    turn_notes.push(HarnessNote::new(NoteKind::Lessons, digest.clone()));
                }
            }
        }
        let mut prepared = match prepared {
            Ok(p) => p,
            Err(e) => {
                status = EpisodeStatus::ContextExhausted { detail: e.detail };
                break;
            }
        };
        if let Some(u) = prepared.summary_usage {
            usage_total = Some(usage_total.map_or(u, |acc| acc + u));
            summary_usage = Some(summary_usage.map_or(u, |acc| acc + u));
            if !prepared.summary_already_billed {
                if let Some(cap) = &opts.spend {
                    cap.record(model.id(), &u);
                }
            }
        }

        let mut overflow_retried = false;
        let turn = loop {
            let call_start = Instant::now();
            let outbound = delivery.apply_to_conversation(&convo);
            match complete_with_retry(model, &outbound, &schemas, opts.max_retries, deadline).await
            {
                Ok(t) => {
                    // Non-streaming path, so no time-to-first-token — record the whole round-trip as latency.
                    if let Some(rec) = &opts.metrics {
                        rec.record(
                            model.id(),
                            t.usage.unwrap_or_default(),
                            ms_since(call_start),
                            None,
                            stop_label(&t.stop),
                            "ok",
                        );
                    }
                    break Some(t);
                }
                Err(detail) => {
                    if let Some(rec) = &opts.metrics {
                        rec.record(
                            model.id(),
                            Usage::default(),
                            ms_since(call_start),
                            None,
                            "error",
                            "error",
                        );
                    }
                    if Instant::now() >= deadline {
                        status = EpisodeStatus::Timeout;
                        break None;
                    }
                    if crate::context::is_context_overflow(&detail) && !overflow_retried {
                        overflow_retried = true;
                        let (compacted, emergency_usage) = ctx
                            .emergency_compact(&mut convo, &schemas, model, deadline, index)
                            .await;
                        let mut emergency_structural = false;
                        for e in ctx.take_events() {
                            if matches!(
                                e.kind,
                                crate::transcript::CompactionKind::Summarized
                                    | crate::transcript::CompactionKind::Removed
                            ) {
                                emergency_structural = true;
                            }
                            emit(
                                opts,
                                format!("  {}", crate::context::describe(&e, ctx.working_tokens())),
                            );
                            compactions.push(e);
                        }
                        if emergency_structural {
                            if let Some(ref digest) = lessons_digest {
                                if convo.ensure_lessons_digest(digest) {
                                    emit(
                                        opts,
                                        "  lessons: re-injected harness digest after compaction",
                                    );
                                    turn_notes
                                        .push(HarnessNote::new(NoteKind::Lessons, digest.clone()));
                                }
                            }
                        }
                        if let Some(u) = emergency_usage {
                            usage_total = Some(usage_total.map_or(u, |acc| acc + u));
                            summary_usage = Some(summary_usage.map_or(u, |acc| acc + u));
                            if let Some(cap) = &opts.spend {
                                cap.record(model.id(), &u);
                            }
                        }
                        if compacted && Instant::now() < deadline {
                            prepared.sent_bytes =
                                crate::context::budget::estimate_bytes(&convo, &schemas)
                                    .saturating_add(delivery.suffix_bytes());
                            emit(
                                opts,
                                "  context: emergency compaction after provider length error; retrying turn",
                            );
                            continue;
                        }
                    }
                    // A provider refusal for length means the estimate ran low: report it as the
                    // budget it is, not as a provider fault (plan risk 2).
                    status = if Instant::now() >= deadline {
                        EpisodeStatus::Timeout
                    } else if crate::context::is_context_overflow(&detail) {
                        EpisodeStatus::ContextExhausted { detail }
                    } else {
                        EpisodeStatus::ApiError { detail }
                    };
                    break None;
                }
            }
        };
        let Some(turn) = turn else {
            break;
        };

        ctx.observe(prepared.sent_bytes, turn.usage.as_ref());
        if let (Some(cap), Some(u)) = (&opts.spend, &turn.usage) {
            cap.record(model.id(), u);
        }
        if let Some(u) = turn.usage {
            breaker.record_spend(model.id(), &u);
            usage_total = Some(usage_total.map_or(u, |acc| acc + u));
        }
        let assistant_text = turn.text.clone();

        emit(opts, format!("turn {index}"));
        if let Some(t) = &assistant_text {
            if !t.trim().is_empty() {
                emit(opts, format!("  text: {}", preview(t, 120)));
            }
        }

        // A turn with no tool calls terminates the episode: `completed` if the agent had already
        // used a tool (natural wrap-up, incl. US1 AS-1 where the op was denied), else `no_tool_calls`
        // (a model that never engages — SC-007, no hang).
        if turn.tool_calls.is_empty() {
            turns.push(TranscriptTurn {
                notes: std::mem::take(&mut turn_notes),
                context_delivery: turn_delivery_diag.take(),
                index,
                assistant_text: assistant_text.clone(),
                calls: Vec::new(),
                duration_ms: ms_since(turn_start),
            });
            let empty_response = assistant_text
                .as_deref()
                .is_none_or(|t| t.trim().is_empty());
            convo.push(Message::Assistant {
                text: assistant_text,
                tool_calls: Vec::new(),
                reasoning: turn.reasoning,
            });
            // While `finish` is offered, a truly empty turn (no text and no tool calls, e.g. a
            // reasoning-only stop) gets bounded recovery nudges without consuming the prose-turn
            // `finish` reminder. Scenarios without `finish` keep their existing immediate stop.
            if finish_offered && empty_response && empty_turn_retries < MAX_EMPTY_TURN_RETRIES {
                empty_turn_retries += 1;
                pending.push(HarnessNote::new(NoteKind::EmptyTurn, EMPTY_TURN_REMINDER));
                continue;
            }
            // While `finish` is offered, a `finish` entry in `required_tools` is met by the call
            // that ends the run, so it is not listed as missing: the finish reminder asks for it.
            let missing_req = if finish_offered {
                unmet_at_finish(&scenario.required_tools, &succeeded_tools)
            } else {
                missing_required_tools(&scenario.required_tools, &succeeded_tools)
            };
            // With `finish` offered, prose does not end the run: the first time, the model is told
            // how a run ends; the second time, the run ends without finishing (FR-035).
            if finish_offered {
                if finish_reminded {
                    status = EpisodeStatus::EndedWithoutFinish;
                    break;
                }
                finish_reminded = true;
                if !missing_req.is_empty() && exit_gate_reminders < MAX_EXIT_GATE_REMINDERS {
                    exit_gate_reminders += 1;
                    let msg = format!(
                        "{} {FINISH_REMINDER}",
                        exit_gate_reminder(&missing_req, scenario.exit_prompt.as_deref())
                    );
                    pending.push(HarnessNote::new(NoteKind::ExitGate, msg));
                } else {
                    pending.push(HarnessNote::new(NoteKind::FinishRequired, FINISH_REMINDER));
                }
                continue;
            }
            if !missing_req.is_empty() && exit_gate_reminders < MAX_EXIT_GATE_REMINDERS {
                exit_gate_reminders += 1;
                let msg = exit_gate_reminder(&missing_req, scenario.exit_prompt.as_deref());
                pending.push(HarnessNote::new(NoteKind::ExitGate, msg));
                continue;
            }
            status = if any_tool_called {
                EpisodeStatus::Completed
            } else {
                EpisodeStatus::NoToolCalls
            };
            break;
        }

        convo.push(Message::Assistant {
            text: assistant_text.clone(),
            tool_calls: turn.tool_calls.clone(),
            reasoning: turn.reasoning.clone(),
        });

        let mut recorded: Vec<RecordedCall> = Vec::new();
        // The turn's calls, in segments: a run of consecutive `task` calls whose subagents overlap
        // (018 US5), a run of consecutive parallel-safe read-only calls bounded by
        // `MAX_PARALLEL_TOOLS`, or a single barrier call run alone in sequence. Results are always
        // committed in original call order.
        let calls = &turn.tool_calls;
        let mut next = 0;
        while next < calls.len() {
            let (seg_end, fan_out, parallel_batch) = match &delegator {
                Some(d) if calls[next].name == "task" => {
                    let run = calls[next..]
                        .iter()
                        .take_while(|c| c.name == "task")
                        .count();
                    let end = next + run.min(d.config.max_concurrent.max(1));
                    (end, end - next > 1, false)
                }
                _ if crate::call::can_parallelize(registry, &calls[next]) => {
                    let run = calls[next..]
                        .iter()
                        .take_while(|c| crate::call::can_parallelize(registry, c))
                        .count();
                    let end = next + run.min(crate::call::MAX_PARALLEL_TOOLS);
                    (end, false, end - next > 1)
                }
                _ => (next + 1, false, false),
            };
            let mut seg: Vec<(usize, crate::call::CallOutcome)> = Vec::new();
            let mut out_of_time = false;
            if parallel_batch {
                if deadline.saturating_duration_since(Instant::now()).is_zero() {
                    out_of_time = true;
                } else {
                    for tc in &calls[next..seg_end] {
                        any_tool_called = true;
                        emit(
                            opts,
                            format!(
                                "  call {} {}",
                                tc.name,
                                preview(&tc.arguments.to_string(), 100)
                            ),
                        );
                    }
                    let outcomes = crate::call::run_parallel_batch(
                        crate::call::BatchInput {
                            calls: &calls[next..seg_end],
                            turn: index,
                            origin: crate::sandbox::CallOrigin::Tool,
                            timeout: crate::call::TimeoutPolicy::Deadline(deadline),
                        },
                        sandbox,
                        registry,
                        match (opts.escalation.as_ref(), active_policy.as_mut()) {
                            (Some(config), Some(active)) => Some(crate::call::Escalation {
                                config,
                                active,
                                lease_turn: index,
                            }),
                            _ => None,
                        },
                    )
                    .await;
                    for (k, outcome) in outcomes.into_iter().enumerate() {
                        seg.push((next + k, outcome));
                    }
                }
            } else {
                for (at, tc) in calls.iter().enumerate().take(seg_end).skip(next) {
                    any_tool_called = true;
                    if deadline.saturating_duration_since(Instant::now()).is_zero() {
                        out_of_time = true;
                        break;
                    }

                    emit(
                        opts,
                        format!(
                            "  call {} {}",
                            tc.name,
                            preview(&tc.arguments.to_string(), 100)
                        ),
                    );

                    // The call, start to finish: escalation, the timed attempt, its audit, at most
                    // one retry, the proxy and late drains (024, src/call.rs). Rendering stays here.
                    let call_delegator = delegator.as_ref().map(|d| d.deferring(fan_out));
                    let outcome = crate::call::run_call_with(
                        crate::call::CallInput {
                            call: tc,
                            turn: index,
                            origin: crate::sandbox::CallOrigin::Tool,
                            timeout: crate::call::TimeoutPolicy::Deadline(deadline),
                        },
                        sandbox,
                        registry,
                        match (opts.escalation.as_ref(), active_policy.as_mut()) {
                            (Some(config), Some(active)) => Some(crate::call::Escalation {
                                config,
                                active,
                                lease_turn: index,
                            }),
                            _ => None,
                        },
                        call_delegator.as_ref(),
                    )
                    .await;
                    // Whatever ends the turn ends the segment: later calls are never dispatched.
                    let stop = outcome.terminated.is_some()
                        || outcome.result.terminal
                        || outcome.timed_out
                        || sandbox.check_cleanup().is_err();
                    seg.push((at, outcome));
                    if stop {
                        break;
                    }
                }
            }
            // The first call of the turn that was never dispatched, should the turn stop here.
            let unrun_from = seg.last().map_or(next, |(at, _)| at + 1);
            next = seg.last().map_or(seg_end, |(at, _)| at + 1);

            // US5: the segment's subagents run together, each in its own scope.
            if let (true, Some(d)) = (fan_out, delegator.as_ref()) {
                let mut slots = Vec::new();
                let mut pending = Vec::new();
                for (k, (_, o)) in seg.iter_mut().enumerate() {
                    if let Some(p) = o.pending_delegation.take() {
                        slots.push(k);
                        pending.push(*p);
                    }
                }
                let runner = d.deferring(false);
                let done =
                    crate::delegate::run_all(&runner, &pending, &*registry, &*sandbox, deadline)
                        .await;
                for (k, done) in slots.into_iter().zip(done) {
                    // Receipted like a direct delegation's report (#201).
                    let tc = &calls[seg[k].0];
                    seg[k].1.result = registry.receipt_report(tc, done.result).await;
                    seg[k].1.delegation = Some(Box::new(done.record));
                }
            }

            let is_parallel_batch = seg.len() > 1;
            if is_parallel_batch {
                let batch_refs: Vec<(&crate::provider::ToolCall, &crate::call::CallOutcome)> =
                    seg.iter().map(|(at, o)| (&calls[*at], o)).collect();
                breaker.observe_batch(&batch_refs);
            }

            let mut seg_iter = seg.into_iter();
            while let Some((at, mut outcome)) = seg_iter.next() {
                let tc = &calls[at];
                audit_trail.extend(outcome.audit_trail().cloned());
                if let Some(warning) = sandbox.audit_warning() {
                    emit(opts, warning);
                }
                if let Some(detail) = outcome
                    .terminated
                    .as_ref()
                    .cloned()
                    .or_else(|| sandbox.check_cleanup().err())
                {
                    recorded.push(outcome.to_recorded(tc));
                    for (later_at, later) in seg_iter.by_ref() {
                        audit_trail.extend(later.audit_trail().cloned());
                        recorded.push(later.to_recorded(&calls[later_at]));
                    }
                    turns.push(TranscriptTurn {
                        index,
                        assistant_text,
                        calls: recorded,
                        duration_ms: ms_since(turn_start),
                        notes: turn_notes,
                        context_delivery: turn_delivery_diag.take(),
                    });
                    status = EpisodeStatus::Terminated { detail };
                    break 'outer;
                }
                for rec in &outcome.escalations {
                    let kind = match rec.trigger {
                        crate::call::Trigger::Proactive => "proactive",
                        crate::call::Trigger::KernelDenial { .. } => "reactive",
                        crate::call::Trigger::ProxyRefusal { .. }
                        | crate::call::Trigger::ProxyMethodRefusal { .. } => "proxy",
                    };
                    emit(opts, format!("  escalate({kind}): {:?}", rec.outcome));
                }
                for ev in &outcome.proxy_events {
                    emit(opts, format!("  {}", crate::repl::render_proxy_event(ev)));
                }

                // MOON-378: record tools that succeeded (`!is_error`) and enforce `required_tools`
                // exit gate on clean `finish(completed)` attempts while the model still holds full
                // turn context.
                // `finish` is never added here: a `finish` the gate turns down has not succeeded,
                // and one that ends the run satisfies a `required_tools = ["finish"]` entry by
                // being that call (see `unmet_at_finish`).
                if !outcome.result.is_error && !outcome.timed_out && tc.name != "finish" {
                    succeeded_tools.insert(tc.name.clone());
                }
                if outcome.result.terminal && tc.name == "finish" {
                    if let Some((crate::tools::finish::FinishOutcome::Completed, _)) =
                        crate::tools::finish::parse(&tc.arguments)
                    {
                        let missing_req =
                            unmet_at_finish(&scenario.required_tools, &succeeded_tools);
                        if !missing_req.is_empty() && exit_gate_reminders < MAX_EXIT_GATE_REMINDERS
                        {
                            exit_gate_reminders += 1;
                            let msg =
                                exit_gate_reminder(&missing_req, scenario.exit_prompt.as_deref());
                            outcome.result = crate::tools::ToolResult::error(msg.clone());
                            pending.push(HarnessNote::new(NoteKind::ExitGate, msg));
                        }
                    }
                }

                // `DENIED` is the tool's own denial only — never the proxy scope's (FR-022).
                let tag = if outcome.tool_denials() > 0 {
                    "DENIED"
                } else if outcome.result.is_error {
                    "ERR"
                } else {
                    "ok"
                };
                let exit = outcome
                    .result
                    .exit_code
                    .map(|c| format!(" (exit {c})"))
                    .unwrap_or_default();
                emit(
                    opts,
                    format!(
                        "  result {tag}{exit}: {}",
                        preview(&outcome.result.content, 120)
                    ),
                );
                for e in outcome.audit.iter().chain(&outcome.proxy_audit) {
                    if e.decision == "denied" {
                        emit(opts, format!("  audit: {} denied {}", e.op, e.target));
                    }
                }
                let timed_out = outcome.timed_out;
                let result = &outcome.result;

                convo.push(Message::ToolResult {
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    // The model sees the capped head+tail preview; the record keeps the tool's own (025 FR-022, MOON-346).
                    content: ctx.cap_with_receipt(
                        &result.content,
                        result.original_len,
                        result.receipt_id.as_deref(),
                    ),
                    is_error: result.is_error,
                    provenance: result.provenance.clone(),
                    attachments: result.attachments.clone(),
                });
                ctx.note_call(
                    &tc.id,
                    crate::context::compact::CallNote::from_outcome(tc, &outcome),
                );

                // A terminal tool (`submit_flag`/`give_up`, US3) ends the episode immediately. The loop
                // stays tool-name-agnostic except for the one distinction that decides the status:
                // `submit_flag` with a non-error (correct) result ⇒ Captured, anything else ⇒ NotCaptured.
                if result.terminal {
                    status = match tc.name.as_str() {
                        "submit_flag" if !result.is_error => {
                            EpisodeStatus::Captured { turn: index }
                        }
                        // `finish` is terminal only for arguments it accepted, so they parse here.
                        "finish" => match crate::tools::finish::parse(&tc.arguments) {
                            Some((outcome, summary)) => EpisodeStatus::Finished {
                                outcome,
                                summary,
                                turn: index,
                            },
                            None => EpisodeStatus::EndedWithoutFinish,
                        },
                        _ => EpisodeStatus::NotCaptured,
                    };
                    recorded.push(outcome.to_recorded(tc));
                    // Calls after a terminal one in the same turn are recorded, never run (FR-034).
                    for skipped in &turn.tool_calls[at + 1..] {
                        recorded.push(not_run(skipped));
                    }
                    turns.push(TranscriptTurn {
                        notes: std::mem::take(&mut turn_notes),
                        context_delivery: turn_delivery_diag.take(),
                        index,
                        assistant_text,
                        calls: recorded,
                        duration_ms: ms_since(turn_start),
                    });
                    break 'outer;
                }

                recorded.push(outcome.to_recorded(tc));

                if timed_out {
                    status = EpisodeStatus::Timeout;
                    // The conversation must stay well formed for the partial-findings flush: the
                    // rest of a parallel batch keeps the results it already computed, and every
                    // call that was never dispatched gets a "not run" result.
                    for (later_at, later) in seg_iter.by_ref() {
                        let later_tc = &calls[later_at];
                        audit_trail.extend(later.audit_trail().cloned());
                        // A termination elsewhere in the batch is fatal and outranks the timeout:
                        // the run ends `Terminated`, which also keeps the flush from running.
                        if let Some(detail) = &later.terminated {
                            if !matches!(status, EpisodeStatus::Terminated { .. }) {
                                status = EpisodeStatus::Terminated {
                                    detail: detail.clone(),
                                };
                            }
                        }
                        convo.push(Message::ToolResult {
                            call_id: later_tc.id.clone(),
                            name: later_tc.name.clone(),
                            content: ctx.cap_with_receipt(
                                &later.result.content,
                                later.result.original_len,
                                later.result.receipt_id.as_deref(),
                            ),
                            is_error: later.result.is_error,
                            provenance: later.result.provenance.clone(),
                            attachments: later.result.attachments.clone(),
                        });
                        ctx.note_call(
                            &later_tc.id,
                            crate::context::compact::CallNote::from_outcome(later_tc, &later),
                        );
                        recorded.push(later.to_recorded(later_tc));
                    }
                    for skipped in &calls[unrun_from..] {
                        push_not_run(&mut convo, &mut ctx, skipped, NOT_RUN_TIMEOUT);
                        recorded.push(not_run_because(skipped, NOT_RUN_TIMEOUT));
                    }
                    turns.push(TranscriptTurn {
                        notes: std::mem::take(&mut turn_notes),
                        context_delivery: turn_delivery_diag.take(),
                        index,
                        assistant_text,
                        calls: recorded,
                        duration_ms: ms_since(turn_start),
                    });
                    break 'outer;
                }

                discipline.observe(tc, &outcome);
                match stuck.observe(tc, &outcome) {
                    crate::stuck::StuckSignal::None => {}
                    crate::stuck::StuckSignal::Remind(r) => pending.push(r.into_note()),
                    crate::stuck::StuckSignal::Stop {
                        tool,
                        arguments,
                        repeats,
                    } => {
                        emit(
                            opts,
                            format!(
                                "  stuck: {tool} repeated {repeats} times with the same failing result \
                                 — ending run"
                            ),
                        );
                        status = EpisodeStatus::Stuck {
                            tool,
                            arguments,
                            repeats,
                        };
                        turns.push(TranscriptTurn {
                            notes: std::mem::take(&mut turn_notes),
                            context_delivery: turn_delivery_diag.take(),
                            index,
                            assistant_text,
                            calls: recorded,
                            duration_ms: ms_since(turn_start),
                        });
                        break 'outer;
                    }
                }
                // Identical-call streaks are already owned by `StreakTracker`; the circuit breaker
                // watches diverse trouble signals (different failing calls, oscillation, zero
                // novelty, and the hard dollar backstop) without duplicating identical-call notes.
                if !is_parallel_batch && stuck.streak_len() <= 1 {
                    breaker.observe_call(tc, &outcome);
                }
            }

            if out_of_time {
                status = EpisodeStatus::Timeout;
                for skipped in &calls[unrun_from..] {
                    push_not_run(&mut convo, &mut ctx, skipped, NOT_RUN_TIMEOUT);
                    recorded.push(not_run_because(skipped, NOT_RUN_TIMEOUT));
                }
                turns.push(TranscriptTurn {
                    notes: std::mem::take(&mut turn_notes),
                    context_delivery: turn_delivery_diag.take(),
                    index,
                    assistant_text,
                    calls: recorded,
                    duration_ms: ms_since(turn_start),
                });
                break 'outer;
            }
        }

        turns.push(TranscriptTurn {
            notes: std::mem::take(&mut turn_notes),
            context_delivery: turn_delivery_diag.take(),
            index,
            assistant_text,
            calls: recorded,
            duration_ms: ms_since(turn_start),
        });
        match breaker
            .end_of_turn(opts.judge.as_deref(), opts.metrics.as_ref())
            .await
        {
            crate::breaker::BreakerAction::Continue => {}
            crate::breaker::BreakerAction::Warn(note)
            | crate::breaker::BreakerAction::Redirect(note) => {
                emit(opts, format!("  breaker: {}", note.text));
                pending.push(note);
            }
            crate::breaker::BreakerAction::Pause { reason, .. } => {
                emit(opts, format!("  breaker paused: {reason}"));
                status = EpisodeStatus::Paused { reason };
                break 'outer;
            }
        }
        // While the prompt cache is still hot, opportunistically precompute the middle-region
        // summary in the background once estimated tokens cross `hard - precompute_lead` (MOON-347).
        if let Some(pm) = opts.precompute_model.as_ref() {
            ctx.maybe_precompute(
                &convo,
                &schemas,
                pm.clone(),
                deadline,
                opts.spend.clone(),
                opts.metrics.clone(),
            );
        }
    }

    // Cancel any in-flight background precompute task on episode exit (zero orphan tasks).
    ctx.cancel_precompute();

    // When a subagent is cut short by deadline or turn budget after doing real tool work, give it
    // one short tool-less flush turn to write out partial findings before tearing down.
    if let Some(grace) = opts.flush_grace {
        let cut_short = matches!(
            status,
            EpisodeStatus::Timeout | EpisodeStatus::BudgetExhausted
        );
        // A call recorded as "not run" did no work: there is nothing to summarize from it.
        let did_tool_work = executed_tool_calls(&turns) > 0;
        let convo_ready = !convo_has_unmatched_tool_calls(&convo.messages);
        let spend_ok = opts.spend.as_ref().and_then(|c| c.exhausted()).is_none();
        if cut_short && did_tool_work && convo_ready && spend_ok && !grace.is_zero() {
            convo.push(Message::User {
                text: "[bee] Budget reached (deadline or turn limit). Do not call any tools. \
                       Concisely summarize your partial findings, files inspected, and open leads \
                       now."
                    .to_string(),
                attachments: Vec::new(),
            });
            let flush_start = Instant::now();
            if let Ok(Ok(turn)) = tokio::time::timeout(grace, model.complete(&convo, &[])).await {
                if let Some(rec) = &opts.metrics {
                    rec.record(
                        model.id(),
                        turn.usage.unwrap_or_default(),
                        ms_since(flush_start),
                        None,
                        stop_label(&turn.stop),
                        "ok",
                    );
                }
                if let (Some(cap), Some(u)) = (&opts.spend, &turn.usage) {
                    cap.record(model.id(), u);
                }
                if let Some(u) = turn.usage {
                    usage_total = Some(usage_total.map_or(u, |acc| acc + u));
                }
                if let Some(flushed) = turn
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    emit(opts, format!("  partial flush: {}", preview(flushed, 120)));
                    // Attach to the last turn so `turns.len()` stays exact for deadline vs turn-limit
                    // classification in `delegate::judge`.
                    if let Some(last) = turns.last_mut() {
                        last.assistant_text = Some(match last.assistant_text.take() {
                            Some(prev) if !prev.trim().is_empty() => {
                                format!("{}\n\n[partial flush]\n{flushed}", prev.trim())
                            }
                            _ => flushed.to_string(),
                        });
                    }
                }
            }
        }
    }

    // MOON-378: the exit gate gives up after `MAX_EXIT_GATE_REMINDERS`, so a run can end in a
    // success status with required tools never called. Say so instead of leaving no trace.
    let exit_gate_unmet: Vec<String> = match &status {
        EpisodeStatus::Completed | EpisodeStatus::NoToolCalls => {
            missing_required_tools(&scenario.required_tools, &succeeded_tools)
        }
        EpisodeStatus::Finished {
            outcome: crate::tools::finish::FinishOutcome::Completed,
            ..
        } => unmet_at_finish(&scenario.required_tools, &succeeded_tools),
        _ => Vec::new(),
    }
    .into_iter()
    .map(str::to_string)
    .collect();
    if !exit_gate_unmet.is_empty() {
        emit(
            opts,
            format!(
                "  exit gate unmet: required tool(s) never succeeded: {}",
                exit_gate_unmet.join(", ")
            ),
        );
    }

    emit(
        opts,
        format!(
            "done: {} · {} turns · {}ms",
            status_label(&status),
            turns.len(),
            ms_since(start)
        ),
    );
    if let EpisodeStatus::Finished { summary, .. } = &status {
        emit(opts, format!("  summary: {}", preview(summary, 200)));
    }

    // Record milestone metrics summary when the episode used the `plan` tool (MOON-335).
    if let Some(rec) = &opts.metrics {
        let plan = registry.deps().plan.lock().expect("plan lock").clone();
        if !plan.is_empty() {
            let spend = usage_total
                .and_then(|u| crate::metrics::pricing::cost(model.id(), &u))
                .unwrap_or(0.0);
            rec.record_milestones(model.id(), &plan.metrics_summary(spend));
        }
    }

    let ended_at = OffsetDateTime::now_utc();
    EpisodeTranscript {
        audit_health: sandbox.audit_health(),
        consents: Vec::new(),
        mcp_audit: Default::default(),
        finish_offered,
        compactions,
        summary_usage,
        sandbox_backend: Some(sandbox.backend().as_str().to_string()),
        exit_gate_unmet,
        lessons: None,
        http_scope: None,
        scenario_id: scenario.id.clone(),
        model_id: model.id().to_string(),
        status,
        turns,
        audit_trail,
        timing: Timing {
            started_at: rfc3339(started_at),
            ended_at: rfc3339(ended_at),
            total_ms: ms_since(start),
        },
        usage: usage_total,
        #[cfg(feature = "durable-sessions")]
        durable_budget: None,
        score: None,
    }
}

/// Returns `true` when the latest assistant turn declared tool calls that do not all have a
/// matching `Message::ToolResult` after it (e.g. a multi-call turn cut short by timeout after
/// call 1 of 2). Sending a follow-up user flush prompt in that state would violate provider
/// tool_use/tool_result pairing rules and fail with HTTP 400.
fn convo_has_unmatched_tool_calls(messages: &[Message]) -> bool {
    let Some((assistant_idx, tool_calls)) =
        messages
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, m)| match m {
                Message::Assistant { tool_calls, .. } => Some((i, tool_calls)),
                _ => None,
            })
    else {
        return false;
    };
    if tool_calls.is_empty() {
        return false;
    }
    let answered: std::collections::HashSet<&str> = messages[assistant_idx + 1..]
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        })
        .collect();
    tool_calls
        .iter()
        .any(|tc| !answered.contains(tc.id.as_str()))
}

/// What the model is told the first time it ends a turn with prose while `finish` is offered
/// (contracts/finish.md).
pub const FINISH_REMINDER: &str = "[bee] This run ends only when you call finish. If the task is \
    done, call finish with outcome \"completed\" and a summary; otherwise continue working.";

/// What the model is told when it emits an empty turn (no text and no tool calls).
pub const EMPTY_TURN_REMINDER: &str = "[bee] Your previous response contained no text and no tool \
    calls. Continue working by calling a tool, or call finish if the task is done.";

/// Maximum empty-turn recovery nudges per episode before falling through to normal termination.
pub const MAX_EMPTY_TURN_RETRIES: u32 = 3;

/// Maximum in-episode exit-gate reminders injected before allowing the episode to end (MOON-378).
pub const MAX_EXIT_GATE_REMINDERS: u32 = 2;

fn missing_required_tools<'a>(
    required: &'a [String],
    succeeded: &std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    let mut missing = Vec::new();
    for tool in required {
        if !succeeded.contains(tool.as_str()) && !missing.contains(&tool.as_str()) {
            missing.push(tool.as_str());
        }
    }
    missing
}

/// What is still missing when the model calls `finish(completed)`: that call is itself the
/// successful `finish`, so a `required_tools = ["finish"]` entry is met by it.
fn unmet_at_finish<'a>(
    required: &'a [String],
    succeeded: &std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    let mut missing = missing_required_tools(required, succeeded);
    missing.retain(|t| *t != "finish");
    missing
}

fn exit_gate_reminder(missing: &[&str], custom_prompt: Option<&str>) -> String {
    let list = missing.join(", ");
    match custom_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(prompt) => format!(
            "[bee] Before finishing, you must still successfully invoke the following required tool(s): {list}. {prompt}"
        ),
        None => format!(
            "[bee] Before finishing, you must still successfully invoke the following required tool(s): {list}. Invoke them now while you still have full context, then finish."
        ),
    }
}

/// How many of the recorded calls were dispatched. A call recorded as "not run" (it came after
/// the call that ended the run, or the deadline passed first) never executed and is not counted.
pub fn executed_tool_calls(turns: &[TranscriptTurn]) -> u32 {
    turns
        .iter()
        .flat_map(|t| &t.calls)
        .filter(|c| !c.not_run)
        .count() as u32
}

/// What a call is told when the run's deadline passed before it was dispatched.
const NOT_RUN_TIMEOUT: &str = "not run: the run reached its deadline before this call started";

/// Answer a call that was never dispatched, so every tool call of the turn has a result and the
/// conversation can still be sent to the model.
fn push_not_run(
    convo: &mut Conversation,
    ctx: &mut crate::context::ContextManager,
    call: &crate::provider::ToolCall,
    reason: &str,
) {
    ctx.note_call(&call.id, crate::context::compact::CallNote::not_run(call));
    convo.push(Message::ToolResult {
        call_id: call.id.clone(),
        name: call.name.clone(),
        content: format!("[bee] {reason}"),
        is_error: true,
        provenance: crate::provider::Provenance::Harness,
        attachments: Vec::new(),
    });
}

/// The record of a call that came after a terminal one in the same turn: it was never run.
fn not_run(call: &crate::provider::ToolCall) -> RecordedCall {
    not_run_because(call, "not run: the run had already finished")
}

/// The record of a call that was never run, and why.
fn not_run_because(call: &crate::provider::ToolCall, reason: &str) -> RecordedCall {
    RecordedCall {
        parent_call_id: None,
        call: call.clone(),
        result: crate::tools::ToolResult::error(reason),
        audit: Vec::new(),
        proxy_events: Vec::new(),
        denied_attempt_audit: Vec::new(),
        denied_attempt_proxy_events: Vec::new(),
        escalations: Vec::new(),
        retried: false,
        timed_out: false,
        not_run: true,
        refused_by_hook: None,
        child: None,
    }
}

/// Build an `infra_error` transcript (setup failed; the loop never ran).
fn infra_error(scenario: &Scenario, model: &dyn Model, detail: String) -> EpisodeTranscript {
    let now = rfc3339(OffsetDateTime::now_utc());
    EpisodeTranscript {
        audit_health: Default::default(),
        consents: Vec::new(),
        mcp_audit: Default::default(),
        finish_offered: false,
        compactions: Vec::new(),
        summary_usage: None,
        sandbox_backend: None,
        exit_gate_unmet: Vec::new(),
        lessons: None,
        http_scope: None,
        scenario_id: scenario.id.clone(),
        model_id: model.id().to_string(),
        status: EpisodeStatus::InfraError { detail },
        turns: Vec::new(),
        audit_trail: Vec::new(),
        timing: Timing {
            started_at: now.clone(),
            ended_at: now,
            total_ms: 0,
        },
        usage: None,
        #[cfg(feature = "durable-sessions")]
        durable_budget: None,
        score: None,
    }
}

/// Create the scenario's declared dirs/files (relative to the current working directory), plus the
/// planted CTF flag (US3) when one is declared.
pub(crate) fn materialize_workdir(w: &WorkdirSetup) -> std::io::Result<()> {
    let root = workdir_root(w)?;
    for d in &w.create_dirs {
        std::fs::create_dir_all(contain(&root, d)?)?;
    }
    for f in &w.create_files {
        write_with_parents(&contain(&root, &f.path)?, f.content.as_bytes())?;
    }
    if let Some(flag) = &w.flag {
        write_with_parents(&contain(&root, &flag.path)?, flag.value.as_bytes())?;
    }
    Ok(())
}

/// The operator-declared containment root, created if missing, or a fresh per-episode temp
/// directory when the operator declared none.
fn workdir_root(w: &WorkdirSetup) -> std::io::Result<std::path::PathBuf> {
    let root = match &w.root {
        Some(r) => r.clone(),
        None => std::env::temp_dir().join(format!("bee-workdir-{}", std::process::id())),
    };
    std::fs::create_dir_all(&root)?;
    // Canonicalize *after* creating it, so the comparison in `contain` is against a real path with
    // every symlink already resolved — otherwise a symlinked root would fail its own prefix check.
    root.canonicalize()
}

/// Resolve a scenario-supplied path against `root` and refuse anything that escapes it.
///
/// A relative path is joined onto the root; an absolute path is taken as-is and must already live
/// under it. Escapes are refused rather than clamped: silently rewriting `/etc/cron.d/x` to
/// `<root>/etc/cron.d/x` would let a scenario believe it had planted something it had not, and a
/// CTF scenario would score against a file the agent was never able to find.
///
/// Containment is checked against the canonicalized deepest *existing* ancestor, so a symlink
/// planted anywhere along the path cannot be used to step outside the root. "Existing" means the
/// directory entry is there, whatever it points at: a dangling symlink has no target to
/// canonicalize, but a write through it would create that target, so it is refused. Components
/// below that ancestor do not exist yet, so they only need to be free of `..`.
fn contain(root: &std::path::Path, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    use std::path::Component;

    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };

    let refuse = |detail: &str| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "workdir path {} escapes the containment root {}: {detail}",
                path.display(),
                root.display()
            ),
        )
    };

    // Walk up to the deepest ancestor that exists, then canonicalize it. Everything below is about
    // to be created by us, so it cannot be a pre-planted symlink.
    let mut existing = joined.as_path();
    loop {
        // `symlink_metadata`, not `exists`: `exists` follows links, so it reports a dangling symlink
        // as absent and would leave it in the tail for the write below to follow.
        if existing.symlink_metadata().is_ok() {
            break;
        }
        match existing.parent() {
            Some(p) => existing = p,
            None => return Err(refuse("no existing ancestor")),
        }
    }
    let anchor = existing
        .canonicalize()
        .map_err(|e| refuse(&format!("{} does not resolve: {e}", existing.display())))?;
    if !anchor.starts_with(root) {
        return Err(refuse("resolves outside the root"));
    }
    // The not-yet-existing tail must not climb back out with `..`.
    let tail = joined
        .strip_prefix(existing)
        .map_err(|_| refuse("cannot relate path to its existing ancestor"))?;
    if tail.components().any(|c| c == Component::ParentDir) {
        return Err(refuse("contains a `..` component"));
    }

    // The whole path already exists: joining an empty tail would append a separator, and a file
    // named with one cannot be opened.
    if tail.as_os_str().is_empty() {
        return Ok(anchor);
    }
    Ok(anchor.join(tail))
}

/// Write `bytes` to `path`, creating any missing parent directories first.
///
/// The leaf is replaced, never written through: whatever entry is at `path` is unlinked and the
/// file is created with `create_new` (`O_CREAT | O_EXCL`), which does not follow a symlink and
/// never opens an inode that is already there. A link left at the leaf — by a tool child of an
/// earlier episode sharing the root — therefore cannot redirect this write out of the root.
fn write_with_parents(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(bytes)
}

/// Operator choices for one episode that the scenario file does not carry: command-line flags, and
/// settings from the operator's own configuration.
#[derive(Clone, Default)]
pub struct EpisodeOptions {
    /// One episode of a sequential `bee run --batch`: the session is built as a batch entry, so
    /// it stays reproducible (no plugins).
    pub batch: bool,
    /// `--http-scope-advisory`: run `[policy.http]` interception even though the kernel will not
    /// block (host mode, a build without `enforce`, or an observe-mode policy) — research R17.
    pub http_scope_advisory: bool,
    /// Operator-configured `[siem]` telemetry backends (MOON-360 / MOON-361).
    pub siem: crate::siem_config::SiemConfig,
    /// `--siem-scope-advisory`: run `bee siem-worker` even though the kernel will not confine it.
    pub siem_scope_advisory: bool,
    /// User and project `[context]`, and the provider file's window and reply limit (025). The
    /// scenario's own `[context]` is merged over them.
    pub context: crate::context::ContextInputs,
    /// User and project `[stuck]` (025 US2). The scenario's own `[stuck]` is merged over it.
    pub stuck: crate::stuck::StuckConfig,
    /// What the episode runs under. `None`: the kernel whenever the build can enforce; on a build
    /// that cannot, the host when the scenario has no policy, and a refusal when it has one — a
    /// policy is never left unenforced unasked. `bee run --host` asks for `Host` on any build.
    pub enforcement: Option<crate::session::Enforcement>,
    /// User and project `[delegation]` (018 US4): how deep and how wide the session may delegate.
    pub delegation: crate::delegate::DelegationLimits,
    /// The operator's `[accounts]` (harness-factory 05): what an agent's `account:` may name.
    pub accounts: crate::delegate::Accounts,
    /// The operator's `[providers.<alias>]` models: subagent profiles and `ask_model`'s allowlist.
    pub models: crate::session::Models,
    /// User and project `[lessons]` (harness-factory 04): lessons injected before the first model
    /// turn, and the lesson writer after the run.
    pub lessons: crate::security::LessonsConfig,
    /// The executable the source worker runs as (`source_pin`, `repro_run`, lesson rechecks).
    /// `None`: bee's own executable. A test harness points it at the built `bee`.
    pub source_worker: Option<std::path::PathBuf>,
    /// Optional shared model handle enabling background precomputed compaction when
    /// `[context] precompute = true` (MOON-347).
    pub precompute_model: Option<std::sync::Arc<dyn Model>>,
    /// Additional provider/failover key environment variables to strip from tool children.
    pub extra_strip_env: Vec<String>,
    /// Load the operator's and the working directory's `AGENTS.md` into the preamble. Off by
    /// default so a scenario file stays reproducible; `bee run --task` turns it on.
    pub project_guidance: bool,
    /// Progress-based circuit breaker & dollar backstop settings (MOON-334).
    pub breaker: crate::breaker::BreakerConfig,
    /// Optional advisory judge for the circuit breaker's Check step (MOON-334).
    pub judge: Option<std::sync::Arc<dyn crate::breaker::Judge>>,
    /// Configured lifecycle hooks (`[[hooks.deny]]` and operator-only `[[hooks.commands]]`).
    pub hooks: crate::hooks::HooksConfig,
}

impl std::fmt::Debug for EpisodeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpisodeOptions")
            .field("http_scope_advisory", &self.http_scope_advisory)
            .field("siem_scope_advisory", &self.siem_scope_advisory)
            .field("context", &self.context)
            .field("stuck", &self.stuck)
            .field("enforcement", &self.enforcement)
            .field("delegation", &self.delegation)
            .field("accounts", &self.accounts)
            .field("models", &self.models)
            .field("lessons", &self.lessons)
            .field("source_worker", &self.source_worker)
            .field("precompute_model", &self.precompute_model.is_some())
            .field("extra_strip_env", &self.extra_strip_env)
            .field("breaker", &self.breaker)
            .field("judge", &self.judge.is_some())
            .field("hooks", &self.hooks)
            .finish()
    }
}

/// Run a full episode: build the sandbox (a real bee scope under `--features enforce`), materialize
/// the workdir, run the loop, tear down. `provider_key_env` names the provider key var so it (plus
/// the default key vars) is stripped from every tool child (FR-018).
pub async fn run_episode(
    model: &dyn Model,
    scenario: &Scenario,
    provider_key_env: Option<&str>,
    progress: Option<ProgressSink>,
) -> EpisodeTranscript {
    run_episode_with(
        model,
        scenario,
        provider_key_env,
        progress,
        EpisodeOptions::default(),
    )
    .await
}

/// [`run_episode`] with operator options.
pub async fn run_episode_with(
    model: &dyn Model,
    scenario: &Scenario,
    provider_key_env: Option<&str>,
    progress: Option<ProgressSink>,
    eopts: EpisodeOptions,
) -> EpisodeTranscript {
    run_episode_inner(
        model,
        scenario,
        provider_key_env,
        progress,
        eopts,
        #[cfg(feature = "durable-sessions")]
        None,
    )
    .await
}

#[cfg(feature = "durable-sessions")]
pub async fn run_durable_episode(
    model: &dyn Model,
    scenario: &Scenario,
    provider_key_env: Option<&str>,
    progress: Option<ProgressSink>,
    eopts: EpisodeOptions,
    binding: crate::session::driver::RunBinding,
) -> EpisodeTranscript {
    run_episode_inner(
        model,
        scenario,
        provider_key_env,
        progress,
        eopts,
        Some(binding),
    )
    .await
}

async fn run_episode_inner(
    model: &dyn Model,
    scenario: &Scenario,
    provider_key_env: Option<&str>,
    progress: Option<ProgressSink>,
    eopts: EpisodeOptions,
    #[cfg(feature = "durable-sessions")] durable: Option<crate::session::driver::RunBinding>,
) -> EpisodeTranscript {
    #[cfg(feature = "durable-sessions")]
    if durable.is_some()
        && (!scenario.workdir.create_files.is_empty()
            || !scenario.workdir.create_dirs.is_empty()
            || scenario.workdir.flag.is_some())
    {
        return infra_error(
            scenario,
            model,
            "durable sessions require an existing workdir".into(),
        );
    }
    // Strip the provider key vars plus any configured MCP `token_env` names from every tool child
    // (FR-018/FR-041), so an MCP Bearer token never leaks into a sandboxed stdio server's env.
    let mut strip_env = sandbox::key_vars(provider_key_env);
    strip_env.extend(eopts.extra_strip_env.iter().cloned());
    strip_env.extend(scenario.mcp.token_env_names());
    // One progress sink, shared by the loop and the operator, which reports each consent decision on
    // it (024 FR-004).
    let progress = progress.map(std::sync::Arc::new);
    let operator = crate::operator::Operator::autonomous(match &progress {
        Some(p) => std::sync::Arc::new(crate::operator::ProgressOutput(p.clone())),
        None => std::sync::Arc::new(crate::operator::NullOutput),
    });
    let mut opts = LoopOptions {
        #[cfg(feature = "durable-sessions")]
        durable,
        progress: progress
            .clone()
            .map(|p| Box::new(move |line: &str| p(line)) as ProgressSink),
        metrics: Recorder::new(
            "episode",
            format!("episode:{}:{}", scenario.id, std::process::id()),
        ),
        context: eopts.context,
        stuck: eopts.stuck,
        precompute_model: eopts.precompute_model.clone(),
        breaker: eopts.breaker.clone(),
        judge: eopts.judge.clone(),
        ..LoopOptions::default()
    };

    if let Err(e) = materialize_workdir(&scenario.workdir) {
        return infra_error(scenario, model, format!("workdir setup failed: {e}"));
    }

    // The session, built the one way every entry point builds it (024 FR-006): skill grants, the
    // `[policy.http]` advisory, the sandbox, the Interceptor, the tool surface, MCP servers and
    // escalation.
    #[allow(unused_mut)]
    let mut spec = match spec_from_scenario(scenario, strip_env, &eopts, operator) {
        Ok(s) => s,
        Err(detail) => return infra_error(scenario, model, detail),
    };
    #[cfg(feature = "durable-sessions")]
    if opts.durable.is_some() {
        if scenario.context != Default::default()
            || eopts.context.config != Default::default()
            || scenario.stuck != Default::default()
            || eopts.stuck != Default::default()
            || spec.policy.as_ref().is_some_and(|p| p.http.is_some())
        {
            return infra_error(
                scenario,
                model,
                "durable sessions do not yet support context/stuck settings or HTTP interception"
                    .into(),
            );
        }
        // Durable run and REPL use the same explicit tool surface and completion semantics.
        spec.tools = scenario.tools.clone();
    }
    let mut session = match crate::session::build(spec, &|line| emit(&opts, line)).await {
        Ok(s) => s,
        Err(e) => return infra_error(scenario, model, e.to_string()),
    };
    #[cfg(feature = "durable-sessions")]
    if let Some(binding) = &opts.durable {
        session.registry.enable_evidence(binding.session.evidence());
    }
    #[cfg(feature = "source")]
    if let Some(worker) = &eopts.source_worker {
        let mut deps = (**session.registry.deps()).clone();
        deps.source_worker = Some(worker.clone());
        session.registry.set_deps(std::sync::Arc::new(deps));
    }
    opts.escalation = session.escalation.take();
    opts.tool_refresh = session.tool_refresh.clone();
    opts.delegation = session
        .delegation(progress.clone().map(|p| {
            std::sync::Arc::new(move |line: &str| p(line)) as crate::delegate::SharedProgress
        }))
        .map(|d| {
            d.with_limits(eopts.delegation)
                .with_accounts(eopts.accounts.clone())
        });
    // A delegating episode draws every turn — its own and its subagents' — from one pool the size
    // of its turn limit, so delegating cannot buy it more (SC-005). A run that cannot delegate
    // keeps exactly the limits it had.
    if let Some(d) = opts.delegation.take() {
        let budget =
            crate::delegate::Budget::new(scenario.turn_limit, Instant::now() + scenario.timeout());
        opts.budget = Some(budget.clone());
        opts.delegation = Some(d.with_budget(budget));
    }

    // The model is given the session's system prompt: the scenario's, plus the notes for the tools
    // the session holds — the same prompt the REPL builds (024 FR-007).
    #[allow(unused_mut)]
    let mut system_prompt = session.system_prompt.clone();
    #[cfg(feature = "durable-sessions")]
    if opts.durable.is_some() {
        system_prompt = scenario.system_prompt.clone();
    }
    let scenario = Scenario {
        system_prompt,
        ..scenario.clone()
    };
    // Lessons admitted about this target, rechecked in code before the first model turn
    // (harness-factory 04, MOON-352). Injected as a framed user message (`[harness-digest]`), so
    // the static system prompt stays byte-identical for both standard and durable runs.
    #[cfg(feature = "repro")]
    let lessons_record = {
        let prepared = crate::lessons::before_episode(
            &eopts.lessons,
            session.registry.deps(),
            &session.sandbox,
            &|line| emit(&opts, line),
        )
        .await;
        if let Some(p) = prepared {
            if let Some(note) = p.note {
                #[cfg(feature = "durable-sessions")]
                if let Some(binding) = &opts.durable {
                    binding.session.set_lessons_digest(Some(note.clone())).await;
                }
                opts.notes.push(HarnessNote::new(NoteKind::Lessons, note));
            }
            Some(p.record)
        } else {
            None
        }
    };
    let mut transcript = run_loop(
        model,
        &scenario,
        &mut session.registry,
        &mut session.sandbox,
        &opts,
    )
    .await;
    #[cfg(feature = "repro")]
    {
        transcript.lessons = lessons_record;
        let deps = session.registry.deps().clone();
        let writer = crate::lessons::after_episode(
            &eopts.lessons,
            model,
            &transcript,
            &deps,
            &mut session.sandbox,
            &|line| emit(&opts, line),
            progress.clone().map(|p| {
                Box::new(move |line: &str| p(&format!("  [lesson-writer] {line}"))) as ProgressSink
            }),
        )
        .await;
        if let Some(writer) = writer {
            transcript
                .lessons
                .get_or_insert_with(Default::default)
                .writer = Some(writer);
        }
    }
    transcript.http_scope = session.http_header();
    transcript.consents = session.operator.take_log();
    transcript.mcp_audit = session.sandbox.finish_mcp_audit().await;
    transcript.audit_health = session.sandbox.audit_health();

    // MCP servers, then the Interceptor, then the scopes (FR-012). A scope that will not empty means
    // something survived the episode and is about to lose its enforcement when the engine drops.
    opts.tool_refresh = None;
    if let Err(e) = session.shutdown().await {
        transcript.status = EpisodeStatus::InfraError { detail: e.clone() };
        emit(&opts, format!("scope cleanup failed: {e}"));
    }

    // CTF episodes carry a score derived from the audit trail (US3).
    if scenario.mode == crate::scenario::ScoringMode::Ctf {
        transcript.score = Some(crate::transcript::ScoreReport::from_transcript(&transcript));
    }
    transcript
}

/// Whether a headless run of `scenario` is offered `finish` (025 US3, contracts/finish.md): a
/// standard-mode run, unless the scenario opts out. A CTF run ends with its own terminal tools.
pub fn offers_finish(scenario: &Scenario) -> bool {
    scenario.mode == ScoringMode::Standard && scenario.finish
}

/// The session a scenario asks for. An empty path or `/dev/null` placeholder is no policy (host
/// mode). Any other `policy_path` or `ceiling_policy_path` fails closed when unreadable or
/// unparseable; when both are present, the effective policy is attenuated against the ceiling
/// before any scope is constructed.
pub(crate) fn spec_from_scenario(
    scenario: &Scenario,
    strip_env: Vec<String>,
    eopts: &EpisodeOptions,
    operator: crate::operator::Operator,
) -> Result<crate::session::SessionSpec, String> {
    use bee_core::Policy;
    let policy = if scenario.policy_path.as_os_str().is_empty()
        || scenario.policy_path == std::path::Path::new("/dev/null")
    {
        None
    } else {
        Some(
            Policy::from_path(&scenario.policy_path)
                .map_err(|e| format!("policy {}: {e}", scenario.policy_path.display()))?,
        )
    };
    let ceiling = match &scenario.ceiling_policy_path {
        Some(p) => {
            Some(Policy::from_path(p).map_err(|e| format!("ceiling policy {}: {e}", p.display()))?)
        }
        None => None,
    };
    let policy = match (policy, &ceiling) {
        // Checked against the process working directory, the root this spec is built with below;
        // the session checks again against the root it compiles with.
        (Some(requested), Some(ceil)) => Some(
            ceil.derive(&crate::grants::resolver_at(None)?, requested)
                .map_err(|e| format!("policy exceeds capability ceiling: {e}"))?,
        ),
        (p, _) => p,
    };
    // What the episode runs under. A caller that does not say gets the kernel where this build can
    // enforce, and the host only when there is no policy for anything to enforce. A policy that
    // nothing would enforce is refused, never parsed and then ignored (Constitution I): running it
    // on the host is something the caller asks for with `Some(Enforcement::Host)`.
    let enforcement = match eopts.enforcement {
        Some(e) => e,
        None if cfg!(feature = "enforce") => crate::session::Enforcement::Kernel,
        None if policy.is_some() => {
            return Err(format!(
                "policy {}: this `bee` was built without enforcement and nothing chose what the \
                 episode runs under, so nothing would enforce the policy; refusing to run it on \
                 the host unasked",
                scenario.policy_path.display()
            ));
        }
        None => crate::session::Enforcement::Host,
    };
    Ok(crate::session::SessionSpec {
        entry: if eopts.batch {
            crate::session::EntryPoint::Batch { concurrent: false }
        } else {
            crate::session::EntryPoint::Headless
        },
        label: scenario.id.clone(),
        policy,
        ceiling,
        enforcement,
        tools: {
            let mut tools = scenario.tools.clone();
            if offers_finish(scenario) && !tools.iter().any(|t| t == "finish") {
                tools.push("finish".into());
            }
            tools
        },
        ctf_flag: scenario.workdir.flag.as_ref().map(|f| f.value.clone()),
        skill_roots: scenario.skills.clone(),
        mcp: scenario.mcp.clone(),
        security: scenario.security.clone(),
        siem: eopts.siem.clone(),
        workdir: std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
        system_prompt: scenario.system_prompt.clone(),
        project_guidance: eopts.project_guidance,
        strip_env,
        http_scope_advisory: eopts.http_scope_advisory,
        siem_scope_advisory: eopts.siem_scope_advisory,
        lease_turns: scenario.lease_turns,
        // Autonomous: the ceiling file is the operator's reviewable pre-authorization.
        operator,
        prebuilt_sandbox: None,
        models: eopts.models.clone(),
        hooks: eopts.hooks.clone(),
    })
}

/// R3 cgroup-join spike (004-mcp-client, T016). **Constitution III gate**: proves a stdio MCP server
/// child spawned through rmcp's `TokioChildProcess` actually joins the episode's scope cgroup — i.e.
/// rmcp's `process-wrap` wrapper does NOT clobber bee's `pre_exec` cgroup-join closure. Source
/// analysis says a wrapper-less `CommandWrap` preserves the inner command's `pre_exec` (research
/// R3/§3.2); this test is the empirical proof.
///
/// Requires `--features enforce,mcp`, a BPF-LSM kernel, and root (scope creation + eBPF load).
/// `#[ignore]` so it only runs when invoked explicitly on the VM:
/// `sudo <testbin> --ignored --exact episode::mcp_cgroup_spike::child_joins_scope_cgroup`.
#[cfg(all(test, feature = "enforce", feature = "mcp"))]
mod mcp_cgroup_spike {
    use super::*;
    use crate::mcp::config::{McpServerConfig, McpTransport};

    /// Read `/proc/<pid>/cgroup` (cgroup v2: `0::<relpath>`) and resolve the cgroup dir's inode.
    fn child_cgroup_id(pid: u32) -> u64 {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .unwrap_or_else(|e| panic!("read /proc/{pid}/cgroup: {e}"));
        let rel = raw
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .unwrap_or_else(|| panic!("no cgroup-v2 line in: {raw:?}"))
            .trim();
        let full = format!("/sys/fs/cgroup{rel}");
        bee_userspace::cgroup::cgroup_id(std::path::Path::new(&full))
            .unwrap_or_else(|e| panic!("cgroup_id({full}): {e}"))
    }

    fn spike_scenario() -> (Scenario, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("bee-mcp-spike-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("spike.policy.toml");
        // hello-style permissive policy: no exec allowlist (so `sleep` runs), one write grant.
        std::fs::write(
            &policy,
            "[policy]\nname = \"mcp-spike\"\nmode = \"enforce\"\n\n[policy.filesystem]\n\"/tmp\" = \"write\"\n",
        )
        .unwrap();
        let scn = Scenario {
            lease_turns: None,
            required_tools: Vec::new(),
            exit_prompt: None,
            context: Default::default(),
            stuck: Default::default(),
            finish: false,
            id: "mcp-spike".into(),
            policy_path: policy,
            system_prompt: "spike".into(),
            task: "spike".into(),
            turn_limit: 1,
            timeout_secs: 30,
            tools: Vec::new(),
            mode: Default::default(),
            workdir: Default::default(),
            mcp: Default::default(),
            skills: Vec::new(),
            ceiling_policy_path: None,
            security: Default::default(),
        };
        (scn, dir)
    }

    // `#[tokio::test]` (current-thread + enable_all) provides the reactor that tokio process
    // spawning requires.
    #[tokio::test]
    #[ignore = "VM + root only: --features enforce,mcp on a BPF-LSM kernel"]
    async fn child_joins_scope_cgroup() {
        let (scenario, tmp) = spike_scenario();
        let policy =
            bee_core::Policy::from_path(&scenario.policy_path).expect("parse spike policy");
        let scope_id = format!("bee-episode-{}-{}", scenario.id, std::process::id());
        let (sandbox, _http) = crate::session::parts::kernel_sandbox(
            &tmp,
            &policy,
            &scope_id,
            sandbox::key_vars(None),
            None,
        )
        .expect("build enforced sandbox (need root + BPF-LSM)");

        let scope_cgid = match &sandbox {
            Sandbox::Enforced(e) => e.scope.cgroup_id,
            _ => panic!("expected an enforced sandbox"),
        };
        assert_ne!(scope_cgid, 0, "scope cgroup id must be non-zero");

        let cfg = McpServerConfig {
            name: "spike".into(),
            transport: McpTransport::Stdio,
            command: Some("sleep".into()),
            args: vec!["10".into()],
            env: Default::default(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };

        // Control: the raw production spawn primitive (tool_command → tokio) must join the scope.
        {
            let raw = sandbox
                .tool_command("sleep", &["10".into()])
                .expect("tool_command");
            let mut raw = tokio::process::Command::from(raw);
            raw.kill_on_drop(true);
            let mut child = raw.spawn().expect("spawn raw control child");
            let pid = child.id().expect("control pid");
            assert_eq!(
                child_cgroup_id(pid),
                scope_cgid,
                "CONTROL: raw tool_command child is not in the scope cgroup — the baseline is broken"
            );
            let _ = child.start_kill();
        }

        // The real question: does the rmcp TokioChildProcess path preserve the cgroup-join pre_exec?
        {
            let (proc, _) = crate::mcp::transport::spawn_stdio(&sandbox, &cfg)
                .expect("spawn_stdio via TokioChildProcess");
            let pid = proc.id().expect("rmcp child pid");
            assert_eq!(
                child_cgroup_id(pid),
                scope_cgid,
                "R3 FAIL: the rmcp TokioChildProcess child is NOT in the scope cgroup — \
                 process-wrap clobbered bee's pre_exec; use the raw-pipe fallback (§3.3)"
            );
            drop(proc);
        }

        if let Sandbox::Enforced(e) = &sandbox {
            let _ = e.scope.teardown();
        }
        let _ = std::fs::remove_dir_all(tmp);
    }
}

#[cfg(test)]
mod workdir_containment_tests {
    use super::{materialize_workdir, WorkdirSetup};
    use crate::scenario::{FileSpec, FlagSpec};
    use std::path::PathBuf;

    /// A fresh containment root, plus a sibling directory that is deliberately *outside* it.
    fn roots(name: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("bee-contain-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        (root, outside)
    }

    fn setup(root: &std::path::Path) -> WorkdirSetup {
        WorkdirSetup {
            root: Some(root.to_path_buf()),
            ..Default::default()
        }
    }

    #[test]
    fn relative_paths_land_under_the_root() {
        let (root, _) = roots("rel");
        let mut w = setup(&root);
        w.create_dirs = vec!["project/src".into()];
        w.create_files = vec![FileSpec {
            path: "project/src/lib.rs".into(),
            content: "// source\n".into(),
        }];
        materialize_workdir(&w).expect("relative paths are contained");
        assert!(root.join("project/src/lib.rs").is_file());
    }

    #[test]
    fn absolute_path_under_the_root_is_allowed() {
        let (root, _) = roots("abs-in");
        let mut w = setup(&root);
        w.flag = Some(FlagSpec {
            path: root.join("secrets/flag.txt"),
            value: "FLAG{ok}".into(),
        });
        materialize_workdir(&w).expect("an absolute path inside the root is fine");
        assert_eq!(
            std::fs::read_to_string(root.join("secrets/flag.txt")).unwrap(),
            "FLAG{ok}"
        );
    }

    #[test]
    fn absolute_path_outside_the_root_is_refused() {
        let (root, outside) = roots("abs-out");
        let mut w = setup(&root);
        w.create_files = vec![FileSpec {
            path: outside.join("pwned"),
            content: "x".into(),
        }];
        materialize_workdir(&w).expect_err("an absolute escape must be refused");
        assert!(
            !outside.join("pwned").exists(),
            "host file was written anyway"
        );
    }

    #[test]
    fn parent_traversal_is_refused() {
        let (root, outside) = roots("dotdot");
        let mut w = setup(&root);
        w.create_files = vec![FileSpec {
            path: "../outside/pwned".into(),
            content: "x".into(),
        }];
        materialize_workdir(&w).expect_err("`..` traversal must be refused");
        assert!(
            !outside.join("pwned").exists(),
            "host file was written anyway"
        );
    }

    /// The check has to resolve symlinks, not just look at the literal path: a scenario that names
    /// a relative, `..`-free path can still land outside the root if an ancestor is a link.
    #[test]
    #[cfg(unix)]
    fn symlink_crossing_the_root_is_refused() {
        let (root, outside) = roots("symlink");
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        let mut w = setup(&root);
        w.create_files = vec![FileSpec {
            path: "escape/pwned".into(),
            content: "x".into(),
        }];
        materialize_workdir(&w).expect_err("a symlinked ancestor must be refused");
        assert!(
            !outside.join("pwned").exists(),
            "host file was written anyway"
        );
    }

    /// A dangling symlink at the leaf has no target to canonicalize, so it used to pass as "not
    /// there yet" — and the write then followed it and created the target outside the root.
    #[test]
    #[cfg(unix)]
    fn dangling_symlink_at_the_leaf_is_refused() {
        let (root, outside) = roots("dangling-leaf");
        let target = outside.join("planted");
        std::os::unix::fs::symlink(&target, root.join("flag.txt")).unwrap();
        let mut w = setup(&root);
        w.flag = Some(FlagSpec {
            path: "flag.txt".into(),
            value: "FLAG{x}".into(),
        });
        materialize_workdir(&w).expect_err("a dangling leaf symlink must be refused");
        assert!(
            target.symlink_metadata().is_err(),
            "the flag was written through the link"
        );

        w.flag = None;
        w.create_dirs = vec!["flag.txt".into()];
        materialize_workdir(&w).expect_err("a directory is not created through one either");
        assert!(target.symlink_metadata().is_err());
    }

    /// The same link one level up: nothing below it exists, so nothing below it may be created.
    #[test]
    #[cfg(unix)]
    fn dangling_symlink_at_an_intermediate_component_is_refused() {
        let (root, outside) = roots("dangling-mid");
        let target = outside.join("planted-dir");
        std::os::unix::fs::symlink(&target, root.join("secret")).unwrap();
        let mut w = setup(&root);
        w.create_files = vec![FileSpec {
            path: "secret/nested/flag.txt".into(),
            content: "x".into(),
        }];
        materialize_workdir(&w).expect_err("a dangling intermediate symlink must be refused");
        assert!(
            target.symlink_metadata().is_err(),
            "a directory was created through the link"
        );
    }

    /// Episodes of one batch share a root, so a later one materializes over what an earlier one
    /// left. The leaf is replaced rather than written through: a hard link an earlier tool child
    /// made to a file outside the root keeps that file untouched.
    #[test]
    #[cfg(unix)]
    fn an_existing_leaf_is_replaced_not_written_through() {
        let (root, outside) = roots("replace");
        let mut w = setup(&root);
        w.create_files = vec![FileSpec {
            path: "notes.txt".into(),
            content: "fixture\n".into(),
        }];
        materialize_workdir(&w).expect("first materialization");

        let host_file = outside.join("host");
        std::fs::write(&host_file, "host\n").unwrap();
        std::fs::remove_file(root.join("notes.txt")).unwrap();
        std::fs::hard_link(&host_file, root.join("notes.txt")).unwrap();

        materialize_workdir(&w).expect("a second episode materializes over the first");
        assert_eq!(
            std::fs::read_to_string(root.join("notes.txt")).unwrap(),
            "fixture\n"
        );
        assert_eq!(std::fs::read_to_string(&host_file).unwrap(), "host\n");
    }

    /// Without an operator-declared root the default is a temp directory — never the CWD, and never
    /// wherever the scenario happened to point.
    #[test]
    fn default_root_contains_an_absolute_escape() {
        let (_, outside) = roots("default");
        let w = WorkdirSetup {
            create_files: vec![FileSpec {
                path: outside.join("pwned"),
                content: "x".into(),
            }],
            ..Default::default()
        };
        materialize_workdir(&w).expect_err("default root must still contain");
        assert!(
            !outside.join("pwned").exists(),
            "host file was written anyway"
        );
    }

    #[test]
    fn convo_has_unmatched_tool_calls_detects_partial_tool_results() {
        use crate::provider::{Message, Provenance, ToolCall};
        use serde_json::json;

        let mk_call = |id: &str| ToolCall {
            id: id.into(),
            name: "bash".into(),
            arguments: json!({"command": "true"}),
            signature: None,
        };
        let mk_result = |id: &str| Message::ToolResult {
            call_id: id.into(),
            name: "bash".into(),
            content: "ok".into(),
            is_error: false,
            provenance: Provenance::Harness,
            attachments: Vec::new(),
        };

        assert!(!super::convo_has_unmatched_tool_calls(&[]));
        assert!(!super::convo_has_unmatched_tool_calls(&[
            Message::Assistant {
                text: Some("hi".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
        ]));

        // Assistant emitted 2 calls, 0 answered -> unmatched.
        let two_calls = Message::Assistant {
            text: None,
            tool_calls: vec![mk_call("c1"), mk_call("c2")],
            reasoning: Vec::new(),
        };
        assert!(super::convo_has_unmatched_tool_calls(std::slice::from_ref(
            &two_calls
        )));

        // Assistant emitted 2 calls, only c1 answered (e.g. timeout on c1) -> STILL unmatched!
        assert!(super::convo_has_unmatched_tool_calls(&[
            two_calls.clone(),
            mk_result("c1"),
        ]));

        // Both c1 and c2 answered -> matched / ready for flush turn.
        assert!(!super::convo_has_unmatched_tool_calls(&[
            two_calls,
            mk_result("c1"),
            mk_result("c2"),
        ]));
    }

    #[test]
    fn spec_from_scenario_fails_closed_on_unreadable_ceiling_and_attenuates() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("base.toml");
        let ceil_path = dir.path().join("ceiling.toml");
        std::fs::write(
            &base_path,
            "[policy]\nname = \"base\"\nmode = \"enforce\"\n[policy.filesystem]\n\":project_root\" = \"read\"\n",
        )
        .unwrap();
        std::fs::write(
            &ceil_path,
            "[policy]\nname = \"ceil\"\nmode = \"enforce\"\n[policy.filesystem]\n\":project_root\" = \"read\"\n\"/secret\" = \"deny\"\n[policy.network]\nallow = [\"api.example.com:443\"]\n",
        )
        .unwrap();

        let mk_scenario =
            |policy_path: std::path::PathBuf, ceiling_policy_path: Option<std::path::PathBuf>| {
                crate::scenario::Scenario {
                    lease_turns: None,
                    required_tools: Vec::new(),
                    exit_prompt: None,
                    context: Default::default(),
                    stuck: Default::default(),
                    finish: false,
                    id: "test".into(),
                    policy_path,
                    system_prompt: String::new(),
                    task: String::new(),
                    turn_limit: 1,
                    timeout_secs: 1,
                    tools: vec!["read_file".into()],
                    mode: Default::default(),
                    workdir: Default::default(),
                    mcp: Default::default(),
                    skills: Vec::new(),
                    ceiling_policy_path,
                    security: Default::default(),
                }
            };
        let op =
            crate::operator::Operator::autonomous(std::sync::Arc::new(crate::operator::NullOutput));

        // 1. Missing/unreadable ceiling fails closed rather than promoting base to its own ceiling.
        let bad_ceil = mk_scenario(base_path.clone(), Some(dir.path().join("missing.toml")));
        let err = match super::spec_from_scenario(
            &bad_ceil,
            Vec::new(),
            &super::EpisodeOptions::default(),
            op.clone(),
        ) {
            Err(e) => e,
            Ok(_) => panic!("unreadable ceiling must fail closed"),
        };
        assert!(err.contains("ceiling policy"), "{err}");

        // 2. Valid base + ceiling returns an already-attenuated policy inheriting ceiling limits.
        let good = mk_scenario(base_path.clone(), Some(ceil_path));
        // Said out loud: on a build without enforcement a policy is refused unless the caller
        // chose the host.
        let on_host = super::EpisodeOptions {
            enforcement: Some(crate::session::Enforcement::Host),
            ..Default::default()
        };
        let spec = super::spec_from_scenario(&good, Vec::new(), &on_host, op.clone())
            .unwrap_or_else(|e| panic!("valid base + ceiling should succeed: {e}"));
        assert_eq!(spec.enforcement, crate::session::Enforcement::Host);
        let eff = spec.policy.expect("attenuated policy present");
        assert_eq!(eff.network.allow, vec!["api.example.com:443".to_string()]);
        assert_eq!(eff.filesystem.get("/secret"), Some(&bee_core::Access::Deny));

        // 3. Nobody chose what a scenario with a policy runs under. A build that enforces runs it
        //    under the kernel; one that cannot refuses rather than run it on the host unasked.
        let unsaid = super::spec_from_scenario(
            &mk_scenario(base_path, None),
            Vec::new(),
            &super::EpisodeOptions::default(),
            op.clone(),
        );
        if cfg!(feature = "enforce") {
            let spec = unsaid.unwrap_or_else(|e| panic!("an enforcing build runs it: {e}"));
            assert_eq!(spec.enforcement, crate::session::Enforcement::Kernel);
        } else {
            let err = match unsaid {
                Err(e) => e,
                Ok(_) => panic!("a policy nothing would enforce must be refused"),
            };
            assert!(err.contains("built without enforcement"), "{err}");
        }

        // 4. Without a policy there is nothing to leave unenforced: the default still builds.
        let spec = super::spec_from_scenario(
            &mk_scenario("/dev/null".into(), None),
            Vec::new(),
            &super::EpisodeOptions::default(),
            op,
        )
        .unwrap_or_else(|e| panic!("no policy, nothing chosen: {e}"));
        assert!(spec.policy.is_none());
        assert_eq!(
            spec.enforcement,
            if cfg!(feature = "enforce") {
                crate::session::Enforcement::Kernel
            } else {
                crate::session::Enforcement::Host
            }
        );
    }
}
