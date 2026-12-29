//! Declarative stage effects and receipt-driven recovery.
use super::*;
use crate::{
    budget::{admit_child, Budget, Exhausted, HARD_MAX_CONCURRENT},
    children::{self, Child},
    clock::Clock,
    journal::{stages::Stream, Journal},
    spend::{Pricing, SpendCap, DEFAULT_MAX_UNPRICED_TOKENS},
};
use bee_core::workflow::{check_output_schema, parse_foreach_ref, resolve_json_field, StageSpec};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("workflow journal: {0}")]
    Journal(#[from] crate::journal::Error),
    #[error("workflow run is already active")]
    Busy,
    #[error("invalid workflow run id '{0}': {1}")]
    InvalidRunId(String, String),
    #[error("workflow checkpoint '{0}' not found")]
    NotFound(String),
    #[error("checkpoint I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("checkpoint JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Error)]
pub enum WorkflowRunError {
    #[error("workflow journal: {0}")]
    Journal(#[from] crate::journal::Error),
    #[error("workflow validation failed:\n  - {}", .0.join("\n  - "))]
    Validation(Vec<String>),
    #[error("checkpoint error: {0}")]
    Checkpoint(#[from] CheckpointError),
    #[error("stage '{stage}' error: {detail}")]
    Stage { stage: String, detail: String },
    #[error("agent stage '{stage}' requires a configured LLM model")]
    MissingModel { stage: String },
    #[error("workflow deadline exceeded")]
    DeadlineExceeded,
    #[error("workflow turn budget exhausted")]
    TurnBudgetExhausted,
    #[error("workflow spend cap reached (${spent:.4} / ${limit:.4})")]
    SpendCapReached { spent: f64, limit: f64 },
}

/// Final structured report emitted by [`run`].
#[derive(Debug, Clone, Serialize)]
pub struct WorkflowRunReport {
    pub run_id: String,
    pub workflow_name: String,
    pub status: WorkflowRunStatus,
    pub stages: Vec<StageRecord>,
    pub outputs: BTreeMap<String, Value>,
    pub total_llm_calls: u32,
    pub total_tool_calls: u32,
    pub spent_usd: f64,
    pub turns_remaining: u32,
    pub resumed_from_checkpoint: bool,
}

fn stage_outcome(result: &Result<StageRecord, WorkflowRunError>) -> crate::execution::Outcome {
    use crate::execution::Outcome;
    match result {
        Ok(record) => match record.status {
            StageStatus::Completed => Outcome::Completed,
            StageStatus::Blocked => Outcome::Refused,
            StageStatus::Failed => Outcome::Failed,
        },
        Err(
            WorkflowRunError::DeadlineExceeded
            | WorkflowRunError::TurnBudgetExhausted
            | WorkflowRunError::SpendCapReached { .. },
        ) => Outcome::Interrupted,
        Err(_) => Outcome::Failed,
    }
}

pub fn exit_gate_unmet_error(missing: &[String]) -> String {
    format!(
        "exit gate unmet: required tool(s) never called successfully: {}",
        missing.join(", ")
    )
}

/// A validated TOML definition compiled against resolved inputs.
pub struct Program {
    spec: WorkflowSpec,
    inputs: BTreeMap<String, Value>,
    definition: String,
    fanouts: BTreeMap<String, Fanout>,
}

struct Fanout {
    source: String,
    field: String,
    limit: usize,
}
impl Program {
    pub fn compile(
        spec: &WorkflowSpec,
        inputs: BTreeMap<String, Value>,
        trigger: Option<(&String, &Value)>,
        limit: usize,
    ) -> Result<Self, WorkflowRunError> {
        use sha2::{Digest, Sha256};
        spec.validate_structure()
            .map_err(|e| WorkflowRunError::Validation(vec![e.to_string()]))?;
        let definition = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&(spec, &inputs, trigger)).map_err(CheckpointError::from)?
            )
        );
        let concurrency = spec
            .max_concurrent
            .min(limit.max(1))
            .clamp(1, HARD_MAX_CONCURRENT as usize);
        let mut fanouts = BTreeMap::new();
        for (id, stage) in &spec.stages {
            if let Some(reference) = &stage.foreach {
                let (source, field) =
                    parse_foreach_ref(id, reference).map_err(|e| invalid(id, e.to_string()))?;
                fanouts.insert(
                    id.clone(),
                    Fanout {
                        source: source.into(),
                        field: field.into(),
                        limit: stage.max_concurrent.unwrap_or(concurrency).min(concurrency),
                    },
                );
            }
        }
        Ok(Self {
            spec: spec.clone(),
            inputs,
            definition,
            fanouts,
        })
    }
}

/// Only the current operation is given to the host. The host owns policy,
/// sandbox setup, the model and instrumented tool calls.
pub struct Invocation<'a, P: Pricing> {
    pub spec: &'a WorkflowSpec,
    pub run_id: &'a str,
    pub attempt: Option<i64>,
    pub stage_id: &'a str,
    pub stage: &'a StageSpec,
    pub prior_outputs: &'a BTreeMap<String, Value>,
    pub inputs: &'a BTreeMap<String, Value>,
    pub item: Option<&'a Value>,
    pub index: Option<usize>,
    pub budget: &'a Budget,
    pub spend: Option<SpendCap<P>>,
    pub deadline: Instant,
    pub max_turns: u32,
}

#[async_trait::async_trait]
pub trait Host: Send + Sync + 'static {
    type Pricing: Pricing;
    fn preflight(&self, _spec: &WorkflowSpec, _id: &str) -> Result<(), WorkflowRunError> {
        Ok(())
    }
    async fn execute(
        &self,
        operation: Invocation<'_, Self::Pricing>,
    ) -> Result<StageRecord, WorkflowRunError>;
}

struct Context<H: Host> {
    host: H,
    program: Program,
    run_id: String,
    budget: Budget,
    spend: Option<SpendCap<H::Pricing>>,
}

fn invalid(stage: &str, detail: impl Into<String>) -> WorkflowRunError {
    WorkflowRunError::Stage {
        stage: stage.into(),
        detail: detail.into(),
    }
}

impl<H: Host> Context<H> {
    fn account(&self, state: &mut WorkflowCheckpoint, calls: u32) {
        let max = self.program.spec.max_turns;
        state.account(
            max.saturating_sub(self.budget.turns_left()).max(calls),
            self.spend.as_ref().map_or(0., SpendCap::spent_usd),
            self.spend.as_ref().map_or(0, SpendCap::unpriced_tokens),
        );
        if let Some(meter) = &state.meter {
            self.budget.constrain(max.saturating_sub(meter.turns_used))
        }
    }
    fn admit(&self, id: &str) -> Result<Instant, WorkflowRunError> {
        let spec = &self.program.spec;
        let stage = &spec.stages[id];
        let parent = self.budget.deadline;
        let deadline = stage
            .timeout_secs
            .and_then(|s| Instant::now().checked_add(Duration::from_secs(s)))
            .map_or(parent, |d| d.min(parent));
        self.host.preflight(spec, id)?;
        let turns = (stage.kind == StageKind::Agent).then_some(&self.budget);
        admit_child(deadline, turns, self.spend.as_slice()).map_err(|reason| match reason {
            Exhausted::Deadline => WorkflowRunError::DeadlineExceeded,
            Exhausted::Turns => WorkflowRunError::TurnBudgetExhausted,
            Exhausted::Spend(_) => self.spend_error(),
        })?;
        Ok(deadline)
    }
    async fn invoke(
        &self,
        id: &str,
        prior: &BTreeMap<String, Value>,
        item: Option<(usize, &Value)>,
        attempt: Option<i64>,
        deadline: Instant,
    ) -> Result<StageRecord, WorkflowRunError> {
        let spec = &self.program.spec;
        let stage = &spec.stages[id];
        let spend = SpendCap::derive(
            self.spend.clone().into_iter().collect(),
            stage.max_spend_usd,
        );
        let invocation = Invocation {
            attempt,
            spec,
            stage,
            stage_id: id,
            run_id: &self.run_id,
            prior_outputs: prior,
            inputs: &self.program.inputs,
            item: item.map(|(_, v)| v),
            index: item.map(|(i, _)| i),
            budget: &self.budget,
            spend,
            deadline,
            max_turns: stage
                .max_turns
                .unwrap_or(spec.max_turns)
                .min(self.budget.turns_left().max(1)),
        };
        let task = self.host.execute(invocation);
        let mut record = match stage.kind {
            // The deterministic sandbox handles its own timeout and teardown.
            StageKind::Deterministic => task.await?,
            StageKind::Agent => tokio::time::timeout_at(deadline.into(), task)
                .await
                .map_err(|_| WorkflowRunError::DeadlineExceeded)??,
        };
        if record.stage_id != id || record.kind != stage.kind {
            return Err(invalid(id, "misdirected stage receipt"));
        }
        if record.status == StageStatus::Completed && !record.exit_gate_unmet.is_empty() {
            record.status = StageStatus::Failed;
            record.error = Some(exit_gate_unmet_error(&record.exit_gate_unmet));
        }
        validate_output(id, stage, record.status, &record.output)?;
        Ok(record)
    }
    fn spend_error(&self) -> WorkflowRunError {
        let cap = self.spend.as_ref().expect("configured spend limit");
        WorkflowRunError::SpendCapReached {
            spent: cap.spent_usd(),
            limit: cap.cap_usd(),
        }
    }
}

fn validate_output(
    id: &str,
    stage: &StageSpec,
    status: StageStatus,
    output: &Value,
) -> Result<(), WorkflowRunError> {
    if status == StageStatus::Completed {
        if let Some(schema) = &stage.output_schema {
            check_output_schema(schema, output)
                .map_err(|detail| invalid(id, format!("output_schema violation: {detail}")))?;
        }
    }
    Ok(())
}

fn items<'a>(
    id: &str,
    fanout: &Fanout,
    outputs: &'a BTreeMap<String, Value>,
) -> Result<&'a Vec<Value>, WorkflowRunError> {
    let Fanout { source, field, .. } = fanout;
    let output = outputs
        .get(source)
        .ok_or_else(|| invalid(id, format!("foreach source stage '{source}' has not run")))?;
    resolve_json_field(output, field)
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid(
                id,
                format!("foreach field '{source}.{field}' is not a JSON array"),
            )
        })
}

async fn dispatch<H: Host>(
    ctx: &Arc<Context<H>>,
    id: &str,
    state: &mut WorkflowCheckpoint,
    log: &mut Option<Stream<'_>>,
) -> Result<StageRecord, WorkflowRunError> {
    let stage = &ctx.program.spec.stages[id];
    let Some(fanout) = ctx.program.fanouts.get(id) else {
        let deadline = ctx.admit(id)?;
        let attempt = log
            .as_mut()
            .map(|l| l.claim(state, stage, None))
            .transpose()?;
        return crate::execution::child(
            Child::Stage {
                stage: id.into(),
                index: 0,
            },
            ctx.invoke(id, &state.outputs, None, attempt, deadline),
            stage_outcome,
        )
        .await;
    };
    let started = Instant::now();
    let prior = Arc::new(state.outputs.clone());
    let source = items(id, fanout, &prior)?;
    let completed = state
        .foreach_partial
        .get(id)
        .map(|m| m.keys().copied().collect::<std::collections::BTreeSet<_>>())
        .unwrap_or_default();
    let jobs = (0..source.len())
        .filter(move |i| !completed.contains(i))
        .map(|i| (i, ()));
    let mut calls = state.recorded_calls();
    children::for_each_window(
        &mut (&mut *state, log),
        jobs,
        || {
            if stage.kind == StageKind::Agent {
                fanout.limit.min(ctx.budget.turns_left() as usize)
            } else {
                fanout.limit
            }
        },
        |(state, log), index, ()| {
            let deadline = ctx.admit(id)?;
            let attempt = log
                .as_mut()
                .map(|l| l.claim(state, stage, Some(index)))
                .transpose()?;
            let ctx = ctx.clone();
            let prior = prior.clone();
            let id = id.to_owned();
            let value = source[index].clone();
            Ok((
                Child::Stage {
                    stage: id.clone(),
                    index,
                },
                async move {
                    ctx.invoke(&id, &prior, Some((index, &value)), attempt, deadline)
                        .await
                },
            ))
        },
        stage_outcome,
        |(state, log), index, joined| -> Result<(), WorkflowRunError> {
            let record =
                joined.map_err(|e| invalid(id, format!("foreach worker failed: {e}")))??;
            state.record_foreach_outcome(id, index, &record);
            calls = calls.saturating_add(record.llm_calls);
            ctx.account(state, calls);
            if let Some(log) = log {
                log.item(state, index, record)?
            }
            Ok(())
        },
    )
    .await?;
    state
        .fold_foreach(
            id,
            stage.kind,
            source.len(),
            started.elapsed().as_millis() as u64,
        )
        .ok_or_else(|| invalid(id, "incomplete fan-out"))
}

/// Replay committed work before issuing a child. Interrupted attempts require reconciliation. No completed item is dispatched again.
pub async fn run<H: Host>(
    program: Program,
    host: H,
    run_id: String,
    resume: bool,
    journal: Option<&mut Journal>,
) -> Result<WorkflowRunReport, WorkflowRunError> {
    let spec = &program.spec;
    let (mut log, saved) = match journal {
        Some(db) => {
            let (log, saved) = Stream::open(db, &run_id)?;
            (Some(log), saved)
        }
        None if resume => return Err(invalid(&spec.entry, "--resume requires a workflow journal")),
        None => (None, None),
    };
    let first = saved.is_none();
    let now = crate::clock::SystemClock.now();
    let mut state = match (resume, saved) {
        (true, Some(state)) => state,
        (true, None) => return Err(CheckpointError::NotFound(run_id).into()),
        (false, Some(_)) => {
            return Err(invalid(
                &spec.entry,
                "run already exists; use --resume or a new run ID",
            ))
        }
        (false, None) => {
            let mut state =
                WorkflowCheckpoint::new(run_id.clone(), spec.name.clone(), spec.entry.clone());
            state.start(spec, program.definition.clone(), now.unix_ms);
            state
        }
    };
    let meter = state
        .resume(&run_id, spec, &program.definition)
        .map_err(|e| invalid(&spec.entry, e))?;
    for record in &state.stages {
        let id = &record.stage_id;
        let stage = &spec.stages[id];
        if let Some(fanout) = program.fanouts.get(id) {
            let count = items(id, fanout, &state.outputs)?.len();
            let values = record
                .output
                .as_array()
                .filter(|v| v.len() == count)
                .ok_or_else(|| invalid(id, "inconsistent fan-out result"))?;
            for value in values {
                validate_output(id, stage, record.status, value)?;
            }
        } else {
            validate_output(id, stage, record.status, &record.output)?;
        }
    }
    for (id, partial) in &state.foreach_partial {
        let fanout = program
            .fanouts
            .get(id)
            .ok_or_else(|| invalid(id, "unexpected partial stage"))?;
        let count = items(id, fanout, &state.outputs)?.len();
        let cursor = state.stages.last().map_or(&spec.entry, |r| &r.next_target);
        if cursor != id || partial.keys().any(|i| *i >= count) {
            return Err(invalid(id, "invalid partial stage cursor"));
        }
        for (index, value) in partial {
            let status = state
                .foreach_items
                .get(id)
                .and_then(|m| m.get(index))
                .map_or(StageStatus::Completed, |r| r.status);
            validate_output(id, &spec.stages[id], status, value)?;
        }
    }
    if state.foreach_items.iter().any(|(id, records)| {
        records.keys().any(|i| {
            !state
                .foreach_partial
                .get(id)
                .is_some_and(|m| m.contains_key(i))
        })
    }) {
        return Err(invalid(&spec.entry, "orphan item receipt"));
    }
    if let Some(log) = &log {
        log.ready()?;
    }
    let remaining = Duration::from_millis(meter.deadline_ms.saturating_sub(now.unix_ms))
        .min(Duration::from_secs(spec.timeout_secs));
    let deadline = now
        .instant
        .checked_add(remaining)
        .ok_or_else(|| invalid(&spec.entry, "timeout too large to schedule"))?;
    let budget = Budget::new(spec.max_turns.saturating_sub(meter.turns_used), deadline);
    let spend = spec.max_spend_usd.map(|limit| {
        SpendCap::restore(
            limit,
            DEFAULT_MAX_UNPRICED_TOKENS,
            meter.spent_usd,
            meter.unpriced_tokens,
        )
    });
    let ctx = Arc::new(Context {
        host,
        program,
        run_id,
        budget,
        spend,
    });
    let calls = state.recorded_calls();
    ctx.account(&mut state, calls);
    if first {
        if let Some(log) = &mut log {
            log.start(&state)?
        }
    }
    loop {
        let exhausted = ctx.spend.as_ref().is_some_and(|s| s.exhausted().is_some());
        let id = match state.next_effect(Instant::now() >= deadline, exhausted) {
            StageEffect::Execute(id) => id,
            StageEffect::Done => break,
            stop => {
                if let Some(log) = &mut log {
                    log.stop(&state)?
                }
                return Err(if stop == StageEffect::SpendLimit {
                    ctx.spend_error()
                } else {
                    WorkflowRunError::DeadlineExceeded
                });
            }
        };
        let record = match dispatch(&ctx, &id, &mut state, &mut log).await {
            Ok(record) => record,
            Err(e @ WorkflowRunError::Journal(_)) => return Err(e),
            Err(e) => {
                let calls = state.recorded_calls();
                ctx.account(&mut state, calls);
                if let Some(log) = &mut log {
                    log.stop(&state)?
                }
                return Err(e);
            }
        };
        state
            .finish_stage(&ctx.program.spec, record)
            .map_err(|e| invalid(&id, e))?;
        let calls = state.recorded_calls();
        ctx.account(&mut state, calls);
        if let Some(log) = &mut log {
            log.stage(&state, ctx.program.fanouts.contains_key(&id))?
        }
    }
    Ok(WorkflowRunReport {
        run_id: state.run_id,
        workflow_name: state.workflow_name,
        status: state.status,
        stages: state.stages,
        outputs: state.outputs,
        total_llm_calls: state.total_llm_calls,
        total_tool_calls: state.total_tool_calls,
        spent_usd: ctx.spend.as_ref().map_or(0., SpendCap::spent_usd),
        turns_remaining: ctx.budget.turns_left(),
        resumed_from_checkpoint: resume,
    })
}
