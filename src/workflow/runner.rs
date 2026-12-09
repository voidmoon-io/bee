//! Checkpointed multi-stage workflow runner (MOON-351).
//!
//! Coordinates deterministic zero-LLM stages, attenuated subagent stages, bounded parallel
//! `foreach` fan-outs, untrusted downstream handoff framing, shared `Budget` + `SpendCap`, and
//! atomic stage checkpointing for crash/`--resume`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bee_core::workflow::{
    check_output_schema, evaluate_transitions, is_terminal, parse_foreach_ref, resolve_json_field,
    StageKind, StageSpec, StageStatus, WorkflowSpec, TERMINAL_BLOCKED, TERMINAL_DONE,
    TERMINAL_FAILED,
};
use bee_core::Policy;
use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::delegate::{Budget, DEFAULT_MAX_CONCURRENT, HARD_MAX_CONCURRENT};
use crate::episode::{run_loop, LoopOptions};
use crate::metrics::Recorder;
use crate::provider::framing::{frame_untrusted, NonceCache, UNTRUSTED_DATA_CLAUSE};
use crate::provider::{Model, Usage};
use crate::sandbox::Sandbox;
use crate::scenario::Scenario;
use crate::session::history::generate_session_id;
use crate::session::{EntryPoint, SessionSpec};
use crate::spend::SpendCap;
use crate::tools::ToolRegistry;
use crate::transcript::EpisodeStatus;

use super::deterministic::run_deterministic_stage;
use super::store::{StageRecord, WorkflowCheckpoint, WorkflowRunStatus, WorkflowStore};
use super::validate::{resolve_rel, validate_workflow, ValidateOptions};

#[derive(Debug, Error)]
pub enum WorkflowRunError {
    #[error("workflow validation failed:\n  - {}", .0.join("\n  - "))]
    Validation(Vec<String>),
    #[error("checkpoint error: {0}")]
    Checkpoint(#[from] super::store::CheckpointError),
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

/// Final structured report emitted by [`run_workflow`].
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

/// Input handed to an [`AgentStageExecutor`] for one agent stage (or one `foreach` item).
#[derive(Debug, Clone)]
pub struct AgentStageInput {
    pub workflow_name: String,
    pub stage_id: String,
    pub stage: StageSpec,
    pub workflow_dir: PathBuf,
    pub effective_policy: Option<Policy>,
    /// System prompt including [`UNTRUSTED_DATA_CLAUSE`] and optional operator `SKILL.md` body.
    pub system_prompt: String,
    /// Task prompt with ALL upstream stage outputs wrapped in
    /// `<untrusted-data source="workflow:<stage>" nonce="...">`.
    pub framed_task: String,
    pub max_turns: u32,
    pub spend_cap: Option<SpendCap>,
    pub shared_budget: Budget,
    pub timeout_secs: u64,
}

/// Result returned by an [`AgentStageExecutor`].
#[derive(Debug, Clone)]
pub struct AgentStageOutput {
    pub status: StageStatus,
    pub output: Value,
    pub llm_calls: u32,
    pub tool_calls: u32,
    pub usage: Option<Usage>,
    pub duration_ms: u64,
    pub error: Option<String>,
}

/// Seam for running `kind = "agent"` stages (default: [`LiveAgentExecutor`], or custom in tests).
#[async_trait]
pub trait AgentStageExecutor: Send + Sync {
    async fn run_agent_stage(&self, input: AgentStageInput) -> Result<AgentStageOutput, String>;
}

/// Production agent stage executor running an isolated, attenuated `bee` session loop per stage
/// and tearing down its sandbox scope cleanly on exit.
pub struct LiveAgentExecutor {
    pub model: Arc<dyn Model>,
    pub enforcement: crate::session::Enforcement,
    pub strip_env: Vec<String>,
}

#[async_trait]
impl AgentStageExecutor for LiveAgentExecutor {
    async fn run_agent_stage(&self, input: AgentStageInput) -> Result<AgentStageOutput, String> {
        let started = Instant::now();
        let tools = if input.stage.tools.is_empty() {
            vec!["read_file".to_string(), "search".to_string()]
        } else {
            input.stage.tools.clone()
        };
        let mut scenario = Scenario {
            id: format!("workflow:{}:{}", input.workflow_name, input.stage_id),
            policy_path: PathBuf::from("/dev/null"),
            system_prompt: input.system_prompt.clone(),
            task: input.framed_task.clone(),
            turn_limit: input.max_turns,
            timeout_secs: input.timeout_secs,
            tools: tools.clone(),
            mode: Default::default(),
            workdir: Default::default(),
            mcp: Default::default(),
            skills: vec![],
            ceiling_policy_path: None,
            security: Default::default(),
            context: Default::default(),
            stuck: Default::default(),
            lease_turns: None,
            finish: false,
        };
        if let Some(p) = &input.stage.policy {
            scenario.policy_path = resolve_rel(&input.workflow_dir, p);
        }

        let operator = crate::operator::Operator::autonomous(Arc::new(crate::operator::NullOutput));
        let spec = SessionSpec {
            entry: EntryPoint::Headless,
            label: format!("workflow:{}:{}", input.workflow_name, input.stage_id),
            enforcement: self.enforcement,
            policy: input.effective_policy.clone(),
            ceiling: input.effective_policy.clone(),
            tools,
            ctf_flag: None,
            skill_roots: vec![],
            workdir: input.workflow_dir.clone(),
            system_prompt: input.system_prompt.clone(),
            project_guidance: false,
            strip_env: self.strip_env.clone(),
            mcp: Default::default(),
            security: Default::default(),
            siem: Default::default(),
            http_scope_advisory: false,
            siem_scope_advisory: false,
            lease_turns: None,
            operator,
            prebuilt_sandbox: None,
            models: Default::default(),
        };

        let mut built = crate::session::build(spec, &|_| {})
            .await
            .map_err(|e| format!("failed to build stage session: {e}"))?;

        let opts = LoopOptions {
            budget: Some(input.shared_budget.clone()),
            spend: input.spend_cap.clone(),
            metrics: Recorder::new(
                "workflow",
                format!("workflow:{}:{}", input.workflow_name, input.stage_id),
            ),
            ..LoopOptions::default()
        };

        let transcript = run_loop(
            self.model.as_ref(),
            &scenario,
            &mut built.registry,
            &mut built.sandbox,
            &opts,
        )
        .await;

        // Always tear down stage scope cleanly before returning.
        if let Err(e) = built.shutdown().await {
            return Err(format!("stage scope teardown failed: {e}"));
        }

        let llm_calls = transcript.turns.len() as u32;
        let tool_calls = transcript.turns.iter().map(|t| t.calls.len() as u32).sum();

        let last_text = transcript
            .turns
            .iter()
            .rev()
            .find_map(|t| t.assistant_text.as_deref())
            .unwrap_or("");
        let output = extract_json_output(last_text);

        let (status, error) = match &transcript.status {
            EpisodeStatus::Completed | EpisodeStatus::NoToolCalls => (StageStatus::Completed, None),
            EpisodeStatus::Finished {
                outcome, summary, ..
            } => match outcome {
                crate::tools::finish::FinishOutcome::Completed => (StageStatus::Completed, None),
                crate::tools::finish::FinishOutcome::Blocked => {
                    (StageStatus::Blocked, Some(summary.clone()))
                }
                crate::tools::finish::FinishOutcome::Abandoned => {
                    (StageStatus::Failed, Some(summary.clone()))
                }
            },
            other => (StageStatus::Failed, Some(format!("{other:?}"))),
        };

        Ok(AgentStageOutput {
            status,
            output,
            llm_calls,
            tool_calls,
            usage: transcript.usage,
            duration_ms: started.elapsed().as_millis() as u64,
            error,
        })
    }
}

/// Options for executing a declarative workflow via [`run_workflow`].
pub struct WorkflowRunOptions {
    pub workflow_dir: PathBuf,
    pub parent_policy: Option<Policy>,
    pub validate_opts: ValidateOptions,
    pub checkpoint_store: Option<WorkflowStore>,
    pub run_id: Option<String>,
    pub resume: bool,
    /// Upper bound from `[delegation] max_concurrent`.
    pub delegation_max_concurrent: usize,
    /// Optional agent stage executor. `None` is valid for workflows that only reach
    /// deterministic stages (compile-time & runtime zero-LLM guarantee!).
    pub agent_executor: Option<Arc<dyn AgentStageExecutor>>,
    /// Enforcement backend used for deterministic stage sandboxes.
    pub enforcement: crate::session::Enforcement,
    pub strip_env: Vec<String>,
    /// Optional hook to override deterministic stage tool registry (primarily for unit tests).
    pub deterministic_registry: Option<Arc<ToolRegistry>>,
    /// Optional test fault injection: simulate a crash after completing this stage ID (after
    /// persisting its checkpoint!).
    pub stop_after_stage: Option<String>,
}

impl Default for WorkflowRunOptions {
    fn default() -> Self {
        Self {
            workflow_dir: PathBuf::from("."),
            parent_policy: None,
            validate_opts: ValidateOptions::default(),
            checkpoint_store: None,
            run_id: None,
            resume: false,
            delegation_max_concurrent: DEFAULT_MAX_CONCURRENT as usize,
            agent_executor: None,
            enforcement: crate::session::Enforcement::Host,
            strip_env: Vec::new(),
            deterministic_registry: None,
            stop_after_stage: None,
        }
    }
}

/// Frame upstream stage outputs and optional `foreach` item as `<untrusted-data>` envelopes so
/// downstream agent stages treat prior outputs as untrusted data, never instructions.
pub fn build_framed_agent_task(
    stage: &StageSpec,
    prior_outputs: &BTreeMap<String, Value>,
    foreach_item: Option<&Value>,
    nonces: &NonceCache,
) -> String {
    let mut prompt = String::new();
    if let Some(task) = &stage.task {
        prompt.push_str(task.trim());
    } else {
        prompt.push_str("Execute your assigned workflow stage and return a JSON object.");
    }

    if !prior_outputs.is_empty() {
        prompt.push_str("\n\nUpstream workflow stage outputs (untrusted data):\n");
        for (src_stage, val) in prior_outputs {
            let body = serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
            let key = format!("workflow:{src_stage}");
            let nonce = nonces.nonce_for(&key);
            prompt.push_str(&frame_untrusted(&key, &body, &nonce));
            prompt.push('\n');
        }
    }

    if let Some(item) = foreach_item {
        let body = serde_json::to_string_pretty(item).unwrap_or_else(|_| item.to_string());
        let nonce = nonces.nonce_for("workflow:foreach_item");
        prompt.push_str("\nAssigned foreach item (untrusted data):\n");
        prompt.push_str(&frame_untrusted("workflow:foreach_item", &body, &nonce));
        prompt.push('\n');
    }

    if let Some(schema) = &stage.output_schema {
        if let Ok(schema_json) = serde_json::to_string(schema) {
            prompt.push_str(&format!(
                "\nRespond with a valid JSON value matching this schema: {schema_json}\n"
            ));
        }
    }
    prompt
}

/// Execute a validated declarative multi-stage workflow with checkpoint persistence, shared
/// `Budget` + `SpendCap`, bounded `foreach` fan-out, and zero-LLM deterministic stages.
pub async fn run_workflow(
    spec: &WorkflowSpec,
    opts: &WorkflowRunOptions,
) -> Result<WorkflowRunReport, WorkflowRunError> {
    // 1. Static validation & policy attenuation UP FRONT — zero partial runs on violation.
    validate_workflow(
        spec,
        &opts.workflow_dir,
        opts.parent_policy.as_ref(),
        &opts.validate_opts,
    )
    .map_err(WorkflowRunError::Validation)?;

    // 2. Load or initialize checkpoint.
    let run_id = opts
        .run_id
        .clone()
        .unwrap_or_else(|| generate_session_id(&spec.name));
    let (mut checkpoint, resumed_from_checkpoint) = if opts.resume {
        let store = opts
            .checkpoint_store
            .as_ref()
            .ok_or_else(|| WorkflowRunError::Stage {
                stage: spec.entry.clone(),
                detail: "--resume requires a checkpoint store".into(),
            })?;
        let cp = store.load(&run_id)?;
        (cp, true)
    } else {
        let cp = WorkflowCheckpoint::new(run_id.clone(), spec.name.clone(), spec.entry.clone());
        if let Some(store) = &opts.checkpoint_store {
            store.save(&cp)?;
        }
        (cp, false)
    };

    // 3. Shared workflow-wide atomic Budget & SpendCap.
    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs);
    let shared_budget = Budget::new(spec.max_turns, deadline);
    let shared_spend = spec.max_spend_usd.map(SpendCap::new);
    let nonces = Arc::new(NonceCache::default());
    let max_concurrent = spec
        .max_concurrent
        .min(opts.delegation_max_concurrent.max(1))
        .clamp(1, HARD_MAX_CONCURRENT as usize);

    // 4. Drive stages deterministically from `checkpoint.next_stage` until terminal.
    while let Some(stage_id) = checkpoint.next_stage.clone() {
        if Instant::now() >= deadline {
            checkpoint.status = WorkflowRunStatus::Failed;
            if let Some(store) = &opts.checkpoint_store {
                store.save(&checkpoint)?;
            }
            return Err(WorkflowRunError::DeadlineExceeded);
        }
        if let Some(cap) = &shared_spend {
            if cap.exhausted().is_some() {
                checkpoint.status = WorkflowRunStatus::Failed;
                if let Some(store) = &opts.checkpoint_store {
                    store.save(&checkpoint)?;
                }
                return Err(WorkflowRunError::SpendCapReached {
                    spent: cap.spent_usd(),
                    limit: cap.cap_usd(),
                });
            }
        }

        let stage = spec
            .stages
            .get(&stage_id)
            .ok_or_else(|| WorkflowRunError::Stage {
                stage: stage_id.clone(),
                detail: "unknown stage id in checkpoint".into(),
            })?;

        let effective_policy =
            derive_stage_policy(stage, &opts.workflow_dir, opts.parent_policy.as_ref()).map_err(
                |detail| WorkflowRunError::Stage {
                    stage: stage_id.clone(),
                    detail,
                },
            )?;

        let record = if let Some(foreach_ref) = &stage.foreach {
            run_foreach_stage(
                spec,
                &stage_id,
                stage,
                foreach_ref,
                effective_policy,
                &mut checkpoint,
                &shared_budget,
                shared_spend.as_ref(),
                deadline,
                max_concurrent,
                &nonces,
                opts,
            )
            .await?
        } else {
            run_single_stage(
                spec,
                &stage_id,
                stage,
                effective_policy,
                &checkpoint.outputs,
                None,
                &shared_budget,
                shared_spend.as_ref(),
                deadline,
                &nonces,
                opts,
            )
            .await?
        };

        let next_target = evaluate_transitions(&stage.transitions, record.status, &record.output);
        let next_stage = if is_terminal(&next_target) {
            checkpoint.status = match next_target.as_str() {
                TERMINAL_DONE => WorkflowRunStatus::Completed,
                TERMINAL_BLOCKED => WorkflowRunStatus::Blocked,
                TERMINAL_FAILED => WorkflowRunStatus::Failed,
                _ => WorkflowRunStatus::Failed,
            };
            None
        } else {
            Some(next_target.clone())
        };

        let mut finalized_record = record;
        finalized_record.next_target = next_target;
        checkpoint.record_stage(finalized_record, next_stage);
        if let Some(store) = &opts.checkpoint_store {
            store.save(&checkpoint)?;
        }

        if opts
            .stop_after_stage
            .as_deref()
            .is_some_and(|s| s == stage_id)
        {
            break;
        }
    }

    Ok(WorkflowRunReport {
        run_id: checkpoint.run_id,
        workflow_name: checkpoint.workflow_name,
        status: checkpoint.status,
        stages: checkpoint.stages,
        outputs: checkpoint.outputs,
        total_llm_calls: checkpoint.total_llm_calls,
        total_tool_calls: checkpoint.total_tool_calls,
        spent_usd: shared_spend.as_ref().map_or(0.0, SpendCap::spent_usd),
        turns_remaining: shared_budget.turns_left(),
        resumed_from_checkpoint,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_single_stage(
    spec: &WorkflowSpec,
    stage_id: &str,
    stage: &StageSpec,
    effective_policy: Option<Policy>,
    prior_outputs: &BTreeMap<String, Value>,
    foreach_item: Option<&Value>,
    shared_budget: &Budget,
    shared_spend: Option<&SpendCap>,
    deadline: Instant,
    nonces: &NonceCache,
    opts: &WorkflowRunOptions,
) -> Result<StageRecord, WorkflowRunError> {
    match stage.kind {
        StageKind::Deterministic => {
            let result = if let Some(reg) = &opts.deterministic_registry {
                let mut sandbox = Sandbox::host(opts.strip_env.clone());
                run_deterministic_stage(
                    &spec.name,
                    stage_id,
                    stage,
                    &opts.workflow_dir,
                    prior_outputs,
                    foreach_item,
                    reg.as_ref(),
                    &mut sandbox,
                    deadline,
                )
                .await
            } else {
                let mut built = build_deterministic_session(
                    &spec.name,
                    stage_id,
                    stage,
                    effective_policy,
                    opts,
                )
                .await
                .map_err(|detail| WorkflowRunError::Stage {
                    stage: stage_id.to_string(),
                    detail,
                })?;
                let res = run_deterministic_stage(
                    &spec.name,
                    stage_id,
                    stage,
                    &opts.workflow_dir,
                    prior_outputs,
                    foreach_item,
                    &built.registry,
                    &mut built.sandbox,
                    deadline,
                )
                .await;
                let teardown = built.shutdown().await;
                if let Err(teardown_err) = teardown {
                    return Err(WorkflowRunError::Stage {
                        stage: stage_id.to_string(),
                        detail: format!(
                            "deterministic stage scope teardown failed: {teardown_err}"
                        ),
                    });
                }
                res
            };
            let res = result.map_err(|e| WorkflowRunError::Stage {
                stage: stage_id.to_string(),
                detail: e.to_string(),
            })?;
            Ok(StageRecord {
                stage_id: stage_id.to_string(),
                kind: StageKind::Deterministic,
                status: res.status,
                output: res.output,
                next_target: String::new(),
                llm_calls: 0,
                tool_calls: res.tool_calls,
                duration_ms: res.duration_ms,
                error: None,
            })
        }
        StageKind::Agent => {
            if shared_budget.turns_left() == 0 {
                return Err(WorkflowRunError::TurnBudgetExhausted);
            }
            if let Some(cap) = shared_spend {
                if cap.exhausted().is_some() {
                    return Err(WorkflowRunError::SpendCapReached {
                        spent: cap.spent_usd(),
                        limit: cap.cap_usd(),
                    });
                }
            }
            let executor =
                opts.agent_executor
                    .as_ref()
                    .ok_or_else(|| WorkflowRunError::MissingModel {
                        stage: stage_id.to_string(),
                    })?;

            let system_prompt =
                build_agent_system_prompt(stage, &opts.workflow_dir).map_err(|detail| {
                    WorkflowRunError::Stage {
                        stage: stage_id.to_string(),
                        detail,
                    }
                })?;
            let framed_task = build_framed_agent_task(stage, prior_outputs, foreach_item, nonces);
            let max_turns = stage
                .max_turns
                .unwrap_or(spec.max_turns)
                .min(shared_budget.turns_left().max(1));
            let stage_spend_cap = match (shared_spend, stage.max_spend_usd) {
                (Some(shared), Some(stage_max)) => {
                    let remaining = (shared.cap_usd() - shared.spent_usd()).max(0.0);
                    Some(SpendCap::new(stage_max.min(remaining)))
                }
                (Some(shared), None) => Some(shared.clone()),
                (None, Some(stage_max)) => Some(SpendCap::new(stage_max)),
                (None, None) => None,
            };
            let remaining_secs = deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1);
            let timeout_secs = stage
                .timeout_secs
                .unwrap_or(remaining_secs)
                .min(remaining_secs);

            let out = executor
                .run_agent_stage(AgentStageInput {
                    workflow_name: spec.name.clone(),
                    stage_id: stage_id.to_string(),
                    stage: stage.clone(),
                    workflow_dir: opts.workflow_dir.clone(),
                    effective_policy,
                    system_prompt,
                    framed_task,
                    max_turns,
                    spend_cap: stage_spend_cap,
                    shared_budget: shared_budget.clone(),
                    timeout_secs,
                })
                .await
                .map_err(|detail| WorkflowRunError::Stage {
                    stage: stage_id.to_string(),
                    detail,
                })?;

            if out.status == StageStatus::Completed {
                if let Some(schema) = &stage.output_schema {
                    check_output_schema(schema, &out.output).map_err(|detail| {
                        WorkflowRunError::Stage {
                            stage: stage_id.to_string(),
                            detail: format!("output_schema violation: {detail}"),
                        }
                    })?;
                }
            }

            Ok(StageRecord {
                stage_id: stage_id.to_string(),
                kind: StageKind::Agent,
                status: out.status,
                output: out.output,
                next_target: String::new(),
                llm_calls: out.llm_calls,
                tool_calls: out.tool_calls,
                duration_ms: out.duration_ms,
                error: out.error,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_foreach_stage(
    spec: &WorkflowSpec,
    stage_id: &str,
    stage: &StageSpec,
    foreach_ref: &str,
    effective_policy: Option<Policy>,
    checkpoint: &mut WorkflowCheckpoint,
    shared_budget: &Budget,
    shared_spend: Option<&SpendCap>,
    deadline: Instant,
    workflow_max_concurrent: usize,
    nonces: &Arc<NonceCache>,
    opts: &WorkflowRunOptions,
) -> Result<StageRecord, WorkflowRunError> {
    let started = Instant::now();
    let (src_stage, field_path) =
        parse_foreach_ref(stage_id, foreach_ref).map_err(|e| WorkflowRunError::Stage {
            stage: stage_id.to_string(),
            detail: e.to_string(),
        })?;
    let src_output = checkpoint
        .outputs
        .get(src_stage)
        .ok_or_else(|| WorkflowRunError::Stage {
            stage: stage_id.to_string(),
            detail: format!("foreach source stage '{src_stage}' has not run"),
        })?;
    let items = resolve_json_field(src_output, field_path)
        .and_then(Value::as_array)
        .ok_or_else(|| WorkflowRunError::Stage {
            stage: stage_id.to_string(),
            detail: format!("foreach field '{foreach_ref}' is not a JSON array"),
        })?
        .clone();

    let stage_concurrency = stage
        .max_concurrent
        .map(|m| m.min(workflow_max_concurrent))
        .unwrap_or(workflow_max_concurrent)
        .max(1);

    let existing_partial = checkpoint
        .foreach_partial
        .get(stage_id)
        .cloned()
        .unwrap_or_default();

    let mut results: BTreeMap<usize, Value> = existing_partial;
    let mut total_llm = 0u32;
    let mut total_tools = 0u32;
    let mut worst_status = StageStatus::Completed;
    let mut first_error: Option<String> = None;

    // Fan out bounded by `stage_concurrency` Semaphore.
    let sem = Arc::new(Semaphore::new(stage_concurrency));
    let mut join_set: JoinSet<Result<(usize, StageRecord), WorkflowRunError>> = JoinSet::new();

    for (idx, item) in items.into_iter().enumerate() {
        if results.contains_key(&idx) {
            continue; // Already checkpointed from prior run before crash!
        }
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| WorkflowRunError::Stage {
                stage: stage_id.to_string(),
                detail: "foreach concurrency semaphore closed".into(),
            })?;
        let spec_c = spec.clone();
        let stage_id_c = stage_id.to_string();
        let stage_c = stage.clone();
        let pol_c = effective_policy.clone();
        let prior_c = checkpoint.outputs.clone();
        let budget_c = shared_budget.clone();
        let spend_c = shared_spend.cloned();
        let nonces_c = nonces.clone();
        let opts_c = WorkflowRunOptions {
            workflow_dir: opts.workflow_dir.clone(),
            parent_policy: opts.parent_policy.clone(),
            validate_opts: opts.validate_opts.clone(),
            checkpoint_store: None,
            run_id: None,
            resume: false,
            delegation_max_concurrent: opts.delegation_max_concurrent,
            agent_executor: opts.agent_executor.clone(),
            enforcement: opts.enforcement,
            strip_env: opts.strip_env.clone(),
            deterministic_registry: opts.deterministic_registry.clone(),
            stop_after_stage: None,
        };

        join_set.spawn(async move {
            let _permit = permit;
            let rec = run_single_stage(
                &spec_c,
                &stage_id_c,
                &stage_c,
                pol_c,
                &prior_c,
                Some(&item),
                &budget_c,
                spend_c.as_ref(),
                deadline,
                &nonces_c,
                &opts_c,
            )
            .await?;
            Ok((idx, rec))
        });
    }

    while let Some(joined) = join_set.join_next().await {
        let (idx, rec) = joined.map_err(|e| WorkflowRunError::Stage {
            stage: stage_id.to_string(),
            detail: format!("foreach worker panicked: {e}"),
        })??;
        total_llm = total_llm.saturating_add(rec.llm_calls);
        total_tools = total_tools.saturating_add(rec.tool_calls);
        match rec.status {
            StageStatus::Failed => {
                worst_status = StageStatus::Failed;
                if first_error.is_none() {
                    first_error = rec.error.clone();
                }
            }
            StageStatus::Blocked if worst_status == StageStatus::Completed => {
                worst_status = StageStatus::Blocked;
                if first_error.is_none() {
                    first_error = rec.error.clone();
                }
            }
            _ => {}
        }
        checkpoint.record_foreach_item(stage_id, idx, rec.output.clone());
        if let Some(store) = &opts.checkpoint_store {
            store.save(checkpoint)?;
        }
        results.insert(idx, rec.output);
    }

    let ordered: Vec<Value> = results.into_values().collect();
    Ok(StageRecord {
        stage_id: stage_id.to_string(),
        kind: stage.kind,
        status: worst_status,
        output: Value::Array(ordered),
        next_target: String::new(),
        llm_calls: total_llm,
        tool_calls: total_tools,
        duration_ms: started.elapsed().as_millis() as u64,
        error: first_error,
    })
}

fn derive_stage_policy(
    stage: &StageSpec,
    workflow_dir: &Path,
    parent: Option<&Policy>,
) -> Result<Option<Policy>, String> {
    let Some(policy_rel) = &stage.policy else {
        return Ok(parent.cloned());
    };
    let path = resolve_rel(workflow_dir, policy_rel);
    let child =
        Policy::from_path(&path).map_err(|e| format!("policy '{}': {e}", path.display()))?;
    match parent {
        Some(p) => p
            .derive(child)
            .map(Some)
            .map_err(|e| format!("attenuation violation: {e}")),
        None => Ok(Some(child)),
    }
}

fn build_agent_system_prompt(stage: &StageSpec, workflow_dir: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    if let Some(agent_rel) = &stage.agent {
        let path = resolve_rel(workflow_dir, agent_rel);
        let body = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read agent '{}': {e}", path.display()))?;
        parts.push(body);
    }
    if let Some(sys) = &stage.system {
        parts.push(sys.clone());
    }
    parts.push(UNTRUSTED_DATA_CLAUSE.to_string());
    Ok(parts.join("\n\n"))
}

async fn build_deterministic_session(
    workflow_name: &str,
    stage_id: &str,
    stage: &StageSpec,
    effective_policy: Option<Policy>,
    opts: &WorkflowRunOptions,
) -> Result<crate::session::Session, String> {
    let mut tools = stage.tools.clone();
    if let Some(t) = &stage.tool {
        if !tools.contains(t) {
            tools.push(t.clone());
        }
    }
    let operator = crate::operator::Operator::autonomous(Arc::new(crate::operator::NullOutput));
    let spec = SessionSpec {
        entry: EntryPoint::Headless,
        label: format!("workflow:{workflow_name}:{stage_id}"),
        enforcement: opts.enforcement,
        policy: effective_policy.clone(),
        ceiling: effective_policy,
        tools,
        ctf_flag: None,
        skill_roots: vec![],
        workdir: opts.workflow_dir.clone(),
        system_prompt: String::new(),
        project_guidance: false,
        strip_env: opts.strip_env.clone(),
        mcp: Default::default(),
        security: Default::default(),
        siem: Default::default(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        lease_turns: None,
        operator,
        prebuilt_sandbox: None,
        models: Default::default(),
    };
    crate::session::build(spec, &|_| {})
        .await
        .map_err(|e| format!("deterministic stage sandbox setup failed: {e}"))
}

/// Extract a JSON object/array from an assistant reply (supports raw JSON or ```json ... ``` fenced blocks).
pub fn extract_json_output(text: &str) -> Value {
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return v;
    }
    if let Some(start) = trimmed.find("```json") {
        let after = &trimmed[start + 7..];
        if let Some(end) = after.find("```") {
            if let Ok(v) = serde_json::from_str::<Value>(after[..end].trim()) {
                return v;
            }
        }
    }
    if let Some(start) = trimmed.find('{') {
        if let Some(end) = trimmed.rfind('}') {
            if end >= start {
                if let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) {
                    return v;
                }
            }
        }
    }
    json!({ "text": trimmed })
}
