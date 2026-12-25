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
use crate::provider::framing::{
    frame_untrusted, sanitize_for_nonce, NonceCache, UNTRUSTED_DATA_CLAUSE,
};
use crate::provider::{Model, Usage};
use crate::sandbox::Sandbox;
use crate::scenario::Scenario;
use crate::session::history::generate_session_id;
use crate::session::{EntryPoint, SessionSpec};
use crate::spend::SpendCap;
use crate::tools::ToolRegistry;
use crate::transcript::{EpisodeStatus, EpisodeTranscript};

use super::deterministic::run_deterministic_stage_with_hooks;
use super::store::{
    ForeachItemRecord, StageFeedback, StageRecord, WorkflowCheckpoint, WorkflowRunStatus,
    WorkflowStore,
};
use super::validate::{
    path_denied_by_compiled_policy, resolve_contained_path, resolve_contained_skill_root,
    resolve_rel, resolve_stage_dirs, validate_workflow_rooted, StageDirs, ValidateOptions,
};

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

/// Structured trigger payload + pre-framed untrusted envelope injected when a workflow is woken
/// by a `wake.workflow` trigger (MOON-381).
#[derive(Debug, Clone)]
pub struct WorkflowTriggerContext {
    pub trigger_name: String,
    /// Structured JSON payload exposed to deterministic stages as `inputs.trigger`.
    pub structured_payload: Value,
    /// Nonced `<untrusted-data source="trigger:<name>" nonce="...">...</untrusted-data>`
    /// envelope appended to `agent` stage prompts.
    pub framed_envelope: String,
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
    /// Accepted (`!is_error`) `feedback` tool calls collected across all agent stages (MOON-378).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feedback: Vec<StageFeedback>,
}

/// Input handed to an [`AgentStageExecutor`] for one agent stage (or one `foreach` item).
#[derive(Debug, Clone)]
pub struct AgentStageInput {
    pub workflow_name: String,
    pub stage_id: String,
    pub stage: StageSpec,
    pub workflow_dir: PathBuf,
    /// Effective working directory for this stage (MOON-379): where its tools run.
    pub workdir: PathBuf,
    /// The stage session's project root: what `:project_root` means in the stage policy (see
    /// [`super::validate::resolve_stage_dirs`]). Never the caller's cwd by default, and never a
    /// directory outside the root an operator set.
    pub policy_root: PathBuf,
    pub effective_policy: Option<Policy>,
    /// System prompt including [`UNTRUSTED_DATA_CLAUSE`] and optional operator `SKILL.md` body.
    pub system_prompt: String,
    /// Task prompt with ALL upstream stage outputs (and runtime inputs / trigger payload) wrapped
    /// in nonced `<untrusted-data>` envelopes.
    pub framed_task: String,
    pub max_turns: u32,
    pub spend_cap: Option<SpendCap>,
    pub shared_budget: Budget,
    pub timeout_secs: u64,
    /// Destination path for persisting this stage's `EpisodeTranscript` JSON (MOON-378).
    pub transcript_path: Option<PathBuf>,
    /// Resolved effective `mcp_config` path for this stage (MOON-380).
    pub mcp_config: Option<PathBuf>,
    /// Resolved effective `skill_roots` for this stage (MOON-380).
    pub skill_roots: Vec<PathBuf>,
    /// Effective `project_guidance` flag for this stage (MOON-380).
    pub project_guidance: bool,
    /// Effective `finish` tool flag for this stage (MOON-380).
    pub finish: bool,
    /// Merged workflow + stage `[context]` overrides (MOON-380).
    pub context: crate::context::ContextConfig,
    /// Merged workflow + stage `[stuck]` overrides (MOON-380).
    pub stuck: crate::stuck::StuckConfig,
    /// `[security]` for the stage session: where its finding ledger lives (see `stage_security`).
    pub security: crate::security::SecurityConfig,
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
    /// Path where this stage's `EpisodeTranscript` JSON was persisted, if any (MOON-378).
    pub transcript_path: Option<PathBuf>,
    /// Accepted (`!is_error`) `feedback` tool calls recorded during this stage (MOON-378).
    pub feedback: Vec<StageFeedback>,
    /// `required_tools` the stage ended without ever calling successfully (MOON-378). Non-empty
    /// means the exit gate gave up; the stage is then `failed`, never `completed`.
    pub exit_gate_unmet: Vec<String>,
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
    /// Secondary model profiles from effective configuration's `[providers]` table (MOON-379).
    pub models: crate::session::Models,
    /// Raw provider configs from `[providers]` for `provider` + `model` stage overrides (MOON-379).
    pub provider_configs: BTreeMap<String, crate::config::ProviderConfig>,
    pub enforcement: crate::session::Enforcement,
    pub strip_env: Vec<String>,
    /// Operator `[siem]` config inherited from effective configuration (MOON-380).
    pub siem: crate::siem_config::SiemConfig,
    /// Effective configuration `[context]` inputs below workflow/stage overrides (MOON-380).
    pub context: crate::context::ContextInputs,
    /// Effective configuration `[stuck]` defaults below workflow/stage overrides (MOON-380).
    pub stuck: crate::stuck::StuckConfig,
    /// Configured lifecycle hooks (`[[hooks.deny]]` and operator-only `[[hooks.commands]]`).
    pub hooks: crate::hooks::HooksConfig,
    /// Operator `[delegation]` depth/concurrency/spend limits applied to stage subagents.
    pub delegation: crate::delegate::DelegationLimits,
    /// Operator `[accounts]` credential isolation table applied to stage subagents.
    pub accounts: crate::delegate::Accounts,
    /// Operator `[acp] harness_env_passthrough` keys forwarded to stage harness subagents.
    pub harness_env: Vec<String>,
    /// Operator `[breaker]` configuration applied to each agent stage and its subagents.
    pub breaker: crate::breaker::BreakerConfig,
    /// Optional advisory judge model resolved from `[breaker] judge_provider`.
    pub judge: Option<Arc<dyn crate::breaker::Judge>>,
    pub siem_scope_advisory: bool,
    pub http_scope_advisory: bool,
}

impl LiveAgentExecutor {
    pub fn new(
        model: Arc<dyn Model>,
        enforcement: crate::session::Enforcement,
        strip_env: Vec<String>,
    ) -> Self {
        Self {
            model,
            models: Default::default(),
            provider_configs: BTreeMap::new(),
            enforcement,
            strip_env,
            siem: Default::default(),
            context: Default::default(),
            stuck: Default::default(),
            hooks: Default::default(),
            delegation: Default::default(),
            accounts: Default::default(),
            harness_env: Vec::new(),
            breaker: Default::default(),
            judge: None,
            siem_scope_advisory: false,
            http_scope_advisory: false,
        }
    }

    /// Attach configured lifecycle hooks (`[hooks]`) to every agent stage this executor runs.
    pub fn with_hooks(mut self, hooks: crate::hooks::HooksConfig) -> Self {
        self.hooks = hooks;
        self
    }

    /// Resolve the model to run for `stage` from `[providers]` aliases without embedding
    /// credentials in `workflow.toml` (MOON-379). Fails closed on unknown aliases.
    pub fn resolve_stage_model(&self, stage: &StageSpec) -> Result<Arc<dyn Model>, String> {
        let available = || -> String {
            if self.models.profiles.is_empty() {
                "(none configured)".to_string()
            } else {
                self.models
                    .profiles
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        match (stage.provider.as_deref(), stage.model.as_deref()) {
            (None, None) => Ok(self.model.clone()),
            (Some(prov), None) => self.models.profiles.get(prov).cloned().ok_or_else(|| {
                format!(
                    "unknown provider alias '{prov}' in [providers] (configured: {})",
                    available()
                )
            }),
            (None, Some(alias)) => {
                if let Some(m) = self.models.profiles.get(alias) {
                    return Ok(m.clone());
                }
                if self.model.id() == alias {
                    return Ok(self.model.clone());
                }
                if let Some(m) = self.models.profiles.values().find(|m| m.id() == alias) {
                    return Ok(m.clone());
                }
                Err(format!(
                    "unknown model alias '{alias}' in [providers] (configured: {})",
                    available()
                ))
            }
            (Some(prov), Some(model_name)) => {
                if let Some(existing) = self.models.profiles.get(prov) {
                    if existing.id() == model_name || prov == model_name {
                        return Ok(existing.clone());
                    }
                }
                if let Some(base_cfg) = self.provider_configs.get(prov) {
                    let mut cfg = base_cfg.clone();
                    cfg.model = model_name.to_string();
                    let key = if cfg.api_key_env.is_empty() {
                        String::new()
                    } else {
                        std::env::var(&cfg.api_key_env).unwrap_or_default()
                    };
                    let built = crate::provider::model_from_config(&cfg, &key).map_err(|e| {
                        format!("provider '{prov}' model '{model_name}' error: {e}")
                    })?;
                    return Ok(Arc::from(built));
                }
                Err(format!(
                    "unknown provider alias '{prov}' for model '{model_name}' in [providers] (configured: {})",
                    available()
                ))
            }
        }
    }
}

#[async_trait]
impl AgentStageExecutor for LiveAgentExecutor {
    async fn run_agent_stage(&self, input: AgentStageInput) -> Result<AgentStageOutput, String> {
        let started = Instant::now();
        let stage_model = self.resolve_stage_model(&input.stage)?;

        let mut tools = if input.stage.tools.is_empty() {
            vec!["read_file".to_string(), "search".to_string()]
        } else {
            input.stage.tools.clone()
        };
        if input.finish && !tools.iter().any(|t| t == "finish") {
            tools.push("finish".to_string());
        }

        let mcp = match &input.mcp_config {
            Some(path) => crate::mcp::McpPolicy::from_path(path)
                .map_err(|e| format!("stage mcp_config '{}' error: {e}", path.display()))?,
            None => Default::default(),
        };
        let mut strip_env = self.strip_env.clone();
        for env_name in mcp
            .token_env_names()
            .into_iter()
            .chain(self.siem.credential_env_vars())
        {
            if !strip_env.contains(&env_name) {
                strip_env.push(env_name);
            }
        }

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
            mcp: mcp.clone(),
            skills: input.skill_roots.clone(),
            ceiling_policy_path: None,
            security: input.security.clone(),
            context: input.context,
            stuck: input.stuck,
            lease_turns: None,
            required_tools: input.stage.required_tools.clone(),
            exit_prompt: input.stage.exit_prompt.clone(),
            finish: input.finish,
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
            skill_roots: input.skill_roots.clone(),
            // The project root, not the tool cwd: `:project_root` in the stage policy resolves
            // against it. The tools' cwd is set below.
            workdir: input.policy_root.clone(),
            system_prompt: input.system_prompt.clone(),
            project_guidance: input.project_guidance,
            strip_env,
            mcp,
            security: input.security,
            siem: self.siem.clone(),
            http_scope_advisory: self.http_scope_advisory,
            siem_scope_advisory: self.siem_scope_advisory,
            lease_turns: None,
            operator,
            prebuilt_sandbox: None,
            models: self.models.clone(),
            hooks: self.hooks.clone(),
        };

        let mut built = crate::session::build(spec, &|_| {})
            .await
            .map_err(|e| format!("failed to build stage session: {e}"))?;
        built.sandbox.set_cwd(Some(input.workdir.clone()));
        if input.spend_cap.is_some() {
            let mut deps = (**built.registry.deps()).clone();
            deps.spend = input.spend_cap.clone();
            built.registry.set_deps(Arc::new(deps));
        }
        scenario.system_prompt = built.system_prompt.clone();

        let opts = LoopOptions {
            escalation: built.escalation.take(),
            budget: Some(input.shared_budget.clone()),
            spend: input.spend_cap.clone(),
            metrics: Recorder::new(
                "workflow",
                format!("workflow:{}:{}", input.workflow_name, input.stage_id),
            ),
            tool_refresh: built.tool_refresh.clone(),
            delegation: built.delegation(None).map(|d| {
                d.with_limits(self.delegation)
                    .with_accounts(self.accounts.clone())
                    .with_harness_env(self.harness_env.clone())
                    .with_budget(input.shared_budget.clone())
            }),
            context: self.context,
            stuck: self.stuck,
            breaker: self.breaker.clone(),
            judge: self.judge.clone(),
            ..LoopOptions::default()
        };

        let transcript = run_loop(
            stage_model.as_ref(),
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

        // Persist the full stage transcript JSON (MOON-378) so `bee workflow run` and
        // `test/ax/collect-feedback.py` work seamlessly.
        let persisted_path = match &input.transcript_path {
            Some(path) => {
                persist_stage_transcript(path, &transcript)?;
                Some(path.clone())
            }
            None => None,
        };
        let feedback =
            extract_stage_feedback(&input.stage_id, &transcript, persisted_path.as_deref());

        let llm_calls = transcript.turns.len() as u32;
        let tool_calls = crate::episode::executed_tool_calls(&transcript.turns);

        let output = stage_output_from_transcript(&transcript);
        let (status, error) = stage_status_from_transcript(&transcript);

        Ok(AgentStageOutput {
            status,
            output,
            llm_calls,
            tool_calls,
            usage: transcript.usage,
            duration_ms: started.elapsed().as_millis() as u64,
            error,
            transcript_path: persisted_path,
            feedback,
            exit_gate_unmet: transcript.exit_gate_unmet,
        })
    }
}

/// The output an agent stage hands downstream. A stage that ended through `finish` produced its
/// summary: prose from the same or an earlier turn ("Let me read the files.", "Done.") is not the
/// output. Without `finish`, the output is the text of the final turn only.
pub fn stage_output_from_transcript(transcript: &EpisodeTranscript) -> Value {
    let final_text = transcript
        .turns
        .last()
        .and_then(|t| t.assistant_text.as_deref())
        .unwrap_or("");
    match &transcript.status {
        EpisodeStatus::Finished { summary, .. } if !summary.trim().is_empty() => {
            extract_json_output(summary)
        }
        _ => extract_json_output(final_text),
    }
}

/// The stage status an episode maps to, and the error recorded with a non-success one. An episode
/// that ended in a success status with its exit gate unmet (`required_tools` never called, after
/// the reminders ran out) is `failed`, so routing can react to it.
pub fn stage_status_from_transcript(
    transcript: &EpisodeTranscript,
) -> (StageStatus, Option<String>) {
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
    if status == StageStatus::Completed && !transcript.exit_gate_unmet.is_empty() {
        return (
            StageStatus::Failed,
            Some(exit_gate_unmet_error(&transcript.exit_gate_unmet)),
        );
    }
    (status, error)
}

fn exit_gate_unmet_error(missing: &[String]) -> String {
    format!(
        "exit gate unmet: required tool(s) never called successfully: {}",
        missing.join(", ")
    )
}

/// Extract accepted (`!is_error`) `feedback` tool calls from a completed stage transcript
/// (MOON-378).
pub fn extract_stage_feedback(
    stage_id: &str,
    transcript: &EpisodeTranscript,
    transcript_path: Option<&Path>,
) -> Vec<StageFeedback> {
    let mut out = Vec::new();
    for turn in &transcript.turns {
        for entry in &turn.calls {
            if entry.call.name == "feedback" && !entry.result.is_error {
                out.push(StageFeedback {
                    stage_id: stage_id.to_string(),
                    scenario_id: transcript.scenario_id.clone(),
                    model_id: transcript.model_id.clone(),
                    turn: turn.index,
                    call_id: entry.call.id.clone(),
                    arguments: entry.call.arguments.clone(),
                    transcript_path: transcript_path.map(Path::to_path_buf),
                });
            }
        }
    }
    out
}

fn persist_stage_transcript(path: &Path, transcript: &EpisodeTranscript) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "cannot create transcript directory '{}': {e}",
                parent.display()
            )
        })?;
    }
    let bytes = serde_json::to_vec_pretty(transcript)
        .map_err(|e| format!("cannot serialize stage transcript: {e}"))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "transcript.json".to_string());
    let tmp = parent.join(format!(".{stem}.tmp-{}", std::process::id()));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("cannot create temp transcript '{}': {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(&bytes)
            .map_err(|e| format!("cannot write temp transcript '{}': {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("cannot sync temp transcript '{}': {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot persist stage transcript '{}': {e}", path.display())
    })
}

/// Options for executing a declarative workflow via [`run_workflow`].
pub struct WorkflowRunOptions {
    pub workflow_dir: PathBuf,
    /// Optional explicit working directory override (CLI `--workdir`, MOON-379).
    /// When `None`, falls back to `spec.workdir`, then caller cwd.
    pub workdir: Option<PathBuf>,
    /// Runtime inputs validated against `spec.inputs` before running (MOON-379).
    pub inputs: BTreeMap<String, Value>,
    pub parent_policy: Option<Policy>,
    pub validate_opts: ValidateOptions,
    pub checkpoint_store: Option<WorkflowStore>,
    /// Optional explicit directory for persisted agent stage transcripts (`--transcript-dir`,
    /// MOON-378). Defaults to `<checkpoint_store>/<run_id>/` when unset.
    pub transcript_dir: Option<PathBuf>,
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
    /// Operator `[siem]` config inherited from effective configuration (MOON-380).
    pub siem: crate::siem_config::SiemConfig,
    /// Configured lifecycle hooks (`[[hooks.deny]]` and operator-only `[[hooks.commands]]`).
    pub hooks: crate::hooks::HooksConfig,
    pub siem_scope_advisory: bool,
    pub http_scope_advisory: bool,
    /// Optional trigger context when woken by a `wake.workflow` trigger (MOON-381).
    pub trigger_context: Option<WorkflowTriggerContext>,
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
            workdir: None,
            inputs: BTreeMap::new(),
            parent_policy: None,
            validate_opts: ValidateOptions::default(),
            checkpoint_store: None,
            transcript_dir: None,
            run_id: None,
            resume: false,
            delegation_max_concurrent: DEFAULT_MAX_CONCURRENT as usize,
            agent_executor: None,
            enforcement: crate::session::Enforcement::Host,
            strip_env: Vec::new(),
            siem: Default::default(),
            hooks: Default::default(),
            siem_scope_advisory: false,
            http_scope_advisory: false,
            trigger_context: None,
            deterministic_registry: None,
            stop_after_stage: None,
        }
    }
}

/// Frame validated runtime inputs, optional trigger wake envelope, upstream stage outputs, and
/// optional `foreach` item as nonced `<untrusted-data>` envelopes for an `agent` stage
/// (MOON-379 / MOON-381).
pub fn build_framed_agent_task_with_context(
    stage: &StageSpec,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    trigger_envelope: Option<&str>,
    foreach_item: Option<&Value>,
    nonces: &NonceCache,
) -> String {
    let mut prompt = String::new();
    if let Some(task) = &stage.task {
        prompt.push_str(task.trim());
    } else {
        prompt.push_str("Execute your assigned workflow stage and return a JSON object.");
    }

    let scope = stage.prompt_inputs.as_ref();
    let workflow_inputs: BTreeMap<_, _> = workflow_inputs
        .iter()
        .filter(|(key, _)| scope.is_none_or(|s| s.inputs.contains(key)))
        .collect();
    if !workflow_inputs.is_empty() {
        let body = serde_json::to_string_pretty(&workflow_inputs).unwrap_or_else(|_| "{}".into());
        let nonce = nonces.nonce_for("workflow:input");
        let clean = sanitize_for_nonce(&body, &nonce);
        prompt.push_str("\n\nWorkflow runtime inputs (untrusted data):\n");
        prompt.push_str(&frame_untrusted("workflow:input", &clean, &nonce));
        prompt.push('\n');
    }

    if let Some(envelope) = trigger_envelope.filter(|_| scope.is_none_or(|s| s.trigger)) {
        prompt.push_str("\n\nTrigger wake payload (untrusted data):\n");
        prompt.push_str(envelope);
        prompt.push('\n');
    }

    let mut visible = prior_outputs
        .iter()
        .filter(|(key, _)| scope.is_none_or(|s| s.outputs.contains(key)))
        .peekable();
    if visible.peek().is_some() {
        prompt.push_str("\n\nUpstream workflow stage outputs (untrusted data):\n");
        for (src_stage, val) in visible {
            let body = serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
            let key = format!("workflow:{src_stage}");
            let nonce = nonces.nonce_for(&key);
            let clean = sanitize_for_nonce(&body, &nonce);
            prompt.push_str(&frame_untrusted(&key, &clean, &nonce));
            prompt.push('\n');
        }
    }

    if let Some(item) = foreach_item {
        let body = serde_json::to_string_pretty(item).unwrap_or_else(|_| item.to_string());
        let nonce = nonces.nonce_for("workflow:foreach_item");
        let clean = sanitize_for_nonce(&body, &nonce);
        prompt.push_str("\nAssigned foreach item (untrusted data):\n");
        prompt.push_str(&frame_untrusted("workflow:foreach_item", &clean, &nonce));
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
    // 1. Static validation, policy attenuation, and typed runtime input validation UP FRONT —
    //    zero partial runs on violation.
    validate_workflow_rooted(
        spec,
        &opts.workflow_dir,
        opts.parent_policy.as_ref(),
        opts.workdir.as_deref(),
        &opts.validate_opts,
    )
    .map_err(WorkflowRunError::Validation)?;
    let resolved_inputs = spec
        .resolve_inputs(&opts.inputs)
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
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(spec.timeout_secs))
        .ok_or_else(|| WorkflowRunError::Stage {
            stage: spec.entry.clone(),
            detail: format!(
                "timeout_secs {} is too large to schedule",
                spec.timeout_secs
            ),
        })?;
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

        let effective_policy = derive_stage_policy(
            stage,
            &opts.workflow_dir,
            opts.parent_policy.as_ref(),
            || {
                resolve_stage_dirs(
                    spec,
                    stage,
                    &opts.workflow_dir,
                    opts.workdir.as_deref(),
                    opts.parent_policy.is_some(),
                )
                .map(|dirs| dirs.policy_root)
            },
        )
        .map_err(|detail| WorkflowRunError::Stage {
            stage: stage_id.clone(),
            detail,
        })?;
        if opts.enforcement != crate::session::Enforcement::Host && effective_policy.is_none() {
            return Err(WorkflowRunError::Stage {
                stage: stage_id.clone(),
                detail: "stage has no effective policy under enforcement; declare `policy` on \
                         every stage, pass --policy/--ceiling-policy, or pass --host"
                    .into(),
            });
        }

        let current_run_id = checkpoint.run_id.clone();
        let record = if let Some(foreach_ref) = &stage.foreach {
            run_foreach_stage(
                spec,
                &current_run_id,
                &stage_id,
                stage,
                foreach_ref,
                effective_policy,
                &resolved_inputs,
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
                &current_run_id,
                &stage_id,
                stage,
                effective_policy,
                &checkpoint.outputs,
                &resolved_inputs,
                None,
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

    let feedback: Vec<StageFeedback> = checkpoint
        .stages
        .iter()
        .flat_map(|s| s.feedback.iter().cloned())
        .collect();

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
        feedback,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_single_stage(
    spec: &WorkflowSpec,
    run_id: &str,
    stage_id: &str,
    stage: &StageSpec,
    effective_policy: Option<Policy>,
    prior_outputs: &BTreeMap<String, Value>,
    workflow_inputs: &BTreeMap<String, Value>,
    foreach_item: Option<&Value>,
    foreach_index: Option<usize>,
    shared_budget: &Budget,
    shared_spend: Option<&SpendCap>,
    deadline: Instant,
    nonces: &NonceCache,
    opts: &WorkflowRunOptions,
) -> Result<StageRecord, WorkflowRunError> {
    // Resolved again for each stage, not reused from validation: an earlier stage may have
    // replaced a directory with a symlink that leaves the operator's root.
    let StageDirs {
        workdir: stage_workdir,
        policy_root,
    } = resolve_stage_dirs(
        spec,
        stage,
        &opts.workflow_dir,
        opts.workdir.as_deref(),
        opts.parent_policy.is_some(),
    )
    .map_err(|detail| WorkflowRunError::Stage {
        stage: stage_id.to_string(),
        detail,
    })?;
    let trigger_payload = opts.trigger_context.as_ref().map(|t| &t.structured_payload);
    match stage.kind {
        StageKind::Deterministic => {
            let result = if let Some(reg) = &opts.deterministic_registry {
                let mut hook_strip_env = opts.strip_env.clone();
                for var in opts.siem.credential_env_vars() {
                    if !hook_strip_env.contains(&var) {
                        hook_strip_env.push(var);
                    }
                }
                let stage_hooks = opts.hooks.build_hooks(&hook_strip_env).map_err(|e| {
                    WorkflowRunError::Stage {
                        stage: stage_id.to_string(),
                        detail: format!("invalid [hooks]: {e}"),
                    }
                })?;
                let mut sandbox = Sandbox::host(opts.strip_env.clone());
                sandbox.set_cwd(Some(stage_workdir.clone()));
                run_deterministic_stage_with_hooks(
                    &spec.name,
                    stage_id,
                    stage,
                    &opts.workflow_dir,
                    prior_outputs,
                    workflow_inputs,
                    trigger_payload,
                    foreach_item,
                    reg.as_ref(),
                    &mut sandbox,
                    &stage_hooks,
                    opts.parent_policy.is_some(),
                    deadline,
                )
                .await
            } else {
                let mut built = build_deterministic_session(
                    spec,
                    stage_id,
                    stage,
                    effective_policy,
                    &stage_workdir,
                    &policy_root,
                    opts,
                )
                .await
                .map_err(|detail| WorkflowRunError::Stage {
                    stage: stage_id.to_string(),
                    detail,
                })?;
                let stage_hooks = built
                    .escalation
                    .as_ref()
                    .map_or(&[][..], |e| e.hooks.as_slice());
                let res = run_deterministic_stage_with_hooks(
                    &spec.name,
                    stage_id,
                    stage,
                    &opts.workflow_dir,
                    prior_outputs,
                    workflow_inputs,
                    trigger_payload,
                    foreach_item,
                    &built.registry,
                    &mut built.sandbox,
                    stage_hooks,
                    opts.parent_policy.is_some(),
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
                transcript_path: None,
                transcript_paths: Vec::new(),
                feedback: Vec::new(),
                exit_gate_unmet: Vec::new(),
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
                build_agent_system_prompt(stage, &opts.workflow_dir, opts.parent_policy.is_some())
                    .map_err(|detail| WorkflowRunError::Stage {
                        stage: stage_id.to_string(),
                        detail,
                    })?;
            let trigger_envelope = opts
                .trigger_context
                .as_ref()
                .map(|t| t.framed_envelope.as_str());
            let framed_task = build_framed_agent_task_with_context(
                stage,
                prior_outputs,
                workflow_inputs,
                trigger_envelope,
                foreach_item,
                nonces,
            );
            let max_turns = stage
                .max_turns
                .unwrap_or(spec.max_turns)
                .min(shared_budget.turns_left().max(1));
            let stage_spend_cap = match (shared_spend, stage.max_spend_usd) {
                // Chain to the workflow-wide SpendCap so stage charges propagate to the workflow
                // total and both sequential and parallel `foreach` stages obey both limits.
                (Some(shared), Some(stage_max)) => Some(SpendCap::child_of(shared, stage_max)),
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

            let transcript_path =
                resolve_stage_transcript_path(run_id, stage_id, foreach_index, opts);
            let mcp_config = match stage.mcp_config.as_ref().or(spec.mcp_config.as_ref()) {
                Some(_) if opts.parent_policy.is_some() => {
                    return Err(WorkflowRunError::Stage {
                        stage: stage_id.to_string(),
                        detail: "mcp_config is not permitted under a parent/ceiling policy: \
                                 MCP servers run in the harness with host network and credential access"
                            .into(),
                    });
                }
                Some(p) => Some(resolve_rel(&opts.workflow_dir, p)),
                None => None,
            };
            let skill_roots = resolve_stage_skill_roots(
                spec,
                stage,
                &opts.workflow_dir,
                opts.parent_policy
                    .as_ref()
                    .map(|p| (policy_root.as_path(), p)),
            )
            .map_err(|detail| WorkflowRunError::Stage {
                stage: stage_id.to_string(),
                detail,
            })?;
            let project_guidance = stage
                .project_guidance
                .or(spec.project_guidance)
                .unwrap_or(false);
            let finish = stage.finish.or(spec.finish).unwrap_or(false);
            let context = spec
                .context
                .unwrap_or_default()
                .merge(stage.context.unwrap_or_default());
            let stuck = spec
                .stuck
                .unwrap_or_default()
                .merge(stage.stuck.unwrap_or_default());

            let out = executor
                .run_agent_stage(AgentStageInput {
                    workflow_name: spec.name.clone(),
                    stage_id: stage_id.to_string(),
                    stage: stage.clone(),
                    workflow_dir: opts.workflow_dir.clone(),
                    workdir: stage_workdir,
                    policy_root,
                    effective_policy,
                    system_prompt,
                    framed_task,
                    max_turns,
                    spend_cap: stage_spend_cap,
                    shared_budget: shared_budget.clone(),
                    timeout_secs,
                    transcript_path,
                    mcp_config,
                    skill_roots,
                    project_guidance,
                    finish,
                    context,
                    stuck,
                    security: stage_security(opts),
                })
                .await
                .map_err(|detail| WorkflowRunError::Stage {
                    stage: stage_id.to_string(),
                    detail,
                })?;

            // Whatever executor ran the stage, an unmet exit gate is never a success.
            let mut out = out;
            if out.status == StageStatus::Completed && !out.exit_gate_unmet.is_empty() {
                out.status = StageStatus::Failed;
                out.error = Some(exit_gate_unmet_error(&out.exit_gate_unmet));
            }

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
                transcript_path: out.transcript_path,
                transcript_paths: Vec::new(),
                feedback: out.feedback,
                exit_gate_unmet: out.exit_gate_unmet,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_foreach_stage(
    spec: &WorkflowSpec,
    run_id: &str,
    stage_id: &str,
    stage: &StageSpec,
    foreach_ref: &str,
    effective_policy: Option<Policy>,
    workflow_inputs: &BTreeMap<String, Value>,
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

    let mut results: BTreeMap<usize, Value> = BTreeMap::new();
    let mut fold = ForeachFold::default();
    // Items checkpointed by an interrupted run are not run again, but how they ended still
    // counts: a failed item fails the resumed stage too.
    for (idx, (output, item)) in checkpoint.foreach_done(stage_id) {
        fold.add(idx, item);
        results.insert(idx, output);
    }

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
        let run_id_c = run_id.to_string();
        let stage_id_c = stage_id.to_string();
        let stage_c = stage.clone();
        let pol_c = effective_policy.clone();
        let prior_c = checkpoint.outputs.clone();
        let inputs_c = workflow_inputs.clone();
        let budget_c = shared_budget.clone();
        let spend_c = shared_spend.cloned();
        let nonces_c = nonces.clone();
        let opts_c = WorkflowRunOptions {
            workflow_dir: opts.workflow_dir.clone(),
            workdir: opts.workdir.clone(),
            inputs: opts.inputs.clone(),
            parent_policy: opts.parent_policy.clone(),
            validate_opts: opts.validate_opts.clone(),
            checkpoint_store: opts.checkpoint_store.clone(),
            transcript_dir: opts.transcript_dir.clone(),
            run_id: Some(run_id.to_string()),
            resume: false,
            delegation_max_concurrent: opts.delegation_max_concurrent,
            agent_executor: opts.agent_executor.clone(),
            enforcement: opts.enforcement,
            strip_env: opts.strip_env.clone(),
            siem: opts.siem.clone(),
            hooks: opts.hooks.clone(),
            siem_scope_advisory: opts.siem_scope_advisory,
            http_scope_advisory: opts.http_scope_advisory,
            trigger_context: opts.trigger_context.clone(),
            deterministic_registry: opts.deterministic_registry.clone(),
            stop_after_stage: None,
        };

        join_set.spawn(async move {
            let _permit = permit;
            let rec = run_single_stage(
                &spec_c,
                &run_id_c,
                &stage_id_c,
                &stage_c,
                pol_c,
                &prior_c,
                &inputs_c,
                Some(&item),
                Some(idx),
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
        checkpoint.record_foreach_outcome(stage_id, idx, &rec);
        if let Some(store) = &opts.checkpoint_store {
            store.save(checkpoint)?;
        }
        fold.add(idx, ForeachItemRecord::of(&rec));
        results.insert(idx, rec.output);
    }

    let ordered: Vec<Value> = results.into_values().collect();
    let transcript_paths: Vec<PathBuf> = fold.transcripts.into_values().collect();
    let transcript_path = transcript_paths.first().cloned();
    let feedback: Vec<StageFeedback> = fold.feedback.into_values().flatten().collect();
    Ok(StageRecord {
        stage_id: stage_id.to_string(),
        kind: stage.kind,
        status: fold.status.unwrap_or(StageStatus::Completed),
        output: Value::Array(ordered),
        next_target: String::new(),
        llm_calls: fold.llm_calls,
        tool_calls: fold.tool_calls,
        duration_ms: started.elapsed().as_millis() as u64,
        error: fold.error,
        transcript_path,
        transcript_paths,
        feedback,
        exit_gate_unmet: fold.exit_gate_unmet,
    })
}

/// What a `foreach` stage's items add up to: the worst status (failed over blocked over
/// completed), the first error behind it, and every item's counts, transcript and feedback.
#[derive(Default)]
struct ForeachFold {
    /// `None` until an item failed or blocked.
    status: Option<StageStatus>,
    error: Option<String>,
    exit_gate_unmet: Vec<String>,
    llm_calls: u32,
    tool_calls: u32,
    transcripts: BTreeMap<usize, PathBuf>,
    feedback: BTreeMap<usize, Vec<StageFeedback>>,
}

impl ForeachFold {
    fn add(&mut self, idx: usize, item: ForeachItemRecord) {
        self.llm_calls = self.llm_calls.saturating_add(item.llm_calls);
        self.tool_calls = self.tool_calls.saturating_add(item.tool_calls);
        let worse = match item.status {
            StageStatus::Failed => self.status != Some(StageStatus::Failed),
            StageStatus::Blocked => self.status.is_none(),
            _ => false,
        };
        if worse {
            self.status = Some(item.status);
        }
        if matches!(item.status, StageStatus::Failed | StageStatus::Blocked) && self.error.is_none()
        {
            self.error = item.error;
        }
        if let Some(path) = item.transcript_path {
            self.transcripts.insert(idx, path);
        }
        if !item.feedback.is_empty() {
            self.feedback.insert(idx, item.feedback);
        }
        for tool in item.exit_gate_unmet {
            if !self.exit_gate_unmet.contains(&tool) {
                self.exit_gate_unmet.push(tool);
            }
        }
    }
}

fn resolve_stage_skill_roots(
    spec: &WorkflowSpec,
    stage: &StageSpec,
    workflow_dir: &Path,
    confined: Option<(&Path, &Policy)>,
) -> Result<Vec<PathBuf>, String> {
    let compiled_parent = confined.and_then(|(root, parent)| {
        bee_userspace::SystemResolver::with_root(root)
            .ok()
            .and_then(|r| parent.compile(&r).ok())
    });
    let mut roots = Vec::new();
    for r in stage.skill_roots.iter().chain(spec.skill_roots.iter()) {
        let resolved = match confined {
            Some((root, _)) => {
                let path = resolve_contained_skill_root(root, workflow_dir, r, "skill_roots")?;
                if let Some(compiled) = &compiled_parent {
                    if path_denied_by_compiled_policy(compiled, &path) {
                        return Err(format!(
                            "skill_roots '{}' resolves to '{}', which is denied by the parent/ceiling policy",
                            r.display(),
                            path.display()
                        ));
                    }
                }
                path
            }
            None => resolve_rel(workflow_dir, r),
        };
        if !roots.contains(&resolved) {
            roots.push(resolved);
        }
    }
    Ok(roots)
}

fn resolve_stage_transcript_path(
    run_id: &str,
    stage_id: &str,
    foreach_index: Option<usize>,
    opts: &WorkflowRunOptions,
) -> Option<PathBuf> {
    let suffix = foreach_index
        .map(|i| format!("-item-{i}"))
        .unwrap_or_default();
    if let Some(dir) = &opts.transcript_dir {
        return Some(dir.join(format!("{run_id}-{stage_id}{suffix}.json")));
    }
    opts.checkpoint_store.as_ref().map(|store| {
        store
            .root()
            .join(run_id)
            .join(format!("{stage_id}{suffix}.json"))
    })
}

/// The stage's effective policy. `policy_root` is asked for only when there is a parent to
/// attenuate against: the stage's session compiles its policy rooted there, so that is where the
/// parent's and the stage's path rules are compared.
fn derive_stage_policy(
    stage: &StageSpec,
    workflow_dir: &Path,
    parent: Option<&Policy>,
    policy_root: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<Option<Policy>, String> {
    let Some(policy_rel) = &stage.policy else {
        return Ok(parent.cloned());
    };
    let path = if parent.is_some() {
        resolve_contained_path(workflow_dir, workflow_dir, policy_rel, "policy")?
    } else {
        resolve_rel(workflow_dir, policy_rel)
    };
    let child =
        Policy::from_path(&path).map_err(|e| format!("policy '{}': {e}", path.display()))?;
    match parent {
        Some(p) => p
            .derive(&crate::grants::resolver_at(Some(&policy_root()?))?, child)
            .map(Some)
            .map_err(|e| format!("attenuation violation: {e}")),
        None => Ok(Some(child)),
    }
}

fn build_agent_system_prompt(
    stage: &StageSpec,
    workflow_dir: &Path,
    confined: bool,
) -> Result<String, String> {
    let mut parts = Vec::new();
    if let Some(agent_rel) = &stage.agent {
        let path = if confined {
            resolve_contained_path(workflow_dir, workflow_dir, agent_rel, "agent definition")?
        } else {
            resolve_rel(workflow_dir, agent_rel)
        };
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
    workflow: &WorkflowSpec,
    stage_id: &str,
    stage: &StageSpec,
    effective_policy: Option<Policy>,
    workdir: &Path,
    policy_root: &Path,
    opts: &WorkflowRunOptions,
) -> Result<crate::session::Session, String> {
    let mut tools = stage.tools.clone();
    if let Some(t) = &stage.tool {
        if !tools.contains(t) {
            tools.push(t.clone());
        }
    }
    let mcp = match stage.mcp_config.as_ref().or(workflow.mcp_config.as_ref()) {
        Some(_) if opts.parent_policy.is_some() => {
            return Err(
                "mcp_config is not permitted under a parent/ceiling policy: \
                 MCP servers run in the harness with host network and credential access"
                    .into(),
            );
        }
        Some(rel) => {
            let path = resolve_rel(&opts.workflow_dir, rel);
            crate::mcp::McpPolicy::from_path(&path)
                .map_err(|e| format!("stage mcp_config '{}' error: {e}", path.display()))?
        }
        None => Default::default(),
    };
    let mut strip_env = opts.strip_env.clone();
    for env_name in mcp
        .token_env_names()
        .into_iter()
        .chain(opts.siem.credential_env_vars())
    {
        if !strip_env.contains(&env_name) {
            strip_env.push(env_name);
        }
    }
    let skill_roots = resolve_stage_skill_roots(
        workflow,
        stage,
        &opts.workflow_dir,
        opts.parent_policy.as_ref().map(|p| (policy_root, p)),
    )?;
    let operator = crate::operator::Operator::autonomous(Arc::new(crate::operator::NullOutput));
    let spec = SessionSpec {
        entry: EntryPoint::Headless,
        label: format!("workflow:{}:{stage_id}", workflow.name),
        enforcement: opts.enforcement,
        policy: effective_policy.clone(),
        ceiling: effective_policy,
        tools,
        ctf_flag: None,
        skill_roots,
        // The project root (`:project_root` in the stage policy); the tools' cwd is set below.
        workdir: policy_root.to_path_buf(),
        system_prompt: String::new(),
        project_guidance: false,
        strip_env,
        mcp,
        security: stage_security(opts),
        siem: opts.siem.clone(),
        http_scope_advisory: opts.http_scope_advisory,
        siem_scope_advisory: opts.siem_scope_advisory,
        lease_turns: None,
        operator,
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks: opts.hooks.clone(),
    };
    let mut built = crate::session::build(spec, &|_| {})
        .await
        .map_err(|e| format!("deterministic stage sandbox setup failed: {e}"))?;
    built.sandbox.set_cwd(Some(workdir.to_path_buf()));
    Ok(built)
}

/// `[security]` for a stage session. The finding ledger defaults to `.bee/findings` under the
/// process cwd; with an operator `--workdir` elsewhere, that is a different project from the one
/// the stages run in and `bee audit` reports from. So the stages then record under the operator's
/// project root, whose `.bee` the stage policy protects.
fn stage_security(opts: &WorkflowRunOptions) -> crate::security::SecurityConfig {
    let mut security = crate::security::SecurityConfig::default();
    let (Some(workdir), Ok(cwd)) = (&opts.workdir, std::env::current_dir()) else {
        return security;
    };
    let root = resolve_rel(&cwd, workdir);
    let root = root.canonicalize().unwrap_or(root);
    if cwd.canonicalize().is_ok_and(|c| c != root) {
        security.findings_dir = Some(root.join(".bee/findings"));
    }
    security
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_allowlist_filters_inputs_outputs_and_trigger_before_framing() {
        let spec = WorkflowSpec::from_toml(
            r#"
version = 1
name = "scope"
entry = "prep"
[inputs.allowed]
type = "string"
[stages.prep]
kind = "deterministic"
script = "return {};"
[[stages.prep.transitions]]
when = "completed"
to = "check"
[stages.check]
kind = "agent"
task = "check"
prompt_inputs = { inputs = ["allowed"], outputs = ["prep"] }
"#,
        )
        .unwrap();
        let mut stage = spec.stages["check"].clone();
        let render = |s: &StageSpec| {
            build_framed_agent_task_with_context(
                s,
                &BTreeMap::from([
                    ("prep".into(), json!("visible-output")),
                    ("other".into(), json!("hidden-output")),
                ]),
                &BTreeMap::from([
                    ("allowed".into(), json!("visible-input")),
                    ("secret".into(), json!("hidden-input")),
                ]),
                Some("hidden-trigger"),
                Some(&json!("assigned-item")),
                &NonceCache::default(),
            )
        };
        let prompt = render(&stage);
        for token in ["visible-output", "visible-input", "assigned-item"] {
            assert!(prompt.contains(token));
        }
        assert!(!prompt.contains("hidden"));
        stage.prompt_inputs = Some(Default::default());
        let prompt = render(&stage);
        assert!(prompt.contains("assigned-item"));
        assert!(!prompt.contains("visible") && !prompt.contains("hidden"));
        stage.prompt_inputs = None;
        for token in ["hidden-input", "hidden-output", "hidden-trigger"] {
            assert!(render(&stage).contains(token));
        }
    }

    // The recording executor in `tests/declarative_workflows.rs` only sees the stage input. This
    // checks the session a deterministic stage really runs in: its policy root is the session's
    // project root (what `:project_root` resolves against, on reload and for subagents too), and
    // its tools start in the stage workdir.
    #[tokio::test]
    async fn a_deterministic_stage_session_is_rooted_at_the_policy_root_not_the_tool_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let policy_root = dir.path().join("wf");
        let workdir = dir.path().join("cwd");
        std::fs::create_dir_all(&policy_root).unwrap();
        std::fs::create_dir_all(&workdir).unwrap();
        let spec = WorkflowSpec::from_toml(
            "version = 1\nname = \"det-root\"\nentry = \"a\"\n\
             [stages.a]\nkind = \"deterministic\"\ntool = \"read_file\"\n",
        )
        .unwrap();
        let mut built = build_deterministic_session(
            &spec,
            "a",
            &spec.stages["a"],
            None,
            &workdir,
            &policy_root,
            &WorkflowRunOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(built.sandbox.policy_root(), Some(policy_root.as_path()));
        assert_eq!(built.sandbox.cwd(), Some(workdir.as_path()));
        built.shutdown().await.unwrap();
    }

    // F4: `--workdir` names the project, so its stages record findings there and not under the
    // process cwd, where `bee audit` would then fold a different (empty) ledger.
    #[test]
    fn stage_security_puts_the_ledger_under_an_operator_workdir_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let elsewhere = WorkflowRunOptions {
            workdir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(
            stage_security(&elsewhere).findings_dir,
            Some(root.join(".bee/findings"))
        );
        // No `--workdir`, or one that is the cwd: the default cwd-relative ledger is the project's.
        assert_eq!(
            stage_security(&WorkflowRunOptions::default()).findings_dir,
            None
        );
        let here = WorkflowRunOptions {
            workdir: Some(PathBuf::from(".")),
            ..Default::default()
        };
        assert_eq!(stage_security(&here).findings_dir, None);
    }

    // The same, end to end: the ledger the stage session's tools hold is the one under the
    // operator's workdir (`<workdir>/.bee/findings`), which is where `bee audit` folds its report.
    #[cfg(feature = "findings")]
    #[tokio::test]
    async fn a_stage_session_under_an_operator_workdir_holds_that_projects_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let spec = WorkflowSpec::from_toml(
            "version = 1\nname = \"det-ledger\"\nentry = \"a\"\n\
             [stages.a]\nkind = \"deterministic\"\ntool = \"read_file\"\n",
        )
        .unwrap();
        let opts = WorkflowRunOptions {
            workdir: Some(root.clone()),
            ..Default::default()
        };
        let mut built =
            build_deterministic_session(&spec, "a", &spec.stages["a"], None, &root, &root, &opts)
                .await
                .unwrap();
        assert_eq!(
            built.registry.deps().ledger.as_ref().map(|l| l.dir()),
            Some(root.join(".bee/findings").as_path())
        );
        built.shutdown().await.unwrap();
    }

    #[test]
    fn a_resumed_foreach_fold_keeps_the_worst_status_and_its_first_error() {
        let item = |status, error: Option<&str>, unmet: &[&str]| ForeachItemRecord {
            status,
            error: error.map(str::to_string),
            exit_gate_unmet: unmet.iter().map(|t| t.to_string()).collect(),
            llm_calls: 1,
            tool_calls: 2,
            transcript_path: None,
            feedback: Vec::new(),
        };
        let mut fold = ForeachFold::default();
        fold.add(0, item(StageStatus::Completed, None, &[]));
        assert_eq!(fold.status, None);
        fold.add(1, item(StageStatus::Blocked, Some("blocked"), &[]));
        fold.add(2, item(StageStatus::Failed, Some("failed"), &["feedback"]));
        fold.add(3, item(StageStatus::Blocked, Some("later"), &["feedback"]));
        assert_eq!(fold.status, Some(StageStatus::Failed));
        assert_eq!(fold.error.as_deref(), Some("blocked"));
        assert_eq!(fold.exit_gate_unmet, vec!["feedback".to_string()]);
        assert_eq!((fold.llm_calls, fold.tool_calls), (4, 8));
    }
}
