//! Declarative typed multi-stage workflows (`bee workflow`, MOON-351).
//!
//! Chains deterministic zero-LLM stages (`codemode` Monty scripts or typed `bee` tools),
//! bounded parallel `foreach` fan-outs, and attenuated subagent stages with typed JSON outputs,
//! untrusted downstream handoff framing, shared `Budget` + `SpendCap`, and atomic stage
//! checkpoints for crash/`--resume`.

pub mod deterministic;
pub mod runner;
pub mod store;
pub mod validate;

pub use bee_core::workflow::{
    check_output_schema, effective_agent_tools, evaluate_transitions, parse_cli_input_value,
    InputSpec, OutputSchema, StageKind, StageSpec, StageStatus, TransitionRule, WorkflowSpec,
    WorkflowSpecError,
};
pub use runner::{
    build_framed_agent_task, build_framed_agent_task_with_context, extract_json_output,
    extract_stage_feedback, run_workflow, AgentStageExecutor, AgentStageInput, AgentStageOutput,
    LiveAgentExecutor, WorkflowRunError, WorkflowRunOptions, WorkflowRunReport,
    WorkflowTriggerContext,
};
pub use store::{
    CheckpointError, ForeachItemRecord, StageFeedback, StageRecord, WorkflowCheckpoint,
    WorkflowRunStatus, WorkflowStore,
};
pub use validate::{
    resolve_stage_dirs, validate_workflow, validate_workflow_file, validate_workflow_rooted,
    StageDirs, ValidateOptions, WorkflowValidationReport,
};
