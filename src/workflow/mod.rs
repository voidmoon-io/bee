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
    check_output_schema, evaluate_transitions, OutputSchema, StageKind, StageSpec, StageStatus,
    TransitionRule, WorkflowSpec, WorkflowSpecError,
};
pub use runner::{
    build_framed_agent_task, extract_json_output, run_workflow, AgentStageExecutor,
    AgentStageInput, AgentStageOutput, LiveAgentExecutor, WorkflowRunError, WorkflowRunOptions,
    WorkflowRunReport,
};
pub use store::{
    CheckpointError, StageRecord, WorkflowCheckpoint, WorkflowRunStatus, WorkflowStore,
};
pub use validate::{
    validate_workflow, validate_workflow_file, ValidateOptions, WorkflowValidationReport,
};
