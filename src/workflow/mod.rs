//! Declarative typed multi-stage workflows (`bee workflow`, MOON-351).
//!
//! Chains deterministic zero-LLM stages (`codemode` PsychoScript scripts or typed `bee` tools),
//! bounded parallel `foreach` fan-outs, and attenuated subagent stages with typed JSON outputs,
//! untrusted downstream handoff framing, shared `Budget` + `SpendCap`, and durable stage
//! receipts for crash/`--resume`.

pub mod deterministic;
mod external;
mod host;
pub mod program;
pub mod service;
mod storage;
pub mod validate;

pub use bee_core::workflow::{
    check_output_schema, effective_agent_tools, evaluate_transitions, parse_cli_input_value,
    InputSpec, OutputSchema, StageKind, StageSpec, StageStatus, TransitionRule, WorkflowSpec,
    WorkflowSpecError,
};
pub use bee_orchestrator::workflow::{
    execution::{CheckpointError, WorkflowRunError, WorkflowRunReport},
    ForeachItemRecord, StageRecord, WorkflowCheckpoint, WorkflowRunStatus,
};
pub use host::{
    build_framed_agent_task_with_context, extract_json_output, run_workflow, AgentStageExecutor,
    AgentStageInput, AgentStageOutput, LiveAgentExecutor, WorkflowRunOptions,
    WorkflowTriggerContext,
};
pub use storage::WorkflowStore;
pub use validate::{
    resolve_stage_dirs, validate_workflow, validate_workflow_file, validate_workflow_rooted,
    StageDirs, ValidateOptions, WorkflowValidationReport,
};
