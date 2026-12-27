//! Host-budgeted Recursive Language Model (RLM) sub-inference primitives (Phase 3).
//!
//! Sits between a single tool call and a full subagent (`task`):
//! - [`InferenceBudget`]: thread-safe `(calls, tokens, depth)` subtree budget with atomic tranche
//!   reservation, cache-read discounting, and `SpendCap` integration.
//! - [`ViewSpec`] / [`ViewResolver`]: read-only views materialized strictly through authorized
//!   boundaries (`literal`, `file` via `bee file-worker` inside `Sandbox`, `receipt` via
//!   `EvidenceStore`).
//! - [`run_frame`] / [`run_map`]: isolated, ephemeral inference frames with prefix-sharing layout,
//!   JSON Schema contract validation + 1-shot repair, durable trace IDs, and partial-result
//!   observations on budget exhaustion.
//!
//! Exposed via `infer` and `infer_map` (`EffectClass::PureRead`), making them directly callable
//! inside `codemode`'s zero-ambient PsychoScript VM as a safe RLM root environment.

pub mod budget;
pub mod contract;
pub mod frame;
pub mod view;

pub use budget::{
    BudgetSnapshot, ExhaustedAllowance, InferenceBudget, DEFAULT_MAX_CALLS, DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_TOKENS, MAX_TRANCHE_TOKENS,
};
pub use contract::{parse_json_reply, validate_contract_schema, validate_value};
pub use frame::{
    render_views_block, run_frame, run_map, FrameRequest, FrameResult, FrameStatus, MapItem,
    DEFAULT_MAP_CONCURRENCY, FRAME_CALL_TIMEOUT, FRAME_SYSTEM_PROMPT, MAX_MAP_CONCURRENCY,
};
pub use view::{
    MaterializedView, ViewDigest, ViewResolver, ViewSpec, MAX_TOTAL_VIEW_BYTES, MAX_VIEWS_PER_FRAME,
    MAX_VIEW_BYTES,
};
