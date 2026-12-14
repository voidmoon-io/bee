//! Consolidated integration test binary `test_support`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

#[path = "support/fixtures.rs"]
mod fixtures;
#[path = "support/scripted.rs"]
mod scripted;

mod call_characterization;
mod call_lifecycle;
mod context_compaction;
mod episode_progress_strings;
mod finish_tool;
mod hooks_leases;
mod operator;
mod session_parity;
mod stuck_detection;
mod transcript_compat;
