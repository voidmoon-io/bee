//! Consolidated integration test binary `acp`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

#[path = "support/fixtures.rs"]
mod fixtures;

mod acp_agent;
#[cfg(feature = "test-support")]
mod acp_harness;
