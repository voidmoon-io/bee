//! Consolidated integration test binary `sec`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

mod audit_workflow;
#[cfg(feature = "scanners")]
mod codeql_adapter;
#[cfg(feature = "repro")]
mod controlled_reproduction;
mod evidence_receipts;
mod finding_ledger;
#[cfg(feature = "source")]
mod hunt_checkpoints;
#[cfg(feature = "repro")]
mod lesson_injection;
#[cfg(feature = "repro")]
mod lessons_ledger;
#[cfg(feature = "repro")]
mod pinned_reproduction;
#[cfg(feature = "source")]
mod pinned_source;
#[cfg(feature = "scanners")]
mod scanner_adapter;
