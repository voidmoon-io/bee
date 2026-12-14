//! Consolidated integration test binary `durable`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

#[cfg(feature = "durable-sessions")]
mod durable_codemode;
#[cfg(feature = "durable-sessions")]
mod durable_command;
#[cfg(feature = "durable-sessions")]
mod durable_driver;
mod durable_evidence;
#[cfg(all(feature = "durable-sessions", feature = "repro"))]
mod durable_investigation;
#[cfg(feature = "durable-sessions")]
mod durable_milestones;
#[cfg(feature = "durable-sessions")]
mod durable_plugins;
#[cfg(feature = "durable-sessions")]
mod durable_session_dir;
