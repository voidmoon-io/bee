//! Consolidated integration test binary `intercept`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

#[cfg(feature = "test-support")]
#[path = "support/fixtures.rs"]
mod fixtures;
#[cfg(feature = "test-support")]
#[path = "support/harness.rs"]
mod harness;
#[path = "support/vuln_target.rs"]
mod vuln_target;

#[cfg(feature = "test-support")]
mod intercept_delegation;
#[cfg(feature = "test-support")]
mod intercept_escalation;
#[cfg(feature = "test-support")]
mod intercept_fuzz;
#[cfg(feature = "test-support")]
mod intercept_har;
#[cfg(feature = "test-support")]
mod intercept_impact;
#[cfg(feature = "test-support")]
mod intercept_leads;
#[cfg(feature = "test-support")]
mod intercept_methods;
#[cfg(feature = "test-support")]
mod intercept_ops;
mod intercept_proxy;
#[cfg(feature = "test-support")]
mod intercept_replay;
#[cfg(feature = "test-support")]
mod intercept_rules;
mod intercept_session;
mod intercept_store;
#[cfg(feature = "test-support")]
mod intercept_tls;
#[cfg(feature = "test-support")]
mod intercept_tools;
