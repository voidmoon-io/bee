//! Consolidated integration test binary `mcp`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

#[path = "support/env_lock.rs"]
mod env_lock;
#[cfg(all(feature = "intercept", feature = "test-support"))]
#[path = "support/harness.rs"]
mod harness;
#[cfg(all(feature = "intercept", feature = "test-support"))]
#[path = "support/vuln_target.rs"]
mod vuln_target;

mod mcp_domain_gating;
mod mcp_oauth;
mod mcp_repl;
mod mcp_security;
mod mcp_stdio;
