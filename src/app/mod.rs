//! The application layer: the commands `bee` exposes, and what they resolve before running.
//!
//! Reached only from `src/main.rs`. Everything beside it in `src/` is the harness *library* — the
//! episode loop, the tool registry, the REPL core, the render pipeline — which this layer drives
//! and does not extend. Keeping the two in one package reflects that the library has exactly one
//! consumer (ADR-0002); keeping them in separate module trees keeps the direction of that
//! dependency visible.

// `bee acp` — bee as an Agent Client Protocol agent (026-acp).
#[cfg(feature = "acp")]
pub mod acp;
// `bee audit` — built-in source audit workflow and report/SARIF generation (029).
#[cfg(feature = "findings")]
pub mod audit;
pub mod auth;
pub mod config;
pub mod credits;
pub mod doctor;
pub mod durable;
pub mod feedback;
#[cfg(feature = "findings")]
pub mod findings;
pub mod harness;
#[cfg(feature = "purple")]
pub mod honey;
#[cfg(feature = "intercept")]
pub mod http;
pub mod init;
// `bee mcp` — operator sign-in for OAuth MCP servers (MOON-333). Gated with the MCP runtime.
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod metrics;
pub mod plugin;
pub mod refine;
pub mod repl;
pub mod run;
pub mod session;
pub mod telemetry;
pub mod tools;
pub mod trigger;
pub mod viz;
pub mod workflow;
pub mod zword;
