//! Consolidated integration test binary `legacy_python`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

mod effect_examples;
mod grid;
mod python_worker;
mod render_exchange;
mod render_sandbox;
mod visual_python_api;
mod visual_python_effects;
