//! Consolidated integration test binary `vbash`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

mod vbash_codemode;
mod vbash_sandbox;
