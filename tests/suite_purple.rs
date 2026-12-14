//! Consolidated integration test binary `purple`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

mod purple_honeytokens;
mod siem_backend;
mod siem_lab_e2e;
mod siem_loki_and_worker;
#[cfg(feature = "findings")]
mod siem_m2;
#[cfg(feature = "findings")]
mod siem_m3_m4;
mod siem_tools;
