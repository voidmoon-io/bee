//! `bee-core` — policy types, TOML parsing, the policy compiler, the attenuation validator, and
//! audit event types for the bee sandbox harness.
//!
//! This crate contains **no eBPF code and requires no async runtime** (constitution Principle V /
//! NFR-005). Agent frameworks embed it to author, compile, and attenuate policies; the kernel-facing
//! loading lives in `bee-userspace`.

#![forbid(unsafe_code)]

pub mod attenuation;
pub mod audit;
pub mod compiler;
pub mod error;
pub mod pattern;
pub mod policy;
// Proxy-layer events (019): kept apart from kernel `AuditEvent`s on purpose (FR-009, FR-011).
pub mod proxy_event;
// Escaping for untrusted text shown in a terminal; shared by the harness and comb.
pub mod safe_text;
// Pure `[context]` and `[stuck]` runtime configuration types (MOON-380).
pub mod runtime_config;
// Pure telemetry backend and observation-store types (MOON-358).
pub mod siem;
// Pure field-mapping profiles, portable detection rules, replay verification, and Sigma rendering (Purple M2).
pub mod siem_rules;
// Pure honeytoken domain types, synthetic decoy material builders, and portable rule generation (Purple).
pub mod honeytoken;
// Declarative typed multi-stage workflow schema and pure structural validator (MOON-351).
pub mod workflow;

pub use audit::AuditEvent;
pub use compiler::{
    CompiledExec, CompiledNet, CompiledPolicy, CompiledSiem, ExecIdentity, ExecMatch, FsPrimitive,
    MulticallInfo, PathAnchors, Resolver,
};
pub use error::{AttenuationError, CompileError, PolicyError};
pub use pattern::HostPattern;
pub use policy::{
    Access, CpuMax, EffectiveDefaults, ExecPolicy, ExfilPolicy, HoneytokenPolicy, HostPort,
    HttpLimits, HttpMethod, HttpPolicy, Mode, NetPolicy, Policy, ResourceLimits, SiemPolicy,
    WirePolicy,
};
