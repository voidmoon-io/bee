//! The bee harness library — drives an LLM agent through a multi-turn tool loop whose tools execute
//! inside a bee scope, producing an auditable [`transcript::EpisodeTranscript`].
//!
//! This is the library half of the application package. The commands that drive it — `bee run`,
//! `bee repl`, `bee metrics` — are in `src/app/`, reached only from `src/main.rs`. One package,
//! because the library has exactly one consumer (ADR-0002).
//!
//! ## Build modes
//!
//! * **default** — tools run as hardened, credential-stripped **host** processes with no kernel
//!   scope (`Sandbox::Host`). Enough for the offline [`provider::mock_model::MockModel`] tests and the live
//!   provider smoke; keeps the workspace default build free of the bpf toolchain (Constitution V,
//!   SC-005).
//! * **`--features enforce`** — additionally builds `bee-userspace`'s eBPF-LSM path so each tool
//!   call runs inside a real bee scope and kernel denials are drained into the transcript
//!   (`Sandbox::Enforced`). This is the mode the VM enforcement case exercises.
//!
//! The multi-turn loop, tool execution, retry/backoff, truncation, and audit correlation all live
//! here — not in Rig, which is confined behind the [`provider::Model`] seam (research H2/H3).

// Structural code search (016-native-tools US1). Gated: the grammars are compiled C, so a build that
// wants none of them compiles none of them.
#[cfg(feature = "astgrep")]
pub mod astgrep;
// Built-in source audit report/SARIF rendering (`bee audit`, specs/029).
#[cfg(feature = "findings")]
pub mod audit;
pub mod batch;
pub mod binary;
pub mod breaker;
// One tool call, start to finish — the only copy of the call protocol (024 FR-017).
pub mod call;
pub mod clock;
#[cfg(feature = "concurrent")]
pub mod concurrent;
pub mod config;
pub mod credits;
pub mod delegate;
// Cost-weighted hypothesis/probe diagnosis engine (Phase 6C).
pub mod diagnosis;
// Turn-scoped behavioral linting ("Interpreter Discipline", Phase 4).
pub mod discipline;
// Shared Unix descriptor-relative (`*at`) and `flock` wrappers.
#[cfg(unix)]
pub(crate) mod dirfd;
// Context budget and compaction for long runs (025-long-run-resilience).
pub mod context;
// Host-budgeted RLM sub-inference frames and parallel maps (Phase 3).
pub mod inference;
// The shared in-scope file worker behind `read_file` and `edit_file`.
pub mod episode;
#[cfg(feature = "findings")]
pub mod evidence;
#[cfg(feature = "fetch")]
pub mod fetch;
pub mod fileops;
pub mod forge;
pub mod guidance;
// The finding ledger (016-native-tools US2). Gated: it is the substrate the security tools write
// into, and a build that selects none of them has nothing to record.
#[cfg(feature = "findings")]
pub mod findings;
// Repository history (016-native-tools US5). Gated: `gix` is a large dependency tree, and a build
// that does not ask a repository anything should not carry a git implementation.
#[cfg(feature = "gitlog")]
pub mod gitlog;
pub mod grants;
pub mod harness_state;
pub mod hooks;
// HTTP(S) interception (019-http-intercept). Gated: the proxy worker, its TLS stack and the exchange
// store exist only in a build that asked for them (SC-009).
#[cfg(feature = "source")]
pub mod hunt;
#[cfg(feature = "intercept")]
pub mod intercept;
// Wire raw-packet codec, confined netns labs, and `net_*` runtime (ADR 0005).
#[cfg(feature = "wire")]
pub mod wire;
// The lessons ledger (harness-factory 03): admitted and killed by reproduction, never by the model.
#[cfg(feature = "repro")]
pub mod lessons;
pub mod mcp;
pub mod metrics;
pub mod operator;
pub mod plan;
pub mod plugins;
pub mod provider;
pub mod proxy_scope;
// Proxy-layer events (019). Ungated: transcripts carry them in every build.
pub use bee_core::proxy_event;
#[cfg(feature = "acp")]
pub mod acp;
pub mod refine;
pub mod render;
pub mod render_api;
pub mod render_spec;
pub mod repl;
#[cfg(feature = "repro")]
pub mod reproduction;
pub mod snapshot;
pub mod status;
// Terminal-safety for untrusted text. Ungated: every front-end and the consent prompt need it.
pub use bee_core::safe_text;
pub mod sandbox;
pub mod script;
// SARIF ingestion for the external scanner tier (016-native-tools US3).
#[cfg(feature = "scanners")]
pub mod sarif;
// External scanner adapters (016-native-tools US3).
#[cfg(feature = "scanners")]
pub mod scanners;
pub mod scenario;
pub mod search;
#[cfg(feature = "source")]
pub mod source;
// Operator configuration for the security tooling (016-native-tools). Ungated: plain data, so a
// configuration file keeps parsing on a build that compiled none of the tools.
pub mod security;
// The Session builder: one assembly of a session for every entry point (024 FR-006).
pub mod session;
// Portable purple teaming telemetry adapters and observation store (MOON-356 / MOON-358).
#[cfg(feature = "purple")]
pub mod siem;
// Purple-team honeytoken deployment, persistence, HTTP callback listener, and SIEM trip checking.
#[cfg(feature = "purple")]
pub mod honeytoken;
// Operator-only SIEM backend configuration (MOON-360 / MOON-361). Ungated plain data so User
// configuration files keep parsing on builds without `--features purple`.
pub mod siem_config;
pub mod skills;
pub mod spend;
pub mod stuck;
pub mod supervisor;
// Local scrubbed refusal telemetry & calibrated refusal-risk scoring.
pub mod telemetry;
pub mod tools;
pub mod transcript;
// Deterministic cron & event workflows: zero-LLM Monty probes waking agents only on trigger (MOON-344).
pub mod trigger;
// Wakeups: an agent asks to be started again later, in the same conversation.
pub mod wakeup;
pub mod workflow;
// The top of a model turn: lease expiry, release, MCP refresh (024 FR-028–FR-030).
pub mod turn;
// Full-screen TUI front-end (008-grid-tui, M3–M4). Only compiled with `--features tui`.
#[cfg(feature = "tui")]
pub mod tui;
// Confined pure-Rust virtual Bash sandbox (`bee bashkit-worker`, `.scratch/data-and-vbash`).
#[cfg(feature = "vbash")]
pub mod vbash;
// The visual permission gate (009). Ungated: the render tool, which is where the gate runs, exists
// in every build.
pub mod visual_gate;
pub mod viz;

pub use batch::{run_batch, BatchConfig};
#[cfg(feature = "concurrent")]
pub use concurrent::run_concurrent;
pub use config::ProviderConfig;
pub use episode::{
    run_episode, run_episode_with, run_loop, EpisodeOptions, LoopOptions, ProgressSink,
};
pub use mcp::{McpPolicy, McpServerConfig, McpTransport};
pub use provider::{model_from_config, Conversation, Model, ToolCall, Turn};
pub use repl::ReplConfig;

/// Mark the current process **non-dumpable** (FR-018, research H7): `/proc/<pid>/environ`, `mem`,
/// and `maps` become root-only, so a **same-uid** sandboxed tool child cannot read the still-in-
/// memory provider key from the harness. Call once at startup. Env-stripping (the primary defense)
/// happens per-child in [`sandbox`]; this closes the `/proc/self` read path.
pub fn set_non_dumpable() -> std::io::Result<()> {
    bee_userspace::hardening::set_non_dumpable()
}
pub use sandbox::Sandbox;
pub use scenario::Scenario;
pub use skills::SkillRegistry;
pub use tools::{ToolRegistry, ToolResult};
pub use transcript::{EpisodeStatus, EpisodeTranscript};

#[cfg(feature = "legacy-python")]
pub mod python;
