//! Deterministic cron & event workflows (`bee trigger`, MOON-344).
//!
//! Probes external state (files, git history, scoped `web_fetch`, MCP servers) using a bounded,
//! zero-LLM PsychoScript `codemode` script under a read-only `probe_policy`, waking an LLM agent under
//! `action_policy` ONLY when a deterministic trigger condition fires and passes cooldown/rate-limit
//! checks. Untrusted probe payloads enter the woken agent strictly inside nonced `<untrusted-data>`
//! envelopes.

pub use bee_orchestrator::trigger::cron;
mod inbox;
pub use inbox::TriggerInbox;
pub mod probe;
pub mod runner;
pub mod scheduler;
pub mod spec;
pub mod store;
pub mod validate;
pub mod webhook;

pub use cron::CronSchedule;
pub use probe::{
    run_probe, run_probe_with_hooks, ProbeError, ProbeResult, ProbeRunConfig, ProbeToolCall,
    ProbeVerdict,
};
pub use runner::{
    build_wake_envelope, busy_report, check_schedule_due, execute_workflow_wake, record_tick_error,
    schedule_skip_report, tick, tick_locked, tick_locked_with_hooks, try_lock_tick,
    wake_backoff_secs, TickErrorRecord, TickLock, TickOptions, TickOutcome, TickReport,
    WakeContext, WakeOutcome, WAKE_BACKOFF_BASE_SECS, WAKE_BACKOFF_MAX_SECS,
};
pub use scheduler::{
    IncomingWebhookEvent, ManagedTrigger, ShutdownSignals, TriggerEngineEvent, TriggerExecutor,
    TriggerScheduler,
};
pub use spec::{ProbeSpec, TriggerMeta, TriggerSpec, WakeSpec, PROBE_ALLOWED_TOOLS};
pub use store::{
    DeadLetterEntry, TickHistoryEntry, TickOutcomeKind, TriggerLock, TriggerState, TriggerStore,
};
pub use validate::{
    check_probe_policy_read_only, load_probe_mcp_policy_confined, resolve_probe_dirs,
    validate_trigger, validate_trigger_file, ProbeDirs, ValidateOptions, ValidationReport,
};
pub use webhook::{
    encode_hex_32, hmac_sha256, ResolvedWebhookConfig, WebhookAuthConfig, WebhookConfig,
    WebhookLimits, WebhookServer, WebhookSourceConfig, DEFAULT_MAX_BODY_BYTES,
};
