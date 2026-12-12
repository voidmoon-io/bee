//! Deterministic cron & event workflows (`bee trigger`, MOON-344).
//!
//! Probes external state (files, git history, scoped `web_fetch`, MCP servers) using a bounded,
//! zero-LLM Monty `codemode` script under a read-only `probe_policy`, waking an LLM agent under
//! `action_policy` ONLY when a deterministic trigger condition fires and passes cooldown/rate-limit
//! checks. Untrusted probe payloads enter the woken agent strictly inside nonced `<untrusted-data>`
//! envelopes.

pub mod cron;
pub mod probe;
pub mod runner;
pub mod scheduler;
pub mod spec;
pub mod store;
pub mod validate;
pub mod webhook;

pub use cron::CronSchedule;
pub use probe::{run_probe, ProbeError, ProbeResult, ProbeRunConfig, ProbeToolCall, ProbeVerdict};
pub use runner::{
    build_wake_envelope, check_schedule_due, execute_workflow_wake, tick, TickOptions, TickOutcome,
    TickReport, WakeContext, WakeOutcome,
};
pub use scheduler::{
    load_and_validate_triggers, IncomingWebhookEvent, ManagedTrigger, TriggerEngineEvent,
    TriggerExecutor, TriggerScheduler,
};
pub use spec::{ProbeSpec, TriggerMeta, TriggerSpec, WakeSpec, PROBE_ALLOWED_TOOLS};
pub use store::{
    DeadLetterEntry, JsonlTail, TickHistoryEntry, TickOutcomeKind, TriggerLock, TriggerState,
    TriggerStore, DEFAULT_DLQ_MAX_BYTES, DEFAULT_DLQ_ROTATED_FILES,
};
pub use validate::{validate_trigger, validate_trigger_file, ValidateOptions, ValidationReport};
pub use webhook::{
    encode_hex_32, hmac_sha256, ResolvedWebhookConfig, WebhookAuthConfig, WebhookConfig,
    WebhookLimits, WebhookServer, WebhookSourceConfig, DEFAULT_MAX_BODY_BYTES,
};
