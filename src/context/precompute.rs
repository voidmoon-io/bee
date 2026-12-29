//! Cache-aware background precomputed compaction (MOON-347).
//!
//! When `[context] precompute = true` and estimated prompt tokens cross `hard - precompute_lead`
//! while the provider prompt cache is still hot (within `cache_ttl_secs` of the last model turn),
//! a single background summarization task is spawned over the current middle region without
//! mutating the live request prefix.
//!
//! When `hard` triggers, if a ready (or matching in-flight) candidate still matches
//! `(fold_end, conversation_hash)` and fits `summary_share` and `recent_share`, it swaps in
//! instantaneously without a new synchronous LLM call. Stale candidates are discarded, and any
//! pending task is aborted on `Drop`, `Clone` (fork), `reset`, `retarget`, error, or explicit
//! compaction.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use tokio::task::JoinHandle;

use crate::metrics::Recorder;
use crate::provider::{Conversation, Message, Model, ToolSchema, Usage};
use crate::spend::SpendCap;

use super::checkpoint::{Checkpoint, CheckpointRef};
use super::summary::{self, SummaryState};

/// Distinct metrics stop/label tag for background precomputed compaction calls (MOON-347).
pub const METRICS_LABEL: &str = "compaction_precompute";

/// Cache key pinning the exact conversation prefix a precomputed summary covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecomputeKey {
    pub preamble: usize,
    pub fold_end: usize,
    pub fold_count: usize,
    pub first_turn: u32,
    pub last_turn: u32,
    pub conversation_hash: u64,
}

/// How a background precomputation request is executed.
#[derive(Debug, Clone)]
pub enum PrecomputeMode {
    /// Standalone 025 summary call (separate system prompt, zero tools).
    Standalone { system: String, request: String },
    /// Cache-hot prefix compaction call over the live conversation prefix and tools, with
    /// standalone fallback fields if the prefix call fails.
    CacheHot {
        prefix: Conversation,
        tools: Vec<ToolSchema>,
        catalog: Vec<CheckpointRef>,
        words: u32,
        fallback_system: String,
        fallback_request: String,
    },
}

/// Pure, self-contained specification for one background summarization call.
#[derive(Debug, Clone)]
pub struct PrecomputeJob {
    pub key: PrecomputeKey,
    pub mode: PrecomputeMode,
    pub max_bytes: usize,
    pub deadline: Instant,
}

/// Completed background summary candidate waiting to be swapped in if `hard` triggers.
#[derive(Debug, Clone)]
pub struct PrecomputeCandidate {
    pub key: PrecomputeKey,
    pub text: String,
    pub checkpoint: Option<Checkpoint>,
    pub usage: Option<Usage>,
    pub latency_ms: u64,
    /// True when the background task already recorded this call against `SpendCap` and `Recorder`.
    pub billed: bool,
}

/// Owns at most one in-flight background summarization task and at most one ready candidate.
///
/// - `Clone` returns an empty slot so forked conversations never inherit another branch's task.
/// - `Drop` aborts any in-flight handle so session end or error leaves zero orphan tasks.
#[derive(Debug, Default)]
pub struct PrecomputeSlot {
    in_flight: Option<(
        PrecomputeKey,
        JoinHandle<Result<PrecomputeCandidate, String>>,
    )>,
    ready: Option<PrecomputeCandidate>,
}

impl Clone for PrecomputeSlot {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl Drop for PrecomputeSlot {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl PrecomputeSlot {
    /// Abort any in-flight background task and drop any ready candidate.
    pub fn cancel(&mut self) {
        if let Some((_, handle)) = self.in_flight.take() {
            handle.abort();
        }
        self.ready = None;
    }

    /// True if a background task is currently running (not yet finished).
    pub fn is_in_flight(&mut self) -> bool {
        self.try_poll_ready();
        self.in_flight.is_some()
    }

    /// True if a ready candidate is already cached (polling any finished task first).
    pub fn has_ready(&mut self) -> bool {
        self.try_poll_ready();
        self.ready.is_some()
    }

    /// True if this slot is already running or holding a ready candidate for `key`.
    pub fn covers(&self, key: &PrecomputeKey) -> bool {
        self.ready.as_ref().is_some_and(|c| c.key == *key)
            || self.in_flight.as_ref().is_some_and(|(k, _)| k == key)
    }

    /// Non-blocking harvest: if the in-flight `JoinHandle` has finished, collect its result into
    /// `self.ready` (discarding errors cleanly so the active turn is never blocked).
    pub fn try_poll_ready(&mut self) {
        let finished = self
            .in_flight
            .as_ref()
            .is_some_and(|(_, handle)| handle.is_finished());
        if !finished {
            return;
        }
        if let Some((_, mut handle)) = self.in_flight.take() {
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            match Pin::new(&mut handle).poll(&mut cx) {
                Poll::Ready(Ok(Ok(candidate))) => {
                    self.ready = Some(candidate);
                }
                Poll::Ready(Ok(Err(_))) | Poll::Ready(Err(_)) => {
                    // Failed or cancelled background precompute is cleanly discarded; synchronous
                    // compaction remains the authoritative fallback when `hard` triggers.
                }
                Poll::Pending => {
                    // Unlikely race right after `is_finished()`; drop/abort would lose work, so
                    // restore if still somehow pending — never happens for finished JoinHandle.
                    handle.abort();
                }
            }
        }
    }

    /// Spawn a single background summarization task for `job`. Replaces any previous ready
    /// candidate only when no task is currently in flight (callers check `is_in_flight()`).
    pub fn spawn(
        &mut self,
        job: PrecomputeJob,
        model: Arc<dyn Model>,
        spend: Option<SpendCap>,
        metrics: Option<Recorder>,
    ) {
        self.try_poll_ready();
        if self.in_flight.is_some() {
            return;
        }
        self.ready = None;
        let key = job.key.clone();
        let handle = tokio::spawn(bee_orchestrator::execution::inherit(
            bee_orchestrator::execution::metered(spend, async move {
                let started = Instant::now();
                let result: Result<(String, Option<Checkpoint>, Option<Usage>), String> =
                    match job.mode {
                        PrecomputeMode::Standalone { system, request } => summary::summarize(
                            model.as_ref(),
                            system,
                            request,
                            job.max_bytes,
                            job.deadline,
                        )
                        .await
                        .map(|(text, usage)| (text, None, usage)),
                        PrecomputeMode::CacheHot {
                            prefix,
                            tools,
                            catalog,
                            words,
                            fallback_system,
                            fallback_request,
                        } => match summary::summarize_cache_hot(
                            model.as_ref(),
                            &prefix,
                            &tools,
                            &catalog,
                            words,
                            job.max_bytes,
                            job.deadline,
                        )
                        .await
                        {
                            Ok(out) => Ok((out.text, out.checkpoint, out.usage)),
                            Err(_) if Instant::now() < job.deadline => summary::summarize(
                                model.as_ref(),
                                fallback_system,
                                fallback_request,
                                job.max_bytes,
                                job.deadline,
                            )
                            .await
                            .map(|(text, usage)| (text, None, usage)),
                            Err(e) => Err(e),
                        },
                    };
                let latency_ms = started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
                match result {
                    Ok((text, checkpoint, usage)) => {
                        if let Some(rec) = &metrics {
                            rec.record(
                                model.id(),
                                usage.unwrap_or_default(),
                                latency_ms,
                                None,
                                METRICS_LABEL,
                                "ok",
                            );
                        }
                        Ok(PrecomputeCandidate {
                            key: job.key,
                            text,
                            checkpoint,
                            usage,
                            latency_ms,
                            billed: true,
                        })
                    }
                    Err(err) => {
                        if let Some(rec) = &metrics {
                            rec.record(
                                model.id(),
                                Usage::default(),
                                latency_ms,
                                None,
                                METRICS_LABEL,
                                "error",
                            );
                        }
                        Err(err)
                    }
                }
            }),
        ));
        self.in_flight = Some((key, handle));
    }

    /// Consume a valid candidate when `hard` triggers:
    /// 1. If a ready candidate satisfies `is_valid(&key)` -> return immediately (0ms LLM wait).
    /// 2. Else if an in-flight task's `key` satisfies `is_valid(&key)` -> await it so we don't
    ///    issue a duplicate summary call.
    /// 3. Otherwise cancel & discard any stale candidate/task and return `None`.
    pub async fn take_valid<F>(&mut self, is_valid: F) -> Option<PrecomputeCandidate>
    where
        F: Fn(&PrecomputeKey) -> bool,
    {
        self.try_poll_ready();
        if let Some(candidate) = self.ready.take() {
            if is_valid(&candidate.key) {
                return Some(candidate);
            }
        }
        if let Some((key, handle)) = self.in_flight.take() {
            if is_valid(&key) {
                if let Ok(Ok(candidate)) = handle.await {
                    return Some(candidate);
                }
            } else {
                handle.abort();
            }
        }
        None
    }
}

/// Deterministic 64-bit FNV-1a hash of the conversation prefix `convo.messages[..fold_end]` plus
/// summary/removal head metadata, used to detect any edit, elision, or fork that invalidates a
/// precomputed candidate.
pub fn prefix_hash(
    convo: &Conversation,
    fold_end: usize,
    summary: Option<&SummaryState>,
    head_marker: bool,
    removed: u32,
) -> u64 {
    let mut h = Fnv64::new();
    h.write_u64(fold_end as u64);
    if let Some(s) = summary {
        h.write_u8(1);
        h.write_u32(s.generation);
        h.write_u32(s.first_turn);
        h.write_u32(s.last_turn);
        h.write_str(&s.text);
    } else {
        h.write_u8(0);
    }
    h.write_u8(u8::from(head_marker));
    h.write_u32(removed);
    let end = fold_end.min(convo.messages.len());
    for m in &convo.messages[..end] {
        match m {
            Message::User { text, attachments } => {
                h.write_u8(10);
                h.write_str(text);
                h.write_u64(attachments.len() as u64);
                for a in attachments {
                    h.write_u64(a.byte_len as u64);
                    if let Some(n) = &a.name {
                        h.write_str(n);
                    }
                }
            }
            Message::Assistant {
                text,
                tool_calls,
                reasoning,
            } => {
                h.write_u8(20);
                if let Some(t) = text {
                    h.write_str(t);
                }
                h.write_u64(tool_calls.len() as u64);
                for c in tool_calls {
                    h.write_str(&c.id);
                    h.write_str(&c.name);
                    h.write_str(&c.arguments.to_string());
                }
                h.write_u64(reasoning.len() as u64);
            }
            Message::ToolResult {
                call_id,
                name,
                content,
                is_error,
                attachments,
                ..
            } => {
                h.write_u8(30);
                h.write_str(call_id);
                h.write_str(name);
                h.write_str(content);
                h.write_u8(u8::from(*is_error));
                h.write_u64(attachments.len() as u64);
            }
        }
    }
    h.finish()
}

struct Fnv64(u64);

impl Fnv64 {
    fn new() -> Self {
        Self(0xcbf29ce484222325)
    }
    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
    fn write_u8(&mut self, v: u8) {
        self.write_bytes(&[v]);
    }
    fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }
    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }
    fn write_str(&mut self, s: &str) {
        self.write_u64(s.len() as u64);
        self.write_bytes(s.as_bytes());
    }
    fn finish(self) -> u64 {
        self.0
    }
}
