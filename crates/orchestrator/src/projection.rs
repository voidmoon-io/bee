//! Read-only views. Projections cannot grant permissions or change execution.
#[cfg(feature = "sqlite")]
use crate::conversation::Message;
use crate::conversation::{is_content_filter_detail, StopReason, Turn, Usage};
use crate::{Event, ASSISTANT_MESSAGE, HUMAN_MESSAGE, TOOL_RESPONSE};
use std::time::Instant;

/// A payload-free view of accepted conversation entries. Watchers may coalesce
/// updates. Use the committed inbox for workflows that need every entry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Activity {
    pub position: usize,
    pub human: usize,
    pub assistant: usize,
    pub tool_responses: usize,
    pub tool_errors: usize,
    pub reminders: usize,
}
impl Activity {
    #[cfg(feature = "sqlite")]
    pub(crate) fn append(&mut self, message: &Message) {
        self.count(
            message.topic(),
            matches!(message, Message::ToolResult { is_error: true, .. }),
        );
    }
    pub(crate) fn observe(&mut self, event: &Event) {
        self.count(
            &event.topic,
            event.payload.get("is_error").and_then(|v| v.as_bool()) == Some(true),
        );
    }
    fn count(&mut self, topic: &str, error: bool) {
        self.position += 1;
        match topic {
            HUMAN_MESSAGE => self.human += 1,
            ASSISTANT_MESSAGE => self.assistant += 1,
            TOOL_RESPONSE => {
                self.tool_responses += 1;
                self.tool_errors += usize::from(error);
            }
            _ => self.reminders += 1,
        }
    }
}

pub fn stop_label(stop: &StopReason) -> &'static str {
    match stop {
        StopReason::EndTurn => "end_turn",
        StopReason::ToolUse => "tool_use",
        StopReason::MaxTokens => "max_tokens",
        StopReason::Other(_) if stop.is_refusal() => "refusal",
        StopReason::Other(_) => "other",
    }
}

/// A logical model request, after provider retries. Contains no prompts,
/// completions or provider error strings.
#[derive(Debug)]
pub struct ModelCall<'a> {
    pub model: &'a str,
    pub usage: Usage,
    pub latency_ms: u64,
    pub ttft_ms: Option<u64>,
    pub stop: &'static str,
    pub outcome: &'static str,
}
pub trait ModelObserver {
    fn observe(&self, call: ModelCall<'_>);
}

pub fn model_call(
    observer: Option<&impl ModelObserver>,
    model: &str,
    start: Instant,
    ttft_ms: Option<u64>,
    result: Result<&Turn, &str>,
) {
    let Some(observer) = observer else { return };
    let (usage, stop, outcome) = match result {
        Ok(turn) => (turn.usage.unwrap_or_default(), stop_label(&turn.stop), "ok"),
        Err(detail) => (
            Usage::default(),
            if is_content_filter_detail(detail) {
                "content_filter"
            } else {
                "error"
            },
            "error",
        ),
    };
    observer.observe(ModelCall {
        model,
        usage,
        stop,
        outcome,
        ttft_ms,
        latency_ms: start.elapsed().as_millis() as u64,
    });
}
