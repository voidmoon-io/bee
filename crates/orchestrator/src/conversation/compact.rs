//! The conversation's regions, and the edits compaction makes to them (025 research R4, R5, R7;
//! contracts/context.md).
//!
//! A conversation is a **preamble** (the first message: the task, or the REPL's first user message),
//! then a **head** of at most two messages bee inserted (a summary, a removal marker), then **turns**.
//! A turn is one `Assistant` message with everything after it up to the next one: its tool results,
//! and any notes, steering or user messages. The newest turns are the **recent window**; the turns
//! between the head and the window are the **middle**, the only place compaction edits.
//!
//! The head is known by position, from the count the context manager keeps, never by its text: a
//! person in the REPL can type anything, including text that looks like bee's (analysis U2).

use super::{Conversation, Message, Provenance, ToolCall};
use serde::{Deserialize, Serialize};

use super::budget;

/// The most denials a stub lists before "and N more".
pub const MAX_DENIALS: usize = 5;
/// The original result prefix retained for a later summary call. Captured when the call completes,
/// before output capping or any compaction can replace it.
pub const RESULT_PREVIEW_BYTES: usize = 2048;

/// How a call ended, as a stub states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteOutcome {
    Ok,
    Error,
    TimedOut,
    Denied,
    RefusedByHook,
    NotRun,
}

impl NoteOutcome {
    pub fn word(self) -> &'static str {
        match self {
            NoteOutcome::Ok => "ok",
            NoteOutcome::Error => "error",
            NoteOutcome::TimedOut => "timed out",
            NoteOutcome::Denied => "denied",
            NoteOutcome::RefusedByHook => "refused by hook",
            NoteOutcome::NotRun => "not run",
        }
    }
}

/// What a stub needs to know about a call, recorded when its result is pushed (R5): the message
/// itself carries no audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallNote {
    pub tool: String,
    pub args_short: String,
    pub outcome: NoteOutcome,
    pub original_bytes: usize,
    pub denials: Vec<String>,
    /// The harness-issued evidence receipt for the result, when one was recorded: the stub names it
    /// so the model can re-read an elided result with `receipt_get` instead of citing it blind.
    pub receipt: Option<String>,
    /// For a `task` call, the report's first line (`subagent 'x' — CUT SHORT: …`): how the
    /// subagent ended must outlive its report, or an elided cut-short reads as a bare error (#201).
    pub headline: Option<String>,
    /// Original result prefix for the summary model. The live conversation may later be capped or
    /// elided, but that must not starve the summarizer of the evidence it is meant to retain.
    pub result_preview: String,
}

pub struct Evidence<'a> {
    pub content: &'a str,
    pub original_bytes: usize,
    pub state: NoteOutcome,
    pub receipt: Option<String>,
    pub denials: Vec<String>,
}
pub trait Observe {
    fn evidence(&self) -> Evidence<'_>;
}
impl CallNote {
    /// The note for a call that ran, or was refused before running.
    pub fn from_outcome(call: &ToolCall, outcome: &impl Observe) -> CallNote {
        let Evidence {
            content,
            original_bytes,
            state,
            receipt,
            denials,
        } = outcome.evidence();
        CallNote {
            tool: call.name.clone(),
            args_short: args_short(call),
            outcome: state,
            original_bytes,
            denials: cap_denials(denials),
            receipt: receipt.or_else(|| receipt_in(content)),
            headline: (call.name == "task").then(|| headline(content)).flatten(),
            result_preview: result_preview(content),
        }
    }
    /// The note for a call that was never run (025 FR-034).
    pub fn not_run(call: &ToolCall) -> CallNote {
        CallNote {
            tool: call.name.clone(),
            args_short: args_short(call),
            outcome: NoteOutcome::NotRun,
            original_bytes: 0,
            denials: Vec::new(),
            receipt: None,
            headline: None,
            result_preview: String::new(),
        }
    }

    /// A note from the message alone, for a result pushed without one.
    pub fn from_message(
        name: &str,
        content: &str,
        is_error: bool,
        attachments: &[super::Attachment],
    ) -> CallNote {
        let att_bytes: usize = attachments.iter().map(|a| a.byte_len).sum();
        CallNote {
            tool: name.to_string(),
            args_short: String::new(),
            outcome: if is_error {
                NoteOutcome::Error
            } else {
                NoteOutcome::Ok
            },
            original_bytes: content.len().saturating_add(att_bytes),
            denials: Vec::new(),
            receipt: receipt_in(content),
            headline: (name == "task").then(|| headline(content)).flatten(),
            result_preview: result_preview(content),
        }
    }

    /// How the call ended, in the stub's words.
    pub fn stub_outcome(&self) -> &'static str {
        self.outcome.word()
    }

    /// The text that replaces an elided result (contracts/context.md "Stub").
    pub fn stub(&self) -> String {
        let denials = if self.denials.is_empty() {
            String::new()
        } else {
            format!("; denied: {}", self.denials.join("; "))
        };
        let headline = match &self.headline {
            Some(h) => format!("; report began: {h}"),
            None => String::new(),
        };
        let receipt = match &self.receipt {
            Some(id) => format!("; receipt {id} (re-read with receipt_get before citing it)"),
            None => String::new(),
        };
        format!(
            "[bee: result elided to save context] {}({}) → {}, {} bytes{denials}{headline}{receipt}",
            self.tool,
            self.args_short,
            self.outcome.word(),
            self.original_bytes
        )
    }
}

fn result_preview(content: &str) -> String {
    content[..content.floor_char_boundary(RESULT_PREVIEW_BYTES)].to_string()
}

/// The most bytes of a report's first line a stub keeps.
pub const MAX_HEADLINE: usize = 240;

/// The first non-empty line of `content` after any receipt banner, made one safe line and capped.
pub fn headline(content: &str) -> Option<String> {
    let body = match receipt_in(content) {
        Some(_) => content.split_once('\n').map_or("", |(_, rest)| rest),
        None => content,
    };
    let line = body.lines().map(str::trim).find(|l| !l.is_empty())?;
    let clean: String = line
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    Some(one_line(&clean, MAX_HEADLINE))
}

/// The most bytes of a denied target a note keeps: a path a tool child chose to open, or a host it
/// asked the proxy for.
pub const MAX_DENIAL_TARGET: usize = 160;

/// The most bytes of a refused HTTP method a note keeps.
pub const MAX_DENIAL_METHOD: usize = 16;

/// Untrusted text as one bounded line: control, bidi and invisible characters are escaped
/// ([`bee_core::safe_text::safe_line`]) and the result is cut to `max` bytes. A tool child picks
/// the paths it is denied and a subagent's target picks how a report begins, so neither may start a
/// line of its own in text bee writes in its own voice (a stub, a `[bee]` note).
pub fn one_line(s: &str, max: usize) -> String {
    let clean = bee_core::safe_text::safe_line(s);
    let cut = clean.floor_char_boundary(max);
    if cut < clean.len() {
        format!("{}…", &clean[..cut])
    } else {
        clean.into_owned()
    }
}

/// The receipt id in a result's leading `[Bee receipt: <id>; …]` banner, if it has one. Only a
/// `sha256:` id of hex digits is taken, so text that merely looks like a banner names nothing odd.
pub fn receipt_in(content: &str) -> Option<String> {
    let rest = content.strip_prefix("[Bee receipt: ")?;
    let id = &rest[..rest.find([';', ']'])?];
    let hex = id.strip_prefix("sha256:")?;
    (!hex.is_empty() && hex.len() <= 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| id.to_string())
}

pub fn cap_denials(mut d: Vec<String>) -> Vec<String> {
    if d.len() > MAX_DENIALS {
        let more = d.len() - MAX_DENIALS;
        d.truncate(MAX_DENIALS);
        d.push(format!("and {more} more"));
    }
    d
}

/// The call's arguments, cut to 80 characters.
fn args_short(call: &ToolCall) -> String {
    let full = call.arguments.to_string();
    if full.chars().count() > 80 {
        let cut: String = full.chars().take(80).collect();
        format!("{cut}…")
    } else {
        full
    }
}

/// The text of the marker left where turns were removed (contracts/context.md).
pub fn removal_marker(n: u32) -> String {
    format!("[bee] {n} earlier turns were removed to fit the context budget; their record is kept.")
}

/// One turn: `messages[start..end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnSpan {
    pub start: usize,
    pub end: usize,
}

/// The turns of `convo.messages[from..]`. Each begins at an `Assistant` message, except that anything
/// before the first one (a note, a steering line) belongs to the first turn.
pub fn segment(convo: &Conversation, from: usize) -> Vec<TurnSpan> {
    let len = convo.messages.len();
    if from >= len {
        return Vec::new();
    }
    let mut starts = vec![from];
    let mut seen = false;
    for (i, m) in convo.messages.iter().enumerate().skip(from) {
        if matches!(m, Message::Assistant { .. }) {
            if seen && i > from {
                starts.push(i);
            }
            seen = true;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(k, &start)| TurnSpan {
            start,
            end: starts.get(k + 1).copied().unwrap_or(len),
        })
        .collect()
}

/// The text bytes `span` adds to a request.
pub fn span_bytes(convo: &Conversation, span: TurnSpan) -> usize {
    convo.messages[span.start..span.end]
        .iter()
        .map(budget::message_bytes)
        .sum()
}

/// The media attachment tokens `span` adds to a request.
pub fn span_media_tokens(convo: &Conversation, span: TurnSpan) -> u32 {
    convo.messages[span.start..span.end]
        .iter()
        .map(budget::message_media_tokens)
        .fold(0u32, u32::saturating_add)
}

/// The total estimated tokens (text + media attachments) `span` adds to a request.
pub fn span_tokens(convo: &Conversation, span: TurnSpan, ratio: f32) -> u32 {
    budget::tokens(span_bytes(convo, span), ratio).saturating_add(span_media_tokens(convo, span))
}

/// The index into `spans` where the recent window begins: the newest turns that fit within `share` of
/// `budget_tokens`, never fewer than two (R4). Everything since the last `Assistant` is the last span,
/// so it is always inside.
pub fn recent_start(
    convo: &Conversation,
    spans: &[TurnSpan],
    ratio: f32,
    budget_tokens: u32,
    share: f32,
) -> usize {
    let room = (f64::from(budget_tokens) * f64::from(share)) as u64;
    let mut kept = 0usize;
    let mut used = 0u64;
    for span in spans.iter().rev() {
        let size = u64::from(span_tokens(convo, *span, ratio));
        if kept < 2 || used + size <= room {
            used += size;
            kept += 1;
        } else {
            break;
        }
    }
    spans.len() - kept
}

/// About how many tokens [`elide`] would free from `messages[from..to]` if it had no target.
pub fn elidable_tokens(
    convo: &Conversation,
    notes: &std::collections::HashMap<String, CallNote>,
    from: usize,
    to: usize,
    bulky_bytes: usize,
    ratio: f32,
) -> u32 {
    let (mut bytes, mut media) = (0usize, 0u32);
    for m in &convo.messages[from..to] {
        media = media.saturating_add(budget::message_media_tokens(m));
        if let Message::ToolResult {
            call_id,
            name,
            content,
            is_error,
            attachments,
            ..
        } = m
        {
            if content.len() > bulky_bytes {
                let stub = match notes.get(call_id.as_str()) {
                    Some(n) => n.stub(),
                    None => CallNote::from_message(name, content, *is_error, attachments).stub(),
                };
                bytes += content.len().saturating_sub(stub.len());
            }
        }
    }
    budget::tokens(bytes, ratio).saturating_add(media)
}

/// Replace bulky tool results and old attachments in `messages[from..to]` with stubs, oldest first,
/// until the estimated token count (`tokens(text_bytes, ratio) + media_tokens`, kept up to date
/// here) is at most `target_tokens`. Returns how many items were elided.
#[allow(clippy::too_many_arguments)]
pub fn elide(
    convo: &mut Conversation,
    notes: &std::collections::HashMap<String, CallNote>,
    from: usize,
    to: usize,
    bulky_bytes: usize,
    ratio: f32,
    text_bytes: &mut usize,
    media_tokens: &mut u32,
    target_tokens: u32,
) -> u32 {
    let mut items = 0;
    for m in &mut convo.messages[from..to] {
        let current = budget::tokens(*text_bytes, ratio).saturating_add(*media_tokens);
        if current <= target_tokens {
            break;
        }
        match m {
            Message::ToolResult {
                call_id,
                name,
                content,
                is_error,
                provenance,
                attachments,
            } => {
                if content.len() <= bulky_bytes && attachments.is_empty() {
                    continue;
                }
                let dropped_media: u32 = attachments
                    .iter()
                    .map(budget::attachment_tokens)
                    .fold(0u32, u32::saturating_add);
                let stub = match notes.get(call_id.as_str()) {
                    Some(n) => n.stub(),
                    None => CallNote::from_message(name, content, *is_error, attachments).stub(),
                };
                *text_bytes = text_bytes.saturating_sub(content.len()) + stub.len();
                *media_tokens = media_tokens.saturating_sub(dropped_media);
                *content = stub;
                *provenance = Provenance::Harness;
                attachments.clear();
                items += 1;
            }
            Message::User { text, attachments } if !attachments.is_empty() => {
                let dropped_media: u32 = attachments
                    .iter()
                    .map(budget::attachment_tokens)
                    .fold(0u32, u32::saturating_add);
                let summary: Vec<String> = attachments
                    .iter()
                    .map(|a| {
                        format!(
                            "{} ({}, {} bytes)",
                            a.kind.mime_type(),
                            a.name.as_deref().unwrap_or("unnamed"),
                            a.byte_len
                        )
                    })
                    .collect();
                let note = format!(
                    "[bee: attachment elided to save context: {}]",
                    summary.join(", ")
                );
                let old_len = text.len();
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&note);
                *text_bytes = text_bytes.saturating_sub(old_len) + text.len();
                *media_tokens = media_tokens.saturating_sub(dropped_media);
                attachments.clear();
                items += 1;
            }
            _ => {}
        }
    }
    items
}
