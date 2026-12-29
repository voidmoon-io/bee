//! The context budget and the request-size estimator (025 research R2, R3).
//!
//! bee has no tokenizer. A request's size is estimated from its bytes divided by a bytes-per-token
//! ratio that starts conservative (3.0, which over-counts English and code) and is recalibrated from
//! the size the provider reports for each request it was sent.

use super::UNTRUSTED_DATA_CLAUSE;
use super::{Attachment, Conversation, MediaKind, Message, ToolSchema, Usage};

/// The window assumed when nothing names one (R3): the smallest in the study the defaults come from,
/// and the likeliest size of an unknown local model. Too low only compacts early.
pub const DEFAULT_WINDOW: u32 = 32_000;
/// The reply reserve when the provider config sets no `max_tokens` — the adapter's own default.
pub const DEFAULT_MAX_TOKENS: u32 = 4_096;
/// The starting bytes-per-token ratio.
pub const INITIAL_RATIO: f32 = 3.0;
pub const MIN_RATIO: f32 = 2.0;
const MAX_RATIO: f32 = 6.0;
/// Bytes of framing a tool result gains on the wire beyond its content (error prefix, envelope).
const RESULT_OVERHEAD: usize = 120;
/// Pixels per vision token (`(width * height) / 750`, rounded up).
pub const IMAGE_PIXELS_PER_TOKEN: u64 = 750;
/// Fallback token estimate for an image whose dimensions cannot be parsed.
pub const IMAGE_FALLBACK_TOKENS: u32 = 1_600;
/// Token estimate per PDF page.
pub const PDF_TOKENS_PER_PAGE: u32 = 2_200;
/// Fallback token estimate for a PDF whose page count cannot be determined.
pub const PDF_FALLBACK_TOKENS: u32 = 2_200;

/// The bytes a request built from `convo` and `tools` carries, approximately: what the provider
/// adapter sends, minus its fixed JSON structure. Calibration absorbs the difference.
pub fn estimate_bytes(convo: &Conversation, tools: &[ToolSchema]) -> usize {
    let tools_bytes = serde_json::to_vec(tools).map_or(0, |v| v.len());
    let messages: usize = convo.messages.iter().map(message_bytes).sum();
    convo.system.len() + UNTRUSTED_DATA_CLAUSE.len() + tools_bytes + messages
}

/// The text bytes one message adds to a request, as [`estimate_bytes`] counts them. Multimodal
/// attachment payloads are deliberately excluded so base64 bytes never feed the text bytes-per-token
/// ratio calibration; attachments are estimated separately in tokens by [`message_media_tokens`].
pub fn message_bytes(m: &Message) -> usize {
    match m {
        Message::User { text, .. } => text.len(),
        Message::Assistant {
            text,
            tool_calls,
            reasoning,
        } => {
            text.as_ref().map_or(0, String::len)
                + tool_calls
                    .iter()
                    .map(|c| c.id.len() + c.name.len() + c.arguments.to_string().len())
                    .sum::<usize>()
                + reasoning
                    .iter()
                    .map(|r| {
                        r.text.as_ref().map_or(0, String::len)
                            + r.redacted.as_ref().map_or(0, String::len)
                    })
                    .sum::<usize>()
        }
        Message::ToolResult {
            call_id, content, ..
        } => call_id.len() + content.len() + RESULT_OVERHEAD,
    }
}

/// Estimated tokens for a single multimodal [`Attachment`], independent of base64 byte length:
/// images use `(width * height) / 750` (rounded up, min 1, fallback [`IMAGE_FALLBACK_TOKENS`]);
/// PDFs use `2200 * pages` (fallback [`PDF_FALLBACK_TOKENS`]).
pub fn attachment_tokens(a: &Attachment) -> u32 {
    match a.kind {
        MediaKind::ImagePng | MediaKind::ImageJpeg | MediaKind::ImageGif | MediaKind::ImageWebp => {
            match a.image_dimensions() {
                Some((w, h)) => {
                    let pixels = u64::from(w).saturating_mul(u64::from(h));
                    let est = pixels.div_ceil(IMAGE_PIXELS_PER_TOKEN).max(1);
                    est.min(u64::from(u32::MAX)) as u32
                }
                None => IMAGE_FALLBACK_TOKENS,
            }
        }
        MediaKind::Pdf => match a.pdf_pages() {
            Some(pages) => pages.saturating_mul(PDF_TOKENS_PER_PAGE),
            None => PDF_FALLBACK_TOKENS,
        },
    }
}

/// Total estimated media tokens carried by attachments on `m`.
pub fn message_media_tokens(m: &Message) -> u32 {
    let atts: &[Attachment] = match m {
        Message::User { attachments, .. } | Message::ToolResult { attachments, .. } => attachments,
        Message::Assistant { .. } => &[],
    };
    atts.iter()
        .map(attachment_tokens)
        .fold(0u32, u32::saturating_add)
}

/// Total estimated media tokens across all messages in `convo`.
pub fn estimate_media_tokens(convo: &Conversation) -> u32 {
    convo
        .messages
        .iter()
        .map(message_media_tokens)
        .fold(0u32, u32::saturating_add)
}

/// Total estimated input tokens for `convo` and `tools`: text bytes divided by `ratio`, plus
/// separate media attachment token estimates.
pub fn estimate_tokens(convo: &Conversation, tools: &[ToolSchema], ratio: f32) -> u32 {
    tokens(estimate_bytes(convo, tools), ratio).saturating_add(estimate_media_tokens(convo))
}

/// Bytes to estimated tokens at `ratio` bytes per token, rounded up.
pub fn tokens(bytes: usize, ratio: f32) -> u32 {
    (bytes as f64 / f64::from(ratio)).ceil() as u32
}

/// The whole input of the request `usage` bills for: uncached, read from cache and written to it.
/// `None` when the provider reported no input size.
pub fn request_tokens(usage: &Usage) -> Option<u32> {
    let total = u64::from(usage.input_tokens)
        + u64::from(usage.cache_read_tokens)
        + usage.total_cache_write_tokens();
    (total > 0).then(|| u32::try_from(total).unwrap_or(u32::MAX))
}

/// The ratio after observing that `sent_bytes` were billed as the request size in `usage`: the
/// running ratio moved halfway toward the observed one, kept within [2, 6]. A provider that reports
/// no input size leaves it as it was.
pub fn recalibrate(ratio: f32, sent_bytes: usize, usage: &Usage) -> f32 {
    let Some(observed) = request_tokens(usage).filter(|_| sent_bytes > 0) else {
        return ratio;
    };
    let seen = (sent_bytes as f64 / observed as f64) as f32;
    (0.5 * ratio + 0.5 * seen).clamp(MIN_RATIO, MAX_RATIO)
}

/// Recalibrate the text bytes-per-token `ratio`, leaving it untouched whenever the request carried
/// multimodal attachments (`media_tokens > 0`) so vision/PDF billing and base64 sizes never skew
/// text calibration.
pub fn recalibrate_text(
    ratio: f32,
    sent_text_bytes: usize,
    media_tokens: u32,
    usage: &Usage,
) -> f32 {
    if media_tokens > 0 {
        return ratio;
    }
    recalibrate(ratio, sent_text_bytes, usage)
}

/// The size of the request about to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prepared {
    pub estimate_tokens: u32,
    pub sent_bytes: usize,
    /// What a summary call made while preparing cost (FR-013): the loop adds it to the session's
    /// usage. The events themselves come from the host compaction log.
    pub summary_usage: Option<Usage>,
    /// True when `summary_usage` came from a background precomputed summary whose cost was
    /// already charged to `SpendCap` and logged under `"compaction_precompute"` (MOON-347).
    pub summary_already_billed: bool,
}

/// The request cannot be brought within the context budget (FR-002, FR-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextExhausted {
    pub detail: String,
}

pub fn prepare(
    sent_bytes: usize,
    media_tokens: u32,
    ratio: f32,
    window: u32,
    reply_reserve: u32,
    summary_usage: Option<Usage>,
    summary_already_billed: bool,
) -> Result<Prepared, ContextExhausted> {
    let estimate_tokens = tokens(sent_bytes, ratio).saturating_add(media_tokens);
    let available = window.saturating_sub(reply_reserve);
    if estimate_tokens > available {
        return Err(ContextExhausted{detail:format!("the next request is about {estimate_tokens} tokens; the context budget is {available} ({window}-token window less {reply_reserve} for the reply)")});
    }
    Ok(Prepared {
        sent_bytes,
        estimate_tokens,
        summary_usage,
        summary_already_billed,
    })
}
