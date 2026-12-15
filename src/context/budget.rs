//! The context budget and the request-size estimator (025 research R2, R3).
//!
//! bee has no tokenizer. A request's size is estimated from its bytes divided by a bytes-per-token
//! ratio that starts conservative (3.0, which over-counts English and code) and is recalibrated from
//! the size the provider reports for each request it was sent.

use crate::provider::framing::UNTRUSTED_DATA_CLAUSE;
use crate::provider::{limits, Attachment, Conversation, MediaKind, Message, ToolSchema, Usage};

/// The window assumed when nothing names one (R3): the smallest in the study the defaults come from,
/// and the likeliest size of an unknown local model. Too low only compacts early.
pub const DEFAULT_WINDOW: u32 = 32_000;
/// The reply reserve when the provider config sets no `max_tokens` — the adapter's own default.
pub const DEFAULT_MAX_TOKENS: u32 = 4_096;
/// The starting bytes-per-token ratio.
pub const INITIAL_RATIO: f32 = 3.0;
pub(crate) const MIN_RATIO: f32 = 2.0;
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

/// Where a session's window came from, in precedence order (contracts/config.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowSource {
    /// `[context] window_tokens` (scenario, project or user config).
    Config,
    /// `[provider] context_window`.
    ProviderFile,
    /// bee's table of known models.
    Table,
    /// Nothing named one: [`DEFAULT_WINDOW`].
    Default,
}

/// How many input tokens one request may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextBudget {
    /// The model's context window, in tokens.
    pub window: u32,
    /// Room kept for the reply: `max_tokens` plus a 2% margin for estimation error.
    pub reply_reserve: u32,
    pub source: WindowSource,
}

impl ContextBudget {
    /// The window, from the first source that names one.
    pub fn new(
        model_id: &str,
        config_window: Option<u32>,
        provider_window: Option<u32>,
        max_tokens: u32,
    ) -> ContextBudget {
        let (window, source) = if let Some(w) = config_window {
            (w, WindowSource::Config)
        } else if let Some(w) = provider_window {
            (w, WindowSource::ProviderFile)
        } else if let Some(w) = limits::context_window(model_id) {
            (w, WindowSource::Table)
        } else {
            (DEFAULT_WINDOW, WindowSource::Default)
        };
        ContextBudget {
            window,
            reply_reserve: max_tokens.saturating_add(window / 50),
            source,
        }
    }

    /// The input tokens one request may carry.
    pub fn tokens(&self) -> u32 {
        self.window.saturating_sub(self.reply_reserve)
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_comes_from_the_first_source_that_names_one() {
        let b = ContextBudget::new(
            "anthropic/claude-sonnet-4-6",
            Some(50_000),
            Some(80_000),
            4096,
        );
        assert_eq!((b.window, b.source), (50_000, WindowSource::Config));
        let b = ContextBudget::new("anthropic/claude-sonnet-4-6", None, Some(80_000), 4096);
        assert_eq!((b.window, b.source), (80_000, WindowSource::ProviderFile));
        let b = ContextBudget::new("anthropic/claude-sonnet-4-6", None, None, 4096);
        assert_eq!((b.window, b.source), (1_000_000, WindowSource::Table));
        let b = ContextBudget::new("openai-compat/local", None, None, 4096);
        assert_eq!(
            (b.window, b.source),
            (DEFAULT_WINDOW, WindowSource::Default)
        );
    }

    #[test]
    fn the_reply_reserve_is_max_tokens_plus_two_percent() {
        let b = ContextBudget::new("x", Some(100_000), None, 4096);
        assert_eq!(b.reply_reserve, 4096 + 2000);
        assert_eq!(b.tokens(), 100_000 - 6096);
    }

    #[test]
    fn recalibration_moves_toward_the_observed_ratio_and_stays_clamped() {
        let usage = Usage {
            input_tokens: 1000,
            ..Default::default()
        };
        // 4000 bytes billed as 1000 tokens: 4 bytes/token observed; halfway from 3 is 3.5.
        assert_eq!(recalibrate(3.0, 4000, &usage), 3.5);
        // Absurd observations are clamped.
        assert_eq!(recalibrate(3.0, 100_000, &usage), 6.0);
        assert_eq!(recalibrate(3.0, 10, &usage), 2.0);
        // No reported size: unchanged.
        assert_eq!(recalibrate(3.0, 4000, &Usage::default()), 3.0);
    }

    #[test]
    fn cache_tokens_count_toward_the_observed_size() {
        let usage = Usage {
            input_tokens: 200,
            cache_read_tokens: 600,
            cache_write_tokens: 200,
            ..Default::default()
        };
        assert_eq!(recalibrate(3.0, 4000, &usage), 3.5);
    }

    #[test]
    fn media_tokens_are_estimated_separately_and_never_feed_text_bytes_or_ratio() {
        use crate::provider::media::base64_encode;

        // 1500x750 PNG -> (1500 * 750) / 750 = 1500 tokens.
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1500u32.to_be_bytes());
        png.extend_from_slice(&750u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);
        // Pad with 60 KiB of synthetic image data (80 KiB base64) to prove byte length is ignored.
        png.resize(60_000, 0xAB);
        let img = Attachment {
            kind: MediaKind::ImagePng,
            data_base64: base64_encode(&png),
            byte_len: png.len(),
            name: Some("big.png".into()),
        };
        assert_eq!(attachment_tokens(&img), 1500);

        // Unknown-dimension image uses IMAGE_FALLBACK_TOKENS.
        let opaque_img = Attachment {
            kind: MediaKind::ImagePng,
            data_base64: base64_encode(b"not-a-valid-ihdr"),
            byte_len: 16,
            name: None,
        };
        assert_eq!(attachment_tokens(&opaque_img), IMAGE_FALLBACK_TOKENS);

        // 3-page PDF -> 3 * 2200 = 6600 tokens.
        let pdf_bytes = b"%PDF-1.4\n/Type /Page\n/Type /Page\n/Type /Page\n";
        let pdf = Attachment {
            kind: MediaKind::Pdf,
            data_base64: base64_encode(pdf_bytes),
            byte_len: pdf_bytes.len(),
            name: Some("doc.pdf".into()),
        };
        assert_eq!(attachment_tokens(&pdf), 6_600);

        // Unknown-page PDF uses PDF_FALLBACK_TOKENS.
        let opaque_pdf = Attachment {
            kind: MediaKind::Pdf,
            data_base64: base64_encode(b"%PDF-1.7\n%compressed\n"),
            byte_len: 21,
            name: None,
        };
        assert_eq!(attachment_tokens(&opaque_pdf), PDF_FALLBACK_TOKENS);

        let text_only = Conversation {
            system: "sys".into(),
            messages: vec![Message::User {
                text: "look".into(),
                attachments: Vec::new(),
            }],
        };
        let with_media = Conversation {
            system: "sys".into(),
            messages: vec![Message::User {
                text: "look".into(),
                attachments: vec![img, pdf],
            }],
        };
        assert_eq!(
            estimate_bytes(&text_only, &[]),
            estimate_bytes(&with_media, &[]),
            "base64 payload must not contribute to text byte count"
        );
        assert_eq!(estimate_media_tokens(&with_media), 1500 + 6600);
        assert_eq!(
            estimate_tokens(&with_media, &[], INITIAL_RATIO),
            estimate_tokens(&text_only, &[], INITIAL_RATIO) + 1500 + 6600
        );

        // Multimodal turns leave the text bytes-per-token ratio untouched.
        let usage = Usage {
            input_tokens: 9_000,
            ..Default::default()
        };
        assert_eq!(
            recalibrate_text(3.0, estimate_bytes(&with_media, &[]), 8_100, &usage),
            3.0
        );
    }
}
