//! Resolve provider context windows for the orchestrator estimator.
use crate::provider::limits;
#[cfg(test)]
use crate::provider::{Attachment, Conversation, MediaKind, Message, Usage};
pub use bee_orchestrator::conversation::budget::*;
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
