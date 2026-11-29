//! Context windows of the models bee knows (025 research R3), in tokens. Kept in step with
//! `metrics::pricing`, which matches the same ids.
//!
//! The table is deliberately conservative. Every Claude model (including Claude 5) is listed at
//! 200,000 tokens, its standard window: a model with a larger optional window (1M) is only that
//! large when the account and request opt in, so bee assumes the smaller one and lets
//! `[context] window_tokens` raise it. Likewise GPT-5's 400,000 total window reserves 128,000 for
//! output/reasoning and caps prompts at 272,000 input tokens, so bee lists 272,000. Guessing low
//! only makes compaction start earlier; guessing high would send requests the provider refuses.

/// The standard window of every Claude model (including Claude 5).
const CLAUDE_WINDOW: u32 = 200_000;
/// OpenAI GPT-5 prompt input limit (400k total context less the 128k output/reasoning partition).
const GPT_5_WINDOW: u32 = 272_000;
/// OpenAI GPT-4.1 context window (~1,047,576 tokens, rounded down conservatively).
const GPT_4_1_WINDOW: u32 = 1_000_000;
/// OpenAI GPT-4o context window.
const GPT_4O_WINDOW: u32 = 128_000;
/// OpenAI o1 / o3 / o4-mini reasoning model context window.
const OPENAI_REASONING_WINDOW: u32 = 200_000;
/// Google Gemini 2.5 and Gemini 3 input token limit (~1,048,576 tokens, rounded down conservatively).
const GEMINI_WINDOW: u32 = 1_000_000;

/// The window the `mock` provider reports. The mock is not a real model, but giving it a window keeps
/// the unknown-window notice out of every offline run.
const MOCK_WINDOW: u32 = 200_000;

/// The context window of `model_id` (`"<provider>/<model>"` or a bare model name), or `None` when bee
/// does not know it.
pub fn context_window(model_id: &str) -> Option<u32> {
    if model_id.starts_with("mock/") {
        return Some(MOCK_WINDOW);
    }
    let model = model_id.rsplit('/').next().unwrap_or(model_id);
    if model.starts_with("claude-") {
        return Some(CLAUDE_WINDOW);
    }
    if model == "gpt-5" || model.starts_with("gpt-5-") || model.starts_with("gpt-5.") {
        return Some(GPT_5_WINDOW);
    }
    if model == "gpt-4.1" || model.starts_with("gpt-4.1-") {
        return Some(GPT_4_1_WINDOW);
    }
    if model == "gpt-4o" || model.starts_with("gpt-4o-") {
        return Some(GPT_4O_WINDOW);
    }
    if model == "o1"
        || model.starts_with("o1-")
        || model == "o3"
        || model.starts_with("o3-")
        || model == "o4-mini"
        || model.starts_with("o4-mini-")
    {
        return Some(OPENAI_REASONING_WINDOW);
    }
    if model.starts_with("gemini-2.5") || model.starts_with("gemini-3") {
        return Some(GEMINI_WINDOW);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_models_are_known_with_or_without_a_provider_prefix() {
        for id in [
            "anthropic/claude-opus-5-5",
            "anthropic/claude-sonnet-5-5",
            "claude-fable-5",
            "claude-fable-5-2",
            "claude-haiku-4-5",
            "anthropic/claude-sonnet-4-6",
            "claude-opus-4-8",
            "openai-compat/claude-haiku-4-5",
        ] {
            assert_eq!(context_window(id), Some(200_000), "{id}");
        }
    }

    #[test]
    fn openai_models_map_to_conservative_windows() {
        for id in [
            "openai/gpt-5",
            "gpt-5-mini",
            "gpt-5.2",
            "openai-compat/gpt-5-nano",
        ] {
            assert_eq!(context_window(id), Some(272_000), "{id}");
        }
        for id in ["openai/gpt-4.1", "gpt-4.1-mini", "gpt-4.1-nano"] {
            assert_eq!(context_window(id), Some(1_000_000), "{id}");
        }
        for id in ["openai/gpt-4o", "gpt-4o-mini", "gpt-4o-2024-11-20"] {
            assert_eq!(context_window(id), Some(128_000), "{id}");
        }
        for id in [
            "openai/o3",
            "o3-mini",
            "o3-pro",
            "openai/o4-mini",
            "o1",
            "o1-pro",
        ] {
            assert_eq!(context_window(id), Some(200_000), "{id}");
        }
    }

    #[test]
    fn gemini_models_map_to_one_million_window() {
        for id in [
            "gemini/gemini-2.5-pro",
            "gemini-2.5-flash",
            "gemini/gemini-3-pro",
            "gemini-3.1-pro-preview",
        ] {
            assert_eq!(context_window(id), Some(1_000_000), "{id}");
        }
    }

    #[test]
    fn the_mock_provider_has_a_window() {
        assert_eq!(context_window("mock/scripted"), Some(200_000));
    }

    #[test]
    fn an_unknown_model_is_none() {
        assert_eq!(context_window("openai-compat/llama-3.1-8b"), None);
        assert_eq!(context_window("gpt-oss"), None);
        assert_eq!(context_window("o3000"), None);
    }
}
