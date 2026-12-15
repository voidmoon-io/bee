//! Context windows of the models bee knows (025 research R3), in tokens. Kept in step with
//! `metrics::pricing`, which matches the same ids.
//!
//! The table lists what a plain request may carry. Claude 4.6 and later (all of Claude 5) take
//! 1,000,000 tokens with no opt-in; earlier models, Haiku 4.5 included, take 200,000, as does a
//! Claude name whose version bee cannot read. GPT-5's 400,000 total window reserves 128,000 for
//! output/reasoning and caps prompts at 272,000 input tokens, so bee lists 272,000. Guessing low
//! only makes compaction start earlier; guessing high would send requests the provider refuses.
//!
//! A large window is not a target: `[context] working_tokens` bounds how much of it bee fills.

/// The window of Claude models before 4.6, and of one whose version bee cannot read.
const CLAUDE_WINDOW: u32 = 200_000;
/// The default window of Claude 4.6 and later.
const CLAUDE_1M_WINDOW: u32 = 1_000_000;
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

use rig_core::catalog::{Catalog, ModelSpec};

/// Look up `model_id` in Rig's built-in model catalog when it carries an explicit vendor prefix.
///
/// `mock/` and bare `openai-compat/<model>` names (local Ollama, vLLM, etc.) are skipped
/// deliberately because their limits and pricing cannot be guessed from a bare local model name.
/// Routed `openai-compat/<vendor>/<model>` slugs (such as OpenRouter's
/// `deepseek/deepseek-v4.1-flash-1214`) resolve against Rig's `openrouter/` catalog first and then
/// the upstream `<vendor>/<model>` directly. Bee's `gemini/` prefix maps to Rig's `gcp.gemini`
/// catalog vendor.
pub(crate) fn catalog_spec(model_id: &str) -> Option<&'static ModelSpec> {
    let (vendor, rest) = model_id.split_once('/')?;
    if vendor == "mock" || rest.is_empty() {
        return None;
    }
    let catalog = Catalog::builtin();
    if vendor == "openai-compat" {
        if !rest.contains('/') {
            return None;
        }
        return resolve_with_date_fallback(catalog, &format!("openrouter/{rest}"))
            .or_else(|| resolve_with_date_fallback(catalog, rest));
    }
    if vendor == "gemini" {
        return resolve_with_date_fallback(catalog, &format!("gcp.gemini/{rest}"));
    }
    resolve_with_date_fallback(catalog, model_id)
}

/// Resolve `id` in `catalog`, falling back to the base model name when `id` carries a trailing
/// numeric date snapshot suffix (`-MMDD`, `-YYYYMMDD`, or `-YYYY-MM-DD`, e.g.
/// `deepseek-v4.1-flash-1214` → `deepseek-v4.1-flash`).
fn resolve_with_date_fallback(catalog: &'static Catalog, id: &str) -> Option<&'static ModelSpec> {
    if let Ok(resolved) = catalog.resolve(id) {
        return Some(resolved.spec);
    }
    let base = strip_date_snapshot(id)?;
    catalog.resolve(base).ok().map(|r| r.spec)
}

fn strip_date_snapshot(id: &str) -> Option<&str> {
    // Only strip numeric date suffixes on the model leaf (never `:free` or other tags).
    let leaf_start = id.rfind('/').map_or(0, |i| i + 1);
    let leaf = &id[leaf_start..];
    if leaf.contains(':') {
        return None;
    }
    // `-YYYY-MM-DD` (11 bytes)
    if let Some(stem) = leaf.get(..leaf.len().saturating_sub(11)) {
        let tail = &leaf[stem.len()..];
        let b = tail.as_bytes();
        if b.len() == 11
            && b[0] == b'-'
            && b[5] == b'-'
            && b[8] == b'-'
            && b[1..5].iter().all(u8::is_ascii_digit)
            && b[6..8].iter().all(u8::is_ascii_digit)
            && b[9..11].iter().all(u8::is_ascii_digit)
            && !stem.is_empty()
        {
            return Some(&id[..leaf_start + stem.len()]);
        }
    }
    // `-YYYYMMDD` (9 bytes) or `-MMDD` (5 bytes, valid month/day)
    let (stem, digits) = leaf.rsplit_once('-')?;
    if stem.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let is_date = match digits.len() {
        8 => {
            let mm: u8 = digits[4..6].parse().ok()?;
            let dd: u8 = digits[6..8].parse().ok()?;
            (1..=12).contains(&mm) && (1..=31).contains(&dd)
        }
        4 => {
            let mm: u8 = digits[0..2].parse().ok()?;
            let dd: u8 = digits[2..4].parse().ok()?;
            (1..=12).contains(&mm) && (1..=31).contains(&dd)
        }
        _ => false,
    };
    is_date.then(|| &id[..leaf_start + stem.len()])
}

/// The `(major, minor)` version in a Claude model name: `claude-opus-5-5`, `claude-opus-4.6`,
/// `claude-3-5-sonnet-20241022`. A date snapshot is not a minor version.
fn claude_version(model: &str) -> Option<(u32, u32)> {
    let mut parts = model
        .split(['-', '.', '@', ':'])
        .skip_while(|part| part.parse::<u32>().is_err());
    let major = parts.next()?.parse().ok()?;
    let minor = parts
        .next()
        .and_then(|part| part.parse().ok())
        .filter(|minor| *minor < 100)
        .unwrap_or(0);
    (major < 100).then_some((major, minor))
}

/// The context window of `model_id` (`"<provider>/<model>"` or a bare model name), or `None` when bee
/// does not know it.
///
/// Bee's own table takes precedence (e.g. GPT-5 reserves its output partition at 272k). Models outside Bee's table fall back to Rig's
/// built-in [`Catalog`] when `model_id` carries a known `<vendor>/` prefix.
pub fn context_window(model_id: &str) -> Option<u32> {
    if model_id.starts_with("mock/") {
        return Some(MOCK_WINDOW);
    }
    let model = model_id.rsplit('/').next().unwrap_or(model_id);
    if model.starts_with("claude-") {
        return Some(match claude_version(model) {
            Some(version) if version >= (4, 6) => CLAUDE_1M_WINDOW,
            _ => CLAUDE_WINDOW,
        });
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
    catalog_spec(model_id)
        .and_then(ModelSpec::input_limit)
        .filter(|&tokens| tokens > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_windows_follow_the_version_with_or_without_a_provider_prefix() {
        for id in [
            "anthropic/claude-opus-5-5",
            "anthropic/claude-sonnet-5-5",
            "claude-haiku-5-5",
            "claude-fable-5",
            "claude-fable-5-2",
            "claude-opus-5-20260401",
            "anthropic/claude-sonnet-4-6",
            "openai-compat/anthropic/claude-opus-4.8",
        ] {
            assert_eq!(context_window(id), Some(1_000_000), "{id}");
        }
        for id in [
            "claude-haiku-4-5",
            "claude-haiku-4-5-20251001",
            "openai-compat/claude-haiku-4-5",
            "claude-sonnet-4-20250514",
            "claude-opus-4-5@20251101",
            "claude-3-5-sonnet-20241022",
            "claude-next",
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

    #[test]
    fn rig_catalog_fallback_covers_other_known_vendors_without_overriding_bee_defaults() {
        // Bee's own table stays primary.
        assert_eq!(context_window("anthropic/claude-haiku-4-5"), Some(200_000));
        assert_eq!(context_window("openai/gpt-5"), Some(272_000));
        // Models outside Bee's table resolve through Rig's built-in catalog.
        assert!(context_window("deepseek/deepseek-v4-pro").is_some_and(|n| n > 0));
        assert!(context_window("mistral/codestral-latest").is_some_and(|n| n > 0));
        assert!(context_window("openrouter/aion-labs/aion-2.0").is_some_and(|n| n > 0));
        // Zero-context image models in the catalog are ignored.
        assert_eq!(context_window("openai/chatgpt-image-latest"), None);
        // Routed `openai-compat/<vendor>/<model>` (e.g. OpenRouter) resolves through Rig's catalog,
        // including newer `-MMDD` date snapshots, while bare local names stay `None`.
        assert!(
            context_window("openai-compat/deepseek/deepseek-v4.1-flash-1214")
                .is_some_and(|n| n >= 128_000)
        );
        assert!(
            context_window("openai-compat/deepseek/deepseek-v4-pro").is_some_and(|n| n >= 128_000)
        );
        assert_eq!(context_window("openai-compat/qwen2.5-coder"), None);
    }
}
