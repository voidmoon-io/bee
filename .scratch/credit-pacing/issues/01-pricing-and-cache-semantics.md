# Fix pricing: Claude 5 family, OpenAI models, OpenAI cache semantics

Status: done (verified against main `6312f8f`, 2026-12-11)

## Problem

- `src/metrics/pricing.rs` (`PRICING_VERSION = 2026-07-20`) has no Claude 5 entries
  (`claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`, `claude-fable-5-2`) and no OpenAI
  models. Calls to these models log `cost_usd = None`, so spend is under-reported.
- For OpenAI, rig's `input_tokens` *includes* cached tokens (`rig-core-0.40.0/src/providers/openai/completion/mod.rs:1347`).
  `usage_from_rig` (`src/provider/rig_model.rs:450`) copies it straight across. `pricing::cost` and
  `src/context/budget.rs:110` then add `cache_read_tokens` on top, which double-counts them.

## Change

- Normalise in `usage_from_rig` per provider: for OpenAI-compat,
  `input_tokens = prompt_tokens − cached_tokens`, so `Usage` always means "uncached remainder"
  (the doc comment at `src/provider.rs:154` already says so).
- Add Claude 5 and current OpenAI list prices, with per-provider cache multipliers. Take Anthropic
  prices from the `claude-api` skill or docs, never from memory. Bump `PRICING_VERSION`.
- Make an unpriced *known-provider* model visible: a warning in `bee metrics`, not a silent `None`.

## Acceptance

- Unit tests: OpenAI usage with cached tokens is priced once; context estimate is unchanged for
  Anthropic and corrected for OpenAI-compat.
- `bee metrics` over the existing log shows a cost for `claude-opus-5-5`.

## Comments

**2026-11-17:** Coded on `feat/credit-pacing`.
- The pricing table now holds a cache-read rate for each model. The Claude 5 family's discount ranges
  from 0.025× (Fable 5.2) to 0.05× (Opus/Sonnet 5.5), so one shared 0.1× multiplier is wrong.
- Haiku 5.5 switches to its higher price tier when the prompt is over 100K tokens.
- `bee metrics` re-prices old records that were logged with no cost, and warns about any Anthropic
  model that still has no price.
- `usage_from_rig` takes a `UsageShape`. OpenAI's prompt count includes cached tokens, and its
  completion count includes reasoning tokens. Both overlaps are now subtracted, so no token is
  counted twice.
- The streamed max-tokens check counts output plus reasoning.
- OpenAI price rows are still missing. They need a current price source.
- 2026-12-11 (audit against main `6312f8f`): `src/metrics/pricing.rs:72-148`; usage is normalised in `usage_from_rig` (`src/provider/rig_model.rs:1060`) for every provider instead of a `UsageShape`.
