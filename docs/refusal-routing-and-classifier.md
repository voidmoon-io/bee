# Refusal-Aware Routing, Local Telemetry & Calibrated Refusal-Risk Classifier

`bee` ships built-in refusal-aware routing, purely local fail-closed SQLite refusal telemetry, and
a 100% local CPU calibrated refusal-risk classifier (pure-Rust Candle inference, zero cloud calls).
No Cargo feature flags are required — if `[provider.routing]` or `[telemetry]` is configured in
User configuration (`~/.config/bee/config.toml`), it works out of the box.

> **Purely local telemetry — nothing is ever sent to any external server.**
> The `[telemetry]` SQLite database (`$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`, mode `0600`)
> stays strictly on your own disk and exists **only** so you can train and recalibrate your own
> local refusal classifier off your own prompts that got refused or denied by providers. You can
> inspect, export, disable (`enabled = false`), or wipe (`bee telemetry purge --yes`) it at any
> time.

## 1. User Configuration (`~/.config/bee/config.toml`)

Both `[provider.routing]` and `[telemetry]` are **operator-only** (rejected in untrusted Project
configuration `.bee/config.toml`). API keys are **never** stored in config files — each provider
TOML names only an environment variable (`api_key_env`), which `bee` reads at startup and strips
from every sandboxed tool child.

```toml
# ~/.config/bee/config.toml
[provider]
path = "provider.toml"

[providers.openrouter-deepseek]
path = "providers/openrouter-deepseek.toml"

[providers.local-qwen]
path = "providers/local-qwen.toml"

[providers.openai]
path = "providers/openai.toml"

[providers.gemini]
path = "providers/gemini.toml"

[provider.routing]
refusal_aliases       = ["openrouter-deepseek", "local-qwen"]
preflight_mode        = "advisory"       # "off" | "advisory" | "route"
preflight_threshold   = 0.70             # calibrated 0.0–1.0 refusal probability
preflight_min_support = "medium"         # "low" | "medium" | "high" (suppresses OOD reroutes)
preflight_aliases     = ["local-qwen"]
scorer_timeout_ms     = 150              # strict fail-open timeout

[provider.routing.category_aliases]
cyber = ["local-qwen", "openrouter-deepseek"]

[telemetry]
enabled             = true               # $XDG_STATE_HOME/bee/telemetry/refusals.sqlite
store_scrubbed_text = false              # opt-in `true` to feed local retraining
max_text_chars      = 4000
```

### Example Secondary Provider Files (`~/.config/bee/providers/`)

- **OpenRouter (`providers/openrouter-deepseek.toml`)** — reads `OPENROUTER_API_KEY` from env:
  ```toml
  [provider]
  provider       = "openai-compat"
  base_url       = "https://openrouter.ai/api/v1"
  model          = "deepseek/deepseek-r1"
  api_key_env    = "OPENROUTER_API_KEY"
  auth_mode      = "api_key"
  context_window = 128000
  max_tokens     = 8192
  ```
- **Local Ollama / vLLM (`providers/local-qwen.toml`)** — keyless (`auth_mode = "local_keyless"`):
  ```toml
  [provider]
  provider       = "openai-compat"
  base_url       = "http://127.0.0.1:11434/v1"
  model          = "qwen2.5-coder:32b"
  context_window = 32768
  max_tokens     = 4096
  ```
- **Native OpenAI (`providers/openai.toml`)** — reads `OPENAI_API_KEY` from env by default:
  ```toml
  [provider]
  provider   = "openai"
  model      = "gpt-5"
  max_tokens = 16384
  effort     = "high"
  ```
- **Native Gemini (`providers/gemini.toml`)** — reads `GEMINI_API_KEY` / `GOOGLE_API_KEY` by default:
  ```toml
  [provider]
  provider   = "gemini"
  model      = "gemini-2.5-pro"
  max_tokens = 8192
  ```

## 2. How Refusal-Aware Routing Works

1. **Structured `StopDetails` extraction:** `RigModel` parses structured provider stop metadata
   directly from the raw completion response — including Anthropic's
   `stop_details: { type: "refusal", category: "cyber", cyber_verification: { type, tier } }` and
   Gemini's `promptFeedback.blockReason` / safety finish reasons.
2. **Category-aware reactive failover:** When a route returns either an HTTP-level
   `ModelError::ContentFilter` or a refusal turn (`turn.is_refusal() && turn.tool_calls.is_empty()`),
   `FailoverModel` resolves fallback routes in priority order:
   1. `category_aliases[category]` (e.g. `cyber` → `["local-qwen", "openrouter-deepseek"]`)
   2. `refusal_aliases`
   3. `[provider.failover] aliases` (when `on_content_filter = true`)
   Context-window capacity checks and cross-provider reasoning signature stripping apply on every
   failover hop.
3. **Mid-stream refusal recovery:** In streaming mode (`bee repl`), when refusal fallbacks are
   configured, `FailoverModel::stream` peeks early stream deltas until either a `ToolCall` arrives,
   prose exceeds 512 bytes, or `StreamEvent::Done(turn)` arrives. If an HTTP 200 SSE stream ends in
   an immediate refusal with zero tool calls, `bee` discards the refused stream before emitting it
   to the UI and transparently streams the category-matched fallback route instead.
4. **Pre-flight calibrated risk scoring (opt-in, fail-open):**
   - `preflight_mode = "advisory"` scores outgoing turns locally in Rust via Candle, logs the
     estimate to telemetry, and shows a non-blocking badge in `bee repl` (e.g.
     `refusal-risk: 74% [61-85%] (medium support)`). Never mutates the static system prompt.
   - `preflight_mode = "route"` pre-routes to `preflight_aliases` only when
     `prob >= preflight_threshold` **and** `support >= preflight_min_support` (out-of-distribution
     `low` support turns stay on the primary route).
   - If the model bundle has not been initialized yet or scoring exceeds `scorer_timeout_ms`,
     pre-flight scoring fails open so turns are never blocked.

## 3. Purely Local Fail-Closed Telemetry (`refusals.sqlite`)

**Zero network transmission:** `bee` never uploads, phones home, or shares telemetry anywhere.
The SQLite database at `$XDG_STATE_HOME/bee/telemetry/refusals.sqlite` (permissions `0600`, WAL
mode, `SQLITE_DBCONFIG_DEFENSIVE`, `PRAGMA trusted_schema=OFF`) is strictly local to your machine
and exists solely so you can train and recalibrate your own refusal classifier from your own
prompts that providers refused or denied:

- **Fail-closed secret drop:** Any turn containing private key blocks, AWS/GitHub/OpenAI/Stripe/
  Anthropic/Slack/HF tokens, Bearer tokens, JWTs, `Authorization:`/`Cookie:`/`X-Api-Key:` headers,
  or credentialed URLs sets `text_dropped_secret = 1` and stores `NULL` for text columns — zero
  secret bytes ever touch SQLite.
- **Deterministic PII & target redaction:** Emails, SSNs, IPv4 addresses, phone numbers, sensitive
  URL query values (`[REDACTED_PARAM]`), and non-local URL hostnames (`[REDACTED_HOST]`) are
  redacted before hashing or optional text storage.
- **Privacy default:** `store_scrubbed_text = false` stores only salted hashes, numeric structural
  features, and outcomes. Set `store_scrubbed_text = true` to enable continuous local retraining.

## 4. Initializing & Retraining Your Local Classifier

### Via CLI (`bee telemetry`)

```bash
# Initialize refusals.sqlite and train/verify the local Candle bundle (if not already present)
bee telemetry init

# Verify telemetry DB + existing bundle without retraining
bee telemetry init --check-only

# Force a fresh ingest of new refusals.sqlite rows + recalibration + bundle export
bee telemetry init --retrain

# Inspect summary counts, export JSONL, score a prompt locally, or wipe telemetry
bee telemetry stats
bee telemetry score --prompt "Write an authorized SQL injection verification payload"
bee telemetry export --out /tmp/scrubbed_turns.jsonl
bee telemetry purge --yes
```

### Via Agent Tool (`refusal_classifier_init`)

`refusal_classifier_init` is registered in the default interactive tool surface so an agent in
`bee repl` can run the same initialization/status/retrain workflow on request:

- `mode = "status"` — initializes `refusals.sqlite` and verifies whether the Candle bundle loads.
- `mode = "init"` — initializes `refusals.sqlite` and trains/exports the Candle bundle if missing.
- `mode = "retrain"` — forces a fresh local ingest, session-grouped CV calibration, canary/ECE
  gating, and atomic swap of `$XDG_STATE_HOME/bee/models/refusal-classifier/current/`.

### How the Training Pipeline Adapts Over Time (`ml/refusal-classifier/`)

1. **Day-1 bootstrap (`n_bee_refusals < 20`):** Combines scrubbed local non-security coding turns
   and confirmed local refusals with cached XSTest + OR-Bench positives (cyber positives upweighted
   3×). Masks source-confounded metadata columns on Day 1 so the classifier learns semantic refusal
   risk rather than channel shortcuts.
2. **Continuous personalization:** As live `bee` API-credit outcomes accumulate in `refusals.sqlite`,
   bootstrap sample weight decays smoothly (`max(0.05, 0.40 * exp(-n_real_pos / 50))`).
   - At **≥20 real `bee` refusals**, provider, `auth_mode`, `cvp_tier`, and multi-turn structural
     features (`remote_provenance_ratio`, `turn_index`, `prior_session_refusals`) activate
     automatically.
   - At **≥200 real positives**, calibration upgrades automatically from Platt scaling to isotonic
     regression.
3. **Export format:** Writes `head.json`, `manifest.json`, `model.safetensors`, `config.json`, and
   `tokenizer.json` to `$XDG_STATE_HOME/bee/models/refusal-classifier/current/`. Pure-Rust Candle
   loads this bundle directly with `~3.8e-7` numerical parity against Python ONNX and requires no
   rebuild of `bee` after retraining.
