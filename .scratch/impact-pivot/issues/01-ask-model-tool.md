# `ask_model`: ask a configured model a specific question

Status: in-progress (feat/ask-model, ~/git/bee-ask-model)

## Problem

Angle agents need ideas from models other than the session's own (DeepSeek, Muse Spark, GLM).
`consult` only reaches the codex and claude CLIs, needs interactive consent and is built for
general second opinions. Subagents with `model: <alias>` run a whole agent loop, which costs too
much just to get a list of ideas.

## Change

Add a tool-less, one-shot completion to an operator-configured `[providers.<alias>]` profile.

- Arguments:
  - `models`: 1–4 aliases.
  - `question`: at most 4 KiB.
  - `evidence`: receipt or exchange ids.
- bee builds the evidence excerpts itself from those ids, bounded and framed as untrusted
  data. The model never pastes raw target bytes into the question.
- bee adds the fixed answer schema
  `[{technique, preconditions[], test, expected_signal, falsified_by}]` and validates replies
  against it.
- Calls go to the listed models concurrently. Each model's answer comes back separately, with
  `Provenance::Remote`, alongside a merged and deduplicated list showing which models proposed
  each technique.
- Only aliases listed in a user-config allowlist (e.g. `[ask_model] models = [...]`) can be
  used. A project config cannot add any; this is a data-egress grant.
- Usage is charged to the session budget and the credits log.
- Each call is journaled with the alias, the bytes sent and the hash of the excerpts.

## Acceptance

- Mock-provider tests cover: schema-invalid replies are reported, not dropped; an alias not on
  the allowlist is refused before any request; excerpts are bounded; output is framed as untrusted.
- With two mock aliases, merged ideas show which model proposed each one.

## Comments

**2026-12-01: implemented on `feat/ask-model`.**

- **Config:** `[ask_model] models = [...]` is operator-only. A project layer setting it is refused. An alias that doesn't name a `[providers.<alias>]` profile fails resolution.
- **Found and fixed on the way:** `[providers.<alias>]` profiles were parsed but never built into models outside tests. That meant `model: <alias>` in an agent definition was refused in every real session. `app::session::build` now builds them (`secondary_models`), and every entry point (run, repl, acp) passes them as `SessionSpec.models`. `Session::delegation()` offers them to subagents.
- **Evidence by receipt id:** a receipt holds a call's full result, so this covers `source_read` and `http_get` alike, with no interceptor wiring. Holding `ask_model` makes every call in the session leave a receipt (`EVIDENCE_TOOLS`) and registers `receipt_get`. Excerpt limits: 6 KiB per receipt, 24 KiB in total. `</evidence` inside the evidence is defused so the target can't close the quote early.
- **Merging:** ideas are deduplicated on normalised technique words, list every model that proposed them, and are sorted by agreement. A reply that isn't the answer shape is reported as `invalid` along with a raw excerpt. If no model's reply is usable, the result is an error.
- **Not done here:** the spend cap (07). Each answer reports `usage` and `cost_usd`, or `"unpriced"` for models missing from the pricing table (OpenRouter models mostly are). `ask_model` needs the `findings` feature; without it, the registered stub refuses.
