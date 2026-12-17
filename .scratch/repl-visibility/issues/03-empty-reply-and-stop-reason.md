# Empty and reasoning-only replies; keep the real stop reason

Status: done

## Problem

Most likely cause of "swallowed" turns:

- `src/provider/rig_model.rs:162` — `Ok(_) => {}` drops reasoning/thinking stream items (and
  partial tool-call deltas and provider-native items).
- `src/provider/rig_model.rs:178` — streaming sets `stop` to `EndTurn` whenever there are no tool
  calls, so `max_tokens` / `length` is lost. Only the non-streaming `to_turn` maps it.
- `src/repl.rs:862` — any turn with no tool calls is treated as done (`Responded`); empty
  `turn.text` is not checked.
- `src/repl.rs:530` — a stream that ends with no `Done` event becomes `Turn::text("")` silently.

Scenario: adaptive thinking (`src/config.rs:69`) or a reasoning model over an OpenAI-compatible
endpoint (DeepSeek) spends the output budget reasoning. Result: no text, no error, `Responded`.

## Change

1. Map the provider's real finish reason in `map_rig_stream` (from the `Final` response) instead of
   inferring it from tool calls.
2. In `run_exchange`, when a no-tool turn has empty text, emit an info/warn line:
   `model returned no text (stop=<reason>, <n> reasoning tokens)`. If `stop` is max-tokens, say so
   and suggest the budget knob.
3. Treat "stream ended without `Done`" as an error, not an empty turn.
4. Optional, behind a display setting: surface reasoning deltas as a dim, collapsible block so the
   user can see the model was working. At minimum, count reasoning tokens into the footer
   (issue 01).

## Acceptance

- Mock stream with only reasoning items → info line names the stop reason; footer shows reasoning
  tokens.
- Mock stream with `max_tokens` finish → `StopReason` is not `EndTurn`.
- Mock stream that ends without `Done` → error line.

## Comments

- 2026-11-04: Implemented on branch `feat/repl-visibility` (worktree `~/git/bee-vis`, uncommitted), together with issues 01–03. See that branch's diff for details.
- Rig 0.40 parses the finish reason on streams but does not expose it, so a streamed stop is *inferred*: `MaxTokens` when `output_tokens >= max_tokens` with no tool calls (`streamed_stop` in `rig_model.rs`). Revisit once Rig exposes it. Reasoning is forwarded as a display-only `StreamEvent::Reasoning` and counted in chars; item 4 (show reasoning as a dim block) is not done.
- 2026-11-04: Merged in PR #52 (4a98ee3).
