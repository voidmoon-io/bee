# Idle timeout on the model stream

Status: done (verified against main `6312f8f`, 2026-12-11)

## Problem

`consume_stream` (`src/repl.rs:494-535`) awaits `stream.next()` with no time limit. The working
indicator is cleared on the first event (inline spinner stops; in the TUI, `TurnDone` sets the
header to Idle, `src/tui/app.rs:832`). If the provider stalls after partial text, the turn looks
finished but never returns. New input only gets queued (`↳ queued` / "queued — sent when this turn
ends").

## Change

- Wrap each `stream.next()` in an idle timeout (configurable; default on the order of 60–120 s).
  On expiry, end the stream with a visible error naming the idle duration, and let retry policy
  decide whether to re-issue.
- Keep the model call registered as a running activity (issue 04) until the stream ends, not just
  until the first token, so a stall is visible as "streaming · 0 tokens for 45s".

## Acceptance

- Mock stream that yields one delta and then never yields again → an error after the idle timeout,
  the exchange returns, and queued input is processed.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `next_within` (`src/repl.rs:795`), `BEE_STREAM_IDLE_SECS`, tests at `repl.rs:3010-3039`. The bullet about keeping the model call visible as a running activity depends on 04 and moves there.
