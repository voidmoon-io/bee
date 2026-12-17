# Credits + cache health in the REPL (`/credits`, cache-hit report)

Status: done (verified against main `6312f8f`, 2026-12-11)

Blocked by: 02 (credits part), 01 (cache part)

## Change

- `/credits` slash command in the REPL and TUI shows the `bee credits` summary from the cached
  provider data. Never blocks on network.
- An optional one-line credits hint at session start when a provider is notably off pace.
- `bee metrics` gains cache health: for each model, cache-hit % (`cache_read / (input + cache_read
  + cache_write)`), write %, and dollars saved vs no caching. Also list sessions whose hit rate is
  below 50 % after their first call. These are the ones whose prefix is unstable or that went idle
  past the 5-minute TTL.
- Measure how often REPL sessions pay a full re-write after a >5 min idle gap. If it's material,
  open a follow-up for the 1-hour cache TTL on interactive sessions.

## Baseline (2026-11-17)

`claude-opus-4-8`: 94.1 % hit / 5.2 % write. `claude-opus-5-5`: 97.7 % / 2.3 %.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `/credits` (`src/repl.rs:658`), cache health in `src/metrics/report.rs:403`.
