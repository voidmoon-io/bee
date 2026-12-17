# `[credits]` config + `bee credits` from the local log

Status: done (verified against main `6312f8f`, 2026-12-11)

Blocked by: 01

## Change

- Add `[[credits.<provider>.grant]]` entries to the config file (`src/app/config/file.rs`): `amount_usd`,
  `granted`, `expires`, optional `observed_remaining_usd`/`observed_at` anchor, and optional `admin_key_env`.
  Grants have their own windows (e.g. Anthropic 2026-10-27 → 2026-11-30), not a calendar month.
- Add a `bee credits` subcommand (sibling of `bee metrics`, `src/app/metrics.rs`). For each
  configured provider it prints allotment, month-to-date spend, remaining, percent of the period
  elapsed vs percent spent, and projected unused at reset. `--json` prints machine output.
- In this issue spend comes from `events.jsonl` only (filter by `provider`, current period). Label
  the source `local`.
- Keep the pace math in a pure module (`src/credits.rs`) that takes `(grant, spend, now)`,
  so later issues reuse it.

## Acceptance

- Unit tests for grant windows: mid-month start, expiry at 00:00 UTC, overlapping grants, a window
  crossing a year boundary, and the observed-balance anchor.
- Unpriced calls are counted and reported ("N calls unpriced"), never silently treated as $0.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `src/credits/mod.rs`, `src/app/credits.rs`; window tests at `mod.rs:1249-1370`.
