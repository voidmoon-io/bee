# Provider cost fetchers (Anthropic, OpenAI) with cache + reconciliation

Status: done (verified against main `6312f8f`, 2026-12-11)

Blocked by: 02

## Change

- Anthropic: `GET /v1/organizations/cost_report` (check whether `/v1/organizations/analytics/cost`
  is GA and prefer it), `x-api-key: <admin key>`, daily buckets from period start. Amounts are
  decimal-string **cents**.
- OpenAI: `GET /v1/organization/costs?start_time=…&bucket_width=1d`, `Authorization: Bearer
  <admin key>`. Follow pagination.
- Cache responses in `$XDG_STATE_HOME/bee/credits/<provider>.json` with a fetched-at stamp (1 h
  TTL; `--refresh` forces a new fetch).
- Reconcile: provider total for days it reports + local log for later days. Show the source split
  (`provider $X through <date> + local $Y`).
- Admin keys: read in-process only. Add every configured `admin_key_env` to the scrubbed set in
  `src/sandbox.rs` (`key_vars`), with a test that the sandbox env never contains it.
- On failure (no key, 401/403, 404, network), fall back to local with a one-line reason. Never
  fail the command.

## Acceptance

- Fixture-based tests for both response shapes, including pagination and cents parsing.
- Sandbox env test for admin key scrubbing.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `src/credits/fetch.rs`; fixture tests at `:555`, `:612`, `:661`. Uses the legacy Anthropic `cost_report` endpoint.
