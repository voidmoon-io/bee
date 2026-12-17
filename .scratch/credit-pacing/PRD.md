# Credit pacing: see what's left on Anthropic and OpenAI, and spend it before it expires

Status: done (verified against main `6312f8f`, 2026-12-11)

## Problem

The operator gets monthly API credits on Anthropic and OpenAI that **expire at month end**. Today
bee can't answer "how much is left, and am I on pace to use it?" So credits either go unused or
run out early.

## What the providers expose (checked 2026-11-17)

Neither provider has an API that returns a **remaining prepaid credit balance**. Both have
admin-key spend APIs:

| Provider  | Endpoint | Key | Shape |
|-----------|----------|-----|-------|
| Anthropic | `GET /v1/organizations/cost_report` (legacy). Successor: `GET /v1/organizations/analytics/cost` | `sk-ant-admin…` (Admin API key) | daily buckets, USD as decimal-string cents; Priority Tier excluded |
| OpenAI    | `GET /v1/organization/costs` | admin key (org Owner only) | daily buckets, group by `project_id` / `line_item` |

So **remaining = configured monthly allotment − month-to-date spend**. Provider spend is org-wide,
so it includes Claude Code, scripts, and other tools on the same org. That's what we want, because
the credits are org-wide too. Provider data lags, so bee's own `events.jsonl` covers the gap.

## Decisions (operator, 2026-11-17)

- **Credits expire monthly.** "Intelligent" means *spend down*: flag under-pace (credits will
  expire unused) as loudly as over-pace.
- **Advise only.** bee shows balance, pace and a recommendation. It never switches model or
  provider and never blocks a run on its own.

## Design sketch

```toml
# bee config — credits are *grants* with their own window, not a calendar month.
[[credits.anthropic.grant]]
name       = "API credit (Ultra)"
amount_usd = 200
recurring  = "monthly"            # $200 every month; next window inferred from this one
granted    = "2026-10-27"
expires    = "2026-11-30T00:00:00Z"
observed_remaining_usd = 182.06   # Console "$182.06 of $200.00", read as remaining (assumed)
observed_at            = "2026-11-17"
# covers: Agent SDK, API, Batch API, Playground, Managed Agents (per Console)
admin_key_env = "BEE_ANTHROPIC_ADMIN_KEY"   # optional; local-log-only without it

[[credits.openai.grant]]
name       = "org credit (Default org)"
amount_usd = 100
recurring  = "monthly"
renews_day = 5                    # next $100 on 2026-12-05
# First grant was prorated: Console showed "$59.00 available today" on 2026-11-17.
observed_remaining_usd = 59.00
observed_at            = "2026-11-17"
admin_key_env = "BEE_OPENAI_ADMIN_KEY"
```

The Console shows the grant as `$182.06 of $200.00`. When the operator can read the balance in the
Console, an optional `observed_remaining_usd` + `observed_at` override lets them paste it in. bee
then paces from that anchor and adds only the spend logged since `observed_at`. This is the most
accurate source, because no API exposes the balance.

- **Spend** = provider cost API for completed days + bee's local log for days the provider hasn't
  reported yet. Cache the provider answer under `$XDG_STATE_HOME/bee/credits/` (≈1 h TTL), so the
  REPL never blocks on a billing call.
- **Pace** for each grant, over its own window (`granted` → `expires`): `ideal = amount × elapsed_fraction`, `burn = spend / elapsed_days`,
  `projected_unused = allotment − (spend + burn × days_left)`.
- **Advice** (pure function, unit-testable): under pace → name the dollars that will expire and
  suggest how to use them, e.g. a bigger model on that provider, deferred long runs or evals, or
  routing work to the provider with more headroom. Over pace → name the run-out date and suggest a
  cheaper model. Advice only, never acted on.
- **Admin keys stay in the harness.** Fetching happens in the bee process, never inside the sandbox.
  The admin key env names must join the scrubbed set in `src/sandbox.rs` (`key_vars`), so an agent
  can never read an org-admin credential.

## Prompt caching audit (added 2026-11-17)

Measured from the local `events.jsonl`. Hit rate = cache-read tokens / all input tokens.

| Model | Calls | Cache hit | Cache write |
|-------|-------|-----------|-------------|
| `anthropic/claude-opus-4-8` | 181 | 94.1 % | 5.2 % |
| `anthropic/claude-opus-5-5` | 88 | 97.7 % | 2.3 % |

**Anthropic caching works.** `src/provider/rig_model.rs:230` turns on manual caching (pinning the
system prompt and tools) plus automatic caching (a moving breakpoint), and it's on by default
(`src/config.rs:141`). Gaps found:

1. **`claude-opus-5-5` is unpriced.** Its calls log `cost_usd = None`, so spend is under-counted.
   `PRICING_VERSION` is `2026-07-20` and misses the Claude 5 family. → issue 01
2. **OpenAI cached tokens get double-counted.** For OpenAI, rig sets `input_tokens = prompt_tokens`,
   which *includes* cached tokens, and sets `cached_input_tokens = cached_tokens`. bee's pricing and
   `src/context/budget.rs:110` treat `input_tokens` as the *uncached* remainder (Anthropic
   semantics) and add cache reads on top. This is latent while OpenAI is unpriced, but it's already
   inflating context-size estimates for openai-compat. → issue 01
3. **No standing visibility.** Hit rate only shows up in the per-exchange footer. → issue 05
4. **5-minute TTL in the REPL.** An idle pause of more than 5 min re-writes the whole prefix at
   1.25×. Consider the 1-hour TTL for interactive sessions once issue 05 shows how often it happens.
   → issue 05

## Out of scope

- Auto-routing or hard caps (operator chose advise-only; revisit after living with the advice).
- Scraping dashboard-session billing endpoints for a true balance.

## Issues

| # | Issue |
|---|-------|
| 01 | [Fix pricing: Claude 5 family, OpenAI models, OpenAI cache semantics](issues/01-pricing-and-cache-semantics.md) |
| 02 | [`[credits]` config + `bee credits` from the local log](issues/02-credits-command-local.md) |
| 03 | [Provider cost fetchers (Anthropic, OpenAI) with cache + reconciliation](issues/03-provider-cost-fetchers.md) |
| 04 | [Spend-down advisor](issues/04-spend-down-advisor.md) |
| 05 | [Credits + cache health in the REPL (`/credits`, cache-hit report)](issues/05-repl-credits-and-cache-health.md) |

## Comments

- 2026-12-11 (audit against main `6312f8f`): All five issues landed (PR #72, PR #96, commit `316d560`).
