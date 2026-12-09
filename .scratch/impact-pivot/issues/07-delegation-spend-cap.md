# Spend cap per delegation (USD)

Status: done (merged in PR #82, commit `7574b7b`)

## Problem

Subagent budgets today are counted only in turns (`delegate::Budget`, the shared turn budget).
Cost in dollars is computed after the fact in metrics (`cost_usd`). For the pivot work the
operator wants about **$10 per subagent**. Turns are a poor stand-in for that, because one
`ask_model` call to three models can cost more than many turns.

## Change

- An agent definition gets `max-spend-usd`, with a default from user config (`[delegation]
  max_spend_usd = 10.0`). The operator's ceiling always wins over what a definition asks for.
- Each model call made inside the delegation adds its cost to a running total. That includes
  the child's own turns and every `ask_model` call it makes.
- Where the cost comes from, in order:
  1. The cost OpenRouter reports for the request, if it returns one (verify the usage-accounting
     field before relying on it).
  2. Otherwise bee's pricing table (`src/metrics/pricing.rs`). OpenRouter models will need to be
     added to it.
  3. If the price is unknown, count the request as unpriced. Allow it only up to a token cap,
     and report it plainly. Never treat it as free.
- Before each request, estimate its cost. If the estimate would take the total past the cap, end
  the child as "cut short: spend cap reached", with its partial report, the same way the
  shared-turn cutoff works (`src/delegate.rs:1340`).
- The delegation record shows how much was spent and where it went (turns, plus `ask_model`
  per alias).

## Acceptance

- Mock provider with a known price: a child is cut short when the next request would cross the
  cap, and its partial report still comes back.
- An unpriced model is reported as such and stopped at its token cap.
- The parent's report lists the spend of each angle.

## Comments

**2026-12-01, `feat/impact-pivot`:**
- **Config:** `[delegation] max_spend_usd` (a project layer can only lower it) and agent
  `max-spend-usd`. The lower of the two applies.
- **Enforcement:** the cap is a `SpendCap`, shared by the child's loop and its `ask_model`. When
  it is reached, the loop stops before its next turn with
  `EpisodeStatus::SpendCapReached`, which maps to `CutShort { Spend }`. The report always
  includes a `spend:` line.
- **Unpriced models** count tokens against a cap of 500k by default.
- **One call can overshoot.** The check runs before each call, against what has already been
  spent; there is no estimate of the next request's cost.
- **Not done:**
  - reading OpenRouter's reported cost;
  - adding OpenRouter models to the pricing table. Until then they count as unpriced.
