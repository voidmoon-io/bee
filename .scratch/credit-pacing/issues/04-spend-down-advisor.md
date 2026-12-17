# Spend-down advisor

Status: done (verified against main `6312f8f`, 2026-12-11)

Blocked by: 02

## Change

Write a pure `advise(pace per provider, configured models) -> Vec<Advice>` and render it under
`bee credits`.

- **Under pace** (projected unused > max($5, 10 % of allotment)): "≈$X of Anthropic credit expires
  <date>". Suggestions: a larger model on that provider (via the config's model list), queueing
  long runs, evals or batch jobs, or moving work from the tighter provider to this one.
- **Over pace**: "at the current burn, OpenAI runs out ~<date>". Suggestion: a cheaper model, or
  shifting work to the provider with headroom.
- **Final days** (≤3 days left, credit remaining): call it out, because this is the last chance to
  use it.

Advice only: nothing changes model or provider.

## Open question

Should "under pace" suggestions read the operator's typical per-session cost from the log (e.g.
"≈6 Opus sessions' worth")? It's useful but adds a heuristic. Decide before ready-for-agent.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `src/credits/advise.rs`.
