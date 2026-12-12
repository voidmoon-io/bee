# Paired eval: does pivoting find impact the baseline misses?

Status: done (runner merged in PR #82, commit `7574b7b`); live run outstanding

## Change

Use the software-factory evaluator (`.scratch/software-factory/`):

- Fixtures where the obvious attack's impact is blocked but another path exists (CSP plus a
  JSONP gadget; a traversal filter plus a double-encoding gap; an SSRF allowlist plus an
  open redirect).
- Controls where no other path exists.
- Compare baseline vs. the pivot skill on a frozen holdout.

## Measure

- Impact proven (02) on fixtures that have another path.
- Invented impact on the controls must be zero.
- Cost per proven impact, split between `ask_model` spend and turn spend.
- How much each model contributed: the share of tested ideas that came from each alias.

## Comments

**2026-12-01:** the runner is in `../eval/`.
- **Mock pipeline check passes on bee-build:** 12 runs, and the candidate delegates to
  `pivot-blocker` through a real session.
- **The live run is not done.** It needs the OpenRouter key and spend approval.
- 2026-12-11 (audit against main `6312f8f`): The runner and fixtures are in; the measured paired run has not happened.
