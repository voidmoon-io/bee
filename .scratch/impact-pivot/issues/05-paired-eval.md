# Paired eval: does pivoting find impact the baseline misses?

Status: needs-triage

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
