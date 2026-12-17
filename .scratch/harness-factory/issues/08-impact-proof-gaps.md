# Impact proofs: check the control and the signal

Status: done

From the 07 audit. Both gaps are in code merged in #82.

## Problem

- `http_impact` (`crates/comb/src/api/impact.rs:69`) only checks that the control is a different
  exchange from the exploit. Any unrelated exchange, such as a 404 on another path, can serve as
  the control and produce `impact_supported: supported`.
- The model chooses the impact signal (`impact.rs:59`, `src/reproduction.rs:111`). Nothing stops
  it from choosing a string it sent itself in the exploit request or `plan.input`, so an endpoint
  that reflects input "proves" impact.

## Change

- `http_impact` refuses unless the control has the same host, method and path as the exploit
  ("control is not a sibling of the exploit").
- `http_impact` and `repro_run` refuse an **impact** signal that occurs in the exploit request
  bytes or `plan.input`. Behavior signals are unaffected; reflection is a legitimate behavior.

## Acceptance

- Tests: an unrelated-path control is refused; a sibling control is accepted; an impact signal
  copied from the request or input is refused for both tools; a behavior signal that is
  reflected is still accepted.

## Comments

2026-12-02: implemented in https://github.com/voidmoon-io/bee/pull/86 (branch fix/hf-08-impact-proof-gaps). The control must be a sibling (scheme, host, port, method, path; the query may differ). An impact signal found in the exploit request (raw, content-decoded or percent-decoded) or in plan.input is refused. A request body that is not fully stored is refused (fail closed). Limitation: HTML/JSON-escape/base64/case-folded smuggling is not caught.

- 2026-12-06: merged as PR #86.
