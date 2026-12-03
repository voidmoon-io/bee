---
name: impact-pivot
description: "Use when a bug's behavior is reproduced but its impact is not proven (a checkpoint with status behavior-reproduced, or a repro_run report with impact_supported other than \"supported\"). Restates what the bug gives and what blocked the impact, then sends angle subagents to find and test other paths to that impact."
---
# Impact pivot

You proved the bug fires. You did not prove what it lets an attacker do. Don't retry the same
attack. Change perspective.

## 1. State the gap (one checkpoint)

Save a `hunt_checkpoint` with status `behavior-reproduced`. Omit `snapshot` when there is no
source. It needs two anchors:

- `effect`: the receipt showing the behavior. Best is a controlled one: a `repro_run` whose
  decision is `reproduced` and whose impact is not `supported`, or for HTTP an `http_impact`
  call with `check: "behavior"` comparing the exploiting exchange with a sibling control (same
  method, host and path), where the behavior signal — the reflected value, the body a 403
  should have hidden — returned `behavior_supported: supported`. A bare exchange (`http_send`,
  `http_replay`) is accepted, but the harness marks the checkpoint `behavior: asserted`.
- `countercheck`: the receipt that shows the blocker (a `source_read`, or the exchange whose
  headers or body carry it).

Fill these fields exactly:

- `observation`: the capability you have, in one sentence, citing the receipt or exchange that
  shows it. Example: "query param `q` is reflected unencoded into an HTML attribute".
- `hypothesis`: the impact you believe is reachable. Example: "script execution in the victim
  origin, leading to session theft".
- `countercheck`: only the exact text of the mechanism that stopped the impact, copied from the
  `countercheck` anchor's receipt, with no prose around it. Example:
  `Content-Security-Policy: script-src 'self' 'strict-dynamic'` (a header is matched as
  `Name: value`). The harness refuses the checkpoint unless this text occurs in that receipt;
  runs of whitespace count as one space, nothing else is forgiven (case, ellipses, paraphrase).
  If you don't know what stopped it, finding that out comes first. Don't pivot on a guess.
- `unknowns`: stack and versions you're unsure of, roles you haven't tried, and so on.

Keep the returned receipt id. It is the **gap id**.

## 2. Choose angles

Pick 2–4 angles. Skip angles that can't apply:

| Agent | Use when |
|---|---|
| `pivot-blocker` | The blocker is a specific mechanism (filter, CSP, allowlist, check). Almost always. |
| `pivot-backward` | The impact is clear but the path is not. |
| `pivot-entry` | The flaw is in shared code (sink, parser, guard) that other inputs might reach. |
| `pivot-chain` | `list_findings` / `http_leads` show other capabilities on the same target. |
| `pivot-conditions` | Behavior depends on role, config, feature flag, state or timing. |
| `pivot-skeptic` | Always last, on whatever survives. Best run on a different model family (add `model: <alias>` to its definition). |

## 3. Delegate each angle

Call `task` once per angle, with `gap_id` set to the gap id and `max_tests` set to how many ideas
the angle may test (3 unless you have a reason). bee enforces that cap: the subagent's
`hunt_checkpoint` refuses any checkpoint with `parent_id` = the gap id past `max_tests`. Each
prompt must be self-contained, because the subagent does not see this conversation. Include:

- the gap id, plus the observation, hypothesis and countercheck verbatim;
- the stack and versions, and the target (source snapshot id, or host plus exchange ids);
- the impact signal that would count as proof (what `repro_run`'s impact check or an HTTP
  response must show) — never a value the exploit itself sends, which the checks refuse;
- the budget: the test cap is set on the `task` call, not in the prompt. Each angle agent is
  also capped at its `max-spend-usd` (lowered by the operator's `[delegation] max_spend_usd`);
  a cut-short report is still a report.

## 4. Merge

From the angle reports:

- Discard ideas whose test was never run. An untested idea is not a result.
- For each idea marked `impact-signal-seen`, re-run the proof yourself: `repro_run` with
  `impact.stdout_contains`, or `http_impact` against a sibling control exchange (same method,
  host and path). Only
  `impact_supported: supported` counts.
- Run `pivot-skeptic` on the survivors.

## 5. Report coverage

Report every angle run, every idea tested and how it ended (`rejected` / `blocked` /
`source-supported` / impact proven), and the angles not run with the reason. "No other path
found across these angles" is a valid outcome. Record a finding only for proven impact, or for
the capability itself at its proven severity.
