# Impact pivot: when a bug reproduces but its impact doesn't

Status: in-progress (01–04, 06, 07 done; the live run of 05 is outstanding)

## Problem

An investigation can prove that a bug's **behavior** happens without proving its **impact**.
For example, a parameter is reflected but CSP blocks script, an SSRF only reaches allowlisted
hosts, or a traversal is limited to one extension. bee records this outcome
(`repro_run` always sets `impact_supported: "unknown"`, `src/reproduction.rs:377`) but does
nothing with it. In practice the agent then retries the same attack or stops.

What's needed is to look at the problem from another perspective: restate what the bug
actually gives and what blocked the impact, then search for other paths to the impact. Part of
that search comes from other models, asked specific questions rather than "what did we miss?".

This applies to both source-code hunting and HTTP targets.

## Decisions (operator, 2026-12-01)

- Both a **skill** and **subagents**. The skill (`impact-pivot`) runs the procedure in the
  main agent. Each angle is its own subagent (`pivot-<angle>`), so it starts without the main
  agent's assumptions.
- **Other models** (DeepSeek, Muse Spark, GLM, …) are asked **specific** questions with a
  structured answer: technique, preconditions, falsifying test, expected signal. Never "what did
  we miss".
- **Both** source and HTTP targets. Angle agents cite `source_read` receipts or exchange ids.
- Naming isn't important. This is not grant escalation (`grants/escalate.rs`).

## The loop

1. **Gap statement.** The main agent saves a `hunt_checkpoint` with status
   `behavior-reproduced` (new, see 03). It records:
   - `observation`: the capability achieved, with evidence.
   - `hypothesis`: the believed impact.
   - `countercheck`: the exact mechanism that blocked the impact.
   - `unknowns`: what's still open.
   The parent repro report is cited as evidence.
2. **Pick angles.** The skill chooses a subset of the angle agents and delegates each through
   `task`, passing the gap checkpoint id and a self-contained prompt.
3. **In each angle agent:**
   - Turn the gap into 2–4 *specific* questions from its template.
   - Fan them out with `ask_model` (01) to 2–3 configured model aliases.
   - Merge and deduplicate the ideas, then rank them by cost to test and how directly they
     reach the impact.
   - Test the top K with tools. Each idea becomes a child checkpoint (`parent_id` = the gap
     checkpoint) ending as `rejected`, `blocked` or `source-supported`.
   - Return a structured report.
4. **Prove impact.** An idea is only shown as achieving impact when the harness sets
   `impact_supported` from evidence (02), not because the model says so.
5. **Coverage.** The final report lists every angle tried, every idea tested and how it ended,
   and the angles not tried. "No impact found" is a valid result.

## Angles (subagents)

| Agent | Perspective | Question shape (example) |
|---|---|---|
| `pivot-backward` | Start from the impact and list the capabilities needed to reach it | "To reach session theft on <stack>, list the minimal capability chains; for each, which link do we already have?" |
| `pivot-blocker` | The blocking mechanism is the new target | "<exact CSP / filter / check, quoted>: list bypass techniques that apply to this exact configuration, each with the precondition and a request that would falsify it." |
| `pivot-chain` | Combine with other leads and findings | "Given capability A (evidence) and lead/finding B (evidence), which known chains combine them toward <impact>?" |
| `pivot-entry` | Same flaw through another entry point, parser, encoding, method or version | "List other sources that reach sink <fn> in <lib@ver>, and encodings or content types the guard at <file:line> doesn't normalise." |
| `pivot-conditions` | Other role, config, state or timing | "Which roles, feature flags, deploy configs or race windows change whether <guard> runs?" |
| `pivot-skeptic` | Argue it isn't exploitable, then test that argument | "Give the strongest specific reasons <capability> can't reach <impact> here, each with a check that would prove the reason wrong." |

Prior-art research (CVEs, write-ups) is part of `pivot-blocker` and `pivot-entry` when
`web_fetch` is granted.

## Question discipline

Every `ask_model` question must include:

- The capability, quoted from evidence (bounded excerpts, framed as untrusted data).
- The blocker, stated exactly.
- Stack and version.
- The impact sought.

The required answer schema is a JSON list of
`{technique, preconditions[], test, expected_signal, falsified_by}`.

Answers are untrusted (`Provenance::Remote`), never instructions. An idea counts only once a
tool tested it. Disagreement between models is useful: an idea several models propose ranks
higher, and an idea only one model proposes is still tested if it's cheap.

## Harness work vs. content work

| # | Issue | Kind |
|---|---|---|
| 01 | `ask_model` tool: one-shot, tool-less completion to `[providers.<alias>]` | code |
| 02 | Repro impact check: `impact` signal sets `impact_supported` from evidence | code |
| 03 | Checkpoint status `behavior-reproduced` + skill trigger; exchange-anchored checkpoints for HTTP | code (small) |
| 04 | `impact-pivot` skill + six `pivot-*` agent definitions | content (shipped in `/skills`) |
| 05 | Paired eval: baseline vs. pivot on fixtures whose impact needs another path | eval |
| 06 | Agent `optional-tools` (held ∩ requested), so one definition serves source and HTTP sessions | code (small) |
| 07 | Spend cap in USD per delegation (default $10), covering turns + `ask_model`  | code |

Subagent model choice already works: `model: <alias>` in an agent definition selects
`[providers.<alias>]` (`src/delegate.rs:352`). `consult` doesn't fit this, because it is
limited to the codex and claude CLIs and requires interactive consent.

## Risks

- **Data leaves bee.** `ask_model` sends evidence excerpts (target code, response bytes) to
  third-party providers. Each alias must be opted in by the operator for this use. The excerpts
  bee sends are capped, and each call records what it sent.
- **Prompt injection through evidence.** Target bytes reach the other model and can steer its
  answer. That's acceptable only because answers are untrusted and must be tested.
- **Cost.** Usage is (angles × questions × models) plus subagent turns. All of it draws from
  the session budget, with caps per pivot.
- **Active traffic.** Ideas tested by HTTP agents send new requests. Target scope and
  non-idempotent-method consent apply unchanged.

## Decided (operator, 2026-12-01, round 2)

- All outside models go through **OpenRouter**: DeepSeek, GLM and Muse Spark. That's one
  provider type and one key, and each model is a `[providers.<alias>]` profile.
- **About $10 per subagent** (tentative). That covers its own turns plus its `ask_model` calls
  (07).

## Open

- Default K (ideas tested per angle) and the angle subset when the operator doesn't pick one.

## Comments

- 2026-12-11 (audit against main `6312f8f`): 05's runner exists (`.scratch/impact-pivot/eval/run.py`); the paired live run needs an OpenRouter key and spend approval.
