# Step-class and re-read report

Status: done

## Problem

We don't know what fraction of an episode's steps touch the target, or what fraction of its
input tokens are the model re-reading its own context. Every other piece in this PRD needs that
baseline.

## Change

Add `bee metrics steps [<transcript>…] [--session <id>] [--json]`.

- **Step classes.** Each recorded call (`RecordedCall`, `src/transcript.rs:85`) gets exactly one
  class, from a fixed table in code:
  - `target`: `http`, `repro_run`, and `exec`/`bash` calls whose audit events show network or
    file access inside the target scope.
  - `analysis`: `search`, `source_*`, `astgrep`, `gitlog`, `fetch`, `scanner`, other `exec`/`bash`.
  - `paperwork`: `finding`, `hunt_checkpoint`, `receipt`, `outcome`, `feedback`, `render`, `finish`.
  - `delegation`: `task`, `ask_model`, `consult`, with the child's own breakdown nested under it.
  - `other`: anything not in the table, listed by tool name so the table can be extended.
- Calls inside a codemode script (`parent_call_id` set) count individually; the script call
  itself does not count.
- **Re-read share.** From `metrics/events.jsonl` rows with the episode's `session_id`:
  `cache_read / (input + cache_read + cache_write)`, plus total input tokens per step.
- Output: one table per episode, plus a total row when given several.

## Acceptance

- Unit tests classify a fixture transcript with every listed tool, including a nested codemode
  call and a delegation.
- An unknown tool lands in `other` with its name; nothing is dropped.
- `--json` output is stable and documented in the README "Long runs" section.
- Run it on three recent real transcripts and paste the results under `## Comments` as the baseline.

## Comments

**2026-12-02, PR https://github.com/voidmoon-io/bee/pull/83** (branch `feat/hf-01-step-report`).

`bash` is always `analysis`. The transcript doesn't record the target scope (neither the host set
nor the source tree). The proxy scope's events on a call are drained by time window, not
attributed per call. So the transcript can't show that a command touched the target. To fix this,
the transcript would need to record the target scope, or the proxy would need to tag its events
with a call id. The other changes to the issue's table are in the PR body.

### Baseline (three most recent real-model transcripts on this machine)

These are dev/eval runs from 2026-11-04 with deepseek-v4.1-flash through openai-compat. They are
not bounty hunts, so none of them has a `target` step. They were run elsewhere: the local
`events.jsonl` has only mock rows for these scenarios, so the token figures come from each
transcript's `usage`.

The re-read shares the tool prints for these are too low. Before #72 (2026-11-29),
OpenAI-compatible `input_tokens` already counted cache reads. The adjusted share is
`cache_read / input_tokens`.

| transcript | steps | target | analysis | paperwork | re-read (tool) | re-read (adjusted) | input/step |
|---|---|---|---|---|---|---|---|
| holdout/01-aa8262d578ff7002-baseline | 9 | 0 | 8 (bash) | 1 (feedback) | 41.6% | 71.1% | 3.4k |
| holdout/01-aa8262d578ff7002-candidate | 10 | 0 | 10 (bash) | 0 | 20.2% | 25.3% | 2.8k |
| holdout/01-22c42a50bf6bd6b3-baseline (timeout) | 12 | 0 | 12 (bash) | 0 | 37.2% | 59.3% | 1.9k |
| **total** | 31 | 0 | 30 | 1 | 33.1% | 49.4% | 2.6k |

For comparison, the two Anthropic codemode runs (specs/023-codemode/real-model/results-2026-11-01).
These shares are right as reported, because Anthropic's `input_tokens` were always uncached only:
- limit: 34 steps, 33 analysis and 1 paperwork; the script calls themselves are not counted.
  Re-read share 85.4%.
- nested: 7 steps, all analysis. Re-read share 83.2%.

This needs a real bounty-hunt transcript, with metrics rows on the same machine, before it is a
useful baseline for 02–04.

- 2026-12-06: merged as PR #83.

**2026-12-06: review and merge.** Independent read-only review, verdict APPROVE (report:
`.scratch/pr-reviews/PR-83.md`); merged as PR #83. Non-blocking follow-ups:
- `--session` ignores `model_id` (`src/metrics/steps.rs:283`): in a sequential multi-model batch one
  `episode:<scn>:<pid>` transcript is shared, so `--session` sums both models' tokens. Auto-match
  filters by model and is safe.
- Mixed-source `total.tokens` breaks the documented schema (`src/metrics/steps.rs:407-435`):
  `source: "transcript"` with non-empty `session_ids`, while README promises empty ids for
  "transcript".
- The 5 s `WINDOW_SLACK` (`steps.rs:272`) can only admit rows from after the run; in a
  same-session-id sequential batch it can swallow the next run's first row.
- Six registered tools (`job_wait/job_read/job_kill`, `lesson_propose/lesson_recheck/
  lesson_contradict`) are in neither class table and land in `other`; the PR body's "where this
  differs from the issue" list does not mention them.
- Parent-level `--json/--model/--project/--since` parse but are silently ignored for `steps`.
- Nits: empty transcript input prints nothing and exits 0; `total.tokens.session_ids` not deduped.
- PRD amendment owed: the settled Decision "exec/bash count as target when audit events show
  target contact" is superseded (the transcript carries no target scope; `HttpSessionHeader` is
  enforcement-only; proxy sidecar events are dumped on the last admitted parallel call).
