# Harness factory: measure every run, remember only what has evidence

Status: in-progress (code for 01–12 landed; 02, 04, 05 await live runs)

Source: a thread by @_jensec (2026-12-02) about "LoupeFactory", an offensive-security harness
used for bug bounties. Its numbers can't be checked and an agent wrote the summary. Treat its
claims as hypotheses for bee's own telemetry to test, not as benchmarks.

## Problem

bee proves what a tool returned (receipts, `src/evidence.rs`) and what a controlled experiment
showed (`src/reproduction.rs`). It does not measure itself, and it forgets everything learned
about a target when the episode ends.

1. **No view of where steps go.** The thread's first long run spent only 17% of 25,290 steps
   on the target; the rest went to analysis and paperwork. bee has the data to compute this
   (transcripts, `metrics/events.jsonl`) and no report that does.
2. **No view of where tokens go.** In the thread, 83% of the bill was the model re-reading its
   own context. bee records `cache_read_tokens` per call but never reports the share.
3. **Steps cost more than they need to.** `exec` blocks until the command exits or times out
   (`src/tools/exec.rs:573`). There is no way to start a long command, wait on it for one step,
   or read only the output that's new since the last look.
4. **Nothing carries over between episodes.** The findings ledger keeps findings. Nothing keeps
   *how the target works*, *which setup works*, *what was tried*, or *which primitives are
   proven*. Ad-hoc memory files would fix that badly: memory that can't expire turns into
   hallucination with a filing system.
5. **Reviewers aren't separated from writers.** A delegated agent already starts with only its
   own instructions and no skills (`src/delegate.rs:533,543`). But no reviewer agents exist, and
   nothing stops the writer from pasting its own instructions into the task prompt. The thread
   reports that reviewers given the writer's instructions all rewrote the report instead of
   reviewing it.
6. **Scope-enforcement tests aren't tested.** Bugs like the eBPF `match_subtree` trailing-slash
   miss (TRIAGE f009) pass the existing tests. Nobody has checked whether those tests would
   catch a regression in the code that bee's security claims depend on.

## Principle

Code does what needs no judgment: scope, evidence, admission, expiry, counting, pausing. The
model does what does: where to look, what an odd result means, when to climb. An agent must not
be able to talk its way past the code half. bee mostly already holds this line; this work keeps
it as new pieces arrive.

## Pieces

| # | Issue | Size |
|---|---|---|
| 01 | Step-class and re-read report (`bee metrics steps`) | S |
| 02 | Background `exec`: wait costs one step, a look returns only new output | M |
| 03 | Lessons ledger: storage, admission by code, death by code | M |
| 04 | Lesson writer (fresh agent after an episode) and injection into the next one | M |
| 05 | Cold readers for reports: triager, component owner, second-account replayer | M |
| 06 | Mutation testing of scope-enforcement code | S–M |
| 07 | Boundary audit: code guessing for the model, model trusted with counting | S (done) |
| 08 | Impact proofs: check the control is a sibling, refuse self-sent impact signals | S |
| 09 | HTTP method allowlist in `[policy.http]` | M |
| 10 | Findings label impact proven vs. asserted | S |
| 11 | `behavior-reproduced` needs harness evidence | S–M |
| 12 | Low-priority boundary fixes | S |

Order: 01 first, because it gives the baseline every other piece is judged against. 03 before
04. The rest are independent.

## Lessons: the design in one paragraph

A lesson is one line of text plus a **check**: the reproduction plan (`reproduction::Plan`:
input, control input, expected signal) whose report proved it. Code admits a lesson only if it
cites a repro report whose positives fired and whose controls didn't. Code kills a lesson when
its check, re-run, no longer gives that result, or when an agent reports a contradicting
receipt and the re-run confirms it. The model writes lessons and reads them; it never decides
whether one is admitted or alive.

## Measuring success

- 01 produces a per-episode baseline: target / analysis / paperwork split, and re-read share.
- After 02, the same task's step count and re-read share drop on a paired run.
- After 03–04, a second episode on the same target reaches its first target step in fewer
  steps than the first episode did, and no lesson whose check fails is ever injected.
- 06 reports a mutation score for scope code; surviving mutants become test issues.

## Non-goals

- Writing better prompts. Every fix goes into the harness, for every program, not into one prompt.
- Changing the model or provider.
- Lessons for HTTP targets in the first version (see open questions).

## Decisions (operator, 2026-12-02)

- **Lesson scope.** "The same target" is a repo plus commit range for source targets, and a
  host set for HTTP targets.
- **HTTP-backed lessons wait** for the impact-pivot repro work
  (`.scratch/impact-pivot/issues/02`). The first version only has lessons backed by `reproduction`.
- **Rechecks run in code at episode start**, not as model steps. A repro-backed recheck runs
  locally (a fresh process in a fresh workspace on materialized source), so it sends no traffic
  to a live target and uses no model tokens.
  - If the source commit is the same one the lesson was last proven on, the recheck is skipped.
  - Otherwise up to N lessons are rechecked, within a small time budget.
  - Lessons beyond that cap are injected marked "unverified since <date>".
- **Classification table** in 01 as written. ~~`exec`/`bash` count as `target` only when their
  audit events show they touched the target.~~ **Superseded 2026-12-06** (shipped in PR #83):
  `bash`/`exec` are always `analysis`. The transcript carries no target scope (host set or source
  tree), and the proxy drains its events by time window rather than per call, so the transcript
  cannot show that a command touched the target. Closing the gap needs target scope recorded in
  the transcript or call ids on proxy events. Details:
  `.scratch/harness-factory/issues/01-step-class-report.md`.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `job_*` and `lesson_*` tools still fall into the `other` step class.
