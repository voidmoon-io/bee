# Lesson writer and injection

Status: done (code); paired live run outstanding

Depends on: 03.

## Problem

The agent that did the work is the worst one to summarise it: its context is full of its own
hypotheses. And admitted lessons are useless unless the next episode on the same target sees
them.

## Change

- **Writer.** After an autonomous episode ends, bee optionally (`[lessons] write = true`)
  delegates to a `lesson-writer` agent. That agent sees only the episode's repro reports and
  checkpoints, by id, not the transcript or the main agent's instructions. It proposes lessons
  through `lesson_propose`; 03 decides what gets in.
- **Injection.** At the start of an episode whose scope matches, bee:
  1. picks up to N alive lessons, most recently proven first;
  2. rechecks them in code before the first model turn, not as model steps:
     - a lesson last proven on the current source commit is not rechecked;
     - otherwise up to `[lessons] recheck_max` (default 5) lessons are rechecked, within
       `[lessons] recheck_secs` (default 60);
  3. injects the survivors as a harness note, outside the conversation history, each line with
     its id and last-proven date, framed as harness data. Lessons not rechecked because of the
     cap are marked "unverified since <date>".
- Lessons that die during the recheck are listed in the transcript, not injected.

## Acceptance

- Mock-provider test: episode 1 admits a lesson; episode 2 on the same scope gets it injected; a
  rigged failing recheck stops it being injected.
- The writer agent's scenario has no skills and no transcript access (assert on the built `Scenario`).
- Paired real run on one target: episode 2's steps to its first `target` call (issue 01's
  report) compared with episode 1's. Result in `## Comments`.

## Comments

- 2026-12-02 (agent): PR https://github.com/voidmoon-io/bee/pull/85. Stacked on #84 (retarget to main after it merges). Writer + injection + [lessons] config; mock-provider test and writer-scenario test pass. **Paired real-model run not done**: needs a provider key and a real target, neither available to the implementing agent.

- 2026-12-06: merged as PR #85.
- 2026-12-11 (audit against main `6312f8f`): Mock tests in `tests/lesson_injection.rs`. The paired real-model run has not happened.
