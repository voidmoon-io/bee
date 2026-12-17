# Low-priority boundary fixes

Status: done

From the 07 audit. Both are bounded already, by the turn and spend caps and by consent plus the
ceiling.

- **Code counts pivot tests.** "Test at most N ideas" is counted by the model
  (`skills/impact-pivot/SKILL.md:50`, `skills/pivot-*/SKILL.md:36`). Pass the cap on the `task`
  call; code counts `hunt_checkpoint`s with `parent_id` = the gap id and refuses past it.
- **Read denials propose read grants.** `src/grants/escalate.rs:364` proposes `Access::Write` for
  every filesystem denial. Propose `Read` when the audited open was a read. This needs the access
  mask in the audit event.

## Acceptance

- Tests for each: the N+1th child checkpoint is refused; a read denial proposes `Read`.

## Comments

- 2026-12-02: PR https://github.com/voidmoon-io/bee/pull/93 (branch fix/hf-12-boundary-low).
  Pivot cap is now `task` `gap_id` + `max_tests` and is counted by `hunt_checkpoint`. Read denials
  propose `Read` via a new `access` byte in the eBPF audit record (it was padding); an unknown mode
  still proposes `Write`. New VM case `reload-read-grant`: 87/87 pass with the new binary, and it
  is the only failure against origin/main (86/1).

**2026-12-06: review, conflict resolution, follow-ups.** Independent read-only review, verdict
APPROVE (report: `.scratch/pr-reviews/PR-93.md`). `main` moved after the branch (mutation-testing
PR #95); the only conflict was `src/grants/escalate.rs`, where both sides appended tests at the
same anchor — resolved by keeping both blocks (b894993). Also reattached two misattributed doc
lines in `src/delegate.rs` (155462a). Branch pushed; CI re-running before merge.
- PR body's VM numbers are stale: they describe the pre-merge 87-case manifest; at the tip the
  manifest is 88 cases (`job-scope` restored by 4a404ab).
- `task` silently ignores `gap_id`/`max_tests` for an external ACP-harness agent (`harness()`
  never reads `req.test_cap`); disclosed in the body, but refusing would match the PR's
  code-counts principle.
- The cap counts only checkpoints parented on the gap, and the child picks `parent_id`; tests can
  be chained under other parents and skip the cap (bounded by spend/turn caps, not a hard wedge).
- `gap_id` is not validated to name an existing receipt at task time (typo => child checkpoints
  all fail prepare validation, so the cap never applies).
- A capped child delegating with a new gap silently has its requested cap dropped for the
  inherited one (deliberate anti-reset, but silent).
- Schema not refreshed: `examples` lack `access`; the `op` enum (4 ops) is already stale vs
  `op_str`'s 16 (pre-existing).

- 2026-12-06: merged as PR #93 (head 155462a).
