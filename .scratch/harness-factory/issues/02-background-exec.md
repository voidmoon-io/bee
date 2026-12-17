# Background `exec`: a wait costs one step, a look returns only what's new

Status: done (code); paired live run outstanding

## Problem

`exec` and `bash` block until the command exits or its timeout fires
(`src/tools/exec.rs:573`). For a long scan, build or fuzz run the model either picks a long
timeout and gets one huge result, or picks a short one, loses the process, and starts over.
Each retry re-reads the whole context. Cost is steps × context, so wasted steps are the
expensive part.

## Change

- `exec`/`bash` gain `background: true`. The call returns a job id at once. The process runs in
  the same tool scope and sandbox as a foreground call.
- New `job_wait(id, timeout_secs)`: blocks up to `timeout_secs` (capped by the session deadline)
  and returns when the job exits or the time runs out. One call, one step, however long it waits.
- New `job_read(id)`: returns only output produced since the previous `job_read` of that job,
  bounded by the output cap. If more is pending than fits, it says how many bytes remain. It
  never returns a page longer than the cap shows whole.
- `job_kill(id)`.
- Jobs end with the session. At most N jobs at once (default 4). Each job's full output is kept
  in the receipt store, so a truncated read can be fetched later by receipt id.

## Acceptance

- Tests: a job writing 3 chunks with pauses; three `job_read`s return each chunk once, never
  repeated; `job_wait` on a finished job returns immediately with the exit code.
- A job exceeding the cap reports remaining bytes and never returns more than the cap.
- Jobs are killed at session end; under `enforce`, a job's process stays in the tool scope
  (VM case on `ac-matrix-vm`).
- Paired run of one long-scan task with and without background jobs, compared with issue 01's
  report. Record step count and re-read share in `## Comments`.

## Comments

- 2026-12-02 (implementation agent): PR https://github.com/voidmoon-io/bee/pull/89 (`feat/hf-02-background-exec`).
  `bash` takes `background: true`, and there are new `job_wait`, `job_read` and `job_kill` tools (registered with `bash`). The job shares the foreground spawn path and its cgroup. Jobs are killed at session end. Each job's full output is kept as a receipt.
  Host tests: 12 in `tests/background_jobs.rs`. VM: `job-scope` PASS, 87/87 on bee-build.
  The paired run with and without jobs (step count, re-read share) was **not done**: it needs a real model.

- 2026-12-06: merged as PR #89.
- 2026-12-11 (audit against main `6312f8f`): All code criteria have tests (`tests/background_jobs.rs`). The paired with/without-jobs step comparison needs a live model.
