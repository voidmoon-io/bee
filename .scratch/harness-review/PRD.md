# Harness Review: dogfooding bee from inside bee

Status: in-progress

Goal: use a live `bee repl --host` session (running from this repo's `target/debug/bee`) to exercise
every tool and REPL surface on real tasks, and file each defect as soon as it is found.

## Rules for this review

- **No cargo builds/tests during the session.** Rebuilding `target/debug/bee` replaces the binary
  under the running session and ends it (MOON-325). Fixes land as source edits + tests and are
  verified in the next session, after a rebuild.
- One issue per finding under `issues/NN-<slug>.md`, written immediately (the previous session's
  findings were lost because they were held in the transcript, not on disk).
- Each issue records: the probe that reproduces it, observed vs expected, and suspected location.

## Already fixed (commit 5eb5124, branch fix/truncation-and-input-wrap)

- bash output kept only its head: stderr and the exit status were lost on long output.
- Context cap was head-only: "continue with" notes and verdicts were cut.
- The input box was one row tall: long drafts were hidden and the cursor pinned to the edge.

## Findings

See `issues/`.
