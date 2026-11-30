# File-tool errors are framed as child stderr: leading blank line + `[stderr]`

Status: fixed-unverified (not compiled — verify at restart)
Severity: low (token noise; confusing to the model)

## Probe
```
read_file /tmp/nope.txt
→ "\n[stderr]\nread_file: /tmp/nope.txt: No such file or directory (os error 2)"
```
Same for `edit_file` (not found / multiple matches), `write_file`, `read_file` binary refusal.

## Cause
File tools run in the `file-worker` child via `run_child`; `child_result` (`src/tools/exec.rs`
~L630) always pushes `"\n[stderr]\n"` before stderr, even when stdout is empty.

## Expected
When stdout is empty, the error is just the message: `read_file: …: No such file …`.
Generally: only emit the `[stderr]` separator when there is stdout to separate it from (match
`run_shell_streaming`). `repl/summary.rs`, `episode.rs:82` and `consult.rs:651` parse this
framing — update them together.

## Comments
- Fixed in `exec::child_result`: a *failed* child with empty stdout returns its stderr unframed.
  Successes with stderr, and failures with both streams, keep `\n[stderr]\n` (consult.rs splits on it).
  summary.rs/episode.rs already tolerate both shapes. Tests: `hardening::a_failed_child_with_only_stderr_is_its_message_unframed`,
  `repl::summary` edit_file preview case. Live check: `read_file /nope` → first line is the message.
