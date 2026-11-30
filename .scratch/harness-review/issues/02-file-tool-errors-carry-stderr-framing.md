# File-tool errors are framed as child stderr: leading blank line + `[stderr]`

Status: ready-for-agent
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
