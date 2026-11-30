# CRLF files: read_file hides `\r`, so the first edit_file always fails

Status: needs-triage
Severity: low

## Probe
`printf 'a\r\nb\r\n' > crlf.txt`; `read_file` shows `a\nb\n`; `edit_file old="a\nb"` →
"old_string not found … (this file uses CRLF line endings: write line breaks as \r\n)".

The hint is good, but the round trip is avoidable.

## Options
- (preferred) edit_file: when the file is uniformly CRLF and `old_string` has bare `\n`, match
  with `\n`→`\r\n` and write `new_string` with `\r\n` too.
- or read_file: say `[CRLF line endings]` in a trailing note.
