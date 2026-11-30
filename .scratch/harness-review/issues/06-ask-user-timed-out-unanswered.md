# ask_user timed out with no answer during a live REPL session

Status: closed (works)
Severity: unknown

## Probe
ask_user with 5 options asking whether two render panels (fade_in table to panel "findings",
pulse gauge with 15s TTL to panel "coverage") appeared. Result:
`{"status":"timed_out","message":"No operator response arrived before the timeout…"}`

## Need from operator
- Was the question visible in the TUI at all? How long was it up?
- If visible: is the timeout too short for a human (what is `operator.timeout()` in the REPL)?

## Comments
- Resolved: the operator was away from the desk. ask_user works (two later questions answered).
  Default `Operator` timeout for a person is 120s (`src/operator.rs`). Possible follow-up: when an
  unattended question times out, keep it visible / re-askable instead of silently dropping it.
