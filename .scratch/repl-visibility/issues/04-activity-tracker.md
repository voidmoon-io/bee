# Activity tracker: show all background work

Status: ready-for-human

Needs a design call before an agent picks it up (see "Open questions").

## Problem

The REPL shows a spinner only while waiting for the model's first token. Everything else that takes
time is invisible:

| Work | Where | What the user sees today |
|------|-------|--------------------------|
| Tool call (`bash cargo build`, scanners, `hunt`, `repro`, codemode batches) | `src/repl.rs:896-970` → `src/call.rs::run_call` | `▸ name args`, then nothing until the result line |
| Child stdout/stderr | `src/tools/exec.rs:117` (`drain` buffers into a `Vec`) | nothing until exit |
| Compaction summary model call (up to `SUMMARY_TIMEOUT`, 120 s) | `src/repl.rs:725` → `src/context/compact.rs` | nothing, then an info line |
| `BeforeModelCall` / `AfterToolResult` hooks | `src/hooks.rs`, `src/repl.rs:702` | nothing |
| MCP tool refresh at turn start / `tools/list_changed` | `src/mcp/bridge.rs:78` | nothing |
| Waiting on the escalation lock | `src/repl.rs:906` | nothing |
| Provider retry backoff | `src/provider/retry.rs` | unclear |
| Stream after the first token | `src/repl.rs:494-535` | spinner already gone |

`CallOutcome::Running` exists (`src/repl/presentation.rs:46`) but only the durable driver emits it.

## Proposal

**One model, emitted from the session core.** Add an activity concept to the `ReplOutput` seam (and
its `SessionEvent` mirror, `src/tui/events/event.rs`):

```rust
pub struct ActivityId(u64);
pub enum ActivityKind { ModelCall, Tool { name: String }, Compaction, Hook { name: String },
                        McpRefresh { server: String }, LockWait, RetryBackoff }
fn activity_start(&self, id: ActivityId, kind: ActivityKind, label: &str, parent: Option<ActivityId>);
fn activity_progress(&self, id: ActivityId, tail: &str);   // latest output line, rate-limited
fn activity_end(&self, id: ActivityId, outcome: ActivityOutcome); // ok / error / timeout / cancelled
```

Start and end are emitted around each item in the table above. The front-end owns the clock, so
elapsed time needs no extra events. `parent` lets codemode batches and nested calls show as a tree
(`src/repl/presentation.rs` already has `parent`/`depth`).

**Live output tail for exec.** Give `drain` an optional line sink. It keeps buffering exactly as
now (caps unchanged; the model still gets the full capture) and also forwards the last complete line,
rate-limited to a few Hz, as `activity_progress`. Strip control sequences through `safe_text`
before display. The tail is untrusted text and must not be rendered as markdown.

**Rendering.**

- Inline REPL: one reclaimed status line under the last `▸` line, e.g.
  `⠋ bash · cargo build --release · 42s / 300s · Compiling serde v1.0.210`. On end it is replaced
  by the normal result line, with the duration appended (`✓ … (1m12s)`).
- TUI: an activity strip in the header or footer showing the count and the oldest running item,
  plus a `/jobs` overlay listing every open activity with kind, label, elapsed/timeout, and tail.
- Both: `/jobs` in the inline REPL prints the same list (it is useful mid-turn, when typed input
  is otherwise steering — route `/jobs` like `/cancel`).

**Stale-process check.** `sandbox.check_cleanup()` already detects processes outliving a call.
When it does, emit an activity (`kind = Orphan`) rather than only terminating, so the user can see
what is still alive in the scope cgroup.

## Open questions

1. Should tool calls in a turn stay sequential? The tracker works either way, but parallel calls
   would make it more valuable — and is a bigger change.
2. Should the tail of live output be visible by default, or only in `/jobs`?
3. Inline: where does the status line go when the user is mid-typing on the prompt line? (Reuse
   `reclaim_prefix` in `src/repl/terminal.rs`; note the `\x1b[0J` wipe risk the review flagged.)
4. Does this land in `run_exchange` as-is, or after extracting a shared session core so the TUI and
   inline REPL stop drifting (see PRD, structural smells)?

## Acceptance

- `bash` running `sleep 5; echo done` shows a running activity with a ticking elapsed time in both
  front-ends, and `/jobs` lists it.
- `bash` running a command that prints a line per second shows each line as the tail.
- Compaction and a slow `BeforeModelCall` hook each show as activities.
- Full captured output given to the model is byte-identical to today's.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Still needs the design call. What exists: a rate-limited line sink on exec `drain` wired to `ReplOutput::tool_output`, consumed only by ACP (`src/acp/output.rs:176`). The TUI's `SessionSink` does not override it, so the TUI shows no live tail. No `ActivityId`/`ActivityKind` API, no `/jobs`.
