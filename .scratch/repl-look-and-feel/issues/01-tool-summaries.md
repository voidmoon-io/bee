# Per-tool call summaries

Status: ready-for-agent (partial — see Comments 2026-12-11)

## Problem

Every call is presented as `name {raw json}` and its result as the first 40 lines of content
(`src/repl/terminal.rs:304-336`). The generic shape gives no sense of what happened.

## Change

Add a presentation hook to the tool layer: either a default method on the `Tool` trait
(`src/tools.rs:327`) or a `summarize(name, args, result) -> CallSummary` table in
`src/repl/presentation.rs`. The table keeps `Tool` free of display concerns; pick one.

```rust
pub struct CallSummary {
    pub target: String,          // "src/repl.rs:580-640", "cargo build --release", "\"terminate!\""
    pub result: Option<String>,  // "41 lines", "→ 7 hits in 3 files", "exit 0", "+3 −1", "1 failed"
    pub preview: Vec<String>,    // ≤ N lines worth showing even when collapsed (errors, test failures)
}
```

Start with the default tools (`src/tools.rs:79-84`): `bash`, `read_file`, `write_file`,
`edit_file`, `search`, plus `codemode`. Everything else falls back to today's generic form
(name and clipped args).

| Tool | target | result |
|------|--------|--------|
| `read_file` | path plus line range | `N lines` |
| `write_file` | path | `N lines written` / `new file` |
| `edit_file` | path | `+a −r` |
| `search` | quoted pattern (and path filter) | `N hits in M files` |
| `bash` | the command, clipped, first line only | `exit N`; for cargo/pytest-shaped output, `N passed / M failed` (best effort, never required) |
| `codemode` | the script's first comment or docstring, else `N-line script` | `N nested calls` |

Summaries are built only from args and the result the model already receives. They are display
text: route them through `safe_line`.

## Acceptance

- Unit tests per tool for the summary, including a malformed-args fallback.
- No change to the `ToolResult` the model receives.

## Comments

- 2026-11-04: Implemented in PR #54 (`src/repl/summary.rs`). `edit_file` not covered (not on main). Codemode's grouped `CallEvent::text` view is unchanged (issue 02).
- 2026-12-11 (audit against main `6312f8f`): Both acceptance criteria are met (`src/repl/summary.rs`, tests at `:362-631`). Remaining: codemode outcome `N nested calls` (currently `None`); `write_file` `new file` wording; a TypeScript `//` first comment as the codemode target (only `#` and docstrings are recognised).
