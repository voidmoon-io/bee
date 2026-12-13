# Script plugins (Tier 1)

A plugin adds a tool to bee without a Rust change or an MCP server. It is a directory with two
files:

- a `tool.toml` manifest;
- a TypeScript `main.ts` script.

The script runs in the same sealed PsychoScript VM as `codemode`. It has no clock, no randomness,
and no file system, network or environment access. It can only call the tools its manifest lists
in `uses`, and only those the session also offers. So a plugin can package a workflow, but it
cannot give the model anything the session did not already allow.

```
~/.config/bee/plugins/todo_report/
├── tool.toml
└── main.ts
```

## Manifest

```toml
name = "todo_report"                 # 2–48 chars: a-z, 0-9, _ ; not a built-in tool name
description = "List TODO and FIXME comments under a directory, grouped by file."
uses = ["search"]                    # tools the script may call
timeout_secs = 30                    # optional, 1–300
# runtime = "psychoscript"           # the only Tier 1 runtime (default)
# entry = "main.ts"                  # default

[parameters]                         # JSON Schema for the arguments, written as TOML
type = "object"
additionalProperties = false
[parameters.properties.path]
type = "string"
description = "Directory to scan. Default: the working directory."

# [output_schema]                    # optional; the returned value is checked against it
# type = "object"
```

## Script

The arguments arrive as `inputs`. Call tools with `await tools.<name>(args)`, the same way as in
`codemode`; each call returns `{ ok, text, data, failure, … }`. The script ends with
`return <value>`:

- A string comes back to the model as text.
- Anything else comes back as JSON, and also as structured `data` for codemode scripts.

```ts
const r = await tools.search({ pattern: "TODO|FIXME", path: inputs.path ?? "." });
if (!r.ok) return { error: r.text };
const byFile: Record<string, { line: number; text: string }[]> = {};
for (const m of r.data.matches) (byFile[m.path] ??= []).push({ line: m.line, text: m.text.trim() });
return { total: r.data.matches.length, files: byFile };
```

## How it behaves

- **Every inner call is a normal tool call.** Each one goes through the same path as a direct call
  or a `codemode` inner call: hooks, escalation, the kernel sandbox, receipts, and provenance. A
  `BeforeToolCall` hook that blocks `bash` also blocks a plugin's `bash`.
- **Its effect is derived from `uses`.** A plugin counts as strong as the strongest tool it may
  call:
  - only reads: a read;
  - any write: a write;
  - `bash` or an MCP tool: an external effect.

  `uses` cannot name `codemode`, another plugin, or a session-control tool such as `finish`,
  `ask_user` or `task`. A plugin call never runs in a parallel batch, so each of its inner calls
  passes the hooks on its own.
- **It shares a calling script's limits.** When a `codemode` script calls a plugin, the plugin
  draws on the same call and VM-run budget, and counts as one more level of nesting.
- **It is offered everywhere a tool is.** The model sees the plugin as a tool of its own, and
  `codemode` scripts see it in their `tools` declaration.
- **Arguments are checked first.** Before the script runs, bee checks the call against
  `parameters`: required fields, unknown fields when `additionalProperties = false`, each
  field's `type`, and `enum`.

## Where plugins load from

| Directory | Origin | Notes |
|---|---|---|
| `$XDG_CONFIG_HOME/bee/plugins/<name>/` (default `~/.config/bee/plugins/`) | user | Written by you. |
| `<project>/.bee/plugins/<name>/` | project | Written by whoever controls the repository. |

Plugin files must be regular files: bee refuses a symlinked plugin directory, `tool.toml` or
script.

Project plugins have three restrictions:

- They cannot shadow a user plugin or a built-in tool.
- Their description is prefixed `[project plugin …]`.
- Their results are never marked more trusted than `Child` provenance.

A project plugin can only call tools the session already offers, so a repository gains no
capability by shipping one.

Plugins are not loaded in these cases:

- `bee run --batch` (sequential or concurrent), so batch runs stay reproducible.
- When `BEE_PLUGINS=off` (or `0` or `false`) is set.

In a durable session (`--durable`), a script plugin runs like a `codemode` script: each inner
call is journaled and receipted, and a crash resumes without repeating calls that completed. If
the plugin's script changed before a resume, the session refuses to continue rather than run a
different script. The same holds if its `uses` or `output_schema` changed, or it became a
subprocess plugin. A durable session treats the plugin's `timeout_secs` as a deadline, as it does
every tool timeout: if it passes, the request stops as timed out. A non-durable session would
instead return an error to the model. Subprocess plugins also run in durable sessions (see
below).

## Commands

```sh
bee plugin list                    # what a session here would load, and what would not load, with the reason
bee plugin validate <dir>          # check one plugin: manifest, name, uses, and that main.ts compiles
bee plugin test <name> --input '{"path":"src"}'   # run it once on the host with its uses tools
bee doctor                         # reports plugins, and warns on uses the session does not enable
```

## Tools agents write (`tool_create`)

With `tool_create` in a session's tools, the model can write its own Tier 1 tool mid-session.
The tool it writes is a plugin like any other: the same manifest fields, the same VM, and only
the `uses` tools the session already has. So a created tool adds no permission. Its effect is the
strongest of its `uses`, it can never call session-control tools or another script tool, and it
cannot take the name of a built-in, MCP, user or project tool. Its results are marked `Child`,
because the model wrote its script. Its description is prefixed
`[written this session with tool_create]`.

`tool_create` is in the default tool set. A config that lists its own `tools` must include it:

```toml
tools = ["read_file", "search", "codemode", "tool_create"]
```

A call takes the following fields:

| Field | Purpose |
|---|---|
| `name` | The new tool's name. |
| `description` | What the tool does, as the model will see it. |
| `source` | The script. |
| `uses` | Each entry must be a bee or MCP tool the session can call from `codemode` now (not `codemode`, another plugin, or the MCP discovery tools). |
| `parameters` | The JSON Schema for the tool's arguments. Optional. |
| `output_schema` | The JSON Schema the result must match. Optional. |
| `timeout_secs` | Optional. |
| `test_inputs` | Up to 5 sets of arguments. Optional. |
| `scope` | `session` (the default) or `candidate`. |

Before anything is registered or written, each test input runs through the same per-call path
as a real call, including hooks, escalation and the sandbox. The tests run against the draft, which
is not registered until they pass. If one fails, times out or is cancelled, nothing changes. All
the tests share one call budget.

- **`scope = "session"`.** The tool is callable directly and from `codemode` for the rest of
  the session, and nothing is written to disk. Calling `tool_create` again with the same name
  replaces the tool. A session can create up to 32 tools.
- **`scope = "candidate"`.** The tool is written to
  `~/.config/bee/plugins/candidates/<name>/<id>/`, along with the inputs it was tested on. It is
  not registered, and no session loads it until you promote it. At most 20 revisions of one name,
  and 100 in all, can be pending.

`tool_create` runs only in a live session. Durable sessions and `BEE_PLUGINS=off` refuse it.

### Reviewing candidates

```sh
bee plugin candidates                   # each pending revision: effect, uses, test inputs, and its script (or a diff of tool.toml and main.ts against the plugin it would replace)
bee plugin promote <name> [--id <id>] [--replace]   # make it an active user plugin; --replace moves an existing one aside
bee plugin reject <name> [--id <id>]    # drop one revision, or all of them
bee plugin remove <name>                # set an active user plugin aside
```

Nothing is deleted when a plugin is replaced or removed. bee moves it to
`~/.config/bee/plugins/.removed/<name>-<time>/`, and you restore it by moving it back.
`bee doctor` reports how many candidates are waiting for review.

## Subprocess plugins (Tier 2)

A subprocess plugin wraps a local script or binary as a bee tool, without an MCP server. It
uses `runtime = "subprocess"` and a `command` instead of `main.ts`:

```toml
name = "word_count"
description = "Count the words in a text."
runtime = "subprocess"
command = ["python3", "./count.py"]   # ./ entries are files in this directory
effect_class = "read"                 # read | convergent_write | idempotent_append | external_effect | session_control
timeout_secs = 20                     # default 60
# recovery = "never_replay"           # the default and only value

[parameters]
type = "object"
required = ["text"]
[parameters.properties.text]
type = "string"

[requires]                            # optional; the same shape as a skill's
filesystem = { "/usr/share/dict" = "read" }
exec = ["/usr/bin/python3"]
net = ["api.example.com:443"]
```

### The protocol

bee runs the command once per call, in the session's working directory. The call's arguments,
checked against `parameters`, go to stdin as one JSON object. The process writes one JSON object
to stdout:

```json
{ "content": "text for the model", "data": {"any": "json"}, "changed": true,
  "next_cursor": null, "is_error": false,
  "failure": {"kind": "not_found", "message": "...", "retryable": true, "hint": "..."} }
```

Only `content` is required. bee reports an error in place of the reply when the process:

- exits non-zero (the tail of its stderr goes in the message),
- writes anything other than one such object,
- writes more than 1 MiB to stdout, or a reply over 56 KiB (page larger results with
  `next_cursor`),
- runs past its timeout, or
- returns `data` (or, without `data`, `content`) that fails its `output_schema`. A reply that
  reports a failure (`is_error` or `failure`) is not checked against the schema.

stderr is never an error by itself: bee keeps its last 64 KiB and discards the rest.

Results are marked `Child` provenance.

### What it can do

- **The sandbox.** The process runs through the same spawn path as every tool child. It runs
  inside the session's sandbox (with enforcement on, in its own cgroup under the tool scope).
  Its environment is reduced to the inherited allowlist, so provider API keys and other secrets
  in bee's environment never reach it.
- **`requires`.** When the plugin is called, bee proposes exactly its `requires` as a grant, and
  nothing else. Like a skill's `requires`, the grant is bounded by the policy ceiling and put to
  the operator once. Anything beyond the ceiling is refused. Under a policy that enforces
  filesystem or exec rules, list what the plugin needs to run, such as read access to its own
  directory and its program in `exec`, in `requires` or in the policy. An exec grant is never
  added to an empty `exec.allow`, because that would turn exec enforcement on and deny every
  other program.
- **`effect_class`.** This sets how bee treats the tool, including whether `codemode` can call
  it. Without it, the plugin is session control: callable directly, but never from scripts.
- **Durable sessions.** A subprocess plugin is one tool call, so durable sessions journal it
  like any other (`never_replay`: an interrupted call is reported as unresolved, not run again).

### Repository subprocess plugins are operator-only

A subprocess plugin in a repository's `.bee/plugins/` would run code the repository chose, so
bee refuses to load it until you approve it:

```sh
bee plugin approve .bee/plugins/word_count            # shows the command and what it asks for, then approves
bee plugin approve .bee/plugins/word_count --revoke
```

Approval is pinned to the exact content of every file in the plugin's directory, including
helpers the command does not name. Changing, adding or removing any of them needs approving
again. bee checks this when the plugin loads and again before each call. Files outside the
directory are not covered, so a plugin that runs `/usr/bin/python3` trusts that interpreter as
installed. A plugin directory may not hold symlinks or hard-linked files. Revoking needs no
loadable plugin. Approvals live in
`~/.config/bee/plugins/approved-project-plugins.json`.
