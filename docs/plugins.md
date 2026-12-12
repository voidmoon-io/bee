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

A durable session (`--durable`) refuses a plugin call with a message instead of running it. A
plugin's inner calls are not journaled yet.

## Commands

```sh
bee plugin list                    # what a session here would load, and what would not load, with the reason
bee plugin validate <dir>          # check one plugin: manifest, name, uses, and that main.ts compiles
bee plugin test <name> --input '{"path":"src"}'   # run it once on the host with its uses tools
bee doctor                         # reports plugins, and warns on uses the session does not enable
```
