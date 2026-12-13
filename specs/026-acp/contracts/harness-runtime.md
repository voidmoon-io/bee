# Contract: harness agents — bee as an ACP client

## Agent definition

An 018 agent definition (`SKILL.md`, `kind: agent`) with a `runtime` block:

```yaml
---
name: claude
kind: agent
description: Claude Code, for open-ended coding tasks in this repository.
runtime:
  acp:
    command: /opt/claude-agent-acp/claude-agent-acp      # absolute; no shell, no npx
    args: []
    mode: code                                           # optional ACP session mode (set_mode / mode config)
    env:
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1"
model: claude-sonnet-4-6                                 # optional ACP model config value (session/set_config_option)
account: work                                            # optional [accounts] isolation (denies other accounts)
tools: [finding_record, astgrep_search]                  # optional bee tools exposed over per-delegation MCP bridge
optional-tools: [http_list]                              # optional tools granted when held by parent session
requires:
  filesystem:
    "/home/me/src/proj": write
    "/home/me/.claude": write          # its sign-in and state (harness credential store)
    "/home/me/.claude.json": write
  net: ["api.anthropic.com:443", "platform.claude.com:443"]   # provider hosts, by name
---
Operator instructions delivered to the ACP harness ahead of turn 1.
```

| Key | Rule |
|---|---|
| `runtime` | Absent ⇒ bee's own loop (018). `runtime.acp` ⇒ a harness. Any other runtime is a malformed-definition warning. |
| `runtime.acp.command` | Absolute path to an executable. Resolved at delegation; a setuid/file-capability binary is refused by the hardened spawn. |
| `runtime.acp.args` | Literal arguments. |
| `runtime.acp.mode` | Optional ACP session mode sent via `session/set_mode` (or `mode` config option) before turn 1; unsupported modes fail the delegation loudly. |
| `runtime.acp.env` | Added to the scope's cleared environment. Keys bee strips as credential-bearing are refused, except those the operator lists in `[acp] harness_env_passthrough` (operator-only), e.g. `ANTHROPIC_API_KEY` — then the **value is taken from bee's environment**, never from the file. |
| `model` | Optional model identifier sent via `session/set_config_option` (`model` category/id) before turn 1; unsupported models fail the delegation loudly. |
| `account` | Optional `[accounts]` profile name; denies all other configured `[accounts]` paths in the derived kernel policy and appends an account note to turn-1 instructions. |
| Body | Non-empty `SKILL.md` body is delivered ahead of turn 1 inside `[bee:operator-instructions]…[/bee:operator-instructions]`; `max_task_bytes` validates only the caller's `prompt`. |
| `tools` / `optional-tools` | Optional (default empty). Every required `tools` entry must be held by the delegating parent session (and not be an external MCP server tool) or delegation is refused with `ToolNotHeld` before any scope is created. Prefer domain/stateful `bee` tools (`finding_*`, `http_*`, `siem_*`, `astgrep`, `scanners`, `gitlog`, `cvss`); exposing `bash` or file tools emits a warning because they collide with the harness's own native tools. |
| `turn-limit` | Ignored for a harness (not observable). |
| `requires.*` | 018 semantics: derived against the parent before anything exists. For a harness, `requires.net` entries are provider destinations routed to its proxy scope, never kernel address rules. |

## What bee does on delegation

1. 018 checks (agent known, depth, parent policy present). A session with **no kernel scope** →
   refused: `the harness 'claude' needs a kernel scope, and this session has none`.
2. Derive the child policy. For a harness, protected stores (`~/.claude`, `~/.claude.json`,
   `~/.codex`, `~/.local/share/opencode`, `~/.config/opencode`) are denied unless the agent names them
   and the parent names them too. Only the stores present on the machine are denied: unmatched reads
   are allowed, so each deny is a kernel rule, and the eBPF backend holds 8 filesystem rules per scope
   (4 of them bee's own protected defaults). A harness policy must fit in what is left.
   A scope that denies unmatched writes also denies writes to `/dev/null`; a harness that opens it
   (most do) needs `"/dev/null" = "write"`.
3. Create the child scope **and its proxy scope**: child kernel network = proxy loopback (plus the
   per-delegation MCP bridge loopback port when `tools` is non-empty; 0 extra filesystem rules);
   proxy egress = `requires.net`; proxy targets = the parent's targets when the parent intercepts.
4. Spawn `command args` through the child sandbox (cgroup join before exec, env cleared + `env` +
   proxy env + CA bundle only if anything is inspected; `cwd` = session cwd); stdin/stdout piped,
   stderr captured (tail kept).
5. ACP client handshake:
   - `initialize { protocolVersion: 1, clientCapabilities: { fs: {readTextFile:false, writeTextFile:false}, terminal: false }, clientInfo: {name:"bee"} }` — a version other than 1 → `Failed`.
   - `session/new { cwd, mcpServers }`: empty when no tools are exposed; otherwise a single
     per-delegation authenticated `bee` MCP bridge (`McpServer::Http` on `127.0.0.1:<ephemeral>/mcp`
     with a 256-bit CSPRNG `Authorization: Bearer` token when `agentCapabilities.mcpCapabilities.http`
     is true, or `McpServer::Stdio` running the hidden `bee mcp-bridge` shim with credentials passed
     strictly via environment variables otherwise).
   - Every tool invoked over the MCP bridge runs through `CallLifecycle` against the child's own
     `Sandbox` (so worker-backed tools execute inside the child kernel scope) and `CallOrigin::Harness`,
     and is recorded in `HarnessRecord.bridge_calls`.
   - `session/prompt { prompt: [text: <task prompt>] }`.
6. While the prompt runs:
   - `session/update` → recorded (`HarnessRecord.turns`); `agent_message_chunk` text accumulated;
     progress lines go to the delegating session's progress sink (`[claude] …`).
   - `session/request_permission` → answered by research R11 (allow_once ≫ allow_always ≫ cancelled)
     and recorded. Never shown to a person.
   - `fs/*`, `terminal/*`, any other client method → JSON-RPC `method_not_found`, recorded in
     `refused_methods`.
   - The child scope's audit is drained at the end (the supervisor buffers it until then).
7. End:
   - `stopReason` received → `Completed` (`end_turn`), or `CutShort` (`max_tokens`,
     `max_turn_requests`), or `Completed` with the refusal stated (`refusal`).
   - Deadline → `session/cancel`; 5 s grace; then teardown → `CutShort { Deadline }`.
   - Harness exits or breaks protocol → `Failed { detail }` with the stderr tail.
   - In every case: close stdin, tear down proxy scope then child scope (`cgroup.kill`); a scope that
     will not empty → `Failed`.

## Report to the parent model

```
subagent 'claude' — completed (harness, end_turn)
<text of the harness's final turn>
```

Capped like any tool result. Provenance `Remote { source: "subagent:claude" }`. Plus, always:
`NOTE: this subagent is an external harness. bee confined its files and network; it did not narrow
which programs it ran.` (FR-021). An `UNENFORCED` delegation cannot occur (step 1).
