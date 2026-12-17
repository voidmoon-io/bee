# `consult`: ask Codex or Claude Code for a third opinion

Status: ready-for-agent (partial — see Comments 2026-12-11)

## Goal

Let the model (as a tool) or the operator (as `/consult`) ask another provider's agent a
read-only question about the code in scope and get its answer back as untrusted data.

## Existing seams

- Tool trait `src/tools.rs:327`; single constructor `build()` at `:727`; opt-in families at
  `:95-145`.
- Closest precedent: `decision_evaluate` (`src/tools/decision.rs`, feature `decisions`) — enabled
  only by operator env (`BEE_DECISION_*_ENABLED`, `:130,:181`), 64 KiB request / 1 MiB response /
  30 s caps, documented in `docs/decision-models.md`.
- Sandbox spawn: `Sandbox::tool_command` (`src/sandbox.rs:913`); env allowlist strips
  ANTHROPIC/OPENAI keys (`DEFAULT_KEY_VARS`, `:23`); `EnvOverlay` at `:78`.
- Consent: `ConsentRequest` (`src/operator.rs:46`).
- Untrusted framing: `Provenance` (`src/provider.rs:28`) + `src/provider/framing.rs`.
- Meta-commands: `parse_meta_command` (`src/repl.rs:425`).

## CLIs on this machine (checked 2026-11-04, no paid calls)

- `codex-cli 0.166.0`: `exec --json`, `-s read-only`, `--ephemeral`, `--ignore-user-config`,
  `-C`, `-m`, `--output-schema`, `-o`. Auth via `~/.codex/auth.json`. No budget flag.
- `claude 2.1.318`: `-p --output-format stream-json`, `--restricted`,
  `--tools Read,Grep,Glob`, `--permission-mode dontAsk`, `--strict-mcp-config`,
  `--no-session-persistence`, `--max-budget-usd`, `--model`, `--json-schema`. Auth via OAuth files.
- Both also ship MCP servers (`codex mcp-server`, `claude mcp serve`).

## Proposal

New `src/tools/consult.rs`, feature `consult`, registered in `build()` under an opt-in
`CONSULT_TOOLS` family. Enabled only by operator env: `BEE_CONSULT_{CODEX,CLAUDE}_ENABLED`,
`_MODEL`, `_TIMEOUT`, `_BUDGET`.

- **Input:** `{ backend: "codex" | "claude", question, context?: string (≤64 KiB), paths?: [scope-relative] }`
- **Output:** final answer text, model id, usage/cost, duration, `truncated`. Parsed from codex
  `item.completed` / `turn.completed` and claude's `result` event. Marked untrusted so framing
  wraps it; rendered as a labelled panel.
- **argv is fixed and built by bee** — the model never supplies flags:
  - `codex exec --json -s read-only --ephemeral --ignore-user-config -C <scope root> -m <model>`
  - `claude -p --output-format stream-json --restricted --tools Read,Grep,Glob --permission-mode dontAsk --strict-mcp-config --no-session-persistence --max-budget-usd N --model M`
- **Guardrails:** spawn via `tool_command` so bee's scope wraps the CLI's own sandbox; a narrow,
  policy-declared grant for the auth file and egress to the provider host only; consent per call
  for the Interactive operator; Autonomous refuses by default; hard wall-clock timeout with
  process-group kill; output byte cap; no MCP/bee in the child (recursion guard).
- **`/consult <codex|claude> <question>`:** a `MetaCommand` that calls the same tool; shows the
  answer to the operator and optionally adds it to the conversation.
- Shows up as an activity (issue 04) while running — these calls can take minutes.

**Quick experiment, no code:** add `codex mcp-server` / `claude mcp serve` to the MCP config. Fine
to try the idea out; not the shipped answer, because they're long-lived, their children aren't
attributed (`src/mcp/bridge.rs:20`), and timeout/cost control is weaker.

**Rejected:** a TS/Python SDK sidecar — adds a runtime and a second process to sandbox for no gain
over the CLIs' JSONL output.

## Risks

1. **Nested sandboxes.** codex's bwrap/landlock needs user namespaces and may fail inside bee's
   enforced cgroup/seccomp. Needs a VM test; on failure, refuse — never fall back to running
   unsandboxed.
2. **Credentials** must enter through a grant, not ambiently.
3. **Cost.** codex has no budget flag; the timeout is the only bound. Claude's cap is soft.
4. **Data leaves the host** to a third party — operator opt-in only.
5. **JSONL schema drift** — pin and probe CLI versions, as the scanners do.
6. **Injection** — consulted output is untrusted and must never change grants or verdicts.

## Comments

- 2026-12-11 (audit against main `6312f8f`): `src/tools/consult.rs` landed with the `consult` feature, operator env, fixed argv, consent and caps. Remaining: `BEE_CONSULT_ACTIVE` is checked (`consult.rs:574`) but never set in the child, so the recursion guard does not work; no `/consult` command; no policy-declared auth-file or egress grant; no doc page.
