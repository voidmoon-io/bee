# Shipped skills

Skills and agent definitions that bee ships for use against *other* repositories and targets.
bee reads skills from `<project>/.claude/skills/` and `~/.claude/skills/`. It refuses symlinked
skill directories, so install by copying:

```sh
cp -r skills/impact-pivot skills/pivot-* skills/reader-* skills/replayer skills/zword ~/.claude/skills/
```

## zword

Guides Bee agents in reverse engineering compiled binaries, firmware, and app packages through
Zword (`mcp__zword__*` MCP tools). Enforces static-only analysis (never execute samples; use
`mcp__zword__emulate_function`), untrusted-data discipline, observed-vs-inferred separation, and
evidence citations (`binary_id`, instruction addresses/bytes, `artifact_id`, and Bee `receipt_id`).
Run `bee zword setup` to configure `zword-mcp` and `bee zword policy` for a least-privilege sandbox
policy; see [`docs/zword.md`](../docs/zword.md).

## impact-pivot

Use this when a bug's behavior reproduces but its impact doesn't. The `impact-pivot` skill
records the gap as a `behavior-reproduced` checkpoint. It then sends angle subagents
(`pivot-blocker`, `-backward`, `-entry`, `-chain`, `-conditions`, `-skeptic`) to find and
test other paths to the impact. Design: `.scratch/impact-pivot/PRD.md`.

What the operator configures in `~/.config/bee/config.toml`:

```toml
[delegation]
max_spend_usd = 10.0        # per subagent; each pivot-* agent also asks for at most $10

[providers.deepseek]        # an OpenRouter profile; likewise glm, muse
path = "providers/openrouter-deepseek.toml"

[ask_model]
models = ["deepseek", "glm", "muse"]   # consent to send these models evidence excerpts
```

- **Session tools:** the session must hold `task`, `hunt_checkpoint` and `hunt_resume`.
- **Optional tools:** each agent receives an optional tool only if the session holds it, so one
  definition serves source sessions and HTTP sessions.
- **Different model for the skeptic:** add `model: <alias>` to `pivot-skeptic/SKILL.md`.

## Cold readers

Three reviewer agents read a report without the writer's instructions. A delegated agent already
starts with only its own instructions and no skills. These definitions also hold no tool that can
edit the report.

- `reader-triager` reads it as the program's triager: accept, needs-info or reject, each with the
  sentence that drove it.
- `reader-owner` reads it as the team that owns the component: is the root cause right, is the fix
  right, what is missing.
- `replayer` replays the steps from the report alone, on a second account, and keeps receipts:
  reproduced or not, with the step that diverged.

Each sets `max-task-bytes: 1024`. bee refuses a `task` prompt longer than that before anything
runs, so the writer can pass a report path and evidence ids but not its own instructions.

The `replayer` sets `account: second`. The operator names each account's credential directory in
`~/.config/bee/config.toml` (operator-only; a project config carrying `[accounts]` is refused):

```toml
[accounts]
first = "/home/me/bounty/accounts/first"    # the writer's: denied to the replayer
second = "/home/me/bounty/accounts/second"  # the replayer's
```

An agent with `account: <name>` is denied every other account's path, in its policy and in the
ceiling it may widen to, and is told where its own is. Its delegation is refused if `[accounts]`
does not configure that name, or two accounts' paths overlap. Use directories: the Landlock backend
masks a denied directory under a readable one. Without a kernel scope (host mode) the deny is not
enforced, and the delegation report says so.
