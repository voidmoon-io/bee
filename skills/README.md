# Shipped skills

Skills and agent definitions that bee ships for use against *other* repositories and targets.
bee reads skills from `<project>/.claude/skills/` and `~/.claude/skills/`. It refuses symlinked
skill directories, so install by copying:

```sh
cp -r skills/impact-pivot skills/pivot-* ~/.claude/skills/
```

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
