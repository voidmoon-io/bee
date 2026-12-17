# Verbosity setting

Status: ready-for-agent (partial — see Comments 2026-12-11)

## Change

One setting that controls how much the presentation layer shows, from config, `--verbosity`, and
a `/verbose` toggle at runtime:

| Level | Calls | Results | Audit |
|-------|-------|---------|-------|
| `quiet` | turn header only (`turn 3 · 6 calls · 4.2s · 1 failed`) | failures only | denials only |
| `normal` (default) | one card per call (02) | errors/denials preview | denials as human lines |
| `verbose` | card + full args | ≤ 40 lines (today's behaviour) | every event, human lines |

`/show <n>` always gives full detail regardless of level. Headless/episode output is not affected.

## Acceptance

- Snapshot of the same recorded session at each level.
- `/verbose` toggles without restarting and affects only subsequent output.

## Comments

- 2026-12-11 (audit against main `6312f8f`): Landed: `Verbosity` with three levels and `/verbose`. Remaining: config key and `--verbosity` flag; quiet mode draws no turn header; a recorded-session test at each level; run collapse is decided at draw time, so `/verbose` re-expands runs already drawn.
