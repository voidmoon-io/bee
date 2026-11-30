# render_to / render_to_ttl panels never appear, yet the tool reports success

Status: needs-info
Severity: high (the whole 008/009 panel + effects surface is invisible; the model is told it worked)

## Probe (live `bee repl --host`, full-screen TUI, 2026-11-30)
1. `render_to("findings", table(...).effect(fade_in(1500)))`
   → tool: `Rendered a 3-column table … with 5 rows to panel "findings".`
2. `render_to_ttl("coverage", gauge(...).effect(pulse("accent", 800)), 60000)`
   → tool: `Rendered a gauge … to panel "coverage" (expires in 60000ms).`
3. `render(bar_chart(...))` inline → visible. ✅

Operator (via ask_user): panels 1–2 **nothing visible**; footer **never showed `p panels`**.
Matches the prior session's report: "the viz popped up just in line … effects aren't attached".

## What static tracing ruled out
- Dispatch: `repl.rs:1341-1361` and `session/driver/presentation.rs::tool` route
  `render_target`/`panel_ops` → `ReplOutput::panel_op` → `tui/events/mod.rs:118` emits
  `SessionEvent::PanelOp` → `tui/app.rs:1008` `app.panels.apply(op)`. Looks correct.
- Gate: default `VisualLevel::Panels` admits panels untouched (`visual_gate.rs`).

## Contradiction to resolve
If panels reached `app.panels` and layout is SinglePane (<120 cols or <24 rows), the footer must
show `p panels` (`view.rs` render_footer). It didn't, so either:
  (a) layout is TwoPane (≥120×24) and the panel column is not drawn / zero-width, or
  (b) the op never reaches `app.panels`. (Parallel batch ruled out: `render` is not parallel-safe,
      so it takes the sequential path.) Check
      that `run_parallel_batch` outcomes carry `render_target`/`panel_ops` through to the loop at
      repl.rs:1341; or `SessionSink` isn't the active output for tool results).

## Next step (needs a build — do at session restart)
- Headless TUI test: drive a scripted provider that calls `render` with `render_to` (single and
  in a 2-call parallel batch) through the real REPL loop + `SessionSink`, assert `app.panels` is
  non-empty and the rendered buffer at 140×40 and 100×30 shows the panel / `p panels` hint.
- Ask operator for terminal size (`tput cols; tput lines`).

## Also
The tool result claims "to panel X" from the *request*, not from what the front-end did. If the
front-end can't show a panel (TooSmall, overlay closed, level none), the summary should say so
(e.g. "panel 'findings' created — hidden: press p to view").
