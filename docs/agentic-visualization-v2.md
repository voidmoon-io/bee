# Agentic visualization v2

Status: **implemented.** All eight slices — TypeScript visual runtime, host status rail, live
`telemetry` bindings, `PanelOp::Patch` + `open_panel` handles, operator-owned Smart Hybrid Dock
with persisted `ui.toml` layout and single-pane bottom sheet, `UiEvent` panel interaction loop,
trace-native widgets (`waterfall`, `stat_board`, `diff_view`, `tree_view`, `pipeline`) + the
`@voidmoon/cells`-inspired procedural `canvas` compositor, and headless `bee viz replay/export`
(ANSI / HTML / geometric SVG) — are implemented and tested.

The north star: **`render` should be a live visualization protocol, not a screenshot API.** A
snapshot is a degenerate case of a live panel — one with no further updates.

---

## What exists today

| Layer | Current shape |
|---|---|
| Authoring | Model writes a script; TypeScript/PsychoScript by default, Monty Python deprecated |
| Output | A pure-serde `RenderOutcome`: inline widget, named panel upserts, one takeover |
| Widgets | bar/line/scatter/area charts, heatmap, sparkline, table, gauge, dot grid, log tail, text, markdown, ASCII art, separator, layout, grid, sprite, animation |
| Targets | inline chat, named panel (replace in place, optional TTL), full-screen takeover |
| Presentation | `viz::buffer_render` → ratatui buffer; tachyonfx transitions keyed by panel id |
| Permission | `visual_gate` attenuates target by `none` / `panels` / `panels-wide` / `takeover` |
| Record | `RenderSpec`/`PanelOp` are recorded verbatim; replay re-renders without the script |

This is a good v1. It is deterministic, sandboxed, theme-aware, and cheap to replay.

## The five structural limits

1. **Every update is a full spec.** A changing gauge or log tail re-runs the interpreter and
   re-sends the whole tree. There is no delta and no handle that survives a turn.
2. **No live data sources.** A panel can only show what the script computed. It cannot bind to
   bee's own telemetry — turn, context, spend, tool latency, denials, queue depth — even though bee
   knows all of it.
3. **No interaction loop.** The operator can collapse or close a panel, but cannot click a bar, row,
   or span and ask about it. The model never learns what the operator is looking at.
4. **Limited layout intent.** The tabbed dock now cycles named slots and never overflows into
   `+N more`, but there is still no min/preferred size, dock slot, pin/reorder, or persisted layout.
5. **Trace-poor vocabulary.** Chart widgets are strong; agent-run widgets are missing. A run wants a
   waterfall, a tree, a diff, a status board, and a progress pipeline more than a scatter plot.

## Principles for v2

1. **Host data is chrome; agent data is content.** Bee owns the status rail and session telemetry.
   The agent may *reference* a host metric but may not forge it.
2. **One panel, one handle.** A panel id is stable across turns; opening it returns a handle the
   script can patch without resending the tree.
3. **Patches are data, not code.** A patch is a pure-serde value recorded in the transcript, so a
   replay reproduces the sequence of states, not just the last one.
4. **The operator owns the frame.** The agent proposes a slot and a priority; the operator pins,
   tabs, reorders, and persists. An agent cannot make another panel disappear.
5. **Deterministic frames.** Given `(spec, time, seed)`, the frame is reproducible. This is what
   makes golden tests, replay, and export honest. Borrowed from `@voidmoon/cells`' headless core:
   a scene plus time produces a frame, and a presenter draws it.
6. **The last presenter is text.** Every visual must survive `NO_COLOR`, a non-tty, and a narrow
   terminal. `to_ascii` is the floor, not an afterthought.

---

## Protocol v2

### Panel descriptors

```rust
pub struct PanelSpec {
    pub id: PanelId,
    pub widget: RenderSpec,
    /// Where the operator should try to put it; the operator may override.
    pub dock: Dock,              // right | bottom | overlay
    pub min: (u16, u16),         // minimum columns, rows
    pub preferred: Option<(u16, u16)>,
    pub ttl_ms: Option<u64>,
    pub interactive: bool,
    pub trust: Trust,            // host | agent | mixed
}
```

`render_to(id, widget)` remains sugar for a panel with default dock/min/ttl. The old fields stay
wire-compatible; new fields are optional and skipped when default.

### Patches

```rust
#[serde(tag = "patch", rename_all = "snake_case")]
pub enum PanelPatch {
    Replace { widget: RenderSpec },
    AppendLog { lines: Vec<LogLine>, max_rows: Option<u16> },
    SetGauge { value: f64, label: Option<String> },
    SetSeries { label: String, points: Vec<Point>, replace: bool },
    SetTableRows { rows: Vec<Row>, append: bool },
    SetText { content: String },
    SetTitle { title: String },
}
```

`PanelOp::Patch { id, patch }` applies to the live panel. A patch that does not match the panel's
widget kind is a **tool error**, not a silent no-op: the model gets an actionable message and the
operator's panel does not change. `Replace` is the escape hatch.

### Handles and streaming

In a codemode script, `open_panel` returns a handle:

```ts
const p = open_panel("trace", waterfall("Tool trace"), { dock: "right", min: [32, 8] });
for (const span of spans) {
  p.append_span(span);          // patch, not a full spec
}
```

The worker emits a bounded sequence of patch ops; the session driver applies them as they arrive.
The full-spec path stays: `render_to` is `open_panel(id, widget).replace(widget)`.

### Host bindings

**Implemented.** A widget may reference a host metric instead of a literal:

```ts
const t = telemetry("Session");
t.metric("turn");
t.metric("context");
t.metric("cost");
render_to("session", t);
```

`telemetry` is a `RenderSpec` node resolved by the TUI from the session's own `SessionStats` at draw
time. No script re-run, no model call, no way to forge the number. Allowed names are a closed set in
`render_spec::TELEMETRY_METRICS`; an unknown name is a validation error, not a silent `--`.

The board stores names only, so it records and replays without stale values. A headless or export
renderer has no session to bind to and shows `--`; the TUI resolves the spec before sizing and
drawing, so the stored `RenderSpec` stays a binding rather than a snapshot.

The same mechanism can later bind a gauge or sparkline to a metric series (`tool_latency`,
`context_trend`, `spend_rate`), with the host retaining the ring buffer.

### Interaction events

Interactive elements carry ids:

```ts
const g = grid(2, 2);
g.cell(0, 0, bar_chart("Findings").bar("critical", 3).id("crit"));
```

A click/focus emits a sanitized `UiEvent { panel, element, kind, at }`. The next turn sees a bounded
`ui_event` message (or a `ui_events` tool), so the operator can point at a bar and ask "explain
this". The event is data, never a command; it passes through `safe_line` like any other untrusted
text.

### Layout ownership

- Persisted dock config: `~/.config/bee/ui.toml` (user) and `.bee/ui.toml` (project).
- Agent proposes `dock` + `priority`; operator pins, reorders, collapses, tabs.
- The dock is a real layout: `min`/`preferred` tracked, overflow becomes tabs (not `+N more`).
- Single-pane uses a bottom sheet that never covers the input, not a full-screen overlay.

### Frames and presenters

Adopt the `cells` framing without importing the dependency:

| Concept | Bee v2 |
|---|---|
| scene | `RenderSpec` (pure serde) |
| time/seed | animation frame, effect clock, patch sequence |
| frame | rendered cells (ratatui buffer today) |
| presenter | TUI, ANSI, HTML, SVG, text |
| golden frame | snapshot test per widget/theme/width |

This unlocks `bee viz replay <session>`, `bee viz export --html`, and deterministic golden tests
without changing the authoring API. A future ASCII source/pass pipeline (image → braille/blocks/dots,
dither, levels) can live beside `ascii_art` as another `RenderSpec` source, not inside the presenter.

---

## Security and caps (unchanged, and still load-bearing)

- The script runtime has no filesystem, network, environment, or tool access.
- Rust validates the finished spec independently of the builder; 500 elements, depth 4, grid 12×12,
  sprite 32×32, animation 16 frames.
- `visual_gate` still attenuates the target; `none` routes panel upserts inline and drops patches
  that have no panel.
- Patches are bounded: at most 64 ops per call, at most 4 calls per script, one-second execution,
  64 MiB heap.
- Every string entering a front-end is sanitized before styling. Interactive ids are validated like
  panel ids.

## Migration slices

| Slice | What | Status |
|---|---|---|
| 1 | TypeScript visual runtime (`crates/script/src/visual.ts`) | Done |
| 2 | Host status rail + visual context meter | Done |
| 3 | `telemetry` widget + host bindings | Done |
| 4 | `PanelOp::Patch` + `open_panel()` fluent handles | Done |
| 5 | Smart Hybrid Dock + pin/reorder + `ui.toml` persistence + bottom sheet | Done |
| 6 | Interaction events (`UiEvent`, dock click-to-focus, `a` inspect in chat) | Done |
| 7 | Trace widgets (`waterfall`, `stat_board`, `diff`, `tree`, `pipeline`) + `cells` `canvas` | Done |
| 8 | Headless exporters (`src/viz/export.rs`) + `bee viz replay` / `bee viz export` CLI | Done |

Each slice is independently shippable and wire-compatible with the last.
