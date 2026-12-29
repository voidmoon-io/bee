# Visual scripting

The `render` tool runs TypeScript in PsychoScript (`bee psychoscript-worker`). Recorded `RenderSpec` values replay without executing the original script.

```ts
const chart = bar_chart("File sizes");
chart.bar("main.rs", 340);
chart.bar("lib.rs", 120);
render(chart);
```

The [drawing API supplied to the model](../src/tools/visual-api.txt) lists the available widgets and effects. The TypeScript prelude is [`crates/script/src/visual.ts`](../crates/script/src/visual.ts). Runnable examples live in [visual examples](../specs/003-visual-render/examples) and [effect examples](../specs/009-tachyonfx-effects/examples).

## Choosing a language

| `language` | Runtime | Status |
|---|---|---|
| omitted, `ts`, `typescript`, `js`, `javascript`, `psychoscript` | PsychoScript | **Default** |

## Execution and limits

Each render runs in a fresh, disposable worker child in the session's sandbox. The hidden worker is part of the same executable. Enforced policies must permit executing the Bee binary, as with the other native workers; this adds no implicit grants. The parent applies a three-second wall-clock timeout and bounded process I/O; the interpreter has a one-second execution budget, a 64 MiB memory budget and a recursion limit. Cancellation terminates and reaps the child using Bee's subprocess owner. On Linux a parent-death guard is installed before exec so the worker cannot survive its supervisor.

Source is limited to 64 KiB and returned JSON to 1 MiB. Rust validates the resulting visuals independently of the runtime's builders: 500 elements per widget tree, nesting depth four, grids up to 12×12 with 64 cells, sprites up to 32×32, and animations up to 16 frames. Viewport fit checks and the existing visual permission gate still apply. Script errors return a tool error without publishing partially produced visuals. `print` output is discarded; the tool returns the visual's text summary to the model.

Visual scripts cannot call tools. Only codemode scripts can suspend for tool calls. The session driver handles admission, budgets, consent, receipts, provenance and recovery.
