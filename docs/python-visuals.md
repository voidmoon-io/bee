# Visual scripting

The `render` tool accepts **TypeScript by default**, interpreted by PsychoScript (`bee psychoscript-worker`), with the legacy Monty Python subset (`bee python-worker`) available as a deprecated opt-in in builds with the `legacy-python` Cargo feature (default-off; included in `full`). A build without it refuses a Python script and says so. No CPython installation or Python packages are required for either runtime. Recorded `RenderSpec` values replay without executing the original script.

```ts
const chart = bar_chart("File sizes");
chart.bar("main.rs", 340);
chart.bar("lib.rs", 120);
render(chart);
```

The [drawing API supplied to the model](../src/python/visual-api.txt) lists the available widgets and effects. The TypeScript prelude is [`crates/script/src/visual.ts`](../crates/script/src/visual.ts); the legacy Python prelude is [`src/python/visual.py`](../src/python/visual.py). Runnable examples live in [visual examples](../specs/003-visual-render/examples) and [effect examples](../specs/009-tachyonfx-effects/examples).

## Choosing a language

| `language` | Runtime | Status |
|---|---|---|
| omitted, `ts`, `typescript`, `js`, `javascript`, `psychoscript` | PsychoScript | **Default** |
| `python`, `py`, `monty` | Monty 1.4.0 | Deprecated; needs `--features legacy-python` |

Both runtimes implement the same builder names, widget shapes, effects, panels, grids and sprites, so a visualization can migrate without changing its structure. TypeScript uses `const`/`let`, braces, `//` comments, `True`/`False` → `true`/`false`, and `.passed(label)` as in JavaScript.

## Execution and limits

Each render runs in a fresh, disposable worker child in the session's sandbox. The hidden worker is part of the same executable. Enforced policies must permit executing the Bee binary, as with the other native workers; this adds no implicit grants. The parent applies a three-second wall-clock timeout and bounded process I/O; the interpreter has a one-second execution budget, a 64 MiB memory budget and a recursion limit. Cancellation terminates and reaps the child using Bee's subprocess owner. On Linux a parent-death guard is installed before exec so the worker cannot survive its supervisor.

Source is limited to 64 KiB and returned JSON to 1 MiB. Rust validates the resulting visuals independently of the runtime's builders: 500 elements per widget tree, nesting depth four, grids up to 12×12 with 64 cells, sprites up to 32×32, and animations up to 16 frames. Viewport fit checks and the existing visual permission gate still apply. Script errors return a tool error without publishing partially produced visuals. `print` output is discarded; the tool returns the visual's text summary to the model.

Neither visual runtime can call tools. The Python worker also supports suspended `call_tool` / `call_tools` continuations for codemode; that protocol is not itself authorization to run a tool. Durable admission, budget accounting, consent, receipts, provenance tainting, and recovery belong to the session driver. Durable sessions compose registered tools (including `codemode = true` MCP servers via `mcp_list_tools` / `mcp_describe_tool`), admit up to four calls together with `call_tools`, and support up to four levels of nested scripts; see [implementation status](../specs/023-codemode/implementation.md).
