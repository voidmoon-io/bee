# Offline Formal Models (`blood` + `pkg/verify`)

This directory holds standalone formal state-machine models written in [Blood](https://blood-lang.org)
using its pure `pkg/verify` model checker (`caps: []`). It is completely separate from the Cargo
workspace — zero Rust crates or shipping binaries depend on Blood.

## Models

- `src/call_lifecycle.blood` — Exhaustive BFS safety exploration, Tarjan SCC liveness checking
  (`Eventually(Done)` / `EventuallyAlways(Done)`), and 6 fail-first mutation gates (`verify.breaks`)
  for `bee`'s call lifecycle protocol (`src/call.rs`, FR-019 through FR-025).
- `src/durable_recovery.blood` — Exhaustive BFS safety exploration across all three recovery
  policies (`NeverReplay`, `RetrySafe`, `Reconcile`) under crashes, reopens, failed commits, and
  stale writers, plus 6 fail-first mutation gates (`verify.breaks`) for `bee`'s durable session
  protocol (`src/session/durable/`).

## Running

The lockfile pins `pkg/verify` to Blood 0.0.19. The runner prefers
`~/.blood/toolchains/v0.0.19/blood` unless you set `BLOOD`. Newer compilers may reject
the locked dependency. You also need Clang 16+ or
`zig` (which `run.sh` adapts via `BLOOD_CC` when Clang is absent):

```sh
./test/models/run.sh
```
