# comb-wire fuzz targets

Coverage-guided fuzzing of the codec with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).
This directory is its own workspace and needs nightly, so the main workspace never builds it.

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
cd crates/comb-wire/fuzz
mkdir -p corpus/dissect_any
cargo +nightly fuzz run dissect_any corpus/dissect_any seeds -- -max_total_time=300
```

| Target | Checks |
|---|---|
| `dissect_any` | Any bytes, dissected from any layer, rebuild byte for byte in both views. The tree survives JSON, and `summary()` and `anomalies()` don't panic. |
| `build_from_dissected` | Healing must succeed when all computed values are available. Every successful build round-trips. Healing again with the same field layout changes nothing. |
| `mutate_then_dissect` | Up to four edits (set a uint, or return it to auto), then build. What builds round-trips. Check each final set on the wire, then read it back if the field still spans the same bits. |

All three read the same input layout, described in `src/lib.rs`: an entry layer, flags (slice
by declared length, cap `max_layers`), up to four edits, then the frame. Starting at any
registered layer reaches the layers that dispatch rarely sends to.

## Seeds

`seeds/` is generated from `test/tear/wire-corpus.ts` by `cargo +nightly run --bin seed`, so the
Tear model and the fuzzer start from the same frames. Each frame is seeded from ethernet and, for
IP frames, from the IP header, in both views. Every frame was built by hand for this repo, so
there are no licensing questions. CI regenerates into an empty directory and compares the full set.
When removing or renaming frames, move the old seeds directory aside before regenerating.

`corpus/` (what libFuzzer grows) and `artifacts/` (crashes) are not checked in.

## CI

`.github/workflows/fuzz.yml` runs each target:
- for 60 seconds on pull requests that touch comb-wire;
- for 30 minutes every night, keeping the corpus between runs;
- for 1 to 20,700 seconds when started by hand (15 minutes reserved for setup and uploads).

A crash is uploaded as a workflow artifact. Reproduce it with
`cargo +nightly fuzz run <target> <file>`, and shrink it with `cargo +nightly fuzz tmin`.

If `cargo` on your PATH is a wrapper that can't find rustc, put `~/.cargo/bin` first.
cargo-fuzz runs whichever `cargo` comes first on PATH.
