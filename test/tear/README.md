# Bee CLI models

Run from the repository root with Rust stable and Bun installed.

```sh
cargo build --locked --release --bin bee --features durable-sessions
cd test/tear
bun install --frozen-lockfile
bun run test
```

The models use temporary homes and an offline mock provider. By default they run
`target/release/bee`. Set `BEE_TEST_BIN` to an absolute path to test another build.
CI reuses the debug binary from the durable job and runs 30 trials per model on
pull requests and pushes to main.

- `first-init-wins` races non-forced initializers and checks the winning model stays on disk.
- `provider-roundtrip` checks that a forced dry run leaves the provider file intact and that
  `bee doctor` resolves the exact model name accepted by `bee init`.
- `durable-effects` submits, retries and resumes two request IDs. A fixed shell command in
  host mode appends a single byte in the temporary directory. Each completed request ID must
  account for exactly one byte. A concurrent process may be refused while another writer is active.
- `wire-codec` drives the comb-wire packet codec through `crates/comb-wire/examples/wire_cli.rs`.
  It loads a frame from `wire-corpus.ts` (ARP, VLAN, IPv4 with options, UDP and TCP, IPv6 with
  extension headers, ICMP and ICMPv6 errors, NDP), then sets fields to 0, 1 or their maximum,
  returns computed fields to auto, and truncates the frame. After every step the frame must
  rebuild byte for byte, sliced by the captured and the declared lengths and after a JSON
  round trip. An edit that leaves the layer stack unchanged must read back as written, and
  returning a packet's only lie to auto must heal it. Build the host with
  `cargo build -p comb-wire --example wire_cli`, or set `WIRE_TEST_BIN`.
  Run `bun run test:wire` for 200 trials.

Replay the original initialization cases from this directory with

```sh
bunx tear test init.tear.ts --replay tpbt1_VFBCVAEDlPcXRC6UARcBAAECAAAAAgECAAACADsQtlg
bunx tear test provider.tear.ts --replay tpbt1_VFBCVAEBsxiADk5zZUMBAAEDAAAAAQACAKJRSF0 --twice
```

The OS schedules the processes, so a single replay can miss a race. Use
`bunx tear test init.tear.ts --runs 100` for more attempts or add
`--concurrency 1` for the sequential control.
