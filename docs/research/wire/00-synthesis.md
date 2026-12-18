# Wire prior-art research — synthesis

Ten research passes (reports `01`–`10` in this directory) surveyed how the best protocol parsers and
fuzzers are built. This note records what Wire adopts, rejects and changes as a result. It feeds the
ADR (MOON-401), the crate scaffold (MOON-402) and the P1–P4 tasks under MOON-400.

Reports were produced by DeepSeek V4.1 Flash research agents. Their URLs are cited inline. Treat
specific numbers and CVE attributions as leads to verify before quoting them elsewhere.

## The design holds

Every report that compared Wire's planned model against prior art found the gap Wire is aimed at:

- **No tool both tolerantly parses and deliberately mis-builds.** Wireshark, Kaitai and Spicy parse
  (and Kaitai's serializer rejects inconsistent "lies"). Peach, Boofuzz and Sulley generate but have no
  tolerant parser. DFDL and RecordFlux come closest but still do not let a supplied value override a
  computed one (02).
- **No Rust crate provides the field-tree model** (addressable paths, typed anomalies, never-reject
  parsing, byte-exact rebuild, pinnable computed fields). `crafter` and `wiry-core` are the closest
  (03).
- **Scapy's ergonomics are worth copying and its internals are not:** global mutable bindings, `None`
  sentinels, silent `Raw` fallback, and a `fuzz()` that leaves checksums and lengths correct (01).
- **TLS-Attacker's modifiable variables** are the closest prior art to Auto/Pin, and they found real
  bugs (06, 07).
- **Structure-aware tree mutation beats byte havoc** on parser targets (06). syzkaller, the reference
  kernel network fuzzer, uses typed packet descriptions with computed lengths and checksums (04).

## Decisions adopted

### Core model (MOON-402, MOON-408)

1. **One descriptor model, from day one.** Built-in layers and agent-written TOML layers compile to the
   same field-descriptor tables. Dissect, build, schema, mutation and round-trip tests are all driven
   from those tables (LangSec, single source of truth, 02). Hand-written Rust is an escape hatch for
   reassembly, crypto and other procedural work.
2. **Computed relations are bidirectional and explicit:** `on_parse = check`, `on_build = auto`, and a
   Case may `pin` them. Checksum and crypto algorithms are a **closed set of named Rust built-ins**. No
   WASM or agent-supplied code (02's hook suggestion is rejected).
3. **Two views on a lying length.** Dissect slices by captured bytes so nothing is lost, and records
   the declared boundary as well as a `LengthMismatch` anomaly. A caller can opt into declared-length
   slicing to mimic a given stack (01: Scapy lets lying lengths silently drive slicing).
4. **Build options split like gopacket's:** fix lengths and compute checksums are separate, and
   per-field state is `Auto | Pinned(v) | PreserveStale` (01, 07).
5. **An explicit fixup pass** runs after mutation. It recomputes every non-pinned computed field, and
   the fixup policy is recorded in the Case (06).
6. **Case lineage:** each operation carries `reason` and `from` (its parent case or strategy). A Case is
   seed + canonical operation list + fixup policy + lineage, which is enough to replay byte-for-byte
   (06; Fuzzilli history and AFL++ `describe` are prior art).
7. **Guest-side actions in Cases.** Kernel bugs are found by interleaving packets with control-plane
   operations (sockets, `setsockopt`, listen, nftables or conntrack helpers). syzkaller calls this
   "double-sided" fuzzing (04). A Case can contain `guest` actions run by the lab guest agent, alongside
   `send` and `expect`.

### Lab and crash detection (MOON-410, MOON-411, MOON-412, MOON-413)

8. **Kernel matrix:** separate builds for KASAN+KCOV+UBSAN, KMSAN and KCSAN, with `panic_on_warn=1`.
   Enable conntrack helpers on fixed ports. KMSAN matters because length lies mostly surface as
   uninitialized reads (04).
9. **More than one injection backend.** Frames from a host tap reach the L2–L4 receive paths. GRO/GSO
   bugs needed AF_PACKET with virtio-net headers, and syzkaller never got `IFF_NAPI_FRAGS` working.
   Wire supports host-tap and in-guest AF_PACKET (virtio-net header) backends, tells the agent which
   paths each backend reaches, and has an offload on/off matrix (04).
10. **Reset model:** the main reset is a root snapshot taken after boot and once services are listening.
    Snapshots at state boundaries are only a cache, and every Case replays from the root. The guest's
    RNG, clock and disk overlay are pinned. Start with QEMU `loadvm`, and keep a seam for Nyx-style
    snapshots: published numbers put them at thousands of resets per second, versus about 20 executions
    per second for AFLNet (05, 10).
11. **Crash detector, syzkaller-style:** capture panics on serial, netconsole and pstore at once. Match
    the oops, then extract a normalized title and guilty frame, apply suppressions, and flag corrupted
    reports. Deduplicate by exact title plus a hash of the top three frames, with a fuzzy-match
    fallback. Repro is bisection plus a reliability check (N of M), followed by minimization that
    undoes operators (10).
12. **The netns lab is not a kernel oracle.** A kernel crash in netns is a lab failure until it
    reproduces in QEMU. Ideally netns runs inside a disposable outer VM (10).
13. **pcapng:** one section per case. Packet blocks carry packet-ID and comment options holding the
    case ID, verdict and mutation lineage (10).

### Agent surface (MOON-416, MOON-417)

14. **Results are summaries plus stable handles** (`case:…`, `run:…`, `crash:…`). They come in concise
    and detailed modes, are paginated, and have error messages that say what to fix. Grouping is
    deterministic (crash signature, field diff, response signature), and LLM annotations are kept in a
    separate field from facts (09).
15. **Differential mode:** one Case sent to N lab targets, grouped by a normalized divergence
    signature. Verdicts keep "difference reproduced" separate from "impact proven" (08).
16. **Codemode is the main path for bulk work.** Models should write generators, not bytes (AIxCC).
    The tool contracts are identical in PsychoScript and Monty, enforced by a shared contract test
    suite (09).
17. **Target bytes are a prompt-injection channel.** Decoded payloads (HTTP bodies, Postgres error
    text, SSH banners) are labelled by source and delivered in an untrusted envelope. The ADR states
    this for every `net_*` tool (09).

### Stateful and stream protocols (P4)

18. **Real endpoint, plaintext-first.** The agent edits plaintext messages, and Wire re-protects them
    at send time. Mutating ciphertext only tests the integrity check (07).
19. **Crypto profiles:** `real` (live peers), `deterministic` (repeatable replays) and `null` (fast
    parser and state fuzzing against fuzzer-mode builds) (07).
20. **An explicit state model is the source of truth.** It's layered JSON/YAML with guards, actions and
    variable bindings into computed fields. Inferred state (response codes, LearnLib-style learning)
    is attached as evidence and suggests edits, but never replaces the model (05, 07). This covers
    sequence bugs like Terrapin that parser fuzzing misses.
21. **Agent-written layers are checked mechanically:** static schema validation, round-trip on a
    corpus, and constraint checks against captured traffic before a layer is accepted. LEMUR-Fuzz's
    checks raised the share of working parsers from 46% to 94% (09).
22. **Seed corpora from conformance suites:** h2spec (MIT), h3spec (BSD-3) and Autobahn (Apache-2.0),
    with their known expected errors. HTTP Garden (GPL-3.0), pg_proto_fuzz and redis-afl (no license)
    are reference-only (08).
23. **DoS-class probes** (Rapid Reset, CONTINUATION flood, HPACK bombs) run in a separate budgeted
    mode, not as regular fuzz cases (08).

## Dependencies (03)

- **Runtime:** `serde`, `serde_json`, `schemars` (it may need hand-written `JsonSchema` impls for the
  pin shape).
- **Dev-only oracles:** `etherparse`, `pdu`, `pnet_packet`, `smoltcp`, `tls-parser`/`der-parser`, `h2`,
  `httparse`, `quinn-proto`.
- **Kept out of `comb-wire`:** `pcap-file` (it uses `unsafe`, and its I/O belongs in `comb`).
- **Reference only, no code copied:** `crafter` and `wiry-core`. `wiry-core`'s license conflicts
  between crates.io (MIT) and its repo (GPL-2.0-only).
- **MSRV:** `comb` is already at 1.96, so 03's version concerns (assuming 1.85) don't constrain
  `comb-wire`.

## Rejected or deferred

- **WASM or agent-supplied hooks in layer definitions:** rejected, since built-ins cover the need.
- **Inferred state as the agent's source of truth:** rejected. It's only evidence.
- **Nyx/QEMU-Nyx snapshots at the start:** deferred. Start with `loadvm` and keep the seam.
- **CmpLog/RedQueen-style comparison solving and KCOV-over-vsock feedback:** deferred until the lab
  works. KCOV needs `KCOV_REMOTE_ENABLE` for softirq paths, with buffers shipped over vsock (10).
- **Fault injection into a real peer (Fuzztruction-Net):** a stretch idea, with no task yet.

## Open questions carried into the ADR and scaffold

- Is the TOML descriptor format expressive enough for IPv6 extension-header chains and TLV recursion
  without escape hatches?
- Should control-plane fuzzing (netlink, nftables) be in scope, or only packet-plane plus guest setup
  actions?
- What is stock QEMU `loadvm` throughput on our hardware, and at what point is Nyx worth it?
- What is the right token budget for grouped results, and the right group and outlier counts?
- Non-Linux and embedded crash oracles (no KASAN): what's the minimum viable liveness oracle?
