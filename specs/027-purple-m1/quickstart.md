# Quickstart: Purple M1 — Portable Telemetry Observation (`MOON-356`–`MOON-364`)

Repeatable clean-checkout guide for building, testing, and proving Purple M1 against the **voidmoon lab cluster** (`admin@talos-cluster`, namespace `sandbox-range` only).

## Architecture Summary

- **Pure seams (`bee-core`)**: `TelemetryBackend` & `ObservationStore` pure data types (`crates/core/src/siem.rs`), `[policy.siem]` capability & attenuation (`crates/core/src/policy.rs`, `compiler.rs`, `attenuation.rs`). Zero async runtime, zero new dependencies in default builds.
- **Confined worker (`bee siem-worker`)**: Runs in its own kernel scope (egress only to configured backend addresses, zero FS writes, reduced FS reads) and receives backend credentials strictly via its private stdin `Init` frame. Configured credential env vars are stripped from every tool child and subagent.
- **Observation store (`ObservationStore` trait)**: First adapter is `SqliteObservationStore` under `.bee/siem/` (`index.sqlite` + content-addressed `blobs/<aa>/<sha256>`), designed with globally unique IDs, `session_id`/`engagement_id` scoping, and typed entity links so future server-side KV/graph adapters can coordinate multiple sessions.
- **Portable correlation (`MOON-363`)**: Every tool call in a SIEM-enabled session receives a harness-generated opaque marker (`bee-<16-hex>`), recorded on its `Receipt` and exposed to tool children via `$BEE_ACTION_MARKER`. Join precedence: `HarnessMarker` → `TargetIdentity` → `TimeWindow`.

---

## 1. Build & Offline Verification

```bash
# Default build: dependency graph unchanged without `purple`
cargo build --locked
cargo test --locked --test core_deps_guard --test validate

# Build with `purple` feature
cargo build --features purple --locked

# Run all Purple M1 offline tests (policy, mock backend, Loki HTTP fixtures,
# confined bee siem-worker subprocess, SqliteObservationStore, siem_* tools,
# too-early guard, siem_await, untrusted framing, and metrics step classes)
cargo test -p bee-core --locked --test siem_policy
cargo test --features purple --locked \
  --test siem_backend \
  --test siem_loki_and_worker \
  --test siem_tools \
  --test siem_lab_e2e
```

Validate the lab policy (and verify `[policy.siem]` reporting):

```bash
./target/debug/bee validate --policy specs/027-purple-m1/lab-policy.toml
```

Expected output includes:

```text
policy 'purple-m1-lab' is valid and runnable
siem: backends=[loki-lab] sources=[tetragon.process, trawl.connection] max_window=21600s max_rows=500 scan_bytes=2147483648
```

---

## 2. Voidmoon Lab Cluster Telemetry Reference

Observed on `admin@talos-cluster` (2026-12-09):

| Logical Source | Loki Stream Selector | Parser | Key JSON Field Paths | Measured Visibility Lag | Configured `latency_secs` |
|---|---|---|---|---|---|
| `tetragon.process` | `{namespace="kube-system", app="tetragon", container="export-stdout"}` | `json` | `process_exec.process.binary`, `process_exec.process.arguments`, `process_exec.process.pid`, `process_exec.process.pod.namespace`, `process_exec.process.pod.name`, `process_exec.process.pod.container.name`, `node_name`, `time` | ~0.5–3.2s (median ingest delta 0.53s) | `8` |
| `trawl.connection` | `{service_name="trawl-observation", observation_type="connection"}` | `json` | `event_time`, `observed_at`, `source.kind`, `target.node`, `target.interface`, `observation_type` | ~5–10s | `15` |

> **Note on Tetragon network events**: `admin@talos-cluster` currently has no `TracingPolicy` deployed for `process_kprobe` network hooks (`0` kprobe events). Network connection telemetry in the lab cluster is shipped into Loki by Trawl/Zeek (`trawl.connection`). Adding a Tetragon network `TracingPolicy` later only requires adding a source entry under `[siem.backends.loki-lab.sources]` in User configuration — zero code changes.

---

## 3. Configure Operator User Configuration

Merge [`lab-user-config.example.toml`](./lab-user-config.example.toml) into `~/.config/bee/config.toml` (User configuration).

> Never put `[siem]` in `.bee/config.toml` — Project configuration is untrusted and `bee` rejects `[siem]` there.

---

## 4. Run the Lab Cluster Exit Gate (`MOON-364`)

> **Rule**: Lab cluster (`admin@talos-cluster`, namespace `sandbox-range`) **only**.

### 4a. Port-forward lab Loki

```bash
kubectl --context admin@talos-cluster -n monitoring \
  port-forward --address 127.0.0.1 svc/loki 13100:3100
```

Wait until `curl -sSf http://127.0.0.1:13100/ready` succeeds.

### 4b. Run the Automated Lab E2E Proof (Positive + Unreachable-Loki Negative + Credential Hygiene)

In another terminal:

```bash
BEE_LAB_LOKI_ENDPOINT=http://127.0.0.1:13100 \
  cargo test --features purple --locked --test siem_lab_e2e -- --ignored --nocapture
```

What this proves end to end:
1. Spawns the real `bee siem-worker` binary with a sentinel Bearer token delivered strictly over stdin (never in env/argv/logs).
2. Runs a `bash` tool call through `ToolRegistry` that deploys a short-lived Job `bee-pt-$BEE_ACTION_MARKER` in `sandbox-range` reading `/var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null`, waits for completion, and deletes the Job.
3. Calls `siem_await` for the action's receipt ID and `tetragon.process`.
4. Calls `siem_query` against live lab Loki via `bee siem-worker`, verifying:
   - Real Tetragon `process_exec` JSON event(s) for `bee-pt-<marker>` are returned and persisted in `.bee/siem/index.sqlite`.
   - The persisted observation records `join.kind == HarnessMarker` and `join.key == Some(marker)` and survives reopening `SqliteObservationStore`.
   - `siem_get` reads a bounded slice with `Provenance::Remote` (untrusted framing).
5. Runs the exact same query against an unreachable Loki port and verifies:
   - Outcome is `"did not run:"` (`CouldNotRun`), never an empty result.
   - Zero empty observations are written to SQLite.
6. Asserts the sentinel credential never appears in tool outputs, receipts, or the SQLite observation store.

### 4c. Run the Interactive / Headless Scenario via `bee run`

```bash
./target/debug/bee run \
  --scenario specs/027-purple-m1/lab-scenario.toml \
  --provider <your-provider.toml> \
  --siem-scope-advisory
```

*(Omit `--siem-scope-advisory` when running on a BPF-LSM kernel with `--features purple,enforce`.)*

To verify the advisory refusal without the flag on a non-enforcing host:

```bash
./target/debug/bee run \
  --scenario specs/027-purple-m1/lab-scenario.toml \
  --provider <your-provider.toml>
# Expected: refuses to start, naming `--siem-scope-advisory`.
```
