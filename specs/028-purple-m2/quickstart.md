# Quickstart: Purple M2 — Field Normalization, Portable Detection Rules, Replay Verification & Coverage Findings

Builds directly on Purple M1 (`specs/027-purple-m1/`) to close the full purple-team
detection-engineering loop:

- **Canonical field-mapping profiles (`bee-core::siem_rules`)**: Built-in profiles (`tetragon-v1` /
  `tetragon-process-v1`, `trawl-v1` / `trawl-zeek-connection-v1`, `k8s-audit-v1`, `identity`)
  translate canonical filter fields (e.g. `process.executable`, `process.args`, `k8s.pod.name`,
  `k8s.namespace`, `host.name`) in `LokiBackend::query` and non-destructively enrich returned rows.
- **Portable `DetectionRule` & deterministic replay (`siem_rule_test`)**: Evaluates `all_of`,
  `any_of`, `none_of`, and `threshold` against persisted session observations — enforcing distinct
  control observations and strong joins (`HarnessMarker` / `TargetIdentity`) before granting
  `verdict = "verified"`.
- **Rule export (`siem_rule_export`)**: Renders portable Sigma v2 YAML directly (`format = "sigma"`)
  and backend-native Loki Ruler YAML through the confined `bee siem-worker` (`format = "backend"`,
  `BackendCapabilities.export_rule = true` on `LokiBackend`).
- **Coverage assessment & Finding Ledger citations (`siem_coverage`, `record_finding`)**: Classifies
  harness-verified evidence into `telemetry_blindspot`, `telemetry_only`, or `detection_verified`,
  and validates `siem:<observation-id>` + `siem_rule_test` / `siem_coverage` receipts inside
  `.bee/findings/`.
- **Reusable skill (`skills/purple-detect/SKILL.md`)**: Guides interactive and autonomous purple-team
  runs through the full control + TTP → replay → export → finding cycle.

---

## 1. Build & Offline Verification

```bash
# Pure core rules, field mappings, replay verdicts, coverage, and Sigma rendering
cargo test -p bee-core --locked siem_rules

# Purple M1 + M2 offline integration suite
cargo test --features "findings,purple" --locked \
  --test siem_backend \
  --test siem_loki_and_worker \
  --test siem_tools \
  --test siem_m2 \
  --test siem_lab_e2e
```

---

## 2. Live Voidmoon Lab Exit Gate (`admin@talos-cluster`, `sandbox-range` only)

Port-forward lab Loki (same as Purple M1):

```bash
kubectl --context admin@talos-cluster -n monitoring \
  port-forward --address 127.0.0.1 svc/loki 13100:3100
```

Run the interactive/headless M2 scenario:

```bash
cargo run --features "findings,purple" --locked -- run \
  --scenario specs/028-purple-m2/lab-scenario.toml \
  --provider <your-provider.toml> \
  --siem-scope-advisory
```
