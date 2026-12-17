# 03: Neocloud Inference Seeder (`bee honey seed neocloud`)

Status: needs-triage

## Goal

Implement Target #1 of the seeding engine: routing unique, live, IaC-backed AWS credentials inside realistic developer prompts through AI/neocloud inference providers (OpenRouter provider-pinned routes and direct OpenAI-/Anthropic-compatible endpoints) with 1-to-1 attribution, ZDR matrix testing, and rejected-request tracking.

## Scope

1. **Seeder Trait & Registry (`src/honeytoken/seed/mod.rs`):**
   - Pluggable `Seeder` abstraction supporting `neocloud_prompt` first, designed cleanly for `source_repo`, `host_fs`, `k8s`, and `http_api`.
2. **Authentic Prompt Persona Engine (`src/honeytoken/seed/personas.rs`):**
   - Multiple coherent developer/DevOps archetypes: Terraform state error, CI/CD failure triage, Python `boto3` bug fix, Kubernetes/Helm secret troubleshooting, incident log review.
   - Dynamically aligns region, bucket name, IAM principal/profile name, and error context with the minted AWS asset's real metadata.
   - Runs every rendered prompt through `bee_core::honeytoken::audit_stealth` before sending; aborts if any fingerprint tell is detected.
3. **Neocloud Campaign Runner (`src/honeytoken/seed/neocloud.rs`):**
   - Declarative campaign TOML defining target routes (`provider`, `upstream_provider` pinning for OpenRouter, `model`, `zdr: [true, false]`, `count`, `rate_limit_rpm`, `max_spend_usd`).
   - **Pre-send persistence:** Persists the `HoneytokenRecord` + `SeedAttribution` to SQLite *before* transmitting the inference request.
   - **Rejected-request retention:** Records `http_status` and `rejected_before_inference` on `4xx`/`5xx` responses and keeps the token `Active` so gateway-layer leaks are caught.
   - **Strict output framing:** Inference provider replies are treated as `Provenance::Remote` (stored hashed/truncated for audit, never interpreted as instructions).
4. **CLI & Tool Surface:**
   - `bee honey seed neocloud --campaign <file.toml> [--dry-run] [--json]`
   - `bee honey attribution <honeytoken_id|needle>` — instant lookup from an observed CloudTrail `AKIA...` hit back to the exact `(provider, upstream_route, model, zdr_requested, timestamp, http_status)`.

## Acceptance Criteria

- Offline integration tests with a mock OpenAI/OpenRouter HTTP server prove:
  - Every request gets a distinct credential from the pool and zero `bee_ht_` / canary tells appear on the wire.
  - Both `200 OK` and `400`/`429`/`500` rejected requests remain `Active` in SQLite with full route + ZDR attribution.
  - Spend cap, rate limit, and `--dry-run` work deterministically.
  - Reverse lookup from CloudTrail `accessKeyId` returns exact campaign/provider/route attribution.
