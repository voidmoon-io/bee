# Adaptive Red → Purple Deception Pipeline (Cloud-Backed Honeytokens & Neocloud Seeding)

Status: draft (awaiting operator review before Phase 1 implementation)

## Problem

Bee's current honeytoken subsystem ([crates/core/src/honeytoken.rs](../../crates/core/src/honeytoken.rs), [src/honeytoken/](../../src/honeytoken/)) provides solid policy scoping, sandboxed `bee file-worker` writes, SQLite persistence, and SIEM rule export — **but it is built around static, synthetic, easily fingerprinted decoys**:

1. **Tool-fingerprintable tells:**
   - Hardcoded `bee_ht_<24-hex>` prefix ([src/honeytoken/mod.rs:76](../../src/honeytoken/mod.rs)) rendered into `sk_live_bee_ht_...`, URLs (`/c/bee_ht_...`), comments (`# trace_id = ...`, `# canary: ...`).
   - Synthetic SSH key base64-encodes literal `BEE-SYNTHETIC-SSH-HONEYTOKEN:...` and fails `ssh-keygen -y` / OpenSSH `openssh-key-v1\0` parsing.
   - Synthetic AWS `AKIA...` keys use FNV-1a base32 rather than a real AWS Account ID, and fail live `sts:GetCallerIdentity` validation.
   - Embedded HTTP listener ([src/honeytoken/listener.rs](../../src/honeytoken/listener.rs)) returns `200 OK {"status":"ok"}` for every route/method, disables keep-alive, and awaits SQLite writes synchronously on hits (timing side-channel).
2. **Agent-obvious tells:**
   - Identical canary string reused across four fields in `.env` decoys; cliché hosts (`db.internal`, `canary.example.test`, `:project_root/decoys`); zero environmental gravity or file permission/timestamp realism.
3. **Static dead ends miss adversary TTPs:**
   - A synthetic credential that fails its first validation call only tells you *someone tried it once*. It tells you nothing about post-compromise enumeration, lateral movement, persistence tooling, or operator vs. automated sweeper behavior.
4. **Priority threat surface — AI / Neocloud Inference Leakage:**
   - Recent research (HD Moore / Dragos, Nov 2026) demonstrated widespread prompt interception at compromised AI inference gateways, third-party marketplace resellers, and broken Zero Data Retention (ZDR) routes — including theft of credentials from **rejected (4xx/5xx)** requests before inference even runs.
   - Detecting and profiling these leaks requires **real, live, cloud-backed credentials** embedded inside natural engineering prompts, routed across inference providers with exact 1-to-1 attribution and zero honeytoken tells.

## Vision & Core Design Principles

1. **Live, IaC-provisioned cloud assets first:** Honeytokens are real AWS IAM principals, access keys, assumable roles, S3 objects, SSM parameters, and Secrets Manager entries provisioned via OpenTofu/Terraform inside a dedicated, strictly quarantined canary AWS account. `sts:GetCallerIdentity` *succeeds*.
2. **Adaptive progressive escalation ("Breadcrumb Chaining"):** A **Deception Agent** watches CloudTrail/SIEM telemetry for Tier-0 activity and dynamically rolls out Tier-1 and Tier-2 breadcrumbs via IaC directly in the adversary's observed path (e.g., an S3 object or SSM parameter leading to an assumable role with slightly wider quarantined visibility) to maximize TTP harvesting.
3. **Zero-fingerprint invariant:** No deployed artifact, prompt, IAM name, URL path, or listener response may ever contain Bee identifiers (`bee_ht_`, `canary`, `honey`, `decoy`), Thinkst-style known account IDs, repeated template strings, or catch-all `200 OK` HTTP behavior. Every artifact passes a **deterministic fingerprint linter** and an isolated **cold-reader skeptic gate** before deployment.
4. **Hard blast-radius containment:** Every cloud asset is permanently bound by an immutable IAM Permission Boundary + recommended AWS Organizations SCP denying production access, billing/org changes, GPU/Bedrock spend abuse, and uncontrolled persistence, plus hard TTL teardown and per-campaign caps in `[policy.honeytoken]`.
5. **Pluggable multi-target seeding engine — Neocloud first:** The engine separates **Asset Provisioning** (`AssetProvider`: AWS IaC, local synthetic, future GitHub/GCP/K8s) from **Seeding Channels** (`Seeder`: `neocloud_prompt` first, then `source_repo`, `host_fs`, `k8s`, `http_api`).
6. **Distributed by default:** Seeders, listeners, the IaC broker and Deception Agents may run on many nodes. A shared **Postgres deception ledger** (PlanetScale; Workers via Cloudflare Hyperdrive, Rust nodes direct) is the source of truth for tokens, needles, attributions, trips and chains. SQLite remains the single-node/offline backend and optional local outbox (see issue 07).
7. **Closed Red → Purple loop:** Observed adversary TTPs flow directly into Bee's Finding Ledger (`.bee/findings/ledger.jsonl`), ATT&CK Coverage Matrix (`siem_coverage_matrix`), and `purple-detect` rule verification so every newly observed adversary technique becomes a verified detection rule.

## Architecture

> **Superseded in part (2026-12-13):** see [ARCHITECTURE.md](./ARCHITECTURE.md). A Cloudflare control-plane Worker owns the ledger (PlanetScale via Hyperdrive) and deploys into AWS/GCP through OIDC federation. Bee nodes enroll with it, register agents, and deploy/lease through its API. New issues: 08 control plane (MOON-397), 09 OIDC + deploy engine (MOON-398), 10 Bee client (MOON-399).

```text
                        ┌──────────────────────────────────────────────┐
                        │        Operator User Configuration           │
                        │  (~/.config/bee/config.toml: AWS canary acct │
                        │   creds, SIEM backends, inference API keys)  │
                        └──────────────────────┬───────────────────────┘
                                               │
            ┌──────────────────────────────────┴──────────────────────────────────┐
            ▼                                                                     ▼
┌───────────────────────┐      ┌──────────────────────────────┐      ┌─────────────────────────┐
│  IaC Asset Broker     │      │   Stealth & QA Gate          │      │   Seeder Engine         │
│  (OpenTofu/Terraform) │─────▶│ 1. Deterministic Linter      │─────▶│ 1. neocloud_prompt (P1) │
│  • AWS Guardrails/SCP │      │    (no bee_ht_, valid format │      │ 2. source_repo          │
│  • Lived-in scaffold  │      │     & acct-ID, no reuse)     │      │ 3. host_fs              │
│  • Tier 0/1/2 pools   │      │ 2. Cold-Reader Skeptic Agent │      │ 4. k8s                  │
│  • TTL auto-teardown  │      │    (deception-skeptic)       │      │ 5. http_api (personas)  │
└───────────▲───────────┘      └──────────────────────────────┘      └────────────┬────────────┘
            │                                                                     │
            │  IaC Escalation (Tier 0 → Tier 1 → Tier 2)                          │ 1-to-1 Attribution
            │  bounded by [policy.honeytoken]                                     │ (recorded BEFORE send,
            │                                                                     │  kept even on 4xx/5xx)
┌───────────┴───────────┐      ┌──────────────────────────────┐      ┌────────────▼────────────┐
│   Deception Agent     │◀─────│   Deterministic Trigger      │◀─────│  Telemetry & Store      │
│ (skills/purple-       │ wake │  (bee trigger / CloudTrail   │ trip │  • SQLite Deception DB  │
│  deception + workflow)│      │   SIEM / EventBridge / HTTP) │      │    (chains, tiers, TTPs)│
│ • Classifies TTPs     │      │  Zero LLM tokens while idle  │      │  • CloudTrail → SIEM    │
│ • Tailors next lure   │      └──────────────────────────────┘      │  • Persona Listener     │
│ • Writes Finding      │                                            └─────────────────────────┘
│   Ledger + ATT&CK     │──────▶ purple-detect (author & replay-verify detections for new TTPs)
└───────────────────────┘
```

### Deception Chain Model (Progressive Breadcrumb Escalation)

Each engagement manages one or more **Deception Chains** stored in `.bee/honeytokens/honeytokens.sqlite` (schema v2):

| Tier | Asset Examples (AWS IaC) | What Adversary Sees / Can Do | Signal Harvested |
|---|---|---|---|
| **Tier 0** (Initial Lure) | Live IAM User + Access Key (`ci-artifact-reader`, `svc-telemetry-sync`, etc.) | `sts:GetCallerIdentity` succeeds; `iam:ListAttachedUserPolicies`; `s3:ListAllMyBuckets`; `s3:GetObject` on a lived-in staging bucket; `ssm:DescribeParameters` | Leak attribution (exact neocloud provider/route/ZDR/prompt), time-to-first-use, initial validation tool (`aws-cli`, `boto3`, `trufflehog`, `pacu`), source IP/ASN |
| **Tier 1** (Adaptive Breadcrumb) | Dynamically seeded S3 object / SSM parameter / Terraform state snippet referencing an assumable IAM Role (`ops-audit-readonly`) with explicit trust & session policy | Adversary finds the breadcrumb in the exact service they probed and runs `sts:AssumeRole`; gains read access to decoy Secrets Manager entries, ECR repo metadata, or staging configs | Distinction between dumb key-sweepers vs. interactive/agentic operators; lateral movement preferences; Secrets Manager / Bedrock / IAM enumeration patterns |
| **Tier 2** (Deep TTP Capture) | Secondary cross-role pivot, decoy internal webhook/API persona, or decoy SSH bastion key / git repo | Deeper sandboxed interaction with full request/command telemetry; persistence attempts (`CreateAccessKey`, `CreateUser`, `PutUserPolicy`) denied by boundary and logged in full | Full post-exploitation playbook, C2/exfil infrastructure, persistence techniques, custom agent prompts/tooling |

### Target #1: Neocloud Inference Seeder (`neocloud_prompt`)

Designed around the HD Moore (Nov 2026) methodology and hardened against future AI-assisted secret triagers:

1. **Pre-Send Attribution Binding:** Before the HTTP request leaves Bee, the seeder binds a unique Tier-0 live AWS credential to `(campaign_id, provider, upstream_route, model, zdr_requested, persona_id, prompt_sha256)`.
2. **Track Rejected Requests:** Even if the provider returns HTTP `400`/`401`/`403`/`429`/`5xx` (gateway rejection before inference), the token remains `Active` with `rejected_before_inference = true` — catching front-door gateway compromises.
3. **Coherent Engineering Prompt Personas:** Each prompt embeds the credential naturally inside a realistic developer task (Terraform S3 backend error, GitHub Actions CI failure log, Python `boto3` pagination bug, Kubernetes Secret/Helm diff, incident triage snippet):
   - Account ID, region, bucket names, and IAM user names are internally consistent with the real IaC-provisioned AWS resource.
   - Every prompt varies style, variable naming, stack trace, and task framing so automated dedup/canary filters cannot cluster them.
   - Zero `bee_ht_`, `canary`, `honey`, `decoy`, or synthetic placeholder strings anywhere in prompt or token.
4. **ZDR & Route Matrix:** Supports structured sweeps across OpenRouter provider-pinned routes (`provider.order` / `provider.allow_fallbacks = false`, ZDR header/flag on vs. off) and direct OpenAI-/Anthropic-compatible neocloud endpoints, strictly bounded by campaign spend cap and rate limit.

### Policy & Security Invariants

Extensions to `[policy.honeytoken]` in [crates/core/src/policy.rs](../../crates/core/src/policy.rs) (all strictly monotonic under `crates/core/src/attenuation.rs`):

- `max_tier: Option<u8>` — maximum escalation depth a Deception Agent may trigger (default `0`, i.e., no automatic escalation unless operator grants it).
- `allowed_seed_channels: Vec<SeedChannel>` — explicit allowlist (`neocloud_prompt`, `source_repo`, `host_fs`, `k8s`, `http_api`).
- `allowed_aws_accounts: Vec<String>` — exact 12-digit canary AWS account IDs that IaC provisioning is permitted to target (fail-closed; prevents ever touching a non-canary account).
- `iac_modules_dir: Option<String>` — concrete path to operator-vetted OpenTofu/Terraform modules; agent cannot author arbitrary Terraform HCL.
- `default_ttl_secs: Option<u64>` — mandatory expiration for automatic IaC cleanup.
- **Credential isolation:** AWS provisioning credentials and neocloud API keys live strictly in User configuration (`~/.config/bee/config.toml`), never in `.bee/config.toml`, and are passed only to confined workers (never exposed to model-visible tool outputs or `bash`).
- **Untrusted framing:** All CloudTrail events, source IPs, user-agents, HTTP request headers/bodies, and inference responses enter the Deception Agent strictly inside `Provenance::Remote` (`<untrusted-data>`) envelopes.

## Phased Rollout & Issue Breakdown

| # | Issue | Phase | Kind | Status |
|---|---|---|---|---|
| 01 | [Deception Core Model, Chain Schema & Fingerprint Hygiene](./issues/01-deception-core-model-and-fingerprint-hygiene.md) | Phase 1 | code (`bee-core`, `src/honeytoken`) | `ready-for-agent` |
| 02 | [Live AWS IaC Asset Broker & Guardrail Modules](./issues/02-iac-cloud-asset-broker-aws.md) | Phase 1 | code + IaC (`iac/aws-deception/`, `src/honeytoken/iac.rs`) | `needs-triage` |
| 03 | [Neocloud Inference Seeder (`bee honey seed neocloud`)](./issues/03-neocloud-inference-seeder.md) | Phase 1 | code (`src/honeytoken/seed/`) | `needs-triage` |
| 04 | [Adaptive Deception Agent & CloudTrail → Escalation Loop](./issues/04-deception-agent-and-adaptive-escalation.md) | Phase 2 | code + skill + workflow | `needs-triage` |
| 05 | [Cold-Reader Skeptic Gate & Stealth Eval Harness](./issues/05-cold-reader-skeptic-gate.md) | Phase 2 | skill + eval | `needs-triage` |
| 07 | [Distributed Deception Ledger (Postgres source of truth)](./issues/07-distributed-deception-ledger.md) | Phase 1 | code (`src/honeytoken/store_postgres.rs`) | `needs-triage` |
| 06 | [Persona HTTP Listener Hardening & Multi-Target Seeders](./issues/06-listener-realism-and-multi-target-seeders.md) | Phase 3 | code (`listener.rs`, seeders) | `needs-triage` |

## Risks & Mitigations

- **Cloud spend / abuse on live AWS canary keys:** Mitigated by mandatory IAM Permission Boundary + Organizations SCP denying Bedrock/SageMaker/EC2/Lambda/RDS/NAT/KMS creation, AWS Budgets hard alerts, and `max_active` + `default_ttl_secs` auto-teardown.
- **Prompt injection via CloudTrail fields:** Adversaries can craft malicious `userAgent` or `roleSessionName` strings targeting the Deception Agent. Mitigated by strict `Provenance::Remote` framing, typed tool schemas (`honey_escalate` only selects from vetted IaC module presets, never raw HCL), and `[policy.honeytoken].max_tier` enforcement in Rust.
- **Legal / responsible disclosure on neocloud findings:** Campaigns only target authorized/operator-owned API accounts and follow strict rate limits, spend caps, and zero-harm read-only prompts; leak attribution records evidence hashes and CloudTrail receipts suitable for coordinated disclosure.
- **Canary account burn / fingerprinting:** If an AWS Account ID becomes publicly known as a canary account, smart agents will ignore keys from it. Mitigated by supporting **account rotation** (`allowed_aws_accounts` pool) and lived-in IaC scaffolding with realistic naming and varied personas.

## Open Questions

- Confirm preferred IaC binary (`tofu` vs `terraform`) and CloudTrail ingestion path (existing Loki/Elastic SIEM backend vs. direct AWS CloudTrail/EventBridge).
