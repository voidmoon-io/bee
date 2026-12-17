# 01: Deception Core Model, Chain Schema & Fingerprint Hygiene

Status: ready-for-agent

## Goal

Eliminate every tool-fingerprintable and agent-obvious tell from `bee-core::honeytoken` and `src/honeytoken/`, extend the data model and SQLite store to represent **multi-tier deception chains** and **multi-channel seed attribution**, and ship a pure deterministic **stealth/fingerprint linter** in `bee-core`.

## Scope

1. **Zero-fingerprint token & decoy generation (`crates/core/src/honeytoken.rs`, `src/honeytoken/mod.rs`):**
   - Remove `bee_ht_` from any artifact rendered onto disk or into prompts/URLs (keep internal IDs strictly in SQLite).
   - Replace synthetic `SshKey` placeholder (`BEE-SYNTHETIC-SSH-HONEYTOKEN:...`) with a valid OpenSSH `openssh-key-v1\0` Ed25519 private key whose public key SHA-256 fingerprint is stored as a match needle.
   - Generate realistic, provider-accurate token alphabets (base62 / base64url / valid CRC32 checksums where applicable) and AWS `AKIA` keys that encode a caller-supplied or plausible 12-digit AWS Account ID when operating in offline/synthetic mode.
   - Eliminate token reuse across unrelated fields in `EnvCredential` / `ApiKey`; remove `# trace_id =`, `# sts_endpoint =`, `# canary:`, `header = "Authorization: Bearer ..."`, and hardcoded `/c/<token>` path templates.
   - Support **multi-needle matching** (`match_needles: Vec<String>`) per `HoneytokenRecord` so one decoy can track its Access Key ID, IAM ARN, SSH fingerprint, and custom callback handle cleanly.
2. **Deception Chain & Attribution Data Model (`crates/core/src/honeytoken.rs`, `src/honeytoken/store_sqlite.rs`):**
   - Add pure types: `AssetBacking` (`AwsIamUser`, `AwsAssumableRole`, `AwsS3Object`, `AwsSsmParameter`, `AwsSecretsManager`, `LocalSynthetic`), `SeedChannel` (`NeocloudPrompt`, `SourceRepo`, `HostFs`, `K8s`, `HttpApi`, `Manual`), `SeedAttribution` (provider, route, model, `zdr_requested`, `http_status`, `rejected_before_inference`, `persona_id`, `prompt_sha256`), and chain linkage (`chain_id`, `parent_id`, `tier: u8`, `ttl_at`, `iac_state_ref`).
   - Add idempotent SQLite v1 → v2 schema migration in `SqliteHoneytokenStore` preserving existing rows and indexing `chain_id`, `parent_id`, `seed_channel`, and `match_needles`.
3. **Policy & Attenuation Extensions (`crates/core/src/policy.rs`, `crates/core/src/attenuation.rs`):**
   - Add `max_tier`, `allowed_seed_channels`, `allowed_aws_accounts`, `iac_modules_dir`, `default_ttl_secs` to `HoneytokenPolicy` with strict fail-closed validation and monotonic attenuation.
4. **Deterministic Fingerprint Auditor (`bee_core::honeytoken::audit_stealth`):**
   - Pure linter returning structured findings (`StealthFinding { severity, rule, detail }`) that rejects:
     - Any tool/canary substring (`bee_ht`, `honeytoken`, `canary`, `decoy`, `BEE-SYNTHETIC`).
     - Hardcoded `/c/<token>` callback paths.
     - Reused high-entropy secret strings across distinct fields.
     - Invalid PEM / OpenSSH key framing (`openssh-key-v1\0` missing).
     - Malformed AWS `AKIA` structure or mismatched expected Account ID.
     - Unnatural file permission metadata (e.g. `ssh_key` or `aws_credential` not `0600`).
5. **File Permission Support (`src/fileops.rs`, `src/honeytoken/runtime.rs`):**
   - Allow `WriteRequest` in `bee file-worker` to set explicit Unix file mode (`0600` default for `ssh_key`, `aws_credential`, `env_credential`).

## Acceptance Criteria

- `cargo test -p bee-core --locked` passes with unit + property tests covering `audit_stealth`, multi-needle rules, OpenSSH key framing, AWS Account ID encoding/decoding, and policy attenuation.
- `cargo test --features purple --locked --test purple_honeytokens` passes with v1 → v2 SQLite migration test and zero `bee_ht_` / `HONEYTOKEN` / `/c/` strings in rendered artifacts.
- `cargo test --locked --test core_deps_guard` remains green (`bee-core` stays dependency-minimal and `#![forbid(unsafe_code)]`).
