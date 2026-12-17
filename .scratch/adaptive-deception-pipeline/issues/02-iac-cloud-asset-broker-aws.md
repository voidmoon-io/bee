# 02: Live AWS IaC Asset Broker & Guardrail Modules

Status: needs-triage

## Goal

Provision real, live, strictly quarantined AWS deception assets (Tier-0 IAM Users/Keys, Tier-1 Assumable Roles + S3/SSM/SecretsManager breadcrumbs, Tier-2 lateral decoys) via curated OpenTofu/Terraform modules driven by a policy-confined IaC broker in Bee.

## Scope

1. **Curated AWS IaC Modules (`iac/aws-deception/`):**
   - `guardrails/`: Immutable IAM Permission Boundary (`DeceptionBoundary`) + AWS Organizations SCP template + CloudTrail (management + S3/Lambda data events) + EventBridge alert routing + AWS Budgets hard cap.
   - `scaffold/`: Lived-in decoy account resources (plausible VPC/bucket/parameter naming, realistic object timestamps/content) so the account never looks empty.
   - `tier0-iam-lure/`: Mints a pool of live IAM users + Access Key pairs with realistic service names (`ci-artifact-reader-*`, `svc-telemetry-sync-*`), attached to `DeceptionBoundary`, granted realistic read/list calls (`sts:GetCallerIdentity`, `iam:ListAttachedUserPolicies`, `s3:ListAllMyBuckets`, `s3:GetObject` on scoped staging bucket, `ssm:DescribeParameters`).
   - `tier1-role-breadcrumb/`: Dynamically adds an S3 object / SSM parameter / terraform snippet into the Tier-0 visible surface pointing to an assumable Tier-1 IAM Role (`sts:AssumeRole`) with read visibility into decoy Secrets Manager entries or secondary staging buckets (still bound by `DeceptionBoundary`).
   - `tier2-lateral-trap/`: Secondary cross-role pivot or decoy endpoint credential for extended TTP capture.
2. **Confined IaC Broker (`src/honeytoken/iac.rs`):**
   - `AssetProvider` trait + `AwsIacProvider` invoking inode-pinned `tofu` (or `terraform`) against operator-vetted `[policy.honeytoken].iac_modules_dir` only (never arbitrary model-authored HCL).
   - Verifies AWS Caller Identity matches `[policy.honeytoken].allowed_aws_accounts` before `apply`/`destroy` (fail-closed).
   - Pulls AWS credentials exclusively from operator User configuration (`~/.config/bee/config.toml`), never `.bee/config.toml` or model-visible env.
   - Automatically registers minted credentials + ARNs + `iac_state_ref` + `ttl_at` into `SqliteHoneytokenStore` (encrypted/restricted local store permissions `0600`) and tears down expired chains via `bee honey gc` / `honey_retire`.

## Acceptance Criteria

- Offline tests verify plan/apply/destroy argument construction, account-ID allowlist refusal, `max_active` / `max_tier` enforcement, and credential isolation (AWS secrets never leak into receipts/tool outputs).
- `tofu validate` / `terraform validate` passes on all modules in `iac/aws-deception/`.
- Documented operator quickstart for bootstrapping a quarantined AWS canary account with SCP + Permission Boundary + CloudTrail → SIEM/EventBridge.
