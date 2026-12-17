# 04: Adaptive Deception Agent & CloudTrail → Escalation Loop

Status: needs-triage

## Goal

Close the adaptive **Red → Purple** loop: deterministically detect CloudTrail/SIEM trips on Tier-0 credentials, wake an attenuated **Deception Agent**, classify adversary TTPs, dynamically roll out Tier-1/Tier-2 IaC breadcrumbs in the adversary's path, and feed observed TTPs into the Finding Ledger and `purple-detect`.

## Scope

1. **Zero-LLM Trip Detection (`bee trigger` / SIEM / EventBridge):**
   - CloudTrail field-mapping profile (`cloudtrail-v1`) in `bee-core::siem_rules` normalizing `userIdentity.accessKeyId`, `userIdentity.arn`, `eventSource`, `eventName`, `sourceIPAddress`, `userAgent`, `errorCode`, `requestParameters`.
   - Deterministic `bee trigger` probe (or EventBridge webhook trigger) polling SIEM / CloudTrail for any live honeytoken needle; zero LLM spend while idle.
2. **Adaptive Escalation Tool (`honey_escalate`):**
   - Exposed under `[policy.honeytoken]` when `max_tier > 0`.
   - Takes `parent_honeytoken_id`, `target_tier`, `preset` (e.g., `s3_role_breadcrumb`, `ssm_role_breadcrumb`, `secretsmanager_pivot`), and `rationale` citing `siem:<obs_id>` + `trip_id`.
   - Enforces `target_tier <= parent.tier + 1`, `target_tier <= policy.max_tier`, `live < max_active`, and immutable `DeceptionBoundary`.
3. **Deception Agent Skill & Workflow (`skills/purple-deception/SKILL.md`, `workflows/deception-escalate.toml`):**
   - Receives `Provenance::Remote`-framed CloudTrail trip bundle.
   - Classifies adversary behavior: automated key-sweeper vs. interactive/agentic explorer, observed MITRE ATT&CK techniques (`T1078.004`, `T1580`, `T1530`, `T1552.005`, `T1098`, etc.), tooling fingerprint.
   - Decides whether to escalate (`honey_escalate`) based on what the adversary actually enumerated (e.g., if they ran `s3:ListBuckets`, seed the Tier-1 assumable role breadcrumb in S3; if they ran `ssm:DescribeParameters`, seed it in SSM).
   - Records structured findings into `.bee/findings/ledger.jsonl` citing `siem:<obs_id>`, `trip_id`, and `chain_id`, and hands novel TTPs off to `purple-detect` for portable Sigma/Loki/Elastic rule verification.

## Acceptance Criteria

- End-to-end offline simulation test: mock CloudTrail hit on Tier-0 key → deterministic trigger wakes Deception Agent → agent classifies TTPs → calls `honey_escalate` within policy bounds → IaC stub provisions Tier-1 role breadcrumb linked to `chain_id` → Finding Ledger entry recorded with valid `siem:<obs_id>` citation.
- Prompt-injection test: hostile CloudTrail `userAgent` / `roleSessionName` trying to escalate beyond `max_tier` or outside `allowed_aws_accounts` is framed as untrusted data and refused by policy.
