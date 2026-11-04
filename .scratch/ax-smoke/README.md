# Bee on AX: 2026-11-04

Status: needs-triage

Bee was built from the current dirty working tree at base commit
9f991df1cfc6132dc8df9524d06a43a951ce9f59, without default features.
Stripped executable SHA256:
9a25dd6f1ac2512f17357bedf31f112e3181fa1c349f770391bbd8147ca58d52.

Task: default/bee-smoke-20261104-v2. Runner digest is in test/ax/smoke-task.yaml.
Scripted remote read_file and feedback succeeded; transcript is in artifacts/.
Feedback is synthetic, not a model assessment. Collector emits a stable delivery
identity for repeated processing of the same transcript. It does not deduplicate
semantically similar reports and does not contact Linear.

Both real-provider runs failed authentication before turn zero. Anthropic and
OpenRouter proxy access logs each recorded upstream 401, so model capability
and genuine agent feedback remain untested. Investigate proxy credential validity
and refresh before repeating; no credentials were read or changed in this test.

Follow-ups for the AX fork (origin https://github.com/shart-cloud/ax):
- ax ssh currently does not forward stdin. Add explicit stdin streaming with EOF
  and cancellation tests, or expose guest WriteFile/ReadFile as upload/download.
  Temporary guest WriteFile uploader proved 16 MB artifact transfer works.
- Keep runner image and control plane versions aligned. The local GitOps digest
  failed parsing createTime; live server's default runner worked.
- AX Running describes runner readiness, not child success. Persist command exit
  and artifact manifest so orchestration can score a finished Bee run correctly.

Bee follow-ups: publish an image including Bee and fixtures, replace debug upload
bootstrap with a bounded task command, export feedback with run provenance, and
add a retryable delivery outbox plus evidence review before Linear delivery.
No Linear issue has been created. No AX fork changes have been committed.
