# Substrate deployment, 2026-11-04

Authorized: deploy after CI succeeds. Deployment has not occurred.

Candidate: voidmoon-io/agent-substrate branch voidmoon/upstream-20261104,
commit 665b2eb1 (rebased fork plus manual CI trigger).
PR: https://github.com/voidmoon-io/agent-substrate/pull/1
Base: ci/upstream-20261104, an upstream/main snapshot. Stale fork main conflicts;
using the snapshot avoids altering main or the deployed branch.

Blocker: workflow dispatch returns HTTP 422 "Actions has been disabled for this
repository." Repository Actions permissions say enabled=true and allowed_actions=all;
workflow is active. Org permissions inspection returns 403 requiring org-admin or
Actions policies permission / admin:org scope. No CI run was created. Organization
owner must resolve the Actions restriction before retrying; do not bypass CI.

Retry:
  gh workflow run pr-workflow.yaml -R voidmoon-io/agent-substrate --ref voidmoon/upstream-20261104

Live GitOps source: shart-cloud/talos-gitops main d02a969.
Clean preparation worktree: /tmp/bee-talos-upgrade, branch deploy/substrate-20261104.
No GitOps changes committed or applied.

Before deployment:
- Wait for successful CI on the exact candidate, then dispatch its publishing workflow.
- Port deployed voidmoon-io/ax microVM and egress-policy additions to the new API;
  the earlier shart-cloud AX rebase did not include these additions.
- Account for AX Redis-to-PostgreSQL and Substrate v1 API migration. Preserve existing
  suspended tasks and snapshot state. Current AX checkout: /home/jg/git/voidmoon-gh/ax.
- Update worker names ateom-* to ateworker-*, snapshot settings, microVM assets,
  CRD/API versions and GitOps consumer. Select artifacts by exact successful run,
  never whichever run happens to be latest.
- Verify manifest diffs and rollback/migration behavior before updating GitOps main.
- Verify AX task startup, Bee eval, suspend/resume and retained artifacts after rollout.

Update after user merge:
- PR #1 merged into ci/upstream-20261104 at 9990b99e06febce7483a0fc4527de4a68efa63cf.
  It was not a merge into the repository default branch main.
- User confirms both org and repository Actions toggles enabled; repository API
  independently confirms enabled=true and workflow state=active.
- Dispatch against the merged branch still returns 422 with no run created.
- Request ID: 0D44:E3407:11E96A2:3AE5CE2:6AEB699F
  Time: 2026-11-04 17:21:35 UTC.
- Root cause remains unverified. Next owner checks are Actions budgets/payment
  locks and execution-policy insights; if clear, request GitHub Support review.
  Do not claim an organization policy disablement based on this generic error.
