# Talos CI status — 2026-11-04

Prepared fork-owned workflows with pinned actions/runtime images, manual-only
runner-group allowlist, one ephemeral privileged Docker/KVM runner, and optional
publishing gated on tests for the same commit.

Draft PRs:
- https://github.com/voidmoon-io/agent-substrate/pull/2
- https://github.com/voidmoon-io/ax/pull/1
- https://github.com/voidmoon-io/github-admin/pull/8
- https://github.com/shart-cloud/talos-gitops/pull/109

All are pushed. Work copies: /tmp/bee-substrate-ci, /tmp/bee-ax-ci,
/tmp/bee-github-admin, /tmp/bee-talos-upgrade. Application repos and cluster remain
unchanged; new GitOps HelmRelease is suspended. AX work preserves the existing
voidmoon/sync-v0.5 code and does not port the newer rebase.

Validated: actionlint, shellcheck, Terraform validate, ARC 0.15.1 Helm render,
image build/push, local privileged Docker/KVM preflight with separate Docker
storage (final run exit 0). Fresh independent review completed and fixes applied.
No full test suite or Talos CI job has passed.

Runner image: ghcr.io/voidmoon-io/ci-runner:talos-20261104
Digest: sha256:3d0c7f6d1545b307c80dc55ff887855ac16ab964d368b9335984019357e6e478
Package currently private. No personal PAT was stored in cluster.

Activation gates:
1. GitHub still rejects workflow dispatch with HTTP 422 Actions disabled.
2. Current CLI credential lacks org runner-group admin (403); apply github-admin
   PR via authorized administrator/workflow.
3. Make the toolchain image public or configure a Vault-backed pull secret.
4. Load nfsd in managed Talos config, preserving ublk_drv. CONFIG_NFSD=m verified;
   module not active. No machine config mutated. E2E explicitly fails without it.
5. Unsuspend runner HelmRelease after prerequisites; dispatch existing registered
   voidmoon-publish.yaml on voidmoon/talos-ci in each repo. publish defaults false.

Activation guide: GitOps images/voidmoon-ci/README.md. Keep group workflow refs in
sync when moving branches. Self-hosted compute does not bypass GitHub dispatch.

## Activation update

User granted admin:org and made the runner image public.
- github-admin PR #8 merged and applied: runner group voidmoon-ci id 5.
- GitOps PR #109 merged at fec04f92740221e53bf867dfd2e74cbb1ad60fda.
- ARC HelmRelease voidmoon-ci-runners Ready=True; scale set Running, max1.
- Talos CONFIG_NFSD=m is misleading for availability: module file is absent.
  Attempted no-reboot module config failed; our added entry was removed, preserving
  existing ublk_drv. No node reboot occurred.
- User chose dedicated VM for E2E. Provisioned KubeVirt voidmoon-ci-vm/voidmoon-e2e:
  Ubuntu 24.04 dated 20261017 image, host-passthrough+vmx, 4vCPU(request2),12Gi RAM,
  120Gi disk, Manual lifecycle, bootstrap cloud-init Secret with user's public key.
- VM cloud-init done, nfsd loaded. Pinned CI container passed nested Docker, NFS,
  KVM_CREATE_VM ioctl and mount smoke tests. Temporary ephemeral GitHub runner id22
  was observed online and removed; group runner listing empty afterward.
- VM is stopped while idle; disk preserved. Flux voidmoon-ci-vm Ready=True.
- Substrate PR #2 head5d1d5409 routes E2E to groupvoidmoon-ci/labelvoidmoon-e2e,
  matrix sequential, E2E parallelism4. Build/unit jobs stay on ARC.
- Scripts: GitOps scripts/ci-vm/bootstrap.py, guest-setup.sh, run-runner.sh, README.md.
  Each local invocation serves one job in a fresh ephemeral runner container,
  piped registration token over SSH; no PAT stored. Cleanup tested with Ctrl-C.
- AX test-only dispatch accepted! run41900747895 on Talos, currently in progress.
  https://github.com/voidmoon-io/ax/actions/runs/41900747895
- Substrate dispatch remains HTTP422 Actions disabled despite active workflow,
  org/repo enabled, explicit workflow enable and reapplying repo enabled=true.
  This is repo-specific (AX and github-admin Actions work).
- Temporary smoke Jobs and ConfigMaps removed. Current port-forward/console sessions
  may close with stopped VM; no runner left registered.

AX run41900747895 completed SUCCESS on the Talos ARC pool. Race tests, vet and
arm64 build passed; optional publish skipped (publish=false). ARC removed its
runner pod automatically after the job. Setup is operational for AX. Substrate
full CI remains blocked at GitHub dispatch, not VM/runtime readiness.

## Automatic VM lifecycle — completed

GitOps PR #110 merged (b9ee8873935fbe717602d0cc5dd20b1b3883c280).
- `python3 scripts/ci-vm/session.py --run RUN_ID` owns a previously stopped Manual
  VM, creates a localhost tunnel, serves up to four E2E jobs, then stops the VM.
  Cleanup covers job errors, uncertain start responses, SIGINT/SIGTERM, and GitHub
  completion/cancellation. Local flock prevents overlap on this control host.
- `--check` boots/checks/stops without runner registration. Live test passed.
- Guest idle timer powers off after 15min with no labeled CI runner container;
  waiting runners count active and retain the existing 4h maximum lifetime.
  Docker query errors fail closed. Installed in live guest and refreshed cloud-init.
- Live active-runner guard and expired-idle shutdown verified; live SIGTERM shutdown
  verified. Fourteen automated lifecycle/watchdog tests passed, shellcheck/render passed.
- Restart testing found changing VM MAC broke cloud-init's persistent netplan match.
  NIC pinned to original 2e:80:52:b2:78:f2; repeated boot networking now works.
- Flux VM Kustomization was temporarily suspended during NIC testing, then resumed
  and reconciled to merged main. VM remains stopped; disk preserved.
- Work branch ci/vm-auto-stop at /tmp/bee-talos-upgrade; helper code now in GitOps main.
