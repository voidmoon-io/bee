# Orchestrator release plan

Stop at Phase 26 for the first production release. Phase 0 covers preparation.
Phases 1–25 and their cleanup steps form the current implementation. Phase 26
qualifies the release. Reopen a phase if its exit test fails.

## 24. Enforce limits for external workflows

Both external executors use the [same activation lifecycle](../src/workflow/external.rs).
With `--policy`, each activation gets a BPF-LSM scope and cgroup with CPU,
memory and process limits. The service enforces an elapsed-time deadline.
Children, retries and compensation inherit the operator policy. The journal
pins the policy across restarts. Explicit `--host` remains unconfined.

**Exit test passed.** The [kernel test](../tests/durable_kernel.rs) checks
the live limits and denies journal writes from two concurrent workflows.
One completes while the other's detached descendant is still alive. The
deadline removes the descendant and scope, leaving the tool claim uncertain.
Reopening the journal in host mode fails. The [CLI tests](../tests/workflow_program.rs)
also cover overlapping write grants and unavailable tools in child workflows.

## 25. Close the remaining recovery gaps

The orchestrator claims each stage and fan-out item before dispatch. Explicit
[reconciliation](../crates/orchestrator/README.md#recovery-boundaries) replaces
automatic retry of unconfirmed work. Trigger handoffs retain the run ID and
proposed cursor. The external executor records usage before removing the
cgroup and recovers surviving counters after a crash.

**Exit tests.** The [process tests](../crates/orchestrator/tests/stages.rs)
kill the owner after stage admission, effect admission, a visible write, its
tool receipt and its stage receipt. Each restored run produces one write.
[Journal tests](../crates/orchestrator/tests/replay.rs) verify that compaction
and SQLite backup preserve completed receipts, active claims and charges.
[CLI tests](../tests/declarative_workflows.rs) replay an export from the
Phase 24 binary and exercise a lost stage receipt. Additional tests cover
[trigger handoffs](../tests/trigger_workflows.rs), [session observers](../tests/durable_command.rs),
[nested delegation](../tests/durable_delegation.rs) and [kernel recovery](../tests/durable_kernel.rs).

**Load measurement.** Four concurrent SQLite writers admitted 2,048 events
on this development machine in 22.74 seconds. Admission took 30.45 ms at
the 95th percentile and 5.05 seconds at the maximum. One write needed a
busy retry. Drain and compaction took 19.55 seconds and left zero queued
runs. The journal directory including WAL sidecars grew from 238,776 bytes
to 52,775,264 bytes queued and 52,996,448 bytes after drain and compaction.
Compaction retires history and can leave allocated pages for reuse. These
measurements describe this local run. Repeat on the deployment filesystem
during release qualification.

```sh
cargo test --locked -p bee-orchestrator --all-features --test replay sustained_journal_load -- --ignored --nocapture
```

A reboot can destroy kernel counters. The timeline counts such unmeasured
activations. A stale backup cannot contain effects that happened after its
snapshot. Verify those against external evidence before admitting work.

## 26. Qualify and ship the worktree

Inventory tracked and untracked files, separate unrelated research and check
that every required source, fixture and migration ships in a clean checkout.
Run the CI feature matrix, documentation checks, enforcement VM tests,
client interoperability tests and an upgrade rehearsal. Compare new and
existing installs. Document backup, rollback and operational limits. Review
the final diff and resolve release blockers.

**Exit test.** A clean checkout builds and passes the release matrix. An
operator can upgrade, restart, inspect, reconcile and restore a sample
deployment using the published instructions alone.

### Qualification procedure

Use a fresh checkout of the candidate with the committed lockfiles. Run the
[CI jobs](../.github/workflows/ci.yml), including native macOS and Windows
portable-library tests. Cross-target type checks alone do not exercise the
native filesystem implementations. Run all three [live kernel gates](../test/vm/README.md)
on Linux with KVM. Keep their logs and the source tree ID with the results.

Follow the [upgrade and recovery runbook](orchestrator-operations.md). The
[release rehearsal](../test/orchestrator-release.py) runs against the durable
CLI in CI. Before rollout, repeat it with the actual previous executable
and rehearse a stopped backup and restore on the deployment filesystem.
Retain the pre-upgrade backup until the external effects have been verified.

Distributed scheduling, additional workflow editors and a new plugin ecosystem
are separate projects. They do not extend this release plan.
