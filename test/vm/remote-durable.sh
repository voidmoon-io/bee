#!/usr/bin/env bash
# Run only inside an isolated guest with BPF LSM enabled.
set -euo pipefail
cd "$(dirname "$0")"
grep -qw bpf /sys/kernel/security/lsm
test -e /sys/kernel/btf/vmlinux
test -x ./bee
# libtest succeeds with no matching tests. Refuse a build missing the enforced client suite.
cases=$(./durable_kernel --ignored --list kernel_recovery_)
for name in kernel_recovery_expired_delegation_keeps_unknown_write_fenced \
    kernel_recovery_child_expires_first \
    kernel_recovery_cancel_does_not_resolve_an_unknown_write \
    kernel_recovery_workflow_scopes_isolate_deadlines_and_descendants \
    kernel_recovery_stops_detached_descendants_before_replacement \
    kernel_recovery_rechecks_authorization_after_reconciliation \
    kernel_recovery_cancels_the_replacement_executor_after_a_second_crash \
    kernel_recovery_cleans_up_an_expired_tool_before_submission_expiry \
    kernel_recovery_clients::cli_to_terminal_to_acp_and_back \
    kernel_recovery_clients::acp_never_reissues_a_tool_interrupted_after_its_effect \
    kernel_recovery_clients::acp_load_leaves_an_admitted_request_idle_until_resume \
    kernel_recovery_clients::missing_receipt_blocks_history_before_any_update \
    kernel_recovery_clients::acp_cancel_settles_the_durable_turn_before_replying \
    kernel_recovery_clients::acp_cancel_during_prompt_startup_reaches_the_driver; do
    grep -Fxq "$name: test" <<<"$cases" || { echo "Missing kernel test: $name" >&2; exit 1; }
done
exec ./durable_kernel --ignored kernel_recovery_ --nocapture --test-threads=1
