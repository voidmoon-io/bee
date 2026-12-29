#!/usr/bin/env bash
# Mutation testing of bee's scope-enforcement code with cargo-mutants (harness-factory issue 06).
#
# bee's security claims rest on a small amount of code. This script mutates only that code and runs
# only the tests that cover it, so a run measures how many regressions those tests would catch:
#
#   matcher      crates/common/src/matcher.rs     subtree/postfix/segment/star matching,
#                                                 rule_sort_key, fs_open_blocked
#                                                 (tests: bee-common, bee-userspace)
#   attenuation  crates/core/src/attenuation.rs   the policy-subset proof behind delegation and
#                crates/core/src/policy.rs        the grant ceiling (Policy::derive) and the
#                                                 policy types it reads (tests: bee-core)
#   http-scope   crates/core/src/pattern.rs       HostPattern matching/covering and the HttpScope
#                crates/core/src/compiler.rs      build: compile_http*, split_host_port,
#                                                 proxy_scope_fs only (tests: bee-core)
#   http-scope-bee                                the compile_http*/proxy_scope_fs mutants again,
#                crates/core/src/compiler.rs      against bee's tests/http_policy.rs, where the
#                                                 HttpScope build is tested end to end. A mutant
#                                                 either http group catches counts as caught.
#   siem-scope   crates/core/src/compiler.rs      compile_siem*, CompiledSiem::check_query,
#                crates/core/src/siem.rs          BackendCapabilities, QueryWindow (tests: bee-core)
#   proxy-scope  src/proxy_scope.rs               Admissions, the resolve-and-admit bookkeeping;
#                                                 `live::` needs a kernel and is excluded
#                                                 (tests: bee --lib)
#   grants       src/grants/mod.rs                ActivePolicy: ceiling check, leases, recompute
#                src/grants/escalate.rs           escalate (ceiling check, consent, reload),
#                                                 install_narrowing, release_leases,
#                                                 lifecycle_step; the vm-test-only VmReleaseHook
#                                                 is excluded (tests: bee --lib, dynamic_grants,
#                                                 hooks_leases)
#   delegate     src/delegate.rs                  the policy side of delegation: run_inner (depth
#                                                 limit, FR-012 tool check, derive-or-refuse),
#                                                 child_sandbox, worktree_policy,
#                                                 child_escalation*, limits
#                                                 (tests: bee --lib, delegation). child_sandbox's
#                                                 `intercept`/`enforce` branches are compiled out
#                                                 here, so their mutants always survive.
#
# The bee-crate groups build with --no-default-features (no TUI): about 1 min per mutant instead of
# about 4.5 with the default features, and none of the code in scope depends on the TUI.
#
# crates/ebpf is out of scope: cargo-mutants cannot build or test the BPF object.
#
# Usage (from the repository root of a full checkout; bee maintainers run it on the bee-build VM):
#
#   test/mutants.sh                    # every group, one after another
#   test/mutants.sh matcher grants     # just these groups
#   test/mutants.sh matcher -- --list  # anything after `--` goes to `cargo mutants`
#
# Results land in $MUTANTS_OUT/<group>/mutants.out/ (outcomes.json, caught.txt, missed.txt,
# timeout.txt, unviable.txt). A summary line per group is printed at the end.
#
# Environment:
#   MUTANTS_JOBS   parallel scratch builds (default 1). Each job is a full copy of the tree plus its
#                  own target dir; the bee groups need several GB each, so watch `df -h ~`.
#   MUTANTS_OUT    results directory (default target/mutants). On the bee-build VM `target/` is an
#                  mbx-managed symlink that `mbx gc` can delete mid-run; point this elsewhere there.
#
# Install once: `cargo install --locked cargo-mutants` (tested with 27.1.0). Not a CI job.
set -euo pipefail

cd "$(dirname "$0")/.."

export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0

jobs=${MUTANTS_JOBS:-1}
out_root=${MUTANTS_OUT:-target/mutants}
all_groups=(matcher attenuation http-scope http-scope-bee siem-scope proxy-scope grants delegate)

groups=()
extra=()
while (($#)); do
    if [[ $1 == -- ]]; then
        shift
        extra=("$@")
        break
    fi
    groups+=("$1")
    shift
done
((${#groups[@]})) || groups=("${all_groups[@]}")

# Sets `args` to the cargo-mutants arguments for group $1.
group_args() {
    case $1 in
    matcher)
        args=(--workspace -f crates/common/src/matcher.rs
            --test-package bee-common,bee-userspace)
        ;;
    attenuation)
        args=(--workspace -f crates/core/src/attenuation.rs -f crates/core/src/policy.rs
            --test-package bee-core)
        ;;
    http-scope)
        args=(--workspace -f crates/core/src/pattern.rs -f crates/core/src/compiler.rs
            --test-package bee-core
            -F 'pattern\.rs' -F 'compile_http' -F 'split_host_port' -F 'proxy_scope_fs')
        ;;
    http-scope-bee)
        args=(--workspace -f crates/core/src/compiler.rs --test-package bee
            -F 'compile_http' -F 'proxy_scope_fs'
            --no-default-features --cargo-test-arg=--test=core
            --cargo-test-arg=-- --cargo-test-arg=http_policy::
            # cargo-mutants runs the baseline against the mutated package (bee-core), which has no
            # `core` target; the unmutated tree passes it in CI, so skip the baseline.
            --baseline=skip --timeout=120)
        ;;
    siem-scope)
        args=(--workspace -f crates/core/src/compiler.rs -f crates/core/src/siem.rs
            --test-package bee-core
            -F 'compile_siem' -F 'CompiledSiem::' -F 'BackendCapabilities::' -F 'QueryWindow::')
        ;;
    proxy-scope)
        args=(-f src/proxy_scope.rs -E 'live::'
            --no-default-features --cargo-test-arg=--lib)
        ;;
    grants)
        args=(-f src/grants/mod.rs -f src/grants/escalate.rs
            -F 'grants/mod\.rs' -F ' in escalate$' -F 'install_narrowing' -F 'release_leases'
            -F 'lifecycle_step' -E 'VmReleaseHook'
            --no-default-features --features test-support
            --cargo-test-arg=--lib --cargo-test-arg=--test=core
            --cargo-test-arg=--test=test_support)
        ;;
    delegate)
        args=(-f src/delegate.rs
            -F ' in run_inner$' -F 'child_sandbox' -F 'worktree_policy'
            -F 'child_escalation' -F 'DelegationLimits::' -F 'lower_cap'
            --no-default-features --cargo-test-arg=--lib --cargo-test-arg=--test=core)
        ;;
    *)
        echo "unknown group: $1 (groups: ${all_groups[*]})" >&2
        return 1
        ;;
    esac
}

status=0
for g in "${groups[@]}"; do
    group_args "$g"
    out=$out_root/$g
    mkdir -p "$out"
    echo "== $g: cargo mutants ${args[*]}" >&2
    cargo mutants "${args[@]}" --jobs "$jobs" --output "$out" "${extra[@]}" </dev/null || status=$?
done

# A per-group score line, read from outcomes.json (absent after --list).
for g in "${groups[@]}"; do
    f=$out_root/$g/mutants.out/outcomes.json
    [[ -f $f ]] || continue
    python3 - "$g" "$f" <<'EOF'
import json, sys
o = json.load(open(sys.argv[2]))
c, m, u, t = (o.get(k, 0) for k in ("caught", "missed", "unviable", "timeout"))
viable = c + m + t
score = 100.0 * (c + t) / viable if viable else 0.0
print(f"{sys.argv[1]:12} caught {c:4}  missed {m:4}  unviable {u:4}  timeout {t:4}  score {score:5.1f}%")
EOF
done

# cargo-mutants exits 2 when mutants were missed, 3 on timeouts; report that, don't hide it.
exit "$status"
