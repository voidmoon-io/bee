# Mutation testing of scope-enforcement code

Status: done

## Problem

bee's security claims rest on a small amount of code: the policy-subset proof for delegation,
`bee_common::matcher`, `proxy_scope`, `HttpScope`, and the grant reload path. Bugs like the
eBPF `match_subtree` trailing-slash miss (TRIAGE f009) got past the tests. We don't know how many
regressions in this code the tests would catch.

## Change

- Run `cargo-mutants` on those modules only, on the bee-build VM. Never on the laptop.
- Script: `test/mutants.sh`, listing the files in scope, writing results under `target/mutants/`.
- Not a required CI job. Run it manually or nightly.
- Each surviving mutant becomes either a new test or a note saying why it is equivalent.

## Acceptance

- First run's mutation score per module recorded in `## Comments`.
- Every surviving mutant in the matcher and policy-subset code is killed by a new test or
  marked equivalent with a reason.
- eBPF-side code (`crates/ebpf`) is out of scope for `cargo-mutants`; note any manual mutations
  tried on the VM separately.

## Comments

### 2026-12-03: first run and survivors (PR https://github.com/voidmoon-io/bee/pull/95)

This adds `test/mutants.sh` (cargo-mutants 27.1.0, run on bee-build). It is not a CI job.

#### Mutation scores

How the score is computed: caught + timeout, divided by caught + missed + timeout. Unviable mutants (ones that don't compile) are left out.

All runs used cargo-mutants 27.1.0 on the bee-build VM. The first run was against base `7574b7b`. The re-runs were against this branch before the rebase onto the 7 newer `main` commits.

| Group | Files | First run (caught / missed / unviable / timeout) | Score | After new tests | Score |
|---|---|---|---|---|---|
| matcher | `crates/common/src/matcher.rs` | 100 / 12 / 3 / 14 | 90.5% | 110 / 2 / 3 / 14 | 98.4% (both survivors equivalent) |
| attenuation | `crates/core/src/attenuation.rs`, `policy.rs` | 145 / 48 / 9 / 0 | 75.1% | 189 / 4 / 9 / 0 | 97.9% (all 4 survivors equivalent) |
| http-scope (bee-core tests) | `crates/core/src/pattern.rs`, `compiler.rs` (`compile_http*`, `split_host_port`, `proxy_scope_fs`) | 22 / 37 / 5 / 0 | 37.3% | 50 / 9 / 5 / 0 | 84.7% |
| http-scope-bee (bee `tests/http_policy.rs`) | the same 37 `compiler.rs` mutants | 20 / 13 / 4 / 0 | 60.6% | (not re-run) | |
| http-scope, both groups combined | | 17 missed of 59 viable | 71.2% | 2 missed of 59 viable | 96.6% (both equivalent) |
| proxy-scope | `src/proxy_scope.rs` (`Admissions`; `live::` excluded) | 15 / 0 / 2 / 1 | 100% | | |
| grants | `src/grants/mod.rs`, `escalate.rs` (`escalate`, `install_narrowing`, `release_leases`, `lifecycle_step`) | 63 / 17 / 7 / 0 | 78.8% | `--iterate` over the 17 survivors: 15 caught, 2 missed | 97.5% |
| delegate | `src/delegate.rs` (policy functions; see below) | 28 / 24 / 7 / 0 | 53.8% | `--iterate` over the 24 survivors: 4 caught, 19 missed, 1 unviable | 62.7% |

Timeouts are infinite loops, for example `+=` replaced by `*=` on a zero index. A hung test still counts as a detected mutant.

#### Remaining survivors and why

**Matcher, both equivalent**
- `matcher.rs:94` `sp + 1` → `sp * 1` in `bounded_star_match`. After backtracking, the loop re-reads the `*` at `sp` and lands in exactly the state the original reaches. It only takes one extra iteration.
- `matcher.rs:140` `0x2_0000 + len` → `0x2_0000 * len` in `specificity`. The mutated value is still monotonic in `len`, and it still sits above the segment tier for every `len ≥ 1`. `rule_sort_key` is only ever compared, never stored. An empty postfix pattern matches nothing anyway.

**Policy-subset proof (`attenuation.rs` + `policy.rs`), all four equivalent**
- `attenuation.rs:68` `inner.len() > outer.len()` → `>=` in `prefix_contains`. The equal-length case is already decided by the `inner == outer` check just above. When the lengths are equal but the bytes differ, `starts_with` is false.
- `policy.rs:267`, `:271`, `:278`: the memory-max visitor's `visit_none`, `visit_unit` and `visit_some` replaced by `Ok(Default::default())`. `Default` for `Option` is `None`, which is what `visit_none` and `visit_unit` return already. `visit_some` is unreachable because the field is read with `deserialize_any`, which never calls it.

**HttpScope (`compiler.rs`), both equivalent**
- `compiler.rs:365` `p.len() > d.len()` → `>=`, and `:367` `d.len() > p.len()` → `>=`, in `proxy_scope_fs`.
  - In `covered`, an equal-length `p` that starts with `d` equals `d`, and the `p == *d` check before it has already returned true.
  - In `retain`, `d == p` cannot happen, because `p` would have been `covered`.

**Grants: not observable without a kernel scope**
- `escalate.rs:150` (`escalate`) and `:191` (`install_narrowing`): `candidate.active() != active.active()` → `==` decides whether to reload the scope. On the host sandbox, `reload` does nothing, so host tests cannot see the difference. The real reload is covered by the VM matrix (`lease-release` and the escalation cases).

**Delegate**
- Compiled out of this build, which uses `--no-default-features`:
  - `child_sandbox:1286` ×2 and `:1347` ×2 are under `cfg(feature = "intercept")`.
  - `:1316` ×3 is under `cfg(feature = "enforce")` and needs a kernel scope.
- Equivalent in reachable states:
  - `run_inner:389` delete `!` in `tool == "task" && !child_may_delegate`. A parent running a `task` call always holds `task`, so checking it against the parent's registry never refuses.
  - `worktree_policy:877` `>` → `>=` only differs when the parent workdir is `/` (`//.git` vs `/.git`, the same path).
  - `worktree_policy:891` (`>` → `==`, `<`, `>=`) trims a trailing slash from a canonicalised common git dir. Canonical paths never have a trailing slash, and the common git dir is never `/`.
- Not killed, left open: `worktree_policy:896` `!=` → `==` skips the `Read` grant on the common git dir. In a standard worktree that dir is `{root}/.git`, which already got `Read` on the line before. It would only matter when the parent checkout is itself a linked worktree or uses `--separate-git-dir`. A test needs a real nested-worktree fixture.
- Outside scope, not examined: six "delete field" mutants. They are `progress` (`run_inner:597`), `provenance` (`run_inner:669`), and `is_error`, `truncated`, `original_len` and `provenance` in the harness `ToolResult` (`:1229`–`:1232`). They concern progress reporting and result metadata, not policy. The four `harness` ones passed the group's `-F` filter even though `harness` matches none of its regexes; I didn't find out why. They were tested and reported anyway.

#### What the first run found untested (now covered)

- **Matcher**
  - `segment_match` with a same-length but different name, with an empty name after a trailing `/`, and with a trailing `/` at all (a `<=` mutant panics there).
  - `postfix_match` on a path that is exactly the suffix.
  - Trailing `*` in `bounded_star_match`.
  - `rule_sort_key` ordering within a tier, and deny breaking only exact ties.
- **Attenuation**
  - The glob arm of `check_prefix_grant`: a parent glob deny inside a child's prefix grant had no test at all.
  - Equal-to-parent limits.
  - The cpu floor in parse, `validate` and `derive`. Each check was masking the others because tests only reached them through `from_toml`.
  - `denies_unmatched_writes`, `HostPort` validation and serialisation, `memory_max` units and integer paths.
- **HttpScope**
  - `compile_http_egress` and the proxy scope's deny folding had no bee-core test. bee's `tests/http_policy.rs` covers `compile_http` but not these two.
  - `HostPattern` display and serialisation, and a wildcard with an empty first label.
- **Grants**
  - Exec, net and http-target grants reaching `active` (`fold_delta`).
  - Distinct lease ids.
  - `Ttl::Turns(0)` refused.
  - `merge` dedup and `unmet` for http targets.
  - A tools-only escalation, granted once and then `AlreadyHeld`.
  - `release_leases` on an unknown id.
  - `lifecycle_step` refusing deny, escalate and refresh, and refusing a de-escalate before a model call.
  - `ProxyRefusalHook`'s delta.
- **Delegate**
  - A child at the depth limit is not given `task`. This was guarded twice, by line 356 and by the child's registry, and only the first guard was tested.
  - `worktree_policy` with a trailing slash and with a denied root.
  - A child with an active `[policy.http]` is refused in a build without `intercept`.

#### Runtime

Measured on the shared 8-core VM, with other agents' builds running alongside.

| Group | Time |
|---|---|
| matcher | 12 min |
| attenuation | 23 min |
| http-scope | 7 min |
| proxy-scope | 57 min (3 jobs) |
| grants | 3 h (3 jobs) |
| delegate | 2 h (3 jobs) |
| http-scope-bee | 2 h (1 job) |

A full pass is more than 3 hours on this VM, so I cut the bee-crate cost in two ways:
- The bee groups build with `--no-default-features`, which takes about 1 min per mutant against about 4.5 min with the TUI on an idle VM.
- The `escalate.rs` and `delegate.rs` mutants are limited to the policy functions.

Run one group at a time, `test/mutants.sh <group>`, or use `-- --iterate` to retest only previous survivors.

**eBPF:** no manual mutations of `crates/ebpf` were tried on the VM in this round.

- 2026-12-06: merged as PR #95.
