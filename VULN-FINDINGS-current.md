# bee — vuln-scan (current worktree, commit 1bd4abb)

**Fresh static pass over the current worktree.** The existing `VULN-FINDINGS.json`/`.md`
and `TRIAGE.json` were produced against `e4152c5`; most of their 53 findings are now
**remediated in-tree** (fail-closed hooks via `deny_unevaluated`, child privilege drop +
`no_new_privs`, cgroup ancestor-walk in `resolve_scope`, teardown now kills the cgroup,
`Policy::derive` inherits parent restrictions, etc.). This file records only candidates
**not already tracked** in `TRIAGE.json`.

> Constraints of this run: no Task/subagent tool was available, so this was a single
> sequential pass (skill `--single` fallback) and the Step-3b confidence subagents were
> not run — confidences are self-reported. Static candidates only; nothing verified.

## Summary

| id | severity | conf | category | file:line | title |
|----|----------|------|----------|-----------|-------|
| F-001 | MEDIUM | 0.55 | stale-authorization | crates/userspace/src/lib.rs:192 | reload_scope partial-failure leaves kernel net keys untracked |
| F-002 | LOW | 0.40 | unbounded-queue | crates/userspace/src/audit_demux.rs:52 | Per-scope audit subscriber channels are unbounded |

## Already-tracked (not re-filed)

The following surfaced during review but are **already** in `TRIAGE.json`, so they are not
re-reported here:
- Remote MCP redirect revalidation — `src/mcp/bridge.rs` (`connect_remote` gates only the
  initial URL) → TRIAGE f049.
- Lazy skill-body reads / path handling — `src/skills.rs` → TRIAGE f050.
- Create/teardown cgroup-id-reuse stale map entries — `crates/userspace/src/lib.rs`
  teardown → prior F-052/F-053.
- Async audit delivery watermark / call-boundary drain — TRIAGE (episode/sandbox drain).

## Notably strong defenses observed

- `crates/ebpf/src/main.rs` — `deny_unevaluated` makes every "cannot evaluate" branch
  (null args, `bpf_d_path` failure, non-IP family, empty exec allowlist path) fail closed
  with an audit record; `resolve_scope` walks cgroup ancestors to catch migration.
- `crates/userspace/src/hardening.rs` / `spawn.rs` — `PR_SET_NO_NEW_PRIVS` + bounding-set
  drop (keeping only the DAC pair so the LSM stays the arbiter), privileged-target refusal.
- `crates/core/src/attenuation.rs` — "silence inherits, it does not reset": omitted child
  dimensions inherit parent rules; protected-region grants refused unless parent named them.
- `src/safe_text.rs` — terminal-control/bidi sanitization, applied at every untrusted
  display site (tui/app.rs, app/findings.rs, app/repl.rs), guarding the consent prompt.
- `src/skills.rs` — control-char rejection in skill frontmatter (forged-consent defense);
  `DenyAll` default consent sink keeps non-interactive runs deny-by-default.
- Tool workers (`search`/`ast_grep`) exec bee-as-worker inside the scope and guard argv
  with `--`, so model-controlled patterns can't be read as flags or escape the sandbox.

---

### F-001 — reload_scope partial-failure leaves kernel net keys untracked  (MEDIUM, conf 0.55)

**File:** `crates/userspace/src/lib.rs:192` (`Engine::reload_scope`), with
`EnforcedSandbox::reload` in `src/sandbox.rs`.

`reload_scope` mutates `SCOPES`, `FS_DENY`, `EXEC_ALLOW`, then `NET_ALLOW` in sequence and
only returns the new net-key set on full success. If an insert fails partway (NET_ALLOW
capacity or a transient map error), earlier writes and some NET_ALLOW keys are already
committed, but the function returns `Err`. `EnforcedSandbox::reload` only assigns
`self.scope.net_keys = new_keys` on `Ok` — so after a failed reload the sandbox's tracked
`net_keys` still reflect the pre-reload set while the kernel map holds a mix. A later
narrowing reload diffs against the stale ledger and can leave orphaned `NET_ALLOW` entries
installed: kernel egress authority wider than userspace believes. This is the mid-episode
dynamic-grant (007) path, distinct from the create/teardown reuse issue already tracked.

**Exploit scenario:** A skill escalation triggers a reload that hits a partial map-write
failure; the API reports refusal (fail-closed as intended) but the kernel retains
previously-inserted destination keys that no later narrowing reload removes, because the
userspace `net_keys` ledger was never advanced.

**Recommendation:** Make `reload_scope` transactional (stage + roll back on any error), or
return the partial installed set on `Err` so the caller can reconcile; update `net_keys`
defensively (union) on failure.

---

### F-002 — Per-scope audit subscriber channels are unbounded  (LOW, conf 0.40)

**File:** `crates/userspace/src/audit_demux.rs:52` (`AuditDemux::subscribe`).

`subscribe` creates an `mpsc::unbounded_channel` per cgroup; `dispatch_loop` pushes every
routed `AuditRecord` into it, and `Sandbox::drain_audit` only drains at tool-call
boundaries. A scope generating audited operations faster than the consumer drains — e.g. an
observe-mode loop provoking `file_open`/`connect` records, which does not block the workload
— grows the queue without bound in harness memory. The kernel ring is fixed-size, but the
userspace subscriber side is not. Aligns with threat **T15** (audit-loss / memory
exhaustion), listed as unmitigated for the subscriber-channel case.

**Recommendation:** Bound the subscriber channel and account for drops on overflow, marking
the episode's enforcement evidence incomplete rather than growing memory silently
(THREAT_MODEL.md §8 T15 mitigation).

---

*Next step (if desired):* `> /triage /home/jg/git/bee/VULN-FINDINGS-current.json --repo /home/jg/git/bee`
For execution-verified crashes rather than static candidates, use `vuln-pipeline run`.
