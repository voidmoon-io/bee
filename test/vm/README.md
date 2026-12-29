# bee live enforcement harness (local KVM or KubeVirt)

eBPF LSM hooks only enforce on a **real kernel** with `bpf` in the active LSM list — a privileged
container shares the node kernel and the hooks self-skip, turning deny-cases into false greens. So
enforcement is validated against a KubeVirt VM (Ubuntu 24.04, kernel 6.8, `lsm=…,bpf`), mirroring the
pattern in `agentcontainers/test/vm/`.

## CI

The required enforcement job runs `local.sh` on an Ubuntu runner with KVM. It grants the
runner user access to the KVM device and runs the guest unprivileged. A failed job retains
the console, transport and result logs for five days. Only the disposable guest runs the
privileged test commands. A release tag should point to a commit that passed this job.

## Local KVM

Run `./test/vm/local.sh` from the checkout on an x86-64 Linux host with read/write
access to `/dev/kvm`. Run it as your ordinary user. The guest needs four vCPUs,
4 GiB RAM and outbound Internet access for the network cases. QEMU uses user-mode
networking and forwards SSH only on a temporary loopback port. No host directories
are mounted. The script runs the same guest runner, manifest and result validator
as KubeVirt. It never runs the guest script directly on the host.

Install QEMU (`qemu-system-x86_64` and `qemu-img`), `genisoimage`, SSH, curl,
Python 3, dpkg, a native build toolchain and Rust via rustup. For the eBPF build,
install `rust-src` for nightly and a `bpf-linker` matching nightly's LLVM.
The runner also searches `$XDG_CACHE_HOME/bee/kvm/bin` and
`$XDG_CACHE_HOME/bee/kvm/tools/usr/bin` (default cache root `~/.cache`).
Set `BEE_BIN` to an absolute path to reuse a compatible release binary built with
`concurrent,sec,vm-test,acp,wire`. Keep this test-only build out of distribution.

The first run downloads a checksum-pinned Ubuntu 24.04 cloud image and the Noble
math library for linking on newer hosts. It caches both and the Cargo build.
Cloud-init enables BPF LSM in the guest and reboots it once. Each run creates
a fresh disk overlay and SSH key, then removes them on exit. The printed log
directory retains the serial console, transport diagnostics and raw matrix results.
Use `tail -f <log-directory>/results.log` during the run. A missing, skipped or
failed case, a transport error or a guest timeout fails the run. The matrix has 35 minutes
to finish after boot, allowing extra time for nested virtualization on CI runners.

The `wire-session-scope` case needs `bpftool`, `nsenter` and a mounted `/sys/fs/bpf` inside
the guest. It runs a scripted `bee run` session, checks the worker’s cgroup and lab maps,
and uses a short-lived process in that cgroup to attempt an out-of-lab bind without sending
traffic. The VM build logs child-scope audit events at shutdown. The test keeps the maps
pinned until it verifies that teardown removed the worker’s entries.

## KubeVirt layout

| File | Role |
|------|------|
| `matrix.sh` | **Host-side orchestrator**: builds `bee --features enforce`, ships it + the runner into the VM over the `virtctl` tunnel, runs the matrix as root, and gates on the results. |
| `remote-matrix.sh` | **VM-side runner**: exercises the enforcement matrix against the real kernel and emits `RESULT\|<case>\|<PASS\|FAIL>\|<note>` lines. Exits non-zero on any failure. |
| `wire-session.py` | Guest-side checks for the Wire worker’s scope, audit events and teardown. |
| `codemode.sh` / `remote-codemode.sh` | Build and run the 23 required PsychoScript codemode enforcement cases in `codemode-cases.txt`. |
| `durable.sh` | Builds and runs the durable executor SIGKILL/reopen gate in the real VM. |
| `cases.txt` | Shared manifest of the required case names, shipped with the runner. |
| `validate_results.py` | Validates guest exit status, complete unique results, and one consistent summary. Missing, duplicate, skipped, or failed cases fail the gate. |
| `test_results.py` | Local parser fixtures, including malformed output and transport failure. |

The build happens on the host because host and guest are both Ubuntu noble (glibc 2.39) and the host
has the nightly bpf toolchain (nightly + `rust-src` + `bpf-linker`) the VM lacks.

## Prerequisites

- `kubectl` (context `admin@talos-cluster`) and `virtctl` on `PATH`.
- The VM `ac-matrix-vm` in namespace `ac-matrix` running, and the ssh key at `~/.ssh/ac-matrix-vm`
  (provisioned by `agentcontainers/test/vm/up.sh`).
- Host bpf toolchain: `rustup toolchain install nightly --component rust-src` + `cargo install bpf-linker`.

## Run

```bash
cd test/vm
./matrix.sh                 # build + ship + run the full matrix
BEE_SKIP_BUILD=1 ./matrix.sh   # reuse target/release/bee
```

Override target via env: `NS`, `VM`, `KEY`.

Run parser tests without a VM:

```bash
python3 -m unittest discover -s test/vm -p 'test_*.py'
```

The additional hardening regressions in `tests/hardening.rs` need a BPF-LSM kernel and root. Build
the test executable on the host, copy the executable printed by Cargo into the VM, and run it there:

```bash
cargo test --features concurrent,mcp,sec,astgrep-rust --test core --no-run --locked
# In the VM, after copying that executable to /home/ubuntu/bee-hardening-test:
sudo /home/ubuntu/bee-hardening-test kernel:: --ignored --test-threads=1 --nocapture
```

These five tests cover attenuation's unmatched-write default, executable pin preservation, detached
descendant cancellation with sibling/service isolation, finite policy-lease expiry, and termination
when a live service prevents mandatory narrowing. They are explicitly ignored in ordinary host tests;
a successful host suite is not evidence that the kernel regressions ran.

## Durable executor recovery

Run `bash test/vm/local.sh durable` from the repo root for a fresh KVM guest.
For an already-running KubeVirt VM, run `bash test/vm/durable.sh`. That runner
cleans its temporary guest directory and leaves the VM running.

Both runners build matching Bee and `durable_kernel` executables with
`durable-sessions,enforce,acp` and the default TUI. The guest checks that all
fourteen tests are present, then runs them serially under BPF LSM.

- Five executor tests kill Bee with a detached descendant in its cgroup. They
  cover cleanup before replacement, fresh authorization after reconciliation,
  a second crash, early tool expiry, and cancellation of an unknown write.
- Two tests keep interrupted delegated Bash writes unresolved after kernel cleanup,
  whether the child expires first or both deadlines have passed.
- Six cross-client tests drive the CLI, a real terminal through a PTY, and ACP
  over stdio with a scripted model. The tools attempt a forbidden write to the
  session journal. After a CLI crash, ACP must empty the detached tool's cgroup
  and leave its uncertain effect unresolved. Other cases cover replay, queued
  requests, missing evidence, and cancellation during startup and execution.
- The external workflow test runs two subscriptions concurrently, checks the
  live cgroup limits and journal write denials, and verifies that a deadline
  removes the slow workflow's detached process without interrupting its peer.
  It kills the worker during another write and checks that dispatch reclaims
  the orphan, charges its scope once and keeps the claim unresolved. A host
  mode restart of the protected journal must fail.

The recovery tests check recovery after process death. Bee owns the BPF links for its
process lifetime, so these results cannot establish continuous enforcement
while Bee is dead.

## PsychoScript codemode enforcement

```bash
bash test/vm/local.sh codemode  # disposable local KVM guest
bash test/vm/codemode.sh        # existing KubeVirt guest
```

This gate builds the shipping Bee worker and `codemode_kernel` test harness with
`durable-sessions,enforce,acp`, then runs 23 mandatory ignored tests as root in the
BPF-LSM VM. The KubeVirt runner requires the existing VM to be running, creates a unique guest
staging directory, removes its artifacts on exit, and leaves VM lifecycle unchanged.
`NS`, `VM` and `KEY` work as with the main matrix. The runner checks each test exists,
executes exactly one test per case, applies a per-case watchdog, and validates the
complete result manifest (`codemode-cases.txt`) and guest exit status. A missing test
or skip fails the gate.

Kernel fixture startup allows 90 seconds for BPF attachment on slower guests.
Recovery cases can attach twice. The per-case watchdog allows 210 seconds.
Execution and cancellation deadlines start separately after setup.

The cases cover allowed and denied files and writes with receipts and correlated
audits; worker and inner-tool executable denials; worker timeout and memory cleanup;
cancellation with sibling-scope isolation; committed-result recovery after SIGKILL;
parent death with a stopped worker; an unknown inner execution that must remain
charged and cannot replay; shell allow/deny; per-call audit attribution in a batch;
nested effects and nested-batch cancellation; and batch SIGKILL recovery. The harness
lives under a guest `deps/` directory so the same executable lookup used by Cargo
tests resolves the shipped Bee binary.
See [verification details](../../specs/023-codemode/enforcement-verification.md).

## Cases

| Case | Asserts |
|------|---------|
| `kernel-bpf-lsm` / `kernel-btf` / `bee-check` | substrate: `bpf` in LSM list, BTF present, all `bee check` gates pass |
| `net-allow` / `net-deny` | address allowlist: allowed dest connects, un-listed dest blocked (`EPERM`) |
| `file-deny` / `file-allow` | path policy: denied subtree blocked (`EACCES`), other paths open |
| `file-glob-deny` / `file-glob-allow` | postfix glob (`*.secret`) deny enforced; non-matching files still open |
| `file-segment-refused` | fail-closed: an unenforceable `**/name` rule makes bee refuse rather than under-enforce |
| `rw-read-source` / `rw-write-source-denied` | read/write modes: a `read`-marked source tree is readable but write-opens are blocked (`EACCES`) — US2 AS-2 |
| `rw-write-scratch` / `rw-write-default-deny` | a `write`-granted scratch dir is writable; an unlisted path is denied by default (scope declares a writable surface) |
| `exec-allow` / `exec-deny` | exec allowlist: allowlisted binary runs, un-listed `execve` denied |
| `exec-unresolvable-denied` / `file-unresolvable-denied` | fail-closed on what a hook cannot evaluate: a directory chain past `bpf_d_path`'s 4KB buffer makes the resolved path unrenderable, and the exec/open is refused rather than allowed (research R16) |
| `net-unix-denied` | a network-enforced scope refuses an AF_UNIX connect — the `host:port` language cannot name one, and no rule matching means deny |
| `observe-mode` | dry-run: operation allowed but emits a `decision:"observed"` audit event |
| `atten-reject` | subagent attenuation: an over-broad child (`--parent`) is refused before running |
| `atten-subset-allow` / `atten-subset-deny` | a valid subset child runs and enforces its *narrower* policy (a dest the parent allows but the child dropped is blocked) |
| `scope-isolation` | a process outside any bee scope is unaffected |
| `episode-file-deny` / `episode-allow` | LLM agent harness (002): a scripted episode's tool call that reads a policy-denied path returns kernel `EACCES` in the transcript with a `file_open` denial and status `completed` (US1 AS-1); a permissive in-scope write succeeds with no denials (US1 AS-2) |

| `connect-target-audited` | a kernel `connect` denial names its destination as `ip:port` (019 P5, FR-009) |
| `http-in-scope` | (019) a tool child's `curl` through the session proxy reaches an in-scope target, and the exchange is attributed to that call |
| `http-out-of-scope` | the proxy answers `403` with a `refused_out_of_scope` proxy event, and the out-of-scope server logs **no** request |
| `http-direct-target` / `http-direct-other` | a tool child that bypasses the proxy (`--noproxy '*'`) is kernel-denied on `connect` — even to the in-scope target — with the denial in the call's audit (`scope_id` not `proxy`) |
| `http-proxy-scope` | the proxy worker itself, asked to connect off-scope, is kernel-denied, and that denial is **recorded** in the call's audit tagged `scope_id = "proxy"` |
| `http-sni-mismatch` | a CONNECT tunnel whose ClientHello names a different host is closed with `refused_sni_mismatch` |
| `http-store-protected` | a tool child can neither read nor write `.bee/http/` (FR-014) |
| `http-proxy-fs-deny` | the proxy worker cannot open a file under the project root (research R2) |
| `http-latency` | Compares 300 successful direct GETs with 300 successful proxied GETs after 50 warmups per path. Added median must be at most 50 ms and added p95 at most 200 ms. |

The latency case uses its own loopback policy with 350 initial request tokens.
This measures forwarding overhead without the intentional wait for the default
10 requests per second. The other cases retain their original policies.

### The `vm-test` feature

`matrix.sh` builds with `--features concurrent,sec,vm-test,acp`. `vm-test` implies `intercept` and adds
two control frames the `http-proxy-scope` and `http-proxy-fs-deny` cases need — `debug.connect
{addr}` (a raw `connect(2)` from inside the proxy scope) and `debug.read {path}` (a raw `open(2)`),
each answering with the errno — plus the `http_debug` tool that sends them. They exist in **no
shipping build**: outside `vm-test` the frames do not decode (asserted by a unit test in
`src/intercept/control.rs`) and `http_debug` is not a known tool.

The required cases are listed in `cases.txt`. See the repo root `README.md` for the enforcement design and the
`bpf_d_path` / offset caveats.
