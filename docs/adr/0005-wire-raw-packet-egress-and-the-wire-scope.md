# Wire: raw-packet egress and the wire scope

*Resolves [MOON-401](https://linear.app/voidmoon/issue/MOON-401/wire-p0-adr-raw-packet-egress-and-the-net-scope). Governs the Wire milestone ([MOON-400](https://linear.app/voidmoon/issue/MOON-400/wire-agent-first-protocol-parser-and-fuzzer-in-comb)). Research inputs: `docs/research/wire/00-synthesis.md`.*

## Context

Wire extends Comb below HTTP. An agent dissects frames into a tree of fields addressed by path, builds deliberately malformed variants ("valid except for one lie"), sends them to a target and reads back grouped outcomes. The first goal is finding network-stack bugs, the kernel's included, that crafted packets can trigger.

That means **raw packets**: `AF_PACKET` and `SOCK_RAW` sockets that write whole frames, including ones no conforming stack would emit. Raw packets break two things bee relies on today.

1. **The proxy boundary.** Under `[policy.http]` a tool child can reach only the interception proxy, and the proxy scope can reach only resolved target and egress addresses (T18). A raw frame has no destination in the IP sense. It goes out on an interface, and the existing `socket_connect` and `socket_sendmsg` hooks do not decode `sockaddr_ll`.
2. **Tool-child hardening.** The seccomp filter already denies `AF_PACKET` and `SOCK_RAW` to every tool child. The LSM hooks deny any address family they cannot decode (`deny_unevaluated`). Both are right, and neither should weaken.

There is also a new hazard. Wire's purpose is to make kernels misbehave. If the kernel under test is the host's, a finding is a host crash.

How Wire differs from prior art, which shapes what the boundary must protect:

- **syzkaller** injects frames through TUN from *inside* the kernel under test, driven by a coverage-guided program generator.
- **Scapy** and **Boofuzz** run with the operator's own `CAP_NET_RAW` and no scope at all.
- **TLS-Attacker** works only at the TLS layer.

Wire is driven by a model through tools, so its authority has to be bounded the way bee bounds every other tool: by policy, attenuated, and kernel-enforced.

## Decisions

### 1. Raw I/O lives in one confined worker, never in tool children

All raw sockets belong to **`bee wire-worker`**, which runs in its own kernel scope (the **wire scope**) beside the tool scope. This mirrors how `bee proxy-worker` runs in the proxy scope.

- Tool children never get `AF_PACKET`, `SOCK_RAW` or `CAP_NET_RAW`. **Today's seccomp filter does not guarantee this on its own.** It denies those sockets only in network-enforced mode (`SeccompFilter::for_policy(network_enforced)`, where `network_enforced` means the policy grants TCP ports). The base filter allows them, so what stops a child today is that it lacks `CAP_NET_RAW` in the host namespace. Before Wire ships, the base filter must deny `socket(AF_PACKET, *)` and `socket(AF_INET | AF_INET6, SOCK_RAW)` unconditionally, with tests for both policy modes. Wire must not rely on the capability alone.
- The model reaches raw I/O only through the `net_*` tools and codemode (PsychoScript, and Monty under `legacy-python`). These send typed requests over the worker's control channel. Each request is scope-checked twice, by the harness and by the worker, before anything is built or sent.
- The worker gets its own seccomp profile. It allows `socket(AF_PACKET, SOCK_RAW | SOCK_DGRAM)` and `socket(AF_INET | AF_INET6, SOCK_RAW)`, and nothing else beyond what the proxy worker already has. It still denies `io_uring` and keeps `no_new_privs`.

### 2. The lab is a network namespace that the worker cannot leave

The primary containment is **topological**, not a filter.

- At session start bee creates the lab in an **unprivileged user + network namespace**. bee needs no root and no host capabilities for this, because `CAP_NET_RAW` and `CAP_NET_ADMIN` are held only inside that user namespace. The namespace contains only lab interfaces: veth pairs to netns targets, and tap devices backing QEMU lab VMs (the QEMU process is started inside the same namespace).
- The wire worker joins that namespace in `pre_exec`. It cannot see or bind host interfaces, because they don't exist in its namespace. A frame it writes can reach only lab endpoints.
- The lab namespace is **never bridged, routed or NATed** to the host or external networks. A lab profile that asks for that is refused when it is compiled.

This makes "raw frames reach only the lab" a property of the kernel's namespace boundary. It holds even if the worker is compromised and even on hosts without BPF-LSM, **provided the startup invariants below hold before the worker reads its first request**.

A network namespace isolates network resources: interfaces, routes, sockets, and the `/proc/sys/net` files that belong to the namespace. It does not isolate the filesystem or other kernel state. So the worker, in `pre_exec` and before it accepts a request, must:

1. **Enter the namespace or fail closed.** If `setns` into the lab's user and net namespaces fails, the worker exits. There is no fallback to the host namespace. After entry it compares its netns inode with the one bee recorded when it created the lab, and refuses to start on a mismatch.
2. **Inherit no descriptors** except its control channel. Everything else is `O_CLOEXEC` or closed explicitly. In particular it must not inherit a socket, netlink handle or namespace fd from the host namespace, because a host-namespace socket keeps host reachability after `setns`.
3. **Drop capabilities to the minimum.** Inside the lab user namespace it keeps `CAP_NET_RAW`, plus `CAP_NET_ADMIN` only when the lab profile needs to set offloads on lab interfaces. It holds nothing in the host user namespace. `no_new_privs` is set.
4. **Write nothing outside its run directory.** The same Landlock filesystem model as tool children applies. `/proc/sys` is read-only, and in particular the worker cannot write `/proc/sys/net` sysctls. Lab sysctls are set by bee when it creates the lab, from the lab profile.
5. **Apply its seccomp profile last**, after the steps above, so that a request can't run before the filter does.

### 3. BPF-LSM adds defense in depth, keyed by interface

Where bee runs under enforcement, the wire scope also gets LSM rules:

- **`socket_create`** (new hook): the wire scope may create only the families and types in Decision 1. Every other scope keeps the current behaviour.
- **`socket_bind` / `socket_connect` / `socket_sendmsg`**: the rule depends on the address family.
  - **`AF_PACKET`:** decode `sockaddr_ll` and allow only interface indexes in a new per-scope `WIRE_IFACE` map, the lab interfaces from Decision 2.
  - **Raw `AF_INET` / `AF_INET6`:** these carry IP addresses, not interfaces. For the wire scope they are checked against the lab's address ranges in a per-scope `WIRE_NET` map, not against the session's `NET_ALLOW` egress allowlist. A bind checks the local address. Connect and every send also check the socket’s current bound interface against `WIRE_IFACE`, including after a change of device. The `socket_setsockopt` LSM hook receives the option name but lacks the device value, so Wire checks the resulting binding at use time. Ordinary network-enforced scopes refuse both `SO_BINDTODEVICE` and `SO_BINDTOIFINDEX`.
  - **Addressless sends** on a connected or bound socket: `socket_sendmsg` without an address is allowed only if the socket's earlier bind or connect passed the checks above. Unknown families still fail closed.
- Denials feed the session's audit ring like every other denial.

### 4. `[policy.wire]` is the scope, and it is lab-first

The table is `[policy.wire]`, not `[policy.net]`. `[policy.network]`, the existing IP egress allowlist, is a different thing and the names must not blur.

```toml
[policy.wire]
labs = ["netns-basic", "qemu-kasan"]   # lab profiles this session may start
pps = 2000                              # frames per second, all labs
max_frames_per_run = 20000              # a net_fuzz plan above this is refused before sending
dos_probes = false                      # flood-class probes (Rapid Reset, CONTINUATION, HPACK bombs)
host_kernel_strategies = false          # kernel-crash strategies against netns labs (they share the host kernel)
```

- **Lab profiles** are named, versioned definitions shipped with bee or in the project. They cover the kind (`netns` or `qemu`), kernel image hash, sanitizer config, services and guest-agent capabilities. A policy refers to them by name. The model cannot define a lab.
- **Attenuation:** a subagent's `[policy.wire]` may only drop labs, lower `pps` and `max_frames_per_run`, and turn flags off. A subset proof is added alongside `[policy.http]`'s.
- **Limits are checked before expansion.** A fuzz run's planned frame count is computed first and refused if it's over the limit (Comb FR-021).
- **Real (non-lab) targets are out of scope for this ADR.** Sending crafted frames to hosts outside the lab would need host-namespace raw sockets, so a privileged helper (ADR 0004 §2), and a separate consent model. A future ADR may add them. Until then a `[policy.wire]` that names a non-lab target is a parse error.

### 5. A kernel crash is a result only where the kernel is disposable

- **QEMU lab profiles** are the kernel oracle. A crashed guest is restored from its root snapshot, and the crash becomes a **crash report**.
- **netns lab profiles share the host kernel.** Kernel-crash strategies against them are refused unless `host_kernel_strategies = true`. Even then, a kernel crash there is recorded as a *lab failure* and never as a crash report until it reproduces in a QEMU lab. The recommended setup for kernel work is to run the whole lab inside a disposable outer VM.

### 6. Packet plane plus guest setup, not the control plane

Wire fuzzes **what arrives on the wire**. A Case may include **guest actions** run by the lab guest agent: open or listen on sockets, `setsockopt`, install nftables or conntrack-helper rules, toggle offloads. These put the target kernel into the state a packet needs, which is syzkaller's "double-sided" pattern. Guest actions come from a fixed typed vocabulary and are never a shell.

Fuzzing the kernel's configuration interfaces themselves (netlink, nftables expressions, devlink) is **out of scope** for now. It is a different attack surface with different oracles, and syzkaller already covers it well.

### 7. Target bytes are untrusted data, everywhere

Every `net_*` result containing target-controlled bytes carries `source` and reaches the model in the nonced untrusted-data envelope (T19). That includes captured frames, decoded payloads such as HTTP bodies, Postgres error text and SSH banners, and guest console logs. Summaries and group labels are bee's own templates. LLM annotations on results are kept in a separate field from deterministic facts.

### 8. Standalone `comb` is namespace-enforced, not LSM-enforced

`comb` run by another harness can still create the lab namespace (Decision 2). Raw frames are then confined by the namespace boundary, but there is no LSM layer. Results say `"enforcement": "namespace"`, never `"kernel"`. Hosts that forbid unprivileged user namespaces get a refusal that names the sysctl. There's no fallback to host-namespace raw sockets.

## Vocabulary

Added to `CONTEXT.md`: **Wire**, **Wire scope**, **Lab**, **Case**, **Case outcome**, **Crash report**.

The result of a Case is its **outcome** (`ok`, `anomalous_response`, `degraded`, `warn`, `crash`, `hang`). It is never a *verdict*, which in bee means only a person's adjudication of a finding. A crash report is not a *finding* until the model records one that cites it.

## Consequences

- `bee-core` gains `WirePolicy` with parsing and attenuation, and `bee-userspace` gains the wire seccomp profile and lab-namespace setup. `crates/ebpf` gains `socket_create`, `sockaddr_ll` decoding in `socket_bind` and `socket_sendmsg`, and the `WIRE_IFACE` map. VM-matrix cases are added: a tool child opening `AF_PACKET` is denied, the worker binding a non-lab ifindex is denied, and the worker cannot see host interfaces.
- `THREAT_MODEL.md` gains entry point E14 and threats T22–T25.
- The `comb-wire` codec crate (MOON-402) is I/O-free and unaffected by any of this. Only the worker, labs and tools are governed here.
- Real-target sending, control-plane fuzzing and Nyx-style snapshots are explicitly deferred. Each needs its own decision.
