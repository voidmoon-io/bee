# Contract: `[policy.http]` — target scope as policy data

Types: [data-model.md § HttpPolicy](../data-model.md#httppolicy-in-policy-section-policyhttp).
Rationale: [research R4, R5](../research.md#r5--policy-schema-policyhttp-in-bee-core).

## Example

```toml
[policy]
name = "pentest-app"
mode = "enforce"

[policy.filesystem]
":project_root" = "read"

[policy.exec]
allow = ["curl", "sh"]

# NOTE: no [policy.network] — when [policy.http] is present, tool children reach only the proxy.

[policy.http]
targets = ["app.test:443", "app.test:80", "10.20.0.5:8080"]
egress  = ["index.crates.io:443"]          # reachable via proxy tunnel; never testable
inspect = ["app.test"]                     # decrypt TLS for these hosts only
insecure_upstream = []                     # verify upstream certificates
methods = ["GET", "HEAD", "OPTIONS"]       # the default when absent; others need consent

[policy.http.limits]
rps = 10
concurrency = 4
max_requests_per_run = 2000
max_body_bytes = 16777216
store_cap_bytes = 2147483648
```

## Compile-time guarantees

| Condition | Result |
|---|---|
| Unknown key anywhere in `[policy.http]` | `CompileError::UnknownField` |
| `targets` and `[policy.network].allow` both non-empty | `CompileError::HttpWithDirectNetwork` |
| `inspect` pattern matching no target | `CompileError::InspectOutsideTargets` |
| `insecure_upstream ⊄ inspect` | `CompileError::InsecureOutsideInspect` |
| Host in both `targets` and `egress` | `CompileError::HostRoleConflict` |
| Unresolvable host | `CompileError::UnresolvableHost` (existing) |
| Any limit = 0 | `CompileError::ZeroLimit` |

## Derived enforcement

| Scope | Network rules installed in the kernel |
|---|---|
| Tool scope | exactly `127.0.0.1:<proxy-port>` (synthesised; port from the harness-bound listener) |
| Proxy scope | `resolve(h):p` for every `h:p` in `targets ∪ egress` |

| Scope | Filesystem rules installed in the kernel (deny-list model, research R2) |
|---|---|
| Tool scope | the policy's own `[policy.filesystem]` + `PROTECTED_DEFAULTS` (includes `.bee/`) + read of the session CA bundle |
| Proxy scope | `FLAG_FS_WRITE_DEFAULT_DENY`; read-deny `:project_root`, `$HOME`, `/home`, `/root`, protected credential dirs; **exact read-allow of the worker binary** (outranks the prefix denies, so exec works from `target/` or `/home`) |

**MCP stdio servers** share the tool scope, so with `[policy.http]` present they too reach only the
proxy. Their traffic is attributed to `mcp:<server>`, and any host they need must be listed in
`targets` or `egress`.

| Check | Layer |
|---|---|
| Tool child reaches only the proxy | **Kernel** |
| Proxy reaches only resolved target/egress addresses | **Kernel** |
| Host name ∈ scope; CONNECT host = SNI; egress not testable; limits | **Proxy** (user space) |
| Request method ∈ `methods` | **Proxy** (user space) |

## Request methods (harness-factory 09)

`methods` lists the request methods the proxy forwards to a target. Absent, it is
`["GET", "HEAD", "OPTIONS"]`. Entries are HTTP method tokens, upper-cased when parsed; a request's
method is compared byte for byte, so `get` on the wire is refused. A request with another method is
refused before any upstream connect — `403`, proxy event `refused_method` with `detail.method` and
`detail.allowed` — exactly as an out-of-scope host is, and the tools report `method_not_allowed`.

Checked on every request the proxy can read: `http_send` (each redirect hop is a `GET`),
`http_replay`, every `http_fuzz` variant, plain-HTTP and inspected-TLS traffic from tool children,
and a request an intercept rule (or a held request's edit) rewrote. **Not** checked: bytes inside an
uninspected TLS tunnel, which the proxy cannot read; list the host in `inspect` to gate its methods.
A raw request's method is its first request line's; requests pipelined behind it in the same bytes
are not parsed (the same limit as the `Host` check).

Attenuation: a child's `methods` ⊆ the parent's (the parent's default when it lists none). A child
section without `methods` gets the default, narrowed to what the parent allows; a child with no
`[policy.http]` inherits the parent's section whole, `methods` included. So a project policy cannot
widen the list past the operator's ceiling. Nor can it step around the list: a target the parent
inspects stays inspected in the child (the parent's `inspect` pattern is re-added when the child
leaves it out, and to a target granted at run time), and cannot be moved to `egress`.

Widening at run time: a `refused_method` refusal proposes exactly that method (`GrantDelta
.http_methods`) through the same escalate cycle as a target — ceiling check first (the ceiling must
list the method), then operator consent, then the proxy scope is updated. The grant applies to every
target in scope.

## CLI

- `bee validate --policy child.toml --parent parent.toml` covers `[policy.http]` attenuation with no
  new flags.
- `--http-scope-advisory` (run/repl): required to start a session with `[policy.http]` without
  *blocking* kernel enforcement: host mode, a non-`enforce` build, or `mode = "observe"`. Not settable from any configuration file.
