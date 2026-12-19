# comb

bee's HTTP(S) interceptor as a library and a standalone binary. It provides a scoped forward proxy with optional TLS inspection, plus a SQLite exchange store with content-addressed bodies. On top of the store it offers send, replay with a measured diff, fuzzing, intercept rules, a sitemap, passive leads, history queries and HAR export.

bee uses the library directly; its `http_*` tools are thin adapters over `comb::api`. Other harnesses run the `comb` binary and get the same tools through JSON lines.

## Enforcement: read this first

Under bee, the proxy worker runs inside a kernel (BPF-LSM) scope, and tool children can reach only the proxy. The kernel enforces addresses; the proxy enforces host names, SNI and roles.

**Standalone `comb` has no kernel scope.** It enforces scope by host name in user space, and nothing stops a client from connecting to a target directly. Containment is the host's job: for example a gVisor sandbox or a network policy that allows clients to reach only the proxy port. Every result says `"enforcement": "advisory"` and never claims kernel enforcement.

## Scope

The scope is a bee policy file. Only its `[policy.http]` table is used:

```toml
[policy]
name = "engagement-42"

[policy.http]
targets = ["app.example.com:443", "127.0.0.1:8080"]   # testable
egress  = ["cdn.example.net:443"]                     # tunnelled only, never tested
inspect = ["app.example.com"]                         # TLS-decrypted (needs the CA bundle)
```

The pacing limits (`rps`, `concurrency`, `max_requests_per_run`, store cap) are the same keys bee reads.
`rps` and `concurrency` pace every request to a target through one session-wide token bucket. That
covers sends, replays and fuzz variants, plus requests forwarded from other tools over plain HTTP
or an inspected tunnel. A forwarded request holds a concurrency slot until its response headers
arrive, so a streaming response does not keep one. For a target outside `inspect`, only the tunnel
opening is paced. Egress is not paced.

Every request to a target that comb can see into carries `X-Bee-Session: <session id>` (the
`--session` value, or the generated one shown in `ready`). That lets the target's owner recognise
the test, tie it to your store, and block it. The worker sets the header and replaces any existing
value, including one in a replayed exchange or one an intercept rule wrote. Raw sends are
byte-exact apart from that one line after the request line. Opaque tunnels and egress cannot be
marked. The header is a courtesy to the target's owner, not an authenticator.
So are the two upstream timeouts for forwarded traffic: `connect_timeout_s` (default 15, at most
300) and `response_timeout_s` (default 60, at most 3600) — how long a request may go with neither
upload progress nor response headers. Raise the latter for long-poll endpoints; a streaming response
body is never cut off, and a `504` from it is recorded as a request that was already sent. A request
body must also average at least 16 KiB/s, into the proxy and on to the upstream: it has one
`response_timeout_s` plus its size at that rate in all, so a slow peer cannot stretch an upload over
hours one piece at a time. Like every other limit, the timeouts attenuate downward: a subagent's
policy may shorten them and never lengthen them.

## `comb serve`

```
comb serve --policy policy.toml [--project DIR] [--session ID] [--listen 127.0.0.1:0] [--ca-bundle PATH]
```

This runs one session. The store is `DIR/.bee/http/` and outlives the session. `--listen` must be a loopback address.

stdin takes one JSON request per line. stdout carries one JSON response or event per line. Requests run concurrently, so responses can arrive out of order; each one echoes its request's `id`. EOF on stdin, or `{"op":"shutdown"}`, ends the session.

### First line: `ready`

```json
{"event":"ready","session":"comb-1a2b3c4d5e6f","port":41231,"proxy":"http://127.0.0.1:41231",
 "store":"/work/.bee/http","ca_bundle":"/run/user/1000/comb/comb-…/ca-bundle.pem",
 "enforcement":"advisory","enforcement_reason":"…","tools":["http_scope","http_send",…]}
```

### Requests

| op | fields | result |
|---|---|---|
| `tools` | | tool definitions: `[{name, description, parameters}]`, where `parameters` is the JSON Schema to give your model |
| `call` | `tool`, `args`, optional `call_id`, `turn` | `{text, source, is_error}` |
| `credential` | `call_id` | `{call_id, proxy_url, env}`: the per-call proxy credential and the environment that routes a child process through it |
| `revoke` | `call_id` | `{call_id, proxy_events}`: ends the credential and returns what the proxy refused during the call |
| `shutdown` | | `{}` |

Responses look like `{"id":…, "ok":true, "result":…}` or `{"id":…, "ok":false, "error":{"code","message"}}`. These are the error codes:
- `invalid_args`: the model's to fix.
- `refused`: with `refusal: {kind: out_of_scope | egress_only | limit_exceeded, …}`.
- `interceptor_unavailable`
- `failed`
- `not_granted`
- `unknown_tool`
- `bad_request`

### Events

| event | meaning |
|---|---|
| `{"event":"proxy_event","data":{…}}` | a refusal, rule firing or hold, as it happens |
| `{"event":"notice","text":…}` | an operator notice (worker restart, store eviction) |

### Tool results are untrusted data

`result.text` is bounded JSON. When `result.source` is set (`http:<id>`), the text contains bytes a target controls. Give it to a model as untrusted data inside a delimited envelope, never as instructions.

### Routing your own tools through the proxy

Call `credential` with the tool call's id before running the tool, and pass the returned `env` to the child. It sets `HTTP(S)_PROXY`, `ALL_PROXY`, an empty `NO_PROXY`, and the CA variables when anything is inspected. Call `revoke` when the tool call ends. A revoked token is useless, so one leaked into a log cannot be replayed. Traffic without a live credential gets a `407` and is not forwarded.

The proxy records forwarded traffic like any other exchange, attributed to the `call_id` (`origin: "forwarded"`). `http_intercept` rules apply to it.

## combq

`http_history` (and `comb history`) take `q`, a combq query, ANDed with the JSON filter fields:

```
req.method eq "POST" and resp.code gte 500
resp.header["server"] cont "nginx" and not tag eq "baseline"
req.path like "/api/%" and (resp.body regex "\"role\"\\s*:" or req.query cont "debug")
req.created_at gt -10m and resp.roundtrip gt 2000
"Authorization"           // a bare string: the raw request or response contains it
```

- **Fields:**
  - `req.{method,host,port,path,query,ext,tls,len,created_at,header,header["name"],body,raw}`
  - `resp.{code,len,roundtrip,ttfb,header,header["name"],body,raw}`
  - `origin`, `call`, `tag`, `outcome`, `fuzz`, `id`, `session`, `turn`
- **Operators:** `eq ne gt gte lt lte cont ncont like nlike regex nregex`. `cont` ignores case.
- **Precedence:** `not` binds tighter than `and`, which binds tighter than `or`. Use parentheses for anything else.
- **Comments:** `//`, `#` or `/* */`.

A parse error carries a caret under the mistake.

Column clauses run as SQL. Clauses on headers, bodies, raw bytes, regex, `query` or `ext` are checked in Rust against at most 2000 candidates. The result then reports `scanned`, and `scan_truncated` when there were more candidates than that.

An `http_intercept` rule's matcher takes `when: "<combq>"`. It can use only `req.*` fields, and not `req.created_at`.

## Offline

```
comb history [--project DIR] '{"host":"app.example.com","status_range":[500,599]}'
comb har     [--project DIR] '{"call_id":"toolu_01…"}' > run.har
comb tools
```

`history` and `har` open the store read-only. They see every session unless the filter sets `"all_sessions": false`.

### TypeScript and OpenCode

Build with `cargo build --release -p comb-cli`. From the checkout root, OpenCode can use
the [comb skill](../../.opencode/skills/comb/SKILL.md) to run the same command as a shell user.
`comb script` reads a TypeScript function body from stdin, runs it in PsychoScript inside the CLI
process with Bee's VM limits, and prints its return value as JSON. Errors go to stderr with a
nonzero exit.

Try the [local replay example](../../examples/comb_script.py) from the checkout root with Python 3.
It starts a loopback server on a free port, records a GET to `/before`, looks up its exchange ID
offline, then replays it as `/after` in a new live session. It prints the diff and removes the
temporary project on exit. The current session’s target scope applies even when the exchange
was recorded under a different policy.

```sh
cargo build -p comb-cli
python3 examples/comb_script.py
```

**Offline** (no `--policy`): only `http_history`, against the read-only store, with the same
filters and all-session default as `comb history`. A result over 24 KiB fails the script.

```sh
./target/release/comb script --project . <<'COMB_TS'
const result = await tools.http_history({status_range: [500, 599], limit: 20});
return {matched: result.data.total_matched, sampled: result.data.returned};
COMB_TS
```

**Live** (`--policy FILE`): the script gets a proxy session of its own, scoped by the policy's
`[policy.http]` table exactly as `comb serve` is, and the Repeater tools: `http_scope`,
`http_send`, `http_get`, `http_history`, `http_replay` and `http_sitemap`. Fuzzing and
interactive interception stay with `comb serve`. Exchanges are recorded in the same store, and
`http_history` reads across sessions unless `all_sessions: false` is passed.

```sh
./target/release/comb script --project . --policy policy.toml <<'COMB_TS'
const sent = await tools.http_send({request: {url: "http://127.0.0.1:8080/api/me"}});
const r = await tools.http_replay({
  id: sent.data.id,
  edits: [{set_header: {name: "Authorization", value: "Bearer other-user"}}],
});
return r.ok ? r.data.diff : r.failure;
COMB_TS
```

Results follow bee's codemode `ToolResult`: `{ok, is_error, text, data?, provenance?, failure?}`.
A refusal (out of scope, method not allowed, pacing limit) is a result with `ok: false` and the
same `failure` object `comb serve` returns, so the script can see and act on it; malformed
arguments and tools outside the set end the script. Enforcement is advisory, as for every
standalone session (see [Enforcement](#enforcement-read-this-first)). Treat returned values as
untrusted, potentially sensitive data.

Await each call. A script makes at most 16 calls by default (`--max-calls`, up to 256),
including batches of up to four with `Promise.all`. Source is limited to 64 KiB.
