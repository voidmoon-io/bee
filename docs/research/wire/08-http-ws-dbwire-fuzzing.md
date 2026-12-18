# Wire Research 08 — Application-Layer Protocol Fuzzing & Differential Testing Prior Art

Research date: 2026-12-17. Scope: how the best public tools and papers fuzz and differentially test
HTTP/1.1, HTTP/2, HTTP/3/QPACK, WebSocket, database wire protocols, and gRPC/protobuf, with
emphasis on (1) parser differentials, (2) malformed-frame representation, (3) conformance suites as
seed corpora, and (4) result grouping/triage. All URLs below were fetched or verified reachable
during this research unless marked otherwise. This is a research note, not a claim of testing any
target.

## Summary

- **Differential testing is the core technique wherever two or more processors see the same bytes
  or semantic sequence.** In HTTP/1.1 smuggling it is the front-end/back-end pair
  ([T-Reqs](https://github.com/bahruzjabiyev/t-reqs));
  in HTTP/2-to-HTTP/1 conversion it is the proxy/CDN and the origin
  ([Frameshifter](https://www.usenix.org/conference/usenixsecurity22/presentation/jabiyev),
  [H2Fuzz](https://doi.org/10.1109/RAID67961.2025.00059)); in protocol parsing it is an N-way
  "grid" of implementations on the same payload
  ([HTTP Garden](https://github.com/narfindustries/http-garden)); in PostgreSQL wire work it is an
  oracle server versus a target server
  ([pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz)).
- **Conformance suites are best treated as labelled seed/grammar corpora, not just pass/fail
  checkers.** h2spec ([repo](https://github.com/summerwind/h2spec)), h3spec
  ([repo](https://github.com/kazu-yamamoto/h3spec)), Autobahn|Testsuite
  ([repo](https://github.com/crossbario/autobahn-testsuite)), and protobuf/gRPC conformance
  suites encode hundreds of edge-case frames/messages with expected semantics.
- **Malformed inputs are represented in four recurring styles:** context-free grammars plus
  string/tree mutation ([T-Reqs](https://github.com/bahruzjabiyev/t-reqs),
  [Frameshifter](https://github.com/bahruzjabiyev/frameshifter)), frame-level random/structured
  generators ([http2fuzz](https://github.com/c0nrad/http2fuzz)), byte-level header/gadget templates
  ([smugglefuzz](https://github.com/Moopinger/smugglefuzz),
  [HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler)), and typed
  operation sequences ([pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz)). Wire's
  declarative layer should support all four around a single typed message model.
- **Triage is mostly signature separation plus minimisation, then manual/rule-based classification.**
  Recurring oracles: disjoint response-status sets or separable response lengths
  ([http2smugl](https://github.com/neex/http2smugl)), semantic parse-tree diffs
  ([HTTP Garden](https://github.com/narfindustries/http-garden)), mutation-set → server-pair
  discrepancy grouping ([T-Reqs paper](http://seclab.nu/static/publications/ccs2021treqs.pdf)),
  anomaly categories ([Frameshifter paper](https://www.usenix.org/system/files/sec22-jabiyev.pdf)),
  and sequence shrinking ([pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz)).
- **HTTP/2, HTTP/3, and database wire protocols have a large DoS/resource-exhaustion class that is
  not a desync/parser-differential bug.** CONTINUATION Flood
  ([Nowotarski](https://nowotarski.info/http2-continuation-flood/)), Rapid Reset
  ([Cloudflare](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/)),
  MadeYouReset ([Gal Bar Nahum](https://galbarnahum.com/made-you-reset), CVE-2025-8671), HPACK
  bombs (CVE-2025-53020, CVE-2026-49975), and the 2019 Netflix HTTP/2 advisory
  ([NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md))
  need separate budgeted harnesses and must not run as ordinary fuzz mutations.
- **Database wire-level prior art is thin outside PostgreSQL/Redis.** SQL-level testers such as
  SQLancer ([README](https://github.com/sqlancer/sqlancer)) use SQL semantics oracles (TLP, NoREC,
  PQS, DQP), which is a different layer from length-prefixed wire framing, state machines, and
  handshake/auth parsing. The strongest wire-level analogues found are pg_proto_fuzz and the
  DAFuzz Redis/Memcached work ([DOI](https://doi.org/10.7717/peerj-cs.1592)).
- **gRPC is HTTP/2 framing + a 5-byte length-prefix + protobuf.** It offers layered oracles: HTTP/2
  frame/HPACK differentials, length-prefix/compression flag handling, and protobuf semantic
  conformance. ([gRPC over HTTP2 spec](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md),
  [protobuf encoding](https://protobuf.dev/programming-guides/encoding/)).

---

## 1. HTTP/1.1: request smuggling, parser differentials, and desync research

### 1.1 The attack model and the 2025 "desync endgame"

- **Root cause framing.** Kettle's 2025 whitepaper *HTTP/1.1 must die: the desync endgame* argues
  that HTTP/1.1's fatal flaw is weak request boundaries: requests are concatenated with no
  delimiters and there are four length interpretations — `CL` (Content-Length), `TE`
  (Transfer-Encoding), `0` (implicit zero), and `H2` — so a tiny parser discrepancy between
  front-end and back-end can poison shared connections
  ([whitepaper](https://portswigger.net/research/http1-must-die)).
- **Discrepancy terminology.** The paper introduces V-H (Visible-Hidden) and H-V
  (Hidden-Visible) discrepancies detected by sending a partially hidden header and comparing
  responses across normal/omitted/arbitrary-header controls; it explicitly warns that specific
  status codes are "not relevant" — only the difference matters
  ([whitepaper](https://portswigger.net/research/http1-must-die)).
- **Classes covered in 2025:** 0.CL desync and the 0.CL deadlock, early-response gadgets (e.g.
  requesting `/con` on IIS to get an early 200), converting 0.CL to CL.0 via double-desync, and
  Expect-based 0.CL/CL.0 desyncs via vanilla or obfuscated `Expect` headers. The paper also lists
  the history: CL.TE/TE.CL (2019), HTTP/2 downgrading H2.CL/H2.TE (2021), CL.0/H2.0 (2022),
  TE.0 (2024), chunk-extension TE.TE (2025), and CRLF-powered desync attacks (2026)
  ([whitepaper](https://portswigger.net/research/http1-must-die),
  [HTTP/2 downgrading](https://portswigger.net/research/http2),
  [TE.0 writeup](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/),
  [chunk extensions](https://w4ke.info/2025/06/18/funky-chunks.html),
  [CRLF-powered desync](https://portswigger.net/research/crlf-powered-desync-attacks)).
- **A concrete recent CVE.** The Akamai Expect/obsolete-line-folding discrepancy was assigned
  CVE-2025-32094; NVD describes an `OPTIONS` request with `Expect: 100-continue` and obsolete line
  folding leading to a discrepancy between two in-path Akamai servers that lets an attacker
  smuggle a second request in the body
  ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32094),
  [whitepaper case study](https://portswigger.net/research/http1-must-die)).

### 1.2 Tools

- **HTTP Request Smuggler v3.0 (PortSwigger).** Burp extension with "root-cause detection of
  underlying parsing discrepancies", many permutation techniques, HTTP/1.1 CL.TE/TE.CL timeout
  confirmation, HTTP/2 downgrade/tunnelling/header-injection checks, client-side desync detection,
  header-removal and connection-state attacks, automated exploit generation with Turbo Intruder,
  and multiple validation techniques to reduce false positives
  ([README](https://github.com/PortSwigger/http-request-smuggler)). License file carries the
  Apache-2.0 text with a PortSwigger/James Kettle copyright header (GitHub metadata reports
  `NOASSERTION`) ([LICENSE](https://github.com/PortSwigger/http-request-smuggler/blob/master/LICENSE)).
- **T-Reqs (CCS 2021).** Grammar-based differential HTTP/1.x fuzzer; architecture: context-free
  grammar generates valid requests, string and tree mutations alter request line/headers/body,
  and requests are sent to server pairs (10 popular server/proxy/CDN technologies) with a feedback
  server recording how each processor parsed the request (specifically mismatches between parsed
  message-body lengths) ([paper](http://seclab.nu/static/publications/ccs2021treqs.pdf),
  [DOI](https://doi.org/10.1145/3460120.3485384),
  [repo](https://github.com/bahruzjabiyev/t-reqs), MIT). Its three stages are: (1) find
  discrepancies per server in isolation via the feedback server, (2) reduce discrepancy sets by
  rules/heuristics — associate mutation sets with affected server pairs, minimise to a
  representative group, and optionally classify groups manually — and (3) verify exploitability by
  layering suspected pairs in reverse-proxy mode. The paper notes 36 of 45 possible server-pair
  combinations were observed in the wild in a top-10K measurement
  ([paper](http://seclab.nu/static/publications/ccs2021treqs.pdf)).
- **Gudifu (RAID 2024).** Follow-up guided differential fuzzer for HTTP request parsing
  discrepancies: graybox probing of proxy parsing behaviour plus a new algorithm to search for
  discrepancies across the entire HTTP request rather than localised fields
  ([DOI](https://doi.org/10.1145/3678890.3678904)).
- **HTTP Garden (Narf Industries/DARPA, 2023–2024).** A composable collection of HTTP servers and
  proxies in Docker plus a REPL; the README shows `payload ... | transduce haproxy | fanout | grid`
  to compare each implementation's parsed `HTTPRequest`/`HTTPResponse` and print an agreement
  matrix. It deliberately suppresses "insignificant" discrepancies (e.g. nginx adding empty
  `content-length`/`content-type`, or header-name case) while surfacing semantic ones — e.g. a
  bare-LF line ending inside a chunked body is rejected by Gunicorn, unanswered by Hyper, and
  accepted by nginx ([repo](https://github.com/narfindustries/http-garden), GPL-3.0; README also
  links the ShmooCon 2024 talk).
- **h2c smuggling.** The h2c upgrade path (`Connection: Upgrade`, `HTTP2-Settings`) can be
  forwarded by proxies to h2c-capable back-ends, allowing bypass of proxy rules and access
  controls; BishopFox's `h2cSmuggler` automates detection, and notes HTTPS services often yield
  true positives while plain-HTTP tests can false-positive when the proxy answers the upgrade
  itself ([h2cSmuggler](https://github.com/BishopFox/h2cSmuggler), MIT;
  [BishopFox research](https://bishopfox.com/blog/h2c-smuggling-request)). A 2023 paper used a
  grammar-based differential fuzzer against 18 CDN/WAF/LB technologies and reported h2c-smuggling
  vulnerabilities ([DOI](https://doi.org/10.1109/ITIoTSC60379.2023.00043)).
- **SmuggleFuzz (2024).** Go "HTTP downgrade smuggling scanner" with configurable gadget lists,
  scan/request modes, default H2 DATA payload `99\r\n`, and flags including `--confirm` (send a
  confirmation request on TIMEOUT), `--filter` (e.g. by status, `TIMEOUT`, `RST`, `GOAWAY`), and
  multi-target scanning ([README](https://github.com/Moopinger/smugglefuzz), MIT;
  [author writeup](https://moopinger.github.io/blog/smugglefuzz/fuzzing/smuggling/2024/01/31/SmuggleFuzz.html)).

---

## 2. HTTP/2: frames, HPACK, downgrade anomalies, and resource exhaustion

### 2.1 Conformance and header/body smuggling

- **h2spec** is a Go conformance tool for RFC 7540 (HTTP/2) and RFC 7541 (HPACK); tests are
  addressable by spec ID/section/test number (e.g. `http2/6.3/1`), `--dryrun` lists cases,
  `--strict` includes `SHOULD` cases, and output supports JUnit XML
  ([repo](https://github.com/summerwind/h2spec), MIT). The case structure is a ready-made
  catalogue of malformed frames and expected error semantics.
- **http2smugl** detects HTTP/2→HTTP/1.1 conversion smuggling: HTTP/2 header names/values are
  binary and may contain spaces/newlines, and some front-ends fail to reject them, corrupting the
  downgraded HTTP/1.1 request ([README](https://github.com/neex/http2smugl), Unlicense). Its
  detection algorithm is explicitly differential and distribution-based: send smuggled
  `transfer-encoding` or `content-length` header variants with valid and invalid bodies/values,
  then look for response separation; responses are distinguishable if their status-code sets are
  disjoint or their lengths are separable, with timeouts treated as a unique status code; it
  repeats multiple valid/invalid pairs to reduce random false positives and deliberately avoids
  printing "vulnerable/invulnerable". It notes the `transfer-encoding` valid-vs-invalid body test
  is the most reliable, and the `content-length: 1` vs `-1` test the least reliable
  ([README](https://github.com/neex/http2smugl)).
- **Frameshifter (USENIX Security 2022)** is the reference grammar-based HTTP/2-to-HTTP/1 fuzzer.
  It generates semantically valid HTTP/2 frame sequences from a user grammar, then applies
  content mutations (special ASCII characters around `content-length`/`transfer-encoding`
  names/values and method) and sequence mutations (insert/remove/replace frames) in bounded
  combinations, across 12 popular reverse proxies/CDNs
  ([paper](https://www.usenix.org/system/files/sec22-jabiyev.pdf),
  [USENIX page](https://www.usenix.org/conference/usenixsecurity22/presentation/jabiyev),
  [repo](https://github.com/bahruzjabiyev/frameshifter), MIT). The paper defines 10 categories of
  conversion anomalies (incomplete content-length without/with body, missing last chunk, missing
  chunk data, invalid header value, invalid header termination, etc.) and derives Request
  Blackholing, Denial-of-Service, Query-of-Death, and Request Smuggling attacks from them
  ([paper](https://www.usenix.org/system/files/sec22-jabiyev.pdf)).
- **H2Fuzz (RAID 2025).** Guided, black-box, differential fuzzer for HTTP/2-to-HTTP/1 conversion
  anomalies, motivated by prior generational fuzzing lacking meaningful feedback; contributes a
  comprehensive mutator and a novel feedback system driving reverse proxies
  ([DOI](https://doi.org/10.1109/RAID67961.2025.00059)).
- **c0nrad/http2fuzz** is a simple Go HTTP/2 frame fuzzer with per-strategy object types —
  SettingsFuzzer, HeaderFuzzer, PriorityFuzzer, PingFuzzer, ResetFuzzer, WindowUpdateFuzzer, and
  RawFrameFuzzer (random frame type/flags/stream ID/payload) — reconnecting on broken TLS
  connections; the repo marks it "no longer under development"
  ([repo](https://github.com/c0nrad/http2fuzz), BSD-3-Clause).

### 2.2 HTTP/2 resource-exhaustion and control-frame bug classes

These are **not** parser-desync bugs; they arise from legal or semi-legal frame sequences and
connection-state accounting, and need budgeted/authorized testing.

- **Rapid Reset (CVE-2023-44487).** Request cancellation can reset many streams quickly; exploited
  in the wild in 2023 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44487); technical breakdown:
  [Cloudflare](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/)).
- **MadeYouReset (CVE-2025-8671, disclosed 2025-08-13).** Sends a valid request then a follow-up
  frame that causes a *stream-scoped* error so the server emits `RST_STREAM`; the stream stops
  counting toward `MAX_CONCURRENT_STREAMS` while backend work continues, bypassing common Rapid
  Reset mitigations and creating effectively unbounded concurrent server work
  ([series index](https://galbarnahum.com/made-you-reset),
  [technical details](https://galbarnahum.com/posts/made-you-reset-technical-details),
  [intro](https://galbarnahum.com/posts/made-you-reset-intro); peer-reviewed version:
  *MadeYouReset: Exploiting HTTP/2 Server-Side Resets for Large-Scale DoS*, IEEE S&P 2026,
  [DOI](https://doi.org/10.1109/SP63933.2026.00218)).
- **CONTINUATION Flood (2024).** A class of memory/CPU-exhaustion bugs from incorrect handling of
  `HEADERS` followed by multiple `CONTINUATION` frames; across affected implementations outcomes
  range from instant crash to OOM, and attack requests may not appear in HTTP access logs
  ([overview](https://nowotarski.info/http2-continuation-flood/),
  [technical details](https://nowotarski.info/http2-continuation-flood-technical-details/)).
  CVE-2024-27316 is the Apache httpd/nghttp2 instance: incoming headers exceeding the limit are
  buffered to produce an HTTP 413, so a client that keeps sending headers exhausts memory
  ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-27316)).
- **HPACK amplification / bombs.**
  - CVE-2025-53020 (Apache httpd 2.4.17–2.4.63): repeated header names resolved via HPACK
    dynamic-table references duplicate memory per occurrence, exhausting server memory
    ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-53020),
    [deep-dive](https://galbarnahum.com/posts/apache-httpd-cve-2025-53020),
    [PoC](https://github.com/galbarnahum/CVE-2025-53020-PoC)).
  - CVE-2026-49975 (Apache httpd `mod_http`): memory allocation with excessive size value leading
    to DoS ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-49975)); public PoCs describe an
    HPACK indexed-reference bomb combined with a flow-control stall
    ([PoC repo](https://github.com/mrx-arafat/CVE-2026-49975-POC)).
  - The 2019 Netflix coordinated advisory is the canonical taxonomy of eight HTTP/2 resource
    attacks: Data Dribble, Ping Flood, Resource Loop, Reset Flood, Settings Flood, 0-Length
    Headers Leak, Internal Data Buffering, and Empty Frames Flood (CVE-2019-9511…9518); e.g.
    0-Length Headers Leak sends zero-length header names/values, and Empty Frames Flood sends
    empty DATA/HEADERS/CONTINUATION/PUSH_PROMISE frames without END_STREAM
    ([NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md)).
  - HPACK itself is defined in RFC 7541 ([RFC](https://www.rfc-editor.org/rfc/rfc7541.html));
    HTTP/2 framing and stream state in RFC 9113
    ([RFC](https://www.rfc-editor.org/rfc/rfc9113.html)).

---

## 3. HTTP/3 and QPACK

- **h3spec** is a test tool for error cases of QUIC and HTTP/3 (BSD-3-Clause)
  ([repo](https://github.com/kazu-yamamoto/h3spec),
  [author overview](https://kazu-yamamoto.hatenablog.jp/entry/2020/11/19/160606)).
- **HTTP/3 request-smuggling taxonomy.** Pisu et al. (NCA 2024) present a first taxonomy of
  request smuggling in HTTP/3 and focus on conversion/validation issues observed in HTTP/2 that
  persist in HTTP/3, including header (mis)validations
  ([DOI](https://doi.org/10.1109/NCA61908.2024.00026)).
- **HTTP/3 connection contamination.** Kettle showed that first-request routing on a shared
  front-end combined with browser HTTP/2+ connection coalescing lets a request to one hostname be
  routed to another site's backend on the same connection; HTTP/3 removes the requirement for an
  IP-address match, widening the threat
  ([PortSwigger](https://portswigger.net/research/http-3-connection-contamination)).
- **QuicDrawH3 (CyberArk Labs).** HTTP/3 fuzzing and racing client implementing `Quic-Fin-Sync`
  over HTTP/3 for race-condition testing; fuzzes and races HTTP/3 servers (Apache-2.0)
  ([repo](https://github.com/cyberark/QuicDrawH3),
  [research blog](https://www.cyberark.com/resources/threat-research-blog/racing-and-fuzzing-http-3-open-sourcing-quicdraw)).
  A fork ("Phage") extends it toward HTTP/3-to-HTTP/1 request-smuggling desync fuzzing
  ([repo](https://github.com/UncleJ4ck/Phage)).
- **QPACK (RFC 9204).** QPACK adds dynamic-table and blocked-stream state: the encoder must limit
  streams that can become blocked to `SETTINGS_QPACK_BLOCKED_STREAMS`, and a decoder seeing more
  blocked streams than promised must treat it as `QPACK_DECOMPRESSION_FAILED`
  ([RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html)); HTTP/3 itself is RFC 9114
  ([RFC](https://www.rfc-editor.org/rfc/rfc9114.html)). Reference implementations suitable for
  differential/lab targets include `ls-qpack` (MIT,
  [repo](https://github.com/litespeedtech/ls-qpack)) and `quic-go/qpack` (MIT,
  [repo](https://github.com/quic-go/qpack)).
- **Gap found:** we did not find a widely used, dedicated public QPACK differential fuzzer
  comparable to h2spec/http2smugl; h3spec + RFC 9204 cases + QPACK libraries are the practical
  seed/parser set for Wire.

---

## 4. WebSocket

- **Framing specification.** WebSocket frame format, masking, fragmentation, control frames,
  close handshake, and UTF-8 validation are defined in RFC 6455
  ([RFC](https://www.rfc-editor.org/rfc/rfc6455.html)); `permessage-deflate` is an extension widely
  tested by conformance suites. WebSocket over HTTP/2 uses extended CONNECT (RFC 8441)
  ([RFC](https://www.rfc-editor.org/rfc/rfc8441.html)).
- **Autobahn|Testsuite.** The de-facto WebSocket conformance suite (Apache-2.0), claiming over
  500 test cases covering framing, ping/pong, reserved bits, opcodes, fragmentation, UTF-8
  handling, limits/performance, closing handshake, opening handshake (marked under development),
  and `permessage-deflate`; it provides both server and client testee modes ("automated testsuite
  aka fuzzing server/client") ([repo](https://github.com/crossbario/autobahn-testsuite)). It is a
  single-implementation conformance oracle rather than a differential tester, but its case
  definitions are an excellent labelled malformed-frame seed corpus for Wire.
- **Message/application-layer fuzzers.**
  - **WebSocket Turbo Intruder** (PortSwigger, MIT) is a Burp extension that sends fuzzed
    WebSocket messages over a new connection using Python templates, with hooks for outgoing and
    incoming messages ([repo](https://github.com/Hannah-PortSwigger/WebSocketTurboIntruder)).
  - **websocket-fuzzer** (GPL-3.0) modifies a captured WebSocket message, sends variants across
    connections, stores logs under `output/{token-id}/{connection-id}-{message-number}.log`, and
    groups by `token-id` representing which part of the message was modified; its
    `analyze-output.py` tool uses that grouping to identify vulnerabilities
    ([repo](https://github.com/andresriancho/websocket-fuzzer)).
  - Both are primarily **message-level** fuzzers (application payload / auth / input handling),
    not frame-level parser differential fuzzers. Cross-site WebSocket hijacking is out of scope
    here.

---

## 5. Database wire protocols

### 5.1 PostgreSQL

- **Protocol reference.** PostgreSQL frontend/backend message formats, startup/authentication,
  extended query protocol, COPY sub-protocol, and ready-for-query state are documented in the
  official protocol docs ([overview](https://www.postgresql.org/docs/current/protocol.html),
  [message formats](https://www.postgresql.org/docs/current/protocol-message-formats.html)).
- **pg_proto_fuzz (closest wire-level differential analogue).** It generates random sequences of
  typed `FrontendOp` operations, sends the same sequence to a real PostgreSQL "oracle" and to a
  target Postgres-compatible server on fresh connections, compares the response streams, and
  runs a built-in shrinker to minimise failing sequences. The README lists divergence classes it
  targets: simple Query during extended-query batching causing implicit flush, which messages are
  skipped after an error until `Sync`, transaction state via `ReadyForQuery`, portal
  suspension/resumption, COPY entry/exit edge cases, and references to nonexistent
  statements/portals ([repo](https://github.com/tneely/pg_proto_fuzz)). Note: GitHub reports no
  license for this repo, so treat it as **design prior art only** (do not copy code).
- **pgwire libraries** (parser/reference targets, not fuzzers): `sunng87/pgwire` (Rust
  implementation, Apache-2.0, [repo](https://github.com/sunng87/pgwire)) and `pg-gateway`
  (TypeScript server-side wire implementation, MIT,
  [repo](https://github.com/supabase-community/pg-gateway)) are useful parser differential targets
  and protocol test-vector sources.

### 5.2 Redis / RESP

- **RESP3 specification** defines simple strings, errors, integers, bulk strings, arrays, maps,
  attributes, pushes, and the `HELLO`/protocol-version negotiation
  ([spec](https://github.com/redis/redis-specifications/blob/master/protocol/RESP3.md)).
- **DAFuzz (PeerJ CS 2023)** is data-aware fuzzing for in-memory data stores: it loads different
  kinds of data into the store before feeding inputs and generates inputs that are syntactically
  and semantically valid and use that data correctly, implemented on Superion and tested on Redis
  and Memcached ([DOI](https://doi.org/10.7717/peerj-cs.1592),
  [article](https://peerj.com/articles/cs-1592/)).
- **redis-afl** (no license listed) is an AFL++ setup for Redis that compiles Redis, uses
  `preeny`'s `desock.so` to feed stdin/network into `redis-server`, and smoke-tests with
  `PING`/`SHUTDOWN`; it demonstrates the "fuzz a network server from stdin with a harness" pattern
  rather than a differential oracle ([repo](https://github.com/0xbigshaq/redis-afl),
  [writeup](https://0xbigshaq.github.io/2022/03/10/fuzzing-harder-part1)).
- We found no maintained generic RESP differential fuzzer/parser-conformance suite; RESP3 spec
  examples + Redis test suite interactions are the available seeds.

### 5.3 MySQL / MariaDB

- **Protocol reference:** MariaDB's client/server protocol documentation is publicly reachable
  ([MariaDB protocol](https://mariadb.com/kb/en/1-connecting-1-client-server-protocol/),
  [docs](https://mariadb.com/docs/server/reference/clientserver-protocol)); MySQL's
  `dev.mysql.com` internals pages returned HTTP 403 to our fetcher, so cite/verify separately.
- **Gap:** our searches found no maintained, dedicated wire-level MySQL differential fuzzer
  comparable to T-Reqs or pg_proto_fuzz; the MySQL/MariaDB ecosystem is rich in **SQL-level** test
  suites (mysql-test, etc.) but those do not exercise packet framing, capability negotiation,
  auth-switch, prepared-statement binary protocol, or `LOAD DATA LOCAL` state machines. This is an
  opportunity for Wire's declarative custom-protocol layer.

### 5.4 MongoDB

- **Wire protocol and BSON.** MongoDB uses length-prefixed messages (`OP_MSG` and legacy opcodes)
  with BSON documents, request IDs, and response-to flags
  ([MongoDB wire protocol](https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/),
  [BSON spec](https://bsonspec.org/)). BSON's document-length prefixes and type tags are their
  own parser-differential surface.
- Found resources are thin: a BSON fuzzing corpora repo
  ([fumfel/bson-fuzzing-corpora](https://github.com/fumfel/bson-fuzzing-corpora), no README/no
  license) and a Python "mongo-fuzzer" that tests CRUD/query-level Hypothesis property tests
  against a local MongoDB, not raw wire framing
  ([repo](https://github.com/sirk0/mongo-fuzzer)). No wire-level differential fuzzer comparable to
  pg_proto_fuzz surfaced.

### 5.5 SQL-level versus wire-level: SQLancer and friends

- **SQLancer** generates SQL statements/schemas/data and validates DBMS answers using oracles
  such as Ternary Logic Partitioning (TLP), NoREC, Pivoted Query Synthesis (PQS), Differential
  Query Plans (DQP), and CODDTest; it finds logic, performance, and crash bugs in DBMS
  implementations ([README](https://github.com/sqlancer/sqlancer), MIT). It operates through
  normal clients/SQL semantics, not raw wire frames, and its oracles are metamorphic/differential
  at the **query-result** level. Wire can borrow the oracle/minimisation mindset but must not
  conflate SQL-level bugs with wire-level framing/state-machine bugs. Related SQL-level tools:
  SQLSmith-style random query generators and DBMS test suites.
- **Generic stateful protocol fuzzers** worth knowing: AFLNet (greybox, stateful network protocol
  fuzzing, Apache-2.0, [repo](https://github.com/aflnet/aflnet)) and Boofuzz (block-based network
  protocol fuzzing framework, GPL-2.0, [repo](https://github.com/jtpereyda/boofuzz)). These model
  message sequences/state, complementary to Wire's declarative protocol definitions.

---

## 6. gRPC and protobuf

- **Layering.** gRPC over HTTP/2 carries `Request-Headers` in HEADERS+CONTINUATION frames and
  repeated `Length-Prefixed-Message` items in DATA frames; each message is a 1-byte
  `Compressed-Flag` + 4-byte big-endian `Message-Length` + message bytes, with
  `grpc-encoding`/`grpc-timeout`/`te: trailers` headers and trailers-only responses
  ([PROTOCOL-HTTP2.md](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)).
- **Conformance/interop as seed corpora.**
  - **gRPC interop test descriptions** enumerate many named cases (e.g. `empty_unary`,
    `large_unary`, streaming, compression, cancellation) with wire-level expectations
    ([interop-test-descriptions.md](https://github.com/grpc/grpc/blob/master/doc/interop-test-descriptions.md)).
  - **Protocol Buffers conformance tests** are a language-independent conformance runner designed
    to be run against any protobuf implementation, covering completeness/correctness of
    serialization/parsing ([conformance README](https://github.com/protocolbuffers/protobuf/blob/main/conformance/README.md));
    protobuf binary encoding rules include varints, zig-zag, packed repeated fields, maps, groups,
    unknown fields, and length-delimited nesting
    ([encoding guide](https://protobuf.dev/programming-guides/encoding/)).
  - **libprotobuf-mutator** (Apache-2.0) mutates structured protobuf messages rather than raw
    bytes, for use with coverage-guided engines ([repo](https://github.com/google/libprotobuf-mutator)).
- **Fuzzers found.** Viasat's `gRPC-Fuzzer` builds protofuzz-based structured messages from proto
  definitions (Apache-2.0, [repo](https://github.com/Viasat/gRPC-Fuzzer)); `grpcfuzz` is a Go
  gRPC fuzzing library (Apache-2.0, [repo](https://github.com/yasushi-saito/grpcfuzz));
  `grpc-authz-fuzz` is a stateful coverage-guided fuzzer inferring inter-RPC dependencies from
  protobuf schemas (MIT, [repo](https://github.com/nvpebb/grpc-authz-fuzz)). No dominant public
  **differential** gRPC runtime fuzzer surfaced; the strongest reusable assets are the
  conformance/interop suites plus HTTP/2 framing tools.
- **Wire opportunity.** gRPC is naturally a layered differential target: reuse HTTP/2 frame/HPACK
  differential logic, add length-prefix/compressed-flag/DATA-boundary mutations, then add
  schema-aware and schema-less protobuf semantic checks (unknown-field preservation, overlong
  varints, recursion limits, UTF-8 validation of strings, map ordering, Any/group edge cases).

---

## 7. Differential testing design for Wire

1. **Support two oracle modes explicitly.**
   - *Conformance/single-implementation*: seeded from RFC examples and conformance suites
     (h2spec/h3spec/Autobahn/protobuf conformance), checking expected outcome classes per
     mutation; this is how h2spec's spec IDs/`--dryrun` and Frameshifter's "normal conversion vs
     anomaly" filtering work ([h2spec](https://github.com/summerwind/h2spec),
     [Frameshifter paper](https://www.usenix.org/system/files/sec22-jabiyev.pdf)).
   - *Differential (N-way)*: replay identical byte-exact transcripts or typed operation sequences
     to two or more parsers/processors: front-end vs back-end, proxy vs origin, oracle server vs
     target server, or an implementation matrix as in HTTP Garden's `transduce | fanout | grid`
     ([HTTP Garden](https://github.com/narfindustries/http-garden)).
2. **Make the declarative layer expressive enough for ambiguity, not just "valid messages".**
   - Typed frames/messages and fields (opcode, flags, stream ID, lengths, header names/values,
     BSON types, PG frontend message tags) plus raw-byte escape hatches and exact byte/terminator
     controls. This is necessary for HTTP/1.1 classes like bare LF, obs-fold, whitespace before
     colon, chunk extensions, `Expect`, and duplicate Host; T-Reqs/Frameshifter show grammar
     symbols can be mutated at string and tree levels, while smugglefuzz shows header gadgets are
     byte templates ([T-Reqs](https://github.com/bahruzjabiyev/t-reqs),
     [Frameshifter](https://github.com/bahruzjabiyev/frameshifter),
     [smugglefuzz](https://github.com/Moopinger/smugglefuzz),
     [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die)).
   - Sequence/state context: per-connection and per-stream state (HTTP/2 SETTINGS/HPACK dynamic
     table, CONTINUATION chains, WebSocket fragmentation/masking, PG transaction state and
     `Sync`, MySQL capability/auth phases, gRPC stream lifecycle). `pg_proto_fuzz`'s typed
     `FrontendOp` sequences and `http2fuzz`'s per-frame strategies are good priors
     ([pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz),
     [http2fuzz](https://github.com/c0nrad/http2fuzz)).
3. **Build a protocol-normalised observation/oracle layer.**
   - Parse each peer's response into a semantic object plus connection outcome (status/error code,
     stream-vs-connection scope, `RST_STREAM` vs `GOAWAY` vs close vs timeout, response length,
     number of responses, state transitions). HTTP Garden's grid normalises insignificant
     serializer differences; http2smugl uses disjoint status sets / separable lengths and treats
     timeout as a unique status; T-Reqs detects discrepancies via parsed body-length mismatch
     ([HTTP Garden](https://github.com/narfindustries/http-garden),
     [http2smugl](https://github.com/neex/http2smugl),
     [T-Reqs paper](http://seclab.nu/static/publications/ccs2021treqs.pdf)).
   - Use paired **control vs mutant** runs (valid header/value/body vs invalid counterpart, or
     baseline byte stream vs mutated stream) and repeat with fresh connections; this is the
     anti-false-positive pattern in http2smugl and HTTP Request Smuggler's root-cause/validation
     checks ([http2smugl](https://github.com/neex/http2smugl),
     [HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler)).
4. **Triage pipeline for Wire findings.**
   - **Signature:** `(protocol, parser pair/implementation, layer/phase, mutation operator or
     semantic axis, normalised response delta)`.
   - **Cluster/minimise before reporting:** T-Reqs associates mutation sets with affected server
     pairs, minimises to a representative group, and only then (optionally) labels; pg_proto_fuzz
     shrinks failing op sequences; Frameshifter removes normal conversions and groups anomalies
     into 10 categories; websocket-fuzzer groups logs by modified message token
     ([T-Reqs paper](http://seclab.nu/static/publications/ccs2021treqs.pdf),
     [pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz),
     [Frameshifter paper](https://www.usenix.org/system/files/sec22-jabiyev.pdf),
     [websocket-fuzzer](https://github.com/andresriancho/websocket-fuzzer)). Wire should minimise
     at the declarative layer (drop frames/headers/ops) and emit a minimal byte-exact replay
     transcript, which also fits Comb's exchange-store/replay model.
   - **Severity separate from oracle:** a differential alone is not an exploit; T-Reqs explicitly
     adds Stage 3 layering to test exploitability and compares its lab-discovery role against
     target-specific tools like HTTP Request Smuggler
     ([paper](http://seclab.nu/static/publications/ccs2021treqs.pdf)). Wire should record
     "discrepancy reproduced" vs "impact proven" separately.
   - **Quarantine DoS/resource bugs:** treat CONTINUATION Flood, HPACK bombs, Rapid Reset/
     MadeYouReset, and malformed-length memory pressure as separate budgeted probes with rate/
     memory/time limits and explicit authorization, not normal fuzz iterations
     ([NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md),
     [CONTINUATION Flood](https://nowotarski.info/http2-continuation-flood/),
     [MadeYouReset](https://galbarnahum.com/made-you-reset)).
5. **Seed strategy.** Combine (a) RFC wire examples and conformance-suite cases, (b) recorded real
   traffic in Comb's store, (c) grammar-generated minimal valid conversations, and (d) a curated
   malformed dictionary (gadgets, odd terminators, duplicate fields). Conformance cases should be
   stored with their spec ID/expected error so Wire can label outcomes rather than only crash.
6. **State reset and reproducibility.** Connection-oriented protocol testing needs a deterministic
   fresh-connection/reset primitive and recorded handshakes (TLS/QUIC, PG startup, MySQL auth,
   gRPC HTTP/2 preface/SETTINGS). Per-connection compression/HPACK/QPACK state cannot be treated
   as static bytes; the declarative layer should model or snapshot it, and replays should pin
   deterministic seeds and exact byte transcripts.

---

## 8. Bug-class table

| Protocol / layer | Bug class | Trigger / mechanism | Detection signal / oracle | Primary sources |
|---|---|---|---|---|
| HTTP/1.1 | Request smuggling / desync (`CL.TE`, `TE.CL`, `CL.0`, `0.CL`, `H2.CL/H2.TE`, `TE.0`, `TE.TE`) | Conflicting length/framing interpretation across two processors; obfuscated `Transfer-Encoding`/`Content-Length`, `Expect: 100-continue`, missing/extra bytes, chunk extensions | Differential response between server pair; V-H/H-V header probes; timing/timeout and response-crossing checks; root-cause discrepancy detection | [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die), [HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler), [TE.0](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/), [TE.TE](https://w4ke.info/2025/06/18/funky-chunks.html) |
| HTTP/1.1 | Header/line parser dialect divergence | Bare LF vs CRLF, whitespace before colon/obs-fold, duplicate/partial `Host`, malformed request line/version, body-ignoring by method/version | Semantic parse-tree diff across implementations; discrepancy matrices; parser feedback server body-length mismatch | [HTTP Garden](https://github.com/narfindustries/http-garden), [T-Reqs paper](http://seclab.nu/static/publications/ccs2021treqs.pdf), [Gudifu](https://doi.org/10.1145/3678890.3678904) |
| HTTP/1.1 | h2c upgrade bypass | Proxy forwards `Connection: Upgrade` + `HTTP2-Settings` to h2c back-end | Direct back-end access / proxy rule bypass; differential fuzz over proxies | [h2cSmuggler](https://github.com/BishopFox/h2cSmuggler), [BishopFox](https://bishopfox.com/blog/h2c-smuggling-request), [2023 empirical paper](https://doi.org/10.1109/ITIoTSC60379.2023.00043) |
| HTTP/1.1 | Downgrade smuggling gadget | HTTP/2/3 request downgraded to HTTP/1.1 with header/body ambiguity; H2 DATA framing | Response separation with valid/invalid bodies, fault/error differential | [Frameshifter](https://www.usenix.org/conference/usenixsecurity22/presentation/jabiyev), [H2Fuzz](https://doi.org/10.1109/RAID67961.2025.00059), [http2smugl](https://github.com/neex/http2smugl), [smugglefuzz](https://github.com/Moopinger/smugglefuzz) |
| HTTP/2 | HTTP/2→HTTP/1 conversion anomalies | Invalid/incomplete length headers, missing last chunk/data, invalid frame flag combinations, duplicate/invalid header values inserted by proxy | Conversion anomaly categories; differential proxy-vs-origin responses | [Frameshifter paper](https://www.usenix.org/system/files/sec22-jabiyev.pdf), [H2Fuzz](https://doi.org/10.1109/RAID67961.2025.00059) |
| HTTP/2 | Frame/stream protocol errors | Bad frame sizes/flags, stream-ID misuse, SETTINGS/flow-control/PING violations, HEADERS/CONTINUATION ordering | Conformance test result (GOAWAY/RST_STREAM/connection error semantics) | [h2spec](https://github.com/summerwind/h2spec), [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) |
| HTTP/2 | Header-value injection via binary headers | Spaces/newlines in HTTP/2 header names/values survive conversion to HTTP/1.1 | Valid/invalid paired probes; length/status separation | [http2smugl](https://github.com/neex/http2smugl) |
| HTTP/2 | Stream-reset / concurrency-limit DoS | Rapid Reset, MadeYouReset server-side reset via stream error, massive concurrent/queued streams | Server resource/availability exhaustion (budgeted probe; not desync) | [Rapid Reset](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/), [MadeYouReset](https://galbarnahum.com/made-you-reset), [DOI](https://doi.org/10.1109/SP63933.2026.00218) |
| HTTP/2 | CONTINUATION/empty-frame/control-frame flood | Long `CONTINUATION` chains, empty DATA/HEADERS frames, uncontrolled control-frame queues | Memory/CPU exhaustion; log-invisible requests | [CONTINUATION Flood](https://nowotarski.info/http2-continuation-flood/), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-27316), [NFLX-2019-002](https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md) |
| HTTP/2 | HPACK memory amplification / bomb | Repeated header names via dynamic-table indexed references, zero-length headers, Huffman amplification | Memory growth / OOM / excessive allocation | [NVD CVE-2025-53020](https://nvd.nist.gov/vuln/detail/CVE-2025-53020), [deep dive](https://galbarnahum.com/posts/apache-httpd-cve-2025-53020), [NVD CVE-2026-49975](https://nvd.nist.gov/vuln/detail/CVE-2026-49975) |
| HTTP/3 / QPACK | HTTP/3 header misvalidation & conversion smuggling | Invalid/ambiguous HTTP/3 headers surviving translation; QPACK blocked-stream/dynamic-table state abuse | Differential header-validation and smuggling tests; conformance errors | [Pisu et al.](https://doi.org/10.1109/NCA61908.2024.00026), [h3spec](https://github.com/kazu-yamamoto/h3spec), [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html) |
| HTTP/3 | Connection contamination / coalescing misrouting | HTTP/3 removes IP-match rule; first-request routing + connection coalescing across hostnames | Cross-host request routed to wrong backend | [PortSwigger](https://portswigger.net/research/http-3-connection-contamination) |
| HTTP/3 | Race-condition / QUIC-Fin-Sync desync | Racing HTTP/3 request finalization / stream close | Differential/race responses; timing | [QuicDrawH3](https://github.com/cyberark/QuicDrawH3) |
| WebSocket | Frame protocol violations | Reserved bits, invalid opcodes, control frame >125 bytes/fragmented, missing/invalid mask, invalid UTF-8, bad fragmentation, close-code errors, permessage-deflate issues | Conformance case pass/fail + robustness/limits behaviour | [Autobahn testsuite](https://github.com/crossbario/autobahn-testsuite), [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) |
| WebSocket | Application-message logic / injection | Message payload mutations, auth/session checks | Response/log grouping by mutated token; anomaly analysis | [websocket-fuzzer](https://github.com/andresriancho/websocket-fuzzer), [WebSocket Turbo Intruder](https://github.com/Hannah-PortSwigger/WebSocketTurboIntruder) |
| DB wire (PostgreSQL) | Extended-query / pipeline state divergence | Query during extended batch implicit flush; error skips until `Sync`; `ReadyForQuery` transaction state; portals/COPY edge cases | Oracle-vs-target response.stream diff; shrink failing `FrontendOp` sequence | [pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz), [PostgreSQL protocol](https://www.postgresql.org/docs/current/protocol.html) |
| DB wire (Redis / stores) | Data-sensitive code paths / parser/state bugs | Valid structures needing populated data; RESP framing/type/state machine | Data-aware fuzzing; seed store first; parser conformance/differential | [DAFuzz](https://doi.org/10.7717/peerj-cs.1592), [RESP3](https://github.com/redis/redis-specifications/blob/master/protocol/RESP3.md), [redis-afl](https://github.com/0xbigshaq/redis-afl) |
| DB wire (MongoDB/BSON) | Length-prefix/BSON type confusion (gap: little wire prior art) | Document/message length mismatch, BSON element types, nested docs | Parser differential/crash/hang; BSON conformance | [MongoDB wire protocol](https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/), [BSON spec](https://bsonspec.org/) |
| gRPC / protobuf | Length-prefix / compression / stream framing bugs | 1-byte compressed flag + 4-byte big-endian length; DATA boundary, trailers-only, `grpc-timeout`, malformed protobuf | HTTP/2 frame differential + gRPC interop expectations + protobuf conformance | [PROTOCOL-HTTP2.md](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md), [interop tests](https://github.com/grpc/grpc/blob/master/doc/interop-test-descriptions.md), [protobuf conformance](https://github.com/protocolbuffers/protobuf/blob/main/conformance/README.md) |
| SQL layer (contrast) | DBMS logic bugs via SQL semantics | Generated SQL/schema/data; metamorphic/differential query oracles (TLP, NoREC, PQS, DQP) | Query-result comparisons, not wire frames | [SQLancer](https://github.com/sqlancer/sqlancer) |

---

## 9. Seed corpora Wire can reuse (with licenses)

> Licenses reflect repository metadata/LICENSE files checked during this research; re-verify at
> integration time. GPL/unlicensed items should be treated as reference/oracle-only unless the
> project's licensing strategy permits otherwise.

| Resource | What it provides | License | Reuse note | URL |
|---|---|---|---|---|
| h2spec | RFC 7540/7541 conformance cases addressable by spec ID/section; `--dryrun` list; strict mode | MIT | Best HTTP/2 malformed-frame seed catalogue + expected error classes; mine case inputs, not just outcomes | https://github.com/summerwind/h2spec |
| h3spec | QUIC/HTTP/3 error-case test suite | BSD-3-Clause | HTTP/3 error-frame/transport seed cases | https://github.com/kazu-yamamoto/h3spec |
| Autobahn\|Testsuite | 500+ WebSocket test cases (framing, control, UTF-8, fragmentation, close, permessage-deflate) | Apache-2.0 | Labeled WebSocket frame-level seed corpus and conformance oracle | https://github.com/crossbario/autobahn-testsuite |
| T-Reqs | HTTP/1.x CFG grammar + string/tree mutation operators + config format | MIT | Adapt grammar/mutation operators for Wire HTTP/1.1 layer (attribution) | https://github.com/bahruzjabiyev/t-reqs |
| Frameshifter | HTTP/2 frame-sequence grammar + mutation configs + experiments | MIT | Seed HTTP/2→HTTP/1 anomaly sequences and mutation policy | https://github.com/bahruzjabiyev/frameshifter |
| HTTP Request Smuggler | HTTP/1.1 + HTTP/2 downgrade probe permutations and detection strategies | Apache-2.0 text (GitHub `NOASSERTION`) | Reference probe catalogue/permutation ideas; verify license file before code reuse | https://github.com/PortSwigger/http-request-smuggler |
| smugglefuzz | Header gadget list, downgrade scanner, confirmation/filter workflow | MIT | Gadget templates and confirmation UX pattern | https://github.com/Moopinger/smugglefuzz |
| http2smugl | H2→H1 header-smuggling axes + valid/invalid differential algorithm | Unlicense | Reuse the paired-probe detection oracle design freely | https://github.com/neex/http2smugl |
| h2cSmuggler | h2c upgrade smuggling probes + Burp check | MIT | h2c upgrade seed probe/flags | https://github.com/BishopFox/h2cSmuggler |
| QuicDrawH3 | HTTP/3 fuzzing/racing client, Quic-Fin-Sync primitives | Apache-2.0 | HTTP/3 race seed cases and harness ideas | https://github.com/cyberark/QuicDrawH3 |
| c0nrad/http2fuzz | Random/structured HTTP/2 frame strategies | BSD-3-Clause | Frame-generator mutation ideas (unmaintained) | https://github.com/c0nrad/http2fuzz |
| HTTP Garden | Composable HTTP servers/proxies + differential REPL/grid + containers | GPL-3.0 | External differential oracle/lab matrix; copyleft — do not copy code into Wire unless GPL-compatible | https://github.com/narfindustries/http-garden |
| pg_proto_fuzz | Typed Postgres frontend op sequences, dual-server comparator, shrinker | None listed | Design prior art only; no license = do not copy code | https://github.com/tneely/pg_proto_fuzz |
| redis-afl | AFL++ harness recipe (preeny `desock.so`, stdin) for Redis | None listed | Harness pattern/reference only | https://github.com/0xbigshaq/redis-afl |
| Protobuf conformance suite | Language-independent binary/JSON conformance test runner + cases | Protobuf repo license (BSD-3-Clause; GitHub metadata `NOASSERTION`) | Protobuf semantic edge-case seeds/oracle | https://github.com/protocolbuffers/protobuf/blob/main/conformance/README.md |
| gRPC interop test descriptions | Named client/server interop cases (unary/streaming/compression/auth) | Apache-2.0 (`grpc/grpc`) | gRPC conversation/state seeds and expectations | https://github.com/grpc/grpc/blob/master/doc/interop-test-descriptions.md |
| libprotobuf-mutator | Structured protobuf mutation library | Apache-2.0 | Mutation-strategy reference (or dev-time tooling; C++) | https://github.com/google/libprotobuf-mutator |
| SQLancer | SQL generators + logic oracles (TLP, NoREC, PQS, DQP, CODDTest) | MIT | Oracle/design reference for DB query layer; distinct from wire layer | https://github.com/sqlancer/sqlancer |
| Boofuzz | Block-based protocol fuzzing framework, network/session primitives | GPL-2.0 | Reference model for block templates/sequences; copyleft | https://github.com/jtpereyda/boofuzz |
| AFLNet | Greybox stateful network-protocol fuzzer + seed/replay model | Apache-2.0 | Reference for stateful coverage-guided mode | https://github.com/aflnet/aflnet |
| Custom IO/parser targets (e.g. `sunng87/pgwire`, `quic-go/qpack`, `ls-qpack`) | Independent implementations for differential/N-way parsing | Apache-2.0 / MIT / MIT | Use as lab differential targets and grammar sources | https://github.com/sunng87/pgwire , https://github.com/quic-go/qpack , https://github.com/litespeedtech/ls-qpack |

---

## 10. Open questions

1. **Spec-oracle encoding:** Which RFC clauses are strict (`MUST`/error) vs tolerant (`MAY`/`SHOULD`)
   for each protocol layer, and how does Wire's declarative layer attach expected error scope
   (stream vs connection) per test case? h2spec's strict-mode and per-section IDs are a useful
   starting taxonomy ([h2spec](https://github.com/summerwind/h2spec)), but HTTP/1.1 gray areas
   (RFC 9112 line terminators, obs-fold, lenient chunk parsing) are where desync bugs live
   ([RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html),
   [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die)).
2. **Observation normalization without hiding security-relevant differences:** What exactly should
   Wire ignore (header case, proxy-added headers, reason phrases) vs retain (message length
   interpretation, connection reuse/state, number of responses, error scope)? HTTP Garden's
   semantic grid and http2smugl's separability oracle are useful benchmarks but protocol-specific
   ([HTTP Garden](https://github.com/narfindustries/http-garden),
   [http2smugl](https://github.com/neex/http2smugl)).
3. **Stateful/connection-oracle design:** How should Wire express and reset per-connection state
   (HPACK/QPACK dynamic tables, HTTP/2 flow control/settings, WebSocket fragmentation, Postgres
   `ReadyForQuery`/transaction state, MySQL auth/capability phase, gRPC stream state) so a test can
   be replayed deterministically against different parser stacks? pg_proto_fuzz uses fresh
   connections per sequence and a typed op model — a good template
   ([pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz)).
4. **Minimisation granularity:** Delta-debugging bytes vs frame/field/op sequences vs mutation
   sets. T-Reqs minimises mutation sets per server pair; pg_proto_fuzz shrinks op sequences; what
   is the right canonical minimised repro for Wire that still preserves parser state?
   ([T-Reqs paper](http://seclab.nu/static/publications/ccs2021treqs.pdf),
   [pg_proto_fuzz](https://github.com/tneely/pg_proto_fuzz)).
5. **DoS/resource classes as fuzzing targets:** How to budget and sandbox CONTINUATION Flood,
   HPACK/QPACK amplification, MadeYouReset, and empty-frame floods without violating authorized
   testing rules or destabilising shared infrastructure? Should Wire exclude them from ordinary
   fuzz mode and run them only under explicit rate/memory caps?
6. **Compression-layer differentials:** Should HPACK/QPACK be modelled as first-class state
   machines in Wire's layer format (so mutations can target dynamic-table indices, table-size
   updates, Huffman padding, blocked streams) rather than opaque header bytes? RFC 9204's blocked
   stream limit is a clear state invariant to test ([RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html)).
7. **Conformance-suite licensing and maintenance:** Which suites are safe to vendor/derive from
   (h2spec MIT, h3spec BSD-3-Clause, Autobahn Apache-2.0) vs reference-only (HTTP Garden GPL-3.0,
   unlicensed pg_proto_fuzz/redis-afl)? Also, how stale are old suites relative to RFC 9113/9114
   and newer implementations?
8. **Database wire coverage gaps:** Should Wire prioritise PostgreSQL (pg_proto_fuzz-style
   differential oracle) and then generalise to MySQL/MongoDB/Redis, or invest directly in a custom
   DB wire layer where public prior art is thin? How will seed corpora be obtained when no
   conformance suite exists?
9. **gRPC scope:** Is protobuf schema-aware fuzzing in Wire v1, and how are descriptors obtained
   (user-supplied proto files vs server reflection)? How should schema-less mutation handle
   unknown fields/groups/Any while avoiding false positives from legitimate unknown-field
   preservation ([protobuf encoding](https://protobuf.dev/programming-guides/encoding/))?
10. **Transport boundary:** HTTP/3 tests require QUIC/TLS state and h3spec already tests
    transport-level errors ([h3spec](https://github.com/kazu-yamamoto/h3spec)); does Wire own QUIC
    framing/transport state or only HTTP/3 frames above an injected transport harness? Similarly
    for TLS-terminating proxies in HTTP/1.1/2 differential tests.
11. **WebSocket over HTTP/2 (RFC 8441):** How does Wire represent extended CONNECT/WebSocket
    frame multiplexing and test cross-implementation differences, given that Autobahn targets
    RFC 6455 framing over a classic HTTP/1.1 upgrade ([RFC 8441](https://www.rfc-editor.org/rfc/rfc8441.html))?
12. **Exploitability vs discrepancy triage:** What heuristics can Wire use to rank differentials
    (e.g. exploitability verification like T-Reqs Stage 3 layering, response-body control, or
    cache/desync gadgets) without embedding target-specific gadget assumptions that go stale?
    ([T-Reqs paper](http://seclab.nu/static/publications/ccs2021treqs.pdf),
    [HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler)).
