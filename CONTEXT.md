# Bee

Bee runs coding-agent sessions whose tools receive capability-scoped access to a host. The same session model supports headless sandbox testing and an interactive REPL.

## Language

**User configuration**:
Protected, operator-owned configuration at `~/.config/bee/config.toml` on Linux and macOS (honouring `XDG_CONFIG_HOME`) and `%APPDATA%\bee\config.toml` on Windows (see ADR-0003) that defines trusted defaults and the maximum authority available to Bee sessions. Project content and agents cannot weaken or widen its authority.
_Avoid_: Global config, personal config

**Project configuration**:
Repository-local configuration at `.bee/config.toml` that describes project defaults and may request authority within the user configuration. It is treated as untrusted input when the repository is untrusted.
_Avoid_: Repo config, workspace config

**Effective configuration**:
The validated, complete result of resolving explicit operator intent, user configuration, and project configuration. Individual configuration files are optional, but Bee fails before execution when the available sources are incomplete; the result never grants authority beyond the user configuration.
_Avoid_: Merged config, resolved config

**Native tool**:
A security-analysis tool whose engine is a maintained Rust crate compiled into Bee, run as a scope-joined `bee <name>-worker` child — structural search, repository history, severity scoring. The rule is which side of the buy/build line the *value* sits on: when the value is the engine, Bee links the crate.
_Avoid_: Built-in tool, internal scanner

**External scanner**:
A third-party analysis binary whose value is its curated **rule corpus** rather than its engine, run only under an inode-pinned `exec.allow` grant with argv Bee constructs from typed inputs. Bee never reimplements a corpus and never hands the model a command line. One scan may be several children — a version pin verified before use, then the analysis itself — but every one of them is a child, because asking a binary what it is, running it, and reading what it wrote are all things the harness does from outside the scope if it does them itself.
_Avoid_: Plugin, integration, shell-out

**Finding ledger**:
The project's durable, append-only record of security findings at `.bee/findings/ledger.jsonl`, folded into a derived `view.json`. Re-runs merge into it; a human verdict recorded in it outranks every later automated rediscovery.
_Avoid_: Findings database, results file, report

**Finding**:
One reviewable observation about the code, identified by its path, issue class, and normalised title — deliberately **not** its line number, so code movement alone never mints a duplicate. Each occurrence is a *sighting*.
_Avoid_: Issue, alert, hit

**Verdict**:
A person's adjudication of a finding — confirmed, false positive, fixed, duplicate, deferred — recorded only through `bee findings adjudicate`. It is never writable by an agent: a verdict is worth something precisely because a human formed it.
_Avoid_: Status, triage state, disposition

**Target scope**:
The hosts a session may test, declared in `[policy.http]` as `targets` (testable) and `egress` (reachable as tunnels only, never testable), with `inspect` naming the hosts whose TLS is decrypted. It is policy data, attenuated like the rest of a policy, and widened only by an operator's consent within the ceiling.
_Avoid_: Allowlist, target list, in-scope list

**Exchange**:
One recorded HTTP request and its response (or its refusal), with the call that caused it, stored in `.bee/http/` and named by an id like `E1a2b3c4-42`. Tools return exchange ids and bounded slices, never whole bodies.
_Avoid_: Request log entry, flow, history item

**Lead**:
A passive observation over recorded traffic — a reflected parameter, a weak session cookie — offered for the model to check. Never a finding until the model confirms it and records one citing exchanges; its summary is bee's own words, never the target's.
_Avoid_: Finding, alert, issue

**Proxy scope**:
The kernel scope the interception proxy runs in, separate from the tool scope: it may reach only the resolved target and egress addresses, write nothing, and read a reduced filesystem. Tool children reach only the proxy.
_Avoid_: Proxy sandbox, sidecar container

**Interceptor**:
The session's HTTP(S) interception proxy as a whole — the confined `bee proxy-worker` and the harness side that drives it and owns the exchange store.
_Avoid_: MITM, Burp, proxy server

**Wire**:
Comb below HTTP: the I/O-free `comb-wire` codec that dissects frames into a field tree addressed by path and builds them back, including with computed fields pinned to wrong values; the confined `bee wire-worker` that sends and captures raw frames; and the `net_*` tools over both (ADR 0005).
_Avoid_: Packet fuzzer, scapy, raw socket tool

**Wire scope**:
The kernel scope `bee wire-worker` runs in. It is joined to the session's lab network namespace, so the only interfaces it can see are lab interfaces, and it is the only scope allowed raw and packet sockets. Its limits come from `[policy.wire]`, which is distinct from `[policy.network]`, the IP egress allowlist.
_Avoid_: Net scope, raw scope

**Lab**:
The disposable targets Wire may send to: netns targets and QEMU VMs behind veth and tap interfaces, inside an unprivileged user + network namespace that is never bridged or routed to the host. Each comes from a named lab profile the policy lists; the model cannot define one. Only QEMU labs are kernel oracles — a netns lab shares the host kernel.
_Avoid_: Testbed, sandbox network, target network

**Case**:
Wire's unit of replayable work: seed frames, the field-path operations applied to them with each one's reason and parent, the fixup policy, guest actions, and the resulting frame sequence and timing. A Case by itself reproduces its frames byte-for-byte.
_Avoid_: Test case, payload, packet, input

**Case outcome**:
What one Case did to its lab target — `ok`, `anomalous_response`, `degraded`, `warn`, `crash` or `hang` — with its evidence. Decided by bee's crash detector, never by a person and never by the model.
_Avoid_: Verdict (that is a person's adjudication of a finding), result, status

**Crash report**:
A kernel or target crash that reproduced reliably in a QEMU lab, deduplicated by signature and minimized to the smallest Case that still triggers it. It is evidence, not a finding, until the model records a finding that cites it.
_Avoid_: Finding, bug, crash (alone)

**Operator**:
The one seam where autonomous and interactive Bee differ: it decides consent requests and receives session output. The **Interactive** operator asks a person through the TUI (`bee repl`); the **Autonomous** operator never waits for one, granting within the ceiling and refusing beyond it, and records every decision.
_Avoid_: Mode, frontend, approver

**Session builder**:
The one library module that turns a session specification and an Operator into a running session — policy, grants, sandbox, Interceptor, tool surface, escalation, system prompt — for every entry point. A combination it cannot provide is refused before any scope exists, never silently dropped.
_Avoid_: Session setup, bootstrap, factory

**Tool surface**:
The tools the model can call in a session right now, each constructed with its session dependencies (Interceptor, finding ledger, scanner grants). Derivable from one place; a tool granted mid-session is indistinguishable from one present from the start.
_Avoid_: Tool list, registry contents

**Call lifecycle**:
Everything that happens to one tool call, from the model's request to its recorded outcome: opening the call, running the tool, collecting its audit, escalating and retrying at most once, closing the call. Owned by one module that every loop — and codemode — runs calls through.
_Avoid_: Tool execution, call wrapper

**Context budget**:
The most a session may send the model in one request: the model's context window less room for its reply. Bee estimates each request's size before sending it and never sends one it measures as over budget; a run that cannot be brought within it ends as context exhausted.
_Avoid_: Context limit, token limit, max context

**Preamble**:
The start of the model's conversation that compaction never touches: the system prompt and the first message (the task, or the REPL's first user message).
_Avoid_: Prompt, header

**Recent window**:
The newest turns of the conversation, kept verbatim: at least the last two turns, and as many more as fit in a share of the context budget.
_Avoid_: Tail, short-term memory

**Middle region**:
The turns between the preamble and the recent window — the only part of the conversation compaction edits.
_Avoid_: History, old context

**Elision**:
Replacing a bulky tool result in the middle region with a one-line stub that keeps what the call was, how it ended, its size and what was denied. The first, cheapest step of compaction.
_Avoid_: Truncation, pruning

**Summarization**:
Folding the oldest turns of the middle region into one running summary written by the model, kept right after the preamble and framed as untrusted data, because it is the model's rewrite of tool output. If the summary call fails, those turns are removed instead and a marker says so.
_Avoid_: Memory, recap

**Compaction**:
Keeping a long session's conversation within its context budget by elision, then summarization. It edits only what the model is sent; the session record keeps every turn in full. Off unless `[context] compaction = true`.
_Avoid_: Context management, garbage collection

**Streak**:
A run of identical tool calls — the same tool with structurally equal arguments, one after another. A long streak earns the model a reminder; a long streak of failing calls ends the run, or the REPL exchange.
_Avoid_: Loop, repetition

**Finish tool**:
How an autonomous run ends: the model calls `finish` with an outcome (completed, blocked, abandoned) and a summary. Offered to headless standard-mode runs only; without it, prose ends such a run only after one reminder, as "ended without finish".
_Avoid_: Done tool, stop tool, submit

**Supervisor**:
The one owner of a session's enforcement engine and kernel audit ring. Every kernel scope the session uses — its tool scope, the proxy scope, a concurrent batch's episodes, its subagents — is created, reloaded, drained and torn down through it; scopes are flat cgroups whose parent relation lives only in the supervisor.
_Avoid_: Engine manager, scope manager

**Agent definition**:
An operator-authored `SKILL.md` with `kind: agent`: a name, the description the model chooses by, the tools the subagent gets, its turn limit, and the capabilities it asks for. It is a request: the subagent receives the delegating session's active policy narrowed by it, and an agent asking for more is refused.
_Avoid_: Agent config, subagent type

**Subagent**:
An agent run by a session through the `task` tool, in its own kernel scope, under a policy proven to be a subset of the session's. It sees only its instructions and the task it was given, draws from the session's shared turn budget, and returns a bounded report; its whole record is kept under the delegating call.
_Avoid_: Child agent, worker, sub-session

**Delegation**:
One `task` call and everything it caused: the derivation, the subagent's scope, its run, its teardown and its report — or a refusal naming why none of that happened. A delegation with no kernel scope behind it says so.
_Avoid_: Spawn, handoff
