# Bee orchestration

See the [upgrade and recovery runbook](../../docs/orchestrator-operations.md) for a hands-on restore drill.

The Rust engine receives an event, selects subscriptions and returns one effect at a time.
A workflow can ask the host to evaluate PsychoScript, call a tool, or resume a suspended
script with a result. Only the host has tools, credentials and a sandbox.

## Try it

From the repository root, run the [inbox example](examples/inbox.rs).

```sh
cargo run --locked -p bee-orchestrator --features sqlite --example inbox
```

A `human::message` event starts [summary.ts](examples/summary.ts). The script suspends for
a word count, receives the result and returns the original message id and four words.
The example uses a trusted bundled script and a local function. Use the
[Bee runtime](../../src/orchestration/runtime.rs) for operator scripts. It sends each
evaluation to the disposable PsychoScript worker and checks tool calls through the
host registry, sandbox and hooks.

## Application programs

A trusted TOML file declares one or more `[[on]]` subscriptions. Bee compiles all
scripts before admitting events. Names must be unique. Choose a private state
directory per program and keep it outside tool write grants. The journal pins
each parsed definition by version. An omitted version means version 1.

### Deploy a new version

Put `version = 2` above the first TOML table and run dispatch against the
same state directory. With no input flags, dispatch installs the version and
drains ready work. An existing version is immutable. To revert, publish the
previous code under a higher number. The journal keeps prior definitions
and rejects older writers. Existing single-program journals upgrade to version 1
on first writable open. Stop older binaries before opening the upgraded journal.

New events select the latest routes. Pending runs keep their original code,
including removed routes, signals, timers, retry deadlines and unresolved claims.
Keep their tools available until they finish. Duplicate deliveries still identify
the original runs. The CLI checks both sets of tools before installing the update.

For durable sessions, set an explicit version on the first submission to opt in.
All clients must use the current program. Sessions originally created without a
version retain their original compatibility fingerprint. Synchronous controllers
stay pinned and trigger wake programs do not participate in observer upgrades.

### Migrate a parked workflow

The [first review program](examples/review-v1.toml) supplies a non-null JSON
`checkpoint` to `wait_for_event`. The [second](examples/review-v2.toml) declares
`version = 2` and `migrate_from = 1`. The same mechanism works with `sleep_until`.
Use this only when the replacement script handles `inputs.migration` before
issuing effects. The script starts at its entry point with the original envelope,
the previous version in `from`, the checkpoint in `state`, and the signal or
timer response in `result`. It must skip actions already taken. Treat checkpoint
values as untrusted data. An old VM snapshot is never loaded into new source.

```sh
state=$(mktemp -d)
examples=crates/orchestrator/examples
bee workflow dispatch "$examples/review-v1.toml" --state-dir "$state" --host --push inbox <<'JSON'
{"id":"a","topic":"requested","payload":{"item":"release"}}
JSON
bee workflow dispatch "$examples/review-v2.toml" --state-dir "$state" --host
bee workflow timeline "$state/.events/journal.sqlite3" 1
bee workflow dispatch "$examples/review-v2.toml" --state-dir "$state" --host --push inbox <<'JSON'
{"id":"b","topic":"approved","payload":{"call_id":"a","ok":true}}
JSON
```

Only the current version can be the migration source. A fresh installation
can start directly at the new version. Migration applies to changed root
scripts parked with explicit state. Each affected subscription must keep
the same name, filters, tools, children, limits and recovery policy. One
incompatible transfer aborts the whole deployment. Unchanged scripts,
unmarked waits, nested calls, parallel groups, retry backoff, compensation
and already scheduled migrations stay pinned. Replay verifies the migration
receipt. The timeline shows `version` for revisions after 1 and
`migrating_from` until the run wakes. Deployment does not upgrade the VM.

### External delivery

The [external program](examples/external.toml) waits for an approval and processes
a poll page. Each one-shot dispatch exits after driving ready runs. These examples use
host mode without granting any tools.

```sh
state=$(mktemp -d)
program=crates/orchestrator/examples/external.toml
bee workflow dispatch "$program" --state-dir "$state" --host --push inbox <<'JSON'
{"id":"a","topic":"received","payload":{}}
JSON
bee workflow dispatch "$program" --state-dir "$state" --host --push inbox <<'JSON'
{"id":"b","topic":"approved","payload":{"call_id":"a","approved":true}}
JSON
bee workflow dispatch "$program" --state-dir "$state" --host --poll tickets <<'JSON'
{"expected":null,"next":"1","events":[{"id":"t","topic":"new","payload":{"id":42}}]}
JSON
bee workflow timeline "$state/.events/journal.sqlite3" 1
bee workflow result "$state/.events/journal.sqlite3" 1
```

Authenticate events before piping them to Bee. The operator selects the source
and transport. Reuse stable event IDs on retry. Poll pages commit the cursor and
events together. Send the previous cursor as `expected` on the next page.
Omit both input flags to drain pending work and due timers. Use the persistent service
for automatic timer wakeups. Choose either `--policy FILE` or explicit
unconfined `--host` execution. A tool must be listed in both
`--tools` and the subscription. Treat all payloads as untrusted data.

### Enforced external workflows

Build Bee with `enforce` on Linux with BPF LSM and cgroup v2. Create an
output directory named `out` next to the private state directory. Save this
policy as `limits.toml` in the working directory.

```toml
[policy]
name = "workflow-limits"

[policy.filesystem]
":project_root/out" = "write"

[policy.limits]
cpu_max = "50%"
memory_max = "256MiB"
pids_max = 32
```

```sh
bee workflow serve "$program" --state-dir ./state --policy limits.toml --activation-timeout-secs 60
```

Both `serve` and `dispatch` check the kernel and all three limits before
installing a program. Grant tools explicitly with `--tools`. Deny unmatched
writes and use explicit paths for writes outside state and the cgroup tree.
HTTP, SIEM, Wire and honeytoken configuration is unsupported here. Keep the
same policy, working directory, state location and timeout across restarts
and program upgrades. Changing execution mode requires a separate journal.

Each activation gets a cgroup for its tools and their descendants. Nested
calls, retries and compensation use the same operator limits. CPU is a rate
limit. The wall clock defaults to 300 seconds per activation with a separate
30-second tool timeout. Parking releases the scope. Resuming starts a fresh
budget. Use the recovery deadline to bound the whole run across waits.
When the activation expires, Bee kills remaining processes. An outstanding
tool claim stays uncertain until reconciled.

Bee commits `usage` before removing the cgroup. Times and event counts
accumulate across activations. Memory and process peaks retain the maximum.
Kernels without `pids.peak` report zero for that field. An activation awaiting
its receipt shows `usage_pending`. Restart with the same cgroup parent. Bee
checks the boot ID, owner and cgroup ID before terminating orphaned processes
and collecting the counters once. Recovered elapsed time includes downtime.
If a reboot or external cleanup erased the counters, `unmeasured_activations`
reports the loss. Kernel enforcement depends on the supervising process staying
alive. Restart it promptly after a crash.

### Persistent service

Start one foreground worker per private external state directory. The worker
installs the program, acquires exclusive execution ownership and prints a JSON
line with `status` set to `ready` and its PID. Wait for that line before the
first submission. For example, run this in one terminal and share the printed
directory path with the producer.

```sh
state=$(mktemp -d)
echo "$state"
bee workflow serve crates/orchestrator/examples/external.toml --state-dir "$state" --host
```

In another terminal, set `state` to that path. Trusted local producers can
submit authenticated pushes and poll pages using the dispatch input formats.

```sh
bee workflow submit --state-dir "$state" --push inbox <<'JSON'
{"id":"a","topic":"received","payload":{}}
JSON
bee workflow submit --state-dir "$state" --push inbox <<'JSON'
{"id":"b","topic":"approved","payload":{"call_id":"a","approved":true}}
JSON
bee workflow events "$state/.events/journal.sqlite3" --follow
```

The `admitted` response confirms journal admission. Execution may still be
pending. Producers can queue work while the worker is offline after the first
installation. They cannot change the program or its tool grants. Keep the
directory private and trust the program and producers. The worker uses the same
execution options and `--tools` ceiling as dispatch.

The worker scans on startup, commits from other processes, and timer or retry
deadlines. SIGINT and SIGTERM stop new starts and let all active calls settle.
Queued runs remain in SQLite. Use a process supervisor for automatic restart. Restart
with a higher program version to deploy changes. After a crash, unresolved
tool claims stay fenced while unrelated runs proceed. Stop the worker and
verify the external outcome before using `reconcile`.

#### Concurrency and backpressure

By default, `serve` runs up to four activations at once, with one per
subscription name across all deployed versions. Both limits accept 1 through
16. For example, this worker can run eight activations, including up to two
of any one subscription.

```sh
bee workflow serve crates/orchestrator/examples/external.toml --state-dir "$state" --host \
  --jobs 8 --per-workflow 2
```

The scheduler rotates through eligible names in lexical order, choosing the
lowest ready run ID within each name. The rotation starts over on restart.
Sleeping, paused, claimed and signal-waiting runs do not occupy new slots.
An executing tool keeps its slot until the activation settles. When all slots
are busy, submissions continue to commit to disk. Monitor available disk
space and throttle producers if the backlog grows.

Each activation gets its own registry and sandbox state. Workflow Bash calls
must run in the foreground. Bee rejects `background: true` and `grace_secs`
before spawning a process. A parked run cannot own a live job.

On resume, Bee restores observed file revisions from committed workflow tool
results or the durable session snapshot. A stale `edit_file` or `edit_batch`
fails until the file is read again. Pass an explicit `expected_sha256` when
the guard must apply across different paths or runs.
The activation retains the program's call and evaluation budgets and a 30-second timeout
per tool. These limits count activations, not child processes or CPU usage.
Host mode shares the filesystem and working directory. Use `--jobs 1` when
different subscriptions mutate the same files without coordination. Higher
per-workflow limits permit out-of-order completion within a subscription.

### Durable session delivery

Build with `durable-sessions`. Pass the same `--workflows`, `--session-dir`
and `--session-id` to each client from the first submission onward. Bee never
auto-loads programs from a project. Each internal source must equal the session ID.
The [session example](examples/session.toml) uses session ID `fixture` and requires
`bash`. It follows the first tool call in an assistant message and appends
`observer` to a local file named `count` after a successful response.

Subscriptions receive `human::message`, `assistant::message` and `tool::response`
through `inputs.envelope`. After a successful submission releases temporary grants,
Bee admits the committed messages in order and drains ready runs with the session
sandbox and hooks. Cancelled and failed submissions advance the cursor without
firing subscriptions. History load alone does no work. A resume can finish an
interrupted handoff. Already claimed tools with unknown outcomes require reconciliation.
Use `bee workflow result SESSION_DIR/.session-events/journal.sqlite3 RUN` to
read a completed value. It can contain private data. Use `timeline` for metadata.

Programs and JSON inputs are limited to 1 MiB each. Each program supports up to
128 subscriptions and controllers combined, with up to 1,024 calls and 1,024 evaluations per run. Waiting
requires a declared signal. List `sleep_until` in workflow tools for durable timers.
Workflow budgets are separate from the model submission budget.

### Directing a durable turn

Use [control.toml](examples/control.toml) with the same durable session flags as
above. A program can contain both `[[before]]` controllers and `[[on]]` observers.
Controllers run synchronously at a fresh effect, including on the first turn.
Observers run after a successful submission. For example, this controller answers
a status request locally without spending a provider attempt.

```toml
[[before]]
name = "local-status"
effect = "model"
script = '''
const message = inputs.envelope.payload.message;
if (message.topic === "human::message" && message.payload.text === "/status") {
    return {action: "reply", text: "Workflow ready"};
}
return {action: "continue"};
'''
```

Each effect accepts one controller. All accept `{action: "continue"}` and
`{action: "stop", reason: "..."}`. A stop terminates the submission and records
outstanding proposed calls as skipped.

| Effect | When it runs | Additional decision |
| --- | --- | --- |
| `model` | Before a new provider operation | `{action: "reply", text: "..."}` completes locally when the finish tool is absent |
| `tool` | Before top-level and nested tool admission | None |
| `reply` | After model prose has streamed, before closing the turn | `{action: "steer", text: "..."}` asks for another turn within the current budget |

The envelope payload contains the request ID and latest committed message.
For a tool, `payload.call` contains its index, ID, name and arguments. The
`workflow::note` topic identifies generated steering and finish reminders in
the program. Queued human steering takes priority over generated follow-ups.
A draft may already be visible when the reply controller runs.

Controllers get one worker evaluation, no tools and no waits. Text and reasons
must be nonblank and at most 16 KiB. Unknown actions, unexpected fields and
disallowed decisions stop execution. Existing sandbox rules, hooks and budgets
still apply.

Bee pins each decision to the request, committed message position and effect.
An interrupted journal write leaves the submission resumable. A committed
decision is reused on recovery. Ordinary observer drains leave pending decisions
for the owning turn. The workflow journal retains controller inputs and results
even when a controller stops the submission.

### Nested calls and delegated agents

The `tool` controller sees top-level proposals, codemode calls and script plugin
children. For a nested proposal, `payload.call.parent_id` identifies the enclosing
call and `depth` starts at one. Bee checks the whole proposed batch in order
before admitting any child. Stopping the second proposal also prevents the
first from running. Earlier completed batches keep their receipts and charges.

A durable `task` child inherits the parent's controllers. Each child binds them
to its own session ID and journals its decisions independently. Post-commit
observers stay with their originating session. A child stop ends that child's
submission. The parent receives the task result and continues under its own
budget. Controllers only narrow what the sandbox and tool registry already allow.

### Controlling standalone trigger wakes

This [probe](examples/poll.toml) requests a wake during maintenance. The
[wake controller](examples/wake.toml) stops it. This host-mode example uses
no tools and needs no provider credentials.

```sh
state=$(mktemp -d)
examples=crates/orchestrator/examples
bee trigger tick "$examples/poll.toml" --host --state-dir "$state/guarded" --workflows "$examples/wake.toml" --dry-run
bee trigger watch "$examples/poll.toml" --host --state-dir "$state" --workflows "$examples/wake.toml" --once
```

The program must contain exactly one `[[before]]` with `effect = "wake"`.
After the probe requests a wake and the existing admission checks pass, the
controller receives `inputs.envelope.payload` with `event`, `event_name`,
`scheduled_for` and `verdict`. Treat event and probe data as untrusted.
A controller can return `{action: "continue"}` or `{action: "stop", reason: "..."}`.
A stop records suppression by `workflow` before the agent or stage workflow
starts. It consumes no wake slot. Suppressed pushed events follow the existing
dead-letter rules. A controller cannot force an idle or rate-limited probe to wake.

Each trigger has one private journal at `.events/journal.sqlite3` under its
state directory. Keep this directory outside tool write grants. The journal
stores the cursor, last scheduled minute, wake claims, history, dead letters,
controller decisions and workflow stage receipts. Identical decision inputs
reuse their recorded result. Use the same controller on subsequent ticks.
A dry run evaluates it in memory without pinning it.

A wake claim commits its rate charge and pending event together. After an
interruption the next eligible tick checks the workflow handoff before
recording a failure or advancing the cursor.
External effects can still finish before their receipt commits. Watch coalesces
missed cron fires since the saved minute into the latest eligible occurrence.
A new trigger starts at the current minute.

Stop older writers before upgrading. First open imports the old state, lock
metadata, history, rotated dead letters and per-run stage receipts in one
transaction. The original files remain as backups. Bee ignores them after
migration. Keep the `.trigger-journal` marker with the database when restoring.
The lock file only provides mutual exclusion. Dead letters retain the newest
32 MiB of serialized entries, always keeping the most recent entry. Tick history
retains the latest 4,096 entries per trigger.

### Durable webhook delivery

`bee trigger watch` leases one [delivery journal](src/journal/deliveries.rs)
at `.trigger-inbox/journal.sqlite3` in the watch state directory. All watched
trigger directories share that parent. Keep the inbox, its sibling
`.trigger-inbox-version` marker and the per-trigger journals together when
moving or restoring state. The inbox contains event payloads and must stay
outside tool write grants.

HTTP 202 means Bee has committed the event, ordered list of matching triggers,
configured replay keys and source rate charge. The response includes a local
`delivery` number and `matched_triggers`. Zero matches means no trigger will
run. A later configuration change cannot add a subscriber to that event.
The listener continues to authenticate and validate requests before delivery.

| Response | Sender action |
|---|---|
| 409 | The signed message or sender ID was already seen within the configured replay window. |
| 429 | Retry after the source rate window allows another request. |
| 503 | Retry after storage recovers or capacity becomes available. Watch admits up to 256 outstanding events by default. |

Replay windows and source rate limits survive restarts. Plain bearer sources
without a delivery ID default to replay protection off. Configure
`delivery_id_header` and send a stable identifier for retries. No retryable
refusal consumes a replay key or a rate slot.

The dispatcher claims one target at a time per delivery. A normal shutdown leaves unstarted
targets pending. Restart with the same state directory and trigger definitions,
or run `bee trigger watch --once` to process the backlog. A missing or changed
trigger definition stops dispatch with the original delivery intact. Restore
that definition to continue. Completed targets are skipped even when the process
exited before advancing the shared inbox.

A workflow wake stores its run ID, trigger context and proposed success cursor
in the same transaction as the wake claim. The next tick can acknowledge a
completed or blocked workflow after the original process exits. A running
workflow holds that cursor until the operator recovers the same run. Use the
trigger state directory for `--checkpoint-dir` and its `.events/journal.sqlite3`
for inspection. Other unfinished wakes are reported as interrupted.
A claim without any trigger receipt goes to the trigger's dead-letter queue
as `delivery_uncertain`. Inspect it with
`bee trigger dlq <trigger.toml> --state-dir <watch-root>/<trigger-name>`.
Check external effects before resubmitting. An external service can complete
an operation before Bee records the result.

### Trigger execution limits

The [execution scheduler](src/schedule/execution.rs) shares worker slots between
cron ticks and incoming events within one watcher. Independent triggers can
run concurrently. Each trigger runs one tick at a time. For example, to allow
two simultaneous ticks and at most 64 outstanding deliveries, run

```sh
bee trigger watch triggers/ --concurrency 2 --inbox-capacity 64
```

`--concurrency` defaults to 4 and accepts 1 through 256. Use 1 for serial
execution. `--inbox-capacity` defaults to 256 and accepts 1 through 4096.
Active deliveries count toward that limit. Lowering the limit preserves the
backlog and pauses new admissions until space opens.

Set `priority` in a trigger's `[trigger]` table to an integer from 0 through
255. The default is 0. Higher values win available slots. A waiting job gains
one priority point per intervening start, with ties going to the earlier
request. Running ticks keep their slots until they finish or are cancelled.
A delivery follows its saved subscriber order. A later delivery cannot
overtake it on a shared subscriber. Waiting jobs leave payloads in SQLite.
Graceful shutdown stops admission to workers and lets running ticks finish.
A second signal aborts active ticks. Unstarted deliveries remain recoverable.

## Commands, effects and receipts

[Submission](src/execution.rs) establishes an execution scope for a human request,
a resumed session, a control input, a workflow run or an incoming delivery. The
[shared pump](src/engine.rs) interprets one turn effect at a time. Each model
attempt and registry dispatch records its parent operation. The host calls
`execution::inherit` when spawning work that belongs to the current scope.

An embedding can bind an `Ingress` to a future and subscribe before polling it.
Each receipt contains a run ID, an operation ID, a per-run sequence, the parent
operation, the source and any known workspace and request ID. The bounded channel
reports lag. It carries execution metadata and usage, excluding prompts, arguments,
tool output and credentials. A completed turn handler has returned a control event.
Check the enclosing submission for the overall outcome. Suspensions, refusals,
interruptions and uncertain outcomes have distinct statuses.

Run and operation IDs are local to the process. Durable recovery uses the session
and request IDs, the committed operation and attempt, or the workflow run and
effect sequence. A live receipt cannot authorize a retry. The SQLite
[delivery API](src/journal.rs) keeps event deduplication, committed conversation
positions and poll cursor updates inside the corresponding admission transaction.

[Model dispatch](src/execution.rs) checks inherited spend caps before each attempt.
A completed response charges each reachable account once, even when a child and
its parent share several caps. A stream settles on its final response. Dropping it
earlier records an interruption with unknown usage. Transcript totals and spend
have different lifetimes. A background summary charges on completion even if its
result is discarded. Adopting that summary adds it to the transcript without
charging it again. Concurrent requests already in flight can exceed a cap.

[Conversation policy](src/conversation/policy.rs) owns reply gates, overflow retry
and usage totals. The orchestrator also owns context sizing and elision, discipline
rules, repeated-call detection and progress checks. The [live tool adapter](../../src/orchestration/tools.rs)
applies the selected segment under the current grants, handles consent and streams
output. Durable tools retain their commit and evidence barriers.

## Child execution

[Child groups](src/children.rs) keep work inside the parent execution. Borrowed
children share its lifetime. Spawned children inherit its request, receipt stream,
deadline and spend accounts. Child receipts identify the parent operation and the
agent call, stage item, episode or inference slot. Dropping a race interrupts its
remaining futures. Dropping a task group aborts its workers. Explicit cancellation
also waits for them to exit.

Bounded joins free a slot on completion and return results in proposal order.
Durable batches expose only an ordered prefix to the journal. A workflow `foreach`
saves each observed completion before admitting a replacement. A failed save
cancels and drains the group. Resume skips saved items. In-flight futures live
only in memory. The stage journal records committed results for recovery.

The host validates grants and prepares isolated scopes. A single `task` and a
group of sibling calls follow the same path. The parent releases the policy lock
during execution and runs result hooks on final reports in proposal order.

Durable native tasks run sequentially. Each admitted attempt binds a private
child session before dispatch. A resumed parent reopens that child with the same
request ID and verifies the saved tool surface and policy. The child spends the
remaining parent turns, tool calls and deadline. Milestone bonuses stay with the
root. A completed worker receipt carries the child summary and cumulative charges
into the same parent commit. Child journals and evidence stay on disk alongside
the parent. A missing bound child or an uncertain external effect stops recovery.

Durable tasks support native agents on the parent model. Worktree isolation,
external ACP harness agents, alternate models and volatile spend or test caps
are refused. ACP clients can still resume native tasks. A parent cancelled while
a nested delegation is unresolved can require operator reconciliation.

## Conversation execution

The [engine](src/engine.rs) drives [headless episodes](../../src/episode.rs),
[interactive exchanges](../../src/repl.rs) and [durable recovery](../../src/session/driver/execution.rs).
Its inputs are control events distinct
from the public message feed. An exchange runs even when no workflow is subscribed.

| Event | Engine decision |
| --- | --- |
| `Start` or `Resume` | Check the turn limit and deadline, reserve a shared turn and request a model response. |
| `Assistant` | Deliver a text reply or start tool execution at the first proposed call. |
| `Settled` | Check new receipt IDs in order. Request the next segment or finalize the completed tool turn once. |
| `Committed` | Restore the model attempt or validate the assistant receipt prefix and select the next effect. |
| `Stop` | Close the run with the adapter's outcome. Further events are rejected. |

The host rechecks tools after each segment. A barrier can change grants or available
tools. The next segment uses the updated registry. Steering, finish reminders and exit
gates can request another live turn through `Resume`.

Durable sessions use `Engine::journaled()`. The host sends a committed checkpoint at
open and after each persisted step. A completed model response can still be consumed
at the attempt limit. A new request requires an available reservation. Only top-level
receipts advance the assistant turn. A nested PsychoScript call can commit while its
parent remains pending. The saved cursor must match the ordered receipts or recovery
stops before another tool runs. The session store still gates external effects on a
successful commit and requires reconciliation for unknown outcomes.

## Where this runs

- The [session reducer](src/session/mod.rs) decides when a durable operation can run,
  retry, recover or stop. A matching commit acknowledgement releases effects. The
  [driver](../../src/session/driver/) owns the store, credentials, policy checks and I/O.
- [Conversation types](src/conversation/mod.rs), provider retries and stream processing
  are shared by headless and interactive hosts. A tool-call preview only signals
  progress. Only a final response supplies calls to [dispatch](src/dispatch.rs).
  The host rechecks the registry and policy between ordered groups.
- [Trigger routing](src/trigger/routes.rs) selects named listeners in declaration
  order and coalesces missed cron ticks. The [trigger reducer](src/trigger/mod.rs)
  checks backoff, cooldown and wake limits. The host saves the claim before waking
  an agent and advances the cursor after success.
- The [stage engine](src/workflow/execution.rs) compiles TOML dependencies and
  concurrency limits, dispatches child operations and validates their results.
  The [reducer](src/workflow.rs) selects transitions and folds ordered results.
  Bee supplies a [host adapter](../../src/workflow/host.rs) for policy, sandbox
  and model execution and holds an exclusive writer lease for the run.
- [Trigger probes](../../src/trigger/probe.rs) and [deterministic workflow stages](../../src/workflow/deterministic.rs)
  share the [effect loop](src/effects.rs) with SQLite subscriptions. A driver
  accepts the previous reply before it can issue another action. Every sandboxed
  PsychoScript evaluation emits a start or resume receipt, including evaluations
  from codemode and render tools. A suspended evaluation reports `Waiting`.
  Existing script bindings remain available. The current event
  is in `inputs.envelope`. A scheduled probe receives `trigger::poll`, a named push
  receives its trigger topic, and a stage receives `stage::start`. These local runs
  scope their ids to an invocation. Triggered workflows record completed items and
  stages in their trigger journal.
- Rust embeddings enable the SQLite journal with the `sqlite` feature. Bee builds
  include it by default. The `durable-sessions` feature adds the session adapter
  for the [committed feed](src/subscriptions/inbox.rs).

## Enforcement and observation

The [hook dispatcher](src/hooks.rs) awaits trusted enforcement hooks in registration
order. A denial suppresses every proposed grant. A timeout terminates the operation.
The execution stream reports the hook kind and outcome without the hook payload.
Bee retains authority over policy, lease changes, subprocesses and sandbox access.

Observer workflows receive accepted messages through the
[subscription runtime](src/subscriptions.rs). They run with their own configured
tool allowlist, budget and host capabilities. They cannot return a hook decision
or change the operation they observed. Bind subscriptions explicitly per trust domain.

The [activity view](src/projection.rs) counts human messages, assistant messages,
tool responses, tool errors and reminders. Use `LiveFeed::activity()` or
`Session::activity().await` to watch it. The durable view rebuilds from committed
history on open. Watch receivers can skip intermediate counts. Copy the current
value before awaiting more work. Use an inbox when every message matters.
Model observers receive latency, usage and outcome labels. Bee applies local
pricing and writes the metrics log.

## Connect a source

Create a `Runtime` with a private journal and a list of `Subscription` values. Each
subscription matches an exact origin, source and topic. Give each matching route a
distinct name. Use a single database per trust domain. A subscription contains the
script, the tool allowlist, and limits for tool calls and worker evaluations. The
runtime checks the active deployment on each claim and dispatches the run’s pinned code.

| Input | Adapter | Delivery rule |
| --- | --- | --- |
| Polled external | `Runtime::cursor` then `Runtime::poll` | Fetch outside SQLite. Commit up to 256 events and the next opaque cursor together. Discard stale pages. |
| Pushed external | `Runtime::webhook` | Pass an authenticated webhook and the provider's stable delivery id. Acknowledge only after admission commits. |
| Pushed internal | `Session::bind_workflows` then `WorkflowInbox::admit_next` | Bind between submissions and consume concurrently with the session. Replay after the last admitted position on restart or receiver lag. |
| Other trusted producers | `Runtime::publish` | Construct the envelope in the adapter. Never deserialize a remote sender's choice of origin or source. |

For an ephemeral run, construct a `conversation::feed::LiveFeed` with a unique source,
set `LoopOptions::workflow_feed` or `ReplConfig::workflow_feed` and bind
`WorkflowInbox::bind(&feed, &runtime).await` before dispatch. Call
`admit_next()` to receive workflow IDs. A cancelled poll retains an in-flight
admission in the inbox. The live feed holds 256 events and reports a gap if it
cannot replay the missing entries. Interactive prompts remain pending until
the first accepted reply or the end of the exchange. A refusal that rolls back a
prompt drops its pending event. Use the durable session feed for replay after a gap.

Session topics include `human::message`, `assistant::message` and `tool::response`.
Use `payload.call_id` to relate a response to its assistant call. Reasoning blocks,
signatures, system prompts and attachment bytes stay out of the projection.
Message text, tool arguments and results can still contain secrets. Payloads remain
untrusted regardless of the origin. Keep databases inaccessible to tools and apply
the same attenuated policy on every activation.

The session and workflow databases commit separately. The session is the replay log.
The workflow cursor advances in the transaction that admits all matching runs.
A message with no subscribers or signal listeners advances only the cursor. A newly
registered route starts at the current cursor. Use a distinct session source id per
conversation.

## Scheduling and suspension

The [scheduler](src/schedule/mod.rs) rechecks committed state after every timer
or notification. The host supplies the wall-clock timer and the storage handle.
The scheduler coalesces missed cron ticks during a long handler. Session alarms
retain their time zone, next due time, condition state, backoff and confirmation
across restarts. A cancelled alarm ignores late checks. Local job completion uses
watch receivers scoped to the current session.

The [retry scheduler](src/schedule/retry.rs) checks the operation, activation,
reservation and wake generation before releasing a provider retry. Its absolute
deadlines are in milliseconds. Session and workflow alarms use Unix seconds.

For a journaled subscription, include `sleep_until` in the workflow's tool list
to enable a persistent timer. Await it alone, within the call and evaluation limits.

```ts
const alarm = await tools.sleep_until({ unix: inputs.envelope.payload.due });
return alarm.unix;
```

The journal saves the continuation and timer together. The runtime returns
`Progress::Sleeping` and releases the worker. At the deadline a claim advances
the continuation and removes the timer in one transaction. Cancellation removes
the timer too. The host can use `Runtime::wait_pending()` for the next page of
work. Notifications are local to that runtime. Independent processes must
rescan the journal when they acquire ownership.

## Wait for a later event

A subscription can listen for additional topics from its original source and origin.
For example, subscribe to `assistant::message`, set `signals` to `["tool::response"]`,
and give the script one call and two evaluations.

```ts
const call = inputs.envelope.payload.tool_calls[0];
if (!call) return { status: "no tools" };
const reply = await tools.wait_for_event({
  topic: "tool::response",
  call_id: call.id,
});
return { tool: call.name, failed: reply.payload.is_error };
```

Each wait consumes a call slot and must be awaited alone. Omit `call_id` to accept
the next event of that topic. The engine checks events committed since the run
started or last resumed, then parks the continuation if no event matches. Both
actions happen in one transaction. A parked run returns `Progress::Waiting`, releases
the worker and stays off the runnable list until delivery. The admission returning
its id makes it runnable again. A signal can wake multiple interested workflows.
Cancellation removes the wait. Signal topics are retained for early delivery, so
authorize only the topics a script needs.

## Compose PsychoScript workflows

Declare a child under `[on.workflow.children.review]` and call it by name.
The [release example](examples/composition.toml) waits for a correlated approval
in the child, then calls a grandchild to format the version.

```ts
const review = await tools.call_workflow({
  name: "review",
  payload: inputs.envelope.payload,
});
return { release: review };
```

Each caller can invoke only its direct children. The child receives the original
event identity with the supplied payload in `inputs.envelope`. It gets its own
declared tools and shares the subscription's signal topics and delivery cursor.
The host checks every descendant's tool requirements before execution. Treat
access to a child as a grant to invoke its behavior. Use fixed names when
processing untrusted payloads.

Await each child alone. A call consumes one call slot, one evaluation to enter
and one to return, plus the child's work. Descendant activity counts against
every ancestor's limits. The program allows eight levels of children and 128
definitions per subscription including the root.

The journal saves the caller's continuation and the next evaluation together.
All frames share one run ID, sequence and cancellation scope. Child failure
fails the run. Timers and signals can park it at any depth. Inspect
`child_path` on an active run's timeline to locate the current child. A tool
claim anywhere in the stack requires reconciliation if its result is lost.

## Join or race child workflows

Use one awaited call for a group. The [parallel review example](examples/parallel.toml)
runs two copies of a workflow with distinct signal filters.

```ts
const reviews = await tools.call_workflow({join: [
  {name: "review", payload: "left"},
  {name: "review", payload: "right"}
]});
```

A join returns an array in proposal order. Replace `join` with `race` to
return the first completed branch as `{index, value}` with a zero-based index.
An error in either mode fails the group. The journal records completion order
so replay observes the same winner. A crash before that commit can rerun pure
evaluations and choose a different winner.

A group accepts one to eight direct children without child definitions of
their own. A sequential child can start a group. Before any branch starts,
the caller must have one call per branch plus the sum of their declared
call budgets, and enough evaluations for all declared budgets and its own
return. Only actual usage counts after completion.

Bee runs pure evaluations concurrently in sandboxed workers. Each wave
commits together. Tool proposals run one at a time in branch order under
the run's normal claim fence. A winning branch discards pending work.
Cancellation or losing a race cannot undo an effect that already ran.
Reconcile an uncertain claim before cancelling or advancing the group.

All branches share one event cursor. A matching signal wakes every currently
parked branch with that filter. Use distinct correlation IDs for independent
votes. The earliest timer and all signal filters remain eligible while parked.
The timeline lists branch names and states in proposal order. The top-level
status shows the earliest timer when present, otherwise the first signal wait.

## Recover failed evaluations

Set an optional policy on a subscription. The [reservation example](examples/recovery.toml)
writes an entry and deliberately fails when the input requests rejection. Run it
only in a disposable directory with the Bash tool enabled. The example appends
to a file named `ledger`.

```toml
[on.recovery]
timeout_secs = 60
max_retries = 3
backoff_secs = 2
max_backoff_secs = 5
```

The timeout runs from journal admission, including time spent offline and
waiting for signals. The engine checks it at dispatch and settlement boundaries.
An executing host tool keeps its own timeout. An unresolved claim blocks even
overdue work until reconciliation. A deadline cannot undo an external effect.

The retry budget covers the entire run, including nested children. It defaults
to zero and accepts up to 16 retries. The example above waits at least 2, 4,
then 5 seconds, rounded up to the scheduler's next whole second and bounded by
the deadline. The engine retries the exact failed worker evaluation or parallel
wave. Earlier tool receipts stay committed. A script must explicitly raise an
error if a returned tool result should fail the workflow. Repeating that
evaluation still supplies the same saved result. Denied proposals, invalid
arguments and exhausted execution budgets fail closed without retry or cleanup.

An optional `[on.recovery.compensation]` workflow runs once after a worker
failure exhausts retries or the run times out. It receives `inputs.envelope`
and `inputs.failure` with `message` and `retries`. It has separate tool grants
and budgets and a fresh timeout of the same duration. Keep cleanup idempotent
and check whether anything needs undoing, since a run can expire before its
first tool. Cancellation skips cleanup. Compensation cannot start another
compensation, and the original run remains failed even after successful cleanup.

Inspect `recovery` on the timeline for the current deadline, retry count,
backoff and compensation state. The service wakes automatically for retries.
For one-shot dispatch, invoke it again when the retry is due.

## Replay and fault testing

Use `Journal::replay(id)` or `Subscriptions::replay(id).await` to reconstruct a
subscription run in a read transaction. The [replayer](src/journal/replay.rs)
starts from the original event and subscription. It consumes saved worker replies,
tool claims and receipts, timer readings, signals and cancellations through the
same reducer used for live work. It never runs a script or calls a tool. The result
contains the reconstructed state, transition count, outstanding claim and import flag.

The first operation on a recovered run checks its history against its saved state
and scheduling indexes. Writes by another connection invalidate the verification
cache. A mismatch stops recovery. A pending claim still needs reconciliation.
Use `claim_for(id, routes)` with the current subscriptions for every dispatch.

Opening a prior database migrates its tool receipts into the step log in a single
transaction. Imported runs start at their last saved continuation. The old format
did not retain earlier worker replies. Back up the database before upgrading and
avoid mixing old and new writers. Worker snapshots and results can contain sensitive
data and increase disk usage. Keep the database private.

For durable session tests, [Trace](src/session/replay.rs) compares proposed commits,
effects and refusals for one activation. Capture the initial snapshot and activation
ID, then record each input with its optional driver checkpoint and expected result.
Start a fresh trace from recovered storage after each simulated crash. This trace
stays in memory and may contain private inputs.

Run the [fault schedules](tests/durable_sessions.rs), [SQLite rollback tests](tests/replay.rs)
and [source checks](../../tests/core_deps_guard.rs) from the repository root.

```sh
cargo test --locked -p bee-orchestrator --features sqlite
cargo test --locked -p bee --test core core_deps_guard::
```

## Run and recover

Each admission returns the ids of new or resumed runs. Drive them with `Runtime::run` and a scoped registry,
sandbox, hooks and per-tool timeout. At startup also drain `Runtime::pending` in pages
of 256, starting after id zero. Use a bounded worker pool and a separate sandbox per
concurrent run. Each runtime admits 16 active runs by default. Set
`with_max_running` to match the sandbox pool. `Busy` means the same run is already
active in this runtime. `AtCapacity` leaves the run queued for a later drive.
Dropping a drive releases its slot. Journal claims still fence effects across
processes. Admission does not limit the size of the on-disk backlog.

1. The journal identifies an input by origin, source and delivery id. A repeated input
   returns the original runs. Reusing the identity with different content fails.
2. An evaluation can repeat until one reply commits. The engine checks the full
   proposed batch, remaining calls and resume budget before issuing the first tool.
   Results resume the script in proposal order.
3. The orchestrator commits a tool claim before execution. The receipt, updated continuation
   and next effect commit together. A competing or late settlement cannot overwrite them.
4. A crash between claim and receipt leaves an **uncertain** call. Inspect the run and
   check the target system using the run id and sequence. Supply a verified result
   with `Runtime::reconcile`. Automatic retries or cancellation cannot clear this state.
5. A completed run returns its saved output. A runtime mismatch blocks resumption.
   Finish in-flight scripts before upgrading PsychoScript.

The [integration test](../../tests/durable_driver.rs) named
`committed_session_events_drive_psychoscript_and_replay_without_duplicate_tools`
demonstrates binding, execution, reopening both stores and recovering a result.

## Operate subscription runs

Use a trusted subscription journal, either `.events/journal.sqlite3` under
the dispatch state directory or `.session-events/journal.sqlite3` under a
durable session. Open older journals once with their current dispatcher to
upgrade the schema before using the event stream. Keep the directory private.

```sh
db="$state/.events/journal.sqlite3"
bee workflow runs "$db" --active
bee workflow timeline "$db" 42
bee workflow deployments "$db"
bee workflow events "$db" --after 100 --follow
```

`runs` and `deployments` return up to 256 records. Continue with `--after`
and the last run number or version. Run summaries and timelines verify
committed receipts and scheduling state in one read transaction. The event
stream emits one JSON object per committed step or deployment. Use `--run 42`
to filter by run and save the last `cursor` after processing each line.
Cursors are local to a journal. Both `--follow` and `serve` use Linux directory
notifications with a 30-second fallback scan. Without notifications they
rescan every 250 ms. The journal determines what changed.
On upgrade, historical deployments precede historical steps and have no
timestamps. Newly recorded events include Unix seconds. The stream excludes
scripts, arguments and results. Treat identifiers and tool names as sensitive.

```sh
bee workflow pause "$db" 42
bee workflow resume "$db" 42
```

Pause blocks the next effect and invalidates outstanding pure worker replies.
Signals still reach paused runs. Timers and deadlines keep advancing.
Resume wakes a running service. For one-shot execution, run dispatch again.
`bee workflow cancel "$db" 42` permanently cancels the entire observer run,
including child workflows, without compensation. Synchronous controllers
belong to their owning turn and reject these operations.

A tool claim blocks all three controls. A live call also appears as uncertain
until its receipt commits. Wait for the owner to exit and independently verify
the result in the target system. Supply the actual tool result as JSON on
stdin, using the run and sequence from the timeline.

```sh
bee workflow reconcile "$db" 42 7 < verified-result.json
```

Reconciliation requires an idle execution lease, the exact outstanding sequence
and a JSON result of at most 1 MiB. It records a distinct receipt without
executing the tool. Leave the claim unresolved if the result is unknown.

## Inspect a trusted journal

The following commands read committed state without starting a worker or taking
the execution lease. Pass the path of the SQLite file and its run or session ID.

```sh
bee workflow timeline events.sqlite3 42
bee workflow timeline journal.sqlite3 audit-run --stages
bee workflow timeline session.sqlite3 support-session --session
```

Subscription timelines
verify replay, then show the event identity and receipt order. Stage timelines
show recorded stages, durations and partial item indices. Session operations are
ordered by admission ID and include the delivery sequence when available.
A task shows its reserved `child_session` ID. If the child was admitted, inspect
`child-<id>/session.sqlite3` under the parent directory with that ID.
Identifiers and tool names are visible. Arguments, script source, outputs and
message bodies are omitted. Pruned history is absent.

## Design choices

[OpenCode's automation lifecycle](https://github.com/anomalyco/opencode/blob/ca24237e8ecc3d90d669416f7f2be543c1127a54/packages/core/src/automation/lifecycle.ts)
and [event handling](https://github.com/anomalyco/opencode/blob/ca24237e8ecc3d90d669416f7f2be543c1127a54/packages/core/src/automation/event.ts)
informed the cursor and claim checks. Bee preserves each admitted delivery. A polling
adapter can choose how to handle missed schedule intervals before admission.

[T3's Effect workflows](https://github.com/pingdotgg/t3code/blob/e5f3de0f984a62854d3014dc3b3d4cf933317aab/apps/server/src/workflows/workflow.ts)
and [transactional event sink](https://github.com/pingdotgg/t3code/blob/e5f3de0f984a62854d3014dc3b3d4cf933317aab/apps/server/src/orchestration-v2/EventSink.ts)
informed the activity receipts and commit boundary. Bee saves a PsychoScript
continuation and uses a Rust enum for each effect. The VM has no ambient authority.

## Recovery boundaries

The [stage journal](src/journal/stages.rs) records a claim before each
stage or fan-out item starts. The claim sequence identifies that attempt.
Bee records tool calls and model requests under the attempt in dispatch
order. Tool results can contain private data. Model receipts keep completion
status and token usage. Resume skips committed work and refuses to start
new work while any attempt remains uncertain.

Stop the executor and confirm all its children have stopped. Inspect the
timeline and compare each unresolved attempt with the external system.
Use the attempt sequence and effect ordinal from the timeline. For example,
these commands inspect attempt 2 and its first effect.

```sh
state=./state
run=audit
journal="$state/.run-$run/journal.sqlite3"
bee workflow timeline "$journal" "$run" --stages
bee workflow stage-result "$journal" "$run" 2 1
```

If you verified a completed write, supply the actual stage output, call
counts, elapsed milliseconds and any spend and unpriced tokens missing
from the last meter. Bee checks the output schema and computes the next
transition from the stored rules. A failed or blocked result can also be
recorded with the corresponding status.

```sh
bee workflow reconcile-stage --checkpoint-dir "$state" "$run" 2 <<'JSON'
{"status":"completed","output":{"written":true},"llm_calls":0,"tool_calls":1,"duration_ms":12,"spent_usd":0,"unpriced_tokens":0}
JSON
bee workflow run audit.toml --checkpoint-dir "$state" --resume "$run" --policy policy.toml
```

Only when you have independently verified that nothing ran or incurred a
charge, use `bee workflow reconcile-stage --checkpoint-dir "$state" "$run" 2 --no-effect`
to allow a fresh attempt. Bee rejects this option if it already holds an
effect result. A missing receipt alone cannot establish that nothing happened.
Leave unverifiable attempts unresolved. Reuse the original inputs, definition,
working directory and grants. The deadline and cumulative usage carry over.

Completed older SQLite histories remain readable. A running pre-claim journal
shows sequence 0 for its entire unfinished cursor. Only release that cursor
after verifying every outstanding item had no effect. Keep ambiguous histories
for investigation. Retired JSON checkpoints cannot resume.

The host still manages context compaction, consent, sandbox cleanup, the provider
connection and the distinct interactive and headless stop policies. Each store has its
own commit boundary. The SQLite journal
retains event identities, inputs, results and tool receipts for deduplication
and recovery. Stop older clients before the first writable open. Use a local
filesystem with SQLite WAL support. For backups, use SQLite backup or stop all
writers and copy the private directory including its sidecars.

### Retire completed workflow history

Stop the execution owner, export any activity consumers still need and back
up the journal first. The following command permanently discards intermediate
steps and activity for up to 256 verified terminal runs with IDs through 1000.

```sh
bee workflow compact "$state/.events/journal.sqlite3" --through 1000
```

Repeat until `compacted` is zero. Active, paused and uncertain runs are
excluded. Compacted timelines show an imported terminal snapshot and retained
tool receipts. Earlier decisions can no longer be independently replayed.
SQLite reuses freed pages. The database can still grow with new events,
receipts and results.
