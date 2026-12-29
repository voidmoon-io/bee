# Upgrade and recover Bee orchestration

## Check compatibility before stopping the old service

The base revision `d29df38e` used JSON workflow checkpoints. Finish those
runs with their original binary or keep them offline for investigation.
Bee refuses to resume them or reuse their IDs. Verify external effects before
starting anything under a new ID. SQLite stage journals from Phase 24 support
the resume rehearsal below.

Durable sessions bind the PsychoScript runtime into their fingerprint,
including sessions that never ran a script. Sessions bound to PsychoScript
0.8 cannot continue on this build. Finish them with the old binary, retain
the original journals and start new sessions. Read-only timeline inspection
supports session store versions 5, 6 and 7. A writable schema upgrade does
not change runtime compatibility. Remove obsolete `[lessons]` and
`[telemetry]` sections from the new configuration.

## Rehearse in a disposable directory

Use a trusted Linux checkout, Python 3.11 or later, Bash and the locked Rust
toolchain dependencies. Run from the repository root. The rehearsal uses
`--host` with **no kernel enforcement** and runs a fixture that appends one
byte to a local file. Never point it at a production directory.

```bash
cargo build --locked --features durable-sessions,repro --bin bee
bee="$(pwd)/target/debug/bee"
python3 test/orchestrator-release.py --bee "$bee"
```

Set `bee` to Cargo's actual executable if you use a custom target directory.
By default the rehearsal loads the previous release candidate's exported
SQLite receipts. Add `--previous /absolute/path/to/old/bee` to create the
old install with an actual trusted binary. For JSON checkpoints the drill
verifies refusal without a second write. For SQLite it verifies a successful
resume. The rehearsal compares completed
work with a fresh install, restores an interrupted stage and redelivers an
event after its workflow has been compacted. Any mismatch fails the command.

### Practice a manual restore

The following drill stops after a tool writes but before its stage commits.
Only the rehearsal injects this failure. Never edit a live journal.

```bash
set -eu
lab=$(mktemp -d)
python3 test/orchestrator-release.py --bee "$bee" --demo "$lab/sample"
cd "$lab/sample"
test "$(cat effects)" = xxx
cp -a state backup
mv state offline
cp -a backup state
db=state/.run-interrupted/journal.sqlite3
"$bee" workflow timeline "$db" interrupted --stages
"$bee" workflow stage-result "$db" interrupted 2 1
```

Expect two earlier writes (upgraded and fresh), then a third from the
interrupted run. The timeline must show uncertain attempt 2 and settled
effect 1. Verify the saved Bash result has exit code 0 and empty output.
Stop if these observations differ. The following receipt is specific to
this fixture and uses a synthetic duration for the drill.

```bash
"$bee" workflow reconcile-stage --checkpoint-dir state interrupted 2 <<'JSON'
{"status":"completed","output":{"content":"","is_error":false},"tool_calls":1,"llm_calls":0,"duration_ms":1,"spent_usd":0,"unpriced_tokens":0}
JSON
"$bee" workflow run stage.toml --checkpoint-dir state --host --resume interrupted
"$bee" workflow timeline "$db" interrupted --stages
test "$(cat effects)" = xxx
cd -
```

Expect `completed` with an empty `uncertain` list and exactly three bytes.
Restarting the same run again must leave that count unchanged.

## Production change window

1. Pause external senders, pollers and interactive clients. Record producer
   offsets and outstanding requests. Send SIGTERM to the service, allow
   active work to settle and verify every executor and descendant has stopped.
   Record the binary, configuration, working directory, inputs, policy, grants
   and every deployed program version. Preserve tools for older pending runs.
2. Back up **all** state roots together on private storage. Include hidden
   directories, SQLite WAL and sidecar files, the session database
   (`session.sqlite3`), session observers (`.session-events`), dispatch and
   trigger journals (`.events`), stage directories (`.run-*`) and child state.
   For a stopped owner use `cp -a "$state" "$backup"` with a new destination
   outside the source. Keep permissions, ownership and credentials protected.
   Verify a restored copy before opening production for writes.
3. Inspect timelines on the copy. Compare unresolved claims and any effects
   since the backup with external records. Missing receipts cannot prove
   that a tool did nothing. Leave unverifiable work blocked. For real
   [stage reconciliation](../crates/orchestrator/README.md#recovery-boundaries)
   supply observed timing, usage and output. Sequence zero covers the entire
   unfinished cursor of an older journal. Release it only after ruling out
   every effect and charge. Retired JSON checkpoints cannot resume.
4. Upgrade all clients together. A writable open can migrate a journal.
   Restart one [service owner](../crates/orchestrator/README.md#persistent-service)
   per external directory with the same paths and policy. Wait for `ready`,
   inspect `bee workflow runs "$state/.events/journal.sqlite3"` and verify
   pending work before reopening intake. Preserve source IDs on redelivery.
   Refer to [subscription controls](../crates/orchestrator/README.md#operate-subscription-runs)
   for uncertain tool claims. Never switch an enforced installation to host mode.
5. To roll back a program, deploy the previous source under a higher version.
   To roll back the binary, stop every writer again, retain the failed state
   for investigation and restore the complete pre-upgrade backup at its
   original paths with the matching binary and configuration. Never open
   upgraded state with an older binary. Account for all external writes,
   approvals, charges and producer offsets since the snapshot before replay.
   Keep intake closed if the gap cannot be reconstructed safely.

## Operating limits

Use a local filesystem supporting SQLite WAL. Each store commits independently.
The service defaults to four concurrent activations and one per subscription,
each configurable from 1 to 16. Queued submissions can still fill the disk.
Monitor backlog, free space, WAL size, unresolved effects and unmeasured
activations after a reboot. Deadlines continue during pauses and downtime.
The 64 MiB durable conversation limit requires starting a new session.
[History compaction](../crates/orchestrator/README.md#retire-completed-workflow-history)
irreversibly removes intermediate replay evidence for up to 256 terminal
runs per invocation. Export it first. SQLite can reuse pages without shrinking
the database. Compaction does not prune durable conversations.

## Contention during shutdown

If another SQLite writer holds the journal, Bee retries final usage accounting
and scope closure until the writer releases the lock. Shutdown can wait for
that writer. Check for long-running write transactions before forcing a restart.
Keep the journal and its WAL together if recovery is necessary.

Keep the same cgroup parent across restarts. A service using an explicit
`BEE_PARENT_CGROUP` now binds its resolved path into the execution fingerprint.
Drain active work with the previous binary before upgrading such a service.
