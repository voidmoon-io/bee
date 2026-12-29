#![cfg(feature = "sqlite")]
use bee_orchestrator::{
    journal::{Error, Journal},
    Effect, Event, Origin, Reply, Subscription, Workflow, HUMAN_MESSAGE,
};
use bee_script::Response;
use rusqlite::Connection;
use serde_json::json;
use std::path::Path;

fn open(path: &Path) -> Journal {
    Journal::new(Connection::open(path).unwrap()).unwrap()
}
fn start(db: &mut Journal) -> i64 {
    let event = Event {
        source: "session".into(),
        topic: HUMAN_MESSAGE.into(),
        origin: Origin::Internal,
        id: "1".into(),
        payload: json!({}),
    };
    db.publish(&event, &routes()).unwrap()[0]
}
fn routes() -> [Subscription; 1] {
    [Subscription {
        name: "job".into(),
        source: "session".into(),
        topic: HUMAN_MESSAGE.into(),
        origin: Origin::Internal,
        recovery: None,
        signals: vec![],
        workflow: Workflow {
            source: "return await tools.write({});".into(),
            tools: vec!["write".into()],
            max_calls: 1,
            children: Default::default(),
            max_evaluations: 2,
        },
    }]
}
fn worker() -> Reply {
    Reply::Worker(Response::Call {
        name: "write".into(),
        arguments: json!({}),
        snapshot: vec![1, 2, 3],
    })
}
fn finish() -> Reply {
    Reply::Worker(Response::Complete {
        value: json!("done"),
    })
}

#[test]
fn failures_between_history_and_projection_are_atomic_at_every_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let run = start(&mut open(&path));
    let control = Connection::open(&path).unwrap();
    for step in 0..4 {
        let execute = |db: &mut Journal| match step {
            0 => db.settle(run, 1, worker()),
            1 => db.claim_for(run, &routes()).map(|_| ()),
            2 => db.settle(run, 2, Reply::Tool(json!("ok"))),
            _ => db.settle(run, 3, finish()),
        };
        let before = open(&path).replay(run).unwrap();
        control.execute_batch("CREATE TRIGGER crash BEFORE UPDATE ON orch_runs BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
        assert!(matches!(execute(&mut open(&path)), Err(Error::Storage(_))));
        control.execute_batch("DROP TRIGGER crash").unwrap();
        let mut recovered = open(&path);
        let after = recovered.replay(run).unwrap();
        assert_eq!(after.claimed, before.claimed);
        assert_eq!(after.transitions, before.transitions);
        if step == 2 {
            assert!(after.claimed);
            assert!(matches!(
                recovered.claim_for(run, &routes()),
                Err(Error::Uncertain)
            ));
            assert!(recovered.receipt(run, 2).unwrap().is_none());
        }
        execute(&mut recovered).unwrap();
    }
    let replay = open(&path).replay(run).unwrap();
    assert!(!replay.imported && !replay.claimed);
    assert_eq!(replay.transitions, 3);
    assert!(matches!(replay.state.effect(),Ok(Effect::Complete(v)) if v=="done"));
}

#[test]
fn replay_rejects_a_missing_transition_and_a_changed_materialized_state() {
    for sql in [
        "DELETE FROM orch_steps WHERE sequence=1",
        "UPDATE orch_runs SET state=CAST(json_set(CAST(state AS TEXT),'$.calls',0) AS BLOB)",
        "UPDATE orch_runs SET claimed=1",
        "UPDATE orch_runs SET done=1",
        "INSERT INTO orch_timers SELECT id,500 FROM orch_runs",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut db = open(&path);
        let id = start(&mut db);
        db.settle(id, 1, worker()).unwrap();
        Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        assert!(matches!(db.claim_for(id, &routes()), Err(Error::Diverged)));
        assert!(matches!(open(&path).replay(id), Err(Error::Diverged)));
    }
}

#[test]
fn migration_keeps_old_receipts_and_fences_unresolved_claims() {
    for pending in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut db = open(&path);
        let id = start(&mut db);
        db.settle(id, 1, worker()).unwrap();
        db.claim_for(id, &routes()).unwrap();
        if !pending {
            db.settle(id, 2, Reply::Tool(json!(42))).unwrap();
        }
        drop(db);
        Connection::open(&path).unwrap().execute_batch("CREATE TABLE orch_receipts AS SELECT run,sequence,body AS result FROM orch_steps WHERE kind='tool'; DROP TABLE orch_steps;").unwrap();
        let mut db = open(&path);
        let replay = db.replay(id).unwrap();
        assert!(replay.imported);
        assert_eq!(replay.claimed, pending);
        if pending {
            assert!(matches!(db.claim_for(id, &routes()), Err(Error::Uncertain)));
            db.settle(id, 2, Reply::Tool(json!(42))).unwrap();
        }
        assert_eq!(db.receipt(id, 2).unwrap(), Some(json!(42)));
        db.settle(id, 3, finish()).unwrap();
        assert_eq!(
            open(&path).replay(id).unwrap().transitions,
            if pending { 2 } else { 1 }
        );
    }
}

#[test]
fn read_only_timeline_preserves_uncertainty_and_orders_claim_before_result() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut db = open(&path);
    let id = start(&mut db);
    db.settle(id, 1, worker()).unwrap();
    db.claim_for(id, &routes()).unwrap();
    drop(db);

    let reader = Journal::open_read_only(&path).unwrap();
    let pending = reader.timeline(id).unwrap();
    assert_eq!(pending["status"], "uncertain");
    assert_eq!(
        pending["steps"],
        json!([
            {"sequence":0,"kind":"start"},
            {"sequence":1,"kind":"worker"},
            {"sequence":2,"kind":"claim"}
        ])
    );
    let mut db = open(&path);
    assert!(matches!(db.claim_for(id, &routes()), Err(Error::Uncertain)));
    db.settle(id, 2, Reply::Tool(json!("private result")))
        .unwrap();
    db.settle(id, 3, finish()).unwrap();
    assert_eq!(
        reader.timeline(id).unwrap(),
        json!({
            "run": id, "workflow": "job",
            "event": {"origin":"internal","source":"session","id":"1","topic":HUMAN_MESSAGE},
            "status": "completed", "sequence": 4, "imported": false,
            "tool_calls": 1, "evaluations": 2,
            "steps": [
                {"sequence":0,"kind":"start"},
                {"sequence":1,"kind":"worker"},
                {"sequence":2,"kind":"claim"},
                {"sequence":2,"kind":"tool"},
                {"sequence":3,"kind":"worker"}
            ]
        })
    );
    Connection::open(&path)
        .unwrap()
        .execute("DELETE FROM orch_steps WHERE run=?1 AND kind='claim'", [id])
        .unwrap();
    assert!(matches!(reader.timeline(id), Err(Error::Diverged)));
}

fn composed() -> ([Subscription; 1], Event) {
    let mut routes = routes();
    let root = &mut routes[0].workflow;
    let mut child = root.clone();
    child.tools.push("sleep_until".into());
    child.max_calls = 2;
    child.max_evaluations = 3;
    root.children.insert("job".into(), child);
    root.tools.clear();
    root.max_calls = 3;
    root.max_evaluations = 5;
    let event = Event {
        source: "session".into(),
        topic: HUMAN_MESSAGE.into(),
        origin: Origin::Internal,
        id: "1".into(),
        payload: json!({}),
    };
    (routes, event)
}

fn invoke(name: &str, arguments: serde_json::Value) -> Reply {
    Reply::Worker(Response::Call {
        name: name.into(),
        arguments,
        snapshot: vec![9],
    })
}

fn enter() -> Reply {
    invoke("call_workflow", json!({"name":"job","payload":42}))
}

#[test]
fn child_timer_claim_and_return_recover_on_one_sequence() {
    let (routes, event) = composed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let id = open(&path).publish(&event, &routes).unwrap()[0];
    open(&path).settle(id, 1, enter()).unwrap();
    open(&path)
        .settle(id, 2, invoke("sleep_until", json!({"unix":0})))
        .unwrap();
    assert_eq!(open(&path).timeline(id).unwrap()["status"], "sleeping");
    assert_eq!(open(&path).claim_for(id, &routes).unwrap().sequence, 4);
    open(&path).settle(id, 4, worker()).unwrap();
    assert!(matches!(
        open(&path).claim_for(id, &routes).unwrap().effect,
        Effect::Tool { ordinal: 3, .. }
    ));
    assert!(matches!(open(&path).cancel(id), Err(Error::Uncertain)));
    assert!(matches!(
        open(&path).claim_for(id, &routes),
        Err(Error::Uncertain)
    ));
    open(&path).settle(id, 5, Reply::Tool(json!(true))).unwrap();
    open(&path).settle(id, 6, finish()).unwrap();
    let parent = open(&path).inspect(id).unwrap();
    assert!(
        matches!(parent.effect().unwrap(),Effect::Evaluate(bee_script::Request::Resume{snapshot,result,tools}) if snapshot == &[9] && result == "done" && tools == &["call_workflow"])
    );
    open(&path).settle(id, 7, finish()).unwrap();
    assert_eq!(open(&path).timeline(id).unwrap()["status"], "completed");
}

#[test]
fn children_cannot_escape_grants_or_spend_the_return_evaluation() {
    let (mut routes, event) = composed();
    let mut run = routes[0].start(event.clone()).unwrap();
    assert!(run
        .advance(
            1,
            invoke("call_workflow", json!({"name":"unknown","payload":null}))
        )
        .is_err());
    routes[0].workflow.max_evaluations = 3;
    let mut run = routes[0].start(event.clone()).unwrap();
    run.advance(1, enter()).unwrap();
    assert!(matches!(
        run.advance(2, worker()),
        Err(bee_orchestrator::Error::Evaluations(_))
    ));
    run.advance(2, finish()).unwrap();
    assert!(matches!(
        run.advance(3, worker()),
        Err(bee_orchestrator::Error::Denied(_))
    ));
    let mut db = Journal::in_memory().unwrap();
    let id = db.publish(&event, &routes).unwrap()[0];
    db.settle(id, 1, enter()).unwrap();
    db.cancel(id).unwrap();
    assert!(matches!(
        db.inspect(id).unwrap().effect(),
        Ok(Effect::Cancelled)
    ));
    assert!(db.pending(0).unwrap().is_empty());
}

fn parallel_start(path: &Path, race: bool) -> ([Subscription; 1], i64) {
    let (mut routes, event) = composed();
    routes[0].signals.push("vote".into());
    routes[0].workflow.max_evaluations = 8;
    routes[0].workflow.max_calls = 6;
    let mut db = open(path);
    let id = db.publish(&event, &routes).unwrap()[0];
    let calls = json!([{"name":"job","payload":1},{"name":"job","payload":2}]);
    db.settle(
        id,
        1,
        invoke(
            "call_workflow",
            if race {
                json!({"race":calls})
            } else {
                json!({"join":calls})
            },
        ),
    )
    .unwrap();
    (routes, id)
}

fn proposal(name: &str, args: serde_json::Value) -> Response {
    Response::Call {
        name: name.into(),
        arguments: args,
        snapshot: vec![8],
    }
}

#[test]
fn signal_and_timer_race_clear_both_indexes_on_cancel_or_completion() {
    for cancel in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let (routes, id) = parallel_start(&path, true);
        open(&path)
            .settle(
                id,
                2,
                Reply::Workers(vec![
                    (1, proposal("sleep_until", json!({"unix":253402300799_i64}))),
                    (0, proposal("wait_for_event", json!({"topic":"vote"}))),
                ]),
            )
            .unwrap();
        assert!(open(&path).pending(0).unwrap().is_empty());
        assert_eq!(open(&path).timeline(id).unwrap()["status"], "sleeping");
        if cancel {
            open(&path).cancel(id).unwrap();
        }
        let signal = Event {
            topic: "vote".into(),
            id: "2".into(),
            ..composed().1
        };
        let ids = open(&path).publish(&signal, &routes).unwrap();
        if cancel {
            assert!(ids.is_empty());
            assert_eq!(open(&path).timeline(id).unwrap()["status"], "cancelled");
        } else {
            assert_eq!(ids, [id]);
            open(&path)
                .settle(
                    id,
                    4,
                    Reply::Workers(vec![(0, Response::Complete { value: json!(42) })]),
                )
                .unwrap();
            assert!(
                matches!(open(&path).inspect(id).unwrap().effect(),Ok(Effect::Evaluate(bee_script::Request::Resume{result,..})) if result==&json!({"index":0,"value":42}))
            );
        }
        assert_eq!(
            Connection::open(&path)
                .unwrap()
                .query_row(
                    "SELECT (SELECT count(*) FROM orch_timers)+(SELECT count(*) FROM orch_waits)",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
}

#[test]
fn group_rejects_partial_waves_and_fences_uncertain_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let (routes, id) = parallel_start(&path, false);
    let write = || proposal("write", json!({}));
    for invalid in [vec![(1, write())], vec![(0, write()), (0, write())]] {
        assert!(open(&path).settle(id, 2, Reply::Workers(invalid)).is_err());
        assert_eq!(open(&path).inspect(id).unwrap().sequence(), 2);
    }
    open(&path)
        .settle(id, 2, Reply::Workers(vec![(1, write()), (0, write())]))
        .unwrap();
    assert!(matches!(
        open(&path).claim_for(id, &routes).unwrap().effect,
        Effect::Tool { ordinal: 3, .. }
    ));
    assert!(matches!(open(&path).cancel(id), Err(Error::Uncertain)));
    assert!(matches!(
        open(&path).claim_for(id, &routes),
        Err(Error::Uncertain)
    ));
    open(&path)
        .settle(id, 3, Reply::Tool(json!("verified")))
        .unwrap();
    open(&path)
        .settle(
            id,
            4,
            Reply::Workers(vec![(
                0,
                Response::Complete {
                    value: json!("first"),
                },
            )]),
        )
        .unwrap();
    assert!(matches!(
        open(&path).claim_for(id, &routes).unwrap().effect,
        Effect::Tool { ordinal: 4, .. }
    ));
}

#[test]
fn due_timer_wakes_a_group_with_a_signal_wait_and_failure_stops_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let (routes, id) = parallel_start(&path, false);
    open(&path)
        .settle(
            id,
            2,
            Reply::Workers(vec![
                (0, proposal("wait_for_event", json!({"topic":"vote"}))),
                (1, proposal("sleep_until", json!({"unix":0}))),
            ]),
        )
        .unwrap();
    assert_eq!(open(&path).pending(0).unwrap(), [(id, false)]);
    assert_eq!(open(&path).claim_for(id, &routes).unwrap().sequence, 4);
    open(&path)
        .settle(
            id,
            4,
            Reply::Workers(vec![(
                0,
                Response::Error {
                    message: "failed".into(),
                },
            )]),
        )
        .unwrap();
    assert_eq!(open(&path).timeline(id).unwrap()["status"], "failed");
    let signal = Event {
        topic: "vote".into(),
        id: "2".into(),
        ..composed().1
    };
    assert!(open(&path).publish(&signal, &routes).unwrap().is_empty());
}

#[test]
fn upgrading_a_single_wait_preserves_its_signal_filter() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let (mut routes, event) = composed();
    routes[0].signals.push("vote".into());
    let id = open(&path).publish(&event, &routes).unwrap()[0];
    open(&path)
        .settle(
            id,
            1,
            invoke("wait_for_event", json!({"topic":"vote","call_id":"x"})),
        )
        .unwrap();
    Connection::open(&path).unwrap().execute_batch("
        ALTER TABLE orch_waits RENAME TO current_waits;
        CREATE TABLE orch_waits(run INTEGER PRIMARY KEY REFERENCES orch_runs(id), origin TEXT NOT NULL,
        source TEXT NOT NULL,topic TEXT NOT NULL,call_id TEXT);
        INSERT INTO orch_waits SELECT * FROM current_waits;
        DROP TABLE current_waits;").unwrap();
    let mut db = open(&path);
    assert_eq!(db.timeline(id).unwrap()["status"], "waiting");
    let signal = |key: &str| Event {
        topic: "vote".into(),
        id: key.into(),
        payload: json!({"call_id":key}),
        ..event.clone()
    };
    assert!(db.publish(&signal("y"), &routes).unwrap().is_empty());
    assert_eq!(db.publish(&signal("x"), &routes).unwrap(), [id]);
}

fn recovery_routes() -> [Subscription; 1] {
    let mut routes = routes();
    routes[0].signals.push("ready".into());
    let mut cleanup = routes[0].workflow.clone();
    cleanup.source = "return await tools.undo({});".into();
    cleanup.tools = vec!["undo".into()];
    routes[0].recovery = Some(bee_orchestrator::RecoveryPolicy {
        timeout_secs: 30,
        max_retries: 3,
        backoff_secs: 2,
        max_backoff_secs: 5,
        compensation: Some(cleanup),
    });
    routes
}

fn failure() -> Reply {
    Reply::Worker(Response::Error {
        message: "interrupted".into(),
    })
}

#[test]
fn retry_resumes_the_same_snapshot_and_compensation_keeps_the_original_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let clock = bee_orchestrator::clock::ManualClock::at_unix_secs(100);
    let db = || Journal::with_clock(Connection::open(&path).unwrap(), clock.shared()).unwrap();
    let routes = recovery_routes();
    let id = db().publish(&composed().1, &routes).unwrap()[0];
    db().settle(id, 1, worker()).unwrap();
    db().claim_for(id, &routes).unwrap();
    db().settle(id, 2, Reply::Tool(json!("verified"))).unwrap();
    for (seq, due) in [(3, 102), (5, 106), (7, 111)] {
        db().settle(id, seq, failure()).unwrap();
        assert!(db().pending(0).unwrap().is_empty());
        assert!(
            matches!(db().claim_for(id,&routes).unwrap().effect,Effect::SleepUntil{unix} if unix==due)
        );
        clock.set_unix_ms(due as u64 * 1000);
        assert!(
            matches!(db().claim_for(id,&routes).unwrap().effect,Effect::Evaluate(bee_script::Request::Resume{result,..}) if result=="verified")
        );
    }
    db().settle(id, 9, failure()).unwrap();
    assert!(
        matches!(db().claim_for(id,&routes).unwrap().effect,Effect::Evaluate(bee_script::Request::Start{inputs,tools,..}) if inputs["failure"]["retries"]==3 && tools.contains(&"undo".to_owned()) && !tools.contains(&"write".to_owned()))
    );
    db().settle(id, 10, invoke("undo", json!({}))).unwrap();
    assert!(matches!(
        db().claim_for(id, &routes).unwrap().effect,
        Effect::Tool { ordinal: 2, .. }
    ));
    db().settle(id, 11, Reply::Tool(json!("undone"))).unwrap();
    db().settle(id, 12, finish()).unwrap();
    assert!(
        matches!(db().inspect(id).unwrap().effect(),Ok(Effect::Failed(e)) if e=="interrupted (compensated)")
    );
    assert_eq!(db().receipt(id, 2).unwrap(), Some(json!("verified")));
    assert!(db().pending(0).unwrap().is_empty());
}

#[test]
fn timeout_never_clears_an_uncertain_claim_and_cleanup_cannot_recurse() {
    let clock = bee_orchestrator::clock::ManualClock::at_unix_secs(100);
    let mut db =
        Journal::with_clock(Connection::open_in_memory().unwrap(), clock.shared()).unwrap();
    let routes = recovery_routes();
    let id = db.publish(&composed().1, &routes).unwrap()[0];
    db.settle(id, 1, worker()).unwrap();
    db.claim_for(id, &routes).unwrap();
    clock.advance_secs(99);
    assert!(matches!(db.claim_for(id, &routes), Err(Error::Uncertain)));
    assert!(matches!(db.cancel(id), Err(Error::Uncertain)));
    db.settle(id, 2, Reply::Tool(json!("verified"))).unwrap();
    assert_eq!(db.timeline(id).unwrap()["recovery"]["compensation"], true);
    db.settle(id, 4, failure()).unwrap();
    assert!(
        matches!(db.inspect(id).unwrap().effect(),Ok(Effect::Failed(e)) if e.contains("timed out") && e.contains("compensation failed"))
    );
}

#[test]
fn deadline_wakes_a_parked_signal_and_beats_a_late_delivery() {
    for late in [true, false] {
        let clock = bee_orchestrator::clock::ManualClock::at_unix_secs(100);
        let mut db =
            Journal::with_clock(Connection::open_in_memory().unwrap(), clock.shared()).unwrap();
        let mut routes = recovery_routes();
        routes[0].recovery.as_mut().unwrap().compensation = None;
        let id = db.publish(&composed().1, &routes).unwrap()[0];
        db.settle(id, 1, invoke("wait_for_event", json!({"topic":"ready"})))
            .unwrap();
        assert!(db.pending(0).unwrap().is_empty());
        clock.advance_secs(30);
        assert_eq!(db.pending(0).unwrap(), [(id, false)]);
        if late {
            db.publish(
                &Event {
                    topic: "ready".into(),
                    id: "late".into(),
                    ..composed().1
                },
                &routes,
            )
            .unwrap();
        }
        assert!(matches!(
            db.claim_for(id, &routes).unwrap().effect,
            Effect::Failed(_)
        ));
        assert_eq!(db.timeline(id).unwrap()["status"], "failed");
    }
}

#[test]
fn partial_seconds_never_shorten_retry_delays() {
    let clock = bee_orchestrator::clock::ManualClock::at_unix_ms(100_999);
    let mut db =
        Journal::with_clock(Connection::open_in_memory().unwrap(), clock.shared()).unwrap();
    let routes = recovery_routes();
    let id = db.publish(&composed().1, &routes).unwrap()[0];
    db.settle(id, 1, failure()).unwrap();
    clock.set_unix_ms(102_999);
    assert!(db.pending(0).unwrap().is_empty());
    clock.advance_ms(1);
    let dispatch = db.claim_for(id, &routes).unwrap();
    assert!(matches!(dispatch.effect, Effect::Evaluate(_)));
    db.settle(id, dispatch.sequence, finish()).unwrap();
    assert_eq!(db.timeline(id).unwrap()["status"], "completed");
}

#[test]
fn parallel_retry_discards_uncommitted_proposals_and_cancellation_retires_backoff() {
    let clock = bee_orchestrator::clock::ManualClock::at_unix_secs(100);
    let mut db =
        Journal::with_clock(Connection::open_in_memory().unwrap(), clock.shared()).unwrap();
    let (mut routes, event) = composed();
    routes[0].recovery = recovery_routes()[0].recovery.clone();
    routes[0].workflow.max_calls = 6;
    routes[0].workflow.max_evaluations = 8;
    let id = db.publish(&event, &routes).unwrap()[0];
    db.settle(
        id,
        1,
        invoke(
            "call_workflow",
            json!({"join":[{"name":"job","payload":1},{"name":"job","payload":2}]}),
        ),
    )
    .unwrap();
    db.settle(
        id,
        2,
        Reply::Workers(vec![
            (0, proposal("write", json!({}))),
            (
                1,
                Response::Error {
                    message: "transient".into(),
                },
            ),
        ]),
    )
    .unwrap();
    assert_eq!(db.timeline(id).unwrap()["recovery"]["backoff"], true);
    clock.advance_secs(2);
    assert!(
        matches!(db.claim_for(id,&routes).unwrap().effect,Effect::Parallel{requests,..} if requests.len()==2)
    );
    db.settle(
        id,
        4,
        Reply::Workers(vec![(
            1,
            Response::Error {
                message: "transient".into(),
            },
        )]),
    )
    .unwrap();
    db.cancel(id).unwrap();
    clock.advance_secs(100);
    assert!(db.pending(0).unwrap().is_empty());
    let timeline = db.timeline(id).unwrap();
    assert_eq!(timeline["status"], "cancelled");
    assert!(!timeline["steps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|step| step["kind"] == "claim"));
}

#[test]
fn deployment_rejects_stale_writers_and_keeps_retired_signal_filters() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut old = open(&path);
    let mut v1 = routes();
    v1[0].signals.push("approved".into());
    old.bind_program(&v1, false).unwrap();
    let mut db = open(&path);
    let (_, event) = composed();
    let id = old.session_event(&event, &v1).unwrap()[0];
    old.settle(id, 1, invoke("wait_for_event", json!({"topic":"approved"})))
        .unwrap();
    let mut v2 = routes();
    v2[0].workflow.source = "return 2;".into();
    db.deploy(&v2, true, 2, None).unwrap();
    let signal = Event {
        id: "2".into(),
        topic: "approved".into(),
        ..event
    };
    assert!(matches!(
        old.session_event(&signal, &v1),
        Err(Error::Changed)
    ));
    assert!(matches!(old.claim_for(id, &v1), Err(Error::Changed)));
    assert_eq!(db.session_event(&signal, &v2).unwrap(), [id]);
    assert!(matches!(
        db.claim_for(id, &v2).unwrap().effect,
        Effect::Evaluate(bee_script::Request::Resume { .. })
    ));
    assert!(matches!(db.deploy(&v1, true, 1, None), Err(Error::Changed)));
    assert_eq!(db.inspect(id).unwrap().version(), 1);
}

#[test]
fn migration_is_atomic_and_cannot_change_grants_or_replay_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut db = open(&path);
    let mut v1 = routes();
    v1[0].workflow.tools.push("sleep_until".into());
    v1[0].workflow.max_calls = 2;
    v1[0].workflow.max_evaluations = 3;
    db.bind_program(&v1, false).unwrap();
    for key in ["1", "2"] {
        let id = db
            .publish(
                &Event {
                    id: key.into(),
                    ..composed().1
                },
                &v1,
            )
            .unwrap()[0];
        db.settle(id, 1, worker()).unwrap();
        db.claim_for(id, &v1).unwrap();
        db.settle(id, 2, Reply::Tool(json!("accepted"))).unwrap();
        db.settle(
            id,
            3,
            invoke("sleep_until", json!({"unix":0,"checkpoint":{"key":key}})),
        )
        .unwrap();
    }
    let mut v2 = v1.clone();
    v2[0].workflow.source = "return inputs.migration.state.key;".into();
    let mut invalid = v2.clone();
    invalid[0].workflow.tools.push("more".into());
    assert!(matches!(
        db.deploy(&invalid, true, 2, Some(1)),
        Err(Error::Changed)
    ));
    let control = Connection::open(&path).unwrap();
    control.execute_batch("CREATE TRIGGER abort_migration BEFORE UPDATE ON orch_runs WHEN OLD.id=2 BEGIN SELECT RAISE(ABORT,'crash'); END;").unwrap();
    assert!(db.deploy(&v2, true, 2, Some(1)).is_err());
    assert_eq!(db.inspect(1).unwrap().version(), 1);
    db.bind_program(&v1, true).unwrap();
    control
        .execute_batch("DROP TRIGGER abort_migration")
        .unwrap();
    db.deploy(&v2, true, 2, Some(1)).unwrap();
    drop(db);
    let mut db = open(&path);
    db.deploy(&v2, true, 2, Some(1)).unwrap();
    for id in [1, 2] {
        let dispatch = db.claim_for(id, &v2).unwrap();
        assert_eq!(dispatch.sequence, 6);
        let Effect::Evaluate(bee_script::Request::Start { inputs, source, .. }) = dispatch.effect
        else {
            panic!("migration must enter the new definition");
        };
        assert_eq!(source, v2[0].workflow.source);
        assert_eq!(inputs["migration"]["state"]["key"], id.to_string());
        assert_eq!(inputs["migration"]["result"]["unix"], 0);
        assert_eq!(db.receipt(id, 2).unwrap(), Some(json!("accepted")));
        db.settle(id, 6, finish()).unwrap();
        assert_eq!(db.timeline(id).unwrap()["tool_calls"], 2);
    }
}

#[test]
fn old_singleton_upgrades_in_place_and_uncertain_claims_stay_fenced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut db = open(&path);
    let v1 = routes();
    let id = start(&mut db);
    db.settle(id, 1, worker()).unwrap();
    db.claim_for(id, &v1).unwrap();
    drop(db);
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("DROP TABLE orch_programs; CREATE TABLE orch_program(singleton INTEGER PRIMARY KEY,body BLOB NOT NULL);").unwrap();
    conn.execute(
        "INSERT INTO orch_program VALUES(1,?1)",
        [serde_json::to_vec(&v1).unwrap()],
    )
    .unwrap();
    let mut db = open(&path);
    db.bind_program(&v1, true).unwrap();
    let mut v2 = v1.clone();
    v2[0].workflow.source = "return 2;".into();
    db.deploy(&v2, true, 2, Some(1)).unwrap();
    assert!(matches!(db.claim_for(id, &v2), Err(Error::Uncertain)));
    db.settle(id, 2, Reply::Tool(json!("verified"))).unwrap();
    assert_eq!(db.inspect(id).unwrap().version(), 1);
    assert!(
        matches!(db.claim_for(id,&v2).unwrap().effect,Effect::Evaluate(bee_script::Request::Resume{result,..}) if result=="verified")
    );
}

#[test]
fn operator_controls_survive_reopen_and_fence_workers_and_claims() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut owner = open(&path);
    let id = start(&mut owner);
    let reader = Journal::open_read_only(&path).unwrap();
    let mut operator = open(&path);
    let seq = owner.claim_for(id, &routes()).unwrap().sequence;
    operator.pause(id).unwrap();
    assert!(matches!(
        owner.settle(id, seq, worker()),
        Err(Error::Paused)
    ));
    assert!(matches!(owner.claim_for(id, &routes()), Err(Error::Paused)));
    assert!(owner.pending(0).unwrap().is_empty());
    assert_eq!(reader.runs(0, true).unwrap()[0]["status"], "paused");
    let cursor = reader.events(0, None).unwrap().last().unwrap()["cursor"]
        .as_i64()
        .unwrap();
    open(&path).resume(id).unwrap();
    assert!(matches!(owner.settle(id, seq, worker()), Err(Error::Stale)));
    owner.settle(id, 3, worker()).unwrap();
    owner.claim_for(id, &routes()).unwrap();
    for result in [operator.pause(id), operator.resume(id), operator.cancel(id)] {
        assert!(matches!(result, Err(Error::Uncertain)));
    }
    assert!(operator.reconcile(id, 3, json!("wrong")).is_err());
    operator.reconcile(id, 4, json!("private result")).unwrap();
    assert!(operator.reconcile(id, 4, json!("again")).is_err());
    assert_eq!(
        reader.receipt(id, 4).unwrap(),
        Some(json!("private result"))
    );
    owner.settle(id, 5, finish()).unwrap();
    let events = reader.events(cursor, Some(id)).unwrap();
    assert_eq!(
        events
            .iter()
            .map(|e| e["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["resume", "worker", "claim", "reconcile", "worker"]
    );
    assert!(!json!(events).to_string().contains("private"));
    assert!(reader.runs(0, true).unwrap().is_empty());
    assert_eq!(reader.timeline(id).unwrap()["status"], "completed");
    assert!(operator.pause(id).is_err());
}

#[test]
fn paused_timers_do_not_schedule_and_failed_controls_emit_no_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let (routes, event) = composed();
    let mut db = open(&path);
    db.deploy(&routes, false, 1, None).unwrap();
    let id = db.publish(&event, &routes).unwrap()[0];
    db.settle(id, 1, enter()).unwrap();
    db.settle(id, 2, invoke("sleep_until", json!({"unix":0})))
        .unwrap();
    let before = db.events(0, None).unwrap();
    assert_eq!(before[0]["kind"], "deploy");
    let admin = Connection::open(&path).unwrap();
    admin.execute_batch("CREATE TRIGGER interrupt BEFORE UPDATE ON orch_runs BEGIN SELECT RAISE(ABORT,'stop'); END;").unwrap();
    assert!(db.pause(id).is_err());
    assert_eq!(db.events(0, None).unwrap(), before);
    admin.execute_batch("DROP TRIGGER interrupt").unwrap();
    db.pause(id).unwrap();
    assert!(matches!(
        db.next().unwrap(),
        bee_orchestrator::schedule::Next::Signal
    ));
    assert_eq!(db.timeline(id).unwrap()["pending"], "sleeping");
    db.cancel(id).unwrap();
    assert_eq!(open(&path).timeline(id).unwrap()["status"], "cancelled");
    assert!(db.resume(id).is_err());
}

#[test]
fn compact_only_verified_terminal_history_and_retain_tool_receipts() {
    let mut db = Journal::in_memory().unwrap();
    let id = start(&mut db);
    db.settle(id, 1, worker()).unwrap();
    db.claim_for(id, &routes()).unwrap();
    assert_eq!(db.compact(id).unwrap(), 0);
    db.settle(id, 2, Reply::Tool(json!("ok"))).unwrap();
    db.settle(id, 3, finish()).unwrap();
    assert_eq!(db.compact(id).unwrap(), 1);
    assert_eq!(db.compact(id).unwrap(), 0);
    assert_eq!(start(&mut db), id);
    assert_eq!(db.receipt(id, 2).unwrap(), Some(json!("ok")));
    assert!(db.replay(id).unwrap().imported);
    assert_eq!(db.timeline(id).unwrap()["status"], "completed");
}

#[test]
fn execution_policy_survives_redeployment_and_usage_accumulates_across_restarts() {
    use bee_orchestrator::journal::Usage;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut db = open(&path);
    db.deploy_with_executor(&routes(), false, 1, None, Some("original"))
        .unwrap();
    let id = start(&mut db);
    db.begin_activation(id, "boot".into(), 123).unwrap();
    db.account(
        id,
        123,
        Usage {
            elapsed_ms: 5,
            cpu_usec: 100,
            memory_peak: 90,
            pids_peak: 2,
            timed_out: true,
            ..Default::default()
        },
    )
    .unwrap();
    drop(db);
    let mut db = open(&path);
    assert!(db.open_activations().unwrap()[0].accounted);
    assert!(db.account(id, 123, Usage::default()).is_err());
    db.close_activation(id, 123, false).unwrap();
    assert!(matches!(
        db.deploy(&routes(), false, 1, None),
        Err(Error::ExecutorChanged)
    ));
    assert!(matches!(
        db.deploy_with_executor(&routes(), false, 2, None, Some("other")),
        Err(Error::ExecutorChanged)
    ));
    db.deploy_with_executor(&routes(), false, 1, None, Some("original"))
        .unwrap();
    db.begin_activation(id, "boot".into(), 123).unwrap();
    db.account(
        id,
        123,
        Usage {
            elapsed_ms: 7,
            cpu_usec: 80,
            memory_peak: 70,
            pids_peak: 3,
            pid_denials: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        db.timeline(id).unwrap()["usage"],
        json!({"activations":2,"elapsed_ms":12,"cpu_usec":180,"memory_peak":90,"pids_peak":3,"oom_kills":0,"pid_denials":1,"timeouts":1})
    );
    let mut host = open(&dir.path().join("host"));
    host.deploy(&routes(), false, 1, None).unwrap();
    assert!(matches!(
        host.deploy_with_executor(&routes(), false, 2, None, Some("original")),
        Err(Error::ExecutorChanged)
    ));
}

#[test]
fn restored_compacted_journal_retains_fences_receipts_and_charges() {
    use bee_orchestrator::journal::Usage;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("live");
    let backup = dir.path().join("restored");
    let mut db = open(&path);
    db.deploy_with_executor(&routes(), false, 1, None, Some("test"))
        .unwrap();
    let completed = start(&mut db);
    let other = Event {
        source: "session".into(),
        topic: HUMAN_MESSAGE.into(),
        origin: Origin::Internal,
        id: "second".into(),
        payload: json!({}),
    };
    let pending = db.publish(&other, &routes()).unwrap()[0];
    for id in [completed, pending] {
        db.begin_activation(id, "boot".into(), 77).unwrap();
        db.settle(id, 1, worker()).unwrap();
        db.claim_for(id, &routes()).unwrap();
        db.account(
            id,
            77,
            Usage {
                cpu_usec: 50,
                ..Default::default()
            },
        )
        .unwrap();
        db.close_activation(id, 77, false).unwrap();
    }
    db.settle(completed, 2, Reply::Tool(json!("written")))
        .unwrap();
    db.settle(completed, 3, finish()).unwrap();
    assert_eq!(db.compact(pending).unwrap(), 1);
    Connection::open(&path)
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    drop(db);
    let mut db = Journal::open_existing(&backup).unwrap();
    db.deploy_with_executor(&routes(), false, 1, None, Some("test"))
        .unwrap();
    assert_eq!(start(&mut db), completed);
    assert_eq!(db.publish(&other, &routes()).unwrap(), [pending]);
    assert_eq!(db.receipt(completed, 2).unwrap(), Some(json!("written")));
    assert!(matches!(
        db.claim_for(pending, &routes()),
        Err(Error::Uncertain)
    ));
    for id in [completed, pending] {
        assert_eq!(db.timeline(id).unwrap()["usage"]["cpu_usec"], 50);
    }
    db.reconcile(pending, 2, json!("verified")).unwrap();
    assert!(db.reconcile(pending, 2, json!("again")).is_err());
    db.settle(pending, 3, finish()).unwrap();
    assert_eq!(db.compact(pending).unwrap(), 1);
    assert_eq!(db.receipt(pending, 2).unwrap(), Some(json!("verified")));
}

#[test]
#[ignore = "measures WAL contention and storage growth on the local filesystem"]
fn sustained_journal_load() {
    use std::{
        sync::{Arc, Barrier},
        time::Instant,
    };
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("queue");
    std::fs::File::create(&path).unwrap();
    let mut db = Journal::open_existing(&path).unwrap();
    let bytes = || {
        std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum::<u64>()
    };
    let before = bytes();
    let gate = Arc::new(Barrier::new(4));
    let started = Instant::now();
    let writers: Vec<_> = (0..4)
        .map(|n| {
            let mut db = Journal::open_existing(&path).unwrap();
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.wait();
                let mut retries = 0;
                let mut times = vec![];
                for i in 0..512 {
                    let event = Event {
                        source: "session".into(),
                        topic: HUMAN_MESSAGE.into(),
                        origin: Origin::Internal,
                        id: format!("{n}-{i}"),
                        payload: json!({"event":i}),
                    };
                    let now = Instant::now();
                    loop {
                        match db.publish(&event, &routes()) {
                            Ok(ids) => {
                                assert_eq!(ids.len(), 1);
                                break;
                            }
                            Err(e) if e.is_busy() && retries < 100 => retries += 1,
                            Err(e) => panic!("{e}"),
                        }
                    }
                    times.push(now.elapsed().as_micros());
                }
                (retries, times)
            })
        })
        .collect();
    let mut times = vec![];
    let mut retries = 0;
    for h in writers {
        let (r, t) = h.join().unwrap();
        times.extend(t);
        retries += r;
    }
    times.sort();
    let count = || {
        Connection::open(&path)
            .unwrap()
            .query_row("SELECT count(*) FROM orch_queue", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(count(), 2048);
    eprintln!("queued={} admission_ms={} retries={retries} p95_us={} max_us={} initial_bytes={before} queued_bytes={}",count(),started.elapsed().as_millis(),times[times.len()*95/100],times.last().unwrap(),bytes());
    let drain = Instant::now();
    for id in 1..=2048 {
        db.settle(id, 1, finish()).unwrap();
    }
    assert_eq!(count(), 0);
    let settled = bytes();
    while db.compact(2048).unwrap() > 0 {}
    eprintln!(
        "drained={} drain_and_compact_ms={} settled_bytes={settled} compacted_bytes={}",
        count(),
        drain.elapsed().as_millis(),
        bytes()
    );
}

#[test]
fn tick_error_cannot_dead_letter_a_live_workflow_handoff() {
    use bee_orchestrator::journal::triggers::{DeadLetterEntry, DeliveryReceipt, WorkflowHandoff};
    let mut db = Journal::in_memory().unwrap();
    db.install_target_receipts().unwrap();
    db.initialize_trigger(&Default::default(), Default::default(), |_| Ok(()))
        .unwrap();
    let event = DeadLetterEntry {
        timestamp_unix: 1,
        trigger: "demo".into(),
        event_name: Some("push".into()),
        reason: "tick_error".into(),
        error: None,
        dedup_key: None,
        event_payload: Some(json!(1)),
        probe_payload: None,
    };
    let handoff = WorkflowHandoff {
        run: "work".into(),
        success: Default::default(),
        context: json!({}),
    };
    db.claim_wake(
        Some("event"),
        &Default::default(),
        1,
        Some(&event),
        Some(&handoff),
    )
    .unwrap();
    assert!(db
        .fail_tick(Some("event"), 1, Some(&event))
        .unwrap()
        .is_none());
    assert!(db.dead_letter(Some("event"), &event).is_err());
    assert!(db.recent_dead_letters(10).unwrap().entries.is_empty());
    assert_eq!(
        db.delivery_receipt("event").unwrap(),
        Some(DeliveryReceipt::WakeStarted)
    );
    assert_eq!(db.workflow_handoff().unwrap().unwrap().run, "work");
}

struct LargeReply;
#[async_trait::async_trait]
impl bee_orchestrator::subscriptions::EffectHost for LargeReply {
    async fn evaluate(&mut self, _: bee_script::Request) -> Result<Response, String> {
        Ok(proposal("write", json!({})))
    }
    async fn tool(
        &mut self,
        _: &bee_orchestrator::conversation::ToolCall,
    ) -> Result<serde_json::Value, String> {
        Ok(json!("x".repeat(bee_script::MAX_OUTPUT_BYTES)))
    }
}

#[tokio::test]
async fn oversized_tool_outcome_stays_claimed_for_reconciliation() {
    use bee_orchestrator::subscriptions::{RuntimeError, Subscriptions};
    let mut db = Journal::in_memory().unwrap();
    let id = start(&mut db);
    let rt = Subscriptions::new(db, routes().into());
    assert!(
        matches!(rt.drive(id,None,&mut LargeReply).await,Err(RuntimeError::Uncertain{run,..}) if run==id)
    );
    assert_eq!(rt.timeline(id).await.unwrap()["status"], "uncertain");
}

#[tokio::test]
async fn unsupported_parallel_host_settles_the_run() {
    use bee_orchestrator::subscriptions::{RuntimeError, Subscriptions};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let (routes, id) = parallel_start(&path, false);
    let rt = Subscriptions::new(open(&path), routes.into());
    assert!(matches!(
        rt.drive(id, None, &mut LargeReply).await,
        Err(RuntimeError::Failed(_))
    ));
    assert_eq!(rt.timeline(id).await.unwrap()["status"], "failed");
}

#[test]
fn activation_accounting_retries_contention_without_double_charging() {
    use bee_orchestrator::journal::Usage;
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy");
    let conn = Connection::open(&path).unwrap();
    conn.busy_timeout(Duration::ZERO).unwrap();
    let mut db = Journal::new(conn).unwrap();
    db.deploy_with_executor(&routes(), false, 1, None, Some("enforced"))
        .unwrap();
    let id = start(&mut db);
    for step in 0..3 {
        let lock = Connection::open(&path).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            lock.execute_batch("COMMIT").unwrap();
        });
        match step {
            0 => db.begin_activation(id, "boot".into(), 1),
            1 => db.account(
                id,
                1,
                Usage {
                    cpu_usec: 42,
                    ..Default::default()
                },
            ),
            _ => db.close_activation(id, 1, false),
        }
        .unwrap();
        release.join().unwrap();
    }
    assert!(db.open_activations().unwrap().is_empty());
    let usage = &db.timeline(id).unwrap()["usage"];
    assert_eq!(usage["activations"], 1);
    assert_eq!(usage["cpu_usec"], 42);
}

#[tokio::test]
async fn writer_outlasting_short_retries_does_not_strand_activation() {
    use bee_orchestrator::{journal::Usage, subscriptions::Subscriptions};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let conn = Connection::open(&path).unwrap();
    conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    let mut db = Journal::new(conn).unwrap();
    db.deploy_with_executor(&routes(), false, 1, None, Some("test"))
        .unwrap();
    let id = start(&mut db);
    db.begin_activation(id, "boot".into(), 123).unwrap();
    let runtime = Subscriptions::new(db, routes().into());
    let lock = Connection::open(&path).unwrap();
    for close in [false, true] {
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        let work = async {
            if close {
                runtime.close_activation(id, 123).await
            } else {
                runtime.account(id, 123, Usage::default()).await
            }
        };
        tokio::pin!(work);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), &mut work)
                .await
                .is_err()
        );
        lock.execute_batch("COMMIT").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), work)
            .await
            .unwrap()
            .unwrap();
    }
    assert!(open(&path).open_activations().unwrap().is_empty());
    assert_eq!(
        runtime.timeline(id).await.unwrap()["usage"]["activations"],
        1
    );
}
