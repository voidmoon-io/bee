use bee_orchestrator::*;
use bee_script::{psychoscript::evaluate, ProposedCall, Response};
use serde_json::json;

fn event(origin: Origin) -> Event {
    Event {
        source: "inbox".into(),
        topic: HUMAN_MESSAGE.into(),
        origin,
        id: "1".into(),
        payload: json!({"text":"hi"}),
    }
}
fn workflow() -> Workflow {
    Workflow {
        source: r#"
            const [a,b] = await Promise.all([
                tools.read_file({path:inputs.envelope.payload.text}),
                tools.read_file({path:"b"})
            ]);
            return [a,b];
        "#
        .into(),
        tools: vec!["read_file".into()],
        max_calls: 2,
        children: Default::default(),
        max_evaluations: 2,
    }
}
fn worker(run: &Run) -> Reply {
    let Effect::Evaluate(request) = run.effect().unwrap() else {
        panic!("expected worker")
    };
    Reply::Worker(evaluate(request.clone()).unwrap())
}

#[test]
fn restored_batch_resumes_in_order_without_replaying_the_prefix() {
    let mut run = workflow()
        .start(event(Origin::Internal), Default::default())
        .unwrap();
    run.advance(1, worker(&run)).unwrap();
    assert!(
        matches!(run.effect().unwrap(),Effect::Tool{ordinal:1,call} if call.arguments["path"]=="hi")
    );
    run.advance(2, Reply::Tool(json!([1, 2]))).unwrap();
    let mut run: Run = serde_json::from_slice(&serde_json::to_vec(&run).unwrap()).unwrap();
    assert!(matches!(
        run.advance(2, Reply::Tool(json!(42))),
        Err(Error::Stale)
    ));
    assert!(
        matches!(run.effect().unwrap(),Effect::Tool{ordinal:2,call} if call.arguments["path"]=="b")
    );
    run.advance(3, Reply::Tool(json!(3))).unwrap();
    run.advance(4, worker(&run)).unwrap();
    assert!(matches!(run.effect().unwrap(),Effect::Complete(v) if v==&json!([[1,2],3])));
    assert_eq!((run.calls(), run.evaluations()), (2, 2));
}

#[test]
fn invalid_suffix_denies_every_effect_and_budgets_are_reserved_before_dispatch() {
    let mut run = workflow()
        .start(event(Origin::Internal), Default::default())
        .unwrap();
    let calls = ["read_file", "write_file"].map(|name| ProposedCall {
        name: name.into(),
        arguments: json!({}),
    });
    assert!(matches!(
        run.advance(
            1,
            Reply::Worker(Response::Batch {
                calls: calls.into(),
                snapshot: vec![1]
            })
        ),
        Err(Error::Denied(_))
    ));
    assert_eq!(run.calls(), 0);
    assert_eq!(run.sequence(), 1);
    for (calls, runs) in [(1, 2), (2, 1)] {
        let mut spec = workflow();
        spec.max_calls = calls;
        spec.max_evaluations = runs;
        let mut run = spec.start(event(Origin::Push), Default::default()).unwrap();
        assert!(matches!(
            run.advance(1, worker(&run)),
            Err(Error::Calls(1) | Error::Evaluations(1))
        ));
        assert_eq!(run.calls(), 0);
    }
}

#[test]
fn cancellation_fences_late_worker_results() {
    let mut run = workflow()
        .start(event(Origin::Internal), Default::default())
        .unwrap();
    run.cancel();
    assert!(matches!(
        run.advance(1, Reply::Worker(Response::Complete { value: json!(1) })),
        Err(Error::Stale)
    ));
    assert!(matches!(run.effect().unwrap(), Effect::Cancelled));
}

#[cfg(feature = "sqlite")]
mod durable {
    use super::*;
    use bee_orchestrator::journal::{Error as JournalError, Journal};
    use rusqlite::Connection;
    fn routes(origin: Origin) -> Vec<Subscription> {
        vec![Subscription {
            recovery: None,
            signals: vec![],
            name: "triage".into(),
            origin,
            source: "inbox".into(),
            topic: HUMAN_MESSAGE.into(),
            workflow: workflow(),
        }]
    }
    #[test]
    fn script_timer_is_durable_fenced_and_cancellable() {
        use crate::{clock::ManualClock, schedule::Next};
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::at_unix_secs(99);
        let open = || {
            Journal::with_clock(
                Connection::open(dir.path().join("timers.db")).unwrap(),
                clock.shared(),
            )
            .unwrap()
        };
        let mut routes = routes(Origin::Internal);
        routes[0].workflow.tools = vec![SLEEP_UNTIL.into()];
        routes[0].workflow.source =
            "const t = await tools.sleep_until({unix:100}); return t.unix;".into();
        let mut db = open();
        let mut start = event(Origin::Internal);
        let mut schedule = |e: &Event| {
            let id = db.publish(e, &routes).unwrap()[0];
            db.settle(id, 1, worker(&db.inspect(id).unwrap())).unwrap();
            id
        };
        let id = schedule(&start);
        start.id = "2".into();
        let cancel = schedule(&start);
        drop(db);
        let mut db = open();
        assert!(matches!(db.next().unwrap(), Next::At(100)));
        assert!(matches!(
            db.claim_for(id, &routes).unwrap().effect,
            Effect::SleepUntil { unix: 100 }
        ));
        assert!(matches!(
            db.settle(id, 2, Reply::Timer(100)),
            Err(JournalError::Stale)
        ));
        db.cancel(cancel).unwrap();
        clock.advance_secs(1);
        assert_eq!(db.pending(0).unwrap(), vec![(id, false)]);
        assert!(matches!(db.claim_for(id, &[]), Err(JournalError::Changed)));
        assert_eq!(db.claim_for(id, &routes).unwrap().sequence, 3);
        drop(db);
        let mut db = open();
        assert_eq!(db.claim_for(id, &routes).unwrap().sequence, 3);
        db.settle(id, 3, worker(&db.inspect(id).unwrap())).unwrap();
        assert!(matches!(db.inspect(id).unwrap().effect(),Ok(Effect::Complete(v)) if v==100));
        assert!(matches!(db.next().unwrap(), Next::Signal));
        assert!(matches!(
            db.claim_for(cancel, &routes).unwrap().effect,
            Effect::Cancelled
        ));
    }
    #[test]
    fn signal_wait_survives_restart_and_also_handles_early_delivery() {
        for early in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let open =
                || Journal::new(Connection::open(dir.path().join("signals.db")).unwrap()).unwrap();
            let mut db = open();
            let mut routes = routes(Origin::Internal);
            routes[0].signals = vec![TOOL_RESPONSE.into()];
            routes[0].workflow.source=r#"const response = await tools.wait_for_event({topic:"tool::response",call_id:"x"}); return response.payload.content;"#.into();
            let id = db.session_event(&event(Origin::Internal), &routes).unwrap()[0];
            let mut other = event(Origin::Internal);
            other.id = "2".into();
            other.topic = TOOL_RESPONSE.into();
            other.payload = json!({"call_id":"y"});
            let mut answer = other.clone();
            answer.id = "3".into();
            answer.payload = json!({"call_id":"x","content":"observed"});
            let reply = worker(&db.inspect(id).unwrap());
            if early {
                db.session_event(&other, &routes).unwrap();
                assert!(db.session_event(&answer, &routes).unwrap().is_empty());
            }
            db.settle(id, 1, reply).unwrap();
            drop(db);
            let mut db = open();
            if !early {
                assert!(db.pending(0).unwrap().is_empty());
                assert!(matches!(
                    db.claim_for(id, &routes).unwrap().effect,
                    Effect::Wait { .. }
                ));
                assert!(db.session_event(&other, &routes).unwrap().is_empty());
                let mut forged = answer.clone();
                forged.origin = Origin::Push;
                assert!(db.publish(&forged, &routes).unwrap().is_empty());
                assert_eq!(db.session_event(&answer, &routes).unwrap(), vec![id]);
            }
            assert_eq!(db.pending(0).unwrap(), vec![(id, false)]);
            db.settle(id, 3, worker(&db.inspect(id).unwrap())).unwrap();
            assert!(
                matches!(db.inspect(id).unwrap().effect(),Ok(Effect::Complete(v)) if v=="observed")
            );
        }
    }

    #[test]
    fn cancelled_wait_does_not_consume_the_next_signal() {
        let mut db = Journal::new(Connection::open_in_memory().unwrap()).unwrap();
        let mut routes = routes(Origin::Internal);
        routes[0].signals = vec![ASSISTANT_MESSAGE.into()];
        routes[0].workflow.source =
            "return await tools.wait_for_event({topic:'assistant::message'});".into();
        let id = db.session_event(&event(Origin::Internal), &routes).unwrap()[0];
        db.settle(id, 1, worker(&db.inspect(id).unwrap())).unwrap();
        db.cancel(id).unwrap();
        let mut next = event(Origin::Internal);
        next.id = "2".into();
        next.topic = ASSISTANT_MESSAGE.into();
        assert!(db.session_event(&next, &routes).unwrap().is_empty());
        assert!(matches!(
            db.inspect(id).unwrap().effect(),
            Ok(Effect::Cancelled)
        ));
    }
    #[test]
    fn session_offsets_require_contiguous_admission_and_skip_unsubscribed_payloads() {
        let mut db = Journal::new(Connection::open_in_memory().unwrap()).unwrap();
        let routes = routes(Origin::Internal);
        let mut input = event(Origin::Internal);
        input.id = "2".into();
        assert!(matches!(
            db.session_event(&input, &routes),
            Err(JournalError::Stale)
        ));
        assert_eq!(db.session_position("inbox").unwrap(), 0);
        let mut unrelated = event(Origin::Internal);
        unrelated.topic = ASSISTANT_MESSAGE.into();
        assert!(db.session_event(&unrelated, &routes).unwrap().is_empty());
        assert_eq!(db.session_event(&input, &routes).unwrap().len(), 1);
        assert_eq!(db.session_position("inbox").unwrap(), 2);
        assert!(matches!(
            db.session_event(&input, &routes),
            Err(JournalError::Stale)
        ));
    }
    #[test]
    fn fanout_is_atomic_and_changed_workflows_cannot_claim_pending_calls() {
        let mut db = Journal::new(Connection::open_in_memory().unwrap()).unwrap();
        let mut subscriptions = routes(Origin::Push);
        subscriptions.push(subscriptions[0].clone());
        let input = event(Origin::Push);
        assert!(matches!(
            db.publish(&input, &subscriptions),
            Err(JournalError::Invalid)
        ));
        assert!(db.pending(0).unwrap().is_empty());
        subscriptions[1].name = "report".into();
        let ids = db.publish(&input, &subscriptions).unwrap();
        assert_eq!(ids.len(), 2);
        let id = ids[0];
        db.settle(id, 1, worker(&db.inspect(id).unwrap())).unwrap();
        subscriptions[0].workflow.tools.clear();
        assert!(matches!(
            db.claim_for(id, &subscriptions),
            Err(JournalError::Changed)
        ));
        assert_eq!(db.pending(0).unwrap(), vec![(id, false), (ids[1], false)]);
    }

    #[test]
    fn admission_is_idempotent_and_an_external_producer_cannot_target_internal_routes() {
        let mut db = Journal::new(Connection::open_in_memory().unwrap()).unwrap();
        let mut input = event(Origin::Push);
        let routes = routes(Origin::Internal);
        assert!(db.publish(&input, &routes).unwrap().is_empty());
        input.origin = Origin::Internal;
        let ids = db.publish(&input, &routes).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(db.publish(&input, &[]).unwrap(), ids);
        input.payload = json!({"changed":true});
        assert!(matches!(
            db.publish(&input, &routes),
            Err(JournalError::Conflict)
        ));
    }
    #[test]
    fn poll_page_and_cursor_roll_back_together() {
        let mut db = Journal::new(Connection::open_in_memory().unwrap()).unwrap();
        let input = event(Origin::Poll);
        let mut changed = input.clone();
        changed.topic = "other".into();
        let routes = routes(Origin::Poll);
        assert!(matches!(
            db.poll("inbox", None, "a", &[input.clone(), changed], &routes),
            Err(JournalError::Conflict)
        ));
        assert_eq!(db.cursor("inbox").unwrap(), None);
        assert!(db.pending(0).unwrap().is_empty());
        assert_eq!(
            db.poll("inbox", None, "a", &[input], &routes)
                .unwrap()
                .len(),
            1
        );
        assert!(matches!(
            db.poll("inbox", None, "b", &[], &routes),
            Err(JournalError::Stale)
        ));
        assert_eq!(db.cursor("inbox").unwrap().as_deref(), Some("a"));
    }
    #[test]
    fn lost_tool_reply_requires_reconciliation_and_concurrent_settlement_has_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let open =
            || Journal::new(Connection::open(dir.path().join("events.db")).unwrap()).unwrap();
        let mut db = open();
        let id = db
            .publish(&event(Origin::Internal), &routes(Origin::Internal))
            .unwrap()[0];
        let mut concurrent = open();
        let result = worker(&db.inspect(id).unwrap());
        let stale = worker(&concurrent.inspect(id).unwrap());
        db.settle(id, 1, result).unwrap();
        assert!(matches!(
            concurrent.settle(id, 1, stale),
            Err(JournalError::Stale)
        ));
        assert_eq!(
            db.claim_for(id, &routes(Origin::Internal))
                .unwrap()
                .sequence,
            2
        );
        assert!(matches!(
            concurrent.claim_for(id, &routes(Origin::Internal)),
            Err(JournalError::Uncertain)
        ));
        drop(db);
        drop(concurrent);
        let mut db = open();
        assert_eq!(db.pending(0).unwrap(), vec![(id, true)]);
        assert!(matches!(
            db.claim_for(id, &routes(Origin::Internal)),
            Err(JournalError::Uncertain)
        ));
        assert!(matches!(db.cancel(id), Err(JournalError::Uncertain)));
        db.settle(id, 2, Reply::Tool(json!("verified"))).unwrap();
        assert_eq!(db.receipt(id, 2).unwrap(), Some(json!("verified")));
        assert_eq!(
            db.claim_for(id, &routes(Origin::Internal))
                .unwrap()
                .sequence,
            3
        );
        db.settle(id, 3, Reply::Tool(json!(null))).unwrap();
        db.settle(id, 4, worker(&db.inspect(id).unwrap())).unwrap();
        assert!(db.pending(0).unwrap().is_empty());
        assert!(
            matches!(db.inspect(id).unwrap().effect(),Ok(Effect::Complete(v)) if v==&json!(["verified",null]))
        );
    }
}
