use bee_orchestrator::{
    execution::{Ingress, Operation, Status},
    hooks::{dispatch, dispatch_bounded, Enforcement, Flow, GrantDelta, StepEvent, StepEventKind},
};

struct Rule(Option<Flow>);
#[async_trait::async_trait]
impl Enforcement for Rule {
    type Result = ();
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::TurnStart
    }
    async fn on_event(&self, _: &StepEvent<'_, ()>) -> Flow {
        match &self.0 {
            Some(flow) => flow.clone(),
            None => std::future::pending().await,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn enforcement_receipts_distinguish_refusal_from_interruption() {
    let bus = Ingress::default();
    let mut receipts = bus.subscribe();
    let event = StepEvent::TurnStart { turn: 1 };
    let grant = Rule(Some(Flow::Escalate(GrantDelta {
        tools: vec!["search".into()],
        ..Default::default()
    })));
    let rules = [
        Rule(Some(Flow::Deny("blocked".into()))),
        grant,
        Rule(Some(Flow::RefreshTools)),
    ];
    let result = bus.bind(dispatch(&rules, &event)).await;
    assert!(result.refresh_tools && result.escalate.is_none());
    assert_eq!(result.deny.as_deref(), Some("blocked"));
    let first = receipts.try_recv().unwrap();
    assert_eq!(
        first.effect,
        Operation::Enforcement(StepEventKind::TurnStart)
    );
    assert_eq!(first.status, Status::Requested);
    let last = receipts.try_recv().unwrap();
    assert_eq!(last.operation, first.operation);
    assert_eq!(last.status, Status::Refused);
    let result = bus
        .bind(dispatch_bounded(
            &[Rule(None)],
            &event,
            std::time::Duration::from_secs(1),
        ))
        .await;
    assert!(result.terminate.is_some());
    assert_eq!(receipts.try_recv().unwrap().status, Status::Requested);
    assert_eq!(receipts.try_recv().unwrap().status, Status::Interrupted);
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use bee_orchestrator::{
        conversation::{
            feed::{Exchange, LiveFeed},
            Message, ToolCall,
        },
        journal::Journal,
        subscriptions::{
            inbox::{WorkflowInbox, WorkflowInboxError},
            EffectHost, Progress, RuntimeError, Subscriptions,
        },
        Event, Origin, Subscription, Workflow, HUMAN_MESSAGE,
    };
    use serde_json::{json, Value};
    #[derive(Default)]
    struct Adapter(usize);
    #[async_trait::async_trait]
    impl EffectHost for Adapter {
        async fn evaluate(
            &mut self,
            request: bee_script::Request,
        ) -> Result<bee_script::Response, String> {
            tokio::task::spawn_blocking(move || bee_script::psychoscript::evaluate(request))
                .await
                .unwrap()
        }
        async fn tool(&mut self, call: &ToolCall) -> Result<Value, String> {
            assert_eq!(call.name, "review");
            self.0 += 1;
            Ok(call.arguments.clone())
        }
    }
    fn human(text: &str) -> Message {
        Message::User {
            text: text.into(),
            attachments: vec![],
        }
    }
    fn review() -> Subscription {
        Subscription {
            origin: Origin::Internal,
            source: "session".into(),
            name: "review".into(),
            topic: HUMAN_MESSAGE.into(),
            recovery: None,
            signals: vec![],
            workflow: Workflow {
                source: "return await tools.review({text:inputs.envelope.payload.text});".into(),
                tools: vec!["review".into()],
                max_calls: 1,
                children: Default::default(),
                max_evaluations: 2,
            },
        }
    }

    #[tokio::test]
    async fn skipped_session_positions_never_admit_versioned_observers() {
        use futures_util::TryStreamExt;
        let mut journal = Journal::in_memory().unwrap();
        let routes = vec![review()];
        journal.deploy(&routes, false, 2, None).unwrap();
        let runtime = Subscriptions::new(journal, routes);
        let messages = [human("cancelled"), human("accepted")];
        runtime
            .catch_up("session", &messages[..1], false, &Default::default())
            .await
            .unwrap();
        runtime
            .catch_up("session", &messages, true, &Default::default())
            .await
            .unwrap();
        let runs: Vec<_> = runtime.ready_observers().try_collect().await.unwrap();
        assert_eq!(runs, [(1, false)]);
        assert_eq!(runtime.timeline(1).await.unwrap()["event"]["id"], "2");
    }

    #[tokio::test]
    async fn ready_scan_crosses_pages_without_repeating_unsettled_runs() {
        use futures_util::TryStreamExt;
        let journal = Journal::new(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
        let runtime = Subscriptions::new(journal, vec![review()]);
        runtime
            .catch_up(
                "session",
                &vec![human("hello"); 257],
                true,
                &Default::default(),
            )
            .await
            .unwrap();
        let ready: Vec<_> = runtime.ready_observers().try_collect().await.unwrap();
        assert_eq!(ready, (1..=257).map(|id| (id, false)).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn interrupted_control_stays_with_its_turn_and_replays_its_receipt() {
        use bee_orchestrator::subscriptions::{
            control::{Boundary, Directive},
            program::Program,
        };
        use futures_util::TryStreamExt;
        let program:Program=serde_json::from_value(json!({"before":[{"name":"guard","effect":"model","script":"return {action:'continue'};"}]})).unwrap();
        let (_, routes) = program.bind(Some("session")).unwrap();
        let journal = Journal::new(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
        let runtime = Subscriptions::new(journal, routes);
        let event = Event {
            origin: Origin::Internal,
            source: "session".into(),
            id: "turn".into(),
            topic: "before::model".into(),
            payload: json!({}),
        };
        let ids = runtime.publish(event.clone()).await.unwrap();
        assert_eq!(runtime.pending(0).await.unwrap(), vec![(ids[0], false)]);
        assert!(runtime
            .ready_observers()
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .is_empty());
        for _ in 0..2 {
            let decision = runtime
                .decide(
                    Boundary::Model,
                    event.clone(),
                    false,
                    None,
                    &mut Adapter::default(),
                )
                .await
                .unwrap();
            assert_eq!(decision, Directive::Continue {});
        }
        assert_eq!(runtime.timeline(ids[0]).await.unwrap()["evaluations"], 1);
    }

    struct PausedReview<'a> {
        started: &'a tokio::sync::Notify,
        resume: &'a tokio::sync::Notify,
        adapter: Adapter,
    }
    #[async_trait::async_trait]
    impl EffectHost for PausedReview<'_> {
        async fn evaluate(
            &mut self,
            request: bee_script::Request,
        ) -> Result<bee_script::Response, String> {
            self.adapter.evaluate(request).await
        }
        async fn tool(&mut self, call: &ToolCall) -> Result<Value, String> {
            self.started.notify_one();
            self.resume.notified().await;
            self.adapter.tool(call).await
        }
    }

    #[tokio::test]
    async fn concurrent_reviews_have_independent_budgets_and_release_capacity_on_drop() {
        use tokio::sync::Notify;
        let journal = Journal::new(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
        let runtime =
            Subscriptions::new(journal, vec![review()]).with_max_running(2.try_into().unwrap());
        let started = Notify::new();
        let resume = Notify::new();
        let paused = || PausedReview {
            started: &started,
            resume: &resume,
            adapter: Adapter::default(),
        };
        let publish = |text: &str| {
            runtime.publish(Event {
                origin: Origin::Internal,
                source: "session".into(),
                topic: HUMAN_MESSAGE.into(),
                id: text.into(),
                payload: json!({"text": text}),
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let a = publish("a").await.unwrap()[0];
            let b = publish("b").await.unwrap()[0];
            let mut first = paused();
            let mut second = paused();
            let mut drive_a = Box::pin(runtime.drive(a, None, &mut first));
            let mut drive_b = Box::pin(runtime.drive(b, None, &mut second));
            for drive in [&mut drive_a, &mut drive_b] {
                tokio::select! {
                    result = drive => panic!("review ended before release {result:?}"),
                    () = started.notified() => {}
                }
            }

            let c = publish("c").await.unwrap()[0];
            let mut third = Adapter::default();
            assert!(matches!(runtime.drive(a, None, &mut third).await, Err(RuntimeError::Busy(id)) if id == a));
            assert!(matches!(runtime.drive(c, None, &mut third).await, Err(RuntimeError::AtCapacity)));
            let waiting = runtime.wait_pending_with(|_| std::future::pending());
            tokio::pin!(waiting);
            assert!(futures_util::poll!(&mut waiting).is_pending());

            // Dropping a claimed mutation wakes the scheduler for reconciliation.
            // The other active claim must remain invisible to the scheduler.
            drop(drive_a);
            assert_eq!(waiting.await.unwrap(), vec![(a, true), (c, false)]);
            assert_eq!(runtime.drive(c, None, &mut third).await.unwrap(), Progress::Complete(json!({"text":"c"})));
            resume.notify_one();
            assert_eq!(drive_b.await.unwrap(), Progress::Complete(json!({"text":"b"})));
            assert_eq!((first.adapter.0, second.adapter.0, third.0), (0, 1, 1));
            assert_eq!(runtime.pending(0).await.unwrap(), vec![(a, true)]);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn only_accepted_live_messages_can_start_observers() {
        let feed = LiveFeed::new("session");
        let activity = feed.activity();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("observer.sqlite");
        let journal = Journal::new(rusqlite::Connection::open(&path).unwrap()).unwrap();
        let runtime = Subscriptions::new(journal, vec![review()]);
        let mut inbox = WorkflowInbox::bind(&feed, &runtime).await.unwrap();
        let mut exchange = Exchange::new(Some(&feed));
        exchange.stage(&human("discard"));
        exchange.rollback();
        assert_eq!(activity.borrow().position, 0);
        exchange.stage(&human("accepted"));
        exchange.commit();
        assert_eq!(activity.borrow().human, 1);
        let lock = rusqlite::Connection::open(&path).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        {
            let admission = inbox.admit_next();
            tokio::pin!(admission);
            assert!(futures_util::poll!(admission).is_pending());
        }
        lock.execute_batch("ROLLBACK").unwrap();
        let runs = tokio::time::timeout(std::time::Duration::from_secs(3), inbox.admit_next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runs.len(), 1);
        let mut adapter = Adapter::default();
        for _ in 0..2 {
            let output = runtime.drive(runs[0], None, &mut adapter).await.unwrap();
            assert_eq!(output, Progress::Complete(json!({"text":"accepted"})));
        }
        assert_eq!(adapter.0, 1);
        for _ in 0..257 {
            exchange.stage(&human("late"));
            exchange.commit();
        }
        assert!(matches!(
            inbox.admit_next().await,
            Err(WorkflowInboxError::Session(_))
        ));
    }

    struct History(
        std::sync::Mutex<(
            bee_orchestrator::subscriptions::inbox::CommittedFeed,
            Vec<Message>,
        )>,
    );
    #[async_trait::async_trait]
    impl bee_orchestrator::subscriptions::inbox::CommittedSource for History {
        type Error = std::io::Error;
        async fn source(&self) -> String {
            "durable".into()
        }
        async fn subscribe(
            &self,
            after: usize,
        ) -> Result<bee_orchestrator::subscriptions::inbox::WorkflowEvents, Self::Error> {
            let state = self.0.lock().unwrap();
            Ok(state.0.subscribe(&state.1, after).unwrap())
        }
    }
    #[tokio::test]
    async fn durable_lag_replays_after_the_admitted_prefix() {
        use bee_orchestrator::subscriptions::inbox::CommittedFeed;
        let history = History(std::sync::Mutex::new((
            CommittedFeed::new("durable".into(), &[]),
            vec![],
        )));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let open = || Journal::new(rusqlite::Connection::open(&path).unwrap()).unwrap();
        let runtime = Subscriptions::new(open(), vec![]);
        let mut inbox = WorkflowInbox::bind(&history, &runtime).await.unwrap();
        let append = |count| {
            let mut state = history.0.lock().unwrap();
            let (feed, messages) = &mut *state;
            messages.extend((0..count).map(|_| human("private")));
            feed.commit(messages);
        };
        append(1);
        assert!(inbox.admit_next().await.unwrap().is_empty());
        append(70);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for _ in 0..70 {
                assert!(inbox.admit_next().await.unwrap().is_empty());
            }
        })
        .await
        .unwrap();
        assert_eq!(open().session_position("durable").unwrap(), 71);
        let db = rusqlite::Connection::open(path).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM orch_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn worker_rotates_across_backlogs_and_preserves_ready_order_within_a_name() {
        use std::{collections::BTreeMap, num::NonZeroUsize};
        let mut journal = Journal::in_memory().unwrap();
        let routes = ["alpha", "beta", "gamma"].map(|name| Subscription {
            name: name.into(),
            topic: name.into(),
            origin: Origin::Push,
            ..review()
        });
        for id in 1..=259 {
            let topic = match id {
                258 => "beta",
                259 => "gamma",
                _ => "alpha",
            };
            journal
                .publish(
                    &Event {
                        origin: Origin::Push,
                        source: "session".into(),
                        id: id.to_string(),
                        topic: topic.into(),
                        payload: json!({}),
                    },
                    &routes,
                )
                .unwrap();
        }
        let runtime = Subscriptions::new(journal, routes.to_vec());
        async fn pick(
            runtime: &Subscriptions,
            cursor: &str,
            active: &BTreeMap<i64, String>,
            cap: usize,
        ) -> i64 {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                runtime.wait_for_observer(cursor, active, NonZeroUsize::new(cap).unwrap(), |_| {
                    std::future::pending()
                }),
            )
            .await
            .unwrap()
            .unwrap()
            .0
        }
        let empty = BTreeMap::new();
        assert_eq!(pick(&runtime, "", &empty, 1).await, 1);
        assert_eq!(pick(&runtime, "alpha", &empty, 1).await, 258);
        assert_eq!(pick(&runtime, "beta", &empty, 1).await, 259);
        let active = BTreeMap::from([(1, "alpha".to_string())]);
        assert_eq!(pick(&runtime, "gamma", &active, 1).await, 258);
        assert_eq!(pick(&runtime, "gamma", &active, 2).await, 2);
        runtime.pause(2).await.unwrap();
        assert_eq!(pick(&runtime, "gamma", &active, 2).await, 3);
    }
}
