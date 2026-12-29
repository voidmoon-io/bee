use bee_orchestrator::{
    conversation::{
        Conversation, Model, ModelError, StreamEvent, ToolCall, ToolSchema, Turn, Usage,
    },
    execution::{self, Command, Ingress, Operation, Status, Submission},
    spend::{Pricing, SpendCap},
};
use futures_util::StreamExt;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone)]
struct Catalog;
impl Pricing for Catalog {
    fn cost(_: &str, _: &Usage) -> Option<f64> {
        None
    }
}
#[derive(Default)]
struct Provider(AtomicUsize);
#[async_trait::async_trait]
impl Model for Provider {
    fn id(&self) -> &str {
        "local"
    }
    async fn complete(&self, _: &Conversation, _: &[ToolSchema]) -> Result<Turn, ModelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut t = Turn::text("done");
        t.usage = Some(Usage {
            input_tokens: 4,
            ..Usage::default()
        });
        Ok(t)
    }
}
#[tokio::test]
async fn nested_tool_calls_bill_shared_ancestors_once_and_refuse_the_next_request() {
    let provider = Provider::default();
    let convo = Conversation::new("private", "private");
    let root = SpendCap::<Catalog>::with_unpriced_limit(10., 4);
    let a = SpendCap::child_of(&root, 5.);
    let b = SpendCap::child_of(&root, 5.);
    let child = SpendCap::child_of_all(vec![a.clone(), b.clone()], 3.);
    let bus = Ingress::default();
    let mut rx = bus.subscribe();
    let mut submit = Submission::new(Command::Human, "session");
    submit.request = Some("request".into());
    submit.track(Some(root.clone()));
    let call = ToolCall {
        id: "1".into(),
        name: "ask_model".into(),
        arguments: serde_json::json!({"question":"private"}),
        signature: None,
    };
    bus.bind(submit.run(
        async {
            execution::tool(
                &call,
                execution::metered(
                    Some(child.clone()),
                    execution::complete(
                        bee_orchestrator::execution::Purpose::Secondary,
                        &provider,
                        &convo,
                        &[],
                        None,
                    ),
                ),
                |result| {
                    if result.is_ok() {
                        execution::Outcome::Completed
                    } else {
                        execution::Outcome::Failed
                    }
                },
            )
            .await
            .unwrap();
            assert!(execution::complete(
                bee_orchestrator::execution::Purpose::Secondary,
                &provider,
                &convo,
                &[],
                None
            )
            .await
            .is_err());
        },
        |_| true,
    ))
    .await;
    for cap in [root, a, b, child] {
        assert_eq!(cap.unpriced_tokens(), 4)
    }
    assert_eq!(provider.0.load(Ordering::SeqCst), 1);
    let records: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert_eq!(records.len(), 8);
    for (i, r) in records.iter().enumerate() {
        assert_eq!(r.sequence, i as u64 + 1);
        assert_eq!(r.request.as_deref(), Some("request"));
        assert_eq!(r.run, records[0].run);
        assert!(!format!("{r:?}").contains("private"));
    }
    assert_eq!(records[1].parent, Some(records[0].operation));
    assert_eq!(records[2].parent, Some(records[1].operation));
    assert_eq!(records[3].operation, records[2].operation);
    assert_eq!(records[6].status, Status::Refused);
}
#[tokio::test]
async fn stream_open_and_deltas_do_not_settle_a_model_attempt() {
    let provider = Provider::default();
    let convo = Conversation::new("system", "message");
    let cap = SpendCap::<Catalog>::new(2.);
    let mut submit = Submission::new(Command::Human, "stream");
    submit.track(Some(cap.clone()));
    let bus = Ingress::default();
    let mut rx = bus.subscribe();
    bus.bind(submit.run(
        async {
            let mut s = execution::stream(&provider, &convo, &[]).await.unwrap();
            assert!(matches!(
                s.next().await,
                Some(Ok(StreamEvent::TextDelta(_)))
            ));
            drop(s);
            assert_eq!(cap.unpriced_tokens(), 0);
            let mut s = execution::stream(&provider, &convo, &[]).await.unwrap();
            while s.next().await.is_some() {}
            assert_eq!(cap.unpriced_tokens(), 4);
        },
        |_| true,
    ))
    .await;
    let model: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
        .filter(|r| matches!(r.effect, Operation::Model { .. }))
        .map(|r| r.status)
        .collect();
    assert!(matches!(
        model.as_slice(),
        [
            Status::Requested,
            Status::Interrupted,
            Status::Requested,
            Status::Completed(Some(_))
        ]
    ));
}
#[tokio::test]
async fn cancelled_in_flight_tool_has_one_interrupted_receipt() {
    let bus = Ingress::default();
    let mut rx = bus.subscribe();
    let call = ToolCall {
        id: "a".into(),
        name: "read".into(),
        arguments: serde_json::Value::Null,
        signature: None,
    };
    bus.bind(async {
        let mut future = Box::pin(execution::tool(&call, std::future::pending::<()>(), |_| {
            execution::Outcome::Completed
        }));
        assert!(futures_util::poll!(&mut future).is_pending());
        drop(future);
    })
    .await;
    let open = rx.try_recv().unwrap();
    let closed = rx.try_recv().unwrap();
    assert_eq!(open.operation, closed.operation);
    assert_eq!(closed.status, Status::Interrupted);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn unknown_tool_results_do_not_emit_failure_or_success() {
    let ingress = Ingress::default();
    let mut receipts = ingress.subscribe();
    let call = ToolCall {
        id: "write-1".into(),
        name: "write".into(),
        arguments: serde_json::Value::Null,
        signature: None,
    };
    ingress
        .bind(execution::tool(&call, async {}, |_| {
            execution::Outcome::Uncertain
        }))
        .await;
    assert_eq!(receipts.try_recv().unwrap().status, Status::Requested);
    assert_eq!(receipts.try_recv().unwrap().status, Status::Uncertain);
    assert!(receipts.try_recv().is_err());
}

#[tokio::test]
async fn spawned_summaries_inherit_the_submission_and_settle_before_adoption() {
    let ingress = Ingress::default();
    let mut receipts = ingress.subscribe();
    let cap = SpendCap::<Catalog>::new(1.);
    let mut command = Submission::new(Command::Human, "test");
    command.track(Some(cap.clone()));
    ingress
        .bind(command.run(
            async {
                tokio::spawn(execution::inherit(async {
                    execution::complete(
                        execution::Purpose::Compaction,
                        &Provider::default(),
                        &Conversation::default(),
                        &[],
                        None,
                    )
                    .await
                    .unwrap()
                }))
                .await
                .unwrap();
            },
            |_| true,
        ))
        .await;
    let input = receipts.try_recv().unwrap();
    let child = receipts.try_recv().unwrap();
    assert_eq!(child.parent, Some(input.operation));
    assert_eq!(child.run, input.run);
    assert_eq!(cap.unpriced_tokens(), 4);
}

#[test]
fn queued_children_recheck_every_inherited_limit() {
    use bee_orchestrator::budget::{admit_child, Budget, Exhausted};
    use std::time::{Duration, Instant};
    let early = Instant::now() + Duration::from_secs(30);
    let late = early + Duration::from_secs(30);
    let budget = Budget::new(1, early);
    let caps = [SpendCap::<Catalog>::with_unpriced_limit(1., 2)];
    assert_eq!(admit_child(late, Some(&budget), &caps), Ok(early));
    assert_eq!(
        admit_child(Instant::now(), Some(&budget), &caps),
        Err(Exhausted::Deadline)
    );
    assert!(budget.take_turn());
    assert_eq!(
        admit_child(late, Some(&budget), &caps),
        Err(Exhausted::Turns)
    );
    assert!(matches!(
        admit_child(late, None, &[SpendCap::<Catalog>::new(0.)]),
        Err(Exhausted::Spend(_))
    ));
}

#[tokio::test]
async fn script_receipts_correlate_suspension_and_resume_without_worker_payloads() {
    use bee_script::{Request, Response};
    let bus = Ingress::default();
    let mut rx = bus.subscribe();
    bus.bind(Submission::new(Command::Stages, "stage").run(
        async {
            let start = Request::Start {
                source: "private".into(),
                inputs: serde_json::Value::Null,
                visual: false,
                tools: vec![],
            };
            execution::script(&start, async {
                Ok(Response::Call {
                    name: "private".into(),
                    arguments: serde_json::Value::Null,
                    snapshot: vec![1],
                })
            })
            .await
            .unwrap();
            let resume = Request::Resume {
                snapshot: vec![1],
                result: "private".into(),
                tools: vec![],
            };
            execution::script(&resume, async {
                Ok(Response::Complete {
                    value: "private".into(),
                })
            })
            .await
            .unwrap();
            let _ = execution::script(&resume, async { Err("private".into()) }).await;
        },
        |_| true,
    ))
    .await;
    let root = rx.try_recv().unwrap();
    let mut statuses = vec![];
    while let Ok(r) = rx.try_recv() {
        if let Operation::Script { resume } = r.effect {
            assert_eq!(r.parent, Some(root.operation));
            assert!(!format!("{r:?}").contains("private"));
            statuses.push((resume, r.status));
        }
    }
    assert_eq!(
        statuses,
        vec![
            (false, Status::Requested),
            (false, Status::Waiting),
            (true, Status::Requested),
            (true, Status::Completed(None)),
            (true, Status::Requested),
            (true, Status::Failed)
        ]
    );
}
