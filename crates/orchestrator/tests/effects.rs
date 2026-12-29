use bee_orchestrator::{
    effects::{drive, Action, Driver, Stop},
    Effect, Reply,
};
use bee_script::{ProposedCall, Request, Response};
use serde_json::json;

fn call() -> ProposedCall {
    ProposedCall {
        name: "write".into(),
        arguments: json!({"key": "a"}),
    }
}

// Simulate a resumed run. The host owns both the sequence and the tool ordinal.
#[derive(Default)]
struct Host {
    trace: Vec<&'static str>,
    fail_at: Option<&'static str>,
}

impl Host {
    fn record(&mut self, step: &'static str) -> Result<(), &'static str> {
        self.trace.push(step);
        if self.fail_at == Some(step) {
            Err(step)
        } else {
            Ok(())
        }
    }
}

impl Driver for Host {
    type Error = &'static str;

    async fn next(&mut self, previous: Option<(u64, Reply)>) -> Result<(u64, Effect), Self::Error> {
        match previous {
            None if self.trace.is_empty() => {
                self.record("claim")?;
                Ok((
                    17,
                    Effect::Evaluate(Request::Resume {
                        snapshot: vec![8],
                        result: json!(true),
                        tools: vec!["write".into()],
                    }),
                ))
            }
            Some((17, Reply::Worker(Response::Batch { calls, snapshot }))) => {
                self.record("accept worker")?;
                assert_eq!(calls, [call()]);
                assert_eq!(snapshot, [9]);
                Ok((
                    21,
                    Effect::Tool {
                        ordinal: 4,
                        call: call(),
                    },
                ))
            }
            Some((21, Reply::Tool(value))) => {
                self.record("accept tool")?;
                Ok((22, Effect::Complete(value)))
            }
            _ => panic!("unexpected or uncorrelated reply"),
        }
    }

    async fn perform(&mut self, sequence: u64, action: Action) -> Result<Reply, Self::Error> {
        match (sequence, action) {
            (
                17,
                Action::Evaluate(Request::Resume {
                    snapshot,
                    result,
                    tools,
                }),
            ) => {
                self.record("evaluate")?;
                assert_eq!(snapshot, [8]);
                assert_eq!(result, json!(true));
                assert_eq!(tools, ["write"]);
                Ok(Reply::Worker(Response::Batch {
                    calls: vec![call()],
                    snapshot: vec![9],
                }))
            }
            (
                21,
                Action::Tool {
                    ordinal: 4,
                    call: proposed,
                },
            ) => {
                self.record("write")?;
                assert_eq!(proposed, call());
                Ok(Reply::Tool(json!({"written": 1})))
            }
            _ => panic!("unexpected action or sequence"),
        }
    }
}

const ORDER: [&str; 5] = ["claim", "evaluate", "accept worker", "write", "accept tool"];

#[tokio::test]
async fn accepts_each_correlated_reply_before_the_next_action() {
    let mut host = Host::default();
    assert!(matches!(drive(&mut host).await, Ok(Stop::Complete(v)) if v == json!({"written": 1})));
    assert_eq!(host.trace, ORDER);
}

#[tokio::test]
async fn failure_at_any_boundary_stops_without_replaying_or_fabricating_a_reply() {
    for (index, step) in ORDER.into_iter().enumerate() {
        let mut host = Host {
            fail_at: Some(step),
            ..Host::default()
        };
        assert!(matches!(drive(&mut host).await, Err(error) if error == step));
        assert_eq!(host.trace, ORDER[..=index]);
    }
}

struct Parked(Option<Effect>);

impl Driver for Parked {
    type Error = std::convert::Infallible;

    async fn next(&mut self, previous: Option<(u64, Reply)>) -> Result<(u64, Effect), Self::Error> {
        assert!(previous.is_none());
        Ok((42, self.0.take().expect("polled again after stopping")))
    }

    async fn perform(&mut self, _: u64, _: Action) -> Result<Reply, Self::Error> {
        panic!("stopped runs cannot dispatch actions")
    }
}

async fn stopped(effect: Effect) -> Stop {
    drive(&mut Parked(Some(effect))).await.unwrap()
}

#[tokio::test]
async fn terminal_and_waiting_states_return_immediately_with_their_payloads() {
    assert!(
        matches!(stopped(Effect::Complete(json!(3))).await, Stop::Complete(v) if v == json!(3))
    );
    assert!(
        matches!(stopped(Effect::Failed("denied".into())).await, Stop::Failed(reason) if reason == "denied")
    );
    assert!(matches!(stopped(Effect::Cancelled).await, Stop::Cancelled));
    assert!(matches!(
        stopped(Effect::SleepUntil { unix: 73 }).await,
        Stop::Sleeping(73)
    ));
    for id in [None, Some("call-2".to_owned())] {
        let effect = Effect::Wait {
            topic: "response".into(),
            call_id: id.clone(),
        };
        assert!(
            matches!(stopped(effect).await, Stop::Waiting { topic, call_id } if topic == "response" && call_id == id)
        );
    }
}
