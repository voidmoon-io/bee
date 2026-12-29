//! A trusted, bundled script and a single local effect. Application scripts
//! instead run in the sandboxed worker through bee::orchestration::Runtime.
use bee_orchestrator::{
    journal::Journal, Effect, Event, Origin, Reply, Subscription, Workflow, HUMAN_MESSAGE,
};
use bee_script::psychoscript::evaluate;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut db = Journal::new(rusqlite::Connection::open_in_memory()?)?;
    let routes = [Subscription {
        recovery: None,
        signals: vec![],
        name: "summary".into(),
        source: "demo".into(),
        topic: HUMAN_MESSAGE.into(),
        origin: Origin::Internal,
        workflow: Workflow {
            source: include_str!("summary.ts").into(),
            tools: vec!["word_count".into()],
            max_calls: 1,
            children: Default::default(),
            max_evaluations: 2,
        },
    }];
    let event = Event {
        source: "demo".into(),
        origin: Origin::Internal,
        id: "1".into(),
        topic: HUMAN_MESSAGE.into(),
        payload: json!({"text":"please summarize these notes"}),
    };
    let ids = db.session_event(&event, &routes)?;
    for id in ids {
        loop {
            let step = db.claim_for(id, &routes)?;
            let reply = match step.effect {
                Effect::Evaluate(request) => Reply::Worker(evaluate(request)?),
                Effect::Tool { call, .. } if call.name == "word_count" => {
                    let text = call.arguments["text"].as_str().ok_or("expected text")?;
                    Reply::Tool(json!(text.split_whitespace().count()))
                }
                Effect::Complete(result) => {
                    println!("{result}");
                    break;
                }
                Effect::Failed(reason) => return Err(reason.into()),
                _ => return Err("unexpected effect".into()),
            };
            db.settle(id, step.sequence, reply)?;
        }
    }
    Ok(())
}
