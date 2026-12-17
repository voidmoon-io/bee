//! Line-delimited JSON adapter for the paired experiment in run.py.
//! The driver supplies model responses and checks. Bee owns retries and termination.
use bee::provider::{mock_model::MockModel, Message, ToolCall, ToolSchema, Turn};
use bee::sandbox::Sandbox;
use bee::scenario::Scenario;
use bee::tools::{finish::Finish, registry_for, Tool, ToolResult};
use bee::{run_loop, EpisodeStatus, LoopOptions};
use serde_json::{json, Value};

fn receive() -> Value {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    serde_json::from_str(&line).expect("driver disconnected")
}

struct Submit;
#[async_trait::async_trait]
impl Tool for Submit {
    fn name(&self) -> &'static str {
        "finish"
    }
    fn schema(&self) -> ToolSchema {
        let mut schema = Finish.schema();
        schema.parameters["properties"]["files"] = json!({"type":"object"});
        schema
    }
    async fn call(&self, args: Value, sandbox: &Sandbox) -> ToolResult {
        println!("{}", json!({"check":args["files"]}));
        let decision = receive();
        if let Some(feedback) = decision["retry"].as_str() {
            return ToolResult::error(feedback).with_data(decision);
        }
        if decision["accept"] == true {
            Finish.call(args, sandbox).await.with_data(decision)
        } else {
            ToolResult::error("Checks still failing").with_data(decision)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let task = receive();
    let scenario: Scenario = serde_json::from_value(json!({
        "id":"multifile","policy_path":"/dev/null","task":task,
        "system_prompt":"Submit complete files.","tools":["finish"],
        "turn_limit":2,"timeout_secs":180
    }))
    .unwrap();
    let model = MockModel::from_fn(|conversation| {
        let feedback = match conversation.messages.last().unwrap() {
            Message::User { text, .. } => json!({"initial":text}),
            Message::ToolResult { content, .. } => json!({"feedback":content}),
            _ => panic!("unexpected message"),
        };
        println!("{feedback}");
        let files = receive();
        Turn::calls(vec![ToolCall {
            id: format!("submit-{}", conversation.messages.len()),
            name: "finish".into(),
            arguments: json!({"outcome":"completed","summary":"Submitted files","files":files}),
            signature: None,
        }])
    });
    let mut tools = registry_for(&[], None).with(Box::new(Submit));
    let transcript = run_loop(
        &model,
        &scenario,
        &mut tools,
        &mut Sandbox::host(vec![]),
        &LoopOptions::default(),
    )
    .await;
    println!(
        "{}",
        json!({"completed":matches!(transcript.status,EpisodeStatus::Finished{..}),
        "turns":transcript.turns.len(),"status":format!("{:?}",transcript.status)})
    );
}
