//! End-to-end integration tests for Phase 3: host-budgeted RLM sub-inference (`infer` /
//! `infer_map`), prefix sharing, cache-read discounting, contract validation + 1-shot repair,
//! partial-result observations, and `codemode` acting as a zero-ambient RLM root.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bee::inference::{InferenceBudget, FRAME_SYSTEM_PROMPT};
use bee::provider::{
    Conversation, Message, Model, ModelError, Provenance, ToolCall, ToolChoice, ToolSchema, Turn,
    Usage,
};
use bee::sandbox::Sandbox;
use bee::tools::{ToolDeps, ToolRegistry};
use serde_json::{json, Value};

#[derive(Clone)]
struct SeenCall {
    convo: Conversation,
    tools: Vec<ToolSchema>,
    choice: Option<ToolChoice>,
}

type Responder = Arc<dyn Fn(&Conversation, usize) -> Result<Turn, ModelError> + Send + Sync>;

struct ClosureModel {
    id: String,
    seen: Arc<Mutex<Vec<SeenCall>>>,
    responder: Responder,
}

impl ClosureModel {
    fn new(
        id: &str,
        responder: impl Fn(&Conversation, usize) -> Result<Turn, ModelError> + Send + Sync + 'static,
    ) -> (Arc<Self>, Arc<Mutex<Vec<SeenCall>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let model = Arc::new(Self {
            id: id.into(),
            seen: Arc::clone(&seen),
            responder: Arc::new(responder),
        });
        (model, seen)
    }
}

#[async_trait]
impl Model for ClosureModel {
    fn id(&self) -> &str {
        &self.id
    }

    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.complete_with_choice(convo, tools, None).await
    }

    async fn complete_with_choice(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        choice: Option<&ToolChoice>,
    ) -> Result<Turn, ModelError> {
        let idx = {
            let mut guard = self.seen.lock().unwrap();
            let idx = guard.len();
            guard.push(SeenCall {
                convo: convo.clone(),
                tools: tools.to_vec(),
                choice: choice.cloned(),
            });
            idx
        };
        (self.responder)(convo, idx)
    }
}

fn registry_with(names: &[&str], deps: ToolDeps) -> ToolRegistry {
    let mut reg = ToolRegistry::with_deps(Arc::new(deps));
    for name in names {
        reg.register(name).unwrap();
    }
    reg
}

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: format!("tc-{name}"),
        name: name.into(),
        arguments,
        signature: None,
    }
}

#[tokio::test]
async fn infer_validates_contract_and_performs_one_shot_repair() {
    let (model, seen) = ClosureModel::new("mock/fast", |_convo, idx| {
        if idx == 0 {
            // First reply violates required `count` integer field.
            Ok(Turn::text(r#"{"wrong": true}"#))
        } else {
            Ok(Turn::text(r#"{"count": 3, "label": "ok"}"#))
        }
    });

    let budget = Arc::new(InferenceBudget::new(4, 20_000, 2));
    let deps = ToolDeps::default().with_infer_models(
        vec![("fast".into(), model as Arc<dyn Model>)],
        Some(Arc::clone(&budget)),
    );
    let reg = registry_with(&["infer"], deps);
    let sandbox = Sandbox::host(Vec::new());

    let res = reg
        .execute(
            &call(
                "infer",
                json!({
                    "task": "Count alerts",
                    "views": [{ "kind": "literal", "label": "log", "content": "ERR\nERR\nERR" }],
                    "contract": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["count", "label"],
                        "properties": {
                            "count": { "type": "integer", "minimum": 0 },
                            "label": { "type": "string" }
                        }
                    }
                }),
            ),
            &sandbox,
        )
        .await;

    assert!(
        !res.is_error,
        "expected repaired completion: {}",
        res.content
    );
    assert!(
        matches!(res.provenance, Provenance::Remote { ref source } if source.starts_with("infer:"))
    );

    let data = res.data.expect("structured data payload");
    assert_eq!(data["status"], "completed");
    assert_eq!(data["value"], json!({ "count": 3, "label": "ok" }));
    assert_eq!(budget.snapshot().calls_used, 2);

    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].convo.system, FRAME_SYSTEM_PROMPT);
    assert_eq!(calls[0].choice, Some(ToolChoice::None));
    assert!(calls[0].tools.is_empty());
    // Repair turn included the validation error.
    let repair_msg = serde_json::to_string(calls[1].convo.messages.last().unwrap()).unwrap();
    assert!(repair_msg.contains("missing required property"));
}

#[tokio::test]
async fn infer_map_shares_cached_prefix_discounts_cache_reads_and_reports_incomplete() {
    let (model, seen) = ClosureModel::new("mock/map", |convo, idx| {
        let task_text = match convo.messages.last() {
            Some(Message::User { text, .. }) => text.clone(),
            _ => String::new(),
        };
        let tag = task_text
            .lines()
            .find(|l| l.starts_with("Q"))
            .unwrap_or("Q?")
            .to_string();
        // Simulate 4,000 input tokens with 3,600 served from prompt cache (only 400 uncached + 100 output = 500 billable).
        let usage = Usage {
            input_tokens: 4_000,
            output_tokens: 100,
            cache_read_tokens: if idx == 0 { 0 } else { 3_600 },
            ..Usage::default()
        };
        Ok(Turn {
            text: Some(json!({ "q": tag }).to_string()),
            tool_calls: Vec::new(),
            reasoning: Vec::new(),
            stop: bee::provider::StopReason::EndTurn,
            stop_details: None,
            usage: Some(usage),
        })
    });

    // Only 3 calls allowed for 4 tasks: 3 complete, 1 returns structured `incomplete` observation!
    let budget = Arc::new(InferenceBudget::new(3, 50_000, 2));
    let deps = ToolDeps::default().with_infer_models(
        vec![("fast".into(), model as Arc<dyn Model>)],
        Some(Arc::clone(&budget)),
    );
    let reg = registry_with(&["infer_map"], deps);
    let sandbox = Sandbox::host(Vec::new());

    let res = reg
        .execute(
            &call(
                "infer_map",
                json!({
                    "shared_views": [{
                        "kind": "literal",
                        "label": "big-capture",
                        "content": "SHARED_LOG_BODY_12345"
                    }],
                    "tasks": ["Q1", "Q2", "Q3", "Q4"],
                    "max_concurrency": 1,
                    "contract": {
                        "type": "object",
                        "required": ["q"],
                        "properties": { "q": { "type": "string" } }
                    }
                }),
            ),
            &sandbox,
        )
        .await;

    assert!(!res.is_error, "partial map should succeed: {}", res.content);
    let data = res.data.unwrap();
    let results = data["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(results[0]["status"], "completed");
    assert_eq!(results[0]["value"]["q"], "Q1");
    assert_eq!(results[1]["status"], "completed");
    assert_eq!(results[1]["value"]["q"], "Q2");
    assert_eq!(results[2]["status"], "completed");
    assert_eq!(results[2]["value"]["q"], "Q3");
    assert_eq!(results[3]["status"], "incomplete");
    assert_eq!(results[3]["exhausted"], "calls");

    // Verify all 3 executed siblings received the EXACT byte-identical Message 1 (shared nonce & views!).
    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 3);
    let msg1_0 = serde_json::to_string(&calls[0].convo.messages[0]).unwrap();
    assert!(msg1_0.contains("SHARED_LOG_BODY_12345"));
    assert_eq!(
        msg1_0,
        serde_json::to_string(&calls[1].convo.messages[0]).unwrap(),
        "sibling frames must share byte-identical Message 1 for prompt caching"
    );
    assert_eq!(
        msg1_0,
        serde_json::to_string(&calls[2].convo.messages[0]).unwrap()
    );

    // Cache-read discounting: call 0 = 4100 billable, calls 1 & 2 = 500 each -> 5100 total (not 12300!).
    assert_eq!(budget.snapshot().settled_billable_tokens, 5_100);
}

#[tokio::test]
async fn codemode_acts_as_safe_rlm_root_over_oversized_input_with_remote_provenance() {
    let (model, seen) = ClosureModel::new("mock/rlm", |convo, _idx| {
        // Count occurrences of "ALERT" in the view message sent to this frame.
        let view_text = match convo.messages.first() {
            Some(Message::User { text, .. }) => text.as_str(),
            _ => "",
        };
        let hits = view_text.matches("ALERT").count();
        Ok(Turn::text(json!({ "hits": hits }).to_string()))
    });

    let budget = Arc::new(InferenceBudget::new(8, 50_000, 2));
    let deps = ToolDeps::default().with_infer_models(
        vec![("fast".into(), model as Arc<dyn Model>)],
        Some(Arc::clone(&budget)),
    );
    let reg = registry_with(&["codemode", "infer"], deps);
    let sandbox = Sandbox::host(Vec::new());

    // Verify `codemode` advertises `infer` in its TypeScript catalog automatically.
    let cm_schema = reg
        .schemas()
        .into_iter()
        .find(|s| s.name == "codemode")
        .expect("codemode registered");
    assert!(
        cm_schema.description.contains("infer("),
        "codemode TypeScript catalog should expose `infer`: {}",
        cm_schema.description
    );

    // Run a TypeScript RLM root script that synthesizes a 30 KiB log (too big to inspect raw),
    // splits it into 3 bounded chunks, fans out `Promise.all(chunks.map(... tools.infer ...))`,
    // and aggregates the structured JSON contract results inside PsychoScript!
    let script = r#"
const chunk0 = "ok ".repeat(3000) + "ALERT " + "ok ".repeat(500);
const chunk1 = "ok ".repeat(3000) + "ALERT ALERT " + "ok ".repeat(500);
const chunk2 = "ok ".repeat(3000) + "ALERT ALERT ALERT " + "ok ".repeat(500);
const chunks = [chunk0, chunk1, chunk2];

const schema = {
  type: "object",
  additionalProperties: false,
  required: ["hits"],
  properties: { hits: { type: "integer", minimum: 0 } }
};

const replies = await Promise.all(
  chunks.map((chunk, i) =>
    tools.infer({
      task: `Count ALERT tokens in chunk ${i}`,
      views: [{ kind: "literal", label: `chunk-${i}`, content: chunk }],
      contract: schema
    })
  )
);

let total = 0;
for (const r of replies) {
  if (!r.ok || r.data.status !== "completed") {
    throw new Error("infer failed");
  }
  total += r.data.value.hits;
}
return { total, chunks: replies.length };
"#;

    let res = reg
        .execute(&call("codemode", json!({ "source": script })), &sandbox)
        .await;

    assert!(!res.is_error, "codemode RLM script failed: {}", res.content);
    let value: Value = res.data.expect("codemode data");
    assert_eq!(value, json!({ "total": 6, "chunks": 3 }));
    assert!(
        matches!(res.provenance, Provenance::Remote { .. }),
        "codemode output must inherit Remote provenance from infer, got {:?}",
        res.provenance
    );
    assert_eq!(budget.snapshot().calls_used, 3);

    // Confirm each individual inference call saw only its bounded ~10 KiB chunk (never all 30 KiB).
    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 3);
    for call in calls.iter() {
        let len = serde_json::to_string(&call.convo.messages).unwrap().len();
        assert!(
            len < 15_000,
            "each RLM frame must stay bounded, saw {len} bytes"
        );
    }
}

#[tokio::test]
async fn file_view_uses_sandbox_worker_and_rejects_unallowlisted_model() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("sample.txt");
    std::fs::write(&file_path, "secret-token-42\nline-two\n").unwrap();

    let (model, seen) = ClosureModel::new("mock/file", |_convo, _idx| Ok(Turn::text("saw sample")));
    let deps =
        ToolDeps::default().with_infer_models(vec![("fast".into(), model as Arc<dyn Model>)], None);
    let reg = registry_with(&["infer"], deps);
    let sandbox = Sandbox::host(Vec::new());

    // Unallowlisted model is rejected before any file or provider call runs.
    let bad = reg
        .execute(
            &call(
                "infer",
                json!({
                    "task": "read",
                    "model": "unapproved-provider",
                    "views": [{ "kind": "file", "path": file_path.to_str().unwrap() }]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(bad.is_error);
    assert!(bad.content.contains("not in the operator allowlist"));
    assert!(seen.lock().unwrap().is_empty());

    // Valid file view reads through `bee file-worker` and frames contents as untrusted data.
    let ok = reg
        .execute(
            &call(
                "infer",
                json!({
                    "task": "summarize sample",
                    "views": [{ "kind": "file", "path": file_path.to_str().unwrap() }]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!ok.is_error, "file view failed: {}", ok.content);
    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let msg0 = serde_json::to_string(&calls[0].convo.messages[0]).unwrap();
    assert!(msg0.contains("secret-token-42"));
    assert!(msg0.contains("<untrusted-data"));
}
