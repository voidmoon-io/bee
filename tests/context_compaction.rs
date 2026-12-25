//! Compaction through the episode loop and the REPL (025 US1, quickstart Phase E,
//! contracts/context.md).
//!
//! A small window (8192 tokens, 1024 for the reply) and tools that return a known number of bytes
//! cross the thresholds deterministically. The test model scripts the agent by call count, answers
//! the summary call (recognised by its system prompt, and offered no tools), and checks the
//! conversation invariants on every agent request.

use crate::fixtures;
use crate::scripted;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bee::context::{ContextConfig, ContextInputs};
use bee::episode::{run_loop, LoopOptions};
use bee::provider::{
    Conversation, Message, Model, ModelError, StopReason, ToolCall, ToolSchema, Turn, Usage,
};
use bee::repl::{run_exchange, ReplConfig, ReplOutput};
use bee::sandbox::{Sandbox, ScriptedAudit};
use bee::tools::{ToolRegistry, ToolResult};
use bee::transcript::{CompactionKind, EpisodeStatus, EpisodeTranscript};
use bee_core::AuditEvent;
use fixtures::*;
use scripted::*;
use serde_json::json;

const SUMMARY_PROMPT: &str = "You maintain a running summary";

// ── The model ───────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum Summary {
    Ok,
    Fail,
    /// Answer, and bill each summary call this much.
    Billed(Usage),
}

/// One request the model saw.
#[derive(Clone)]
struct Seen {
    messages: Vec<Message>,
    tools: Vec<String>,
    summary: bool,
}

struct TestModel {
    /// Tool-calling agent turns before the closing text turn.
    calls: usize,
    summary: Summary,
    agent_calls: AtomicUsize,
    summary_calls: AtomicUsize,
    seen: Mutex<Vec<Seen>>,
    /// The content each call's result must have when it is verbatim.
    content: fn(&str) -> String,
    /// Optional assistant prose that remains after result elision and can force summarization.
    assistant_prose_bytes: usize,
    /// Added to each call's number, so a second exchange's calls do not reuse the first's ids.
    call_offset: usize,
}

impl TestModel {
    fn new(calls: usize, summary: Summary, content: fn(&str) -> String) -> TestModel {
        TestModel {
            calls,
            summary,
            agent_calls: AtomicUsize::new(0),
            summary_calls: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            content,
            assistant_prose_bytes: 0,
            call_offset: 0,
        }
    }

    fn with_call_offset(mut self, offset: usize) -> Self {
        self.call_offset = offset;
        self
    }

    fn with_assistant_prose(mut self, bytes: usize) -> Self {
        self.assistant_prose_bytes = bytes;
        self
    }

    fn summaries(&self) -> usize {
        self.summary_calls.load(Ordering::SeqCst)
    }

    fn agent_requests(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| !s.summary)
            .cloned()
            .collect()
    }
}

#[async_trait::async_trait]
impl Model for TestModel {
    fn id(&self) -> &str {
        "mock/compaction"
    }

    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        let summary = convo.system.starts_with(SUMMARY_PROMPT);
        self.seen.lock().unwrap().push(Seen {
            messages: convo.messages.clone(),
            tools: tools.iter().map(|t| t.name.clone()).collect(),
            summary,
        });
        if summary {
            let n = self.summary_calls.fetch_add(1, Ordering::SeqCst);
            return match self.summary {
                Summary::Fail => Err(ModelError::Request("summary service down".into())),
                Summary::Ok => Ok(text(&format!("summary #{n}"), None)),
                Summary::Billed(u) => Ok(text(&format!("summary #{n}"), Some(u))),
            };
        }
        assert_invariants(convo, self.content);
        let k = self.agent_calls.fetch_add(1, Ordering::SeqCst);
        if k < self.calls {
            Ok(Turn {
                text: (self.assistant_prose_bytes > 0)
                    .then(|| "p".repeat(self.assistant_prose_bytes)),
                tool_calls: vec![ToolCall {
                    id: format!("c{}", k + self.call_offset),
                    name: SCRIPTED.into(),
                    arguments: json!({ "k": k + self.call_offset }),
                    signature: None,
                }],
                reasoning: Vec::new(),
                stop: StopReason::ToolUse,
                usage: None,
                stop_details: None,
            })
        } else {
            Ok(text("done", None))
        }
    }
}

fn text(t: &str, usage: Option<Usage>) -> Turn {
    Turn {
        text: Some(t.into()),
        tool_calls: Vec::new(),
        reasoning: Vec::new(),
        stop: StopReason::EndTurn,
        stop_details: None,
        usage,
    }
}

/// The invariants in contracts/context.md, on one agent request.
fn assert_invariants(convo: &Conversation, content: fn(&str) -> String) {
    let m = &convo.messages;
    // The preamble is the task, untouched.
    assert!(
        matches!(&m[0], Message::User { text, .. } if text == "go"),
        "preamble changed"
    );
    // Every call has exactly one result after it and before the next assistant message.
    let mut i = 0;
    while i < m.len() {
        if let Message::Assistant { tool_calls, .. } = &m[i] {
            let next = m[i + 1..]
                .iter()
                .position(|x| matches!(x, Message::Assistant { .. }))
                .map_or(m.len(), |p| i + 1 + p);
            for c in tool_calls {
                let n = m[i + 1..next]
                    .iter()
                    .filter(
                        |x| matches!(x, Message::ToolResult { call_id, .. } if call_id == &c.id),
                    )
                    .count();
                assert_eq!(n, 1, "call {} has {n} results", c.id);
            }
            i = next;
        } else {
            i += 1;
        }
    }
    // The newest two turns are verbatim.
    let assistants: Vec<usize> = m
        .iter()
        .enumerate()
        .filter(|(_, x)| matches!(x, Message::Assistant { .. }))
        .map(|(i, _)| i)
        .collect();
    let from = assistants.len().checked_sub(2).map_or(0, |k| assistants[k]);
    for x in &m[from..] {
        if let Message::ToolResult {
            call_id,
            content: c,
            ..
        } = x
        {
            let body = if c.starts_with("[Bee receipt: ") {
                c.split_once('\n').map_or(c.as_str(), |(_, body)| body)
            } else {
                c.as_str()
            };
            assert_eq!(
                body,
                &content(call_id),
                "recent result {call_id} was edited"
            );
        }
    }
    // The head is only ever bee's summary and marker, and elision never touched them.
    for x in m.iter().skip(1).take(2) {
        if let Message::User { text, .. } = x {
            if text.starts_with("[bee: summary of turns") {
                assert!(text.contains("<untrusted-data source=\"bee:summary\" nonce=\""));
            }
        }
    }
}

// ── Running it ──────────────────────────────────────────────────────────────────────────────────

/// `bytes` of output for call `c{k}`, prefixed so each is distinct.
fn content_2k(id: &str) -> String {
    format!("{id}:{}", "x".repeat(2000))
}

fn content_600(id: &str) -> String {
    format!("{id}:{}", "y".repeat(600))
}

fn inputs(window: u32, compaction: bool) -> ContextInputs {
    ContextInputs {
        config: ContextConfig {
            window_tokens: Some(window),
            compaction: Some(compaction),
            ..ContextConfig::default()
        },
        provider_window: None,
        max_tokens: Some(1024),
    }
}

fn tool_for(model: &TestModel) -> (Sandbox, ToolRegistry) {
    tool_with(model, |_| None)
}

/// A sandbox and the `scripted` tool, whose `k`th call (`c{k + call_offset}`) returns that id's
/// content, or what `custom` gives for `k`.
fn tool_with(model: &TestModel, custom: fn(usize) -> Option<Attempt>) -> (Sandbox, ToolRegistry) {
    let audit = Arc::new(ScriptedAudit::default());
    let sb = Sandbox::host_scripted(Vec::new(), audit.clone());
    let attempts = (0..model.calls)
        .map(|k| {
            custom(k).unwrap_or_else(|| {
                Attempt::ok(&(model.content)(&format!("c{}", k + model.call_offset)))
            })
        })
        .collect();
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ScriptedTool::new(audit, attempts)));
    (sb, registry)
}

struct Run {
    t: EpisodeTranscript,
    lines: Vec<String>,
}

async fn episode(model: &TestModel, ctx: ContextInputs) -> Run {
    let (sb, registry) = tool_for(model);
    episode_in(model, ctx, sb, registry).await
}

async fn episode_in(
    model: &TestModel,
    ctx: ContextInputs,
    mut sb: Sandbox,
    mut registry: ToolRegistry,
) -> Run {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    let opts = LoopOptions {
        progress: Some(Box::new(move |l: &str| {
            sink.lock().unwrap().push(l.to_string())
        })),
        context: ctx,
        // Every call here has its own arguments, so no streak; keep stuck detection out of it anyway.
        stuck: bee::stuck::StuckConfig {
            stop: Some(false),
            ..Default::default()
        },
        ..LoopOptions::default()
    };
    let t = run_loop(
        model,
        &scenario("compaction", &[SCRIPTED], 80, 120),
        &mut registry,
        &mut sb,
        &opts,
    )
    .await;
    let lines = lines.lock().unwrap().clone();
    Run { t, lines }
}

fn kinds(t: &EpisodeTranscript) -> Vec<CompactionKind> {
    t.compactions.iter().map(|e| e.kind).collect()
}

/// FR-016: whatever was compacted, the model was offered only the session's tools.
fn assert_no_recall_tool(model: &TestModel) {
    for s in model.seen.lock().unwrap().iter() {
        if s.summary {
            assert!(s.tools.is_empty(), "the summary call was offered tools");
        } else {
            assert_eq!(s.tools, vec![SCRIPTED.to_string()]);
        }
    }
}

// ── US1 ─────────────────────────────────────────────────────────────────────────────────────────

/// US1 AS-5, SC-009: below `soft`, nothing is touched.
#[tokio::test]
async fn below_soft_is_untouched() {
    let m = TestModel::new(3, Summary::Ok, content_2k);
    let r = episode(&m, inputs(8192, true)).await;
    assert_eq!(r.t.status, EpisodeStatus::Completed);
    assert!(r.t.compactions.is_empty());
    assert_eq!(m.summaries(), 0);
}

/// US1 AS-1, FR-006, SC-003: bulky results are elided, and no summary call is made while that
/// suffices.
#[tokio::test]
async fn elides_before_summarizing() {
    let m = TestModel::new(9, Summary::Ok, content_2k);
    let r = episode(&m, inputs(8192, true)).await;
    assert_eq!(r.t.status, EpisodeStatus::Completed);
    assert!(
        kinds(&r.t).contains(&CompactionKind::Elided),
        "{:?}",
        kinds(&r.t)
    );
    assert!(!kinds(&r.t).contains(&CompactionKind::Summarized));
    assert_eq!(m.summaries(), 0, "SC-003: zero summary calls");
    let last = m.agent_requests().pop().unwrap();
    assert!(last.messages.iter().any(|x| matches!(x,
        Message::ToolResult { content, .. } if content.starts_with("[bee: result elided to save context] scripted({\"k\":0}) → ok, 2003 bytes"))));
    assert_no_recall_tool(&m);
}

/// US1 AS-2: results too small to elide, so the history is folded into a summary, by a call that is
/// offered no tools.
#[tokio::test]
async fn summarizes_above_hard() {
    let m = TestModel::new(40, Summary::Ok, content_600);
    let r = episode(&m, inputs(8192, true)).await;
    assert_eq!(r.t.status, EpisodeStatus::Completed);
    assert!(
        kinds(&r.t).contains(&CompactionKind::Summarized),
        "{:?}",
        kinds(&r.t)
    );
    assert!(
        !kinds(&r.t).contains(&CompactionKind::Elided),
        "nothing was bulky"
    );
    assert!(m.summaries() >= 1);
    assert_no_recall_tool(&m);
}

/// When one pass needs both stages, the summary model sees the pre-elision result, not the stub.
#[tokio::test]
async fn summarization_uses_pre_elision_results() {
    let m = TestModel::new(12, Summary::Ok, content_2k).with_assistant_prose(1_200);
    let r = episode(&m, inputs(8192, true)).await;
    assert!(
        kinds(&r.t).contains(&CompactionKind::Elided),
        "{:?}",
        kinds(&r.t)
    );
    assert!(
        kinds(&r.t).contains(&CompactionKind::Summarized),
        "{:?}",
        kinds(&r.t)
    );
    let summary_request = m
        .seen
        .lock()
        .unwrap()
        .iter()
        .find(|seen| seen.summary)
        .and_then(|seen| seen.messages.first().cloned())
        .expect("a summary request");
    let Message::User { text, .. } = summary_request else {
        panic!("summary request was not a user message")
    };
    assert!(
        text.contains("c0:xxxx"),
        "the summary received an elision stub instead of the original result: {text}"
    );
}

/// Structural compaction must not make an earlier call unidentifiable or its result unrecoverable.
#[cfg(feature = "findings")]
#[tokio::test]
async fn summarized_calls_remain_identifiable_and_recoverable() {
    let m = TestModel::new(40, Summary::Ok, content_600);
    let root = tempfile::tempdir().unwrap();
    let store = bee::evidence::EvidenceStore::new(root.path(), "compaction-history");
    let (sb, mut registry) = tool_for(&m);
    registry.enable_evidence(store.clone());
    let r = episode_in(&m, inputs(8192, true), sb, registry).await;
    assert!(
        m.summaries() > 0,
        "the run must cross structural compaction"
    );
    assert!(r.t.compactions.iter().any(|e| {
        matches!(e.kind, CompactionKind::Summarized) && e.turns.is_some_and(|(a, _)| a == 0)
    }));
    let last = m.agent_requests().pop().unwrap();
    assert!(
        last.messages.iter().any(|message| matches!(
            message,
            Message::User { text, .. }
                if text.contains("receipt_get") && text.contains("call_id") && text.contains("search")
        )),
        "the compacted request does not teach call-history recovery: {:?}",
        last.messages
    );

    // Turn zero is no longer in the prompt, but its exact provider call id still finds the receipt.
    let history = store.history(bee::evidence::ReceiptFilter {
        call_id: Some("c0".into()),
        ..Default::default()
    });
    assert_eq!(history.total, 1);
    let entry = &history.calls[0];
    assert_eq!(entry.tool, SCRIPTED);
    assert_eq!(entry.arguments, json!({"k":0}));
    assert_eq!(
        store.get(&entry.id).unwrap().result.content,
        content_600("c0")
    );
}

/// FR-003: the preamble and the recent window are verbatim on every request. The model asserts the
/// invariants on each one; this run crosses both thresholds.
#[tokio::test]
async fn preamble_and_recent_window_verbatim() {
    let m = TestModel::new(40, Summary::Ok, content_600);
    episode(&m, inputs(8192, true)).await;
    let m = TestModel::new(12, Summary::Ok, content_2k);
    episode(&m, inputs(8192, true)).await;
    assert!(m.agent_requests().len() > 10);
}

/// FR-010: a call is never separated from its result, through elision, summary and removal.
#[tokio::test]
async fn calls_and_results_stay_paired() {
    for summary in [Summary::Ok, Summary::Fail] {
        let m = TestModel::new(40, summary, content_600);
        let r = episode(&m, inputs(8192, true)).await;
        assert!(!r.t.compactions.is_empty());
        // `assert_invariants` checked the pairing on every request; check the last explicitly too.
        let last = m.agent_requests().pop().unwrap();
        let calls = last
            .messages
            .iter()
            .filter_map(|x| match x {
                Message::Assistant { tool_calls, .. } => Some(tool_calls.len()),
                _ => None,
            })
            .sum::<usize>();
        let results = last
            .messages
            .iter()
            .filter(|x| matches!(x, Message::ToolResult { .. }))
            .count();
        assert_eq!(calls, results);
    }
}

/// US1 AS-3, SC-004: an elided result's stub still says what was denied.
#[tokio::test]
async fn stub_keeps_denial() {
    let m = TestModel::new(9, Summary::Ok, content_2k);
    let (sb, registry) = tool_with(&m, |k| {
        (k == 0).then(|| {
            Attempt::error(&content_2k("c0")).with_audit(vec![ev(
                "file_open",
                "/etc/shadow",
                "denied",
                None,
            )])
        })
    });
    episode_in(&m, inputs(8192, true), sb, registry).await;
    let last = m.agent_requests().pop().unwrap();
    let stub = last.messages.iter().find_map(|x| match x {
        Message::ToolResult {
            call_id, content, ..
        } if call_id == "c0" => Some(content.clone()),
        _ => None,
    });
    assert_eq!(
        stub.as_deref(),
        Some(
            "[bee: result elided to save context] scripted({\"k\":0}) → denied, 2003 bytes; \
             denied: filesystem:/etc/shadow (open)"
        )
    );
}

/// SC-004, the proxy layer: a refusal survives elision too.
#[cfg(feature = "intercept")]
#[tokio::test]
async fn stub_keeps_proxy_refusal() {
    let m = TestModel::new(9, Summary::Ok, content_2k);
    let (mut sb, registry) = tool_for(&m);
    let hooks = Arc::new(FakeCallHooks::default());
    hooks.push("c0", vec![refusal("c0", "evil.test", 443)]);
    sb.set_call_hooks(hooks);
    episode_in(&m, inputs(8192, true), sb, registry).await;
    let last = m.agent_requests().pop().unwrap();
    assert!(last.messages.iter().any(|x| matches!(x,
        Message::ToolResult { call_id, content, .. }
            if call_id == "c0" && content.ends_with("; denied: proxy refused evil.test:443 (out of scope)"))));
}

/// FR-008: the summary sits right after the preamble, framed as untrusted data.
#[tokio::test]
async fn summary_is_framed_untrusted_after_preamble() {
    let m = TestModel::new(40, Summary::Ok, content_600);
    episode(&m, inputs(8192, true)).await;
    let last = m.agent_requests().pop().unwrap();
    let Message::User { text, .. } = &last.messages[1] else {
        panic!("no summary after the preamble")
    };
    assert!(
        text.starts_with("[bee: summary of turns 0–"),
        "{}",
        &text[..text.len().min(120)]
    );
    assert!(text.contains("written by the model from earlier conversation and tool output]\n<untrusted-data source=\"bee:summary\" nonce=\""));
    assert!(text.contains("summary #"));
}

/// FR-014: when the summary call fails, the oldest turns are removed and a marker says so.
#[tokio::test]
async fn summary_failure_removes_with_marker() {
    let m = TestModel::new(40, Summary::Fail, content_600);
    let r = episode(&m, inputs(8192, true)).await;
    assert_eq!(r.t.status, EpisodeStatus::Completed);
    let removed =
        r.t.compactions
            .iter()
            .find(|e| e.kind == CompactionKind::Removed)
            .expect("a removal");
    assert!(
        removed
            .error
            .as_deref()
            .is_some_and(|e| e.contains("summary service down")),
        "{removed:?}"
    );
    let last = m.agent_requests().pop().unwrap();
    let Message::User { text, .. } = &last.messages[1] else {
        panic!("no marker")
    };
    assert!(
        text.starts_with("[bee] ")
            && text.ends_with(
                " earlier turns were removed to fit the context budget; their record is kept."
            ),
        "{text}"
    );
    assert!(r
        .lines
        .iter()
        .any(|l| l.starts_with("  context: removed ")
            && l.contains(" turns after summary failure: ")));
}

/// FR-014: a request that cannot be brought within budget ends the run, not in a provider error.
#[tokio::test]
async fn cannot_fit_ends_context_exhausted() {
    let m = TestModel::new(3, Summary::Ok, content_2k);
    let (mut sb, mut registry) = tool_for(&m);
    let mut s = scenario("huge", &[SCRIPTED], 5, 30);
    s.task = "z".repeat(40_000);
    let t = run_loop(
        &m,
        &s,
        &mut registry,
        &mut sb,
        &LoopOptions {
            context: inputs(8192, true),
            ..LoopOptions::default()
        },
    )
    .await;
    assert!(
        matches!(t.status, EpisodeStatus::ContextExhausted { .. }),
        "{:?}",
        t.status
    );
    assert_eq!(m.agent_requests().len(), 0, "nothing over budget was sent");
}

/// FR-015: compaction brings the request well below `soft`, so the next turn does not compact again.
#[tokio::test]
async fn no_compaction_next_turn() {
    for (calls, content) in [(12, content_2k as fn(&str) -> String), (40, content_600)] {
        let m = TestModel::new(calls, Summary::Ok, content);
        let r = episode(&m, inputs(8192, true)).await;
        let turns: Vec<u32> = r.t.compactions.iter().map(|e| e.turn).collect();
        assert!(!turns.is_empty());
        for w in turns.windows(2) {
            assert!(
                w[1] != w[0] + 1,
                "compacted on consecutive turns: {turns:?}"
            );
        }
    }
}

/// FR-011, SC-005: the record is the same with compaction on or off.
#[tokio::test]
async fn record_identical_with_and_without() {
    let on = TestModel::new(40, Summary::Ok, content_600);
    let a = episode(&on, inputs(8192, true)).await.t;
    assert!(!a.compactions.is_empty(), "the run compacted");
    let off = TestModel::new(40, Summary::Ok, content_600);
    let b = episode(&off, inputs(200_000, false)).await.t;
    assert!(b.compactions.is_empty());

    let strip = |t: &EpisodeTranscript| {
        let mut v = serde_json::to_value(t).unwrap();
        let o = v.as_object_mut().unwrap();
        for k in ["compactions", "summary_usage", "timing", "usage"] {
            o.remove(k);
        }
        for turn in o["turns"].as_array_mut().unwrap() {
            let turn = turn.as_object_mut().unwrap();
            turn.remove("duration_ms");
            turn.remove("notes");
        }
        v
    };
    assert_eq!(strip(&a), strip(&b));
}

/// SC-001: a run whose output is five times the budget completes.
#[tokio::test]
async fn five_x_budget_run_completes() {
    // ~7k-token budget at 3 bytes per token is ~21 KB; 55 results of 2 KB are over 100 KB.
    let m = TestModel::new(55, Summary::Ok, content_2k);
    let r = episode(&m, inputs(8192, true)).await;
    assert_eq!(r.t.status, EpisodeStatus::Completed);
    let total: usize =
        r.t.turns
            .iter()
            .flat_map(|t| &t.calls)
            .map(|c| c.result.content.len())
            .sum();
    assert!(total > 5 * 21_000, "{total} bytes");
}

/// SC-002: across budgets, no request ever exceeds its budget.
#[tokio::test]
async fn budgets_matrix_zero_overflow() {
    for window in [32_768u32, 65_536, 131_072] {
        let calls = (window / 300) as usize;
        let m = TestModel::new(calls, Summary::Ok, content_2k);
        let (mut sb, mut registry) = tool_for(&m);
        let ctx = inputs(window, true);
        let t = run_loop(
            &m,
            &scenario("matrix", &[SCRIPTED], calls as u32 + 5, 600),
            &mut registry,
            &mut sb,
            &LoopOptions {
                context: ctx,
                stuck: bee::stuck::StuckConfig {
                    stop: Some(false),
                    ..Default::default()
                },
                ..LoopOptions::default()
            },
        )
        .await;
        assert_eq!(t.status, EpisodeStatus::Completed, "window {window}");
        let budget = bee::context::ContextManager::for_session(&ctx, None, m.id())
            .unwrap()
            .0
            .budget()
            .tokens();
        for s in m.agent_requests() {
            let convo = Conversation {
                system: "You are a test agent.".into(),
                messages: s.messages,
            };
            let schemas = registry.schemas();
            let est = bee::context::budget::tokens(
                bee::context::budget::estimate_bytes(&convo, &schemas),
                bee::context::budget::INITIAL_RATIO,
            );
            assert!(est <= budget, "window {window}: {est} > {budget}");
        }
    }
}

/// FR-012, FR-013: the summary calls' cost is recorded apart, and counted in the total.
#[tokio::test]
async fn summary_usage_counted_separately() {
    let bill = Usage {
        input_tokens: 100,
        output_tokens: 50,
        ..Usage::default()
    };
    let m = TestModel::new(40, Summary::Billed(bill), content_600);
    let r = episode(&m, inputs(8192, true)).await;
    let n = m.summaries() as u32;
    assert!(n >= 1);
    let su = r.t.summary_usage.expect("summary usage");
    assert_eq!((su.input_tokens, su.output_tokens), (100 * n, 50 * n));
    assert_eq!(
        r.t.usage,
        Some(su),
        "the agent's turns reported none, so the total is the summaries'"
    );
    let in_events: u32 =
        r.t.compactions
            .iter()
            .filter_map(|e| e.usage)
            .map(|u| u.input_tokens)
            .sum();
    assert_eq!(in_events, 100 * n);
}

struct Lines(Mutex<Vec<String>>);

impl ReplOutput for Lines {
    fn assistant_delta(&self, _: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _: &str, _: &serde_json::Value) {}
    fn tool_result(&self, _: &ToolResult, _: &[AuditEvent]) {}
    fn error(&self, _: &str) {}
    fn info(&self, m: &str) {
        self.0.lock().unwrap().push(m.to_string());
    }
}

/// FR-019: `/clear` forgets the summary and the head; the next compaction starts again from turn 0.
#[tokio::test]
async fn repl_clear_resets() {
    let config = ReplConfig {
        agent_turn_budget: 60,
        context: inputs(8192, true),
        ..ReplConfig::default()
    };
    let steering = Arc::new(Mutex::new(VecDeque::new()));
    let out = Lines(Mutex::new(Vec::new()));
    for round in 0..2 {
        let m = TestModel::new(40, Summary::Ok, content_600);
        let (mut sb, mut registry) = tool_for(&m);
        let mut convo = Conversation {
            system: "test".into(),
            messages: Vec::new(),
        };
        let r = run_exchange(
            "go",
            &m,
            &mut convo,
            &mut registry,
            &mut sb,
            &config,
            &out,
            &steering,
            None,
        )
        .await;
        let summarized: Vec<_> = r
            .compactions
            .iter()
            .filter(|e| e.kind == CompactionKind::Summarized)
            .collect();
        assert!(!summarized.is_empty(), "round {round}");
        assert_eq!(
            summarized[0].turns.map(|t| t.0),
            Some(0),
            "round {round}: the summary starts at the conversation's first turn"
        );
        let Message::User { text, .. } = &convo.messages[1] else {
            panic!("round {round}: no summary after the preamble")
        };
        assert!(
            text.starts_with("[bee: summary of turns 0–"),
            "round {round}"
        );
        // `/clear`: the conversation and the context state both go.
        config.state.lock().unwrap().reset();
    }
    assert!(out
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.starts_with("context: summarized turns 0–")));
}

/// The previous summary request a model saw, from its first summary call.
fn previous_summary_seen(model: &TestModel) -> String {
    let seen = model.seen.lock().unwrap();
    let request = seen.iter().find(|s| s.summary).expect("a summary call");
    let Some(Message::User { text, .. }) = request.messages.first() else {
        panic!("summary request was not a user message")
    };
    text.split("\n\nTurns to fold in:")
        .next()
        .unwrap()
        .to_string()
}

/// Run one REPL exchange of `calls` tool calls numbered from `offset` on `convo` under `config`.
async fn resume_round(
    config: &ReplConfig,
    convo: &mut Conversation,
    calls: usize,
    offset: usize,
) -> TestModel {
    let m = TestModel::new(calls, Summary::Ok, content_600).with_call_offset(offset);
    let (mut sb, mut registry) = tool_for(&m);
    let steering = Arc::new(Mutex::new(VecDeque::new()));
    let out = Lines(Mutex::new(Vec::new()));
    run_exchange(
        "go",
        &m,
        convo,
        &mut registry,
        &mut sb,
        config,
        &out,
        &steering,
        None,
    )
    .await;
    m
}

/// A resumed session restores which head message is bee's summary (from the record, never from its
/// text), so the next summary builds on it instead of folding it in as an ordinary user turn.
#[tokio::test]
async fn resumed_session_restores_compaction_state() {
    use bee::context::{CompactionSnapshot, ContextManager};
    let fresh = || ReplConfig {
        agent_turn_budget: 60,
        context: inputs(8192, true),
        ..ReplConfig::default()
    };
    let first = fresh();
    let mut convo = Conversation {
        system: "test".into(),
        messages: Vec::new(),
    };
    let m = resume_round(&first, &mut convo, 40, 0).await;
    assert!(m.summaries() > 0, "the first session must summarize");
    let snapshot = first
        .state
        .lock()
        .unwrap()
        .context
        .as_ref()
        .unwrap()
        .compaction_snapshot(&convo.messages)
        .expect("a compacted conversation has a snapshot");
    assert!(snapshot.head_summary);
    // Through JSON, as the session record stores it.
    let stored: CompactionSnapshot =
        serde_json::from_str(&serde_json::to_string(&snapshot).unwrap()).unwrap();

    // Control: without the snapshot the summary is just another turn to fold.
    let unrestored = fresh();
    let mut control = convo.clone();
    let m = resume_round(&unrestored, &mut control, 40, 1000).await;
    assert_eq!(previous_summary_seen(&m), "Previous summary:\nnone");

    // A tampered snapshot is refused rather than trusted.
    let (mut ctx, _) =
        ContextManager::for_session(&inputs(8192, true), None, "mock/compaction").unwrap();
    let mut tampered = stored.clone();
    tampered
        .summary
        .as_mut()
        .unwrap()
        .text
        .push_str(" (edited)");
    assert!(ctx.restore_compaction(tampered, &convo.messages).is_err());

    ctx.restore_compaction(stored, &convo.messages).unwrap();
    let resumed = fresh();
    resumed.state.lock().unwrap().context = Some(ctx);
    let m = resume_round(&resumed, &mut convo, 40, 1000).await;
    let previous = previous_summary_seen(&m);
    assert!(
        previous.starts_with("Previous summary:\n<untrusted-data source=\"bee:summary\" nonce=\"")
            && previous.contains("\">\nsummary #"),
        "the resumed summary did not build on the recorded one: {previous}"
    );
}

/// In a REPL the preamble is the session's first message, not the current task. Every request of an
/// exchange must still carry that exchange's own message verbatim, exactly once, however much
/// compaction folds; and once the next exchange starts, the old request is history again.
#[tokio::test]
async fn each_request_keeps_the_current_exchange_message() {
    let config = ReplConfig {
        agent_turn_budget: 60,
        context: inputs(8192, true),
        ..ReplConfig::default()
    };
    let steering = Arc::new(Mutex::new(VecDeque::new()));
    let out = Lines(Mutex::new(Vec::new()));
    let mut convo = Conversation {
        system: "test".into(),
        messages: Vec::new(),
    };
    for round in 0..3usize {
        // The test model's invariants pin the preamble to "go".
        let ask = if round == 0 {
            "go".to_string()
        } else {
            format!("TASK-{round}")
        };
        let m = TestModel::new(40, Summary::Ok, content_600).with_call_offset(round * 1000);
        let (mut sb, mut registry) = tool_for(&m);
        run_exchange(
            &ask,
            &m,
            &mut convo,
            &mut registry,
            &mut sb,
            &config,
            &out,
            &steering,
            None,
        )
        .await;
        assert!(m.summaries() > 0, "round {round} must summarize");
        for (i, req) in m.agent_requests().iter().enumerate() {
            let users: Vec<&str> = req
                .messages
                .iter()
                .filter_map(|x| match x {
                    Message::User { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            let mut seen = std::collections::HashSet::new();
            for u in &users {
                assert!(
                    seen.insert(*u),
                    "round {round} request {i}: {u:?} sent twice"
                );
            }
            assert_eq!(
                users.iter().filter(|u| **u == ask).count(),
                1,
                "round {round} request {i} lost the current request: {users:?}"
            );
            if round == 2 {
                assert!(
                    !users.contains(&"TASK-1") || i < 10,
                    "round 2 request {i} still pins the previous request: {users:?}"
                );
            }
        }
    }
}

/// FR-018: each compaction is shown as one progress line, from contracts/context.md.
#[tokio::test]
async fn progress_lines() {
    let m = TestModel::new(40, Summary::Ok, content_600);
    let r = episode(&m, inputs(8192, true)).await;
    let budget = bee::context::ContextManager::for_session(&inputs(8192, true), None, m.id())
        .unwrap()
        .0
        .budget()
        .tokens();
    let shown: Vec<&String> = r
        .lines
        .iter()
        .filter(|l| l.starts_with("  context: "))
        .collect();
    assert_eq!(shown.len(), r.t.compactions.len());
    for (line, e) in shown.iter().zip(&r.t.compactions) {
        assert_eq!(**line, format!("  {}", bee::context::describe(e, budget)));
    }
    let e =
        r.t.compactions
            .iter()
            .find(|e| e.kind == CompactionKind::Summarized)
            .unwrap();
    let (a, b) = e.turns.unwrap();
    let k = |t: u32| format!("{:.1}k", f64::from(t) / 1000.0);
    assert_eq!(
        bee::context::describe(e, budget),
        format!(
            "context: summarized turns {a}–{b} ({} → {} tokens of {})",
            k(e.before_tokens),
            k(e.after_tokens),
            k(budget)
        )
    );
}

// ── Multimodal budget & compaction (Wave 2D) ────────────────────────────────────────────────────

fn make_png(w: u32, h: u32, pad_bytes: usize) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    v.extend_from_slice(&13u32.to_be_bytes());
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&w.to_be_bytes());
    v.extend_from_slice(&h.to_be_bytes());
    v.extend_from_slice(&[8, 2, 0, 0, 0]);
    if v.len() < pad_bytes {
        v.resize(pad_bytes, 0x42);
    }
    v
}

struct MediaTool {
    attachment: bee::provider::Attachment,
    description: String,
}

#[async_trait::async_trait]
impl bee::tools::Tool for MediaTool {
    fn name(&self) -> &'static str {
        "read_media"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "read_media".into(),
            description: "returns an image attachment".into(),
            parameters: json!({ "type": "object" }),
        }
    }
    async fn call(&self, _arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let mut r = ToolResult::ok(self.description.clone())
            .with_provenance(bee::provider::Provenance::Child);
        r.attachments.push(self.attachment.clone());
        r
    }
}

/// Old attachments in the middle region count toward the context budget and are dropped by elision
/// even though their text `content` is short, while recent-window attachments stay intact.
#[tokio::test]
async fn attachments_in_middle_region_are_accounted_for_and_elided() {
    use bee::provider::media::base64_encode;
    use bee::provider::mock_model::MockModel;
    use bee::provider::{Attachment, MediaKind};

    // 1500x750 PNG = 1500 vision tokens, padded to 40 KiB raw (~53 KiB base64).
    let raw = make_png(1500, 750, 40_000);
    let att = Attachment {
        kind: MediaKind::ImagePng,
        data_base64: base64_encode(&raw),
        byte_len: raw.len(),
        name: Some("shot.png".into()),
    };

    // 5 tool calls -> 5 * 1500 = 7500 media tokens, exceeding soft (75% of ~7000) in an 8192 window.
    let turns = (0..5)
        .map(|k| Turn {
            text: None,
            tool_calls: vec![ToolCall {
                id: format!("m{k}"),
                name: "read_media".into(),
                arguments: json!({ "k": k }),
                signature: None,
            }],
            reasoning: Vec::new(),
            stop: StopReason::ToolUse,
            usage: Some(Usage {
                input_tokens: 2_000,
                output_tokens: 20,
                ..Default::default()
            }),
            stop_details: None,
        })
        .chain(std::iter::once(text("done", None)))
        .collect();
    let model = MockModel::scripted(turns);

    let audit = Arc::new(ScriptedAudit::default());
    let mut sb = Sandbox::host_scripted(Vec::new(), audit);
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(MediaTool {
        attachment: att.clone(),
        description: "[attached image/png: shot.png (40000 bytes, 1500x750)]".into(),
    }));

    let t = run_loop(
        &model,
        &scenario("media-elide", &["read_media"], 10, 60),
        &mut registry,
        &mut sb,
        &LoopOptions {
            context: inputs(8192, true),
            stuck: bee::stuck::StuckConfig {
                stop: Some(false),
                ..Default::default()
            },
            ..LoopOptions::default()
        },
    )
    .await;

    assert_eq!(t.status, EpisodeStatus::Completed);
    assert!(
        kinds(&t).contains(&CompactionKind::Elided),
        "expected elision of old attachments: {:?}",
        t.compactions
    );
    // Final model call must still carry the recent attachments, but fewer than all 5 (earlier ones
    // were dropped by elision).
    let per_turn = model.seen_attachments_per_turn();
    assert_eq!(per_turn.len(), 6);
    assert!(
        per_turn.last().unwrap().len() < 5,
        "older attachments must have been dropped: counts={:?}",
        per_turn.iter().map(Vec::len).collect::<Vec<_>>()
    );
    assert!(
        !per_turn.last().unwrap().is_empty(),
        "recent window keeps newest attachment(s)"
    );
}

/// Base64 size and media token billing never skew the text bytes-per-token calibration ratio.
#[tokio::test]
async fn media_attachments_do_not_corrupt_ratio_calibration() {
    use bee::context::ContextManager;
    use bee::provider::media::base64_encode;
    use bee::provider::mock_model::MockModel;
    use bee::provider::{Attachment, MediaKind};

    let (mut ctx, _) = ContextManager::for_session(&inputs(32_000, true), None, "mock/test")
        .expect("context manager");
    let initial = ctx.ratio();
    let raw = make_png(1200, 1000, 100_000);
    let mut convo = Conversation {
        system: "sys".into(),
        messages: vec![Message::User {
            text: "describe this".into(),
            attachments: vec![Attachment {
                kind: MediaKind::ImagePng,
                data_base64: base64_encode(&raw),
                byte_len: raw.len(),
                name: Some("huge.png".into()),
            }],
        }],
    };
    let model = MockModel::scripted(vec![]);
    let prepared = ctx
        .prepare(
            &mut convo,
            &[],
            &model,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
            0,
        )
        .await
        .expect("fits in 32k");
    assert!(
        prepared.sent_bytes < 5_000,
        "base64 bytes must not inflate sent_bytes: {}",
        prepared.sent_bytes
    );
    assert!(
        prepared.estimate_tokens >= 1_600,
        "image tokens must be counted: {}",
        prepared.estimate_tokens
    );
    ctx.observe(
        prepared.sent_bytes,
        Some(&Usage {
            input_tokens: 2_500,
            ..Default::default()
        }),
    );
    assert_eq!(
        ctx.ratio(),
        initial,
        "multimodal turn must not corrupt text ratio calibration"
    );

    // Next pure-text turn recalibrates normally.
    let mut text_convo = Conversation {
        system: "sys".into(),
        messages: vec![Message::User {
            text: "x".repeat(3_600),
            attachments: Vec::new(),
        }],
    };
    let prepared_text = ctx
        .prepare(
            &mut text_convo,
            &[],
            &model,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
            1,
        )
        .await
        .expect("fits");
    ctx.observe(
        prepared_text.sent_bytes,
        Some(&Usage {
            input_tokens: 1_000,
            ..Default::default()
        }),
    );
    assert_ne!(ctx.ratio(), initial, "pure-text turn recalibrates ratio");
}

/// A PDF whose page-based token estimate exceeds the window ends as `ContextExhausted` before any
/// over-budget request is sent.
#[tokio::test]
async fn oversized_pdf_ends_context_exhausted() {
    use bee::provider::media::base64_encode;
    use bee::provider::mock_model::MockModel;
    use bee::provider::{Attachment, MediaKind};

    // 5-page PDF = 5 * 2200 = 11,000 tokens > 8192-token window.
    let pdf = b"%PDF-1.4\n/Type /Page\n/Type /Page\n/Type /Page\n/Type /Page\n/Type /Page\n";
    let att = Attachment {
        kind: MediaKind::Pdf,
        data_base64: base64_encode(pdf),
        byte_len: pdf.len(),
        name: Some("five.pdf".into()),
    };
    let model = MockModel::scripted(vec![
        Turn {
            text: None,
            tool_calls: vec![ToolCall {
                id: "p0".into(),
                name: "read_media".into(),
                arguments: json!({}),
                signature: None,
            }],
            reasoning: Vec::new(),
            stop: StopReason::ToolUse,
            usage: None,
            stop_details: None,
        },
        text("should never run", None),
    ]);
    let audit = Arc::new(ScriptedAudit::default());
    let mut sb = Sandbox::host_scripted(Vec::new(), audit);
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(MediaTool {
        attachment: att,
        description: "[attached application/pdf: five.pdf (74 bytes, 5 pages)]".into(),
    }));
    let t = run_loop(
        &model,
        &scenario("pdf-overflow", &["read_media"], 5, 30),
        &mut registry,
        &mut sb,
        &LoopOptions {
            context: inputs(8192, true),
            ..LoopOptions::default()
        },
    )
    .await;
    assert!(
        matches!(t.status, EpisodeStatus::ContextExhausted { .. }),
        "{:?}",
        t.status
    );
    assert_eq!(
        model.seen_attachments_per_turn().len(),
        1,
        "second request carrying the 11k-token PDF must never be sent"
    );
}

/// End-to-end: `read_file` via `bee file-worker` detects a PNG by magic bytes, returns it as a
/// `Provenance::Child` attachment, and the mock model records it on the next turn.
#[tokio::test]
async fn read_file_media_reaches_model_end_to_end() {
    use bee::provider::mock_model::MockModel;
    use bee::provider::{MediaKind, Provenance};

    let dir = tempfile::tempdir().unwrap();
    let png_path = dir.path().join("diagram.bin"); // non-image extension on purpose
    let png_bytes = make_png(800, 600, 64);
    std::fs::write(&png_path, &png_bytes).unwrap();

    let model = MockModel::scripted(vec![
        Turn {
            text: None,
            tool_calls: vec![ToolCall {
                id: "r1".into(),
                name: "read_file".into(),
                arguments: json!({ "path": png_path }),
                signature: None,
            }],
            reasoning: Vec::new(),
            stop: StopReason::ToolUse,
            usage: None,
            stop_details: None,
        },
        text("saw the 800x600 diagram", None),
    ]);

    let audit = Arc::new(ScriptedAudit::default());
    let mut sb = Sandbox::host_scripted(Vec::new(), audit);
    let mut registry = bee::tools::registry_for(&["read_file".into()], None);
    let t = run_loop(
        &model,
        &scenario("e2e-read-media", &["read_file"], 5, 30),
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;

    assert_eq!(t.status, EpisodeStatus::Completed);
    let recorded = &t.turns[0].calls[0].result;
    assert!(!recorded.is_error, "{}", recorded.content);
    assert_eq!(recorded.provenance, Provenance::Child);
    assert!(
        recorded.content.contains("image/png") && recorded.content.contains("800x600"),
        "{}",
        recorded.content
    );
    let seen = model.seen_attachments();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].kind, MediaKind::ImagePng);
    assert_eq!(seen[0].byte_len, png_bytes.len());
}

// ── MOON-347: cache-aware background precomputed compaction ─────────────────────────────────────

struct PanicSyncModel;

#[async_trait::async_trait]
impl Model for PanicSyncModel {
    fn id(&self) -> &str {
        "panic-sync-compaction"
    }
    async fn complete(
        &self,
        _conversation: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        panic!("BUG: synchronous summary LLM call ran despite valid precomputed candidate!");
    }
}

struct CountingSummaryModel {
    id: &'static str,
    reply: String,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    usage: Usage,
}

#[async_trait::async_trait]
impl Model for CountingSummaryModel {
    fn id(&self) -> &str {
        self.id
    }
    async fn complete(
        &self,
        _conversation: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Turn {
            text: Some(self.reply.clone()),
            tool_calls: Vec::new(),
            reasoning: Vec::new(),
            stop: StopReason::EndTurn,
            stop_details: None,
            usage: Some(self.usage),
        })
    }
}

fn precompute_inputs(window: u32, precompute: bool, cache_ttl_secs: u64) -> ContextInputs {
    ContextInputs {
        config: ContextConfig {
            window_tokens: Some(window),
            compaction: Some(true),
            soft: Some(0.55),
            hard: Some(0.80),
            target_gap: Some(0.10),
            recent_share: Some(0.25),
            bulky_tokens: Some(5_000), // keep turns un-elided so summary compaction triggers
            summary_share: Some(0.10),
            precompute: Some(precompute),
            precompute_lead: Some(0.20), // precompute starts at 0.60 of budget
            cache_ttl_secs: Some(cache_ttl_secs),
            ..Default::default()
        },
        provider_window: None,
        max_tokens: Some(1_024),
    }
}

fn push_turn(convo: &mut Conversation, n: usize, prose_bytes: usize) {
    convo.messages.push(Message::Assistant {
        text: Some(format!("turn-{n}: {}", "a".repeat(prose_bytes))),
        tool_calls: Vec::new(),
        reasoning: Vec::new(),
    });
    convo.messages.push(Message::User {
        text: format!("follow-{n}"),
        attachments: Vec::new(),
    });
}

#[tokio::test]
async fn precompute_swaps_in_with_zero_sync_wait_and_bills_spend_and_metrics() {
    use bee::context::ContextManager;
    use bee::metrics::{read_log, Recorder};
    use bee::spend::SpendCap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    // Budget = 10_000 - 1_024 - 200 = 8_776 tokens (~26_328 bytes at ratio 3.0).
    // Precompute lead threshold = 0.60 * 8_776 = 5_265 tokens (~15_795 bytes).
    // Hard threshold = 0.80 * 8_776 = 7_020 tokens (~21_060 bytes).
    let (mut ctx, _) = ContextManager::for_session(
        &precompute_inputs(10_000, true, 3_600),
        None,
        "anthropic/claude-sonnet-4-6",
    )
    .unwrap();
    let now = Instant::now();
    ctx.observe_at(1_000, None, now);

    let mut convo = Conversation::new("sys", "initial task");
    for i in 0..6 {
        push_turn(&mut convo, i, 2_800); // ~16_800 bytes => ~5_600 tokens (in [lead, hard))
    }
    let snapshot_len = convo.messages.len();

    let bg_calls = Arc::new(AtomicUsize::new(0));
    let bg_model: Arc<dyn Model> = Arc::new(CountingSummaryModel {
        id: "anthropic/claude-sonnet-4-6",
        reply: "Precomputed summary of early turns.".into(),
        calls: bg_calls.clone(),
        usage: Usage {
            input_tokens: 1_000,
            output_tokens: 100,
            ..Default::default()
        },
    });
    let spend = SpendCap::new(10.0);
    let metrics_dir = tempfile::tempdir().unwrap();
    let metrics_path = metrics_dir.path().join("metrics.jsonl");
    let recorder = Recorder::to_path(&metrics_path, "test", "precompute-sess");

    // 1. Crossing `hard - precompute_lead` while cache is hot spawns exactly ONE background call.
    assert!(ctx.maybe_precompute_at(
        &convo,
        &[],
        bg_model.clone(),
        now + Duration::from_secs(10),
        now + Duration::from_secs(60),
        Some(spend.clone()),
        Some(recorder.clone()),
    ));
    // Calling again does not spawn a duplicate call while in-flight or already ready.
    assert!(!ctx.maybe_precompute_at(
        &convo,
        &[],
        bg_model.clone(),
        now + Duration::from_secs(11),
        now + Duration::from_secs(60),
        Some(spend.clone()),
        Some(recorder.clone()),
    ));
    // Active conversation prefix was NOT mutated while precomputing.
    assert_eq!(convo.messages.len(), snapshot_len);

    // Wait briefly for the instant mock background task to complete.
    for _ in 0..50 {
        if ctx.has_ready_precompute() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(ctx.has_ready_precompute());
    assert_eq!(bg_calls.load(Ordering::SeqCst), 1);

    // SpendCap and metrics both accounted for the precompute call under `compaction_precompute`.
    assert!(spend.spent_usd() > 0.0, "SpendCap must charge precompute");
    let rows = read_log(&metrics_path);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].stop_reason, "compaction_precompute");
    assert_eq!(rows[0].outcome, "ok");

    // 2. Push one more turn to cross `hard` (> 7_020 tokens), then call `prepare` with PanicSyncModel!
    //    Swapping in the ready candidate MUST make ZERO synchronous LLM calls.
    push_turn(&mut convo, 6, 5_500);
    let prepared = ctx
        .prepare(
            &mut convo,
            &[],
            &PanicSyncModel,
            now + Duration::from_secs(60),
            7,
        )
        .await
        .expect("precomputed swap-in brings request under budget");
    assert!(prepared.summary_already_billed);
    assert!(prepared.summary_usage.is_some());
    let events = ctx.take_events();
    assert!(events.iter().any(|e| e.kind == CompactionKind::Summarized));

    // The swapped-in summary is still wrapped in `frame_untrusted("bee:summary", ...)` with a nonce.
    let Message::User { text, .. } = &convo.messages[1] else {
        panic!("expected summary user message at index 1");
    };
    assert!(
        text.contains("<untrusted-data source=\"bee:summary\" nonce=\""),
        "{text}"
    );
    assert!(
        text.contains("Precomputed summary of early turns."),
        "{text}"
    );
}

#[tokio::test]
async fn precompute_respects_cache_ttl_spend_cap_stale_invalidation_and_cancellation() {
    use bee::context::ContextManager;
    use bee::spend::SpendCap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    // 1. Cold cache (elapsed > cache_ttl_secs) skips precompute.
    let (mut ctx, _) =
        ContextManager::for_session(&precompute_inputs(10_000, true, 300), None, "mock/test")
            .unwrap();
    let t0 = Instant::now();
    ctx.observe_at(1_000, None, t0);
    let mut convo = Conversation::new("sys", "initial task");
    for i in 0..6 {
        push_turn(&mut convo, i, 2_800);
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let bg_model: Arc<dyn Model> = Arc::new(CountingSummaryModel {
        id: "mock/test",
        reply: "cached summary".into(),
        calls: calls.clone(),
        usage: Usage::default(),
    });
    assert!(!ctx.maybe_precompute_at(
        &convo,
        &[],
        bg_model.clone(),
        t0 + Duration::from_secs(301), // past 300s TTL
        t0 + Duration::from_secs(360),
        None,
        None,
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Exhausted SpendCap skips precompute.
    let exhausted = SpendCap::new(0.0);
    assert!(!ctx.maybe_precompute_at(
        &convo,
        &[],
        bg_model.clone(),
        t0 + Duration::from_secs(5),
        t0 + Duration::from_secs(60),
        Some(exhausted),
        None,
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Stale candidate (prefix mutated) is discarded and falls back to synchronous compaction.
    assert!(ctx.maybe_precompute_at(
        &convo,
        &[],
        bg_model.clone(),
        t0 + Duration::from_secs(5),
        t0 + Duration::from_secs(60),
        None,
        None,
    ));
    for _ in 0..50 {
        if ctx.has_ready_precompute() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(ctx.has_ready_precompute());

    // Mutate an early message (invalidating conversation_hash) and cross `hard`.
    if let Message::Assistant { text, .. } = &mut convo.messages[1] {
        *text = Some(format!("MUTATED {}", "a".repeat(2_800)));
    }
    push_turn(&mut convo, 6, 5_500);
    let sync_calls = Arc::new(AtomicUsize::new(0));
    let sync_model = CountingSummaryModel {
        id: "mock/test",
        reply: "fresh synchronous fallback summary".into(),
        calls: sync_calls.clone(),
        usage: Usage::default(),
    };
    let prepared = ctx
        .prepare(
            &mut convo,
            &[],
            &sync_model,
            t0 + Duration::from_secs(60),
            7,
        )
        .await
        .unwrap();
    assert!(!prepared.summary_already_billed);
    assert_eq!(sync_calls.load(Ordering::SeqCst), 1);
    let Message::User { text, .. } = &convo.messages[1] else {
        panic!("expected summary message");
    };
    assert!(
        text.contains("fresh synchronous fallback summary"),
        "{text}"
    );

    // 4. Cancellation / Drop aborts in-flight background task (zero orphan tasks).
    struct SlowModel {
        started: Arc<tokio::sync::Notify>,
        dropped: Arc<AtomicBool>,
    }
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    #[async_trait::async_trait]
    impl Model for SlowModel {
        fn id(&self) -> &str {
            "mock/slow"
        }
        async fn complete(
            &self,
            _conversation: &Conversation,
            _tools: &[ToolSchema],
        ) -> Result<Turn, ModelError> {
            let _guard = DropFlag(self.dropped.clone());
            self.started.notify_one();
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    let (mut ctx2, _) =
        ContextManager::for_session(&precompute_inputs(10_000, true, 3_600), None, "mock/slow")
            .unwrap();
    let mut convo2 = Conversation::new("sys", "initial task");
    for i in 0..6 {
        push_turn(&mut convo2, i, 2_800);
    }
    let started = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let slow: Arc<dyn Model> = Arc::new(SlowModel {
        started: started.clone(),
        dropped: dropped.clone(),
    });
    assert!(ctx2.maybe_precompute(
        &convo2,
        &[],
        slow,
        Instant::now() + Duration::from_secs(60),
        None,
        None,
    ));
    started.notified().await;
    // Forking via clone() must NOT inherit the in-flight task.
    let mut forked = ctx2.clone();
    assert!(!forked.has_pending_precompute());
    // Dropping ctx2 must abort the background task cleanly.
    drop(ctx2);
    for _ in 0..50 {
        if dropped.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "in-flight precompute task was orphaned on Drop!"
    );
}

struct OverflowRecoveryModel {
    agent_attempts: AtomicUsize,
    overflow_on_attempts: Vec<usize>,
    seen_message_bytes: Mutex<Vec<usize>>,
    summary_calls: AtomicUsize,
}

#[async_trait::async_trait]
impl Model for OverflowRecoveryModel {
    fn id(&self) -> &str {
        "mock/overflow-recovery"
    }

    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        if convo.system.starts_with(SUMMARY_PROMPT) {
            self.summary_calls.fetch_add(1, Ordering::SeqCst);
            return Ok(text("compact summary of earlier turns", None));
        }
        let attempt = self.agent_attempts.fetch_add(1, Ordering::SeqCst);
        let bytes = bee::context::budget::estimate_bytes(convo, tools);
        self.seen_message_bytes.lock().unwrap().push(bytes);

        if self.overflow_on_attempts.contains(&attempt) {
            return Err(ModelError::ContextOverflow(
                "prompt is too long: 150000 tokens > 128000 maximum".into(),
            ));
        }
        match attempt {
            0 | 1 => Ok(Turn {
                text: None,
                tool_calls: vec![ToolCall {
                    id: format!("c{attempt}"),
                    name: "big_out".into(),
                    arguments: json!({ "n": attempt }),
                    signature: None,
                }],
                usage: None,
                stop: StopReason::ToolUse,
                stop_details: None,
                reasoning: Vec::new(),
            }),
            _ => Ok(text("recovered after emergency compaction", None)),
        }
    }
}

struct BigOutTool;

#[async_trait::async_trait]
impl bee::tools::Tool for BigOutTool {
    fn name(&self) -> &'static str {
        "big_out"
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "big_out".into(),
            description: "returns bulky text".into(),
            parameters: json!({ "type": "object" }),
        }
    }
    async fn call(&self, args: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        ToolResult::ok(format!("chunk-{}: {}", args["n"], "x".repeat(4000)))
    }
}

#[tokio::test]
async fn emergency_compaction_recovers_from_simulated_provider_overflow_and_retries_once() {
    // 1. Simulated provider overflow on turn 3 (attempt index 2) triggers one emergency compaction
    //    pass and succeeds on retry.
    let model = OverflowRecoveryModel {
        agent_attempts: AtomicUsize::new(0),
        overflow_on_attempts: vec![2],
        seen_message_bytes: Mutex::new(Vec::new()),
        summary_calls: AtomicUsize::new(0),
    };
    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(BigOutTool));
    let mut sb = Sandbox::host(vec![]);
    let sc = scenario("overflow-recovery", &["big_out"], 6, 30);
    let opts = LoopOptions {
        context: ContextInputs {
            config: ContextConfig {
                window_tokens: Some(200_000),
                ..Default::default()
            },
            provider_window: None,
            max_tokens: Some(1024),
        },
        ..LoopOptions::default()
    };

    let transcript = run_loop(&model, &sc, &mut reg, &mut sb, &opts).await;
    assert_eq!(
        transcript.status,
        EpisodeStatus::Completed,
        "expected recovery after emergency compaction, got {:?}",
        transcript.status
    );
    assert!(
        !transcript.compactions.is_empty(),
        "expected emergency compaction event to be recorded"
    );
    let seen = model.seen_message_bytes.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "2 tool turns + 1 overflow + 1 retried turn");
    assert!(
        seen[3] < seen[2],
        "retried turn must send fewer bytes after emergency compaction: before={} after={}",
        seen[2],
        seen[3]
    );

    // 2. If the provider STILL returns ContextOverflow after the single emergency compaction retry,
    //    the episode stops cleanly as ContextExhausted (at most one retry per turn).
    let persistent = OverflowRecoveryModel {
        agent_attempts: AtomicUsize::new(0),
        overflow_on_attempts: vec![2, 3],
        seen_message_bytes: Mutex::new(Vec::new()),
        summary_calls: AtomicUsize::new(0),
    };
    let mut sb2 = Sandbox::host(vec![]);
    let transcript2 = run_loop(&persistent, &sc, &mut reg, &mut sb2, &opts).await;
    assert!(
        matches!(transcript2.status, EpisodeStatus::ContextExhausted { .. }),
        "expected ContextExhausted when retry also overflows, got {:?}",
        transcript2.status
    );
    assert_eq!(
        persistent.agent_attempts.load(Ordering::SeqCst),
        4,
        "must retry at most once per turn"
    );

    // 3. `[context] compaction = false` holds on an overflow too: no paid summary call, no
    //    rewritten history, no compaction event. The overflow ends the episode instead.
    let switched_off = OverflowRecoveryModel {
        agent_attempts: AtomicUsize::new(0),
        overflow_on_attempts: vec![2],
        seen_message_bytes: Mutex::new(Vec::new()),
        summary_calls: AtomicUsize::new(0),
    };
    let mut off_opts = LoopOptions {
        context: opts.context,
        ..LoopOptions::default()
    };
    off_opts.context.config.compaction = Some(false);
    let mut sb3 = Sandbox::host(vec![]);
    let transcript3 = run_loop(&switched_off, &sc, &mut reg, &mut sb3, &off_opts).await;
    assert_eq!(
        switched_off.summary_calls.load(Ordering::SeqCst),
        0,
        "compaction is off: no summary call may be made"
    );
    assert!(
        transcript3.compactions.is_empty(),
        "compaction is off: history must not be rewritten: {:?}",
        transcript3.compactions
    );
    assert!(
        matches!(transcript3.status, EpisodeStatus::ContextExhausted { .. }),
        "expected the overflow to end the episode, got {:?}",
        transcript3.status
    );
}

/// The REPL recovers from a provider's refusal for length as the episode loop does: one hard
/// compaction, one retry, and `ContextExhausted` when the retry is refused too.
#[tokio::test]
async fn the_repl_compacts_and_retries_once_after_a_provider_overflow() {
    async fn exchange(
        overflow_on_attempts: Vec<usize>,
        compaction: bool,
    ) -> (OverflowRecoveryModel, bee::repl::ExchangeResult) {
        let model = OverflowRecoveryModel {
            agent_attempts: AtomicUsize::new(0),
            overflow_on_attempts,
            seen_message_bytes: Mutex::new(Vec::new()),
            summary_calls: AtomicUsize::new(0),
        };
        let config = ReplConfig {
            context: inputs(200_000, compaction),
            ..ReplConfig::default()
        };
        let mut registry = ToolRegistry::new();
        registry.insert(Box::new(BigOutTool));
        let mut convo = Conversation {
            system: "test".into(),
            messages: Vec::new(),
        };
        let result = run_exchange(
            "go",
            &model,
            &mut convo,
            &mut registry,
            &mut Sandbox::host(vec![]),
            &config,
            &Lines(Mutex::new(Vec::new())),
            &Arc::new(Mutex::new(VecDeque::new())),
            None,
        )
        .await;
        (model, result)
    }
    use bee::repl::ExchangeOutcome;

    let (model, recovered) = exchange(vec![2], true).await;
    assert!(
        matches!(recovered.outcome, ExchangeOutcome::Responded),
        "{:?}",
        recovered.outcome
    );
    assert!(!recovered.compactions.is_empty());
    let seen = model.seen_message_bytes.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "2 tool turns + 1 overflow + 1 retried turn");
    assert!(seen[3] < seen[2], "the retry is smaller: {seen:?}");

    let (model, refused) = exchange(vec![2, 3], true).await;
    assert!(
        matches!(refused.outcome, ExchangeOutcome::ContextExhausted(_)),
        "{:?}",
        refused.outcome
    );
    assert_eq!(model.agent_attempts.load(Ordering::SeqCst), 4);

    let (model, off) = exchange(vec![2], false).await;
    assert!(matches!(off.outcome, ExchangeOutcome::ContextExhausted(_)));
    assert_eq!(model.agent_attempts.load(Ordering::SeqCst), 3);
    assert!(off.compactions.is_empty());
}

/// Elision edits the cached prefix, so it waits for a whole batch: one result at a time, every turn,
/// would cost a cache rewrite per turn.
#[tokio::test]
async fn elision_frees_a_whole_batch_or_waits() {
    // Prose that elision cannot touch keeps the estimate over `soft` after each pass.
    let m = TestModel::new(40, Summary::Ok, content_2k).with_assistant_prose(900);
    let r = episode(&m, inputs(16_384, true)).await;
    let budget = f64::from(
        bee::context::ContextManager::for_session(&inputs(16_384, true), None, m.id())
            .unwrap()
            .0
            .working_tokens(),
    );
    let elided: Vec<_> =
        r.t.compactions
            .iter()
            .filter(|e| e.kind == CompactionKind::Elided)
            .collect();
    assert!(!elided.is_empty());
    for e in elided {
        let freed = f64::from(e.before_tokens - e.after_tokens);
        assert!(
            freed >= budget * 0.10 - 1.0 || f64::from(e.before_tokens) >= budget * 0.85 - 1.0,
            "a small elision under `hard`: {e:?}"
        );
    }
}

/// A fold states what bee knows itself: the files touched and the plan as it stands. The next fold
/// replaces that state, whether it summarizes or removes, and a resumed session keeps it.
#[tokio::test]
async fn a_fold_states_the_files_touched_and_the_plan() {
    use bee::context::ContextManager;
    use std::time::{Duration, Instant};

    fn edit(convo: &mut Conversation, n: usize) {
        let id = format!("w{n}");
        convo.messages.push(Message::Assistant {
            text: None,
            tool_calls: vec![ToolCall {
                id: id.clone(),
                name: "edit_file".into(),
                arguments: json!({ "path": format!("src/file_{n}.rs") }),
                signature: None,
            }],
            reasoning: Vec::new(),
        });
        convo.messages.push(Message::ToolResult {
            call_id: id,
            name: "edit_file".into(),
            content: "edited".into(),
            is_error: false,
            provenance: bee::provider::Provenance::Child,
            attachments: Vec::new(),
        });
    }
    fn packets(convo: &Conversation) -> Vec<&str> {
        convo
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::User { text, .. } if text.contains("source=\"bee:state\"") => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect()
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let plan = bee::plan::SharedPlan::default();
    plan.lock()
        .unwrap()
        .add("m1", "wire the parser", "tests pass", None)
        .unwrap();
    let (mut ctx, _) =
        ContextManager::for_session(&inputs(64_000, true), None, "mock/compaction").unwrap();
    ctx.track_plan(&plan);
    let mut convo = Conversation::new("s", "go");
    for n in 0..3 {
        edit(&mut convo, n);
    }
    let ok = TestModel::new(0, Summary::Ok, content_600);
    ctx.compact_now(&mut convo, &[], &ok, deadline, 0)
        .await
        .unwrap();
    let first = packets(&convo);
    assert_eq!(first.len(), 1);
    assert!(first[0].contains("[pending] m1: wire the parser"));
    assert!(first[0].contains("src/file_0.rs") && first[0].contains("src/file_1.rs"));
    assert!(
        !first[0].contains("src/file_2.rs"),
        "the newest turn is still in the conversation"
    );

    // Through a session record.
    let snapshot = ctx.compaction_snapshot(&convo.messages).unwrap();
    let stored = serde_json::from_str(&serde_json::to_string(&snapshot).unwrap()).unwrap();
    let (mut ctx, _) =
        ContextManager::for_session(&inputs(64_000, true), None, "mock/compaction").unwrap();
    ctx.restore_compaction(stored, &convo.messages).unwrap();
    plan.lock().unwrap().start("m1").unwrap();
    ctx.track_plan(&plan);

    // The next fold loses its summary call: the marker carries the state, and only the marker.
    edit(&mut convo, 3);
    let failing = TestModel::new(0, Summary::Fail, content_600);
    let (compacted, _) = ctx
        .emergency_compact(&mut convo, &[], &failing, deadline, 1)
        .await;
    assert!(compacted);
    let second = packets(&convo);
    assert_eq!(second.len(), 1, "state is replaced, not stacked");
    assert!(second[0].starts_with("[bee] "), "{}", second[0]);
    assert!(second[0].contains("[in progress] m1: wire the parser"));
    for n in 0..3 {
        assert!(second[0].contains(&format!("src/file_{n}.rs")));
    }
    assert!(ctx.compaction_snapshot(&convo.messages).is_some());
}
