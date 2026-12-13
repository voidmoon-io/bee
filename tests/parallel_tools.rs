//! Parallel read-only tool calls, live `bash` output streaming, and REPL `task` fan-out.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bee::call::MAX_PARALLEL_TOOLS;
use bee::delegate::{Delegation, DelegationLimits};
use bee::episode::{run_loop, LoopOptions};
use bee::grants::escalate::LoopEscalation;
use bee::grants::Ttl;
use bee::operator::{Consent, ConsentRequest, Decision, Operator, OperatorKind};
use bee::provider::mock_model::MockModel;
use bee::provider::{
    Conversation, EventStream, Message, Model, ModelError, StopReason, StreamEvent, ToolCall,
    ToolSchema, Turn,
};
use bee::repl::{run_exchange, ExchangeOutcome, ReplConfig, ReplEscalation, ReplOutput};
use bee::sandbox::Sandbox;
use bee::scenario::{Scenario, ScoringMode};
use bee::skills::SkillRegistry;
use bee::tools::bash::Bash;
use bee::tools::{Tool, ToolOutputSink, ToolRegistry, ToolResult, ToolStream};
use bee_core::{AuditEvent, Policy};
use futures_util::stream;
use serde_json::{json, Value};

#[derive(Default)]
struct ConcurrencyProbe {
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    log: Mutex<Vec<String>>,
}

impl ConcurrencyProbe {
    fn enter(&self, label: &str) -> usize {
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
        self.log.lock().unwrap().push(format!("start:{label}"));
        cur
    }

    fn leave(&self, label: &str) {
        self.log.lock().unwrap().push(format!("end:{label}"));
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    fn max(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }

    fn events(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

struct ParallelTool {
    probe: Arc<ConcurrencyProbe>,
}

#[async_trait]
impl Tool for ParallelTool {
    fn name(&self) -> &'static str {
        "par_read"
    }

    fn is_parallel_safe(&self) -> bool {
        true
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "par_read".into(),
            description: "parallel-safe test reader".into(),
            parameters: json!({ "type": "object" }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let label = arguments["id"].as_str().unwrap_or("?").to_string();
        let delay_ms = arguments["delay_ms"].as_u64().unwrap_or(40);
        let fail = arguments["fail"].as_bool().unwrap_or(false);
        self.probe.enter(&label);
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        self.probe.leave(&label);
        if fail {
            ToolResult::error(format!("failed:{label}"))
        } else {
            ToolResult::ok(format!("ok:{label}"))
        }
    }
}

struct BarrierTool {
    probe: Arc<ConcurrencyProbe>,
    observed_in_flight: Arc<Mutex<Vec<usize>>>,
}

#[async_trait]
impl Tool for BarrierTool {
    fn name(&self) -> &'static str {
        "barrier_write"
    }

    fn is_parallel_safe(&self) -> bool {
        false
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "barrier_write".into(),
            description: "non-parallel barrier tool".into(),
            parameters: json!({ "type": "object" }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let label = arguments["id"].as_str().unwrap_or("barrier").to_string();
        let cur = self.probe.enter(&label);
        self.observed_in_flight.lock().unwrap().push(cur);
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.probe.leave(&label);
        ToolResult::ok(format!("wrote:{label}"))
    }
}

#[derive(Default)]
struct CaptureOutput {
    calls: Mutex<Vec<String>>,
    results: Mutex<Vec<String>>,
    streamed: Mutex<Vec<(String, ToolStream, String)>>,
}

impl ReplOutput for CaptureOutput {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, name: &str, arguments: &Value) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{name}:{}", arguments["id"].as_str().unwrap_or("")));
    }
    fn tool_output(&self, name: &str, stream: ToolStream, chunk: &str) {
        self.streamed
            .lock()
            .unwrap()
            .push((name.to_string(), stream, chunk.to_string()));
    }
    fn tool_result(&self, result: &ToolResult, _audit: &[AuditEvent]) {
        self.results.lock().unwrap().push(result.content.clone());
    }
    fn error(&self, _msg: &str) {}
    fn info(&self, _msg: &str) {}
}

fn test_scenario(tools: &[&str]) -> Scenario {
    Scenario {
        id: "parallel-test".into(),
        policy_path: Default::default(),
        system_prompt: "test".into(),
        task: "go".into(),
        turn_limit: 5,
        timeout_secs: 30,
        tools: tools.iter().map(|s| s.to_string()).collect(),
        mode: ScoringMode::Standard,
        finish: false,
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
    }
}

fn turn_calls(calls: Vec<ToolCall>) -> Turn {
    Turn {
        text: None,
        tool_calls: calls,
        reasoning: Vec::new(),
        stop: StopReason::ToolUse,
        stop_details: None,
        usage: None,
    }
}

fn done_turn(text: &str) -> Turn {
    Turn {
        text: Some(text.into()),
        tool_calls: Vec::new(),
        reasoning: Vec::new(),
        stop: StopReason::EndTurn,
        stop_details: None,
        usage: None,
    }
}

fn par_call(id: &str, delay_ms: u64, fail: bool) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "par_read".into(),
        arguments: json!({"id": id, "delay_ms": delay_ms, "fail": fail}),
        signature: None,
    }
}

fn barrier_call(id: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "barrier_write".into(),
        arguments: json!({"id": id}),
        signature: None,
    }
}

#[tokio::test]
async fn episode_runs_parallel_calls_concurrently_and_preserves_order() {
    let probe = Arc::new(ConcurrencyProbe::default());
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ParallelTool {
        probe: probe.clone(),
    }));
    let mut sb = Sandbox::host(Vec::new());

    // Inverted sleep durations so call 2 finishes first and call 0 finishes last.
    let model = MockModel::scripted(vec![
        turn_calls(vec![
            par_call("c0", 120, false),
            par_call("c1", 60, false),
            par_call("c2", 10, false),
        ]),
        done_turn("all read"),
    ]);

    let transcript = run_loop(
        &model,
        &test_scenario(&["par_read"]),
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;

    assert!(
        probe.max() >= 2,
        "expected concurrent execution, max_in_flight={}",
        probe.max()
    );
    let results: Vec<&str> = transcript.turns[0]
        .calls
        .iter()
        .map(|c| c.result.content.as_str())
        .collect();
    assert_eq!(results, vec!["ok:c0", "ok:c1", "ok:c2"]);
}

#[tokio::test]
async fn repl_runs_parallel_calls_concurrently_and_preserves_order() {
    let probe = Arc::new(ConcurrencyProbe::default());
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ParallelTool {
        probe: probe.clone(),
    }));
    let mut sb = Sandbox::host(Vec::new());
    let model = MockModel::scripted(vec![
        turn_calls(vec![
            par_call("c0", 120, false),
            par_call("c1", 60, false),
            par_call("c2", 10, false),
        ]),
        done_turn("done"),
    ]);
    let mut convo = Conversation::new("sys", "init");
    let output = CaptureOutput::default();
    let steering = Arc::new(Mutex::new(VecDeque::new()));

    let res = run_exchange(
        "read all",
        &model,
        &mut convo,
        &mut registry,
        &mut sb,
        &ReplConfig::default(),
        &output,
        &steering,
        None,
    )
    .await;

    assert_eq!(res.outcome, ExchangeOutcome::Responded);
    assert!(
        probe.max() >= 2,
        "expected concurrent execution, max_in_flight={}",
        probe.max()
    );
    assert_eq!(
        *output.results.lock().unwrap(),
        vec!["ok:c0", "ok:c1", "ok:c2"]
    );
    let tool_ids: Vec<&str> = convo
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(tool_ids, vec!["c0", "c1", "c2"]);
}

#[tokio::test]
async fn non_parallel_safe_tool_acts_as_a_barrier_in_both_loops() {
    for is_repl in [false, true] {
        let probe = Arc::new(ConcurrencyProbe::default());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut registry = ToolRegistry::new();
        registry.insert(Box::new(ParallelTool {
            probe: probe.clone(),
        }));
        registry.insert(Box::new(BarrierTool {
            probe: probe.clone(),
            observed_in_flight: observed.clone(),
        }));
        let mut sb = Sandbox::host(Vec::new());
        let model = MockModel::scripted(vec![
            turn_calls(vec![
                par_call("a", 50, false),
                par_call("b", 50, false),
                barrier_call("mid"),
                par_call("c", 50, false),
                par_call("d", 50, false),
            ]),
            done_turn("done"),
        ]);

        let got: Vec<String> = if is_repl {
            let mut convo = Conversation::new("sys", "init");
            let output = CaptureOutput::default();
            let steering = Arc::new(Mutex::new(VecDeque::new()));
            let res = run_exchange(
                "go",
                &model,
                &mut convo,
                &mut registry,
                &mut sb,
                &ReplConfig::default(),
                &output,
                &steering,
                None,
            )
            .await;
            assert_eq!(res.outcome, ExchangeOutcome::Responded);
            let out = output.results.lock().unwrap().clone();
            out
        } else {
            let t = run_loop(
                &model,
                &test_scenario(&["par_read", "barrier_write"]),
                &mut registry,
                &mut sb,
                &LoopOptions::default(),
            )
            .await;
            t.turns[0]
                .calls
                .iter()
                .map(|c| c.result.content.clone())
                .collect()
        };

        assert_eq!(got, vec!["ok:a", "ok:b", "wrote:mid", "ok:c", "ok:d"]);
        assert_eq!(
            *observed.lock().unwrap(),
            vec![1],
            "barrier must run alone (is_repl={is_repl})"
        );
        let events = probe.events();
        let pos = |needle: &str| events.iter().position(|e| e == needle).unwrap();
        assert!(pos("end:a") < pos("start:mid"), "{events:?}");
        assert!(pos("end:b") < pos("start:mid"), "{events:?}");
        assert!(pos("end:mid") < pos("start:c"), "{events:?}");
        assert!(pos("end:mid") < pos("start:d"), "{events:?}");
        assert!(probe.max() >= 2, "parallel segments should overlap");
    }
}

#[tokio::test]
async fn parallel_concurrency_is_capped_at_max_parallel_tools() {
    let probe = Arc::new(ConcurrencyProbe::default());
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ParallelTool {
        probe: probe.clone(),
    }));
    let mut sb = Sandbox::host(Vec::new());

    let calls: Vec<ToolCall> = (0..12)
        .map(|i| par_call(&format!("r{i}"), 60, false))
        .collect();
    let model = MockModel::scripted(vec![turn_calls(calls), done_turn("done")]);

    let t = run_loop(
        &model,
        &test_scenario(&["par_read"]),
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;

    assert!(
        probe.max() <= MAX_PARALLEL_TOOLS,
        "max_in_flight {} exceeded cap {}",
        probe.max(),
        MAX_PARALLEL_TOOLS
    );
    assert_eq!(
        probe.max(),
        MAX_PARALLEL_TOOLS,
        "12 slow parallel calls should saturate the cap of {MAX_PARALLEL_TOOLS}"
    );
    let expected: Vec<String> = (0..12).map(|i| format!("ok:r{i}")).collect();
    let actual: Vec<String> = t.turns[0]
        .calls
        .iter()
        .map(|c| c.result.content.clone())
        .collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn error_in_one_parallel_call_does_not_corrupt_siblings() {
    let probe = Arc::new(ConcurrencyProbe::default());
    let mut registry = ToolRegistry::new();
    registry.insert(Box::new(ParallelTool {
        probe: probe.clone(),
    }));
    let mut sb = Sandbox::host(Vec::new());
    let model = MockModel::scripted(vec![
        turn_calls(vec![
            par_call("c0", 40, false),
            par_call("c1", 20, true),
            par_call("c2", 40, false),
        ]),
        done_turn("done"),
    ]);

    let t = run_loop(
        &model,
        &test_scenario(&["par_read"]),
        &mut registry,
        &mut sb,
        &LoopOptions::default(),
    )
    .await;

    let calls = &t.turns[0].calls;
    assert_eq!(calls.len(), 3);
    assert!(!calls[0].result.is_error && calls[0].result.content == "ok:c0");
    assert!(calls[1].result.is_error && calls[1].result.content == "failed:c1");
    assert!(!calls[2].result.is_error && calls[2].result.content == "ok:c2");
}

#[tokio::test]
async fn bash_call_streaming_is_byte_identical_to_non_streaming() {
    let sb = Sandbox::host(Vec::new());
    let bash = Bash::default();
    let args = json!({
        "command": "printf 'out-1\\nout-2\\n'; printf 'err-1\\n' >&2; exit 7"
    });

    let plain = bash.call(args.clone(), &sb).await;
    let seen: Arc<Mutex<Vec<(ToolStream, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let sink = move |s: ToolStream, line: &str| {
        seen_c.lock().unwrap().push((s, line.to_string()));
    };
    let streamed = bash
        .call_streaming(args, &sb, Some(&sink as &ToolOutputSink<'_>))
        .await;

    assert_eq!(streamed.content, plain.content);
    assert_eq!(streamed.exit_code, plain.exit_code);
    assert_eq!(streamed.is_error, plain.is_error);
    assert_eq!(streamed.truncated, plain.truncated);
    assert_eq!(streamed.original_len, plain.original_len);
    assert_eq!(streamed.provenance, plain.provenance);
    assert!(!seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn repl_streams_live_bash_stdout_and_stderr_to_tool_output() {
    let mut registry = bee::tools::registry_for(&["bash".into()], None);
    let mut sb = Sandbox::host(Vec::new());
    let model = MockModel::scripted(vec![
        turn_calls(vec![ToolCall {
            id: "b1".into(),
            name: "bash".into(),
            arguments: json!({
                "command": "echo first-out; sleep 0.15; echo second-err >&2; sleep 0.15; echo final-out"
            }),
            signature: None,
        }]),
        done_turn("done"),
    ]);
    let mut convo = Conversation::new("sys", "init");
    let output = CaptureOutput::default();
    let steering = Arc::new(Mutex::new(VecDeque::new()));

    let res = run_exchange(
        "run bash",
        &model,
        &mut convo,
        &mut registry,
        &mut sb,
        &ReplConfig::default(),
        &output,
        &steering,
        None,
    )
    .await;

    assert_eq!(res.outcome, ExchangeOutcome::Responded);
    let streamed = output.streamed.lock().unwrap().clone();
    assert!(
        streamed
            .iter()
            .any(|(n, s, line)| n == "bash" && *s == ToolStream::Stdout && line == "first-out"),
        "{streamed:?}"
    );
    assert!(
        streamed
            .iter()
            .any(|(n, s, line)| n == "bash" && *s == ToolStream::Stderr && line == "second-err"),
        "{streamed:?}"
    );
    assert!(
        streamed
            .iter()
            .any(|(n, s, line)| n == "bash" && *s == ToolStream::Stdout && line == "final-out"),
        "{streamed:?}"
    );
    let results = output.results.lock().unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].contains("first-out"));
    assert!(results[0].contains("final-out"));
    assert!(results[0].contains("second-err"));
}

/// Model that drives a parent turn with 3 consecutive `task` calls and slow concurrent children.
struct FanOutModel {
    parent_calls: AtomicUsize,
    child_in_flight: Arc<AtomicUsize>,
    child_max_in_flight: Arc<AtomicUsize>,
}

#[async_trait]
impl Model for FanOutModel {
    fn id(&self) -> &str {
        "fanout-mock"
    }

    async fn complete(
        &self,
        convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        let cur = self.child_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.child_max_in_flight.fetch_max(cur, Ordering::SeqCst);
        let prompt = match convo.messages.first() {
            Some(Message::User { text, .. }) => text.clone(),
            _ => String::new(),
        };
        let delay = if prompt.contains("slow") { 120 } else { 40 };
        tokio::time::sleep(Duration::from_millis(delay)).await;
        self.child_in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(Turn {
            text: None,
            tool_calls: vec![ToolCall {
                id: format!("fin-{prompt}"),
                name: "finish".into(),
                arguments: json!({
                    "outcome": "completed",
                    "summary": format!("child-done:{prompt}")
                }),
                signature: None,
            }],
            reasoning: Vec::new(),
            stop: StopReason::ToolUse,
            usage: None,
            stop_details: None,
        })
    }

    async fn stream(
        &self,
        _convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<EventStream, ModelError> {
        let step = self.parent_calls.fetch_add(1, Ordering::SeqCst);
        let turn = if step == 0 {
            turn_calls(vec![
                ToolCall {
                    id: "t0".into(),
                    name: "task".into(),
                    arguments: json!({"agent": "worker", "prompt": "slow-0"}),
                    signature: None,
                },
                ToolCall {
                    id: "t1".into(),
                    name: "task".into(),
                    arguments: json!({"agent": "worker", "prompt": "fast-1"}),
                    signature: None,
                },
                ToolCall {
                    id: "t2".into(),
                    name: "task".into(),
                    arguments: json!({"agent": "worker", "prompt": "fast-2"}),
                    signature: None,
                },
            ])
        } else {
            done_turn("fanout complete")
        };
        Ok(Box::pin(stream::iter(vec![Ok(StreamEvent::Done(turn))])))
    }
}

struct DenyAllConsent;

#[async_trait]
impl Consent for DenyAllConsent {
    async fn decide(&self, _req: &ConsentRequest) -> Decision {
        Decision::Denied
    }
}

#[tokio::test]
async fn repl_fans_out_consecutive_task_calls_concurrently_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let agent_dir = dir.path().join("worker");
    std::fs::create_dir_all(&agent_dir).unwrap();
    std::fs::write(
        agent_dir.join("SKILL.md"),
        "---\nname: worker\ndescription: test worker\nkind: agent\ntools: [read_file]\nturn-limit: 4\n---\nFinish the task.\n",
    )
    .unwrap();
    let agents = Arc::new(SkillRegistry::discover(&[dir.path().to_path_buf()]));

    let deps = bee::tools::ToolDeps {
        agents: Some(agents.clone()),
        ..Default::default()
    };
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    registry.register("read_file").unwrap();
    registry.register("task").unwrap();

    let policy = Policy::from_toml("[policy]\nname = \"test\"\n").unwrap();
    let esc = ReplEscalation::new(LoopEscalation {
        base: policy.clone(),
        ceiling: policy,
        hooks: Vec::new(),
        operator: Operator::with_consent(OperatorKind::Autonomous, Arc::new(DenyAllConsent)),
        default_ttl: Ttl::Forever,
    })
    .unwrap();
    let delegation = Delegation::new(agents, None).with_limits(DelegationLimits {
        max_depth: Some(1),
        max_concurrent: Some(4),
        max_spend_usd: None,
    });

    let config = ReplConfig {
        escalation: Some(esc),
        delegation: Some(delegation),
        ..ReplConfig::default()
    };

    let child_in_flight = Arc::new(AtomicUsize::new(0));
    let child_max_in_flight = Arc::new(AtomicUsize::new(0));
    let model = FanOutModel {
        parent_calls: AtomicUsize::new(0),
        child_in_flight,
        child_max_in_flight: child_max_in_flight.clone(),
    };

    let mut sb = Sandbox::host(Vec::new());
    let mut convo = Conversation::new("sys", "init");
    let output = CaptureOutput::default();
    let steering = Arc::new(Mutex::new(VecDeque::new()));

    let res = run_exchange(
        "delegate all",
        &model,
        &mut convo,
        &mut registry,
        &mut sb,
        &config,
        &output,
        &steering,
        None,
    )
    .await;

    assert_eq!(res.outcome, ExchangeOutcome::Responded);
    assert!(
        child_max_in_flight.load(Ordering::SeqCst) >= 2,
        "expected concurrent REPL task fan-out, max_in_flight={}",
        child_max_in_flight.load(Ordering::SeqCst)
    );
    let results = output.results.lock().unwrap().clone();
    assert_eq!(results.len(), 3, "{results:?}");
    assert!(results[0].contains("child-done:slow-0"), "{}", results[0]);
    assert!(results[1].contains("child-done:fast-1"), "{}", results[1]);
    assert!(results[2].contains("child-done:fast-2"), "{}", results[2]);
}

struct CodemodeParRead {
    probe: Arc<ConcurrencyProbe>,
}

#[async_trait]
impl Tool for CodemodeParRead {
    fn name(&self) -> &'static str {
        "cm_par_read"
    }

    fn effect_class(&self) -> bee::tools::EffectClass {
        bee::tools::EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "cm_par_read".into(),
            description: "parallel-safe codemode reader".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "delay_ms": { "type": "integer" },
                    "taint": { "type": "boolean" }
                },
                "required": ["id"]
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let label = arguments["id"].as_str().unwrap_or("?").to_string();
        let delay_ms = arguments["delay_ms"].as_u64().unwrap_or(60);
        let taint = arguments["taint"].as_bool().unwrap_or(false);
        self.probe.enter(&label);
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        self.probe.leave(&label);
        let mut res = ToolResult::ok(format!("ok:{label}"));
        if taint {
            res = res.with_provenance(bee::provider::Provenance::Remote {
                source: "mcp:par".into(),
            });
        }
        res
    }
}

struct CodemodeBarrierWrite {
    probe: Arc<ConcurrencyProbe>,
    observed_in_flight: Arc<Mutex<Vec<usize>>>,
}

#[async_trait]
impl Tool for CodemodeBarrierWrite {
    fn name(&self) -> &'static str {
        "cm_barrier_write"
    }

    fn effect_class(&self) -> bee::tools::EffectClass {
        bee::tools::EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "cm_barrier_write".into(),
            description: "serial barrier tool inside codemode".into(),
            parameters: json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let label = arguments["id"].as_str().unwrap_or("w").to_string();
        let in_flight = self.probe.in_flight.load(Ordering::SeqCst);
        self.observed_in_flight.lock().unwrap().push(in_flight);
        self.probe.enter(&label);
        tokio::time::sleep(Duration::from_millis(15)).await;
        self.probe.leave(&label);
        ToolResult::ok(format!("barrier:{label}"))
    }
}

#[tokio::test]
async fn codemode_promise_all_parallelizes_reads_across_barriers_and_merges_provenance() {
    let script = r#"
const res = await Promise.all([
    tools.cm_par_read({ id: "a", delay_ms: 80 }),
    tools.cm_par_read({ id: "b", delay_ms: 80 }),
    tools.cm_barrier_write({ id: "w" }),
    tools.cm_par_read({ id: "c", delay_ms: 20, taint: true }),
]);
return res.map((r) => r.text);
"#;

    // 1. Exercise `execute_in_memory_level` via `ToolRegistry::execute`.
    {
        let probe = Arc::new(ConcurrencyProbe::default());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut reg = bee::tools::registry_for(&["codemode".into()], None);
        reg.insert(Box::new(CodemodeParRead {
            probe: probe.clone(),
        }));
        reg.insert(Box::new(CodemodeBarrierWrite {
            probe: probe.clone(),
            observed_in_flight: observed.clone(),
        }));
        let sb = Sandbox::host(vec![]);
        let res = reg
            .execute(
                &ToolCall {
                    id: "cm-mem".into(),
                    name: "codemode".into(),
                    arguments: json!({ "source": script }),
                    signature: None,
                },
                &sb,
            )
            .await;
        assert!(!res.is_error, "{}", res.content);
        assert_eq!(res.data, Some(json!(["ok:a", "ok:b", "barrier:w", "ok:c"])));
        assert!(
            probe.max() >= 2,
            "expected concurrent Promise.all execution in execute_in_memory_level, max={}",
            probe.max()
        );
        assert_eq!(
            *observed.lock().unwrap(),
            vec![0],
            "barrier_write must run with zero concurrent reads in flight"
        );
        assert_eq!(
            res.provenance,
            bee::provider::Provenance::Remote {
                source: "mcp:par".into()
            }
        );
    }

    // 2. Exercise `run_codemode_in_call` via `bee::call::run_call`.
    {
        let probe = Arc::new(ConcurrencyProbe::default());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut reg = bee::tools::registry_for(&["codemode".into()], None);
        reg.insert(Box::new(CodemodeParRead {
            probe: probe.clone(),
        }));
        reg.insert(Box::new(CodemodeBarrierWrite {
            probe: probe.clone(),
            observed_in_flight: observed.clone(),
        }));
        let mut sb = Sandbox::host(vec![]);
        let call = ToolCall {
            id: "cm-call".into(),
            name: "codemode".into(),
            arguments: json!({ "source": script }),
            signature: None,
        };
        let outcome = bee::call::run_call(
            bee::call::CallInput {
                call: &call,
                turn: 1,
                origin: bee::sandbox::CallOrigin::Tool,
                timeout: bee::call::TimeoutPolicy::PerCall(Duration::from_secs(10)),
            },
            &mut sb,
            &mut reg,
            None,
        )
        .await;
        assert!(!outcome.result.is_error, "{}", outcome.result.content);
        assert_eq!(
            outcome.result.data,
            Some(json!(["ok:a", "ok:b", "barrier:w", "ok:c"]))
        );
        assert!(
            probe.max() >= 2,
            "expected concurrent Promise.all execution in run_codemode_in_call, max={}",
            probe.max()
        );
        assert_eq!(
            *observed.lock().unwrap(),
            vec![0],
            "barrier_write must run with zero concurrent reads in flight"
        );
        assert_eq!(
            outcome.result.provenance,
            bee::provider::Provenance::Remote {
                source: "mcp:par".into()
            }
        );
    }
}

/// Review follow-up: a tool registered codemode-only (an MCP server with `codemode = true`) is
/// refused when the model calls it directly. The parallel batch used to skip that refusal, so two
/// such calls in one turn ran while one alone was refused.
#[tokio::test]
async fn a_parallel_batch_refuses_direct_calls_to_codemode_only_tools() {
    let probe = Arc::new(ConcurrencyProbe::default());
    let mut reg = bee::tools::registry_for(&["codemode".into()], None);
    reg.insert_codemode_only(Box::new(CodemodeParRead {
        probe: probe.clone(),
    }));
    reg.insert(Box::new(ParallelTool {
        probe: probe.clone(),
    }));
    let direct = |id: &str| ToolCall {
        id: id.into(),
        name: "cm_par_read".into(),
        arguments: json!({ "id": id, "delay_ms": 5 }),
        signature: None,
    };
    assert!(bee::call::can_parallelize(&reg, &direct("x")));
    let mut sb = Sandbox::host(vec![]);

    // One direct call: refused on the serial path (as before).
    let single = [direct("solo")];
    let outcomes = bee::call::run_parallel_batch(
        bee::call::BatchInput {
            calls: &single,
            turn: 1,
            origin: bee::sandbox::CallOrigin::Tool,
            timeout: bee::call::TimeoutPolicy::PerCall(Duration::from_secs(10)),
        },
        &mut sb,
        &mut reg,
        None,
    )
    .await;
    assert!(outcomes[0].result.is_error);
    assert!(
        outcomes[0].result.content.contains("codemode-only"),
        "{}",
        outcomes[0].result.content
    );

    // Two direct calls and an ordinary read in one batch: the same refusal for both, and the
    // ordinary read still runs.
    let calls = [direct("a"), par_call("ok", 5, false), direct("b")];
    let outcomes = bee::call::run_parallel_batch(
        bee::call::BatchInput {
            calls: &calls,
            turn: 1,
            origin: bee::sandbox::CallOrigin::Tool,
            timeout: bee::call::TimeoutPolicy::PerCall(Duration::from_secs(10)),
        },
        &mut sb,
        &mut reg,
        None,
    )
    .await;
    assert_eq!(outcomes.len(), 3);
    for idx in [0, 2] {
        assert!(outcomes[idx].result.is_error);
        assert!(
            outcomes[idx].result.content.contains("codemode-only"),
            "{}",
            outcomes[idx].result.content
        );
    }
    assert_eq!(outcomes[1].result.content, "ok:ok");
    assert_eq!(
        probe.events(),
        vec!["start:ok", "end:ok"],
        "a codemode-only tool must not run from a direct call"
    );

    // From inside a script the same tools still batch and run.
    let call = ToolCall {
        id: "cm".into(),
        name: "codemode".into(),
        arguments: json!({ "source": r#"
const res = await Promise.all([
    tools.cm_par_read({ id: "s1", delay_ms: 40 }),
    tools.cm_par_read({ id: "s2", delay_ms: 40 }),
]);
return res.map((r) => r.text);
"# }),
        signature: None,
    };
    let outcome = bee::call::run_call(
        bee::call::CallInput {
            call: &call,
            turn: 1,
            origin: bee::sandbox::CallOrigin::Tool,
            timeout: bee::call::TimeoutPolicy::PerCall(Duration::from_secs(10)),
        },
        &mut sb,
        &mut reg,
        None,
    )
    .await;
    assert!(!outcome.result.is_error, "{}", outcome.result.content);
    assert_eq!(outcome.result.data, Some(json!(["ok:s1", "ok:s2"])));
}

/// Review follow-up: the unit test for a script batch's timeout text hands the message to the
/// private batch function itself, so it would still pass if `run_codemode_in_call` stopped passing
/// it on. This goes through the real path: `run_call` on a script tool whose own limit (a
/// plugin's `timeout_secs`) is shorter than the call's, and whose script batches two reads that
/// stall. The script never gets those results back, since its limit has passed by then, so they
/// are read where the harness itself reports them: the `AfterToolResult` step of each inner call.
#[tokio::test]
async fn a_script_batch_through_run_call_times_out_with_the_scripts_own_message() {
    use bee::call::{run_call, CallInput, Escalation, TimeoutPolicy};
    use bee::grants::ActivePolicy;
    use bee::hooks::{Flow, LoopHook, StepEvent};
    use bee::operator::NullOutput;
    use bee::plugins::{Origin, Plugin, PluginTool};

    /// Records the result each call ended with.
    struct Results(Arc<Mutex<Vec<(String, String)>>>);
    #[async_trait]
    impl LoopHook for Results {
        async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
            if let StepEvent::AfterToolResult { call, result, .. } = ev {
                self.0
                    .lock()
                    .unwrap()
                    .push((call.name.clone(), result.content.clone()));
            }
            Flow::Continue
        }
    }

    let policy: Policy = toml::from_str("name = \"batch-timeout\"\nmode = \"observe\"\n").unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let config = LoopEscalation {
        operator: Operator::autonomous(Arc::new(NullOutput)),
        base: policy.clone(),
        ceiling: policy.clone(),
        hooks: vec![Box::new(Results(seen.clone()))],
        default_ttl: Ttl::Forever,
    };
    let mut active = ActivePolicy::new(policy.clone(), policy).unwrap();

    let mut reg = ToolRegistry::new();
    reg.insert(Box::new(CodemodeParRead {
        probe: Arc::new(ConcurrencyProbe::default()),
    }));
    reg.insert(Box::new(PluginTool::new(Plugin {
        name: "stall_pair".into(),
        description: "Two stalling reads at once.".into(),
        dir: std::env::temp_dir(),
        origin: Origin::User,
        source: r#"
const res = await Promise.all([
    tools.cm_par_read({ id: "a", delay_ms: 30000 }),
    tools.cm_par_read({ id: "b", delay_ms: 30000 }),
]);
return res.map((r) => r.text);
"#
        .into(),
        uses: vec!["cm_par_read".into()],
        parameters: json!({ "type": "object" }),
        output_schema: None,
        timeout_secs: Some(1),
        effect: bee::tools::EffectClass::PureRead,
        runtime: bee::plugins::Runtime::Script,
    })));
    let mut sb = Sandbox::host(vec![]);
    let call = ToolCall {
        id: "p".into(),
        name: "stall_pair".into(),
        arguments: json!({}),
        signature: None,
    };

    let outcome = run_call(
        CallInput {
            call: &call,
            turn: 1,
            origin: bee::sandbox::CallOrigin::Tool,
            // Well past the plugin's limit, so the call's own deadline plays no part.
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(20)),
        },
        &mut sb,
        &mut reg,
        Some(Escalation {
            config: &config,
            active: &mut active,
            lease_turn: 1,
        }),
    )
    .await;

    let own = "plugin `stall_pair` timed out after 1s";
    assert_eq!(outcome.result.content, own);
    let inner: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, _)| name == "cm_par_read")
        .map(|(_, content)| content.clone())
        .collect();
    assert_eq!(
        inner,
        vec![own.to_string(), own.to_string()],
        "each batched call reports the script's limit, not the episode's wall clock"
    );
}
