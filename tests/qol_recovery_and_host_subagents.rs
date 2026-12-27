//! Integration tests for two interactive QoL improvements:
//! 1. Provider content-filter / refusal failover, non-poisoning REPL rollback, `/model`, and
//!    on-demand `/compact`.
//! 2. Subagent (`task`) availability and execution out-of-the-box in unscoped `--host` sessions
//!    (`bee repl --host`), while preserving strict policy attenuation whenever a policy is present.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bee::config::FailoverConfig;
use bee::context::{ContextInputs, ContextManager};
use bee::operator::{NullOutput, Operator};
use bee::provider::failover::{FailoverModel, FailoverRoute};
use bee::provider::mock_model::MockModel;
use bee::provider::{
    Conversation, EventStream, Message, Model, ModelError, StopReason, StreamEvent, ToolCall,
    ToolSchema, Turn,
};
use bee::repl::presentation::{execute_meta_command, CommandAction, SessionLedger};
use bee::repl::{
    parse_meta_command, run_exchange, ExchangeOutcome, MetaCommand, ReplConfig, ReplModelProfile,
    ReplOutput, SteeringQueue,
};
use bee::sandbox::Sandbox;
use bee::session::{build, Enforcement, EntryPoint, SessionSpec};
use bee::tools::ToolRegistry;
use bee_core::{Access, Policy};
use futures_util::stream;
use serde_json::json;

/// Scripted model that can return explicit `ModelError`s or `Turn`s for both `complete` & `stream`.
struct ScriptedModel {
    id: String,
    outcomes: Mutex<VecDeque<Result<Turn, ModelError>>>,
    calls: Mutex<usize>,
}

impl ScriptedModel {
    fn new(id: &str, outcomes: Vec<Result<Turn, ModelError>>) -> Arc<Self> {
        Arc::new(Self {
            id: id.into(),
            outcomes: Mutex::new(outcomes.into()),
            calls: Mutex::new(0),
        })
    }

    fn call_count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

#[async_trait]
impl Model for ScriptedModel {
    fn id(&self) -> &str {
        &self.id
    }

    async fn complete(
        &self,
        _convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        *self.calls.lock().unwrap() += 1;
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(Turn::text("done")))
    }

    async fn stream(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<EventStream, ModelError> {
        let turn = self.complete(convo, tools).await?;
        let mut events = Vec::new();
        if let Some(text) = &turn.text {
            events.push(Ok(StreamEvent::TextDelta(text.clone())));
        }
        for tc in &turn.tool_calls {
            events.push(Ok(StreamEvent::ToolCall(tc.clone())));
        }
        events.push(Ok(StreamEvent::Done(turn)));
        Ok(Box::pin(stream::iter(events)))
    }
}

#[derive(Default)]
struct CaptureOutput {
    infos: Mutex<Vec<String>>,
    errors: Mutex<Vec<String>>,
}

impl ReplOutput for CaptureOutput {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &serde_json::Value) {}
    fn tool_result(&self, _result: &bee::tools::ToolResult, _audit: &[bee_core::AuditEvent]) {}
    fn error(&self, msg: &str) {
        self.errors.lock().unwrap().push(msg.to_string());
    }
    fn info(&self, msg: &str) {
        self.infos.lock().unwrap().push(msg.to_string());
    }
}

fn empty_steering() -> SteeringQueue {
    Arc::new(Mutex::new(VecDeque::new()))
}

#[tokio::test]
async fn failover_switches_immediately_on_content_filter_and_refusal() {
    let primary = ScriptedModel::new(
        "anthropic/claude-opus-4-6",
        vec![
            Err(ModelError::ContentFilter(
                "Output blocked by content filtering policy".into(),
            )),
            Ok(Turn {
                text: None,
                tool_calls: vec![],
                reasoning: vec![],
                stop: StopReason::Other("refusal".into()),
                stop_details: None,
                usage: None,
            }),
        ],
    );
    let fallback = ScriptedModel::new(
        "openai/gpt-5",
        vec![
            Ok(Turn::text("fallback handled cyber-flagged turn 1")),
            Ok(Turn::text("fallback handled refusal turn 2")),
        ],
    );

    let failover = FailoverModel::new(
        FailoverRoute::new("default", primary.clone()).with_window(Some(200_000), Some(4_096)),
        vec![FailoverRoute::new("openai", fallback.clone()).with_window(Some(200_000), Some(4_096))],
        FailoverConfig {
            aliases: vec!["openai".into()],
            max_retries_per_provider: 3,
            max_episode_retries: 5,
            quick_retry_max_secs: 10,
            on_content_filter: true,
        },
    );

    let convo = Conversation::new("sys", "analyze vulnerability in parser");

    // 1. HTTP 400 content filter fails over immediately without retrying primary.
    let t1 = failover.complete(&convo, &[]).await.unwrap();
    assert_eq!(
        t1.text.as_deref(),
        Some("fallback handled cyber-flagged turn 1")
    );
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 1);

    // 2. Empty stop_reason="refusal" turn also fails over cleanly to fallback.
    let t2 = failover.complete(&convo, &[]).await.unwrap();
    assert_eq!(t2.text.as_deref(), Some("fallback handled refusal turn 2"));
    assert_eq!(primary.call_count(), 2);
    assert_eq!(fallback.call_count(), 2);

    // 3. When on_content_filter = false, ContentFilter surfaces directly without touching fallback.
    let primary_strict = ScriptedModel::new(
        "anthropic/claude-opus-4-6",
        vec![Err(ModelError::ContentFilter("blocked".into()))],
    );
    let fallback_unused = ScriptedModel::new("openai/gpt-5", vec![Ok(Turn::text("never"))]);
    let strict = FailoverModel::new(
        FailoverRoute::new("default", primary_strict.clone()),
        vec![FailoverRoute::new("openai", fallback_unused.clone())],
        FailoverConfig {
            aliases: vec!["openai".into()],
            on_content_filter: false,
            ..FailoverConfig::default()
        },
    );
    let err = strict.complete(&convo, &[]).await.unwrap_err();
    assert!(matches!(err, ModelError::ContentFilter(_)));
    assert_eq!(fallback_unused.call_count(), 0);
}

#[tokio::test]
async fn repl_rolls_back_content_filtered_and_refused_turns_without_poisoning_history() {
    let model = ScriptedModel::new(
        "anthropic/claude-opus-4-6",
        vec![
            Ok(Turn::text("initial ok reply")),
            Err(ModelError::ContentFilter(
                "Output blocked by content filtering policy".into(),
            )),
            Ok(Turn {
                text: Some("I cannot assist with that.".into()),
                tool_calls: vec![],
                reasoning: vec![],
                stop: StopReason::Other("refusal".into()),
                stop_details: None,
                usage: None,
            }),
            Ok(Turn::text("session still healthy")),
        ],
    );

    let mut convo = Conversation {
        system: "sys".into(),
        messages: vec![],
    };
    let mut reg = ToolRegistry::new();
    let mut sb = Sandbox::host(vec![]);
    let cfg = ReplConfig::default();
    let out = CaptureOutput::default();
    let steer = empty_steering();

    // Turn 1 succeeds -> 2 messages (user + assistant).
    let r1 = run_exchange(
        "hello",
        model.as_ref(),
        &mut convo,
        &mut reg,
        &mut sb,
        &cfg,
        &out,
        &steer,
        None,
    )
    .await;
    assert_eq!(r1.outcome, ExchangeOutcome::Responded);
    assert_eq!(convo.messages.len(), 2);

    // Turn 2 hits HTTP 400 content filter -> rolled back cleanly to 2 messages + recovery hint.
    let r2 = run_exchange(
        "inspect auth bypass poc",
        model.as_ref(),
        &mut convo,
        &mut reg,
        &mut sb,
        &cfg,
        &out,
        &steer,
        None,
    )
    .await;
    assert!(matches!(r2.outcome, ExchangeOutcome::ApiError(_)));
    assert_eq!(
        convo.messages.len(),
        2,
        "triggering user message must be rolled back on content filter"
    );
    let errs = out.errors.lock().unwrap().join("\n");
    assert!(
        errs.contains("/model <alias>"),
        "missing /model hint: {errs}"
    );
    assert!(errs.contains("/compact"), "missing /compact hint: {errs}");

    // Turn 3 hits stop_reason="refusal" -> neither user prompt nor refusal assistant turn committed.
    let r3 = run_exchange(
        "another flagged prompt",
        model.as_ref(),
        &mut convo,
        &mut reg,
        &mut sb,
        &cfg,
        &out,
        &steer,
        None,
    )
    .await;
    assert!(matches!(r3.outcome, ExchangeOutcome::ApiError(_)));
    assert_eq!(
        convo.messages.len(),
        2,
        "refusal turn must not poison conversation history"
    );

    // Turn 4 continues cleanly on the unpoisoned conversation.
    let r4 = run_exchange(
        "summarize findings instead",
        model.as_ref(),
        &mut convo,
        &mut reg,
        &mut sb,
        &cfg,
        &out,
        &steer,
        None,
    )
    .await;
    assert_eq!(r4.outcome, ExchangeOutcome::Responded);
    assert_eq!(convo.messages.len(), 4);
}

#[tokio::test]
async fn repl_model_and_compact_commands_work() {
    assert_eq!(parse_meta_command("/model"), Some(MetaCommand::Model(None)));
    assert_eq!(
        parse_meta_command("/model openai"),
        Some(MetaCommand::Model(Some("openai".into())))
    );
    assert_eq!(parse_meta_command("/compact"), Some(MetaCommand::Compact));

    let m_default: Arc<dyn Model> = Arc::new(MockModel::scripted(vec![]));
    let m_openai: Arc<dyn Model> = ScriptedModel::new(
        "openai/gpt-5",
        vec![Ok(Turn::text("Clean summary of earlier investigation."))],
    );
    let cfg = ReplConfig {
        model_profiles: vec![
            ReplModelProfile {
                alias: "default".into(),
                model_id: "anthropic/claude-opus-4-6".into(),
                context_window: Some(200_000),
                max_tokens: Some(4_096),
                model: m_default,
            },
            ReplModelProfile {
                alias: "openai".into(),
                model_id: "openai/gpt-5".into(),
                context_window: Some(200_000),
                max_tokens: Some(4_096),
                model: m_openai.clone(),
            },
        ],
        ..ReplConfig::default()
    };

    let mut convo = Conversation {
        system: "sys".into(),
        messages: vec![
            Message::User {
                text: "initial task".into(),
                attachments: vec![],
            },
            Message::Assistant {
                text: Some("first reply".into()),
                tool_calls: vec![],
                reasoning: vec![],
            },
            Message::User {
                text: "second prompt".into(),
                attachments: vec![],
            },
            Message::Assistant {
                text: Some("second reply".into()),
                tool_calls: vec![],
                reasoning: vec![],
            },
            Message::User {
                text: "latest question".into(),
                attachments: vec![],
            },
            Message::Assistant {
                text: Some("latest reply".into()),
                tool_calls: vec![],
                reasoning: vec![],
            },
        ],
    };
    let mut ledger = SessionLedger::new();
    let reg = ToolRegistry::new();
    let sb = Sandbox::host(vec![]);
    let out = CaptureOutput::default();

    // `/model` lists profiles.
    let act = execute_meta_command(
        MetaCommand::Model(None),
        &mut convo,
        &mut ledger,
        &reg,
        &sb,
        &cfg,
        "anthropic/claude-opus-4-6",
        &out,
    );
    assert_eq!(act, CommandAction::Handled);
    let listed = out.infos.lock().unwrap().join("\n");
    assert!(listed.contains("* default"), "{listed}");
    assert!(listed.contains("openai"), "{listed}");

    // `/model openai` returns SwitchModel("openai").
    let act = execute_meta_command(
        MetaCommand::Model(Some("openai".into())),
        &mut convo,
        &mut ledger,
        &reg,
        &sb,
        &cfg,
        "anthropic/claude-opus-4-6",
        &out,
    );
    assert_eq!(act, CommandAction::SwitchModel("openai".into()));

    // `/compact` triggers on-demand compaction even when automatic compaction is off.
    let act = execute_meta_command(
        MetaCommand::Compact,
        &mut convo,
        &mut ledger,
        &reg,
        &sb,
        &cfg,
        "openai/gpt-5",
        &out,
    );
    assert_eq!(act, CommandAction::Compact);

    let inputs = ContextInputs {
        config: bee::context::ContextConfig {
            compaction: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };
    let (mut ctx, _) = ContextManager::for_session(&inputs, None, "openai/gpt-5").unwrap();
    assert!(!ctx.config().compaction, "automatic compaction stays off");
    ctx.compact_now(
        &mut convo,
        &[],
        m_openai.as_ref(),
        Instant::now() + Duration::from_secs(10),
        1,
    )
    .await
    .unwrap();
    assert!(
        convo.messages.len() < 6,
        "on-demand compact should fold older turns into a summary"
    );
}

#[tokio::test]
async fn host_repl_session_enables_builtin_subagents_and_delegates_without_policy() {
    let dir = tempfile::tempdir().unwrap();
    let sample = dir.path().join("notes.txt");
    std::fs::write(&sample, "secret-needle: 42\n").unwrap();

    let spec = SessionSpec {
        entry: EntryPoint::Tui,
        label: "repl-host-test".into(),
        policy: None,
        ceiling: None,
        enforcement: Enforcement::Host,
        tools: vec![
            "bash".into(),
            "read_file".into(),
            "list_directory".into(),
            "glob".into(),
            "search".into(),
            "task".into(),
        ],
        ctf_flag: None,
        skill_roots: vec![],
        mcp: Default::default(),
        security: Default::default(),
        workdir: dir.path().to_path_buf(),
        system_prompt: "You are a helpful agent.".into(),
        project_guidance: false,
        strip_env: vec![],
        siem: Default::default(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        lease_turns: None,
        operator: Operator::autonomous(Arc::new(NullOutput)),
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks: Default::default(),
    };

    let mut built = build(spec, &|_| {}).await.expect("host session builds");
    assert!(
        built.registry.contains("task"),
        "task tool must be registered with built-in agents"
    );
    assert!(built.skills.agent("explore").is_some());
    assert!(built.skills.agent("general").is_some());
    assert!(built.system_prompt.contains("`task` tool"));

    let delegation = built.delegation(None).expect("delegation active");
    assert!(delegation.unscoped_host);

    // Parent delegates to built-in `explore`, which reads `notes.txt` and calls `finish`.
    let model = MockModel::scripted(vec![
        // Parent turn 1: delegate to `explore`
        Turn::calls(vec![ToolCall {
            id: "t1".into(),
            name: "task".into(),
            arguments: json!({
                "agent": "explore",
                "prompt": format!("read {} and tell me the needle", sample.display())
            }),
            signature: None,
        }]),
        // Child (`explore`) turn 1: read_file
        Turn::calls(vec![ToolCall {
            id: "c1".into(),
            name: "read_file".into(),
            arguments: json!({"path": sample.to_string_lossy()}),
            signature: None,
        }]),
        // Child (`explore`) turn 2: finish
        Turn::calls(vec![ToolCall {
            id: "c2".into(),
            name: "finish".into(),
            arguments: json!({"outcome": "completed", "summary": "needle is 42"}),
            signature: None,
        }]),
        // Parent turn 2: respond to user
        Turn::text("The subagent found needle 42."),
    ]);

    let mut convo = Conversation {
        system: built.system_prompt.clone(),
        messages: vec![],
    };
    let cfg = ReplConfig {
        system_prompt: built.system_prompt.clone(),
        delegation: Some(delegation),
        escalation: built
            .escalation
            .take()
            .map(bee::repl::ReplEscalation::new)
            .transpose()
            .unwrap(),
        ..ReplConfig::default()
    };
    let out = CaptureOutput::default();
    let steer = empty_steering();

    let res = run_exchange(
        "find the needle using a subagent",
        &model,
        &mut convo,
        &mut built.registry,
        &mut built.sandbox,
        &cfg,
        &out,
        &steer,
        None,
    )
    .await;

    assert_eq!(res.outcome, ExchangeOutcome::Responded);
    assert_eq!(res.tool_calls, 1);
    let task_call = &res.turns[0].calls[0];
    assert_eq!(task_call.call.name, "task");
    assert!(!task_call.result.is_error, "{}", task_call.result.content);
    assert!(
        task_call.result.content.contains("needle is 42"),
        "{}",
        task_call.result.content
    );
    assert!(
        task_call.result.content.contains("NO kernel scope"),
        "host delegation must keep its honest UNENFORCED warning: {}",
        task_call.result.content
    );

    built.shutdown().await.unwrap();
}

#[tokio::test]
async fn policy_scoped_session_still_attenuates_builtin_agents() {
    let dir = tempfile::tempdir().unwrap();
    let mut ro_policy = Policy {
        defaults: Default::default(),
        name: "ro".into(),
        description: None,
        mode: bee_core::Mode::Enforce,
        filesystem: Default::default(),
        exec: Default::default(),
        network: Default::default(),
        exfiltration: Default::default(),
        http: None,
        siem: None,
        honeytoken: None,
        wire: None,
        limits: Default::default(),
    };
    ro_policy
        .filesystem
        .insert(":project_root".into(), Access::Read);

    let spec = SessionSpec {
        entry: EntryPoint::Tui,
        label: "ro-test".into(),
        policy: Some(ro_policy),
        ceiling: None,
        enforcement: Enforcement::Host,
        tools: vec![
            "read_file".into(),
            "list_directory".into(),
            "glob".into(),
            "search".into(),
            "task".into(),
        ],
        ctf_flag: None,
        skill_roots: vec![],
        mcp: Default::default(),
        security: Default::default(),
        workdir: dir.path().to_path_buf(),
        system_prompt: "sys".into(),
        project_guidance: false,
        strip_env: vec![],
        siem: Default::default(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        lease_turns: None,
        operator: Operator::autonomous(Arc::new(NullOutput)),
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks: Default::default(),
    };

    let mut built = build(spec, &|_| {}).await.expect("ro session builds");
    let delegation = built.delegation(None).expect("delegation active");
    assert!(
        !delegation.unscoped_host,
        "a session with a policy is NEVER unscoped_host"
    );

    // Asking for `general` (which requests write) under a read-only policy must be refused as OverGrant.
    let model = MockModel::scripted(vec![
        Turn::calls(vec![ToolCall {
            id: "t1".into(),
            name: "task".into(),
            arguments: json!({"agent": "general", "prompt": "edit something"}),
            signature: None,
        }]),
        Turn::text("refused as expected"),
    ]);

    let mut convo = Conversation {
        system: built.system_prompt.clone(),
        messages: vec![],
    };
    let cfg = ReplConfig {
        system_prompt: built.system_prompt.clone(),
        delegation: Some(delegation),
        escalation: built
            .escalation
            .take()
            .map(bee::repl::ReplEscalation::new)
            .transpose()
            .unwrap(),
        ..ReplConfig::default()
    };
    let out = CaptureOutput::default();
    let steer = empty_steering();

    let res = run_exchange(
        "delegate general",
        &model,
        &mut convo,
        &mut built.registry,
        &mut built.sandbox,
        &cfg,
        &out,
        &steer,
        None,
    )
    .await;

    let task_call = &res.turns[0].calls[0];
    assert!(
        task_call.result.is_error,
        "general must be refused under read-only policy: {}",
        task_call.result.content
    );

    built.shutdown().await.unwrap();
}
