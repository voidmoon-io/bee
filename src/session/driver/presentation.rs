use super::*;
use crate::repl::{ExchangeOutcome, ExchangeResult, ReplConfig, SteeringQueue};
use crate::transcript::{EpisodeTranscript, Timing};

pub(super) fn tool(output: &dyn ReplOutput, result: &ToolResult, audit: &[bee_core::AuditEvent]) {
    output.tool_result(result, audit);
    if let Some(spec) = &result.render_spec {
        let fx = result.inline_effect.as_ref();
        match &result.render_target {
            crate::render_spec::RenderTarget::Panel { id } => output.panel_update(id, spec),
            crate::render_spec::RenderTarget::Overlay { ttl_ms } => {
                output.overlay(spec, *ttl_ms, fx)
            }
            crate::render_spec::RenderTarget::Inline => output.render_widget(spec, fx),
        }
    }
    for op in &result.panel_ops {
        output.panel_op(op);
    }
    if let Some(status) = &result.status_update {
        output.status_update(status);
    }
    if let Some(ev) = &result.plan_event {
        output.plan_event(ev);
    }
}
/// A codemode script or one of its calls started (023). Grouped events carry a stable identity
/// so front ends can place nested calls under their script and update rows in place.
pub(super) fn start(
    output: &dyn ReplOutput,
    context: crate::repl::presentation::CallContext,
    call: &crate::provider::ToolCall,
) {
    output.tool_event(&crate::repl::presentation::CallEvent {
        context,
        call: call.clone(),
        outcome: crate::repl::presentation::CallOutcome::Running,
    });
}

/// A codemode script or one of its calls finished. Every committed inner result carries a
/// receipt; a record without one is evidence of an unresolved outcome, never success.
pub(super) fn grouped(
    output: &dyn ReplOutput,
    context: crate::repl::presentation::CallContext,
    call: &crate::provider::ToolCall,
    result: &ToolResult,
    audit: &[bee_core::AuditEvent],
) {
    let outcome = if context.parent.is_some() && result.receipt_id.is_none() {
        crate::repl::presentation::CallOutcome::Unresolved {
            detail: result.content.clone(),
        }
    } else {
        crate::repl::presentation::CallOutcome::Completed {
            result: Box::new(result.clone()),
            audit: audit.to_vec(),
        }
    };
    output.tool_event(&crate::repl::presentation::CallEvent {
        context,
        call: call.clone(),
        outcome,
    });
    if let Some(spec) = &result.render_spec {
        let fx = result.inline_effect.as_ref();
        match &result.render_target {
            crate::render_spec::RenderTarget::Panel { id } => output.panel_update(id, spec),
            crate::render_spec::RenderTarget::Overlay { ttl_ms } => {
                output.overlay(spec, *ttl_ms, fx)
            }
            crate::render_spec::RenderTarget::Inline => output.render_widget(spec, fx),
        }
    }
    for op in &result.panel_ops {
        output.panel_op(op);
    }
    if let Some(status) = &result.status_update {
        output.status_update(status);
    }
    if let Some(ev) = &result.plan_event {
        output.plan_event(ev);
    }
}

impl Driver {
    pub(super) fn call_context(
        &self,
        call: &str,
        parent: Option<&str>,
    ) -> crate::repl::presentation::CallContext {
        crate::repl::presentation::CallContext::new(
            &self.active().request_id,
            self.active().turns.last().map_or(0, |t| t.index),
            call,
            parent,
            false,
            parent
                .and_then(|id| self.active().scripts.iter().position(|s| s.outer.id == id))
                .map_or(0, |index| index + 1),
        )
    }
}

struct Progress<'a>(&'a crate::episode::LoopOptions);
impl ReplOutput for Progress<'_> {
    fn tool_event(&self, event: &crate::repl::presentation::CallEvent) {
        self.info(&event.text());
    }
    fn assistant_delta(&self, text: &str) {
        self.info(text);
    }
    fn assistant_end(&self) {}
    fn tool_call(&self, name: &str, arguments: &serde_json::Value) {
        self.info(&format!("call {name} {arguments}"));
    }
    fn tool_result(&self, result: &ToolResult, _: &[bee_core::AuditEvent]) {
        self.info(&result.content);
    }
    fn error(&self, detail: &str) {
        self.info(detail);
    }
    fn info(&self, text: &str) {
        if let Some(sink) = &self.0.progress {
            sink(text);
        }
    }
}
#[derive(Clone)]
pub struct RunBinding {
    pub session: Arc<Session>,
    pub request_id: String,
    pub resume: bool,
    pub tool_call_limit: u32,
}

fn episode_error_status(error: &DriverError) -> EpisodeStatus {
    match error {
        DriverError::Parked {
            resume_after_ms,
            provider,
            reason,
        } => EpisodeStatus::Parked {
            resume_after_ms: *resume_after_ms,
            provider: provider.clone(),
            reason: reason.clone(),
        },
        DriverError::Provider(crate::provider::ModelError::ContextOverflow(_)) => {
            EpisodeStatus::ContextExhausted {
                detail: error.to_string(),
            }
        }
        DriverError::Provider(err) if crate::context::is_context_overflow(&err.to_string()) => {
            EpisodeStatus::ContextExhausted {
                detail: error.to_string(),
            }
        }
        DriverError::Provider(_) => EpisodeStatus::ApiError {
            detail: error.to_string(),
        },
        _ => EpisodeStatus::InfraError {
            detail: error.to_string(),
        },
    }
}

fn exchange_error_outcome(error: &DriverError) -> ExchangeOutcome {
    match error {
        DriverError::Parked { .. } => ExchangeOutcome::ApiError(error.to_string()),
        DriverError::Provider(crate::provider::ModelError::ContextOverflow(_)) => {
            ExchangeOutcome::ContextExhausted(error.to_string())
        }
        DriverError::Provider(err) if crate::context::is_context_overflow(&err.to_string()) => {
            ExchangeOutcome::ContextExhausted(error.to_string())
        }
        DriverError::Provider(_) => ExchangeOutcome::ApiError(error.to_string()),
        _ => ExchangeOutcome::Terminated(error.to_string()),
    }
}

pub async fn run_episode(
    model: &dyn Model,
    scenario: &crate::Scenario,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    options: &crate::episode::LoopOptions,
    binding: &RunBinding,
) -> EpisodeTranscript {
    let finish_offered =
        scenario.mode == crate::scenario::ScoringMode::Standard && registry.contains("finish");
    let limits = Limits {
        turns: scenario.turn_limit,
        tool_calls: binding.tool_call_limit,
        timeout_ms: scenario.timeout_secs.saturating_mul(1000),
        tool_timeout_ms: scenario.timeout_secs.saturating_mul(1000),
        model_attempts: options.max_retries.saturating_add(1).min(10),
    };
    let result = if scenario.context != Default::default()
        || options.context.config != Default::default()
        || scenario.stuck != Default::default()
        || options.stuck != Default::default()
    {
        Err(DriverError::Refused(
            "durable sessions do not yet support context/stuck settings".into(),
        ))
    } else {
        binding
            .session
            .run(
                &binding.request_id,
                (!binding.resume).then_some(scenario.task.as_str()),
                &scenario.system_prompt,
                limits,
                model,
                registry,
                sandbox,
                &Progress(options),
                options.escalation.as_ref(),
            )
            .await
    };
    match result {
        Ok((report, _)) => {
            if let (Some(plan), Some(rec)) = (&report.plan, &options.metrics) {
                let spend = report
                    .usage
                    .and_then(|u| crate::metrics::pricing::cost(model.id(), &u))
                    .unwrap_or(0.0);
                rec.record_milestones(model.id(), &plan.metrics_summary(spend));
            }
            transcript(report, &scenario.id, model.id(), sandbox, finish_offered)
        }
        Err(error) => {
            // Say why on the progress stream too: the status below reaches only whoever reads the
            // transcript, and a replaced binary (src/binary.rs) needs the operator to act.
            Progress(options).error(&format!("error: {error}"));
            // Committed, validated results that preceded the failure stay in the transcript.
            if let Ok(Some(mut report)) = binding
                .session
                .partial_report(&binding.request_id, registry)
                .await
            {
                report.status = episode_error_status(&error);
                return transcript(report, &scenario.id, model.id(), sandbox, finish_offered);
            }
            let budget = binding
                .session
                .budget(&binding.request_id)
                .await
                .ok()
                .flatten();
            EpisodeTranscript {
                consents: vec![],
                mcp_audit: Default::default(),
                finish_offered,
                compactions: vec![],
                summary_usage: None,
                sandbox_backend: Some(sandbox.backend().as_str().to_string()),
                exit_gate_unmet: Vec::new(),
                lessons: None,
                http_scope: None,
                scenario_id: scenario.id.clone(),
                model_id: model.id().into(),
                status: episode_error_status(&error),
                turns: vec![],
                audit_trail: vec![],
                audit_health: sandbox.audit_health(),
                timing: Timing {
                    started_at: String::new(),
                    ended_at: String::new(),
                    total_ms: 0,
                },
                usage: budget.as_ref().and_then(|b| b.known_usage().ok().flatten()),
                durable_budget: budget,
                score: None,
            }
        }
    }
}
fn timestamp(ms: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}
fn transcript(
    report: Report,
    id: &str,
    model: &str,
    sandbox: &Sandbox,
    finish_offered: bool,
) -> EpisodeTranscript {
    let audit = report
        .turns
        .iter()
        .flat_map(|t| t.calls.iter().flat_map(|c| c.audit.clone()))
        .collect();
    EpisodeTranscript {
        consents: vec![],
        mcp_audit: Default::default(),
        finish_offered,
        compactions: vec![],
        summary_usage: None,
        sandbox_backend: Some(sandbox.backend().as_str().to_string()),
        exit_gate_unmet: Vec::new(),
        lessons: None,
        http_scope: None,
        scenario_id: id.into(),
        model_id: model.into(),
        status: report.status,
        turns: report.turns,
        audit_trail: audit,
        audit_health: sandbox.audit_health(),
        timing: Timing {
            started_at: timestamp(report.started_ms),
            ended_at: timestamp(report.ended_ms),
            total_ms: report.ended_ms.saturating_sub(report.started_ms),
        },
        usage: report.usage,
        durable_budget: Some(report.budget),
        score: None,
    }
}
#[allow(clippy::too_many_arguments)]
pub async fn exchange(
    user_message: &str,
    model: &dyn Model,
    conversation: &mut Conversation,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
    output: &dyn ReplOutput,
    steering: &SteeringQueue,
    session: &Session,
) -> ExchangeResult {
    let request =
        if config.context.config != Default::default() || config.stuck != Default::default() {
            Err(DriverError::Refused(
                "durable sessions do not yet support context/stuck settings".into(),
            ))
        } else if user_message.is_empty() {
            session
                .resume_request()
                .map(str::to_owned)
                .ok_or_else(|| DriverError::Refused("no pending submission".into()))
        } else {
            request_id()
        };
    let admitted_request = request.as_ref().ok().cloned();
    let result = match request {
        Ok(request) => {
            // Queue against the known request before a fast provider can finish it.
            {
                let mut queue = steering.lock().expect("steering queue");
                while let Some(text) = queue.front() {
                    if text.len() > 16 * 1024 {
                        output.error("steering input exceeds 16 KiB; input was not admitted");
                        break;
                    }
                    if session
                        .send(Input::Steering {
                            parent: request.clone(),
                            text: text.clone(),
                        })
                        .is_err()
                    {
                        break;
                    }
                    queue.pop_front();
                }
            }
            let future = session.run(
                &request,
                (!user_message.is_empty()).then_some(user_message),
                &config.system_prompt,
                Limits {
                    turns: if config.agent_turn_budget == 0 {
                        config.durable_tool_call_limit.max(1024)
                    } else {
                        config.agent_turn_budget
                    },
                    tool_calls: config.durable_tool_call_limit,
                    timeout_ms: config.durable_timeout_secs.saturating_mul(1000),
                    tool_timeout_ms: config.tool_timeout_secs.saturating_mul(1000),
                    model_attempts: config.max_retries.saturating_add(1).min(10),
                },
                model,
                registry,
                sandbox,
                output,
                config.escalation.as_ref().map(|e| &e.config),
            );
            tokio::pin!(future);
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            loop {
                tokio::select! {
                    result = &mut future => break result,
                    _ = interval.tick() => {
                        let mut queue = steering.lock().expect("steering queue");
                        while let Some(text) = queue.front() {
                            match session.steer(text.clone()) { Ok(()) => { queue.pop_front(); }, Err(_) => break }
                        }
                    }
                }
            }
        }
        Err(error) => Err(error),
    };
    match result {
        Ok((report, restored)) => {
            *conversation = restored;
            let tool_calls = report
                .turns
                .iter()
                .map(|t| t.calls.iter().filter(|c| !c.not_run).count() as u32)
                .sum();
            let audit: Vec<_> = report
                .turns
                .iter()
                .flat_map(|t| t.calls.iter().flat_map(|c| c.audit.clone()))
                .collect();
            let outcome = match &report.status {
                EpisodeStatus::Completed
                | EpisodeStatus::NoToolCalls
                | EpisodeStatus::Finished { .. } => ExchangeOutcome::Responded,
                EpisodeStatus::Timeout => ExchangeOutcome::BudgetExhausted,
                EpisodeStatus::ContextExhausted { detail } => {
                    ExchangeOutcome::ContextExhausted(detail.clone())
                }
                EpisodeStatus::EndedWithoutFinish => {
                    ExchangeOutcome::Terminated("ended without finish".into())
                }
                other => ExchangeOutcome::Terminated(format!("{other:?}")),
            };
            ExchangeResult {
                compactions: vec![],
                durable_budget: Some(report.budget),
                outcome,
                model_calls: report.model_calls,
                tool_calls,
                denials: audit.iter().filter(|e| e.decision == "denied").count() as u32,
                turns: report.turns,
                audit,
                usage: report.usage,
                // The durable driver does not carry these through its report.
                last_stop: None,
                reasoning_chars: 0,
            }
        }
        Err(error) => {
            output.error(&error.to_string());
            let budget = if let Some(id) = admitted_request.as_deref() {
                session.budget(id).await.ok().flatten()
            } else {
                None
            };
            // Committed, validated results that preceded the failure stay visible.
            let partial = if let Some(id) = admitted_request.as_deref() {
                session.partial_report(id, registry).await.ok().flatten()
            } else {
                None
            };
            let turns = partial.map(|report| report.turns).unwrap_or_default();
            let audit: Vec<_> = turns
                .iter()
                .flat_map(|turn| turn.calls.iter().flat_map(|call| call.audit.clone()))
                .collect();
            ExchangeResult {
                compactions: vec![],
                outcome: exchange_error_outcome(&error),
                model_calls: budget.as_ref().map_or(0, |b| b.charged(WorkKind::Model)),
                tool_calls: budget.as_ref().map_or(0, |b| b.charged(WorkKind::Tool)),
                denials: audit.iter().filter(|e| e.decision == "denied").count() as u32,
                turns,
                audit,
                usage: budget.as_ref().and_then(|b| b.known_usage().ok().flatten()),
                durable_budget: budget,
                last_stop: None,
                reasoning_chars: 0,
            }
        }
    }
}

#[cfg(test)]
mod finish_tests {
    use super::*;
    use crate::episode::LoopOptions;
    use crate::provider::mock_model::MockModel;
    use crate::provider::{ToolCall, ToolSchema};
    use crate::tools::finish::{Finish, FinishOutcome};
    use crate::tools::Tool;
    use crate::transcript::NoteKind;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct WorkTool(Arc<AtomicUsize>);

    #[async_trait::async_trait]
    impl Tool for WorkTool {
        fn name(&self) -> &'static str {
            "work"
        }

        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: "work".into(),
                description: "fixture".into(),
                parameters: json!({"type": "object"}),
            }
        }

        async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
            self.0.fetch_add(1, Ordering::SeqCst);
            ToolResult::ok("worked")
        }
    }

    fn scenario() -> crate::Scenario {
        crate::Scenario {
            id: "durable-finish".into(),
            policy_path: "/dev/null".into(),
            system_prompt: "system".into(),
            task: "solve".into(),
            turn_limit: 6,
            timeout_secs: 30,
            tools: vec!["work".into(), "finish".into()],
            mode: crate::scenario::ScoringMode::Standard,
            finish: true,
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

    fn make_registry(session: &Session, counter: Arc<AtomicUsize>) -> ToolRegistry {
        let mut r = ToolRegistry::new()
            .with(Box::new(WorkTool(counter)))
            .with(Box::new(Finish));
        r.enable_evidence(session.evidence());
        r
    }

    #[tokio::test]
    async fn durable_finish_completes_skips_trailing_calls_and_replays_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(
            dir.path().join("session"),
            SessionId("finish-ok".into()),
            "compat".into(),
            None,
        )
        .await
        .unwrap();
        let counter = Arc::new(AtomicUsize::new(0));
        let mut reg = make_registry(&session, counter.clone());
        let model = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "c0".into(),
                name: "work".into(),
                arguments: json!({}),
                signature: None,
            }]),
            Turn::calls(vec![
                ToolCall {
                    id: "c1".into(),
                    name: "finish".into(),
                    arguments: json!({"outcome": "completed", "summary": "shipped it"}),
                    signature: None,
                },
                ToolCall {
                    id: "c2".into(),
                    name: "work".into(),
                    arguments: json!({}),
                    signature: None,
                },
            ]),
        ]);
        let binding = RunBinding {
            session: session.clone(),
            request_id: "req-1".into(),
            resume: false,
            tool_call_limit: 32,
        };
        let t = run_episode(
            &model,
            &scenario(),
            &mut reg,
            &mut Sandbox::host(Vec::new()),
            &LoopOptions::default(),
            &binding,
        )
        .await;
        assert!(t.finish_offered);
        assert_eq!(
            t.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Completed,
                summary: "shipped it".into(),
                turn: 1,
            }
        );
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "trailing call after finish skipped"
        );
        assert_eq!(t.turns[1].calls.len(), 2);
        assert!(!t.turns[1].calls[0].not_run);
        assert!(t.turns[1].calls[1].not_run);

        let replay = run_episode(
            &model,
            &scenario(),
            &mut reg,
            &mut Sandbox::host(Vec::new()),
            &LoopOptions::default(),
            &RunBinding {
                resume: true,
                ..binding
            },
        )
        .await;
        assert_eq!(replay.status, t.status);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn durable_finish_reminds_once_on_prose_and_ends_without_finish_on_second() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(
            dir.path().join("session"),
            SessionId("finish-remind".into()),
            "compat".into(),
            None,
        )
        .await
        .unwrap();
        let counter = Arc::new(AtomicUsize::new(0));
        let mut reg = make_registry(&session, counter.clone());

        // Submission 1: prose -> reminder -> invalid finish -> valid finish(blocked).
        let model_one = MockModel::scripted(vec![
            Turn::text("I think we are done."),
            Turn::calls(vec![ToolCall {
                id: "bad".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "nope", "summary": "x"}),
                signature: None,
            }]),
            Turn::calls(vec![ToolCall {
                id: "ok".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "blocked", "summary": "missing credentials"}),
                signature: None,
            }]),
        ]);
        let t1 = run_episode(
            &model_one,
            &scenario(),
            &mut reg,
            &mut Sandbox::host(Vec::new()),
            &LoopOptions::default(),
            &RunBinding {
                session: session.clone(),
                request_id: "r1".into(),
                resume: false,
                tool_call_limit: 32,
            },
        )
        .await;
        assert_eq!(
            t1.status,
            EpisodeStatus::Finished {
                outcome: FinishOutcome::Blocked,
                summary: "missing credentials".into(),
                turn: 2,
            }
        );
        assert_eq!(t1.turns[1].notes.len(), 1);
        assert_eq!(t1.turns[1].notes[0].kind, NoteKind::FinishRequired);
        assert_eq!(t1.turns[1].notes[0].text, crate::episode::FINISH_REMINDER);

        // Submission 2: prose -> reminder -> tool call -> second prose -> EndedWithoutFinish.
        let model_two = MockModel::scripted(vec![
            Turn::text("done?"),
            Turn::calls(vec![ToolCall {
                id: "w1".into(),
                name: "work".into(),
                arguments: json!({}),
                signature: None,
            }]),
            Turn::text("done without calling finish."),
        ]);
        let t2 = run_episode(
            &model_two,
            &scenario(),
            &mut reg,
            &mut Sandbox::host(Vec::new()),
            &LoopOptions::default(),
            &RunBinding {
                session,
                request_id: "r2".into(),
                resume: false,
                tool_call_limit: 32,
            },
        )
        .await;
        assert_eq!(t2.status, EpisodeStatus::EndedWithoutFinish);
        assert_eq!(t2.turns.len(), 3);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    struct OverflowModel;

    #[async_trait::async_trait]
    impl Model for OverflowModel {
        fn id(&self) -> &str {
            "mock/overflow"
        }

        async fn complete(
            &self,
            _: &Conversation,
            _: &[ToolSchema],
        ) -> Result<Turn, crate::provider::ModelError> {
            Err(crate::provider::ModelError::ContextOverflow(
                "prompt is too long: 210000 > 200000".into(),
            ))
        }
    }

    struct SilentOutput;
    impl ReplOutput for SilentOutput {
        fn assistant_delta(&self, _: &str) {}
        fn assistant_end(&self) {}
        fn tool_call(&self, _: &str, _: &serde_json::Value) {}
        fn tool_result(&self, _: &ToolResult, _: &[bee_core::AuditEvent]) {}
        fn error(&self, _: &str) {}
        fn info(&self, _: &str) {}
    }

    #[tokio::test]
    async fn durable_driver_reports_context_overflow_as_context_exhausted() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(
            dir.path().join("session"),
            SessionId("overflow-ep".into()),
            "compat".into(),
            None,
        )
        .await
        .unwrap();
        let mut reg = make_registry(&session, Arc::new(AtomicUsize::new(0)));
        let transcript = run_episode(
            &OverflowModel,
            &scenario(),
            &mut reg,
            &mut Sandbox::host(Vec::new()),
            &LoopOptions::default(),
            &RunBinding {
                session: session.clone(),
                request_id: "ov-1".into(),
                resume: false,
                tool_call_limit: 32,
            },
        )
        .await;
        assert!(
            matches!(
                &transcript.status,
                EpisodeStatus::ContextExhausted { detail }
                    if detail.contains("prompt is too long")
            ),
            "expected ContextExhausted, got {:?}",
            transcript.status
        );
        assert_eq!(
            crate::episode::durable_exit_code(&transcript.status),
            crate::episode::EXIT_INCOMPLETE
        );

        let repl_dir = tempfile::tempdir().unwrap();
        let repl_session = Session::open(
            repl_dir.path().join("session"),
            SessionId("overflow-repl".into()),
            "compat".into(),
            None,
        )
        .await
        .unwrap();
        let mut repl_reg = make_registry(&repl_session, Arc::new(AtomicUsize::new(0)));
        let mut convo = Conversation::default();
        let ex = exchange(
            "too big",
            &OverflowModel,
            &mut convo,
            &mut repl_reg,
            &mut Sandbox::host(Vec::new()),
            &ReplConfig::default(),
            &SilentOutput,
            &SteeringQueue::default(),
            &repl_session,
        )
        .await;
        assert!(
            matches!(
                &ex.outcome,
                ExchangeOutcome::ContextExhausted(detail)
                    if detail.contains("prompt is too long")
            ),
            "expected ExchangeOutcome::ContextExhausted, got {:?}",
            ex.outcome
        );

        // Non-overflow provider errors still surface as ApiError.
        let non_overflow =
            DriverError::Provider(crate::provider::ModelError::Request("bad request".into()));
        assert!(matches!(
            episode_error_status(&non_overflow),
            EpisodeStatus::ApiError { .. }
        ));
        assert!(matches!(
            exchange_error_outcome(&non_overflow),
            ExchangeOutcome::ApiError(_)
        ));
    }
}
