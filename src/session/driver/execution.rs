use super::types::CommittedTurn;
use super::*;
use bee_orchestrator::engine::{
    Checkpoint, Effect as TurnEffect, Engine, Event as TurnEvent, Exit,
};
use bee_orchestrator::schedule::retry::{Action, Retry};

impl Session {
    /// Read the hydrated journal under the same compatibility checks as execution.
    /// Loading a transcript must never admit a request or invoke a tool.
    pub async fn restore(
        &self,
        config: &crate::repl::ReplConfig,
        model: &dyn Model,
        registry: &ToolRegistry,
        sandbox: &Sandbox,
    ) -> Result<Option<Conversation>, DriverError> {
        let mut driver = self.driver.lock().await;
        if driver.interrupted {
            return Err(DriverError::Interrupted);
        }
        if let Some(request) = self.resume_request().filter(|_| !driver.replay_consumed) {
            if !driver
                .inbox
                .iter()
                .any(|s| s.request_id == request && s.input["kind"] == "Submission")
                || unfinished(driver.journal.as_ref(), &driver.inbox)
                    .is_some_and(|id| id != request)
            {
                return Err(DriverError::Refused(
                    "selected request is absent or another request is unfinished".into(),
                ));
            }
        }
        let Some(journal) = &driver.journal else {
            return Ok(None);
        };
        let runtime = Driver::runtime(
            &config.system_prompt,
            model,
            registry,
            sandbox,
            config.escalation.as_ref().map(|e| &e.config),
        )?;
        driver.check_runtime(&config.system_prompt, &runtime)?;
        driver.validate_history(registry)?;
        let saved = journal.conversation.conversation().clone();
        driver.history_shown = true;
        Ok(Some(saved))
    }
}

impl Driver {
    pub(super) fn check_runtime(&self, system: &str, runtime: &str) -> Result<(), DriverError> {
        if self.journal().conversation.system != system || self.journal().runtime != runtime {
            return Err(DriverError::Incompatible);
        }
        Ok(())
    }

    fn validate_history(&self, registry: &ToolRegistry) -> Result<(), DriverError> {
        for entry in self.state.committed().entries() {
            if entry.result.receipt.is_some() {
                registry.deliver_durable(&self.state, entry)?;
            }
        }
        Ok(())
    }

    fn runtime(
        system: &str,
        model: &dyn Model,
        registry: &ToolRegistry,
        sandbox: &Sandbox,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
    ) -> Result<String, DriverError> {
        if !sandbox.durable_compatible()
            || registry
                .schemas()
                .iter()
                .any(|s| s.name.starts_with("http_"))
            || hooks.is_some_and(|h| h.base.http.is_some())
        {
            return Err(DriverError::Refused(
                "durable sessions do not support HTTP interception".into(),
            ));
        }
        let backend = sandbox.backend().as_str();
        let enforced = !matches!(sandbox, Sandbox::Host(_));
        let policy = if enforced {
            hooks.map(|h| (&h.base, &h.ceiling))
        } else {
            None
        };
        let base = (
            system,
            model.id(),
            codemode::schemas(registry),
            crate::script::psychoscript::RUNTIME_ID,
            backend,
            policy,
        );
        // Whether each plugin is a script or a subprocess decides how its calls are journaled, and
        // the schemas alone cannot tell them apart. Added only when plugins are registered, so a
        // session without plugins keeps the fingerprint it was saved with.
        let plugins: Vec<(String, bool)> = registry
            .registered_names()
            .into_iter()
            .filter_map(|n| registry.plugin(&n).map(|p| (n, p.is_script())))
            .collect();
        if plugins.is_empty() {
            fingerprint(&base)
        } else {
            fingerprint(&(base, plugins))
        }
    }

    /// Call after all known sibling completions have settled. Remaining reservations
    /// stay charged and the lost result must never be delivered as a tool error.
    pub(super) async fn record_unknown(&mut self, attempt: Attempt) -> Result<(), DriverError> {
        self.active_mut().budget.interrupt();
        self.apply(Event::Interrupted {
            attempt: attempt.clone(),
        })
        .await?;
        let now_ms = self.time();
        self.apply(Event::Recovered {
            token: RecoveryToken {
                activation: self.state.activation(),
                attempt,
            },
            outcome: RecoveryOutcome::Unknown,
            now_ms,
        })
        .await?;
        Ok(())
    }

    pub(super) fn retry(&mut self) -> Retry<'_> {
        let journal = self.journal_mut();
        let active = journal.active.as_mut().expect("active submission");
        Retry {
            wake: &mut active.wake,
            parked: &mut active.parked,
            next: &mut journal.next_wake_generation,
        }
    }
    async fn resume_retry(
        &mut self,
        recovering: Option<&Attempt>,
        output: &dyn ReplOutput,
    ) -> Result<(), DriverError> {
        let started = std::time::Instant::now();
        loop {
            let activation = self.state.activation();
            let wait = self.wait_on_park;
            let now = self.time();
            let wall = self.wall_ms();
            match self.retry().advance(
                recovering,
                activation,
                wait,
                now,
                wall,
                elapsed_ms(started),
            )? {
                Action::Resume => return Ok(()),
                Action::Park(park) => {
                    return Err(DriverError::Parked {
                        resume_after_ms: park.resume_after_ms,
                        provider: park.provider,
                        reason: park.reason,
                    })
                }
                Action::Persist => self.save().await?,
                Action::Sleep(token, delay) => {
                    if !delay.is_zero() {
                        output.info("provider retry delayed; waiting before the next attempt");
                        self.wait(tokio::time::sleep(delay), self.active().deadline_ms, output)
                            .await?;
                    }
                    let activation = self.state.activation();
                    let now = self.time();
                    let wall = self.wall_ms();
                    if self
                        .retry()
                        .release(&token, activation, now, wall, elapsed_ms(started))
                    {
                        self.save().await?;
                        return Ok(());
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run(
        &mut self,
        request: &str,
        text: Option<&str>,
        system: &str,
        limits: Limits,
        model: &dyn Model,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
    ) -> Result<(Report, Conversation), DriverError> {
        let runtime = Self::runtime(system, model, registry, sandbox, hooks)?;
        if let Some(report) = self.begin(request, text, system, limits, runtime).await? {
            self.replay_report(&report, registry, output)?;
            return Ok((report, self.journal().conversation.conversation().clone()));
        }
        output.info(&format!("durable submission admitted: {request}"));
        let active = self.active();
        if let Some(saved_plan) = &active.plan {
            *registry.deps().plan.lock().expect("plan lock") = saved_plan.clone();
            output.plan_event(&crate::plan::PlanEvent {
                plan: saved_plan.clone(),
                milestone_completed: None,
            });
        }
        if !self.history_shown {
            let previous = Report {
                request_id: active.request_id.clone(),
                status: EpisodeStatus::Completed,
                cancelled: false,
                turns: active.turns.clone(),
                usage: active.usage,
                started_ms: active.started_ms,
                ended_ms: active.started_ms,
                model_calls: active.model_calls,
                budget: active.budget.clone(),
                plan: active.plan.clone(),
                milestone_refills: active.milestone_refills,
            };
            self.replay_report(&previous, registry, output)?;
        }
        if let Step::Model { chunks, .. } = &self.active().step {
            if !chunks.is_empty() {
                output.info("recovered committed text from an interrupted provider response:");
                for chunk in chunks {
                    output.assistant_delta(chunk);
                }
                output.assistant_end();
            }
        }
        let mut active_policy = hooks
            .map(|h| {
                crate::grants::ActivePolicy::rooted(
                    h.base.clone(),
                    h.ceiling.clone(),
                    &crate::grants::scope_resolver(sandbox)?,
                )
            })
            .transpose()
            .map_err(DriverError::Refused)?;
        if let (Some(h), Some(active)) = (hooks, active_policy.as_ref()) {
            h.initialize(active, sandbox)
                .map_err(DriverError::Refused)?;
        }
        let result: Result<Report, DriverError> = async {
            let result =
                Box::pin(self.drive(model, registry, sandbox, output, hooks, &mut active_policy))
                    .await;
            let report = match result {
                Ok(status) => self.finish(status, false, output).await?,
                // Transient failures have already scheduled a retry. A terminal provider
                // response must not leave an active attempt to retry on every reopen.
                Err(error @ DriverError::Provider(_)) => {
                    self.cancel_intent().await?;
                    self.cleanup_cancelled(sandbox).await?;
                    self.finish(presentation::episode_error_status(&error), false, output)
                        .await?
                }
                // A capacity limit or a refusal recurs on every resume, so it ends the submission
                // like a cancellation instead of leaving it active and blocking the session.
                Err(
                    error @ (DriverError::Cancelled
                    | DriverError::Expired
                    | DriverError::BudgetExhausted
                    | DriverError::Core(core::Error::Limit)
                    | DriverError::Refused(_)),
                ) => {
                    self.cancel_intent().await?;
                    // A worker result may commit while cancellation is being admitted.
                    match Box::pin(self.drive(
                        model,
                        registry,
                        sandbox,
                        output,
                        hooks,
                        &mut active_policy,
                    ))
                    .await
                    {
                        Ok(_)
                        | Err(
                            DriverError::Cancelled
                            | DriverError::Expired
                            | DriverError::BudgetExhausted,
                        ) => {}
                        Err(error) => return Err(error),
                    }
                    self.cleanup_cancelled(sandbox).await?;
                    let status =
                        if matches!(error, DriverError::Expired | DriverError::BudgetExhausted) {
                            EpisodeStatus::Timeout
                        } else {
                            EpisodeStatus::Terminated {
                                detail: error.to_string(),
                            }
                        };
                    self.finish(status, matches!(error, DriverError::Cancelled), output)
                        .await?
                }
                Err(error) => return Err(error),
            };
            Ok(report)
        }
        .await;
        // Leases are scoped to this submission; a retained REPL sandbox returns to its base.
        if let Some(active) = active_policy.as_mut() {
            let leases: Vec<_> = active.leases().iter().map(|l| l.id.clone()).collect();
            crate::grants::escalate::release_leases(&leases, active, sandbox, registry)
                .await
                .map_err(DriverError::Refused)?;
            let deps = (**registry.deps()).clone().with_policy(active.active());
            registry.set_deps(Arc::new(deps));
        }
        let report = result?;
        Ok((report, self.journal().conversation.conversation().clone()))
    }
    /// Validate every evidence-dependent entry before presenting any recovered observation.
    pub(super) fn validate_receipts(
        &self,
        report: &Report,
        registry: &ToolRegistry,
    ) -> Result<(), DriverError> {
        for turn in &report.turns {
            for call in &turn.calls {
                if call.result.receipt_id.is_none() {
                    continue;
                }
                let entry = self
                    .state
                    .committed()
                    .entries()
                    .iter()
                    .find(|entry| {
                        entry
                            .result
                            .output
                            .get("receipt_id")
                            .and_then(|id| id.as_str())
                            == call.result.receipt_id.as_deref()
                    })
                    .ok_or_else(|| {
                        DriverError::Refused("committed receipt entry missing".into())
                    })?;
                registry.deliver_durable(&self.state, entry)?;
            }
        }
        Ok(())
    }
    fn replay_report(
        &self,
        report: &Report,
        registry: &ToolRegistry,
        output: &dyn ReplOutput,
    ) -> Result<(), DriverError> {
        self.validate_receipts(report, registry)?;
        if report.budget.unreported_model_usage() > 0 {
            output.info(&format!("usage is incomplete for {} charged provider attempt(s); {} attempt(s) have unresolved outcomes",
                report.budget.unreported_model_usage(), report.budget.unresolved()));
        }
        for turn in &report.turns {
            if let Some(text) = &turn.assistant_text {
                output.assistant_delta(text);
                output.assistant_end();
            }
            let mut parents = std::collections::BTreeSet::new();
            for call in &turn.calls {
                if call.not_run {
                    continue;
                }
                if call.parent_call_id.is_none()
                    && call.call.name != "codemode"
                    && !registry.is_script_tool(&call.call.name)
                    && !parents.contains(&call.call.id)
                {
                    output.tool_call(&call.call.name, &call.call.arguments);
                    presentation::tool(output, &call.result, &call.audit);
                    continue;
                }
                // Script calls replay grouped. A nested script is recorded after its children,
                // so its row is opened from its own record before the first child arrives.
                let context = |id: &str, parent: Option<&str>| {
                    let mut depth = 0;
                    let mut ancestor = parent;
                    // Bound traversal even if a persisted parent chain is malformed.
                    while let Some(parent_id) = ancestor.filter(|_| depth < turn.calls.len()) {
                        depth += 1;
                        ancestor = turn
                            .calls
                            .iter()
                            .find(|c| c.call.id == parent_id)
                            .and_then(|c| c.parent_call_id.as_deref());
                    }
                    crate::repl::presentation::CallContext::new(
                        &report.request_id,
                        turn.index,
                        id,
                        parent,
                        true,
                        depth,
                    )
                };
                let mut ancestors = Vec::new();
                let mut parent = call.parent_call_id.as_deref();
                while let Some(id) = parent.filter(|_| ancestors.len() < turn.calls.len()) {
                    let Some(outer) = turn.calls.iter().find(|c| c.call.id == id) else {
                        break;
                    };
                    ancestors.push(outer);
                    parent = outer.parent_call_id.as_deref();
                }
                for outer in ancestors.into_iter().rev() {
                    if parents.insert(outer.call.id.clone()) {
                        presentation::start(
                            output,
                            context(&outer.call.id, outer.parent_call_id.as_deref()),
                            &outer.call,
                        );
                    }
                }
                let ctx = context(&call.call.id, call.parent_call_id.as_deref());
                presentation::start(output, ctx.clone(), &call.call);
                presentation::grouped(output, ctx, &call.call, &call.result, &call.audit);
            }
        }
        Ok(())
    }
    async fn drive(
        &mut self,
        model: &dyn Model,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
        active_policy: &mut Option<crate::grants::ActivePolicy>,
    ) -> Result<EpisodeStatus, DriverError> {
        self.reconcile_batch_executors().await?;
        let first = Box::pin(self.prepare_checkpoint(
            model,
            registry,
            sandbox,
            output,
            hooks,
            active_policy,
        ))
        .await?;
        let handle = async |effect: TurnEffect<CommittedTurn>| match Box::pin(self.interpret_turn(
            effect,
            model,
            registry,
            sandbox,
            output,
            hooks,
            active_policy,
        ))
        .await
        {
            Err(error) => TurnEvent::Stop(Err(error)),
            Ok(Some(status)) => TurnEvent::Stop(Ok(status)),
            Ok(None) => match Box::pin(self.prepare_checkpoint(
                model,
                registry,
                sandbox,
                output,
                hooks,
                active_policy,
            ))
            .await
            {
                Ok(checkpoint) => TurnEvent::Committed(checkpoint),
                Err(error) => TurnEvent::Stop(Err(error)),
            },
        };
        match crate::orchestration::drive_conversation!(
            Engine::journaled(),
            handle,
            TurnEvent::Committed(first)
        ) {
            Ok(result) => result,
            Err(Exit::TurnLimit | Exit::SharedBudget) => Err(DriverError::BudgetExhausted),
            Err(Exit::Deadline) => Err(DriverError::Expired),
            Err(Exit::InvalidTransition) => Err(core::Error::InvalidSnapshot.into()),
        }
    }

    async fn prepare_checkpoint(
        &mut self,
        model: &dyn Model,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
        active_policy: &mut Option<crate::grants::ActivePolicy>,
    ) -> Result<Checkpoint<CommittedTurn>, DriverError> {
        sandbox.check_cleanup().map_err(DriverError::Refused)?;
        // Before any model call or tool attempt, so nothing is in flight when the driver stops
        // and the journal holds only committed work for the restart to resume.
        crate::binary::check()?;
        self.consume_inputs(output, false).await?;
        self.recover_worker(model, registry, sandbox, output, hooks, active_policy)
            .await?;
        let inject = matches!(
            self.active().step,
            Step::Model {
                operation: None,
                ..
            }
        );
        self.sync_inputs(output, inject).await?;
        self.active().checkpoint(self.state.committed())
    }

    #[allow(clippy::too_many_arguments)]
    async fn interpret_turn(
        &mut self,
        effect: TurnEffect<CommittedTurn>,
        model: &dyn Model,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
        active_policy: &mut Option<crate::grants::ActivePolicy>,
    ) -> Result<Option<EpisodeStatus>, DriverError> {
        use bee_orchestrator::subscriptions::control::Directive;
        let steering = match Box::pin(self.direct(&effect, registry, sandbox, output)).await? {
            Directive::Continue {} => None,
            Directive::Stop { reason } => {
                if let TurnEffect::Tools { frame, next } = &effect {
                    self.record_skipped(
                        &frame.turn.tool_calls[*next..],
                        "not run: stopped by workflow",
                    );
                }
                return Ok(Some(EpisodeStatus::Terminated { detail: reason }));
            }
            Directive::Reply { text } => {
                self.scripted_reply(text, output);
                return Ok(Some(self.reply_status()));
            }
            Directive::Steer { text } => Some(text),
        };
        match effect {
            TurnEffect::Model { index: turn_no } => {
                let operation = self.active().step.operation();
                let recovering = operation
                    .and_then(|id| self.state.committed().operation(id))
                    .and_then(|op| match &op.phase {
                        Phase::Recovering { attempt } => Some(attempt.clone()),
                        _ => None,
                    });
                self.resume_retry(recovering.as_ref(), output).await?;
                let ready = operation
                    .and_then(|id| self.state.committed().operation(id))
                    .is_none_or(|op| !matches!(op.phase, Phase::Completed { .. }));
                if let (true, Some(h), Some(active)) = (ready, hooks, active_policy.as_mut()) {
                    let future = crate::turn::turn_start(
                        turn_no,
                        &h.hooks,
                        Some(active),
                        sandbox,
                        registry,
                        None,
                    );
                    let outcome = self.wait(future, self.active().deadline_ms, output).await?;
                    if let Some(reason) = outcome.narrow_error {
                        return Err(DriverError::Refused(reason));
                    }
                }
                let schemas = codemode::schemas(registry);
                let conversation = self.journal().conversation.conversation().clone();
                if let (true, Some(h), Some(active)) = (ready, hooks, active_policy.as_mut()) {
                    let future = crate::grants::escalate::lifecycle_step(
                        h,
                        active,
                        crate::hooks::StepEvent::BeforeModelCall {
                            convo: &conversation,
                            schemas: &schemas,
                        },
                        sandbox,
                        registry,
                    );
                    let outcome = self.wait(future, self.active().deadline_ms, output).await?;
                    outcome.map_err(DriverError::Refused)?;
                }
                let spec = OperationSpec {
                    kind: WorkKind::Model,
                    name: model.id().into(),
                    version: 1,
                    input: json!({"request": fingerprint(&(conversation.clone(), &schemas))?}),
                    recovery: RecoveryPolicy::RetrySafe {
                        max_attempts: self.active().limits.model_attempts,
                    },
                    deadline_ms: self.active().deadline_ms,
                };
                let id = self.operation(spec.clone(), true, sandbox).await?;
                let op = self.committed_operation(id)?;
                if !matches!(op.phase, Phase::Completed { .. }) && op.spec != spec {
                    return Err(DriverError::Incompatible);
                }
                let mut streamed = false;
                if matches!(op.phase, Phase::Ready) {
                    self.validate_history(registry)?;
                    if let Step::Model { chunks, .. } = &mut self.active_mut().step {
                        chunks.clear();
                    }
                    let attempt = self.authorize(id).await?;
                    output.busy_start();
                    let started = std::time::Instant::now();
                    let response = self.model(model, &conversation, &schemas, output).await;
                    output.busy_stop();
                    let turn = match response {
                        Ok(turn) => turn,
                        Err(DriverError::Provider(crate::provider::ModelError::Transient {
                            status,
                            retry_after,
                        })) => {
                            let now = self.time();
                            let (delay, park) = self.quota_park.retry(
                                model.id(),
                                status,
                                retry_after,
                                attempt.number,
                                now,
                                self.active().deadline_ms,
                            );
                            self.active_mut().budget.interrupt();
                            self.retry()
                                .arm(attempt.clone(), delay, park.clone(), now)?;
                            self.apply(Event::Interrupted {
                                attempt: attempt.clone(),
                            })
                            .await?;
                            if let Some(park) = park {
                                output.info(&format!("provider {} rate-limited (HTTP {status}); parked until {}ms ({})", model.id(),park.resume_after_ms,park.reason));
                            }
                            return Ok(None);
                        }
                        Err(error @ DriverError::Provider(_)) => {
                            self.active_mut().budget.interrupt();
                            self.apply(Event::Interrupted { attempt }).await?;
                            return Err(error);
                        }
                        Err(error) => return Err(error),
                    };
                    let duration_ms = elapsed_ms(started);
                    self.active_mut()
                        .budget
                        .settle(&attempt, turn.usage, duration_ms)?;
                    self.active_mut().usage = self.active().budget.known_usage()?;
                    self.apply(Event::Completed {
                        attempt,
                        result: Completion {
                            duration_ms,
                            audit: vec![],
                            output: serde_json::to_value(turn)?,
                            receipt: None,
                        },
                    })
                    .await?;
                    streamed = true;
                }
                let Phase::Completed { result, .. } = &self.committed_operation(id)?.phase else {
                    return Err(DriverError::Unresolved(id.0));
                };
                let duration_ms = result.duration_ms;
                let turn: Turn = serde_json::from_value(result.output.clone())?;
                if !streamed {
                    if let Some(text) = &turn.text {
                        output.assistant_delta(text);
                        output.assistant_end();
                    }
                }
                let notes = self.turn_notes();
                self.journal_mut().conversation.push(Message::Assistant {
                    text: turn.text.clone(),
                    tool_calls: turn.tool_calls.clone(),
                    reasoning: turn.reasoning.clone(),
                });
                let index = self.active().turns.len() as u32;
                self.active_mut().turns.push(TranscriptTurn {
                    notes,
                    context_delivery: None,
                    index,
                    assistant_text: turn.text.clone(),
                    calls: vec![],
                    duration_ms,
                });
                self.active_mut().step = Step::Tools {
                    model_operation: id,
                    next: 0,
                    operation: None,
                    executor: None,
                    executor_activation: None,
                };
                self.save().await?;
            }

            TurnEffect::Finalize(_) => {
                if let Some(status) = self.active().terminal_status() {
                    return Ok(Some(status));
                }
                return self.next_model().await;
            }
            TurnEffect::Reply(_) => {
                use bee_orchestrator::conversation::policy::{Decision, ReplyGate};
                let active = self.active();
                let pending = !self.controls.is_empty()
                    || self.inbox.iter().any(|entry| {
                        entry.sequence > active.consumed_inputs
                            && matches!(
                                serde_json::from_value::<Input>(entry.input.clone()),
                                Ok(Input::Steering{parent,..}) if parent==active.request_id
                            )
                    });
                match ReplyGate::committed(
                    pending,
                    steering,
                    registry.contains("finish"),
                    active.finish_reminded(),
                ) {
                    Some(Decision::Done) => return Ok(Some(self.reply_status())),
                    Some(Decision::MissingFinish) => {
                        return Ok(Some(EpisodeStatus::EndedWithoutFinish))
                    }
                    Some(Decision::Remind(note)) => {
                        output.info(&note.text);
                        self.push_note(note);
                    }
                    None => {}
                }
                return self.next_model().await;
            }
            TurnEffect::Tools { frame, next } => {
                let turn = frame.turn;
                if let Some(status) = self.active().terminal_status() {
                    self.record_skipped(
                        &turn.tool_calls[next..],
                        "not run: the run had already finished",
                    );
                    return Ok(Some(status));
                }
                let call = turn
                    .tool_calls
                    .get(next)
                    .ok_or(core::Error::InvalidSnapshot)?
                    .clone();
                // A codemode or script-plugin call runs as a script; its leaves come back
                // here one at a time.
                // A resumed script stack always goes back through the script path, which
                // checks every frame against this registry.
                let call = if !self.active().scripts.is_empty()
                    || call.name == "codemode"
                    || registry.is_script_tool(&call.name)
                {
                    // Boxed: the script and overlap futures would otherwise inflate this
                    // already large state machine past a test thread's stack.
                    match Box::pin(self.script_next(
                        call,
                        registry,
                        sandbox,
                        output,
                        hooks,
                        active_policy,
                    ))
                    .await?
                    {
                        Some(child) => {
                            Box::pin(self.overlap_batch(
                                registry,
                                sandbox,
                                output,
                                hooks,
                                active_policy,
                            ))
                            .await?;
                            child
                        }
                        None => return Ok(None),
                    }
                } else {
                    call
                };
                let operation = self.active().step.operation();
                let parent_call_id = self.active().scripts.last().map(|s| s.parent().to_string());
                let base = std::time::Duration::from_millis(self.active().limits.tool_timeout_ms);
                let tool_timeout_ms = if call.name == "bash" {
                    // bash keeps its output on its own timeout; outlast it (see bash.rs).
                    crate::tools::bash::outer_timeout(&call.arguments, base).as_millis() as u64
                } else {
                    // A tool may ask for longer on this call (`git_fetch`, #203).
                    registry.call_timeout(&call, base).as_millis() as u64
                };
                let deadline = self
                    .time()
                    .saturating_add(tool_timeout_ms)
                    .min(self.active().deadline_ms);
                let spec = if let Some(op) =
                    operation.and_then(|id| self.state.committed().operation(id))
                {
                    op.spec.clone()
                } else {
                    registry.durable_spec(&call, &self.compatibility, deadline)?
                };
                let deadline = spec.deadline_ms;
                let id = self.operation(spec, false, sandbox).await?;
                let phase = self.committed_operation(id)?.phase.clone();

                if matches!(phase, Phase::Ready) {
                    let mut refusal = if parent_call_id.is_none()
                        && registry.is_codemode_only(&call.name)
                    {
                        Some(ToolResult::error(format!(
                                "tool '{}' is configured as codemode-only; call it inside a codemode script",
                                call.name
                            )))
                    } else {
                        None
                    };
                    if refusal.is_none() {
                        if let (Some(h), Some(active)) = (hooks, active_policy.as_mut()) {
                            let mut escalation = crate::call::Escalation {
                                config: h,
                                active,
                                lease_turn: self.active().model_calls.saturating_sub(1),
                            };
                            let future =
                                crate::call::before_call(&mut escalation, &call, sandbox, registry);
                            match self.wait(future, deadline, output).await? {
                                crate::call::Before::Refused(reason) => {
                                    refusal = Some(ToolResult::refused_by_hook(&reason))
                                }
                                crate::call::Before::Stopped(reason) => {
                                    return Err(DriverError::Refused(reason))
                                }
                                crate::call::Before::Run(_) => {}
                            }
                        }
                    }
                    let activation = self.state.activation().0.to_string();
                    if registry.mcp_server(&call.name).is_none() {
                        if let Step::Tools {
                            executor,
                            executor_activation,
                            ..
                        } = &mut self.active_mut().step
                        {
                            *executor = executor::Executor::capture(sandbox)?;
                            *executor_activation = Some(activation);
                        }
                    }
                    registry.check_durable_compatibility(
                        &self.committed_operation(id)?.spec,
                        &self.compatibility,
                    )?;
                    let attempt = self.authorize(id).await?;
                    match &parent_call_id {
                        Some(parent) => presentation::start(
                            output,
                            self.call_context(&call.id, Some(parent)),
                            &call,
                        ),
                        None => output.tool_call(&call.name, &call.arguments),
                    }
                    let started = std::time::Instant::now();
                    let journaled = registry.supports_journal(&call) && refusal.is_none();
                    let mut result = if let Some(refusal) = refusal {
                        ToolRegistry::prepare_completion(&self.evidence, &attempt, &call, refusal)?
                    } else if registry.supports_journal(&call) {
                        let spec = self.committed_operation(id)?.spec.clone();
                        let limit = spec.deadline_ms;
                        let now = self.time();
                        let journal = self
                            .storage
                            .worker(attempt.clone(), spec, now, self.clock.clone())
                            .await?;
                        let future = registry.execute_journaled(
                            self.child_context(model, hooks, active_policy),
                            &self.state,
                            &self.compatibility,
                            journal,
                            sandbox,
                        );
                        self.wait(future, limit, output).await??
                    } else {
                        let now = self.time();
                        let future = registry.execute_durable(
                            &self.state,
                            &attempt,
                            &self.compatibility,
                            now,
                            sandbox,
                        );
                        let limit = self.committed_operation(id)?.spec.deadline_ms;
                        match self.wait(future, limit, output).await? {
                            Err(crate::tools::durable::AdapterError::OutcomeUnknown(detail)) => {
                                // A lost reply proves nothing about the effect. Committing
                                // it as an error would let the model, or a replay, repeat it.
                                output.error(&format!(
                                    "{}: {detail}; the operation is unresolved",
                                    call.name
                                ));
                                self.record_unknown(attempt).await?;
                                return Err(DriverError::Unresolved(id.0));
                            }
                            completed => completed?,
                        }
                    };
                    sandbox.settle().await;
                    let mcp_server = registry.mcp_server(&call.name).map(str::to_string);
                    let mut audit = sandbox.drain_audit(mcp_server.as_deref());
                    sandbox.retain_audit(&mut audit);
                    if !journaled {
                        result.duration_ms = elapsed_ms(started);
                        result.audit.extend(audit);
                    }
                    self.active_mut()
                        .budget
                        .settle(&attempt, None, result.duration_ms)?;
                    self.charge_child(&attempt, &result)?;
                    self.apply(Event::Completed { attempt, result }).await?;
                }
                if let Phase::Publishing { attempt, .. } = &self.committed_operation(id)?.phase {
                    let token = RecoveryToken {
                        activation: self.state.activation(),
                        attempt: attempt.clone(),
                    };
                    let event = registry.publish_durable(&self.state, &token)?;
                    self.apply(event).await?;
                }
                let entry = self
                    .state
                    .committed()
                    .entries()
                    .iter()
                    .find(|e| e.attempt.operation == id)
                    .ok_or(DriverError::Unresolved(id.0))?;
                let duration_ms = entry.result.duration_ms;
                let audit = entry.result.audit.clone();
                let result = registry.deliver_durable(&self.state, entry)?;
                // A script's call result goes to the script, not the model.
                let terminal = result.terminal && parent_call_id.is_none();
                if parent_call_id.is_none() {
                    self.journal_mut().conversation.push(Message::ToolResult {
                        provenance: result.provenance.clone(),
                        call_id: call.id.clone(),
                        name: call.name.clone(),
                        content: result.content.clone(),
                        is_error: result.is_error,
                        attachments: result.attachments.clone(),
                    });
                }
                self.active_mut()
                    .turns
                    .last_mut()
                    .ok_or(core::Error::InvalidSnapshot)?
                    .calls
                    .push(RecordedCall {
                        parent_call_id: parent_call_id.clone(),
                        proxy_events: vec![],
                        denied_attempt_audit: vec![],
                        denied_attempt_proxy_events: vec![],
                        escalations: vec![],
                        retried: false,
                        timed_out: false,
                        not_run: false,
                        refused_by_hook: None,
                        child: result.child_record.clone(),
                        call: call.clone(),
                        result: result.clone(),
                        audit: audit.clone(),
                    });
                let recorded_turn = self
                    .active_mut()
                    .turns
                    .last_mut()
                    .ok_or(core::Error::InvalidSnapshot)?;
                recorded_turn.duration_ms = recorded_turn.duration_ms.saturating_add(duration_ms);
                self.active_mut().settle_tool()?;
                if let Some(script) = self.active_mut().scripts.last_mut() {
                    script.record_child_provenance(&result.provenance);
                    script.child_delivered();
                }
                if let Some(ref ev) = result.plan_event {
                    *registry.deps().plan.lock().expect("plan lock") = ev.plan.clone();
                    let refills = ev
                        .plan
                        .completed_refills
                        .min(crate::plan::MAX_MILESTONE_REFILLS);
                    let active = self.active_mut();
                    active.plan = Some(ev.plan.clone());
                    if !self.is_child {
                        self.active_mut().milestone_refills = refills;
                    }
                }
                self.save().await?;
                match &parent_call_id {
                    Some(parent) => presentation::grouped(
                        output,
                        self.call_context(&call.id, Some(parent)),
                        &call,
                        &result,
                        &audit,
                    ),
                    None => presentation::tool(output, &result, &audit),
                }
                if let (Some(h), Some(active)) = (hooks, active_policy.as_mut()) {
                    if let Some((op, target, access)) = crate::call::first_denial(&audit) {
                        let mut escalation = crate::call::Escalation {
                            config: h,
                            active,
                            lease_turn: self.active().model_calls.saturating_sub(1),
                        };
                        let future = crate::call::reactive(
                            &mut escalation,
                            &op,
                            &target,
                            access.as_deref(),
                            &call,
                            sandbox,
                            registry,
                        );
                        let outcome = self.wait(future, self.active().deadline_ms, output).await?;
                        // Grants authorize future calls; the receipted denial stays unchanged.
                        outcome.map_err(DriverError::Refused)?;
                    }
                    let future = crate::grants::escalate::lifecycle_step(
                        h,
                        active,
                        crate::hooks::StepEvent::AfterToolResult {
                            call: &call,
                            result: &result,
                            audit: &audit,
                        },
                        sandbox,
                        registry,
                    );
                    let outcome = self.wait(future, self.active().deadline_ms, output).await?;
                    outcome.map_err(DriverError::Refused)?;
                }
                if terminal {
                    self.record_skipped(
                        &turn.tool_calls[next + 1..],
                        "not run: the run had already finished",
                    );
                    return Ok(Some(
                        self.active()
                            .terminal_status()
                            .unwrap_or(EpisodeStatus::Completed),
                    ));
                }
            }
        }
        Ok(None)
    }
    async fn next_model(&mut self) -> Result<Option<EpisodeStatus>, DriverError> {
        self.active_mut().step = Step::Model {
            operation: None,
            chunks: vec![],
        };
        self.save().await?;
        Ok(None)
    }
    fn record_skipped(&mut self, skipped: &[crate::provider::ToolCall], reason: &str) {
        for call in skipped {
            if self
                .active()
                .turns
                .last()
                .is_some_and(|t| t.calls.iter().any(|c| c.call.id == call.id))
            {
                continue;
            }
            let result = ToolResult::error(reason);
            self.journal_mut().conversation.push(Message::ToolResult {
                provenance: result.provenance.clone(),
                call_id: call.id.clone(),
                name: call.name.clone(),
                content: result.content.clone(),
                is_error: true,
                attachments: Vec::new(),
            });
            if let Some(turn) = self.active_mut().turns.last_mut() {
                turn.calls.push(RecordedCall {
                    parent_call_id: None,
                    proxy_events: vec![],
                    denied_attempt_audit: vec![],
                    denied_attempt_proxy_events: vec![],
                    escalations: vec![],
                    retried: false,
                    timed_out: false,
                    not_run: true,
                    refused_by_hook: None,
                    child: None,
                    call: call.clone(),
                    result,
                    audit: vec![],
                });
            }
        }
    }
    async fn model(
        &mut self,
        model: &dyn Model,
        conversation: &Conversation,
        schemas: &[crate::provider::ToolSchema],
        output: &dyn ReplOutput,
    ) -> Result<Turn, DriverError> {
        let deadline = self.active().deadline_ms;
        let mut stream = self
            .wait(
                bee_orchestrator::execution::stream(model, conversation, schemas),
                deadline,
                output,
            )
            .await??;
        use bee_orchestrator::conversation::response::{InvalidResponse, Response, Update};
        let mut response = Response::durable(MAX_RESPONSE_BYTES);
        let mut saw_text = false;
        // Deltas coalesce into one commit per chunk or flush interval, not one per token.
        let mut pending = String::new();
        let mut flush_at: Option<tokio::time::Instant> = None;
        loop {
            let next = stream.next();
            let event = match flush_at {
                Some(at) => {
                    match self
                        .wait(tokio::time::timeout_at(at, next), deadline, output)
                        .await?
                    {
                        Ok(event) => event,
                        Err(_) => {
                            self.commit_text(std::mem::take(&mut pending), output)
                                .await?;
                            flush_at = None;
                            continue;
                        }
                    }
                }
                None => self.wait(next, deadline, output).await?,
            };
            let event = event.ok_or_else(|| {
                DriverError::Refused("provider stream ended without a complete response".into())
            })??;
            match response.receive(event).map_err(|e| match e {
                InvalidResponse::Limit => DriverError::from(core::Error::Limit),
                _ => DriverError::Refused(e.to_string()),
            })? {
                Update::Text(delta) => {
                    saw_text |= !delta.is_empty();
                    pending.push_str(&delta);
                    if pending.len() >= STREAM_CHUNK_BYTES {
                        self.commit_text(std::mem::take(&mut pending), output)
                            .await?;
                        flush_at = None;
                    } else if flush_at.is_none() && !pending.is_empty() {
                        flush_at = Some(tokio::time::Instant::now() + STREAM_FLUSH);
                    }
                }
                Update::Progress => {}
                Update::Complete(turn) => {
                    if !saw_text {
                        pending.push_str(turn.text.as_deref().unwrap_or_default());
                    }
                    self.commit_text(pending, output).await?;
                    output.assistant_end();
                    return Ok(*turn);
                }
            }
        }
    }
    /// Commit streamed text before presenting it, so a reopen can show exactly what was seen.
    async fn commit_text(
        &mut self,
        text: String,
        output: &dyn ReplOutput,
    ) -> Result<(), DriverError> {
        if text.is_empty() {
            return Ok(());
        }
        let parts = text_chunks(&text);
        if let Step::Model { chunks, .. } = &mut self.active_mut().step {
            chunks.extend(parts.iter().map(|part| part.to_string()));
        }
        self.save().await?;
        for part in parts {
            output.assistant_delta(part);
        }
        Ok(())
    }
}

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 4096;
const STREAM_FLUSH: Duration = Duration::from_millis(250);

fn text_chunks(mut text: &str) -> Vec<&str> {
    let mut chunks = Vec::new();
    while !text.is_empty() {
        let end = text.floor_char_boundary(STREAM_CHUNK_BYTES);
        let (chunk, rest) = text.split_at(end);
        chunks.push(chunk);
        text = rest;
    }
    chunks
}

fn elapsed_ms(start: std::time::Instant) -> u64 {
    start.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}
