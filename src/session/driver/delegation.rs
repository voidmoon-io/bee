//! Each admitted task owns one child session. The worker publishes its report
//! and charges together so recovering the parent never charges a child twice.
use super::*;
use crate::delegate::{Delegator, ParentView};
use crate::grants::{escalate::LoopEscalation, ActivePolicy};
use bee_orchestrator::session::budget::ChildCharge;

pub(crate) struct Context<'a> {
    path: PathBuf,
    controllers: Option<Arc<crate::workflow::program::Program>>,
    clock: Option<Clock>,
    observer: Option<Arc<dyn Observer>>,
    model: &'a dyn Model,
    hooks: Option<&'a LoopEscalation>,
    policy: Option<&'a bee_core::Policy>,
    limits: Limits,
}

impl Driver {
    // Follow only previously bound sessions while holding each ancestor lease.
    // Never start a child, reconstruct a tool call or publish a result here.
    async fn stop_delegation(&mut self, sandbox: &Sandbox, depth: u32) -> Result<(), DriverError> {
        if let Some(active) = self.journal.as_ref().and_then(|j| j.active.as_ref()) {
            if let Some(op) = active
                .step
                .operation()
                .and_then(|id| self.state.committed().operation(id))
                .cloned()
            {
                if op.spec.name == "task" {
                    if let Phase::Recovering { attempt }
                    | Phase::Cancelling { attempt, .. }
                    | Phase::Unresolved { attempt, .. } = op.phase
                    {
                        let id = attempt.operation;
                        if depth >= bee_orchestrator::budget::HARD_MAX_DEPTH {
                            return Err(DriverError::Unresolved(id.0));
                        }
                        let key = attempt.session.child_session(id, attempt.number);
                        let path = self.path.join(format!("child-{}", key.0));
                        let now = self.time();
                        let journal = self
                            .storage
                            .worker(attempt, op.spec, now, self.clock.clone())
                            .await?;
                        if let Some(binding) = journal
                            .record()
                            .probes
                            .first()
                            .filter(|p| p.key == "child" && p.result.is_some())
                        {
                            if !path.join("session.sqlite3").is_file() {
                                return Err(DriverError::Unresolved(id.0));
                            }
                            let child = Session::open_with_clock(
                                path,
                                key,
                                binding.input_sha256.clone(),
                                None,
                                self.observer.clone(),
                                self.clock.clone(),
                            )
                            .await?;
                            let mut driver = child.driver.lock().await;
                            Box::pin(driver.stop_delegation(sandbox, depth + 1)).await?;
                        }
                        return Err(DriverError::Unresolved(id.0));
                    }
                }
            }
            self.cancel_intent().await?;
            self.cleanup_cancelled(sandbox).await?;
        }
        self.ensure_resolved()
    }

    pub(super) fn child_context<'a>(
        &self,
        model: &'a dyn Model,
        hooks: Option<&'a LoopEscalation>,
        policy: &'a Option<ActivePolicy>,
    ) -> Context<'a> {
        let active = self.active();
        let mut limits = active.limits.clone();
        limits.turns = limits
            .effective_turns(active.milestone_refills)
            .saturating_sub(active.budget.charged(WorkKind::Model));
        limits.tool_calls = limits
            .effective_tool_calls(active.milestone_refills)
            .saturating_sub(active.budget.charged(WorkKind::Tool));
        Context {
            path: self.path.clone(),
            controllers: self.program.as_ref().and_then(|p| p.inherited.clone()),
            clock: self.clock.clone(),
            observer: self.observer.clone(),
            model,
            hooks,
            policy: policy.as_ref().map(ActivePolicy::active),
            limits,
        }
    }

    pub(super) fn charge_child(
        &mut self,
        attempt: &Attempt,
        result: &Completion,
    ) -> Result<(), DriverError> {
        if self.committed_operation(attempt.operation)?.spec.name != "task" {
            return Ok(());
        }
        let active = self.active_mut();
        let charge: Option<ChildCharge> =
            serde_json::from_value(result.output["child_charge"].clone())?;
        active
            .budget
            .reservations
            .iter_mut()
            .find(|r| &r.attempt == attempt)
            .ok_or(DriverError::Incompatible)?
            .child = charge;
        active.model_calls = active.budget.charged(WorkKind::Model);
        active.usage = active.budget.known_usage()?;
        Ok(())
    }
}

pub(crate) struct Child {
    session: Arc<Session>,
    limits: Limits,
    error: Mutex<Option<DriverError>>,
}
impl Context<'_> {
    pub(crate) async fn delegate(
        self,
        registry: &ToolRegistry,
        sandbox: &Sandbox,
        journal: &mut journal::Journal,
        call_id: &str,
        mut parsed: ToolResult,
    ) -> Result<ToolResult, DriverError> {
        let Some(req) = parsed.delegate.take() else {
            if !journal.record().probes.is_empty() {
                return Err(DriverError::Incompatible);
            }
            return Ok(parsed);
        };
        let Some(config) = registry.durable_delegation.as_ref() else {
            return Err(DriverError::Incompatible);
        };
        if self.limits.turns == 0 && journal.record().probes.is_empty() {
            return Ok(ToolResult::error("no model turns left for delegation"));
        }
        let record = journal.record();
        let key = record
            .attempt
            .session
            .child_session(record.attempt.operation, record.attempt.number)
            .0;
        let path = self.path.join(format!("child-{key}"));
        let compatibility = fingerprint(&(
            &key,
            &req,
            config.depth,
            config.max_depth,
            config.unscoped_host,
        ))?;
        let compatibility = match self.controllers.as_deref() {
            Some(program) => fingerprint(&(compatibility, program))?,
            None => compatibility,
        };
        let existing = !record.probes.is_empty();
        if journal.is_read_only() && !existing {
            return Ok(ToolResult::error("delegation cancelled before admission"));
        }
        if existing
            && !path
                .join("session.sqlite3")
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() > 0)
        {
            return Err(DriverError::Unresolved(record.attempt.operation.0));
        }
        let session = Session::open_with_clock(
            path,
            SessionId(key),
            compatibility.clone(),
            None,
            self.observer,
            self.clock,
        )
        .await?;
        if let Some(controllers) = self.controllers {
            session
                .install_program(controllers.as_ref().clone())
                .await
                .map_err(DriverError::Refused)?;
        }
        journal.bind_child(compatibility).await?;
        // The child may have committed its report just before the parent died.
        // A sealed report needs no new scope, execution time, or model turns.
        if existing {
            let report = session
                .driver
                .lock()
                .await
                .journal
                .as_ref()
                .and_then(|j| j.finished.get("child"))
                .cloned();
            if let Some(report) = report {
                session
                    .driver
                    .lock()
                    .await
                    .ensure_resolved()
                    .map_err(|_| DriverError::Unresolved(journal.record().attempt.operation.0))?;
                let charge = report.budget.child_charge()?;
                let transcript =
                    presentation::transcript(report, &req.agent, self.model.id(), sandbox, true);
                let (outcome, header) = crate::delegate::judge(&transcript, self.limits.turns);
                let body = crate::delegate::report_body(&transcript);
                let content = format!("subagent '{}' — {header} (recovered)\n\n{body}", req.agent);
                let (content, truncated, original_len) =
                    crate::transcript::truncate(content, crate::transcript::DEFAULT_OUTPUT_CAP);
                return Ok(ToolResult {
                    is_error: !matches!(outcome, crate::transcript::DelegationOutcome::Completed),
                    provenance: crate::tools::Provenance::Remote {
                        source: format!("subagent:{}", req.agent),
                    },
                    child_charge: Some(charge),
                    truncated,
                    original_len,
                    ..ToolResult::ok(content)
                });
            }
        }
        if journal.is_read_only() {
            // Never start a child on cancellation. In particular, do not mistake
            // a partially executed external tool for a completed task.
            let mut driver = session.driver.lock().await;
            let parent = journal.record().attempt.operation;
            driver
                .stop_delegation(sandbox, 0)
                .await
                .map_err(|e| match e {
                    DriverError::Unresolved(_) => DriverError::Unresolved(parent.0),
                    other => other,
                })?;
            drop(driver);
            let mut result = ToolResult::error("delegation cancelled");
            if let Some(budget) = session.budget("child").await? {
                result.child_charge = Some(budget.child_charge()?);
            }
            return Ok(result);
        }
        if self.limits.turns == 0 {
            return Err(DriverError::Unresolved(
                journal.record().attempt.operation.0,
            ));
        }
        let mut limits = self.limits;
        limits.timeout_ms = journal
            .deadline()
            .saturating_duration_since(std::time::Instant::now())
            .as_millis() as u64;
        if limits.timeout_ms == 0 {
            return Err(DriverError::Expired);
        }
        let child = Child {
            session,
            limits,
            error: Mutex::new(None),
        };
        let mut delegator = Delegator::new(config, self.model).with_escalation(self.hooks);
        delegator.durable = Some(&child);
        let mut execution = crate::delegate::run(
            &delegator,
            &req,
            ParentView {
                policy: self.policy,
                registry,
                sandbox,
                deadline: journal.deadline(),
                call_id,
            },
        );
        // Boxing bounds the future size, but a nested poll still walks all
        // ancestor interpreters on the same Tokio worker. Grow only for the
        // synchronous poll and return to the original stack before yielding.
        let mut done = std::future::poll_fn(|cx| {
            stacker::maybe_grow(1536 * 1024, 4 * 1024 * 1024, || execution.as_mut().poll(cx))
        })
        .await;
        drop(execution);
        if let Some(error) = child.error.into_inner().expect("child error") {
            return Err(error);
        }
        if let Some(transcript) = done.record.transcript.take() {
            let budget = transcript.durable_budget.ok_or(DriverError::Incompatible)?;
            done.result.child_charge = Some(budget.child_charge()?);
        } else if existing {
            return Err(DriverError::Incompatible);
        }
        done.result.child_record = Some(Box::new(done.record));
        Ok(done.result)
    }
}

impl Child {
    pub(crate) async fn run(
        &self,
        model: &dyn Model,
        scenario: &crate::Scenario,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        opts: &crate::episode::LoopOptions,
    ) -> crate::transcript::EpisodeTranscript {
        self.session.driver.lock().await.is_child = true;
        self.session.bind_tools(registry);
        registry.durable_delegation = opts.delegation.clone();
        let mut limits = self.limits.clone();
        limits.turns = limits.turns.min(scenario.turn_limit);
        let result = Box::pin(self.session.run(
            "child",
            Some(&scenario.task),
            &scenario.system_prompt,
            limits,
            model,
            registry,
            sandbox,
            &presentation::Progress(opts),
            opts.escalation.as_ref(),
        ))
        .await;
        match result {
            Ok((report, _)) => presentation::transcript(
                report,
                &scenario.id,
                model.id(),
                sandbox,
                registry.contains("finish"),
            ),
            Err(error) => {
                let detail = error.to_string();
                *self.error.lock().expect("child error") = Some(error);
                crate::episode::infra_error(scenario, model, detail)
            }
        }
    }
}
