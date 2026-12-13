//! The driver owns admission and effects; Python only proposes calls. A batch is admitted
//! atomically and resumes with ordered results. A nested script runs as its parent's child.
use super::core::composition::{
    ScriptEvent, ScriptParent, ScriptPhase, ScriptResume, ScriptSpec, MAX_DEPTH,
};
use super::*;
use crate::provider::{ToolCall, ToolSchema};
use crate::script::{self, Request, Response, ScriptLanguage};
use crate::tools::codemode::Scope;
use crate::tools::runtime::format_codemode_result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a root script call runs: `codemode` with its own arguments, or a script plugin's source
/// with the call's arguments as inputs. The returned value is what the script's fingerprint
/// covers, so a plugin edited before a resume is incompatible rather than silently different.
fn script_scope(registry: &ToolRegistry, outer: &ToolCall) -> Result<(Scope, Value), DriverError> {
    if outer.name == "codemode" {
        return Ok((Scope::codemode(), outer.arguments.clone()));
    }
    let plugin = registry
        .plugin(&outer.name)
        .filter(|p| p.is_script())
        .ok_or(DriverError::Incompatible)?;
    // Everything that decides what the script does and may call: its source, its `uses` scope and
    // the schema its result must meet.
    let input = json!({
        "plugin": outer.name,
        "source": plugin.source,
        "uses": plugin.uses,
        "output_schema": plugin.output_schema,
        "arguments": outer.arguments,
    });
    Ok((
        Scope {
            plugin: Some(plugin),
        },
        input,
    ))
}

const MAX_RUNS: u32 = 64;
const MAX_CALLS: u32 = 32;

fn catalog(registry: &ToolRegistry) -> Vec<ToolSchema> {
    registry.codemode_catalog()
}

#[cfg(test)]
mod catalog_tests {
    use super::*;

    #[test]
    fn exposes_only_registered_supported_tools() {
        let registry = crate::tools::registry_for(
            &[
                "bash".into(),
                "read_file".into(),
                "edit_file".into(),
                "finish".into(),
                "give_up".into(),
            ],
            None,
        );
        let mut names: Vec<_> = catalog(&registry).into_iter().map(|s| s.name).collect();
        names.sort();
        assert!(names.contains(&"bash".to_string()));
        assert!(names.contains(&"edit_file".to_string()));
        assert!(names.contains(&"read_file".to_string()));
        assert!(!names.contains(&"finish".to_string()));
        assert!(!names.contains(&"give_up".to_string()));
        assert!(registry.contains("finish"));
        assert!(registry.contains("give_up"));
    }
}

pub(super) fn schemas(registry: &ToolRegistry) -> Vec<ToolSchema> {
    let mut schemas = registry.schemas();
    schemas.retain(|s| s.name != "codemode");
    schemas.push(registry.codemode_schema());
    schemas
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cursor {
    root: OperationId,
    id: String,
    pub(super) outer: ToolCall,
    spec: ScriptSpec,
    runs: u32,
    /// Interpreter invocations charged by completed nested scripts.
    descendant_runs: u32,
    worker_time_charge_ms: u64,
    worker_audit: Vec<bee_core::AuditEvent>,
    /// Calls bound to the latest suspension, in admission order.
    pub(super) pending: Vec<ToolCall>,
    delivered: usize,
    /// Highest untrusted provenance observed from any inner tool call or nested script (MOON-345).
    #[serde(default)]
    taint: crate::provider::Provenance,
    /// The least-trusted provenance the result starts from: `Child` for a project or agent-written
    /// plugin, `Harness` for `codemode`.
    #[serde(default)]
    floor: crate::provider::Provenance,
}

enum DeliveredNext {
    Done,
    Again,
}

struct DeliveredScript {
    next: DeliveredNext,
    call: ToolCall,
    result: ToolResult,
    audit: Vec<bee_core::AuditEvent>,
    run_after_hook: bool,
}

enum Advance {
    Leaf(ToolCall),
    Again,
    Delivered(Box<DeliveredScript>),
}

impl Cursor {
    pub(super) fn id(&self) -> &str {
        &self.id
    }
    pub(super) fn delivered(&self) -> usize {
        self.delivered
    }
    pub(super) fn current(&self) -> Option<&ToolCall> {
        self.pending.get(self.delivered)
    }
    fn current_child(&self, snapshot: &Snapshot) -> Option<OperationId> {
        self.current()?;
        snapshot
            .scripts()
            .get(&self.id)?
            .suspensions
            .last()?
            .children
            .get(self.delivered)
            .copied()
    }
    /// Undelivered leaf calls whose operations were attempted.
    pub(super) fn attempted(&self, snapshot: &Snapshot) -> Vec<ToolCall> {
        let Some(last) = snapshot
            .scripts()
            .get(&self.id)
            .and_then(|s| s.suspensions.last())
        else {
            return vec![];
        };
        last.children
            .iter()
            .zip(&self.pending)
            .skip(self.delivered)
            .filter(|(id, call)| {
                call.name != "codemode"
                    && snapshot.operation(**id).is_some_and(|op| op.attempts > 0)
            })
            .map(|(_, call)| call.clone())
            .collect()
    }
    pub(super) fn child_delivered(&mut self) {
        self.delivered += 1;
    }
    pub(super) fn record_child_provenance(&mut self, incoming: &crate::provider::Provenance) {
        merge_provenance(&mut self.taint, incoming);
    }
    pub(super) fn worker_audit(&self) -> &[bee_core::AuditEvent] {
        &self.worker_audit
    }
    pub(super) fn parent(&self) -> &str {
        &self.outer.id
    }
    fn total_runs(&self) -> u32 {
        self.runs.saturating_add(self.descendant_runs)
    }

    /// Validates the persisted root-to-innermost stack against committed composition state.
    pub(super) fn validate_stack(
        stack: &[Cursor],
        active: &Active,
        snapshot: &Snapshot,
        next: u64,
    ) -> Result<(), DriverError> {
        let invalid = || DriverError::Core(core::Error::InvalidSnapshot);
        if stack.is_empty() {
            return Ok(());
        }
        if stack.len() > MAX_DEPTH || stack.iter().map(Cursor::total_runs).sum::<u32>() > MAX_RUNS {
            return Err(invalid());
        }
        let Step::Tools {
            model_operation,
            next: call_index,
            operation,
            ..
        } = active.step
        else {
            return Err(invalid());
        };
        for (depth, cursor) in stack.iter().enumerate() {
            let root = snapshot.operation(cursor.root).ok_or_else(invalid)?;
            let script = snapshot.scripts().get(&cursor.id).ok_or_else(invalid)?;
            if cursor.root.0 >= next
                || cursor.id != format!("code-{}", cursor.root.0)
                || root.spec.name != cursor.outer.name
                || root.spec.kind != WorkKind::Tool
                || root.spec.recovery != RecoveryPolicy::Reconcile
                // A script plugin is always TypeScript.
                || (cursor.outer.name != "codemode"
                    && cursor.spec.runtime != crate::script::psychoscript::RUNTIME_ID)
                || root.spec.input["call"] != serde_json::to_value(&cursor.outer)?
                || cursor.spec != script.spec
                || cursor.spec.deadline_ms > active.deadline_ms
                || cursor.delivered > cursor.pending.len()
            {
                return Err(invalid());
            }
            if !cursor.pending.is_empty() {
                let last = script.suspensions.last().ok_or_else(invalid)?;
                if last.children.len() != cursor.pending.len() {
                    return Err(invalid());
                }
                for (call, child) in cursor.pending.iter().zip(&last.children) {
                    if snapshot.operation(*child).ok_or_else(invalid)?.spec.input["call"]
                        != serde_json::to_value(call)?
                    {
                        return Err(invalid());
                    }
                }
            }
            match depth.checked_sub(1).map(|i| &stack[i]) {
                None => {
                    let Some(Operation {
                        phase: Phase::Completed { result, .. },
                        ..
                    }) = snapshot.operation(model_operation)
                    else {
                        return Err(invalid());
                    };
                    let turn: Turn = serde_json::from_value(result.output.clone())?;
                    if script.parent.is_some()
                        || turn
                            .tool_calls
                            .get(call_index)
                            .map(serde_json::to_value)
                            .transpose()?
                            != Some(serde_json::to_value(&cursor.outer)?)
                    {
                        return Err(invalid());
                    }
                }
                Some(owner) => {
                    // Only codemode nests scripts; a plugin can never call another script.
                    if owner.outer.name != "codemode" {
                        return Err(invalid());
                    }
                    let expected = ScriptParent {
                        script: owner.id.clone(),
                        child: cursor.root,
                    };
                    if script.parent.as_ref() != Some(&expected)
                        || owner.current_child(snapshot) != Some(cursor.root)
                        || owner.current().map(serde_json::to_value).transpose()?
                            != Some(serde_json::to_value(&cursor.outer)?)
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        if let Some(innermost) = stack.last() {
            match innermost.current_child(snapshot) {
                Some(child) if operation.is_some_and(|id| id != child) => return Err(invalid()),
                None if operation.is_some_and(|id| id != stack[0].root) => return Err(invalid()),
                _ => {}
            }
        }
        Ok(())
    }
}

impl Driver {
    fn cursor(&self) -> &Cursor {
        self.active().scripts.last().expect("active script")
    }
    fn cursor_mut(&mut self) -> &mut Cursor {
        self.active_mut().scripts.last_mut().expect("active script")
    }

    pub(super) fn execution_deadline(&self) -> u64 {
        self.active()
            .scripts
            .last()
            .map_or(self.active().deadline_ms, |s| {
                s.spec.deadline_ms.min(self.active().deadline_ms)
            })
    }

    fn script_compatibility(&self, registry: &ToolRegistry) -> Result<String, DriverError> {
        let mut names: Vec<String> = catalog(registry).into_iter().map(|s| s.name).collect();
        names.extend(registry.mcp_tool_names());
        names.sort();
        names.dedup();
        let contracts = names
            .into_iter()
            .map(|name| {
                registry.durable_spec(
                    &ToolCall {
                        id: "catalog".into(),
                        name,
                        arguments: json!({}),
                        signature: None,
                    },
                    &self.compatibility,
                    1,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        fingerprint(&(
            crate::script::psychoscript::RUNTIME_ID,
            crate::script::PYTHON_RUNTIME_ID,
            contracts,
        ))
    }

    async fn script_event(&mut self, event: ScriptEvent) -> Result<(), DriverError> {
        let now_ms = self.time();
        if !matches!(event, ScriptEvent::Stop { .. })
            && self
                .active()
                .scripts
                .last()
                .is_some_and(|c| now_ms >= c.spec.deadline_ms)
        {
            return Err(DriverError::Expired);
        }
        self.apply(Event::Script {
            activation: self.state.activation(),
            now_ms,
            event,
        })
        .await?;
        Ok(())
    }
    fn script_step(&mut self, operation_id: Option<OperationId>) {
        if let Step::Tools {
            operation,
            executor,
            executor_activation,
            ..
        } = &mut self.active_mut().step
        {
            *operation = operation_id;
            *executor = None;
            *executor_activation = None;
        }
    }

    /// Push a cursor and commit its script. The root operation must already be admitted.
    async fn script_open(
        &mut self,
        root: OperationId,
        outer: ToolCall,
        parent: Option<ScriptParent>,
        compatibility: &str,
        registry: &ToolRegistry,
    ) -> Result<(), DriverError> {
        let (scope, input) = script_scope(registry, &outer)?;
        let root_spec = &self
            .state
            .committed()
            .operation(root)
            .ok_or(core::Error::NotFound)?
            .spec;
        // Only an operation admitted as a script may carry one: a call admitted for a leaf (a
        // subprocess plugin since replaced by a script) must not become a script root.
        if root_spec.kind != WorkKind::Tool
            || root_spec.name != outer.name
            || root_spec.recovery != RecoveryPolicy::Reconcile
        {
            return Err(DriverError::Incompatible);
        }
        let deadline_ms = root_spec.deadline_ms;
        // A plugin is always TypeScript, even under a Python script; its arguments are its own.
        let explicit_lang = outer.arguments.get("language").and_then(Value::as_str);
        let language = if scope.plugin.is_some() {
            ScriptLanguage::TypeScript
        } else if explicit_lang.map(str::trim).is_some_and(|s| !s.is_empty()) {
            ScriptLanguage::parse(explicit_lang).unwrap_or(ScriptLanguage::TypeScript)
        } else if parent.is_some() {
            self.active()
                .scripts
                .last()
                .and_then(|p| ScriptLanguage::from_runtime_id(&p.spec.runtime))
                .unwrap_or(ScriptLanguage::TypeScript)
        } else {
            ScriptLanguage::TypeScript
        };
        let spec = ScriptSpec {
            source_input_sha256: fingerprint(&input)?,
            runtime: language.runtime_id().into(),
            compatibility: compatibility.into(),
            deadline_ms,
            max_calls: MAX_CALLS,
        };
        let id = format!("code-{}", root.0);
        let started = id.clone();
        self.active_mut().scripts.push(Cursor {
            root,
            id: id.clone(),
            outer,
            spec: spec.clone(),
            runs: 0,
            descendant_runs: 0,
            worker_time_charge_ms: 0,
            worker_audit: vec![],
            pending: vec![],
            delivered: 0,
            taint: crate::provider::Provenance::Harness,
            floor: scope.floor(),
        });
        if let Err(error) = self
            .script_event(ScriptEvent::Start { id, spec, parent })
            .await
        {
            if !self.state.committed().scripts().contains_key(&started) {
                // Start was never committed (expired, or refused at a limit); only the admitted
                // operation exists.
                self.active_mut().scripts.pop();
            }
            return Err(error);
        }
        Ok(())
    }

    /// None means the outer result was committed and delivered. Some is an ordinary leaf call.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn script_next(
        &mut self,
        outer: ToolCall,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
        active_policy: &mut Option<crate::grants::ActivePolicy>,
    ) -> Result<Option<ToolCall>, DriverError> {
        let compatibility = self.script_compatibility(registry)?;
        // Every resumed frame must still be codemode or a script plugin in this registry.
        for cursor in &self.active().scripts {
            script_scope(registry, &cursor.outer)?;
        }
        if self.active().scripts.is_empty() {
            // An operation already admitted for this call must have been admitted as a script,
            // checked before recovery touches it.
            if let Some(op) = self
                .active()
                .step
                .operation()
                .and_then(|id| self.state.committed().operation(id))
            {
                if op.spec.kind != WorkKind::Tool
                    || op.spec.name != outer.name
                    || op.spec.recovery != RecoveryPolicy::Reconcile
                {
                    return Err(DriverError::Incompatible);
                }
            }
            // A plugin's own timeout shortens the call's.
            let timeout_ms = registry
                .plugin(&outer.name)
                .and_then(|p| p.timeout_secs)
                .map_or(self.active().limits.tool_timeout_ms, |t| {
                    self.active()
                        .limits
                        .tool_timeout_ms
                        .min(t.saturating_mul(1000))
                });
            let deadline = self
                .time()
                .saturating_add(timeout_ms)
                .min(self.active().deadline_ms);
            let mut op = registry.durable_spec(&outer, &self.compatibility, deadline)?;
            op.recovery = RecoveryPolicy::Reconcile;
            let root = self.operation(op, false, sandbox).await?;
            self.script_open(root, outer, None, &compatibility, registry)
                .await?;
        }
        loop {
            match self
                .script_advance(
                    &compatibility,
                    registry,
                    sandbox,
                    output,
                    hooks,
                    active_policy,
                )
                .await?
            {
                Advance::Leaf(call) => return Ok(Some(call)),
                Advance::Again => {}
                Advance::Delivered(delivered) => {
                    let DeliveredScript {
                        next,
                        call,
                        result,
                        audit,
                        run_after_hook,
                    } = *delivered;
                    if run_after_hook {
                        if let (Some(h), Some(active)) = (hooks, active_policy.as_mut()) {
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
                            let outcome =
                                self.wait(future, self.active().deadline_ms, output).await?;
                            outcome.map_err(DriverError::Refused)?;
                        }
                    }
                    match next {
                        DeliveredNext::Done => return Ok(None),
                        DeliveredNext::Again => {}
                    }
                }
            }
        }
    }

    fn parent_call(&self) -> Option<String> {
        let scripts = &self.active().scripts;
        scripts
            .len()
            .checked_sub(2)
            .map(|i| scripts[i].outer.id.clone())
    }

    #[allow(clippy::too_many_arguments)]
    async fn script_advance(
        &mut self,
        compatibility: &str,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
        hooks: Option<&crate::grants::escalate::LoopEscalation>,
        active_policy: &mut Option<crate::grants::ActivePolicy>,
    ) -> Result<Advance, DriverError> {
        let cursor = self.cursor().clone();
        let Some(language) = ScriptLanguage::from_runtime_id(&cursor.spec.runtime) else {
            return Err(DriverError::Incompatible);
        };
        let (scope, input) = script_scope(registry, &cursor.outer)?;
        if cursor.spec.runtime != language.runtime_id()
            || cursor.spec.compatibility != compatibility
            || cursor.spec.source_input_sha256 != fingerprint(&input)?
        {
            return Err(DriverError::Incompatible);
        }
        let parent_call = self.parent_call();
        if matches!(
            self.state
                .committed()
                .operation(cursor.root)
                .ok_or(core::Error::NotFound)?
                .phase,
            Phase::Ready
        ) {
            let mut refusal =
                if parent_call.is_none() && registry.is_codemode_only(&cursor.outer.name) {
                    Some(ToolResult::error(format!(
                    "tool '{}' is configured as codemode-only; call it inside a codemode script",
                    cursor.outer.name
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
                        crate::call::before_call(&mut escalation, &cursor.outer, sandbox, registry);
                    match self.wait(future, cursor.spec.deadline_ms, output).await? {
                        crate::call::Before::Refused(reason) => {
                            refusal = Some(ToolResult::refused_by_hook(&reason));
                        }
                        crate::call::Before::Stopped(reason) => {
                            return Err(DriverError::Refused(reason));
                        }
                        crate::call::Before::Run(_) => {}
                    }
                }
            }
            self.authorize(cursor.root).await?;
            presentation::start(
                output,
                self.call_context(&cursor.outer.id, parent_call.as_deref()),
                &cursor.outer,
            );
            if let Some(refusal) = refusal {
                let id = cursor.id.clone();
                let generation = self.state.committed().scripts()[&id].suspensions.len() as u32;
                self.script_event(ScriptEvent::Finish {
                    id,
                    generation,
                    output: serde_json::to_value(&refusal)?,
                })
                .await?;
                return self.script_deliver(refusal, output, false).await;
            }
        }
        if let Some(call) = cursor.current().cloned() {
            let child = cursor
                .current_child(self.state.committed())
                .ok_or(core::Error::InvalidSnapshot)?;
            // A nested `codemode` or script plugin runs as its own script under this one.
            if call.name == "codemode" || registry.is_script_tool(&call.name) {
                let parent = ScriptParent {
                    script: cursor.id.clone(),
                    child,
                };
                self.script_step(None);
                self.script_open(child, call, Some(parent), compatibility, registry)
                    .await?;
                return Ok(Advance::Again);
            }
            if self.active().step.operation() != Some(child) {
                self.script_step(Some(child));
                if let Step::Tools { executor, .. } = &mut self.active_mut().step {
                    *executor = executor::Executor::capture(sandbox)?;
                }
                self.save().await?;
            }
            return Ok(Advance::Leaf(call));
        }
        // This persisted cursor no longer points at an inner executor after its results were recorded.
        self.script_step(None);
        let now = self.time();
        let mut resumed_provenances = Vec::new();
        let request = match self
            .state
            .committed()
            .resume_script(&cursor.id, &cursor.spec, now)?
        {
            ScriptResume::Completed(value) => {
                let result = serde_json::from_value(value.clone())?;
                return self.script_deliver(result, output, true).await;
            }
            ScriptResume::Start if scope.plugin.is_some() => {
                // The plugin's own script, its arguments checked against its schema.
                match crate::tools::codemode::script_start_for(
                    scope.plugin.clone(),
                    &cursor.outer.name,
                    &cursor.outer.arguments,
                ) {
                    Err(failure) => {
                        return self.script_finish(failure.into_tool_result(), output).await
                    }
                    Ok((parsed, _)) => Request::Start {
                        source: parsed.source,
                        inputs: parsed.inputs,
                        visual: false,
                        tools: scope.tools(registry),
                    },
                }
            }
            ScriptResume::Start => {
                let args = &cursor.outer.arguments;
                let source = args.get("source").and_then(|v| v.as_str());
                let inputs = args.get("inputs").cloned().unwrap_or(json!({}));
                let Some(source) = source.filter(|s| s.len() <= 32 * 1024) else {
                    return self.script_finish(ToolResult::error("codemode requires source (at most 32 KiB) and object inputs (at most 8 KiB)"), output).await;
                };
                if !inputs.is_object() || serde_json::to_vec(&inputs)?.len() > 8 * 1024 {
                    return self.script_finish(ToolResult::error("codemode requires source (at most 32 KiB) and object inputs (at most 8 KiB)"), output).await;
                }
                if let Err(msg) =
                    ScriptLanguage::parse(args.get("language").and_then(Value::as_str))
                {
                    return self
                        .script_finish(ToolResult::error(format!("codemode: {msg}")), output)
                        .await;
                }
                Request::Start {
                    source: source.into(),
                    inputs,
                    visual: false,
                    tools: scope.tools(registry),
                }
            }
            ScriptResume::Continue {
                checkpoint,
                children,
                batch,
            } => {
                let reference = checkpoint.clone();
                let mut results = Vec::with_capacity(children.len());
                for (child, completion) in children {
                    let op = self
                        .state
                        .committed()
                        .operation(child)
                        .ok_or(core::Error::InvalidSnapshot)?;
                    // A nested script result is driver-produced data without a receipt.
                    // What ran (committed history) must still be what this registry would run: a
                    // script child is delivered without a receipt, a leaf only through one.
                    let was_script = op.spec.name == "codemode"
                        || self
                            .state
                            .committed()
                            .scripts()
                            .contains_key(&format!("code-{}", child.0));
                    let script_child =
                        op.spec.name == "codemode" || registry.is_script_tool(&op.spec.name);
                    if was_script != script_child {
                        return Err(DriverError::Incompatible);
                    }
                    let result: ToolResult = if script_child {
                        serde_json::from_value(completion.output.clone())?
                    } else {
                        let entry = self
                            .state
                            .committed()
                            .entries()
                            .iter()
                            .find(|entry| entry.attempt.operation == child)
                            .ok_or(core::Error::InvalidSnapshot)?;
                        registry.deliver_durable(&self.state, entry)?
                    };
                    resumed_provenances.push(result.provenance.clone());
                    results.push(format_codemode_result(&result));
                }
                let result = if batch {
                    Value::Array(results)
                } else {
                    results.pop().ok_or(core::Error::InvalidSnapshot)?
                };
                let snapshot = self.storage.load_checkpoint(reference).await?;
                let tools = scope.tools(registry);
                Request::Resume {
                    snapshot,
                    result,
                    tools,
                }
            }
            ScriptResume::Waiting(id) | ScriptResume::Unresolved { child: id, .. } => {
                return Err(DriverError::Unresolved(id.0))
            }
            ScriptResume::Stopped(StopReason::Deadline) => return Err(DriverError::Expired),
            ScriptResume::Stopped(_) => return Err(DriverError::Cancelled),
        };
        if !resumed_provenances.is_empty() {
            let script = self.cursor_mut();
            for prov in &resumed_provenances {
                script.record_child_provenance(prov);
            }
        }
        if now >= cursor.spec.deadline_ms {
            return Err(DriverError::Expired);
        }
        let runs: u32 = self.active().scripts.iter().map(Cursor::total_runs).sum();
        if runs >= MAX_RUNS {
            return self
                .script_finish(
                    ToolResult::error(format!(
                        "{} interpreter invocation budget exhausted",
                        scope.label()
                    )),
                    output,
                )
                .await;
        }
        // Charge before spawning: a crash/lost reply cannot refund interpreter work.
        let script = self.cursor_mut();
        script.runs += 1;
        script.worker_time_charge_ms = script
            .worker_time_charge_ms
            .checked_add(4_000)
            .ok_or(core::Error::Limit)?;
        self.save().await?;
        let started = std::time::Instant::now();
        let response = self
            .wait(
                script::execute(language, request, sandbox),
                cursor.spec.deadline_ms,
                output,
            )
            .await;
        sandbox.settle().await;
        let mut audit = sandbox.drain_audit(None);
        sandbox.retain_audit(&mut audit);
        self.cursor_mut().worker_audit.extend(audit);
        let response = response?;
        let script = self.cursor_mut();
        script.worker_time_charge_ms = script
            .worker_time_charge_ms
            .saturating_sub(4_000)
            .saturating_add(started.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
        match response {
            Ok(Response::Call {
                name,
                arguments,
                snapshot,
            }) => {
                self.script_admit(vec![(name, arguments)], false, snapshot, registry, output)
                    .await
            }
            Ok(Response::Batch { calls, snapshot }) => {
                let calls = calls.into_iter().map(|c| (c.name, c.arguments)).collect();
                self.script_admit(calls, true, snapshot, registry, output)
                    .await
            }
            Ok(Response::Complete { value }) if scope.plugin.is_some() => {
                let result = crate::tools::codemode::completed_result(language, &scope, value);
                self.script_finish(result, output).await
            }
            Ok(Response::Complete { value }) => {
                // The result is data, never an envelope that can forge a receipt or terminal signal.
                let mut payload = json!({
                    "status": "completed",
                    "language": language.label(),
                    "value": value,
                });
                if language.is_deprecated() {
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert(
                            "deprecation_warning".into(),
                            Value::String(
                                "Python codemode is deprecated; prefer TypeScript (default)."
                                    .into(),
                            ),
                        );
                    }
                }
                let mut result = ToolResult::ok(serde_json::to_string(&payload)?);
                result.data = Some(value);
                self.script_finish(result, output).await
            }
            Ok(Response::Error { message }) | Err(message) => {
                let message = format!("{}: {message}", scope.label());
                self.script_finish(ToolResult::error(message), output).await
            }
        }
    }

    /// Commit the checkpoint and every child admission together before any dispatch.
    async fn script_admit(
        &mut self,
        proposed: Vec<(String, Value)>,
        batch: bool,
        snapshot: Vec<u8>,
        registry: &ToolRegistry,
        output: &dyn ReplOutput,
    ) -> Result<Advance, DriverError> {
        let cursor = self.cursor().clone();
        let committed = self.state.committed();
        let script = &committed.scripts()[&cursor.id];
        let generation = script.suspensions.len() as u32;
        let local = script.calls();
        let total = committed.tree_calls(&cursor.id)?;
        let nestable = self.active().scripts.len() < MAX_DEPTH;
        let (scope, _) = script_scope(registry, &cursor.outer)?;
        if let Some((name, _)) = proposed
            .iter()
            .find(|(name, _)| !scope.allows(registry, name))
        {
            let refusal = scope.not_allowed(name).into_tool_result();
            return self.script_finish(refusal, output).await;
        }
        let nests = |name: &str| name == "codemode" || registry.is_script_tool(name);
        if total + proposed.len() > cursor.spec.max_calls as usize
            || (!nestable && proposed.iter().any(|(name, _)| nests(name)))
        {
            let message = format!("{} exceeded its call or nesting limit", scope.label());
            return self.script_finish(ToolResult::error(message), output).await;
        }
        let mut calls = Vec::with_capacity(proposed.len());
        let mut children = Vec::with_capacity(proposed.len());
        for (index, (name, arguments)) in proposed.into_iter().enumerate() {
            let call = ToolCall {
                id: format!("{}/{}", cursor.outer.id, local + index + 1),
                name,
                arguments,
                signature: None,
            };
            // A nested plugin's own timeout shortens its deadline, as at the root.
            let deadline = registry
                .plugin(&call.name)
                .and_then(|p| p.timeout_secs)
                .map_or(cursor.spec.deadline_ms, |t| {
                    self.time()
                        .saturating_add(t.saturating_mul(1000))
                        .min(cursor.spec.deadline_ms)
                });
            let mut spec = registry.durable_spec(&call, &self.compatibility, deadline)?;
            if call.name == "codemode" || registry.is_script_tool(&call.name) {
                // The nested owner reconciles its own pure worker like the root does.
                spec.recovery = RecoveryPolicy::Reconcile;
            }
            let child = OperationId(self.journal().next_operation);
            self.journal_mut().next_operation = child.0.checked_add(1).ok_or(core::Error::Limit)?;
            children.push((child, spec));
            calls.push(call);
        }
        let reference = self
            .storage
            .put_checkpoint(self.state.activation(), snapshot)
            .await?;
        self.script_step(None);
        let script = self.cursor_mut();
        script.pending = calls;
        script.delivered = 0;
        self.script_event(ScriptEvent::Suspend {
            id: cursor.id,
            generation,
            checkpoint: reference,
            children,
            batch,
        })
        .await?;
        Ok(Advance::Again)
    }

    async fn script_finish(
        &mut self,
        result: ToolResult,
        output: &dyn ReplOutput,
    ) -> Result<Advance, DriverError> {
        let cursor = self.cursor();
        let mut result = result;
        if cursor.outer.name != "codemode" {
            // A plugin reports its value as a tool would, without codemode's status envelope.
            if serde_json::to_vec(&result)?.len() > core::MAX_PAYLOAD_BYTES {
                result = ToolResult::error(format!(
                    "plugin `{}` returned a result over the 64 KiB durable payload limit",
                    cursor.outer.name
                ));
            }
        } else {
            let mut body = if result.is_error {
                json!({"status":"error", "error": result.content})
            } else {
                serde_json::from_str(&result.content)?
            };
            body["worker_invocations"] = json!(cursor.total_runs());
            body["worker_time_charge_ms"] = json!(cursor.worker_time_charge_ms);
            result.content = serde_json::to_string(&body)?;
        }
        if cursor.outer.name == "codemode"
            && serde_json::to_vec(&result)?.len() > core::MAX_PAYLOAD_BYTES
        {
            result = ToolResult::error(serde_json::to_string(
                &json!({"status":"error","error":"codemode result exceeds 64 KiB durable payload limit", "worker_invocations": cursor.total_runs(), "worker_time_charge_ms":cursor.worker_time_charge_ms}),
            )?);
        }
        // Preserve taint from any inner child/remote tool calls so untrusted data returned
        // through a script is still framed in `<untrusted-data>` envelopes (MOON-345).
        merge_provenance(&mut result.provenance, &cursor.taint);
        merge_provenance(&mut result.provenance, &cursor.floor);
        let id = cursor.id.clone();
        let generation = self.state.committed().scripts()[&id].suspensions.len() as u32;
        self.script_event(ScriptEvent::Finish {
            id,
            generation,
            output: serde_json::to_value(&result)?,
        })
        .await?;
        self.script_deliver(result, output, true).await
    }

    /// Complete the innermost script's operation. The root result enters the conversation;
    /// a nested result only advances its parent.
    async fn script_deliver(
        &mut self,
        result: ToolResult,
        output: &dyn ReplOutput,
        run_after_hook: bool,
    ) -> Result<Advance, DriverError> {
        let cursor = self.cursor().clone();
        let parent_call = self.parent_call();
        let phase = self
            .state
            .committed()
            .operation(cursor.root)
            .ok_or(core::Error::NotFound)?
            .phase
            .clone();
        let completion = Completion {
            output: serde_json::to_value(&result)?,
            duration_ms: cursor.worker_time_charge_ms,
            audit: cursor.worker_audit.clone(),
            receipt: None,
        };
        match phase {
            Phase::Running { attempt } => {
                self.active_mut()
                    .budget
                    .settle(&attempt, None, cursor.worker_time_charge_ms)?;
                self.apply(Event::Completed {
                    attempt,
                    result: completion,
                })
                .await?;
            }
            Phase::Recovering { attempt } => {
                self.active_mut()
                    .budget
                    .reconcile(&attempt, cursor.worker_time_charge_ms)?;
                let now_ms = self.time();
                self.apply(Event::Recovered {
                    token: RecoveryToken {
                        activation: self.state.activation(),
                        attempt,
                    },
                    outcome: RecoveryOutcome::Found(completion),
                    now_ms,
                })
                .await?;
            }
            Phase::Completed { .. } => {}
            _ => return Err(DriverError::Unresolved(cursor.root.0)),
        }
        if parent_call.is_none() {
            self.journal_mut().conversation.push(Message::ToolResult {
                provenance: result.provenance.clone(),
                call_id: cursor.outer.id.clone(),
                name: cursor.outer.name.clone(),
                content: result.content.clone(),
                is_error: result.is_error,
                attachments: result.attachments.clone(),
            });
        }
        let turn = self
            .active_mut()
            .turns
            .last_mut()
            .ok_or(core::Error::InvalidSnapshot)?;
        turn.calls.push(recorded(
            parent_call.clone(),
            cursor.outer.clone(),
            result.clone(),
            cursor.worker_audit.clone(),
        ));
        turn.duration_ms = turn
            .duration_ms
            .saturating_add(cursor.worker_time_charge_ms);
        self.active_mut().scripts.pop();
        self.script_step(None);
        let next = if let Some(owner) = self.active_mut().scripts.last_mut() {
            owner.descendant_runs = owner.descendant_runs.saturating_add(cursor.total_runs());
            owner.record_child_provenance(&result.provenance);
            owner.child_delivered();
            DeliveredNext::Again
        } else {
            if let Step::Tools { next, .. } = &mut self.active_mut().step {
                *next += 1;
            }
            DeliveredNext::Done
        };
        self.save().await?;
        if matches!(next, DeliveredNext::Done) {
            // Delivered: nothing reads the tree again. A crash before this commit leaves it for
            // pruning, which drops finished scripts together with their operations.
            self.script_event(ScriptEvent::Forget {
                id: cursor.id.clone(),
            })
            .await?;
        }
        presentation::grouped(
            output,
            self.call_context(&cursor.outer.id, parent_call.as_deref()),
            &cursor.outer,
            &result,
            &cursor.worker_audit,
        );
        Ok(Advance::Delivered(Box::new(DeliveredScript {
            next,
            call: cursor.outer,
            result,
            audit: cursor.worker_audit,
            run_after_hook,
        })))
    }

    pub(super) async fn cancel_script(&mut self) -> Result<(), DriverError> {
        let stack = self.active().scripts.clone();
        let Some(root) = stack.first() else {
            return Ok(());
        };
        // Stopping the root stops every active descendant and admitted child in one commit.
        if self.state.committed().scripts()[&root.id].phase == ScriptPhase::Active {
            self.script_event(ScriptEvent::Stop {
                id: root.id.clone(),
            })
            .await?;
        }
        // A stop the deadline forced is recorded as one, not as an operator cancel.
        let event = if self.active().timed_out {
            Event::Expire { id: root.root }
        } else {
            Event::Cancel { id: root.root }
        };
        self.apply(event).await?;
        // The pure workers have no effect channel: only admitted leaves can dispatch.
        for cursor in stack.iter().rev() {
            if let Phase::Cancelling { attempt, .. } = &self
                .state
                .committed()
                .operation(cursor.root)
                .ok_or(core::Error::NotFound)?
                .phase
            {
                let token = RecoveryToken {
                    activation: self.state.activation(),
                    attempt: attempt.clone(),
                };
                self.apply(Event::Cleaned { token }).await?;
            }
        }
        Ok(())
    }

    /// Report the innermost leaf and every unfinished script level as unresolved.
    pub(super) fn report_unresolved_scripts(&self, error: &DriverError, output: &dyn ReplOutput) {
        let Some(scripts) = self
            .journal
            .as_ref()
            .and_then(|j| j.active.as_ref())
            .map(|a| &a.scripts)
        else {
            return;
        };
        let emit = |call: &ToolCall, parent: Option<&str>| {
            output.tool_event(&crate::repl::presentation::CallEvent {
                context: self.call_context(&call.id, parent),
                call: call.clone(),
                outcome: crate::repl::presentation::CallOutcome::Unresolved {
                    detail: error.to_string(),
                },
            });
        };
        if let Some(cursor) = scripts.last() {
            if let Some(child) = cursor.current().filter(|c| c.name != "codemode") {
                emit(child, Some(&cursor.outer.id));
            }
        }
        for (index, cursor) in scripts.iter().enumerate().rev() {
            let parent = index.checked_sub(1).map(|i| scripts[i].outer.id.as_str());
            emit(&cursor.outer, parent);
        }
    }

    /// On a stopped submission: every attempted, undelivered leaf (overlapped siblings
    /// included) and every unfinished nested script is recorded under its parent.
    pub(super) fn record_stopped_scripts(&mut self) -> Result<(), DriverError> {
        let scripts = self.active().scripts.clone();
        let mut records = Vec::new();
        if let Some(cursor) = scripts.last() {
            for child in cursor.attempted(self.state.committed()) {
                records.push(recorded(
                    Some(cursor.outer.id.clone()),
                    child,
                    ToolResult::error("submission stopped without a committed child result; external outcome is unresolved"),
                    vec![],
                ));
            }
        }
        for index in (1..scripts.len()).rev() {
            records.push(recorded(
                Some(scripts[index - 1].outer.id.clone()),
                scripts[index].outer.clone(),
                ToolResult::error("submission stopped; nested script did not complete"),
                scripts[index].worker_audit().to_vec(),
            ));
        }
        self.active_mut()
            .turns
            .last_mut()
            .ok_or(core::Error::InvalidSnapshot)?
            .calls
            .extend(records);
        Ok(())
    }

    /// Overlapped batch siblings ran only in this activation, inside futures that cancellation
    /// already dropped; the step operation itself may still need an executor stop.
    pub(super) async fn cleanup_script_siblings(
        &mut self,
        sandbox: &Sandbox,
    ) -> Result<(), DriverError> {
        let step = self.active().step.operation();
        let activation = self.state.activation();
        let siblings: Vec<Attempt> = self
            .state
            .committed()
            .scripts()
            .values()
            .filter_map(|s| s.suspensions.last())
            .flat_map(|s| s.children.iter())
            .filter(|id| Some(**id) != step)
            .filter_map(|id| match &self.state.committed().operation(*id)?.phase {
                Phase::Cancelling { attempt, .. } if attempt.activation == activation => {
                    Some(attempt.clone())
                }
                _ => None,
            })
            .collect();
        for attempt in siblings {
            sandbox.check_cleanup().map_err(DriverError::Refused)?;
            self.apply(Event::Cleaned {
                token: RecoveryToken {
                    activation,
                    attempt,
                },
            })
            .await?;
        }
        Ok(())
    }
}

/// Monotonically merge inner tool provenance into a script's taint (`Harness < Child < Remote`).
fn merge_provenance(
    target: &mut crate::provider::Provenance,
    incoming: &crate::provider::Provenance,
) {
    use crate::provider::Provenance;
    match (&*target, incoming) {
        (_, Provenance::Harness) => {}
        (Provenance::Harness, Provenance::Child) => {
            *target = Provenance::Child;
        }
        (Provenance::Child | Provenance::Remote { .. }, Provenance::Child) => {}
        (Provenance::Harness | Provenance::Child, Provenance::Remote { source }) => {
            *target = Provenance::Remote {
                source: source.clone(),
            };
        }
        (Provenance::Remote { source: existing }, Provenance::Remote { source }) => {
            if existing != source && existing != "codemode:remote" {
                *target = Provenance::Remote {
                    source: "codemode:remote".into(),
                };
            }
        }
    }
}

/// A transcript record for a call inside a script.
pub(super) fn recorded(
    parent_call_id: Option<String>,
    call: ToolCall,
    result: ToolResult,
    audit: Vec<bee_core::AuditEvent>,
) -> RecordedCall {
    RecordedCall {
        parent_call_id,
        proxy_events: vec![],
        denied_attempt_audit: vec![],
        denied_attempt_proxy_events: vec![],
        escalations: vec![],
        retried: false,
        timed_out: false,
        not_run: false,
        refused_by_hook: None,
        child: None,
        call,
        result,
        audit,
    }
}
