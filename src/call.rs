//! One tool call, start to finish (024 FR-017–FR-027, contracts/call-lifecycle.md).
//!
//! Both loops — the headless episode and the interactive exchange — run every tool call through
//! [`run_call`], and nowhere else. It owns the whole sequence: proactive escalation, the timed
//! attempt, collecting the call's kernel audit, escalating on a kernel denial and retrying inside the
//! same call, closing the call, escalating on a proxy refusal and retrying in a new call, and the
//! proxy-scope and late drains. It returns one [`CallOutcome`]; rendering it is the loop's business.
//!
//! The rules this module is the only spelling of:
//!
//! - **At most one retry per call** (FR-019), and only after an escalation that actually widened the
//!   scope — never on `AlreadyHeld` or a refusal (FR-020).
//! - **The denial that justified a retry is kept** (FR-021): the denied attempt's audit in
//!   [`CallOutcome::denied_attempt_audit`], a refused attempt's proxy events in
//!   [`CallOutcome::denied_attempt_proxy_events`].
//! - **Proxy-scope events are the proxy's** (FR-022): they are drained after escalation, which they
//!   never drive, and never counted as the tool's denials ([`CallOutcome::tool_denials`]).
//! - **Late events belong to this call** (FR-023): the final drain attributes them here.
//! - **One time budget per call** (FR-024): a retry gets only what the first attempt left, under both
//!   timeout policies, and does not start when nothing is left.
//! - **Result and audit come from one attempt** (FR-025): a retry that times out is abandoned, and
//!   the attempt before it stands — its result, its audit, its proxy events — marked timed out. Any
//!   events the abandoned retry produced are appended: they are still this call's.
//!
//! The REPL turns its `tool_timeout_secs` into [`TimeoutPolicy::PerCall`]; the episode passes its
//! wall-clock deadline as [`TimeoutPolicy::Deadline`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bee_core::AuditEvent;
use serde::{Deserialize, Serialize};

use crate::grants::escalate::{escalate, EscalateOutcome, LoopEscalation};
use crate::grants::{ActivePolicy, GrantOrigin};
use crate::hooks::StepEvent;
use crate::provider::ToolCall;
use crate::proxy_event::ProxyEvent;
use crate::sandbox::{CallContext, CallOrigin, ParallelSlot, Sandbox};
use crate::tools::{ToolOutputSink, ToolRegistry, ToolResult};
use crate::transcript::RecordedCall;

/// Maximum number of consecutive parallel-safe tool calls executed concurrently in one batch.
pub const MAX_PARALLEL_TOOLS: usize = 8;

/// Whether `call` may join a concurrent read-only tool batch.
///
/// Stdio MCP tools stay sequential because their kernel audit is attributed by server scope / `tgid`
/// rather than per-call `executor_cgroup_id`. Remote (non-stdio) MCP tools that report
/// `is_parallel_safe() == true` may run concurrently.
pub fn can_parallelize(registry: &ToolRegistry, call: &ToolCall) -> bool {
    can_parallelize_name(registry, &call.name)
}

/// Name-only predicate backing [`can_parallelize`], shared by codemode `Response::Batch`
/// parallelization.
pub(crate) fn can_parallelize_name(registry: &ToolRegistry, name: &str) -> bool {
    // A script tool (a read-only plugin) is never batched: its inner calls must each pass
    // through the per-call hooks, which a parallel batch runs only for the outer call.
    registry.is_parallel_safe(name)
        && !registry.is_stdio_mcp(name)
        && !registry.is_script_tool(name)
}

/// A contiguous run of parallel-safe tool calls from one assistant turn.
pub struct BatchInput<'a> {
    pub calls: &'a [ToolCall],
    pub turn: u32,
    pub origin: CallOrigin,
    pub timeout: TimeoutPolicy,
}

/// How long one call may take, first attempt and retry together (FR-024).
#[derive(Debug, Clone, Copy)]
pub enum TimeoutPolicy {
    /// An absolute deadline — the episode's wall clock.
    Deadline(Instant),
    /// A limit per call — the REPL's `tool_timeout_secs`. Becomes a deadline when the call starts,
    /// so a retry shares it.
    PerCall(Duration),
}

/// The call to run.
pub struct CallInput<'a> {
    pub call: &'a ToolCall,
    /// The turn the call context is stamped with (it reaches the interception proxy's per-call
    /// credential).
    pub turn: u32,
    pub origin: CallOrigin,
    pub timeout: TimeoutPolicy,
}

/// The session's escalation state, for a call that may widen the scope.
pub struct Escalation<'a> {
    pub config: &'a LoopEscalation,
    pub active: &'a mut ActivePolicy,
    /// The turn a lease granted during this call is stamped with. Until 024 PR4 the REPL counts these
    /// per call (FR-029, D3); the episode passes the model turn.
    pub lease_turn: u32,
}

/// What started an escalation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Trigger {
    /// A hook asked for a grant before the call ran (a skill's `requires`).
    Proactive,
    /// The kernel denied the call `op` on `target`.
    KernelDenial { op: String, target: String },
    /// The interception proxy refused `host:port` as outside the target scope.
    ProxyRefusal { host: String, port: u16 },
    /// The interception proxy refused a `method` request to `host:port`: the method is outside
    /// `[policy.http].methods` (harness-factory 09).
    ProxyMethodRefusal {
        method: String,
        host: String,
        port: u16,
    },
}

/// One widen cycle run during a call, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRecord {
    pub trigger: Trigger,
    pub outcome: EscalateOutcome,
}

/// Everything one tool call produced (data-model.md).
#[derive(Debug, Clone)]
pub struct CallOutcome {
    pub terminated: Option<String>,
    /// The result of the attempt that stands. Always from the same attempt as `audit` (FR-025).
    pub result: ToolResult,
    /// The tool scope's kernel events for the attempt that stands, plus late events (FR-023).
    pub audit: Vec<AuditEvent>,
    /// The audit of an attempt that was denied and retried (FR-021). Empty without a retry.
    pub denied_attempt_audit: Vec<AuditEvent>,
    /// The proxy scope's kernel events, `scope_id = "proxy"` (FR-022).
    pub proxy_audit: Vec<AuditEvent>,
    /// The proxy events of the attempt that stands.
    pub proxy_events: Vec<ProxyEvent>,
    /// The proxy events of an attempt a proxy refusal retried (FR-021). Empty without that retry.
    pub denied_attempt_proxy_events: Vec<ProxyEvent>,
    /// A retry ran to completion and its attempt is the one that stands.
    pub retried: bool,
    /// An attempt hit the time limit.
    pub timed_out: bool,
    /// Every widen cycle run during the call, in order.
    pub escalations: Vec<EscalationRecord>,
    /// A hook refused the call before it ran (FR-031): the tool never executed, and `result` says so.
    pub refused_by_hook: Option<String>,
    /// The delegation this call ran (018); `result` is then its report.
    pub delegation: Option<Box<crate::transcript::DelegationRecord>>,
    /// A delegation this call asked for and a deferring delegator left for the loop to run with
    /// its siblings (018 US5). The loop resolves it before the result is used.
    pub pending_delegation: Option<Box<crate::delegate::PendingDelegation>>,
}

impl CallOutcome {
    /// Denials the tool met in the attempt that stands — never the proxy scope's (FR-022), and never
    /// a denied attempt that a granted retry replaced: the call that stands was not denied.
    pub fn tool_denials(&self) -> usize {
        self.audit
            .iter()
            .filter(|e| e.decision == "denied" && e.scope_id.as_deref() != Some("proxy"))
            .count()
    }

    /// Every kernel event of the call, in the order the session record keeps them: the denied
    /// attempt, the attempt that stands, then the proxy scope.
    pub fn audit_trail(&self) -> impl Iterator<Item = &AuditEvent> {
        self.denied_attempt_audit
            .iter()
            .chain(&self.audit)
            .chain(&self.proxy_audit)
    }

    /// The transcript form. `audit` there keeps its pre-024 meaning — the call's tool and proxy
    /// events together, the proxy's tagged `scope_id = "proxy"` — so existing readers are unaffected.
    pub fn to_recorded(&self, call: &ToolCall) -> RecordedCall {
        RecordedCall {
            parent_call_id: None,
            call: call.clone(),
            result: self.result.clone(),
            audit: self
                .audit
                .iter()
                .chain(&self.proxy_audit)
                .cloned()
                .collect(),
            proxy_events: self.proxy_events.clone(),
            denied_attempt_audit: self.denied_attempt_audit.clone(),
            denied_attempt_proxy_events: self.denied_attempt_proxy_events.clone(),
            escalations: self.escalations.clone(),
            retried: self.retried,
            timed_out: self.timed_out,
            not_run: false,
            refused_by_hook: self.refused_by_hook.clone(),
            child: self.delegation.clone(),
        }
    }
}

fn stopped(reason: String, timed_out: bool, terminate: bool) -> CallOutcome {
    CallOutcome {
        result: ToolResult::error(reason.clone()),
        terminated: terminate.then_some(reason),
        audit: Vec::new(),
        denied_attempt_audit: Vec::new(),
        proxy_audit: Vec::new(),
        proxy_events: Vec::new(),
        denied_attempt_proxy_events: Vec::new(),
        retried: false,
        timed_out,
        escalations: Vec::new(),
        refused_by_hook: None,
        delegation: None,
        pending_delegation: None,
    }
}

pub async fn run_call(
    input: CallInput<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: Option<Escalation<'_>>,
) -> CallOutcome {
    run_call_with(input, sandbox, registry, esc, None).await
}

/// [`run_call`], for a loop that can delegate: a `task` call is fulfilled through `delegator` (018),
/// under this call's deadline. Without one, a delegation the call asks for is refused.
pub async fn run_call_with(
    input: CallInput<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: Option<Escalation<'_>>,
    delegator: Option<&crate::delegate::Delegator<'_>>,
) -> CallOutcome {
    run_call_with_sink(input, sandbox, registry, esc, delegator, None).await
}

/// [`run_call_with`], optionally forwarding throttled live output chunks from foreground tools
/// (`bash`) to `sink`.
pub async fn run_call_with_sink(
    input: CallInput<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: Option<Escalation<'_>>,
    delegator: Option<&crate::delegate::Delegator<'_>>,
    sink: Option<&ToolOutputSink<'_>>,
) -> CallOutcome {
    // No call runs once bee's own executable is gone: its workers cannot be exec'd, and the model
    // would only retry the failure. Terminal, so the loop ends instead of reporting an error.
    if let Err(replaced) = crate::binary::check() {
        return stopped(replaced.to_string(), false, true);
    }
    // A tool that asks for longer on this call (`git_fetch` with `timeout_secs`) gets it (#203).
    let timeout = match input.timeout {
        TimeoutPolicy::PerCall(t) => TimeoutPolicy::PerCall(registry.call_timeout(input.call, t)),
        deadline => deadline,
    };
    let deadline = match timeout {
        TimeoutPolicy::Deadline(d) => d,
        TimeoutPolicy::PerCall(t) => Instant::now() + t,
    };
    if Instant::now() >= deadline {
        return stopped("tool deadline reached before dispatch".into(), true, false);
    }
    let timeout_message = match timeout {
        TimeoutPolicy::Deadline(_) => {
            "tool aborted: episode wall-clock deadline reached".to_string()
        }
        TimeoutPolicy::PerCall(t) => per_call_timeout_message(registry, &input.call.name, t),
    };
    let mut outcome = stopped(timeout_message.clone(), false, false);
    let server = registry.mcp_server(&input.call.name).map(str::to_string);
    if tokio::time::timeout_at(
        deadline.into(),
        run_call_inner(
            input,
            sandbox,
            registry,
            esc,
            delegator,
            sink,
            deadline,
            &timeout_message,
            &mut outcome,
        ),
    )
    .await
    .is_err()
    {
        outcome.timed_out = true;
        // Keep the completed attempt if a hook or retry used the rest of the budget.
        // Closing the call also revokes its proxy credential after cancellation.
        match tokio::time::timeout(Duration::from_secs(1), sandbox.end_call()).await {
            Ok(events) => outcome.proxy_events.extend(events),
            Err(_) => sandbox.cleanup_failed("call cleanup timed out".into()),
        }
        outcome.audit.extend(sandbox.drain_audit(server.as_deref()));
        outcome.proxy_audit.extend(sandbox.drain_sidecar_audit());
    }
    outcome
}

/// Run a contiguous batch of parallel-safe tool calls concurrently (up to `MAX_PARALLEL_TOOLS`),
/// returning outcomes in original call order.
///
/// `BeforeToolCall` hooks run serially in call order before dispatch. Under `enforce`, each
/// admitted call gets an isolated child cgroup slot so the parent drains once and demuxes kernel
/// audit events by `executor_cgroup_id`. Any call that suffers a kernel denial (or proxy refusal)
/// falls back to the sequential reactive-escalation and retry path once all slots are torn down.
pub async fn run_parallel_batch(
    input: BatchInput<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: Option<Escalation<'_>>,
) -> Vec<CallOutcome> {
    run_parallel_batch_from(input, sandbox, registry, esc, None).await
}

/// The refusal of a direct call to a tool registered codemode-only (an MCP server with
/// `codemode = true`), or `None` when the call may run. The one place both the serial path and the
/// parallel batch ask, so neither can admit what the other refuses; a call made from inside a
/// codemode script is what such a tool is for.
fn codemode_only_refusal(
    registry: &ToolRegistry,
    name: &str,
    from_codemode: bool,
) -> Option<ToolResult> {
    (!from_codemode && registry.is_codemode_only(name)).then(|| {
        ToolResult::error(format!(
            "tool '{name}' is configured as codemode-only; call it inside a codemode script"
        ))
    })
}

/// [`run_parallel_batch`], for the model's direct calls (`codemode_timeout_message` is `None`) or
/// for a batch a codemode script issued. The script's batch runs under the script's own limit —
/// the REPL's per-call timeout, a plugin's `timeout_secs` — so it brings that limit's message
/// rather than have a timed-out inner call blame the episode's wall clock.
async fn run_parallel_batch_from(
    input: BatchInput<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    mut esc: Option<Escalation<'_>>,
    codemode_timeout_message: Option<&str>,
) -> Vec<CallOutcome> {
    let from_codemode = codemode_timeout_message.is_some();
    if input.calls.is_empty() {
        return Vec::new();
    }
    // A script only batches two or more calls; a lone direct call takes the serial path.
    if input.calls.len() == 1 && !from_codemode {
        let single = CallInput {
            call: &input.calls[0],
            turn: input.turn,
            origin: input.origin,
            timeout: input.timeout,
        };
        return vec![run_call(single, sandbox, registry, esc).await];
    }

    let deadline = match input.timeout {
        TimeoutPolicy::Deadline(d) => d,
        TimeoutPolicy::PerCall(t) => Instant::now() + t,
    };
    let timeout_message = match (codemode_timeout_message, input.timeout) {
        (Some(message), _) => message.to_string(),
        (None, TimeoutPolicy::Deadline(_)) => {
            "tool aborted: episode wall-clock deadline reached".to_string()
        }
        (None, TimeoutPolicy::PerCall(t)) => format!("tool timed out after {}s", t.as_secs()),
    };

    enum PreEntry<'a> {
        Done(CallOutcome),
        Pending {
            call: &'a ToolCall,
            outcome: CallOutcome,
        },
    }

    enum Entry<'a> {
        Done(CallOutcome),
        Admitted {
            call: &'a ToolCall,
            ctx: CallContext,
            slot: ParallelSlot,
            outcome: CallOutcome,
        },
    }

    // 1a. Serialized pre-checks and `BeforeToolCall` hooks in original call order.
    //     Run every hook BEFORE allocating any parallel slots so a `Flow::Deescalate` /
    //     `Flow::Escalate` policy reload in a later call takes effect for every slot (including
    //     value-cloned Landlock/Seatbelt plans), and a terminal stop (`Before::Stopped`,
    //     `binary::check`, `check_cleanup`, or deadline expiry) prevents ANY call in the batch
    //     from being dispatched.
    let mut pre_entries: Vec<PreEntry<'_>> = Vec::with_capacity(input.calls.len());
    let mut aborted_before_dispatch: Option<&'static str> = None;
    for tc in input.calls {
        if Instant::now() >= deadline {
            pre_entries.push(PreEntry::Done(stopped(
                "tool deadline reached before dispatch".into(),
                true,
                false,
            )));
            aborted_before_dispatch = Some("not run: batch timed out before dispatch");
            break;
        }
        if let Err(err) = sandbox.check_cleanup() {
            pre_entries.push(PreEntry::Done(stopped(err, false, true)));
            aborted_before_dispatch = Some("not run: batch stopped before dispatch");
            break;
        }
        if let Err(replaced) = crate::binary::check() {
            pre_entries.push(PreEntry::Done(stopped(replaced.to_string(), false, true)));
            aborted_before_dispatch = Some("not run: batch stopped before dispatch");
            break;
        }

        let mut outcome = stopped(timeout_message.clone(), false, false);
        // Refused before the hooks, exactly as the serial path refuses a single such call.
        if let Some(refusal) = codemode_only_refusal(registry, &tc.name, from_codemode) {
            outcome.result = refusal;
            pre_entries.push(PreEntry::Done(outcome));
            continue;
        }
        if let Some(e) = esc.as_mut() {
            match tokio::time::timeout_at(deadline.into(), before_call(e, tc, sandbox, registry))
                .await
            {
                Err(_) => {
                    outcome.timed_out = true;
                    pre_entries.push(PreEntry::Done(outcome));
                    aborted_before_dispatch = Some("not run: batch timed out before dispatch");
                    break;
                }
                Ok(Before::Stopped(reason)) => {
                    pre_entries.push(PreEntry::Done(stopped(reason, false, true)));
                    aborted_before_dispatch = Some("not run: batch stopped before dispatch");
                    break;
                }
                Ok(Before::Refused(reason)) => {
                    outcome.result = ToolResult::refused_by_hook(&reason);
                    outcome.refused_by_hook = Some(reason);
                    pre_entries.push(PreEntry::Done(outcome));
                    continue;
                }
                Ok(Before::Run(Some(rec))) => outcome.escalations.push(rec),
                Ok(Before::Run(None)) => {}
            }
        }

        pre_entries.push(PreEntry::Pending { call: tc, outcome });
    }

    if let Some(not_run_msg) = aborted_before_dispatch {
        return pre_entries
            .into_iter()
            .map(|entry| match entry {
                PreEntry::Done(o) => o,
                PreEntry::Pending { mut outcome, .. } => {
                    outcome.result = ToolResult::error(not_run_msg);
                    outcome
                }
            })
            .collect();
    }

    // 1b. Allocate parallel slots and open side calls now that every `BeforeToolCall` hook (and
    //     any lease narrowing/widening reload) has settled.
    let mut entries: Vec<Entry<'_>> = Vec::with_capacity(pre_entries.len());
    let mut aborted_in_setup = false;
    for pre in pre_entries {
        match pre {
            PreEntry::Done(o) => entries.push(Entry::Done(o)),
            PreEntry::Pending {
                call: tc,
                mut outcome,
            } => {
                let ctx = CallContext {
                    call_id: tc.id.clone(),
                    turn: input.turn,
                    origin: input.origin.clone(),
                };
                let mut slot = match sandbox.parallel_slot(ctx.clone()) {
                    Ok(s) => s,
                    Err(e) => {
                        outcome.result = ToolResult::error(format!("{}: {e}", tc.name));
                        entries.push(Entry::Done(outcome));
                        continue;
                    }
                };
                if tokio::time::timeout_at(deadline.into(), sandbox.begin_side_call(&ctx))
                    .await
                    .is_err()
                {
                    slot.cleanup();
                    outcome.timed_out = true;
                    entries.push(Entry::Done(outcome));
                    aborted_in_setup = true;
                    break;
                }
                entries.push(Entry::Admitted {
                    call: tc,
                    ctx,
                    slot,
                    outcome,
                });
            }
        }
    }

    if aborted_in_setup {
        let mut outcomes = Vec::with_capacity(entries.len());
        for entry in entries {
            match entry {
                Entry::Done(o) => outcomes.push(o),
                Entry::Admitted {
                    ctx,
                    mut slot,
                    mut outcome,
                    ..
                } => {
                    slot.cleanup();
                    match tokio::time::timeout(Duration::from_secs(1), sandbox.end_side_call(&ctx))
                        .await
                    {
                        Ok(events) => outcome.proxy_events = events,
                        Err(_) => sandbox.cleanup_failed("call cleanup timed out".into()),
                    }
                    outcome.result = ToolResult::error("not run: batch timed out before dispatch");
                    outcomes.push(outcome);
                }
            }
        }
        return outcomes;
    }

    // 2. Concurrent execution across all admitted slots (futures collected before await for Send).
    let futs: Vec<_> = entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::Admitted { call, slot, .. } => {
                let registry_ref: &ToolRegistry = &*registry;
                let sb_ref: &Sandbox = &slot.sandbox;
                let tc_ref: &ToolCall = call;
                let msg_ref: &str = &timeout_message;
                Some(attempt(
                    tc_ref,
                    sb_ref,
                    registry_ref,
                    deadline,
                    msg_ref,
                    None,
                ))
            }
            Entry::Done(_) => None,
        })
        .collect();
    let results = futures_util::future::join_all(futs).await;

    let mut result_iter = results.into_iter();
    for entry in &mut entries {
        if let Entry::Admitted { call, outcome, .. } = entry {
            let (mut res, timed_out) = result_iter.next().expect("one result per admitted call");
            if res.delegate.take().is_some() {
                res = ToolResult::error(format!(
                    "{}: delegation is not available here (only a direct tool call can delegate)",
                    call.name
                ));
            }
            outcome.result = res;
            outcome.timed_out = timed_out;
        }
    }

    // 3. Clean up all slot cgroups (restoring `populated 0` on the parent scope), close side calls,
    //    and drain + demux kernel audit on the parent by `executor_cgroup_id`.
    let mut known_cgids: BTreeSet<u64> = BTreeSet::new();
    let mut admitted_count = 0usize;
    for entry in &mut entries {
        if let Entry::Admitted {
            ctx, slot, outcome, ..
        } = entry
        {
            admitted_count += 1;
            if let Some(cgid) = slot.executor_cgroup_id().filter(|&id| id != 0) {
                known_cgids.insert(cgid);
            }
            slot.cleanup();
            match tokio::time::timeout(Duration::from_secs(1), sandbox.end_side_call(ctx)).await {
                Ok(events) => outcome.proxy_events = events,
                Err(_) => sandbox.cleanup_failed("call cleanup timed out".into()),
            }
        }
    }

    let mut unmatched: Vec<AuditEvent> = Vec::new();
    if admitted_count > 0 {
        sandbox.settle().await;
        let mut demuxed: BTreeMap<u64, Vec<AuditEvent>> = BTreeMap::new();
        for _ in 0..admitted_count {
            for event in sandbox.drain_audit(None) {
                if let Some(cgid) = event
                    .executor_cgroup_id
                    .filter(|id| known_cgids.contains(id))
                {
                    demuxed.entry(cgid).or_default().push(event);
                } else {
                    unmatched.push(event);
                }
            }
        }
        let mut last_admitted = None;
        for (idx, entry) in entries.iter_mut().enumerate() {
            if let Entry::Admitted { slot, outcome, .. } = entry {
                last_admitted = Some(idx);
                if let Some(cgid) = slot.executor_cgroup_id() {
                    outcome.audit = demuxed.remove(&cgid).unwrap_or_default();
                }
            }
        }
        let sidecar = sandbox.drain_sidecar_audit();
        if let Some(idx) = last_admitted {
            if let Entry::Admitted { outcome, .. } = &mut entries[idx] {
                outcome.proxy_audit = sidecar;
            }
        }
    }

    // 4. Sequential fallback reactive escalation + `AfterToolResult` in original call order.
    //    Every `Entry::Admitted` has already executed in Phase 2, so never drop an executed
    //    outcome (which would lose its audit trail, `proxy_audit`, and `AfterToolResult` hook):
    //    once an earlier call terminates or finishes, skip reactive retries/escalations for the
    //    remaining already-executed siblings while still running `AfterToolResult` and preserving
    //    their outcomes.
    let mut outcomes: Vec<CallOutcome> = Vec::with_capacity(entries.len());
    let mut halted = false;
    for entry in entries {
        match entry {
            Entry::Done(o) => {
                if o.terminated.is_some() || o.timed_out {
                    halted = true;
                }
                outcomes.push(o);
            }
            Entry::Admitted {
                call: tc,
                ctx,
                mut outcome,
                ..
            } => {
                let needs_kernel_esc = !halted
                    && !outcome.timed_out
                    && outcome.terminated.is_none()
                    && first_denial(&outcome.audit).is_some();
                #[cfg(feature = "intercept")]
                let needs_proxy_esc = !halted
                    && !outcome.timed_out
                    && outcome.terminated.is_none()
                    && outcome
                        .proxy_events
                        .iter()
                        .any(|e| e.is_widenable_refusal());
                #[cfg(not(feature = "intercept"))]
                let needs_proxy_esc = false;

                if needs_kernel_esc || needs_proxy_esc {
                    if let Some(e) = esc.as_mut() {
                        if tokio::time::timeout_at(
                            deadline.into(),
                            sequential_escalation_fallback(
                                tc,
                                &ctx,
                                &mut outcome,
                                sandbox,
                                registry,
                                e,
                                deadline,
                                &timeout_message,
                            ),
                        )
                        .await
                        .is_err()
                        {
                            outcome.timed_out = true;
                            match tokio::time::timeout(Duration::from_secs(1), sandbox.end_call())
                                .await
                            {
                                Ok(events) => outcome.proxy_events.extend(events),
                                Err(_) => sandbox.cleanup_failed("call cleanup timed out".into()),
                            }
                            outcome.audit.extend(sandbox.drain_audit(None));
                            outcome.proxy_audit.extend(sandbox.drain_sidecar_audit());
                        }
                    }
                }

                if outcome.terminated.is_none() {
                    if let Some(e) = esc.as_mut() {
                        if let Err(reason) = crate::grants::escalate::lifecycle_step(
                            e.config,
                            e.active,
                            StepEvent::AfterToolResult {
                                call: tc,
                                result: &outcome.result,
                                audit: &outcome.audit,
                            },
                            sandbox,
                            registry,
                        )
                        .await
                        {
                            outcome.terminated = Some(reason);
                        }
                    }
                }

                if outcome.terminated.is_some() || outcome.result.terminal {
                    halted = true;
                }
                outcomes.push(outcome);
            }
        }
    }

    if !unmatched.is_empty() {
        if let Some(last) = outcomes.last_mut() {
            last.audit.extend(unmatched);
        }
    }

    outcomes
}

/// Sequential reactive escalation + single retry for a parallel call that hit a denial or proxy
/// refusal. Runs after all parallel slots are cleaned up so `sandbox.reload()` sees `populated 0`.
#[allow(clippy::too_many_arguments)]
async fn sequential_escalation_fallback(
    tc: &ToolCall,
    ctx: &CallContext,
    outcome: &mut CallOutcome,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    e: &mut Escalation<'_>,
    deadline: Instant,
    timeout_message: &str,
) {
    if let Some((op, target, access)) = first_denial(&outcome.audit) {
        let decision = reactive(e, &op, &target, access.as_deref(), tc, sandbox, registry).await;
        if let Err(reason) = &decision {
            outcome.terminated = Some(reason.clone());
        }
        if let Ok(Some(rec)) = decision {
            let granted = rec.outcome.is_granted();
            outcome.escalations.push(rec);
            if granted && !left(deadline).is_zero() {
                sandbox.begin_call(ctx.clone()).await;
                let (r, t) =
                    attempt(tc, &*sandbox, &*registry, deadline, timeout_message, None).await;
                sandbox.settle().await;
                let mut retry_audit = sandbox.drain_audit(None);
                let retry_proxy = sandbox.end_call().await;
                outcome.proxy_audit.extend(sandbox.drain_sidecar_audit());
                retry_audit.extend(sandbox.drain_audit(None));
                if t {
                    outcome.timed_out = true;
                    outcome.audit.extend(retry_audit);
                    outcome.proxy_events.extend(retry_proxy);
                } else {
                    outcome.denied_attempt_audit =
                        std::mem::replace(&mut outcome.audit, retry_audit);
                    outcome.denied_attempt_proxy_events =
                        std::mem::replace(&mut outcome.proxy_events, retry_proxy);
                    outcome.result = r;
                    outcome.retried = true;
                }
            }
        }
    }

    #[cfg(feature = "intercept")]
    if !outcome.retried && outcome.terminated.is_none() && !outcome.timed_out {
        let decision = proxy_refusal(e, &outcome.proxy_events, tc, sandbox, registry).await;
        if let Err(reason) = &decision {
            outcome.terminated = Some(reason.clone());
        }
        if let Ok(Some(rec)) = decision {
            let granted = rec.outcome.is_granted();
            outcome.escalations.push(rec);
            if granted && !left(deadline).is_zero() {
                sandbox.begin_call(ctx.clone()).await;
                let (r, t) =
                    attempt(tc, &*sandbox, &*registry, deadline, timeout_message, None).await;
                sandbox.settle().await;
                let mut retry_audit = sandbox.drain_audit(None);
                let retry_proxy = sandbox.end_call().await;
                outcome.proxy_audit.extend(sandbox.drain_sidecar_audit());
                retry_audit.extend(sandbox.drain_audit(None));
                if t {
                    outcome.timed_out = true;
                    outcome.audit.extend(retry_audit);
                    outcome.proxy_events.extend(retry_proxy);
                } else {
                    outcome.denied_attempt_audit =
                        std::mem::replace(&mut outcome.audit, retry_audit);
                    outcome.denied_attempt_proxy_events =
                        std::mem::replace(&mut outcome.proxy_events, retry_proxy);
                    outcome.result = r;
                    outcome.retried = true;
                }
            }
        }
    }
}

/// Run one tool call to completion, following contracts/call-lifecycle.md. The returned future is
/// `Send`: the concurrent runner spawns the episode loop.
#[allow(clippy::too_many_arguments)]
async fn run_call_inner(
    input: CallInput<'_>,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: Option<Escalation<'_>>,
    delegator: Option<&crate::delegate::Delegator<'_>>,
    sink: Option<&ToolOutputSink<'_>>,
    deadline: Instant,
    timeout_message: &str,
    outcome: &mut CallOutcome,
) {
    run_call_inner_scoped(
        input,
        sandbox,
        registry,
        esc,
        delegator,
        sink,
        deadline,
        timeout_message,
        outcome,
        None,
    )
    .await;
}

/// The script a call was made from: its shared budget and nesting depth. A plugin called from a
/// `codemode` script runs inside both, so calling plugins cannot multiply the script's limits.
pub(crate) struct Nested<'a> {
    budget: &'a mut crate::tools::codemode::InMemoryBudget,
    depth: usize,
}

#[allow(clippy::too_many_arguments)]
fn run_call_inner_scoped<'a, 'e: 'a>(
    input: CallInput<'a>,
    sandbox: &'a mut Sandbox,
    registry: &'a mut ToolRegistry,
    mut esc: Option<Escalation<'e>>,
    delegator: Option<&'a crate::delegate::Delegator<'a>>,
    sink: Option<&'a ToolOutputSink<'a>>,
    deadline: Instant,
    timeout_message: &'a str,
    outcome: &'a mut CallOutcome,
    nested: Option<Nested<'a>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let tc = input.call;
        let from_codemode = nested.is_some();
        if let Some(refusal) = codemode_only_refusal(registry, &tc.name, from_codemode) {
            outcome.result = refusal;
            return;
        }
        let origin = input.origin.clone();
        let ctx = CallContext {
            call_id: tc.id.clone(),
            turn: input.turn,
            origin: input.origin,
        };

        // 1. Before the call: a hook may refuse it, and then it never runs (FR-031); or ask for a grant
        //    (a loaded skill's `requires`), and the call then runs under the possibly-widened scope.
        if let Some(e) = esc.as_mut() {
            match before_call(e, tc, sandbox, registry).await {
                Before::Stopped(reason) => {
                    *outcome = stopped(reason, false, true);
                    return;
                }
                Before::Refused(reason) => {
                    outcome.result = ToolResult::refused_by_hook(&reason);
                    outcome.refused_by_hook = Some(reason);
                    return;
                }

                Before::Run(Some(rec)) => outcome.escalations.push(rec),
                Before::Run(None) => {}
            }
        }

        // `tool_create` needs the live registry, which only this path holds (MOON-374).
        if tc.name == crate::tools::tool_create::NAME
            && !from_codemode
            && registry.contains(&tc.name)
        {
            let meta = CodemodeCallMeta {
                call_id: tc.id.clone(),
                turn: input.turn,
                origin,
                timeout: input.timeout,
            };
            let res = run_tool_create(
                &meta,
                &tc.arguments,
                sandbox,
                registry,
                &mut esc,
                deadline,
                timeout_message,
                outcome,
            )
            .await;
            outcome.result = res;
            after_tool_result(&mut esc, tc, outcome, sandbox, registry).await;
            return;
        }

        // A wakeup's condition is checked once as it is made, by a call with hooks and consent of its
        // own, so this path makes it too.
        if tc.name == "wake_create" && !from_codemode && registry.contains(&tc.name) {
            if let Some(prepared) = crate::tools::wake::prepare(registry, &tc.arguments) {
                outcome.result = match prepared {
                    Err(refused) => refused,
                    Ok(pending) => {
                        run_wake_create(
                            pending,
                            &tc.id,
                            (input.turn, origin, input.timeout),
                            sandbox,
                            registry,
                            &mut esc,
                            deadline,
                            timeout_message,
                            outcome,
                        )
                        .await
                    }
                };
                after_tool_result(&mut esc, tc, outcome, sandbox, registry).await;
                return;
            }
        }

        // In-memory codemode routes every inner tool call through `run_call_inner_scoped` so
        // `BeforeToolCall`/`AfterToolResult` hooks and per-call escalation apply to each inner
        // call individually, and an escalation never replays earlier script side effects.
        if registry.is_script_tool(&tc.name) {
            let mut own = crate::tools::codemode::InMemoryBudget::new();
            let (budget, depth) = match nested {
                Some(n) => (n.budget, n.depth + 1),
                None => (&mut own, 1),
            };
            let meta = CodemodeCallMeta {
                call_id: tc.id.clone(),
                turn: input.turn,
                origin,
                timeout: input.timeout,
            };
            // A plugin's own timeout shortens the call's, and is reported as the plugin's.
            let plugin_limit = registry
                .plugin(&tc.name)
                .and_then(|p| p.timeout_secs)
                .map(|t| (Instant::now() + Duration::from_secs(t), t))
                .filter(|(d, _)| *d < deadline);
            let own_message;
            let (script_deadline, script_message) = match plugin_limit {
                Some((d, t)) => {
                    own_message = format!("plugin `{}` timed out after {t}s", tc.name);
                    (d, own_message.as_str())
                }
                None => (deadline, timeout_message),
            };
            let res = run_codemode_in_call(
                &meta,
                &tc.name,
                tc.arguments.clone(),
                sandbox,
                registry,
                &mut esc,
                script_deadline,
                script_message,
                outcome,
                depth,
                budget,
                None,
            )
            .await;
            // Hitting the plugin's own limit is the plugin failing, not the call's time running
            // out: an enclosing script and the turn carry on.
            if plugin_limit.is_some() && Instant::now() < deadline {
                outcome.timed_out = false;
            }
            outcome.result = res;
            after_tool_result(&mut esc, tc, outcome, sandbox, registry).await;
            return;
        }

        #[cfg(feature = "vbash")]
        if registry.is_vbash_tool(&tc.name) {
            let mut own = crate::tools::codemode::InMemoryBudget::new();
            let (budget, depth) = match nested {
                Some(n) => (n.budget, n.depth + 1),
                None => (&mut own, 1),
            };
            let meta = CodemodeCallMeta {
                call_id: tc.id.clone(),
                turn: input.turn,
                origin,
                timeout: input.timeout,
            };
            let res = run_vbash_in_call(
                &meta,
                tc.arguments.clone(),
                sandbox,
                registry,
                &mut esc,
                deadline,
                timeout_message,
                outcome,
                depth,
                budget,
            )
            .await;
            outcome.result = res;
            after_tool_result(&mut esc, tc, outcome, sandbox, registry).await;
            return;
        }

        // 2–3. Open the call — attributing what it spawns, and any retry, to it — run it, collect.
        //    A call to an MCP tool owns the events of that server's own process (FR-027).
        let server = registry.mcp_server(&tc.name).map(str::to_string);
        let server = server.as_deref();
        sandbox.begin_call(ctx.clone()).await;
        (outcome.result, outcome.timed_out) =
            attempt(tc, &*sandbox, &*registry, deadline, timeout_message, sink).await;
        sandbox.settle().await;
        outcome.audit = sandbox.drain_audit(server);

        // 4. A kernel denial may be escalated — a grant scoped to the denied resource — and the call
        //    retried once, inside the same open call.
        if let (Some(e), Some((op, target, access))) = (esc.as_mut(), first_denial(&outcome.audit))
        {
            let decision =
                reactive(e, &op, &target, access.as_deref(), tc, sandbox, registry).await;
            if let Err(reason) = &decision {
                outcome.terminated = Some(reason.clone());
            }
            if let Ok(Some(rec)) = decision {
                let granted = rec.outcome.is_granted();
                outcome.escalations.push(rec);
                if granted && !left(deadline).is_zero() {
                    let (r, t) =
                        attempt(tc, &*sandbox, &*registry, deadline, timeout_message, sink).await;
                    sandbox.settle().await;
                    let retry_audit = sandbox.drain_audit(server);
                    if t {
                        // FR-025: the abandoned retry does not replace the attempt that stands. Its
                        // kernel events are still this call's.
                        outcome.timed_out = true;
                        outcome.audit.extend(retry_audit);
                    } else {
                        outcome.denied_attempt_audit =
                            std::mem::replace(&mut outcome.audit, retry_audit);
                        outcome.result = r;
                        outcome.retried = true;
                    }
                }
            }
        }

        // 5. Close the call.
        outcome.proxy_events = sandbox.end_call().await;

        // 6. A proxy refusal may become a consented target-scope widening, and the call is retried once
        //    in a new call — unless a kernel retry already spent the one retry.
        #[cfg(feature = "intercept")]
        if !outcome.retried && outcome.terminated.is_none() && !outcome.timed_out {
            if let Some(e) = esc.as_mut() {
                let decision = proxy_refusal(e, &outcome.proxy_events, tc, sandbox, registry).await;
                if let Err(reason) = &decision {
                    outcome.terminated = Some(reason.clone());
                }
                if let Ok(Some(rec)) = decision {
                    let granted = rec.outcome.is_granted();
                    outcome.escalations.push(rec);
                    if granted && !left(deadline).is_zero() {
                        sandbox.begin_call(ctx.clone()).await;
                        let (r, t) =
                            attempt(tc, &*sandbox, &*registry, deadline, timeout_message, sink)
                                .await;
                        sandbox.settle().await;
                        let retry_audit = sandbox.drain_audit(server);
                        let retry_proxy = sandbox.end_call().await;
                        if t {
                            // FR-025: as for a kernel retry, the attempt before stands; the abandoned
                            // retry's events are still this call's.
                            outcome.timed_out = true;
                            outcome.audit.extend(retry_audit);
                            outcome.proxy_events.extend(retry_proxy);
                        } else {
                            outcome.denied_attempt_audit =
                                std::mem::replace(&mut outcome.audit, retry_audit);
                            outcome.denied_attempt_proxy_events =
                                std::mem::replace(&mut outcome.proxy_events, retry_proxy);
                            outcome.result = r;
                            outcome.retried = true;
                        }
                    }
                }
            }
        }

        // 7. The proxy scope's kernel events, only now — after escalation, which they must never drive —
        //    then tool-scope events that reached the ring since the last drain, which belong here, not to
        //    the next call (FR-022, FR-023).
        outcome.proxy_audit = sandbox.drain_sidecar_audit();
        outcome.audit.extend(sandbox.drain_audit(server));

        // 8. A delegation the call asked for (018): run the subagent, in its own scope, and put its
        //    report in the call's place. The parent's own call is closed and drained by now, so nothing
        //    the child does can land in it.
        if let Some(req) = outcome.result.delegate.take() {
            match delegator {
                Some(d) if d.defer => {
                    // The child is derived from what the session holds now, as if it ran now.
                    outcome.pending_delegation =
                        Some(Box::new(crate::delegate::PendingDelegation {
                            request: req,
                            call_id: tc.id.clone(),
                            policy: esc.as_ref().map(|e| e.active.active().clone()),
                        }));
                }
                Some(d) => {
                    let done = crate::delegate::run(
                        d,
                        &req,
                        crate::delegate::ParentView {
                            policy: esc.as_ref().map(|e| e.active.active()),
                            registry: &*registry,
                            sandbox: &*sandbox,
                            deadline,
                            call_id: &tc.id,
                        },
                    )
                    .await;
                    // The report replaces the call's dispatched result, and with it that result's
                    // receipt: record the report itself, so it survives elision (#201).
                    outcome.result = registry.receipt_report(tc, done.result).await;
                    outcome.delegation = Some(Box::new(done.record));
                }
                None => {
                    outcome.result = ToolResult::error(format!(
                    "{}: delegation is not available here (only a direct tool call can delegate)",
                    tc.name
                ));
                }
            }
        }

        if outcome.terminated.is_none() {
            if let Some(e) = esc.as_mut() {
                if let Err(reason) = crate::grants::escalate::lifecycle_step(
                    e.config,
                    e.active,
                    StepEvent::AfterToolResult {
                        call: tc,
                        result: &outcome.result,
                        audit: &outcome.audit,
                    },
                    sandbox,
                    registry,
                )
                .await
                {
                    outcome.terminated = Some(reason);
                }
            }
        }
    })
}

/// The `AfterToolResult` lifecycle step for a call the session ran itself (a script or
/// `tool_create`), unless the call already stopped the loop.
async fn after_tool_result(
    esc: &mut Option<Escalation<'_>>,
    tc: &ToolCall,
    outcome: &mut CallOutcome,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) {
    if outcome.terminated.is_some() {
        return;
    }
    if let Some(e) = esc.as_mut() {
        if let Err(reason) = crate::grants::escalate::lifecycle_step(
            e.config,
            e.active,
            StepEvent::AfterToolResult {
                call: tc,
                result: &outcome.result,
                audit: &outcome.audit,
            },
            sandbox,
            registry,
        )
        .await
        {
            outcome.terminated = Some(reason);
        }
    }
}

/// Check the condition of a `wake_create` call, as a call of its own, then create the wakeup. The
/// check's kernel events, escalations and time are this call's.
#[allow(clippy::too_many_arguments)]
async fn run_wake_create(
    pending: crate::tools::wake::Pending,
    call_id: &str,
    (turn, origin, timeout): (u32, CallOrigin, TimeoutPolicy),
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: &mut Option<Escalation<'_>>,
    deadline: Instant,
    timeout_message: &str,
    outcome: &mut CallOutcome,
) -> ToolResult {
    let now = crate::wakeup::timer::now_unix();
    let Some(mut check) = pending.condition.call(&serde_json::Value::Null, now) else {
        return crate::tools::wake::finish(registry, pending, None);
    };
    check.id = format!("{call_id}/check");
    let mut checked = stopped(timeout_message.to_string(), false, false);
    run_call_inner_scoped(
        CallInput {
            call: &check,
            turn,
            origin,
            timeout,
        },
        sandbox,
        registry,
        esc.as_mut().map(|e| Escalation {
            config: e.config,
            active: &mut *e.active,
            lease_turn: e.lease_turn,
        }),
        None,
        None,
        deadline,
        timeout_message,
        &mut checked,
        None,
    )
    .await;
    let first = pending.condition.judge(&checked, 0);
    // The answer is bee's own; it quotes what the check saw as untrusted.
    let mut provenance = crate::provider::Provenance::Harness;
    merge_codemode_inner_outcome(outcome, checked, &mut provenance);
    crate::tools::wake::finish(registry, pending, Some(first))
}

/// Longest test output `tool_create` echoes back, per test.
const TOOL_CREATE_ECHO: usize = 2000;

/// Run `tool_create` (MOON-374): check the definition against the live registry, run its test
/// inputs through the same per-call path a real call takes, then register it (session scope) or
/// write it as a candidate (candidate scope). The tests run the draft without registering it, so
/// a failure, a timeout or a dropped call leaves the registry exactly as it was.
#[allow(clippy::too_many_arguments)]
async fn run_tool_create(
    meta: &CodemodeCallMeta,
    arguments: &serde_json::Value,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: &mut Option<Escalation<'_>>,
    deadline: Instant,
    timeout_message: &str,
    outcome: &mut CallOutcome,
) -> ToolResult {
    use crate::plugins::PluginTool;
    use crate::tools::tool_create::{check, created_text, Scope};

    let req = match check(registry, arguments) {
        Ok(r) => r,
        Err(f) => return f.into_tool_result(),
    };
    let name = req.plugin.name.clone();
    let draft = std::sync::Arc::new(req.plugin.clone());

    let mut provenance = crate::provider::Provenance::Harness;
    let mut echoes = Vec::new();
    let mut failure = None;
    // One budget for every test: running several inputs cannot multiply the call's limits.
    let mut budget = crate::tools::codemode::InMemoryBudget::new();
    for (i, input) in req.test_inputs.iter().enumerate() {
        let limit = req
            .plugin
            .timeout_secs
            .map(|t| (Instant::now() + Duration::from_secs(t), t))
            .filter(|(d, _)| *d < deadline);
        let own;
        let (test_deadline, message) = match limit {
            Some((d, t)) => {
                own = format!("plugin `{name}` timed out after {t}s");
                (d, own.as_str())
            }
            None => (deadline, timeout_message),
        };
        // Each test's inner calls get their own ids, for receipts and proxy attribution.
        let test_meta = CodemodeCallMeta {
            call_id: format!("{}/t{}", meta.call_id, i + 1),
            turn: meta.turn,
            origin: meta.origin.clone(),
            timeout: meta.timeout,
        };
        let res = run_codemode_in_call(
            &test_meta,
            &name,
            input.clone(),
            sandbox,
            registry,
            esc,
            test_deadline,
            message,
            outcome,
            1,
            &mut budget,
            Some(std::sync::Arc::clone(&draft)),
        )
        .await;
        if limit.is_some() && Instant::now() < deadline {
            outcome.timed_out = false;
        }
        crate::tools::codemode::merge_provenance(&mut provenance, &res.provenance);
        let text: String = res.content.chars().take(TOOL_CREATE_ECHO).collect();
        if res.is_error || outcome.timed_out || outcome.terminated.is_some() {
            failure = Some(format!("test {} ({input}) failed: {text}", i + 1));
            break;
        }
        echoes.push(text);
    }

    let mut result = if let Some(f) = failure {
        crate::tools::runtime::ToolFailure::precondition(
            format!("{f}\n\nNothing was created; the session's tools are as they were."),
            "Fix the script or the inputs and call tool_create again.",
        )
        .into_tool_result()
    } else if req.scope == Scope::Candidate {
        let written = crate::plugins::user_dir()
            .ok_or_else(|| "no plugin directory (set HOME or XDG_CONFIG_HOME)".to_string())
            .and_then(|d| crate::plugins::candidates::propose(&d, &req.plugin, &req.test_inputs));
        match written {
            Ok(c) => ToolResult::ok(created_text(&req, &echoes, Some(&c))),
            Err(e) => crate::tools::runtime::ToolFailure::unavailable(e, None).into_tool_result(),
        }
    } else {
        registry.insert(Box::new(PluginTool::new(req.plugin.clone())));
        ToolResult::ok(created_text(&req, &echoes, None))
    };
    result.provenance = provenance;
    result
}

/// What a per-call timeout tells the model: how long it ran, and what to do when the work needed
/// longer, so a slow `git fetch` is retried with a longer limit instead of abandoned (#203).
pub(crate) fn per_call_timeout_message(registry: &ToolRegistry, tool: &str, t: Duration) -> String {
    let secs = t.as_secs();
    if registry.takes_timeout_secs(tool) {
        format!(
            "tool timed out after {secs}s. If the work needed longer, call {tool} again with a \
             larger timeout_secs."
        )
    } else {
        format!(
            "tool timed out after {secs}s. If the work needed longer, run it as a background \
             bash job (background: true) and follow it with job_wait."
        )
    }
}

struct CodemodeCallMeta {
    call_id: String,
    turn: u32,
    origin: CallOrigin,
    timeout: TimeoutPolicy,
}

fn finish_codemode_result(mut res: ToolResult, taint: crate::provider::Provenance) -> ToolResult {
    crate::tools::codemode::merge_provenance(&mut res.provenance, &taint);
    res
}

#[allow(clippy::too_many_arguments)]
fn run_codemode_in_call<'a, 'e: 'a>(
    outer: &'a CodemodeCallMeta,
    name: &'a str,
    arguments: serde_json::Value,
    sandbox: &'a mut Sandbox,
    registry: &'a mut ToolRegistry,
    esc: &'a mut Option<Escalation<'e>>,
    deadline: Instant,
    timeout_message: &'a str,
    outcome: &'a mut CallOutcome,
    depth: usize,
    budget: &'a mut crate::tools::codemode::InMemoryBudget,
    draft: Option<std::sync::Arc<crate::plugins::Plugin>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolResult> + Send + 'a>> {
    Box::pin(async move {
        use crate::script::{self, Request, Response, MAX_BATCH_CALLS};
        use crate::tools::codemode::{completed_result, script_start_for, MAX_DEPTH, MAX_RUNS};
        use crate::tools::runtime::{format_codemode_result, ToolFailure};

        if depth > MAX_DEPTH {
            return finish_codemode_result(
                ToolFailure::precondition(
                    format!("codemode nesting depth exceeded (max {MAX_DEPTH})"),
                    "Flatten nested codemode calls into a single script.",
                )
                .into_tool_result(),
                crate::provider::Provenance::Harness,
            );
        }
        let plugin = draft.or_else(|| registry.plugin(name));
        let floor = plugin
            .as_ref()
            .map_or(crate::provider::Provenance::Harness, |p| p.floor());
        let (parsed, scope) = match script_start_for(plugin, name, &arguments) {
            Ok(p) => p,
            Err(fail) => return finish_codemode_result(fail.into_tool_result(), floor),
        };
        let mut request = Request::Start {
            source: parsed.source,
            inputs: parsed.inputs,
            visual: false,
            tools: scope.tools(registry),
        };
        let mut taint = scope.floor();

        loop {
            if Instant::now() >= deadline {
                outcome.timed_out = true;
                return finish_codemode_result(ToolResult::error(timeout_message), taint);
            }
            if budget.runs >= MAX_RUNS {
                return finish_codemode_result(
                    ToolFailure::precondition(
                        format!("codemode VM invocation budget exhausted (max {MAX_RUNS})"),
                        "Batch tool calls with Promise.all or reduce script round-trips.",
                    )
                    .into_tool_result(),
                    taint,
                );
            }
            budget.runs += 1;

            let exec_res = tokio::time::timeout_at(
                deadline.into(),
                script::execute(parsed.language, request, &*sandbox),
            )
            .await;
            sandbox.settle().await;
            outcome.audit.extend(sandbox.drain_audit(None));

            let response = match exec_res {
                Ok(Ok(resp)) => resp,
                Ok(Err(msg)) => {
                    return finish_codemode_result(
                        ToolFailure::execution_failed(format!("{}: {msg}", scope.label()), true)
                            .into_tool_result(),
                        taint,
                    );
                }
                Err(_) => {
                    outcome.timed_out = true;
                    return finish_codemode_result(ToolResult::error(timeout_message), taint);
                }
            };

            match response {
                Response::Complete { value } => {
                    let out = completed_result(parsed.language, &scope, value);
                    return finish_codemode_result(out, taint);
                }
                Response::Error { message } => {
                    return finish_codemode_result(
                        ToolFailure::execution_failed(
                            format!("{}: {message}", scope.label()),
                            true,
                        )
                        .into_tool_result(),
                        taint,
                    );
                }
                Response::Call {
                    name,
                    arguments,
                    snapshot,
                } => {
                    let inner_res = dispatch_codemode_inner_call(
                        outer,
                        &scope,
                        &name,
                        arguments,
                        sandbox,
                        registry,
                        esc,
                        deadline,
                        timeout_message,
                        outcome,
                        depth,
                        budget,
                        &mut taint,
                    )
                    .await;
                    if outcome.terminated.is_some() {
                        return finish_codemode_result(inner_res, taint);
                    }
                    let tools = scope.tools(registry);
                    request = Request::Resume {
                        snapshot,
                        result: format_codemode_result(&inner_res),
                        tools,
                    };
                }
                Response::Batch { calls, snapshot } => {
                    if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
                        return finish_codemode_result(
                            ToolFailure::invalid_args(
                                "codemode",
                                format!("batch must contain 1..={MAX_BATCH_CALLS} tool calls"),
                            )
                            .into_tool_result(),
                            taint,
                        );
                    }
                    let mut results = Vec::with_capacity(calls.len());
                    let mut i = 0usize;
                    while i < calls.len() {
                        let remaining_budget =
                            crate::tools::codemode::MAX_CALLS.saturating_sub(budget.calls) as usize;
                        let par_run = if remaining_budget >= 2
                            && is_codemode_batch_parallel_eligible(registry, &scope, &calls[i].name)
                        {
                            calls[i..]
                                .iter()
                                .take_while(|p| {
                                    is_codemode_batch_parallel_eligible(registry, &scope, &p.name)
                                })
                                .count()
                                .min(MAX_PARALLEL_TOOLS)
                                .min(remaining_budget)
                        } else {
                            0
                        };

                        if par_run >= 2 {
                            let mut batch_calls = Vec::with_capacity(par_run);
                            for proposed in &calls[i..i + par_run] {
                                budget.calls += 1;
                                batch_calls.push(ToolCall {
                                    id: format!("{}/d{depth}-c{}", outer.call_id, budget.calls),
                                    name: proposed.name.clone(),
                                    arguments: proposed.arguments.clone(),
                                    signature: None,
                                });
                            }
                            let reborrowed_esc = esc.as_mut().map(|e| Escalation {
                                config: e.config,
                                active: &mut *e.active,
                                lease_turn: e.lease_turn,
                            });
                            let batch_outcomes = run_parallel_batch_from(
                                BatchInput {
                                    calls: &batch_calls,
                                    turn: outer.turn,
                                    origin: outer.origin.clone(),
                                    timeout: TimeoutPolicy::Deadline(deadline),
                                },
                                sandbox,
                                registry,
                                reborrowed_esc,
                                Some(timeout_message),
                            )
                            .await;
                            let ran = batch_outcomes.len();
                            for inner_outcome in batch_outcomes {
                                let inner_res = merge_codemode_inner_outcome(
                                    outcome,
                                    inner_outcome,
                                    &mut taint,
                                );
                                if outcome.terminated.is_some() {
                                    return finish_codemode_result(inner_res, taint);
                                }
                                results.push(format_codemode_result(&inner_res));
                            }
                            if ran < par_run {
                                if outcome.timed_out && Instant::now() >= deadline {
                                    return finish_codemode_result(
                                        ToolResult::error(timeout_message),
                                        taint,
                                    );
                                }
                                let fallback_msg = if outcome.timed_out {
                                    timeout_message
                                } else {
                                    "batch call skipped after earlier batch stop"
                                };
                                for _ in ran..par_run {
                                    results.push(format_codemode_result(&ToolResult::error(
                                        fallback_msg,
                                    )));
                                }
                            }
                            i += par_run;
                            continue;
                        }

                        let proposed = &calls[i];
                        let inner_res = dispatch_codemode_inner_call(
                            outer,
                            &scope,
                            &proposed.name,
                            proposed.arguments.clone(),
                            sandbox,
                            registry,
                            esc,
                            deadline,
                            timeout_message,
                            outcome,
                            depth,
                            budget,
                            &mut taint,
                        )
                        .await;
                        if outcome.terminated.is_some() {
                            return finish_codemode_result(inner_res, taint);
                        }
                        results.push(format_codemode_result(&inner_res));
                        i += 1;
                    }
                    let tools = scope.tools(registry);
                    request = Request::Resume {
                        snapshot,
                        result: serde_json::Value::Array(results),
                        tools,
                    };
                }
            }
        }
    })
}

fn is_codemode_batch_parallel_eligible(
    registry: &ToolRegistry,
    scope: &crate::tools::codemode::Scope,
    name: &str,
) -> bool {
    !registry.is_script_tool(name)
        && !registry.is_vbash_tool(name)
        && scope.allows(registry, name)
        && can_parallelize_name(registry, name)
}

#[cfg(feature = "vbash")]
#[allow(clippy::too_many_arguments)]
async fn run_vbash_in_call<'e>(
    outer: &CodemodeCallMeta,
    arguments: serde_json::Value,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: &mut Option<Escalation<'e>>,
    deadline: Instant,
    timeout_message: &str,
    outcome: &mut CallOutcome,
    depth: usize,
    budget: &mut crate::tools::codemode::InMemoryBudget,
) -> ToolResult {
    use crate::script::MAX_BATCH_CALLS;
    use crate::tools::runtime::{format_codemode_result, ToolFailure};
    use crate::tools::vbash::{finalize_response, start_driver};
    use crate::vbash::bridge::VbashStep;

    let (mut driver, parsed, scope, mut taint) =
        match start_driver(registry, &arguments, &*sandbox).await {
            Ok(quad) => quad,
            Err(fail) => return fail.into_tool_result(),
        };
    sandbox.settle().await;
    outcome.audit.extend(sandbox.drain_audit(None));

    let effective_deadline = deadline.min(Instant::now() + parsed.timeout + Duration::from_secs(3));

    loop {
        let remaining = left(effective_deadline);
        if remaining.is_zero() {
            driver.abort().await;
            sandbox.settle().await;
            outcome.audit.extend(sandbox.drain_audit(None));
            if Instant::now() >= deadline {
                outcome.timed_out = true;
                return finish_codemode_result(ToolResult::error(timeout_message), taint);
            }
            return finish_codemode_result(
                ToolFailure::execution_failed(
                    format!("vbash timed out after {}s", parsed.timeout.as_secs()),
                    true,
                )
                .into_tool_result(),
                taint,
            );
        }

        let step = match driver.next_step(remaining).await {
            Ok(s) => s,
            Err(msg) => {
                driver.abort().await;
                sandbox.settle().await;
                outcome.audit.extend(sandbox.drain_audit(None));
                if Instant::now() >= deadline {
                    outcome.timed_out = true;
                    return finish_codemode_result(ToolResult::error(timeout_message), taint);
                }
                return finish_codemode_result(
                    ToolFailure::execution_failed(format!("vbash: {msg}"), true).into_tool_result(),
                    taint,
                );
            }
        };

        match step {
            VbashStep::Complete(resp) => {
                sandbox.settle().await;
                outcome.audit.extend(sandbox.drain_audit(None));
                return finalize_response(registry, resp, parsed.pipeline.as_ref(), taint);
            }
            VbashStep::Call { name, arguments } => {
                let inner_res = if name == "vbash" || name == "codemode" {
                    if budget.calls >= crate::tools::codemode::MAX_CALLS {
                        ToolFailure::precondition(
                            format!(
                                "vbash inner tool-call budget exhausted (max {})",
                                crate::tools::codemode::MAX_CALLS
                            ),
                            "Batch fewer tool calls or process data inside `/scratch` with `jq` / `from` / `to`.",
                        )
                        .into_tool_result()
                    } else {
                        budget.calls += 1;
                        ToolFailure::not_granted(
                            format!("tool '{name}' is not available inside vbash"),
                            Some("Inspect the available tool commands in the vbash schema.".into()),
                        )
                        .into_tool_result()
                    }
                } else {
                    dispatch_codemode_inner_call(
                        outer,
                        &scope,
                        &name,
                        arguments,
                        sandbox,
                        registry,
                        esc,
                        deadline,
                        timeout_message,
                        outcome,
                        depth,
                        budget,
                        &mut taint,
                    )
                    .await
                };
                if outcome.terminated.is_some() {
                    driver.abort().await;
                    return finish_codemode_result(inner_res, taint);
                }
                if let Err(msg) = driver.send_reply(format_codemode_result(&inner_res)).await {
                    driver.abort().await;
                    return finish_codemode_result(
                        ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                            .into_tool_result(),
                        taint,
                    );
                }
            }
            VbashStep::Batch { calls } => {
                if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
                    let err_res = if budget.calls >= crate::tools::codemode::MAX_CALLS {
                        ToolFailure::precondition(
                            format!(
                                "vbash inner tool-call budget exhausted (max {})",
                                crate::tools::codemode::MAX_CALLS
                            ),
                            "Batch fewer tool calls or process data inside `/scratch` with `jq` / `from` / `to`.",
                        )
                        .into_tool_result()
                    } else {
                        budget.calls += 1;
                        ToolFailure::invalid_args(
                            "bee_batch",
                            format!("batch must contain 1..={MAX_BATCH_CALLS} tool calls"),
                        )
                        .into_tool_result()
                    };
                    if let Err(msg) = driver
                        .send_reply(serde_json::Value::Array(vec![format_codemode_result(
                            &err_res,
                        )]))
                        .await
                    {
                        driver.abort().await;
                        return finish_codemode_result(
                            ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                                .into_tool_result(),
                            taint,
                        );
                    }
                    continue;
                }
                let mut results = Vec::with_capacity(calls.len());
                let mut i = 0usize;
                while i < calls.len() {
                    let remaining_budget =
                        crate::tools::codemode::MAX_CALLS.saturating_sub(budget.calls) as usize;
                    let par_run = if remaining_budget >= 2
                        && calls[i].name != "vbash"
                        && calls[i].name != "codemode"
                        && is_codemode_batch_parallel_eligible(registry, &scope, &calls[i].name)
                    {
                        calls[i..]
                            .iter()
                            .take_while(|p| {
                                p.name != "vbash"
                                    && p.name != "codemode"
                                    && is_codemode_batch_parallel_eligible(
                                        registry, &scope, &p.name,
                                    )
                            })
                            .count()
                            .min(MAX_PARALLEL_TOOLS)
                            .min(remaining_budget)
                    } else {
                        0
                    };

                    if par_run >= 2 {
                        let mut batch_calls = Vec::with_capacity(par_run);
                        for proposed in &calls[i..i + par_run] {
                            budget.calls += 1;
                            batch_calls.push(ToolCall {
                                id: format!("{}/d{depth}-c{}", outer.call_id, budget.calls),
                                name: proposed.name.clone(),
                                arguments: proposed.arguments.clone(),
                                signature: None,
                            });
                        }
                        let reborrowed_esc = esc.as_mut().map(|e| Escalation {
                            config: e.config,
                            active: &mut *e.active,
                            lease_turn: e.lease_turn,
                        });
                        let batch_outcomes = run_parallel_batch_from(
                            BatchInput {
                                calls: &batch_calls,
                                turn: outer.turn,
                                origin: outer.origin.clone(),
                                timeout: TimeoutPolicy::Deadline(deadline),
                            },
                            sandbox,
                            registry,
                            reborrowed_esc,
                            Some(timeout_message),
                        )
                        .await;
                        let ran = batch_outcomes.len();
                        for inner_outcome in batch_outcomes {
                            let inner_res =
                                merge_codemode_inner_outcome(outcome, inner_outcome, &mut taint);
                            if outcome.terminated.is_some() {
                                driver.abort().await;
                                return finish_codemode_result(inner_res, taint);
                            }
                            results.push(format_codemode_result(&inner_res));
                        }
                        if ran < par_run {
                            if outcome.timed_out && Instant::now() >= deadline {
                                driver.abort().await;
                                return finish_codemode_result(
                                    ToolResult::error(timeout_message),
                                    taint,
                                );
                            }
                            let fallback_msg = if outcome.timed_out {
                                timeout_message
                            } else {
                                "batch call skipped after earlier batch stop"
                            };
                            for _ in ran..par_run {
                                results
                                    .push(format_codemode_result(&ToolResult::error(fallback_msg)));
                            }
                        }
                        i += par_run;
                        continue;
                    }

                    let proposed = &calls[i];
                    let inner_res = if proposed.name == "vbash" || proposed.name == "codemode" {
                        if budget.calls >= crate::tools::codemode::MAX_CALLS {
                            ToolFailure::precondition(
                                format!(
                                    "vbash inner tool-call budget exhausted (max {})",
                                    crate::tools::codemode::MAX_CALLS
                                ),
                                "Batch fewer tool calls or process data inside `/scratch` with `jq` / `from` / `to`.",
                            )
                            .into_tool_result()
                        } else {
                            budget.calls += 1;
                            ToolFailure::not_granted(
                                format!("tool '{}' is not available inside vbash", proposed.name),
                                Some(
                                    "Inspect the available tool commands in the vbash schema."
                                        .into(),
                                ),
                            )
                            .into_tool_result()
                        }
                    } else {
                        dispatch_codemode_inner_call(
                            outer,
                            &scope,
                            &proposed.name,
                            proposed.arguments.clone(),
                            sandbox,
                            registry,
                            esc,
                            deadline,
                            timeout_message,
                            outcome,
                            depth,
                            budget,
                            &mut taint,
                        )
                        .await
                    };
                    if outcome.terminated.is_some() {
                        driver.abort().await;
                        return finish_codemode_result(inner_res, taint);
                    }
                    results.push(format_codemode_result(&inner_res));
                    i += 1;
                }
                if let Err(msg) = driver.send_reply(serde_json::Value::Array(results)).await {
                    driver.abort().await;
                    return finish_codemode_result(
                        ToolFailure::execution_failed(format!("vbash: {msg}"), true)
                            .into_tool_result(),
                        taint,
                    );
                }
            }
        }
    }
}

fn merge_codemode_inner_outcome(
    outcome: &mut CallOutcome,
    inner_outcome: CallOutcome,
    taint: &mut crate::provider::Provenance,
) -> ToolResult {
    outcome.audit.extend(inner_outcome.audit);
    outcome
        .denied_attempt_audit
        .extend(inner_outcome.denied_attempt_audit);
    outcome.proxy_audit.extend(inner_outcome.proxy_audit);
    outcome.proxy_events.extend(inner_outcome.proxy_events);
    outcome
        .denied_attempt_proxy_events
        .extend(inner_outcome.denied_attempt_proxy_events);
    outcome.escalations.extend(inner_outcome.escalations);
    if inner_outcome.timed_out {
        outcome.timed_out = true;
    }
    if let Some(reason) = inner_outcome.terminated {
        outcome.terminated = Some(reason);
    }
    crate::tools::codemode::merge_provenance(taint, &inner_outcome.result.provenance);
    inner_outcome.result
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_codemode_inner_call<'e>(
    outer: &CodemodeCallMeta,
    scope: &crate::tools::codemode::Scope,
    name: &str,
    arguments: serde_json::Value,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    esc: &mut Option<Escalation<'e>>,
    deadline: Instant,
    timeout_message: &str,
    outcome: &mut CallOutcome,
    depth: usize,
    budget: &mut crate::tools::codemode::InMemoryBudget,
    taint: &mut crate::provider::Provenance,
) -> ToolResult {
    use crate::tools::codemode::MAX_CALLS;
    use crate::tools::runtime::ToolFailure;

    if budget.calls >= MAX_CALLS {
        return ToolFailure::precondition(
            format!("codemode inner tool-call budget exhausted (max {MAX_CALLS})"),
            "Narrow the script scope or batch fewer calls.",
        )
        .into_tool_result();
    }
    budget.calls += 1;

    if !scope.allows(registry, name) {
        return scope.not_allowed(name).into_tool_result();
    }

    let inner_call = ToolCall {
        id: format!("{}/d{depth}-c{}", outer.call_id, budget.calls),
        name: name.to_string(),
        arguments,
        signature: None,
    };
    let mut inner_outcome = stopped(timeout_message.to_string(), false, false);
    let inner_input = CallInput {
        call: &inner_call,
        turn: outer.turn,
        origin: outer.origin.clone(),
        timeout: outer.timeout,
    };
    let reborrowed_esc = esc.as_mut().map(|e| Escalation {
        config: e.config,
        active: &mut *e.active,
        lease_turn: e.lease_turn,
    });
    run_call_inner_scoped(
        inner_input,
        sandbox,
        registry,
        reborrowed_esc,
        None,
        None,
        deadline,
        timeout_message,
        &mut inner_outcome,
        Some(Nested { budget, depth }),
    )
    .await;

    merge_codemode_inner_outcome(outcome, inner_outcome, taint)
}

/// Time left before `deadline`.
fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// One attempt under what is left of the call's time. `true` when it hit the limit.
async fn attempt(
    tc: &ToolCall,
    sandbox: &Sandbox,
    registry: &ToolRegistry,
    deadline: Instant,
    timeout_message: &str,
    sink: Option<&ToolOutputSink<'_>>,
) -> (ToolResult, bool) {
    if Instant::now() >= deadline {
        return (ToolResult::error(timeout_message), true);
    }
    match tokio::time::timeout_at(
        deadline.into(),
        registry.execute_delegable_streaming(tc, sandbox, sink),
    )
    .await
    {
        Ok(r) => (r, false),
        Err(_) => (ToolResult::error(timeout_message), true),
    }
}

/// The first denial in a drained tool-scope audit, as `(op, target, access)`; `access` is what a
/// denied open asked for (`read`/`write`), `None` when the kernel did not say.
pub(crate) fn first_denial(audit: &[AuditEvent]) -> Option<(String, String, Option<String>)> {
    audit
        .iter()
        .find(|e| e.decision == "denied")
        .map(|e| (e.op.clone(), e.target.clone(), e.access.clone()))
}

/// Run the widen cycle for `delta` from `origin`, recording it under `trigger`.
async fn widen(
    e: &mut Escalation<'_>,
    trigger: Trigger,
    origin: GrantOrigin,
    delta: crate::grants::GrantDelta,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> EscalationRecord {
    let outcome = escalate(
        e.active,
        origin,
        delta,
        e.config.default_ttl,
        e.lease_turn,
        &e.config.operator,
        sandbox,
        registry,
    )
    .await;
    EscalationRecord { trigger, outcome }
}

/// What the hooks decided before a call.
pub(crate) enum Before {
    /// Run it — after the proactive widen cycle, if a hook proposed one.
    Run(Option<EscalationRecord>),
    /// Do not run it.
    Refused(String),
    Stopped(String),
}

/// Dispatch `BeforeToolCall`: a refusal stops the call (FR-031, and outranks any proposed grant —
/// FR-034); a proposed grant runs the proactive widen cycle (007 US2).
pub(crate) async fn before_call(
    e: &mut Escalation<'_>,
    tc: &ToolCall,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> Before {
    let d = crate::hooks::dispatch_bounded(
        &e.config.hooks,
        &StepEvent::BeforeToolCall(tc),
        e.config.operator.timeout(),
    )
    .await;
    if let Some(reason) = d.terminate {
        return Before::Stopped(reason);
    }
    if d.refresh_tools {
        return Before::Stopped("tool refresh is only valid at turn start".into());
    }
    if let Err(reason) =
        crate::grants::escalate::release_leases(&d.deescalate, e.active, sandbox, registry).await
    {
        return Before::Stopped(reason);
    }
    if let Some(reason) = d.deny {
        return Before::Refused(reason);
    }
    let Some(delta) = d.escalate else {
        return Before::Run(None);
    };
    // A subprocess plugin asks for its own `requires`; anything else proposing a grant before a
    // call is a skill's.
    let origin = if registry.plugin(&tc.name).is_some_and(|p| !p.is_script()) {
        GrantOrigin::PluginRequires {
            plugin: tc.name.clone(),
        }
    } else {
        GrantOrigin::SkillRequires {
            skill: tc
                .arguments
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("skill")
                .to_string(),
        }
    };
    Before::Run(Some(
        widen(e, Trigger::Proactive, origin, delta, sandbox, registry).await,
    ))
}

/// The reactive step (007 US1): dispatch `KernelDenial` for the first denial; on a proposed grant
/// scoped to the denied resource, widen.
pub(crate) async fn reactive(
    e: &mut Escalation<'_>,
    op: &str,
    target: &str,
    access: Option<&str>,
    tc: &ToolCall,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> Result<Option<EscalationRecord>, String> {
    let ev = StepEvent::KernelDenial {
        op,
        target,
        access,
        call: tc,
    };
    let d = crate::hooks::dispatch_bounded(&e.config.hooks, &ev, e.config.operator.timeout()).await;
    if let Some(reason) = d.terminate {
        return Err(reason);
    }
    if d.refresh_tools {
        return Err("tool refresh is only valid at turn start".into());
    }
    crate::grants::escalate::release_leases(&d.deescalate, e.active, sandbox, registry).await?;
    let Some(delta) = d.escalate else {
        return Ok(None);
    };
    Ok(Some(
        widen(
            e,
            Trigger::KernelDenial {
                op: op.to_string(),
                target: target.to_string(),
            },
            GrantOrigin::ReactiveDenial {
                op: op.to_string(),
                target: target.to_string(),
            },
            delta,
            sandbox,
            registry,
        )
        .await,
    ))
}

/// The proxy-refusal step (019 US3): dispatch `ProxyRefusal` for the first out-of-scope or
/// method refusal; on a proposed grant, widen by exactly that `host:port` or that method
/// (harness-factory 09).
#[cfg(feature = "intercept")]
async fn proxy_refusal(
    e: &mut Escalation<'_>,
    events: &[ProxyEvent],
    tc: &ToolCall,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
) -> Result<Option<EscalationRecord>, String> {
    let Some(ev) = events.iter().find(|e| e.is_widenable_refusal()) else {
        return Ok(None);
    };
    let method = ev.refused_method();
    // Only a method the policy could hold exactly as it went on the wire is put to the operator: a
    // non-token or a lower-case spelling (`get` is not `GET`) has nothing grantable — granting its
    // upper-case form would not let it through — so it stays refused without a prompt.
    if ev.kind == crate::proxy_event::ProxyEventKind::RefusedMethod
        && !method.is_some_and(|m| {
            bee_core::HttpMethod::try_from(m.to_string()).is_ok_and(|h| h.as_str() == m)
        })
    {
        return Ok(None);
    }
    let step = StepEvent::ProxyRefusal {
        host: &ev.host,
        port: ev.port,
        method,
        call: tc,
    };
    let d =
        crate::hooks::dispatch_bounded(&e.config.hooks, &step, e.config.operator.timeout()).await;
    if let Some(reason) = d.terminate {
        return Err(reason);
    }
    if d.refresh_tools {
        return Err("tool refresh is only valid at turn start".into());
    }
    crate::grants::escalate::release_leases(&d.deescalate, e.active, sandbox, registry).await?;
    let Some(delta) = d.escalate else {
        return Ok(None);
    };
    let (trigger, origin) = match method {
        Some(m) => (
            Trigger::ProxyMethodRefusal {
                method: m.to_string(),
                host: ev.host.clone(),
                port: ev.port,
            },
            GrantOrigin::ProxyMethodRefusal {
                method: m.to_string(),
                host: ev.host.clone(),
                port: ev.port,
                call: tc.id.clone(),
            },
        ),
        None => (
            Trigger::ProxyRefusal {
                host: ev.host.clone(),
                port: ev.port,
            },
            GrantOrigin::ProxyRefusal {
                host: ev.host.clone(),
                port: ev.port,
                call: tc.id.clone(),
            },
        ),
    };
    Ok(Some(
        widen(e, trigger, origin, delta, sandbox, registry).await,
    ))
}

/// `run_call`'s future must be `Send`: the concurrent runner spawns the episode loop (R2).
#[allow(dead_code)]
fn _assert_send<'a>(
    input: CallInput<'a>,
    sandbox: &'a mut Sandbox,
    registry: &'a mut ToolRegistry,
    esc: Option<Escalation<'a>>,
) {
    fn send<T: Send>(_: T) {}
    send(run_call(input, sandbox, registry, esc));
}

/// And with a delegator: a delegation runs a whole child loop inside the call.
#[allow(dead_code)]
fn _assert_send_delegating<'a>(
    input: CallInput<'a>,
    sandbox: &'a mut Sandbox,
    registry: &'a mut ToolRegistry,
    delegator: &'a crate::delegate::Delegator<'a>,
) {
    fn send<T: Send>(_: T) {}
    send(run_call_with(
        input,
        sandbox,
        registry,
        None,
        Some(delegator),
    ));
}

#[allow(dead_code)]
fn _assert_send_parallel<'a>(
    input: BatchInput<'a>,
    sandbox: &'a mut Sandbox,
    registry: &'a mut ToolRegistry,
    esc: Option<Escalation<'a>>,
) {
    fn send<T: Send>(_: T) {}
    send(run_parallel_batch(input, sandbox, registry, esc));
}

#[allow(dead_code)]
fn _assert_send_streaming<'a>(
    input: CallInput<'a>,
    sandbox: &'a mut Sandbox,
    registry: &'a mut ToolRegistry,
    esc: Option<Escalation<'a>>,
    sink: Option<&'a ToolOutputSink<'a>>,
) {
    fn send<T: Send>(_: T) {}
    send(run_call_with_sink(
        input, sandbox, registry, esc, None, sink,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ToolSchema;
    use crate::tools::Tool;

    /// A parallel-safe tool that never answers within any test's limit.
    struct Stall;

    #[async_trait::async_trait]
    impl Tool for Stall {
        fn name(&self) -> &'static str {
            "stall_read"
        }
        fn is_parallel_safe(&self) -> bool {
            true
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: "stall_read".into(),
                description: String::new(),
                parameters: serde_json::json!({ "type": "object" }),
            }
        }
        async fn call(&self, _arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
            tokio::time::sleep(Duration::from_secs(30)).await;
            ToolResult::ok("late")
        }
    }

    fn stalls() -> Vec<ToolCall> {
        ["a", "b"]
            .iter()
            .map(|id| ToolCall {
                id: (*id).into(),
                name: "stall_read".into(),
                arguments: serde_json::json!({}),
                signature: None,
            })
            .collect()
    }

    /// A batch a codemode script issued is always handed an absolute deadline, whatever limit
    /// produced it (the REPL's per-call timeout, a plugin's `timeout_secs`). Its timed-out calls
    /// must carry that limit's message, as the serial inner-call path does, not blame the
    /// episode's wall clock.
    #[tokio::test]
    async fn a_script_batch_times_out_with_the_scripts_own_message() {
        let mut registry = ToolRegistry::new();
        registry.insert(Box::new(Stall));
        let mut sandbox = Sandbox::host(vec![]);
        let calls = stalls();
        let input = || BatchInput {
            calls: &calls,
            turn: 1,
            origin: CallOrigin::Tool,
            timeout: TimeoutPolicy::Deadline(Instant::now() + Duration::from_millis(50)),
        };

        let outcomes = run_parallel_batch_from(
            input(),
            &mut sandbox,
            &mut registry,
            None,
            Some("tool timed out after 7s"),
        )
        .await;
        assert_eq!(outcomes.len(), 2);
        for outcome in &outcomes {
            assert!(outcome.timed_out);
            assert_eq!(outcome.result.content, "tool timed out after 7s");
        }

        // The model's own batch under the episode deadline keeps the episode's message.
        let outcomes = run_parallel_batch(input(), &mut sandbox, &mut registry, None).await;
        assert!(outcomes[0].timed_out);
        assert_eq!(
            outcomes[0].result.content,
            "tool aborted: episode wall-clock deadline reached"
        );
    }

    /// A tool that takes `timeout_secs` and sleeps `sleep_ms` before answering.
    struct SlowFetch;

    #[async_trait::async_trait]
    impl Tool for SlowFetch {
        fn name(&self) -> &'static str {
            "slow_fetch"
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: "slow_fetch".into(),
                description: String::new(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {"timeout_secs": {"type": "integer"}, "sleep_ms": {"type": "integer"}}
                }),
            }
        }
        fn call_timeout(&self, arguments: &serde_json::Value, base: Duration) -> Duration {
            crate::tools::git_push::network_timeout(arguments).unwrap_or(base)
        }
        async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
            let ms = arguments["sleep_ms"].as_u64().unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            ToolResult::ok("fetched")
        }
    }

    /// #203: a call's own `timeout_secs` outlasts the session's ordinary per-call limit, and a
    /// timeout tells the model how to ask for longer instead of a bare "timed out after 30s".
    #[tokio::test]
    async fn a_tool_s_own_timeout_outlasts_the_per_call_limit() {
        let mut registry = ToolRegistry::new();
        registry.insert(Box::new(SlowFetch));
        let mut sandbox = Sandbox::host(vec![]);
        let call = |args: serde_json::Value| ToolCall {
            id: "f".into(),
            name: "slow_fetch".into(),
            arguments: args,
            signature: None,
        };
        // The ordinary limit is 1s; the work takes 1.5s.
        let base = TimeoutPolicy::PerCall(Duration::from_secs(1));

        let short = call(serde_json::json!({"sleep_ms": 1500}));
        let out = run_call(
            CallInput {
                call: &short,
                turn: 1,
                origin: CallOrigin::Tool,
                timeout: base,
            },
            &mut sandbox,
            &mut registry,
            None,
        )
        .await;
        assert!(out.timed_out);
        assert_eq!(
            out.result.content,
            "tool timed out after 1s. If the work needed longer, call slow_fetch again with a \
             larger timeout_secs."
        );

        let longer = call(serde_json::json!({"sleep_ms": 1500, "timeout_secs": 5}));
        let out = run_call(
            CallInput {
                call: &longer,
                turn: 1,
                origin: CallOrigin::Tool,
                timeout: base,
            },
            &mut sandbox,
            &mut registry,
            None,
        )
        .await;
        assert!(!out.timed_out, "{}", out.result.content);
        assert_eq!(out.result.content, "fetched");

        // A shorter request never shortens the session's limit, and an episode deadline still wins.
        assert_eq!(
            registry.call_timeout(
                &call(serde_json::json!({"timeout_secs": 0})),
                Duration::from_secs(9)
            ),
            Duration::from_secs(9)
        );
    }

    #[test]
    fn git_fetch_and_push_take_a_clamped_timeout() {
        use crate::tools::git_push::{network_timeout, MAX_NETWORK_TIMEOUT_SECS};
        assert_eq!(network_timeout(&serde_json::json!({})), None);
        assert_eq!(
            network_timeout(&serde_json::json!({"timeout_secs": 300})),
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            network_timeout(&serde_json::json!({"timeout_secs": 999_999})),
            Some(Duration::from_secs(MAX_NETWORK_TIMEOUT_SECS))
        );
        let mut registry = ToolRegistry::new();
        registry.insert(Box::new(crate::tools::runtime::TypedToolAdapter(
            crate::tools::git_push::GitFetch,
        )));
        assert!(registry.takes_timeout_secs("git_fetch"));
        let fetch = ToolCall {
            id: "g".into(),
            name: "git_fetch".into(),
            arguments: serde_json::json!({"timeout_secs": 600}),
            signature: None,
        };
        assert_eq!(
            registry.call_timeout(&fetch, Duration::from_secs(30)),
            Duration::from_secs(600)
        );

        // job_wait promises "one long wait": the per-call limit outlasts the wait it asked for.
        registry.insert(Box::new(crate::tools::job::JobWait(Default::default())));
        let wait = ToolCall {
            id: "w".into(),
            name: "job_wait".into(),
            arguments: serde_json::json!({"id": "job-1", "timeout_secs": 1800}),
            signature: None,
        };
        assert_eq!(
            registry.call_timeout(&wait, Duration::from_secs(30)),
            Duration::from_secs(1805)
        );
    }
}
