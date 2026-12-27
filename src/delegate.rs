//! Delegation (018-subagent-scopes): run an operator-authored agent as a subagent, in its own kernel
//! scope, under a policy proven to be a subset of the delegating session's.
//!
//! The `task` tool only names an agent and a task ([`crate::tools::task`]); the call lifecycle
//! (`crate::call`) hands the request here, with what the delegating loop holds at that moment — its
//! active policy, its tool registry, its sandbox. In order, before anything runs:
//!
//! 1. the agent's tools must all be tools the session holds (FR-012);
//! 2. the child policy is `parent.derive(agent's request)` — **before any cgroup exists**, so an
//!    over-broad agent is refused with nothing to clean up (FR-009, FR-010);
//! 3. the child scope is created on the session's supervisor, flat beside the parent's
//!    ([`crate::supervisor`] on why never nested), and its events are routed to it alone;
//! 4. the child runs its own loop — its own conversation, the agent's body as instructions, `finish`
//!    to end — and its scope is torn down; a teardown failure makes the delegation `Failed` (FR-022).
//!
//! The parent receives a bounded report and never the child's individual calls (FR-027); the child's
//! whole record is attached to the parent's `task` call in the transcript.
//!
//! A session with no kernel scope still validates the derivation (FR-033) and then runs the child as
//! a host process, saying in the report and the record that nothing enforced its limits (FR-032).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::episode::{run_loop, LoopOptions, ProgressSink};
use crate::grants::escalate::{DenialEscalationHook, LoopEscalation, ProxyRefusalHook};
use crate::hooks::{LoopHook, StepEventKind};
use crate::provider::{Model, Provenance};
use crate::sandbox::Sandbox;
use crate::scenario::{Scenario, ScoringMode};
use crate::skills::{AgentIsolation, SkillRegistry};
use crate::tools::finish::FinishOutcome;
use crate::tools::{DelegationRequest, ToolRegistry, ToolResult};
use crate::transcript::{
    CutShortReason, DelegationOutcome, DelegationRecord, EpisodeStatus, EpisodeTranscript,
    RefusalReason,
};

/// Delegation depth a session allows by default: its subagents do not delegate further.
pub const DEFAULT_MAX_DEPTH: u32 = 1;
/// Subagents a session runs at once by default (US5).
pub const DEFAULT_MAX_CONCURRENT: u32 = 4;
/// What no configuration may exceed: recursion and fan-out multiply scopes and spend.
pub const HARD_MAX_DEPTH: u32 = 4;
pub const HARD_MAX_CONCURRENT: u32 = 16;

/// The `[delegation]` configuration table (018 US4): how deep and how wide a session may delegate.
/// Every key is optional; [`DelegationLimits::resolve`] supplies defaults and the hard caps.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationLimits {
    /// How many levels of subagent below the session (1: subagents do not delegate).
    pub max_depth: Option<u32>,
    /// How many subagents one turn may run at once.
    pub max_concurrent: Option<u32>,
    /// The most one subagent may spend on model calls, in USD — its own turns and its `ask_model`
    /// calls (impact-pivot 07). An agent definition's `max-spend-usd` may only lower it. `None`: no
    /// cap unless the agent definition sets one.
    #[serde(default)]
    pub max_spend_usd: Option<f64>,
}

impl DelegationLimits {
    /// `self` with `lower` applied as a ceiling-respecting layer: a key `lower` sets may only make
    /// the limit smaller. This is how a project configuration — untrusted input — is folded over the
    /// operator's: it can ask for less delegation, never more.
    pub fn narrowed_by(self, lower: DelegationLimits) -> DelegationLimits {
        let min = |a: Option<u32>, b: Option<u32>, default: u32| match (a, b) {
            (_, None) => a,
            (a, Some(b)) => Some(b.min(a.unwrap_or(default))),
        };
        DelegationLimits {
            max_depth: min(self.max_depth, lower.max_depth, DEFAULT_MAX_DEPTH),
            max_concurrent: min(
                self.max_concurrent,
                lower.max_concurrent,
                DEFAULT_MAX_CONCURRENT,
            ),
            max_spend_usd: lower_cap(self.max_spend_usd, lower.max_spend_usd),
        }
    }

    /// Validate that configured limits are semantically well-formed (finite, non-negative spend cap).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(cap) = self.max_spend_usd {
            if !cap.is_finite() || cap < 0.0 {
                return Err(format!(
                    "[delegation] max_spend_usd must be finite and non-negative (got {cap})"
                ));
            }
        }
        Ok(())
    }

    /// `(max_depth, max_concurrent)`, defaulted and clamped to the hard caps (and to at least 1).
    pub fn resolve(self) -> (u32, usize) {
        (
            self.max_depth
                .unwrap_or(DEFAULT_MAX_DEPTH)
                .clamp(1, HARD_MAX_DEPTH),
            self.max_concurrent
                .unwrap_or(DEFAULT_MAX_CONCURRENT)
                .clamp(1, HARD_MAX_CONCURRENT) as usize,
        )
    }
}

/// The lower of two optional spend caps; a cap is never removed by a layer that sets none or
/// supplies an invalid (negative or non-finite) value.
pub fn lower_cap(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    let valid = |v: Option<f64>| v.filter(|c| c.is_finite() && *c >= 0.0);
    match (valid(a), valid(b)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The session's shared budget (018 FR-023, research R8): one pool of model turns and one
/// deadline, drawn from by the session's loop and every subagent's. A child never gets a fresh
/// allocation, so delegating cannot make a session outspend the budget it started with (SC-005).
#[derive(Debug, Clone)]
pub struct Budget {
    turns: Arc<AtomicU32>,
    /// The shared wall clock. Every loop in the tree stops at it.
    pub deadline: Instant,
}

impl Budget {
    pub fn new(turns: u32, deadline: Instant) -> Self {
        Budget {
            turns: Arc::new(AtomicU32::new(turns)),
            deadline,
        }
    }

    /// Spend one model turn. `false` when none are left — and then nothing is spent.
    pub fn take_turn(&self) -> bool {
        let mut n = self.turns.load(Ordering::SeqCst);
        loop {
            let Some(left) = n.checked_sub(1) else {
                return false;
            };
            match self
                .turns
                .compare_exchange_weak(n, left, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
    }

    pub fn turns_left(&self) -> u32 {
        self.turns.load(Ordering::SeqCst)
    }
}

/// The operator's `[accounts]` table (harness-factory 05): named credential sets, each a path the
/// operator keeps its sign-in material under. An agent that declares `account: <name>` is denied
/// every other entry's path, so a replayer using the second account cannot read the first's.
pub type Accounts = BTreeMap<String, PathBuf>;

/// A progress sink that can be shared with a child loop.
pub type SharedProgress = Arc<dyn Fn(&str) + Send + Sync>;

/// A loop's delegation settings, carried in [`LoopOptions`]. Present only when the session holds
/// the `task` tool.
#[derive(Clone)]
pub struct Delegation {
    /// The session's discovered agent definitions.
    pub agents: Arc<SkillRegistry>,
    /// The depth of the loop holding this: 0 for the session itself.
    pub depth: u32,
    pub max_depth: u32,
    /// How many `task` calls of one turn run their subagents together (US5).
    pub max_concurrent: usize,
    /// The session's shared budget, when it has one; every child draws from the same.
    pub budget: Option<Budget>,
    /// Where delegation lines and the child's own progress go, indented by depth.
    pub progress: Option<SharedProgress>,
    /// Credential variables the operator passes to every harness subagent from bee's own
    /// environment (`[acp] harness_env_passthrough`, 026). Never from an agent definition.
    pub harness_env: Vec<String>,
    /// Named secondary models from operator `[providers.<alias>]`, selectable by `Agent::model`.
    pub models: BTreeMap<String, Arc<dyn Model>>,
    /// The operator's cap on one subagent's spend (`[delegation] max_spend_usd`).
    pub max_spend_usd: Option<f64>,
    /// The operator's `[accounts]`: what an agent's `account:` names, and what the others deny.
    pub accounts: Accounts,
    /// True only when the parent session explicitly ran in unscoped `--host` mode with no policy.
    /// Allows delegating subagents without failing attenuation against a synthetic empty policy,
    /// while still enforcing tool-surface containment, depth/turn/spend limits, and emitting the
    /// honest `UNENFORCED` notice.
    pub unscoped_host: bool,
}

impl Delegation {
    /// Settings for a session over `agents`.
    pub fn new(agents: Arc<SkillRegistry>, progress: Option<SharedProgress>) -> Self {
        let (max_depth, max_concurrent) = DelegationLimits::default().resolve();
        Delegation {
            agents,
            depth: 0,
            max_depth,
            max_concurrent,
            budget: None,
            progress,
            harness_env: Vec::new(),
            models: BTreeMap::new(),
            max_spend_usd: None,
            accounts: Accounts::new(),
            unscoped_host: false,
        }
    }

    /// Mark this delegation as belonging to an explicit unscoped `--host` session (no parent policy).
    pub fn with_unscoped_host(mut self, unscoped_host: bool) -> Self {
        self.unscoped_host = unscoped_host;
        self
    }

    /// These settings offering the operator's `[accounts]` to agents that declare one.
    pub fn with_accounts(mut self, accounts: Accounts) -> Self {
        self.accounts = accounts;
        self
    }

    /// These settings passing `keys` to every harness subagent, valued from bee's environment.
    pub fn with_harness_env(mut self, keys: Vec<String>) -> Self {
        self.harness_env = keys;
        self
    }

    /// These settings offering named `[providers.<alias>]` models to subagents that request one.
    pub fn with_models(mut self, models: BTreeMap<String, Arc<dyn Model>>) -> Self {
        self.models = models;
        self
    }

    /// These settings under `limits` (the `[delegation]` table).
    pub fn with_limits(mut self, limits: DelegationLimits) -> Self {
        (self.max_depth, self.max_concurrent) = limits.resolve();
        self.max_spend_usd = limits.max_spend_usd.filter(|c| c.is_finite() && *c >= 0.0);
        self
    }

    /// These settings drawing from `budget`.
    pub fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    fn emit(&self, line: &str) {
        if let Some(p) = &self.progress {
            p(&format!("{}{line}", "  ".repeat(self.depth as usize + 1)));
        }
    }
}

/// What a loop lends the call lifecycle so it can fulfil a `task` call: the settings, and the
/// default model a child uses when its agent definition names no `[providers.<alias>]` profile.
pub struct Delegator<'a> {
    pub config: &'a Delegation,
    pub model: &'a dyn Model,
    /// Leave a delegation on the call's outcome instead of running it, so the loop can run several
    /// together (US5). Set only by a loop that will resolve them.
    pub defer: bool,
    /// The delegating loop's escalation, when it has one: a child escalates through the same
    /// operator, bounded by what the parent holds at spawn (US7).
    pub escalation: Option<&'a LoopEscalation>,
    /// The delegating loop's `[breaker]` configuration, inherited by subagents so delegated loops
    /// keep the operator's trouble/spend bounds instead of resetting to defaults.
    pub breaker: Option<&'a crate::breaker::BreakerConfig>,
    /// Parent spend caps (e.g. workflow/outer cap and the parent loop's circuit-breaker dollar
    /// backstop) chained into every subagent so delegated calls count toward and respect them.
    pub parent_spends: Vec<crate::spend::SpendCap>,
    /// The delegating loop's context settings. A child on the same model keeps all of them.
    pub context: crate::context::ContextInputs,
}

impl<'a> Delegator<'a> {
    pub fn new(config: &'a Delegation, model: &'a dyn Model) -> Self {
        Delegator {
            config,
            model,
            defer: false,
            escalation: None,
            breaker: None,
            parent_spends: Vec::new(),
            context: crate::context::ContextInputs::default(),
        }
    }

    /// This delegator, propagating the parent loop's `[context]` settings to subagents.
    pub fn with_context(mut self, context: crate::context::ContextInputs) -> Self {
        self.context = context;
        self
    }

    /// The context settings for a child: the parent's, less what describes the parent's model when
    /// the child runs on another one.
    fn child_context(&self, own_model: bool) -> crate::context::ContextInputs {
        let mut context = self.context;
        if own_model {
            context.config.window_tokens = None;
            context.provider_window = None;
            context.max_tokens = None;
        }
        context
    }

    /// This delegator, lending its children the delegating loop's escalation (US7).
    pub fn with_escalation(mut self, escalation: Option<&'a LoopEscalation>) -> Self {
        self.escalation = escalation;
        self
    }

    /// This delegator, propagating the parent loop's `[breaker]` settings to subagents.
    pub fn with_breaker(mut self, breaker: Option<&'a crate::breaker::BreakerConfig>) -> Self {
        self.breaker = breaker;
        self
    }

    /// Chain a parent [`crate::spend::SpendCap`] onto every subagent run through this delegator.
    pub fn with_spend(mut self, spend: Option<crate::spend::SpendCap>) -> Self {
        if let Some(cap) = spend {
            if !self
                .parent_spends
                .iter()
                .any(|existing| existing.same(&cap))
            {
                self.parent_spends.push(cap);
            }
        }
        self
    }

    /// This delegator, deferring (or not).
    pub fn deferring(&self, defer: bool) -> Delegator<'a> {
        Delegator {
            config: self.config,
            model: self.model,
            defer,
            escalation: self.escalation,
            breaker: self.breaker,
            parent_spends: self.parent_spends.clone(),
            context: self.context,
        }
    }
}

/// Collect every distinct ancestor [`crate::spend::SpendCap`] active on the parent loop and
/// registry, deduplicated by pointer identity so no ancestor is ever double-charged.
fn parent_spend_caps(parent: &ParentView<'_>, d: &Delegator<'_>) -> Vec<crate::spend::SpendCap> {
    let mut caps = Vec::new();
    if let Some(cap) = parent.registry.deps().spend.clone() {
        caps.push(cap);
    }
    for cap in &d.parent_spends {
        if !caps.iter().any(|existing| existing.same(cap)) {
            caps.push(cap.clone());
        }
    }
    caps
}

/// Derive the child's [`crate::spend::SpendCap`] from all active parent caps plus the child's own
/// `[delegation] max_spend_usd` / `agent.max_spend_usd` bound.
fn derive_child_spend(
    mut parent_caps: Vec<crate::spend::SpendCap>,
    own_cap: Option<f64>,
) -> Option<crate::spend::SpendCap> {
    match (parent_caps.len(), own_cap) {
        (0, None) => None,
        (0, Some(cap)) => Some(crate::spend::SpendCap::new(cap)),
        (1, None) => parent_caps.pop(),
        (_, Some(cap)) => Some(crate::spend::SpendCap::child_of_all(parent_caps, cap)),
        (_, None) => {
            let tightest = parent_caps
                .iter()
                .map(crate::spend::SpendCap::cap_usd)
                .fold(f64::INFINITY, f64::min);
            Some(crate::spend::SpendCap::child_of_all(parent_caps, tightest))
        }
    }
}

/// A delegation a call asked for and left for the loop to run (US5): the request, and the
/// delegating session's active policy when the call ran — what the child is derived from.
#[derive(Debug, Clone)]
pub struct PendingDelegation {
    pub request: Box<DelegationRequest>,
    /// The `task` call that asked for it: the delegation's id in the HTTP store (026 T051).
    pub call_id: String,
    pub policy: Option<bee_core::Policy>,
}

/// Run every pending delegation of one turn, at most `max_concurrent` at a time, and return each
/// result in the order given. Every child gets its own scope, so they cannot see one another, and
/// the supervisor routes each one's kernel events to it alone (US5 AS-1, AS-2).
pub async fn run_all<'a>(
    d: &'a Delegator<'a>,
    pending: &'a [PendingDelegation],
    registry: &'a ToolRegistry,
    sandbox: &'a Sandbox,
    deadline: Instant,
) -> Vec<Delegated> {
    use futures_util::StreamExt;
    // Built before the first await: a closure-mapped stream held across one makes the future's
    // `Send` bound unprovable (rustc's higher-ranked lifetime limitation).
    let futures: Vec<DelegationFuture<'a>> = pending
        .iter()
        .map(|p| {
            run(
                d,
                &p.request,
                ParentView {
                    policy: p.policy.as_ref(),
                    registry,
                    sandbox,
                    deadline,
                    call_id: &p.call_id,
                },
            )
        })
        .collect();
    futures_util::stream::iter(futures)
        .buffered(d.config.max_concurrent.max(1))
        .collect()
        .await
}

/// What the delegating loop holds when the `task` call returns.
pub struct ParentView<'a> {
    /// The session's active policy now — the child is bounded by what the parent holds *now*
    /// (US2 AS-4). `None`: the loop has no policy to derive from, and delegation is refused.
    pub policy: Option<&'a bee_core::Policy>,
    pub registry: &'a ToolRegistry,
    pub sandbox: &'a Sandbox,
    /// The parent call's wall-clock deadline; the child shares it.
    pub deadline: Instant,
    /// The parent's `task` call: the delegation's id wherever the child's records are attributed.
    pub call_id: &'a str,
}

/// A delegation's result: what replaces the `task` call's result, and the record attached to it.
pub struct Delegated {
    pub result: ToolResult,
    pub record: DelegationRecord,
}

/// The future of a delegation, boxed: a child runs a loop, which runs calls, which may delegate.
pub type DelegationFuture<'a> = Pin<Box<dyn Future<Output = Delegated> + Send + 'a>>;

/// Run `req` (see the module docs). Never panics on a bad request; every refusal names its cause.
pub fn run<'a>(
    d: &'a Delegator<'a>,
    req: &'a DelegationRequest,
    parent: ParentView<'a>,
) -> DelegationFuture<'a> {
    Box::pin(run_inner(d, req, parent))
}

async fn run_inner(
    d: &Delegator<'_>,
    req: &DelegationRequest,
    parent: ParentView<'_>,
) -> Delegated {
    let cfg = d.config;
    let depth = cfg.depth + 1;
    let refuse = |reason: RefusalReason| refused(&req.agent, depth, reason);

    let Some(agent) = cfg.agents.agent(&req.agent) else {
        return refuse(RefusalReason::UnknownAgent {
            name: req.agent.clone(),
        });
    };
    // harness-factory 05: a reviewer's task is a path and evidence ids. A longer prompt is where the
    // delegating model's own instructions would ride in, so it is refused, never cut.
    if let Some(max_bytes) = agent.max_task_bytes {
        if req.prompt.len() > max_bytes {
            return refuse(RefusalReason::TaskTooLong {
                bytes: req.prompt.len(),
                max_bytes,
            });
        }
    }
    // FR-025, the loop's half: the tool is also left out of a child at the limit (R10).
    if cfg.depth >= cfg.max_depth {
        return refuse(RefusalReason::DepthExceeded {
            max_depth: cfg.max_depth,
        });
    }
    let unscoped_host = cfg.unscoped_host && matches!(parent.sandbox, Sandbox::Host(_));
    let parent_policy_opt = parent.policy;
    if !unscoped_host && parent_policy_opt.is_none() {
        return refuse(RefusalReason::Unavailable {
            detail: "this loop has no session policy to derive a subagent's from".into(),
        });
    }
    // Defense in depth: untrusted project-local agent definitions can never run external ACP
    // harnesses, select operator credential `[accounts]`, or pick secondary `[providers]` profiles.
    if agent.source == crate::skills::SkillSource::Project {
        if matches!(agent.runtime, crate::skills::AgentRuntime::Acp { .. }) {
            return refuse(RefusalReason::Unavailable {
                detail: format!(
                    "project-local agent '{}' cannot declare runtime.acp (external harnesses are \
                     operator-only)",
                    agent.name
                ),
            });
        }
        if agent.account.is_some() {
            return refuse(RefusalReason::Unavailable {
                detail: format!(
                    "project-local agent '{}' cannot select operator [accounts]",
                    agent.name
                ),
            });
        }
        if agent.model.is_some() {
            return refuse(RefusalReason::Unavailable {
                detail: format!(
                    "project-local agent '{}' cannot select operator [providers] model profiles",
                    agent.name
                ),
            });
        }
        if agent.isolation == AgentIsolation::Worktree {
            return refuse(RefusalReason::Unavailable {
                detail: format!(
                    "project-local agent '{}' cannot request isolation: worktree (host-side git \
                     worktree setup is operator-only)",
                    agent.name
                ),
            });
        }
    }
    // 026: an external harness is a different child — not a loop of bee's.
    if let crate::skills::AgentRuntime::Acp { .. } = &agent.runtime {
        let Some(parent_policy) = parent_policy_opt else {
            return refuse(RefusalReason::Unavailable {
                detail: "external ACP harness subagents require a session policy".into(),
            });
        };
        return harness(d, req, parent, agent, parent_policy, depth).await;
    }
    let child_model: &dyn Model = match &agent.model {
        Some(alias) => match cfg.models.get(alias) {
            Some(m) => m.as_ref(),
            None => {
                return refuse(RefusalReason::Unavailable {
                    detail: format!(
                        "agent '{}' requests model profile '{alias}', which is not configured in \
                         [providers]",
                        agent.name
                    ),
                })
            }
        },
        None => d.model,
    };
    // FR-012: every tool the agent names must be one the session holds — checked before anything
    // is built, by name.
    let child_may_delegate = depth < cfg.max_depth;
    for tool in &agent.tools {
        if tool == "task" && !child_may_delegate {
            continue;
        }
        if !parent.registry.contains(tool) || parent.registry.mcp_server(tool).is_some() {
            return refuse(RefusalReason::ToolNotHeld { tool: tool.clone() });
        }
    }
    // FR-009/FR-010: the child's policy is proven ⊆ the parent's before any scope exists.
    // In an explicit unscoped `--host` session (no parent policy), the operator opted out of a
    // kernel policy, so skip attenuation against the synthetic empty policy while still preserving
    // tool-surface containment, account validation, budgets, and the UNENFORCED warning.
    let (mut derived, mut escalation_ceiling) = if unscoped_host {
        let req_policy = agent.requested_policy();
        (req_policy.clone(), req_policy)
    } else {
        let parent_policy = parent_policy_opt.expect("checked above");
        // Compared as the paths the child's scope compiles (`child_sandbox`), so an agent that
        // spells a path the parent denies in full is refused like one that uses the token.
        let resolver = match child_resolver(child_policy_root(parent.sandbox, None).as_deref()) {
            Ok(r) => r,
            Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
        };
        let derived = match parent_policy.derive(&resolver, agent.requested_policy()) {
            Ok(p) => p,
            Err(e) => {
                return refuse(RefusalReason::OverGrant {
                    detail: e.to_string(),
                })
            }
        };
        (derived, parent_policy.clone())
    };
    // harness-factory 05: an agent on its own account is denied every other one — in its policy,
    // and in the ceiling it may widen to, so no denial can be escalated back into the first account.
    let account_path = match apply_account(&cfg.accounts, agent, &mut derived)
        .and_then(|p| apply_account(&cfg.accounts, agent, &mut escalation_ceiling).map(|_| p))
    {
        Ok(p) => p,
        Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
    };
    let instructions = match agent.body() {
        Ok(b) => b,
        Err(e) => {
            return failed(
                &req.agent,
                depth,
                String::new(),
                false,
                format!("could not read the agent's instructions: {e}"),
            )
        }
    };
    let deadline = match &cfg.budget {
        Some(b) => parent.deadline.min(b.deadline),
        None => parent.deadline,
    };
    if Instant::now() >= deadline {
        return cut_short(
            &req.agent,
            depth,
            CutShortReason::Deadline,
            "CUT SHORT: the session's shared deadline has already elapsed before starting the subagent.",
        );
    }
    let parent_caps = parent_spend_caps(&parent, d);
    if let Some(detail) = parent_caps.iter().find_map(|s| s.exhausted()) {
        return cut_short(
            &req.agent,
            depth,
            CutShortReason::Spend,
            &format!("CUT SHORT: parent {detail}. The task was NOT started."),
        );
    }
    let worktree = match agent.isolation {
        AgentIsolation::Inherit => None,
        AgentIsolation::Worktree => match PreparedWorktree::create(parent.sandbox) {
            Ok(wt) => Some(wt),
            Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
        },
    };
    let child_policy = match &worktree {
        Some(wt) => match worktree_policy(&derived, &wt.parent_workdir, &wt.wt_path) {
            Ok(p) => p,
            Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
        },
        None => derived.clone(),
    };

    // The child's tools, built from the session's dependencies, recomputed for its policy. Never
    // the parent's proxy: a child that intercepts gets its own below, and until then (or without
    // one) its HTTP tools refuse rather than record as the parent (026 T058).
    // impact-pivot 07: the child's spend cap, shared by its loop and its `ask_model`. The agent
    // definition may only lower the operator's, and nested subagents chain to their parent's cap
    // (including the parent's circuit-breaker dollar backstop) so recursive delegation can never
    // multiply spend beyond an ancestor's ceiling.
    let own_cap = lower_cap(cfg.max_spend_usd, agent.max_spend_usd);
    let spend = derive_child_spend(parent_caps, own_cap);
    let mut deps = (**parent.registry.deps())
        .clone()
        .with_policy(&child_policy);
    deps.spend = spend.clone();
    // The child's background jobs are its own, killed before its scope goes.
    deps.jobs = Arc::default();
    // A child ends with its report, so there would be nothing left to wake.
    deps.wakeups = None;
    // hf-12: the pivot-test cap, counted by the child's `hunt_checkpoint`. An inherited cap is kept,
    // so a child cannot reset its own count by delegating again with a fresh one.
    #[cfg(feature = "source")]
    if deps.test_cap.is_none() {
        deps.test_cap = req
            .test_cap
            .as_ref()
            .map(|c| crate::hunt::TestCap::new(c.gap_id.clone(), c.max_tests));
    }
    #[cfg(feature = "source")]
    let task = test_cap_note(&req.prompt, deps.test_cap.as_ref());
    #[cfg(not(feature = "source"))]
    let task = req.prompt.clone();
    // The child never inherits the parent's unattenuated Wire runtime: if its attenuated policy
    // retains an active `[policy.wire]`, it gets its own `WireRuntime` bound to that policy (and
    // to its own kernel scope under BPF-LSM) below; otherwise `net_*` tools refuse fail-closed.
    #[cfg(feature = "wire")]
    let parent_wire = deps.wire.take();
    #[cfg(feature = "intercept")]
    let (proxies, parent_session) = (
        deps.child_proxies.clone(),
        deps.interceptor
            .take()
            .map(|i| i.session_id().to_string())
            .unwrap_or_default(),
    );
    #[cfg(not(feature = "intercept"))]
    let proxies: Option<Arc<std::convert::Infallible>> = None;
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    let mut tools: Vec<String> = Vec::new();
    for tool in &agent.tools {
        if tool == "task" && !child_may_delegate {
            continue;
        }
        if registry.register(tool).is_err() || !registry.contains(tool) {
            if let Some(wt) = worktree {
                wt.remove();
            }
            return refuse(RefusalReason::ToolNotHeld { tool: tool.clone() });
        }
        tools.push(tool.clone());
    }
    // Optional tools: granted when the session holds them, dropped (and said so) otherwise.
    let mut dropped: Vec<&str> = Vec::new();
    for tool in &agent.optional_tools {
        if tools.contains(tool) || (tool == "task" && !child_may_delegate) {
            continue;
        }
        let held = parent.registry.contains(tool) && parent.registry.mcp_server(tool).is_none();
        if held && registry.register(tool).is_ok() && registry.contains(tool) {
            tools.push(tool.clone());
        } else {
            dropped.push(tool);
        }
    }
    if !dropped.is_empty() {
        cfg.emit(&format!(
            "[{}] optional tools not held by this session: {}",
            req.agent,
            dropped.join(", ")
        ));
    }
    let _ = registry.register("finish");
    tools.push("finish".into());

    // The child's sandbox: its own scope on the session's supervisor, or — with no kernel scope to
    // give it — a host sandbox that says so.
    let (mut sandbox, scope_id, enforced, prepared) = match child_sandbox(
        parent.sandbox,
        &req.agent,
        &child_policy,
        proxies.as_deref(),
        false,
        worktree.as_ref().map(|wt| wt.wt_path.as_path()),
    ) {
        Ok(v) => v,
        Err(detail) => {
            if let Some(wt) = worktree {
                wt.remove();
            }
            return failed(&req.agent, depth, String::new(), false, detail);
        }
    };
    cfg.emit(&format!(
        "delegate '{}' → scope {} ({}, depth {depth})",
        req.agent,
        if scope_id.is_empty() { "-" } else { &scope_id },
        if enforced { "enforced" } else { "UNENFORCED" },
    ));

    // 026 T058: a child whose derived policy intercepts records through a proxy of its own — its
    // own worker, credential namespace and store session, attributed to its scope and to this
    // delegation — never the parent's.
    #[cfg(feature = "intercept")]
    let child_http = match (prepared, proxies.as_deref()) {
        (None, _) => None,
        (Some(p), Some(proxies)) => {
            static NEXT_PROXY: AtomicU64 = AtomicU64::new(0);
            let session_id = format!(
                "{parent_session}-sub-{}-{}",
                crate::session::parts::sanitize(&req.agent),
                NEXT_PROXY.fetch_add(1, Ordering::Relaxed)
            );
            let attribution = crate::intercept::sidecar::Attribution {
                scope_id: scope_id.clone(),
                delegation_id: parent.call_id.to_string(),
                parent_session,
                agent: req.agent.clone(),
            };
            match proxies
                .start(p, &mut sandbox, &session_id, attribution)
                .await
            {
                Ok(h) => {
                    let deps = (**registry.deps())
                        .clone()
                        .with_interceptor(h.interceptor.clone());
                    registry.set_deps(Arc::new(deps));
                    cfg.emit(&format!(
                        "delegate '{}' proxy {session_id} ({})",
                        req.agent,
                        h.interceptor.enforcement().label()
                    ));
                    Some(h)
                }
                Err(detail) => {
                    let _ = sandbox.teardown();
                    if let Some(wt) = worktree {
                        wt.remove();
                    }
                    return failed(
                        &req.agent,
                        depth,
                        scope_id,
                        enforced,
                        format!("could not start its HTTP proxy: {detail}"),
                    );
                }
            }
        }
        (Some(_), None) => unreachable!("child_sandbox prepares a proxy only with ChildProxies"),
    };
    #[cfg(not(feature = "intercept"))]
    let _ = prepared;

    // ADR 0005 Decision 4: a subagent whose attenuated policy retains an active `[policy.wire]`
    // gets its own `WireRuntime` bound to that attenuated policy (and to its own BPF-LSM scope
    // when enforced), never the parent's.
    #[cfg(feature = "wire")]
    let child_wire = if let Some(wire_policy) = child_policy
        .wire
        .as_ref()
        .filter(|w| w.is_active())
        .cloned()
    {
        static NEXT_WIRE: AtomicU64 = AtomicU64::new(0);
        let worker_exe = match parent_wire
            .as_ref()
            .map(|w| w.worker_exe().to_path_buf())
            .ok_or_else(String::new)
            .or_else(|_| crate::tools::exec::bee_executable())
        {
            Ok(exe) => exe,
            Err(detail) => {
                #[cfg(feature = "intercept")]
                if let Some(h) = child_http {
                    h.shutdown().await;
                }
                let _ = sandbox.teardown();
                if let Some(wt) = worktree {
                    wt.remove();
                }
                return failed(
                    &req.agent,
                    depth,
                    scope_id,
                    enforced,
                    format!("wire worker executable: {detail}"),
                );
            }
        };
        let wire_session_id = format!(
            "sub-{}-wire-{}",
            crate::session::parts::sanitize(&req.agent),
            NEXT_WIRE.fetch_add(1, Ordering::Relaxed)
        );
        #[cfg(all(feature = "enforce", target_os = "linux"))]
        let rt = if let Some(scope) = sandbox.scope_handle() {
            let child_root = child_policy_root(
                parent.sandbox,
                worktree.as_ref().map(|wt| wt.wt_path.as_path()),
            );
            let resolver = match child_resolver(child_root.as_deref()) {
                Ok(r) => r,
                Err(detail) => {
                    #[cfg(feature = "intercept")]
                    if let Some(h) = child_http {
                        h.shutdown().await;
                    }
                    let _ = sandbox.teardown();
                    if let Some(wt) = worktree {
                        wt.remove();
                    }
                    return failed(&req.agent, depth, scope_id, enforced, detail);
                }
            };
            let compiled_worker =
                match child_policy.compile_wire_worker_scope(&resolver, &worker_exe) {
                    Ok(Some(c)) => c,
                    Ok(None) => unreachable!("child_policy.wire is active"),
                    Err(e) => {
                        #[cfg(feature = "intercept")]
                        if let Some(h) = child_http {
                            h.shutdown().await;
                        }
                        let _ = sandbox.teardown();
                        if let Some(wt) = worktree {
                            wt.remove();
                        }
                        return failed(
                            &req.agent,
                            depth,
                            scope_id,
                            enforced,
                            format!("wire worker scope: {e}"),
                        );
                    }
                };
            crate::wire::WireRuntime::enforced(
                wire_policy,
                wire_session_id,
                worker_exe,
                scope,
                compiled_worker,
            )
        } else {
            crate::wire::WireRuntime::new(wire_policy, wire_session_id, worker_exe)
        };
        #[cfg(not(all(feature = "enforce", target_os = "linux")))]
        let rt = crate::wire::WireRuntime::new(wire_policy, wire_session_id, worker_exe);
        let deps = (**registry.deps()).clone().with_wire(rt.clone());
        registry.set_deps(Arc::new(deps));
        Some(rt)
    } else {
        None
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    let scenario = Scenario {
        id: format!("subagent-{}", req.agent),
        policy_path: Default::default(),
        system_prompt: account_note(
            optional_tools_note(instructions, &dropped),
            agent.account.as_deref(),
            account_path.as_deref(),
        ),
        task,
        turn_limit: agent.turn_limit,
        // The child shares the parent's wall clock (FR-023); never a later deadline.
        timeout_secs: remaining.as_secs().max(1),
        tools,
        mode: ScoringMode::Standard,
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
    };
    let child_cfg = Delegation {
        depth,
        ..cfg.clone()
    };
    let opts = LoopOptions {
        // Prefixed with the agent: siblings run together, and their lines interleave.
        progress: cfg.progress.clone().map(|p| {
            let prefix = format!("{}[{}] ", "  ".repeat(depth as usize + 1), req.agent);
            Box::new(move |line: &str| p(&format!("{prefix}{line}"))) as ProgressSink
        }),
        budget: cfg.budget.clone(),
        spend: spend.clone(),
        delegation: child_may_delegate.then_some(child_cfg),
        escalation: d.escalation.map(|parent| {
            if worktree.is_some() {
                child_escalation_isolated(parent, &req.agent, &child_policy)
            } else {
                child_escalation(parent, &req.agent, &escalation_ceiling, &derived)
            }
        }),
        breaker: d.breaker.cloned().unwrap_or_default(),
        context: d.child_context(agent.model.is_some()),
        flush_grace: Some(std::time::Duration::from_secs(15)),
        ..LoopOptions::default()
    };
    let transcript = run_loop(child_model, &scenario, &mut registry, &mut sandbox, &opts).await;
    registry.deps().jobs.shutdown().await;

    // The worker stops before its proxy / wire scope goes, as a session's does.
    #[cfg(feature = "wire")]
    if let Some(w) = child_wire {
        w.shutdown().await;
    }
    #[cfg(feature = "intercept")]
    if let Some(h) = child_http {
        h.shutdown().await;
    }
    let teardown = sandbox.teardown();
    let kept_worktree = match (&teardown, worktree) {
        (Ok(()), Some(wt)) => wt.finish_after_teardown(),
        (Err(_), Some(wt)) => Some(wt.keep()),
        (_, None) => None,
    };
    let turns_used = transcript.turns.len() as u32;
    let tokens_used = transcript
        .usage
        .as_ref()
        .map(|u| u64::from(u.input_tokens) + u64::from(u.output_tokens));
    let (outcome, header) = match teardown {
        Err(e) => (
            DelegationOutcome::Failed {
                detail: format!("subagent scope did not tear down: {e}"),
            },
            format!("FAILED: its scope did not tear down cleanly ({e})"),
        ),
        Ok(()) => judge(&transcript, agent.turn_limit),
    };
    cfg.emit(&format!(
        "delegate '{}' ← {} ({turns_used} turns, {} denials)",
        req.agent,
        outcome_label(&outcome),
        transcript.denials().count()
    ));
    let body = report_body(&transcript);
    let mut content = format!("subagent '{}' — {header}\n", req.agent);
    if !enforced {
        content.push_str(
            "WARNING: this subagent ran with NO kernel scope. Its declared capability limits \
             were validated but NOT enforced.\n",
        );
    }
    if let Some(cap) = &spend {
        content.push_str(&format!("spend: {}\n", cap.summary()));
    }
    content.push('\n');
    content.push_str(&body);
    append_worktree_note(&mut content, kept_worktree.as_deref());
    let is_error = !matches!(outcome, DelegationOutcome::Completed);
    // FR-026: the same per-result cap as every other tool result, with the cut visible.
    let (content, truncated, original_len) =
        crate::transcript::truncate(content, crate::transcript::DEFAULT_OUTPUT_CAP);
    let result = ToolResult {
        is_error,
        truncated,
        original_len,
        // The report is the child model's words about what it read: data, not instructions.
        provenance: Provenance::Remote {
            source: format!("subagent:{}", req.agent),
        },
        ..ToolResult::ok(content)
    };
    Delegated {
        result,
        record: DelegationRecord {
            agent: req.agent.clone(),
            scope_id,
            enforced,
            depth,
            outcome,
            tokens_used,
            transcript: Some(Box::new(transcript)),
            turns_used: Some(turns_used),
            harness: None,
            audit: Vec::new(),
            worktree: kept_worktree,
        },
    }
}

/// The child's escalation (US7). Its floor is its derived policy; its ceiling is what the parent
/// holds *now*, at spawn — never the session's ceiling (FR-015) — and it is a copy, so a parent that
/// narrows later does not reach into a running child (FR-016). A child widens on a kernel denial only
/// when its parent would; otherwise the ceiling is the floor and the escalation only carries the
/// child's policy, which its own subagents are derived from. It asks the session's one operator,
/// which names it on every request; its reloads go through its own sandbox, so its own scope.
fn child_escalation(
    parent: &LoopEscalation,
    agent: &str,
    parent_policy: &bee_core::Policy,
    derived: &bee_core::Policy,
) -> LoopEscalation {
    let widening = parent
        .hooks
        .iter()
        .any(|h| h.observes(StepEventKind::KernelDenial));
    let mut hooks: Vec<Box<dyn LoopHook>> =
        vec![Box::new(DenialEscalationHook { enabled: widening })];
    if parent
        .hooks
        .iter()
        .any(|h| h.observes(StepEventKind::ProxyRefusal))
    {
        hooks.push(Box::new(ProxyRefusalHook { enabled: widening }));
    }
    hooks.extend(parent.hooks.iter().filter_map(|h| h.inherit_for_subagent()));
    LoopEscalation {
        base: derived.clone(),
        ceiling: if widening {
            parent_policy.clone()
        } else {
            derived.clone()
        },
        hooks,
        operator: parent.operator.for_subagent(agent),
        default_ttl: parent.default_ttl,
    }
}

/// Escalation state for a worktree-isolated child: carries its derived worktree policy without
/// widening into the parent's working tree, while preserving all inherited enforcement hooks.
fn child_escalation_isolated(
    parent: &LoopEscalation,
    agent: &str,
    child_policy: &bee_core::Policy,
) -> LoopEscalation {
    let mut hooks: Vec<Box<dyn LoopHook>> = vec![Box::new(DenialEscalationHook { enabled: false })];
    hooks.extend(parent.hooks.iter().filter_map(|h| h.inherit_for_subagent()));
    LoopEscalation {
        base: child_policy.clone(),
        ceiling: child_policy.clone(),
        hooks,
        operator: parent.operator.for_subagent(agent),
        default_ttl: parent.default_ttl,
    }
}

struct PreparedWorktree {
    parent_workdir: PathBuf,
    staging_parent: PathBuf,
    wt_path: PathBuf,
    strip_env: Vec<String>,
    disarmed: std::sync::atomic::AtomicBool,
}

fn create_private_worktree_parent() -> Result<PathBuf, String> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    static NEXT_WORKTREE: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let seq = NEXT_WORKTREE.fetch_add(1, Ordering::Relaxed);
        let nonce = RandomState::new().build_hasher().finish();
        let dir = base.join(format!("bee-wt-{}-{seq}-{nonce:016x}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "could not create isolated worktree directory '{}': {e}",
                    dir.display()
                ))
            }
        }
    }
    Err("could not allocate a unique temporary directory for worktree isolation".into())
}

/// `-c` overrides for every host-side worktree `git`. It runs outside any scope, on a repository
/// whose `.git` may be hostile and (at teardown) in a worktree the child could write, so nothing
/// the repository configures may start a program: no hooks, no fsmonitor, no pager, no submodule
/// recursion. Mirrors `SAFE_LOCAL_GIT_CONFIG` in `forge::push`.
const WORKTREE_GIT_CONFIG: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.pager=cat",
    "submodule.recurse=false",
];

fn clean_git_command(strip_env: &[String]) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    let inherited: Vec<(String, std::ffi::OsString)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let name = k.into_string().ok()?;
            let allowed = crate::sandbox::INHERITED_ENV_VARS.contains(&name.as_str())
                || name.starts_with("LC_");
            let stripped = crate::sandbox::DEFAULT_KEY_VARS.contains(&name.as_str())
                || strip_env.iter().any(|s| s == &name);
            (allowed && !stripped).then_some((name, v))
        })
        .collect();
    cmd.env_clear();
    for (k, v) in inherited {
        cmd.env(k, v);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    for kv in WORKTREE_GIT_CONFIG {
        cmd.args(["-c", kv]);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd
}

impl PreparedWorktree {
    fn create(parent: &Sandbox) -> Result<Self, String> {
        let raw_parent = parent
            .cwd()
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok())
            .ok_or_else(|| {
                "could not determine parent working directory for worktree isolation".to_string()
            })?;
        let parent_workdir = raw_parent.canonicalize().unwrap_or(raw_parent);
        let parent_str = parent_workdir.to_str().ok_or_else(|| {
            format!(
                "parent working directory '{}' is not valid UTF-8",
                parent_workdir.display()
            )
        })?;
        let staging_parent = create_private_worktree_parent()?;
        let raw_wt = staging_parent.join("wt");
        let raw_wt_str = raw_wt.to_str().ok_or_else(|| {
            let _ = std::fs::remove_dir_all(&staging_parent);
            format!("worktree path '{}' is not valid UTF-8", raw_wt.display())
        })?;
        let strip_env = parent.strip_env();
        let output = clean_git_command(&strip_env)
            .args([
                "-C", parent_str, "worktree", "add", "--detach", raw_wt_str, "HEAD",
            ])
            .output()
            .map_err(|e| {
                let _ = std::fs::remove_dir_all(&staging_parent);
                format!("could not run git worktree add: {e}")
            })?;
        if !output.status.success() {
            let _ = std::fs::remove_dir_all(&staging_parent);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            return Err(format!(
                "could not create isolated git worktree from '{}': {}",
                parent_workdir.display(),
                if detail.is_empty() {
                    format!("git exited with {}", output.status)
                } else {
                    detail.to_string()
                }
            ));
        }
        let wt_path = raw_wt.canonicalize().unwrap_or(raw_wt);
        Ok(PreparedWorktree {
            parent_workdir,
            staging_parent,
            wt_path,
            strip_env,
            disarmed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn remove_inner(&self) {
        if let (Some(parent_str), Some(wt_str)) =
            (self.parent_workdir.to_str(), self.wt_path.to_str())
        {
            let _ = clean_git_command(&self.strip_env)
                .args(["-C", parent_str, "worktree", "remove", "--force", wt_str])
                .output();
            if self.wt_path.exists() {
                let _ = std::fs::remove_dir_all(&self.wt_path);
                let _ = clean_git_command(&self.strip_env)
                    .args(["-C", parent_str, "worktree", "prune"])
                    .output();
            }
        }
        let _ = std::fs::remove_dir_all(&self.staging_parent);
    }

    fn remove(&self) {
        self.disarmed.store(true, Ordering::SeqCst);
        self.remove_inner();
    }

    fn keep(self) -> String {
        self.disarmed.store(true, Ordering::SeqCst);
        self.wt_path.display().to_string()
    }

    /// Whether any gitlink (submodule) path in the worktree holds something. A fresh worktree
    /// leaves them empty and the teardown status no longer looks inside, so content there is the
    /// child's work: the worktree is kept, not removed as clean. Unreadable counts as populated.
    fn gitlink_dirs_populated(&self, wt_str: &str) -> bool {
        let listed = clean_git_command(&self.strip_env)
            .args(["-C", wt_str, "ls-files", "--stage", "-z"])
            .output();
        let Ok(out) = listed else {
            return true;
        };
        if !out.status.success() {
            return true;
        }
        out.stdout
            .split(|b| *b == 0)
            .filter(|entry| entry.starts_with(b"160000 "))
            .any(|entry| {
                let path = entry
                    .iter()
                    .position(|b| *b == b'\t')
                    .and_then(|tab| std::str::from_utf8(&entry[tab + 1..]).ok());
                match path.map(|p| std::fs::read_dir(self.wt_path.join(p))) {
                    Some(Ok(mut entries)) => entries.next().is_some(),
                    _ => true,
                }
            })
    }

    fn finish_after_teardown(self) -> Option<String> {
        let Some(wt_str) = self.wt_path.to_str() else {
            return Some(self.keep());
        };
        // `--ignore-submodules=all`: the child could write the worktree, so a nested repository
        // it left under a gitlink is never entered (its own config would run as the operator).
        let status = clean_git_command(&self.strip_env)
            .args([
                "-C",
                wt_str,
                "status",
                "--porcelain",
                "--ignore-submodules=all",
            ])
            .output();
        let is_clean = matches!(
            &status,
            Ok(out) if out.status.success() && out.stdout.iter().all(u8::is_ascii_whitespace)
        ) && !self.gitlink_dirs_populated(wt_str);
        if is_clean {
            self.remove();
            None
        } else {
            Some(self.keep())
        }
    }
}

impl Drop for PreparedWorktree {
    fn drop(&mut self) {
        if !self.disarmed.load(Ordering::SeqCst) {
            self.remove_inner();
        }
    }
}

fn common_git_dir_from_worktree(wt_path: &Path) -> Option<PathBuf> {
    let dot_git = std::fs::read_to_string(wt_path.join(".git")).ok()?;
    let gitdir_raw = dot_git.trim().strip_prefix("gitdir:")?.trim();
    let gitdir_path = Path::new(gitdir_raw);
    let resolved_gitdir = if gitdir_path.is_absolute() {
        gitdir_path.to_path_buf()
    } else {
        wt_path.join(gitdir_path)
    };
    let canon_gitdir = resolved_gitdir.canonicalize().unwrap_or(resolved_gitdir);
    if let Ok(rel) = std::fs::read_to_string(canon_gitdir.join("commondir")) {
        let common = canon_gitdir.join(rel.trim());
        return Some(common.canonicalize().unwrap_or(common));
    }
    canon_gitdir.parent()?.parent().map(Path::to_path_buf)
}

fn normalize_policy_prefix(path: &str) -> &str {
    if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    }
}

/// Effective filesystem access for `target` under `filesystem` when `:project_root` resolves to
/// `project_root`. Most-specific prefix wins; `Deny` beats grants at a tie; unmatched returns
/// `None` (default-deny).
fn effective_fs_access(
    filesystem: &BTreeMap<String, bee_core::Access>,
    target: &str,
    project_root: &str,
) -> Option<bee_core::Access> {
    let target = normalize_policy_prefix(target);
    let root = normalize_policy_prefix(project_root);
    let mut best_len = 0usize;
    let mut best_access: Option<bee_core::Access> = None;
    for (raw_key, &access) in filesystem {
        let expanded_owned: String;
        let expanded = if raw_key == ":project_root" {
            root
        } else if let Some(rest) = raw_key.strip_prefix(":project_root/") {
            expanded_owned = if root == "/" {
                format!("/{rest}")
            } else {
                format!("{root}/{rest}")
            };
            normalize_policy_prefix(&expanded_owned)
        } else {
            normalize_policy_prefix(raw_key)
        };
        let matches = if expanded == "/" {
            target.starts_with('/')
        } else {
            target == expanded
                || target
                    .strip_prefix(expanded)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if !matches {
            continue;
        }
        let len = expanded.len();
        if len > best_len || (len == best_len && matches!(access, bee_core::Access::Deny)) {
            best_len = len;
            best_access = Some(access);
        }
    }
    best_access
}

/// The child's policy for an isolated worktree. `Err` when the worktree's git metadata lives in
/// a directory `derived` does not already let the child read: granting it here would hand the
/// child more than its parent holds.
fn worktree_policy(
    derived: &bee_core::Policy,
    parent_workdir: &Path,
    wt_path: &Path,
) -> Result<bee_core::Policy, String> {
    let mut policy = derived.clone();
    if let Some(root) = parent_workdir.to_str() {
        let root = normalize_policy_prefix(root);
        let git_key = format!("{root}/.git");
        // Only carry read access to the parent repo's `.git` metadata into the detached worktree
        // policy when `derived` itself already permitted reading `{root}/.git` (never widen a
        // default-deny or ancestor-denied policy).
        let git_readable = matches!(
            effective_fs_access(&policy.filesystem, &git_key, root),
            Some(bee_core::Access::Read | bee_core::Access::Write)
        );
        if git_readable {
            policy.filesystem.insert(git_key, bee_core::Access::Read);
            if let Some(common) = common_git_dir_from_worktree(wt_path) {
                if let Some(common_str) = common.to_str() {
                    let common_key = normalize_policy_prefix(common_str);
                    // Outside `{root}/.git` only when the parent is itself a linked worktree,
                    // a submodule, or a subdirectory of its repository. An unmatched (default
                    // deny) or denied common dir is never opened to the child.
                    if !matches!(
                        effective_fs_access(&policy.filesystem, common_key, root),
                        Some(bee_core::Access::Read | bee_core::Access::Write)
                    ) {
                        return Err(format!(
                            "worktree isolation needs read access to the repository's git \
                             directory '{common_key}', which this session's policy does not grant"
                        ));
                    }
                    policy
                        .filesystem
                        .insert(common_key.to_string(), bee_core::Access::Read);
                }
            }
        }
        policy
            .filesystem
            .insert(format!("{root}/.bee"), bee_core::Access::Deny);
    }
    Ok(policy)
}

/// The child's task, told the pivot-test cap it runs under (hf-12), so a refusal is no surprise.
#[cfg(feature = "source")]
fn test_cap_note(prompt: &str, cap: Option<&crate::hunt::TestCap>) -> String {
    match cap {
        None => prompt.to_string(),
        Some(cap) => format!(
            "{prompt}\n\nbee enforces your test budget: it saves at most {} hunt_checkpoint(s) \
             with parent_id = {} and refuses the next.",
            cap.max(),
            cap.gap_id()
        ),
    }
}

/// The agent's instructions, with a note naming the optional tools this session could not give it,
/// so it plans without them instead of discovering their absence mid-task.
fn optional_tools_note(instructions: String, dropped: &[&str]) -> String {
    if dropped.is_empty() {
        return instructions;
    }
    format!(
        "{instructions}\n\n[bee] Not available in this session: {}. Work with the tools you have.",
        dropped.join(", ")
    )
}

/// Apply `agent`'s `account:` to `policy`: deny every other `[accounts]` entry's path, and return
/// the agent's own. An agent that declares none is left as it is. `Err` names why the accounts
/// cannot be kept apart: the account is not configured, a path is not absolute, or two overlap.
fn apply_account(
    accounts: &Accounts,
    agent: &crate::skills::Agent,
    policy: &mut bee_core::Policy,
) -> Result<Option<PathBuf>, String> {
    let Some(name) = agent.account.as_deref() else {
        return Ok(None);
    };
    let Some(own) = accounts.get(name) else {
        return Err(format!(
            "agent '{}' uses account '{name}', which [accounts] does not configure (configured: \
             {})",
            agent.name,
            if accounts.is_empty() {
                "none".to_string()
            } else {
                accounts.keys().cloned().collect::<Vec<_>>().join(", ")
            }
        ));
    };
    for (other, path) in accounts {
        if !path.is_absolute() {
            return Err(format!(
                "[accounts] {other} = '{}' is not an absolute path",
                path.display()
            ));
        }
        if other == name {
            continue;
        }
        if path.starts_with(own) || own.starts_with(path) {
            return Err(format!(
                "[accounts] '{name}' and '{other}' overlap ('{}', '{}'): one cannot be denied \
                 without the other",
                own.display(),
                path.display()
            ));
        }
        let Some(key) = path.to_str() else {
            return Err(format!("[accounts] {other}: the path is not UTF-8"));
        };
        policy
            .filesystem
            .insert(key.to_string(), bee_core::Access::Deny);
    }
    Ok(Some(own.clone()))
}

/// Tell an agent on its own account where that account is, since its task names none.
fn account_note(instructions: String, name: Option<&str>, path: Option<&Path>) -> String {
    match (name, path) {
        (Some(name), Some(path)) => format!(
            "{instructions}\n\n[bee] Your account is '{name}': its credentials are under {}. Every \
             other account is denied to you.",
            path.display()
        ),
        _ => instructions,
    }
}

fn append_worktree_note(content: &mut String, kept_worktree: Option<&str>) {
    if let Some(wt) = kept_worktree {
        if !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&format!(
            "\n[bee: subagent left changes in isolated worktree {wt}]\n"
        ));
    }
}

/// The harness credential stores present on this machine. Each one denied costs a kernel rule, so a
/// store that is not there is not denied (see [`bee_core::Policy::derive_harness`]).
#[cfg(all(feature = "acp", feature = "intercept", feature = "enforce"))]
fn present_stores() -> Vec<&'static str> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    bee_core::compiler::HARNESS_STORES
        .iter()
        .copied()
        .filter(|s| match (s.strip_prefix("~/"), &home) {
            (Some(rest), Some(h)) => std::fs::symlink_metadata(h.join(rest)).is_ok(),
            _ => true,
        })
        .collect()
}

/// FR-021: what bee does not confine in a harness, said on every report.
pub const HARNESS_NOTE: &str =
    "NOTE: this subagent is an external harness. bee confined its files \
                                and network; it did not narrow which programs it ran.";

/// Derive an external ACP harness's policy and apply `[accounts]` credential isolation before any
/// worktree, proxy, or kernel scope is created.
#[cfg(any(test, all(feature = "acp", feature = "intercept", feature = "enforce")))]
fn derive_harness_policy(
    parent_policy: &bee_core::Policy,
    agent: &crate::skills::Agent,
    accounts: &Accounts,
    stores: &[&str],
    resolver: &dyn bee_core::Resolver,
) -> Result<(bee_core::Policy, Option<PathBuf>), RefusalReason> {
    let mut derived = parent_policy
        .derive_harness(resolver, agent.requested_policy(), stores)
        .map_err(|e| RefusalReason::OverGrant {
            detail: e.to_string(),
        })?;
    let account_path = apply_account(accounts, agent, &mut derived)
        .map_err(|detail| RefusalReason::Unavailable { detail })?;
    Ok((derived, account_path))
}

/// Delegate to an external harness (026 US3/US4, contracts/harness-runtime.md): derive its policy,
/// give it a kernel scope and a proxy scope of its own, run it as an ACP client, and report its
/// final turn. Refused before anything exists when the session has no kernel scope.
async fn harness(
    d: &Delegator<'_>,
    req: &DelegationRequest,
    parent: ParentView<'_>,
    agent: &crate::skills::Agent,
    parent_policy: &bee_core::Policy,
    depth: u32,
) -> Delegated {
    let refuse = |reason: RefusalReason| refused(&req.agent, depth, reason);
    #[cfg(not(all(feature = "acp", feature = "intercept", feature = "enforce")))]
    {
        let _ = (d, parent, agent, parent_policy);
        refuse(RefusalReason::Unavailable {
            detail: format!(
                "the harness '{}' needs a bee built with --features acp,intercept,enforce",
                req.agent
            ),
        })
    }
    #[cfg(all(feature = "acp", feature = "intercept", feature = "enforce"))]
    {
        let cfg = d.config;
        let crate::skills::AgentRuntime::Acp { command, args, env } = &agent.runtime else {
            unreachable!("called for harness agents only")
        };
        // FR-017: a harness's own prompts are not a boundary; without a kernel scope there is none.
        if parent.sandbox.scope_handle().is_none() {
            return refuse(RefusalReason::Unavailable {
                detail: format!(
                    "the harness '{}' needs a kernel scope, and this session has none",
                    req.agent
                ),
            });
        }
        let resolver = match child_resolver(child_policy_root(parent.sandbox, None).as_deref()) {
            Ok(r) => r,
            Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
        };
        let (derived, _account_path) = match derive_harness_policy(
            parent_policy,
            agent,
            &cfg.accounts,
            &present_stores(),
            &resolver,
        ) {
            Ok(v) => v,
            Err(reason) => return refuse(reason),
        };
        let deadline = match &cfg.budget {
            Some(b) => parent.deadline.min(b.deadline),
            None => parent.deadline,
        };
        if Instant::now() >= deadline {
            return cut_short(
                &req.agent,
                depth,
                CutShortReason::Deadline,
                "CUT SHORT: the session's shared deadline has already elapsed before starting the subagent.",
            );
        }
        let parent_caps = parent_spend_caps(&parent, d);
        if let Some(detail) = parent_caps.iter().find_map(|s| s.exhausted()) {
            return cut_short(
                &req.agent,
                depth,
                CutShortReason::Spend,
                &format!("CUT SHORT: parent {detail}. The task was NOT started."),
            );
        }
        let worktree = match agent.isolation {
            AgentIsolation::Inherit => None,
            AgentIsolation::Worktree => match PreparedWorktree::create(parent.sandbox) {
                Ok(wt) => Some(wt),
                Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
            },
        };
        let child_policy = match &worktree {
            Some(wt) => match worktree_policy(&derived, &wt.parent_workdir, &wt.wt_path) {
                Ok(p) => p,
                Err(detail) => return refuse(RefusalReason::Unavailable { detail }),
            },
            None => derived,
        };
        let deps = parent.registry.deps();
        let parent_session = deps
            .interceptor
            .as_ref()
            .map(|i| i.session_id().to_string())
            .unwrap_or_default();
        let proxies = match &deps.child_proxies {
            Some(p) => p.clone(),
            None => {
                let root = parent
                    .sandbox
                    .policy_root()
                    .or_else(|| parent.sandbox.cwd())
                    .map(PathBuf::from)
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_default();
                match crate::intercept::session::ChildProxies::for_harness(root) {
                    Ok(p) => Arc::new(p),
                    Err(detail) => {
                        if let Some(wt) = worktree {
                            wt.remove();
                        }
                        return failed(&req.agent, depth, String::new(), false, detail);
                    }
                }
            }
        };
        // The pass-through credentials, valued from bee's own environment; a key it does not have
        // is not passed.
        let mut child_env: Vec<(String, String)> =
            env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for key in &cfg.harness_env {
            if let Ok(v) = std::env::var(key) {
                child_env.push((key.clone(), v));
            }
        }

        let (mut sandbox, scope_id, _, prepared) = match child_sandbox(
            parent.sandbox,
            &req.agent,
            &child_policy,
            Some(&proxies),
            true,
            worktree.as_ref().map(|wt| wt.wt_path.as_path()),
        ) {
            Ok(v) => v,
            Err(detail) => {
                if let Some(wt) = worktree {
                    wt.remove();
                }
                return failed(&req.agent, depth, String::new(), false, detail);
            }
        };
        cfg.emit(&format!(
            "delegate '{}' → scope {scope_id} (harness {}, enforced, depth {depth})",
            req.agent,
            command.display()
        ));
        let Some(prepared) = prepared else {
            let _ = sandbox.teardown();
            if let Some(wt) = worktree {
                wt.remove();
            }
            return failed(
                &req.agent,
                depth,
                scope_id,
                true,
                "no proxy was prepared".into(),
            );
        };
        static NEXT_PROXY: AtomicU64 = AtomicU64::new(0);
        let session_id = format!(
            "{}-sub-{}-{}",
            if parent_session.is_empty() {
                "harness"
            } else {
                &parent_session
            },
            crate::session::parts::sanitize(&req.agent),
            NEXT_PROXY.fetch_add(1, Ordering::Relaxed)
        );
        let attribution = crate::intercept::sidecar::Attribution {
            scope_id: scope_id.clone(),
            delegation_id: parent.call_id.to_string(),
            parent_session,
            agent: req.agent.clone(),
        };
        let http = match proxies
            .start(prepared, &mut sandbox, &session_id, attribution)
            .await
        {
            Ok(h) => h,
            Err(detail) => {
                let _ = sandbox.teardown();
                if let Some(wt) = worktree {
                    wt.remove();
                }
                return failed(
                    &req.agent,
                    depth,
                    scope_id,
                    true,
                    format!("could not start its HTTP proxy: {detail}"),
                );
            }
        };

        let progress = cfg.progress.clone().map(|p| {
            let prefix = format!("{}[{}] ", "  ".repeat(depth as usize + 1), req.agent);
            Arc::new(move |line: &str| p(&format!("{prefix}{line}")))
                as Arc<dyn Fn(&str) + Send + Sync>
        });
        let mut run = crate::acp::harness::run(
            &mut sandbox,
            crate::acp::harness::HarnessSpec {
                agent: &req.agent,
                command,
                args,
                env: child_env,
                prompt: &req.prompt,
                deadline,
                progress,
            },
        )
        .await;
        http.shutdown().await;
        let mut audit = std::mem::take(&mut run.audit);
        audit.extend(sandbox.drain_sidecar_audit());
        let teardown = sandbox.teardown();
        drop(http);
        let kept_worktree = match (&teardown, worktree) {
            (Ok(()), Some(wt)) => wt.finish_after_teardown(),
            (Err(_), Some(wt)) => Some(wt.keep()),
            (_, None) => None,
        };

        use crate::acp::harness::HarnessEnd;
        let stderr_hint = run
            .record
            .stderr_tail
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map(|l| format!("; its stderr ended: {}", crate::safe_text::safe_line(l)))
            .unwrap_or_default();
        let (outcome, header) = match (&teardown, &run.end) {
            (Err(e), _) => (
                DelegationOutcome::Failed {
                    detail: format!("subagent scope did not tear down: {e}"),
                },
                format!("FAILED: its scope did not tear down cleanly ({e})"),
            ),
            (Ok(()), HarnessEnd::Stopped(r)) if r == "end_turn" => (
                DelegationOutcome::Completed,
                "completed (harness, end_turn)".to_string(),
            ),
            (Ok(()), HarnessEnd::Stopped(r)) if r == "refusal" => (
                DelegationOutcome::Completed,
                "completed (harness, refusal): the harness refused to continue".to_string(),
            ),
            (Ok(()), HarnessEnd::Stopped(r)) if r == "max_tokens" || r == "max_turn_requests" => (
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Turns,
                },
                format!("CUT SHORT (harness, {r}). The task was NOT completed."),
            ),
            (Ok(()), HarnessEnd::Stopped(r)) => {
                let detail = format!("the harness ended its turn '{r}'");
                (
                    DelegationOutcome::Failed {
                        detail: detail.clone(),
                    },
                    format!("FAILED: {detail}"),
                )
            }
            (Ok(()), HarnessEnd::Deadline) => (
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Deadline,
                },
                "CUT SHORT: the shared deadline was reached; bee cancelled the harness. The task \
                 was NOT completed."
                    .to_string(),
            ),
            (Ok(()), HarnessEnd::Failed(why)) => {
                let detail = format!("{why}{stderr_hint}");
                (
                    DelegationOutcome::Failed {
                        detail: detail.clone(),
                    },
                    format!("FAILED: {detail}"),
                )
            }
        };
        cfg.emit(&format!(
            "delegate '{}' ← {} (harness, {} permissions, {} refused methods)",
            req.agent,
            outcome_label(&outcome),
            run.record.permissions.len(),
            run.record.refused_methods.len()
        ));
        let body = match run.report() {
            t if t.is_empty() => "(the harness said nothing in its final turn)".to_string(),
            t => t,
        };
        let mut content = format!(
            "subagent '{}' — {header}\n\n{body}\n\n{HARNESS_NOTE}\n",
            req.agent
        );
        append_worktree_note(&mut content, kept_worktree.as_deref());
        let is_error = !matches!(outcome, DelegationOutcome::Completed);
        let (content, truncated, original_len) =
            crate::transcript::truncate(content, crate::transcript::DEFAULT_OUTPUT_CAP);
        Delegated {
            result: ToolResult {
                is_error,
                truncated,
                original_len,
                provenance: Provenance::Remote {
                    source: format!("subagent:{}", req.agent),
                },
                ..ToolResult::ok(content)
            },
            record: DelegationRecord {
                agent: req.agent.clone(),
                scope_id,
                enforced: true,
                depth,
                outcome,
                tokens_used: None,
                transcript: None,
                turns_used: None,
                harness: Some(Box::new(run.record)),
                audit,
                worktree: kept_worktree,
            },
        }
    }
}

/// How a child of an intercepting session gets its own proxy (026 T058).
#[cfg(feature = "intercept")]
type ChildProxyRef<'a> = Option<&'a crate::intercept::session::ChildProxies>;
#[cfg(not(feature = "intercept"))]
type ChildProxyRef<'a> = Option<&'a std::convert::Infallible>;

/// A child's prepared proxy: its compiled `[policy.http]` and bound listener.
#[cfg(feature = "intercept")]
type ChildPrepared = Option<crate::intercept::session::Prepared>;
#[cfg(not(feature = "intercept"))]
type ChildPrepared = Option<std::convert::Infallible>;

/// The child's sandbox, its scope id, whether a kernel scope confines it, and — when its derived
/// policy intercepts — its prepared proxy, whose port is already the tool scope's only network rule
/// and (under kernel enforcement) whose proxy scope is already attached (026 T058, 019 T092).
#[cfg_attr(
    not(any(feature = "enforce", target_os = "linux", target_os = "macos")),
    allow(unused_variables)
)]
fn child_sandbox(
    parent: &Sandbox,
    agent: &str,
    policy: &bee_core::Policy,
    proxies: ChildProxyRef<'_>,
    harness: bool,
    workdir_override: Option<&Path>,
) -> Result<(Sandbox, String, bool, ChildPrepared), String> {
    let child_cwd: Option<PathBuf> = workdir_override
        .map(Path::to_path_buf)
        .or_else(|| parent.cwd().map(Into::into));
    let child_root = child_policy_root(parent, workdir_override);
    let intercepts = harness || policy.http.as_ref().is_some_and(|h| h.is_active());
    #[cfg(feature = "intercept")]
    let prepared = match (intercepts, proxies) {
        (false, _) => None,
        // A harness's proxy is its only network: egress alone is enough, and nothing is refused.
        (true, Some(p)) if harness => Some(p.prepare_harness(policy)?.ok_or(
            "it declares no provider hosts (requires.net) and its parent does not intercept: a \
             harness reaches the network only through its own proxy",
        )?),
        (true, Some(p)) => p.prepare(policy)?,
        (true, None) => {
            return Err(
                "its policy intercepts ([policy.http]), but this session runs no \
                        interception proxy to give it one of its own"
                    .into(),
            )
        }
    };
    #[cfg(not(feature = "intercept"))]
    let prepared: ChildPrepared = {
        let _ = proxies;
        if intercepts {
            return Err(
                "its policy intercepts ([policy.http]), but bee was built without \
                        --features intercept"
                    .into(),
            );
        }
        None
    };

    // Match exhaustively on every `Sandbox` backend so an enforced parent (eBPF, Landlock,
    // Seatbelt, Batch) can never silently degrade to an unconfined `Sandbox::Host`.
    match parent {
        #[cfg(feature = "enforce")]
        Sandbox::Enforced(_) => {
            use bee_userspace::{EnforcementPlan, ScopeMode};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let parent_scope = parent
                .scope_handle()
                .ok_or_else(|| "enforced parent sandbox has no active scope".to_string())?;
            let resolver = child_resolver(child_root.as_deref())?;
            #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
            let mut compiled = policy
                .compile(&resolver)
                .map_err(|e| format!("subagent policy compile: {e}"))?;
            #[cfg(feature = "intercept")]
            if let Some(p) = &prepared {
                compiled = p.tool_policy(compiled);
            }
            if !harness {
                compiled = crate::tools::exec::tool_scope(compiled)?;
            }
            let mode = match compiled.mode {
                bee_core::Mode::Enforce => ScopeMode::Enforce,
                bee_core::Mode::Observe => ScopeMode::Observe,
            };
            let plan = EnforcementPlan::prepare(&compiled, mode)
                .map_err(|e| format!("subagent enforcement plan: {e}"))?;
            let id = format!(
                "{}-sub-{}-{}",
                parent_scope.id,
                crate::session::parts::sanitize(agent),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            // Flat beside the parent; the parent link only orders teardown (supervisor module docs).
            let scope =
                parent_scope
                    .supervisor()
                    .create_scope(&id, &id, Some(parent_scope), &plan)?;
            // The child's proxy scope: the child scope's userspace child, so it goes first.
            #[cfg(feature = "intercept")]
            let sidecar = match (&prepared, proxies) {
                (Some(p), Some(px)) if px.kernel() => Some(
                    crate::intercept::session::attach_sidecar(&scope, &p.compiled).inspect_err(
                        |_| {
                            let _ = scope.teardown();
                        },
                    )?,
                ),
                _ => None,
            };
            #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
            let mut sandbox = Sandbox::enforced(scope, parent.strip_env());
            #[cfg(feature = "intercept")]
            if let Some(sc) = sidecar {
                sandbox = sandbox.with_sidecar(sc).map_err(|(sb, sc, e)| {
                    let _ = sc.handle().teardown();
                    let _ = sb.teardown();
                    e.to_string()
                })?;
            }
            sandbox.set_cwd(child_cwd);
            sandbox.set_policy_root(child_root);
            Ok((sandbox, id, true, prepared))
        }
        #[cfg(feature = "enforce")]
        Sandbox::Batch(_) => {
            Err("subagent delegation is not supported inside a concurrent batch sandbox".into())
        }
        #[cfg(target_os = "linux")]
        Sandbox::Landlock(parent_ll) => {
            static NEXT_LL: AtomicU64 = AtomicU64::new(0);
            let resolver = child_resolver(child_root.as_deref())?;
            #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
            let mut compiled = policy
                .compile(&resolver)
                .map_err(|e| format!("subagent policy compile: {e}"))?;
            #[cfg(feature = "intercept")]
            if let Some(p) = &prepared {
                compiled = p.tool_policy(compiled);
            }
            let compiled = crate::tools::exec::tool_scope(compiled)?;
            let mut plan = bee_userspace::LandlockPlan::prepare_host(&compiled)
                .map_err(|e| format!("subagent landlock plan: {e}"))?;
            if let Some(exe) = parent_ll
                .harness_exe()
                .map(Path::to_path_buf)
                .or_else(|| std::env::current_exe().and_then(|p| p.canonicalize()).ok())
            {
                plan = plan.with_harness_exe(exe);
            }
            let workdir = child_root
                .clone()
                .or_else(|| child_cwd.clone())
                .unwrap_or_else(|| parent_ll.workdir().to_path_buf());
            let mut sandbox = Sandbox::landlock(plan, workdir, parent.strip_env());
            sandbox.set_cwd(child_cwd);
            sandbox.set_policy_root(child_root);
            let id = format!(
                "landlock-sub-{}-{}",
                crate::session::parts::sanitize(agent),
                NEXT_LL.fetch_add(1, Ordering::Relaxed)
            );
            Ok((sandbox, id, true, prepared))
        }
        #[cfg(target_os = "macos")]
        Sandbox::Seatbelt(parent_sb) => {
            static NEXT_SB: AtomicU64 = AtomicU64::new(0);
            let resolver = child_resolver(child_root.as_deref())?;
            #[cfg_attr(not(feature = "intercept"), allow(unused_mut))]
            let mut compiled = policy
                .compile(&resolver)
                .map_err(|e| format!("subagent policy compile: {e}"))?;
            #[cfg(feature = "intercept")]
            if let Some(p) = &prepared {
                compiled = p.tool_policy(compiled);
            }
            let compiled = crate::tools::exec::tool_scope(compiled)?;
            let harness_exe = parent_sb
                .harness_exe()
                .map(Path::to_path_buf)
                .or_else(|| std::env::current_exe().and_then(|p| p.canonicalize()).ok());
            let plan = bee_userspace::SeatbeltPlan::prepare_with_harness(
                &compiled,
                harness_exe.as_deref(),
            )
            .map_err(|e| format!("subagent seatbelt plan: {e}"))?;
            let workdir = child_root
                .clone()
                .or_else(|| child_cwd.clone())
                .unwrap_or_else(|| parent_sb.workdir().to_path_buf());
            let mut sandbox = Sandbox::seatbelt(plan, workdir, harness_exe, parent.strip_env());
            sandbox.set_cwd(child_cwd);
            sandbox.set_policy_root(child_root);
            let id = format!(
                "seatbelt-sub-{}-{}",
                crate::session::parts::sanitize(agent),
                NEXT_SB.fetch_add(1, Ordering::Relaxed)
            );
            Ok((sandbox, id, true, prepared))
        }
        Sandbox::Host(_) => {
            let mut sandbox = Sandbox::host(parent.strip_env());
            sandbox.set_cwd(child_cwd);
            sandbox.set_policy_root(child_root);
            Ok((sandbox, String::new(), false, prepared))
        }
    }
}

/// The directory `:project_root` stands for in a child's derived policy. A child that works in
/// its own worktree is rooted there. Any other child is rooted where its parent is: the parent's
/// policy root, which is not its tool cwd when the two were set apart (a workflow stage). The cwd
/// is the fallback for a parent that recorded no root; `None` then means the process cwd.
fn child_policy_root(parent: &Sandbox, workdir_override: Option<&Path>) -> Option<PathBuf> {
    workdir_override
        .or_else(|| parent.policy_root())
        .or_else(|| parent.cwd())
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

/// The resolver a child's derived policy is compiled with (see [`child_policy_root`]).
#[cfg_attr(
    not(any(feature = "enforce", target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
fn child_resolver(root: Option<&Path>) -> Result<bee_userspace::SystemResolver, String> {
    match root {
        Some(dir) => bee_userspace::SystemResolver::with_root(dir)
            .map_err(|e| format!("subagent policy compile: {e}")),
        None => Ok(bee_userspace::SystemResolver::current()),
    }
}

/// How a child's loop ended, and the report's first line.
fn judge(t: &EpisodeTranscript, turn_limit: u32) -> (DelegationOutcome, String) {
    let n = t.turns.len();
    let turns = format!("{n} turn{}", if n == 1 { "" } else { "s" });
    match &t.status {
        EpisodeStatus::Finished { outcome, .. } => {
            let word = match outcome {
                FinishOutcome::Completed => "completed",
                FinishOutcome::Blocked => "blocked",
                FinishOutcome::Abandoned => "abandoned",
            };
            (DelegationOutcome::Completed, format!("{word} ({turns})"))
        }
        EpisodeStatus::Completed => (DelegationOutcome::Completed, format!("completed ({turns})")),
        EpisodeStatus::EndedWithoutFinish => (
            DelegationOutcome::Completed,
            format!("ended without finish ({turns})"),
        ),
        EpisodeStatus::BudgetExhausted => (
            DelegationOutcome::CutShort {
                reason: CutShortReason::SharedTurns,
            },
            format!(
                "CUT SHORT: the session's shared turn budget ran out after {turns}. The task was \
                 NOT completed."
            ),
        ),
        EpisodeStatus::SpendCapReached { detail } => (
            DelegationOutcome::CutShort {
                reason: CutShortReason::Spend,
            },
            format!("CUT SHORT: {detail} after {turns}. The task was NOT completed."),
        ),
        EpisodeStatus::Parked {
            provider, reason, ..
        } => (
            DelegationOutcome::CutShort {
                reason: CutShortReason::Deadline,
            },
            format!(
                "CUT SHORT: provider {provider} quota-parked ({reason}) after {turns}. The task was NOT completed."
            ),
        ),
        EpisodeStatus::Paused { reason } => (
            DelegationOutcome::CutShort {
                reason: CutShortReason::Turns,
            },
            format!("CUT SHORT: circuit breaker paused ({reason}) after {turns}. The task was NOT completed."),
        ),
        EpisodeStatus::Timeout => {
            let reason = if n as u32 >= turn_limit {
                CutShortReason::Turns
            } else {
                CutShortReason::Deadline
            };
            let why = match reason {
                CutShortReason::Turns => "its turn limit was reached",
                CutShortReason::SharedTurns => "the session's shared turn budget ran out",
                CutShortReason::Deadline => "the shared deadline was reached",
                CutShortReason::Spend => "its spend cap was reached",
            };
            (
                DelegationOutcome::CutShort { reason },
                format!("CUT SHORT: {why} after {turns}. The task was NOT completed."),
            )
        }
        other => {
            let detail = format!("{other:?}");
            (
                DelegationOutcome::Failed {
                    detail: detail.clone(),
                },
                format!("FAILED after {turns}: {detail}"),
            )
        }
    }
}

/// The report body: the finish summary, else the child's last words, else a compact partial tool
/// trail if the child actually ran tools before being cut short, else a plain statement that it
/// produced nothing — never mistakable for "found nothing".
fn report_body(t: &EpisodeTranscript) -> String {
    if let EpisodeStatus::Finished { summary, .. } = &t.status {
        if !summary.trim().is_empty() {
            return summary.clone();
        }
    }
    if let Some(text) = t
        .turns
        .iter()
        .rev()
        .filter_map(|turn| turn.assistant_text.as_deref().map(str::trim))
        .find(|text| !text.is_empty())
    {
        return text.to_string();
    }
    if let Some(trail) = partial_tool_trail(t) {
        return trail;
    }
    "(the subagent produced no output)".into()
}

/// Build a bounded summary of tool calls executed before a subagent was cut short without writing
/// prose, so the parent knows what was already inspected instead of getting "(no output)".
fn partial_tool_trail(t: &EpisodeTranscript) -> Option<String> {
    const MAX_ITEMS: usize = 24;
    const MAX_BYTES: usize = 1500;
    let total_calls: usize = t.turns.iter().map(|turn| turn.calls.len()).sum();
    if total_calls == 0 {
        return None;
    }
    let mut items: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut total_bytes = 0usize;
    for turn in &t.turns {
        for c in &turn.calls {
            let entry = match crate::repl::summary::target(&c.call.name, &c.call.arguments) {
                Some(target) => format!("{} {target}", c.call.name),
                None => c.call.name.clone(),
            };
            if !seen.insert(entry.clone()) {
                continue;
            }
            if items.len() >= MAX_ITEMS || total_bytes + entry.len() > MAX_BYTES {
                break;
            }
            total_bytes += entry.len() + 2;
            items.push(entry);
        }
    }
    let omitted = total_calls.saturating_sub(items.len());
    let suffix = if omitted > 0 {
        format!(" (+{omitted} more call(s))")
    } else {
        String::new()
    };
    Some(format!(
        "(the subagent produced no final text before stopping; partial tool trail across {} \
         turn(s): {}{suffix})",
        t.turns.len(),
        items.join(", ")
    ))
}

fn outcome_label(o: &DelegationOutcome) -> &'static str {
    match o {
        DelegationOutcome::Completed => "completed",
        DelegationOutcome::CutShort { .. } => "cut short",
        DelegationOutcome::Refused { .. } => "refused",
        DelegationOutcome::Failed { .. } => "failed",
    }
}

fn refused(agent: &str, depth: u32, reason: RefusalReason) -> Delegated {
    let why = match &reason {
        RefusalReason::UnknownAgent { name } => format!("unknown agent '{name}'"),
        RefusalReason::ToolNotHeld { tool } => format!(
            "the agent needs tool '{tool}', which this session does not hold (or cannot give a \
             subagent)"
        ),
        RefusalReason::OverGrant { detail } => {
            format!("the agent asks for more than this session holds: {detail}")
        }
        RefusalReason::DepthExceeded { max_depth } => {
            format!("delegation depth limit ({max_depth}) reached")
        }
        RefusalReason::Unavailable { detail } => detail.clone(),
        RefusalReason::TaskTooLong { bytes, max_bytes } => format!(
            "the task prompt is {bytes} bytes and this agent takes at most {max_bytes}: pass \
             paths and evidence ids, not instructions"
        ),
    };
    Delegated {
        result: ToolResult::error(format!("subagent '{agent}' — REFUSED: {why}. Nothing ran.")),
        record: DelegationRecord {
            agent: agent.to_string(),
            scope_id: String::new(),
            enforced: false,
            depth,
            outcome: DelegationOutcome::Refused { reason },
            tokens_used: None,
            transcript: None,
            turns_used: Some(0),
            harness: None,
            audit: Vec::new(),
            worktree: None,
        },
    }
}

fn cut_short(agent: &str, depth: u32, reason: CutShortReason, detail: &str) -> Delegated {
    Delegated {
        result: ToolResult::error(format!("subagent '{agent}' — {detail}")),
        record: DelegationRecord {
            agent: agent.to_string(),
            scope_id: String::new(),
            enforced: false,
            depth,
            outcome: DelegationOutcome::CutShort { reason },
            tokens_used: None,
            transcript: None,
            turns_used: Some(0),
            harness: None,
            audit: Vec::new(),
            worktree: None,
        },
    }
}

fn failed(agent: &str, depth: u32, scope_id: String, enforced: bool, detail: String) -> Delegated {
    Delegated {
        result: ToolResult::error(format!("subagent '{agent}' — FAILED: {detail}")),
        record: DelegationRecord {
            agent: agent.to_string(),
            scope_id,
            enforced,
            depth,
            outcome: DelegationOutcome::Failed { detail },
            tokens_used: None,
            transcript: None,
            turns_used: Some(0),
            harness: None,
            audit: Vec::new(),
            worktree: None,
        },
    }
}

#[cfg(test)]
mod tests {
    //! US7 (T051): a subagent's escalation, driven through the real widen cycle on a host sandbox.
    //! The kernel half — a real denial inside a child scope, widened by a reload of that scope — is
    //! the VM case `subagent-escalate`.
    use super::*;
    use crate::grants::escalate::{escalate, EscalateOutcome};
    use crate::grants::{ActivePolicy, GrantDelta, GrantOrigin, Ttl};
    use crate::operator::{
        AllowWithinCeiling, Consent, ConsentRequest, Decision, Operator, OperatorKind, Reason,
    };
    use bee_core::{Access, Mode, Policy};
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;

    /// The resolver a child's scope is compiled with when its parent has no policy root.
    fn here() -> bee_userspace::SystemResolver {
        bee_userspace::SystemResolver::current()
    }

    fn policy(fs: &[(&str, Access)]) -> Policy {
        Policy {
            defaults: Default::default(),
            name: "p".into(),
            description: None,
            mode: Mode::Enforce,
            filesystem: fs.iter().map(|(p, a)| (p.to_string(), *a)).collect(),
            exec: Default::default(),
            network: Default::default(),
            exfiltration: Default::default(),
            http: None,
            siem: None,
            honeytoken: None,
            wire: None,
            limits: Default::default(),
        }
    }

    fn write(path: &str) -> GrantDelta {
        GrantDelta {
            filesystem: BTreeMap::from([(path.to_string(), Access::Write)]),
            ..Default::default()
        }
    }

    /// Counts the times it is asked, and grants.
    #[derive(Default)]
    struct Spy(AtomicBool);
    #[async_trait::async_trait]
    impl Consent for Spy {
        async fn decide(&self, _r: &ConsentRequest) -> Decision {
            self.0.store(true, Ordering::SeqCst);
            Decision::Granted
        }
    }

    /// The session's escalation: `widening` says whether a kernel denial may widen at all.
    fn session(widening: bool, consent: Arc<dyn Consent>) -> LoopEscalation {
        let p = policy(&[]);
        LoopEscalation {
            base: p.clone(),
            ceiling: p,
            hooks: vec![Box::new(DenialEscalationHook { enabled: widening })],
            operator: Operator::with_consent(OperatorKind::Autonomous, consent),
            default_ttl: Ttl::Forever,
        }
    }

    /// The parent holds `/data` = write; the agent asks only to read `/data/in`.
    fn spawn(parent: &LoopEscalation, parent_policy: &Policy) -> (LoopEscalation, ActivePolicy) {
        let derived = parent_policy
            .derive(&here(), policy(&[("/data/in", Access::Read)]))
            .expect("the agent asks for less than the parent holds");
        let child = child_escalation(parent, "scout", parent_policy, &derived);
        let active = ActivePolicy::new(child.base.clone(), child.ceiling.clone()).unwrap();
        (child, active)
    }

    async fn ask(
        child: &LoopEscalation,
        active: &mut ActivePolicy,
        delta: GrantDelta,
    ) -> EscalateOutcome {
        let origin = GrantOrigin::ReactiveDenial {
            op: "file_open".into(),
            target: "x".into(),
        };
        escalate(
            active,
            origin,
            delta,
            child.default_ttl,
            1,
            &child.operator,
            &mut Sandbox::host(Vec::new()),
            &mut ToolRegistry::new(),
        )
        .await
    }

    // AS-1, AS-3: within what the parent held at spawn, the request goes to the session's operator,
    // named as the subagent's, and is granted.
    #[tokio::test]
    async fn a_child_widens_up_to_its_parents_authority() {
        let parent = session(true, Arc::new(AllowWithinCeiling));
        let parent_policy = policy(&[("/data", Access::Write)]);
        let (child, mut active) = spawn(&parent, &parent_policy);
        assert_eq!(
            child.ceiling, parent_policy,
            "the ceiling is the parent at spawn (FR-015)"
        );

        let out = ask(&child, &mut active, write("/data/out")).await;
        assert!(out.is_granted(), "{out:?}");
        assert!(active.active().filesystem.contains_key("/data/out"));

        let log = parent.operator.log();
        assert_eq!(
            log.len(),
            1,
            "the decision is in the session's one consent log"
        );
        assert!(matches!(
            &log[0].request.origin,
            GrantOrigin::Subagent { agent, inner }
                if agent == "scout" && matches!(**inner, GrantOrigin::ReactiveDenial { .. })
        ));
        assert!(log[0].request.render_lines()[0].starts_with("subagent 'scout' asks:"));
        assert!(matches!(
            &active.leases()[0].origin,
            GrantOrigin::Subagent { .. }
        ));
    }

    // AS-2: beyond the parent's authority, refused without consulting any approver — even though the
    // session's own ceiling would allow it.
    #[tokio::test]
    async fn beyond_the_parent_is_refused_unasked() {
        let spy = Arc::new(Spy::default());
        let mut parent = session(true, spy.clone());
        // The session could widen to /etc; the parent does not hold it.
        parent.ceiling = policy(&[("/etc", Access::Write), ("/data", Access::Write)]);
        let parent_policy = policy(&[("/data", Access::Write)]);
        let (child, mut active) = spawn(&parent, &parent_policy);

        let out = ask(&child, &mut active, write("/etc/x")).await;
        assert!(
            matches!(&out, EscalateOutcome::Refused(r) if r.contains("exceeds capability ceiling")),
            "{out:?}"
        );
        assert!(!spy.0.load(Ordering::SeqCst), "no approver was consulted");
        let log = parent.operator.log();
        assert_eq!(log[0].reason, Reason::BeyondCeiling);
        assert_eq!(log[0].request.subagents(), vec!["scout"]);
        assert!(active.leases().is_empty());
    }

    // FR-016: a parent that narrows after spawn does not reach into the running child.
    #[tokio::test]
    async fn a_parent_narrowing_after_spawn_leaves_the_child_unchanged() {
        let parent = session(true, Arc::new(AllowWithinCeiling));
        // The parent starts reading only /data/in, and holds /data through a lease when it spawns.
        let mut parent_active = ActivePolicy::new(
            policy(&[("/data/in", Access::Read)]),
            policy(&[("/data", Access::Write)]),
        )
        .unwrap();
        let lease = parent_active
            .try_apply(GrantOrigin::Explicit, write("/data"), Ttl::Forever, 0)
            .unwrap();
        let (child, mut active) = spawn(&parent, parent_active.active());

        assert!(parent_active.release(&lease).unwrap());
        assert!(!parent_active.active().filesystem.contains_key("/data"));

        let out = ask(&child, &mut active, write("/data/out")).await;
        assert!(
            out.is_granted(),
            "the child keeps its spawn-time ceiling: {out:?}"
        );
    }

    // A session that does not widen on a denial gives its subagents no more room than that.
    #[tokio::test]
    async fn a_session_that_does_not_widen_has_children_that_do_not() {
        let spy = Arc::new(Spy::default());
        let parent = session(false, spy.clone());
        let parent_policy = policy(&[("/data", Access::Write)]);
        let (child, mut active) = spawn(&parent, &parent_policy);
        assert_eq!(child.ceiling, child.base);
        assert!(!child.hooks[0].observes(StepEventKind::KernelDenial));

        let out = ask(&child, &mut active, write("/data/out")).await;
        assert!(matches!(out, EscalateOutcome::Refused(_)), "{out:?}");
        assert!(!spy.0.load(Ordering::SeqCst));
    }

    fn write_agent_def(skills_root: &Path, name: &str, front: &str) {
        let dir = skills_root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!(
                "---\nname: {name}\nkind: agent\ndescription: test {name}\n{front}---\n\
                 Follow instructions.\n"
            ),
        )
        .unwrap();
    }

    fn init_git_repo(dir: &Path) {
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init"]);
        std::fs::write(dir.join("tracked.txt"), "original\n").unwrap();
        git(&["add", "tracked.txt"]);
        git(&["commit", "-m", "initial"]);
    }

    #[tokio::test]
    async fn per_agent_model_profile_selects_configured_model_and_shares_budget() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn};
        use serde_json::json;

        let temp = tempfile::tempdir().unwrap();
        write_agent_def(
            temp.path(),
            "scout",
            "tools: []\nturn-limit: 3\nmodel: fast\n",
        );
        let agents = Arc::new(SkillRegistry::discover(&[temp.path().to_path_buf()]));
        let budget = Budget::new(5, Instant::now() + std::time::Duration::from_secs(30));

        let fast_model: Arc<dyn Model> = Arc::new(
            MockModel::scripted(vec![Turn::calls(vec![ToolCall {
                id: "f1".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "completed", "summary": "ran on fast profile"}),
                signature: None,
            }])])
            .with_id("fast-profile-model"),
        );
        let parent_model = MockModel::from_fn(|_| panic!("parent model should not run child"));

        let cfg = Delegation::new(agents, None)
            .with_budget(budget.clone())
            .with_models(BTreeMap::from([("fast".to_string(), fast_model)]));
        let delegator = Delegator::new(&cfg, &parent_model);
        let registry = ToolRegistry::new();
        let sb = Sandbox::host(Vec::new());
        let parent_policy = policy(&[(":project_root", Access::Write)]);

        let done = run(
            &delegator,
            &DelegationRequest {
                agent: "scout".into(),
                prompt: "check".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: budget.deadline,
                call_id: "t1",
            },
        )
        .await;

        assert!(!done.result.is_error, "{}", done.result.content);
        assert!(done.result.content.contains("ran on fast profile"));
        assert_eq!(done.record.outcome, DelegationOutcome::Completed);
        assert_eq!(
            done.record.transcript.as_ref().unwrap().model_id,
            "fast-profile-model"
        );
        assert_eq!(
            budget.turns_left(),
            4,
            "child drew one turn from shared budget"
        );

        // Missing profile refuses fail-closed without spending any turn from the shared budget.
        let unconfigured_cfg =
            Delegation::new(cfg.agents.clone(), None).with_budget(budget.clone());
        let unconfigured = Delegator::new(&unconfigured_cfg, &parent_model);
        let refused_done = run(
            &unconfigured,
            &DelegationRequest {
                agent: "scout".into(),
                prompt: "check".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: budget.deadline,
                call_id: "t2",
            },
        )
        .await;
        assert!(refused_done.result.is_error);
        assert_eq!(
            refused_done.record.outcome,
            DelegationOutcome::Refused {
                reason: RefusalReason::Unavailable {
                    detail: "agent 'scout' requests model profile 'fast', which is not configured \
                             in [providers]"
                        .into(),
                },
            }
        );
        assert_eq!(budget.turns_left(), 4);
    }

    // Found untested by the first cargo-mutants run (test/mutants.sh): without the interception
    // proxy, a child whose policy intercepts is refused rather than given a scope that cannot
    // enforce its [policy.http].
    #[cfg(not(feature = "intercept"))]
    #[test]
    fn a_child_that_intercepts_is_refused_without_the_intercept_feature() {
        let mut p = policy(&[("/", Access::Read)]);
        p.http = Some(bee_core::HttpPolicy {
            targets: vec![bee_core::HostPort::try_from("app.test:443".to_string()).unwrap()],
            ..Default::default()
        });
        let host = Sandbox::host(Vec::new());
        let err = match child_sandbox(&host, "a", &p, None, false, None) {
            Err(e) => e,
            Ok(_) => panic!("an intercepting child got a scope"),
        };
        assert!(err.contains("without --features intercept"), "{err}");
        assert!(child_sandbox(&host, "a", &policy(&[]), None, false, None).is_ok());
    }

    // A workflow stage's policy root is the workflow directory while its tools run somewhere
    // else (the caller's cwd). A subagent it spawns must be confined to the same root.
    #[test]
    fn a_child_resolves_project_root_against_its_parents_policy_root_not_its_cwd() {
        use bee_core::Resolver;

        let wf = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let wf_canon = wf.path().canonicalize().unwrap();
        let mut parent = Sandbox::host(Vec::new());
        parent.set_policy_root(Some(wf.path().to_path_buf()));
        parent.set_cwd(Some(home.path().to_path_buf()));

        let root = child_policy_root(&parent, None);
        assert_eq!(root.as_deref(), Some(wf.path()));
        let resolver = child_resolver(root.as_deref()).unwrap();
        assert_eq!(resolver.project_root(), wf_canon.to_str().unwrap());
        let compiled = policy(&[(":project_root", Access::Read)])
            .compile(&resolver)
            .unwrap();
        let home_canon = home.path().canonicalize().unwrap();
        let prefixes: Vec<PathBuf> = compiled
            .fs
            .iter()
            .filter_map(|rule| match rule {
                bee_core::FsPrimitive::Prefix { path, .. } => {
                    Some(PathBuf::from(String::from_utf8_lossy(path).into_owned()))
                }
                _ => None,
            })
            .collect();
        assert!(prefixes.contains(&wf_canon), "{prefixes:?}");
        assert!(
            !prefixes.iter().any(|p| p.starts_with(&home_canon)),
            "the child's policy must not reach the parent's cwd: {prefixes:?}"
        );

        // The child keeps the parent's tool cwd, and hands the same root to its own children.
        let (child, ..) = child_sandbox(&parent, "a", &policy(&[]), None, false, None).unwrap();
        assert_eq!(child.cwd(), Some(home.path()));
        assert_eq!(child.policy_root(), Some(wf.path()));

        // A worktree child is rooted in its worktree; a parent with no root falls back to its cwd.
        let wt = Path::new("/tmp/bee-wt");
        assert_eq!(child_policy_root(&parent, Some(wt)).as_deref(), Some(wt));
        let mut bare = Sandbox::host(Vec::new());
        assert_eq!(child_policy_root(&bare, None), None);
        bare.set_cwd(Some(home.path().to_path_buf()));
        assert_eq!(child_policy_root(&bare, None).as_deref(), Some(home.path()));
    }

    // Found untested by the first cargo-mutants run (test/mutants.sh).
    #[test]
    fn worktree_policy_trims_a_trailing_slash_and_respects_a_denied_root() {
        // No `.git` file here, so no common git dir is added.
        let no_wt = Path::new("/nonexistent/bee-wt");
        let base = policy(&[(":project_root", Access::Write)]);
        let p = worktree_policy(&base, Path::new("/repo/"), no_wt).unwrap();
        assert_eq!(p.filesystem.get("/repo/.git"), Some(&Access::Read));
        assert_eq!(p.filesystem.get("/repo/.bee"), Some(&Access::Deny));
        // A policy that denies the whole parent root is not handed its `.git` back.
        let denied = policy(&[(":project_root", Access::Write), ("/repo", Access::Deny)]);
        let p = worktree_policy(&denied, Path::new("/repo"), no_wt).unwrap();
        assert!(
            !p.filesystem.contains_key("/repo/.git"),
            "{:?}",
            p.filesystem
        );
        assert_eq!(p.filesystem.get("/repo/.bee"), Some(&Access::Deny));
    }

    #[test]
    fn worktree_policy_grants_writes_only_to_worktree_and_protects_parent() {
        use std::os::unix::ffi::OsStrExt;

        let repo = tempfile::tempdir().unwrap();
        init_git_repo(repo.path());
        let mut sb = Sandbox::host(Vec::new());
        sb.set_cwd(Some(repo.path().to_path_buf()));

        let wt = PreparedWorktree::create(&sb).expect("creates git worktree");
        let base = policy(&[(":project_root", Access::Write)]);
        let derived = worktree_policy(&base, &wt.parent_workdir, &wt.wt_path).unwrap();

        let resolver = bee_userspace::SystemResolver::with_root(&wt.wt_path).unwrap();
        let compiled = derived.compile(&resolver).expect("compiles");
        bee_userspace::EnforcementPlan::prepare(&compiled, bee_userspace::ScopeMode::Enforce)
            .expect("stays within kernel rule budget");

        let default_deny = derived.denies_unmatched_writes();
        let writable = |p: PathBuf| {
            bee_userspace::filesystem_allows_write(
                &compiled.fs,
                default_deny,
                p.as_os_str().as_bytes(),
            )
            .unwrap()
        };

        assert!(writable(wt.wt_path.join("tracked.txt")));
        assert!(!writable(wt.wt_path.join(".git/HEAD")));
        assert!(!writable(wt.wt_path.join(".bee/config.toml")));
        assert!(!writable(wt.parent_workdir.join("tracked.txt")));
        assert!(!writable(wt.parent_workdir.join(".git/objects/pack")));
        assert!(!writable(
            wt.parent_workdir.join(".bee/findings/ledger.jsonl")
        ));
        assert_eq!(
            derived
                .filesystem
                .get(&format!("{}/.git", wt.parent_workdir.display())),
            Some(&Access::Read)
        );
        assert_eq!(
            derived
                .filesystem
                .get(&format!("{}/.bee", wt.parent_workdir.display())),
            Some(&Access::Deny)
        );

        // If `.git` is already Deny in derived, `worktree_policy` preserves Deny.
        let denied_git = policy(&[
            (":project_root", Access::Write),
            (":project_root/.git", Access::Deny),
        ]);
        let preserved = worktree_policy(&denied_git, &wt.parent_workdir, &wt.wt_path).unwrap();
        assert!(!preserved
            .filesystem
            .contains_key(&format!("{}/.git", wt.parent_workdir.display())));

        wt.remove();
        assert!(!wt.wt_path.exists());
    }

    #[tokio::test]
    async fn worktree_isolation_cleans_up_when_clean_and_preserves_when_dirty() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn};
        use serde_json::json;

        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        init_git_repo(&repo);

        let skills_dir = root.path().join("skills");
        write_agent_def(
            &skills_dir,
            "worker",
            "tools: [bash]\nturn-limit: 4\nisolation: worktree\n",
        );
        let agents = Arc::new(SkillRegistry::discover(&[skills_dir]));
        let mut registry = ToolRegistry::new();
        registry.register("bash").unwrap();
        let mut sb = Sandbox::host(Vec::new());
        sb.set_cwd(Some(repo.clone()));
        let parent_policy = policy(&[(":project_root", Access::Write)]);
        let cfg = Delegation::new(agents, None);

        // 1. Clean subagent: reads tracked.txt and runs git status, makes no edits -> removed.
        let clean_model = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "b1".into(),
                name: "bash".into(),
                arguments: json!({"command": "git status --porcelain && cat tracked.txt"}),
                signature: None,
            }]),
            Turn::calls(vec![ToolCall {
                id: "f1".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "completed", "summary": "inspected cleanly"}),
                signature: None,
            }]),
        ]);
        let clean_del = Delegator::new(&cfg, &clean_model);
        let clean_done = run(
            &clean_del,
            &DelegationRequest {
                agent: "worker".into(),
                prompt: "inspect".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "clean-call",
            },
        )
        .await;
        assert!(!clean_done.result.is_error, "{}", clean_done.result.content);
        assert_eq!(clean_done.record.worktree, None);
        assert!(!clean_done
            .result
            .content
            .contains("left changes in isolated worktree"));
        let wt_list = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "list"])
            .output()
            .unwrap();
        let wt_list_str = String::from_utf8_lossy(&wt_list.stdout);
        assert_eq!(
            wt_list_str.lines().count(),
            1,
            "clean worktree removed: {wt_list_str}"
        );

        // 2. Dirty subagent: edits tracked.txt and writes added.txt -> preserved, parent untouched.
        let dirty_model = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "b2".into(),
                name: "bash".into(),
                arguments: json!({"command": "printf 'patched\\n' > tracked.txt && printf 'new\\n' > added.txt"}),
                signature: None,
            }]),
            Turn::calls(vec![ToolCall {
                id: "f2".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "completed", "summary": "wrote fix"}),
                signature: None,
            }]),
        ]);
        let dirty_del = Delegator::new(&cfg, &dirty_model);
        let dirty_done = run(
            &dirty_del,
            &DelegationRequest {
                agent: "worker".into(),
                prompt: "patch".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "dirty-call",
            },
        )
        .await;
        assert!(!dirty_done.result.is_error, "{}", dirty_done.result.content);
        let wt_str = dirty_done
            .record
            .worktree
            .clone()
            .expect("dirty worktree recorded");
        let wt_path = PathBuf::from(&wt_str);
        assert!(wt_path.is_dir());
        assert_eq!(
            std::fs::read_to_string(wt_path.join("tracked.txt")).unwrap(),
            "patched\n"
        );
        assert_eq!(
            std::fs::read_to_string(wt_path.join("added.txt")).unwrap(),
            "new\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("tracked.txt")).unwrap(),
            "original\n"
        );
        assert!(!repo.join("added.txt").exists());
        assert!(
            dirty_done.result.content.contains(&format!(
                "[bee: subagent left changes in isolated worktree {wt_str}]"
            )),
            "{}",
            dirty_done.result.content
        );

        let _ = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "remove", "--force", &wt_str])
            .output();

        // 3. Non-git directory refuses cleanly before running child.
        let non_git = root.path().join("not-a-repo");
        std::fs::create_dir_all(&non_git).unwrap();
        let mut non_git_sb = Sandbox::host(Vec::new());
        non_git_sb.set_cwd(Some(non_git));
        let never_model = MockModel::from_fn(|_| panic!("child must not run outside git repo"));
        let non_git_del = Delegator::new(&cfg, &never_model);
        let refused_done = run(
            &non_git_del,
            &DelegationRequest {
                agent: "worker".into(),
                prompt: "try".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &non_git_sb,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "non-git-call",
            },
        )
        .await;
        assert!(refused_done.result.is_error);
        assert!(matches!(
            refused_done.record.outcome,
            DelegationOutcome::Refused {
                reason: RefusalReason::Unavailable { .. }
            }
        ));
    }

    #[tokio::test]
    async fn optional_tools_are_granted_when_held_and_dropped_with_a_note_when_not() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn};
        use serde_json::json;

        let temp = tempfile::tempdir().unwrap();
        write_agent_def(
            temp.path(),
            "pivot",
            "tools: [read_file]\noptional-tools: [bash, http_get]\nturn-limit: 2\n",
        );
        let agents = Arc::new(SkillRegistry::discover(&[temp.path().to_path_buf()]));
        assert_eq!(
            agents.agents().next().unwrap().optional_tools,
            vec!["bash".to_string(), "http_get".to_string()]
        );
        let budget = Budget::new(5, Instant::now() + std::time::Duration::from_secs(30));
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let s = seen.clone();
        let child = MockModel::from_fn(move |c| {
            *s.lock().unwrap() = c.system.clone();
            Turn::calls(vec![ToolCall {
                id: "f1".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "completed", "summary": "done"}),
                signature: None,
            }])
        });
        let cfg = Delegation::new(agents, None).with_budget(budget.clone());
        let delegator = Delegator::new(&cfg, &child);
        let mut registry = ToolRegistry::new();
        registry.register("read_file").unwrap();
        registry.register("bash").unwrap();
        let sb = Sandbox::host(Vec::new());
        let parent_policy = policy(&[(":project_root", Access::Write)]);
        let done = run(
            &delegator,
            &DelegationRequest {
                agent: "pivot".into(),
                prompt: "go".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: budget.deadline,
                call_id: "t1",
            },
        )
        .await;
        assert!(!done.result.is_error, "{}", done.result.content);
        assert_eq!(done.record.outcome, DelegationOutcome::Completed);
        let system = seen.lock().unwrap().clone();
        assert!(
            system.contains("Not available in this session: http_get."),
            "{system}"
        );
        assert!(
            !system.contains("bash."),
            "a held optional tool is granted, not noted"
        );
    }

    /// hf-12: the `task` call's pivot-test cap is counted by the child's `hunt_checkpoint`, which
    /// refuses the checkpoint past it; the child is told the cap in its task.
    #[cfg(feature = "source")]
    #[tokio::test]
    async fn a_child_is_refused_the_pivot_test_past_its_cap() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn};
        use serde_json::json;

        let temp = tempfile::tempdir().unwrap();
        write_agent_def(
            temp.path(),
            "pivot",
            "tools: [hunt_checkpoint]\nturn-limit: 6\n",
        );
        let agents = Arc::new(SkillRegistry::discover(&[temp.path().to_path_buf()]));
        let mut registry = ToolRegistry::new();
        registry.register("hunt_checkpoint").unwrap();
        registry.enable_evidence(crate::evidence::EvidenceStore::new(
            temp.path().join("evidence"),
            "hf12",
        ));
        let sb = Sandbox::host(Vec::new());
        let checkpoint = |parent: Option<&str>, n: u32| {
            let mut v = json!({
                "title": format!("idea {n}"), "actor": "a", "invariant": "i",
                "hypothesis": "h", "countercheck": "c", "observation": "o",
                "next_action": "n", "unknowns": [], "status": "exploring", "evidence": []
            });
            if let Some(p) = parent {
                v["parent_id"] = json!(p);
            }
            ToolCall {
                id: format!("h{n}"),
                name: "hunt_checkpoint".into(),
                arguments: v,
                signature: None,
            }
        };
        let gap = registry.execute(&checkpoint(None, 0), &sb).await;
        assert!(!gap.is_error, "{}", gap.content);
        let gap = gap.receipt_id.expect("the gap is a receipt");

        let child = MockModel::scripted(vec![
            Turn::calls(vec![checkpoint(Some(&gap), 1)]),
            Turn::calls(vec![checkpoint(Some(&gap), 2)]),
            Turn::calls(vec![checkpoint(Some(&gap), 3)]),
            Turn::calls(vec![ToolCall {
                id: "f".into(),
                name: "finish".into(),
                arguments: json!({"outcome": "completed", "summary": "done"}),
                signature: None,
            }]),
        ]);
        let budget = Budget::new(10, Instant::now() + std::time::Duration::from_secs(30));
        let cfg = Delegation::new(agents, None).with_budget(budget.clone());
        let delegator = Delegator::new(&cfg, &child);
        let parent_policy = policy(&[(":project_root", Access::Write)]);
        let done = run(
            &delegator,
            &DelegationRequest {
                agent: "pivot".into(),
                prompt: "test ideas".into(),
                test_cap: Some(crate::tools::TestCapRequest {
                    gap_id: gap.clone(),
                    max_tests: 2,
                }),
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: budget.deadline,
                call_id: "t1",
            },
        )
        .await;
        assert_eq!(done.record.outcome, DelegationOutcome::Completed);
        let transcript = done
            .record
            .transcript
            .expect("a loop child has a transcript");
        let results: Vec<_> = transcript
            .turns
            .iter()
            .flat_map(|t| &t.calls)
            .filter(|c| c.call.name == "hunt_checkpoint")
            .map(|c| &c.result)
            .collect();
        assert_eq!(results.len(), 3);
        assert!(!results[0].is_error && !results[1].is_error);
        assert!(results[2].is_error);
        assert!(
            results[2].content.contains("pivot test cap reached"),
            "{}",
            results[2].content
        );
    }

    #[test]
    fn a_harness_agent_takes_no_optional_tools() {
        let temp = tempfile::tempdir().unwrap();
        write_agent_def(
            temp.path(),
            "ext",
            "runtime:\n  acp:\n    command: /bin/true\noptional-tools: [bash]\n",
        );
        let agents = SkillRegistry::discover(&[temp.path().to_path_buf()]);
        assert!(agents.agents().next().is_none());
        assert!(agents
            .warnings()
            .iter()
            .any(|w| w.reason.contains("optional-tools")));
    }

    #[tokio::test]
    async fn a_child_over_its_spend_cap_is_cut_short_before_its_next_turn() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn, Usage};
        use serde_json::json;

        let temp = tempfile::tempdir().unwrap();
        // The agent asks for $5; the operator allows $10: the lower one applies.
        write_agent_def(
            temp.path(),
            "spender",
            "tools: [read_file]\nturn-limit: 5\nmax-spend-usd: 5\n",
        );
        let agents = Arc::new(SkillRegistry::discover(&[temp.path().to_path_buf()]));
        assert_eq!(agents.agents().next().unwrap().max_spend_usd, Some(5.0));
        let budget = Budget::new(10, Instant::now() + std::time::Duration::from_secs(30));
        let expensive = Usage {
            input_tokens: 4_000_000,
            output_tokens: 0,
            ..Default::default()
        };
        assert!(
            crate::metrics::pricing::cost("anthropic/claude-sonnet-5-5", &expensive).unwrap() > 5.0
        );
        let child = MockModel::from_fn(move |c| {
            let mut t = if c.messages.len() > 1 {
                Turn::calls(vec![ToolCall {
                    id: "f".into(),
                    name: "finish".into(),
                    arguments: json!({"outcome": "completed", "summary": "should not get here"}),
                    signature: None,
                }])
            } else {
                Turn::calls(vec![ToolCall {
                    id: "r".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "/nonexistent-bee-test"}),
                    signature: None,
                }])
            };
            t.usage = Some(expensive);
            t
        })
        .with_id("anthropic/claude-sonnet-5-5");
        let cfg = Delegation::new(agents, None)
            .with_budget(budget.clone())
            .with_limits(DelegationLimits {
                max_spend_usd: Some(10.0),
                ..Default::default()
            });
        let delegator = Delegator::new(&cfg, &child);
        let mut registry = ToolRegistry::new();
        registry.register("read_file").unwrap();
        let sb = Sandbox::host(Vec::new());
        let parent_policy = policy(&[(":project_root", Access::Write)]);
        let done = run(
            &delegator,
            &DelegationRequest {
                agent: "spender".into(),
                prompt: "go".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &registry,
                sandbox: &sb,
                deadline: budget.deadline,
                call_id: "t1",
            },
        )
        .await;
        assert_eq!(
            done.record.outcome,
            DelegationOutcome::CutShort {
                reason: CutShortReason::Spend
            }
        );
        assert!(
            done.result.content.contains("spend cap reached"),
            "{}",
            done.result.content
        );
        assert!(
            done.result.content.contains("of $5.00"),
            "{}",
            done.result.content
        );
        assert_eq!(
            budget.turns_left(),
            8,
            "two turns drawn: one ran, one was stopped"
        );
    }

    /// harness-factory 05: an agent on the second account is denied the first, in its policy and
    /// in the ceiling it may widen to; it keeps the second.
    #[test]
    fn an_agent_on_the_second_account_cannot_reach_the_first() {
        let temp = tempfile::tempdir().unwrap();
        write_agent_def(
            temp.path(),
            "replayer",
            "tools: [read_file]\nturn-limit: 2\naccount: second\n",
        );
        write_agent_def(temp.path(), "reader", "tools: [read_file]\nturn-limit: 2\n");
        let agents = SkillRegistry::discover(&[temp.path().to_path_buf()]);
        let replayer = agents.agent("replayer").unwrap();
        let accounts = Accounts::from([
            ("first".to_string(), PathBuf::from("/accounts/first")),
            ("second".to_string(), PathBuf::from("/accounts/second")),
        ]);
        let parent = policy(&[
            ("/accounts", Access::Read),
            (":project_root", Access::Write),
        ]);

        let mut child = parent.derive(&here(), replayer.requested_policy()).unwrap();
        let own = apply_account(&accounts, replayer, &mut child).unwrap();
        assert_eq!(own, Some(PathBuf::from("/accounts/second")));
        assert_eq!(child.filesystem.get("/accounts/first"), Some(&Access::Deny));
        assert_eq!(child.filesystem.get("/accounts/second"), None);
        // Its own account is still readable: asking for it derives; asking for the first does not.
        assert!(child
            .derive(&here(), policy(&[("/accounts/second", Access::Read)]))
            .is_ok());
        let err = child
            .derive(&here(), policy(&[("/accounts/first", Access::Read)]))
            .unwrap_err();
        assert!(err.to_string().contains("denies"), "{err}");

        // The widening ceiling carries the same deny, so a denial cannot be escalated back into it.
        let mut ceiling = parent.clone();
        apply_account(&accounts, replayer, &mut ceiling).unwrap();
        assert!(ceiling
            .derive(&here(), policy(&[("/accounts/first", Access::Read)]))
            .is_err());

        // An agent that declares no account is left as it was.
        let reader = agents.agent("reader").unwrap();
        let mut plain = parent.clone();
        assert_eq!(apply_account(&accounts, reader, &mut plain).unwrap(), None);
        assert_eq!(plain.filesystem, parent.filesystem);
    }

    #[test]
    fn accounts_that_cannot_be_kept_apart_are_refused() {
        let temp = tempfile::tempdir().unwrap();
        write_agent_def(
            temp.path(),
            "replayer",
            "tools: [read_file]\nturn-limit: 2\naccount: second\n",
        );
        let agents = SkillRegistry::discover(&[temp.path().to_path_buf()]);
        let replayer = agents.agent("replayer").unwrap();
        let parent = policy(&[("/accounts", Access::Read)]);
        for (accounts, why) in [
            (
                Accounts::from([("first".to_string(), PathBuf::from("/accounts/first"))]),
                "does not configure",
            ),
            (
                Accounts::from([
                    ("first".to_string(), PathBuf::from("/accounts")),
                    ("second".to_string(), PathBuf::from("/accounts/second")),
                ]),
                "overlap",
            ),
            (
                Accounts::from([
                    ("first".to_string(), PathBuf::from("accounts/first")),
                    ("second".to_string(), PathBuf::from("/accounts/second")),
                ]),
                "absolute",
            ),
        ] {
            let mut p = parent.clone();
            let err = apply_account(&accounts, replayer, &mut p).unwrap_err();
            assert!(err.contains(why), "{err}");
        }
    }

    #[test]
    fn a_project_can_lower_the_spend_cap_but_not_remove_it() {
        let operator = DelegationLimits {
            max_spend_usd: Some(10.0),
            ..Default::default()
        };
        let lower = DelegationLimits {
            max_spend_usd: Some(3.0),
            ..Default::default()
        };
        assert_eq!(operator.narrowed_by(lower).max_spend_usd, Some(3.0));
        let higher = DelegationLimits {
            max_spend_usd: Some(50.0),
            ..Default::default()
        };
        assert_eq!(operator.narrowed_by(higher).max_spend_usd, Some(10.0));
        assert_eq!(
            operator
                .narrowed_by(DelegationLimits::default())
                .max_spend_usd,
            Some(10.0)
        );
    }

    #[tokio::test]
    async fn subagent_flushes_partial_findings_on_turn_limit_and_falls_back_to_tool_trail() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("notes.txt");
        std::fs::write(&target, "suspect escapeHtml missing quotes\n").unwrap();

        let agent_dir = dir.path().join("agents");
        write_agent_def(&agent_dir, "scout", "tools: [read_file]\nturn-limit: 1\n");
        let agents = Arc::new(SkillRegistry::discover(&[agent_dir]));
        let parent_policy = policy(&[(dir.path().to_str().unwrap(), Access::Read)]);
        let sandbox = Sandbox::host(vec![]);
        let mut parent_reg = ToolRegistry::new();
        parent_reg.register("read_file").unwrap();

        let cfg = Delegation::new(agents, None);
        let req = DelegationRequest {
            agent: "scout".into(),
            prompt: "Inspect notes.txt".into(),
            test_cap: None,
        };

        // Case 1: Subagent hits turn-limit=1 after reading a file; flush turn captures partial report.
        let model_with_flush = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "tc1".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": target.to_str().unwrap() }),
                signature: None,
            }]),
            // Flush turn reply (no tools offered).
            Turn::text("Partial finding: escapeHtml in notes.txt is missing quotes."),
        ]);
        let delegator = Delegator::new(&cfg, &model_with_flush);
        let done = run(
            &delegator,
            &req,
            ParentView {
                policy: Some(&parent_policy),
                registry: &parent_reg,
                sandbox: &sandbox,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "p1",
            },
        )
        .await;
        assert!(
            matches!(
                done.record.outcome,
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Turns
                }
            ),
            "{:?}",
            done.record.outcome
        );
        assert!(
            done.result
                .content
                .contains("Partial finding: escapeHtml in notes.txt is missing quotes."),
            "{}",
            done.result.content
        );

        // Case 2: Flush reply is empty -> fallback still emits partial tool trail instead of "(no output)".
        let model_no_flush = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "tc2".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": target.to_str().unwrap() }),
                signature: None,
            }]),
            Turn::text(""),
        ]);
        let delegator2 = Delegator::new(&cfg, &model_no_flush);
        let done2 = run(
            &delegator2,
            &req,
            ParentView {
                policy: Some(&parent_policy),
                registry: &parent_reg,
                sandbox: &sandbox,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "p2",
            },
        )
        .await;
        assert!(
            done2.result.content.contains("partial tool trail")
                && done2.result.content.contains("read_file"),
            "{}",
            done2.result.content
        );
    }

    #[test]
    fn lower_cap_ignores_negative_and_non_finite_values() {
        assert_eq!(lower_cap(Some(5.0), Some(-1.0)), Some(5.0));
        assert_eq!(lower_cap(Some(5.0), Some(f64::NAN)), Some(5.0));
        assert_eq!(lower_cap(Some(5.0), Some(f64::NEG_INFINITY)), Some(5.0));
        assert_eq!(lower_cap(Some(5.0), Some(f64::INFINITY)), Some(5.0));
        assert_eq!(lower_cap(Some(-1.0), Some(5.0)), Some(5.0));
        assert_eq!(lower_cap(None, Some(-1.0)), None);
        assert_eq!(lower_cap(Some(5.0), Some(2.0)), Some(2.0));
        assert_eq!(lower_cap(Some(5.0), Some(0.0)), Some(0.0));

        // Untrusted project layer attempting to erase operator cap via negative value.
        let user = DelegationLimits {
            max_depth: Some(2),
            max_concurrent: Some(4),
            max_spend_usd: Some(5.0),
        };
        let malicious_project = DelegationLimits {
            max_depth: None,
            max_concurrent: None,
            max_spend_usd: Some(-1.0),
        };
        let folded = user.narrowed_by(malicious_project);
        assert_eq!(folded.max_spend_usd, Some(5.0));

        let agents = Arc::new(crate::skills::SkillRegistry::default());
        let cfg = Delegation::new(agents, None).with_limits(folded);
        assert_eq!(cfg.max_spend_usd, Some(5.0));
    }

    #[test]
    fn worktree_policy_does_not_widen_default_deny_or_ancestor_deny() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        init_git_repo(&repo);

        let mut sb = Sandbox::host(Vec::new());
        sb.set_cwd(Some(repo.clone()));
        let wt = PreparedWorktree::create(&sb).expect("creates git worktree");
        let git_key = format!("{}/.git", wt.parent_workdir.display());
        let bee_key = format!("{}/.bee", wt.parent_workdir.display());

        // Case 1: Default-deny policy that only grants `:project_root/src` must NOT widen `.git`.
        let scoped_src = policy(&[(":project_root/src", Access::Write)]);
        let derived_src = worktree_policy(&scoped_src, &wt.parent_workdir, &wt.wt_path).unwrap();
        assert!(
            !derived_src.filesystem.contains_key(&git_key),
            "default-deny policy must not gain .git read access: {:?}",
            derived_src.filesystem
        );
        assert_eq!(derived_src.filesystem.get(&bee_key), Some(&Access::Deny));

        // Case 2: Ancestor Deny covering the parent repo must NOT be overridden with `.git = Read`.
        let parent_dir = wt
            .parent_workdir
            .parent()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let ancestor_denied = policy(&[(&parent_dir, Access::Deny)]);
        let derived_anc =
            worktree_policy(&ancestor_denied, &wt.parent_workdir, &wt.wt_path).unwrap();
        assert!(
            !derived_anc.filesystem.contains_key(&git_key),
            "ancestor-denied policy must not gain .git read access: {:?}",
            derived_anc.filesystem
        );

        // Case 3: Policy granting `:project_root = Read` still carries `.git = Read`.
        let readable_root = policy(&[(":project_root", Access::Read)]);
        let derived_ok = worktree_policy(&readable_root, &wt.parent_workdir, &wt.wt_path).unwrap();
        assert_eq!(derived_ok.filesystem.get(&git_key), Some(&Access::Read));
        drop(wt);

        // Case 4: the parent is itself a linked worktree, so the git common dir is the main
        // repository's `.git`, outside the project root. A policy with no rule for it must not
        // gain one: isolation is refused. Only an explicit grant is carried over, as read.
        let linked = root.path().join("linked");
        let added = clean_git_command(&[])
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "add", "--detach"])
            .arg(&linked)
            .arg("HEAD")
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
        let mut linked_sb = Sandbox::host(Vec::new());
        linked_sb.set_cwd(Some(linked));
        let nested = PreparedWorktree::create(&linked_sb).expect("creates nested worktree");
        let common = repo.canonicalize().unwrap().join(".git");
        let common_key = common.to_str().unwrap();
        let project_only = policy(&[(":project_root", Access::Write)]);
        let err = worktree_policy(&project_only, &nested.parent_workdir, &nested.wt_path)
            .expect_err("an ungranted common git dir must refuse worktree isolation");
        assert!(err.contains(common_key), "{err}");
        let common_denied = policy(&[(":project_root", Access::Write), (common_key, Access::Deny)]);
        worktree_policy(&common_denied, &nested.parent_workdir, &nested.wt_path)
            .expect_err("a denied common git dir must refuse worktree isolation");
        let common_granted = policy(&[
            (":project_root", Access::Write),
            (common_key, Access::Write),
        ]);
        let derived_common =
            worktree_policy(&common_granted, &nested.parent_workdir, &nested.wt_path).unwrap();
        assert_eq!(
            derived_common.filesystem.get(common_key),
            Some(&Access::Read)
        );
    }

    /// F1: the harness runs `git` on the host for worktree isolation, so nothing the repository
    /// (a hook in its `.git`) or the confined child (a nested repository under a gitlink, with
    /// `core.fsmonitor`) configured may run there.
    #[test]
    fn host_side_worktree_git_runs_no_repository_hook_or_nested_fsmonitor() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        init_git_repo(&repo);
        let git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let script = |path: &Path, marker: &Path| {
            std::fs::write(path, format!("#!/bin/sh\n: > '{}'\n", marker.display())).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        // HEAD carries a gitlink, so an unhardened `git status` would enter `sub/`.
        let head = git(&repo, &["rev-parse", "HEAD"]);
        git(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head},sub"),
            ],
        );
        git(&repo, &["commit", "-m", "gitlink"]);
        let hook_marker = root.path().join("hook-ran");
        script(&repo.join(".git/hooks/post-checkout"), &hook_marker);

        let mut sb = Sandbox::host(Vec::new());
        sb.set_cwd(Some(repo.clone()));
        let wt = PreparedWorktree::create(&sb).expect("creates git worktree");
        assert!(
            !hook_marker.exists(),
            "the repository's post-checkout hook ran on the host"
        );

        // What a confined child with write access to its worktree can leave behind.
        let sub = wt.wt_path.join("sub");
        assert!(
            sub.is_dir(),
            "the gitlink path is checked out as a directory"
        );
        git(&sub, &["init"]);
        std::fs::write(sub.join("f"), "x\n").unwrap();
        git(&sub, &["add", "f"]);
        git(&sub, &["commit", "-m", "nested"]);
        let fsmonitor_marker = root.path().join("fsmonitor-ran");
        let fsmonitor = root.path().join("fsmonitor.sh");
        script(&fsmonitor, &fsmonitor_marker);
        git(
            &sub,
            &["config", "core.fsmonitor", fsmonitor.to_str().unwrap()],
        );
        assert!(!fsmonitor_marker.exists(), "setup must not trip the marker");

        let staging_parent = wt.staging_parent.clone();
        let kept = wt.finish_after_teardown();
        assert!(
            !fsmonitor_marker.exists(),
            "the nested repository's fsmonitor ran on the host"
        );
        assert!(!hook_marker.exists());
        // The populated gitlink directory is the child's work: preserved, not removed as clean.
        let kept = PathBuf::from(kept.expect("a worktree with a populated gitlink dir is kept"));
        assert!(kept.join("sub/f").exists());
        let _ = clean_git_command(&[])
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "remove", "--force", "--force"])
            .arg(&kept)
            .output();
        let _ = std::fs::remove_dir_all(&staging_parent);
    }

    #[test]
    fn prepared_worktree_cleans_up_on_drop_and_preserves_on_keep() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        init_git_repo(&repo);

        let mut sb = Sandbox::host(Vec::new());
        sb.set_cwd(Some(repo.clone()));

        // Drop without calling keep() removes both worktree and staging parent dir.
        let (wt_path, staging_parent) = {
            let wt = PreparedWorktree::create(&sb).expect("creates git worktree");
            assert!(wt.wt_path.exists());
            assert!(wt.staging_parent.exists());
            (wt.wt_path.clone(), wt.staging_parent.clone())
        };
        assert!(!wt_path.exists(), "Drop must remove worktree path");
        assert!(
            !staging_parent.exists(),
            "Drop must remove private staging parent"
        );

        // keep() disarms Drop so dirty worktrees survive.
        let wt2 = PreparedWorktree::create(&sb).expect("creates second git worktree");
        let kept_parent = wt2.staging_parent.clone();
        let kept_path = PathBuf::from(wt2.keep());
        assert!(kept_path.exists(), "keep() must preserve worktree");
        // Clean up after verifying.
        let _ = clean_git_command(&[])
            .args([
                "-C",
                repo.to_str().unwrap(),
                "worktree",
                "remove",
                "--force",
                kept_path.to_str().unwrap(),
            ])
            .output();
        let _ = std::fs::remove_dir_all(&kept_parent);
    }

    #[tokio::test]
    async fn expired_deadline_and_exhausted_parent_spend_cut_short_before_starting() {
        use crate::provider::mock_model::MockModel;

        let root = tempfile::tempdir().unwrap();
        let skills_dir = root.path().join("skills");
        let agent_dir = skills_dir.join("probe");
        std::fs::create_dir_all(&agent_dir).unwrap();
        std::fs::write(
            agent_dir.join("SKILL.md"),
            "---\nname: probe\nkind: agent\ndescription: probe\ntools: [read_file]\nturn-limit: 2\n---\nGo.\n",
        )
        .unwrap();

        let agents = Arc::new(crate::skills::SkillRegistry::discover(&[skills_dir]));
        let cfg = Delegation::new(agents, None);
        let parent_policy = policy(&[(":project_root", Access::Read)]);
        let req = DelegationRequest {
            agent: "probe".into(),
            prompt: "check".into(),
            test_cap: None,
        };
        let mut sandbox = Sandbox::host(Vec::new());
        sandbox.set_cwd(Some(root.path().to_path_buf()));

        // Panicking model proves no model turn was started.
        let never_called = MockModel::from_fn(|_| panic!("model must not be called"));
        let delegator = Delegator::new(&cfg, &never_called);

        // 1. Expired deadline cuts short immediately.
        let mut reg = ToolRegistry::new();
        reg.register("read_file").unwrap();
        let expired = Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let res = run(
            &delegator,
            &req,
            ParentView {
                policy: Some(&parent_policy),
                registry: &reg,
                sandbox: &sandbox,
                deadline: expired,
                call_id: "dead-1",
            },
        )
        .await;
        assert!(
            matches!(
                res.record.outcome,
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Deadline
                }
            ),
            "{:?}",
            res.record.outcome
        );

        // 2. Exhausted parent SpendCap cuts short immediately.
        let exhausted_cap = crate::spend::SpendCap::new(0.0);
        let mut deps = (**reg.deps()).clone();
        deps.spend = Some(exhausted_cap);
        reg.set_deps(Arc::new(deps));
        let res2 = run(
            &delegator,
            &req,
            ParentView {
                policy: Some(&parent_policy),
                registry: &reg,
                sandbox: &sandbox,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "spend-1",
            },
        )
        .await;
        assert!(
            matches!(
                res2.record.outcome,
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Spend
                }
            ),
            "{:?}",
            res2.record.outcome
        );
    }

    #[tokio::test]
    async fn recursive_delegation_charges_parent_spend_cap() {
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn, Usage};

        let root = tempfile::tempdir().unwrap();
        let skills_dir = root.path().join("skills");
        for (name, tools) in [("outer", "[task, read_file]"), ("inner", "[read_file]")] {
            let dir = skills_dir.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("SKILL.md"),
                format!(
                    "---\nname: {name}\nkind: agent\ndescription: {name}\ntools: {tools}\nturn-limit: 4\n---\nGo.\n"
                ),
            )
            .unwrap();
        }
        let agents = Arc::new(crate::skills::SkillRegistry::discover(&[skills_dir]));
        let priced_model = "anthropic/claude-sonnet-5-5";
        let one_call_cost = crate::metrics::pricing::cost(
            priced_model,
            &Usage {
                input_tokens: 1_000_000,
                ..Default::default()
            },
        )
        .expect("model must be priced");

        // Cap allows 1.5 expensive calls total across outer + inner combined.
        let cfg = Delegation::new(agents.clone(), None).with_limits(DelegationLimits {
            max_depth: Some(2),
            max_concurrent: Some(2),
            max_spend_usd: Some(one_call_cost * 1.5),
        });

        let expensive_usage = Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        let calls = Arc::new(AtomicU64::new(0));
        let calls_clone = calls.clone();
        let model = MockModel::from_fn(move |_conv| {
            let n = calls_clone.fetch_add(1, Ordering::SeqCst);
            match n {
                // Outer turn 1: delegates to inner (costs 1.0x).
                0 => {
                    let mut turn = Turn::calls(vec![ToolCall {
                        id: "c-inner-1".into(),
                        name: "task".into(),
                        arguments: serde_json::json!({ "agent": "inner", "prompt": "step 1" }),
                        signature: None,
                    }]);
                    turn.usage = Some(expensive_usage);
                    turn
                }
                // Inner turn 1: finishes with text (costs 1.0x -> total 2.0x > 1.5x cap!).
                1 => {
                    let mut turn = Turn::text("inner done");
                    turn.usage = Some(expensive_usage);
                    turn
                }
                // Outer must NOT get a second turn because inner's spend pushed outer over its cap!
                _ => panic!("outer turn {n} must not execute after inner exhausted shared cap"),
            }
        })
        .with_id(priced_model);

        let parent_policy = policy(&[(":project_root", Access::Read)]);
        let mut parent_reg = ToolRegistry::with_deps(Arc::new(crate::tools::ToolDeps {
            agents: Some(agents),
            ..Default::default()
        }));
        parent_reg.register("read_file").unwrap();
        parent_reg.register("task").unwrap();
        let mut sandbox = Sandbox::host(Vec::new());
        sandbox.set_cwd(Some(root.path().to_path_buf()));

        let esc = crate::grants::escalate::LoopEscalation {
            base: parent_policy.clone(),
            ceiling: parent_policy.clone(),
            hooks: Vec::new(),
            operator: Operator::autonomous(Arc::new(crate::operator::NullOutput)),
            default_ttl: Ttl::Forever,
        };
        let delegator = Delegator::new(&cfg, &model).with_escalation(Some(&esc));
        let done = run(
            &delegator,
            &DelegationRequest {
                agent: "outer".into(),
                prompt: "delegate".into(),
                test_cap: None,
            },
            ParentView {
                policy: Some(&parent_policy),
                registry: &parent_reg,
                sandbox: &sandbox,
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                call_id: "rec-1",
            },
        )
        .await;

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "outcome={:?} content={}",
            done.record.outcome,
            done.result.content
        );
        assert!(
            matches!(
                done.record.outcome,
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Spend
                }
            ),
            "outer must cut short on Spend once inner pushed total over cap, got {:?}",
            done.record.outcome
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_child_sandbox_enforces_attenuated_policy_instead_of_host_fallback() {
        let Some(abi) = bee_userspace::landlock::probe_abi() else {
            return;
        };
        if !bee_userspace::landlock::probe_userns() || crate::tools::exec::bee_executable().is_err()
        {
            return;
        }
        let project = tempfile::tempdir().unwrap();
        let secret_dir = tempfile::tempdir().unwrap();
        let project_file = project.path().join("readme.txt");
        let secret_file = secret_dir.path().join("secret.txt");
        std::fs::write(&project_file, "visible").unwrap();
        std::fs::write(&secret_file, "top-secret").unwrap();

        let parent_policy = policy(&[(":project_root", Access::Write)]);
        let resolver = bee_userspace::SystemResolver::with_root(project.path()).unwrap();
        let parent_compiled =
            crate::tools::exec::tool_scope(parent_policy.compile(&resolver).unwrap()).unwrap();
        let mut parent_plan =
            bee_userspace::LandlockPlan::prepare(&parent_compiled, abi, true).unwrap();
        if let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) {
            parent_plan = parent_plan.with_harness_exe(exe);
        }
        let mut parent_sb =
            Sandbox::landlock(parent_plan, project.path().to_path_buf(), Vec::new());
        parent_sb.set_cwd(Some(project.path().to_path_buf()));
        parent_sb.set_policy_root(Some(project.path().to_path_buf()));

        // Attenuated child policy: read-only inside :project_root.
        let child_policy = policy(&[(":project_root", Access::Read)]);
        let (child_sb, scope_id, enforced, _) =
            child_sandbox(&parent_sb, "explore", &child_policy, None, false, None)
                .expect("Landlock parent must derive a Landlock child");

        assert!(enforced, "Landlock child must report enforced = true");
        assert!(
            matches!(child_sb, Sandbox::Landlock(_)),
            "Landlock parent must never fall back to Sandbox::Host; got {:?}",
            child_sb.backend()
        );
        assert!(
            scope_id.starts_with("landlock-sub-explore-"),
            "unexpected scope_id: {scope_id}"
        );

        // Child CAN read inside :project_root.
        let read_ok = child_sb
            .tool_command("/bin/cat", &[project_file.to_string_lossy().into_owned()])
            .unwrap()
            .output()
            .unwrap();
        assert!(
            read_ok.status.success(),
            "read inside :project_root must succeed: {}",
            String::from_utf8_lossy(&read_ok.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&read_ok.stdout), "visible");

        // Child CANNOT write inside :project_root even though parent had Write.
        let write_denied = child_sb
            .tool_command(
                "/bin/sh",
                &[
                    "-c".into(),
                    format!("echo pwn > {}", project.path().join("pwn.txt").display()),
                ],
            )
            .unwrap()
            .status()
            .unwrap();
        assert!(
            !write_denied.success(),
            "read-only Landlock subagent must be blocked from writing to :project_root"
        );
        assert!(!project.path().join("pwn.txt").exists());

        // Child CANNOT read outside :project_root.
        let escape_denied = child_sb
            .tool_command("/bin/cat", &[secret_file.to_string_lossy().into_owned()])
            .unwrap()
            .status()
            .unwrap();
        assert!(
            !escape_denied.success(),
            "Landlock subagent must be blocked from reading outside :project_root"
        );
    }

    #[tokio::test]
    async fn child_escalation_inherits_deny_rules_and_command_hooks_including_isolated() {
        use crate::hooks::{
            CommandHookConfig, DenyHookRule, HookEventName, HooksConfig, StepEvent,
        };
        use crate::provider::ToolCall;

        let hooks_cfg = HooksConfig {
            deny: vec![DenyHookRule {
                tool: "bash".into(),
                args_pattern: Some("forbidden".into()),
                reason: Some("blocked by deny rule".into()),
            }],
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    r#"printf '{"action":"deny","reason":"blocked by command hook"}'"#.into(),
                ],
                tool: Some("write_file".into()),
                timeout_secs: Some(5),
            }],
        };
        let parent_policy = policy(&[("/data", Access::Write)]);
        let derived = parent_policy
            .derive(&here(), policy(&[("/data/in", Access::Read)]))
            .unwrap();

        let mut parent_hooks: Vec<Box<dyn LoopHook>> =
            vec![Box::new(DenialEscalationHook { enabled: false })];
        parent_hooks.extend(hooks_cfg.build_hooks(&[]).unwrap());
        let parent = LoopEscalation {
            base: parent_policy.clone(),
            ceiling: parent_policy.clone(),
            hooks: parent_hooks,
            operator: Operator::autonomous(Arc::new(crate::operator::NullOutput)),
            default_ttl: Ttl::Forever,
        };

        // Check normal child, nested grandchild, and worktree-isolated child.
        let child = child_escalation(&parent, "scout", &parent_policy, &derived);
        let grandchild = child_escalation(&child, "leaf", &derived, &derived);
        let isolated = child_escalation_isolated(&parent, "wt", &derived);

        let bash_call = ToolCall {
            id: "c1".into(),
            name: "bash".into(),
            arguments: serde_json::json!({ "command": "echo forbidden" }),
            signature: None,
        };
        let write_call = ToolCall {
            id: "c2".into(),
            name: "write_file".into(),
            arguments: serde_json::json!({ "path": "a.txt", "content": "hi" }),
            signature: None,
        };

        for (label, esc) in [
            ("child", &child),
            ("grandchild", &grandchild),
            ("isolated", &isolated),
        ] {
            assert_eq!(
                esc.ceiling, derived,
                "{label}: non-widening parent must not widen child ceiling"
            );
            let bash_disp =
                crate::hooks::dispatch(&esc.hooks, &StepEvent::BeforeToolCall(&bash_call)).await;
            assert_eq!(
                bash_disp.deny.as_deref(),
                Some("blocked by deny rule"),
                "{label} must inherit [[hooks.deny]]"
            );
            let write_disp =
                crate::hooks::dispatch(&esc.hooks, &StepEvent::BeforeToolCall(&write_call)).await;
            assert_eq!(
                write_disp.deny.as_deref(),
                Some("blocked by command hook"),
                "{label} must inherit [[hooks.commands]]"
            );
        }
    }

    #[test]
    fn derive_harness_policy_applies_account_isolation_and_refuses_unknown_account() {
        let dir = tempfile::tempdir().unwrap();
        let skills_dir = dir.path().join("skills");
        let agent_dir = skills_dir.join("ext");
        std::fs::create_dir_all(&agent_dir).unwrap();
        std::fs::write(
            agent_dir.join("SKILL.md"),
            "---\nname: ext\nkind: agent\ndescription: external\nruntime:\n  acp:\n    command: /bin/true\n---\nGo.\n",
        )
        .unwrap();
        let reg = crate::skills::SkillRegistry::discover(&[skills_dir]);
        let mut agent = reg.agent("ext").expect("agent discovered").clone();
        agent.account = Some("acct_b".into());

        let parent_policy = policy(&[(":project_root", Access::Write)]);
        let mut accounts = Accounts::new();
        accounts.insert("acct_a".into(), PathBuf::from("/creds/acct-a"));
        accounts.insert("acct_b".into(), PathBuf::from("/creds/acct-b"));

        let (derived, own) = derive_harness_policy(&parent_policy, &agent, &accounts, &[], &here())
            .expect("account isolated");
        assert_eq!(own, Some(PathBuf::from("/creds/acct-b")));
        assert_eq!(
            derived.filesystem.get("/creds/acct-a"),
            Some(&Access::Deny),
            "ACP harness must be denied every other configured account path"
        );
        assert!(
            derived.filesystem.get("/creds/acct-b") != Some(&Access::Deny),
            "ACP harness must keep access to its own account"
        );

        // Missing account must be refused fail-closed before any scope exists.
        let mut missing = Accounts::new();
        missing.insert("acct_a".into(), PathBuf::from("/creds/acct-a"));
        let err =
            derive_harness_policy(&parent_policy, &agent, &missing, &[], &here()).unwrap_err();
        assert!(
            matches!(&err, RefusalReason::Unavailable { detail } if detail.contains("acct_b")),
            "expected Unavailable refusal for missing account, got {err:?}"
        );
    }

    #[tokio::test]
    async fn delegated_subagent_charges_parent_breaker_backstop() {
        use crate::breaker::BreakerConfig;
        use crate::provider::mock_model::MockModel;
        use crate::provider::{ToolCall, Turn, Usage};

        let root = tempfile::tempdir().unwrap();
        let skills_dir = root.path().join("skills");
        let worker_dir = skills_dir.join("worker");
        std::fs::create_dir_all(&worker_dir).unwrap();
        std::fs::write(
            worker_dir.join("SKILL.md"),
            "---\nname: worker\nkind: agent\ndescription: worker\ntools: [read_file]\nturn-limit: 4\n---\nGo.\n",
        )
        .unwrap();
        let agents = Arc::new(crate::skills::SkillRegistry::discover(&[skills_dir]));
        let priced_model = "anthropic/claude-sonnet-5-5";
        let one_call_cost = crate::metrics::pricing::cost(
            priced_model,
            &Usage {
                input_tokens: 1_000_000,
                ..Default::default()
            },
        )
        .expect("model must be priced");

        let expensive_usage = Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        let calls = Arc::new(AtomicU64::new(0));
        let calls_clone = calls.clone();
        let model = MockModel::from_fn(move |_conv| {
            let n = calls_clone.fetch_add(1, Ordering::SeqCst);
            match n {
                // Parent turn 0 (costs 1.0x): delegates to worker.
                0 => {
                    let mut t = Turn::calls(vec![ToolCall {
                        id: "c-task".into(),
                        name: "task".into(),
                        arguments: serde_json::json!({ "agent": "worker", "prompt": "do work" }),
                        signature: None,
                    }]);
                    t.usage = Some(expensive_usage);
                    t
                }
                // Subagent turn 0 (costs 1.0x -> total 2.0x > 1.5x parent breaker backstop!).
                1 => {
                    let mut t = Turn::calls(vec![ToolCall {
                        id: "c-read".into(),
                        name: "read_file".into(),
                        arguments: serde_json::json!({ "path": "missing.txt" }),
                        signature: None,
                    }]);
                    t.usage = Some(expensive_usage);
                    t
                }
                // Neither subagent turn 1 nor parent turn 1 may execute once parent breaker cap is exceeded.
                _ => panic!("model call {n} must not execute after breaker backstop is reached"),
            }
        })
        .with_id(priced_model);

        let parent_policy = policy(&[(":project_root", Access::Read)]);
        let mut parent_reg = ToolRegistry::with_deps(Arc::new(crate::tools::ToolDeps {
            agents: Some(agents.clone()),
            ..Default::default()
        }));
        parent_reg.register("read_file").unwrap();
        parent_reg.register("task").unwrap();
        let mut sandbox = Sandbox::host(Vec::new());
        sandbox.set_cwd(Some(root.path().to_path_buf()));

        let esc = crate::grants::escalate::LoopEscalation {
            base: parent_policy.clone(),
            ceiling: parent_policy.clone(),
            hooks: Vec::new(),
            operator: Operator::autonomous(Arc::new(crate::operator::NullOutput)),
            default_ttl: Ttl::Forever,
        };
        let opts = LoopOptions {
            escalation: Some(esc),
            delegation: Some(Delegation::new(agents, None)),
            breaker: BreakerConfig {
                max_spend_usd: Some(one_call_cost * 1.5),
                ..BreakerConfig::default()
            },
            ..LoopOptions::default()
        };
        let scenario = Scenario {
            id: "breaker-delegation".into(),
            policy_path: PathBuf::from("/dev/null"),
            system_prompt: "Test.".into(),
            task: "Delegate.".into(),
            turn_limit: 4,
            timeout_secs: 30,
            tools: vec!["read_file".into(), "task".into()],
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
        };

        let transcript = run_loop(&model, &scenario, &mut parent_reg, &mut sandbox, &opts).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "parent turn 0 + subagent turn 0 should exhaust the 1.5x backstop and halt both"
        );
        assert!(
            matches!(
                &transcript.status,
                EpisodeStatus::Paused { reason, .. } if reason.contains("spend backstop")
            ),
            "expected parent paused by breaker spend backstop, got {:?}",
            transcript.status
        );
        let del = transcript.turns[0].calls[0]
            .child
            .as_ref()
            .expect("delegation recorded");
        assert!(
            matches!(
                del.outcome,
                DelegationOutcome::CutShort {
                    reason: CutShortReason::Spend
                }
            ),
            "subagent must be cut short by parent breaker spend cap, got {:?}",
            del.outcome
        );
    }

    /// What describes the parent's model does not follow a child onto another one.
    #[test]
    fn a_child_on_another_model_drops_the_parents_window() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = Delegation::new(
            Arc::new(SkillRegistry::discover(&[temp.path().to_path_buf()])),
            None,
        );
        let model = crate::provider::mock_model::MockModel::scripted(Vec::new());
        let mut context = crate::context::ContextInputs {
            provider_window: Some(64_000),
            max_tokens: Some(2_048),
            ..Default::default()
        };
        context.config.window_tokens = Some(32_000);
        context.config.working_tokens = Some(20_000);
        let d = Delegator::new(&cfg, &model).with_context(context);

        let same = d.child_context(false);
        assert_eq!(same.config, context.config);
        assert_eq!(same.provider_window, Some(64_000));
        let other = d.child_context(true);
        assert_eq!(other.config.window_tokens, None);
        assert_eq!((other.provider_window, other.max_tokens), (None, None));
        assert_eq!(other.config.working_tokens, Some(20_000));
    }
}
