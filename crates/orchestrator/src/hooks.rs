//! Inline enforcement and deterministic aggregation of trusted hook decisions.
use crate::conversation::ToolCall;
use bee_core::Access;
use std::collections::BTreeMap;
/// Stable identifier for a lease, targetable by de-escalation. Deterministic (a per-policy counter),
/// so tests and audits are reproducible.
pub type GrantId = String;

/// A capability change, in bee-core policy vocabulary. Produced by a skill's `requires` block, by a
/// reactive kernel denial, or explicitly. `tools` is harness registry membership (Layer 1); the rest
/// fold into the compiled policy (Layer 2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantDelta {
    pub tools: Vec<String>,
    pub filesystem: BTreeMap<String, Access>,
    pub exec: Vec<String>,
    pub net: Vec<String>,
    /// `host:port` entries to add to the interception **target** scope (019 US3). Folded into
    /// `[policy.http].targets`; the ceiling's `[policy.http]` bounds them like any other grant.
    pub http_targets: Vec<String>,
    /// Request methods to add to `[policy.http].methods` (harness-factory 09), e.g. `POST`. Bounded
    /// by the ceiling's methods like a target by its targets.
    pub http_methods: Vec<String>,
}

impl GrantDelta {
    /// True when the delta grants nothing (equivalent to no grant).
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
            && self.filesystem.is_empty()
            && self.exec.is_empty()
            && self.net.is_empty()
            && self.http_targets.is_empty()
            && self.http_methods.is_empty()
    }

    /// Fold `other` into this delta: the union of both, a path asked for twice taking the more
    /// permissive access. How grants proposed by several hooks for one event combine (024 FR-034).
    pub fn merge(&mut self, other: GrantDelta) {
        fn union(mine: &mut Vec<String>, theirs: Vec<String>) {
            for x in theirs {
                if !mine.contains(&x) {
                    mine.push(x);
                }
            }
        }
        union(&mut self.tools, other.tools);
        union(&mut self.exec, other.exec);
        union(&mut self.net, other.net);
        union(&mut self.http_targets, other.http_targets);
        union(&mut self.http_methods, other.http_methods);
        for (path, access) in other.filesystem {
            let merged = match self.filesystem.get(&path) {
                Some(&mine) => more_permissive(mine, access),
                None => access,
            };
            self.filesystem.insert(path, merged);
        }
    }
}

/// The more-permissive of two access levels (Write > Read > Deny).
pub fn more_permissive(a: Access, b: Access) -> Access {
    fn rank(x: Access) -> u8 {
        match x {
            Access::Deny => 0,
            Access::Read => 1,
            Access::Write => 2,
        }
    }
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

/// A lifecycle event a hook observes. Borrows loop state; never owns it.
pub enum StepEvent<'a, R> {
    /// The top of a model turn — where leases expire and hooks may release them (007 US4, FR-028).
    TurnStart { turn: u32 },
    BeforeModelCall {
        convo: &'a crate::conversation::Conversation,
        schemas: &'a [crate::conversation::ToolSchema],
    },
    AfterToolResult {
        call: &'a ToolCall,
        result: &'a R,
        audit: &'a [bee_core::AuditEvent],
    },
    /// Before a tool call executes.
    BeforeToolCall(&'a ToolCall),
    /// A drained audit event denied this call (bee-specific; the reactive-escalation trigger).
    KernelDenial {
        op: &'a str,
        target: &'a str,
        /// What a denied `file_open` asked for (`read`/`write`); `None` when the kernel did not say.
        access: Option<&'a str>,
        call: &'a ToolCall,
    },
    /// The interception proxy refused this call's request to an out-of-scope `host:port` (019 US3) —
    /// the trigger for a consented target-scope widening — or, with `method` set, refused a request
    /// to an in-scope target because its method is not in `[policy.http].methods` (harness-factory
    /// 09), the trigger for a consented method widening.
    ProxyRefusal {
        host: &'a str,
        port: u16,
        method: Option<&'a str>,
        call: &'a ToolCall,
    },
}

/// The field-less discriminant of [`StepEvent`], used by [`Enforcement::observes`] to skip events a
/// hook does not care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepEventKind {
    TurnStart,
    BeforeModelCall,
    AfterToolResult,
    BeforeToolCall,
    KernelDenial,
    ProxyRefusal,
}

impl<R> StepEvent<'_, R> {
    /// The kind of this event.
    pub fn kind(&self) -> StepEventKind {
        match self {
            StepEvent::TurnStart { .. } => StepEventKind::TurnStart,
            StepEvent::BeforeModelCall { .. } => StepEventKind::BeforeModelCall,
            StepEvent::AfterToolResult { .. } => StepEventKind::AfterToolResult,
            StepEvent::BeforeToolCall(_) => StepEventKind::BeforeToolCall,
            StepEvent::KernelDenial { .. } => StepEventKind::KernelDenial,
            StepEvent::ProxyRefusal { .. } => StepEventKind::ProxyRefusal,
        }
    }
}

/// A hook's returned action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flow {
    /// Observe only.
    Continue,
    Terminate(String),
    /// On `BeforeToolCall`: do not run the tool; the model is told a hook declined it (FR-031). On
    /// any event: no grant is made for it, whatever another hook proposed (FR-034).
    Deny(String),
    /// Propose a grant: the widen cycle runs, and the triggering call is retried once if it widened
    /// the scope (007 US1/US2).
    Escalate(GrantDelta),
    /// Release the named lease; the scope narrows at that turn start (007 US4, FR-032).
    Deescalate(GrantId),
    /// Re-register the MCP tools at this turn start (004 FR-043, 024 FR-030).
    RefreshTools,
}

/// Trusted subscribers can affect the current operation. Ordinary workflow
/// subscriptions only see projections after commit and cannot return a Flow.
#[async_trait::async_trait]
pub trait Enforcement: Send + Sync {
    type Result: Sync;
    fn observes(&self, kind: StepEventKind) -> bool;
    async fn on_event(&self, event: &StepEvent<'_, Self::Result>) -> Flow;
}

/// What every hook observing one event returned, combined (contracts/hooks.md).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dispatch {
    pub terminate: Option<String>,
    /// The first refusal, by registration order. When set, `escalate` is `None`.
    pub deny: Option<String>,
    /// Every proposed grant, merged.
    pub escalate: Option<GrantDelta>,
    /// Every lease a hook released.
    pub deescalate: Vec<GrantId>,
    /// Whether any hook asked for the MCP tools to be refreshed.
    pub refresh_tools: bool,
}

impl Dispatch {
    /// Fold `other` into this, keeping the precedence rule.
    pub fn merge(&mut self, other: Dispatch) {
        if self.terminate.is_none() {
            self.terminate = other.terminate;
        }
        if self.deny.is_none() {
            self.deny = other.deny;
        }
        if let Some(d) = other.escalate {
            match &mut self.escalate {
                Some(mine) => mine.merge(d),
                None => self.escalate = Some(d),
            }
        }
        if self.deny.is_some() {
            self.escalate = None;
        }
        self.deescalate.extend(other.deescalate);
        self.refresh_tools |= other.refresh_tools;
    }

    fn add(&mut self, flow: Flow) {
        let one = match flow {
            Flow::Continue => return,
            Flow::Terminate(r) => Dispatch {
                terminate: Some(r),
                ..Dispatch::default()
            },
            Flow::Deny(r) => Dispatch {
                deny: Some(r),
                ..Dispatch::default()
            },
            Flow::Escalate(d) => Dispatch {
                escalate: Some(d),
                ..Dispatch::default()
            },
            Flow::Deescalate(id) => Dispatch {
                deescalate: vec![id],
                ..Dispatch::default()
            },
            Flow::RefreshTools => Dispatch {
                refresh_tools: true,
                ..Dispatch::default()
            },
        };
        self.merge(one);
    }
}

/// Dispatch an event to every hook that observes it, in registration order, and combine their flows.
pub async fn dispatch<H: Enforcement>(hooks: &[H], ev: &StepEvent<'_, H::Result>) -> Dispatch {
    let kind = ev.kind();
    if hooks.is_empty() {
        return Dispatch::default();
    }
    crate::execution::enforce(kind, async {
        let mut out = Dispatch::default();
        for hook in hooks {
            if hook.observes(kind) {
                out.add(hook.on_event(ev).await);
            }
        }
        out
    })
    .await
}

/// Hook execution is an operation with the session's configured timeout.
pub async fn dispatch_bounded<H: Enforcement>(
    hooks: &[H],
    event: &StepEvent<'_, H::Result>,
    timeout: std::time::Duration,
) -> Dispatch {
    tokio::time::timeout(timeout, dispatch(hooks, event))
        .await
        .unwrap_or_else(|_| Dispatch {
            terminate: Some("lifecycle hook timed out".into()),
            ..Dispatch::default()
        })
}
