//! Shared turn reservations and spend ceilings for nested executions.
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};
use std::time::Instant;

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

    /// Reconcile calls reported by an external executor without refunding concurrent reservations.
    pub fn constrain(&self, remaining: u32) {
        self.turns.fetch_min(remaining, Ordering::SeqCst);
    }

    pub fn turns_left(&self) -> u32 {
        self.turns.load(Ordering::SeqCst)
    }
}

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

#[derive(Debug, PartialEq, Eq)]
pub enum Exhausted {
    Deadline,
    Turns,
    Spend(String),
}

/// Check at admission, including after waiting for a concurrency slot.
/// Actual model calls still reserve their turns atomically.
pub fn admit_child<P: crate::spend::Pricing>(
    deadline: Instant,
    budget: Option<&Budget>,
    caps: &[crate::spend::SpendCap<P>],
) -> Result<Instant, Exhausted> {
    let deadline = budget.map_or(deadline, |b| deadline.min(b.deadline));
    if Instant::now() >= deadline {
        return Err(Exhausted::Deadline);
    }
    if budget.is_some_and(|b| b.turns_left() == 0) {
        return Err(Exhausted::Turns);
    }
    if let Some(detail) = caps.iter().find_map(|cap| cap.exhausted()) {
        return Err(Exhausted::Spend(detail));
    }
    Ok(deadline)
}
