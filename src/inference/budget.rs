//! Host-enforced shared budget subtrees for bounded RLM sub-inference (Phase 3).
//!
//! Concurrent sibling frames share one thread-safe [`InferenceBudget`]:
//! - Before each provider call, [`InferenceBudget::reserve`] atomically deducts `1` call and
//!   reserves an output token tranche `min(remaining / 4, MAX_TRANCHE_TOKENS, remaining)` so
//!   concurrent siblings cannot oversubscribe the pool.
//! - After the provider responds, [`InferenceBudget::settle`] refunds the unused portion of the
//!   output tranche and charges genuinely new tokens (**discounting `cache_read_input_tokens`**
//!   so repeated shared-prefix views do not drain the pool).
//! - On failed or usage-less calls, [`InferenceBudget::refund_failed`] refunds the reserved
//!   output tranche in full while keeping the admitted call consumed.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::provider::Usage;
use crate::spend::SpendCap;

/// Default maximum provider calls per inference budget.
pub const DEFAULT_MAX_CALLS: u32 = 16;
/// Default maximum billable tokens (uncached input + output) per inference budget.
pub const DEFAULT_MAX_TOKENS: u64 = 80_000;
/// Default maximum nesting depth.
pub const DEFAULT_MAX_DEPTH: u32 = 2;
/// Hard ceiling on a single call's reserved output token tranche (matches Autolith's 16k cap).
pub const MAX_TRANCHE_TOKENS: u64 = 16_000;
/// Minimum tranche floor when at least this many tokens remain.
const MIN_TRANCHE_TOKENS: u64 = 256;

/// Which allowance stopped a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExhaustedAllowance {
    Calls,
    Tokens,
    Depth,
    SpendCap,
}

/// Snapshot of remaining allowances (included in partial-result observations and traces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub remaining_calls: u32,
    pub remaining_tokens: u64,
    pub remaining_depth: u32,
    pub settled_billable_tokens: u64,
    pub calls_used: u32,
}

#[derive(Debug)]
struct BudgetInner {
    remaining_calls: u32,
    remaining_tokens: u64,
    settled_billable_tokens: u64,
    calls_used: u32,
}

/// Active reservation held during one in-flight provider request.
///
/// Must be settled via [`InferenceBudget::settle`] or [`InferenceBudget::refund_failed`]. If
/// dropped without settling (e.g. task cancellation), the reserved output tranche stays deducted
/// conservatively because the provider may still bill the in-flight request.
#[derive(Debug)]
pub struct Reservation {
    pub output_tranche: u64,
    settled: bool,
}

impl Reservation {
    pub fn mark_settled(&mut self) {
        self.settled = true;
    }
}

/// Thread-safe, host-enforced inference budget shared across sibling and nested frames.
#[derive(Clone)]
pub struct InferenceBudget {
    inner: Arc<Mutex<BudgetInner>>,
    remaining_depth: u32,
    spend: Option<SpendCap>,
}

impl std::fmt::Debug for InferenceBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.snapshot();
        f.debug_struct("InferenceBudget")
            .field("snapshot", &snap)
            .field("has_spend_cap", &self.spend.is_some())
            .finish()
    }
}

impl Default for InferenceBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CALLS, DEFAULT_MAX_TOKENS, DEFAULT_MAX_DEPTH)
    }
}

impl InferenceBudget {
    pub fn new(calls: u32, tokens: u64, depth: u32) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BudgetInner {
                remaining_calls: calls,
                remaining_tokens: tokens,
                settled_billable_tokens: 0,
                calls_used: 0,
            })),
            remaining_depth: depth,
            spend: None,
        }
    }

    pub fn with_spend(mut self, spend: Option<SpendCap>) -> Self {
        self.spend = spend;
        self
    }

    /// Create a child budget sharing the same call/token counters with `remaining_depth - 1`.
    pub fn descend(&self) -> Result<Self, ExhaustedAllowance> {
        if self.remaining_depth == 0 {
            return Err(ExhaustedAllowance::Depth);
        }
        Ok(Self {
            inner: Arc::clone(&self.inner),
            remaining_depth: self.remaining_depth - 1,
            spend: self.spend.clone(),
        })
    }

    /// Current remaining allowances.
    pub fn snapshot(&self) -> BudgetSnapshot {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        BudgetSnapshot {
            remaining_calls: guard.remaining_calls,
            remaining_tokens: guard.remaining_tokens,
            remaining_depth: self.remaining_depth,
            settled_billable_tokens: guard.settled_billable_tokens,
            calls_used: guard.calls_used,
        }
    }

    /// Atomically reserve 1 provider call and an output token tranche.
    pub fn reserve(&self) -> Result<Reservation, ExhaustedAllowance> {
        if let Some(cap) = &self.spend {
            if cap.exhausted().is_some() {
                return Err(ExhaustedAllowance::SpendCap);
            }
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remaining_calls == 0 {
            return Err(ExhaustedAllowance::Calls);
        }
        if guard.remaining_tokens == 0 {
            return Err(ExhaustedAllowance::Tokens);
        }
        let quarter = guard.remaining_tokens / 4;
        let tranche = if quarter >= MIN_TRANCHE_TOKENS {
            quarter.min(MAX_TRANCHE_TOKENS)
        } else {
            guard.remaining_tokens.min(MIN_TRANCHE_TOKENS)
        };
        let tranche = tranche.min(guard.remaining_tokens).max(1);

        guard.remaining_calls -= 1;
        guard.calls_used += 1;
        guard.remaining_tokens -= tranche;

        Ok(Reservation {
            output_tranche: tranche,
            settled: false,
        })
    }

    /// Settle a completed provider request against `usage`, discounting cached input reads.
    ///
    /// Returns the settled billable token count for this request.
    pub fn settle(
        &self,
        mut reservation: Reservation,
        model_id: &str,
        usage: Option<&Usage>,
    ) -> u64 {
        reservation.mark_settled();
        if let (Some(cap), Some(u)) = (&self.spend, usage) {
            cap.record(model_id, u);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(u) = usage else {
            // Usage-less provider (e.g. deterministic mocks): refund output tranche, call stays used.
            guard.remaining_tokens = guard
                .remaining_tokens
                .saturating_add(reservation.output_tranche);
            return 0;
        };
        // Discount cache-read tokens: repeated views served from provider prompt cache do not
        // consume the frame's token pool.
        let uncached_input = u64::from(u.input_tokens)
            .saturating_sub(u64::from(u.cache_read_tokens))
            .saturating_add(u64::from(u.cache_write_tokens))
            .saturating_add(u64::from(u.cache_write_1h_tokens));
        let actual_billable = uncached_input.saturating_add(u64::from(u.output_tokens));

        // Return the reserved tranche first, then deduct actual billable tokens (saturating at 0
        // so post-hoc input overrun gates subsequent reservations cleanly).
        guard.remaining_tokens = guard
            .remaining_tokens
            .saturating_add(reservation.output_tranche)
            .saturating_sub(actual_billable);
        guard.settled_billable_tokens = guard
            .settled_billable_tokens
            .saturating_add(actual_billable);
        actual_billable
    }

    /// Refund the output tranche after a failed provider call (the call allowance stays consumed).
    pub fn refund_failed(&self, mut reservation: Reservation) {
        reservation.mark_settled();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remaining_tokens = guard
            .remaining_tokens
            .saturating_add(reservation.output_tranche);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tranche_reservation_prevents_concurrent_oversubscription_and_discounts_cache_reads() {
        let budget = InferenceBudget::new(4, 10_000, 2);

        // First sibling reserves 10_000 / 4 = 2_500.
        let r1 = budget.reserve().unwrap();
        assert_eq!(r1.output_tranche, 2_500);
        // Second sibling sees remaining 7_500 -> 7_500 / 4 = 1_875.
        let r2 = budget.reserve().unwrap();
        assert_eq!(r2.output_tranche, 1_875);
        assert_eq!(budget.snapshot().remaining_tokens, 5_625);

        // Settle r1: 5_000 input tokens, 4_500 from prompt cache, 300 output -> 800 billable!
        let u1 = Usage {
            input_tokens: 5_000,
            output_tokens: 300,
            cache_read_tokens: 4_500,
            ..Usage::default()
        };
        let billed = budget.settle(r1, "mock/m", Some(&u1));
        assert_eq!(billed, 800);
        // 5_625 + 2_500 - 800 = 7_325 remaining.
        assert_eq!(budget.snapshot().remaining_tokens, 7_325);

        // Failed r2 refunds its output tranche, while call stays consumed.
        budget.refund_failed(r2);
        let snap = budget.snapshot();
        assert_eq!(snap.remaining_tokens, 9_200);
        assert_eq!(snap.remaining_calls, 2);
        assert_eq!(snap.calls_used, 2);
    }

    #[test]
    fn descend_shares_counters_and_enforces_depth_bound() {
        let root = InferenceBudget::new(2, 5_000, 1);
        let child = root.descend().unwrap();
        assert_eq!(child.descend().unwrap_err(), ExhaustedAllowance::Depth);

        let r = child.reserve().unwrap();
        child.refund_failed(r);
        assert_eq!(root.snapshot().remaining_calls, 1);
    }

    #[test]
    fn exhaustion_reports_exact_allowance() {
        let b_calls = InferenceBudget::new(1, 10_000, 1);
        let r = b_calls.reserve().unwrap();
        assert_eq!(b_calls.reserve().unwrap_err(), ExhaustedAllowance::Calls);
        b_calls.refund_failed(r);

        let b_tokens = InferenceBudget::new(4, 100, 1);
        let r = b_tokens.reserve().unwrap();
        assert_eq!(r.output_tranche, 100);
        assert_eq!(b_tokens.reserve().unwrap_err(), ExhaustedAllowance::Tokens);
        b_tokens.refund_failed(r);
    }
}
