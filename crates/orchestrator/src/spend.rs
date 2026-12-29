//! A spend cap for one delegation (impact-pivot issue 07).
//!
//! A subagent's turn limit bounds how long it runs, not what it costs: one `ask_model` call to three
//! models can cost more than many turns. A [`SpendCap`] is shared by the child's loop and its
//! `ask_model`; each model call adds its cost, and once the cap is reached the loop stops before its
//! next turn and `ask_model` refuses before its next request. The child ends cut short with its
//! partial report, the way an exhausted turn budget ends it.
//!
//! Cost comes from bee's pricing table (`metrics::pricing`). A model the table does not price is
//! never treated as free: its tokens count against a separate token cap and are reported as
//! unpriced. The check runs before each call against what has been spent, so one call can carry
//! the total past the cap; no further call starts.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::conversation::Usage;

/// Tokens an unpriced model may use under a cap, when the operator sets no other bound.
pub const DEFAULT_MAX_UNPRICED_TOKENS: u64 = 500_000;

#[derive(Debug)]
struct Inner<P> {
    cap_usd: f64,
    max_unpriced_tokens: u64,
    spent_usd: Mutex<f64>,
    unpriced_tokens: AtomicU64,
    parents: Vec<SpendCap<P>>,
    pricing: std::marker::PhantomData<P>,
}

/// One delegation's spend, shared by every model call made inside it.
#[derive(Debug, Clone)]
pub struct SpendCap<P>(Arc<Inner<P>>);
pub trait Pricing: 'static + Clone + std::fmt::Debug + Send + Sync {
    fn cost(model: &str, usage: &Usage) -> Option<f64>;
}

impl<P: Pricing> SpendCap<P> {
    pub fn new(cap_usd: f64) -> Self {
        Self::with_unpriced_limit(cap_usd, DEFAULT_MAX_UNPRICED_TOKENS)
    }

    pub fn with_unpriced_limit(cap_usd: f64, max_unpriced_tokens: u64) -> Self {
        Self::restore(cap_usd, max_unpriced_tokens, 0.0, 0)
    }

    pub fn restore(cap_usd: f64, max_unpriced_tokens: u64, spent: f64, tokens: u64) -> Self {
        SpendCap(Arc::new(Inner {
            pricing: std::marker::PhantomData,
            cap_usd: cap_usd.max(0.0),
            max_unpriced_tokens,
            spent_usd: Mutex::new(spent),
            unpriced_tokens: AtomicU64::new(tokens),
            parents: Vec::new(),
        }))
    }

    /// True when both handles refer to the exact same underlying [`SpendCap`] instance.
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Create a nested subagent spend cap chained to `parent`.
    ///
    /// Every model call recorded on the child is also charged to `parent` (and recursively to its
    /// ancestors), and [`SpendCap::exhausted`] stops the child if either its own cap or any
    /// ancestor cap is reached. Recursive delegation can therefore never multiply spend beyond an
    /// ancestor's cap.
    pub fn child_of(parent: &Self, cap_usd: f64) -> Self {
        Self::child_of_all(vec![parent.clone()], cap_usd)
    }

    /// Create a nested spend cap chained to multiple independent ancestor caps (e.g. an outer
    /// workflow spend cap and the parent loop's circuit-breaker dollar backstop). Duplicate
    /// handles (by pointer identity) are deduplicated so no ancestor is charged twice.
    pub fn child_of_all(parents: Vec<SpendCap<P>>, cap_usd: f64) -> Self {
        let mut unique: Vec<SpendCap<P>> = Vec::with_capacity(parents.len());
        for p in parents {
            if !unique.iter().any(|u| u.same(&p)) {
                unique.push(p);
            }
        }
        let max_unpriced_tokens = unique
            .iter()
            .map(|p| p.0.max_unpriced_tokens)
            .min()
            .unwrap_or(DEFAULT_MAX_UNPRICED_TOKENS);
        SpendCap(Arc::new(Inner {
            pricing: std::marker::PhantomData,
            cap_usd: cap_usd.max(0.0),
            max_unpriced_tokens,
            spent_usd: Mutex::new(0.0),
            unpriced_tokens: AtomicU64::new(0),
            parents: unique,
        }))
    }

    pub fn cap_usd(&self) -> f64 {
        self.0.cap_usd
    }

    pub fn spent_usd(&self) -> f64 {
        *self.0.spent_usd.lock().expect("spend lock")
    }

    pub fn unpriced_tokens(&self) -> u64 {
        self.0.unpriced_tokens.load(Ordering::SeqCst)
    }

    /// Charge one model call. Returns its cost, `None` when the model is unpriced.
    /// Charges propagate to every ancestor cap so nested subagents share their parent's ceiling.
    pub fn record(&self, model_id: &str, usage: &Usage) -> Option<f64> {
        self.record_unique(model_id, usage, &mut Default::default())
    }
    fn record_unique(
        &self,
        model_id: &str,
        usage: &Usage,
        seen: &mut std::collections::HashSet<usize>,
    ) -> Option<f64> {
        if !seen.insert(Arc::as_ptr(&self.0) as usize) {
            return None;
        }
        let recorded = match P::cost(model_id, usage) {
            Some(cost) => {
                *self.0.spent_usd.lock().expect("spend lock") += cost;
                Some(cost)
            }
            None => {
                let tokens = u64::from(usage.input_tokens)
                    + u64::from(usage.output_tokens)
                    + u64::from(usage.cache_read_tokens)
                    + usage.total_cache_write_tokens()
                    + u64::from(usage.reasoning_tokens);
                let _ =
                    self.0
                        .unpriced_tokens
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                            Some(n.saturating_add(tokens))
                        });
                None
            }
        };
        for parent in &self.0.parents {
            parent.record_unique(model_id, usage, seen);
        }
        recorded
    }

    /// Why no further call may start, or `None` while there is room.
    pub fn exhausted(&self) -> Option<String> {
        let spent = self.spent_usd();
        if spent >= self.0.cap_usd {
            return Some(format!(
                "spend cap reached: ${spent:.2} of ${:.2}",
                self.0.cap_usd
            ));
        }
        let unpriced = self.unpriced_tokens();
        if unpriced >= self.0.max_unpriced_tokens {
            return Some(format!(
                "unpriced-model token cap reached: {unpriced} of {} tokens (the model has no \
                 known price, so its spend cannot be measured)",
                self.0.max_unpriced_tokens
            ));
        }
        for parent in &self.0.parents {
            if let Some(why) = parent.exhausted() {
                return Some(format!("parent {why}"));
            }
        }
        None
    }

    /// One line for a report: what was spent, and what could not be priced.
    pub fn summary(&self) -> String {
        let mut s = format!("${:.2} of ${:.2}", self.spent_usd(), self.0.cap_usd);
        let unpriced = self.unpriced_tokens();
        if unpriced > 0 {
            s.push_str(&format!(", plus {unpriced} unpriced tokens"));
        }
        s
    }
}

pub(crate) trait Account: Send + Sync {
    fn blocked(&self) -> Option<String>;
    fn charge(&self, model: &str, usage: &Usage, seen: &mut std::collections::HashSet<usize>);
}
impl<P: Pricing> Account for SpendCap<P> {
    fn blocked(&self) -> Option<String> {
        self.exhausted()
    }
    fn charge(&self, model: &str, usage: &Usage, seen: &mut std::collections::HashSet<usize>) {
        self.record_unique(model, usage, seen);
    }
}

impl<P: Pricing> SpendCap<P> {
    /// Narrow an inherited set of accounts without multiplying the available spend.
    pub fn derive(mut parents: Vec<Self>, own: Option<f64>) -> Option<Self> {
        match (parents.len(), own) {
            (0, None) => None,
            (0, Some(cap)) => Some(Self::new(cap)),
            (1, None) => parents.pop(),
            (_, Some(cap)) => Some(Self::child_of_all(parents, cap)),
            (_, None) => {
                let limit = parents
                    .iter()
                    .map(Self::cap_usd)
                    .fold(f64::INFINITY, f64::min);
                Some(Self::child_of_all(parents, limit))
            }
        }
    }
}
