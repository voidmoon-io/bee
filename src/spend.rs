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

use crate::provider::Usage;

/// Tokens an unpriced model may use under a cap, when the operator sets no other bound.
pub const DEFAULT_MAX_UNPRICED_TOKENS: u64 = 500_000;

#[derive(Debug)]
struct Inner {
    cap_usd: f64,
    max_unpriced_tokens: u64,
    spent_usd: Mutex<f64>,
    unpriced_tokens: AtomicU64,
    parents: Vec<SpendCap>,
}

/// One delegation's spend, shared by every model call made inside it.
#[derive(Debug, Clone)]
pub struct SpendCap(Arc<Inner>);

impl SpendCap {
    pub fn new(cap_usd: f64) -> Self {
        Self::with_unpriced_limit(cap_usd, DEFAULT_MAX_UNPRICED_TOKENS)
    }

    pub fn with_unpriced_limit(cap_usd: f64, max_unpriced_tokens: u64) -> Self {
        SpendCap(Arc::new(Inner {
            cap_usd: cap_usd.max(0.0),
            max_unpriced_tokens,
            spent_usd: Mutex::new(0.0),
            unpriced_tokens: AtomicU64::new(0),
            parents: Vec::new(),
        }))
    }

    /// True when both handles refer to the exact same underlying [`SpendCap`] instance.
    pub fn same(&self, other: &SpendCap) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Create a nested subagent spend cap chained to `parent`.
    ///
    /// Every model call recorded on the child is also charged to `parent` (and recursively to its
    /// ancestors), and [`SpendCap::exhausted`] stops the child if either its own cap or any
    /// ancestor cap is reached. Recursive delegation can therefore never multiply spend beyond an
    /// ancestor's cap.
    pub fn child_of(parent: &SpendCap, cap_usd: f64) -> Self {
        Self::child_of_all(vec![parent.clone()], cap_usd)
    }

    /// Create a nested spend cap chained to multiple independent ancestor caps (e.g. an outer
    /// workflow spend cap and the parent loop's circuit-breaker dollar backstop). Duplicate
    /// handles (by pointer identity) are deduplicated so no ancestor is charged twice.
    pub fn child_of_all(parents: Vec<SpendCap>, cap_usd: f64) -> Self {
        let mut unique: Vec<SpendCap> = Vec::with_capacity(parents.len());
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
        let recorded = match crate::metrics::pricing::cost(model_id, usage) {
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
                self.0.unpriced_tokens.fetch_add(tokens, Ordering::SeqCst);
                None
            }
        };
        for parent in &self.0.parents {
            parent.record(model_id, usage);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(input: u32, output: u32) -> Usage {
        Usage {
            input_tokens: input,
            output_tokens: output,
            ..Default::default()
        }
    }

    #[test]
    fn a_priced_model_spends_until_the_cap() {
        let model = "anthropic/claude-sonnet-5-5";
        let one = crate::metrics::pricing::cost(model, &usage(1_000_000, 0)).expect("priced");
        let cap = SpendCap::new(one * 1.5);
        assert!(cap.exhausted().is_none());
        assert_eq!(cap.record(model, &usage(1_000_000, 0)), Some(one));
        assert!(cap.exhausted().is_none());
        cap.record(model, &usage(1_000_000, 0));
        assert!(cap.exhausted().unwrap().contains("spend cap reached"));
    }

    #[test]
    fn an_unpriced_model_is_never_free() {
        let cap = SpendCap::with_unpriced_limit(10.0, 1_000);
        assert_eq!(cap.record("nobody/unknown-model", &usage(600, 300)), None);
        assert!(cap.exhausted().is_none());
        cap.record("nobody/unknown-model", &usage(100, 0));
        let why = cap.exhausted().unwrap();
        assert!(why.contains("unpriced"), "{why}");
        assert!(cap.summary().contains("1000 unpriced tokens"));
        assert_eq!(cap.spent_usd(), 0.0);
    }

    #[test]
    fn a_zero_cap_allows_nothing() {
        assert!(SpendCap::new(0.0).exhausted().is_some());
    }

    #[test]
    fn child_cap_charges_and_respects_ancestor_caps() {
        let model = "anthropic/claude-sonnet-5-5";
        let one = crate::metrics::pricing::cost(model, &usage(1_000_000, 0)).expect("priced");
        let root = SpendCap::new(one * 1.5);
        let child = SpendCap::child_of(&root, one * 5.0);
        let grandchild = SpendCap::child_of(&child, one * 5.0);

        // Grandchild call charges grandchild, child, and root.
        grandchild.record(model, &usage(1_000_000, 0));
        assert!((root.spent_usd() - one).abs() < 1e-9);
        assert!((child.spent_usd() - one).abs() < 1e-9);
        assert!((grandchild.spent_usd() - one).abs() < 1e-9);
        assert!(grandchild.exhausted().is_none());

        // Second call exhausts root even though child & grandchild have plenty of room.
        grandchild.record(model, &usage(1_000_000, 0));
        assert!(root.exhausted().is_some());
        let child_why = child
            .exhausted()
            .expect("child must observe exhausted root");
        assert!(child_why.contains("parent"), "{child_why}");
        let grand_why = grandchild
            .exhausted()
            .expect("grandchild must observe exhausted ancestor");
        assert!(grand_why.contains("parent"), "{grand_why}");
    }

    #[test]
    fn child_tighter_cap_stops_before_parent_is_exhausted() {
        let model = "anthropic/claude-sonnet-5-5";
        let one = crate::metrics::pricing::cost(model, &usage(1_000_000, 0)).expect("priced");
        let parent = SpendCap::new(one * 10.0);
        let child = SpendCap::child_of(&parent, one * 0.5);
        child.record(model, &usage(1_000_000, 0));
        assert!(child.exhausted().is_some());
        assert!(parent.exhausted().is_none());
        assert!((parent.spent_usd() - one).abs() < 1e-9);
    }

    #[test]
    fn child_of_all_charges_and_deduplicates_multiple_parents() {
        let model = "anthropic/claude-sonnet-5-5";
        let one = crate::metrics::pricing::cost(model, &usage(1_000_000, 0)).expect("priced");
        let workflow_cap = SpendCap::new(one * 5.0);
        let breaker_cap = SpendCap::new(one * 1.5);

        // Pass `workflow_cap` twice to verify deduplication by pointer identity.
        let child = SpendCap::child_of_all(
            vec![
                workflow_cap.clone(),
                workflow_cap.clone(),
                breaker_cap.clone(),
            ],
            one * 10.0,
        );

        child.record(model, &usage(1_000_000, 0));
        assert!(
            (workflow_cap.spent_usd() - one).abs() < 1e-9,
            "duplicate parent handle must not be double-charged"
        );
        assert!((breaker_cap.spent_usd() - one).abs() < 1e-9);
        assert!(child.exhausted().is_none());

        // Second call pushes breaker_cap over 1.5x; child must report exhausted even though
        // workflow_cap and child's own cap still have room.
        child.record(model, &usage(1_000_000, 0));
        assert!(breaker_cap.exhausted().is_some());
        assert!(workflow_cap.exhausted().is_none());
        let why = child
            .exhausted()
            .expect("child must observe exhausted breaker ancestor");
        assert!(why.contains("parent"), "{why}");
    }
}
