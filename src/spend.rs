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
    pub fn record(&self, model_id: &str, usage: &Usage) -> Option<f64> {
        match crate::metrics::pricing::cost(model_id, usage) {
            Some(cost) => {
                *self.0.spent_usd.lock().expect("spend lock") += cost;
                Some(cost)
            }
            None => {
                let tokens = u64::from(usage.input_tokens)
                    + u64::from(usage.output_tokens)
                    + u64::from(usage.cache_read_tokens)
                    + u64::from(usage.cache_write_tokens)
                    + u64::from(usage.reasoning_tokens);
                self.0.unpriced_tokens.fetch_add(tokens, Ordering::SeqCst);
                None
            }
        }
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
}
