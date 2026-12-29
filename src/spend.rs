use crate::provider::Usage;
pub use bee_orchestrator::spend::DEFAULT_MAX_UNPRICED_TOKENS;
#[derive(Debug, Clone)]
pub struct Catalog;
impl bee_orchestrator::spend::Pricing for Catalog {
    fn cost(model: &str, usage: &Usage) -> Option<f64> {
        crate::metrics::pricing::cost(model, usage)
    }
}
pub type SpendCap = bee_orchestrator::spend::SpendCap<Catalog>;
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
