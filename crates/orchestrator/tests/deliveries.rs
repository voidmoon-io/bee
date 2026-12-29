#![cfg(feature = "sqlite")]
use bee_orchestrator::journal::{
    deliveries::{Admission, Ingress, Push, ReplayKeys, Target},
    Error, Journal,
};
use serde_json::json;

fn request(n: u8, now_ms: i64) -> (Push, Ingress) {
    (
        Push {
            source: "ci".into(),
            event_name: "build".into(),
            payload: json!({"n":n}),
            pinned_unix: None,
        },
        Ingress {
            now_ms,
            rate_limit: 1,
            rate_window_ms: 1000,
            valid: true,
            replay: Some(ReplayKeys {
                keys: vec![vec![0, n], vec![1, n]],
                window_ms: 5000,
                max_keys: 4,
            }),
        },
    )
}
#[test]
fn backpressure_does_not_spend_replay_keys_or_rate_slots() {
    let mut db = Journal::in_memory().unwrap();
    db.install_deliveries(false).unwrap();
    let mut post = |n, t, cap| {
        let (event, policy) = request(n, t);
        db.admit_push(&event, &[], Some(&policy), cap).unwrap()
    };
    assert_eq!(post(1, 0, 0), Admission::Full);
    assert!(matches!(post(1, 0, 5), Admission::Accepted(_)));
    assert_eq!(post(1, 999, 5), Admission::Duplicate);
    assert_eq!(post(2, 999, 5), Admission::Limited);
    assert!(matches!(post(2, 1000, 5), Admission::Accepted(_)));
    assert_eq!(post(3, 4999, 5), Admission::Full);
    assert_eq!(post(1, 4999, 5), Admission::Duplicate);
    assert!(matches!(post(3, 5000, 5), Admission::Accepted(_)));
    assert_eq!(db.pending_pushes().unwrap().len(), 3);
}

#[test]
fn only_the_current_claim_can_advance_the_frozen_route() {
    let mut db = Journal::in_memory().unwrap();
    db.install_deliveries(false).unwrap();
    let targets = ["one", "two"].map(|name| Target {
        name: name.into(),
        definition: "v1".into(),
    });
    db.admit_push(&request(1, 0).0, &targets, None, 1).unwrap();
    let first = db.next_push(None).unwrap().unwrap();
    assert!(matches!(db.finish_target(&first), Err(Error::Stale)));
    db.claim_target(&first).unwrap();
    assert!(matches!(db.claim_target(&first), Err(Error::Stale)));
    let recovered = db.next_push(None).unwrap().unwrap();
    assert!(recovered.claimed);
    assert_eq!(recovered.token(), first.token());
    db.finish_target(&recovered).unwrap();
    let second = db.next_push(None).unwrap().unwrap();
    assert_eq!(second.targets[second.position], targets[1]);
    assert_ne!(first.token(), second.token());
    db.claim_target(&second).unwrap();
    assert!(matches!(db.finish_target(&first), Err(Error::Stale)));
    db.finish_target(&second).unwrap();
    assert!(!db.has_push().unwrap());
}

#[test]
fn independent_deliveries_can_pass_a_blocked_fanout_without_overtaking_its_subscribers() {
    let mut db = Journal::in_memory().unwrap();
    db.install_deliveries(false).unwrap();
    let [a, b, c] = ["a", "b", "c"].map(|name| Target {
        name: name.into(),
        definition: "v1".into(),
    });
    let routes = [vec![a, b.clone()], vec![b], vec![c]];
    for targets in routes {
        db.admit_push(&request(1, 0).0, &targets, None, 3).unwrap();
    }
    let ready = |db: &Journal| {
        db.ready_targets()
            .unwrap()
            .into_iter()
            .map(|(id, t)| (id, t.unwrap().name))
            .collect::<Vec<_>>()
    };
    assert_eq!(ready(&db), vec![(1, "a".into()), (3, "c".into())]);
    for _ in 0..2 {
        let d = db.next_push(None).unwrap().unwrap();
        db.claim_target(&d).unwrap();
        assert!(!ready(&db).iter().any(|(id, _)| *id == 2));
        db.finish_target(&d).unwrap();
    }
    assert_eq!(ready(&db), vec![(2, "b".into()), (3, "c".into())]);
}
