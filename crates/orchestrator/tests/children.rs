use bee_orchestrator::{
    children::{self, Child, Tasks},
    execution::{self, Command, Ingress, Operation, Outcome, Status, Submission},
};
use std::{future::pending, sync::Arc, time::Duration};
use tokio::sync::Notify;

#[tokio::test]
async fn a_slow_first_child_does_not_block_new_work_or_reorder_results() {
    let release = Notify::new();
    let work = (0..4)
        .map(|i| {
            let release = &release;
            async move {
                match i {
                    0 => release.notified().await,
                    2 => release.notify_one(),
                    _ => {}
                }
                i
            }
        })
        .collect();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), children::join(work, 2))
            .await
            .unwrap(),
        [0, 1, 2, 3]
    );
}

#[tokio::test]
async fn checkpoint_failure_reaps_siblings_before_return_and_stops_admission() {
    let mut started = Vec::new();
    let owner = Arc::new(());
    let result = children::for_each(
        &mut started,
        (0..5).enumerate(),
        2,
        |started, i, _| {
            started.push(i);
            let guard = owner.clone();
            Ok((Child::Episode(i), async move {
                if i == 0 {
                    pending::<()>().await
                }
                drop(guard);
            }))
        },
        |_| Outcome::Completed,
        |_, i, result| {
            result.unwrap();
            assert_eq!(i, 1);
            Err("disk full")
        },
    )
    .await;
    assert_eq!(result, Err("disk full"));
    assert_eq!(started, [0, 1]);
    assert_eq!(Arc::strong_count(&owner), 1);
}

#[tokio::test]
async fn panic_keeps_its_original_slot() {
    let mut tasks = Tasks::<()>::new();
    tasks.spawn(
        17,
        Child::Episode(17),
        async { panic!("worker failed") },
        |_| Outcome::Completed,
    );
    let (index, result) = tasks.next().await.unwrap();
    assert_eq!(index, 17);
    assert!(result.unwrap_err().is_panic());
    assert!(tasks.next().await.is_none());
}

#[tokio::test]
async fn spawned_children_and_race_losers_are_linked_to_their_parent() {
    let bus = Ingress::default();
    let mut rx = bus.subscribe();
    bus.bind(Submission::new(Command::Human, "test").run(
        async {
            let mut tasks = Tasks::new();
            tasks.spawn(
                4,
                Child::Episode(4),
                async {
                    let work = (0..2)
                        .map(|i| {
                            execution::child(
                                Child::Inference(i),
                                async move {
                                    if i == 0 {
                                        pending::<()>().await
                                    }
                                    i
                                },
                                |_| Outcome::Completed,
                            )
                        })
                        .collect();
                    children::race(work).await
                },
                |_| Outcome::Completed,
            );
            assert_eq!(tasks.next().await.unwrap().1.unwrap(), Some((1, 1)));
        },
        |_| true,
    ))
    .await;
    let events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert_eq!(events.len(), 8);
    assert_eq!(events[1].parent, Some(events[0].operation));
    for e in &events[2..6] {
        assert_eq!(e.run, events[0].run);
        assert_eq!(e.parent, Some(events[1].operation));
    }
    assert!(events.iter().any(
        |e| matches!(e.effect, Operation::Child(Child::Inference(0)))
            && matches!(e.status, Status::Interrupted)
    ));
}

#[tokio::test]
async fn admission_refusal_drains_already_claimed_siblings() {
    let mut committed = vec![];
    let outcome = children::for_each(
        &mut committed,
        (0..4).map(|i| (i, ())),
        4,
        |_, i, ()| {
            if i == 2 {
                Err("refused")
            } else {
                Ok((Child::Episode(i), async move { i }))
            }
        },
        |_| Outcome::Completed,
        |seen, i, result| {
            assert_eq!(result.unwrap(), i);
            seen.push(i);
            Ok(())
        },
    )
    .await;
    assert_eq!(outcome, Err("refused"));
    committed.sort();
    assert_eq!(committed, [0, 1]);
}
