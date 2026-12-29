use bee_orchestrator::{
    schedule::{
        self,
        alarm::{checks, Wakeup},
        watch::{Condition, End, Seen},
        Dispatch, Inbox, Next,
    },
    trigger::routes::Routes,
};
use std::{
    cell::Cell,
    future::{pending, ready},
};
use time::OffsetDateTime;
use tokio::sync::Notify;

#[tokio::test]
async fn notify_during_read_and_early_timer_both_recheck_the_record() {
    let changed = Notify::new();
    let reads = Cell::new(0);
    let result = schedule::wait(
        &changed,
        || {
            let n = reads.get();
            reads.set(n + 1);
            ready(match n {
                0 => {
                    changed.notify_waiters();
                    Next::Signal
                }
                1 => Next::At(42),
                _ => Next::Ready(n),
            })
        },
        |unix| {
            assert_eq!(unix, 42);
            ready(())
        },
    )
    .await;
    assert_eq!(result, 2);
}

#[tokio::test]
async fn an_overdue_cron_window_precedes_the_next_push_and_is_not_repeated() {
    let routes = Routes::compile([("tick", Some("* * * * *"), None)]).unwrap();
    let mut inbox = Inbox::default();
    let at = Cell::new(15);
    let now = || OffsetDateTime::from_unix_timestamp(at.get()).unwrap();
    let sleep = |_| pending();
    assert!(matches!(
        inbox
            .next(&routes, std::future::ready(42), now, sleep)
            .await,
        Dispatch::Schedule { after: None, .. }
    ));
    at.set(181);
    assert!(
        matches!(inbox.next(&routes,std::future::ready(42),now,sleep).await,Dispatch::Schedule{after:Some(t),..} if t.unix_timestamp()==15)
    );
    assert!(matches!(
        inbox
            .next(&routes, std::future::ready(42), now, sleep)
            .await,
        Dispatch::Event(42)
    ));
}

#[test]
fn a_check_is_bound_to_its_session_and_confirmation_survives_restart() {
    let suspect = Seen::Suspect {
        seen: "private response".into(),
    };
    let alarm = schedule::alarm::Plan::conditional(
        Condition::UrlDown {
            url: "https://example.org".into(),
        },
        suspect.clone(),
        None,
        100,
        Some("UTC"),
        None,
    )
    .unwrap()
    .bind("w1".into(), "one".into(), "watch".into());
    let due = alarm.due_at;
    let check = checks([(0, &alarm)].into_iter(), due).pop().unwrap();
    let bytes = serde_json::to_string(&alarm).unwrap();
    assert!(!bytes.contains("private response"));
    let mut restored: Wakeup = serde_json::from_str(&bytes).unwrap();
    let mut other = restored.clone();
    other.session_id = "two".into();
    assert!(!check.record(&mut other, &suspect, due));
    assert!(!check.record(&mut restored.cancel().unwrap(), &suspect, due));
    assert!(check.record(&mut restored, &suspect, due));
    assert!(!check.record(&mut restored, &suspect, due));
    assert_eq!(restored.watch.unwrap().outcome.unwrap().end, End::Met);
}
