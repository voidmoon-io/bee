//! Suspension decisions are derived from committed records. Timers are hints:
//! always check the record again after a signal, cancellation or clock change.
pub mod alarm;
pub mod execution;
pub mod retry;
pub mod watch;
pub mod when;

use crate::trigger::routes::Routes;
use std::{future::Future, time::Duration};
use time::OffsetDateTime;
use tokio::sync::Notify;

/// A projection of durable state. Absolute deadlines use Unix seconds.
pub enum Next<T> {
    Ready(T),
    At(i64),
    Signal,
}
impl Next<()> {
    pub fn deadline(at: Option<i64>, now: i64) -> Self {
        match at {
            None => Self::Signal,
            Some(at) if at <= now => Self::Ready(()),
            Some(at) => Self::At(at),
        }
    }
}

/// An incoming signal preempts the current timer. None means re-read the
/// authoritative state before doing work. No sleeper survives cancellation.
async fn interrupt<T, F: Future<Output = ()>>(
    at: Option<i64>,
    signal: impl Future<Output = T>,
    sleep: impl FnOnce(i64) -> F,
) -> Option<T> {
    let Some(at) = at else {
        return Some(signal.await);
    };
    tokio::select! {
        result = signal => Some(result),
        () = sleep(at) => None,
    }
}
/// Register before reading the store. Changes can invalidate a timer at any
/// point. The result of a sleep alone never grants permission to resume.
pub async fn wait<T, R: Future<Output = Next<T>>, F: Future<Output = ()>>(
    changed: &Notify,
    read: impl Fn() -> R,
    sleep: impl Fn(i64) -> F,
) -> T {
    loop {
        let signal = changed.notified();
        tokio::pin!(signal);
        signal.as_mut().enable();
        match read().await {
            Next::Ready(value) => return value,
            Next::Signal => signal.await,
            Next::At(at) => {
                interrupt(Some(at), signal, &sleep).await;
            }
        }
    }
}

pub enum Dispatch<T> {
    Schedule {
        after: Option<OffsetDateTime>,
        now: OffsetDateTime,
    },
    Event(T),
}
/// Rebuild the cursor on startup. The per-trigger persisted minute guards
/// against duplicate delivery. Long-running handlers owe one catch-up window.
#[derive(Default)]
pub struct Inbox {
    evaluated: Option<OffsetDateTime>,
}
impl Inbox {
    pub async fn next<T, F: Future<Output = ()>>(
        &mut self,
        routes: &Routes,
        events: impl Future<Output = T>,
        now: impl Fn() -> OffsetDateTime,
        sleep: impl Fn(i64) -> F,
    ) -> Dispatch<T> {
        tokio::pin!(events);
        loop {
            let current = now();
            let due = self
                .evaluated
                .and_then(|at| routes.next_cron_wakeup(at))
                .map(|(at, _)| at);
            if self.evaluated.is_none() || due.is_some_and(|at| at <= current) {
                return Dispatch::Schedule {
                    after: self.evaluated.replace(current),
                    now: current,
                };
            }
            if let Some(event) =
                interrupt(due.map(|dt| dt.unix_timestamp()), events.as_mut(), &sleep).await
            {
                return Dispatch::Event(event);
            }
        }
    }
}

/// Conservative execution time bounds release even when the wall clock jumps.
/// A full local delay is enough to overcome a backward wall-clock adjustment.
pub fn retry_remaining(deadline: u64, delay: u64, now: u64, wall: u64, elapsed: u64) -> Duration {
    let wall_left = deadline.saturating_sub(wall);
    let release = if delay == 0 {
        wall_left
    } else {
        wall_left.min(delay.saturating_sub(elapsed))
    };
    Duration::from_millis(deadline.saturating_sub(now).max(release))
}
