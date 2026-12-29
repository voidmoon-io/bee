//! Bounded, non-preemptive execution. A ticket waits without consuming a
//! worker. Dropping it releases both the worker and its serialization key.
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::sync::Notify;

pub struct Execution {
    driver: tokio::sync::Mutex<()>,
    limit: usize,
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    next: u64,
    starts: u64,
    // Exactly one head per idle key competes for a slot. The rank is
    // enqueue epoch minus priority. After N starts a waiting job therefore
    // beats a newcomer with up to N additional priority points.
    ready: BTreeMap<(i128, u64), Arc<Notify>>,
    lanes: BTreeMap<usize, BTreeMap<u64, (i128, Arc<Notify>)>>,
    active: HashSet<usize>,
}
impl State {
    fn promote(&mut self, key: usize) {
        if self.active.contains(&key) {
            return;
        }
        if let Some((&id, (rank, signal))) = self.lanes.get(&key).and_then(|q| q.first_key_value())
        {
            self.ready.insert((*rank, id), signal.clone());
        }
    }
    fn wake(&self, limit: usize) {
        if self.active.len() < limit {
            if let Some((_, signal)) = self.ready.first_key_value() {
                signal.notify_one();
            }
        }
    }
}
pub struct Ticket<'a> {
    pool: &'a Execution,
    id: u64,
    key: usize,
    running: bool,
    rank: i128,
    signal: Arc<Notify>,
}

impl Execution {
    pub fn new(limit: usize) -> Result<Self, String> {
        if !(1..=256).contains(&limit) {
            return Err("concurrency must be between 1 and 256".into());
        }
        Ok(Self {
            driver: tokio::sync::Mutex::new(()),
            limit,
            state: Mutex::default(),
        })
    }
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn queue(&self, key: usize, priority: u8) -> Ticket<'_> {
        let mut s = self.state();
        let id = s.next;
        s.next += 1;
        let rank = i128::from(s.starts) - i128::from(priority);
        let signal = Arc::new(Notify::new());
        s.lanes
            .entry(key)
            .or_default()
            .insert(id, (rank, signal.clone()));
        s.promote(key);
        Ticket {
            pool: self,
            id,
            key,
            rank,
            signal,
            running: false,
        }
    }
}
impl Ticket<'_> {
    fn try_start(&mut self) -> bool {
        let mut s = self.pool.state();
        if s.active.len() >= self.pool.limit || s.ready.keys().next() != Some(&(self.rank, self.id))
        {
            return false;
        }
        s.ready.pop_first();
        s.active.insert(self.key);
        s.starts += 1;
        self.running = true;
        s.wake(self.pool.limit);
        true
    }
    pub async fn start(&mut self) {
        while !self.running && !self.try_start() {
            self.signal.notified().await;
        }
    }
}
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut s = self.pool.state();
        s.ready.remove(&(self.rank, self.id));
        if self.running {
            s.active.remove(&self.key);
        }
        if let Some(lane) = s.lanes.get_mut(&self.key) {
            lane.remove(&self.id);
            if lane.is_empty() {
                s.lanes.remove(&self.key);
            }
        }
        s.promote(self.key);
        s.wake(self.pool.limit);
    }
}

use super::{Dispatch, Inbox, OffsetDateTime, Routes};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy)]
pub struct Window {
    pub after: Option<OffsetDateTime>,
    pub now: OffsetDateTime,
}
#[derive(Clone, Copy)]
pub enum Job {
    Cron(usize, Window),
    Push(i64),
}

/// The host projects committed inbox heads and supplies effect execution.
/// Scheduler decisions never depend on loading the payload of a waiting job.
#[async_trait::async_trait]
pub trait Host: Sync {
    type Output: Send;
    fn routes(&self) -> &Routes;
    async fn ready(&self) -> Result<Vec<(i64, usize)>, String>;
    fn priority(&self, key: usize) -> u8;
    fn stopped(&self) -> bool;
    async fn stop(&self);
    async fn changed(&self);
    async fn sleep(&self, at: i64);
    async fn perform(&self, job: Job) -> Result<Option<Self::Output>, String>;
}

async fn execute<H: Host>(
    host: &H,
    job: Job,
    mut ticket: Ticket<'_>,
    halt: &AtomicBool,
) -> (Job, Result<Option<H::Output>, String>) {
    tokio::select! {
        biased;
        _ = host.stop() => return (job,Ok(None)),
        _ = ticket.start() => {}
    }
    if halt.load(Ordering::Acquire) || host.stopped() {
        return (job, Ok(None));
    }
    (job, host.perform(job).await)
}

impl Execution {
    /// A fixed window runs one pass. A live driver continually rechecks
    /// schedules and journal heads without retaining completed reports.
    pub async fn drive<H: Host>(
        &self,
        host: &H,
        mut window: Option<Window>,
        pushes: bool,
    ) -> Result<Vec<H::Output>, String> {
        let _driver = self
            .driver
            .try_lock()
            .map_err(|_| "trigger scheduler already running")?;
        let live = window.is_none();
        let mut calendar = Inbox::default();
        let halt = AtomicBool::new(false);
        let mut workers = FuturesUnordered::new();
        let mut deliveries = HashSet::new();
        let mut scheduled = HashSet::new();
        let mut delayed = BTreeMap::<usize, Window>::new();
        let mut out = vec![];
        let mut failure = None;
        // Evaluate the initial cron window before admitting pushes, so both
        // compete for slots in the same priority selection.
        if live {
            let now = OffsetDateTime::now_utc();
            calendar.evaluated = Some(now);
            window = Some(Window { after: None, now });
        }
        while !host.stopped() {
            if let Some(w) = window.take() {
                for (idx, _) in host.routes().candidates(w.now, w.after) {
                    delayed
                        .entry(idx)
                        .and_modify(|old| old.now = w.now)
                        .or_insert(w);
                }
            }
            delayed.retain(|&idx, w| {
                if !scheduled.insert(idx) {
                    return true;
                }
                let ticket = self.queue(idx, host.priority(idx));
                workers.push(execute(host, Job::Cron(idx, *w), ticket, &halt));
                false
            });
            if pushes {
                let heads = match host.ready().await {
                    Ok(heads) => heads,
                    Err(e) => {
                        failure = Some(e);
                        break;
                    }
                };
                for (id, key) in heads {
                    if deliveries.insert(id) {
                        let ticket = self.queue(key, host.priority(key));
                        workers.push(execute(host, Job::Push(id), ticket, &halt));
                    }
                }
            }
            if !live && workers.is_empty() {
                break;
            }
            tokio::select! {
                _ = host.stop() => break,
                Some((job,result)) = workers.next(), if !workers.is_empty() => {
                    match job{
                        Job::Cron(idx,_)=>{scheduled.remove(&idx);}
                        Job::Push(id)=>{deliveries.remove(&id);}
                    }
                    match result{
                        Err(e)=>{failure=Some(e);break}
                        Ok(Some(report)) if !live=>out.push(report),
                        _=>{}
                    }
                }
                action = calendar.next(host.routes(),host.changed(),OffsetDateTime::now_utc,|at|host.sleep(at)), if live => {
                    if let Dispatch::Schedule{after,now}=action{window=Some(Window{after,now});}
                }
            }
        }
        halt.store(true, Ordering::Release);
        while let Some((_, result)) = workers.next().await {
            if let Err(e) = result {
                failure.get_or_insert(e);
            }
        }
        failure.map_or(Ok(out), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn priority_fifo_exclusion_and_cancellation() {
        let pool = Execution::new(2).unwrap();
        let mut first = pool.queue(1, 0);
        let mut same = pool.queue(1, 100);
        let mut fast = pool.queue(2, 9);
        let mut cancelled = pool.queue(3, 10);
        assert!(!fast.try_start());
        assert!(cancelled.try_start());
        assert!(fast.try_start());
        assert!(!first.try_start());
        drop(cancelled);
        assert!(first.try_start());
        drop(fast);
        assert!(!same.try_start());
        drop(first);
        assert!(same.try_start());
    }
    #[test]
    fn sustained_priority_cannot_starve_an_older_request() {
        let pool = Execution::new(1).unwrap();
        let mut old = pool.queue(0, 0);
        for _ in 0..3 {
            assert!(pool.queue(1, 3).try_start());
        }
        let mut new = pool.queue(1, 3);
        assert!(!new.try_start());
        assert!(old.try_start());
    }
}
