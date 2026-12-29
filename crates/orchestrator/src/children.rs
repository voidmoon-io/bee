//! Structured fan-out. Borrowed work runs inside its parent future. Owned tasks
//! are always attached to a group and cancelled when their owner disappears.
use crate::execution::{self, Outcome};
use futures_util::{stream, Stream, StreamExt};
use std::{collections::HashMap, future::Future};
use tokio::task::{Id, JoinError, JoinSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Child {
    Agent { call_id: String, depth: u32 },
    Stage { stage: String, index: usize },
    Episode(usize),
    Inference(usize),
}

/// Drive at most `limit` children. Release capacity on completion, even when
/// an earlier sibling is still running. Results retain proposal order.
pub async fn join<F: Future>(work: Vec<F>, limit: usize) -> Vec<F::Output> {
    let mut output: Vec<_> = (0..work.len()).map(|_| None).collect();
    let mut active = stream::iter(work.into_iter().enumerate())
        .map(|(i, f)| async move { (i, f.await) })
        .buffer_unordered(limit.max(1));
    while let Some((i, v)) = active.next().await {
        output[i] = Some(v);
    }
    output
        .into_iter()
        .map(|v| v.expect("all children joined"))
        .collect()
}

/// The caller has already bounded and authorized these slots.
pub async fn join_admitted<F: Future>(work: Vec<F>) -> Vec<F::Output> {
    let limit = work.len();
    join(work, limit).await
}

/// A journal must commit a contiguous prefix while later siblings run.
pub fn ordered<F: Future>(work: Vec<F>) -> impl Stream<Item = F::Output> {
    let limit = work.len().max(1);
    stream::iter(work).buffered(limit)
}

/// Dropping the remaining borrowed futures interrupts losers before returning.
pub async fn race<F: Future>(work: Vec<F>) -> Option<(usize, F::Output)> {
    let limit = work.len().max(1);
    stream::iter(work.into_iter().enumerate())
        .map(|(i, f)| async move { (i, f.await) })
        .buffer_unordered(limit)
        .next()
        .await
}

/// A Tokio task can panic before producing its result. Retain the original
/// logical slot separately so failures are attributed to the correct child.
pub struct Tasks<T: 'static> {
    tasks: JoinSet<T>,
    slots: HashMap<Id, usize>,
}
impl<T: Send + 'static> Tasks<T> {
    pub fn new() -> Self {
        Self {
            tasks: JoinSet::new(),
            slots: HashMap::new(),
        }
    }
    pub fn spawn(
        &mut self,
        index: usize,
        child: Child,
        f: impl Future<Output = T> + Send + 'static,
        classify: impl FnOnce(&T) -> Outcome + Send + 'static,
    ) {
        let task = self
            .tasks
            .spawn(execution::inherit(execution::child(child, f, classify)));
        self.slots.insert(task.id(), index);
    }
    pub async fn next(&mut self) -> Option<(usize, Result<T, JoinError>)> {
        let (id, result) = match self.tasks.join_next_with_id().await? {
            Ok((id, value)) => (id, Ok(value)),
            Err(e) => (e.id(), Err(e)),
        };
        Some((self.slots.remove(&id).expect("registered child"), result))
    }
    pub async fn cancel(&mut self) {
        self.tasks.shutdown().await;
        self.slots.clear();
    }
}
impl<T: Send + 'static> Default for Tasks<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Admit replacement work only after the previous completion has been
/// checkpointed. Admission errors drain previously accepted work. A commit
/// failure cancels and reaps the remaining siblings.
pub async fn for_each<C, I, T, E, F>(
    context: &mut C,
    jobs: impl IntoIterator<Item = (usize, I)>,
    limit: usize,
    start: impl FnMut(&mut C, usize, I) -> Result<(Child, F), E>,
    classify: fn(&T) -> Outcome,
    commit: impl FnMut(&mut C, usize, Result<T, JoinError>) -> Result<(), E>,
) -> Result<(), E>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    for_each_window(context, jobs, || limit, start, classify, commit).await
}

pub(crate) async fn for_each_window<C, I, T, E, F>(
    context: &mut C,
    jobs: impl IntoIterator<Item = (usize, I)>,
    limit: impl Fn() -> usize,
    mut start: impl FnMut(&mut C, usize, I) -> Result<(Child, F), E>,
    classify: fn(&T) -> Outcome,
    mut commit: impl FnMut(&mut C, usize, Result<T, JoinError>) -> Result<(), E>,
) -> Result<(), E>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let mut refused = None;
    let mut jobs = jobs.into_iter();
    let mut group = Tasks::new();
    loop {
        while refused.is_none() && group.tasks.len() < limit().max(1) {
            let Some((idx, item)) = jobs.next() else {
                break;
            };
            let (key, f) = match start(context, idx, item) {
                Ok(job) => job,
                Err(e) => {
                    refused = Some(e);
                    break;
                }
            };
            group.spawn(idx, key, f, classify);
        }
        let Some((idx, result)) = group.next().await else {
            return refused.map_or(Ok(()), Err);
        };
        if let Err(e) = commit(context, idx, result) {
            group.cancel().await;
            return Err(e);
        }
    }
}
