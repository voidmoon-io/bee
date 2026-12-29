//! Committed session projections. The session owner serializes registration
//! with commit, so replay ends exactly where the live stream begins.
use super::{RuntimeError, Subscriptions};
use crate::projection::Activity;
use crate::{
    conversation::{message_event, Message},
    Event,
};
use tokio::sync::{broadcast, watch};

pub struct CommittedFeed {
    source: String,
    activity: watch::Sender<Activity>,
    events: broadcast::Sender<Event>,
}
impl CommittedFeed {
    pub fn new(source: String, messages: &[Message]) -> Self {
        let mut view = Activity::default();
        for message in messages {
            view.append(message);
        }
        Self {
            source,
            activity: watch::channel(view).0,
            events: broadcast::channel(64).0,
        }
    }
    pub fn activity(&self) -> watch::Receiver<Activity> {
        self.activity.subscribe()
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn subscribe(&self, messages: &[Message], after: usize) -> Option<WorkflowEvents> {
        let replay = messages
            .get(after..self.activity.borrow().position)?
            .iter()
            .enumerate()
            .map(|(i, message)| message_event(&self.source, after + i + 1, message))
            .collect::<Vec<_>>()
            .into_iter();
        Some(WorkflowEvents {
            replay,
            live: self.events.subscribe(),
        })
    }
    pub fn commit(&mut self, messages: &[Message]) {
        let mut view = *self.activity.borrow();
        // The durable history is append-only. Never reuse a committed position.
        if messages.len() <= view.position {
            return;
        }
        let start = view.position;
        for message in &messages[start..] {
            view.append(message);
        }
        self.activity.send_replace(view);
        if self.events.receiver_count() != 0 {
            for (index, message) in messages.iter().enumerate().skip(start) {
                let _ = self
                    .events
                    .send(message_event(&self.source, index + 1, message));
            }
        }
    }
}

pub struct WorkflowEvents {
    replay: std::vec::IntoIter<Event>,
    live: broadcast::Receiver<Event>,
}
impl WorkflowEvents {
    /// A lag error is explicit. Reopen with the last processed event id to repair the gap.
    pub async fn recv(&mut self) -> Result<Event, broadcast::error::RecvError> {
        if let Some(event) = self.replay.next() {
            return Ok(event);
        }
        self.live.recv().await
    }
}

#[async_trait::async_trait]
pub trait CommittedSource: Sync {
    type Error: std::error::Error + Send + Sync + 'static;
    async fn source(&self) -> String;
    async fn subscribe(&self, after: usize) -> Result<WorkflowEvents, Self::Error>;
}

#[derive(Debug, thiserror::Error)]
pub enum WorkflowInboxError<E> {
    #[error(transparent)]
    Session(E),
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
    #[error("session event stream closed")]
    Closed,
}

/// An ordered subscription backed by the session's committed log. Keep one
/// consumer per session and workflow database. Work can execute independently
/// after admission, using Subscriptions::pending to recover after interruption.
pub struct WorkflowInbox<'a, S: CommittedSource> {
    session: &'a S,
    runtime: &'a Subscriptions,
    stream: Option<WorkflowEvents>,
    // Keep admission alive across a cancelled poll. A blocking SQLite call
    // can commit after the caller stops awaiting its result.
    admission: Option<futures_util::future::BoxFuture<'a, Result<Vec<i64>, RuntimeError>>>,
}
impl<'a, S: CommittedSource> WorkflowInbox<'a, S> {
    pub async fn bind(
        session: &'a S,
        runtime: &'a Subscriptions,
    ) -> Result<Self, WorkflowInboxError<S::Error>> {
        let mut inbox = Self {
            session,
            runtime,
            stream: None,
            admission: None,
        };
        inbox.reconnect().await?;
        Ok(inbox)
    }
    async fn reconnect(&mut self) -> Result<(), WorkflowInboxError<S::Error>> {
        let source = self.session.source().await;
        let after = self.runtime.session_position(source).await?;
        self.stream = Some(
            self.session
                .subscribe(after)
                .await
                .map_err(WorkflowInboxError::Session)?,
        );
        Ok(())
    }

    /// Commit one input and return the run ids it started. An empty set means
    /// no workflow subscribed to this message. Resume an interrupted admission
    /// on the next poll. Reconnect from the journal cursor on receiver lag.
    pub async fn admit_next(&mut self) -> Result<Vec<i64>, WorkflowInboxError<S::Error>> {
        loop {
            if let Some(admission) = &mut self.admission {
                let result = admission.await;
                self.admission = None;
                if result.is_err() {
                    self.stream = None;
                }
                return Ok(result?);
            }
            if self.stream.is_none() {
                self.reconnect().await?;
            }
            let Some(stream) = self.stream.as_mut() else {
                return Err(WorkflowInboxError::Closed);
            };
            let event = match stream.recv().await {
                Err(broadcast::error::RecvError::Closed) => return Err(WorkflowInboxError::Closed),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    self.stream = None;
                    continue;
                }
                Ok(event) => event,
            };
            self.admission = Some(Box::pin(self.runtime.session_event(event)));
        }
    }
}

/// A live producer has no replay log. Never silently skip lost messages.
#[derive(Debug, thiserror::Error)]
#[error("live feed cannot replay from position {0}")]
pub struct LiveGap(pub usize);
#[async_trait::async_trait]
impl CommittedSource for crate::conversation::feed::LiveFeed {
    type Error = LiveGap;
    async fn source(&self) -> String {
        self.source().to_owned()
    }
    async fn subscribe(&self, after: usize) -> Result<WorkflowEvents, LiveGap> {
        Ok(WorkflowEvents {
            live: self.subscribe_at(after).ok_or(LiveGap(after))?,
            replay: Vec::new().into_iter(),
        })
    }
}

/// Provider APIs represent harness notes as user messages. Classify by committed
/// position, never by matching a string supplied by a user or model.
pub fn session_message(
    source: &str,
    position: usize,
    message: &Message,
    notes: &std::collections::BTreeMap<usize, crate::notes::NoteKind>,
) -> Event {
    let mut event = message_event(source, position, message);
    if let Some(kind) = notes.get(&position) {
        event.topic = "workflow::note".into();
        event.payload["kind"] = serde_json::json!(kind);
    }
    event
}

impl Subscriptions {
    /// A session that owns its sandbox exclusively can feed a committed prefix
    /// between submissions. The same cursor is used by live inbox consumers.
    pub async fn catch_up(
        &self,
        source: &str,
        messages: &[Message],
        publish: bool,
        notes: &std::collections::BTreeMap<usize, crate::notes::NoteKind>,
    ) -> Result<(), RuntimeError> {
        let after = self.session_position(source.to_owned()).await?;
        let suffix = messages.get(after..).ok_or(crate::journal::Error::Stale)?;
        for (index, message) in suffix.iter().enumerate() {
            let event = session_message(source, after + index + 1, message, notes);
            if publish {
                self.session_event(event).await?;
                continue;
            }
            // Failed submissions advance the same fenced cursor without
            // admitting starts or waking observers from earlier deployments.
            self.db(move |db, routes| db.commit_session_event(&event, routes, false))
                .await?;
        }
        Ok(())
    }
}
