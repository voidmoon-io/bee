//! Live messages for ephemeral runs. Durable sessions replay their committed journal instead.
use super::{message_event, Conversation, Event, Message};
use crate::projection::Activity;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, watch};

/// Use a distinct source for each ephemeral session. Clones share one sequence.
/// A lagging receiver gets an explicit lag error. There is no replay after a restart.
#[derive(Debug, Clone)]
pub struct LiveFeed(Arc<Feed>);

#[derive(Debug)]
struct Feed {
    source: String,
    sequence: Mutex<usize>,
    sender: broadcast::Sender<Event>,
    activity: watch::Sender<Activity>,
}

impl LiveFeed {
    pub fn new(source: impl Into<String>) -> Self {
        Self(Arc::new(Feed {
            source: source.into(),
            sequence: Mutex::new(0),
            sender: broadcast::channel(256).0,
            activity: watch::channel(Activity::default()).0,
        }))
    }
    pub fn source(&self) -> &str {
        &self.0.source
    }
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.sender.subscribe()
    }
    pub fn activity(&self) -> watch::Receiver<Activity> {
        self.0.activity.subscribe()
    }
    #[cfg(feature = "sqlite")]
    pub(crate) fn subscribe_at(&self, after: usize) -> Option<broadcast::Receiver<Event>> {
        let sequence = self.0.sequence.lock().unwrap_or_else(|e| e.into_inner());
        (*sequence == after).then(|| self.subscribe())
    }
    fn send(&self, mut event: Event) {
        let mut position = self.0.sequence.lock().unwrap_or_else(|e| e.into_inner());
        *position += 1;
        event.id = position.to_string();
        self.0.activity.send_modify(|a| a.observe(&event));
        let _ = self.0.sender.send(event);
    }
}

/// The first interactive request can still roll back on a provider refusal.
/// Stage only its public fields until a reply is accepted or the exchange closes.
pub struct Exchange<'a> {
    feed: Option<&'a LiveFeed>,
    pending: Vec<Event>,
}

impl<'a> Exchange<'a> {
    pub fn new(feed: Option<&'a LiveFeed>) -> Self {
        Self {
            feed,
            pending: Vec::new(),
        }
    }
    /// Admit a human message to the built-in conversation workflow. The caller
    /// can still roll back its external projection until the provider accepts it.
    pub fn human(
        &mut self,
        conversation: &mut Conversation,
        text: String,
        attachments: Vec<super::Attachment>,
    ) {
        let message = Message::User { text, attachments };
        self.stage(&message);
        conversation.push(message);
    }
    pub fn stage(&mut self, message: &Message) {
        if let Some(feed) = self.feed {
            let mut event = message_event(&feed.0.source, 0, message);
            // Only actual human input is staged here. Harness notes bypass this path.
            if matches!(message, Message::User { .. }) {
                event.topic = crate::HUMAN_MESSAGE.into();
            }
            self.pending.push(event);
        }
    }
    pub fn rollback(&mut self) {
        self.pending.clear();
    }
    pub fn commit(&mut self) {
        if let Some(feed) = self.feed {
            for event in self.pending.drain(..) {
                feed.send(event);
            }
        }
    }
    pub fn append(&mut self, conversation: &mut Conversation, message: Message) {
        conversation.push(message);
        if let Some(last) = conversation.messages.last() {
            self.stage(last);
            self.commit();
        }
    }
}
