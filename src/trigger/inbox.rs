//! The private state directory leases one dispatcher. Notifications only
//! interrupt sleep. Every dispatch starts by consulting committed work.
use super::scheduler::{IncomingWebhookEvent, ManagedTrigger};
use crate::workflow::WorkflowStore;
use bee_orchestrator::journal::{
    deliveries::{Admission, Delivery, Ingress, Push, Target},
    Journal,
};
use bee_orchestrator::trigger::routes::Routes;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::sync::Notify;

#[derive(Clone)]
pub struct TriggerInbox(Arc<Inner>);
struct Inner {
    journal: Mutex<Journal>,
    _lease: File,
    changed: Notify,
    routes: Arc<Routes>,
    targets: Vec<Target>,
    capacity: usize,
    direct: Mutex<std::collections::HashSet<i64>>,
}

impl TriggerInbox {
    /// Open a standalone ingress with no subscribers for inspecting admitted requests.
    pub fn open(root: &Path, capacity: usize) -> Result<Self, String> {
        Self::bind(root, capacity, Arc::new(Routes::compile([])?), &[])
    }
    pub(super) fn bind(
        root: &Path,
        capacity: usize,
        routes: Arc<Routes>,
        triggers: &[ManagedTrigger],
    ) -> Result<Self, String> {
        let targets = triggers
            .iter()
            .map(|t| {
                let body = serde_json::to_vec(&t.spec).map_err(|e| e.to_string())?;
                Ok::<_, String>(Target {
                    name: t.spec.trigger.name.clone(),
                    definition: format!("{:x}", Sha256::digest(body)),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (journal, lease) = WorkflowStore::delivery_journal(root)
            .map_err(|e| format!("cannot open trigger inbox at {}: {e}", root.display()))?;
        Ok(Self(Arc::new(Inner {
            journal: Mutex::new(journal),
            _lease: lease,
            changed: Notify::new(),
            targets,
            routes,
            capacity,
            direct: Mutex::default(),
        })))
    }
    fn db(&self) -> Result<std::sync::MutexGuard<'_, Journal>, String> {
        self.0
            .journal
            .lock()
            .map_err(|_| "trigger inbox poisoned".into())
    }
    pub(super) async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let inbox = self.clone();
        tokio::task::spawn_blocking(move || f(&inbox))
            .await
            .map_err(|e| e.to_string())?
    }
    pub fn pending(&self) -> Result<Vec<Push>, String> {
        self.db()?.pending_pushes().map_err(|e| e.to_string())
    }
    pub(super) fn target(&self, t: &Target) -> Result<usize, String> {
        self.0
            .targets
            .iter()
            .position(|current| current == t)
            .ok_or_else(|| {
                format!(
                    "pending delivery requires the original definition of trigger '{}'",
                    t.name
                )
            })
    }
    pub(super) fn admit(
        &self,
        event: Push,
        ingress: Option<&Ingress>,
    ) -> Result<(Admission, usize), String> {
        let targets = self
            .0
            .routes
            .targets(&event.event_name)
            .iter()
            .map(|&i| self.0.targets[i].clone())
            .collect::<Vec<_>>();
        let outcome = self
            .db()?
            .admit_push(&event, &targets, ingress, self.0.capacity)
            .map_err(|e| e.to_string())?;
        if matches!(outcome, Admission::Accepted(_)) {
            self.0.changed.notify_one();
        }
        Ok((outcome, targets.len()))
    }
    pub fn submit(&self, event: IncomingWebhookEvent) -> Result<i64, String> {
        let push = Push {
            source: event.source,
            event_name: event.event_name,
            payload: event.payload,
            pinned_unix: event.received_at.map(|t| t.unix_timestamp()),
        };
        match self.admit(push, None)?.0 {
            Admission::Accepted(id) => Ok(id),
            _ => Err("trigger inbox full".into()),
        }
    }
    pub(super) fn next(&self, id: Option<i64>) -> Result<Option<Delivery>, String> {
        self.db()?.next_push(id).map_err(|e| e.to_string())
    }
    pub(super) async fn changed(&self) {
        self.0.changed.notified().await;
    }
    pub(super) fn ready(&self) -> Result<Vec<(i64, usize)>, String> {
        let direct = self.0.direct.lock().map_err(|e| e.to_string())?;
        let heads = self.db()?.ready_targets().map_err(|e| e.to_string())?;
        heads
            .into_iter()
            .filter(|(id, _)| !direct.contains(id))
            .map(|(id, t)| {
                Ok((
                    id,
                    match t {
                        Some(t) => self.target(&t)?,
                        None => usize::MAX,
                    },
                ))
            })
            .collect()
    }
    pub(super) fn direct(&self, event: IncomingWebhookEvent) -> Result<Direct, String> {
        let mut ids = self.0.direct.lock().map_err(|e| e.to_string())?;
        let id = self.submit(event)?;
        ids.insert(id);
        Ok(Direct {
            inbox: self.clone(),
            id,
        })
    }
    pub(super) async fn claim_async(&self, delivery: &Delivery) -> Result<(), String> {
        let delivery = delivery.clone();
        self.blocking(move |i| i.claim(&delivery)).await
    }
    pub(super) fn claim(&self, d: &Delivery) -> Result<(), String> {
        self.db()?.claim_target(d).map_err(|e| e.to_string())
    }
    pub(super) fn finish(&self, d: &Delivery) -> Result<(), String> {
        self.db()?.finish_target(d).map_err(|e| e.to_string())
    }
}

pub(super) struct Direct {
    inbox: TriggerInbox,
    pub id: i64,
}
impl Drop for Direct {
    fn drop(&mut self) {
        self.inbox
            .0
            .direct
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        self.inbox.0.changed.notify_one();
    }
}
