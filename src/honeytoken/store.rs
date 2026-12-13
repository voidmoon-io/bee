//! Adapter-agnostic persistence seam for honeytoken records and forensic trip events.

use std::collections::BTreeMap;
use std::sync::RwLock;

use async_trait::async_trait;
use bee_core::honeytoken::{HoneytokenKind, HoneytokenRecord, HoneytokenStatus, HoneytokenTrip};

/// Filter parameters for [`HoneytokenStore::list`].
#[derive(Debug, Clone, Default)]
pub struct HoneytokenFilter {
    pub status: Option<HoneytokenStatus>,
    pub kind: Option<HoneytokenKind>,
    pub engagement_id: Option<String>,
    pub session_id: Option<String>,
}

/// Durable persistence seam for honeytokens and trip observations.
#[async_trait]
pub trait HoneytokenStore: Send + Sync {
    /// Insert or replace a honeytoken record.
    async fn put(&self, record: &HoneytokenRecord) -> Result<(), String>;

    /// Fetch one honeytoken by ID.
    async fn get(&self, id: &str) -> Result<Option<HoneytokenRecord>, String>;

    /// Find a honeytoken matching a canary token or exact match needle.
    async fn find_by_canary_or_needle(
        &self,
        token: &str,
    ) -> Result<Option<HoneytokenRecord>, String>;

    /// List honeytokens matching `filter`, ordered newest-first.
    async fn list(&self, filter: &HoneytokenFilter) -> Result<Vec<HoneytokenRecord>, String>;

    /// Count currently live (`active` + `triggered`) honeytokens for `max_active` enforcement.
    async fn count_live(&self) -> Result<u32, String>;

    /// Transition an `active` honeytoken to `triggered` (no-op if already `triggered` or `retired`).
    async fn mark_triggered(&self, id: &str) -> Result<(), String>;

    /// Transition a honeytoken to `retired` with `retired_at` RFC 3339 timestamp.
    async fn mark_retired(&self, id: &str, retired_at: &str) -> Result<(), String>;

    /// Persist a forensic trip event (idempotent on `trip.id`).
    async fn record_trip(&self, trip: &HoneytokenTrip) -> Result<(), String>;

    /// List recorded trips, optionally scoped to one `honeytoken_id`, ordered newest-first.
    async fn list_trips(&self, honeytoken_id: Option<&str>) -> Result<Vec<HoneytokenTrip>, String>;
}

/// Thread-safe in-memory [`HoneytokenStore`] for unit tests and ephemeral runs.
#[derive(Default)]
pub struct InMemoryHoneytokenStore {
    records: RwLock<BTreeMap<String, HoneytokenRecord>>,
    trips: RwLock<Vec<HoneytokenTrip>>,
}

impl InMemoryHoneytokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl HoneytokenStore for InMemoryHoneytokenStore {
    async fn put(&self, record: &HoneytokenRecord) -> Result<(), String> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        guard.insert(record.id.clone(), record.clone());
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<HoneytokenRecord>, String> {
        let guard = self
            .records
            .read()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        Ok(guard.get(id).cloned())
    }

    async fn find_by_canary_or_needle(
        &self,
        token: &str,
    ) -> Result<Option<HoneytokenRecord>, String> {
        let guard = self
            .records
            .read()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        Ok(guard
            .values()
            .find(|r| r.canary_token == token || r.match_needle == token)
            .cloned())
    }

    async fn list(&self, filter: &HoneytokenFilter) -> Result<Vec<HoneytokenRecord>, String> {
        let guard = self
            .records
            .read()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        let mut out: Vec<HoneytokenRecord> = guard
            .values()
            .filter(|r| filter.status.is_none_or(|s| r.status == s))
            .filter(|r| filter.kind.is_none_or(|k| r.kind == k))
            .filter(|r| {
                filter
                    .engagement_id
                    .as_deref()
                    .is_none_or(|e| r.engagement_id.as_deref() == Some(e))
            })
            .filter(|r| {
                filter
                    .session_id
                    .as_deref()
                    .is_none_or(|s| r.session_id == s)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    async fn count_live(&self) -> Result<u32, String> {
        let guard = self
            .records
            .read()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        let count = guard.values().filter(|r| r.status.is_live()).count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn mark_triggered(&self, id: &str) -> Result<(), String> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        if let Some(rec) = guard.get_mut(id) {
            if rec.status == HoneytokenStatus::Active {
                rec.status = HoneytokenStatus::Triggered;
            }
        }
        Ok(())
    }

    async fn mark_retired(&self, id: &str, retired_at: &str) -> Result<(), String> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| "in-memory honeytoken store poisoned".to_string())?;
        if let Some(rec) = guard.get_mut(id) {
            rec.status = HoneytokenStatus::Retired;
            rec.retired_at = Some(retired_at.to_string());
        }
        Ok(())
    }

    async fn record_trip(&self, trip: &HoneytokenTrip) -> Result<(), String> {
        let mut guard = self
            .trips
            .write()
            .map_err(|_| "in-memory honeytoken trips poisoned".to_string())?;
        if !guard.iter().any(|t| t.id == trip.id) {
            guard.push(trip.clone());
        }
        Ok(())
    }

    async fn list_trips(&self, honeytoken_id: Option<&str>) -> Result<Vec<HoneytokenTrip>, String> {
        let guard = self
            .trips
            .read()
            .map_err(|_| "in-memory honeytoken trips poisoned".to_string())?;
        let mut out: Vec<HoneytokenTrip> = guard
            .iter()
            .filter(|t| honeytoken_id.is_none_or(|id| t.honeytoken_id == id))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.detected_at
                .cmp(&a.detected_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }
}
