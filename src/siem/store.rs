//! Adapter-agnostic observation store seam and in-memory test adapter (MOON-357 / MOON-358).
//!
//! Tools depend exclusively on `Arc<dyn ObservationStore>` so local SQLite+blobs (M1, MOON-362)
//! and future server-side KV or graph backends for multi-session coordination plug in behind the
//! same async interface without changing tool schemas or `bee-core` types.

use std::collections::BTreeMap;
use std::sync::Mutex;

use super::{
    CoverageRecord, Observation, ObservationFilter, ObservationId, ObservationSlice,
    ObservationSummary, RuleTestRecord, SiemRefusal, StoreError,
};

/// Async persistence seam for telemetry observations and policy refusals.
#[async_trait::async_trait]
pub trait ObservationStore: Send + Sync {
    /// Persist `observation`. Must be idempotent when the exact same observation is stored again
    /// under the same ID, and return [`StoreError::Conflict`] if a different payload collides with
    /// an existing ID.
    async fn put_observation(&self, observation: Observation) -> Result<ObservationId, StoreError>;

    /// Fetch a full observation by its globally unique ID.
    async fn get_observation(&self, id: &ObservationId) -> Result<Option<Observation>, StoreError>;

    /// Fetch a bounded slice of rows (`offset..offset+limit`) from a persisted observation.
    async fn slice_observation(
        &self,
        id: &ObservationId,
        offset: usize,
        limit: usize,
    ) -> Result<Option<ObservationSlice>, StoreError>;

    /// List observation summaries matching `filter`, newest first.
    async fn list_observations(
        &self,
        filter: &ObservationFilter,
    ) -> Result<Vec<ObservationSummary>, StoreError>;

    /// Record a query refused by `[policy.siem]` before it reached any backend.
    async fn record_refusal(&self, refusal: SiemRefusal) -> Result<(), StoreError>;

    /// List recorded refusals, optionally filtered to one session.
    async fn list_refusals(&self, session_id: Option<&str>)
        -> Result<Vec<SiemRefusal>, StoreError>;

    /// Persist a `siem_rule_test` evaluation record (idempotent by `id`).
    async fn save_rule_test(&self, record: RuleTestRecord) -> Result<(), StoreError>;

    /// List persisted `siem_rule_test` records, newest first.
    async fn list_rule_tests(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<RuleTestRecord>, StoreError>;

    /// Persist a `siem_coverage` classification record (idempotent by `id`).
    async fn save_coverage(&self, record: CoverageRecord) -> Result<(), StoreError>;

    /// List persisted `siem_coverage` records, newest first.
    async fn list_coverage(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CoverageRecord>, StoreError>;
}

/// In-memory [`ObservationStore`] for fast, zero-disk unit and integration tests.
#[derive(Default)]
pub struct InMemoryObservationStore {
    state: Mutex<MemState>,
}

#[derive(Default)]
struct MemState {
    observations: BTreeMap<ObservationId, Observation>,
    order: Vec<ObservationId>,
    refusals: Vec<SiemRefusal>,
    rule_tests: Vec<RuleTestRecord>,
    coverage: Vec<CoverageRecord>,
}

impl InMemoryObservationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
impl ObservationStore for InMemoryObservationStore {
    async fn put_observation(&self, observation: Observation) -> Result<ObservationId, StoreError> {
        let mut state = self.state.lock().expect("in-memory observation store");
        let id = observation.id.clone();
        if let Some(existing) = state.observations.get(&id) {
            if existing == &observation {
                return Ok(id);
            }
            return Err(StoreError::Conflict(format!(
                "observation '{id}' already exists with different content"
            )));
        }
        state.observations.insert(id.clone(), observation);
        state.order.push(id.clone());
        Ok(id)
    }

    async fn get_observation(&self, id: &ObservationId) -> Result<Option<Observation>, StoreError> {
        let state = self.state.lock().expect("in-memory observation store");
        Ok(state.observations.get(id).cloned())
    }

    async fn slice_observation(
        &self,
        id: &ObservationId,
        offset: usize,
        limit: usize,
    ) -> Result<Option<ObservationSlice>, StoreError> {
        let state = self.state.lock().expect("in-memory observation store");
        let Some(obs) = state.observations.get(id) else {
            return Ok(None);
        };
        let total_rows = obs.rows.len();
        let start = offset.min(total_rows);
        let end = start.saturating_add(limit).min(total_rows);
        let rows = obs.rows[start..end].to_vec();
        let truncated = end < total_rows || obs.truncated;
        Ok(Some(ObservationSlice {
            id: id.clone(),
            total_rows,
            offset: start,
            rows,
            truncated,
        }))
    }

    async fn list_observations(
        &self,
        filter: &ObservationFilter,
    ) -> Result<Vec<ObservationSummary>, StoreError> {
        let state = self.state.lock().expect("in-memory observation store");
        let mut out = Vec::new();
        for id in state.order.iter().rev() {
            let Some(obs) = state.observations.get(id) else {
                continue;
            };
            if filter
                .session_id
                .as_deref()
                .is_some_and(|s| obs.session_id != s)
            {
                continue;
            }
            if filter
                .engagement_id
                .as_deref()
                .is_some_and(|e| obs.engagement_id.as_deref() != Some(e))
            {
                continue;
            }
            if filter
                .action_receipt_id
                .as_deref()
                .is_some_and(|r| obs.action_receipt_id.as_deref() != Some(r))
            {
                continue;
            }
            if filter.backend.as_deref().is_some_and(|b| obs.backend != b) {
                continue;
            }
            if filter.source.as_deref().is_some_and(|s| obs.source != s) {
                continue;
            }
            out.push(obs.summary());
            if filter.limit.is_some_and(|lim| out.len() >= lim) {
                break;
            }
        }
        Ok(out)
    }

    async fn record_refusal(&self, refusal: SiemRefusal) -> Result<(), StoreError> {
        let mut state = self.state.lock().expect("in-memory observation store");
        state.refusals.push(refusal);
        Ok(())
    }

    async fn list_refusals(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<SiemRefusal>, StoreError> {
        let state = self.state.lock().expect("in-memory observation store");
        Ok(state
            .refusals
            .iter()
            .filter(|r| session_id.is_none_or(|s| r.session_id == s))
            .cloned()
            .collect())
    }

    async fn save_rule_test(&self, record: RuleTestRecord) -> Result<(), StoreError> {
        let mut state = self.state.lock().expect("in-memory observation store");
        if !state.rule_tests.iter().any(|r| r.id == record.id) {
            state.rule_tests.push(record);
        }
        Ok(())
    }

    async fn list_rule_tests(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<RuleTestRecord>, StoreError> {
        let state = self.state.lock().expect("in-memory observation store");
        let mut out: Vec<RuleTestRecord> = state
            .rule_tests
            .iter()
            .rev()
            .filter(|r| session_id.is_none_or(|s| r.session_id == s))
            .cloned()
            .collect();
        if let Some(lim) = limit {
            out.truncate(lim);
        }
        Ok(out)
    }

    async fn save_coverage(&self, record: CoverageRecord) -> Result<(), StoreError> {
        let mut state = self.state.lock().expect("in-memory observation store");
        if !state.coverage.iter().any(|r| r.id == record.id) {
            state.coverage.push(record);
        }
        Ok(())
    }

    async fn list_coverage(
        &self,
        session_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CoverageRecord>, StoreError> {
        let state = self.state.lock().expect("in-memory observation store");
        let mut out: Vec<CoverageRecord> = state
            .coverage
            .iter()
            .rev()
            .filter(|r| session_id.is_none_or(|s| r.session_id == s))
            .cloned()
            .collect();
        if let Some(lim) = limit {
            out.truncate(lim);
        }
        Ok(out)
    }
}
