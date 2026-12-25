//! Shared SIEM runtime handle held in [`crate::tools::ToolDeps`] and consumed by the model-facing
//! `siem_*` tools (MOON-362 / MOON-363).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bee_core::CompiledSiem;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::join::{derive_call_marker, new_session_salt};
use super::session::{SiemEnforcement, SiemWorkerHandle};
use super::store::ObservationStore;
use super::{ObservationId, TelemetryBackend};

/// Clock provider for deterministic latency/too-early testing.
pub type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Session-scoped telemetry runtime backing `siem_sources`, `siem_query`, `siem_get`, and
/// `siem_await`.
#[derive(Clone)]
pub struct SiemRuntime {
    inner: Arc<RuntimeInner>,
}

struct RuntimeInner {
    session_id: String,
    session_tag: String,
    session_salt: [u8; 16],
    engagement_id: Option<String>,
    policy: CompiledSiem,
    enforcement_layer: String,
    backends: BTreeMap<String, Arc<dyn TelemetryBackend>>,
    backend_timeout: Duration,
    field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    store: Arc<dyn ObservationStore>,
    scanned_bytes: AtomicU64,
    next_obs_seq: AtomicU64,
    clock: ClockFn,
}

impl SiemRuntime {
    /// Construct a runtime from a live `bee siem-worker` handle and an [`ObservationStore`] adapter.
    pub fn from_worker(
        session_id: impl Into<String>,
        worker: &SiemWorkerHandle,
        store: Arc<dyn ObservationStore>,
    ) -> Self {
        let mut backends: BTreeMap<String, Arc<dyn TelemetryBackend>> = BTreeMap::new();
        for name in worker.backends() {
            backends.insert(name.clone(), Arc::new(worker.backend(name.clone())));
        }
        let enforcement_layer = match worker.enforcement() {
            SiemEnforcement::Kernel => "kernel".to_string(),
            SiemEnforcement::Advisory { .. } => "advisory".to_string(),
        };
        Self::new(
            session_id,
            worker.compiled().clone(),
            enforcement_layer,
            backends,
            store,
        )
        .with_field_mappings(worker.field_mappings().clone())
        .with_backend_timeout(worker.request_timeout())
    }

    /// Construct a runtime from arbitrary [`TelemetryBackend`] and [`ObservationStore`] adapters
    /// (used both in production and in mock-backend tests).
    pub fn new(
        session_id: impl Into<String>,
        policy: CompiledSiem,
        enforcement_layer: impl Into<String>,
        backends: BTreeMap<String, Arc<dyn TelemetryBackend>>,
        store: Arc<dyn ObservationStore>,
    ) -> Self {
        let session_id = session_id.into();
        let digest = Sha256::digest(session_id.as_bytes());
        let session_tag: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        Self {
            inner: Arc::new(RuntimeInner {
                session_id,
                session_tag,
                session_salt: new_session_salt(),
                engagement_id: None,
                policy,
                enforcement_layer: enforcement_layer.into(),
                backends,
                backend_timeout: Duration::ZERO,
                field_mappings: BTreeMap::new(),
                store,
                scanned_bytes: AtomicU64::new(0),
                next_obs_seq: AtomicU64::new(1),
                clock: Arc::new(OffsetDateTime::now_utc),
            }),
        }
    }

    /// Attach operator-configured custom field-mapping profiles (`[siem.field_mappings.<name>]`).
    pub fn with_field_mappings(
        self,
        field_mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    ) -> Self {
        let inner = &self.inner;
        Self {
            inner: Arc::new(RuntimeInner {
                session_id: inner.session_id.clone(),
                session_tag: inner.session_tag.clone(),
                session_salt: inner.session_salt,
                engagement_id: inner.engagement_id.clone(),
                policy: inner.policy.clone(),
                enforcement_layer: inner.enforcement_layer.clone(),
                backends: inner.backends.clone(),
                backend_timeout: inner.backend_timeout,
                field_mappings,
                store: inner.store.clone(),
                scanned_bytes: AtomicU64::new(inner.scanned_bytes.load(Ordering::Relaxed)),
                next_obs_seq: AtomicU64::new(inner.next_obs_seq.load(Ordering::Relaxed)),
                clock: inner.clock.clone(),
            }),
        }
    }

    /// Override the wall clock (for deterministic unit/integration tests of `siem_await` and
    /// too-early detection).
    pub fn with_clock(self, clock: ClockFn) -> Self {
        let inner = &self.inner;
        Self {
            inner: Arc::new(RuntimeInner {
                session_id: inner.session_id.clone(),
                session_tag: inner.session_tag.clone(),
                session_salt: inner.session_salt,
                engagement_id: inner.engagement_id.clone(),
                policy: inner.policy.clone(),
                enforcement_layer: inner.enforcement_layer.clone(),
                backends: inner.backends.clone(),
                backend_timeout: inner.backend_timeout,
                field_mappings: inner.field_mappings.clone(),
                store: inner.store.clone(),
                scanned_bytes: AtomicU64::new(inner.scanned_bytes.load(Ordering::Relaxed)),
                next_obs_seq: AtomicU64::new(inner.next_obs_seq.load(Ordering::Relaxed)),
                clock,
            }),
        }
    }

    /// Record how long one backend request can take before the backend adapter gives up, so the
    /// `siem_*` tools can ask for a call deadline that outlasts it.
    pub fn with_backend_timeout(self, backend_timeout: Duration) -> Self {
        let inner = &self.inner;
        Self {
            inner: Arc::new(RuntimeInner {
                session_id: inner.session_id.clone(),
                session_tag: inner.session_tag.clone(),
                session_salt: inner.session_salt,
                engagement_id: inner.engagement_id.clone(),
                policy: inner.policy.clone(),
                enforcement_layer: inner.enforcement_layer.clone(),
                backends: inner.backends.clone(),
                backend_timeout,
                field_mappings: inner.field_mappings.clone(),
                store: inner.store.clone(),
                scanned_bytes: AtomicU64::new(inner.scanned_bytes.load(Ordering::Relaxed)),
                next_obs_seq: AtomicU64::new(inner.next_obs_seq.load(Ordering::Relaxed)),
                clock: inner.clock.clone(),
            }),
        }
    }

    pub fn session_id(&self) -> &str {
        &self.inner.session_id
    }

    pub fn engagement_id(&self) -> Option<&str> {
        self.inner.engagement_id.as_deref()
    }

    pub fn policy(&self) -> &CompiledSiem {
        &self.inner.policy
    }

    pub fn enforcement_layer(&self) -> &str {
        &self.inner.enforcement_layer
    }

    pub fn store(&self) -> &Arc<dyn ObservationStore> {
        &self.inner.store
    }

    pub fn backend(&self, name: &str) -> Option<&Arc<dyn TelemetryBackend>> {
        self.inner.backends.get(name)
    }

    pub fn field_mappings(&self) -> &BTreeMap<String, BTreeMap<String, Vec<String>>> {
        &self.inner.field_mappings
    }

    /// The longest a single backend request can take, or zero when unknown (in-process backends).
    pub fn backend_timeout(&self) -> Duration {
        self.inner.backend_timeout
    }

    pub fn scanned_bytes(&self) -> u64 {
        self.inner.scanned_bytes.load(Ordering::Acquire)
    }

    pub fn add_scanned_bytes(&self, bytes: u64) -> u64 {
        self.inner
            .scanned_bytes
            .fetch_add(bytes, Ordering::AcqRel)
            .saturating_add(bytes)
    }

    pub fn now(&self) -> OffsetDateTime {
        (self.inner.clock)()
    }

    /// Generate a globally unique, collision-free observation ID (`O<8hex>-<seq>`).
    pub fn next_observation_id(&self) -> ObservationId {
        let seq = self.inner.next_obs_seq.fetch_add(1, Ordering::Relaxed);
        ObservationId::new(format!("O{}-{seq}", self.inner.session_tag))
            .expect("generated observation id is always valid")
    }

    /// Derive the opaque, harness-owned correlation marker for `call_id`.
    pub fn marker_for_call(&self, call_id: &str) -> String {
        derive_call_marker(&self.inner.session_salt, call_id)
    }
}
