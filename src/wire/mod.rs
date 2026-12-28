//! Wire session runtime: owns `[policy.wire]`, lazily started confined labs, and bounded
//! in-session Case/Run handle stores (`case:…`, `run:…`) (ADR 0005).
//!
//! Raw-packet I/O never runs in tool children or in the harness process itself — it runs inside
//! `bee wire-worker` in the lab's unprivileged user and network namespaces (`comb::wire`),
//! sealed with Landlock no-FS and the Wire seccomp filter before reading its first request.
//! When the owning session runs under BPF-LSM enforcement (`--features enforce`), each lab's
//! `bee wire-worker` additionally joins a per-lab BPF-LSM Wire scope (`FLAG_WIRE_SCOPE` +
//! `WIRE_IFACE` keyed by `sender_ifindex`) and reports `"enforcement": "kernel"`; otherwise it
//! reports `"enforcement": "namespace"` (ADR 0005 §8).

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};
use std::time::Duration;

use bee_core::WirePolicy;
use comb_wire::{
    Case, CaseError, DosProbeBudget, DosProbeError, DosProbeKind, DosProbePlan, LayerDesc,
    LayerSample, LayerValidationReport, Plan, Registry, Seed, StrategyError, MAX_CUSTOM_LAYERS,
};
use serde::Serialize;

/// Maximum stored Cases retained in one session (FIFO eviction past cap).
const MAX_STORED_CASES: usize = 512;
/// Maximum stored Runs retained in one session (FIFO eviction past cap).
const MAX_STORED_RUNS: usize = 256;
/// Maximum stored Crash reports / lab failures retained in one session.
#[cfg(target_os = "linux")]
const MAX_STORED_CRASHES: usize = 128;

/// Default enforcement label when no BPF-LSM Wire scope backs the lab.
pub const WIRE_ENFORCEMENT_LABEL: &str = "namespace";
/// Enforcement label when a live BPF-LSM Wire scope (`FLAG_WIRE_SCOPE` + `WIRE_IFACE`) backs the lab.
pub const WIRE_KERNEL_ENFORCEMENT_LABEL: &str = "kernel";

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("{0}")]
    Invalid(String),
    #[error("{detail}")]
    OutOfScope { limit: String, detail: String },
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Failed(String),
}

impl From<CaseError> for WireError {
    fn from(e: CaseError) -> Self {
        WireError::Invalid(e.to_string())
    }
}

impl From<StrategyError> for WireError {
    fn from(e: StrategyError) -> Self {
        match e {
            StrategyError::Unknown(s) => WireError::Invalid(format!("unknown strategy `{s}`")),
            StrategyError::TooMany {
                strategy,
                planned,
                limit,
            } => WireError::OutOfScope {
                limit: "max_frames_per_run".into(),
                detail: format!(
                    "strategy `{strategy}` would plan {planned} cases; limit is {limit}"
                ),
            },
        }
    }
}

/// One stored run result retrievable via `net_run_get`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoredRun {
    #[cfg(target_os = "linux")]
    Case {
        lab: String,
        case_id: String,
        run: comb::wire::run::CaseRun,
    },
    #[cfg(target_os = "linux")]
    Strategy {
        lab: String,
        strategy: String,
        run: comb::wire::run::StrategyRun,
    },
    #[cfg(target_os = "linux")]
    Diff {
        labs: Vec<String>,
        case_id: String,
        diff: comb::wire::diff::DiffResult,
        runs: Vec<(String, comb::wire::run::CaseRun)>,
    },
}

impl StoredRun {
    #[cfg(target_os = "linux")]
    pub fn lab(&self) -> &str {
        match self {
            StoredRun::Case { lab, .. } | StoredRun::Strategy { lab, .. } => lab,
            StoredRun::Diff { .. } => "diff",
        }
    }
}

struct BoundedStore<V> {
    cap: usize,
    order: VecDeque<String>,
    items: BTreeMap<String, V>,
}

impl<V: Clone> BoundedStore<V> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::new(),
            items: BTreeMap::new(),
        }
    }

    fn insert(&mut self, key: String, val: V) {
        if !self.items.contains_key(&key) {
            while self.items.len() >= self.cap {
                if let Some(oldest) = self.order.pop_front() {
                    self.items.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
        }
        self.items.insert(key, val);
    }

    fn get(&self, key: &str) -> Option<V> {
        self.items.get(key).cloned()
    }

    #[cfg(target_os = "linux")]
    fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.items.values_mut()
    }

    #[cfg(target_os = "linux")]
    fn keys(&self) -> Vec<String> {
        self.order.iter().cloned().collect()
    }
}

#[cfg(all(feature = "enforce", target_os = "linux"))]
struct WireKernelHost {
    supervisor: crate::supervisor::Supervisor,
    parent_scope_id: String,
    compiled_worker: bee_core::CompiledPolicy,
}

#[cfg(target_os = "linux")]
struct RunningLab {
    // Field drop order matters: `lab` drops first (reaping holder + wire-worker via kill_on_drop)
    // before `_scope` tears down the BPF-LSM Wire scope cgroup and removes `WIRE_IFACE` entries.
    lab: comb::wire::lab::Lab,
    #[cfg(feature = "enforce")]
    _scope: Option<crate::supervisor::ScopeHandle>,
}

struct WireInner {
    policy: WirePolicy,
    session_id: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    worker_exe: PathBuf,
    #[cfg(all(feature = "enforce", target_os = "linux"))]
    kernel_host: Option<WireKernelHost>,
    #[cfg(all(feature = "enforce", target_os = "linux"))]
    next_scope_seq: AtomicU64,
    registry: RwLock<Registry>,
    custom_layers: Mutex<Vec<String>>,
    cases: Mutex<BoundedStore<Case>>,
    runs: Mutex<BoundedStore<StoredRun>>,
    #[cfg(target_os = "linux")]
    crashes: Mutex<BoundedStore<comb::wire::crash::CrashReport>>,
    next_run_id: AtomicU64,
    #[cfg(target_os = "linux")]
    labs: tokio::sync::Mutex<BTreeMap<String, RunningLab>>,
    #[cfg(target_os = "linux")]
    qemu_labs: tokio::sync::Mutex<BTreeMap<String, comb::wire::qemu::QemuLabHandle>>,
    #[cfg(target_os = "linux")]
    qemu_artifacts: Mutex<BTreeMap<String, comb::wire::qemu::QemuArtifacts>>,
}

/// Thread-safe handle to a session's Wire runtime (policy, labs, and stored Cases/Runs).
#[derive(Clone)]
pub struct WireRuntime {
    inner: Arc<WireInner>,
}

impl std::fmt::Debug for WireRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireRuntime")
            .field("session_id", &self.inner.session_id)
            .field("labs", &self.inner.policy.labs)
            .finish()
    }
}

impl WireRuntime {
    /// Construct a Wire runtime bound to `policy` and `worker_exe` (`bee` binary) under
    /// namespace + Landlock + seccomp confinement (`"enforcement": "namespace"`).
    pub fn new(policy: WirePolicy, session_id: String, worker_exe: PathBuf) -> Self {
        Self::build(
            policy,
            session_id,
            worker_exe,
            #[cfg(all(feature = "enforce", target_os = "linux"))]
            None,
        )
    }

    /// Construct a Wire runtime backed by a live BPF-LSM supervisor (ADR 0005 Decision 3). Every
    /// lab started by this runtime creates a child BPF-LSM Wire scope (`FLAG_WIRE_SCOPE` +
    /// `WIRE_IFACE` keyed by `sender_ifindex`) under `tool_scope` and reports
    /// `"enforcement": "kernel"`.
    #[cfg(all(feature = "enforce", target_os = "linux"))]
    pub fn enforced(
        policy: WirePolicy,
        session_id: String,
        worker_exe: PathBuf,
        tool_scope: &crate::supervisor::ScopeHandle,
        compiled_worker: bee_core::CompiledPolicy,
    ) -> Self {
        Self::build(
            policy,
            session_id,
            worker_exe,
            Some(WireKernelHost {
                supervisor: tool_scope.supervisor().clone(),
                parent_scope_id: tool_scope.id.clone(),
                compiled_worker,
            }),
        )
    }

    fn build(
        policy: WirePolicy,
        session_id: String,
        worker_exe: PathBuf,
        #[cfg(all(feature = "enforce", target_os = "linux"))] kernel_host: Option<WireKernelHost>,
    ) -> Self {
        Self {
            inner: Arc::new(WireInner {
                policy,
                session_id,
                worker_exe,
                #[cfg(all(feature = "enforce", target_os = "linux"))]
                kernel_host,
                #[cfg(all(feature = "enforce", target_os = "linux"))]
                next_scope_seq: AtomicU64::new(1),
                registry: RwLock::new(Registry::standard()),
                custom_layers: Mutex::new(Vec::new()),
                cases: Mutex::new(BoundedStore::new(MAX_STORED_CASES)),
                runs: Mutex::new(BoundedStore::new(MAX_STORED_RUNS)),
                #[cfg(target_os = "linux")]
                crashes: Mutex::new(BoundedStore::new(MAX_STORED_CRASHES)),
                next_run_id: AtomicU64::new(1),
                #[cfg(target_os = "linux")]
                labs: tokio::sync::Mutex::new(BTreeMap::new()),
                #[cfg(target_os = "linux")]
                qemu_labs: tokio::sync::Mutex::new(BTreeMap::new()),
                #[cfg(target_os = "linux")]
                qemu_artifacts: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    /// The active `[policy.wire]`.
    pub fn policy(&self) -> &WirePolicy {
        &self.inner.policy
    }

    /// The `bee` executable used to spawn `lab-holder` and `wire-worker`.
    pub fn worker_exe(&self) -> &std::path::Path {
        &self.inner.worker_exe
    }

    /// `"kernel"` when backed by a live BPF-LSM Wire scope, or `"namespace"` otherwise (ADR 0005 §8).
    pub fn enforcement_label(&self) -> &'static str {
        #[cfg(all(feature = "enforce", target_os = "linux"))]
        if self.inner.kernel_host.is_some() {
            return WIRE_KERNEL_ENFORCEMENT_LABEL;
        }
        WIRE_ENFORCEMENT_LABEL
    }

    /// Read guard over the session's `comb-wire` protocol registry (built-ins + validated custom
    /// layers).
    pub fn registry(&self) -> RwLockReadGuard<'_, Registry> {
        self.inner
            .registry
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Names of agent-authored custom layers accepted into this session's registry.
    pub fn custom_layers(&self) -> Vec<String> {
        self.inner
            .custom_layers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Mechanically validate a custom [`LayerDesc`] against `corpus` and, unless `dry_run` is
    /// true, register it into this session's registry (MOON-419, synthesis #21).
    pub fn load_custom_layer(
        &self,
        desc: LayerDesc,
        corpus: &[LayerSample],
        dry_run: bool,
    ) -> Result<(LayerValidationReport, Option<serde_json::Value>), WireError> {
        if !dry_run {
            let count = self
                .inner
                .custom_layers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len();
            if count >= MAX_CUSTOM_LAYERS {
                return Err(WireError::OutOfScope {
                    limit: "custom_layers".into(),
                    detail: format!(
                        "session already loaded {count} custom layers; maximum is {MAX_CUSTOM_LAYERS}"
                    ),
                });
            }
        }
        let schema = desc.json_schema();
        let report = if dry_run {
            let reg = self.registry();
            comb_wire::validate_layer(&reg, &desc, corpus)
        } else {
            let mut reg = self
                .inner
                .registry
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let name = desc.name.clone();
            let report = reg.register_validated(desc, corpus);
            if report.accepted {
                self.inner
                    .custom_layers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(name);
            }
            report
        };
        let out_schema = report.accepted.then_some(schema);
        Ok((report, out_schema))
    }

    /// Names of labs currently running in this session (both netns and attached QEMU labs).
    pub async fn active_labs(&self) -> Vec<String> {
        #[cfg(target_os = "linux")]
        {
            let mut names: Vec<String> = self.inner.labs.lock().await.keys().cloned().collect();
            for q in self.inner.qemu_labs.lock().await.keys() {
                if !names.contains(q) {
                    names.push(q.clone());
                }
            }
            names.sort();
            names
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }

    /// Configure and SHA-256-verify on-disk QEMU artifacts for a policy-allowed QEMU lab profile
    /// (ADR 0005 §5, fail-closed on missing files or kernel hash mismatch).
    #[cfg(target_os = "linux")]
    pub fn configure_qemu_artifacts(
        &self,
        lab_name: &str,
        artifacts: comb::wire::qemu::QemuArtifacts,
    ) -> Result<String, WireError> {
        self.check_lab_allowed(lab_name)?;
        let profile = comb::wire::profile::LabProfile::named(lab_name)
            .ok_or_else(|| WireError::Invalid(format!("unknown lab profile `{lab_name}`")))?;
        let digest = artifacts
            .verify(&profile)
            .map_err(|e| WireError::Unavailable(e.to_string()))?;
        self.inner
            .qemu_artifacts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(lab_name.to_string(), artifacts);
        Ok(digest)
    }

    /// Attach a live [`comb::wire::qemu::QemuLabHandle`] to a policy-allowed QEMU lab profile.
    #[cfg(target_os = "linux")]
    pub async fn attach_qemu_lab(
        &self,
        lab_name: &str,
        handle: comb::wire::qemu::QemuLabHandle,
    ) -> Result<(), WireError> {
        self.check_lab_allowed(lab_name)?;
        if handle.profile().kind != comb::wire::profile::LabKind::Qemu
            || handle.profile().name != lab_name
        {
            return Err(WireError::Invalid(format!(
                "QEMU handle profile `{}` does not match lab `{lab_name}`",
                handle.profile().name
            )));
        }
        self.inner
            .qemu_labs
            .lock()
            .await
            .insert(lab_name.to_string(), handle);
        Ok(())
    }

    /// Describe each policy-allowed lab profile's injection backend, reached kernel paths,
    /// offload matrix, and QEMU readiness for `net_scope` (synthesis #8/#9).
    pub async fn lab_capabilities(&self) -> Vec<serde_json::Value> {
        #[cfg(target_os = "linux")]
        {
            let qemu_guard = self.inner.qemu_labs.lock().await;
            let arts_guard = self
                .inner
                .qemu_artifacts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for lab_name in &self.inner.policy.labs {
                let Some(profile) = comb::wire::profile::LabProfile::named(lab_name) else {
                    continue;
                };
                let (caps, qemu_status) = if let Some(handle) = qemu_guard.get(lab_name) {
                    (
                        profile.capabilities_with_backend(handle.backend()),
                        "attached",
                    )
                } else if profile.kind == comb::wire::profile::LabKind::Qemu {
                    let status = if arts_guard.contains_key(lab_name)
                        || comb::wire::qemu::QemuArtifacts::from_env(lab_name).is_some()
                    {
                        "artifacts_configured"
                    } else {
                        "unconfigured"
                    };
                    (profile.capabilities(), status)
                } else {
                    (profile.capabilities(), "netns")
                };
                out.push(serde_json::json!({
                    "name": caps.name,
                    "kind": caps.kind,
                    "injection_backend": caps.injection_backend,
                    "reached_paths": caps.reached_paths,
                    "offloads_supported": caps.offloads_supported,
                    "supports_guest_actions": caps.supports_guest_actions,
                    "kernel_oracle": caps.kernel_oracle,
                    "sanitizer": caps.sanitizer,
                    "status": qemu_status,
                }));
            }
            out
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }

    /// Store a sealed `Case` and return its stable `case:…` handle.
    pub fn store_case(&self, mut case: Case) -> Result<String, WireError> {
        if case.id.is_empty() {
            let reg = self.registry();
            case.seal(&reg)?;
        }
        let id = case.id.clone();
        self.inner
            .cases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), case);
        Ok(id)
    }

    /// Look up a previously stored `Case` by its handle.
    pub fn get_case(&self, id: &str) -> Option<Case> {
        self.inner
            .cases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
    }

    /// Store a run and return its stable `run:<n>` handle.
    pub fn store_run(&self, run: StoredRun) -> String {
        let n = self.inner.next_run_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("run:{n}");
        self.inner
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), run);
        id
    }

    /// Look up a previously stored run by its handle.
    pub fn get_run(&self, id: &str) -> Option<StoredRun> {
        self.inner
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
    }

    /// List handles of Crash reports / lab failures recorded in this session.
    pub fn crash_ids(&self) -> Vec<String> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .crashes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }

    /// Look up a previously stored Crash report / lab failure by its `crash:…` handle.
    #[cfg(target_os = "linux")]
    pub fn get_crash(&self, id: &str) -> Option<comb::wire::crash::CrashReport> {
        self.inner
            .crashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
    }

    /// Look up the most recent crash handle recorded for `(lab_name, case_id)`, if any.
    #[cfg(target_os = "linux")]
    pub fn crash_for_case(&self, lab_name: &str, case_id: &str) -> Option<String> {
        let store = self.inner.crashes.lock().unwrap_or_else(|e| e.into_inner());
        store
            .items
            .values()
            .find(|r| {
                r.lab == lab_name
                    && r.original_case_id
                        .as_deref()
                        .is_some_and(|id| id == case_id)
            })
            .map(|r| r.id.clone())
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn record_detected_crash(
        &self,
        lab_name: &str,
        detected: &comb::wire::crash::DetectedCrash,
        kernel_oracle: bool,
        case_id: Option<&str>,
        minimized_case: Option<Case>,
        repro_hits: u32,
        repro_trials: u32,
    ) -> (comb::wire::crash::CrashReport, bool) {
        use comb::wire::crash::CrashReport;
        let mut store = self.inner.crashes.lock().unwrap_or_else(|e| e.into_inner());
        for existing in store.values_mut() {
            let exact = existing.signature == detected.signature;
            let fuzzy = existing.class == detected.class
                && (existing
                    .guilty_frame
                    .as_ref()
                    .zip(detected.guilty_frame.as_ref())
                    .is_some_and(|(a, b)| a == b)
                    || existing
                        .top_frames
                        .iter()
                        .filter(|f| detected.top_frames.contains(f))
                        .count()
                        >= 2);
            if exact || fuzzy {
                existing.occurrences = existing.occurrences.saturating_add(1);
                existing.repro_hits = existing.repro_hits.max(repro_hits);
                existing.repro_trials = existing.repro_trials.max(repro_trials);
                if kernel_oracle && !existing.kernel_oracle {
                    existing.kernel_oracle = true;
                    existing.record_kind = comb::wire::crash::CrashRecordKind::CrashReport;
                    existing.lab = lab_name.to_string();
                }
                if minimized_case.is_some() {
                    existing.minimized_case = minimized_case;
                }
                return (existing.clone(), true);
            }
        }

        let report = CrashReport::from_detected(
            detected,
            lab_name,
            kernel_oracle,
            case_id.map(str::to_string),
            minimized_case,
            repro_hits,
            repro_trials,
        );
        store.insert(report.id.clone(), report.clone());
        (report, false)
    }

    /// Parse a guest/kernel console log with [`comb::wire::crash::CrashDetector`], deduplicate
    /// against existing session crash records (exact signature or fuzzy frame match), and store
    /// the resulting [`comb::wire::crash::CrashReport`] under a stable `crash:…` handle.
    ///
    /// Enforces ADR 0005 §5: labs that share the host kernel (`netns`) are always recorded with
    /// `kernel_oracle = false` and `record_kind = LabFailure`, never as a kernel `CrashReport`.
    #[cfg(target_os = "linux")]
    pub fn triage_console_log(
        &self,
        lab_name: &str,
        console_log: &str,
        case_id: Option<&str>,
        suppressions: &[&str],
    ) -> Result<Option<(comb::wire::crash::CrashReport, bool)>, WireError> {
        use comb::wire::crash::CrashDetector;
        self.check_lab_allowed(lab_name)?;
        let Some(detected) = CrashDetector::parse(console_log, suppressions) else {
            return Ok(None);
        };
        let kernel_oracle = comb::wire::profile::LabProfile::named(lab_name)
            .map(|p| !p.shares_host_kernel())
            .unwrap_or_else(|| !lab_name.starts_with("netns"));
        let linked_case = case_id.and_then(|id| self.get_case(id));
        Ok(Some(self.record_detected_crash(
            lab_name,
            &detected,
            kernel_oracle,
            case_id,
            linked_case,
            1,
            1,
        )))
    }

    /// Reproduce a stored `Case` against an attached disposable QEMU lab (`LabKind::Qemu`),
    /// optionally minimize it with `minimize_case`, verify N-of-M reliability, and record/promote
    /// the resulting `CrashReport` (ADR 0005 §5).
    ///
    /// Refuses `netns` labs fail-closed: only disposable QEMU labs qualify as kernel crash oracles.
    #[cfg(target_os = "linux")]
    pub async fn reproduce_crash_in_qemu(
        &self,
        lab_name: &str,
        case_id: &str,
        trials: u32,
        minimize: bool,
        suppressions: &[&str],
    ) -> Result<Option<(comb::wire::crash::CrashReport, Option<String>, bool)>, WireError> {
        self.check_lab_allowed(lab_name)?;
        let Some(profile) = comb::wire::profile::LabProfile::named(lab_name) else {
            return Err(WireError::Invalid(format!(
                "unknown lab profile `{lab_name}`"
            )));
        };
        if profile.shares_host_kernel() {
            return Err(WireError::Invalid(format!(
                "live crash reproduction requires a disposable QEMU kernel-oracle lab, not netns \
                 lab `{lab_name}` (ADR 0005 §5)"
            )));
        }
        let Some(case) = self.get_case(case_id) else {
            return Err(WireError::Invalid(format!(
                "unknown case handle `{case_id}`"
            )));
        };
        let reg_snapshot = self.registry().clone();
        let mut guard = self.inner.qemu_labs.lock().await;
        let Some(handle) = guard.get_mut(lab_name) else {
            return Err(self.qemu_unattached_error(lab_name, &profile));
        };
        let repro = handle
            .reproduce_and_minimize(&reg_snapshot, &case, trials, minimize, suppressions)
            .await
            .map_err(|e| WireError::Failed(e.to_string()))?;
        drop(guard);

        let Some(detected) = repro.detected else {
            return Ok(None);
        };
        let minimized_case_id = match &repro.minimized_case {
            Some(min_case) => self.store_case(min_case.clone()).ok(),
            None => None,
        };
        let (report, deduplicated) = self.record_detected_crash(
            lab_name,
            &detected,
            true,
            Some(case_id),
            repro.minimized_case.or(Some(case)),
            repro.repro_hits,
            repro.repro_trials,
        );
        Ok(Some((report, minimized_case_id, deduplicated)))
    }

    #[cfg(target_os = "linux")]
    fn qemu_unattached_error(
        &self,
        lab_name: &str,
        profile: &comb::wire::profile::LabProfile,
    ) -> WireError {
        let configured = self
            .inner
            .qemu_artifacts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(lab_name)
            .cloned()
            .or_else(|| comb::wire::qemu::QemuArtifacts::from_env(lab_name));
        match configured {
            Some(arts) => match arts.verify(profile) {
                Ok(sha) => WireError::Unavailable(format!(
                    "QEMU lab `{lab_name}` artifacts verified (kernel sha256={sha}), but no live \
                     QEMU session is attached to this runtime yet"
                )),
                Err(e) => WireError::Unavailable(format!(
                    "QEMU lab `{lab_name}` artifact verification failed: {e}"
                )),
            },
            None => WireError::Unavailable(format!(
                "lab profile `{lab_name}` is a QEMU kernel-oracle lab and requires configured \
                 QEMU kernel/rootfs artifacts (set BEE_WIRE_QEMU_KERNEL and BEE_WIRE_QEMU_ROOTFS \
                 or attach a QemuLabHandle)"
            )),
        }
    }

    /// Export a stored `run:…` (or one Case inside a strategy batch) as PCAPNG bytes with
    /// per-Case sections, direction flags, packet IDs, and mutation-lineage comments.
    #[cfg(target_os = "linux")]
    pub fn export_run_pcapng(
        &self,
        run_id: &str,
        filter_case: Option<&str>,
    ) -> Result<(String, usize, usize, Vec<u8>), WireError> {
        use comb::wire::pcapng::{encode_batch_run, encode_case_run};
        let Some(stored) = self.get_run(run_id) else {
            return Err(WireError::Invalid(format!("unknown run handle `{run_id}`")));
        };
        let lab = stored.lab().to_string();
        let iface = comb::wire::profile::LabProfile::named(&lab)
            .map(|p| p.sender.iface)
            .unwrap_or_else(|| "lab0".into());
        match stored {
            StoredRun::Case { case_id, run, .. } => {
                if let Some(want) = filter_case {
                    if want != case_id {
                        return Err(WireError::Invalid(format!(
                            "case `{want}` not found in `{run_id}`"
                        )));
                    }
                }
                let case = self.get_case(&case_id);
                let packets = run.frames.len();
                let bytes = encode_case_run(&lab, &iface, case.as_ref(), &run);
                Ok((lab, 1, packets, bytes))
            }
            StoredRun::Strategy { run, .. } => {
                if let Some(want) = filter_case {
                    let Some(found) = run.batch.runs.iter().find(|r| r.outcome.case == want) else {
                        return Err(WireError::Invalid(format!(
                            "case `{want}` not found in `{run_id}`"
                        )));
                    };
                    let case = self.get_case(want);
                    let packets = found.frames.len();
                    let bytes = encode_case_run(&lab, &iface, case.as_ref(), found);
                    return Ok((lab, 1, packets, bytes));
                }
                let sections = run.batch.runs.len();
                let packets: usize = run.batch.runs.iter().map(|r| r.frames.len()).sum();
                let bytes = encode_batch_run(&lab, &iface, &|id| self.get_case(id), &run.batch);
                Ok((lab, sections, packets, bytes))
            }
            StoredRun::Diff { case_id, runs, .. } => {
                if let Some(want) = filter_case {
                    if want != case_id {
                        return Err(WireError::Invalid(format!(
                            "case `{want}` not found in `{run_id}`"
                        )));
                    }
                }
                let case = self.get_case(&case_id);
                let mut bytes = Vec::new();
                let mut packets = 0usize;
                for (lab_name, run) in &runs {
                    let iface = comb::wire::profile::LabProfile::named(lab_name)
                        .map(|p| p.sender.iface)
                        .unwrap_or_else(|| "lab0".into());
                    packets += run.frames.len();
                    comb::wire::pcapng::write_case_section(
                        &mut bytes,
                        lab_name,
                        &iface,
                        case.as_ref(),
                        run,
                    );
                }
                Ok(("diff".into(), runs.len(), packets, bytes))
            }
        }
    }

    /// Plan a strategy expansion against `seed` without sending any frames.
    pub fn plan_strategy(&self, strategy: &str, seed: &Seed) -> Result<Plan, WireError> {
        let reg = self.registry();
        Ok(comb_wire::plan(&reg, strategy, seed)?)
    }

    /// Enforce `[policy.wire].dos_probes = true` and policy/request budgets, then build and store
    /// a sealed DoS-class probe `Case` (ADR 0005 Decision 4, synthesis §23).
    pub fn prepare_dos_probe(
        &self,
        kind: DosProbeKind,
        count: usize,
        seed: Option<&Seed>,
        requested_max_frames: Option<usize>,
        requested_max_bytes: Option<usize>,
        requested_pps: Option<u32>,
    ) -> Result<(DosProbePlan, String, Case), WireError> {
        if !self.inner.policy.dos_probes {
            return Err(WireError::OutOfScope {
                limit: "dos_probes".into(),
                detail: "DoS-class probes are disabled ([policy.wire] dos_probes = false)".into(),
            });
        }
        let policy_max_frames = self.inner.policy.max_frames_per_run as usize;
        let default_budget = DosProbeBudget::default();
        let max_frames = match requested_max_frames {
            Some(0) => {
                return Err(WireError::Invalid(
                    "max_frames must be greater than zero".into(),
                ));
            }
            Some(n) if n > policy_max_frames => {
                return Err(WireError::OutOfScope {
                    limit: "max_frames_per_run".into(),
                    detail: format!(
                        "requested max_frames ({n}) exceeds [policy.wire] max_frames_per_run ({policy_max_frames})"
                    ),
                });
            }
            Some(n) => n,
            None => default_budget.max_frames.min(policy_max_frames),
        };
        let policy_pps = self.inner.policy.pps;
        let pps = match requested_pps {
            Some(0) => return Err(WireError::Invalid("pps must be greater than zero".into())),
            Some(p) if p > policy_pps => {
                return Err(WireError::OutOfScope {
                    limit: "pps".into(),
                    detail: format!("requested pps ({p}) exceeds [policy.wire] pps ({policy_pps})"),
                });
            }
            Some(p) => p,
            None => default_budget.pps.min(policy_pps),
        };
        let max_bytes = requested_max_bytes.unwrap_or(default_budget.max_bytes);
        let budget = DosProbeBudget {
            max_frames,
            max_bytes,
            pps,
        };
        let reg = self.registry();
        let (plan, case) = comb_wire::build_dos_probe_case(&reg, kind, count, seed, budget)
            .map_err(map_dos_probe_error)?;
        drop(reg);
        let case_id = self.store_case(case.clone())?;
        Ok((plan, case_id, case))
    }

    /// Check that `lab_name` is permitted by `[policy.wire].labs`.
    pub fn check_lab_allowed(&self, lab_name: &str) -> Result<(), WireError> {
        if !self.inner.policy.labs.iter().any(|l| l == lab_name) {
            return Err(WireError::OutOfScope {
                limit: "labs".into(),
                detail: format!(
                    "lab `{lab_name}` is not in [policy.wire] labs (allowed: {:?})",
                    self.inner.policy.labs
                ),
            });
        }
        Ok(())
    }

    /// Shut down every running lab cleanly.
    pub async fn shutdown(&self) {
        #[cfg(target_os = "linux")]
        {
            let labs: Vec<RunningLab> = {
                let mut guard = self.inner.labs.lock().await;
                std::mem::take(&mut *guard).into_values().collect()
            };
            for running in labs {
                running.lab.shutdown().await;
                #[cfg(feature = "enforce")]
                {
                    // The VM matrix checks kernel audit attribution before the supervisor
                    // discards this child scope's pending events at teardown.
                    #[cfg(feature = "vm-test")]
                    if let Some(scope) = &running._scope {
                        for event in scope.drain().events {
                            if let Ok(record) = serde_json::to_string(&event) {
                                eprintln!("wire-vm-audit {record}");
                            }
                        }
                    }
                    drop(running._scope);
                }
            }
            let qemu_labs: Vec<comb::wire::qemu::QemuLabHandle> = {
                let mut guard = self.inner.qemu_labs.lock().await;
                std::mem::take(&mut *guard).into_values().collect()
            };
            for handle in qemu_labs {
                handle.shutdown().await;
            }
        }
    }

    /// Best-effort synchronous teardown on `Drop` (drops every `Lab`, whose `kill_on_drop` reaps
    /// its holder and worker processes).
    pub fn drop_labs_sync(&self) {
        #[cfg(target_os = "linux")]
        {
            if let Ok(mut guard) = self.inner.labs.try_lock() {
                guard.clear();
            }
            if let Ok(mut guard) = self.inner.qemu_labs.try_lock() {
                guard.clear();
            }
        }
    }

    /// Send one `Case` to an allowed lab and return `(run_id, CaseRun)`.
    #[cfg(target_os = "linux")]
    pub async fn send_case(
        &self,
        lab_name: &str,
        case: &Case,
        window: Duration,
    ) -> Result<(String, comb::wire::run::CaseRun), WireError> {
        self.check_lab_allowed(lab_name)?;
        let max_frames = self.inner.policy.max_frames_per_run as usize;
        if case.steps.len() > max_frames {
            return Err(WireError::OutOfScope {
                limit: "max_frames_per_run".into(),
                detail: format!(
                    "case has {} steps; [policy.wire] max_frames_per_run is {max_frames}",
                    case.steps.len()
                ),
            });
        }

        // Disposable QEMU kernel-oracle labs run through their attached `QemuLabHandle`
        // (never falling back to netns, ADR 0005 §5).
        if let Some(profile) = comb::wire::profile::LabProfile::named(lab_name) {
            if profile.kind == comb::wire::profile::LabKind::Qemu {
                let reg_snapshot = self.registry().clone();
                let mut qguard = self.inner.qemu_labs.lock().await;
                let Some(handle) = qguard.get_mut(lab_name) else {
                    return Err(self.qemu_unattached_error(lab_name, &profile));
                };
                let outcome = handle
                    .run_case(&reg_snapshot, case, window)
                    .await
                    .map_err(|e| WireError::Failed(e.to_string()))?;
                drop(qguard);

                let run = outcome.to_case_run(&reg_snapshot, case);
                let case_id = run.outcome.case.clone();
                if let Some(detected) = &outcome.detected_crash {
                    self.record_detected_crash(
                        lab_name,
                        detected,
                        true,
                        Some(&case_id),
                        Some(case.clone()),
                        1,
                        1,
                    );
                }
                let run_id = self.store_run(StoredRun::Case {
                    lab: lab_name.into(),
                    case_id,
                    run: run.clone(),
                });
                return Ok((run_id, run));
            }
        }
        let mut guard = self.inner.labs.lock().await;
        self.ensure_lab(&mut guard, lab_name).await?;
        let lab = &mut guard
            .get_mut(lab_name)
            .ok_or_else(|| WireError::Unavailable(format!("lab `{lab_name}` did not start")))?
            .lab;

        // Host-kernel strategy check for Cases carrying strategy lineage.
        if lab.profile().shares_host_kernel()
            && !self.inner.policy.host_kernel_strategies
            && case
                .lineage
                .strategy
                .as_deref()
                .and_then(comb_wire::strategy_info)
                .is_some_and(|s| s.kernel_crash)
        {
            let strat = case.lineage.strategy.as_deref().unwrap_or("unknown");
            return Err(WireError::OutOfScope {
                limit: "host_kernel_strategies".into(),
                detail: format!(
                    "case from kernel-crash strategy `{strat}` refused on netns lab `{lab_name}` \
                     (host_kernel_strategies = false)"
                ),
            });
        }

        let reg_snapshot = self.registry().clone();
        let res = comb::wire::run::run_case(lab, &reg_snapshot, case, window).await;
        match res {
            Ok(run) => {
                let case_id = run.outcome.case.clone();
                let run_id = self.store_run(StoredRun::Case {
                    lab: lab_name.into(),
                    case_id,
                    run: run.clone(),
                });
                Ok((run_id, run))
            }
            Err(e) => {
                if matches!(
                    e,
                    comb::wire::run::RunError::Lab(comb::wire::lab::LabError::Worker(_))
                ) {
                    guard.remove(lab_name);
                }
                Err(map_run_error(e))
            }
        }
    }

    /// Send one `Case` to two or more allowed labs and compare their responses (synthesis #15).
    #[cfg(target_os = "linux")]
    pub async fn diff_case(
        &self,
        lab_names: &[String],
        case: &Case,
        window: Duration,
    ) -> Result<(String, comb::wire::diff::DiffResult), WireError> {
        if lab_names.len() < 2 || lab_names.len() > 8 {
            return Err(WireError::Invalid(
                "net_diff requires between 2 and 8 distinct labs".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for lab in lab_names {
            if !seen.insert(lab.as_str()) {
                return Err(WireError::Invalid(format!(
                    "duplicate lab `{lab}` in net_diff"
                )));
            }
            self.check_lab_allowed(lab)?;
        }
        let max_frames = self.inner.policy.max_frames_per_run as usize;
        let send_count = case
            .steps
            .iter()
            .filter(|s| matches!(s, comb_wire::Step::Send(_)))
            .count();
        let total_planned = send_count.saturating_mul(lab_names.len());
        if total_planned > max_frames {
            return Err(WireError::OutOfScope {
                limit: "max_frames_per_run".into(),
                detail: format!(
                    "differential run would send {total_planned} frames across {} labs; \
                     [policy.wire] max_frames_per_run is {max_frames}",
                    lab_names.len()
                ),
            });
        }

        let mut per_lab: Vec<(String, comb::wire::run::CaseRun)> =
            Vec::with_capacity(lab_names.len());
        for lab_name in lab_names {
            let (_sub_run_id, run) = self.send_case(lab_name, case, window).await?;
            per_lab.push((lab_name.clone(), run));
        }
        let case_id = per_lab
            .first()
            .map(|(_, r)| r.outcome.case.clone())
            .unwrap_or_else(|| case.id.clone());
        let diff = comb::wire::diff::compare_runs(&case_id, &per_lab);
        let run_id = self.store_run(StoredRun::Diff {
            labs: lab_names.to_vec(),
            case_id,
            diff: diff.clone(),
            runs: per_lab,
        });
        Ok((run_id, diff))
    }

    /// Expand and run a named strategy over `seed` on an allowed lab under `[policy.wire]` bounds.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn run_strategy(
        &self,
        lab_name: &str,
        strategy: &str,
        seed: &Seed,
        mutation_seed: u64,
        window: Duration,
        requested_max_frames: Option<usize>,
        requested_pps: Option<u32>,
        group_keep: usize,
    ) -> Result<(String, comb::wire::run::StrategyRun), WireError> {
        self.check_lab_allowed(lab_name)?;
        let policy_max = self.inner.policy.max_frames_per_run as usize;
        let max_frames = match requested_max_frames {
            Some(0) => {
                return Err(WireError::Invalid(
                    "max_frames must be greater than zero".into(),
                ));
            }
            Some(n) if n > policy_max => {
                return Err(WireError::OutOfScope {
                    limit: "max_frames_per_run".into(),
                    detail: format!(
                        "requested max_frames ({n}) exceeds [policy.wire] max_frames_per_run ({policy_max})"
                    ),
                });
            }
            Some(n) => n,
            None => policy_max,
        };
        let policy_pps = self.inner.policy.pps;
        let pps = match requested_pps {
            Some(0) => {
                return Err(WireError::Invalid("pps must be greater than zero".into()));
            }
            Some(p) if p > policy_pps => {
                return Err(WireError::OutOfScope {
                    limit: "pps".into(),
                    detail: format!("requested pps ({p}) exceeds [policy.wire] pps ({policy_pps})"),
                });
            }
            Some(p) => p,
            None => policy_pps,
        };
        let limits = comb::wire::run::BatchLimits {
            window,
            max_frames,
            pps,
            group_keep: group_keep.clamp(1, 32),
            host_kernel_strategies: self.inner.policy.host_kernel_strategies,
        };

        // Pre-check strategy name & host-kernel guard before starting a lab if possible, then
        // start/reuse the lab and run the strategy.
        if comb_wire::strategy_info(strategy).is_none() {
            return Err(WireError::Invalid(format!("unknown strategy `{strategy}`")));
        }
        let mut guard = self.inner.labs.lock().await;
        self.ensure_lab(&mut guard, lab_name).await?;
        let lab = &mut guard
            .get_mut(lab_name)
            .ok_or_else(|| WireError::Unavailable(format!("lab `{lab_name}` did not start")))?
            .lab;

        // Expand once so we can also store each Case handle for follow-up inspection/replay.
        let reg_snapshot = self.registry().clone();
        let run = comb::wire::run::run_strategy(
            lab,
            &reg_snapshot,
            strategy,
            seed,
            mutation_seed,
            limits,
        )
        .await;
        match run {
            Ok(strategy_run) => {
                if let Ok(expansion) =
                    comb_wire::expand(&reg_snapshot, strategy, seed, mutation_seed, max_frames)
                {
                    let mut store = self.inner.cases.lock().unwrap_or_else(|e| e.into_inner());
                    for case in expansion.cases {
                        if !case.id.is_empty() {
                            store.insert(case.id.clone(), case);
                        }
                    }
                }
                let run_id = self.store_run(StoredRun::Strategy {
                    lab: lab_name.into(),
                    strategy: strategy.into(),
                    run: strategy_run.clone(),
                });
                Ok((run_id, strategy_run))
            }
            Err(e) => {
                if matches!(
                    e,
                    comb::wire::run::RunError::Lab(comb::wire::lab::LabError::Worker(_))
                ) {
                    guard.remove(lab_name);
                }
                Err(map_run_error(e))
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn ensure_lab(
        &self,
        labs: &mut BTreeMap<String, RunningLab>,
        lab_name: &str,
    ) -> Result<(), WireError> {
        if labs.contains_key(lab_name) {
            return Ok(());
        }
        let exe_holder = self.inner.worker_exe.clone();
        let holder_cmd = move |args: &[&str]| {
            let mut cmd = std::process::Command::new(&exe_holder);
            cmd.args(args);
            strip_ld_env(&mut cmd);
            Ok(cmd)
        };

        #[cfg(feature = "enforce")]
        let created_scope: Mutex<Option<crate::supervisor::ScopeHandle>> = Mutex::new(None);
        let exe_worker = self.inner.worker_exe.clone();
        let worker_cmd = |args: &[&str],
                          sender_ifindex: u32|
         -> std::io::Result<std::process::Command> {
            let _ = sender_ifindex;
            if bee_userspace::spawn::is_privileged_target(&exe_worker)? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to launch privileged wire-worker binary: {}",
                        exe_worker.display()
                    ),
                ));
            }
            let mut cmd = std::process::Command::new(&exe_worker);
            cmd.args(args);
            strip_ld_env(&mut cmd);

            #[cfg(feature = "enforce")]
            if let Some(host) = &self.inner.kernel_host {
                use std::os::unix::process::CommandExt as _;
                let mode = match host.compiled_worker.mode {
                    bee_core::Mode::Enforce => bee_userspace::ScopeMode::Enforce,
                    bee_core::Mode::Observe => bee_userspace::ScopeMode::Observe,
                };
                let wire_nets = if let Some(profile) =
                    comb::wire::profile::LabProfile::named(lab_name)
                {
                    vec![
                        bee_userspace::wire_net_rule_v4(profile.target.ipv4, profile.ipv4_prefix)
                            .map_err(|e| std::io::Error::other(format!("wire v4 CIDR: {e}")))?,
                        bee_userspace::wire_net_rule_v6(profile.target.ipv6, profile.ipv6_prefix)
                            .map_err(|e| std::io::Error::other(format!("wire v6 CIDR: {e}")))?,
                    ]
                } else {
                    Vec::new()
                };
                let plan = bee_userspace::EnforcementPlan::wire_scope_with_nets(
                    &host.compiled_worker,
                    mode,
                    &[sender_ifindex],
                    &wire_nets,
                )
                .map_err(|e| std::io::Error::other(format!("wire scope plan: {e}")))?;
                let seq = self.inner.next_scope_seq.fetch_add(1, Ordering::Relaxed);
                let scope_id = format!(
                    "{}-wire-{}-{seq}",
                    host.parent_scope_id,
                    crate::session::parts::sanitize(lab_name)
                );
                let scope = host
                    .supervisor
                    .create_child_scope(
                        &scope_id,
                        &format!("wire:{lab_name}"),
                        &host.parent_scope_id,
                        &plan,
                    )
                    .map_err(std::io::Error::other)?;
                let join = scope.join_closure()?;
                *created_scope.lock().unwrap_or_else(|e| e.into_inner()) = Some(scope);
                // SAFETY: `join` runs between fork and exec (before `Lab::start_with_worker`'s
                // `join_lab_namespaces` hook) and performs only raw async-signal-safe syscalls to
                // move the child into the Wire scope cgroup.
                unsafe {
                    cmd.pre_exec(join);
                }
            }
            Ok(cmd)
        };

        let lab = comb::wire::lab::Lab::start_with_worker(
            lab_name,
            &self.inner.session_id,
            &holder_cmd,
            &worker_cmd,
        )
        .await
        .map_err(map_lab_error)?;
        labs.insert(
            lab_name.to_string(),
            RunningLab {
                lab,
                #[cfg(feature = "enforce")]
                _scope: created_scope
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner()),
            },
        );
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn send_case(
        &self,
        lab_name: &str,
        _case: &Case,
        _window: Duration,
    ) -> Result<(String, ()), WireError> {
        self.check_lab_allowed(lab_name)?;
        Err(WireError::Unavailable(
            "Wire labs require Linux unprivileged user and network namespaces".into(),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::too_many_arguments)]
    pub async fn run_strategy(
        &self,
        lab_name: &str,
        _strategy: &str,
        _seed: &Seed,
        _mutation_seed: u64,
        _window: Duration,
        _requested_max_frames: Option<usize>,
        _requested_pps: Option<u32>,
        _group_keep: usize,
    ) -> Result<(String, ()), WireError> {
        self.check_lab_allowed(lab_name)?;
        Err(WireError::Unavailable(
            "Wire labs require Linux unprivileged user and network namespaces".into(),
        ))
    }
}

fn map_dos_probe_error(e: DosProbeError) -> WireError {
    match e {
        DosProbeError::Unknown(msg) | DosProbeError::InvalidBudget(msg) => WireError::Invalid(msg),
        DosProbeError::BudgetExceeded { detail, .. } => WireError::OutOfScope {
            limit: "dos_probe_budget".into(),
            detail,
        },
        DosProbeError::Case(ce) => WireError::Invalid(ce.to_string()),
    }
}

#[cfg(target_os = "linux")]
fn strip_ld_env(cmd: &mut std::process::Command) {
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"LD_") {
            cmd.env_remove(&key);
        }
    }
}

#[cfg(target_os = "linux")]
fn map_lab_error(e: comb::wire::lab::LabError) -> WireError {
    use comb::wire::lab::LabError;
    match e {
        LabError::Unsupported(err) => WireError::Unavailable(format!(
            "unprivileged user/network namespaces unavailable: {err}"
        )),
        LabError::UnknownProfile(name) => {
            WireError::Invalid(format!("unknown lab profile `{name}`"))
        }
        LabError::QemuRequiresRunner(name) => WireError::Unavailable(format!(
            "lab profile `{name}` is a QEMU kernel-oracle lab and requires configured QEMU kernel/rootfs artifacts"
        )),
        LabError::Limit(msg) => WireError::OutOfScope {
            limit: "lab".into(),
            detail: msg,
        },
        LabError::Spawn(err) => WireError::Unavailable(format!("failed to start lab: {err}")),
        LabError::Holder(msg) | LabError::Worker(msg) => WireError::Failed(msg),
    }
}

#[cfg(target_os = "linux")]
fn map_run_error(e: comb::wire::run::RunError) -> WireError {
    use comb::wire::run::RunError;
    match e {
        RunError::Case(ce) => WireError::Invalid(ce.to_string()),
        RunError::Strategy(se) => WireError::from(se),
        RunError::Lab(le) => map_lab_error(le),
        RunError::Delay { step, delay_us } => {
            WireError::Invalid(format!("step {step} delay {delay_us}us exceeds lab limits"))
        }
        RunError::FrameLimit { planned, limit } => WireError::OutOfScope {
            limit: "max_frames_per_run".into(),
            detail: format!("planned {planned} frames; limit is {limit}"),
        },
        RunError::HostKernelRefused { strategy, lab } => WireError::OutOfScope {
            limit: "host_kernel_strategies".into(),
            detail: format!(
                "strategy `{strategy}` targets kernel crash paths and lab `{lab}` shares the host \
                 kernel (set host_kernel_strategies = true in [policy.wire] to allow)"
            ),
        },
        RunError::GuestActionsUnsupported { lab } => WireError::Unavailable(format!(
            "case contains typed guest actions, which lab `{lab}` does not support \
             (requires a QEMU lab with a guest agent)"
        )),
    }
}
