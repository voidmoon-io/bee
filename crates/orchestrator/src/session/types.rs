use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Version 7 adds persisted script compositions (023-codemode).
pub const SCHEMA_VERSION: u32 = 7;
/// Snapshots written before composition load unchanged with no scripts.
pub const PRECOMPOSITION_SCHEMA_VERSION: u32 = 6;
/// Snapshots written before pruning load unchanged: no entry or operation was ever removed.
pub const PRUNELESS_SCHEMA_VERSION: u32 = 5;
pub const MAX_OPERATIONS: usize = 1024;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_RECEIPT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SessionId(pub String);

/// Fresh identity supplied by the host on every open, including failed activations.
/// The host must never reuse it; a persisted counter alone cannot cover failed commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationId(pub u128);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OperationId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub session: SessionId,
    pub activation: ActivationId,
    pub operation: OperationId,
    pub number: u32,
}

/// Recovery and cleanup address an old attempt through the current activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryToken {
    pub activation: ActivationId,
    pub attempt: Attempt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkKind {
    Model,
    Tool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryPolicy {
    /// The executor may still recover a recorded result, but never redispatch automatically.
    NeverReplay,
    RetrySafe {
        max_attempts: u32,
    },
    Reconcile,
}

/// Trusted registration data, not model-selected replay authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationSpec {
    pub kind: WorkKind,
    pub name: String,
    pub version: u32,
    pub input: Value,
    pub recovery: RecoveryPolicy,
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Completion {
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub audit: Vec<bee_core::AuditEvent>,
    pub output: Value,
    pub receipt: Option<ReceiptPublication>,
}

/// Exact UTF-8 receipt bytes prepared once by the trusted evidence adapter.
/// Retained through publication and delivery so recovery never regenerates provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptPublication {
    pub id: String,
    pub bytes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopReason {
    Cancelled,
    Deadline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnresolvedReason {
    UnknownOutcome,
    ReconciliationRequired,
    RetryLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Ready,
    Running {
        attempt: Attempt,
    },
    Recovering {
        attempt: Attempt,
    },
    Cancelling {
        attempt: Attempt,
        reason: StopReason,
        /// The attempt's outcome was already unknown; cleanup returns it here, not to `Stopped`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unresolved: Option<UnresolvedReason>,
    },
    Unresolved {
        attempt: Attempt,
        reason: UnresolvedReason,
    },
    Publishing {
        attempt: Attempt,
        result: Completion,
    },
    Completed {
        attempt: Attempt,
        /// Stored once, in the operation's entry; loading restores it from there.
        #[serde(default, skip_serializing)]
        result: Completion,
    },
    Stopped {
        reason: StopReason,
        /// Cleanup ended this attempt; its external outcome can still be unknown.
        attempt: Option<Attempt>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub spec: OperationSpec,
    pub attempts: u32,
    pub phase: Phase,
}

/// Sequence is the client deduplication cursor. Delivery is at least once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub sequence: u64,
    pub attempt: Attempt,
    pub result: Completion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StoredSnapshot")]
pub struct Snapshot {
    pub(super) schema_version: u32,
    pub(super) session: SessionId,
    pub(super) activation: Option<ActivationId>,
    pub(super) revision: u64,
    pub(super) observed_ms: u64,
    pub(super) operations: BTreeMap<OperationId, Operation>,
    pub(super) entries: Vec<Entry>,
    /// The last entry sequence assigned; pruned entries keep their numbers out of reuse.
    pub(super) sequence: u64,
    /// Every operation ID below this was either pruned or is still listed; none is reusable.
    pub(super) horizon: OperationId,
    pub(super) driver: Option<Value>,
    #[serde(default)]
    pub(super) scripts: BTreeMap<String, super::composition::Script>,
}

/// A snapshot as stored: a completed operation's result is written only in its entry, not twice.
/// Snapshots that still carry the result in the phase load unchanged; validation compares both.
#[derive(Deserialize)]
struct StoredSnapshot {
    schema_version: u32,
    session: SessionId,
    activation: Option<ActivationId>,
    revision: u64,
    observed_ms: u64,
    operations: BTreeMap<OperationId, Operation>,
    entries: Vec<Entry>,
    #[serde(default)]
    sequence: Option<u64>,
    #[serde(default)]
    horizon: Option<OperationId>,
    driver: Option<Value>,
    #[serde(default)]
    scripts: BTreeMap<String, super::composition::Script>,
}

impl TryFrom<StoredSnapshot> for Snapshot {
    type Error = &'static str;
    fn try_from(stored: StoredSnapshot) -> Result<Self, Self::Error> {
        let mut operations = stored.operations;
        for entry in &stored.entries {
            if let Some(Operation {
                phase: Phase::Completed { attempt, result },
                ..
            }) = operations.get_mut(&entry.attempt.operation)
            {
                if attempt == &entry.attempt && *result == Completion::default() {
                    *result = entry.result.clone();
                }
            }
        }
        // A version-5 snapshot never pruned, so its counters follow from what it lists.
        let (sequence, horizon) = match (stored.schema_version, stored.sequence, stored.horizon) {
            (PRUNELESS_SCHEMA_VERSION, None, None) => (stored.entries.len() as u64, OperationId(0)),
            (PRECOMPOSITION_SCHEMA_VERSION | SCHEMA_VERSION, Some(sequence), Some(horizon)) => {
                (sequence, horizon)
            }
            _ => return Err("unsupported snapshot version"),
        };
        if stored.schema_version != SCHEMA_VERSION && !stored.scripts.is_empty() {
            return Err("scripts in a pre-composition snapshot");
        }
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            session: stored.session,
            activation: stored.activation,
            revision: stored.revision,
            observed_ms: stored.observed_ms,
            operations,
            entries: stored.entries,
            sequence,
            horizon,
            driver: stored.driver,
            scripts: stored.scripts,
        })
    }
}

impl Snapshot {
    pub fn empty(session: SessionId) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            session,
            activation: None,
            revision: 0,
            observed_ms: 0,
            operations: BTreeMap::new(),
            entries: Vec::new(),
            sequence: 0,
            horizon: OperationId(0),
            driver: None,
            scripts: BTreeMap::new(),
        }
    }

    pub fn activation(&self) -> Option<ActivationId> {
        self.activation
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn observed_ms(&self) -> u64 {
        self.observed_ms
    }
    pub fn session(&self) -> &SessionId {
        &self.session
    }
    pub fn operation(&self, id: OperationId) -> Option<&Operation> {
        self.operations.get(&id)
    }
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
    pub fn driver(&self) -> Option<&Value> {
        self.driver.as_ref()
    }
    pub fn operations(&self) -> &BTreeMap<OperationId, Operation> {
        &self.operations
    }
    /// Operation IDs below this that are not listed were pruned and can never be submitted again.
    pub fn horizon(&self) -> OperationId {
        self.horizon
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitId {
    pub session: SessionId,
    pub activation: ActivationId,
    pub revision: u64,
}

/// Store the entire candidate atomically only if expected_revision still matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub id: CommitId,
    pub expected_revision: u64,
    pub snapshot: Snapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// Executor proves this exact attempt has a durable result and is quiescent.
    Found(Completion),
    /// No result is recoverable, but the old executor is proven stopped.
    Quiescent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Script {
        activation: ActivationId,
        now_ms: u64,
        event: super::composition::ScriptEvent,
    },
    /// Trusted checkpoint executor resumes only never-started subwork, not an uncertain effect.
    ResumeReconciliation {
        token: RecoveryToken,
        now_ms: u64,
    },
    /// The host dropped this activation's executor after an interrupted request.
    Interrupted {
        attempt: Attempt,
    },
    /// Bounded host-owned conversation checkpoint, committed through the same output gate.
    Checkpoint(Value),
    /// Host has published and validated the exact committed receipt bytes.
    Published {
        token: RecoveryToken,
        receipt_id: String,
    },
    Activate {
        now_ms: u64,
    },
    Submit {
        id: OperationId,
        spec: OperationSpec,
    },
    /// Host has checked current configuration, policy, and execution availability.
    Authorize {
        id: OperationId,
        now_ms: u64,
    },
    Completed {
        attempt: Attempt,
        result: Completion,
    },
    Recovered {
        token: RecoveryToken,
        outcome: RecoveryOutcome,
        now_ms: u64,
    },
    Cancel {
        id: OperationId,
    },
    /// The host's deadline for this operation's work passed: stop it as `Deadline`, not `Cancelled`.
    Expire {
        id: OperationId,
    },
    /// Forget finished operations and their entries. Each must be `Completed` or `Stopped`;
    /// unknown outcomes and live or undelivered work are never pruned. Receipt files are untouched.
    Prune {
        operations: Vec<OperationId>,
    },
    Cleaned {
        token: RecoveryToken,
    },
    Tick {
        now_ms: u64,
    },
    Replay {
        after_sequence: u64,
    },
    Committed(CommitId),
    /// Includes ambiguous acknowledgement loss: reopen storage before doing more work.
    CommitFailed(CommitId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Persist(Box<Commit>),
    Accepted(OperationId),
    Ready(OperationId),
    Dispatch {
        attempt: Attempt,
        spec: OperationSpec,
    },
    Inspect(RecoveryToken),
    Stop(RecoveryToken),
    Publish {
        token: RecoveryToken,
        result: Completion,
    },
    /// Evidence-bearing entries must be validated by the evidence adapter on every delivery.
    Deliver(Entry),
    Stopped {
        id: OperationId,
        reason: StopReason,
    },
    Unresolved {
        id: OperationId,
        reason: UnresolvedReason,
    },
    Suspended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("session needs activation")]
    Inactive,
    #[error("session is already active")]
    AlreadyActive,
    #[error("commit pending; retain and redeliver this event after acknowledgement")]
    Busy,
    #[error("storage state uncertain; reopen before continuing")]
    Suspended,
    #[error("stale or foreign event")]
    Stale,
    #[error("operation not found")]
    NotFound,
    #[error("event does not apply to this phase")]
    InvalidPhase,
    #[error("identifier already has different input or result")]
    Conflict,
    #[error("invalid or unsupported persisted state")]
    InvalidSnapshot,
    #[error("invalid operation or payload")]
    InvalidInput,
    #[error("session limit reached")]
    Limit,
}

#[cfg(feature = "sqlite")]
impl SessionId {
    /// A logical attempt survives activation changes. No model-controlled
    /// string becomes a path component in the child journal.
    pub fn child_session(&self, operation: OperationId, number: u32) -> Self {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(&(self, operation, number)).expect("session identity");
        Self(format!("{:x}", Sha256::digest(bytes)))
    }
}

impl Snapshot {
    /// Operation IDs order admission. Entry sequences order committed delivery,
    /// which can differ for concurrent work. Never expose input or output bytes.
    pub fn timeline(&self) -> serde_json::Value {
        use serde_json::json;
        let delivered: std::collections::BTreeMap<_, _> = self
            .entries()
            .iter()
            .map(|entry| (entry.attempt.operation, entry.sequence))
            .collect();
        let steps = self
            .operations()
            .iter()
            .map(|(id, op)| {
                let status = match op.phase {
                    Phase::Ready => "ready",
                    Phase::Running { .. } => "running",
                    Phase::Recovering { .. } => "recovering",
                    Phase::Cancelling { .. } => "cancelling",
                    Phase::Unresolved { .. } => "uncertain",
                    Phase::Publishing { .. } => "publishing",
                    Phase::Completed { .. } => "completed",
                    Phase::Stopped { .. } => "stopped",
                };
                let step = json!({
                    "operation": id, "sequence": delivered.get(id), "kind": op.spec.kind,
                    "name": op.spec.name, "attempts": op.attempts, "status": status,
                });
                #[cfg(feature = "sqlite")]
                if op.spec.kind == WorkKind::Tool && op.spec.name == "task" && op.attempts > 0 {
                    let mut step = step;
                    step["child_session"] = json!(self.session().child_session(*id, op.attempts));
                    return step;
                }
                step
            })
            .collect::<Vec<_>>();
        json!({"run":self.session(),"revision":self.revision(),"steps":steps})
    }
}
