//! Capability passed only to trusted journal-aware tools; never exposed in model arguments.
use super::{storage::Request, DriverError};
use crate::session::durable::{
    store::journal::{Probe, ProbeResult, WorkerRecord},
    Attempt, Completion, OperationSpec,
};
use tokio::sync::{mpsc, oneshot};

pub struct Journal {
    sender: mpsc::WeakSender<Request>,
    record: WorkerRecord,
    deadline: std::time::Instant,
    clock: Option<super::Clock>,
    read_only: bool,
}
impl Journal {
    pub(super) async fn open(
        sender: mpsc::WeakSender<Request>,
        attempt: Attempt,
        spec: OperationSpec,
        loaded: Option<WorkerRecord>,
        now: u64,
        clock: Option<super::Clock>,
    ) -> Result<Self, DriverError> {
        let fresh = loaded.is_none();
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(spec.deadline_ms.saturating_sub(now));
        let record = loaded.unwrap_or(WorkerRecord {
            version: 1,
            revision: 0,
            attempt: attempt.clone(),
            spec: spec.clone(),
            probes: vec![],
            completion: None,
        });
        if record.attempt != attempt || record.spec != spec {
            return Err(DriverError::Incompatible);
        }
        let mut journal = Self {
            sender,
            record,
            deadline,
            clock,
            read_only: false,
        };
        if fresh {
            journal.save().await?;
        }
        Ok(journal)
    }
    pub fn record(&self) -> &WorkerRecord {
        &self.record
    }
    pub(super) fn read_only(&mut self) {
        self.read_only = true;
    }
    pub(super) fn deadline(&self) -> std::time::Instant {
        self.deadline
    }
    pub(super) fn is_read_only(&self) -> bool {
        self.read_only
    }
    pub(super) async fn bind_child(&mut self, digest: String) -> Result<(), DriverError> {
        if let Some(probe) = self.record.probes.first() {
            if probe.key != "child" || probe.input_sha256 != digest {
                return Err(DriverError::Incompatible);
            }
            if probe.result.is_some() {
                return Ok(());
            }
        } else {
            self.record.probes.push(Probe {
                key: "child".into(),
                input_sha256: digest,
                result: None,
            });
            self.save().await?;
        }
        // Opening the empty child is idempotent. No child may run before this acknowledgement.
        self.complete_probe(
            "child",
            ProbeResult {
                output: serde_json::Value::Null,
                duration_ms: 0,
                audit: vec![],
            },
        )
        .await
    }
    async fn save(&mut self) -> Result<(), DriverError> {
        self.record.revision = self
            .record
            .revision
            .checked_add(1)
            .ok_or(crate::session::durable::Error::Limit)?;
        let (tx, rx) = oneshot::channel();
        self.sender
            .upgrade()
            .ok_or(DriverError::StorageClosed)?
            .send(Request::WorkerWrite(Box::new(self.record.clone()), tx))
            .await
            .map_err(|_| DriverError::StorageClosed)?;
        rx.await.map_err(|_| DriverError::StorageClosed)?
    }
    /// A prior completed probe is immutable. A prior intent without a result is never rerun.
    pub async fn begin(
        &mut self,
        key: String,
        input: &impl serde::Serialize,
    ) -> Result<Option<ProbeResult>, DriverError> {
        let digest = super::fingerprint(input)?;
        if let Some(probe) = self.record.probes.iter().find(|p| p.key == key) {
            if probe.input_sha256 != digest {
                return Err(DriverError::Incompatible);
            }
            return probe
                .result
                .clone()
                .map(Some)
                .ok_or(DriverError::Unresolved(self.record.attempt.operation.0));
        }
        if self.record.pending() || self.record.completion.is_some() {
            return Err(DriverError::Unresolved(self.record.attempt.operation.0));
        }
        if self.read_only
            || std::time::Instant::now() >= self.deadline
            || self
                .clock
                .as_ref()
                .map_or_else(super::now_ms, |clock| clock())
                >= self.record.spec.deadline_ms
        {
            return Err(DriverError::Expired);
        }
        self.record.probes.push(Probe {
            key,
            input_sha256: digest,
            result: None,
        });
        self.save().await?;
        Ok(None)
    }
    pub async fn complete_probe(
        &mut self,
        key: &str,
        result: ProbeResult,
    ) -> Result<(), DriverError> {
        let probe = self
            .record
            .probes
            .last_mut()
            .ok_or(crate::session::durable::Error::InvalidPhase)?;
        if probe.key != key || probe.result.is_some() {
            return Err(crate::session::durable::Error::Conflict.into());
        }
        probe.result = Some(result);
        self.save().await
    }
    pub(crate) async fn finish(&mut self, result: Completion) -> Result<(), DriverError> {
        self.record.completion = Some(result);
        self.save().await
    }
}
