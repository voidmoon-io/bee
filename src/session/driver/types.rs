use super::executor::Executor;
use crate::provider::Usage;
use crate::session::durable::OperationId;
use crate::transcript::{EpisodeStatus, TranscriptTurn};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

pub(super) use bee_orchestrator::session::cycle::Input;
pub use bee_orchestrator::session::cycle::{Limits, ParkedState};
pub(super) type Step = bee_orchestrator::session::cycle::Step<Executor>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub request_id: String,
    pub status: EpisodeStatus,
    /// Cancellation won the race with completion. A queued control alone is insufficient.
    #[serde(default)]
    pub cancelled: bool,
    pub turns: Vec<TranscriptTurn>,
    pub usage: Option<Usage>,
    pub started_ms: u64,
    pub ended_ms: u64,
    pub model_calls: u32,
    pub budget: super::Budget,
    /// Persisted milestone plan at completion, if the run used the `plan` tool (MOON-335).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<crate::plan::Plan>,
    /// Number of milestone budget refills earned during this submission (MOON-335).
    #[serde(default)]
    pub milestone_refills: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Active {
    pub request_id: String,
    pub limits: Limits,
    pub started_ms: u64,
    pub deadline_ms: u64,
    pub turns: Vec<TranscriptTurn>,
    pub usage: Option<Usage>,
    pub model_calls: u32,
    pub step: Step,
    pub consumed_inputs: u64,
    pub cancelling: bool,
    pub timed_out: bool,
    pub budget: super::Budget,
    pub wake: Option<bee_orchestrator::schedule::retry::Wake>,
    /// Root-to-innermost codemode scripts for the current tool call (023).
    #[serde(default)]
    pub scripts: Vec<super::codemode::Cursor>,
    #[serde(default)]
    pub batch_executors: BTreeMap<OperationId, Executor>,
    /// Set when the driver parked on a long `429 Retry-After` window (MOON-348).
    #[serde(default)]
    pub parked: Option<ParkedState>,
    /// Durable milestone plan persisted across crashes and `--resume` (MOON-335).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<crate::plan::Plan>,
    /// Number of milestone budget refills earned so far (MOON-335).
    #[serde(default)]
    pub milestone_refills: u32,
}

/// Only top-level receipts advance the assistant turn. Child receipts belong to
/// the suspended script and can share identifiers with calls in other frames.
pub(super) struct CommittedTurn {
    pub turn: crate::provider::Turn,
    receipts: Vec<String>,
}

impl bee_orchestrator::engine::Frame for CommittedTurn {
    fn assistant(&self) -> &crate::provider::Turn {
        &self.turn
    }
    fn receipt_count(&self) -> usize {
        self.receipts.len()
    }
    fn receipt_id(&self, index: usize) -> Option<&str> {
        self.receipts.get(index).map(String::as_str)
    }
}

impl Active {
    /// Preserve the on-disk cursor for existing journals. Derive it from the same
    /// top-level receipts the engine consumes, including after a script returns.
    pub(super) fn settle_tool(&mut self) -> Result<(), super::DriverError> {
        let Step::Tools {
            model_operation, ..
        } = self.step
        else {
            return Err(super::core::Error::InvalidSnapshot.into());
        };
        let calls = &self
            .turns
            .last()
            .ok_or(super::core::Error::InvalidSnapshot)?
            .calls;
        self.step = Step::Tools {
            model_operation,
            next: calls.iter().filter(|c| c.parent_call_id.is_none()).count(),
            operation: None,
            executor: None,
            executor_activation: None,
        };
        Ok(())
    }

    pub(super) fn checkpoint(
        &self,
        snapshot: &super::core::Snapshot,
    ) -> Result<bee_orchestrator::engine::Checkpoint<CommittedTurn>, super::DriverError> {
        use super::core::{Error, Phase, WorkKind};
        use bee_orchestrator::engine::Checkpoint;
        match self.step {
            Step::Model { operation, .. } => {
                let phase = operation
                    .and_then(|id| snapshot.operation(id))
                    .map(|op| &op.phase);
                Ok(Checkpoint::Model {
                    attempts: self.model_calls,
                    limit: self.limits.effective_turns(self.milestone_refills),
                    needs_attempt: matches!(
                        phase,
                        None | Some(Phase::Ready | Phase::Recovering { .. })
                    ),
                })
            }
            Step::Tools {
                model_operation,
                next,
                ..
            } => {
                let operation = snapshot
                    .operation(model_operation)
                    .ok_or(Error::InvalidSnapshot)?;
                let Phase::Completed { result, .. } = &operation.phase else {
                    return Err(Error::InvalidSnapshot.into());
                };
                let turn: crate::provider::Turn = serde_json::from_value(result.output.clone())?;
                let recorded = self.turns.last().ok_or(Error::InvalidSnapshot)?;
                let receipts: Vec<_> = recorded
                    .calls
                    .iter()
                    .filter(|c| c.parent_call_id.is_none())
                    .map(|c| c.call.id.clone())
                    .collect();
                if operation.spec.kind != WorkKind::Model || next != receipts.len() {
                    return Err(Error::InvalidSnapshot.into());
                }
                Ok(Checkpoint::Assistant(Box::new(CommittedTurn {
                    turn,
                    receipts,
                })))
            }
        }
    }

    /// Whether this submission has already reminded the model to call `finish` after a
    /// prose-only turn (persisted in `turns` with `#[serde(default)]` `notes`).
    pub(super) fn finish_reminded(&self) -> bool {
        self.turns.iter().any(|t| {
            t.notes
                .iter()
                .any(|n| n.kind == crate::transcript::NoteKind::FinishRequired)
        })
    }

    /// Terminal episode status from a top-level terminal tool call in the latest turn, mapping
    /// accepted `finish` calls to [`EpisodeStatus::Finished`].
    pub(super) fn terminal_status(&self) -> Option<EpisodeStatus> {
        let turn = self.turns.last()?;
        let call = turn
            .calls
            .iter()
            .find(|c| c.result.terminal && c.parent_call_id.is_none())?;
        Some(if call.call.name == "finish" {
            match crate::tools::finish::parse(&call.call.arguments) {
                Some((outcome, summary)) => EpisodeStatus::Finished {
                    outcome,
                    summary,
                    turn: turn.index,
                },
                None => EpisodeStatus::EndedWithoutFinish,
            }
        } else {
            EpisodeStatus::Completed
        })
    }
}
/// Version 4 persists every admitted batch executor; older journals have none.
pub(super) const JOURNAL_VERSION: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Journal {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
    pub version: u32,
    pub compatibility: String,
    pub runtime: String,
    /// Only its bounded tail is serialized; older messages live in the store's conversation table.
    pub conversation: super::conversation::StoredConversation,
    pub next_operation: u64,
    pub next_wake_generation: u64,
    pub observed_ms: u64,
    pub active: Option<Active>,
    pub finished: BTreeMap<String, Report>,
    /// Committed with the report. Delivery can resume after a crash between stores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<Observation>,
    /// One-based positions of provider-facing user messages generated by Bee.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub notes: BTreeMap<usize, crate::transcript::NoteKind>,
    /// Receipt IDs this session committed, oldest first. The only citable evidence; a receipt
    /// file alone proves nothing. Bounded: the oldest ID is evicted (and becomes uncitable) first.
    #[serde(default)]
    pub receipts: VecDeque<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(super) struct Observation {
    pub end: usize,
    pub publish: bool,
}

/// Receipts a durable session can cite. Independent of the operation log, which may be pruned.
pub(super) const MAX_COMMITTED_RECEIPTS: usize = 1024;

fn is_receipt_id(id: &str) -> bool {
    id.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl Journal {
    /// Record a committed receipt, returning the ID evicted to stay within the bound.
    pub(super) fn commit_receipt(&mut self, id: &str) -> Option<String> {
        if self.receipts.iter().any(|known| known == id) {
            return None;
        }
        self.receipts.push_back(id.to_string());
        if self.receipts.len() > MAX_COMMITTED_RECEIPTS {
            return self.receipts.pop_front();
        }
        None
    }

    pub(super) fn validate(
        &self,
        snapshot: &crate::session::durable::Snapshot,
        inbox: &[crate::session::durable::store::Submission],
    ) -> Result<(), super::DriverError> {
        use crate::session::durable::{Error, WorkKind};
        if self.version != JOURNAL_VERSION
            || self.next_operation == 0
            || self.next_wake_generation == 0
            || snapshot
                .operations()
                .keys()
                .any(|id| id.0 >= self.next_operation)
            || self.notes.keys().any(|position| {
                !matches!(
                    position
                        .checked_sub(1)
                        .and_then(|i| self.conversation.messages.get(i)),
                    Some(crate::provider::Message::User { .. })
                )
            })
            || self.finished.len() > 1024
            || self.receipts.len() > MAX_COMMITTED_RECEIPTS
            || self.receipts.iter().any(|id| !is_receipt_id(id))
        {
            return Err(Error::InvalidSnapshot.into());
        }
        let mut charges = std::collections::BTreeSet::new();
        for budget in self
            .finished
            .values()
            .map(|r| &r.budget)
            .chain(self.active.iter().map(|a| &a.budget))
        {
            for r in &budget.reservations {
                if !charges.insert((r.attempt.operation, r.attempt.number)) {
                    return Err(Error::InvalidSnapshot.into());
                }
            }
        }
        for (id, operation) in snapshot.operations() {
            if (1..=operation.attempts).any(|number| !charges.contains(&(*id, number))) {
                return Err(Error::InvalidSnapshot.into());
            }
        }
        for (id, report) in &self.finished {
            if id != &report.request_id || !inbox.iter().any(|s| &s.request_id == id) {
                return Err(Error::InvalidSnapshot.into());
            }
            let input = inbox
                .iter()
                .find(|s| &s.request_id == id)
                .ok_or(Error::InvalidSnapshot)?;
            let Input::Submission { limits, .. } = serde_json::from_value(input.input.clone())?
            else {
                return Err(Error::InvalidSnapshot.into());
            };
            if report.milestone_refills > crate::plan::MAX_MILESTONE_REFILLS {
                return Err(Error::InvalidSnapshot.into());
            }
            report.budget.validate(
                snapshot,
                limits.effective_turns(report.milestone_refills),
                limits.effective_tool_calls(report.milestone_refills),
            )?;
            if report.model_calls != report.budget.charged(WorkKind::Model)
                || report.usage != report.budget.known_usage()?
            {
                return Err(Error::InvalidSnapshot.into());
            }
        }
        if let Some(active) = &self.active {
            if active.batch_executors.len() > super::core::composition::MAX_BATCH
                || active.batch_executors.keys().any(|id| {
                    snapshot
                        .operation(*id)
                        .is_none_or(|op| op.spec.kind != WorkKind::Tool)
                        || !snapshot.scripts().values().any(|script| {
                            script
                                .suspensions
                                .last()
                                .is_some_and(|s| s.batch && s.children.contains(id))
                        })
                })
                || active
                    .batch_executors
                    .values()
                    .map(Executor::cgroup_id)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != active.batch_executors.len()
            {
                return Err(Error::InvalidSnapshot.into());
            }
            super::codemode::Cursor::validate_stack(
                &active.scripts,
                active,
                snapshot,
                self.next_operation,
            )?;
            if active.milestone_refills > crate::plan::MAX_MILESTONE_REFILLS {
                return Err(Error::InvalidSnapshot.into());
            }
            active.budget.validate(
                snapshot,
                active.limits.effective_turns(active.milestone_refills),
                active.limits.effective_tool_calls(active.milestone_refills),
            )?;
            if active.model_calls != active.budget.charged(WorkKind::Model)
                || active.usage != active.budget.known_usage()?
            {
                return Err(Error::InvalidSnapshot.into());
            }
            bee_orchestrator::schedule::retry::validate(
                active.wake.as_ref(),
                active.parked.as_ref(),
                self.next_wake_generation,
                active.step.operation(),
                snapshot,
                &active.budget,
            )?;
            let admitted = inbox
                .iter()
                .find(|s| s.request_id == active.request_id)
                .ok_or(Error::InvalidSnapshot)?;
            let Input::Submission {
                limits, started_ms, ..
            } = serde_json::from_value(admitted.input.clone())?
            else {
                return Err(Error::InvalidSnapshot.into());
            };
            if active.started_ms != started_ms
                || serde_json::to_value(&active.limits)? != serde_json::to_value(limits)?
                || active.deadline_ms
                    != started_ms
                        .checked_add(active.limits.timeout_ms)
                        .ok_or(Error::InvalidSnapshot)?
                || active.turns.len() > active.model_calls as usize
                || self.finished.contains_key(&active.request_id)
            {
                return Err(Error::InvalidSnapshot.into());
            }
            if let Some(id) = active.step.operation() {
                if id.0 >= self.next_operation {
                    return Err(Error::InvalidSnapshot.into());
                }
                if let Some(operation) = snapshot.operation(id) {
                    let expected = if matches!(active.step, Step::Model { .. }) {
                        WorkKind::Model
                    } else {
                        WorkKind::Tool
                    };
                    if operation.spec.kind != expected {
                        return Err(Error::InvalidSnapshot.into());
                    }
                }
            }
            if matches!(active.step, Step::Tools { .. }) {
                use bee_orchestrator::engine::{Engine, Event};
                let event = Event::<_, ()>::Committed(active.checkpoint(snapshot)?);
                if Engine::journaled()
                    .advance(event, std::time::Instant::now())
                    .is_break()
                {
                    return Err(Error::InvalidSnapshot.into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal() -> Journal {
        Journal {
            version: JOURNAL_VERSION,
            compatibility: String::new(),
            runtime: String::new(),
            conversation: super::super::conversation::StoredConversation::new(String::new()),
            next_operation: 1,
            next_wake_generation: 1,
            observed_ms: 0,
            active: None,
            finished: BTreeMap::new(),
            observation: None,
            notes: Default::default(),
            files: Default::default(),
            receipts: VecDeque::new(),
        }
    }

    #[test]
    fn committed_receipts_stay_bounded_and_evict_the_oldest_first() {
        let mut journal = journal();
        let id = |n: usize| format!("sha256:{n:064x}");
        for n in 0..MAX_COMMITTED_RECEIPTS {
            assert_eq!(journal.commit_receipt(&id(n)), None);
        }
        assert_eq!(journal.commit_receipt(&id(0)), None, "already known");
        assert_eq!(
            journal.commit_receipt(&id(MAX_COMMITTED_RECEIPTS)),
            Some(id(0))
        );
        assert_eq!(journal.receipts.len(), MAX_COMMITTED_RECEIPTS);
        assert!(journal.receipts.iter().all(|r| is_receipt_id(r)));
        assert!(!is_receipt_id("sha256:../../etc/passwd"));
    }
}
