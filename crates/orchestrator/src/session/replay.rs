//! Opt-in, in-memory trace for a single durable activation. Inputs and effects
//! can contain private data. No adapters are called and nothing is persisted.
use super::{
    on_event, on_event_with_checkpoint, ActivationId, Effect, Error, Event, Snapshot, State,
};

struct Step {
    event: Event,
    checkpoint: Option<serde_json::Value>,
    expected: Result<Vec<Effect>, Error>,
}

/// A replay starts at the committed snapshot immediately before activation.
/// Start a new trace after each crash, using the snapshot actually recovered.
pub struct Trace {
    snapshot: Snapshot,
    activation: ActivationId,
    steps: Vec<Step>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    #[error("invalid replay snapshot: {0}")]
    Snapshot(#[from] Error),
    #[error("session diverged at event {index}")]
    Diverged { index: usize },
}

impl Trace {
    pub fn new(snapshot: Snapshot, activation: ActivationId) -> Self {
        Self {
            snapshot,
            activation,
            steps: vec![],
        }
    }

    pub fn record(
        &mut self,
        event: Event,
        checkpoint: Option<serde_json::Value>,
        expected: Result<Vec<Effect>, Error>,
    ) {
        self.steps.push(Step {
            event,
            checkpoint,
            expected,
        });
    }

    /// Compare every proposed commit, released effect and refusal in order.
    /// A mismatch reports only the index to avoid leaking recorded content.
    pub fn verify(&self) -> Result<State, ReplayError> {
        let mut state = State::open(self.snapshot.clone(), self.activation)?;
        for (index, step) in self.steps.iter().enumerate() {
            let result = match &step.checkpoint {
                Some(value) => {
                    on_event_with_checkpoint(&mut state, step.event.clone(), value.clone())
                }
                None => on_event(&mut state, step.event.clone()),
            };
            if result != step.expected {
                return Err(ReplayError::Diverged { index });
            }
        }
        Ok(state)
    }
}
