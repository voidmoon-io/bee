//! A host drives a run by interpreting one effect and returning its correlated result.
//! The reducer never opens files, reads the clock, executes tools or evaluates user code.
#![forbid(unsafe_code)]
pub mod budget;
pub mod children;
pub mod conversation;
pub mod dispatch;
pub mod effects;
pub mod engine;
pub mod plan;
pub mod schedule;
pub mod session;
pub mod trigger;
pub mod workflow;

use bee_script::{
    psychoscript::RUNTIME_ID, ProposedCall, Request, Response, MAX_BATCH_CALLS, MAX_CHECKPOINT,
    MAX_SOURCE,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

#[cfg(feature = "sqlite")]
pub mod journal;

pub const HUMAN_MESSAGE: &str = "human::message";
pub const ASSISTANT_MESSAGE: &str = "assistant::message";
pub const SLEEP_UNTIL: &str = "sleep_until";
mod composition;
mod parallel;
mod recovery;
use composition::{Composition, CHILD};
pub use recovery::RecoveryPolicy;
const WAIT: &str = "wait_for_event";
pub const TOOL_RESPONSE: &str = "tool::response";

/// Assigned by the adapter. Payload fields cannot change the event's origin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Internal,
    Push,
    Poll,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub origin: Origin,
    pub source: String,
    pub id: String,
    pub topic: String,
    pub payload: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub source: String,
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub children: std::collections::BTreeMap<String, Workflow>,
    pub max_calls: u32,
    pub max_evaluations: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub name: String,
    pub origin: Origin,
    pub source: String,
    pub topic: String,
    /// Additional topics the script can await from the same source and origin.
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryPolicy>,
    pub workflow: Workflow,
}

impl Subscription {
    pub fn start(&self, event: Event) -> Result<Run, Error> {
        if self.recovery.is_some() {
            return Err(Error::Invalid("recovery requires journal admission"));
        }
        self.begin(event)
    }

    fn begin(&self, event: Event) -> Result<Run, Error> {
        if !self.matches(&event) {
            return Err(Error::Invalid("subscription mismatch"));
        }
        self.workflow
            .clone()
            .begin(event, Map::new(), self.signals.clone())
    }

    pub fn matches(&self, event: &Event) -> bool {
        self.origin == event.origin && self.source == event.source && self.topic == event.topic
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Worker(String),
    #[error("disallowed tool '{0}'")]
    Denied(String),
    #[error("tool budget exceeded ({0})")]
    Calls(u32),
    #[error("interpreter budget exceeded ({0})")]
    Evaluations(u32),
    #[error("unexpected or stale reply")]
    Stale,
    #[error("invalid workflow data: {0}")]
    Invalid(&'static str),
    #[error("incompatible PsychoScript runtime")]
    Runtime,
}

/// One outstanding action per run. The host keys receipts by (run id, sequence).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Effect {
    Evaluate(Request),
    Parallel {
        requests: Vec<Request>,
        race: bool,
    },
    Tool {
        ordinal: u32,
        call: ProposedCall,
    },
    SleepUntil {
        unix: i64,
    },
    Wait {
        topic: String,
        call_id: Option<String>,
    },
    Complete(Value),
    Failed(String),
    Cancelled,
}

pub enum Reply {
    Timer(i64),
    Signal(Event),
    Worker(Response),
    Workers(Vec<(usize, Response)>),
    Tool(Value),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Suspension {
    snapshot: Vec<u8>,
    batch: bool,
    remaining: std::collections::VecDeque<ProposedCall>,
    results: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    paused: bool,
    #[serde(default = "initial_version", skip_serializing_if = "is_initial")]
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checkpoint: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff: Option<Box<Handoff>>,
    origin: Origin,
    source: String,
    signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    composition: Option<Composition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<parallel::Group>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<Box<recovery::Recovery>>,
    runtime: String,
    sequence: u64,
    calls: u32,
    evaluations: u32,
    max_calls: u32,
    max_evaluations: u32,
    tools: Vec<String>,
    pending: Option<Suspension>,
    effect: Effect,
}

fn initial_version() -> u32 {
    1
}
fn is_initial(version: &u32) -> bool {
    *version == 1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Handoff {
    from: u32,
    event: Event,
    source: String,
}

impl Workflow {
    /// Existing probe and stage bindings remain available alongside inputs.envelope.
    pub fn start(self, event: Event, bindings: Map<String, Value>) -> Result<Run, Error> {
        self.begin(event, bindings, vec![])
    }

    fn begin(
        mut self,
        event: Event,
        mut bindings: Map<String, Value>,
        signals: Vec<String>,
    ) -> Result<Run, Error> {
        let composition = self.prepare(&event, &signals)?;
        if [&event.id, &event.source, &event.topic]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 512)
        {
            return Err(Error::Invalid("event identity"));
        }
        if self.source.len() > MAX_SOURCE {
            return Err(Error::Invalid("source length"));
        }
        if self.max_evaluations == 0 {
            return Err(Error::Evaluations(0));
        }
        let origin = event.origin.clone();
        let source = event.source.clone();
        bindings.insert(
            "envelope".into(),
            serde_json::to_value(event).map_err(|_| Error::Invalid("event"))?,
        );
        let effect = Effect::Evaluate(Request::Start {
            source: self.source,
            inputs: Value::Object(bindings),
            visual: false,
            tools: self.tools.clone(),
        });
        Ok(Run {
            paused: false,
            version: 1,
            checkpoint: None,
            handoff: None,
            origin,
            source,
            signals,
            composition,
            group: None,
            recovery: None,
            runtime: RUNTIME_ID.into(),
            sequence: 1,
            calls: 0,
            evaluations: 1,
            max_calls: self.max_calls,
            max_evaluations: self.max_evaluations,
            tools: self.tools,
            pending: None,
            effect,
        })
    }
}

impl Run {
    pub fn version(&self) -> u32 {
        self.version
    }
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn calls(&self) -> u32 {
        self.calls
    }
    pub fn evaluations(&self) -> u32 {
        self.evaluations
    }
    pub fn effect(&self) -> Result<&Effect, Error> {
        if self.runtime != RUNTIME_ID {
            return Err(Error::Runtime);
        }
        Ok(&self.effect)
    }

    pub fn cancel(&mut self) {
        if matches!(
            self.effect,
            Effect::Tool { .. }
                | Effect::Parallel { .. }
                | Effect::Evaluate(_)
                | Effect::Wait { .. }
                | Effect::SleepUntil { .. }
        ) {
            self.checkpoint = None;
            self.handoff = None;
            self.pending = None;
            self.group = None;
            self.composition = None;
            self.recovery = None;
            self.paused = false;
            self.effect = Effect::Cancelled;
            self.sequence += 1;
        }
    }

    /// Errors reject the entire transition. No prefix of an invalid batch becomes executable.
    pub fn advance(&mut self, sequence: u64, reply: Reply) -> Result<(), Error> {
        if sequence != self.sequence {
            return Err(Error::Stale);
        }
        self.effect()?;
        if self.group.is_some() {
            return self.advance_group(reply);
        }
        let next = match (self.effect()?, reply) {
            (Effect::Evaluate(_), Reply::Worker(response)) => match response {
                Response::Complete { value } => self.finish_frame(value),
                Response::Error { message } => Effect::Failed(message),
                Response::Call {
                    name,
                    arguments,
                    snapshot,
                } => self.suspend(snapshot, vec![ProposedCall { name, arguments }], false)?,
                Response::Batch { calls, snapshot } => self.suspend(snapshot, calls, true)?,
            },
            (Effect::Wait { topic, call_id }, Reply::Signal(event)) => {
                if self.origin != event.origin
                    || self.source != event.source
                    || *topic != event.topic
                    || call_id.as_ref().is_some_and(|id| {
                        event.payload.get("call_id").and_then(Value::as_str) != Some(id.as_str())
                    })
                {
                    return Err(Error::Stale);
                }
                let result = serde_json::to_value(event).map_err(|_| Error::Invalid("signal"))?;
                self.resume(result)?
            }
            (Effect::SleepUntil { unix }, Reply::Timer(now)) if now >= *unix => {
                let result = serde_json::json!({"unix":unix});
                self.resume(result)?
            }
            (Effect::Tool { .. }, Reply::Tool(result)) => {
                let pending = self
                    .pending
                    .as_mut()
                    .ok_or(Error::Invalid("missing suspension"))?;
                pending.results.push(result);
                if let Some(call) = pending.remaining.pop_front() {
                    self.calls += 1;
                    Effect::Tool {
                        ordinal: self.calls,
                        call,
                    }
                } else {
                    let result = if pending.batch {
                        Value::Array(std::mem::take(&mut pending.results))
                    } else {
                        pending.results.remove(0)
                    };
                    self.resume(result)?
                }
            }
            _ => return Err(Error::Stale),
        };
        self.effect = next;
        self.sequence += 1;
        Ok(())
    }

    fn resume(&mut self, result: Value) -> Result<Effect, Error> {
        let pending = self
            .pending
            .take()
            .ok_or(Error::Invalid("missing suspension"))?;
        let state = self.checkpoint.take();
        if let Some(handoff) = self.handoff.take() {
            self.evaluations += 1;
            return Ok(Effect::Evaluate(Request::Start {
                source: handoff.source,
                inputs: serde_json::json!({"envelope":handoff.event,"migration":{"from":handoff.from,"state":state,"result":result}}),
                visual: false,
                tools: self.tools.clone(),
            }));
        }
        Ok(self.resume_snapshot(pending.snapshot, result))
    }

    fn resume_snapshot(&mut self, snapshot: Vec<u8>, result: Value) -> Effect {
        self.evaluations += 1;
        Effect::Evaluate(Request::Resume {
            snapshot,
            result,
            tools: self.tools.clone(),
        })
    }

    fn suspend(
        &mut self,
        snapshot: Vec<u8>,
        calls: Vec<ProposedCall>,
        batch: bool,
    ) -> Result<Effect, Error> {
        if calls.is_empty()
            || calls.len() > MAX_BATCH_CALLS
            || snapshot.is_empty()
            || snapshot.len() > MAX_CHECKPOINT
        {
            return Err(Error::Invalid("worker suspension"));
        }
        if let Some(c) = calls.iter().find(|c| !self.tools.contains(&c.name)) {
            return Err(Error::Denied(c.name.clone()));
        }
        if calls.len() as u32 > self.max_calls.saturating_sub(self.calls) {
            return Err(Error::Calls(self.max_calls));
        }
        if self.evaluations >= self.max_evaluations {
            return Err(Error::Evaluations(self.max_evaluations));
        }
        if calls.iter().any(|c| {
            c.name == CHILD || c.name == SLEEP_UNTIL || (!self.signals.is_empty() && c.name == WAIT)
        }) {
            if batch {
                return Err(Error::Invalid("suspensions must be awaited alone"));
            }
            if calls[0].name == CHILD {
                return self.enter_child(
                    snapshot,
                    calls.into_iter().next().ok_or(Error::Stale)?.arguments,
                );
            }
            let effect = if calls[0].name == SLEEP_UNTIL {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Deadline {
                    checkpoint: Option<Value>,
                    unix: i64,
                }
                let deadline: Deadline = serde_json::from_value(calls[0].arguments.clone())
                    .map_err(|_| Error::Invalid("sleep_until arguments"))?;
                if !(0..=253_402_300_799).contains(&deadline.unix) {
                    return Err(Error::Invalid("sleep_until deadline"));
                }
                self.checkpoint = deadline.checkpoint;
                Effect::SleepUntil {
                    unix: deadline.unix,
                }
            } else {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wait {
                    checkpoint: Option<Value>,
                    topic: String,
                    call_id: Option<String>,
                }
                let wait: Wait = serde_json::from_value(calls[0].arguments.clone())
                    .map_err(|_| Error::Invalid("wait_for_event arguments"))?;
                if !self.signals.contains(&wait.topic) {
                    return Err(Error::Denied(wait.topic));
                }
                self.checkpoint = wait.checkpoint;
                Effect::Wait {
                    topic: wait.topic,
                    call_id: wait.call_id,
                }
            };
            self.pending = Some(Suspension {
                snapshot,
                batch: false,
                remaining: Default::default(),
                results: vec![],
            });
            self.calls += 1;
            return Ok(effect);
        }
        let mut iter = calls.into_iter();
        let call = iter.next().expect("nonempty batch");
        self.pending = Some(Suspension {
            snapshot,
            batch,
            remaining: iter.collect(),
            results: Vec::new(),
        });
        self.calls += 1;
        Ok(Effect::Tool {
            ordinal: self.calls,
            call,
        })
    }
}

pub mod breaker;
pub mod clock;
pub mod execution;
pub mod notes;
pub mod spend;
pub mod stuck;

pub mod hooks;

pub mod projection;
#[cfg(feature = "sqlite")]
pub mod subscriptions;
