//! Structured child calls share one journal sequence and one signal cursor.
//! Absolute ceilings reserve a return evaluation for each suspended caller.
use super::{Effect, Error, Event, Run, Workflow, WAIT};
use bee_script::Request;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) const CHILD: &str = "call_workflow";
pub(super) const MAX_DEPTH: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Composition {
    id: String,
    topic: String,
    definitions: BTreeMap<String, Workflow>,
    stack: Vec<Caller>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Caller {
    child: String,
    snapshot: Vec<u8>,
    tools: Vec<String>,
    max_calls: u32,
    max_evaluations: u32,
}

impl Workflow {
    fn grants(&self, signals: &[String]) -> Result<Vec<String>, Error> {
        if self.tools.iter().any(|t| t == CHILD || t == WAIT) {
            return Err(Error::Invalid("reserved workflow tool"));
        }
        let mut tools = self.tools.clone();
        if !signals.is_empty() {
            tools.push(WAIT.into());
        }
        if !self.children.is_empty() {
            tools.push(CHILD.into());
        }
        Ok(tools)
    }

    pub(super) fn prepare(
        &mut self,
        event: &Event,
        signals: &[String],
    ) -> Result<Option<Composition>, Error> {
        self.tools = self.grants(signals)?;
        Ok((!self.children.is_empty()).then(|| Composition {
            id: event.id.clone(),
            topic: event.topic.clone(),
            definitions: std::mem::take(&mut self.children),
            stack: vec![],
        }))
    }
}

impl Run {
    pub fn child_path(&self) -> impl Iterator<Item = &str> {
        self.composition
            .iter()
            .flat_map(|c| c.stack.iter().map(|f| f.child.as_str()))
    }

    pub(super) fn enter_child(&mut self, snapshot: Vec<u8>, args: Value) -> Result<Effect, Error> {
        if args.get("join").is_some() || args.get("race").is_some() {
            return self.start_group(snapshot, args);
        }
        let Call { name, payload } =
            serde_json::from_value(args).map_err(|_| Error::Invalid("call_workflow arguments"))?;
        let (child, event) = self.resolve_child(&name, payload)?;
        let tree = self.composition.as_mut().expect("resolved child");
        if child.source.len() > bee_script::MAX_SOURCE {
            return Err(Error::Invalid("source length"));
        }
        if child.max_evaluations == 0 || self.max_evaluations.saturating_sub(self.evaluations) < 2 {
            return Err(Error::Evaluations(self.max_evaluations));
        }
        let tools = child.grants(&self.signals)?;
        tree.stack.push(Caller {
            child: name,
            snapshot,
            tools: std::mem::replace(&mut self.tools, tools),
            max_calls: self.max_calls,
            max_evaluations: self.max_evaluations,
        });
        self.calls += 1;
        self.max_calls = self
            .max_calls
            .min(self.calls.saturating_add(child.max_calls));
        self.max_evaluations =
            (self.max_evaluations - 1).min(self.evaluations.saturating_add(child.max_evaluations));
        self.evaluations += 1;
        Ok(Effect::Evaluate(Request::Start {
            source: child.source,
            inputs: json!({"envelope":event}),
            visual: false,
            tools: self.tools.clone(),
        }))
    }

    pub(super) fn finish_frame(&mut self, value: Value) -> Effect {
        let Some(caller) = self.composition.as_mut().and_then(|c| c.stack.pop()) else {
            self.composition = None;
            return Effect::Complete(value);
        };
        self.tools = caller.tools;
        self.max_calls = caller.max_calls;
        self.max_evaluations = caller.max_evaluations;
        self.resume_snapshot(caller.snapshot, value)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Call {
    pub name: String,
    pub payload: Value,
}

impl Run {
    pub(super) fn resolve_child(
        &self,
        name: &str,
        payload: Value,
    ) -> Result<(Workflow, Event), Error> {
        let tree = self
            .composition
            .as_ref()
            .ok_or(Error::Invalid("missing workflow definitions"))?;
        let mut definitions = &tree.definitions;
        if tree.stack.len() >= MAX_DEPTH {
            return Err(Error::Invalid("workflow nesting limit"));
        }
        for frame in &tree.stack {
            definitions = &definitions
                .get(&frame.child)
                .ok_or(Error::Invalid("missing caller"))?
                .children;
        }
        let child = definitions
            .get(name)
            .ok_or_else(|| Error::Denied(name.into()))?;
        Ok((
            child.clone(),
            Event {
                origin: self.origin.clone(),
                source: self.source.clone(),
                id: tree.id.clone(),
                topic: tree.topic.clone(),
                payload,
            },
        ))
    }
}
