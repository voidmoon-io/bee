//! A group shares the parent's receipt sequence. Only pure evaluations overlap.
//! Each branch has its own continuation, tool grants and local counters.
use super::{composition::Call, Effect, Error, Reply, Run};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Group {
    snapshot: Vec<u8>,
    race: bool,
    base_calls: u32,
    base_evaluations: u32,
    issued: u32,
    branches: Vec<(String, Run)>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Proposal {
    Join(Vec<Call>),
    Race(Vec<Call>),
}

impl Run {
    pub(super) fn start_group(&mut self, snapshot: Vec<u8>, args: Value) -> Result<Effect, Error> {
        let (race, calls) =
            match serde_json::from_value(args).map_err(|_| Error::Invalid("workflow group"))? {
                Proposal::Join(c) => (false, c),
                Proposal::Race(c) => (true, c),
            };
        if !(1..=8).contains(&calls.len()) {
            return Err(Error::Invalid("expected 1..=8 branches"));
        }
        let mut branches = Vec::new();
        let mut remaining_calls = self.max_calls - self.calls;
        let mut remaining_evals = self.max_evaluations - self.evaluations - 1;
        for Call { name, payload } in calls {
            let (child, event) = self.resolve_child(&name, payload)?;
            if !child.children.is_empty() {
                return Err(Error::Invalid("parallel branches must be leaf workflows"));
            }
            remaining_calls = remaining_calls
                .checked_sub(1)
                .and_then(|n| n.checked_sub(child.max_calls))
                .ok_or(Error::Calls(self.max_calls))?;
            remaining_evals = remaining_evals
                .checked_sub(child.max_evaluations)
                .ok_or(Error::Evaluations(self.max_evaluations))?;
            branches.push((
                name,
                child.begin(event, Default::default(), self.signals.clone())?,
            ));
        }
        self.calls += branches.len() as u32;
        self.group = Some(Group {
            snapshot,
            race,
            base_calls: self.calls,
            base_evaluations: self.evaluations,
            issued: 0,
            branches,
        });
        Ok(self.schedule_group(None))
    }

    pub(super) fn advance_group(&mut self, reply: Reply) -> Result<(), Error> {
        // Validate a whole wave on a draft before exposing any proposal.
        let mut g = self.group.clone().expect("active group");
        let mut winner = None;
        match (&self.effect, reply) {
            (Effect::Parallel { requests, .. }, Reply::Workers(results)) => {
                let slots: Vec<_> = g
                    .branches
                    .iter()
                    .enumerate()
                    .filter_map(|(i, (_, r))| matches!(r.effect, Effect::Evaluate(_)).then_some(i))
                    .collect();
                let mut seen = vec![false; requests.len()];
                for (slot, response) in results {
                    if winner.is_some()
                        || std::mem::replace(seen.get_mut(slot).ok_or(Error::Stale)?, true)
                    {
                        return Err(Error::Stale);
                    }
                    let i = slots[slot];
                    let branch = &mut g.branches[i].1;
                    branch.advance(branch.sequence, Reply::Worker(response))?;
                    if matches!(branch.effect, Effect::Failed(_))
                        || (g.race && matches!(branch.effect, Effect::Complete(_)))
                    {
                        winner = Some(i);
                    }
                }
                if winner.is_none() && seen.contains(&false) {
                    return Err(Error::Stale);
                }
            }
            (Effect::Tool { .. }, Reply::Tool(value)) => {
                let (_, branch) = g
                    .branches
                    .iter_mut()
                    .find(|(_, r)| matches!(r.effect, Effect::Tool { .. }))
                    .ok_or(Error::Stale)?;
                branch.advance(branch.sequence, Reply::Tool(value))?;
            }
            (Effect::SleepUntil { unix }, Reply::Timer(now)) if now >= *unix => {
                for (_, r) in &mut g.branches {
                    if matches!(r.effect, Effect::SleepUntil { unix } if unix <= now) {
                        r.advance(r.sequence, Reply::Timer(now))?;
                    }
                }
            }
            (Effect::Wait { .. } | Effect::SleepUntil { .. }, Reply::Signal(event)) => {
                let mut matched = false;
                for (_, r) in &mut g.branches {
                    if matches!(r.effect, Effect::Wait { .. }) {
                        match r.advance(r.sequence, Reply::Signal(event.clone())) {
                            Ok(()) => matched = true,
                            Err(Error::Stale) => (),
                            Err(e) => return Err(e),
                        }
                    }
                }
                if !matched {
                    return Err(Error::Stale);
                }
            }
            _ => return Err(Error::Stale),
        }
        self.group = Some(g);
        self.effect = self.schedule_group(winner);
        if matches!(self.effect, Effect::Failed(_)) {
            self.group = None;
        }
        self.sequence += 1;
        Ok(())
    }

    fn schedule_group(&mut self, winner: Option<usize>) -> Effect {
        let g = self.group.as_mut().expect("active group");
        self.calls = g.base_calls + g.branches.iter().map(|(_, r)| r.calls).sum::<u32>();
        self.evaluations =
            g.base_evaluations + g.branches.iter().map(|(_, r)| r.evaluations).sum::<u32>();
        let mut requests = vec![];
        let mut values = vec![];
        let mut tool = None;
        let mut due = None;
        let mut wait = None;
        for (i, (_, r)) in g.branches.iter().enumerate() {
            match &r.effect {
                Effect::Failed(e) => return Effect::Failed(e.clone()),
                Effect::Complete(v) if winner == Some(i) => {
                    let v = v.clone();
                    let snapshot = self.group.take().expect("active group").snapshot;
                    return self.resume_snapshot(snapshot, json!({"index":i,"value":v}));
                }
                Effect::Complete(v) => values.push(v.clone()),
                Effect::Evaluate(req) => requests.push(req.clone()),
                Effect::Tool { call, .. } => {
                    tool.get_or_insert_with(|| call.clone());
                }
                Effect::Wait { .. } => {
                    wait.get_or_insert_with(|| r.effect.clone());
                }
                Effect::SleepUntil { unix } => due = Some(due.map_or(*unix, |d: i64| d.min(*unix))),
                _ => unreachable!("leaf branch"),
            }
        }
        if !requests.is_empty() {
            return Effect::Parallel {
                requests,
                race: g.race,
            };
        }
        if let Some(call) = tool {
            g.issued += 1;
            return Effect::Tool {
                ordinal: g.base_calls + g.issued,
                call,
            };
        }
        if let Some(unix) = due {
            return Effect::SleepUntil { unix };
        }
        if let Some(wait) = wait {
            return wait;
        }
        let snapshot = self.group.take().expect("active group").snapshot;
        self.resume_snapshot(snapshot, Value::Array(values))
    }

    #[cfg(feature = "sqlite")]
    pub(super) fn waits(&self) -> Vec<(String, Option<String>)> {
        if self.recovery.as_ref().is_some_and(|r| r.retry.is_some()) {
            return vec![];
        }
        if !matches!(self.effect, Effect::Wait { .. } | Effect::SleepUntil { .. }) {
            return vec![];
        }
        if let Some(g) = &self.group {
            return g.branches.iter().flat_map(|(_, r)| r.waits()).collect();
        }
        match &self.effect {
            Effect::Wait { topic, call_id } => vec![(topic.clone(), call_id.clone())],
            _ => vec![],
        }
    }

    pub fn branches(&self) -> impl Iterator<Item = (&str, &Effect)> {
        self.group.iter().flat_map(|g| {
            g.branches
                .iter()
                .map(|(name, r)| (name.as_str(), &r.effect))
        })
    }
}
