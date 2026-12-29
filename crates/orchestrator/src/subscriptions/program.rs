//! Operator-defined subscriptions. Parse and compile the entire program before
//! admitting any event. Only trusted adapters assign origin and source.
use super::control::{Boundary, Controller};
use crate::{
    composition::{CHILD, MAX_DEPTH},
    Event, Origin, Subscription, Workflow, WAIT,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrate_from: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    before: Vec<Controller>,
    #[serde(default, rename = "on")]
    routes: Vec<Subscription>,
}

impl Program {
    pub fn controllers(&self) -> Option<Self> {
        (!self.before.is_empty()).then(|| Self {
            version: None,
            migrate_from: None,
            before: self.before.clone(),
            routes: vec![],
        })
    }

    pub fn bind(self, session: Option<&str>) -> Result<(Vec<Boundary>, Vec<Subscription>), String> {
        if self.before.iter().any(|c| c.effect == Boundary::Wake) {
            return Err("wake controllers require a trigger".into());
        }
        self.compile(session)
    }

    pub fn bind_wake(self, source: &str) -> Result<Vec<Subscription>, String> {
        if self.version.is_some()
            || self.migrate_from.is_some()
            || self.before.len() != 1
            || self.before[0].effect != Boundary::Wake
            || !self.routes.is_empty()
        {
            return Err(
                "trigger programs require exactly one [[before]] with effect = 'wake'".into(),
            );
        }
        Ok(self.compile(Some(source))?.1)
    }

    fn compile(
        mut self,
        session: Option<&str>,
    ) -> Result<(Vec<Boundary>, Vec<Subscription>), String> {
        if self.version == Some(0)
            || self
                .migrate_from
                .is_some_and(|v| v == 0 || v >= self.version.unwrap_or(1))
        {
            return Err("expected a positive version and an earlier migrate_from".into());
        }
        let mut boundaries = Vec::new();
        if session.is_some()
            && self.routes.iter().any(|r| {
                r.topic.starts_with("before::")
                    || r.signals.iter().any(|s| s.starts_with("before::"))
            })
        {
            return Err("reserved before:: topic, use [[before]]".into());
        }
        for control in self.before {
            let source = session.ok_or("controllers require a durable session")?;
            if boundaries.contains(&control.effect) {
                return Err("duplicate controller for effect".into());
            }
            boundaries.push(control.effect);
            self.routes.push(control.route(source));
        }

        if !(1..=128).contains(&self.routes.len()) {
            return Err("expected 1 to 128 subscriptions and controllers in total".into());
        }
        let mut names = HashSet::new();
        for r in &self.routes {
            let fail = |why: &str| format!("subscription {:?}: {why}", r.name);
            if !names.insert(&r.name)
                || [&r.name, &r.topic, &r.source]
                    .iter()
                    .any(|s| s.trim().is_empty() || s.len() > 512)
            {
                return Err(fail("invalid identity or duplicate name"));
            }
            if r.origin == Origin::Internal && session != Some(r.source.as_str()) {
                return Err(fail("internal source must be the bound session ID"));
            }
            if session.is_some() && r.origin != Origin::Internal {
                return Err(fail("use workflow dispatch for external subscriptions"));
            }
            validate_names(&r.signals).map_err(fail)?;
            let mut remaining = 128;
            validate_workflow(&r.workflow, 0, &mut remaining).map_err(|e| fail(&e))?;
            if let Some(policy) = &r.recovery {
                policy.validate().map_err(fail)?;
                if let Some(w) = &policy.compensation {
                    validate_workflow(w, 0, &mut remaining)
                        .map_err(|e| fail(&format!("compensation: {e}")))?;
                }
            }
        }
        Ok((boundaries, self.routes))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub id: String,
    pub topic: String,
    pub payload: serde_json::Value,
}
impl Input {
    pub fn push(self, source: String) -> Event {
        Event {
            origin: Origin::Push,
            source,
            id: self.id,
            topic: self.topic,
            payload: self.payload,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub expected: Option<String>,
    pub next: String,
    pub events: Vec<Input>,
}
impl Page {
    pub fn delivery(self, source: String) -> crate::journal::Delivery {
        let events = self
            .events
            .into_iter()
            .map(|item| Event {
                origin: Origin::Poll,
                source: source.clone(),
                id: item.id,
                topic: item.topic,
                payload: item.payload,
            })
            .collect();
        crate::journal::Delivery::Page {
            source,
            expected: self.expected,
            next: self.next,
            events,
        }
    }
}

fn validate_names(list: &[String]) -> Result<(), &'static str> {
    let mut unique = HashSet::new();
    if list.len() > 128
        || list
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 512 || !unique.insert(s))
    {
        return Err("invalid or duplicate tool or signal");
    }
    Ok(())
}

fn validate_workflow(w: &Workflow, depth: usize, remaining: &mut usize) -> Result<(), String> {
    if depth > MAX_DEPTH || *remaining == 0 {
        return Err("workflow tree exceeds 8 levels of children or 128 definitions".into());
    }
    *remaining -= 1;
    validate_names(&w.tools)?;
    if w.tools.iter().any(|s| s == WAIT || s == CHILD) {
        return Err("declare signals or children to enable wait_for_event or call_workflow".into());
    }
    if !(1..=1024).contains(&w.max_evaluations) || w.max_calls > 1024 {
        return Err("expected 1..=1024 evaluations and 0..=1024 calls".into());
    }
    if w.source.len() > bee_script::MAX_SOURCE {
        return Err("PsychoScript source exceeds the worker limit".into());
    }
    bee_script::psychoscript::compile_check(&w.source)?;
    for (name, child) in &w.children {
        if name.trim().is_empty() || name.len() > 512 {
            return Err("invalid child name".into());
        }
        validate_workflow(child, depth + 1, remaining)
            .map_err(|e| format!("child {name:?}: {e}"))?;
    }
    Ok(())
}
