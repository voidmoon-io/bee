//! Synchronous decisions are ordinary receipted workflows with no tool authority.
//! Only the turn engine selects a boundary. Event payloads cannot select one.
use crate::{
    engine::{Effect, Frame},
    Event, Origin, Subscription, Workflow,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    Model,
    Wake,
    Tool,
    Reply,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Controller {
    pub name: String,
    pub effect: Boundary,
    pub script: String,
}

impl Controller {
    pub(super) fn route(self, session: &str) -> Subscription {
        Subscription {
            name: self.name,
            origin: Origin::Internal,
            source: session.into(),
            topic: self.effect.topic().into(),
            recovery: None,
            signals: vec![],
            workflow: Workflow {
                source: self.script,
                tools: vec![],
                max_calls: 0,
                children: Default::default(),
                max_evaluations: 1,
            },
        }
    }
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Directive {
    Continue {},
    Stop { reason: String },
    Reply { text: String },
    Steer { text: String },
}

impl Boundary {
    pub fn topic(self) -> &'static str {
        match self {
            Self::Wake => "before::wake",
            Self::Model => "before::model",
            Self::Tool => "before::tool",
            Self::Reply => "before::reply",
        }
    }

    pub fn for_effect<T>(effect: &Effect<T>) -> Option<Self> {
        match effect {
            Effect::Model { .. } => Some(Self::Model),
            Effect::Tools { .. } => Some(Self::Tool),
            Effect::Reply(_) => Some(Self::Reply),
            Effect::Finalize(_) => None,
        }
    }

    pub fn event<T: Frame>(
        self,
        effect: &Effect<T>,
        latest: Event,
        request: &str,
        id: String,
    ) -> Result<Event, String> {
        let mut payload = json!({"request":request,"message":latest});
        match effect {
            Effect::Tools { frame, next } => {
                let call = frame
                    .assistant()
                    .tool_calls
                    .get(*next)
                    .ok_or("missing proposed call")?;
                return Ok(Self::tool_event(latest, request, id, call, *next, None));
            }
            Effect::Model { index } => payload["index"] = json!(index),
            Effect::Reply(_) => {}
            Effect::Finalize(_) => return Err("cannot direct a settled turn".into()),
        }
        Ok(Event {
            origin: Origin::Internal,
            source: latest.source,
            id,
            topic: self.topic().into(),
            payload,
        })
    }

    /// Root and nested proposals share one wire format. Only the script
    /// interpreter supplies the parent and depth of a nested call.
    pub fn tool_event(
        latest: Event,
        request: &str,
        id: String,
        call: &crate::conversation::ToolCall,
        index: usize,
        parent: Option<(&str, usize)>,
    ) -> Event {
        let mut proposal =
            json!({"index":index,"id":call.id,"name":call.name,"arguments":call.arguments});
        if let Some((parent_id, depth)) = parent {
            proposal["parent_id"] = json!(parent_id);
            proposal["depth"] = json!(depth);
        }
        Event {
            origin: Origin::Internal,
            source: latest.source.clone(),
            id,
            topic: Self::Tool.topic().into(),
            payload: json!({"request":request,"message":latest,"call":proposal}),
        }
    }

    pub fn decode(self, value: Value, finish_required: bool) -> Result<Directive, String> {
        let decision: Directive = serde_json::from_value(value)
            .map_err(|e| format!("invalid {} decision: {e}", self.topic()))?;
        let text = match &decision {
            Directive::Continue {} => return Ok(decision),
            Directive::Stop { reason } => reason,
            Directive::Reply { text } if self == Self::Model && !finish_required => text,
            Directive::Steer { text } if self == Self::Reply => text,
            _ => return Err(format!("action not allowed at {}", self.topic())),
        };
        if text.trim().is_empty() || text.len() > 16 * 1024 {
            return Err("expected 1..=16384 bytes of nonblank decision text".into());
        }
        Ok(decision)
    }
}

impl super::Subscriptions {
    /// Use the same delivery, claim and replay protocol as observers. A journal
    /// failure leaves the submission resumable. A bad decision ends it.
    pub async fn decide(
        &self,
        point: Boundary,
        event: Event,
        finish_required: bool,
        workspace: Option<std::path::PathBuf>,
        host: &mut impl super::EffectHost,
    ) -> Result<Directive, super::RuntimeError> {
        use super::{Progress, RuntimeError};
        if event.origin != Origin::Internal || event.topic != point.topic() {
            return Err(crate::journal::Error::Invalid.into());
        }
        let ids = self.publish(event).await?;
        let [id] = ids.as_slice() else {
            return Err(crate::journal::Error::Changed.into());
        };
        let result = match self.drive(*id, workspace, host).await {
            Ok(Progress::Complete(value)) => point.decode(value, finish_required),
            Ok(_) => Err("controller suspended".into()),
            Err(RuntimeError::Failed(reason)) => Err(reason),
            Err(error) => return Err(error),
        };
        Ok(result.unwrap_or_else(|reason| Directive::Stop {
            reason: format!("{}: {reason}", point.topic()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscriptions::program::Program;

    #[test]
    fn decisions_are_scoped_to_the_effect_and_cannot_skip_required_finish() {
        let reply = json!({"action":"reply","text":"ok"});
        assert!(Boundary::Model.decode(reply.clone(), false).is_ok());
        assert!(Boundary::Model.decode(reply.clone(), true).is_err());
        for point in [Boundary::Reply, Boundary::Tool] {
            assert!(point.decode(reply.clone(), false).is_err());
        }
        for invalid in [
            json!({"action":"stop","reason":"   "}),
            json!({"action":"continue","arguments":{}}),
            json!({"action":"steer","text":"x".repeat(16*1024+1)}),
        ] {
            assert!(Boundary::Reply.decode(invalid, false).is_err());
        }
    }

    #[test]
    fn controllers_are_unique_internal_and_tool_free() {
        let control =
            json!({"name":"first","effect":"tool","script":"return {action:'continue'};"});
        let parse = |value| serde_json::from_value::<Program>(value).unwrap();
        let program = json!({"before":[control]});
        assert!(parse(program.clone()).bind(None).is_err());
        let (_, routes) = parse(program).bind(Some("s")).unwrap();
        let guard = &routes[0];
        assert_eq!(guard.origin, Origin::Internal);
        assert_eq!(guard.source, "s");
        assert!(guard.workflow.tools.is_empty());
        assert_eq!(guard.workflow.max_calls, 0);
        assert_eq!(guard.workflow.max_evaluations, 1);
        let mut other = control.clone();
        other["name"] = json!("second");
        assert!(parse(json!({"before":[control,other]}))
            .bind(Some("s"))
            .is_err());
        assert!(parse(json!({"on":routes})).bind(Some("s")).is_err());
    }
}
