//! One script execution loop for both transactional subscriptions and scoped
//! probes/stages. Storage accepts the previous reply before issuing another action.
use crate::{Effect, Reply};
use bee_script::{ProposedCall, Request};
use serde_json::Value;

pub enum Action {
    Evaluate(Request),
    Parallel { requests: Vec<Request>, race: bool },
    Tool { ordinal: u32, call: ProposedCall },
}

pub enum Stop {
    Complete(Value),
    Failed(String),
    Cancelled,
    Sleeping(i64),
    Waiting {
        topic: String,
        call_id: Option<String>,
    },
}

#[allow(async_fn_in_trait)]
pub trait Driver {
    type Error;
    async fn next(&mut self, previous: Option<(u64, Reply)>) -> Result<(u64, Effect), Self::Error>;
    async fn perform(&mut self, sequence: u64, action: Action) -> Result<Reply, Self::Error>;
}

pub async fn drive<D: Driver>(driver: &mut D) -> Result<Stop, D::Error> {
    let mut reply = None;
    loop {
        let (sequence, effect) = driver.next(reply.take()).await?;
        let action = match effect {
            Effect::Parallel { requests, race } => Action::Parallel { requests, race },
            Effect::Evaluate(request) => Action::Evaluate(request),
            Effect::Tool { ordinal, call } => Action::Tool { ordinal, call },
            Effect::Complete(value) => return Ok(Stop::Complete(value)),
            Effect::Failed(reason) => return Ok(Stop::Failed(reason)),
            Effect::Cancelled => return Ok(Stop::Cancelled),
            Effect::SleepUntil { unix } => return Ok(Stop::Sleeping(unix)),
            Effect::Wait { topic, call_id } => return Ok(Stop::Waiting { topic, call_id }),
        };
        reply = Some((sequence, driver.perform(sequence, action).await?));
    }
}
