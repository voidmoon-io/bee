//! Reduce speculative provider events to display updates and one authoritative response.
use super::{StreamEvent, Turn};

pub enum Update {
    Text(String),
    Progress,
    Complete(Box<Turn>),
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidResponse {
    #[error("response exceeds byte limit")]
    Limit,
    #[error("complete response differs from committed stream")]
    Inconsistent,
    #[error("event after final response")]
    Closed,
}

#[derive(Default)]
pub struct Response {
    committed: Option<(String, usize)>,
    closed: bool,
    pub reasoning_chars: u64,
}

impl Response {
    /// Durable sessions must verify that final text agrees with previously committed chunks.
    pub fn durable(max_bytes: usize) -> Self {
        Self {
            committed: Some((String::new(), max_bytes)),
            ..Self::default()
        }
    }

    pub fn receive(&mut self, event: StreamEvent) -> Result<Update, InvalidResponse> {
        if self.closed {
            return Err(InvalidResponse::Closed);
        }
        match event {
            StreamEvent::TextDelta(delta) => {
                if let Some((text, limit)) = &mut self.committed {
                    if text.len().saturating_add(delta.len()) > *limit {
                        return Err(InvalidResponse::Limit);
                    }
                    text.push_str(&delta);
                }
                Ok(Update::Text(delta))
            }
            StreamEvent::Reasoning(chunk) => {
                self.reasoning_chars = self
                    .reasoning_chars
                    .saturating_add(chunk.chars().count() as u64);
                Ok(Update::Progress)
            }
            StreamEvent::ToolCall(_) | StreamEvent::Activity => Ok(Update::Progress),
            StreamEvent::Done(turn) => {
                self.closed = true;
                if let Some((text, limit)) = &self.committed {
                    let full = turn.text.as_deref().unwrap_or_default();
                    if full.len() > *limit {
                        return Err(InvalidResponse::Limit);
                    }
                    if !text.is_empty() && text != full {
                        return Err(InvalidResponse::Inconsistent);
                    }
                }
                Ok(Update::Complete(Box::new(turn)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conversation::ToolCall;

    #[test]
    fn a_preview_never_authorizes_a_call_and_a_final_reply_closes_the_stream() {
        let mut response = Response::durable(16);
        let call = ToolCall {
            id: "1".into(),
            name: "tool".into(),
            arguments: serde_json::Value::Null,
            signature: None,
        };
        assert!(matches!(
            response.receive(StreamEvent::ToolCall(call)),
            Ok(Update::Progress)
        ));
        assert!(
            matches!(response.receive(StreamEvent::Done(Turn::text("ok"))),Ok(Update::Complete(turn)) if turn.tool_calls.is_empty())
        );
        assert!(matches!(
            response.receive(StreamEvent::Activity),
            Err(InvalidResponse::Closed)
        ));
    }

    #[test]
    fn committed_text_is_bounded_and_must_match_the_final_reply() {
        let mut response = Response::durable(4);
        assert!(response
            .receive(StreamEvent::TextDelta("abc".into()))
            .is_ok());
        assert!(matches!(
            response.receive(StreamEvent::TextDelta("de".into())),
            Err(InvalidResponse::Limit)
        ));
        assert!(matches!(
            response.receive(StreamEvent::Done(Turn::text("xyz"))),
            Err(InvalidResponse::Inconsistent)
        ));
    }
}
