//! [`MockModel`] — the offline, deterministic backend every host test uses (research H11).
//!
//! Constructed from a script (`Vec<Turn>`) or a closure `Fn(&Conversation) -> Turn`. It performs no
//! network I/O, so the loop, tools, truncation, malformed-arg handling, and `no_tool_calls` are all
//! testable without a provider key or a kernel.

use std::sync::Mutex;

use super::{
    Attachment, Conversation, EventStream, Message, Model, ModelError, StreamEvent, ToolChoice,
    ToolSchema, Turn,
};

enum Script {
    /// Successive scripted turns; when exhausted, a graceful text-only turn ends the episode.
    Steps(Mutex<std::collections::VecDeque<Turn>>),
    /// A pure function of the current conversation.
    Closure(Box<dyn Fn(&Conversation) -> Turn + Send + Sync>),
}

/// A scripted [`Model`] for deterministic, offline tests.
pub struct MockModel {
    id: String,
    script: Script,
    recorded_attachments: Mutex<Vec<Vec<Attachment>>>,
    recorded_tool_choices: Mutex<Vec<Option<ToolChoice>>>,
}

impl MockModel {
    /// Build from a fixed sequence of turns. Each `complete` pops the next; once empty, returns a
    /// text-only turn so the loop terminates as `no_tool_calls` rather than hanging.
    pub fn scripted(turns: Vec<Turn>) -> Self {
        MockModel {
            id: "mock/scripted".to_string(),
            script: Script::Steps(Mutex::new(turns.into())),
            recorded_attachments: Mutex::new(Vec::new()),
            recorded_tool_choices: Mutex::new(Vec::new()),
        }
    }

    /// Build from a closure that computes each turn from the conversation so far.
    pub fn from_fn<F>(f: F) -> Self
    where
        F: Fn(&Conversation) -> Turn + Send + Sync + 'static,
    {
        MockModel {
            id: "mock/closure".to_string(),
            script: Script::Closure(Box::new(f)),
            recorded_attachments: Mutex::new(Vec::new()),
            recorded_tool_choices: Mutex::new(Vec::new()),
        }
    }

    /// Override the reported id (which appears in the transcript).
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    /// Every attachment sent to this mock across all model calls, in order.
    pub fn seen_attachments(&self) -> Vec<Attachment> {
        self.recorded_attachments
            .lock()
            .expect("mock attachments mutex")
            .iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Attachments present in the conversation on each model call, one entry per call.
    pub fn seen_attachments_per_turn(&self) -> Vec<Vec<Attachment>> {
        self.recorded_attachments
            .lock()
            .expect("mock attachments mutex")
            .clone()
    }

    /// Every explicit [`ToolChoice`] passed to `complete_with_choice`/`stream_with_choice` (or
    /// `None` for plain `complete`/`stream`), one entry per call.
    pub fn seen_tool_choices(&self) -> Vec<Option<ToolChoice>> {
        self.recorded_tool_choices
            .lock()
            .expect("mock tool_choices mutex")
            .clone()
    }
}

#[async_trait::async_trait]
impl Model for MockModel {
    fn id(&self) -> &str {
        &self.id
    }

    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.complete_with_choice(convo, tools, None).await
    }

    async fn complete_with_choice(
        &self,
        convo: &Conversation,
        _tools: &[ToolSchema],
        choice: Option<&ToolChoice>,
    ) -> Result<Turn, ModelError> {
        self.recorded_tool_choices
            .lock()
            .expect("mock tool_choices mutex")
            .push(choice.cloned());
        let turn_attachments: Vec<Attachment> = convo
            .messages
            .iter()
            .flat_map(|m| match m {
                Message::User { attachments, .. } | Message::ToolResult { attachments, .. } => {
                    attachments.as_slice()
                }
                Message::Assistant { .. } => &[],
            })
            .cloned()
            .collect();
        self.recorded_attachments
            .lock()
            .expect("mock attachments mutex")
            .push(turn_attachments);
        match &self.script {
            Script::Steps(q) => Ok(q
                .lock()
                .expect("mock script mutex")
                .pop_front()
                .unwrap_or_else(|| Turn::text("[mock] script exhausted"))),
            Script::Closure(f) => Ok(f(convo)),
        }
    }

    /// Emit the scripted turn's prose as word-sized [`StreamEvent::TextDelta`]s (rather than the
    /// single delta of the default fallback) so offline tests and `mock`-provider demos exercise the
    /// incremental render path the same way a live provider would.
    async fn stream(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<EventStream, ModelError> {
        self.stream_with_choice(convo, tools, None).await
    }

    async fn stream_with_choice(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        choice: Option<&ToolChoice>,
    ) -> Result<EventStream, ModelError> {
        let turn = self.complete_with_choice(convo, tools, choice).await?;
        let mut events: Vec<Result<StreamEvent, ModelError>> = Vec::new();
        for block in &turn.reasoning {
            if let Some(t) = &block.text {
                if !t.is_empty() {
                    events.push(Ok(StreamEvent::Reasoning(t.clone())));
                }
            }
        }
        if let Some(text) = &turn.text {
            // Split on spaces, keeping each space attached to the following word so the reassembled
            // deltas concatenate back to the original text exactly.
            let mut rest = text.as_str();
            while !rest.is_empty() {
                let next = rest[1..].find(' ').map(|i| i + 1).unwrap_or(rest.len());
                let (chunk, tail) = rest.split_at(next);
                events.push(Ok(StreamEvent::TextDelta(chunk.to_string())));
                rest = tail;
            }
        }
        for tc in &turn.tool_calls {
            events.push(Ok(StreamEvent::ToolCall(tc.clone())));
        }
        events.push(Ok(StreamEvent::Done(turn)));
        Ok(Box::pin(futures_util::stream::iter(events)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{StopReason, ToolCall};
    use futures_util::StreamExt;

    /// Drain a stream into (concatenated text deltas, tool-call names, final Done turn).
    async fn drain(model: &dyn Model) -> (String, Vec<String>, Turn) {
        let convo = Conversation::new("sys", "hi");
        let mut s = model.stream(&convo, &[]).await.expect("stream opens");
        let (mut text, mut calls, mut done) = (String::new(), Vec::new(), None);
        while let Some(ev) = s.next().await {
            match ev.expect("event ok") {
                StreamEvent::TextDelta(d) => text.push_str(&d),
                StreamEvent::ToolCall(tc) => calls.push(tc.name),
                StreamEvent::Reasoning(_) | StreamEvent::Activity => {}
                StreamEvent::Done(t) => done = Some(t),
            }
        }
        (text, calls, done.expect("stream ends with Done"))
    }

    #[tokio::test]
    async fn stream_reassembles_text_and_ends_with_done() {
        let model = MockModel::scripted(vec![Turn::text("hello there general kenobi")]);
        let (text, calls, done) = drain(&model).await;
        // The word-sized deltas concatenate back to exactly the original prose.
        assert_eq!(text, "hello there general kenobi");
        assert!(calls.is_empty());
        assert_eq!(done.text.as_deref(), Some("hello there general kenobi"));
        assert_eq!(done.stop, StopReason::EndTurn);
    }

    #[tokio::test]
    async fn stream_forwards_tool_calls_before_done() {
        let call = ToolCall {
            id: "1".into(),
            name: "bash".into(),
            arguments: serde_json::json!({ "command": "ls" }),
            signature: None,
        };
        let model = MockModel::scripted(vec![Turn::calls(vec![call])]);
        let (text, calls, done) = drain(&model).await;
        assert!(text.is_empty());
        assert_eq!(calls, vec!["bash".to_string()]);
        assert_eq!(done.tool_calls.len(), 1);
        assert_eq!(done.stop, StopReason::ToolUse);
    }

    #[tokio::test]
    async fn stream_emits_reasoning_and_preserves_blocks_in_done() {
        use crate::provider::ReasoningBlock;
        let block = ReasoningBlock {
            id: Some("rs-1".into()),
            text: Some("step one".into()),
            signature: Some("sig-abc".into()),
            redacted: None,
            provider: Some("anthropic".into()),
        };
        let model = MockModel::scripted(vec![
            Turn::text("answer").with_reasoning(vec![block.clone()])
        ]);
        let convo = Conversation::new("sys", "hi");
        let mut s = model.stream(&convo, &[]).await.expect("stream opens");
        let mut reasoning_deltas = Vec::new();
        let mut done = None;
        while let Some(ev) = s.next().await {
            match ev.expect("event ok") {
                StreamEvent::Reasoning(r) => reasoning_deltas.push(r),
                StreamEvent::Done(t) => done = Some(t),
                _ => {}
            }
        }
        assert_eq!(reasoning_deltas, vec!["step one".to_string()]);
        let done = done.expect("Done emitted");
        assert_eq!(done.reasoning, vec![block]);
    }

    #[tokio::test]
    async fn mock_model_records_attachments_per_turn() {
        use crate::provider::MediaKind;
        let att = Attachment {
            kind: MediaKind::ImagePng,
            data_base64: "iVBORw==".into(),
            byte_len: 4,
            name: Some("shot.png".into()),
        };
        let model = MockModel::scripted(vec![Turn::text("one"), Turn::text("two")]);
        let mut convo = Conversation {
            system: "sys".into(),
            messages: vec![Message::User {
                text: "look".into(),
                attachments: vec![att.clone()],
            }],
        };
        let _ = model.complete(&convo, &[]).await.unwrap();
        convo.messages.push(Message::ToolResult {
            call_id: "c1".into(),
            name: "read_file".into(),
            content: "[attached application/pdf: doc.pdf (10 bytes)]".into(),
            is_error: false,
            provenance: crate::provider::Provenance::Child,
            attachments: vec![Attachment {
                kind: MediaKind::Pdf,
                data_base64: "JVBERi0=".into(),
                byte_len: 5,
                name: Some("doc.pdf".into()),
            }],
        });
        let _ = model.stream(&convo, &[]).await.unwrap();

        let per_turn = model.seen_attachments_per_turn();
        assert_eq!(per_turn.len(), 2);
        assert_eq!(per_turn[0], vec![att.clone()]);
        assert_eq!(per_turn[1].len(), 2);
        assert_eq!(per_turn[1][1].kind, MediaKind::Pdf);
        assert_eq!(model.seen_attachments().len(), 3);
    }

    #[tokio::test]
    async fn mock_model_records_tool_choices_for_complete_and_stream() {
        let model = MockModel::scripted(vec![
            Turn::text("one"),
            Turn::text("two"),
            Turn::text("three"),
        ]);
        let convo = Conversation {
            system: "sys".into(),
            messages: vec![Message::User {
                text: "hi".into(),
                attachments: Vec::new(),
            }],
        };
        let _ = model.complete(&convo, &[]).await.unwrap();
        let _ = model
            .complete_with_choice(&convo, &[], Some(&ToolChoice::Required))
            .await
            .unwrap();
        let _ = model
            .stream_with_choice(&convo, &[], Some(&ToolChoice::tool("finish")))
            .await
            .unwrap();

        assert_eq!(
            model.seen_tool_choices(),
            vec![
                None,
                Some(ToolChoice::Required),
                Some(ToolChoice::tool("finish")),
            ]
        );
    }
}
