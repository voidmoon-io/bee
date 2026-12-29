//! Ask the pinned application for one decision before a fresh turn effect.
//! Recovery of an operation already authorized always follows its own receipts.
use super::*;
use bee_orchestrator::{
    engine::Effect,
    subscriptions::control::{Boundary, Directive},
    subscriptions::inbox::session_message,
};

impl Driver {
    pub(super) async fn direct(
        &mut self,
        effect: &Effect<types::CommittedTurn>,
        registry: &ToolRegistry,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
    ) -> Result<Directive, DriverError> {
        let pass = Directive::Continue {};
        let (Some(program), Some(point)) = (self.program.clone(), Boundary::for_effect(effect))
        else {
            return Ok(pass);
        };
        let active = self.active();
        if !program.controls(point)
            || active.step.operation().is_some()
            || !active.scripts.is_empty()
            || active.cancelling
            || active.timed_out
            || active.terminal_status().is_some()
        {
            return Ok(pass);
        }
        let position = self.journal().conversation.messages.len();
        let id = fingerprint(&(&active.request_id, position, point))?;
        let event = point
            .event(effect, self.latest_message()?, &active.request_id, id)
            .map_err(DriverError::Refused)?;
        self.decision(
            &program,
            point,
            event,
            registry.contains("finish"),
            sandbox,
            output,
        )
        .await
    }

    pub(super) async fn direct_nested(
        &mut self,
        call: &crate::provider::ToolCall,
        index: usize,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
    ) -> Result<(), DriverError> {
        let Some(program) = self.program.clone().filter(|p| p.controls(Boundary::Tool)) else {
            return Ok(());
        };
        let active = self.active();
        let cursor = active.scripts.last().ok_or(core::Error::InvalidSnapshot)?;
        let event = Boundary::tool_event(
            self.latest_message()?,
            &active.request_id,
            fingerprint(&(&active.request_id, Boundary::Tool, cursor.id(), &call.id))?,
            call,
            index,
            Some((cursor.parent(), active.scripts.len())),
        );
        match self
            .decision(&program, Boundary::Tool, event, false, sandbox, output)
            .await?
        {
            Directive::Continue {} => Ok(()),
            Directive::Stop { reason } => Err(DriverError::Refused(reason)),
            _ => Err(DriverError::Incompatible),
        }
    }

    fn latest_message(&self) -> Result<bee_orchestrator::Event, DriverError> {
        let journal = self.journal();
        let messages = &journal.conversation.messages;
        Ok(session_message(
            &self.state.committed().session().0,
            messages.len(),
            messages.last().ok_or(core::Error::InvalidSnapshot)?,
            &journal.notes,
        ))
    }

    async fn decision(
        &mut self,
        program: &crate::workflow::program::Application,
        point: Boundary,
        event: bee_orchestrator::Event,
        finish_required: bool,
        sandbox: &mut Sandbox,
        output: &dyn ReplOutput,
    ) -> Result<Directive, DriverError> {
        let deadline = self.execution_deadline();
        let future = program
            .runtime
            .direct(point, event, finish_required, sandbox);
        let decision = self.wait(Box::pin(future), deadline, output).await;
        sandbox.settle().await;
        sandbox.check_cleanup().map_err(DriverError::Refused)?;
        Ok(decision??)
    }

    pub(super) fn push_note(&mut self, note: crate::transcript::HarnessNote) {
        let journal = self.journal_mut();
        journal.conversation.push(Message::User {
            text: note.text,
            attachments: vec![],
        });
        journal
            .notes
            .insert(journal.conversation.messages.len(), note.kind);
    }

    pub(super) fn turn_notes(&self) -> Vec<crate::transcript::HarnessNote> {
        let journal = self.journal();
        let messages = &journal.conversation.messages;
        let Some((&position, &kind)) = journal.notes.last_key_value() else {
            return vec![];
        };
        if messages[position..]
            .iter()
            .any(|m| matches!(m, Message::Assistant { .. }))
        {
            return vec![];
        }
        match &messages[position - 1] {
            Message::User { text, .. } => vec![crate::transcript::HarnessNote::new(kind, text)],
            _ => vec![],
        }
    }

    pub(super) fn reply_status(&self) -> EpisodeStatus {
        if self.active().turns.iter().any(|t| !t.calls.is_empty()) {
            EpisodeStatus::Completed
        } else {
            EpisodeStatus::NoToolCalls
        }
    }

    pub(super) fn scripted_reply(&mut self, text: String, output: &dyn ReplOutput) {
        let notes = self.turn_notes();
        let index = self.active().turns.len() as u32;
        self.journal_mut().conversation.push(Message::Assistant {
            text: Some(text.clone()),
            tool_calls: vec![],
            reasoning: Vec::new(),
        });
        output.assistant_delta(&text);
        output.assistant_end();
        self.active_mut().turns.push(TranscriptTurn {
            index,
            assistant_text: Some(text),
            calls: vec![],
            notes,
            duration_ms: 0,
            context_delivery: None,
        });
    }
}
