//! Workspace snapshots span an exchange. Scope refresh and notes run once per model turn.
use super::{
    lock_state, report_turn_start, Conversation, HarnessNote, Message, Model, NoteKind, ReplConfig,
    ReplOutput, Sandbox, ToolRegistry, ToolSchema,
};
use crate::snapshot::{SnapshotError, SnapshotStore, TreeSnapshot};
use std::sync::Mutex;
use tokio::task::{spawn_blocking, JoinHandle};

pub(super) struct ExchangeSnapshots<'a> {
    store: Option<&'a Mutex<SnapshotStore>>,
    capture: Option<JoinHandle<Result<TreeSnapshot, SnapshotError>>>,
    before: Option<TreeSnapshot>,
}

impl<'a> ExchangeSnapshots<'a> {
    pub(super) fn begin(config: &'a ReplConfig, conversation: &mut Conversation) -> Self {
        // Phase 3 commit (MOON-350): if the operator staged an `/undo` and did not `/redo`, sending
        // the next user prompt commits the rewind and truncates conversation history before pushing
        // the new message.
        if let Some(store_arc) = &config.snapshots {
            let committed = store_arc
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .commit_staged_undo();
            if let Ok(Some(staged)) = committed {
                conversation.messages.truncate(staged.conversation_len);
                lock_state(config).reset();
            }
        }

        let store = config.snapshots.as_deref();
        let capture = store.map(|store| {
            let handle = store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .capture_handle();
            spawn_blocking(move || handle.capture_tree())
        });
        Self {
            store,
            capture,
            before: None,
        }
    }

    pub(super) async fn before_tools(&mut self) {
        if let Some(task) = self.capture.take() {
            self.before = task.await.ok().and_then(Result::ok);
        }
    }

    pub(super) async fn finish(mut self, conversation_len: usize) {
        self.before_tools().await;
        let (Some(store), Some(before)) = (self.store, self.before) else {
            return;
        };
        let handle = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .capture_handle();
        if let Ok(Ok(after)) = spawn_blocking(move || handle.capture_tree()).await {
            let _ = store.lock().unwrap_or_else(|e| e.into_inner()).record_turn(
                conversation_len,
                &before,
                &after,
            );
        }
    }
}

pub(super) async fn start_turn(
    config: &ReplConfig,
    sandbox: &mut Sandbox,
    registry: &mut ToolRegistry,
    output: &dyn ReplOutput,
) -> Result<u32, String> {
    // The top of the model turn (024): one session-wide model-turn count, then the turn start —
    // released and expired leases narrow the scope, the MCP tools refresh if they changed.
    let next_model_turn = {
        let mut state = lock_state(config);
        let t = state.model_turns;
        state.model_turns.checked_add(1).map(|n| {
            state.model_turns = n;
            t
        })
    };
    let Some(model_turn) = next_model_turn else {
        let reason = "session turn counter exhausted";
        output.error(&format!("exchange ended: {reason}"));
        return Err(reason.into());
    };
    {
        let mut active = match config.escalation.as_ref() {
            Some(esc) => Some(esc.active.lock().await),
            None => None,
        };
        let report = crate::turn::turn_start(
            model_turn,
            config
                .escalation
                .as_ref()
                .map_or(&[], |e| e.config.hooks.as_slice()),
            active.as_deref_mut(),
            sandbox,
            registry,
            config.tool_refresh.as_ref(),
        )
        .await;
        report_turn_start(output, &report);
        // Already shown by `report_turn_start`.
        if let Some(e) = report.narrow_error {
            return Err(e);
        }
    }
    Ok(model_turn)
}

pub(super) fn turn_schemas(
    config: &ReplConfig,
    model: &dyn Model,
    registry: &mut ToolRegistry,
) -> Vec<ToolSchema> {
    // Ensure `compaction_submit` is on the Tool surface whenever cache-hot compaction is
    // active so ordinary turns and compaction turns share the exact same tool-schema prefix.
    let advertise_compaction_tool = {
        let mut state = lock_state(config);
        state
            .context_for(&config.context, model.id())
            .ok()
            .is_some_and(|ctx| ctx.config().compaction && ctx.config().cache_hot_compaction)
    };
    if advertise_compaction_tool && !registry.contains(crate::context::COMPACTION_SUBMIT_TOOL) {
        registry.insert(Box::new(crate::context::CompactionSubmitTool));
    }
    registry.schemas()
}

pub(super) fn turn_notes(
    config: &ReplConfig,
    sandbox: &Sandbox,
    conversation: &mut Conversation,
    output: &dyn ReplOutput,
) -> (Vec<HarnessNote>, Vec<HarnessNote>) {
    // Harness notes and request-local context contributors for this turn:
    // durable notes stay in `conversation`, while ephemeral reminders render as transient
    // cache-safe suffix blocks on the outbound request only.
    let mut turn_notes: Vec<HarnessNote> = Vec::new();
    let mut raw_notes: Vec<HarnessNote> = sandbox
        .turn_notes()
        .into_iter()
        .map(|note| HarnessNote::new(NoteKind::Passive, note))
        .collect();
    raw_notes.extend(std::mem::take(&mut lock_state(config).pending));
    let (durable_notes, ephemeral_notes) =
        crate::context::contributors::partition_turn_notes(conversation, raw_notes);
    for note in durable_notes {
        output.info(&note.text);
        conversation.push(Message::User {
            text: note.text.clone(),
            attachments: Vec::new(),
        });
        turn_notes.push(note);
    }

    (turn_notes, ephemeral_notes)
}
