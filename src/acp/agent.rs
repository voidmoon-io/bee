//! `bee acp`: bee as an ACP agent (026 contracts/acp-agent.md).
//!
//! The protocol crate runs every handler on one dispatch loop, and a handler that waits for a reply
//! to its own request deadlocks it (research R1). So the handlers here only forward each message to
//! [`serve`]'s loop and return. The loop and the tasks it starts do the work — building a session,
//! running an exchange, asking the client for consent — on bee's tokio runtime, sending updates and
//! requests on a clone of the connection.
//!
//! Durable prompts admit cancellation through the journal and finish cleanup before replying.
//! For ordinary sessions, `session/cancel` aborts the prompt task:
//! dropping the exchange kills the tool processes it started (`tools/exec.rs`, `ChildOwner`) and any
//! subagent scope it opened, and the conversation is put back as it was before the prompt.
//!
//! A wakeup the agent set ([`crate::wakeup`]) starts a turn of its own when it comes due and nothing
//! is running: its updates reach the client outside any `session/prompt`. A prompt that arrives
//! meanwhile waits for that turn instead of being refused, since its sender could not have known.
//! What a wakeup waits for is checked while the session is idle, as a task too; a prompt or a change of
//! model does not wait for that, it cuts the check short and bee makes it again later.
//!
//! A session offers one config option, `model` (category `model`): the models the factory lists
//! ([`ModelChoice`]). `session/set_config_option` switches it for the next prompt — never during one,
//! which it refuses — and the history is made safe for the new model the way a load makes it safe.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agent_client_protocol::v1::schema::{
    AgentCapabilities, CancelNotification, ConfigOptionUpdate, ContentBlock, ContentChunk,
    EmbeddedResourceResource, Implementation, InitializeRequest, InitializeResponse,
    LoadSessionRequest, LoadSessionResponse, McpCapabilities, McpServer, NewSessionRequest,
    NewSessionResponse, PermissionOption, PermissionOptionKind, PromptCapabilities, PromptRequest,
    PromptResponse, RequestPermissionOutcome, RequestPermissionRequest, SessionConfigOption,
    SessionConfigOptionCategory, SessionConfigSelectOption, SessionUpdate,
    SetSessionConfigOptionRequest, SetSessionConfigOptionResponse, StopReason, TextContent,
    ToolCall as AcpToolCall, ToolCallContent, ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use agent_client_protocol::v1::ConnectionTo;
use agent_client_protocol::{Agent, ByteStreams, Client, Error as AcpError};
use tokio::sync::mpsc;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use super::output::{agent_text, kind_of, AcpOutput, ConnectionSink, UpdateSink};
use super::{ClientMcpServer, ModelChoice, OpenSession, OpenedSession, SessionFactory};
use crate::context::{ContextInputs, ContextManager};
use crate::operator::{
    ChannelConsent, ConsentReceiver, Decision, NullOutput, Operator, QuestionAnswer,
    QuestionChannel, QuestionOutcome, QuestionReceiver,
};
use crate::provider::{Conversation, Message, Model};
use crate::repl::{ExchangeOutcome, ReplConfig, SteeringQueue};
use crate::safe_text::safe_line;
use crate::session::history::{
    check_compatibility, generate_session_id, sanitize_for_model, validate_session_id,
    workdir_matches, HistoryError, SessionContext, SessionRecord, SessionStore,
};
use crate::session::Session;
use crate::wakeup::Wakeups;

/// The id of the session config option that picks the model.
pub const MODEL_CONFIG_ID: &str = "model";

/// A response, sent whenever the work behind it ends.
type Reply<T> = Box<dyn FnOnce(Result<T, AcpError>) + Send>;

enum Msg {
    New(NewSessionRequest, Reply<NewSessionResponse>),
    Opened {
        id: String,
        cwd: PathBuf,
        opened: Result<Box<OpenedSession>, String>,
        reply: Reply<NewSessionResponse>,
    },
    Load(LoadSessionRequest, Reply<LoadSessionResponse>),
    Loaded {
        id: String,
        record: Option<Box<SessionRecord>>,
        opened: Result<Box<OpenedSession>, String>,
        reply: Reply<LoadSessionResponse>,
    },
    Prompt(PromptRequest, Reply<PromptResponse>),
    Cancel(CancelNotification),
    SetConfig(
        SetSessionConfigOptionRequest,
        Reply<SetSessionConfigOptionResponse>,
    ),
    /// A wakeup of the session is due, or may be: its watcher waits to be told to look again.
    Due(String),
    /// The session's running turn ended.
    Idle(String),
}

/// A model the session may switch to, built.
struct Choice {
    id: String,
    name: String,
    description: Option<String>,
    model: Arc<dyn Model>,
    context: ContextInputs,
}

/// One session between prompts: what an exchange borrows.
struct Live {
    session: Session,
    /// The selected model: `models[selected]`'s.
    model: Arc<dyn Model>,
    config: ReplConfig,
    models: Vec<Choice>,
    selected: usize,
    conversation: Conversation,
    steering: SteeringQueue,
    /// The conversation's length when the running prompt began, so a cancel can put it back.
    turn_start: usize,
    /// Backing continuity record persisted after each completed prompt (conversation history only).
    record: Option<SessionRecord>,
}

struct Slot {
    #[cfg(feature = "durable-sessions")]
    durable: Option<Arc<crate::session::driver::Session>>,
    live: Arc<tokio::sync::Mutex<Live>>,
    running: Mutex<Option<Running>>,
    /// The prompt that arrived while a wakeup's turn ran. It goes next.
    waiting: Mutex<Option<(PromptRequest, Reply<PromptResponse>)>>,
    wakeups: Option<Arc<Wakeups>>,
    /// Tells the session's watcher that the due wakeup was dealt with.
    rearm: tokio::sync::Notify,
}

struct Running {
    #[cfg(feature = "durable-sessions")]
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    handle: tokio::task::AbortHandle,
    work: Work,
}

/// What a session is busy with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    Prompt,
    Wakeup,
    /// Checking what its wakeups wait for. A prompt does not wait for it.
    Checks,
}

impl Slot {
    fn new(live: Live) -> Arc<Slot> {
        Arc::new(Slot {
            #[cfg(feature = "durable-sessions")]
            durable: live.config.durable.clone(),
            wakeups: live.config.wakeups.clone(),
            live: Arc::new(tokio::sync::Mutex::new(live)),
            running: Mutex::new(None),
            waiting: Mutex::new(None),
            rearm: tokio::sync::Notify::new(),
        })
    }
}

/// Report each time one of the session's wakeups is due. It holds the slot weakly, so it does not keep
/// a closed session alive.
fn watch_wakeups(slot: &Arc<Slot>, id: String, tx: mpsc::UnboundedSender<Msg>) {
    let Some(wakeups) = slot.wakeups.clone() else {
        return;
    };
    let slot = Arc::downgrade(slot);
    tokio::spawn(async move {
        loop {
            wakeups.due().await;
            let Some(slot) = slot.upgrade() else { return };
            if tx.send(Msg::Due(id.clone())).is_err() {
                return;
            }
            slot.rearm.notified().await;
        }
    });
}

/// Serve ACP on `input`/`output` until the client closes it, then shut every session down. A session
/// whose scope will not empty is returned as an error, never swallowed.
pub async fn serve<R, W>(
    input: R,
    output: W,
    factory: Arc<dyn SessionFactory>,
    max_sessions: usize,
) -> Result<(), String>
where
    R: tokio::io::AsyncRead + Send + Unpin + 'static,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let store = if factory.durable_session_id().is_some() {
        None
    } else {
        SessionStore::default_location()
    };
    serve_with_store(input, output, factory, max_sessions, store).await
}

/// Like [`serve`], using an explicit [`SessionStore`] for session continuity records (`None`
/// disables persistence).
pub async fn serve_with_store<R, W>(
    input: R,
    output: W,
    factory: Arc<dyn SessionFactory>,
    max_sessions: usize,
    store: Option<SessionStore>,
) -> Result<(), String>
where
    R: tokio::io::AsyncRead + Send + Unpin + 'static,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel::<Msg>();
    let (t_new, t_load, t_prompt, t_cancel, t_config, t_loop) = (
        tx.clone(),
        tx.clone(),
        tx.clone(),
        tx.clone(),
        tx.clone(),
        tx,
    );
    let transport = ByteStreams::new(output.compat_write(), input.compat());
    Agent
        .v1()
        .name("bee")
        .on_receive_request(
            async move |req: InitializeRequest, responder, _cx| {
                responder.respond(initialize_response(&req))
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: NewSessionRequest, responder, _cx| {
                let reply: Reply<NewSessionResponse> = Box::new(move |r| {
                    let _ = responder.respond_with_result(r);
                });
                let _ = t_new.send(Msg::New(req, reply));
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: LoadSessionRequest, responder, _cx| {
                let reply: Reply<LoadSessionResponse> = Box::new(move |r| {
                    let _ = responder.respond_with_result(r);
                });
                let _ = t_load.send(Msg::Load(req, reply));
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: PromptRequest, responder, _cx| {
                let reply: Reply<PromptResponse> = Box::new(move |r| {
                    let _ = responder.respond_with_result(r);
                });
                let _ = t_prompt.send(Msg::Prompt(req, reply));
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: SetSessionConfigOptionRequest, responder, _cx| {
                let reply: Reply<SetSessionConfigOptionResponse> = Box::new(move |r| {
                    let _ = responder.respond_with_result(r);
                });
                let _ = t_config.send(Msg::SetConfig(req, reply));
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |n: CancelNotification, _cx| {
                let _ = t_cancel.send(Msg::Cancel(n));
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(transport, async move |cx: ConnectionTo<Client>| {
            Ok(run(cx, rx, t_loop, factory, max_sessions, store).await)
        })
        .await
        .map_err(|e| format!("acp connection: {e}"))?
}

/// The advertised capabilities (contracts/acp-agent.md, "initialize"). bee speaks only version 1,
/// whatever the client asked for, and offers no sign-in: its model comes from its own configuration.
pub fn initialize_response(_req: &InitializeRequest) -> InitializeResponse {
    InitializeResponse::new(agent_client_protocol::schema::ProtocolVersion::V1)
        .agent_capabilities(
            AgentCapabilities::new()
                .load_session(true)
                .prompt_capabilities(
                    PromptCapabilities::new()
                        .image(true)
                        .audio(false)
                        .embedded_context(true),
                )
                .mcp_capabilities(McpCapabilities::new().http(false).sse(false)),
        )
        .agent_info(Implementation::new("bee", env!("CARGO_PKG_VERSION")))
}

async fn run(
    cx: ConnectionTo<Client>,
    mut rx: mpsc::UnboundedReceiver<Msg>,
    tx: mpsc::UnboundedSender<Msg>,
    factory: Arc<dyn SessionFactory>,
    max_sessions: usize,
    store: Option<SessionStore>,
) -> Result<(), String> {
    let mut sessions: HashMap<String, Arc<Slot>> = HashMap::new();
    let mut opening: HashSet<String> = HashSet::new();
    loop {
        let msg = tokio::select! {
            m = rx.recv() => match m { Some(m) => m, None => break },
            _ = cx.incoming_closed() => break,
        };
        match msg {
            Msg::New(req, reply) => {
                if factory.durable_session_id().is_some() {
                    reply(Err(AcpError::invalid_params()
                        .data("use session/load for the bound durable session")));
                    continue;
                }
                if sessions.len() + opening.len() >= max_sessions {
                    reply(Err(AcpError::internal_error().data(format!(
                        "this bee serves at most {max_sessions} sessions at once ([acp] max_sessions)"
                    ))));
                    continue;
                }
                if let Err(why) = check_cwd(&req.cwd) {
                    reply(Err(AcpError::invalid_params().data(why)));
                    continue;
                }
                let (client_mcp, mut notices) = client_mcp(&req.mcp_servers);
                let id = generate_session_id("acp");
                let cwd = req.cwd;
                let (consent, consent_rx) = ChannelConsent::new();
                let (questions, question_rx) = QuestionChannel::new();
                tokio::spawn(answer_consent(cx.clone(), id.clone(), consent_rx));
                tokio::spawn(answer_questions(cx.clone(), id.clone(), question_rx));
                let operator =
                    Operator::interactive(consent, Arc::new(NullOutput)).with_questions(questions);
                let request = OpenSession {
                    id: id.clone(),
                    cwd: cwd.clone(),
                    operator,
                    client_mcp,
                };
                opening.insert(id.clone());
                let (factory, tx) = (factory.clone(), tx.clone());
                tokio::spawn(async move {
                    let opened = factory.open(request).await.map(|mut o| {
                        o.notices.append(&mut notices);
                        Box::new(o)
                    });
                    let _ = tx.send(Msg::Opened {
                        id,
                        cwd,
                        opened,
                        reply,
                    });
                });
            }
            Msg::Opened {
                id,
                cwd,
                opened,
                reply,
            } => {
                opening.remove(&id);
                match opened {
                    Err(why) => reply(Err(AcpError::internal_error().data(why))),
                    Ok(mut opened) => {
                        let notices = std::mem::take(&mut opened.notices);
                        let mut live = Live::new(*opened);
                        let ctx = live.context();
                        live.record = store
                            .as_ref()
                            .map(|_| SessionRecord::new(id.clone(), &cwd, &ctx));
                        let options = vec![model_option(&live)];
                        let slot = Slot::new(live);
                        sessions.insert(id.clone(), slot.clone());
                        reply(Ok(
                            NewSessionResponse::new(id.clone()).config_options(options)
                        ));
                        watch_wakeups(&slot, id.clone(), tx.clone());
                        let sink = ConnectionSink {
                            cx: cx.clone(),
                            session_id: id,
                        };
                        for n in notices {
                            sink.send(agent_text(&format!("bee: {n}\n")));
                        }
                    }
                }
            }
            Msg::Load(req, reply) => {
                if sessions.len() + opening.len() >= max_sessions {
                    reply(Err(AcpError::internal_error().data(format!(
                        "this bee serves at most {max_sessions} sessions at once ([acp] max_sessions)"
                    ))));
                    continue;
                }
                if let Err(why) = check_cwd(&req.cwd) {
                    reply(Err(AcpError::invalid_params().data(why)));
                    continue;
                }
                let id = req.session_id.to_string();
                if factory.durable_session_id().is_none() {
                    if let Err(e) = validate_session_id(&id) {
                        reply(Err(AcpError::invalid_params().data(e.to_string())));
                        continue;
                    }
                }
                if sessions.contains_key(&id) || opening.contains(&id) {
                    reply(Err(
                        AcpError::invalid_params().data(format!("session {id} is already open"))
                    ));
                    continue;
                }
                let record = if let Some(bound) = factory.durable_session_id() {
                    if bound != id || !req.mcp_servers.is_empty() {
                        reply(Err(AcpError::invalid_params().data(
                            "expected the bound durable session without client MCP servers",
                        )));
                        continue;
                    }
                    None
                } else {
                    let Some(store) = store.as_ref() else {
                        reply(Err(
                            AcpError::internal_error().data("session storage is unavailable")
                        ));
                        continue;
                    };
                    let record = match store.load(&id) {
                        Ok(rec) => rec,
                        Err(HistoryError::NotFound { .. }) => {
                            reply(Err(
                                AcpError::invalid_params().data(format!("unknown session {id}"))
                            ));
                            continue;
                        }
                        Err(e) => {
                            reply(Err(AcpError::invalid_params()
                                .data(format!("cannot load session {id}: {e}"))));
                            continue;
                        }
                    };
                    if !workdir_matches(&record.workdir, &req.cwd) {
                        reply(Err(AcpError::invalid_params().data(format!(
                            "session {id} belongs to {}, not {}",
                            record.workdir,
                            req.cwd.display()
                        ))));
                        continue;
                    }
                    Some(Box::new(record))
                };
                let (client_mcp, mut notices) = client_mcp(&req.mcp_servers);
                let (consent, consent_rx) = ChannelConsent::new();
                let (questions, question_rx) = QuestionChannel::new();
                tokio::spawn(answer_consent(cx.clone(), id.clone(), consent_rx));
                tokio::spawn(answer_questions(cx.clone(), id.clone(), question_rx));
                let operator =
                    Operator::interactive(consent, Arc::new(NullOutput)).with_questions(questions);
                let request = OpenSession {
                    id: id.clone(),
                    cwd: req.cwd,
                    operator,
                    client_mcp,
                };
                opening.insert(id.clone());
                let (factory, tx) = (factory.clone(), tx.clone());
                tokio::spawn(async move {
                    let opened = factory.open(request).await.map(|mut o| {
                        o.notices.append(&mut notices);
                        Box::new(o)
                    });
                    let _ = tx.send(Msg::Loaded {
                        id,
                        record,
                        opened,
                        reply,
                    });
                });
            }
            Msg::Loaded {
                id,
                record,
                opened,
                reply,
            } => {
                opening.remove(&id);
                match opened {
                    Err(why) => reply(Err(AcpError::internal_error().data(why))),
                    Ok(mut opened) => {
                        let mut notices = std::mem::take(&mut opened.notices);
                        let mut live = Live::new(*opened);
                        // Replay the restored conversation history as `session/update` notifications
                        // BEFORE responding to `session/load`, as required by ACP v1.
                        let sink = ConnectionSink {
                            cx: cx.clone(),
                            session_id: id.clone(),
                        };
                        if let Some(record) = record {
                            live.restore_record(*record, &mut notices);
                        } else if let Err(error) = live.restore_durable().await {
                            if let Err(cleanup) = live.shutdown().await {
                                reply(Err(AcpError::internal_error()
                                    .data(format!("{error}. Cleanup failed: {cleanup}"))));
                                continue;
                            }
                            reply(Err(AcpError::invalid_params().data(error)));
                            continue;
                        }
                        replay_history(&live.conversation.messages, &sink);
                        let options = vec![model_option(&live)];
                        let slot = Slot::new(live);
                        sessions.insert(id.clone(), slot.clone());
                        reply(Ok(LoadSessionResponse::new().config_options(options)));
                        watch_wakeups(&slot, id, tx.clone());
                        for n in notices {
                            sink.send(agent_text(&format!("bee: {n}\n")));
                        }
                    }
                }
            }
            Msg::Prompt(req, reply) => {
                let id = req.session_id.to_string();
                let Some(slot) = sessions.get(&id).cloned() else {
                    reply(Err(
                        AcpError::invalid_params().data(format!("unknown session {id}"))
                    ));
                    continue;
                };
                start_prompt(&slot, &cx, &tx, id, req, store.clone(), reply);
            }
            Msg::Due(id) => {
                if let Some(slot) = sessions.get(&id) {
                    run_due(slot, &cx, &tx, id, store.clone());
                }
            }
            Msg::Idle(id) => {
                let Some(slot) = sessions.get(&id).cloned() else {
                    continue;
                };
                let waiting = slot.waiting.lock().expect("waiting").take();
                match waiting {
                    Some((req, reply)) => {
                        start_prompt(&slot, &cx, &tx, id, req, store.clone(), reply);
                    }
                    None => run_due(&slot, &cx, &tx, id, store.clone()),
                }
            }
            Msg::SetConfig(req, reply) => {
                let id = req.session_id.to_string();
                let Some(slot) = sessions.get(&id).cloned() else {
                    reply(Err(
                        AcpError::invalid_params().data(format!("unknown session {id}"))
                    ));
                    continue;
                };
                if stop_checks(&slot) {
                    drop(slot.live.lock().await);
                }
                match set_config(&slot, &req, store.as_ref()) {
                    Err(why) => reply(Err(AcpError::invalid_params().data(why))),
                    Ok(set) => {
                        reply(Ok(SetSessionConfigOptionResponse::new(set.options.clone())));
                        let sink = ConnectionSink {
                            cx: cx.clone(),
                            session_id: id,
                        };
                        if set.changed {
                            sink.send(SessionUpdate::ConfigOptionUpdate(ConfigOptionUpdate::new(
                                set.options,
                            )));
                        }
                        for n in set.notices {
                            sink.send(agent_text(&format!("bee: {n}\n")));
                        }
                    }
                }
            }
            Msg::Cancel(n) => {
                if let Some(slot) = sessions.get(&n.session_id.to_string()) {
                    if let Some((_, reply)) = slot.waiting.lock().expect("waiting").take() {
                        reply(Ok(PromptResponse::new(StopReason::Cancelled)));
                    }
                    #[cfg(feature = "durable-sessions")]
                    if slot.durable.is_some() {
                        if let Some(cancel) = slot
                            .running
                            .lock()
                            .expect("running")
                            .as_mut()
                            .and_then(|r| r.cancel.take())
                        {
                            let _ = cancel.send(());
                        }
                        continue;
                    }
                    if let Some(r) = slot.running.lock().expect("running").take() {
                        r.handle.abort();
                    }
                }
            }
        }
    }
    shutdown(sessions).await
}

impl Live {
    async fn shutdown(&mut self) -> Result<(), String> {
        // Release the MCP refresh source before teardown, retaining journal ownership.
        #[cfg(feature = "durable-sessions")]
        let _journal_guard = self.config.durable.take();
        self.config = ReplConfig::default();
        self.session.shutdown().await
    }

    fn restore_record(&mut self, mut record: SessionRecord, notices: &mut Vec<String>) {
        // The session goes on with the model it was saved with, when it is offered.
        if let Some(idx) = self.saved_choice(&record.model_id) {
            match self.switch(idx) {
                Ok(n) => notices.extend(n),
                Err(e) => notices.push(format!(
                    "session notice: model '{}' not restored: {e}",
                    self.models[idx].id
                )),
            }
        }
        let ctx = self.context();
        let compat = check_compatibility(&record, &ctx);
        notices.extend(compat.notices());
        let mut messages = std::mem::take(&mut record.messages);
        let stripped = sanitize_for_model(&mut messages, &record.model_id, self.model.id());
        if stripped > 0 {
            notices.push(format!(
                "session notice: stripped {stripped} foreign-provider reasoning block(s) for replay"
            ));
        }
        record.messages = messages.clone();

        if let Some(snapshot) = record.compaction.clone() {
            let restored = {
                let mut state = crate::repl::lock_state(&self.config);
                state
                    .context_for(&self.config.context, self.model.id())
                    .map_err(|e| e.to_string())
                    .and_then(|c| c.restore_compaction(snapshot, &messages))
            };
            if let Err(e) = restored {
                notices.push(format!(
                    "session notice: compaction state not restored ({e}); earlier \
                     summaries will compact as ordinary turns"
                ));
            }
        }
        self.conversation.messages = messages;
        self.record = Some(record);
    }

    async fn restore_durable(&mut self) -> Result<(), String> {
        #[cfg(feature = "durable-sessions")]
        if let Some(session) = &self.config.durable {
            if let Some(saved) = session
                .restore(
                    &self.config,
                    self.model.as_ref(),
                    &self.session.registry,
                    &self.session.sandbox,
                )
                .await
                .map_err(|e| e.to_string())?
            {
                self.conversation = saved;
            }
            return Ok(());
        }
        Err("missing durable session".into())
    }

    /// A session with an empty conversation, its starting model selected.
    fn new(opened: OpenedSession) -> Live {
        let OpenedSession {
            session,
            model,
            config,
            models,
            ..
        } = opened;
        let model: Arc<dyn Model> = Arc::from(model);
        let mut selected = None;
        let mut choices = Vec::with_capacity(models.len() + 1);
        for c in models {
            let ModelChoice {
                id,
                name,
                description,
                model: own,
                context,
            } = c;
            if own.is_none() && selected.is_none() {
                selected = Some(choices.len());
            }
            choices.push(Choice {
                id,
                name,
                description,
                model: own.unwrap_or_else(|| model.clone()),
                context,
            });
        }
        let selected = selected.unwrap_or_else(|| {
            choices.insert(
                0,
                Choice {
                    id: model.id().to_string(),
                    name: model.id().to_string(),
                    description: None,
                    model: model.clone(),
                    context: config.context,
                },
            );
            0
        });
        let system = crate::repl::effective_system_prompt(&config.system_prompt, &session.registry);
        Live {
            session,
            model,
            config,
            models: choices,
            selected,
            conversation: Conversation {
                system,
                messages: Vec::new(),
            },
            steering: Default::default(),
            turn_start: 0,
            record: None,
        }
    }

    /// The session's configuration fingerprint, as a record stores it.
    fn context(&self) -> SessionContext {
        SessionContext::new(
            self.model.id(),
            &self.conversation.system,
            self.session.registry.schemas().into_iter().map(|s| s.name),
        )
    }

    /// The offered model a record saved under `model_id` was using, when it is not the selected one.
    fn saved_choice(&self, model_id: &str) -> Option<usize> {
        if self.model.id() == model_id {
            return None;
        }
        self.models.iter().position(|c| c.model.id() == model_id)
    }

    /// Select `models[idx]` for the next prompt: the context budget is recomputed for its window, and
    /// reasoning blocks another provider signed are stripped from the history (as a load does). On
    /// an error nothing changes. Returns the lines the client should see.
    fn switch(&mut self, idx: usize) -> Result<Vec<String>, String> {
        let choice = &self.models[idx];
        let (from, to) = (self.model.id().to_string(), choice.model.id().to_string());
        let mut notices = Vec::new();
        {
            let mut state = self.config.state.lock().unwrap_or_else(|e| e.into_inner());
            let notice = match state.context.as_mut() {
                Some(ctx) => ctx.retarget(&choice.context, &to),
                None => ContextManager::for_session(&choice.context, None, &to).map(|(_, n)| n),
            }
            .map_err(|e| format!("invalid [context] for {to}: {e}"))?;
            notices.extend(notice);
        }
        self.config.context = choice.context;
        self.model = choice.model.clone();
        self.selected = idx;
        let stripped = sanitize_for_model(&mut self.conversation.messages, &from, &to);
        if stripped > 0 {
            notices.push(format!(
                "session notice: stripped {stripped} foreign-provider reasoning block(s) for {to}"
            ));
        }
        Ok(notices)
    }
}

/// The session's `model` option: every offered model, the selected one current.
fn model_option(live: &Live) -> SessionConfigOption {
    let options: Vec<SessionConfigSelectOption> = live
        .models
        .iter()
        .map(|c| {
            SessionConfigSelectOption::new(c.id.clone(), c.name.clone())
                .description(c.description.clone())
        })
        .collect();
    SessionConfigOption::select(
        MODEL_CONFIG_ID,
        "Model",
        live.models[live.selected].id.clone(),
        options,
    )
    .category(SessionConfigOptionCategory::Model)
    .description("The model this session's next prompt goes to")
}

/// What a `session/set_config_option` did.
struct ConfigSet {
    options: Vec<SessionConfigOption>,
    notices: Vec<String>,
    changed: bool,
}

/// Apply `session/set_config_option`. Only `model` exists; its value must be one the session offers,
/// and it is refused while a prompt runs (the client sets it again once the prompt ends). A switch is
/// saved with the session at once, so a load continues on it.
fn set_config(
    slot: &Slot,
    req: &SetSessionConfigOptionRequest,
    store: Option<&SessionStore>,
) -> Result<ConfigSet, String> {
    if &*req.config_id.0 != MODEL_CONFIG_ID {
        return Err(format!(
            "unknown config option '{}': this session has only '{MODEL_CONFIG_ID}'",
            safe_line(&req.config_id.0)
        ));
    }
    let Some(value) = req.value.as_value_id() else {
        return Err(format!("'{MODEL_CONFIG_ID}' takes a model id"));
    };
    let busy = || "a prompt is running in this session; change the model once it ends".to_string();
    let running = slot
        .running
        .lock()
        .map_err(|_| "session running lock poisoned".to_string())?;
    if running.is_some() {
        return Err(busy());
    }
    let Ok(mut live) = slot.live.try_lock() else {
        return Err(busy());
    };
    drop(running);
    let Some(idx) = live.models.iter().position(|c| *c.id == *value.0) else {
        let offered: Vec<&str> = live.models.iter().map(|c| c.id.as_str()).collect();
        return Err(format!(
            "unknown model '{}': this session offers {}",
            safe_line(&value.0),
            offered.join(", ")
        ));
    };
    if idx == live.selected {
        return Ok(ConfigSet {
            options: vec![model_option(&live)],
            notices: Vec::new(),
            changed: false,
        });
    }
    let mut notices = live.switch(idx)?;
    if let Some(store) = store {
        let ctx = live.context();
        let messages = live.conversation.messages.clone();
        let compaction = crate::repl::compaction_snapshot(&live.config, &messages);
        if let Some(rec) = live.record.as_mut() {
            rec.update_with_compaction(messages, compaction, &ctx);
            if let Err(e) = store.save(rec) {
                notices.push(format!("session record: {e}"));
            }
        }
    }
    Ok(ConfigSet {
        options: vec![model_option(&live)],
        notices,
        changed: true,
    })
}

/// Answer a `session/prompt`: run it now, or after the wakeup's turn it arrived during. A second
/// prompt while the client's own is running or waiting is refused.
fn start_prompt(
    slot: &Arc<Slot>,
    cx: &ConnectionTo<Client>,
    tx: &mpsc::UnboundedSender<Msg>,
    id: String,
    req: PromptRequest,
    store: Option<SessionStore>,
    reply: Reply<PromptResponse>,
) {
    let (text, attachments) = match prompt_parts(&req.prompt) {
        Ok(p) => p,
        Err(why) => {
            reply(Err(AcpError::invalid_params().data(why)));
            return;
        }
    };
    #[cfg(feature = "durable-sessions")]
    let text = if let Some(session) = &slot.durable {
        if !attachments.is_empty() {
            reply(Err(
                AcpError::invalid_params().data("durable prompts require text")
            ));
            return;
        }
        if text == "/resume" {
            if session.resume_target().is_none() {
                reply(Err(AcpError::invalid_params().data("no request to resume")));
                return;
            }
            String::new()
        } else {
            text
        }
    } else {
        text
    };
    stop_checks(slot);
    let busy = (slot.running.lock().expect("running").as_ref()).map(|r| r.work);
    let mut waiting = slot.waiting.lock().expect("waiting");
    match busy {
        Some(Work::Wakeup) if waiting.is_none() => *waiting = Some((req, reply)),
        Some(_) => reply(Err(
            AcpError::invalid_params().data("a prompt is already running in this session")
        )),
        None => {
            drop(waiting);
            run_turn(
                slot,
                cx,
                tx,
                id,
                (text, attachments),
                store,
                Work::Prompt,
                reply,
            );
        }
    }
}

/// Run the session's due wakeup as a turn of its own, if one is due and nothing is running. While
/// something is, the end of that turn looks again.
fn run_due(
    slot: &Arc<Slot>,
    cx: &ConnectionTo<Client>,
    tx: &mpsc::UnboundedSender<Msg>,
    id: String,
    store: Option<SessionStore>,
) {
    if slot.running.lock().expect("running").is_some() {
        return;
    }
    let Some(wakeups) = &slot.wakeups else { return };
    if let Some(fired) = wakeups.take_due() {
        let sink = ConnectionSink {
            cx: cx.clone(),
            session_id: id.clone(),
        };
        sink.send(agent_text(&format!("bee: {}\n\n", fired.notice)));
        let turn = (fired.prompt, Vec::new());
        run_turn(
            slot,
            cx,
            tx,
            id,
            turn,
            store,
            Work::Wakeup,
            Box::new(|_| {}),
        );
    } else {
        run_checks(slot, wakeups, cx, tx, id);
    }
    slot.rearm.notify_one();
}

/// Make a running check give way; it is due again when the session is next idle. Returns whether there
/// was one. It lets go of the session a moment later, when its task is dropped.
fn stop_checks(slot: &Slot) -> bool {
    let mut running = slot.running.lock().expect("running");
    let checks = running.take_if(|r| r.work == Work::Checks);
    if let Some(checks) = &checks {
        checks.handle.abort();
    }
    checks.is_some()
}

/// Check what the idle session's wakeups wait for, if any check is due, as a task of its own.
fn run_checks(
    slot: &Arc<Slot>,
    wakeups: &Arc<Wakeups>,
    cx: &ConnectionTo<Client>,
    tx: &mpsc::UnboundedSender<Msg>,
    id: String,
) {
    if wakeups.take_checks().is_empty() {
        return;
    }
    let mut running = slot.running.lock().expect("running");
    let (live, wakeups) = (slot.live.clone(), wakeups.clone());
    let sink = ConnectionSink {
        cx: cx.clone(),
        session_id: id.clone(),
    };
    let checks = tokio::spawn(async move {
        let mut live = live.lock_owned().await;
        let Live {
            session, config, ..
        } = &mut *live;
        let (registry, sandbox) = (&mut session.registry, &mut session.sandbox);
        for problem in crate::wakeup::check::run_checks(&wakeups, registry, sandbox, config).await {
            sink.send(agent_text(&format!("bee: {problem}\n")));
        }
    });
    *running = Some(Running {
        #[cfg(feature = "durable-sessions")]
        cancel: None,
        handle: checks.abort_handle(),
        work: Work::Checks,
    });
    drop(running);
    let (slot, tx) = (slot.clone(), tx.clone());
    tokio::spawn(async move {
        let this = checks.id();
        let _ = checks.await;
        // Whatever cut the checks short may have taken their place.
        let _ = (slot.running.lock().expect("running")).take_if(|r| r.handle.id() == this);
        let _ = tx.send(Msg::Idle(id));
    });
}

/// Run one turn of an idle session as its own task, and report [`Msg::Idle`] when it ends.
#[allow(clippy::too_many_arguments)]
fn run_turn(
    slot: &Arc<Slot>,
    cx: &ConnectionTo<Client>,
    tx: &mpsc::UnboundedSender<Msg>,
    id: String,
    (text, attachments): (String, Vec<crate::provider::Attachment>),
    store: Option<SessionStore>,
    work: Work,
    reply: Reply<PromptResponse>,
) {
    let mut running = slot.running.lock().expect("running");
    let live = slot.live.clone();
    let (cx, tx, ended) = (cx.clone(), tx.clone(), id.clone());
    #[cfg(feature = "durable-sessions")]
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let exchange = tokio::spawn(async move {
        let mut guard = live.lock_owned().await;
        let Live {
            session,
            model,
            config,
            conversation,
            steering,
            turn_start,
            record,
            ..
        } = &mut *guard;
        *turn_start = conversation.messages.len();
        crate::wakeup::check::settle(&mut session.sandbox).await;
        let output = AcpOutput::new(ConnectionSink {
            cx: cx.clone(),
            session_id: id.clone(),
        });
        let result = {
            let turn = crate::repl::run_exchange_with_attachments(
                &text,
                attachments,
                model.as_ref(),
                conversation,
                &mut session.registry,
                &mut session.sandbox,
                config,
                &output,
                steering,
                None,
            );
            #[cfg(feature = "durable-sessions")]
            let outcome = if let Some(durable) = &config.durable {
                tokio::pin!(turn);
                tokio::select! {
                    biased;
                    r = &mut turn => r,
                    Ok(()) = cancelled => {
                        tokio::select! {
                            sent = durable.cancel_prompt() => {
                                if let Err(error) = sent {
                                    ConnectionSink { cx: cx.clone(), session_id: id.clone() }
                                        .send(agent_text(&format!("bee: cancellation failed: {error}\n")));
                                }
                                turn.await
                            }
                            r = &mut turn => r,
                        }
                    }
                }
            } else {
                turn.await
            };
            #[cfg(not(feature = "durable-sessions"))]
            let outcome = turn.await;
            outcome
        };
        if let (Some(store), Some(rec)) = (store.as_ref(), record.as_mut()) {
            let ctx = SessionContext::new(
                model.id(),
                &conversation.system,
                session.registry.schemas().into_iter().map(|s| s.name),
            );
            rec.update_with_compaction(
                conversation.messages.clone(),
                crate::repl::compaction_snapshot(config, &conversation.messages),
                &ctx,
            );
            if let Err(e) = store.save(rec) {
                let sink = ConnectionSink { cx, session_id: id };
                sink.send(agent_text(&format!("bee: session record: {e}\n")));
            }
        }
        // An enqueued cancel can lose to a completed turn. Report the committed result.
        stop_reason(&result.outcome)
    });
    *running = Some(Running {
        #[cfg(feature = "durable-sessions")]
        cancel: Some(cancel),
        handle: exchange.abort_handle(),
        work,
    });
    drop(running);
    let slot = slot.clone();
    tokio::spawn(async move {
        let this = exchange.id();
        let result = exchange.await;
        slot.running
            .lock()
            .expect("running")
            .take_if(|r| r.handle.id() == this);
        match result {
            Ok(reason) => reply(Ok(PromptResponse::new(reason))),
            Err(e) if e.is_cancelled() => {
                // The exchange is gone; the conversation goes back to before the prompt, so no
                // half-finished call reaches the next request.
                let mut live = slot.live.lock().await;
                let start = live.turn_start;
                live.conversation.messages.truncate(start);
                reply(Ok(PromptResponse::new(StopReason::Cancelled)));
            }
            Err(e) => reply(Err(
                AcpError::internal_error().data(format!("prompt failed: {e}"))
            )),
        }
        let _ = tx.send(Msg::Idle(ended));
    });
}

/// Replay a stored conversation to an ACP client as `session/update` notifications (used by
/// `session/load` before answering the request).
pub fn replay_history(messages: &[Message], sink: &dyn UpdateSink) {
    for msg in messages {
        match msg {
            Message::User { text, .. } => {
                sink.send(SessionUpdate::UserMessageChunk(ContentChunk::new(
                    ContentBlock::Text(TextContent::new(text.clone())),
                )));
            }
            Message::Assistant {
                text,
                tool_calls,
                reasoning,
            } => {
                for block in reasoning {
                    if let Some(t) = &block.text {
                        if !t.is_empty() {
                            sink.send(SessionUpdate::AgentThoughtChunk(ContentChunk::new(
                                ContentBlock::Text(TextContent::new(t.clone())),
                            )));
                        }
                    }
                }
                if let Some(t) = text {
                    if !t.is_empty() {
                        sink.send(agent_text(t));
                    }
                }
                for tc in tool_calls {
                    sink.send(SessionUpdate::ToolCall(
                        AcpToolCall::new(tc.id.clone(), replay_tool_title(&tc.name, &tc.arguments))
                            .kind(kind_of(&tc.name))
                            .status(ToolCallStatus::InProgress)
                            .raw_input(tc.arguments.clone()),
                    ));
                }
            }
            Message::ToolResult {
                call_id,
                content,
                is_error,
                ..
            } => {
                let text: String = content
                    .lines()
                    .map(safe_line)
                    .collect::<Vec<_>>()
                    .join("\n");
                let status = if *is_error {
                    ToolCallStatus::Failed
                } else {
                    ToolCallStatus::Completed
                };
                let content_blocks: Vec<ToolCallContent> =
                    vec![ContentBlock::Text(TextContent::new(text)).into()];
                sink.send(SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(
                    call_id.clone(),
                    ToolCallUpdateFields::new()
                        .status(status)
                        .content(content_blocks),
                )));
            }
        }
    }
}

/// Single-line title for a replayed tool call, sanitized against control characters.
fn replay_tool_title(name: &str, arguments: &serde_json::Value) -> String {
    const MAX: usize = 80;
    let args = match arguments {
        serde_json::Value::Object(m) if m.is_empty() => String::new(),
        serde_json::Value::Object(m) => m
            .iter()
            .map(|(k, v)| match v {
                serde_json::Value::String(s) => format!("{k}={s}"),
                other => format!("{k}={other}"),
            })
            .collect::<Vec<_>>()
            .join(" "),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    };
    let mut t = safe_line(&format!("{name} {args}")).trim().to_string();
    if t.chars().count() > MAX {
        t = t.chars().take(MAX - 1).collect::<String>() + "…";
    }
    t
}

/// How an exchange ended, as a stop reason (contracts/acp-agent.md). Errors end the turn normally:
/// the exchange has already said what went wrong through the session's output.
pub fn stop_reason(outcome: &ExchangeOutcome) -> StopReason {
    match outcome {
        ExchangeOutcome::Cancelled => StopReason::Cancelled,
        ExchangeOutcome::BudgetExhausted => StopReason::MaxTurnRequests,
        ExchangeOutcome::ContextExhausted(_) => StopReason::MaxTokens,
        _ => StopReason::EndTurn,
    }
}

/// Extract the text and validated multimodal attachments (PNG/JPEG/GIF/WebP images and PDF blobs,
/// verified strictly by magic bytes and bounded to [`crate::provider::media::MAX_MEDIA_BYTES`])
/// from an ACP prompt's content blocks. Audio and unrecognized binary resources are refused.
pub fn prompt_parts(
    blocks: &[ContentBlock],
) -> Result<(String, Vec<crate::provider::Attachment>), String> {
    use crate::provider::media::{
        base64_decode_bounded, base64_encode, detect_magic, MAX_MEDIA_BYTES,
    };
    use crate::provider::Attachment;

    let mut parts = Vec::new();
    let mut attachments = Vec::new();
    for b in blocks {
        match b {
            ContentBlock::Text(t) => parts.push(t.text.clone()),
            ContentBlock::Image(img) => {
                let bytes = base64_decode_bounded(&img.data, MAX_MEDIA_BYTES)
                    .map_err(|e| format!("invalid image prompt block: {e}"))?;
                let Some(kind) = detect_magic(&bytes).filter(|k| k.is_image()) else {
                    return Err(
                        "unsupported image prompt block (expected PNG, JPEG, GIF, or WebP magic bytes)"
                            .into(),
                    );
                };
                attachments.push(Attachment {
                    kind,
                    data_base64: base64_encode(&bytes),
                    byte_len: bytes.len(),
                    name: img.uri.clone(),
                });
            }
            ContentBlock::Resource(r) => match &r.resource {
                EmbeddedResourceResource::TextResourceContents(t) => parts.push(format!(
                    "<resource uri=\"{}\" source=\"client\">\n{}\n</resource>",
                    t.uri, t.text
                )),
                EmbeddedResourceResource::BlobResourceContents(blob) => {
                    let bytes = base64_decode_bounded(&blob.blob, MAX_MEDIA_BYTES)
                        .map_err(|e| format!("invalid binary resource '{}': {e}", blob.uri))?;
                    let Some(kind) = detect_magic(&bytes) else {
                        return Err(format!(
                            "unsupported binary resource '{}' (only PNG, JPEG, GIF, WebP, and PDF are supported)",
                            blob.uri
                        ));
                    };
                    attachments.push(Attachment {
                        kind,
                        data_base64: base64_encode(&bytes),
                        byte_len: bytes.len(),
                        name: Some(blob.uri.clone()),
                    });
                }
                _ => return Err("binary resources are not supported".into()),
            },
            ContentBlock::ResourceLink(l) => parts.push(l.uri.clone()),
            _ => return Err("unsupported prompt block (audio is not supported)".into()),
        }
    }
    if parts.is_empty() && attachments.is_empty() {
        return Err("empty prompt".into());
    }
    Ok((parts.join("\n\n"), attachments))
}

/// The client's working directory must be absolute and an existing directory (026 R4). Whether the
/// session's policy may read it is checked once the policy is known.
pub fn check_cwd(cwd: &Path) -> Result<(), String> {
    if !cwd.is_absolute() {
        return Err(format!("cwd must be absolute: {}", cwd.display()));
    }
    match std::fs::metadata(cwd) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(format!("cwd is not a directory: {}", cwd.display())),
        Err(e) => Err(format!("cwd {}: {e}", cwd.display())),
    }
}

/// The client's MCP servers a session may be asked to start: stdio ones, passed on for the operator's
/// configuration to decide. HTTP and SSE servers would be reached from bee itself, outside the
/// scope, and are dropped here with a notice (026 R7).
pub fn client_mcp(servers: &[McpServer]) -> (Vec<ClientMcpServer>, Vec<String>) {
    let mut keep = Vec::new();
    let mut notices = Vec::new();
    for s in servers {
        match s {
            McpServer::Stdio(s) => keep.push(ClientMcpServer {
                name: s.name.clone(),
                command: s.command.clone(),
                args: s.args.clone(),
                env: s
                    .env
                    .iter()
                    .map(|e| (e.name.clone(), e.value.clone()))
                    .collect(),
            }),
            McpServer::Http(h) => notices.push(format!(
                "MCP server '{}' not started: bee starts only stdio servers, inside the session's scope",
                h.name
            )),
            McpServer::Sse(h) => notices.push(format!(
                "MCP server '{}' not started: bee starts only stdio servers, inside the session's scope",
                h.name
            )),
            _ => notices.push("an MCP server of an unknown kind was not started".into()),
        }
    }
    (keep, notices)
}

/// Put each of a session's consent questions to the client (026 R5). Only an explicit "allow" grants;
/// a rejection, a cancelled request, an error or a closed connection refuses. The operator's timeout
/// still applies: an unanswered question is refused there, whatever the client does later.
async fn answer_consent(cx: ConnectionTo<Client>, session_id: String, mut rx: ConsentReceiver) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    while let Some(ask) = rx.recv().await {
        let lines = ask.request.render_lines();
        let title = lines.first().cloned().unwrap_or_default();
        let content: Vec<ToolCallContent> =
            vec![ContentBlock::Text(TextContent::new(lines.join("\n"))).into()];
        let call = ToolCallUpdate::new(
            format!("consent-{}", SEQ.fetch_add(1, Ordering::Relaxed)),
            ToolCallUpdateFields::new()
                .title(title)
                .kind(ToolKind::Other)
                .content(content),
        );
        let request = RequestPermissionRequest::new(
            session_id.clone(),
            call,
            vec![
                PermissionOption::new("allow", "Allow", PermissionOptionKind::AllowOnce),
                PermissionOption::new("reject", "Reject", PermissionOptionKind::RejectOnce),
            ],
        );
        let decision = match cx.send_request(request).block_task().await {
            Ok(r) => match r.outcome {
                RequestPermissionOutcome::Selected(s) if s.option_id.to_string() == "allow" => {
                    Decision::Granted
                }
                _ => Decision::Denied,
            },
            Err(_) => Decision::Denied,
        };
        let _ = ask.reply.send(decision);
    }
}

/// Surface `ask_user` questions to the ACP client as choice cards over `RequestPermissionRequest`.
/// This never touches `ConsentLog` and never grants any capability on the bee side.
async fn answer_questions(cx: ConnectionTo<Client>, session_id: String, mut rx: QuestionReceiver) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    while let Some(ask) = rx.recv().await {
        if ask.request.options.is_empty() {
            let _ = ask.reply.send(QuestionOutcome::Unavailable(
                "this ACP client supports choice cards only; re-ask with 1 to 6 options".into(),
            ));
            continue;
        }
        let safe = crate::safe_text::safe_line;
        let lines = ask.request.render_lines();
        let first_q = ask
            .request
            .question
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(safe)
            .unwrap_or_default();
        let title = if ask.request.subagents.is_empty() {
            format!("Question: {first_q}")
        } else {
            format!("{} {first_q}", ask.request.header_line())
        };
        let content: Vec<ToolCallContent> =
            vec![ContentBlock::Text(TextContent::new(lines.join("\n"))).into()];
        let call = ToolCallUpdate::new(
            format!("question-{}", SEQ.fetch_add(1, Ordering::Relaxed)),
            ToolCallUpdateFields::new()
                .title(title)
                .kind(ToolKind::Other)
                .content(content),
        );
        let mut options: Vec<PermissionOption> = ask
            .request
            .options
            .iter()
            .enumerate()
            .map(|(i, opt)| {
                let name = match opt.description.as_deref().filter(|d| !d.trim().is_empty()) {
                    Some(desc) => format!("{} — {}", safe(&opt.label), safe(desc)),
                    None => safe(&opt.label).into_owned(),
                };
                PermissionOption::new(format!("option-{i}"), name, PermissionOptionKind::AllowOnce)
            })
            .collect();
        options.push(PermissionOption::new(
            "decline",
            "Decline",
            PermissionOptionKind::RejectOnce,
        ));
        let request = RequestPermissionRequest::new(session_id.clone(), call, options);
        let outcome = match cx.send_request(request).block_task().await {
            Ok(r) => match r.outcome {
                RequestPermissionOutcome::Selected(s) => {
                    let id = s.option_id.to_string();
                    id.strip_prefix("option-")
                        .and_then(|n| n.parse::<usize>().ok())
                        .and_then(|idx| ask.request.options.get(idx).map(|opt| (idx, opt)))
                        .map(|(idx, opt)| {
                            QuestionOutcome::Answered(QuestionAnswer::option(
                                idx,
                                opt.label.clone(),
                            ))
                        })
                        .unwrap_or(QuestionOutcome::Declined)
                }
                _ => QuestionOutcome::Declined,
            },
            Err(_) => {
                QuestionOutcome::Unavailable("ACP client failed to handle question request".into())
            }
        };
        let _ = ask.reply.send(outcome);
    }
}

/// Shut every session down in its one order once the client has gone: running prompts are aborted
/// first, so their processes are gone before the scopes are.
async fn shutdown(sessions: HashMap<String, Arc<Slot>>) -> Result<(), String> {
    let mut failures = Vec::new();
    for slot in sessions.values() {
        if let Some(h) = slot.running.lock().expect("running").take() {
            h.handle.abort();
        }
    }
    for (id, slot) in sessions {
        let mut live = slot.live.lock().await;
        if let Err(e) = live.shutdown().await {
            failures.push(format!("{id}: {e}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "a session's scope did not tear down: {}",
            failures.join("; ")
        ))
    }
}
