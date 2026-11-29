//! `bee acp`: bee as an ACP agent (026 contracts/acp-agent.md).
//!
//! The protocol crate runs every handler on one dispatch loop, and a handler that waits for a reply
//! to its own request deadlocks it (research R1). So the handlers here only forward each message to
//! [`serve`]'s loop and return. The loop and the tasks it starts do the work — building a session,
//! running an exchange, asking the client for consent — on bee's tokio runtime, sending updates and
//! requests on a clone of the connection.
//!
//! One prompt runs at a time per session, as its own task. `session/cancel` aborts that task:
//! dropping the exchange kills the tool processes it started (`tools/exec.rs`, `ChildOwner`) and any
//! subagent scope it opened, and the conversation is put back as it was before the prompt.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agent_client_protocol::v1::schema::{
    AgentCapabilities, CancelNotification, ContentBlock, ContentChunk, EmbeddedResourceResource,
    Implementation, InitializeRequest, InitializeResponse, LoadSessionRequest, LoadSessionResponse,
    McpCapabilities, McpServer, NewSessionRequest, NewSessionResponse, PermissionOption,
    PermissionOptionKind, PromptCapabilities, PromptRequest, PromptResponse,
    RequestPermissionOutcome, RequestPermissionRequest, SessionUpdate, StopReason, TextContent,
    ToolCall as AcpToolCall, ToolCallContent, ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use agent_client_protocol::v1::ConnectionTo;
use agent_client_protocol::{Agent, ByteStreams, Client, Error as AcpError};
use tokio::sync::mpsc;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use super::output::{agent_text, kind_of, AcpOutput, ConnectionSink, UpdateSink};
use super::{ClientMcpServer, OpenSession, OpenedSession, SessionFactory};
use crate::operator::{
    ChannelConsent, ConsentReceiver, Decision, NullOutput, Operator, QuestionAnswer,
    QuestionChannel, QuestionOutcome, QuestionReceiver,
};
use crate::provider::{Conversation, Message};
use crate::repl::{ExchangeOutcome, SteeringQueue};
use crate::safe_text::safe_line;
use crate::session::history::{
    check_compatibility, generate_session_id, sanitize_for_model, validate_session_id,
    workdir_matches, HistoryError, SessionContext, SessionRecord, SessionStore,
};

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
        record: Box<SessionRecord>,
        opened: Result<Box<OpenedSession>, String>,
        reply: Reply<LoadSessionResponse>,
    },
    Prompt(PromptRequest, Reply<PromptResponse>),
    Cancel(CancelNotification),
}

/// One session between prompts: what an exchange borrows.
struct Live {
    opened: OpenedSession,
    conversation: Conversation,
    steering: SteeringQueue,
    /// The conversation's length when the running prompt began, so a cancel can put it back.
    turn_start: usize,
    /// Backing continuity record persisted after each completed prompt (conversation history only).
    record: Option<SessionRecord>,
}

struct Slot {
    live: Arc<tokio::sync::Mutex<Live>>,
    running: Mutex<Option<tokio::task::AbortHandle>>,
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
    serve_with_store(
        input,
        output,
        factory,
        max_sessions,
        SessionStore::default_location(),
    )
    .await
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
    let (t_new, t_load, t_prompt, t_cancel, t_loop) =
        (tx.clone(), tx.clone(), tx.clone(), tx.clone(), tx);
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
                let cwd = req.cwd.clone();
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
                        let system = crate::repl::effective_system_prompt(
                            &opened.config.system_prompt,
                            &opened.session.registry,
                        );
                        let ctx = SessionContext::new(
                            opened.model.id(),
                            &system,
                            opened
                                .session
                                .registry
                                .schemas()
                                .into_iter()
                                .map(|s| s.name),
                        );
                        let record = store
                            .as_ref()
                            .map(|_| SessionRecord::new(id.clone(), &cwd, &ctx));
                        let conversation = Conversation {
                            system,
                            messages: Vec::new(),
                        };
                        let live = Live {
                            opened: *opened,
                            conversation,
                            steering: Default::default(),
                            turn_start: 0,
                            record,
                        };
                        sessions.insert(
                            id.clone(),
                            Arc::new(Slot {
                                live: Arc::new(tokio::sync::Mutex::new(live)),
                                running: Mutex::new(None),
                            }),
                        );
                        reply(Ok(NewSessionResponse::new(id.clone())));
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
                if let Err(e) = validate_session_id(&id) {
                    reply(Err(AcpError::invalid_params().data(e.to_string())));
                    continue;
                }
                if sessions.contains_key(&id) || opening.contains(&id) {
                    reply(Err(
                        AcpError::invalid_params().data(format!("session {id} is already open"))
                    ));
                    continue;
                }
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
                let (client_mcp, mut notices) = client_mcp(&req.mcp_servers);
                let (consent, consent_rx) = ChannelConsent::new();
                let (questions, question_rx) = QuestionChannel::new();
                tokio::spawn(answer_consent(cx.clone(), id.clone(), consent_rx));
                tokio::spawn(answer_questions(cx.clone(), id.clone(), question_rx));
                let operator =
                    Operator::interactive(consent, Arc::new(NullOutput)).with_questions(questions);
                let request = OpenSession {
                    id: id.clone(),
                    cwd: req.cwd.clone(),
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
                        record: Box::new(record),
                        opened,
                        reply,
                    });
                });
            }
            Msg::Loaded {
                id,
                mut record,
                opened,
                reply,
            } => {
                opening.remove(&id);
                match opened {
                    Err(why) => reply(Err(AcpError::internal_error().data(why))),
                    Ok(mut opened) => {
                        let mut notices = std::mem::take(&mut opened.notices);
                        let system = crate::repl::effective_system_prompt(
                            &opened.config.system_prompt,
                            &opened.session.registry,
                        );
                        let ctx = SessionContext::new(
                            opened.model.id(),
                            &system,
                            opened
                                .session
                                .registry
                                .schemas()
                                .into_iter()
                                .map(|s| s.name),
                        );
                        let compat = check_compatibility(&record, &ctx);
                        notices.extend(compat.notices());
                        let mut messages = record.messages.clone();
                        let stripped =
                            sanitize_for_model(&mut messages, &record.model_id, opened.model.id());
                        if stripped > 0 {
                            notices.push(format!(
                                "session notice: stripped {stripped} foreign-provider reasoning block(s) for replay"
                            ));
                        }
                        record.messages = messages.clone();

                        // Replay the restored conversation history as `session/update` notifications
                        // BEFORE responding to `session/load`, as required by ACP v1.
                        let sink = ConnectionSink {
                            cx: cx.clone(),
                            session_id: id.clone(),
                        };
                        replay_history(&messages, &sink);

                        let conversation = Conversation { system, messages };
                        let live = Live {
                            opened: *opened,
                            conversation,
                            steering: Default::default(),
                            turn_start: 0,
                            record: Some(*record),
                        };
                        sessions.insert(
                            id.clone(),
                            Arc::new(Slot {
                                live: Arc::new(tokio::sync::Mutex::new(live)),
                                running: Mutex::new(None),
                            }),
                        );
                        reply(Ok(LoadSessionResponse::new()));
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
                let (text, attachments) = match prompt_parts(&req.prompt) {
                    Ok(p) => p,
                    Err(why) => {
                        reply(Err(AcpError::invalid_params().data(why)));
                        continue;
                    }
                };
                prompt(
                    &slot,
                    cx.clone(),
                    id,
                    text,
                    attachments,
                    store.clone(),
                    reply,
                );
            }
            Msg::Cancel(n) => {
                if let Some(slot) = sessions.get(&n.session_id.to_string()) {
                    if let Some(h) = slot.running.lock().expect("running").take() {
                        h.abort();
                    }
                }
            }
        }
    }
    shutdown(sessions).await
}

/// Start `text` (and any multimodal `attachments`) as the session's prompt, unless one is already
/// running.
fn prompt(
    slot: &Arc<Slot>,
    cx: ConnectionTo<Client>,
    id: String,
    text: String,
    attachments: Vec<crate::provider::Attachment>,
    store: Option<SessionStore>,
    reply: Reply<PromptResponse>,
) {
    let mut running = slot.running.lock().expect("running");
    if running.is_some() {
        reply(Err(
            AcpError::invalid_params().data("a prompt is already running in this session")
        ));
        return;
    }
    let live = slot.live.clone();
    let exchange = tokio::spawn(async move {
        let mut guard = live.lock_owned().await;
        let Live {
            opened,
            conversation,
            steering,
            turn_start,
            record,
        } = &mut *guard;
        *turn_start = conversation.messages.len();
        let output = AcpOutput::new(ConnectionSink {
            cx: cx.clone(),
            session_id: id.clone(),
        });
        let OpenedSession {
            session,
            model,
            config,
            ..
        } = opened;
        let result = crate::repl::run_exchange_with_attachments(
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
        )
        .await;
        if let (Some(store), Some(rec)) = (store.as_ref(), record.as_mut()) {
            let ctx = SessionContext::new(
                model.id(),
                &conversation.system,
                session.registry.schemas().into_iter().map(|s| s.name),
            );
            rec.update(conversation.messages.clone(), &ctx);
            if let Err(e) = store.save(rec) {
                let sink = ConnectionSink { cx, session_id: id };
                sink.send(agent_text(&format!("bee: session record: {e}\n")));
            }
        }
        result
    });
    *running = Some(exchange.abort_handle());
    drop(running);
    let slot = slot.clone();
    tokio::spawn(async move {
        let result = exchange.await;
        slot.running.lock().expect("running").take();
        match result {
            Ok(r) => reply(Ok(PromptResponse::new(stop_reason(&r.outcome)))),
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

/// The text portion of an ACP prompt (see [`prompt_parts`] for text + multimodal attachments).
pub fn prompt_text(blocks: &[ContentBlock]) -> Result<String, String> {
    prompt_parts(blocks).map(|(text, _)| text)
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
            h.abort();
        }
    }
    for (id, slot) in sessions {
        let mut live = slot.live.lock().await;
        // The config holds clones of the MCP refresh source; drop it first so shutdown releases the
        // servers (as `bee repl` does).
        live.opened.config = crate::repl::ReplConfig::default();
        if let Err(e) = live.opened.session.shutdown().await {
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
