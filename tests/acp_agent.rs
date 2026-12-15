//! `bee acp` driven by a scripted ACP client over in-memory pipes (026 US1, US2; quickstart S2).
//!
//! The server under test is the library's [`bee::acp::agent::serve`]; the sessions it builds come from
//! a test factory: a host session around a scripted model, with the scripted-audit host sandbox where
//! a test needs a kernel denial (`test-support`). Kernel enforcement itself is proven by the VM cases
//! `acp-*`; what is proven here is the protocol and the consent path.
#[cfg(feature = "test-support")]
use crate::fixtures;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    CancelNotification, ContentBlock, CreateTerminalRequest, InitializeRequest, LoadSessionRequest,
    McpServer, McpServerHttp, McpServerStdio, NewSessionRequest, PromptRequest,
    ReadTextFileRequest, RequestPermissionOutcome, RequestPermissionRequest,
    RequestPermissionResponse, SelectedPermissionOutcome, SessionConfigKind, SessionConfigOption,
    SessionConfigOptionCategory, SessionConfigSelectOptions, SessionNotification, SessionUpdate,
    SetSessionConfigOptionRequest, StopReason, TextContent, ToolCallStatus, WriteTextFileRequest,
};
use agent_client_protocol::v1::ConnectionTo;
use agent_client_protocol::{Agent, ByteStreams, Client, Error as AcpError};
use bee::acp::{ModelChoice, OpenSession, OpenedSession, SessionFactory};
use bee::provider::mock_model::MockModel;
use bee::provider::{StopReason as ModelStop, ToolCall, Turn};
use bee::repl::{ReplConfig, ReplEscalation};
#[cfg(feature = "test-support")]
use bee_core::Access;
use bee_core::Policy;
#[cfg(feature = "test-support")]
use fixtures::policy;
use serde_json::json;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

// ── Fixtures ────────────────────────────────────────────────────────────────────────────────────

fn tool_turn(id: &str, name: &str, args: serde_json::Value) -> Turn {
    Turn {
        text: None,
        tool_calls: vec![ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: args,
            signature: None,
        }],
        reasoning: Vec::new(),
        stop: ModelStop::ToolUse,
        usage: None,
        stop_details: None,
    }
}

fn text_turn(t: &str) -> Turn {
    Turn {
        text: Some(t.into()),
        tool_calls: Vec::new(),
        reasoning: Vec::new(),
        stop: ModelStop::EndTurn,
        stop_details: None,
        usage: None,
    }
}

fn job_named_in(messages: &[bee::provider::Message]) -> Option<String> {
    messages.iter().rev().find_map(|m| match m {
        bee::provider::Message::ToolResult { content, .. } => content
            .split(|c: char| !(c.is_alphanumeric() || c == '-'))
            .find(|w| w.starts_with("job-"))
            .map(str::to_string),
        _ => None,
    })
}

/// Builds host sessions around one scripted model per session, in the order sessions open.
#[derive(Default)]
struct TestFactory {
    scripts: Mutex<VecDeque<Vec<Turn>>>,
    policy: Option<Policy>,
    ceiling: Option<Policy>,
    /// What each session's client MCP servers were, as the factory saw them.
    client_mcp: Mutex<Vec<String>>,
    /// The operator of the last session opened: its log is the session's consent record.
    operator: Mutex<Option<bee::operator::Operator>>,
    /// Attachments seen by the model across all sessions opened by this factory.
    seen_attachments: Arc<Mutex<Vec<bee::provider::Attachment>>>,
    #[cfg(feature = "test-support")]
    audit: Option<Arc<bee::sandbox::ScriptedAudit>>,
    /// Offer a second model, `fast` (`mock/fast`), beside the session's own (`default`).
    offer_fast: bool,
    /// Where sessions keep their wakeups. `None`: they have no `wake_*` tools.
    wakeups: Option<std::path::PathBuf>,
}

#[async_trait::async_trait]
impl SessionFactory for TestFactory {
    async fn open(&self, req: OpenSession) -> Result<OpenedSession, String> {
        let script = self.scripts.lock().unwrap().pop_front().unwrap_or_default();
        self.client_mcp
            .lock()
            .unwrap()
            .extend(req.client_mcp.iter().map(|s| s.name.clone()));
        *self.operator.lock().unwrap() = Some(req.operator.clone());
        #[cfg(feature = "test-support")]
        let prebuilt = self
            .audit
            .as_ref()
            .map(|a| bee::Sandbox::host_scripted(Vec::new(), a.clone()));
        #[cfg(not(feature = "test-support"))]
        let prebuilt = None;
        let spec = bee::session::SessionSpec {
            entry: bee::session::EntryPoint::Acp,
            label: req.id.clone(),
            policy: self.policy.clone(),
            ceiling: self.ceiling.clone(),
            enforcement: bee::session::Enforcement::Host,
            tools: (["write_file", "bash", "ask_user"].iter())
                .chain(self.wakeups.iter().map(|_| &"codemode"))
                .map(|t| t.to_string())
                .collect(),
            ctf_flag: None,
            skill_roots: Vec::new(),
            mcp: Default::default(),
            security: Default::default(),
            workdir: req.cwd.clone(),
            system_prompt: "test".into(),
            project_guidance: false,
            strip_env: Vec::new(),
            siem: Default::default(),
            http_scope_advisory: false,
            siem_scope_advisory: false,
            lease_turns: None,
            operator: req.operator,
            prebuilt_sandbox: prebuilt,
            models: Default::default(),
            hooks: Default::default(),
        };
        let mut session = bee::session::build(spec, &|_| {})
            .await
            .map_err(|e| e.to_string())?;
        if session.sandbox.cwd().is_none() {
            session.sandbox.set_cwd(Some(req.cwd.clone()));
        }
        let escalation = session
            .escalation
            .take()
            .map(ReplEscalation::new)
            .transpose()?;
        let wakeups = self.wakeups.as_ref().map(|root| {
            let w = bee::wakeup::Wakeups::new(bee::wakeup::store::WakeupStore::new(root, &req.cwd));
            let tools: Vec<String> = bee::tools::WAKE_TOOLS
                .iter()
                .map(|t| t.to_string())
                .collect();
            bee::wakeup::install(&mut session.registry, &w, &tools);
            w.attach(&req.id);
            w
        });
        let config = ReplConfig {
            system_prompt: "test".into(),
            escalation,
            wakeups,
            ..ReplConfig::default()
        };
        let turns = Mutex::new(VecDeque::from(script));
        let recorded = self.seen_attachments.clone();
        let model = MockModel::from_fn(move |convo| {
            for m in &convo.messages {
                if let bee::provider::Message::User { attachments, .. }
                | bee::provider::Message::ToolResult { attachments, .. } = m
                {
                    recorded.lock().unwrap().extend(attachments.iter().cloned());
                }
            }
            let next = turns.lock().unwrap().pop_front();
            let mut turn = next.unwrap_or_else(|| Turn::text("[mock] script exhausted"));
            // A job's id is known only once it has started.
            for call in &mut turn.tool_calls {
                if call.arguments["when"]["job"] == "$JOB" {
                    call.arguments["when"]["job"] = json!(job_named_in(&convo.messages));
                }
            }
            turn
        });
        let models = if self.offer_fast {
            vec![
                ModelChoice {
                    id: "default".into(),
                    name: "closure".into(),
                    description: None,
                    model: None,
                    context: Default::default(),
                },
                ModelChoice {
                    id: "fast".into(),
                    name: "fast (mock)".into(),
                    description: Some("mock/fast · [providers.fast]".into()),
                    model: Some(Arc::new(
                        MockModel::from_fn(|_| text_turn("answered by fast")).with_id("mock/fast"),
                    )),
                    context: Default::default(),
                },
            ]
        } else {
            Vec::new()
        };
        Ok(OpenedSession {
            session,
            model: Box::new(model),
            config,
            notices: vec!["test session ready".into()],
            models,
        })
    }
}

/// What the client saw.
#[derive(Default)]
struct Seen {
    updates: Mutex<Vec<SessionUpdate>>,
    permissions: Mutex<Vec<RequestPermissionRequest>>,
    /// Answers to give permission requests, in order; none left ⇒ `cancelled`.
    answers: Mutex<VecDeque<&'static str>>,
    client_methods_used: AtomicBool,
}

impl Seen {
    fn text(&self) -> String {
        self.updates
            .lock()
            .unwrap()
            .iter()
            .filter_map(|u| match u {
                SessionUpdate::AgentMessageChunk(c) => match &c.content {
                    ContentBlock::Text(t) => Some(t.text.clone()),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }
}

/// Start `serve` with `factory`, connect a scripted client, run `body`, and return what the client
/// saw. The client advertises file-system and terminal methods so a test can prove bee never uses
/// them.
async fn with_client<R>(
    factory: Arc<TestFactory>,
    seen: Arc<Seen>,
    body: impl AsyncFnOnce(ConnectionTo<Agent>) -> Result<R, AcpError>,
) -> R {
    let store_dir = tempfile::tempdir().unwrap();
    let store = bee::session::history::SessionStore::new(store_dir.path().join("sessions"));
    with_client_and_store(factory, seen, Some(store), body).await
}

async fn with_client_and_store<R>(
    factory: Arc<TestFactory>,
    seen: Arc<Seen>,
    store: Option<bee::session::history::SessionStore>,
    body: impl AsyncFnOnce(ConnectionTo<Agent>) -> Result<R, AcpError>,
) -> R {
    let (client_end, server_end) = tokio::io::duplex(1 << 20);
    let (sr, sw) = tokio::io::split(server_end);
    let server = tokio::spawn(bee::acp::agent::serve_with_store(sr, sw, factory, 4, store));
    let (cr, cw) = tokio::io::split(client_end);
    let (s1, s2, s3, s4, s5) = (
        seen.clone(),
        seen.clone(),
        seen.clone(),
        seen.clone(),
        seen.clone(),
    );
    let out = Client
        .v1()
        .on_receive_notification(
            async move |n: SessionNotification, _cx| {
                s1.updates.lock().unwrap().push(n.update);
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .on_receive_request(
            async move |req: RequestPermissionRequest, responder, _cx| {
                s2.permissions.lock().unwrap().push(req);
                let outcome = match s2.answers.lock().unwrap().pop_front() {
                    Some(id) => {
                        RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(id))
                    }
                    None => RequestPermissionOutcome::Cancelled,
                };
                responder.respond(RequestPermissionResponse::new(outcome))
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |_r: ReadTextFileRequest, responder, _cx| {
                s3.client_methods_used.store(true, Ordering::SeqCst);
                responder.respond_with_error(AcpError::method_not_found())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |_r: WriteTextFileRequest, responder, _cx| {
                s4.client_methods_used.store(true, Ordering::SeqCst);
                responder.respond_with_error(AcpError::method_not_found())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |_r: CreateTerminalRequest, responder, _cx| {
                s5.client_methods_used.store(true, Ordering::SeqCst);
                responder.respond_with_error(AcpError::method_not_found())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .connect_with(
            ByteStreams::new(cw.compat_write(), cr.compat()),
            async move |cx: ConnectionTo<Agent>| {
                cx.send_request(
                    InitializeRequest::new(ProtocolVersion::V1).client_capabilities(
                        agent_client_protocol::v1::schema::ClientCapabilities::new()
                            .fs(
                                agent_client_protocol::v1::schema::FileSystemCapabilities::new()
                                    .read_text_file(true)
                                    .write_text_file(true),
                            )
                            .terminal(true),
                    ),
                )
                .block_task()
                .await?;
                body(cx).await
            },
        )
        .await
        .expect("client connection");
    // The client is gone: the server shuts its sessions down and returns.
    let served = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server returns once the client closes")
        .expect("server task");
    assert!(served.is_ok(), "{served:?}");
    out
}

fn text(prompt: &str) -> Vec<ContentBlock> {
    vec![ContentBlock::Text(TextContent::new(prompt.to_string()))]
}

async fn new_session(cx: &ConnectionTo<Agent>, cwd: &Path) -> Result<String, AcpError> {
    let r = cx
        .send_request(NewSessionRequest::new(cwd.to_path_buf()))
        .block_task()
        .await?;
    Ok(r.session_id.to_string())
}

fn factory(scripts: Vec<Vec<Turn>>) -> TestFactory {
    TestFactory {
        scripts: Mutex::new(scripts.into()),
        ..TestFactory::default()
    }
}

// ── US1 ─────────────────────────────────────────────────────────────────────────────────────────

// T009: version 1, nothing bee cannot do, no sign-in.
#[tokio::test]
async fn initialize_advertises_v1_and_no_client_methods() {
    let r = bee::acp::agent::initialize_response(&InitializeRequest::new(ProtocolVersion::V1));
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["protocolVersion"], 1, "{v}");
    assert_eq!(v["agentCapabilities"]["loadSession"], true, "{v}");
    assert_eq!(
        v["agentCapabilities"]["mcpCapabilities"]["http"], false,
        "{v}"
    );
    assert_eq!(
        v["agentCapabilities"]["mcpCapabilities"]["sse"], false,
        "{v}"
    );
    assert_eq!(
        v["agentCapabilities"]["promptCapabilities"]["image"], true,
        "{v}"
    );
    assert!(
        v["authMethods"].as_array().is_none_or(|a| a.is_empty()),
        "{v}"
    );
    assert_eq!(v["agentInfo"]["name"], "bee", "{v}");
}

// T010 (S2, SC-002): the reply streams, the call is reported on its id, and bee never touches the
// client's file-system or terminal methods although the client offered them.
#[tokio::test]
async fn a_prompt_streams_and_reports_its_tool_call() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("notes.txt");
    let f = Arc::new(factory(vec![vec![
        tool_turn(
            "c1",
            "write_file",
            json!({"path": target, "content": "one line\n"}),
        ),
        text_turn("Wrote notes.txt."),
    ]]));
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let stop = with_client(f, seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        let r = cx
            .send_request(PromptRequest::new(id, text("write the notes")))
            .block_task()
            .await?;
        Ok(r.stop_reason)
    })
    .await;
    assert_eq!(stop, StopReason::EndTurn);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "one line\n");
    let updates = seen.updates.lock().unwrap();
    let call = updates
        .iter()
        .position(|u| matches!(u, SessionUpdate::ToolCall(_)))
        .expect("a tool_call");
    let done = updates
        .iter()
        .position(|u| {
            matches!(u, SessionUpdate::ToolCallUpdate(c) if c.fields.status == Some(ToolCallStatus::Completed))
        })
        .expect("a completed tool_call_update");
    assert!(call < done);
    drop(updates);
    assert!(seen.text().contains("Wrote notes.txt."), "{}", seen.text());
    assert!(
        seen.text().contains("bee: test session ready"),
        "{}",
        seen.text()
    );
    assert!(!seen.client_methods_used.load(Ordering::SeqCst));
}

// T011: a working directory bee cannot use refuses the session, naming why.
#[tokio::test]
async fn session_new_refuses_a_bad_cwd() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    std::fs::write(&file, "").unwrap();
    let f = Arc::new(factory(Vec::new()));
    let errors = with_client(f, Arc::new(Seen::default()), async |cx| {
        let mut errors = Vec::new();
        for cwd in [
            PathBuf::from("relative/dir"),
            dir.path().join("missing"),
            file.clone(),
        ] {
            let e = new_session(&cx, &cwd).await.expect_err("refused");
            errors.push(format!("{e}"));
        }
        Ok(errors)
    })
    .await;
    assert!(errors[0].contains("absolute"), "{errors:?}");
    assert!(errors[1].contains("missing"), "{errors:?}");
    assert!(errors[2].contains("not a directory"), "{errors:?}");
}

// T012: HTTP servers are dropped with a notice; stdio ones reach the operator's configuration.
#[tokio::test]
async fn client_http_mcp_servers_are_dropped_and_stdio_ones_passed_on() {
    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(factory(vec![Vec::new()]));
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    with_client(f.clone(), seen.clone(), async |cx| {
        cx.send_request(NewSessionRequest::new(cwd.clone()).mcp_servers(vec![
            McpServer::Stdio(McpServerStdio::new("t3", "/usr/bin/true")),
            McpServer::Http(McpServerHttp::new("remote", "https://example.test/mcp")),
        ]))
        .block_task()
        .await?;
        Ok(())
    })
    .await;
    assert_eq!(*f.client_mcp.lock().unwrap(), vec!["t3".to_string()]);
    assert!(
        seen.text().contains("MCP server 'remote' not started"),
        "{}",
        seen.text()
    );
}

// T013 (S6): a cancelled prompt ends `cancelled` promptly, and the session goes on.
#[tokio::test]
async fn cancel_ends_the_turn_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(factory(vec![vec![
        tool_turn("c1", "bash", json!({"command": "sleep 30"})),
        text_turn("never"),
        text_turn("still here"),
    ]]));
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let (first, took, second) = with_client(f, seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        let started = Instant::now();
        let running = cx
            .send_request(PromptRequest::new(id.clone(), text("sleep")))
            .block_task();
        let cancel = async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            cx.send_notification(CancelNotification::new(id.clone()))
        };
        let (r, sent) = tokio::join!(running, cancel);
        sent?;
        let took = started.elapsed();
        let next = cx
            .send_request(PromptRequest::new(id, text("again")))
            .block_task()
            .await?;
        Ok((r?.stop_reason, took, next.stop_reason))
    })
    .await;
    assert_eq!(first, StopReason::Cancelled);
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(second, StopReason::EndTurn);
}

#[tokio::test]
async fn prompt_accepts_image_and_pdf_blocks_and_rejects_invalid_media() {
    use agent_client_protocol::v1::schema::{
        BlobResourceContents, EmbeddedResource, EmbeddedResourceResource, ImageContent,
    };
    use bee::provider::media::base64_encode;
    use bee::provider::MediaKind;

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&320u32.to_be_bytes());
    png.extend_from_slice(&200u32.to_be_bytes());
    png.extend_from_slice(&[8, 2, 0, 0, 0]);
    let pdf = b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n";

    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(factory(vec![vec![text_turn("analyzed media")]]));
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let (ok_stop, bad_img_err, bad_blob_err) = with_client(f.clone(), seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        let blocks = vec![
            ContentBlock::Text(TextContent::new("check these".to_string())),
            ContentBlock::Image(
                ImageContent::new(base64_encode(&png), "image/png").uri("file:///shot.png"),
            ),
            ContentBlock::Resource(EmbeddedResource::new(
                EmbeddedResourceResource::BlobResourceContents(
                    BlobResourceContents::new(base64_encode(pdf), "file:///spec.pdf")
                        .mime_type("application/pdf"),
                ),
            )),
        ];
        let r = cx
            .send_request(PromptRequest::new(id.clone(), blocks))
            .block_task()
            .await?;

        // Spoofed image (plain text claiming image/png) must be refused by magic-byte check.
        let bad_img = cx
            .send_request(PromptRequest::new(
                id.clone(),
                vec![ContentBlock::Image(ImageContent::new(
                    base64_encode(b"not a png"),
                    "image/png",
                ))],
            ))
            .block_task()
            .await
            .expect_err("spoofed image refused");

        // Unsupported binary resource must be refused.
        let bad_blob = cx
            .send_request(PromptRequest::new(
                id,
                vec![ContentBlock::Resource(EmbeddedResource::new(
                    EmbeddedResourceResource::BlobResourceContents(BlobResourceContents::new(
                        base64_encode(b"\x7fELF\x02\x01"),
                        "file:///a.out",
                    )),
                ))],
            ))
            .block_task()
            .await
            .expect_err("unsupported blob refused");

        Ok((r.stop_reason, format!("{bad_img}"), format!("{bad_blob}")))
    })
    .await;

    assert_eq!(ok_stop, StopReason::EndTurn);
    assert!(bad_img_err.contains("magic bytes"), "{bad_img_err}");
    assert!(
        bad_blob_err.contains("unsupported binary resource"),
        "{bad_blob_err}"
    );
    let recorded = f.seen_attachments.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].kind, MediaKind::ImagePng);
    assert_eq!(recorded[0].byte_len, png.len());
    assert_eq!(recorded[1].kind, MediaKind::Pdf);
    assert_eq!(recorded[1].byte_len, pdf.len());
}

#[tokio::test]
async fn load_session_replays_history_before_response_and_continues_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let store = bee::session::history::SessionStore::new(store_dir.path().join("sessions"));
    let target = dir.path().join("hello.txt");

    // 1. First connection: create a session and complete one prompt with a tool call.
    let f1 = Arc::new(factory(vec![vec![
        tool_turn(
            "c1",
            "write_file",
            json!({"path": target, "content": "hi\n"}),
        ),
        text_turn("Created hello.txt."),
    ]]));
    let seen1 = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let session_id = with_client_and_store(f1, seen1, Some(store.clone()), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        let r = cx
            .send_request(PromptRequest::new(id.clone(), text("create hello.txt")))
            .block_task()
            .await?;
        assert_eq!(r.stop_reason, StopReason::EndTurn);
        Ok(id)
    })
    .await;

    // The record is persisted on disk with the full exchange (user, assistant+tool, tool result, assistant).
    let saved = store.load(&session_id).expect("session persisted");
    assert_eq!(saved.messages.len(), 4);

    // 2. Second connection: load the session and verify replay + continuation.
    let captured_history_len = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cap_clone = captured_history_len.clone();
    struct ObservingFactory {
        captured: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl SessionFactory for ObservingFactory {
        async fn open(&self, req: OpenSession) -> Result<OpenedSession, String> {
            let cap = self.captured.clone();
            let model = MockModel::from_fn(move |convo| {
                cap.store(convo.messages.len(), Ordering::SeqCst);
                text_turn("Continued after reload.")
            });
            let spec = bee::session::SessionSpec {
                entry: bee::session::EntryPoint::Acp,
                label: req.id.clone(),
                policy: None,
                ceiling: None,
                enforcement: bee::session::Enforcement::Host,
                tools: vec!["write_file".into(), "bash".into()],
                ctf_flag: None,
                skill_roots: Vec::new(),
                mcp: Default::default(),
                security: Default::default(),
                workdir: req.cwd.clone(),
                system_prompt: "test".into(),
                project_guidance: false,
                strip_env: Vec::new(),
                siem: Default::default(),
                http_scope_advisory: false,
                siem_scope_advisory: false,
                lease_turns: None,
                operator: req.operator,
                prebuilt_sandbox: None,
                models: Default::default(),
                hooks: Default::default(),
            };
            let mut session = bee::session::build(spec, &|_| {})
                .await
                .map_err(|e| e.to_string())?;
            if session.sandbox.cwd().is_none() {
                session.sandbox.set_cwd(Some(req.cwd.clone()));
            }
            Ok(OpenedSession {
                session,
                model: Box::new(model),
                config: ReplConfig {
                    system_prompt: "test".into(),
                    ..ReplConfig::default()
                },
                notices: Vec::new(),
                models: Vec::new(),
            })
        }
    }

    let seen2 = Arc::new(Seen::default());
    let (client_end, server_end) = tokio::io::duplex(1 << 20);
    let (sr, sw) = tokio::io::split(server_end);
    let server = tokio::spawn(bee::acp::agent::serve_with_store(
        sr,
        sw,
        Arc::new(ObservingFactory {
            captured: cap_clone,
        }),
        4,
        Some(store.clone()),
    ));
    let (cr, cw) = tokio::io::split(client_end);
    let s_notif = seen2.clone();
    let seen_before_load_return = Arc::new(Mutex::new(Vec::<SessionUpdate>::new()));
    let s_check = seen_before_load_return.clone();
    let s_read = seen2.clone();
    let sid_clone = session_id.clone();
    let cwd2 = cwd.clone();
    Client
        .v1()
        .on_receive_notification(
            async move |n: SessionNotification, _cx| {
                s_notif.updates.lock().unwrap().push(n.update);
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(
            ByteStreams::new(cw.compat_write(), cr.compat()),
            async move |cx: ConnectionTo<Agent>| {
                cx.send_request(InitializeRequest::new(ProtocolVersion::V1))
                    .block_task()
                    .await?;
                cx.send_request(LoadSessionRequest::new(sid_clone.clone(), cwd2))
                    .block_task()
                    .await?;
                // All replayed notifications arrived before LoadSessionResponse returned.
                *s_check.lock().unwrap() = s_read.updates.lock().unwrap().clone();
                let r = cx
                    .send_request(PromptRequest::new(sid_clone, text("what did we do?")))
                    .block_task()
                    .await?;
                assert_eq!(r.stop_reason, StopReason::EndTurn);
                Ok(())
            },
        )
        .await
        .expect("client connection");
    server.await.unwrap().unwrap();

    let replayed = seen_before_load_return.lock().unwrap();
    assert!(
        replayed.iter().any(|u| matches!(
            u,
            SessionUpdate::UserMessageChunk(c)
                if matches!(&c.content, ContentBlock::Text(t) if t.text == "create hello.txt")
        )),
        "expected replayed UserMessageChunk: {replayed:?}"
    );
    assert!(
        replayed
            .iter()
            .any(|u| matches!(u, SessionUpdate::ToolCall(_))),
        "expected replayed ToolCall: {replayed:?}"
    );
    assert!(
        replayed.iter().any(|u| matches!(
            u,
            SessionUpdate::ToolCallUpdate(u) if u.fields.status == Some(ToolCallStatus::Completed)
        )),
        "expected replayed ToolCallUpdate: {replayed:?}"
    );
    assert!(
        replayed.iter().any(|u| matches!(
            u,
            SessionUpdate::AgentMessageChunk(c)
                if matches!(&c.content, ContentBlock::Text(t) if t.text == "Created hello.txt.")
        )),
        "expected replayed AgentMessageChunk: {replayed:?}"
    );
    // The follow-up prompt saw the 4 restored messages + the new user message = 5.
    assert_eq!(captured_history_len.load(Ordering::SeqCst), 5);
    // And the updated record on disk now has 6 messages.
    assert_eq!(store.load(&session_id).unwrap().messages.len(), 6);
}

#[tokio::test]
async fn load_session_refuses_unknown_traversal_malformed_and_wrong_cwd() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let store = bee::session::history::SessionStore::new(store_dir.path().join("sessions"));

    // Save one valid record for dir_a and one malformed file.
    let ctx = bee::session::history::SessionContext::new("mock/m", "test", Vec::<String>::new());
    let rec = bee::session::history::SessionRecord::new("valid-1".into(), dir_a.path(), &ctx);
    store.save(&rec).unwrap();
    std::fs::write(store.dir().join("corrupt-1.json"), b"{bad json").unwrap();

    let f = Arc::new(factory(Vec::new()));
    let seen = Arc::new(Seen::default());
    let a = dir_a.path().to_path_buf();
    let b = dir_b.path().to_path_buf();
    with_client_and_store(f, seen, Some(store), async |cx| {
        // 1. Unknown session id
        assert!(cx
            .send_request(LoadSessionRequest::new("does-not-exist", a.clone()))
            .block_task()
            .await
            .is_err());
        // 2. Traversal session id
        assert!(cx
            .send_request(LoadSessionRequest::new("../escape", a.clone()))
            .block_task()
            .await
            .is_err());
        // 3. Malformed record
        assert!(cx
            .send_request(LoadSessionRequest::new("corrupt-1", a.clone()))
            .block_task()
            .await
            .is_err());
        // 4. Mismatched cwd
        assert!(cx
            .send_request(LoadSessionRequest::new("valid-1", b))
            .block_task()
            .await
            .is_err());
        // 5. Valid load succeeds, and loading the same id a second time while open is refused.
        cx.send_request(LoadSessionRequest::new("valid-1", a.clone()))
            .block_task()
            .await?;
        assert!(cx
            .send_request(LoadSessionRequest::new("valid-1", a))
            .block_task()
            .await
            .is_err());
        Ok(())
    })
    .await;
}

// ── US2 ─────────────────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "test-support")]
mod consent {
    use super::*;
    use bee::operator::{Reason, Verdict};

    fn denial(target: &Path) -> bee_core::AuditEvent {
        bee_core::AuditEvent {
            ts: "t".into(),
            scope_id: None,
            cgroup_id: 0,
            executor_cgroup_id: None,
            pid: Some(1),
            tgid: Some(1),
            op: "file_open".into(),
            decision: "denied".into(),
            errno: 13,
            target: target.display().to_string(),
            access: None,
        }
    }

    /// A session whose first `write_file` is kernel-denied (scripted), under a ceiling that covers
    /// the target, so the denial becomes a question for the client.
    async fn ask_once(answer: Option<&'static str>) -> (Arc<TestFactory>, Arc<Seen>, PathBuf) {
        let dir = tempfile::tempdir().unwrap().keep();
        let target = dir.join("grant").join("x");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let audit = Arc::new(bee::sandbox::ScriptedAudit::default());
        audit.push_tool(vec![denial(&target)]);
        let f = Arc::new(TestFactory {
            scripts: Mutex::new(
                vec![vec![
                    tool_turn("c1", "write_file", json!({"path": target, "content": "x"})),
                    text_turn("done"),
                ]]
                .into(),
            ),
            policy: Some(policy(&[(
                dir.join("work").to_str().unwrap(),
                Access::Write,
            )])),
            ceiling: Some(policy(&[(dir.to_str().unwrap(), Access::Write)])),
            audit: Some(audit),
            ..TestFactory::default()
        });
        let seen = Arc::new(Seen::default());
        if let Some(a) = answer {
            seen.answers.lock().unwrap().push_back(a);
        }
        with_client(f.clone(), seen.clone(), async |cx| {
            let id = new_session(&cx, &dir).await?;
            cx.send_request(PromptRequest::new(id, text("write it")))
                .block_task()
                .await?;
            Ok(())
        })
        .await;
        (f, seen, target)
    }

    fn log(f: &TestFactory) -> Vec<bee::operator::ConsentRecord> {
        f.operator.lock().unwrap().as_ref().unwrap().log()
    }

    // T022: the client's "allow" grants and the retried write lands; its "reject" refuses.
    #[tokio::test]
    async fn permission_allow_widens_and_reject_does_not() {
        let (f, seen, target) = ask_once(Some("allow")).await;
        assert_eq!(seen.permissions.lock().unwrap().len(), 1);
        let l = log(&f);
        assert_eq!(
            (l[0].decision, l[0].reason),
            (Verdict::Granted, Reason::Granted)
        );
        assert_eq!(l[0].operator, bee::operator::OperatorKind::Interactive);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "x",
            "the retried write"
        );

        let (f, _seen, _) = ask_once(Some("reject")).await;
        let l = log(&f);
        assert_eq!(
            (l[0].decision, l[0].reason),
            (Verdict::Refused, Reason::DeniedByOperator)
        );
    }

    // T023: the request shows every capability it would grant.
    #[tokio::test]
    async fn permission_request_lists_every_capability() {
        let (_f, seen, target) = ask_once(Some("reject")).await;
        let asked = seen.permissions.lock().unwrap();
        let shown = serde_json::to_string(&asked[0]).unwrap();
        assert!(shown.contains("requests extra capabilities"), "{shown}");
        assert!(
            shown.contains(&format!("filesystem: {} = write", target.display())),
            "{shown}"
        );
        let kinds: Vec<_> = asked[0].options.iter().map(|o| o.kind).collect();
        assert_eq!(
            kinds,
            vec![
                agent_client_protocol::v1::schema::PermissionOptionKind::AllowOnce,
                agent_client_protocol::v1::schema::PermissionOptionKind::RejectOnce
            ]
        );
    }

    // T024: a cancelled request refuses.
    #[tokio::test]
    async fn a_cancelled_permission_request_refuses() {
        // On a host sandbox the scripted denial stops nothing, so only the decision is checked here;
        // the VM case `acp-consent` proves the write stays kernel-denied.
        let (f, _seen, _) = ask_once(None).await;
        let l = log(&f);
        assert_eq!(l[0].decision, Verdict::Refused);
    }
}

mod questions {
    use super::*;

    #[tokio::test]
    async fn ask_user_surfaces_choice_cards_and_never_touches_consent_log() {
        let dir = tempfile::tempdir().unwrap();
        let f = Arc::new(factory(vec![vec![
            tool_turn(
                "q1",
                "ask_user",
                json!({
                    "question": "Which database\x1b[2J should we use?",
                    "options": [
                        {"label": "PostgreSQL", "description": "Relational"},
                        {"label": "SQLite"}
                    ]
                }),
            ),
            text_turn("Using SQLite."),
        ]]));
        let seen = Arc::new(Seen::default());
        seen.answers.lock().unwrap().push_back("option-1");
        let cwd = dir.path().to_path_buf();

        let stop = with_client(f.clone(), seen.clone(), async |cx| {
            let id = new_session(&cx, &cwd).await?;
            let r = cx
                .send_request(PromptRequest::new(id, text("pick a db")))
                .block_task()
                .await?;
            Ok(r.stop_reason)
        })
        .await;

        assert_eq!(stop, StopReason::EndTurn);
        let asked = seen.permissions.lock().unwrap();
        assert_eq!(asked.len(), 1);
        let req_json = serde_json::to_string(&asked[0]).unwrap();
        assert!(req_json.contains("question-"), "{req_json}");
        assert!(
            !req_json.contains("requests extra capabilities"),
            "must not masquerade as capability consent: {req_json}"
        );
        assert!(
            !req_json.contains('\x1b'),
            "control sequences must be stripped: {req_json}"
        );
        let opt_ids: Vec<String> = asked[0]
            .options
            .iter()
            .map(|o| o.option_id.to_string())
            .collect();
        assert_eq!(opt_ids, vec!["option-0", "option-1", "decline"]);
        let opt_names: Vec<&str> = asked[0].options.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(
            opt_names,
            vec!["PostgreSQL — Relational", "SQLite", "Decline"]
        );

        let consent_log = f.operator.lock().unwrap().as_ref().unwrap().log();
        assert!(
            consent_log.is_empty(),
            "ask_user must never record in ConsentLog: {consent_log:?}"
        );

        let updates_json = serde_json::to_string(&*seen.updates.lock().unwrap()).unwrap();
        assert!(updates_json.contains("SQLite"), "{updates_json}");
        assert!(updates_json.contains("answered"), "{updates_json}");
    }

    #[tokio::test]
    async fn ask_user_decline_and_empty_options_succeed_without_consent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let f = Arc::new(factory(vec![vec![
            tool_turn(
                "q1",
                "ask_user",
                json!({
                    "question": "Pick one",
                    "options": [{"label": "A"}, {"label": "B"}]
                }),
            ),
            tool_turn("q2", "ask_user", json!({"question": "Open-ended?"})),
            text_turn("Proceeding with defaults."),
        ]]));
        let seen = Arc::new(Seen::default());
        // Answer q1 with decline; q2 has no options so it should not send a permission card.
        seen.answers.lock().unwrap().push_back("decline");
        let cwd = dir.path().to_path_buf();

        let stop = with_client(f.clone(), seen.clone(), async |cx| {
            let id = new_session(&cx, &cwd).await?;
            let r = cx
                .send_request(PromptRequest::new(id, text("ask both")))
                .block_task()
                .await?;
            Ok(r.stop_reason)
        })
        .await;

        assert_eq!(stop, StopReason::EndTurn);
        assert_eq!(
            seen.permissions.lock().unwrap().len(),
            1,
            "only the option-bearing question should send a choice card"
        );
        let consent_log = f.operator.lock().unwrap().as_ref().unwrap().log();
        assert!(consent_log.is_empty());
        let updates_json = serde_json::to_string(&*seen.updates.lock().unwrap()).unwrap();
        assert!(updates_json.contains("declined"), "{updates_json}");
        assert!(updates_json.contains("unavailable"), "{updates_json}");
    }
}

// ── Model picker ────────────────────────────────────────────────────────────────────────────────

/// The `model` option's current value and offered values.
fn model_option(options: &[SessionConfigOption]) -> (String, Vec<String>) {
    let opt = options
        .iter()
        .find(|o| &*o.id.0 == "model")
        .expect("a model option");
    assert_eq!(opt.category, Some(SessionConfigOptionCategory::Model));
    let SessionConfigKind::Select(sel) = &opt.kind else {
        panic!("model is a select: {opt:?}");
    };
    let SessionConfigSelectOptions::Ungrouped(values) = &sel.options else {
        panic!("ungrouped: {sel:?}");
    };
    (
        sel.current_value.0.to_string(),
        values.iter().map(|v| v.value.0.to_string()).collect(),
    )
}

fn picker_factory() -> TestFactory {
    TestFactory {
        offer_fast: true,
        ..TestFactory::default()
    }
}

// A new session advertises the `model` option with the session's model selected; a factory that
// lists no models still offers the one the session has.
#[tokio::test]
async fn a_new_session_offers_the_model_option_with_its_current_model() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_path_buf();
    let picker = with_client(
        Arc::new(picker_factory()),
        Arc::new(Seen::default()),
        async |cx| {
            let r = cx
                .send_request(NewSessionRequest::new(cwd.clone()))
                .block_task()
                .await?;
            Ok(r.config_options.expect("config options"))
        },
    )
    .await;
    assert_eq!(
        model_option(&picker),
        ("default".into(), vec!["default".into(), "fast".into()])
    );
    let single = with_client(
        Arc::new(factory(vec![])),
        Arc::new(Seen::default()),
        async |cx| {
            let r = cx
                .send_request(NewSessionRequest::new(cwd.clone()))
                .block_task()
                .await?;
            Ok(r.config_options.expect("config options"))
        },
    )
    .await;
    assert_eq!(
        model_option(&single),
        ("mock/closure".into(), vec!["mock/closure".into()])
    );
}

// Setting `model` to an offered id answers with the full option set, tells the client with a
// `config_option_update`, and the next prompt goes to that model.
#[tokio::test]
async fn setting_the_model_switches_the_next_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_path_buf();
    let seen = Arc::new(Seen::default());
    let set = with_client(Arc::new(picker_factory()), seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        let set = cx
            .send_request(SetSessionConfigOptionRequest::new(
                id.clone(),
                "model",
                "fast",
            ))
            .block_task()
            .await?;
        cx.send_request(PromptRequest::new(id, text("hello")))
            .block_task()
            .await?;
        Ok(set.config_options)
    })
    .await;
    assert_eq!(
        model_option(&set),
        ("fast".into(), vec!["default".into(), "fast".into()])
    );
    let updates = seen.updates.lock().unwrap();
    let pushed = updates
        .iter()
        .find_map(|u| match u {
            SessionUpdate::ConfigOptionUpdate(c) => Some(c.config_options.clone()),
            _ => None,
        })
        .expect("a config_option_update");
    assert_eq!(model_option(&pushed).0, "fast");
    drop(updates);
    assert!(seen.text().contains("answered by fast"), "{}", seen.text());
}

// A model the session does not offer, and an option it does not have, are refused; the selection is
// unchanged.
#[tokio::test]
async fn an_unknown_model_or_option_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_path_buf();
    let seen = Arc::new(Seen::default());
    let (bad_model, bad_option) =
        with_client(Arc::new(picker_factory()), seen.clone(), async |cx| {
            let id = new_session(&cx, &cwd).await?;
            let bad_model = cx
                .send_request(SetSessionConfigOptionRequest::new(
                    id.clone(),
                    "model",
                    "anthropic/claude-from-a-repo",
                ))
                .block_task()
                .await
                .unwrap_err();
            let bad_option = cx
                .send_request(SetSessionConfigOptionRequest::new(
                    id.clone(),
                    "mode",
                    "fast",
                ))
                .block_task()
                .await
                .unwrap_err();
            cx.send_request(PromptRequest::new(id, text("hello")))
                .block_task()
                .await?;
            Ok((bad_model, bad_option))
        })
        .await;
    let detail = |e: &AcpError| format!("{e}");
    assert!(
        detail(&bad_model).contains("unknown model"),
        "{bad_model:?}"
    );
    assert!(
        detail(&bad_model).contains("default, fast"),
        "{bad_model:?}"
    );
    assert!(
        detail(&bad_option).contains("unknown config option"),
        "{bad_option:?}"
    );
    assert!(!seen.text().contains("answered by fast"), "{}", seen.text());
    assert!(
        !seen
            .updates
            .lock()
            .unwrap()
            .iter()
            .any(|u| matches!(u, SessionUpdate::ConfigOptionUpdate(_))),
        "nothing changed, so nothing is announced"
    );
}

// The chosen model is saved with the session: loading it selects that model again.
#[tokio::test]
async fn a_loaded_session_keeps_the_model_it_was_switched_to() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_path_buf();
    let store_dir = tempfile::tempdir().unwrap();
    let store = bee::session::history::SessionStore::new(store_dir.path().join("sessions"));
    let id = with_client_and_store(
        Arc::new(picker_factory()),
        Arc::new(Seen::default()),
        Some(store.clone()),
        async |cx| {
            let id = new_session(&cx, &cwd).await?;
            cx.send_request(SetSessionConfigOptionRequest::new(
                id.clone(),
                "model",
                "fast",
            ))
            .block_task()
            .await?;
            Ok(id)
        },
    )
    .await;
    let loaded = with_client_and_store(
        Arc::new(picker_factory()),
        Arc::new(Seen::default()),
        Some(store),
        async |cx| {
            let r = cx
                .send_request(LoadSessionRequest::new(id.clone(), cwd.clone()))
                .block_task()
                .await?;
            Ok(r.config_options.expect("config options"))
        },
    )
    .await;
    assert_eq!(model_option(&loaded).0, "fast");
}

/// Poll until the client has seen `what`.
async fn wait_for_text(seen: &Seen, what: &str) {
    for _ in 0..200 {
        if seen.text().contains(what) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never saw {what:?}: {}", seen.text());
}

fn wake_in_a_second(id: &str, note: &str) -> Turn {
    let args = json!({"when": {"after": "1s"}, "note": note});
    tool_turn(id, "wake_create", args)
}

// A due wakeup starts a turn with nobody asking, and a prompt that lands during it is answered after
// it rather than refused.
#[tokio::test]
async fn a_due_wakeup_runs_a_turn_and_a_prompt_meanwhile_waits_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(TestFactory {
        wakeups: Some(dir.path().join("wakeups")),
        ..factory(vec![vec![
            wake_in_a_second("c1", "look at the build"),
            text_turn("I will look later."),
            tool_turn(
                "c2",
                "bash",
                json!({"command": "sleep 1; echo built > out"}),
            ),
            text_turn("The build is fine."),
            text_turn("Answering you now."),
        ]])
    });
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let stop = with_client(f, seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        cx.send_request(PromptRequest::new(id.clone(), text("check it later")))
            .block_task()
            .await?;
        assert!(!seen.text().contains("bee: wakeup"));
        wait_for_text(&seen, "bee: wakeup w1: look at the build").await;
        let r = cx
            .send_request(PromptRequest::new(id, text("hello?")))
            .block_task()
            .await?;
        Ok(r.stop_reason)
    })
    .await;
    assert_eq!(stop, StopReason::EndTurn);
    assert!(
        dir.path().join("out").exists(),
        "the wakeup's turn finished"
    );
    let said = seen.text();
    let woke = said.find("The build is fine.").expect("the wakeup's turn");
    let answered = said.find("Answering you now.").expect("the prompt's turn");
    assert!(woke < answered, "{said}");
}

// Cancel ends both the wakeup's turn and the prompt waiting behind it.
#[tokio::test]
async fn cancel_during_a_wakeup_also_ends_the_prompt_waiting_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(TestFactory {
        wakeups: Some(dir.path().join("wakeups")),
        ..factory(vec![vec![
            wake_in_a_second("c1", "n"),
            text_turn("ok"),
            tool_turn("c2", "bash", json!({"command": "sleep 30"})),
            text_turn("still here"),
        ]])
    });
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let (waiting, took, next) = with_client(f, seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        cx.send_request(PromptRequest::new(id.clone(), text("later")))
            .block_task()
            .await?;
        wait_for_text(&seen, "bee: wakeup w1").await;
        let started = Instant::now();
        let waiting = cx
            .send_request(PromptRequest::new(id.clone(), text("hello?")))
            .block_task();
        let cancel = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            cx.send_notification(CancelNotification::new(id.clone()))
        };
        let (r, sent) = tokio::join!(waiting, cancel);
        sent?;
        let took = started.elapsed();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let next = cx
            .send_request(PromptRequest::new(id, text("again")))
            .block_task()
            .await?;
        Ok((r?.stop_reason, took, next.stop_reason))
    })
    .await;
    assert_eq!(waiting, StopReason::Cancelled);
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(next, StopReason::EndTurn);
    assert!(seen.text().contains("still here"));
}

// A wakeup that waits for a job is fired by the job's end.
#[tokio::test]
async fn the_end_of_a_job_starts_a_turn() {
    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(TestFactory {
        wakeups: Some(dir.path().join("wakeups")),
        ..factory(vec![vec![
            tool_turn(
                "c1",
                "bash",
                json!({"command": "sleep 1", "background": true}),
            ),
            tool_turn(
                "c2",
                "wake_create",
                json!({"when": {"job": "$JOB"}, "note": "read its log"}),
            ),
            text_turn("Waiting for it."),
            text_turn("It is done."),
        ]])
    });
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    with_client(f, seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        cx.send_request(PromptRequest::new(id, text("build it")))
            .block_task()
            .await?;
        wait_for_text(&seen, "read its log").await;
        wait_for_text(&seen, "It is done.").await;
        Ok(())
    })
    .await;
}

// A check between turns is nobody's prompt: a prompt and a change of model cut it short and go ahead.
#[tokio::test]
async fn a_prompt_or_a_model_change_does_not_wait_for_a_running_check() {
    let dir = tempfile::tempdir().unwrap();
    // Quick the first time, when the wakeup is made. From then on it hangs.
    let script = "await tools.bash({command: 'test ! -e slow || { echo x >> checks; sleep 30; }; touch slow'});
                  return {wake: false};";
    let f = Arc::new(TestFactory {
        wakeups: Some(dir.path().join("wakeups")),
        offer_fast: true,
        ..factory(vec![vec![
            tool_turn(
                "c1",
                "wake_create",
                json!({"when": {"script": script}, "note": "n", "until": "1s"}),
            ),
            text_turn("ok"),
            text_turn("still here"),
        ]])
    });
    let seen = Arc::new(Seen::default());
    let cwd = dir.path().to_path_buf();
    let checks = dir.path().join("checks");
    let running = async |n: usize| {
        for _ in 0..200 {
            let made = std::fs::read_to_string(&checks).unwrap_or_default();
            if made.lines().count() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("check {n} never ran: {}", seen.text());
    };
    let took = with_client(f, seen.clone(), async |cx| {
        let id = new_session(&cx, &cwd).await?;
        cx.send_request(PromptRequest::new(id.clone(), text("watch it")))
            .block_task()
            .await?;
        running(1).await;
        let started = Instant::now();
        cx.send_request(PromptRequest::new(id.clone(), text("hello?")))
            .block_task()
            .await?;
        // It was not recorded, so it is made again once the session is idle.
        running(2).await;
        cx.send_request(SetSessionConfigOptionRequest::new(id, "model", "fast"))
            .block_task()
            .await?;
        Ok(started.elapsed())
    })
    .await;
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert!(seen.text().contains("still here"), "{}", seen.text());
}
