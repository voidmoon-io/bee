//! `bee acp-fake-harness` (026 T003): a scripted ACP v1 agent standing in for Claude Code in tests
//! and VM cases. Compiled only with `test-support` or `vm-test`.
//!
//! On `session/prompt` it runs the JSON action list in `FAKE_HARNESS_SCRIPT` and reports each
//! action's outcome as an `agent_message_chunk` line, so a test reads what happened from the
//! harness's final turn — what bee reports to the delegating model. Actions:
//!
//! | Action | Does |
//! |---|---|
//! | `{"say": text}` | says `text` |
//! | `{"write": {"path", "text"}}` / `{"read": path}` | file I/O from inside the scope |
//! | `{"connect_via_proxy": {"host", "port"}}` | HTTP `CONNECT` through `HTTPS_PROXY`, with its credential |
//! | `{"connect_direct": {"host", "port"}}` | a plain TCP connect, bypassing the proxy |
//! | `{"fork_sleeper": secs}` | a detached `sleep` in its own session |
//! | `{"call_fs_read": path}` | asks its client for `fs/read_text_file` |
//! | `{"ask_permission": title}` | asks its client's permission (allow once / always / reject) |
//! | `{"run": [argv…]}` | runs a program (its exit and first stdout line) |
//! | `{"wait_file": {"path", "secs"}}` | waits for a file to appear |
//! | `{"sleep": secs}` | sleeps; `session/cancel` interrupts |
//! | `{"stderr": text}` | writes a line to stderr |
//! | `{"exit": code}` | exits at once, answering nothing |
//! | `{"stop": reason}` | the prompt's stop reason (`end_turn` by default) |

use std::io::{Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    AgentCapabilities, CancelNotification, ContentBlock, ContentChunk, Implementation,
    InitializeRequest, InitializeResponse, NewSessionRequest, NewSessionResponse, PermissionOption,
    PermissionOptionKind, PromptRequest, PromptResponse, ReadTextFileRequest,
    RequestPermissionOutcome, RequestPermissionRequest, SessionConfigOption,
    SessionConfigOptionCategory, SessionConfigOptionValue, SessionConfigSelectOption, SessionId,
    SessionMode, SessionModeState, SessionNotification, SessionUpdate,
    SetSessionConfigOptionRequest, SetSessionConfigOptionResponse, SetSessionModeRequest,
    SetSessionModeResponse, StopReason, TextContent, ToolCallUpdate, ToolCallUpdateFields,
};
use agent_client_protocol::v1::ConnectionTo;
use agent_client_protocol::{Agent, ByteStreams, Client, Error as AcpError};
use serde_json::Value;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

/// Run the fake harness on stdio until its client closes it.
pub fn main() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fake harness: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let script: Vec<Value> = std::env::var("FAKE_HARNESS_SCRIPT")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    match rt.block_on(serve(script)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fake harness: {e}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Default)]
struct FakeState {
    selected_model: Option<String>,
    selected_mode: Option<String>,
}

fn csv_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn build_config_options(
    models: &[String],
    current_model: Option<&str>,
) -> Vec<SessionConfigOption> {
    if models.is_empty() {
        return Vec::new();
    }
    let current = current_model.unwrap_or(models[0].as_str()).to_string();
    let choices: Vec<SessionConfigSelectOption> = models
        .iter()
        .map(|m| SessionConfigSelectOption::new(m.clone(), m.clone()))
        .collect();
    vec![
        SessionConfigOption::select("model", "Model", current, choices)
            .category(SessionConfigOptionCategory::Model),
    ]
}

fn build_modes(modes: &[String], current_mode: Option<&str>) -> Option<SessionModeState> {
    if modes.is_empty() {
        return None;
    }
    let current = current_mode.unwrap_or(modes[0].as_str()).to_string();
    let available: Vec<SessionMode> = modes
        .iter()
        .map(|m| SessionMode::new(m.clone(), m.clone()))
        .collect();
    Some(SessionModeState::new(current, available))
}

async fn serve(script: Vec<Value>) -> Result<(), agent_client_protocol::Error> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let c2 = cancelled.clone();
    let offered_models = Arc::new(csv_env("FAKE_HARNESS_MODELS"));
    let offered_modes = Arc::new(csv_env("FAKE_HARNESS_MODES"));
    let state = Arc::new(Mutex::new(FakeState {
        selected_model: offered_models.first().cloned(),
        selected_mode: offered_modes.first().cloned(),
    }));
    let (models_new, modes_new) = (offered_models.clone(), offered_modes.clone());
    let (models_set, state_set_cfg) = (offered_models.clone(), state.clone());
    let (modes_set, state_set_mode) = (offered_modes.clone(), state.clone());
    let state_prompt = state.clone();
    let transport = ByteStreams::new(
        tokio::io::stdout().compat_write(),
        tokio::io::stdin().compat(),
    );
    Agent
        .v1()
        .name("fake-harness")
        .on_receive_request(
            async move |req: InitializeRequest, responder, _cx| {
                let _ = req;
                responder.respond(
                    InitializeResponse::new(agent_client_protocol::schema::ProtocolVersion::V1)
                        .agent_capabilities(AgentCapabilities::new())
                        .agent_info(Implementation::new("fake-harness", "0.1")),
                )
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |_req: NewSessionRequest, responder, _cx| {
                let mut resp = NewSessionResponse::new("fake-1");
                let opts = build_config_options(&models_new, None);
                if !opts.is_empty() {
                    resp = resp.config_options(opts);
                }
                if let Some(modes) = build_modes(&modes_new, None) {
                    resp = resp.modes(modes);
                }
                responder.respond(resp)
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: SetSessionConfigOptionRequest, responder, _cx| {
                let val = match &req.value {
                    SessionConfigOptionValue::ValueId { value } => value.0.to_string(),
                    _ => {
                        return responder.respond_with_error(
                            AcpError::invalid_params().data("expected value id"),
                        );
                    }
                };
                if req.config_id.0.as_ref() != "model" || !models_set.contains(&val) {
                    return responder.respond_with_error(
                        AcpError::invalid_params().data(format!("unsupported option value: {val}")),
                    );
                }
                state_set_cfg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .selected_model = Some(val.clone());
                responder.respond(SetSessionConfigOptionResponse::new(build_config_options(
                    &models_set,
                    Some(&val),
                )))
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: SetSessionModeRequest, responder, _cx| {
                let mode = req.mode_id.0.to_string();
                if !modes_set.contains(&mode) {
                    return responder.respond_with_error(
                        AcpError::invalid_params().data(format!("unsupported mode: {mode}")),
                    );
                }
                state_set_mode
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .selected_mode = Some(mode);
                responder.respond(SetSessionModeResponse::new())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: PromptRequest, responder, cx: ConnectionTo<Client>| {
                let script = script.clone();
                let cancelled = cancelled.clone();
                let state = state_prompt.clone();
                let prompt_text: String = req
                    .prompt
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text(t) => Some(t.text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let conn = cx.clone();
                cx.spawn(async move {
                    let stop = run_script(
                        &conn,
                        req.session_id,
                        &script,
                        &cancelled,
                        &prompt_text,
                        &state,
                    )
                    .await;
                    responder.respond(PromptResponse::new(stop))
                })
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |_n: CancelNotification, _cx| {
                c2.store(true, Ordering::SeqCst);
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_to(transport)
        .await
}

fn say(cx: &ConnectionTo<Client>, session: &SessionId, text: String) {
    let _ = cx.send_notification(SessionNotification::new(
        session.clone(),
        SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(
            text,
        )))),
    ));
}

async fn run_script(
    cx: &ConnectionTo<Client>,
    session: SessionId,
    script: &[Value],
    cancelled: &AtomicBool,
    prompt_text: &str,
    state: &Mutex<FakeState>,
) -> StopReason {
    let mut stop = StopReason::EndTurn;
    for action in script {
        if cancelled.load(Ordering::SeqCst) {
            return StopReason::Cancelled;
        }
        let Some((name, arg)) = action.as_object().and_then(|o| o.iter().next()) else {
            continue;
        };
        let line = match name.as_str() {
            "say" => arg.as_str().unwrap_or_default().to_string(),
            "echo_prompt" => format!("prompt={prompt_text}"),
            "report_state" => {
                let st = state.lock().unwrap_or_else(|e| e.into_inner());
                format!(
                    "model={} mode={}",
                    st.selected_model.as_deref().unwrap_or("none"),
                    st.selected_mode.as_deref().unwrap_or("none")
                )
            }
            "write" => {
                let path = arg["path"].as_str().unwrap_or_default();
                match std::fs::write(path, arg["text"].as_str().unwrap_or("x")) {
                    Ok(()) => format!("write {path}: ok"),
                    Err(e) => format!("write {path}: denied ({e})"),
                }
            }
            "read" => {
                let path = arg.as_str().unwrap_or_default();
                match std::fs::read(path) {
                    Ok(b) => format!("read {path}: ok ({} bytes)", b.len()),
                    Err(e) => format!("read {path}: denied ({e})"),
                }
            }
            "connect_via_proxy" => {
                let (host, port) = (
                    arg["host"].as_str().unwrap_or_default(),
                    arg["port"].as_u64().unwrap_or(443),
                );
                format!("connect_via_proxy {host}:{port}: {}", via_proxy(host, port))
            }
            "connect_direct" => {
                let (host, port) = (
                    arg["host"].as_str().unwrap_or_default(),
                    arg["port"].as_u64().unwrap_or(443),
                );
                let r = std::net::TcpStream::connect_timeout(
                    &match format!("{host}:{port}").parse() {
                        Ok(a) => a,
                        Err(e) => {
                            say(
                                cx,
                                &session,
                                format!("connect_direct {host}:{port}: bad address ({e})\n"),
                            );
                            continue;
                        }
                    },
                    Duration::from_secs(3),
                );
                match r {
                    Ok(_) => format!("connect_direct {host}:{port}: open"),
                    Err(e) => format!("connect_direct {host}:{port}: shut ({e})"),
                }
            }
            "fork_sleeper" => {
                use std::os::unix::process::CommandExt;
                let secs = arg.as_u64().unwrap_or(300).to_string();
                let mut c = std::process::Command::new("sleep");
                c.arg(&secs)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                let pre_exec_fn = || {
                    // SAFETY: `setsid` is async-signal-safe and detaches the sleeper from our session.
                    unsafe {
                        libc::setsid();
                    }
                    Ok(())
                };
                // SAFETY: `pre_exec_fn` only invokes async-signal-safe `setsid` between fork and exec.
                unsafe {
                    c.pre_exec(pre_exec_fn);
                }
                match c.spawn() {
                    Ok(ch) => format!("fork_sleeper: pid {}", ch.id()),
                    Err(e) => format!("fork_sleeper: failed ({e})"),
                }
            }
            "call_fs_read" => {
                let path = arg.as_str().unwrap_or("/etc/hostname");
                match cx
                    .send_request(ReadTextFileRequest::new(session.clone(), path))
                    .block_task()
                    .await
                {
                    Ok(_) => "fs/read_text_file: answered".to_string(),
                    Err(e) => format!("fs/read_text_file: refused ({})", e.code),
                }
            }
            "ask_permission" => {
                let title = arg.as_str().unwrap_or("do it").to_string();
                let req = RequestPermissionRequest::new(
                    session.clone(),
                    ToolCallUpdate::new("perm-1", ToolCallUpdateFields::new().title(title)),
                    vec![
                        PermissionOption::new(
                            "always",
                            "Always",
                            PermissionOptionKind::AllowAlways,
                        ),
                        PermissionOption::new("once", "Once", PermissionOptionKind::AllowOnce),
                        PermissionOption::new("no", "No", PermissionOptionKind::RejectOnce),
                    ],
                );
                match cx.send_request(req).block_task().await {
                    Ok(r) => match r.outcome {
                        RequestPermissionOutcome::Selected(s) => {
                            format!("ask_permission: chose {}", s.option_id)
                        }
                        _ => "ask_permission: cancelled".to_string(),
                    },
                    Err(e) => format!("ask_permission: error ({e})"),
                }
            }
            "run" => {
                let argv: Vec<String> = arg
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let Some((prog, rest)) = argv.split_first() else {
                    continue;
                };
                match tokio::process::Command::new(prog).args(rest).output().await {
                    Ok(o) => format!(
                        "run {prog}: exit {}: {}",
                        o.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .next()
                            .unwrap_or_default()
                    ),
                    Err(e) => format!("run {prog}: failed ({e})"),
                }
            }
            "wait_file" => {
                let path = arg["path"].as_str().unwrap_or_default().to_string();
                let until = std::time::Instant::now()
                    + Duration::from_secs(arg["secs"].as_u64().unwrap_or(10));
                while !std::path::Path::new(&path).exists() && std::time::Instant::now() < until {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                format!("wait_file {path}: {}", std::path::Path::new(&path).exists())
            }
            "sleep" => {
                let until = std::time::Instant::now()
                    + Duration::from_secs_f64(arg.as_f64().unwrap_or(1.0));
                while std::time::Instant::now() < until {
                    if cancelled.load(Ordering::SeqCst) {
                        say(cx, &session, "sleep: cancelled\n".into());
                        return StopReason::Cancelled;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                "sleep: done".to_string()
            }
            "stderr" => {
                eprintln!("{}", arg.as_str().unwrap_or_default());
                continue;
            }
            "exit" => {
                let _ = std::io::stderr().flush();
                #[expect(
                    clippy::exit,
                    reason = "test-only ACP fake harness simulates an abrupt worker crash"
                )]
                std::process::exit(arg.as_i64().unwrap_or(3) as i32);
            }
            "stop" => {
                stop = match arg.as_str().unwrap_or("end_turn") {
                    "max_tokens" => StopReason::MaxTokens,
                    "max_turn_requests" => StopReason::MaxTurnRequests,
                    "refusal" => StopReason::Refusal,
                    _ => StopReason::EndTurn,
                };
                continue;
            }
            other => format!("{other}: unknown action"),
        };
        say(cx, &session, format!("{line}\n"));
    }
    stop
}

/// `CONNECT host:port` through `$HTTPS_PROXY`, with its userinfo as the credential. The status line.
fn via_proxy(host: &str, port: u64) -> String {
    let Ok(url) = std::env::var("HTTPS_PROXY") else {
        return "no HTTPS_PROXY".into();
    };
    let rest = url.trim_start_matches("http://");
    let (userinfo, addr) = match rest.rsplit_once('@') {
        Some((u, a)) => (Some(u), a),
        None => (None, rest),
    };
    let addr = addr.trim_end_matches('/');
    let mut s = match std::net::TcpStream::connect(addr) {
        Ok(s) => s,
        Err(e) => return format!("proxy unreachable ({e})"),
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(u) = userinfo {
        let decoded = percent_decode(u);
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            crate::provider::media::base64_encode(decoded.as_bytes())
        ));
    }
    req.push_str("\r\n");
    if let Err(e) = s.write_all(req.as_bytes()) {
        return format!("write failed ({e})");
    }
    let mut buf = [0u8; 512];
    match s.read(&mut buf) {
        Ok(n) => String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap_or_default()
            .to_string(),
        Err(e) => format!("read failed ({e})"),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
