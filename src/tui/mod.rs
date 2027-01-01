//! The full-screen TUI front-end (008-grid-tui, M3–M4). Feature-gated behind `tui`.
//!
//! Architecture: The Elm Architecture (Model → Message → update → view) over the harness's tokio
//! loop, consuming [`crate::tui::events::SessionEvent`]s beside terminal input. The [`run`] event loop
//! (T018) selects over crossterm's async [`EventStream`], the `SessionEvent` channel, and an
//! on-demand tick, driving the shared [`crate::repl::run_exchange`] turn loop through a
//! [`SessionSink`] — the same engine the durable driver and ACP use. It is `bee repl`'s only front-end:
//! a terminal that cannot host it is refused ([`frontend::check`]), never given something else.

pub mod app;
mod changes;
pub mod chat;
pub mod comb;
pub mod effects;
// The TUI's event sink: the shared turn loop's output as a stream of events (008, moved from
// `bee::session` by 024 so that name can hold the Session builder).
pub mod events;
pub mod frontend;
pub mod input;
mod interaction;
pub mod layout_store;
pub mod markdown;
pub mod message;
#[cfg(feature = "ghostty")]
mod output;
pub mod overlay;
pub mod palette;
pub mod panels;
mod private;
pub mod question;
mod scrollbox;
pub mod selection;
pub mod telemetry;
pub mod term;
pub mod theme_bridge;
pub mod view;
#[cfg(all(feature = "ghostty", target_os = "linux"))]
pub mod workspace;

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::EventStream;
use futures_util::StreamExt;

use crate::metrics::Recorder;
use crate::operator::{ConsentAsk, ConsentReceiver, Decision, QuestionReceiver};
use crate::provider::{Conversation, Model};
use crate::repl::presentation::{execute_meta_command, CommandAction, SessionLedger};
use crate::repl::{
    effective_system_prompt, lock_state, parse_meta_command, run_exchange, ExchangeResult,
    ReplConfig, ReplSession, SteeringQueue,
};
use crate::sandbox::Sandbox;
use crate::tools::ToolRegistry;
use crate::tui::events::{SessionEvent, SessionSink};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::oneshot;

use app::{update, App};
use chat::{ChatMessage, Role};
use message::Message;
use term::{message_from_event, Tui};

/// What the operator sees when a consent answer arrived too late.
const CONSENT_TOO_LATE: &str = "consent already timed out — answer dropped";

/// How often the "working…" indicator repaints during a turn. A turn always ticks at least this
/// often even with no effects running, because the spinner has to move.
const SPINNER_TICK: Duration = Duration::from_millis(120);

fn draw_session(app: &mut App, frame: &mut ratatui::Frame<'_>) {
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    if let Some(mut reporter) = app.reporter.take() {
        reporter.update(app);
        app.reporter = Some(reporter);
    }
    view::view(app, frame);
}

/// Run the full-screen TUI front-end to completion (008-grid-tui, US1 T018).
///
/// Owns the session's conversation core — a [`Conversation`], a steering queue, and a metrics
/// recorder — with input arriving through crossterm. A resumed or forked session starts from its
/// saved conversation and saves each completed turn back ([`open_session`], [`record_exchange`]); an
/// unfinished durable submission resumes before any new input is taken. Each submitted line drives one [`run_exchange`] turn via a [`SessionSink`];
/// the loop pumps streaming tokens, tool results, and denials into the model as they arrive, so the
/// screen stays live and Ctrl-C cancels the turn promptly (twice quits). Returns once the user
/// quits (or the input stream closes), with the terminal already restored.
pub async fn run(
    model: &dyn Model,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
    mut consent: Option<ConsentReceiver>,
    mut questions: Option<QuestionReceiver>,
) -> io::Result<ReplSession> {
    if config.private && config.review_edits {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private mode cannot display edit reviews",
        ));
    }
    let steering: SteeringQueue = Arc::new(Mutex::new(VecDeque::new()));
    // Lines submitted while a turn ran; each becomes its own turn, in order, once that one ends.
    let mut queued: VecDeque<String> = VecDeque::new();
    let recorder = Recorder::new("tui", format!("tui:{}", std::process::id()));

    // Session-lifetime sink bound once to the Operator so consent/operator lines emitted between
    // turns are never dropped into a closed per-turn receiver (repl-visibility 07).
    let (session_sink, mut session_rx) = SessionSink::new();
    if let Some(esc) = &config.escalation {
        esc.config
            .operator
            .set_output(Arc::new(session_sink.clone()));
    }

    // Enter the alternate screen + raw mode; the panic hook (installed here) restores first. The
    // guard then covers the abnormal exits — an early `?` return or a panic unwinding through the
    // loop restore the terminal on drop (contracts/modes-and-cli.md; T010).
    let mut terminal = term::init();
    let mut restore_guard = term::RestoreGuard::terminal();
    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
    let (calls, verbosity) = {
        let st = lock_state(config);
        (st.calls.clone(), st.verbosity.clone())
    };
    let mut app = App::new(cols, rows)
        .with_visual(config.visual)
        .with_model(model.id().to_string())
        .with_shared_state(calls, verbosity);
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    {
        if !config.private {
            app.reporter = workspace::Reporter::connect(config.wakeups.clone());
        }
    }
    if config.private {
        app.private = Some(private::Private::new(sandbox.backend()));
        consent = None;
        questions = None;
    }
    app.snapshots = config.snapshots.clone();
    // Durable prompts belong only to the operator-selected journal.
    #[cfg(feature = "durable-sessions")]
    let hist_path = config
        .durable
        .is_none()
        .then(crate::repl::history_path)
        .flatten();
    #[cfg(not(feature = "durable-sessions"))]
    let hist_path = crate::repl::history_path();
    if let Some(p) = &hist_path {
        app.input.load_history(p);
    }
    // bee's own opening: the header fades up and the footer slides in behind it (US5 §1, FR-026).
    app.chrome_cues
        .extend([effects::Chrome::Header, effects::Chrome::Footer]);

    let Opening {
        mut conversation,
        mut ledger,
        resume_durable,
    } = open_session(&mut app, model.id(), registry, config);
    #[cfg(feature = "durable-sessions")]
    if let Some(session) = &config.durable {
        if let Some(saved) = session
            .restore(config, model, registry, sandbox)
            .await
            .map_err(io::Error::other)?
        {
            ledger.seed(&saved.messages);
            replay_history(&mut app, &saved.messages);
            conversation = saved;
        }
    }
    // Load persisted Cockpit v2 dock & UI layout preferences (best-effort, never blocks startup).
    let workdir = std::env::current_dir().ok();
    let ui_prefs = layout_store::load(workdir.as_deref());
    app.apply_ui_prefs(ui_prefs);
    if config.review_edits {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        sandbox.set_edit_review(Some(tx));
        app.edits = Some(rx);
    }
    refresh_durable_size(&mut app, config).await;
    // Active model override when the operator switches profiles via `/model <alias>`.
    let mut active_model_override: Option<Arc<dyn Model>> = None;

    #[cfg(not(all(feature = "ghostty", target_os = "linux")))]
    let mut events = EventStream::new();
    // A wakeup that came due, to run as the next turn (`crate::wakeup`).
    let mut woken: Option<String> = None;
    // A supervisor closes the frontend like an input EOF, even if a modal owns
    // the keyboard. This lets the normal ledger and sandbox shutdown paths run.
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    let mut events = {
        let stop = if std::env::var_os("BEE_WORKSPACE_PANE").is_some() {
            Some(tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            )?)
        } else {
            None
        };
        Box::pin(EventStream::new().take_until(async move {
            if let Some(mut signal) = stop {
                signal.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        }))
    };
    // An unfinished durable submission resumes before any new input is taken.
    if resume_durable {
        let active_model: &dyn Model = active_model_override.as_deref().unwrap_or(model);
        let result = run_turn(
            &mut app,
            &mut terminal,
            &mut events,
            "",
            active_model,
            &mut conversation,
            registry,
            sandbox,
            config,
            &steering,
            &mut queued,
            recorder.as_ref(),
            &mut consent,
            &mut questions,
            &session_sink,
            &mut session_rx,
        )
        .await?;
        ledger.record_exchange(result);
        refresh_durable_size(&mut app, config).await;
    }

    // The Elm loop: draw, then wait for the next thing that changes the model.
    while !app.should_quit {
        if let Some(review) = &mut app.review {
            let enabled = registry.contains("bash") && !registry.is_codemode_only("bash");
            review.workspace(sandbox, enabled);
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            if let Some(command) = review.test_requested.take() {
                if !enabled {
                    review.notice = "Tests require the bash tool".into();
                } else if let Err(e) = app.output.run_tests(sandbox, &command) {
                    review.notice = format!("Cannot start tests · {e}");
                } else {
                    review.tests = true;
                    review.fullscreen = false;
                }
            }
        }
        #[cfg(all(feature = "ghostty", target_os = "linux"))]
        if std::mem::take(&mut app.output.requested) {
            if !registry.contains("bash") || registry.is_codemode_only("bash") {
                app.system_line("Interactive shells require the bash tool");
            } else if let Err(e) = app.output.start(sandbox) {
                app.system_line(format!("Cannot open shell · {e}"));
            } else {
                app.set_focus(app::Focus::Output);
            }
        }
        while let Ok(ev) = session_rx.try_recv() {
            update(&mut app, Message::session(ev));
        }
        let now = std::time::Instant::now();
        app.panels.prune(now);
        app.prune_copy_notice(now);
        // The overlay's TTL and its phase changes fire here rather than on a keypress, so a takeover
        // expires on time in a session nobody is touching (FR-017).
        app.advance_overlay(now);
        // Publish the drawable regions so the render tool can reject widgets this screen can't show.
        crate::viz::viewport::set(view::viewport_for(&app));
        app.tick_clock(now);
        refresh_http_pane(&mut app, config);
        terminal.draw(|f| draw_session(&mut app, f))?;

        // A submitted line runs through the shared slash-command router first; anything else starts
        // a model turn driven to completion while still pumping the UI.
        let wakeup = woken.take();
        let is_wakeup = wakeup.is_some();
        if let Some(text) = wakeup
            .or_else(|| queued.pop_front())
            .or_else(|| app.take_outbox())
        {
            if let Some(p) = hist_path.as_ref().filter(|_| !is_wakeup) {
                input::InputState::append_history(p, &text);
            }
            let current_model_id = active_model_override
                .as_deref()
                .map(Model::id)
                .unwrap_or_else(|| model.id())
                .to_string();
            let action = if is_wakeup {
                // bee's own message: never a slash command, whatever the note says.
                ledger.record_user_message(&text);
                CommandAction::Send(text)
            } else {
                handle_tui_submission(
                    &text,
                    &mut app,
                    &mut conversation,
                    &mut ledger,
                    registry,
                    sandbox,
                    config,
                    &current_model_id,
                    &session_sink,
                    &mut session_rx,
                )
            };
            let prompt = match action {
                CommandAction::Quit => {
                    app.should_quit = true;
                    break;
                }
                CommandAction::Handled => {
                    refresh_http_pane(&mut app, config);
                    continue;
                }
                CommandAction::SwitchModel(alias) => {
                    if let Some(profile) = config.model_profiles.iter().find(|p| p.alias == alias) {
                        let target_family =
                            crate::provider::failover::provider_family_of(&profile.model_id);
                        conversation =
                            crate::provider::failover::sanitize_conversation_for_provider(
                                &conversation,
                                target_family,
                            );
                        let retarget_inputs = crate::context::ContextInputs {
                            config: config.context.config,
                            provider_window: profile.context_window,
                            max_tokens: profile.max_tokens,
                        };
                        {
                            let mut st = lock_state(config);
                            if let Some(ctx) = st.context.as_mut() {
                                let _ = ctx.retarget(&retarget_inputs, &profile.model_id);
                            }
                        }
                        app.model_id = profile.model_id.clone();
                        active_model_override = Some(profile.model.clone());
                        if let Some(hist) = &config.history {
                            let ctx = crate::repl::session_context(
                                &profile.model_id,
                                &conversation.system,
                                registry,
                            );
                            let _ = hist.save_if_persisted(
                                &conversation.messages,
                                crate::repl::compaction_snapshot(config, &conversation.messages),
                                &ctx,
                            );
                        }
                        crate::repl::ReplOutput::info(
                            &session_sink,
                            &format!(
                                "switched model to {} ({}). /retry re-sends your last message.",
                                profile.alias, profile.model_id
                            ),
                        );
                    }
                    while let Ok(ev) = session_rx.try_recv() {
                        update(&mut app, Message::session(ev));
                    }
                    refresh_http_pane(&mut app, config);
                    continue;
                }
                CommandAction::Compact => {
                    let active_model: &dyn Model =
                        active_model_override.as_deref().unwrap_or(model);
                    let schemas = registry.schemas();
                    let ctx = {
                        let mut st = lock_state(config);
                        match st.context_for(&config.context, active_model.id()) {
                            Ok(_) => Ok((st.context.take().expect("just built"), st.model_turns)),
                            Err(e) => Err(e),
                        }
                    };
                    match ctx {
                        Err(e) => {
                            crate::repl::ReplOutput::error(
                                &session_sink,
                                &format!("invalid [context]: {e}"),
                            );
                        }
                        Ok((mut ctx, turn)) => {
                            crate::repl::ReplOutput::info(
                                &session_sink,
                                "compacting older conversation turns…",
                            );
                            let res = ctx
                                .compact_now(
                                    &mut conversation,
                                    &schemas,
                                    active_model,
                                    std::time::Instant::now() + Duration::from_secs(60),
                                    turn,
                                )
                                .await;
                            let events_out = ctx.take_events();
                            let budget_tokens = ctx.working_tokens();
                            lock_state(config).context = Some(ctx);
                            match res {
                                Ok(_) => {
                                    for ev in &events_out {
                                        crate::repl::ReplOutput::info(
                                            &session_sink,
                                            &crate::context::describe(ev, budget_tokens),
                                        );
                                    }
                                    if let Some(hist) = &config.history {
                                        let sctx = crate::repl::session_context(
                                            active_model.id(),
                                            &conversation.system,
                                            registry,
                                        );
                                        let _ = hist.save_if_persisted(
                                            &conversation.messages,
                                            crate::repl::compaction_snapshot(
                                                config,
                                                &conversation.messages,
                                            ),
                                            &sctx,
                                        );
                                    }
                                }
                                Err(e) => {
                                    crate::repl::ReplOutput::error(
                                        &session_sink,
                                        &format!("compact: {e}"),
                                    );
                                }
                            }
                        }
                    }
                    while let Ok(ev) = session_rx.try_recv() {
                        update(&mut app, Message::session(ev));
                    }
                    refresh_http_pane(&mut app, config);
                    continue;
                }
                CommandAction::Send(prompt) => prompt,
            };
            let active_model: &dyn Model = active_model_override.as_deref().unwrap_or(model);
            if let Some(notice) = crate::repl::commit_staged_undo(
                &mut conversation,
                &mut ledger.exchange_starts,
                &mut ledger.message_log,
                &mut ledger.last_user_message,
                active_model.id(),
                registry,
                config,
            ) {
                crate::repl::ReplOutput::info(&session_sink, &notice);
            }
            let before = conversation.messages.len();
            #[allow(clippy::too_many_arguments)]
            let result = run_turn(
                &mut app,
                &mut terminal,
                &mut events,
                &prompt,
                active_model,
                &mut conversation,
                registry,
                sandbox,
                config,
                &steering,
                &mut queued,
                recorder.as_ref(),
                &mut consent,
                &mut questions,
                &session_sink,
                &mut session_rx,
            )
            .await?;
            record_exchange(
                &mut app,
                &conversation,
                &mut ledger,
                before,
                !result.compactions.is_empty(),
                registry,
                config,
                active_model.id(),
            );
            ledger.record_exchange(result);
            refresh_durable_size(&mut app, config).await;
            continue;
        }

        // Idle: wait for terminal input OR a between-turn session/operator event, waking
        // periodically only when motion, an overlay countdown, or a panel TTL requires it.
        enum IdleWake {
            Input(Option<Result<crossterm::event::Event, io::Error>>),
            Session(Box<SessionEvent>),
            Due,
            Tick,
        }
        let wakeups = config.wakeups.as_ref();
        let wake = match tick_interval(&app) {
            Some(period) => tokio::select! {
                ev = events.next() => IdleWake::Input(ev),
                Some(ev) = session_rx.recv() => IdleWake::Session(Box::new(ev)),
                () = crate::wakeup::due(wakeups) => IdleWake::Due,
                _ = tokio::time::sleep(period) => IdleWake::Tick,
            },
            None => tokio::select! {
                ev = events.next() => IdleWake::Input(ev),
                Some(ev) = session_rx.recv() => IdleWake::Session(Box::new(ev)),
                () = crate::wakeup::due(wakeups) => IdleWake::Due,
            },
        };
        match wake {
            IdleWake::Tick => {
                app.periodic_redraws += 1;
                continue;
            }
            IdleWake::Session(ev) => {
                update(&mut app, Message::Session(ev));
                continue;
            }
            IdleWake::Due => {
                if let Some(fired) = wakeups.and_then(|w| w.take_due()) {
                    crate::repl::ReplOutput::info(&session_sink, &fired.notice);
                    woken = Some(fired.prompt);
                } else if let Some(w) = wakeups {
                    let open = check_wakeups(
                        &mut app,
                        &mut terminal,
                        &mut events,
                        crate::wakeup::check::run_checks(w, registry, sandbox, config),
                        &session_sink,
                        &mut session_rx,
                    )
                    .await?;
                    crate::wakeup::check::settle(sandbox).await;
                    if !open {
                        break;
                    }
                }
                continue;
            }
            IdleWake::Input(Some(Ok(ev))) => {
                if let Some(msg) = message_from_event(ev) {
                    update(&mut app, msg);
                }
                if drain_intents(&mut app, &mut terminal) {
                    terminal.clear()?; // returned from suspend — repaint the whole screen
                }
            }
            // A read error or the stream ending both mean input is gone — exit cleanly.
            IdleWake::Input(Some(Err(_)) | None) => break,
        }
    }

    #[cfg(feature = "ghostty")]
    drop(std::mem::take(&mut app.output));
    sandbox.set_edit_review(None);
    // Normal exit (quit / Ctrl-C / Ctrl-D / closed input): restore explicitly, then disarm the guard
    // so its Drop doesn't restore a second time (contracts/modes-and-cli.md: normal-quit row).
    term::restore();
    restore_guard.disarm();
    let final_model_id = active_model_override
        .as_deref()
        .map(Model::id)
        .unwrap_or_else(|| model.id());
    Ok(ledger
        .into_session(conversation, final_model_id, config, sandbox)
        .await)
}

/// Drive `checks` (a wakeup's conditions, `crate::wakeup::check`) with the screen still live. Sending a
/// message or quitting drops them: the operator never waits for a check, and it is due again after.
/// `false` when the input is gone.
async fn check_wakeups(
    app: &mut App,
    terminal: &mut Tui,
    events: &mut (impl futures_util::Stream<Item = io::Result<crossterm::event::Event>> + Unpin),
    checks: impl std::future::Future<Output = Vec<String>>,
    sink: &SessionSink,
    rx: &mut UnboundedReceiver<SessionEvent>,
) -> io::Result<bool> {
    tokio::pin!(checks);
    loop {
        // Only motion that is already on screen ticks; a check shows nothing.
        let period = tick_interval(app);
        let tick = async {
            match period {
                Some(period) => tokio::time::sleep(period).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            problems = &mut checks => {
                for problem in problems {
                    crate::repl::ReplOutput::error(sink, &problem);
                }
                return Ok(true);
            }
            Some(ev) = rx.recv() => update(app, Message::session(ev)),
            maybe = events.next() => match maybe {
                Some(Ok(ev)) => {
                    if let Some(msg) = message_from_event(ev) {
                        update(app, msg);
                    }
                    if drain_intents(app, terminal) {
                        terminal.clear()?;
                    }
                    if app.should_quit || app.has_outbox() {
                        return Ok(true);
                    }
                }
                Some(Err(_)) | None => return Ok(false),
            },
            () = tick => app.periodic_redraws += 1,
        }
        app.advance_overlay(std::time::Instant::now());
        app.tick_clock(std::time::Instant::now());
        terminal.draw(|f| draw_session(app, f))?;
    }
}

/// What a session starts with: its conversation, its ledger, and whether an unfinished durable
/// submission must resume before any new input is taken.
pub struct Opening {
    pub conversation: Conversation,
    pub ledger: SessionLedger,
    pub resume_durable: bool,
}

/// Open the session in `app` before the first frame: the greeting, and for a resumed or forked
/// session (`--resume`, `--fork`) its saved conversation, shown in the chat and seeded into the
/// model's conversation, with the session's id and any drift notices.
pub fn open_session(
    app: &mut App,
    model_id: &str,
    registry: &ToolRegistry,
    config: &ReplConfig,
) -> Opening {
    let conversation = Conversation {
        system: effective_system_prompt(&config.system_prompt, registry),
        messages: config
            .history
            .as_ref()
            .map(|h| h.initial_messages.clone())
            .unwrap_or_default(),
    };
    let mut ledger = SessionLedger::new();
    ledger.seed(&conversation.messages);

    // The host mascot has its own visible-only idle animation in the chat flow, plus a radial
    // quadrant-block reveal strictly over its sprite rect on arrival.
    if config.mascot {
        app.chat.push(ChatMessage::mascot());
        app.chat_cues.push(effects::ChatCue::Mascot);
    }
    app.chat.push(ChatMessage::text(
        Role::System,
        format!("interactive session — {model_id} — type /help for commands, ? for keybindings, q to quit"),
    ));
    replay_history(app, &conversation.messages);
    if let Some(hist) = &config.history {
        app.system_line(format!("session id: {}", hist.id()));
        for notice in &hist.startup_notices {
            app.system_line(notice.clone());
        }
    }
    #[cfg(feature = "durable-sessions")]
    let resume_durable = config.durable.as_ref().is_some_and(|s| s.has_unfinished());
    #[cfg(not(feature = "durable-sessions"))]
    let resume_durable = false;
    Opening {
        conversation,
        ledger,
        resume_durable,
    }
}

/// Show a saved conversation in the chat: what the operator said and what the model answered. Tool
/// calls are counted rather than replayed — their cards belonged to the session that ran them.
fn replay_history(app: &mut App, messages: &[crate::provider::Message]) {
    use crate::provider::Message as M;
    use crate::safe_text::safe_block;
    if messages.is_empty() {
        return;
    }
    for message in messages {
        match message {
            M::User { text, .. } => app
                .chat
                .push(ChatMessage::text(Role::User, safe_block(text).into_owned())),
            M::Assistant {
                text, tool_calls, ..
            } => {
                if let Some(text) = text.as_deref().filter(|t| !t.trim().is_empty()) {
                    let mut reply =
                        ChatMessage::text(Role::Assistant, safe_block(text).into_owned());
                    reply.mark_done();
                    app.chat.push(reply);
                }
                if !tool_calls.is_empty() {
                    let n = tool_calls.len();
                    app.chat.push(ChatMessage::text(
                        Role::Tool,
                        format!(
                            "({n} tool call{} in the saved session)",
                            if n == 1 { "" } else { "s" }
                        ),
                    ));
                }
            }
            M::ToolResult { .. } => {}
        }
    }
    app.system_line(format!(
        "— restored {} message{} —",
        messages.len(),
        if messages.len() == 1 { "" } else { "s" }
    ));
}

/// After a turn: mark where it began for `/undo` and save the session record, as `--resume` reads
/// it. A cancelled turn leaves the conversation as it found it, so there is nothing to record.
/// `compacted` is required because compaction can rewrite history while the total message count
/// shrinks; message count alone cannot prove that the exchange left no new state to save.
#[allow(clippy::too_many_arguments)]
pub fn record_exchange(
    app: &mut App,
    conversation: &Conversation,
    ledger: &mut SessionLedger,
    before: usize,
    compacted: bool,
    registry: &ToolRegistry,
    config: &ReplConfig,
    model_id: &str,
) {
    if !compacted && conversation.messages.len() <= before {
        return;
    }
    ledger.exchange_starts.push(before);
    if let Some(hist) = &config.history {
        let ctx = crate::repl::session_context(model_id, &conversation.system, registry);
        if let Err(e) = hist.save_messages(
            &conversation.messages,
            crate::repl::compaction_snapshot(config, &conversation.messages),
            &ctx,
        ) {
            app.chat.push(ChatMessage::text(
                Role::Alert,
                format!("error: session record: {e}"),
            ));
        }
    }
}

/// Read a durable session's conversation size into the header. Between turns only: the driver is
/// busy during one.
pub async fn refresh_durable_size(app: &mut App, config: &ReplConfig) {
    #[cfg(feature = "durable-sessions")]
    if let Some(session) = &config.durable {
        if let Ok(size) = session.conversation_size().await {
            app.durable_size = Some((size.bytes, size.limit));
        }
    }
    #[cfg(not(feature = "durable-sessions"))]
    let _ = (app, config);
}

/// Route a submitted TUI line through the shared slash-command router and fold all emitted
/// [`SessionEvent`]s immediately into `app`.
#[allow(clippy::too_many_arguments)]
fn handle_tui_submission(
    text: &str,
    app: &mut App,
    conversation: &mut Conversation,
    ledger: &mut SessionLedger,
    registry: &ToolRegistry,
    sandbox: &Sandbox,
    config: &ReplConfig,
    model_id: &str,
    sink: &SessionSink,
    rx: &mut UnboundedReceiver<SessionEvent>,
) -> CommandAction {
    let trimmed = text.trim();
    if let Some(cmd) = parse_meta_command(trimmed) {
        let review_turn = match &cmd {
            crate::repl::MetaCommand::Diff(arg) => config.snapshots.as_ref().and_then(|store| {
                let store = store.lock().unwrap_or_else(|e| e.into_inner());
                let n = match arg {
                    Some(raw) => raw.trim().parse().ok()?,
                    None => store.turns().last()?.turn,
                };
                store.turns().iter().any(|t| t.turn == n).then_some(n)
            }),
            _ => None,
        };
        let action = execute_meta_command(
            cmd,
            conversation,
            ledger,
            registry,
            sandbox,
            config,
            model_id,
            sink,
        );
        while let Ok(ev) = rx.try_recv() {
            update(app, Message::session(ev));
        }
        if let Some(n) = review_turn {
            app.open_changes(None, Some(n));
        }
        action
    } else {
        ledger.record_user_message(trimmed);
        CommandAction::Send(text.to_string())
    }
}

/// How long the loop may sleep before it must redraw on its own — the scheduler of FR-002, as a
/// pure function of the model so its wakeup budget is testable without a terminal.
///
/// The three states, in the order the spec fixes:
///
/// 1. **Motion** — effects run at ~60fps; a visible mascot wakes only when its pose changes.
/// 2. **Countdown** — no effects but an overlay is up: 1Hz, enough to tick the dismiss countdown and
///    fire the TTL. A 120s overlay must cost ~120 wakeups, not ~7200.
/// 3. **Idle** — `None`: fully event-driven, zero periodic redraws (SC-003).
///
/// The panel-TTL wake from 008 sits below all three: it is not a render state, just the coarse poll
/// that expires timed panels, and it exists only while a panel actually carries a TTL.
fn tick_interval(app: &App) -> Option<Duration> {
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    if app.output.live() {
        return Some(Duration::from_millis(33));
    }
    if app.pointer_enabled() {
        if let Some(review) = &app.review {
            return review.loading().then_some(Duration::from_millis(40));
        }
    }
    let ordinary = if app.effects.is_running() {
        Some(Duration::from_millis(16))
    } else if app.overlay_active() {
        Some(Duration::from_secs(1))
    } else if app.panels.has_expiring() {
        Some(Duration::from_millis(250))
    } else {
        None
    };
    ordinary
        .into_iter()
        .chain(app.mascot_tick())
        .chain(app.copy_notice_tick())
        .min()
}

/// Act on the side-effect intents the (pure) reducer surfaced: copy a yanked message via OSC 52,
/// apply runtime mouse-capture toggles, and perform the `Ctrl-Z` suspend/resume dance (US3 T035).
/// Returns `true` if the terminal was handed back to the shell and re-acquired, so the caller can
/// force a full redraw.
fn drain_intents(app: &mut App, terminal: &mut Tui) -> bool {
    if let Some(text) = app.take_yank() {
        // Best-effort: an emulator that ignores OSC 52 simply doesn't copy; never fail the session.
        let _ = term::osc52_copy(&text);
    }
    if let Some(enabled) = app.take_mouse_capture_change() {
        let _ = term::set_mouse_capture(enabled);
    }
    if app.ui_prefs_dirty {
        app.ui_prefs_dirty = false;
        layout_store::save_user(&app.ui_prefs);
    }
    if app.take_suspend() {
        *terminal = term::suspend_and_resume_with_mouse(app.mouse_capture);
        return true;
    }
    false
}

/// Drive one user→model exchange to completion while keeping the UI live (008-grid-tui, T018).
///
/// The [`run_exchange`] future borrows the conversation core; we poll it inside `tokio::select!`
/// beside the `SessionEvent` channel (streaming output), terminal input (so Ctrl-C / resize stay
/// responsive), and an on-demand tick (redraws the "working…" indicator). Every branch redraws on
/// the next loop turn. Cancelling or quitting mid-turn drops the exchange future, which kills the
/// in-flight call.
#[allow(clippy::too_many_arguments)]
async fn run_turn(
    app: &mut App,
    terminal: &mut Tui,
    events: &mut (impl futures_util::Stream<Item = io::Result<crossterm::event::Event>> + Unpin),
    text: &str,
    model: &dyn Model,
    conversation: &mut Conversation,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
    steering: &SteeringQueue,
    queued: &mut VecDeque<String>,
    recorder: Option<&Recorder>,
    consent: &mut Option<ConsentReceiver>,
    questions: &mut Option<QuestionReceiver>,
    sink: &SessionSink,
    rx: &mut UnboundedReceiver<SessionEvent>,
) -> io::Result<ExchangeResult> {
    update(app, Message::ExchangeStarted);
    let started = std::time::Instant::now();
    // A cancelled turn leaves the conversation as it found it, so no half-finished tool call reaches
    // the next request.
    let before = conversation.messages.len();
    // The consent question on screen, if one is, and those waiting their turn behind it.
    let mut asking = ConsentQueue::default();
    let mut question_queue = question::QuestionQueue::new();
    let finished: Option<ExchangeResult> = {
        let exchange = run_exchange(
            text,
            model,
            conversation,
            registry,
            sandbox,
            config,
            sink,
            steering,
            recorder,
        );
        tokio::pin!(exchange);

        // The tick exists only for the duration of a turn — the "on-demand" tick (T018): it paces the
        // "working…" indicator's redraws and idles completely between turns. While effects are running
        // it tightens to the scheduler's 16ms so animations advance smoothly mid-turn (FR-002).
        let mut turn_result: Option<ExchangeResult> = None;
        #[cfg(feature = "durable-sessions")]
        let mut cancel_sent = false;

        loop {
            asking.settle(app);
            question_queue.settle(app);
            let now = std::time::Instant::now();
            app.panels.prune(now);
            app.prune_copy_notice(now);
            app.advance_overlay(now);
            crate::viz::viewport::set(view::viewport_for(app));
            app.tick_clock(now);
            refresh_http_pane(app, config);
            terminal.draw(|f| draw_session(app, f))?;
            let period = tick_interval(app).unwrap_or(SPINNER_TICK).min(SPINNER_TICK);
            // Durable quit waits for committed cancellation and cleanup before dropping the exchange.
            if app.should_quit {
                #[cfg(feature = "durable-sessions")]
                if let Some(session) = &config.durable {
                    if !cancel_sent && turn_result.is_none() {
                        cancel_sent = session.cancel().is_ok();
                    }
                    if let Some(res) = turn_result.take() {
                        return Ok(res);
                    }
                } else {
                    return Ok(turn_result.unwrap_or_else(ExchangeResult::cancelled));
                }
                #[cfg(not(feature = "durable-sessions"))]
                return Ok(turn_result.unwrap_or_else(ExchangeResult::cancelled));
            }

            tokio::select! {
                // Guarded so a completed future is never polled again.
                result = &mut exchange, if turn_result.is_none() => {
                    // Say how the exchange ended — the same footer as the inline REPL — so a turn
                    // that produced nothing visible still leaves a line. Then fold in the trailing
                    // events, redraw once more via the loop head, and finish.
                    footer(sink, &result, started.elapsed(), model.id());
                    while let Ok(ev) = rx.try_recv() {
                        update(app, Message::session(ev));
                    }
                    update(
                        app,
                        Message::ExchangeStats(Box::new(exchange_stats(
                            &result,
                            started.elapsed(),
                            model.id(),
                            config,
                        ))),
                    );
                    update(app, Message::ExchangeFinished(result.outcome.clone()));
                    turn_result = Some(result);
                }
                Some(ev) = rx.recv() => update(app, Message::session(ev)),
                Some(ask) = next_ask(consent) => asking.push(app, ask),
                Some(ask) = question::next_question(questions) => {
                    question_queue.push(app, ask);
                }
                maybe = events.next() => match maybe {
                    Some(Ok(ev)) => {
                        if let Some(msg) = message_from_event(ev) {
                            update(app, msg);
                        }
                        if drain_intents(app, terminal) {
                            terminal.clear()?;
                        }
                        #[cfg(feature = "durable-sessions")]
                        let durable = config.durable.as_ref();
                        #[cfg(not(feature = "durable-sessions"))]
                        let durable: Option<&()> = None;
                        // Esc or Ctrl-C: the same cancellation `/cancel` asks for.
                        if app.take_cancel_request() && turn_result.is_none() {
                            #[cfg(feature = "durable-sessions")]
                            if let Some(session) = durable {
                                if let Err(error) = session.cancel() {
                                    crate::repl::ReplOutput::error(sink, &error.to_string());
                                }
                            }
                            if durable.is_none() {
                                break None;
                            }
                        }
                        if let Some(text) = app.take_outbox() {
                            match route_mid_turn(text, durable.is_some()) {
                                MidTurn::Cancel if durable.is_none() => break None,
                                MidTurn::Next(text) => {
                                    app.system_line("queued — sent when this turn ends");
                                    queued.push_back(text);
                                }
                                #[cfg(feature = "durable-sessions")]
                                routed => {
                                    let session = durable.expect("durable routes only");
                                    let admitted = match routed {
                                        MidTurn::Steer(text) => session.steer(text),
                                        _ => session.cancel(),
                                    };
                                    if let Err(error) = admitted {
                                        crate::repl::ReplOutput::error(sink, &error.to_string());
                                    }
                                }
                                #[cfg(not(feature = "durable-sessions"))]
                                _ => unreachable!("only a durable session steers"),
                            }
                        }
                    }
                    Some(Err(_)) | None => {
                        app.should_quit=true;
                        return Ok(turn_result.unwrap_or_else(ExchangeResult::cancelled))
                    },
                },
                _ = tokio::time::sleep(period) => app.periodic_redraws += 1,
            }

            // Once the turn has ended and its trailing events are drained, one final redraw + return.
            if let Some(res) = turn_result.take() {
                refresh_http_pane(app, config);
                terminal.draw(|f| draw_session(app, f))?;
                return Ok(res);
            }
        }
    };
    if let Some(res) = finished {
        return Ok(res);
    }
    // Only a non-durable cancel gets here: the exchange (and its in-flight call) is dropped.
    while let Ok(ev) = rx.try_recv() {
        update(app, Message::session(ev));
    }
    conversation.messages.truncate(before);
    update(
        app,
        Message::ExchangeFinished(crate::repl::ExchangeOutcome::Terminated("cancelled".into())),
    );
    app.system_line(crate::repl::TURN_CANCELLED);
    Ok(ExchangeResult::cancelled())
}

/// The per-exchange footer, through the sink like every other session line.
fn footer(
    sink: &SessionSink,
    result: &crate::repl::ExchangeResult,
    elapsed: std::time::Duration,
    model_id: &str,
) {
    use crate::repl::ReplOutput;
    let line = crate::repl::exchange_footer(result, elapsed, model_id);
    if crate::repl::footer_is_alert(result) {
        sink.footer_alert(&line);
    } else {
        sink.footer(&line);
    }
}

/// Fold one finished exchange into the status rail's telemetry.
///
/// Context usage is the last request's billed input, which the context manager keeps:
/// `ExchangeResult::usage` is a sum over the exchange's model calls and says nothing about the size
/// of any one request. It is measured against the size compaction works to. Both are zero when there
/// is no such number (no usage report, or a durable session, which has no manager), and the rail then
/// keeps what it last showed.
fn exchange_stats(
    result: &crate::repl::ExchangeResult,
    elapsed: std::time::Duration,
    model_id: &str,
    config: &ReplConfig,
) -> app::ExchangeStats {
    let (context_used, context_budget) = lock_state(config)
        .context
        .as_ref()
        .and_then(|ctx| Some((ctx.last_request_tokens()?, ctx.working_tokens())))
        .unwrap_or_default();
    app::ExchangeStats {
        model_calls: result.model_calls,
        usage: result.usage,
        cost_usd: result
            .usage
            .and_then(|usage| crate::metrics::pricing::cost(model_id, &usage)),
        elapsed_secs: elapsed.as_secs_f64(),
        context_used,
        context_budget,
    }
}

/// What a line submitted while a turn runs does. It never joins the running turn as text: a
/// durable session admits it as steering (durable-sessions-plan.md), any other session sends it as
/// the next turn. `/cancel` cancels in both.
#[derive(Debug, PartialEq, Eq)]
enum MidTurn {
    Cancel,
    Steer(String),
    Next(String),
}

fn route_mid_turn(text: String, durable: bool) -> MidTurn {
    if text.trim() == "/cancel" {
        MidTurn::Cancel
    } else if durable {
        MidTurn::Steer(text)
    } else {
        MidTurn::Next(text)
    }
}

/// The consent question on screen and the ones waiting behind it, first come first served.
///
/// Asks can overlap — parallel subagents escalate through the same operator — and the modal holds
/// one. A later ask must never replace the one on screen: the operator's `y`, already on its way,
/// would land on a request they have not read, and the request they did read would be refused by
/// its dropped reply. So a later ask waits, unseen, until the one before it is settled.
#[derive(Default)]
struct ConsentQueue {
    /// The reply to the question on screen, if one is.
    asking: Option<oneshot::Sender<Decision>>,
    queued: VecDeque<ConsentAsk>,
}

impl ConsentQueue {
    /// Take a new ask: on screen now if nothing is, behind the others otherwise.
    fn push(&mut self, app: &mut App, ask: ConsentAsk) {
        if self.asking.is_none() {
            app.ask_consent(ask.request.render_lines());
            self.asking = Some(ask.reply);
        } else {
            self.queued.push_back(ask);
        }
    }

    /// Whether a question is on screen.
    fn is_asking(&self) -> bool {
        self.asking.is_some()
    }

    /// Send the operator's answer to the question it answers, take a question off screen once the
    /// operator has stopped waiting for it (024 T059), and then show the next one still waited
    /// for. An answer with nowhere to go is reported, never applied.
    fn settle(&mut self, app: &mut App) {
        if let Some(decision) = app.take_consent_answer() {
            let sent = self.asking.take().map(|reply| reply.send(decision).is_ok());
            if sent != Some(true) {
                app.system_line(CONSENT_TOO_LATE);
            }
        }
        if self.asking.as_ref().is_some_and(|r| r.is_closed()) {
            self.asking.take();
            app.close_consent();
        }
        if self.asking.is_none() {
            while let Some(next) = self.queued.pop_front() {
                if !next.reply.is_closed() {
                    app.ask_consent(next.request.render_lines());
                    self.asking = Some(next.reply);
                    break;
                }
            }
        }
    }
}

/// The next consent question, or never when there is no channel.
async fn next_ask(rx: &mut Option<ConsentReceiver>) -> Option<ConsentAsk> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Drive `fut` — the session being built — to completion, asking its start-up consent questions as
/// modals (024 T060). The full screen is entered only when the first question arrives, and left
/// before returning, so `run` starts from a clean terminal and no reader outlives this call.
pub async fn serve_startup<F: std::future::Future>(fut: F, rx: &mut ConsentReceiver) -> F::Output {
    tokio::pin!(fut);
    let mut screen: Option<(Tui, term::RestoreGuard, App, EventStream)> = None;
    let mut asking = ConsentQueue::default();
    let output = loop {
        if let Some((terminal, _, app, _)) = screen.as_mut() {
            asking.settle(app);
            // A quit here refuses the question; the session itself starts, and quits from there.
            app.should_quit = false;
            let _ = terminal.draw(|f| draw_session(app, f));
        }
        tokio::select! {
            out = &mut fut => break out,
            Some(ask) = rx.recv() => {
                let (_, _, app, _) = screen.get_or_insert_with(|| {
                    let terminal = term::init();
                    let guard = term::RestoreGuard::terminal();
                    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
                    let mut app = App::new(cols, rows);
                    #[cfg(all(feature="ghostty",target_os="linux"))]
                    {app.reporter=workspace::Reporter::connect(None);}
                    app.system_line("starting the session — a skill asks for capabilities");
                    (terminal, guard, app, EventStream::new())
                });
                asking.push(app, ask);
            }
            Some(ev) = async { screen.as_mut().expect("guarded").3.next().await },
                if screen.is_some() =>
            {
                if let (Ok(ev), Some((_, _, app, _))) = (ev, screen.as_mut()) {
                    if let Some(msg) = message_from_event(ev) {
                        update(app, msg);
                    }
                }
            }
            // Wake to notice a question the operator stopped waiting for.
            _ = tokio::time::sleep(SPINNER_TICK), if asking.is_asking() => {}
        }
    };
    if let Some((_, mut guard, _, events)) = screen.take() {
        drop(events);
        term::restore();
        guard.disarm();
    }
    output
}

/// Upsert the live HTTP history pane when new exchanges have arrived (019 US9). A no-op in a session
/// without `[policy.http]`, and between arrivals.
fn refresh_http_pane(app: &mut App, config: &ReplConfig) {
    if let Some(source) = &config.http_pane {
        if let Some(spec) = source.refresh() {
            let was_present = app.panels.get("http").is_some();
            app.panels.upsert("http", spec);
            if !was_present {
                app.panel_sel = app.panels.len().saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod consent_tests {
    use super::*;
    use crate::operator::ConsentRequest;

    /// An ask for one tool, and the end its answer arrives on.
    fn ask(tool: &str) -> (ConsentAsk, oneshot::Receiver<Decision>) {
        let (reply, rx) = oneshot::channel();
        let request = ConsentRequest {
            origin: crate::grants::GrantOrigin::Explicit,
            tools: vec![tool.into()],
            filesystem: Default::default(),
            exec: Vec::new(),
            net: Vec::new(),
            http_targets: Vec::new(),
            http_methods: Vec::new(),
            turn: 1,
        };
        (ConsentAsk { request, reply }, rx)
    }

    /// What the modal on screen asks for.
    fn on_screen(app: &App) -> String {
        app.consent.as_ref().expect("a question").lines.join("\n")
    }

    #[test]
    fn an_answer_reaches_the_question_it_answers() {
        let mut app = App::new(120, 40);
        let mut asking = ConsentQueue::default();
        let (first, mut rx) = ask("bash");
        asking.push(&mut app, first);
        app.consent_answer = Some(Decision::Granted);
        app.consent = None;
        asking.settle(&mut app);
        assert_eq!(rx.try_recv(), Ok(Decision::Granted));
        assert!(!asking.is_asking());
    }

    #[test]
    fn a_question_nobody_waits_for_leaves_the_screen() {
        let mut app = App::new(120, 40);
        let mut asking = ConsentQueue::default();
        let (first, rx) = ask("bash");
        asking.push(&mut app, first);
        drop(rx); // the operator's timeout fired
        asking.settle(&mut app);
        assert!(app.consent.is_none() && !asking.is_asking());
    }

    #[test]
    fn a_late_answer_is_reported_and_dropped() {
        let mut app = App::new(120, 40);
        let mut asking = ConsentQueue::default();
        let (first, rx) = ask("bash");
        asking.push(&mut app, first);
        drop(rx);
        app.consent_answer = Some(Decision::Granted);
        let before = app.chat.len();
        asking.settle(&mut app);
        assert_eq!(app.chat.len(), before + 1, "the operator is told");
    }

    /// Two asks overlap (parallel subagents). The second must not take the first one's place on
    /// screen, or the answer meant for the first: it waits, and is asked on its own.
    #[test]
    fn a_second_ask_waits_behind_the_first_and_never_takes_its_answer() {
        let mut app = App::new(120, 40);
        let mut asking = ConsentQueue::default();
        let (first, mut first_rx) = ask("read_docs");
        let (second, mut second_rx) = ask("write_ssh_keys");
        asking.push(&mut app, first);
        asking.push(&mut app, second);
        asking.settle(&mut app);
        assert!(on_screen(&app).contains("read_docs"), "the first stays up");
        assert!(!on_screen(&app).contains("write_ssh_keys"));
        assert!(first_rx.try_recv().is_err(), "nothing answered yet");

        // The operator reads the first and grants it.
        app.consent_read();
        update(&mut app, Message::char('y'));
        asking.settle(&mut app);
        assert_eq!(first_rx.try_recv(), Ok(Decision::Granted));
        assert_eq!(
            second_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty),
            "the second is still pending, neither granted nor refused"
        );

        // Only now is the second on screen — as a new question that a key in flight cannot grant.
        assert!(on_screen(&app).contains("write_ssh_keys"));
        update(&mut app, Message::char('y'));
        asking.settle(&mut app);
        assert_eq!(
            second_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        update(&mut app, Message::char('n'));
        asking.settle(&mut app);
        assert_eq!(second_rx.try_recv(), Ok(Decision::Denied));
        assert!(app.consent.is_none() && !asking.is_asking());
    }

    #[test]
    fn a_queued_ask_nobody_waits_for_any_more_is_never_shown() {
        let mut app = App::new(120, 40);
        let mut asking = ConsentQueue::default();
        let (first, first_rx) = ask("one");
        let (second, second_rx) = ask("two");
        let (third, mut third_rx) = ask("three");
        asking.push(&mut app, first);
        asking.push(&mut app, second);
        asking.push(&mut app, third);
        drop(second_rx); // timed out while it waited its turn
        drop(first_rx);
        asking.settle(&mut app);
        assert!(on_screen(&app).contains("three"));
        assert!(third_rx.try_recv().is_err(), "still pending");
    }
}

#[cfg(test)]
mod mid_turn_tests {
    use super::*;

    #[test]
    fn a_line_typed_mid_turn_waits_for_its_own_turn() {
        assert_eq!(
            route_mid_turn("and the tests?".into(), false),
            MidTurn::Next("and the tests?".into())
        );
    }

    #[test]
    fn cancel_cancels_instead_of_reaching_the_model() {
        assert_eq!(route_mid_turn("/cancel".into(), false), MidTurn::Cancel);
        assert_eq!(route_mid_turn(" /cancel ".into(), false), MidTurn::Cancel);
        assert_eq!(route_mid_turn("/cancel".into(), true), MidTurn::Cancel);
    }

    #[test]
    fn a_durable_session_admits_mid_turn_text_as_steering() {
        assert_eq!(
            route_mid_turn("focus on auth".into(), true),
            MidTurn::Steer("focus on auth".into())
        );
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;
    use crate::config::VisualConfig;
    use crate::render_spec::RenderSpec;
    use crate::tui::effects::{self, Origin, ResolveCtx};
    use ratatui::layout::Rect;

    /// How many periodic wakeups this session costs over `window` — zero when the loop is purely
    /// event-driven. The scheduler's decision *is* the wakeup budget, so measuring it here measures
    /// SC-003 without standing up a terminal and a tokio runtime.
    fn wakeups(app: &App, window: Duration) -> u128 {
        match tick_interval(app) {
            Some(period) => window.as_nanos() / period.as_nanos(),
            None => 0,
        }
    }

    #[test]
    fn completed_reactions_stop_ticking() {
        let mut app = App::new(80, 24);
        app.mascot_visible = true;
        for mood in [
            crate::viz::bee::Mood::Finished,
            crate::viz::bee::Mood::Concerned,
        ] {
            app.mascot_mood = mood;
            app.mascot_elapsed = Duration::ZERO;
            assert!(tick_interval(&app).is_some());
            app.mascot_elapsed = Duration::from_secs(2);
            assert_eq!(tick_interval(&app), None);
        }
    }

    #[test]
    fn mascot_waits_for_pose_changes_without_delaying_panel_expiry() {
        let mut app = App::new(80, 24);
        app.mascot_visible = true;
        assert_eq!(tick_interval(&app), Some(Duration::from_millis(120)));
        app.mascot_elapsed = Duration::from_millis(600);
        assert_eq!(tick_interval(&app), Some(Duration::from_millis(4200)));
        app.visual.animations = false;
        assert_eq!(tick_interval(&app), None);
        app.visual.animations = true;
        app.panels.apply(crate::render_spec::PanelOp::Upsert {
            id: "flash".into(),
            spec: RenderSpec::Separator,
            ttl_ms: Some(1000),
            effect: None,
        });
        assert_eq!(tick_interval(&app), Some(Duration::from_millis(250)));
    }

    #[test]
    fn an_idle_session_never_wakes_up_on_its_own() {
        // SC-003: no effects, no overlay, no expiring panel — nothing to redraw for.
        let mut app = App::new(120, 24);
        app.panels.upsert("m", RenderSpec::Separator);
        assert!(tick_interval(&app).is_none());
        assert_eq!(wakeups(&app, Duration::from_secs(60)), 0);
    }

    #[test]
    fn running_effects_put_the_loop_in_its_60fps_state() {
        let mut app = App::new(120, 24);
        let ctx = ResolveCtx {
            visual: app.visual,
            area: Rect::new(0, 0, 20, 5),
            origin: Origin::Agent,
            color: true,
        };
        assert!(effects::apply(
            &mut app.effects,
            Some("m"),
            &effects::panel_enter_spec(),
            &ctx
        ));
        assert_eq!(tick_interval(&app), Some(Duration::from_millis(16)));
    }

    #[test]
    fn a_motionless_session_can_never_reach_the_60fps_state() {
        // FR-006c, structurally: with animations off nothing registers, so `is_running()` is false
        // forever and state 1 is unreachable no matter what the agent asks for.
        let mut app = App::new(120, 24).with_visual(VisualConfig {
            animations: false,
            ..VisualConfig::default()
        });
        let ctx = ResolveCtx::agent(app.visual, Rect::new(0, 0, 20, 5));
        for origin in [Origin::Agent, Origin::Chrome] {
            let ctx = ResolveCtx { origin, ..ctx };
            assert!(!effects::apply(
                &mut app.effects,
                Some("m"),
                &effects::panel_enter_spec(),
                &ctx
            ));
        }
        assert!(!app.effects.is_running());
        assert!(tick_interval(&app).is_none());
        assert_eq!(wakeups(&app, Duration::from_secs(60)), 0);
    }

    #[test]
    fn a_showing_overlay_costs_one_wakeup_per_second_not_sixty() {
        // SC-003 / FR-002 state 2: the countdown needs a redraw per second, and that is all it
        // needs. A 10-second overlay budget of ≤ 15 is the assertion the spec names; holding the
        // motion state instead would cost 600.
        let t0 = std::time::Instant::now();
        let mut app = App::new(120, 24);
        app.show_overlay(RenderSpec::Separator, Some(10_000), t0);
        // Past the entrance, with no effects left running.
        app.advance_overlay(t0 + Duration::from_millis(250));
        assert_eq!(
            app.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Showing)
        );
        assert!(!app.effects.is_running(), "nothing is animating");

        assert_eq!(tick_interval(&app), Some(Duration::from_secs(1)));
        assert_eq!(wakeups(&app, Duration::from_secs(10)), 10);
        assert!(wakeups(&app, Duration::from_secs(10)) <= 15);
    }

    #[test]
    fn an_overlay_countdown_still_ticks_with_animations_disabled() {
        // FR-015: the countdown is information, not motion, so the kill switch does not silence it.
        let t0 = std::time::Instant::now();
        let mut app = App::new(120, 24).with_visual(VisualConfig {
            animations: false,
            ..VisualConfig::default()
        });
        app.show_overlay(RenderSpec::Separator, Some(10_000), t0);
        app.advance_overlay(t0);
        assert_eq!(
            tick_interval(&app),
            Some(Duration::from_secs(1)),
            "still 1Hz — but never 60fps, because nothing was registered"
        );
        assert!(!app.effects.is_running());
    }

    #[test]
    fn the_loop_goes_quiet_again_once_the_overlay_is_gone() {
        let t0 = std::time::Instant::now();
        let mut app = App::new(120, 24);
        app.show_overlay(RenderSpec::Separator, Some(1_000), t0);
        app.advance_overlay(t0 + Duration::from_millis(1_300));
        assert!(app.overlay.is_none());
        assert!(tick_interval(&app).is_none(), "back to fully event-driven");
    }

    #[test]
    fn a_timed_panel_polls_coarsely_and_stops_once_it_expires() {
        // 008's TTL wake is not a render state — it's the coarse poll that expires panels, and it
        // lives below all three of FR-002's states.
        let mut app = App::new(120, 24);
        app.panels.apply(crate::render_spec::PanelOp::Upsert {
            id: "flash".into(),
            spec: RenderSpec::Separator,
            ttl_ms: Some(50),
            effect: None,
        });
        assert_eq!(tick_interval(&app), Some(Duration::from_millis(250)));

        app.panels
            .prune(std::time::Instant::now() + Duration::from_millis(100));
        assert!(
            tick_interval(&app).is_none(),
            "the poll retires with the panel"
        );
    }
}

#[cfg(test)]
mod tests {
    /// The gauge shows the size of the last request, not the exchange's running total.
    #[test]
    fn the_context_gauge_shows_the_last_request() {
        let config = super::ReplConfig::default();
        let usage = |input_tokens| crate::provider::Usage {
            input_tokens,
            ..Default::default()
        };
        {
            let mut state = super::lock_state(&config);
            let ctx = state
                .context_for(&config.context, "anthropic/claude-opus-5-5")
                .unwrap();
            ctx.observe(1_000, Some(&usage(200_000)));
            ctx.observe(1_000, Some(&usage(210_000)));
        }
        let result = crate::repl::ExchangeResult {
            usage: Some(usage(410_000)),
            model_calls: 2,
            ..crate::repl::ExchangeResult::cancelled()
        };
        let stats = super::exchange_stats(
            &result,
            std::time::Duration::from_secs(1),
            "anthropic/claude-opus-5-5",
            &config,
        );
        assert_eq!(
            (stats.context_used, stats.context_budget),
            (210_000, 300_000)
        );
    }

    use super::*;
    use crate::repl::{ExchangeOutcome, ExchangeResult};
    use crate::tui::events::SessionEvent;

    fn ended(outcome: ExchangeOutcome) -> ExchangeResult {
        ExchangeResult {
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
            outcome,
            model_calls: 1,
            tool_calls: 0,
            denials: 0,
            turns: Vec::new(),
            audit: Vec::new(),
            usage: None,
            compactions: Vec::new(),
            last_stop: None,
            reasoning_chars: 0,
        }
    }

    /// The TUI used to print nothing when an exchange ended; it now leaves the same footer line the
    /// inline REPL does, naming how the exchange ended.
    #[test]
    fn a_terminated_exchange_leaves_a_footer_with_its_reason() {
        let (sink, mut rx) = SessionSink::new();
        let result = ended(ExchangeOutcome::Terminated("hook timed out".into()));
        footer(
            &sink,
            &result,
            std::time::Duration::from_millis(5),
            "mock/x",
        );
        drop(sink);
        let got: Vec<SessionEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(
            matches!(got.as_slice(), [SessionEvent::Footer(s)]
                if s.starts_with("— terminated: hook timed out · no text")),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn tui_slash_commands_match_inline_router_and_persist_session_transcript() {
        use crate::repl::presentation::Verbosity;
        use crate::tools::registry_for;

        let dir = tempfile::tempdir().unwrap();
        let save_path = dir.path().join("tui-save.json");
        let config = ReplConfig {
            policy_label: "test-policy (enforced)".into(),
            ..ReplConfig::default()
        };
        let registry = registry_for(&["read_file".to_string(), "bash".to_string()], None);
        let mut sandbox = Sandbox::host(crate::sandbox::key_vars(None));
        let mut conversation = Conversation {
            system: "sys".into(),
            messages: vec![crate::provider::Message::User {
                text: "prior".into(),
                attachments: Vec::new(),
            }],
        };
        let mut ledger = SessionLedger::new();
        let (sink, mut rx) = SessionSink::new();
        let (calls, verbosity) = {
            let st = lock_state(&config);
            (st.calls.clone(), st.verbosity.clone())
        };
        let mut app = App::new(120, 40).with_shared_state(calls, verbosity);

        let all_chat = |app: &App| -> String {
            app.chat
                .iter()
                .filter_map(|m| match &m.body {
                    chat::Body::Text(s) | chat::Body::Markdown(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        // /help, /tools, /policy, /skills, /audit, /credits
        for cmd in [
            "/help", "/tools", "/policy", "/skills", "/audit", "/credits",
        ] {
            assert_eq!(
                handle_tui_submission(
                    cmd,
                    &mut app,
                    &mut conversation,
                    &mut ledger,
                    &registry,
                    &sandbox,
                    &config,
                    "mock/x",
                    &sink,
                    &mut rx,
                ),
                CommandAction::Handled,
                "{cmd}"
            );
        }
        let text = all_chat(&app);
        assert!(text.contains("/credits"), "/help lists /credits:\n{text}");
        assert!(
            text.contains("read_file"),
            "/tools lists read_file:\n{text}"
        );
        assert!(
            text.contains("policy: test-policy (enforced)"),
            "/policy matches:\n{text}"
        );
        assert!(
            text.contains("no skills discovered"),
            "/skills matches:\n{text}"
        );
        assert!(
            text.contains("no audit events recorded yet"),
            "/audit matches:\n{text}"
        );
        assert!(
            text.contains("no credit grants configured"),
            "/credits matches:\n{text}"
        );

        // Unknown command gives the exact same error as inline REPL.
        assert_eq!(
            handle_tui_submission(
                "/bogus",
                &mut app,
                &mut conversation,
                &mut ledger,
                &registry,
                &sandbox,
                &config,
                "mock/x",
                &sink,
                &mut rx,
            ),
            CommandAction::Handled
        );
        assert!(
            all_chat(&app).contains("error: unknown command: /bogus (try /help)"),
            "unknown command error:\n{}",
            all_chat(&app)
        );

        // /verbose toggles Normal -> Verbose and /verbose quiet sets Quiet.
        assert_eq!(app.verbosity(), Verbosity::Normal);
        handle_tui_submission(
            "/verbose",
            &mut app,
            &mut conversation,
            &mut ledger,
            &registry,
            &sandbox,
            &config,
            "mock/x",
            &sink,
            &mut rx,
        );
        assert_eq!(app.verbosity(), Verbosity::Verbose);
        handle_tui_submission(
            "/verbose quiet",
            &mut app,
            &mut conversation,
            &mut ledger,
            &registry,
            &sandbox,
            &config,
            "mock/x",
            &sink,
            &mut rx,
        );
        assert_eq!(app.verbosity(), Verbosity::Quiet);

        // Record a tool call via TUI SessionEvent, then expand it with /show 1.
        update(
            &mut app,
            Message::session(SessionEvent::ToolCall {
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "src/lib.rs" }),
            }),
        );
        update(
            &mut app,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok("pub mod render;\n")),
                audit: vec![],
            }),
        );
        handle_tui_submission(
            "/show 1",
            &mut app,
            &mut conversation,
            &mut ledger,
            &registry,
            &sandbox,
            &config,
            "mock/x",
            &sink,
            &mut rx,
        );
        assert!(
            all_chat(&app).contains("pub mod render;"),
            "/show 1 expands full tool output:\n{}",
            all_chat(&app)
        );

        // Normal message + /retry
        assert_eq!(
            handle_tui_submission(
                "check the tests",
                &mut app,
                &mut conversation,
                &mut ledger,
                &registry,
                &sandbox,
                &config,
                "mock/x",
                &sink,
                &mut rx,
            ),
            CommandAction::Send("check the tests".into())
        );
        assert_eq!(
            handle_tui_submission(
                "/retry",
                &mut app,
                &mut conversation,
                &mut ledger,
                &registry,
                &sandbox,
                &config,
                "mock/x",
                &sink,
                &mut rx,
            ),
            CommandAction::Send("check the tests".into())
        );

        // /save writes valid JSON transcript
        handle_tui_submission(
            &format!("/save {}", save_path.display()),
            &mut app,
            &mut conversation,
            &mut ledger,
            &registry,
            &sandbox,
            &config,
            "mock/x",
            &sink,
            &mut rx,
        );
        let saved = std::fs::read_to_string(&save_path).expect("saved transcript");
        let parsed: serde_json::Value = serde_json::from_str(&saved).expect("valid json");
        assert_eq!(parsed["model_id"], "mock/x");

        // /clear clears conversation and TUI chat history
        handle_tui_submission(
            "/clear",
            &mut app,
            &mut conversation,
            &mut ledger,
            &registry,
            &sandbox,
            &config,
            "mock/x",
            &sink,
            &mut rx,
        );
        assert!(conversation.messages.is_empty());
        assert_eq!(app.chat.len(), 1, "only the clear ack remains");

        // /quit returns CommandAction::Quit
        assert_eq!(
            handle_tui_submission(
                "/quit",
                &mut app,
                &mut conversation,
                &mut ledger,
                &registry,
                &sandbox,
                &config,
                "mock/x",
                &sink,
                &mut rx,
            ),
            CommandAction::Quit
        );

        // SessionLedger finalizes into a complete ReplSession (backing `--save --tui`).
        let session = ledger
            .into_session(conversation, "mock/x", &config, &mut sandbox)
            .await;
        assert!(session.transcript.is_some());
        assert_eq!(session.transcript.unwrap().model_id, "mock/x");
    }

    #[test]
    fn session_lifetime_operator_sink_delivers_messages_between_turns() {
        use crate::operator::{ChannelConsent, Operator};
        let (consent, _consent_rx) = ChannelConsent::new();
        let op = Operator::interactive(consent, Arc::new(crate::operator::NullOutput));
        let (session_sink, mut session_rx) = SessionSink::new();
        op.set_output(Arc::new(session_sink));

        // Emit a line outside any turn — the receiver is still alive so it is never dropped.
        op.output().info("granted /tmp/work = write (5 turns)");

        let mut app = App::new(120, 40);
        let ev = session_rx
            .try_recv()
            .expect("between-turn operator event received");
        update(&mut app, Message::session(ev));
        assert!(app.chat.iter().any(|m| matches!(
            &m.body,
            chat::Body::Text(t) if t.contains("granted /tmp/work = write")
        )));
    }
}

/// Resume in the TUI (MOON-336): a saved conversation, an unfinished durable submission, and a
/// durable session's size against its limit — driven through the same calls `run` makes, minus the
/// terminal.
#[cfg(test)]
mod resume_tests {
    use super::*;
    use crate::provider::mock_model::MockModel;
    use crate::provider::{Message as M, Turn};
    use crate::session::history::{
        SessionContext, SessionHistoryHandle, SessionRecord, SessionStore,
    };

    /// Every prose line in the chat, joined — what the operator can read.
    fn chat_text(app: &App) -> String {
        app.chat
            .iter()
            .filter_map(|m| match &m.body {
                chat::Body::Text(t) | chat::Body::Markdown(t) => Some(t.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// One exchange through the shared loop, its events folded into `app` as `run_turn` folds them.
    async fn exchange(
        app: &mut App,
        text: &str,
        model: &dyn Model,
        conversation: &mut Conversation,
        registry: &mut ToolRegistry,
        sandbox: &mut Sandbox,
        config: &ReplConfig,
    ) -> ExchangeResult {
        let (sink, mut rx) = SessionSink::new();
        let steering: SteeringQueue = Arc::new(Mutex::new(VecDeque::new()));
        let result = run_exchange(
            text,
            model,
            conversation,
            registry,
            sandbox,
            config,
            &sink,
            &steering,
            None,
        )
        .await;
        while let Ok(ev) = rx.try_recv() {
            update(app, Message::session(ev));
        }
        result
    }

    #[tokio::test]
    async fn a_resumed_session_shows_its_conversation_and_saves_the_next_turn() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let ctx = SessionContext::new("mock/scripted", "sys", Vec::<String>::new());
        let mut record = SessionRecord::new("repl-saved".into(), dir.path(), &ctx);
        record.update(
            vec![
                M::User {
                    text: "what is in src?".into(),
                    attachments: Vec::new(),
                },
                M::Assistant {
                    text: Some("a lib and a binary".into()),
                    tool_calls: Vec::new(),
                    reasoning: Vec::new(),
                },
            ],
            &ctx,
        );
        store.save(&record).unwrap();
        let history = SessionHistoryHandle::restored(
            store.clone(),
            store.load("repl-saved").unwrap(),
            &ctx,
            vec!["resumed session repl-saved (2 messages)".into()],
        );
        let config = ReplConfig {
            system_prompt: "sys".into(),
            mascot: false,
            history: Some(history),
            ..ReplConfig::default()
        };
        let mut registry = ToolRegistry::new();
        let mut app = App::new(120, 40);

        let mut opening = open_session(&mut app, "mock/scripted", &registry, &config);
        assert!(!opening.resume_durable);
        assert_eq!(opening.conversation.messages.len(), 2, "the model sees it");
        let shown = chat_text(&app);
        for needle in [
            "what is in src?",
            "a lib and a binary",
            "session id: repl-saved",
            "resumed session repl-saved (2 messages)",
        ] {
            assert!(shown.contains(needle), "{needle:?} missing:\n{shown}");
        }
        assert!(
            app.chat.iter().all(|m| !m.is_open_assistant()),
            "a restored reply is finished, so the next delta starts its own message"
        );

        // The next turn continues the conversation and is saved for the next --resume.
        let model = MockModel::scripted(vec![Turn::text("and tests")]);
        let mut sandbox = Sandbox::host(vec![]);
        let before = opening.conversation.messages.len();
        exchange(
            &mut app,
            "and tests?",
            &model,
            &mut opening.conversation,
            &mut registry,
            &mut sandbox,
            &config,
        )
        .await;
        record_exchange(
            &mut app,
            &opening.conversation,
            &mut opening.ledger,
            before,
            false,
            &registry,
            &config,
            model.id(),
        );
        assert!(chat_text(&app).contains("and tests"));
        assert_eq!(opening.ledger.exchange_starts, vec![before]);
        assert_eq!(store.load("repl-saved").unwrap().messages.len(), 4);
    }

    #[test]
    fn record_exchange_saves_a_shrunken_post_compaction_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let ctx = SessionContext::new("mock/scripted", "sys", Vec::<String>::new());
        let old_messages = vec![
            M::User {
                text: "old task".into(),
                attachments: Vec::new(),
            },
            M::Assistant {
                text: Some("old one".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
            M::Assistant {
                text: Some("old two".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
            M::Assistant {
                text: Some("old three".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
            M::Assistant {
                text: Some("old four".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
        ];
        let mut record = SessionRecord::new("repl-compacted".into(), dir.path(), &ctx);
        record.update(old_messages, &ctx);
        store.save(&record).unwrap();
        let history = SessionHistoryHandle::restored(
            store.clone(),
            store.load("repl-compacted").unwrap(),
            &ctx,
            Vec::new(),
        );
        let config = ReplConfig {
            system_prompt: "sys".into(),
            mascot: false,
            history: Some(history),
            ..ReplConfig::default()
        };
        let registry = ToolRegistry::new();
        let mut app = App::new(120, 40);
        let mut ledger = SessionLedger::new();
        let conversation = Conversation {
            system: "sys".into(),
            messages: vec![
                M::User {
                    text: "old task".into(),
                    attachments: Vec::new(),
                },
                M::User {
                    text: "[bee: summary of earlier turns]".into(),
                    attachments: Vec::new(),
                },
                M::Assistant {
                    text: None,
                    tool_calls: vec![crate::provider::ToolCall {
                        id: "new-call".into(),
                        name: "read_file".into(),
                        arguments: serde_json::json!({"path":"new.txt"}),
                        signature: None,
                    }],
                    reasoning: Vec::new(),
                },
                M::ToolResult {
                    call_id: "new-call".into(),
                    name: "read_file".into(),
                    content: "UNIQUE_RESULT".into(),
                    is_error: false,
                    provenance: crate::provider::Provenance::Child,
                    attachments: Vec::new(),
                },
                M::Assistant {
                    text: Some("done".into()),
                    tool_calls: Vec::new(),
                    reasoning: Vec::new(),
                },
            ],
        };
        record_exchange(
            &mut app,
            &conversation,
            &mut ledger,
            5,
            true,
            &registry,
            &config,
            "mock/scripted",
        );
        let saved = store.load("repl-compacted").unwrap();
        assert_eq!(
            serde_json::to_value(saved.messages).unwrap(),
            serde_json::to_value(conversation.messages).unwrap()
        );
    }

    #[tokio::test]
    async fn a_fresh_session_is_saved_so_it_can_be_resumed() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let ctx = SessionContext::new("mock/scripted", "sys", Vec::<String>::new());
        let config = ReplConfig {
            system_prompt: "sys".into(),
            mascot: false,
            history: Some(SessionHistoryHandle::fresh(
                store.clone(),
                "repl-new".into(),
                dir.path(),
                &ctx,
            )),
            ..ReplConfig::default()
        };
        let mut registry = ToolRegistry::new();
        let mut app = App::new(120, 40);
        let mut opening = open_session(&mut app, "mock/scripted", &registry, &config);
        assert!(chat_text(&app).contains("session id: repl-new"));
        let model = MockModel::scripted(vec![Turn::text("hi")]);
        let mut sandbox = Sandbox::host(vec![]);
        exchange(
            &mut app,
            "hello",
            &model,
            &mut opening.conversation,
            &mut registry,
            &mut sandbox,
            &config,
        )
        .await;
        record_exchange(
            &mut app,
            &opening.conversation,
            &mut opening.ledger,
            0,
            false,
            &registry,
            &config,
            model.id(),
        );
        assert_eq!(store.load("repl-new").unwrap().messages.len(), 2);
    }

    #[cfg(feature = "durable-sessions")]
    fn admit_unfinished(path: &std::path::Path, id: &crate::session::durable::SessionId) {
        use crate::session::{driver, durable};
        let mut store = durable::store::Store::open(path, id.clone()).unwrap();
        store
            .admit(
                "request",
                &serde_json::json!({"kind":"Submission", "text":"work", "started_ms":driver::now_ms(),
                    "limits":{"turns":5,"tool_calls":5,"timeout_ms":30000,"tool_timeout_ms":10000,"model_attempts":2}}),
            )
            .unwrap();
    }

    #[cfg(feature = "durable-sessions")]
    #[tokio::test]
    async fn an_unfinished_durable_submission_resumes_before_new_input() {
        use crate::session::{driver, durable};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("session");
        let id = durable::SessionId("tui-resume".into());
        admit_unfinished(&path, &id);
        // No request named: the session finds its own unfinished submission, as on a plain reopen.
        let session = driver::Session::open(path, id, "fixture".into(), None)
            .await
            .unwrap();
        assert_eq!(session.resume_request(), Some("request"));
        let config = ReplConfig {
            durable: Some(session.clone()),
            system_prompt: "system".into(),
            mascot: false,
            ..ReplConfig::default()
        };
        let mut registry = ToolRegistry::new();
        registry.enable_evidence(session.evidence());
        let mut sandbox = Sandbox::host(vec![]);
        let mut app = App::new(120, 40);

        let mut opening = open_session(&mut app, "mock/scripted", &registry, &config);
        assert!(
            opening.resume_durable,
            "the unfinished submission runs before the first prompt"
        );
        // `run` resumes with an empty line, exactly as here.
        let model = MockModel::scripted(vec![Turn::text("picked up where it stopped")]);
        let result = exchange(
            &mut app,
            "",
            &model,
            &mut opening.conversation,
            &mut registry,
            &mut sandbox,
            &config,
        )
        .await;
        assert_eq!(result.outcome, crate::repl::ExchangeOutcome::Responded);
        assert!(
            chat_text(&app).contains("picked up where it stopped"),
            "{}",
            chat_text(&app)
        );
        // The resumed conversation is the durable one: the submission's own text came with it.
        assert!(opening
            .conversation
            .messages
            .iter()
            .any(|m| matches!(m, M::User { text, .. } if text == "work")));

        refresh_durable_size(&mut app, &config).await;
        let (bytes, limit) = app.durable_size.expect("a durable session shows its size");
        assert!(bytes > 0);
        assert_eq!(limit, 64 * 1024 * 1024);
    }

    #[cfg(feature = "durable-sessions")]
    #[tokio::test]
    async fn a_full_durable_session_says_why_it_refused_and_what_to_do() {
        use crate::session::{driver, durable};
        let root = tempfile::tempdir().unwrap();
        let id = durable::SessionId("tui-full".into());
        let session = driver::Session::open(root.path().join("s"), id, "fixture".into(), None)
            .await
            .unwrap();
        session
            .set_retention(driver::Retention {
                conversation_bytes: 64,
                ..driver::Retention::default()
            })
            .await
            .unwrap();
        let config = ReplConfig {
            durable: Some(session.clone()),
            system_prompt: "system".into(),
            mascot: false,
            ..ReplConfig::default()
        };
        let mut registry = ToolRegistry::new();
        registry.enable_evidence(session.evidence());
        let mut sandbox = Sandbox::host(vec![]);
        let mut app = App::new(120, 40);
        let mut opening = open_session(&mut app, "mock/scripted", &registry, &config);
        refresh_durable_size(&mut app, &config).await;
        assert_eq!(app.durable_size, Some((0, 64)));

        let model = MockModel::scripted(vec![
            Turn::text("a reply long enough to fill a tiny session"),
            Turn::text("never sent"),
        ]);
        let first = exchange(
            &mut app,
            "first",
            &model,
            &mut opening.conversation,
            &mut registry,
            &mut sandbox,
            &config,
        )
        .await;
        assert_eq!(first.outcome, crate::repl::ExchangeOutcome::Responded);
        refresh_durable_size(&mut app, &config).await;
        let (bytes, limit) = app.durable_size.unwrap();
        assert!(bytes >= limit, "{bytes} of {limit}");
        assert!(view::durable_size_label(bytes, limit).contains("full"));

        exchange(
            &mut app,
            "second",
            &model,
            &mut opening.conversation,
            &mut registry,
            &mut sandbox,
            &config,
        )
        .await;
        let shown = chat_text(&app);
        assert!(shown.contains("conversation is full"), "{shown}");
        assert!(shown.contains("start a new session"), "{shown}");
        assert!(shown.contains("--session-dir"), "{shown}");
    }
}
