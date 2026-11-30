//! Interactive REPL (US5): a human chats with a sandboxed coding agent in real time.
//!
//! Where [`crate::episode`] drives a *scripted* task to completion and stops, the REPL replaces that
//! outer driver with an interactive loop — the user types a message, the agent responds (making any
//! number of tool calls along the way), everything is shown, and control returns to the user for the
//! next message. The conversation persists for the whole session.
//!
//! The *inner* agent-turn loop is structurally similar to the episode loop but has different
//! semantics — text-only means "back to the user", not "episode ends"; there is no wall-clock
//! deadline; the conversation outlives a single exchange — so it is its own code here. It reuses the
//! same low-level building blocks: [`Model::stream`], [`ToolRegistry::execute`],
//! [`Sandbox::drain_audit`]. `episode.rs` is deliberately left untouched.
//!
//! ## Live IO model
//!
//! The session keeps exactly one `readline` outstanding at all times, on a blocking thread. When the
//! user is idle its result is the next message/command; while an exchange is running the same
//! outstanding line becomes a *steering* message — queued and injected before the agent's next model
//! call, so the user can redirect the agent mid-task without interrupting and cold-starting. All
//! agent output flows through a rustyline [`ExternalPrinter`](rustyline::ExternalPrinter) so it
//! scrolls above the live input line rather than corrupting it, and assistant prose streams in a
//! line at a time as the model generates it.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bee_core::AuditEvent;
use futures_util::StreamExt;
use rustyline::error::ReadlineError;
use rustyline::DefaultEditor;
use time::OffsetDateTime;

use crate::provider::{
    Conversation, Message, Model, StopReason, StreamEvent, ToolSchema, Turn, Usage,
};
use crate::render_spec::{EffectSpec, RenderSpec};
use crate::sandbox::Sandbox;
use crate::tools::{ToolRegistry, ToolResult};
use crate::transcript::{
    EpisodeStatus, EpisodeTranscript, HarnessNote, NoteKind, RecordedCall, Timing, TranscriptTurn,
};

pub mod consent_input;
pub mod presentation;
pub mod summary;
pub mod terminal;

pub use terminal::TerminalOutput;

/// A shared queue of user "steering" messages typed while an exchange is running. The main loop
/// pushes to it; [`run_exchange`] drains it before each model call and injects the lines as user
/// turns, so the agent catches them on its next turn.
pub type SteeringQueue = Arc<Mutex<VecDeque<String>>>;

/// Configuration for an interactive REPL session.
pub struct ReplConfig {
    #[cfg(feature = "durable-sessions")]
    pub durable: Option<Arc<crate::session::driver::Session>>,
    #[cfg(feature = "durable-sessions")]
    pub durable_timeout_secs: u64,
    #[cfg(feature = "durable-sessions")]
    pub durable_tool_call_limit: u32,
    /// System prompt for the session.
    pub system_prompt: String,
    /// Max model calls per user message before forcing a pause (safety cap).
    /// Prevents a runaway agent from making 200 API calls off one message.
    pub agent_turn_budget: u32,
    /// Per-tool-call timeout (seconds). Individual tool calls that hang are killed.
    pub tool_timeout_secs: u64,
    /// Max retries on transient provider errors (429/5xx).
    pub max_retries: u32,
    /// How long an open model stream may send nothing before the turn is ended with an error
    /// (seconds). 0 turns the limit off.
    pub stream_idle_secs: u64,
    /// Human-readable label for the active policy/enforcement mode, shown by `/policy`.
    pub policy_label: String,
    /// Play the bee mascot animation once at startup (003-visual-render, Slice 2, FR-032). On by
    /// default; suppress with `--no-bee` / `BEE_MASCOT=0`.
    pub mascot: bool,
    /// Pre-rendered `/mcp` output: configured MCP servers, their status, and the domain policy
    /// (004-mcp-client, US10). `None` when MCP is not configured / the `mcp` feature is off.
    pub mcp_summary: Option<String>,
    /// A source of tools that can change mid-session — the MCP bridge (004 FR-043). Refreshed at turn
    /// start through [`crate::turn::RefreshHook`] (024 FR-030). `None`: nothing to refresh.
    pub tool_refresh: Option<Arc<dyn crate::turn::ToolRefresh>>,
    /// Discovered skills (006-skills), shared with the `skill` tool. Backs the `/skill` command and
    /// the system-prompt nudge. Defaults to an empty registry (no skills, no `/skill`).
    pub skills: Arc<crate::skills::SkillRegistry>,
    /// The three presentation axes (009): how much screen the agent may claim, whether anything
    /// animates, and how long a takeover may live. Resolved once at startup from CLI > env >
    /// scenario > default.
    pub visual: crate::config::VisualConfig,
    /// Dynamic capability grants (007-dynamic-grants). `None` ⇒ escalation is off and the exchange
    /// behaves exactly as before. An interactive session is where this earns its keep: unlike an
    /// episode, the operator is present, so consent can be a prompt rather than a pre-authorizing
    /// ceiling file.
    pub escalation: Option<ReplEscalation>,
    /// Delegation (018), present when the session holds the `task` tool.
    pub delegation: Option<crate::delegate::Delegation>,
    /// The live HTTP history pane (019 US9). Set only in a session with `[policy.http]`.
    pub http_pane: Option<std::sync::Arc<dyn HttpPane>>,
    /// The context settings below the session (025): user and project `[context]`, and the provider
    /// file's window and reply limit.
    pub context: crate::context::ContextInputs,
    /// Stuck detection (025 US2), already validated: the front-end resolves `[stuck]` at start-up so a
    /// bad table is refused before the first message.
    pub stuck: crate::stuck::ResolvedStuck,
    /// Operator `[credits]` config for `/credits` (non-blocking cached summary).
    pub credits: crate::credits::CreditsConfig,
    /// Configured model ids for `/credits` spend-down advice.
    pub configured_models: Vec<String>,
    /// State that outlives one exchange (025): the context manager and bee's queued notes. Behind a
    /// lock for the reason [`ReplEscalation`] is: [`run_exchange`] takes `&ReplConfig`. Never held
    /// across an `.await`.
    pub state: Mutex<ReplState>,
    /// Ordinary session continuity record store (`--resume`, `--fork`, `/undo`). `None` disables
    /// on-disk session history persistence (e.g. unit tests and durable sessions).
    pub history: Option<crate::session::history::SessionHistoryHandle>,
}

/// The REPL's session-lifetime context state (025). [`ReplState::reset`] is `/clear`'s half of it.
#[derive(Debug)]
pub struct ReplState {
    /// Built on first use from [`ReplConfig::context`] and the model's id, unless the front-end built
    /// it at start-up (to report a bad `[context]` before the first message).
    pub context: Option<crate::context::ContextManager>,
    /// bee's notes for the next model call, recorded on the turn they precede (025 FR-028).
    pub pending: Vec<crate::transcript::HarnessNote>,
    /// The current streak of identical calls (025 US2). Built on first use from
    /// [`ReplConfig::stuck`]. Spans exchanges — a streak can cross user messages — and `/clear`
    /// forgets it.
    pub stuck: Option<crate::stuck::StreakTracker>,
    /// Model turns since the session began (024 D3): what lease lifetimes are counted in, and the turn
    /// a call is stamped with. Monotonic across exchanges, and not reset by `/clear` — a lease
    /// outlives the conversation that asked for it.
    pub model_turns: u32,
    /// Numbered tool-call cards for `/show <n>`, shared with the active front-end output.
    pub calls: Arc<Mutex<presentation::CallLedger>>,
    /// Active presentation verbosity (`Verbosity::to_u8`), toggled at runtime via `/verbose`.
    pub verbosity: Arc<std::sync::atomic::AtomicU8>,
}

impl Default for ReplState {
    fn default() -> Self {
        Self {
            context: None,
            pending: Vec::new(),
            stuck: None,
            model_turns: 0,
            calls: Arc::new(Mutex::new(presentation::CallLedger::default())),
            verbosity: Arc::new(std::sync::atomic::AtomicU8::new(
                presentation::Verbosity::Normal.to_u8(),
            )),
        }
    }
}

impl ReplState {
    /// State with a context manager the front-end has already built.
    pub fn with_context(context: crate::context::ContextManager) -> ReplState {
        ReplState {
            context: Some(context),
            ..Self::default()
        }
    }

    /// The streak tracker, built from `cfg` if there is none yet.
    fn stuck_for(&mut self, cfg: crate::stuck::ResolvedStuck) -> &mut crate::stuck::StreakTracker {
        self.stuck
            .get_or_insert_with(|| crate::stuck::StreakTracker::new(cfg))
    }

    /// The context manager, built from `inputs` for `model_id` if there is none yet.
    fn context_for(
        &mut self,
        inputs: &crate::context::ContextInputs,
        model_id: &str,
    ) -> Result<&mut crate::context::ContextManager, crate::context::ConfigError> {
        if self.context.is_none() {
            let (ctx, _notice) =
                crate::context::ContextManager::for_session(inputs, None, model_id)?;
            self.context = Some(ctx);
        }
        Ok(self.context.as_mut().expect("just built"))
    }

    /// Forget per-conversation state (`/clear`, 025 FR-019).
    pub fn reset(&mut self) {
        if let Some(c) = &mut self.context {
            c.reset();
        }
        self.pending.clear();
        if let Some(t) = &mut self.stuck {
            t.reset();
        }
        self.calls.lock().expect("call ledger").clear();
    }
}

/// Session-lifetime escalation state for the REPL.
///
/// A grant outlives the exchange that requested it — the point of a capability is that the next
/// message can use it — but [`run_exchange`] takes `&ReplConfig`, so the mutable half lives behind a
/// lock rather than in the signature. Lease lifetimes are counted in model turns by
/// [`ReplState::model_turns`], which is monotonic across exchanges: a `Ttl::Turns` lease measured
/// per exchange would silently reset every time the user pressed enter.
pub struct ReplEscalation {
    /// The static half: base, ceiling, hooks, consent sink, timeout, default TTL.
    pub config: crate::grants::escalate::LoopEscalation,
    /// The mutable half. `tokio::sync::Mutex` because it is held across the consent `await`.
    pub active: tokio::sync::Mutex<crate::grants::ActivePolicy>,
}

impl ReplEscalation {
    /// Build session state from an escalation config, starting the active policy at its `base`.
    pub fn new(config: crate::grants::escalate::LoopEscalation) -> Result<Self, String> {
        let active = crate::grants::ActivePolicy::new(config.base.clone(), config.ceiling.clone())?;
        Ok(ReplEscalation {
            config,
            active: tokio::sync::Mutex::new(active),
        })
    }
}

impl Default for ReplConfig {
    fn default() -> Self {
        ReplConfig {
            #[cfg(feature = "durable-sessions")]
            durable: None,
            #[cfg(feature = "durable-sessions")]
            durable_timeout_secs: 120,
            #[cfg(feature = "durable-sessions")]
            durable_tool_call_limit: 1024,
            system_prompt: "You are a coding agent operating in a sandbox. You have access to \
                            bash, read_file, write_file, edit_file, ensure_line, list_directory, \
                            glob and search tools. Prefer edit_file or ensure_line to rewriting a \
                            whole file; both are idempotent, so repeating one reports \
                            `unchanged`. Use them to help the user with their tasks."
                .to_string(),
            agent_turn_budget: 25,
            tool_timeout_secs: 30,
            max_retries: 3,
            stream_idle_secs: DEFAULT_STREAM_IDLE_SECS,
            policy_label: "none".to_string(),
            mascot: true,
            mcp_summary: None,
            tool_refresh: None,
            skills: Arc::new(crate::skills::SkillRegistry::default()),
            visual: crate::config::VisualConfig::default(),
            escalation: None,
            delegation: None,
            http_pane: None,
            context: crate::context::ContextInputs::default(),
            stuck: crate::stuck::ResolvedStuck::default(),
            credits: crate::credits::CreditsConfig::default(),
            configured_models: Vec::new(),
            state: Mutex::new(ReplState::default()),
            history: None,
        }
    }
}

/// How the REPL renders to the user. The default impl ([`TerminalOutput`]) writes through a
/// rustyline external printer with ANSI color; a `Vec<String>` collector makes the agent-turn loop
/// testable without a terminal.
pub trait ReplOutput: Send + Sync {
    /// A chunk of streaming assistant prose (no trailing newline implied).
    fn assistant_delta(&self, chunk: &str);
    /// The end of an assistant prose block — flush any buffered partial line.
    fn assistant_end(&self);
    /// A tool call the agent requested (before it runs).
    fn tool_call(&self, name: &str, arguments: &serde_json::Value);
    /// Incremental live output emitted while a foreground subprocess tool runs.
    fn tool_output(&self, _name: &str, _stream: crate::tools::ToolStream, _chunk: &str) {}
    /// A tool call's result, plus any kernel audit events it produced.
    fn tool_result(&self, result: &ToolResult, audit: &[AuditEvent]);

    /// A grouped, identified call presentation (023). The default renders it through the plain
    /// call/result callbacks; front ends that group nested calls override it.
    fn tool_event(&self, event: &presentation::CallEvent) {
        match &event.outcome {
            presentation::CallOutcome::Running => {
                self.tool_call(&event.call.name, &event.call.arguments)
            }
            presentation::CallOutcome::Completed { result, audit } => {
                self.tool_result(result, audit)
            }
            presentation::CallOutcome::Unresolved { detail } => self.error(detail),
        }
    }
    /// An error the user should see (provider failure, bad meta-command).
    fn error(&self, msg: &str);
    /// An informational line (banners, warnings, meta-command output).
    fn info(&self, msg: &str);
    /// A proxy-layer event (019 T045): a refusal by the interception proxy, or a rule notice. Its
    /// wording is distinct from a kernel denial on purpose — the two layers are never conflated.
    fn proxy_event(&self, ev: &crate::proxy_event::ProxyEvent) {
        self.info(&render_proxy_event(ev));
    }
    /// A block the sender declares to be **markdown** — a skill's instructions, say (010). Defaults
    /// to [`ReplOutput::info`], which prints the source verbatim: that is the honest rendering for a
    /// scrolling terminal, and markdown source is meant to be readable as-is. The full-screen TUI
    /// overrides it to style the block. Never inferred from content — a tool result containing `**`
    /// is data, not emphasis — so only a caller that *knows* it holds markdown calls this.
    fn markdown(&self, md: &str) {
        self.info(md);
    }
    /// The conversation history was dropped (`/clear`). Defaults to a no-op: the inline REPL's
    /// history *is* the terminal's scrollback, which belongs to the user and which we do not erase.
    /// A front-end holding its own copy of the transcript (the TUI's chat pane) overrides this —
    /// otherwise it keeps displaying a conversation the model has already forgotten (010).
    fn clear_history(&self) {}
    /// Update the active presentation verbosity (`/verbose`). Defaults to a no-op.
    fn set_verbosity(&self, _level: presentation::Verbosity) {}
    /// A dim per-exchange summary footer. Defaults to [`ReplOutput::info`].
    fn footer(&self, msg: &str) {
        self.info(msg);
    }
    /// The per-exchange footer for an exchange that did not end in a visible reply — an error, a
    /// stop, or a reply with no text. Defaults to [`ReplOutput::footer`]; a front-end with color
    /// overrides it so the line is not mistaken for routine metadata.
    fn footer_alert(&self, msg: &str) {
        self.footer(msg);
    }
    /// Acknowledgement that a steering message was queued/injected. Defaults to
    /// [`ReplOutput::info`].
    fn steering(&self, msg: &str) {
        self.info(msg);
    }
    /// Begin a "working" indicator — called the instant a model call is dispatched, so the wait for
    /// the first token never looks dead. Defaults to a no-op (tests need no spinner).
    fn busy_start(&self) {}
    /// End the "working" indicator — called when the first token/tool arrives or the call fails.
    /// Defaults to a no-op.
    fn busy_stop(&self) {}
    /// Render a visualization produced by the `render` tool (003-visual-render, FR-024). The default
    /// emits a plain-text ASCII fallback through [`ReplOutput::info`] — a text table, never a blank
    /// (US6 AS-5). `TerminalOutput` overrides this to draw the widget as ANSI art.
    fn render_widget(&self, spec: &RenderSpec, _effect: Option<&EffectSpec>) {
        for line in spec.to_ascii().lines() {
            self.info(line);
        }
    }
    /// A full-screen takeover (009-tachyonfx-effects, FR-013a). Defaults to drawing inline: the
    /// inline REPL scrolls and has no surface to take over, so a takeover there is just a widget in
    /// the flow (009 spec, Edge Cases). The full-screen TUI's `SessionSink` overrides this.
    fn overlay(&self, spec: &RenderSpec, _ttl_ms: Option<u32>, effect: Option<&EffectSpec>) {
        self.render_widget(spec, effect);
    }
    /// A render addressed to a named, persistent panel (008-grid-tui, FR-008). Defaults to drawing
    /// inline via [`ReplOutput::render_widget`] — the inline REPL has no panel column, so targeted
    /// renders still appear in the chat flow (back-compat, FR-008 scenario 3). The full-screen TUI's
    /// `SessionSink` overrides this to upsert the panel beside chat.
    fn panel_update(&self, _id: &str, spec: &RenderSpec) {
        self.render_widget(spec, None);
    }
    /// One panel-lifecycle effect (008-grid-tui, US2): create/replace (optionally with a TTL),
    /// remove, or clear. The default routes upserts to [`ReplOutput::panel_update`] and ignores
    /// remove/clear, since a front-end with no panel column has nothing to reclaim.
    fn panel_op(&self, op: &crate::render_spec::PanelOp) {
        if let crate::render_spec::PanelOp::Upsert { id, spec, .. } = op {
            self.panel_update(id, spec);
        }
    }
}

/// Why one user→agent exchange ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeOutcome {
    /// The agent produced a text-only turn and yielded control back to the user.
    Responded,
    /// The agent hit `agent_turn_budget` model calls without stopping; control was returned anyway.
    BudgetExhausted,
    /// A provider error (after retries) ended the exchange.
    ApiError(String),
    Terminated(String),
    /// The next request could not be brought within the context budget (025 FR-002, FR-014).
    ContextExhausted(String),
    /// The same failing call was repeated until stuck detection ended the exchange (025 FR-029). The
    /// session continues.
    Stuck {
        tool: String,
        repeats: u32,
    },
}

/// The default for [`ReplConfig::stream_idle_secs`]. Long enough for a model that thinks in silence
/// before its first token, short enough that a stalled provider does not hold the session.
pub const DEFAULT_STREAM_IDLE_SECS: u64 = 120;

/// Two Ctrl-C presses this close together quit; one alone cancels the turn (or the typed line).
pub const DOUBLE_INTERRUPT: Duration = Duration::from_secs(1);

/// The line both front-ends show when the operator cancels a turn.
pub const TURN_CANCELLED: &str = "turn cancelled — it was not added to the conversation";

/// The longest a summary call made while preparing a REPL request may take (025).
const SUMMARY_TIMEOUT: Duration = Duration::from_secs(120);

/// The result of running one user→agent exchange (used by [`run_repl`] and by tests).
pub struct ExchangeResult {
    #[cfg(feature = "durable-sessions")]
    pub durable_budget: Option<crate::session::driver::Budget>,
    /// Why the exchange ended.
    pub outcome: ExchangeOutcome,
    /// Model round-trips made during this exchange.
    pub model_calls: u32,
    /// Tool calls executed during this exchange.
    pub tool_calls: u32,
    /// Denials observed during this exchange.
    pub denials: u32,
    /// The turns recorded, for optional transcript building. Indices are exchange-local (0-based).
    pub turns: Vec<TranscriptTurn>,
    /// Audit events observed during this exchange, in order.
    pub audit: Vec<AuditEvent>,
    /// Token usage summed across this exchange's model calls, when the provider reports it.
    pub usage: Option<Usage>,
    /// Compactions of the conversation during this exchange (025 FR-017).
    pub compactions: Vec<crate::transcript::CompactionEvent>,
    /// Why the last model call of the exchange stopped, when one completed.
    pub last_stop: Option<StopReason>,
    /// Characters of reasoning the model streamed during the exchange (display-only; providers
    /// that report `reasoning_tokens` are counted there too).
    pub reasoning_chars: u64,
}

impl ExchangeResult {
    /// The exchange the operator cancelled: its future was dropped, so nothing it did is recorded.
    pub fn cancelled() -> ExchangeResult {
        ExchangeResult {
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
            outcome: ExchangeOutcome::Terminated("cancelled".into()),
            model_calls: 0,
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
}

/// The session record produced when the REPL exits.
pub struct ReplSession {
    /// The full conversation (system prompt + every user/assistant/tool message).
    pub conversation: Conversation,
    /// Number of user messages sent (meta-commands excluded).
    pub exchanges: u32,
    pub total_tool_calls: u32,
    pub total_denials: u32,
    /// The session as an [`EpisodeTranscript`] (always `Some` once the session ends).
    pub transcript: Option<EpisodeTranscript>,
}

/// The live HTTP history pane, as a front-end drives it.
pub trait HttpPane: Send + Sync {
    /// A fresh table when exchanges arrived or the filter changed since the last call.
    fn refresh(&self) -> Option<crate::render_spec::RenderSpec>;
    /// Set (`Some`) or clear (`None`) the pane's combq filter. `Ok` describes the new state; `Err`
    /// is a parse error with a caret, and the old filter stays.
    fn set_filter(&self, q: Option<&str>) -> Result<String, String>;
}

/// What `/http …` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpCommand {
    /// `/http filter <combq>`.
    Filter(String),
    /// `/http filter` with nothing after it.
    Clear,
    /// Anything else: show usage.
    Usage,
}

pub const HTTP_USAGE: &str = "usage: /http filter <combq query>   (e.g. resp.code gte 500 and \
    req.path cont \"/api\")\n       /http filter                 clear the pane's filter";

/// Parse a line as an `/http` command, if it is one.
pub fn parse_http_command(line: &str) -> Option<HttpCommand> {
    let rest = line.trim().strip_prefix("/http")?;
    if !(rest.is_empty() || rest.starts_with(char::is_whitespace)) {
        return None;
    }
    let rest = rest.trim();
    Some(match rest.strip_prefix("filter") {
        Some("") => HttpCommand::Clear,
        Some(q) if q.starts_with(char::is_whitespace) => HttpCommand::Filter(q.trim().to_string()),
        _ => HttpCommand::Usage,
    })
}

/// Apply an `/http` command to `pane`: the line to show the operator, and whether it is an error.
pub fn run_http_command(pane: Option<&dyn HttpPane>, cmd: HttpCommand) -> (String, bool) {
    let Some(pane) = pane else {
        return (
            "this session has no [policy.http], so there is no HTTP pane".into(),
            true,
        );
    };
    let r = match cmd {
        HttpCommand::Filter(q) => pane.set_filter(Some(&q)),
        HttpCommand::Clear => pane.set_filter(None),
        HttpCommand::Usage => return (HTTP_USAGE.into(), false),
    };
    match r {
        Ok(m) => (m, false),
        Err(e) => (e, true),
    }
}

/// A parsed meta-command (a line beginning with `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaCommand {
    /// `/quit` or `/exit` — end the session.
    Quit,
    /// `/save [path]` — write the session transcript to a JSON file.
    Save(Option<String>),
    /// `/audit` — show a summary of all audit events so far.
    Audit,
    /// `/clear` — clear the conversation history (keep the system prompt).
    Clear,
    /// `/tools` — list the tools the agent has.
    Tools,
    /// `/policy` — show the active policy / enforcement mode.
    Policy,
    /// `/mcp` — show configured MCP servers, their status, and the domain policy (004-mcp-client).
    Mcp,
    /// `/skill [name]` — list discovered skills, or load one's instructions as the next turn
    /// (006-skills).
    Skill(Option<String>),
    /// `/system [text]` — show the system prompt, or replace it when text is given.
    System(Option<String>),
    /// `/history` — show recent user messages this session.
    History,
    /// `/retry` — re-send the last user message.
    Retry,
    /// `/undo` — drop the last exchange from the conversation and session record (does not undo
    /// file changes).
    Undo,
    /// `/help` — list available commands.
    Help,
    /// `/http filter …` — filter the HTTP history pane with a combq query.
    Http(HttpCommand),
    /// `/credits` — show cached prepaid API credit balance and burn pace.
    Credits,
    /// `/show [n]` — print the full arguments, result, and audit events for call `#n` (or the last call).
    Show(Option<String>),
    /// `/verbose [quiet|normal|verbose]` — toggle or set call-card verbosity.
    Verbose(Option<String>),
    /// An unrecognized `/command`.
    Unknown(String),
}

/// Parse a line as a meta-command. Returns `None` for a line that is not a meta-command (i.e. a
/// normal user message to send to the model). Only lines beginning with `/` are meta-commands.
pub fn parse_meta_command(line: &str) -> Option<MetaCommand> {
    let line = line.trim();
    if !line.starts_with('/') {
        return None;
    }
    if let Some(cmd) = parse_http_command(line) {
        return Some(MetaCommand::Http(cmd));
    }
    let mut parts = line.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("");
    let arg = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(match cmd {
        "/quit" | "/exit" => MetaCommand::Quit,
        "/save" => MetaCommand::Save(arg),
        "/audit" => MetaCommand::Audit,
        "/clear" => MetaCommand::Clear,
        "/tools" => MetaCommand::Tools,
        "/policy" => MetaCommand::Policy,
        "/mcp" => MetaCommand::Mcp,
        "/skill" | "/skills" => MetaCommand::Skill(arg),
        "/system" => MetaCommand::System(arg),
        "/history" => MetaCommand::History,
        "/retry" => MetaCommand::Retry,
        "/credits" => MetaCommand::Credits,
        "/show" => MetaCommand::Show(arg),
        "/verbose" => MetaCommand::Verbose(arg),
        "/undo" => MetaCommand::Undo,
        "/help" => MetaCommand::Help,
        other => MetaCommand::Unknown(other.to_string()),
    })
}

pub(crate) const HELP_TEXT: &str = "commands:\n  \
    /help            show this help\n  \
    /tools           list the tools the agent has\n  \
    /policy          show the active policy / enforcement mode\n  \
    /mcp             show configured MCP servers and the domain policy\n  \
    /skill [name]    list skills, or load one's instructions into the conversation\n  \
    /system [text]   show the system prompt, or replace it\n  \
    /history         show recent messages this session\n  \
    /http filter q   filter the HTTP history pane with a combq query (no q: clear)\n  \
    /credits         show cached API credit balance and burn pace\n  \
    /show [n]        expand full arguments, output, and audit for call #n (default: last)\n  \
    /verbose [level] toggle verbose output, or set quiet / normal / verbose\n  \
    /retry           re-send your last message\n  \
    /undo            drop the last exchange from the conversation (does not undo file changes)\n  \
    /save [path]     write the session transcript to a JSON file (default: bee-session.json)\n  \
    /audit           summarize the audit events seen so far\n  \
    /clear           clear the conversation history (keeps the system prompt)\n  \
    /cancel          while the agent is working: cancel the turn (so does Ctrl-C)\n  \
    /quit, /exit     end the session (so does Ctrl-C twice, or Ctrl-D)\n\
    anything else is sent to the agent. while the agent is working, what you type is queued as a \
    steering message and reaches it on its next turn.";

/// Open one provider stream with bounded exponential backoff on transient (429/5xx) errors. Only the
/// stream-open call is retried; once tokens have been rendered a mid-stream failure is surfaced, not
/// retried. There is no wall-clock deadline — the user is waiting and can always re-send — so this
/// simply caps the number of attempts.
async fn stream_with_retry(
    model: &dyn Model,
    convo: &Conversation,
    schemas: &[ToolSchema],
    max_retries: u32,
) -> Result<crate::provider::EventStream, String> {
    crate::provider::retry::request(|| model.stream(convo, schemas), max_retries, None).await
}

/// Drain the steering queue into the conversation as user turns, echoing each so the user sees their
/// nudge land. Returns the number injected.
fn drain_steering(queue: &SteeringQueue, convo: &mut Conversation, output: &dyn ReplOutput) -> u32 {
    let mut drained = 0;
    loop {
        let next = queue.lock().expect("steering queue").pop_front();
        match next {
            Some(text) => {
                output.steering(&format!("↳ steering: {text}"));
                convo.push(Message::User {
                    text,
                    attachments: Vec::new(),
                });
                drained += 1;
            }
            None => break,
        }
    }
    drained
}

/// One consumed model stream: the assembled [`Turn`], the time-to-first-token (ms since dispatch),
/// and how much reasoning text the model streamed along the way.
struct Streamed {
    turn: Turn,
    ttft_ms: Option<u64>,
    reasoning_chars: u64,
}

/// Consume one model stream: render text deltas live and return the assembled turn. The "working"
/// indicator (started by the caller when the call was dispatched) is stopped the instant the first
/// event arrives. A stream that ends without its final `Done` event is an error, not an empty turn:
/// read as an empty reply it would end the exchange as if the model had answered. So is a stream
/// that sends nothing for `idle`: a provider that stalls after partial text would otherwise hold the
/// turn open forever, looking finished.
async fn consume_stream(
    mut stream: crate::provider::EventStream,
    output: &dyn ReplOutput,
    call_start: Instant,
    idle: Option<Duration>,
) -> Result<Streamed, String> {
    // Wait for the first event, then drop the "working" indicator — from here on the stream itself
    // (tokens, tool calls) shows liveness.
    let first = next_within(&mut stream, idle).await;
    output.busy_stop();
    let first = first?;
    let ttft_ms = first
        .is_some()
        .then(|| call_start.elapsed().as_millis() as u64);

    let mut saw_text = false;
    let mut reasoning_chars = 0u64;
    let mut ev = first;
    let result = loop {
        match ev {
            Some(Ok(StreamEvent::TextDelta(delta))) => {
                output.assistant_delta(&delta);
                saw_text = true;
            }
            Some(Ok(StreamEvent::Reasoning(r))) => {
                reasoning_chars = reasoning_chars.saturating_add(r.chars().count() as u64);
            }
            // Tool calls are rendered by the caller as they execute; the Done turn carries them.
            Some(Ok(StreamEvent::ToolCall(_))) => {}
            Some(Ok(StreamEvent::Done(turn))) => {
                break Ok(Streamed {
                    turn,
                    ttft_ms,
                    reasoning_chars,
                })
            }
            Some(Err(e)) => break Err(e.to_string()),
            None => break Err("model stream ended without a final response".to_string()),
        }
        ev = match next_within(&mut stream, idle).await {
            Ok(ev) => ev,
            Err(stalled) => break Err(stalled),
        };
    };
    if saw_text {
        output.assistant_end();
    }
    result
}

/// The stream's next event, or an error once it has sent nothing for `idle`.
async fn next_within(
    stream: &mut crate::provider::EventStream,
    idle: Option<Duration>,
) -> Result<Option<Result<StreamEvent, crate::provider::ModelError>>, String> {
    let Some(limit) = idle else {
        return Ok(stream.next().await);
    };
    tokio::time::timeout(limit, stream.next())
        .await
        .map_err(|_| {
            format!(
                "the model sent nothing for {}s, so the turn was ended. /retry re-sends your message",
                limit.as_secs()
            )
        })
}

/// Tell the user what an escalation did. Only a grant or a refusal is worth a line: `AlreadyHeld` is
/// the ordinary case — a skill re-stating capabilities it was given at startup — and narrating it on
/// every call would be noise that trains the user to ignore the ones that matter.
/// What a turn start changed, as info lines — none when it changed nothing.
fn report_turn_start(output: &dyn ReplOutput, report: &crate::turn::TurnStartReport) {
    for id in &report.released {
        output.info(&format!("capability lease {id} released"));
    }
    for id in &report.expired {
        output.info(&format!("capability lease {id} expired"));
    }
    if !report.removed_tools.is_empty() {
        output.info(&format!(
            "tools withdrawn: {}",
            report.removed_tools.join(", ")
        ));
    }
    if let Some(e) = &report.narrow_error {
        output.error(&format!("scope narrowing: {e}"));
    }
}

fn report_escalation(
    output: &dyn ReplOutput,
    subject: &str,
    outcome: &crate::grants::escalate::EscalateOutcome,
) {
    use crate::grants::escalate::EscalateOutcome;
    match outcome {
        EscalateOutcome::Granted(id) => {
            output.info(&format!("capability granted for {subject} (lease {id})"))
        }
        EscalateOutcome::Refused(reason) => {
            output.info(&format!("capability refused for {subject} — {reason}"))
        }
        EscalateOutcome::AlreadyHeld => {}
    }
}

/// Run one user→agent exchange: inject `user_message`, then run the agent turn loop until the agent
/// responds with text only (control back to the user), the model-call budget is exhausted, or the
/// provider errors. Before each model call the steering queue is drained into the conversation, so a
/// message the user typed mid-exchange reaches the agent on its next turn. The conversation is
/// mutated in place and persists across exchanges.
///
/// This is the testable core of the REPL — [`run_repl`] wraps it with readline and meta-commands.
#[allow(clippy::too_many_arguments)]
pub async fn run_exchange(
    user_message: &str,
    model: &dyn Model,
    conversation: &mut Conversation,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
    output: &dyn ReplOutput,
    steering: &SteeringQueue,
    recorder: Option<&crate::metrics::Recorder>,
) -> ExchangeResult {
    run_exchange_with_attachments(
        user_message,
        Vec::new(),
        model,
        conversation,
        registry,
        sandbox,
        config,
        output,
        steering,
        recorder,
    )
    .await
}

/// Like [`run_exchange`], carrying multimodal `attachments` on the user's message.
#[allow(clippy::too_many_arguments)]
pub async fn run_exchange_with_attachments(
    user_message: &str,
    attachments: Vec<crate::provider::Attachment>,
    model: &dyn Model,
    conversation: &mut Conversation,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
    output: &dyn ReplOutput,
    steering: &SteeringQueue,
    recorder: Option<&crate::metrics::Recorder>,
) -> ExchangeResult {
    #[cfg(feature = "durable-sessions")]
    if let Some(session) = &config.durable {
        return crate::session::driver::exchange(
            user_message,
            model,
            conversation,
            registry,
            sandbox,
            config,
            output,
            steering,
            session,
        )
        .await;
    }
    conversation.push(Message::User {
        text: user_message.to_string(),
        attachments,
    });

    let mut turns: Vec<TranscriptTurn> = Vec::new();
    let mut audit_all: Vec<AuditEvent> = Vec::new();
    let mut model_calls = 0u32;
    let mut tool_calls = 0u32;
    let mut denials = 0u32;
    let mut usage_total: Option<Usage> = None;
    let mut compactions: Vec<crate::transcript::CompactionEvent> = Vec::new();

    let mut last_stop: Option<StopReason> = None;
    let mut reasoning_chars = 0u64;

    // Every way out of the exchange returns through `end!`, so the result always carries the stop
    // reason and reasoning seen so far.
    macro_rules! end {
        ($outcome:expr) => {{
            return ExchangeResult {
                #[cfg(feature = "durable-sessions")]
                durable_budget: None,
                outcome: $outcome,
                model_calls,
                tool_calls,
                denials,
                turns,
                audit: audit_all,
                usage: usage_total,
                compactions,
                last_stop,
                reasoning_chars,
            };
        }};
    }
    // A termination the user has not been told about yet: say why, then end.
    macro_rules! terminate {
        ($reason:expr) => {{
            let reason: String = $reason;
            output.error(&format!("exchange ended: {reason}"));
            end!(ExchangeOutcome::Terminated(reason));
        }};
    }
    if let Some(esc) = &config.escalation {
        let active = esc.active.lock().await;
        if let Err(e) = esc.config.initialize(&active, sandbox) {
            terminate!(e);
        }
    }
    for _step in 0..config.agent_turn_budget {
        // A replaced bee binary ends the exchange before another model call is spent on tools
        // that can no longer run (src/binary.rs). Checked here, every exchange after it is refused
        // the same way, so the session cannot continue without a restart.
        if let Err(replaced) = crate::binary::check() {
            terminate!(replaced.to_string());
        }
        // Fold in any steering the user typed since the last model call — the agent catches it now.
        drain_steering(steering, conversation, output);

        // The top of the model turn (024): one session-wide model-turn count, then the turn start —
        // released and expired leases narrow the scope, the MCP tools refresh if they changed.
        let model_turn = {
            let mut state = lock_state(config);
            let t = state.model_turns;
            state.model_turns = match state.model_turns.checked_add(1) {
                Some(n) => n,
                None => {
                    terminate!("session turn counter exhausted".into());
                }
            };
            t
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
                end!(ExchangeOutcome::Terminated(e));
            }
        }
        let schemas = registry.schemas();
        if let Some(esc) = &config.escalation {
            let mut active = esc.active.lock().await;
            if let Err(e) = crate::grants::escalate::lifecycle_step(
                &esc.config,
                &mut active,
                crate::hooks::StepEvent::BeforeModelCall {
                    convo: conversation,
                    schemas: &schemas,
                },
                sandbox,
                registry,
            )
            .await
            {
                terminate!(e);
            }
        }

        // Harness notes for this turn (019 US8: "N new passive leads", 025 reminders) — bee's own
        // words, recorded on the turn they precede.
        let mut turn_notes: Vec<HarnessNote> = Vec::new();
        for note in sandbox.turn_notes() {
            output.info(&note);
            conversation.push(Message::User {
                text: note.clone(),
                attachments: Vec::new(),
            });
            turn_notes.push(HarnessNote::new(NoteKind::Passive, note));
        }
        let queued = std::mem::take(&mut lock_state(config).pending);
        for note in queued {
            output.info(&note.text);
            conversation.push(Message::User {
                text: note.text.clone(),
                attachments: Vec::new(),
            });
            turn_notes.push(note);
        }

        // The context budget (025): compact if it is on and called for, and never send a request
        // over the budget. The manager leaves the state for the await, so no lock is held across it.
        let ctx = {
            let mut state = lock_state(config);
            match state.context_for(&config.context, model.id()) {
                Ok(_) => Ok(state.context.take().expect("just built")),
                Err(e) => Err(e),
            }
        };
        let prepared = match ctx {
            Err(e) => Err(format!("invalid [context]: {e}")),
            Ok(mut ctx) => {
                let r = ctx
                    .prepare(
                        conversation,
                        &schemas,
                        model,
                        Instant::now() + SUMMARY_TIMEOUT,
                        model_turn,
                    )
                    .await;
                for e in ctx.take_events() {
                    output.info(&crate::context::describe(&e, ctx.budget().tokens()));
                    compactions.push(e);
                }
                lock_state(config).context = Some(ctx);
                r.map_err(|e| e.detail)
            }
        };
        if let Ok(p) = &prepared {
            if let Some(u) = p.summary_usage {
                usage_total = Some(usage_total.map_or(u, |acc| acc + u));
            }
        }
        let prepared = match prepared {
            Ok(p) => p,
            Err(detail) => {
                output.error(&format!("context exhausted: {detail}"));
                end!(ExchangeOutcome::ContextExhausted(detail));
            }
        };

        let turn_start = Instant::now();
        // Show a "working" indicator from the instant the call is dispatched — this covers the
        // stream-open latency and the wait for the first token, which is the gap that otherwise
        // feels dead. `consume_stream` stops it on the first event.
        output.busy_start();
        let stream =
            match stream_with_retry(model, conversation, &schemas, config.max_retries).await {
                Ok(s) => s,
                Err(detail) => {
                    output.busy_stop();
                    output.error(&detail);
                    if let Some(rec) = recorder {
                        rec.record(
                            model.id(),
                            Usage::default(),
                            turn_start.elapsed().as_millis() as u64,
                            None,
                            "error",
                            "error",
                        );
                    }
                    end!(exchange_error(detail));
                }
            };
        let Streamed {
            turn,
            ttft_ms,
            reasoning_chars: turn_reasoning,
        } = match consume_stream(
            stream,
            output,
            turn_start,
            (config.stream_idle_secs > 0).then(|| Duration::from_secs(config.stream_idle_secs)),
        )
        .await
        {
            Ok(t) => t,
            Err(detail) => {
                output.error(&detail);
                if let Some(rec) = recorder {
                    rec.record(
                        model.id(),
                        Usage::default(),
                        turn_start.elapsed().as_millis() as u64,
                        None,
                        "error",
                        "error",
                    );
                }
                end!(exchange_error(detail));
            }
        };
        model_calls += 1;
        last_stop = Some(turn.stop.clone());
        reasoning_chars = reasoning_chars.saturating_add(turn_reasoning);
        if let Some(ctx) = lock_state(config).context.as_mut() {
            ctx.observe(prepared.sent_bytes, turn.usage.as_ref());
        }
        if let Some(rec) = recorder {
            rec.record(
                model.id(),
                turn.usage.unwrap_or_default(),
                turn_start.elapsed().as_millis() as u64,
                ttft_ms,
                crate::metrics::stop_label(&turn.stop),
                "ok",
            );
        }
        if let Some(u) = turn.usage {
            usage_total = Some(usage_total.map_or(u, |acc| acc + u));
        }

        let assistant_text = turn.text.clone();

        // A turn with no tool calls means the agent is done responding. But if the user queued a
        // steering message while it was finishing, don't hand control back yet — record this turn
        // and loop so the agent responds to the nudge instead of forcing a cold re-send.
        if turn.tool_calls.is_empty() {
            if let Some((alert, line)) =
                reply_notice(turn.text.as_deref(), &turn.stop, turn.usage, turn_reasoning)
            {
                if alert {
                    output.error(&line);
                } else {
                    output.info(&line);
                }
            }
            conversation.push(Message::Assistant {
                text: turn.text,
                tool_calls: Vec::new(),
                reasoning: turn.reasoning,
            });
            turns.push(TranscriptTurn {
                notes: std::mem::take(&mut turn_notes),
                index: turns.len() as u32,
                assistant_text,
                calls: Vec::new(),
                duration_ms: turn_start.elapsed().as_millis() as u64,
            });
            if steering.lock().expect("steering queue").is_empty() {
                end!(ExchangeOutcome::Responded);
            }
            continue;
        }

        conversation.push(Message::Assistant {
            text: turn.text.clone(),
            tool_calls: turn.tool_calls.clone(),
            reasoning: turn.reasoning.clone(),
        });

        let mut recorded: Vec<RecordedCall> = Vec::new();
        let parent_escalation = config.escalation.as_ref().map(|e| &e.config);
        let delegator = config.delegation.as_ref().map(|cfg| {
            crate::delegate::Delegator::new(cfg, model).with_escalation(parent_escalation)
        });
        let calls = &turn.tool_calls;
        let mut next = 0;
        while next < calls.len() {
            let (seg_end, fan_out, parallel_batch) = match &delegator {
                Some(d) if calls[next].name == "task" => {
                    let run = calls[next..]
                        .iter()
                        .take_while(|c| c.name == "task")
                        .count();
                    let end = next + run.min(d.config.max_concurrent.max(1));
                    (end, end - next > 1, false)
                }
                _ if crate::call::can_parallelize(registry, &calls[next]) => {
                    let run = calls[next..]
                        .iter()
                        .take_while(|c| crate::call::can_parallelize(registry, c))
                        .count();
                    let end = next + run.min(crate::call::MAX_PARALLEL_TOOLS);
                    (end, false, end - next > 1)
                }
                _ => (next + 1, false, false),
            };

            let mut seg: Vec<(usize, crate::call::CallOutcome)> = Vec::new();
            if parallel_batch {
                for tc in &calls[next..seg_end] {
                    output.tool_call(&tc.name, &tc.arguments);
                }
                let mut active_guard = match config.escalation.as_ref() {
                    Some(esc) => Some(esc.active.lock().await),
                    None => None,
                };
                let escalation = match (config.escalation.as_ref(), active_guard.as_mut()) {
                    (Some(esc), Some(active)) => Some(crate::call::Escalation {
                        config: &esc.config,
                        active,
                        lease_turn: model_turn,
                    }),
                    _ => None,
                };
                let outcomes = crate::call::run_parallel_batch(
                    crate::call::BatchInput {
                        calls: &calls[next..seg_end],
                        turn: model_turn,
                        origin: crate::sandbox::CallOrigin::Tool,
                        timeout: crate::call::TimeoutPolicy::PerCall(Duration::from_secs(
                            config.tool_timeout_secs,
                        )),
                    },
                    sandbox,
                    registry,
                    escalation,
                )
                .await;
                drop(active_guard);
                for (k, outcome) in outcomes.into_iter().enumerate() {
                    seg.push((next + k, outcome));
                }
            } else {
                for (at, tc) in calls.iter().enumerate().take(seg_end).skip(next) {
                    output.tool_call(&tc.name, &tc.arguments);

                    // The call, start to finish: escalation, the timed attempt, its audit, at most
                    // one retry, the proxy and late drains (024, src/call.rs). A retry shares the
                    // call's time limit (FR-024). The active policy is locked once for the call.
                    let mut active_guard = match config.escalation.as_ref() {
                        Some(esc) => Some(esc.active.lock().await),
                        None => None,
                    };
                    let escalation = match (config.escalation.as_ref(), active_guard.as_mut()) {
                        (Some(esc), Some(active)) => Some(crate::call::Escalation {
                            config: &esc.config,
                            active,
                            lease_turn: model_turn,
                        }),
                        _ => None,
                    };
                    let call_delegator = delegator.as_ref().map(|d| d.deferring(fan_out));
                    // A question waits on the operator, so it outlasts the ordinary tool limit.
                    let tool_timeout = if tc.name == "ask_user" || tc.name == "consult" {
                        let extra = if tc.name == "consult" { 305 } else { 5 };
                        registry
                            .deps()
                            .operator
                            .as_ref()
                            .map_or(Duration::from_secs(config.tool_timeout_secs), |op| {
                                op.timeout().saturating_add(Duration::from_secs(extra))
                            })
                    } else if tc.name == "bash" {
                        // bash enforces its own `timeout_secs` and keeps the output; the call's
                        // limit only has to outlast it.
                        crate::tools::bash::outer_timeout(
                            &tc.arguments,
                            Duration::from_secs(config.tool_timeout_secs),
                        )
                    } else {
                        Duration::from_secs(config.tool_timeout_secs)
                    };
                    let tool_name = tc.name.as_str();
                    let sink = |stream: crate::tools::ToolStream, chunk: &str| {
                        output.tool_output(tool_name, stream, chunk);
                    };
                    let outcome = crate::call::run_call_with_sink(
                        crate::call::CallInput {
                            call: tc,
                            turn: model_turn,
                            origin: crate::sandbox::CallOrigin::Tool,
                            timeout: crate::call::TimeoutPolicy::PerCall(tool_timeout),
                        },
                        sandbox,
                        registry,
                        escalation,
                        call_delegator.as_ref(),
                        Some(&sink as &crate::tools::ToolOutputSink<'_>),
                    )
                    .await;
                    drop(active_guard);
                    let stop = outcome.terminated.is_some()
                        || outcome.timed_out
                        || sandbox.check_cleanup().is_err();
                    seg.push((at, outcome));
                    if stop {
                        break;
                    }
                }

                // Concurrent `task` fan-out: run the segment's deferred subagents together.
                if let (true, Some(d)) = (fan_out, delegator.as_ref()) {
                    let mut slots = Vec::new();
                    let mut pending = Vec::new();
                    for (k, (_, o)) in seg.iter_mut().enumerate() {
                        if let Some(p) = o.pending_delegation.take() {
                            slots.push(k);
                            pending.push(*p);
                        }
                    }
                    let runner = d.deferring(false);
                    let fan_out_deadline =
                        Instant::now() + Duration::from_secs(config.tool_timeout_secs);
                    let done = crate::delegate::run_all(
                        &runner,
                        &pending,
                        &*registry,
                        &*sandbox,
                        fan_out_deadline,
                    )
                    .await;
                    for (k, done) in slots.into_iter().zip(done) {
                        seg[k].1.result = done.result;
                        seg[k].1.delegation = Some(Box::new(done.record));
                    }
                }
            }
            next = seg.last().map_or(seg_end, |(at, _)| at + 1);

            for (at, outcome) in seg {
                let tc = &calls[at];
                tool_calls += 1;
                if let Some(warning) = sandbox.audit_warning() {
                    output.error(&warning);
                }
                if let Some(detail) = outcome
                    .terminated
                    .as_ref()
                    .cloned()
                    .or_else(|| sandbox.check_cleanup().err())
                {
                    // Close the `▸ tool` line before the exchange ends, so the call is not left
                    // open.
                    let audit: Vec<AuditEvent> = outcome
                        .audit
                        .iter()
                        .chain(&outcome.proxy_audit)
                        .cloned()
                        .collect();
                    output.tool_result(&outcome.result, &audit);
                    audit_all.extend(outcome.audit_trail().cloned());
                    recorded.push(outcome.to_recorded(tc));
                    turns.push(TranscriptTurn {
                        index: turns.len() as u32,
                        assistant_text,
                        calls: recorded,
                        duration_ms: turn_start.elapsed().as_millis() as u64,
                        notes: turn_notes,
                    });
                    terminate!(detail);
                }
                for rec in &outcome.escalations {
                    let subject = match &rec.trigger {
                        crate::call::Trigger::Proactive => "capability".to_string(),
                        crate::call::Trigger::KernelDenial { op, target } => {
                            format!("{op} {target}")
                        }
                        crate::call::Trigger::ProxyRefusal { host, port } => {
                            format!("http target {host}:{port}")
                        }
                    };
                    report_escalation(output, &subject, &rec.outcome);
                }

                denials += outcome.tool_denials() as u32;
                let audit: Vec<AuditEvent> = outcome
                    .audit
                    .iter()
                    .chain(&outcome.proxy_audit)
                    .cloned()
                    .collect();
                let result = &outcome.result;
                output.tool_result(result, &audit);
                for ev in &outcome.proxy_events {
                    output.proxy_event(ev);
                }
                // If the tool produced a visualization (the `render` tool), surface it — routed by
                // its target: inline into chat, or upserted into a named panel (008-grid-tui,
                // FR-008). The model still receives only `result.content` (the text summary), never
                // the art (FR-023).
                if let Some(spec) = &result.render_spec {
                    let fx = result.inline_effect.as_ref();
                    match &result.render_target {
                        // Legacy results routed panels via `render_target`; honor them for
                        // back-compat.
                        crate::render_spec::RenderTarget::Panel { id } => {
                            output.panel_update(id, spec)
                        }
                        // A takeover the gate admitted. `ReplOutput::overlay` defaults to drawing
                        // it inline, which is the inline REPL's honest degrade — it scrolls, so it
                        // has no surface to take over. The full-screen front-end overrides it.
                        crate::render_spec::RenderTarget::Overlay { ttl_ms } => {
                            output.overlay(spec, *ttl_ms, fx)
                        }
                        crate::render_spec::RenderTarget::Inline => output.render_widget(spec, fx),
                    }
                }
                // Then each panel-lifecycle effect, in order (008-grid-tui, US2).
                for op in &result.panel_ops {
                    output.panel_op(op);
                }

                // The model sees the capped result; the record keeps the tool's own (025 FR-022).
                // What its stub would say is noted now, while the call's audit is at hand (R5).
                let content = match lock_state(config).context.as_mut() {
                    Some(ctx) => {
                        ctx.note_call(
                            &tc.id,
                            crate::context::compact::CallNote::from_outcome(tc, &outcome),
                        );
                        ctx.cap(&result.content, result.original_len)
                    }
                    None => result.content.clone(),
                };
                conversation.push(Message::ToolResult {
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    content,
                    is_error: result.is_error,
                    provenance: result.provenance.clone(),
                    attachments: result.attachments.clone(),
                });
                // The session's audit keeps the denial a retry replaced (FR-021).
                audit_all.extend(outcome.audit_trail().cloned());
                recorded.push(outcome.to_recorded(tc));

                let signal = lock_state(config)
                    .stuck_for(config.stuck)
                    .observe(tc, &outcome);
                match signal {
                    crate::stuck::StuckSignal::None => {}
                    crate::stuck::StuckSignal::Remind(r) => {
                        lock_state(config).pending.push(r.into_note())
                    }
                    crate::stuck::StuckSignal::Stop { tool, repeats, .. } => {
                        output.error(&format!(
                            "stopped: {tool} was repeated {repeats} times with the same failing \
                             result"
                        ));
                        // The session goes on, so the conversation must stay well formed: every
                        // call the model made gets a result, including the ones this stop kept
                        // from running.
                        let ran = recorded.len();
                        for skipped in &turn.tool_calls[ran..] {
                            if let Some(ctx) = lock_state(config).context.as_mut() {
                                ctx.note_call(
                                    &skipped.id,
                                    crate::context::compact::CallNote::not_run(skipped),
                                );
                            }
                            conversation.push(Message::ToolResult {
                                call_id: skipped.id.clone(),
                                name: skipped.name.clone(),
                                content: format!(
                                    "[bee] not run: the exchange was stopped after {tool} was \
                                     repeated {repeats} times"
                                ),
                                is_error: true,
                                provenance: crate::provider::Provenance::Harness,
                                attachments: Vec::new(),
                            });
                        }
                        turns.push(TranscriptTurn {
                            notes: std::mem::take(&mut turn_notes),
                            index: turns.len() as u32,
                            assistant_text,
                            calls: recorded,
                            duration_ms: turn_start.elapsed().as_millis() as u64,
                        });
                        end!(ExchangeOutcome::Stuck { tool, repeats });
                    }
                }
            }
        }

        turns.push(TranscriptTurn {
            notes: std::mem::take(&mut turn_notes),
            index: turns.len() as u32,
            assistant_text,
            calls: recorded,
            duration_ms: turn_start.elapsed().as_millis() as u64,
        });
        // Loop back — feed the tool results to the model for another turn.
    }

    // Budget exhausted: the agent never produced a text-only turn. The conversation is intact; the
    // user can send another message and the agent can continue.
    output.info("[agent reached tool-call limit for this exchange — returning control to you]");
    end!(ExchangeOutcome::BudgetExhausted);
}

/// The REPL's session state, recovering from a poisoned lock: the state is plain data, and a panic
/// elsewhere must not wedge the session.
pub(crate) fn lock_state(config: &ReplConfig) -> std::sync::MutexGuard<'_, ReplState> {
    config.state.lock().unwrap_or_else(|e| e.into_inner())
}

/// The outcome for a provider error: a refusal for length is the context budget, not the provider.
fn exchange_error(detail: String) -> ExchangeOutcome {
    if crate::context::is_context_overflow(&detail) {
        ExchangeOutcome::ContextExhausted(detail)
    } else {
        ExchangeOutcome::ApiError(detail)
    }
}

/// Record a Ctrl-C, and say whether it follows the last one closely enough to mean quit.
pub fn second_interrupt(last: &mut Option<Instant>) -> bool {
    let now = Instant::now();
    let second = last.is_some_and(|t| now.duration_since(t) < DOUBLE_INTERRUPT);
    *last = (!second).then_some(now);
    second
}

/// A count formatted with its noun, pluralized: `1 exchange`, `3 exchanges`.
fn plural(n: u32, noun: &str) -> String {
    if n == 1 {
        format!("{n} {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// A compact token count: `840`, `1.2k`.
fn human_tokens(n: u32) -> String {
    if n >= 1000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else {
        n.to_string()
    }
}

/// What to tell the user about a final (no-tool) reply that would otherwise pass silently: one with
/// no text, or one cut off at the output cap. `None` for an ordinary reply. The flag is `true` when
/// the line is an alert (the reply was truncated) rather than information.
fn reply_notice(
    text: Option<&str>,
    stop: &StopReason,
    usage: Option<Usage>,
    reasoning_chars: u64,
) -> Option<(bool, String)> {
    let empty = text.is_none_or(|t| t.trim().is_empty());
    let cut_off = *stop == StopReason::MaxTokens;
    if !empty && !cut_off {
        return None;
    }
    let mut why = vec![format!("stop={}", stop_name(stop))];
    if let Some(r) = reasoning_summary(usage, reasoning_chars) {
        why.push(r);
    }
    let why = why.join(", ");
    let budget = "raise `max_tokens` under [provider] to give it more room";
    Some(match (empty, cut_off) {
        (true, true) => (
            true,
            format!("model returned no text ({why}) — it hit its output limit; {budget}"),
        ),
        (true, false) => (false, format!("model returned no text ({why})")),
        _ => (
            true,
            format!("reply was cut off at its output limit ({why}); {budget}"),
        ),
    })
}

/// A stop reason as the provider would name it.
fn stop_name(stop: &StopReason) -> &str {
    match stop {
        StopReason::EndTurn => "end_turn",
        StopReason::ToolUse => "tool_use",
        StopReason::MaxTokens => "max_tokens",
        StopReason::Other(s) => s,
    }
}

/// How much the model reasoned: the provider's reasoning-token count when it reports one, else the
/// fact that reasoning text streamed. `None` when there was no sign of reasoning.
fn reasoning_summary(usage: Option<Usage>, reasoning_chars: u64) -> Option<String> {
    match usage.map_or(0, |u| u.reasoning_tokens) {
        0 if reasoning_chars > 0 => Some(format!("{reasoning_chars} chars of reasoning")),
        0 => None,
        n => Some(format!("{} reasoning tok", human_tokens(n))),
    }
}

/// How an exchange ended, as the footer's leading word(s).
fn outcome_label(outcome: &ExchangeOutcome) -> String {
    match outcome {
        ExchangeOutcome::Responded => "responded".to_string(),
        ExchangeOutcome::BudgetExhausted => "turn budget exhausted".to_string(),
        ExchangeOutcome::ApiError(_) => "provider error".to_string(),
        ExchangeOutcome::ContextExhausted(_) => "context exhausted".to_string(),
        ExchangeOutcome::Stuck { tool, repeats } => format!("stuck: {tool} ×{repeats}"),
        ExchangeOutcome::Terminated(reason) => {
            let first = reason.lines().next().unwrap_or("").trim();
            let short: String = first.chars().take(80).collect();
            let more = if short.len() < reason.trim().len() {
                "…"
            } else {
                ""
            };
            format!("terminated: {short}{more}")
        }
    }
}

/// Whether the exchange put any assistant prose on screen.
fn exchange_had_text(result: &ExchangeResult) -> bool {
    result.turns.iter().any(|t| {
        t.assistant_text
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    })
}

/// Whether the exchange's footer is an alert: it did not end in a visible reply.
pub(crate) fn footer_is_alert(result: &ExchangeResult) -> bool {
    result.outcome != ExchangeOutcome::Responded || !exchange_had_text(result)
}

/// The one-line summary printed after each exchange: how it ended, then counts, tokens, derived cost
/// for priced models, and time. The stop reason appears only when it is not the ordinary one.
pub(crate) fn exchange_footer(
    result: &ExchangeResult,
    elapsed: Duration,
    model_id: &str,
) -> String {
    let mut parts = vec![outcome_label(&result.outcome)];
    if !exchange_had_text(result) {
        parts.push("no text".to_string());
    }
    if let Some(stop @ (StopReason::MaxTokens | StopReason::Other(_))) = &result.last_stop {
        parts.push(format!("stop={}", stop_name(stop)));
    }
    parts.extend([
        plural(result.model_calls, "turn"),
        plural(result.tool_calls, "tool call"),
        plural(result.denials, "denial"),
    ]);
    match &result.usage {
        Some(u) => {
            let mut tok = format!(
                "{}→{} tok",
                human_tokens(u.input_tokens),
                human_tokens(u.output_tokens)
            );
            // Surface prompt-cache activity so caching is observable live: writes populate the
            // cache (first turn / after a prefix change), reads are the hits that follow (~0.1×
            // cost). Only shown when non-zero, so non-caching providers stay quiet.
            if u.cache_read_tokens > 0 || u.cache_write_tokens > 0 {
                let mut bits = Vec::new();
                if u.cache_read_tokens > 0 {
                    bits.push(format!("{} cached", human_tokens(u.cache_read_tokens)));
                }
                if u.cache_write_tokens > 0 {
                    bits.push(format!("{} written", human_tokens(u.cache_write_tokens)));
                }
                tok.push_str(&format!(" ({})", bits.join(", ")));
            }
            parts.push(tok);
            if let Some(cost) = crate::metrics::pricing::cost(model_id, u) {
                parts.push(format!("${cost:.4}"));
            }
        }
        None => parts.push("usage n/a".to_string()),
    }
    if let Some(r) = reasoning_summary(result.usage, result.reasoning_chars) {
        parts.push(r);
    }
    parts.push(format!("{:.1}s", elapsed.as_secs_f64()));
    format!("— {}", parts.join(" · "))
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Build a session transcript from the accumulated turns. A REPL session always ends `Completed`
/// (there is no turn limit or deadline that could time it out).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_transcript(
    model_id: &str,
    started_at: OffsetDateTime,
    start: Instant,
    turns: &[TranscriptTurn],
    audit_trail: &[AuditEvent],
    usage: Option<Usage>,
    compactions: &[crate::transcript::CompactionEvent],
    #[cfg(feature = "durable-sessions")] durable_budget: Option<crate::session::driver::Budget>,
) -> EpisodeTranscript {
    EpisodeTranscript {
        audit_health: Default::default(),
        consents: Vec::new(),
        mcp_audit: Default::default(),
        finish_offered: false,
        compactions: compactions.to_vec(),
        summary_usage: compactions
            .iter()
            .filter_map(|e| e.usage)
            .reduce(|a, b| a + b),
        sandbox_backend: None,
        http_scope: None,
        scenario_id: "repl".to_string(),
        model_id: model_id.to_string(),
        status: EpisodeStatus::Completed,
        turns: turns.to_vec(),
        audit_trail: audit_trail.to_vec(),
        timing: Timing {
            started_at: rfc3339(started_at),
            ended_at: rfc3339(OffsetDateTime::now_utc()),
            total_ms: start.elapsed().as_millis() as u64,
        },
        usage,
        #[cfg(feature = "durable-sessions")]
        durable_budget,
        score: None,
    }
}

/// Summarize the audit events seen so far: total denials and a per-op breakdown.
pub(crate) fn audit_summary(audit: &[AuditEvent]) -> String {
    if audit.is_empty() {
        return "no audit events recorded yet.".to_string();
    }
    let denials = audit.iter().filter(|e| e.decision == "denied").count();
    let mut by_op: std::collections::BTreeMap<(&str, &str), u32> = Default::default();
    for e in audit {
        *by_op
            .entry((e.op.as_str(), e.decision.as_str()))
            .or_default() += 1;
    }
    let mut out = format!(
        "{} total, {}:",
        plural(audit.len() as u32, "audit event"),
        plural(denials as u32, "denial")
    );
    for ((op, decision), n) in by_op {
        out.push_str(&format!("\n  {op} {decision}: {n}"));
    }
    out
}

/// List discovered skills and their (first-line) descriptions, marking user/model visibility.
pub(crate) fn skills_summary(skills: &crate::skills::SkillRegistry) -> String {
    if skills.is_empty() {
        return "no skills discovered.".to_string();
    }
    let mut out = format!("{} discovered:", plural(skills.len() as u32, "skill"));
    for s in skills.iter() {
        let desc = s.description.lines().next().unwrap_or("");
        // Flag anything not loadable both ways, so the layering is visible at a glance.
        let vis = match (s.model_invocable, s.user_invocable) {
            (true, _) => "",
            (false, true) => " [user-only]",
            (false, false) => " [hidden]",
        };
        out.push_str(&format!("\n  {}{vis} — {desc}", s.name));
    }
    out.push_str("\n\nuse /skill <name> to load one's instructions into the conversation.");
    out
}

/// List the enabled tools and their (first-line) descriptions.
pub(crate) fn tools_summary(registry: &ToolRegistry) -> String {
    let schemas = registry.schemas();
    if schemas.is_empty() {
        return "no tools enabled.".to_string();
    }
    let mut out = format!("{} available:", plural(schemas.len() as u32, "tool"));
    for s in &schemas {
        let desc = s.description.lines().next().unwrap_or("");
        out.push_str(&format!("\n  {} — {desc}", s.name));
    }
    out
}

/// Show the most recent user messages this session (capped).
pub(crate) fn history_summary(log: &[String]) -> String {
    if log.is_empty() {
        return "no messages sent yet.".to_string();
    }
    let start = log.len().saturating_sub(20);
    let mut out = String::from("recent messages:");
    for (i, m) in log.iter().enumerate().skip(start) {
        out.push_str(&format!("\n  {}: {m}", i + 1));
    }
    out
}

/// The path the input history is persisted to: `$XDG_STATE_HOME/bee/repl_history`, falling back to
/// `~/.local/state/bee/repl_history`. Creates the parent directory. `None` if neither var is set.
pub(crate) fn history_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    let dir = base.join("bee");
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join("repl_history"))
}

/// The inline REPL's terminal: its one line reader, the printer that writes above it, and the end of
/// the operator's consent channel it answers (024 R3). Opened before the session is built, so the
/// start-up consent questions are asked through the same reader the session then uses — never a raw
/// `stdin` read, never a second reader.
pub struct ReplTerminal {
    /// The editor, when no read is outstanding.
    editor: Option<DefaultEditor>,
    /// A read still outstanding when start-up ended, handed to the session as its first read.
    pending: Option<ReadHandle>,
    hist_path: Option<PathBuf>,
    output: Arc<TerminalOutput>,
    consent_rx: Option<crate::operator::ConsentReceiver>,
    question_rx: Option<crate::operator::QuestionReceiver>,
}

impl ReplTerminal {
    /// Open the terminal: the line editor with its history, and its printer.
    pub fn open() -> Result<Self, String> {
        Self::open_inner(false)
    }

    #[cfg(feature = "durable-sessions")]
    pub fn open_durable() -> Result<Self, String> {
        Self::open_inner(true)
    }

    fn open_inner(#[allow(unused_variables)] allow_pipe: bool) -> Result<Self, String> {
        let mut editor =
            DefaultEditor::new().map_err(|e| format!("could not initialize readline: {e}"))?;
        let hist_path = history_path();
        if let Some(p) = &hist_path {
            let _ = editor.load_history(p);
        }
        let printer = editor
            .create_external_printer()
            .map(|p| Box::new(p) as Box<dyn rustyline::ExternalPrinter + Send>);
        #[cfg(feature = "durable-sessions")]
        let printer = printer.or_else(|e| {
            if allow_pipe {
                Ok(Box::new(terminal::PipePrinter) as Box<dyn rustyline::ExternalPrinter + Send>)
            } else {
                Err(e)
            }
        });
        let printer = printer.map_err(|e| format!("could not initialize terminal output: {e}"))?;
        Ok(ReplTerminal {
            editor: Some(editor),
            pending: None,
            hist_path,
            output: Arc::new(TerminalOutput::new(printer)),
            consent_rx: None,
            question_rx: None,
        })
    }

    /// Answer consent from `rx`: the operator's questions come here, start-up and in-loop alike.
    pub fn with_consent(mut self, rx: crate::operator::ConsentReceiver) -> Self {
        self.consent_rx = Some(rx);
        self
    }

    /// Answer `ask_user` questions from `rx` on the same single terminal reader.
    pub fn with_questions(mut self, rx: crate::operator::QuestionReceiver) -> Self {
        self.question_rx = Some(rx);
        self
    }

    /// Where the session's lines go before the session runs.
    pub fn output(&self) -> Arc<dyn crate::operator::SessionOutput> {
        self.output.clone()
    }

    /// Drive `fut` — the session being built — to completion, answering the start-up consent
    /// questions it asks from this terminal's reader. An answer that is not `y`/`n` repeats the
    /// question; end of input or Ctrl-C refuses. A read still open when `fut` finishes (the operator
    /// stopped waiting) becomes the session's first read.
    pub async fn serve_startup<F: std::future::Future>(&mut self, fut: F) -> F::Output {
        tokio::pin!(fut);
        let mut asking: Option<consent_input::Pending> = None;
        let mut rx = self.consent_rx.take();
        let output = self.output.clone();
        let result = loop {
            if asking.is_some() && self.pending.is_none() {
                if let Some(editor) = self.editor.take() {
                    self.pending = Some(issue_read(editor, "> ".to_string()));
                }
            }
            tokio::select! {
                r = &mut fut => break r,
                Some(ask) = next_ask(&mut rx) => {
                    let question = consent_input::Pending::new(ask);
                    question.show(&*output);
                    asking = Some(question);
                }
                joined = async { self.pending.as_mut().expect("guarded").await },
                    if self.pending.is_some() =>
                {
                    self.pending = None;
                    let (editor, line) = joined.expect("readline task panicked");
                    self.editor = Some(editor);
                    match line {
                        Ok(line) => match consent_input::route(&mut asking, &line) {
                            consent_input::Routed::Answered => {}
                            consent_input::Routed::TooLate => output.info(consent_input::TOO_LATE),
                            consent_input::Routed::Steering => {
                                if let Some(q) = &asking {
                                    q.show(&*output);
                                }
                            }
                        },
                        // End of input or Ctrl-C: refuse what is being asked.
                        Err(_) => {
                            if let Some(q) = asking.take() {
                                q.refuse();
                            }
                        }
                    }
                }
            }
        };
        self.consent_rx = rx;
        result
    }
}

/// The next consent question, or never when there is no channel.
async fn next_ask(
    rx: &mut Option<crate::operator::ConsentReceiver>,
) -> Option<crate::operator::ConsentAsk> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// The next `ask_user` question, or never when there is no channel.
async fn next_question(
    rx: &mut Option<crate::operator::QuestionReceiver>,
) -> Option<crate::operator::QuestionAsk> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// The type of the outstanding readline: an editor moved onto a blocking thread that returns it (so
/// its history survives) alongside the line it read.
type ReadHandle = tokio::task::JoinHandle<(DefaultEditor, Result<String, ReadlineError>)>;

/// Issue one `readline` on a blocking thread so the tokio runtime is never blocked. The editor is
/// moved in and returned so its history persists across reads.
fn issue_read(mut editor: DefaultEditor, prompt: String) -> ReadHandle {
    tokio::task::spawn_blocking(move || {
        let line = editor.readline(&prompt);
        (editor, line)
    })
}

/// Record a line in the editor's history and persist it, so history survives across sessions and
/// even an abrupt exit. Errors are swallowed — history is a convenience, never load-bearing.
fn remember(editor: &mut DefaultEditor, path: &Option<PathBuf>, line: &str) {
    let _ = editor.add_history_entry(line);
    if let Some(p) = path {
        let _ = editor.save_history(p);
    }
}

/// The system prompt actually sent to the model: the configured base, plus a short primer on the
/// `render` tool's Python drawing API **only when that tool is registered** (005-themes follow-up). The
/// full API surface already lives in the tool's schema, so this stays brief — it just makes the agent
/// aware visuals exist and nudges it to use them when a chart/table/status grid reads better than
/// prose. When `render` is not among the enabled tools, the base prompt is returned unchanged so the
/// agent is never told about a tool it doesn't have.
/// `refused by proxy: <host>:<port> (<kind>)` — the one rendering of a proxy event, shared by every
/// front-end, all of whose text is escaped (the host can come from a target).
pub fn render_proxy_event(ev: &crate::proxy_event::ProxyEvent) -> String {
    let what = if ev.kind.is_refusal() {
        "refused by proxy"
    } else {
        "proxy"
    };
    format!(
        "{what}: {}:{} ({})",
        crate::safe_text::safe_line(&ev.host),
        ev.port,
        ev.kind.as_str()
    )
}

pub(crate) fn effective_system_prompt(base: &str, registry: &ToolRegistry) -> String {
    const RENDER_PRIMER: &str =
        "You can also draw visualizations with the `render` tool: write a short Python script \
         ending in `render(widget)` to produce bar/line charts, sparklines, tables, gauges, \
         pass/fail dot grids, styled text, or sprites — the tool's schema lists the full \
         drawing API. Reach for it when a chart, table, or status grid communicates results \
         (comparisons, trends, distributions, progress, pass/fail) more clearly than plain \
         text; keep using prose to explain. Chart and text colors resolve against the user's \
         active color theme, so prefer semantic color names (accent, success, error, info) or \
         the theme's palette names over raw hex. The user sees the rendered visual; you \
         receive only a short text summary of what was drawn.";
    const SKILL_PRIMER: &str =
        "You have a `skill` tool that loads reusable, task-specific instructions. Its schema \
         lists the available skills and what each is for; when a task matches one, call `skill` \
         to load it *before* starting, then follow the returned instructions. Loading a skill \
         only adds guidance — it grants no new capabilities.";

    let mut prompt = base.to_string();
    if registry.contains("render") && !prompt.contains(RENDER_PRIMER) {
        prompt.push_str("\n\n");
        prompt.push_str(RENDER_PRIMER);
    }
    if registry.contains("skill") && !prompt.contains(SKILL_PRIMER) {
        prompt.push_str("\n\n");
        prompt.push_str(SKILL_PRIMER);
    }
    prompt
}

/// Build the active session context fingerprint for session-record persistence.
pub(crate) fn session_context(
    model_id: &str,
    system: &str,
    registry: &ToolRegistry,
) -> crate::session::history::SessionContext {
    crate::session::history::SessionContext::new(
        model_id,
        system,
        registry.schemas().into_iter().map(|s| s.name),
    )
}

/// Drop the last exchange from `conversation`, synchronize `message_log`/`last_user_message`,
/// reset transient per-conversation state, and persist the updated session record. Returns the
/// operator-facing status line and whether it is an error.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_undo(
    conversation: &mut Conversation,
    exchange_starts: &mut Vec<usize>,
    message_log: &mut Vec<String>,
    last_user_message: &mut Option<String>,
    model_id: &str,
    registry: &ToolRegistry,
    config: &ReplConfig,
) -> (String, bool) {
    #[cfg(feature = "durable-sessions")]
    if config.durable.is_some() {
        return (
            "durable history is retained; /undo is only available in ordinary sessions".to_string(),
            true,
        );
    }
    let recorded_start = loop {
        match exchange_starts.pop() {
            Some(idx) if idx < conversation.messages.len() => break Some(idx),
            Some(_) => continue,
            None => break None,
        }
    };
    match crate::session::history::undo_last_exchange(&mut conversation.messages, recorded_start) {
        Some(dropped) => {
            lock_state(config).reset();
            *message_log = conversation
                .messages
                .iter()
                .filter_map(|m| match m {
                    Message::User { text, .. } => Some(text.clone()),
                    _ => None,
                })
                .collect();
            *last_user_message = message_log.last().cloned();
            let mut msg = format!(
                "undid last exchange (dropped {}). note: /undo only rewinds conversation history \
                 and does not undo file changes or other tool side effects.",
                plural(dropped as u32, "message")
            );
            if let Some(hist) = &config.history {
                let ctx = session_context(model_id, &conversation.system, registry);
                if let Err(e) = hist.save_if_persisted(&conversation.messages, &ctx) {
                    msg.push_str(&format!(" (warning: could not update session record: {e})"));
                }
            }
            (msg, false)
        }
        None => ("nothing to undo.".to_string(), true),
    }
}

/// Drive an interactive REPL session over a ready sandbox: read a user message, run the agent turn
/// loop (streaming every assistant message, tool call, tool result, and audit denial), then return
/// to the prompt. While the agent works, whatever the user types is queued as a steering message and
/// injected on the agent's next turn. Meta-commands (`/help`, `/tools`, `/policy`, `/system`,
/// `/history`, `/retry`, `/undo`, `/save`, `/audit`, `/clear`, `/quit`) are handled inline. Returns
/// the [`ReplSession`] record when the user quits or EOF is reached.
pub async fn run_repl(
    terminal: Result<ReplTerminal, String>,
    model: &dyn Model,
    registry: &mut ToolRegistry,
    sandbox: &mut Sandbox,
    config: &ReplConfig,
) -> ReplSession {
    let initial_messages = config
        .history
        .as_ref()
        .map(|h| h.initial_messages.clone())
        .unwrap_or_default();
    let mut conversation = Conversation {
        system: effective_system_prompt(&config.system_prompt, registry),
        messages: initial_messages,
    };
    let mut ledger = presentation::SessionLedger::new();
    ledger.seed(&conversation.messages);

    let terminal = match terminal {
        Ok(t) => t,
        Err(e) => {
            eprintln!("bee: {e}");
            let transcript = ledger.snapshot_transcript(model.id(), config, sandbox);
            return ReplSession {
                conversation,
                exchanges: ledger.exchanges,
                total_tool_calls: ledger.total_tool_calls,
                total_denials: ledger.total_denials,
                transcript: Some(transcript),
            };
        }
    };
    let ReplTerminal {
        editor,
        pending: startup_read,
        hist_path,
        output: output_arc,
        consent_rx,
        question_rx,
    } = terminal;
    let mut consent_rx = consent_rx;
    let mut question_rx = question_rx;
    let output: &TerminalOutput = &output_arc;
    {
        let st = lock_state(config);
        output.attach_shared(st.calls.clone(), st.verbosity.clone());
    }
    // The operator's own lines (each consent decision) go to this terminal too.
    let operator = config.escalation.as_ref().map(|e| &e.config.operator);
    if let Some(op) = operator {
        op.set_output(output_arc.clone());
    }

    // Publish the drawable width so the render tool can reject widgets this terminal can't show
    // (008-grid-tui). Height is unbounded here — the inline REPL scrolls — and off a tty (piped
    // output) nothing is known, so the viewport stays unconstrained and no fit check fires.
    {
        let (cols, is_tty) = crate::viz::terminal_dims();
        crate::viz::viewport::set(crate::viz::viewport::Viewport {
            cols,
            inline_cols: cols,
            full_screen: false,
            constrained: is_tty,
            ..crate::viz::viewport::Viewport::unconstrained()
        });
    }

    // Bee mascot (on by default; `--no-bee` / `BEE_MASCOT=0` to suppress): a static sprite banner in
    // the resting pose. (It was a fire-and-forget wing-flap, but the animation's deferred row-reclaim
    // fought the info line + prompt printed immediately below it, leaving two stray black antenna rows
    // after the first message. A static block has no reclaim, so no artifact. The flap belongs in the
    // upcoming full-screen TUI, where a tick-driven redraw needs no cursor-reclaim hack — see
    // docs/grid-tui-plan.md §5.)
    if config.mascot {
        output.render_widget(
            &RenderSpec::Sprite {
                spec: crate::viz::bee::sprite(),
            },
            None,
        );
    }

    output.info(&format!(
        "interactive session — {} — type /help for commands",
        model.id()
    ));
    if let Some(hist) = &config.history {
        output.info(&format!("session id: {}", hist.id()));
        for notice in &hist.startup_notices {
            output.info(notice);
        }
    }

    // One metrics recorder for the whole session (None if no metrics path is resolvable).
    let recorder = crate::metrics::Recorder::new("repl", format!("repl:{}", std::process::id()));

    let steering: SteeringQueue = Arc::new(Mutex::new(VecDeque::new()));
    #[cfg(feature = "durable-sessions")]
    let mut resume_pending = config
        .durable
        .as_ref()
        .is_some_and(|s| s.resume_request().is_some());
    #[cfg(not(feature = "durable-sessions"))]
    let mut resume_pending = false;
    let prompt = "bee> ".to_string();
    // Exactly one readline is outstanding at all times. A read left over from start-up consent is
    // that read: the operator stopped waiting while it was open, so an answer typed into it is late.
    // The last Ctrl-C, so a second one close behind it quits.
    let mut last_interrupt: Option<Instant> = None;
    let mut late_startup_answer = startup_read.is_some();
    let mut pending = match (startup_read, editor) {
        (Some(read), _) => read,
        (None, Some(editor)) => issue_read(editor, prompt.clone()),
        (None, None) => unreachable!("a terminal always holds its editor or its read"),
    };

    loop {
        let msg = if std::mem::take(&mut resume_pending) {
            String::new()
        } else {
            // Idle: wait for the next full line.
            let (mut editor, line_res) = pending.await.expect("readline task panicked");
            let line = match line_res {
                Ok(l) => l,
                // Ctrl-D (EOF) ends the session; Ctrl-C cancels the current line and re-prompts, and
                // a second one straight after it quits.
                Err(ReadlineError::Eof) => break,
                Err(ReadlineError::Interrupted) => {
                    if second_interrupt(&mut last_interrupt) {
                        break;
                    }
                    output.info("(Ctrl-C again to quit)");
                    pending = issue_read(editor, prompt.clone());
                    continue;
                }
                Err(e) => {
                    output.error(&format!("input error: {e}"));
                    break;
                }
            };
            let line = line.trim().to_string();
            if std::mem::take(&mut late_startup_answer) && consent_input::parse(&line).is_ok() {
                output.info(consent_input::TOO_LATE);
                pending = issue_read(editor, prompt.clone());
                continue;
            }
            if line.is_empty() {
                pending = issue_read(editor, prompt.clone());
                continue;
            }
            remember(&mut editor, &hist_path, &line);

            // Decide what (if anything) to send to the agent this iteration.
            let mut to_run: Option<String> = None;
            let mut quit = false;
            if let Some(cmd) = parse_meta_command(&line) {
                match presentation::execute_meta_command(
                    cmd,
                    &mut conversation,
                    &mut ledger,
                    registry,
                    sandbox,
                    config,
                    model.id(),
                    output,
                ) {
                    presentation::CommandAction::Quit => quit = true,
                    presentation::CommandAction::Handled => {}
                    presentation::CommandAction::Send(prompt) => to_run = Some(prompt),
                }
            } else {
                ledger.record_user_message(&line);
                to_run = Some(line);
            }

            if quit {
                break;
            }

            // Re-issue exactly one outstanding read now. While the exchange runs it feeds steering; when
            // idle it is the next prompt.
            pending = issue_read(editor, prompt.clone());

            let Some(msg) = to_run else {
                continue;
            };
            msg
        };

        // Run the exchange, folding in any line the user submits mid-flight as a steering message.
        let ex_start = Instant::now();
        let mut quit_after = false;
        // A cancelled turn leaves the conversation as it found it, so no half-finished tool call
        // reaches the next request.
        let before = conversation.messages.len();
        let finished = {
            let fut = run_exchange(
                &msg,
                model,
                &mut conversation,
                registry,
                sandbox,
                config,
                output,
                &steering,
                recorder.as_ref(),
            );
            tokio::pin!(fut);
            // Consent and `ask_user` prompts serialized on this terminal's one reader.
            let mut prompts = consent_input::PromptQueue::new();
            loop {
                tokio::select! {
                    r = &mut fut => break Some(r),
                    Some(ask) = next_ask(&mut consent_rx) => {
                        prompts.push_consent(ask, output);
                    }
                    Some(q) = next_question(&mut question_rx) => {
                        prompts.push_question(q, output);
                    }
                    joined = &mut pending, if !quit_after => {
                        let (mut editor, line_res) = joined.expect("readline task panicked");
                        // `/cancel` or Ctrl-C: cancel the turn. Never sent to the model.
                        let mut cancel = false;
                        match line_res {
                            Ok(l) if l.trim() == "/cancel" => {
                                prompts.dismiss_all();
                                cancel = true;
                            }
                            Ok(l) => {
                                let l = l.trim().to_string();
                                match prompts.route(&l, output) {
                                    consent_input::QueueRouted::Answered
                                    | consent_input::QueueRouted::TooLate
                                    | consent_input::QueueRouted::Reprompt => {}
                                    consent_input::QueueRouted::Steering => {
                                        if !l.is_empty() {
                                            remember(&mut editor, &hist_path, &l);
                                            output.steering(&format!("↳ queued: {l}"));
                                            #[cfg(feature = "durable-sessions")]
                                            if let Some(session) = &config.durable {
                                                if let Err(error) = session.steer(l) { output.error(&error.to_string()); }
                                                pending = issue_read(editor, prompt.clone());
                                                continue;
                                            }
                                            steering.lock().expect("steering queue").push_back(l);
                                        }
                                        prompts.reshow(output);
                                    }
                                }
                            }
                            // Ctrl-D mid-exchange: quit once this exchange finishes.
                            Err(ReadlineError::Eof) => {
                                prompts.dismiss_all();
                                quit_after = true;
                            }
                            // Ctrl-C mid-exchange cancels the turn; a second one close behind it
                            // also quits.
                            Err(ReadlineError::Interrupted) => {
                                prompts.dismiss_all();
                                quit_after |= second_interrupt(&mut last_interrupt);
                                cancel = true;
                            }
                            Err(e) => output.error(&format!("input error: {e}")),
                        }
                        pending = issue_read(editor, prompt.clone());
                        if cancel {
                            // A durable session commits its own cancellation and the exchange then
                            // returns; any other is cancelled by dropping it, which kills its
                            // running call.
                            #[cfg(feature = "durable-sessions")]
                            if let Some(session) = &config.durable {
                                if let Err(error) = session.cancel() {
                                    output.error(&error.to_string());
                                }
                                continue;
                            }
                            break None;
                        }
                    }
                }
            }
        };
        let completed = finished.is_some();
        let result = match finished {
            Some(result) => result,
            None => {
                output.busy_stop();
                output.assistant_end();
                conversation.messages.truncate(before);
                output.info(TURN_CANCELLED);
                ExchangeResult::cancelled()
            }
        };
        if completed {
            if conversation.messages.len() > before {
                ledger.exchange_starts.push(before);
            }
            if let Some(hist) = &config.history {
                let ctx = session_context(model.id(), &conversation.system, registry);
                if let Err(e) = hist.save_messages(&conversation.messages, &ctx) {
                    output.error(&format!("session record: {e}"));
                }
            }
        }

        let footer = exchange_footer(&result, ex_start.elapsed(), model.id());
        if footer_is_alert(&result) {
            output.footer_alert(&footer);
        } else {
            output.footer(&footer);
        }
        ledger.record_exchange(result);

        if quit_after {
            break;
        }
    }

    output.info(&format!(
        "session ended ({}, {}, {})",
        plural(ledger.exchanges, "exchange"),
        plural(ledger.total_tool_calls, "tool call"),
        plural(ledger.total_denials, "denial")
    ));

    ledger
        .into_session(conversation, model.id(), config, sandbox)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::mock_model::MockModel;
    use crate::provider::ToolCall;
    use crate::sandbox;
    use crate::tools::registry_for;
    use std::sync::Mutex;

    /// A [`ReplOutput`] that captures every rendered line into a shared buffer. Streaming deltas are
    /// accumulated and flushed as one `TEXT ...` line on [`ReplOutput::assistant_end`].
    #[derive(Default)]
    struct Collector {
        lines: Mutex<Vec<String>>,
        partial: Mutex<String>,
        /// Widgets captured via `render_widget` (003-visual-render, US6 Independent Test).
        widgets: Mutex<Vec<RenderSpec>>,
    }

    impl Collector {
        fn contains(&self, needle: &str) -> bool {
            self.lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains(needle))
        }
        fn dump(&self) -> String {
            self.lines.lock().unwrap().join("\n")
        }
    }

    impl ReplOutput for Collector {
        fn assistant_delta(&self, chunk: &str) {
            self.partial.lock().unwrap().push_str(chunk);
        }
        fn assistant_end(&self) {
            let text = std::mem::take(&mut *self.partial.lock().unwrap());
            self.lines.lock().unwrap().push(format!("TEXT {text}"));
        }
        fn tool_call(&self, name: &str, arguments: &serde_json::Value) {
            self.lines
                .lock()
                .unwrap()
                .push(format!("CALL {name} {arguments}"));
        }
        fn tool_result(&self, result: &ToolResult, audit: &[AuditEvent]) {
            let mut buf = self.lines.lock().unwrap();
            buf.push(format!("RESULT err={} {}", result.is_error, result.content));
            for e in audit {
                buf.push(format!("AUDIT {} {} {}", e.decision, e.op, e.target));
            }
        }
        fn error(&self, msg: &str) {
            self.lines.lock().unwrap().push(format!("ERROR {msg}"));
        }
        fn info(&self, msg: &str) {
            self.lines.lock().unwrap().push(format!("INFO {msg}"));
        }
        fn render_widget(&self, spec: &RenderSpec, _effect: Option<&EffectSpec>) {
            self.widgets.lock().unwrap().push(spec.clone());
        }
    }

    fn host_sandbox() -> Sandbox {
        Sandbox::host(sandbox::key_vars(None))
    }

    fn empty_steering() -> SteeringQueue {
        Arc::new(Mutex::new(VecDeque::new()))
    }

    fn bash_call(id: &str, command: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: "bash".into(),
            arguments: serde_json::json!({ "command": command }),
        }
    }

    async fn exchange(model: &dyn Model, config: &ReplConfig) -> (ExchangeResult, Collector) {
        let mut registry = registry_for(&["bash".to_string(), "read_file".to_string()], None);
        let mut sb = host_sandbox();
        let mut convo = Conversation {
            system: config.system_prompt.clone(),
            messages: Vec::new(),
        };
        let out = Collector::default();
        let steering = empty_steering();
        let res = run_exchange(
            "hello",
            model,
            &mut convo,
            &mut registry,
            &mut sb,
            config,
            &out,
            &steering,
            None,
        )
        .await;
        (res, out)
    }

    #[tokio::test]
    async fn agent_responds_with_text() {
        let model = MockModel::scripted(vec![Turn::text("Hi there, how can I help?")]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert_eq!(res.outcome, ExchangeOutcome::Responded);
        assert_eq!(res.tool_calls, 0);
        assert!(out.contains("Hi there"), "output: {}", out.dump());
    }

    #[tokio::test]
    async fn agent_calls_tool_then_responds() {
        let model = MockModel::scripted(vec![
            Turn::calls(vec![bash_call("1", "echo hello-from-tool")]),
            Turn::text("Done — the tool printed a greeting."),
        ]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert_eq!(res.outcome, ExchangeOutcome::Responded);
        assert_eq!(res.tool_calls, 1);
        assert!(out.contains("CALL bash"), "output: {}", out.dump());
        assert!(out.contains("hello-from-tool"), "output: {}", out.dump());
        assert!(out.contains("Done —"), "output: {}", out.dump());
    }

    #[tokio::test]
    async fn agent_budget_exhausted() {
        // The model always wants another tool call, never text-only.
        let mut script = Vec::new();
        for i in 0..10 {
            script.push(Turn::calls(vec![bash_call(&i.to_string(), "echo loop")]));
        }
        let model = MockModel::scripted(script);
        let config = ReplConfig {
            agent_turn_budget: 3,
            ..ReplConfig::default()
        };
        let (res, out) = exchange(&model, &config).await;
        assert_eq!(res.outcome, ExchangeOutcome::BudgetExhausted);
        assert_eq!(res.model_calls, 3);
        assert_eq!(res.tool_calls, 3);
        assert!(out.contains("tool-call limit"), "output: {}", out.dump());
    }

    #[test]
    fn system_prompt_mentions_visuals_only_when_render_enabled() {
        let base = "You are a coding agent.";
        // render enabled ⇒ the visuals primer is appended.
        let with_render = registry_for(&["bash".into(), "render".into()], None);
        let prompt = effective_system_prompt(base, &with_render);
        assert!(prompt.starts_with(base), "base prompt preserved");
        assert!(
            prompt.contains("render(widget)"),
            "should mention the render API"
        );
        assert!(
            prompt.contains("active color theme"),
            "should tie colors to the theme"
        );
        // render absent ⇒ base is returned verbatim (don't advertise a missing tool).
        let no_render = registry_for(&["bash".into(), "read_file".into()], None);
        assert_eq!(effective_system_prompt(base, &no_render), base);
    }

    #[tokio::test]
    async fn denial_surfaces_in_output() {
        // In host mode this produces no real kernel denials, but it exercises the drain path: the
        // tool runs, audit is drained (empty on host), and the result is rendered. The enforcement
        // assertion is the VM's job.
        let model = MockModel::scripted(vec![
            Turn::calls(vec![ToolCall {
                id: "1".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "/etc/shadow" }),
            }]),
            Turn::text("I attempted to read the file."),
        ]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert_eq!(res.tool_calls, 1);
        // The drain path ran and a result was rendered (denial count is 0 on the host).
        assert_eq!(res.denials, 0);
        assert!(out.contains("RESULT"), "output: {}", out.dump());
    }

    #[tokio::test]
    async fn preloaded_steering_is_injected_before_first_call() {
        // A steering message queued before the exchange starts must be injected as a user turn ahead
        // of the model call, and echoed to the user.
        let model = MockModel::scripted(vec![Turn::text("ack")]);
        let mut registry = registry_for(&["bash".to_string()], None);
        let mut sb = host_sandbox();
        let mut convo = Conversation {
            system: "sys".into(),
            messages: Vec::new(),
        };
        let out = Collector::default();
        let steering = empty_steering();
        steering
            .lock()
            .unwrap()
            .push_back("actually, focus on tests".to_string());

        let res = run_exchange(
            "start",
            &model,
            &mut convo,
            &mut registry,
            &mut sb,
            &ReplConfig::default(),
            &out,
            &steering,
            None,
        )
        .await;

        assert_eq!(res.outcome, ExchangeOutcome::Responded);
        // Both the original message and the steering message are in the conversation, in order.
        let user_texts: Vec<&str> = convo
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::User { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(user_texts, vec!["start", "actually, focus on tests"]);
        assert!(
            out.contains("↳ steering: actually, focus on tests"),
            "output: {}",
            out.dump()
        );
        assert!(
            steering.lock().unwrap().is_empty(),
            "steering queue should be drained"
        );
    }

    #[tokio::test]
    async fn pending_steering_keeps_agent_going_instead_of_ending() {
        // The agent would end after "first" (text-only), but a steering message arrives *during*
        // the first turn (simulated by the model pushing it as a side effect), so the exchange must
        // loop and consume the nudge rather than returning control after one turn.
        use std::sync::atomic::{AtomicU32, Ordering};
        let steering = empty_steering();
        let steer_clone = steering.clone();
        let calls = Arc::new(AtomicU32::new(0));
        let model = MockModel::from_fn(move |_convo| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                // The user types a steering message while the agent is mid-turn.
                steer_clone
                    .lock()
                    .unwrap()
                    .push_back("keep going".to_string());
                Turn::text("first")
            } else {
                Turn::text("second")
            }
        });
        let mut registry = registry_for(&["bash".to_string()], None);
        let mut sb = host_sandbox();
        let mut convo = Conversation {
            system: "sys".into(),
            messages: Vec::new(),
        };
        let out = Collector::default();

        let res = run_exchange(
            "go",
            &model,
            &mut convo,
            &mut registry,
            &mut sb,
            &ReplConfig::default(),
            &out,
            &steering,
            None,
        )
        .await;

        assert_eq!(res.outcome, ExchangeOutcome::Responded);
        assert_eq!(
            res.model_calls, 2,
            "should have taken a second turn for the steering message"
        );
        assert!(out.contains("first"), "output: {}", out.dump());
        assert!(out.contains("second"), "output: {}", out.dump());
    }

    #[test]
    fn meta_command_quit() {
        assert_eq!(parse_meta_command("/quit"), Some(MetaCommand::Quit));
        assert_eq!(parse_meta_command("/exit"), Some(MetaCommand::Quit));
        assert_eq!(parse_meta_command("  /quit  "), Some(MetaCommand::Quit));
    }

    #[test]
    fn meta_command_parsing() {
        assert_eq!(parse_meta_command("hello world"), None);
        assert_eq!(parse_meta_command("/help"), Some(MetaCommand::Help));
        assert_eq!(parse_meta_command("/audit"), Some(MetaCommand::Audit));
        assert_eq!(parse_meta_command("/clear"), Some(MetaCommand::Clear));
        assert_eq!(parse_meta_command("/tools"), Some(MetaCommand::Tools));
        assert_eq!(parse_meta_command("/policy"), Some(MetaCommand::Policy));
        assert_eq!(parse_meta_command("/mcp"), Some(MetaCommand::Mcp));
        assert_eq!(parse_meta_command("/skill"), Some(MetaCommand::Skill(None)));
        assert_eq!(
            parse_meta_command("/skills"),
            Some(MetaCommand::Skill(None))
        );
        assert_eq!(
            parse_meta_command("/skill tui-design"),
            Some(MetaCommand::Skill(Some("tui-design".to_string())))
        );
        assert_eq!(parse_meta_command("/history"), Some(MetaCommand::History));
        assert_eq!(parse_meta_command("/retry"), Some(MetaCommand::Retry));
        assert_eq!(parse_meta_command("/undo"), Some(MetaCommand::Undo));
        assert_eq!(
            parse_meta_command("/system"),
            Some(MetaCommand::System(None))
        );
        assert_eq!(
            parse_meta_command("/system be terse"),
            Some(MetaCommand::System(Some("be terse".to_string())))
        );
        assert_eq!(parse_meta_command("/save"), Some(MetaCommand::Save(None)));
        assert_eq!(
            parse_meta_command("/save out.json"),
            Some(MetaCommand::Save(Some("out.json".to_string())))
        );
        assert_eq!(parse_meta_command("/credits"), Some(MetaCommand::Credits));
        assert_eq!(parse_meta_command("/show"), Some(MetaCommand::Show(None)));
        assert_eq!(
            parse_meta_command("/show 3"),
            Some(MetaCommand::Show(Some("3".to_string())))
        );
        assert_eq!(
            parse_meta_command("/verbose"),
            Some(MetaCommand::Verbose(None))
        );
        assert_eq!(
            parse_meta_command("/verbose quiet"),
            Some(MetaCommand::Verbose(Some("quiet".to_string())))
        );
        assert_eq!(
            parse_meta_command("/bogus"),
            Some(MetaCommand::Unknown("/bogus".to_string()))
        );
    }

    #[test]
    fn audit_summary_is_readable() {
        assert!(audit_summary(&[]).contains("no audit events"));
    }

    #[test]
    fn footer_reads_cleanly() {
        let result = ExchangeResult {
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
            outcome: ExchangeOutcome::Responded,
            compactions: Vec::new(),
            last_stop: None,
            reasoning_chars: 0,
            model_calls: 2,
            tool_calls: 1,
            denials: 0,
            turns: Vec::new(),
            audit: Vec::new(),
            usage: Some(Usage {
                input_tokens: 1234,
                output_tokens: 340,
                ..Default::default()
            }),
        };
        let footer = exchange_footer(
            &result,
            Duration::from_millis(4100),
            "anthropic/claude-opus-4-8",
        );
        assert!(footer.contains("2 turns"), "{footer}");
        assert!(footer.contains("1 tool call"), "{footer}");
        assert!(footer.contains("1.2k→340 tok"), "{footer}");
        assert!(footer.contains("4.1s"), "{footer}");
        // priced model → cost appears; 1234·$5/M + 340·$25/M = $0.0147
        assert!(footer.contains("$0.01"), "{footer}");
        // no cache activity in this exchange → no cache annotation
        assert!(!footer.contains("cached"), "{footer}");
        assert!(!footer.contains("written"), "{footer}");
    }

    #[test]
    fn footer_shows_cache_reads_and_writes() {
        // First turn: cache written but not yet read.
        let write_only = ExchangeResult {
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
            outcome: ExchangeOutcome::Responded,
            compactions: Vec::new(),
            last_stop: None,
            reasoning_chars: 0,
            model_calls: 1,
            tool_calls: 0,
            denials: 0,
            turns: Vec::new(),
            audit: Vec::new(),
            usage: Some(Usage {
                input_tokens: 200,
                output_tokens: 50,
                cache_write_tokens: 3400,
                ..Default::default()
            }),
        };
        let footer = exchange_footer(&write_only, Duration::from_millis(500), "mock/scripted");
        assert!(footer.contains("3.4k written"), "{footer}");
        assert!(!footer.contains("cached"), "{footer}");

        // A later turn: the prefix is re-read from cache, and the new tail is written.
        let read_and_write = ExchangeResult {
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
            usage: Some(Usage {
                input_tokens: 80,
                output_tokens: 60,
                cache_read_tokens: 3400,
                cache_write_tokens: 900,
                ..Default::default()
            }),
            ..write_only
        };
        let footer = exchange_footer(&read_and_write, Duration::from_millis(500), "mock/scripted");
        assert!(footer.contains("(3.4k cached, 900 written)"), "{footer}");
    }

    #[test]
    fn footer_omits_cost_for_unpriced_model() {
        let result = ExchangeResult {
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
            outcome: ExchangeOutcome::Responded,
            compactions: Vec::new(),
            last_stop: None,
            reasoning_chars: 0,
            model_calls: 1,
            tool_calls: 0,
            denials: 0,
            turns: Vec::new(),
            audit: Vec::new(),
            usage: Some(Usage {
                input_tokens: 100,
                output_tokens: 50,
                ..Default::default()
            }),
        };
        let footer = exchange_footer(&result, Duration::from_millis(500), "mock/scripted");
        assert!(!footer.contains('$'), "{footer}");
    }

    /// A model whose stream is exactly the given events — for shapes `MockModel` cannot script:
    /// reasoning-only replies, a stream cut short.
    struct EventsModel(Mutex<Option<Vec<StreamEvent>>>);

    impl EventsModel {
        fn new(events: Vec<StreamEvent>) -> Self {
            EventsModel(Mutex::new(Some(events)))
        }
    }

    #[async_trait::async_trait]
    impl Model for EventsModel {
        fn id(&self) -> &str {
            "mock/events"
        }
        async fn complete(
            &self,
            _: &Conversation,
            _: &[ToolSchema],
        ) -> Result<Turn, crate::provider::ModelError> {
            unreachable!("the REPL streams")
        }
        async fn stream(
            &self,
            _: &Conversation,
            _: &[ToolSchema],
        ) -> Result<crate::provider::EventStream, crate::provider::ModelError> {
            let events = self.0.lock().unwrap().take().expect("one stream");
            Ok(Box::pin(futures_util::stream::iter(
                events.into_iter().map(Ok),
            )))
        }
    }

    fn silent_turn(stop: StopReason, usage: Usage) -> Turn {
        Turn {
            text: None,
            tool_calls: Vec::new(),
            reasoning: Vec::new(),
            stop,
            usage: Some(usage),
        }
    }

    #[tokio::test]
    async fn an_empty_reply_is_named_not_swallowed() {
        let model = MockModel::scripted(vec![Turn::text("")]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert_eq!(res.outcome, ExchangeOutcome::Responded);
        assert!(
            out.contains("INFO model returned no text (stop=end_turn)"),
            "output: {}",
            out.dump()
        );
        let footer = exchange_footer(&res, Duration::from_millis(10), model.id());
        assert!(footer.starts_with("— responded · no text"), "{footer}");
        assert!(footer_is_alert(&res));
    }

    #[tokio::test]
    async fn a_reasoning_only_reply_says_the_model_was_thinking() {
        let model = EventsModel::new(vec![
            StreamEvent::Reasoning("let me think".into()),
            StreamEvent::Reasoning(" about it".into()),
            StreamEvent::Done(silent_turn(StopReason::EndTurn, Usage::default())),
        ]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert_eq!(res.reasoning_chars, 21);
        assert!(
            out.contains("model returned no text (stop=end_turn, 21 chars of reasoning)"),
            "output: {}",
            out.dump()
        );
        let footer = exchange_footer(&res, Duration::from_millis(10), model.id());
        assert!(footer.contains("21 chars of reasoning"), "{footer}");
    }

    #[tokio::test]
    async fn a_reply_cut_off_at_max_tokens_is_an_alert_naming_the_knob() {
        let usage = Usage {
            output_tokens: 4096,
            reasoning_tokens: 4000,
            ..Default::default()
        };
        let model = EventsModel::new(vec![StreamEvent::Done(silent_turn(
            StopReason::MaxTokens,
            usage,
        ))]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert_eq!(res.last_stop, Some(StopReason::MaxTokens));
        assert!(
            out.contains("ERROR model returned no text (stop=max_tokens, 4.0k reasoning tok)"),
            "output: {}",
            out.dump()
        );
        assert!(
            out.contains("max_tokens` under [provider]"),
            "{}",
            out.dump()
        );
        let footer = exchange_footer(&res, Duration::from_millis(10), model.id());
        assert!(footer.contains("stop=max_tokens"), "{footer}");
        assert!(footer.contains("4.0k reasoning tok"), "{footer}");
    }

    #[test]
    fn a_truncated_reply_with_text_is_flagged_and_an_ordinary_one_is_not() {
        let (alert, line) =
            reply_notice(Some("half a sen"), &StopReason::MaxTokens, None, 0).unwrap();
        assert!(alert);
        assert!(line.starts_with("reply was cut off"), "{line}");
        assert_eq!(
            reply_notice(Some("fine"), &StopReason::EndTurn, None, 0),
            None
        );
    }

    #[tokio::test]
    async fn a_stream_that_ends_without_done_is_an_error() {
        let model = EventsModel::new(vec![StreamEvent::TextDelta("partial".into())]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert!(
            matches!(&res.outcome, ExchangeOutcome::ApiError(d) if d.contains("without a final")),
            "{:?}",
            res.outcome
        );
        assert!(
            out.contains("ERROR model stream ended without a final response"),
            "output: {}",
            out.dump()
        );
        // The partial prose that did arrive was closed off, not left dangling.
        assert!(out.contains("TEXT partial"), "output: {}", out.dump());
    }

    /// A provider that sends `events`, then stalls: its stream neither ends nor sends anything more.
    struct StallingModel(Vec<StreamEvent>);

    #[async_trait::async_trait]
    impl Model for StallingModel {
        fn id(&self) -> &str {
            "mock/stalling"
        }
        async fn complete(
            &self,
            _: &Conversation,
            _: &[ToolSchema],
        ) -> Result<Turn, crate::provider::ModelError> {
            unreachable!("the REPL streams")
        }
        async fn stream(
            &self,
            _: &Conversation,
            _: &[ToolSchema],
        ) -> Result<crate::provider::EventStream, crate::provider::ModelError> {
            Ok(Box::pin(
                futures_util::stream::iter(self.0.clone().into_iter().map(Ok))
                    .chain(futures_util::stream::pending()),
            ))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_stalls_after_partial_text_ends_the_turn_with_an_error() {
        let model = StallingModel(vec![StreamEvent::TextDelta("partial".into())]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert!(
            matches!(&res.outcome, ExchangeOutcome::ApiError(d) if d.contains("sent nothing for 120s")),
            "{:?}",
            res.outcome
        );
        assert!(
            out.contains("ERROR the model sent nothing for 120s"),
            "output: {}",
            out.dump()
        );
        // The partial prose that did arrive was closed off, not left dangling.
        assert!(out.contains("TEXT partial"), "output: {}", out.dump());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_never_starts_is_ended_too() {
        let (res, _) = exchange(&StallingModel(Vec::new()), &ReplConfig::default()).await;
        assert!(
            matches!(&res.outcome, ExchangeOutcome::ApiError(d) if d.contains("sent nothing")),
            "{:?}",
            res.outcome
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_idle_limit_is_configurable_and_zero_turns_it_off() {
        let short = ReplConfig {
            stream_idle_secs: 5,
            ..Default::default()
        };
        let (res, _) = exchange(&StallingModel(Vec::new()), &short).await;
        assert!(
            matches!(&res.outcome, ExchangeOutcome::ApiError(d) if d.contains("for 5s")),
            "{:?}",
            res.outcome
        );

        let off = ReplConfig {
            stream_idle_secs: 0,
            ..Default::default()
        };
        let model = StallingModel(Vec::new());
        let waited = tokio::time::timeout(Duration::from_secs(86_400), exchange(&model, &off));
        assert!(waited.await.is_err(), "with no limit the stream is awaited");
    }

    #[test]
    fn only_a_second_interrupt_close_behind_the_first_means_quit() {
        let mut last = None;
        assert!(!second_interrupt(&mut last));
        assert!(second_interrupt(&mut last), "twice in a row quits");
        // The pair is spent: a third press starts over.
        assert!(!second_interrupt(&mut last));
        // A press long after the last one is a first press again.
        last = Instant::now().checked_sub(DOUBLE_INTERRUPT * 2);
        assert!(last.is_some());
        assert!(!second_interrupt(&mut last));
    }

    /// Terminates the exchange at the named step.
    struct TerminateAt(&'static str);

    #[async_trait::async_trait]
    impl crate::hooks::LoopHook for TerminateAt {
        async fn on_event(&self, ev: &crate::hooks::StepEvent<'_>) -> crate::hooks::Flow {
            use crate::hooks::{Flow, StepEvent};
            match (self.0, ev) {
                ("before_model", StepEvent::BeforeModelCall { .. })
                | ("after_tool", StepEvent::AfterToolResult { .. }) => {
                    Flow::Terminate(format!("hook stopped at {}", self.0))
                }
                _ => Flow::Continue,
            }
        }
    }

    fn terminating_config(step: &'static str) -> ReplConfig {
        let policy = bee_core::Policy::from_toml("[policy]\nname='t'\n").unwrap();
        let esc = crate::grants::escalate::LoopEscalation {
            base: policy.clone(),
            ceiling: policy,
            hooks: vec![Box::new(TerminateAt(step))],
            operator: crate::operator::Operator::autonomous(Arc::new(crate::operator::NullOutput))
                .with_timeout(Duration::from_secs(1)),
            default_ttl: crate::grants::Ttl::Turns(1),
        };
        ReplConfig {
            escalation: Some(ReplEscalation::new(esc).unwrap()),
            ..ReplConfig::default()
        }
    }

    #[tokio::test]
    async fn a_before_model_call_hook_failure_is_reported() {
        let model = MockModel::scripted(vec![Turn::text("never sent")]);
        let (res, out) = exchange(&model, &terminating_config("before_model")).await;
        assert!(matches!(res.outcome, ExchangeOutcome::Terminated(_)));
        assert!(
            out.contains("ERROR exchange ended:") && out.contains("hook stopped at before_model"),
            "output: {}",
            out.dump()
        );
        let footer = exchange_footer(&res, Duration::from_millis(10), model.id());
        assert!(footer.contains("terminated:"), "{footer}");
    }

    #[tokio::test]
    async fn an_after_tool_result_hook_failure_closes_the_call_then_reports() {
        let model = MockModel::scripted(vec![Turn::calls(vec![bash_call("1", "echo ran-it")])]);
        let (res, out) = exchange(&model, &terminating_config("after_tool")).await;
        assert!(matches!(res.outcome, ExchangeOutcome::Terminated(_)));
        let dump = out.dump();
        let call = dump.find("CALL bash").expect("call line");
        let result = dump
            .find("RESULT err=false ran-it")
            .expect("result line closes the call");
        let error = dump.find("ERROR exchange ended:").expect("error line");
        assert!(call < result && result < error, "output: {dump}");
        assert!(
            dump.contains("hook stopped at after_tool"),
            "output: {dump}"
        );
    }

    // MOON-325: a replaced bee binary ends the exchange — the path the inline REPL, the TUI and
    // `bee acp` all share — before a model call is spent on tools that cannot run.
    #[tokio::test]
    async fn a_replaced_binary_ends_the_exchange_before_any_model_call() {
        let _guard = crate::binary::simulated::guard();
        crate::binary::simulated::replace_now();
        let model = MockModel::scripted(vec![Turn::text("never sent")]);
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert!(matches!(res.outcome, ExchangeOutcome::Terminated(_)));
        assert_eq!(res.model_calls, 0);
        let dump = out.dump();
        assert_eq!(
            dump.matches("ERROR exchange ended: The bee binary").count(),
            1,
            "output: {dump}"
        );
        assert!(dump.contains("Restart bee to continue"), "output: {dump}");
        assert!(!dump.contains("never sent"), "output: {dump}");
        let footer = exchange_footer(&res, Duration::from_millis(10), model.id());
        assert!(footer.contains("terminated: The bee binary"), "{footer}");
    }

    #[tokio::test]
    async fn a_binary_replaced_mid_turn_stops_the_call_without_running_it() {
        let _guard = crate::binary::simulated::guard();
        // The model has already asked for the call when the binary changes.
        let model = MockModel::from_fn(|_| {
            crate::binary::simulated::replace_now();
            Turn::calls(vec![bash_call("1", "echo ran-it")])
        });
        let (res, out) = exchange(&model, &ReplConfig::default()).await;
        assert!(matches!(res.outcome, ExchangeOutcome::Terminated(_)));
        assert_eq!(res.model_calls, 1, "the model is not asked again");
        let dump = out.dump();
        assert!(
            !dump.contains("ran-it\n") && !dump.contains("err=false"),
            "output: {dump}"
        );
        let call = dump.find("CALL bash").expect("call line");
        let result = dump
            .find("RESULT err=true The bee binary")
            .expect("result line closes the call");
        let error = dump.find("ERROR exchange ended:").expect("error line");
        assert!(call < result && result < error, "output: {dump}");
    }

    #[test]
    fn plural_agrees() {
        assert_eq!(plural(1, "denial"), "1 denial");
        assert_eq!(plural(0, "denial"), "0 denials");
        assert_eq!(plural(2, "exchange"), "2 exchanges");
    }

    #[tokio::test]
    async fn undo_drops_last_exchange_from_conversation_and_session_record() {
        use crate::session::history::{SessionContext, SessionHistoryHandle, SessionStore};

        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let created = dir.path().join("touched.txt");
        let cmd = format!("printf kept > {}", created.display());
        let model = MockModel::scripted(vec![
            Turn::text("first reply"),
            Turn::calls(vec![bash_call("c1", &cmd)]),
            Turn::text("second reply after bash"),
        ]);
        let mut registry = registry_for(&["bash".to_string()], None);
        let mut sb = host_sandbox();
        let sys = "system prompt";
        let ctx = SessionContext::new(model.id(), sys, vec!["bash".to_string()]);
        let handle =
            SessionHistoryHandle::fresh(store.clone(), "repl-undo-1".into(), dir.path(), &ctx);
        let config = ReplConfig {
            system_prompt: sys.into(),
            history: Some(handle),
            ..ReplConfig::default()
        };
        let mut convo = Conversation {
            system: sys.into(),
            messages: Vec::new(),
        };
        let out = Collector::default();
        let steering = empty_steering();
        let mut exchange_starts = Vec::new();
        let mut message_log = Vec::new();

        // Exchange 1
        let start1 = convo.messages.len();
        message_log.push("first".into());
        let mut last_user = Some("first".into());
        run_exchange(
            "first",
            &model,
            &mut convo,
            &mut registry,
            &mut sb,
            &config,
            &out,
            &steering,
            None,
        )
        .await;
        exchange_starts.push(start1);
        config
            .history
            .as_ref()
            .unwrap()
            .save_messages(&convo.messages, &ctx)
            .unwrap();
        assert_eq!(convo.messages.len(), 2);
        assert_eq!(last_user.as_deref(), Some("first"));

        // Exchange 2 (with tool call creating a file)
        let start2 = convo.messages.len();
        message_log.push("second".into());
        last_user = Some("second".into());
        run_exchange(
            "second",
            &model,
            &mut convo,
            &mut registry,
            &mut sb,
            &config,
            &out,
            &steering,
            None,
        )
        .await;
        exchange_starts.push(start2);
        config
            .history
            .as_ref()
            .unwrap()
            .save_messages(&convo.messages, &ctx)
            .unwrap();
        assert_eq!(convo.messages.len(), 6);
        assert_eq!(std::fs::read_to_string(&created).unwrap(), "kept");

        // Undo exchange 2
        let (msg, is_err) = apply_undo(
            &mut convo,
            &mut exchange_starts,
            &mut message_log,
            &mut last_user,
            model.id(),
            &registry,
            &config,
        );
        assert!(!is_err, "{msg}");
        assert!(msg.contains("does not undo file changes"), "{msg}");
        assert_eq!(convo.messages.len(), 2);
        assert_eq!(last_user.as_deref(), Some("first"));
        // File created by tool call is NOT undone.
        assert_eq!(std::fs::read_to_string(&created).unwrap(), "kept");
        // Disk record matches the rewound conversation.
        let reloaded = store.load("repl-undo-1").unwrap();
        assert_eq!(reloaded.messages.len(), 2);

        // Undo exchange 1
        let (msg2, is_err2) = apply_undo(
            &mut convo,
            &mut exchange_starts,
            &mut message_log,
            &mut last_user,
            model.id(),
            &registry,
            &config,
        );
        assert!(!is_err2, "{msg2}");
        assert!(convo.messages.is_empty());
        assert_eq!(store.load("repl-undo-1").unwrap().messages.len(), 0);

        // Undo on empty returns error
        let (msg3, is_err3) = apply_undo(
            &mut convo,
            &mut exchange_starts,
            &mut message_log,
            &mut last_user,
            model.id(),
            &registry,
            &config,
        );
        assert!(is_err3);
        assert!(msg3.contains("nothing to undo"), "{msg3}");
    }
}

#[cfg(all(test, feature = "durable-sessions"))]
mod durable_resume_tests {
    use super::*;
    struct WaitingModel(Arc<tokio::sync::Notify>);
    #[async_trait::async_trait]
    impl Model for WaitingModel {
        fn id(&self) -> &str {
            "waiting"
        }
        async fn complete(
            &self,
            _: &Conversation,
            _: &[ToolSchema],
        ) -> Result<Turn, crate::provider::ModelError> {
            self.0.notify_one();
            std::future::pending().await
        }
    }
    #[tokio::test]
    async fn resumed_inline_exchange_services_cancellation_while_provider_is_pending() {
        use crate::session::{driver, durable};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("session");
        let id = durable::SessionId("resume-input".into());
        let mut store = durable::store::Store::open(&path, id.clone()).unwrap();
        store.admit("request", &serde_json::json!({"kind":"Submission", "text":"work", "started_ms":driver::now_ms(), "limits":{"turns":5,"tool_calls":5,"timeout_ms":30000,"tool_timeout_ms":10000,"model_attempts":2}})).unwrap();
        drop(store);
        let session = driver::Session::open(path, id, "fixture".into(), Some("request".into()))
            .await
            .unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let editor = DefaultEditor::new().unwrap();
        let input_ready = started.clone();
        let terminal = ReplTerminal {
            editor: None,
            pending: Some(tokio::spawn(async move {
                input_ready.notified().await;
                (editor, Ok("/cancel".into()))
            })),
            hist_path: None,
            question_rx: None,
            output: Arc::new(TerminalOutput::new(Box::new(terminal::PipePrinter))),
            consent_rx: None,
        };
        let config = ReplConfig {
            durable: Some(session.clone()),
            system_prompt: "system".into(),
            mascot: false,
            ..Default::default()
        };
        let mut registry = ToolRegistry::new();
        registry.enable_evidence(session.evidence());
        let mut sandbox = Sandbox::host(vec![]);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            run_repl(
                Ok(terminal),
                &WaitingModel(started),
                &mut registry,
                &mut sandbox,
                &config,
            ),
        )
        .await
        .expect("resume did not service /cancel");
        assert_eq!(result.exchanges, 1);
        assert_eq!(
            result
                .transcript
                .unwrap()
                .durable_budget
                .unwrap()
                .unresolved(),
            1
        );
    }
}

#[cfg(test)]
mod http_command_tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn http_commands_parse() {
        assert_eq!(
            parse_http_command("/http filter resp.code gte 500"),
            Some(HttpCommand::Filter("resp.code gte 500".into()))
        );
        assert_eq!(
            parse_http_command("  /http filter  "),
            Some(HttpCommand::Clear)
        );
        assert_eq!(parse_http_command("/http"), Some(HttpCommand::Usage));
        assert_eq!(
            parse_http_command("/http nonsense"),
            Some(HttpCommand::Usage)
        );
        assert_eq!(parse_http_command("/httpx"), None);
        assert_eq!(parse_http_command("tell me about /http"), None);
        assert_eq!(
            parse_meta_command("/http filter turn eq 1"),
            Some(MetaCommand::Http(HttpCommand::Filter("turn eq 1".into())))
        );
    }

    struct Fake(Mutex<Option<String>>);

    impl HttpPane for Fake {
        fn refresh(&self) -> Option<crate::render_spec::RenderSpec> {
            None
        }
        fn set_filter(&self, q: Option<&str>) -> Result<String, String> {
            if q == Some("bad") {
                return Err("http filter: nope".into());
            }
            *self.0.lock().unwrap() = q.map(str::to_string);
            Ok("ok".into())
        }
    }

    #[test]
    fn http_commands_reach_the_pane() {
        let pane = Fake(Mutex::new(None));
        let p: Option<&dyn HttpPane> = Some(&pane);
        assert_eq!(
            run_http_command(p, HttpCommand::Filter("turn eq 1".into())),
            ("ok".into(), false)
        );
        assert_eq!(pane.0.lock().unwrap().as_deref(), Some("turn eq 1"));
        assert!(run_http_command(p, HttpCommand::Filter("bad".into())).1);
        assert_eq!(
            pane.0.lock().unwrap().as_deref(),
            Some("turn eq 1"),
            "a bad filter keeps the old one"
        );
        run_http_command(p, HttpCommand::Clear);
        assert_eq!(*pane.0.lock().unwrap(), None);
        let (msg, err) = run_http_command(None, HttpCommand::Clear);
        assert!(err && msg.contains("no [policy.http]"));
    }
}
