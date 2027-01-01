//! `App` (Model) + the `update(&mut App, Message)` reducer (008-grid-tui, US1 T011/T013).
//!
//! Pure, renderer-agnostic state: feed a [`Message`] in, get mutated state out — no terminal, so the
//! whole thing is unit-testable (the tests at the bottom cover the acceptance behaviors). Side effects
//! (sending a submitted line to the model) are surfaced as data via [`App::take_outbox`], not done
//! here. Panels (US2) and the live-panel routing land in later tasks.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::chat::{ChatMessage, Role};
use super::effects::{CardOutcome, ChatCue, Chrome, Effects, UiCue};
use super::input::InputState;
use super::interaction::{Regions, Scroll};
use super::message::Message;
use super::overlay::Overlay;
use super::panels::PanelRegistry;
use super::selection::{
    format_copy_notice, ChatPos, ChatSelection, ChatViewport, ClickTracker, SelectionMode,
    COPY_NOTICE_TTL,
};
use crate::config::VisualConfig;
use crate::render_spec::RenderSpec;
use crate::repl::presentation::{
    render_call_card, CallContext, CallEvent, CallLedger, CallOutcome, CardLine, CardLineKind,
    InvocationId, Verbosity,
};
use crate::tui::events::SessionEvent;

/// How many live output lines stay under a running call card, and how wide each may be.
const LIVE_TAIL_LINES: usize = 3;
const LIVE_TAIL_COLS: usize = 200;
use crate::viz::bee::Mood;

/// Which region has keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Input,
    Chat,
    /// The panel column (or the panel overlay): j/k select, Space collapses, x closes.
    Panels,
    #[cfg(feature = "ghostty")]
    Output,
}

/// Whether an assistant turn is in flight (drives the spinner / "thinking" line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnState {
    Idle,
    Streaming,
}

/// The responsive layout tier, derived purely from the terminal size (research D11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutMode {
    /// ≥ 120 cols: chat + panel column.
    TwoPane,
    /// 80–119 (or short): a single chat pane; panels via overlay.
    SinglePane,
    /// Below the hard floor: only a "terminal too small" message.
    TooSmall,
}

impl LayoutMode {
    /// The tier for a `(cols, rows)` size (contracts/modes-and-cli.md responsive table): hard floor
    /// 40×10; a side-by-side panel column needs ≥ 120 cols **and** ≥ 24 rows — a wide-but-short
    /// terminal has no vertical room for panels beside chat, so it stays single-pane.
    pub fn from_size(cols: u16, rows: u16) -> Self {
        if cols < 40 || rows < 10 {
            LayoutMode::TooSmall
        } else if cols >= 120 && rows >= 24 {
            LayoutMode::TwoPane
        } else {
            LayoutMode::SinglePane
        }
    }
}

/// What one finished exchange contributes to the session's cumulative telemetry.
///
/// The numbers come from [`crate::repl::ExchangeResult`] at the moment the exchange ends, so the
/// status rail reports exactly what the per-exchange footer reported rather than a second estimate.
#[derive(Debug, Clone, Default)]
pub struct ExchangeStats {
    pub model_calls: u32,
    pub usage: Option<crate::provider::Usage>,
    /// `None` when the model is unpriced; the rail then says `unpriced` instead of inventing `$0`.
    pub cost_usd: Option<f64>,
    pub elapsed_secs: f64,
    pub context_used: u32,
    pub context_budget: u32,
}

/// Session-lifetime telemetry for the status rail (Cockpit v2).
///
/// This is *host* data, not a visualization spec: the model cannot forge it and does not have to
/// re-render to keep it current. Each exchange folds its result in once; the rail rebuilds a compact
/// line every frame from these totals plus the live tool count.
#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub exchanges: u64,
    pub model_calls: u64,
    pub tool_calls: u64,
    pub denials: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub cost_usd: f64,
    pub unpriced: bool,
    pub context_used: u32,
    pub context_budget: u32,
    pub last_elapsed_secs: f64,
}

impl SessionStats {
    fn absorb(&mut self, delta: ExchangeStats) {
        self.exchanges = self.exchanges.saturating_add(1);
        self.model_calls = self
            .model_calls
            .saturating_add(u64::from(delta.model_calls));
        // Tool calls and denials are counted live as their events arrive; adding the exchange's
        // summary here would count them twice. The event stream is the single source of truth.
        self.last_elapsed_secs = delta.elapsed_secs;
        if delta.context_budget > 0 {
            self.context_used = delta.context_used;
            self.context_budget = delta.context_budget;
        }
        if let Some(usage) = delta.usage {
            self.input_tokens = self
                .input_tokens
                .saturating_add(u64::from(usage.input_tokens));
            self.output_tokens = self
                .output_tokens
                .saturating_add(u64::from(usage.output_tokens));
            self.cache_read_tokens = self
                .cache_read_tokens
                .saturating_add(u64::from(usage.cache_read_tokens));
            self.cache_write_tokens = self
                .cache_write_tokens
                .saturating_add(usage.total_cache_write_tokens());
        }
        match delta.cost_usd {
            Some(cost) => self.cost_usd += cost,
            // A model with usage but no price is not free; say so once rather than printing `$0`.
            None if delta.usage.is_some() => self.unpriced = true,
            None => {}
        }
    }
}

/// One sanitized operator interaction with a dock panel (visualization v2).
///
/// Treated strictly as untrusted display/context data (never a command): clicking a panel or
/// pressing `a` in Dock focus records what the operator is pointing at so the next turn can
/// answer "explain this".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiEvent {
    pub panel: String,
    pub element: String,
    pub kind: &'static str,
}

/// Hit-test target recorded by `render_panels` for mouse interaction inside the dock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockHit {
    pub panel_idx: usize,
    pub panel_id: String,
    pub area: ratatui::layout::Rect,
}

/// The full-screen application model.
pub struct App {
    /// Set once on entry to a private session. Only a typed backend can identify the sandbox.
    pub(super) private: Option<super::private::Private>,
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    pub(super) reporter: Option<super::workspace::Reporter>,
    pub chat: Vec<ChatMessage>,
    /// Model-owned panels rendered beside chat (US2). Empty in a US1 session.
    pub panels: PanelRegistry,
    pub input: InputState,
    pub focus: Focus,
    pub(super) edits: Option<tokio::sync::mpsc::UnboundedReceiver<crate::tools::files::EditAsk>>,
    pub(super) review: Option<super::changes::Review>,
    pub(super) snapshots: Option<super::changes::Store>,
    pub(super) regions: Regions,
    #[cfg(feature = "ghostty")]
    pub(super) output: super::output::Output,
    #[cfg(feature = "ghostty")]
    output_return: Focus,
    pub turn: TurnState,
    pub layout_mode: LayoutMode,
    pub size: (u16, u16),
    /// Lines scrolled up from the bottom; `0` = pinned to the newest content.
    pub scroll: usize,
    /// Whether new content keeps the view pinned to the bottom.
    pub follow_tail: bool,
    pub help_open: bool,
    /// Panel overlay toggle for single-pane layouts (`p`) — US3 T036. Ignored in `TwoPane`, where
    /// panels already have their own column.
    pub panels_visible: bool,
    pub should_quit: bool,
    /// An exchange is running: set when it starts, cleared when it finishes. Unlike [`App::turn`],
    /// it stays set between the model calls of one exchange.
    pub exchange_running: bool,
    /// The operator asked to cancel the running turn (Esc or Ctrl-C); the event loop cancels it
    /// (drained via [`App::take_cancel_request`]).
    pub cancel_requested: bool,
    /// The last Ctrl-C, so a second one close behind it quits.
    last_interrupt: Option<Instant>,
    /// One-key `gg` state: a `g` was pressed and we're waiting for the second.
    pub pending_g: bool,
    /// A submitted line the event loop must send to the model (drained via [`App::take_outbox`]).
    pub outbox: Option<String>,
    /// Text the user asked to yank (`y`); the event loop copies it via OSC 52 (US3 T035). Surfaced
    /// as data so the reducer stays pure — same pattern as [`App::outbox`].
    pub yank: Option<String>,
    /// Active mouse text selection in the chat viewport (chat-flow coordinates so scroll preserves it).
    pub selection: Option<ChatSelection>,
    /// Chat viewport geometry captured by the latest draw pass for mouse hit-testing.
    pub chat_viewport: ChatViewport,
    /// Click-streak tracker for double-click (word) and triple-click (line) selection.
    click_tracker: Option<ClickTracker>,
    /// Brief footer confirmation shown after copying selected or yanked text (`✓ copied …`).
    pub copy_notice: Option<(String, Instant)>,
    /// Whether terminal mouse capture is currently enabled (`m` in chat focus toggles it off/on so
    /// native terminal selection is always available as an escape hatch).
    pub mouse_capture: bool,
    /// Pending mouse-capture toggle for the event loop to apply to the terminal.
    mouse_capture_dirty: bool,
    /// A `Ctrl-Z` suspend request; the event loop performs the SIGTSTP dance (US3 T035).
    pub suspend_requested: bool,
    /// The live tachyonfx effects (009). Empty — and permanently so — when animations are off.
    pub effects: Effects,
    /// The three presentation axes for this session (009 FR-006a/FR-007).
    pub visual: VisualConfig,
    /// Time since the previous frame, set by the event loop before each draw and consumed by the
    /// effects pass. Passed as state rather than read from a clock inside `view` so a test can
    /// render a deterministic frame at any point on an effect's timeline.
    pub dt: Duration,
    /// The full-screen takeover, if one is up (009 US3). The `Option` is the whole of FR-020's
    /// at-most-one rule: a replacement is queued *inside* the overlay it replaces, so there is no
    /// second field where a stacked overlay could live.
    pub overlay: Option<Overlay>,
    /// When the last frame was drawn, for computing [`App::dt`].
    last_frame: Option<Instant>,
    /// Redraws caused by a periodic tick rather than by an event (009 SC-003). Event-driven draws
    /// are not counted — the claim under test is that an idle session wakes up zero times.
    pub periodic_redraws: u64,
    /// Chrome cues owed to the next frame (009 US5). Surfaced as data for the same reason
    /// [`App::outbox`] is: the reducer stays pure, and a cue can only be *played* by the renderer,
    /// which is the only thing that knows where the header and footer landed.
    pub chrome_cues: Vec<Chrome>,
    /// Row- and rect-scoped chat-flow cues drained by `render_chat` once screen coordinates exist.
    pub chat_cues: Vec<ChatCue>,
    /// One-shot harness UI chrome cues (modal open, focus switch, turn settle) drained by `view`.
    pub ui_cues: Vec<UiCue>,
    /// Whether the panel column is currently on screen, so its arrival animates once rather than on
    /// every frame it happens to be visible (009 US5).
    pub column_shown: bool,
    /// The model the session is talking to, shown in the header. Empty when unknown (tests).
    pub model_id: String,
    /// When this front-end opened, for the status rail's session age.
    pub session_started: Instant,
    /// Cumulative exchange telemetry for the status rail (Cockpit v2).
    pub stats: SessionStats,
    /// Which panel the operator has selected while the panel column has focus (index into the
    /// registry's insertion order, clamped by every consumer — panels come and go under it).
    pub panel_sel: usize,
    /// Count of session events received (deltas, tool calls, results). The header's working
    /// indicator takes its animation phase from this, so it moves exactly when data is flowing and
    /// holds still when the turn has stalled — motion as a report, not as decoration.
    pub activity: u64,
    /// The mascot's clock advances only while its chat entry is visible and unobscured.
    pub mascot_elapsed: Duration,
    pub(crate) mascot_visible: bool,
    pub mascot_mood: Mood,
    mascot_had_error: bool,
    mascot_pending_tools: usize,
    /// FIFO of calls whose results come next, so each result updates its own compact card even
    /// when multiple calls are in flight.
    pending_tool_calls:
        std::collections::VecDeque<(InvocationId, String, serde_json::Value, Instant)>,
    /// Session-scoped numbered call ledger shared with `/show <n>`.
    pub(crate) calls: Arc<Mutex<CallLedger>>,
    /// Active presentation verbosity shared with `/verbose`.
    verbosity: Arc<AtomicU8>,
    /// A consent question on screen (024 T059). It swallows input until answered.
    pub consent: Option<ConsentModal>,
    /// The operator's answer to [`App::consent`], for the event loop to send (drained via
    /// [`App::take_consent_answer`]) — data, so the reducer stays pure.
    pub consent_answer: Option<crate::operator::Decision>,
    /// An `ask_user` clarifying question modal on screen. Separate from consent.
    pub question: Option<super::question::QuestionModal>,
    /// The operator's answer to [`App::question`], drained by the event loop.
    pub question_answer: Option<crate::operator::QuestionOutcome>,
    /// A durable session's conversation size and the limit at which it stops taking submissions,
    /// as `(bytes, limit)`. `None` outside a durable session, where nothing is shown.
    pub durable_size: Option<(u64, u64)>,
    /// Persistent semantic status badge shown in the footer (MOON-331).
    pub status_indicator: Option<crate::status::StatusUpdate>,
    /// Last timestamp an agent-reported `milestone` triggered a mascot celebration (10s cooldown).
    last_milestone_at: Option<Instant>,
    /// Active circuit-breaker pause `(reason, summary)` awaiting one-key continue (`c`, MOON-334).
    pub paused_breaker: Option<(String, String)>,
    /// Live milestone plan emitted by the `plan` tool (MOON-335), shown in header/TUI and editable
    /// by the user.
    pub plan: Option<crate::plan::Plan>,
    /// Semantic status state raised by milestone completion (`"milestone"`, MOON-335 / MOON-331).
    pub status_state: Option<&'static str>,
    /// Interactive fuzzy Command Palette modal (`Ctrl+K` / `:`), Cockpit v2.
    pub palette: Option<super::palette::PaletteState>,
    /// Operator toggle (`z` in Dock focus): maximize the active dock panel to fill the column, or
    /// auto-split panels tightly at natural height when they fit.
    pub dock_zoom: bool,
    /// Call card numbers (`#n`) currently expanded inline in the chat transcript (`e` in Chat focus).
    pub expanded_calls: std::collections::HashSet<usize>,
    /// Currently focused Micro-Wax Comb brick (`#n`), peeked inline below the turn's comb (`←`/`→` or click).
    pub selected_call: Option<usize>,
    /// Screen hitboxes for Micro-Wax Comb bricks captured by the latest draw pass for click-to-peek.
    pub comb_hits: Vec<super::comb::CombHit>,
    /// Animation phase for running Micro-Wax bricks (advances on tick while tools are in flight).
    pub comb_tick: u64,
    /// Bounded queue of operator interactions with dock panels (`UiEvent`, capped at 8).
    pub ui_events: std::collections::VecDeque<UiEvent>,
    /// Dock panel hitboxes captured by the latest draw pass for mouse clicks.
    pub dock_hits: Vec<DockHit>,
    /// Persisted UI layout preferences loaded from `~/.config/bee/ui.toml` / `.bee/ui.toml`.
    divider: Option<Focus>,
    pub ui_prefs: super::layout_store::UiLayoutPrefs,
    /// True when the operator changed a persistent UI preference and the loop should flush it.
    pub ui_prefs_dirty: bool,
}

/// How long a consent question must sit on screen, with no stray key pressed, before `y` grants.
///
/// The modal takes the keyboard the moment it appears, so without this a `y` already on its way to
/// the input box — or to an answer the operator was typing — would grant a request they never read.
/// Refusing is always immediate: a mistaken refusal costs a retry, a mistaken grant a capability.
pub const CONSENT_ARMING: Duration = Duration::from_millis(500);

/// A consent question: the request as the operator reads it, every capability on its own line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentModal {
    pub lines: Vec<String>,
    /// When the modal appeared, or the last key that was neither an answer nor a scroll was
    /// swallowed — whichever is later. `y` grants only [`CONSENT_ARMING`] after this.
    pub quiet_since: Instant,
    /// First wrapped row shown when the request is taller than the screen (the view clamps it).
    pub scroll: u16,
    /// Rows one page moves by — what the last frame had room for. Written by the view.
    pub page: u16,
    /// True once a frame has drawn the request through to its last row. Written by the view, and
    /// never by anything else: a request the operator was not shown in full cannot be granted.
    pub shown_in_full: bool,
}

impl ConsentModal {
    /// Whether `y` at `now` grants: the whole request has been on screen, and the keyboard has
    /// been quiet for [`CONSENT_ARMING`].
    pub fn grantable(&self, now: Instant) -> bool {
        self.shown_in_full && now.saturating_duration_since(self.quiet_since) >= CONSENT_ARMING
    }

    /// Test seam: as if [`CONSENT_ARMING`] had passed with no key pressed.
    #[cfg(test)]
    pub(crate) fn let_arming_pass(&mut self) {
        self.quiet_since = Instant::now()
            .checked_sub(CONSENT_ARMING)
            .expect("the clock is past the arming interval");
    }
}

#[cfg(test)]
impl App {
    /// Test seam: the consent question as it stands once the operator has had it in front of them
    /// — drawn in full, and [`CONSENT_ARMING`] gone by. What a frame and a pause do in a session.
    pub(crate) fn consent_read(&mut self) {
        let modal = self.consent.as_mut().expect("a consent question");
        modal.shown_in_full = true;
        modal.let_arming_pass();
    }
}

impl App {
    /// A fresh session sized to the terminal.
    pub fn new(cols: u16, rows: u16) -> Self {
        App {
            private: None,
            chat: Vec::new(),
            panels: PanelRegistry::new(),
            input: InputState::default(),
            focus: Focus::Input,
            edits: None,
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            reporter: None,
            review: None,
            snapshots: None,
            regions: Regions::default(),
            #[cfg(feature = "ghostty")]
            output: Default::default(),
            #[cfg(feature = "ghostty")]
            output_return: Focus::Input,
            turn: TurnState::Idle,
            layout_mode: LayoutMode::from_size(cols, rows),
            size: (cols, rows),
            scroll: 0,
            follow_tail: true,
            help_open: false,
            panels_visible: false,
            should_quit: false,
            exchange_running: false,
            cancel_requested: false,
            last_interrupt: None,
            pending_g: false,
            outbox: None,
            yank: None,
            selection: None,
            chat_viewport: ChatViewport::default(),
            click_tracker: None,
            copy_notice: None,
            mouse_capture: true,
            mouse_capture_dirty: false,
            suspend_requested: false,
            effects: Effects::new(),
            visual: VisualConfig::default(),
            dt: Duration::ZERO,
            overlay: None,
            last_frame: None,
            periodic_redraws: 0,
            // Empty: a fresh `App` is a model, not a session. The session-start cues are queued by
            // `tui::run`, which is what actually *starts* — so rendering a constructed `App` (as
            // every 008 test does) shows settled chrome rather than the first frame of a fade.
            chrome_cues: Vec::new(),
            chat_cues: Vec::new(),
            ui_cues: Vec::new(),
            column_shown: false,
            model_id: String::new(),
            session_started: Instant::now(),
            stats: SessionStats::default(),
            panel_sel: 0,
            activity: 0,
            mascot_elapsed: Duration::ZERO,
            mascot_visible: false,
            mascot_mood: Mood::Idle,
            mascot_had_error: false,
            mascot_pending_tools: 0,
            pending_tool_calls: std::collections::VecDeque::new(),
            calls: Arc::new(Mutex::new(CallLedger::default())),
            verbosity: Arc::new(AtomicU8::new(Verbosity::Normal.to_u8())),
            consent: None,
            consent_answer: None,
            question: None,
            question_answer: None,
            durable_size: None,
            status_indicator: None,
            last_milestone_at: None,
            paused_breaker: None,
            plan: None,
            status_state: None,
            palette: None,
            dock_zoom: false,
            expanded_calls: std::collections::HashSet::new(),
            selected_call: None,
            comb_hits: Vec::new(),
            comb_tick: 0,
            ui_events: std::collections::VecDeque::new(),
            dock_hits: Vec::new(),
            divider: None,
            ui_prefs: super::layout_store::UiLayoutPrefs::default(),
            ui_prefs_dirty: false,
        }
    }

    /// Edit an existing milestone in the TUI's plan view (MOON-335).
    pub fn edit_milestone(
        &mut self,
        id: &str,
        title: Option<&str>,
        criteria: Option<&str>,
    ) -> Result<(), String> {
        let Some(plan) = &mut self.plan else {
            return Err("no active plan".into());
        };
        plan.update(id, title, criteria).map(|_| ())
    }

    pub(crate) fn mascot_motion_allowed(&self) -> bool {
        self.visual.animations
            && self.consent.is_none()
            && self.question.is_none()
            && self.layout_mode != LayoutMode::TooSmall
            && !self.help_open
            && self.palette.is_none()
            && !self.overlay_open()
            && !self.overlay_active()
    }

    pub(crate) fn mascot_tick(&self) -> Option<Duration> {
        (self.mascot_visible && self.mascot_motion_allowed())
            .then(|| crate::viz::bee::frame(self.mascot_mood, self.mascot_elapsed, true).1)
            .flatten()
    }

    /// Tool calls that have started and not yet produced a result. The status rail reads this
    /// instead of the mascot's private counter.
    pub(crate) fn running_tools(&self) -> usize {
        self.mascot_pending_tools
    }

    /// The 1-based turn a tool card arriving right now belongs to. `stats.exchanges` counts
    /// *finished* exchanges, so the running one is the next number.
    pub(crate) fn current_turn(&self) -> u32 {
        self.stats
            .exchanges
            .min(u64::from(u32::MAX - 1))
            .saturating_add(1) as u32
    }

    /// The turn the status rail names: the running one while an exchange is in flight (the same
    /// number its tool cards carry), the last finished one when idle. `turn` alone is not enough:
    /// it goes `Idle` at the first streamed event, while the exchange's tools are still to run.
    pub(crate) fn display_turn(&self) -> u64 {
        if self.exchange_running || self.turn != TurnState::Idle {
            u64::from(self.current_turn())
        } else {
            self.stats.exchanges
        }
    }

    /// Bounded sanitized detail lines for an inline-expanded tool call card (`e` in Chat focus).
    pub(crate) fn expanded_detail_lines(&self, call_number: usize) -> Vec<String> {
        if !self.expanded_calls.contains(&call_number) {
            return Vec::new();
        }
        let Ok(ledger) = self.calls.lock() else {
            return Vec::new();
        };
        let Some(card) = ledger.get(call_number) else {
            return Vec::new();
        };
        let event_text = card.event.text();
        let raw = crate::safe_text::safe_block(&event_text);
        let mut lines: Vec<String> = raw.lines().take(12).map(str::to_string).collect();
        let total = raw.lines().count();
        if total > 12 {
            lines.push(format!("… {} more lines (/show {call_number})", total - 12));
        }
        lines
    }

    /// Toggle inline detail expansion for the focused comb cell (or the most recent tool call card
    /// when no cell is selected).
    pub(crate) fn toggle_latest_call_expanded(&mut self) {
        let target = self.selected_call.or_else(|| {
            self.chat
                .iter()
                .rev()
                .find_map(|m| (m.role == Role::Tool).then_some(m.call_number).flatten())
        });
        if let Some(num) = target {
            if !self.expanded_calls.remove(&num) {
                self.expanded_calls.insert(num);
                self.chat_cues.push(ChatCue::CardExpand(num));
            }
        }
    }

    /// Flip between Quiet/Comb (status-only comb + failures) and Verbose/Code (comb + code ran).
    pub fn toggle_call_verbosity(&mut self) {
        let next = self.verbosity().toggle();
        self.verbosity.store(next.to_u8(), Ordering::SeqCst);
        let label = if next == Verbosity::Verbose {
            "call view: code (verbose)"
        } else {
            "call view: quiet comb"
        };
        self.copy_notice = Some((label.to_string(), Instant::now()));
    }

    /// Step [`App::selected_call`] backward (`delta < 0`) or forward (`delta > 0`) across top-level
    /// tool calls in the transcript.
    pub(crate) fn step_selected_call(&mut self, delta: isize) {
        let mut ordered: Vec<usize> = Vec::new();
        for msg in &self.chat {
            if msg.role == Role::Tool && msg.parent.is_none() {
                if let Some(n) = msg.call_number {
                    if !ordered.contains(&n) {
                        ordered.push(n);
                    }
                }
            }
        }
        if ordered.is_empty() {
            self.selected_call = None;
            return;
        }
        let next = match self
            .selected_call
            .and_then(|cur| ordered.iter().position(|&n| n == cur))
        {
            Some(idx) => {
                let len = ordered.len() as isize;
                let wrapped = (idx as isize + delta).rem_euclid(len) as usize;
                ordered[wrapped]
            }
            None => {
                if delta < 0 {
                    *ordered.last().expect("non-empty")
                } else {
                    ordered[0]
                }
            }
        };
        self.selected_call = Some(next);
        self.chat_cues.push(ChatCue::CardExpand(next));
    }

    fn open_help(&mut self) {
        if !self.help_open {
            self.help_open = true;
            self.ui_cues.push(UiCue::ModalOpen);
        }
    }

    fn open_palette(&mut self) {
        self.palette = Some(super::palette::PaletteState::open());
        self.ui_cues.push(UiCue::ModalOpen);
    }

    pub(super) fn set_focus(&mut self, next: Focus) {
        if self.focus == next {
            return;
        }
        #[cfg(feature = "ghostty")]
        if next == Focus::Output {
            self.output_return = self.focus;
        }
        self.focus = next;
        match next {
            Focus::Input => self.ui_cues.push(UiCue::FocusInput),
            Focus::Panels => self.ui_cues.push(UiCue::FocusDock),
            #[cfg(feature = "ghostty")]
            Focus::Output => {}
            Focus::Chat => {}
        }
    }

    /// Record a sanitized operator interaction with a panel (bounded to 8 recent events).
    pub fn record_ui_event(&mut self, panel: &str, element: &str, kind: &'static str) {
        let ev = UiEvent {
            panel: crate::safe_text::safe_line(panel).into_owned(),
            element: crate::safe_text::safe_line(element).into_owned(),
            kind,
        };
        if self.ui_events.len() >= 8 {
            self.ui_events.pop_front();
        }
        self.ui_events.push_back(ev);
    }

    /// Inspect the currently selected dock panel in chat: record a `UiEvent`, jump to Input focus,
    /// and pre-seed the prompt with a clean, sanitized panel reference if the draft is empty.
    pub fn inspect_active_panel(&mut self) {
        let idx = self.panel_sel.min(self.panels.len().saturating_sub(1));
        let Some(panel) = self.panels.get_at(idx) else {
            return;
        };
        let id = panel.id.clone();
        let summary = panel.spec.summary_noun();
        self.record_ui_event(&id, &summary, "inspect");
        let prompt = format!("About panel \"{id}\" ({summary}): ");
        if self.input.text().is_empty() {
            self.input.insert_str(&prompt);
        }
        self.panels_visible = false;
        self.focus = Focus::Input;
        self.copy_notice = Some((format!("inspecting {id}"), Instant::now()));
    }

    /// Snapshot current operator preferences (theme, zoom, pinned panels, dock order).
    pub fn snapshot_ui_prefs(&mut self) {
        self.ui_prefs.theme = Some(crate::viz::theme::active_theme().name.clone());
        self.ui_prefs.dock_zoom = self.dock_zoom;
        self.ui_prefs.pinned = self.panels.pinned_ids();
        self.ui_prefs.order = self.panels.order_ids();
        self.ui_prefs_dirty = true;
    }

    /// Apply persisted operator layout preferences loaded at session startup.
    pub fn apply_ui_prefs(&mut self, prefs: super::layout_store::UiLayoutPrefs) {
        self.dock_zoom = prefs.dock_zoom;
        self.panels.apply_preferences(&prefs.pinned, &prefs.order);
        self.ui_prefs = prefs;
    }

    /// Execute one action selected in the fuzzy Command Palette.
    pub(crate) fn execute_palette_action(&mut self, action: super::palette::PaletteAction) {
        use super::palette::PaletteAction;
        match action {
            PaletteAction::SwitchTheme(name) => match crate::viz::theme::switch_builtin_theme(name)
            {
                Ok(canonical) => {
                    self.snapshot_ui_prefs();
                    self.copy_notice = Some((format!("theme: {canonical}"), Instant::now()));
                    self.ui_cues.push(UiCue::TurnSettle);
                    self.ui_cues.push(UiCue::FocusInput);
                }
                Err(msg) => self.system_line(msg),
            },
            PaletteAction::ToggleDockZoom => {
                self.dock_zoom = !self.dock_zoom;
                self.snapshot_ui_prefs();
                let mode = if self.dock_zoom { "zoom" } else { "split" };
                self.copy_notice = Some((format!("dock: {mode}"), Instant::now()));
            }
            PaletteAction::ToggleActivePanelPin => {
                if !self.panels.is_empty() {
                    let sel = self.panel_sel.min(self.panels.len().saturating_sub(1));
                    let next = self.panels.toggle_pin_at(sel);
                    self.panel_sel = next;
                    self.snapshot_ui_prefs();
                    if let Some(p) = self.panels.get_at(next) {
                        let verb = if p.pinned { "pinned" } else { "unpinned" };
                        self.copy_notice = Some((format!("{verb} {}", p.id), Instant::now()));
                    }
                }
            }
            PaletteAction::InspectActivePanel => {
                self.inspect_active_panel();
            }
            PaletteAction::RunSlashCommand(cmd) => {
                self.outbox = Some(cmd.to_string());
            }
            PaletteAction::OpenTelemetryPanel => {
                let spec = crate::render_spec::RenderSpec::Telemetry {
                    title: "Session".into(),
                    metrics: vec![
                        "turn".into(),
                        "model".into(),
                        "calls".into(),
                        "tools".into(),
                        "denied".into(),
                        "tokens".into(),
                        "cost".into(),
                        "context".into(),
                        "live".into(),
                        "session_age".into(),
                    ],
                };
                self.panels.upsert("session", spec);
                self.panel_sel = self.panels.len().saturating_sub(1);
                if self.layout_mode == LayoutMode::SinglePane {
                    self.panels_visible = true;
                }
            }
            PaletteAction::OpenCellsDemoPanel => {
                use crate::render_spec::{CanvasLayer, CanvasPass, CanvasSource, RenderSpec};
                let spec = RenderSpec::Canvas {
                    title: "cells · eclipse".into(),
                    cols: 42,
                    rows: 13,
                    seed: 7,
                    time: 0.4,
                    layers: vec![
                        CanvasLayer {
                            source: CanvasSource::Noise {
                                scale: 0.14,
                                octaves: 3,
                                ink: Some("dim".into()),
                            },
                            alpha: 0.35,
                        },
                        CanvasLayer {
                            source: CanvasSource::Radial {
                                cx: 0.5,
                                cy: 0.5,
                                radius: 0.78,
                                ring: false,
                                eclipse: true,
                                ink: Some("info".into()),
                            },
                            alpha: 1.0,
                        },
                    ],
                    passes: vec![
                        CanvasPass::Levels {
                            contrast: 1.25,
                            gamma: 0.9,
                            cutoff: 0.08,
                        },
                        CanvasPass::Style {
                            mode: "braille".into(),
                            ramp: None,
                        },
                        CanvasPass::Edge {
                            threshold: 0.24,
                            ink: Some("accent".into()),
                        },
                    ],
                };
                self.panels.upsert("cells", spec);
                self.panel_sel = self.panels.len().saturating_sub(1);
                if self.layout_mode == LayoutMode::SinglePane {
                    self.panels_visible = true;
                }
            }
            PaletteAction::ClearPanels => {
                self.panels.clear();
                self.panels_visible = false;
                if self.focus == Focus::Panels {
                    self.focus = Focus::Input;
                }
            }
            PaletteAction::CycleVerbosity => {
                self.toggle_call_verbosity();
            }
            PaletteAction::ToggleMouseCapture => {
                self.mouse_capture = !self.mouse_capture;
                self.mouse_capture_dirty = true;
                self.selection = None;
                self.click_tracker = None;
            }
            PaletteAction::ToggleAnimations => {
                self.visual.animations = !self.visual.animations;
                if !self.visual.animations {
                    self.effects = Effects::new();
                    self.chrome_cues.clear();
                    self.chat_cues.clear();
                    self.ui_cues.clear();
                } else {
                    self.ui_cues.push(UiCue::TurnSettle);
                }
                let state = if self.visual.animations { "on" } else { "off" };
                self.copy_notice = Some((format!("motion: {state}"), Instant::now()));
            }
            PaletteAction::YankLastReply => {
                if let Some(text) = self.newest_text() {
                    self.record_yank(text);
                }
            }
            PaletteAction::OpenHelp => self.open_help(),
            PaletteAction::Quit => self.should_quit = true,
        }
    }

    fn set_mascot_mood(&mut self, mood: Mood) {
        if self.mascot_mood != mood {
            self.mascot_mood = mood;
            self.mascot_elapsed = Duration::ZERO;
            self.mascot_visible = false;
        }
    }

    fn start_exchange(&mut self) {
        self.mascot_had_error = false;
        self.mascot_pending_tools = 0;
        self.paused_breaker = None;
        self.turn = TurnState::Streaming;
        self.exchange_running = true;
        self.cancel_requested = false;
        // Clear any prior exchange's bee-raised error so a fresh exchange starts clean.
        if self.status_indicator.as_ref().is_some_and(|s| {
            s.source == crate::status::StatusSource::Bee
                && s.state == crate::status::StatusState::Error
        }) {
            self.status_indicator = None;
        }
        self.set_mascot_mood(Mood::Thinking);
    }

    /// Apply a semantic status update at timestamp `now` (MOON-331).
    ///
    /// - Bee-derived errors win over subsequent agent claims in the same exchange.
    /// - Agent-reported milestones are rate-limited to one mascot celebration per
    ///   [`crate::status::MILESTONE_COOLDOWN`] (10 s); extras still update the static badge.
    /// - No status flashes the whole chat pane: cues target the footer / mascot only.
    pub fn apply_status_at(&mut self, update: crate::status::StatusUpdate, now: Instant) -> bool {
        use crate::status::{StatusSource, StatusState, MILESTONE_COOLDOWN};
        if let Some(current) = &self.status_indicator {
            if !update.overrides(current) {
                return false;
            }
        }
        let state = update.state;
        let source = update.source;
        self.status_indicator = Some(update);

        match state {
            StatusState::Milestone => {
                let within_cooldown = source == StatusSource::Agent
                    && self.last_milestone_at.is_some_and(|prev| {
                        now.saturating_duration_since(prev) < MILESTONE_COOLDOWN
                    });
                if !within_cooldown {
                    if source == StatusSource::Agent {
                        self.last_milestone_at = Some(now);
                    }
                    self.set_mascot_mood(Mood::Finished);
                    if self.visual.animations {
                        self.chrome_cues.push(Chrome::MilestoneCelebrate);
                    }
                }
            }
            StatusState::Success => {
                if self.visual.animations {
                    self.chrome_cues.push(Chrome::StatusSuccess);
                }
            }
            StatusState::Warning => {
                self.set_mascot_mood(Mood::Concerned);
                if self.visual.animations {
                    self.chrome_cues.push(Chrome::StatusWarning);
                }
            }
            StatusState::Error => {
                self.set_mascot_mood(Mood::Concerned);
                if self.visual.animations {
                    self.chrome_cues.push(Chrome::StatusError);
                }
            }
            StatusState::Working => {
                self.set_mascot_mood(Mood::Working);
            }
            StatusState::Info => {}
        }
        true
    }

    fn finish_exchange(&mut self, outcome: crate::repl::ExchangeOutcome) {
        use crate::repl::ExchangeOutcome;
        self.turn = TurnState::Idle;
        self.exchange_running = false;
        self.cancel_requested = false;
        self.mascot_pending_tools = 0;
        #[cfg(all(feature = "ghostty", target_os = "linux"))]
        if let Some(reporter) = &mut self.reporter {
            reporter.blocked = !matches!(&outcome, ExchangeOutcome::Responded);
        }
        let mood = match outcome {
            ExchangeOutcome::ApiError(_)
            | ExchangeOutcome::Terminated(_)
            | ExchangeOutcome::ContextExhausted(_)
            | ExchangeOutcome::Stuck { .. } => Mood::Concerned,
            ExchangeOutcome::Paused { reason, summary } => {
                self.push_line(
                    Role::System,
                    format!(
                        "paused by circuit breaker: {reason}\nrecent activity: {summary}\npress `c` to continue, or type a new instruction."
                    ),
                );
                self.paused_breaker = Some((reason, summary));
                Mood::Waiting
            }
            _ if self.mascot_had_error => Mood::Concerned,
            ExchangeOutcome::Cancelled | ExchangeOutcome::BudgetExhausted => Mood::Waiting,
            ExchangeOutcome::Responded => Mood::Finished,
        };
        self.set_mascot_mood(mood);
        self.ui_cues.push(UiCue::TurnSettle);
    }

    /// Put a consent question on screen.
    pub fn ask_consent(&mut self, lines: Vec<String>) {
        self.consent = Some(ConsentModal {
            lines,
            quiet_since: Instant::now(),
            scroll: 0,
            page: 1,
            shown_in_full: false,
        });
        self.consent_answer = None;
        self.ui_cues.push(UiCue::ModalOpen);
    }

    /// Take the operator's answer, if they gave one since the last call.
    pub fn take_consent_answer(&mut self) -> Option<crate::operator::Decision> {
        self.consent_answer.take()
    }

    /// Take the question off screen unanswered — the operator stopped waiting.
    pub fn close_consent(&mut self) {
        self.consent = None;
    }

    /// Put an `ask_user` modal on screen.
    pub fn ask_question(&mut self, modal: super::question::QuestionModal) {
        self.question = Some(modal);
        self.question_answer = None;
        self.ui_cues.push(UiCue::ModalOpen);
    }

    /// Take the operator's answer to [`App::question`].
    pub fn take_question_answer(&mut self) -> Option<crate::operator::QuestionOutcome> {
        self.question_answer.take()
    }

    /// Close an unanswered `ask_user` modal when the operator stopped waiting.
    pub fn close_question(&mut self) {
        self.question = None;
    }

    /// A line from bee itself in the chat.
    pub fn system_line(&mut self, s: impl Into<String>) {
        self.push_line(Role::System, s);
    }

    /// The same session with the model's id in the header (008 header context).
    pub fn with_model(mut self, id: impl Into<String>) -> Self {
        self.model_id = id.into();
        self
    }

    /// The same session under an explicit visual configuration (009). Kept separate from
    /// [`App::new`] so 008's tests, which have no opinion about motion, stay untouched.
    pub fn with_visual(mut self, visual: VisualConfig) -> Self {
        self.visual = visual;
        self
    }

    /// Share the session's call ledger and verbosity atomic with the slash-command router.
    pub fn with_shared_state(
        mut self,
        calls: Arc<Mutex<CallLedger>>,
        verbosity: Arc<AtomicU8>,
    ) -> Self {
        self.calls = calls;
        self.verbosity = verbosity;
        self
    }

    /// Active presentation verbosity (`/verbose`).
    pub fn verbosity(&self) -> Verbosity {
        Verbosity::from_u8(self.verbosity.load(Ordering::SeqCst))
    }

    /// Stamp the frame clock, setting [`App::dt`] to the time since the previous frame. The first
    /// frame gets a zero delta, so nothing jumps mid-animation on a session that has just started.
    pub fn tick_clock(&mut self, now: Instant) {
        #[cfg(all(feature = "ghostty", target_os = "linux"))]
        self.output.pump();
        self.poll_edits();
        self.dt = match self.last_frame {
            Some(prev) => now.saturating_duration_since(prev),
            None => Duration::ZERO,
        };
        self.last_frame = Some(now);
    }

    /// Whether a full-screen overlay is on screen — the scheduler's countdown state (FR-002).
    pub fn overlay_active(&self) -> bool {
        self.overlay.is_some()
    }

    /// Advance the overlay's state machine, dropping it once its fade-out has finished.
    ///
    /// Called from the event loop before each draw, so a TTL fires on the next frame rather than
    /// waiting for a keypress.
    pub fn advance_overlay(&mut self, now: Instant) {
        if let Some(o) = self.overlay.take() {
            self.overlay = o.advance(now);
        }
    }

    /// Show `spec` full-screen, replacing any overlay already up (FR-020).
    ///
    /// A replacement never stacks and never overlaps: the one on screen begins its fade-out and the
    /// newcomer waits for it to finish.
    pub fn show_overlay(&mut self, spec: RenderSpec, ttl_ms: Option<u32>, now: Instant) {
        let next = Overlay::new(spec, ttl_ms, &self.visual, now);
        match &mut self.overlay {
            Some(current) => current.replace_with(next, now),
            None => self.overlay = Some(next),
        }
    }

    /// Drop every running transition after a resize (008's resize strategy, 009 spec Edge Cases).
    ///
    /// Effects are pinned to the `Rect` they were registered with, and every snapshot was captured
    /// at the old size, so after a resize both describe a screen that no longer exists. Cancelling
    /// them means the next frame draws final content at the new geometry — the alternative, letting
    /// them play on against stale coordinates, paints over the wrong cells.
    pub fn invalidate_effects(&mut self) {
        if let Some(o) = &mut self.overlay {
            o.invalidate(&mut self.effects);
        }
        for panel in self.panels.iter_mut() {
            self.effects.cancel(panel.id.clone());
            panel.fx.prev = None;
            panel.pending = None;
        }
        self.effects.cancel_all_chrome();
        self.chat_cues.clear();
        self.ui_cues.clear();
    }

    /// Take the pending outgoing user message, if any (the loop sends it to the model).
    pub fn take_outbox(&mut self) -> Option<String> {
        self.outbox.take()
    }

    /// Whether a submitted line is waiting to be taken.
    pub fn has_outbox(&self) -> bool {
        self.outbox.is_some()
    }

    /// Take the operator's request to cancel the running turn, if they made one.
    pub fn take_cancel_request(&mut self) -> bool {
        std::mem::take(&mut self.cancel_requested)
    }

    /// Ctrl-C: cancel the running turn, or quit when there is none — or when this is the second
    /// press in quick succession, so a turn that will not die never traps the operator.
    fn interrupt(&mut self) {
        let second = crate::repl::second_interrupt(&mut self.last_interrupt);
        if self.exchange_running && !second {
            self.cancel_requested = true;
        } else {
            self.should_quit = true;
        }
    }

    /// Take the pending yank text, if any (the loop copies it via OSC 52).
    pub fn take_yank(&mut self) -> Option<String> {
        self.yank.take()
    }

    /// Take a pending runtime mouse-capture toggle (`Some(enabled)`), if the operator toggled `m`.
    pub fn take_mouse_capture_change(&mut self) -> Option<bool> {
        if std::mem::take(&mut self.mouse_capture_dirty) {
            Some(self.mouse_capture)
        } else {
            None
        }
    }

    /// Clear an expired footer copy confirmation.
    pub fn prune_copy_notice(&mut self, now: Instant) {
        if self
            .copy_notice
            .as_ref()
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= COPY_NOTICE_TTL)
        {
            self.copy_notice = None;
        }
    }

    /// Time until the active footer copy confirmation expires, if one is visible.
    pub(crate) fn copy_notice_tick(&self) -> Option<Duration> {
        let (_, at) = self.copy_notice.as_ref()?;
        Some(
            COPY_NOTICE_TTL
                .saturating_sub(at.elapsed())
                .max(Duration::from_millis(16)),
        )
    }

    /// Whether the chat viewport is unobscured and eligible for mouse text selection.
    pub fn chat_interactive(&self) -> bool {
        self.pointer_enabled() && !self.overlay_open()
    }

    pub(super) fn pointer_enabled(&self) -> bool {
        self.layout_mode != LayoutMode::TooSmall
            && self.consent.is_none()
            && self.question.is_none()
            && self.palette.is_none()
            && !self.help_open
            && !self.overlay_active()
    }

    fn pointer_target(&self, col: u16, row: u16) -> Option<Focus> {
        if !self.pointer_enabled() {
            return None;
        }
        let target = self.regions.target(col, row)?;
        // A dock sheet may cover both transcript and output on narrow screens.
        if self.overlay_open() && !matches!(target, Focus::Input | Focus::Panels) {
            return None;
        }
        Some(target)
    }

    fn record_yank(&mut self, text: String) {
        self.copy_notice = Some((format_copy_notice(&text), Instant::now()));
        self.yank = Some(text);
    }

    /// Handle left mouse button press at terminal `(col, row)` with an explicit timestamp (unit-testable).
    pub fn mouse_down_at(&mut self, col: u16, row: u16, now: Instant) {
        if self.pointer_enabled() {
            if let Some(review) = self.review.as_mut() {
                review.click(col, row);
                return;
            }
        }
        let target = self.pointer_target(col, row);
        self.divider = match target {
            Some(Focus::Panels)
                if self.layout_mode == LayoutMode::TwoPane && col == self.regions.dock.x =>
            {
                target
            }
            #[cfg(feature = "ghostty")]
            Some(Focus::Output) if row == self.regions.output.y => target,
            _ => None,
        };
        if let Some(focus) = self.divider {
            self.set_focus(focus);
            self.selection = None;
            return;
        }
        if target != Some(Focus::Chat) {
            self.selection = None;
            self.click_tracker = None;
            match target {
                Some(Focus::Panels) => {}
                Some(focus) => {
                    self.set_focus(focus);
                    return;
                }
                None => return,
            }
        }
        // Check dock hitboxes first: clicking a dock panel focuses it and records a `UiEvent`.
        if let Some(hit) = self
            .dock_hits
            .iter()
            .find(|h| {
                col >= h.area.x && col < h.area.right() && row >= h.area.y && row < h.area.bottom()
            })
            .cloned()
        {
            self.selection = None;
            self.click_tracker = None;
            if hit.panel_idx < self.panels.len() {
                let changed = self.focus != Focus::Panels || self.panel_sel != hit.panel_idx;
                self.panel_sel = hit.panel_idx;
                self.focus = Focus::Panels;
                if changed {
                    self.ui_cues.push(UiCue::FocusDock);
                }
                let elem = self
                    .panels
                    .get_at(hit.panel_idx)
                    .map(|p| p.spec.summary_noun())
                    .unwrap_or_else(|| hit.panel_id.clone());
                self.record_ui_event(&hit.panel_id, &elem, "click");
                self.copy_notice =
                    Some((format!("focused {} — press a to ask", hit.panel_id), now));
            }
            return;
        }
        if target == Some(Focus::Panels) {
            self.set_focus(Focus::Panels);
            return;
        }
        // Check Micro-Wax Comb brick hitboxes: single-click peeks that call inline (click again to close).
        if let Some(hit) = self
            .comb_hits
            .iter()
            .find(|h| {
                col >= h.area.x && col < h.area.right() && row >= h.area.y && row < h.area.bottom()
            })
            .cloned()
        {
            self.selection = None;
            self.click_tracker = None;
            if self.open_changes(Some(hit.call_number), None) {
                return;
            }
            if self.selected_call == Some(hit.call_number) {
                self.selected_call = None;
            } else {
                self.selected_call = Some(hit.call_number);
                self.chat_cues.push(ChatCue::CardExpand(hit.call_number));
            }
            return;
        }
        self.set_focus(Focus::Chat);
        let Some(pos) = self.chat_viewport.hit_test(col, row) else {
            self.selection = None;
            self.click_tracker = None;
            return;
        };
        let clicks = ClickTracker::record(&mut self.click_tracker, pos, now);
        match clicks {
            1 => self.selection = Some(ChatSelection::start_char(pos)),
            2 => {
                if let Some(buf) = super::view::chat_row_buffer(self, pos.row) {
                    let (start_col, end_col) =
                        super::selection::word_bounds_in_buffer(&buf, 0, pos.col);
                    self.selection = Some(ChatSelection::start_word(pos.row, start_col, end_col));
                } else {
                    self.selection = Some(ChatSelection::start_char(pos));
                }
            }
            _ => {
                self.selection = Some(ChatSelection::start_line(
                    pos.row,
                    self.chat_viewport.area.width,
                ));
            }
        }
    }

    /// Handle left mouse drag to terminal `(col, row)`.
    pub fn mouse_drag(&mut self, col: u16, row: u16) {
        let Some(sel) = &mut self.selection else {
            return;
        };
        if !sel.dragging {
            return;
        }
        let Some(pos) = self.chat_viewport.clamp_drag(col, row) else {
            return;
        };
        if sel.mode == SelectionMode::Line {
            let max_col = self.chat_viewport.area.width.saturating_sub(1);
            sel.focus = if pos.row >= sel.anchor.row {
                ChatPos::new(pos.row, max_col)
            } else {
                ChatPos::new(pos.row, 0)
            };
        } else {
            sel.focus = pos;
        }
        if sel.focus != sel.anchor {
            sel.active = true;
        }
    }

    /// Handle left mouse release at terminal `(col, row)`: auto-copy active selection via OSC 52,
    /// or clear on a plain click without movement.
    pub fn mouse_up(&mut self, col: u16, row: u16) {
        let Some(mut sel) = self.selection else {
            return;
        };
        if !sel.dragging {
            return;
        }
        sel.dragging = false;
        if sel.mode == SelectionMode::Char {
            if let Some(pos) = self.chat_viewport.clamp_drag(col, row) {
                if pos != sel.anchor {
                    sel.focus = pos;
                    sel.active = true;
                }
            }
        }
        if !sel.active {
            self.selection = None;
            return;
        }
        self.selection = Some(sel);
        let extracted = super::view::extract_selection_text(self, sel);
        if extracted.trim().is_empty() {
            self.selection = None;
        } else {
            self.record_yank(extracted);
        }
    }

    /// Take the pending suspend request (the loop performs the SIGTSTP dance).
    pub fn take_suspend(&mut self) -> bool {
        std::mem::take(&mut self.suspend_requested)
    }

    /// Whether the panel overlay should be drawn over chat: single-pane layouts only, toggled on,
    /// and only when there is something to show (US3 T036).
    pub fn overlay_open(&self) -> bool {
        self.panels_visible && self.layout_mode == LayoutMode::SinglePane && !self.panels.is_empty()
    }

    /// The text of the newest message that carries prose — what `y` yanks. Widgets have no text
    /// form worth putting on a clipboard, so they are skipped.
    fn newest_text(&self) -> Option<String> {
        self.chat.iter().rev().find_map(|m| match &m.body {
            // Markdown yanks as its source, which is the form worth pasting elsewhere.
            super::chat::Body::Text(t) | super::chat::Body::Markdown(t) if !t.trim().is_empty() => {
                Some(t.clone())
            }
            _ => None,
        })
    }

    /// Whether the panel region is on screen and can take focus: a populated column in `TwoPane`,
    /// or the open overlay in `SinglePane`.
    pub fn panels_reachable(&self) -> bool {
        !self.panels.is_empty() && (self.layout_mode == LayoutMode::TwoPane || self.panels_visible)
    }

    fn cycle_focus(&mut self, reverse: bool) {
        self.set_focus(
            self.regions
                .cycle(self.focus, self.panels_reachable(), reverse),
        );
    }

    #[cfg(feature = "ghostty")]
    pub(super) fn close_output(&mut self) {
        self.output.open = false;
        self.regions.output = Default::default();
        if self.focus == Focus::Output {
            let previous = match self.output_return {
                Focus::Panels if !self.panels_reachable() => Focus::Input,
                other => other,
            };
            self.set_focus(previous);
        }
        self.invalidate_effects();
    }

    fn scroll_chat(&mut self, action: Scroll) {
        match action {
            Scroll::Up(n) => self.scroll_up(n as usize),
            Scroll::Down(n) => self.scroll_down(n as usize),
            Scroll::Top => self.scroll_to_top(),
            Scroll::Bottom => self.scroll_to_bottom(),
        }
    }

    fn wheel(&mut self, col: u16, row: u16, delta: i16) {
        if delta == 0 {
            return;
        }
        if self.pointer_enabled() {
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            if self.review.as_ref().is_some_and(|r| r.tests)
                && self.regions.target(col, row) == Some(Focus::Output)
            {
                self.output.scroll(if delta < 0 {
                    Scroll::Up(delta.unsigned_abs())
                } else {
                    Scroll::Down(delta as u16)
                });
                return;
            }
            if let Some(review) = self.review.as_mut() {
                review.wheel(col, row, delta);
                return;
            }
        }
        let action = if delta < 0 {
            Scroll::Up(delta.unsigned_abs())
        } else {
            Scroll::Down(delta as u16)
        };
        match self.pointer_target(col, row) {
            Some(Focus::Chat) => self.scroll_chat(action),
            Some(Focus::Panels) => self.step_panel(delta > 0),
            #[cfg(feature = "ghostty")]
            Some(Focus::Output) => self.output.scroll(action),
            _ => {}
        }
    }

    fn step_panel(&mut self, forward: bool) {
        let last = self.panels.len().saturating_sub(1);
        let next = if forward {
            self.panel_sel.saturating_add(1)
        } else {
            self.panel_sel.saturating_sub(1)
        }
        .min(last);
        if next != self.panel_sel {
            self.panel_sel = next;
            self.ui_cues.push(UiCue::FocusDock);
        }
    }

    fn push_line(&mut self, role: Role, s: impl Into<String>) {
        self.chat.push(ChatMessage::text(role, s));
        self.autoscroll();
    }

    fn autoscroll(&mut self) {
        if self.follow_tail {
            self.scroll = 0;
        }
    }

    fn scroll_up(&mut self, n: usize) {
        self.scroll = self.scroll.saturating_add(n);
        self.follow_tail = false;
    }

    fn scroll_down(&mut self, n: usize) {
        self.scroll = self.scroll.saturating_sub(n);
        if self.scroll == 0 {
            self.follow_tail = true;
        }
    }

    fn scroll_to_top(&mut self) {
        self.scroll = usize::MAX; // the view clamps to the real maximum
        self.follow_tail = false;
    }

    fn scroll_to_bottom(&mut self) {
        self.scroll = 0;
        self.follow_tail = true;
    }

    fn submit(&mut self) {
        if let Some(text) = self.input.take() {
            self.chat.push(ChatMessage::text(Role::User, text.clone()));
            self.outbox = Some(text);
            self.scroll_to_bottom();
            // Submitting does not dismiss the overlay (US3 §6) — it arms the dismissal, so the
            // model's reply is what ends it (FR-019).
            if let Some(o) = &mut self.overlay {
                o.mark_superseded();
            }
        }
    }
}

/// The reducer: apply one [`Message`] to the model. Pure and total.
pub fn update(app: &mut App, msg: Message) {
    if let Some(private) = &mut app.private {
        // Do not route input to invisible controls, clipboard, history recall or shell panes.
        match msg {
            Message::ExchangeStarted => private.status = "Working…",
            Message::ExchangeFinished(ref outcome) => private.finish(outcome),
            Message::Key(key) => {
                if key.modifiers.contains(KeyModifiers::CONTROL) {
                    match key.code {
                        KeyCode::Char('c') => return app.interrupt(),
                        KeyCode::Char('p' | 'n') => return,
                        _ => {}
                    }
                }
                if key.code == KeyCode::Enter && app.input.text().trim_start().starts_with('/') {
                    let text = app.input.text();
                    app.should_quit = matches!(text.trim(), "/quit" | "/exit");
                    app.input.clear();
                    if !app.should_quit {
                        private.status = "Commands disabled";
                    }
                    return;
                }
                return handle_input_key(app, key);
            }
            Message::Paste(s) => return app.input.insert_str(&s),
            Message::MouseDown(..)
            | Message::MouseDrag(..)
            | Message::MouseUp(..)
            | Message::Wheel { .. }
            | Message::Suspend => return,
            _ => {}
        }
    }
    match msg {
        Message::Quit => app.should_quit = true,
        Message::ExchangeStarted => app.start_exchange(),
        Message::ExchangeStats(delta) => app.stats.absorb(*delta),
        Message::ExchangeFinished(outcome) => {
            app.finish_exchange(outcome);
            // A snapshot pair is recorded only after a turn finishes.
            if app.review.as_ref().is_some_and(|review| review.session) {
                app.open_changes(None, None);
            }
        }
        Message::Resize(cols, rows) => {
            app.divider = None;
            app.regions = Regions::default();
            app.dock_hits.clear();
            app.comb_hits.clear();
            app.size = (cols, rows);
            app.layout_mode = LayoutMode::from_size(cols, rows);
            app.selection = None;
            app.click_tracker = None;
            app.invalidate_effects();
        }
        Message::Paste(s) => {
            if app.pointer_enabled() && app.review.as_mut().is_some_and(|r| r.paste(&s)) {
                return;
            }
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            if app.focus == Focus::Output && app.review.is_none() && app.chat_interactive() {
                if let Some(tab) = app.output.active() {
                    tab.paste(&s);
                    return;
                }
            }
            if let Some(modal) = &mut app.question {
                modal.insert_str(&s);
            } else if app.review.is_none()
                && app.focus == Focus::Input
                && app.consent.is_none()
                && !app.help_open
                && app.palette.is_none()
            {
                app.input.insert_str(&s);
            }
        }
        // Scrolling is focus-independent (010): the wheel and PgUp/PgDn move the chat flow whether
        // the operator is typing or reading, because neither is a text-editing gesture.
        Message::ScrollUp(n) => app.scroll_up(n as usize),
        Message::ScrollDown(n) => app.scroll_down(n as usize),
        Message::Wheel { col, row, delta } => app.wheel(col, row, delta),
        Message::MouseDown(col, row) => app.mouse_down_at(col, row, Instant::now()),
        Message::MouseDrag(col, _row) | Message::MouseUp(col, _row) if app.divider.is_some() => {
            if app.chat_interactive() && app.review.is_none() {
                match app.divider {
                    Some(Focus::Panels) => {
                        app.ui_prefs.dock_width = Some(app.size.0.saturating_sub(col).max(20).min(
                            crate::visual_gate::panel_width_cap(app.visual.level, app.size.0),
                        ))
                    }
                    #[cfg(feature = "ghostty")]
                    Some(Focus::Output) => {
                        app.ui_prefs.output_height = Some(
                            app.regions
                                .output
                                .bottom()
                                .saturating_sub(_row.max(app.regions.chat.y + 1))
                                .max(3),
                        )
                    }
                    _ => {}
                }
                if matches!(msg, Message::MouseUp(..)) {
                    app.divider = None;
                    app.snapshot_ui_prefs();
                }
            } else {
                app.divider = None;
            }
        }
        Message::MouseDrag(_, _) | Message::MouseUp(_, _) if !app.chat_interactive() => {
            app.selection = None;
            app.click_tracker = None;
        }
        Message::MouseDrag(col, row) => app.mouse_drag(col, row),
        Message::MouseUp(col, row) => app.mouse_up(col, row),
        Message::Tick => {
            if app.running_tools() > 0 && app.visual.animations {
                app.comb_tick = app.comb_tick.wrapping_add(1);
            }
        }
        Message::Suspend | Message::Resume => {}
        Message::Key(key) => handle_key(app, key),
        Message::Session(ev) => handle_session(app, *ev),
    }
}

fn handle_key(app: &mut App, key: KeyEvent) {
    // A consent question outranks everything: `y` grants, `n`, Esc or Ctrl-C refuses, and every
    // other key is swallowed, so the input buffer is left as it was. Ctrl-C answers the question
    // and nothing more: quitting takes a press of its own.
    //
    // `y` grants only a request the operator can have read: drawn through to its last row, in a
    // layout that draws modals at all, and not within `CONSENT_ARMING` of the modal appearing or
    // of a stray key — the tail of whatever they were typing when it took the keyboard.
    let can_draw_modal = app.layout_mode != LayoutMode::TooSmall;
    if let Some(modal) = app.consent.as_mut() {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let now = Instant::now();
        let answer = match key.code {
            KeyCode::Char('c') if ctrl => Some(crate::operator::Decision::Denied),
            KeyCode::Char('y' | 'Y') if !ctrl => (can_draw_modal && modal.grantable(now))
                .then_some(crate::operator::Decision::Granted),
            KeyCode::Char('n' | 'N') if !ctrl => Some(crate::operator::Decision::Denied),
            KeyCode::Esc => Some(crate::operator::Decision::Denied),
            KeyCode::Down => {
                modal.scroll = modal.scroll.saturating_add(1);
                None
            }
            KeyCode::Up => {
                modal.scroll = modal.scroll.saturating_sub(1);
                None
            }
            KeyCode::PageDown => {
                modal.scroll = modal.scroll.saturating_add(modal.page.max(1));
                None
            }
            KeyCode::PageUp => {
                modal.scroll = modal.scroll.saturating_sub(modal.page.max(1));
                None
            }
            // A modifier on its own is how Shift-`Y` starts, not something being typed.
            KeyCode::Modifier(_) => None,
            _ => {
                modal.quiet_since = now;
                None
            }
        };
        if let Some(a) = answer {
            app.consent = None;
            app.consent_answer = Some(a);
        }
        return;
    }
    if let Some(modal) = &mut app.question {
        if let Some(outcome) = modal.handle_key(key) {
            app.question = None;
            app.question_answer = Some(outcome);
        }
        return;
    }
    if app.pointer_enabled() && app.review_input(key) {
        return;
    }
    if app.review.as_ref().is_some_and(|r| r.approving()) {
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('q'))
            || key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
        {
            app.review = None;
        } else if app.pointer_enabled() {
            let Some(review) = app.review.as_mut() else {
                return;
            };
            if key.code == KeyCode::Char('y')
                && key.modifiers == KeyModifiers::CONTROL
                && review.approve()
            {
                app.review = None;
            } else {
                review.key(key.code)
            }
        }
        return;
    }
    // The help overlay swallows input; `?` or Esc closes it.
    if app.help_open {
        if matches!(key.code, KeyCode::Char('?') | KeyCode::Esc) {
            app.help_open = false;
        }
        return;
    }
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    if app.review.is_none() && app.chat_interactive() {
        match key.code {
            KeyCode::F(12) => {
                app.open_palette();
                return;
            }
            KeyCode::F(6) => {
                if app.exchange_running {
                    app.system_line("Start a shell between turns");
                } else {
                    app.output.requested = true;
                }
                return;
            }
            KeyCode::F(7) if app.output.open => {
                app.output.cycle();
                app.set_focus(Focus::Output);
                return;
            }
            KeyCode::F(8) if app.focus == Focus::Output => {
                app.output.close();
                return;
            }
            KeyCode::F(4 | 5) => {}
            _ if app.focus == Focus::Output => {
                if let Some(tab) = app.output.active() {
                    tab.key(key);
                    return;
                }
            }
            _ => {}
        }
    }
    // The fuzzy command palette modal swallows keys while open.
    if let Some(mut pal) = app.palette.take() {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let matches_len = pal.matches().len();
        match key.code {
            KeyCode::Esc => return,
            KeyCode::Char('c') if ctrl => return,
            KeyCode::Enter => {
                if let Some(action) = pal.chosen() {
                    app.execute_palette_action(action);
                }
                return;
            }
            KeyCode::Up => pal.move_up(matches_len),
            KeyCode::Down => pal.move_down(matches_len),
            KeyCode::Char('p') if ctrl => pal.move_up(matches_len),
            KeyCode::Char('n') if ctrl => pal.move_down(matches_len),
            KeyCode::Backspace => pal.backspace(),
            KeyCode::Char(c) if !ctrl => pal.push_char(c),
            _ => {}
        }
        app.palette = Some(pal);
        return;
    }
    // Review is read-only. Consent and questions above it retain priority.
    if !app.overlay_active()
        && !(key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'z' | 'd')))
    {
        if let Some(review) = app.review.as_mut() {
            match key.code {
                KeyCode::F(5) | KeyCode::Esc | KeyCode::Char('q') => app.review = None,
                code => review.key(code),
            }
            return;
        }
        if key.code == KeyCode::F(5) && app.chat_interactive() {
            app.open_changes(None, None);
            return;
        }
    }
    // An overlay is the most intrusive thing on screen, so Esc reaches it before focus dispatch —
    // the operator escapes a takeover from either focus, with one key, always (FR-016). It sits
    // *below* the help swallow (help is the more modal surface) and *above* the reserved Ctrl keys,
    // which keep their terminal meaning regardless.
    //
    // `q` is deliberately not bound: it keeps meaning quit in chat focus, so no key's
    // destructiveness depends on whether an overlay happens to be showing (research R6).
    if key.code == KeyCode::Esc {
        if let Some(o) = &mut app.overlay {
            o.dismiss(Instant::now());
            // Return before focus dispatch, so typed input survives the dismiss. A second Esc then
            // clears it as usual (US3 §2).
            return;
        }
        if app.selection.is_some() {
            app.selection = None;
            return;
        }
    }
    // One-key continue after a circuit-breaker pause (MOON-334): pressing `c` with an empty input
    // resumes immediately without forcing the user to type "continue".
    if app.paused_breaker.is_some()
        && app.input.text().is_empty()
        && !app.exchange_running
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        app.paused_breaker = None;
        app.outbox = Some("Continue from where you paused.".to_string());
        return;
    }
    // Reserved keys keep their terminal meaning in every focus (FR-017, contracts/keybindings.md).
    // Raw mode delivers them as key events rather than signals, so we re-create the semantics.
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            // SIGINT → cancel the running turn; with none running, or pressed twice, a clean quit
            // (the loop restores on the way out).
            KeyCode::Char('c') => {
                app.interrupt();
                return;
            }
            // SIGTSTP → suspend; the loop leaves the alt-screen, re-raises, and redraws on resume.
            KeyCode::Char('z') => {
                app.suspend_requested = true;
                return;
            }
            // EOF quits, but only outside the input line (where it would eat a keystroke).
            KeyCode::Char('d') if app.focus != Focus::Input => {
                app.should_quit = true;
                return;
            }
            // Ctrl+K opens the Command Palette outside input (or when input is empty, preserving
            // Emacs kill-to-line-end when the operator is editing a line).
            KeyCode::Char('k') if app.focus != Focus::Input || app.input.text().is_empty() => {
                app.open_palette();
                return;
            }
            // Ctrl+O toggles call view between Quiet (Micro-Wax comb + status) and Code (code ran)
            // from any focus so the operator can inspect or fold code mid-turn without switching panes.
            KeyCode::Char('o') => {
                app.toggle_call_verbosity();
                return;
            }
            _ => {}
        }
    }
    #[cfg(feature = "ghostty")]
    if key.code == KeyCode::F(4) && app.chat_interactive() {
        if app.output.open {
            app.close_output();
        } else {
            app.selection = None;
            app.output.open = true;
            app.set_focus(Focus::Output);
            app.invalidate_effects();
        }
        return;
    }
    if matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
        app.cycle_focus(
            key.code == KeyCode::BackTab || key.modifiers.contains(KeyModifiers::SHIFT),
        );
        return;
    }
    // Panels focus with no panels left (pruned, cleared, TTL'd) falls back to input rather than
    // routing keys at a region that isn't there.
    if app.focus == Focus::Panels && !app.panels_reachable() {
        app.focus = Focus::Input;
    }
    match app.focus {
        Focus::Input => handle_input_key(app, key),
        Focus::Chat => handle_chat_key(app, key),
        Focus::Panels => handle_panels_key(app, key),
        #[cfg(feature = "ghostty")]
        Focus::Output => match key.code {
            KeyCode::Esc => app.close_output(),
            KeyCode::Char('i') => app.set_focus(Focus::Input),
            KeyCode::Char('?') => app.open_help(),
            code => {
                if let Some(action) = Scroll::from_key(code) {
                    app.output.scroll(action)
                }
            }
        },
    }
}

/// Keys while the panel dock (or overlay) has focus: tab selection, zoom, collapse, close.
fn handle_panels_key(app: &mut App, key: KeyEvent) {
    let len = app.panels.len();
    app.panel_sel = app.panel_sel.min(len.saturating_sub(1));
    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.open_help(),
        KeyCode::Char(':') => app.open_palette(),
        KeyCode::Up | KeyCode::Left | KeyCode::Char('k') | KeyCode::Char('h') => {
            app.step_panel(false);
        }
        KeyCode::Down | KeyCode::Right | KeyCode::Char('j') | KeyCode::Char('l') => {
            app.step_panel(true)
        }
        KeyCode::Char(c @ '1'..='9') => {
            let target = (c as usize) - ('1' as usize);
            if target < len && target != app.panel_sel {
                app.panel_sel = target;
                app.ui_cues.push(UiCue::FocusDock);
            }
        }
        KeyCode::Char('z') => {
            app.dock_zoom = !app.dock_zoom;
            app.snapshot_ui_prefs();
        }
        KeyCode::Char('P') => {
            let next = app.panels.toggle_pin_at(app.panel_sel);
            app.panel_sel = next;
            app.snapshot_ui_prefs();
            if let Some(p) = app.panels.get_at(next) {
                let verb = if p.pinned { "pinned" } else { "unpinned" };
                app.copy_notice = Some((format!("{verb} {}", p.id), Instant::now()));
            }
        }
        KeyCode::Char('[') | KeyCode::Char('<') => {
            app.panel_sel = app.panels.move_left_at(app.panel_sel);
            app.snapshot_ui_prefs();
        }
        KeyCode::Char(']') | KeyCode::Char('>') => {
            app.panel_sel = app.panels.move_right_at(app.panel_sel);
            app.snapshot_ui_prefs();
        }
        KeyCode::Char('a') => app.inspect_active_panel(),
        // Collapse is operator state: it survives the agent's upserts, so a panel the operator
        // folded away stays folded no matter how often its content refreshes.
        KeyCode::Char(' ') | KeyCode::Enter => app.panels.toggle_collapse_at(app.panel_sel),
        KeyCode::Char('x') => {
            app.panels.remove_at(app.panel_sel);
            if app.panels.is_empty() {
                // The region just vanished from under the focus.
                app.panels_visible = false;
                app.focus = Focus::Input;
            } else {
                app.panel_sel = app.panel_sel.min(app.panels.len() - 1);
            }
        }
        KeyCode::Char('i') => app.set_focus(Focus::Input),
        // Esc (or `p` where the overlay is what put panels on screen) leaves the region entirely.
        KeyCode::Char('p') | KeyCode::Esc => {
            app.panels_visible = false;
            app.set_focus(Focus::Input);
        }
        _ => {}
    }
}

fn handle_input_key(app: &mut App, key: KeyEvent) {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let soft_newline = key.modifiers.contains(KeyModifiers::SHIFT) || alt;
    match key.code {
        KeyCode::Enter if soft_newline => app.input.newline(),
        KeyCode::Enter => app.submit(),
        KeyCode::Char('j') if ctrl => app.input.newline(),
        KeyCode::Char('a') if ctrl => app.input.line_home(),
        KeyCode::Char('e') if ctrl => app.input.line_end(),
        KeyCode::Char('u') if ctrl => app.input.kill_to_line_start(),
        KeyCode::Char('k') if ctrl => app.input.kill_to_line_end(),
        KeyCode::Char('w') if ctrl => app.input.delete_word_back(),
        KeyCode::Char('b') if alt && !ctrl => app.input.word_left(),
        KeyCode::Char('f') if alt && !ctrl => app.input.word_right(),
        // Input history moved off the arrows (010). ↑/↓ now move within a soft-wrapped buffer when
        // there is a line to move to — which was previously impossible — and scroll the conversation
        // otherwise, so a single-line input always scrolls. Recall lives on the readline binding.
        KeyCode::Char('p') if ctrl => app.input.history_prev(),
        KeyCode::Char('n') if ctrl => app.input.history_next(),
        KeyCode::Char(c) if !ctrl && !alt => app.input.insert_char(c),
        KeyCode::Backspace if alt => app.input.delete_word_back(),
        KeyCode::Backspace => app.input.backspace(),
        KeyCode::Delete => app.input.delete(),
        KeyCode::Left if ctrl || alt => app.input.word_left(),
        KeyCode::Right if ctrl || alt => app.input.word_right(),
        KeyCode::Left => app.input.left(),
        KeyCode::Right => app.input.right(),
        KeyCode::Home => app.input.home(),
        KeyCode::End => app.input.end(),
        KeyCode::Up => {
            if !app.input.cursor_up() {
                app.scroll_up(1);
            }
        }
        KeyCode::Down => {
            if !app.input.cursor_down() {
                app.scroll_down(1);
            }
        }
        KeyCode::PageUp => app.scroll_up(10),
        KeyCode::PageDown => app.scroll_down(10),
        // Esc clears what is typed; with nothing typed it cancels the running turn.
        KeyCode::Esc if app.input.text().is_empty() && app.exchange_running => {
            app.cancel_requested = true
        }
        KeyCode::Esc => app.input.clear(),
        _ => {}
    }
}

fn handle_chat_key(app: &mut App, key: KeyEvent) {
    let was_g_pending = app.pending_g;
    app.pending_g = false;
    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.open_help(),
        KeyCode::Char(':') => app.open_palette(),
        KeyCode::Char('e') => app.toggle_latest_call_expanded(),
        KeyCode::Char('v') => app.toggle_call_verbosity(),
        KeyCode::Left | KeyCode::Char('h') => app.step_selected_call(-1),
        KeyCode::Right | KeyCode::Char('l') => app.step_selected_call(1),
        // Toggle the panel overlay (single-pane layouts, US3 T036). Bound in chat focus so `p` stays
        // an ordinary character while typing — the contract's "any" context, minus the input line.
        // Opening it moves focus to the panels: the overlay is what the operator just asked to
        // drive, so j/k/Space/x act immediately without requiring a Tab first.
        KeyCode::Char('p') => {
            app.panels_visible = !app.panels_visible;
            if app.overlay_open() {
                app.ui_cues.push(UiCue::SheetOpen);
            }
            if app.panels_reachable() && app.panels_visible {
                app.set_focus(Focus::Panels);
            }
        }
        // Yank the active chat selection if one exists, otherwise the newest prose message (OSC 52).
        KeyCode::Char('y') => {
            if let Some(sel) = app.selection.filter(|s| s.active) {
                let text = super::view::extract_selection_text(app, sel);
                if !text.trim().is_empty() {
                    app.record_yank(text);
                }
            } else if let Some(text) = app.newest_text() {
                app.record_yank(text);
            }
        }
        // Toggle terminal mouse capture off/on so native terminal drag-to-select is always an
        // accessible escape hatch alongside in-app selection and Shift+drag.
        KeyCode::Char('m') => {
            app.mouse_capture = !app.mouse_capture;
            app.mouse_capture_dirty = true;
            app.selection = None;
            app.click_tracker = None;
        }
        // Esc closes the overlay first, then clears a comb peek, then cancels an in-flight turn.
        KeyCode::Esc if app.panels_visible => app.panels_visible = false,
        KeyCode::Esc if app.selected_call.is_some() => app.selected_call = None,
        KeyCode::Esc if app.exchange_running => app.cancel_requested = true,
        KeyCode::Char('i') | KeyCode::Enter => app.set_focus(Focus::Input),
        KeyCode::Char('g') => {
            if was_g_pending {
                app.scroll_to_top();
            } else {
                app.pending_g = true;
            }
        }
        code => {
            if let Some(action) = Scroll::from_key(code) {
                app.scroll_chat(action);
            }
        }
    }
}

/// The TUI's trust boundary for text.
///
/// ratatui stores each grapheme as a cell symbol and flushes it to the terminal, so an ESC that
/// reaches the chat model reaches the terminal's parser too — the alternate screen is no shield.
/// Sanitizing here, where session events become chat messages, is the one choke point every
/// untrusted string passes through; styling and markdown rendering happen downstream, on clean text.
fn handle_session(app: &mut App, ev: SessionEvent) {
    use crate::safe_text::{safe_block, safe_line};

    // Every session event is data arriving; the header's working indicator phases off this count.
    app.activity = app.activity.wrapping_add(1);
    match ev {
        SessionEvent::AssistantDelta(s) => {
            if app.mascot_pending_tools == 0 {
                app.set_mascot_mood(Mood::Thinking);
            }
            let s = safe_block(&s).into_owned();
            // FR-019: the model's reply to a message the operator sent *since* the overlay appeared
            // dismisses it — the conversation has moved past what the overlay was showing. Prose
            // from the same turn that created it does not: an overlay is usually rendered by a tool
            // call whose explanation is still being written, and dismissing on that would make every
            // takeover vanish the instant the model finished describing it.
            if let Some(o) = &mut app.overlay {
                if o.superseded() {
                    o.dismiss(Instant::now());
                }
            }
            // Append to the currently-open assistant message, or start a new one.
            if let Some(last) = app.chat.last_mut() {
                if last.is_open_assistant() {
                    last.push_str(&s);
                    app.autoscroll();
                    return;
                }
            }
            app.chat.push(ChatMessage::text(Role::Assistant, s));
            app.turn = TurnState::Streaming;
            app.autoscroll();
        }
        // The prose block is finished: close it so the view renders it as markdown, and so the next
        // delta starts a fresh message rather than appending to a message the model has moved past.
        SessionEvent::AssistantEnd => {
            if let Some(last) = app.chat.last_mut() {
                if last.is_open_assistant() {
                    last.mark_done();
                }
            }
        }
        // A grouped call (023): rows are keyed by their presentation identity, so a completion or
        // a replay updates its compact card in place and a nested call sits under its enclosing
        // script. Full detail stays behind `/show <n>`.
        SessionEvent::ToolPresentation(event) => {
            let turn = app.current_turn();
            match &event.outcome {
                CallOutcome::Running => {
                    app.mascot_pending_tools = app.mascot_pending_tools.saturating_add(1);
                    app.set_mascot_mood(Mood::Working);
                }
                outcome => {
                    app.mascot_pending_tools = app.mascot_pending_tools.saturating_sub(1);
                    let failed = match outcome {
                        CallOutcome::Completed { result, audit } => {
                            result.is_error || audit.iter().any(|e| e.decision == "denied")
                        }
                        _ => true,
                    };
                    app.mascot_had_error |= failed;
                    app.set_mascot_mood(if failed {
                        Mood::Concerned
                    } else if app.mascot_pending_tools > 0 {
                        Mood::Working
                    } else {
                        Mood::Thinking
                    });
                }
            }
            let number = app
                .calls
                .lock()
                .expect("call ledger")
                .record_event(event.clone(), None);
            let card_lines = render_call_card(number, &event, None, Verbosity::Normal);
            let mut body_cards = Vec::new();
            let mut denial_parts = Vec::new();
            for line in card_lines {
                if line.kind == CardLineKind::Denial {
                    denial_parts.push(line.text);
                } else {
                    body_cards.push(line);
                }
            }
            let id = &event.context.invocation;
            if let Some(parent) = &event.context.parent {
                if !app
                    .chat
                    .iter()
                    .any(|row| row.invocation.as_ref() == Some(parent))
                {
                    let mut row =
                        ChatMessage::call_card(vec![crate::repl::presentation::CardLine {
                            kind: CardLineKind::Running,
                            text: format!(
                                "{} codemode {} [running]",
                                crate::viz::glyph::ARROW,
                                safe_line(&parent.call)
                            ),
                        }]);
                    row.invocation = Some(parent.clone());
                    row.turn = Some(turn);
                    app.chat.push(row);
                }
            }
            if !body_cards.is_empty() {
                let mut row = ChatMessage::call_card(body_cards);
                row.invocation = Some(id.clone());
                row.parent = event.context.parent.clone();
                row.call_number = Some(number);
                row.turn = Some(turn);
                row.tool_name = Some(event.call.name.clone());
                if let Some(index) = app
                    .chat
                    .iter()
                    .position(|row| row.invocation.as_ref() == Some(id))
                {
                    app.chat[index] = row;
                } else if let Some(parent) = &event.context.parent {
                    let index = app
                        .chat
                        .iter()
                        .rposition(|row| {
                            row.invocation.as_ref() == Some(parent)
                                || row.parent.as_ref() == Some(parent)
                        })
                        .map_or(app.chat.len(), |i| i + 1);
                    app.chat.insert(index, row);
                } else {
                    app.chat.push(row);
                }
            }
            // Kernel denials stand out in Alert role even on grouped/codemode results (Principle 2).
            for denial in denial_parts {
                let already = app.chat.iter().any(|m| {
                    m.role == Role::Alert
                        && m.call_number == Some(number)
                        && matches!(&m.body, super::chat::Body::Text(t) if t == &denial)
                });
                if !already {
                    let mut alert = ChatMessage::text(Role::Alert, denial);
                    alert.call_number = Some(number);
                    alert.turn = Some(turn);
                    app.chat.push(alert);
                }
            }
            app.autoscroll();
        }
        SessionEvent::ToolCall { name, arguments } => {
            let turn = app.current_turn();
            app.stats.tool_calls = app.stats.tool_calls.saturating_add(1);
            app.mascot_pending_tools = app.mascot_pending_tools.saturating_add(1);
            app.set_mascot_mood(Mood::Working);
            let (number, invocation) = app
                .calls
                .lock()
                .expect("call ledger")
                .begin_plain(&name, &arguments);
            app.pending_tool_calls.push_back((
                invocation.clone(),
                name.clone(),
                arguments.clone(),
                Instant::now(),
            ));
            let event = CallEvent {
                context: CallContext {
                    invocation,
                    parent: None,
                    replay: false,
                    depth: 0,
                },
                call: crate::provider::ToolCall {
                    id: format!("call-{number}"),
                    name,
                    arguments,
                    signature: None,
                },
                outcome: CallOutcome::Running,
            };
            let card_lines = render_call_card(number, &event, None, Verbosity::Normal);
            if !card_lines.is_empty() {
                let first_in_turn = !app.chat.iter().any(|m| m.turn == Some(turn));
                let mut row = ChatMessage::call_card(card_lines);
                row.call_number = Some(number);
                row.turn = Some(turn);
                row.tool_name = Some(event.call.name);
                app.chat.push(row);
                if first_in_turn {
                    app.chat_cues.push(ChatCue::TurnOpen(turn));
                }
                app.autoscroll();
            }
        }
        SessionEvent::ToolOutput { name, stderr, line } => {
            // Child output is untrusted: defang it before it becomes a card line.
            let clean = safe_line(&line);
            #[cfg(feature = "ghostty")]
            app.output.push(&name, stderr, &clean);
            let clean = clean.trim_end();
            if clean.is_empty() || app.verbosity() == Verbosity::Quiet {
                return;
            }
            let Some(row) = app.chat.iter_mut().rev().find(|r| {
                r.role == Role::Tool
                    && r.tool_name.as_deref() == Some(name.as_str())
                    && r.card_lines
                        .first()
                        .is_some_and(|l| l.kind == CardLineKind::Running)
            }) else {
                return;
            };
            // A running card carries no preview of its own, so every `Preview` line is tail.
            let mut tail: Vec<CardLine> = row
                .card_lines
                .iter()
                .filter(|l| l.kind == CardLineKind::Preview)
                .cloned()
                .collect();
            let shown: String = clean.chars().take(LIVE_TAIL_COLS).collect();
            tail.push(CardLine {
                kind: CardLineKind::Preview,
                text: if stderr {
                    format!("    [stderr] {shown}")
                } else {
                    format!("    {shown}")
                },
            });
            let keep = tail.len().saturating_sub(LIVE_TAIL_LINES);
            let mut lines: Vec<CardLine> = row
                .card_lines
                .iter()
                .filter(|l| l.kind != CardLineKind::Preview)
                .cloned()
                .collect();
            lines.extend(tail.into_iter().skip(keep));
            let mut updated = ChatMessage::call_card(lines);
            updated.call_number = row.call_number;
            updated.turn = row.turn;
            updated.tool_name = row.tool_name.take();
            updated.invocation = row.invocation.take();
            updated.parent = row.parent.take();
            *row = updated;
            app.autoscroll();
        }
        SessionEvent::ToolResult { result, audit } => {
            let turn = app.current_turn();
            app.mascot_pending_tools = app.mascot_pending_tools.saturating_sub(1);
            let denied = audit.iter().any(|event| event.decision == "denied");
            if denied {
                app.stats.denials = app.stats.denials.saturating_add(1);
            }
            let is_error = result.is_error;
            let terminal = result.terminal;
            let failed = is_error || denied;
            app.mascot_had_error |= failed;
            app.set_mascot_mood(if failed {
                Mood::Concerned
            } else if app.mascot_pending_tools > 0 {
                Mood::Working
            } else {
                Mood::Thinking
            });
            let pending = app.pending_tool_calls.pop_front();
            let (inv, name, args, dur) = match pending {
                Some((inv, name, args, started)) => {
                    (Some(inv), name, args, Some(started.elapsed()))
                }
                None => (None, String::new(), serde_json::Value::Null, None),
            };
            let (number, event) = app
                .calls
                .lock()
                .expect("call ledger")
                .finish_plain(inv, &name, &args, *result, audit, dur);
            let card_lines = render_call_card(number, &event, dur, Verbosity::Normal);
            let mut body_cards = Vec::new();
            let mut denial_parts = Vec::new();
            for line in card_lines {
                if line.kind == CardLineKind::Denial {
                    denial_parts.push(line.text);
                } else {
                    body_cards.push(line);
                }
            }
            if !body_cards.is_empty() {
                let first_in_turn = !app.chat.iter().any(|m| m.turn == Some(turn));
                let mut row = ChatMessage::call_card(body_cards);
                row.call_number = Some(number);
                row.turn = Some(turn);
                if !name.is_empty() {
                    row.tool_name = Some(name.clone());
                }
                if let Some(index) = app
                    .chat
                    .iter()
                    .rposition(|r| r.role == Role::Tool && r.call_number == Some(number))
                {
                    app.chat[index] = row;
                } else {
                    app.chat.push(row);
                    if first_in_turn {
                        app.chat_cues.push(ChatCue::TurnOpen(turn));
                    }
                }
                let outcome = if denied {
                    CardOutcome::Denied
                } else if is_error {
                    CardOutcome::Error
                } else {
                    CardOutcome::Ok
                };
                app.chat_cues.push(ChatCue::CardLand {
                    call_number: number,
                    outcome,
                });
            }
            // A kernel denial stands out whatever the result's own mark says: a call can exit 0
            // having been refused something. The target is a string the model chose.
            for denial in denial_parts {
                let mut alert = ChatMessage::text(Role::Alert, denial);
                alert.call_number = Some(number);
                alert.turn = Some(turn);
                app.chat.push(alert);
            }
            app.autoscroll();
            // MOON-331: routine tool results do NOT flash the chat pane. Terminal episode outcomes
            // keep their bee-derived pass/fail flash, and kernel denials/errors raise a bee-sourced
            // status badge that overrides any agent claim.
            if terminal {
                if is_error {
                    app.chrome_cues.push(Chrome::EpisodeFail);
                    app.apply_status_at(
                        crate::status::StatusUpdate::bee(
                            crate::status::StatusState::Error,
                            "episode failed",
                        ),
                        Instant::now(),
                    );
                } else {
                    app.chrome_cues.push(Chrome::EpisodePass);
                    app.apply_status_at(
                        crate::status::StatusUpdate::bee(
                            crate::status::StatusState::Milestone,
                            "episode completed",
                        ),
                        Instant::now(),
                    );
                }
            } else if denied {
                app.apply_status_at(
                    crate::status::StatusUpdate::bee(
                        crate::status::StatusState::Error,
                        "policy denied",
                    ),
                    Instant::now(),
                );
            } else if is_error {
                app.apply_status_at(
                    crate::status::StatusUpdate::bee(
                        crate::status::StatusState::Error,
                        if name.is_empty() {
                            "tool error".to_string()
                        } else {
                            format!("{name} failed")
                        }
                        .as_str(),
                    ),
                    Instant::now(),
                );
            }
        }
        // A spec's strings are as untrusted as the text above. The render tool sanitizes what it
        // validates; doing it again where a spec enters the front-end covers every other source
        // (a replayed transcript), and is a no-op on text that is already clean.
        SessionEvent::RenderWidget { mut spec, effect } => {
            crate::render_api::sanitize_spec(&mut spec);
            app.chat.push(ChatMessage::widget_with_effect(spec, effect));
            app.autoscroll();
        }
        // A full-screen takeover (009 US3). It reached here only because the visual gate admitted
        // it — below `visual_level = takeover` this event is never emitted at all.
        SessionEvent::Overlay { mut spec, ttl_ms } => {
            crate::render_api::sanitize_spec(&mut spec);
            app.show_overlay(spec, ttl_ms, Instant::now())
        }
        // A targeted render: upsert into the panel column, never the chat flow (FR-008/009). Same id
        // replaces in place; the chat still shows the tool-result summary line separately.
        SessionEvent::PanelUpdate { id, mut spec } => {
            crate::render_api::sanitize_spec(&mut spec);
            let was_present = app.panels.get(&id).is_some();
            app.panels.upsert(id, spec);
            // A brand-new panel becomes the active tab so the model's first render is visible.
            // Updates to an existing panel leave the operator's chosen tab where it is.
            if !was_present {
                app.panel_sel = app.panels.len().saturating_sub(1);
            }
        }
        // A lifecycle effect: create/replace (with an optional TTL), remove one, or clear them all.
        SessionEvent::PanelOp(mut op) => {
            crate::render_api::sanitize_panel_op(&mut op);
            let new_panel = match &op {
                crate::render_spec::PanelOp::Upsert { id, .. } => {
                    Some((id.clone(), app.panels.get(id).is_some()))
                }
                _ => None,
            };
            app.panels.apply(op);
            if matches!(new_panel, Some((_, false))) || app.panel_sel >= app.panels.len() {
                app.panel_sel = app.panels.len().saturating_sub(1);
            }
        }
        // Declared markdown (a skill's instructions): rendered styled, and never confused with the
        // Info lines around it, which are plain by nature.
        SessionEvent::Markdown(md) => {
            app.chat.push(ChatMessage::markdown(
                Role::System,
                safe_block(&md).into_owned(),
            ));
            app.autoscroll();
        }
        SessionEvent::Error(s) => {
            app.mascot_had_error = true;
            app.set_mascot_mood(Mood::Concerned);
            app.push_line(Role::Alert, format!("error: {}", safe_block(&s)));
        }
        SessionEvent::Info(s) => {
            let clean = safe_block(&s).into_owned();
            let is_divider = clean.starts_with("context: ");
            let idx = app.chat.len();
            app.push_line(Role::System, clean);
            if is_divider {
                app.chat_cues.push(ChatCue::ContextDivider(idx));
            }
        }
        SessionEvent::Footer(s) | SessionEvent::Steering(s) => {
            app.push_line(Role::System, safe_block(&s).into_owned())
        }
        SessionEvent::Proxy(ev) => {
            app.push_line(Role::System, crate::repl::render_proxy_event(&ev))
        }
        SessionEvent::PlanUpdate(ev) => {
            app.plan = Some(ev.plan);
            if let Some(mc) = ev.milestone_completed {
                let badge = if mc.verified { "verified" } else { "claimed" };
                let label = format!(
                    "{}: {}",
                    bee_core::safe_text::safe_line(&mc.id),
                    bee_core::safe_text::safe_line(&mc.title)
                );
                let update = if mc.verified {
                    crate::status::StatusUpdate::bee(crate::status::StatusState::Milestone, &label)
                } else {
                    crate::status::StatusUpdate::agent(
                        crate::status::StatusState::Milestone,
                        &label,
                    )
                };
                app.apply_status_at(update, Instant::now());
                app.status_state = Some("milestone");
                app.set_mascot_mood(Mood::Finished);
                app.chrome_cues.push(Chrome::EpisodePass);
                app.push_line(
                    Role::System,
                    format!(
                        "milestone completed ({badge}): {} — {}",
                        bee_core::safe_text::safe_line(&mc.id),
                        bee_core::safe_text::safe_line(&mc.title)
                    ),
                );
            }
        }
        // `/clear` dropped the model's message log; the pane holds the only other copy, so it goes
        // too (010). Panels are agent-owned view state rather than conversation, so they stay — the
        // command says "conversation history", and it means it.
        SessionEvent::Cleared => {
            app.review = None;
            app.chat.clear();
            #[cfg(feature = "ghostty")]
            {
                app.close_output();
                app.output = Default::default();
            }
            app.pending_tool_calls.clear();
            app.effects.cancel_chat();
            app.chat_cues.clear();
            app.selected_call = None;
            app.expanded_calls.clear();
            app.comb_hits.clear();
            app.status_indicator = None;
            app.plan = None;
            app.status_state = None;
            app.set_mascot_mood(Mood::Idle);
            app.scroll_to_bottom();
        }
        SessionEvent::Verbosity(level) => {
            app.verbosity.store(level.to_u8(), Ordering::SeqCst);
        }
        SessionEvent::Status(update) => {
            app.apply_status_at(update, Instant::now());
        }
        SessionEvent::TurnStarted => {
            app.turn = TurnState::Streaming;
            if app.mascot_pending_tools == 0 {
                app.set_mascot_mood(Mood::Thinking);
            }
        }
        SessionEvent::TurnDone => app.turn = TurnState::Idle,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chat_lines(app: &App) -> Vec<String> {
        app.chat
            .iter()
            .filter_map(|m| match &m.body {
                crate::tui::chat::Body::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn tool_lines_say_what_the_call_was_about_and_what_came_of_it() {
        let mut app = App::new(120, 40);
        update(
            &mut app,
            Message::session(SessionEvent::ToolCall {
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "src/a.rs" }),
            }),
        );
        let running = chat_lines(&app);
        assert!(
            running
                .iter()
                .any(|l| l.contains("▸ #1 read_file src/a.rs")),
            "{running:?}"
        );
        update(
            &mut app,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok(
                    "fn a() {}\nfn b() {}".to_string(),
                )),
                audit: vec![],
            }),
        );
        let lines = chat_lines(&app);
        // The completed card replaces the running card in place as a single compact line.
        assert_eq!(lines.len(), 1, "single compact call card: {lines:?}");
        assert!(
            lines[0].contains("✓ #1 read_file src/a.rs → 2 lines"),
            "{lines:?}"
        );
    }

    #[test]
    fn live_output_tails_under_the_running_card_and_the_result_replaces_it() {
        let mut app = App::new(120, 40);
        update(
            &mut app,
            Message::session(SessionEvent::ToolCall {
                name: "bash".into(),
                arguments: serde_json::json!({ "command": "cargo build" }),
            }),
        );
        for (i, stderr) in [(1, false), (2, false), (3, true), (4, false)] {
            update(
                &mut app,
                Message::session(SessionEvent::ToolOutput {
                    name: "bash".into(),
                    stderr,
                    line: format!("line-{i}\u{1b}[2J"),
                }),
            );
        }
        let lines = chat_lines(&app);
        assert_eq!(lines.len(), 1, "the tail stays inside the card: {lines:?}");
        let rows: Vec<&str> = lines[0].lines().collect();
        // The running line, then only the newest three lines, defanged.
        assert_eq!(rows.len(), 4, "{rows:?}");
        assert!(!lines[0].contains("line-1"), "{rows:?}");
        assert!(rows[2].contains("[stderr] line-3"), "{rows:?}");
        assert!(rows[3].contains("line-4"), "{rows:?}");
        assert!(!lines[0].contains('\u{1b}'), "{rows:?}");
        // Output for a tool with no running card is dropped, not attached elsewhere.
        update(
            &mut app,
            Message::session(SessionEvent::ToolOutput {
                name: "search".into(),
                stderr: false,
                line: "stray".into(),
            }),
        );
        assert!(!chat_lines(&app)[0].contains("stray"));
        update(
            &mut app,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok("done".to_string())),
                audit: vec![],
            }),
        );
        let lines = chat_lines(&app);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            !lines[0].contains("line-4"),
            "the tail goes with the result: {lines:?}"
        );
    }

    #[test]
    fn a_failed_command_shows_its_exit_and_the_tail_of_its_output() {
        let mut app = App::new(120, 40);
        update(
            &mut app,
            Message::session(SessionEvent::ToolCall {
                name: "bash".into(),
                arguments: serde_json::json!({ "command": "cargo build" }),
            }),
        );
        let failed = crate::tools::ToolResult {
            exit_code: Some(101),
            is_error: true,
            ..crate::tools::ToolResult::ok("Compiling x\nerror[E0425]: not found".to_string())
        };
        update(
            &mut app,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(failed),
                audit: vec![],
            }),
        );
        let lines = chat_lines(&app);
        assert_eq!(lines.len(), 1, "one call card message: {lines:?}");
        let card_rows: Vec<&str> = lines[0].lines().collect();
        assert!(
            card_rows[0].contains("✗ #1 bash cargo build → exit 101"),
            "{card_rows:?}"
        );
        assert_eq!(card_rows[1], "  Compiling x");
        assert_eq!(card_rows[2], "  error[E0425]: not found");
        assert!(
            card_rows[3].contains("/show 1"),
            "hint to expand full output: {card_rows:?}"
        );
    }

    #[test]
    fn grouped_rows_upsert_replay_and_scope_repeated_ids() {
        use crate::repl::presentation::{CallContext, CallEvent, CallOutcome};
        let mut app = App::new(120, 40);
        let event = |turn, replay| CallEvent {
            context: CallContext::new("request", turn, "child", Some("outer"), replay, 1),
            call: crate::provider::ToolCall {
                id: "child".into(),
                name: "write_file".into(),
                arguments: serde_json::json!({"path":"file"}),
                signature: None,
            },
            outcome: CallOutcome::Completed {
                result: Box::new(crate::tools::ToolResult::ok("written")),
                audit: vec![],
            },
        };
        handle_session(&mut app, SessionEvent::ToolPresentation(event(0, false)));
        handle_session(&mut app, SessionEvent::ToolPresentation(event(0, true)));
        assert_eq!(
            app.chat.iter().filter(|r| r.invocation.is_some()).count(),
            2
        );
        handle_session(&mut app, SessionEvent::ToolPresentation(event(1, false)));
        assert_eq!(
            app.chat.iter().filter(|r| r.invocation.is_some()).count(),
            4
        );
        let rows: Vec<_> = app.chat.iter().filter(|r| r.invocation.is_some()).collect();
        assert_eq!(rows[1].parent, rows[0].invocation);
        assert_eq!(rows[3].parent, rows[2].invocation);
    }

    #[test]
    fn grouped_rows_indent_three_levels_identically_on_replay() {
        use crate::repl::presentation::{CallContext, CallEvent, CallOutcome};
        let mut app = App::new(120, 40);
        // IDs deliberately carry no path or depth information.
        let ids = ["root", "alpha", "beta", "leaf"];
        for replay in [false, true] {
            for (depth, id) in ids.iter().enumerate() {
                let event = CallEvent {
                    context: CallContext::new(
                        "request",
                        0,
                        id,
                        depth.checked_sub(1).map(|i| ids[i]),
                        replay,
                        depth,
                    ),
                    call: crate::provider::ToolCall {
                        id: (*id).into(),
                        name: "codemode".into(),
                        arguments: serde_json::json!({"source": "1\n2"}),
                        signature: None,
                    },
                    outcome: CallOutcome::Unresolved {
                        detail: "pending".into(),
                    },
                };
                let full_text = event.text();
                let expected_number = depth + 1;
                let expected_card =
                    render_call_card(expected_number, &event, None, Verbosity::Normal)
                        .into_iter()
                        .map(|l| l.text)
                        .collect::<Vec<_>>()
                        .join("\n");
                handle_session(&mut app, SessionEvent::ToolPresentation(event));
                let row = app
                    .chat
                    .iter()
                    .find(|r| r.invocation.as_ref().is_some_and(|i| i.call == *id))
                    .unwrap();
                let crate::tui::chat::Body::Text(text) = &row.body else {
                    panic!("text row")
                };
                assert_eq!(text, &expected_card);
                assert_eq!(text.len() - text.trim_start().len(), depth * 4);
                // Full detail remains available verbatim via the session CallLedger (`/show`).
                assert_eq!(
                    app.calls
                        .lock()
                        .unwrap()
                        .get(expected_number)
                        .unwrap()
                        .event
                        .text(),
                    full_text
                );
            }
            assert_eq!(
                app.chat.iter().filter(|r| r.invocation.is_some()).count(),
                4
            );
        }
    }

    #[test]
    fn grouped_tool_presentation_surfaces_kernel_denials_as_alerts() {
        use crate::repl::presentation::{CallContext, CallEvent, CallOutcome};
        let mut app = App::new(120, 40);
        let audit = bee_core::AuditEvent {
            ts: "2026-11-29T00:00:00Z".into(),
            scope_id: None,
            cgroup_id: 0,
            executor_cgroup_id: None,
            pid: None,
            tgid: None,
            op: "file_open".into(),
            decision: "denied".into(),
            errno: 13,
            target: "/etc/shadow".into(),
            access: None,
        };
        let event = CallEvent {
            context: CallContext::new("req", 0, "c1", None, false, 0),
            call: crate::provider::ToolCall {
                id: "c1".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "/etc/shadow" }),
                signature: None,
            },
            outcome: CallOutcome::Completed {
                result: Box::new(crate::tools::ToolResult::ok("ok")),
                audit: vec![audit],
            },
        };
        handle_session(&mut app, SessionEvent::ToolPresentation(event));
        assert!(
            app.chat.iter().any(|m| {
                m.role == Role::Alert
                    && matches!(&m.body, crate::tui::chat::Body::Text(t)
                        if t.contains('\u{26A0}') && t.contains("DENIED file_open /etc/shadow"))
            }),
            "grouped presentation must emit alert denial line: {:?}",
            chat_lines(&app)
        );
    }

    fn app() -> App {
        App::new(120, 40)
    }

    fn type_str(a: &mut App, s: &str) {
        for c in s.chars() {
            update(a, Message::char(c));
        }
    }

    #[test]
    fn mascot_follows_exchange_and_tool_boundaries_not_busy_stop() {
        let mut a = app();
        update(&mut a, Message::ExchangeStarted);
        assert_eq!(a.mascot_mood, Mood::Thinking);
        update(&mut a, Message::session(SessionEvent::TurnDone));
        assert_eq!(
            a.mascot_mood,
            Mood::Thinking,
            "first token is not completion"
        );
        for name in ["read", "search"] {
            update(
                &mut a,
                Message::session(SessionEvent::ToolCall {
                    name: name.into(),
                    arguments: serde_json::json!({}),
                }),
            );
        }
        assert_eq!(a.mascot_mood, Mood::Working);
        update(
            &mut a,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok("first")),
                audit: vec![],
            }),
        );
        assert_eq!(
            a.mascot_mood,
            Mood::Working,
            "another tool is still running"
        );
        update(
            &mut a,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok("second")),
                audit: vec![],
            }),
        );
        assert_eq!(a.mascot_mood, Mood::Thinking);
        a.mascot_elapsed = Duration::from_millis(240);
        update(
            &mut a,
            Message::session(SessionEvent::AssistantDelta("answer".into())),
        );
        assert_eq!(
            a.mascot_elapsed,
            Duration::from_millis(240),
            "tokens don't restart the pose"
        );
        update(
            &mut a,
            Message::ExchangeFinished(crate::repl::ExchangeOutcome::Responded),
        );
        assert_eq!(a.mascot_mood, Mood::Finished);
        assert_eq!(a.turn, TurnState::Idle);
        assert_eq!(a.mascot_elapsed, Duration::ZERO);
    }

    #[test]
    fn errors_are_not_celebrated_and_a_new_exchange_can_recover() {
        let mut a = app();
        update(&mut a, Message::ExchangeStarted);
        update(
            &mut a,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::error("denied")),
                audit: vec![],
            }),
        );
        assert_eq!(a.mascot_mood, Mood::Concerned);
        update(&mut a, Message::session(SessionEvent::TurnStarted));
        update(
            &mut a,
            Message::ExchangeFinished(crate::repl::ExchangeOutcome::Responded),
        );
        assert_eq!(a.mascot_mood, Mood::Concerned);
        update(&mut a, Message::ExchangeStarted);
        update(
            &mut a,
            Message::ExchangeFinished(crate::repl::ExchangeOutcome::Responded),
        );
        assert_eq!(a.mascot_mood, Mood::Finished);
    }

    #[test]
    fn denied_audit_does_not_turn_into_a_success_reaction() {
        let mut a = app();
        update(&mut a, Message::ExchangeStarted);
        let audit = bee_core::AuditEvent {
            ts: "2026-10-31T00:00:00Z".into(),
            scope_id: None,
            cgroup_id: 0,
            executor_cgroup_id: None,
            pid: None,
            tgid: None,
            op: "file_open".into(),
            decision: "denied".into(),
            errno: -13,
            target: "/private".into(),
            access: None,
        };
        update(
            &mut a,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok("process exited 0")),
                audit: vec![audit],
            }),
        );
        // The call exited 0, so it keeps its check — and the denial has a line of its own that
        // says so, as the inline REPL's does.
        let lines = chat_lines(&a);
        assert!(lines[0].starts_with(glyph_check()), "{lines:?}");
        assert_eq!(lines[1], "  \u{26A0} DENIED file_open /private");
        assert_eq!(a.chat[1].role, Role::Alert);
        update(
            &mut a,
            Message::ExchangeFinished(crate::repl::ExchangeOutcome::Responded),
        );
        assert_eq!(a.mascot_mood, Mood::Concerned);
    }

    fn glyph_check() -> &'static str {
        crate::viz::glyph::CHECK
    }

    #[test]
    fn ctrl_c_cancels_a_running_turn_and_quits_only_when_pressed_twice() {
        let ctrl_c = || Message::char_mods('c', KeyModifiers::CONTROL);
        let mut a = app();
        update(&mut a, Message::ExchangeStarted);
        // Between the model calls of one exchange the header is idle; the turn is still running.
        update(&mut a, Message::session(SessionEvent::TurnDone));
        update(&mut a, ctrl_c());
        assert!(!a.should_quit, "the first press cancels the turn");
        assert!(a.take_cancel_request());
        assert!(!a.take_cancel_request(), "a request is taken once");
        // A durable turn is still winding down when the second press lands.
        update(&mut a, ctrl_c());
        assert!(a.should_quit, "the second press quits");

        // With no turn running there is nothing to cancel.
        let mut idle = app();
        update(&mut idle, ctrl_c());
        assert!(idle.should_quit && !idle.take_cancel_request());
    }

    #[test]
    fn esc_cancels_a_running_turn_once_nothing_is_typed() {
        let mut a = app();
        update(&mut a, Message::ExchangeStarted);
        type_str(&mut a, "half a thought");
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(a.input.is_empty(), "the first Esc clears the line");
        assert!(!a.take_cancel_request());
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(a.take_cancel_request());
        assert!(!a.should_quit);

        // Idle, Esc is only ever the line-clear it was.
        update(
            &mut a,
            Message::ExchangeFinished(crate::repl::ExchangeOutcome::Responded),
        );
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(!a.take_cancel_request());

        // In Chat focus (no overlay/panel open), Esc also cancels an in-flight turn.
        update(&mut a, Message::ExchangeStarted);
        a.focus = Focus::Chat;
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(a.take_cancel_request());
    }

    #[test]
    fn returned_control_and_failure_have_distinct_reactions() {
        use crate::repl::ExchangeOutcome;
        for (outcome, mood) in [
            (ExchangeOutcome::BudgetExhausted, Mood::Waiting),
            (ExchangeOutcome::ApiError("offline".into()), Mood::Concerned),
            (
                ExchangeOutcome::ContextExhausted("full".into()),
                Mood::Concerned,
            ),
            (
                ExchangeOutcome::Stuck {
                    tool: "read".into(),
                    repeats: 3,
                },
                Mood::Concerned,
            ),
            (
                ExchangeOutcome::Terminated("cancelled".into()),
                Mood::Concerned,
            ),
        ] {
            let mut a = app();
            update(&mut a, Message::ExchangeStarted);
            update(&mut a, Message::ExchangeFinished(outcome));
            assert_eq!(a.mascot_mood, mood);
            assert_eq!(a.turn, TurnState::Idle);
        }
    }

    // ── 024 T059: the consent modal ─────────────────────────────────────────────────────────────

    use crate::operator::Decision;

    #[test]
    fn y_grants_and_closes_the_question() {
        let mut a = app();
        a.ask_consent(vec!["'w' requests extra capabilities:".into()]);
        a.consent_read();
        update(&mut a, Message::char('y'));
        assert!(a.consent.is_none());
        assert_eq!(a.take_consent_answer(), Some(Decision::Granted));
        assert_eq!(a.take_consent_answer(), None, "an answer is taken once");
    }

    /// The modal takes the keyboard the moment it appears, so a `y` that was on its way somewhere
    /// else — the tail of a line being typed — must not grant.
    #[test]
    fn y_does_not_grant_until_the_question_has_been_up_for_the_arming_interval() {
        let mut a = app();
        a.ask_consent(vec!["x".into()]);
        a.consent.as_mut().unwrap().shown_in_full = true;
        update(&mut a, Message::char('y'));
        assert!(a.consent.is_some(), "still asking");
        assert_eq!(a.take_consent_answer(), None);

        a.consent.as_mut().unwrap().let_arming_pass();
        update(&mut a, Message::char('y'));
        assert_eq!(a.take_consent_answer(), Some(Decision::Granted));
    }

    #[test]
    fn a_stray_key_restarts_the_arming_interval_but_a_scroll_key_does_not() {
        let mut a = app();
        a.ask_consent(vec!["x".into()]);
        a.consent_read();
        // "say yes", typed into what was the input box a moment ago.
        for c in ['s', 'a', 'y', ' ', 'y', 'e', 's'] {
            update(&mut a, Message::char(c));
        }
        assert!(
            a.consent.is_some(),
            "typing through the modal grants nothing"
        );
        assert_eq!(a.take_consent_answer(), None);

        a.consent.as_mut().unwrap().let_arming_pass();
        update(&mut a, Message::key(KeyCode::PageDown));
        update(&mut a, Message::char('y'));
        assert_eq!(a.take_consent_answer(), Some(Decision::Granted));
    }

    #[test]
    fn y_does_not_grant_a_question_that_was_never_drawn_in_full() {
        let mut a = app();
        a.ask_consent(vec!["x".into()]);
        a.consent.as_mut().unwrap().let_arming_pass();
        update(&mut a, Message::char('y'));
        assert!(a.consent.is_some(), "still asking");
        assert_eq!(a.take_consent_answer(), None);
    }

    /// Below the minimum size no modal is drawn at all, so nothing can be granted there — but the
    /// operator can still refuse what they cannot see.
    #[test]
    fn y_does_not_grant_while_the_terminal_is_too_small_to_draw_the_question() {
        let mut a = app();
        a.ask_consent(vec!["x".into()]);
        a.consent_read();
        update(&mut a, Message::Resize(30, 8));
        assert_eq!(a.layout_mode, LayoutMode::TooSmall);
        update(&mut a, Message::char('y'));
        assert!(a.consent.is_some(), "still asking");
        assert_eq!(a.take_consent_answer(), None);
        update(&mut a, Message::char('n'));
        assert_eq!(a.take_consent_answer(), Some(Decision::Denied));
    }

    #[test]
    fn n_and_esc_refuse() {
        for msg in [
            Message::char('n'),
            Message::char('N'),
            Message::key(KeyCode::Esc),
        ] {
            let mut a = app();
            a.ask_consent(vec!["x".into()]);
            update(&mut a, msg);
            assert_eq!(a.take_consent_answer(), Some(Decision::Denied));
        }
    }

    #[test]
    fn the_question_swallows_other_keys_and_leaves_the_input_alone() {
        let mut a = app();
        type_str(&mut a, "half a thought");
        let before = a.input.text();
        a.ask_consent(vec!["x".into()]);
        for msg in [
            Message::char('q'),
            Message::char('x'),
            Message::key(KeyCode::Enter),
            Message::key(KeyCode::Backspace),
            Message::char('?'),
        ] {
            update(&mut a, msg);
        }
        assert!(a.consent.is_some(), "still asking");
        assert!(!a.should_quit && !a.help_open);
        assert_eq!(a.take_consent_answer(), None);
        assert_eq!(a.input.text(), before);
        assert!(a.outbox.is_none(), "Enter sent nothing");
    }

    #[test]
    fn ctrl_c_refuses_the_question_without_quitting() {
        let mut a = app();
        update(&mut a, Message::ExchangeStarted);
        a.ask_consent(vec!["x".into()]);
        update(&mut a, Message::char_mods('c', KeyModifiers::CONTROL));
        assert!(!a.should_quit);
        assert!(!a.take_cancel_request(), "it answers the question, no more");
        assert_eq!(a.take_consent_answer(), Some(Decision::Denied));
    }

    #[test]
    fn typing_then_enter_submits_a_user_message_and_fills_outbox() {
        let mut a = app();
        type_str(&mut a, "hello");
        assert_eq!(a.input.text(), "hello");
        update(&mut a, Message::key(KeyCode::Enter));
        assert_eq!(a.take_outbox().as_deref(), Some("hello"));
        assert_eq!(a.chat.len(), 1);
        assert!(matches!(a.chat[0].role, Role::User));
        assert!(a.input.is_empty(), "input cleared after submit");
    }

    #[test]
    fn blank_submit_does_nothing() {
        let mut a = app();
        update(&mut a, Message::key(KeyCode::Enter));
        assert!(a.outbox.is_none());
        assert!(a.chat.is_empty());
    }

    #[test]
    fn shift_enter_inserts_a_newline_not_a_submit() {
        let mut a = app();
        type_str(&mut a, "a");
        update(
            &mut a,
            Message::key_mods(KeyCode::Enter, KeyModifiers::SHIFT),
        );
        type_str(&mut a, "b");
        assert_eq!(a.input.text(), "a\nb");
        assert!(a.outbox.is_none());
    }

    /// f040, TUI side: ratatui writes a cell's symbol straight to the terminal, so an ESC in the
    /// chat model is an ESC on the wire. Nothing untrusted may carry one into a message body.
    #[test]
    fn untrusted_session_text_reaches_the_chat_model_defanged() {
        use crate::tui::chat::Body;
        const ATTACK: &str = "ok\x1b[2J\x1b]0;pwned\x07\rDENIED nothing";

        let events = vec![
            SessionEvent::AssistantDelta(ATTACK.into()),
            SessionEvent::Markdown(ATTACK.into()),
            SessionEvent::Info(ATTACK.into()),
            SessionEvent::Error(ATTACK.into()),
            SessionEvent::ToolCall {
                name: ATTACK.into(),
                arguments: serde_json::json!({ "a": ATTACK }),
            },
            SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok(ATTACK)),
                audit: Vec::new(),
            },
        ];
        let mut a = app();
        for ev in events {
            update(&mut a, Message::session(ev));
        }
        for msg in &a.chat {
            let (Body::Text(t) | Body::Markdown(t)) = &msg.body else {
                continue;
            };
            assert!(
                !t.chars().any(|c| c.is_control() && c != '\n'),
                "control character reached the chat model: {t:?}"
            );
            assert!(t.contains("\\x1b"), "text was dropped instead: {t:?}");
        }
    }

    #[test]
    fn streaming_deltas_coalesce_into_one_assistant_message() {
        let mut a = app();
        update(
            &mut a,
            Message::session(SessionEvent::AssistantDelta("Hel".into())),
        );
        update(
            &mut a,
            Message::session(SessionEvent::AssistantDelta("lo".into())),
        );
        assert_eq!(a.chat.len(), 1);
        assert!(matches!(a.chat[0].role, Role::Assistant));
        assert_eq!(a.turn, TurnState::Streaming);
        update(&mut a, Message::session(SessionEvent::TurnDone));
        assert_eq!(a.turn, TurnState::Idle);
    }

    #[test]
    fn tab_cycles_focus_and_ctrl_c_quits() {
        let mut a = app();
        assert_eq!(a.focus, Focus::Input);
        update(&mut a, Message::key(KeyCode::Tab));
        assert_eq!(a.focus, Focus::Chat);
        update(&mut a, Message::char_mods('c', KeyModifiers::CONTROL));
        assert!(a.should_quit);
    }

    #[test]
    fn tab_reaches_panels_only_when_they_are_on_screen() {
        // No panels: the cycle is input · chat, exactly as before panels focus existed.
        let mut bare = App::new(120, 24);
        update(&mut bare, Message::key(KeyCode::Tab));
        assert_eq!(bare.focus, Focus::Chat);
        update(&mut bare, Message::key(KeyCode::Tab));
        assert_eq!(bare.focus, Focus::Input);

        // A populated TwoPane column joins the cycle.
        let mut with = App::new(120, 24);
        with.panels
            .upsert("m", crate::render_spec::RenderSpec::Separator);
        update(&mut with, Message::key(KeyCode::Tab));
        assert_eq!(with.focus, Focus::Chat);
        update(&mut with, Message::key(KeyCode::Tab));
        assert_eq!(with.focus, Focus::Panels);
        update(&mut with, Message::key(KeyCode::Tab));
        assert_eq!(with.focus, Focus::Input);

        // SinglePane with the overlay closed: panels are off screen, so Tab skips them.
        let mut narrow = App::new(80, 24);
        narrow
            .panels
            .upsert("m", crate::render_spec::RenderSpec::Separator);
        update(&mut narrow, Message::key(KeyCode::Tab));
        update(&mut narrow, Message::key(KeyCode::Tab));
        assert_eq!(narrow.focus, Focus::Input);
    }

    #[test]
    fn panels_focus_selects_collapses_and_closes() {
        let mut a = App::new(120, 24);
        a.panels
            .upsert("one", crate::render_spec::RenderSpec::Separator);
        a.panels
            .upsert("two", crate::render_spec::RenderSpec::Separator);
        update(&mut a, Message::key(KeyCode::Tab));
        update(&mut a, Message::key(KeyCode::Tab));
        assert_eq!(a.focus, Focus::Panels);

        // j moves the selection down, k back up, both clamped.
        update(&mut a, Message::char('j'));
        assert_eq!(a.panel_sel, 1);
        update(&mut a, Message::char('j'));
        assert_eq!(a.panel_sel, 1, "clamped at the last panel");
        update(&mut a, Message::char('k'));
        assert_eq!(a.panel_sel, 0);

        // Space folds the selected panel; a fresh upsert must not unfold it (operator state).
        update(&mut a, Message::char(' '));
        assert!(a.panels.iter_panels().next().unwrap().collapsed);
        a.panels
            .upsert("one", crate::render_spec::RenderSpec::Separator);
        assert!(
            a.panels.iter_panels().next().unwrap().collapsed,
            "an agent upsert cannot unfold what the operator folded"
        );

        // x closes the selected panel; closing the last one returns focus to input.
        update(&mut a, Message::char('x'));
        assert_eq!(a.panels.len(), 1);
        assert_eq!(a.focus, Focus::Panels);
        update(&mut a, Message::char('x'));
        assert!(a.panels.is_empty());
        assert_eq!(a.focus, Focus::Input);
    }

    #[test]
    fn opening_the_overlay_focuses_panels_and_esc_leaves() {
        let mut a = App::new(80, 24); // SinglePane
        a.panels
            .upsert("m", crate::render_spec::RenderSpec::Separator);
        update(&mut a, Message::key(KeyCode::Tab)); // chat focus, where `p` lives
        update(&mut a, Message::char('p'));
        assert!(a.panels_visible);
        assert_eq!(a.focus, Focus::Panels, "the overlay opens ready to drive");
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(!a.panels_visible);
        assert_eq!(a.focus, Focus::Input);
    }

    #[test]
    fn q_quits_from_chat_but_types_in_input() {
        let mut a = app();
        // In input focus, 'q' is text.
        update(&mut a, Message::char('q'));
        assert_eq!(a.input.text(), "q");
        assert!(!a.should_quit);
        // In chat focus, 'q' quits.
        a.input.clear();
        update(&mut a, Message::key(KeyCode::Tab));
        update(&mut a, Message::char('q'));
        assert!(a.should_quit);
    }

    #[test]
    fn help_overlay_toggles_and_swallows_keys() {
        let mut a = app();
        update(&mut a, Message::key(KeyCode::Tab)); // focus Chat
        update(&mut a, Message::char('?'));
        assert!(a.help_open);
        update(&mut a, Message::char('q')); // swallowed by help, not a quit
        assert!(!a.should_quit);
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(!a.help_open);
    }

    #[test]
    fn scrolling_breaks_and_restores_tail_follow() {
        let mut a = app();
        update(&mut a, Message::key(KeyCode::Tab)); // Chat focus
        update(&mut a, Message::key(KeyCode::PageUp));
        assert!(!a.follow_tail);
        assert_eq!(a.scroll, 10);
        // gg jumps to top.
        update(&mut a, Message::char('g'));
        update(&mut a, Message::char('g'));
        assert_eq!(a.scroll, usize::MAX);
        // G returns to the bottom and re-follows.
        update(&mut a, Message::char('G'));
        assert_eq!(a.scroll, 0);
        assert!(a.follow_tail);
    }

    // --- 010: scrolling from the input line, the wheel, and /clear ------------------------------

    #[test]
    fn the_arrows_scroll_the_chat_from_the_input_line() {
        // Regression: ↑ from the input (the default focus) walked input history instead of
        // moving the conversation, and the scroll keys were reachable only after Tab.
        let mut a = app();
        assert_eq!(a.focus, Focus::Input);
        update(&mut a, Message::key(KeyCode::Up));
        assert_eq!(a.scroll, 1);
        assert!(!a.follow_tail);
        update(&mut a, Message::key(KeyCode::PageUp));
        assert_eq!(a.scroll, 11);
        update(&mut a, Message::key(KeyCode::PageDown));
        update(&mut a, Message::key(KeyCode::Down));
        assert_eq!(a.scroll, 0);
        assert!(a.follow_tail, "back at the bottom the view follows again");
    }

    #[test]
    fn the_arrows_move_within_a_multi_line_input_before_they_scroll() {
        let mut a = app();
        type_str(&mut a, "one");
        update(
            &mut a,
            Message::key_mods(KeyCode::Enter, KeyModifiers::SHIFT),
        );
        type_str(&mut a, "two");
        assert!(a.input.is_multiline());

        update(&mut a, Message::key(KeyCode::Up));
        assert_eq!(a.input.line_col(), (0, 3), "moved inside the buffer");
        assert!(a.follow_tail, "moving the cursor is not scrolling");

        // Nowhere left to go inside the buffer, so the same key now scrolls.
        update(&mut a, Message::key(KeyCode::Up));
        assert_eq!(a.input.line_col(), (0, 3));
        assert_eq!(a.scroll, 1);
    }

    #[test]
    fn ctrl_p_and_n_walk_the_input_history_now_that_the_arrows_do_not() {
        let mut a = app();
        type_str(&mut a, "first");
        update(&mut a, Message::key(KeyCode::Enter));
        type_str(&mut a, "second");
        update(&mut a, Message::key(KeyCode::Enter));
        assert!(a.input.is_empty());

        update(&mut a, Message::char_mods('p', KeyModifiers::CONTROL));
        assert_eq!(a.input.text(), "second");
        update(&mut a, Message::char_mods('p', KeyModifiers::CONTROL));
        assert_eq!(a.input.text(), "first");
        update(&mut a, Message::char_mods('n', KeyModifiers::CONTROL));
        assert_eq!(a.input.text(), "second");

        update(&mut a, Message::key(KeyCode::Up));
        assert_eq!(a.input.text(), "second", "↑ scrolled; it did not recall");
        assert_eq!(a.scroll, 1);
    }

    #[test]
    fn the_wheel_scrolls_from_either_focus() {
        let mut a = app();
        update(&mut a, Message::ScrollUp(3));
        assert_eq!(a.scroll, 3);
        assert!(!a.follow_tail);
        update(&mut a, Message::key(KeyCode::Tab));
        assert_eq!(a.focus, Focus::Chat);
        update(&mut a, Message::ScrollUp(3));
        assert_eq!(a.scroll, 6, "the wheel is focus-independent");
        update(&mut a, Message::ScrollDown(6));
        assert_eq!(a.scroll, 0);
        assert!(a.follow_tail);
    }

    #[test]
    fn clearing_the_conversation_empties_the_chat_pane() {
        // Regression: /clear emptied the model's message log and said so, but the pane went on
        // showing the whole conversation.
        let mut a = app();
        type_str(&mut a, "hello");
        update(&mut a, Message::key(KeyCode::Enter));
        update(
            &mut a,
            Message::session(SessionEvent::AssistantDelta("hi".into())),
        );
        a.panels.upsert("m", RenderSpec::Separator);
        update(&mut a, Message::ScrollUp(5));
        assert!(!a.chat.is_empty());

        update(&mut a, Message::session(SessionEvent::Cleared));
        assert!(a.chat.is_empty(), "the pane holds the only other copy");
        assert_eq!(a.scroll, 0);
        assert!(a.follow_tail);
        assert_eq!(
            a.panels.len(),
            1,
            "panels are agent-owned view state, not conversation"
        );
    }

    // --- US3 (T035/T036): overlay toggle, yank, and reserved keys -------------------------------

    #[test]
    fn p_toggles_the_panel_overlay_from_chat_but_types_in_input() {
        let mut a = app();
        // In input focus 'p' is just text.
        update(&mut a, Message::char('p'));
        assert_eq!(a.input.text(), "p");
        assert!(!a.panels_visible);

        a.input.clear();
        update(&mut a, Message::key(KeyCode::Tab)); // chat focus
        update(&mut a, Message::char('p'));
        assert!(a.panels_visible, "p opens the overlay");
        update(&mut a, Message::char('p'));
        assert!(!a.panels_visible, "p closes it again");
    }

    #[test]
    fn esc_closes_the_overlay() {
        let mut a = app();
        update(&mut a, Message::key(KeyCode::Tab));
        update(&mut a, Message::char('p'));
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(!a.panels_visible);
    }

    #[test]
    fn overlay_open_requires_single_pane_and_content() {
        let mut a = App::new(80, 24); // SinglePane
        a.panels_visible = true;
        assert!(!a.overlay_open(), "nothing to show with no panels");
        a.panels.upsert("m", text_spec("x"));
        assert!(a.overlay_open());

        let mut wide = App::new(140, 40); // TwoPane — panels have their own column
        wide.panels_visible = true;
        wide.panels.upsert("m", text_spec("x"));
        assert!(!wide.overlay_open());
    }

    #[test]
    fn y_yanks_the_newest_prose_message() {
        let mut a = app();
        a.chat.push(ChatMessage::text(Role::User, "first"));
        a.chat.push(ChatMessage::text(Role::Assistant, "second"));
        update(&mut a, Message::key(KeyCode::Tab)); // chat focus
        update(&mut a, Message::char('y'));
        assert_eq!(a.take_yank().as_deref(), Some("second"));
        assert!(a.take_yank().is_none(), "taking drains it");
    }

    #[test]
    fn y_skips_widgets_which_have_no_text_form() {
        let mut a = app();
        a.chat.push(ChatMessage::text(Role::Assistant, "prose"));
        a.chat.push(ChatMessage::widget(text_spec("a widget")));
        update(&mut a, Message::key(KeyCode::Tab));
        update(&mut a, Message::char('y'));
        assert_eq!(a.take_yank().as_deref(), Some("prose"));
    }

    #[test]
    fn ctrl_z_requests_suspend_without_quitting() {
        let mut a = app();
        update(&mut a, Message::char_mods('z', KeyModifiers::CONTROL));
        assert!(!a.should_quit, "suspend is not a quit");
        assert!(a.take_suspend(), "the loop is told to suspend");
        assert!(!a.take_suspend(), "taking drains it");
    }

    #[test]
    fn ctrl_d_quits_outside_the_input_line_only() {
        // In input focus Ctrl-D must not end the session mid-typing.
        let mut a = app();
        update(&mut a, Message::char_mods('d', KeyModifiers::CONTROL));
        assert!(!a.should_quit);

        update(&mut a, Message::key(KeyCode::Tab)); // chat focus
        update(&mut a, Message::char_mods('d', KeyModifiers::CONTROL));
        assert!(a.should_quit);
    }

    #[test]
    fn resize_updates_layout_mode() {
        let mut a = app();
        assert_eq!(a.layout_mode, LayoutMode::TwoPane);
        update(&mut a, Message::Resize(90, 30));
        assert_eq!(a.layout_mode, LayoutMode::SinglePane);
        update(&mut a, Message::Resize(30, 8));
        assert_eq!(a.layout_mode, LayoutMode::TooSmall);
    }

    // --- US2 (T021): panel routing + upsert through the reducer ---------------------------------

    fn text_spec(s: &str) -> crate::render_spec::RenderSpec {
        crate::render_spec::RenderSpec::Text {
            content: s.into(),
            style: None,
            bold: false,
            dim: false,
        }
    }

    #[test]
    fn panel_update_upserts_into_panels_not_chat() {
        let mut a = app();
        update(
            &mut a,
            Message::session(SessionEvent::PanelUpdate {
                id: "metrics".into(),
                spec: text_spec("v1"),
            }),
        );
        // A targeted render populates the panel column and leaves chat untouched (FR-008).
        assert_eq!(a.panels.len(), 1);
        assert_eq!(a.panels.get("metrics"), Some(&text_spec("v1")));
        assert!(a.chat.is_empty(), "panel render must not append to chat");
    }

    #[test]
    fn re_rendering_a_panel_replaces_in_place_no_duplicate() {
        let mut a = app();
        for v in ["v1", "v2", "v3"] {
            update(
                &mut a,
                Message::session(SessionEvent::PanelUpdate {
                    id: "metrics".into(),
                    spec: text_spec(v),
                }),
            );
        }
        assert_eq!(
            a.panels.len(),
            1,
            "same id replaces — exactly one panel (SC-008)"
        );
        assert_eq!(a.panels.get("metrics"), Some(&text_spec("v3")));
    }

    #[test]
    fn panel_ops_remove_and_clear_through_the_reducer() {
        use crate::render_spec::PanelOp;
        let mut a = app();
        for id in ["a", "b", "c"] {
            update(
                &mut a,
                Message::session(SessionEvent::PanelOp(PanelOp::Upsert {
                    id: id.into(),
                    spec: text_spec("x"),
                    ttl_ms: None,
                    effect: None,
                })),
            );
        }
        assert_eq!(a.panels.len(), 3);

        update(
            &mut a,
            Message::session(SessionEvent::PanelOp(PanelOp::Remove { id: "b".into() })),
        );
        assert_eq!(a.panels.len(), 2);
        assert!(a.panels.get("b").is_none(), "removed panel is gone");

        update(
            &mut a,
            Message::session(SessionEvent::PanelOp(PanelOp::Clear)),
        );
        assert!(a.panels.is_empty(), "clear reclaims the whole column");
    }

    #[test]
    fn inline_render_goes_to_chat_not_panels() {
        let mut a = app();
        update(
            &mut a,
            Message::session(SessionEvent::RenderWidget {
                spec: text_spec("inline"),
                effect: None,
            }),
        );
        assert_eq!(a.chat.len(), 1, "inline render appends a chat widget");
        assert!(a.panels.is_empty(), "inline render never touches panels");
    }
    // --- 009 US3: the takeover the operator can always escape -----------------------------------

    fn takeover(a: &mut App, ttl_ms: Option<u32>) {
        update(
            a,
            Message::session(SessionEvent::Overlay {
                spec: text_spec("chart"),
                ttl_ms,
            }),
        );
    }

    #[test]
    fn esc_dismisses_the_takeover_and_leaves_typed_text_alone() {
        // FR-016 / US3 §2. The operator escaping a takeover must not also lose the sentence they
        // were in the middle of writing — that would make Esc a key you hesitate over.
        let mut a = app();
        type_str(&mut a, "half a thought");
        takeover(&mut a, None);
        assert!(a.overlay_active());

        update(&mut a, Message::key(KeyCode::Esc));
        assert_eq!(a.input.text(), "half a thought", "the text survives");
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Dismissing),
            "one keypress starts the fade-out"
        );

        // The second Esc does what Esc always did.
        a.overlay = None;
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(a.input.is_empty(), "and then clears the input as usual");
    }

    #[test]
    fn esc_dismisses_from_chat_focus_too() {
        let mut a = app();
        takeover(&mut a, None);
        update(&mut a, Message::key(KeyCode::Tab)); // chat focus
        update(&mut a, Message::key(KeyCode::Esc));
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Dismissing)
        );
    }

    #[test]
    fn esc_with_no_takeover_still_clears_input_and_still_hides_panels() {
        // A regression guard on 008: adding a higher-precedence Esc must not change what Esc does
        // when there is no overlay to dismiss.
        let mut a = app();
        type_str(&mut a, "text");
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(a.input.is_empty());

        let mut b = App::new(80, 24);
        b.panels.upsert("m", text_spec("x"));
        b.panels_visible = true;
        update(&mut b, Message::key(KeyCode::Tab));
        update(&mut b, Message::key(KeyCode::Esc));
        assert!(!b.panels_visible);
    }

    #[test]
    fn help_outranks_the_takeover_because_it_is_the_more_modal_surface() {
        let mut a = app();
        takeover(&mut a, None);
        a.help_open = true;
        update(&mut a, Message::key(KeyCode::Esc));
        assert!(!a.help_open, "help closes first");
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Entering),
            "the takeover is untouched"
        );
    }

    #[test]
    fn q_is_not_a_dismiss_key() {
        // Research R6: `q` keeps meaning quit in chat focus, so no key's destructiveness depends on
        // whether an overlay happens to be showing.
        let mut a = app();
        takeover(&mut a, None);
        update(&mut a, Message::key(KeyCode::Tab)); // chat focus
        update(&mut a, Message::char('q'));
        assert!(a.should_quit, "q still quits");
    }

    #[test]
    fn submitting_keeps_the_takeover_and_the_models_reply_ends_it() {
        // US3 §6 and FR-019 are the two halves of one rule: the operator can keep working while an
        // overlay is up, and the conversation moving on is what retires it.
        let mut a = app();
        takeover(&mut a, None);
        type_str(&mut a, "what about q99?");
        update(&mut a, Message::key(KeyCode::Enter));
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Entering),
            "submitting does not dismiss it"
        );

        update(
            &mut a,
            Message::session(SessionEvent::AssistantDelta("looking".into())),
        );
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Dismissing),
            "the reply to that message does"
        );
    }

    #[test]
    fn same_turn_prose_leaves_the_takeover_alone() {
        // An overlay is rendered by a tool call whose explanation is still being written. Dismissing
        // on that prose would make every takeover vanish the instant it was described.
        let mut a = app();
        takeover(&mut a, None);
        update(
            &mut a,
            Message::session(SessionEvent::AssistantDelta("here is the chart".into())),
        );
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Entering)
        );
    }

    #[test]
    fn a_second_takeover_replaces_the_first_rather_than_stacking() {
        // FR-020, enforced structurally: `App` holds one `Option`, so there is nowhere for a second
        // overlay to live except queued inside the first.
        let mut a = app();
        takeover(&mut a, None);
        takeover(&mut a, Some(5_000));
        assert_eq!(
            a.overlay.as_ref().map(|o| o.phase()),
            Some(crate::tui::overlay::Phase::Dismissing),
            "the first one is on its way out"
        );
    }

    #[test]
    fn the_chat_scroll_position_survives_the_whole_takeover_cycle() {
        // FR-018: the chat comes back exactly as the operator left it. Nothing in the overlay path
        // touches `scroll`, and this is the test that keeps it that way.
        let mut a = app();
        for i in 0..40 {
            a.push_line(Role::Assistant, format!("line {i}"));
        }
        update(&mut a, Message::key(KeyCode::Tab));
        update(&mut a, Message::key(KeyCode::Up));
        update(&mut a, Message::key(KeyCode::Up));
        let scrolled = a.scroll;
        assert!(scrolled > 0, "scrolled up from the tail");

        takeover(&mut a, Some(1_000));
        assert_eq!(a.scroll, scrolled, "unchanged while the overlay is up");
        update(&mut a, Message::key(KeyCode::Esc));
        a.overlay = None;
        assert_eq!(a.scroll, scrolled, "and unchanged after it leaves");
    }

    #[test]
    fn a_resize_cancels_transitions_rather_than_playing_them_at_stale_coordinates() {
        // Spec edge case. An effect is pinned to the Rect it was registered with, so after a resize
        // it would paint over the wrong cells.
        let mut a = app();
        a.panels.upsert("m", text_spec("x"));
        let area = ratatui::layout::Rect::new(0, 0, 20, 5);
        crate::tui::effects::apply(
            &mut a.effects,
            Some("m"),
            &crate::tui::effects::panel_enter_spec(),
            &crate::tui::effects::ResolveCtx {
                color: true,
                ..crate::tui::effects::ResolveCtx::agent(a.visual, area)
            },
        );
        assert!(a.effects.is_running());

        update(&mut a, Message::Resize(100, 30));
        let mut buf = ratatui::buffer::Buffer::empty(area);
        a.effects.process(Duration::from_millis(16), &mut buf, area);
        assert!(!a.effects.is_running(), "no transition outlives the resize");
    }

    #[test]
    fn paused_breaker_displays_reason_sets_waiting_mood_and_one_key_c_continues() {
        use crate::repl::ExchangeOutcome;
        let mut a = app();
        a.finish_exchange(ExchangeOutcome::Paused {
            reason: "4 consecutive failing tool calls".into(),
            summary: "run_cmd (error: boom) -> edit_file (error: miss)".into(),
        });
        assert!(a.paused_breaker.is_some());
        assert_eq!(a.mascot_mood, Mood::Waiting);
        let chat_text: String = a
            .chat
            .iter()
            .filter_map(|m| match &m.body {
                crate::tui::chat::Body::Text(t) | crate::tui::chat::Body::Markdown(t) => {
                    Some(t.as_str())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            chat_text.contains("paused by circuit breaker:"),
            "{chat_text}"
        );
        assert!(chat_text.contains("recent activity:"), "{chat_text}");

        // Pressing 'c' with empty input immediately queues a continuation turn and clears pause.
        update(&mut a, Message::char('c'));
        assert!(a.paused_breaker.is_none());
        let queued = a.take_outbox().expect("expected one-key continue outbox");
        assert!(queued.contains("Continue"), "{queued}");

        // If the user starts typing their own redirect instead, 'c' is normal text.
        a.finish_exchange(ExchangeOutcome::Paused {
            reason: "hard spend backstop reached".into(),
            summary: "read_file (ok)".into(),
        });
        assert!(a.paused_breaker.is_some());
        update(&mut a, Message::char('x'));
        update(&mut a, Message::char('c'));
        assert_eq!(a.input.text(), "xc");
        assert!(
            a.take_outbox().is_none(),
            "must not auto-continue when user is typing"
        );
    }

    #[test]
    fn plan_update_shows_plan_raises_milestone_state_and_allows_editing() {
        let mut plan = crate::plan::Plan::default();
        plan.add(
            "m1",
            "Build\x1b[31m core\x1b[0m",
            "tests pass",
            Some("true"),
        )
        .unwrap();
        plan.start("m1").unwrap();

        let mut a = app();
        update(
            &mut a,
            Message::session(SessionEvent::PlanUpdate(crate::plan::PlanEvent {
                plan: plan.clone(),
                milestone_completed: None,
            })),
        );
        assert!(a.plan.is_some());
        assert!(a.status_state.is_none());
        let compact = a.plan.as_ref().unwrap().compact_status_line().unwrap();
        assert!(!compact.contains('\x1b'));
        assert!(compact.contains("plan 0/1"));

        // User can edit the milestone in TUI.
        a.edit_milestone("m1", Some("Build core cleanly"), None)
            .unwrap();
        assert_eq!(
            a.plan.as_ref().unwrap().get("m1").unwrap().title,
            "Build core cleanly"
        );

        // Completing a milestone raises the `milestone` state + mascot celebration.
        let (completed, _) = plan
            .complete_verified("m1", "true".into(), 0, None)
            .unwrap();
        update(
            &mut a,
            Message::session(SessionEvent::PlanUpdate(crate::plan::PlanEvent {
                plan,
                milestone_completed: Some(completed),
            })),
        );
        assert_eq!(a.status_state, Some("milestone"));
        assert_eq!(a.mascot_mood, Mood::Finished);
        assert!(a.chrome_cues.contains(&Chrome::EpisodePass));
        assert!(chat_lines(&a)
            .iter()
            .any(|l| l.contains("milestone completed (verified): m1")));
    }

    #[test]
    fn exchange_telemetry_accumulates_and_live_tool_counts_track_the_stream() {
        let mut a = App::new(120, 40);
        update(
            &mut a,
            Message::session(SessionEvent::ToolCall {
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "src/a.rs" }),
            }),
        );
        assert_eq!(a.stats.tool_calls, 1);
        assert_eq!(a.running_tools(), 1);

        update(
            &mut a,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult::ok("denied")),
                audit: vec![bee_core::AuditEvent {
                    ts: "2026-12-11T00:00:00Z".into(),
                    scope_id: None,
                    cgroup_id: 0,
                    executor_cgroup_id: None,
                    pid: None,
                    tgid: None,
                    op: "file_open".into(),
                    decision: "denied".into(),
                    errno: 13,
                    target: "/etc/shadow".into(),
                    access: None,
                }],
            }),
        );
        assert_eq!(a.running_tools(), 0);
        assert_eq!(a.stats.denials, 1);

        update(
            &mut a,
            Message::ExchangeStats(Box::new(ExchangeStats {
                model_calls: 2,
                usage: Some(crate::provider::Usage {
                    input_tokens: 1_000,
                    output_tokens: 200,
                    ..Default::default()
                }),
                cost_usd: Some(0.0042),
                elapsed_secs: 1.5,
                context_used: 1_200,
                context_budget: 4_000,
            })),
        );
        assert_eq!(a.stats.exchanges, 1);
        assert_eq!(a.stats.model_calls, 2);
        assert_eq!(a.stats.input_tokens, 1_000);
        assert_eq!(a.stats.output_tokens, 200);
        assert!((a.stats.cost_usd - 0.0042).abs() < f64::EPSILON);
        assert_eq!(a.stats.context_used, 1_200);
        assert_eq!(a.stats.context_budget, 4_000);
        assert!(!a.stats.unpriced);
    }

    #[test]
    fn a_new_panel_takes_the_active_tab_but_an_update_leaves_the_operator_tab_alone() {
        let mut a = app();
        for id in ["a", "b"] {
            update(
                &mut a,
                Message::session(SessionEvent::PanelUpdate {
                    id: id.into(),
                    spec: text_spec(id),
                }),
            );
        }
        assert_eq!(a.panels.len(), 2);
        assert_eq!(a.panel_sel, 1, "the newest panel is brought to the front");

        // Updating `a` must not yank the operator away from `b`.
        update(
            &mut a,
            Message::session(SessionEvent::PanelUpdate {
                id: "a".into(),
                spec: text_spec("a2"),
            }),
        );
        assert_eq!(a.panel_sel, 1, "an update keeps the chosen tab");

        update(
            &mut a,
            Message::session(SessionEvent::PanelOp(crate::render_spec::PanelOp::Remove {
                id: "b".into(),
            })),
        );
        assert_eq!(
            a.panel_sel, 0,
            "closing the active tab falls back in bounds"
        );
    }

    #[test]
    fn usage_without_a_price_is_reported_as_unpriced() {
        let mut a = App::new(120, 40);
        update(
            &mut a,
            Message::ExchangeStats(Box::new(ExchangeStats {
                usage: Some(crate::provider::Usage {
                    input_tokens: 10,
                    output_tokens: 5,
                    ..Default::default()
                }),
                cost_usd: None,
                ..Default::default()
            })),
        );
        assert!(a.stats.unpriced);
        assert_eq!(a.stats.cost_usd, 0.0);
    }
}
