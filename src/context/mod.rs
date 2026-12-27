//! How much conversation a model can be sent, and keeping a long session inside it
//! (025-long-run-resilience, specs/025-long-run-resilience/contracts/context.md).
//!
//! A session has a **context budget**: the model's window less room for its reply (research R3).
//! Before every model request bee estimates the request's size from its bytes, calibrated by the
//! token counts the provider reports (R2), and never sends a request it measures as over budget.
//! Each tool result reaches the model capped at the smaller of a byte limit and a share of the budget
//! (R8); the session record keeps the tool's full output.
//!
//! Compaction (R1, R5–R7) edits the conversation in place. The record is built from call results, not
//! from the conversation, so it never sees compaction (FR-011).

pub mod budget;
pub mod checkpoint;
pub mod compact;
pub mod config;
pub mod contributors;
pub mod packet;
pub mod precompute;
pub mod summary;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::metrics::Recorder;
use crate::plan::SharedPlan;
use crate::provider::{Conversation, Message, Model, ToolSchema, Usage};
use crate::spend::SpendCap;
use crate::transcript::{CompactionEvent, CompactionKind};

use checkpoint::{
    build_reference_catalog, Checkpoint, CheckpointAuthorities, CheckpointChangesContributor,
    CheckpointRef, CheckpointStalenessTracker,
};
use compact::{CallNote, TurnSpan};
use packet::ArtifactTrail;
use precompute::{PrecomputeJob, PrecomputeKey, PrecomputeMode, PrecomputeSlot};
use summary::SummaryState;

pub use budget::{ContextBudget, WindowSource};
pub use checkpoint::{
    compaction_submit_schema, CheckpointNote, CheckpointNoteKind, CheckpointRefKind,
    CompactionSubmitTool, COMPACTION_SUBMIT_TOOL,
};
pub use config::{ConfigError, ContextConfig, ResolvedContext};
pub use contributors::{
    ContextContributor, ContextDelivery, Contribution, ContributionClass, ContributionDiagnostic,
    ContributionLifetime, ContributorFailure, ContributorRegistry, DeliveryDiagnostic, DeliveryKey,
    PreparedDeliverySlot, RequestSnapshot,
};
use serde::{Deserialize, Serialize};

/// The share of the working size a fold's state packet may take.
const PACKET_SHARE: f32 = 0.05;

/// What a session knows about its context before it starts: the `[context]` layers below the scenario
/// (user and project config), and the provider file's `context_window` and `max_tokens`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ContextInputs {
    /// `[context]` from user and project config, already merged. A scenario's own `[context]` is merged
    /// over it by the loop.
    pub config: ContextConfig,
    /// `[provider] context_window`.
    pub provider_window: Option<u32>,
    /// `[provider] max_tokens`; `None` is the adapter's default.
    pub max_tokens: Option<u32>,
}

/// The size of the request about to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prepared {
    pub estimate_tokens: u32,
    pub sent_bytes: usize,
    /// What a summary call made while preparing cost (FR-013): the loop adds it to the session's
    /// usage. The events themselves come from [`ContextManager::take_events`].
    pub summary_usage: Option<Usage>,
    /// True when `summary_usage` came from a background precomputed summary whose cost was
    /// already charged to `SpendCap` and logged under `"compaction_precompute"` (MOON-347).
    pub summary_already_billed: bool,
}

/// The request cannot be brought within the context budget (FR-002, FR-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextExhausted {
    pub detail: String,
}

/// One session's context budget and the state that keeps it (data-model.md). Both loops hold one and
/// call it at the same points: [`prepare`](Self::prepare) before each model request,
/// [`observe`](Self::observe) after it, and [`cap`](Self::cap) on each tool result they push.
#[derive(Debug, Clone)]
pub struct ContextManager {
    cfg: ResolvedContext,
    budget: ContextBudget,
    /// What the thresholds are shares of: the budget, or a smaller working size
    /// ([`working_size`]).
    working: u32,
    /// The input tokens the provider billed for the most recent request, until the conversation is
    /// next rewritten outside a request. Never a sum over an exchange.
    last_request_tokens: Option<u32>,
    /// Bytes per token (R2).
    ratio: f32,
    /// Estimated media tokens in the most recent [`prepare`](Self::prepare) call, so
    /// [`observe`](Self::observe) never lets vision/PDF billing skew text `ratio` calibration.
    last_media_tokens: u32,
    /// What each pushed result's stub would say, by call id (R5).
    notes: HashMap<String, CallNote>,
    summary: Option<SummaryState>,
    /// Whether the head (the bee-inserted messages after the preamble) holds a summary, then a removal
    /// marker. Known by position, never by text (analysis U2).
    head_summary: bool,
    head_marker: bool,
    /// Whether the head ends with the current exchange's request, lifted out of a fold so the model
    /// never loses what it was asked (the preamble is the session's *first* message, which in a
    /// REPL is not the current task).
    head_request: bool,
    /// Index of the current exchange's request while it is still among the turns (or pinned in the
    /// head), from [`ContextManager::begin_exchange`]. `None` when the request is the preamble.
    request: Option<usize>,
    /// Turns folded or removed so far: the number the oldest remaining turn would have had.
    turns_gone: u32,
    /// Turns removed so far, as the marker states.
    removed: u32,
    /// The files touched in turns that are gone, for the state packet.
    trail: ArtifactTrail,
    /// The session's live plan, for the state packet.
    plan: Option<SharedPlan>,
    /// The session's wakeups, stated beside the plan.
    wakeups: Option<std::sync::Arc<crate::wakeup::Wakeups>>,
    events: Vec<CompactionEvent>,
    /// Timestamp of the last completed model turn, for cache-TTL-aware precomputation (MOON-347).
    last_model_turn_at: Option<Instant>,
    /// Single background precomputed compaction slot (aborted on drop/reset/error/fork).
    precompute: PrecomputeSlot,
    /// Single-use slot sharing a resolved request-local context delivery between sizing and send.
    prepared_delivery: PreparedDeliverySlot,
    /// Live authorities (plan, jobs, lessons) consulted when building typed checkpoint catalogs
    /// and checking post-checkpoint staleness.
    authorities: Arc<Mutex<CheckpointAuthorities>>,
    /// Active typed checkpoint + one-shot delta state shared with [`CheckpointChangesContributor`].
    staleness: CheckpointStalenessTracker,
}

/// The turns a compaction takes out of the conversation, and what its event says about them.
struct Fold {
    /// The model turn it runs before.
    turn: u32,
    /// Where the head begins and ends, and where the folded turns end.
    preamble: usize,
    head_end: usize,
    end: usize,
    /// The turns folded, and the numbers of the first and last.
    count: u32,
    turns: (u32, u32),
    before_tokens: u32,
}

/// The current request taken out of a fold's range, to be put back after the head.
struct RequestLift {
    carried: Option<Message>,
    len_before: usize,
}

/// The compaction state a session record carries, so a resumed conversation compacts as the live one
/// would have: which head messages are bee's summary and removal marker (known by position, never by
/// text), how many turns are gone, and the call notes stubs and summaries are written from.
/// Precompute jobs and calibration are transient and stay out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionSnapshot {
    pub summary: Option<SummaryState>,
    pub head_summary: bool,
    pub head_marker: bool,
    /// The head ends with the last exchange's request, lifted out of a fold.
    pub head_request: bool,
    pub turns_gone: u32,
    pub removed: u32,
    /// The files touched in turns that are gone.
    #[serde(default, skip_serializing_if = "ArtifactTrail::is_empty")]
    pub trail: ArtifactTrail,
    /// Notes for the calls whose results are still in the conversation, by call id.
    pub notes: BTreeMap<String, CallNote>,
}

impl ContextManager {
    /// Build the manager for a session on `model_id`. `scenario` is the scenario's own `[context]`,
    /// which wins over `inputs.config`. The `String` is the one-time notice to show when the window is
    /// a guess (FR-001).
    pub fn for_session(
        inputs: &ContextInputs,
        scenario: Option<&ContextConfig>,
        model_id: &str,
    ) -> Result<(ContextManager, Option<String>), ConfigError> {
        let cfg = match scenario {
            Some(s) => inputs.config.merge(*s),
            None => inputs.config,
        };
        let max_tokens = inputs.max_tokens.unwrap_or(budget::DEFAULT_MAX_TOKENS);
        let budget = ContextBudget::new(
            model_id,
            cfg.window_tokens,
            inputs.provider_window,
            max_tokens,
        );
        let resolved = cfg.resolve(budget.window, max_tokens)?;
        let working = working_size(&budget, cfg.working_tokens);
        let notice = (budget.source == WindowSource::Default).then(|| {
            format!(
                "context: window unknown for {model_id}; assuming {} tokens (set [context] window_tokens)",
                budget.window
            )
        });
        Ok((
            ContextManager {
                cfg: resolved,
                budget,
                working,
                last_request_tokens: None,
                ratio: budget::INITIAL_RATIO,
                last_media_tokens: 0,
                notes: HashMap::new(),
                summary: None,
                head_summary: false,
                head_marker: false,
                head_request: false,
                request: None,
                turns_gone: 0,
                removed: 0,
                trail: ArtifactTrail::default(),
                plan: None,
                wakeups: None,
                events: Vec::new(),
                last_model_turn_at: None,
                precompute: PrecomputeSlot::default(),
                prepared_delivery: PreparedDeliverySlot::default(),
                authorities: Arc::new(Mutex::new(CheckpointAuthorities::default())),
                staleness: CheckpointStalenessTracker::new(),
            },
            notice,
        ))
    }

    /// Point the manager at another model mid-session (an ACP client switching the session's model):
    /// the window, the limits resolved against it and the byte ratio's starting point become the new
    /// model's; what the manager knows about the conversation — its summary, head and stubs — stays.
    /// On an error the manager is unchanged. The `String` is as for [`for_session`](Self::for_session).
    pub fn retarget(
        &mut self,
        inputs: &ContextInputs,
        model_id: &str,
    ) -> Result<Option<String>, ConfigError> {
        let (fresh, notice) = Self::for_session(inputs, None, model_id)?;
        self.precompute.cancel();
        self.prepared_delivery.clear();
        self.cfg = fresh.cfg;
        self.budget = fresh.budget;
        self.working = fresh.working;
        self.last_request_tokens = None;
        self.ratio = fresh.ratio;
        self.last_media_tokens = 0;
        self.last_model_turn_at = None;
        Ok(notice)
    }

    pub fn budget(&self) -> &ContextBudget {
        &self.budget
    }

    /// The tokens compaction keeps the conversation under. At most the request budget, which is
    /// still what a request is refused for exceeding.
    pub fn working_tokens(&self) -> u32 {
        self.working
    }

    /// The input tokens (uncached, cache read and cache write) billed for the last request, or
    /// `None` when the provider has not reported one for this conversation as it stands.
    pub fn last_request_tokens(&self) -> Option<u32> {
        self.last_request_tokens
    }

    /// The manager's current estimate of what this conversation plus tool schemas costs, using the
    /// same byte-per-token ratio its own budget checks use. Read-only: observing a real provider
    /// response still recalibrates through [`observe`](Self::observe).
    pub fn estimate_tokens(
        &self,
        convo: &crate::provider::Conversation,
        tools: &[crate::provider::ToolSchema],
    ) -> u32 {
        budget::estimate_tokens(convo, tools, self.ratio)
    }

    pub fn config(&self) -> &ResolvedContext {
        &self.cfg
    }

    /// Capture a resolved request-local [`ContextDelivery`] for `key` so sizing and dispatch reuse
    /// the exact same payload without double-invoking contributors.
    pub fn capture_delivery(&mut self, key: DeliveryKey, delivery: ContextDelivery) {
        self.prepared_delivery.capture(key, delivery);
    }

    /// Consume the previously captured delivery for `key` (returns `None` on mismatch or repeat).
    pub fn take_prepared_delivery(&mut self, key: &DeliveryKey) -> Option<ContextDelivery> {
        self.prepared_delivery.take(key)
    }

    /// Drop any unused captured delivery.
    pub fn clear_prepared_delivery(&mut self) {
        self.prepared_delivery.clear();
    }

    /// The bytes of one tool result the model may receive: the smaller of the configured byte cap and
    /// a share of the budget (FR-020).
    pub fn result_cap(&self) -> usize {
        let share = f64::from(self.working_tokens())
            * f64::from(self.cfg.result_cap_share)
            * f64::from(self.ratio);
        (self.cfg.result_cap_bytes as usize).min(share as usize)
    }

    /// `content` as the model should see it (FR-020, FR-021, MOON-346). A result within the cap is
    /// returned unchanged; a longer one keeps a UTF-8- and line-boundary-safe **head + tail**
    /// preview (split by `result_head_share`, default 35% head / 65% tail) with an omission marker
    /// stating omitted bytes/lines, shown vs original size, and (when active) the `receipt_id` to
    /// slice via `receipt_get`. The record keeps the tool's full result (FR-022).
    pub fn cap(&self, content: &str, original_len: Option<usize>) -> String {
        self.cap_with_receipt(content, original_len, None)
    }

    /// [`cap`](Self::cap), optionally naming the harness-issued `receipt_id` in the omission
    /// marker so the model can inspect omitted bytes via `receipt_get` without re-running the tool.
    pub fn cap_with_receipt(
        &self,
        content: &str,
        original_len: Option<usize>,
        receipt_id: Option<&str>,
    ) -> String {
        let cap = self.result_cap();
        if content.len() <= cap {
            return content.to_string();
        }
        let original = original_len.unwrap_or(content.len()).max(content.len());
        let head_budget = ((cap as f64) * f64::from(self.cfg.result_head_share))
            .round()
            .clamp(0.0, cap as f64) as usize;
        let tail_budget = cap.saturating_sub(head_budget);

        let mut head_end = content.floor_char_boundary(head_budget);
        let mut tail_start = content.ceil_char_boundary(content.len().saturating_sub(tail_budget));
        if tail_start < head_end {
            tail_start = head_end;
        }

        // Snap to clean line boundaries when newlines exist nearby (losing at most 20% of each
        // half's budget) so multi-line logs and stack traces are never chopped mid-line.
        if head_end > 0 {
            let min_head = head_end.saturating_sub(head_budget / 5);
            if let Some(nl) = content[..head_end].rfind('\n') {
                if nl + 1 >= min_head {
                    head_end = nl + 1;
                }
            }
        }
        if tail_start < content.len() {
            // The search window ends at a byte offset, which need not be a character boundary in
            // mixed-width text: snap it back so the slice below cannot split a character.
            let max_tail =
                content.floor_char_boundary((tail_start + tail_budget / 5).min(content.len()));
            if let Some(rel) = content[tail_start..max_tail].find('\n') {
                let snapped = tail_start + rel + 1;
                if snapped < content.len() {
                    tail_start = snapped;
                }
            }
        }

        let head = &content[..head_end];
        let tail = &content[tail_start..];
        let shown_bytes = head.len() + tail.len();
        let omitted_bytes = original.saturating_sub(shown_bytes);
        let total_lines = count_lines(content);
        let omitted_lines = count_lines(&content[head_end..tail_start]);

        let guidance = match receipt_id {
            Some(id) => {
                format!("inspect omitted output via receipt_get(id=\"{id}\", offset/limit or grep)")
            }
            None => "request a narrower range (line offset, filter, smaller search) to see more"
                .to_string(),
        };
        let marker = format!(
            "[bee: omitted {omitted_bytes} bytes ({omitted_lines} lines) — showing {shown_bytes} \
             of {original} bytes ({total_lines} lines); {guidance}]"
        );

        let mut out = String::with_capacity(shown_bytes + marker.len() + 4);
        out.push_str(head);
        if !head.is_empty() && !head.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&marker);
        if !tail.is_empty() {
            if !tail.starts_with('\n') {
                out.push('\n');
            }
            out.push_str(tail);
        }
        out
    }

    /// Record what `call_id`'s stub would say, when its result is pushed (R5).
    pub fn note_call(&mut self, call_id: &str, note: CallNote) {
        self.notes.insert(call_id.to_string(), note);
    }

    /// The compactions since the last call, for the record (FR-017).
    pub fn take_events(&mut self) -> Vec<CompactionEvent> {
        std::mem::take(&mut self.events)
    }

    fn tokens(&self, bytes: usize) -> u32 {
        budget::tokens(bytes, self.ratio)
    }

    /// `share` of the budget, in bytes at the current ratio.
    fn share_bytes(&self, share: f32) -> usize {
        (f64::from(self.working_tokens()) * f64::from(share) * f64::from(self.ratio)) as usize
    }

    fn head_len(&self) -> usize {
        usize::from(self.head_summary)
            + usize::from(self.head_marker)
            + usize::from(self.head_request)
    }

    /// Mark `messages[index]` as the request the exchange now starting answers. The request a
    /// previous exchange pinned in the head goes back to being an ordinary turn message.
    pub fn begin_exchange(&mut self, convo: &Conversation, index: usize) {
        if self.head_request {
            self.head_request = false;
            self.precompute.cancel();
        }
        let preamble = convo.messages.len().min(1);
        self.request = (index >= preamble && index < convo.messages.len()).then_some(index);
    }

    /// Before a fold drains `start..end`: take a copy of the current request if the fold would take
    /// it, and note the length so an untouched request can follow its index.
    fn lift_request(&self, convo: &Conversation, start: usize, end: usize) -> RequestLift {
        RequestLift {
            carried: self
                .request
                .filter(|i| (start..end).contains(i))
                .map(|i| convo.messages[i].clone()),
            len_before: convo.messages.len(),
        }
    }

    /// After a fold has rewritten the head: put a lifted request back at the end of the head, or
    /// move the request's index by however much the conversation before it shrank or grew.
    fn settle_request(&mut self, convo: &mut Conversation, lift: RequestLift) {
        let head_end = convo.messages.len().min(1)
            + usize::from(self.head_summary)
            + usize::from(self.head_marker);
        if let Some(message) = lift.carried {
            convo.messages.insert(head_end, message);
            self.head_request = true;
            self.request = Some(head_end);
        } else if self.head_request {
            self.request = Some(head_end);
        } else if let Some(i) = self.request {
            self.request = (i + convo.messages.len()).checked_sub(lift.len_before);
        }
    }

    /// The session's live plan, so a fold can state it and typed checkpoints can track milestone
    /// drift. Call before [`prepare`](Self::prepare).
    pub fn track_plan(&mut self, plan: &SharedPlan) {
        self.plan = Some(plan.clone());
        self.authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .plan = Some(plan.clone());
    }

    /// The session's background job table, so typed checkpoints can cite and track job status.
    pub fn track_jobs(&mut self, jobs: &Arc<crate::tools::job::JobTable>) {
        self.authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .jobs = Some(Arc::clone(jobs));
    }

    /// Supply a live lesson-state lookup `(id -> (text, state_label))` for typed checkpoints and
    /// staleness detection.
    pub fn track_lesson_states(&mut self, loader: checkpoint::LessonStateLoader) {
        self.authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lesson_states = Some(loader);
    }

    /// Track a durable [`crate::lessons::Ledger`] so typed checkpoints can cite active lessons and
    /// alert the model if a cited lesson later transitions to `suspect` or `dead`.
    #[cfg(feature = "repro")]
    pub fn track_lessons_ledger(&mut self, ledger: &crate::lessons::Ledger) {
        let ledger = ledger.clone();
        self.track_lesson_states(Arc::new(move || {
            let Ok(view) = ledger.fold() else {
                return BTreeMap::new();
            };
            view.lessons
                .into_iter()
                .map(|l| (l.id, (l.text, l.state.label().to_string())))
                .collect()
        }));
    }

    /// Shared handle to this manager's active checkpoint staleness tracker.
    pub fn staleness_tracker(&self) -> CheckpointStalenessTracker {
        self.staleness.clone()
    }

    /// Build a [`CheckpointChangesContributor`] bound to this manager's active checkpoint and
    /// live authorities.
    pub fn checkpoint_changes_contributor(&self) -> Arc<CheckpointChangesContributor> {
        Arc::new(CheckpointChangesContributor::new(
            self.staleness.clone(),
            Arc::clone(&self.authorities),
        ))
    }

    /// Current typed checkpoint installed by the most recent cache-hot compaction, if any.
    pub fn active_checkpoint(&self) -> Option<&Checkpoint> {
        self.summary.as_ref().and_then(|s| s.checkpoint.as_ref())
    }

    fn build_catalog(&self) -> Vec<CheckpointRef> {
        let authorities = self
            .authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        build_reference_catalog(&authorities, self.active_checkpoint(), &self.notes)
    }

    /// The session's wakeups, so a fold can say what is already waiting.
    pub fn track_wakeups(&mut self, wakeups: Option<&std::sync::Arc<crate::wakeup::Wakeups>>) {
        self.wakeups = wakeups.cloned();
    }

    /// The most bytes of state a fold adds beside the summary.
    fn packet_bytes(&self) -> usize {
        self.share_bytes(PACKET_SHARE).min(packet::MAX_PACKET_BYTES)
    }

    /// The text of the head message that stands in for the turns now gone: `text`, how to find their
    /// calls again, and the state bee kept.
    fn head_message(&self, text: String, tools: &[ToolSchema]) -> Message {
        let mut text = with_history_recovery(text, tools);
        let plan = self
            .plan
            .as_ref()
            .map(|p| p.lock().unwrap_or_else(|e| e.into_inner()).clone());
        let wakeups = self
            .wakeups
            .as_ref()
            .map(|w| w.waiting())
            .unwrap_or_default();
        if let Some(state) =
            packet::render(&self.trail, plan.as_ref(), &wakeups, self.packet_bytes())
        {
            text.push('\n');
            text.push_str(&state);
        }
        Message::User {
            text,
            attachments: Vec::new(),
        }
    }

    /// Replace the head and the folded turns with the new summary `text` (and optional typed
    /// `checkpoint`), which covers any earlier summary and marker.
    fn fold_into_summary(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        fold: Fold,
        text: String,
        checkpoint: Option<Checkpoint>,
        usage: Option<Usage>,
    ) {
        let (first, last) = fold.turns;
        let state = SummaryState::next_with_checkpoint(
            self.summary.as_ref(),
            text,
            checkpoint.clone(),
            first,
            last,
        );
        self.turns_gone += fold.count;
        self.trail
            .record(&convo.messages[fold.head_end..fold.end], &self.notes);
        let lift = self.lift_request(convo, fold.preamble, fold.end);
        convo.messages.drain(fold.preamble..fold.end);
        convo.messages.insert(
            fold.preamble,
            self.head_message(state.message_text(), tools),
        );
        self.summary = Some(state);
        self.staleness.set_checkpoint(checkpoint);
        self.head_summary = true;
        self.head_marker = false;
        self.settle_request(convo, lift);
        self.events.push(CompactionEvent {
            turn: fold.turn,
            kind: CompactionKind::Summarized,
            items: fold.count,
            turns: Some(fold.turns),
            before_tokens: fold.before_tokens,
            after_tokens: budget::estimate_tokens(convo, tools, self.ratio),
            usage,
            error: None,
        });
    }

    /// Remove the folded turns after a summary call failed, keeping any summary and leaving one
    /// marker (R7). The state goes with the marker, the newest head message, and leaves the summary's.
    fn remove_fold(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        fold: Fold,
        error: String,
    ) {
        self.turns_gone += fold.count;
        self.removed += fold.count;
        self.trail
            .record(&convo.messages[fold.head_end..fold.end], &self.notes);
        let lift = self.lift_request(convo, fold.head_end, fold.end);
        convo.messages.drain(fold.head_end..fold.end);
        if let Some(summary) = self.summary.as_ref().filter(|_| self.head_summary) {
            convo.messages[fold.preamble] = Message::User {
                text: with_history_recovery(summary.message_text(), tools),
                attachments: Vec::new(),
            };
        }
        let marker = self.head_message(compact::removal_marker(self.removed), tools);
        let at = fold.preamble + usize::from(self.head_summary);
        if self.head_marker {
            convo.messages[at] = marker;
        } else {
            convo.messages.insert(at, marker);
            self.head_marker = true;
        }
        self.settle_request(convo, lift);
        self.events.push(CompactionEvent {
            turn: fold.turn,
            kind: CompactionKind::Removed,
            items: fold.count,
            turns: Some(fold.turns),
            before_tokens: fold.before_tokens,
            after_tokens: budget::estimate_tokens(convo, tools, self.ratio),
            usage: None,
            error: Some(error),
        });
    }

    /// Bring the request `convo` and `tools` make within budget, then measure it (contracts/context.md
    /// "Per-turn sequence"). With compaction on: over `soft` of the budget, bulky middle results are
    /// elided; still over `hard`, the oldest middle turns are folded into the summary, or removed if
    /// that fails. Either way, a request still over the whole budget is refused (FR-002, FR-014).
    /// `turn` stamps the events. The future is `Send` and holds no lock across its one await.
    pub async fn prepare(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        model: &dyn Model,
        deadline: Instant,
        turn: u32,
    ) -> Result<Prepared, ContextExhausted> {
        self.prepare_with_delivery(
            convo,
            tools,
            &ContextDelivery::default(),
            model,
            deadline,
            turn,
        )
        .await
    }

    /// Like [`prepare`](Self::prepare), additionally accounting for the transient request-local
    /// suffix bytes carried by `delivery` so the outbound request never exceeds the context budget
    /// and [`observe`](Self::observe) calibrates against the exact bytes sent.
    pub async fn prepare_with_delivery(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        delivery: &ContextDelivery,
        model: &dyn Model,
        deadline: Instant,
        turn: u32,
    ) -> Result<Prepared, ContextExhausted> {
        let mut summary_usage = None;
        let mut summary_already_billed = false;
        if self.cfg.compaction {
            let (usage, billed) = self.compact(convo, tools, model, deadline, turn).await;
            summary_usage = usage;
            summary_already_billed = billed;
        }
        let sent_bytes = budget::estimate_bytes(convo, tools).saturating_add(delivery.suffix_bytes());
        let media_tokens = budget::estimate_media_tokens(convo);
        let estimate_tokens = self.tokens(sent_bytes).saturating_add(media_tokens);
        self.last_media_tokens = media_tokens;
        if estimate_tokens > self.budget.tokens() {
            return Err(ContextExhausted {
                detail: format!(
                    "the next request is about {estimate_tokens} tokens; the context budget is {} \
                     ({}-token window less {} for the reply)",
                    self.budget.tokens(),
                    self.budget.window,
                    self.budget.reply_reserve
                ),
            });
        }
        Ok(Prepared {
            estimate_tokens,
            sent_bytes,
            summary_usage,
            summary_already_billed,
        })
    }

    /// Like [`prepare_with_delivery`](Self::prepare_with_delivery), sizing against the delivery
    /// previously captured in [`PreparedDeliverySlot`] under `key` without consuming it yet.
    pub async fn prepare_with_captured_delivery(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        key: &DeliveryKey,
        model: &dyn Model,
        deadline: Instant,
        turn: u32,
    ) -> Result<Prepared, ContextExhausted> {
        let suffix_bytes = self
            .prepared_delivery
            .peek(key)
            .map_or(0, ContextDelivery::suffix_bytes);
        let mut summary_usage = None;
        let mut summary_already_billed = false;
        if self.cfg.compaction {
            let (usage, billed) = self.compact(convo, tools, model, deadline, turn).await;
            summary_usage = usage;
            summary_already_billed = billed;
        }
        let sent_bytes = budget::estimate_bytes(convo, tools).saturating_add(suffix_bytes);
        let media_tokens = budget::estimate_media_tokens(convo);
        let estimate_tokens = self.tokens(sent_bytes).saturating_add(media_tokens);
        self.last_media_tokens = media_tokens;
        if estimate_tokens > self.budget.tokens() {
            return Err(ContextExhausted {
                detail: format!(
                    "the next request is about {estimate_tokens} tokens; the context budget is {} \
                     ({}-token window less {} for the reply)",
                    self.budget.tokens(),
                    self.budget.window,
                    self.budget.reply_reserve
                ),
            });
        }
        Ok(Prepared {
            estimate_tokens,
            sent_bytes,
            summary_usage,
            summary_already_billed,
        })
    }

    /// Cancel and discard any pending or cached background precomputed compaction (MOON-347).
    pub fn cancel_precompute(&mut self) {
        self.precompute.cancel();
    }

    /// True if a background precompute task is currently running.
    pub fn has_pending_precompute(&mut self) -> bool {
        self.precompute.is_in_flight()
    }

    /// True if a completed precomputed summary is cached and ready to swap in.
    pub fn has_ready_precompute(&mut self) -> bool {
        self.precompute.has_ready()
    }

    /// Compute whether `convo` is eligible for cache-aware background precomputed compaction at
    /// `now` without mutating `convo` (preserving the live prompt cache prefix, MOON-347).
    pub fn plan_precompute(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        now: Instant,
        deadline: Instant,
    ) -> Option<PrecomputeJob> {
        if !self.cfg.compaction || !self.cfg.precompute {
            return None;
        }
        // Cache-TTL gate: skip precompute if the provider prompt cache is already cold.
        if let Some(last) = self.last_model_turn_at {
            if now.saturating_duration_since(last) > Duration::from_secs(self.cfg.cache_ttl_secs) {
                return None;
            }
        }
        let b = f64::from(self.working_tokens());
        let hard = (b * f64::from(self.cfg.hard)) as u32;
        let lead = (b * f64::from(self.cfg.hard - self.cfg.precompute_lead)) as u32;
        let target_tokens = (b * f64::from(self.cfg.soft - self.cfg.target_gap)) as u32;

        let text_bytes = budget::estimate_bytes(convo, tools);
        let media_tokens = budget::estimate_media_tokens(convo);
        let est = budget::tokens(text_bytes, self.ratio).saturating_add(media_tokens);
        if est < lead || est >= hard {
            return None;
        }

        let preamble = convo.messages.len().min(1);
        let head_end = (preamble + self.head_len()).min(convo.messages.len());
        let spans = compact::segment(convo, head_end);
        let recent = compact::recent_start(
            convo,
            &spans,
            self.ratio,
            self.working_tokens(),
            self.cfg.recent_share,
        );
        if recent == 0 {
            return None;
        }

        let middle = &spans[..recent];
        let mut fold = 0;
        let mut freed_text = 0usize;
        let mut freed_media = 0u32;
        for span in middle {
            fold += 1;
            freed_text += compact::span_bytes(convo, *span);
            freed_media = freed_media.saturating_add(compact::span_media_tokens(convo, *span));
            let remaining = budget::tokens(text_bytes.saturating_sub(freed_text), self.ratio)
                .saturating_add(media_tokens.saturating_sub(freed_media));
            if remaining <= target_tokens {
                break;
            }
        }
        if fold == 0 {
            return None;
        }
        let folded: Vec<TurnSpan> = middle[..fold].to_vec();
        let fold_end = folded[fold - 1].end;
        let (first_turn, last_turn) = (self.turns_gone, self.turns_gone + fold as u32 - 1);
        let conversation_hash = precompute::prefix_hash(
            convo,
            fold_end,
            self.summary.as_ref(),
            self.head_marker,
            self.removed,
        );
        let key = PrecomputeKey {
            preamble,
            fold_end,
            fold_count: fold,
            first_turn,
            last_turn,
            conversation_hash,
        };
        if self.precompute.covers(&key) {
            return None;
        }

        let mut prev = self.summary.as_ref().map(|s| s.text.clone());
        if self.head_marker {
            let marker = compact::removal_marker(self.removed);
            prev = Some(match prev {
                Some(p) => format!("{p}\n{marker}"),
                None => marker,
            });
        }
        let words = (b * f64::from(self.cfg.summary_share) * 0.75) as u32;
        let request =
            summary::render_request(prev.as_deref(), convo, &folded, first_turn, &self.notes);
        let max_bytes = self.share_bytes(self.cfg.summary_share);

        let mode = if self.cfg.cache_hot_compaction {
            PrecomputeMode::CacheHot {
                prefix: Conversation {
                    system: convo.system.clone(),
                    messages: convo.messages[..fold_end].to_vec(),
                },
                tools: tools.to_vec(),
                catalog: self.build_catalog(),
                words,
                fallback_system: summary::system_prompt(words),
                fallback_request: request,
            }
        } else {
            PrecomputeMode::Standalone {
                system: summary::system_prompt(words),
                request,
            }
        };

        Some(PrecomputeJob {
            key,
            mode,
            max_bytes,
            deadline,
        })
    }

    /// Spawn at most one background summarization task if `[context] precompute = true`, context
    /// crossed `hard - precompute_lead`, the prompt cache is still hot, and `spend` is not
    /// exhausted (MOON-347). Returns `true` iff a new background task was spawned.
    pub fn maybe_precompute(
        &mut self,
        convo: &Conversation,
        tools: &[ToolSchema],
        model: Arc<dyn Model>,
        deadline: Instant,
        spend: Option<SpendCap>,
        metrics: Option<Recorder>,
    ) -> bool {
        self.maybe_precompute_at(
            convo,
            tools,
            model,
            Instant::now(),
            deadline,
            spend,
            metrics,
        )
    }

    /// [`maybe_precompute`](Self::maybe_precompute) with an explicit `now` timestamp (for
    /// deterministic cache-TTL tests).
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_precompute_at(
        &mut self,
        convo: &Conversation,
        tools: &[ToolSchema],
        model: Arc<dyn Model>,
        now: Instant,
        deadline: Instant,
        spend: Option<SpendCap>,
        metrics: Option<Recorder>,
    ) -> bool {
        if self.precompute.is_in_flight() {
            return false;
        }
        if spend.as_ref().and_then(SpendCap::exhausted).is_some() {
            return false;
        }
        let Some(job) = self.plan_precompute(convo, tools, now, deadline) else {
            return false;
        };
        self.precompute.spawn(job, model, spend, metrics);
        true
    }

    /// Elide, then summarize or remove, as the thresholds call for. Returns `(usage, already_billed)`.
    async fn compact(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        model: &dyn Model,
        deadline: Instant,
        turn: u32,
    ) -> (Option<Usage>, bool) {
        let b = f64::from(self.working_tokens());
        let soft = (b * f64::from(self.cfg.soft)) as u32;
        let hard = (b * f64::from(self.cfg.hard)) as u32;
        let target_tokens = (b * f64::from(self.cfg.soft - self.cfg.target_gap)) as u32;

        let mut text_bytes = budget::estimate_bytes(convo, tools);
        let mut media_tokens = budget::estimate_media_tokens(convo);
        let total_tokens =
            |tb: usize, mt: u32, ratio: f32| budget::tokens(tb, ratio).saturating_add(mt);
        if total_tokens(text_bytes, media_tokens, self.ratio) < soft {
            return (None, false);
        }
        let preamble = convo.messages.len().min(1);
        let head_end = (preamble + self.head_len()).min(convo.messages.len());
        let spans = compact::segment(convo, head_end);
        let recent = compact::recent_start(
            convo,
            &spans,
            self.ratio,
            self.working_tokens(),
            self.cfg.recent_share,
        );
        if recent == 0 {
            return (None, false);
        }
        let middle_end = spans[recent].start;

        // 1. Elision (R5): bulky text results and old attachments in the middle region.
        let before = total_tokens(text_bytes, media_tokens, self.ratio);
        let bulky_bytes = (self.cfg.bulky_tokens as f32 * self.ratio) as usize;
        // Every edit to the middle rewrites the provider's cached prefix and costs a model its
        // reasoning from there on, so an elision must free a whole batch: one that frees a result
        // at a time would pay that on every turn. Under `hard` it waits until there is a batch; over
        // it, a small one does not stand in for folding.
        let batch = (b * f64::from(self.cfg.target_gap)) as u32;
        let worthwhile = compact::elidable_tokens(
            convo,
            &self.notes,
            head_end,
            middle_end,
            bulky_bytes,
            self.ratio,
        ) >= batch;
        if !worthwhile && before < hard {
            return (None, false);
        }
        let elided = compact::elide(
            convo,
            &self.notes,
            head_end,
            middle_end,
            bulky_bytes,
            self.ratio,
            &mut text_bytes,
            &mut media_tokens,
            target_tokens,
        );
        let after_elide = total_tokens(text_bytes, media_tokens, self.ratio);
        if elided > 0 {
            self.events.push(CompactionEvent {
                turn,
                kind: CompactionKind::Elided,
                items: elided,
                turns: None,
                before_tokens: before,
                after_tokens: after_elide,
                usage: None,
                error: None,
            });
        }
        if after_elide < hard && worthwhile {
            return (None, false);
        }

        // 2a. Cache-aware precomputed summary swap-in (MOON-347): if a background candidate covers
        //     a valid middle prefix whose hash still matches and whose summary respects
        //     `summary_share` and leaves the remaining conversation within budget, swap it in
        //     immediately with zero extra LLM wait.
        let max_bytes = self.share_bytes(self.cfg.summary_share);
        let before = after_elide;
        let cur_summary = self.summary.clone();
        let cur_head_marker = self.head_marker;
        let cur_removed = self.removed;
        if let Some(candidate) = self
            .precompute
            .take_valid(|key| {
                key.preamble == preamble
                    && key.fold_end <= middle_end
                    && key.fold_end <= convo.messages.len()
                    && precompute::prefix_hash(
                        convo,
                        key.fold_end,
                        cur_summary.as_ref(),
                        cur_head_marker,
                        cur_removed,
                    ) == key.conversation_hash
            })
            .await
        {
            if candidate.text.len() <= max_bytes {
                // Verify swapping in the candidate keeps the remaining conversation within budget.
                let state = SummaryState::next(
                    self.summary.as_ref(),
                    candidate.text.clone(),
                    candidate.key.first_turn,
                    candidate.key.last_turn,
                );
                let summary_msg_bytes =
                    with_history_recovery(state.message_text(), tools).len() + self.packet_bytes();
                let removed_text: usize = convo.messages[preamble..candidate.key.fold_end]
                    .iter()
                    .map(budget::message_bytes)
                    .sum();
                let removed_media: u32 = convo.messages[preamble..candidate.key.fold_end]
                    .iter()
                    .map(budget::message_media_tokens)
                    .fold(0u32, u32::saturating_add);
                let projected = total_tokens(
                    text_bytes.saturating_sub(removed_text) + summary_msg_bytes,
                    media_tokens.saturating_sub(removed_media),
                    self.ratio,
                );
                if projected <= self.working_tokens() {
                    self.precompute.cancel();
                    let fold = Fold {
                        turn,
                        preamble,
                        head_end,
                        end: candidate.key.fold_end,
                        count: candidate.key.fold_count as u32,
                        turns: (candidate.key.first_turn, candidate.key.last_turn),
                        before_tokens: before,
                    };
                    self.fold_into_summary(
                        convo,
                        tools,
                        fold,
                        candidate.text,
                        candidate.checkpoint,
                        candidate.usage,
                    );
                    return (candidate.usage, candidate.billed);
                }
            }
        }
        // Any remaining stale precompute is discarded before synchronous compaction runs.
        self.precompute.cancel();

        // 2b. Synchronous fallback: summarize the oldest middle turns to reach the target (R6).
        let middle = &spans[..recent];
        let mut fold = 0;
        let mut freed_text = 0usize;
        let mut freed_media = 0u32;
        for span in middle {
            fold += 1;
            freed_text += compact::span_bytes(convo, *span);
            freed_media = freed_media.saturating_add(compact::span_media_tokens(convo, *span));
            let remaining = total_tokens(
                text_bytes.saturating_sub(freed_text),
                media_tokens.saturating_sub(freed_media),
                self.ratio,
            );
            if remaining <= target_tokens {
                break;
            }
        }
        let folded: Vec<TurnSpan> = middle[..fold].to_vec();
        let fold_end = folded[fold - 1].end;
        let (first, last) = (self.turns_gone, self.turns_gone + fold as u32 - 1);

        let mut prev = self.summary.as_ref().map(|s| s.text.clone());
        if self.head_marker {
            let marker = compact::removal_marker(self.removed);
            prev = Some(match prev {
                Some(p) => format!("{p}\n{marker}"),
                None => marker,
            });
        }
        let words = (b * f64::from(self.cfg.summary_share) * 0.75) as u32;
        let request = summary::render_request(prev.as_deref(), convo, &folded, first, &self.notes);
        let outcome: Result<(String, Option<Checkpoint>, Option<Usage>), String> =
            if self.cfg.cache_hot_compaction {
                let prefix = Conversation {
                    system: convo.system.clone(),
                    messages: convo.messages[..fold_end].to_vec(),
                };
                let catalog = self.build_catalog();
                match summary::summarize_cache_hot(
                    model, &prefix, tools, &catalog, words, max_bytes, deadline,
                )
                .await
                {
                    Ok(out) => Ok((out.text, out.checkpoint, out.usage)),
                    Err(_) if Instant::now() < deadline => summary::summarize(
                        model,
                        summary::system_prompt(words),
                        request,
                        max_bytes,
                        deadline,
                    )
                    .await
                    .map(|(text, usage)| (text, None, usage)),
                    Err(e) => Err(e),
                }
            } else {
                summary::summarize(
                    model,
                    summary::system_prompt(words),
                    request,
                    max_bytes,
                    deadline,
                )
                .await
                .map(|(text, usage)| (text, None, usage))
            };
        let fold = Fold {
            turn,
            preamble,
            head_end,
            end: fold_end,
            count: fold as u32,
            turns: (first, last),
            before_tokens: before,
        };
        match outcome {
            Ok((text, checkpoint, usage)) => {
                self.fold_into_summary(convo, tools, fold, text, checkpoint, usage);
                (usage, false)
            }
            Err(error) => {
                self.remove_fold(convo, tools, fold, error);
                (None, false)
            }
        }
    }

    /// Compact older turns on demand (for example via `/compact` in `bee repl`), even when
    /// automatic `[context] compaction` is off. Preserves the preamble and the newest turn(s) while
    /// folding earlier turns into a single framed summary — useful both to free context budget and
    /// to clear raw tool output that trips a provider's content filter.
    pub async fn compact_now(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        model: &dyn Model,
        deadline: Instant,
        turn: u32,
    ) -> Result<Option<Usage>, String> {
        self.precompute.cancel();
        let preamble = convo.messages.len().min(1);
        let head_end = (preamble + self.head_len()).min(convo.messages.len());
        let spans = compact::segment(convo, head_end);
        // Keep at least the newest turn verbatim; compact everything before it.
        if spans.len() <= 1 {
            return Err("nothing to compact yet (fewer than two turns after the preamble).".into());
        }
        let fold = spans.len() - 1;
        let folded: Vec<TurnSpan> = spans[..fold].to_vec();
        let fold_end = folded[fold - 1].end;
        let (first, last) = (self.turns_gone, self.turns_gone + fold as u32 - 1);

        let before = budget::estimate_tokens(convo, tools, self.ratio);
        let max_bytes = self.share_bytes(self.cfg.summary_share).max(4096);
        let b = f64::from(self.working_tokens());
        let words = ((b * f64::from(self.cfg.summary_share) * 0.75) as u32).max(200);

        let mut prev = self.summary.as_ref().map(|s| s.text.clone());
        if self.head_marker {
            let marker = compact::removal_marker(self.removed);
            prev = Some(match prev {
                Some(p) => format!("{p}\n{marker}"),
                None => marker,
            });
        }
        let request = summary::render_request(prev.as_deref(), convo, &folded, first, &self.notes);
        let (text, checkpoint, usage) = if self.cfg.cache_hot_compaction {
            let prefix = Conversation {
                system: convo.system.clone(),
                messages: convo.messages[..fold_end].to_vec(),
            };
            let catalog = self.build_catalog();
            match summary::summarize_cache_hot(
                model, &prefix, tools, &catalog, words, max_bytes, deadline,
            )
            .await
            {
                Ok(out) => (out.text, out.checkpoint, out.usage),
                Err(_) if Instant::now() < deadline => {
                    let (t, u) = summary::summarize(
                        model,
                        summary::system_prompt(words),
                        request,
                        max_bytes,
                        deadline,
                    )
                    .await?;
                    (t, None, u)
                }
                Err(e) => return Err(e),
            }
        } else {
            let (t, u) = summary::summarize(
                model,
                summary::system_prompt(words),
                request,
                max_bytes,
                deadline,
            )
            .await?;
            (t, None, u)
        };

        let fold = Fold {
            turn,
            preamble,
            head_end,
            end: fold_end,
            count: fold as u32,
            turns: (first, last),
            before_tokens: before,
        };
        self.fold_into_summary(convo, tools, fold, text, checkpoint, usage);
        Ok(usage)
    }

    /// Emergency compaction pass after a provider rejects a request with a context-length /
    /// overflow error (meaning the local token estimate ran low).
    ///
    /// Does nothing to the conversation when compaction is switched off (`[context] compaction =
    /// false`). Otherwise runs regardless of the normal `soft`/`hard` thresholds:
    /// 1. Tightens `self.ratio` conservatively for subsequent turns.
    /// 2. Elides bulky tool results and attachments (including inside the only turn when fewer
    ///    than two turns exist yet).
    /// 3. When more than one turn exists after the preamble, folds all earlier turns into a
    ///    summary — falling back to deterministic removal with a marker if summarization fails.
    ///
    /// Returns `(compacted, summary_usage)` where `compacted` is `true` iff the conversation was
    /// reduced (so the caller should retry the model call once).
    pub async fn emergency_compact(
        &mut self,
        convo: &mut Conversation,
        tools: &[ToolSchema],
        model: &dyn Model,
        deadline: Instant,
        turn: u32,
    ) -> (bool, Option<Usage>) {
        self.precompute.cancel();
        // The provider just proved the local estimate ran low: correct it either way, so the next
        // `prepare` measures (and, with compaction off, refuses) against a truer figure.
        self.ratio = (self.ratio * 0.75).max(budget::MIN_RATIO);
        // `[context] compaction = false` means history is never rewritten and no summary call is
        // paid for — on an overflow as much as on a threshold (`prepare` honours the same switch).
        // The caller reports the overflow instead of retrying.
        if !self.cfg.compaction {
            self.last_media_tokens = budget::estimate_media_tokens(convo);
            return (false, None);
        }

        let initial_text_bytes = budget::estimate_bytes(convo, tools);
        let initial_media_tokens = budget::estimate_media_tokens(convo);
        let mut text_bytes = initial_text_bytes;
        let mut media_tokens = initial_media_tokens;
        let total_tokens =
            |tb: usize, mt: u32, ratio: f32| budget::tokens(tb, ratio).saturating_add(mt);

        let preamble = convo.messages.len().min(1);
        let head_end = (preamble + self.head_len()).min(convo.messages.len());
        let spans = compact::segment(convo, head_end);
        if spans.is_empty() {
            self.last_media_tokens = media_tokens;
            return (false, None);
        }

        let mut summary_usage = None;

        // 1. Aggressive elision of bulky tool results and media attachments.
        //    If multiple turns exist, elide everything before the newest turn; if only one turn
        //    exists, elide bulky results within that turn so single-turn overflows can recover too.
        let elide_end = if spans.len() > 1 {
            spans[spans.len() - 1].start
        } else {
            convo.messages.len()
        };
        let before_elide = total_tokens(text_bytes, media_tokens, self.ratio);
        let bulky_bytes = ((self.cfg.bulky_tokens as f32 * self.ratio) as usize).min(512);
        let elided = compact::elide(
            convo,
            &self.notes,
            head_end,
            elide_end,
            bulky_bytes,
            self.ratio,
            &mut text_bytes,
            &mut media_tokens,
            0,
        );
        let after_elide = total_tokens(text_bytes, media_tokens, self.ratio);
        if elided > 0 {
            self.events.push(CompactionEvent {
                turn,
                kind: CompactionKind::Elided,
                items: elided,
                turns: None,
                before_tokens: before_elide,
                after_tokens: after_elide,
                usage: None,
                error: None,
            });
        }

        // 2. Fold all turns before the newest turn into a summary (or remove them if the summary
        //    call fails or times out).
        let mut folded_count = 0usize;
        if spans.len() > 1 {
            let fold = spans.len() - 1;
            let folded: Vec<TurnSpan> = spans[..fold].to_vec();
            let fold_end = folded[fold - 1].end;
            let (first, last) = (self.turns_gone, self.turns_gone + fold as u32 - 1);
            let before_fold = budget::estimate_tokens(convo, tools, self.ratio);
            let max_bytes = self.share_bytes(self.cfg.summary_share).max(4096);
            let b = f64::from(self.working_tokens());
            let words = ((b * f64::from(self.cfg.summary_share) * 0.75) as u32).max(200);

            let mut prev = self.summary.as_ref().map(|s| s.text.clone());
            if self.head_marker {
                let marker = compact::removal_marker(self.removed);
                prev = Some(match prev {
                    Some(p) => format!("{p}\n{marker}"),
                    None => marker,
                });
            }
            let request =
                summary::render_request(prev.as_deref(), convo, &folded, first, &self.notes);
            let outcome = summary::summarize(
                model,
                summary::system_prompt(words),
                request,
                max_bytes,
                deadline,
            )
            .await;
            folded_count = fold;
            let fold = Fold {
                turn,
                preamble,
                head_end,
                end: fold_end,
                count: fold as u32,
                turns: (first, last),
                before_tokens: before_fold,
            };
            match outcome {
                Ok((text, usage)) => {
                    self.fold_into_summary(convo, tools, fold, text, None, usage);
                    summary_usage = usage;
                }
                Err(error) => self.remove_fold(convo, tools, fold, error),
            }
        }

        let final_text_bytes = budget::estimate_bytes(convo, tools);
        let final_media_tokens = budget::estimate_media_tokens(convo);
        self.last_media_tokens = final_media_tokens;
        let compacted = elided > 0
            || folded_count > 0
            || final_text_bytes < initial_text_bytes
            || final_media_tokens < initial_media_tokens;
        (compacted, summary_usage)
    }

    /// Recalibrate the estimator from what the provider reported for the request just sent (R2),
    /// and stamp the last model turn time for cache-TTL-aware precomputation (MOON-347).
    pub fn observe(&mut self, sent_bytes: usize, usage: Option<&Usage>) {
        self.observe_at(sent_bytes, usage, Instant::now());
    }

    /// [`observe`](Self::observe) with an explicit `at` timestamp (for deterministic cache-TTL tests).
    pub fn observe_at(&mut self, sent_bytes: usize, usage: Option<&Usage>, at: Instant) {
        let media_tokens = std::mem::take(&mut self.last_media_tokens);
        self.last_model_turn_at = Some(at);
        if let Some(u) = usage {
            self.last_request_tokens = budget::request_tokens(u);
            self.ratio = budget::recalibrate_text(self.ratio, sent_bytes, media_tokens, u);
        }
    }

    /// The current bytes-per-token ratio.
    pub fn ratio(&self) -> f32 {
        self.ratio
    }

    /// Forget per-conversation state (`/clear`, FR-019). The calibrated ratio is kept: it describes the
    /// model, not the conversation. Any in-flight background precompute task is aborted.
    pub fn reset(&mut self) {
        self.precompute.cancel();
        self.prepared_delivery.clear();
        self.staleness.clear();
        self.last_request_tokens = None;
        self.last_media_tokens = 0;
        self.last_model_turn_at = None;
        self.notes.clear();
        self.summary = None;
        self.head_summary = false;
        self.head_marker = false;
        self.head_request = false;
        self.request = None;
        self.turns_gone = 0;
        self.removed = 0;
        self.trail = ArtifactTrail::default();
        self.events.clear();
    }

    /// The state a session record needs to resume compaction over `messages`, or `None` when this
    /// conversation holds nothing bee inserted and no call worth a note. Notes for calls no longer in
    /// `messages` are dropped, which keeps the snapshot bounded by the conversation it describes.
    pub fn compaction_snapshot(&self, messages: &[Message]) -> Option<CompactionSnapshot> {
        let live: HashSet<&str> = messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult { call_id, .. } => Some(call_id.as_str()),
                _ => None,
            })
            .collect();
        let snapshot = CompactionSnapshot {
            summary: self.summary.clone(),
            head_summary: self.head_summary,
            head_marker: self.head_marker,
            head_request: self.head_request,
            turns_gone: self.turns_gone,
            removed: self.removed,
            trail: self.trail.clone(),
            notes: self
                .notes
                .iter()
                .filter(|(id, _)| live.contains(id.as_str()))
                .map(|(id, note)| (id.clone(), note.clone()))
                .collect(),
        };
        (snapshot != CompactionSnapshot::default()).then_some(snapshot)
    }

    /// Adopt a resumed record's compaction state for `messages`. The record is untrusted: the head it
    /// claims must be exactly the summary and marker this state would have inserted at those
    /// positions, or nothing is adopted and the conversation compacts as an ordinary one. Any
    /// precompute for the previous conversation is cancelled either way.
    pub fn restore_compaction(
        &mut self,
        snapshot: CompactionSnapshot,
        messages: &[Message],
    ) -> Result<(), String> {
        self.reset();
        validate_snapshot(&snapshot, messages)?;
        let live: HashSet<&str> = messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult { call_id, .. } => Some(call_id.as_str()),
                _ => None,
            })
            .collect();
        self.notes = snapshot
            .notes
            .into_iter()
            .filter(|(id, _)| live.contains(id.as_str()))
            .collect();
        self.summary = snapshot.summary;
        self.staleness.set_checkpoint(
            self.summary
                .as_ref()
                .and_then(|s| s.checkpoint.clone()),
        );
        self.head_summary = snapshot.head_summary;
        self.head_marker = snapshot.head_marker;
        self.head_request = snapshot.head_request;
        self.request = snapshot.head_request.then(|| {
            messages.len().min(1)
                + usize::from(snapshot.head_summary)
                + usize::from(snapshot.head_marker)
        });
        self.turns_gone = snapshot.turns_gone;
        self.removed = snapshot.removed;
        self.trail = snapshot.trail.bounded();
        Ok(())
    }
}

/// The checks [`ContextManager::restore_compaction`] makes before adopting a snapshot.
fn validate_snapshot(s: &CompactionSnapshot, messages: &[Message]) -> Result<(), String> {
    if s.head_summary != s.summary.is_some() {
        return Err("summary state does not match the head it claims".into());
    }
    if (s.head_marker && s.removed == 0) || s.removed > s.turns_gone {
        return Err("removal count does not match the head it claims".into());
    }
    let user_text = |i: usize| match messages.get(i) {
        Some(Message::User { text, .. }) => Some(text.as_str()),
        _ => None,
    };
    let preamble = messages.len().min(1);
    if let Some(summary) = &s.summary {
        let nonce_ok = (8..=64).contains(&summary.nonce.len())
            && summary
                .nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !nonce_ok || summary.first_turn > summary.last_turn || summary.last_turn >= s.turns_gone
        {
            return Err("summary bounds or nonce are invalid".into());
        }
        if !user_text(preamble).is_some_and(|t| t.starts_with(&summary.message_text())) {
            return Err("the conversation does not hold the recorded summary".into());
        }
    }
    if s.head_marker {
        let at = preamble + usize::from(s.head_summary);
        if !user_text(at).is_some_and(|t| t.starts_with(&compact::removal_marker(s.removed))) {
            return Err("the conversation does not hold the recorded removal marker".into());
        }
    }
    if s.head_request {
        let at = preamble + usize::from(s.head_summary) + usize::from(s.head_marker);
        if user_text(at).is_none() {
            return Err("the conversation does not hold the recorded request".into());
        }
    }
    Ok(())
}

/// The tokens the thresholds are shares of: the configured working size, or bee's default, when the
/// budget is larger than that.
fn working_size(budget: &ContextBudget, configured: Option<u32>) -> u32 {
    configured
        .unwrap_or(config::DEFAULT_WORKING_TOKENS)
        .min(budget.tokens())
}

/// Count logical lines in `s` (`0` for empty, otherwise newline count plus trailing partial line).
fn count_lines(s: &str) -> usize {
    if s.is_empty() {
        return 0;
    }
    let newlines = s.bytes().filter(|&b| b == b'\n').count();
    if s.ends_with('\n') {
        newlines
    } else {
        newlines + 1
    }
}

/// Keep recovery actionable after whole turns leave the prompt. The history itself stays outside
/// the conversation; only this fixed-size instruction is added, and only when the session offers
/// the tool that can answer it.
fn with_history_recovery(mut text: String, tools: &[ToolSchema]) -> String {
    if tools.iter().any(|schema| schema.name == "receipt_get") {
        text.push_str(
            "\n[bee: earlier calls may be outside this context. Call receipt_get without `id` to \
             list this session's calls; filter with `call_id`, `tool`, `search`, or `before`, then \
             use the returned receipt `id` to read the result.]",
        );
    }
    text
}

/// The progress or info line for a compaction (contracts/context.md "Progress and info lines"), without
/// the headless indent.
pub fn describe(e: &CompactionEvent, budget_tokens: u32) -> String {
    let k = |t: u32| format!("{:.1}k", f64::from(t) / 1000.0);
    let sizes = format!(
        "({} → {} tokens of {})",
        k(e.before_tokens),
        k(e.after_tokens),
        k(budget_tokens)
    );
    let (a, b) = e.turns.unwrap_or((0, 0));
    match e.kind {
        CompactionKind::Elided => format!("context: elided {} results {sizes}", e.items),
        CompactionKind::Summarized => format!("context: summarized turns {a}–{b} {sizes}"),
        CompactionKind::Removed => format!(
            "context: removed {} turns after summary failure: {}",
            e.items,
            e.error.as_deref().unwrap_or("")
        ),
    }
}

/// `prepare`'s future must be `Send`: the concurrent runner spawns the episode loop.
#[allow(dead_code)]
fn _assert_send(m: &mut ContextManager, c: &mut Conversation, model: &dyn Model) {
    fn send<T: Send>(_: T) {}
    send(m.prepare(c, &[], model, Instant::now(), 0));
}

/// Whether a provider error (as the loops report it) is a refusal for exceeding the context window —
/// the second line of defence when the estimate was low (plan risk 2). The provider adapter decides
/// (Rig's `ErrorReport::is_context_overflow`, which knows each provider's wording) and reports it as
/// [`crate::provider::ModelError::ContextOverflow`], whose text carries
/// [`crate::provider::CONTEXT_OVERFLOW`].
pub fn is_context_overflow(detail: &str) -> bool {
    detail.contains(crate::provider::CONTEXT_OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(window: u32) -> ContextManager {
        let inputs = ContextInputs {
            config: ContextConfig {
                window_tokens: Some(window),
                ..Default::default()
            },
            provider_window: None,
            max_tokens: Some(1024),
        };
        ContextManager::for_session(&inputs, None, "mock/scripted")
            .unwrap()
            .0
    }

    // Switching a session's model recomputes the budget from the new model's window.
    #[test]
    fn retarget_takes_the_new_models_window() {
        let mut ctx = manager(200_000);
        let inputs = ContextInputs {
            provider_window: Some(32_000),
            max_tokens: Some(1024),
            ..Default::default()
        };
        assert_eq!(ctx.retarget(&inputs, "mock/small").unwrap(), None);
        assert_eq!(ctx.budget().window, 32_000);
        let unknown = ContextInputs::default();
        let notice = ctx.retarget(&unknown, "acme/unknown-model").unwrap();
        assert!(notice.is_some_and(|n| n.contains("acme/unknown-model")));
    }

    #[test]
    fn a_result_within_the_cap_is_unchanged() {
        assert_eq!(manager(200_000).cap("hello", None), "hello");
    }

    #[test]
    fn the_cap_is_the_smaller_of_bytes_and_budget_share() {
        // 200k window: 10% of the budget is far above 24,000 bytes, so the byte cap applies.
        assert_eq!(manager(200_000).result_cap(), 24_000);
        // 16k window: budget 16000 - 1024 - 320 = 14656 tokens; 10% × 3 bytes/token = 4396 bytes.
        assert_eq!(manager(16_000).result_cap(), 4_396);
    }

    #[test]
    fn a_cut_never_splits_a_character_and_states_the_original_size() {
        let m = manager(200_000);
        let s = "é".repeat(20_000); // 40,000 bytes
        let out = m.cap(&s, None);
        assert!(
            out.contains("of 40000 bytes"),
            "{}",
            &out[out.len() - 120..]
        );
        assert!(out.starts_with('é'));
        let out = m.cap(&s, Some(100_000));
        assert!(
            out.contains("of 100000 bytes"),
            "the tool's own original size wins"
        );
    }

    // The tail's line-snap window ends at a byte offset. With 31-byte lines of 3-byte characters
    // at the 24,000-byte cap that offset is byte 18520, the middle of a character.
    #[test]
    fn a_cut_of_multibyte_lines_does_not_split_a_character() {
        let m = manager(200_000);
        let line = format!("{}\n", "あ".repeat(10));
        let s = line.repeat(1_000); // 31,000 bytes
        let out = m.cap(&s, None);
        assert!(out.contains("of 31000 bytes"), "{out}");
        assert!(out.starts_with('あ'));
        assert!(out.ends_with("あ\n"));
    }

    // Mixed 1/2/3/4-byte text, at every alignment of the cut points and at two cap sizes.
    #[test]
    fn a_cut_of_mixed_width_text_does_not_split_a_character() {
        for window in [200_000, 16_000] {
            let m = manager(window);
            for pad in 0..48 {
                let unit = format!("{}aé あ😀b\n", "x".repeat(pad % 7));
                let s = format!(
                    "{}{}",
                    "é".repeat(pad),
                    unit.repeat(40_000 / unit.len() + 1)
                );
                let out = m.cap(&s, None);
                assert!(
                    out.contains(&format!("of {} bytes", s.len())),
                    "window {window}, pad {pad}"
                );
                // No newline within the snap window either: one long mixed-width line.
                let flat = s.replace('\n', "😀");
                let out = m.cap(&flat, None);
                assert!(
                    out.contains(&format!("of {} bytes", flat.len())),
                    "window {window}, pad {pad}, one line"
                );
            }
        }
    }

    #[test]
    fn context_overflow_errors_are_recognised() {
        let overflow = crate::provider::ModelError::ContextOverflow(
            "prompt is too long: 210000 tokens > 200000 maximum".into(),
        );
        assert!(is_context_overflow(&overflow.to_string()));
        assert!(!is_context_overflow("provider authentication failed"));
    }
}
