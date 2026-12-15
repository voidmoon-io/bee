//! Shared REPL/TUI presentation: call identities, compact call cards, session ledger, verbosity,
//! and the slash-command router used by both front-ends.
//!
//! Presentation identities are scoped independently of model messages and recovery tokens.

use std::time::{Duration, Instant};

use bee_core::AuditEvent;
use time::OffsetDateTime;

use crate::provider::{Conversation, ToolCall, Usage};
use crate::repl::{
    audit_summary, build_transcript, history_summary, lock_state, run_http_command, skills_summary,
    tools_summary, ExchangeResult, MetaCommand, ReplConfig, ReplOutput, ReplSession, HELP_TEXT,
};
use crate::safe_text::{safe_block, safe_line};
use crate::sandbox::Sandbox;
use crate::tools::{ToolRegistry, ToolResult};
use crate::transcript::{CompactionEvent, EpisodeTranscript, TranscriptTurn};
use crate::viz::glyph;

/// Max characters of compact JSON arguments shown on a fallback call card.
const MAX_CARD_ARG_CHARS: usize = 80;
/// Max characters of a fallback first-line outcome shown on a call card.
const MAX_CARD_OUTCOME_CHARS: usize = 80;
/// Max lines of tool output shown in `Verbose` mode before eliding the rest.
const MAX_VERBOSE_RESULT_LINES: usize = 40;
/// Max preview lines shown under a failed call card in `Quiet`/`Normal` mode.
const MAX_ERROR_PREVIEW_LINES: usize = 5;

/// Default filename for `/save` when no path argument is supplied.
pub const DEFAULT_SAVE_PATH: &str = "bee-session.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationId {
    pub submission: String,
    pub turn: u32,
    pub call: String,
}

#[derive(Debug, Clone)]
pub struct CallContext {
    pub invocation: InvocationId,
    pub parent: Option<InvocationId>,
    pub replay: bool,
    pub depth: usize,
}

impl CallContext {
    pub fn new(
        submission: &str,
        turn: u32,
        call: &str,
        parent: Option<&str>,
        replay: bool,
        depth: usize,
    ) -> Self {
        let identity = |call: &str| InvocationId {
            submission: submission.into(),
            turn,
            call: call.into(),
        };
        Self {
            invocation: identity(call),
            parent: parent.map(identity),
            replay,
            depth,
        }
    }
}

#[derive(Debug, Clone)]
pub enum CallOutcome {
    Running,
    Completed {
        result: Box<ToolResult>,
        audit: Vec<AuditEvent>,
    },
    Unresolved {
        detail: String,
    },
}

#[derive(Debug, Clone)]
pub struct CallEvent {
    pub context: CallContext,
    pub call: ToolCall,
    pub outcome: CallOutcome,
}

impl CallEvent {
    /// Full details remain available via `/show <n>`, including arguments, receipts, and raw audit.
    pub fn text(&self) -> String {
        let status = match &self.outcome {
            CallOutcome::Running => "running",
            CallOutcome::Completed { result, .. } if result.is_error => "error",
            CallOutcome::Completed { .. } => "completed",
            CallOutcome::Unresolved { .. } => "UNRESOLVED",
        };
        let replay = if self.context.replay { " [replay]" } else { "" };
        let mut text = format!(
            "{} {} [{}]{replay}\narguments: {}",
            self.call.name, self.context.invocation.call, status, self.call.arguments
        );
        if self.call.name == "codemode" {
            if let Some(source) = self.call.arguments.get("source").and_then(|v| v.as_str()) {
                let lang = match crate::script::ScriptLanguage::parse(
                    self.call.arguments.get("language").and_then(|v| v.as_str()),
                ) {
                    Ok(crate::script::ScriptLanguage::Python) => "Python",
                    _ => "TypeScript",
                };
                text.push_str(&format!("\n{lang}:\n{source}"));
            }
        } else if self.call.name == "vbash" {
            if let Some(cmd) = self
                .call
                .arguments
                .get("command")
                .or_else(|| self.call.arguments.get("script"))
                .and_then(|v| v.as_str())
            {
                text.push_str(&format!("\nvbash:\n{cmd}"));
            }
        }
        match &self.outcome {
            CallOutcome::Running => {}
            CallOutcome::Unresolved { detail } => text.push_str(&format!("\n{detail}")),
            CallOutcome::Completed { result, audit } => {
                text.push_str(&format!("\n{}", result.content));
                if let Some(receipt) = &result.receipt_id {
                    text.push_str(&format!("\nreceipt: {receipt}"));
                }
                for event in audit {
                    text.push_str(&format!(
                        "\naudit: {}",
                        serde_json::to_string(event).expect("audit serializes")
                    ));
                }
            }
        }
        if self.context.depth > 0 {
            let indent = "    ".repeat(self.context.depth);
            text.lines()
                .map(|line| format!("{indent}{line}"))
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            text
        }
    }
}

// --- Verbosity ----------------------------------------------------------------------------------

/// Presentation verbosity shared by the inline REPL and the TUI (`repl-look-and-feel` 08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verbosity {
    /// Failures and denials only.
    Quiet,
    /// Compact one-line call cards, error previews, and human denial lines (default).
    #[default]
    Normal,
    /// Call cards plus full arguments, up to 40 lines of output, and every audit event.
    Verbose,
}

impl Verbosity {
    pub fn as_str(self) -> &'static str {
        match self {
            Verbosity::Quiet => "quiet",
            Verbosity::Normal => "normal",
            Verbosity::Verbose => "verbose",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "quiet" | "q" => Some(Verbosity::Quiet),
            "normal" | "n" | "off" => Some(Verbosity::Normal),
            "verbose" | "v" | "on" => Some(Verbosity::Verbose),
            _ => None,
        }
    }

    /// `/verbose` with no argument toggles between `Verbose` and `Normal`.
    pub fn toggle(self) -> Self {
        match self {
            Verbosity::Verbose => Verbosity::Normal,
            Verbosity::Quiet | Verbosity::Normal => Verbosity::Verbose,
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Verbosity::Quiet => 0,
            Verbosity::Normal => 1,
            Verbosity::Verbose => 2,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Verbosity::Quiet,
            2 => Verbosity::Verbose,
            _ => Verbosity::Normal,
        }
    }
}

// --- Session-scoped numbered call ledger (`/show <n>`) ------------------------------------------

/// One session-numbered tool call stored for `/show <n>`.
#[derive(Debug, Clone)]
pub struct RecordedCard {
    /// 1-based session call number shown on the compact card (`#1`, `#2`, ...).
    pub number: usize,
    pub event: CallEvent,
    pub duration: Option<Duration>,
}

/// Ordered ledger of tool calls seen in a session, indexed 1..=len for `/show <n>`.
#[derive(Debug, Default)]
pub struct CallLedger {
    cards: Vec<RecordedCard>,
    next_plain: u32,
}

impl CallLedger {
    /// Record or update a grouped [`CallEvent`] by its [`InvocationId`]. Returns its 1-based `#n`.
    pub fn record_event(&mut self, event: CallEvent, duration: Option<Duration>) -> usize {
        if let Some(existing) = self
            .cards
            .iter_mut()
            .find(|c| c.event.context.invocation == event.context.invocation)
        {
            existing.event = event;
            if duration.is_some() {
                existing.duration = duration;
            }
            return existing.number;
        }
        let number = self.cards.len() + 1;
        self.cards.push(RecordedCard {
            number,
            event,
            duration,
        });
        number
    }

    /// Record the start of a plain (`tool_call`) invocation. Returns its 1-based `#n` and id.
    pub fn begin_plain(
        &mut self,
        name: &str,
        arguments: &serde_json::Value,
    ) -> (usize, InvocationId) {
        self.next_plain = self.next_plain.saturating_add(1);
        let call_id = format!("call-{}", self.next_plain);
        let context = CallContext::new("repl", self.next_plain, &call_id, None, false, 0);
        let invocation = context.invocation.clone();
        let event = CallEvent {
            context,
            call: ToolCall {
                id: call_id,
                name: name.to_string(),
                arguments: arguments.clone(),
                signature: None,
            },
            outcome: CallOutcome::Running,
        };
        let number = self.record_event(event, None);
        (number, invocation)
    }

    /// Complete a plain invocation (updating its `Running` entry when `id` matches, else appending
    /// a fresh entry). Returns its 1-based `#n` and the completed [`CallEvent`].
    pub fn finish_plain(
        &mut self,
        id: Option<InvocationId>,
        name: &str,
        arguments: &serde_json::Value,
        result: ToolResult,
        audit: Vec<AuditEvent>,
        duration: Option<Duration>,
    ) -> (usize, CallEvent) {
        let context = match id {
            Some(inv) => CallContext {
                invocation: inv,
                parent: None,
                replay: false,
                depth: 0,
            },
            None => {
                self.next_plain = self.next_plain.saturating_add(1);
                let call_id = format!("call-{}", self.next_plain);
                CallContext::new("repl", self.next_plain, &call_id, None, false, 0)
            }
        };
        let event = CallEvent {
            call: ToolCall {
                id: context.invocation.call.clone(),
                name: name.to_string(),
                arguments: arguments.clone(),
                signature: None,
            },
            context,
            outcome: CallOutcome::Completed {
                result: Box::new(result),
                audit,
            },
        };
        let number = self.record_event(event.clone(), duration);
        (number, event)
    }

    /// Look up the 1-based call `#n`.
    pub fn get(&self, number: usize) -> Option<&RecordedCard> {
        number.checked_sub(1).and_then(|idx| self.cards.get(idx))
    }

    /// The most recently recorded call.
    pub fn last(&self) -> Option<&RecordedCard> {
        self.cards.last()
    }

    pub fn len(&self) -> usize {
        self.cards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cards.is_empty()
    }

    pub fn clear(&mut self) {
        self.cards.clear();
        self.next_plain = 0;
    }
}

// --- Compact call cards (shared by inline REPL and TUI) -----------------------------------------

/// Semantic classification of one rendered line belonging to a call card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardLineKind {
    Running,
    Success,
    Error,
    Preview,
    Detail,
    Denial,
    Audit,
    DiffAdd,
    DiffDel,
}

/// One pre-sanitized line of a compact call card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardLine {
    pub kind: CardLineKind,
    pub text: String,
}

/// Compact inline diff preview for successful `edit_file` / `write_file` cards (Cockpit v2).
/// Shows up to 3 removed and 3 added lines so file edits are legible without opening `/show`.
fn compact_edit_diff(indent: &str, tool: &str, args: &serde_json::Value) -> Vec<CardLine> {
    let mut out = Vec::new();
    let clip = |s: &str| {
        let clean = safe_line(s);
        let truncated: String = clean.chars().take(72).collect();
        if clean.chars().count() > 72 {
            format!("{truncated}…")
        } else {
            truncated
        }
    };
    if tool == "edit_file" {
        let old = args
            .get("old_string")
            .or_else(|| args.get("old_text"))
            .or_else(|| args.get("old"))
            .and_then(|v| v.as_str());
        let new = args
            .get("new_string")
            .or_else(|| args.get("new_text"))
            .or_else(|| args.get("new"))
            .and_then(|v| v.as_str());
        if let Some(old_s) = old {
            let old_lines: Vec<&str> = old_s.lines().collect();
            for line in old_lines.iter().take(3) {
                out.push(CardLine {
                    kind: CardLineKind::DiffDel,
                    text: format!("{indent}  - {}", clip(line)),
                });
            }
            if old_lines.len() > 3 {
                out.push(CardLine {
                    kind: CardLineKind::Preview,
                    text: format!("{indent}  … -{} more line(s)", old_lines.len() - 3),
                });
            }
        }
        if let Some(new_s) = new {
            let new_lines: Vec<&str> = new_s.lines().collect();
            for line in new_lines.iter().take(3) {
                out.push(CardLine {
                    kind: CardLineKind::DiffAdd,
                    text: format!("{indent}  + {}", clip(line)),
                });
            }
            if new_lines.len() > 3 {
                out.push(CardLine {
                    kind: CardLineKind::Preview,
                    text: format!("{indent}  … +{} more line(s)", new_lines.len() - 3),
                });
            }
        }
    } else if tool == "write_file" {
        if let Some(content) = args.get("content").and_then(|v| v.as_str()) {
            let new_lines: Vec<&str> = content.lines().collect();
            for line in new_lines.iter().take(3) {
                out.push(CardLine {
                    kind: CardLineKind::DiffAdd,
                    text: format!("{indent}  + {}", clip(line)),
                });
            }
            if new_lines.len() > 3 {
                out.push(CardLine {
                    kind: CardLineKind::Preview,
                    text: format!("{indent}  … +{} more line(s)", new_lines.len() - 3),
                });
            }
        }
    }
    out
}

/// Format a call card according to `verbosity`. Every line is sanitized via [`safe_line`] /
/// [`safe_block`] and uses only glyphs from [`crate::viz::glyph`].
pub fn render_call_card(
    number: usize,
    event: &CallEvent,
    duration: Option<Duration>,
    verbosity: Verbosity,
) -> Vec<CardLine> {
    let indent = "    ".repeat(event.context.depth);
    let replay = if event.context.replay {
        " [replay]"
    } else {
        ""
    };
    let name = safe_line(&event.call.name);
    let target_part = format_target(&event.call.name, &event.call.arguments);
    let dur = duration
        .map(|d| format!("  {:.1}s", d.as_secs_f64()))
        .unwrap_or_default();

    let mut lines = Vec::new();
    match &event.outcome {
        CallOutcome::Running => {
            if verbosity == Verbosity::Quiet {
                return lines;
            }
            lines.push(CardLine {
                kind: CardLineKind::Running,
                text: format!(
                    "{indent}{} #{number} {name}{target_part}{replay}",
                    glyph::ARROW
                ),
            });
            if verbosity == Verbosity::Verbose {
                let raw_args = event.call.arguments.to_string();
                let args = safe_line(&raw_args);
                if args != "{}" && args != "null" {
                    lines.push(CardLine {
                        kind: CardLineKind::Detail,
                        text: format!("{indent}  args: {args}"),
                    });
                }
            }
        }
        CallOutcome::Unresolved { detail } => {
            let first = safe_line(detail.lines().next().unwrap_or("unresolved"));
            lines.push(CardLine {
                kind: CardLineKind::Error,
                text: format!(
                    "{indent}{} #{number} {name}{target_part} → unresolved: {first}{replay}",
                    glyph::WARN
                ),
            });
            if verbosity == Verbosity::Verbose {
                for extra in safe_block(detail).lines().skip(1) {
                    lines.push(CardLine {
                        kind: CardLineKind::Detail,
                        text: format!("{indent}  {extra}"),
                    });
                }
            }
        }
        CallOutcome::Completed { result, audit } => {
            let (mark, kind) = if result.is_error {
                (glyph::CROSS, CardLineKind::Error)
            } else {
                (glyph::CHECK, CardLineKind::Success)
            };

            let outcome = match crate::repl::summary::outcome(
                &event.call.name,
                &event.call.arguments,
                result,
            ) {
                Some(s) => s,
                None => fallback_outcome(result),
            };

            let show_card = match verbosity {
                Verbosity::Quiet => result.is_error,
                Verbosity::Normal | Verbosity::Verbose => true,
            };

            if show_card {
                let primary = if name.is_empty() {
                    format!("{indent}{mark} {outcome}{dur}")
                } else {
                    format!("{indent}{mark} #{number} {name}{target_part} → {outcome}{replay}{dur}")
                };
                lines.push(CardLine {
                    kind,
                    text: primary,
                });

                match verbosity {
                    Verbosity::Verbose => {
                        let raw_args = event.call.arguments.to_string();
                        let args = safe_line(&raw_args);
                        if !name.is_empty() && args != "{}" && args != "null" {
                            lines.push(CardLine {
                                kind: CardLineKind::Detail,
                                text: format!("{indent}  args: {args}"),
                            });
                        }
                        let body_text = if result.content.trim().is_empty() {
                            "(no output)".to_string()
                        } else {
                            safe_block(&result.content).into_owned()
                        };
                        let body_lines: Vec<&str> = body_text.lines().collect();
                        let shown = body_lines.len().min(MAX_VERBOSE_RESULT_LINES);
                        for bl in &body_lines[..shown] {
                            lines.push(CardLine {
                                kind: CardLineKind::Detail,
                                text: format!("{indent}  {bl}"),
                            });
                        }
                        if body_lines.len() > shown {
                            let more = body_lines.len() - shown;
                            lines.push(CardLine {
                                kind: CardLineKind::Preview,
                                text: format!(
                                    "{indent}  … {more} more line(s) (/show {number} for full output)"
                                ),
                            });
                        }
                    }
                    Verbosity::Normal | Verbosity::Quiet => {
                        if result.is_error {
                            let preview = crate::repl::summary::preview(&event.call.name, result);
                            for pl in preview.iter().take(MAX_ERROR_PREVIEW_LINES) {
                                lines.push(CardLine {
                                    kind: CardLineKind::Preview,
                                    text: format!("{indent}  {pl}"),
                                });
                            }
                            if !name.is_empty() && result.content.lines().count() > 1 {
                                lines.push(CardLine {
                                    kind: CardLineKind::Preview,
                                    text: format!("{indent}  (/show {number} for full output)"),
                                });
                            }
                        } else if verbosity == Verbosity::Normal
                            && matches!(event.call.name.as_str(), "edit_file" | "write_file")
                        {
                            lines.extend(compact_edit_diff(
                                &indent,
                                &event.call.name,
                                &event.call.arguments,
                            ));
                        }
                    }
                }
            }

            // Kernel denials ALWAYS surface as human lines regardless of verbosity (Principle 2).
            for ev in audit {
                if ev.decision == "denied" {
                    lines.push(CardLine {
                        kind: CardLineKind::Denial,
                        text: format!(
                            "{indent}  {} DENIED {} {}",
                            glyph::WARN,
                            safe_line(&ev.op),
                            safe_line(&ev.target)
                        ),
                    });
                } else if verbosity == Verbosity::Verbose {
                    lines.push(CardLine {
                        kind: CardLineKind::Audit,
                        text: format!(
                            "{indent}  audit {} {} {}",
                            safe_line(&ev.decision),
                            safe_line(&ev.op),
                            safe_line(&ev.target)
                        ),
                    });
                }
            }
        }
    }
    lines
}

fn format_target(name: &str, arguments: &serde_json::Value) -> String {
    let t = target_text(name, arguments);
    if t.is_empty() {
        t
    } else {
        format!(" {t}")
    }
}

/// What a call is about, without a leading space: the tool's own summary when it has one, else its
/// scalar arguments as `key=value` pairs. Raw JSON is never shown: braces and quotes are noise on a
/// one-line card, and `/show N` still has the exact arguments.
fn target_text(name: &str, arguments: &serde_json::Value) -> String {
    if name.is_empty() {
        return String::new();
    }
    match crate::repl::summary::target(name, arguments) {
        Some(t) if !t.is_empty() => t,
        _ => clip_line(&generic_target(arguments), MAX_CARD_ARG_CHARS),
    }
}

/// `id=job-1 limit=20 …` from an argument object: scalars only, each string clipped, nested values
/// counted rather than printed. Untrusted text goes through [`safe_line`].
fn generic_target(arguments: &serde_json::Value) -> String {
    const MAX_VALUE_CHARS: usize = 40;
    let serde_json::Value::Object(map) = arguments else {
        return match arguments {
            serde_json::Value::Null => String::new(),
            other => safe_line(&other.to_string()).into_owned(),
        };
    };
    let mut parts = Vec::new();
    let mut nested = 0usize;
    for (key, value) in map {
        let shown = match value {
            serde_json::Value::String(v) => {
                let v = safe_line(v);
                let one: String = v.split_whitespace().collect::<Vec<_>>().join(" ");
                if one.chars().count() > MAX_VALUE_CHARS {
                    let kept: String = one.chars().take(MAX_VALUE_CHARS).collect();
                    format!("{kept}…")
                } else {
                    one
                }
            }
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Null => continue,
            serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                nested += 1;
                continue;
            }
        };
        parts.push(format!("{}={shown}", safe_line(key)));
    }
    if nested > 0 {
        parts.push(format!("+{nested} more"));
    }
    parts.join(" ")
}

/// The first meaningful line of a result, for tools with no outcome summary (see
/// [`crate::repl::summary::meaningful_lines`]). Bee's receipt banner (`[Bee receipt: sha256:…]`) is
/// provenance for the model, not news for the operator, so it is skipped.
fn fallback_outcome(result: &ToolResult) -> String {
    let lines = crate::repl::summary::meaningful_lines(result);
    let first = lines
        .first()
        .copied()
        .unwrap_or(if result.is_error { "failed" } else { "done" });
    clip_line(&safe_line(first), MAX_CARD_OUTCOME_CHARS)
}

/// How a call stands, for the styled head line of a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadStatus {
    Running,
    Ok,
    Failed,
    Unresolved,
}

/// The first line of a call card, split into parts so a front-end can style each one (only the
/// status mark carries color; the result is muted) and fit the line to its width instead of
/// wrapping. Every string is already sanitized. [`render_call_card`]'s plain `text` stays the
/// transcript form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardHead {
    pub status: HeadStatus,
    pub number: usize,
    pub depth: usize,
    pub name: String,
    pub target: String,
    pub outcome: Option<String>,
    pub duration: Option<Duration>,
    pub replay: bool,
}

impl CardHead {
    /// The status mark: `✓`, `✗`, `⚠`, or `▸` while running.
    pub fn mark(&self) -> &'static str {
        match self.status {
            HeadStatus::Running => glyph::ARROW,
            HeadStatus::Ok => glyph::CHECK,
            HeadStatus::Failed => glyph::CROSS,
            HeadStatus::Unresolved => glyph::WARN,
        }
    }

    /// The tool as shown: shell commands read as `$ cargo test`, everything else by name.
    pub fn label(&self) -> &str {
        if self.name == "bash" {
            "$"
        } else {
            &self.name
        }
    }
}

/// The styled head of [`render_call_card`]'s first line, or `None` for a nameless plain call.
pub fn card_head(number: usize, event: &CallEvent, duration: Option<Duration>) -> Option<CardHead> {
    let name = safe_line(&event.call.name).into_owned();
    if name.is_empty() {
        return None;
    }
    let (status, outcome) = match &event.outcome {
        CallOutcome::Running => (HeadStatus::Running, None),
        CallOutcome::Unresolved { detail } => {
            let first = safe_line(detail.lines().next().unwrap_or("unresolved")).into_owned();
            (HeadStatus::Unresolved, Some(format!("unresolved: {first}")))
        }
        CallOutcome::Completed { result, .. } => {
            let outcome =
                crate::repl::summary::outcome(&event.call.name, &event.call.arguments, result)
                    .unwrap_or_else(|| fallback_outcome(result));
            let status = if result.is_error {
                HeadStatus::Failed
            } else {
                HeadStatus::Ok
            };
            (status, Some(outcome))
        }
    };
    Some(CardHead {
        status,
        number,
        depth: event.context.depth,
        name,
        target: target_text(&event.call.name, &event.call.arguments),
        outcome,
        duration,
        replay: event.context.replay,
    })
}

fn clip_line(s: &str, max: usize) -> String {
    let one_line: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > max {
        let kept: String = one_line.chars().take(max).collect();
        format!("{kept}…")
    } else {
        one_line
    }
}

// --- Shared session ledger (inline REPL + TUI transcript accumulation) --------------------------

/// Session-lifetime accumulator shared by the inline REPL and the full-screen TUI so `/save`,
/// `/audit`, `/history`, `/retry`, and `--save` produce identical results in both front-ends.
pub struct SessionLedger {
    pub started_at: OffsetDateTime,
    pub start: Instant,
    pub turns: Vec<TranscriptTurn>,
    pub audit_trail: Vec<AuditEvent>,
    pub compactions: Vec<CompactionEvent>,
    pub usage_total: Option<Usage>,
    pub exchanges: u32,
    pub total_tool_calls: u32,
    pub total_denials: u32,
    pub message_log: Vec<String>,
    pub last_user_message: Option<String>,
    /// Where each completed exchange began in the conversation, for `/undo`.
    pub exchange_starts: Vec<usize>,
    #[cfg(feature = "durable-sessions")]
    pub durable_budget: Option<crate::session::driver::Budget>,
}

impl Default for SessionLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionLedger {
    pub fn new() -> Self {
        Self {
            started_at: OffsetDateTime::now_utc(),
            start: Instant::now(),
            turns: Vec::new(),
            audit_trail: Vec::new(),
            compactions: Vec::new(),
            usage_total: None,
            exchanges: 0,
            total_tool_calls: 0,
            total_denials: 0,
            message_log: Vec::new(),
            last_user_message: None,
            exchange_starts: Vec::new(),
            #[cfg(feature = "durable-sessions")]
            durable_budget: None,
        }
    }

    /// Start from a resumed conversation: its user messages are what `/history` and `/retry` see.
    pub fn seed(&mut self, messages: &[crate::provider::Message]) {
        self.message_log = messages
            .iter()
            .filter_map(|m| match m {
                crate::provider::Message::User { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        self.last_user_message = self.message_log.last().cloned();
    }

    /// Record a non-command user prompt for `/history` and `/retry`.
    pub fn record_user_message(&mut self, line: &str) {
        let s = line.to_string();
        self.last_user_message = Some(s.clone());
        self.message_log.push(s);
    }

    /// Fold one completed [`ExchangeResult`] into the session totals and transcript history.
    pub fn record_exchange(&mut self, result: ExchangeResult) {
        self.exchanges += 1;
        self.total_tool_calls += result.tool_calls;
        self.total_denials += result.denials;
        if let Some(u) = result.usage {
            self.usage_total = Some(self.usage_total.map_or(u, |acc| acc + u));
        }
        #[cfg(feature = "durable-sessions")]
        if let Some(budget) = result.durable_budget {
            self.durable_budget
                .get_or_insert_with(Default::default)
                .reservations
                .extend(budget.reservations);
        }
        for mut t in result.turns {
            t.index = self.turns.len() as u32;
            self.turns.push(t);
        }
        self.audit_trail.extend(result.audit);
        self.compactions.extend(result.compactions);
    }

    /// Build a snapshot [`EpisodeTranscript`] of the session so far (for `/save`).
    pub fn snapshot_transcript(
        &self,
        model_id: &str,
        config: &ReplConfig,
        sandbox: &Sandbox,
    ) -> EpisodeTranscript {
        let mut transcript = build_transcript(
            model_id,
            self.started_at,
            self.start,
            &self.turns,
            &self.audit_trail,
            self.usage_total,
            &self.compactions,
            #[cfg(feature = "durable-sessions")]
            self.durable_budget.clone(),
        );
        transcript.consents = config
            .escalation
            .as_ref()
            .map(|e| e.config.operator.log())
            .unwrap_or_default();
        transcript.mcp_audit = sandbox.mcp_audit().clone();
        transcript.audit_health = sandbox.audit_health();
        transcript
    }

    /// Finalize into a [`ReplSession`] on exit (for `--save` in both inline REPL and TUI).
    pub async fn into_session(
        self,
        conversation: Conversation,
        model_id: &str,
        config: &ReplConfig,
        sandbox: &mut Sandbox,
    ) -> ReplSession {
        let mut transcript = build_transcript(
            model_id,
            self.started_at,
            self.start,
            &self.turns,
            &self.audit_trail,
            self.usage_total,
            &self.compactions,
            #[cfg(feature = "durable-sessions")]
            self.durable_budget.clone(),
        );
        transcript.consents = config
            .escalation
            .as_ref()
            .map(|e| e.config.operator.log())
            .unwrap_or_default();
        transcript.mcp_audit = sandbox.finish_mcp_audit().await;
        transcript.audit_health = sandbox.audit_health();
        ReplSession {
            conversation,
            exchanges: self.exchanges,
            total_tool_calls: self.total_tool_calls,
            total_denials: self.total_denials,
            transcript: Some(transcript),
        }
    }
}

// --- Shared slash-command router (inline REPL + TUI) --------------------------------------------

/// What the front-end's outer loop should do after executing a slash command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandAction {
    /// Command handled locally; remain idle at the prompt.
    Handled,
    /// Command produced a prompt to send to the model (`/skill <name>`, `/retry`).
    Send(String),
    /// Switch the active model profile mid-session (`/model <alias>`).
    SwitchModel(String),
    /// Compact older conversation turns on demand (`/compact`).
    Compact,
    /// End the session (`/quit`, `/exit`).
    Quit,
}

/// Rewrite the session record, if this session has one that was already written, after a command
/// changed the conversation.
fn save_history(
    conversation: &Conversation,
    registry: &ToolRegistry,
    config: &ReplConfig,
    model_id: &str,
    output: &dyn ReplOutput,
) {
    if let Some(hist) = &config.history {
        let ctx = crate::repl::session_context(model_id, &conversation.system, registry);
        if let Err(e) = hist.save_if_persisted(
            &conversation.messages,
            crate::repl::compaction_snapshot(config, &conversation.messages),
            &ctx,
        ) {
            output.error(&format!("session record: {e}"));
        }
    }
}

/// Execute one parsed [`MetaCommand`] identically for both the inline REPL and the full-screen TUI.
#[allow(clippy::too_many_arguments)]
pub fn execute_meta_command(
    cmd: MetaCommand,
    conversation: &mut Conversation,
    ledger: &mut SessionLedger,
    registry: &ToolRegistry,
    sandbox: &Sandbox,
    config: &ReplConfig,
    model_id: &str,
    output: &dyn ReplOutput,
) -> CommandAction {
    match cmd {
        MetaCommand::Quit => CommandAction::Quit,
        MetaCommand::Help => {
            output.info(HELP_TEXT);
            CommandAction::Handled
        }
        MetaCommand::Audit => {
            output.info(&audit_summary(&ledger.audit_trail));
            CommandAction::Handled
        }
        MetaCommand::Tools => {
            output.info(&tools_summary(registry));
            CommandAction::Handled
        }
        MetaCommand::Policy => {
            output.info(&format!("policy: {}", config.policy_label));
            CommandAction::Handled
        }
        MetaCommand::Mcp => {
            output.info(
                config
                    .mcp_summary
                    .as_deref()
                    .unwrap_or("MCP: not configured"),
            );
            CommandAction::Handled
        }
        MetaCommand::Skill(None) => {
            output.info(&skills_summary(&config.skills));
            CommandAction::Handled
        }
        MetaCommand::Skill(Some(name)) => match config.skills.get(&name) {
            Some(skill) => match skill.body() {
                Ok(body) => {
                    output.info(&format!("loaded skill '{name}' into the conversation."));
                    output.markdown(&body);
                    CommandAction::Send(crate::tools::skill::load_message(
                        &skill.name,
                        &body,
                        &serde_json::Value::Null,
                    ))
                }
                Err(e) => {
                    output.error(&format!("skill '{name}': {e}"));
                    CommandAction::Handled
                }
            },
            None => {
                output.error(&format!("unknown skill '{name}'. try /skill to list them."));
                CommandAction::Handled
            }
        },
        MetaCommand::System(None) => {
            output.info(&format!("system prompt:\n{}", conversation.system));
            CommandAction::Handled
        }
        MetaCommand::System(Some(text)) => {
            #[cfg(feature = "durable-sessions")]
            if config.durable.is_some() {
                output.error(
                    "durable sessions bind the system prompt; start a new session to change it",
                );
                return CommandAction::Handled;
            }
            conversation.system = text;
            save_history(conversation, registry, config, model_id, output);
            output.info("system prompt updated.");
            CommandAction::Handled
        }
        MetaCommand::Undo(turn_arg) => {
            let (msg, is_err) = crate::repl::apply_undo(
                conversation,
                &mut ledger.exchange_starts,
                &mut ledger.message_log,
                &mut ledger.last_user_message,
                model_id,
                registry,
                config,
                turn_arg.as_deref(),
            );
            if is_err {
                output.error(&msg);
            } else {
                output.info(&msg);
            }
            CommandAction::Handled
        }
        MetaCommand::Redo => {
            let (msg, is_err) = crate::repl::apply_redo(config);
            if is_err {
                output.error(&msg);
            } else {
                output.info(&msg);
            }
            CommandAction::Handled
        }
        MetaCommand::Diff(turn_arg) => {
            let (msg, is_err) = crate::repl::apply_diff(turn_arg.as_deref(), config);
            if is_err {
                output.error(&msg);
            } else {
                output.info(&msg);
            }
            CommandAction::Handled
        }
        MetaCommand::History => {
            output.info(&history_summary(&ledger.message_log));
            CommandAction::Handled
        }
        MetaCommand::Http(cmd) => {
            let (msg, is_err) = run_http_command(config.http_pane.as_deref(), cmd);
            if is_err {
                output.error(&msg);
            } else {
                output.info(&msg);
            }
            CommandAction::Handled
        }
        MetaCommand::Retry => match &ledger.last_user_message {
            Some(m) => CommandAction::Send(m.clone()),
            None => {
                output.error("nothing to retry yet.");
                CommandAction::Handled
            }
        },
        MetaCommand::Clear => {
            #[cfg(feature = "durable-sessions")]
            if config.durable.is_some() {
                output.error(
                    "durable history is retained; start a new session for an empty conversation",
                );
                return CommandAction::Handled;
            }
            conversation.messages.clear();
            ledger.exchange_starts.clear();
            ledger.message_log.clear();
            ledger.last_user_message = None;
            lock_state(config).reset();
            if let Some(store_arc) = &config.snapshots {
                let _ = store_arc.lock().unwrap_or_else(|e| e.into_inner()).clear();
            }
            save_history(conversation, registry, config, model_id, output);
            output.clear_history();
            output.info("conversation history cleared (system prompt kept).");
            CommandAction::Handled
        }
        MetaCommand::Save(path) => {
            let path = path.unwrap_or_else(|| DEFAULT_SAVE_PATH.to_string());
            let transcript = ledger.snapshot_transcript(model_id, config, sandbox);
            match std::fs::write(&path, transcript.to_json()) {
                Ok(()) => output.info(&format!("saved transcript to {path}")),
                Err(e) => output.error(&format!("could not write {path}: {e}")),
            }
            CommandAction::Handled
        }
        MetaCommand::Credits => {
            let summary =
                crate::credits::cached_summary(&config.credits, &config.configured_models);
            output.info(summary.trim_end());
            CommandAction::Handled
        }
        MetaCommand::Show(arg) => {
            let calls_arc = lock_state(config).calls.clone();
            let calls = calls_arc.lock().expect("call ledger");
            if calls.is_empty() {
                output.error("no tool calls recorded yet.");
                return CommandAction::Handled;
            }
            let card = match arg.as_deref() {
                None => calls.last(),
                Some(raw) => {
                    let trimmed = raw.trim().trim_start_matches('#');
                    match trimmed.parse::<usize>() {
                        Ok(n) if n >= 1 => match calls.get(n) {
                            Some(c) => Some(c),
                            None => {
                                output.error(&format!(
                                    "no call #{n} (recorded: 1..={})",
                                    calls.len()
                                ));
                                return CommandAction::Handled;
                            }
                        },
                        _ => {
                            output
                                .error(&format!("invalid call number '{raw}' (usage: /show [n])"));
                            return CommandAction::Handled;
                        }
                    }
                }
            };
            if let Some(card) = card {
                output.info(&card.event.text());
            }
            CommandAction::Handled
        }
        MetaCommand::Verbose(arg) => {
            let verbosity_arc = lock_state(config).verbosity.clone();
            let cur = Verbosity::from_u8(verbosity_arc.load(std::sync::atomic::Ordering::SeqCst));
            let next = match arg.as_deref() {
                None => cur.toggle(),
                Some(raw) => match Verbosity::parse(raw) {
                    Some(v) => v,
                    None => {
                        output.error(&format!(
                            "unknown verbosity '{raw}' (expected: quiet, normal, verbose)"
                        ));
                        return CommandAction::Handled;
                    }
                },
            };
            verbosity_arc.store(next.to_u8(), std::sync::atomic::Ordering::SeqCst);
            output.set_verbosity(next);
            output.info(&format!("verbosity: {}", next.as_str()));
            CommandAction::Handled
        }
        MetaCommand::Model(None) => {
            if config.model_profiles.is_empty() {
                output.info(&format!(
                    "active model: {model_id}\n\
                     no secondary profiles configured. Add `[providers.<alias>]` entries in \
                     ~/.config/bee/config.toml to switch models mid-session."
                ));
            } else {
                let mut lines = vec![format!("models (active: {model_id}):")];
                for p in &config.model_profiles {
                    let marker = if p.model_id == model_id { "*" } else { " " };
                    lines.push(format!("  {marker} {:<16} {}", p.alias, p.model_id));
                }
                lines.push("use `/model <alias>` to switch mid-session.".into());
                output.info(&lines.join("\n"));
            }
            CommandAction::Handled
        }
        MetaCommand::Model(Some(alias)) => {
            #[cfg(feature = "durable-sessions")]
            if config.durable.is_some() {
                output.error(
                    "durable sessions bind the session model; start a new session to change it",
                );
                return CommandAction::Handled;
            }
            let needle = alias.trim();
            if let Some(profile) = config
                .model_profiles
                .iter()
                .find(|p| p.alias == needle || p.model_id == needle)
            {
                CommandAction::SwitchModel(profile.alias.clone())
            } else if config.model_profiles.is_empty() {
                output.error(
                    "no switchable profiles configured; add `[providers.<alias>]` in ~/.config/bee/config.toml",
                );
                CommandAction::Handled
            } else {
                let available: Vec<&str> = config
                    .model_profiles
                    .iter()
                    .map(|p| p.alias.as_str())
                    .collect();
                output.error(&format!(
                    "unknown model profile '{needle}'. available: {}",
                    available.join(", ")
                ));
                CommandAction::Handled
            }
        }
        MetaCommand::Compact => {
            #[cfg(feature = "durable-sessions")]
            if config.durable.is_some() {
                output.error("durable sessions are not compacted; start a new session instead");
                return CommandAction::Handled;
            }
            CommandAction::Compact
        }
        MetaCommand::Unknown(c) => {
            output.error(&format!("unknown command: {c} (try /help)"));
            CommandAction::Handled
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_targets_show_scalars_as_key_value_never_json() {
        let args = serde_json::json!({
            "id": "job-7",
            "limit": 20,
            "follow": true,
            "skip": null,
            "filters": ["a", "b"],
            "opts": { "x": 1 },
            "note": "x".repeat(60),
            "evil\u{1b}[2J": "v\u{1b}]0;t\u{7}",
        });
        let t = generic_target(&args);
        assert!(
            t.contains("id=job-7") && t.contains("limit=20") && t.contains("follow=true"),
            "{t}"
        );
        assert!(!t.contains("skip"), "nulls are dropped: {t}");
        assert!(t.ends_with("+2 more"), "nested values are counted: {t}");
        assert!(t.contains(&format!("note={}…", "x".repeat(40))), "{t}");
        assert!(!t.contains('\u{1b}') && !t.contains('{'), "{t:?}");
        assert_eq!(generic_target(&serde_json::Value::Null), "");
        assert_eq!(generic_target(&serde_json::json!("bare")), "\"bare\"");
    }

    #[test]
    fn fallback_outcomes_skip_receipts_and_name_empty_results() {
        assert_eq!(fallback_outcome(&ToolResult::ok("")), "done");
        assert_eq!(fallback_outcome(&ToolResult::error("\n")), "failed");
        let mut r =
            ToolResult::ok("[Bee receipt: sha256:ab; records tool output, not verification]");
        r.receipt_id = Some("sha256:ab".into());
        assert_eq!(
            fallback_outcome(&r),
            "done",
            "a banner with no body and no newline"
        );
        let mut r = ToolResult::ok("[Bee receipt: sha256:ab; x]\n\n  killed job-7\n");
        r.receipt_id = Some("sha256:ab".into());
        assert_eq!(fallback_outcome(&r), "killed job-7");
    }

    fn sample_read_event(idx: usize, path: &str, lines: &str, depth: usize) -> CallEvent {
        CallEvent {
            context: CallContext::new(
                "req",
                0,
                &format!("call-{idx}"),
                (depth > 0).then_some("parent"),
                false,
                depth,
            ),
            call: ToolCall {
                id: format!("call-{idx}"),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": path }),
                signature: None,
            },
            outcome: CallOutcome::Completed {
                result: Box::new(ToolResult::ok(lines.to_string())),
                audit: vec![],
            },
        }
    }

    #[test]
    fn codemode_batch_reading_five_files_renders_under_eight_lines_in_normal_mode() {
        let mut ledger = CallLedger::default();
        let parent = CallEvent {
            context: CallContext::new("req", 0, "parent", None, false, 0),
            call: ToolCall {
                id: "parent".into(),
                name: "codemode".into(),
                arguments: serde_json::json!({ "source": "# inspect five files\nfor f in files: read_file(f)\n" }),
                signature: None,
            },
            outcome: CallOutcome::Completed {
                result: Box::new(ToolResult::ok("done")),
                audit: vec![],
            },
        };
        let mut all_lines = Vec::new();
        let n0 = ledger.record_event(parent.clone(), None);
        all_lines.extend(render_call_card(n0, &parent, None, Verbosity::Normal));
        for i in 1..=5 {
            let ev = sample_read_event(i, &format!("src/f{i}.rs"), "a\nb\nc\nd\ne\nf\n", 1);
            let n = ledger.record_event(ev.clone(), None);
            all_lines.extend(render_call_card(n, &ev, None, Verbosity::Normal));
        }
        assert!(
            all_lines.len() <= 8,
            "expected <= 8 lines for 5-file codemode batch, got {}:\n{all_lines:#?}",
            all_lines.len()
        );
        // Full detail via CallLedger matches CallEvent::text() byte-for-byte.
        let card2 = ledger.get(2).expect("call #2");
        assert_eq!(
            card2.event.text(),
            sample_read_event(1, "src/f1.rs", "a\nb\nc\nd\ne\nf\n", 1).text()
        );
    }

    #[test]
    fn verbosity_levels_change_card_detail_while_always_showing_denials() {
        let audit = vec![
            AuditEvent {
                ts: "2026-11-29T00:00:00Z".into(),
                scope_id: None,
                cgroup_id: 0,
                executor_cgroup_id: None,
                pid: None,
                tgid: None,
                op: "file_open".into(),
                decision: "allowed".into(),
                errno: 0,
                target: "/tmp/ok".into(),
                access: None,
            },
            AuditEvent {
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
            },
        ];
        let ev = CallEvent {
            context: CallContext::new("req", 0, "c1", None, false, 0),
            call: ToolCall {
                id: "c1".into(),
                name: "read_file".into(),
                arguments: serde_json::json!({ "path": "src/a.rs" }),
                signature: None,
            },
            outcome: CallOutcome::Completed {
                result: Box::new(ToolResult::ok("line 1\nline 2\n".to_string())),
                audit,
            },
        };

        let quiet = render_call_card(1, &ev, None, Verbosity::Quiet);
        assert_eq!(quiet.len(), 1, "quiet shows only denial: {quiet:?}");
        assert_eq!(quiet[0].kind, CardLineKind::Denial);
        assert!(quiet[0].text.contains("DENIED file_open /etc/shadow"));

        let normal = render_call_card(1, &ev, None, Verbosity::Normal);
        assert_eq!(
            normal.len(),
            2,
            "normal shows 1 card + 1 denial: {normal:?}"
        );
        assert!(normal[0].text.contains("#1 read_file src/a.rs → 2 lines"));
        assert_eq!(normal[1].kind, CardLineKind::Denial);

        let verbose = render_call_card(1, &ev, None, Verbosity::Verbose);
        let texts: Vec<&str> = verbose.iter().map(|l| l.text.as_str()).collect();
        assert!(
            texts.iter().any(|t| t.contains("line 1")),
            "verbose includes output body: {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("audit allowed file_open /tmp/ok")),
            "verbose includes allowed audit: {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("DENIED file_open /etc/shadow")),
            "verbose includes denial: {texts:?}"
        );
    }

    #[test]
    fn codemode_event_text_labels_typescript_by_default_and_python_when_explicit() {
        let ts_ev = CallEvent {
            context: CallContext::new("req", 0, "c1", None, false, 0),
            call: ToolCall {
                id: "c1".into(),
                name: "codemode".into(),
                arguments: serde_json::json!({ "source": "return 1;" }),
                signature: None,
            },
            outcome: CallOutcome::Running,
        };
        assert!(ts_ev.text().contains("\nTypeScript:\nreturn 1;"));
        assert!(!ts_ev.text().contains("\nPython:\n"));

        let py_ev = CallEvent {
            context: CallContext::new("req", 0, "c2", None, false, 0),
            call: ToolCall {
                id: "c2".into(),
                name: "codemode".into(),
                arguments: serde_json::json!({ "source": "1", "language": "python" }),
                signature: None,
            },
            outcome: CallOutcome::Running,
        };
        assert!(py_ev.text().contains("\nPython:\n1"));
    }
}
