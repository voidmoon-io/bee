//! Common live conversation policy. The host supplies tool outcomes and renders decisions.
use super::{Message, Usage, CONTEXT_OVERFLOW};
use crate::notes::{HarnessNote, NoteKind};
use std::collections::BTreeSet;
/// Returns `true` when the latest assistant turn declared tool calls that do not all have a
/// matching `Message::ToolResult` after it (e.g. a multi-call turn cut short by timeout after
/// call 1 of 2). Sending a follow-up user flush prompt in that state would violate provider
/// tool_use/tool_result pairing rules and fail with HTTP 400.
pub fn convo_has_unmatched_tool_calls(messages: &[Message]) -> bool {
    let Some((assistant_idx, tool_calls)) =
        messages
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, m)| match m {
                Message::Assistant { tool_calls, .. } => Some((i, tool_calls)),
                _ => None,
            })
    else {
        return false;
    };
    if tool_calls.is_empty() {
        return false;
    }
    let answered: std::collections::HashSet<&str> = messages[assistant_idx + 1..]
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        })
        .collect();
    tool_calls
        .iter()
        .any(|tc| !answered.contains(tc.id.as_str()))
}

pub use super::FINISH_REMINDER;

/// What the model is told when it emits an empty turn (no text and no tool calls).
pub const EMPTY_TURN_REMINDER: &str = "[bee] Your previous response contained no text and no tool \
    calls. Continue working by calling a tool, or call finish if the task is done.";

/// Maximum empty-turn recovery nudges per episode before falling through to normal termination.
pub const MAX_EMPTY_TURN_RETRIES: u32 = 3;

/// Maximum in-episode exit-gate reminders injected before allowing the episode to end (MOON-378).
pub const MAX_EXIT_GATE_REMINDERS: u32 = 2;

pub fn missing_required_tools<'a>(
    required: &'a [String],
    succeeded: &std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    let mut missing = Vec::new();
    for tool in required {
        if !succeeded.contains(tool.as_str()) && !missing.contains(&tool.as_str()) {
            missing.push(tool.as_str());
        }
    }
    missing
}

/// What is still missing when the model calls `finish(completed)`: that call is itself the
/// successful `finish`, so a `required_tools = ["finish"]` entry is met by it.
pub fn unmet_at_finish<'a>(
    required: &'a [String],
    succeeded: &std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    let mut missing = missing_required_tools(required, succeeded);
    missing.retain(|t| *t != "finish");
    missing
}

fn exit_gate_reminder(missing: &[&str], custom_prompt: Option<&str>) -> String {
    let list = missing.join(", ");
    match custom_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(prompt) => format!(
            "[bee] Before finishing, you must still successfully invoke the following required tool(s): {list}. {prompt}"
        ),
        None => format!(
            "[bee] Before finishing, you must still successfully invoke the following required tool(s): {list}. Invoke them now while you still have full context, then finish."
        ),
    }
}

#[derive(Default)]
pub struct ReplyGate {
    empty: u32,
    reminded: bool,
    gate: u32,
}
pub enum Decision {
    Remind(HarnessNote),
    MissingFinish,
    Done,
}
impl ReplyGate {
    /// Resolve a committed prose reply. Queued human input takes precedence
    /// over a generated follow-up, and neither waives the required finish tool.
    pub fn committed(
        pending_input: bool,
        steering: Option<String>,
        finish: bool,
        reminded: bool,
    ) -> Option<Decision> {
        if pending_input {
            return None;
        }
        if let Some(text) = steering {
            return Some(Decision::Remind(HarnessNote::new(NoteKind::Workflow, text)));
        }
        let mut gate = Self {
            reminded,
            ..Self::default()
        };
        Some(gate.reply(finish, false, &[], &BTreeSet::new(), None))
    }
    pub fn enforce(&mut self, missing: &[&str], prompt: Option<&str>) -> Option<String> {
        if missing.is_empty() || self.gate >= MAX_EXIT_GATE_REMINDERS {
            return None;
        }
        self.gate += 1;
        Some(exit_gate_reminder(missing, prompt))
    }
    pub fn reply(
        &mut self,
        finish: bool,
        empty: bool,
        required: &[String],
        succeeded: &BTreeSet<String>,
        prompt: Option<&str>,
    ) -> Decision {
        if finish && empty && self.empty < MAX_EMPTY_TURN_RETRIES {
            self.empty += 1;
            return Decision::Remind(HarnessNote::new(NoteKind::EmptyTurn, EMPTY_TURN_REMINDER));
        }
        if finish && std::mem::replace(&mut self.reminded, true) {
            return Decision::MissingFinish;
        }
        let missing = if finish {
            unmet_at_finish(required, succeeded)
        } else {
            missing_required_tools(required, succeeded)
        };
        if let Some(mut msg) = self.enforce(&missing, prompt) {
            if finish {
                msg.push(' ');
                msg.push_str(FINISH_REMINDER);
            }
            return Decision::Remind(HarnessNote::new(NoteKind::ExitGate, msg));
        }
        if finish {
            Decision::Remind(HarnessNote::new(NoteKind::FinishRequired, FINISH_REMINDER))
        } else {
            Decision::Done
        }
    }
}

#[derive(Default)]
pub struct OverflowRecovery(bool);
impl OverflowRecovery {
    pub fn compact(&mut self, detail: &str) -> bool {
        detail.contains(CONTEXT_OVERFLOW) && !std::mem::replace(&mut self.0, true)
    }
}
/// Transcript totals include adopted summaries. Financial settlement happens
/// once on the provider receipt, even if a background summary is discarded.
#[derive(Default)]
pub struct Accounting {
    pub total: Option<Usage>,
    pub summaries: Option<Usage>,
}
impl Accounting {
    pub fn observe(&mut self, usage: Option<Usage>, summary: bool) {
        let Some(u) = usage else { return };
        self.total = Some(self.total.map_or(u, |v| v + u));
        if summary {
            self.summaries = Some(self.summaries.map_or(u, |v| v + u));
        }
    }
}
