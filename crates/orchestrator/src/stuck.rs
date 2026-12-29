//! Stuck detection (025 US2, contracts/stuck.md, data-model.md "StreakTracker").
//!
//! Both loops observe every call they run, in order, across turns. A model that keeps making the
//! same call gets one reminder, sooner when the call keeps being denied by policy; one that keeps
//! making the same *failing* call is stopped. Identical means the same tool with structurally equal
//! arguments (research R9): bee's `serde_json` keeps objects as sorted maps, so key order and
//! whitespace never make two calls differ.

use crate::{
    conversation::ToolCall,
    notes::{HarnessNote, NoteKind},
};
pub trait Observation {
    fn denial(&self) -> Option<String>;
    fn failed(&self) -> bool;
}
pub use bee_core::runtime_config::{
    ResolvedStuck, StuckConfig, DEFAULT_DENIED_REMIND_AFTER, DEFAULT_REMIND_AFTER,
    DEFAULT_STOP_AFTER,
};

/// What makes two calls the same call.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CallKey(String, String);

impl CallKey {
    fn of(call: &ToolCall) -> CallKey {
        CallKey(call.name.clone(), canonical_json(&call.arguments))
    }
}

/// Serialize a JSON value with object keys sorted, so key order never splits identical calls even
/// when a transitive dependency (e.g. `acp`) enables `serde_json/preserve_order`.
fn canonical_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(k, _)| *k);
            let mut out = String::from("{");
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(val));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, val) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(val));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reminded {
    None,
    General,
    Policy,
}

/// A note for the model, queued by the loop for the start of its next turn.
#[derive(Debug, Clone)]
pub struct Reminder {
    pub kind: NoteKind,
    pub text: String,
    /// The repeated call.
    pub call: ToolCall,
}

impl Reminder {
    /// The note as the turn records it (FR-028).
    pub fn into_note(self) -> HarnessNote {
        HarnessNote::new(self.kind, self.text)
    }
}

/// What one observed call means.
#[derive(Debug, Clone)]
pub enum StuckSignal {
    None,
    Remind(Reminder),
    /// The same failing call has been made `repeats` times in a row: end the run (or exchange).
    Stop {
        tool: String,
        arguments: serde_json::Value,
        repeats: u32,
    },
}

/// The current streak of identical calls (data-model.md).
#[derive(Debug, Clone)]
pub struct StreakTracker {
    cfg: ResolvedStuck,
    /// Whether the policy reminder may point at `finish` (025 US3).
    finish_offered: bool,
    key: Option<CallKey>,
    count: u32,
    failing: u32,
    all_denied: bool,
    reminded: Reminded,
}

impl StreakTracker {
    pub fn new(cfg: ResolvedStuck) -> StreakTracker {
        StreakTracker {
            cfg,
            finish_offered: false,
            key: None,
            count: 0,
            failing: 0,
            all_denied: false,
            reminded: Reminded::None,
        }
    }

    /// Number of consecutive identical calls currently in the active streak.
    pub fn streak_len(&self) -> u32 {
        self.count
    }

    /// The same tracker, whose policy reminder tells the model to call `finish` (025 US3).
    pub fn with_finish_offered(mut self, offered: bool) -> StreakTracker {
        self.finish_offered = offered;
        self
    }

    /// Observe one call that ran (or was refused before running), in execution order.
    pub fn observe(&mut self, call: &ToolCall, outcome: &impl Observation) -> StuckSignal {
        let denial = outcome.denial();
        let denied = denial.is_some();
        let failing = outcome.failed() || denied;
        let key = CallKey::of(call);

        if self.key.as_ref() == Some(&key) {
            self.count += 1;
            self.failing = if failing { self.failing + 1 } else { 0 };
            self.all_denied &= denied;
        } else {
            self.key = Some(key);
            self.count = 1;
            self.failing = u32::from(failing);
            self.all_denied = denied;
            self.reminded = Reminded::None;
        }

        if self.cfg.stop && self.failing == self.cfg.stop_after {
            return StuckSignal::Stop {
                tool: call.name.clone(),
                arguments: call.arguments.clone(),
                repeats: self.failing,
            };
        }
        if self.reminded != Reminded::None {
            return StuckSignal::None;
        }
        if self.all_denied && self.count == self.cfg.denied_remind_after {
            self.reminded = Reminded::Policy;
            return StuckSignal::Remind(Reminder {
                kind: NoteKind::StuckPolicy,
                text: policy_text(
                    &call.name,
                    self.count,
                    denial.as_deref().unwrap_or("denied"),
                    self.finish_offered,
                ),
                call: call.clone(),
            });
        }
        if self.count == self.cfg.remind_after {
            self.reminded = Reminded::General;
            return StuckSignal::Remind(Reminder {
                kind: NoteKind::StuckGeneral,
                text: general_text(&call.name, self.count, self.failing == self.count),
                call: call.clone(),
            });
        }
        StuckSignal::None
    }

    /// Forget the streak (`/clear`).
    pub fn reset(&mut self) {
        *self = StreakTracker::new(self.cfg).with_finish_offered(self.finish_offered);
    }
}

pub fn general_text(tool: &str, n: u32, all_failed: bool) -> String {
    let failing = if all_failed {
        ", and it failed each time"
    } else {
        ""
    };
    format!(
        "[bee] You have called {tool} with the same arguments {n} times in a row{failing}. \
         Repeating it is unlikely to give a different result. Try a different approach: check your \
         assumptions, inspect the error, or use another tool."
    )
}

fn policy_text(tool: &str, n: u32, denial: &str, finish_offered: bool) -> String {
    let ending = if finish_offered {
        "say so and call finish with outcome \"blocked\"."
    } else {
        "say so."
    };
    format!(
        "[bee] {tool} with these arguments was denied {n} times by the session's security policy \
         ({denial}). This is a policy decision, not a transient error: the same call will be denied \
         again. Work within the access you have, or, if you cannot complete the task without it, \
         {ending}"
    )
}
