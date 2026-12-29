use crate::conversation::ToolCall;
use serde::{Deserialize, Serialize};
/// What a [`HarnessNote`] is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteKind {
    /// A sandbox turn note, e.g. "N new passive leads" (019 US8).
    Passive,
    /// A trusted controller requested another model turn.
    Workflow,
    /// The same call has been repeated (025 FR-024).
    StuckGeneral,
    /// The same call keeps being denied by policy (025 FR-026).
    StuckPolicy,
    /// The run ends only through the finish tool (025 FR-035).
    FinishRequired,
    /// The model returned no text and no tool calls (e.g. reasoning-only stop); nudged to continue.
    EmptyTurn,
    /// In-episode exit gate: required tools must succeed before stopping cleanly (MOON-378).
    ExitGate,
}

/// One note in bee's own words, added to the model's input as a user message (025 FR-028).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessNote {
    pub kind: NoteKind,
    pub text: String,
    /// The repeated call a stuck note answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<ToolCall>,
}

impl HarnessNote {
    /// A note with no call attached.
    pub fn new(kind: NoteKind, text: impl Into<String>) -> HarnessNote {
        HarnessNote {
            kind,
            text: text.into(),
            call: None,
        }
    }
}
