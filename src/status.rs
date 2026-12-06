//! Semantic status states and provenance for the TUI, ACP, and future `bee serve` / Rune GUI
//! (MOON-331).
//!
//! ## Design rules
//! - **The agent names a state, never an effect.** The agent reports one of [`StatusState`] plus a
//!   short label (sanitized and capped at [`MAX_STATUS_LABEL_CHARS`]); bee decides how it renders.
//! - **Display only — agent states are claims.** [`StatusSource::Agent`] is always tagged as an
//!   agent claim and never presented as a verified harness result.
//! - **Bee-derived states win.** A [`StatusSource::Bee`] error (such as a kernel denial or failed
//!   call) cannot be cleared by a subsequent agent `success` or `info` claim until the next
//!   exchange starts.
//! - **Milestone celebration is rate-limited.** At most one mascot celebration per
//!   [`MILESTONE_COOLDOWN`] (10 s) for agent-reported milestones; extras update the static badge
//!   only.

use std::time::Duration;

use bee_core::safe_text::safe_line;
use serde::{Deserialize, Serialize};

/// Hard cap on a status label's length in Unicode scalar values.
pub const MAX_STATUS_LABEL_CHARS: usize = 64;

/// Minimum interval between agent-triggered milestone mascot celebrations.
pub const MILESTONE_COOLDOWN: Duration = Duration::from_secs(10);

/// Semantic status state reported by either the agent (`status` tool) or bee itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusState {
    /// Major completion (build passed, task finished, finding confirmed). Plays mascot celebration.
    Milestone,
    /// Notable positive outcome (green).
    Success,
    /// Notable caution or non-fatal issue (yellow).
    Warning,
    /// Notable failure or denial (red).
    Error,
    /// Ongoing background or long-running work (neutral, mascot Working, no flash).
    Working,
    /// Neutral informational status (no flash).
    Info,
}

impl StatusState {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "milestone" => Some(Self::Milestone),
            "success" => Some(Self::Success),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "working" => Some(Self::Working),
            "info" => Some(Self::Info),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Milestone => "milestone",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Working => "working",
            Self::Info => "info",
        }
    }
}

/// Who raised a [`StatusUpdate`]: bee itself (authoritative) or the model (unverified claim).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusSource {
    /// Derived by bee from kernel audit, tool exit, or episode verdict.
    Bee,
    /// Reported by the agent via the `status` tool — treated as an unverified claim.
    Agent,
}

/// One typed status update traveling through `SessionEvent::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusUpdate {
    pub state: StatusState,
    pub label: String,
    pub source: StatusSource,
}

impl StatusUpdate {
    /// Build a sanitized status update from the agent (`StatusSource::Agent`).
    pub fn agent(state: StatusState, raw_label: &str) -> Self {
        Self {
            state,
            label: sanitize_label(raw_label),
            source: StatusSource::Agent,
        }
    }

    /// Build a sanitized status update from bee itself (`StatusSource::Bee`).
    pub fn bee(state: StatusState, raw_label: &str) -> Self {
        Self {
            state,
            label: sanitize_label(raw_label),
            source: StatusSource::Bee,
        }
    }

    /// Whether `self` is allowed to replace `current` within the same exchange.
    ///
    /// A bee-derived `Error` (e.g. a kernel denial) wins over subsequent agent claims until a new
    /// exchange begins or bee itself raises a newer status.
    pub fn overrides(&self, current: &StatusUpdate) -> bool {
        !(current.source == StatusSource::Bee
            && current.state == StatusState::Error
            && self.source == StatusSource::Agent)
    }

    /// Compact badge text for the TUI footer. Agent-raised states are explicitly marked as claims.
    pub fn footer_text(&self) -> String {
        let prefix = match self.source {
            StatusSource::Bee => self.state.as_str().to_string(),
            StatusSource::Agent => format!("claim:{}", self.state.as_str()),
        };
        if self.label.is_empty() {
            prefix
        } else {
            format!("{prefix} · {}", self.label)
        }
    }
}

/// Sanitize an untrusted status label: strip control/ANSI escapes via `safe_inline`, collapse
/// newlines/tabs to spaces, trim, and cap at [`MAX_STATUS_LABEL_CHARS`] chars.
pub fn sanitize_label(raw: &str) -> String {
    let single_line = safe_line(raw);
    let collapsed = single_line.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (count, ch) in collapsed.chars().enumerate() {
        if count >= MAX_STATUS_LABEL_CHARS {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_escapes_and_caps_length() {
        let raw = "\x1b[31mbuild\npassed\t\tnow\x1b[0m";
        let s = sanitize_label(raw);
        assert!(!s.contains('\x1b'));
        assert!(!s.contains('\n'));
        assert!(s.contains("build"));

        let long = "a".repeat(200);
        let capped = sanitize_label(&long);
        assert_eq!(capped.chars().count(), MAX_STATUS_LABEL_CHARS + 1);
        assert!(capped.ends_with('…'));
    }

    #[test]
    fn bee_error_overrides_and_blocks_agent_success_claim() {
        let bee_err = StatusUpdate::bee(StatusState::Error, "policy denied write");
        let agent_ok = StatusUpdate::agent(StatusState::Success, "all good");
        assert!(!agent_ok.overrides(&bee_err));
        assert!(bee_err.overrides(&agent_ok));
        assert!(agent_ok.footer_text().starts_with("claim:success"));
        assert!(bee_err.footer_text().starts_with("error"));
    }
}
