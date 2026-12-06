//! Agent-written milestone plans for durable runs and interactive visibility (MOON-335).
//!
//! A [`Plan`] is the agent's working document of milestones — never a capability grant. Writing a
//! milestone or naming a verification command adds zero permissions; any verification command runs
//! inside the session's existing [`crate::Sandbox`] under the active policy. All milestone text is
//! untrusted model output and is sanitized whenever displayed.

use std::sync::{Arc, Mutex};

use bee_core::safe_text::safe_line;
use serde::{Deserialize, Serialize};

/// Hard cap on milestones in a single plan so untrusted model input cannot grow journal state
/// without bound.
pub const MAX_MILESTONES: usize = 64;
/// Maximum character length of a milestone id.
pub const MAX_ID_CHARS: usize = 64;
/// Maximum character length of a milestone title.
pub const MAX_TITLE_CHARS: usize = 200;
/// Maximum character length of milestone acceptance criteria or a blocked reason.
pub const MAX_TEXT_CHARS: usize = 1000;
/// Maximum character length of a verification command.
pub const MAX_VERIFY_CMD_CHARS: usize = 1000;
/// Hard ceiling on per-milestone durable budget refills per submission.
pub const MAX_MILESTONE_REFILLS: u32 = 32;

/// Lifecycle state of a single milestone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MilestoneStatus {
    Pending,
    InProgress,
    Completed,
    Blocked,
}

impl MilestoneStatus {
    pub fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::InProgress)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in progress",
            Self::Completed => "completed",
            Self::Blocked => "blocked",
        }
    }
}

/// Whether completion was checked by bee or only claimed by the model.
///
/// Unverifiable "done" (`Claimed`) NEVER counts as verified in metrics (MOON-335 / MOON-331).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerificationState {
    #[default]
    Unverified,
    /// Agent marked the milestone done without a harness-runnable acceptance command.
    Claimed,
    /// Harness ran `command` inside the session's sandbox and observed `exit_code == 0`.
    Verified { command: String, exit_code: i32 },
}

impl VerificationState {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { exit_code: 0, .. })
    }

    pub fn is_claimed(&self) -> bool {
        matches!(self, Self::Claimed)
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Claimed => "claimed",
            Self::Verified { .. } => "verified",
        }
    }
}

/// One milestone in the agent's plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Milestone {
    pub id: String,
    pub title: String,
    pub criteria: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_cmd: Option<String>,
    pub status: MilestoneStatus,
    #[serde(default)]
    pub verification: VerificationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    /// Cumulative spend attributed when this milestone completed (best-effort USD estimate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_usd: Option<f64>,
}

/// Structured metrics summary for a plan — the scoring signal for MOON-332.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanMetrics {
    pub total_milestones: u32,
    pub milestones_completed: u32,
    pub milestones_verified: u32,
    pub milestones_claimed: u32,
    pub milestones_blocked: u32,
    pub milestones_open: u32,
    pub total_spend_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_per_milestone: Option<f64>,
}

/// Details emitted when a milestone transitions to [`MilestoneStatus::Completed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MilestoneCompleted {
    pub id: String,
    pub title: String,
    pub verified: bool,
}

/// Typed event emitted whenever a plan changes — consumed by the TUI, `bee acp`, and future GUIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanEvent {
    pub plan: Plan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone_completed: Option<MilestoneCompleted>,
}

/// Shared live handle held by [`crate::tools::ToolDeps`] so `plan`, `finish`, the durable driver,
/// and front-ends observe one consistent plan.
pub type SharedPlan = Arc<Mutex<Plan>>;

/// Create a fresh shared empty plan.
pub fn new_shared_plan() -> SharedPlan {
    Arc::new(Mutex::new(Plan::default()))
}

/// Ordered list of milestones tracked for a run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    #[serde(default)]
    pub milestones: Vec<Milestone>,
    #[serde(default)]
    pub version: u64,
    /// Number of unique milestones that have transitioned to `Completed` (bounded by
    /// [`MAX_MILESTONE_REFILLS`]); drives per-milestone durable budget refills.
    #[serde(default)]
    pub completed_refills: u32,
}

fn validate_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err("milestone id must not be empty".into());
    }
    if trimmed.chars().count() > MAX_ID_CHARS {
        return Err(format!("milestone id must be at most {MAX_ID_CHARS} chars"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(
            "milestone id may contain only ASCII letters, digits, '-', '_', and '.'".into(),
        );
    }
    Ok(trimmed.to_string())
}

fn validate_text(field: &str, value: &str, max_chars: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("milestone {field} must not be empty"));
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!(
            "milestone {field} must be at most {max_chars} chars"
        ));
    }
    Ok(trimmed.to_string())
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.milestones.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&Milestone> {
        self.milestones.iter().find(|m| m.id == id)
    }

    fn get_mut(&mut self, id: &str) -> Result<&mut Milestone, String> {
        self.milestones
            .iter_mut()
            .find(|m| m.id == id)
            .ok_or_else(|| format!("unknown milestone '{id}'"))
    }

    /// Add a new pending milestone.
    pub fn add(
        &mut self,
        id: &str,
        title: &str,
        criteria: &str,
        verify_cmd: Option<&str>,
    ) -> Result<&Milestone, String> {
        if self.milestones.len() >= MAX_MILESTONES {
            return Err(format!(
                "plan already has the maximum of {MAX_MILESTONES} milestones"
            ));
        }
        let id = validate_id(id)?;
        if self.milestones.iter().any(|m| m.id == id) {
            return Err(format!("milestone '{id}' already exists"));
        }
        let title = validate_text("title", title, MAX_TITLE_CHARS)?;
        let criteria = validate_text("criteria", criteria, MAX_TEXT_CHARS)?;
        let verify_cmd = match verify_cmd {
            Some(cmd) if !cmd.trim().is_empty() => {
                Some(validate_text("verify_cmd", cmd, MAX_VERIFY_CMD_CHARS)?)
            }
            _ => None,
        };
        self.milestones.push(Milestone {
            id,
            title,
            criteria,
            verify_cmd,
            status: MilestoneStatus::Pending,
            verification: VerificationState::Unverified,
            blocked_reason: None,
            spend_usd: None,
        });
        self.version = self.version.saturating_add(1);
        Ok(self.milestones.last().expect("just pushed"))
    }

    /// Mark milestone `id` as `InProgress`. Any other `InProgress` milestone returns to `Pending`
    /// so the UI and harness always have a single unambiguous active milestone.
    pub fn start(&mut self, id: &str) -> Result<&Milestone, String> {
        if !self.milestones.iter().any(|m| m.id == id) {
            return Err(format!("unknown milestone '{id}'"));
        }
        for m in &mut self.milestones {
            if m.id == id {
                if m.status == MilestoneStatus::Completed {
                    return Err(format!("milestone '{id}' is already completed"));
                }
                m.status = MilestoneStatus::InProgress;
                m.blocked_reason = None;
            } else if m.status == MilestoneStatus::InProgress {
                m.status = MilestoneStatus::Pending;
            }
        }
        self.version = self.version.saturating_add(1);
        Ok(self.get(id).expect("checked above"))
    }

    /// Update a milestone's title and/or criteria (used by both the `plan` tool and TUI editing).
    pub fn update(
        &mut self,
        id: &str,
        title: Option<&str>,
        criteria: Option<&str>,
    ) -> Result<&Milestone, String> {
        let new_title = match title {
            Some(t) => Some(validate_text("title", t, MAX_TITLE_CHARS)?),
            None => None,
        };
        let new_criteria = match criteria {
            Some(c) => Some(validate_text("criteria", c, MAX_TEXT_CHARS)?),
            None => None,
        };
        if new_title.is_none() && new_criteria.is_none() {
            return Err("update requires title and/or criteria".into());
        }
        let m = self.get_mut(id)?;
        if let Some(t) = new_title {
            m.title = t;
        }
        if let Some(c) = new_criteria {
            m.criteria = c;
        }
        self.version = self.version.saturating_add(1);
        Ok(self.get(id).expect("exists"))
    }

    /// Mark milestone `id` completed with harness-verified command exit 0.
    ///
    /// Returns `(completed_event, newly_completed)`. Only the first transition to `Completed`
    /// increments `completed_refills` so re-completing cannot mint extra budget.
    pub fn complete_verified(
        &mut self,
        id: &str,
        command: String,
        exit_code: i32,
        spend_usd: Option<f64>,
    ) -> Result<(MilestoneCompleted, bool), String> {
        if exit_code != 0 {
            return Err(format!(
                "milestone '{id}' verification command exited with status {exit_code}"
            ));
        }
        let m = self.get_mut(id)?;
        let newly_completed = m.status != MilestoneStatus::Completed;
        m.status = MilestoneStatus::Completed;
        m.verification = VerificationState::Verified { command, exit_code };
        m.blocked_reason = None;
        if spend_usd.is_some() {
            m.spend_usd = spend_usd;
        }
        let ev = MilestoneCompleted {
            id: m.id.clone(),
            title: m.title.clone(),
            verified: true,
        };
        if newly_completed {
            self.completed_refills = self
                .completed_refills
                .saturating_add(1)
                .min(MAX_MILESTONE_REFILLS);
        }
        self.version = self.version.saturating_add(1);
        Ok((ev, newly_completed))
    }

    /// Mark milestone `id` completed as an unverified agent claim (no runnable acceptance command).
    ///
    /// Returns `(completed_event, newly_completed)`.
    pub fn complete_claimed(
        &mut self,
        id: &str,
        spend_usd: Option<f64>,
    ) -> Result<(MilestoneCompleted, bool), String> {
        let m = self.get_mut(id)?;
        let newly_completed = m.status != MilestoneStatus::Completed;
        m.status = MilestoneStatus::Completed;
        m.verification = VerificationState::Claimed;
        m.blocked_reason = None;
        if spend_usd.is_some() {
            m.spend_usd = spend_usd;
        }
        let ev = MilestoneCompleted {
            id: m.id.clone(),
            title: m.title.clone(),
            verified: false,
        };
        if newly_completed {
            self.completed_refills = self
                .completed_refills
                .saturating_add(1)
                .min(MAX_MILESTONE_REFILLS);
        }
        self.version = self.version.saturating_add(1);
        Ok((ev, newly_completed))
    }

    /// Mark milestone `id` blocked with a mandatory reason.
    pub fn block(&mut self, id: &str, reason: &str) -> Result<&Milestone, String> {
        let reason = validate_text("blocked reason", reason, MAX_TEXT_CHARS)?;
        let m = self.get_mut(id)?;
        if m.status == MilestoneStatus::Completed {
            return Err(format!("milestone '{id}' is already completed"));
        }
        m.status = MilestoneStatus::Blocked;
        m.blocked_reason = Some(reason);
        self.version = self.version.saturating_add(1);
        Ok(self.get(id).expect("exists"))
    }

    /// All milestones still open (`Pending` or `InProgress`).
    pub fn open_milestones(&self) -> Vec<&Milestone> {
        self.milestones
            .iter()
            .filter(|m| m.status.is_open())
            .collect()
    }

    /// True if at least one milestone is still `Pending` or `InProgress`.
    pub fn has_open_milestones(&self) -> bool {
        self.milestones.iter().any(|m| m.status.is_open())
    }

    /// The currently active milestone (`InProgress`), falling back to the first `Pending` one.
    pub fn current_milestone(&self) -> Option<&Milestone> {
        self.milestones
            .iter()
            .find(|m| m.status == MilestoneStatus::InProgress)
            .or_else(|| {
                self.milestones
                    .iter()
                    .find(|m| m.status == MilestoneStatus::Pending)
            })
    }

    pub fn completed_count(&self) -> u32 {
        self.milestones
            .iter()
            .filter(|m| m.status == MilestoneStatus::Completed)
            .count() as u32
    }

    pub fn verified_count(&self) -> u32 {
        self.milestones
            .iter()
            .filter(|m| m.status == MilestoneStatus::Completed && m.verification.is_verified())
            .count() as u32
    }

    pub fn claimed_count(&self) -> u32 {
        self.milestones
            .iter()
            .filter(|m| m.status == MilestoneStatus::Completed && m.verification.is_claimed())
            .count() as u32
    }

    /// Compute the milestone metrics summary for this plan (MOON-335 / MOON-332).
    pub fn metrics_summary(&self, total_spend_usd: f64) -> PlanMetrics {
        let total = self.milestones.len() as u32;
        let completed = self.completed_count();
        let verified = self.verified_count();
        let claimed = self.claimed_count();
        let blocked = self
            .milestones
            .iter()
            .filter(|m| m.status == MilestoneStatus::Blocked)
            .count() as u32;
        let open = self.open_milestones().len() as u32;
        let usd_per_milestone = (completed > 0).then(|| total_spend_usd / f64::from(completed));
        PlanMetrics {
            total_milestones: total,
            milestones_completed: completed,
            milestones_verified: verified,
            milestones_claimed: claimed,
            milestones_blocked: blocked,
            milestones_open: open,
            total_spend_usd,
            usd_per_milestone,
        }
    }

    /// Compact one-line summary for TUI header / status strip, with all untrusted model text
    /// sanitized through [`safe_line`].
    pub fn compact_status_line(&self) -> Option<String> {
        if self.milestones.is_empty() {
            return None;
        }
        let done = self.completed_count();
        let total = self.milestones.len();
        match self.current_milestone() {
            Some(cur) => Some(format!(
                "plan {done}/{total} · {}: {}",
                safe_line(&cur.id),
                safe_line(&cur.title)
            )),
            None => Some(format!(
                "plan {done}/{total} ({} verified, {} claimed)",
                self.verified_count(),
                self.claimed_count()
            )),
        }
    }

    /// Multi-line human-readable display of the plan with every untrusted field sanitized.
    pub fn format_for_display(&self) -> String {
        if self.milestones.is_empty() {
            return "Plan: (empty)".to_string();
        }
        let mut lines = vec![format!(
            "Plan ({}/{} completed · {} verified, {} claimed):",
            self.completed_count(),
            self.milestones.len(),
            self.verified_count(),
            self.claimed_count()
        )];
        for m in &self.milestones {
            let tag = match m.status {
                MilestoneStatus::Pending => "[pending]".to_string(),
                MilestoneStatus::InProgress => "[in progress]".to_string(),
                MilestoneStatus::Completed => format!("[done: {}]", m.verification.badge()),
                MilestoneStatus::Blocked => match &m.blocked_reason {
                    Some(r) => format!("[blocked: {}]", safe_line(r)),
                    None => "[blocked]".to_string(),
                },
            };
            lines.push(format!(
                "  - {} {} {} (criteria: {})",
                safe_line(&m.id),
                tag,
                safe_line(&m.title),
                safe_line(&m.criteria)
            ));
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_lifecycle_verified_vs_claimed_and_metrics() {
        let mut plan = Plan::default();
        plan.add("m1", "Build parser", "cargo test passes", Some("true"))
            .unwrap();
        plan.add("m2", "Write docs", "README updated", None)
            .unwrap();
        plan.add("m3", "Deploy", "prod healthy", None).unwrap();

        assert!(plan.has_open_milestones());
        plan.start("m1").unwrap();
        assert_eq!(plan.current_milestone().unwrap().id, "m1");

        // Verified completion refills once; non-zero exit is rejected.
        assert!(plan
            .complete_verified("m1", "false".into(), 1, Some(0.5))
            .is_err());
        let (ev1, newly1) = plan
            .complete_verified("m1", "true".into(), 0, Some(0.5))
            .unwrap();
        assert!(newly1 && ev1.verified);
        assert_eq!(plan.completed_refills, 1);

        // Re-completing m1 does NOT mint a second refill.
        let (_, newly_again) = plan
            .complete_verified("m1", "true".into(), 0, Some(0.5))
            .unwrap();
        assert!(!newly_again);
        assert_eq!(plan.completed_refills, 1);

        // Claimed completion NEVER counts as verified.
        let (ev2, newly2) = plan.complete_claimed("m2", Some(1.5)).unwrap();
        assert!(newly2 && !ev2.verified);
        assert_eq!(plan.completed_refills, 2);

        plan.block("m3", "no prod credentials").unwrap();
        assert!(!plan.has_open_milestones());

        let metrics = plan.metrics_summary(3.0);
        assert_eq!(metrics.total_milestones, 3);
        assert_eq!(metrics.milestones_completed, 2);
        assert_eq!(metrics.milestones_verified, 1);
        assert_eq!(metrics.milestones_claimed, 1);
        assert_eq!(metrics.milestones_blocked, 1);
        assert_eq!(metrics.milestones_open, 0);
        assert!((metrics.usd_per_milestone.unwrap() - 1.5).abs() < 1e-9);
    }

    #[test]
    fn display_sanitizes_control_sequences() {
        let mut plan = Plan::default();
        plan.add("m1", "Title\x1b[31mRED\x1b[0m", "Line1\nLine2", None)
            .unwrap();
        let display = plan.format_for_display();
        assert!(!display.contains('\x1b'));
        let compact = plan.compact_status_line().unwrap();
        assert!(!compact.contains('\x1b'));
        assert!(!compact.contains('\n'));
    }
}
