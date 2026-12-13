//! The honeycomb status grid (003-visual-render, FR-026, US7): a compact pass/fail dot grid for
//! batch/episode output. The [`dot_cell`] helper is shared with the render pipeline's `DotGrid`
//! widget so both surfaces draw dots identically (analysis finding I2).

use crate::transcript::EpisodeStatus;
use crate::viz::glyph::{DOT_FAIL, DOT_PASS, DOT_SKIP};
use crate::viz::palette::{self, POLLEN, SMOKE, STING};

/// A dot's colored state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Skip,
}

impl Status {
    /// Map an [`EpisodeStatus`] to a grid status (contracts/honeycomb.md table). `Completed`/
    /// `Captured` pass; hard failures and `NotCaptured` fail; a text-only turn is neutral.
    pub fn from_episode(status: &EpisodeStatus) -> Status {
        match status {
            EpisodeStatus::Completed
            | EpisodeStatus::Captured { .. }
            | EpisodeStatus::Finished {
                outcome: crate::tools::finish::FinishOutcome::Completed,
                ..
            } => Status::Pass,
            EpisodeStatus::NoToolCalls => Status::Skip,
            EpisodeStatus::Timeout
            | EpisodeStatus::ApiError { .. }
            | EpisodeStatus::InfraError { .. }
            | EpisodeStatus::NotCaptured
            | EpisodeStatus::Terminated { .. }
            | EpisodeStatus::ContextExhausted { .. }
            | EpisodeStatus::Stuck { .. }
            | EpisodeStatus::Finished { .. }
            | EpisodeStatus::EndedWithoutFinish
            | EpisodeStatus::BudgetExhausted
            | EpisodeStatus::SpendCapReached { .. }
            | EpisodeStatus::Parked { .. }
            | EpisodeStatus::Paused { .. } => Status::Fail,
        }
    }
}

/// The `(glyph, SGR code)` for a status dot — the single place dot appearance is decided, shared by
/// [`status_grid`] and the render pipeline's `DotGrid` widget (finding I2).
pub fn dot_cell(status: Status) -> (&'static str, &'static str) {
    match status {
        Status::Pass => (DOT_PASS, POLLEN),
        Status::Fail => (DOT_FAIL, STING),
        Status::Skip => (DOT_SKIP, SMOKE),
    }
}

/// Render a colored status dot (honors `NO_COLOR` via [`palette::paint`]).
pub fn dot(status: Status) -> String {
    let (glyph, code) = dot_cell(status);
    palette::paint(code, glyph)
}

/// Render the pass/fail dot grid: each row is `name  <dots>  N/M pass`, names left-aligned to the
/// widest name, the fraction right-aligned. `rows` pairs a scenario name with its per-attempt
/// statuses. Colors suppressed under `NO_COLOR` (AS-3); glyphs always present.
pub fn status_grid(rows: &[(String, Vec<Status>)]) -> String {
    let name_w = rows
        .iter()
        .map(|(n, _)| n.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (name, dots) in rows {
        let pass = dots.iter().filter(|s| matches!(s, Status::Pass)).count();
        let total = dots.len();
        let dot_str: Vec<String> = dots.iter().map(|s| dot(*s)).collect();
        out.push_str(&format!(
            "  {name:<name_w$}   {}    {pass}/{total} pass\n",
            dot_str.join(" "),
        ));
    }
    out
}
