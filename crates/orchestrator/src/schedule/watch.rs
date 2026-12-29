//! How a wakeup that waits for a [`Condition`] keeps checking: how often, and when to stop.
//!
//! Nothing runs between checks. The gap grows with the wait, so a build that takes a minute is noticed
//! within seconds and a deploy that takes a day costs a few checks an hour.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Something to wait for. Stored with the wakeup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "on", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// CI finishes, pass or fail, on a pull request, commit or Actions run.
    Ci { target: String },
    /// `url` stops answering with a 2xx status.
    UrlDown { url: String },
    /// `url` answers with a 2xx status.
    UrlUp { url: String },
    /// A background job of this session ends.
    Job { id: String },
    /// A codemode script returns `wake: true`.
    Script { source: String },
}

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// Not yet. `state` is what a script keeps for its next run.
    Waiting { seen: String, state: Option<Value> },
    /// It looks so, but one bad answer is often a blip: look again before waking anyone.
    Suspect { seen: String },
    /// The wait is over.
    Met { seen: String },
    /// The check did not work. `lasting`: trying again will not help.
    Failed { why: String, lasting: bool },
}

impl Condition {
    /// The longest bee goes between checks when the agent does not say: a site that goes down is news
    /// at once, while most of what else is waited for takes a while.
    pub fn longest_gap(&self) -> i64 {
        match self {
            Condition::UrlDown { .. } => 60,
            Condition::Ci { .. } => 120,
            _ => 300,
        }
    }

    /// Ends the sentence "waiting until …".
    pub fn describe(&self) -> String {
        match self {
            Condition::Ci { target } => format!("CI finishes on {target}"),
            Condition::UrlDown { url } => format!("{url} stops answering with a 2xx status"),
            Condition::UrlUp { url } => format!("{url} answers with a 2xx status"),
            Condition::Job { id } => format!("background job {id} ends"),
            Condition::Script { .. } => "its script says to wake".into(),
        }
    }
}

/// The closest together an agent may ask for checks.
pub const MIN_CHECK_SECS: i64 = 15;
/// The gap between checks starts here.
const FIRST_GAP_SECS: i64 = 30;
/// How soon a site that looks down is looked at again.
const CONFIRM_SECS: i64 = 15;
/// A check that keeps failing is tried less and less often, down to this.
const MAX_RETRY_SECS: i64 = 15 * 60;
/// A check that has failed this often, for this long, will not be tried for ever: the agent is woken to
/// deal with it. Both, so that an hour off the network does not end every wait there is.
const GIVE_UP_FAILURES: u32 = 5;
const GIVE_UP_SECS: i64 = 30 * 60;
/// Checks due within this share of their own gap are made together, and never earlier than
/// [`MAX_SLACK_SECS`]: one wake of the machine instead of several.
const SLACK_SHARE: i64 = 5;
const MAX_SLACK_SECS: i64 = 30;

/// The waiting half of a wakeup with a condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    pub condition: Condition,
    /// Seconds between checks, when the agent chose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_every: Option<i64>,
    /// What a script kept from its last run.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub state: Value,
    /// Set once the wait is over; the wakeup's turn is then due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    /// Persist backoff and confirmation across restarts, excluding raw observations.
    #[serde(default)]
    pub live: Live,
}

/// How a wait ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub at: i64,
    pub end: End,
    /// What the last check saw, in the words of whatever was checked: data, not instructions.
    pub seen: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// What it waited for happened.
    Met,
    /// `until` came first.
    Expired,
    /// The check stopped working.
    Broken,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Live {
    /// When the last check was made, and what it saw.
    #[serde(skip)]
    pub last: Option<(i64, String)>,
    gap: i64,
    failures: u32,
    failing_since: i64,
    suspect: bool,
}

impl Watch {
    pub fn new(condition: Condition, check_every: Option<i64>) -> Watch {
        Watch {
            condition,
            check_every,
            state: Value::Null,
            outcome: None,
            live: Live::default(),
        }
    }

    /// Take in what a check at `now` saw, of a wait that began at `since` and ends at `until`. Returns
    /// when to look again, or `None` once [`outcome`](Self::outcome) is set.
    pub fn take_in(&mut self, seen: Seen, since: i64, until: i64, now: i64) -> Option<i64> {
        let confirmed = self.live.suspect;
        self.live.suspect = false;
        let mut end = None;
        let text = match seen {
            Seen::Failed { why, lasting } => {
                if self.live.failures == 0 {
                    self.live.failing_since = now;
                }
                self.live.failures = self.live.failures.saturating_add(1);
                if lasting
                    || (self.live.failures >= GIVE_UP_FAILURES
                        && now.saturating_sub(self.live.failing_since) >= GIVE_UP_SECS)
                {
                    end = Some(End::Broken);
                }
                why
            }
            worked => {
                self.live.failures = 0;
                match worked {
                    Seen::Met { seen } => {
                        end = Some(End::Met);
                        seen
                    }
                    Seen::Suspect { seen } => {
                        self.live.suspect = !confirmed;
                        end = confirmed.then_some(End::Met);
                        seen
                    }
                    Seen::Waiting { seen, state } => {
                        if let Some(state) = state {
                            self.state = state;
                        }
                        seen
                    }
                    Seen::Failed { .. } => unreachable!("matched above"),
                }
            }
        };
        self.live.last = Some((now, text.clone()));
        if end.is_none() && now >= until {
            end = Some(End::Expired);
        }
        if let Some(end) = end {
            self.outcome = Some(Outcome {
                at: now,
                end,
                seen: text,
            });
            return None;
        }
        if matches!(self.condition, Condition::Job { .. }) {
            // bee hears of a job's end; there is nothing to look at before then.
            return Some(until);
        }
        self.live.gap = self.next_gap(now.saturating_sub(since));
        Some(now.saturating_add(self.live.gap).min(until))
    }

    fn next_gap(&self, waited: i64) -> i64 {
        if self.live.suspect {
            return CONFIRM_SECS;
        }
        let gap = self
            .check_every
            .unwrap_or_else(|| (waited / 10).clamp(FIRST_GAP_SECS, self.condition.longest_gap()));
        match self.live.failures {
            0 => gap,
            n => gap
                .saturating_mul(1 << n.min(10))
                .min(MAX_RETRY_SECS.max(gap)),
        }
    }

    /// How early its next check may be made, to share a wake with another's.
    pub fn slack(&self) -> i64 {
        (self.live.gap / SLACK_SHARE).min(MAX_SLACK_SECS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAR: i64 = 10_000_000;

    fn down() -> Watch {
        Watch::new(
            Condition::UrlDown {
                url: "https://a.example".into(),
            },
            None,
        )
    }

    fn ci() -> Watch {
        Watch::new(
            Condition::Ci {
                target: "o/r#1".into(),
            },
            None,
        )
    }

    fn waiting() -> Seen {
        Seen::Waiting {
            seen: "not yet".into(),
            state: None,
        }
    }

    fn suspect() -> Seen {
        Seen::Suspect {
            seen: "HTTP 503".into(),
        }
    }

    fn failed(lasting: bool) -> Seen {
        Seen::Failed {
            why: "no".into(),
            lasting,
        }
    }

    #[test]
    fn the_gap_grows_with_the_wait_up_to_a_bound() {
        let mut w = ci();
        let gap = |w: &mut Watch, now| w.take_in(waiting(), 0, FAR, now).unwrap() - now;
        assert_eq!(gap(&mut w, 0), 30);
        assert_eq!(gap(&mut w, 600), 60);
        assert_eq!(gap(&mut w, 86_400), 120);
        w.check_every = Some(15);
        assert_eq!(gap(&mut w, 86_400), 15, "the agent's choice stands");
        // The last check is made when the wait ends, not after it.
        assert_eq!(w.take_in(waiting(), 0, 105, 100), Some(105));
        assert_eq!(w.take_in(waiting(), 0, 105, 105), None);
        assert_eq!(w.outcome.unwrap().end, End::Expired);
    }

    #[test]
    fn one_bad_answer_is_confirmed_before_it_counts() {
        let mut w = down();
        assert_eq!(w.take_in(suspect(), 0, FAR, 0), Some(CONFIRM_SECS));
        assert_eq!(w.take_in(waiting(), 0, FAR, 15), Some(45), "it was a blip");
        assert!(w.take_in(suspect(), 0, FAR, 45).is_some());
        assert_eq!(w.take_in(suspect(), 0, FAR, 60), None);
        let outcome = w.outcome.unwrap();
        assert_eq!((outcome.end, outcome.seen.as_str()), (End::Met, "HTTP 503"));
    }

    #[test]
    fn a_failing_check_backs_off_and_gives_up_only_after_a_while() {
        let mut w = ci();
        let (mut now, mut tries) = (0, 0);
        while let Some(next) = w.take_in(failed(false), 0, FAR, now) {
            assert!(next - now <= MAX_RETRY_SECS);
            now = next;
            tries += 1;
            assert!(tries < 20, "never gave up");
        }
        assert!(now >= GIVE_UP_SECS && tries >= 4, "{now}s, {tries} tries");
        assert_eq!(w.outcome.unwrap().end, End::Broken);

        let mut w = ci();
        for now in [0, 60, 120, 180] {
            assert!(w.take_in(failed(false), 0, FAR, now).is_some());
        }
        assert!(w.take_in(waiting(), 0, FAR, 2000).is_some());
        assert!(
            w.take_in(failed(false), 0, FAR, 4000).is_some(),
            "a check that worked clears the count"
        );
        assert_eq!(w.take_in(failed(true), 0, FAR, 4001), None);
    }
}
