//! Persistable session alarms. The storage adapter holds the exclusive lease.
use super::{
    watch::{Condition, Seen, Watch},
    when::{self, Schedule, When},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub const SCHEMA_VERSION: u32 = 1;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waiting for `due_at`, or for its condition.
    Active,
    /// Ran for the last time.
    Done,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wakeup {
    pub schema_version: u32,
    /// `w1`, `w2`, …: unique within its session.
    pub id: String,
    pub session_id: String,
    /// What the agent wrote to its future self.
    pub note: String,
    pub schedule: Schedule,
    /// IANA name.
    pub timezone: String,
    pub created_at: i64,
    /// When its turn is due; while it waits for a condition, when that is next checked.
    pub due_at: i64,
    /// What it waits for, when that is not a time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch: Option<Watch>,
    /// A repeating wakeup does not run after this, and a condition is not waited for any longer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    pub state: State,
    #[serde(default)]
    pub runs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired_at: Option<i64>,
}

impl Wakeup {
    pub fn new(id: String, session_id: String, note: String, schedule: Schedule) -> Wakeup {
        Wakeup {
            schema_version: SCHEMA_VERSION,
            id,
            session_id,
            note,
            schedule,
            timezone: "UTC".into(),
            created_at: 0,
            due_at: 0,
            watch: None,
            until: None,
            state: State::Active,
            runs: 0,
            last_fired_at: None,
        }
    }

    /// Whether it is still waiting for its condition, so that what is due is a check, not a turn.
    pub fn watching(&self) -> bool {
        self.watch.as_ref().is_some_and(|w| w.outcome.is_none())
    }

    pub fn number(&self) -> u32 {
        number_of(&self.id).unwrap_or(0)
    }

    pub fn tz(&self) -> jiff::tz::TimeZone {
        jiff::tz::TimeZone::get(&self.timezone).unwrap_or(jiff::tz::TimeZone::UTC)
    }
}

/// `w12` → 12. Anything else is not a wakeup id, so an id never reaches a path unchecked.
pub fn number_of(id: &str) -> Option<u32> {
    let digits = id.strip_prefix('w')?;
    let n: u32 = digits.parse().ok()?;
    (n > 0 && n.to_string() == digits).then_some(n)
}

/// Conditions to check now: one check serves every wakeup that waits for the same thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub ids: Vec<String>,
    session: String,
    due: Vec<i64>,
    pub condition: Condition,
    /// What a script kept from its last run.
    pub state: Value,
    /// Seconds since the newest of them was created.
    pub waited: i64,
}

/// Validated timing, before the host allocates an ID under the session lease.
pub struct Plan {
    schedule: Schedule,
    timezone: String,
    created_at: i64,
    due_at: i64,
    until: Option<i64>,
    watch: Option<Watch>,
}

impl Plan {
    pub fn bind(self, id: String, session: String, note: String) -> Wakeup {
        Wakeup {
            timezone: self.timezone,
            created_at: self.created_at,
            due_at: self.due_at,
            until: self.until,
            watch: self.watch,
            ..Wakeup::new(id, session, note, self.schedule)
        }
    }
    pub fn timed(
        when: &When,
        now: i64,
        timezone: Option<&str>,
        until: Option<&str>,
    ) -> Result<Self, String> {
        let (tz, tz_name) = when::zone(timezone)?;
        let (schedule, due_at) = when::resolve(when, now, &tz)?;
        let until = match (until, schedule.repeats()) {
            (Some(_), false) => return Err("`until` only applies to `cron` and `every`".into()),
            (Some(u), true) => {
                let u = when::parse_end(u, now, &tz)?;
                if u < due_at {
                    return Err(format!(
                        "`until` is before the first run, {}",
                        when::describe(due_at, &tz)
                    ));
                }
                if u - now > when::MAX_HORIZON_SECS {
                    return Err("`until` is more than five years away".into());
                }
                Some(u)
            }
            (None, true) => Some(due_at + when::DEFAULT_REPEAT_SECS),
            (None, false) => None,
        };

        Ok(Self {
            timezone: tz_name,
            created_at: now,
            due_at,
            until,
            schedule,
            watch: None,
        })
    }

    pub fn conditional(
        condition: Condition,
        first: Seen,
        check_every: Option<i64>,
        now: i64,
        timezone: Option<&str>,
        until: Option<&str>,
    ) -> Result<Self, String> {
        let (tz, tz_name) = when::zone(timezone)?;
        let until = match until {
            Some(u) => when::parse_end(u, now, &tz)?,
            None => now + when::DEFAULT_REPEAT_SECS,
        };
        if until <= now {
            return Err("`until` is in the past".into());
        }
        if until - now > when::MAX_HORIZON_SECS {
            return Err("`until` is more than five years away".into());
        }
        let mut watch = Watch::new(condition, check_every);
        let due_at = watch.take_in(first, now, until, now).unwrap_or(now);
        Ok(Self {
            timezone: tz_name,
            created_at: now,
            due_at,
            until: Some(until),
            watch: Some(watch),
            schedule: Schedule::Once,
        })
    }
}
impl Wakeup {
    pub fn cancel(&self) -> Result<Self, String> {
        if self.state != State::Active {
            return Err(format!("wakeup {} is not waiting any more", self.id));
        }
        Ok(Self {
            state: State::Cancelled,
            ..self.clone()
        })
    }
    pub fn fire(&mut self, now: i64) -> Option<i64> {
        if self.state != State::Active || self.watching() || self.due_at > now {
            return None;
        }
        let due_at = self.due_at;
        let tz = self.tz();
        let next = self
            .schedule
            .next_after(due_at, now, &tz)
            .filter(|next| self.until.is_none_or(|u| *next <= u));
        self.runs = self.runs.saturating_add(1);
        self.last_fired_at = Some(now);
        match next {
            Some(next) => self.due_at = next,
            None => self.state = State::Done,
        }
        Some(due_at)
    }
    /// A process restart ends all local jobs.
    pub fn recover(&mut self, now: i64) {
        if self.state == State::Active
            && self.watching()
            && matches!(
                self.watch.as_ref().map(|w| &w.condition),
                Some(Condition::Job { .. })
            )
        {
            self.due_at = now;
        }
    }
}

pub fn checks<'a>(active: impl Iterator<Item = (usize, &'a Wakeup)>, now: i64) -> Vec<Check> {
    let watching: Vec<_> = active
        .filter(|(_, w)| w.state == State::Active && w.watching())
        .collect();
    let mut checks: Vec<Check> = Vec::new();
    if !watching.iter().any(|(_, w)| w.due_at <= now) {
        return checks;
    }
    for (_, w) in watching {
        let Some(watch) = w
            .watch
            .as_ref()
            .filter(|x| w.due_at <= now.saturating_add(x.slack()))
        else {
            continue;
        };
        let waited = now.saturating_sub(w.created_at);
        let same = |c: &&mut Check| {
            c.session == w.session_id && c.condition == watch.condition && c.state == watch.state
        };
        match checks.iter_mut().find(same) {
            Some(check) => {
                check.ids.push(w.id.clone());
                check.due.push(w.due_at);
                check.waited = check.waited.min(waited);
            }
            None => checks.push(Check {
                ids: vec![w.id.clone()],
                session: w.session_id.clone(),
                due: vec![w.due_at],
                condition: watch.condition.clone(),
                state: watch.state.clone(),
                waited,
            }),
        }
    }
    checks
}

pub fn next_turn<'a>(active: impl Iterator<Item = (usize, &'a Wakeup)>, now: i64) -> Option<usize> {
    active
        .filter(|(_, w)| w.state == State::Active && !w.watching() && w.due_at <= now)
        .min_by_key(|(_, w)| w.due_at)
        .map(|(index, _)| index)
}
impl Check {
    /// A late observation cannot release another session's wait or a newer poll.
    /// Return whether the durable record changed.
    pub fn record(&self, w: &mut Wakeup, seen: &Seen, now: i64) -> bool {
        if w.session_id != self.session
            || w.state != State::Active
            || !w.watching()
            || !self
                .ids
                .iter()
                .zip(&self.due)
                .any(|(id, due)| id == &w.id && *due == w.due_at)
        {
            return false;
        }
        let Some(watch) = &mut w.watch else {
            return false;
        };
        if watch.condition != self.condition || watch.state != self.state {
            return false;
        }
        w.due_at = watch
            .take_in(seen.clone(), w.created_at, w.until.unwrap_or(i64::MAX), now)
            .unwrap_or(now);
        true
    }
}

/// Local jobs publish completion through watch channels. Keep receivers only
/// while a corresponding alarm is active. A closed channel means the job ended.
#[derive(Default)]
pub struct Jobs(std::collections::BTreeMap<String, tokio::sync::watch::Receiver<bool>>);
impl Jobs {
    pub fn register(&mut self, id: &str, done: tokio::sync::watch::Receiver<bool>) {
        self.0.insert(id.to_owned(), done);
    }
    pub fn refresh(&mut self, alarms: &mut [Wakeup], now: i64) {
        self.0.retain(|id, done| {
            let mut waiting = false;
            for w in &mut *alarms {
                if w.state != State::Active || !w.watching() {
                    continue;
                }
                let Some(Condition::Job { id: job }) = w.watch.as_ref().map(|w| &w.condition)
                else {
                    continue;
                };
                if job != id {
                    continue;
                }
                if *done.borrow() || done.has_changed().is_err() {
                    w.due_at = w.due_at.min(now)
                } else {
                    waiting = true
                }
            }
            waiting
        });
    }
    pub fn listeners(&self) -> impl std::future::Future<Output = ()> + use<> {
        let jobs: Vec<_> = self
            .0
            .values()
            .cloned()
            .map(|mut done| async move {
                let _ = done.wait_for(|ended| *ended).await;
            })
            .collect();
        async move {
            if jobs.is_empty() {
                std::future::pending::<()>().await
            }
            crate::children::race(jobs).await;
        }
    }
}
