//! Compile event fan-out and UTC schedules once in declaration order.
use super::cron::CronSchedule;
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;

pub struct Routes {
    schedules: Vec<Option<CronSchedule>>,
    events: HashMap<String, Vec<usize>>,
}

impl Routes {
    /// Each registration carries its unique name, optional cron expression and optional topic.
    pub fn compile<'a>(
        registrations: impl IntoIterator<Item = (&'a str, Option<&'a str>, Option<&'a str>)>,
    ) -> Result<Self, String> {
        let mut names = HashSet::new();
        let mut schedules = Vec::new();
        let mut events = HashMap::<String, Vec<usize>>::new();
        for (index, (name, schedule, event)) in registrations.into_iter().enumerate() {
            if !names.insert(name) {
                return Err(format!("duplicate trigger name '{name}'"));
            }
            schedules.push(schedule.map(CronSchedule::parse).transpose()?);
            if let Some(event) = event {
                events.entry(event.to_owned()).or_default().push(index);
            }
        }
        Ok(Self { schedules, events })
    }
    pub fn targets(&self, event: &str) -> &[usize] {
        self.events.get(event).map_or(&[], Vec::as_slice)
    }
    pub fn schedule(&self, idx: usize) -> Option<&CronSchedule> {
        self.schedules.get(idx)?.as_ref()
    }
    pub fn candidates(
        &self,
        now: OffsetDateTime,
        missed_after: Option<OffsetDateTime>,
    ) -> impl Iterator<Item = (usize, &CronSchedule)> {
        self.schedules
            .iter()
            .enumerate()
            .filter_map(move |(idx, entry)| {
                let cron = entry.as_ref()?;
                (missed_after.is_none()
                    || cron.matches(now)
                    || missed_after
                        .and_then(|after| cron.next_after(after))
                        .is_some_and(|fire| fire <= now))
                .then_some((idx, cron))
            })
    }
    /// Compute the earliest next cron wakeup strictly after `after` across all scheduled triggers,
    /// returning `(next_utc_minute, trigger_indices_due_at_that_minute)`.
    pub fn next_cron_wakeup(&self, after: OffsetDateTime) -> Option<(OffsetDateTime, Vec<usize>)> {
        let mut earliest: Option<OffsetDateTime> = None;
        let mut indices = Vec::new();
        for (idx, sched) in self.schedules.iter().enumerate() {
            let Some(cron) = sched else {
                continue;
            };
            let Some(next_dt) = cron.next_after(after) else {
                continue;
            };
            match earliest {
                None => {
                    earliest = Some(next_dt);
                    indices.clear();
                    indices.push(idx);
                }
                Some(cur) if next_dt < cur => {
                    earliest = Some(next_dt);
                    indices.clear();
                    indices.push(idx);
                }
                Some(cur) if next_dt == cur => {
                    indices.push(idx);
                }
                Some(_) => {}
            }
        }
        earliest.map(|dt| (dt, indices))
    }
}
impl CronSchedule {
    /// Pick the latest missed occurrence after the persisted minute. A concurrent
    /// manual tick may have already evaluated part of the catch-up window.
    pub fn due(
        &self,
        now: OffsetDateTime,
        missed_after: Option<OffsetDateTime>,
        last_minute: Option<i64>,
    ) -> Option<OffsetDateTime> {
        if last_minute.is_some_and(|last| last >= now.unix_timestamp().div_euclid(60)) {
            return None;
        }
        if self.matches(now) {
            return Some(now);
        }
        let evaluated = last_minute
            .and_then(|m| m.checked_mul(60)?.checked_add(59))
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok());
        self.latest_in(missed_after.max(evaluated)?, now)
    }
}
