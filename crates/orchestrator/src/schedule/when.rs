//! When a wakeup is due: parsing what the agent asked for, in a time zone, and computing the next
//! occurrence.
//!
//! Agents think in wall-clock time ("midnight on October 1st"), so a time without an offset is read
//! in the wakeup's IANA zone and a cron schedule is matched against that zone's clock, across
//! daylight-saving changes. Everything stored is Unix seconds.

use jiff::{civil::DateTime, tz::TimeZone, Span, Timestamp, Zoned};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::trigger::cron::CronSchedule;

/// A repeating wakeup runs a whole model turn each time, so it may not repeat more often than this.
pub const MIN_REPEAT_SECS: i64 = 5 * 60;
/// Farther than this is far more likely a mistyped year than a plan.
pub const MAX_HORIZON_SECS: i64 = 5 * 366 * 86_400;
/// How long a repeating wakeup runs when the agent does not say.
pub const DEFAULT_REPEAT_SECS: i64 = 7 * 86_400;

/// What the agent passes as `when`: exactly one of these.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    pub at: Option<String>,
    pub after: Option<String>,
    pub cron: Option<String>,
    pub every: Option<String>,
}

/// How a stored wakeup finds its next due time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Schedule {
    Once,
    Cron { expr: String },
    Every { span: String },
}

impl Schedule {
    pub fn repeats(&self) -> bool {
        !matches!(self, Schedule::Once)
    }

    /// The first occurrence strictly after `now`, given the one that was due at `due`. Occurrences
    /// missed in between are skipped: a wakeup that is late runs once, not once per missed slot.
    pub fn next_after(&self, due: i64, now: i64, tz: &TimeZone) -> Option<i64> {
        match self {
            Schedule::Once => None,
            Schedule::Cron { expr } => next_cron(&CronSchedule::parse(expr).ok()?, now, tz),
            Schedule::Every { span } => {
                let span: Span = span.parse().ok()?;
                let mut at = zoned(due, tz)?;
                let step = add(&at, span)?.timestamp().as_second() - due;
                if step <= 0 {
                    return None;
                }
                // Jump most of a long gap at once, then take calendar steps to the next slot.
                let missed = (now - due) / step;
                if missed > 2 {
                    let skip = span.checked_mul(missed - 2).ok()?;
                    at = add(&at, skip)?;
                }
                while at.timestamp().as_second() <= now {
                    at = add(&at, span)?;
                }
                Some(at.timestamp().as_second())
            }
        }
    }
}

/// `when`, resolved: the schedule and its first due time.
pub fn resolve(when: &When, now: i64, tz: &TimeZone) -> Result<(Schedule, i64), String> {
    let given = [&when.at, &when.after, &when.cron, &when.every];
    if given.iter().filter(|g| g.is_some()).count() != 1 {
        return Err("`when` takes exactly one of `at`, `after`, `cron`, `every`".into());
    }
    let (schedule, due) = if let Some(at) = &when.at {
        let due = parse_time(at, tz)?;
        if due <= now {
            return Err(format!(
                "`at` {} is in the past; it is now {}",
                describe(due, tz),
                describe(now, tz)
            ));
        }
        (Schedule::Once, due)
    } else if let Some(after) = &when.after {
        (Schedule::Once, plus(now, after, tz)?.1)
    } else if let Some(every) = &when.every {
        let (_, due) = plus(now, every, tz)?;
        check_gap(due - now)?;
        (
            Schedule::Every {
                span: every.trim().to_string(),
            },
            due,
        )
    } else {
        let expr = when.cron.as_deref().unwrap_or_default().trim();
        let cron = CronSchedule::parse(expr)?;
        let due = next_cron(&cron, now, tz)
            .ok_or_else(|| format!("cron schedule '{expr}' never comes due"))?;
        // Gaps vary (`0,2 9 * * *`), so look at a run of them rather than the first.
        let mut prev = due;
        for _ in 0..64 {
            let Some(next) = next_cron(&cron, prev, tz) else {
                break;
            };
            check_gap(next - prev)?;
            prev = next;
        }
        (
            Schedule::Cron {
                expr: expr.to_string(),
            },
            due,
        )
    };
    if due - now > MAX_HORIZON_SECS {
        return Err(format!(
            "{} is more than five years away; it is now {}",
            describe(due, tz),
            describe(now, tz)
        ));
    }
    Ok((schedule, due))
}

fn check_gap(secs: i64) -> Result<(), String> {
    if secs < MIN_REPEAT_SECS {
        return Err(format!(
            "a repeating wakeup starts a model turn every time, so it may not repeat more often \
             than every {} minutes",
            MIN_REPEAT_SECS / 60
        ));
    }
    Ok(())
}

/// A point in time: RFC 3339 with an offset, or a date or date-time on `tz`'s clock.
pub fn parse_time(text: &str, tz: &TimeZone) -> Result<i64, String> {
    let text = text.trim();
    if let Ok(t) = text.parse::<Timestamp>() {
        return Ok(t.as_second());
    }
    let civil: DateTime = text.parse().map_err(|_| {
        format!(
            "cannot read the time '{text}': use 2027-10-01T09:00, 2027-10-01, or an RFC 3339 time \
             with an offset"
        )
    })?;
    to_unix(civil, tz).ok_or_else(|| format!("the time '{text}' is out of range"))
}

/// The end of a wait: a time as [`parse_time`] takes it, or a span from now.
pub fn parse_end(text: &str, now: i64, tz: &TimeZone) -> Result<i64, String> {
    match plus(now, text, tz) {
        Ok((_, at)) => Ok(at),
        Err(_) => parse_time(text, tz),
    }
}

/// `text` as a number of seconds from `now`.
pub fn parse_span(text: &str, now: i64, tz: &TimeZone) -> Result<i64, String> {
    plus(now, text, tz).map(|(_, at)| at - now)
}

/// The time zone named `name`, or the machine's, with the name to store and show.
pub fn zone(name: Option<&str>) -> Result<(TimeZone, String), String> {
    match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => {
            let tz = TimeZone::get(n).map_err(|_| {
                format!("unknown time zone '{n}': use an IANA name such as America/New_York")
            })?;
            let stored = tz.iana_name().unwrap_or(n).to_string();
            Ok((tz, stored))
        }
        None => {
            let tz = TimeZone::system();
            match tz.iana_name().map(str::to_string) {
                Some(n) => Ok((tz, n)),
                // A zone with no name cannot be stored; UTC is at least unambiguous.
                None => Ok((TimeZone::UTC, "UTC".into())),
            }
        }
    }
}

/// `Fri 2027-10-01 00:00 America/New_York`.
pub fn describe(unix: i64, tz: &TimeZone) -> String {
    match zoned(unix, tz) {
        Some(z) => format!(
            "{} {}",
            z.strftime("%a %Y-%m-%d %H:%M"),
            tz.iana_name().unwrap_or("UTC")
        ),
        None => format!("unix time {unix}"),
    }
}

/// `3d 4h`, `2h 5m`, `40s`: the two largest units, enough to judge a wait by.
pub fn human_secs(secs: i64) -> String {
    let secs = secs.max(0);
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match (d, h, m, s) {
        (0, 0, 0, s) => format!("{s}s"),
        (0, 0, m, 0) => format!("{m}m"),
        (0, 0, m, s) => format!("{m}m {s}s"),
        (0, h, 0, _) => format!("{h}h"),
        (0, h, m, _) => format!("{h}h {m}m"),
        (d, 0, ..) => format!("{d}d"),
        (d, h, ..) => format!("{d}d {h}h"),
    }
}

fn plus(now: i64, span_text: &str, tz: &TimeZone) -> Result<(Span, i64), String> {
    let span: Span = span_text.trim().parse().map_err(|_| {
        format!("cannot read the duration '{span_text}': use a form like 20m, 2h 30m or 1d")
    })?;
    let due = zoned(now, tz)
        .and_then(|z| add(&z, span))
        .map(|z| z.timestamp().as_second())
        .ok_or_else(|| format!("the duration '{span_text}' is out of range"))?;
    if due <= now {
        return Err(format!("the duration '{span_text}' must be at least 1s"));
    }
    Ok((span, due))
}

fn zoned(unix: i64, tz: &TimeZone) -> Option<Zoned> {
    Some(Timestamp::from_second(unix).ok()?.to_zoned(tz.clone()))
}

fn add(z: &Zoned, span: Span) -> Option<Zoned> {
    z.checked_add(span).ok()
}

fn to_unix(civil: DateTime, tz: &TimeZone) -> Option<i64> {
    Some(civil.to_zoned(tz.clone()).ok()?.timestamp().as_second())
}

/// The next time after `from` that `cron` matches on `tz`'s clock.
///
/// The matcher works on UTC fields, so it is handed the zone's civil time as if it were UTC and its
/// answer is read back on the zone's clock. A time skipped by a spring change lands just after it; a
/// time repeated by an autumn change runs the first time only.
fn next_cron(cron: &CronSchedule, from: i64, tz: &TimeZone) -> Option<i64> {
    let civil = zoned(from, tz)?.datetime();
    let as_utc = civil.to_zoned(TimeZone::UTC).ok()?.timestamp().as_second();
    let mut cursor = OffsetDateTime::from_unix_timestamp(as_utc).ok()?;
    // More than one step only when the civil time is in an autumn change's second pass, which is at
    // most a few hours of minutes.
    for _ in 0..=240 {
        cursor = cron.next_after(cursor)?;
        let civil = Timestamp::from_second(cursor.unix_timestamp())
            .ok()?
            .to_zoned(TimeZone::UTC)
            .datetime();
        let at = to_unix(civil, tz)?;
        if at > from {
            return Some(at);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ny() -> TimeZone {
        TimeZone::get("America/New_York").unwrap()
    }

    fn at(text: &str) -> i64 {
        text.parse::<Timestamp>().unwrap().as_second()
    }

    fn when_at(t: &str) -> When {
        When {
            at: Some(t.into()),
            ..When::default()
        }
    }

    #[test]
    fn when_september_ends_is_midnight_on_the_zones_clock() {
        let now = at("2027-09-12T12:00:00Z");
        for text in ["2027-10-01T00:00", "2027-10-01", "2027-10-01 00:00:00"] {
            let (s, due) = resolve(&when_at(text), now, &ny()).unwrap();
            assert_eq!(s, Schedule::Once);
            assert_eq!(due, at("2027-10-01T04:00:00Z"), "{text}");
        }
        // An explicit offset wins over the zone.
        let (_, due) = resolve(&when_at("2027-10-01T00:00:00+02:00"), now, &ny()).unwrap();
        assert_eq!(due, at("2027-09-30T22:00:00Z"));
    }

    #[test]
    fn a_past_or_unreadable_time_says_what_time_it_is_or_what_to_write() {
        let now = at("2027-10-02T12:00:00Z");
        let e = resolve(&when_at("2027-10-01"), now, &ny()).unwrap_err();
        assert!(
            e.contains("in the past") && e.contains("Sat 2027-10-02 08:00 America/New_York"),
            "{e}"
        );
        let e = resolve(&when_at("next tuesday"), now, &ny()).unwrap_err();
        assert!(e.contains("2027-10-01T09:00"), "{e}");
        let e = resolve(&when_at("2207-10-01"), now, &ny()).unwrap_err();
        assert!(e.contains("five years"), "{e}");
    }

    #[test]
    fn exactly_one_condition_is_required() {
        let now = 0;
        assert!(resolve(&When::default(), now, &ny()).is_err());
        let both = When {
            at: Some("2027-10-01".into()),
            after: Some("5m".into()),
            ..When::default()
        };
        assert!(resolve(&both, now, &ny()).is_err());
    }

    #[test]
    fn durations_follow_the_calendar() {
        // The clocks go forward on 2027-03-14 in New York: "1d" is the same wall time, 23h later.
        let now = at("2027-03-13T17:00:00Z");
        let w = |s: &str| When {
            after: Some(s.into()),
            ..When::default()
        };
        assert_eq!(resolve(&w("1d"), now, &ny()).unwrap().1 - now, 23 * 3600);
        assert_eq!(resolve(&w("24h"), now, &ny()).unwrap().1 - now, 24 * 3600);
        assert_eq!(resolve(&w("2h 30m"), now, &ny()).unwrap().1 - now, 9000);
        for bad in ["0s", "-5m", "soon"] {
            assert!(resolve(&w(bad), now, &ny()).is_err(), "{bad}");
        }
    }

    #[test]
    fn cron_runs_on_the_zones_clock_across_clock_changes() {
        let cron = CronSchedule::parse("0 9 * * *").unwrap();
        let winter = next_cron(&cron, at("2027-03-12T20:00:00Z"), &ny()).unwrap();
        assert_eq!(winter, at("2027-03-13T14:00:00Z"));
        let summer = next_cron(&cron, winter, &ny()).unwrap();
        assert_eq!(summer, at("2027-03-14T13:00:00Z"));

        // 02:30 does not exist on 2027-03-14; it runs just after the gap rather than not at all.
        let cron = CronSchedule::parse("30 2 * * *").unwrap();
        let gap = next_cron(&cron, at("2027-03-14T05:30:00Z"), &ny()).unwrap();
        assert_eq!(gap, at("2027-03-14T07:30:00Z"));

        // 01:30 happens twice on 2027-11-07; it runs once, and the next one is the next day.
        let cron = CronSchedule::parse("30 1 * * *").unwrap();
        let first = next_cron(&cron, at("2027-11-07T04:00:00Z"), &ny()).unwrap();
        assert_eq!(first, at("2027-11-07T05:30:00Z"));
        assert_eq!(
            next_cron(&cron, first, &ny()).unwrap(),
            at("2027-11-08T06:30:00Z")
        );
        // Asked from inside the second pass, it must still move forward.
        assert_eq!(
            next_cron(&cron, at("2027-11-07T06:10:00Z"), &ny()).unwrap(),
            at("2027-11-08T06:30:00Z")
        );
    }

    #[test]
    fn a_repeat_may_not_be_tighter_than_the_floor() {
        let now = at("2027-09-12T12:00:00Z");
        let cron = |e: &str| When {
            cron: Some(e.into()),
            ..When::default()
        };
        let every = |e: &str| When {
            every: Some(e.into()),
            ..When::default()
        };
        assert!(resolve(&cron("* * * * *"), now, &ny()).is_err());
        assert!(resolve(&cron("0,2 9 * * *"), now, &ny()).is_err());
        assert!(resolve(&cron("*/5 * * * *"), now, &ny()).is_ok());
        assert!(resolve(&cron("0 0 31 2 *"), now, &ny()).is_err());
        assert!(resolve(&every("1m"), now, &ny()).is_err());
        assert!(resolve(&every("5m"), now, &ny()).is_ok());
    }

    #[test]
    fn missed_repeats_collapse_into_the_next_future_one() {
        let due = at("2027-09-12T12:00:00Z");
        let every = Schedule::Every { span: "10m".into() };
        assert_eq!(every.next_after(due, due, &ny()), Some(due + 600));
        assert_eq!(every.next_after(due, due + 599, &ny()), Some(due + 600));
        // A month asleep is one step, and stays on the original beat.
        let month = due + 30 * 86_400 + 61;
        assert_eq!(
            every.next_after(due, month, &ny()),
            Some(due + 30 * 86_400 + 600)
        );
        assert_eq!(Schedule::Once.next_after(due, month, &ny()), None);
    }

    #[test]
    fn waits_read_naturally() {
        assert_eq!(human_secs(40), "40s");
        assert_eq!(human_secs(90), "1m 30s");
        assert_eq!(human_secs(7500), "2h 5m");
        assert_eq!(human_secs(90_000), "1d 1h");
    }
}
