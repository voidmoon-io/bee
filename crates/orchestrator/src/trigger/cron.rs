//! Minimal, dependency-free 5-field UTC cron schedule parser and matcher (MOON-344).
//!
//! Supports standard 5-field expressions (`minute hour day-of-month month day-of-week`):
//! - `*` and `*/step`
//! - single values (`5`)
//! - ranges (`1-5`) and stepped ranges (`1-30/5`)
//! - comma-separated lists (`0,15,30,45`)
//! - day-of-week `0` and `7` both mean Sunday (`1` = Monday .. `6` = Saturday)
//! - standard aliases `@hourly`, `@daily`, `@weekly`, `@monthly`

use time::OffsetDateTime;

/// A validated 5-field UTC cron schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    raw: String,
    minutes: [bool; 60],
    hours: [bool; 24],
    days_of_month: [bool; 32], // 1..=31
    months: [bool; 13],        // 1..=12
    days_of_week: [bool; 7],   // 0 (Sun)..=6 (Sat)
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parse a 5-field cron expression or `@hourly`/`@daily`/`@weekly`/`@monthly`.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let trimmed = expr.trim();
        let expanded = match trimmed {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            other => other,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "cron schedule '{trimmed}' must have 5 fields (minute hour dom month dow), found {}",
                fields.len()
            ));
        }

        let mut minutes = [false; 60];
        parse_field(fields[0], 0, 59, false, &mut minutes)
            .map_err(|e| format!("invalid cron minute '{}': {e}", fields[0]))?;

        let mut hours = [false; 24];
        parse_field(fields[1], 0, 23, false, &mut hours)
            .map_err(|e| format!("invalid cron hour '{}': {e}", fields[1]))?;

        let mut days_of_month = [false; 32];
        let dom_wildcard = fields[2] == "*";
        parse_field(fields[2], 1, 31, false, &mut days_of_month)
            .map_err(|e| format!("invalid cron day-of-month '{}': {e}", fields[2]))?;

        let mut months = [false; 13];
        parse_field(fields[3], 1, 12, false, &mut months)
            .map_err(|e| format!("invalid cron month '{}': {e}", fields[3]))?;

        let mut dow_raw = [false; 8]; // accept 0..=7, fold 7 into 0
        let dow_wildcard = fields[4] == "*";
        parse_field(fields[4], 0, 7, true, &mut dow_raw)
            .map_err(|e| format!("invalid cron day-of-week '{}': {e}", fields[4]))?;
        let mut days_of_week = [false; 7];
        days_of_week.copy_from_slice(&dow_raw[..7]);
        if dow_raw[7] {
            days_of_week[0] = true;
        }

        Ok(CronSchedule {
            raw: trimmed.to_string(),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            dom_wildcard,
            dow_wildcard,
        })
    }

    /// The original trimmed expression.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// True if `dt` (evaluated in UTC, at minute granularity) matches this cron schedule.
    ///
    /// Follows standard Vixie cron semantics: when both day-of-month and day-of-week are
    /// restricted (neither is `*`), matching either satisfies the day constraint.
    pub fn matches(&self, dt: OffsetDateTime) -> bool {
        let utc = dt.to_offset(time::UtcOffset::UTC);
        let minute = utc.minute() as usize;
        let hour = utc.hour() as usize;
        let dom = utc.day() as usize;
        let month = u8::from(utc.month()) as usize;
        let dow = utc.weekday().number_days_from_sunday() as usize;

        if !self.minutes[minute] || !self.hours[hour] || !self.months[month] {
            return false;
        }
        let dom_ok = self.days_of_month[dom];
        let dow_ok = self.days_of_week[dow];
        if !self.dom_wildcard && !self.dow_wildcard {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    /// Return the latest matching minute `m` with `after < m <= at`, or `None` when the schedule
    /// has no fire in that window.
    ///
    /// Scans back from `at` one minute at a time. [`CronSchedule::next_after`] first proves a
    /// fire exists in the window, so the scan always ends there at the latest.
    pub fn latest_in(&self, after: OffsetDateTime, at: OffsetDateTime) -> Option<OffsetDateTime> {
        let first = self.next_after(after).filter(|fire| *fire <= at)?;
        let mut minute = at.unix_timestamp().div_euclid(60);
        let first_minute = first.unix_timestamp().div_euclid(60);
        while minute > first_minute {
            let candidate = OffsetDateTime::from_unix_timestamp(minute.checked_mul(60)?).ok()?;
            if self.matches(candidate) {
                return Some(candidate);
            }
            minute -= 1;
        }
        Some(first)
    }

    /// Return the next UTC timestamp strictly after `from` (at minute granularity, `second == 0`,
    /// `nanosecond == 0`) that matches this cron schedule.
    ///
    /// Uses direct field-skipping (zero busy-waiting) with a bounded 8-year search window so leap
    /// days (including across non-leap century boundaries) are found while impossible calendar
    /// dates like `0 0 31 2 *` terminate quickly and return `None`.
    pub fn next_after(&self, from: OffsetDateTime) -> Option<OffsetDateTime> {
        let utc = from.to_offset(time::UtcOffset::UTC);
        let base_minute = utc.unix_timestamp().div_euclid(60);
        let start =
            OffsetDateTime::from_unix_timestamp(base_minute.checked_add(1)?.checked_mul(60)?)
                .ok()?;

        let mut year = start.year();
        let max_year = year.saturating_add(8);
        let mut month = u8::from(start.month());
        let mut day = start.day();
        let mut hour = start.hour();
        let mut minute = start.minute();

        while year <= max_year {
            // 1. Month match.
            if !self.months[month as usize] {
                if let Some(next_m) = (month + 1..=12).find(|&m| self.months[m as usize]) {
                    month = next_m;
                } else {
                    year = year.checked_add(1)?;
                    month = (1..=12).find(|&m| self.months[m as usize])?;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            // 2. Validate calendar date (handles month lengths and leap years).
            let Ok(month_enum) = time::Month::try_from(month) else {
                return None;
            };
            let Ok(date) = time::Date::from_calendar_date(year, month_enum, day) else {
                if month == 12 {
                    year = year.checked_add(1)?;
                    month = 1;
                } else {
                    month += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            };

            // 3. Day match (Vixie semantics: OR when both dom and dow are restricted).
            let dom_ok = self.days_of_month[day as usize];
            let dow_ok = self.days_of_week[date.weekday().number_days_from_sunday() as usize];
            let day_ok = if !self.dom_wildcard && !self.dow_wildcard {
                dom_ok || dow_ok
            } else {
                dom_ok && dow_ok
            };
            if !day_ok {
                day += 1;
                hour = 0;
                minute = 0;
                continue;
            }

            // 4. Hour match.
            if !self.hours[hour as usize] {
                if let Some(next_h) = (hour + 1..24).find(|&h| self.hours[h as usize]) {
                    hour = next_h;
                    minute = 0;
                } else {
                    day += 1;
                    hour = 0;
                    minute = 0;
                }
                continue;
            }

            // 5. Minute match.
            if !self.minutes[minute as usize] {
                if let Some(next_min) = (minute + 1..60).find(|&m| self.minutes[m as usize]) {
                    minute = next_min;
                } else {
                    hour += 1;
                    minute = 0;
                    if hour >= 24 {
                        day += 1;
                        hour = 0;
                    }
                }
                continue;
            }

            let t = time::Time::from_hms(hour, minute, 0).ok()?;
            return Some(time::PrimitiveDateTime::new(date, t).assume_utc());
        }

        None
    }
}

fn parse_field(
    field: &str,
    min: usize,
    max: usize,
    _allow_sunday_seven: bool,
    out: &mut [bool],
) -> Result<(), String> {
    if field.is_empty() {
        return Err("empty field".into());
    }
    for part in field.split(',') {
        if part.is_empty() {
            return Err("empty list item".into());
        }
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => {
                let step: usize = s.parse().map_err(|_| format!("invalid step '{s}'"))?;
                if step == 0 {
                    return Err("step must be >= 1".into());
                }
                (b, step)
            }
            None => (part, 1),
        };
        let (start, end) = if base == "*" {
            (min, max)
        } else if let Some((a, b)) = base.split_once('-') {
            let start: usize = a.parse().map_err(|_| format!("invalid value '{a}'"))?;
            let end: usize = b.parse().map_err(|_| format!("invalid value '{b}'"))?;
            if start < min || end > max || start > end {
                return Err(format!("range {start}-{end} out of bounds {min}..={max}"));
            }
            (start, end)
        } else {
            let val: usize = base
                .parse()
                .map_err(|_| format!("invalid value '{base}'"))?;
            if val < min || val > max {
                return Err(format!("value {val} out of bounds {min}..={max}"));
            }
            // In standard cron, `5/15` means starting at 5 through max by 15; bare `5` means just 5.
            if part.contains('/') {
                (val, max)
            } else {
                (val, val)
            }
        };
        let mut v = start;
        while v <= end {
            out[v] = true;
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> OffsetDateTime {
        let date = time::Date::from_calendar_date(year, time::Month::try_from(month).unwrap(), day)
            .unwrap();
        let t = time::Time::from_hms(hour, minute, second).unwrap();
        time::PrimitiveDateTime::new(date, t).assume_utc()
    }

    #[test]
    fn latest_in_finds_the_last_fire_of_a_window() {
        let every_5 = CronSchedule::parse("*/5 * * * *").unwrap();
        // Fires at 11:00 and 11:05 fall in the window; the latest one is returned.
        assert_eq!(
            every_5.latest_in(utc(2026, 12, 6, 10, 59, 30), utc(2026, 12, 6, 11, 7, 20)),
            Some(utc(2026, 12, 6, 11, 5, 0))
        );
        // `after` is exclusive, at minute granularity; `at` is inclusive.
        assert_eq!(
            every_5.latest_in(utc(2026, 12, 6, 11, 0, 59), utc(2026, 12, 6, 11, 5, 0)),
            Some(utc(2026, 12, 6, 11, 5, 0))
        );
        assert_eq!(
            every_5.latest_in(utc(2026, 12, 6, 11, 5, 0), utc(2026, 12, 6, 11, 9, 59)),
            None
        );
        // A sparse schedule over a long window still ends at its only fire.
        let yearly = CronSchedule::parse("0 0 1 1 *").unwrap();
        assert_eq!(
            yearly.latest_in(utc(2026, 12, 6, 0, 0, 0), utc(2027, 6, 1, 12, 0, 0)),
            Some(utc(2027, 1, 1, 0, 0, 0))
        );
    }

    #[test]
    fn parses_and_matches_standard_cron_expressions() {
        let every_15 = CronSchedule::parse("*/15 * * * *").unwrap();
        assert!(every_15.matches(utc(2026, 12, 6, 10, 0, 0)));
        assert!(every_15.matches(utc(2026, 12, 6, 10, 15, 30)));
        assert!(!every_15.matches(utc(2026, 12, 6, 10, 16, 0)));

        // 2026-12-06 is a Sunday (dow 0 or 7).
        let sundays = CronSchedule::parse("30 9 * * 7").unwrap();
        assert!(sundays.matches(utc(2026, 12, 6, 9, 30, 0)));
        assert!(!sundays.matches(utc(2026, 12, 7, 9, 30, 0)));

        let range_list = CronSchedule::parse("0,30 9-17 * 12 1-5").unwrap();
        assert!(range_list.matches(utc(2026, 12, 7, 9, 30, 0))); // Monday
        assert!(!range_list.matches(utc(2026, 12, 6, 9, 30, 0))); // Sunday
        assert!(!range_list.matches(utc(2026, 11, 2, 9, 30, 0))); // November

        let hourly = CronSchedule::parse("@hourly").unwrap();
        assert!(hourly.matches(utc(2026, 12, 6, 14, 0, 0)));
        assert!(!hourly.matches(utc(2026, 12, 6, 14, 1, 0)));
    }

    #[test]
    fn rejects_malformed_cron_expressions() {
        assert!(CronSchedule::parse("* * * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
        assert!(CronSchedule::parse("10-5 * * * *").is_err());
        assert!(CronSchedule::parse("0 0 0 * *").is_err());
        assert!(CronSchedule::parse("0 0 * 13 *").is_err());
        assert!(CronSchedule::parse("0 0 * * 8").is_err());
    }

    #[test]
    fn next_after_is_strictly_after_and_normalizes_to_utc_minute() {
        let every_min = CronSchedule::parse("* * * * *").unwrap();
        // Exact minute boundary advances by 1 minute.
        assert_eq!(
            every_min.next_after(utc(2026, 12, 6, 10, 0, 0)),
            Some(utc(2026, 12, 6, 10, 1, 0))
        );
        // Mid-minute advances to the next minute with seconds == 0.
        assert_eq!(
            every_min.next_after(utc(2026, 12, 6, 10, 0, 42)),
            Some(utc(2026, 12, 6, 10, 1, 0))
        );
        // Non-UTC offset input is evaluated in UTC.
        let plus_two =
            utc(2026, 12, 6, 10, 0, 15).to_offset(time::UtcOffset::from_hms(2, 0, 0).unwrap());
        assert_eq!(
            every_min.next_after(plus_two),
            Some(utc(2026, 12, 6, 10, 1, 0))
        );
    }

    #[test]
    fn next_after_handles_minute_hour_day_month_year_wrap_around() {
        let step = CronSchedule::parse("*/15 * * * *").unwrap();
        assert_eq!(
            step.next_after(utc(2026, 12, 6, 10, 0, 0)),
            Some(utc(2026, 12, 6, 10, 15, 0))
        );
        assert_eq!(
            step.next_after(utc(2026, 12, 6, 10, 45, 0)),
            Some(utc(2026, 12, 6, 11, 0, 0))
        );
        assert_eq!(
            step.next_after(utc(2026, 12, 31, 23, 50, 0)),
            Some(utc(2027, 1, 1, 0, 0, 0))
        );

        // Stepped range inside hour wraps to next day.
        let business = CronSchedule::parse("5-45/20 9-17 * * 1-5").unwrap();
        // 2026-12-04 is Friday.
        assert_eq!(
            business.next_after(utc(2026, 12, 4, 17, 45, 0)),
            Some(utc(2026, 12, 7, 9, 5, 0)) // Monday 09:05
        );
        assert_eq!(
            business.next_after(utc(2026, 12, 7, 9, 5, 0)),
            Some(utc(2026, 12, 7, 9, 25, 0))
        );
    }

    #[test]
    fn next_after_supports_standard_aliases() {
        let hourly = CronSchedule::parse("@hourly").unwrap();
        assert_eq!(
            hourly.next_after(utc(2026, 12, 6, 14, 0, 0)),
            Some(utc(2026, 12, 6, 15, 0, 0))
        );

        let daily = CronSchedule::parse("@daily").unwrap();
        assert_eq!(
            daily.next_after(utc(2026, 12, 6, 0, 0, 0)),
            Some(utc(2026, 12, 7, 0, 0, 0))
        );

        // 2026-12-06 is Sunday.
        let weekly = CronSchedule::parse("@weekly").unwrap();
        assert_eq!(
            weekly.next_after(utc(2026, 12, 6, 0, 0, 0)),
            Some(utc(2026, 12, 13, 0, 0, 0))
        );
        assert_eq!(
            weekly.next_after(utc(2026, 12, 7, 12, 30, 0)),
            Some(utc(2026, 12, 13, 0, 0, 0))
        );

        let monthly = CronSchedule::parse("@monthly").unwrap();
        assert_eq!(
            monthly.next_after(utc(2026, 12, 1, 0, 0, 0)),
            Some(utc(2027, 1, 1, 0, 0, 0))
        );
    }

    #[test]
    fn next_after_handles_vixie_dom_dow_or_and_leap_day_and_impossible_date() {
        // Vixie OR semantics: 15th OR Monday at 08:00.
        // 2026-12-06 is Sunday -> Monday is Dec 7, 15th is Dec 15 (Tuesday).
        let dom_or_dow = CronSchedule::parse("0 8 15 * 1").unwrap();
        assert_eq!(
            dom_or_dow.next_after(utc(2026, 12, 6, 8, 0, 0)),
            Some(utc(2026, 12, 7, 8, 0, 0))
        );
        assert_eq!(
            dom_or_dow.next_after(utc(2026, 12, 14, 8, 0, 0)),
            Some(utc(2026, 12, 15, 8, 0, 0))
        );

        // Leap day: Feb 29 at 12:00 UTC.
        let leap = CronSchedule::parse("0 12 29 2 *").unwrap();
        assert_eq!(
            leap.next_after(utc(2025, 3, 1, 0, 0, 0)),
            Some(utc(2028, 2, 29, 12, 0, 0))
        );
        assert_eq!(
            leap.next_after(utc(2028, 2, 29, 12, 0, 0)),
            Some(utc(2032, 2, 29, 12, 0, 0))
        );
        // Across non-leap century year 2100 (8-year gap 2096 -> 2104).
        assert_eq!(
            leap.next_after(utc(2096, 3, 1, 0, 0, 0)),
            Some(utc(2104, 2, 29, 12, 0, 0))
        );

        // Impossible calendar date (Feb 31) terminates and returns None.
        let impossible = CronSchedule::parse("0 0 31 2 *").unwrap();
        assert_eq!(impossible.next_after(utc(2026, 1, 1, 0, 0, 0)), None);
    }
}
