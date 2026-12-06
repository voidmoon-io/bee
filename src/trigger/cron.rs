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
}
