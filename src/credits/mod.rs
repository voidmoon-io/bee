//! Credit pacing, grant windows, provider spend reconciliation, and spend-down advice.
//!
//! Configured under `[credits]` in operator-owned configuration (`~/.config/bee/config.toml` or
//! `--config`), never in repository `.bee/config.toml`. Each grant carries its own `[granted,
//! expires)` window (or a `recurring = "monthly"` schedule) and an optional
//! `observed_remaining_usd` / `observed_at` Console anchor.
//!
//! Pure pacing and window math live here alongside [`fetch`] (cached Anthropic & OpenAI
//! organization cost fetchers) and [`mod@advise`] (advise-only spend-down recommendations). Wave 2's
//! interactive `/credits` command can call [`cached_summary`] in one line without blocking on
//! network I/O.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime};

use crate::metrics::{self, pricing, CallRecord};
use crate::safe_text::safe_line;
use crate::sandbox::INHERITED_ENV_VARS;

pub mod advise;
pub mod fetch;

pub use advise::{advise, Advice, AdviceKind};
pub use fetch::{default_cache_dir, CachedProviderCosts, ProviderCostLookup, CACHE_TTL_SECS};

/// Recurrence cadence for a credit grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recurring {
    Monthly,
}

/// One credit grant under `[[credits.<provider>.grant]]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub amount_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurring: Option<Recurring>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renews_day: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_remaining_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_key_env: Option<String>,
}

/// Per-provider credits configuration (`[credits.<provider>]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredits {
    /// Optional provider-level admin key env var (may also be set per grant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant: Vec<GrantConfig>,
}

/// Top-level `[credits]` configuration table, keyed by provider (`anthropic`, `openai`, `gemini`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CreditsConfig {
    pub providers: BTreeMap<String, ProviderCredits>,
}

/// Validate that `name` is a non-empty, safe POSIX environment variable name suitable for holding
/// an organization admin credential.
pub fn validate_admin_key_env(name: &str) -> Result<(), String> {
    if name.is_empty() || name != name.trim() {
        return Err("admin_key_env must not be empty or padded with whitespace".to_string());
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err("admin_key_env must not be empty".to_string());
    };
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!(
            "admin_key_env `{name}` must be a valid ASCII environment variable identifier"
        ));
    }
    if name.starts_with("LD_") || INHERITED_ENV_VARS.contains(&name) {
        return Err(format!(
            "admin_key_env `{name}` may not name an inherited system or loader variable"
        ));
    }
    Ok(())
}

impl CreditsConfig {
    pub fn is_empty(&self) -> bool {
        self.providers.values().all(|p| p.grant.is_empty())
    }

    /// Merge `later` over `self` provider by provider (a later trusted layer replaces any provider
    /// it specifies while keeping other providers from earlier layers).
    pub fn merge(mut self, later: CreditsConfig) -> CreditsConfig {
        for (provider, cfg) in later.providers {
            self.providers.insert(provider, cfg);
        }
        self
    }

    /// Every `admin_key_env` variable named across all configured providers and grants.
    pub fn admin_key_envs(&self) -> Vec<String> {
        let mut vars = Vec::new();
        for p in self.providers.values() {
            if let Some(k) = &p.admin_key_env {
                if !vars.contains(k) {
                    vars.push(k.clone());
                }
            }
            for g in &p.grant {
                if let Some(k) = &g.admin_key_env {
                    if !vars.contains(k) {
                        vars.push(k.clone());
                    }
                }
            }
        }
        vars
    }

    /// Validate all provider keys, `admin_key_env` names, grant amounts, and window definitions.
    pub fn validate(&self) -> Result<(), String> {
        for (provider, pcfg) in &self.providers {
            if provider.is_empty()
                || !provider
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                return Err(format!(
                    "credits provider key `{provider}` must be lowercase ASCII letters, digits, `-`, or `_`"
                ));
            }
            if let Some(env_name) = &pcfg.admin_key_env {
                validate_admin_key_env(env_name)?;
            }
            for (idx, g) in pcfg.grant.iter().enumerate() {
                let label = g
                    .name
                    .as_deref()
                    .map(|n| format!("grant `{n}`"))
                    .unwrap_or_else(|| format!("grant #{}", idx + 1));
                if !g.amount_usd.is_finite() || g.amount_usd <= 0.0 {
                    return Err(format!(
                        "credits.{provider} {label}: amount_usd must be a positive finite number"
                    ));
                }
                if let Some(day) = g.renews_day {
                    if !(1..=31).contains(&day) {
                        return Err(format!(
                            "credits.{provider} {label}: renews_day must be in 1..=31 (got {day})"
                        ));
                    }
                }
                if let Some(env_name) = &g.admin_key_env {
                    validate_admin_key_env(env_name)?;
                }
                match (&g.observed_remaining_usd, &g.observed_at) {
                    (Some(rem), Some(at)) => {
                        if !rem.is_finite() || *rem < 0.0 {
                            return Err(format!(
                                "credits.{provider} {label}: observed_remaining_usd must be non-negative"
                            ));
                        }
                        parse_instant(at).map_err(|e| {
                            format!("credits.{provider} {label}: invalid observed_at `{at}`: {e}")
                        })?;
                    }
                    (Some(_), None) | (None, Some(_)) => {
                        return Err(format!(
                            "credits.{provider} {label}: observed_remaining_usd and observed_at must be set together"
                        ));
                    }
                    (None, None) => {}
                }
                let probe_now = OffsetDateTime::UNIX_EPOCH;
                resolve_window_bounds(g, probe_now)
                    .map_err(|e| format!("credits.{provider} {label}: {e}"))?;
            }
        }
        Ok(())
    }
}

/// Resolved UTC window `[start, end)` for one grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantWindow {
    /// Inclusive UTC start timestamp (RFC 3339).
    pub start: String,
    /// Exclusive UTC end timestamp (RFC 3339).
    pub end: String,
    /// `YYYY-MM-DD` start date in UTC.
    pub granted_date: String,
    /// `YYYY-MM-DD` expiry date in UTC.
    pub expires_date: String,
}

/// Where a provider's reported spend came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpendSource {
    /// Local `events.jsonl` log only (`note` carries the fallback reason if an admin key was set).
    Local {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// Provider organization cost API for completed UTC days + local `events.jsonl` tail.
    Reconciled {
        provider_usd: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        through_date: Option<String>,
        local_usd: f64,
        from_cache: bool,
    },
}

/// Pacing metrics for a single grant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrantPace {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub window: GrantWindow,
    pub expired: bool,
    pub anchored: bool,
    pub allotment_usd: f64,
    pub spent_usd: f64,
    pub remaining_usd: f64,
    pub ideal_spend_usd: f64,
    pub elapsed_pct: f64,
    pub spent_pct: f64,
    pub days_left: f64,
    pub burn_rate_per_day: f64,
    pub projected_unused_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_runout_date: Option<String>,
}

/// Rolled-up pacing metrics across all grants configured for one provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderPace {
    pub provider: String,
    pub allotment_usd: f64,
    pub spent_usd: f64,
    pub remaining_usd: f64,
    pub ideal_spend_usd: f64,
    pub elapsed_pct: f64,
    pub spent_pct: f64,
    pub days_left: f64,
    pub burn_rate_per_day: f64,
    pub projected_unused_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_runout_date: Option<String>,
    pub source: SpendSource,
    pub unpriced_calls: usize,
    pub grants: Vec<GrantPace>,
}

/// Full output of `bee credits` (and `--json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreditsReport {
    pub generated_at: String,
    pub providers: Vec<ProviderPace>,
    pub advice: Vec<Advice>,
}

// --- Date & timestamp utilities (pure `time 0.3` formatting/parsing, no `macros` feature) --------

pub(crate) fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub(crate) fn parse_rfc3339(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s.trim(), &Rfc3339)
        .ok()
        .map(|dt| dt.to_offset(time::UtcOffset::UTC))
}

pub(crate) fn format_date(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), d.month() as u8, d.day())
}

/// Parse `YYYY-MM-DD` as `00:00:00Z` on that UTC calendar date.
pub(crate) fn parse_date_midnight_utc(s: &str) -> Result<OffsetDateTime, String> {
    let s = s.trim();
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err("expected YYYY-MM-DD".to_string());
    }
    let year: i32 = parts[0]
        .parse()
        .map_err(|_| "invalid year in date".to_string())?;
    let month_u8: u8 = parts[1]
        .parse()
        .map_err(|_| "invalid month in date".to_string())?;
    let day: u8 = parts[2]
        .parse()
        .map_err(|_| "invalid day in date".to_string())?;
    let month = Month::try_from(month_u8).map_err(|_| format!("month {month_u8} out of range"))?;
    let date =
        Date::from_calendar_date(year, month, day).map_err(|e| format!("invalid date: {e}"))?;
    let pdt = date.with_hms(0, 0, 0).map_err(|e| e.to_string())?;
    Ok(pdt.assume_utc())
}

/// Parse either an RFC 3339 timestamp (`2026-11-30T00:00:00Z`) or a bare `YYYY-MM-DD` UTC date.
pub fn parse_instant(s: &str) -> Result<OffsetDateTime, String> {
    let s = s.trim();
    if let Some(dt) = parse_rfc3339(s) {
        return Ok(dt);
    }
    parse_date_midnight_utc(s)
        .map_err(|_| format!("expected YYYY-MM-DD or RFC 3339 timestamp, got `{s}`"))
}

pub(crate) fn extract_yyyy_mm_dd(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(dt) = parse_rfc3339(s) {
        return Some(format_date(dt.date()));
    }
    let head = s.get(0..10)?;
    parse_date_midnight_utc(head)
        .ok()
        .map(|dt| format_date(dt.date()))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 30,
    }
}

fn shift_year_month(year: i32, month: u8, delta_months: i32) -> (i32, u8) {
    let total = year * 12 + (month as i32 - 1) + delta_months;
    let y = total.div_euclid(12);
    let m = (total.rem_euclid(12) + 1) as u8;
    (y, m)
}

fn make_utc(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<OffsetDateTime, String> {
    let m = Month::try_from(month).map_err(|_| format!("invalid month {month}"))?;
    let clamped_day = day.clamp(1, days_in_month(year, month));
    let date = Date::from_calendar_date(year, m, clamped_day).map_err(|e| e.to_string())?;
    let pdt = date
        .with_hms(hour, minute, second)
        .map_err(|e| e.to_string())?;
    Ok(pdt.assume_utc())
}

fn roll_monthly_forward(
    start0: OffsetDateTime,
    end0: OffsetDateTime,
    anchor_day: u8,
    now: OffsetDateTime,
) -> Result<(OffsetDateTime, OffsetDateTime), String> {
    if now < end0 {
        return Ok((start0, end0));
    }
    let base_year = end0.year();
    let base_month = end0.month() as u8;
    let (h, m, s) = (end0.hour(), end0.minute(), end0.second());
    let mut prev_end = end0;
    for k in 1..=2400 {
        let (ny, nm) = shift_year_month(base_year, base_month, k);
        let next_end = make_utc(ny, nm, anchor_day, h, m, s)?;
        if now < next_end {
            return Ok((prev_end, next_end));
        }
        prev_end = next_end;
    }
    Err("grant recurrence window exceeds 200 years".to_string())
}

/// Resolve the active (or, for non-recurring expired grants, fixed) `[start, end)` UTC bounds at
/// `now`.
pub fn resolve_window_bounds(
    grant: &GrantConfig,
    now: OffsetDateTime,
) -> Result<(OffsetDateTime, OffsetDateTime), String> {
    let now = now.to_offset(time::UtcOffset::UTC);
    let parsed_start = grant.granted.as_deref().map(parse_instant).transpose()?;
    let parsed_end = grant.expires.as_deref().map(parse_instant).transpose()?;

    match (parsed_start, parsed_end, grant.recurring) {
        (Some(start0), Some(end0), None) => {
            if start0 >= end0 {
                return Err("`granted` must be earlier than `expires`".to_string());
            }
            Ok((start0, end0))
        }
        (Some(start0), Some(end0), Some(Recurring::Monthly)) => {
            if start0 >= end0 {
                return Err("`granted` must be earlier than `expires`".to_string());
            }
            let anchor_day = grant.renews_day.unwrap_or_else(|| end0.day());
            roll_monthly_forward(start0, end0, anchor_day, now)
        }
        (None, None, Some(Recurring::Monthly)) => {
            let rday = grant.renews_day.ok_or_else(|| {
                "recurring monthly grant without `granted`/`expires` requires `renews_day`"
                    .to_string()
            })?;
            let cand = make_utc(now.year(), now.month() as u8, rday, 0, 0, 0)?;
            if now >= cand {
                let (ny, nm) = shift_year_month(now.year(), now.month() as u8, 1);
                let end = make_utc(ny, nm, rday, 0, 0, 0)?;
                Ok((cand, end))
            } else {
                let (py, pm) = shift_year_month(now.year(), now.month() as u8, -1);
                let start = make_utc(py, pm, rday, 0, 0, 0)?;
                Ok((start, cand))
            }
        }
        (Some(start0), None, Some(Recurring::Monthly)) => {
            let rday = grant.renews_day.unwrap_or_else(|| start0.day());
            let cand = make_utc(
                start0.year(),
                start0.month() as u8,
                rday,
                start0.hour(),
                start0.minute(),
                start0.second(),
            )?;
            let end0 = if cand > start0 {
                cand
            } else {
                let (ny, nm) = shift_year_month(start0.year(), start0.month() as u8, 1);
                make_utc(ny, nm, rday, start0.hour(), start0.minute(), start0.second())?
            };
            roll_monthly_forward(start0, end0, rday, now)
        }
        (None, Some(end0), Some(Recurring::Monthly)) => {
            let rday = grant.renews_day.unwrap_or_else(|| end0.day());
            let (py, pm) = shift_year_month(end0.year(), end0.month() as u8, -1);
            let start0 = make_utc(py, pm, rday, end0.hour(), end0.minute(), end0.second())?;
            roll_monthly_forward(start0, end0, rday, now)
        }
        _ => Err(
            "grant must specify both `granted` and `expires`, or `recurring = \"monthly\"` with `renews_day` / `granted`"
                .to_string(),
        ),
    }
}

fn build_grant_window(start: OffsetDateTime, end: OffsetDateTime) -> GrantWindow {
    GrantWindow {
        start: format_rfc3339(start),
        end: format_rfc3339(end),
        granted_date: format_date(start.date()),
        expires_date: format_date(end.date()),
    }
}

// --- Pure single-grant pace calculation ----------------------------------------------------------

/// Pure pace calculation for a single grant at `now`.
///
/// * `spend_in_window`: USD spent within `[start, min(end, now)]`.
/// * `spend_since_observed`: USD spent strictly after `observed_at` (used when an
///   `observed_remaining_usd` anchor falls inside the active `[start, end)` window).
pub fn pace_grant(
    grant: &GrantConfig,
    start: OffsetDateTime,
    end: OffsetDateTime,
    spend_in_window: f64,
    spend_since_observed: f64,
    now: OffsetDateTime,
) -> GrantPace {
    let now = now.to_offset(time::UtcOffset::UTC);
    let expired = now >= end;
    let total_secs = (end - start).as_seconds_f64().max(1.0);
    let total_days = total_secs / 86_400.0;
    let elapsed_secs = (now - start).as_seconds_f64().clamp(0.0, total_secs);
    let elapsed_days = elapsed_secs / 86_400.0;
    let days_left = (total_days - elapsed_days).max(0.0);
    let elapsed_fraction = (elapsed_days / total_days).clamp(0.0, 1.0);
    let elapsed_pct = elapsed_fraction * 100.0;

    let allotment_usd = grant.amount_usd.max(0.0);
    let active_anchor = match (
        grant.observed_remaining_usd,
        grant
            .observed_at
            .as_deref()
            .and_then(|s| parse_instant(s).ok()),
    ) {
        (Some(rem), Some(obs_dt)) if obs_dt >= start && obs_dt <= now => Some(rem.max(0.0)),
        _ => None,
    };

    let (anchored, spent_usd, remaining_usd) = match active_anchor {
        Some(obs_rem) => {
            let delta = spend_since_observed.max(0.0);
            let rem = if expired {
                0.0
            } else {
                (obs_rem - delta).max(0.0)
            };
            let implied_prior = (allotment_usd - obs_rem).max(0.0);
            (true, implied_prior + delta, rem)
        }
        None => {
            let spent = spend_in_window.max(0.0);
            let rem = if expired {
                0.0
            } else {
                (allotment_usd - spent).max(0.0)
            };
            (false, spent, rem)
        }
    };

    let ideal_spend_usd = allotment_usd * elapsed_fraction;
    let spent_pct = if allotment_usd > 0.0 {
        (spent_usd / allotment_usd) * 100.0
    } else {
        0.0
    };
    let burn_rate_per_day = if elapsed_days > 0.0 {
        spent_usd / elapsed_days
    } else {
        0.0
    };

    let projected_unused_usd = if expired {
        0.0
    } else {
        (remaining_usd - burn_rate_per_day * days_left).max(0.0)
    };

    let projected_runout_date = if expired {
        None
    } else if remaining_usd <= 0.0 {
        Some(format_date(now.date()))
    } else if burn_rate_per_day > 0.0 {
        let days_to_zero = remaining_usd / burn_rate_per_day;
        if days_to_zero < days_left {
            let runout_secs = (days_to_zero * 86_400.0).round() as i64;
            let runout_dt = now + time::Duration::seconds(runout_secs);
            Some(format_date(runout_dt.date()))
        } else {
            None
        }
    } else {
        None
    };

    GrantPace {
        name: grant.name.clone(),
        window: build_grant_window(start, end),
        expired,
        anchored,
        allotment_usd,
        spent_usd,
        remaining_usd,
        ideal_spend_usd,
        elapsed_pct,
        spent_pct,
        days_left,
        burn_rate_per_day,
        projected_unused_usd,
        projected_runout_date,
    }
}

// --- Provider reconciliation & multi-grant FEFO drawdown -----------------------------------------

fn record_matches_provider(rec: &CallRecord, provider_key: &str) -> bool {
    if rec.provider == provider_key {
        return true;
    }
    if let Some((prefix, _)) = rec.model_id.split_once('/') {
        if prefix == provider_key {
            return true;
        }
    }
    if rec.provider == "openai-compat" {
        return pricing::model_vendor(&rec.model_id) == Some(provider_key);
    }
    false
}

#[derive(Debug, Clone)]
struct SpendEvent {
    ts: OffsetDateTime,
    day: String,
    usd: f64,
    from_provider_bucket: bool,
}

#[allow(clippy::too_many_arguments)]
fn collect_local_events(
    provider: &str,
    records: &[CallRecord],
    earliest_start: OffsetDateTime,
    latest_end: OffsetDateTime,
    now: OffsetDateTime,
    active_windows: &[(OffsetDateTime, OffsetDateTime)],
    events: &mut Vec<SpendEvent>,
    unpriced_calls: &mut usize,
) {
    for rec in records {
        if !record_matches_provider(rec, provider) {
            continue;
        }
        let Some(ts) = parse_rfc3339(&rec.ts) else {
            continue;
        };
        if ts < earliest_start || ts > now || ts >= latest_end {
            continue;
        }
        match rec.effective_cost() {
            Some(c) => events.push(SpendEvent {
                ts,
                day: format_date(ts.date()),
                usd: c,
                from_provider_bucket: false,
            }),
            None => {
                if active_windows
                    .iter()
                    .any(|(s, e)| ts >= *s && ts < *e && now < *e)
                {
                    *unpriced_calls += 1;
                }
            }
        }
    }
}

/// Evaluate one provider's grants against `lookup` (remote/cached daily buckets or fallback) and
/// local `records` at `now`.
pub fn evaluate_provider(
    provider: &str,
    pcfg: &ProviderCredits,
    records: &[CallRecord],
    lookup: ProviderCostLookup,
    now: OffsetDateTime,
) -> ProviderPace {
    let now = now.to_offset(time::UtcOffset::UTC);
    let today_utc = format_date(now.date());

    struct ResolvedGrant<'a> {
        cfg: &'a GrantConfig,
        start: OffsetDateTime,
        end: OffsetDateTime,
        obs_at: Option<(OffsetDateTime, String, bool)>,
        cap_remaining: f64,
        spend_in_window: f64,
        spend_since_obs: f64,
    }

    let mut grants: Vec<ResolvedGrant<'_>> = Vec::with_capacity(pcfg.grant.len());
    for g in &pcfg.grant {
        let Ok((start, end)) = resolve_window_bounds(g, now) else {
            continue;
        };
        let obs_at = g.observed_at.as_deref().and_then(|raw| {
            let dt = parse_instant(raw).ok()?;
            if dt >= start && dt <= now && g.observed_remaining_usd.is_some() {
                let day = format_date(dt.date());
                let is_bare_date = raw.trim().len() == 10;
                Some((dt, day, is_bare_date))
            } else {
                None
            }
        });
        let cap_remaining = match (g.observed_remaining_usd, &obs_at) {
            (Some(rem), Some(_)) => rem.max(0.0),
            _ => g.amount_usd.max(0.0),
        };
        grants.push(ResolvedGrant {
            cfg: g,
            start,
            end,
            obs_at,
            cap_remaining,
            spend_in_window: 0.0,
            spend_since_obs: 0.0,
        });
    }

    // Earliest-expiring grant absorbs shared window spend first (FEFO).
    grants.sort_by(|a, b| a.end.cmp(&b.end).then(a.start.cmp(&b.start)));

    let earliest_start = grants.iter().map(|g| g.start).min().unwrap_or(now);
    let latest_end = grants.iter().map(|g| g.end).max().unwrap_or(now);
    let earliest_start_date = format_date(earliest_start.date());
    let active_windows: Vec<(OffsetDateTime, OffsetDateTime)> =
        grants.iter().map(|g| (g.start, g.end)).collect();

    let mut events: Vec<SpendEvent> = Vec::new();
    let mut unpriced_calls = 0usize;

    let source = match lookup {
        ProviderCostLookup::Available { costs, from_cache } => {
            let through_date = costs
                .daily_usd
                .keys()
                .filter(|d| {
                    d.as_str() < today_utc.as_str() && d.as_str() >= earliest_start_date.as_str()
                })
                .max()
                .cloned();

            let mut provider_usd = 0.0;
            if let Some(ref td) = through_date {
                for (day, &usd) in &costs.daily_usd {
                    if day.as_str() >= earliest_start_date.as_str() && day.as_str() <= td.as_str() {
                        if let Ok(day_start) = parse_date_midnight_utc(day) {
                            let bucket_ts = day_start + time::Duration::hours(12);
                            if bucket_ts >= earliest_start && bucket_ts < latest_end {
                                provider_usd += usd;
                                events.push(SpendEvent {
                                    ts: bucket_ts,
                                    day: day.clone(),
                                    usd,
                                    from_provider_bucket: true,
                                });
                            }
                        }
                    }
                }
            }

            let mut local_usd = 0.0;
            for rec in records {
                if !record_matches_provider(rec, provider) {
                    continue;
                }
                let Some(ts) = parse_rfc3339(&rec.ts) else {
                    continue;
                };
                if ts < earliest_start || ts > now || ts >= latest_end {
                    continue;
                }
                let rec_day = format_date(ts.date());
                let is_tail = through_date
                    .as_deref()
                    .is_none_or(|td| rec_day.as_str() > td);
                if is_tail {
                    match rec.effective_cost() {
                        Some(c) => {
                            local_usd += c;
                            events.push(SpendEvent {
                                ts,
                                day: rec_day,
                                usd: c,
                                from_provider_bucket: false,
                            });
                        }
                        None => {
                            if active_windows
                                .iter()
                                .any(|(s, e)| ts >= *s && ts < *e && now < *e)
                            {
                                unpriced_calls += 1;
                            }
                        }
                    }
                } else {
                    let needed_on_anchor_day = grants.iter().any(|g| {
                        g.obs_at
                            .as_ref()
                            .is_some_and(|(obs_dt, obs_day, _)| *obs_day == rec_day && ts > *obs_dt)
                    });
                    if needed_on_anchor_day {
                        if let Some(c) = rec.effective_cost() {
                            events.push(SpendEvent {
                                ts,
                                day: rec_day,
                                usd: c,
                                from_provider_bucket: false,
                            });
                        }
                    }
                }
            }

            SpendSource::Reconciled {
                provider_usd,
                through_date,
                local_usd,
                from_cache,
            }
        }
        ProviderCostLookup::Unconfigured => {
            collect_local_events(
                provider,
                records,
                earliest_start,
                latest_end,
                now,
                &active_windows,
                &mut events,
                &mut unpriced_calls,
            );
            SpendSource::Local { note: None }
        }
        ProviderCostLookup::Fallback { reason } => {
            collect_local_events(
                provider,
                records,
                earliest_start,
                latest_end,
                now,
                &active_windows,
                &mut events,
                &mut unpriced_calls,
            );
            SpendSource::Local { note: Some(reason) }
        }
    };

    events.sort_by_key(|a| a.ts);

    for ev in &events {
        if ev.usd <= 0.0 {
            continue;
        }
        let mut remaining_to_place = ev.usd;
        let mut last_matching_idx: Option<usize> = None;

        for (idx, g) in grants.iter_mut().enumerate() {
            if ev.ts < g.start || ev.ts >= g.end {
                continue;
            }
            if let Some((obs_dt, obs_day, _is_bare_date)) = &g.obs_at {
                if ev.from_provider_bucket {
                    if ev.day.as_str() <= obs_day.as_str() {
                        continue;
                    }
                } else if ev.ts <= *obs_dt {
                    continue;
                }
                last_matching_idx = Some(idx);
                let take = remaining_to_place.min(g.cap_remaining);
                g.spend_since_obs += take;
                g.cap_remaining = (g.cap_remaining - take).max(0.0);
                remaining_to_place -= take;
                if remaining_to_place <= 1e-12 {
                    break;
                }
            } else {
                if !ev.from_provider_bucket
                    && matches!(
                        &source,
                        SpendSource::Reconciled {
                            through_date: Some(td),
                            ..
                        } if ev.day.as_str() <= td.as_str()
                    )
                {
                    continue;
                }
                last_matching_idx = Some(idx);
                let take = remaining_to_place.min(g.cap_remaining);
                g.spend_in_window += take;
                g.cap_remaining = (g.cap_remaining - take).max(0.0);
                remaining_to_place -= take;
                if remaining_to_place <= 1e-12 {
                    break;
                }
            }
        }

        if remaining_to_place > 1e-12 {
            if let Some(idx) = last_matching_idx {
                let g = &mut grants[idx];
                if g.obs_at.is_some() {
                    g.spend_since_obs += remaining_to_place;
                } else {
                    g.spend_in_window += remaining_to_place;
                }
            }
        }
    }

    let grant_paces: Vec<GrantPace> = grants
        .iter()
        .map(|g| {
            pace_grant(
                g.cfg,
                g.start,
                g.end,
                g.spend_in_window,
                g.spend_since_obs,
                now,
            )
        })
        .collect();

    rollup_provider_pace(provider, grant_paces, source, unpriced_calls)
}

fn rollup_provider_pace(
    provider: &str,
    grants: Vec<GrantPace>,
    source: SpendSource,
    unpriced_calls: usize,
) -> ProviderPace {
    let active: Vec<&GrantPace> = grants.iter().filter(|g| !g.expired).collect();
    if active.is_empty() {
        let spent_usd: f64 = grants.iter().map(|g| g.spent_usd).sum();
        return ProviderPace {
            provider: provider.to_string(),
            allotment_usd: 0.0,
            spent_usd,
            remaining_usd: 0.0,
            ideal_spend_usd: 0.0,
            elapsed_pct: 100.0,
            spent_pct: 0.0,
            days_left: 0.0,
            burn_rate_per_day: 0.0,
            projected_unused_usd: 0.0,
            projected_runout_date: None,
            source,
            unpriced_calls,
            grants,
        };
    }

    let allotment_usd: f64 = active.iter().map(|g| g.allotment_usd).sum();
    let spent_usd: f64 = active.iter().map(|g| g.spent_usd).sum();
    let remaining_usd: f64 = active.iter().map(|g| g.remaining_usd).sum();
    let ideal_spend_usd: f64 = active.iter().map(|g| g.ideal_spend_usd).sum();
    let elapsed_pct = if allotment_usd > 0.0 {
        (ideal_spend_usd / allotment_usd) * 100.0
    } else {
        active[0].elapsed_pct
    };
    let spent_pct = if allotment_usd > 0.0 {
        (spent_usd / allotment_usd) * 100.0
    } else {
        0.0
    };
    let days_left = active.iter().map(|g| g.days_left).fold(0.0_f64, f64::max);
    let burn_rate_per_day: f64 = active.iter().map(|g| g.burn_rate_per_day).sum();
    let projected_unused_usd: f64 = active.iter().map(|g| g.projected_unused_usd).sum();
    let projected_runout_date = if active.iter().all(|g| g.projected_runout_date.is_some()) {
        active
            .iter()
            .filter_map(|g| g.projected_runout_date.clone())
            .max()
    } else {
        None
    };

    ProviderPace {
        provider: provider.to_string(),
        allotment_usd,
        spent_usd,
        remaining_usd,
        ideal_spend_usd,
        elapsed_pct,
        spent_pct,
        days_left,
        burn_rate_per_day,
        projected_unused_usd,
        projected_runout_date,
        source,
        unpriced_calls,
        grants,
    }
}

fn provider_admin_key_env(pcfg: &ProviderCredits) -> Option<&str> {
    pcfg.admin_key_env
        .as_deref()
        .or_else(|| pcfg.grant.iter().find_map(|g| g.admin_key_env.as_deref()))
}

fn provider_earliest_start_date(pcfg: &ProviderCredits, now: OffsetDateTime) -> String {
    pcfg.grant
        .iter()
        .filter_map(|g| resolve_window_bounds(g, now).ok().map(|(s, _)| s))
        .min()
        .map(|dt| format_date(dt.date()))
        .unwrap_or_else(|| format_date(now.date()))
}

/// Build a full [`CreditsReport`], consulting cached or live provider cost APIs when configured.
pub async fn collect_report(
    config: &CreditsConfig,
    configured_models: &[String],
    records: &[CallRecord],
    cache_dir: Option<&Path>,
    refresh: bool,
    now: OffsetDateTime,
) -> CreditsReport {
    let now = now.to_offset(time::UtcOffset::UTC);
    let mut providers = Vec::new();
    for (provider, pcfg) in &config.providers {
        if pcfg.grant.is_empty() {
            continue;
        }
        let start_date = provider_earliest_start_date(pcfg, now);
        let admin_env = provider_admin_key_env(pcfg);
        let lookup = fetch::resolve_provider_costs(
            provider,
            admin_env,
            &start_date,
            cache_dir,
            refresh,
            now,
        )
        .await;
        providers.push(evaluate_provider(provider, pcfg, records, lookup, now));
    }
    let advice = advise(&providers, configured_models);
    CreditsReport {
        generated_at: format_rfc3339(now),
        providers,
        advice,
    }
}

/// Synchronous, zero-network report builder over an explicit metrics slice and cache directory.
pub fn cached_report_at(
    config: &CreditsConfig,
    configured_models: &[String],
    records: &[CallRecord],
    cache_dir: Option<&Path>,
    now: OffsetDateTime,
) -> CreditsReport {
    let now = now.to_offset(time::UtcOffset::UTC);
    let mut providers = Vec::new();
    for (provider, pcfg) in &config.providers {
        if pcfg.grant.is_empty() {
            continue;
        }
        let start_date = provider_earliest_start_date(pcfg, now);
        let admin_env = provider_admin_key_env(pcfg);
        let lookup = fetch::lookup_cached_only(provider, admin_env, &start_date, cache_dir);
        providers.push(evaluate_provider(provider, pcfg, records, lookup, now));
    }
    let advice = advise(&providers, configured_models);
    CreditsReport {
        generated_at: format_rfc3339(now),
        providers,
        advice,
    }
}

/// Non-blocking snapshot from the default local state paths (`events.jsonl` + cached provider
/// JSON). Never performs network I/O.
pub fn cached_report(config: &CreditsConfig, configured_models: &[String]) -> CreditsReport {
    let records = metrics::metrics_path()
        .as_deref()
        .map(metrics::read_log)
        .unwrap_or_default();
    let cache_dir = default_cache_dir();
    cached_report_at(
        config,
        configured_models,
        &records,
        cache_dir.as_deref(),
        OffsetDateTime::now_utc(),
    )
}

/// One-line helper for Wave 2's REPL `/credits` command: renders the current credit summary from
/// cached provider data + local `events.jsonl` without blocking on network calls.
pub fn cached_summary(config: &CreditsConfig, configured_models: &[String]) -> String {
    render(&cached_report(config, configured_models))
}

/// Optional one-line startup hint when any configured provider is notably off pace or expiring
/// within 3 days. Never blocks on network calls; returns `None` when `[credits]` is unset or on
/// pace.
pub fn cached_startup_hint(config: &CreditsConfig, configured_models: &[String]) -> Option<String> {
    if config.is_empty() {
        return None;
    }
    let report = cached_report(config, configured_models);
    let first = report.advice.first()?;
    Some(format!(
        "credits: {} (run /credits for details)",
        safe_line(&first.headline)
    ))
}

/// Render a [`CreditsReport`] as human-readable terminal text.
pub fn render(report: &CreditsReport) -> String {
    if report.providers.is_empty() {
        return "no credit grants configured (add [[credits.anthropic.grant]] or [[credits.openai.grant]] in ~/.config/bee/config.toml).\n".to_string();
    }

    let mut out = String::new();
    for (idx, p) in report.providers.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "{}: ${:.2} remaining of ${:.2} (${:.2} spent · {:.1}% spent vs {:.1}% elapsed · projected unused ${:.2}",
            safe_line(&p.provider),
            p.remaining_usd,
            p.allotment_usd,
            p.spent_usd,
            p.spent_pct,
            p.elapsed_pct,
            p.projected_unused_usd,
        ));
        if let Some(runout) = &p.projected_runout_date {
            out.push_str(&format!(" · runs out ~{runout}"));
        }
        out.push_str(")\n");

        match &p.source {
            SpendSource::Local { note: None } => {
                out.push_str("  source: local\n");
            }
            SpendSource::Local { note: Some(reason) } => {
                out.push_str(&format!("  source: local ({})\n", safe_line(reason)));
            }
            SpendSource::Reconciled {
                provider_usd,
                through_date,
                local_usd,
                from_cache,
            } => {
                let cache_tag = if *from_cache { " [cached]" } else { "" };
                match through_date {
                    Some(td) => out.push_str(&format!(
                        "  source: provider ${provider_usd:.2} through {td} + local ${local_usd:.2}{cache_tag}\n"
                    )),
                    None => out.push_str(&format!(
                        "  source: provider ${provider_usd:.2} + local ${local_usd:.2}{cache_tag}\n"
                    )),
                }
            }
        }

        if p.unpriced_calls > 0 {
            out.push_str(&format!(
                "  warning: {} calls unpriced in active window (excluded from local spend)\n",
                p.unpriced_calls
            ));
        }

        for g in &p.grants {
            let title = g
                .name
                .as_deref()
                .map(safe_line)
                .unwrap_or_else(|| "grant".into());
            let mut tags = Vec::new();
            if g.anchored {
                tags.push("anchored");
            }
            if g.expired {
                tags.push("expired");
            }
            let tag_str = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            out.push_str(&format!(
                "  grant: {title}{tag_str} ({} -> {}) · ${:.2} / ${:.2} left · {:.1}d remaining · burn ${:.2}/day\n",
                g.window.granted_date,
                g.window.expires_date,
                g.remaining_usd,
                g.allotment_usd,
                g.days_left,
                g.burn_rate_per_day,
            ));
        }
    }

    if !report.advice.is_empty() {
        out.push_str("\nadvice:\n");
        for a in &report.advice {
            let badge = match a.kind {
                AdviceKind::ExpiringSoon => "expiring-soon",
                AdviceKind::UnderPace => "under-pace",
                AdviceKind::OverPace => "over-pace",
            };
            out.push_str(&format!("  [{badge}] {}\n", safe_line(&a.headline)));
            for s in &a.suggestions {
                out.push_str(&format!("    - {}\n", safe_line(s)));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_call(ts: &str, provider: &str, model_id: &str, cost: Option<f64>) -> CallRecord {
        CallRecord {
            ts: ts.to_string(),
            session_id: "s1".to_string(),
            kind: "repl".to_string(),
            project: "/work".to_string(),
            provider: provider.to_string(),
            model_id: model_id.to_string(),
            input_tokens: 1_000,
            output_tokens: 500,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            ttft_ms: None,
            latency_ms: 500,
            throughput_tok_s: None,
            stop_reason: "end_turn".to_string(),
            outcome: "ok".to_string(),
            cost_usd: cost,
            pricing_version: "test".to_string(),
            cache_write_1h_tokens: 0,
        }
    }

    #[test]
    fn mid_month_window_and_midnight_expiry() {
        let g = GrantConfig {
            name: Some("API credit (Ultra)".into()),
            amount_usd: 200.0,
            recurring: Some(Recurring::Monthly),
            renews_day: None,
            granted: Some("2026-10-27".into()),
            expires: Some("2026-11-30T00:00:00Z".into()),
            observed_remaining_usd: None,
            observed_at: None,
            admin_key_env: None,
        };
        let now = parse_instant("2026-11-13T00:00:00Z").unwrap(); // 17 of 34 days = 50%
        let (s, e) = resolve_window_bounds(&g, now).unwrap();
        let pace = pace_grant(&g, s, e, 40.0, 0.0, now);
        assert!(!pace.expired);
        assert!((pace.elapsed_pct - 50.0).abs() < 1e-6);
        assert!((pace.ideal_spend_usd - 100.0).abs() < 1e-6);
        assert!((pace.remaining_usd - 160.0).abs() < 1e-6);
        // Spend $40 in 17d -> projected another $40 in remaining 17d -> $120 unused!
        assert!((pace.projected_unused_usd - 120.0).abs() < 1e-6);

        // At exact 00:00:00Z expiry on a non-recurring grant, it is expired.
        let mut once = g.clone();
        once.recurring = None;
        let at_expiry = parse_instant("2026-11-30T00:00:00Z").unwrap();
        let (s2, e2) = resolve_window_bounds(&once, at_expiry).unwrap();
        let expired_pace = pace_grant(&once, s2, e2, 40.0, 0.0, at_expiry);
        assert!(expired_pace.expired);
        assert_eq!(expired_pace.remaining_usd, 0.0);
    }

    #[test]
    fn recurring_renews_day_crosses_year_boundary() {
        let g = GrantConfig {
            name: Some("org credit".into()),
            amount_usd: 100.0,
            recurring: Some(Recurring::Monthly),
            renews_day: Some(5),
            granted: None,
            expires: None,
            observed_remaining_usd: None,
            observed_at: None,
            admin_key_env: None,
        };
        // On 2027-01-02 (before Jan 5 renewal), active cycle is 2026-12-05 -> 2027-01-05!
        let jan2 = parse_instant("2027-01-02T12:00:00Z").unwrap();
        let (s, e) = resolve_window_bounds(&g, jan2).unwrap();
        assert_eq!(format_date(s.date()), "2026-12-05");
        assert_eq!(format_date(e.date()), "2027-01-05");

        // On 2026-12-20 (after Dec 5 renewal), active cycle is also 2026-12-05 -> 2027-01-05!
        let dec20 = parse_instant("2026-12-20T00:00:00Z").unwrap();
        let (s2, e2) = resolve_window_bounds(&g, dec20).unwrap();
        assert_eq!(format_date(s2.date()), "2026-12-05");
        assert_eq!(format_date(e2.date()), "2027-01-05");
    }

    #[test]
    fn observed_remaining_anchor_adds_only_newer_spend_and_expires_next_cycle() {
        let g = GrantConfig {
            name: Some("API credit (Ultra)".into()),
            amount_usd: 200.0,
            recurring: Some(Recurring::Monthly),
            renews_day: None,
            granted: Some("2026-10-27".into()),
            expires: Some("2026-11-30T00:00:00Z".into()),
            observed_remaining_usd: Some(182.06),
            observed_at: Some("2026-11-17".into()),
            admin_key_env: None,
        };
        let pcfg = ProviderCredits {
            admin_key_env: None,
            grant: vec![g],
        };
        let records = vec![
            // Before observed_at -> ignored because Console balance already includes it.
            sample_call(
                "2026-11-10T10:00:00Z",
                "anthropic",
                "anthropic/claude-opus-5-5",
                Some(50.0),
            ),
            // After observed_at -> subtracted from 182.06!
            sample_call(
                "2026-11-18T10:00:00Z",
                "anthropic",
                "anthropic/claude-opus-5-5",
                Some(2.06),
            ),
        ];
        let now = parse_instant("2026-11-19T00:00:00Z").unwrap();
        let pace = evaluate_provider(
            "anthropic",
            &pcfg,
            &records,
            ProviderCostLookup::Unconfigured,
            now,
        );
        assert!(pace.grants[0].anchored);
        assert!(
            (pace.remaining_usd - 180.00).abs() < 1e-6,
            "{}",
            pace.remaining_usd
        );
        assert!((pace.spent_usd - 20.00).abs() < 1e-6, "{}", pace.spent_usd);

        // Once rolled into December (2026-11-30 -> 2026-12-30), the Nov 17 anchor is stale and ignored!
        let dec = parse_instant("2026-12-05T00:00:00Z").unwrap();
        let dec_pace = evaluate_provider(
            "anthropic",
            &pcfg,
            &records,
            ProviderCostLookup::Unconfigured,
            dec,
        );
        assert!(!dec_pace.grants[0].anchored);
        assert!((dec_pace.remaining_usd - 200.0).abs() < 1e-6);
    }

    #[test]
    fn overlapping_grants_draw_earliest_expiring_first_and_count_unpriced() {
        let promo = GrantConfig {
            name: Some("promo".into()),
            amount_usd: 50.0,
            recurring: None,
            renews_day: None,
            granted: Some("2026-11-01".into()),
            expires: Some("2026-11-20T00:00:00Z".into()),
            observed_remaining_usd: None,
            observed_at: None,
            admin_key_env: None,
        };
        let monthly = GrantConfig {
            name: Some("monthly".into()),
            amount_usd: 200.0,
            recurring: Some(Recurring::Monthly),
            renews_day: None,
            granted: Some("2026-11-01".into()),
            expires: Some("2026-12-01T00:00:00Z".into()),
            observed_remaining_usd: None,
            observed_at: None,
            admin_key_env: None,
        };
        let pcfg = ProviderCredits {
            admin_key_env: None,
            grant: vec![monthly, promo],
        };
        let records = vec![
            sample_call(
                "2026-11-10T12:00:00Z",
                "anthropic",
                "anthropic/claude-opus-5-5",
                Some(70.0),
            ),
            sample_call(
                "2026-11-11T12:00:00Z",
                "anthropic",
                "anthropic/claude-unlisted-99",
                None,
            ),
        ];
        let now = parse_instant("2026-11-15T00:00:00Z").unwrap();
        let pace = evaluate_provider(
            "anthropic",
            &pcfg,
            &records,
            ProviderCostLookup::Unconfigured,
            now,
        );
        assert_eq!(pace.grants[0].name.as_deref(), Some("promo"));
        assert!((pace.grants[0].remaining_usd - 0.0).abs() < 1e-6);
        assert_eq!(pace.grants[1].name.as_deref(), Some("monthly"));
        assert!((pace.grants[1].remaining_usd - 180.0).abs() < 1e-6);
        assert!((pace.remaining_usd - 180.0).abs() < 1e-6);
        assert_eq!(pace.unpriced_calls, 1);

        let report = CreditsReport {
            generated_at: format_rfc3339(now),
            providers: vec![pace],
            advice: Vec::new(),
        };
        let text = render(&report);
        assert!(text.contains("1 calls unpriced"), "{text}");
    }

    #[test]
    fn provider_reconciliation_combines_completed_days_with_local_tail() {
        let g = GrantConfig {
            name: Some("monthly".into()),
            amount_usd: 100.0,
            recurring: None,
            renews_day: None,
            granted: Some("2026-11-01".into()),
            expires: Some("2026-12-01T00:00:00Z".into()),
            observed_remaining_usd: None,
            observed_at: None,
            admin_key_env: Some("BEE_OPENAI_ADMIN_KEY".into()),
        };
        let pcfg = ProviderCredits {
            admin_key_env: None,
            grant: vec![g],
        };

        let mut daily = BTreeMap::new();
        daily.insert("2026-11-15".to_string(), 10.0);
        daily.insert("2026-11-16".to_string(), 5.0);
        // Incomplete today bucket (2026-11-17) from provider MUST be ignored in favor of local tail!
        daily.insert("2026-11-17".to_string(), 99.0);

        let lookup = ProviderCostLookup::Available {
            costs: CachedProviderCosts {
                provider: "openai".to_string(),
                fetched_at: "2026-11-17T12:00:00Z".to_string(),
                coverage_start: "2026-11-01".to_string(),
                daily_usd: daily,
            },
            from_cache: true,
        };

        let records = vec![
            // Covered by completed provider day 2026-11-16 -> NOT double-counted!
            sample_call("2026-11-16T10:00:00Z", "openai", "openai/gpt-5", Some(4.0)),
            // Today (2026-11-17) -> local tail!
            sample_call("2026-11-17T09:00:00Z", "openai", "openai/gpt-5", Some(3.25)),
        ];

        let now = parse_instant("2026-11-17T12:00:00Z").unwrap();
        let pace = evaluate_provider("openai", &pcfg, &records, lookup, now);
        // $15.00 provider (through 2026-11-16) + $3.25 local tail = $18.25 total!
        assert!((pace.spent_usd - 18.25).abs() < 1e-6, "{}", pace.spent_usd);
        let report = CreditsReport {
            generated_at: format_rfc3339(now),
            providers: vec![pace],
            advice: Vec::new(),
        };
        let rendered = render(&report);
        assert!(
            rendered.contains("provider $15.00 through 2026-11-16 + local $3.25 [cached]"),
            "{rendered}"
        );
    }

    #[test]
    fn admin_key_validation_and_sandbox_scrubbing() {
        assert!(validate_admin_key_env("BEE_ANTHROPIC_ADMIN_KEY").is_ok());
        assert!(validate_admin_key_env("BEE_OPENAI_ADMIN_KEY").is_ok());
        assert!(validate_admin_key_env("").is_err());
        assert!(validate_admin_key_env(" KEY ").is_err());
        assert!(validate_admin_key_env("BAD-KEY").is_err());
        assert!(validate_admin_key_env("FOO=BAR").is_err());
        assert!(validate_admin_key_env("LD_PRELOAD").is_err());
        assert!(validate_admin_key_env("PATH").is_err());

        // Sandbox env scrubbing invariant: default admin keys are in DEFAULT_KEY_VARS and absent
        // from INHERITED_ENV_VARS, and custom admin_key_env names join `sandbox::key_vars`.
        let stripped = crate::sandbox::key_vars(Some("CUSTOM_ORG_ADMIN_KEY"));
        assert!(stripped.iter().any(|k| k == "BEE_ANTHROPIC_ADMIN_KEY"));
        assert!(stripped.iter().any(|k| k == "BEE_OPENAI_ADMIN_KEY"));
        assert!(stripped.iter().any(|k| k == "CUSTOM_ORG_ADMIN_KEY"));
        assert!(!INHERITED_ENV_VARS.contains(&"BEE_ANTHROPIC_ADMIN_KEY"));
        assert!(!INHERITED_ENV_VARS.contains(&"BEE_OPENAI_ADMIN_KEY"));
    }
}
