//! Organization-level spend fetchers for Anthropic and OpenAI, backed by a 1-hour state cache.
//!
//! Neither provider exposes a prepaid credit-balance endpoint; both expose daily organization spend
//! behind an admin key:
//! * Anthropic: `GET /v1/organizations/cost_report` (`x-api-key`, amounts in decimal-string
//!   **cents**, paginated via `has_more` / `next_page`).
//! * OpenAI: `GET /v1/organization/costs` (`Authorization: Bearer`, `bucket_width=1d`, amounts in
//!   **USD** under `amount.value`, paginated via `has_more` / `next_page`).
//!
//! Responses are cached at `$XDG_STATE_HOME/bee/credits/<provider>.json` for [`CACHE_TTL_SECS`]
//! (bypassed by `--refresh`). Missing keys, HTTP errors, and malformed responses never fail
//! `bee credits`: they return [`ProviderCostLookup::Fallback`] with a single-line reason so the
//! caller falls back to local `events.jsonl` spend.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::{header::HeaderValue, Client};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

/// Default provider cost cache TTL (1 hour).
pub const CACHE_TTL_SECS: i64 = 3600;

const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_PAGES: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(20);
const ANTHROPIC_COST_URL: &str = "https://api.anthropic.com/v1/organizations/cost_report";
const OPENAI_COST_URL: &str = "https://api.openai.com/v1/organization/costs";

/// Cached daily spend returned by a provider's organization cost API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedProviderCosts {
    pub provider: String,
    /// RFC 3339 UTC timestamp when this payload was fetched.
    pub fetched_at: String,
    /// Earliest UTC date (`YYYY-MM-DD`) requested when fetching this cache entry.
    pub coverage_start: String,
    /// Daily USD totals keyed by UTC date (`YYYY-MM-DD`). Days reported with empty `results` are
    /// stored as `0.0` so reconciliation knows the provider has reported that day.
    pub daily_usd: BTreeMap<String, f64>,
}

/// Result of looking up organization-wide spend for one provider.
#[derive(Debug, Clone, PartialEq)]
pub enum ProviderCostLookup {
    /// No `admin_key_env` configured on this provider.
    Unconfigured,
    /// Provider daily buckets available (either freshly fetched or served from disk cache).
    Available {
        costs: CachedProviderCosts,
        from_cache: bool,
    },
    /// Could not use provider API; caller falls back to `events.jsonl` and surfaces `reason`.
    Fallback { reason: String },
}

/// Default cache directory: `$XDG_STATE_HOME/bee/credits`, falling back to
/// `~/.local/state/bee/credits`.
pub fn default_cache_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    let dir = base.join("bee").join("credits");
    let _ = std::fs::create_dir_all(&dir);
    Some(dir)
}

/// Safe path for `<provider>.json` inside `cache_dir`.
pub fn cache_file_path(cache_dir: &Path, provider: &str) -> PathBuf {
    let safe: String = provider
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cache_dir.join(format!("{safe}.json"))
}

/// Read cached provider costs from disk, returning `None` if absent or unreadable.
pub fn read_cache(cache_dir: &Path, provider: &str) -> Option<CachedProviderCosts> {
    let text = std::fs::read_to_string(cache_file_path(cache_dir, provider)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Persist `entry` to `<cache_dir>/<provider>.json` best-effort via temp-file rename.
pub fn write_cache(cache_dir: &Path, entry: &CachedProviderCosts) {
    let _ = std::fs::create_dir_all(cache_dir);
    let Ok(json) = serde_json::to_string_pretty(entry) else {
        return;
    };
    let dest = cache_file_path(cache_dir, &entry.provider);
    let tmp = cache_dir.join(format!(".{}.{}.tmp", entry.provider, std::process::id()));
    if std::fs::write(&tmp, json.as_bytes()).is_ok() {
        if std::fs::rename(&tmp, &dest).is_err() {
            let _ = std::fs::write(&dest, json.as_bytes());
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::write(&dest, json.as_bytes());
    }
}

/// Whether `entry` is within [`CACHE_TTL_SECS`] of `now` and covers `required_start_date`.
pub fn is_cache_fresh(
    entry: &CachedProviderCosts,
    required_start_date: &str,
    now: OffsetDateTime,
) -> bool {
    if entry.coverage_start.as_str() > required_start_date {
        return false;
    }
    let Some(fetched) = super::parse_rfc3339(&entry.fetched_at) else {
        return false;
    };
    let age = (now - fetched).whole_seconds();
    (-60..CACHE_TTL_SECS).contains(&age)
}

/// Non-blocking cache lookup for REPL `/credits` and startup hints: never touches the network.
pub fn lookup_cached_only(
    provider: &str,
    admin_key_env: Option<&str>,
    required_start_date: &str,
    cache_dir: Option<&Path>,
) -> ProviderCostLookup {
    if let Some(dir) = cache_dir {
        if let Some(entry) = read_cache(dir, provider) {
            if entry.coverage_start.as_str() <= required_start_date {
                return ProviderCostLookup::Available {
                    costs: entry,
                    from_cache: true,
                };
            }
        }
    }
    if admin_key_env.is_some() {
        ProviderCostLookup::Fallback {
            reason: "provider cost cache cold; run `bee credits` to fetch".to_string(),
        }
    } else {
        ProviderCostLookup::Unconfigured
    }
}

/// Resolve organization spend for `provider`, consulting the disk cache first (unless `refresh`)
/// and falling back cleanly to local-only on missing credentials or HTTP errors.
pub async fn resolve_provider_costs(
    provider: &str,
    admin_key_env: Option<&str>,
    required_start_date: &str,
    cache_dir: Option<&Path>,
    refresh: bool,
    now: OffsetDateTime,
) -> ProviderCostLookup {
    resolve_provider_costs_with_env(
        provider,
        admin_key_env,
        required_start_date,
        cache_dir,
        refresh,
        now,
        |k| std::env::var(k).ok(),
    )
    .await
}

/// Testable core of [`resolve_provider_costs`] with environment lookup injected.
pub async fn resolve_provider_costs_with_env(
    provider: &str,
    admin_key_env: Option<&str>,
    required_start_date: &str,
    cache_dir: Option<&Path>,
    refresh: bool,
    now: OffsetDateTime,
    get_env: impl Fn(&str) -> Option<String>,
) -> ProviderCostLookup {
    let Some(env_name) = admin_key_env else {
        return ProviderCostLookup::Unconfigured;
    };

    if !matches!(provider, "anthropic" | "openai") {
        return ProviderCostLookup::Fallback {
            reason: format!(
                "no organization cost API supported for `{provider}`; using local log only"
            ),
        };
    }

    if !refresh {
        if let Some(dir) = cache_dir {
            if let Some(entry) = read_cache(dir, provider) {
                if is_cache_fresh(&entry, required_start_date, now) {
                    return ProviderCostLookup::Available {
                        costs: entry,
                        from_cache: true,
                    };
                }
            }
        }
    }

    let Some(admin_key) = get_env(env_name)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    else {
        return ProviderCostLookup::Fallback {
            reason: format!("{env_name} is not set; using local log only"),
        };
    };

    let client = match http_client() {
        Ok(c) => c,
        Err(e) => {
            return ProviderCostLookup::Fallback {
                reason: format!("{e}; using local log only"),
            }
        }
    };

    let fetched = match provider {
        "anthropic" => fetch_anthropic(&client, &admin_key, required_start_date).await,
        "openai" => fetch_openai(&client, &admin_key, required_start_date).await,
        _ => unreachable!(),
    };

    match fetched {
        Ok(daily_usd) => {
            let entry = CachedProviderCosts {
                provider: provider.to_string(),
                fetched_at: super::format_rfc3339(now),
                coverage_start: required_start_date.to_string(),
                daily_usd,
            };
            if let Some(dir) = cache_dir {
                write_cache(dir, &entry);
            }
            ProviderCostLookup::Available {
                costs: entry,
                from_cache: false,
            }
        }
        Err(err) => ProviderCostLookup::Fallback {
            reason: format!("{err}; using local log only"),
        },
    }
}

fn http_client() -> Result<Client, String> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(TIMEOUT)
        .build()
        .map_err(|_| "could not initialize credits HTTP client".to_string())
}

async fn get_json(
    client: &Client,
    url: &str,
    headers: &[(&'static str, HeaderValue)],
    label: &str,
) -> Result<Value, String> {
    let mut req = client.get(url);
    for (name, val) in headers {
        req = req.header(*name, val.clone());
    }
    let response = req
        .send()
        .await
        .map_err(|_| format!("{label} transport failure"))?;
    if !response.status().is_success() {
        return Err(format!(
            "{label} returned HTTP {}",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE as u64)
    {
        return Err(format!("{label} response exceeds 2 MiB"));
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| format!("{label} response interrupted"))?;
        if chunk.len() > MAX_RESPONSE - bytes.len() {
            return Err(format!("{label} response exceeds 2 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| format!("{label} returned invalid JSON"))
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn fetch_anthropic(
    client: &Client,
    admin_key: &str,
    start_date: &str,
) -> Result<BTreeMap<String, f64>, String> {
    let mut key_hdr = HeaderValue::from_str(admin_key)
        .map_err(|_| "Anthropic admin key contains invalid header bytes".to_string())?;
    key_hdr.set_sensitive(true);
    let ver_hdr = HeaderValue::from_static("2023-06-01");
    let headers = [("x-api-key", key_hdr), ("anthropic-version", ver_hdr)];

    fetch_anthropic_pages(start_date, |url| {
        let headers = headers.clone();
        async move { get_json(client, &url, &headers, "Anthropic cost API").await }
    })
    .await
}

/// Paginate Anthropic's `/v1/organizations/cost_report` starting at `start_date` (`YYYY-MM-DD`).
pub(crate) async fn fetch_anthropic_pages<F, Fut>(
    start_date: &str,
    mut fetch_page: F,
) -> Result<BTreeMap<String, f64>, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    let starting_at = encode_query_component(&format!("{start_date}T00:00:00Z"));
    let mut daily = BTreeMap::new();
    let mut next_page: Option<String> = None;

    for _ in 0..MAX_PAGES {
        let mut url =
            format!("{ANTHROPIC_COST_URL}?starting_at={starting_at}&bucket_width=1d&limit=31");
        if let Some(page) = &next_page {
            url.push_str("&page=");
            url.push_str(&encode_query_component(page));
        }
        let wire = fetch_page(url).await?;
        match parse_anthropic_cost_page(&wire, &mut daily)? {
            Some(cursor) => next_page = Some(cursor),
            None => return Ok(daily),
        }
    }
    Err("Anthropic cost API pagination exceeded 32 pages".to_string())
}

async fn fetch_openai(
    client: &Client,
    admin_key: &str,
    start_date: &str,
) -> Result<BTreeMap<String, f64>, String> {
    let mut auth = HeaderValue::from_str(&format!("Bearer {admin_key}"))
        .map_err(|_| "OpenAI admin key contains invalid header bytes".to_string())?;
    auth.set_sensitive(true);
    let headers = [("authorization", auth)];

    let start_dt = super::parse_date_midnight_utc(start_date)
        .map_err(|e| format!("invalid OpenAI start date `{start_date}`: {e}"))?;
    let start_unix = start_dt.unix_timestamp();

    fetch_openai_pages(start_unix, |url| {
        let headers = headers.clone();
        async move { get_json(client, &url, &headers, "OpenAI costs API").await }
    })
    .await
}

/// Paginate OpenAI's `/v1/organization/costs` starting at `start_unix` UTC seconds.
pub(crate) async fn fetch_openai_pages<F, Fut>(
    start_unix: i64,
    mut fetch_page: F,
) -> Result<BTreeMap<String, f64>, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    let mut daily = BTreeMap::new();
    let mut next_page: Option<String> = None;

    for _ in 0..MAX_PAGES {
        let mut url =
            format!("{OPENAI_COST_URL}?start_time={start_unix}&bucket_width=1d&limit=180");
        if let Some(page) = &next_page {
            url.push_str("&page=");
            url.push_str(&encode_query_component(page));
        }
        let wire = fetch_page(url).await?;
        match parse_openai_cost_page(&wire, &mut daily)? {
            Some(cursor) => next_page = Some(cursor),
            None => return Ok(daily),
        }
    }
    Err("OpenAI costs API pagination exceeded 32 pages".to_string())
}

fn parse_nonneg_number(v: &Value, what: &str) -> Result<f64, String> {
    let n = match v {
        Value::Number(num) => num
            .as_f64()
            .ok_or_else(|| format!("{what} is not a finite number"))?,
        Value::String(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| format!("{what} is not a valid decimal string"))?,
        _ => return Err(format!("{what} must be a number or decimal string")),
    };
    if !n.is_finite() || n < 0.0 {
        return Err(format!("{what} must be finite and non-negative"));
    }
    Ok(n)
}

/// Parse one page of Anthropic `/v1/organizations/cost_report`.
///
/// Amounts in Anthropic's cost report are **decimal-string cents** (`"123.45"` = `$1.2345`).
/// Returns `Ok(Some(next_page))` when more pages follow.
pub fn parse_anthropic_cost_page(
    wire: &Value,
    daily_usd: &mut BTreeMap<String, f64>,
) -> Result<Option<String>, String> {
    let data = wire
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| "Anthropic cost report has no `data` array".to_string())?;

    for bucket in data {
        let raw_date = bucket
            .get("starting_at")
            .or_else(|| bucket.get("date"))
            .and_then(Value::as_str)
            .ok_or_else(|| "Anthropic cost bucket missing `starting_at`".to_string())?;
        let day = super::extract_yyyy_mm_dd(raw_date)
            .ok_or_else(|| format!("Anthropic cost bucket has invalid date `{raw_date}`"))?;
        let entry = daily_usd.entry(day).or_insert(0.0);

        if let Some(results) = bucket.get("results").and_then(Value::as_array) {
            for item in results {
                let amt_val = item
                    .get("amount")
                    .ok_or_else(|| "Anthropic cost result missing `amount`".to_string())?;
                let cents = parse_nonneg_number(amt_val, "Anthropic cost `amount`")?;
                *entry += cents / 100.0;
            }
        } else if let Some(amt_val) = bucket.get("amount") {
            let cents = parse_nonneg_number(amt_val, "Anthropic cost `amount`")?;
            *entry += cents / 100.0;
        }
    }

    let has_more = wire
        .get("has_more")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if has_more {
        let cursor = wire
            .get("next_page")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "Anthropic cost report set `has_more` without `next_page`".to_string()
            })?;
        Ok(Some(cursor.to_string()))
    } else {
        Ok(None)
    }
}

/// Parse one page of OpenAI `/v1/organization/costs`.
///
/// Amounts in OpenAI's costs endpoint are **USD** in `amount.value`. Returns `Ok(Some(next_page))`
/// when more pages follow.
pub fn parse_openai_cost_page(
    wire: &Value,
    daily_usd: &mut BTreeMap<String, f64>,
) -> Result<Option<String>, String> {
    let data = wire
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| "OpenAI costs response has no `data` array".to_string())?;

    for bucket in data {
        let day = if let Some(ts) = bucket.get("start_time").and_then(Value::as_i64) {
            let dt = OffsetDateTime::from_unix_timestamp(ts)
                .map_err(|_| format!("OpenAI bucket `start_time` {ts} out of range"))?;
            super::format_date(dt.date())
        } else if let Some(raw) = bucket
            .get("start_time")
            .or_else(|| bucket.get("date"))
            .and_then(Value::as_str)
        {
            super::extract_yyyy_mm_dd(raw)
                .ok_or_else(|| format!("OpenAI cost bucket has invalid date `{raw}`"))?
        } else {
            return Err("OpenAI cost bucket missing `start_time`".to_string());
        };

        let entry = daily_usd.entry(day).or_insert(0.0);
        if let Some(results) = bucket.get("results").and_then(Value::as_array) {
            for item in results {
                let Some(amt) = item.get("amount") else {
                    continue;
                };
                let usd = if let Some(val) = amt.get("value") {
                    parse_nonneg_number(val, "OpenAI cost `amount.value`")?
                } else {
                    parse_nonneg_number(amt, "OpenAI cost `amount`")?
                };
                *entry += usd;
            }
        }
    }

    let has_more = wire
        .get("has_more")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if has_more {
        let cursor = wire
            .get("next_page")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "OpenAI costs response set `has_more` without `next_page`".to_string()
            })?;
        Ok(Some(cursor.to_string()))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn anthropic_decimal_cents_and_pagination() {
        let mut seen_urls = Vec::new();
        let daily = fetch_anthropic_pages("2026-11-01", |url| {
            seen_urls.push(url.clone());
            async move {
                if !url.contains("page=") {
                    Ok(json!({
                        "data": [
                            {
                                "starting_at": "2026-11-01T00:00:00Z",
                                "ending_at": "2026-11-02T00:00:00Z",
                                "results": [
                                    { "currency": "USD", "amount": "250.5", "model": "claude-opus-5-5" },
                                    { "currency": "USD", "amount": "49.5", "model": "claude-haiku-5-5" }
                                ]
                            },
                            {
                                "starting_at": "2026-11-02T00:00:00Z",
                                "ending_at": "2026-11-03T00:00:00Z",
                                "results": []
                            }
                        ],
                        "has_more": true,
                        "next_page": "cursor/2"
                    }))
                } else {
                    Ok(json!({
                        "data": [
                            {
                                "starting_at": "2026-11-03T00:00:00Z",
                                "ending_at": "2026-11-04T00:00:00Z",
                                "results": [
                                    { "currency": "USD", "amount": "1234.56" }
                                ]
                            }
                        ],
                        "has_more": false,
                        "next_page": null
                    }))
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(seen_urls.len(), 2);
        assert!(seen_urls[0].contains("starting_at=2026-11-01T00%3A00%3A00Z"));
        assert!(seen_urls[1].contains("page=cursor%2F2"));
        // 250.5 + 49.5 cents = 300.0 cents = $3.00 USD
        assert!((daily["2026-11-01"] - 3.00).abs() < 1e-9);
        // Empty bucket still recorded as 0.0 so reconciliation knows 2026-11-02 was reported.
        assert_eq!(daily.get("2026-11-02").copied(), Some(0.0));
        // 1234.56 cents = $12.3456 USD
        assert!((daily["2026-11-03"] - 12.3456).abs() < 1e-9);
    }

    #[tokio::test]
    async fn openai_daily_buckets_and_pagination() {
        // 2026-11-05T00:00:00Z = 1793836800, 2026-11-06T00:00:00Z = 1793923200
        let t_nov5 = super::super::parse_date_midnight_utc("2026-11-05")
            .unwrap()
            .unix_timestamp();
        let t_nov6 = super::super::parse_date_midnight_utc("2026-11-06")
            .unwrap()
            .unix_timestamp();

        let daily = fetch_openai_pages(t_nov5, |url| async move {
            if !url.contains("page=") {
                Ok(json!({
                    "object": "page",
                    "data": [{
                        "object": "bucket",
                        "start_time": t_nov5,
                        "end_time": t_nov6,
                        "results": [
                            { "amount": { "value": 4.25, "currency": "usd" } },
                            { "amount": { "value": "1.75", "currency": "usd" } }
                        ]
                    }],
                    "has_more": true,
                    "next_page": "p2"
                }))
            } else {
                Ok(json!({
                    "object": "page",
                    "data": [{
                        "object": "bucket",
                        "start_time": t_nov6,
                        "end_time": t_nov6 + 86_400,
                        "results": [
                            { "amount": { "value": 2.50, "currency": "usd" } }
                        ]
                    }],
                    "has_more": false,
                    "next_page": null
                }))
            }
        })
        .await
        .unwrap();

        assert!((daily["2026-11-05"] - 6.00).abs() < 1e-9);
        assert!((daily["2026-11-06"] - 2.50).abs() < 1e-9);
    }

    #[tokio::test]
    async fn cache_ttl_refresh_and_missing_key_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let now = super::super::parse_rfc3339("2026-11-17T12:00:00Z").unwrap();

        let mut map = BTreeMap::new();
        map.insert("2026-11-16".to_string(), 8.50);
        let entry = CachedProviderCosts {
            provider: "anthropic".to_string(),
            fetched_at: "2026-11-17T11:30:00Z".to_string(), // 30m old (< 1h TTL)
            coverage_start: "2026-10-27".to_string(),
            daily_usd: map,
        };
        write_cache(dir.path(), &entry);

        // Fresh cache hit even when env var is unset!
        let hit = resolve_provider_costs_with_env(
            "anthropic",
            Some("BEE_ANTHROPIC_ADMIN_KEY"),
            "2026-10-27",
            Some(dir.path()),
            false,
            now,
            |_| None,
        )
        .await;
        assert!(matches!(
            hit,
            ProviderCostLookup::Available {
                from_cache: true,
                ..
            }
        ));

        // `--refresh` bypasses cache; with env var unset, falls back cleanly with 1-line note.
        let fallback = resolve_provider_costs_with_env(
            "anthropic",
            Some("BEE_ANTHROPIC_ADMIN_KEY"),
            "2026-10-27",
            Some(dir.path()),
            true,
            now,
            |_| None,
        )
        .await;
        match fallback {
            ProviderCostLookup::Fallback { reason } => {
                assert!(
                    reason.contains("BEE_ANTHROPIC_ADMIN_KEY is not set"),
                    "{reason}"
                );
            }
            other => panic!("expected fallback, got {other:?}"),
        }

        // Expired cache (>1h old) also triggers re-fetch -> fallback when key unset.
        let later = super::super::parse_rfc3339("2026-11-17T13:00:00Z").unwrap();
        let expired = resolve_provider_costs_with_env(
            "anthropic",
            Some("BEE_ANTHROPIC_ADMIN_KEY"),
            "2026-10-27",
            Some(dir.path()),
            false,
            later,
            |_| None,
        )
        .await;
        assert!(matches!(expired, ProviderCostLookup::Fallback { .. }));
    }
}
