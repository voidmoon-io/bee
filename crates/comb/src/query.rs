//! `http_history` filters → parameterised SQL over the store's indexes (019 T057, research R11).
//!
//! Every field is optional and the fields AND together; a list field ORs its values. Unknown keys
//! are an error naming the key (`deny_unknown_fields`) — a typo'd filter must not silently match
//! everything. No value is ever spliced into the SQL text: every one is a bound parameter.
//!
//! `q` is a [combq](crate::combq) query, ANDed with the other fields. Its column clauses join the
//! SQL; when it also reads headers, bodies or raw bytes, the SQL candidates are decided one by one
//! in Rust, at most [`MAX_SCAN`] of them, and the result says how many it looked at.

use rusqlite::types::Value as SqlValue;
use serde::Deserialize;

use crate::control::format_ts;
use crate::store::{Store, StoreError};

/// Most rows one query returns.
pub const MAX_LIMIT: u32 = 200;
/// Most candidates a `q` that reads beyond the indexed columns decides in Rust.
pub const MAX_SCAN: usize = 2_000;

/// A single value or a list of them.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: Clone> OneOrMany<T> {
    fn to_vec(&self) -> Vec<T> {
        match self {
            OneOrMany::One(v) => vec![v.clone()],
            OneOrMany::Many(v) => v.clone(),
        }
    }
}

/// The `http_history` argument (contracts/http-tools.md#http_history).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryFilter {
    pub host: Option<OneOrMany<String>>,
    pub method: Option<OneOrMany<String>>,
    pub path_prefix: Option<String>,
    pub status: Option<OneOrMany<u16>>,
    pub status_range: Option<[u16; 2]>,
    pub min_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    /// RFC 3339, or relative: `-30s`, `-10m`, `-2h`, `-1d`.
    pub since: Option<String>,
    pub until: Option<String>,
    pub call_id: Option<String>,
    pub turn: Option<u32>,
    /// `tool`, `replay`, `fuzz`, `forwarded`.
    pub origin: Option<OneOrMany<String>>,
    pub tags: Option<OneOrMany<String>>,
    /// `completed`, `refused`, `failed`, `truncated`.
    pub outcome: Option<OneOrMany<String>>,
    pub limit: Option<u32>,
    /// `newest` (default) or `oldest`.
    pub order: Option<String>,
    /// Include earlier sessions' exchanges in this project's store (default: this session only).
    pub all_sessions: Option<bool>,
    /// A combq query, ANDed with the fields above.
    pub q: Option<String>,
}

/// One compact row.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Row {
    pub id: String,
    pub t: String,
    pub method: Option<String>,
    pub host: String,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub resp_bytes: Option<u64>,
    pub ms: Option<u64>,
    pub origin: String,
    pub call_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HistoryResult {
    /// With `scan_truncated`, the matches among the candidates scanned: a lower bound.
    pub total_matched: u64,
    pub returned: usize,
    pub rows: Vec<Row>,
    /// Candidates decided in Rust, when `q` reads beyond the indexed columns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned: Option<u64>,
    /// More candidates existed than [`MAX_SCAN`]; the oldest (or newest, by `order`) went unread.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub scan_truncated: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    #[error("invalid filter: {0}")]
    Invalid(String),
    #[error("invalid q: {}", .0.render(.1))]
    Query(crate::combq::ParseError, String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for QueryError {
    fn from(e: rusqlite::Error) -> Self {
        QueryError::Store(e.into())
    }
}

/// Run `f` against the store.
pub fn history(store: &Store, f: &HistoryFilter) -> Result<HistoryResult, QueryError> {
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    let mut push = |clause: String, mut values: Vec<SqlValue>, params: &mut Vec<SqlValue>| {
        clauses.push(clause);
        params.append(&mut values);
    };
    let list = |n: usize| vec!["?"; n].join(", ");

    if !f.all_sessions.unwrap_or(false) {
        push(
            "session_id = ?".into(),
            vec![SqlValue::Text(store.session_id().to_string())],
            &mut params,
        );
    }
    if let Some(h) = &f.host {
        let v = h.to_vec();
        push(
            format!("lower(host) IN ({})", list(v.len())),
            v.into_iter()
                .map(|x| SqlValue::Text(bee_core::pattern::normalize_host(&x)))
                .collect(),
            &mut params,
        );
    }
    if let Some(m) = &f.method {
        let v = m.to_vec();
        push(
            format!("upper(method) IN ({})", list(v.len())),
            v.into_iter()
                .map(|x| SqlValue::Text(x.to_ascii_uppercase()))
                .collect(),
            &mut params,
        );
    }
    if let Some(p) = &f.path_prefix {
        push(
            "substr(path, 1, ?) = ?".into(),
            vec![SqlValue::Integer(p.len() as i64), SqlValue::Text(p.clone())],
            &mut params,
        );
    }
    if let Some(s) = &f.status {
        let v = s.to_vec();
        push(
            format!("status IN ({})", list(v.len())),
            v.into_iter().map(|x| SqlValue::Integer(x.into())).collect(),
            &mut params,
        );
    }
    if let Some([lo, hi]) = f.status_range {
        if lo > hi {
            return Err(QueryError::Invalid("status_range low > high".into()));
        }
        push(
            "status BETWEEN ? AND ?".into(),
            vec![SqlValue::Integer(lo.into()), SqlValue::Integer(hi.into())],
            &mut params,
        );
    }
    if let Some(n) = f.min_bytes {
        push(
            "resp_bytes >= ?".into(),
            vec![SqlValue::Integer(n as i64)],
            &mut params,
        );
    }
    if let Some(n) = f.max_bytes {
        push(
            "resp_bytes <= ?".into(),
            vec![SqlValue::Integer(n as i64)],
            &mut params,
        );
    }
    if let Some(s) = &f.since {
        push(
            "started >= ?".into(),
            vec![SqlValue::Text(parse_time(s)?)],
            &mut params,
        );
    }
    if let Some(s) = &f.until {
        push(
            "started <= ?".into(),
            vec![SqlValue::Text(parse_time(s)?)],
            &mut params,
        );
    }
    if let Some(c) = &f.call_id {
        push(
            "call_id = ?".into(),
            vec![SqlValue::Text(c.clone())],
            &mut params,
        );
    }
    if let Some(t) = f.turn {
        push(
            "turn = ?".into(),
            vec![SqlValue::Integer(t.into())],
            &mut params,
        );
    }
    if let Some(o) = &f.origin {
        let v = o.to_vec();
        for x in &v {
            if !["tool", "replay", "fuzz", "forwarded"].contains(&x.as_str()) {
                return Err(QueryError::Invalid(format!("unknown origin `{x}`")));
            }
        }
        push(
            format!("origin_kind IN ({})", list(v.len())),
            v.into_iter().map(SqlValue::Text).collect(),
            &mut params,
        );
    }
    if let Some(t) = &f.tags {
        // Tags are a JSON array of strings; match the quoted element.
        let v = t.to_vec();
        let ors = vec!["instr(tags, ?) > 0"; v.len()].join(" OR ");
        push(
            format!("({ors})"),
            v.into_iter()
                .map(|x| SqlValue::Text(serde_json::to_string(&x).unwrap_or_default()))
                .collect(),
            &mut params,
        );
    }
    if let Some(o) = &f.outcome {
        let v = o.to_vec();
        let mut ors = Vec::new();
        let mut vals = Vec::new();
        for x in v {
            if !["completed", "refused", "failed", "truncated"].contains(&x.as_str()) {
                return Err(QueryError::Invalid(format!("unknown outcome `{x}`")));
            }
            ors.push("substr(outcome, 1, ?) = ?");
            vals.push(SqlValue::Integer(x.len() as i64));
            vals.push(SqlValue::Text(x));
        }
        push(format!("({})", ors.join(" OR ")), vals, &mut params);
    }

    let parsed = match f.q.as_deref() {
        Some(q) => crate::combq::parse(q).map_err(|e| QueryError::Query(e, q.to_string()))?,
        None => None,
    };
    let plan = parsed.as_ref().map(crate::combq::eval::plan);
    if let Some(sql) = plan.as_ref().and_then(|p| p.prefilter.clone()) {
        clauses.push(sql.text);
        params.extend(sql.params);
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let order = match f.order.as_deref() {
        None | Some("newest") => "DESC",
        Some("oldest") => "ASC",
        Some(o) => return Err(QueryError::Invalid(format!("unknown order `{o}`"))),
    };
    let limit = f.limit.unwrap_or(50).clamp(1, MAX_LIMIT);

    let conn = store.conn();
    let mut scanned = None;
    let mut scan_truncated = false;
    let (total, where_sql, params) = match (&parsed, &plan) {
        (Some(expr), Some(p)) if !p.exact => {
            // Decide candidates in Rust, in result order, and keep the ids that match.
            let mut stmt = conn.prepare(&format!(
                "SELECT id FROM exchanges {where_sql} ORDER BY started {order}, seq {order} LIMIT {}",
                MAX_SCAN + 1
            ))?;
            let mut ids: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(params.iter()), |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            if ids.len() > MAX_SCAN {
                ids.truncate(MAX_SCAN);
                scan_truncated = true;
            }
            scanned = Some(ids.len() as u64);
            let mut hits = Vec::new();
            for id in &ids {
                let Some(ex) = store.get_exchange(id)? else {
                    continue;
                };
                let mut view = crate::combq::eval::View::new(&ex, store);
                if crate::combq::eval::eval(expr, &mut view) {
                    hits.push(SqlValue::Text(id.clone()));
                }
            }
            let total = hits.len() as i64;
            hits.truncate(limit as usize);
            let list = vec!["?"; hits.len()].join(", ");
            let w = if hits.is_empty() {
                "WHERE 0".to_string()
            } else {
                format!("WHERE id IN ({list})")
            };
            (total, w, hits)
        }
        _ => {
            let total: i64 = conn.query_row(
                &format!("SELECT COUNT(*) FROM exchanges {where_sql}"),
                rusqlite::params_from_iter(params.iter()),
                |r| r.get(0),
            )?;
            (total, where_sql, params)
        }
    };
    let sql = format!(
        "SELECT id, started, method, host, path, status, resp_bytes, total_ms, origin_kind,
                call_id, tags, outcome
         FROM exchanges {where_sql}
         ORDER BY started {order}, seq {order} LIMIT {limit}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter()), |r| {
            Ok(Row {
                id: r.get(0)?,
                t: r.get(1)?,
                method: r.get(2)?,
                host: r.get(3)?,
                path: r.get(4)?,
                status: r.get(5)?,
                resp_bytes: r.get::<_, Option<i64>>(6)?.map(|v| v as u64),
                ms: r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                origin: r.get(8)?,
                call_id: r.get(9)?,
                tags: r
                    .get::<_, Option<String>>(10)?
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_default(),
                outcome: r.get(11)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(HistoryResult {
        total_matched: total as u64,
        returned: rows.len(),
        rows,
        scanned,
        scan_truncated,
    })
}

/// An RFC 3339 time or a relative one (`-30s`, `-10m`, `-2h`, `-1d`), as the store's text format.
pub fn parse_time(s: &str) -> Result<String, QueryError> {
    let now = time::OffsetDateTime::now_utc();
    if let Some(rel) = s.strip_prefix('-') {
        let mut chars = rel.chars();
        let Some(unit) = chars.next_back() else {
            return Err(QueryError::Invalid(format!("bad relative time `{s}`")));
        };
        let num = chars.as_str();
        let n: i64 = num
            .parse()
            .map_err(|_| QueryError::Invalid(format!("bad relative time `{s}`")))?;
        if n < 0 {
            return Err(QueryError::Invalid(format!("bad relative time `{s}`")));
        }
        let mult: i64 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(QueryError::Invalid(format!("bad relative time `{s}`"))),
        };
        let secs = n
            .checked_mul(mult)
            .ok_or_else(|| QueryError::Invalid(format!("relative time `{s}` out of range")))?;
        let ts = now
            .checked_sub(time::Duration::seconds(secs))
            .ok_or_else(|| QueryError::Invalid(format!("relative time `{s}` out of range")))?;
        return Ok(format_ts(ts));
    }
    // Absolute: anything RFC 3339; normalised to the store's fixed-width format by hand, since the
    // `time` crate here carries formatting only.
    normalise_rfc3339(s)
        .ok_or_else(|| QueryError::Invalid(format!("bad time `{s}` (RFC 3339 or -N[smhd])")))
}

/// Accept `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`; return it as UTC in the store format.
fn normalise_rfc3339(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let mut i = 19;
    let mut micros = 0i64;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        let mut j = start;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let frac = &s[start..j];
        let six: String = frac.chars().chain(std::iter::repeat('0')).take(6).collect();
        micros = six.parse().ok()?;
        i = j;
    }
    let offset_secs = match b.get(i)? {
        b'Z' | b'z' => 0,
        b'+' | b'-' => {
            let sign = if b[i] == b'-' { -1 } else { 1 };
            let oh = num(i + 1..i + 3)?;
            let om = num(i + 4..i + 6)?;
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    let month = time::Month::try_from(mo as u8).ok()?;
    let date = time::Date::from_calendar_date(y as i32, month, d as u8).ok()?;
    let t = time::Time::from_hms_micro(h as u8, mi as u8, se as u8, micros as u32).ok()?;
    let dt = time::PrimitiveDateTime::new(date, t)
        .assume_utc()
        .checked_sub(time::Duration::seconds(offset_secs))?;
    Some(format_ts(dt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_times_normalise_to_utc() {
        assert_eq!(
            normalise_rfc3339("2026-10-10T12:00:00Z").unwrap(),
            "2026-10-10T12:00:00.000000Z"
        );
        assert_eq!(
            normalise_rfc3339("2026-10-10T12:00:00.5+02:00").unwrap(),
            "2026-10-10T10:00:00.500000Z"
        );
        assert!(normalise_rfc3339("yesterday").is_none());
    }

    #[test]
    fn relative_times_parse() {
        assert!(parse_time("-10m").is_ok());
        assert!(parse_time("-2h").is_ok());
        assert!(parse_time("-3x").is_err());
        // Multi-byte UTF-8 and huge durations must return Err, never panic.
        assert!(parse_time("-é").is_err());
        assert!(parse_time("-").is_err());
        assert!(parse_time("-999999999d").is_err());
        assert!(parse_time("-9223372036854775807d").is_err());
    }

    #[test]
    fn unknown_filter_keys_are_refused() {
        let e = serde_json::from_value::<HistoryFilter>(serde_json::json!({"hostt": "x"}))
            .unwrap_err()
            .to_string();
        assert!(e.contains("hostt"), "{e}");
    }
}
