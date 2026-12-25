//! Structured and unstructured-to-structured lifters producing canonical `serde_json::Value`.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{de, Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::limits::{check_input_bytes, check_value_bounds, infer_scalar, DataError, DataLimits};

pub const SUPPORTED_LIFT_FORMATS: &str = "Supported formats: auto, json, jsonl, yaml, toml, csv, \
    tsv, dotenv, table, logfmt, kv, headers, rg, diff, http, url, jwt, lines.";

/// Supported input formats for [`lift`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiftFormat {
    #[default]
    Auto,
    Json,
    #[serde(alias = "ndjson")]
    Jsonl,
    #[serde(alias = "yml")]
    Yaml,
    Toml,
    Csv,
    Tsv,
    #[serde(alias = "env")]
    Dotenv,
    #[serde(alias = "columns")]
    Table,
    Logfmt,
    Kv,
    Headers,
    #[serde(alias = "grep")]
    Rg,
    #[serde(alias = "patch")]
    Diff,
    Http,
    Url,
    Jwt,
    #[serde(alias = "text")]
    Lines,
}

impl LiftFormat {
    pub fn parse(raw: &str) -> Result<Self, DataError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "yaml" | "yml" => Ok(Self::Yaml),
            "toml" => Ok(Self::Toml),
            "csv" => Ok(Self::Csv),
            "tsv" => Ok(Self::Tsv),
            "dotenv" | "env" => Ok(Self::Dotenv),
            "table" | "columns" => Ok(Self::Table),
            "logfmt" => Ok(Self::Logfmt),
            "kv" => Ok(Self::Kv),
            "headers" | "header" => Ok(Self::Headers),
            "rg" | "grep" => Ok(Self::Rg),
            "diff" | "patch" => Ok(Self::Diff),
            "http" => Ok(Self::Http),
            "url" | "urls" => Ok(Self::Url),
            "jwt" => Ok(Self::Jwt),
            "lines" | "text" => Ok(Self::Lines),
            other => Err(DataError::UnknownFormat {
                format: other.to_string(),
                supported: SUPPORTED_LIFT_FORMATS,
            }),
        }
    }

    pub fn from_path_hint(path: &str) -> Option<Self> {
        let p = Path::new(path);
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name == ".env" || name.starts_with(".env.") {
                return Some(Self::Dotenv);
            }
        }
        let ext = p.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "json" => Some(Self::Json),
            "jsonl" | "ndjson" => Some(Self::Jsonl),
            "yaml" | "yml" => Some(Self::Yaml),
            "toml" => Some(Self::Toml),
            "csv" => Some(Self::Csv),
            "tsv" => Some(Self::Tsv),
            "env" => Some(Self::Dotenv),
            "diff" | "patch" => Some(Self::Diff),
            "jwt" => Some(Self::Jwt),
            "log" => Some(Self::Logfmt),
            _ => None,
        }
    }
}

/// Configuration options for [`lift`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiftOptions {
    /// Optional filename or path hint used when `format == LiftFormat::Auto`.
    #[serde(default)]
    pub path_hint: Option<String>,
    /// Infer numeric, boolean, and null scalars in CSV/TSV/table/logfmt/kv inputs (default: true).
    #[serde(default = "default_true")]
    pub infer_types: bool,
    /// Whether CSV/TSV/table inputs carry a header row (default: true).
    #[serde(default = "default_true")]
    pub has_header: bool,
    /// Number of leading lines to discard before parsing tables or lines (default: 0).
    #[serde(default)]
    pub skip_lines: usize,
    /// Omit blank lines in `LiftFormat::Lines` (default: true).
    #[serde(default = "default_true")]
    pub skip_empty: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for LiftOptions {
    fn default() -> Self {
        Self {
            path_hint: None,
            infer_types: true,
            has_header: true,
            skip_lines: 0,
            skip_empty: true,
        }
    }
}

/// Lift formatted or unstructured `input` into a canonical [`serde_json::Value`].
pub fn lift(
    format: LiftFormat,
    input: &str,
    options: &LiftOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    check_input_bytes(input, limits)?;
    let resolved = match format {
        LiftFormat::Auto => resolve_auto_format(input, options.path_hint.as_deref()),
        explicit => explicit,
    };

    let val = match resolved {
        LiftFormat::Auto => LiftFormat::Lines, // unreachable; handled below if ever hit
        other => other,
    };

    let out = match val {
        LiftFormat::Json => lift_json(input)?,
        LiftFormat::Jsonl => lift_jsonl(input, limits)?,
        LiftFormat::Yaml => lift_yaml(input, limits)?,
        LiftFormat::Toml => lift_toml(input)?,
        LiftFormat::Csv => lift_delimited(input, b',', options, limits)?,
        LiftFormat::Tsv => lift_delimited(input, b'\t', options, limits)?,
        LiftFormat::Dotenv => lift_dotenv(input, options, limits)?,
        LiftFormat::Table => lift_table(input, options, limits)?,
        LiftFormat::Logfmt => lift_logfmt(input, options, limits)?,
        LiftFormat::Kv => lift_kv(input, options, limits)?,
        LiftFormat::Headers => lift_headers(input, limits)?,
        LiftFormat::Rg => lift_rg(input, limits)?,
        LiftFormat::Diff => lift_diff(input, limits)?,
        LiftFormat::Http => lift_http(input, limits)?,
        LiftFormat::Url => lift_urls(input, limits)?,
        LiftFormat::Jwt => lift_jwt(input)?,
        LiftFormat::Lines | LiftFormat::Auto => lift_lines(input, options, limits)?,
    };

    check_value_bounds(&out, limits)?;
    Ok(out)
}

fn resolve_auto_format(input: &str, path_hint: Option<&str>) -> LiftFormat {
    if let Some(hint) = path_hint.and_then(LiftFormat::from_path_hint) {
        return hint;
    }
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        let mut lines = trimmed.lines().filter(|l| !l.trim().is_empty());
        let first = lines.next().unwrap_or("");
        let second = lines.next();
        if second.is_some_and(|s| s.trim_start().starts_with('{'))
            && serde_json::from_str::<Value>(first).is_ok()
        {
            return LiftFormat::Jsonl;
        }
        return LiftFormat::Json;
    }
    if trimmed.starts_with('[') && serde_json::from_str::<Value>(trimmed).is_ok() {
        return LiftFormat::Json;
    }
    if trimmed.starts_with("diff --git ") || trimmed.starts_with("--- ") {
        return LiftFormat::Diff;
    }
    if trimmed.starts_with("HTTP/1.")
        || trimmed.starts_with("GET ")
        || trimmed.starts_with("POST ")
        || trimmed.starts_with("PUT ")
        || trimmed.starts_with("DELETE ")
        || trimmed.starts_with("PATCH ")
    {
        return LiftFormat::Http;
    }
    LiftFormat::Lines
}

fn lift_json(input: &str) -> Result<Value, DataError> {
    serde_json::from_str(input).map_err(|e| DataError::Parse {
        format: "json",
        detail: e.to_string(),
    })
}

fn lift_jsonl(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    let mut rows = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if rows.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("jsonl exceeds {} rows", limits.max_rows),
            });
        }
        let item: Value = serde_json::from_str(line).map_err(|e| DataError::Parse {
            format: "jsonl",
            detail: format!("line {}: {e}", idx + 1),
        })?;
        rows.push(item);
    }
    Ok(Value::Array(rows))
}

/// Running totals for [`check_yaml_expansion`], shared by every nested [`YamlCounter`].
struct YamlBudget {
    nodes: Cell<usize>,
    bytes: Cell<usize>,
    max_nodes: usize,
    max_bytes: usize,
    exceeded: Cell<Option<&'static str>>,
}

impl YamlBudget {
    fn node<E: de::Error>(&self) -> Result<(), E> {
        let seen = self.nodes.get().saturating_add(1);
        self.nodes.set(seen);
        if seen > self.max_nodes {
            self.exceeded.set(Some("max_nodes"));
            return Err(E::custom("yaml node budget exceeded"));
        }
        Ok(())
    }

    fn text<E: de::Error>(&self, len: usize) -> Result<(), E> {
        let seen = self.bytes.get().saturating_add(len);
        self.bytes.set(seen);
        if seen > self.max_bytes {
            self.exceeded.set(Some("max_input_bytes"));
            return Err(E::custom("yaml text budget exceeded"));
        }
        Ok(())
    }
}

/// Serde seed/visitor that walks one YAML value exactly as a self-describing target would,
/// following every alias, but only counts what it sees instead of allocating it.
///
/// Scalar mapping keys are not charged as nodes, matching [`check_value_bounds`].
#[derive(Clone, Copy)]
struct YamlCounter<'a> {
    budget: &'a YamlBudget,
    key: bool,
}

impl<'a> YamlCounter<'a> {
    fn value(budget: &'a YamlBudget) -> Self {
        Self { budget, key: false }
    }

    fn scalar<E: de::Error>(self, text_len: usize) -> Result<(), E> {
        if !self.key {
            self.budget.node()?;
        }
        self.budget.text(text_len)
    }
}

impl<'de> de::DeserializeSeed<'de> for YamlCounter<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for YamlCounter<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        self.scalar(v.len())
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<(), E> {
        self.scalar(v.len())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.scalar(0)
    }

    fn visit_some<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_newtype_struct<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.budget.node()?;
        while seq.next_element_seed(Self::value(self.budget))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.budget.node()?;
        let key = Self {
            budget: self.budget,
            key: true,
        };
        while map.next_key_seed(key)?.is_some() {
            map.next_value_seed(Self::value(self.budget))?;
        }
        Ok(())
    }

    /// Tagged values (`!tag value`): charge the tag itself, then count the tagged content.
    fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        use de::VariantAccess as _;
        self.budget.node()?;
        let (_, variant) = data.variant::<de::IgnoredAny>()?;
        variant.newtype_variant_seed(Self::value(self.budget))
    }
}

/// Refuse YAML whose value, once every alias is expanded, holds more than `max_nodes` nodes or
/// more than `max_bytes` bytes of scalar text.
///
/// A YAML alias costs a few input bytes but deserialises into a full copy of its anchor, so input
/// length does not bound the size of the resulting value. This walks every document the way a
/// self-describing target would and counts instead of allocating, so callers can run it before
/// handing the same text to a real deserializer.
///
/// Text this walk cannot get through is a [`DataError::Parse`]. A caller whose deserializer
/// skips parts of the input (unknown struct fields, say) must treat that as a refusal too:
/// nothing after the failure was counted.
pub fn check_yaml_expansion(
    input: &str,
    max_nodes: usize,
    max_bytes: usize,
) -> Result<(), DataError> {
    use de::DeserializeSeed as _;
    let budget = YamlBudget {
        nodes: Cell::new(0),
        bytes: Cell::new(0),
        max_nodes,
        max_bytes,
        exceeded: Cell::new(None),
    };
    for doc in serde_yaml_ng::Deserializer::from_str(input) {
        let Err(err) = YamlCounter::value(&budget).deserialize(doc) else {
            continue;
        };
        return Err(match budget.exceeded.get() {
            Some("max_nodes") => DataError::LimitExceeded {
                limit: "max_nodes",
                detail: format!("yaml expands to more than {max_nodes} nodes"),
            },
            Some(limit) => DataError::LimitExceeded {
                limit,
                detail: format!("yaml expands to more than {max_bytes} bytes of text"),
            },
            None => DataError::Parse {
                format: "yaml",
                detail: err.to_string(),
            },
        });
    }
    Ok(())
}

fn lift_yaml(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    use serde::Deserialize as _;
    // Only a blown budget stops here. Anything else the walk trips over is left for the
    // deserialisation below to report as it always has: it reads the same events in the same
    // order, so everything ahead of its first error was counted and fits.
    if let Err(err @ DataError::LimitExceeded { .. }) =
        check_yaml_expansion(input, limits.max_nodes, limits.max_input_bytes)
    {
        return Err(err);
    }
    let mut docs = Vec::new();
    for doc in serde_yaml_ng::Deserializer::from_str(input) {
        if docs.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("yaml stream exceeds {} documents", limits.max_rows),
            });
        }
        let val = Value::deserialize(doc).map_err(|e| DataError::Parse {
            format: "yaml",
            detail: e.to_string(),
        })?;
        docs.push(val);
    }
    match docs.len() {
        0 => Ok(Value::Null),
        1 => Ok(docs.into_iter().next().unwrap_or(Value::Null)),
        _ => Ok(Value::Array(docs)),
    }
}

fn lift_toml(input: &str) -> Result<Value, DataError> {
    let parsed: toml::Value = toml::from_str(input).map_err(|e| DataError::Parse {
        format: "toml",
        detail: e.to_string(),
    })?;
    serde_json::to_value(parsed).map_err(|e| DataError::Parse {
        format: "toml",
        detail: e.to_string(),
    })
}

fn lift_delimited(
    input: &str,
    delimiter: u8,
    options: &LiftOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    let label = if delimiter == b'\t' { "tsv" } else { "csv" };
    let skipped: String = if options.skip_lines > 0 {
        input
            .lines()
            .skip(options.skip_lines)
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        String::new()
    };
    let slice = if options.skip_lines > 0 {
        skipped.as_str()
    } else {
        input
    };

    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(options.has_header)
        .flexible(true)
        .from_reader(slice.as_bytes());

    let headers: Vec<String> = if options.has_header {
        reader
            .headers()
            .map_err(|e| DataError::Parse {
                format: label,
                detail: e.to_string(),
            })?
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                let t = h.trim();
                if t.is_empty() {
                    format!("col{}", idx + 1)
                } else {
                    t.to_string()
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut rows = Vec::new();
    for record in reader.records() {
        let rec = record.map_err(|e| DataError::Parse {
            format: label,
            detail: e.to_string(),
        })?;
        if rows.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("{label} exceeds {} rows", limits.max_rows),
            });
        }
        let mut obj = Map::with_capacity(rec.len());
        for (idx, cell) in rec.iter().enumerate() {
            let key = headers
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("col{}", idx + 1));
            let val = if options.infer_types {
                infer_scalar(cell)
            } else {
                Value::String(cell.to_string())
            };
            obj.insert(key, val);
        }
        rows.push(Value::Object(obj));
    }
    Ok(Value::Array(rows))
}

fn lift_dotenv(
    input: &str,
    options: &LiftOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    let mut map = Map::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if map.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("dotenv exceeds {} entries", limits.max_rows),
            });
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(DataError::Parse {
                format: "dotenv",
                detail: format!("line {}: missing '=' separator", idx + 1),
            });
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(DataError::Parse {
                format: "dotenv",
                detail: format!("line {}: empty variable name", idx + 1),
            });
        }
        let val_trimmed = raw_val.trim();
        let unquoted = unquote_env_value(val_trimmed);
        let value = if options.infer_types && !is_quoted(val_trimmed) {
            infer_scalar(&unquoted)
        } else {
            Value::String(unquoted)
        };
        map.insert(key.to_string(), value);
    }
    Ok(Value::Object(map))
}

fn is_quoted(s: &str) -> bool {
    (s.len() >= 2 && s.starts_with('"') && s.ends_with('"'))
        || (s.len() >= 2 && s.starts_with('\'') && s.ends_with('\''))
}

fn unquote_env_value(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].to_string();
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    // Strip inline `# comment` only when preceded by whitespace on unquoted values.
    if let Some((before, _)) = s.split_once(" #") {
        return before.trim_end().to_string();
    }
    s.to_string()
}

fn lift_table(input: &str, options: &LiftOptions, limits: &DataLimits) -> Result<Value, DataError> {
    let lines: Vec<&str> = input
        .lines()
        .skip(options.skip_lines)
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.trim().is_empty())
        .collect();

    if lines.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }

    // 1. Markdown / pipe-delimited table detection.
    if lines[0].contains('|') && lines.iter().take(3).filter(|l| l.contains('|')).count() >= 2 {
        return lift_pipe_table(&lines, options, limits);
    }

    // 2. Tab-delimited table detection.
    if lines[0].contains('\t') {
        let joined = lines.join("\n");
        let mut sub_opts = options.clone();
        // `skip_lines` was already applied when building `lines` above.
        sub_opts.skip_lines = 0;
        return lift_delimited(&joined, b'\t', &sub_opts, limits);
    }

    // 3. Whitespace-aligned CLI column detection (`ps aux`, `ls -la`, `docker ps`, `ss -tulpn`).
    // Prefer 2+-space column boundaries when present in the header; otherwise fall back to
    // single-whitespace tokens, keeping any excess tokens joined into the final column.
    let two_space_headers: Vec<&str> = split_multi_space(lines[0]);
    let use_multi_space = two_space_headers.len() >= 2;

    let raw_rows: Vec<Vec<String>> = if use_multi_space {
        let col_count = if options.has_header {
            two_space_headers.len()
        } else {
            0
        };
        lines
            .iter()
            .map(|line| split_multi_space_capped(line, col_count))
            .collect()
    } else {
        let first_tokens: Vec<&str> = lines[0].split_whitespace().collect();
        let col_count = if options.has_header {
            first_tokens.len()
        } else {
            0
        };
        // Splitting reserves room for every header column in every row.
        let rows = lines.len().saturating_sub(1);
        check_table_cells(rows, col_count.saturating_mul(rows), limits)?;
        lines
            .iter()
            .map(|line| split_whitespace_capped(line, col_count))
            .collect()
    };

    build_table_objects(&raw_rows, options, limits)
}

fn lift_pipe_table(
    lines: &[&str],
    options: &LiftOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    let mut parsed_rows: Vec<Vec<String>> = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        // Skip ASCII border lines like `+---+---+`
        if trimmed.starts_with('+') && trimmed.chars().all(|c| matches!(c, '+' | '-' | '=' | ' ')) {
            continue;
        }
        let after_prefix = trimmed.strip_prefix('|').unwrap_or(trimmed);
        let inner = after_prefix.strip_suffix('|').unwrap_or(after_prefix);
        let cells: Vec<String> = inner.split('|').map(|c| c.trim().to_string()).collect();
        // Skip Markdown alignment divider rows (`| --- | :---: | ---: |`).
        let is_divider = !cells.is_empty()
            && cells.iter().all(|c| {
                !c.is_empty()
                    && c.chars().any(|ch| ch == '-')
                    && c.chars().all(|ch| matches!(ch, '-' | ':' | ' '))
            });
        if is_divider {
            continue;
        }
        parsed_rows.push(cells);
    }
    build_table_objects(&parsed_rows, options, limits)
}

fn split_multi_space(line: &str) -> Vec<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            let seg = trimmed[start..i].trim();
            if !seg.is_empty() {
                parts.push(seg);
            }
            while i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    let tail = trimmed[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn split_multi_space_capped(line: &str, max_cols: usize) -> Vec<String> {
    let parts = split_multi_space(line);
    if max_cols == 0 || parts.len() <= max_cols {
        return parts.into_iter().map(str::to_string).collect();
    }
    let mut out: Vec<String> = parts[..max_cols - 1]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    out.push(parts[max_cols - 1..].join(" "));
    out
}

fn split_whitespace_capped(line: &str, max_cols: usize) -> Vec<String> {
    let trimmed = line.trim();
    if max_cols <= 1 {
        if max_cols == 1 {
            return vec![trimmed.to_string()];
        }
        return trimmed.split_whitespace().map(str::to_string).collect();
    }
    let mut out = Vec::with_capacity(max_cols);
    let mut rest = trimmed;
    for _ in 0..(max_cols - 1) {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(pos) => {
                out.push(rest[..pos].to_string());
                rest = &rest[pos..];
            }
            None => {
                out.push(rest.to_string());
                rest = "";
                break;
            }
        }
    }
    let tail = rest.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Refuse a table that would hold more than `max_nodes` cells.
///
/// Every row is padded out to the header width, so the cell count is rows x columns rather than
/// anything proportional to the input. Callers check before allocating per-row storage.
fn check_table_cells(rows: usize, cells: usize, limits: &DataLimits) -> Result<(), DataError> {
    if cells > limits.max_nodes {
        return Err(DataError::LimitExceeded {
            limit: "max_nodes",
            detail: format!(
                "table of {rows} rows needs {cells} cells, limit is {} nodes",
                limits.max_nodes
            ),
        });
    }
    Ok(())
}

fn build_table_objects(
    raw_rows: &[Vec<String>],
    options: &LiftOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    if raw_rows.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let (headers, data_slice): (Vec<String>, &[Vec<String>]) = if options.has_header {
        let mut seen = BTreeMap::<String, usize>::new();
        let hdrs = raw_rows[0]
            .iter()
            .enumerate()
            .map(|(idx, raw_h)| {
                let base = normalize_header_name(raw_h, idx);
                let count = seen.entry(base.clone()).or_insert(0);
                *count += 1;
                if *count == 1 {
                    base
                } else {
                    format!("{base}_{count}")
                }
            })
            .collect();
        (hdrs, &raw_rows[1..])
    } else {
        (Vec::new(), raw_rows)
    };

    if data_slice.len() > limits.max_rows {
        return Err(DataError::LimitExceeded {
            limit: "max_rows",
            detail: format!("table exceeds {} rows", limits.max_rows),
        });
    }

    let cells = data_slice.iter().fold(0usize, |total, row| {
        total.saturating_add(headers.len().max(row.len()))
    });
    check_table_cells(data_slice.len(), cells, limits)?;

    let mut out = Vec::with_capacity(data_slice.len());
    for row in data_slice {
        let col_total = headers.len().max(row.len());
        let mut obj = Map::with_capacity(col_total);
        for idx in 0..col_total {
            let key = headers
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("col{}", idx + 1));
            let cell = row.get(idx).map(String::as_str).unwrap_or("");
            let val = if options.infer_types {
                infer_scalar(cell)
            } else {
                Value::String(cell.to_string())
            };
            obj.insert(key, val);
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

fn normalize_header_name(raw: &str, idx: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return format!("col{}", idx + 1);
    }
    let mut normalized = String::with_capacity(trimmed.len());
    let mut prev_underscore = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            normalized.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if ch == '%' {
            if !normalized.is_empty() && !prev_underscore {
                normalized.push('_');
            }
            normalized.push_str("pct");
            prev_underscore = false;
        } else if !normalized.is_empty() && !prev_underscore {
            normalized.push('_');
            prev_underscore = true;
        }
    }
    let cleaned = normalized.trim_matches('_');
    if cleaned.is_empty() {
        format!("col{}", idx + 1)
    } else {
        cleaned.to_string()
    }
}

fn lift_logfmt(
    input: &str,
    options: &LiftOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    let mut rows = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if rows.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("logfmt exceeds {} rows", limits.max_rows),
            });
        }
        let pairs = parse_logfmt_line(line);
        if pairs.is_empty() {
            continue;
        }
        let mut obj = Map::with_capacity(pairs.len());
        for (k, v, was_quoted) in pairs {
            let val = match v {
                None => Value::Bool(true),
                Some(s) if options.infer_types && !was_quoted => infer_scalar(&s),
                Some(s) => Value::String(s),
            };
            obj.insert(k, val);
        }
        rows.push(Value::Object(obj));
    }
    Ok(Value::Array(rows))
}

fn parse_logfmt_line(line: &str) -> Vec<(String, Option<String>, bool)> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c.is_whitespace() {
                break;
            }
            key.push(c);
            chars.next();
        }
        if key.is_empty() {
            chars.next();
            continue;
        }
        if chars.peek() != Some(&'=') {
            out.push((key, None, false));
            continue;
        }
        chars.next(); // consume '='
        if chars.peek() == Some(&'"') {
            chars.next(); // opening quote
            let mut val = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\' {
                    match chars.next() {
                        Some('n') => val.push('\n'),
                        Some('r') => val.push('\r'),
                        Some('t') => val.push('\t'),
                        Some('"') => val.push('"'),
                        Some('\\') => val.push('\\'),
                        Some(other) => {
                            val.push('\\');
                            val.push(other);
                        }
                        None => val.push('\\'),
                    }
                } else {
                    val.push(c);
                }
            }
            out.push((key, Some(val), true));
        } else {
            let mut val = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                val.push(c);
                chars.next();
            }
            out.push((key, Some(val), false));
        }
    }
    out
}

fn lift_kv(input: &str, options: &LiftOptions, limits: &DataLimits) -> Result<Value, DataError> {
    let mut map = Map::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if map.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("kv exceeds {} entries", limits.max_rows),
            });
        }
        let sep = match (line.find('='), line.find(':')) {
            (Some(eq), Some(col)) => {
                if eq < col {
                    Some((eq, '='))
                } else {
                    Some((col, ':'))
                }
            }
            (Some(eq), None) => Some((eq, '=')),
            (None, Some(col)) => Some((col, ':')),
            (None, None) => None,
        };
        let Some((pos, _)) = sep else {
            continue;
        };
        let key = line[..pos].trim();
        if key.is_empty() {
            continue;
        }
        let raw_val = line[pos + 1..].trim();
        let unquoted = unquote_env_value(raw_val);
        let val = if options.infer_types && !is_quoted(raw_val) {
            infer_scalar(&unquoted)
        } else {
            Value::String(unquoted)
        };
        insert_or_push(&mut map, key.to_string(), val);
    }
    Ok(Value::Object(map))
}

fn lift_headers(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    let mut map = Map::new();
    for raw_line in input.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            break;
        }
        if map.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("headers exceed {} entries", limits.max_rows),
            });
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        insert_or_push(&mut map, key, Value::String(v.trim().to_string()));
    }
    Ok(Value::Object(map))
}

fn insert_or_push(map: &mut Map<String, Value>, key: String, val: Value) {
    use serde_json::map::Entry;
    match map.entry(key) {
        Entry::Vacant(v) => {
            v.insert(val);
        }
        Entry::Occupied(mut o) => match o.get_mut() {
            Value::Array(arr) => arr.push(val),
            existing => {
                let prev = existing.take();
                *existing = Value::Array(vec![prev, val]);
            }
        },
    }
}

fn lift_rg(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    let mut matches = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some((path, line_num, col_num, text)) = parse_rg_line(line) else {
            continue;
        };
        if matches.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("rg stream exceeds {} matches", limits.max_rows),
            });
        }
        let mut obj = Map::with_capacity(4);
        obj.insert("path".into(), Value::String(path.to_string()));
        obj.insert("line".into(), Value::Number(line_num.into()));
        if let Some(col) = col_num {
            obj.insert("column".into(), Value::Number(col.into()));
        }
        obj.insert("text".into(), Value::String(text.to_string()));
        matches.push(Value::Object(obj));
    }
    Ok(Value::Array(matches))
}

fn parse_rg_line(line: &str) -> Option<(&str, u64, Option<u64>, &str)> {
    // Handle optional Windows drive prefix like `C:\foo\bar.rs:12:3:text` by starting colon search
    // after index 2 when byte 1 is ':'.
    let bytes = line.as_bytes();
    let search_from = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        2
    } else {
        0
    };
    let rel_colon = line[search_from..].find(':')?;
    let first_colon = search_from + rel_colon;
    let path = &line[..first_colon];
    if path.is_empty() {
        return None;
    }
    let after_path = &line[first_colon + 1..];
    let second_colon = after_path.find(':')?;
    let line_num: u64 = after_path[..second_colon].parse().ok()?;
    let after_line = &after_path[second_colon + 1..];
    if let Some(third_colon) = after_line.find(':') {
        if let Ok(col_num) = after_line[..third_colon].parse::<u64>() {
            return Some((
                path,
                line_num,
                Some(col_num),
                &after_line[third_colon + 1..],
            ));
        }
    }
    Some((path, line_num, None, after_line))
}

fn lift_diff(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    struct FileDiff {
        old_path: Option<String>,
        new_path: Option<String>,
        added: usize,
        removed: usize,
        hunks: Vec<Value>,
    }

    struct Hunk {
        old_start: u64,
        old_lines: u64,
        new_start: u64,
        new_lines: u64,
        header: String,
        added: usize,
        removed: usize,
    }

    fn flush_hunk(file: &mut FileDiff, hunk: Option<Hunk>) {
        if let Some(h) = hunk {
            file.hunks.push(json!({
                "old_start": h.old_start,
                "old_lines": h.old_lines,
                "new_start": h.new_start,
                "new_lines": h.new_lines,
                "header": h.header,
                "added": h.added,
                "removed": h.removed,
            }));
        }
    }

    fn flush_file(files: &mut Vec<Value>, mut current: Option<FileDiff>, hunk: Option<Hunk>) {
        if let Some(ref mut f) = current {
            flush_hunk(f, hunk);
            let path = f
                .new_path
                .clone()
                .filter(|p| p != "/dev/null")
                .or_else(|| f.old_path.clone())
                .unwrap_or_default();
            files.push(json!({
                "path": path,
                "old_path": f.old_path,
                "new_path": f.new_path,
                "added": f.added,
                "removed": f.removed,
                "hunks": f.hunks,
            }));
        }
    }

    let mut files: Vec<Value> = Vec::new();
    let mut current_file: Option<FileDiff> = None;
    let mut current_hunk: Option<Hunk> = None;
    let mut total_hunks: usize = 0;

    for raw_line in input.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with("diff --git ") {
            flush_file(&mut files, current_file.take(), current_hunk.take());
            if files.len() >= limits.max_rows {
                return Err(DataError::LimitExceeded {
                    limit: "max_rows",
                    detail: format!("diff exceeds {} files", limits.max_rows),
                });
            }
            current_file = Some(FileDiff {
                old_path: None,
                new_path: None,
                added: 0,
                removed: 0,
                hunks: Vec::new(),
            });
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            if current_file
                .as_ref()
                .is_some_and(|f| f.old_path.is_some() || !f.hunks.is_empty())
            {
                flush_file(&mut files, current_file.take(), current_hunk.take());
                if files.len() >= limits.max_rows {
                    return Err(DataError::LimitExceeded {
                        limit: "max_rows",
                        detail: format!("diff exceeds {} files", limits.max_rows),
                    });
                }
            }
            let f = current_file.get_or_insert(FileDiff {
                old_path: None,
                new_path: None,
                added: 0,
                removed: 0,
                hunks: Vec::new(),
            });
            f.old_path = Some(strip_diff_prefix(rest));
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let f = current_file.get_or_insert(FileDiff {
                old_path: None,
                new_path: None,
                added: 0,
                removed: 0,
                hunks: Vec::new(),
            });
            f.new_path = Some(strip_diff_prefix(rest));
            continue;
        }
        if line.starts_with("@@ ") {
            if let Some((old_s, old_l, new_s, new_l, hdr)) = parse_hunk_header(line) {
                let f = current_file.get_or_insert(FileDiff {
                    old_path: None,
                    new_path: None,
                    added: 0,
                    removed: 0,
                    hunks: Vec::new(),
                });
                flush_hunk(f, current_hunk.take());
                total_hunks = total_hunks.saturating_add(1);
                if total_hunks > limits.max_rows {
                    return Err(DataError::LimitExceeded {
                        limit: "max_rows",
                        detail: format!("diff exceeds {} hunks", limits.max_rows),
                    });
                }
                current_hunk = Some(Hunk {
                    old_start: old_s,
                    old_lines: old_l,
                    new_start: new_s,
                    new_lines: new_l,
                    header: hdr,
                    added: 0,
                    removed: 0,
                });
                continue;
            }
        }
        if let (Some(f), Some(h)) = (current_file.as_mut(), current_hunk.as_mut()) {
            if line.starts_with('+') && !line.starts_with("+++") {
                f.added += 1;
                h.added += 1;
            } else if line.starts_with('-') && !line.starts_with("---") {
                f.removed += 1;
                h.removed += 1;
            }
        }
    }

    flush_file(&mut files, current_file, current_hunk);
    Ok(Value::Array(files))
}

fn strip_diff_prefix(raw: &str) -> String {
    let token = raw.split('\t').next().unwrap_or(raw).trim();
    if token == "/dev/null" {
        return token.to_string();
    }
    token
        .strip_prefix("a/")
        .or_else(|| token.strip_prefix("b/"))
        .unwrap_or(token)
        .to_string()
}

fn parse_hunk_header(line: &str) -> Option<(u64, u64, u64, u64, String)> {
    let after = line.strip_prefix("@@ ")?;
    let (ranges, tail) = after.split_once(" @@")?;
    let mut parts = ranges.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let (old_s, old_l) = parse_hunk_range(old_part)?;
    let (new_s, new_l) = parse_hunk_range(new_part)?;
    Some((old_s, old_l, new_s, new_l, tail.trim().to_string()))
}

fn parse_hunk_range(spec: &str) -> Option<(u64, u64)> {
    match spec.split_once(',') {
        Some((s, l)) => Some((s.parse().ok()?, l.parse().ok()?)),
        None => Some((spec.parse().ok()?, 1)),
    }
}

fn lift_http(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    let (head_str, body_str) = match input.find("\r\n\r\n") {
        Some(idx) => (&input[..idx + 4], &input[idx + 4..]),
        None => match input.find("\n\n") {
            Some(idx) => (&input[..idx + 2], &input[idx + 2..]),
            None => (input, ""),
        },
    };
    let normalized_head = if head_str.contains("\r\n") {
        head_str.to_string()
    } else {
        let mut s = head_str.trim_end_matches('\n').replace('\n', "\r\n");
        s.push_str("\r\n\r\n");
        s
    };

    if normalized_head.starts_with("HTTP/") {
        let mut hdr_buf = vec![httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut hdr_buf);
        resp.parse(normalized_head.as_bytes())
            .map_err(|e| DataError::Parse {
                format: "http",
                detail: format!("invalid HTTP response: {e}"),
            })?;
        let status = resp.code.ok_or_else(|| DataError::Parse {
            format: "http",
            detail: "incomplete HTTP response status line".into(),
        })?;
        let headers = collect_httparse_headers(resp.headers);
        let body_json = parse_optional_json_body(body_str, limits);
        Ok(json!({
            "kind": "response",
            "version": format!("1.{}", resp.version.unwrap_or(1)),
            "status": status,
            "reason": resp.reason.unwrap_or(""),
            "headers": headers,
            "body": body_str,
            "body_json": body_json,
        }))
    } else {
        let mut hdr_buf = vec![httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut hdr_buf);
        req.parse(normalized_head.as_bytes())
            .map_err(|e| DataError::Parse {
                format: "http",
                detail: format!("invalid HTTP request: {e}"),
            })?;
        let method = req.method.ok_or_else(|| DataError::Parse {
            format: "http",
            detail: "incomplete HTTP request line".into(),
        })?;
        let raw_target = req.path.unwrap_or("/");
        let (path, query) = split_target_query(raw_target);
        let headers = collect_httparse_headers(req.headers);
        let body_json = parse_optional_json_body(body_str, limits);
        Ok(json!({
            "kind": "request",
            "method": method,
            "target": raw_target,
            "path": path,
            "query": query,
            "version": format!("1.{}", req.version.unwrap_or(1)),
            "headers": headers,
            "body": body_str,
            "body_json": body_json,
        }))
    }
}

fn collect_httparse_headers(headers: &[httparse::Header<'_>]) -> Value {
    let mut map = Map::new();
    for h in headers {
        if h.name.is_empty() {
            break;
        }
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        insert_or_push(&mut map, h.name.to_ascii_lowercase(), Value::String(val));
    }
    Value::Object(map)
}

fn split_target_query(target: &str) -> (String, Value) {
    if let Ok(parsed) = url::Url::parse(target) {
        return (parsed.path().to_string(), collect_url_query(&parsed));
    }
    if let Ok(parsed) = url::Url::parse(&format!(
        "http://example.invalid/{}",
        target.trim_start_matches('/')
    )) {
        return (parsed.path().to_string(), collect_url_query(&parsed));
    }
    (target.to_string(), Value::Object(Map::new()))
}

fn collect_url_query(parsed: &url::Url) -> Value {
    let mut q = Map::new();
    for (k, v) in parsed.query_pairs() {
        insert_or_push(&mut q, k.into_owned(), Value::String(v.into_owned()));
    }
    Value::Object(q)
}

fn parse_optional_json_body(body: &str, limits: &DataLimits) -> Value {
    let trimmed = body.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return Value::Null;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(val) if check_value_bounds(&val, limits).is_ok() => val,
        _ => Value::Null,
    }
}

fn lift_urls(input: &str, limits: &DataLimits) -> Result<Value, DataError> {
    let lines: Vec<&str> = input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(DataError::Parse {
            format: "url",
            detail: "input contains no URL".into(),
        });
    }
    if lines.len() > limits.max_rows {
        return Err(DataError::LimitExceeded {
            limit: "max_rows",
            detail: format!("url input exceeds {} rows", limits.max_rows),
        });
    }
    let mut parsed_items = Vec::with_capacity(lines.len());
    for (idx, raw) in lines.iter().enumerate() {
        let u = url::Url::parse(raw).map_err(|e| DataError::Parse {
            format: "url",
            detail: format!("line {}: {e}", idx + 1),
        })?;
        parsed_items.push(json!({
            "url": u.as_str(),
            "scheme": u.scheme(),
            "username": u.username(),
            "host": u.host_str(),
            "port": u.port(),
            "path": u.path(),
            "query": collect_url_query(&u),
            "fragment": u.fragment(),
        }));
    }
    if parsed_items.len() == 1 {
        Ok(parsed_items.into_iter().next().unwrap_or(Value::Null))
    } else {
        Ok(Value::Array(parsed_items))
    }
}

fn lift_jwt(input: &str) -> Result<Value, DataError> {
    let trimmed = input.trim();
    let token = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .unwrap_or(trimmed)
        .trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 && parts.len() != 2 {
        return Err(DataError::Parse {
            format: "jwt",
            detail: format!(
                "expected 2 or 3 dot-separated JWT segments, found {}",
                parts.len()
            ),
        });
    }
    let header = decode_jwt_segment(parts[0], "header")?;
    let claims = decode_jwt_segment(parts[1], "claims")?;
    let has_sig = parts.get(2).is_some_and(|s| !s.is_empty());
    Ok(json!({
        "header": header,
        "claims": claims,
        "has_signature": has_sig,
        "verified": false,
    }))
}

fn decode_jwt_segment(seg: &str, label: &str) -> Result<Value, DataError> {
    let unpadded = seg.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(unpadded)
        .or_else(|_| URL_SAFE.decode(seg))
        .map_err(|e| DataError::Parse {
            format: "jwt",
            detail: format!("invalid base64url in {label}: {e}"),
        })?;
    serde_json::from_slice(&bytes).map_err(|e| DataError::Parse {
        format: "jwt",
        detail: format!("invalid JSON in {label}: {e}"),
    })
}

fn lift_lines(input: &str, options: &LiftOptions, limits: &DataLimits) -> Result<Value, DataError> {
    let mut out = Vec::new();
    for raw_line in input.lines().skip(options.skip_lines) {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if options.skip_empty && line.trim().is_empty() {
            continue;
        }
        if out.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("lines exceed {} entries", limits.max_rows),
            });
        }
        out.push(Value::String(line.to_string()));
    }
    Ok(Value::Array(out))
}
