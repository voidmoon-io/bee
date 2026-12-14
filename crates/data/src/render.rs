//! Renderers from canonical `serde_json::Value` to structured, tabular, and line formats, plus
//! compact structural shape summaries for context compaction.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::limits::{check_value_bounds, DataError, DataLimits};

pub const SUPPORTED_RENDER_FORMATS: &str = "Supported formats: json, json_pretty, jsonl, yaml, \
    toml, csv, tsv, dotenv, kv, md, table, lines.";

/// Supported output formats for [`render`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderFormat {
    #[default]
    Json,
    #[serde(alias = "pretty")]
    JsonPretty,
    #[serde(alias = "ndjson")]
    Jsonl,
    #[serde(alias = "yml")]
    Yaml,
    Toml,
    Csv,
    Tsv,
    #[serde(alias = "env")]
    Dotenv,
    Kv,
    #[serde(alias = "markdown")]
    Md,
    #[serde(alias = "columns")]
    Table,
    #[serde(alias = "text")]
    Lines,
}

impl RenderFormat {
    pub fn parse(raw: &str) -> Result<Self, DataError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "compact" => Ok(Self::Json),
            "json_pretty" | "json-pretty" | "pretty" => Ok(Self::JsonPretty),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "yaml" | "yml" => Ok(Self::Yaml),
            "toml" => Ok(Self::Toml),
            "csv" => Ok(Self::Csv),
            "tsv" => Ok(Self::Tsv),
            "dotenv" | "env" => Ok(Self::Dotenv),
            "kv" | "logfmt" => Ok(Self::Kv),
            "md" | "markdown" => Ok(Self::Md),
            "table" | "columns" => Ok(Self::Table),
            "lines" | "text" => Ok(Self::Lines),
            other => Err(DataError::UnknownFormat {
                format: other.to_string(),
                supported: SUPPORTED_RENDER_FORMATS,
            }),
        }
    }
}

/// Render `value` into `format`, enforcing [`DataLimits::max_output_bytes`].
pub fn render(
    format: RenderFormat,
    value: &Value,
    limits: &DataLimits,
) -> Result<String, DataError> {
    check_value_bounds(value, limits)?;
    let out = match format {
        RenderFormat::Json => serde_json::to_string(value).map_err(|e| DataError::Render {
            format: "json",
            detail: e.to_string(),
        })?,
        RenderFormat::JsonPretty => {
            serde_json::to_string_pretty(value).map_err(|e| DataError::Render {
                format: "json_pretty",
                detail: e.to_string(),
            })?
        }
        RenderFormat::Jsonl => render_jsonl(value, limits)?,
        RenderFormat::Yaml => serde_yaml_ng::to_string(value).map_err(|e| DataError::Render {
            format: "yaml",
            detail: e.to_string(),
        })?,
        RenderFormat::Toml => render_toml(value)?,
        RenderFormat::Csv => render_delimited(value, b',', limits)?,
        RenderFormat::Tsv => render_delimited(value, b'\t', limits)?,
        RenderFormat::Dotenv => render_dotenv(value, limits)?,
        RenderFormat::Kv => render_kv(value, limits)?,
        RenderFormat::Md => render_markdown_table(value, limits)?,
        RenderFormat::Table => render_text_table(value, limits)?,
        RenderFormat::Lines => render_lines(value, limits)?,
    };

    check_output_bytes(&out, limits)?;
    Ok(out)
}

fn check_output_bytes(out: &str, limits: &DataLimits) -> Result<(), DataError> {
    if out.len() > limits.max_output_bytes {
        return Err(DataError::LimitExceeded {
            limit: "max_output_bytes",
            detail: format!(
                "rendered output is {} bytes, limit is {} bytes",
                out.len(),
                limits.max_output_bytes
            ),
        });
    }
    Ok(())
}

fn render_jsonl(value: &Value, limits: &DataLimits) -> Result<String, DataError> {
    let mut out = String::new();
    match value {
        Value::Array(items) => {
            if items.len() > limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "jsonl array has {} items, limit is {}",
                        items.len(),
                        limits.max_output_items
                    ),
                });
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                let line = serde_json::to_string(item).map_err(|e| DataError::Render {
                    format: "jsonl",
                    detail: e.to_string(),
                })?;
                out.push_str(&line);
                check_output_bytes(&out, limits)?;
            }
        }
        other => {
            out = serde_json::to_string(other).map_err(|e| DataError::Render {
                format: "jsonl",
                detail: e.to_string(),
            })?;
        }
    }
    Ok(out)
}

fn render_toml(value: &Value) -> Result<String, DataError> {
    if !value.is_object() {
        return Err(DataError::Render {
            format: "toml",
            detail: "TOML root must be a JSON object (wrap arrays as `{ items: [...] }`)".into(),
        });
    }
    toml::to_string_pretty(value).map_err(|e| DataError::Render {
        format: "toml",
        detail: e.to_string(),
    })
}

struct TabularGrid {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

fn check_tabular_cell_budget(
    row_count: usize,
    col_count: usize,
    limits: &DataLimits,
) -> Result<(), DataError> {
    let total_cells = row_count.saturating_mul(col_count);
    if total_cells > limits.max_nodes {
        return Err(DataError::LimitExceeded {
            limit: "max_nodes",
            detail: format!(
                "tabular grid ({row_count} rows x {col_count} cols = {total_cells} cells) exceeds {} node limit",
                limits.max_nodes
            ),
        });
    }
    // Every tabular cell consumes at least 1 delimiter/separator byte in rendered output.
    if total_cells > limits.max_output_bytes {
        return Err(DataError::LimitExceeded {
            limit: "max_output_bytes",
            detail: format!(
                "tabular grid ({row_count} rows x {col_count} cols) exceeds {} byte output limit",
                limits.max_output_bytes
            ),
        });
    }
    Ok(())
}

fn charge_tabular_bytes(
    used: &mut usize,
    add: usize,
    limits: &DataLimits,
) -> Result<(), DataError> {
    *used = used.saturating_add(add);
    if *used > limits.max_output_bytes {
        return Err(DataError::LimitExceeded {
            limit: "max_output_bytes",
            detail: format!(
                "tabular output exceeds {} byte limit",
                limits.max_output_bytes
            ),
        });
    }
    Ok(())
}

fn extract_tabular(
    value: &Value,
    format_label: &'static str,
    limits: &DataLimits,
) -> Result<TabularGrid, DataError> {
    let mut cell_bytes = 0usize;
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Ok(TabularGrid {
                    headers: Vec::new(),
                    rows: Vec::new(),
                });
            }
            if items.len() > limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "{format_label} has {} rows, limit is {}",
                        items.len(),
                        limits.max_output_items
                    ),
                });
            }
            if items.iter().all(Value::is_object) {
                // Preserve first-seen column order, then append any extra keys alphabetically.
                let mut headers = Vec::new();
                let mut seen = BTreeSet::new();
                if let Some(Value::Object(first)) = items.first() {
                    for k in first.keys() {
                        headers.push(k.clone());
                        seen.insert(k.clone());
                    }
                }
                let mut extras = BTreeSet::new();
                for item in items.iter().skip(1) {
                    if let Value::Object(map) = item {
                        for k in map.keys() {
                            if !seen.contains(k) {
                                extras.insert(k.clone());
                            }
                        }
                    }
                }
                headers.extend(extras);
                check_tabular_cell_budget(items.len(), headers.len(), limits)?;
                for h in &headers {
                    charge_tabular_bytes(&mut cell_bytes, h.len().saturating_add(1), limits)?;
                }

                let mut rows = Vec::with_capacity(items.len());
                for item in items {
                    let map = item.as_object().expect("checked all objects");
                    let mut row = Vec::with_capacity(headers.len());
                    for h in &headers {
                        let cell = format_cell(map.get(h).unwrap_or(&Value::Null));
                        charge_tabular_bytes(
                            &mut cell_bytes,
                            cell.len().saturating_add(1),
                            limits,
                        )?;
                        row.push(cell);
                    }
                    rows.push(row);
                }
                Ok(TabularGrid { headers, rows })
            } else if items.iter().all(Value::is_array) {
                let width = items
                    .iter()
                    .filter_map(Value::as_array)
                    .map(Vec::len)
                    .max()
                    .unwrap_or(0);
                check_tabular_cell_budget(items.len(), width, limits)?;
                let headers: Vec<String> = (1..=width).map(|i| format!("col{i}")).collect();
                for h in &headers {
                    charge_tabular_bytes(&mut cell_bytes, h.len().saturating_add(1), limits)?;
                }
                let mut rows = Vec::with_capacity(items.len());
                for arr in items.iter().filter_map(Value::as_array) {
                    let mut row = Vec::with_capacity(width);
                    for i in 0..width {
                        let cell = format_cell(arr.get(i).unwrap_or(&Value::Null));
                        charge_tabular_bytes(
                            &mut cell_bytes,
                            cell.len().saturating_add(1),
                            limits,
                        )?;
                        row.push(cell);
                    }
                    rows.push(row);
                }
                Ok(TabularGrid { headers, rows })
            } else {
                check_tabular_cell_budget(items.len(), 1, limits)?;
                let headers = vec!["value".to_string()];
                let mut rows = Vec::with_capacity(items.len());
                for v in items {
                    let cell = format_cell(v);
                    charge_tabular_bytes(&mut cell_bytes, cell.len().saturating_add(1), limits)?;
                    rows.push(vec![cell]);
                }
                Ok(TabularGrid { headers, rows })
            }
        }
        Value::Object(map) => {
            if map.len() > limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "{format_label} has {} entries, limit is {}",
                        map.len(),
                        limits.max_output_items
                    ),
                });
            }
            check_tabular_cell_budget(map.len(), 2, limits)?;
            let headers = vec!["key".to_string(), "value".to_string()];
            let mut rows = Vec::with_capacity(map.len());
            for (k, v) in map {
                let cell = format_cell(v);
                charge_tabular_bytes(
                    &mut cell_bytes,
                    k.len().saturating_add(cell.len()).saturating_add(2),
                    limits,
                )?;
                rows.push(vec![k.clone(), cell]);
            }
            Ok(TabularGrid { headers, rows })
        }
        _ => Err(DataError::Render {
            format: format_label,
            detail: "expected a JSON array or object".into(),
        }),
    }
}

fn format_cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => serde_json::to_string(v).unwrap_or_default(),
    }
}

fn render_delimited(
    value: &Value,
    delimiter: u8,
    limits: &DataLimits,
) -> Result<String, DataError> {
    let label = if delimiter == b'\t' { "tsv" } else { "csv" };
    let grid = extract_tabular(value, label, limits)?;
    if grid.headers.is_empty() {
        return Ok(String::new());
    }
    let mut writer = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(Vec::new());
    writer
        .write_record(&grid.headers)
        .map_err(|e| DataError::Render {
            format: label,
            detail: e.to_string(),
        })?;
    for row in &grid.rows {
        writer.write_record(row).map_err(|e| DataError::Render {
            format: label,
            detail: e.to_string(),
        })?;
        writer.flush().map_err(|e| DataError::Render {
            format: label,
            detail: e.to_string(),
        })?;
        if writer.get_ref().len() > limits.max_output_bytes {
            return Err(DataError::LimitExceeded {
                limit: "max_output_bytes",
                detail: format!(
                    "rendered {label} output exceeds {} byte limit",
                    limits.max_output_bytes
                ),
            });
        }
    }
    let bytes = writer.into_inner().map_err(|e| DataError::Render {
        format: label,
        detail: e.to_string(),
    })?;
    String::from_utf8(bytes).map_err(|e| DataError::Render {
        format: label,
        detail: e.to_string(),
    })
}

fn render_markdown_table(value: &Value, limits: &DataLimits) -> Result<String, DataError> {
    let grid = extract_tabular(value, "md", limits)?;
    if grid.headers.is_empty() {
        return Ok(String::new());
    }
    let mut out = String::new();
    out.push('|');
    for h in &grid.headers {
        out.push(' ');
        out.push_str(&escape_md_cell(h));
        out.push_str(" |");
    }
    out.push('\n');
    out.push('|');
    for _ in &grid.headers {
        out.push_str(" --- |");
    }
    check_output_bytes(&out, limits)?;
    for row in &grid.rows {
        out.push('\n');
        out.push('|');
        for cell in row {
            out.push(' ');
            out.push_str(&escape_md_cell(cell));
            out.push_str(" |");
        }
        check_output_bytes(&out, limits)?;
    }
    Ok(out)
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('\r', "")
        .replace('\n', "<br>")
        .replace('|', "\\|")
}

fn render_text_table(value: &Value, limits: &DataLimits) -> Result<String, DataError> {
    let grid = extract_tabular(value, "table", limits)?;
    if grid.headers.is_empty() {
        return Ok(String::new());
    }
    let cols = grid.headers.len();
    let mut widths: Vec<usize> = grid.headers.iter().map(|h| h.chars().count()).collect();
    let clean_rows: Vec<Vec<String>> = grid
        .rows
        .into_iter()
        .map(|row| {
            row.into_iter()
                .enumerate()
                .map(|(i, cell)| {
                    let single = cell.replace('\r', "").replace('\n', " ");
                    if let Some(w) = widths.get_mut(i) {
                        *w = (*w).max(single.chars().count());
                    }
                    single
                })
                .collect()
        })
        .collect();

    let padded_row_bytes: usize = widths
        .iter()
        .copied()
        .sum::<usize>()
        .saturating_add(cols.saturating_sub(1).saturating_mul(2))
        .saturating_add(1);
    let est_bytes = padded_row_bytes.saturating_mul(clean_rows.len().saturating_add(2));
    if est_bytes > limits.max_output_bytes.saturating_mul(2) {
        return Err(DataError::LimitExceeded {
            limit: "max_output_bytes",
            detail: format!(
                "rendered table exceeds {} byte limit",
                limits.max_output_bytes
            ),
        });
    }

    let mut out = String::new();
    append_padded_row(&mut out, &grid.headers, &widths, cols);
    out.push('\n');
    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        for _ in 0..*w {
            out.push('-');
        }
    }
    check_output_bytes(&out, limits)?;
    for row in &clean_rows {
        out.push('\n');
        append_padded_row(&mut out, row, &widths, cols);
        check_output_bytes(&out, limits)?;
    }
    Ok(out)
}

fn append_padded_row(out: &mut String, cells: &[String], widths: &[usize], cols: usize) {
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(cell);
        if i + 1 < cols {
            let pad = widths[i].saturating_sub(cell.chars().count());
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
}

fn render_dotenv(value: &Value, limits: &DataLimits) -> Result<String, DataError> {
    let Some(map) = value.as_object() else {
        return Err(DataError::Render {
            format: "dotenv",
            detail: "dotenv requires a JSON object".into(),
        });
    };
    let mut out = String::new();
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(&format_kv_value(v));
        check_output_bytes(&out, limits)?;
    }
    Ok(out)
}

fn render_kv(value: &Value, limits: &DataLimits) -> Result<String, DataError> {
    match value {
        Value::Object(map) => {
            let line = format_logfmt_object(map);
            check_output_bytes(&line, limits)?;
            Ok(line)
        }
        Value::Array(items) => {
            if items.len() > limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "kv array has {} rows, limit is {}",
                        items.len(),
                        limits.max_output_items
                    ),
                });
            }
            let mut out = String::new();
            for (idx, item) in items.iter().enumerate() {
                let Some(map) = item.as_object() else {
                    return Err(DataError::Render {
                        format: "kv",
                        detail: "kv array elements must be JSON objects".into(),
                    });
                };
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&format_logfmt_object(map));
                check_output_bytes(&out, limits)?;
            }
            Ok(out)
        }
        _ => Err(DataError::Render {
            format: "kv",
            detail: "kv requires a JSON object or an array of JSON objects".into(),
        }),
    }
}

fn format_logfmt_object(map: &Map<String, Value>) -> String {
    map.iter()
        .map(|(k, v)| format!("{k}={}", format_kv_value(v)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_kv_value(v: &Value) -> String {
    let raw = format_cell(v);
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '=' || c == '\\')
    {
        let escaped = raw
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    } else {
        raw
    }
}

fn render_lines(value: &Value, limits: &DataLimits) -> Result<String, DataError> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Array(items) => {
            if items.len() > limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "lines array has {} items, limit is {}",
                        items.len(),
                        limits.max_output_items
                    ),
                });
            }
            let mut out = String::new();
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&format_cell(item));
                check_output_bytes(&out, limits)?;
            }
            Ok(out)
        }
        other => Ok(format_cell(other)),
    }
}

/// Produce a compact human- and model-readable structural description of `value`
/// (e.g. `"array[42] of object{id, path, status}"`), suitable for context compaction stubs.
pub fn describe_shape(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(_) => "bool".into(),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int".into()
            } else {
                "float".into()
            }
        }
        Value::String(s) => format!("string({} bytes)", s.len()),
        Value::Object(map) => format!("object{}", summarize_keys(map)),
        Value::Array(items) => {
            if items.is_empty() {
                return "array[0]".into();
            }
            if let Some(Value::Object(first)) = items.first() {
                if items.iter().all(Value::is_object) {
                    return format!("array[{}] of object{}", items.len(), summarize_keys(first));
                }
            }
            let elem = match items.first().unwrap_or(&Value::Null) {
                Value::Null => "null",
                Value::Bool(_) => "bool",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            format!("array[{}] of {elem}", items.len())
        }
    }
}

fn summarize_keys(map: &Map<String, Value>) -> String {
    const MAX_SHOWN_KEYS: usize = 8;
    let keys: Vec<&str> = map
        .keys()
        .take(MAX_SHOWN_KEYS)
        .map(String::as_str)
        .collect();
    if map.len() > MAX_SHOWN_KEYS {
        format!(
            "{{{0}, ...+{1}}}",
            keys.join(", "),
            map.len() - MAX_SHOWN_KEYS
        )
    } else {
        format!("{{{}}}", keys.join(", "))
    }
}
