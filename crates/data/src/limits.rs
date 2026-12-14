//! Resource bounds, structural depth/node guards, and typed error taxonomy for `bee-data`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Hard resource ceilings enforced across lifting, extraction, `jaq` projection, and rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataLimits {
    /// Maximum input byte length accepted by any lifter or extractor (default: 4 MiB).
    pub max_input_bytes: usize,
    /// Maximum number of logical rows/records lifted or extracted from one input (default: 25,000).
    pub max_rows: usize,
    /// Maximum nesting depth of any lifted or projected JSON value (default: 64).
    pub max_depth: usize,
    /// Maximum total JSON AST nodes across an entire value (default: 200,000).
    pub max_nodes: usize,
    /// Maximum byte length of a `jaq` filter or extraction pattern (default: 16 KiB).
    pub max_query_bytes: usize,
    /// Maximum context-clone / evaluation steps permitted in one `jaq` run (default: 250,000).
    pub max_jq_steps: usize,
    /// Maximum simultaneously live `jaq` contexts, bounding recursion depth (default: 64).
    pub max_jq_live_contexts: usize,
    /// Maximum values emitted by one `jaq` query (default: 25,000).
    pub max_output_items: usize,
    /// Maximum rendered output byte size (default: 4 MiB).
    pub max_output_bytes: usize,
}

impl Default for DataLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 4 * 1024 * 1024,
            max_rows: 25_000,
            max_depth: 64,
            max_nodes: 200_000,
            max_query_bytes: 16 * 1024,
            max_jq_steps: 250_000,
            max_jq_live_contexts: 64,
            max_output_items: 25_000,
            max_output_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Errors produced by `bee-data` lifting, extraction, projection, or rendering.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DataError {
    #[error("data limit exceeded ({limit}): {detail}")]
    LimitExceeded { limit: &'static str, detail: String },

    #[error("unknown data format '{format}'")]
    UnknownFormat {
        format: String,
        supported: &'static str,
    },

    #[error("failed to parse {format}: {detail}")]
    Parse {
        format: &'static str,
        detail: String,
    },

    #[error("invalid extraction pattern: {detail}")]
    InvalidPattern { detail: String },

    #[error("failed to compile jq filter: {detail}")]
    Compile { detail: String },

    #[error("jq evaluation error: {detail}")]
    Eval { detail: String },

    #[error("failed to render {format}: {detail}")]
    Render {
        format: &'static str,
        detail: String,
    },
}

impl DataError {
    /// Actionable recovery hint suitable for surfacing in `ToolFailure::hint` or CLI stderr.
    pub fn hint(&self) -> &'static str {
        match self {
            Self::LimitExceeded { limit, .. } => match *limit {
                "max_input_bytes" => "Slice or pre-filter the input before lifting.",
                "max_rows" | "max_output_items" => {
                    "Narrow the input or add a `jq` slice such as `.[:100]`."
                }
                "max_jq_steps" | "max_jq_live_contexts" => {
                    "Simplify the jq filter and avoid unbounded recursion."
                }
                "max_output_bytes" => {
                    "Select fewer fields or render a summary format such as `jsonl` or `md`."
                }
                _ => "Reduce input size or nesting depth.",
            },
            Self::UnknownFormat { supported, .. } => supported,
            Self::Parse { .. } => {
                "Verify the input matches the requested format, or try `table`, `kv`, `lines`, or `extract`."
            }
            Self::InvalidPattern { .. } => {
                "Use `{field}` or `{field:int|float|bool|json|rest}` placeholders, or pass `regex` mode with named `(?P<field>...)` groups."
            }
            Self::Compile { .. } => {
                "Check jq filter syntax (e.g. `.items[] | {id, name}` or `map(select(.count > 0))`)."
            }
            Self::Eval { .. } => {
                "Inspect the value shape with `describe` or guard optional lookups with `?`."
            }
            Self::Render { .. } => {
                "Tabular formats (`csv`, `tsv`, `md`, `table`) expect an array of objects/rows or a flat object; `toml` expects a top-level object."
            }
        }
    }
}

/// Check input string byte length against [`DataLimits::max_input_bytes`].
pub fn check_input_bytes(input: &str, limits: &DataLimits) -> Result<(), DataLimitsError> {
    if input.len() > limits.max_input_bytes {
        return Err(DataLimitsError {
            limit: "max_input_bytes",
            detail: format!(
                "input is {} bytes, limit is {} bytes",
                input.len(),
                limits.max_input_bytes
            ),
        });
    }
    Ok(())
}

#[derive(Debug)]
pub struct DataLimitsError {
    pub limit: &'static str,
    pub detail: String,
}

impl From<DataLimitsError> for DataError {
    fn from(err: DataLimitsError) -> Self {
        Self::LimitExceeded {
            limit: err.limit,
            detail: err.detail,
        }
    }
}

/// Iteratively verify that `value` does not exceed `limits.max_depth` or `limits.max_nodes`.
///
/// Uses an explicit heap stack so deeply nested untrusted payloads never risk overflowing the
/// native call stack during validation.
pub fn check_value_bounds(value: &Value, limits: &DataLimits) -> Result<(), DataError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    let mut nodes: usize = 0;

    while let Some((current, depth)) = stack.pop() {
        if depth > limits.max_depth {
            return Err(DataError::LimitExceeded {
                limit: "max_depth",
                detail: format!(
                    "value nesting depth exceeds maximum of {}",
                    limits.max_depth
                ),
            });
        }
        nodes = nodes.saturating_add(1);
        if nodes > limits.max_nodes {
            return Err(DataError::LimitExceeded {
                limit: "max_nodes",
                detail: format!("value contains more than {} nodes", limits.max_nodes),
            });
        }
        match current {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for val in map.values() {
                    stack.push((val, depth + 1));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// Infer a typed JSON scalar (`bool`, `i64`, `f64`, `null`, or `String`) from a raw token.
pub fn infer_scalar(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(String::new());
    }
    if trimmed.eq_ignore_ascii_case("null") || trimmed == "~" {
        return Value::Null;
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    // Avoid coercing zero-padded strings like "007" or hex strings into integers.
    let has_leading_zero = {
        let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
        digits.len() > 1 && digits.starts_with('0') && !digits.starts_with("0.")
    };
    if !has_leading_zero {
        if let Ok(n) = trimmed.parse::<i64>() {
            return Value::Number(n.into());
        }
        if let Ok(f) = trimmed.parse::<f64>() {
            if f.is_finite() {
                if let Some(num) = serde_json::Number::from_f64(f) {
                    return Value::Number(num);
                }
            }
        }
    }
    Value::String(raw.to_string())
}
