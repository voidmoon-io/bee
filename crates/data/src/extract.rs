//! Structured record extraction from free-form text and logs using Nushell-style `{field:type}`
//! templates or linear-time named-capture regular expressions.

use std::collections::BTreeMap;

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::limits::{check_input_bytes, check_value_bounds, infer_scalar, DataError, DataLimits};

const REGEX_DFA_LIMIT: usize = 1 << 20;

/// How an extraction pattern is interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractMode {
    /// Nushell-style `{field}` / `{field:int|float|bool|json|rest}` template (default).
    #[default]
    Template,
    /// Linear-time Rust `regex` with `(?P<name>...)` named capture groups (or positional `col1`..).
    Regex,
}

/// Explicit type coercion applied to an extracted capture group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    #[default]
    String,
    Int,
    Float,
    Bool,
    Json,
    Rest,
    Auto,
}

impl FieldType {
    pub fn parse(raw: &str) -> Result<Self, DataError> {
        match raw.trim() {
            "" | "str" | "string" | "text" => Ok(Self::String),
            "int" | "i64" | "integer" => Ok(Self::Int),
            "float" | "f64" | "num" | "number" => Ok(Self::Float),
            "bool" | "boolean" => Ok(Self::Bool),
            "json" => Ok(Self::Json),
            "rest" | "greedy" => Ok(Self::Rest),
            "auto" | "infer" => Ok(Self::Auto),
            other => Err(DataError::InvalidPattern {
                detail: format!(
                    "unsupported field type '{other}'; expected str, int, float, bool, json, rest, or auto"
                ),
            }),
        }
    }
}

/// Options controlling record extraction.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtractOptions {
    #[serde(default)]
    pub mode: ExtractMode,
    /// In template mode, match anywhere inside a line instead of anchoring to the whole line.
    #[serde(default)]
    pub unanchored: bool,
    /// Automatically infer numbers/booleans for untyped fields.
    #[serde(default)]
    pub infer_types: bool,
    /// Optional explicit per-field type overrides (useful in `Regex` mode).
    #[serde(default)]
    pub types: BTreeMap<String, FieldType>,
}

struct CompiledField {
    name: String,
    kind: FieldType,
    /// Present only for synthetic positional capture columns (`col1`, `col2`, ...).
    positional_index: Option<usize>,
}

struct CompiledExtractor {
    regex: regex::Regex,
    fields: Vec<CompiledField>,
}

/// Compile-check an extraction `pattern` without scanning any input lines.
pub fn validate_extract_pattern(
    pattern: &str,
    options: &ExtractOptions,
    limits: &DataLimits,
) -> Result<(), DataError> {
    if pattern.is_empty() {
        return Err(DataError::InvalidPattern {
            detail: "pattern must not be empty".into(),
        });
    }
    if pattern.len() > limits.max_query_bytes {
        return Err(DataError::LimitExceeded {
            limit: "max_query_bytes",
            detail: format!(
                "pattern is {} bytes, limit is {} bytes",
                pattern.len(),
                limits.max_query_bytes
            ),
        });
    }
    match options.mode {
        ExtractMode::Template => compile_template(pattern, options).map(|_| ()),
        ExtractMode::Regex => compile_named_regex(pattern, options).map(|_| ()),
    }
}

/// Extract an array of JSON objects from `input` line-by-line according to `pattern`.
pub fn extract(
    pattern: &str,
    input: &str,
    options: &ExtractOptions,
    limits: &DataLimits,
) -> Result<Value, DataError> {
    check_input_bytes(input, limits)?;
    if pattern.is_empty() {
        return Err(DataError::InvalidPattern {
            detail: "pattern must not be empty".into(),
        });
    }
    if pattern.len() > limits.max_query_bytes {
        return Err(DataError::LimitExceeded {
            limit: "max_query_bytes",
            detail: format!(
                "pattern is {} bytes, limit is {} bytes",
                pattern.len(),
                limits.max_query_bytes
            ),
        });
    }

    let compiled = match options.mode {
        ExtractMode::Template => compile_template(pattern, options)?,
        ExtractMode::Regex => compile_named_regex(pattern, options)?,
    };

    let mut rows = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some(caps) = compiled.regex.captures(line) else {
            continue;
        };
        if rows.len() >= limits.max_rows {
            return Err(DataError::LimitExceeded {
                limit: "max_rows",
                detail: format!("extracted more than {} rows", limits.max_rows),
            });
        }
        let mut obj = Map::with_capacity(compiled.fields.len());
        let mut row_matched = true;
        for field in &compiled.fields {
            let matched = match field.positional_index {
                Some(pos_idx) => caps.get(pos_idx),
                None => caps.name(&field.name),
            };
            let Some(m) = matched else {
                continue;
            };
            match coerce_field(m.as_str(), field.kind, options.infer_types, limits) {
                Ok(val) => {
                    obj.insert(field.name.clone(), val);
                }
                Err(_) => {
                    // When a typed field such as `:int` or `:json` fails coercion, treat the line
                    // as a non-match rather than aborting the whole log scan.
                    row_matched = false;
                    break;
                }
            }
        }
        if row_matched && !obj.is_empty() {
            rows.push(Value::Object(obj));
        }
    }

    let out = Value::Array(rows);
    check_value_bounds(&out, limits)?;
    Ok(out)
}

fn coerce_field(
    raw: &str,
    kind: FieldType,
    infer_untyped: bool,
    limits: &DataLimits,
) -> Result<Value, ()> {
    match kind {
        FieldType::String | FieldType::Rest => {
            if infer_untyped {
                Ok(infer_scalar(raw))
            } else {
                Ok(Value::String(raw.to_string()))
            }
        }
        FieldType::Auto => Ok(infer_scalar(raw)),
        FieldType::Int => raw
            .trim()
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .map_err(|_| ()),
        FieldType::Float => {
            let f = raw.trim().parse::<f64>().map_err(|_| ())?;
            if !f.is_finite() {
                return Err(());
            }
            serde_json::Number::from_f64(f).map(Value::Number).ok_or(())
        }
        FieldType::Bool => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(Value::Bool(true)),
            "false" | "0" | "no" => Ok(Value::Bool(false)),
            _ => Err(()),
        },
        FieldType::Json => {
            let val: Value = serde_json::from_str(raw).map_err(|_| ())?;
            check_value_bounds(&val, limits).map_err(|_| ())?;
            Ok(val)
        }
    }
}

fn is_valid_field_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn compile_template(
    pattern: &str,
    options: &ExtractOptions,
) -> Result<CompiledExtractor, DataError> {
    #[derive(Debug)]
    enum Token {
        Literal(String),
        Wildcard(FieldType),
        Field { name: String, kind: FieldType },
    }

    let mut tokens = Vec::new();
    let mut literal = String::new();
    let mut chars = pattern.chars().peekable();
    let mut seen_names = std::collections::HashSet::new();

    while let Some(ch) = chars.next() {
        if ch == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                literal.push('{');
                continue;
            }
            if !literal.is_empty() {
                tokens.push(Token::Literal(std::mem::take(&mut literal)));
            }
            let mut spec = String::new();
            let mut closed = false;
            for inner in chars.by_ref() {
                if inner == '}' {
                    closed = true;
                    break;
                }
                spec.push(inner);
            }
            if !closed {
                return Err(DataError::InvalidPattern {
                    detail: "unclosed '{' in template (use '{{' for a literal brace)".into(),
                });
            }
            let (raw_name, raw_ty) = match spec.split_once(':') {
                Some((n, t)) => (n.trim(), Some(t.trim())),
                None => (spec.trim(), None),
            };
            if raw_name == "_" || raw_name.is_empty() {
                // Anonymous wildcard placeholder `{_}` or `{}`: matches text without capturing.
                let wildcard_ty = raw_ty
                    .map(FieldType::parse)
                    .transpose()?
                    .unwrap_or_default();
                tokens.push(Token::Wildcard(wildcard_ty));
                continue;
            }
            if !is_valid_field_name(raw_name) {
                return Err(DataError::InvalidPattern {
                    detail: format!(
                        "invalid field name '{raw_name}'; must match `[A-Za-z_][A-Za-z0-9_]*`"
                    ),
                });
            }
            if !seen_names.insert(raw_name.to_string()) {
                return Err(DataError::InvalidPattern {
                    detail: format!("duplicate field name '{raw_name}' in template"),
                });
            }
            let kind = match raw_ty {
                Some(t) => FieldType::parse(t)?,
                None => options
                    .types
                    .get(raw_name)
                    .copied()
                    .unwrap_or(FieldType::String),
            };
            tokens.push(Token::Field {
                name: raw_name.to_string(),
                kind,
            });
        } else if ch == '}' {
            if chars.peek() == Some(&'}') {
                chars.next();
                literal.push('}');
            } else {
                return Err(DataError::InvalidPattern {
                    detail: "unmatched '}' in template (use '}}' for a literal brace)".into(),
                });
            }
        } else {
            literal.push(ch);
        }
    }
    if !literal.is_empty() {
        tokens.push(Token::Literal(literal));
    }

    let mut re = String::new();
    if !options.unanchored {
        re.push('^');
    }
    let mut fields = Vec::new();
    let total = tokens.len();

    for (idx, token) in tokens.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        match token {
            Token::Literal(lit) => re.push_str(&regex::escape(&lit)),
            Token::Wildcard(kind) => {
                let subpat = field_subpattern(kind, is_last, options.unanchored);
                re.push_str("(?:");
                re.push_str(subpat);
                re.push(')');
            }
            Token::Field { name, kind } => {
                let subpat = field_subpattern(kind, is_last, options.unanchored);
                re.push_str("(?P<");
                re.push_str(&name);
                re.push('>');
                re.push_str(subpat);
                re.push(')');
                fields.push(CompiledField {
                    name,
                    kind,
                    positional_index: None,
                });
            }
        }
    }

    if fields.is_empty() {
        return Err(DataError::InvalidPattern {
            detail: "template contains no named `{field}` placeholders".into(),
        });
    }
    if !options.unanchored {
        re.push('$');
    }

    let regex = build_linear_regex(&re)?;
    Ok(CompiledExtractor { regex, fields })
}

fn field_subpattern(kind: FieldType, is_last: bool, unanchored: bool) -> &'static str {
    match kind {
        FieldType::Int => r"-?\d+",
        FieldType::Float => r"-?\d+(?:\.\d+)?",
        FieldType::Bool => r"(?i:true|false|yes|no|1|0)",
        FieldType::Rest => r".*",
        FieldType::String | FieldType::Auto | FieldType::Json => {
            if is_last && !unanchored {
                r".+"
            } else {
                r".+?"
            }
        }
    }
}

fn compile_named_regex(
    pattern: &str,
    options: &ExtractOptions,
) -> Result<CompiledExtractor, DataError> {
    let regex = build_linear_regex(pattern)?;
    let mut fields = Vec::new();

    for name in regex.capture_names().flatten() {
        let kind = options
            .types
            .get(name)
            .copied()
            .unwrap_or(FieldType::String);
        fields.push(CompiledField {
            name: name.to_string(),
            kind,
            positional_index: None,
        });
    }

    if fields.is_empty() {
        let positional = regex.captures_len().saturating_sub(1);
        if positional == 0 {
            return Err(DataError::InvalidPattern {
                detail: "regex has no capture groups; add `(?P<name>...)` or `(...)` groups".into(),
            });
        }
        for i in 1..=positional {
            let name = format!("col{i}");
            let kind = options
                .types
                .get(&name)
                .copied()
                .unwrap_or(FieldType::String);
            fields.push(CompiledField {
                name,
                kind,
                positional_index: Some(i),
            });
        }
    }

    Ok(CompiledExtractor { regex, fields })
}

fn build_linear_regex(pattern: &str) -> Result<regex::Regex, DataError> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_DFA_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .build()
        .map_err(|e| DataError::InvalidPattern {
            detail: e.to_string(),
        })
}
