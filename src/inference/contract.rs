//! Recursive JSON Schema contract validation and JSON extraction for RLM frames (Phase 3).
//!
//! Zero external dependencies: validates `type`, `enum`, `properties`, `required`,
//! `additionalProperties`, `items`, `minItems`, `maxItems`, `minLength`, `maxLength`, `minimum`,
//! `maximum`, `anyOf`, and `oneOf` up to a bounded recursion depth.

use serde_json::Value;

const MAX_SCHEMA_DEPTH: usize = 32;

/// Validate that a caller-supplied contract schema is a well-formed JSON Schema object.
pub fn validate_contract_schema(schema: &Value) -> Result<(), String> {
    validate_schema_node(schema, "$", 0)
}

fn validate_schema_node(schema: &Value, path: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!(
            "{path}: contract schema exceeds max nesting depth ({MAX_SCHEMA_DEPTH})"
        ));
    }
    let Some(obj) = schema.as_object() else {
        return Err(format!("{path}: contract schema must be a JSON object"));
    };
    if let Some(ty) = obj.get("type") {
        let valid_ty = |s: &str| {
            matches!(
                s,
                "object" | "array" | "string" | "integer" | "number" | "boolean" | "null"
            )
        };
        match ty {
            Value::String(s) if valid_ty(s) => {}
            Value::Array(arr)
                if !arr.is_empty() && arr.iter().all(|v| v.as_str().is_some_and(valid_ty)) => {}
            _ => return Err(format!("{path}.type: unsupported JSON Schema type {ty}")),
        }
    }
    if let Some(props) = obj.get("properties") {
        let Some(map) = props.as_object() else {
            return Err(format!("{path}.properties: must be an object"));
        };
        for (k, sub) in map {
            validate_schema_node(sub, &format!("{path}.properties.{k}"), depth + 1)?;
        }
    }
    if let Some(items) = obj.get("items") {
        validate_schema_node(items, &format!("{path}.items"), depth + 1)?;
    }
    for kw in ["anyOf", "oneOf"] {
        if let Some(branches) = obj.get(kw) {
            let Some(arr) = branches.as_array() else {
                return Err(format!("{path}.{kw}: must be an array"));
            };
            for (i, sub) in arr.iter().enumerate() {
                validate_schema_node(sub, &format!("{path}.{kw}[{i}]"), depth + 1)?;
            }
        }
    }
    Ok(())
}

/// Validate `value` against `schema`, returning a concise path-qualified error on mismatch.
pub fn validate_value(schema: &Value, value: &Value) -> Result<(), String> {
    check_node(schema, value, "$", 0)
}

fn check_node(schema: &Value, value: &Value, path: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!("{path}: validation depth exceeded"));
    }
    let Some(obj) = schema.as_object() else {
        return Err(format!("{path}: schema is not an object"));
    };

    if let Some(ty) = obj.get("type") {
        let ok = match ty {
            Value::String(s) => type_matches(value, s),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| type_matches(value, s)),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "{path}: expected type {ty}, got {}",
                value_kind(value)
            ));
        }
    }

    if let Some(allowed) = obj.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            return Err(format!("{path}: value {value} is not in enum"));
        }
    }

    if let Some(branches) = obj.get("anyOf").and_then(Value::as_array) {
        if !branches
            .iter()
            .any(|sub| check_node(sub, value, path, depth + 1).is_ok())
        {
            return Err(format!("{path}: value matched none of anyOf branches"));
        }
    }

    if let Some(branches) = obj.get("oneOf").and_then(Value::as_array) {
        let matches = branches
            .iter()
            .filter(|sub| check_node(sub, value, path, depth + 1).is_ok())
            .count();
        if matches != 1 {
            return Err(format!(
                "{path}: expected value to match exactly 1 oneOf branch, matched {matches}"
            ));
        }
    }

    match value {
        Value::String(s) => {
            let len = s.chars().count();
            if let Some(min) = obj.get("minLength").and_then(Value::as_u64) {
                if (len as u64) < min {
                    return Err(format!("{path}: string length {len} < minLength {min}"));
                }
            }
            if let Some(max) = obj.get("maxLength").and_then(Value::as_u64) {
                if (len as u64) > max {
                    return Err(format!("{path}: string length {len} > maxLength {max}"));
                }
            }
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if let Some(min) = obj.get("minimum").and_then(Value::as_f64) {
                    if f < min {
                        return Err(format!("{path}: number {f} < minimum {min}"));
                    }
                }
                if let Some(max) = obj.get("maximum").and_then(Value::as_f64) {
                    if f > max {
                        return Err(format!("{path}: number {f} > maximum {max}"));
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(min) = obj.get("minItems").and_then(Value::as_u64) {
                if (arr.len() as u64) < min {
                    return Err(format!(
                        "{path}: array length {} < minItems {min}",
                        arr.len()
                    ));
                }
            }
            if let Some(max) = obj.get("maxItems").and_then(Value::as_u64) {
                if (arr.len() as u64) > max {
                    return Err(format!(
                        "{path}: array length {} > maxItems {max}",
                        arr.len()
                    ));
                }
            }
            if let Some(item_schema) = obj.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    check_node(item_schema, item, &format!("{path}[{i}]"), depth + 1)?;
                }
            }
        }
        Value::Object(map) => {
            if let Some(reqs) = obj.get("required").and_then(Value::as_array) {
                for req in reqs.iter().filter_map(Value::as_str) {
                    if !map.contains_key(req) {
                        return Err(format!("{path}: missing required property `{req}`"));
                    }
                }
            }
            let props = obj.get("properties").and_then(Value::as_object);
            let additional = obj.get("additionalProperties");
            for (k, v) in map {
                if let Some(sub) = props.and_then(|p| p.get(k)) {
                    check_node(sub, v, &format!("{path}.{k}"), depth + 1)?;
                } else if additional == Some(&Value::Bool(false)) {
                    return Err(format!("{path}: unexpected property `{k}`"));
                } else if let Some(add_schema) = additional.filter(|a| a.is_object()) {
                    check_node(add_schema, v, &format!("{path}.{k}"), depth + 1)?;
                }
            }
        }
        Value::Null | Value::Bool(_) => {}
    }

    Ok(())
}

/// Extract a JSON value from model text (handling optional ```json ... ``` fences).
pub fn parse_json_reply(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty response".into());
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    if let Some(stripped) = strip_fence(trimmed) {
        if let Ok(v) = serde_json::from_str::<Value>(stripped) {
            return Ok(v);
        }
    }
    Err("response is not valid JSON".into())
}

fn strip_fence(s: &str) -> Option<&str> {
    let rest = s.strip_prefix("```")?;
    let nl = rest.find('\n')?;
    let body = &rest[nl + 1..];
    Some(body.strip_suffix("```").unwrap_or(body).trim())
}

fn type_matches(v: &Value, expected: &str) -> bool {
    match expected {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_nested_objects_and_typed_arrays() {
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["incidents"],
            "properties": {
                "incidents": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["line", "severity"],
                        "properties": {
                            "line": { "type": "integer", "minimum": 1 },
                            "severity": { "type": "string", "enum": ["low", "high"] }
                        }
                    }
                }
            }
        });
        validate_contract_schema(&schema).unwrap();

        let good = json!({ "incidents": [{ "line": 42, "severity": "high" }] });
        assert!(validate_value(&schema, &good).is_ok());

        let bad_enum = json!({ "incidents": [{ "line": 42, "severity": "critical" }] });
        assert!(validate_value(&schema, &bad_enum)
            .unwrap_err()
            .contains("$.incidents[0].severity"));

        let extra_key = json!({ "incidents": [], "bogus": 1 });
        assert!(validate_value(&schema, &extra_key)
            .unwrap_err()
            .contains("unexpected property `bogus`"));
    }

    #[test]
    fn parses_fenced_json_replies() {
        let fenced = "```json\n{\"ok\": true}\n```";
        assert_eq!(parse_json_reply(fenced).unwrap(), json!({"ok": true}));
    }
}
