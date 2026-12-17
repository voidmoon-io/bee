//! Shared script protocol and bounded TypeScript evaluation. Hosts authorize each proposed call.
pub mod psychoscript;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_SOURCE: usize = 64 * 1024;
pub const MAX_CHECKPOINT: usize = 4 * 1024 * 1024;
pub const MAX_BATCH_CALLS: usize = 4;
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Wire request shared by `bee psychoscript-worker` and `bee python-worker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Request {
    Start {
        source: String,
        inputs: Value,
        #[serde(default)]
        visual: bool,
        /// Optional list of registered tool names exposed on the `tools` namespace for
        /// `Object.keys(tools)` (PsychoScript) and `tools.<name>(...)` (Monty Python).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tools: Vec<String>,
    },
    Resume {
        snapshot: Vec<u8>,
        result: Value,
        /// Registered tool names kept live across resumes for `Object.keys(tools)` and
        /// strict namespace resolution in both PsychoScript and Monty Python.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tools: Vec<String>,
    },
}

/// One tool call proposed by a suspended script.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedCall {
    pub name: String,
    pub arguments: Value,
}

/// Wire response returned by a script worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Response {
    Complete {
        value: Value,
    },
    Call {
        name: String,
        arguments: Value,
        snapshot: Vec<u8>,
    },
    Batch {
        calls: Vec<ProposedCall>,
        snapshot: Vec<u8>,
    },
    Error {
        message: String,
    },
}

/// Shared [`bee_data::DataLimits`] for bounded codemode script runtimes, parameterized by each
/// runtime's maximum value nesting depth.
pub fn script_data_limits(max_depth: usize) -> bee_data::DataLimits {
    bee_data::DataLimits {
        max_input_bytes: MAX_OUTPUT_BYTES,
        max_rows: 10_000,
        max_depth,
        max_nodes: 100_000,
        max_query_bytes: 16 * 1024,
        max_jq_steps: 150_000,
        max_jq_live_contexts: 64,
        max_output_items: 10_000,
        max_output_bytes: MAX_OUTPUT_BYTES,
    }
}

/// Parse and strictly validate the options map for `data.query(filter, value, options)`.
pub fn parse_query_all_option(map: &serde_json::Map<String, Value>) -> Result<bool, String> {
    let mut want_all = false;
    for (key, value) in map {
        match key.as_str() {
            "all" => match value {
                Value::Null => {}
                Value::Bool(b) => want_all = *b,
                _ => return Err("data.query option 'all' must be a boolean".into()),
            },
            other => {
                return Err(format!(
                    "data.query unknown option '{other}' (expected 'all')"
                ));
            }
        }
    }
    Ok(want_all)
}

/// Parse and strictly validate a `data.pipeline` spec map shared across script runtimes.
pub fn parse_pipeline_spec(
    map: &serde_json::Map<String, Value>,
) -> Result<bee_data::PipelineSpec, String> {
    let format_err = |prefix: &str, err: bee_data::DataError| {
        let hint = err.hint();
        format!("{prefix}: {err} (hint: {hint})")
    };
    let mut from: Option<bee_data::LiftFormat> = None;
    let mut has_from = false;
    let mut extract: Option<String> = None;
    let mut query: Option<String> = None;
    let mut to: Option<bee_data::RenderFormat> = None;
    let mut lift_options = bee_data::LiftOptions::default();
    let mut extract_options = bee_data::ExtractOptions::default();
    let mut regex_flag: Option<bool> = None;
    let mut mode_flag: Option<bee_data::ExtractMode> = None;

    for (key, value) in map {
        if value.is_null() {
            continue;
        }
        match key.as_str() {
            "from" | "parse" => {
                if has_from {
                    return Err("data.pipeline cannot specify both 'from' and 'parse'".into());
                }
                let raw = value
                    .as_str()
                    .ok_or_else(|| format!("data.pipeline option '{key}' must be a string"))?;
                from = Some(
                    bee_data::LiftFormat::parse(raw)
                        .map_err(|e| format_err("data.pipeline.from", e))?,
                );
                has_from = true;
            }
            "extract" => {
                let raw = value
                    .as_str()
                    .ok_or("data.pipeline option 'extract' must be a string")?;
                extract = Some(raw.to_string());
            }
            "query" => {
                let raw = value
                    .as_str()
                    .ok_or("data.pipeline option 'query' must be a string")?;
                query = Some(raw.to_string());
            }
            "to" => {
                let raw = value
                    .as_str()
                    .ok_or("data.pipeline option 'to' must be a string")?;
                to = Some(
                    bee_data::RenderFormat::parse(raw)
                        .map_err(|e| format_err("data.pipeline.to", e))?,
                );
            }
            "infer_types" => {
                let b = value
                    .as_bool()
                    .ok_or("data.pipeline option 'infer_types' must be a boolean")?;
                lift_options.infer_types = b;
                extract_options.infer_types = b;
            }
            "has_header" => {
                lift_options.has_header = value
                    .as_bool()
                    .ok_or("data.pipeline option 'has_header' must be a boolean")?;
            }
            "skip_lines" => {
                let n = value
                    .as_u64()
                    .ok_or("data.pipeline option 'skip_lines' must be a non-negative integer")?;
                lift_options.skip_lines = usize::try_from(n)
                    .map_err(|_| "data.pipeline option 'skip_lines' exceeds platform range")?;
            }
            "skip_empty" => {
                lift_options.skip_empty = value
                    .as_bool()
                    .ok_or("data.pipeline option 'skip_empty' must be a boolean")?;
            }
            "path_hint" => {
                let raw = value
                    .as_str()
                    .ok_or("data.pipeline option 'path_hint' must be a string")?;
                lift_options.path_hint = Some(raw.to_string());
            }
            "regex" => {
                regex_flag = Some(
                    value
                        .as_bool()
                        .ok_or("data.pipeline option 'regex' must be a boolean")?,
                );
            }
            "mode" => {
                let raw = value
                    .as_str()
                    .ok_or("data.pipeline option 'mode' must be 'template' or 'regex'")?;
                mode_flag = Some(match raw {
                    "template" => bee_data::ExtractMode::Template,
                    "regex" => bee_data::ExtractMode::Regex,
                    _ => {
                        return Err(
                            "data.pipeline option 'mode' must be 'template' or 'regex'".into()
                        )
                    }
                });
            }
            "unanchored" => {
                extract_options.unanchored = value
                    .as_bool()
                    .ok_or("data.pipeline option 'unanchored' must be a boolean")?;
            }
            other => {
                return Err(format!(
                    "data.pipeline unknown option '{other}' (expected from/parse, extract, query, to, infer_types, has_header, skip_lines, skip_empty, path_hint, regex, mode, or unanchored)"
                ));
            }
        }
    }

    match (regex_flag, mode_flag) {
        (Some(true), Some(bee_data::ExtractMode::Template))
        | (Some(false), Some(bee_data::ExtractMode::Regex)) => {
            return Err("data.pipeline options 'regex' and 'mode' conflict".into());
        }
        (_, Some(mode)) => extract_options.mode = mode,
        (Some(true), None) => extract_options.mode = bee_data::ExtractMode::Regex,
        _ => {}
    }

    Ok(bee_data::PipelineSpec {
        from,
        lift_options,
        extract,
        extract_options,
        query,
        to,
    })
}
