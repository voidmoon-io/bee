//! `bee-data`: pure, deterministic structured-data lifting, fuel-bounded `jaq` projection, and
//! multi-format rendering.
//!
//! Designed as a zero-ambient-authority foundation shared across Bee's `tools::runtime`,
//! `PsychoScript` (`codemode`, plugins, deterministic workflow stages, trigger probes), context
//! compaction, and the `bashkit` virtual shell (`from`, `extract`, `to`).

#![forbid(unsafe_code)]

pub mod extract;
pub mod lift;
pub mod limits;
pub mod project;
pub mod render;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use extract::{extract, validate_extract_pattern, ExtractMode, ExtractOptions, FieldType};
pub use lift::{check_yaml_expansion, lift, LiftFormat, LiftOptions, SUPPORTED_LIFT_FORMATS};
pub use limits::{check_value_bounds, infer_scalar, DataError, DataLimits};
pub use project::{query, query_all, validate_query};
pub use render::{describe_shape, render, RenderFormat, SUPPORTED_RENDER_FORMATS};

/// Declarative `Lift -> Project -> Render` pipeline specification.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PipelineSpec {
    /// Optional input format to lift from (`None` when an extraction pattern is the primary step).
    #[serde(default)]
    pub from: Option<LiftFormat>,
    /// Optional options passed to [`lift()`].
    #[serde(default)]
    pub lift_options: LiftOptions,
    /// Optional `{field:type}` template or regex extraction pattern applied to raw text (or to a
    /// string after lifting).
    #[serde(default)]
    pub extract: Option<String>,
    /// Options for [`extract()`].
    #[serde(default)]
    pub extract_options: ExtractOptions,
    /// Optional `jaq` (`jq`-compatible) projection expression applied to the lifted value.
    #[serde(default)]
    pub query: Option<String>,
    /// Optional target output format for rendered text.
    #[serde(default)]
    pub to: Option<RenderFormat>,
}

/// Result of running a [`PipelineSpec`]: always carries the structured [`Value`] and, when
/// `spec.to` was requested, the rendered text representation.
#[derive(Debug, Clone, PartialEq)]
pub struct PipelineOutput {
    pub value: Value,
    pub rendered: Option<String>,
    pub shape: String,
}

/// Run a complete `Lift -> Extract -> Query -> Render` pipeline under `limits`.
pub fn run_pipeline(
    input: &str,
    spec: &PipelineSpec,
    limits: &DataLimits,
) -> Result<PipelineOutput, DataError> {
    let mut value = match (&spec.from, &spec.extract) {
        (None, Some(pattern)) => extract(pattern, input, &spec.extract_options, limits)?,
        (Some(fmt), maybe_pat) => {
            let lifted = lift(*fmt, input, &spec.lift_options, limits)?;
            if let Some(pattern) = maybe_pat {
                let text = match &lifted {
                    Value::String(s) => s.clone(),
                    Value::Array(lines) if lines.iter().all(Value::is_string) => lines
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("\n"),
                    _ => {
                        return Err(DataError::InvalidPattern {
                            detail: "`extract` after `from` requires string or lines input".into(),
                        });
                    }
                };
                extract(pattern, &text, &spec.extract_options, limits)?
            } else {
                lifted
            }
        }
        (None, None) => lift(LiftFormat::Auto, input, &spec.lift_options, limits)?,
    };

    if let Some(expr) = &spec.query {
        value = query(expr, &value, limits)?;
    }

    let shape = describe_shape(&value);
    let rendered = match spec.to {
        Some(target) => Some(render(target, &value, limits)?),
        None => None,
    };

    Ok(PipelineOutput {
        value,
        rendered,
        shape,
    })
}
