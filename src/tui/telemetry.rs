//! Resolve [`RenderSpec::Telemetry`] nodes against the session's host telemetry.
//!
//! The spec carries metric *names*, never values. This module turns a name into a labelled row at
//! draw time, so a dashboard updates every frame without re-running the agent's script. It is the
//! first live binding in visualization v2: host data is chrome, not agent content.

use super::app::App;
use crate::render_spec::{GridCell, RenderSpec, Row};

/// Replace every telemetry node in `spec` with a concrete table. Non-telemetry specs are cloned
/// unchanged (callers should check [`RenderSpec::contains_telemetry`] first to skip this).
pub(crate) fn resolve(app: &App, spec: &RenderSpec) -> RenderSpec {
    match spec {
        RenderSpec::Telemetry { title, metrics } => board(app, title, metrics),
        RenderSpec::Layout {
            direction,
            children,
        } => RenderSpec::Layout {
            direction: *direction,
            children: children.iter().map(|c| resolve(app, c)).collect(),
        },
        RenderSpec::Grid {
            rows,
            cols,
            col_weights,
            row_weights,
            gap,
            cells,
        } => RenderSpec::Grid {
            rows: *rows,
            cols: *cols,
            col_weights: col_weights.clone(),
            row_weights: row_weights.clone(),
            gap: *gap,
            cells: cells
                .iter()
                .map(|cell| GridCell {
                    row: cell.row,
                    col: cell.col,
                    row_span: cell.row_span,
                    col_span: cell.col_span,
                    title: cell.title.clone(),
                    content: resolve(app, &cell.content),
                })
                .collect(),
        },
        other => other.clone(),
    }
}

/// A two-column board: metric label on the left, live value on the right.
fn board(app: &App, title: &str, metrics: &[String]) -> RenderSpec {
    RenderSpec::Table {
        title: title.to_string(),
        headers: vec!["metric".into(), "value".into()],
        rows: metrics
            .iter()
            .map(|metric| Row {
                cells: vec![metric_label(metric).into(), metric_value(app, metric)],
                color: None,
            })
            .collect(),
    }
}

fn metric_label(name: &str) -> &'static str {
    match name {
        "turn" | "exchanges" => "turn",
        "calls" | "model_calls" => "calls",
        "tools" | "tool_calls" => "tools",
        "denied" | "denials" => "denied",
        "input_tokens" => "input tok",
        "output_tokens" => "output tok",
        "tokens" => "tokens",
        "cost" => "spend",
        "context" => "context",
        "context_used" => "ctx used",
        "context_budget" => "ctx budget",
        "live" => "live",
        "session_age" => "age",
        "model" => "model",
        "cache_read" => "cache read",
        "cache_write" => "cache write",
        "unpriced" => "priced",
        _ => "metric",
    }
}

fn metric_value(app: &App, name: &str) -> String {
    let stats = &app.stats;
    match name {
        "turn" | "exchanges" => app.display_turn().to_string(),
        "calls" | "model_calls" => stats.model_calls.to_string(),
        "tools" | "tool_calls" => stats.tool_calls.to_string(),
        "denied" | "denials" => stats.denials.to_string(),
        "input_tokens" => human_count(stats.input_tokens),
        "output_tokens" => human_count(stats.output_tokens),
        "tokens" => format!(
            "{}→{}",
            human_count(stats.input_tokens),
            human_count(stats.output_tokens)
        ),
        "cost" if stats.unpriced => "unpriced".into(),
        "cost" => format!("${:.4}", stats.cost_usd),
        "context" if stats.context_budget > 0 => format!(
            "{}%",
            ((u64::from(stats.context_used) * 100) / u64::from(stats.context_budget)).min(999)
        ),
        "context" => "--".into(),
        "context_used" => human_count(u64::from(stats.context_used)),
        "context_budget" => human_count(u64::from(stats.context_budget)),
        "live" => app.running_tools().to_string(),
        "session_age" => human_age(app.session_started.elapsed().as_secs()),
        "model" if app.model_id.is_empty() => "--".into(),
        "model" => app.model_id.clone(),
        "cache_read" => human_count(stats.cache_read_tokens),
        "cache_write" => human_count(stats.cache_write_tokens),
        "unpriced" => if stats.unpriced { "no" } else { "yes" }.into(),
        _ => "--".into(),
    }
}

fn human_count(n: u64) -> String {
    crate::repl::human_tokens(n.min(u64::from(u32::MAX)) as u32)
}

/// `42s`, `1m07s`, `2h05m` — compact enough for one table cell.
pub(crate) fn human_age(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}
