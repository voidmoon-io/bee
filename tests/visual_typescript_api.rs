//! The `render` tool's TypeScript surface (PsychoScript).
//!
//! These exercise the same visual vocabulary as the legacy Monty tests (`visual_python_api.rs`), but
//! through `crates/script/src/visual.ts`. The point is parity: a script written in TypeScript must produce
//! the same pure-serde `RenderOutcome`, and every cap in `render_api::validate_outcome` still
//! applies after the worker exits.

use bee::render_api::RenderOutcome;
use bee::render_spec::{EffectSpec, PanelOp, RenderSpec};
use bee::tools::render::RenderTool;
use bee::tools::Tool;

fn run(script: &str) -> Result<RenderOutcome, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(bee::render_api::evaluate_with(
            bee::render_api::VisualLanguage::TypeScript,
            script,
            &bee::Sandbox::host(vec![]),
        ))
}

#[test]
fn bar_chart_commits_inline_with_an_effect() {
    let out = run(r#"
        const c = bar_chart("Files");
        c.bar("a.rs", 3);
        c.bar("b.rs", 5);
        c.effect(fade_in(300));
        render(c);
    "#)
    .unwrap();

    match out.inline.expect("committed inline") {
        RenderSpec::BarChart { title, bars, .. } => {
            assert_eq!(title, "Files");
            assert_eq!(bars.len(), 2);
            assert_eq!(bars[0].label, "a.rs");
            assert_eq!(bars[0].value, 3);
            assert_eq!(bars[1].value, 5);
        }
        other => panic!("expected a bar chart, got {other:?}"),
    }
    assert_eq!(out.inline_effect, Some(EffectSpec::FadeIn { ms: 300 }));
}

#[test]
fn a_panel_can_hold_a_grid_of_mixed_widgets() {
    let out = run(r#"
        const g = grid(1, 2);
        g.cell(0, 0, gauge("CPU", 0.5));
        g.cell(0, 1, text("ok"));
        render_to("metrics", g);
    "#)
    .unwrap();

    assert_eq!(out.panel_ops.len(), 1);
    match &out.panel_ops[0] {
        PanelOp::Upsert { id, spec, .. } => {
            assert_eq!(id, "metrics");
            match spec {
                RenderSpec::Grid {
                    rows, cols, cells, ..
                } => {
                    assert_eq!((*rows, *cols), (1, 2));
                    assert_eq!(cells.len(), 2);
                    assert!(matches!(cells[0].content, RenderSpec::Gauge { .. }));
                    assert!(
                        matches!(&cells[1].content, RenderSpec::Text { content, .. } if content == "ok")
                    );
                }
                other => panic!("expected a grid, got {other:?}"),
            }
        }
        other => panic!("expected an upsert, got {other:?}"),
    }
}

#[test]
fn bee_sprite_uses_the_artwork_bee_injected() {
    let out = run("render(bee_sprite());").unwrap();
    match out.inline.expect("committed inline") {
        RenderSpec::Sprite { spec } => {
            assert_eq!((spec.width, spec.height), (24, 24));
            assert_eq!(spec.pixels.len(), 24 * 24);
            assert!(
                spec.pixels.iter().any(Option::is_some),
                "the mascot is not fully transparent"
            );
        }
        other => panic!("expected a sprite, got {other:?}"),
    }
}

#[test]
fn a_sprite_paints_palette_letters_and_leaves_the_rest_transparent() {
    let out = run(r##"
        const p = palette();
        p.set("X", "#FF0000");
        const s = sprite(2, 1, p);
        s.paint(["X."]);
        render(s);
    "##)
    .unwrap();

    match out.inline.expect("committed inline") {
        RenderSpec::Sprite { spec } => {
            assert_eq!(spec.width, 2);
            assert_eq!(spec.height, 1);
            assert_eq!(spec.pixels, vec![Some((255, 0, 0)), None]);
        }
        other => panic!("expected a sprite, got {other:?}"),
    }
}

#[test]
fn a_telemetry_board_carries_names_not_values() {
    let out = run(r#"
        const t = telemetry("Session");
        t.metric("turn");
        t.metric("cost");
        t.metric("context");
        render_to("session", t);
    "#)
    .unwrap();

    match &out.panel_ops[0] {
        PanelOp::Upsert { spec, .. } => match spec {
            RenderSpec::Telemetry { title, metrics } => {
                assert_eq!(title, "Session");
                assert_eq!(metrics, &["turn", "cost", "context"]);
            }
            other => panic!("expected telemetry, got {other:?}"),
        },
        other => panic!("expected an upsert, got {other:?}"),
    }
}

#[test]
fn an_unknown_telemetry_metric_is_refused() {
    let err = run(r#"
        const t = telemetry("Session");
        t.metric("turn");
        t.metric("not_a_metric");
        render(t);
    "#)
    .expect_err("must be refused");
    assert!(err.contains("unknown telemetry metric"), "got: {err}");
}

#[test]
fn the_shipped_telemetry_example_runs() {
    let out = run(include_str!(
        "../specs/003-visual-render/examples/telemetry.ts"
    ))
    .expect("example runs");
    assert_eq!(out.panel_ops.len(), 1);
    assert!(matches!(
        &out.panel_ops[0],
        PanelOp::Upsert {
            spec: RenderSpec::Telemetry { .. },
            ..
        }
    ));
}

#[test]
fn returning_a_value_instead_of_rendering_names_the_fix() {
    let err = run("return 42;").expect_err("no visualization");
    assert!(
        err.contains("did not produce a visualization"),
        "got: {err}"
    );
    assert!(err.contains("render(widget)"), "got: {err}");
}

#[test]
fn an_invalid_panel_id_is_refused_after_the_script_runs() {
    let err = run(r#"render_to("Bad", text("x"));"#).expect_err("must be refused");
    assert!(err.contains("invalid char"), "got: {err}");
}

#[test]
fn the_legacy_python_language_still_parses_and_runs() {
    assert_eq!(
        bee::render_api::VisualLanguage::parse(Some("python")),
        Ok(bee::render_api::VisualLanguage::Python)
    );
    assert_eq!(
        bee::render_api::VisualLanguage::parse(None),
        Ok(bee::render_api::VisualLanguage::TypeScript)
    );
    assert!(bee::render_api::VisualLanguage::parse(Some("ruby")).is_err());
}

#[test]
fn trace_widgets_cells_canvas_and_live_panel_patch_work_in_typescript() {
    let out = run(r#"
        const wf = waterfall("Tool Trace");
        wf.span_item("search", 0, 120, "ok");
        wf.span_item("read_file", 120, 45, "ok");
        wf.span_item("open /etc/shadow", 165, 18, "denied");
        render_to("trace", wf);

        const sb = stat_board("Run KPIs");
        sb.stat("Pass Rate", "99.4%", "+0.8%", "success", [2, 4, 6, 8, 9]);
        sb.stat("p99 Latency", "31ms", "-9ms", "accent", [9, 7, 5, 4, 3]);
        render_to("kpis", sb);

        const c = canvas("Eclipse Field", 36, 12);
        c.seed(7);
        c.radial(0.5, 0.5, 0.78, false, true, "info", 1.0);
        c.style_pass("braille");
        c.edge_pass(0.24, "accent");
        render_to("field", c);

        patch_panel("trace", append_span("cargo test", 183, 4200, "ok"));
    "#)
    .expect("v2 widgets + patch");

    assert_eq!(out.panel_ops.len(), 4);
    assert!(matches!(
        &out.panel_ops[0],
        PanelOp::Upsert {
            id,
            spec: RenderSpec::Waterfall { spans, .. },
            ..
        } if id == "trace" && spans.len() == 3
    ));
    assert!(matches!(
        &out.panel_ops[1],
        PanelOp::Upsert {
            id,
            spec: RenderSpec::StatBoard { stats, .. },
            ..
        } if id == "kpis" && stats.len() == 2
    ));
    assert!(matches!(
        &out.panel_ops[2],
        PanelOp::Upsert {
            id,
            spec: RenderSpec::Canvas { layers, passes, .. },
            ..
        } if id == "field" && layers.len() == 1 && passes.len() == 2
    ));
    assert!(matches!(
        &out.panel_ops[3],
        PanelOp::Patch { id, .. } if id == "trace"
    ));
}

#[test]
fn open_panel_handles_tree_view_pipeline_and_set_title_work_in_typescript() {
    let out = run(r#"
        const tr = tree_view("Delegations");
        tr.node("lead", "ok", "1.4s", [
            tree_node("recon", "ok", "340ms"),
            tree_node("exploit", "denied", "EACCES"),
        ]);
        const h = open_panel("tree", tr);
        h.set_title("Delegation Tree (live)");

        const pl = pipeline("Release Flow");
        pl.stage("build", "done", "1.2s");
        pl.stage("test", "running", "42/50");
        pl.stage("deploy", "pending");
        render_to("flow", pl);
    "#)
    .expect("handles + tree + pipeline");

    assert_eq!(out.panel_ops.len(), 3);
    assert!(matches!(
        &out.panel_ops[0],
        PanelOp::Upsert {
            id,
            spec: RenderSpec::Tree { nodes, .. },
            ..
        } if id == "tree" && nodes.len() == 1 && nodes[0].children.len() == 2
    ));
    assert!(matches!(
        &out.panel_ops[1],
        PanelOp::Patch {
            id,
            patch: bee::render_spec::PanelPatch::SetTitle { title },
            ..
        } if id == "tree" && title == "Delegation Tree (live)"
    ));
    assert!(matches!(
        &out.panel_ops[2],
        PanelOp::Upsert {
            id,
            spec: RenderSpec::Pipeline { stages, .. },
            ..
        } if id == "flow" && stages.len() == 3
    ));
}

#[tokio::test]
async fn the_render_tool_defaults_to_typescript_and_rejects_an_unknown_language() {
    let tool = RenderTool::new();
    let sandbox = bee::Sandbox::host(vec![]);
    let ok = tool
        .call(
            serde_json::json!({
                "script": "const c = bar_chart(\"x\"); c.bar(\"a\", 1); render(c);"
            }),
            &sandbox,
        )
        .await;
    assert!(!ok.is_error, "default should be TypeScript: {}", ok.content);

    let bad = tool
        .call(
            serde_json::json!({ "script": "render(text(\"x\"));", "language": "ruby" }),
            &sandbox,
        )
        .await;
    assert!(bad.is_error);
    assert!(
        bad.content.contains("unsupported render language"),
        "{}",
        bad.content
    );
}
