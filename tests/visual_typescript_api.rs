//! The `render` tool's TypeScript surface (PsychoScript).
//!
//! Rust validates the worker output before publishing visuals.

use bee::render_api::RenderOutcome;
use bee::render_spec::{PanelOp, RenderSpec};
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
fn only_typescript_visual_scripts_are_accepted() {
    assert!(bee::render_api::VisualLanguage::parse(Some("python")).is_err());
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
        bad.content.contains("unsupported script language"),
        "{}",
        bad.content
    );
}
