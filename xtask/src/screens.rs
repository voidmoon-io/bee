//! `cargo xtask viz-screens` — render the **whole TUI** at representative states and sizes to SVG,
//! through the real `view()` on a headless backend. The gallery shows widgets in isolation; this
//! shows the composed product — header, chat flow, panel column, input, footer — which is the level
//! visual review actually happens at.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use bee::render_spec::{
    Bar, CanvasLayer, CanvasPass, CanvasSource, DiffLine, GraphEdge, GraphNode, PipelineStage,
    Point, RenderSpec, Row, Series, StatItem, TraceSpan, TreeNode,
};
use bee::tui::app::{App, SessionStats, TurnState};
use bee::tui::chat::{ChatMessage, Role};
use bee::tui::view;
use bee::viz::{theme, themes};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;

use crate::gallery::buffer_to_svg;

struct Screen {
    name: &'static str,
    cols: u16,
    rows: u16,
    build: fn() -> App,
}

const SCREENS: &[Screen] = &[
    Screen {
        name: "welcome_narrow",
        cols: 80,
        rows: 24,
        build: welcome,
    },
    Screen {
        name: "welcome_wide",
        cols: 120,
        rows: 32,
        build: welcome,
    },
    Screen {
        name: "session_wide",
        cols: 120,
        rows: 32,
        build: session_wide,
    },
    Screen {
        name: "session_cards",
        cols: 100,
        rows: 30,
        build: session_cards,
    },
    Screen {
        name: "session_narrow_overlay",
        cols: 80,
        rows: 24,
        build: session_narrow,
    },
    Screen {
        name: "panel_focus",
        cols: 120,
        rows: 32,
        build: panel_focus,
    },
    Screen {
        name: "cockpit_cells",
        cols: 132,
        rows: 34,
        build: cockpit_cells,
    },
    Screen {
        name: "palette_open",
        cols: 120,
        rows: 32,
        build: palette_open,
    },
    Screen {
        name: "cockpit_complete",
        cols: 132,
        rows: 34,
        build: cockpit_complete,
    },
    Screen {
        name: "help",
        cols: 100,
        rows: 28,
        build: help_open,
    },
    Screen {
        name: "takeover",
        cols: 100,
        rows: 28,
        build: takeover,
    },
];

fn welcome() -> App {
    let mut app = App::new(80, 24).with_model("claude-opus-4-8");
    app.chat.push(ChatMessage::mascot());
    app.chat.push(ChatMessage::text(
        Role::System,
        "interactive session — claude-opus-4-8 — type a message, ? for help, q to quit",
    ));
    app
}

/// A mid-session two-pane frame: conversation with tool traffic, an inline chart, live panels, a
/// half-typed reply, and a streaming turn so the header's working indicator shows.
fn session_wide() -> App {
    let mut app = App::new(120, 32).with_model("claude-opus-4-8");
    // Cockpit v2: a representative live rail, not the empty-session `turn 0 · 0s` frame.
    app.stats = SessionStats {
        exchanges: 12,
        model_calls: 7,
        tool_calls: 11,
        denials: 2,
        input_tokens: 12_300,
        output_tokens: 678,
        cache_read_tokens: 4_096,
        cost_usd: 0.0123,
        context_used: 41,
        context_budget: 100,
        ..Default::default()
    };
    app.session_started = std::time::Instant::now() - std::time::Duration::from_secs(252);
    app.chat.push(ChatMessage::text(
        Role::System,
        "interactive session — type a message, ? for help, q to quit",
    ));
    app.chat.push(ChatMessage::text(
        Role::User,
        "run the test suite and chart the latency",
    ));
    let mut reply = ChatMessage::text(
        Role::Assistant,
        "All **363 tests pass**. Latency stayed inside the budget:\n\n\
         - p50 holds near `8ms` across the run\n\
         - p99 spikes once at cold start, then settles\n\n\
         The hot loop after the fix:\n\n\
         ```rust\n\
         pub fn measure(reqs: &[Request]) -> Stats {\n\
         \x20   let mut hist = Histogram::new();\n\
         \x20   for r in reqs {\n\
         \x20       hist.record(r.elapsed_ms); // no alloc in the loop\n\
         \x20   }\n\
         \x20   hist.stats()\n\
         }\n\
         ```",
    );
    reply.mark_done();
    app.chat.push(reply);
    app.chat.push(ChatMessage::widget(RenderSpec::LineChart {
        title: "Latency (ms)".into(),
        series: vec![
            Series {
                label: "p50".into(),
                points: pts(&[5.0, 8.0, 6.0, 12.0, 7.0, 9.0, 8.0, 7.0]),
            },
            Series {
                label: "p99".into(),
                points: pts(&[25.0, 40.0, 30.0, 55.0, 35.0, 33.0, 38.0, 31.0]),
            },
        ],
    }));
    // Turn-group header + compact call cards, placed after the prose so they sit at the bottom of
    // the viewport in the screenshot.
    use bee::repl::presentation::{CardLine, CardLineKind};
    let mut test_card = ChatMessage::call_card(vec![CardLine {
        kind: CardLineKind::Success,
        text: "✓ bash cargo test --workspace → 363 passed (4.2s)".into(),
    }])
    .with_turn(12);
    test_card.call_number = Some(1);
    app.chat.push(test_card);
    let mut read_card = ChatMessage::call_card(vec![CardLine {
        kind: CardLineKind::Success,
        text: "✓ read_file src/tui/view.rs → 239 lines".into(),
    }])
    .with_turn(12);
    read_card.call_number = Some(2);
    app.chat.push(read_card);
    app.panels.upsert(
        "tests",
        RenderSpec::Table {
            title: "Suites".into(),
            headers: vec!["suite".into(), "pass".into(), "time".into()],
            rows: vec![
                row(&["unit", "142", "1.2s"], None),
                row(&["integration", "38", "14.8s"], None),
                row(&["e2e", "15", "42.1s"], None),
            ],
        },
    );
    app.panels.upsert(
        "trace",
        RenderSpec::Waterfall {
            title: "Tool Trace".into(),
            spans: vec![
                TraceSpan {
                    label: "search".into(),
                    start_ms: 0.0,
                    duration_ms: 140.0,
                    status: Some("ok".into()),
                    detail: None,
                },
                TraceSpan {
                    label: "read_file".into(),
                    start_ms: 140.0,
                    duration_ms: 55.0,
                    status: Some("ok".into()),
                    detail: None,
                },
                TraceSpan {
                    label: "edit_file".into(),
                    start_ms: 195.0,
                    duration_ms: 90.0,
                    status: Some("ok".into()),
                    detail: None,
                },
                TraceSpan {
                    label: "/etc/shadow".into(),
                    start_ms: 285.0,
                    duration_ms: 25.0,
                    status: Some("denied".into()),
                    detail: None,
                },
                TraceSpan {
                    label: "cargo test".into(),
                    start_ms: 310.0,
                    duration_ms: 740.0,
                    status: Some("ok".into()),
                    detail: None,
                },
            ],
        },
    );
    app.panels.upsert(
        "throughput",
        RenderSpec::Sparkline {
            title: "req/s".into(),
            data: vec![4, 7, 6, 9, 12, 9, 14, 11, 16, 13, 18, 15, 12, 14, 17],
        },
    );
    app.panels.upsert(
        "kpis",
        RenderSpec::StatBoard {
            title: "Run KPIs".into(),
            stats: vec![
                StatItem {
                    label: "Pass".into(),
                    value: "99.4%".into(),
                    delta: Some("+0.8%".into()),
                    color: Some("success".into()),
                    spark: vec![4, 6, 7, 8, 9, 9],
                },
                StatItem {
                    label: "p99".into(),
                    value: "31ms".into(),
                    delta: Some("-9ms".into()),
                    color: Some("accent".into()),
                    spark: vec![9, 7, 6, 5, 4, 3],
                },
            ],
        },
    );
    app.turn = TurnState::Streaming;
    app.activity = 3;
    app.input.insert_str("looks good — ship it");
    app
}

/// Showcase of the `@voidmoon/cells`-inspired procedural Canvas compositor (Braille Eclipse +
/// routed agent/eBPF topology graph) alongside Diff and live Session Telemetry in the split dock.
fn cockpit_cells() -> App {
    let mut app = App::new(132, 34).with_model("claude-opus-4-8");
    app.stats = SessionStats {
        exchanges: 8,
        model_calls: 5,
        tool_calls: 9,
        denials: 1,
        input_tokens: 9_400,
        output_tokens: 1_120,
        cache_read_tokens: 6_200,
        cost_usd: 0.0089,
        context_used: 62,
        context_budget: 100,
        ..Default::default()
    };
    app.session_started = std::time::Instant::now() - std::time::Duration::from_secs(184);
    app.chat.push(ChatMessage::text(
        Role::User,
        "map the sandbox boundary and diff the patch",
    ));
    app.chat.push(ChatMessage::widget(RenderSpec::Canvas {
        title: "Sandbox Topology (cells::graph)".into(),
        cols: 74,
        rows: 9,
        seed: 7,
        time: 0.0,
        layers: vec![CanvasLayer {
            source: CanvasSource::Graph {
                nodes: vec![
                    GraphNode {
                        id: "agent".into(),
                        label: "bee-agent".into(),
                        x: 0.14,
                        y: 0.50,
                        status: Some("active".into()),
                    },
                    GraphNode {
                        id: "lsm".into(),
                        label: "eBPF-LSM".into(),
                        x: 0.48,
                        y: 0.50,
                        status: Some("info".into()),
                    },
                    GraphNode {
                        id: "repo".into(),
                        label: "src/tui".into(),
                        x: 0.84,
                        y: 0.20,
                        status: Some("ok".into()),
                    },
                    GraphNode {
                        id: "shadow".into(),
                        label: "/etc/shadow".into(),
                        x: 0.84,
                        y: 0.82,
                        status: Some("denied".into()),
                    },
                ],
                edges: vec![
                    GraphEdge {
                        from: "agent".into(),
                        to: "lsm".into(),
                        label: Some("syscall".into()),
                        color: Some("accent".into()),
                    },
                    GraphEdge {
                        from: "lsm".into(),
                        to: "repo".into(),
                        label: Some("ALLOW".into()),
                        color: Some("success".into()),
                    },
                    GraphEdge {
                        from: "lsm".into(),
                        to: "shadow".into(),
                        label: Some("EACCES".into()),
                        color: Some("error".into()),
                    },
                ],
            },
            alpha: 1.0,
        }],
        passes: vec![],
    }));
    app.chat.push(ChatMessage::widget(RenderSpec::Diff {
        title: "src/tui/view.rs".into(),
        lines: vec![
            DiffLine {
                kind: "hunk".into(),
                text: "@@ -44,6 +44,9 @@ pub fn view(app: &mut App, frame: &mut Frame)".into(),
            },
            DiffLine {
                kind: "context".into(),
                text: " let [header, chat, input, footer] = Layout::vertical([".into(),
            },
            DiffLine {
                kind: "del".into(),
                text: "     Constraint::Length(1),".into(),
            },
            DiffLine {
                kind: "add".into(),
                text: "     Constraint::Length(2), // Cockpit v2 rail".into(),
            },
            DiffLine {
                kind: "add".into(),
                text: "     render_hybrid_dock(app, frame, dock_area);".into(),
            },
        ],
    }));
    app.panels.upsert(
        "eclipse",
        RenderSpec::Canvas {
            title: "cells · eclipse (braille)".into(),
            cols: 42,
            rows: 13,
            seed: 7,
            time: 0.35,
            layers: vec![
                CanvasLayer {
                    source: CanvasSource::Noise {
                        scale: 0.14,
                        octaves: 3,
                        ink: Some("dim".into()),
                    },
                    alpha: 0.30,
                },
                CanvasLayer {
                    source: CanvasSource::Radial {
                        cx: 0.5,
                        cy: 0.5,
                        radius: 0.80,
                        ring: false,
                        eclipse: true,
                        ink: Some("info".into()),
                    },
                    alpha: 1.0,
                },
            ],
            passes: vec![
                CanvasPass::Levels {
                    contrast: 1.25,
                    gamma: 0.9,
                    cutoff: 0.08,
                },
                CanvasPass::Style {
                    mode: "braille".into(),
                    ramp: None,
                },
                CanvasPass::Edge {
                    threshold: 0.24,
                    ink: Some("accent".into()),
                },
            ],
        },
    );
    app.panels.upsert(
        "session",
        RenderSpec::Telemetry {
            title: "Live Telemetry".into(),
            metrics: vec![
                "turn".into(),
                "tokens".into(),
                "cost".into(),
                "context".into(),
                "denied".into(),
                "session_age".into(),
            ],
        },
    );
    app
}

/// Fuzzy Command Palette modal open over a live cockpit session (`Ctrl+K` / `:`).
fn palette_open() -> App {
    let mut app = session_wide();
    let mut pal = bee::tui::palette::PaletteState::open();
    pal.selected = 1;
    app.palette = Some(pal);
    app
}

/// Complete Cockpit v2 showcase: collapsed same-tool run (`read_file ×4`), inline `edit_file` diff
/// inside a turn card, `Pipeline` progress flow, `Tree` delegation hierarchy, and a pinned dock tab.
fn cockpit_complete() -> App {
    use bee::repl::presentation::{CardLine, CardLineKind};

    let mut app = App::new(132, 34).with_model("claude-opus-4-8");
    app.stats = SessionStats {
        exchanges: 14,
        model_calls: 9,
        tool_calls: 18,
        denials: 1,
        input_tokens: 18_200,
        output_tokens: 2_140,
        cache_read_tokens: 11_400,
        cost_usd: 0.0194,
        context_used: 78,
        context_budget: 100,
        ..Default::default()
    };
    app.session_started = std::time::Instant::now() - std::time::Duration::from_secs(415);
    app.chat.push(ChatMessage::text(
        Role::User,
        "audit the auth module, patch the bypass, and run the release pipeline",
    ));
    for i in 1..=4 {
        let mut c = ChatMessage::call_card(vec![CardLine {
            kind: CardLineKind::Success,
            text: format!("✓ #{i} read_file src/auth/mod{i}.rs → 48 lines"),
        }])
        .with_turn(14);
        c.call_number = Some(i);
        c.tool_name = Some("read_file".into());
        app.chat.push(c);
    }
    let mut edit = ChatMessage::call_card(vec![
        CardLine {
            kind: CardLineKind::Success,
            text: "✓ #5 edit_file src/auth/token.rs → +2 −1  0.1s".into(),
        },
        CardLine {
            kind: CardLineKind::DiffDel,
            text: "  - if token.starts_with(expected) {".into(),
        },
        CardLine {
            kind: CardLineKind::DiffAdd,
            text: "  + if constant_time_eq(token.as_bytes(), expected.as_bytes()) {".into(),
        },
    ])
    .with_turn(14);
    edit.call_number = Some(5);
    edit.tool_name = Some("edit_file".into());
    app.chat.push(edit);

    app.chat.push(ChatMessage::widget(RenderSpec::Pipeline {
        title: "Release Verification Pipeline".into(),
        stages: vec![
            PipelineStage {
                label: "fmt".into(),
                status: "done".into(),
                detail: Some("0.2s".into()),
            },
            PipelineStage {
                label: "clippy".into(),
                status: "done".into(),
                detail: Some("18s".into()),
            },
            PipelineStage {
                label: "tests".into(),
                status: "running".into(),
                detail: Some("778/780".into()),
            },
            PipelineStage {
                label: "deploy".into(),
                status: "pending".into(),
                detail: None,
            },
        ],
    }));

    app.panels.upsert(
        "tree",
        RenderSpec::Tree {
            title: "Delegation Tree".into(),
            nodes: vec![TreeNode {
                label: "lead-session".into(),
                status: Some("active".into()),
                detail: Some("turn 14".into()),
                children: vec![
                    TreeNode {
                        label: "recon-agent".into(),
                        status: Some("ok".into()),
                        detail: Some("340ms".into()),
                        children: vec![TreeNode {
                            label: "ast_grep".into(),
                            status: Some("ok".into()),
                            detail: Some("4 hits".into()),
                            children: vec![],
                        }],
                    },
                    TreeNode {
                        label: "sandbox-probe".into(),
                        status: Some("denied".into()),
                        detail: Some("EACCES".into()),
                        children: vec![],
                    },
                    TreeNode {
                        label: "patch-verifier".into(),
                        status: Some("running".into()),
                        detail: Some("cargo test".into()),
                        children: vec![],
                    },
                ],
            }],
        },
    );
    app.panels.upsert(
        "session",
        RenderSpec::Telemetry {
            title: "Live Telemetry".into(),
            metrics: vec![
                "turn".into(),
                "tokens".into(),
                "cost".into(),
                "context".into(),
                "denied".into(),
                "session_age".into(),
            ],
        },
    );
    let _ = app.panels.toggle_pin_at(1); // Pin `session` to slot 1 (`◆ 1:session`)
    app.panel_sel = 0;
    app.turn = TurnState::Streaming;
    app.activity = 2;
    app
}

/// The panel column being driven: focus on the panels, a collapsed table, the denial tail
/// selected, footer hints following the focus.
fn panel_focus() -> App {
    use bee::render_spec::LogLine;
    use bee::tui::app::Focus;

    let mut app = App::new(120, 32).with_model("claude-opus-4-8");
    app.chat.push(ChatMessage::text(
        Role::User,
        "run it under the strict policy",
    ));
    app.chat.push(ChatMessage::text(
        Role::Tool,
        "▸ bash(cargo test) [policy: strict]",
    ));
    app.panels.upsert(
        "tests",
        RenderSpec::Table {
            title: "Suites".into(),
            headers: vec!["suite".into(), "pass".into()],
            rows: vec![row(&["unit", "142"], None), row(&["e2e", "15"], None)],
        },
    );
    app.panels.upsert(
        "denials",
        RenderSpec::LogTail {
            title: "sandbox denials".into(),
            lines: vec![
                LogLine {
                    text: "policy strict loaded (22 rules)".into(),
                    level: Some("info".into()),
                },
                LogLine {
                    text: "exec /usr/bin/cc allowed".into(),
                    level: Some("debug".into()),
                },
                LogLine {
                    text: "connect 140.82.112.3:443 outside scope".into(),
                    level: Some("warn".into()),
                },
                LogLine {
                    text: "open /etc/shadow blocked".into(),
                    level: Some("error".into()),
                },
                LogLine {
                    text: "exec /usr/bin/curl blocked".into(),
                    level: Some("error".into()),
                },
            ],
            max_rows: Some(6),
        },
    );
    app.panels.upsert(
        "throughput",
        RenderSpec::Sparkline {
            title: "req/s".into(),
            data: vec![4, 7, 6, 9, 12, 9, 14, 11, 16, 13],
        },
    );
    app.panels.toggle_collapse_at(0); // the table folded out of the way
    app.focus = Focus::Panels;
    app.panel_sel = 1; // the denial tail selected
    app
}

/// The 80×24 floor: single pane, panels reachable only through the `p` overlay — shown open.
/// A busy turn driven through the real session events, so cards come from the call ledger the way
/// they do live: background jobs, a long `cd …;` shell command, a failure, and a compaction notice
/// landing mid-turn.
fn session_cards() -> App {
    use bee::tools::ToolResult;
    use bee::tui::app::update;
    use bee::tui::events::SessionEvent;
    use bee::tui::message::Message;
    use serde_json::json;

    let mut app = App::new(100, 30).with_model("claude-opus-5-5");
    let send = |app: &mut App, ev: SessionEvent| update(app, Message::Session(Box::new(ev)));
    let call = |app: &mut App, name: &str, args: serde_json::Value, result: ToolResult| {
        send(
            app,
            SessionEvent::ToolCall {
                name: name.into(),
                arguments: args,
            },
        );
        send(
            app,
            SessionEvent::ToolResult {
                result: Box::new(result),
                audit: Vec::new(),
            },
        );
    };
    let receipt = |body: &str| {
        let mut r = ToolResult::ok(format!(
            "[Bee receipt: sha256:578a003548a6d9b830; records tool output, not verification]\n{body}"
        ));
        r.receipt_id = Some("sha256:578a003548a6d9b830".into());
        r
    };
    update(&mut app, Message::ExchangeStarted);
    app.chat.push(ChatMessage::text(
        Role::User,
        "kill the redundant job and find what triggers each",
    ));
    call(
        &mut app,
        "job_kill",
        json!({"id": "job-613405-13"}),
        receipt("killed job-613405-13"),
    );
    call(
        &mut app,
        "bash",
        json!({"command": "grep -nE \"^\\[|sandbox|host|policy\" ~/.config/bee/config.toml | head -15; cd /home/jg/git/bee-fb"}),
        {
            let mut r = ToolResult::ok("[exit code: 0]");
            r.exit_code = Some(0);
            r
        },
    );
    call(
        &mut app,
        "job_read",
        json!({"id": "job-613405-13", "tail": 40}),
        receipt("state: killed\nlast: test result: ok"),
    );
    call(
        &mut app,
        "bash",
        json!({"command": "cd /home/jg/git/bee-fb; sed -n 215,240p src/script/mod.rs; grep -n \"BTreeMap\\|pub fn\" src/script/mod.rs"}),
        {
            let mut r = ToolResult::ok("215: pub fn run(\n[exit code: 0]");
            r.exit_code = Some(0);
            r
        },
    );
    call(
        &mut app,
        "read_file",
        json!({"path": "src/script/mod.rs", "offset": 200, "limit": 60}),
        ToolResult::ok("a\nb\nc"),
    );
    send(
        &mut app,
        SessionEvent::Info(
            "context: summarized turns 95–96 (154.7k → 153.2k tokens of 179.6k)".into(),
        ),
    );
    let mut failed = ToolResult::error("---\n0\n[exit code: 1]");
    failed.exit_code = Some(1);
    call(
        &mut app,
        "bash",
        json!({"command": "cd /home/jg/git/bee-fb; export CARGO_TARGET_DIR=/home/jg/git/bee/target; timeout 600 cargo test -p bee script::"}),
        failed,
    );
    app
}

fn session_narrow() -> App {
    let mut app = App::new(80, 24).with_model("claude-opus-4-8");
    app.chat
        .push(ChatMessage::text(Role::User, "watch the deploy"));
    app.chat.push(ChatMessage::text(
        Role::Tool,
        "▸ deploy(production-us-east-1)",
    ));
    app.panels.upsert(
        "deploy",
        RenderSpec::Gauge {
            title: "rollout".into(),
            value: 0.73,
            label: Some("73% (58/80 pods)".into()),
            color: None,
        },
    );
    app.panels_visible = true;
    app
}

fn help_open() -> App {
    let mut app = App::new(100, 28).with_model("claude-opus-4-8");
    app.chat.push(ChatMessage::text(Role::User, "hello"));
    app.help_open = true;
    app
}

fn takeover() -> App {
    let mut app = App::new(100, 28).with_model("claude-opus-4-8");
    app.chat
        .push(ChatMessage::text(Role::User, "show the bars"));
    app.show_overlay(
        RenderSpec::BarChart {
            title: "Quarterly Revenue".into(),
            bars: vec![
                Bar {
                    label: "Q1".into(),
                    value: 120,
                },
                Bar {
                    label: "Q2".into(),
                    value: 185,
                },
                Bar {
                    label: "Q3".into(),
                    value: 95,
                },
                Bar {
                    label: "Q4".into(),
                    value: 210,
                },
            ],
            x_label: None,
            y_label: None,
            color: None,
        },
        Some(30_000),
        std::time::Instant::now(),
    );
    app
}

fn pts(ys: &[f64]) -> Vec<Point> {
    ys.iter()
        .enumerate()
        .map(|(i, &y)| Point { x: i as f64, y })
        .collect()
}

fn row(cells: &[&str], color: Option<&str>) -> Row {
    Row {
        cells: cells.iter().map(|c| (*c).into()).collect(),
        color: color.map(Into::into),
    }
}

/// One clean frame of the settled UI. Screens render as a **motionless** session (FR-006c): with
/// animations off nothing registers, so the first frame *is* the frame an operator reads. Looping a
/// live-effects session to completion instead hands back the transition's final processed frame —
/// fade washes and fade-from-black backgrounds included — which is a picture of the animation, not
/// of the UI.
fn render_settled(app: &mut App, cols: u16, rows: u16) -> Result<Buffer> {
    app.visual = bee::config::VisualConfig {
        animations: false,
        ..app.visual
    };
    let mut term = Terminal::new(TestBackend::new(cols, rows))?;
    app.dt = Duration::from_millis(16);
    term.draw(|f| view::view(app, f))?;
    Ok(term.backend().buffer().clone())
}

pub fn run(theme_name: &str, out_dir: Option<&Path>) -> Result<()> {
    // One theme per process (`init_theme` is once): pick it up front. Default is the truecolor
    // mocha so exports show what a modern terminal shows; pass `--theme honeycomb` for the
    // basic-ANSI floor.
    let theme = themes::builtin(theme_name)
        .ok_or_else(|| anyhow::anyhow!("unknown theme {theme_name:?}"))?;
    theme::init_theme(theme);

    let dir = out_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xtask/screens"));
    std::fs::create_dir_all(&dir)?;
    for screen in SCREENS {
        let mut app = (screen.build)();
        let buf = render_settled(&mut app, screen.cols, screen.rows)?;
        let svg = buffer_to_svg(&buf, screen.name);
        let path = dir.join(format!("{}.svg", screen.name));
        std::fs::write(&path, &svg)?;
        println!("wrote {}", path.display());
    }
    Ok(())
}
