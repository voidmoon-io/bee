//! `cargo xtask viz-reel` — drive the real `bee` TUI (`App` + `update` + `view` + `tachyonfx`)
//! through a deterministic, multi-beat storyboard and dump the resulting frames in a compact
//! binary format (`BEER`) for `xtask/scripts/render_reel.py` to rasterize into an embeddable
//! animated GIF.
//!
//! Every frame comes from bee's own `tui::view::view()` and `viz` pipeline — real 24×24 half-block
//! mascot animation, real compact tool cards, real eBPF-LSM `⚠ DENIED` audit alerts and consent
//! modal, real model-owned right-hand panels with `tachyonfx` transitions, real milestone plan
//! verification, real streaming markdown, and a full-screen takeover overlay.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bee::config::{VisualConfig, VisualLevel};
use bee::plan::{MilestoneCompleted, Plan, PlanEvent};
use bee::render_spec::{
    Bar, EffectDirection, EffectSpec, LogLine, PanelOp, Point, RenderSpec, Row, Series,
};
use bee::status::{StatusState, StatusUpdate};
use bee::tools::ToolResult;
use bee::tui::app::{update, App, ConsentModal};
use bee::tui::chat::{ChatMessage, Role};
use bee::tui::effects::Chrome;
use bee::tui::events::SessionEvent;
use bee::tui::message::Message;
use bee::tui::view;
use bee::viz::{theme, themes};
use bee_core::AuditEvent;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;
use serde_json::json;

const COLS: u16 = 120;
const ROWS: u16 = 32;
const FPS: u16 = 15;
const FRAME_MS: u64 = 67; // ~15 fps

struct ReelRecorder {
    term: Terminal<TestBackend>,
    out: BufWriter<File>,
    frame_count: u32,
    beat_label: String,
    clock: Instant,
}

impl ReelRecorder {
    fn new(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file =
            File::create(path).with_context(|| format!("failed to create {}", path.display()))?;
        let mut out = BufWriter::new(file);
        // Header: magic "BEER", version u8=1, cols u16, rows u16, fps u16
        out.write_all(b"BEER")?;
        out.write_all(&[1u8])?;
        out.write_all(&COLS.to_le_bytes())?;
        out.write_all(&ROWS.to_le_bytes())?;
        out.write_all(&FPS.to_le_bytes())?;
        let term = Terminal::new(TestBackend::new(COLS, ROWS))?;
        Ok(Self {
            term,
            out,
            frame_count: 0,
            beat_label: String::new(),
            clock: Instant::now(),
        })
    }

    fn set_beat(&mut self, label: impl Into<String>) {
        self.beat_label = label.into();
    }

    fn capture(&mut self, app: &mut App, steps: usize) -> Result<()> {
        let dt = Duration::from_millis(FRAME_MS);
        for _ in 0..steps {
            self.clock += dt;
            app.dt = dt;
            app.advance_overlay(self.clock);
            // Advance mascot clock smoothly whenever it is visible and not obscured by a modal.
            if app.consent.is_none() && app.overlay.is_none() {
                app.mascot_elapsed += dt;
            }
            self.term.draw(|f| view::view(app, f))?;
            let buf = self.term.backend().buffer().clone();
            self.write_frame(&buf)?;
            self.frame_count += 1;
        }
        Ok(())
    }

    fn write_frame(&mut self, buf: &Buffer) -> Result<()> {
        // Frame tag: 0x01
        self.out.write_all(&[1u8])?;
        let label_bytes = self.beat_label.as_bytes();
        self.out
            .write_all(&(label_bytes.len() as u16).to_le_bytes())?;
        self.out.write_all(label_bytes)?;

        for y in 0..ROWS {
            for x in 0..COLS {
                let cell = &buf[(x, y)];
                let reversed = cell.modifier.contains(Modifier::REVERSED);
                let (fg_c, bg_c) = if reversed {
                    (
                        if cell.bg == Color::Reset {
                            Color::Rgb(0x1e, 0x1e, 0x2e)
                        } else {
                            cell.bg
                        },
                        if cell.fg == Color::Reset {
                            Color::Rgb(0xcd, 0xd6, 0xf4)
                        } else {
                            cell.fg
                        },
                    )
                } else {
                    (cell.fg, cell.bg)
                };

                let (fg_set, fg_rgb) = color_to_rgb(fg_c);
                let (bg_set, bg_rgb) = color_to_rgb(bg_c);
                let mut flags = 0u8;
                if fg_set {
                    flags |= 1 << 0;
                }
                if bg_set {
                    flags |= 1 << 1;
                }
                if cell.modifier.contains(Modifier::BOLD) {
                    flags |= 1 << 2;
                }
                if cell.modifier.contains(Modifier::DIM) {
                    flags |= 1 << 3;
                }
                if cell.modifier.contains(Modifier::ITALIC) {
                    flags |= 1 << 4;
                }
                if cell.modifier.contains(Modifier::UNDERLINED) {
                    flags |= 1 << 5;
                }

                let sym = cell.symbol().as_bytes();
                let sym_len = sym.len().min(255) as u8;

                self.out.write_all(&[
                    flags, fg_rgb[0], fg_rgb[1], fg_rgb[2], bg_rgb[0], bg_rgb[1], bg_rgb[2],
                    sym_len,
                ])?;
                self.out.write_all(&sym[..sym_len as usize])?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<u32> {
        // End-of-stream tag: 0x00
        self.out.write_all(&[0u8])?;
        self.out.flush()?;
        Ok(self.frame_count)
    }
}

fn color_to_rgb(c: Color) -> (bool, [u8; 3]) {
    match c {
        Color::Reset => (false, [0, 0, 0]),
        Color::Rgb(r, g, b) => (true, [r, g, b]),
        Color::Black => (true, [0x11, 0x11, 0x1b]),
        Color::Red => (true, [0xf3, 0x8b, 0xa8]),
        Color::Green => (true, [0xa6, 0xe3, 0xa1]),
        Color::Yellow => (true, [0xf9, 0xe2, 0xaf]),
        Color::Blue => (true, [0x89, 0xb4, 0xfa]),
        Color::Magenta => (true, [0xcb, 0xa6, 0xf7]),
        Color::Cyan => (true, [0x94, 0xe2, 0xd5]),
        Color::Gray => (true, [0xba, 0xc2, 0xde]),
        Color::DarkGray => (true, [0x6c, 0x70, 0x86]),
        Color::LightRed => (true, [0xf3, 0x8b, 0xa8]),
        Color::LightGreen => (true, [0xa6, 0xe3, 0xa1]),
        Color::LightYellow => (true, [0xf9, 0xe2, 0xaf]),
        Color::LightBlue => (true, [0x89, 0xb4, 0xfa]),
        Color::LightMagenta => (true, [0xf5, 0xc2, 0xe7]),
        Color::LightCyan => (true, [0x89, 0xdc, 0xeb]),
        Color::White => (true, [0xcd, 0xd6, 0xf4]),
        Color::Indexed(idx) => (true, ansi256_to_rgb(idx)),
    }
}

fn ansi256_to_rgb(idx: u8) -> [u8; 3] {
    match idx {
        0 => [0x11, 0x11, 0x1b],
        1 => [0xf3, 0x8b, 0xa8],
        2 => [0xa6, 0xe3, 0xa1],
        3 => [0xf9, 0xe2, 0xaf],
        4 => [0x89, 0xb4, 0xfa],
        5 => [0xcb, 0xa6, 0xf7],
        6 => [0x94, 0xe2, 0xd5],
        7 => [0xba, 0xc2, 0xde],
        8 => [0x6c, 0x70, 0x86],
        9 => [0xf3, 0x8b, 0xa8],
        10 => [0xa6, 0xe3, 0xa1],
        11 => [0xf9, 0xe2, 0xaf],
        12 => [0x89, 0xb4, 0xfa],
        13 => [0xf5, 0xc2, 0xe7],
        14 => [0x89, 0xdc, 0xeb],
        15 => [0xcd, 0xd6, 0xf4],
        16..=231 => {
            let n = idx - 16;
            let r = n / 36;
            let g = (n % 36) / 6;
            let b = n % 6;
            let cv = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            [cv(r), cv(g), cv(b)]
        }
        232..=255 => {
            let v = 8 + (idx - 232) * 10;
            [v, v, v]
        }
    }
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

fn audit_denied(op: &str, target: &str, access: Option<&str>) -> AuditEvent {
    AuditEvent {
        ts: "2026-12-09T12:00:00Z".into(),
        scope_id: Some("bee-repl-4201".into()),
        cgroup_id: 8192,
        executor_cgroup_id: Some(8193),
        pid: Some(4210),
        tgid: Some(4210),
        op: op.into(),
        decision: "denied".into(),
        errno: 13,
        target: target.into(),
        access: access.map(Into::into),
    }
}

pub fn run(theme_name: &str, out_dir: Option<&Path>, gif_path: Option<&Path>) -> Result<()> {
    let chosen = themes::builtin(theme_name)
        .ok_or_else(|| anyhow::anyhow!("unknown theme {theme_name:?}"))?;
    theme::init_theme(chosen);

    let dir = out_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xtask/reel"));
    std::fs::create_dir_all(&dir)?;
    let frames_path = dir.join("frames.bin");

    let mut rec = ReelRecorder::new(&frames_path)?;

    let mut app = App::new(COLS, ROWS).with_model("claude-opus-4-8");
    app.visual = VisualConfig {
        animations: true,
        level: VisualLevel::Takeover,
        ..VisualConfig::default()
    };

    // ── Beat 1: Welcome + Mascot Greeting + Prompt Typing ───────────────────────────────────────
    rec.set_beat("1/5  Interactive TUI · Kernel-Enforced Sandbox");
    app.chat.push(ChatMessage::mascot());
    app.chat.push(ChatMessage::text(
        Role::System,
        "bee repl — policy: cargo-test.toml (eBPF-LSM enforce) · snapshots: on · ? help",
    ));
    app.chrome_cues.push(Chrome::Header);
    app.chrome_cues.push(Chrome::Footer);
    // Let the opening fade + mascot flutter & wink play cleanly (~1.4s = 21 frames)
    rec.capture(&mut app, 21)?;

    // Type prompt smoothly into the input box
    let prompt = "audit auth/session.rs, run the test suite, and chart latency";
    for chunk in prompt.as_bytes().chunks(3) {
        let s = std::str::from_utf8(chunk).unwrap();
        app.input.insert_str(s);
        rec.capture(&mut app, 1)?;
    }
    rec.capture(&mut app, 5)?;

    // Submit prompt
    app.input.clear();
    app.chat.push(ChatMessage::text(Role::User, prompt));
    app.scroll = 0;
    app.follow_tail = true;
    update(&mut app, Message::session(SessionEvent::TurnStarted));
    app.activity += 1;
    rec.capture(&mut app, 6)?;

    // ── Beat 2: Milestone Plan + Scoped Tools + Kernel eBPF-LSM Denial & Consent ────────────────
    rec.set_beat("2/5  Deny-by-Default eBPF-LSM · Operator Consent");
    let mut plan = Plan::default();
    let _ = plan.add(
        "m1",
        "Audit session token handling",
        "verify_token checked on every path",
        Some("cargo test auth"),
    );
    let _ = plan.add(
        "m2",
        "Verify suite & chart latency",
        "all workspace tests green",
        Some("cargo test --workspace"),
    );
    let _ = plan.start("m1");
    update(
        &mut app,
        Message::session(SessionEvent::PlanUpdate(PlanEvent {
            plan: plan.clone(),
            milestone_completed: None,
        })),
    );
    update(
        &mut app,
        Message::session(SessionEvent::Status(StatusUpdate::agent(
            StatusState::Working,
            "scanning auth/session.rs",
        ))),
    );
    app.activity += 1;
    rec.capture(&mut app, 6)?;

    // Tool 1: ast_grep (allowed inside scope)
    update(
        &mut app,
        Message::session(SessionEvent::ToolCall {
            name: "ast_grep".into(),
            arguments: json!({"pattern": "verify_token($TOK)", "path": "src/auth/"}),
        }),
    );
    app.activity += 1;
    rec.capture(&mut app, 8)?;
    update(
        &mut app,
        Message::session(SessionEvent::ToolResult {
            result: Box::new(ToolResult::ok(
                "src/auth/session.rs:84: verify_token(&req.bearer)?\n1 match",
            )),
            audit: vec![],
        }),
    );
    app.activity += 1;
    rec.capture(&mut app, 7)?;

    // Tool 2: attempted out-of-scope file read — kernel LSM denies it fail-closed!
    update(
        &mut app,
        Message::session(SessionEvent::ToolCall {
            name: "read_file".into(),
            arguments: json!({"path": "/etc/shadow"}),
        }),
    );
    app.activity += 1;
    rec.capture(&mut app, 7)?;
    update(
        &mut app,
        Message::session(SessionEvent::ToolResult {
            result: Box::new(ToolResult::error(
                "EACCES: permission denied by eBPF-LSM policy",
            )),
            audit: vec![audit_denied("file_open", "/etc/shadow", Some("read"))],
        }),
    );
    app.activity += 1;
    rec.capture(&mut app, 14)?;

    // Operator Consent Modal: policy escalation request (explicitly bounded, operator decides)
    app.consent = Some(ConsentModal {
        lines: vec![
            "Policy escalation requested by tool `read_file`:".into(),
            "  + fs.read  /etc/ssl/certs/ca-bundle.crt  (within ceiling)".into(),
            "  denied:    /etc/shadow  (outside ceiling — never grantable)".into(),
            "".into(),
            "Scope lease: current turn only · kernel policy reloads atomically".into(),
        ],
    });
    rec.capture(&mut app, 22)?;
    // Operator denies / dismisses modal
    app.consent = None;
    update(
        &mut app,
        Message::session(SessionEvent::Info(
            "consent denied — continuing inside existing scope".into(),
        )),
    );
    rec.capture(&mut app, 6)?;

    // ── Beat 3: Scoped Tests + Live Model-Owned Side Panels (tachyonfx) ─────────────────────────
    rec.set_beat("3/5  Model-Owned Live Panels · Verified Milestones");
    let _ = plan.complete_verified("m1", "cargo test auth".into(), 0, Some(0.04));
    let _ = plan.start("m2");
    update(
        &mut app,
        Message::session(SessionEvent::PlanUpdate(PlanEvent {
            plan: plan.clone(),
            milestone_completed: Some(MilestoneCompleted {
                id: "m1".into(),
                title: "Audit session token handling".into(),
                verified: true,
            }),
        })),
    );
    app.activity += 1;
    rec.capture(&mut app, 10)?;

    // Run cargo test inside sandbox
    update(
        &mut app,
        Message::session(SessionEvent::ToolCall {
            name: "bash".into(),
            arguments: json!({"command": "cargo test --workspace"}),
        }),
    );
    update(
        &mut app,
        Message::session(SessionEvent::Status(StatusUpdate::agent(
            StatusState::Working,
            "running cargo test",
        ))),
    );
    app.activity += 1;
    rec.capture(&mut app, 9)?;
    update(
        &mut app,
        Message::session(SessionEvent::ToolResult {
            result: Box::new(ToolResult::ok("363 passed; 0 failed; 0 ignored (4.2s)")),
            audit: vec![],
        }),
    );
    app.activity += 1;
    rec.capture(&mut app, 6)?;

    // Model populates live right-hand side panels via Python render_to()
    update(
        &mut app,
        Message::session(SessionEvent::PanelOp(PanelOp::Upsert {
            id: "suites".into(),
            spec: RenderSpec::Table {
                title: "Test Suites".into(),
                headers: vec!["suite".into(), "pass".into(), "time".into()],
                rows: vec![
                    row(&["unit", "248", "1.1s"], Some("success")),
                    row(&["integration", "94", "2.4s"], Some("success")),
                    row(&["sandbox-lsm", "21", "0.7s"], Some("info")),
                ],
            },
            ttl_ms: None,
            effect: Some(EffectSpec::DissolveIn { ms: 320 }),
        })),
    );
    rec.capture(&mut app, 9)?;

    update(
        &mut app,
        Message::session(SessionEvent::PanelOp(PanelOp::Upsert {
            id: "throughput".into(),
            spec: RenderSpec::Sparkline {
                title: "req/s (live)".into(),
                data: vec![
                    4, 6, 5, 8, 7, 10, 9, 12, 11, 13, 12, 15, 14, 16, 15, 17, 16, 18, 17, 19, 18,
                    20, 17, 19, 21, 18, 22, 20, 23, 21, 24, 22, 25, 23, 26, 24,
                ],
            },
            ttl_ms: None,
            effect: Some(EffectSpec::SlideIn {
                direction: EffectDirection::Left,
                ms: 320,
            }),
        })),
    );
    rec.capture(&mut app, 8)?;

    update(
        &mut app,
        Message::session(SessionEvent::PanelOp(PanelOp::Upsert {
            id: "audit".into(),
            spec: RenderSpec::LogTail {
                title: "eBPF-LSM Audit".into(),
                lines: vec![
                    LogLine {
                        text: "policy cargo-test loaded (18 rules)".into(),
                        level: Some("info".into()),
                    },
                    LogLine {
                        text: "exec /usr/bin/cargo allowed".into(),
                        level: Some("debug".into()),
                    },
                    LogLine {
                        text: "open /etc/shadow DENIED (EACCES)".into(),
                        level: Some("error".into()),
                    },
                    LogLine {
                        text: "shadow snapshot turn-1 saved".into(),
                        level: Some("info".into()),
                    },
                ],
                max_rows: Some(5),
            },
            ttl_ms: None,
            effect: Some(EffectSpec::SweepIn {
                direction: EffectDirection::Top,
                ms: 300,
            }),
        })),
    );
    rec.capture(&mut app, 12)?;

    // In-place live panel update on sparkline!
    update(
        &mut app,
        Message::session(SessionEvent::PanelOp(PanelOp::Upsert {
            id: "throughput".into(),
            spec: RenderSpec::Sparkline {
                title: "req/s (live)".into(),
                data: vec![
                    6, 5, 8, 7, 10, 9, 12, 11, 13, 12, 15, 14, 16, 15, 17, 16, 18, 17, 19, 18, 20,
                    17, 19, 21, 18, 22, 20, 23, 21, 24, 22, 25, 23, 27, 25, 29,
                ],
            },
            ttl_ms: None,
            effect: None,
        })),
    );
    rec.capture(&mut app, 6)?;

    // ── Beat 4: Streaming Markdown + Inline Chart + Full-Screen Takeover ────────────────────────
    rec.set_beat("4/5  Streaming Markdown · Inline Charts · Takeover");
    update(
        &mut app,
        Message::session(SessionEvent::Status(StatusUpdate::agent(
            StatusState::Info,
            "charting latency",
        ))),
    );
    let chunks = [
        "All **363 tests pass** inside the kernel scope.\n\n",
        "- `src/auth/session.rs`: token checks verified; no unchecked bypasses\n",
        "- Out-of-scope `/etc/shadow` read **blocked by eBPF-LSM** (`EACCES`)\n",
        "- Latency holds steady (`p50 = 8ms`, `p99 = 31ms`)\n",
    ];
    for c in chunks {
        update(
            &mut app,
            Message::session(SessionEvent::AssistantDelta(c.into())),
        );
        app.activity += 1;
        rec.capture(&mut app, 4)?;
    }
    update(&mut app, Message::session(SessionEvent::AssistantEnd));
    rec.capture(&mut app, 4)?;

    // Inline chart widget in chat stream
    update(
        &mut app,
        Message::session(SessionEvent::RenderWidget {
            spec: RenderSpec::LineChart {
                title: "Latency (ms)".into(),
                series: vec![
                    Series {
                        label: "p50".into(),
                        points: pts(&[5.0, 8.0, 6.0, 11.0, 7.0, 9.0, 8.0, 7.0]),
                    },
                    Series {
                        label: "p99".into(),
                        points: pts(&[24.0, 39.0, 29.0, 52.0, 34.0, 32.0, 36.0, 31.0]),
                    },
                ],
            },
            effect: Some(EffectSpec::FadeIn { ms: 260 }),
        }),
    );
    rec.capture(&mut app, 14)?;

    // Brief full-screen takeover overlay showcasing model-owned canvas (virtual clock drives fade-in -> Showing -> fade-out!)
    app.show_overlay(
        RenderSpec::BarChart {
            title: "Suite Throughput (tests / sec · full-screen takeover)".into(),
            bars: vec![
                Bar {
                    label: "core".into(),
                    value: 225,
                },
                Bar {
                    label: "userspace".into(),
                    value: 164,
                },
                Bar {
                    label: "harness".into(),
                    value: 288,
                },
                Bar {
                    label: "intercept".into(),
                    value: 192,
                },
                Bar {
                    label: "tui".into(),
                    value: 241,
                },
            ],
            x_label: Some("Crate".into()),
            y_label: Some("tests/s".into()),
            color: Some("accent".into()),
        },
        Some(1_600),
        rec.clock,
    );
    // 1600ms TTL + 300ms fade-out = ~29 frames; advance 32 frames so fade-in, clean Showing hold, and fade-out all complete!
    rec.capture(&mut app, 32)?;

    // ── Beat 5: Verified Completion + Settled Hero Frame ────────────────────────────────────────
    rec.set_beat("5/5  Milestones Verified · Staged /diff & /undo Ready");
    let _ = plan.complete_verified("m2", "cargo test --workspace".into(), 0, Some(0.09));
    update(
        &mut app,
        Message::session(SessionEvent::PlanUpdate(PlanEvent {
            plan: plan.clone(),
            milestone_completed: Some(MilestoneCompleted {
                id: "m2".into(),
                title: "Verify suite & chart latency".into(),
                verified: true,
            }),
        })),
    );
    update(&mut app, Message::session(SessionEvent::TurnDone));
    app.input.insert_str("/diff");
    rec.capture(&mut app, 28)?;

    let total = rec.finish()?;
    println!(
        "wrote {} frames ({COLS}x{ROWS} @ {FPS}fps) to {}",
        total,
        frames_path.display()
    );

    if let Some(gif) = gif_path {
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/render_reel.py");
        let status = Command::new("python3")
            .arg(&script)
            .arg("--input")
            .arg(&frames_path)
            .arg("--output")
            .arg(gif)
            .status()
            .with_context(|| format!("failed to run {}", script.display()))?;
        if !status.success() {
            bail!("render_reel.py failed with {status}");
        }
    }

    Ok(())
}
