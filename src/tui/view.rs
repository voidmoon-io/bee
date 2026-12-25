//! `view(&App, &mut Frame)` — the full-screen layout (008-grid-tui, US1 T016 + the `?` help overlay
//! T016a; the too-small message from US3 T034 is handled here too).
//!
//! Header · chat (scrollable) · input · footer hint bar. Regions are in fixed positions (FR-007). All
//! color comes from the theme bridge, so `NO_COLOR` degrades to monochrome (FR-014). Panels (US2)
//! render into a right-hand column added in T028.

use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Layout, Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use ratatui::Frame;

use super::app::{App, Focus, LayoutMode, TurnState};
use super::chat::{Body, Role};
use super::effects::{self, ChatCue, Chrome, UiCue};
use super::panels::{self, PanelArea};
use super::scrollbox::{split_gutter, GUTTER as CHAT_GUTTER};
use super::selection::{
    extract_row_slice, highlight_selection_in_buffer, render_line_to_buffer, ChatSelection,
    ChatViewport,
};
use super::theme_bridge::{
    badge_style, dim_style, keycap_style, pill_style, role_style, role_style_bold,
    subtle_border_style, surface_bg, surface_style,
};
use crate::render_spec::{EffectSpec, RenderSpec};
use crate::viz::glyph;
use crate::viz::theme::Role as ThemeRole;

/// Draw the whole UI for the current model state.
///
/// Takes `&mut App` because the frame is where the effects pipeline lives (009 FR-001): panel
/// transitions can only be registered once the layout has assigned each panel a `Rect`, and the
/// effects pass mutates the buffer after every widget has drawn into it.
pub fn view(app: &mut App, frame: &mut Frame<'_>) {
    let area = frame.area();
    app.regions = Default::default();

    if app.layout_mode == LayoutMode::TooSmall {
        app.mascot_visible = false;
        app.dock_hits.clear();
        app.comb_hits.clear();
        too_small(frame, area);
        return;
    }
    app.dock_hits.clear();
    app.comb_hits.clear();

    // status rail (identity + telemetry, 2 rows) · chat (fill) · input (grows with its text,
    // bordered) · footer (1). The rail is fixed-height so the chat pane does not shift when a
    // token count gains a digit; the region order is the same at every size and in every mode.
    let [header, chat, input, footer] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(1),
        Constraint::Length(input_height(app, area.width, area.height)),
        Constraint::Length(1),
    ])
    .areas(area);

    app.regions.input = input;
    let [identity, telemetry] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(header);
    render_header(app, frame, identity);
    render_status_rail(app, frame, telemetry);
    if app.pointer_enabled() {
        if let Some(review) = app.review.as_mut() {
            app.mascot_visible = false;
            let body = Rect::new(chat.x, chat.y, chat.width, area.bottom() - chat.y);
            #[cfg(all(feature = "ghostty", target_os = "linux"))]
            let body = if review.tests && !review.fullscreen && body.height >= 9 {
                let [top, output] = Layout::vertical([
                    Constraint::Min(5),
                    Constraint::Length(
                        app.ui_prefs
                            .output_height
                            .unwrap_or(body.height / 3)
                            .clamp(4, body.height - 5),
                    ),
                ])
                .areas(body);
                app.regions.output = output;
                app.output.render(frame, output, false);
                top
            } else {
                body
            };
            review.draw(frame, body);
            return;
        }
    }
    // In TwoPane with live panels, split a right-hand panel column off the chat area (FR-012); with
    // no panels (US1) chat keeps the full width, so the US1 layout is untouched.
    let mut dock_strip: Option<Rect> = None;
    if app.layout_mode == LayoutMode::TwoPane && !app.panels.is_empty() {
        let panel_w = dock_width(app, chat.width);
        let [chat_area, panel_area] =
            Layout::horizontal([Constraint::Min(20), Constraint::Length(panel_w)]).areas(chat);
        render_chat(app, frame, chat_area);
        app.regions.dock = panel_area;
        render_panels(app, frame, panel_area);
        dock_strip = Some(Rect::new(panel_area.x, panel_area.y, panel_area.width, 1));
        // The column's first appearance is a *layout* change — the chat pane giving up width — so it
        // gets its own arrival, distinct from the entrance of the panel inside it (FR-026).
        if !app.column_shown {
            app.column_shown = true;
            effects::column_appear(&mut app.effects, panel_area, app.visual);
        }
    } else {
        render_chat(app, frame, chat);
        // Once the column is gone the next one arrives fresh, rather than sliding in silently.
        app.column_shown = false;
    }
    // The takeover covers the chat area and nothing else — the header stays readable and the input
    // line stays live, so the operator can keep typing and submitting throughout (FR-014).
    if app.overlay.is_some() {
        render_takeover(app, frame, chat);
    }
    render_input(app, frame, input);
    render_footer(app, frame, footer);

    // Chrome cues, now that the layout has assigned every region (US5, FR-026). Drained here rather
    // than queued forever: a cue describes a moment, and a moment that has passed is not owed.
    play_chrome(app, header, chat, footer);

    // Single-pane layouts have no side dock, so `p` opens a bottom sheet anchored directly above
    // the input box (never covering the input line, header, or footer).
    let sheet_rect = if app.overlay_open() {
        render_panel_overlay(app, frame, chat)
    } else {
        None
    };
    if dock_strip.is_none() {
        if let Some(sheet) = sheet_rect {
            app.regions.dock = sheet;
            let inner_y = sheet.y.saturating_add(1);
            if inner_y < sheet.bottom() && sheet.width > 2 {
                dock_strip = Some(Rect::new(sheet.x + 1, inner_y, sheet.width - 2, 1));
            }
        }
    }

    let mut modal_rect: Option<Rect> = None;
    if app.help_open {
        modal_rect = Some(render_help(frame, area));
    }
    if let Some(pal) = &app.palette {
        modal_rect = Some(super::palette::render(frame, area, pal));
    }
    if let Some(modal) = &app.question {
        if let Some(r) = super::question::render(frame, area, modal) {
            modal_rect = Some(r);
        }
    }
    if let Some(modal) = &mut app.consent {
        modal_rect = Some(render_consent(frame, area, modal));
    }
    if let Some(popup) = modal_rect {
        effects::dim_backdrop(frame.buffer_mut(), area, popup);
    }

    play_ui_cues(app, telemetry, input, dock_strip, modal_rect, sheet_rect);

    // Effects transform cells that are already drawn (FR-001), so this is the last thing the frame
    // does: every widget above has painted, and ratatui flushes as soon as we return.
    app.effects.process(app.dt, frame.buffer_mut(), area);
}

/// Drain one-shot harness UI cues against the exact regions this frame laid out.
fn play_ui_cues(
    app: &mut App,
    telemetry: Rect,
    input: Rect,
    dock_strip: Option<Rect>,
    modal_rect: Option<Rect>,
    sheet_rect: Option<Rect>,
) {
    if app.ui_cues.is_empty() {
        return;
    }
    let visual = app.visual;
    for cue in std::mem::take(&mut app.ui_cues) {
        match cue {
            UiCue::FocusInput => {
                effects::focus_border_sheen(&mut app.effects, input, visual);
            }
            UiCue::FocusDock => {
                if let Some(strip) = dock_strip {
                    effects::focus_strip_sheen(&mut app.effects, strip, visual);
                }
            }
            UiCue::TurnSettle => {
                effects::turn_settle(&mut app.effects, telemetry, visual);
            }
            UiCue::ModalOpen => {
                if let Some(popup) = modal_rect {
                    effects::modal_enter(&mut app.effects, popup, visual);
                }
            }
            UiCue::SheetOpen => {
                if let Some(sheet) = sheet_rect {
                    effects::sheet_enter(&mut app.effects, sheet, visual);
                }
            }
        }
    }
}

/// Play the chrome cues the model queued, against the regions this frame laid out (US5, FR-026).
///
/// Every one registers unkeyed with `Origin::Chrome`, so the agent can neither trigger nor cancel
/// bee's own UI — but the motion switch silences all of it, because that axis belongs to the
/// operator (FR-006b/FR-006d).
fn play_chrome(app: &mut App, header: Rect, chat: Rect, footer: Rect) {
    if app.chrome_cues.is_empty() {
        return;
    }
    let visual = app.visual;
    for cue in std::mem::take(&mut app.chrome_cues) {
        let area = match cue {
            Chrome::Header => header,
            // Status cues and milestone badges pulse ONLY the footer — never the whole chat pane
            // (MOON-331).
            Chrome::Footer
            | Chrome::StatusSuccess
            | Chrome::StatusWarning
            | Chrome::StatusError
            | Chrome::MilestoneCelebrate => footer,
            // Bee-derived episode verdicts and the mascot entrance play over chat.
            Chrome::ToolResult | Chrome::EpisodePass | Chrome::EpisodeFail | Chrome::Mascot => chat,
        };
        effects::chrome(&mut app.effects, cue, area, visual);
    }
}

/// The full-screen takeover (009 US3, T038/T039): the agent's widget over the chat area, with the
/// operator's way out pinned to the bottom row.
///
/// The hint is laid out **first** and the content gets what's left, so the escape hatch can never be
/// the thing that gets clipped (FR-015). An overlay the operator cannot see how to leave is exactly
/// the failure this feature has to not have.
///
/// A dismissing overlay draws no content: the chat below has already rendered, and the fade-out
/// effect paints the departing overlay back over it, eroding as it goes.
fn render_takeover(app: &mut App, frame: &mut Frame<'_>, area: Rect) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let now = std::time::Instant::now();
    let Some(overlay) = &mut app.overlay else {
        return;
    };

    if overlay.draws_content() {
        frame.render_widget(Clear, area);
        // Hint row first: `Min(0)` lets the content shrink to nothing before the hint gives up a
        // single row.
        let [body, hint_row] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
        if body.width > 0 && body.height > 0 {
            crate::viz::buffer_render::render_into(&overlay.spec, body, frame.buffer_mut());
        }
        frame.render_widget(
            Paragraph::new(Line::styled(overlay.hint(now), dim_style())),
            hint_row,
        );
        overlay.snapshot(area, frame.buffer_mut());
    }
    overlay.register(&mut app.effects, area, &app.visual);
}

/// The single-pane dock bottom sheet (Cockpit v2): anchored cleanly at the bottom of `chat` right
/// above the input line so the operator can inspect panels *and* keep typing on an 80×24 terminal.
/// Toggled with `p`, closed with `p`/`Esc`.
fn render_panel_overlay(app: &mut App, frame: &mut Frame<'_>, area: Rect) -> Option<Rect> {
    if area.width < 12 || area.height < 4 {
        return None;
    }
    let w = area.width;
    let active = app.panel_sel.min(app.panels.len().saturating_sub(1));
    let content = app
        .panels
        .get_at(active)
        .map(|panel| {
            let height = if panel.collapsed {
                1
            } else {
                crate::viz::buffer_render::spec_height(&panel.spec, w.saturating_sub(4))
            };
            height.saturating_add(1) // tab strip / label row
        })
        .unwrap_or(3);
    let max_h = area.height.saturating_sub(2).max(5).min(area.height);
    let h = content.saturating_add(2).clamp(5.min(max_h), max_h);
    let sheet = Rect::new(area.x, area.bottom().saturating_sub(h), w, h);
    frame.render_widget(Clear, sheet);

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(role_style(ThemeRole::Accent))
        .title(Span::styled(
            format!(" dock ({}) ", app.panels.len()),
            role_style_bold(ThemeRole::Accent),
        ))
        .title_bottom(Span::styled(
            " j/k tab · P pin · a ask · p/Esc close ",
            dim_style(),
        ));
    if let Some(bg) = surface_bg() {
        block = block.style(Style::default().bg(bg));
    }
    let inner = block.inner(sheet);
    frame.render_widget(block, sheet);
    if inner.width > 0 && inner.height > 0 {
        render_panels(app, frame, inner);
    }
    Some(sheet)
}

/// The working indicator's frames: a three-cell comb filling with honey and draining again — bee's
/// own spinner, composed from [`glyph::HEX`] and [`glyph::HEX_FILLED`]. Its phase comes from
/// [`App::activity`], not a clock: it advances when session events arrive and freezes when the
/// stream stalls.
fn working_comb(phase: usize, animated: bool) -> String {
    let (h, f) = (glyph::HEX, glyph::HEX_FILLED);
    if !animated {
        return format!("{f}{f}{f}");
    }
    match phase % 6 {
        0 => format!("{h}{h}{h}"),
        1 => format!("{f}{h}{h}"),
        2 => format!("{f}{f}{h}"),
        3 => format!("{f}{f}{f}"),
        4 => format!("{h}{f}{f}"),
        _ => format!("{h}{h}{f}"),
    }
}

fn paint_surface_row(frame: &mut Frame<'_>, area: Rect) {
    if let Some(bg) = surface_bg() {
        let buf = frame.buffer_mut();
        for x in area.left()..area.right() {
            for y in area.top()..area.bottom() {
                buf[(x, y)].set_bg(bg);
            }
        }
    }
}

fn render_header(app: &App, frame: &mut Frame<'_>, area: Rect) {
    paint_surface_row(frame, area);
    let mut left = vec![Span::styled(" bee ", badge_style(ThemeRole::Info))];
    if !app.model_id.is_empty() {
        left.push(Span::styled(
            format!("  {}", app.model_id),
            surface_style(ThemeRole::Text),
        ));
    }
    // Live call-view mode pill (`QUIET ^O` vs `CODE ^O`) so the operator always sees whether
    // turns show the compact Micro-Wax comb or expanded code blocks.
    if area.width >= 56 {
        let (mode_label, mode_role) =
            if app.verbosity() == crate::repl::presentation::Verbosity::Verbose {
                (" CODE ^O ", ThemeRole::Accent)
            } else {
                (" QUIET ^O ", ThemeRole::Dim)
            };
        left.push(Span::styled("  ", surface_style(ThemeRole::Dim)));
        left.push(Span::styled(mode_label, pill_style(mode_role)));
    }
    if let Some(plan_summary) = app.plan.as_ref().and_then(|p| p.compact_status_line()) {
        left.push(Span::styled("  ", surface_style(ThemeRole::Dim)));
        left.push(Span::styled(
            format!(" {plan_summary} "),
            pill_style(ThemeRole::Info),
        ));
    }
    // Show the active focus region as a quiet cockpit pill on wide terminals.
    if area.width >= 72 {
        let (focus_label, focus_role) = match app.focus {
            Focus::Input => ("INPUT", ThemeRole::Dim),
            Focus::Chat => ("CHAT", ThemeRole::Accent),
            Focus::Panels => ("DOCK", ThemeRole::Accent),
            #[cfg(feature = "ghostty")]
            Focus::Output => ("OUTPUT", ThemeRole::Accent),
        };
        left.push(Span::styled("  ", surface_style(ThemeRole::Dim)));
        left.push(Span::styled(
            format!(" {focus_label} "),
            pill_style(focus_role),
        ));
    }
    let mut right: Vec<Span<'_>> = Vec::new();
    if app.turn == TurnState::Streaming {
        // A motionless session gets a full, still comb: state shown, nothing moving (FR-006c's
        // spirit — the operator turned motion off, and a phase that ticks per event is motion).
        let cells = working_comb(app.activity as usize, app.visual.animations);
        right.push(Span::styled(
            format!(
                "{cells} {} ",
                if app.mascot_mood == crate::viz::bee::Mood::Idle {
                    "working"
                } else {
                    app.mascot_mood.label()
                }
            ),
            surface_style(ThemeRole::Info),
        ));
    }
    if let Some((bytes, limit)) = app.durable_size {
        right.push(Span::styled(
            format!("{} ", durable_size_label(bytes, limit)),
            surface_style(durable_size_role(bytes, limit)),
        ));
    }
    if app.turn == TurnState::Idle && app.mascot_mood != crate::viz::bee::Mood::Idle {
        let role = if app.mascot_mood == crate::viz::bee::Mood::Concerned {
            ThemeRole::Error
        } else {
            ThemeRole::Info
        };
        right.push(Span::styled(
            format!("{} ", app.mascot_mood.label()),
            surface_style(role),
        ));
    }
    // Reserve the status first so a long model name cannot hide it on narrow terminals.
    if !right.is_empty() {
        right.insert(0, Span::styled(" ", surface_style(ThemeRole::Dim)));
    }
    let right = Line::from(right);
    let status_width = right.width().min(usize::from(area.width)) as u16;
    let [context, status] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(status_width)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(left)), context);
    frame.render_widget(Paragraph::new(right), status);
}

/// Render the 8-cell visual context bar (`ctx ████░░░░ 41%`) with distinct filled/unfilled track
/// styling on wide terminals, falling back to plain `ctx 41%` when narrow.
fn push_context_spans(spans: &mut Vec<Span<'static>>, pct: u64, role: ThemeRole, wide: bool) {
    if !wide {
        spans.push(Span::styled(format!("ctx {pct}%"), surface_style(role)));
        return;
    }
    let cells = 8usize;
    let filled = (((pct.min(100) as usize) * cells + 50) / 100).min(cells);
    spans.push(Span::styled("ctx ", surface_style(ThemeRole::Dim)));
    if filled > 0 {
        spans.push(Span::styled("█".repeat(filled), surface_style(role)));
    }
    if cells > filled {
        spans.push(Span::styled(
            "░".repeat(cells - filled),
            surface_style(ThemeRole::Dim),
        ));
    }
    spans.push(Span::styled(format!(" {pct}%"), surface_style(role)));
}

/// The status rail's second row: cumulative exchange telemetry and live tool activity.
///
/// Everything here is host-derived — counts and costs from finished exchanges, context usage from
/// the same estimator the budget uses, and the live tool count from the event stream. The model
/// neither supplies nor can forge it, which is the point: a dashboard the agent has to re-render is
/// not a status line.
///
/// Segments are dropped by priority, never clipped mid-value. A narrow terminal keeps `turn`, the
/// context percentage, and spend; `cached`, session age, and the live count are the first to go.
fn render_status_rail(app: &App, frame: &mut Frame<'_>, area: Rect) {
    paint_surface_row(frame, area);
    struct Seg {
        text: String,
        role: ThemeRole,
        priority: u8,
        pill: bool,
        ctx_pct: Option<u64>,
    }
    let stats = &app.stats;
    let wide = area.width >= 76;
    let mut segs: Vec<Seg> = vec![Seg {
        text: format!("turn {}", app.display_turn()),
        role: ThemeRole::Info,
        priority: 100,
        pill: false,
        ctx_pct: None,
    }];
    let push = |segs: &mut Vec<Seg>, text: String, role: ThemeRole, priority: u8, pill: bool| {
        segs.push(Seg {
            text,
            role,
            priority,
            pill,
            ctx_pct: None,
        });
    };
    if stats.context_budget > 0 {
        let pct =
            ((u64::from(stats.context_used) * 100) / u64::from(stats.context_budget)).min(999);
        let role = match pct {
            90.. => ThemeRole::Error,
            75..=89 => ThemeRole::Info,
            _ => ThemeRole::Success,
        };
        let label = if wide {
            format!("ctx ████████ {pct}%")
        } else {
            format!("ctx {pct}%")
        };
        segs.push(Seg {
            text: label,
            role,
            priority: 95,
            pill: false,
            ctx_pct: Some(pct),
        });
    }
    if stats.unpriced {
        push(&mut segs, "unpriced".into(), ThemeRole::Info, 85, false);
    } else if stats.cost_usd > 0.0 {
        push(
            &mut segs,
            format!("${:.4}", stats.cost_usd),
            ThemeRole::Info,
            90,
            false,
        );
    }
    if stats.denials > 0 {
        push(
            &mut segs,
            format!(" {} denied ", stats.denials),
            ThemeRole::Error,
            88,
            true,
        );
    }
    if stats.model_calls > 0 {
        push(
            &mut segs,
            format!("{} calls", stats.model_calls),
            ThemeRole::Dim,
            80,
            false,
        );
    }
    if stats.input_tokens > 0 || stats.output_tokens > 0 {
        push(
            &mut segs,
            format!(
                "{}→{} tok",
                crate::repl::human_tokens(stats.input_tokens.min(u64::from(u32::MAX)) as u32),
                crate::repl::human_tokens(stats.output_tokens.min(u64::from(u32::MAX)) as u32)
            ),
            ThemeRole::Dim,
            70,
            false,
        );
    }
    if stats.tool_calls > 0 {
        push(
            &mut segs,
            format!("{} tools", stats.tool_calls),
            ThemeRole::Dim,
            60,
            false,
        );
    }
    if app.running_tools() > 0 {
        push(
            &mut segs,
            format!(" {} live ", app.running_tools()),
            ThemeRole::Accent,
            55,
            true,
        );
    }
    if stats.cache_read_tokens > 0 {
        push(
            &mut segs,
            format!(
                "{} cached",
                crate::repl::human_tokens(stats.cache_read_tokens.min(u64::from(u32::MAX)) as u32)
            ),
            ThemeRole::Dim,
            30,
            false,
        );
    }
    push(
        &mut segs,
        super::telemetry::human_age(app.session_started.elapsed().as_secs()),
        ThemeRole::Dim,
        40,
        false,
    );

    // Width budget: leading space + values + three-column separators. Drop the lowest-priority
    // segment until the line fits, so a value is never cut in half.
    let width = usize::from(area.width);
    let line_width = |segs: &[Seg]| {
        1 + segs.iter().map(|s| s.text.chars().count()).sum::<usize>()
            + segs.len().saturating_sub(1) * 3
    };
    while segs.len() > 1 && line_width(&segs) > width {
        let Some((idx, _)) = segs
            .iter()
            .enumerate()
            .min_by_key(|(_, segment)| (segment.priority, std::cmp::Reverse(segment.text.len())))
        else {
            break;
        };
        segs.remove(idx);
    }

    let mut spans = vec![Span::styled(" ", surface_style(ThemeRole::Dim))];
    for (i, seg) in segs.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" · ", surface_style(ThemeRole::Dim)));
        }
        if let Some(pct) = seg.ctx_pct {
            push_context_spans(&mut spans, pct, seg.role, wide);
        } else {
            let st = if seg.pill {
                pill_style(seg.role)
            } else {
                surface_style(seg.role)
            };
            spans.push(Span::styled(seg.text.clone(), st));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// A durable session's conversation size against its limit, for the header: `durable 3.2/64 MiB`,
/// or `durable full 64/64 MiB` once it takes no new submissions. Durable sessions are not compacted,
/// so this is how close the session is to its end.
pub(crate) fn durable_size_label(bytes: u64, limit: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    let limit_mib = limit as f64 / MIB;
    if bytes >= limit {
        return format!("durable full {limit_mib:.0}/{limit_mib:.0} MiB");
    }
    format!("durable {:.1}/{limit_mib:.0} MiB", bytes as f64 / MIB)
}

/// Dim while there is room, the accent from 80%, an error once full.
fn durable_size_role(bytes: u64, limit: u64) -> ThemeRole {
    if bytes >= limit {
        ThemeRole::Error
    } else if bytes.saturating_mul(5) >= limit.saturating_mul(4) {
        ThemeRole::Accent
    } else {
        ThemeRole::Dim
    }
}

fn render_footer(app: &App, frame: &mut Frame<'_>, area: Rect) {
    paint_surface_row(frame, area);
    // The most useful keys (contracts/keybindings.md), trimmed to what actually fits so a narrow
    // terminal never truncates mid-hint. `p` is advertised only where the overlay is the *only* way
    // to see panels — exactly the case where it matters most.
    // Hints follow the focus: the panel dock has its own verbs, and advertising Enter-to-send
    // while j/k/Space/z/x are what the keys actually do would be the footer lying.
    let mut parts: Vec<(&str, &str)> = if app.focus == Focus::Panels {
        vec![
            ("j/k", "tab"),
            ("P", "pin"),
            ("a", "ask"),
            ("z", "zoom"),
            ("Space", "collapse"),
            ("x", "close"),
            ("Tab", "focus"),
            ("^K", "palette"),
            ("?", "help"),
            ("q", "quit"),
        ]
    } else {
        let show_p = !app.panels.is_empty() && app.layout_mode == LayoutMode::SinglePane;
        let mode_verb = if app.verbosity() == crate::repl::presentation::Verbosity::Verbose {
            "quiet"
        } else {
            "code"
        };
        let mut parts: Vec<(&str, &str)> = if app.focus == Focus::Chat {
            vec![
                ("←→", "cell"),
                ("e", "peek"),
                ("^O", mode_verb),
                ("Tab", "focus"),
                ("^K", "palette"),
            ]
        } else {
            vec![
                ("Enter", "send"),
                ("↑↓/PgUp·Dn", "scroll"),
                ("^O", mode_verb),
                ("Tab", "focus"),
                ("^K", "palette"),
            ]
        };
        if show_p {
            parts.push(("p", "panels"));
        }
        parts.extend([("y", "yank"), ("?", "help"), ("q", "quit")]);
        parts
    };

    #[cfg(feature = "ghostty")]
    if app.focus == Focus::Output {
        parts = vec![
            ("↑↓/PgUp·Dn", "scroll"),
            ("End", "follow"),
            ("Tab", "focus"),
            ("Esc", "close"),
        ];
    } else {
        parts.insert(1, ("F4", "output"));
    }

    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    if app.focus == Focus::Output {
        if app.output.shell_selected() {
            parts = vec![
                ("F4", "hide"),
                ("F6", "new shell"),
                ("F7", "next tab"),
                ("F8", "close"),
                ("^C", "interrupt"),
            ];
        } else {
            parts.insert(0, ("F6", "shell"));
            parts.insert(1, ("F7", "next tab"));
        }
    }
    parts.insert(1, ("F5", "changes"));
    // Build any active status prefixes first so width accounting below keeps hints from clipping.
    let mut prefix_spans: Vec<Span<'_>> = vec![Span::styled(" ", surface_style(ThemeRole::Dim))];
    let mut prefix_cols: usize = 1;
    if let Some((notice, _)) = &app.copy_notice {
        let badge = format!("{} {notice}", glyph::CHECK);
        prefix_cols += badge.chars().count() + 3;
        prefix_spans.push(Span::styled(badge, surface_style(ThemeRole::Success)));
        prefix_spans.push(Span::styled("   ", surface_style(ThemeRole::Dim)));
    }
    if !app.mouse_capture {
        let badge = "mouse off (m)";
        prefix_cols += badge.chars().count() + 3;
        prefix_spans.push(Span::styled(badge, surface_style(ThemeRole::Info)));
        prefix_spans.push(Span::styled("   ", surface_style(ThemeRole::Dim)));
    }
    if let Some(status) = &app.status_indicator {
        let role = match status.state {
            crate::status::StatusState::Milestone | crate::status::StatusState::Success => {
                ThemeRole::Success
            }
            crate::status::StatusState::Warning => ThemeRole::Info,
            crate::status::StatusState::Error => ThemeRole::Error,
            crate::status::StatusState::Working | crate::status::StatusState::Info => {
                ThemeRole::Accent
            }
        };
        let badge = format!("{} {}", glyph::DOT_PASS, status.footer_text());
        prefix_cols += badge.chars().count() + 3;
        prefix_spans.push(Span::styled(badge, surface_style(role)));
        prefix_spans.push(Span::styled("   ", surface_style(ThemeRole::Dim)));
    }

    // Shed the least essential hints first; help/quit (and the destructive `x`) always survive.
    // Width accounting mirrors the span layout below: prefix + "key label" + "   " between hints.
    let width = area.width as usize;
    let hint_len = |parts: &[(&str, &str)]| {
        prefix_cols
            + 1
            + parts
                .iter()
                .map(|(k, l)| k.chars().count() + 1 + l.chars().count())
                .sum::<usize>()
            + parts.len().saturating_sub(1) * 3
    };
    for droppable in [
        "palette", "pin", "ask", "zoom", "yank", "scroll", "select", "collapse", "cell", "peek",
        "code", "quiet", "focus", "output", "changes",
    ] {
        if hint_len(&parts) <= width {
            break;
        }
        parts.retain(|(_, l)| *l != droppable);
    }
    // Keycap chip + dim action: scannable as chords, quiet as a whole line.
    let mut spans = prefix_spans;
    for (i, (key, label)) in parts.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("   ", surface_style(ThemeRole::Dim)));
        }
        spans.push(Span::styled(*key, keycap_style()));
        spans.push(Span::styled(
            format!(" {label}"),
            surface_style(ThemeRole::Dim),
        ));
    }
    let theme_name = crate::viz::theme::active_theme().name.as_str();
    let used = hint_len(&parts);
    let theme_tag = format!(" {theme_name} ");
    if used + theme_tag.chars().count() + 2 <= width {
        let gap = width.saturating_sub(used + theme_tag.chars().count());
        spans.push(Span::styled(" ".repeat(gap), surface_style(ThemeRole::Dim)));
        spans.push(Span::styled(theme_tag, surface_style(ThemeRole::Dim)));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_input(app: &App, frame: &mut Frame<'_>, area: Rect) {
    let focused = app.focus == Focus::Input;
    let border = if focused {
        role_style(ThemeRole::Accent)
    } else {
        dim_style()
    };
    // Rounded, untitled: the prompt glyph says what the box is, so a " input " label was chrome
    // spent restating the obvious. Focus is carried by border color *and* the prompt's weight.
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Prompt column first, text beside it — separate rects so the wrap and cursor arithmetic on the
    // text are untouched by the marker.
    let [prompt_col, text_area] =
        Layout::horizontal([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    let prompt = if focused {
        role_style_bold(ThemeRole::Accent)
    } else {
        dim_style()
    };
    // The box is as tall as the text up to `input_height`'s limit; past it, the rows scroll so the
    // cursor's row is always on screen, and ↑/↓ in the prompt column say there is more. Wrapping is
    // done here, by `InputState::layout`, rather than by `Paragraph`, so the cursor is placed by the
    // same arithmetic that broke the rows — it can never point somewhere the text is not.
    let layout = app.input.layout(usize::from(text_area.width));
    let visible = usize::from(text_area.height.max(1));
    let (cursor_row, cursor_col) = layout.cursor;
    let first = cursor_row
        .saturating_sub(visible - 1)
        .min(layout.rows.len().saturating_sub(visible));
    let text_style = role_style(ThemeRole::Text);
    let shown: Vec<Line<'_>> = layout.rows[first..]
        .iter()
        .take(visible)
        .map(|row| Line::styled(row.as_str(), text_style))
        .collect();
    frame.render_widget(Paragraph::new(shown), text_area);

    let mut marks = vec![Line::styled(if first > 0 { "↑" } else { "❯" }, prompt)];
    if visible > 1 && first + visible < layout.rows.len() {
        marks.resize(visible - 1, Line::raw(""));
        marks.push(Line::styled("↓", dim_style()));
    }
    frame.render_widget(Paragraph::new(marks), prompt_col);

    if focused {
        let x = text_area.x + (cursor_col as u16).min(text_area.width.saturating_sub(1));
        let y = text_area.y + ((cursor_row - first) as u16).min(text_area.height.saturating_sub(1));
        frame.set_cursor_position(Position::new(x, y));
    }
}

/// The most rows of text the input box shows before it scrolls.
const INPUT_MAX_ROWS: u16 = 8;

/// The input block's height for a `cols`×`rows` screen: the wrapped text's row count plus the
/// border, between one text row and the smaller of [`INPUT_MAX_ROWS`] and a third of the screen, so
/// a long draft never pushes the conversation off screen.
fn input_height(app: &App, cols: u16, rows: u16) -> u16 {
    // Border (2) and the prompt column (2) — the same split `render_input` makes.
    let text_cols = cols.saturating_sub(4).max(1);
    let wanted = app.input.layout(usize::from(text_cols)).rows.len();
    let cap = INPUT_MAX_ROWS.min(rows / 3).max(1);
    u16::try_from(wanted).unwrap_or(u16::MAX).clamp(1, cap) + 2
}

/// The tallest an inline widget may grow in the chat flow, so one big chart can't swallow the pane.
const MAX_INLINE_WIDGET_ROWS: u16 = 24;

/// Semantic tag attached to a single laid-out chat row so `render_chat` can aim row-scoped
/// tachyonfx cues at exact screen rects without re-parsing rendered text.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RowTag {
    TurnHeader(u32),
    CardHead { call_number: usize, boxed: bool },
    CardDetail { call_number: usize, boxed: bool },
    ContextDivider(usize),
}

/// One laid-out row-unit of the chat flow. Text is pre-wrapped to the pane width, so every `Line` is
/// exactly one row and the scroll arithmetic is exact (no hidden re-wrap by `Paragraph`).
enum Item<'a> {
    Line(Line<'static>),
    Tagged(Line<'static>, RowTag),
    /// One row of a B3 Micro-Wax Comb inside a turn box, carrying per-brick `(inner_x, w, call_number)`
    /// hit offsets so mouse clicks and `card_land` effects target exact bricks.
    CombRow(Line<'static>, Vec<(u16, u16, usize)>),
    /// A row already rendered and cached on the message (010) — borrowed, not re-parsed.
    Cached(&'a Line<'static>),
    /// An inline widget, the number of rows it occupies, and its optional effect.
    Widget(&'a RenderSpec, u16, Option<&'a EffectSpec>),
    Mascot,
}

impl Item<'_> {
    fn height(&self) -> u16 {
        match self {
            Item::Line(_) | Item::Tagged(_, _) | Item::CombRow(_, _) | Item::Cached(_) => 1,
            Item::Widget(_, h, _) => *h,
            Item::Mascot => crate::viz::bee::idle_frame(std::time::Duration::ZERO)
                .0
                .height
                .div_ceil(2),
        }
    }
}

fn render_chat(app: &mut App, frame: &mut Frame<'_>, area: Rect) {
    #[cfg(feature = "ghostty")]
    let area = if app.output.open && area.height >= 4 {
        let [chat, output] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(
                app.ui_prefs
                    .output_height
                    .unwrap_or((area.height / 2).min(14))
                    .clamp(3, area.height - 1),
            ),
        ])
        .areas(area);
        app.regions.output = output;
        app.output.render(frame, output, app.focus == Focus::Output);
        chat
    } else {
        if app.output.open {
            app.close_output();
        }
        area
    };
    app.regions.chat = area;
    let (area, gutter) = split_gutter(area);
    let width = area.width.max(1);
    // Refresh any markdown whose cache cannot answer for this width, including completed blocks of
    // an actively streaming assistant message, so the layout pass below is pure lookup (010).
    for msg in app.chat.iter_mut() {
        msg.refresh_markdown(width);
    }
    let animate_mascot = app.mascot_motion_allowed();
    let mascot_elapsed =
        app.mascot_elapsed
            .saturating_add(if app.mascot_visible && animate_mascot {
                app.dt
            } else {
                std::time::Duration::ZERO
            });
    let mut mascot_visible = false;
    let items = chat_items(app, width);
    let total: usize = items.iter().map(|i| usize::from(i.height())).sum();
    let height = usize::from(area.height);

    // Bottom-anchored virtualized scroll: `scroll` counts rows up from the newest. Heights here are
    // the *rendered* heights, so the newest content always lands flush against the bottom edge.
    let max_offset = total.saturating_sub(height);
    let scroll_up = app.scroll.min(max_offset);
    let top = max_offset.saturating_sub(scroll_up);
    let bottom = top.saturating_add(height);

    let box_w = card_box_width(width).min(usize::from(area.width)) as u16;
    let mut turn_header_rects: std::collections::HashMap<u32, Rect> =
        std::collections::HashMap::new();
    let mut card_head_rects: std::collections::HashMap<usize, Rect> =
        std::collections::HashMap::new();
    let mut card_detail_rects: std::collections::HashMap<usize, Rect> =
        std::collections::HashMap::new();
    let mut divider_rects: std::collections::HashMap<usize, Rect> =
        std::collections::HashMap::new();
    let mut comb_hits: Vec<super::comb::CombHit> = Vec::new();
    let mut mascot_rect: Option<Rect> = None;

    let mut y = 0usize; // absolute row index within the whole flow
    let mut pending_effects: Vec<(EffectSpec, Rect)> = Vec::new();
    for item in &items {
        let h = usize::from(item.height());
        let end = y.saturating_add(h);
        // Skip anything entirely above or below the visible window.
        if end > top && y < bottom {
            let skip = top.saturating_sub(y); // rows of this item hidden above the fold
            let draw_y = area.y + y.saturating_sub(top) as u16;
            let avail = (bottom.min(end) - top.max(y))
                .min(usize::from(area.bottom().saturating_sub(draw_y)))
                as u16;
            match item {
                Item::Line(l) => {
                    if avail > 0 {
                        frame.render_widget(
                            Paragraph::new(l.clone()),
                            Rect::new(area.x, draw_y, area.width, 1),
                        );
                    }
                }
                Item::CombRow(l, bricks) => {
                    if avail > 0 {
                        frame.render_widget(
                            Paragraph::new(l.clone()),
                            Rect::new(area.x, draw_y, area.width, 1),
                        );
                        // Box left border is `"│ "` (2 cols). Record screen rects for click-to-peek
                        // and per-brick `card_land` animation.
                        for &(inner_x, brick_w, call_number) in bricks {
                            let x = area.x.saturating_add(2).saturating_add(inner_x);
                            if x < area.right() {
                                let w = brick_w.min(area.right().saturating_sub(x));
                                if w > 0 {
                                    let rect = Rect::new(x, draw_y, w, 1);
                                    comb_hits.push(super::comb::CombHit {
                                        area: rect,
                                        call_number,
                                    });
                                    card_head_rects.entry(call_number).or_insert(rect);
                                }
                            }
                        }
                    }
                }
                Item::Tagged(l, tag) => {
                    if avail > 0 {
                        frame.render_widget(
                            Paragraph::new(l.clone()),
                            Rect::new(area.x, draw_y, area.width, 1),
                        );
                        match *tag {
                            RowTag::TurnHeader(turn) => {
                                turn_header_rects
                                    .entry(turn)
                                    .or_insert_with(|| Rect::new(area.x, draw_y, box_w, 1));
                            }
                            RowTag::CardHead { call_number, boxed } => {
                                let rect = if boxed && box_w > 2 {
                                    Rect::new(area.x + 1, draw_y, box_w - 2, 1)
                                } else {
                                    Rect::new(area.x, draw_y, area.width, 1)
                                };
                                card_head_rects.insert(call_number, rect);
                                if app
                                    .calls
                                    .lock()
                                    .expect("call ledger")
                                    .get(call_number)
                                    .is_some_and(|card| {
                                        super::changes::edit_preview(&card.event).is_some()
                                    })
                                {
                                    comb_hits.push(super::comb::CombHit {
                                        area: rect,
                                        call_number,
                                    });
                                }
                            }
                            RowTag::CardDetail { call_number, boxed } => {
                                let row_rect = if boxed && box_w > 4 {
                                    Rect::new(area.x + 2, draw_y, box_w - 4, 1)
                                } else {
                                    Rect::new(area.x, draw_y, area.width, 1)
                                };
                                card_detail_rects
                                    .entry(call_number)
                                    .and_modify(|r| {
                                        let new_bottom = row_rect.bottom().max(r.bottom());
                                        r.height = new_bottom.saturating_sub(r.y);
                                    })
                                    .or_insert(row_rect);
                            }
                            RowTag::ContextDivider(msg_idx) => {
                                divider_rects.insert(msg_idx, Rect::new(area.x, draw_y, box_w, 1));
                            }
                        }
                    }
                }
                Item::Cached(l) => {
                    if avail > 0 {
                        frame.render_widget(
                            Paragraph::new((*l).clone()),
                            Rect::new(area.x, draw_y, area.width, 1),
                        );
                    }
                }
                Item::Mascot => {
                    mascot_visible = avail > 0 && animate_mascot;
                    let pose =
                        crate::viz::bee::frame(app.mascot_mood, mascot_elapsed, animate_mascot)
                            .0
                            .clone();
                    let sprite_w = pose.width.min(area.width);
                    if avail > 0 && sprite_w > 0 {
                        mascot_rect = Some(Rect::new(area.x, draw_y, sprite_w, avail));
                    }
                    blit_widget(
                        frame,
                        &RenderSpec::Sprite { spec: pose },
                        item.height(),
                        width,
                        area,
                        draw_y,
                        skip.min(u16::MAX as usize) as u16,
                        avail,
                    );
                }
                Item::Widget(spec, wh, effect) => {
                    let widget_rect = Rect::new(area.x, draw_y, width.min(area.width), avail);
                    blit_widget(
                        frame,
                        spec,
                        *wh,
                        width,
                        area,
                        draw_y,
                        skip.min(u16::MAX as usize) as u16,
                        avail,
                    );
                    if let Some(fx) = effect {
                        pending_effects.push(((*fx).clone(), widget_rect));
                    }
                }
            }
        }
        y = end;
    }

    if let Some(selection) = app.selection {
        highlight_selection_in_buffer(frame.buffer_mut(), area, top, selection);
    }

    // Cancel any in-flight row-scoped chat effects if the viewport shifted (scroll or autoscroll
    // pushing older rows up) so a highlight never smears onto a different message.
    if app.chat_viewport.area.width > 0
        && (top != app.chat_viewport.top || area != app.chat_viewport.area)
    {
        app.effects.cancel_chat();
    }

    // Record the rendered chat geometry so mouse clicks/drags map to exact chat-flow rows.
    app.comb_hits = comb_hits;
    app.chat_viewport = ChatViewport {
        area,
        top,
        total_rows: total,
    };
    app.mascot_visible = mascot_visible;
    if mascot_visible {
        app.mascot_elapsed = mascot_elapsed;
    }

    // Drain one-shot chat-flow cues against the exact rects drawn above.
    if !app.chat_cues.is_empty() {
        let visual = app.visual;
        for cue in std::mem::take(&mut app.chat_cues) {
            match cue {
                ChatCue::TurnOpen(turn) => {
                    if let Some(&rect) = turn_header_rects.get(&turn) {
                        effects::turn_box_open(&mut app.effects, turn, rect, visual);
                    }
                }
                ChatCue::CardLand {
                    call_number,
                    outcome,
                } => {
                    if let Some(&rect) = card_head_rects.get(&call_number) {
                        effects::card_land(&mut app.effects, call_number, outcome, rect, visual);
                    }
                }
                ChatCue::CardExpand(call_number) => {
                    if let Some(&rect) = card_detail_rects.get(&call_number) {
                        effects::card_expand(&mut app.effects, call_number, rect, visual);
                    }
                }
                ChatCue::ContextDivider(msg_idx) => {
                    if let Some(&rect) = divider_rects.get(&msg_idx) {
                        effects::divider_reveal(&mut app.effects, msg_idx, rect, visual);
                    }
                }
                ChatCue::Mascot => {
                    if let Some(rect) = mascot_rect {
                        effects::mascot_reveal(&mut app.effects, rect, visual);
                    }
                }
            }
        }
    }

    // One-shot effect drain: take() each widget's EffectSpec so it fires exactly once,
    // not every frame. The rects were captured during the render pass above.
    for msg in app.chat.iter_mut() {
        if let Body::Widget(_, ref mut effect @ Some(_)) = msg.body {
            effect.take();
        }
    }
    for (spec, rect) in pending_effects {
        let ctx = super::effects::ResolveCtx::agent(app.visual, rect);
        super::effects::apply(&mut app.effects, None, &spec, &ctx);
    }

    super::scrollbox::draw_scrollbar(frame, gutter, total, top, height);
}

/// Draw an inline widget richly (the same truecolor path panels use) into the chat flow, honoring
/// partial scroll: the widget is rendered once into a scratch buffer at full height, then the visible
/// row window is blitted into the frame. This is what makes an inline `render(widget)` look like a
/// real visualization instead of a dim ASCII blob.
#[allow(clippy::too_many_arguments)]
fn blit_widget(
    frame: &mut Frame<'_>,
    spec: &RenderSpec,
    widget_rows: u16,
    width: u16,
    area: Rect,
    draw_y: u16,
    skip: u16,
    avail: u16,
) {
    if avail == 0 || width == 0 || widget_rows == 0 {
        return;
    }
    let full = Rect::new(0, 0, width, widget_rows);
    let mut scratch = Buffer::empty(full);
    crate::viz::buffer_render::render_into(spec, full, &mut scratch);

    let dst = frame.buffer_mut();
    for row in 0..avail {
        let src_y = skip + row;
        if src_y >= widget_rows {
            break;
        }
        let dy = draw_y + row;
        if dy >= area.bottom() {
            break;
        }
        for x in 0..width.min(area.width) {
            let dx = area.x + x;
            if dx >= area.right() {
                break;
            }
            dst[(dx, dy)] = scratch[(x, src_y)].clone();
        }
    }
}

/// What one turn's tool cards say at a glance: how many calls, how many failed.
#[derive(Default, Clone, Copy)]
struct TurnSummary {
    calls: usize,
    failed: usize,
}

fn turn_summaries(app: &App) -> std::collections::HashMap<u32, TurnSummary> {
    let mut out: std::collections::HashMap<u32, TurnSummary> = std::collections::HashMap::new();
    let ledger = app.calls.lock().ok();
    for msg in &app.chat {
        let Some(turn) = msg.turn else { continue };
        if msg.role != Role::Tool || msg.call_number.is_none() {
            continue;
        }
        let entry = out.entry(turn).or_default();
        entry.calls += 1;
        let is_failed = msg
            .call_number
            .and_then(|n| ledger.as_deref()?.get(n))
            .map(|card| match &card.event.outcome {
                crate::repl::presentation::CallOutcome::Unresolved { .. } => true,
                crate::repl::presentation::CallOutcome::Completed { result, audit } => {
                    result.is_error || audit.iter().any(|ev| ev.decision == "denied")
                }
                crate::repl::presentation::CallOutcome::Running => false,
            })
            .unwrap_or_else(|| {
                msg.card_lines.iter().any(|line| {
                    matches!(
                        line.kind,
                        crate::repl::presentation::CardLineKind::Error
                            | crate::repl::presentation::CardLineKind::Denial
                    )
                })
            });
        if is_failed {
            entry.failed += 1;
        }
    }
    out
}

/// The top edge of a turn's card box: `╭─ turn 3 · 4 calls · 1 failed ─────╮`. Derived, never
/// stored, so it stays correct when a running card is replaced by its result. A turn that resumes
/// after something else was drawn mid-turn (a compaction notice, say) reads `turn 3 · continued`
/// rather than repeating the totals.
fn turn_header_line(turn: u32, summary: TurnSummary, continued: bool, width: u16) -> Line<'static> {
    let mut spans = vec![
        Span::styled("╭─ ", subtle_border_style()),
        Span::styled(format!("turn {turn}"), role_style_bold(ThemeRole::Accent)),
    ];
    if continued {
        spans.push(Span::styled(" · continued", dim_style()));
    } else {
        if summary.calls > 0 {
            spans.push(Span::styled(
                format!(
                    " · {} call{}",
                    summary.calls,
                    if summary.calls == 1 { "" } else { "s" }
                ),
                dim_style(),
            ));
        }
        if summary.failed > 0 {
            spans.push(Span::styled(
                format!(" · {} failed", summary.failed),
                role_style_bold(ThemeRole::Error),
            ));
        }
    }
    spans.push(Span::raw(" "));
    // Keep room for the closing `╮` however narrow the pane: the label is cut, never the corner.
    let total = card_box_width(width);
    let mut spans = fit_spans(spans, total.saturating_sub(1));
    let used: usize = spans.iter().map(Span::width).sum();
    let fill = total.saturating_sub(used + 1);
    spans.push(Span::styled(
        glyph::HLINE.repeat(fill),
        subtle_border_style(),
    ));
    spans.push(Span::styled("╮", subtle_border_style()));
    Line::from(spans)
}

/// The bottom edge of a turn's card box (`╰──────╯`).
fn turn_footer_line(width: u16) -> Line<'static> {
    let fill = card_box_width(width).saturating_sub(2);
    Line::from(vec![
        Span::styled("╰", subtle_border_style()),
        Span::styled(glyph::HLINE.repeat(fill), subtle_border_style()),
        Span::styled("╯", subtle_border_style()),
    ])
}

/// Outer width of a turn's card box: the pane minus one column, so the box never touches the
/// scrollbar.
fn card_box_width(width: u16) -> usize {
    usize::from(width)
        .saturating_sub(1)
        .max(8)
        .min(usize::from(width))
}

/// Width of the content between a card box's `│ ` and ` │`.
fn card_inner_width(width: u16) -> usize {
    card_box_width(width).saturating_sub(4).max(1)
}

/// Display columns of `s`, measured the way ratatui lays cells out.
fn cols(s: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(s)
}

/// Spans cut to at most `max` columns in total, the last one ending in `…` if anything was dropped.
/// Tabs become spaces first: a cell buffer gives `\t` no width, while the terminal would expand it
/// and push the box edge out.
fn fit_spans(spans: Vec<Span<'static>>, max: usize) -> Vec<Span<'static>> {
    let mut out = Vec::with_capacity(spans.len());
    let mut used = 0usize;
    for span in spans {
        let text = if span.content.contains('\t') {
            span.content.replace('\t', "    ")
        } else {
            span.content.into_owned()
        };
        let w = cols(&text);
        if used + w <= max {
            used += w;
            out.push(Span::styled(text, span.style));
            continue;
        }
        let clipped = clip_cols(&text, max - used);
        if !clipped.is_empty() {
            out.push(Span::styled(clipped, span.style));
        }
        break;
    }
    out
}

/// One row inside a card box: `│ ` + content padded to the inner width + ` │`. Content wider than
/// the box is cut with `…`, so no text can push the right edge out.
fn boxed_row(content: Vec<Span<'static>>, width: u16) -> Line<'static> {
    let inner = card_inner_width(width);
    let content = fit_spans(content, inner);
    let used: usize = content.iter().map(Span::width).sum();
    let mut spans = Vec::with_capacity(content.len() + 3);
    spans.push(Span::styled("│ ", subtle_border_style()));
    spans.extend(content);
    spans.push(Span::raw(" ".repeat(inner.saturating_sub(used))));
    spans.push(Span::styled(" │", subtle_border_style()));
    Line::from(spans)
}

/// `s` cut to at most `max` display columns, ending in `…` when anything was dropped. Cuts fall
/// between grapheme clusters, so an emoji with its variation selector or a letter with its combining
/// mark is kept or dropped whole.
fn clip_cols(s: &str, max: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    if cols(s) <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0usize;
    for g in s.graphemes(true) {
        let w = cols(g);
        if used + w + 1 > max {
            break;
        }
        out.push_str(g);
        used += w;
    }
    out.push('…');
    out
}

/// A call's head line, fitted to one row: `✓ #12 $ cargo test → exit 0 · 12 passed      4.2s`.
/// Only the mark carries status color, so a turn of twenty calls is not a wall of green; the name is
/// bold, the target plain, the result muted, and the duration right-aligned so durations line up.
/// When the row is too narrow the target and result are cut with `…` (`e` or `/show N` has the
/// rest) instead of wrapping under the box edge.
fn card_head_spans(head: &crate::repl::presentation::CardHead, inner: usize) -> Vec<Span<'static>> {
    use crate::repl::presentation::HeadStatus;
    let w = cols;
    let (mark_style, name_style, outcome_style) = match head.status {
        HeadStatus::Ok => (
            role_style_bold(ThemeRole::Success),
            role_style_bold(ThemeRole::Text),
            dim_style(),
        ),
        HeadStatus::Running => (
            role_style_bold(ThemeRole::Info),
            role_style_bold(ThemeRole::Text),
            dim_style(),
        ),
        HeadStatus::Failed | HeadStatus::Unresolved => (
            role_style_bold(ThemeRole::Error),
            role_style_bold(ThemeRole::Error),
            role_style(ThemeRole::Error),
        ),
    };
    // Nesting indents at most four levels; deeper calls keep the four-level indent.
    let indent = "  ".repeat(head.depth.min(4));
    let lead = format!("{indent}{} ", head.mark());
    let number = format!("#{} ", head.number);
    let mut label = head.label().to_string();
    let mut replay = if head.replay { " [replay]" } else { "" };
    // Under a tenth of a second rounds to `0.0s`, which says nothing; leave the column blank.
    let mut dur = head
        .duration
        .filter(|d| d.as_millis() >= 100)
        .map(|d| format!("  {:.1}s", d.as_secs_f64()))
        .unwrap_or_default();

    // When even the fixed parts do not fit (a narrow pane, a long MCP tool name), give up the
    // duration, then the replay tag, then cut the name; the mark and number always stay.
    let fixed_of = |label: &str, replay: &str, dur: &str| {
        w(&lead) + w(&number) + w(label) + w(replay) + w(dur)
    };
    if fixed_of(&label, replay, &dur) > inner {
        dur.clear();
    }
    if fixed_of(&label, replay, &dur) > inner {
        replay = "";
    }
    if fixed_of(&label, replay, &dur) > inner {
        label = clip_cols(&label, inner.saturating_sub(w(&lead) + w(&number)));
    }
    let fixed = fixed_of(&label, replay, &dur);
    let mut avail = inner.saturating_sub(fixed);
    // Target and result share what is left. The result keeps at least a third (it says what came
    // of the call); either side gives the other whatever it does not need.
    let target = if head.target.is_empty() {
        String::new()
    } else {
        format!(" {}", head.target)
    };
    let outcome = head
        .outcome
        .as_ref()
        .map(|o| format!(" → {o}"))
        .unwrap_or_default();
    let (tw, ow) = (w(&target), w(&outcome));
    let (t_max, o_max) = if tw + ow <= avail {
        (tw, ow)
    } else {
        let o_floor = (avail / 3).min(ow);
        let t_max = tw.min(avail.saturating_sub(o_floor));
        (t_max, avail.saturating_sub(t_max).min(ow))
    };
    let target = clip_cols(&target, t_max);
    avail = avail.saturating_sub(w(&target));
    let outcome = clip_cols(&outcome, o_max.min(avail));

    let mut spans = vec![
        Span::styled(lead, mark_style),
        Span::styled(number, dim_style()),
        Span::styled(label, name_style),
        Span::styled(target, role_style(ThemeRole::Text)),
        Span::styled(outcome, outcome_style),
        Span::styled(replay.to_string(), dim_style()),
    ];
    if !dur.is_empty() {
        let used: usize = spans.iter().map(Span::width).sum();
        let pad = inner.saturating_sub(used + w(&dur));
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(dur, dim_style()));
    }
    spans
}

/// A context notice (`context: summarized turns 3–9 …`) as a quiet full-width divider, so it reads
/// as a break in the session rather than as a message.
fn context_divider_line(text: &str, width: u16) -> Line<'static> {
    let total = card_box_width(width);
    let label = clip_cols(
        &format!(" {} ", crate::safe_text::safe_line(text)),
        total.saturating_sub(4),
    );
    let rest = total.saturating_sub(cols(&label));
    let left = 2.min(rest);
    Line::from(vec![
        Span::styled(glyph::HLINE.repeat(left), subtle_border_style()),
        Span::styled(label, dim_style()),
        Span::styled(glyph::HLINE.repeat(rest - left), subtle_border_style()),
    ])
}

/// Lay the chat out into row-units (see [`Item`]). Text wraps to the pane width; widgets get their
/// natural rendered height, capped so one chart can't fill the pane.
fn chat_items(app: &App, width: u16) -> Vec<Item<'_>> {
    use super::comb::{
        collect_turn_cells, detail_lines_for_call, layout_comb_rows, CombStatus, ToolCategory,
    };
    use crate::repl::presentation::Verbosity;

    let mut out: Vec<Item<'_>> = Vec::new();
    let wrap_w = width.max(8) as usize;
    let turns = turn_summaries(app);
    let mut opened_turns: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let msg_count = app.chat.len();
    let verbosity = app.verbosity();
    let mut idx = 0usize;
    while idx < msg_count {
        let msg = &app.chat[idx];
        // Group consecutive messages belonging to the same turn into a closed turn card box
        // topped by the B3 Micro-Wax Comb.
        if let Some(turn) = msg.turn {
            let mut turn_end = idx + 1;
            while turn_end < msg_count && app.chat[turn_end].turn == Some(turn) {
                turn_end += 1;
            }
            let summary = turns.get(&turn).copied().unwrap_or_default();
            let continued = !opened_turns.insert(turn);
            out.push(Item::Tagged(
                turn_header_line(turn, summary, continued, width),
                RowTag::TurnHeader(turn),
            ));

            let inner_w = card_inner_width(width);
            // Lock once per turn block and release before pushing anything that could re-enter.
            let (cells, details_by_call) = {
                let ledger_guard = app.calls.lock().ok();
                let ledger = ledger_guard.as_deref();
                let cells = collect_turn_cells(&app.chat, idx..turn_end, ledger);
                let mut per_call: Vec<(
                    usize,
                    Option<crate::repl::presentation::CardHead>,
                    Vec<super::comb::DetailRow>,
                    bool,
                )> = Vec::new();
                for cell in &cells {
                    let is_selected = app.selected_call == Some(cell.call_number);
                    let is_expanded = app.expanded_calls.contains(&cell.call_number);
                    let show_detail = match verbosity {
                        Verbosity::Verbose => {
                            ToolCategory::shows_code_in_verbose(&cell.tool_name)
                                || cell.status.is_alarm()
                                || is_selected
                                || is_expanded
                        }
                        Verbosity::Normal => {
                            cell.status.is_alarm()
                                || cell.status == CombStatus::Running
                                || is_selected
                                || is_expanded
                        }
                        Verbosity::Quiet => cell.status.is_alarm() || is_selected || is_expanded,
                    };
                    if !show_detail {
                        continue;
                    }
                    let include_passive = is_selected || is_expanded;
                    let head = ledger
                        .and_then(|l| l.get(cell.call_number))
                        .and_then(|card| {
                            crate::repl::presentation::card_head(
                                cell.call_number,
                                &card.event,
                                card.duration,
                            )
                        });
                    let detail_rows = ledger
                        .map(|l| {
                            detail_lines_for_call(
                                cell.call_number,
                                &cell.children,
                                l,
                                inner_w,
                                include_passive,
                            )
                        })
                        .unwrap_or_default();
                    per_call.push((
                        cell.call_number,
                        head,
                        detail_rows,
                        is_selected || is_expanded,
                    ));
                }
                (cells, per_call)
            };

            // 1. Render the B3 Micro-Wax Comb rows at the top of the turn box.
            let comb_rows = layout_comb_rows(
                &cells,
                inner_w,
                app.selected_call,
                app.comb_tick,
                app.visual.animations,
            );
            for crow in comb_rows {
                out.push(Item::CombRow(boxed_row(crow.spans, width), crow.bricks));
            }

            // 2. Render expanded / code / alarm / running call blocks below the comb.
            let mut rendered_calls: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            for (call_number, head, detail_rows, is_inspected) in details_by_call {
                rendered_calls.insert(call_number);
                let cell = cells.iter().find(|c| c.call_number == call_number);
                let chat_msg = cell.map(|c| &app.chat[c.chat_index]);

                if let Some(head) = &head {
                    let spans = card_head_spans(head, inner_w);
                    out.push(Item::Tagged(
                        boxed_row(spans, width),
                        RowTag::CardHead {
                            call_number,
                            boxed: true,
                        },
                    ));
                    for dr in detail_rows {
                        let line = boxed_row(dr.spans, width);
                        if is_inspected {
                            out.push(Item::Tagged(
                                line,
                                RowTag::CardDetail {
                                    call_number,
                                    boxed: true,
                                },
                            ));
                        } else {
                            out.push(Item::Line(line));
                        }
                    }
                    // For a running call in Normal mode, also show live streaming output tail.
                    if verbosity != Verbosity::Quiet {
                        if let Some(m) = chat_msg {
                            if cell.is_some_and(|c| c.status == CombStatus::Running) {
                                for cl in m.card_lines.iter().filter(|l| {
                                    l.kind == crate::repl::presentation::CardLineKind::Preview
                                }) {
                                    let style = card_line_style(cl.kind);
                                    for wl in textwrap::wrap(&cl.text, inner_w) {
                                        out.push(Item::Line(boxed_row(
                                            vec![Span::styled(wl.into_owned(), style)],
                                            width,
                                        )));
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(m) = chat_msg {
                    // Synthetic test card not backed by CallLedger: render its pre-baked lines.
                    for (line_idx, cl) in m.card_lines.iter().enumerate() {
                        let style = card_line_style(cl.kind);
                        for (wrap_idx, wl) in
                            textwrap::wrap(&cl.text, inner_w).into_iter().enumerate()
                        {
                            let line = boxed_row(vec![Span::styled(wl.into_owned(), style)], width);
                            if line_idx == 0 && wrap_idx == 0 {
                                out.push(Item::Tagged(
                                    line,
                                    RowTag::CardHead {
                                        call_number,
                                        boxed: true,
                                    },
                                ));
                            } else if is_inspected {
                                out.push(Item::Tagged(
                                    line,
                                    RowTag::CardDetail {
                                        call_number,
                                        boxed: true,
                                    },
                                ));
                            } else {
                                out.push(Item::Line(line));
                            }
                        }
                    }
                }
            }

            // 3. Render any standalone non-tool messages inside the turn (e.g. ungrouped Alert
            //    denial lines or nameless plain tool cards without a call_number).
            for m in &app.chat[idx..turn_end] {
                if m.role == Role::Tool && m.call_number.is_some() {
                    continue;
                }
                if m.role == Role::Alert
                    && m.call_number.is_some_and(|n| rendered_calls.contains(&n))
                {
                    // Already surfaced inline under the call's detail block via its audit trail.
                    continue;
                }
                if let Body::Text(t) = &m.body {
                    let style = line_style(m.role);
                    for wl in textwrap::wrap(t, inner_w.max(4)) {
                        out.push(Item::Line(boxed_row(
                            vec![Span::styled(wl.into_owned(), style)],
                            width,
                        )));
                    }
                }
            }

            out.push(Item::Line(turn_footer_line(width)));
            out.push(Item::Line(Line::raw("")));
            idx = turn_end;
            continue;
        }
        // Markdown, already rendered by the refresh pass — borrowed rather than rebuilt.
        if let Some(lines) = msg.cached_markdown(width) {
            out.extend(lines.iter().map(Item::Cached));
            out.push(Item::Line(Line::raw("")));
            idx += 1;
            continue;
        }
        // Streaming assistant prose: completed top-level blocks render as styled markdown while
        // the single open (incomplete) block renders raw and dim so unclosed fences never flicker.
        if let Some((completed, open)) = msg.streaming_parts(width) {
            out.extend(completed.iter().map(Item::Cached));
            if !completed.is_empty() && !open.is_empty() {
                out.push(Item::Line(Line::raw("")));
            }
            if !open.is_empty() {
                let open_style = if completed.is_empty() {
                    line_style(msg.role)
                } else {
                    dim_style()
                };
                for wl in textwrap::wrap(&open, wrap_w.max(4)) {
                    out.push(Item::Line(Line::styled(wl.into_owned(), open_style)));
                }
            }
            out.push(Item::Line(Line::raw("")));
            idx += 1;
            continue;
        }
        match &msg.body {
            // Finished assistant prose renders as markdown (010): the model writes it either way, so
            // showing it raw just litters the pane with `#` and `**`. Still-streaming prose stays
            // raw — an unclosed fence would make a half-written message flicker between code block
            // and paragraph on every delta.
            Body::Text(t) if msg.role == Role::Assistant && msg.done => {
                out.extend(
                    super::markdown::render(t, width)
                        .into_iter()
                        .map(Item::Line),
                );
            }
            // Markdown the sender declared as such (a skill body), regardless of role.
            Body::Markdown(t) => {
                out.extend(
                    super::markdown::render(t, width)
                        .into_iter()
                        .map(Item::Line),
                );
            }
            Body::Text(_) if !msg.card_lines.is_empty() => {
                let body_w = wrap_w.max(4);
                let head = msg
                    .call_number
                    .filter(|_| {
                        matches!(
                            msg.card_lines[0].kind,
                            crate::repl::presentation::CardLineKind::Running
                                | crate::repl::presentation::CardLineKind::Success
                                | crate::repl::presentation::CardLineKind::Error
                        )
                    })
                    .and_then(|n| {
                        let ledger = app.calls.lock().ok()?;
                        let card = ledger.get(n)?;
                        crate::repl::presentation::card_head(n, &card.event, card.duration)
                    });
                let skip = usize::from(head.is_some());
                if let Some(head) = &head {
                    let spans = card_head_spans(head, body_w);
                    let line = Line::from(spans);
                    if let Some(call_number) = msg.call_number {
                        out.push(Item::Tagged(
                            line,
                            RowTag::CardHead {
                                call_number,
                                boxed: false,
                            },
                        ));
                    } else {
                        out.push(Item::Line(line));
                    }
                }
                for (line_idx, card_line) in msg.card_lines.iter().skip(skip).enumerate() {
                    let style = card_line_style(card_line.kind);
                    for (wrap_idx, wl) in textwrap::wrap(&card_line.text, body_w)
                        .into_iter()
                        .enumerate()
                    {
                        let line = Line::styled(wl.into_owned(), style);
                        if skip == 0 && line_idx == 0 && wrap_idx == 0 {
                            if let Some(call_number) = msg.call_number {
                                out.push(Item::Tagged(
                                    line,
                                    RowTag::CardHead {
                                        call_number,
                                        boxed: false,
                                    },
                                ));
                                continue;
                            }
                        }
                        out.push(Item::Line(line));
                    }
                }
                if let Some(num) = msg.call_number {
                    let expanded = app.expanded_detail_lines(num);
                    if !expanded.is_empty() {
                        let detail_w = body_w.saturating_sub(2).max(1);
                        for dl in expanded {
                            for wl in textwrap::wrap(&dl, detail_w) {
                                out.push(Item::Tagged(
                                    Line::styled(format!("  {wl}"), dim_style()),
                                    RowTag::CardDetail {
                                        call_number: num,
                                        boxed: false,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            Body::Text(t) if msg.role == Role::System && t.starts_with("context: ") => {
                out.push(Item::Tagged(
                    context_divider_line(t, width),
                    RowTag::ContextDivider(idx),
                ));
            }
            Body::Text(t) => {
                let style = line_style(msg.role);
                // The operator's own words get a gutter marker instead of a text prefix: `❯` in the
                // accent on the first row, a matching indent on wrapped rows so the message reads as
                // one block. Everything else is unmarked — tool lines already carry ▸/✓/✗ from the
                // reducer, and marking every row marks nothing.
                let user = msg.role == Role::User;
                let body_w = if user {
                    wrap_w.saturating_sub(2)
                } else {
                    wrap_w
                };
                for (i, wl) in textwrap::wrap(t, body_w.max(4)).into_iter().enumerate() {
                    let line = match (user, i) {
                        (true, 0) => Line::from(vec![
                            Span::styled("❯ ", role_style(ThemeRole::Accent)),
                            Span::styled(wl.into_owned(), style),
                        ]),
                        (true, _) => {
                            Line::from(vec![Span::raw("  "), Span::styled(wl.into_owned(), style)])
                        }
                        _ => Line::styled(wl.into_owned(), style),
                    };
                    out.push(Item::Line(line));
                }
            }
            Body::Mascot => out.push(Item::Mascot),
            Body::Widget(spec, effect) => {
                let h = crate::viz::buffer_render::spec_height(spec, width)
                    .clamp(1, MAX_INLINE_WIDGET_ROWS);
                out.push(Item::Widget(spec, h, effect.as_ref()));
            }
        }
        out.push(Item::Line(Line::raw(""))); // blank between messages
        idx += 1;
    }
    out
}

/// Render a single absolute chat-flow row into a 1-row [`Buffer`] at the current viewport width
/// (used for double-click word boundary detection).
pub(crate) fn chat_row_buffer(app: &App, abs_row: usize) -> Option<Buffer> {
    let width = app.chat_viewport.area.width.max(1);
    let items = chat_items(app, width);
    let mut y = 0usize;
    for item in &items {
        let h = usize::from(item.height());
        let end = y.saturating_add(h);
        if abs_row >= y && abs_row < end {
            return match item {
                Item::Line(l) | Item::Tagged(l, _) | Item::CombRow(l, _) => {
                    Some(render_line_to_buffer(l, width))
                }
                Item::Cached(l) => Some(render_line_to_buffer(l, width)),
                Item::Widget(spec, wh, _) => {
                    let full = Rect::new(0, 0, width, (*wh).max(1));
                    let mut scratch = Buffer::empty(full);
                    crate::viz::buffer_render::render_into(spec, full, &mut scratch);
                    let src_y = (abs_row - y) as u16;
                    let mut row_buf = Buffer::empty(Rect::new(0, 0, width, 1));
                    for x in 0..width {
                        row_buf[(x, 0)] = scratch[(x, src_y)].clone();
                    }
                    Some(row_buf)
                }
                Item::Mascot => Some(Buffer::empty(Rect::new(0, 0, width, 1))),
            };
        }
        y = end;
    }
    None
}

/// Extract the plain text covered by `selection` from the current chat layout, trimming trailing
/// padding spaces on each line and handling wide/Unicode cells cleanly.
pub(crate) fn extract_selection_text(app: &App, selection: ChatSelection) -> String {
    if !selection.active {
        return String::new();
    }
    let width = app.chat_viewport.area.width.max(1);
    let max_col = width.saturating_sub(1);
    let (start, end) = selection.bounds();
    let items = chat_items(app, width);
    let mut lines: Vec<String> = Vec::new();
    let mut y = 0usize;

    for item in &items {
        let h = usize::from(item.height());
        let item_end = y.saturating_add(h);
        if item_end <= start.row {
            y = item_end;
            continue;
        }
        if y > end.row {
            break;
        }
        let first_r = y.max(start.row);
        let last_r = (item_end - 1).min(end.row);
        match item {
            Item::Line(l) | Item::Tagged(l, _) | Item::CombRow(l, _) => {
                let buf = render_line_to_buffer(l, width);
                let col_start = if first_r == start.row { start.col } else { 0 };
                let col_end = if first_r == end.row {
                    end.col.min(max_col)
                } else {
                    max_col
                };
                lines.push(extract_row_slice(&buf, 0, col_start, col_end));
            }
            Item::Cached(l) => {
                let buf = render_line_to_buffer(l, width);
                let col_start = if first_r == start.row { start.col } else { 0 };
                let col_end = if first_r == end.row {
                    end.col.min(max_col)
                } else {
                    max_col
                };
                lines.push(extract_row_slice(&buf, 0, col_start, col_end));
            }
            Item::Widget(spec, wh, _) => {
                let full = Rect::new(0, 0, width, (*wh).max(1));
                let mut scratch = Buffer::empty(full);
                crate::viz::buffer_render::render_into(spec, full, &mut scratch);
                for r in first_r..=last_r {
                    let col_start = if r == start.row { start.col } else { 0 };
                    let col_end = if r == end.row {
                        end.col.min(max_col)
                    } else {
                        max_col
                    };
                    lines.push(extract_row_slice(
                        &scratch,
                        (r - y) as u16,
                        col_start,
                        col_end,
                    ));
                }
            }
            Item::Mascot => {
                for _ in first_r..=last_r {
                    lines.push(String::new());
                }
            }
        }
        y = item_end;
    }

    lines.join("\n")
}

/// Render the right-hand panel column (008-grid-tui, US2 T028): each live panel a bordered block
/// titled with its id, stacked in insertion order and given an equal share of the column height. The
/// panel's widget is drawn richly (truecolor) into the block's inner rect via `buffer_render`, which
/// clips any overflow to the region (FR-012).
/// Smallest useful panel: its gutter label plus two content rows.
const MIN_PANEL_ROWS: u16 = 3;

/// How wide the panel column may be: 008's own sizing, narrowed by the visual level's cap (FR-011).
///
/// `min(level_cap, 008_cap)` per contracts/visual-levels.md — the level narrows the budget, it never
/// widens it. 008's own "this widget needs at least N columns" script error still fires afterward on
/// whatever budget survives; the cap changes how much room there is, not whether the check runs.
///
/// Note that 008's 50-column ceiling binds before either level cap on any terminal wide enough for a
/// two-pane layout (≥120 cols ⇒ ⌊w/3⌋ ≥ 40, and the base is clamped to 50), so `panels-wide` widens
/// nothing there today. It is not dead: it still separates the tiers on narrower surfaces, and it is
/// the tier that admits `Overlay` requests one step below takeover.
fn dock_width(app: &App, cols: u16) -> u16 {
    app.ui_prefs.dock_width.map_or_else(
        || panel_column_width(cols, app.visual.level),
        |w| {
            w.max(20)
                .min(cols.saturating_sub(20))
                .min(crate::visual_gate::panel_width_cap(app.visual.level, cols))
        },
    )
}

pub(crate) fn panel_column_width(cols: u16, level: crate::config::VisualLevel) -> u16 {
    let base = (cols / 3).clamp(30, 50).min(cols.saturating_sub(20));
    base.min(crate::visual_gate::panel_width_cap(level, cols))
}

/// The drawable regions this layout offers, published for the render tool's fit checks
/// (008-grid-tui). Derived with the *same* constants `view` lays out with, so the tool can never
/// accept a widget this renderer would then have to mangle.
pub fn viewport_for(app: &App) -> crate::viz::viewport::Viewport {
    let (cols, rows) = app.size;
    // Mirror `view`: header(1) + input (`input_height`) + footer(1) are chrome; the rest is the body.
    let body_rows = rows.saturating_sub(2 + input_height(app, cols, rows));
    let two_pane = app.layout_mode == LayoutMode::TwoPane && !app.panels.is_empty();

    let (inline_cols, panel_w) = if two_pane {
        let pw = dock_width(app, cols);
        (cols.saturating_sub(pw), pw)
    } else if app.layout_mode == LayoutMode::TwoPane {
        // No panels yet, but a column *would* be carved out as soon as one appears.
        (cols, dock_width(app, cols))
    } else {
        (cols, 0)
    };

    // How many more MIN_PANEL_ROWS-sized panels the column can seat.
    let used: u16 = (app.panels.len() as u16).saturating_mul(MIN_PANEL_ROWS);
    let panel_slots_free = body_rows.saturating_sub(used) / MIN_PANEL_ROWS.max(1);

    crate::viz::viewport::Viewport {
        cols,
        rows,
        // Net of `render_chat`'s scrollbar gutter, or the tool would accept a widget one column
        // wider than the flow can actually draw (010). `cols` above stays the true terminal width.
        inline_cols: inline_cols.saturating_sub(CHAT_GUTTER),
        // Interior width of a panel, net of its border.
        panel_cols: panel_w.saturating_sub(2),
        panel_slots_free,
        live_panels: app.panels.iter().map(|(id, _)| id.to_string()).collect(),
        full_screen: true,
        constrained: true,
    }
}

/// Draw the right-hand panel dock, then let each rendered panel claim its tachyonfx transition.
///
/// Smart Hybrid Dock (Cockpit v2):
/// - Crisp left hairline separator (`│`), accent when focused so focus is unmistakable.
/// - With multiple panels, if `!dock_zoom` and `len <= 4` and every panel fits at its natural
///   content height, all panels render stacked tightly — zero empty 20-row voids.
/// - On overflow or when zoomed (`z`), switches seamlessly to a tabbed dock (`1..9` / `j/k`) where
///   the active panel owns the column and nothing is hidden behind `+N more`.
fn render_panels(app: &mut App, frame: &mut Frame<'_>, area: Rect) {
    if app.panels.is_empty() || area.height == 0 || area.width == 0 {
        return;
    }
    let focused = app.focus == Focus::Panels;

    // Subtle left hairline divider between chat and dock (lights up in accent when dock has focus).
    let dock_area = if area.width > 3 {
        let div_style = if focused {
            role_style(ThemeRole::Accent)
        } else {
            subtle_border_style()
        };
        let buf = frame.buffer_mut();
        for y in area.top()..area.bottom() {
            let cell = &mut buf[(area.x, y)];
            cell.set_symbol("│");
            cell.set_style(div_style);
        }
        Rect {
            x: area.x + 1,
            width: area.width - 1,
            ..area
        }
    } else {
        area
    };

    if app.panels.len() > 1 {
        render_hybrid_dock(app, frame, dock_area);
        return;
    }

    let inner_w = dock_area.width.saturating_sub(1).max(1);
    let mut placed: Vec<(String, PanelArea)> = Vec::new();
    let (id, collapsed, pinned) = {
        let p = app.panels.get_at(0).expect("panel exists");
        (p.id.clone(), p.collapsed, p.pinned)
    };
    let original = app.panels.get(&id).expect("panel exists this frame");
    let resolved = original
        .contains_telemetry()
        .then(|| super::telemetry::resolve(app, original));
    let spec = resolved.as_ref().unwrap_or(original);
    let h = if collapsed {
        1
    } else if app.dock_zoom {
        dock_area.height.max(MIN_PANEL_ROWS)
    } else {
        let desired = crate::viz::buffer_render::spec_height(spec, inner_w).saturating_add(1);
        // The sheet can hand this fewer than `MIN_PANEL_ROWS` rows; `clamp` panics on min > max.
        desired.clamp(MIN_PANEL_ROWS.min(dock_area.height), dock_area.height)
    };
    let rect = Rect::new(dock_area.x, dock_area.y, dock_area.width, h);
    app.dock_hits.push(super::app::DockHit {
        panel_idx: 0,
        panel_id: id.clone(),
        area: rect,
    });
    let marker = if collapsed {
        glyph::HEX
    } else {
        glyph::HEX_FILLED
    };
    let label_rect = Rect::new(rect.x, rect.y, rect.width, 1);
    paint_surface_row(frame, label_rect);
    let rv = |s: Style| {
        if focused {
            s.add_modifier(ratatui::style::Modifier::REVERSED)
        } else {
            s
        }
    };
    let mut label = vec![
        Span::styled(" ", surface_style(ThemeRole::Dim)),
        Span::styled(marker, rv(surface_style(ThemeRole::Info))),
    ];
    if pinned {
        label.push(Span::styled(" ◆", rv(surface_style(ThemeRole::Info))));
    }
    label.push(Span::styled(
        format!(" {id}"),
        rv(pill_style(ThemeRole::Accent)),
    ));
    if collapsed {
        label.push(Span::styled(" ⋯", rv(surface_style(ThemeRole::Dim))));
    }
    frame.render_widget(Paragraph::new(Line::from(label)), label_rect);
    if !collapsed && h > 1 {
        let inner = Rect::new(rect.x + 1, rect.y + 1, inner_w, h - 1);
        if inner.width > 0 && inner.height > 0 {
            crate::viz::buffer_render::render_into(spec, inner, frame.buffer_mut());
        }
        placed.push((id, PanelArea { outer: rect, inner }));
    }

    let visual = app.visual;
    for (pid, at) in placed {
        if let Some(panel) = app.panels.get_mut(&pid) {
            panels::register_transition(panel, &mut app.effects, at, visual);
            panels::snapshot_render(panel, at.inner, frame.buffer_mut());
        }
    }
}

/// Smart Hybrid Dock: numbered tab strip on top + either tight auto-split stacking (when ≤4 panels
/// fit comfortably) or single active-tab view (on overflow or manual zoom `z`).
fn render_hybrid_dock(app: &mut App, frame: &mut Frame<'_>, area: Rect) {
    let entries: Vec<(String, bool, bool)> = app
        .panels
        .iter_panels()
        .map(|p| (p.id.clone(), p.collapsed, p.pinned))
        .collect();
    let len = entries.len();
    let active = app.panel_sel.min(len.saturating_sub(1));
    app.panel_sel = active;
    let focused = app.focus == Focus::Panels;
    let inner_w = area.width.saturating_sub(1).max(1);

    let content = Rect {
        y: area.y.saturating_add(1),
        height: area.height.saturating_sub(1),
        ..area
    };

    // Measure natural heights to decide whether auto-split fits cleanly without clipping.
    let heights: Vec<u16> = entries
        .iter()
        .map(|(id, collapsed, _)| {
            if *collapsed {
                1
            } else {
                let original = app.panels.get(id).expect("panel exists");
                let resolved = original
                    .contains_telemetry()
                    .then(|| super::telemetry::resolve(app, original));
                let spec = resolved.as_ref().unwrap_or(original);
                crate::viz::buffer_render::spec_height(spec, inner_w).max(MIN_PANEL_ROWS - 1)
            }
        })
        .collect();
    // In split mode each panel gets its content height + 1 subtle label row (first panel shares
    // the tab strip, subsequent panels get a 1-row `⬢ id` header).
    let split_needed: u16 = heights.iter().copied().sum::<u16>() + (len.saturating_sub(1) as u16);
    let use_split = !app.dock_zoom && len <= 4 && split_needed <= content.height;

    // Render top dock tab strip on surface_bg().
    let strip_rect = Rect::new(area.x, area.y, area.width, 1);
    paint_surface_row(frame, strip_rect);

    let mode_badge = if app.dock_zoom {
        " zoom "
    } else if use_split {
        " split "
    } else {
        ""
    };
    let badge_w = mode_badge.chars().count();
    let strip_budget = usize::from(area.width).saturating_sub(badge_w + 1);

    let tab_text = |i: usize| {
        let marker = if entries[i].2 {
            "◆"
        } else if entries[i].1 {
            glyph::HEX
        } else if i == active {
            glyph::HEX_FILLED
        } else {
            glyph::HEX
        };
        format!("{marker} {}:{}", i + 1, entries[i].0)
    };
    let full_width: usize = entries
        .iter()
        .enumerate()
        .map(|(i, _)| tab_text(i).chars().count() + 2)
        .sum::<usize>()
        + len.saturating_sub(1);

    let mut spans: Vec<Span<'static>> = vec![Span::styled(" ", surface_style(ThemeRole::Dim))];
    let mut used = 1usize;
    if full_width <= strip_budget {
        for (i, (id, _, _)) in entries.iter().enumerate() {
            if i > 0 {
                spans.push(Span::styled(" ", surface_style(ThemeRole::Dim)));
                used += 1;
            }
            let selected = i == active;
            let text = format!(" {} ", tab_text(i));
            let tab_w = text.chars().count();
            app.dock_hits.push(super::app::DockHit {
                panel_idx: i,
                panel_id: id.clone(),
                area: Rect::new(
                    strip_rect.x.saturating_add(used as u16),
                    strip_rect.y,
                    tab_w as u16,
                    1,
                ),
            });
            used += tab_w;
            let mut style = if selected {
                pill_style(ThemeRole::Accent)
            } else {
                surface_style(ThemeRole::Dim)
            };
            if selected && focused {
                style = style.add_modifier(ratatui::style::Modifier::REVERSED);
            }
            spans.push(Span::styled(text, style));
        }
    } else {
        let mut style = pill_style(ThemeRole::Accent);
        if focused {
            style = style.add_modifier(ratatui::style::Modifier::REVERSED);
        }
        let head = format!(" {} ", tab_text(active));
        let pos = format!(" {}/{} · j/k", active + 1, len);
        used += head.chars().count() + pos.chars().count();
        spans.push(Span::styled(head, style));
        spans.push(Span::styled(pos, surface_style(ThemeRole::Dim)));
    }
    if !mode_badge.is_empty() && used + badge_w <= usize::from(area.width) {
        let gap = usize::from(area.width).saturating_sub(used + badge_w);
        spans.push(Span::styled(" ".repeat(gap), surface_style(ThemeRole::Dim)));
        spans.push(Span::styled(
            mode_badge.to_string(),
            surface_style(ThemeRole::Dim),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), strip_rect);

    if content.height == 0 || content.width == 0 {
        return;
    }

    let mut placed: Vec<(String, PanelArea)> = Vec::new();
    if use_split {
        let mut y = content.y;
        for (i, (id, collapsed, pinned)) in entries.iter().enumerate() {
            let remaining = content.bottom().saturating_sub(y);
            if remaining == 0 {
                break;
            }
            let panel_top = y;
            // Show a compact gutter label for every panel after the first (or if collapsed).
            if i > 0 || *collapsed {
                let is_sel = focused && i == active;
                let m = if *pinned {
                    "◆"
                } else if *collapsed {
                    glyph::HEX
                } else {
                    glyph::HEX_FILLED
                };
                let mut lstyle = if is_sel {
                    pill_style(ThemeRole::Accent)
                } else {
                    dim_style()
                };
                if is_sel {
                    lstyle = lstyle.add_modifier(ratatui::style::Modifier::REVERSED);
                }
                let mut row_spans = vec![Span::raw(" "), Span::styled(format!("{m} {id}"), lstyle)];
                if *collapsed {
                    row_spans.push(Span::styled(" ⋯", dim_style()));
                }
                frame.render_widget(
                    Paragraph::new(Line::from(row_spans)),
                    Rect::new(content.x, y, content.width, 1),
                );
                y = y.saturating_add(1);
                if *collapsed {
                    app.dock_hits.push(super::app::DockHit {
                        panel_idx: i,
                        panel_id: id.clone(),
                        area: Rect::new(content.x, panel_top, content.width, 1),
                    });
                    continue;
                }
            }
            let h = heights[i].min(content.bottom().saturating_sub(y));
            if h == 0 {
                break;
            }
            let inner = Rect::new(content.x.saturating_add(1), y, inner_w, h);
            let outer = Rect::new(content.x, y, content.width, h);
            app.dock_hits.push(super::app::DockHit {
                panel_idx: i,
                panel_id: id.clone(),
                area: Rect::new(content.x, panel_top, content.width, (y + h) - panel_top),
            });
            {
                let original = app.panels.get(id).expect("panel exists");
                let resolved = original
                    .contains_telemetry()
                    .then(|| super::telemetry::resolve(app, original));
                let spec = resolved.as_ref().unwrap_or(original);
                crate::viz::buffer_render::render_into(spec, inner, frame.buffer_mut());
            }
            placed.push((id.clone(), PanelArea { outer, inner }));
            y = y.saturating_add(h);
        }
    } else {
        let (id, collapsed, _) = &entries[active];
        if *collapsed {
            frame.render_widget(
                Paragraph::new(Line::styled(
                    format!(" ⋯ {id} collapsed — Space to open"),
                    dim_style(),
                )),
                Rect::new(content.x, content.y, content.width, 1),
            );
            return;
        }
        let h = if app.dock_zoom {
            content.height
        } else {
            // A short sheet leaves fewer than `MIN_PANEL_ROWS` rows; `clamp` panics on min > max.
            heights[active].clamp(MIN_PANEL_ROWS.min(content.height), content.height)
        };
        let inner = Rect::new(content.x.saturating_add(1), content.y, inner_w, h);
        let outer = Rect::new(content.x, content.y, content.width, h);
        app.dock_hits.push(super::app::DockHit {
            panel_idx: active,
            panel_id: id.clone(),
            area: outer,
        });
        {
            let original = app.panels.get(id).expect("panel exists this frame");
            let resolved = original
                .contains_telemetry()
                .then(|| super::telemetry::resolve(app, original));
            let spec = resolved.as_ref().unwrap_or(original);
            crate::viz::buffer_render::render_into(spec, inner, frame.buffer_mut());
        }
        placed.push((id.clone(), PanelArea { outer, inner }));
    }

    let visual = app.visual;
    for (id, at) in placed {
        if let Some(panel) = app.panels.get_mut(&id) {
            panels::register_transition(panel, &mut app.effects, at, visual);
            panels::snapshot_render(panel, at.inner, frame.buffer_mut());
        }
    }
}

fn card_line_style(kind: crate::repl::presentation::CardLineKind) -> Style {
    use crate::repl::presentation::CardLineKind;
    match kind {
        CardLineKind::Success | CardLineKind::DiffAdd => role_style(ThemeRole::Success),
        CardLineKind::Error | CardLineKind::DiffDel => role_style(ThemeRole::Error),
        CardLineKind::Denial => role_style_bold(ThemeRole::Error),
        CardLineKind::Running => role_style(ThemeRole::Info),
        CardLineKind::Preview | CardLineKind::Detail | CardLineKind::Audit => dim_style(),
    }
}

fn line_style(role: Role) -> Style {
    match role {
        // Weight distinguishes the operator's words; the accent lives in the `❯` gutter marker so
        // a long user message doesn't become a wall of accent color.
        Role::User => role_style_bold(ThemeRole::Text),
        Role::Assistant => role_style(ThemeRole::Text),
        Role::System => dim_style(),
        Role::Tool => dim_style(),
        Role::Alert => role_style_bold(ThemeRole::Error),
    }
}

fn too_small(frame: &mut Frame<'_>, area: Rect) {
    let msg = Paragraph::new("terminal too small (min 40×10)")
        .alignment(Alignment::Center)
        .style(dim_style());
    frame.render_widget(msg, center(area, 32, 1));
}

fn render_help(frame: &mut Frame<'_>, area: Rect) -> Rect {
    let key_col = 13usize;
    let keys = [
        ("Enter", "send message (Shift+Enter: newline)"),
        ("↑ ↓  wheel", "scroll chat / move in multi-line input"),
        ("Ctrl-P/N", "previous / next input history"),
        ("PgUp/Dn gg G", "page chat · top / bottom"),
        ("Tab / ⇧Tab", "cycle focus forward / backward"),
        ("F5", "changes · click an edit to review it"),
        #[cfg(feature = "ghostty")]
        ("F4", "toggle output · drag top border to resize"),
        #[cfg(all(feature = "ghostty", target_os = "linux"))]
        ("F6/F7/F8", "new shell / next tab / close shell"),
        ("Ctrl-K  :", "open command palette (themes, dock, viz)"),
        ("Ctrl-O  v", "toggle quiet Micro-Wax comb / verbose code"),
        ("←→ click e", "step/click comb cell · expand call detail"),
        ("p", "toggle panel overlay (narrow layouts)"),
        ("j k h l 1-9", "dock focus: switch tab"),
        ("P  [ ]  a", "dock focus: pin · reorder · ask about panel"),
        ("z  Space  x", "dock focus: zoom · collapse · close"),
        ("y  m", "yank selection · toggle mouse capture"),
        (
            "drag / 2×·3×",
            "select & copy chat text (Shift+drag: native)",
        ),
        ("? Esc", "close help · clear peek · cancel turn"),
        ("q  Ctrl-C", "quit (Ctrl-C twice while working)"),
        ("Ctrl-Z", "suspend (fg to resume)"),
    ];
    // No inner heading: the box's " help " title already names it, and two labels for one popup is
    // exactly the duplicate-signal clutter the design doc tells us to cut.
    let mut lines = Vec::new();
    for (k, desc) in keys {
        lines.push(Line::from(vec![
            Span::styled(format!(" {k:<key_col$}"), role_style(ThemeRole::Accent)),
            Span::styled(desc.to_string(), Style::default()),
        ]));
    }
    // Wide enough for the longest binding line (plus borders and a right pad) — a fixed width
    // clipped descriptions mid-word on the very screen that exists to explain things.
    let w = keys
        .iter()
        .map(|(k, d)| 1 + key_col.max(k.chars().count()) + d.chars().count())
        .max()
        .unwrap_or(44) as u16
        + 3;
    let popup = center(area, w, (lines.len() as u16) + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(role_style(ThemeRole::Info))
                .title(Span::styled(" help ", role_style_bold(ThemeRole::Info))),
        ),
        popup,
    );
    popup
}

/// What marks a wrapped row as the continuation of the one above it.
const CONSENT_CONTINUATION: &str = "    ↳ ";

/// Break one consent line into rows of at most `width` columns.
///
/// Broken at the column, not at a word: a path or a hostname has no spaces, and the part that
/// matters — the access mode after a path, the registrable domain of a host — is at its end. Every
/// continuation row carries [`CONSENT_CONTINUATION`], so a long value cannot wrap into something
/// that reads as a capability row of its own.
fn wrap_consent_line(line: &str, width: usize) -> Vec<String> {
    use unicode_width::UnicodeWidthChar;
    let mut rows = Vec::new();
    let mut row = String::new();
    let (mut used, mut budget) = (0usize, width.max(1));
    for ch in line.chars() {
        let w = ch.width().unwrap_or(0);
        if used > 0 && used + w > budget {
            rows.push(std::mem::replace(
                &mut row,
                CONSENT_CONTINUATION.to_string(),
            ));
            used = 0;
            budget = width.saturating_sub(cols(CONSENT_CONTINUATION)).max(1);
        }
        row.push(ch);
        used += w;
    }
    rows.push(row);
    rows
}

/// A consent question (024 T059): the request, one capability per line, and the two answers. Drawn
/// last so nothing covers it; the lines were made safe by `ConsentRequest::render_lines`.
///
/// Nothing the operator is asked to grant may be off screen without saying so: long lines wrap, and
/// a request taller than the screen is paged, with a row that counts what is still below. The
/// answers always have the last row to themselves, and `y` is offered — and accepted, see
/// [`crate::tui::app::ConsentModal::grantable`] — only once the last row of the request has been
/// drawn.
fn render_consent(
    frame: &mut Frame<'_>,
    area: Rect,
    modal: &mut crate::tui::app::ConsentModal,
) -> Rect {
    const GRANT: &str = " grant (within the ceiling)   ";
    let longest = modal
        .lines
        .iter()
        .map(|l| cols(l) + 1)
        .max()
        .unwrap_or(0)
        .max(2 + GRANT.len() + "n Esc refuse".len());
    let w = u16::try_from(longest + 3)
        .unwrap_or(u16::MAX)
        .min(area.width);
    // Two border columns and the one-column left margin.
    let text_w = usize::from(w).saturating_sub(3).max(1);
    let rows: Vec<String> = modal
        .lines
        .iter()
        .flat_map(|l| wrap_consent_line(l, text_w))
        .collect();

    // Inside the border: the request, then the answers on a row of their own. A request that
    // does not fit gives up one more row to the marker that says how much is out of view.
    let inner_h = usize::from(area.height.saturating_sub(2));
    let paged = rows.len() + 1 > inner_h;
    let room = if paged {
        inner_h.saturating_sub(2)
    } else {
        rows.len()
    };
    let first = usize::from(modal.scroll).min(rows.len().saturating_sub(room));
    let below = rows.len().saturating_sub(first + room);
    modal.scroll = u16::try_from(first).unwrap_or(u16::MAX);
    modal.page = u16::try_from(room).unwrap_or(u16::MAX).max(1);
    // Only a frame with room for the answers row and at least one row of the request counts.
    if below == 0 && (room > 0 || rows.is_empty()) && inner_h > room {
        modal.shown_in_full = true;
    }

    let mut lines: Vec<Line<'_>> = rows
        .iter()
        .skip(first)
        .take(room)
        .map(|l| Line::from(Span::styled(format!(" {l}"), Style::default())))
        .collect();
    if paged {
        let marker = if below > 0 {
            format!(" ↓ {below} more · ↓ PgDn")
        } else {
            format!(" ↑ {first} above · ↑ PgUp")
        };
        lines.push(Line::from(Span::styled(marker, dim_style())));
    } else if rows.len() + 2 <= inner_h {
        lines.push(Line::from(""));
    }
    let refuse = [
        Span::styled("n Esc", role_style_bold(ThemeRole::Accent)),
        Span::styled(" refuse", Style::default()),
    ];
    let mut answers = if !modal.shown_in_full {
        vec![Span::styled(" read it all to grant   ", dim_style())]
    } else if text_w + 1 >= 2 + GRANT.len() + "n Esc refuse".len() {
        vec![
            Span::styled(" y", role_style_bold(ThemeRole::Accent)),
            Span::styled(GRANT, Style::default()),
        ]
    } else {
        vec![
            Span::styled(" y", role_style_bold(ThemeRole::Accent)),
            Span::styled(" grant   ", Style::default()),
        ]
    };
    answers.extend(refuse);
    lines.push(Line::from(answers));

    let popup = center(area, w, u16::try_from(lines.len() + 2).unwrap_or(u16::MAX));
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(role_style(ThemeRole::Accent))
                .title(Span::styled(
                    " consent ",
                    role_style_bold(ThemeRole::Accent),
                )),
        ),
        popup,
    );
    popup
}

/// A `w×h` rectangle centered in `area` (clamped to it).
fn center(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_spec::RenderSpec;
    use crate::tools::ToolResult;
    use crate::tui::app::update;
    use crate::tui::chat::{ChatMessage, Role};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    #[test]
    fn long_model_names_do_not_hide_mascot_status_on_narrow_terminals() {
        let mut app = App::new(40, 24).with_model("provider/".repeat(12));
        app.mascot_mood = crate::viz::bee::Mood::Concerned;
        let screen = render(&mut app, 40, 24);
        let header = screen.lines().next().unwrap();
        assert!(header.contains("bee"));
        assert!(header.contains("needs attention"));
    }

    #[test]
    fn mascot_status_remains_visible_after_the_sprite_scrolls_away() {
        use crate::tui::app::update;
        use crate::tui::events::SessionEvent;
        use crate::tui::message::Message;
        let mut app = App::new(80, 24);
        app.chat.push(ChatMessage::mascot());
        app.chat
            .push(ChatMessage::text(Role::System, "history\n".repeat(60)));
        update(&mut app, Message::ExchangeStarted);
        update(
            &mut app,
            Message::session(SessionEvent::ToolCall {
                name: "search".into(),
                arguments: serde_json::json!({}),
            }),
        );
        assert!(render(&mut app, 80, 24)
            .lines()
            .next()
            .unwrap()
            .contains("running tool"));
        assert_eq!(app.mascot_tick(), None);
        update(
            &mut app,
            Message::session(SessionEvent::Error("provider offline".into())),
        );
        update(
            &mut app,
            Message::ExchangeFinished(crate::repl::ExchangeOutcome::ApiError("offline".into())),
        );
        let screen = render(&mut app, 80, 24);
        assert!(screen.lines().next().unwrap().contains("needs attention"));
        assert!(
            screen.contains("error: provider offline"),
            "the real error remains readable"
        );
    }

    #[test]
    fn mascot_moves_only_while_visible_and_respects_motion_off() {
        use std::time::Duration;
        let mut app = App::new(80, 24);
        app.chat.push(ChatMessage::mascot());
        let resting = render(&mut app, 80, 24);
        assert_eq!(app.mascot_tick(), Some(Duration::from_millis(120)));
        app.dt = Duration::from_millis(120);
        assert_ne!(
            render(&mut app, 80, 24),
            resting,
            "wings change on a real redraw"
        );

        app.help_open = true;
        let paused = app.mascot_elapsed;
        render(&mut app, 80, 24);
        assert_eq!(app.mascot_elapsed, paused);
        assert_eq!(app.mascot_tick(), None);
        app.help_open = false;
        app.ask_consent(vec!["allow read?".into()]);
        render(&mut app, 80, 24);
        assert_eq!(app.mascot_elapsed, paused);
        assert_eq!(app.mascot_tick(), None);
        app.close_consent();

        app.chat.push(ChatMessage::text(
            Role::System,
            "more conversation\n".repeat(60),
        ));
        render(&mut app, 80, 24);
        assert_eq!(
            app.mascot_tick(),
            None,
            "offscreen bees do not wake the loop"
        );
        app.dt = Duration::from_secs(60);
        render(&mut app, 80, 24);
        assert_eq!(app.mascot_elapsed, paused);
        app.scroll = usize::MAX;
        render(&mut app, 80, 24);
        assert_eq!(
            app.mascot_elapsed, paused,
            "returning to view does not fast-forward"
        );
        assert!(app.mascot_tick().is_some());

        app.chat.truncate(1);
        app.scroll = 0;
        app.visual.animations = false;
        assert_eq!(render(&mut app, 80, 24), resting);
        assert_eq!(app.mascot_tick(), None);
    }

    // Render the view onto a fixed-size headless backend and return its symbols as text. Symbols are
    // color-independent, so these snapshots are deterministic without touching NO_COLOR (research D12).
    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).expect("test backend");
        term.draw(|f| view(app, f)).expect("draw");
        symbols(term.backend().buffer())
    }

    /// Render, then keep rendering until every transition has finished — the frame an operator
    /// actually reads. Content assertions use this: mid-animation a `stretch` or an `evolve` is
    /// *supposed* to be holding glyphs back, so asserting on frame 1 would be asserting on the
    /// moment before the UI has said anything.
    fn render_settled(app: &mut App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).expect("test backend");
        term.draw(|f| view(app, f)).expect("draw");
        for _ in 0..120 {
            if !app.effects.is_running() {
                break;
            }
            app.dt = std::time::Duration::from_millis(16);
            term.draw(|f| view(app, f)).expect("draw");
        }
        assert!(
            !app.effects.is_running(),
            "the UI never settled — an effect is running longer than two seconds"
        );
        symbols(term.backend().buffer())
    }

    // 024 T059: a consent question is drawn over everything, every capability on its own line.
    #[test]
    fn a_consent_question_shows_the_request_and_both_answers() {
        let mut app = App::new(100, 30);
        app.help_open = true;
        app.ask_consent(vec![
            "'writer' requests extra capabilities:".into(),
            "  tools: bash".into(),
            "  filesystem: /tmp/out = write".into(),
        ]);
        let screen = render_settled(&mut app, 100, 30);
        for needle in [
            " consent ",
            "'writer' requests extra capabilities:",
            "tools: bash",
            "filesystem: /tmp/out = write",
            "y grant (within the ceiling)",
            "n Esc refuse",
        ] {
            assert!(screen.contains(needle), "{needle:?} missing:\n{screen}");
        }
    }

    /// A long path must not push its access mode off the right edge, and a long host must not
    /// lose the domain it ends in: what is granted is what is on screen.
    #[test]
    fn a_long_consent_line_wraps_instead_of_being_cut_off() {
        let mut app = App::new(80, 24);
        let path = format!("/home/op/{}", "deep/".repeat(40));
        let host = format!("api.github.com.{}attacker.example:443", "a.".repeat(60));
        app.ask_consent(vec![
            "'writer' requests extra capabilities:".into(),
            format!("  filesystem: {path} = write"),
            format!("  network: connect {host}"),
        ]);
        let screen = render_settled(&mut app, 80, 24);
        let flat: String = screen
            .chars()
            .filter(|c| !c.is_whitespace() && !"│↳".contains(*c))
            .collect();
        for needle in ["=write", "attacker.example:443", "ygrant", "nEscrefuse"] {
            assert!(flat.contains(needle), "{needle:?} missing:\n{screen}");
        }
        assert!(
            screen.contains('↳'),
            "continuation rows are marked:\n{screen}"
        );
        assert!(app.consent.as_ref().unwrap().shown_in_full);
    }

    /// A request taller than the screen is paged: the rows out of view are counted on screen, the
    /// answers keep their row, and `y` is neither offered nor accepted until the last row was drawn.
    #[test]
    fn a_consent_request_taller_than_the_screen_cannot_be_granted_unread() {
        use crate::operator::Decision;
        use crate::tui::message::Message;
        use crossterm::event::KeyCode;
        let mut app = App::new(80, 24);
        let mut lines = vec!["'writer' requests extra capabilities:".to_string()];
        lines.extend((0..40).map(|i| format!("  exec: /usr/bin/tool-{i}")));
        app.ask_consent(lines);

        let top = render_settled(&mut app, 80, 24);
        assert!(top.contains("tool-0") && !top.contains("tool-39"), "{top}");
        assert!(top.contains("more"), "the hidden rows are counted:\n{top}");
        assert!(top.contains("n Esc refuse"), "the answers stay on:\n{top}");
        assert!(!top.contains("y grant"), "y is not offered yet:\n{top}");

        app.consent.as_mut().unwrap().let_arming_pass();
        update(&mut app, Message::char('y'));
        assert!(app.consent.is_some(), "an unread request is not granted");
        assert_eq!(app.take_consent_answer(), None);

        for _ in 0..10 {
            update(&mut app, Message::key(KeyCode::PageDown));
            render_settled(&mut app, 80, 24);
        }
        let end = render_settled(&mut app, 80, 24);
        assert!(end.contains("tool-39"), "{end}");
        assert!(end.contains("y grant"), "y is offered at the end:\n{end}");
        update(&mut app, Message::char('y'));
        assert_eq!(app.take_consent_answer(), Some(Decision::Granted));
    }

    // Finding: `clamp(MIN_PANEL_ROWS, h)` panicked whenever the dock sheet left fewer than
    // `MIN_PANEL_ROWS` rows — two short panels on an 80×24 terminal were enough.
    #[test]
    fn the_dock_sheet_draws_two_short_panels_on_a_standard_terminal() {
        let text = |s: &str| RenderSpec::Text {
            content: s.into(),
            style: None,
            bold: false,
            dim: false,
        };
        let mut app = App::new(80, 24);
        app.panels.upsert("a", text("one"));
        app.panels.upsert("b", text("two"));
        app.panel_sel = 1;
        app.panels_visible = true;
        assert_eq!(app.layout_mode, LayoutMode::SinglePane);
        let open = render(&mut app, 80, 24);
        assert!(open.contains("two"), "the active panel is drawn:\n{open}");
    }

    #[test]
    fn the_dock_sheet_survives_the_shortest_terminal_that_still_has_a_layout() {
        let text = |s: &str| RenderSpec::Text {
            content: s.into(),
            style: None,
            bold: false,
            dim: false,
        };
        for rows in 10..=14 {
            // One panel, then two: the single-panel path and the tabbed dock clamp separately.
            let mut app = App::new(80, rows);
            assert_eq!(app.layout_mode, LayoutMode::SinglePane);
            app.panels_visible = true;
            app.panels
                .upsert("a", text("one\ntwo\nthree\nfour\nfive\nsix"));
            render(&mut app, 80, rows);
            app.panels
                .upsert("b", text("one\ntwo\nthree\nfour\nfive\nsix"));
            render(&mut app, 80, rows);
            app.dock_zoom = true;
            render(&mut app, 80, rows);
        }
    }

    fn symbols(buf: &Buffer) -> String {
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    #[test]
    fn renders_header_chat_input_and_footer() {
        let mut app = App::new(80, 20);
        app.chat.push(ChatMessage::text(Role::User, "hello bee"));
        app.chat
            .push(ChatMessage::text(Role::Assistant, "hi there"));
        let out = render(&mut app, 80, 20);
        assert!(out.contains("bee"), "header missing:\n{out}");
        assert!(out.contains("❯ hello bee"), "user line missing:\n{out}");
        assert!(out.contains("hi there"), "assistant line missing:\n{out}");
        assert!(out.contains("╭"), "input border missing:\n{out}");
        assert!(out.contains("q quit"), "footer hint missing:\n{out}");
    }

    #[test]
    fn the_status_rail_reports_live_telemetry_and_sheds_segments_on_a_narrow_terminal() {
        let mut app = App::new(120, 24);
        app.stats = crate::tui::app::SessionStats {
            exchanges: 3,
            model_calls: 7,
            tool_calls: 11,
            denials: 2,
            input_tokens: 12_345,
            output_tokens: 678,
            cache_read_tokens: 4_096,
            cost_usd: 0.0123,
            context_used: 41,
            context_budget: 100,
            ..Default::default()
        };
        let out = render(&mut app, 120, 24);
        let rail = out.lines().nth(1).expect("status rail row");
        assert!(rail.contains("turn 3"), "{rail}");
        assert!(rail.contains("ctx ") && rail.contains("41%"), "{rail}");
        assert!(
            rail.contains('█') && rail.contains('░'),
            "visual ctx bar: {rail}"
        );
        assert!(rail.contains("$0.0123"), "{rail}");
        assert!(rail.contains("2 denied"), "{rail}");
        assert!(rail.contains("11 tools"), "{rail}");
        assert!(rail.contains("12.3k→678 tok"), "{rail}");

        // Narrow: the rail still fits, never clipping a value mid-number. The low-priority
        // segments (`cached`, session age) go first.
        let narrow = render(&mut app, 40, 24);
        let rail = narrow.lines().nth(1).expect("status rail row");
        assert!(rail.contains("turn 3"), "{rail}");
        assert!(rail.contains("ctx 41%"), "{rail}");
        assert!(!rail.contains("cached"), "{rail}");
        assert!(
            rail.chars().count() <= 40,
            "rail must fit the terminal, got {} cols: {rail}",
            rail.chars().count()
        );
    }

    #[test]
    fn hybrid_dock_splits_tight_panels_and_zooms_on_demand() {
        let mut app = App::new(120, 30);
        app.panels.upsert(
            "suites",
            RenderSpec::Table {
                title: "Suites".into(),
                headers: vec!["suite".into(), "pass".into()],
                rows: vec![crate::render_spec::Row {
                    cells: vec!["unit".into(), "142".into()],
                    color: None,
                }],
            },
        );
        app.panels.upsert(
            "rps",
            RenderSpec::Sparkline {
                title: "req/s".into(),
                data: vec![4, 7, 12, 9, 15],
            },
        );
        let split = render_settled(&mut app, 120, 30);
        assert!(split.contains("Suites"), "first panel visible:\n{split}");
        assert!(
            split.contains("req/s"),
            "second panel visible in split:\n{split}"
        );
        assert!(split.contains("split"), "split badge shown:\n{split}");

        app.dock_zoom = true;
        let zoomed = render_settled(&mut app, 120, 30);
        assert!(zoomed.contains("zoom"), "zoom badge shown:\n{zoomed}");
        assert!(zoomed.contains("Suites"), "active panel shown:\n{zoomed}");
        assert!(
            !zoomed.contains("req/s"),
            "inactive panel hidden when zoomed:\n{zoomed}"
        );
    }

    #[test]
    fn consecutive_same_tool_calls_collapse_and_edit_diffs_render_inside_turn_card() {
        use crate::repl::presentation::{CardLine, CardLineKind};
        let mut app = App::new(90, 24);
        for i in 1..=4 {
            let mut card = ChatMessage::call_card(vec![CardLine {
                kind: CardLineKind::Success,
                text: format!("✓ #{i} read_file src/f{i}.rs → 10 lines"),
            }])
            .with_turn(3);
            card.call_number = Some(i);
            card.tool_name = Some("read_file".into());
            app.chat.push(card);
        }
        let mut edit = ChatMessage::call_card(vec![
            CardLine {
                kind: CardLineKind::Success,
                text: "✓ #5 edit_file src/tui/view.rs → +1 −1".into(),
            },
            CardLine {
                kind: CardLineKind::DiffDel,
                text: "  - Constraint::Length(1),".into(),
            },
            CardLine {
                kind: CardLineKind::DiffAdd,
                text: "  + Constraint::Length(2),".into(),
            },
        ])
        .with_turn(3);
        edit.call_number = Some(5);
        edit.tool_name = Some("edit_file".into());
        app.chat.push(edit);

        // In default Quiet-Comb mode, all 5 calls pack into a 2-row staggered Micro-Wax comb.
        let quiet = render(&mut app, 90, 24);
        assert!(quiet.contains("░ rd⬡"), "read wax bricks:\n{quiet}");
        assert!(quiet.contains("▓ ed⬢"), "edit wax brick:\n{quiet}");
        assert!(
            !quiet.contains("- Constraint::Length(1),"),
            "quiet comb hides diff until toggled or peeked:\n{quiet}"
        );

        // Toggling to Code (Verbose) mode retroactively expands the edit diff inside the turn card.
        app.toggle_call_verbosity();
        let verbose = render(&mut app, 90, 24);
        assert!(
            verbose.contains("CODE ^O"),
            "header reflects code mode:\n{verbose}"
        );
        assert!(
            verbose.contains("- Constraint::Length(1),"),
            "diff del:\n{verbose}"
        );
        assert!(
            verbose.contains("+ Constraint::Length(2),"),
            "diff add:\n{verbose}"
        );
    }

    #[test]
    fn dragging_dividers_updates_layout_on_release() {
        use crate::tui::message::Message;
        let mut app = App::new(120, 30);
        app.panels.upsert("panel", RenderSpec::Separator);
        render(&mut app, 120, 30);
        let dock = app.regions.dock;
        update(&mut app, Message::MouseDown(dock.x, dock.y + 1));
        update(&mut app, Message::MouseDrag(95, dock.y + 1));
        assert!(!app.ui_prefs_dirty);
        update(&mut app, Message::MouseUp(95, dock.y + 1));
        render(&mut app, 120, 30);
        assert_eq!(app.regions.dock.width, 25);
        assert!(app.ui_prefs_dirty);
        #[cfg(feature = "ghostty")]
        {
            update(&mut app, Message::key(crossterm::event::KeyCode::F(4)));
            render(&mut app, 120, 30);
            let area = app.regions.output;
            update(&mut app, Message::MouseDown(2, area.y));
            update(&mut app, Message::MouseUp(2, area.bottom() - 7));
            render(&mut app, 120, 30);
            assert_eq!(app.regions.output.height, 7);
        }
    }
    #[test]
    fn pointer_routes_without_stealing_keyboard_focus_and_respects_modals() {
        use crate::tui::message::Message;
        use crossterm::event::KeyCode;
        let mut app = App::new(120, 24);
        app.panels.upsert("a", RenderSpec::Separator);
        app.panels.upsert("b", RenderSpec::Separator);
        render(&mut app, 120, 24);
        let dock = app.regions.dock;
        let chat = app.regions.chat;
        let input = app.regions.input;
        let wheel = |area: Rect, delta| Message::Wheel {
            col: area.x,
            row: area.y,
            delta,
        };
        update(&mut app, wheel(dock, 3));
        assert_eq!(app.panel_sel, 1);
        assert_eq!(app.scroll, 0);
        update(&mut app, wheel(chat, -3));
        assert_eq!(app.scroll, 3);
        assert_eq!(app.focus, Focus::Input);
        update(&mut app, Message::key(KeyCode::BackTab));
        assert_eq!(app.focus, Focus::Panels);
        update(&mut app, Message::MouseDown(chat.x, chat.y));
        assert_eq!(app.focus, Focus::Chat);
        update(&mut app, Message::MouseDown(input.x, input.y));
        assert_eq!(app.focus, Focus::Input);
        app.palette = Some(crate::tui::palette::PaletteState::open());
        update(&mut app, wheel(chat, -3));
        update(&mut app, Message::MouseDown(chat.x, chat.y));
        assert_eq!(app.scroll, 3);
        assert_eq!(app.focus, Focus::Input);
    }

    #[cfg(feature = "ghostty")]
    #[test]
    fn tool_output_is_read_only_scrollable_and_cleared_with_the_session() {
        use crate::tui::{events::SessionEvent, message::Message};
        use crossterm::event::KeyCode;
        let mut app = App::new(100, 28);
        app.visual.animations = false;
        let line = |line: String, stderr| {
            Message::session(SessionEvent::ToolOutput {
                name: "bash".into(),
                stderr,
                line,
            })
        };
        for i in 0..40 {
            update(&mut app, line(format!("row-{i:02}"), false));
        }
        update(&mut app, line("before\x1b[2Jafter 界".into(), true));
        update(&mut app, Message::key(KeyCode::F(4)));
        let out = render(&mut app, 100, 28);
        assert!(
            out.contains("[bash stderr] before")
                && out.contains("after 界")
                && out.contains("row-39"),
            "{out}"
        );
        assert!(!out.contains('\x1b'));
        assert_eq!(app.focus, Focus::Output);
        update(&mut app, Message::char('x'));
        update(&mut app, Message::Paste("ignored".into()));
        assert!(app.input.text().is_empty());
        update(&mut app, Message::key(KeyCode::Tab));
        assert_eq!(app.focus, Focus::Input);
        let area = app.regions.output;
        update(
            &mut app,
            Message::Wheel {
                col: area.x,
                row: area.y,
                delta: -100,
            },
        );
        let out = render(&mut app, 100, 28);
        assert!(out.contains("row-00") && !out.contains("row-39"), "{out}");
        assert_eq!(app.focus, Focus::Input);
        assert_eq!(app.scroll, 0);
        update(&mut app, Message::MouseDown(area.x, area.y));
        assert_eq!(app.focus, Focus::Output);
        update(&mut app, Message::key(KeyCode::End));
        update(&mut app, Message::Resize(80, 24));
        assert!(render(&mut app, 80, 24).contains("row-39"));
        update(&mut app, Message::key(KeyCode::Esc));
        assert_eq!(app.focus, Focus::Input);
        assert!(!app.output.open);
        update(&mut app, Message::session(SessionEvent::Cleared));
        update(&mut app, Message::key(KeyCode::F(4)));
        assert!(render(&mut app, 80, 24).contains("Waiting for foreground"));
        update(&mut app, Message::Resize(40, 10));
        render(&mut app, 40, 10);
        update(&mut app, line("small-screen".into(), false));
        let out = render(&mut app, 40, 10);
        assert!(out.contains("small-screen"), "{out}");
    }

    #[test]
    fn clicking_a_dock_panel_focuses_it_and_records_a_ui_event() {
        let mut app = App::new(120, 24);
        app.panels.upsert(
            "trace",
            RenderSpec::Text {
                content: "span 1".into(),
                style: None,
                bold: false,
                dim: false,
            },
        );
        let _ = render_settled(&mut app, 120, 24);
        let hit = app
            .dock_hits
            .first()
            .cloned()
            .expect("dock hitbox recorded");
        app.mouse_down_at(hit.area.x + 1, hit.area.y + 1, std::time::Instant::now());
        assert_eq!(app.focus, Focus::Panels);
        assert_eq!(app.ui_events.len(), 1);
        assert_eq!(app.ui_events[0].panel, "trace");
        assert_eq!(app.ui_events[0].kind, "click");
    }

    #[test]
    fn command_palette_renders_centered_over_the_cockpit() {
        let mut app = App::new(100, 26);
        app.palette = Some(crate::tui::palette::PaletteState::open());
        let out = render(&mut app, 100, 26);
        assert!(out.contains("command palette"), "{out}");
        assert!(out.contains("telemetry"), "{out}");
    }

    #[test]
    fn tool_cards_group_under_a_derived_turn_header() {
        use crate::repl::presentation::{CardLine, CardLineKind};
        let mut app = App::new(80, 24);
        let mut first = ChatMessage::call_card(vec![CardLine {
            kind: CardLineKind::Success,
            text: "✓ read_file src/a.rs → 3 lines".into(),
        }])
        .with_turn(1);
        first.call_number = Some(1);
        let mut second = ChatMessage::call_card(vec![CardLine {
            kind: CardLineKind::Error,
            text: "✗ bash cargo test → exit 1".into(),
        }])
        .with_turn(1);
        second.call_number = Some(2);
        let mut third = ChatMessage::call_card(vec![CardLine {
            kind: CardLineKind::Success,
            text: "✓ search needle → 1 hit".into(),
        }])
        .with_turn(2);
        third.call_number = Some(3);
        app.chat.extend([first, second, third]);

        let out = render(&mut app, 80, 24);
        assert!(out.contains("turn 1"), "{out}");
        assert!(out.contains("2 calls"), "{out}");
        assert!(out.contains("1 failed"), "{out}");
        assert!(out.contains("turn 2"), "{out}");
        assert_eq!(
            out.match_indices("turn 1").count(),
            1,
            "the header appears once per turn, not per card:\n{out}"
        );
    }

    #[test]
    fn a_telemetry_panel_resolves_live_values_without_an_upsert() {
        let mut app = App::new(120, 30);
        app.stats = crate::tui::app::SessionStats {
            exchanges: 4,
            input_tokens: 2_000,
            output_tokens: 400,
            cost_usd: 0.02,
            context_used: 50,
            context_budget: 100,
            ..Default::default()
        };
        app.panels.upsert(
            "session",
            RenderSpec::Telemetry {
                title: "Session".into(),
                metrics: vec!["turn".into(), "cost".into(), "context".into()],
            },
        );
        let out = render_settled(&mut app, 120, 30);
        assert!(out.contains("Session"), "panel title missing:\n{out}");
        assert!(out.contains("turn"), "metric label missing:\n{out}");
        assert!(out.contains("$0.0200"), "live spend missing:\n{out}");
        assert!(out.contains("50%"), "live context missing:\n{out}");
        // The stored spec stays a binding: the next frame can resolve different numbers without
        // the agent sending another upsert.
        assert!(matches!(
            app.panels.get("session"),
            Some(RenderSpec::Telemetry { .. })
        ));
    }

    fn session_call(app: &mut App, name: &str, args: serde_json::Value, result: ToolResult) {
        use crate::tui::events::SessionEvent;
        use crate::tui::message::Message;
        update(
            app,
            Message::Session(Box::new(SessionEvent::ToolCall {
                name: name.into(),
                arguments: args,
            })),
        );
        update(
            app,
            Message::Session(Box::new(SessionEvent::ToolResult {
                result: Box::new(result),
                audit: Vec::new(),
            })),
        );
    }

    #[test]
    fn a_turn_draws_as_a_closed_box_with_micro_wax_comb_and_code_mode() {
        let mut app = App::new(80, 24);
        update(&mut app, crate::tui::message::Message::ExchangeStarted);
        let long = format!(
            "cd /work/tree; cargo test -p bee {}",
            "very_long_filter ".repeat(8)
        );
        session_call(
            &mut app,
            "bash",
            serde_json::json!({ "command": long }),
            ToolResult::ok("ok"),
        );
        let mut receipt = ToolResult::ok(
            "[Bee receipt: sha256:abc; records tool output, not verification]\nkilled job-7",
        );
        receipt.receipt_id = Some("sha256:abc".into());
        session_call(
            &mut app,
            "job_kill",
            serde_json::json!({ "id": "job-7" }),
            receipt,
        );

        // Default Quiet-Comb mode: square closed box containing the 2 staggered Micro-Wax bricks.
        assert_box_is_square(&mut app, 80, 24);
        let quiet = render(&mut app, 80, 24);
        assert!(quiet.contains("╭─ turn 1"), "{quiet}");
        assert!(quiet.contains("▒ $ ⬣"), "bash wax brick:\n{quiet}");
        assert!(quiet.contains("▒job⬢"), "job_kill wax brick:\n{quiet}");
        assert!(
            !quiet.contains("Bee receipt"),
            "receipt banner leaked:\n{quiet}"
        );
        assert!(!quiet.contains('{'), "raw JSON leaked:\n{quiet}");

        // Toggle to Code mode + peek call #2: styled heads and code ran appear inside a square box.
        app.toggle_call_verbosity();
        app.selected_call = Some(2);
        assert_box_is_square(&mut app, 80, 24);
        let code = render(&mut app, 80, 24);
        assert!(
            code.contains("$ cargo test"),
            "cd dropped, $ label in code mode:\n{code}"
        );
        assert!(code.contains("┃ "), "guttered command block:\n{code}");
        assert!(
            code.contains("job_kill id=job-7"),
            "key=value target on peeked call:\n{code}"
        );
        assert!(code.contains("killed job-7"), "{code}");
        assert!(!code.contains("Bee receipt"), "receipt leaked:\n{code}");
        assert!(!code.contains('{'), "raw JSON leaked:\n{code}");
    }

    #[test]
    fn expanding_a_call_card_draws_its_detail_without_deadlocking() {
        // Regression: the layout pass held the call-ledger lock while `expanded_detail_lines`
        // took it again.
        let mut app = App::new(80, 24);
        update(&mut app, crate::tui::message::Message::ExchangeStarted);
        session_call(
            &mut app,
            "job_read",
            serde_json::json!({ "id": "j1" }),
            ToolResult::ok("line one"),
        );
        app.expanded_calls.insert(1);
        let out = render(&mut app, 80, 24);
        assert!(out.contains("job_read id=j1"), "{out}");
    }

    /// Every row from a turn's top edge to its bottom edge ends in a border cell at the same column
    /// of the cell buffer (what the terminal draws; a text dump pads wide glyphs with filler cells).
    fn assert_box_is_square(app: &mut App, w: u16, h: u16) {
        let mut term = Terminal::new(TestBackend::new(w, h)).expect("test backend");
        term.draw(|f| view(app, f)).expect("draw");
        let buf = term.backend().buffer().clone();
        let out = symbols(&buf);
        let row = |y: u16| {
            (0..w)
                .map(|x| buf[(x, y)].symbol().to_string())
                .collect::<Vec<_>>()
        };
        let top = (0..h)
            .find(|&y| row(y).concat().contains("╭─ turn"))
            .expect(&out);
        let edge = row(top).iter().rposition(|c| c == "╮").expect(&out);
        let bottom = (top..h)
            .find(|&y| row(y).iter().any(|c| c == "╯"))
            .expect(&out);
        for y in top + 1..bottom {
            assert_eq!(row(y)[edge], "│", "row {y} lost its right edge:\n{out}");
            assert!(
                row(y)[edge + 1..].iter().all(|c| c == " "),
                "row {y} spills past:\n{out}"
            );
        }
        assert_eq!(row(bottom)[edge], "╯", "{out}");
    }

    #[test]
    fn the_box_stays_square_at_the_narrow_floor_with_long_names_and_wide_text() {
        let mut app = App::new(40, 24);
        update(&mut app, crate::tui::message::Message::ExchangeStarted);
        // A long MCP-style tool name that alone overflows the row.
        session_call(
            &mut app,
            "mcp__some_remote_server__a_rather_long_tool_name_indeed",
            serde_json::json!({ "q": "x" }),
            ToolResult::ok("ok"),
        );
        // Variation-selector emoji (`⚠️` is one column to a per-char count, two to ratatui) and CJK.
        session_call(
            &mut app,
            "job_read",
            serde_json::json!({ "id": "⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️ 日本語テキスト" }),
            ToolResult::ok("☀️☀️☀️☀️☀️☀️☀️☀️☀️☀️☀️☀️"),
        );
        session_call(
            &mut app,
            "bash",
            serde_json::json!({ "command": "printf 'a\tb'" }),
            ToolResult::error("col1\tcol2\tcol3\tcol4\tcol5\tcol6\n[exit code: 1]"),
        );
        app.expanded_calls.insert(1);
        app.expanded_calls.insert(3);
        assert_box_is_square(&mut app, 40, 24);
        let out = render(&mut app, 40, 24);
        assert!(out.contains("◇ mc❖"), "mcp brick rendered:\n{out}");
        assert!(out.contains("#1 mcp__"), "mark and number survive:\n{out}");
    }

    #[test]
    fn clicking_a_comb_brick_and_ctrl_o_toggle_live_code_view() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let mut app = App::new(90, 24);
        update(&mut app, crate::tui::message::Message::ExchangeStarted);
        session_call(
            &mut app,
            "vbash",
            serde_json::json!({ "command": "# list crates\nls crates" }),
            ToolResult::ok("core\ndata\n"),
        );
        session_call(
            &mut app,
            "edit_file",
            serde_json::json!({
                "path": "src/lib.rs",
                "old_string": "old_line",
                "new_string": "new_line"
            }),
            ToolResult::ok("edited src/lib.rs: 1 replacement"),
        );

        // Quiet comb hides scripts until clicked or toggled to Code mode.
        let quiet = render(&mut app, 90, 24);
        assert!(quiet.contains("QUIET ^O"), "{quiet}");
        assert!(quiet.contains("▒ vb⬣"), "{quiet}");
        assert!(quiet.contains("▓ ed⬢"), "{quiet}");
        assert!(
            !quiet.contains("ls crates"),
            "hidden in quiet comb:\n{quiet}"
        );
        assert_eq!(app.comb_hits.len(), 2, "hitboxes recorded for both bricks");

        // Clicking the vbash brick peeks its script inline; clicking again closes the peek.
        let vbash_hit = app.comb_hits[0].clone();
        app.mouse_down_at(
            vbash_hit.area.x + 1,
            vbash_hit.area.y,
            std::time::Instant::now(),
        );
        assert_eq!(app.selected_call, Some(1));
        let peeked = render_settled(&mut app, 90, 24);
        assert!(
            peeked.contains("ls crates"),
            "peek shows vbash script:\n{peeked}"
        );
        app.mouse_down_at(
            vbash_hit.area.x + 1,
            vbash_hit.area.y,
            std::time::Instant::now(),
        );
        assert_eq!(app.selected_call, None);

        // Global Ctrl+O toggles live to Code mode even while Input has focus.
        assert_eq!(app.focus, Focus::Input);
        update(
            &mut app,
            crate::tui::message::Message::Key(KeyEvent::new(
                KeyCode::Char('o'),
                KeyModifiers::CONTROL,
            )),
        );
        let code = render(&mut app, 90, 24);
        assert!(code.contains("CODE ^O"), "{code}");
        assert!(code.contains("ls crates"), "vbash code shown:\n{code}");
        assert!(code.contains("- old_line"), "edit diff del shown:\n{code}");
        assert!(code.contains("+ new_line"), "edit diff add shown:\n{code}");
    }

    #[test]
    fn the_rail_keeps_the_running_turn_after_streaming_goes_idle() {
        // `TurnDone` arrives at the first streamed event, before the exchange's tools run.
        let mut app = App::new(100, 24);
        update(&mut app, crate::tui::message::Message::ExchangeStarted);
        update(
            &mut app,
            crate::tui::message::Message::Session(Box::new(
                crate::tui::events::SessionEvent::TurnDone,
            )),
        );
        session_call(
            &mut app,
            "job_read",
            serde_json::json!({ "id": "j" }),
            ToolResult::ok("a"),
        );
        let out = render(&mut app, 100, 24);
        let rail = out.lines().nth(1).expect("status rail row");
        assert!(rail.contains("turn 1"), "{rail}");
        assert!(out.contains("╭─ turn 1"), "{out}");
    }

    #[test]
    fn a_turn_interrupted_by_a_context_notice_resumes_as_continued() {
        let mut app = App::new(80, 24);
        update(&mut app, crate::tui::message::Message::ExchangeStarted);
        session_call(
            &mut app,
            "job_read",
            serde_json::json!({ "id": "j1" }),
            ToolResult::ok("a"),
        );
        update(
            &mut app,
            crate::tui::message::Message::Session(Box::new(
                crate::tui::events::SessionEvent::Info(
                    "context: summarized turns 3–4 (10.0k → 2.0k tokens of 20.0k)".into(),
                ),
            )),
        );
        session_call(
            &mut app,
            "job_read",
            serde_json::json!({ "id": "j2" }),
            ToolResult::ok("b"),
        );
        let out = render(&mut app, 80, 24);
        assert_eq!(
            out.matches("calls").count() + out.matches("call ").count(),
            1,
            "{out}"
        );
        assert!(out.contains("turn 1 · continued"), "{out}");
        assert!(out.contains("── context: summarized turns 3–4"), "{out}");
        let rail = out.lines().nth(1).expect("status rail row");
        assert!(
            rail.contains("turn 1"),
            "rail names the running turn: {rail}"
        );
    }

    #[test]
    fn the_status_rail_says_unpriced_rather_than_printing_zero_dollars() {
        let mut app = App::new(120, 24);
        app.stats.unpriced = true;
        app.stats.input_tokens = 10;
        let out = render(&mut app, 120, 24);
        let rail = out.lines().nth(1).expect("status rail row");
        assert!(rail.contains("unpriced"), "{rail}");
        assert!(!rail.contains("$0.0000"), "{rail}");
    }

    #[test]
    fn a_draft_longer_than_the_box_grows_it_and_keeps_the_end_in_view() {
        // Regression: a 3-row box with one text row and no scroll, so everything past the first row's
        // width disappeared while the cursor sat pinned to the right edge.
        let mut app = App::new(40, 24);
        let draft: String = (0..30).map(|i| format!("w{i:02} ")).collect(); // 120 columns
        app.input.insert_str(&draft);
        let out = render(&mut app, 40, 24);
        assert!(out.contains("w00"), "the start shows:\n{out}");
        assert!(out.contains("w29"), "the end shows:\n{out}");
        let lines: Vec<&str> = out.lines().collect();
        let top = lines.iter().position(|l| l.starts_with("╭")).unwrap();
        let bottom = lines.iter().position(|l| l.starts_with("╰")).unwrap();
        assert_eq!(
            bottom - top - 1,
            4,
            "36 text columns × 4 rows hold 120:\n{out}"
        );
        assert_eq!(bottom, 22, "the box sits directly above the footer:\n{out}");

        // Past the limit (a third of the screen, at most 8 rows) it scrolls, following the cursor.
        let mut app = App::new(40, 24);
        let long: String = (0..100).map(|i| format!("w{i:02} ")).collect();
        app.input.insert_str(&long);
        let out = render(&mut app, 40, 24);
        assert!(
            out.contains("w99"),
            "the cursor's end stays in view:\n{out}"
        );
        assert!(!out.contains("w00"), "the start has scrolled off:\n{out}");
        let lines: Vec<&str> = out.lines().collect();
        let top = lines.iter().position(|l| l.starts_with("╭")).unwrap();
        let bottom = lines.iter().position(|l| l.starts_with("╰")).unwrap();
        assert_eq!(
            bottom - top - 1,
            8,
            "capped at a third of the screen:\n{out}"
        );
        assert!(
            lines[top + 1].starts_with("│↑"),
            "the box says there is more above:\n{out}"
        );
    }

    #[test]
    fn call_cards_carry_semantic_role_colors_and_respect_no_color() {
        use crate::repl::presentation::{CardLine, CardLineKind};
        let _no_color = crate::viz::palette::lock_no_color();
        std::env::remove_var("NO_COLOR");
        assert_eq!(
            card_line_style(CardLineKind::Success),
            role_style(ThemeRole::Success)
        );
        assert_eq!(
            card_line_style(CardLineKind::Error),
            role_style(ThemeRole::Error)
        );
        assert_eq!(
            card_line_style(CardLineKind::Running),
            role_style(ThemeRole::Info)
        );
        assert_eq!(card_line_style(CardLineKind::Preview), dim_style());

        let mut app = App::new(60, 20);
        app.chat.push(ChatMessage::call_card(vec![
            CardLine {
                kind: CardLineKind::Success,
                text: "✓ read_file foo.rs".into(),
            },
            CardLine {
                kind: CardLineKind::Error,
                text: "✗ bash exit 1".into(),
            },
        ]));
        let out = render(&mut app, 60, 20);
        assert!(out.contains("✓ read_file foo.rs"), "{out}");
        assert!(out.contains("✗ bash exit 1"), "{out}");

        std::env::set_var("NO_COLOR", "1");
        assert_eq!(card_line_style(CardLineKind::Success), Style::default());
        assert_eq!(card_line_style(CardLineKind::Error), Style::default());
        std::env::remove_var("NO_COLOR");
    }

    #[test]
    fn a_durable_session_shows_its_conversation_size_against_the_limit() {
        const MIB: u64 = 1024 * 1024;
        let mut app = App::new(100, 20);
        let out = render(&mut app, 100, 20);
        assert!(
            !out.contains("durable"),
            "only durable sessions show it:\n{out}"
        );

        app.durable_size = Some((3 * MIB + MIB / 5, 64 * MIB));
        let out = render(&mut app, 100, 20);
        let header = out.lines().next().unwrap_or_default();
        assert!(header.contains("durable 3.2/64 MiB"), "{header}");

        app.durable_size = Some((64 * MIB, 64 * MIB));
        let out = render(&mut app, 100, 20);
        let header = out.lines().next().unwrap_or_default();
        assert!(header.contains("durable full 64/64 MiB"), "{header}");
    }

    #[test]
    fn too_small_terminal_shows_a_message_not_a_broken_layout() {
        let mut app = App::new(30, 8); // below the 40×10 floor
        let out = render(&mut app, 30, 8);
        assert!(out.contains("terminal too small"), "got:\n{out}");
    }

    #[test]
    fn help_overlay_lists_keybindings() {
        let mut app = App::new(80, 20);
        app.help_open = true;
        let out = render(&mut app, 80, 20);
        assert!(out.contains("help"), "help title missing:\n{out}");
        assert!(out.contains("quit"), "help body missing:\n{out}");
    }

    // --- US2 (T030): a live panel renders beside chat, not over it ------------------------------

    #[test]
    fn panel_renders_beside_chat_in_two_pane() {
        // TwoPane needs ≥120 cols; a panel then splits off a right-hand column (FR-012).
        let mut app = App::new(120, 24);
        app.chat.push(ChatMessage::text(Role::User, "show metrics"));
        app.panels.upsert(
            "metrics",
            RenderSpec::Table {
                title: "Latency".into(),
                headers: vec!["p50".into(), "p99".into()],
                rows: vec![crate::render_spec::Row {
                    cells: vec!["12ms".into(), "88ms".into()],
                    color: None,
                }],
            },
        );
        let out = render_settled(&mut app, 120, 24);
        assert!(out.contains("metrics"), "panel title missing:\n{out}");
        assert!(out.contains("Latency"), "panel content missing:\n{out}");
        assert!(
            out.contains("❯ show metrics"),
            "chat still present beside the panel:\n{out}"
        );
    }

    #[test]
    fn inline_widget_renders_richly_not_as_ascii_placeholder() {
        // Regression: inline widgets used to go through `to_ascii()` + dim styling, so a sprite showed
        // as the literal text "[sprite 16×16]" and a table as a gray blob. They now take the same
        // truecolor buffer path panels use.
        let mut app = App::new(80, 24);
        app.chat.push(ChatMessage::widget(RenderSpec::Sprite {
            spec: crate::viz::bee::sprite(),
        }));
        let out = render(&mut app, 80, 24);
        assert!(
            !out.contains("[sprite"),
            "sprite must rasterize, not print its ASCII placeholder:\n{out}"
        );
        assert!(
            out.contains('▀') || out.contains('▄') || out.contains('█'),
            "expected half-block sprite pixels:\n{out}"
        );
    }

    #[test]
    fn newest_content_is_visible_at_the_bottom_past_a_tall_widget() {
        // Regression: chat heights were counted pre-wrap while `Paragraph` re-wrapped at draw time,
        // so once a tall/wide widget entered the flow the bottom-anchoring drifted and the newest
        // lines fell off-screen. Heights are now the rendered heights.
        let mut app = App::new(80, 20);
        for i in 0..30 {
            app.chat.push(ChatMessage::text(
                Role::Assistant,
                format!("filler line {i}"),
            ));
        }
        app.chat.push(ChatMessage::widget(RenderSpec::BarChart {
            title: "big chart".into(),
            bars: (0..8)
                .map(|i| crate::render_spec::Bar {
                    label: format!("bar-{i}"),
                    value: i * 10,
                })
                .collect(),
            x_label: None,
            y_label: None,
            color: None,
        }));
        app.chat
            .push(ChatMessage::text(Role::Assistant, "THE NEWEST LINE"));
        let out = render(&mut app, 80, 20);
        assert!(
            out.contains("THE NEWEST LINE"),
            "newest message must be visible at the bottom:\n{out}"
        );
    }

    #[test]
    fn a_collapsed_panel_shows_its_label_and_none_of_its_content() {
        let mut app = App::new(120, 24);
        app.panels.upsert(
            "metrics",
            RenderSpec::Text {
                content: "CPU 82%".into(),
                style: None,
                bold: false,
                dim: false,
            },
        );
        let open = render_settled(&mut app, 120, 24);
        assert!(open.contains("⬢ metrics"), "expanded marker:\n{open}");
        assert!(open.contains("CPU 82%"), "content shown:\n{open}");

        app.panels.toggle_collapse_at(0);
        let folded = render_settled(&mut app, 120, 24);
        assert!(folded.contains("⬡ metrics"), "hollow marker:\n{folded}");
        assert!(
            !folded.contains("CPU 82%"),
            "content hidden while folded:\n{folded}"
        );
    }

    #[test]
    fn many_panels_become_a_tabbed_dock_instead_of_overflowing() {
        // The dock never squeezes panels into unreadable slivers or hides them behind `+N more`:
        // it shows the active tab and reports the cycle position (`j/k`).
        let mut app = App::new(120, 24);
        for i in 0..12 {
            app.panels.upsert(
                format!("panel-{i}"),
                RenderSpec::Table {
                    title: format!("t{i}"),
                    headers: vec!["a".into()],
                    rows: vec![crate::render_spec::Row {
                        cells: vec!["1".into()],
                        color: None,
                    }],
                },
            );
        }
        let out = render_settled(&mut app, 120, 24);
        assert!(out.contains("panel-0"), "active tab missing:\n{out}");
        assert!(out.contains("1/12"), "cycle position missing:\n{out}");
        assert!(out.contains("j/k"), "cycle hint missing:\n{out}");
        assert!(out.contains("t0"), "active panel content missing:\n{out}");
        assert!(
            !out.contains("t11"),
            "inactive panels must not be squeezed into the column:\n{out}"
        );
        assert!(!out.contains("more"), "no overflow note in a dock:\n{out}");

        app.panel_sel = 1;
        let next = render_settled(&mut app, 120, 24);
        assert!(next.contains("panel-1"), "tab switch:\n{next}");
        assert!(next.contains("2/12"), "cycle position moved:\n{next}");
        assert!(next.contains("t1"), "selected content:\n{next}");
    }

    // --- US3 (T032): responsive layouts, the overlay, and NO_COLOR --------------------------------

    #[test]
    fn narrow_terminal_hides_the_panel_column_and_the_overlay_brings_panels_back() {
        // Below 120 cols there is no room for a side-by-side column, so panels are invisible until
        // `p` opens the overlay (T036) — the gap that made panel output unreachable on a narrow term.
        let mut app = App::new(80, 24);
        app.chat.push(ChatMessage::text(Role::User, "hello"));
        app.panels.upsert(
            "metrics",
            RenderSpec::Text {
                content: "CPU 82%".into(),
                style: None,
                bold: false,
                dim: false,
            },
        );
        assert_eq!(app.layout_mode, LayoutMode::SinglePane);

        let closed = render(&mut app, 80, 24);
        assert!(
            !closed.contains("CPU 82%"),
            "panel hidden while the overlay is closed:\n{closed}"
        );

        app.panels_visible = true;
        let open = render(&mut app, 80, 24);
        assert!(
            open.contains("CPU 82%"),
            "overlay reveals the panel:\n{open}"
        );
        assert!(open.contains("panels"), "overlay is labelled:\n{open}");
    }

    #[test]
    fn the_overlay_is_single_pane_only() {
        // In TwoPane the panels already have a column, so `p` must not stack an overlay on top.
        let mut app = App::new(140, 40);
        app.panels.upsert("m", RenderSpec::Separator);
        app.panels_visible = true;
        assert_eq!(app.layout_mode, LayoutMode::TwoPane);
        assert!(!app.overlay_open(), "no overlay when a real column exists");
    }

    #[test]
    fn a_wide_but_short_terminal_stays_single_pane() {
        // 120+ cols but under 24 rows has no vertical room for panels beside chat (T034).
        assert_eq!(LayoutMode::from_size(160, 20), LayoutMode::SinglePane);
        assert_eq!(LayoutMode::from_size(160, 24), LayoutMode::TwoPane);
    }

    #[test]
    fn every_region_still_renders_without_color() {
        // NO_COLOR degrades to monochrome but must never blank a region (FR-014, SC-005). Symbols are
        // color-independent, so a matching symbol grid proves the layout survives unstyled.
        let mut app = App::new(120, 24);
        app.chat.push(ChatMessage::text(Role::User, "hello bee"));
        app.panels.upsert(
            "metrics",
            RenderSpec::Text {
                content: "CPU 82%".into(),
                style: None,
                bold: false,
                dim: false,
            },
        );
        let out = render_settled(&mut app, 120, 24);
        for expected in ["bee", "❯ hello bee", "metrics", "CPU 82%", "╭", "q quit"] {
            assert!(out.contains(expected), "{expected:?} missing:\n{out}");
        }
    }

    #[test]
    fn the_footer_advertises_yank_always_and_p_only_when_the_overlay_is_the_way_in() {
        // Wide + no panels: no reason to mention `p`.
        let mut wide = App::new(120, 24);
        let out = render(&mut wide, 120, 24);
        assert!(out.contains("y yank"), "yank hint missing:\n{out}");
        assert!(!out.contains("p panels"), "no overlay to advertise:\n{out}");

        // Narrow + panels: the overlay is the only way to see them, so `p` is advertised.
        let mut narrow = App::new(80, 24);
        narrow.panels.upsert("m", RenderSpec::Separator);
        let out = render(&mut narrow, 80, 24);
        assert!(out.contains("p panels"), "overlay hint missing:\n{out}");
    }

    #[test]
    fn the_footer_never_truncates_mid_hint_on_a_narrow_terminal() {
        // It sheds low-priority hints rather than getting cut off; quit must always survive.
        let mut app = App::new(50, 20);
        app.panels.upsert("m", RenderSpec::Separator);
        let out = render(&mut app, 50, 20);
        let footer = out.lines().last().unwrap_or_default();
        assert!(
            footer.contains("q quit"),
            "quit hint must survive:\n{footer}"
        );
        assert!(
            footer.chars().filter(|c| !c.is_whitespace()).count() > 0,
            "footer is not blank"
        );
    }

    #[test]
    fn panel_column_appears_only_when_populated() {
        // Same app, same size: the right-hand column exists only once a panel is upserted, so a US1
        // session (no panels) renders exactly as before — chat keeps the full width.
        let base = || {
            let mut a = App::new(120, 24);
            a.chat.push(ChatMessage::text(Role::Assistant, "hi"));
            a
        };
        let empty = render_settled(&mut base(), 120, 24);
        assert!(
            !empty.contains("metrics"),
            "no panel title when empty:\n{empty}"
        );

        let mut with = base();
        with.panels.upsert("metrics", RenderSpec::Separator);
        let populated = render_settled(&mut with, 120, 24);
        assert!(
            populated.contains("metrics"),
            "panel appears once populated:\n{populated}"
        );
        assert_ne!(empty, populated, "the panel column changes the layout");
    }

    // --- 009 US1 (T018/T020): the render path is what puts effects on screen ---------------------

    #[test]
    fn drawing_a_new_panel_registers_its_entrance_and_snapshots_what_it_drew() {
        // The whole US1 loop through the real renderer: layout assigns the panel a Rect, the
        // transition is registered against it, and the drawn content is kept as the outgoing half of
        // the next update.
        let mut app = App::new(120, 24);
        app.panels.upsert("metrics", RenderSpec::Separator);
        assert!(!app.effects.is_running(), "nothing animates before a frame");

        render(&mut app, 120, 24);
        assert!(app.effects.is_running(), "the panel entered");
        let panel = app.panels.get_mut("metrics").expect("panel");
        assert!(panel.pending.is_none(), "the transition was consumed");
        assert!(
            panel.fx.prev.is_some(),
            "the drawn content is the next update's outgoing half"
        );
    }

    // --- 009 US2 (T030/T034/T035): the level bounds what the agent gets ------------------------

    fn with_level(level: crate::config::VisualLevel) -> crate::config::VisualConfig {
        crate::config::VisualConfig {
            level,
            ..crate::config::VisualConfig::default()
        }
    }

    #[test]
    fn the_panel_column_never_exceeds_the_levels_share_of_the_screen() {
        // SC-005, measured on the real Rect the layout hands the column. `panels` is a third,
        // `panels-wide` a half — and 008's own sizing still narrows it further where it is stricter.
        for cols in [120u16, 160, 200] {
            let third = cols / 3;
            let half = cols / 2;
            assert!(
                panel_column_width(cols, crate::config::VisualLevel::Panels) <= third,
                "panels exceeded a third at {cols} cols"
            );
            assert!(
                panel_column_width(cols, crate::config::VisualLevel::PanelsWide) <= half,
                "panels-wide exceeded a half at {cols} cols"
            );
        }
    }

    #[test]
    fn a_wider_level_is_never_narrower_than_a_stricter_one() {
        // The tiers are a ceiling, so they must be monotonic. On a two-pane terminal 008's own
        // 50-column ceiling binds before either level cap, which is why these are `<=` and why
        // `panels-wide` widens nothing at these sizes — it separates the tiers on narrower
        // surfaces, and it is the tier one step below takeover.
        for cols in [120u16, 160, 200] {
            let strict = panel_column_width(cols, crate::config::VisualLevel::Panels);
            let wide = panel_column_width(cols, crate::config::VisualLevel::PanelsWide);
            assert!(strict <= wide, "tiers inverted at {cols} cols");
        }
        assert_eq!(
            panel_column_width(80, crate::config::VisualLevel::Panels),
            26,
            "below 008's clamp the level cap is what binds"
        );
        assert_eq!(
            panel_column_width(80, crate::config::VisualLevel::PanelsWide),
            30
        );
    }

    #[test]
    fn level_none_leaves_no_column_for_the_agent_at_all() {
        // FR-010: the gate routes panels inline before they ever reach the TUI, and even if one
        // arrived anyway there is no width for it to occupy.
        assert_eq!(panel_column_width(120, crate::config::VisualLevel::None), 0);
        let mut app = App::new(120, 24).with_visual(with_level(crate::config::VisualLevel::None));
        app.panels.upsert("metrics", RenderSpec::Separator);
        let out = render(&mut app, 120, 24);
        assert!(
            !out.contains("metrics"),
            "no panel column at level none:\n{out}"
        );
        assert_eq!(
            viewport_for(&app).panel_cols,
            0,
            "and the render tool is told so"
        );
    }

    #[test]
    fn level_none_strips_agent_effects_while_chrome_keeps_moving() {
        let visual = with_level(crate::config::VisualLevel::None);
        let area = Rect::new(0, 0, 20, 5);
        let spec = crate::tui::effects::panel_enter_spec();
        let ctx = crate::tui::effects::ResolveCtx {
            visual,
            area,
            origin: crate::tui::effects::Origin::Agent,
            color: true,
        };
        assert!(
            crate::tui::effects::resolve(&spec, &ctx).is_none(),
            "an agent effect is stripped entirely"
        );
        assert!(
            crate::tui::effects::resolve(
                &spec,
                &crate::tui::effects::ResolveCtx {
                    origin: crate::tui::effects::Origin::Chrome,
                    ..ctx
                }
            )
            .is_some(),
            "chrome is bee's own UI, not the agent's"
        );
    }

    // --- 010: markdown in the chat pane ---------------------------------------------------------

    #[test]
    fn settled_assistant_prose_renders_as_markdown_and_streaming_prose_does_not() {
        let mut app = App::new(120, 40);
        app.chat
            .push(ChatMessage::text(Role::Assistant, "a **bold** claim"));

        // Still streaming: shown verbatim, because an unclosed fence would make the message flicker
        // between code block and paragraph on every delta.
        let open = render_settled(&mut app, 60, 12);
        assert!(open.contains("**bold**"), "raw while open:\n{open}");

        // Closed: the markup became style, so the asterisks are gone from the glyphs.
        app.chat.last_mut().unwrap().mark_done();
        let closed = render_settled(&mut app, 60, 12);
        assert!(closed.contains("bold"), "the word survived:\n{closed}");
        assert!(
            !closed.contains("**"),
            "the asterisks became weight:\n{closed}"
        );
    }

    #[test]
    fn streaming_assistant_renders_completed_blocks_immediately_and_keeps_open_tail_raw() {
        let mut app = App::new(120, 40);
        app.chat.push(ChatMessage::text(
            Role::Assistant,
            "# Heading\n\nFirst **bold** block.\n\nSecond **open",
        ));
        let mid = render_settled(&mut app, 60, 16);
        assert!(
            mid.contains("Heading") && !mid.contains("# Heading"),
            "heading visible without raw # marker:\n{mid}"
        );
        assert!(
            mid.contains("First bold block."),
            "completed paragraph styled mid-stream:\n{mid}"
        );
        assert!(
            mid.contains("Second **open"),
            "open trailing paragraph stays raw:\n{mid}"
        );
    }

    #[test]
    fn a_declared_markdown_block_renders_styled_whatever_its_role() {
        // A skill body arrives as System-role markdown; it is rendered because the *sender* said it
        // is markdown, not because anything sniffed the content.
        let mut app = App::new(120, 40);
        app.chat.push(ChatMessage::markdown(
            Role::System,
            "# Skill\n\nuse **care**",
        ));
        let out = render_settled(&mut app, 60, 12);
        assert!(out.contains("Skill"), "heading text present:\n{out}");
        assert!(out.contains("care"));
        assert!(!out.contains("**"), "emphasis became style:\n{out}");
    }

    #[test]
    fn only_assistant_prose_is_treated_as_markdown() {
        // A tool result that happens to contain `**` is data, not markup — rendering it as markdown
        // would silently eat characters out of a command's output.
        let mut app = App::new(120, 40);
        app.chat
            .push(ChatMessage::text(Role::Tool, "✓ grep found **match**"));
        let out = render_settled(&mut app, 60, 12);
        assert!(out.contains("**match**"), "left verbatim:\n{out}");
    }

    #[test]
    fn the_published_viewport_reflects_the_level_so_the_tool_sizes_to_it() {
        // The render tool checks widgets against `panel_cols`; if that were the un-capped width the
        // tool would accept a widget the renderer then had to mangle.
        let mut app = App::new(120, 24).with_visual(with_level(crate::config::VisualLevel::Panels));
        app.panels.upsert("m", RenderSpec::Separator);
        let vp = viewport_for(&app);
        assert!(vp.panel_cols > 0 && vp.panel_cols <= 120 / 3);
        // Net of the panel column *and* the scrollbar gutter (010): `inline_cols` is what the chat
        // flow can actually draw into, not the width of the region it was handed.
        assert_eq!(vp.inline_cols, 120 - (vp.panel_cols + 2) - CHAT_GUTTER);
        assert_eq!(
            vp.cols, 120,
            "the reported terminal width is still the truth"
        );
    }

    // --- 009 US3 (T038/T039/T044/T046): the takeover and its escape hatch ----------------------

    fn with_takeover(cols: u16, rows: u16, ttl_ms: Option<u32>) -> App {
        let mut app = App::new(cols, rows);
        app.show_overlay(
            RenderSpec::Text {
                content: "TAKEOVER-BODY".into(),
                style: None,
                bold: false,
                dim: false,
            },
            ttl_ms,
            std::time::Instant::now(),
        );
        app
    }

    #[test]
    fn the_takeover_covers_chat_but_never_the_input_line() {
        // FR-014: the operator keeps typing throughout, so the input border and its contents must
        // still be on screen with a full-screen overlay up.
        let mut app = with_takeover(100, 24, Some(30_000));
        app.input.insert_str("still typing");
        let out = render(&mut app, 100, 24);
        assert!(out.contains("TAKEOVER-BODY"), "overlay content:\n{out}");
        assert!(out.contains("❯"), "the input prompt survives:\n{out}");
        assert!(out.contains("still typing"), "and so does the text:\n{out}");
        assert!(out.contains("bee"), "the header is never covered:\n{out}");
    }

    #[test]
    fn the_dismiss_hint_sits_in_the_overlays_last_row() {
        // FR-015. The hint's position is fixed so the operator never has to hunt for it.
        let mut app = with_takeover(100, 24, Some(12_000));
        let out = render(&mut app, 100, 24);
        let lines: Vec<&str> = out.lines().collect();
        // header(1) + chat(fill) + input(3) + footer(1): the overlay's last row is the one directly
        // above the input block.
        let hint_row = lines.len() - 5;
        assert!(
            lines[hint_row].contains("Esc to dismiss"),
            "hint not in the overlay's last row (row {hint_row}):\n{out}"
        );
        assert!(
            lines[hint_row].contains("auto-dismiss in 12s"),
            "countdown missing:\n{out}"
        );
    }

    #[test]
    fn the_hint_wins_the_last_row_even_when_the_content_has_no_room() {
        // The escape hatch must never be the thing that gets clipped, so it is laid out before the
        // content rather than after it.
        let mut app = with_takeover(60, 10, Some(5_000));
        let out = render(&mut app, 60, 10);
        assert!(out.contains("Esc to dismiss"), "hint dropped:\n{out}");
    }

    #[test]
    fn the_hint_is_present_without_color_just_unstyled() {
        // SC-010's shape for the overlay: `NO_COLOR` removes the dim treatment, never the text.
        let mut app = with_takeover(100, 24, Some(8_000));
        let out = render(&mut app, 100, 24);
        assert!(out.contains("Esc to dismiss"), "{out}");
    }

    #[test]
    fn a_dismissed_takeover_gives_the_chat_back() {
        // SC-006/FR-018: one frame after the dismissal completes, the chat is on screen again.
        let mut app = with_takeover(100, 24, Some(30_000));
        app.chat
            .push(ChatMessage::text(Role::Assistant, "underlying chat"));
        let covered = render(&mut app, 100, 24);
        assert!(!covered.contains("underlying chat"), "covered:\n{covered}");

        let now = std::time::Instant::now();
        app.overlay.as_mut().expect("overlay").dismiss(now);
        app.advance_overlay(now + std::time::Duration::from_millis(250));
        assert!(app.overlay.is_none(), "the fade-out finished");

        let restored = render(&mut app, 100, 24);
        assert!(
            restored.contains("underlying chat"),
            "the chat is back:\n{restored}"
        );
        assert!(!restored.contains("TAKEOVER-BODY"), "{restored}");
    }

    #[test]
    fn an_expired_takeover_is_gone_from_the_buffer() {
        // SC-007: absent after ttl + the 200ms fade.
        let t0 = std::time::Instant::now();
        let mut app = App::new(100, 24);
        app.show_overlay(
            RenderSpec::Text {
                content: "TAKEOVER-BODY".into(),
                style: None,
                bold: false,
                dim: false,
            },
            Some(1_000),
            t0,
        );
        app.advance_overlay(t0 + std::time::Duration::from_millis(1_250));
        assert!(app.overlay.is_none(), "expired and faded out");
        let out = render(&mut app, 100, 24);
        assert!(!out.contains("TAKEOVER-BODY"), "{out}");
    }

    #[test]
    fn a_zero_height_chat_area_makes_the_takeover_a_no_op() {
        // Spec edge case: no room is not a crash. Below the hard floor the layout shows the
        // too-small message and the overlay never gets an area at all.
        let mut app = with_takeover(30, 8, Some(5_000));
        let out = render(&mut app, 30, 8);
        assert!(out.contains("terminal too small"), "{out}");
    }

    #[test]
    fn a_motionless_session_draws_panels_with_no_effect_at_all() {
        // FR-006c end to end: same frame, same panel, nothing registered — so the loop has nothing
        // to advance and the operator sees final content immediately.
        let mut app = App::new(120, 24).with_visual(crate::config::VisualConfig {
            animations: false,
            ..crate::config::VisualConfig::default()
        });
        app.panels.upsert("metrics", RenderSpec::Separator);
        let out = render(&mut app, 120, 24);
        assert!(!app.effects.is_running(), "no motion may be registered");
        assert!(out.contains("metrics"), "the panel is on screen regardless");
    }

    // --- Chat text selection, scrolling, Unicode, multi-click, and mouse capture toggle ----------

    fn draw_buffer(app: &mut App, w: u16, h: u16) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(w, h)).expect("test backend");
        term.draw(|f| view(app, f)).expect("draw");
        term.backend().buffer().clone()
    }

    #[test]
    fn drag_select_highlights_chat_trims_padding_and_triggers_osc52_yank_with_footer_notice() {
        use crate::tui::app::update;
        use crate::tui::message::Message;
        use ratatui::style::Modifier;

        let mut app = App::new(60, 16);
        let mut reply = ChatMessage::text(Role::Assistant, "alpha beta\n\ngamma delta");
        reply.mark_done();
        app.chat.push(reply);
        let _ = draw_buffer(&mut app, 60, 16);

        let chat_y = app.chat_viewport.area.y;
        // Drag across "beta" on row 0 down through "gamma" on row 2 (includes blank row 1).
        update(&mut app, Message::MouseDown(6, chat_y));
        update(&mut app, Message::MouseDrag(4, chat_y + 2));

        // While dragging, selected cells are highlighted with REVERSED in the rendered buffer.
        let mid_buf = draw_buffer(&mut app, 60, 16);
        assert!(
            mid_buf[(6, chat_y)]
                .style()
                .add_modifier
                .contains(Modifier::REVERSED),
            "drag start cell highlighted"
        );
        assert!(
            !mid_buf[(5, chat_y)]
                .style()
                .add_modifier
                .contains(Modifier::REVERSED),
            "cell before drag start not highlighted"
        );
        assert!(
            mid_buf[(4, chat_y + 2)]
                .style()
                .add_modifier
                .contains(Modifier::REVERSED),
            "drag end cell highlighted"
        );

        // Mouse up auto-copies trimmed multi-line text via OSC 52 and shows footer confirmation.
        update(&mut app, Message::MouseUp(4, chat_y + 2));
        assert_eq!(app.take_yank().as_deref(), Some("beta\n\ngamma"));
        let after = render(&mut app, 60, 16);
        let footer = after.lines().last().unwrap_or_default();
        assert!(
            footer.contains("✓ copied 3 lines"),
            "footer should confirm copy:\n{footer}"
        );

        // Reverse drag (bottom-right to top-left) extracts the exact same text.
        update(&mut app, Message::MouseDown(4, chat_y + 2));
        update(&mut app, Message::MouseDrag(6, chat_y));
        update(&mut app, Message::MouseUp(6, chat_y));
        assert_eq!(app.take_yank().as_deref(), Some("beta\n\ngamma"));

        // Plain click without movement clears selection and does not yank.
        update(&mut app, Message::MouseDown(0, chat_y));
        update(&mut app, Message::MouseUp(0, chat_y));
        assert!(app.selection.is_none(), "single click clears selection");
        assert!(app.take_yank().is_none(), "single click does not copy");
    }

    #[test]
    fn drag_select_handles_wide_unicode_and_preserves_selection_across_wheel_scroll() {
        use crate::tui::app::update;
        use crate::tui::message::Message;

        let mut app = App::new(60, 14);
        for i in 0..25 {
            app.chat.push(ChatMessage::text(
                Role::System,
                format!("line-{i:02} 東京🚀 end"),
            ));
        }
        let _ = draw_buffer(&mut app, 60, 14);

        // Scroll up away from the bottom, re-render to update viewport `top`.
        update(&mut app, Message::ScrollUp(6));
        let _ = draw_buffer(&mut app, 60, 14);
        let chat_y = app.chat_viewport.area.y;
        let top_before = app.chat_viewport.top;
        assert!(top_before > 0, "scrolled away from top");

        // Find the first non-blank visible row (each System message adds a blank separator row).
        let buf = draw_buffer(&mut app, 60, 14);
        let mut target_dy = 0u16;
        for dy in 0..app.chat_viewport.area.height {
            let row_str: String = (0..10).map(|x| buf[(x, chat_y + dy)].symbol()).collect();
            if row_str.starts_with("line-") {
                target_dy = dy;
                break;
            }
        }
        let sy = chat_y + target_dy;
        // "line-XX 東京🚀 end": "東京🚀" begins at col 8 (width 6: cols 8..=13).
        // Start on col 9 (second cell of '東') and drag through col 13 (second cell of '🚀').
        update(&mut app, Message::MouseDown(9, sy));
        update(&mut app, Message::MouseDrag(13, sy));
        update(&mut app, Message::MouseUp(13, sy));
        assert_eq!(app.take_yank().as_deref(), Some("東京🚀"));

        // Wheel-scrolling afterward preserves the anchored selection rather than clobbering it.
        let saved_sel = app.selection;
        update(&mut app, Message::ScrollUp(3));
        assert_eq!(
            app.selection, saved_sel,
            "wheel scroll must not clobber active selection"
        );
    }

    #[test]
    fn double_click_selects_word_triple_click_selects_line_and_esc_clears_without_wiping_input() {
        use crate::tui::app::update;
        use crate::tui::message::Message;
        use crossterm::event::KeyCode;
        use std::time::{Duration, Instant};

        let mut app = App::new(60, 14);
        app.chat.push(ChatMessage::text(
            Role::System,
            "error: invalid_token_42 here",
        ));
        app.input.insert_str("keep my draft");
        let _ = draw_buffer(&mut app, 60, 14);
        let chat_y = app.chat_viewport.area.y;
        let t0 = Instant::now();

        // Double-click inside "invalid_token_42" (starts at col 7).
        app.mouse_down_at(12, chat_y, t0);
        app.mouse_up(12, chat_y);
        app.mouse_down_at(12, chat_y, t0 + Duration::from_millis(120));
        app.mouse_up(12, chat_y);
        assert_eq!(app.take_yank().as_deref(), Some("invalid_token_42"));

        // Triple-click within the multi-click window selects and copies the full trimmed line.
        app.mouse_down_at(12, chat_y, t0 + Duration::from_millis(240));
        app.mouse_up(12, chat_y);
        assert_eq!(
            app.take_yank().as_deref(),
            Some("error: invalid_token_42 here")
        );

        // Esc clears selection first and leaves the user's input draft untouched.
        update(&mut app, Message::key(KeyCode::Esc));
        assert!(app.selection.is_none(), "Esc clears active selection");
        assert_eq!(
            app.input.text(),
            "keep my draft",
            "Esc clearing selection must not wipe typed input"
        );
    }

    #[test]
    fn m_toggles_mouse_capture_and_keeps_keyboard_scrolling_and_focus_working() {
        use crate::tui::app::update;
        use crate::tui::message::Message;
        use crossterm::event::KeyCode;

        let mut app = App::new(80, 16);
        app.chat
            .push(ChatMessage::text(Role::System, "hello world"));
        assert!(app.mouse_capture);
        assert_eq!(app.take_mouse_capture_change(), None);

        // Switch to chat focus and toggle mouse capture off.
        update(&mut app, Message::key(KeyCode::Tab));
        assert_eq!(app.focus, Focus::Chat);
        update(&mut app, Message::char('m'));
        assert!(!app.mouse_capture);
        assert_eq!(app.take_mouse_capture_change(), Some(false));
        assert_eq!(app.take_mouse_capture_change(), None, "drained once");

        let screen = render(&mut app, 80, 16);
        let footer = screen.lines().last().unwrap_or_default();
        assert!(
            footer.contains("mouse off (m)"),
            "footer should show mouse-off escape hatch:\n{footer}"
        );

        // Keyboard scrolling and focus switching still work smoothly.
        update(&mut app, Message::key(KeyCode::PageUp));
        assert_eq!(app.scroll, 10);
        update(&mut app, Message::char('m'));
        assert!(app.mouse_capture);
        assert_eq!(app.take_mouse_capture_change(), Some(true));
    }

    #[test]
    fn help_overlay_blocks_mouse_selection_and_resize_clears_stale_selection() {
        use crate::tui::app::update;
        use crate::tui::message::Message;

        let mut app = App::new(60, 14);
        app.chat
            .push(ChatMessage::text(Role::System, "selectable line"));
        let _ = draw_buffer(&mut app, 60, 14);
        let chat_y = app.chat_viewport.area.y;

        // Help overlay blocks clicks/drags from selecting underlying chat text.
        app.help_open = true;
        update(&mut app, Message::MouseDown(0, chat_y));
        update(&mut app, Message::MouseDrag(9, chat_y));
        update(&mut app, Message::MouseUp(9, chat_y));
        assert!(app.selection.is_none());
        assert!(app.take_yank().is_none());

        // Close help, select text, then resize -> stale selection is cleared.
        app.help_open = false;
        update(&mut app, Message::MouseDown(0, chat_y));
        update(&mut app, Message::MouseDrag(9, chat_y));
        update(&mut app, Message::MouseUp(9, chat_y));
        assert!(app.selection.is_some());
        assert_eq!(app.take_yank().as_deref(), Some("selectable"));

        update(&mut app, Message::Resize(90, 20));
        assert!(app.selection.is_none(), "resize clears stale selection");
    }

    #[test]
    fn tool_call_landing_animates_only_its_row_and_scroll_cancels_stale_chat_fx() {
        let _no_color = crate::viz::palette::lock_no_color();
        std::env::remove_var("NO_COLOR");
        use crate::tui::app::update;
        use crate::tui::message::Message;

        let mut app = App::new(80, 24);
        update(&mut app, Message::ExchangeStarted);
        session_call(
            &mut app,
            "bash",
            serde_json::json!({ "command": "echo hi" }),
            ToolResult::ok("hi"),
        );
        // Frame 0 registers TurnOpen + CardLand on the Micro-Wax brick without scrambling the box.
        let buf = draw_buffer(&mut app, 80, 24);
        assert!(app.effects.is_running(), "card_land / turn_open started");
        assert!(symbols(&buf).contains("╭─ turn 1"));
        assert!(symbols(&buf).contains("▒ $ ⬣"));

        // Push enough lines to overflow the pane, then scroll up: viewport shift cancels chat fx.
        for i in 0..30 {
            app.chat
                .push(ChatMessage::text(Role::System, format!("filler {i}")));
        }
        let _ = draw_buffer(&mut app, 80, 24);
        // After viewport shift, the old card's chat effect was cancelled; advance one tick to flush.
        app.dt = std::time::Duration::from_millis(16);
        let _ = draw_buffer(&mut app, 80, 24);
        assert!(
            !app.effects.is_running(),
            "viewport shift must cancel stale chat-row effects so nothing smears"
        );
    }

    #[test]
    fn modal_open_focus_switch_and_expand_animate_and_settle_to_idle() {
        let _no_color = crate::viz::palette::lock_no_color();
        std::env::remove_var("NO_COLOR");
        use crate::tui::app::update;
        use crate::tui::message::Message;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = App::new(80, 24);
        update(&mut app, Message::ExchangeStarted);
        session_call(
            &mut app,
            "job_read",
            serde_json::json!({ "id": "j1" }),
            ToolResult::ok("line one"),
        );
        // Render and drain initial turn/card effects to idle.
        for _ in 0..35 {
            let _ = draw_buffer(&mut app, 80, 24);
            app.dt = std::time::Duration::from_millis(16);
        }
        assert!(!app.effects.is_running(), "initial effects settle to idle");

        // Tab to Chat, press `e` to expand -> CardExpand runs and settles.
        update(&mut app, Message::key(KeyCode::Tab));
        update(&mut app, Message::char('e'));
        app.dt = std::time::Duration::ZERO;
        let _ = draw_buffer(&mut app, 80, 24);
        assert!(app.effects.is_running(), "e expand triggers card_expand");
        for _ in 0..20 {
            app.dt = std::time::Duration::from_millis(16);
            let _ = draw_buffer(&mut app, 80, 24);
        }
        assert!(!app.effects.is_running(), "card_expand settles to idle");

        // Open Command Palette via Ctrl+K -> ModalOpen runs and settles.
        update(
            &mut app,
            Message::Key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL)),
        );
        app.dt = std::time::Duration::ZERO;
        let _ = draw_buffer(&mut app, 80, 24);
        assert!(app.effects.is_running(), "Ctrl+K triggers modal_enter");
        for _ in 0..25 {
            app.dt = std::time::Duration::from_millis(16);
            let _ = draw_buffer(&mut app, 80, 24);
        }
        assert!(
            !app.effects.is_running(),
            "modal_enter settles to idle while backdrop dim stays zero-cost"
        );
    }

    #[test]
    fn animations_off_suppresses_every_new_tachyonfx_cue() {
        use crate::tui::app::update;
        use crate::tui::message::Message;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = App::new(80, 24).with_visual(crate::config::VisualConfig {
            animations: false,
            ..crate::config::VisualConfig::default()
        });
        update(&mut app, Message::ExchangeStarted);
        session_call(
            &mut app,
            "bash",
            serde_json::json!({ "command": "echo quiet" }),
            ToolResult::ok("quiet"),
        );
        update(&mut app, Message::key(KeyCode::Tab));
        update(&mut app, Message::char('e'));
        update(&mut app, Message::key(KeyCode::Tab));
        update(
            &mut app,
            Message::Key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL)),
        );
        let _ = draw_buffer(&mut app, 80, 24);
        assert!(
            !app.effects.is_running(),
            "animations=false must keep is_running() permanently false"
        );
    }
}
