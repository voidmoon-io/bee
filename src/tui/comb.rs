//! B3 Micro-Wax Comb renderer for turn tool calls.
//!
//! Represents each turn's tool calls as staggered 2-row interlocking 5-column wax bricks whose color
//! encodes live outcome and whose shade texture + glyph encode tool weight (`░⬡` passive reads,
//! `▒⬣` shell/scripts, `▓⬢` workspace edits, `◇❖` external/MCP, `✗` error, `⚠` kernel denial).
//! Rendering is derived live from [`CallLedger`] + active [`crate::repl::presentation::Verbosity`] + focused cell so toggling
//! between Quiet (comb + status) and Code (comb + inline code/diffs ran) immediately re-flows the
//! entire transcript.

use std::time::Duration;

use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Span;

use super::chat::{ChatMessage, Role};
use super::theme_bridge::{dim_style, role_style, role_style_bold, wax_cell_style, WaxTier};
use crate::repl::presentation::{
    card_head, CallLedger, CallOutcome, CardHead, CardLineKind, HeadStatus, InvocationId,
};
use crate::safe_text::{safe_block, safe_line};
use crate::viz::glyph;
use crate::viz::theme::Role as ThemeRole;

/// Fixed display width of one Micro-Wax brick: `[shoulder][3-char tag][glyph]`.
pub const BRICK_W: usize = 5;
/// Column stride between adjacent bricks on the same row (5-col brick + 1-col grout).
const BRICK_STRIDE: usize = BRICK_W + 1;
/// Horizontal half-brick stagger applied to odd bricks on the lower row of each 2-row band.
const STAGGER: usize = BRICK_STRIDE / 2;

/// Maximum code lines shown inline per call in Code (Verbose) mode before eliding.
const MAX_INLINE_CODE_LINES: usize = 16;
/// Maximum diff lines per side (`-` / `+`) shown inline for `edit_file` / `write_file`.
const MAX_INLINE_DIFF_LINES: usize = 6;
/// Maximum output preview lines shown when inspecting a passive/read call.
const MAX_PEEK_OUTPUT_LINES: usize = 10;

/// Screen-space hitbox for one rendered Micro-Wax brick, used for click-to-inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombHit {
    pub area: Rect,
    pub call_number: usize,
}

/// Coarse impact weight of a tool, encoded as brick texture & surface saturation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCategory {
    /// Passive inspection (`read_file`, `search`, `glob`, `list_directory`, `gitlog`, ...).
    Read,
    /// Code/command execution (`bash`, `vbash`, `codemode`).
    Exec,
    /// Workspace mutation (`edit_file`, `write_file`, `ensure_line`, ...).
    Write,
    /// External / MCP / network / model consultation.
    External,
    /// Any other tool.
    Other,
}

impl ToolCategory {
    pub fn classify(tool_name: &str) -> Self {
        match tool_name {
            "read_file" | "search" | "glob" | "list_directory" | "gitlog" | "source_read"
            | "source_list" | "astgrep" | "astgrep_search" | "receipt_verify" | "scanner" => {
                Self::Read
            }
            "bash" | "vbash" | "codemode" => Self::Exec,
            "edit_file" | "write_file" | "ensure_line" | "tool_create" | "git_push" => Self::Write,
            "fetch" | "consult" | "ask_model" | "ask_user" => Self::External,
            other
                if other.starts_with("mcp__")
                    || other.starts_with("http_")
                    || other.starts_with("linear")
                    || other.starts_with("siem_") =>
            {
                Self::External
            }
            _ => Self::Other,
        }
    }

    /// True when this tool runs code or mutates files — automatically expanded in Code mode.
    pub fn shows_code_in_verbose(tool_name: &str) -> bool {
        matches!(
            tool_name,
            "bash" | "vbash" | "codemode" | "edit_file" | "write_file" | "ensure_line"
        )
    }
}

/// Live outcome state of a brick (drives color role & alarm precedence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombStatus {
    Running,
    Ok,
    Cached,
    Failed,
    Denied,
}

impl CombStatus {
    pub fn is_alarm(self) -> bool {
        matches!(self, Self::Failed | Self::Denied)
    }
}

/// One top-level tool call brick in a turn's comb (with any nested child calls rolled up).
#[derive(Debug, Clone)]
pub struct CombCell {
    pub call_number: usize,
    pub tool_name: String,
    pub category: ToolCategory,
    pub status: CombStatus,
    pub duration: Option<Duration>,
    pub invocation: Option<InvocationId>,
    /// Nested child call numbers (e.g. tools invoked inside a `vbash` or `codemode` script).
    pub children: Vec<usize>,
    /// Index into `app.chat` for fallback rendering when a synthetic test message isn't in the ledger.
    pub chat_index: usize,
}

/// One laid-out row of a B3 Micro-Wax Comb, ready to wrap inside `boxed_row`.
#[derive(Debug, Clone)]
pub struct CombRow {
    pub spans: Vec<Span<'static>>,
    /// `(inner_x_offset, width, call_number)` for every brick on this row.
    pub bricks: Vec<(u16, u16, usize)>,
}

/// Styled line inside an inline code/diff/inspect block.
#[derive(Debug, Clone)]
pub struct DetailRow {
    pub spans: Vec<Span<'static>>,
}

/// Collect top-level [`CombCell`]s for a contiguous turn slice of chat messages, rolling nested
/// `vbash`/`codemode` child calls into their enclosing parent brick.
pub fn collect_turn_cells(
    chat: &[ChatMessage],
    range: std::ops::Range<usize>,
    ledger: Option<&CallLedger>,
) -> Vec<CombCell> {
    let mut cells: Vec<CombCell> = Vec::new();
    for idx in range {
        let msg = &chat[idx];
        if msg.role != Role::Tool {
            continue;
        }
        let Some(call_number) = msg.call_number else {
            continue;
        };
        let card = ledger.and_then(|l| l.get(call_number));
        let (tool_name, status, duration, parent_inv, invocation) = if let Some(card) = card {
            let status = status_from_outcome(&card.event.outcome, card.event.context.replay);
            (
                card.event.call.name.clone(),
                status,
                card.duration,
                card.event
                    .context
                    .parent
                    .clone()
                    .or_else(|| msg.parent.clone()),
                Some(card.event.context.invocation.clone()),
            )
        } else {
            let status = status_from_card_lines(msg);
            (
                msg.tool_name.clone().unwrap_or_else(|| "tool".into()),
                status,
                None,
                msg.parent.clone(),
                msg.invocation.clone(),
            )
        };

        // Roll nested subcalls under their parent `vbash`/`codemode` cell when the parent is in
        // this turn slice so the comb stays compact and shows `vb+N` / `cm+N`.
        if let Some(parent_id) = &parent_inv {
            if let Some(parent) = cells
                .iter_mut()
                .rev()
                .find(|c| c.invocation.as_ref() == Some(parent_id))
            {
                parent.children.push(call_number);
                // Escalate parent alarm state if any nested child was denied or failed.
                if status == CombStatus::Denied {
                    parent.status = CombStatus::Denied;
                } else if status == CombStatus::Failed && parent.status != CombStatus::Denied {
                    parent.status = CombStatus::Failed;
                }
                continue;
            }
        }

        let category = ToolCategory::classify(&tool_name);
        cells.push(CombCell {
            call_number,
            tool_name,
            category,
            status,
            duration,
            invocation,
            children: Vec::new(),
            chat_index: idx,
        });
    }
    cells
}

fn status_from_outcome(outcome: &CallOutcome, replay: bool) -> CombStatus {
    match outcome {
        CallOutcome::Running => CombStatus::Running,
        CallOutcome::Unresolved { .. } => CombStatus::Failed,
        CallOutcome::Completed { result, audit } => {
            if audit.iter().any(|ev| ev.decision == "denied") {
                CombStatus::Denied
            } else if result.is_error {
                CombStatus::Failed
            } else if replay {
                CombStatus::Cached
            } else {
                CombStatus::Ok
            }
        }
    }
}

fn status_from_card_lines(msg: &ChatMessage) -> CombStatus {
    if msg
        .card_lines
        .iter()
        .any(|l| l.kind == CardLineKind::Denial)
    {
        CombStatus::Denied
    } else if msg.card_lines.iter().any(|l| l.kind == CardLineKind::Error) {
        CombStatus::Failed
    } else if msg
        .card_lines
        .first()
        .is_some_and(|l| l.kind == CardLineKind::Running)
    {
        CombStatus::Running
    } else {
        CombStatus::Ok
    }
}

/// Short 1–3 column tag displayed inside a 5-column Micro-Wax brick.
pub fn short_tag(tool_name: &str, status: CombStatus, child_count: usize) -> String {
    match tool_name {
        "read_file" => "rd".into(),
        "search" => "rg".into(),
        "glob" => "gl".into(),
        "list_directory" => "ls".into(),
        "edit_file" => "ed".into(),
        "write_file" => "wr".into(),
        "ensure_line" => "el".into(),
        "bash" => {
            if status == CombStatus::Failed {
                "$!".into()
            } else {
                "$".into()
            }
        }
        "vbash" => match child_count {
            0 => "vb".into(),
            1..=9 => format!("vb{child_count}"),
            _ => "vb+".into(),
        },
        "codemode" => match child_count {
            0 => "cm".into(),
            1..=9 => format!("cm{child_count}"),
            _ => "cm+".into(),
        },
        "gitlog" => "git".into(),
        "git_push" => "psh".into(),
        "fetch" => "net".into(),
        "ask_user" | "ask_model" => "ask".into(),
        "consult" => "cns".into(),
        other if other.starts_with("mcp__") => "mc".into(),
        other if other.starts_with("plan") => "pln".into(),
        other if other.starts_with("skill") => "sk".into(),
        other if other.starts_with("linear") => "lin".into(),
        other if other.starts_with("siem_") => "sim".into(),
        other if other.starts_with("source_") => "src".into(),
        other => {
            let clean = safe_line(other);
            let mut out = String::new();
            for ch in clean.chars().filter(|c| c.is_ascii_alphanumeric()) {
                out.push(ch);
                if out.len() == 3 {
                    break;
                }
            }
            if out.is_empty() {
                "tl".into()
            } else {
                out
            }
        }
    }
}

fn center_3(s: &str) -> String {
    let chars: Vec<char> = s.chars().take(3).collect();
    match chars.len() {
        0 => "   ".into(),
        1 => format!(" {} ", chars[0]),
        2 => format!(" {}{}", chars[0], chars[1]),
        _ => chars.into_iter().collect(),
    }
}

fn brick_appearance(
    cell: &CombCell,
    selected: bool,
    comb_tick: u64,
    animated: bool,
) -> (char, char, Style) {
    let (shoulder, glyph_ch, base_role, base_tier, base_bold) = match cell.status {
        CombStatus::Denied => ('⚠', '⚠', ThemeRole::Error, WaxTier::Bright, true),
        CombStatus::Failed => ('✗', '✗', ThemeRole::Error, WaxTier::Dense, true),
        CombStatus::Running => {
            let phase = if animated {
                (comb_tick % 4) as usize
            } else {
                1
            };
            let sh = ['░', '▒', '▓', '▒'][phase];
            let tier = if animated && comb_tick % 2 == 1 {
                WaxTier::Bright
            } else {
                WaxTier::Dense
            };
            (sh, '⬡', ThemeRole::Info, tier, true)
        }
        CombStatus::Cached => ('·', '○', ThemeRole::Dim, WaxTier::Frosted, false),
        CombStatus::Ok => match cell.category {
            ToolCategory::Read => ('░', '⬡', ThemeRole::Success, WaxTier::Frosted, false),
            ToolCategory::Exec => ('▒', '⬣', ThemeRole::Success, WaxTier::Weave, false),
            ToolCategory::Write => ('▓', '⬢', ThemeRole::Success, WaxTier::Dense, true),
            ToolCategory::External => ('◇', '❖', ThemeRole::Accent, WaxTier::Weave, false),
            ToolCategory::Other => ('▒', '⬢', ThemeRole::Success, WaxTier::Weave, false),
        },
    };
    let (role, tier, bold) = if selected {
        (ThemeRole::Accent, WaxTier::Bright, true)
    } else {
        (base_role, base_tier, base_bold)
    };
    (shoulder, glyph_ch, wax_cell_style(role, tier, bold))
}

/// Lay out `cells` into staggered 2-row interlocking B3 Micro-Wax Comb bands fitted to `inner_width`.
///
/// Every returned [`CombRow`] is guaranteed to have display width `<= inner_width` so enclosing
/// turn box borders stay square at every terminal width.
pub fn layout_comb_rows(
    cells: &[CombCell],
    inner_width: usize,
    selected_call: Option<usize>,
    comb_tick: u64,
    animated: bool,
) -> Vec<CombRow> {
    if cells.is_empty() || inner_width < BRICK_W {
        return Vec::new();
    }

    // How many (even, odd) pairs fit horizontally in one 2-row staggered band.
    // Row 1 (odd) starts at `STAGGER` and ends at `STAGGER + (pairs - 1) * BRICK_STRIDE + BRICK_W`.
    // Solving `3 + (p - 1) * 6 + 5 <= inner_width` => `p = (inner_width - 2) / 6`.
    let can_stagger = inner_width >= STAGGER + BRICK_W;
    let pairs_per_band = if can_stagger {
        (inner_width.saturating_sub(2) / BRICK_STRIDE).max(1)
    } else {
        1
    };
    let cells_per_band = if can_stagger { pairs_per_band * 2 } else { 1 };

    let mut rows = Vec::new();
    for band in cells.chunks(cells_per_band) {
        if !can_stagger {
            let cell = &band[0];
            let (sh, gl, st) = brick_appearance(
                cell,
                selected_call == Some(cell.call_number),
                comb_tick,
                animated,
            );
            let tag = center_3(&short_tag(
                &cell.tool_name,
                cell.status,
                cell.children.len(),
            ));
            rows.push(CombRow {
                spans: vec![Span::styled(format!("{sh}{tag}{gl}"), st)],
                bricks: vec![(0, BRICK_W as u16, cell.call_number)],
            });
            continue;
        }

        // Row 0 holds even indices (0, 2, 4, ...); Row 1 holds odd indices (1, 3, 5, ...),
        // shifted right by `STAGGER` columns so each odd brick nestles beneath the seam above.
        let mut even_spans: Vec<Span<'static>> = Vec::new();
        let mut even_bricks: Vec<(u16, u16, usize)> = Vec::new();
        let mut odd_spans: Vec<Span<'static>> = Vec::new();
        let mut odd_bricks: Vec<(u16, u16, usize)> = Vec::new();

        for (i, cell) in band.iter().enumerate() {
            let is_odd = i % 2 == 1;
            let pair = i / 2;
            let (sh, gl, st) = brick_appearance(
                cell,
                selected_call == Some(cell.call_number),
                comb_tick,
                animated,
            );
            let tag = center_3(&short_tag(
                &cell.tool_name,
                cell.status,
                cell.children.len(),
            ));
            let brick_text = format!("{sh}{tag}{gl}");

            if !is_odd {
                let x = pair * BRICK_STRIDE;
                if x + BRICK_W > inner_width {
                    break;
                }
                if pair > 0 {
                    even_spans.push(Span::raw(" "));
                }
                even_spans.push(Span::styled(brick_text, st));
                even_bricks.push((x as u16, BRICK_W as u16, cell.call_number));
            } else {
                let x = STAGGER + pair * BRICK_STRIDE;
                if x + BRICK_W > inner_width {
                    break;
                }
                if pair == 0 {
                    odd_spans.push(Span::raw(" ".repeat(STAGGER)));
                } else {
                    odd_spans.push(Span::raw(" "));
                }
                odd_spans.push(Span::styled(brick_text, st));
                odd_bricks.push((x as u16, BRICK_W as u16, cell.call_number));
            }
        }

        if !even_spans.is_empty() {
            rows.push(CombRow {
                spans: even_spans,
                bricks: even_bricks,
            });
        }
        if !odd_spans.is_empty() {
            rows.push(CombRow {
                spans: odd_spans,
                bricks: odd_bricks,
            });
        }
    }
    rows
}

/// Build structured code / diff / child-tree / error lines for one call card (used both in Code
/// mode and when peeking/expanding a selected brick in Quiet mode).
///
/// `include_passive_output` is `true` when the operator explicitly selected/expanded this call so
/// passive reads (`read_file`, `search`, ...) also show a bounded preview of what came back.
pub fn detail_lines_for_call(
    call_number: usize,
    children: &[usize],
    ledger: &CallLedger,
    inner_width: usize,
    include_passive_output: bool,
) -> Vec<DetailRow> {
    let Some(card) = ledger.get(call_number) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let event = &card.event;
    let tool = event.call.name.as_str();
    let is_alarm = matches!(&event.outcome, CallOutcome::Unresolved { .. })
        || matches!(
            &event.outcome,
            CallOutcome::Completed { result, audit }
                if result.is_error || audit.iter().any(|e| e.decision == "denied")
        );
    let gutter_style = if is_alarm {
        role_style(ThemeRole::Error)
    } else {
        role_style(ThemeRole::Accent)
    };
    let text_w = inner_width.saturating_sub(4).max(1);

    // 1. Code / command / diff body — never raw single-line JSON.
    let mut rendered_code = false;
    match tool {
        "bash" | "vbash" => {
            if let Some(cmd) = event
                .call
                .arguments
                .get("command")
                .or_else(|| event.call.arguments.get("script"))
                .and_then(|v| v.as_str())
            {
                rendered_code = true;
                push_code_block(
                    &mut out,
                    cmd,
                    MAX_INLINE_CODE_LINES,
                    text_w,
                    gutter_style,
                    call_number,
                );
            }
        }
        "codemode" => {
            if let Some(src) = event.call.arguments.get("source").and_then(|v| v.as_str()) {
                rendered_code = true;
                push_code_block(
                    &mut out,
                    src,
                    MAX_INLINE_CODE_LINES,
                    text_w,
                    gutter_style,
                    call_number,
                );
            }
        }
        "edit_file" => {
            rendered_code = push_edit_diff(
                &mut out,
                &event.call.arguments,
                &event.outcome,
                text_w,
                gutter_style,
            );
        }
        "write_file" => {
            if let Some(content) = event.call.arguments.get("content").and_then(|v| v.as_str()) {
                rendered_code = true;
                let lines: Vec<&str> = content.lines().collect();
                for line in lines.iter().take(MAX_INLINE_DIFF_LINES) {
                    let clean = safe_line(line);
                    for wl in textwrap::wrap(&clean, text_w.saturating_sub(2).max(1)) {
                        out.push(DetailRow {
                            spans: vec![
                                Span::styled("  ┃ ", gutter_style),
                                Span::styled(format!("+ {wl}"), role_style(ThemeRole::Success)),
                            ],
                        });
                    }
                }
                if lines.len() > MAX_INLINE_DIFF_LINES {
                    out.push(DetailRow {
                        spans: vec![
                            Span::styled("  ┃ ", gutter_style),
                            Span::styled(
                                format!(
                                    "… +{} more line(s) (/show {call_number})",
                                    lines.len() - MAX_INLINE_DIFF_LINES
                                ),
                                dim_style(),
                            ),
                        ],
                    });
                }
            }
        }
        "ensure_line" => {
            if let Some(line) = event.call.arguments.get("line").and_then(|v| v.as_str()) {
                rendered_code = true;
                let clean = safe_line(line);
                out.push(DetailRow {
                    spans: vec![
                        Span::styled("  ┃ ", gutter_style),
                        Span::styled(format!("+ {clean}"), role_style(ThemeRole::Success)),
                    ],
                });
            }
        }
        _ => {}
    }

    // 2. Nested child call tree (`├─` / `└─`) for `vbash` / `codemode`.
    if !children.is_empty() {
        for (i, &child_num) in children.iter().enumerate() {
            let branch = if i + 1 == children.len() {
                "  └─ "
            } else {
                "  ├─ "
            };
            if let Some(child_card) = ledger.get(child_num) {
                if let Some(ch_head) = card_head(child_num, &child_card.event, child_card.duration)
                {
                    out.push(format_child_tree_row(branch, &ch_head, inner_width));
                }
            }
        }
    }

    // 3. Failure preview / kernel denials / optional peek output.
    match &event.outcome {
        CallOutcome::Running => {}
        CallOutcome::Unresolved { detail } => {
            for line in safe_block(detail).lines().take(4) {
                for wl in textwrap::wrap(line, text_w) {
                    out.push(DetailRow {
                        spans: vec![
                            Span::styled("  ┃ ", role_style(ThemeRole::Error)),
                            Span::styled(wl.into_owned(), role_style(ThemeRole::Error)),
                        ],
                    });
                }
            }
        }
        CallOutcome::Completed { result, audit } => {
            if result.is_error {
                let preview = crate::repl::summary::preview(tool, result);
                for pl in preview.iter().take(4) {
                    for wl in textwrap::wrap(pl, text_w) {
                        out.push(DetailRow {
                            spans: vec![
                                Span::styled("  ┃ ", role_style(ThemeRole::Error)),
                                Span::styled(wl.into_owned(), role_style(ThemeRole::Error)),
                            ],
                        });
                    }
                }
            } else if include_passive_output
                && (!rendered_code || !result.content.trim().is_empty())
            {
                let meaningful = crate::repl::summary::meaningful_lines(result);
                let cap = if rendered_code {
                    4
                } else {
                    MAX_PEEK_OUTPUT_LINES
                };
                for ml in meaningful.iter().take(cap) {
                    let clean = safe_line(ml);
                    for wl in textwrap::wrap(&clean, text_w) {
                        out.push(DetailRow {
                            spans: vec![
                                Span::styled("  │ ", dim_style()),
                                Span::styled(wl.into_owned(), dim_style()),
                            ],
                        });
                    }
                }
                if meaningful.len() > cap {
                    out.push(DetailRow {
                        spans: vec![Span::styled(
                            format!(
                                "    … {} more line(s) (/show {call_number})",
                                meaningful.len() - cap
                            ),
                            dim_style(),
                        )],
                    });
                }
            }

            // Kernel denials ALWAYS surface (Principle 2).
            for ev in audit {
                if ev.decision == "denied" {
                    let msg = format!(
                        "{} DENIED {} {}",
                        glyph::WARN,
                        safe_line(&ev.op),
                        safe_line(&ev.target)
                    );
                    for wl in textwrap::wrap(&msg, text_w) {
                        out.push(DetailRow {
                            spans: vec![
                                Span::styled("  ┃ ", role_style_bold(ThemeRole::Error)),
                                Span::styled(wl.into_owned(), role_style_bold(ThemeRole::Error)),
                            ],
                        });
                    }
                }
            }
        }
    }

    out
}

fn push_code_block(
    out: &mut Vec<DetailRow>,
    source: &str,
    max_lines: usize,
    text_w: usize,
    gutter_style: Style,
    call_number: usize,
) {
    let clean = safe_block(source);
    let all_lines: Vec<&str> = clean.lines().collect();
    for line in all_lines.iter().take(max_lines) {
        let expanded = if line.contains('\t') {
            line.replace('\t', "    ")
        } else {
            (*line).to_string()
        };
        if expanded.is_empty() {
            out.push(DetailRow {
                spans: vec![Span::styled("  ┃ ", gutter_style)],
            });
            continue;
        }
        for wl in textwrap::wrap(&expanded, text_w) {
            let line_style = if expanded.trim_start().starts_with('#')
                || expanded.trim_start().starts_with("//")
            {
                dim_style()
            } else {
                role_style(ThemeRole::Text)
            };
            out.push(DetailRow {
                spans: vec![
                    Span::styled("  ┃ ", gutter_style),
                    Span::styled(wl.into_owned(), line_style),
                ],
            });
        }
    }
    if all_lines.len() > max_lines {
        out.push(DetailRow {
            spans: vec![
                Span::styled("  ┃ ", gutter_style),
                Span::styled(
                    format!(
                        "… {} more line(s) (/show {call_number})",
                        all_lines.len() - max_lines
                    ),
                    dim_style(),
                ),
            ],
        });
    }
}

fn push_edit_diff(
    out: &mut Vec<DetailRow>,
    args: &serde_json::Value,
    outcome: &CallOutcome,
    text_w: usize,
    gutter_style: Style,
) -> bool {
    let mut emitted = false;
    let diff_w = text_w.saturating_sub(2).max(1);
    let old = args
        .get("old_string")
        .or_else(|| args.get("old_text"))
        .or_else(|| args.get("old"))
        .and_then(|v| v.as_str());
    let new = args
        .get("new_string")
        .or_else(|| args.get("new_text"))
        .or_else(|| args.get("new"))
        .and_then(|v| v.as_str());

    if let Some(old_s) = old {
        emitted = true;
        let lines: Vec<&str> = old_s.lines().collect();
        for line in lines.iter().take(MAX_INLINE_DIFF_LINES) {
            let clean = safe_line(line);
            for wl in textwrap::wrap(&clean, diff_w) {
                out.push(DetailRow {
                    spans: vec![
                        Span::styled("  ┃ ", gutter_style),
                        Span::styled(format!("- {wl}"), role_style(ThemeRole::Error)),
                    ],
                });
            }
        }
        if lines.len() > MAX_INLINE_DIFF_LINES {
            out.push(DetailRow {
                spans: vec![
                    Span::styled("  ┃ ", gutter_style),
                    Span::styled(
                        format!("… -{} more line(s)", lines.len() - MAX_INLINE_DIFF_LINES),
                        dim_style(),
                    ),
                ],
            });
        }
    }
    if let Some(new_s) = new {
        emitted = true;
        let lines: Vec<&str> = new_s.lines().collect();
        for line in lines.iter().take(MAX_INLINE_DIFF_LINES) {
            let clean = safe_line(line);
            for wl in textwrap::wrap(&clean, diff_w) {
                out.push(DetailRow {
                    spans: vec![
                        Span::styled("  ┃ ", gutter_style),
                        Span::styled(format!("+ {wl}"), role_style(ThemeRole::Success)),
                    ],
                });
            }
        }
        if lines.len() > MAX_INLINE_DIFF_LINES {
            out.push(DetailRow {
                spans: vec![
                    Span::styled("  ┃ ", gutter_style),
                    Span::styled(
                        format!("… +{} more line(s)", lines.len() - MAX_INLINE_DIFF_LINES),
                        dim_style(),
                    ),
                ],
            });
        }
    }

    if !emitted {
        if let CallOutcome::Completed { result, .. } = outcome {
            if let Some(diff) = result.diff.as_deref() {
                let mut shown = 0usize;
                for line in diff.lines() {
                    if line.starts_with("---") || line.starts_with("+++") || line.starts_with("@@")
                    {
                        continue;
                    }
                    let (st, clean) = if line.starts_with('+') {
                        (role_style(ThemeRole::Success), safe_line(line))
                    } else if line.starts_with('-') {
                        (role_style(ThemeRole::Error), safe_line(line))
                    } else {
                        continue;
                    };
                    emitted = true;
                    out.push(DetailRow {
                        spans: vec![
                            Span::styled("  ┃ ", gutter_style),
                            Span::styled(clean.into_owned(), st),
                        ],
                    });
                    shown += 1;
                    if shown >= MAX_INLINE_DIFF_LINES * 2 {
                        break;
                    }
                }
            }
        }
    }
    emitted
}

fn format_child_tree_row(branch: &str, head: &CardHead, inner_width: usize) -> DetailRow {
    let mark_style = match head.status {
        HeadStatus::Ok => role_style_bold(ThemeRole::Success),
        HeadStatus::Running => role_style_bold(ThemeRole::Info),
        HeadStatus::Failed | HeadStatus::Unresolved => role_style_bold(ThemeRole::Error),
    };
    let mut body = head.label().to_string();
    if !head.target.is_empty() {
        body.push(' ');
        body.push_str(&head.target);
    }
    let outcome = head
        .outcome
        .as_deref()
        .map(|o| format!(" → {o}"))
        .unwrap_or_default();
    let dur = head
        .duration
        .filter(|d| d.as_millis() >= 100)
        .map(|d| format!(" ({:.1}s)", d.as_secs_f64()))
        .unwrap_or_default();
    let avail = inner_width.saturating_sub(branch.chars().count() + 2);
    let combined = format!("{body}{outcome}{dur}");
    let clipped = if combined.chars().count() > avail {
        let mut s: String = combined.chars().take(avail.saturating_sub(1)).collect();
        s.push('…');
        s
    } else {
        combined
    };
    DetailRow {
        spans: vec![
            Span::styled(branch.to_string(), dim_style()),
            Span::styled(format!("{} ", head.mark()), mark_style),
            Span::styled(clipped, role_style(ThemeRole::Text)),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ToolCall;
    use crate::repl::presentation::{CallContext, CallEvent};
    use crate::tools::ToolResult;

    fn sample_cell(num: usize, name: &str, status: CombStatus) -> CombCell {
        CombCell {
            call_number: num,
            tool_name: name.into(),
            category: ToolCategory::classify(name),
            status,
            duration: None,
            invocation: None,
            children: Vec::new(),
            chat_index: num - 1,
        }
    }

    #[test]
    fn micro_wax_layout_staggers_even_and_odd_bricks_within_width() {
        let cells = vec![
            sample_cell(1, "read_file", CombStatus::Ok),
            sample_cell(2, "search", CombStatus::Ok),
            sample_cell(3, "vbash", CombStatus::Ok),
            sample_cell(4, "edit_file", CombStatus::Ok),
            sample_cell(5, "bash", CombStatus::Failed),
            sample_cell(6, "bash", CombStatus::Running),
        ];
        let rows = layout_comb_rows(&cells, 60, Some(3), 0, true);
        assert_eq!(rows.len(), 2, "6 cells fit in one 2-row staggered band");
        assert_eq!(rows[0].bricks, vec![(0, 5, 1), (6, 5, 3), (12, 5, 5)]);
        assert_eq!(rows[1].bricks, vec![(3, 5, 2), (9, 5, 4), (15, 5, 6)]);

        let row0: String = rows[0].spans.iter().map(|s| s.content.as_ref()).collect();
        let row1: String = rows[1].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(row0.contains("░ rd⬡"), "read brick: {row0:?}");
        assert!(row0.contains("▒ vb⬣"), "vbash brick: {row0:?}");
        assert!(row0.contains("✗ $!✗"), "failed bash brick: {row0:?}");
        assert!(row1.starts_with("   "), "odd row staggered by 3: {row1:?}");
        assert!(row1.contains("▓ ed⬢"), "edit brick: {row1:?}");
    }

    #[test]
    fn narrow_width_wraps_into_multiple_bands_without_overflowing() {
        let cells: Vec<CombCell> = (1..=10)
            .map(|i| sample_cell(i, "read_file", CombStatus::Ok))
            .collect();
        let inner_w = 18;
        let rows = layout_comb_rows(&cells, inner_w, None, 0, false);
        assert!(
            rows.len() >= 4,
            "should wrap into >=2 bands: {}",
            rows.len()
        );
        for row in &rows {
            let w: usize = row
                .spans
                .iter()
                .map(|s| unicode_width::UnicodeWidthStr::width(s.content.as_ref()))
                .sum();
            assert!(w <= inner_w, "row width {w} exceeded {inner_w}");
        }
    }

    #[test]
    fn detail_lines_render_vbash_script_and_child_tree_without_raw_json() {
        let mut ledger = CallLedger::default();
        let parent_ctx = CallContext::new("s1", 1, "c1", None, false, 0);
        let child_ctx = CallContext::new("s1", 1, "c2", Some("c1"), false, 1);
        let p_num = ledger.record_event(
            CallEvent {
                context: parent_ctx,
                call: ToolCall {
                    id: "c1".into(),
                    name: "vbash".into(),
                    arguments: serde_json::json!({
                        "command": "# inspect files\nread_file --path src/lib.rs"
                    }),
                    signature: None,
                },
                outcome: CallOutcome::Completed {
                    result: Box::new(ToolResult::ok("ok")),
                    audit: Vec::new(),
                },
            },
            Some(Duration::from_millis(400)),
        );
        let c_num = ledger.record_event(
            CallEvent {
                context: child_ctx,
                call: ToolCall {
                    id: "c2".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({ "path": "src/lib.rs" }),
                    signature: None,
                },
                outcome: CallOutcome::Completed {
                    result: Box::new(ToolResult::ok("a\nb\nc\n")),
                    audit: Vec::new(),
                },
            },
            Some(Duration::from_millis(100)),
        );
        let lines = detail_lines_for_call(p_num, &[c_num], &ledger, 72, false);
        let joined: String = lines
            .iter()
            .map(|r| {
                r.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("read_file --path src/lib.rs"), "{joined}");
        assert!(joined.contains("└─ "), "child tree branch:\n{joined}");
        assert!(joined.contains("src/lib.rs"), "child target:\n{joined}");
        assert!(!joined.contains("{\"command\""), "no raw json:\n{joined}");
    }
}
