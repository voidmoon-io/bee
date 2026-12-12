//! [`RenderSpec`] (003-visual-render, US6) — the validated, renderable output of a `render`-tool
//! visual script (TypeScript by default; the deprecated Python path produces the same shapes). Produced by the render tool, consumed by [`crate::repl::ReplOutput::render_widget`]
//! and [`crate::viz::render_to_ansi`].
//!
//! **This type deliberately contains NO ratatui or Monty types** (research D5): it is a pure serde
//! value so it can be recorded verbatim in the episode transcript (`ToolResult.render_spec`) and
//! re-rendered later, and so `ratatui`/`monty` never leak toward `bee-core` through the transcript
//! (NFR-002/SC-019). It is `#[non_exhaustive]` — Slice 2 adds `Sprite`/`Animation` additively.

use serde::{Deserialize, Serialize};

pub mod effect_spec;

pub use effect_spec::{clamp_ms, EffectDirection, EffectSpec};

/// One bar of a [`RenderSpec::BarChart`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bar {
    pub label: String,
    pub value: i64,
}

/// A named line-chart series (a sequence of [`Point`]s).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Series {
    pub label: String,
    pub points: Vec<Point>,
}

/// One `(x, y)` data point of a [`Series`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

/// One labelled row of a [`RenderSpec::Heatmap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeatRow {
    pub label: String,
    pub values: Vec<f64>,
}

/// One table row: its cells plus an optional row color (palette or basic-ANSI name).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub cells: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// One line of a [`RenderSpec::LogTail`]: its text plus an optional severity level
/// (`error`/`warn`/`info`/`debug`/`trace`) that drives the gutter marker and color.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogLine {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
}

/// One labelled dot of a [`RenderSpec::DotGrid`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dot {
    pub label: String,
    pub state: DotState,
}

/// The colored state of a [`Dot`]: green / red / neutral.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DotState {
    Pass,
    Fail,
    Skip,
}

/// serde default for [`GridCell`] spans (a cell covers one track unless told otherwise).
fn default_span() -> u16 {
    1
}

/// One cell of a [`RenderSpec::Grid`] (grid-tui, M1): a widget placed at `(row, col)`, optionally
/// spanning multiple tracks. `content` is any [`RenderSpec`], so the whole component system nests
/// inside a grid. Pure serde like everything else here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GridCell {
    pub row: u16,
    pub col: u16,
    #[serde(default = "default_span")]
    pub row_span: u16,
    #[serde(default = "default_span")]
    pub col_span: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub content: RenderSpec,
}

/// A widget plus the transition the agent asked for (009-tachyonfx-effects, FR-022).
///
/// The pair exists because a [`RenderSpec`] is content and an [`EffectSpec`] is motion, and 008's
/// transcripts must keep deserializing byte-identically — so the effect rides *beside* the spec
/// rather than inside it. `effect: None` means "use the default transition for this target", never
/// "no animation": suppressing motion is the kill switch's job, not the absence of a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Renderable {
    pub spec: RenderSpec,
    pub effect: Option<EffectSpec>,
}

impl Renderable {
    /// A widget with no agent-requested transition — the default entrance applies.
    pub fn plain(spec: RenderSpec) -> Self {
        Renderable { spec, effect: None }
    }

    /// Attach (or replace) the requested transition. Last write wins, matching every other
    /// builder setter on the drawing API.
    pub fn with_effect(mut self, effect: EffectSpec) -> Self {
        self.effect = Some(effect);
        self
    }
}

impl From<RenderSpec> for Renderable {
    fn from(spec: RenderSpec) -> Self {
        Renderable::plain(spec)
    }
}

/// A layout direction — maps to a ratatui `Direction` at render time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Vertical,
    Horizontal,
}

/// Where a rendered spec is sent (008-grid-tui): the chat flow, or a named persistent panel. Pure
/// serde so the render tool result and the episode transcript can carry it (contracts/rhai-panel-api).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum RenderTarget {
    /// Flows inline into the conversation — the default and today's behavior.
    #[default]
    Inline,
    /// A named, persistent, model-owned panel; re-rendering the same `id` replaces it in place.
    Panel { id: String },
    /// A full-screen overlay covering the chat area (009-tachyonfx-effects, FR-013a). Requires
    /// `visual_level = "takeover"`; below that the visual gate downgrades it to a panel, and at
    /// `none` to inline. The target is carried explicitly rather than inferred from a widget
    /// property or a magic panel id, so the gate can act before any state mutates.
    ///
    /// `ttl_ms` is what the *script* asked for; the lifetime actually granted is
    /// `min(requested, configured)`, resolved once at construction
    /// (`visual_gate::resolve_ttl`). `None` means "use the configured lifetime".
    Overlay {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_ms: Option<u32>,
    },
}

impl RenderTarget {
    /// True for the default inline target — used by serde to skip the field for inline results.
    pub fn is_inline(&self) -> bool {
        matches!(self, RenderTarget::Inline)
    }
}

/// One effect a render script requests on the panel column (008-grid-tui, US2 lifecycle).
///
/// Panels were create-or-replace only, which let them accumulate unbounded with no model-side way to
/// reclaim space. These ops close that gap: a script can remove one panel, clear them all, or give a
/// panel a TTL so it expires on its own. Pure serde like every other render type, so the ops record
/// in the transcript and replay exactly (NFR-002/SC-019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PanelOp {
    /// Create panel `id`, or replace its content in place if it already exists (FR-008/009).
    /// `ttl_ms`, when set, expires the panel that long after this update.
    Upsert {
        id: String,
        spec: RenderSpec,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_ms: Option<u64>,
        /// An agent-requested transition (009, FR-022). `None` means "use the default transition
        /// for this target" — **not** "no animation". Suppressing animation is the motion switch's
        /// job, never the absence of an effect. Skipped when absent so 008 transcripts round-trip
        /// byte-identically.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effect: Option<EffectSpec>,
    },
    /// Remove panel `id` if it exists; a no-op when it doesn't.
    Remove { id: String },
    /// Apply an incremental delta to an existing live panel without resending the whole spec
    /// (visualization v2). Pure serde, so transcript replay reproduces the exact patch sequence.
    Patch {
        id: String,
        patch: PanelPatch,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effect: Option<EffectSpec>,
    },
    /// Remove every panel.
    Clear,
}

/// One incremental update applied to a live panel via [`PanelOp::Patch`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "patch", rename_all = "snake_case")]
pub enum PanelPatch {
    /// Replace the panel's widget entirely (escape hatch).
    Replace { spec: RenderSpec },
    /// Append one or more lines to a [`RenderSpec::LogTail`] panel.
    AppendLog {
        lines: Vec<LogLine>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rows: Option<u16>,
    },
    /// Update a [`RenderSpec::Gauge`] panel's fraction and optional label.
    SetGauge {
        value: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Append points to a named series of a `LineChart` / `ScatterPlot` / `AreaChart` panel.
    AppendPoints { series: String, points: Vec<Point> },
    /// Append or replace rows of a [`RenderSpec::Table`] panel.
    SetTableRows {
        rows: Vec<Row>,
        #[serde(default)]
        append: bool,
    },
    /// Append a span to a [`RenderSpec::Waterfall`] panel.
    AppendSpan { span: TraceSpan },
    /// Upsert a KPI metric on a [`RenderSpec::StatBoard`] panel (matches by `label`).
    SetStat { stat: StatItem },
    /// Replace the content of a [`RenderSpec::Text`] or [`RenderSpec::Markdown`] panel.
    SetText { content: String },
    /// Update the title of any titled panel widget in place.
    SetTitle { title: String },
    /// Advance the `time` parameter on a [`RenderSpec::Canvas`] panel.
    SetCanvasTime { time: f64 },
}

/// One node in a [`RenderSpec::Tree`] hierarchy (delegations, directory diffs, call trees).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TreeNode {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TreeNode>,
}

impl TreeNode {
    pub fn node_count(&self) -> usize {
        1 + self.children.iter().map(Self::node_count).sum::<usize>()
    }

    pub fn max_depth(&self) -> usize {
        1 + self.children.iter().map(Self::max_depth).max().unwrap_or(0)
    }
}

/// One step in a [`RenderSpec::Pipeline`] progress flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineStage {
    pub label: String,
    /// `"done"`/`"ok"`, `"running"`/`"active"`, `"error"`/`"fail"`, `"denied"`, or `"pending"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One horizontal bar in a [`RenderSpec::Waterfall`] timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceSpan {
    pub label: String,
    pub start_ms: f64,
    pub duration_ms: f64,
    /// Optional status: `"ok"`, `"error"`, `"denied"`, `"running"`, or `"info"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One KPI tile in a [`RenderSpec::StatBoard`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatItem {
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spark: Vec<u64>,
}

/// One line in a [`RenderSpec::Diff`] unified diff viewer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffLine {
    /// `"add"`, `"del"`, `"hunk"`, or `"context"`.
    pub kind: String,
    pub text: String,
}

/// One node in a [`CanvasSource::Graph`] topology diagram.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    /// Normalized position in `[0.0, 1.0]`.
    pub x: f64,
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// One edge between two [`GraphNode`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// A deterministic procedural source for [`RenderSpec::Canvas`] (inspired by `@voidmoon/cells`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum CanvasSource {
    Noise {
        #[serde(default = "default_noise_scale")]
        scale: f64,
        #[serde(default = "default_octaves")]
        octaves: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ink: Option<String>,
    },
    Plasma {
        #[serde(default = "default_one_f64")]
        freq_x: f64,
        #[serde(default = "default_one_f64")]
        freq_y: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ink: Option<String>,
    },
    Radial {
        #[serde(default = "default_half")]
        cx: f64,
        #[serde(default = "default_half")]
        cy: f64,
        #[serde(default = "default_radius")]
        radius: f64,
        #[serde(default)]
        ring: bool,
        #[serde(default)]
        eclipse: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ink: Option<String>,
    },
    ScalarGrid {
        values: Vec<Vec<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ink: Option<String>,
    },
    Graph {
        nodes: Vec<GraphNode>,
        edges: Vec<GraphEdge>,
    },
}

fn default_noise_scale() -> f64 {
    0.18
}
fn default_octaves() -> u8 {
    3
}
fn default_one_f64() -> f64 {
    1.0
}
fn default_half() -> f64 {
    0.5
}
fn default_radius() -> f64 {
    0.72
}

/// One composited layer in a [`RenderSpec::Canvas`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasLayer {
    #[serde(flatten)]
    pub source: CanvasSource,
    #[serde(default = "default_one_f64")]
    pub alpha: f64,
}

/// A post-processing pass on a [`RenderSpec::Canvas`] frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "pass", rename_all = "snake_case")]
pub enum CanvasPass {
    Levels {
        #[serde(default = "default_one_f64")]
        contrast: f64,
        #[serde(default = "default_one_f64")]
        gamma: f64,
        #[serde(default)]
        cutoff: f64,
    },
    Dither {
        #[serde(default = "default_one_f64")]
        strength: f64,
    },
    Style {
        /// `"blocks"`, `"dots"`, `"braille"`, or `"ramp"`.
        mode: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ramp: Option<String>,
    },
    Contour {
        #[serde(default = "default_contour_threshold")]
        threshold: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ink: Option<String>,
    },
    Edge {
        #[serde(default = "default_edge_threshold")]
        threshold: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ink: Option<String>,
    },
}

fn default_contour_threshold() -> f64 {
    0.18
}
fn default_edge_threshold() -> f64 {
    0.22
}

/// A full-screen takeover request (009-tachyonfx-effects, FR-013a) — what `render_fullscreen` and
/// `render_fullscreen_ttl` produce. At most one survives a script (last writer wins, like the inline
/// commit), which is how FR-020's "no stacking" starts being true before the TUI ever sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverlayRequest {
    pub spec: RenderSpec,
    /// Requested lifetime. `None` uses the configured default. The configured maximum is a hard cap:
    /// a longer request is clamped down, a shorter one is honored (FR-021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<EffectSpec>,
}

/// A pixel-art sprite (003-visual-render, Slice 2, FR-028): a `width × height` grid of RGB pixels,
/// row-major, `None` = transparent. Rendered via the half-block technique (`viz::sprite_render`) to
/// `⌈height/2⌉` terminal rows. Like every [`RenderSpec`] member it is pure serde (no ratatui/Monty) so
/// it records in the transcript and re-renders later.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpriteSpec {
    /// Pixel columns (1..=32).
    pub width: u16,
    /// Pixel rows (1..=32).
    pub height: u16,
    /// Row-major RGB pixels; `None` = transparent. `len() == width * height`.
    pub pixels: Vec<Option<(u8, u8, u8)>>,
}

impl SpriteSpec {
    /// The pixel at `(x, y)`, or `None` if out of bounds or transparent.
    pub fn pixel(&self, x: u16, y: u16) -> Option<(u8, u8, u8)> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.pixels
            .get((y as usize) * (self.width as usize) + x as usize)
            .copied()
            .flatten()
    }

    /// True when every pixel is transparent (renders as blank rows; the tool summary notes it).
    pub fn is_fully_transparent(&self) -> bool {
        self.pixels.iter().all(Option::is_none)
    }
}

/// Upper bound on finite animation playback cycles (`0` still means loop until interrupted, f041).
pub const MAX_ANIMATION_CYCLES: u32 = 1_000;

fn deserialize_cycles<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let cycles = u32::deserialize(deserializer)?;
    if cycles > MAX_ANIMATION_CYCLES {
        return Err(serde::de::Error::custom(format!(
            "animation cycles {cycles} exceeds maximum of {MAX_ANIMATION_CYCLES}"
        )));
    }
    Ok(cycles)
}

/// A frame animation (003-visual-render, Slice 2, FR-029): 1–16 same-dimensioned [`SpriteSpec`]
/// frames plus playback parameters. Driven in place by `viz::animator` + `TerminalOutput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimationSpec {
    /// 1..=16 frames, all identical `(width, height)`.
    pub frames: Vec<SpriteSpec>,
    /// Per-frame duration, clamped 50..=1000 ms.
    pub interval_ms: u64,
    /// Ping-pong playback (`0,1,…,k,…,1`).
    pub bounce: bool,
    /// Full cycles then stop (`<= MAX_ANIMATION_CYCLES`); `0` = loop until interrupted.
    #[serde(deserialize_with = "deserialize_cycles")]
    pub cycles: u32,
}

impl AnimationSpec {
    /// Validate structural and resource bounds on this animation specification (f041).
    pub fn validate(&self) -> Result<(), String> {
        if self.frames.is_empty()
            || self.frames.len() > 16
            || !(50..=1000).contains(&self.interval_ms)
        {
            return Err("animation requires 1..=16 frames and 50..=1000 ms".into());
        }
        if self.cycles > MAX_ANIMATION_CYCLES {
            return Err(format!(
                "animation cycles {} exceeds maximum of {MAX_ANIMATION_CYCLES}",
                self.cycles
            ));
        }
        let first = &self.frames[0];
        for frame in &self.frames {
            if !(1..=32).contains(&frame.width)
                || !(1..=32).contains(&frame.height)
                || frame.pixels.len() != usize::from(frame.width) * usize::from(frame.height)
            {
                return Err("sprite dimensions must be 1..=32 and match pixels".into());
            }
            if (frame.width, frame.height) != (first.width, first.height) {
                return Err("animation frame dimensions differ".into());
            }
        }
        Ok(())
    }
}

/// The validated, renderable output of a Python render script. Variants mirror the Python drawing API
/// (contracts/rhai-api.md). Slice 1 covers the static widgets; `Sprite`/`Animation` land in Slice 2
/// (hence `#[non_exhaustive]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum RenderSpec {
    BarChart {
        title: String,
        bars: Vec<Bar>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        y_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        color: Option<String>,
    },
    LineChart {
        title: String,
        series: Vec<Series>,
    },
    ScatterPlot {
        title: String,
        series: Vec<Series>,
    },
    AreaChart {
        title: String,
        series: Vec<Series>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        color: Option<String>,
    },
    Heatmap {
        title: String,
        rows: Vec<HeatRow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        color: Option<String>,
    },
    Sparkline {
        title: String,
        data: Vec<u64>,
    },
    /// A bottom-anchored stream tail: the newest lines that fit, oldest scrolling off the top —
    /// built for feeds like sandbox denials landing while an episode runs. Levels are marked with a
    /// letter as well as a color, so the stream still reads in monochrome.
    LogTail {
        title: String,
        lines: Vec<LogLine>,
        /// Content rows shown (default 8): the tail keeps the newest `max_rows` lines.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rows: Option<u16>,
    },
    Table {
        title: String,
        headers: Vec<String>,
        rows: Vec<Row>,
    },
    Gauge {
        title: String,
        value: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        color: Option<String>,
    },
    DotGrid {
        title: String,
        dots: Vec<Dot>,
    },
    Text {
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        style: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        bold: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        dim: bool,
    },
    AsciiArt {
        lines: Vec<String>,
    },
    /// A markdown block the agent asked to have rendered (010). Carried as **source**, never as
    /// styled spans: the transcript stays renderer-free (NFR-002) and a replay re-renders at
    /// whatever width the terminal reading it happens to have.
    Markdown {
        content: String,
    },
    Separator,
    Layout {
        direction: Direction,
        children: Vec<RenderSpec>,
    },
    /// A static pixel-art sprite (Slice 2, FR-028).
    Sprite {
        spec: SpriteSpec,
    },
    /// A frame animation (Slice 2, FR-029).
    Animation {
        spec: AnimationSpec,
    },
    /// A model-defined N×M grid of cells, each holding any widget (grid-tui, M1). `rows`/`cols` are
    /// the track counts; `*_weights` size the tracks proportionally (empty = equal); `gap` is the
    /// inter-track spacing. Cells are validated non-overlapping and in-bounds at build time.
    Grid {
        rows: u16,
        cols: u16,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        col_weights: Vec<u16>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        row_weights: Vec<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gap: Option<u16>,
        cells: Vec<GridCell>,
    },
    /// A live board of host telemetry (visualization v2). The spec carries **only metric names**, so
    /// it records and replays without baking in stale numbers; the TUI resolves each name from the
    /// session's own `SessionStats` at draw time. A headless/static renderer shows `--` for the
    /// values, because there is no session to bind to.
    Telemetry {
        title: String,
        metrics: Vec<String>,
    },
    /// Trace-native horizontal timeline of tool calls, spans, or HTTP exchanges.
    Waterfall {
        title: String,
        spans: Vec<TraceSpan>,
    },
    /// Multi-column KPI board (label, bold value, optional delta & inline sparkline).
    StatBoard {
        title: String,
        stats: Vec<StatItem>,
    },
    /// Unified diff viewer with monochrome-safe `+`/`-`/`@@` markers.
    Diff {
        title: String,
        lines: Vec<DiffLine>,
    },
    /// Hierarchical tree with `├─`/`└─` connectors and per-node semantic status badges.
    Tree {
        title: String,
        nodes: Vec<TreeNode>,
    },
    /// Multi-stage horizontal progress pipeline (`[✓ build] ─▶ [● test] ─▶ [○ deploy]`).
    Pipeline {
        title: String,
        stages: Vec<PipelineStage>,
    },
    /// Deterministic layered cell-field compositor inspired by `@voidmoon/cells` (noise, plasma,
    /// eclipse/radial, 2D scalar fields, node-link graphs + braille/blocks/dots/contour passes).
    Canvas {
        title: String,
        cols: u16,
        rows: u16,
        #[serde(default)]
        seed: u64,
        #[serde(default)]
        time: f64,
        #[serde(default)]
        layers: Vec<CanvasLayer>,
        #[serde(default)]
        passes: Vec<CanvasPass>,
    },
}

/// Metric names a [`RenderSpec::Telemetry`] board may reference. Closed set: a typo is a validation
/// error, not a silent `--` the model never learns about. Aliases are listed deliberately.
pub const TELEMETRY_METRICS: &[&str] = &[
    "turn",
    "exchanges",
    "calls",
    "model_calls",
    "tools",
    "tool_calls",
    "denied",
    "denials",
    "input_tokens",
    "output_tokens",
    "tokens",
    "cost",
    "context",
    "context_used",
    "context_budget",
    "live",
    "session_age",
    "model",
    "cache_read",
    "cache_write",
    "unpriced",
];

impl RenderSpec {
    /// Apply an incremental [`PanelPatch`] in place. Returns `true` when the spec was updated and
    /// `false` when the patch kind does not match this widget variant. Bounded caps (e.g. 500
    /// elements) are kept intact so repeated patches cannot grow memory without bound.
    pub fn apply_patch(&mut self, patch: PanelPatch) -> bool {
        match (self, patch) {
            (slot, PanelPatch::Replace { spec }) => {
                *slot = spec;
                true
            }
            (
                RenderSpec::LogTail {
                    lines, max_rows, ..
                },
                PanelPatch::AppendLog {
                    lines: new_lines,
                    max_rows: new_max,
                },
            ) => {
                if let Some(m) = new_max {
                    *max_rows = Some(m.clamp(1, 100));
                }
                lines.extend(new_lines);
                let keep = usize::from(max_rows.unwrap_or(8)).max(1) * 4;
                let cap = keep.min(200);
                if lines.len() > cap {
                    lines.drain(0..lines.len() - cap);
                }
                true
            }
            (
                RenderSpec::Gauge { value, label, .. },
                PanelPatch::SetGauge {
                    value: new_value,
                    label: new_label,
                },
            ) => {
                if new_value.is_finite() {
                    *value = new_value.clamp(0.0, 1.0);
                }
                if new_label.is_some() {
                    *label = new_label;
                }
                true
            }
            (
                RenderSpec::LineChart { series, .. }
                | RenderSpec::ScatterPlot { series, .. }
                | RenderSpec::AreaChart { series, .. },
                PanelPatch::AppendPoints {
                    series: name,
                    points,
                },
            ) => {
                let target = match series.iter_mut().find(|s| s.label == name) {
                    Some(s) => s,
                    None => {
                        series.push(Series {
                            label: name,
                            points: Vec::new(),
                        });
                        series.last_mut().expect("just pushed")
                    }
                };
                target.points.extend(points);
                if target.points.len() > 200 {
                    target.points.drain(0..target.points.len() - 200);
                }
                true
            }
            (
                RenderSpec::Table { rows, .. },
                PanelPatch::SetTableRows {
                    rows: new_rows,
                    append,
                },
            ) => {
                if append {
                    rows.extend(new_rows);
                } else {
                    *rows = new_rows;
                }
                if rows.len() > 200 {
                    rows.drain(0..rows.len() - 200);
                }
                true
            }
            (RenderSpec::Waterfall { spans, .. }, PanelPatch::AppendSpan { span }) => {
                spans.push(span);
                if spans.len() > 100 {
                    spans.drain(0..spans.len() - 100);
                }
                true
            }
            (RenderSpec::StatBoard { stats, .. }, PanelPatch::SetStat { stat }) => {
                if let Some(existing) = stats.iter_mut().find(|s| s.label == stat.label) {
                    *existing = stat;
                } else if stats.len() < 24 {
                    stats.push(stat);
                } else {
                    return false;
                }
                true
            }
            (RenderSpec::Text { content, .. }, PanelPatch::SetText { content: next })
            | (RenderSpec::Markdown { content }, PanelPatch::SetText { content: next }) => {
                *content = next;
                true
            }
            (
                RenderSpec::BarChart { title, .. }
                | RenderSpec::LineChart { title, .. }
                | RenderSpec::ScatterPlot { title, .. }
                | RenderSpec::AreaChart { title, .. }
                | RenderSpec::Heatmap { title, .. }
                | RenderSpec::Sparkline { title, .. }
                | RenderSpec::LogTail { title, .. }
                | RenderSpec::Table { title, .. }
                | RenderSpec::Gauge { title, .. }
                | RenderSpec::DotGrid { title, .. }
                | RenderSpec::Telemetry { title, .. }
                | RenderSpec::Waterfall { title, .. }
                | RenderSpec::StatBoard { title, .. }
                | RenderSpec::Diff { title, .. }
                | RenderSpec::Tree { title, .. }
                | RenderSpec::Pipeline { title, .. }
                | RenderSpec::Canvas { title, .. },
                PanelPatch::SetTitle { title: next },
            ) => {
                *title = next;
                true
            }
            (RenderSpec::Canvas { time, .. }, PanelPatch::SetCanvasTime { time: next }) => {
                if next.is_finite() {
                    *time = next;
                }
                true
            }
            _ => false,
        }
    }

    /// Validate structural and resource bounds on this spec and any nested children (f041).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            RenderSpec::Animation { spec } => spec.validate(),
            RenderSpec::Layout { children, .. } => {
                for child in children {
                    child.validate()?;
                }
                Ok(())
            }
            RenderSpec::Grid { cells, .. } => {
                for cell in cells {
                    cell.content.validate()?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Whether this spec (or any descendant) needs a live host binding. Front-ends use this to avoid
    /// cloning a static tree on every frame.
    pub fn contains_telemetry(&self) -> bool {
        match self {
            RenderSpec::Telemetry { .. } => true,
            RenderSpec::Layout { children, .. } => children.iter().any(Self::contains_telemetry),
            RenderSpec::Grid { cells, .. } => {
                cells.iter().any(|cell| cell.content.contains_telemetry())
            }
            _ => false,
        }
    }

    /// The number of drawable data elements this spec (and its children) carries — bars, table rows,
    /// and line-chart points summed. Used by the render API to enforce the 500-element structural cap
    /// (contracts/rhai-api.md Constraints).
    pub fn element_count(&self) -> usize {
        match self {
            RenderSpec::BarChart { bars, .. } => bars.len(),
            RenderSpec::LineChart { series, .. }
            | RenderSpec::ScatterPlot { series, .. }
            | RenderSpec::AreaChart { series, .. } => series.iter().map(|s| s.points.len()).sum(),
            RenderSpec::Heatmap { rows, .. } => rows.iter().map(|r| r.values.len()).sum(),
            RenderSpec::Sparkline { data, .. } => data.len(),
            RenderSpec::LogTail { lines, .. } => lines.len(),
            RenderSpec::Table { rows, .. } => rows.len(),
            RenderSpec::DotGrid { dots, .. } => dots.len(),
            RenderSpec::Layout { children, .. } => children.iter().map(|c| c.element_count()).sum(),
            RenderSpec::Grid { cells, .. } => cells.iter().map(|c| c.content.element_count()).sum(),
            RenderSpec::Sprite { .. } => 1,
            RenderSpec::Animation { spec } => spec.frames.len(),
            RenderSpec::Telemetry { metrics, .. } => metrics.len(),
            RenderSpec::Waterfall { spans, .. } => spans.len(),
            RenderSpec::StatBoard { stats, .. } => stats.len(),
            RenderSpec::Diff { lines, .. } => lines.len(),
            RenderSpec::Tree { nodes, .. } => nodes.iter().map(TreeNode::node_count).sum(),
            RenderSpec::Pipeline { stages, .. } => stages.len(),
            RenderSpec::Canvas { layers, passes, .. } => layers.len() + passes.len(),
            _ => 0,
        }
    }

    /// The maximum layout-nesting depth of this spec (a non-layout is depth 0). Used to enforce the
    /// ≤ 3 nesting cap.
    pub fn nesting_depth(&self) -> usize {
        match self {
            RenderSpec::Layout { children, .. } => {
                1 + children
                    .iter()
                    .map(|c| c.nesting_depth())
                    .max()
                    .unwrap_or(0)
            }
            RenderSpec::Grid { cells, .. } => {
                1 + cells
                    .iter()
                    .map(|c| c.content.nesting_depth())
                    .max()
                    .unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// A plain-text (no-ANSI) rendering of this spec — the fallback used by any [`ReplOutput`] that
    /// does not override `render_widget` (FR-024 / US6 AS-5). Always non-blank.
    pub fn to_ascii(&self) -> String {
        match self {
            RenderSpec::BarChart { title, bars, .. } => {
                let mut s = format!("{title}\n");
                let max = bars.iter().map(|b| b.value).max().unwrap_or(1).max(1);
                for b in bars {
                    let filled = ((b.value.max(0) as f64 / max as f64) * 20.0) as usize;
                    s.push_str(&format!(
                        "  {:<12} {} {}\n",
                        b.label,
                        "#".repeat(filled),
                        b.value
                    ));
                }
                s
            }
            RenderSpec::LineChart { title, series }
            | RenderSpec::ScatterPlot { title, series, .. }
            | RenderSpec::AreaChart { title, series, .. } => {
                let mut s = format!("{title}\n");
                for ser in series {
                    s.push_str(&format!("  {} ({} points)\n", ser.label, ser.points.len()));
                }
                s
            }
            RenderSpec::Heatmap { title, rows, .. } => {
                let mut s = format!("{title}\n");
                for r in rows {
                    s.push_str(&format!("  {}: {:?}\n", r.label, r.values));
                }
                s
            }
            RenderSpec::Sparkline { title, data } => {
                format!("{title}\n  {data:?}\n")
            }
            RenderSpec::LogTail { title, lines, .. } => {
                let mut s = format!("{title}\n");
                for l in lines {
                    match &l.level {
                        Some(lv) => s.push_str(&format!("  [{lv}] {}\n", l.text)),
                        None => s.push_str(&format!("  {}\n", l.text)),
                    }
                }
                s
            }
            RenderSpec::Table {
                title,
                headers,
                rows,
            } => {
                let mut s = format!("{title}\n  {}\n", headers.join(" | "));
                for r in rows {
                    s.push_str(&format!("  {}\n", r.cells.join(" | ")));
                }
                s
            }
            RenderSpec::Gauge {
                title,
                value,
                label,
                ..
            } => {
                let pct = label
                    .clone()
                    .unwrap_or_else(|| format!("{:.0}%", value * 100.0));
                format!("{title}: {pct}\n")
            }
            RenderSpec::DotGrid { title, dots } => {
                let mut s = format!("{title}\n  ");
                for d in dots {
                    s.push(match d.state {
                        DotState::Pass => 'P',
                        DotState::Fail => 'F',
                        DotState::Skip => '-',
                    });
                    s.push(' ');
                }
                s.push('\n');
                s
            }
            RenderSpec::Text { content, .. } => format!("{content}\n"),
            // Markdown source *is* the plain-text form — that is the point of markdown — so the
            // ASCII fallback prints it as written rather than stripping anything.
            RenderSpec::Markdown { content } => format!("{content}\n"),
            RenderSpec::AsciiArt { lines } => format!("{}\n", lines.join("\n")),
            RenderSpec::Separator => "----\n".to_string(),
            RenderSpec::Layout { children, .. } => children
                .iter()
                .map(|c| c.to_ascii())
                .collect::<Vec<_>>()
                .join("\n"),
            RenderSpec::Sprite { spec } => format!("[sprite {}×{}]\n", spec.width, spec.height),
            RenderSpec::Animation { spec } => {
                format!("[animation: {} frames]\n", spec.frames.len())
            }
            RenderSpec::Grid {
                rows, cols, cells, ..
            } => {
                let mut s = format!("[grid {rows}×{cols}]\n");
                for c in cells {
                    s.push_str(&format!("  ({},{}) {}", c.row, c.col, c.content.to_ascii()));
                }
                s
            }
            RenderSpec::Telemetry { title, metrics } => {
                let mut s = format!("{title}\n");
                for metric in metrics {
                    s.push_str(&format!("  {metric}: --\n"));
                }
                s
            }
            RenderSpec::Waterfall { title, spans } => {
                let mut s = format!("{title}\n");
                for sp in spans {
                    let st = sp.status.as_deref().unwrap_or("ok");
                    s.push_str(&format!(
                        "  [{st}] {} (+{:.0}ms, {:.0}ms)\n",
                        sp.label, sp.start_ms, sp.duration_ms
                    ));
                }
                s
            }
            RenderSpec::StatBoard { title, stats } => {
                let mut s = format!("{title}\n");
                for st in stats {
                    match &st.delta {
                        Some(d) => s.push_str(&format!("  {}: {} ({d})\n", st.label, st.value)),
                        None => s.push_str(&format!("  {}: {}\n", st.label, st.value)),
                    }
                }
                s
            }
            RenderSpec::Diff { title, lines } => {
                let mut s = format!("{title}\n");
                for l in lines {
                    let p = match l.kind.as_str() {
                        "add" => "+",
                        "del" => "-",
                        "hunk" => "@",
                        _ => " ",
                    };
                    s.push_str(&format!("{p}{}\n", l.text));
                }
                s
            }
            RenderSpec::Tree { title, nodes } => {
                fn walk(out: &mut String, nodes: &[TreeNode], prefix: &str) {
                    for (i, n) in nodes.iter().enumerate() {
                        let last = i + 1 == nodes.len();
                        let branch = if last { "└─ " } else { "├─ " };
                        out.push_str(&format!("{prefix}{branch}{}", n.label));
                        if let Some(d) = &n.detail {
                            out.push_str(&format!(" ({d})"));
                        }
                        out.push('\n');
                        let next = format!("{prefix}{}", if last { "   " } else { "│  " });
                        walk(out, &n.children, &next);
                    }
                }
                let mut s = format!("{title}\n");
                walk(&mut s, nodes, "  ");
                s
            }
            RenderSpec::Pipeline { title, stages } => {
                let chain: Vec<String> = stages
                    .iter()
                    .map(|st| format!("[{}: {}]", st.status, st.label))
                    .collect();
                format!("{title}\n  {}\n", chain.join(" -> "))
            }
            RenderSpec::Canvas {
                title,
                cols,
                rows,
                seed,
                time,
                layers,
                passes,
            } => {
                let frame = crate::viz::cells::evaluate_canvas(
                    usize::from(*cols),
                    usize::from(*rows),
                    *seed,
                    *time as f32,
                    layers,
                    passes,
                );
                format!("{title}\n{}", crate::viz::cells::frame_to_text(&frame))
            }
        }
    }

    /// A short human-readable label for the tool summary (contracts/render-tool.md).
    pub fn summary_noun(&self) -> String {
        match self {
            RenderSpec::BarChart { title, bars, .. } => {
                format!("a bar chart {title:?} with {} bars", bars.len())
            }
            RenderSpec::LineChart { title, series } => {
                format!("a line chart {title:?} with {} series", series.len())
            }
            RenderSpec::ScatterPlot { title, series, .. } => {
                format!("a scatter plot {title:?} with {} series", series.len())
            }
            RenderSpec::AreaChart { title, series, .. } => {
                format!("an area chart {title:?} with {} series", series.len())
            }
            RenderSpec::Heatmap { title, rows, .. } => {
                let cols = rows.first().map_or(0, |r| r.values.len());
                format!("a heatmap {title:?} ({}×{})", rows.len(), cols)
            }
            RenderSpec::Sparkline { title, data } => {
                format!("a sparkline {title:?} with {} points", data.len())
            }
            RenderSpec::LogTail { title, lines, .. } => {
                format!("a log tail {title:?} with {} lines", lines.len())
            }
            RenderSpec::Table {
                title,
                headers,
                rows,
            } => {
                format!(
                    "a {}-column table {title:?} with {} rows",
                    headers.len(),
                    rows.len()
                )
            }
            RenderSpec::Gauge { title, value, .. } => {
                format!("a gauge {title:?} at {:.0}%", value * 100.0)
            }
            RenderSpec::DotGrid { title, dots } => {
                format!("a dot grid {title:?} with {} dots", dots.len())
            }
            RenderSpec::Text { .. } => "a text block".to_string(),
            RenderSpec::Markdown { .. } => "a markdown block".to_string(),
            RenderSpec::AsciiArt { lines } => format!("ASCII art ({} lines)", lines.len()),
            RenderSpec::Separator => "a separator".to_string(),
            RenderSpec::Layout {
                direction,
                children,
            } => {
                let dir = match direction {
                    Direction::Vertical => "vsplit",
                    Direction::Horizontal => "hsplit",
                };
                format!("a {dir} layout ({} widgets)", children.len())
            }
            RenderSpec::Sprite { spec } => format!("a {}×{} sprite", spec.width, spec.height),
            RenderSpec::Animation { spec } => {
                format!("a {}-frame animation", spec.frames.len())
            }
            RenderSpec::Grid {
                rows, cols, cells, ..
            } => {
                format!("a {rows}×{cols} grid with {} cells", cells.len())
            }
            RenderSpec::Telemetry { title, metrics } => {
                format!("a telemetry board {title:?} with {} metrics", metrics.len())
            }
            RenderSpec::Waterfall { title, spans } => {
                format!("a waterfall {title:?} with {} spans", spans.len())
            }
            RenderSpec::StatBoard { title, stats } => {
                format!("a stat board {title:?} with {} KPIs", stats.len())
            }
            RenderSpec::Diff { title, lines } => {
                format!("a diff {title:?} with {} lines", lines.len())
            }
            RenderSpec::Tree { title, nodes } => {
                let count: usize = nodes.iter().map(TreeNode::node_count).sum();
                format!("a tree {title:?} with {count} nodes")
            }
            RenderSpec::Pipeline { title, stages } => {
                format!("a pipeline {title:?} with {} stages", stages.len())
            }
            RenderSpec::Canvas {
                title,
                cols,
                rows,
                layers,
                ..
            } => {
                format!(
                    "a {cols}×{rows} cells canvas {title:?} with {} layers",
                    layers.len()
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_target_serde_roundtrips() {
        // Default is Inline (008-grid-tui); Panel carries its id. Both survive a serde round-trip.
        assert_eq!(RenderTarget::default(), RenderTarget::Inline);
        for t in [
            RenderTarget::Inline,
            RenderTarget::Panel {
                id: "metrics".into(),
            },
        ] {
            let json = serde_json::to_string(&t).expect("serialize");
            let back: RenderTarget = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(t, back);
        }
    }

    /// f041: `RenderSpec::validate` and JSON deserialization both reject animation `cycles`
    /// exceeding `MAX_ANIMATION_CYCLES` (including `u32::MAX`).
    #[test]
    fn animation_cycles_above_max_is_rejected() {
        let frame = SpriteSpec {
            width: 2,
            height: 2,
            pixels: vec![None; 4],
        };
        let huge = RenderSpec::Animation {
            spec: AnimationSpec {
                frames: vec![frame.clone()],
                interval_ms: 150,
                bounce: false,
                cycles: u32::MAX,
            },
        };
        let err = huge
            .validate()
            .expect_err("cycles = u32::MAX must fail validation");
        assert!(err.contains("exceeds maximum"), "{err}");

        let over_by_one = RenderSpec::Animation {
            spec: AnimationSpec {
                frames: vec![frame.clone()],
                interval_ms: 150,
                bounce: false,
                cycles: MAX_ANIMATION_CYCLES + 1,
            },
        };
        assert!(over_by_one.validate().is_err());

        // Deserializing JSON with cycles > MAX_ANIMATION_CYCLES also fails closed.
        let json = serde_json::to_string(&huge).unwrap();
        let de_err = serde_json::from_str::<RenderSpec>(&json)
            .expect_err("deserializing cycles = u32::MAX must fail closed");
        assert!(de_err.to_string().contains("exceeds maximum"), "{de_err}");

        // Boundary values: 0 (infinite loop) and MAX_ANIMATION_CYCLES are accepted.
        for ok_cycles in [0, 1, MAX_ANIMATION_CYCLES] {
            let valid = RenderSpec::Animation {
                spec: AnimationSpec {
                    frames: vec![frame.clone()],
                    interval_ms: 150,
                    bounce: false,
                    cycles: ok_cycles,
                },
            };
            valid.validate().expect("within-bound cycles must validate");
            let json = serde_json::to_string(&valid).unwrap();
            let back: RenderSpec = serde_json::from_str(&json).unwrap();
            assert_eq!(back, valid);
        }
    }
}
