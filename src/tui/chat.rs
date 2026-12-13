//! Chat history model (008-grid-tui, US1 T015).
//!
//! An ordered list of messages; each is either prose (streamed and appended to) or an inline rendered
//! widget. The *view* (T016) virtualizes and draws these — this module is the pure model, so the
//! reducer and its tests need no terminal. Inline widgets will render through
//! `viz::buffer_render::render_into` at draw time.

use ratatui::text::Line;

use crate::render::markdown::StreamMarkdown;
use crate::render_spec::{EffectSpec, RenderSpec};

/// Who produced a chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The operator.
    User,
    /// The model's prose.
    Assistant,
    /// Chrome: info / footer / errors / steering acks.
    System,
    /// Tool calls and their results.
    Tool,
    /// What the operator must not miss: an error, a kernel denial.
    Alert,
}

/// A message's content: prose (appendable while streaming), markdown, or a rendered widget.
#[derive(Debug, Clone)]
pub enum Body {
    Text(String),
    /// Markdown the *sender* declared as markdown — a skill's instructions, say. Distinct from
    /// `Text` because guessing is unsafe: a tool result containing `**` is data, not emphasis (010).
    Markdown(String),
    Widget(Box<RenderSpec>, Option<EffectSpec>),
    /// The host mascot, animated only while visible.
    Mascot,
}

/// One entry in the transcript view.
#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: Role,
    /// The presentation identity of a grouped tool call row (023), and its enclosing call.
    pub invocation: Option<crate::repl::presentation::InvocationId>,
    pub parent: Option<crate::repl::presentation::InvocationId>,
    /// Session-scoped 1-based call number for compact call cards (`/show <n>`).
    pub call_number: Option<usize>,
    /// The operator-visible turn this message belongs to, when it is a tool card. The view groups
    /// consecutive cards with the same turn under a `turn N` header; prose and chrome leave it
    /// `None` so a turn with no calls never gets an empty group.
    pub turn: Option<u32>,
    /// Tool name for compact call cards, enabling consecutive same-tool run collapsing (`read_file ×5`).
    pub tool_name: Option<String>,
    /// Semantic per-line kinds for compact tool call cards, when this message is a card. Kept
    /// alongside `Body::Text` so plain-text consumers still see the full card text while the view
    /// colors `Success` / `Error` / `Running` / `Denial` lines through the active theme.
    pub card_lines: Vec<crate::repl::presentation::CardLine>,
    pub body: Body,
    /// Whether the message is finished. Assistant prose starts open and closes on `AssistantEnd`;
    /// everything else arrives complete. While open, completed top-level markdown blocks render
    /// styled while the single currently-open block renders raw so an unclosed fence never flickers.
    pub done: bool,
    /// Rendered markdown rows and the width they were laid out for.
    cache: Option<(u16, Vec<Line<'static>>)>,
    /// Block-buffered streaming markdown splitter, active while an assistant message is open.
    stream_md: Option<StreamMarkdown>,
    /// Completed top-level markdown blocks emitted while streaming (rendered and cached in `cache`).
    completed_blocks: Vec<String>,
}

impl ChatMessage {
    pub fn mascot() -> Self {
        Self {
            role: Role::System,
            body: Body::Mascot,
            done: true,
            cache: None,
            invocation: None,
            parent: None,
            call_number: None,
            turn: None,
            tool_name: None,
            card_lines: Vec::new(),
            stream_md: None,
            completed_blocks: Vec::new(),
        }
    }

    /// A prose message. Assistant prose is born open (it streams); everything else is complete the
    /// moment it exists.
    pub fn text(role: Role, s: impl Into<String>) -> Self {
        let s = s.into();
        let done = role != Role::Assistant;
        let mut stream_md = None;
        let mut completed_blocks = Vec::new();
        if !done {
            let mut sm = StreamMarkdown::new();
            for block in sm.push(&s) {
                completed_blocks.push(block.text);
            }
            stream_md = Some(sm);
        }
        ChatMessage {
            role,
            body: Body::Text(s),
            done,
            cache: None,
            invocation: None,
            parent: None,
            call_number: None,
            turn: None,
            tool_name: None,
            card_lines: Vec::new(),
            stream_md,
            completed_blocks,
        }
    }

    /// A compact tool call card whose lines carry semantic [`crate::repl::presentation::CardLineKind`] styles.
    pub fn call_card(lines: Vec<crate::repl::presentation::CardLine>) -> Self {
        let text = lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut msg = Self::text(Role::Tool, text);
        msg.card_lines = lines;
        msg
    }

    /// Attach a turn number to a tool card so the view can group it. Other roles ignore it.
    pub fn with_turn(mut self, turn: u32) -> Self {
        self.turn = Some(turn);
        self
    }

    /// A message whose sender declared it markdown (010). Complete on arrival — it never streams.
    pub fn markdown(role: Role, s: impl Into<String>) -> Self {
        ChatMessage {
            role,
            body: Body::Markdown(s.into()),
            done: true,
            cache: None,
            invocation: None,
            parent: None,
            call_number: None,
            turn: None,
            tool_name: None,
            card_lines: Vec::new(),
            stream_md: None,
            completed_blocks: Vec::new(),
        }
    }

    /// An inline widget message (a tool's visualization).
    pub fn widget(spec: RenderSpec) -> Self {
        ChatMessage {
            role: Role::Tool,
            body: Body::Widget(Box::new(spec), None),
            done: true,
            cache: None,
            invocation: None,
            parent: None,
            call_number: None,
            turn: None,
            tool_name: None,
            card_lines: Vec::new(),
            stream_md: None,
            completed_blocks: Vec::new(),
        }
    }

    /// An inline widget with an agent-requested effect (009 FR-022).
    pub fn widget_with_effect(spec: RenderSpec, effect: Option<EffectSpec>) -> Self {
        ChatMessage {
            role: Role::Tool,
            body: Body::Widget(Box::new(spec), effect),
            done: true,
            cache: None,
            invocation: None,
            parent: None,
            call_number: None,
            turn: None,
            tool_name: None,
            card_lines: Vec::new(),
            stream_md: None,
            completed_blocks: Vec::new(),
        }
    }

    /// Close the message to further appends — the final render parses the full source once so the
    /// result never depends on how the stream was chunked.
    pub fn mark_done(&mut self) {
        self.done = true;
        self.stream_md = None;
        self.completed_blocks.clear();
        self.cache = None;
    }

    /// The markdown source this message should render as, if any: a block whose sender declared it
    /// markdown, or assistant prose that has finished streaming. Everything else is literal — a tool
    /// result containing `**` is data, not emphasis.
    pub fn markdown_source(&self) -> Option<&str> {
        match &self.body {
            Body::Markdown(t) => Some(t),
            Body::Text(t) if self.role == Role::Assistant && self.done => Some(t),
            _ => None,
        }
    }

    /// The message's rendered markdown rows at `width`, parsing only when the cache cannot answer.
    /// Returns `None` for a message that is not settled markdown.
    pub fn rendered_markdown(&mut self, width: u16) -> Option<&[Line<'static>]> {
        self.markdown_source()?;
        let stale = !matches!(&self.cache, Some((w, _)) if *w == width);
        if stale {
            let source = self.markdown_source().expect("checked above");
            let lines = super::markdown::render(source, width);
            self.cache = Some((width, lines));
        }
        self.cache.as_ref().map(|(_, lines)| lines.as_slice())
    }

    /// Refresh the markdown render cache for both settled markdown and the completed top-level
    /// blocks of an actively streaming assistant message.
    pub fn refresh_markdown(&mut self, width: u16) {
        if self.markdown_source().is_some() {
            let _ = self.rendered_markdown(width);
            return;
        }
        if self.is_open_assistant() && !self.completed_blocks.is_empty() {
            let stale = !matches!(&self.cache, Some((w, _)) if *w == width);
            if stale {
                let joined = self.completed_blocks.join("\n\n");
                let lines = super::markdown::render(&joined, width);
                self.cache = Some((width, lines));
            }
        }
    }

    /// The already-rendered rows, but only if they were laid out for `width` (for settled markdown).
    pub fn cached_markdown(&self, width: u16) -> Option<&[Line<'static>]> {
        self.markdown_source()?;
        match &self.cache {
            Some((w, lines)) if *w == width => Some(lines),
            _ => None,
        }
    }

    /// Completed styled markdown rows for an actively streaming assistant message at `width`,
    /// paired with the raw text of the currently open (incomplete) block.
    pub fn streaming_parts(&self, width: u16) -> Option<(&[Line<'static>], String)> {
        if !self.is_open_assistant() {
            return None;
        }
        let completed = match &self.cache {
            Some((w, lines)) if *w == width && !self.completed_blocks.is_empty() => {
                lines.as_slice()
            }
            _ => &[],
        };
        let open = self
            .stream_md
            .as_ref()
            .map(StreamMarkdown::open_text)
            .unwrap_or_else(|| match &self.body {
                Body::Text(t) => t.clone(),
                _ => String::new(),
            });
        Some((completed, open))
    }

    /// Append streamed prose. Returns `false` if this message isn't a text body (so the caller starts
    /// a new one).
    pub fn push_str(&mut self, s: &str) -> bool {
        match &mut self.body {
            Body::Text(t) => {
                t.push_str(s);
                if self.role == Role::Assistant && !self.done {
                    let sm = self.stream_md.get_or_insert_with(StreamMarkdown::new);
                    let newly_completed = sm.push(s);
                    if !newly_completed.is_empty() {
                        for block in newly_completed {
                            self.completed_blocks.push(block.text);
                        }
                        self.cache = None;
                    }
                } else {
                    self.cache = None;
                }
                true
            }
            Body::Widget(..) | Body::Markdown(_) | Body::Mascot => false,
        }
    }

    /// Whether this is an assistant prose message still open for streaming appends.
    pub fn is_open_assistant(&self) -> bool {
        self.role == Role::Assistant && matches!(self.body, Body::Text(_)) && !self.done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_declared_markdown_and_settled_prose_are_markdown() {
        let mut streaming = ChatMessage::text(Role::Assistant, "half a **sen");
        assert_eq!(streaming.markdown_source(), None, "still streaming");
        streaming.mark_done();
        assert!(streaming.markdown_source().is_some(), "settled");

        // A tool result containing `**` is data — rendering it would eat characters from output.
        let tool = ChatMessage::text(Role::Tool, "grep: **match**");
        assert_eq!(tool.markdown_source(), None);
        // Declared markdown is markdown whatever its role.
        assert!(ChatMessage::markdown(Role::System, "# skill")
            .markdown_source()
            .is_some());
    }

    #[test]
    fn the_render_cache_answers_only_for_the_width_it_was_built_at() {
        let mut m = ChatMessage::markdown(Role::System, "some **words** to lay out here");
        assert_eq!(m.cached_markdown(20), None, "nothing cached yet");
        let rows_at_20 = m.rendered_markdown(20).expect("markdown").len();
        assert!(m.cached_markdown(20).is_some());
        assert_eq!(m.cached_markdown(80), None, "a different width is a miss");

        let rows_at_80 = m.rendered_markdown(80).expect("markdown").len();
        assert!(rows_at_80 < rows_at_20, "wider pane, fewer rows");
        assert!(m.cached_markdown(80).is_some());
        assert_eq!(m.cached_markdown(20), None, "the stale entry is gone");
    }

    #[test]
    fn appending_and_settling_both_invalidate_the_cache() {
        let mut m = ChatMessage::text(Role::Assistant, "**one**");
        m.mark_done();
        m.rendered_markdown(40).expect("markdown");
        assert!(m.cached_markdown(40).is_some());

        m.done = false;
        assert!(m.push_str(" and **two**"));
        assert_eq!(m.cached_markdown(40), None, "append invalidated it");

        m.mark_done();
        assert_eq!(m.cached_markdown(40), None, "settling invalidated it too");
        let rows = m.rendered_markdown(40).expect("markdown");
        let text: String = rows
            .iter()
            .flat_map(|l| l.spans.iter())
            .map(|s| s.content.as_ref())
            .collect();
        assert!(
            text.contains("two"),
            "the appended half is rendered: {text:?}"
        );
    }

    #[test]
    fn streaming_message_renders_completed_blocks_and_keeps_open_block_raw() {
        let mut m = ChatMessage::text(
            Role::Assistant,
            "# Title\n\nFirst **bold** para.\n\nOpen **tail",
        );
        m.refresh_markdown(60);
        let (completed, open) = m.streaming_parts(60).expect("streaming");
        let done_text: String = completed
            .iter()
            .flat_map(|l| l.spans.iter())
            .map(|s| s.content.as_ref())
            .collect();
        assert!(
            done_text.contains("Title") && !done_text.contains("# Title"),
            "heading rendered without raw # marker: {done_text}"
        );
        assert!(
            done_text.contains("First bold para.") && !done_text.contains("**"),
            "completed paragraph rendered as markdown: {done_text}"
        );
        assert_eq!(open, "Open **tail", "open paragraph stays raw");
    }
}
