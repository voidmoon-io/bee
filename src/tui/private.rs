//! A private frame is built exclusively from typed metadata. Never feed prose to a
//! detector: even a partial token, split across frames or styled spans, is sensitive.
use std::collections::HashMap;

use bee_userspace::SandboxBackend;
use ratatui::layout::{Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use super::app::App;
use super::chat::{Body, ChatMessage, Role};
use super::theme_bridge::{badge_style, dim_style, role_style_bold, subtle_border_style};
use crate::repl::{presentation::CardLineKind, ExchangeOutcome};
use crate::viz::theme::Role as Color;

pub(super) struct Private {
    backend: SandboxBackend,
    tools: HashMap<String, usize>,
    pub status: &'static str,
}

impl Private {
    pub fn new(backend: SandboxBackend) -> Self {
        Self {
            backend,
            tools: HashMap::new(),
            status: "Ready",
        }
    }

    pub fn finish(&mut self, outcome: &ExchangeOutcome) {
        self.status = match outcome {
            ExchangeOutcome::Responded => "Complete",
            ExchangeOutcome::Cancelled => "Cancelled",
            ExchangeOutcome::BudgetExhausted => "Budget exhausted",
            ExchangeOutcome::ContextExhausted(_) => "Context full",
            ExchangeOutcome::Stuck { .. } => "Stuck",
            ExchangeOutcome::ApiError(_) => "Provider error",
            ExchangeOutcome::Terminated(_) => "Terminated",
            ExchangeOutcome::Paused { .. } => "Paused",
        };
    }

    fn activity(&mut self, row: &ChatMessage) -> Line<'static> {
        let (label, color, detail) = match row.role {
            Role::User => ("You".into(), Color::Info, "Prompt hidden"),
            Role::Assistant if !row.done => ("Bee".into(), Color::Accent, "Writing…"),
            Role::Assistant => ("Bee".into(), Color::Accent, "Reply hidden"),
            Role::System => ("System".into(), Color::Dim, "Notice hidden"),
            Role::Alert => ("Alert".into(), Color::Error, "Details hidden"),
            Role::Tool => {
                let mut label = "Tool".to_string();
                if let Some(name) = &row.tool_name {
                    let next = self.tools.len() + 1;
                    let alias = self.tools.entry(name.clone()).or_insert(next);
                    label = format!("Tool-{alias}");
                }
                let (color, status) = row
                    .card_lines
                    .iter()
                    .find_map(|line| match line.kind {
                        CardLineKind::Success => Some((Color::Success, "Succeeded")),
                        CardLineKind::Error => Some((Color::Error, "Failed")),
                        CardLineKind::Denial => Some((Color::Error, "Denied")),
                        CardLineKind::Running => Some((Color::Info, "Running…")),
                        _ => None,
                    })
                    .unwrap_or((Color::Dim, "Details hidden"));
                (label, color, status)
            }
        };
        Line::from(vec![
            Span::styled(format!(" {label:<12}"), role_style_bold(color)),
            Span::raw(detail),
        ])
    }
}

pub(super) fn draw(app: &mut App, frame: &mut Frame<'_>) {
    let private = app.private.as_mut().expect("private frame");
    // The ordinary effects pass consumes these queues. Nothing animates over a private frame.
    app.chrome_cues.clear();
    app.chat_cues.clear();
    app.ui_cues.clear();
    if frame.area().height < 7 || frame.area().width < 32 {
        frame.render_widget(
            Line::styled("PRIVATE · Resize terminal", badge_style(Color::Accent)),
            frame.area(),
        );
        return;
    }
    let [header, stats, history, input, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    let backend = match private.backend {
        SandboxBackend::Host => "UNENFORCED",
        other => other.as_str(),
    };
    frame.render_widget(
        Line::from(vec![
            Span::styled("PRIVATE", badge_style(Color::Accent)),
            Span::styled(
                format!("  bee  ·  {backend}  ·  {}", private.status),
                role_style_bold(Color::Info),
            ),
        ]),
        header,
    );
    let s = &app.stats;
    frame.render_widget(
        Line::styled(
            format!(
                " {} turns   {} model calls   {} tools   {} denials   {} tokens",
                s.exchanges,
                s.model_calls,
                s.tool_calls,
                s.denials,
                s.input_tokens.saturating_add(s.output_tokens)
            ),
            dim_style(),
        ),
        stats,
    );
    let mut lines: Vec<_> = app
        .chat
        .iter()
        .rev()
        .filter(|row| !matches!(row.body, Body::Mascot))
        .take(history.height as usize)
        .map(|row| private.activity(row))
        .collect();
    lines.reverse();
    frame.render_widget(Paragraph::new(lines), history);
    let draft = if app.input.is_empty() {
        " Type a prompt"
    } else {
        " ••••••••  Input hidden"
    };
    frame.render_widget(
        Paragraph::new(draft).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(subtle_border_style())
                .title(" Private input "),
        ),
        input,
    );
    frame.render_widget(
        Line::styled(
            " Enter send   Esc clear   Ctrl-C cancel/quit   Permissions denied",
            dim_style(),
        ),
        footer,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_spec::RenderSpec;
    use crate::tui::{app::update, draw_session, events::SessionEvent, message::Message};
    use crossterm::event::{KeyCode, KeyModifiers};
    use ratatui::{backend::TestBackend, Terminal};

    fn session() -> App {
        let mut app = App::new(100, 24).with_model("CANARY-model");
        app.private = Some(Private::new(SandboxBackend::Host));
        app
    }

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        update(app, Message::Resize(width, height));
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw_session(app, f)).unwrap();
        let text = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(!text.contains("CANARY"), "{text}");
        assert!(text.contains("PRIVATE"), "{text}");
        text
    }

    #[test]
    fn private_frames_hide_paste_echo_and_each_stream_fragment_without_changing_the_turn() {
        let mut app = session();
        let prompt = "CANARY-operator\n/private/path/🐝";
        update(&mut app, Message::Paste(prompt.into()));
        assert!(screen(&mut app, 100, 24).contains("Input hidden"));
        update(&mut app, Message::key(KeyCode::Enter));
        assert_eq!(app.take_outbox().as_deref(), Some(prompt));
        update(&mut app, Message::ExchangeStarted);
        for part in ["CANARY-secret", ".example/test", " **CANARY**"] {
            update(
                &mut app,
                Message::session(SessionEvent::AssistantDelta(part.into())),
            );
            let frame = screen(&mut app, 80, 24);
            assert!(frame.contains("Writing") && frame.contains("UNENFORCED"));
            assert!(!frame.contains("example"));
        }
        update(&mut app, Message::session(SessionEvent::AssistantEnd));
        update(
            &mut app,
            Message::ExchangeFinished(ExchangeOutcome::Responded),
        );
        let frame = screen(&mut app, 120, 30);
        assert!(frame.contains("Complete") && frame.contains("Reply hidden"));
        assert!(
            matches!(&app.chat.last().unwrap().body, Body::Text(t) if t == "CANARY-secret.example/test **CANARY**")
        );
    }

    #[test]
    fn private_frames_skip_overlays_panels_modals_and_errors_even_after_resize() {
        let mut app = session();
        let spec = RenderSpec::Markdown {
            content: "CANARY-visual".into(),
        };
        for event in [
            SessionEvent::Error("CANARY-error".into()),
            SessionEvent::Info("CANARY-resume".into()),
            SessionEvent::PanelUpdate {
                id: "CANARY-panel".into(),
                spec: spec.clone(),
            },
            SessionEvent::Overlay { spec, ttl_ms: None },
        ] {
            update(&mut app, Message::session(event));
            screen(&mut app, 140, 40);
        }
        app.ask_consent(vec!["CANARY-permission".into()]);
        for (w, h) in [(80, 24), (20, 6), (8, 2), (140, 40)] {
            screen(&mut app, w, h);
        }
        update(&mut app, Message::char('y'));
        assert!(app.take_consent_answer().is_none());
        update(&mut app, Message::MouseDown(2, 3));
        update(&mut app, Message::MouseUp(20, 3));
        assert!(app.take_yank().is_none());
        update(
            &mut app,
            Message::key_mods(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert!(app.should_quit);
    }

    #[test]
    fn private_tool_aliases_survive_repaints_and_keep_typed_outcomes() {
        let mut app = session();
        for name in ["CANARY-one", "CANARY-two", "CANARY-one"] {
            update(
                &mut app,
                Message::session(SessionEvent::ToolCall {
                    name: name.into(),
                    arguments: serde_json::json!({"path":"CANARY-arg"}),
                }),
            );
            screen(&mut app, 100, 24);
        }
        let frame = screen(&mut app, 100, 24);
        assert_eq!(frame.matches("Tool-1").count(), 2, "{frame}");
        assert_eq!(frame.matches("Tool-2").count(), 1);
        assert!(frame.contains("Running"));
    }
}
