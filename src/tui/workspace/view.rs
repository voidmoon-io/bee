use super::{matches, Action, Modal, Workspace};
use crate::{
    tui::theme_bridge::{badge_style, dim_style, role_style, role_style_bold},
    viz::theme::Role,
};
use ratatui::{
    layout::Rect,
    style::Modifier,
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
    Frame,
};

pub(super) fn content(rect: Rect) -> Rect {
    if rect.height <= 10 {
        return rect;
    }
    Rect::new(rect.x, rect.y + 1, rect.width, rect.height - 1)
}
impl Workspace {
    pub(super) fn draw(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        self.body = Rect::new(0, 0, area.width, area.height.saturating_sub(1));
        if area.width < 40 || area.height < 11 {
            frame.render_widget(Paragraph::new("Workspace needs 40 × 11"), area);
            return;
        }
        let areas = self.layout.areas(self.body);
        let focused = self.layout.focus;
        for d in &areas.dividers {
            if d.vertical {
                for y in d.area.y..d.area.bottom() {
                    frame.render_widget(
                        Line::styled("│", dim_style()),
                        Rect::new(d.area.x, y, 1, 1),
                    );
                }
            } else {
                frame.render_widget(
                    Line::styled("─".repeat(d.area.width as usize), dim_style()),
                    d.area,
                );
            }
        }
        for (&id, &rect) in &areas.panes {
            let inner = content(rect);
            let active = id == focused;
            let label = self.label(id).to_owned();
            let agent = self.agents.get_mut(&id);
            let state = match agent.as_ref() {
                None if self.panes.contains_key(&id) => "stopped · Enter to retry".to_owned(),
                None => "empty · Enter to start".to_owned(),
                Some(a) if a.done => format!(
                    "{} · Enter to restart",
                    a.result
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "disconnected".into())
                ),
                _ => label,
            };
            if inner.y > rect.y {
                let label = if active {
                    format!(" ▶ Agent {id} ")
                } else {
                    format!("   Agent {id} ")
                };
                let style = if active {
                    badge_style(Role::Accent)
                } else {
                    role_style_bold(Role::Dim)
                };
                frame.render_widget(
                    Line::from(vec![
                        Span::styled(label, style),
                        Span::styled(format!(" {state}"), dim_style()),
                    ]),
                    Rect::new(rect.x, rect.y, rect.width, 1),
                );
            }
            if let Some(agent) = agent {
                agent.draw(frame, inner, active && self.modal.is_none());
            } else {
                frame.render_widget(
                    Line::styled(
                        if self.panes.contains_key(&id) {
                            "Enter to retry this agent"
                        } else {
                            "Enter to start a new agent"
                        },
                        dim_style(),
                    )
                    .centered(),
                    Rect::new(inner.x, inner.y + inner.height / 2, inner.width, 1),
                );
            }
        }
        let mode = if self.layout.maximized {
            " · maximized"
        } else if areas.compact {
            " · compact"
        } else {
            ""
        };
        let mut footer = vec![
            Span::styled(" F10 ", badge_style(Role::Info)),
            Span::styled(" workspace  ", role_style_bold(Role::Text)),
        ];
        let attention = self
            .layout
            .ids()
            .into_iter()
            .filter(|&id| {
                id != focused
                    && self.agents.get(&id).is_some_and(|a| !a.done)
                    && self.monitors.get(&id).is_some_and(|m| m.needs_input)
            })
            .collect::<Vec<_>>();
        if !attention.is_empty() {
            footer.push(Span::styled(
                format!("Alt O · Needs input {attention:?}  "),
                role_style_bold(Role::Accent),
            ));
        }
        if self.notice.is_empty() {
            footer.push(Span::styled(
                format!(
                    "Agent {focused} · {} panes{mode}  ",
                    self.layout.ids().len()
                ),
                role_style(Role::Accent),
            ));
            footer.push(Span::styled(
                "Alt O overview   Alt V/H split   Alt ←↑↓→ focus   Alt Z zoom   Alt S/L layouts",
                dim_style(),
            ));
        } else {
            footer.push(Span::styled(&self.notice, role_style(Role::Accent)));
        }
        frame.render_widget(
            Line::from(footer),
            Rect::new(0, area.bottom() - 1, area.width, 1),
        );
        if let Some(modal) = &self.modal {
            self.popup(frame, modal);
        }
    }

    fn popup(&self, frame: &mut Frame<'_>, modal: &Modal) {
        let mut items = Vec::new();
        let (title, prompt, index) = match modal {
            Modal::Overview(i) => {
                for id in self.layout.ids() {
                    items.push((format!("Agent {id}"), self.label(id).to_owned()));
                }
                (
                    " Agent overview ",
                    "↑ ↓ choose · Enter focus".to_owned(),
                    *i,
                )
            }
            Modal::Palette(query, i) => {
                items = matches(query)
                    .into_iter()
                    .map(|(_, label, key)| (label.to_owned(), key.to_owned()))
                    .collect();
                (" Workspace commands ", format!("❯ {query}▏"), *i)
            }
            Modal::Name(name) => (" Save layout ", format!("Name  {name}▏"), 0),
            Modal::Choose(delete, i) => {
                for (name, layout) in &self.presets {
                    items.push((name.clone(), format!("{} panes", layout.ids().len())));
                }
                (
                    if *delete {
                        " Delete layout "
                    } else {
                        " Load layout "
                    },
                    "↑ ↓ choose · Enter select".to_owned(),
                    *i,
                )
            }
            Modal::Confirm(action, name) => {
                let question = match action {
                    Action::Save => format!("Overwrite {name}?"),
                    Action::DeleteLayout => format!("Delete {name}?"),
                    Action::Close => format!("Stop agent {} and its terminals?", self.layout.focus),
                    _ => "Stop all agents and their terminals?".into(),
                };
                (" Confirm · y yes · Esc cancel ", question, 0)
            }
        };
        let area = frame.area();
        let w = area.width.saturating_sub(4).min(64);
        let n = (area.height.saturating_sub(7) as usize)
            .min(items.len())
            .min(14);
        let h = n as u16 + 5;
        let rect = Rect::new((area.width - w) / 2, (area.height - h) / 2, w, h);
        frame.render_widget(Clear, rect);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(role_style(Role::Accent))
            .title(title);
        let inner = block.inner(rect);
        frame.render_widget(block, rect);
        let row = |i| Rect::new(inner.x + 1, inner.y + i, inner.width - 2, 1);
        frame.render_widget(Line::styled(prompt, role_style_bold(Role::Text)), row(0));
        let offset = (index + 1).saturating_sub(n);
        for (j, (name, key)) in items.iter().skip(offset).take(n).enumerate() {
            let line = row(j as u16 + 2);
            let selected = j + offset == index;
            let style = if selected {
                role_style_bold(Role::Accent).add_modifier(Modifier::REVERSED)
            } else {
                role_style(Role::Text)
            };
            let gap =
                (line.width as usize).saturating_sub(name.chars().count() + key.chars().count());
            frame.render_widget(
                Line::styled(format!("{name}{}{key}", " ".repeat(gap)), style),
                line,
            );
        }
        let hint = match modal {
            Modal::Palette(_, _) if items.is_empty() => "No matching commands",
            Modal::Name(_) => "Letters, numbers, spaces, - and _",
            Modal::Confirm(..) => "Other keys cancel",
            _ => "Enter select · Esc cancel",
        };
        frame.render_widget(Line::styled(hint, dim_style()), row(n as u16 + 2));
    }
}
