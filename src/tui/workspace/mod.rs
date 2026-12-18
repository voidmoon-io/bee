//! Operator-only workspace supervisor. Each leaf hosts a real Bee REPL on a
//! private PTY. No model traffic, policy decisions or tool state are shared.
mod layout;
mod status;
mod store;
pub(super) use status::Reporter;
pub use store::bind_session;
pub(super) use store::Pane;
mod view;

use super::{output::pty::Tab, palette::fuzzy_score, term};
use crossterm::event::{
    Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use futures_util::StreamExt;
use layout::{Divider, Layout, Presets};
use ratatui::layout::{Position, Rect};
use std::{collections::BTreeMap, ffi::OsString, io, path::PathBuf, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Split(bool),
    Overview,
    Next,
    Move(i32, i32),
    Zoom,
    Adjust(bool),
    Start,
    Close,
    Save,
    Load,
    DeleteLayout,
    Quit,
    Key(KeyCode, KeyModifiers),
}
use Action::*;
const ACTIONS: &[(Action, &str, &str)] = &[
    (
        Split(true),
        "Split vertically · new agent on right",
        "Alt V",
    ),
    (
        Split(false),
        "Split horizontally · new agent below",
        "Alt H",
    ),
    (Overview, "Agent overview", "Alt O"),
    (Next, "Focus next pane", "Alt N"),
    (Move(-1, 0), "Focus left", "Alt ←"),
    (Move(1, 0), "Focus right", "Alt →"),
    (Move(0, -1), "Focus above", "Alt ↑"),
    (Move(0, 1), "Focus below", "Alt ↓"),
    (Zoom, "Maximize or restore pane", "Alt Z"),
    (Adjust(true), "Grow focused pane", "Alt +"),
    (Adjust(false), "Shrink focused pane", "Alt -"),
    (Save, "Save named layout", "Alt S"),
    (Load, "Load named layout", "Alt L"),
    (DeleteLayout, "Delete named layout", ""),
    (Start, "Start agent in empty or exited pane", "Enter"),
    (Close, "Close focused pane", "Alt W"),
    (
        Key(KeyCode::F(12), KeyModifiers::NONE),
        "Agent command palette",
        "F12",
    ),
    (
        Key(KeyCode::F(4), KeyModifiers::NONE),
        "Toggle terminal pane",
        "F4",
    ),
    (
        Key(KeyCode::F(5), KeyModifiers::NONE),
        "Review changes",
        "F5",
    ),
    (
        Key(KeyCode::F(6), KeyModifiers::NONE),
        "New shell in agent",
        "F6",
    ),
    (
        Key(KeyCode::F(7), KeyModifiers::NONE),
        "Next terminal tab",
        "F7",
    ),
    (
        Key(KeyCode::F(8), KeyModifiers::NONE),
        "Close terminal tab",
        "F8",
    ),
    (Quit, "Quit workspace", "Alt Q"),
];

enum Modal {
    Overview(usize),
    Palette(String, usize),
    Name(String),
    Choose(bool, usize),
    Confirm(Action, String),
}
fn matches(query: &str) -> Vec<(Action, &'static str, &'static str)> {
    let q = query.trim().to_ascii_lowercase();
    let mut items = ACTIONS
        .iter()
        .filter_map(|&a| fuzzy_score(&a.1.to_ascii_lowercase(), &q).map(|score| (score, a)))
        .collect::<Vec<_>>();
    items.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
    items.into_iter().map(|(_, a)| a).collect()
}
struct Workspace {
    args: Vec<OsString>,
    agents: BTreeMap<u8, Tab>,
    monitors: BTreeMap<u8, status::Monitor>,
    store: Option<store::Store>,
    panes: BTreeMap<u8, String>,
    stopping: Vec<(std::time::Instant, Tab)>,
    layout: Layout,
    presets: Presets,
    path: Option<PathBuf>,
    body: Rect,
    modal: Option<Modal>,
    drag: Option<Divider>,
    pressed: Option<u8>,
    notice: String,
    quit: bool,
}

impl Workspace {
    fn new(args: Vec<OsString>, path: Option<PathBuf>) -> Self {
        let mut notice = String::new();
        let presets = match path.as_deref().map(layout::load) {
            Some(Ok(v)) => v,
            Some(Err(_)) => {
                notice = "Could not read saved layouts".into();
                Presets::new()
            }
            None => Presets::new(),
        };
        Self {
            args,
            agents: BTreeMap::new(),
            monitors: BTreeMap::new(),
            store: None,
            panes: BTreeMap::new(),
            stopping: vec![],
            layout: Layout::default(),
            presets,
            path,
            body: Rect::default(),
            modal: None,
            drag: None,
            pressed: None,
            notice,
            quit: false,
        }
    }
    fn start(&mut self) -> io::Result<()> {
        let id = self.layout.focus;
        if self.agents.get(&id).is_some_and(|t| !t.done) {
            return Err(io::Error::other("This agent is still running"));
        }
        let a = view::content(self.layout.areas(self.body).panes[&id]);
        if a.width < 40 || a.height < 10 {
            return Err(io::Error::other("Enlarge the terminal to at least 40 × 11"));
        }
        let pane = self
            .store
            .as_ref()
            .map(|s| s.prepare(self.panes.get(&id)))
            .transpose()?;
        let monitor = status::Monitor::new()?;
        let tab = Tab::agent(&self.args, pane.as_ref(), &monitor.name, a.width, a.height)?;
        if let Some(p) = pane {
            self.panes.insert(id, p.token);
        }
        self.monitors.insert(id, monitor);
        self.agents.insert(id, tab);
        Ok(())
    }
    fn checkpoint(&mut self) -> io::Result<()> {
        if let Some(s) = &mut self.store {
            s.save(&self.layout, &self.panes)?;
        }
        Ok(())
    }
    fn label(&self, id: u8) -> &str {
        match self.agents.get(&id) {
            Some(t) if t.done => {
                if t.result.is_some_and(|s| s.success()) {
                    "exited"
                } else {
                    "failed"
                }
            }
            Some(_) => self
                .monitors
                .get(&id)
                .map_or("starting", |m| m.label.as_str()),
            None if self.panes.contains_key(&id) => "stopped",
            None => "empty",
        }
    }
    fn store(&mut self, name: String, delete: bool) -> io::Result<()> {
        let path = self
            .path
            .as_deref()
            .ok_or_else(|| io::Error::other("No user configuration directory"))?;
        let mut data = layout::load(path)?;
        if delete {
            data.remove(&name);
        } else {
            data.insert(name.clone(), self.layout.clone());
        }
        layout::save(path, &data)?;
        self.presets = data;
        self.notice = format!("{} layout {name}", if delete { "Deleted" } else { "Saved" });
        Ok(())
    }
    fn restore(&mut self, name: &str) -> io::Result<()> {
        let layout = self
            .presets
            .get(name)
            .ok_or_else(|| io::Error::other("Layout not found"))?
            .clone();
        let ids = layout.ids();
        let occupied = self
            .layout
            .ids()
            .into_iter()
            .filter(|id| {
                self.panes.contains_key(id) || self.agents.get(id).is_some_and(|t| !t.done)
            })
            .collect::<Vec<_>>();
        if ids.len() < occupied.len() {
            return Err(io::Error::other(
                "Close extra agents before loading this smaller layout",
            ));
        }
        let mut free = ids.iter().copied().filter(|id| !occupied.contains(id));
        let mut agents = std::mem::take(&mut self.agents);
        let mut monitors = std::mem::take(&mut self.monitors);
        let mut panes = std::mem::take(&mut self.panes);
        for &id in &occupied {
            let target = if ids.contains(&id) {
                id
            } else {
                free.next().expect("checked capacity")
            };
            if let Some(t) = agents.remove(&id) {
                self.agents.insert(target, t);
            }
            if let Some(m) = monitors.remove(&id) {
                self.monitors.insert(target, m);
            }
            if let Some(p) = panes.remove(&id) {
                self.panes.insert(target, p);
            }
        }
        self.layout = layout;
        self.notice = format!("Loaded {name} · Enter starts an empty pane");
        Ok(())
    }
    fn stop(&mut self, id: u8) {
        if let Some(mut agent) = self.agents.remove(&id) {
            if !agent.done {
                agent.stop_agent();
                self.stopping.push((std::time::Instant::now(), agent));
            }
        }
    }
    fn drain_stopping(&mut self) {
        // Drain the PTY until normal session teardown completes. Child's
        // kill_on_drop remains the fallback for a stalled shutdown.
        self.stopping.retain_mut(|(since, agent)| {
            since.elapsed() < Duration::from_secs(3) && !agent.pump().unwrap_or(true)
        });
    }
    fn close(&mut self) {
        self.stop(self.layout.focus);
        if self.layout.ids().len() == 1 {
            self.quit = true;
        } else {
            self.monitors.remove(&self.layout.focus);
            self.panes.remove(&self.layout.focus);
            self.layout.close();
        }
    }
    fn action(&mut self, action: Action) -> io::Result<()> {
        self.drag = None;
        self.pressed = None;
        match action {
            Split(vertical) => {
                let old = self.layout.clone();
                if self.layout.split(vertical).is_none() {
                    return Err(io::Error::other("Eight panes are already open"));
                }
                if let Err(e) = self.start() {
                    self.layout = old;
                    return Err(e);
                }
            }
            Overview => {
                self.modal = Some(Modal::Overview(
                    self.layout
                        .ids()
                        .iter()
                        .position(|id| *id == self.layout.focus)
                        .unwrap_or(0),
                ))
            }
            Next => self.layout.cycle(),
            Move(x, y) => self.layout.move_focus(self.body, x, y),
            Zoom => self.layout.maximized = !self.layout.maximized,
            Adjust(grow) => {
                self.layout.maximized = false;
                self.layout.adjust(grow);
            }
            Save => self.modal = Some(Modal::Name(String::new())),
            Load | DeleteLayout => {
                if let Some(path) = &self.path {
                    self.presets = layout::load(path)?;
                }
                if self.presets.is_empty() {
                    self.notice = "No saved layouts · Alt S to save".into();
                } else {
                    self.modal = Some(Modal::Choose(action == DeleteLayout, 0));
                }
            }
            Start => self.start()?,
            Close if !self.agents.get(&self.layout.focus).is_some_and(|t| !t.done) => self.close(),
            Close | Quit => self.modal = Some(Modal::Confirm(action, String::new())),
            Key(code, mods) => {
                if let Some(agent) = self.agents.get_mut(&self.layout.focus) {
                    agent.key(KeyEvent::new(code, mods));
                }
            }
        }
        Ok(())
    }
    fn modal_key(&mut self, mut modal: Modal, key: KeyEvent) -> io::Result<()> {
        use KeyCode::*;
        if key.code == Esc
            || (key.code == Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            return Ok(());
        }
        match &mut modal {
            Modal::Overview(index) => match key.code {
                Up | Down => step(index, self.layout.ids().len(), key.code == Down),
                Enter => {
                    self.layout.focus = self.layout.ids()[*index];
                    return Ok(());
                }
                _ => {}
            },
            Modal::Palette(q, index) => {
                let items = matches(q);
                match key.code {
                    Enter => {
                        if let Some(item) = items.get(*index) {
                            return self.action(item.0);
                        }
                    }
                    Backspace => {
                        q.pop();
                        *index = 0;
                    }
                    Char(c) if !c.is_control() && q.len() < 64 => {
                        q.push(c);
                        *index = 0;
                    }
                    Up | Down => step(index, items.len(), key.code == Down),
                    _ => {}
                }
            }
            Modal::Name(name) => match key.code {
                Enter if layout::valid_name(name.trim()) => {
                    let name = name.trim().to_string();
                    if self.presets.contains_key(&name) {
                        self.modal = Some(Modal::Confirm(Save, name));
                        return Ok(());
                    }
                    return self.store(name, false);
                }
                Char(c) if name.len() < 32 && layout::valid_name(&c.to_string()) => name.push(c),
                Backspace => {
                    name.pop();
                }
                _ => {}
            },
            Modal::Choose(delete, index) => match key.code {
                Up | Down => step(index, self.presets.len(), key.code == Down),
                Enter => {
                    let name = self
                        .presets
                        .keys()
                        .nth(*index)
                        .expect("selected layout exists")
                        .clone();
                    if *delete {
                        self.modal = Some(Modal::Confirm(DeleteLayout, name));
                        return Ok(());
                    }
                    return self.restore(&name);
                }
                _ => {}
            },
            Modal::Confirm(action, name) => {
                if key.code == Char('y') && key.modifiers.is_empty() {
                    match action {
                        Close => self.close(),
                        Quit => self.quit = true,
                        DeleteLayout | Save => {
                            return self.store(name.clone(), *action == DeleteLayout)
                        }
                        _ => {}
                    }
                }
                return Ok(());
            }
        }
        self.modal = Some(modal);
        Ok(())
    }
    fn key(&mut self, key: KeyEvent) -> io::Result<()> {
        use KeyCode::*;
        self.notice.clear();
        if let Some(modal) = self.modal.take() {
            return self.modal_key(modal, key);
        }
        if key.code == F(10) {
            self.drag = None;
            self.pressed = None;
            self.modal = Some(Modal::Palette(String::new(), 0));
            return Ok(());
        }
        if key.modifiers.contains(KeyModifiers::ALT) {
            let a = match key.code {
                Char('o') => Overview,
                Char('v') => Split(true),
                Char('h') => Split(false),
                Char('n') => Next,
                Char('z') => Zoom,
                Char('+' | '=') => Adjust(true),
                Char('-') => Adjust(false),
                Char('s') => Save,
                Char('l') => Load,
                Char('w') => Close,
                Char('q') => Quit,
                Left => Move(-1, 0),
                Right => Move(1, 0),
                Up => Move(0, -1),
                Down => Move(0, 1),
                _ => return self.action(Key(key.code, key.modifiers)),
            };
            return self.action(a);
        }
        if self.body.width < 40 || self.body.height < 10 {
            return Ok(());
        }
        if let Some(tab) = self.agents.get_mut(&self.layout.focus).filter(|t| !t.done) {
            tab.key(key);
        } else if key.code == Enter {
            self.start()?;
        }
        Ok(())
    }
    fn mouse(&mut self, m: MouseEvent) {
        use MouseEventKind::*;
        if self.modal.is_some() || self.body.width < 40 || self.body.height < 10 {
            return;
        }
        let pos = Position::new(m.column, m.row);
        let areas = self.layout.areas(self.body);
        if let Some(d) = self.drag.as_ref() {
            if matches!(m.kind, Drag(MouseButton::Left) | Up(MouseButton::Left)) {
                self.layout.resize(d, m.column, m.row);
            }
            if matches!(m.kind, Up(_)) {
                self.drag = None;
            }
            return;
        }
        if m.kind == Down(MouseButton::Left) {
            self.pressed = None;
            if let Some(d) = areas.dividers.iter().find(|d| d.area.contains(pos)) {
                self.drag = Some(d.clone());
                return;
            }
        }
        if matches!(m.kind, Drag(MouseButton::Left) | Up(MouseButton::Left)) {
            if let Some(id) = self.pressed {
                let release = matches!(m.kind, Up(_));
                if release {
                    self.pressed = None;
                }
                if let (Some(rect), Some(agent)) = (areas.panes.get(&id), self.agents.get_mut(&id))
                {
                    let r = view::content(*rect);
                    agent.agent_mouse(
                        if release { 0 } else { 32 },
                        m.column.saturating_sub(r.x).min(r.width - 1),
                        m.row.saturating_sub(r.y).min(r.height - 1),
                        release,
                    );
                }
            }
            return;
        }
        let Some((&id, rect)) = areas.panes.iter().find(|(_, r)| r.contains(pos)) else {
            return;
        };
        let code = match m.kind {
            Down(MouseButton::Left) => {
                if self.layout.focus != id {
                    self.layout.focus = id;
                    return;
                }
                0
            }
            ScrollUp => 64,
            ScrollDown => 65,
            _ => return,
        };
        let rect = view::content(*rect);
        if !rect.contains(pos) {
            return;
        }
        if let Some(t) = self.agents.get_mut(&id) {
            if code == 0 {
                self.pressed = Some(id);
            }
            t.agent_mouse(code, m.column - rect.x, m.row - rect.y, false);
        }
    }
    fn event(&mut self, event: Event) -> io::Result<()> {
        match event {
            Event::Key(k) if k.kind == KeyEventKind::Press => self.key(k)?,
            Event::Key(k)
                if k.kind == KeyEventKind::Repeat
                    && self.modal.is_none()
                    && !k.modifiers.contains(KeyModifiers::ALT) =>
            {
                self.key(k)?
            }
            Event::Mouse(m) => self.mouse(m),
            Event::Paste(s)
                if self.modal.is_none() && self.body.width >= 40 && self.body.height >= 10 =>
            {
                if let Some(tab) = self.agents.get_mut(&self.layout.focus) {
                    tab.agent_paste(&s);
                }
            }
            Event::Resize(..) => {
                self.drag = None;
                self.pressed = None;
            }
            _ => {}
        }
        Ok(())
    }
    fn pump(&mut self) -> bool {
        let mut dirty = false;
        for m in self.monitors.values_mut() {
            dirty |= m.poll();
        }
        let single = self.layout.ids().len() == 1;
        for (&id, tab) in self.agents.iter_mut().filter(|(_, t)| !t.done) {
            tab.done = match tab.pump() {
                Ok(done) => done,
                Err(e) => {
                    self.notice = format!("Agent {id} · {e}");
                    true
                }
            };
            dirty |= tab.done || std::mem::take(&mut tab.changed);
            if tab.done && single && tab.result.is_some_and(|s| s.success()) {
                self.quit = true;
            }
        }
        dirty
    }
}

fn step(index: &mut usize, len: usize, forward: bool) {
    if len > 0 {
        *index = (*index + if forward { 1 } else { len - 1 }) % len;
    }
}

/// Start the workspace with the operator's original CLI flags. Only the
/// workspace switch is consumed. Startup validation runs in each new REPL.
pub async fn run(name: Option<String>, isolated: bool) -> io::Result<()> {
    let mut args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let index = args
        .iter()
        .position(|a| a == "--workspace" || a.as_encoded_bytes().starts_with(b"--workspace="))
        .ok_or_else(|| io::Error::other("missing workspace flag"))?;
    args.remove(index);
    if isolated {
        if name.is_none() {
            return Err(io::Error::other(
                "--workspace-worktrees requires --workspace=NAME",
            ));
        }
        args.retain(|a| a != "--workspace-worktrees");
    }
    if args.first().is_none_or(|a| a != "repl") {
        return Err(io::Error::other("workspace requires bee repl"));
    }
    let mut ws = Workspace::new(
        args,
        super::layout_store::user_ui_path().map(|p| p.with_file_name("workspaces.json")),
    );
    ws.store = name
        .as_deref()
        .map(|n| store::Store::open(n, isolated))
        .transpose()?;
    let mut terminal = term::init();
    let _restore = term::RestoreGuard::terminal();
    let size = terminal.size()?;
    ws.body = Rect::new(0, 0, size.width, size.height.saturating_sub(1));
    if let Some(saved) = ws.store.as_ref().and_then(|s| s.saved.clone()) {
        ws.layout = saved.layout;
        ws.panes = saved.panes;
        let focus = ws.layout.focus;
        for id in ws.panes.keys().copied().collect::<Vec<_>>() {
            ws.layout.focus = id;
            if let Err(error) = ws.start() {
                ws.notice = format!(
                    "Agent {id} · {}",
                    crate::safe_text::safe_line(&error.to_string())
                );
            }
        }
        ws.layout.focus = focus;
    } else {
        ws.start()?;
        ws.checkpoint()?;
    }
    let mut events = EventStream::new();
    let mut dirty = true;
    while !ws.quit {
        ws.drain_stopping();
        dirty |= ws.pump();
        if dirty {
            terminal.draw(|f| ws.draw(f))?;
            dirty = false;
        }
        if ws.quit {
            break;
        }
        tokio::select! {
            event=events.next()=>{
                let Some(ev)=event else{break};
                let ev=ev?;
                if let Event::Key(k)=ev{
                    if ws.modal.is_none() && k.code==KeyCode::Char('z') && k.modifiers==KeyModifiers::CONTROL{
                        terminal=term::suspend_and_resume_with_mouse(true);
                        dirty=true;continue;
                    }
                }
                if let Err(e)=ws.event(ev){ws.notice=crate::safe_text::safe_line(&e.to_string()).into_owned();}
                ws.checkpoint()?;
                dirty=true;
            }
            _=tokio::time::sleep(Duration::from_millis(20)),if !ws.stopping.is_empty() || ws.agents.values().any(|t|!t.done)=>{}
        }
    }
    for id in ws.layout.ids() {
        ws.stop(id);
    }
    while !ws.stopping.is_empty() {
        ws.drain_stopping();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};
    fn press(ws: &mut Workspace, code: KeyCode) {
        ws.key(KeyEvent::new(code, KeyModifiers::NONE)).unwrap();
    }
    #[test]
    fn workspace_layout_remaps_persistent_panes_and_overview_focus() {
        let mut ws = Workspace::new(vec![], None);
        ws.layout.split(true);
        ws.layout.split(false);
        ws.layout.focus = 2;
        ws.layout.close();
        ws.panes = BTreeMap::from([(1, "pane-a".into()), (3, "pane-b".into())]);
        ws.presets.insert("small".into(), Layout::default());
        assert!(ws.restore("small").is_err());
        let mut target = Layout::default();
        target.split(false);
        ws.presets.insert("two".into(), target);
        ws.restore("two").unwrap();
        assert_eq!(ws.panes[&1], "pane-a");
        assert_eq!(ws.panes[&2], "pane-b");
        ws.action(Overview).unwrap();
        press(&mut ws, KeyCode::Up);
        press(&mut ws, KeyCode::Enter);
        assert_eq!(ws.layout.focus, 1);
        ws.close();
        assert_eq!(ws.panes.len(), 1);
        assert_eq!(ws.panes[&2], "pane-b");
    }
    #[test]
    fn palette_save_restore_and_delete_never_autostart_agents() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("ui/workspaces.json");
        let mut ws = Workspace::new(vec![], Some(path.clone()));
        ws.layout.split(false);
        let commands = |ws: &mut Workspace, text: &str| {
            press(ws, KeyCode::F(10));
            for ch in text.chars() {
                press(ws, KeyCode::Char(ch));
            }
            press(ws, KeyCode::Enter);
        };
        commands(&mut ws, "save named");
        for c in "coding".chars() {
            press(&mut ws, KeyCode::Char(c));
        }
        press(&mut ws, KeyCode::Enter);
        let mut ws = Workspace::new(vec![], Some(path.clone()));
        commands(&mut ws, "load named");
        press(&mut ws, KeyCode::Enter);
        assert_eq!(ws.layout.ids(), [1, 2]);
        assert!(ws.agents.is_empty());
        commands(&mut ws, "delete named");
        press(&mut ws, KeyCode::Enter);
        press(&mut ws, KeyCode::Esc);
        assert!(ws.presets.contains_key("coding"));
        commands(&mut ws, "delete named");
        press(&mut ws, KeyCode::Enter);
        press(&mut ws, KeyCode::Char('y'));
        assert!(layout::load(&path).unwrap().is_empty());
    }
    #[test]
    fn palette_is_keyboard_modal_and_compact_view_restores() {
        let mut ws = Workspace::new(vec![], None);
        ws.layout.split(true);
        press(&mut ws, KeyCode::F(10));
        ws.event(Event::Paste("quit workspace".into())).unwrap();
        assert!(matches!(ws.modal,Some(Modal::Palette(ref q,_)) if q.is_empty()));
        for (cols, rows) in [(40, 11), (160, 40), (18, 6)] {
            let mut t = Terminal::new(TestBackend::new(cols, rows)).unwrap();
            t.draw(|f| ws.draw(f)).unwrap();
            let text = t
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect::<String>();
            assert!(text.contains(if cols < 40 {
                "Workspace needs"
            } else {
                "Workspace commands"
            }));
        }
        press(&mut ws, KeyCode::Esc);
        assert_eq!(ws.layout.ids(), [1, 2]);
        ws.action(Quit).unwrap();
        press(&mut ws, KeyCode::Char('n'));
        assert!(!ws.quit);
    }
}
