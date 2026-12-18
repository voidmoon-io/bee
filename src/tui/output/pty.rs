//! Linux PTY transport. Only parsed cells reach the outer terminal.
use super::{Output, Screen};
use crate::{sandbox::Sandbox, tools::exec::PtyChild};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ghostty_vt::{
    key::{Action, Encoder, Event, Key},
    terminal::ScrollViewport,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
};

pub(in crate::tui) struct Tab {
    master: File,
    child: Process,
    pub changed: bool,
    encoder: Encoder,
    pub(super) screen: Screen,
    pending: Vec<u8>,
    pub label: &'static str,
    pub done: bool,
    pub tests: bool,
    pub result: Option<std::process::ExitStatus>,
}

enum Process {
    Tool(PtyChild),
    Agent(tokio::process::Child),
}
impl Process {
    fn status(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self {
            Self::Tool(child) => child.status(),
            Self::Agent(child) => child.try_wait(),
        }
    }
}

fn pair() -> io::Result<(File, File)> {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: open a fresh nonblocking master with valid flags.
    let fd = unsafe { libc::posix_openpt(flags | libc::O_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the fresh descriptor is valid and has no other owner.
    let master = unsafe { File::from_raw_fd(fd) };
    // SAFETY: master owns the live PTY descriptor throughout setup.
    if unsafe { libc::grantpt(fd) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: grantpt succeeded and the master is still open.
    if unsafe { libc::unlockpt(fd) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: TIOCGPTPEER opens the unlocked peer using integer flags.
    let peer = unsafe { libc::ioctl(fd, libc::TIOCGPTPEER, flags) };
    if peer < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the ioctl returned a new owned descriptor.
    Ok((master, unsafe { File::from_raw_fd(peer) }))
}

fn resize(master: &File, cols: u16, rows: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: master is live and size is a valid winsize for the duration of ioctl.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Tab {
    pub fn draw(
        &mut self,
        frame: &mut ratatui::Frame<'_>,
        area: ratatui::layout::Rect,
        focused: bool,
    ) {
        if self.screen.size != (area.width, area.height)
            && resize(&self.master, area.width, area.height).is_err()
        {
            self.done = true;
        }
        if let Ok(Some(cursor)) = self.screen.draw(area, frame.buffer_mut()) {
            if focused && !self.done {
                frame.set_cursor_position(cursor)
            }
        }
    }
    pub fn pump(&mut self) -> io::Result<bool> {
        if !self.pending.is_empty() {
            match self.master.write(&self.pending) {
                Ok(n) => {
                    self.pending.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        let mut buf = [0; 8192];
        for _ in 0..8 {
            match self.master.read(&mut buf) {
                Ok(0) => {
                    self.result = self.child.status()?;
                    return Ok(self.result.is_some());
                }
                Ok(n) => {
                    self.changed = true;
                    self.screen.vt.vt_write(&buf[..n]);
                    for event in self.screen.vt.events() {
                        if let ghostty_vt::terminal::Event::PtyWrite(bytes) = event {
                            if self.pending.len() + bytes.len() <= 65536 {
                                self.pending.extend(bytes)
                            }
                        }
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::EIO) =>
                {
                    self.result = self.child.status()?;
                    return Ok(self.result.is_some());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
    fn send(&mut self, bytes: &[u8]) {
        if !self.done && self.pending.len() + bytes.len() <= 65536 {
            self.screen.vt.scroll_viewport(ScrollViewport::Bottom);
            self.pending.extend_from_slice(bytes);
        }
    }
    pub fn paste(&mut self, s: &str) {
        if !s.chars().any(char::is_control) {
            self.send(s.as_bytes())
        }
    }
    /// Workspace panes run sibling Bee frontends, never a shell or a tool-supplied
    /// command. Each frontend constructs its own session and enforcement scope.
    pub fn agent(
        args: &[std::ffi::OsString],
        pane: Option<&crate::tui::workspace::Pane>,
        status: &str,
        width: u16,
        height: u16,
    ) -> io::Result<Self> {
        let (master, slave) = pair()?;
        resize(&master, width, height)?;
        let screen = Screen::new().map_err(io::Error::other)?;
        let encoder = Encoder::new().map_err(io::Error::other)?;
        let mut cmd = tokio::process::Command::new("/proc/self/exe");
        cmd.args(args).env_remove("BEE_NEW_WORKSPACE_PANE");
        if let Some(p) = pane {
            if let Some(dir) = &p.cwd {
                cmd.current_dir(dir);
            }
            if let Some(id) = &p.resume {
                cmd.arg("--resume").arg(id);
            } else {
                cmd.env("BEE_NEW_WORKSPACE_PANE", &p.token);
            }
        }
        cmd.env("BEE_PANE_STATUS", status)
            .env("BEE_WORKSPACE_PANE", "1")
            .env("TERM", "xterm-256color")
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave)
            .kill_on_drop(true);
        let parent = std::process::id();
        let setup = move || {
            bee_userspace::hardening::arm_parent_death_signal(parent)?;
            // SAFETY: this runs in the child before exec, with no borrowed data.
            if unsafe { libc::setsid() } < 0 {
                return Err(io::Error::last_os_error());
            }
            crate::tools::exec::attach_terminal()
        };
        // SAFETY: the hook performs only post-fork safe syscalls on the private slave.
        unsafe {
            cmd.pre_exec(setup);
        }
        let child = Process::Agent(cmd.spawn()?);
        Ok(Self {
            master,
            child,
            changed: true,
            screen,
            encoder,
            pending: vec![],
            label: "Agent",
            done: false,
            tests: false,
            result: None,
        })
    }
    pub fn stop_agent(&mut self) {
        if let Process::Agent(child) = &self.child {
            if let Some(id) = child.id() {
                // SAFETY: we own this unreaped child. No other task can wait
                // on it between fetching its pid and sending the signal.
                unsafe {
                    libc::kill(id as libc::pid_t, libc::SIGTERM);
                }
            }
        }
        self.pending.clear();
    }
    pub fn agent_paste(&mut self, text: &str) {
        use ghostty_vt::terminal::Mode;
        if self.screen.vt.mode(Mode::BRACKETED_PASTE).unwrap_or(false)
            && !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            self.send(format!("\x1b[200~{text}\x1b[201~").as_bytes());
        }
    }
    pub fn agent_mouse(&mut self, code: u8, x: u16, y: u16, release: bool) {
        use ghostty_vt::terminal::Mode;
        if self.screen.vt.mode(Mode::SGR_MOUSE).unwrap_or(false) {
            let suffix = if release { 'm' } else { 'M' };
            self.send(format!("\x1b[<{code};{};{}{suffix}", x + 1, y + 1).as_bytes());
        }
    }
    pub fn key(&mut self, k: KeyEvent) {
        if matches!(self.child, Process::Agent(_)) {
            match k.code {
                KeyCode::Enter
                    if k.modifiers
                        .intersects(KeyModifiers::ALT | KeyModifiers::SHIFT) =>
                {
                    return self.send(b"\x1b\r")
                }
                KeyCode::Backspace if k.modifiers.contains(KeyModifiers::ALT) => {
                    return self.send(b"\x1b\x7f")
                }
                KeyCode::Char(c) if k.modifiers.contains(KeyModifiers::ALT) && !c.is_control() => {
                    return self.send(format!("\x1b{c}").as_bytes())
                }
                _ => {}
            }
        }
        let key = match k.code {
            KeyCode::Char(c) if k.modifiers.contains(KeyModifiers::CONTROL) && c.is_ascii() => {
                return self.send(&[c as u8 & 31])
            }
            KeyCode::Char(c) if !c.is_control() => {
                return self.send(c.encode_utf8(&mut [0; 4]).as_bytes())
            }
            KeyCode::F(n @ 1..=12) => {
                Key::try_from(Key::F1 as i32 + i32::from(n) - 1).unwrap_or(Key::Unidentified)
            }
            KeyCode::BackTab => return self.send(b"\x1b[Z"),
            KeyCode::Enter => Key::Enter,
            KeyCode::Tab => Key::Tab,
            KeyCode::Backspace => Key::Backspace,
            KeyCode::Esc => Key::Escape,
            KeyCode::Up => Key::ArrowUp,
            KeyCode::Down => Key::ArrowDown,
            KeyCode::Left => Key::ArrowLeft,
            KeyCode::Right => Key::ArrowRight,
            KeyCode::Home => Key::Home,
            KeyCode::End => Key::End,
            KeyCode::Delete => Key::Delete,
            KeyCode::PageUp => Key::PageUp,
            KeyCode::PageDown => Key::PageDown,
            _ => return,
        };
        let Ok(mut event) = Event::new() else { return };
        event.set_action(Action::Press).set_key(key);
        let mut mods = ghostty_vt::key::Mods::empty();
        mods.set(
            ghostty_vt::key::Mods::SHIFT,
            k.modifiers.contains(KeyModifiers::SHIFT),
        );
        mods.set(
            ghostty_vt::key::Mods::CTRL,
            k.modifiers.contains(KeyModifiers::CONTROL),
        );
        mods.set(
            ghostty_vt::key::Mods::ALT,
            k.modifiers.contains(KeyModifiers::ALT),
        );
        event.set_mods(mods);
        let mut bytes = Vec::new();
        if self
            .encoder
            .set_options_from_terminal(&self.screen.vt)
            .encode_to_vec(&event, &mut bytes)
            .is_ok()
        {
            self.send(&bytes)
        }
    }
}

impl Output {
    pub fn start(&mut self, sandbox: &Sandbox) -> io::Result<()> {
        self.launch(sandbox, None)
    }
    pub fn run_tests(&mut self, sandbox: &Sandbox, command: &str) -> io::Result<()> {
        self.launch(sandbox, Some(command))
    }
    fn launch(&mut self, sandbox: &Sandbox, command: Option<&str>) -> io::Result<()> {
        if self.tabs.len() >= 8 {
            return Err(io::Error::other("close a shell first (8 open)"));
        }
        let (master, slave) = pair()?;
        resize(&master, 80, 8)?;
        let screen = Screen::new().map_err(io::Error::other)?;
        let encoder = Encoder::new().map_err(io::Error::other)?;
        let child = Process::Tool(PtyChild::start(sandbox, slave, command)?);
        self.tabs.push(Tab {
            master,
            child,
            changed: true,
            screen,
            encoder,
            done: false,
            tests: command.is_some(),
            result: None,
            pending: Vec::new(),
            label: if sandbox.is_enforced() {
                "Landlock"
            } else {
                "HOST"
            },
        });
        self.index = self.tabs.len();
        self.open = true;
        Ok(())
    }
    pub fn live(&self) -> bool {
        self.tabs.iter().any(|tab| !tab.done)
    }
    pub fn pump(&mut self) {
        for tab in self.tabs.iter_mut().filter(|t| !t.done) {
            tab.done = tab.pump().unwrap_or(true);
        }
    }
    pub fn cycle(&mut self) {
        self.index = (self.index + 1) % (self.tabs.len() + 1);
    }
    pub fn close(&mut self) {
        if self.index > 0 {
            self.tabs.remove(self.index - 1);
            self.index -= 1;
        }
    }
    pub(in crate::tui) fn active(&mut self) -> Option<&mut Tab> {
        self.tabs.get_mut(self.index.checked_sub(1)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn shells_are_independent_and_multiline_paste_cannot_submit() {
        let dir = tempfile::tempdir().unwrap();
        let mut sandbox = Sandbox::host(vec![]);
        sandbox.set_cwd(Some(dir.path().into()));
        let mut output = Output::default();
        for name in ["first", "second"] {
            output.start(&sandbox).unwrap();
            let tab = output.active().unwrap();
            tab.paste("echo unwanted > pasted\n");
            assert!(tab.pending.is_empty());
            tab.paste(&format!("echo $$ > {name}"));
            tab.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        }
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                output.pump();
                if [&first, &second]
                    .iter()
                    .all(|p| p.metadata().is_ok_and(|m| m.len() > 0))
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_ne!(
            std::fs::read(first).unwrap(),
            std::fs::read(second).unwrap()
        );
        output.cycle();
        assert!(output.active().is_none());
        output.cycle();
        output.close();
        output.cycle();
        output.close();
        assert!(!output.live());
    }
}
