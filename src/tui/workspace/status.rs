//! One-way, advisory status. No terminal text, prompts or decisions cross this channel.
use super::super::app::App;
use crate::wakeup::Wakeups;
use std::{
    io,
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    },
    sync::Arc,
};

pub(super) struct Monitor {
    socket: UnixDatagram,
    pub name: String,
    pub label: String,
    pub needs_input: bool,
}
impl Monitor {
    pub fn new() -> io::Result<Self> {
        let name = crate::session::history::generate_session_id("bee-status");
        let socket = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name)?)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            name,
            label: "starting".into(),
            needs_input: false,
        })
    }
    pub fn poll(&mut self) -> bool {
        let mut dirty = false;
        let mut buf = [0; 2];
        for _ in 0..32 {
            if !matches!(self.socket.recv(&mut buf), Ok(2)) {
                break;
            }
            let Some(state) = STATES.get(buf[0] as usize) else {
                continue;
            };
            self.needs_input = matches!(buf[0], 2 | 3 | 4 | 6);
            self.label = if buf[1] == 0 {
                state.to_string()
            } else {
                format!(
                    "{state} · {} wakeup{}",
                    buf[1],
                    if buf[1] == 1 { "" } else { "s" }
                )
            };
            dirty = true;
        }
        dirty
    }
}
const STATES: [&str; 7] = [
    "waiting",
    "running",
    "approval needed",
    "question",
    "blocked",
    "turn complete",
    "edit review",
];
pub(in crate::tui) struct Reporter {
    socket: UnixDatagram,
    wakeups: Option<Arc<Wakeups>>,
    last: Option<[u8; 2]>,
    pub(in crate::tui) blocked: bool,
}
impl Reporter {
    pub(in crate::tui) fn connect(wakeups: Option<Arc<Wakeups>>) -> Option<Self> {
        let name = std::env::var("BEE_PANE_STATUS").ok()?;
        let socket = UnixDatagram::unbound().ok()?;
        socket.set_nonblocking(true).ok()?;
        socket
            .connect_addr(&SocketAddr::from_abstract_name(name).ok()?)
            .ok()?;
        Some(Self {
            socket,
            wakeups,
            last: None,
            blocked: false,
        })
    }
    pub(in crate::tui) fn update(&mut self, app: &App) {
        let state = if app.consent.is_some() {
            2
        } else if app.question.is_some() {
            3
        } else if app.paused_breaker.is_some() {
            4
        } else if app.review.as_ref().is_some_and(|r| !r.session) {
            6
        } else if app.exchange_running {
            1
        } else if self.blocked {
            4
        } else if app.stats.exchanges > 0 {
            5
        } else {
            0
        };
        let count = self.wakeups.as_ref().map_or(0, |w| w.active_count() as u8);
        let data = [state, count];
        if self.last != Some(data) && self.socket.send(&data).is_ok() {
            self.last = Some(data)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_consent_and_completion_without_replaying_an_answer() {
        let mut monitor = Monitor::new().unwrap();
        let socket = UnixDatagram::unbound().unwrap();
        socket
            .connect_addr(&SocketAddr::from_abstract_name(&monitor.name).unwrap())
            .unwrap();
        let mut reporter = Reporter {
            socket,
            wakeups: None,
            last: None,
            blocked: false,
        };
        let mut app = App::new(80, 24);
        app.exchange_running = true;
        reporter.update(&app);
        assert!(monitor.poll());
        assert_eq!(monitor.label, "running");
        app.ask_consent(vec!["sensitive text".into()]);
        reporter.update(&app);
        assert!(monitor.poll());
        assert_eq!(monitor.label, "approval needed");
        assert!(app.take_consent_answer().is_none());
        app.close_consent();
        app.exchange_running = false;
        app.stats.exchanges = 1;
        reporter.update(&app);
        assert!(monitor.poll());
        assert_eq!(monitor.label, "turn complete");
        reporter.update(&app);
        assert!(!monitor.poll());
        let tmp = tempfile::tempdir().unwrap();
        let w = Wakeups::new(crate::wakeup::store::WakeupStore::new(
            &tmp.path().join("wakeups"),
            tmp.path(),
        ));
        w.attach("pane-test");
        let when = crate::wakeup::when::When {
            after: Some("1h".into()),
            ..Default::default()
        };
        w.create(&when, "private note", None, None).unwrap();
        reporter.wakeups = Some(w.clone());
        reporter.update(&app);
        assert!(monitor.poll());
        assert_eq!(monitor.label, "turn complete · 1 wakeup");
        w.cancel("w1").unwrap();
        reporter.blocked = true;
        reporter.update(&app);
        assert!(monitor.poll());
        assert_eq!(monitor.label, "blocked");
        assert!(monitor.needs_input);
    }
}
