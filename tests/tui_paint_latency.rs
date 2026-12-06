//! Red-first TUI paint-latency and terminal-probe guardrails (MOON-349).
//!
//! Ensures the TUI's first-frame paint and frame ticks never block on slow/hanging providers,
//! credit fetches, or unresponsive terminals.

#![cfg(feature = "tui")]

use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use bee::provider::{Conversation, EventStream, Model, ModelError, ToolSchema, Turn};
use bee::tui::app::{update, App};
use bee::tui::message::Message;
use bee::tui::view::view;
use bee::viz::background::{read_osc11_reply, Background, OSC11_PROBE_TIMEOUT};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

/// A deliberately hanging model whose network calls never resolve — proves first paint and
/// frame rendering never await the provider.
struct HangingModel;

#[async_trait::async_trait]
impl Model for HangingModel {
    fn id(&self) -> &str {
        "hanging/never-replies"
    }

    async fn complete(&self, _: &Conversation, _: &[ToolSchema]) -> Result<Turn, ModelError> {
        std::future::pending().await
    }

    async fn stream(&self, _: &Conversation, _: &[ToolSchema]) -> Result<EventStream, ModelError> {
        std::future::pending().await
    }
}

#[test]
fn first_frame_renders_immediately_without_awaiting_hanging_provider() {
    let model = HangingModel;
    let start = Instant::now();

    let mut terminal = Terminal::new(TestBackend::new(120, 40)).expect("test backend");
    let mut app = App::new(120, 40).with_model(model.id().to_string());
    terminal.draw(|f| view(&mut app, f)).expect("first paint");

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "first frame took {elapsed:?}, exceeding 100ms paint-latency budget"
    );

    // Subsequent pure ticks/draws also stay strictly bounded and zero-I/O.
    let tick_start = Instant::now();
    for _ in 0..10 {
        app.tick_clock(Instant::now());
        update(&mut app, Message::Resize(120, 40));
        terminal.draw(|f| view(&mut app, f)).expect("frame tick");
    }
    let ticks_elapsed = tick_start.elapsed();
    assert!(
        ticks_elapsed < Duration::from_millis(100),
        "10 frame ticks took {ticks_elapsed:?}, exceeding 100ms budget"
    );
}

#[test]
fn osc11_probe_is_bounded_on_unresponsive_and_trickling_terminals() {
    use std::io::Write;

    assert!(
        OSC11_PROBE_TIMEOUT <= Duration::from_millis(250),
        "OSC 11 probe cap must stay <= 250ms"
    );

    // 1. Completely silent peer (unresponsive terminal): returns None within budget.
    let (rx, _tx) = std::io::pipe().expect("pipe");
    let budget = Duration::from_millis(80);
    let start = Instant::now();
    let res = read_osc11_reply(rx.as_raw_fd(), budget);
    let elapsed = start.elapsed();
    assert_eq!(res, None);
    assert!(
        elapsed < Duration::from_millis(250),
        "unresponsive probe took {elapsed:?} for an {budget:?} cap"
    );

    // 2. Trickling garbage stream (1 byte every 35ms): total probe still terminates at budget
    // rather than resetting a per-byte timeout for 64 bytes.
    let (rx, mut tx) = std::io::pipe().expect("pipe");
    let trickle = std::thread::spawn(move || {
        for _ in 0..20 {
            if tx.write_all(b"x").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(35));
        }
    });
    let start = Instant::now();
    let res = read_osc11_reply(rx.as_raw_fd(), budget);
    let elapsed = start.elapsed();
    drop(rx);
    let _ = trickle.join();
    assert_eq!(res, None);
    assert!(
        elapsed < Duration::from_millis(250),
        "trickling probe bypassed total deadline and took {elapsed:?}"
    );

    // 3. Valid dark-background OSC 11 reply returns immediately.
    let (rx, mut tx) = std::io::pipe().expect("pipe");
    tx.write_all(b"\x1b]11;rgb:1e1e/1e1e/2e2e\x07").unwrap();
    let start = Instant::now();
    let res = read_osc11_reply(rx.as_raw_fd(), OSC11_PROBE_TIMEOUT);
    assert_eq!(res, Some(Background::Dark));
    assert!(start.elapsed() < Duration::from_millis(50));
}
