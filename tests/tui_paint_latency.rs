//! Terminal OSC 11 probe latency guardrails (MOON-349).
//!
//! Ensures terminal background detection stays bounded on unresponsive or trickling terminals.

#![cfg(feature = "tui")]

use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use bee::viz::background::{read_osc11_reply, Background, OSC11_PROBE_TIMEOUT};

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
