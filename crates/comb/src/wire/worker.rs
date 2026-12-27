//! `comb wire-worker`: the one process that holds a raw socket.
//!
//! Its parent moves it into the lab's namespaces before it starts. Before it reads anything from
//! its parent it closes every descriptor it inherited, checks that it is in the namespace its
//! command line names, gives up every capability except `CAP_NET_RAW`, and opens its socket on
//! the lab interface. If any of that fails it exits: there is no mode in which it runs in the
//! host's network.
//!
//! It is one thread from start to finish and uses no async runtime. The kernel keeps
//! capabilities per thread, so a second thread started before the drop would keep them all.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use super::control::{
    read_frame, write_frame, FromWire, Received, Sent, ToWire, MAX_CAPTURED, MAX_CAPTURED_BYTES,
    MAX_FRAME, MAX_SEND, MAX_SEND_BYTES, MAX_WAIT_MS, PROTOCOL_VERSION,
};
use super::packet::PacketSocket;
use super::sys;

/// Longest the worker spends discarding stale frames before an exchange.
const DRAIN: Duration = Duration::from_millis(50);

/// `comb wire-worker --session <id> --netns-ino <inode> --iface <name>`.
pub fn run(session: &str, netns_ino: u64, iface: &str) -> ExitCode {
    run_with_hook(session, netns_ino, iface, || Ok(()))
}

/// Like [`run`], running `post_confine` right after `confine()` opens the packet socket and drops
/// capabilities, and strictly before `serve()` reads its first request from the harness.
///
/// Used by `bee wire-worker` to install a no-filesystem Landlock ruleset and the Wire seccomp
/// profile last (ADR 0005 Decision 2 #4–#5).
pub fn run_with_hook(
    session: &str,
    netns_ino: u64,
    iface: &str,
    post_confine: impl FnOnce() -> Result<(), String>,
) -> ExitCode {
    // First, before anything else opens a descriptor of its own.
    if let Err(e) = sys::close_inherited() {
        eprintln!("wire worker: close inherited descriptors: {e}");
        return ExitCode::from(1);
    }
    let stdout = io::stdout();
    // The harness reads this pipe. When it goes away the pipe breaks, whatever stdin holds.
    let harness = stdout.as_fd();
    let mut ctl_out = stdout.lock();
    // Confined before a byte from the harness is read.
    let (socket, interfaces) = match confine(netns_ino, iface).and_then(|ready| {
        post_confine()?;
        Ok(ready)
    }) {
        Ok(ready) => ready,
        Err(message) => {
            eprintln!("wire worker: {message}");
            let refusal = FromWire::Error {
                req_id: None,
                message,
            };
            let _ = write_frame(&mut ctl_out, &refusal, &[]);
            return ExitCode::from(1);
        }
    };
    let served = serve(
        &mut io::stdin().lock(),
        &mut ctl_out,
        harness,
        session,
        &socket,
        interfaces,
    );
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wire worker: {e}");
            ExitCode::from(1)
        }
    }
}

/// A request and the frames that came with it.
type Request = (ToWire, Vec<Vec<u8>>);

fn next(ctl_in: &mut impl Read) -> Result<Option<Request>, String> {
    read_frame(ctl_in, MAX_SEND, MAX_SEND_BYTES).map_err(|e| e.to_string())
}

fn serve(
    ctl_in: &mut impl Read,
    ctl_out: &mut impl Write,
    harness: BorrowedFd<'_>,
    session: &str,
    socket: &PacketSocket,
    interfaces: Vec<String>,
) -> Result<(), String> {
    // Init carries no frames, so none are read.
    let init = read_frame::<ToWire>(ctl_in, 0, 0).map_err(|e| e.to_string())?;
    let Some((ToWire::Init { session_id }, _)) = init else {
        return Err("the first message was not init".into());
    };
    if session_id != session {
        return Err("init names another session".into());
    }
    let hello = FromWire::Hello {
        version: PROTOCOL_VERSION,
        interfaces,
    };
    write_frame(ctl_out, &hello, &[]).map_err(|e| e.to_string())?;
    loop {
        match next(ctl_in)? {
            None => return Ok(()),
            Some((ToWire::Shutdown, segments)) if segments.is_empty() => return Ok(()),
            Some((ToWire::Shutdown, _)) => return Err("shutdown carried frames".into()),
            Some((ToWire::Init { .. }, _)) => return Err("a second init".into()),
            Some((
                ToWire::Exchange {
                    req_id,
                    delays_us,
                    window_ms,
                },
                frames,
            )) => {
                let written = match exchange(socket, harness, &delays_us, window_ms, &frames) {
                    Ok(done) => {
                        let reply = FromWire::Exchanged {
                            req_id,
                            sent: done.sent,
                            received: done.received,
                            dropped: done.dropped,
                        };
                        let frames: Vec<&[u8]> = done.frames.iter().map(Vec::as_slice).collect();
                        write_frame(ctl_out, &reply, &frames)
                    }
                    Err(Failed::Refused(message)) => {
                        let reply = FromWire::Error {
                            req_id: Some(req_id),
                            message,
                        };
                        write_frame(ctl_out, &reply, &[])
                    }
                    // The socket or the harness is gone, so there is nothing left to serve.
                    Err(Failed::Broken(message)) => return Err(message),
                };
                written.map_err(|e| e.to_string())?;
            }
        }
    }
}

/// Why an exchange produced no result.
enum Failed {
    /// The request was not acceptable. Nothing was sent, and the worker carries on.
    Refused(String),
    /// The worker cannot go on.
    Broken(String),
}

/// The startup checks, in the order ADR 0005 gives them. Returns the socket and what the worker
/// can see.
fn confine(netns_ino: u64, iface: &str) -> Result<(PacketSocket, Vec<String>), String> {
    let here = sys::netns_ino().map_err(|e| format!("read the network namespace: {e}"))?;
    if here != netns_ino {
        return Err(format!(
            "the worker is in network namespace {here}, not the lab's ({netns_ino})"
        ));
    }
    sys::keep_only_capability(Some(sys::CAP_NET_RAW)).map_err(|e| {
        format!(
            "drop capabilities: {e} (the worker must start as root of the lab's user namespace)"
        )
    })?;
    let socket = PacketSocket::open_by_name(iface)
        .map_err(|e| format!("open a packet socket on {iface}: {e}"))?;
    sys::hide_from_peers().map_err(|e| format!("close off from other processes: {e}"))?;
    let interfaces = sys::interfaces().map_err(|e| format!("list interfaces: {e}"))?;
    Ok((socket, interfaces))
}

struct Exchanged {
    sent: Vec<Sent>,
    received: Vec<Received>,
    frames: Vec<Vec<u8>>,
    dropped: u32,
}

impl Exchanged {
    /// Capture until `deadline`, leaving out the frames this worker sent.
    fn capture(
        &mut self,
        socket: &PacketSocket,
        harness: BorrowedFd<'_>,
        buf: &mut [u8],
        start: Instant,
        deadline: Instant,
        bytes: &mut usize,
    ) -> Result<(), Failed> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            let Some(got) = socket.recv(buf, left, harness).map_err(broken)? else {
                continue;
            };
            if got.outgoing {
                continue;
            }
            if self.frames.len() >= MAX_CAPTURED || *bytes + got.len > MAX_CAPTURED_BYTES {
                self.dropped = self.dropped.saturating_add(1);
                continue;
            }
            *bytes += got.len;
            self.received.push(Received {
                at_us: start.elapsed().as_micros() as u64,
                wire_len: got.wire_len as u32,
            });
            self.frames.push(buf[..got.len].to_vec());
        }
    }
}

fn broken(e: io::Error) -> Failed {
    Failed::Broken(format!("capture: {e}"))
}

fn exchange(
    socket: &PacketSocket,
    harness: BorrowedFd<'_>,
    delays_us: &[u32],
    window_ms: u32,
    frames: &[Vec<u8>],
) -> Result<Exchanged, Failed> {
    if frames.len() != delays_us.len() {
        return Err(Failed::Refused(format!(
            "{} frames but {} delays",
            frames.len(),
            delays_us.len()
        )));
    }
    if frames.len() > MAX_SEND {
        return Err(Failed::Refused(format!(
            "{} frames; the limit is {MAX_SEND}",
            frames.len()
        )));
    }
    let delay_us: u64 = delays_us.iter().map(|d| u64::from(*d)).sum();
    if window_ms > MAX_WAIT_MS || delay_us > u64::from(MAX_WAIT_MS) * 1000 {
        return Err(Failed::Refused(format!(
            "the delays and the window may each be at most {MAX_WAIT_MS} ms"
        )));
    }
    let mut buf = vec![0u8; MAX_FRAME];
    // What arrived since the last exchange belongs to no exchange. A target that never stops
    // talking would keep this going for ever, so it gives up after a while and the exchange
    // starts with whatever is still queued.
    let patience = Instant::now() + DRAIN;
    while Instant::now() < patience
        && socket
            .recv(&mut buf, Duration::ZERO, harness)
            .map_err(broken)?
            .is_some()
    {}
    let mut out = Exchanged {
        sent: Vec::with_capacity(frames.len()),
        received: Vec::new(),
        frames: Vec::new(),
        dropped: 0,
    };
    let mut bytes = 0;
    let start = Instant::now();
    let mut due = start;
    // Frame `i` is due the sum of the first `i + 1` delays after the start, so a late send does
    // not push the ones after it back.
    for (frame, delay) in frames.iter().zip(delays_us) {
        due += Duration::from_micros(u64::from(*delay));
        out.capture(socket, harness, &mut buf, start, due, &mut bytes)?;
        let error = socket.send(frame).err().map(|e| e.to_string());
        out.sent.push(Sent {
            at_us: start.elapsed().as_micros() as u64,
            error,
        });
    }
    let end = Instant::now() + Duration::from_millis(u64::from(window_ms));
    out.capture(socket, harness, &mut buf, start, end, &mut bytes)?;
    Ok(out)
}
