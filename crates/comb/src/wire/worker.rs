//! `comb wire-worker`: the one process that holds a raw socket.
//!
//! Its parent moves it into the lab's namespaces before it starts. Before it answers anything it
//! closes every descriptor it inherited, checks that it is in the namespace the harness names,
//! gives up every capability except `CAP_NET_RAW`, and opens its socket on the lab interface. If
//! any of that fails it exits: there is no mode in which it runs in the host's network.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};

use super::control::{
    FromWire, Received, Sent, ToWire, MAX_CAPTURED, MAX_CAPTURED_BYTES, MAX_FRAME, MAX_SEND,
    MAX_WAIT_MS, PROTOCOL_VERSION,
};
use super::packet::PacketSocket;
use super::sys;
use crate::control::{FrameReader, FrameWriter};

/// `comb wire-worker --session <id>`.
pub fn run(session: &str) -> ExitCode {
    // First, before a runtime or anything else opens a descriptor of its own.
    if let Err(e) = sys::close_inherited() {
        eprintln!("wire worker: close inherited descriptors: {e}");
        return ExitCode::from(1);
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("wire worker: runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(serve(tokio::io::stdin(), tokio::io::stdout(), session)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wire worker: {e}");
            ExitCode::from(1)
        }
    }
}

async fn serve<R, W>(ctl_in: R, ctl_out: W, session: &str) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = FrameReader::new(ctl_in, MAX_FRAME as u64);
    let mut writer = FrameWriter::new(ctl_out);
    let init = reader.read::<ToWire>().await.map_err(|e| e.to_string())?;
    let Some((
        ToWire::Init {
            session_id,
            netns_ino,
            iface,
        },
        _,
    )) = init
    else {
        return Err("the first message was not init".into());
    };
    if session_id != session {
        return Err("init names another session".into());
    }
    let (socket, interfaces) = match confine(netns_ino, &iface) {
        Ok(ready) => ready,
        Err(message) => {
            let refusal = FromWire::Error {
                req_id: None,
                message: message.clone(),
            };
            let _ = writer.write(&refusal, &[]).await;
            return Err(message);
        }
    };
    let hello = FromWire::Hello {
        version: PROTOCOL_VERSION,
        interfaces,
    };
    writer.write(&hello, &[]).await.map_err(|e| e.to_string())?;
    loop {
        match reader.read::<ToWire>().await.map_err(|e| e.to_string())? {
            None | Some((ToWire::Shutdown, _)) => return Ok(()),
            Some((ToWire::Init { .. }, _)) => return Err("a second init".into()),
            Some((
                ToWire::Exchange {
                    req_id,
                    delays_us,
                    window_ms,
                },
                frames,
            )) => {
                let written = match exchange(&socket, &delays_us, window_ms, &frames) {
                    Ok(done) => {
                        let reply = FromWire::Exchanged {
                            req_id,
                            sent: done.sent,
                            received: done.received,
                            dropped: done.dropped,
                        };
                        let frames: Vec<&[u8]> = done.frames.iter().map(Vec::as_slice).collect();
                        writer.write(&reply, &frames).await
                    }
                    Err(message) => {
                        let reply = FromWire::Error {
                            req_id: Some(req_id),
                            message,
                        };
                        writer.write(&reply, &[]).await
                    }
                };
                written.map_err(|e| e.to_string())?;
            }
        }
    }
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
    sys::keep_only_capability(sys::CAP_NET_RAW).map_err(|e| {
        format!(
            "drop capabilities: {e} (the worker must start as root of the lab's user namespace)"
        )
    })?;
    let index = sys::if_index(iface).map_err(|e| format!("interface {iface}: {e}"))?;
    let socket = PacketSocket::open(index).map_err(|e| format!("open a packet socket: {e}"))?;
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
        buf: &mut [u8],
        start: Instant,
        deadline: Instant,
        bytes: &mut usize,
    ) -> Result<(), String> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            let Some(got) = socket
                .recv(buf, left)
                .map_err(|e| format!("capture: {e}"))?
            else {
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

fn exchange(
    socket: &PacketSocket,
    delays_us: &[u32],
    window_ms: u32,
    frames: &[Vec<u8>],
) -> Result<Exchanged, String> {
    if frames.len() != delays_us.len() {
        return Err(format!(
            "{} frames but {} delays",
            frames.len(),
            delays_us.len()
        ));
    }
    if frames.len() > MAX_SEND {
        return Err(format!("{} frames; the limit is {MAX_SEND}", frames.len()));
    }
    let delay_us: u64 = delays_us.iter().map(|d| u64::from(*d)).sum();
    if window_ms > MAX_WAIT_MS || delay_us > u64::from(MAX_WAIT_MS) * 1000 {
        return Err(format!(
            "the delays and the window may each be at most {MAX_WAIT_MS} ms"
        ));
    }
    let mut buf = vec![0u8; MAX_FRAME];
    // What arrived since the last exchange belongs to no exchange.
    while socket
        .recv(&mut buf, Duration::ZERO)
        .map_err(|e| format!("capture: {e}"))?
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
    for (frame, delay) in frames.iter().zip(delays_us) {
        due += Duration::from_micros(u64::from(*delay));
        out.capture(socket, &mut buf, start, due, &mut bytes)?;
        let error = socket.send(frame).err().map(|e| e.to_string());
        out.sent.push(Sent {
            at_us: start.elapsed().as_micros() as u64,
            error,
        });
    }
    let end = Instant::now() + Duration::from_millis(u64::from(window_ms));
    out.capture(socket, &mut buf, start, end, &mut bytes)?;
    Ok(out)
}
