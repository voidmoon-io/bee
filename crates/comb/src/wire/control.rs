//! Messages between a harness and its wire worker. They travel in the same frames as the proxy
//! worker's ([`crate::control`]): a JSON message followed by binary segments, here the frames.
//!
//! The worker reads and writes them with the blocking functions here, because it must stay a
//! single thread: a capability is dropped per thread, and an async runtime reads stdin on a
//! thread of its own.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::control::{check_segments, CodecError, EnvelopeIn, EnvelopeOut, MAX_JSON};

/// Bumped on any change to the messages. A harness refuses a worker that reports another.
pub const PROTOCOL_VERSION: u32 = 1;

/// Most frames one exchange may send.
pub const MAX_SEND: usize = 1024;
/// Largest frame accepted for sending or kept from a capture.
pub const MAX_FRAME: usize = 256 * 1024;
/// Most bytes one exchange may send, over all its frames.
pub const MAX_SEND_BYTES: usize = 16 * 1024 * 1024;
/// Longest wait after the last send, and longest total of the delays before sends.
pub const MAX_WAIT_MS: u32 = 10_000;
/// Most frames one exchange returns. Later ones are counted in `dropped`.
pub const MAX_CAPTURED: usize = 4096;
/// Most captured bytes one exchange returns.
pub const MAX_CAPTURED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ToWire {
    /// First message. The worker is confined before it reads this, from what its command line
    /// says, so the message only has to name the session.
    #[serde(rename = "init")]
    Init { session_id: String },
    /// Send the frames in the segments, in order, and capture everything that arrives until
    /// `window_ms` after the last send. Frame `i` is due the sum of `delays_us[..=i]` after the
    /// exchange begins, so a late send does not push the ones after it back.
    #[serde(rename = "exchange")]
    Exchange {
        req_id: u64,
        delays_us: Vec<u32>,
        window_ms: u32,
    },
    #[serde(rename = "shutdown")]
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum FromWire {
    /// Sent once the worker is confined and its socket is open.
    #[serde(rename = "hello")]
    Hello {
        version: u32,
        /// Every interface the worker can see.
        interfaces: Vec<String>,
    },
    /// The result of an exchange. Segment `i` is the bytes of `received[i]`.
    #[serde(rename = "exchanged")]
    Exchanged {
        req_id: u64,
        sent: Vec<Sent>,
        received: Vec<Received>,
        /// Frames that arrived but were left out because a limit was reached.
        dropped: u32,
    },
    #[serde(rename = "error")]
    Error {
        req_id: Option<u64>,
        message: String,
    },
}

/// One frame the worker tried to send. Times are microseconds since the exchange began.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub at_us: u64,
    /// Why the kernel refused the frame, if it did. The frames after it are still sent.
    pub error: Option<String>,
}

/// One frame captured from the lab interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Received {
    pub at_us: u64,
    /// The frame's length on the wire. More than the segment's when the frame was cut short.
    pub wire_len: u32,
}

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// The next frame from a blocking reader, or `None` at a clean end of stream between frames. The
/// segment limits are checked before any segment is allocated.
pub(super) fn read_frame<T: DeserializeOwned>(
    from: &mut impl Read,
    max_segments: usize,
    max_total: usize,
) -> io::Result<Option<(T, Vec<Vec<u8>>)>> {
    // Only an end before the first byte is clean. One inside the length is a cut-off frame.
    let mut len = [0u8; 4];
    loop {
        match from.read(&mut len[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    from.read_exact(&mut len[1..])?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(invalid(CodecError::EmptyFrame));
    }
    if len > MAX_JSON {
        return Err(invalid(CodecError::JsonTooLarge(len)));
    }
    let mut json = vec![0u8; len];
    from.read_exact(&mut json)?;
    let env: EnvelopeIn<T> = serde_json::from_slice(&json).map_err(invalid)?;
    check_segments(
        &env.segments,
        MAX_FRAME as u64,
        max_segments,
        max_total as u64,
    )
    .map_err(invalid)?;
    let mut segments = Vec::with_capacity(env.segments.len());
    for &n in &env.segments {
        let mut buf = vec![0u8; n as usize];
        from.read_exact(&mut buf)?;
        segments.push(buf);
    }
    Ok(Some((env.msg, segments)))
}

/// Write one frame to a blocking writer and flush it.
pub(super) fn write_frame<T: Serialize>(
    to: &mut impl Write,
    msg: &T,
    segments: &[&[u8]],
) -> io::Result<()> {
    let env = EnvelopeOut {
        msg,
        segments: segments.iter().map(|s| s.len() as u64).collect(),
    };
    let json = serde_json::to_vec(&env).map_err(invalid)?;
    if json.len() > MAX_JSON {
        return Err(invalid(CodecError::JsonTooLarge(json.len())));
    }
    to.write_all(&(json.len() as u32).to_be_bytes())?;
    to.write_all(&json)?;
    for s in segments {
        to.write_all(s)?;
    }
    to.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_frames_round_trip_and_keep_their_limits() {
        let msg = ToWire::Exchange {
            req_id: 1,
            delays_us: vec![0, 0],
            window_ms: 5,
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &msg, &[b"ab", b"cde"]).unwrap();
        let (got, segments) = read_frame::<ToWire>(&mut wire.as_slice(), 2, 5)
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
        assert_eq!(segments, [b"ab".to_vec(), b"cde".to_vec()]);
        // One segment too many, then one byte too many.
        assert!(read_frame::<ToWire>(&mut wire.as_slice(), 1, 5).is_err());
        assert!(read_frame::<ToWire>(&mut wire.as_slice(), 2, 4).is_err());
        // An end between frames is clean. An end inside one is not.
        assert!(read_frame::<ToWire>(&mut [].as_slice(), 2, 5)
            .unwrap()
            .is_none());
        assert!(read_frame::<ToWire>(&mut &wire[..wire.len() - 1], 2, 5).is_err());
        assert!(read_frame::<ToWire>(&mut &wire[..2], 2, 5).is_err());
    }

    #[test]
    fn messages_round_trip_by_name() {
        let m = ToWire::Exchange {
            req_id: 7,
            delays_us: vec![0, 250],
            window_ms: 100,
        };
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(
            json,
            r#"{"type":"exchange","req_id":7,"delays_us":[0,250],"window_ms":100}"#
        );
        assert_eq!(serde_json::from_str::<ToWire>(&json).unwrap(), m);
        let m = FromWire::Exchanged {
            req_id: 7,
            sent: vec![Sent {
                at_us: 3,
                error: Some("too long".into()),
            }],
            received: vec![Received {
                at_us: 40,
                wire_len: 60,
            }],
            dropped: 0,
        };
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<FromWire>(&json).unwrap(), m);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let json = r#"{"type":"exchange","req_id":1,"delays_us":[],"window_ms":1,"iface":"eth0"}"#;
        assert!(serde_json::from_str::<ToWire>(json).is_err());
    }
}
