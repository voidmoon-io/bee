//! Messages between a harness and its wire worker. They travel in the same frames as the proxy
//! worker's ([`crate::control`]): a JSON message followed by binary segments, here the frames.

use serde::{Deserialize, Serialize};

/// Bumped on any change to the messages. A harness refuses a worker that reports another.
pub const PROTOCOL_VERSION: u32 = 1;

/// Most frames one exchange may send.
pub const MAX_SEND: usize = 1024;
/// Largest frame accepted for sending or kept from a capture.
pub const MAX_FRAME: usize = 256 * 1024;
/// Longest wait after the last send, and longest total of the delays before sends.
pub const MAX_WAIT_MS: u32 = 10_000;
/// Most frames one exchange returns. Later ones are counted in `dropped`.
pub const MAX_CAPTURED: usize = 4096;
/// Most captured bytes one exchange returns.
pub const MAX_CAPTURED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ToWire {
    /// First message. The worker checks that it is in the namespace with this inode and opens
    /// its socket on `iface`.
    #[serde(rename = "init")]
    Init {
        session_id: String,
        netns_ino: u64,
        iface: String,
    },
    /// Send the frames in the segments, in order, waiting `delays_us[i]` before frame `i`, and
    /// capture everything that arrives until `window_ms` after the last send.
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

#[cfg(test)]
mod tests {
    use super::*;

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
