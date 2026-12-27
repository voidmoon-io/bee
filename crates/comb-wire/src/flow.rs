//! Telling which captured frame answers which sent frame (MOON-412).
//!
//! A target answers a frame in one of two ways: with a reply in the same conversation (an echo
//! reply, a SYN-ACK or RST, an ARP reply), or with an ICMP error that quotes the frame. Both are
//! read from dissected packets here, so nothing in this module touches a socket.
//!
//! Matching is by what a stack itself uses: addresses, and ports or echo identifiers where both
//! frames have them. It does not check sequence numbers or checksums, because a fuzzed frame
//! lies about those on purpose and the answer to it is still an answer.

use serde::{Deserialize, Serialize};

use crate::tree::{Layer, Packet};

/// How a captured frame relates to a sent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// A frame in the same conversation, coming back.
    Reply,
    /// An ICMP or ICMPv6 error that quotes the sent frame.
    Error,
}

/// The type-specific layers of ICMP and ICMPv6 errors. The packet they quote follows them.
const ERROR_LAYERS: &[&str] = &[
    "icmp_unreach",
    "icmp_error",
    "icmp_source_quench",
    "icmp_redirect",
    "icmp_param",
    "icmpv6_error",
    "icmpv6_too_big",
    "icmpv6_param",
];

fn uint(layer: &Layer, name: &str) -> Option<u64> {
    layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_uint())
}

fn bytes<'a>(layer: &'a Layer, name: &str) -> Option<&'a [u8]> {
    layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_bytes())
}

fn layer<'a>(layers: &'a [Layer], kind: &str) -> Option<&'a Layer> {
    layers.iter().find(|l| l.kind == kind)
}

#[derive(Debug, PartialEq, Eq)]
enum Transport {
    Echo { request: bool, id: u64, seq: u64 },
    Udp { src: u64, dst: u64 },
    Tcp { src: u64, dst: u64 },
}

/// IPv6 `next_header` values that name another extension header rather than an upper protocol.
const IPV6_EXT_NEXT_HEADERS: &[u64] = &[0, 43, 44, 60];

/// One datagram's place in a conversation.
struct Flow<'a> {
    src: &'a [u8],
    dst: &'a [u8],
    /// Upper-layer protocol number (IPv4 `proto` or the final IPv6 `next_header`), when known.
    proto: Option<u64>,
    /// `None` when the transport header is missing, cut short, or one this module does not match
    /// on.
    transport: Option<Transport>,
}

/// The flow of the first IP datagram in `layers`.
fn flow(layers: &[Layer]) -> Option<Flow<'_>> {
    let at = layers
        .iter()
        .position(|l| l.kind == "ipv4" || l.kind == "ipv6")?;
    let ip = &layers[at];
    let (src, dst) = (bytes(ip, "src")?, bytes(ip, "dst")?);
    let mut proto = if ip.kind == "ipv4" {
        uint(ip, "proto")
    } else {
        uint(ip, "next_header")
    };
    let mut echo_request = None;
    let mut transport = None;
    for l in &layers[at + 1..] {
        match l.kind.as_str() {
            // A tunnelled or quoted datagram is another flow.
            "ipv4" | "ipv6" => break,
            "ipv6_hop" | "ipv6_route" | "ipv6_frag" | "ipv6_dst" => {
                if let Some(nh) = uint(l, "next_header") {
                    proto = Some(nh);
                }
            }
            "icmp" => echo_request = uint(l, "type").map(|t| t == 8),
            "icmpv6" => echo_request = uint(l, "type").map(|t| t == 128),
            "icmp_echo" | "icmpv6_echo" => {
                if let (Some(request), Some(id), Some(seq)) =
                    (echo_request, uint(l, "id"), uint(l, "seq"))
                {
                    transport = Some(Transport::Echo { request, id, seq });
                }
                break;
            }
            "udp" | "tcp" => {
                if let (Some(src), Some(dst)) = (uint(l, "src_port"), uint(l, "dst_port")) {
                    transport = Some(if l.kind == "udp" {
                        Transport::Udp { src, dst }
                    } else {
                        Transport::Tcp { src, dst }
                    });
                }
                break;
            }
            _ => {}
        }
    }
    if ip.kind == "ipv6" && proto.is_some_and(|p| IPV6_EXT_NEXT_HEADERS.contains(&p)) {
        proto = None;
    }
    Some(Flow {
        src,
        dst,
        proto,
        transport,
    })
}

/// Whether `back` is the other direction of `out`.
fn reverses(out: &Transport, back: &Transport) -> bool {
    match (out, back) {
        (
            Transport::Echo {
                request: true,
                id,
                seq,
            },
            Transport::Echo {
                request: false,
                id: back_id,
                seq: back_seq,
            },
        ) => id == back_id && seq == back_seq,
        (
            Transport::Udp { src, dst },
            Transport::Udp {
                src: back_src,
                dst: back_dst,
            },
        )
        | (
            Transport::Tcp { src, dst },
            Transport::Tcp {
                src: back_src,
                dst: back_dst,
            },
        ) => src == back_dst && dst == back_src,
        _ => false,
    }
}

/// How `got` answers `sent`, if it does.
pub fn answers(sent: &Packet, got: &Packet) -> Option<Answer> {
    if let (Some(asked), Some(told)) = (layer(&sent.layers, "arp"), layer(&got.layers, "arp")) {
        let matched = uint(asked, "oper") == Some(1)
            && uint(told, "oper") == Some(2)
            && bytes(asked, "tpa").is_some()
            && bytes(asked, "tpa") == bytes(told, "spa")
            && bytes(asked, "spa") == bytes(told, "tpa");
        return matched.then_some(Answer::Reply);
    }
    if let (Some(asked), Some(told)) = (layer(&sent.layers, "ndp_ns"), layer(&got.layers, "ndp_na"))
    {
        let matched =
            bytes(asked, "target").is_some() && bytes(asked, "target") == bytes(told, "target");
        return matched.then_some(Answer::Reply);
    }
    let out = flow(&sent.layers)?;
    if let Some(at) = got
        .layers
        .iter()
        .position(|l| ERROR_LAYERS.contains(&l.kind.as_str()))
    {
        // The quote is the sent datagram as the target saw it, usually cut short, so a transport
        // header counts only when the quote still has one. The upper protocol (IPv4 `proto` or
        // the final IPv6 `next_header`) still distinguishes e.g. a truncated UDP quote from a
        // sent TCP segment between the same hosts.
        let quoted = flow(&got.layers[at + 1..])?;
        let same = quoted.src == out.src
            && quoted.dst == out.dst
            && match (quoted.proto, out.proto) {
                (Some(qp), Some(op)) => qp == op,
                _ => true,
            }
            && match (&quoted.transport, &out.transport) {
                (Some(q), Some(o)) => q == o,
                _ => true,
            };
        return same.then_some(Answer::Error);
    }
    let back = flow(&got.layers)?;
    let reversed = back.src == out.dst
        && back.dst == out.src
        && matches!((&out.transport, &back.transport), (Some(o), Some(b)) if reverses(o, b));
    reversed.then_some(Answer::Reply)
}

/// A short, normalized name for what a frame is, for grouping answers: `arp:2`, `icmp:3/3`,
/// `icmpv6:129/0`, `tcp:SA`, `udp`, or the kind of its last layer.
pub fn signature(pkt: &Packet) -> String {
    for l in &pkt.layers {
        match l.kind.as_str() {
            "arp" => return format!("arp:{}", uint(l, "oper").unwrap_or(0)),
            "icmp" | "icmpv6" => {
                return format!(
                    "{}:{}/{}",
                    l.kind,
                    uint(l, "type").unwrap_or(0),
                    uint(l, "code").unwrap_or(0)
                )
            }
            "udp" => return "udp".into(),
            "tcp" => {
                let flags: String = [
                    ("syn", 'S'),
                    ("fin", 'F'),
                    ("rst", 'R'),
                    ("psh", 'P'),
                    ("ack", 'A'),
                    ("urg", 'U'),
                ]
                .iter()
                .filter(|(name, _)| uint(l, name) == Some(1))
                .map(|(_, letter)| *letter)
                .collect();
                return format!("tcp:{flags}");
            }
            _ => {}
        }
    }
    pkt.layers
        .last()
        .map_or_else(|| "empty".into(), |l| l.kind.clone())
}
