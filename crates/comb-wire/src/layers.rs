//! Built-in layer descriptors (MOON-403, MOON-404, MOON-407). Each one is only data: dissect, build, schema
//! and round-trip tests all come from the shared engine.
//!
//! Dispatch tables name layers that are not built in yet (`ipv6`, `icmp`, `tcp`, `udp`, …). Until
//! they are registered, those payloads dissect as `raw`.

use crate::desc::{
    ChecksumAlgo, Dispatch, DispatchEntry, FieldDesc, FieldKind, LayerDesc, LenSpec, OptionFormat,
    Relation, Scope,
};
use crate::registry::Registry;

/// EtherType values Wire dispatches on.
pub mod ethertype {
    pub const IPV4: u64 = 0x0800;
    pub const ARP: u64 = 0x0806;
    /// 802.1Q customer tag (C-tag).
    pub const VLAN: u64 = 0x8100;
    pub const IPV6: u64 = 0x86dd;
    /// 802.1ad service tag (S-tag), the outer tag of QinQ.
    pub const QINQ: u64 = 0x88a8;
    /// Pre-standard QinQ outer tag, still seen in the wild.
    pub const QINQ_LEGACY: u64 = 0x9100;
}

/// IP protocol numbers Wire dispatches on.
pub mod ip_proto {
    pub const ICMP: u64 = 1;
    pub const IGMP: u64 = 2;
    pub const IPIP: u64 = 4;
    pub const TCP: u64 = 6;
    pub const UDP: u64 = 17;
    pub const IPV6: u64 = 41;
    pub const GRE: u64 = 47;
    pub const ICMPV6: u64 = 58;
    pub const SCTP: u64 = 132;
}

impl Registry {
    /// A registry with every built-in layer.
    pub fn standard() -> Self {
        let mut r = Registry::new();
        for desc in [ethernet(), dot1q(), arp(), ipv4(), udp(), tcp()] {
            r.register(desc).expect("built-in layers are valid");
        }
        r
    }
}

/// Ethernet II: destination, source, EtherType.
pub fn ethernet() -> LayerDesc {
    LayerDesc {
        name: "ethernet".into(),
        doc: "Ethernet II frame header (no preamble or FCS).".into(),
        fields: vec![
            bytes("dst", 6, "Destination MAC address."),
            bytes("src", 6, "Source MAC address."),
            uint(
                "ethertype",
                16,
                "Payload type; 0x0800 IPv4, 0x0806 ARP, 0x8100 VLAN tag.",
            ),
        ],
        next: Some(ethertype_dispatch()),
    }
}

/// An 802.1Q VLAN tag (or 802.1ad S-tag), as it follows an Ethernet header: the tag control
/// information and the inner EtherType. Stacked tags (QinQ) are consecutive `dot1q` layers.
pub fn dot1q() -> LayerDesc {
    LayerDesc {
        name: "dot1q".into(),
        doc: "802.1Q/802.1ad VLAN tag: priority, drop-eligible bit, VLAN ID, inner EtherType."
            .into(),
        fields: vec![
            uint("pcp", 3, "Priority code point."),
            uint("dei", 1, "Drop eligible indicator."),
            uint(
                "vid",
                12,
                "VLAN ID. 0 means priority-tagged only; 4095 is reserved.",
            ),
            uint("ethertype", 16, "Inner payload type."),
        ],
        next: Some(ethertype_dispatch()),
    }
}

/// ARP (RFC 826), with address lengths taken from `hlen` and `plen`, so lying lengths and
/// non-Ethernet/IPv4 address families parse too.
pub fn arp() -> LayerDesc {
    let addr = |name: &str, len_field: &str, doc: &str| FieldDesc {
        name: name.into(),
        kind: FieldKind::Bytes {
            len: LenSpec::FromField {
                field: len_field.into(),
                unit: 1,
                minus: 0,
            },
        },
        computed: None,
        doc: doc.into(),
    };
    LayerDesc {
        name: "arp".into(),
        doc: "Address Resolution Protocol.".into(),
        fields: vec![
            uint("htype", 16, "Hardware type; 1 is Ethernet."),
            uint("ptype", 16, "Protocol type (an EtherType); 0x0800 is IPv4."),
            uint(
                "hlen",
                8,
                "Hardware address length in bytes; sizes sha and tha.",
            ),
            uint(
                "plen",
                8,
                "Protocol address length in bytes; sizes spa and tpa.",
            ),
            uint("oper", 16, "Operation; 1 request, 2 reply."),
            addr("sha", "hlen", "Sender hardware address."),
            addr("spa", "plen", "Sender protocol address."),
            addr("tha", "hlen", "Target hardware address."),
            addr("tpa", "plen", "Target protocol address."),
        ],
        next: None,
    }
}

/// IPv4 (RFC 791), including options. `ihl`, `total_len` and `checksum` are computed and can be
/// pinned. A non-first fragment's payload stays `raw`.
pub fn ipv4() -> LayerDesc {
    LayerDesc {
        name: "ipv4".into(),
        doc: "IPv4 header with options.".into(),
        fields: vec![
            uint("version", 4, "IP version; 4."),
            computed(
                "ihl",
                4,
                Relation::Length {
                    scope: Scope::Layer,
                    unit: 4,
                    bias: 0,
                },
                "Header length in 32-bit words; sizes the options.",
            ),
            uint("dscp", 6, "Differentiated services code point."),
            uint("ecn", 2, "Explicit congestion notification."),
            computed(
                "total_len",
                16,
                Relation::Length {
                    scope: Scope::LayerAndPayload,
                    unit: 1,
                    bias: 0,
                },
                "Header plus payload length in bytes.",
            ),
            uint(
                "id",
                16,
                "Identification, shared by the fragments of one datagram.",
            ),
            uint(
                "reserved",
                1,
                "Reserved flag; must be zero (the 'evil bit').",
            ),
            uint("df", 1, "Don't fragment."),
            uint("mf", 1, "More fragments follow."),
            uint("frag_offset", 13, "Fragment offset in 8-byte units."),
            uint("ttl", 8, "Time to live."),
            uint("proto", 8, "Payload protocol; 1 ICMP, 6 TCP, 17 UDP."),
            computed(
                "checksum",
                16,
                Relation::Checksum {
                    algo: ChecksumAlgo::Internet,
                    scope: Scope::Layer,
                },
                "Header checksum.",
            ),
            bytes("src", 4, "Source address."),
            bytes("dst", 4, "Destination address."),
            FieldDesc {
                name: "options".into(),
                kind: FieldKind::Options {
                    len: LenSpec::FromField {
                        field: "ihl".into(),
                        unit: 4,
                        minus: 20,
                    },
                    format: OptionFormat {
                        single_byte: vec![0, 1],
                        end: Some(0),
                        len_includes_header: true,
                    },
                },
                computed: None,
                doc: "IP options: 0 end of list, 1 no-op, 7 record route, 68 timestamp, \
                      130 security, 131/137 source route, 148 router alert. The header must \
                      stay a multiple of 4 bytes, so pad the list or pin ihl."
                    .into(),
            },
        ],
        next: Some(Dispatch {
            field: "proto".into(),
            table: vec![
                entry(ip_proto::ICMP, "icmp"),
                entry(ip_proto::IGMP, "igmp"),
                entry(ip_proto::IPIP, "ipv4"),
                entry(ip_proto::TCP, "tcp"),
                entry(ip_proto::UDP, "udp"),
                entry(ip_proto::IPV6, "ipv6"),
                entry(ip_proto::GRE, "gre"),
                entry(ip_proto::SCTP, "sctp"),
            ],
            default: None,
            require_zero: vec!["frag_offset".into()],
        }),
    }
}

/// UDP (RFC 768). `len` and `checksum` are computed. The checksum covers the enclosing IP layer's
/// pseudo-header; over IPv4 a zero checksum means "none" and is not an anomaly.
pub fn udp() -> LayerDesc {
    LayerDesc {
        name: "udp".into(),
        doc: "UDP header.".into(),
        fields: vec![
            uint("src_port", 16, "Source port."),
            uint("dst_port", 16, "Destination port."),
            computed(
                "len",
                16,
                Relation::Length {
                    scope: Scope::LayerAndPayload,
                    unit: 1,
                    bias: 0,
                },
                "Header plus payload length in bytes.",
            ),
            computed(
                "checksum",
                16,
                Relation::Checksum {
                    algo: ChecksumAlgo::InternetPseudo {
                        proto: ip_proto::UDP as u8,
                        zero_means_unset: true,
                    },
                    scope: Scope::LayerAndPayload,
                },
                "Checksum over the IP pseudo-header, header and payload. Pin 0 to send none \
                 (IPv4 only).",
            ),
        ],
        next: None,
    }
}

/// TCP (RFC 9293), with the AccECN `ae` bit (RFC 9768) and an options list. `doff` and
/// `checksum` are computed. Names follow Linux's `struct tcphdr`.
pub fn tcp() -> LayerDesc {
    LayerDesc {
        name: "tcp".into(),
        doc: "TCP header with options.".into(),
        fields: vec![
            uint("src_port", 16, "Source port."),
            uint("dst_port", 16, "Destination port."),
            uint("seq", 32, "Sequence number."),
            uint(
                "ack_seq",
                32,
                "Acknowledgment number (meaningful when ack is set).",
            ),
            computed(
                "doff",
                4,
                Relation::Length {
                    scope: Scope::Layer,
                    unit: 4,
                    bias: 0,
                },
                "Data offset: header length in 32-bit words; sizes the options.",
            ),
            uint("reserved", 3, "Reserved bits; must be zero."),
            uint("ae", 1, "Accurate ECN (formerly NS)."),
            uint("cwr", 1, "Congestion window reduced."),
            uint("ece", 1, "ECN echo."),
            uint("urg", 1, "Urgent pointer is significant."),
            uint("ack", 1, "Acknowledgment number is significant."),
            uint("psh", 1, "Push."),
            uint("rst", 1, "Reset."),
            uint("syn", 1, "Synchronize sequence numbers."),
            uint("fin", 1, "No more data from sender."),
            uint("window", 16, "Receive window."),
            computed(
                "checksum",
                16,
                Relation::Checksum {
                    algo: ChecksumAlgo::InternetPseudo {
                        proto: ip_proto::TCP as u8,
                        zero_means_unset: false,
                    },
                    scope: Scope::LayerAndPayload,
                },
                "Checksum over the IP pseudo-header, header and payload.",
            ),
            uint("urg_ptr", 16, "Urgent pointer, an offset from seq."),
            FieldDesc {
                name: "options".into(),
                kind: FieldKind::Options {
                    len: LenSpec::FromField {
                        field: "doff".into(),
                        unit: 4,
                        minus: 20,
                    },
                    format: OptionFormat {
                        single_byte: vec![0, 1],
                        end: Some(0),
                        len_includes_header: true,
                    },
                },
                computed: None,
                doc: "TCP options: 0 end of list, 1 no-op, 2 MSS, 3 window scale, \
                      4 SACK permitted, 5 SACK, 8 timestamps, 19 MD5, 29 TCP-AO, 30 MPTCP, \
                      34 Fast Open. The header must stay a multiple of 4 bytes, so pad the \
                      list or pin doff."
                    .into(),
            },
        ],
        next: None,
    }
}

fn ethertype_dispatch() -> Dispatch {
    Dispatch {
        field: "ethertype".into(),
        table: vec![
            entry(ethertype::IPV4, "ipv4"),
            entry(ethertype::ARP, "arp"),
            entry(ethertype::VLAN, "dot1q"),
            entry(ethertype::IPV6, "ipv6"),
            entry(ethertype::QINQ, "dot1q"),
            entry(ethertype::QINQ_LEGACY, "dot1q"),
        ],
        default: None,
        require_zero: Vec::new(),
    }
}

fn entry(value: u64, layer: &str) -> DispatchEntry {
    DispatchEntry {
        value,
        layer: layer.into(),
    }
}

fn uint(name: &str, bits: u32, doc: &str) -> FieldDesc {
    FieldDesc {
        name: name.into(),
        kind: FieldKind::Uint { bits },
        computed: None,
        doc: doc.into(),
    }
}

fn computed(name: &str, bits: u32, rel: Relation, doc: &str) -> FieldDesc {
    FieldDesc {
        computed: Some(rel),
        ..uint(name, bits, doc)
    }
}

fn bytes(name: &str, len: usize, doc: &str) -> FieldDesc {
    FieldDesc {
        name: name.into(),
        kind: FieldKind::Bytes {
            len: LenSpec::Fixed(len),
        },
        computed: None,
        doc: doc.into(),
    }
}
