//! ICMP (RFC 792) and ICMPv6 (RFC 4443) with NDP (RFC 4861) and MLD (RFC 2710, RFC 3810)
//! (MOON-406).
//!
//! Each message is two layers: the common header (`icmp` or `icmpv6`: type, code, checksum), then
//! a type-specific layer chosen by `type`. Error messages quote the invoking packet. The quote is
//! dissected as `ipv4` or `ipv6` and marked [`Partial::Quoted`], so lengths and checksums inside it
//! that cover a payload (usually cut short) are kept as sent instead of being called lies.

use super::{bytes, computed, entry, ip_proto, uint};
use crate::desc::{
    ChecksumAlgo, Dispatch, FieldDesc, FieldKind, LayerDesc, LenSpec, OptionFormat, Partial,
    Relation, Scope,
};

/// Every ICMP and ICMPv6 layer.
pub fn all() -> Vec<LayerDesc> {
    vec![
        icmp(),
        icmp_echo(),
        icmp_unreach(),
        icmp_error(),
        icmp_source_quench(),
        icmp_redirect(),
        icmp_param(),
        icmp_timestamp(),
        icmpv6(),
        icmpv6_error(),
        icmpv6_too_big(),
        icmpv6_param(),
        icmpv6_echo(),
        mld(),
        mldv2_report(),
        ndp_rs(),
        ndp_ra(),
        ndp_ns(),
        ndp_na(),
        ndp_redirect(),
    ]
}

/// The ICMP common header. The checksum covers the whole message.
pub fn icmp() -> LayerDesc {
    LayerDesc {
        name: "icmp".into(),
        doc: "ICMP header: type, code, checksum. The type-specific part is the next layer.".into(),
        fields: vec![
            uint(
                "type",
                8,
                "0 echo reply, 3 unreachable, 5 redirect, 8 echo, 11 time exceeded, \
                 12 parameter problem, 13/14 timestamp.",
            ),
            uint(
                "code",
                8,
                "Subtype; for type 3, 3 is port unreachable, 4 needs fragmentation.",
            ),
            computed(
                "checksum",
                16,
                Relation::Checksum {
                    algo: ChecksumAlgo::Internet,
                    scope: Scope::LayerAndPayload,
                },
                "Checksum of the whole ICMP message.",
            ),
        ],
        next: Some(by_type(&[
            (0, "icmp_echo"),
            (8, "icmp_echo"),
            (3, "icmp_unreach"),
            (4, "icmp_source_quench"),
            (11, "icmp_error"),
            (5, "icmp_redirect"),
            (12, "icmp_param"),
            (13, "icmp_timestamp"),
            (14, "icmp_timestamp"),
        ])),
    }
}

pub fn icmp_echo() -> LayerDesc {
    echo(
        "icmp_echo",
        "ICMP echo request or reply. Data follows as raw.",
    )
}

pub fn icmp_unreach() -> LayerDesc {
    LayerDesc {
        name: "icmp_unreach".into(),
        doc: "ICMP destination unreachable, quoting the invoking IPv4 packet.".into(),
        fields: vec![
            uint("unused", 8, "Unused; must be zero."),
            quote_length_v4(),
            uint(
                "next_mtu",
                16,
                "Next-hop MTU, for code 4 (fragmentation needed).",
            ),
        ],
        next: Some(quote("ipv4")),
    }
}

pub fn icmp_error() -> LayerDesc {
    LayerDesc {
        name: "icmp_error".into(),
        doc: "ICMP time exceeded, quoting the invoking IPv4 packet.".into(),
        fields: vec![
            uint("reserved", 8, "Reserved."),
            quote_length_v4(),
            uint("unused", 16, "Unused."),
        ],
        next: Some(quote("ipv4")),
    }
}

pub fn icmp_source_quench() -> LayerDesc {
    LayerDesc {
        name: "icmp_source_quench".into(),
        doc: "ICMP source quench (deprecated).".into(),
        fields: vec![uint("unused", 32, "Unused.")],
        next: Some(quote("ipv4")),
    }
}

pub fn icmp_redirect() -> LayerDesc {
    LayerDesc {
        name: "icmp_redirect".into(),
        doc: "ICMP redirect, quoting the invoking IPv4 packet.".into(),
        fields: vec![bytes("gateway", 4, "The better first hop.")],
        next: Some(quote("ipv4")),
    }
}

pub fn icmp_param() -> LayerDesc {
    LayerDesc {
        name: "icmp_param".into(),
        doc: "ICMP parameter problem, quoting the invoking IPv4 packet.".into(),
        fields: vec![
            uint(
                "pointer",
                8,
                "Byte offset of the problem in the quoted packet.",
            ),
            quote_length_v4(),
            uint("unused", 16, "Unused; must be zero."),
        ],
        next: Some(quote("ipv4")),
    }
}

pub fn icmp_timestamp() -> LayerDesc {
    LayerDesc {
        name: "icmp_timestamp".into(),
        doc: "ICMP timestamp request or reply.".into(),
        fields: vec![
            uint("id", 16, "Identifier."),
            uint("seq", 16, "Sequence number."),
            uint(
                "originate",
                32,
                "Milliseconds since midnight UT, set by the sender.",
            ),
            uint("receive", 32, "Set by the echoer on receipt."),
            uint("transmit", 32, "Set by the echoer on reply."),
        ],
        next: None,
    }
}

/// The ICMPv6 common header. The checksum covers the IPv6 pseudo-header and the whole message.
pub fn icmpv6() -> LayerDesc {
    LayerDesc {
        name: "icmpv6".into(),
        doc: "ICMPv6 header: type, code, checksum. The type-specific part is the next layer."
            .into(),
        fields: vec![
            uint(
                "type",
                8,
                "1 unreachable, 2 packet too big, 3 time exceeded, 4 parameter problem, \
                 128/129 echo, 130-132 MLD, 133 RS, 134 RA, 135 NS, 136 NA, 137 redirect, \
                 143 MLDv2 report.",
            ),
            uint("code", 8, "Subtype."),
            computed(
                "checksum",
                16,
                Relation::Checksum {
                    algo: ChecksumAlgo::InternetPseudo {
                        proto: ip_proto::ICMPV6 as u8,
                        zero_means_unset: false,
                    },
                    scope: Scope::LayerAndPayload,
                },
                "Checksum over the IPv6 pseudo-header and the whole message.",
            ),
        ],
        next: Some(by_type(&[
            (1, "icmpv6_error"),
            (3, "icmpv6_error"),
            (2, "icmpv6_too_big"),
            (4, "icmpv6_param"),
            (128, "icmpv6_echo"),
            (129, "icmpv6_echo"),
            (130, "mld"),
            (131, "mld"),
            (132, "mld"),
            (143, "mldv2_report"),
            (133, "ndp_rs"),
            (134, "ndp_ra"),
            (135, "ndp_ns"),
            (136, "ndp_na"),
            (137, "ndp_redirect"),
        ])),
    }
}

pub fn icmpv6_error() -> LayerDesc {
    LayerDesc {
        name: "icmpv6_error".into(),
        doc: "ICMPv6 destination unreachable or time exceeded, quoting the invoking packet.".into(),
        fields: vec![
            uint(
                "length",
                8,
                "RFC 4884: quoted datagram length in 64-bit words, or 0.",
            ),
            uint("unused", 24, "Unused; must be zero."),
        ],
        next: Some(quote("ipv6")),
    }
}

pub fn icmpv6_too_big() -> LayerDesc {
    LayerDesc {
        name: "icmpv6_too_big".into(),
        doc: "ICMPv6 packet too big, quoting the invoking packet.".into(),
        fields: vec![uint("mtu", 32, "MTU of the next-hop link.")],
        next: Some(quote("ipv6")),
    }
}

pub fn icmpv6_param() -> LayerDesc {
    LayerDesc {
        name: "icmpv6_param".into(),
        doc: "ICMPv6 parameter problem, quoting the invoking packet.".into(),
        fields: vec![uint(
            "pointer",
            32,
            "Byte offset of the problem in the quoted packet.",
        )],
        next: Some(quote("ipv6")),
    }
}

pub fn icmpv6_echo() -> LayerDesc {
    echo(
        "icmpv6_echo",
        "ICMPv6 echo request or reply. Data follows as raw.",
    )
}

/// MLDv1 query/report/done, and the start of an MLDv2 query (RFC 3810 §5.1), whose extra fields
/// stay bytes in `v2`.
pub fn mld() -> LayerDesc {
    LayerDesc {
        name: "mld".into(),
        doc: "Multicast listener query (130), report (131) or done (132).".into(),
        fields: vec![
            uint("max_resp", 16, "Maximum response delay (a code in MLDv2)."),
            uint("reserved", 16, "Reserved."),
            bytes("group", 16, "Multicast address; :: in a general query."),
            FieldDesc {
                name: "v2".into(),
                kind: FieldKind::Bytes { len: LenSpec::Rest },
                computed: None,
                expect: None,
                doc: "MLDv2 query only: S/QRV, QQIC, number of sources, sources.".into(),
            },
        ],
        next: None,
    }
}

pub fn mldv2_report() -> LayerDesc {
    LayerDesc {
        name: "mldv2_report".into(),
        doc: "MLDv2 listener report (143).".into(),
        fields: vec![
            uint("reserved", 16, "Reserved."),
            uint("num_records", 16, "Number of multicast address records."),
            FieldDesc {
                name: "records".into(),
                kind: FieldKind::Bytes { len: LenSpec::Rest },
                computed: None,
                expect: None,
                doc: "Multicast address records.".into(),
            },
        ],
        next: None,
    }
}

pub fn ndp_rs() -> LayerDesc {
    LayerDesc {
        name: "ndp_rs".into(),
        doc: "NDP router solicitation (133).".into(),
        fields: vec![uint("reserved", 32, "Reserved."), ndp_options()],
        next: None,
    }
}

pub fn ndp_ra() -> LayerDesc {
    LayerDesc {
        name: "ndp_ra".into(),
        doc: "NDP router advertisement (134).".into(),
        fields: vec![
            uint(
                "cur_hop_limit",
                8,
                "Hop limit hosts should use; 0 is unspecified.",
            ),
            uint("managed", 1, "M: addresses are available through DHCPv6."),
            uint(
                "other",
                1,
                "O: other configuration is available through DHCPv6.",
            ),
            uint(
                "home_agent",
                1,
                "H: the router is a Mobile IPv6 home agent.",
            ),
            uint("prf", 2, "Default router preference (RFC 4191)."),
            uint("proxy", 1, "P: ND proxy (RFC 4389)."),
            uint("reserved", 2, "Reserved."),
            uint(
                "router_lifetime",
                16,
                "Seconds as a default router; 0 means not one.",
            ),
            uint("reachable_time", 32, "Milliseconds; 0 is unspecified."),
            uint(
                "retrans_timer",
                32,
                "Milliseconds between NS retransmissions; 0 is unspecified.",
            ),
            ndp_options(),
        ],
        next: None,
    }
}

pub fn ndp_ns() -> LayerDesc {
    LayerDesc {
        name: "ndp_ns".into(),
        doc: "NDP neighbor solicitation (135).".into(),
        fields: vec![
            uint("reserved", 32, "Reserved."),
            bytes("target", 16, "The address being resolved."),
            ndp_options(),
        ],
        next: None,
    }
}

pub fn ndp_na() -> LayerDesc {
    LayerDesc {
        name: "ndp_na".into(),
        doc: "NDP neighbor advertisement (136).".into(),
        fields: vec![
            uint("router", 1, "R: the sender is a router."),
            uint("solicited", 1, "S: sent in response to a solicitation."),
            uint("override", 1, "O: override an existing cache entry."),
            uint("reserved", 29, "Reserved."),
            bytes("target", 16, "The address advertised."),
            ndp_options(),
        ],
        next: None,
    }
}

pub fn ndp_redirect() -> LayerDesc {
    LayerDesc {
        name: "ndp_redirect".into(),
        doc: "NDP redirect (137).".into(),
        fields: vec![
            uint("reserved", 32, "Reserved."),
            bytes("target", 16, "The better first hop."),
            bytes("dst", 16, "The destination being redirected."),
            ndp_options(),
        ],
        next: None,
    }
}

/// NDP options (RFC 4861 §4.6): the length counts 8-byte units, kind and length included, and 0
/// is invalid.
fn ndp_options() -> FieldDesc {
    FieldDesc {
        name: "options".into(),
        kind: FieldKind::Options {
            len: LenSpec::Rest,
            format: OptionFormat {
                single_byte: Vec::new(),
                end: None,
                len_includes_header: true,
                len_unit: 8,
            },
        },
        computed: None,
        expect: None,
        doc: "NDP options: 1 source link-layer address, 2 target link-layer address, 3 prefix \
              information, 4 redirected header, 5 MTU, 25 RDNSS, 31 DNSSL. Lengths are in \
              8-byte units including kind and length, so each option's kind + length + data \
              must be a multiple of 8 bytes, or pin len."
            .into(),
    }
}

fn echo(name: &str, doc: &str) -> LayerDesc {
    LayerDesc {
        name: name.into(),
        doc: doc.into(),
        fields: vec![
            uint("id", 16, "Identifier, to match replies to requests."),
            uint("seq", 16, "Sequence number."),
        ],
        next: None,
    }
}

fn by_type(table: &[(u64, &str)]) -> Dispatch {
    Dispatch {
        field: "type".into(),
        table: table.iter().map(|(v, l)| entry(*v, l)).collect(),
        default: None,
        require_zero: Vec::new(),
        partial: Partial::Complete,
    }
}

/// The invoking packet an error message quotes, usually cut short.
fn quote(layer: &str) -> Dispatch {
    Dispatch {
        field: String::new(),
        table: Vec::new(),
        default: Some(layer.into()),
        require_zero: Vec::new(),
        partial: Partial::Quoted,
    }
}

fn quote_length_v4() -> FieldDesc {
    uint(
        "length",
        8,
        "RFC 4884: quoted datagram length in 32-bit words, or 0.",
    )
}

/// RFC 4884 §§4.1–4.5. Zero means no explicit boundary. The quote may
/// include padding, so its length cannot be inferred from the inner packet.
pub(crate) fn quote_bytes(kind: &str, words: u64) -> Option<usize> {
    let unit = match kind {
        "icmp_unreach" | "icmp_error" | "icmp_param" => 4,
        "icmpv6_error" => 8,
        _ => return None,
    };
    usize::try_from(words)
        .ok()?
        .checked_mul(unit)
        .filter(|&n| n != 0)
}
