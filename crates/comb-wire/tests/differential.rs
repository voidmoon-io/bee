//! Differential parsing against etherparse (MOON-409).
//!
//! etherparse is an independent, widely used parser for the same headers. For every frame it
//! accepts, comb-wire must agree on:
//! - the layer stack;
//! - where each header starts and ends;
//! - where the transport payload sits;
//! - the header field values.
//!
//! etherparse hands back sub-slices of the input, so a header's span is just its slice's pointer
//! offset, with no reimplementation on our side.
//!
//! The comparison stops at the transport layer, where etherparse stops: it doesn't decode ICMP
//! quotes, NDP or MLD bodies, or anything above UDP/TCP.
//!
//! Frames come from three sources:
//! - etherparse's own `PacketBuilder` (well-formed frames: comb-wire must also report no anomalies);
//! - the Tear corpus (`test/tear/wire-corpus.ts`);
//! - random corruptions of both, which etherparse may reject.
//!
//! Where etherparse rejects a frame, comb-wire must still dissect it and report at least one
//! anomaly. The exceptions are listed in `Rejection` below, each with the reason we parse what
//! etherparse refuses.

use comb_wire::{Anomaly, DissectOptions, Packet, Registry, SliceBy, Value};
use etherparse::{
    err, Ipv6ExtensionSlice, LinkExtSlice, LinkSlice, NetSlice, PacketBuilder, SlicedPacket,
    TransportSlice,
};
use proptest::prelude::*;

const DECLARED: DissectOptions = DissectOptions {
    slice_by: SliceBy::Declared,
    max_layers: 64,
};

/// One header as either parser sees it: its kind (in comb-wire's names) and byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    kind: &'static str,
    start: usize,
    end: usize,
}

fn offset(frame: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - frame.as_ptr() as usize
}

fn span(frame: &[u8], kind: &'static str, header: &[u8]) -> Span {
    let start = offset(frame, header);
    Span {
        kind,
        start,
        end: start + header.len(),
    }
}

/// etherparse's view: header spans in order, and the transport payload span if it has one.
struct Theirs {
    spans: Vec<Span>,
    payload: Option<(usize, usize)>,
}

fn theirs(frame: &[u8], p: &SlicedPacket<'_>) -> Theirs {
    let mut spans = Vec::new();
    if let Some(LinkSlice::Ethernet2(e)) = &p.link {
        spans.push(span(frame, "ethernet", e.header_slice()));
    }
    for ext in &p.link_exts {
        match ext {
            LinkExtSlice::Vlan(v) => spans.push(span(frame, "dot1q", v.header_slice())),
            LinkExtSlice::Macsec(m) => spans.push(span(frame, "macsec", m.header.slice())),
        }
    }
    match &p.net {
        Some(NetSlice::Ipv4(ip)) => {
            spans.push(span(frame, "ipv4", ip.header().slice()));
            if let Some(ah) = ip.extensions().auth {
                spans.push(span(frame, "ah", ah.slice()));
            }
        }
        Some(NetSlice::Ipv6(ip)) => {
            spans.push(span(frame, "ipv6", ip.header().slice()));
            for ext in ip.extensions().clone() {
                spans.push(match ext {
                    Ipv6ExtensionSlice::HopByHop(h) => span(frame, "ipv6_hop", h.slice()),
                    Ipv6ExtensionSlice::Routing(h) => span(frame, "ipv6_route", h.slice()),
                    Ipv6ExtensionSlice::Fragment(h) => span(frame, "ipv6_frag", h.slice()),
                    Ipv6ExtensionSlice::DestinationOptions(h) => span(frame, "ipv6_dst", h.slice()),
                    Ipv6ExtensionSlice::Authentication(h) => span(frame, "ah", h.slice()),
                });
            }
        }
        Some(NetSlice::Arp(a)) => spans.push(span(frame, "arp", a.slice())),
        None => {}
    }
    let mut payload = None;
    match &p.transport {
        Some(TransportSlice::Udp(u)) => {
            spans.push(span(frame, "udp", u.header_slice()));
            payload = Some((offset(frame, u.payload()), u.payload().len()));
        }
        Some(TransportSlice::Tcp(t)) => {
            spans.push(span(frame, "tcp", t.header_slice()));
            payload = Some((offset(frame, t.payload()), t.payload().len()));
        }
        // etherparse's ICMP header includes the type-specific word (and timestamps). comb-wire
        // puts that part in the next layer, so compare the 4-byte common header.
        Some(TransportSlice::Icmpv4(i)) => {
            spans.push(span(frame, "icmp", &i.slice()[..4]));
        }
        Some(TransportSlice::Icmpv6(i)) => {
            spans.push(span(frame, "icmpv6", &i.slice()[..4]));
        }
        Some(TransportSlice::Igmp(i)) => spans.push(span(frame, "igmp", i.slice())),
        None => {}
    }
    Theirs { spans, payload }
}

/// comb-wire's view of one layer: the bytes its fields cover.
fn our_span(pkt: &Packet, i: usize) -> Option<(usize, usize)> {
    let l = &pkt.layers[i];
    let start = l.fields.iter().filter_map(|f| f.bit_offset).min()?;
    let end = l
        .fields
        .iter()
        .filter_map(|f| f.bit_offset.map(|o| o + u64::from(f.bit_len)))
        .max()?;
    Some(((start / 8) as usize, end.div_ceil(8) as usize))
}

fn uint(pkt: &Packet, i: usize, name: &str) -> u64 {
    let f = pkt.layers[i].fields.iter().find(|f| f.name == name);
    match f.map(|f| &f.value) {
        Some(Value::Uint(v)) => *v,
        other => panic!("{}.{name} is {other:?}", pkt.layers[i].kind),
    }
}

fn bytes<'p>(pkt: &'p Packet, i: usize, name: &str) -> &'p [u8] {
    let f = pkt.layers[i].fields.iter().find(|f| f.name == name);
    match f.map(|f| &f.value) {
        Some(Value::Bytes(b)) => b,
        other => panic!("{}.{name} is {other:?}", pkt.layers[i].kind),
    }
}

/// Check that comb-wire agrees with etherparse on a frame etherparse accepted. Returns a
/// description of the first disagreement.
fn agree(frame: &[u8], p: &SlicedPacket<'_>, pkt: &Packet) -> Result<(), String> {
    let t = theirs(frame, p);
    let mut i = 0;
    for want in &t.spans {
        let Some(l) = pkt.layers.get(i) else {
            return Err(format!("we stop before {want:?}"));
        };
        if l.kind != want.kind {
            return Err(format!("layer {i}: we have {}, they have {want:?}", l.kind));
        }
        let (start, end) = our_span(pkt, i).ok_or("a layer with no fields")?;
        if start != want.start || end != want.end {
            return Err(format!(
                "{} spans {start}..{end}, they say {}..{}",
                l.kind, want.start, want.end
            ));
        }
        compare_fields(p, pkt, i)?;
        i += 1;
    }

    // The transport payload: comb-wire's next layer (if any) covers exactly etherparse's payload.
    if let Some((start, len)) = t.payload {
        let (from, to) = match pkt.layers.get(i) {
            Some(_) => our_span(pkt, i).unwrap_or((start, start)),
            None => (start, start),
        };
        let ours_len = if len == 0 && pkt.layers.get(i).is_none() {
            0
        } else {
            to - from
        };
        if (len != 0 || ours_len != 0) && (from, ours_len) != (start, len) {
            return Err(format!(
                "payload is {from}+{ours_len}, they say {start}+{len}"
            ));
        }
    }
    Ok(())
}

fn ext_kind(ext: &Ipv6ExtensionSlice<'_>) -> &'static str {
    match ext {
        Ipv6ExtensionSlice::HopByHop(_) => "ipv6_hop",
        Ipv6ExtensionSlice::Routing(_) => "ipv6_route",
        Ipv6ExtensionSlice::Fragment(_) => "ipv6_frag",
        Ipv6ExtensionSlice::DestinationOptions(_) => "ipv6_dst",
        Ipv6ExtensionSlice::Authentication(_) => "ah",
    }
}

fn ipv6_ext<'a>(p: &SlicedPacket<'a>, kind: &str, nth: usize) -> Option<Ipv6ExtensionSlice<'a>> {
    let Some(NetSlice::Ipv6(ip)) = &p.net else {
        return None;
    };
    let mut seen = 0usize;
    for ext in ip.extensions().clone() {
        if ext_kind(&ext) == kind {
            if seen == nth {
                return Some(ext);
            }
            seen += 1;
        }
    }
    None
}

/// Re-encode an options value with the given header-length convention, for wire comparison.
fn options_wire(value: &Value, len_includes_header: bool) -> Option<Vec<u8>> {
    let Value::Options(list) = value else {
        return None;
    };
    let header = if len_includes_header { 2 } else { 0 };
    let mut out = Vec::new();
    for item in &list.items {
        out.push(item.kind);
        match (&item.data, item.len) {
            (None, None) => {}
            (None, Some(len)) => out.push(len),
            (Some(data), len) => {
                let len = len.unwrap_or((data.0.len() + header) as u8);
                out.push(len);
                out.extend_from_slice(&data.0);
            }
        }
    }
    out.extend_from_slice(&list.pad.0);
    Some(out)
}

fn compare_fields(p: &SlicedPacket<'_>, pkt: &Packet, i: usize) -> Result<(), String> {
    let kind = pkt.layers[i].kind.as_str();
    let mut pairs: Vec<(&str, u64, u64)> = Vec::new();
    let mut raw: Vec<(&str, Vec<u8>, Vec<u8>)> = Vec::new();
    match (kind, &p.net, &p.transport) {
        ("ethernet", ..) => {
            let Some(LinkSlice::Ethernet2(e)) = &p.link else {
                unreachable!()
            };
            raw.push((
                "dst",
                bytes(pkt, i, "dst").to_vec(),
                e.destination().to_vec(),
            ));
            raw.push(("src", bytes(pkt, i, "src").to_vec(), e.source().to_vec()));
            pairs.push((
                "ethertype",
                uint(pkt, i, "ethertype"),
                e.ether_type().0.into(),
            ));
        }
        ("dot1q", ..) => {
            let nth = pkt.layers[..i].iter().filter(|l| l.kind == "dot1q").count();
            let mut seen = 0usize;
            let mut vlan = None;
            for ext in &p.link_exts {
                if let LinkExtSlice::Vlan(v) = ext {
                    if seen == nth {
                        vlan = Some(v);
                        break;
                    }
                    seen += 1;
                }
            }
            let Some(v) = vlan else {
                return Err(format!("dot1q[{nth}]: no etherparse VLAN tag"));
            };
            pairs.extend([
                (
                    "pcp",
                    uint(pkt, i, "pcp"),
                    v.priority_code_point().value().into(),
                ),
                (
                    "dei",
                    uint(pkt, i, "dei"),
                    u64::from(v.drop_eligible_indicator()),
                ),
                (
                    "vid",
                    uint(pkt, i, "vid"),
                    v.vlan_identifier().value().into(),
                ),
                (
                    "ethertype",
                    uint(pkt, i, "ethertype"),
                    v.ether_type().0.into(),
                ),
            ]);
        }
        ("arp", Some(NetSlice::Arp(a)), _) => {
            pairs.extend([
                ("htype", uint(pkt, i, "htype"), a.hw_addr_type().0.into()),
                ("ptype", uint(pkt, i, "ptype"), a.proto_addr_type().0.into()),
                ("hlen", uint(pkt, i, "hlen"), a.hw_addr_size().into()),
                ("plen", uint(pkt, i, "plen"), a.proto_addr_size().into()),
                ("oper", uint(pkt, i, "oper"), a.operation().0.into()),
            ]);
            raw.extend([
                (
                    "sha",
                    bytes(pkt, i, "sha").to_vec(),
                    a.sender_hw_addr().to_vec(),
                ),
                (
                    "spa",
                    bytes(pkt, i, "spa").to_vec(),
                    a.sender_protocol_addr().to_vec(),
                ),
                (
                    "tha",
                    bytes(pkt, i, "tha").to_vec(),
                    a.target_hw_addr().to_vec(),
                ),
                (
                    "tpa",
                    bytes(pkt, i, "tpa").to_vec(),
                    a.target_protocol_addr().to_vec(),
                ),
            ]);
        }
        ("ipv4", Some(NetSlice::Ipv4(ip)), _) => {
            let h = ip.header();
            pairs.extend([
                ("version", uint(pkt, i, "version"), h.version().into()),
                ("ihl", uint(pkt, i, "ihl"), h.ihl().into()),
                ("dscp", uint(pkt, i, "dscp"), h.dcp().value().into()),
                ("ecn", uint(pkt, i, "ecn"), h.ecn().value().into()),
                ("total_len", uint(pkt, i, "total_len"), h.total_len().into()),
                ("id", uint(pkt, i, "id"), h.identification().into()),
                ("df", uint(pkt, i, "df"), h.dont_fragment().into()),
                ("mf", uint(pkt, i, "mf"), h.more_fragments().into()),
                (
                    "frag_offset",
                    uint(pkt, i, "frag_offset"),
                    h.fragments_offset().value().into(),
                ),
                ("ttl", uint(pkt, i, "ttl"), h.ttl().into()),
                ("proto", uint(pkt, i, "proto"), h.protocol().0.into()),
                (
                    "checksum",
                    uint(pkt, i, "checksum"),
                    h.header_checksum().into(),
                ),
            ]);
            raw.push(("src", bytes(pkt, i, "src").to_vec(), h.source().to_vec()));
            raw.push((
                "dst",
                bytes(pkt, i, "dst").to_vec(),
                h.destination().to_vec(),
            ));
            let options = pkt.layers[i]
                .fields
                .iter()
                .find(|f| f.name == "options")
                .map(|f| &f.value)
                .ok_or("ipv4 has no options field")?;
            let options = options_wire(options, true).ok_or("ipv4.options is not options")?;
            raw.push(("options", options, h.options().to_vec()));
        }
        ("ipv6", Some(NetSlice::Ipv6(ip)), _) => {
            let h = ip.header();
            let tc = u64::from(h.traffic_class());
            pairs.extend([
                ("version", uint(pkt, i, "version"), h.version().into()),
                ("dscp", uint(pkt, i, "dscp"), tc >> 2),
                ("ecn", uint(pkt, i, "ecn"), tc & 3),
                (
                    "flow_label",
                    uint(pkt, i, "flow_label"),
                    h.flow_label().value().into(),
                ),
                (
                    "payload_len",
                    uint(pkt, i, "payload_len"),
                    h.payload_length().into(),
                ),
                (
                    "next_header",
                    uint(pkt, i, "next_header"),
                    h.next_header().0.into(),
                ),
                ("hop_limit", uint(pkt, i, "hop_limit"), h.hop_limit().into()),
            ]);
            raw.push(("src", bytes(pkt, i, "src").to_vec(), h.source().to_vec()));
            raw.push((
                "dst",
                bytes(pkt, i, "dst").to_vec(),
                h.destination().to_vec(),
            ));
        }
        ("ipv6_hop" | "ipv6_route" | "ipv6_dst", Some(NetSlice::Ipv6(_)), _) => {
            let nth = pkt.layers[..i].iter().filter(|l| l.kind == kind).count();
            let Some(ext) = ipv6_ext(p, kind, nth) else {
                return Err(format!("{kind}[{nth}]: no etherparse extension header"));
            };
            let raw_header = match ext {
                Ipv6ExtensionSlice::HopByHop(h)
                | Ipv6ExtensionSlice::Routing(h)
                | Ipv6ExtensionSlice::DestinationOptions(h) => h,
                _ => return Err(format!("{kind}[{nth}]: wrong etherparse extension kind")),
            };
            pairs.extend([
                (
                    "next_header",
                    uint(pkt, i, "next_header"),
                    raw_header.next_header().0.into(),
                ),
                (
                    "hdr_ext_len",
                    uint(pkt, i, "hdr_ext_len"),
                    (raw_header.slice().len() / 8 - 1) as u64,
                ),
            ]);
            if kind == "ipv6_route" {
                let payload = raw_header.payload();
                pairs.extend([
                    (
                        "routing_type",
                        uint(pkt, i, "routing_type"),
                        payload[0].into(),
                    ),
                    (
                        "segments_left",
                        uint(pkt, i, "segments_left"),
                        payload[1].into(),
                    ),
                ]);
                raw.push((
                    "data",
                    bytes(pkt, i, "data").to_vec(),
                    payload[2..].to_vec(),
                ));
            } else {
                let options = pkt.layers[i]
                    .fields
                    .iter()
                    .find(|f| f.name == "options")
                    .map(|f| &f.value)
                    .ok_or("ipv6 options header has no options field")?;
                let options = options_wire(options, false).ok_or("ipv6 options is not options")?;
                raw.push(("options", options, raw_header.payload().to_vec()));
            }
        }
        ("ipv6_frag", Some(NetSlice::Ipv6(_)), _) => {
            let nth = pkt.layers[..i].iter().filter(|l| l.kind == kind).count();
            let Some(Ipv6ExtensionSlice::Fragment(h)) = ipv6_ext(p, kind, nth) else {
                return Err(format!("ipv6_frag[{nth}]: no etherparse fragment header"));
            };
            pairs.extend([
                (
                    "next_header",
                    uint(pkt, i, "next_header"),
                    h.next_header().0.into(),
                ),
                (
                    "frag_offset",
                    uint(pkt, i, "frag_offset"),
                    h.fragment_offset().value().into(),
                ),
                ("m", uint(pkt, i, "m"), u64::from(h.more_fragments())),
                ("ident", uint(pkt, i, "ident"), h.identification().into()),
            ]);
        }
        ("udp", _, Some(TransportSlice::Udp(u))) => pairs.extend([
            ("src_port", uint(pkt, i, "src_port"), u.source_port().into()),
            (
                "dst_port",
                uint(pkt, i, "dst_port"),
                u.destination_port().into(),
            ),
            ("len", uint(pkt, i, "len"), u.length().into()),
            ("checksum", uint(pkt, i, "checksum"), u.checksum().into()),
        ]),
        ("tcp", _, Some(TransportSlice::Tcp(t))) => {
            pairs.extend([
                ("src_port", uint(pkt, i, "src_port"), t.source_port().into()),
                (
                    "dst_port",
                    uint(pkt, i, "dst_port"),
                    t.destination_port().into(),
                ),
                ("seq", uint(pkt, i, "seq"), t.sequence_number().into()),
                (
                    "ack_seq",
                    uint(pkt, i, "ack_seq"),
                    t.acknowledgment_number().into(),
                ),
                ("doff", uint(pkt, i, "doff"), t.data_offset().into()),
                ("ae", uint(pkt, i, "ae"), t.ns().into()),
                ("cwr", uint(pkt, i, "cwr"), t.cwr().into()),
                ("ece", uint(pkt, i, "ece"), t.ece().into()),
                ("urg", uint(pkt, i, "urg"), t.urg().into()),
                ("ack", uint(pkt, i, "ack"), t.ack().into()),
                ("psh", uint(pkt, i, "psh"), t.psh().into()),
                ("rst", uint(pkt, i, "rst"), t.rst().into()),
                ("syn", uint(pkt, i, "syn"), t.syn().into()),
                ("fin", uint(pkt, i, "fin"), t.fin().into()),
                ("window", uint(pkt, i, "window"), t.window_size().into()),
                ("checksum", uint(pkt, i, "checksum"), t.checksum().into()),
                (
                    "urg_ptr",
                    uint(pkt, i, "urg_ptr"),
                    t.urgent_pointer().into(),
                ),
            ]);
            let options = pkt.layers[i]
                .fields
                .iter()
                .find(|f| f.name == "options")
                .map(|f| &f.value)
                .ok_or("tcp has no options field")?;
            let options = options_wire(options, true).ok_or("tcp.options is not options")?;
            raw.push(("options", options, t.options().to_vec()));
        }
        ("icmp", _, Some(TransportSlice::Icmpv4(c))) => pairs.extend([
            ("type", uint(pkt, i, "type"), c.type_u8().into()),
            ("code", uint(pkt, i, "code"), c.code_u8().into()),
            ("checksum", uint(pkt, i, "checksum"), c.checksum().into()),
        ]),
        ("icmpv6", _, Some(TransportSlice::Icmpv6(c))) => pairs.extend([
            ("type", uint(pkt, i, "type"), c.type_u8().into()),
            ("code", uint(pkt, i, "code"), c.code_u8().into()),
            ("checksum", uint(pkt, i, "checksum"), c.checksum().into()),
        ]),
        _ => {}
    }
    for (name, ours, theirs) in pairs {
        if ours != theirs {
            return Err(format!("{kind}.{name} = {ours}, they say {theirs}"));
        }
    }
    for (name, ours, theirs) in raw {
        if ours != theirs {
            return Err(format!(
                "{kind}.{name} = {ours:02x?}, they say {theirs:02x?}"
            ));
        }
    }
    Ok(())
}

// --- Frames etherparse builds ---------------------------------------------------------------

#[derive(Debug, Clone)]
enum Net {
    V4 {
        ttl: u8,
        src: [u8; 4],
        dst: [u8; 4],
    },
    V6 {
        hop: u8,
        src: [u8; 16],
        dst: [u8; 16],
    },
}

#[derive(Debug, Clone)]
enum Transport {
    Udp {
        src: u16,
        dst: u16,
    },
    Tcp {
        src: u16,
        dst: u16,
        seq: u32,
        ack: Option<u32>,
        win: u16,
        syn: bool,
        psh: bool,
    },
    IcmpEcho {
        id: u16,
        seq: u16,
        reply: bool,
    },
}

fn net() -> impl Strategy<Value = Net> {
    prop_oneof![
        (any::<u8>(), any::<[u8; 4]>(), any::<[u8; 4]>()).prop_map(|(ttl, src, dst)| Net::V4 {
            ttl,
            src,
            dst
        }),
        (any::<u8>(), any::<[u8; 16]>(), any::<[u8; 16]>()).prop_map(|(hop, src, dst)| Net::V6 {
            hop,
            src,
            dst
        }),
    ]
}

fn transport() -> impl Strategy<Value = Transport> {
    prop_oneof![
        (any::<u16>(), any::<u16>()).prop_map(|(src, dst)| Transport::Udp { src, dst }),
        (
            any::<u16>(),
            any::<u16>(),
            any::<u32>(),
            any::<Option<u32>>(),
            any::<u16>(),
            any::<bool>(),
            any::<bool>()
        )
            .prop_map(|(src, dst, seq, ack, win, syn, psh)| Transport::Tcp {
                src,
                dst,
                seq,
                ack,
                win,
                syn,
                psh
            }),
        (any::<u16>(), any::<u16>(), any::<bool>())
            .prop_map(|(id, seq, reply)| Transport::IcmpEcho { id, seq, reply }),
    ]
}

fn build(vlan: Option<u16>, net: &Net, t: &Transport, payload: &[u8]) -> Vec<u8> {
    let link = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    let ip = match *net {
        Net::V4 { ttl, src, dst } => link.ipv4(src, dst, ttl),
        Net::V6 { hop, src, dst } => link.ipv6(src, dst, hop),
    };
    let v6 = matches!(net, Net::V6 { .. });
    let mut out = Vec::new();
    match *t {
        Transport::Udp { src, dst } => ip.udp(src, dst).write(&mut out, payload).unwrap(),
        Transport::Tcp {
            src,
            dst,
            seq,
            ack,
            win,
            syn,
            psh,
        } => {
            let mut b = ip.tcp(src, dst, seq, win);
            if let Some(a) = ack {
                b = b.ack(a);
            }
            if syn {
                b = b.syn();
            }
            if psh {
                b = b.psh();
            }
            b.write(&mut out, payload).unwrap();
        }
        Transport::IcmpEcho { id, seq, reply } => match (v6, reply) {
            (false, false) => ip
                .icmpv4_echo_request(id, seq)
                .write(&mut out, payload)
                .unwrap(),
            (false, true) => ip
                .icmpv4_echo_reply(id, seq)
                .write(&mut out, payload)
                .unwrap(),
            (true, false) => ip
                .icmpv6_echo_request(id, seq)
                .write(&mut out, payload)
                .unwrap(),
            (true, true) => ip
                .icmpv6_echo_reply(id, seq)
                .write(&mut out, payload)
                .unwrap(),
        },
    }
    // A VLAN tag goes between the MAC addresses and the EtherType; nothing after it changes.
    if let Some(tci) = vlan {
        out.splice(12..12, [0x81, 0x00, (tci >> 8) as u8, tci as u8]);
    }
    out
}

/// Strict parse; `None` when etherparse rejects the frame.
fn parse(frame: &[u8]) -> Option<SlicedPacket<'_>> {
    SlicedPacket::from_ethernet(frame).ok()
}

fn dissect(frame: &[u8]) -> Packet {
    Registry::standard().dissect("ethernet", frame, &DECLARED)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Every well-formed frame etherparse builds dissects the same way in comb-wire, with no
    /// anomalies at all (etherparse fills in every length and checksum).
    #[test]
    fn built_frames_agree(
        vlan in proptest::option::of(any::<u16>()),
        net in net(),
        t in transport(),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let frame = build(vlan, &net, &t, &payload);
        let p = parse(&frame).expect("etherparse parses what it built");
        let pkt = dissect(&frame);
        if let Err(e) = agree(&frame, &p, &pkt) {
            prop_assert!(false, "{e}\n{pkt:#?}");
        }
        let anomalies = pkt.anomalies();
        prop_assert!(anomalies.is_empty(), "anomalies on a well-formed frame: {:?}", anomalies);
    }

    /// Corrupt a well-formed frame. Whenever etherparse still accepts it, comb-wire agrees on the
    /// structure and fields; whenever etherparse rejects it, comb-wire says why.
    #[test]
    fn corrupted_frames_agree_or_explain(
        vlan in proptest::option::of(any::<u16>()),
        net in net(),
        t in transport(),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in proptest::option::of(any::<prop::sample::Index>()),
    ) {
        let mut frame = build(vlan, &net, &t, &payload);
        for (at, b) in flips {
            let at = at.index(frame.len());
            frame[at] = b;
        }
        if let Some(c) = cut {
            frame.truncate(c.index(frame.len() + 1));
        }
        check_any(&frame)?;
    }

    /// The same contract on random corruptions of the Tear corpus frames.
    #[test]
    fn corrupted_corpus_frames_agree_or_explain(
        which in any::<usize>(),
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in proptest::option::of(any::<prop::sample::Index>()),
    ) {
        let frames = corpus();
        let mut frame = frames[which % frames.len()].1.clone();
        for (at, b) in flips {
            let at = at.index(frame.len());
            frame[at] = b;
        }
        if let Some(c) = cut {
            frame.truncate(c.index(frame.len() + 1));
        }
        check_any(&frame)?;
    }
}

/// The differential contract for an arbitrary frame.
fn check_any(frame: &[u8]) -> Result<(), TestCaseError> {
    let pkt = dissect(frame);
    match SlicedPacket::from_ethernet(frame) {
        Ok(p) => {
            if let Err(e) = agree(frame, &p, &pkt) {
                let why = Disagreement::classify(frame, &p, &pkt);
                prop_assert!(why.is_some(), "{e}\nframe {}\n{pkt:#?}", hex(frame));
            }
        }
        Err(e) => {
            if pkt.anomalies().is_empty() {
                let why = Rejection::classify(&e, frame, &pkt);
                prop_assert!(
                    why.is_some(),
                    "etherparse rejects ({e:?}) but comb-wire reports nothing\nframe {}\n{pkt:#?}",
                    hex(frame)
                );
            }
        }
    }
    Ok(())
}

/// Frames etherparse rejects that comb-wire dissects without any anomaly, on purpose.
#[derive(Debug)]
enum Rejection {
    /// Something malformed in or under a protocol comb-wire has no layer for yet: AH (51),
    /// IGMP (2) or MACsec. Its bytes are `raw`, which never has anomalies of its own.
    NoLayer,
    /// ICMPv4 inside IPv6 or ICMPv6 inside IPv4, too short for etherparse to read.
    IcmpWrongFamily,
    /// A hop-by-hop header that doesn't directly follow the IPv6 header. RFC 8200 §4.1 puts it
    /// first, and Linux drops it anywhere else. comb-wire decodes extension headers in whatever
    /// order they arrive, because an out-of-order chain is a test case worth crafting. Flagging
    /// the order is a follow-up; it needs a rule across layers, not a field check.
    HopByHopNotFirst,
}

impl Rejection {
    fn classify(e: &err::packet::SliceError, _frame: &[u8], pkt: &Packet) -> Option<Self> {
        use err::ipv6_exts::HeaderError as Ext;
        use err::packet::SliceError as E;
        // Whatever etherparse found wrong inside a protocol comb-wire keeps as `raw`, comb-wire
        // never looked at.
        if let Some(why) = undecoded(pkt) {
            return Some(why);
        }
        match e {
            E::Ipv4Exts(_) | E::Ipv6Exts(Ext::IpAuth(_)) | E::Macsec(_) => Some(Self::NoLayer),
            E::Ipv6Exts(Ext::HopByHopNotAtStart) => Some(Self::HopByHopNotFirst),
            _ => None,
        }
    }
}

/// Why the packet ends in `raw`, when that is because the layer before it names a protocol
/// comb-wire deliberately doesn't decode.
fn undecoded(pkt: &Packet) -> Option<Rejection> {
    let [.., before, last] = pkt.layers.as_slice() else {
        return None;
    };
    if last.kind != "raw" {
        return None;
    }
    let value = |name: &str| {
        before
            .fields
            .iter()
            .find(|f| f.name == name)
            .and_then(|f| f.value.as_uint())
    };
    let v4 = before.kind == "ipv4";
    let v6 = before.kind.starts_with("ipv6");
    match (value("ethertype"), value("proto").or(value("next_header"))) {
        // MACsec.
        (Some(0x88e5), _) => Some(Rejection::NoLayer),
        // AH and IGMP.
        (_, Some(51 | 2)) if v4 || v6 => Some(Rejection::NoLayer),
        (_, Some(1)) if v6 => Some(Rejection::IcmpWrongFamily),
        (_, Some(58)) if v4 => Some(Rejection::IcmpWrongFamily),
        _ => None,
    }
}

/// Frames both accept but parse differently, on purpose.
#[derive(Debug)]
#[allow(dead_code)] // The reasons are read through `Debug`, in failure messages and the survey.
enum Disagreement {
    /// AH (51), IGMP (2) or MACsec, which comb-wire doesn't decode yet. Its bytes are `raw`.
    NotImplemented(&'static str),
    /// ICMPv4 inside IPv6 (next header 1) or ICMPv6 inside IPv4 (protocol 58). Neither is a real
    /// combination: IPv6 uses 58 for ICMP (RFC 8200 §4), and Linux has no handler for the other
    /// family's ICMP. etherparse decodes it anyway; comb-wire keeps the bytes as `raw`.
    IcmpWrongFamily,
    /// An IPv6 payload length of 0 (including a Jumbogram, which comb-wire does not implement
    /// yet). etherparse takes the rest of the capture as the payload. comb-wire, slicing by
    /// declared length, takes the 0 at its word and keeps the rest as the IPv6 layer's trailer.
    /// Sliced by the captured length, the same frame reports a `LengthMismatch` on `payload_len`.
    ZeroPayloadLen,
    /// Headers after an IPv6 fragment header with a nonzero offset. Those bytes are the middle
    /// of a datagram, not a header (RFC 8200 §4.5), so comb-wire keeps them as `raw`. etherparse
    /// goes on reading extension headers out of them.
    InsideLaterFragment,
}

impl Disagreement {
    fn classify(frame: &[u8], p: &SlicedPacket<'_>, pkt: &Packet) -> Option<Self> {
        let t = theirs(frame, p);
        // The first header where the stacks part ways; we keep its bytes as raw.
        let i = t
            .spans
            .iter()
            .zip(&pkt.layers)
            .position(|(s, l)| s.kind != l.kind)?;
        if pkt.layers[i].kind != "raw" {
            return None;
        }
        let parent = pkt.layers[..i]
            .iter()
            .rev()
            .find(|l| l.kind == "ipv4" || l.kind == "ipv6");
        let later_fragment =
            i > 0 && pkt.layers[i - 1].kind == "ipv6_frag" && uint(pkt, i - 1, "frag_offset") != 0;
        if later_fragment {
            return Some(Self::InsideLaterFragment);
        }
        match (t.spans[i].kind, parent.map(|l| l.kind.as_str())) {
            (k @ ("ah" | "igmp" | "macsec"), _) => Some(Self::NotImplemented(k)),
            ("icmp", Some("ipv6")) | ("icmpv6", Some("ipv4")) => Some(Self::IcmpWrongFamily),
            (_, Some("ipv6")) => {
                let ip = pkt.layers[..i].iter().rposition(|l| l.kind == "ipv6")?;
                // Only the layer immediately after the IPv6 header is explained by its zero
                // payload length; a mismatch deeper in the stack is a real discrepancy.
                if i != ip + 1 {
                    return None;
                }
                let captured =
                    Registry::standard().dissect("ethernet", frame, &DissectOptions::default());
                let flagged = captured.anomalies().iter().any(|(_, a)| {
                    matches!(a, Anomaly::LengthMismatch { field, declared: 0, .. } if field == "payload_len")
                });
                let empty_raw = our_span(pkt, i).is_some_and(|(s, e)| s == e);
                (uint(pkt, ip, "payload_len") == 0
                    && pkt.layers[ip].trailer.is_some()
                    && flagged
                    && empty_raw)
                    .then_some(Self::ZeroPayloadLen)
            }
            _ => None,
        }
    }
}

// --- The Tear corpus ------------------------------------------------------------------------

fn corpus() -> Vec<(String, Vec<u8>)> {
    let text = include_str!("../../../test/tear/wire-corpus.ts");
    let block = text
        .split_once("export const corpus")
        .and_then(|(_, rest)| rest.split_once("\n};"))
        .expect("a corpus block")
        .0;
    block
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.trim().split_once(": \"")?;
            let hex = rest.strip_suffix("\",")?;
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Some((key.to_string(), bytes))
        })
        .collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Found by `corrupted_corpus_frames_agree_or_explain`, in CI and in long runs: corpus frames
/// corrupted so a header names AH, IGMP or MACsec, with bytes after it that etherparse can't
/// read as one. comb-wire keeps those bytes as `raw` and has nothing to say about them.
#[test]
fn rejections_inside_undecoded_protocols_are_explained() {
    for text in [
        // `srh_udp6`, routing header's next header 51 (AH).
        "33330000000100112233445586dd60000000003a2b40000000000000000000000000000000010000
         00000000000000000000000000033304040101000000000000000000000000000000000000020000
         000000000000000000000000000314e900350012bce868656c6c6f2077697265",
        // `hop_frag_udp6`, hop-by-hop header's next header 2 (IGMP).
        "33330000000100112233445586dd6000000000220040000000000000000000000000000000010000
         00000000000000000000000000020200010400000000110000001234567814e900350012bce86865
         6c6c6f2077697265",
        // A VLAN frame with the EtherType changed to 0x88e5 (MACsec).
        "ffffffffffff00112233445588e500648100a0c808004500002612344000401114910a0000010a00
         000214e900350012a8e868656c6c6f2077697265",
    ] {
        let frame = unhex(text);
        let e = SlicedPacket::from_ethernet(&frame).unwrap_err();
        let pkt = dissect(&frame);
        assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
        assert!(
            matches!(
                Rejection::classify(&e, &frame, &pkt),
                Some(Rejection::NoLayer)
            ),
            "{e:?}"
        );
        check_any(&frame).unwrap();
    }
}

/// Found by a long run of `corrupted_corpus_frames_agree_or_explain`: `hop_frag_udp6` with the
/// IPv6 next header changed to 44, so the hop-by-hop bytes read as a fragment header with a
/// nonzero offset whose own next header is 44 again.
#[test]
fn headers_inside_a_later_fragment_are_explained() {
    let frame = unhex(
        "33330000000100112233445586dd6000000000222c40000000000000000000000000000000010000
         00000000000000000000000000022c00010400000000110000001234567814e900350012bce86865
         6c6c6f2077697265",
    );
    let p = SlicedPacket::from_ethernet(&frame).unwrap();
    let pkt = dissect(&frame);
    assert!(agree(&frame, &p, &pkt).is_err());
    assert!(matches!(
        Disagreement::classify(&frame, &p, &pkt),
        Some(Disagreement::InsideLaterFragment)
    ));
}

#[test]
fn corpus_frames_agree() {
    let frames = corpus();
    assert!(frames.len() >= 10, "corpus not found");
    for (name, frame) in frames {
        let pkt = dissect(&frame);
        match SlicedPacket::from_ethernet(&frame) {
            Ok(p) => {
                if let Err(e) = agree(&frame, &p, &pkt) {
                    panic!("{name}: {e}\n{pkt:#?}");
                }
            }
            Err(e) => assert!(
                !pkt.anomalies().is_empty() || Rejection::classify(&e, &frame, &pkt).is_some(),
                "{name}: etherparse rejects ({e:?}) and comb-wire reports nothing"
            ),
        }
    }
}

#[path = "support/pcap.rs"]
mod pcap;

/// Real kernel traffic (`testdata/pcap/`): etherparse accepts every frame and agrees exactly.
#[test]
fn captured_frames_agree() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pcap");
    let mut n = 0;
    for (file, frames) in pcap::read_dir(&dir) {
        for (i, frame) in frames.iter().enumerate() {
            let pkt = dissect(frame);
            let theirs = SlicedPacket::from_ethernet(frame)
                .unwrap_or_else(|e| panic!("{file} #{i}: etherparse rejects ({e:?})"));
            if let Err(e) = agree(frame, &theirs, &pkt) {
                panic!("{file} #{i}: {e}\n{pkt:#?}");
            }
            n += 1;
        }
    }
    assert!(n >= 100, "only {n} captured frames");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
#[ignore = "a survey: run with --ignored --nocapture to list how corrupted frames are explained"]
fn survey() {
    use std::collections::BTreeMap;
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut buckets: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for _ in 0..200_000 {
        let r = rnd();
        let vlan = (r & 1 == 0).then_some((r >> 8) as u16);
        let net = if r & 2 == 0 {
            Net::V4 {
                ttl: (r >> 16) as u8,
                src: [10, 0, 0, 1],
                dst: [10, 0, 0, 2],
            }
        } else {
            Net::V6 {
                hop: (r >> 16) as u8,
                src: [1; 16],
                dst: [2; 16],
            }
        };
        let t = match (r >> 4) % 3 {
            0 => Transport::Udp { src: 1, dst: 2 },
            1 => Transport::Tcp {
                src: 1,
                dst: 2,
                seq: 3,
                ack: Some(4),
                win: 5,
                syn: true,
                psh: false,
            },
            _ => Transport::IcmpEcho {
                id: 1,
                seq: 2,
                reply: false,
            },
        };
        let payload = vec![0xab; (r >> 24) as usize % 40];
        let mut frame = build(vlan, &net, &t, &payload);
        for _ in 0..1 + rnd() % 3 {
            let at = rnd() as usize % frame.len();
            frame[at] = rnd() as u8;
        }
        if rnd() % 3 == 0 {
            let c = rnd() as usize % (frame.len() + 1);
            frame.truncate(c);
        }
        let pkt = dissect(&frame);
        let key = match SlicedPacket::from_ethernet(&frame) {
            Ok(p) => match agree(&frame, &p, &pkt) {
                Ok(()) => continue,
                Err(e) => match Disagreement::classify(&frame, &p, &pkt) {
                    Some(why) => format!("explained {why:?}"),
                    None => format!("DISAGREE {e}"),
                },
            },
            Err(e) => {
                if !pkt.anomalies().is_empty() {
                    continue;
                }
                if let Some(why) = Rejection::classify(&e, &frame, &pkt) {
                    let e = buckets
                        .entry(format!("explained {why:?}"))
                        .or_insert((0, hex(&frame)));
                    e.0 += 1;
                    continue;
                }
                let s = format!("{e:?}");
                format!("REJECT-SILENT {}", &s[..s.len().min(90)])
            }
        };
        let e = buckets.entry(key).or_insert((0, hex(&frame)));
        e.0 += 1;
    }
    for (k, (n, ex)) in buckets {
        println!("{n:6}  {k}\n        e.g. {ex}");
    }
}
