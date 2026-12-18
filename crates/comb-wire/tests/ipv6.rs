//! IPv6 and its extension headers (MOON-405): chains, the final destination behind a routing
//! header, fragments, options alignment, and the byte-exact round trip.
//!
//! The UDP checksum 0xbce8 (from an independent Python RFC 1071 implementation) is for
//! `::1:5353 → ::2:53`, "hello wire". It must come out the same whatever extension headers sit
//! between, as long as the final destination is `::2`.

use comb_wire::{
    Anomaly, BuildError, DissectOptions, FieldState, Hex, OptionItem, OptionList, Packet, Registry,
    SliceBy, Value,
};
use proptest::prelude::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn addr(last: u8) -> Vec<u8> {
    let mut a = vec![0; 15];
    a.push(last);
    a
}

const UDP: &str = "14e900350012bce868656c6c6f2077697265";

/// An IPv6 header to `dst`, then `ext` (extension headers), then the UDP datagram.
fn frame(first_next: u8, dst: u8, ext: &[u8]) -> Vec<u8> {
    let udp = hex(UDP);
    let payload_len = (ext.len() + udp.len()) as u16;
    let mut f = vec![0x60, 0, 0, 0];
    f.extend(payload_len.to_be_bytes());
    f.extend([first_next, 64]);
    f.extend(addr(1));
    f.extend(addr(dst));
    f.extend(ext);
    f.extend(udp);
    f
}

fn dissect(frame: &[u8]) -> Packet {
    Registry::standard().dissect("ipv6", frame, &DissectOptions::default())
}

fn kinds(pkt: &Packet) -> Vec<&str> {
    pkt.layers.iter().map(|l| l.kind.as_str()).collect()
}

fn uint(pkt: &Packet, path: &str) -> u64 {
    pkt.field(path).unwrap().value.as_uint().unwrap()
}

fn assert_exact(pkt: &Packet, frame: &[u8]) {
    assert_eq!(Registry::standard().build(pkt).unwrap(), frame);
}

#[test]
fn plain_ipv6_over_ethernet() {
    let mut f = hex("ffffffffffff 001122334455 86dd");
    f.extend(frame(17, 2, &[]));
    let pkt = Registry::standard().dissect("ethernet", &f, &DissectOptions::default());
    assert_eq!(kinds(&pkt), ["ethernet", "ipv6", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(uint(&pkt, "ipv6.payload_len"), 18);
    assert_exact(&pkt, &f);
}

#[test]
fn hop_by_hop_router_alert() {
    // next 17, hdr_ext_len 0, router alert (5, 2 bytes: MLD), PadN with no data.
    let f = frame(0, 2, &hex("1100 05020000 0100"));
    let pkt = dissect(&f);
    assert_eq!(kinds(&pkt), ["ipv6", "ipv6_hop", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    let opts = pkt
        .field("ipv6_hop.options")
        .unwrap()
        .value
        .as_options()
        .unwrap();
    let kinds: Vec<u8> = opts.items.iter().map(|i| i.kind).collect();
    assert_eq!(kinds, [5, 1]);
    assert_eq!(uint(&pkt, "udp.checksum"), 0xbce8);
    assert_exact(&pkt, &f);
}

#[test]
fn a_chain_of_extension_headers() {
    // hop-by-hop → destination options → fragment (whole packet: offset 0, m 0) → UDP.
    let ext = hex("3c00 010400000000   2c00 010400000000   1100 0000 12345678");
    let f = frame(0, 2, &ext);
    let pkt = dissect(&f);
    assert_eq!(
        kinds(&pkt),
        ["ipv6", "ipv6_hop", "ipv6_dst", "ipv6_frag", "udp", "raw"]
    );
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(uint(&pkt, "ipv6_frag.ident"), 0x1234_5678);
    assert_eq!(uint(&pkt, "udp.checksum"), 0xbce8);
    assert_exact(&pkt, &f);
}

/// A segment routing header with one segment left: next hop ::3, final destination ::2.
fn srh(segments_left: u8) -> Vec<u8> {
    let mut h = vec![17, 4, 4, segments_left, 1, 0, 0, 0];
    h.extend(addr(2));
    h.extend(addr(3));
    h
}

#[test]
fn routing_header_points_the_pseudo_header_at_the_final_destination() {
    let f = frame(43, 3, &srh(1));
    let pkt = dissect(&f);
    assert_eq!(kinds(&pkt), ["ipv6", "ipv6_route", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(uint(&pkt, "ipv6_route.hdr_ext_len"), 4);
    assert_eq!(
        uint(&pkt, "udp.checksum"),
        0xbce8,
        "computed for ::2, not ::3"
    );
    assert_exact(&pkt, &f);

    // Arrived (segments left 0): `dst` now holds the final destination, ::2.
    let f = frame(43, 2, &srh(0));
    let pkt = dissect(&f);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
}

#[test]
fn fragments() {
    // First fragment with more to come: the UDP checksum and length can't be judged.
    let mut f = frame(44, 2, &hex("1100 0001 0000002a"));
    f.truncate(40 + 8 + 12);
    f[4..6].copy_from_slice(&20u16.to_be_bytes());
    let pkt = dissect(&f);
    assert_eq!(kinds(&pkt), ["ipv6", "ipv6_frag", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    for path in ["udp.len", "udp.checksum"] {
        assert_eq!(
            pkt.field(path).unwrap().state,
            FieldState::PreserveStale,
            "{path}"
        );
    }
    assert_exact(&pkt, &f);

    // A later fragment carries no UDP header.
    let f = frame(44, 2, &hex("1100 0008 0000002a"));
    assert_eq!(kinds(&dissect(&f)), ["ipv6", "ipv6_frag", "raw"]);
}

#[test]
fn payload_length_lies_in_both_views() {
    let r = Registry::standard();
    let mut f = frame(17, 2, &[]);
    f[4..6].copy_from_slice(&10u16.to_be_bytes());
    let captured = r.dissect("ipv6", &f, &DissectOptions::default());
    assert!(captured.anomalies().iter().any(|(_, a)| matches!(
        a,
        Anomaly::LengthMismatch { field, declared: 10, actual: 18 } if field == "payload_len"
    )));
    let declared = r.dissect(
        "ipv6",
        &f,
        &DissectOptions {
            slice_by: SliceBy::Declared,
            ..DissectOptions::default()
        },
    );
    assert_eq!(
        declared.layers[0].trailer.as_ref().map(|t| t.0.len()),
        Some(8)
    );
    assert_exact(&captured, &f);
    assert_exact(&declared, &f);
}

#[test]
fn options_must_keep_the_header_a_multiple_of_eight() {
    let r = Registry::standard();
    let mut pkt = dissect(&frame(0, 2, &hex("1100 05020000 0100")));
    let five = OptionList {
        items: vec![OptionItem {
            kind: 5,
            len: None,
            data: Some(Hex(vec![0, 0, 0])),
        }],
        pad: Hex::default(),
    };
    pkt.set("ipv6_hop.options", Value::Options(five)).unwrap();
    assert!(matches!(
        r.build(&pkt),
        Err(BuildError::BadValue { ref field, .. }) if field == "hdr_ext_len"
    ));
}

#[test]
fn tunnels_both_ways() {
    // IPv4 in IPv6 (next header 4), and IPv6 in IPv4 (proto 41).
    let inner4 = hex("4500 001c 0000 0000 4001 0000 0a000001 0a000002 0800f7ff00000000");
    let mut f = vec![0x60, 0, 0, 0, 0, 28, 4, 64];
    f.extend(addr(1));
    f.extend(addr(2));
    f.extend(&inner4);
    let pkt = dissect(&f);
    assert_eq!(&kinds(&pkt)[..2], ["ipv6", "ipv4"]);
    assert_exact(&pkt, &f);

    let inner6 = frame(17, 2, &[]);
    let mut f = hex("4500 0000 0000 0000 4029 0000 0a000001 0a000002");
    f.extend(&inner6);
    let total = (f.len() as u16).to_be_bytes();
    f[2..4].copy_from_slice(&total);
    let pkt = Registry::standard().dissect("ipv4", &f, &DissectOptions::default());
    assert_eq!(kinds(&pkt), ["ipv4", "ipv6", "udp", "raw"]);
    assert_eq!(
        uint(&pkt, "udp.checksum"),
        0xbce8,
        "inner IPv6 supplies the pseudo-header"
    );
}

#[test]
fn schemas_exist() {
    let r = Registry::standard();
    for name in ["ipv6", "ipv6_hop", "ipv6_route", "ipv6_frag", "ipv6_dst"] {
        assert_eq!(r.get(name).unwrap().json_schema()["title"], name);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn any_ipv6_chain_round_trips(
        next in prop_oneof![Just(0u8), Just(43), Just(44), Just(60), Just(6), Just(17), Just(58), Just(59), any::<u8>()],
        payload_len in prop_oneof![Just(None), any::<u16>().prop_map(Some)],
        body in proptest::collection::vec(any::<u8>(), 0..160),
        slice_by in prop_oneof![Just(SliceBy::Captured), Just(SliceBy::Declared)],
    ) {
        let mut f = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        f.extend(addr(1));
        f.extend(addr(2));
        let len = payload_len.unwrap_or(body.len() as u16);
        f[4..6].copy_from_slice(&len.to_be_bytes());
        f.extend(body);
        let r = Registry::standard();
        let pkt = r.dissect("ipv6", &f, &DissectOptions { slice_by, ..DissectOptions::default() });
        prop_assert_eq!(r.build(&pkt).unwrap(), f.clone());
        let back: Packet = serde_json::from_str(&serde_json::to_string(&pkt).unwrap()).unwrap();
        prop_assert_eq!(r.build(&back).unwrap(), f);
    }
}

#[test]
fn forty_destination_options_headers() {
    // Each: next 60 (another one), hdr_ext_len 0, PadN with 4 bytes. The last points at UDP.
    let mut ext = Vec::new();
    for i in 0..40 {
        ext.extend([if i == 39 { 17 } else { 60 }, 0, 1, 4, 0, 0, 0, 0]);
    }
    let f = frame(60, 2, &ext);
    let r = Registry::standard();

    // The default depth limit (32) stops early and keeps the rest as raw, still byte-exact.
    let pkt = r.dissect("ipv6", &f, &DissectOptions::default());
    assert_eq!(pkt.layers.len(), 32);
    assert!(matches!(
        pkt.layers[31].anomalies[..],
        [Anomaly::DepthLimit { max: 32 }]
    ));
    assert_eq!(r.build(&pkt).unwrap(), f);

    // With room for the whole chain, UDP is reached and its checksum still holds.
    let deep = DissectOptions {
        max_layers: 64,
        ..DissectOptions::default()
    };
    let pkt = r.dissect("ipv6", &f, &deep);
    assert_eq!(pkt.layers.len(), 1 + 40 + 2);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(uint(&pkt, "udp.checksum"), 0xbce8);
    assert_eq!(r.build(&pkt).unwrap(), f);
}

#[test]
fn srh_with_more_segments_left_than_segments() {
    // segments_left 9 with two segments: still uses segment 0 as the final destination, and the
    // frame round-trips.
    let f = frame(43, 3, &srh(9));
    let pkt = dissect(&f);
    assert_eq!(uint(&pkt, "ipv6_route.segments_left"), 9);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_exact(&pkt, &f);
}

#[test]
fn home_address_option_supplies_the_pseudo_header_source() {
    // PadN aligns the Home Address option at 8n+6. The care-of address on the wire
    // is ::3, but the UDP checksum was computed with the home address ::1.
    let mut ext = hex("1102 01020000 c910");
    ext.extend(addr(1));
    let mut f = frame(60, 2, &ext);
    f[23] = 3;
    let pkt = dissect(&f);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_exact(&pkt, &f);
}

#[test]
fn mobile_ipv6_addresses_stay_with_their_enclosing_packet() {
    // Outer destination options and type 2 route must not override the inner addresses.
    let mut ext = hex("2b02 01020000 c910");
    ext.extend(addr(7));
    ext.extend(hex("2902 0201 00000000"));
    ext.extend(addr(8));
    ext.extend(&frame(17, 2, &[])[..40]);
    let f = frame(60, 3, &ext);
    let pkt = dissect(&f);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_exact(&pkt, &f);
}

#[test]
fn type_zero_and_type_two_routes_use_the_last_address() {
    for mut ext in [hex("1104 0002 00000000"), hex("1102 0201 00000000")] {
        if ext[2] == 0 {
            ext.extend(addr(4));
        }
        ext.extend(addr(2));
        let f = frame(43, 3, &ext);
        let pkt = dissect(&f);
        assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
        assert_exact(&pkt, &f);
    }
}

#[test]
fn declared_boundary_cuts_a_routing_header_before_the_trailer() {
    let mut ext = hex("2b00 010400000000");
    ext.extend(srh(1));
    let mut f = frame(60, 3, &ext);
    f[4..6].copy_from_slice(&21u16.to_be_bytes());
    let pkt = Registry::standard().dissect(
        "ipv6",
        &f,
        &DissectOptions {
            slice_by: SliceBy::Declared,
            ..DissectOptions::default()
        },
    );
    assert_eq!(kinds(&pkt), ["ipv6", "ipv6_dst", "ipv6_route"]);
    assert_eq!(
        pkt.field("ipv6_route.hdr_ext_len").unwrap().state,
        FieldState::Pinned
    );
    assert_eq!(pkt.layers[0].trailer.as_ref().unwrap().0, f[61..]);
    assert_exact(&pkt, &f);
}

#[test]
fn outer_first_fragment_keeps_inner_routed_udp_stale() {
    let mut ext = hex("2900 0001 0000002a");
    ext.extend(&frame(43, 3, &srh(1))[..80]);
    let mut f = frame(44, 2, &ext);
    f.truncate(40 + 8 + 80 + 16);
    f[4..6].copy_from_slice(&104u16.to_be_bytes());
    let pkt = dissect(&f);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    for path in ["udp.len", "udp.checksum"] {
        assert_eq!(pkt.field(path).unwrap().state, FieldState::PreserveStale);
    }
    assert_exact(&pkt, &f);
}
