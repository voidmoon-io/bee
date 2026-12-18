//! ICMP and ICMPv6 with NDP and MLD (MOON-406). Expected checksums come from an independent
//! Python RFC 1071 implementation.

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

fn dissect(first: &str, frame: &[u8]) -> Packet {
    Registry::standard().dissect(first, frame, &DissectOptions::default())
}

fn kinds(pkt: &Packet) -> Vec<&str> {
    pkt.layers.iter().map(|l| l.kind.as_str()).collect()
}

fn uint(pkt: &Packet, path: &str) -> u64 {
    pkt.field(path).unwrap().value.as_uint().unwrap()
}

fn assert_clean_and_exact(pkt: &Packet, frame: &[u8]) {
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(Registry::standard().build(pkt).unwrap(), frame);
}

/// 10.0.0.1 → 10.0.0.2 echo request, id 0x1234, seq 1, "ping". ICMP checksum 0x06fa.
const ECHO4: &str = "4500002012340000400154a70a0000010a000002 080006fa1234000170696e67";

/// 10.0.0.2 → 10.0.0.1 port unreachable, quoting the header and first 8 bytes of a 38-byte
/// UDP datagram. ICMP checksum 0x3ee4.
const UNREACH4: &str = "45000038123400004001548f0a0000020a000001 03033ee400000000
    4500002612344000401114910a0000010a000002 14e900350012a8e8";

/// ::1 → ::2 echo request, id 0x1234, seq 1, "ping". ICMPv6 checksum 0x8eb0.
const ECHO6: &str =
    "60000000000c3a40 00000000000000000000000000000001 00000000000000000000000000000002
    80008eb01234000170696e67";

/// ::1 → ::2 neighbor solicitation for ::2 with a source link-layer address option.
/// Checksum 0x1106.
const NS: &str =
    "6000000000203aff 00000000000000000000000000000001 00000000000000000000000000000002
    87001106 00000000 00000000000000000000000000000002 0101001122334455";

/// ::1 → ::2 router advertisement: hop limit 64, M set, lifetime 1800, a prefix information
/// option for 2001:db8::/64, and an MTU option of 1500. Checksum 0x2be6.
const RA: &str =
    "6000000000383aff 00000000000000000000000000000001 00000000000000000000000000000002
    86002be6 40800708 00000000 00000000
    030440c000015180000038400000000020010db8000000000000000000000000
    0501000000 0005dc";

/// ::2 → ::1 packet too big (MTU 1280), quoting 48 bytes of a 58-byte UDP/IPv6 datagram.
/// Checksum 0xb51c.
const PTB: &str =
    "6000000000383a40 00000000000000000000000000000002 00000000000000000000000000000001
    0200b51c 00000500
    6000000000121140 00000000000000000000000000000001 00000000000000000000000000000002
    14e900350012bce8";

#[test]
fn icmp_echo() {
    let f = hex(ECHO4);
    let pkt = dissect("ipv4", &f);
    assert_eq!(kinds(&pkt), ["ipv4", "icmp", "icmp_echo", "raw"]);
    assert_eq!(uint(&pkt, "icmp.checksum"), 0x06fa);
    assert_eq!(uint(&pkt, "icmp_echo.id"), 0x1234);
    assert_clean_and_exact(&pkt, &f);
}

#[test]
fn icmp_error_quotes_are_not_called_lies() {
    let f = hex(UNREACH4);
    let pkt = dissect("ipv4", &f);
    assert_eq!(kinds(&pkt), ["ipv4", "icmp", "icmp_unreach", "ipv4", "udp"]);
    assert_eq!(uint(&pkt, "icmp.checksum"), 0x3ee4);
    // The quote is cut short: its total length, UDP length and UDP checksum describe bytes that
    // aren't here. Kept as sent, not judged.
    for path in ["ipv4[1].total_len", "udp.len", "udp.checksum"] {
        assert_eq!(
            pkt.field(path).unwrap().state,
            FieldState::PreserveStale,
            "{path}"
        );
    }
    // The quoted IP header itself is whole, so its checksum is still checked.
    assert_eq!(
        pkt.field("ipv4[1].checksum").unwrap().state,
        FieldState::Auto
    );
    assert_clean_and_exact(&pkt, &f);
}

#[test]
fn a_bad_checksum_inside_a_quote_header_is_still_caught() {
    let mut f = hex(UNREACH4);
    f[28 + 10] ^= 0xff; // the quoted IPv4 header checksum
    let pkt = dissect("ipv4", &f);
    let bad: Vec<String> = pkt
        .anomalies()
        .into_iter()
        .filter(|(_, a)| matches!(a, Anomaly::BadChecksum { .. }))
        .map(|(l, _)| l)
        .collect();
    // The ICMP checksum covers the quote, so it breaks too.
    assert_eq!(bad, ["icmp", "ipv4[1]"]);
}

#[test]
fn editing_a_message_recomputes_its_checksum() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &hex(ECHO4));
    pkt.set("icmp_echo.seq", Value::Uint(2)).unwrap();
    let built = r.build(&pkt).unwrap();
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
    assert_ne!(uint(&again, "icmp.checksum"), 0x06fa);
}

#[test]
fn icmpv6_echo() {
    let f = hex(ECHO6);
    let pkt = dissect("ipv6", &f);
    assert_eq!(kinds(&pkt), ["ipv6", "icmpv6", "icmpv6_echo", "raw"]);
    assert_eq!(uint(&pkt, "icmpv6.checksum"), 0x8eb0);
    assert_clean_and_exact(&pkt, &f);
}

#[test]
fn neighbor_solicitation() {
    let f = hex(NS);
    let pkt = dissect("ipv6", &f);
    assert_eq!(kinds(&pkt), ["ipv6", "icmpv6", "ndp_ns"]);
    assert_eq!(uint(&pkt, "icmpv6.checksum"), 0x1106);
    let opts = pkt
        .field("ndp_ns.options")
        .unwrap()
        .value
        .as_options()
        .unwrap();
    assert_eq!(
        opts.items,
        [OptionItem {
            kind: 1,
            len: None,
            data: Some(Hex(hex("001122334455"))),
        }]
    );
    assert_clean_and_exact(&pkt, &f);
}

#[test]
fn router_advertisement() {
    let f = hex(RA);
    let pkt = dissect("ipv6", &f);
    assert_eq!(kinds(&pkt), ["ipv6", "icmpv6", "ndp_ra"]);
    assert_eq!(uint(&pkt, "icmpv6.checksum"), 0x2be6);
    assert_eq!(uint(&pkt, "ndp_ra.managed"), 1);
    assert_eq!(uint(&pkt, "ndp_ra.router_lifetime"), 1800);
    let opts = pkt
        .field("ndp_ra.options")
        .unwrap()
        .value
        .as_options()
        .unwrap();
    let shape: Vec<(u8, usize)> = opts
        .items
        .iter()
        .map(|i| (i.kind, i.data.as_ref().map_or(0, |d| d.0.len())))
        .collect();
    assert_eq!(shape, [(3, 30), (5, 6)]);
    assert_clean_and_exact(&pkt, &f);
}

#[test]
fn ndp_option_lengths_are_in_eight_byte_units() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv6", &hex(NS));

    // Length 0 is invalid in NDP (it would loop forever in a naive parser).
    let zero = OptionList {
        items: vec![OptionItem {
            kind: 1,
            len: Some(0),
            data: None,
        }],
        pad: Hex::default(),
    };
    pkt.set("ndp_ns.options", Value::Options(zero)).unwrap();
    for f in ["ipv6.payload_len", "icmpv6.checksum"] {
        pkt.auto(f).unwrap();
    }
    let built = r.build(&pkt).unwrap();
    let again = r.dissect("ipv6", &built, &DissectOptions::default());
    assert!(again.anomalies().iter().any(|(_, a)| matches!(
        a,
        Anomaly::LengthMismatch { field, declared: 0, .. } if field == "options[0].len"
    )));
    assert_eq!(r.build(&again).unwrap(), built);

    // Data that doesn't make a whole number of 8-byte units has no correct length.
    let odd = OptionList {
        items: vec![OptionItem {
            kind: 1,
            len: None,
            data: Some(Hex(vec![0; 5])),
        }],
        pad: Hex::default(),
    };
    pkt.set("ndp_ns.options", Value::Options(odd)).unwrap();
    let err = r.build(&pkt).unwrap_err();
    assert!(matches!(err, BuildError::BadValue { .. }));
    assert!(err.to_string().contains("8-byte units"));
}

#[test]
fn packet_too_big_quotes_ipv6() {
    let f = hex(PTB);
    let pkt = dissect("ipv6", &f);
    assert_eq!(
        kinds(&pkt),
        ["ipv6", "icmpv6", "icmpv6_too_big", "ipv6", "udp"]
    );
    assert_eq!(uint(&pkt, "icmpv6.checksum"), 0xb51c);
    assert_eq!(uint(&pkt, "icmpv6_too_big.mtu"), 1280);
    for path in ["ipv6[1].payload_len", "udp.len", "udp.checksum"] {
        assert_eq!(
            pkt.field(path).unwrap().state,
            FieldState::PreserveStale,
            "{path}"
        );
    }
    assert_clean_and_exact(&pkt, &f);
}

#[test]
fn mld_report() {
    // MLDv1 report for ff02::1:3 (no checksum check here: built with Auto, then re-dissected).
    let r = Registry::standard();
    let mut pkt = dissect("ipv6", &hex(ECHO6));
    pkt.layers.truncate(2);
    pkt.set("icmpv6.type", Value::Uint(131)).unwrap();
    pkt.layers
        .push(dissect("mld", &hex("0000 0000 ff020000000000000000000000010003")).layers[0].clone());
    pkt.auto("ipv6.payload_len").unwrap();
    pkt.auto("icmpv6.checksum").unwrap();
    let built = r.build(&pkt).unwrap();
    let again = r.dissect("ipv6", &built, &DissectOptions::default());
    assert_eq!(kinds(&again), ["ipv6", "icmpv6", "mld"]);
    assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
}

#[test]
fn schemas_exist() {
    let r = Registry::standard();
    for name in [
        "icmp",
        "icmp_echo",
        "icmp_unreach",
        "icmpv6",
        "ndp_ra",
        "ndp_na",
        "mld",
    ] {
        assert_eq!(r.get(name).unwrap().json_schema()["title"], name);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn any_icmp_message_round_trips(
        v6 in any::<bool>(),
        ty in prop_oneof![Just(0u8), Just(3), Just(5), Just(8), Just(11), Just(12), Just(2),
                          Just(128), Just(130), Just(133), Just(134), Just(135), Just(136),
                          Just(137), Just(143), any::<u8>()],
        body in proptest::collection::vec(any::<u8>(), 0..120),
        slice_by in prop_oneof![Just(SliceBy::Captured), Just(SliceBy::Declared)],
    ) {
        let mut f = if v6 {
            let mut h = hex("60000000 0000 3a40");
            h.extend([0u8; 32]);
            h
        } else {
            hex("4500 0000 0000 0000 4001 0000 0a000001 0a000002")
        };
        let hdr = f.len();
        f.extend([ty, 0, 0, 0]);
        f.extend(body);
        if v6 {
            let len = ((f.len() - hdr) as u16).to_be_bytes();
            f[4..6].copy_from_slice(&len);
        } else {
            let len = (f.len() as u16).to_be_bytes();
            f[2..4].copy_from_slice(&len);
        }
        let r = Registry::standard();
        let first = if v6 { "ipv6" } else { "ipv4" };
        let pkt = r.dissect(first, &f, &DissectOptions { slice_by, ..DissectOptions::default() });
        prop_assert_eq!(r.build(&pkt).unwrap(), f.clone());
        let back: Packet = serde_json::from_str(&serde_json::to_string(&pkt).unwrap()).unwrap();
        prop_assert_eq!(r.build(&back).unwrap(), f);
    }
}

#[test]
fn router_advertisement_with_a_zero_length_option() {
    // The MTU option's length byte set to 0: flagged, and the frame still round-trips.
    let r = Registry::standard();
    let mut f = hex(RA);
    let mtu_len = f.len() - 7;
    assert_eq!(f[mtu_len - 1], 5, "MTU option kind");
    f[mtu_len] = 0;
    let pkt = r.dissect("ipv6", &f, &DissectOptions::default());
    assert!(pkt.anomalies().iter().any(|(_, a)| matches!(
        a,
        Anomaly::LengthMismatch { field, declared: 0, .. } if field == "options[1].len"
    )));
    assert_eq!(r.build(&pkt).unwrap(), f);
}

#[test]
fn error_quoting_a_truncated_extension_header_chain() {
    // Time exceeded quoting an IPv6 packet whose hop-by-hop header claims 16 bytes but is cut at
    // 6: the quote ends inside the chain.
    let r = Registry::standard();
    let mut quote = hex("6000000000201140");
    quote[6] = 0; // next header: hop-by-hop
    quote.extend(addr_pair());
    quote.extend(hex("1101 050200000100")[..6].iter());
    let mut f = hex("6000000000003a40");
    f.extend(addr_pair());
    f.extend(hex("03000000 00000000"));
    f.extend(&quote);
    let len = ((f.len() - 40) as u16).to_be_bytes();
    f[4..6].copy_from_slice(&len);
    let mut pkt = r.dissect("ipv6", &f, &DissectOptions::default());
    pkt.auto("icmpv6.checksum").unwrap();
    let f = r.build(&pkt).unwrap();

    let pkt = r.dissect("ipv6", &f, &DissectOptions::default());
    assert_eq!(
        kinds(&pkt),
        ["ipv6", "icmpv6", "icmpv6_error", "ipv6", "ipv6_hop"]
    );
    // The truncated hop-by-hop header's options are cut short; that is reported, the quoted
    // payload length is not judged, and the bytes survive.
    assert!(
        pkt.anomalies().iter().all(|(l, _)| l == "ipv6_hop"),
        "{:?}",
        pkt.anomalies()
    );
    assert_eq!(
        pkt.field("ipv6[1].payload_len").unwrap().state,
        FieldState::PreserveStale
    );
    assert_eq!(r.build(&pkt).unwrap(), f);
}

fn addr_pair() -> Vec<u8> {
    let mut a = vec![0u8; 15];
    a.push(1);
    a.extend([0u8; 15]);
    a.push(2);
    a
}

#[test]
fn multipart_errors_bound_only_the_declared_quote() {
    let r = Registry::standard();
    for (first, header, kind, words, inner) in [
        ("icmp", "03040000 002005dc", "icmp_unreach", 32, ECHO4),
        ("icmp", "0b000000 00200000", "icmp_error", 32, ECHO4),
        ("icmp", "0c000000 11200000", "icmp_param", 32, ECHO4),
        ("icmpv6", "01000000 10000000", "icmpv6_error", 16, ECHO6),
        ("icmpv6", "03000000 10000000", "icmpv6_error", 16, ECHO6),
    ] {
        let mut frame = hex(header);
        frame.extend(hex(inner));
        frame.resize(8 + 128, 0);
        let extension = hex("20000000 00040101");
        frame.extend(&extension);
        for slice_by in [SliceBy::Captured, SliceBy::Declared] {
            let pkt = r.dissect(
                first,
                &frame,
                &DissectOptions {
                    slice_by,
                    ..Default::default()
                },
            );
            assert_eq!(uint(&pkt, &format!("{kind}.length")), words);
            assert_eq!(
                pkt.layers[1].trailer,
                (slice_by == SliceBy::Declared).then(|| Hex(extension.clone()))
            );
            assert_eq!(r.build(&pkt).unwrap(), frame);
        }
    }
    let source = dissect("icmp", &hex("04000000 00200000"));
    assert_eq!(uint(&source, "icmp_source_quench.unused"), 0x00200000);
}

#[test]
fn quoted_icmpv6_cannot_borrow_a_checksum_context() {
    let r = Registry::standard();
    let mut frame = hex(PTB);
    frame.truncate(48);
    frame.extend(hex(ECHO6));
    for slice_by in [SliceBy::Captured, SliceBy::Declared] {
        let mut pkt = r.dissect(
            "ipv6",
            &frame,
            &DissectOptions {
                slice_by,
                ..Default::default()
            },
        );
        let path = "icmpv6[1].checksum";
        assert_eq!(pkt.field(path).unwrap().state, FieldState::PreserveStale);
        assert_eq!(r.build(&pkt).unwrap(), frame);
        pkt.auto(path).unwrap();
        assert!(r.build(&pkt).unwrap_err().to_string().contains("pin"));
    }
}
