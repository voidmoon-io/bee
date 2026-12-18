//! UDP and TCP (MOON-407): pseudo-header checksums from the enclosing IP layer, the UDP zero
//! rule, fragments, and lies. Expected checksums come from an independent Python RFC 1071
//! implementation, not from this crate.

use comb_wire::{
    Anomaly, BuildError, Dispatch, DispatchEntry, DissectOptions, FieldDesc, FieldKind, FieldState,
    Hex, LayerDesc, LenSpec, OptionItem, OptionList, Packet, Registry, SliceBy, Value,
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

fn assert_exact(r: &Registry, pkt: &Packet, frame: &[u8]) {
    assert_eq!(r.build(pkt).unwrap(), frame);
}

/// 10.0.0.1:12345 → 10.0.0.2:80 SYN with MSS, SACK-permitted, timestamps, NOP, window scale.
/// TCP checksum 0x0373.
const TCP_SYN: &str = "4500003c12344000400614860a0000010a000002
    303900500000000100000000a002ffff03730000
    020405b40402080a000000010000000001030307";

/// 10.0.0.1:5353 → 10.0.0.2:53, "hello wire". UDP checksum 0xa8e8.
const UDP_HELLO: &str = "4500002612344000401114910a0000010a000002
    14e900350012a8e868656c6c6f2077697265";

#[test]
fn tcp_syn_with_options() {
    let frame = hex(TCP_SYN);
    let pkt = dissect("ipv4", &frame);
    assert_eq!(kinds(&pkt), ["ipv4", "tcp"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    let csum = pkt.field("tcp.checksum").unwrap();
    assert_eq!(
        (csum.state, csum.value.clone()),
        (FieldState::Auto, Value::Uint(0x0373))
    );
    assert_eq!(uint(&pkt, "tcp.doff"), 10);
    assert_eq!((uint(&pkt, "tcp.syn"), uint(&pkt, "tcp.ack")), (1, 0));
    let opts = pkt
        .field("tcp.options")
        .unwrap()
        .value
        .as_options()
        .unwrap();
    let kinds: Vec<u8> = opts.items.iter().map(|i| i.kind).collect();
    assert_eq!(kinds, [2, 4, 8, 1, 3]);
    assert_exact(&Registry::standard(), &pkt, &frame);
}

#[test]
fn udp_known_checksum() {
    let frame = hex(UDP_HELLO);
    let pkt = dissect("ipv4", &frame);
    assert_eq!(kinds(&pkt), ["ipv4", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(uint(&pkt, "udp.checksum"), 0xa8e8);
    assert_eq!(uint(&pkt, "udp.len"), 18);
    assert_exact(&Registry::standard(), &pkt, &frame);
}

#[test]
fn changing_the_ip_address_recomputes_the_transport_checksum() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &hex(TCP_SYN));
    pkt.set("ipv4.dst", Value::Bytes(vec![10, 0, 0, 3]))
        .unwrap();
    let built = r.build(&pkt).unwrap();
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
    assert_ne!(uint(&again, "tcp.checksum"), 0x0373);
}

#[test]
fn bad_tcp_checksum_is_pinned_with_the_right_value() {
    let r = Registry::standard();
    let mut frame = hex(TCP_SYN);
    frame[36..38].copy_from_slice(&[0xbe, 0xef]);
    let pkt = dissect("ipv4", &frame);
    let csum = pkt.field("tcp.checksum").unwrap();
    assert_eq!(csum.state, FieldState::Pinned);
    assert_eq!(csum.expected, Some(Value::Uint(0x0373)));
    assert!(matches!(
        pkt.anomalies()[..],
        [(
            _,
            Anomaly::BadChecksum {
                found: 0xbeef,
                expected: 0x0373,
                ..
            }
        )]
    ));
    assert_exact(&r, &pkt, &frame);
}

#[test]
fn udp_zero_checksum_means_none_over_ipv4() {
    let r = Registry::standard();
    let mut frame = hex(UDP_HELLO);
    frame[26..28].copy_from_slice(&[0, 0]);
    let mut pkt = dissect("ipv4", &frame);
    let csum = pkt.field("udp.checksum").unwrap();
    assert_eq!(csum.state, FieldState::Pinned, "kept as sent");
    assert_eq!(csum.expected, Some(Value::Uint(0xa8e8)));
    assert!(
        pkt.anomalies().is_empty(),
        "not a lie: {:?}",
        pkt.anomalies()
    );
    assert_exact(&r, &pkt, &frame);

    pkt.auto("udp.checksum").unwrap();
    assert_eq!(&r.build(&pkt).unwrap()[26..28], &[0xa8, 0xe8]);
}

#[test]
fn udp_computed_zero_is_sent_as_all_ones() {
    // A payload word chosen so the raw ones'-complement checksum comes out 0.
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &hex(UDP_HELLO));
    pkt.set("raw.data", Value::Bytes(vec![0xeb, 0xd4])).unwrap();
    pkt.set("udp.src_port", Value::Uint(1)).unwrap();
    pkt.set("udp.dst_port", Value::Uint(2)).unwrap();
    pkt.auto("ipv4.total_len").unwrap();
    pkt.auto("ipv4.checksum").unwrap();
    let built = r.build(&pkt).unwrap();
    assert_eq!(&built[26..28], &[0xff, 0xff]);
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
}

#[test]
fn without_an_ip_layer_the_checksum_is_kept_but_not_judged() {
    let r = Registry::standard();
    let frame = hex(TCP_SYN)[20..].to_vec();
    let mut pkt = dissect("tcp", &frame);
    assert!(pkt.anomalies().is_empty());
    assert_eq!(
        pkt.field("tcp.checksum").unwrap().state,
        FieldState::PreserveStale
    );
    assert_exact(&r, &pkt, &frame);
    pkt.auto("tcp.checksum").unwrap();
    assert!(matches!(
        r.build(&pkt),
        Err(BuildError::BadValue { ref field, .. }) if field == "checksum"
    ));
}

#[test]
fn first_fragments_do_not_judge_the_transport_checksum() {
    // Set MF: the TCP checksum would cover later fragments too, so it can't be checked.
    let mut frame = hex(TCP_SYN);
    frame[6] = 0x20;
    let pkt = dissect("ipv4", &frame);
    assert_eq!(kinds(&pkt), ["ipv4", "tcp"]);
    assert_eq!(
        pkt.field("tcp.checksum").unwrap().state,
        FieldState::PreserveStale
    );
    // The only anomaly is the IPv4 checksum, which MF changed.
    assert!(matches!(
        pkt.anomalies()[..],
        [(ref l, Anomaly::BadChecksum { .. })] if l == "ipv4"
    ));
}

#[test]
fn christmas_tree_with_zero_data_offset() {
    // SYN+FIN+RST+URG, doff 0: a header that claims to be shorter than itself.
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &hex(TCP_SYN));
    for flag in ["syn", "fin", "rst", "urg"] {
        pkt.set(&format!("tcp.{flag}"), Value::Uint(1)).unwrap();
    }
    pkt.set("tcp.doff", Value::Uint(0)).unwrap();
    let built = r.build(&pkt).unwrap();
    assert_eq!(built[32] >> 4, 0);
    assert_eq!(built[33], 0x27);
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(again.anomalies().iter().any(|(_, a)| matches!(
        a,
        Anomaly::LengthMismatch { field, .. } if field == "doff"
    )));
    assert_exact(&r, &again, &built);
}

#[test]
fn sack_with_a_length_that_is_not_two_plus_eight_n() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &hex(TCP_SYN));
    let mut opts = pkt
        .field("tcp.options")
        .unwrap()
        .value
        .as_options()
        .unwrap()
        .clone();
    // Replace the timestamp option (10 bytes) with a SACK claiming 7 bytes over 8 of data.
    opts.items[2] = OptionItem {
        kind: 5,
        len: Some(7),
        data: Some(Hex(vec![0; 8])),
    };
    pkt.set("tcp.options", Value::Options(opts)).unwrap();
    let built = r.build(&pkt).unwrap();
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    // The 7 desynchronises the list; whatever it parses as, the bytes survive.
    assert_exact(&r, &again, &built);
    assert_eq!(&built[46..48], &[5, 7]);
}

#[test]
fn a_fragment_hides_the_payload_from_every_inner_layer() {
    // Outer IPv4 first fragment (MF) carrying 32 bytes of a 38-byte inner IPv4/UDP datagram.
    let r = Registry::standard();
    let inner = hex(UDP_HELLO);
    let mut frame = hex("4500 0034 0001 2000 4004 0000 0a000009 0a00000a");
    frame.extend(&inner[..32]);
    let mut pkt = r.dissect("ipv4", &frame, &DissectOptions::default());
    pkt.auto("ipv4[0].checksum").unwrap();
    let frame = r.build(&pkt).unwrap();
    let pkt = r.dissect("ipv4", &frame, &DissectOptions::default());
    assert_eq!(kinds(&pkt), ["ipv4", "ipv4", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    for path in ["ipv4[1].total_len", "udp.len", "udp.checksum"] {
        assert_eq!(
            pkt.field(path).unwrap().state,
            FieldState::PreserveStale,
            "{path}"
        );
    }
    // The inner header checksum covers only the header, so it is still checked.
    assert_eq!(
        pkt.field("ipv4[1].checksum").unwrap().state,
        FieldState::Auto
    );
    assert_exact(&r, &pkt, &frame);
}

#[test]
fn udp_length_in_a_first_fragment_is_not_a_lie() {
    // 16 of 18 UDP bytes, MF set.
    let mut frame = hex(UDP_HELLO);
    frame.truncate(36);
    frame[6] = 0x20;
    let mut pkt = dissect("ipv4", &frame);
    pkt.auto("ipv4.checksum").unwrap();
    pkt.auto("ipv4.total_len").unwrap();
    let r = Registry::standard();
    let frame = r.build(&pkt).unwrap();
    let pkt = r.dissect("ipv4", &frame, &DissectOptions::default());
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(
        pkt.field("udp.len").unwrap().state,
        FieldState::PreserveStale
    );
    assert_eq!(uint(&pkt, "udp.len"), 18);
}

/// The UDP_HELLO datagram sent to next hop 10.0.0.3 with a loose source route whose last
/// address, 10.0.0.2, is the final destination. `pointer` 4 means unfinished, 8 finished.
fn source_routed(pointer: u8) -> Vec<u8> {
    source_routed_with(pointer, None)
}

/// The same, with the route option's length byte given: `None` is the correct one.
fn source_routed_with(pointer: u8, len: Option<u8>) -> Vec<u8> {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &hex(UDP_HELLO));
    pkt.set("ipv4.dst", Value::Bytes(vec![10, 0, 0, 3]))
        .unwrap();
    let lsrr = OptionList {
        items: vec![
            OptionItem {
                kind: 131,
                len,
                data: Some(Hex(vec![pointer, 10, 0, 0, 2])),
            },
            OptionItem {
                kind: 0,
                len: None,
                data: None,
            },
        ],
        pad: Hex::default(),
    };
    pkt.set("ipv4.options", Value::Options(lsrr)).unwrap();
    for f in ["ipv4.ihl", "ipv4.total_len", "ipv4.checksum"] {
        pkt.auto(f).unwrap();
    }
    r.build(&pkt).unwrap()
}

#[test]
fn source_routes_use_the_final_destination() {
    let r = Registry::standard();
    let frame = source_routed(4);
    let pkt = r.dissect("ipv4", &frame, &DissectOptions::default());
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(
        uint(&pkt, "udp.checksum"),
        0xa8e8,
        "same as sending to 10.0.0.2"
    );

    // A finished route: the destination field already holds the final destination.
    let frame = source_routed(8);
    let pkt = r.dissect("ipv4", &frame, &DissectOptions::default());
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_ne!(uint(&pkt, "udp.checksum"), 0xa8e8);
}

#[test]
fn malformed_source_routes_name_no_destination() {
    let r = Registry::standard();
    // A length byte claiming two addresses where one is present, and a pointer before the
    // first address: the checksum is for the destination field, 10.0.0.3.
    for frame in [source_routed_with(4, Some(11)), source_routed(3)] {
        let mut pkt = r.dissect("ipv4", &frame, &DissectOptions::default());
        assert_ne!(uint(&pkt, "udp.checksum"), 0xa8e8);
        assert!(
            !pkt.anomalies()
                .iter()
                .any(|(_, a)| matches!(a, Anomaly::BadChecksum { .. })),
            "{:?}",
            pkt.anomalies()
        );
        // A checksum for 10.0.0.2, right for a well-formed route, is wrong here.
        pkt.set("udp.checksum", Value::Uint(0xa8e8)).unwrap();
        let pkt = r.dissect("ipv4", &r.build(&pkt).unwrap(), &DissectOptions::default());
        assert!(
            pkt.anomalies()
                .iter()
                .any(|(_, a)| matches!(a, Anomaly::BadChecksum { .. })),
            "{:?}",
            pkt.anomalies()
        );
    }
}

/// A stand-in for the IPv6 layer (MOON-405), just enough for the pseudo-header.
fn with_ipv6_stub() -> Registry {
    let mut r = Registry::standard();
    let bytes = |name: &str, n: usize| FieldDesc {
        name: name.into(),
        kind: FieldKind::Bytes {
            len: LenSpec::Fixed(n),
        },
        computed: None,
        doc: String::new(),
    };
    r.register(LayerDesc {
        name: "ipv6".into(),
        doc: String::new(),
        fields: vec![
            FieldDesc {
                name: "next".into(),
                kind: FieldKind::Uint { bits: 8 },
                computed: None,
                doc: String::new(),
            },
            bytes("src", 16),
            bytes("dst", 16),
        ],
        next: Some(Dispatch {
            field: "next".into(),
            table: vec![DispatchEntry {
                value: 17,
                layer: "udp".into(),
            }],
            default: None,
            require_zero: Vec::new(),
        }),
    })
    .unwrap();
    r
}

#[test]
fn ipv6_pseudo_header_and_mandatory_udp_checksum() {
    let r = with_ipv6_stub();
    let mut frame = vec![17];
    frame.extend([0u8; 15].iter().chain(&[1]));
    frame.extend([0u8; 15].iter().chain(&[2]));
    frame.extend(hex("14e900350012bce868656c6c6f2077697265"));
    let pkt = r.dissect("ipv6", &frame, &DissectOptions::default());
    assert_eq!(kinds(&pkt), ["ipv6", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(uint(&pkt, "udp.checksum"), 0xbce8);

    // Over IPv6 a zero UDP checksum is a lie, not "none".
    let udp_csum = 1 + 32 + 6;
    frame[udp_csum..udp_csum + 2].copy_from_slice(&[0, 0]);
    let pkt = r.dissect("ipv6", &frame, &DissectOptions::default());
    assert!(matches!(
        pkt.anomalies()[..],
        [(
            _,
            Anomaly::BadChecksum {
                found: 0,
                expected: 0xbce8,
                ..
            }
        )]
    ));
    assert_exact(&r, &pkt, &frame);
}

#[test]
fn transport_schemas() {
    let r = Registry::standard();
    let tcp = r.get("tcp").unwrap().json_schema();
    assert!(tcp["properties"]["checksum"]["description"]
        .as_str()
        .unwrap()
        .contains("pseudo-header"));
    assert!(tcp["properties"]["options"].is_object());
    assert!(r.get("udp").unwrap().json_schema()["properties"]["len"].is_object());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn any_transport_segment_round_trips(
        proto in prop_oneof![Just(6u8), Just(17u8)],
        mf in any::<bool>(),
        total_len in prop_oneof![Just(None), any::<u16>().prop_map(Some)],
        body in proptest::collection::vec(any::<u8>(), 0..120),
        slice_by in prop_oneof![Just(SliceBy::Captured), Just(SliceBy::Declared)],
    ) {
        let mut frame = hex("4500 0000 0001 0000 40");
        frame.push(proto);
        frame.extend(hex("0000 0a000001 0a000002"));
        if mf {
            frame[6] = 0x20;
        }
        frame.extend(body);
        // By default total_len matches the frame; otherwise it lies, either way.
        let total = total_len.unwrap_or(frame.len() as u16);
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let r = Registry::standard();
        let opts = DissectOptions { slice_by, ..DissectOptions::default() };
        let pkt = r.dissect("ipv4", &frame, &opts);
        prop_assert_eq!(r.build(&pkt).unwrap(), frame.clone());
        let json = serde_json::to_string(&pkt).unwrap();
        let back: Packet = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(r.build(&back).unwrap(), frame);
    }
}
