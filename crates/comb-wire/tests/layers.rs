//! Ethernet, 802.1Q, ARP and IPv4 (MOON-403, MOON-404): known frames, deliberate lies, and the
//! byte-exact round trip for anything that starts as Ethernet or IPv4.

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

fn assert_exact(pkt: &Packet, frame: &[u8]) {
    assert_eq!(Registry::standard().build(pkt).unwrap(), frame);
}

const ETH_IPV4: &str = "ffffffffffff 001122334455 0800";

/// The worked example from the IPv4 header checksum article: checksum 0xb861 over a UDP header.
const IPV4_EXAMPLE: &str = "4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7";

/// That header with a 95-byte UDP datagram (8-byte header, no checksum, zero data).
fn ipv4_example() -> Vec<u8> {
    let mut f = hex(IPV4_EXAMPLE);
    f.extend(hex("04d2 0035 005f 0000"));
    f.resize(0x73, 0);
    f
}

#[test]
fn arp_request_over_ethernet() {
    let frame = hex("ffffffffffff 001122334455 0806
         0001 0800 06 04 0001 001122334455 c0a80101 000000000000 c0a80102");
    let pkt = dissect("ethernet", &frame);
    assert_eq!(kinds(&pkt), ["ethernet", "arp"]);
    assert_eq!(uint(&pkt, "arp.oper"), 1);
    assert_eq!(
        pkt.field("arp.tpa").unwrap().value,
        Value::Bytes(vec![192, 168, 1, 2])
    );
    assert!(pkt.anomalies().is_empty());
    assert_exact(&pkt, &frame);
}

#[test]
fn arp_with_lying_address_lengths_still_round_trips() {
    // hlen 200 claims far more than was captured.
    let frame = hex("0001 0800 c8 04 0002 0011223344");
    let pkt = dissect("arp", &frame);
    // sha takes the 5 bytes there are; the other three addresses find nothing left.
    let anomalies = pkt.anomalies();
    assert_eq!(anomalies.len(), 4);
    assert!(matches!(
        anomalies[0].1,
        Anomaly::LengthMismatch {
            declared: 200,
            actual: 5,
            ..
        }
    ));
    assert_exact(&pkt, &frame);
}

#[test]
fn known_ipv4_header_checksum() {
    let frame = ipv4_example();
    let pkt = dissect("ipv4", &frame);
    assert_eq!(kinds(&pkt), ["ipv4", "udp", "raw"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    let csum = pkt.field("ipv4.checksum").unwrap();
    assert_eq!(
        (csum.state, csum.value.clone()),
        (FieldState::Auto, Value::Uint(0xb861))
    );
    assert_eq!(uint(&pkt, "ipv4.ihl"), 5);
    assert_eq!(uint(&pkt, "ipv4.df"), 1);
    assert_exact(&pkt, &frame);
}

#[test]
fn ipv4_edits_recompute_and_pins_lie() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &ipv4_example());
    pkt.set("ipv4.ttl", Value::Uint(1)).unwrap();
    let built = r.build(&pkt).unwrap();
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(again.anomalies().is_empty(), "checksum was recomputed");
    assert_ne!(uint(&again, "ipv4.checksum"), 0xb861);

    pkt.set("ipv4.checksum", Value::Uint(0xdead)).unwrap();
    let built = r.build(&pkt).unwrap();
    assert_eq!(&built[10..12], &[0xde, 0xad]);
    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(matches!(
        again.anomalies()[..],
        [(_, Anomaly::BadChecksum { found: 0xdead, .. })]
    ));
}

#[test]
fn ipv4_options_build_and_dissect() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &ipv4_example());
    // Router alert (kind 148, value 0), then NOP, EOL and one byte of padding: 8 bytes.
    let opts = OptionList {
        items: vec![
            OptionItem {
                kind: 148,
                len: None,
                data: Some(Hex(vec![0, 0])),
            },
            OptionItem {
                kind: 1,
                len: None,
                data: None,
            },
            OptionItem {
                kind: 0,
                len: None,
                data: None,
            },
        ],
        pad: Hex(vec![0, 0]),
    };
    pkt.set("ipv4.options", Value::Options(opts.clone()))
        .unwrap();
    let built = r.build(&pkt).unwrap();
    assert_eq!(built.len(), 0x73 + 8);
    assert_eq!(&built[20..28], &hex("94040000 01 00 0000"));

    let again = r.dissect("ipv4", &built, &DissectOptions::default());
    assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
    assert_eq!(uint(&again, "ipv4.ihl"), 7);
    assert_eq!(uint(&again, "ipv4.total_len"), 0x73 + 8);
    assert_eq!(
        again.field("ipv4.options").unwrap().value,
        Value::Options(opts)
    );
    assert_exact(&again, &built);
}

#[test]
fn ipv4_options_must_keep_the_header_aligned() {
    let r = Registry::standard();
    let mut pkt = dissect("ipv4", &ipv4_example());
    let three = OptionList {
        items: vec![OptionItem {
            kind: 7,
            len: None,
            data: Some(Hex(vec![4])),
        }],
        pad: Hex::default(),
    };
    pkt.set("ipv4.options", Value::Options(three)).unwrap();
    assert!(matches!(
        r.build(&pkt),
        Err(BuildError::BadValue { ref field, .. }) if field == "ihl"
    ));
    // Pinning ihl is the deliberate way to send a misaligned header.
    pkt.set("ipv4.ihl", Value::Uint(6)).unwrap();
    assert_eq!(r.build(&pkt).unwrap().len(), 0x73 + 3);
}

#[test]
fn ipv4_option_lies_are_pinned_and_exact() {
    // ihl 7: options are 8 bytes. Option 0 has len 0 (too short to hold itself); option 1 claims
    // 10 bytes with only 4 left.
    let mut frame = hex("4700 0030 0000 0000 4006 0000 0a000001 0a000002");
    frame.extend(hex("8800 070a 01020304"));
    frame.resize(0x30, 0);
    let pkt = dissect("ipv4", &frame);
    let anomalies: Vec<&Anomaly> = pkt.anomalies().into_iter().map(|(_, a)| a).collect();
    assert!(anomalies.iter().any(|a| matches!(
        a,
        Anomaly::LengthMismatch { field, declared: 0, .. } if field == "options[0].len"
    )));
    assert!(anomalies.iter().any(|a| matches!(
        a,
        Anomaly::OptionTruncated {
            index: 1,
            needed: 10,
            available: 6,
            ..
        }
    )));
    let opts = pkt
        .field("ipv4.options")
        .unwrap()
        .value
        .as_options()
        .unwrap();
    assert_eq!(opts.items[0].len, Some(0));
    assert_eq!(opts.items[1].len, Some(10));
    assert_exact(&pkt, &frame);
}

#[test]
fn qinq_vlan_stack() {
    let mut frame = hex("ffffffffffff 001122334455 88a8 0064 8100 a0c8 0800");
    frame.extend(ipv4_example());
    let pkt = dissect("ethernet", &frame);
    assert_eq!(
        kinds(&pkt),
        ["ethernet", "dot1q", "dot1q", "ipv4", "udp", "raw"]
    );
    assert_eq!(uint(&pkt, "dot1q[0].vid"), 100);
    assert_eq!(uint(&pkt, "dot1q[1].vid"), 200);
    assert_eq!(uint(&pkt, "dot1q[1].pcp"), 5);
    assert_exact(&pkt, &frame);
}

#[test]
fn only_first_fragments_dispatch() {
    // IP-in-IP: proto 4, so a first fragment's payload is another ipv4 layer.
    let inner = ipv4_example();
    let outer = |frag: &str| {
        let mut f = hex(&format!(
            "4500 0087 0001 {frag} 4004 0000 0a000001 0a000002"
        ));
        f.extend(&inner);
        f
    };
    let first = dissect("ipv4", &outer("2000"));
    assert_eq!(kinds(&first), ["ipv4", "ipv4", "udp", "raw"]);
    let later = dissect("ipv4", &outer("0010"));
    assert_eq!(kinds(&later), ["ipv4", "raw"]);
}

#[test]
fn ethernet_padding_in_both_views() {
    // A 20-byte IPv4 header with 8 bytes of payload, padded to the 60-byte Ethernet minimum.
    let mut frame = hex(ETH_IPV4);
    frame.extend(hex(
        "4500 001c 0000 0000 4001 0000 0a000001 0a000002 0800f7ff00000000",
    ));
    frame.resize(60, 0);
    let r = Registry::standard();
    // Fix the checksum so the only lie is the padding.
    let mut pkt = r.dissect("ethernet", &frame, &DissectOptions::default());
    pkt.auto("ipv4.checksum").unwrap();
    pkt.set("ipv4.total_len", Value::Uint(28)).unwrap();
    let frame = r.build(&pkt).unwrap();

    let captured = r.dissect("ethernet", &frame, &DissectOptions::default());
    assert!(matches!(
        captured.anomalies()[..],
        [(
            _,
            Anomaly::LengthMismatch {
                declared: 28,
                actual: 46,
                ..
            }
        )]
    ));
    let declared = r.dissect(
        "ethernet",
        &frame,
        &DissectOptions {
            slice_by: SliceBy::Declared,
            ..DissectOptions::default()
        },
    );
    assert!(
        declared.anomalies().is_empty(),
        "{:?}",
        declared.anomalies()
    );
    let ip = &declared.layers[1];
    assert_eq!(ip.trailer.as_ref().map(|t| t.0.len()), Some(18));
    assert_exact(&captured, &frame);
    assert_exact(&declared, &frame);
}

#[test]
fn packets_with_options_survive_json() {
    let mut frame = hex(ETH_IPV4);
    frame.extend(hex(
        "4600 0018 0000 0000 4001 0000 0a000001 0a000002 94040000",
    ));
    let pkt = dissect("ethernet", &frame);
    let json = serde_json::to_string(&pkt).unwrap();
    assert!(
        json.contains(r#""options":{"items":[{"kind":148,"data":"0000"}]}"#),
        "{json}"
    );
    let back: Packet = serde_json::from_str(&json).unwrap();
    assert_eq!(back, pkt);
    assert_exact(&back, &frame);
}

#[test]
fn every_built_in_layer_has_a_schema() {
    let r = Registry::standard();
    for name in ["ethernet", "dot1q", "arp", "ipv4"] {
        let schema = r.get(name).unwrap().json_schema();
        assert_eq!(schema["title"], name);
    }
    let ipv4 = r.get("ipv4").unwrap().json_schema();
    assert!(ipv4["properties"]["options"]["properties"]["options"].is_object());
    assert!(ipv4["properties"]["ihl"]["description"]
        .as_str()
        .unwrap()
        .contains("Computed"));
}

fn views() -> impl Strategy<Value = SliceBy> {
    prop_oneof![Just(SliceBy::Captured), Just(SliceBy::Declared)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn any_ethernet_frame_round_trips(
        ethertype in prop_oneof![Just(0x0800u16), Just(0x0806), Just(0x8100), Just(0x88a8), any::<u16>()],
        body in proptest::collection::vec(any::<u8>(), 0..200),
        slice_by in views(),
    ) {
        let mut frame = hex("ffffffffffff 001122334455");
        frame.extend(ethertype.to_be_bytes());
        frame.extend(body);
        let r = Registry::standard();
        let pkt = r.dissect("ethernet", &frame, &DissectOptions { slice_by, ..DissectOptions::default() });
        prop_assert_eq!(r.build(&pkt).unwrap(), frame);
    }

    #[test]
    fn any_ipv4_header_round_trips(
        ihl in 0u8..16,
        rest in proptest::collection::vec(any::<u8>(), 0..120),
        slice_by in views(),
    ) {
        let mut frame = vec![0x40 | ihl];
        frame.extend(rest);
        let r = Registry::standard();
        let pkt = r.dissect("ipv4", &frame, &DissectOptions { slice_by, ..DissectOptions::default() });
        prop_assert_eq!(r.build(&pkt).unwrap(), frame.clone());
        let json = serde_json::to_string(&pkt).unwrap();
        let back: Packet = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(r.build(&back).unwrap(), frame);
    }
}

fn option_item() -> impl Strategy<Value = OptionItem> {
    prop_oneof![
        Just(OptionItem {
            kind: 1,
            len: None,
            data: None,
        }),
        (2u8..=255, proptest::collection::vec(any::<u8>(), 0..8)).prop_map(|(kind, d)| {
            OptionItem {
                kind,
                len: None,
                data: Some(Hex(d)),
            }
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Well-formed lists built from scratch come back as the same items, with every length
    /// filled in and no anomalies.
    #[test]
    fn built_options_dissect_to_the_same_items(
        items in proptest::collection::vec(option_item(), 0..5),
    ) {
        let r = Registry::standard();
        let mut list = OptionList { items, pad: Hex::default() };
        // EOL, then pad to a whole number of 32-bit words.
        list.items.push(OptionItem { kind: 0, len: None, data: None });
        let short = (4 - list.wire_len() % 4) % 4;
        list.pad = Hex(vec![0; short]);
        prop_assume!(list.wire_len() <= 40);

        let mut pkt = r.dissect("ipv4", &ipv4_example(), &DissectOptions::default());
        pkt.set("ipv4.options", Value::Options(list.clone())).unwrap();
        let built = r.build(&pkt).unwrap();
        let again = r.dissect("ipv4", &built, &DissectOptions::default());
        prop_assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
        prop_assert_eq!(&again.field("ipv4.options").unwrap().value, &Value::Options(list));
    }
}

#[test]
fn a_named_layer_with_no_bytes_left_is_reported() {
    // An EtherType naming IPv4, then nothing.
    let f = hex("ffffffffffff 001122334455 0800");
    let pkt = dissect("ethernet", &f);
    assert_eq!(kinds(&pkt), ["ethernet", "raw"]);
    assert!(matches!(
        pkt.layers[1].anomalies[..],
        [Anomaly::Truncated { ref layer, available: 0, .. }] if layer == "ipv4"
    ));
    assert_exact(&pkt, &f);

    // A tiny first fragment (RFC 1858): MF set, offset 0, protocol UDP, and no UDP header. The
    // IPv4 checksum is right, so the missing header is the only thing to report.
    let mut f = hex(ETH_IPV4);
    f.extend(hex("4500 0014 0001 2000 4011 0000 0a000001 0a000002"));
    let mut pkt = dissect("ethernet", &f);
    pkt.auto("ipv4.checksum").unwrap();
    let f = Registry::standard().build(&pkt).unwrap();
    let pkt = dissect("ethernet", &f);
    assert_eq!(kinds(&pkt), ["ethernet", "ipv4", "raw"]);
    let anomalies = pkt.anomalies();
    assert!(
        matches!(anomalies[..], [(_, Anomaly::Truncated { layer, .. })] if layer == "udp"),
        "{anomalies:?}"
    );
    assert_exact(&pkt, &f);

    // A bad checksum on the layer before doesn't hide it.
    let mut bad = f.clone();
    bad[24] ^= 0xff;
    let anomalies = dissect("ethernet", &bad).anomalies().len();
    assert_eq!(anomalies, 2);

    // Nothing is reported where nothing was asked for: a TCP segment with no data.
    let mut f = hex(ETH_IPV4);
    f.extend(hex("4500 0028 0001 0000 4006 0000 0a000001 0a000002"));
    f.extend(hex("0001 0002 00000000 00000000 5002 ffff 0000 0000"));
    let mut pkt = dissect("ethernet", &f);
    pkt.auto("ipv4.checksum").unwrap();
    pkt.auto("tcp.checksum").unwrap();
    let f = Registry::standard().build(&pkt).unwrap();
    let pkt = dissect("ethernet", &f);
    assert_eq!(kinds(&pkt), ["ethernet", "ipv4", "tcp"]);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
}

#[test]
fn a_wrong_ip_version_is_reported_and_kept() {
    let mut f = hex(ETH_IPV4);
    f.extend(ipv4_example());
    f[14] = 0x55; // version 5, IHL 5
    let pkt = dissect("ethernet", &f);
    assert!(pkt.anomalies().iter().any(|(l, a)| l == "ipv4"
        && matches!(a, Anomaly::UnexpectedValue { field, found: 5, expected: 4 } if field == "version")));
    assert_exact(&pkt, &f);

    let mut f = hex("33330000000100112233445586dd");
    f.extend(hex("9000000000003b40"));
    f.extend([0u8; 32]);
    let pkt = dissect("ethernet", &f);
    let anomalies: Vec<String> = pkt
        .anomalies()
        .iter()
        .map(|(l, a)| format!("{l}: {a:?}"))
        .collect();
    assert_eq!(
        anomalies,
        [r#"ipv6: UnexpectedValue { field: "version", found: 9, expected: 6 }"#]
    );
    assert_exact(&pkt, &f);
}
