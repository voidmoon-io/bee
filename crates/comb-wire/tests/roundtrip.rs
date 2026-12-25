//! The crate's core promises, checked against a toy layer that exercises every descriptor feature
//! (bit fields, a header-length field sizing an options field, a payload length, a checksum and
//! dispatch). Real protocols arrive in P1 (MOON-403..407) and inherit these properties.

use comb_wire::{
    Anomaly, ChecksumAlgo, DescError, Dispatch, DispatchEntry, DissectOptions, FieldDesc,
    FieldKind, FieldState, LayerDesc, LenSpec, Packet, Partial, Registry, Relation, Scope, SliceBy,
    Value, MAX_TREE_LAYERS,
};
use proptest::prelude::*;

/// `toy`: ver:4 | hlen:4 (header length in 4-byte words) | total:16 (header + payload bytes) |
/// csum:16 (internet checksum of the header) | proto:8 | pad:16 | opts: (hlen*4 - 8) bytes.
/// proto 17 → another `toy`, 99 → an unregistered layer (falls back to raw).
fn toy() -> LayerDesc {
    let uint = |name: &str, bits: u32, computed: Option<Relation>| FieldDesc {
        name: name.into(),
        kind: FieldKind::Uint { bits },
        computed,
        expect: None,
        doc: String::new(),
    };
    LayerDesc {
        name: "toy".into(),
        doc: "A test layer shaped like a small IPv4.".into(),
        fields: vec![
            uint("ver", 4, None),
            uint(
                "hlen",
                4,
                Some(Relation::Length {
                    scope: Scope::Layer,
                    unit: 4,
                    bias: 0,
                }),
            ),
            uint(
                "total",
                16,
                Some(Relation::Length {
                    scope: Scope::LayerAndPayload,
                    unit: 1,
                    bias: 0,
                }),
            ),
            uint(
                "csum",
                16,
                Some(Relation::Checksum {
                    algo: ChecksumAlgo::Internet,
                    scope: Scope::Layer,
                }),
            ),
            uint("proto", 8, None),
            uint("pad", 16, None),
            FieldDesc {
                name: "opts".into(),
                kind: FieldKind::Bytes {
                    len: LenSpec::FromField {
                        field: "hlen".into(),
                        unit: 4,
                        minus: 8,
                    },
                },
                computed: None,
                expect: None,
                doc: String::new(),
            },
        ],
        next: Some(Dispatch {
            field: "proto".into(),
            table: vec![
                DispatchEntry {
                    value: 17,
                    layer: "toy".into(),
                },
                DispatchEntry {
                    value: 99,
                    layer: "nosuch".into(),
                },
            ],
            default: None,
            require_zero: Vec::new(),
            partial: Partial::Complete,
        }),
    }
}

fn registry() -> Registry {
    let mut r = Registry::new();
    r.register(toy()).unwrap();
    r
}

const CAPTURED: DissectOptions = DissectOptions {
    slice_by: SliceBy::Captured,
    max_layers: 32,
};
const DECLARED: DissectOptions = DissectOptions {
    slice_by: SliceBy::Declared,
    max_layers: 32,
};

/// A well-formed toy frame: hlen=3 (4 option bytes), proto, then `payload`.
fn frame(proto: u8, payload: &[u8]) -> Vec<u8> {
    let r = registry();
    let mut pkt = r.dissect("toy", &[0x40; 12], &CAPTURED);
    pkt.set("toy.proto", Value::Uint(proto.into())).unwrap();
    pkt.set("toy.opts", Value::Bytes(vec![1, 2, 3, 4])).unwrap();
    for f in ["toy.hlen", "toy.total", "toy.csum"] {
        pkt.auto(f).unwrap();
    }
    pkt.layers.truncate(1);
    let mut bytes = r.build(&pkt).unwrap();
    bytes.extend_from_slice(payload);
    // Rebuild so `total` and `csum` cover the payload too.
    let mut pkt = r.dissect("toy", &bytes, &CAPTURED);
    for f in ["toy.total", "toy.csum"] {
        pkt.auto(f).unwrap();
    }
    r.build(&pkt).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Any bytes at all, dissected as `raw` and built again, come back unchanged.
    #[test]
    fn raw_round_trips_any_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let r = Registry::new();
        for opts in [CAPTURED, DECLARED] {
            let pkt = r.dissect("raw", &bytes, &opts);
            prop_assert_eq!(r.build(&pkt).unwrap(), bytes.clone());
        }
    }

    /// Any bytes dissected as `toy` — lying lengths, bad checksums, truncation, nesting and all —
    /// rebuild byte-for-byte under both views.
    #[test]
    fn toy_round_trips_any_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let r = registry();
        for opts in [CAPTURED, DECLARED] {
            let pkt = r.dissect("toy", &bytes, &opts);
            prop_assert_eq!(r.build(&pkt).unwrap(), bytes.clone());
        }
    }

    /// Round trips survive JSON: dissect → JSON → tree → build gives the same bytes.
    #[test]
    fn json_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let r = registry();
        let pkt = r.dissect("toy", &bytes, &DECLARED);
        let json = serde_json::to_string(&pkt).unwrap();
        let back: Packet = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(&back, &pkt);
        prop_assert_eq!(r.build(&back).unwrap(), bytes);
    }
}

#[test]
fn well_formed_frame_has_no_anomalies_and_auto_fields() {
    let r = registry();
    let bytes = frame(6, b"hello");
    let pkt = r.dissect("toy", &bytes, &CAPTURED);
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
    assert_eq!(pkt.field("toy.hlen").unwrap().state, FieldState::Auto);
    assert_eq!(pkt.field("toy.total").unwrap().value, Value::Uint(17));
    assert_eq!(pkt.layers.len(), 2);
    assert_eq!(pkt.layers[1].kind, "raw");
}

#[test]
fn bad_checksum_is_pinned_with_the_expected_value() {
    let r = registry();
    let mut bytes = frame(6, b"x");
    bytes[4] ^= 0xff; // corrupt csum
    let pkt = r.dissect("toy", &bytes, &CAPTURED);
    let csum = pkt.field("toy.csum").unwrap();
    assert_eq!(csum.state, FieldState::Pinned);
    let Some(Value::Uint(expected)) = csum.expected else {
        panic!("no expected value")
    };
    assert!(pkt
        .anomalies()
        .iter()
        .any(|(_, a)| matches!(a, Anomaly::BadChecksum { expected: e, .. } if *e == expected)));
    assert_eq!(r.build(&pkt).unwrap(), bytes, "the lie is rebuilt as-is");
}

#[test]
fn editing_a_covered_field_recomputes_auto_fields_but_not_pinned_ones() {
    let r = registry();
    let bytes = frame(6, b"payload");
    let mut pkt = r.dissect("toy", &bytes, &CAPTURED);
    pkt.set("toy.pad", Value::Uint(0x5a)).unwrap();
    let rebuilt = r.build(&pkt).unwrap();
    let again = r.dissect("toy", &rebuilt, &CAPTURED);
    assert!(again.anomalies().is_empty(), "auto csum followed the edit");

    // Pin total to a lie: the bytes carry it, and dissect reports it.
    pkt.set("toy.total", Value::Uint(1000)).unwrap();
    assert_eq!(pkt.field("toy.total").unwrap().state, FieldState::Pinned);
    let lied = r.build(&pkt).unwrap();
    let seen = r.dissect("toy", &lied, &CAPTURED);
    assert_eq!(seen.field("toy.total").unwrap().value, Value::Uint(1000));
    assert!(seen.anomalies().iter().any(|(_, a)| matches!(
        a,
        Anomaly::LengthMismatch { field, declared: 1000, .. } if field == "total"
    )));
    // ... while the auto checksum still covers the lie, so it is correct.
    assert_eq!(seen.field("toy.csum").unwrap().state, FieldState::Auto);
}

#[test]
fn short_total_two_views() {
    let r = registry();
    let mut bytes = frame(6, b"0123456789");
    // Declare only 4 payload bytes of the 10 captured: total = 12 + 4.
    let mut pkt = r.dissect("toy", &bytes, &CAPTURED);
    pkt.set("toy.total", Value::Uint(16)).unwrap();
    pkt.auto("toy.csum").unwrap();
    bytes = r.build(&pkt).unwrap();

    // Captured: payload is all 10 bytes, total is a pinned lie.
    let cap = r.dissect("toy", &bytes, &CAPTURED);
    assert_eq!(cap.field("toy.total").unwrap().state, FieldState::Pinned);
    assert_eq!(
        cap.field("raw.data").unwrap().value,
        Value::Bytes(b"0123456789".to_vec())
    );
    assert!(cap.layers[0].trailer.is_none());

    // Declared: payload is 4 bytes, the other 6 are the toy layer's trailer, total is honest.
    let dec = r.dissect("toy", &bytes, &DECLARED);
    assert_eq!(dec.field("toy.total").unwrap().state, FieldState::Auto);
    assert_eq!(
        dec.field("raw.data").unwrap().value,
        Value::Bytes(b"0123".to_vec())
    );
    assert_eq!(
        dec.layers[0].trailer.as_ref().unwrap().0,
        b"456789".to_vec()
    );

    for pkt in [cap, dec] {
        assert_eq!(r.build(&pkt).unwrap(), bytes);
    }
}

#[test]
fn hlen_larger_than_capture_takes_what_is_there() {
    let r = registry();
    let mut bytes = frame(6, b"");
    bytes[0] = 0x4f; // hlen = 15 → 52 option bytes declared, 4 captured
    let pkt = r.dissect("toy", &bytes, &CAPTURED);
    assert_eq!(
        pkt.field("toy.opts").unwrap().value,
        Value::Bytes(vec![1, 2, 3, 4])
    );
    assert!(pkt.anomalies().iter().any(|(_, a)| matches!(
        a,
        Anomaly::LengthMismatch { field, declared: 52, actual: 4 } if field == "opts"
    )));
    assert_eq!(r.build(&pkt).unwrap(), bytes);
}

#[test]
fn truncated_fixed_fields_fall_back_to_raw() {
    let r = registry();
    let pkt = r.dissect("toy", &[0x45, 0x00, 0x00], &CAPTURED);
    assert_eq!(pkt.layers.len(), 1);
    assert_eq!(pkt.layers[0].kind, "raw");
    assert!(matches!(
        pkt.layers[0].anomalies[..],
        [Anomaly::Truncated { ref layer, needed: 5, available: 3 }] if layer == "toy"
    ));
}

#[test]
fn nesting_dispatch_and_paths() {
    let r = registry();
    let inner = frame(6, b"in");
    let outer = frame(17, &inner);
    let pkt = r.dissect("toy", &outer, &CAPTURED);
    let kinds: Vec<&str> = pkt.layers.iter().map(|l| l.kind.as_str()).collect();
    assert_eq!(kinds, ["toy", "toy", "raw"]);
    assert_eq!(pkt.field("toy[1].proto").unwrap().value, Value::Uint(6));
    assert_eq!(pkt.field("toy[0].proto").unwrap().value, Value::Uint(17));
    assert!(
        pkt.field("toy.proto").is_ok(),
        "bare name means occurrence 0"
    );
    assert!(pkt.field("toy[2].proto").is_err());
    assert_eq!(pkt.summary()[0].split(' ').next(), Some("toy[0]"));

    // An unregistered dispatch target falls back to raw.
    let odd = r.dissect("toy", &frame(99, b"zz"), &CAPTURED);
    assert_eq!(odd.layers[1].kind, "raw");
}

#[test]
fn depth_limit_keeps_the_rest_as_raw() {
    let r = registry();
    let mut bytes = frame(6, b"end");
    for _ in 0..10 {
        bytes = frame(17, &bytes);
    }
    let opts = DissectOptions {
        slice_by: SliceBy::Captured,
        max_layers: 4,
    };
    let pkt = r.dissect("toy", &bytes, &opts);
    assert_eq!(pkt.layers.len(), 4);
    assert!(matches!(
        pkt.layers[3].anomalies[..],
        [Anomaly::DepthLimit { max: 4 }]
    ));
    assert_eq!(r.build(&pkt).unwrap(), bytes);
}

#[test]
fn depth_limit_never_exceeds_the_tree_limit() {
    let r = registry();
    let mut bytes = frame(6, b"end");
    for _ in 0..MAX_TREE_LAYERS + 40 {
        bytes = frame(17, &bytes);
    }
    // Asking for more than a packet may hold is the same as asking for all it may hold.
    let opts = DissectOptions {
        slice_by: SliceBy::Captured,
        max_layers: usize::MAX,
    };
    let pkt = r.dissect("toy", &bytes, &opts);
    assert_eq!(pkt.layers.len(), MAX_TREE_LAYERS);
    assert!(matches!(
        pkt.layers[MAX_TREE_LAYERS - 1].anomalies[..],
        [Anomaly::DepthLimit {
            max: MAX_TREE_LAYERS
        }]
    ));
    assert_eq!(r.build(&pkt).unwrap(), bytes);
}

#[test]
fn edits_are_checked() {
    let r = registry();
    let mut pkt = r.dissect("toy", &frame(6, b""), &CAPTURED);
    assert!(pkt.set("toy.ver", Value::Uint(16)).is_err(), "4-bit field");
    assert!(pkt.set("toy.ver", Value::Bytes(vec![1])).is_err());
    assert!(pkt.set("toy.nope", Value::Uint(1)).is_err());
    assert!(pkt.set("nope.ver", Value::Uint(1)).is_err());
    assert!(pkt.set("toy", Value::Uint(1)).is_err());
    assert!(pkt.auto("toy.ver").is_err(), "not computed");
    pkt.set("toy.ver", Value::Uint(6)).unwrap();
    assert_eq!(pkt.field("toy.ver").unwrap().state, FieldState::Plain);
}

#[test]
fn descriptor_validation() {
    let mut bad = toy();
    bad.name = "Toy".into();
    assert!(matches!(bad.validate(), Err(DescError::Layer { .. })));

    let mut bad = toy();
    bad.fields[0].kind = FieldKind::Uint { bits: 3 }; // header no longer byte-aligned at opts
    assert!(bad.validate().is_err());

    let mut bad = toy();
    bad.fields[6].kind = FieldKind::Bytes {
        len: LenSpec::FromField {
            field: "later".into(),
            unit: 1,
            minus: 0,
        },
    };
    assert!(bad.validate().is_err());

    let mut bad = toy();
    bad.fields[2].computed = Some(Relation::Checksum {
        algo: ChecksumAlgo::Internet,
        scope: Scope::Layer,
    });
    assert!(bad.validate().is_err(), "two checksums in one layer");

    let mut r = registry();
    assert!(r.register(toy()).is_err(), "duplicate");
    let mut raw = toy();
    raw.name = "raw".into();
    assert!(r.register(raw).is_err(), "reserved");
}

#[test]
fn schema_reflects_widths_and_computed_fields() {
    let schema = toy().json_schema();
    assert_eq!(
        schema["properties"]["ver"]["properties"]["uint"]["maximum"],
        15
    );
    assert!(schema["properties"]["csum"]["description"]
        .as_str()
        .unwrap()
        .contains("internet checksum"));
    assert_eq!(schema["additionalProperties"], false);
}
