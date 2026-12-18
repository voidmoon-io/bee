//! Regressions from the PR #243 review: inputs and descriptors that overflowed, wrapped or left a
//! tree that could not be built.

use comb_wire::{
    Anomaly, BuildError, ChecksumAlgo, DescError, DissectOptions, FieldDesc, FieldKind, FieldState,
    LayerDesc, LenSpec, PathError, Registry, Relation, Scope, SliceBy, Value, MAX_FIXED_LEN,
};

/// Layer `x`: one uint `n` (optionally computed), then a bytes field `b`.
fn layer(bits: u32, computed: Option<Relation>, len: LenSpec) -> LayerDesc {
    LayerDesc {
        name: "x".into(),
        doc: String::new(),
        next: None,
        fields: vec![
            FieldDesc {
                name: "n".into(),
                doc: String::new(),
                kind: FieldKind::Uint { bits },
                computed,
                expect: None,
            },
            FieldDesc {
                name: "b".into(),
                doc: String::new(),
                kind: FieldKind::Bytes { len },
                computed: None,
                expect: None,
            },
        ],
    }
}

fn registry(bits: u32, computed: Option<Relation>, len: LenSpec) -> Registry {
    let mut r = Registry::new();
    r.register(layer(bits, computed, len)).unwrap();
    r
}

fn payload_len(unit: u32) -> Option<Relation> {
    Some(Relation::Length {
        scope: Scope::Payload,
        unit,
        bias: 0,
    })
}

fn checksum() -> Registry {
    registry(
        16,
        Some(Relation::Checksum {
            algo: ChecksumAlgo::Internet,
            scope: Scope::LayerAndPayload,
        }),
        LenSpec::Fixed(0),
    )
}

#[test]
fn checksum_over_a_huge_frame_does_not_overflow() {
    let r = checksum();
    // 65,539 words of 0xffff: a u32 accumulator would overflow.
    let frame = vec![0xff; 131_078];
    let pkt = r.dissect("x", &frame, &DissectOptions::default());
    assert_eq!(r.build(&pkt).unwrap(), frame);

    let mut pkt = r.dissect("x", &[0xff, 0xff, 0], &DissectOptions::default());
    pkt.set("raw.data", Value::Bytes(vec![0xff; 131_076]))
        .unwrap();
    pkt.auto("x.n").unwrap();
    // Ones'-complement sums of 0xffff stay 0xffff, so the checksum is 0.
    assert_eq!(&r.build(&pkt).unwrap()[..2], &[0, 0]);
}

#[test]
fn declared_length_past_usize_is_no_boundary() {
    let r = registry(64, payload_len(1), LenSpec::Fixed(0));
    // hdr_len (8) + 2^64 - 8 would wrap to 0 as a usize.
    let frame = (u64::MAX - 7).to_be_bytes();
    let opts = DissectOptions {
        slice_by: SliceBy::Declared,
        ..DissectOptions::default()
    };
    let pkt = r.dissect("x", &frame, &opts);
    assert_eq!(pkt.layers[0].trailer, None);
    assert_eq!(r.build(&pkt).unwrap(), frame);
}

#[test]
fn oversized_fixed_lengths_are_refused() {
    let err = layer(8, None, LenSpec::Fixed(usize::MAX))
        .validate()
        .unwrap_err();
    assert!(matches!(err, DescError::Field { .. }), "{err}");
    let mut r = Registry::new();
    assert!(r
        .register(layer(8, None, LenSpec::Fixed(MAX_FIXED_LEN + 1)))
        .is_err());
    // The largest allowed length still dissects (as truncated) and has a schema.
    let r = registry(8, None, LenSpec::Fixed(MAX_FIXED_LEN));
    let pkt = r.dissect("x", &[0], &DissectOptions::default());
    assert!(matches!(
        pkt.layers[0].anomalies[..],
        [Anomaly::Truncated { .. }]
    ));
    r.get("x").unwrap().json_schema();
}

#[test]
fn lengths_that_do_not_fit_are_pinned_not_wrapped() {
    let r = registry(8, payload_len(1), LenSpec::Fixed(0));
    // A payload of 256 bytes cannot be written in 8 bits; 0 must not pass as 256 mod 256.
    let frame = vec![0; 257];
    let mut pkt = r.dissect("x", &frame, &DissectOptions::default());
    let n = pkt.field("x.n").unwrap();
    assert_eq!(n.state, FieldState::Pinned);
    assert_eq!(n.expected, None);
    assert!(matches!(
        pkt.layers[0].anomalies[..],
        [Anomaly::LengthMismatch { actual: 256, .. }]
    ));
    assert_eq!(r.build(&pkt).unwrap(), frame);

    pkt.auto("x.n").unwrap();
    assert!(matches!(
        r.build(&pkt),
        Err(BuildError::BadValue { ref field, .. }) if field == "n"
    ));
}

#[test]
fn lengths_that_are_not_whole_units_are_pinned_not_rounded() {
    let r = registry(8, payload_len(4), LenSpec::Fixed(0));
    // 5 payload bytes is not a whole number of 4-byte units; 1 must not pass as 5 / 4.
    let frame = [1, 0, 0, 0, 0, 0];
    let mut pkt = r.dissect("x", &frame, &DissectOptions::default());
    assert_eq!(pkt.field("x.n").unwrap().state, FieldState::Pinned);
    assert_eq!(r.build(&pkt).unwrap(), frame);
    pkt.auto("x.n").unwrap();
    assert!(r.build(&pkt).is_err());
}

#[test]
fn registry_set_keeps_fixed_lengths() {
    let r = registry(8, None, LenSpec::Fixed(1));
    let mut pkt = r.dissect("x", &[0, 0], &DissectOptions::default());
    assert!(matches!(
        r.set(&mut pkt, "x.b", Value::Bytes(vec![])),
        Err(PathError::WrongLength {
            len: 1,
            found: 0,
            ..
        })
    ));
    r.set(&mut pkt, "x.b", Value::Bytes(vec![7])).unwrap();
    assert_eq!(r.build(&pkt).unwrap(), [0, 7]);
}

#[test]
fn expected_values_must_fit_a_uint() {
    let mut d = layer(8, None, LenSpec::Fixed(1));
    d.fields[0].expect = Some(255);
    d.validate().unwrap();
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["fields"][0]["expect"], 255);
    assert_eq!(
        serde_json::from_value::<LayerDesc>(json).unwrap(),
        d,
        "expect survives descriptor JSON"
    );
    assert!(d.json_schema()["properties"]["n"]["description"]
        .as_str()
        .unwrap()
        .contains("Expected value: 255"));
    d.fields[0].expect = Some(256);
    let err = d.validate().unwrap_err();
    assert!(err.to_string().contains("wider than 8 bits"), "{err}");
    let mut d = layer(8, None, LenSpec::Fixed(1));
    d.fields[1].expect = Some(0);
    let err = d.validate().unwrap_err();
    assert!(err.to_string().contains("only uint"), "{err}");

    // A 64-bit uint can expect any u64, including the top bit.
    let mut wide = layer(64, None, LenSpec::Fixed(0));
    wide.fields[0].expect = Some(u64::MAX);
    wide.validate().unwrap();

    // Zero-width is still rejected by the uint-width rule.
    let mut zero = layer(0, None, LenSpec::Fixed(0));
    zero.fields[0].expect = Some(0);
    let err = zero.validate().unwrap_err();
    assert!(err.to_string().contains("not 1..=64"), "{err}");
}
