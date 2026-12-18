//! Options lists on their own, including the IPv6-style format (length counts data only) that
//! IPv6 hop-by-hop and destination options will use, plus regressions from the PR #244 review.

use comb_wire::{
    Anomaly, DissectOptions, FieldDesc, FieldKind, Hex, LayerDesc, LenSpec, OptionFormat,
    OptionItem, OptionList, PathError, Registry, Value,
};

/// Layer `opts`: an options list filling the whole layer, in the given format.
fn registry(format: OptionFormat, len: LenSpec) -> Registry {
    let mut r = Registry::new();
    r.register(LayerDesc {
        name: "opts".into(),
        doc: String::new(),
        next: None,
        fields: vec![FieldDesc {
            name: "list".into(),
            kind: FieldKind::Options { len, format },
            computed: None,
            expect: None,
            doc: String::new(),
        }],
    })
    .unwrap();
    r
}

/// IPv6 hop-by-hop style: Pad1 (0) is one byte; PadN and everything else have a data-only length.
fn ipv6_style() -> Registry {
    registry(
        OptionFormat {
            single_byte: vec![0],
            end: None,
            len_includes_header: false,
            len_unit: 1,
        },
        LenSpec::Rest,
    )
}

fn list(r: &Registry, bytes: &[u8]) -> (OptionList, Vec<Anomaly>) {
    let pkt = r.dissect("opts", bytes, &DissectOptions::default());
    assert_eq!(r.build(&pkt).unwrap(), bytes, "byte-exact");
    let l = pkt
        .field("opts.list")
        .unwrap()
        .value
        .as_options()
        .unwrap()
        .clone();
    (l, pkt.layers[0].anomalies.clone())
}

fn item(kind: u8, len: Option<u8>, data: Option<&[u8]>) -> OptionItem {
    OptionItem {
        kind,
        len,
        data: data.map(|d| Hex(d.to_vec())),
    }
}

#[test]
fn ipv6_style_pad1_padn_and_router_alert() {
    // Pad1, PadN with 2 bytes of padding, router alert (5) with value 0.
    let bytes = [0x00, 0x01, 0x02, 0x00, 0x00, 0x05, 0x02, 0x00, 0x00];
    let (l, anomalies) = list(&ipv6_style(), &bytes);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(
        l.items,
        [
            item(0, None, None),
            item(1, None, Some(&[0, 0])),
            item(5, None, Some(&[0, 0])),
        ]
    );
    assert!(l.pad.is_empty(), "no end kind, so no padding");
}

#[test]
fn ipv6_style_zero_length_is_fine() {
    // PadN with no data: length 0 is valid when the length counts data only.
    let (l, anomalies) = list(&ipv6_style(), &[0x01, 0x00]);
    assert!(anomalies.is_empty());
    assert_eq!(l.items, [item(1, None, Some(&[]))]);
}

#[test]
fn missing_length_byte_and_overrun() {
    let r = ipv6_style();
    let (l, anomalies) = list(&r, &[0x05]);
    assert_eq!(l.items, [item(5, None, None)]);
    assert!(matches!(
        anomalies[..],
        [Anomaly::OptionTruncated {
            index: 0,
            needed: 2,
            available: 1,
            ..
        }]
    ));

    let (l, anomalies) = list(&r, &[0x05, 0x09, 0xaa]);
    assert_eq!(l.items, [item(5, Some(9), Some(&[0xaa]))]);
    assert!(matches!(
        anomalies[..],
        [Anomaly::OptionTruncated {
            index: 0,
            needed: 11,
            available: 3,
            ..
        }]
    ));
}

#[test]
fn len_without_data_is_two_bytes() {
    let r = registry(
        OptionFormat {
            single_byte: vec![0, 1],
            end: Some(0),
            len_includes_header: true,
            len_unit: 1,
        },
        LenSpec::Rest,
    );
    // len 1 can't cover kind + len; the next option still parses, then EOL and padding.
    let (l, anomalies) = list(&r, &[0x07, 0x01, 0x01, 0x00, 0xee]);
    assert_eq!(
        l.items,
        [
            item(7, Some(1), None),
            item(1, None, None),
            item(0, None, None)
        ]
    );
    assert_eq!(l.pad, Hex(vec![0xee]));
    assert!(matches!(
        &anomalies[..],
        [Anomaly::LengthMismatch { field, declared: 1, actual: 2 }] if field == "list[0].len"
    ));
}

#[test]
fn registry_set_checks_fixed_options_length() {
    let r = registry(
        OptionFormat {
            single_byte: vec![1],
            end: None,
            len_includes_header: true,
            len_unit: 1,
        },
        LenSpec::Fixed(4),
    );
    let mut pkt = r.dissect("opts", &[1, 1, 1, 1], &DissectOptions::default());
    let three = OptionList {
        items: vec![item(1, None, None); 3],
        pad: Hex::default(),
    };
    assert!(matches!(
        r.set(&mut pkt, "opts.list", Value::Options(three)),
        Err(PathError::WrongLength {
            len: 4,
            found: 3,
            ..
        })
    ));
    let two = OptionList {
        items: vec![item(9, None, Some(&[0xab, 0xcd]))],
        pad: Hex::default(),
    };
    r.set(&mut pkt, "opts.list", Value::Options(two)).unwrap();
    assert_eq!(r.build(&pkt).unwrap(), [9, 4, 0xab, 0xcd]);
}

#[test]
fn summary_stays_bounded_for_huge_lists() {
    let r = ipv6_style();
    let bytes: Vec<u8> = std::iter::repeat_n([0x07, 0x00], 32_768)
        .flatten()
        .collect();
    let pkt = r.dissect("opts", &bytes, &DissectOptions::default());
    let line = &pkt.summary()[0];
    assert!(line.len() < 200, "{} chars", line.len());
    assert!(line.contains("…+32760"), "{line}");
}

#[test]
fn bad_ihl_blames_each_field_once() {
    // ihl 4 on a 20-byte header: options would be -4 bytes (empty), and ihl itself is wrong.
    let mut frame = vec![0x44, 0x00, 0x00, 0x14];
    frame.resize(20, 0);
    let pkt = Registry::standard().dissect("ipv4", &frame, &DissectOptions::default());
    let fields: Vec<&str> = pkt.layers[0]
        .anomalies
        .iter()
        .filter_map(|a| match a {
            Anomaly::LengthMismatch { field, .. } => Some(field.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(fields, ["options", "ihl"]);
}

#[test]
fn new_descriptor_rules_are_validated() {
    use comb_wire::{Dispatch, DispatchEntry, Partial};
    let base = |format: OptionFormat, next: Option<Dispatch>| LayerDesc {
        name: "x".into(),
        doc: String::new(),
        next,
        fields: vec![FieldDesc {
            name: "list".into(),
            kind: FieldKind::Options {
                len: LenSpec::Rest,
                format,
            },
            computed: None,
            expect: None,
            doc: String::new(),
        }],
    };
    let fmt = |len_unit| OptionFormat {
        single_byte: vec![],
        end: None,
        len_includes_header: true,
        len_unit,
    };
    assert!(base(fmt(0), None).validate().is_err(), "len_unit 0");
    assert!(base(fmt(8), None).validate().is_ok());

    let dispatch = |field: &str, table: Vec<DispatchEntry>, partial| Dispatch {
        field: field.into(),
        table,
        default: Some("raw".into()),
        require_zero: vec![],
        partial,
    };
    let entry = DispatchEntry {
        value: 1,
        layer: "y".into(),
    };
    // A fieldless dispatch must have an empty table.
    assert!(base(fmt(1), Some(dispatch("", vec![], Partial::Quoted)))
        .validate()
        .is_ok());
    assert!(
        base(fmt(1), Some(dispatch("", vec![entry], Partial::Complete)))
            .validate()
            .is_err()
    );
    // Partial fields must be uint fields of the layer.
    assert!(base(
        fmt(1),
        Some(dispatch(
            "",
            vec![],
            Partial::WhenNonzero(vec!["list".into()])
        ))
    )
    .validate()
    .is_err());
}
