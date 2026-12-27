//! The mutation engine (MOON-408): operators, the Case format, strategies and grouping.

use std::path::Path;

use proptest::prelude::*;

use comb_wire::{
    expand, group_outcomes, layer_from_bytes, plan, Anomaly, Case, CaseError, DissectOptions, Edge,
    Fixup, Hex, Lineage, Op, OpEntry, OptionItem, Outcome, Packet, Registry, Seed, Send, Step,
    StrategyError, Value, MAX_FRAME_LEN, MAX_OPS, MAX_REPEAT, MAX_STEPS, MAX_TREE_LAYERS,
    STRATEGIES,
};

#[path = "support/corpus.rs"]
mod corpus;
#[path = "support/pcap.rs"]
mod pcap;

fn reg() -> Registry {
    Registry::standard()
}

fn frame(name: &str) -> Vec<u8> {
    corpus::corpus()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no corpus frame {name}"))
        .1
}

/// Every corpus frame and every captured frame, as seeds.
fn seeds() -> Vec<Seed> {
    let mut out: Vec<Seed> = corpus::corpus()
        .into_iter()
        .map(|(name, f)| Seed {
            name: Some(format!("corpus:{name}")),
            ..Seed::new("ethernet", &f)
        })
        .collect();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pcap");
    for (file, frames) in pcap::read_dir(&dir) {
        for (i, f) in frames.iter().enumerate() {
            out.push(Seed {
                name: Some(format!("pcap:{file}#{i}")),
                ..Seed::new("ethernet", f)
            });
        }
    }
    out
}

fn dissect(f: &[u8]) -> Packet {
    let opts = DissectOptions {
        max_layers: 512,
        ..DissectOptions::default()
    };
    reg().dissect("ethernet", f, &opts)
}

/// Apply `ops` to the frame and build it.
fn mutate(f: &[u8], ops: Vec<Op>) -> Result<Vec<u8>, CaseError> {
    let case = Case::new(vec![Seed::new("ethernet", f)]).send(
        0,
        ops.into_iter().map(OpEntry::new).collect(),
        0,
    );
    Ok(case.render(&reg())?.remove(0).bytes)
}

fn kinds(p: &Packet) -> Vec<&str> {
    p.layers.iter().map(|l| l.kind.as_str()).collect()
}

fn uint(p: &Packet, path: &str) -> u64 {
    p.field(path).unwrap().value.as_uint().unwrap()
}

fn has(p: &Packet, f: impl Fn(&Anomaly) -> bool) -> bool {
    p.anomalies().iter().any(|(_, a)| f(a))
}

// ---- operators -------------------------------------------------------------------------------

#[test]
fn pin_by_delta_lies_relative_to_the_right_value() {
    let base = frame("udp4");
    let right = uint(&dissect(&base), "udp.len");
    let out = dissect(
        &mutate(
            &base,
            vec![Op::Pin {
                path: "udp.len".into(),
                value: None,
                delta: Some(5),
            }],
        )
        .unwrap(),
    );
    assert_eq!(uint(&out, "udp.len"), right + 5);
    assert!(has(&out, |a| matches!(a, Anomaly::LengthMismatch { .. })));
    // Wraps within the field's width.
    let out = dissect(
        &mutate(
            &base,
            vec![Op::Pin {
                path: "udp.len".into(),
                value: None,
                delta: Some(-(right as i64) - 1),
            }],
        )
        .unwrap(),
    );
    assert_eq!(uint(&out, "udp.len"), 0xffff);
}

#[test]
fn pin_needs_a_computed_field_and_one_value() {
    let base = frame("udp4");
    let err = mutate(
        &base,
        vec![Op::Pin {
            path: "ipv4.ttl".into(),
            value: Some(1),
            delta: None,
        }],
    )
    .unwrap_err();
    assert!(err.to_string().contains("not a computed field"), "{err}");
    let err = mutate(
        &base,
        vec![Op::Pin {
            path: "udp.len".into(),
            value: Some(1),
            delta: Some(1),
        }],
    )
    .unwrap_err();
    assert!(err.to_string().contains("exactly one"), "{err}");
}

#[test]
fn auto_heals_and_stale_keeps_an_old_value() {
    let base = frame("udp4");
    let healed = mutate(
        &base,
        vec![
            Op::Pin {
                path: "udp.len".into(),
                value: Some(3),
                delta: None,
            },
            Op::Auto {
                path: "udp.len".into(),
            },
        ],
    )
    .unwrap();
    assert_eq!(healed, base);
    // A stale length doesn't follow the payload when it grows.
    let p = dissect(&base);
    let data_path = format!("{}.data", p.layer_path(p.layers.len() - 1));
    let grown = dissect(
        &mutate(
            &base,
            vec![
                Op::Stale {
                    path: "udp.len".into(),
                },
                Op::Extend {
                    path: data_path,
                    bytes: Hex(vec![0xaa; 4]),
                },
            ],
        )
        .unwrap(),
    );
    assert_eq!(uint(&grown, "udp.len"), uint(&p, "udp.len"));
    assert_eq!(
        uint(&grown, "ipv4.total_len"),
        uint(&p, "ipv4.total_len") + 4
    );
}

#[test]
fn flip_bits_and_boundary() {
    let base = frame("udp4");
    let p = dissect(&base);
    let out = dissect(
        &mutate(
            &base,
            vec![
                Op::FlipBits {
                    path: "ipv4.ttl".into(),
                    mask: 0x0f,
                    at: None,
                },
                Op::FlipBits {
                    path: "ipv4.src".into(),
                    mask: 0x80,
                    at: Some(0),
                },
            ],
        )
        .unwrap(),
    );
    assert_eq!(uint(&out, "ipv4.ttl"), uint(&p, "ipv4.ttl") ^ 0x0f);
    let src = out.field("ipv4.src").unwrap().value.as_bytes().unwrap()[0];
    assert_eq!(
        src,
        p.field("ipv4.src").unwrap().value.as_bytes().unwrap()[0] ^ 0x80
    );
    // The checksum was recomputed over the edits.
    assert!(out.anomalies().is_empty(), "{:?}", out.anomalies());

    let out = dissect(
        &mutate(
            &base,
            vec![Op::Boundary {
                path: "ipv4.ttl".into(),
                edge: Edge::MsbMinusOne,
            }],
        )
        .unwrap(),
    );
    assert_eq!(uint(&out, "ipv4.ttl"), 127);
    assert!(mutate(
        &base,
        vec![Op::FlipBits {
            path: "ipv4.ttl".into(),
            mask: 0x100,
            at: None
        }]
    )
    .is_err());
}

#[test]
fn edges_for_each_width() {
    assert_eq!(Edge::Msb.value(8), 0x80);
    assert_eq!(Edge::MsbMinusOne.value(8), 0x7f);
    assert_eq!(Edge::MsbPlusOne.value(8), 0x81);
    assert_eq!(Edge::MaxMinusOne.value(13), 0x1ffe);
    assert_eq!(Edge::Max.value(64), u64::MAX);
    assert_eq!(Edge::Msb.value(64), 1 << 63);
    for bits in 1..=64 {
        let max = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        for e in Edge::ALL {
            let v = e.value(bits);
            assert!(v <= max, "{e:?} at {bits} bits gave {v}");
        }
        assert_eq!(Edge::Max.value(bits), max);
        assert_eq!(Edge::Zero.value(bits), 0);
        assert_eq!(Edge::Msb.value(bits), 1u64 << (bits - 1));
    }
    for e in Edge::ALL {
        assert!(e.value(1) <= 1, "{e:?}");
    }
}

#[test]
fn extend_a_layer_adds_a_trailer_and_truncate_cuts_the_wire() {
    let base = frame("udp4");
    let longer = mutate(
        &base,
        vec![Op::Extend {
            path: "ipv4".into(),
            bytes: Hex(vec![0xee; 6]),
        }],
    )
    .unwrap();
    assert_eq!(longer.len(), base.len() + 6);
    assert_eq!(&longer[base.len()..], &[0xee; 6]);

    let cut = mutate(
        &base,
        vec![Op::Truncate {
            path: "udp".into(),
            keep: 4,
        }],
    )
    .unwrap();
    assert_eq!(cut.len(), 14 + 20 + 4);
    let p = dissect(&cut);
    assert!(
        has(&p, |a| matches!(a, Anomaly::Truncated { .. })),
        "{p:#?}"
    );
    // ipv4.total_len now lies, and a later op can't silently heal it.
    assert!(has(&p, |a| matches!(a, Anomaly::LengthMismatch { .. })));
    assert!(mutate(
        &base,
        vec![Op::Truncate {
            path: "udp".into(),
            keep: 10_000
        }]
    )
    .is_err());
}

#[test]
fn repeat_a_layer_relinks_and_nests() {
    let base = frame("udp4");
    let out = dissect(
        &mutate(
            &base,
            vec![Op::Repeat {
                path: "ipv4".into(),
                times: 3,
                index: None,
            }],
        )
        .unwrap(),
    );
    assert_eq!(
        kinds(&out)[..5],
        ["ethernet", "ipv4", "ipv4", "ipv4", "udp"]
    );
    assert_eq!(uint(&out, "ipv4[0].proto"), 4);
    assert_eq!(uint(&out, "ipv4[2].proto"), 17);
    assert!(out.anomalies().is_empty(), "{:?}", out.anomalies());
}

#[test]
fn repeating_a_layer_once_is_a_no_op() {
    let base = frame("udp4");
    let out = mutate(
        &base,
        vec![
            Op::Set {
                path: "ipv4.proto".into(),
                value: Value::Uint(6),
            },
            Op::Repeat {
                path: "ipv4".into(),
                times: 1,
                index: None,
            },
        ],
    )
    .unwrap();
    assert_eq!(uint(&dissect(&out), "ipv4.proto"), 6);
}

#[test]
fn option_operators() {
    let base = frame("tcp_syn");
    let p = dissect(&base);
    let before = p
        .field("tcp.options")
        .unwrap()
        .value
        .as_options()
        .unwrap()
        .clone();
    assert!(before.items.len() >= 2, "{before:?}");
    let order: Vec<usize> = (0..before.items.len()).rev().collect();
    let out = dissect(
        &mutate(
            &base,
            vec![Op::Reorder {
                path: "tcp.options".into(),
                order,
            }],
        )
        .unwrap(),
    );
    let after = out
        .field("tcp.options")
        .unwrap()
        .value
        .as_options()
        .unwrap();
    let rev: Vec<OptionItem> = before.items.iter().rev().cloned().collect();
    assert_eq!(after.items, rev);

    let base = frame("ipv4_options");
    let one = dissect(&base)
        .field("ipv4.options")
        .unwrap()
        .value
        .as_options()
        .unwrap()
        .items
        .len();
    let out = dissect(
        &mutate(
            &base,
            vec![Op::Repeat {
                path: "ipv4.options".into(),
                times: 2,
                index: Some(0),
            }],
        )
        .unwrap(),
    );
    let items = &out
        .field("ipv4.options")
        .unwrap()
        .value
        .as_options()
        .unwrap()
        .items;
    assert_eq!(items.len(), one + 1);
    assert_eq!(items[0], items[1]);

    let out = dissect(
        &mutate(
            &base,
            vec![Op::SetOption {
                path: "ipv4.options".into(),
                index: 0,
                kind: None,
                len: Some(40),
                data: None,
            }],
        )
        .unwrap(),
    );
    assert!(
        has(&out, |a| matches!(a, Anomaly::OptionTruncated { .. })),
        "{out:#?}"
    );
}

#[test]
fn drop_and_splice_layers_relink_next_headers() {
    let base = frame("hop_frag_udp6");
    let p = dissect(&base);
    assert!(kinds(&p).contains(&"ipv6_frag"), "{:?}", kinds(&p));
    let out = dissect(
        &mutate(
            &base,
            vec![Op::DropLayer {
                path: "ipv6_frag".into(),
            }],
        )
        .unwrap(),
    );
    assert!(!kinds(&out).contains(&"ipv6_frag"));
    assert!(kinds(&out).contains(&"udp"), "{:?}", kinds(&out));

    let base = frame("udp6");
    let dst = comb_wire::layer_from_bytes(&reg(), "ipv6_dst", &[0, 0, 1, 4, 0, 0, 0, 0]).unwrap();
    let out = dissect(
        &mutate(
            &base,
            vec![Op::Splice {
                after: "ipv6".into(),
                layer: dst,
            }],
        )
        .unwrap(),
    );
    assert_eq!(kinds(&out)[1..4], ["ipv6", "ipv6_dst", "udp"]);
    assert_eq!(uint(&out, "ipv6.next_header"), 60);
    assert_eq!(uint(&out, "ipv6_dst.next_header"), 17);
    assert!(out.anomalies().is_empty(), "{:?}", out.anomalies());
}

#[test]
fn slice_keeps_one_fragment_of_the_payload() {
    let base = frame("udp4");
    let out = mutate(
        &base,
        vec![Op::Slice {
            path: "ipv4".into(),
            start: 0,
            len: 8,
        }],
    )
    .unwrap();
    assert_eq!(out.len(), 14 + 20 + 8);
    assert_eq!(&out[34..], &base[34..42]);
    assert_eq!(uint(&dissect(&out), "ipv4.total_len"), 28);
}

#[test]
fn bad_paths_say_what_is_wrong() {
    let base = frame("udp4");
    for (op, want) in [
        (
            Op::DropLayer {
                path: "ipv4.ttl".into(),
            },
            "not a layer path",
        ),
        (Op::DropLayer { path: "tcp".into() }, "no layer `tcp`"),
        (
            Op::Repeat {
                path: "ipv4".into(),
                times: 0,
                index: None,
            },
            "times must be",
        ),
        (
            Op::Set {
                path: "ipv4.src".into(),
                value: Value::Bytes(vec![1, 2]),
            },
            "exactly 4 bytes",
        ),
        (
            Op::DropLayer {
                path: "ipv4]".into(),
            },
            "not a layer path",
        ),
        (
            Op::Set {
                path: "ipv4].ttl".into(),
                value: Value::Uint(1),
            },
            "not a field path",
        ),
        (
            Op::Set {
                path: ".ttl".into(),
                value: Value::Uint(1),
            },
            "not a field path",
        ),
    ] {
        let err = mutate(&base, vec![op]).unwrap_err().to_string();
        assert!(err.contains(want), "{err}");
        assert!(err.starts_with("step 0, op 0"), "{err}");
    }
}

#[test]
fn slice_rejects_overflowing_and_out_of_range_spans() {
    let base = frame("udp4");
    for op in [
        Op::Slice {
            path: "ipv4".into(),
            start: 0,
            len: usize::MAX,
        },
        Op::Slice {
            path: "ipv4".into(),
            start: usize::MAX,
            len: 1,
        },
        Op::Slice {
            path: "ipv4".into(),
            start: 10_000,
            len: 0,
        },
    ] {
        let err = mutate(&base, vec![op]).unwrap_err().to_string();
        assert!(err.contains("payload has"), "{err}");
    }
}

#[test]
fn repeat_and_reorder_limits_are_enforced_before_copying() {
    let base = frame("udp4");
    let err = mutate(
        &base,
        vec![Op::Repeat {
            path: "ipv4".into(),
            times: MAX_REPEAT + 1,
            index: None,
        }],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("times must"), "{err}");
    let err = mutate(
        &base,
        vec![Op::Repeat {
            path: "ipv4".into(),
            times: MAX_TREE_LAYERS,
            index: None,
        }],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("at most 256 layers"), "{err}");
    let err = mutate(
        &frame("tcp_syn"),
        vec![Op::Reorder {
            path: "tcp.options".into(),
            order: vec![0; MAX_REPEAT + 1],
        }],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("at most"), "{err}");
    let err = mutate(
        &base,
        vec![Op::Extend {
            path: "raw.data".into(),
            bytes: Hex(vec![0; MAX_FRAME_LEN]),
        }],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("limit"), "{err}");
}

#[test]
fn case_steps_and_ops_limits_cover_rendering() {
    let base = frame("udp4");
    let mut case = Case::new(vec![Seed::new("ethernet", &base)]);
    case.steps = vec![Step::Send(Send::default()); MAX_STEPS + 1];
    assert!(matches!(case.render(&reg()), Err(CaseError::Limit(_))));
    let mut case = Case::new(vec![Seed::new("ethernet", &base)]);
    case.steps = vec![Step::Send(Send {
        ops: vec![
            OpEntry::new(Op::Auto {
                path: String::new()
            });
            MAX_OPS + 1
        ],
        ..Default::default()
    })];
    assert!(matches!(case.render(&reg()), Err(CaseError::Limit(_))));
}

#[test]
fn case_json_rejects_unknown_fields_anywhere() {
    let json = serde_json::to_string(&sample_case()).unwrap();
    for from_to in [
        (
            r#""schema":"#.to_string(),
            r#""bogus":1,"schema":"#.to_string(),
        ),
        (r#""delta"#.to_string(), r#""bogus":1,"delta"#.to_string()),
        (
            r#""first":"ethernet""#.to_string(),
            r#""first":"ethernet","bogus":1"#.to_string(),
        ),
        (r#""ops":"#.to_string(), r#""bogus":1,"ops":"#.to_string()),
        (
            r#""lineage":{}"#.to_string(),
            r#""lineage":{"bogus":1}"#.to_string(),
        ),
        (
            r#""fixup":"recompute_unless_pinned""#.to_string(),
            r#""fixup":"recompute_unless_pinned","bogus":1"#.to_string(),
        ),
    ] {
        let broken = json.replace(&from_to.0, &from_to.1);
        assert_ne!(broken, json, "missing fragment {}", from_to.0);
        let err = serde_json::from_str::<Case>(&broken)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bogus"), "{err}");
    }
    let bad = json.replace(
        r#""fixup":"recompute_unless_pinned""#,
        r#""fixup":"recompute_sometimes""#,
    );
    assert!(serde_json::from_str::<Case>(&bad).is_err());
}

#[test]
fn lineage_round_trips_and_changes_the_id() {
    let r = reg();
    let mut case = sample_case();
    case.lineage = Lineage {
        parent: Some("corpus:udp4".into()),
        strategy: Some("length_lies".into()),
        mutation_seed: Some(0xdead_beef),
        variant: Some(3),
    };
    case.seal(&r).unwrap();
    assert!(case.id.starts_with("case:length_lies:"), "{}", case.id);
    let json = serde_json::to_string(&case).unwrap();
    let back: Case = serde_json::from_str(&json).unwrap();
    assert_eq!(back.lineage, case.lineage);
    assert_eq!(back, case);
    assert_eq!(back.compute_id(), case.id);
    let mut other = case.clone();
    other.lineage.variant = Some(4);
    assert_ne!(other.compute_id(), case.id);
}

#[test]
fn verify_catches_extra_or_missing_frames() {
    let r = reg();
    let mut case = sample_case();
    case.seal(&r).unwrap();
    let mut extra = case.clone();
    extra.frames.push(Hex(vec![]));
    assert_eq!(extra.verify(&r), Err(CaseError::Mismatch(1)));
    let mut missing = case;
    missing.frames.clear();
    assert_eq!(missing.verify(&r), Err(CaseError::Mismatch(0)));
}

// ---- the Case format ---------------------------------------------------------------------------

fn sample_case() -> Case {
    Case::new(vec![Seed::new("ethernet", &frame("udp4"))]).send(
        0,
        vec![
            OpEntry::new(Op::Pin {
                path: "ipv4.total_len".into(),
                value: None,
                delta: Some(16),
            })
            .because("claim 16 more bytes than were sent")
            .from("manual"),
            OpEntry::new(Op::Boundary {
                path: "udp.src_port".into(),
                edge: Edge::Max,
            }),
        ],
        250,
    )
}

#[test]
fn case_json_round_trips_and_replays() {
    let r = reg();
    let mut case = sample_case();
    let frames = case.seal(&r).unwrap();
    assert_eq!(frames[0].delay_us, 250);
    assert!(case.id.starts_with("case:manual:"), "{}", case.id);
    let json = serde_json::to_string_pretty(&case).unwrap();
    assert!(json.contains(r#""op": "pin""#), "{json}");
    assert!(
        json.contains(r#""reason": "claim 16 more bytes than were sent""#),
        "{json}"
    );
    let back: Case = serde_json::from_str(&json).unwrap();
    assert_eq!(back, case);
    back.verify(&r).unwrap();
    assert_eq!(back.compute_id(), case.id);
}

#[test]
fn case_json_rejects_typos() {
    let json = serde_json::to_string(&sample_case()).unwrap();
    let typo = json.replace(r#""delta""#, r#""detla""#);
    let err = serde_json::from_str::<Case>(&typo).unwrap_err().to_string();
    assert!(err.contains("detla"), "{err}");
    let bad = json.replace(r#""op":"boundary""#, r#""op":"boundry""#);
    assert!(serde_json::from_str::<Case>(&bad).is_err());
}

#[test]
fn verify_catches_a_changed_replay() {
    let r = reg();
    let mut case = sample_case();
    case.seal(&r).unwrap();
    case.frames[0].0[20] ^= 1;
    assert_eq!(case.verify(&r), Err(CaseError::Mismatch(0)));
}

#[test]
fn the_id_follows_the_content() {
    let a = sample_case().compute_id();
    let mut other = sample_case();
    let comb_wire::Step::Send(s) = &mut other.steps[0] else {
        panic!("expected send step");
    };
    s.delay_us = 251;
    assert_ne!(a, other.compute_id());
    assert_eq!(a, sample_case().compute_id());
}

/// The `udp6` frame with a next header no layer is registered for, so the payload is `raw`.
fn unknown_next6() -> Vec<u8> {
    mutate(
        &frame("udp6"),
        vec![Op::Set {
            path: "ipv6.next_header".into(),
            value: Value::Uint(89),
        }],
    )
    .unwrap()
}

#[test]
fn truncate_refuses_a_keep_past_any_frame() {
    for keep in [usize::MAX, usize::MAX - 3, 1 << 40] {
        let err = mutate(
            &frame("udp4"),
            vec![Op::Truncate {
                path: "udp".into(),
                keep,
            }],
        )
        .unwrap_err();
        assert!(err.to_string().contains("nothing to cut"), "{err}");
    }
}

#[test]
fn splice_and_drop_keep_a_next_header_no_layer_names() {
    let base = unknown_next6();
    assert_eq!(kinds(&dissect(&base))[1..], ["ipv6", "raw"]);
    let dst = comb_wire::layer_from_bytes(&reg(), "ipv6_dst", &[0, 0, 1, 4, 0, 0, 0, 0]).unwrap();
    let splice = Op::Splice {
        after: "ipv6".into(),
        layer: dst,
    };
    let out = dissect(&mutate(&base, vec![splice.clone()]).unwrap());
    assert_eq!(kinds(&out)[1..], ["ipv6", "ipv6_dst", "raw"]);
    assert_eq!(uint(&out, "ipv6.next_header"), 60);
    assert_eq!(uint(&out, "ipv6_dst.next_header"), 89);
    assert!(out.anomalies().is_empty(), "{:?}", out.anomalies());

    // Dropping it again gives the seed back.
    let back = mutate(
        &base,
        vec![
            splice,
            Op::DropLayer {
                path: "ipv6_dst".into(),
            },
        ],
    )
    .unwrap();
    assert_eq!(back, base);

    // Every chain ends by naming the seed's protocol, and the payload stays a payload.
    let seed = Seed::new("ethernet", &base);
    let e = expand(&reg(), "ext_chain", &seed, 1, 100).unwrap();
    assert_eq!((e.cases.len(), e.skipped.len()), (6, 0));
    for case in &e.cases {
        let p = dissect(&case.frames[0].0);
        let k = kinds(&p);
        assert_eq!(k.last(), Some(&"raw"), "{k:?}");
        let last = &p.layers[p.layers.len() - 2];
        let next = last
            .fields
            .iter()
            .find(|f| f.name == "next_header")
            .unwrap();
        assert_eq!(next.value.as_uint(), Some(89), "{k:?}");
    }
}

#[test]
fn recompute_all_renders_frames_with_values_nothing_can_compute() {
    let r = reg();
    for name in [
        "icmp_unreach",
        "icmpv6_ptb",
        "quoted_echo6",
        "hop_frag_udp6",
    ] {
        let base = frame(name);
        let mut case = Case::new(vec![Seed::new("ethernet", &base)]).send(0, vec![], 0);
        case.fixup = Fixup::RecomputeAll;
        let frames = case.render(&r).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(frames[0].bytes, base, "{name}");
    }
    // And for everything a strategy makes from them.
    for seed in seeds() {
        for s in STRATEGIES {
            for mut case in expand(&r, s.name, &seed, 1, 10_000).unwrap().cases {
                case.fixup = Fixup::RecomputeAll;
                case.render(&r)
                    .unwrap_or_else(|e| panic!("{:?} {}: {e}", seed.name, s.name));
            }
        }
    }
}

#[test]
fn edits_that_would_outgrow_a_frame_are_refused_before_they_are_made() {
    let base = frame("tcp_syn");
    let big = Op::SetOption {
        path: "tcp.options".into(),
        index: 0,
        kind: None,
        len: None,
        data: Some(Hex(vec![0; 100 * 1024])),
    };
    let grow = [
        Op::Reorder {
            path: "tcp.options".into(),
            order: vec![0; 4096],
        },
        Op::Repeat {
            path: "tcp.options".into(),
            times: 4096,
            index: Some(0),
        },
        Op::Repeat {
            path: "tcp".into(),
            times: 4,
            index: None,
        },
    ];
    for op in grow {
        let err = mutate(&base, vec![big.clone(), op]).unwrap_err();
        assert!(err.to_string().contains("the limit is"), "{err}");
    }
    for path in ["raw.data", "udp"] {
        let chunk = Op::Extend {
            path: path.into(),
            bytes: Hex(vec![0; 200 * 1024]),
        };
        let err = mutate(&frame("udp4"), vec![chunk.clone(), chunk]).unwrap_err();
        assert!(err.to_string().contains("the limit is"), "{path}: {err}");
    }
}

#[test]
fn strategies_work_with_a_registry_missing_layers() {
    let mut r = Registry::new();
    for desc in [
        comb_wire::layers::ethernet(),
        comb_wire::layers::ipv6(),
        comb_wire::layers::udp(),
    ] {
        r.register(desc).unwrap();
    }
    let seed = Seed::new("ethernet", &frame("udp6"));
    for s in STRATEGIES {
        let planned = plan(&r, s.name, &seed).unwrap().count;
        let e = expand(&r, s.name, &seed, 1, 10_000).unwrap();
        assert_eq!(e.cases.len() + e.skipped.len(), planned, "{}", s.name);
    }
    assert_eq!(plan(&r, "ext_chain", &seed).unwrap().count, 0);
    assert_eq!(plan(&r, "frag_overlap", &seed).unwrap().count, 0);
}

#[test]
fn the_id_does_not_depend_on_key_order() {
    let mut case = sample_case();
    case.seal(&reg()).unwrap();
    // The same case with every object's keys reversed is the same case.
    fn reversed(v: serde_json::Value) -> serde_json::Value {
        use serde_json::Value as J;
        match v {
            J::Array(a) => J::Array(a.into_iter().map(reversed).collect()),
            J::Object(m) => {
                let mut entries: Vec<_> = m.into_iter().collect();
                entries.reverse();
                J::Object(entries.into_iter().map(|(k, v)| (k, reversed(v))).collect())
            }
            other => other,
        }
    }
    let flipped = reversed(serde_json::to_value(&case).unwrap());
    let again: Case = serde_json::from_value(flipped).unwrap();
    assert_eq!(again, case);
    assert_eq!(again.compute_id(), case.id);
    // Pinned so a change to how ids are made is a deliberate one.
    let mut bare = Case::new(vec![Seed::new("ethernet", &[0xab; 14])]).send(0, vec![], 7);
    bare.seal(&reg()).unwrap();
    assert_eq!(bare.id, "case:manual:385cc0e28ff47b1d");
}

#[test]
fn every_lie_changes_the_frame() {
    let r = reg();
    for seed in seeds() {
        for strategy in ["length_lies", "tlv_len_lies", "checksum_lies"] {
            for case in expand(&r, strategy, &seed, 1, 10_000).unwrap().cases {
                assert_ne!(
                    case.frames[0].0,
                    seed.frame.0,
                    "{:?} {strategy} variant {:?}: {}",
                    seed.name,
                    case.lineage.variant,
                    serde_json::to_string(&case.steps).unwrap()
                );
            }
        }
    }
}

/// Apply `ops` to a seed and build it, under `fixup`.
fn mutate_seed(seed: Seed, fixup: Fixup, ops: Vec<Op>) -> Result<Vec<u8>, CaseError> {
    let mut case = Case::new(vec![seed]).send(0, ops.into_iter().map(OpEntry::new).collect(), 0);
    case.fixup = fixup;
    Ok(case.render(&reg())?.remove(0).bytes)
}

#[test]
fn no_sequence_of_edits_outgrows_a_frame() {
    let over = comb_wire::MAX_FRAME_LEN + 1024;
    // One value too large.
    let err = mutate(
        &frame("udp4"),
        vec![Op::Set {
            path: "raw.data".into(),
            value: Value::Bytes(vec![0; over]),
        }],
    )
    .unwrap_err();
    assert!(err.to_string().contains("the limit is"), "{err}");
    let err = mutate(
        &frame("tcp_syn"),
        vec![Op::SetOption {
            path: "tcp.options".into(),
            index: 0,
            kind: None,
            len: None,
            data: Some(Hex(vec![0; over])),
        }],
    )
    .unwrap_err();
    assert!(err.to_string().contains("the limit is"), "{err}");

    // Many values that each fit: the packet as a whole is what's bounded, at the op that
    // crosses the line.
    let chunk = |path: &str| Op::Extend {
        path: path.into(),
        bytes: Hex(vec![0; 100 * 1024]),
    };
    let err = mutate(
        &frame("udp4"),
        vec![chunk("ethernet"), chunk("ipv4"), chunk("udp")],
    )
    .unwrap_err()
    .to_string();
    assert!(err.starts_with("step 0, op 2"), "{err}");
    assert!(err.contains("the packet would be"), "{err}");

    // The same through nested layers, each small.
    let dst = comb_wire::layer_from_bytes(&reg(), "ipv6_dst", &[0, 0, 1, 4, 0, 0, 0, 0]).unwrap();
    let mut ops = vec![
        Op::Splice {
            after: "ipv6".into(),
            layer: dst,
        },
        Op::Repeat {
            path: "ipv6_dst".into(),
            times: 16,
            index: None,
        },
    ];
    for i in 0..16 {
        ops.push(Op::Repeat {
            path: format!("ipv6_dst[{i}].options"),
            times: 4000,
            index: Some(0),
        });
    }
    let err = mutate(&frame("udp6"), ops).unwrap_err().to_string();
    assert!(err.contains("the packet would be"), "{err}");

    // A seed too large to be a frame.
    let err = mutate(&vec![0; over], vec![]).unwrap_err();
    assert!(matches!(err, CaseError::Limit(_)), "{err}");
}

#[test]
fn a_spliced_layer_is_held_to_its_descriptor() {
    let base = frame("udp4");
    let mut inner = dissect(&base).layers[1].clone();
    assert_eq!(inner.kind, "ipv4");
    // Hand-written wrong: a checksum that claims to be an ordinary field, and an ordinary
    // field that claims to be computed.
    for f in &mut inner.fields {
        match f.name.as_str() {
            "checksum" => {
                f.value = Value::Uint(0);
                f.state = comb_wire::FieldState::Plain;
            }
            "ttl" => f.state = comb_wire::FieldState::Auto,
            _ => {}
        }
    }
    let splice = Op::Splice {
        after: "ipv4".into(),
        layer: inner.clone(),
    };
    // The given checksum is a pin: it survives the usual fixup and is repaired by the full one.
    let seed = || Seed::new("ethernet", &base);
    let pinned =
        dissect(&mutate_seed(seed(), Fixup::RecomputeUnlessPinned, vec![splice.clone()]).unwrap());
    assert_eq!(kinds(&pinned)[1..3], ["ipv4", "ipv4"]);
    assert_eq!(uint(&pinned, "ipv4[1].checksum"), 0);
    let healed = dissect(&mutate_seed(seed(), Fixup::RecomputeAll, vec![splice.clone()]).unwrap());
    assert!(healed.anomalies().is_empty(), "{:?}", healed.anomalies());
    // And it can be made auto, as any computed field can.
    let auto = dissect(
        &mutate(
            &base,
            vec![
                splice,
                Op::Auto {
                    path: "ipv4[1].checksum".into(),
                },
            ],
        )
        .unwrap(),
    );
    assert!(auto.anomalies().is_empty(), "{:?}", auto.anomalies());

    // A value of the wrong kind, or too wide, is refused.
    for bad in [Value::Bytes(vec![1]), Value::Uint(256)] {
        let mut layer = inner.clone();
        layer
            .fields
            .iter_mut()
            .find(|f| f.name == "ttl")
            .unwrap()
            .value = bad;
        let err = mutate(
            &base,
            vec![Op::Splice {
                after: "ipv4".into(),
                layer,
            }],
        )
        .unwrap_err();
        assert!(err.to_string().contains("the spliced `ipv4.ttl`"), "{err}");
    }
}

#[test]
fn splice_and_drop_keep_the_next_header_of_an_empty_payload() {
    // IPv6 with next header 59 (no next header) and nothing after it.
    let base = mutate(
        &frame("udp6"),
        vec![
            Op::DropLayer { path: "raw".into() },
            Op::DropLayer { path: "udp".into() },
            Op::Set {
                path: "ipv6.next_header".into(),
                value: Value::Uint(59),
            },
        ],
    )
    .unwrap();
    assert_eq!(kinds(&dissect(&base)), ["ethernet", "ipv6"]);
    let dst = comb_wire::layer_from_bytes(&reg(), "ipv6_dst", &[0, 0, 1, 4, 0, 0, 0, 0]).unwrap();
    let splice = Op::Splice {
        after: "ipv6".into(),
        layer: dst,
    };
    let out = dissect(&mutate(&base, vec![splice.clone()]).unwrap());
    assert_eq!(kinds(&out), ["ethernet", "ipv6", "ipv6_dst"]);
    assert_eq!(uint(&out, "ipv6_dst.next_header"), 59);
    assert!(out.anomalies().is_empty(), "{:?}", out.anomalies());
    let back = mutate(
        &base,
        vec![
            splice,
            Op::DropLayer {
                path: "ipv6_dst".into(),
            },
        ],
    )
    .unwrap();
    assert_eq!(back, base);
}

/// `frame` with Ethernet padding, read by its declared lengths so the padding is a trailer.
fn padded(name: &str) -> Seed {
    let mut f = frame(name);
    f.extend_from_slice(&[0; 8]);
    Seed {
        slice_by: comb_wire::SliceBy::Declared,
        ..Seed::new("ethernet", &f)
    }
}

#[test]
fn repeating_a_layer_leaves_its_trailer_at_the_end() {
    let seed = padded("udp4");
    let pkt = seed.dissect(&reg());
    assert!(pkt.layers.iter().any(|l| l.trailer.is_some()));
    let out = mutate_seed(
        seed.clone(),
        Fixup::default(),
        vec![Op::Repeat {
            path: "ipv4".into(),
            times: 3,
            index: None,
        }],
    )
    .unwrap();
    // Two more 20-byte headers, and the padding once, still last.
    assert_eq!(out.len(), seed.frame.0.len() + 40);
    assert!(out.ends_with(&[0; 8]));
    let again = reg().dissect("ethernet", &out, &seed.opts());
    assert!(again.anomalies().is_empty(), "{:?}", again.anomalies());
    assert_eq!(
        again.layers.iter().filter(|l| l.trailer.is_some()).count(),
        1
    );
}

#[test]
fn strategies_hold_on_padded_frames_read_by_declared_length() {
    let r = reg();
    for (name, _) in corpus::corpus() {
        let seed = padded(&name);
        for s in STRATEGIES {
            let planned = plan(&r, s.name, &seed).unwrap().count;
            let e = expand(&r, s.name, &seed, 7, 10_000).unwrap();
            assert!(e.skipped.is_empty(), "{name} {}: {:?}", s.name, e.skipped);
            assert_eq!(e.cases.len(), planned, "{name} {}", s.name);
            for case in &e.cases {
                case.verify(&r).unwrap();
            }
        }
    }
}

#[test]
fn option_storm_pads_only_where_the_format_has_padding() {
    let r = reg();
    let seed = Seed::new("ethernet", &frame("ndp_ra"));
    let e = expand(&r, "option_storm", &seed, 1, 100).unwrap();
    assert!(!e.cases.is_empty() && e.skipped.is_empty());
    for case in &e.cases {
        let steps = serde_json::to_string(&case.steps).unwrap();
        assert!(!steps.contains("padding options"), "{steps}");
        // Every option in the storm is a whole NDP option, as the seed's are.
        let p = dissect(&case.frames[0].0);
        assert!(
            !has(&p, |a| matches!(a, Anomaly::OptionTruncated { .. })),
            "{:?}",
            p.anomalies()
        );
    }
}

#[test]
fn option_storm_stops_at_the_frame_limit() {
    // Padding after the packet leaves room for 12 more bytes, less than either header can hold.
    let r = reg();
    let mut f = frame("tcp_syn");
    f.resize(comb_wire::MAX_FRAME_LEN - 12, 0);
    let seed = Seed {
        slice_by: comb_wire::SliceBy::Declared,
        ..Seed::new("ethernet", &f)
    };
    let e = expand(&r, "option_storm", &seed, 0, usize::MAX).unwrap();
    // Every storm is still made, each as long as the frame allows and no longer.
    assert!(e.skipped.is_empty(), "{:?}", e.skipped);
    assert_eq!(e.cases.len(), 6);
    for case in &e.cases {
        case.verify(&r).unwrap();
        let len = case.frames[0].0.len();
        assert!(
            (f.len() + 4..=comb_wire::MAX_FRAME_LEN).contains(&len),
            "{len}"
        );
    }
}

#[test]
fn pin_by_delta_follows_the_fixup_policy() {
    // With nothing recomputed, a length the fragment flag made uncomputable is left alone,
    // and doesn't stop the checksum being worked out.
    let base = frame("udp4");
    let right = uint(&dissect(&base), "ipv4.checksum");
    let out = mutate_seed(
        Seed::new("ethernet", &base),
        Fixup::None,
        vec![
            Op::Set {
                path: "ipv4.mf".into(),
                value: Value::Uint(1),
            },
            Op::Pin {
                path: "ipv4.checksum".into(),
                value: None,
                delta: Some(1),
            },
        ],
    )
    .unwrap();
    let p = dissect(&out);
    assert_eq!(uint(&p, "ipv4.mf"), 1);
    assert_ne!(uint(&p, "ipv4.checksum"), right);
    assert!(has(&p, |a| matches!(a, Anomaly::BadChecksum { .. })));
}

#[test]
fn truncate_keeps_a_deep_tree_deep() {
    let dst = comb_wire::layer_from_bytes(&reg(), "ipv6_dst", &[0, 0, 1, 4, 0, 0, 0, 0]).unwrap();
    let out = mutate(
        &frame("udp6"),
        vec![
            Op::Splice {
                after: "ipv6".into(),
                layer: dst,
            },
            Op::Repeat {
                path: "ipv6_dst".into(),
                times: 40,
                index: None,
            },
            Op::Truncate {
                path: "udp".into(),
                keep: 4,
            },
            Op::Set {
                path: "ipv6_dst[39].hdr_ext_len".into(),
                value: Value::Uint(0),
            },
        ],
    );
    assert!(out.is_ok(), "{:?}", out.err().map(|e| e.to_string()));
}

#[test]
fn fixup_policies() {
    let r = reg();
    let base = frame("udp4");
    let mut case = sample_case();
    case.fixup = Fixup::RecomputeAll;
    let healed = dissect(&case.render(&r).unwrap()[0].bytes);
    assert!(healed.anomalies().is_empty(), "{:?}", healed.anomalies());
    assert_ne!(
        uint(&healed, "udp.src_port"),
        uint(&dissect(&base), "udp.src_port")
    );

    // With no fixup, the checksums keep the seed's values, so the edited port is uncovered.
    case.fixup = Fixup::None;
    case.steps[0] = comb_wire::Step::Send(comb_wire::Send {
        seed: 0,
        ops: vec![OpEntry::new(Op::Boundary {
            path: "udp.src_port".into(),
            edge: Edge::Max,
        })],
        delay_us: 0,
    });
    let stale = dissect(&case.render(&r).unwrap()[0].bytes);
    assert!(has(&stale, |a| matches!(a, Anomaly::BadChecksum { .. })));
}

#[test]
fn case_limits_are_enforced() {
    let mut case = sample_case();
    case.schema = "wire.case.v0".into();
    assert!(matches!(case.render(&reg()), Err(CaseError::Schema(_))));
    let case = Case::new(vec![]).send(0, vec![], 0);
    assert_eq!(
        case.render(&reg()),
        Err(CaseError::NoSeed { step: 0, seed: 0 })
    );
}

// ---- strategies ------------------------------------------------------------------------------

#[test]
fn every_strategy_plans_exactly_what_it_expands_and_replays() {
    let r = reg();
    let seeds = seeds();
    for s in STRATEGIES {
        let mut total = 0;
        for seed in &seeds {
            let planned = plan(&r, s.name, seed).unwrap();
            let exp = expand(&r, s.name, seed, 7, usize::MAX).unwrap();
            assert_eq!(
                exp.cases.len() + exp.skipped.len(),
                planned.count,
                "{}",
                s.name
            );
            assert!(
                exp.skipped.is_empty(),
                "{} on {:?}: {:?}",
                s.name,
                seed.name,
                exp.skipped
            );
            for case in &exp.cases {
                case.verify(&r).unwrap();
                let json = serde_json::to_string(case).unwrap();
                let back: Case = serde_json::from_str(&json).unwrap();
                assert_eq!(&back, case);
                for f in &case.frames {
                    // Whatever a strategy sends, the codec reads and rebuilds it exactly.
                    let p = dissect(&f.0);
                    assert_eq!(r.build(&p).unwrap(), f.0, "{}", case.id);
                }
            }
            total += exp.cases.len();
        }
        assert!(total > 0, "{} never applied", s.name);
    }
}

#[test]
fn the_same_seed_gives_the_same_cases() {
    let r = reg();
    let seed = Seed::new("ethernet", &frame("udp4"));
    for s in STRATEGIES {
        let a = expand(&r, s.name, &seed, 42, usize::MAX).unwrap();
        let b = expand(&r, s.name, &seed, 42, usize::MAX).unwrap();
        assert_eq!(a, b, "{}", s.name);
    }
    // The mutation seed reaches the random choices.
    let a = expand(&r, "length_lies", &seed, 1, usize::MAX).unwrap();
    let b = expand(&r, "length_lies", &seed, 2, usize::MAX).unwrap();
    assert_ne!(a.cases, b.cases);
}

#[test]
fn expansion_is_refused_over_the_limit() {
    let r = reg();
    let seed = Seed::new("ethernet", &frame("udp4"));
    let n = plan(&r, "length_lies", &seed).unwrap().count;
    assert!(n > 1);
    assert_eq!(
        expand(&r, "length_lies", &seed, 0, n - 1),
        Err(StrategyError::TooMany {
            strategy: "length_lies".into(),
            planned: n,
            limit: n - 1
        })
    );
    assert!(matches!(
        plan(&r, "no_such_strategy", &seed),
        Err(StrategyError::Unknown(_))
    ));
}

fn first_frames(strategy: &str, name: &str) -> Vec<Packet> {
    let r = reg();
    let seed = Seed::new("ethernet", &frame(name));
    expand(&r, strategy, &seed, 3, usize::MAX)
        .unwrap()
        .cases
        .iter()
        .map(|c| dissect(&c.frames[0].0))
        .collect()
}

#[test]
fn length_lies_make_lengths_lie() {
    let frames = first_frames("length_lies", "udp4");
    let lying = frames.iter().filter(|p| !p.anomalies().is_empty()).count();
    // The random value may land on the truth; nothing else can.
    assert!(lying + 3 >= frames.len(), "{lying} of {}", frames.len());
}

#[test]
fn checksum_lies_are_caught_or_mean_none() {
    let frames = first_frames("checksum_lies", "udp4");
    assert_eq!(frames.len(), 8, "ipv4 and udp checksums");
    for (i, p) in frames.iter().enumerate() {
        // Off by one is always wrong.
        if i % 4 == 2 {
            assert!(has(p, |a| matches!(a, Anomaly::BadChecksum { .. })), "{i}");
        }
    }
}

#[test]
fn checksum_valid_but_wrong_field_keeps_checksums_right() {
    let base = dissect(&frame("tcp_syn"));
    let frames = first_frames("checksum_valid_but_wrong_field", "tcp_syn");
    assert!(frames.len() > 10);
    for p in &frames {
        assert!(
            !has(p, |a| matches!(a, Anomaly::BadChecksum { .. })),
            "{:?}",
            p.anomalies()
        );
        assert_ne!(p, &base);
    }
}

#[test]
fn option_storm_fills_the_header() {
    let r = reg();
    let seed = Seed::new("ethernet", &frame("tcp_syn"));
    let exp = expand(&r, "option_storm", &seed, 0, usize::MAX).unwrap();
    // A padding fill for the empty IPv4 options and for TCP's, and each TCP option with data
    // (MSS, SACK permitted, timestamps, window scale) repeated.
    assert_eq!(exp.cases.len(), 6);
    for case in &exp.cases {
        let comb_wire::Step::Send(send) = &case.steps[0] else {
            panic!("expected send step");
        };
        let path = send.ops[0].op.path().to_string();
        let p = dissect(&case.frames[0].0);
        let opts = p.field(&path).unwrap().value.as_options().unwrap();
        assert!(opts.wire_len() >= 36, "{path}: {}", opts.wire_len());
        assert!(!has(&p, |a| matches!(a, Anomaly::LengthMismatch { .. })));
    }
}

#[test]
fn tlv_len_lies_pin_option_lengths() {
    let frames = first_frames("tlv_len_lies", "tcp_syn");
    assert!(!frames.is_empty());
    let odd = frames
        .iter()
        .filter(|p| has(p, |a| matches!(a, Anomaly::OptionTruncated { .. })))
        .count();
    assert!(odd > 0);
}

#[test]
fn chain_depth_nests() {
    let frames = first_frames("chain_depth", "udp4");
    let depths: Vec<usize> = frames
        .iter()
        .map(|p| p.layers.iter().filter(|l| l.kind == "ipv4").count())
        .collect();
    assert_eq!(depths, [2, 8, 33, 64]);
}

#[test]
fn ext_chain_inserts_headers_in_order() {
    let frames = first_frames("ext_chain", "udp6");
    assert_eq!(frames.len(), 6);
    assert_eq!(kinds(&frames[0])[1..4], ["ipv6", "ipv6_dst", "ipv6_hop"]);
    assert_eq!(
        kinds(&frames[5])[1..7],
        [
            "ipv6",
            "ipv6_hop",
            "ipv6_dst",
            "ipv6_route",
            "ipv6_frag",
            "ipv6_dst"
        ]
    );
}

#[test]
fn frag_overlap_splits_into_fragments() {
    let r = reg();
    // An IPv4 datagram with enough payload: a captured TCP data segment.
    let seed = seeds()
        .into_iter()
        .find(|s| {
            let p = s.dissect(&r);
            kinds(&p).contains(&"tcp") && kinds(&p).contains(&"ipv4") && s.frame.0.len() > 100
        })
        .expect("a captured IPv4 TCP segment with data");
    let exp = expand(&r, "frag_overlap", &seed, 9, usize::MAX).unwrap();
    assert_eq!(exp.cases.len(), 5);
    for case in &exp.cases {
        assert!(case.frames.len() >= 2);
        let ids: Vec<u64> = case
            .frames
            .iter()
            .map(|f| uint(&dissect(&f.0), "ipv4.id"))
            .collect();
        assert!(ids.windows(2).all(|w| w[0] == w[1]), "{ids:?}");
    }
    let tiny = dissect(&exp.cases[0].frames[0].0);
    assert_eq!(uint(&tiny, "ipv4.mf"), 1);
    assert_eq!(uint(&tiny, "ipv4.total_len"), 28);
    let past = dissect(&exp.cases[4].frames[1].0);
    assert_eq!(uint(&past, "ipv4.frag_offset"), 8191);

    // IPv6 gets a fragment header after its unfragmentable part.
    let seed = seeds()
        .into_iter()
        .find(|s| {
            let p = s.dissect(&r);
            kinds(&p).contains(&"tcp") && kinds(&p).contains(&"ipv6") && s.frame.0.len() > 100
        })
        .expect("a captured IPv6 TCP segment with data");
    let exp = expand(&r, "frag_overlap", &seed, 9, usize::MAX).unwrap();
    assert_eq!(exp.cases.len(), 5);
    let first = dissect(&exp.cases[0].frames[0].0);
    assert_eq!(kinds(&first)[1..3], ["ipv6", "ipv6_frag"]);
    assert_eq!(uint(&first, "ipv6_frag.m"), 1);
    assert_eq!(uint(&first, "ipv6.next_header"), 44);
    let second = dissect(&exp.cases[0].frames[1].0);
    assert_eq!(uint(&second, "ipv6_frag.frag_offset"), 1);
    assert_eq!(uint(&second, "ipv6_frag.m"), 0);
}

#[test]
fn wrong_field_strategy_keeps_steering_fields() {
    let r = reg();
    for name in ["udp4", "tcp_syn", "hop_frag_udp6"] {
        let seed = Seed::new("ethernet", &frame(name));
        let exp = expand(&r, "checksum_valid_but_wrong_field", &seed, 3, usize::MAX).unwrap();
        for case in &exp.cases {
            let comb_wire::Step::Send(send) = &case.steps[0] else {
                panic!("expected send step");
            };
            let path = send.ops[0].op.path();
            let field = path.split_once('.').map_or(path, |(_, f)| f);
            assert!(
                !["proto", "frag_offset", "mf", "m", "next_header", "type"].contains(&field),
                "{name}: steering field {path}"
            );
        }
    }
}

fn ipv6_ext_seed(ops: Vec<Op>) -> Seed {
    let r = reg();
    let mut case = Case::new(vec![Seed::new("ethernet", &frame("udp6"))]).send(
        0,
        ops.into_iter().map(OpEntry::new).collect(),
        0,
    );
    let bytes = case.seal(&r).unwrap().remove(0).bytes;
    Seed::new("ethernet", &bytes)
}

#[test]
fn frag_overlap_anchors_after_per_fragment_ipv6_headers() {
    let r = reg();
    let ext = |kind: &str, bytes: &[u8]| {
        layer_from_bytes(&r, kind, bytes).unwrap_or_else(|| panic!("{kind} does not dissect"))
    };
    let hop = || ext("ipv6_hop", &[0, 0, 1, 4, 0, 0, 0, 0]);
    let dst = || ext("ipv6_dst", &[0, 0, 1, 4, 0, 0, 0, 0]);
    let route = || ext("ipv6_route", &[0, 0, 253, 0, 0, 0, 0, 0]);
    let grow = || Op::Extend {
        path: "raw.data".into(),
        bytes: Hex(vec![0xaa; 12]),
    };

    // With a Routing header, the Per-Fragment headers include everything up to and including
    // it, so Destination Options before it are not part of the fragmentable payload.
    let seed = ipv6_ext_seed(vec![
        Op::Splice {
            after: "ipv6".into(),
            layer: route(),
        },
        Op::Splice {
            after: "ipv6".into(),
            layer: dst(),
        },
        Op::Splice {
            after: "ipv6".into(),
            layer: hop(),
        },
        grow(),
    ]);
    let seed_frame = seed.frame.0.clone();
    let exp = expand(&r, "frag_overlap", &seed, 9, usize::MAX).unwrap();
    assert_eq!(exp.cases.len(), 5);
    let first = exp.cases[0].frames[0].0.clone();
    let p = dissect(&first);
    assert_eq!(
        kinds(&p)[..6],
        [
            "ethernet",
            "ipv6",
            "ipv6_hop",
            "ipv6_dst",
            "ipv6_route",
            "ipv6_frag"
        ]
    );
    assert_eq!(uint(&p, "ipv6.next_header"), 0);
    assert_eq!(uint(&p, "ipv6_hop.next_header"), 60);
    assert_eq!(uint(&p, "ipv6_dst.next_header"), 43);
    assert_eq!(uint(&p, "ipv6_route.next_header"), 44);
    assert_eq!(uint(&p, "ipv6_frag.next_header"), 17);
    assert_eq!(uint(&p, "ipv6_frag.frag_offset"), 0);
    assert_eq!(uint(&p, "ipv6_frag.m"), 1);
    // The tiny first fragment carries the first 8 bytes after the Per-Fragment headers:
    // the UDP header, not the Destination Options header.
    let start = 14 + 40 + 8 + 8 + 8; // ethernet + ipv6 + hop + dst + route
    assert_eq!(&first[start + 8..], &seed_frame[start..start + 8]);

    // Without a Routing header, only Hop-by-Hop is per-fragment; Destination Options is
    // fragmentable.
    let seed = ipv6_ext_seed(vec![
        Op::Splice {
            after: "ipv6".into(),
            layer: dst(),
        },
        Op::Splice {
            after: "ipv6".into(),
            layer: hop(),
        },
        grow(),
    ]);
    let exp = expand(&r, "frag_overlap", &seed, 9, usize::MAX).unwrap();
    let first = exp.cases[0].frames[0].0.clone();
    let p = dissect(&first);
    assert_eq!(
        kinds(&p)[..5],
        ["ethernet", "ipv6", "ipv6_hop", "ipv6_frag", "ipv6_dst"]
    );
    assert_eq!(uint(&p, "ipv6_frag.next_header"), 60);
}

#[test]
fn grouping_puts_outliers_last() {
    let o = |case: &str, response: &str, anomalies: &[&str]| Outcome {
        case: case.into(),
        response: response.into(),
        anomalies: anomalies.iter().map(|s| s.to_string()).collect(),
    };
    let groups = group_outcomes(
        &[
            o("a", "none", &["ipv4:length_mismatch"]),
            o("b", "none", &["ipv4:length_mismatch"]),
            o("c", "icmp:3/4", &[]),
            o(
                "d",
                "none",
                &["ipv4:length_mismatch", "ipv4:length_mismatch"],
            ),
        ],
        2,
    );
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].count, 3);
    assert_eq!(groups[0].cases, ["a", "b"]);
    assert!(!groups[0].outlier);
    assert!(groups[1].outlier);
    assert_eq!(groups[1].cases, ["c"]);
}

// ---- random operator sequences -----------------------------------------------------------------

/// An operator built from raw choices against the seed's own layers and fields, picked to fit
/// the field's type, so most of them apply.
fn pick_op(p: &Packet, (kind, layer, field, value): (u8, usize, usize, u64)) -> Op {
    let li = layer % p.layers.len();
    let l = &p.layers[li];
    let lpath = p.layer_path(li);
    let f = &l.fields[field % l.fields.len()];
    let fpath = format!("{lpath}.{}", f.name);
    let small = (value % 64) as usize;
    // One in four is a whole-layer operator.
    if kind % 4 == 0 {
        return match (kind / 4) % 6 {
            0 => Op::Extend {
                path: lpath,
                bytes: Hex(vec![0xa5; small]),
            },
            1 => Op::Truncate {
                path: lpath,
                keep: small,
            },
            2 => Op::Repeat {
                path: lpath,
                times: 1 + small % 6,
                index: None,
            },
            3 => Op::DropLayer { path: lpath },
            4 => Op::Splice {
                after: lpath,
                layer: l.clone(),
            },
            _ => Op::Slice {
                path: lpath,
                start: small % 16,
                len: (value as usize >> 8) % 64,
            },
        };
    }
    let computed = f.state != comb_wire::FieldState::Plain;
    match &f.value {
        Value::Uint(_) => match (kind / 4) % 6 {
            0 => Op::Set {
                path: fpath,
                value: Value::Uint(value & ((1u128 << f.bit_len) - 1) as u64),
            },
            1 => Op::FlipBits {
                path: fpath,
                mask: value & ((1u128 << f.bit_len.min(8)) - 1) as u64,
                at: None,
            },
            2 => Op::Boundary {
                path: fpath,
                edge: Edge::ALL[small % Edge::ALL.len()],
            },
            3 if computed => Op::Pin {
                path: fpath,
                value: None,
                delta: Some((value % 9) as i64 - 4),
            },
            4 if computed => Op::Stale { path: fpath },
            5 if computed => Op::Auto { path: fpath },
            _ => Op::Boundary {
                path: fpath,
                edge: Edge::Max,
            },
        },
        Value::Bytes(b) => match (kind / 4) % 4 {
            0 if !b.is_empty() => Op::FlipBits {
                path: fpath,
                mask: value & 0xff,
                at: Some(small % b.len()),
            },
            1 => Op::Extend {
                path: fpath,
                bytes: Hex(vec![value as u8; small % 8]),
            },
            2 if !b.is_empty() => Op::Truncate {
                path: fpath,
                keep: small % b.len(),
            },
            _ => Op::Set {
                path: fpath,
                value: Value::Bytes(vec![value as u8; b.len()]),
            },
        },
        Value::Options(o) => {
            let n = o.items.len().max(1);
            match (kind / 4) % 3 {
                0 => Op::Repeat {
                    path: fpath,
                    times: 1 + small % 4,
                    index: Some(small % n),
                },
                1 => Op::Reorder {
                    path: fpath,
                    order: (0..o.items.len()).rev().collect(),
                },
                _ => Op::SetOption {
                    path: fpath,
                    index: small % n,
                    kind: None,
                    len: Some(value as u8),
                    data: None,
                },
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Any operator sequence either fails with a message or produces frames that dissect and
    /// rebuild exactly, and a case that survives JSON.
    #[test]
    fn random_operator_sequences_are_safe(
        which in any::<usize>(),
        raw in proptest::collection::vec((any::<u8>(), any::<usize>(), any::<usize>(), any::<u64>()), 1..5),
        fixup in prop_oneof![
            Just(Fixup::RecomputeUnlessPinned),
            Just(Fixup::RecomputeAll),
            Just(Fixup::None)
        ],
    ) {
        let r = reg();
        let seeds = seeds();
        let seed = seeds[which % seeds.len()].clone();
        let p = seed.dissect(&r);
        let ops: Vec<OpEntry> = raw.into_iter().map(|c| OpEntry::new(pick_op(&p, c))).collect();
        let mut case = Case::new(vec![seed]).send(0, ops, 0);
        case.fixup = fixup;
        if case.seal(&r).is_ok() {
            for f in &case.frames {
                let d = dissect(&f.0);
                prop_assert_eq!(&r.build(&d).unwrap(), &f.0);
            }
            let back: Case = serde_json::from_str(&serde_json::to_string(&case).unwrap()).unwrap();
            prop_assert_eq!(&back, &case);
            back.verify(&r).unwrap();
        }
    }
}
