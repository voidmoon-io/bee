//! Check uint edits on the wire even if they change dispatch or declared boundaries.
//! Also check the reparsed value whenever the edited field still spans the same bits.
#![no_main]

use std::collections::HashMap;
use std::sync::LazyLock;

use comb_wire::{FieldState, Registry, Value};
use comb_wire_fuzz::{assert_round_trip, mask, parse, uint_fields, Edit};
use libfuzzer_sys::fuzz_target;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::standard);

fuzz_target!(|data: &[u8]| {
    let r = &*REGISTRY;
    let Some(case) = parse(data, r) else { return };
    let opts = case.opts;
    let mut pkt = r.dissect(&case.first, case.frame, &opts);
    let fields = uint_fields(&pkt);
    if fields.is_empty() {
        return;
    }

    // The last value written to each path, if the last edit to it was a set.
    let mut written: HashMap<&str, (&comb_wire_fuzz::UintField, u64)> = HashMap::new();
    for edit in &case.edits {
        match *edit {
            Edit::Set { field, value } => {
                let f = &fields[usize::from(field) % fields.len()];
                let v = mask(value, f.bits);
                r.set(&mut pkt, &f.path, Value::Uint(v))
                    .expect("masked uint fits");
                let edited = pkt.field(&f.path).unwrap();
                assert_eq!(edited.value, Value::Uint(v));
                assert_eq!(
                    edited.state,
                    if f.state == FieldState::Plain {
                        FieldState::Plain
                    } else {
                        FieldState::Pinned
                    }
                );
                written.insert(&f.path, (f, v));
            }
            Edit::Auto { field } => {
                let f = &fields[usize::from(field) % fields.len()];
                let result = pkt.auto(&f.path);
                if f.state == FieldState::Plain {
                    assert!(result.is_err());
                } else {
                    result.expect("computed field accepts auto");
                    assert_eq!(pkt.field(&f.path).unwrap().state, FieldState::Auto);
                    written.remove(f.path.as_str());
                }
            }
        }
    }

    let Ok(built) = r.build(&pkt) else { return };
    assert_round_trip(r, &case.first, &built, &opts);

    // Uint edits never resize the build tree. Even if dispatch changes on reparse,
    // the edited bits must be present at their original absolute offset.
    assert_eq!(built.len(), case.frame.len());
    let after = r.dissect(&case.first, &built, &opts);
    for (path, (f, v)) in written {
        let bits = (f.offset..f.offset + f.bits as usize).fold(0u64, |acc, i| {
            (acc << 1) | u64::from((built[i / 8] >> (7 - i % 8)) & 1)
        });
        assert_eq!(bits, v, "{path} on wire");
        if let Ok(got) = after.field(path) {
            if got.bit_offset == Some(f.offset as u64) && got.bit_len == f.bits {
                assert_eq!(got.value, Value::Uint(v), "{path} on reparse");
            }
        }
    }
});
