//! Dissect, apply up to four field edits (set a uint or return it to auto), build, and dissect the
//! result. Edits may be refused; whatever builds must round-trip, and a set field reads back as
//! written when every field still sits where it did (one edit can resize a header and move the
//! next one, so the same layer kinds alone isn't enough).
#![no_main]

use std::collections::HashMap;
use std::sync::LazyLock;

use comb_wire::{DissectOptions, Registry, SliceBy, Value};
use comb_wire_fuzz::{assert_round_trip, layout, mask, parse, uint_fields, Edit};
use libfuzzer_sys::fuzz_target;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::standard);

fuzz_target!(|data: &[u8]| {
    let r = &*REGISTRY;
    let Some(case) = parse(data, r) else { return };
    let opts = DissectOptions {
        slice_by: SliceBy::Captured,
        ..case.opts
    };
    let mut pkt = r.dissect(&case.first, case.frame, &opts);
    let before = pkt.clone();
    let fields = uint_fields(&pkt);
    if fields.is_empty() {
        return;
    }

    // The last value written to each path, if the last edit to it was a set.
    let mut written: HashMap<String, u64> = HashMap::new();
    for edit in &case.edits {
        match *edit {
            Edit::Set { field, value } => {
                let f = &fields[usize::from(field) % fields.len()];
                let v = mask(value, f.bits);
                if r.set(&mut pkt, &f.path, Value::Uint(v)).is_ok() {
                    written.insert(f.path.clone(), v);
                }
            }
            Edit::Auto { field } => {
                let f = &fields[usize::from(field) % fields.len()];
                if pkt.auto(&f.path).is_ok() {
                    written.remove(&f.path);
                }
            }
        }
    }

    let Ok(built) = r.build(&pkt) else { return };
    assert_round_trip(r, &case.first, &built, &opts);

    let after = r.dissect(&case.first, &built, &opts);
    if layout(&after) != layout(&before) {
        return;
    }
    let now = uint_fields(&after);
    for (path, v) in &written {
        let got = now.iter().find(|f| &f.path == path).map(|f| f.value);
        assert!(
            got == Some(*v),
            "{path} = {v} read back as {got:?}\n{after:#?}"
        );
    }
});
