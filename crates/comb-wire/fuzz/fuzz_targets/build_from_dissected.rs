//! Dissect any bytes, return every lie to auto, and build. Build may refuse (a value that can't be
//! represented, or a checksum that needs context a quoted packet lacks), but when it succeeds the
//! result is a well-formed frame: it round-trips, and healing it again changes nothing.
#![no_main]

use comb_wire::{DissectOptions, Registry, SliceBy};
use comb_wire_fuzz::{assert_round_trip, auto_all, kinds, parse};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::standard);

fuzz_target!(|data: &[u8]| {
    let r = &*REGISTRY;
    let Some(case) = parse(data, r) else { return };
    let opts = DissectOptions {
        slice_by: SliceBy::Captured,
        ..case.opts
    };
    let mut pkt = r.dissect(&case.first, case.frame, &opts);
    auto_all(&mut pkt);
    let Ok(healed) = r.build(&pkt) else { return };
    assert_round_trip(r, &case.first, &healed, &opts);

    // A fixed point: the healed frame has nothing left to heal, as long as it still dissects to
    // the same layers (fixing a length can expose a layer that was hidden before).
    let mut again = r.dissect(&case.first, &healed, &opts);
    if kinds(&again) != kinds(&pkt) {
        return;
    }
    auto_all(&mut again);
    let twice = r
        .build(&again)
        .expect("a healed frame builds after healing");
    assert!(twice == healed, "healing is not idempotent\n{again:#?}");
});
