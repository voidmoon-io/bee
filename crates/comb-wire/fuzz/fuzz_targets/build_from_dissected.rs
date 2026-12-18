//! Dissect any bytes, return every lie to auto, and build. Build may refuse (a value that can't be
//! represented, or a checksum that needs context a quoted packet lacks), but when it succeeds the
//! result is still lossless: it round-trips, and healing it again changes nothing.
#![no_main]

use comb_wire::{FieldState, Registry};
use comb_wire_fuzz::{assert_round_trip, auto_all, layout, parse};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::standard);

fuzz_target!(|data: &[u8]| {
    let r = &*REGISTRY;
    let Some(case) = parse(data, r) else { return };
    let opts = case.opts;
    let mut pkt = r.dissect(&case.first, case.frame, &opts);
    // With no edits, the same lengths and checksum context are available to build
    // as to dissect. A missing expected value identifies an unhealable field.
    let may_refuse = pkt.layers.iter().flat_map(|l| &l.fields).any(|f| {
        f.state == FieldState::PreserveStale
            || (f.state == FieldState::Pinned && f.expected.is_none())
    });
    auto_all(&mut pkt);
    let healed = match r.build(&pkt) {
        Ok(frame) => frame,
        Err(_) if may_refuse => return,
        Err(e) => panic!("all computed values were available: {e}"),
    };
    assert_round_trip(r, &case.first, &healed, &opts);

    // A fixed point: the healed frame has nothing left to heal, as long as it still dissects to
    // the same field layout (fixing a length can expose a layer that was hidden before).
    let mut again = r.dissect(&case.first, &healed, &opts);
    if layout(&again) != layout(&pkt) {
        return;
    }
    assert!(
        again
            .layers
            .iter()
            .flat_map(|l| &l.fields)
            .all(|f| matches!(f.state, FieldState::Auto | FieldState::Plain)),
        "healed frame still has a stale or pinned field: {again:#?}"
    );
    auto_all(&mut again);
    let twice = r
        .build(&again)
        .expect("a healed frame builds after healing");
    assert!(twice == healed, "healing is not idempotent\n{again:#?}");
});
