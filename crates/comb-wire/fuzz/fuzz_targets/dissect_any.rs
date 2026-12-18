//! Any bytes, dissected from any layer, rebuild byte-for-byte in both views and through JSON.
#![no_main]

use comb_wire::Registry;
use comb_wire_fuzz::{assert_round_trip, parse};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::standard);

fuzz_target!(|data: &[u8]| {
    let r = &*REGISTRY;
    let Some(case) = parse(data, r) else { return };
    assert_round_trip(r, &case.first, case.frame, &case.opts);
});
