//! Real traffic: every frame in `testdata/pcap/` (made by `testdata/pcap/capture.sh` from Linux
//! kernel traffic between two network namespaces) dissects with no anomalies and rebuilds byte for
//! byte in both views, and together the captures reach every layer they are meant to cover.

use std::collections::BTreeSet;
use std::path::Path;

use comb_wire::{DissectOptions, Registry, SliceBy};

#[path = "support/pcap.rs"]
mod pcap;

fn captures() -> Vec<(String, Vec<Vec<u8>>)> {
    let caps = pcap::read_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pcap"));
    assert!(caps.len() >= 7, "captures not found");
    caps
}

#[test]
fn captured_frames_are_clean_and_round_trip() {
    let r = Registry::standard();
    for (file, frames) in captures() {
        assert!(!frames.is_empty(), "{file}: no frames");
        for (i, frame) in frames.iter().enumerate() {
            for slice_by in [SliceBy::Captured, SliceBy::Declared] {
                let opts = DissectOptions {
                    slice_by,
                    ..DissectOptions::default()
                };
                let pkt = r.dissect("ethernet", frame, &opts);
                assert!(
                    pkt.anomalies().is_empty(),
                    "{file} #{i} ({slice_by:?}): {:?}\n{}",
                    pkt.anomalies(),
                    pkt.summary().join("\n")
                );
                let built = r
                    .build(&pkt)
                    .unwrap_or_else(|e| panic!("{file} #{i}: build failed: {e}"));
                assert!(
                    built == *frame,
                    "{file} #{i} ({slice_by:?}): rebuild differs"
                );
            }
        }
    }
}

#[test]
fn captures_cover_the_layers_they_were_made_for() {
    let r = Registry::standard();
    let mut seen = BTreeSet::new();
    for (_, frames) in captures() {
        for frame in &frames {
            let pkt = r.dissect("ethernet", frame, &DissectOptions::default());
            seen.extend(pkt.layers.iter().map(|l| l.kind.clone()));
        }
    }
    let missing: Vec<&str> = [
        "ethernet",
        "dot1q",
        "arp",
        "ipv4",
        "ipv6",
        "ipv6_hop",
        "ipv6_dst",
        "ipv6_frag",
        "udp",
        "tcp",
        "icmp",
        "icmp_echo",
        "icmp_unreach",
        "icmpv6",
        "icmpv6_echo",
        "icmpv6_error",
        "ndp_rs",
        "ndp_ns",
        "ndp_na",
        "mldv2_report",
    ]
    .into_iter()
    .filter(|k| !seen.contains(*k))
    .collect();
    assert!(
        missing.is_empty(),
        "never reached: {missing:?} (saw {seen:?})"
    );
}
