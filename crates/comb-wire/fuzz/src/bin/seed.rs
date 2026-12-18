//! Write the checked-in seed set (`fuzz/seeds/`) from the Tear corpus (`test/tear/wire-corpus.ts`),
//! so the two share one list of frames, and from the captures in `testdata/pcap/`. Run from
//! `crates/comb-wire/fuzz`:
//!
//! ```sh
//! cargo +nightly run --bin seed
//! ```
//!
//! Each frame is written as it is (from ethernet), and, when it carries IPv4 or IPv6, again from the
//! IP header, plus once with the declared-length flag set. Capture frames with the same layer stack,
//! length, and header shape as an earlier one are skipped.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use comb_wire::{DissectOptions, Packet, Registry, Value};
use comb_wire_fuzz::entries;

#[path = "../../../tests/support/pcap.rs"]
mod pcap;

fn main() {
    let corpus = fs::read_to_string("../../../test/tear/wire-corpus.ts").expect("run from fuzz/");
    let out = Path::new("seeds");
    fs::create_dir_all(out).unwrap();
    let names = entries(&Registry::standard());
    let index = |n: &str| names.iter().position(|e| e == n).unwrap() as u8;

    // Only the `corpus` object: later tables in the file share its `key: "…",` shape.
    let block = corpus
        .split_once("export const corpus = {")
        .and_then(|(_, rest)| rest.split_once("\n};"))
        .expect("an `export const corpus = { … };` block")
        .0;
    let mut written = 0;
    for line in block.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let (key, rest) = line.split_once(':').expect("expected a named hex frame");
        assert!(
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid seed name: {key}"
        );
        let hex = rest
            .trim()
            .trim_end_matches(',')
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .expect("expected a complete hex string");
        written += write(out, key, &decode(hex), &index);
    }
    assert!(written > 0, "no frames found in wire-corpus.ts");
    // Captures repeat themselves (a TCP stream is mostly ACKs), so keep the first frame of each
    // layer stack, length, and header shape. Shape includes flags, option layouts and small header
    // fields, so a SYN-ACK or FIN isn't dropped just because it's the same size as an ACK.
    let registry = Registry::standard();
    let mut shapes = BTreeSet::new();
    let mut captured = 0;
    for (file, frames) in pcap::read_dir(Path::new("../testdata/pcap")) {
        for (i, frame) in frames.iter().enumerate() {
            let pkt = registry.dissect("ethernet", frame, &DissectOptions::default());
            if shapes.insert((shape(&pkt), frame.len())) {
                captured += write(out, &format!("pcap-{file}-{i:03}"), frame, &index);
            }
        }
    }
    assert!(captured > 0, "no frames found in testdata/pcap");
    written += captured;
    println!("wrote {written} seeds");
}

/// A parser-relevant view of one packet: layer kinds, field widths, option kinds and lengths, and
/// header fields that distinguish variants (TCP flags, ICMP types, fragment offsets, ...).
/// Volatile per-packet values such as sequence numbers, ports, checksums, IDs and flow labels are
/// left out so repeated frames of a stream collapse.
fn shape(pkt: &Packet) -> Vec<(String, Vec<String>)> {
    pkt.layers
        .iter()
        .map(|layer| {
            let fields = layer
                .fields
                .iter()
                .map(|f| {
                    let value = match &f.value {
                        Value::Uint(v)
                            if !matches!(
                                f.name.as_str(),
                                "src_port"
                                    | "dst_port"
                                    | "seq"
                                    | "ack_seq"
                                    | "window"
                                    | "urg_ptr"
                                    | "checksum"
                                    | "id"
                                    | "ident"
                                    | "flow_label"
                            ) =>
                        {
                            format!("={v}")
                        }
                        Value::Options(o) => format!(
                            "[{}]",
                            o.items
                                .iter()
                                .map(|i| format!("{:02x}:{}", i.kind, i.wire_len()))
                                .collect::<Vec<_>>()
                                .join(",")
                        ),
                        _ => String::new(),
                    };
                    format!("{}:{}:{value}", f.name, f.bit_len)
                })
                .collect();
            (layer.kind.clone(), fields)
        })
        .collect()
}

/// Write the seeds for one frame: from ethernet and, for IP frames, from the IP header, each in
/// both views. Returns how many were written.
fn write(out: &Path, key: &str, frame: &[u8], index: &impl Fn(&str) -> u8) -> usize {
    let mut written = 0;
    let mut cases = vec![("eth".to_string(), index("ethernet"), frame.to_vec())];
    // Skip any VLAN tags to find the EtherType.
    let mut at = 12;
    while frame.get(at..at + 2) == Some(&[0x81, 0x00])
        || frame.get(at..at + 2) == Some(&[0x88, 0xa8])
    {
        at += 4;
    }
    match frame.get(at..at + 2) {
        Some([0x08, 0x00]) => cases.push(("ip".into(), index("ipv4"), frame[at + 2..].to_vec())),
        Some([0x86, 0xdd]) => cases.push(("ip".into(), index("ipv6"), frame[at + 2..].to_vec())),
        _ => {}
    }
    for (tag, entry, body) in cases {
        for (flags, suffix) in [(0u8, ""), (1, "-declared")] {
            let mut seed = vec![entry, flags, 0];
            seed.extend_from_slice(&body);
            fs::write(out.join(format!("{key}-{tag}{suffix}")), seed).unwrap();
            written += 1;
        }
    }
    written
}

fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
