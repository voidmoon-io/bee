//! Write the checked-in seed set (`fuzz/seeds/`) from the Tear corpus (`test/tear/wire-corpus.ts`),
//! so the two share one list of frames. Run from `crates/comb-wire/fuzz`:
//!
//! ```sh
//! cargo +nightly run --bin seed
//! ```
//!
//! Each frame is written as it is (from ethernet), and, when it carries IPv4 or IPv6, again from the
//! IP header, plus once with the declared-length flag set.

use std::fs;
use std::path::Path;

use comb_wire::Registry;
use comb_wire_fuzz::entries;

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
        let frame = decode(hex);
        let mut cases = vec![("eth".to_string(), index("ethernet"), frame.clone())];
        // Skip any VLAN tags to find the EtherType.
        let mut at = 12;
        while frame.get(at..at + 2) == Some(&[0x81, 0x00])
            || frame.get(at..at + 2) == Some(&[0x88, 0xa8])
        {
            at += 4;
        }
        match frame.get(at..at + 2) {
            Some([0x08, 0x00]) => {
                cases.push(("ip".into(), index("ipv4"), frame[at + 2..].to_vec()))
            }
            Some([0x86, 0xdd]) => {
                cases.push(("ip".into(), index("ipv6"), frame[at + 2..].to_vec()))
            }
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
    }
    assert!(written > 0, "no frames found in wire-corpus.ts");
    println!("wrote {written} seeds");
}

fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
