//! A reader for the classic pcap files in `testdata/pcap/`, shared by the tests and the fuzz seed
//! generator (`fuzz/src/bin/seed.rs` includes this file). Ethernet only, either byte order, either
//! timestamp resolution; pcapng is not supported.

use std::fs;
use std::path::{Path, PathBuf};

/// Every `.pcap` file in `dir`, sorted by name, with its Ethernet frames in capture order.
pub fn read_dir(dir: &Path) -> Vec<(String, Vec<Vec<u8>>)> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "pcap"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            let bytes = fs::read(&p).unwrap();
            let frames = frames(&bytes).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (name, frames)
        })
        .collect()
}

/// The frames of one classic pcap file. Records cut short by the capture's snap length are
/// returned as captured.
pub fn frames(file: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let header = file.get(..24).ok_or("shorter than a pcap header")?;
    let magic: [u8; 4] = header[..4].try_into().unwrap();
    let u32_at: fn([u8; 4]) -> u32 = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => u32::from_le_bytes,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => u32::from_be_bytes,
        _ => return Err(format!("not a classic pcap file (magic {magic:02x?})")),
    };
    let word = |b: &[u8], at: usize| u32_at(b[at..at + 4].try_into().unwrap());
    let linktype = word(header, 20) & 0x0fff_ffff;
    if linktype != 1 {
        return Err(format!("link type {linktype}, expected 1 (Ethernet)"));
    }
    let mut out = Vec::new();
    let mut at = 24;
    while at < file.len() {
        let record = file.get(at..at + 16).ok_or("truncated record header")?;
        let caplen = word(record, 8) as usize;
        // A capture length near the address space must be an error, not a wrapped index.
        let end = (at + 16).checked_add(caplen).ok_or("truncated record")?;
        let data = file.get(at + 16..end).ok_or("truncated record")?;
        out.push(data.to_vec());
        at = end;
    }
    Ok(out)
}
