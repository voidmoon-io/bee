//! Pure, zero-dependency PCAPNG evidence writer and reader for Wire Case runs
//! (synthesis #13, MOON-413).
//!
//! Layout follows the IETF PCAPNG specification:
//! - One Section Header Block (SHB, `0x0A0D0D0A`) per [`CaseRun`].
//! - One Interface Description Block (IDB, `0x00000001`) per section with `LINKTYPE_ETHERNET` (1),
//!   microsecond timestamp resolution (`if_tsresol = 6`), `if_name`, and `if_description`.
//! - One Enhanced Packet Block (EPB, `0x00000006`) per frame carrying:
//!   - `epb_flags` (code 2): inbound (`1`) for received frames, outbound (`2`) for sent frames.
//!   - `epb_packetid` (code 5): monotonic 64-bit packet ID within the section.
//!   - `opt_comment` (code 1): Case ID, outcome, step index, frame signature, anomalies, and
//!     mutation lineage so any Wire run or Crash report opens cleanly in Wireshark with full
//!     provenance attached.

use bee_core::safe_text::safe_line;
use comb_wire::{Case, Step};

use super::run::{BatchRun, CaseRun, Direction, FrameRecord};

const BLOCK_SHB: u32 = 0x0A0D_0D0A;
const BLOCK_IDB: u32 = 0x0000_0001;
const BLOCK_EPB: u32 = 0x0000_0006;

const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const LINKTYPE_ETHERNET: u16 = 1;

const OPT_ENDOFOPT: u16 = 0;
const OPT_COMMENT: u16 = 1;
const OPT_SHB_USERAPPL: u16 = 4;
const OPT_IDB_NAME: u16 = 2;
const OPT_IDB_DESCRIPTION: u16 = 3;
const OPT_IDB_TSRESOL: u16 = 9;
const OPT_EPB_FLAGS: u16 = 2;
const OPT_EPB_PACKETID: u16 = 5;

const EPB_FLAG_INBOUND: u32 = 1;
const EPB_FLAG_OUTBOUND: u32 = 2;

/// Encode a single [`CaseRun`] as a self-contained PCAPNG capture (one section).
pub fn encode_case_run(lab: &str, iface: &str, case: Option<&Case>, run: &CaseRun) -> Vec<u8> {
    let mut out = Vec::new();
    write_case_section(&mut out, lab, iface, case, run);
    out
}

/// Encode a [`BatchRun`] as a multi-section PCAPNG capture (one section per Case, synthesis #13).
pub fn encode_batch_run(
    lab: &str,
    iface: &str,
    cases: &dyn Fn(&str) -> Option<Case>,
    batch: &BatchRun,
) -> Vec<u8> {
    let mut out = Vec::new();
    for run in &batch.runs {
        let case = cases(&run.outcome.case);
        write_case_section(&mut out, lab, iface, case.as_ref(), run);
    }
    out
}

/// Append one PCAPNG section (SHB + IDB + EPBs) for `run` to `out`.
pub fn write_case_section(
    out: &mut Vec<u8>,
    lab: &str,
    iface: &str,
    case: Option<&Case>,
    run: &CaseRun,
) {
    // 1. Section Header Block
    let mut shb_body = Vec::with_capacity(64);
    shb_body.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
    shb_body.extend_from_slice(&1u16.to_le_bytes()); // major
    shb_body.extend_from_slice(&0u16.to_le_bytes()); // minor
    shb_body.extend_from_slice(&(-1i64).to_le_bytes()); // unspecified section length
    let section_comment = format!(
        "case={} response={} anomalies={}",
        safe_line(&run.outcome.case),
        safe_line(&run.outcome.response),
        run.outcome.anomalies.join(","),
    );
    write_option(&mut shb_body, OPT_COMMENT, section_comment.as_bytes());
    write_option(&mut shb_body, OPT_SHB_USERAPPL, b"comb-wire");
    write_end_of_options(&mut shb_body);
    write_block(out, BLOCK_SHB, &shb_body);

    // 2. Interface Description Block
    let mut idb_body = Vec::with_capacity(64);
    idb_body.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
    idb_body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    idb_body.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    write_option(&mut idb_body, OPT_IDB_NAME, safe_line(iface).as_bytes());
    let desc = format!("wire lab {}", safe_line(lab));
    write_option(&mut idb_body, OPT_IDB_DESCRIPTION, desc.as_bytes());
    // 10^-6 seconds (microsecond timestamps, matching FrameRecord::at_us).
    write_option(&mut idb_body, OPT_IDB_TSRESOL, &[6u8]);
    write_end_of_options(&mut idb_body);
    write_block(out, BLOCK_IDB, &idb_body);

    // 3. Enhanced Packet Blocks
    for (idx, frame) in run.frames.iter().enumerate() {
        write_epb(out, idx as u64 + 1, case, run, frame);
    }
}

fn write_epb(
    out: &mut Vec<u8>,
    packet_id: u64,
    case: Option<&Case>,
    run: &CaseRun,
    frame: &FrameRecord,
) {
    let data = &frame.bytes.0;
    let cap_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let orig_len = frame.wire_len.max(cap_len);
    let ts_high = (frame.at_us >> 32) as u32;
    let ts_low = (frame.at_us & 0xffff_ffff) as u32;

    let mut body = Vec::with_capacity(64 + data.len());
    body.extend_from_slice(&0u32.to_le_bytes()); // interface_id = 0
    body.extend_from_slice(&ts_high.to_le_bytes());
    body.extend_from_slice(&ts_low.to_le_bytes());
    body.extend_from_slice(&cap_len.to_le_bytes());
    body.extend_from_slice(&orig_len.to_le_bytes());
    body.extend_from_slice(data);
    pad4(&mut body);

    let comment = frame_comment(case, run, frame);
    write_option(&mut body, OPT_COMMENT, comment.as_bytes());
    let dir_flag = match frame.direction {
        Direction::Received => EPB_FLAG_INBOUND,
        Direction::Sent => EPB_FLAG_OUTBOUND,
    };
    write_option(&mut body, OPT_EPB_FLAGS, &dir_flag.to_le_bytes());
    write_option(&mut body, OPT_EPB_PACKETID, &packet_id.to_le_bytes());
    write_end_of_options(&mut body);

    write_block(out, BLOCK_EPB, &body);
}

fn frame_comment(case: Option<&Case>, run: &CaseRun, frame: &FrameRecord) -> String {
    let dir = match frame.direction {
        Direction::Sent => "sent",
        Direction::Received => "received",
    };
    let mut parts = vec![
        format!("case={}", safe_line(&run.outcome.case)),
        format!("outcome={}", safe_line(&run.outcome.response)),
        format!("dir={dir}"),
        format!("sig={}", safe_line(&frame.signature)),
    ];
    if let Some(step) = frame.step {
        parts.push(format!("step={step}"));
        if let Some(c) = case {
            if let Some(Step::Send(s)) = c.steps.get(step) {
                let reasons: Vec<String> = s
                    .ops
                    .iter()
                    .filter_map(|e| e.reason.as_deref().map(|r| safe_line(r).into_owned()))
                    .collect();
                if !reasons.is_empty() {
                    parts.push(format!("lineage={}", reasons.join(";")));
                }
            }
        }
    }
    if let Some(c) = case {
        if let Some(strat) = &c.lineage.strategy {
            parts.push(format!("strategy={}", safe_line(strat)));
        }
    }
    if !frame.anomalies.is_empty() {
        parts.push(format!("anomalies={}", frame.anomalies.join(",")));
    }
    parts.join(" ")
}

fn write_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let padded_body = (body.len() + 3) & !3;
    let total_len = (12 + padded_body) as u32;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(body);
    let pad = padded_body - body.len();
    for _ in 0..pad {
        out.push(0);
    }
    out.extend_from_slice(&total_len.to_le_bytes());
}

fn write_option(buf: &mut Vec<u8>, code: u16, value: &[u8]) {
    let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
    buf.extend_from_slice(&code.to_le_bytes());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&value[..usize::from(len)]);
    pad4(buf);
}

fn write_end_of_options(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&OPT_ENDOFOPT.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

// ── Minimal PCAPNG parser for round-trip verification ──────────────────────────────────────────

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PcapError {
    #[error("truncated block at offset {0}")]
    Truncated(usize),
    #[error("invalid block length {len} at offset {offset}")]
    InvalidLength { offset: usize, len: u32 },
    #[error("mismatched trailing block length at offset {0}")]
    TrailingLengthMismatch(usize),
    #[error("unexpected byte-order magic {0:#x}")]
    BadMagic(u32),
    #[error("packet block before section header")]
    MissingSection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapPacket {
    pub at_us: u64,
    pub wire_len: u32,
    pub bytes: Vec<u8>,
    pub comment: Option<String>,
    pub direction: Option<Direction>,
    pub packet_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapSection {
    pub comment: Option<String>,
    pub iface_name: Option<String>,
    pub packets: Vec<PcapPacket>,
}

/// Parse a little-endian PCAPNG byte stream into its sections and annotated packets.
pub fn parse_pcapng(bytes: &[u8]) -> Result<Vec<PcapSection>, PcapError> {
    let mut sections: Vec<PcapSection> = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        if off + 12 > bytes.len() {
            return Err(PcapError::Truncated(off));
        }
        let block_type = read_u32(bytes, off);
        let total_len = read_u32(bytes, off + 4);
        if total_len < 12 || !total_len.is_multiple_of(4) {
            return Err(PcapError::InvalidLength {
                offset: off,
                len: total_len,
            });
        }
        let end = off
            .checked_add(total_len as usize)
            .ok_or(PcapError::Truncated(off))?;
        if end > bytes.len() {
            return Err(PcapError::Truncated(off));
        }
        let trailer = read_u32(bytes, end - 4);
        if trailer != total_len {
            return Err(PcapError::TrailingLengthMismatch(off));
        }
        let body = &bytes[off + 8..end - 4];

        match block_type {
            BLOCK_SHB => {
                if body.len() < 16 {
                    return Err(PcapError::Truncated(off));
                }
                let magic = read_u32(body, 0);
                if magic != BYTE_ORDER_MAGIC {
                    return Err(PcapError::BadMagic(magic));
                }
                let opts = parse_options(&body[16..]);
                let comment = opts
                    .iter()
                    .find(|(c, _)| *c == OPT_COMMENT)
                    .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
                sections.push(PcapSection {
                    comment,
                    iface_name: None,
                    packets: Vec::new(),
                });
            }
            BLOCK_IDB => {
                let sec = sections.last_mut().ok_or(PcapError::MissingSection)?;
                if body.len() < 8 {
                    return Err(PcapError::Truncated(off));
                }
                let opts = parse_options(&body[8..]);
                sec.iface_name = opts
                    .iter()
                    .find(|(c, _)| *c == OPT_IDB_NAME)
                    .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
            }
            BLOCK_EPB => {
                let sec = sections.last_mut().ok_or(PcapError::MissingSection)?;
                if body.len() < 20 {
                    return Err(PcapError::Truncated(off));
                }
                let ts_high = u64::from(read_u32(body, 4));
                let ts_low = u64::from(read_u32(body, 8));
                let cap_len = read_u32(body, 12) as usize;
                let wire_len = read_u32(body, 16);
                let data_end = 20usize
                    .checked_add(cap_len)
                    .ok_or(PcapError::Truncated(off))?;
                if data_end > body.len() {
                    return Err(PcapError::Truncated(off));
                }
                let pkt_bytes = body[20..data_end].to_vec();
                let opts_start = (data_end + 3) & !3;
                let opts = if opts_start <= body.len() {
                    parse_options(&body[opts_start..])
                } else {
                    Vec::new()
                };
                let mut comment = None;
                let mut direction = None;
                let mut packet_id = None;
                for (code, val) in opts {
                    match code {
                        OPT_COMMENT => {
                            comment = Some(String::from_utf8_lossy(val).into_owned());
                        }
                        OPT_EPB_FLAGS if val.len() >= 4 => {
                            let flags = read_u32(val, 0) & 0x3;
                            direction = match flags {
                                EPB_FLAG_INBOUND => Some(Direction::Received),
                                EPB_FLAG_OUTBOUND => Some(Direction::Sent),
                                _ => None,
                            };
                        }
                        OPT_EPB_PACKETID if val.len() >= 8 => {
                            let mut arr = [0u8; 8];
                            arr.copy_from_slice(&val[..8]);
                            packet_id = Some(u64::from_le_bytes(arr));
                        }
                        _ => {}
                    }
                }
                sec.packets.push(PcapPacket {
                    at_us: (ts_high << 32) | ts_low,
                    wire_len,
                    bytes: pkt_bytes,
                    comment,
                    direction,
                    packet_id,
                });
            }
            _ => {}
        }
        off = end;
    }
    Ok(sections)
}

fn parse_options(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let code = u16::from_le_bytes([buf[0], buf[1]]);
        let len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        if code == OPT_ENDOFOPT {
            break;
        }
        if 4 + len > buf.len() {
            break;
        }
        out.push((code, &buf[4..4 + len]));
        let padded = (len + 3) & !3;
        if 4 + padded > buf.len() {
            break;
        }
        buf = &buf[4 + padded..];
    }
    out
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use comb_wire::{Hex, Op, OpEntry, Outcome, Registry, Seed};

    #[test]
    fn round_trips_multi_section_pcapng_with_direction_packet_id_and_lineage() {
        let reg = Registry::standard();
        let raw_sent = vec![
            2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0, 0, 20, 0, 1, 0, 0, 64, 1, 0,
            0, 10, 9, 0, 1, 10, 9, 0, 2,
        ];
        let raw_recv = vec![
            2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00, 0x45, 0, 0, 20, 0, 2, 0, 0, 64, 1, 0,
            0, 10, 9, 0, 2, 10, 9, 0, 1,
        ];
        let mut case = Case::new(vec![Seed::new("ethernet", &raw_sent)]).send(
            0,
            vec![OpEntry {
                op: Op::Pin {
                    path: "ipv4.checksum".into(),
                    value: Some(0xdead),
                    delta: None,
                },
                reason: Some("bad checksum probe".into()),
                from: None,
            }],
            0,
        );
        case.lineage.strategy = Some("checksum_lies".into());
        case.seal(&reg).unwrap();

        let run = CaseRun {
            frames: vec![
                FrameRecord {
                    direction: Direction::Sent,
                    at_us: 100,
                    wire_len: raw_sent.len() as u32,
                    bytes: Hex(raw_sent.clone()),
                    summary: vec!["ethernet".into()],
                    signature: "icmp:8/0".into(),
                    anomalies: vec!["ipv4:bad_checksum".into()],
                    step: Some(0),
                    answer: None,
                    error: None,
                },
                FrameRecord {
                    direction: Direction::Received,
                    at_us: 450,
                    wire_len: raw_recv.len() as u32,
                    bytes: Hex(raw_recv.clone()),
                    summary: vec!["ethernet".into()],
                    signature: "icmp:0/0".into(),
                    anomalies: Vec::new(),
                    step: Some(0),
                    answer: None,
                    error: None,
                },
            ],
            dropped: 0,
            outcome: Outcome {
                case: case.id.clone(),
                response: "icmp:0/0".into(),
                anomalies: vec!["ipv4:bad_checksum".into()],
            },
        };

        let bytes = encode_case_run("netns-basic", "lab0", Some(&case), &run);
        let parsed = parse_pcapng(&bytes).expect("parse encoded pcapng");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].iface_name.as_deref(), Some("lab0"));
        assert!(parsed[0].comment.as_deref().unwrap().contains(&case.id));
        assert_eq!(parsed[0].packets.len(), 2);

        let p0 = &parsed[0].packets[0];
        assert_eq!(p0.at_us, 100);
        assert_eq!(p0.bytes, raw_sent);
        assert_eq!(p0.direction, Some(Direction::Sent));
        assert_eq!(p0.packet_id, Some(1));
        let c0 = p0.comment.as_deref().unwrap();
        assert!(c0.contains("bad checksum probe"), "{c0}");
        assert!(c0.contains("strategy=checksum_lies"), "{c0}");
        assert!(c0.contains("ipv4:bad_checksum"), "{c0}");

        let p1 = &parsed[0].packets[1];
        assert_eq!(p1.at_us, 450);
        assert_eq!(p1.bytes, raw_recv);
        assert_eq!(p1.direction, Some(Direction::Received));
        assert_eq!(p1.packet_id, Some(2));
    }
}
