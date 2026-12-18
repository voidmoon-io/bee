//! Shared input format and invariants for the comb-wire fuzz targets.
//!
//! Every target reads the same input layout, so one seed set serves all three:
//!
//! ```text
//! byte 0      entry layer: index into `entries()` (0 is ethernet), modulo its length
//! byte 1      flags: bit 0 slices by declared length; bit 1 caps max_layers at byte >> 2
//! byte 2      edit count, modulo 5 (only mutate_then_dissect applies edits)
//! 10 × count  edits: u16 LE field selector (high bit: return to auto), u64 LE value
//! rest        the frame
//! ```

use comb_wire::{DissectOptions, FieldState, Packet, Registry, SliceBy, Value};

/// The layers a case may start at. The first three stay put so that seeds keep their meaning when
/// layers are added; the rest follow in name order.
pub fn entries(r: &Registry) -> Vec<String> {
    let fixed = ["ethernet", "ipv4", "ipv6"];
    let mut rest: Vec<String> = r
        .layers()
        .map(|d| d.name.clone())
        .filter(|n| !fixed.contains(&n.as_str()))
        .collect();
    rest.sort();
    fixed.iter().map(|s| s.to_string()).chain(rest).collect()
}

pub enum Edit {
    Set { field: u16, value: u64 },
    Auto { field: u16 },
}

pub struct Case<'a> {
    pub first: String,
    pub opts: DissectOptions,
    pub edits: Vec<Edit>,
    pub frame: &'a [u8],
}

pub fn parse<'a>(data: &'a [u8], r: &Registry) -> Option<Case<'a>> {
    let (&[entry, flags, count], rest) = data.split_first_chunk::<3>()?;
    let entries = entries(r);
    let mut opts = DissectOptions::default();
    if flags & 1 != 0 {
        opts.slice_by = SliceBy::Declared;
    }
    if flags & 2 != 0 {
        opts.max_layers = usize::from(flags >> 2);
    }
    let count = usize::from(count % 5);
    if rest.len() < count * 10 {
        return None;
    }
    let (edit_bytes, frame) = rest.split_at(count * 10);
    let edits = edit_bytes
        .as_chunks::<10>()
        .0
        .iter()
        .map(|e| {
            let sel = u16::from_le_bytes([e[0], e[1]]);
            let value = u64::from_le_bytes(e[2..].try_into().unwrap());
            if sel & 0x8000 != 0 {
                Edit::Auto {
                    field: sel & 0x7fff,
                }
            } else {
                Edit::Set { field: sel, value }
            }
        })
        .collect();
    Some(Case {
        first: entries[usize::from(entry) % entries.len()].clone(),
        opts,
        edits,
        frame,
    })
}

/// A uint field of a packet, addressed the way `Registry::set` and `Packet::auto` take it.
pub struct UintField {
    pub path: String,
    pub bits: u32,
    pub offset: usize,
    pub state: FieldState,
}

pub fn uint_fields(pkt: &Packet) -> Vec<UintField> {
    let mut out = Vec::new();
    for (i, l) in pkt.layers.iter().enumerate() {
        let total = pkt.layers.iter().filter(|m| m.kind == l.kind).count();
        let prefix = if total == 1 {
            l.kind.clone()
        } else {
            let nth = pkt.layers[..i].iter().filter(|m| m.kind == l.kind).count();
            format!("{}[{nth}]", l.kind)
        };
        for f in &l.fields {
            if let Value::Uint(_) = f.value {
                out.push(UintField {
                    path: format!("{prefix}.{}", f.name),
                    bits: f.bit_len,
                    offset: f.bit_offset.expect("dissected field has an offset") as usize,
                    state: f.state,
                });
            }
        }
    }
    out
}

/// Where every field sits: layer kind, field name, bit offset and width. Two dissections with the
/// same layout read every field from the same bits.
pub fn layout(pkt: &Packet) -> Vec<(&str, &str, Option<u64>, u32)> {
    pkt.layers
        .iter()
        .flat_map(|l| {
            l.fields
                .iter()
                .map(move |f| (l.kind.as_str(), f.name.as_str(), f.bit_offset, f.bit_len))
        })
        .collect()
}

/// The codec's core promise: whatever `frame` holds, dissecting it (from `first`, in both views)
/// and building the result gives `frame` back, directly and through JSON. Also exercises the
/// reporting paths, which must not panic on any tree.
pub fn assert_round_trip(r: &Registry, first: &str, frame: &[u8], opts: &DissectOptions) {
    for slice_by in [SliceBy::Captured, SliceBy::Declared] {
        let opts = DissectOptions { slice_by, ..*opts };
        let pkt = r.dissect(first, frame, &opts);
        assert!(
            frame.is_empty() || !pkt.layers.is_empty(),
            "dissect gave no layers"
        );
        assert!(
            pkt.layers.len() <= opts.max_layers.max(1),
            "layer cap ignored"
        );
        let built = r
            .build(&pkt)
            .unwrap_or_else(|e| panic!("build of a dissection failed: {e}\n{pkt:#?}"));
        assert!(built == frame, "{slice_by:?} rebuild differs\n{pkt:#?}");

        let json = serde_json::to_string(&pkt).expect("a packet serializes");
        let back: Packet = serde_json::from_str(&json).expect("a packet's JSON parses");
        assert!(back == pkt, "JSON round trip changed the tree");
        let _ = pkt.summary();
        let _ = pkt.anomalies();
    }
}

/// Return every pinned or stale computed field to auto.
pub fn auto_all(pkt: &mut Packet) {
    for f in uint_fields(pkt) {
        if matches!(f.state, FieldState::Pinned | FieldState::PreserveStale) {
            pkt.auto(&f.path).expect("a listed path resolves");
        }
    }
}

pub fn mask(value: u64, bits: u32) -> u64 {
    if bits >= 64 {
        value
    } else {
        value & ((1u64 << bits) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_can_select_every_layer_and_depth_in_both_views() {
        let registry = Registry::standard();
        let names = entries(&registry);
        assert_eq!(&names[..3], ["ethernet", "ipv4", "ipv6"]);
        assert_eq!(names.len(), registry.layers().count());
        for (i, name) in names.iter().enumerate() {
            let input = [u8::try_from(i).expect("entry selector overflow"), 0, 0];
            let case = parse(&input, &registry).unwrap();
            assert_eq!(&case.first, name);
            assert!(registry.get(name).is_some());
            assert_eq!(case.opts, DissectOptions::default());
        }
        for depth in 0..=63u8 {
            for (flag, view) in [(0, SliceBy::Captured), (1, SliceBy::Declared)] {
                let input = [0, (depth << 2) | 2 | flag, 0];
                let case = parse(&input, &registry).unwrap();
                assert_eq!(case.opts.max_layers, usize::from(depth));
                assert_eq!(case.opts.slice_by, view);
            }
        }
    }
}
