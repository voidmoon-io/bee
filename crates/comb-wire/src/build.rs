//! Field tree → bytes, driven by the same descriptors as dissect.
//!
//! Layers are built innermost first, so each layer's computed fields see its real payload. Within
//! a layer, `Auto` lengths are filled in before `Auto` checksums, because a checksum may cover a
//! length. `Pinned` and `PreserveStale` fields are written exactly as given.

use crate::bits::{internet_checksum, mask, write_bits};
use crate::desc::{ChecksumAlgo, FieldKind, LayerDesc, LenSpec, OptionFormat, Relation, Scope};
use crate::dissect::scope_len;
use crate::registry::Registry;
use crate::tree::{FieldState, Layer, Packet};
use crate::value::{OptionList, Value};

/// A tree that cannot be built. Every message names the layer and field to fix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error("layer {index} is `{kind}`, which is not a registered layer")]
    UnknownLayer { index: usize, kind: String },
    #[error(
        "layer {index} (`{kind}`) must have fields {expected:?} in that order; it has {found:?}"
    )]
    FieldMismatch {
        index: usize,
        kind: String,
        expected: Vec<String>,
        found: Vec<String>,
    },
    #[error("layer {index}, `{kind}.{field}`: {msg}")]
    BadValue {
        index: usize,
        kind: String,
        field: String,
        msg: String,
    },
}

impl Registry {
    /// Build the bytes of `pkt`.
    pub fn build(&self, pkt: &Packet) -> Result<Vec<u8>, BuildError> {
        let mut payload: Vec<u8> = Vec::new();
        for (index, layer) in pkt.layers.iter().enumerate().rev() {
            let desc = self
                .get(&layer.kind)
                .ok_or_else(|| BuildError::UnknownLayer {
                    index,
                    kind: layer.kind.clone(),
                })?;
            payload = build_layer(desc, layer, index, &payload)?;
        }
        Ok(payload)
    }
}

fn build_layer(
    desc: &LayerDesc,
    layer: &Layer,
    index: usize,
    payload: &[u8],
) -> Result<Vec<u8>, BuildError> {
    let names = |fs: &mut dyn Iterator<Item = &String>| fs.cloned().collect::<Vec<_>>();
    if layer.fields.len() != desc.fields.len()
        || desc
            .fields
            .iter()
            .zip(&layer.fields)
            .any(|(d, f)| d.name != f.name)
    {
        return Err(BuildError::FieldMismatch {
            index,
            kind: layer.kind.clone(),
            expected: names(&mut desc.fields.iter().map(|f| &f.name)),
            found: names(&mut layer.fields.iter().map(|f| &f.name)),
        });
    }
    let bad = |field: &str, msg: String| BuildError::BadValue {
        index,
        kind: layer.kind.clone(),
        field: field.to_string(),
        msg,
    };

    let mut header: Vec<u8> = Vec::new();
    let mut bit = 0usize;
    let mut offsets = Vec::with_capacity(desc.fields.len());
    for (fd, f) in desc.fields.iter().zip(&layer.fields) {
        offsets.push(bit);
        match &fd.kind {
            FieldKind::Uint { bits } => {
                let Value::Uint(v) = f.value else {
                    return Err(bad(&f.name, "expected a uint value".into()));
                };
                if v > mask(*bits) {
                    return Err(bad(&f.name, format!("{v} does not fit in {bits} bits")));
                }
                let auto = fd.computed.is_some() && f.state == FieldState::Auto;
                write_bits(&mut header, bit, *bits, if auto { 0 } else { v });
                bit += *bits as usize;
            }
            FieldKind::Bytes { len } | FieldKind::Options { len, .. } => {
                let encoded;
                let b: &[u8] = match (&fd.kind, &f.value) {
                    (FieldKind::Bytes { .. }, Value::Bytes(b)) => b,
                    (FieldKind::Options { format, .. }, Value::Options(o)) => {
                        encoded = encode_options(o, format).map_err(|m| bad(&f.name, m))?;
                        &encoded
                    }
                    (FieldKind::Bytes { .. }, _) => {
                        return Err(bad(&f.name, "expected a hex value".into()))
                    }
                    _ => return Err(bad(&f.name, "expected an options value".into())),
                };
                if let LenSpec::Fixed(n) = len {
                    if b.len() != *n {
                        return Err(bad(
                            &f.name,
                            format!("must be exactly {n} bytes, not {}", b.len()),
                        ));
                    }
                }
                // Validation guarantees byte alignment here, so the header is exactly bit/8 long.
                header.extend_from_slice(b);
                bit += b.len() * 8;
            }
        }
    }
    let hdr_len = bit / 8;
    header.resize(hdr_len, 0);

    for pass in [Pass::Lengths, Pass::Checksums] {
        for (i, fd) in desc.fields.iter().enumerate() {
            let (Some(rel), FieldKind::Uint { bits }) = (&fd.computed, &fd.kind) else {
                continue;
            };
            if layer.fields[i].state != FieldState::Auto || !pass.covers(rel) {
                continue;
            }
            let Some(v) = relation_value(rel, &header, offsets[i], *bits, payload) else {
                return Err(bad(
                    &fd.name,
                    format!(
                        "the {} length cannot be written in {bits} bits with this unit and \
                         bias; pin a value instead",
                        match rel {
                            Relation::Length { scope, .. } =>
                                scope_len(*scope, hdr_len, payload.len()),
                            Relation::Checksum { .. } => 0,
                        }
                    ),
                ));
            };
            write_bits(&mut header, offsets[i], *bits, v);
        }
    }

    let trailer = layer.trailer.as_ref().map_or(&[][..], |t| &t.0[..]);
    let mut out = header;
    out.extend_from_slice(payload);
    out.extend_from_slice(trailer);
    Ok(out)
}

#[derive(Clone, Copy)]
enum Pass {
    Lengths,
    Checksums,
}

impl Pass {
    fn covers(self, rel: &Relation) -> bool {
        matches!(
            (self, rel),
            (Pass::Lengths, Relation::Length { .. }) | (Pass::Checksums, Relation::Checksum { .. })
        )
    }
}

/// The correct value of a computed field, given its layer's header bytes (with that field at
/// `field_bit` for `bits` bits) and payload. Shared by dissect (to detect lies) and build (to fill
/// in `Auto` fields), so the two always agree.
///
/// `None` when no value is correct: the length is negative after the bias, is not a whole number
/// of units, or does not fit in `bits`. Such a field can only be pinned.
pub(crate) fn relation_value(
    rel: &Relation,
    header: &[u8],
    field_bit: usize,
    bits: u32,
    payload: &[u8],
) -> Option<u64> {
    match rel {
        Relation::Length { scope, unit, bias } => {
            let len = scope_len(*scope, header.len(), payload.len()) as i128 + i128::from(*bias);
            let unit = i128::from((*unit).max(1));
            if len < 0 || len % unit != 0 {
                return None;
            }
            u64::try_from(len / unit).ok().filter(|&v| v <= mask(bits))
        }
        Relation::Checksum {
            algo: ChecksumAlgo::Internet,
            scope,
        } => {
            let mut h = header.to_vec();
            write_bits(&mut h, field_bit, bits, 0);
            Some(u64::from(match scope {
                Scope::Layer => internet_checksum(&[&h]),
                Scope::Payload => internet_checksum(&[payload]),
                Scope::LayerAndPayload => internet_checksum(&[&h, payload]),
            }))
        }
    }
}

/// Options list → bytes. An item without `len` gets the length its data needs.
fn encode_options(list: &OptionList, format: &OptionFormat) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(list.wire_len());
    for (i, item) in list.items.iter().enumerate() {
        out.push(item.kind);
        match (&item.len, &item.data) {
            (None, None) => {}
            (Some(len), None) => out.push(*len),
            (len, Some(data)) => {
                let len = match len {
                    Some(l) => *l,
                    None => format.len_for(data.0.len()).ok_or_else(|| {
                        format!(
                            "option {i} has {} bytes of data, too many for a one-byte length",
                            data.0.len()
                        )
                    })?,
                };
                out.push(len);
                out.extend_from_slice(&data.0);
            }
        }
    }
    out.extend_from_slice(&list.pad.0);
    Ok(out)
}
