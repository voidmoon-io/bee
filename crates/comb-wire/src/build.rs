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
            payload = build_layer(desc, layer, index, &payload, &pkt.layers[..index])?;
        }
        Ok(payload)
    }
}

fn build_layer(
    desc: &LayerDesc,
    layer: &Layer,
    index: usize,
    payload: &[u8],
    outer: &[Layer],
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
            let pseudo = pseudo_from(outer);
            let v =
                match relation_value(rel, &header, offsets[i], *bits, payload, pseudo) {
                    Ok(v) => v,
                    Err(NoValue::NoContext) => return Err(bad(
                        &fd.name,
                        "needs an enclosing ipv4 or ipv6 layer for its pseudo-header, and that \
                         layer must not be a fragment with more to come; pin a value instead"
                            .into(),
                    )),
                    Err(NoValue::Unrepresentable) => {
                        let msg = match rel {
                        Relation::Length { scope, .. } => format!(
                            "the {} length cannot be written in {bits} bits with this unit and \
                             bias; pin a value instead",
                            scope_len(*scope, hdr_len, payload.len())
                        ),
                        Relation::Checksum { .. } => {
                            "is too long for its pseudo-header's length field; pin a value instead"
                                .into()
                        }
                    };
                        return Err(bad(&fd.name, msg));
                    }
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

/// Why a computed field has no correct value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoValue {
    /// No value is correct: a length that is negative after the bias, not a whole number of
    /// units, or too wide for the field. Such a field can only be pinned.
    Unrepresentable,
    /// The value depends on an enclosing layer that isn't there (a TCP checksum with no IP layer
    /// around it).
    NoContext,
}

/// The addresses a pseudo-header checksum covers, from the nearest enclosing IP layer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pseudo<'a> {
    src: &'a [u8],
    dst: &'a [u8],
    v6: bool,
}

/// The pseudo-header source for a layer whose enclosing layers are `outer` (outermost first).
///
/// `None` when there is no enclosing IP layer, or when it is an IPv4 fragment with more to come:
/// the checksum then covers bytes from later fragments, so it can't be checked from this one.
pub(crate) fn pseudo_from(outer: &[Layer]) -> Option<Pseudo<'_>> {
    let ip = outer
        .iter()
        .rev()
        .find(|l| l.kind == "ipv4" || l.kind == "ipv6")?;
    let field = |name: &str| ip.fields.iter().find(|f| f.name == name).map(|f| &f.value);
    let bytes = |name: &str| field(name).and_then(|v| v.as_bytes());
    if field("mf").and_then(|v| v.as_uint()).unwrap_or(0) != 0 {
        return None;
    }
    Some(Pseudo {
        src: bytes("src")?,
        dst: bytes("dst")?,
        v6: ip.kind == "ipv6",
    })
}

impl Pseudo<'_> {
    pub(crate) fn is_v4(&self) -> bool {
        !self.v6
    }

    /// RFC 793/768 (IPv4) or RFC 8200 §8.1 (IPv6) pseudo-header. `None` when the addresses have
    /// the wrong size or `len` doesn't fit the length field.
    fn bytes(&self, proto: u8, len: usize) -> Option<Vec<u8>> {
        let width = if self.v6 { 16 } else { 4 };
        if self.src.len() != width || self.dst.len() != width {
            return None;
        }
        let mut out = Vec::with_capacity(2 * width + 8);
        out.extend_from_slice(self.src);
        out.extend_from_slice(self.dst);
        if self.v6 {
            out.extend_from_slice(&u32::try_from(len).ok()?.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, proto]);
        } else {
            out.extend_from_slice(&[0, proto]);
            out.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
        }
        Some(out)
    }
}

/// The correct value of a computed field, given its layer's header bytes (with that field at
/// `field_bit` for `bits` bits), its payload and, for pseudo-header checksums, the enclosing IP
/// layer. Shared by dissect (to detect lies) and build (to fill in `Auto` fields), so the two
/// always agree.
pub(crate) fn relation_value(
    rel: &Relation,
    header: &[u8],
    field_bit: usize,
    bits: u32,
    payload: &[u8],
    pseudo: Option<Pseudo<'_>>,
) -> Result<u64, NoValue> {
    match rel {
        Relation::Length { scope, unit, bias } => {
            let len = scope_len(*scope, header.len(), payload.len()) as i128 + i128::from(*bias);
            let unit = i128::from((*unit).max(1));
            if len < 0 || len % unit != 0 {
                return Err(NoValue::Unrepresentable);
            }
            u64::try_from(len / unit)
                .ok()
                .filter(|&v| v <= mask(bits))
                .ok_or(NoValue::Unrepresentable)
        }
        Relation::Checksum { algo, scope } => {
            let mut h = header.to_vec();
            write_bits(&mut h, field_bit, bits, 0);
            let covered: Vec<&[u8]> = match scope {
                Scope::Layer => vec![&h],
                Scope::Payload => vec![payload],
                Scope::LayerAndPayload => vec![&h, payload],
            };
            match algo {
                ChecksumAlgo::Internet => Ok(u64::from(internet_checksum(&covered))),
                ChecksumAlgo::InternetPseudo {
                    proto,
                    zero_means_unset,
                } => {
                    let p = pseudo.ok_or(NoValue::NoContext)?;
                    let len = scope_len(*scope, header.len(), payload.len());
                    let ph = p.bytes(*proto, len).ok_or(NoValue::Unrepresentable)?;
                    let mut parts: Vec<&[u8]> = vec![&ph];
                    parts.extend(covered);
                    let sum = internet_checksum(&parts);
                    Ok(u64::from(if sum == 0 && *zero_means_unset {
                        0xffff
                    } else {
                        sum
                    }))
                }
            }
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
