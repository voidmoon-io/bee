//! Field tree → bytes, driven by the same descriptors as dissect.
//!
//! Layers are built innermost first, so each layer's computed fields see its real payload. Within
//! a layer, `Auto` lengths are filled in before `Auto` checksums, because a checksum may cover a
//! length. `Pinned` and `PreserveStale` fields are written exactly as given.

use crate::bits::{internet_checksum, mask, write_bits};
use crate::desc::{
    ChecksumAlgo, FieldKind, LayerDesc, LenSpec, OptionFormat, Partial, Relation, Scope,
};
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
            let ctx = self.context(&pkt.layers[..index]);
            payload = build_layer(desc, layer, index, &payload, &ctx)?;
        }
        Ok(payload)
    }
}

fn build_layer(
    desc: &LayerDesc,
    layer: &Layer,
    index: usize,
    payload: &[u8],
    ctx: &Ctx<'_>,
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
            let v =
                relation_value(rel, &header, offsets[i], *bits, payload, ctx).map_err(|why| {
                    bad(
                        &fd.name,
                        no_value_message(why, rel, *bits, hdr_len, payload),
                    )
                })?;
            write_bits(&mut header, offsets[i], *bits, v);
        }
    }

    let trailer = layer.trailer.as_ref().map_or(&[][..], |t| &t.0[..]);
    let mut out = header;
    out.extend_from_slice(payload);
    out.extend_from_slice(trailer);
    Ok(out)
}

fn no_value_message(
    why: NoValue,
    rel: &Relation,
    bits: u32,
    hdr_len: usize,
    payload: &[u8],
) -> String {
    match (why, rel) {
        (NoValue::NoContext, _) => "depends on bytes this frame doesn't have (the rest of a \
                                    fragmented or quoted datagram, or an enclosing ipv4/ipv6 \
                                    layer for its pseudo-header); pin a value instead"
            .into(),
        (NoValue::Unrepresentable, Relation::Length { scope, .. }) => format!(
            "the {} length cannot be written in {bits} bits with this unit and bias; pin a value \
             instead",
            scope_len(*scope, hdr_len, payload.len())
        ),
        (NoValue::Unrepresentable, Relation::Checksum { .. }) => {
            "is too long for its pseudo-header's length field; pin a value instead".into()
        }
    }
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
    /// The value depends on bytes this frame doesn't have: the rest of a fragmented datagram, or
    /// an enclosing IP layer for a pseudo-header.
    NoContext,
}

/// What a layer's computed fields may depend on beyond its own bytes.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Ctx<'a> {
    /// Addresses for a pseudo-header checksum, from the nearest enclosing IP layer.
    pub(crate) pseudo: Option<Pseudo<'a>>,
    /// Some enclosing layer hands on only part of a payload (a fragment with more to come, an
    /// ICMP error's quotation), so nothing here that covers a payload can be checked.
    pub(crate) partial: bool,
}

/// The addresses a pseudo-header checksum covers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pseudo<'a> {
    src: &'a [u8],
    dst: &'a [u8],
    v6: bool,
}

impl Registry {
    /// The context for a layer whose enclosing layers are `outer` (outermost first).
    pub(crate) fn context<'a>(&self, outer: &'a [Layer]) -> Ctx<'a> {
        Ctx {
            pseudo: pseudo_from(outer),
            partial: outer.iter().any(|l| {
                let partial = self
                    .get(&l.kind)
                    .and_then(|d| d.next.as_ref())
                    .map(|d| &d.partial);
                match partial {
                    None | Some(Partial::Complete) => false,
                    Some(Partial::Quoted) => true,
                    Some(Partial::WhenNonzero(fields)) => {
                        fields.iter().any(|f| field_uint(l, f) != 0)
                    }
                }
            }),
        }
    }
}

/// Addresses from the nearest enclosing `ipv4` or `ipv6` layer. The destination is the final one
/// (RFC 9293 §3.1, RFC 8200 §8.1): from an unfinished IPv4 source route option, or from an IPv6
/// routing header with segments left, rather than the next hop in `dst`.
fn pseudo_from(outer: &[Layer]) -> Option<Pseudo<'_>> {
    let mut home_src = None;
    let mut route_dst: Option<&[u8]> = None;
    for l in outer.iter().rev() {
        match l.kind.as_str() {
            "ipv6_dst" if home_src.is_none() => {
                home_src = ipv6_home_address(l);
            }
            "ipv6_route" if route_dst.is_none() && field_uint(l, "segments_left") != 0 => {
                route_dst = field_bytes(l, "data")
                    .and_then(|d| ipv6_route_final(field_uint(l, "routing_type"), d));
            }
            "ipv4" => {
                return Some(Pseudo {
                    src: field_bytes(l, "src")?,
                    dst: ipv4_source_route_final(l).or_else(|| field_bytes(l, "dst"))?,
                    v6: false,
                })
            }
            "ipv6" => {
                return Some(Pseudo {
                    src: home_src.or_else(|| field_bytes(l, "src"))?,
                    dst: route_dst.or_else(|| field_bytes(l, "dst"))?,
                    v6: true,
                })
            }
            _ => {}
        }
    }
    None
}

/// Mobile IPv6 computes upper-layer checksums before replacing the home address with
/// the care-of address (RFC 6275 §11.3.1). Ignore malformed Home Address options.
fn ipv6_home_address(layer: &Layer) -> Option<&[u8]> {
    let options = layer
        .fields
        .iter()
        .find(|f| f.name == "options")?
        .value
        .as_options()?;
    let home = options.items.iter().find(|item| item.kind == 201)?;
    let addr = &home.data.as_ref()?.0;
    (home.len.unwrap_or(16) == 16 && addr.len() == 16).then_some(addr)
}

/// Where an IPv6 routing header with segments left will finally deliver, from its type-specific
/// data. `None` for types whose layout isn't known; `dst` is used then.
fn ipv6_route_final(routing_type: u64, data: &[u8]) -> Option<&[u8]> {
    match routing_type {
        // Type 0 (deprecated) and type 2 (Mobile IPv6): 4 reserved bytes, then addresses; the
        // last one is the final destination.
        0 | 2 if data.len() >= 20 && (data.len() - 4) % 16 == 0 => Some(&data[data.len() - 16..]),
        // Type 4, segment routing (RFC 8754): last entry, flags, tag, then the segment list in
        // reverse order, so segment 0 is the final destination.
        4 if data.len() >= 20 => Some(&data[4..20]),
        _ => None,
    }
}

/// The final destination of an unfinished loose or strict source route (option 131 or 137): the
/// last address in the list, while the pointer hasn't run past the option's end. A malformed
/// route (a wrong length byte, a pointer before the first address) names no destination.
fn ipv4_source_route_final(ip: &Layer) -> Option<&[u8]> {
    let opts = ip
        .fields
        .iter()
        .find(|f| f.name == "options")?
        .value
        .as_options()?;
    let route = opts.items.iter().find(|i| i.kind == 131 || i.kind == 137)?;
    // The data is the pointer byte, then addresses. The pointer counts from the option's first
    // byte, so the first address is at 4.
    let (&pointer, addrs) = route.data.as_ref()?.0.split_first()?;
    let option_len = addrs.len() + 3;
    // A length byte that disagrees with the bytes present means the list was cut short or
    // padded: its last four bytes aren't known to be the final address.
    let whole = route.len.is_none_or(|l| usize::from(l) == option_len);
    // RFC 791: the smallest legal pointer is 4.
    let unfinished = pointer >= 4 && usize::from(pointer) <= option_len;
    (whole && unfinished && addrs.len() >= 4 && addrs.len() % 4 == 0)
        .then(|| &addrs[addrs.len() - 4..])
}

fn field_uint(l: &Layer, name: &str) -> u64 {
    l.fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_uint())
        .unwrap_or(0)
}

fn field_bytes<'a>(l: &'a Layer, name: &str) -> Option<&'a [u8]> {
    l.fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_bytes())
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
/// `field_bit` for `bits` bits), its payload, and what it may depend on from enclosing layers. Shared by dissect (to detect lies) and build (to fill in `Auto` fields), so the two
/// always agree.
pub(crate) fn relation_value(
    rel: &Relation,
    header: &[u8],
    field_bit: usize,
    bits: u32,
    payload: &[u8],
    ctx: &Ctx<'_>,
) -> Result<u64, NoValue> {
    let scope = match rel {
        Relation::Length { scope, .. } | Relation::Checksum { scope, .. } => *scope,
    };
    if ctx.partial && scope != Scope::Layer {
        return Err(NoValue::NoContext);
    }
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
                    let p = ctx.pseudo.ok_or(NoValue::NoContext)?;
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
                            "option {i} has {} bytes of data, which cannot be encoded in a one-byte length in {}-byte units; pin len instead",
                            data.0.len(), format.len_unit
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
