//! Bytes → field tree, driven by layer descriptors. Never fails and never panics.

use serde::{Deserialize, Serialize};

use crate::bits::read_bits;
use crate::build::{relation_value, Ctx, NoValue};
use crate::desc::{ChecksumAlgo, FieldKind, LayerDesc, LenSpec, OptionFormat, Relation, Scope};
use crate::mutate::MAX_TREE_LAYERS;
use crate::registry::{Registry, RAW_LAYER};
use crate::tree::{Anomaly, Field, FieldState, Layer, Packet};
use crate::value::{Hex, OptionItem, OptionList, Value};

/// Default limit on layer nesting.
pub const DEFAULT_MAX_LAYERS: usize = 32;

/// Where a layer's payload ends when its length field disagrees with what was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SliceBy {
    /// The payload is everything captured after the header. A disagreeing length field is pinned
    /// and recorded as a `length_mismatch`. Nothing is hidden from the model.
    #[default]
    Captured,
    /// The payload ends where the layer's payload-length field says (when that is inside what was
    /// captured). The rest becomes the layer's `trailer`, as a stack that trusts the field would
    /// see it.
    Declared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DissectOptions {
    pub slice_by: SliceBy,
    /// Most layers in the result, counting the `raw` layer that holds whatever is left at the
    /// limit. So `max_layers: 1` always gives a single `raw` layer with a `depth_limit` anomaly.
    /// Dissection never goes past [`MAX_TREE_LAYERS`], whatever is asked for here.
    pub max_layers: usize,
}

impl Default for DissectOptions {
    fn default() -> Self {
        Self {
            slice_by: SliceBy::Captured,
            max_layers: DEFAULT_MAX_LAYERS,
        }
    }
}

struct Parsed {
    layer: Layer,
    hdr_end: usize,
    payload_end: usize,
    next: Option<String>,
}

impl Registry {
    /// Dissect `frame`, starting with the layer named `first`. An unknown `first` dissects as `raw`.
    pub fn dissect(&self, first: &str, frame: &[u8], opts: &DissectOptions) -> Packet {
        // Each layer is dissected against all the layers before it, so the work grows with the
        // square of the depth; a packet may not hold more than `MAX_TREE_LAYERS` anyway.
        let max = opts.max_layers.clamp(1, MAX_TREE_LAYERS);
        let mut layers = Vec::new();
        let mut pos = 0usize;
        let mut end = frame.len();
        let mut kind = first.to_string();

        loop {
            // Out of bytes. A layer that was asked for (as `first`, or by the layer before it) is
            // still dissected, so its absence shows up as a `Truncated` anomaly rather than
            // nothing: an EtherType naming IPv4 with nothing after it, or a first fragment that
            // stops right after the IP header, is worth seeing. When the layer before already
            // reports a length that cut it short, that says it, so stop quietly.
            let cut_short = |l: &Layer| {
                l.anomalies.iter().any(|a| {
                    matches!(
                        a,
                        Anomaly::LengthMismatch { .. }
                            | Anomaly::OptionTruncated { .. }
                            | Anomaly::Truncated { .. }
                    )
                })
            };
            if pos >= end
                && (kind == RAW_LAYER
                    || self.get(&kind).is_none()
                    || layers.last().is_some_and(cut_short))
            {
                break;
            }
            let desc = self.get(&kind).unwrap_or_else(|| self.raw());
            if layers.len() + 1 >= max && desc.name != RAW_LAYER {
                let mut l = raw_layer(frame, pos, end);
                l.anomalies.push(Anomaly::DepthLimit { max });
                layers.push(l);
                break;
            }
            let parsed =
                dissect_layer(desc, frame, pos, end, opts.slice_by, &self.context(&layers));
            match parsed {
                Ok(p) => {
                    pos = p.hdr_end;
                    end = p.payload_end;
                    kind = p.next.unwrap_or_else(|| RAW_LAYER.to_string());
                    layers.push(p.layer);
                }
                Err(anomaly) => {
                    let mut l = raw_layer(frame, pos, end);
                    l.anomalies.push(anomaly);
                    layers.push(l);
                    break;
                }
            }
        }
        Packet { layers }
    }
}

fn raw_layer(frame: &[u8], start: usize, end: usize) -> Layer {
    let data = frame[start..end].to_vec();
    Layer {
        kind: RAW_LAYER.to_string(),
        fields: vec![Field {
            name: "data".into(),
            bit_len: (data.len() * 8) as u32,
            value: Value::Bytes(data),
            state: FieldState::Plain,
            bit_offset: Some(start as u64 * 8),
            expected: None,
        }],
        trailer: None,
        anomalies: Vec::new(),
    }
}

/// Dissect one layer from `frame[start..end]`. `Err` only when the fixed fields do not fit, and
/// then the caller keeps the bytes as `raw`.
fn dissect_layer(
    desc: &LayerDesc,
    frame: &[u8],
    start: usize,
    end: usize,
    slice_by: SliceBy,
    ctx: &Ctx<'_>,
) -> Result<Parsed, Anomaly> {
    let data = &frame[start..end];
    let mut fields: Vec<Field> = Vec::with_capacity(desc.fields.len());
    let mut anomalies = Vec::new();
    let mut bit = 0usize;
    let truncated = |needed: usize| Anomaly::Truncated {
        layer: desc.name.clone(),
        needed,
        available: data.len(),
    };

    for fd in &desc.fields {
        let abs_bit = (start * 8 + bit) as u64;
        match &fd.kind {
            FieldKind::Uint { bits } => {
                let v = read_bits(data, bit, *bits)
                    .ok_or_else(|| truncated((bit + *bits as usize).div_ceil(8)))?;
                fields.push(Field {
                    name: fd.name.clone(),
                    value: Value::Uint(v),
                    state: if fd.computed.is_some() {
                        FieldState::Auto
                    } else {
                        FieldState::Plain
                    },
                    bit_len: *bits,
                    bit_offset: Some(abs_bit),
                    expected: None,
                });
                bit += *bits as usize;
            }
            FieldKind::Bytes { len } | FieldKind::Options { len, .. } => {
                let off = bit / 8;
                let avail = data.len().saturating_sub(off);
                let n = match len {
                    LenSpec::Fixed(n) => {
                        if *n > avail {
                            return Err(truncated(off.saturating_add(*n)));
                        }
                        *n
                    }
                    LenSpec::Rest => avail,
                    LenSpec::FromField { field, unit, minus } => {
                        let v = uint_of(&fields, field);
                        let declared = i128::from(v) * i128::from(*unit) - i128::from(*minus);
                        // Named for the field being sized (its length in bytes), not the length
                        // field, which may get its own anomaly as a computed field.
                        if declared < 0 {
                            anomalies.push(Anomaly::LengthMismatch {
                                field: fd.name.clone(),
                                declared: clamp(declared),
                                actual: 0,
                            });
                            0
                        } else if declared > avail as i128 {
                            anomalies.push(Anomaly::LengthMismatch {
                                field: fd.name.clone(),
                                declared: clamp(declared),
                                actual: avail as i64,
                            });
                            avail
                        } else {
                            declared as usize
                        }
                    }
                };
                let bytes = &data[off..off + n];
                let value = match &fd.kind {
                    FieldKind::Options { format, .. } => {
                        Value::Options(parse_options(bytes, format, &fd.name, &mut anomalies))
                    }
                    _ => Value::Bytes(bytes.to_vec()),
                };
                fields.push(Field {
                    name: fd.name.clone(),
                    bit_len: (n * 8) as u32,
                    value,
                    state: FieldState::Plain,
                    bit_offset: Some(abs_bit),
                    expected: None,
                });
                bit += n * 8;
            }
        }
    }

    let hdr_len = bit / 8;
    let mut payload_end = data.len();
    if slice_by == SliceBy::Declared {
        if let Some(end) = declared_payload_end(desc, &fields, hdr_len) {
            if end < data.len() {
                payload_end = end;
            }
        }
    }
    let header = &data[..hdr_len];
    let payload = &data[hdr_len..payload_end];
    let trailer = (payload_end < data.len()).then(|| Hex(data[payload_end..].to_vec()));

    for (fd, f) in desc.fields.iter().zip(fields.iter()) {
        let (Some(expected), Some(found)) = (fd.expect, f.value.as_uint()) else {
            continue;
        };
        if found != expected {
            anomalies.push(Anomaly::UnexpectedValue {
                field: fd.name.clone(),
                found,
                expected,
            });
        }
    }

    // Check every computed field against the bytes it covers. A disagreement is kept, pinned, so
    // the tree rebuilds byte-for-byte.
    for (fd, f) in desc.fields.iter().zip(fields.iter_mut()) {
        let Some(rel) = &fd.computed else { continue };
        let found = f.value.as_uint().unwrap_or(0);
        let rel_bit = (f.bit_offset.unwrap_or(0) - start as u64 * 8) as usize;
        let expected = match relation_value(rel, header, rel_bit, f.bit_len, payload, ctx) {
            Ok(v) if v == found => continue,
            Ok(v) => Some(v),
            Err(NoValue::Unrepresentable) => None,
            Err(NoValue::NoContext) => {
                // The correct value can't be known here: keep what was there, claiming nothing.
                f.state = FieldState::PreserveStale;
                continue;
            }
        };
        // Pinned keeps the bytes exact. `expected` stays empty when no value would be correct.
        f.state = FieldState::Pinned;
        f.expected = expected.map(Value::Uint);
        match rel {
            Relation::Length { scope, unit, bias } => anomalies.push(Anomaly::LengthMismatch {
                field: fd.name.clone(),
                declared: clamp(i128::from(found) * i128::from(*unit) - i128::from(*bias)),
                actual: scope_len(*scope, hdr_len, payload.len()) as i64,
            }),
            // UDP over IPv4: zero means the sender didn't compute a checksum. Not a lie.
            Relation::Checksum {
                algo:
                    ChecksumAlgo::InternetPseudo {
                        zero_means_unset: true,
                        ..
                    },
                ..
            } if found == 0 && ctx.pseudo.is_some_and(|p| p.is_v4()) => {}
            Relation::Checksum { .. } => {
                if let Some(expected) = expected {
                    anomalies.push(Anomaly::BadChecksum {
                        field: fd.name.clone(),
                        found,
                        expected,
                    });
                }
            }
        }
    }

    let next = desc.next.as_ref().map(|d| {
        if d.require_zero.iter().any(|f| uint_of(&fields, f) != 0) {
            return RAW_LAYER.to_string();
        }
        let v = uint_of(&fields, &d.field);
        d.table
            .iter()
            .find(|e| e.value == v)
            .map(|e| e.layer.clone())
            .or_else(|| d.default.clone())
            .unwrap_or_else(|| RAW_LAYER.to_string())
    });

    Ok(Parsed {
        layer: Layer {
            kind: desc.name.clone(),
            fields,
            trailer,
            anomalies,
        },
        hdr_end: start + hdr_len,
        payload_end: start + payload_end,
        next,
    })
}

/// Split an options field into items. Every byte lands in an item or in `pad`, so the list
/// rebuilds exactly. A length that lies is pinned on its item, with an anomaly.
fn parse_options(
    b: &[u8],
    format: &OptionFormat,
    field: &str,
    anomalies: &mut Vec<Anomaly>,
) -> OptionList {
    let mut items = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let kind = b[i];
        let index = items.len();
        if format.single_byte.contains(&kind) {
            items.push(OptionItem {
                kind,
                len: None,
                data: None,
            });
            i += 1;
            if format.end == Some(kind) {
                break;
            }
            continue;
        }
        let Some(&len) = b.get(i + 1) else {
            // A kind with no room for its length byte: kept as the one-byte form.
            anomalies.push(Anomaly::OptionTruncated {
                field: field.to_string(),
                index,
                needed: 2,
                available: 1,
            });
            items.push(OptionItem {
                kind,
                len: None,
                data: None,
            });
            i += 1;
            break;
        };
        let Some(data_len) = format.data_len(len) else {
            // Too short to cover its own kind and length bytes.
            anomalies.push(Anomaly::LengthMismatch {
                field: format!("{field}[{index}].len"),
                declared: i64::from(len),
                actual: 2,
            });
            items.push(OptionItem {
                kind,
                len: Some(len),
                data: None,
            });
            i += 2;
            continue;
        };
        let start = i + 2;
        let avail = b.len() - start;
        if data_len > avail {
            anomalies.push(Anomaly::OptionTruncated {
                field: field.to_string(),
                index,
                needed: 2 + data_len,
                available: 2 + avail,
            });
            items.push(OptionItem {
                kind,
                len: Some(len),
                data: Some(Hex(b[start..].to_vec())),
            });
            i = b.len();
            break;
        }
        items.push(OptionItem {
            kind,
            len: None,
            data: Some(Hex(b[start..start + data_len].to_vec())),
        });
        i = start + data_len;
    }
    OptionList {
        items,
        pad: Hex(b[i..].to_vec()),
    }
}

/// Where the first payload-scoped length field says this layer ends, if that is a usable
/// boundary (at or after the header).
fn declared_payload_end(desc: &LayerDesc, fields: &[Field], hdr_len: usize) -> Option<usize> {
    for (fd, f) in desc.fields.iter().zip(fields) {
        let Some(Relation::Length { scope, unit, bias }) = &fd.computed else {
            continue;
        };
        let covered =
            i128::from(f.value.as_uint().unwrap_or(0)) * i128::from(*unit) - i128::from(*bias);
        let end = match scope {
            Scope::LayerAndPayload => covered,
            Scope::Payload => hdr_len as i128 + covered,
            Scope::Layer => continue,
        };
        // A boundary beyond usize is beyond the capture too, so it is no boundary at all.
        return usize::try_from(end).ok().filter(|&e| e >= hdr_len);
    }
    // ICMP extensions follow an optional, explicitly sized quotation.
    crate::layers::icmp::quote_bytes(&desc.name, uint_of(fields, "length"))
        .and_then(|n| hdr_len.checked_add(n))
}

pub(crate) fn scope_len(scope: Scope, hdr_len: usize, payload_len: usize) -> usize {
    match scope {
        Scope::Layer => hdr_len,
        Scope::Payload => payload_len,
        Scope::LayerAndPayload => hdr_len + payload_len,
    }
}

fn uint_of(fields: &[Field], name: &str) -> u64 {
    fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_uint())
        .unwrap_or(0)
}

fn clamp(v: i128) -> i64 {
    v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}
